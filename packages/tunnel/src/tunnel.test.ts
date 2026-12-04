import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { MountSecurityError, validateAuthorizedMount } from '@claudedeck/shared';
import WebSocket from 'ws';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  JailedProjectBridge,
  TunnelAuthError,
  TunnelClient,
  TunnelRpcError,
  TunnelServer,
  TunnelTlsPinError,
  computeCertSha256,
  generateSelfSignedTlsCert,
  normalizeCertFingerprintSha256,
  verifyPinnedCertSha256,
} from './index.js';

describe('@claudedeck/tunnel', () => {
  let sandboxRoot: string;
  let rwProjectDir: string;
  let roProjectDir: string;
  let outsideSecretDir: string;
  let scratchToolDir: string;
  const activeServers: TunnelServer[] = [];
  const activeClients: TunnelClient[] = [];

  beforeEach(async () => {
    sandboxRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-tunnel-test-'));
    rwProjectDir = path.join(sandboxRoot, 'alpha-repo');
    roProjectDir = path.join(sandboxRoot, 'docs-readonly');
    outsideSecretDir = path.join(sandboxRoot, 'outside-secrets');
    scratchToolDir = path.join(sandboxRoot, 'tool-scratch-home');

    await Promise.all([
      fs.promises.mkdir(path.join(rwProjectDir, 'src'), { recursive: true }),
      fs.promises.mkdir(roProjectDir, { recursive: true }),
      fs.promises.mkdir(outsideSecretDir, { recursive: true }),
      fs.promises.mkdir(scratchToolDir, { recursive: true }),
    ]);

    await fs.promises.writeFile(
      path.join(rwProjectDir, 'src', 'hello.ts'),
      'export const greeting = "hello claudedeck";\n',
      'utf8',
    );
    await fs.promises.writeFile(
      path.join(roProjectDir, 'README.md'),
      '# Read-Only Docs\n',
      'utf8',
    );
    await fs.promises.writeFile(
      path.join(outsideSecretDir, 'id_ed25519'),
      'PRIVATE_HOST_KEY_DO_NOT_LEAK\n',
      'utf8',
    );
  });

  afterEach(async () => {
    while (activeClients.length > 0) {
      const client = activeClients.pop()!;
      await client.close();
    }
    while (activeServers.length > 0) {
      const server = activeServers.pop()!;
      await server.stop();
    }
    await fs.promises.rm(sandboxRoot, { recursive: true, force: true });
  });

  it('normalizes and verifies X.509 SHA-256 certificate pins in constant time', async () => {
    const cert = await generateSelfSignedTlsCert({ commonName: 'pin-unit-test.local' });
    const x509 = new crypto.X509Certificate(cert.certPem);

    const computed = computeCertSha256(x509.raw);
    expect(computed).toBe(cert.fingerprintSha256);
    expect(computed).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

    const rawLowerHex = computed.replace(/:/g, '').toLowerCase();
    expect(normalizeCertFingerprintSha256(rawLowerHex)).toBe(computed);
    expect(verifyPinnedCertSha256(x509.raw, rawLowerHex)).toBe(true);
    expect(verifyPinnedCertSha256(x509.raw, computed)).toBe(true);

    const wrongPin = '00:'.repeat(31) + 'FF';
    expect(verifyPinnedCertSha256(x509.raw, wrongPin)).toBe(false);
    expect(verifyPinnedCertSha256(Buffer.alloc(0), computed)).toBe(false);
    expect(verifyPinnedCertSha256(x509.raw, 'not-a-valid-sha256')).toBe(false);
    expect(() => normalizeCertFingerprintSha256('xyz')).toThrow(TunnelTlsPinError);
  });

  it('rejects wrong pinnedCertSha256 with TunnelTlsPinError BEFORE sending HTTP Upgrade or Bearer token', async () => {
    let upgradeReachedCount = 0;
    const server = new TunnelServer({
      token: 'super-secret-bearer-token-12345',
      onUpgradeAttempt: () => {
        upgradeReachedCount += 1;
      },
    });
    activeServers.push(server);
    const endpoint = await server.start();

    const otherCert = await generateSelfSignedTlsCert({ commonName: 'attacker-mitm.local' });
    expect(otherCert.fingerprintSha256).not.toBe(endpoint.fingerprintSha256);

    const client = new TunnelClient({
      endpointUrl: endpoint.endpointUrl,
      pinnedCertSha256: otherCert.fingerprintSha256,
      token: 'super-secret-bearer-token-12345',
    });
    activeClients.push(client);

    await expect(client.connect()).rejects.toBeInstanceOf(TunnelTlsPinError);
    // Crucial security guarantee: HTTP Upgrade (and Authorization: Bearer token) never left the client!
    expect(upgradeReachedCount).toBe(0);
    expect(server.isClientConnected()).toBe(false);
  });

  it('rejects invalid Bearer token with TunnelAuthError and enforces per-IP failed auth rate limit', async () => {
    const upgradeEvents: Array<{ authorized: boolean; rateLimited?: boolean }> = [];
    const server = new TunnelServer({
      token: 'expected-valid-token-99999',
      maxFailedAuthAttempts: 2,
      authLockoutWindowMs: 10_000,
      onUpgradeAttempt: (info) => {
        upgradeEvents.push({ authorized: info.authorized, rateLimited: info.rateLimited });
      },
    });
    activeServers.push(server);
    const endpoint = await server.start();

    for (let i = 0; i < 3; i += 1) {
      const badClient = new TunnelClient({
        endpointUrl: endpoint.endpointUrl,
        pinnedCertSha256: endpoint.fingerprintSha256,
        token: `wrong-attacker-token-0000${i}`,
      });
      activeClients.push(badClient);
      await expect(badClient.connect()).rejects.toBeInstanceOf(TunnelAuthError);
    }

    expect(server.isClientConnected()).toBe(false);
    expect(upgradeEvents[2]?.rateLimited).toBe(true);
  });

  it('blocks execInProject by default and never leaks hostPath in readFile/listDir/stat/writeFile errors over WSS', async () => {
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'alpha-repo',
      readOnly: false,
    });
    const roMount = validateAuthorizedMount(
      {
        hostPath: roProjectDir,
        guestAlias: 'docs-ro',
        readOnly: true,
      },
      [rwMount],
    );

    await fs.promises.symlink(
      path.join(outsideSecretDir, 'id_ed25519'),
      path.join(rwProjectDir, 'escaped-key-link'),
    );
    await fs.promises.symlink(
      path.join(rwProjectDir, 'src', 'hello.ts'),
      path.join(rwProjectDir, 'internal-file-link'),
    );

    // Default JailedProjectBridge has allowExec === false
    const defaultBridge = new JailedProjectBridge({
      authorizedMounts: [rwMount, roMount],
      scratchToolDir,
    });

    const token = 'default-policy-token-abcdef123456';
    const server = new TunnelServer({ token });
    activeServers.push(server);
    const info = await server.start();

    const client = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'strict-default-session',
      bridge: defaultBridge,
    });
    activeClients.push(client);
    await client.connect();

    // 1. execInProject is disabled by default locally and over WSS
    await expect(
      defaultBridge.execInProject('alpha-repo', 'git', ['status']),
    ).rejects.toThrow(/disabled by policy/i);

    await expect(
      server.execInProject('alpha-repo', 'git', ['status'], undefined, 'strict-default-session'),
    ).rejects.toMatchObject({
      name: 'TunnelRpcError',
      code: 'MOUNT_SECURITY_ERROR',
    });

    // 2. readFile missing-file error over WSS contains /workspace/projects/... and NEVER leaks hostPath
    const realRwPath = fs.realpathSync(rwProjectDir);
    let caughtErr: unknown;
    try {
      await server.readProjectFile(
        'alpha-repo',
        'src/does-not-exist.ts',
        'strict-default-session',
      );
    } catch (err) {
      caughtErr = err;
    }
    expect(caughtErr).toBeInstanceOf(TunnelRpcError);
    const errMsg = (caughtErr as Error).message;
    expect(errMsg).toContain('/workspace/projects/alpha-repo/src/does-not-exist.ts');
    expect(errMsg).toContain('ENOENT');
    expect(errMsg).not.toContain(rwProjectDir);
    expect(errMsg).not.toContain(realRwPath);
    expect(errMsg).not.toContain(os.homedir());

    // 3. stat works on valid file and redacts hostPath on missing file
    const validStat = await server.statProjectPath(
      'alpha-repo',
      'src/hello.ts',
      'strict-default-session',
    );
    expect(validStat.kind).toBe('file');
    expect(validStat.size).toBeGreaterThan(10);

    await expect(
      server.statProjectPath('alpha-repo', 'missing-dir/file.txt', 'strict-default-session'),
    ).rejects.toSatisfy((e: unknown) => {
      const msg = (e as Error).message;
      return (
        msg.includes('/workspace/projects/alpha-repo/missing-dir/file.txt') &&
        !msg.includes(rwProjectDir) &&
        !msg.includes(realRwPath)
      );
    });

    // 4. writeFile blocks writing through an in-jail symlink (O_NOFOLLOW defense) without leaking hostPath
    await expect(
      server.writeProjectFile(
        'alpha-repo',
        'internal-file-link',
        Buffer.from('overwrite-attempt').toString('base64'),
        'strict-default-session',
      ),
    ).rejects.toSatisfy((e: unknown) => {
      const msg = (e as Error).message;
      return (
        msg.includes('/workspace/projects/alpha-repo/internal-file-link') &&
        !msg.includes(rwProjectDir) &&
        !msg.includes(realRwPath)
      );
    });

    // 5. readFile refuses directory targets via opened FileHandle fstat without leaking hostPath
    await expect(
      server.readProjectFile('alpha-repo', 'src', 'strict-default-session'),
    ).rejects.toSatisfy((e: unknown) => {
      const msg = (e as Error).message;
      return (
        msg.includes('/workspace/projects/alpha-repo/src') &&
        !msg.includes(rwProjectDir) &&
        !msg.includes(realRwPath)
      );
    });
  });

  it('enforces opted-in execInProject allowlist, readOnly/path/symlink blocks, TZ/locale lock, and hostPath output scrubbing', async () => {
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'alpha-repo',
      readOnly: false,
    });
    const roMount = validateAuthorizedMount(
      {
        hostPath: roProjectDir,
        guestAlias: 'docs-ro',
        readOnly: true,
      },
      [rwMount],
    );

    // Create malicious symlinks inside rwProjectDir pointing outside to outsideSecretDir
    await fs.promises.symlink(
      path.join(outsideSecretDir, 'id_ed25519'),
      path.join(rwProjectDir, 'escaped-key-link'),
    );
    await fs.promises.symlink(
      outsideSecretDir,
      path.join(rwProjectDir, 'escaped-dir-link'),
    );

    const bridge = new JailedProjectBridge({
      authorizedMounts: [rwMount, roMount],
      scratchToolDir,
      allowExec: true,
      alignedTz: 'America/New_York',
      alignedLocale: 'en_US.UTF-8',
    });

    const cert = await generateSelfSignedTlsCert({ commonName: 'vps-gateway.local' });
    const token = 'session-secret-token-abcdef123456';
    const server = new TunnelServer({
      token,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(server);
    const info = await server.start();
    expect(info.fingerprintSha256).toBe(cert.fingerprintSha256);

    const client = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256.replace(/:/g, '').toLowerCase(),
      token,
      sessionId: 'profile-session-1',
      bridge,
    });
    activeClients.push(client);

    await client.connect();
    expect(client.isConnected()).toBe(true);
    expect(server.isClientConnected('profile-session-1')).toBe(true);

    const clientPing = await client.ping();
    expect(clientPing.pong).toBe(true);
    const serverPing = await server.pingClient('profile-session-1');
    expect(serverPing.pong).toBe(true);

    // 1. listMounts NEVER exposes hostPath
    const mounts = await server.listProjectMounts('profile-session-1');
    expect(mounts).toEqual([
      {
        guestAlias: 'alpha-repo',
        guestPath: '/workspace/projects/alpha-repo',
        readOnly: false,
      },
      {
        guestAlias: 'docs-ro',
        guestPath: '/workspace/projects/docs-ro',
        readOnly: true,
      },
    ]);
    expect(JSON.stringify(mounts)).not.toContain(rwProjectDir);
    expect(JSON.stringify(mounts)).not.toContain(os.homedir());

    // 2. listDirectory lists valid entries and omits escaping symlinks
    const rootEntries = await server.listProjectDir('alpha-repo', '.', 'profile-session-1');
    expect(rootEntries).toEqual([{ name: 'src', kind: 'dir', size: 0 }]);

    // 3. readFile & writeFile inside authorized read/write mount succeed
    const readRes = await server.readProjectFile(
      'alpha-repo',
      'src/hello.ts',
      'profile-session-1',
    );
    expect(Buffer.from(readRes.contentBase64, 'base64').toString('utf8')).toContain(
      'hello claudedeck',
    );

    const newContent = 'export const createdOverTunnel = 42;\n';
    await server.writeProjectFile(
      'alpha-repo',
      'src/nested/generated.ts',
      Buffer.from(newContent, 'base64').toString('base64') === ''
        ? ''
        : Buffer.from(newContent, 'utf8').toString('base64'),
      'profile-session-1',
    );
    const verifyDisk = await fs.promises.readFile(
      path.join(rwProjectDir, 'src', 'nested', 'generated.ts'),
      'utf8',
    );
    expect(verifyDisk).toBe(newContent);

    // 4. Blocks ../ traversal and symlink escapes on read/write
    await expect(
      server.readProjectFile('alpha-repo', '../outside-secrets/id_ed25519', 'profile-session-1'),
    ).rejects.toThrow(TunnelRpcError);
    await expect(
      bridge.readFile('alpha-repo', '../../etc/hosts'),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      server.readProjectFile('alpha-repo', 'escaped-key-link', 'profile-session-1'),
    ).rejects.toThrow(TunnelRpcError);
    await expect(
      server.writeProjectFile(
        'alpha-repo',
        'escaped-dir-link/pwned.txt',
        Buffer.from('nope').toString('base64'),
        'profile-session-1',
      ),
    ).rejects.toThrow(TunnelRpcError);

    // 5. Refuses writeFile AND execInProject on readOnly mount
    await expect(
      server.writeProjectFile(
        'docs-ro',
        'README.md',
        Buffer.from('tamper').toString('base64'),
        'profile-session-1',
      ),
    ).rejects.toThrow(/read-only/);

    await expect(
      bridge.execInProject('docs-ro', 'node', ['-e', 'process.exit(0)']),
    ).rejects.toThrow(/read-only/i);

    // 6. Opted-in execInProject rejects non-allowlisted binaries, absolute binary paths, /etc/passwd, ~, .., and symlink args
    await expect(
      bridge.execInProject('alpha-repo', process.execPath, ['-e', 'process.exit(0)']),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      bridge.execInProject('alpha-repo', 'bash', ['-c', 'id']),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      bridge.execInProject('alpha-repo', 'node', ['/etc/passwd']),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      bridge.execInProject('alpha-repo', 'node', ['~/.ssh/id_rsa']),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      bridge.execInProject('alpha-repo', 'node', ['../outside-secrets/id_ed25519']),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      bridge.execInProject('alpha-repo', 'node', ['--require=/etc/passwd']),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      bridge.execInProject('alpha-repo', 'node', ['escaped-key-link']),
    ).rejects.toBeInstanceOf(MountSecurityError);
    await expect(
      bridge.execInProject('alpha-repo', 'node', ['-e', 'process.exit(0)'], {
        relativeCwd: 'escaped-dir-link',
      }),
    ).rejects.toBeInstanceOf(MountSecurityError);

    // 7. Proves execInProject never leaks host process.env or hostPath, locks alignedTz/alignedLocale, and enforces shell: false
    const previousSecret = process.env.ANTHROPIC_API_KEY;
    const previousClaude = process.env.CLAUDE_CODE_OAUTH_TOKEN;
    const previousSsh = process.env.SSH_AUTH_SOCK;
    process.env.ANTHROPIC_API_KEY = 'sk-ant-host-secret-MUST-NOT-LEAK';
    process.env.CLAUDE_CODE_OAUTH_TOKEN = 'oauth-host-token-MUST-NOT-LEAK';
    process.env.SSH_AUTH_SOCK = '/private/tmp/host-ssh-agent.sock';

    try {
      const execRes = await server.execInProject(
        'alpha-repo',
        'node',
        [
          '-e',
          'console.log(JSON.stringify({ env: process.env, cwd: process.cwd(), argv1: process.argv[1] })); console.error("ERR_AT:" + process.cwd());',
          'literal; echo PWNED_IF_SHELL',
        ],
        {
          relativeCwd: 'src',
          // Untrusted remote attempt to override TZ/locale must be ignored!
          tz: 'Asia/Shanghai',
          posixLocale: 'zh_CN.UTF-8',
        },
        'profile-session-1',
      );

      expect(execRes.exitCode).toBe(0);
      expect(execRes.stdout).not.toContain(rwProjectDir);
      expect(execRes.stdout).not.toContain(fs.realpathSync(rwProjectDir));
      expect(execRes.stderr).toContain('ERR_AT:/workspace/projects/alpha-repo/src');
      expect(execRes.stderr).not.toContain(rwProjectDir);
      expect(execRes.stderr).not.toContain(fs.realpathSync(rwProjectDir));

      const payload = JSON.parse(execRes.stdout.trim()) as {
        env: Record<string, string>;
        cwd: string;
        argv1: string;
      };

      expect(payload.env.ANTHROPIC_API_KEY).toBeUndefined();
      expect(payload.env.CLAUDE_CODE_OAUTH_TOKEN).toBeUndefined();
      expect(payload.env.SSH_AUTH_SOCK).toBeUndefined();
      expect(payload.env.HOME).not.toBe(os.homedir());
      expect(payload.env.USER).toBe('claudedeck');
      expect(payload.env.TZ).toBe('America/New_York');
      expect(payload.env.LANG).toBe('en_US.UTF-8');
      expect(payload.env.LC_ALL).toBe('en_US.UTF-8');
      expect(payload.cwd).toBe('/workspace/projects/alpha-repo/src');
      expect(payload.argv1).toBe('literal; echo PWNED_IF_SHELL');
    } finally {
      if (previousSecret === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = previousSecret;
      if (previousClaude === undefined) delete process.env.CLAUDE_CODE_OAUTH_TOKEN;
      else process.env.CLAUDE_CODE_OAUTH_TOKEN = previousClaude;
      if (previousSsh === undefined) delete process.env.SSH_AUTH_SOCK;
      else process.env.SSH_AUTH_SOCK = previousSsh;
    }
  });

  it('survives malformed JSON, oversized >16MiB WebSocket frames, and raw TLS/upgrade socket resets without crashing TunnelServer', async () => {
    const token = 'resilience-token-1234567890';
    const server = new TunnelServer({ token });
    activeServers.push(server);
    const info = await server.start();

    // Connect a healthy TunnelClient first
    const healthyClient = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'healthy-session',
    });
    activeClients.push(healthyClient);
    await healthyClient.connect();

    // 1. Abruptly reset raw TLS socket mid-upgrade
    await new Promise<void>((resolve) => {
      const sock = tls.connect(
        {
          host: '127.0.0.1',
          port: info.port,
          rejectUnauthorized: false,
        },
        () => {
          sock.write(
            `GET /tunnel HTTP/1.1\r\nHost: 127.0.0.1:${info.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n`,
          );
          sock.destroy();
          resolve();
        },
      );
      sock.on('error', () => resolve());
    });

    // 2. Connect a raw WebSocket and send an oversized >16 MiB frame to trigger ws Max payload error
    await new Promise<void>((resolve) => {
      const rogueWs = new WebSocket(info.endpointUrl, {
        rejectUnauthorized: false,
        headers: {
          Authorization: `Bearer ${token}`,
        },
      });
      rogueWs.on('error', () => resolve());
      rogueWs.on('close', () => resolve());
      rogueWs.on('open', () => {
        rogueWs.send(Buffer.alloc(17 * 1024 * 1024, 0x41));
      });
    });

    // 3. Connect another raw WebSocket and send malformed non-JSON frame
    await new Promise<void>((resolve) => {
      const badJsonWs = new WebSocket(info.endpointUrl, {
        rejectUnauthorized: false,
        headers: {
          Authorization: `Bearer ${token}`,
        },
      });
      badJsonWs.on('error', () => resolve());
      badJsonWs.on('close', () => resolve());
      badJsonWs.on('open', () => {
        badJsonWs.send('<<<not-json>>>');
      });
    });

    // Server must still be alive and serving RPCs on healthyClient
    const pong = await server.pingClient('healthy-session');
    expect(pong.pong).toBe(true);
  });
});
