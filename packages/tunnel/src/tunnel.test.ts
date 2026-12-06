import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { MountSecurityError, validateAuthorizedMount } from '@claudedeck/shared';
import WebSocket, { WebSocketServer } from 'ws';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  JailedProjectBridge,
  MAX_WRITE_FILE_BASE64_CHARS,
  ProjectWriteFileParamsSchema,
  TunnelAuthError,
  TunnelClient,
  TunnelRpcError,
  TunnelServer,
  TunnelTlsPinError,
  computeCertSha256,
  decodeWsFrameUtf8,
  ensureScratchNodeShim,
  generateSelfSignedTlsCert,
  normalizeCertFingerprintSha256,
  normalizeClientAuthIp,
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
    if (process.platform === 'win32') {
      // On Windows, os.tmpdir() lives under $HOME\AppData\Local\Temp, and validateAuthorizedMount
      // blocks mounting $HOME\AppData. Use RUNNER_TEMP (e.g. D:\a\_temp) when outside $HOME, or a
      // dedicated non-AppData directory under os.homedir().
      const runnerTemp = process.env.RUNNER_TEMP?.trim();
      const homeLower = os.homedir().toLowerCase();
      const baseParent =
        runnerTemp && !runnerTemp.toLowerCase().startsWith(homeLower)
          ? runnerTemp
          : path.join(os.homedir(), 'claudedeck-tunnel-test-sandboxes');
      await fs.promises.mkdir(baseParent, { recursive: true });
      sandboxRoot = await fs.promises.mkdtemp(path.join(baseParent, 'claudedeck-tunnel-test-'));
    } else {
      sandboxRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-tunnel-test-'));
    }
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
    await fs.promises.writeFile(
      path.join(rwProjectDir, 'src', 'env-probe.cjs'),
      'console.log(JSON.stringify({ env: process.env, cwd: process.cwd(), argv1: process.argv[2] })); console.error("ERR_AT:" + process.cwd());\n',
      'utf8',
    );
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
        ['env-probe.cjs', 'literal; echo PWNED_IF_SHELL'],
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

  it('decodes fragmented Buffer[] WebSocket frames cleanly without corruption on both server and client', async () => {
    const payloadObj = { type: 'hello_ack', sessionId: 'frag-session', serverTime: new Date().toISOString() };
    const fullUtf8 = JSON.stringify(payloadObj);
    const chunks = [
      Buffer.from(fullUtf8.slice(0, 11), 'utf8'),
      Buffer.from(fullUtf8.slice(11, 29), 'utf8'),
      Buffer.from(fullUtf8.slice(29), 'utf8'),
    ];
    expect(decodeWsFrameUtf8(chunks)).toBe(fullUtf8);
    expect(decodeWsFrameUtf8(new Uint8Array(Buffer.from('{"ok":true}')).buffer)).toBe('{"ok":true}');

    const token = 'fragmented-frame-token-123456';
    const server = new TunnelServer({ token });
    activeServers.push(server);
    const info = await server.start();

    // Send a genuinely multi-fragment WebSocket message (fin: false -> fin: true) over WSS
    const ackPayload = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const ws = new WebSocket(info.endpointUrl, {
        rejectUnauthorized: false,
        headers: { Authorization: `Bearer ${token}` },
      });
      const timer = setTimeout(() => {
        ws.terminate();
        reject(new Error('Timed out waiting for hello_ack after fragmented hello'));
      }, 5_000);
      ws.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      ws.on('message', (data) => {
        clearTimeout(timer);
        const parsed = JSON.parse(decodeWsFrameUtf8(data)) as Record<string, unknown>;
        ws.close();
        resolve(parsed);
      });
      ws.on('open', () => {
        const helloJson = JSON.stringify({
          type: 'hello',
          sessionId: 'wire-frag-session',
          token,
          timestamp: new Date().toISOString(),
        });
        const mid = Math.floor(helloJson.length / 2);
        ws.send(Buffer.from(helloJson.slice(0, mid), 'utf8'), { fin: false });
        ws.send(Buffer.from(helloJson.slice(mid), 'utf8'), { fin: true });
      });
    });

    expect(ackPayload.type).toBe('hello_ack');
    expect(ackPayload.sessionId).toBe('wire-frag-session');
  });

  it('deduplicates concurrent start()/connect(), stops promptly with idle TLS and pre-hello sockets, rejects pending RPCs on disconnect, guards session eviction, and brackets IPv6 URLs', async () => {
    const token = 'hardening-transport-token-123456';
    const server = new TunnelServer({ token });
    activeServers.push(server);

    // 1. Concurrent start() deduplicates onto a single bound server
    const [ep1, ep2] = await Promise.all([server.start(), server.start()]);
    expect(ep1).toEqual(ep2);

    // 2. Concurrent client.connect() deduplicates onto a single connected socket
    const client = new TunnelClient({
      endpointUrl: ep1.endpointUrl,
      pinnedCertSha256: ep1.fingerprintSha256,
      token,
      sessionId: 'dedup-session',
    });
    activeClients.push(client);
    await Promise.all([client.connect(), client.connect()]);
    expect(client.isConnected()).toBe(true);
    expect((await client.ping()).pong).toBe(true);

    // 3. Evicted socket sending hello for another sessionId MUST NOT delete newer socket's session
    const socketA = new WebSocket(ep1.endpointUrl, {
      rejectUnauthorized: false,
      headers: {
        Authorization: `Bearer ${token}`,
        'x-claudedeck-session-id': 'evict-target',
      },
    });
    await new Promise<void>((resolve, reject) => {
      socketA.once('open', () => resolve());
      socketA.once('error', reject);
    });
    expect(server.isClientConnected('evict-target')).toBe(true);

    const socketB = new WebSocket(ep1.endpointUrl, {
      rejectUnauthorized: false,
      headers: {
        Authorization: `Bearer ${token}`,
        'x-claudedeck-session-id': 'evict-target',
      },
    });
    await new Promise<void>((resolve, reject) => {
      socketB.once('open', () => resolve());
      socketB.once('error', reject);
    });

    // Even if socketA attempts to re-hello under another sessionId during eviction, socketB's session stays registered
    try {
      socketA.send(
        JSON.stringify({
          type: 'hello',
          sessionId: 'other-session',
          token,
          timestamp: new Date().toISOString(),
        }),
      );
    } catch {
      // socketA may already be closing
    }
    await new Promise<void>((resolve) => {
      if (socketA.readyState === WebSocket.CLOSED) {
        resolve();
        return;
      }
      socketA.once('close', () => resolve());
      setTimeout(() => {
        socketA.terminate();
        resolve();
      }, 500);
    });
    expect(server.isClientConnected('evict-target')).toBe(true);

    // 4. Pending RPC immediately rejects when client socket closes (does not wait for 30s timeout)
    const rpcStartedAt = Date.now();
    const pendingRpc = server.callRpc('session.ping', {}, { sessionId: 'evict-target', timeoutMs: 30_000 });
    socketB.terminate();
    await expect(pendingRpc).rejects.toMatchObject({
      name: 'TunnelRpcError',
      code: 'CONNECTION_CLOSED',
    });
    expect(Date.now() - rpcStartedAt).toBeLessThan(3_000);

    // 5. TunnelServer.stop() completes promptly even with an idle TLS socket AND a pre-hello WS socket
    const idleTls = tls.connect({
      host: '127.0.0.1',
      port: ep1.port,
      rejectUnauthorized: false,
    });
    await new Promise<void>((resolve, reject) => {
      idleTls.once('secureConnect', () => resolve());
      idleTls.once('error', reject);
    });
    idleTls.on('error', () => {
      // expected on server stop
    });

    const preHelloWs = new WebSocket(ep1.endpointUrl, {
      rejectUnauthorized: false,
      headers: { Authorization: `Bearer ${token}` },
    });
    await new Promise<void>((resolve, reject) => {
      preHelloWs.once('open', () => resolve());
      preHelloWs.once('error', reject);
    });
    preHelloWs.on('error', () => {
      // expected on server stop
    });

    const stopStartedAt = Date.now();
    await server.stop();
    expect(Date.now() - stopStartedAt).toBeLessThan(3_000);
    idleTls.destroy();
    preHelloWs.terminate();

    // 6. IPv6 bare host is bracketed in endpointUrl
    const ipv6Server = new TunnelServer({ host: '::1', token });
    activeServers.push(ipv6Server);
    const ipv6Info = await ipv6Server.start();
    expect(ipv6Info.endpointUrl).toMatch(/^wss:\/\/\[::1\]:\d+\/tunnel$/);
    const ipv6Client = new TunnelClient({
      endpointUrl: ipv6Info.endpointUrl,
      pinnedCertSha256: ipv6Info.fingerprintSha256,
      token,
      sessionId: 'ipv6-session',
    });
    activeClients.push(ipv6Client);
    await ipv6Client.connect();
    expect((await ipv6Client.ping()).pong).toBe(true);
  });

  it('hardens JailedProjectBridge against unvalidated mounts, case-insensitive alias dupes, post-start symlink swaps, ..env false negatives, maxBuffer errors, and $HOME scratch dirs', async () => {
    // 1. Constructor validates mounts via validateAuthorizedMount (rejects $HOME / /etc)
    expect(
      () =>
        new JailedProjectBridge({
          authorizedMounts: [
            { id: 'bad-home', hostPath: os.homedir(), guestAlias: 'bad-home', readOnly: true },
          ],
          scratchToolDir,
        }),
    ).toThrow(MountSecurityError);

    // 2. Constructor deduplicates guestAlias case-insensitively
    const m1 = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'MyRepo',
      readOnly: false,
    });
    const m2 = validateAuthorizedMount(
      {
        hostPath: roProjectDir,
        guestAlias: 'docs-alias',
        readOnly: true,
      },
      [m1],
    );
    expect(
      () =>
        new JailedProjectBridge({
          authorizedMounts: [m1, { ...m2, guestAlias: 'myrepo' }],
          scratchToolDir,
        }),
    ).toThrow(MountSecurityError);

    // 3. Files named `..env` and `..config` inside project are accessible (no `!rel.startsWith('..')` false negative)
    await fs.promises.writeFile(path.join(rwProjectDir, '..env'), 'DOTDOT_OK=1\n', 'utf8');
    await fs.promises.writeFile(path.join(rwProjectDir, '..config'), 'cfg=ok\n', 'utf8');

    // Pass a scratchToolDir under $HOME to verify bridge relocates scratchHomeDir under os.tmpdir()
    const homeLikeScratch = path.join(os.homedir(), '.claudedeck-nonexistent-test-scratch');
    const bridge = new JailedProjectBridge({
      authorizedMounts: [m1],
      scratchToolDir: homeLikeScratch,
      allowExec: true,
      alignedTz: 'America/New_York',
      alignedLocale: 'en_US.UTF-8',
    });

    const dotDotEnv = await bridge.readFile('MyRepo', '..env');
    expect(Buffer.from(dotDotEnv.contentBase64, 'base64').toString('utf8')).toBe('DOTDOT_OK=1\n');
    const dotDotConfig = await bridge.stat('MyRepo', '..config');
    expect(dotDotConfig.kind).toBe('file');

    // 4. Verify execInProject places scratch HOME/TMPDIR under os.tmpdir(), NEVER under os.homedir(),
    //    and safely replaces a stale scratchBin/node symlink
    await Promise.all([
      fs.promises.writeFile(
        path.join(rwProjectDir, '_probe_home.cjs'),
        'console.log(JSON.stringify({ home: process.env.HOME, tmp: process.env.TMPDIR }));\n',
        'utf8',
      ),
      fs.promises.writeFile(
        path.join(rwProjectDir, '_probe_shim.cjs'),
        'process.stdout.write("SHIM_REFRESHED");\n',
        'utf8',
      ),
      fs.promises.writeFile(
        path.join(rwProjectDir, '_probe_maxbuf.cjs'),
        'process.stdout.write("A".repeat(5 * 1024 * 1024));\n',
        'utf8',
      ),
    ]);

    const envCheck = await bridge.execInProject('MyRepo', 'node', ['_probe_home.cjs']);
    expect(envCheck.exitCode).toBe(0);
    const envParsed = JSON.parse(envCheck.stdout.trim()) as { home: string; tmp: string };
    expect(envParsed.home.startsWith(os.homedir())).toBe(false);
    expect(envParsed.tmp.startsWith(os.homedir())).toBe(false);
    expect(envParsed.home).toContain('claudedeck-scratch');

    if (process.platform !== 'win32') {
      const staleShimPath = path.join(envParsed.home, 'bin', 'node');
      await fs.promises.rm(staleShimPath, { force: true });
      await fs.promises.symlink('/nonexistent/stale-node-binary', staleShimPath);
      const afterStaleShim = await bridge.execInProject('MyRepo', 'node', ['_probe_shim.cjs']);
      expect(afterStaleShim.exitCode).toBe(0);
      expect(afterStaleShim.stdout).toBe('SHIM_REFRESHED');
      expect(await fs.promises.readlink(staleShimPath)).toBe(process.execPath);
    } else {
      const afterWinShim = await bridge.execInProject('MyRepo', 'node', ['_probe_shim.cjs']);
      expect(afterWinShim.exitCode).toBe(0);
      expect(afterWinShim.stdout).toBe('SHIM_REFRESHED');
    }

    // 5. Distinguish ERR_CHILD_PROCESS_STDIO_MAXBUFFER from command timeout
    await expect(
      bridge.execInProject('MyRepo', 'node', ['_probe_maxbuf.cjs']),
    ).rejects.toThrow(/maximum buffer limit/i);

    // 6. Post-start mount root symlink swap is detected and rejected fail-closed!
    const swappableDir = path.join(sandboxRoot, 'swappable-root');
    await fs.promises.mkdir(swappableDir, { recursive: true });
    await fs.promises.writeFile(path.join(swappableDir, 'safe.txt'), 'safe\n', 'utf8');

    const swapMount = validateAuthorizedMount({
      hostPath: swappableDir,
      guestAlias: 'swappable',
      readOnly: false,
    });
    const swapBridge = new JailedProjectBridge({
      authorizedMounts: [swapMount],
      scratchToolDir,
    });

    // Before swap: succeeds
    const beforeSwap = await swapBridge.readFile('swappable', 'safe.txt');
    expect(Buffer.from(beforeSwap.contentBase64, 'base64').toString('utf8')).toBe('safe\n');

    // Swap directory with symlink pointing to outsideSecretDir AFTER bridge construction
    await fs.promises.rm(swappableDir, { recursive: true, force: true });
    await fs.promises.symlink(outsideSecretDir, swappableDir);

    await expect(swapBridge.readFile('swappable', 'id_ed25519')).rejects.toBeInstanceOf(
      MountSecurityError,
    );
    await expect(swapBridge.stat('swappable', '.')).rejects.toBeInstanceOf(MountSecurityError);
    await expect(swapBridge.listDirectory('swappable', '.')).rejects.toBeInstanceOf(
      MountSecurityError,
    );
    await expect(
      swapBridge.writeFile('swappable', 'pwn.txt', Buffer.from('nope').toString('base64')),
    ).rejects.toBeInstanceOf(MountSecurityError);
  });

  it('aborts in-flight connect() cleanly on close() during both TLS handshake and WS hello_ack with zero leaked connections', async () => {
    // Phase 1 race: raw TCP server accepts connection and stalls TLS handshake indefinitely
    let resolveTlsAccepted!: (sock: net.Socket) => void;
    const tlsAcceptedPromise = new Promise<net.Socket>((resolve) => {
      resolveTlsAccepted = resolve;
    });
    const stalledTlsSockets = new Set<net.Socket>();
    const stalledTlsServer = net.createServer((sock) => {
      stalledTlsSockets.add(sock);
      sock.resume();
      sock.on('error', () => sock.destroy());
      sock.once('close', () => stalledTlsSockets.delete(sock));
      resolveTlsAccepted(sock);
    });

    await new Promise<void>((resolve, reject) => {
      stalledTlsServer.once('error', reject);
      stalledTlsServer.listen(0, '127.0.0.1', () => resolve());
    });

    try {
      const tlsAddr = stalledTlsServer.address();
      if (!tlsAddr || typeof tlsAddr === 'string') {
        throw new Error('Failed to bind stalled TLS test server');
      }

      const dummyCert = await generateSelfSignedTlsCert('127.0.0.1');
      const phase1Client = new TunnelClient({
        endpointUrl: `wss://127.0.0.1:${tlsAddr.port}/tunnel`,
        pinnedCertSha256: dummyCert.fingerprintSha256,
        token: 'phase1-close-race-token-123456',
        handshakeTimeoutMs: 10_000,
      });

      const phase1Connect = phase1Client.connect();
      const serverSock = await tlsAcceptedPromise;
      const serverSockClosed = new Promise<void>((resolve) => {
        if (serverSock.destroyed) {
          resolve();
          return;
        }
        serverSock.once('close', () => resolve());
      });

      const closeStartedAt = Date.now();
      await phase1Client.close();
      await expect(phase1Connect).rejects.toThrow();
      await serverSockClosed;

      expect(Date.now() - closeStartedAt).toBeLessThan(3_000);
      expect(phase1Client.isConnected()).toBe(false);
      expect(stalledTlsSockets.size).toBe(0);
    } finally {
      for (const s of stalledTlsSockets) s.destroy();
      await new Promise<void>((resolve) => stalledTlsServer.close(() => resolve()));
    }

    // Phase 2 race: TLS + WSS upgrade succeeds, client sends hello, server stalls hello_ack until close()
    const cert = await generateSelfSignedTlsCert('127.0.0.1');
    const httpsServer = https.createServer({
      key: cert.keyPem,
      cert: cert.certPem,
    });
    const wss = new WebSocketServer({ server: httpsServer, path: '/tunnel' });
    const activeServerWs = new Set<WebSocket>();
    let resolveHelloReceived!: (ws: WebSocket) => void;
    const helloReceivedPromise = new Promise<WebSocket>((resolve) => {
      resolveHelloReceived = resolve;
    });

    wss.on('connection', (ws) => {
      activeServerWs.add(ws);
      ws.on('error', () => {
        // expected when client terminates mid-handshake
      });
      ws.once('close', () => {
        activeServerWs.delete(ws);
      });
      ws.once('message', () => {
        resolveHelloReceived(ws);
      });
    });

    await new Promise<void>((resolve, reject) => {
      httpsServer.once('error', reject);
      httpsServer.listen(0, '127.0.0.1', () => resolve());
    });

    try {
      const addr = httpsServer.address();
      if (!addr || typeof addr === 'string') {
        throw new Error('Failed to bind stalled WSS test server');
      }

      const phase2Client = new TunnelClient({
        endpointUrl: `wss://127.0.0.1:${addr.port}/tunnel`,
        pinnedCertSha256: cert.fingerprintSha256,
        token: 'phase2-close-race-token-123456',
        sessionId: 'phase2-race-session',
        handshakeTimeoutMs: 10_000,
      });

      const phase2Connect = phase2Client.connect();
      const serverWs = await helloReceivedPromise;
      const serverWsClosed = new Promise<void>((resolve) => {
        if (serverWs.readyState === WebSocket.CLOSED) {
          resolve();
          return;
        }
        serverWs.once('close', () => resolve());
      });

      const closeStartedAt = Date.now();
      await phase2Client.close();
      await expect(phase2Connect).rejects.toThrow();
      await serverWsClosed;

      expect(Date.now() - closeStartedAt).toBeLessThan(3_000);
      expect(phase2Client.isConnected()).toBe(false);
      expect(activeServerWs.size).toBe(0);
    } finally {
      for (const ws of activeServerWs) ws.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      httpsServer.closeAllConnections();
      await new Promise<void>((resolve) => httpsServer.close(() => resolve()));
    }
  });

  it('tracks live WS ping/pong RTT in lastPingMs, updates zero-secret session metrics, and terminates half-open silent peers on heartbeatTimeoutMs', async () => {
    const token = 'heartbeat-live-secret-token-123456';
    const server = new TunnelServer({ token });
    activeServers.push(server);
    const info = await server.start();

    const client = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'heartbeat-live-session',
      profileId: 'profile-heartbeat-1',
      heartbeatIntervalMs: 30,
      heartbeatTimeoutMs: 250,
    });
    activeClients.push(client);
    await client.connect();

    // Wait for first WS ping/pong cycle to populate lastPingMs
    const rttDeadline = Date.now() + 2_000;
    while (Date.now() < rttDeadline && client.getConnectionMetrics().lastPingMs === null) {
      await new Promise((r) => setTimeout(r, 15));
    }

    const metrics = client.getConnectionMetrics();
    expect(metrics.connected).toBe(true);
    expect(metrics.reconnectCount).toBe(0);
    expect(metrics.reconnecting).toBe(false);
    expect(metrics.lastPingMs).not.toBeNull();
    expect(metrics.lastPingMs!).toBeGreaterThanOrEqual(0);

    // Server session metrics track live heartbeat activity without leaking tokens/certs/paths
    const initialSessions = server.getSessionMetrics();
    expect(initialSessions).toHaveLength(1);
    expect(initialSessions[0]?.sessionId).toBe('heartbeat-live-session');
    expect(initialSessions[0]?.profileId).toBe('profile-heartbeat-1');
    const serializedMetrics = JSON.stringify(initialSessions);
    expect(serializedMetrics).not.toContain(token);
    expect(serializedMetrics).not.toContain(info.fingerprintSha256);
    expect(serializedMetrics).not.toContain(sandboxRoot);
    expect(serializedMetrics).not.toContain(os.homedir());

    const firstActivityMs = Date.parse(initialSessions[0]!.lastActivityAt);
    await new Promise((r) => setTimeout(r, 75));
    const updatedSessions = server.getSessionMetrics();
    expect(Date.parse(updatedSessions[0]!.lastActivityAt)).toBeGreaterThan(firstActivityMs);

    // Health snapshot remains strictly zero-secret with the exact 4 operational keys
    const health = server.getHealthSnapshot();
    expect(Object.keys(health).sort()).toEqual(['activeSessions', 'ok', 'status', 'uptimeSec']);
    expect(health.activeSessions).toBe(1);

    await client.close();
    await server.stop();

    // Dead-peer detection: silent server completes hello_ack but never replies pong to client ping frames
    const silentCert = await generateSelfSignedTlsCert({ commonName: 'silent-peer.local' });
    const silentHttps = https.createServer({
      cert: silentCert.certPem,
      key: silentCert.keyPem,
    });
    const silentWss = new WebSocketServer({
      server: silentHttps,
      path: '/tunnel',
      autoPong: false,
    });
    const silentSockets = new Set<WebSocket>();
    let pingFramesReceived = 0;

    silentWss.on('connection', (ws) => {
      silentSockets.add(ws);
      ws.on('error', () => {
        // expected on client terminate
      });
      ws.once('close', () => silentSockets.delete(ws));
      ws.on('ping', () => {
        pingFramesReceived += 1;
        // Intentionally silent: never send pong
      });
      ws.on('message', (raw) => {
        const parsed = JSON.parse(decodeWsFrameUtf8(raw)) as { type?: string; sessionId?: string };
        if (parsed.type === 'hello' && parsed.sessionId) {
          ws.send(
            JSON.stringify({
              type: 'hello_ack',
              sessionId: parsed.sessionId,
              serverTime: new Date().toISOString(),
            }),
          );
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      silentHttps.once('error', reject);
      silentHttps.listen(0, '127.0.0.1', () => resolve());
    });

    try {
      const addr = silentHttps.address();
      if (!addr || typeof addr === 'string') {
        throw new Error('Failed to bind silent peer test server');
      }

      const deadPeerClient = new TunnelClient({
        endpointUrl: `wss://127.0.0.1:${addr.port}/tunnel`,
        pinnedCertSha256: silentCert.fingerprintSha256,
        token: 'silent-peer-token-123456',
        sessionId: 'silent-peer-session',
        heartbeatIntervalMs: 25,
        heartbeatTimeoutMs: 80,
        autoReconnect: false,
      });
      activeClients.push(deadPeerClient);
      await deadPeerClient.connect();
      expect(deadPeerClient.isConnected()).toBe(true);

      // Client must detect missing pong and forcibly terminate socket promptly
      const terminateDeadline = Date.now() + 2_000;
      while (Date.now() < terminateDeadline && deadPeerClient.isConnected()) {
        await new Promise((r) => setTimeout(r, 15));
      }

      expect(pingFramesReceived).toBeGreaterThanOrEqual(1);
      expect(deadPeerClient.isConnected()).toBe(false);
      expect(deadPeerClient.getConnectionMetrics()).toEqual({
        connected: false,
        reconnectCount: 0,
        lastPingMs: null,
        reconnecting: false,
      });

      const serverCloseDeadline = Date.now() + 1_000;
      while (Date.now() < serverCloseDeadline && silentSockets.size > 0) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(silentSockets.size).toBe(0);
    } finally {
      for (const s of silentSockets) s.terminate();
      await new Promise<void>((resolve) => silentWss.close(() => resolve()));
      silentHttps.closeAllConnections();
      await new Promise<void>((resolve) => silentHttps.close(() => resolve()));
    }
  });

  it('auto-reconnects with exponential backoff when TunnelServer restarts with the SAME pinned cert and resumes RPCs', async () => {
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'alpha-repo',
      readOnly: false,
    });
    const bridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
    });

    const cert = await generateSelfSignedTlsCert({ commonName: 'same-cert-reconnect.local' });
    const token = 'same-cert-reconnect-token-123456';

    const server1 = new TunnelServer({
      host: '127.0.0.1',
      port: 0,
      token,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(server1);
    const info1 = await server1.start();
    const boundPort = info1.port;

    const reconnectingEvents: Array<{ attempt: number; delayMs: number; reason: string }> = [];
    const reconnectedAttempts: number[] = [];
    const failedReasons: string[] = [];

    let resolveReconnected!: () => void;
    const reconnectedPromise = new Promise<void>((resolve) => {
      resolveReconnected = resolve;
    });

    const client = new TunnelClient({
      endpointUrl: info1.endpointUrl,
      pinnedCertSha256: cert.fingerprintSha256,
      token,
      sessionId: 'resilient-reconnect-session',
      bridge,
      heartbeatIntervalMs: 40,
      heartbeatTimeoutMs: 250,
      autoReconnect: true,
      reconnectBaseDelayMs: 30,
      reconnectMaxDelayMs: 120,
      maxReconnectAttempts: 10,
      onReconnecting: (attempt, delayMs, reason) => {
        reconnectingEvents.push({ attempt, delayMs, reason });
      },
      onReconnected: (attempt) => {
        reconnectedAttempts.push(attempt);
        resolveReconnected();
      },
      onReconnectFailed: (reason) => {
        failedReasons.push(reason);
      },
    });
    activeClients.push(client);

    await client.connect();
    expect(client.getConnectionMetrics().reconnectCount).toBe(0);

    const beforeRead = await server1.readProjectFile(
      'alpha-repo',
      'src/hello.ts',
      'resilient-reconnect-session',
    );
    expect(Buffer.from(beforeRead.contentBase64, 'base64').toString('utf8')).toContain(
      'hello claudedeck',
    );

    // Stop server1 and let at least one backoff cycle start before restarting on the same port with the SAME cert/key
    await server1.stop();
    const waitFirstRetry = Date.now() + 1_500;
    while (Date.now() < waitFirstRetry && reconnectingEvents.length < 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(reconnectingEvents.length).toBeGreaterThanOrEqual(1);
    expect(reconnectingEvents[0]?.attempt).toBe(1);
    expect(reconnectingEvents[0]?.delayMs).toBe(30);

    // Let attempt 1 fail while server is down so attempt 2 proves exponential backoff (60ms)
    const waitSecondRetry = Date.now() + 1_500;
    while (Date.now() < waitSecondRetry && reconnectingEvents.length < 2) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(reconnectingEvents.length).toBeGreaterThanOrEqual(2);
    expect(reconnectingEvents[1]?.attempt).toBe(2);
    expect(reconnectingEvents[1]?.delayMs).toBe(60);

    const server2 = new TunnelServer({
      host: '127.0.0.1',
      port: boundPort,
      token,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(server2);
    await server2.start();

    await Promise.race([
      reconnectedPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Timed out waiting for TunnelClient auto-reconnect')), 3_000),
      ),
    ]);

    expect(failedReasons).toEqual([]);
    expect(reconnectedAttempts).toHaveLength(1);
    expect(client.isConnected()).toBe(true);
    const metrics = client.getConnectionMetrics();
    expect(metrics.connected).toBe(true);
    expect(metrics.reconnectCount).toBe(1);
    expect(metrics.reconnecting).toBe(false);

    // Bidirectional RPCs succeed cleanly after automatic reconnect
    expect((await client.ping()).pong).toBe(true);
    await server2.waitForClient(2_000, 'resilient-reconnect-session');
    const afterRead = await server2.readProjectFile(
      'alpha-repo',
      'src/hello.ts',
      'resilient-reconnect-session',
    );
    expect(Buffer.from(afterRead.contentBase64, 'base64').toString('utf8')).toContain(
      'hello claudedeck',
    );
  });

  it('fails closed permanently on TLS pin mismatch or 401 auth rejection during reconnect (Hard Invariant #4)', async () => {
    const certA = await generateSelfSignedTlsCert({ commonName: 'legit-server.local' });
    const certB = await generateSelfSignedTlsCert({ commonName: 'rogue-mitm-server.local' });
    expect(certA.fingerprintSha256).not.toBe(certB.fingerprintSha256);

    const token = 'pin-fail-closed-token-123456';
    const legitServer = new TunnelServer({
      host: '127.0.0.1',
      port: 0,
      token,
      certPem: certA.certPem,
      keyPem: certA.keyPem,
    });
    activeServers.push(legitServer);
    const info = await legitServer.start();
    const boundPort = info.port;

    let reconnectingCount = 0;
    let reconnectedCount = 0;
    const failedReasons: string[] = [];
    let resolveFailed!: (reason: string) => void;
    const failedPromise = new Promise<string>((resolve) => {
      resolveFailed = resolve;
    });

    const client = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: certA.fingerprintSha256,
      token,
      sessionId: 'pin-guard-reconnect-session',
      autoReconnect: true,
      reconnectBaseDelayMs: 25,
      reconnectMaxDelayMs: 100,
      maxReconnectAttempts: 8,
      onReconnecting: () => {
        reconnectingCount += 1;
      },
      onReconnected: () => {
        reconnectedCount += 1;
      },
      onReconnectFailed: (reason) => {
        failedReasons.push(reason);
        resolveFailed(reason);
      },
    });
    activeClients.push(client);
    await client.connect();
    expect(client.isConnected()).toBe(true);

    // Stop legit server and start a rogue server with a DIFFERENT TLS cert on the exact same port
    await legitServer.stop();
    let rogueUpgradeReached = 0;
    const rogueServer = new TunnelServer({
      host: '127.0.0.1',
      port: boundPort,
      token,
      certPem: certB.certPem,
      keyPem: certB.keyPem,
      onUpgradeAttempt: () => {
        rogueUpgradeReached += 1;
      },
    });
    activeServers.push(rogueServer);
    await rogueServer.start();

    const failReason = await Promise.race([
      failedPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Timed out waiting for TLS pin mismatch abort')), 3_000),
      ),
    ]);

    expect(failReason).toMatch(/pin mismatch/i);
    // Crucial Hard Invariant #4: Bearer token / HTTP Upgrade MUST NEVER reach the rogue server!
    expect(rogueUpgradeReached).toBe(0);
    expect(reconnectedCount).toBe(0);
    expect(client.isConnected()).toBe(false);
    expect(client.getConnectionMetrics()).toEqual({
      connected: false,
      reconnectCount: 0,
      lastPingMs: null,
      reconnecting: false,
    });

    // Confirm no further retry loop runs after fail-closed abort
    const attemptsAtAbort = reconnectingCount;
    await new Promise((r) => setTimeout(r, 180));
    expect(reconnectingCount).toBe(attemptsAtAbort);
    expect(failedReasons).toHaveLength(1);
    expect(rogueUpgradeReached).toBe(0);
    expect(client.isConnected()).toBe(false);

    await rogueServer.stop();
    await client.close();

    // Also prove 401 auth rejection on reconnect aborts fail-closed without retrying
    const authServer1 = new TunnelServer({
      host: '127.0.0.1',
      port: 0,
      token: 'initial-valid-token-123456',
      certPem: certA.certPem,
      keyPem: certA.keyPem,
    });
    activeServers.push(authServer1);
    const authInfo = await authServer1.start();

    let authFailedReason = '';
    let resolveAuthFailed!: () => void;
    const authFailedPromise = new Promise<void>((resolve) => {
      resolveAuthFailed = resolve;
    });
    let authReconnectingCount = 0;

    const authClient = new TunnelClient({
      endpointUrl: authInfo.endpointUrl,
      pinnedCertSha256: certA.fingerprintSha256,
      token: 'initial-valid-token-123456',
      sessionId: 'auth-guard-reconnect-session',
      autoReconnect: true,
      reconnectBaseDelayMs: 25,
      reconnectMaxDelayMs: 100,
      maxReconnectAttempts: 8,
      onReconnecting: () => {
        authReconnectingCount += 1;
      },
      onReconnectFailed: (reason) => {
        authFailedReason = reason;
        resolveAuthFailed();
      },
    });
    activeClients.push(authClient);
    await authClient.connect();

    await authServer1.stop();
    let rotatedUpgradeAttempts = 0;
    const authServer2 = new TunnelServer({
      host: '127.0.0.1',
      port: authInfo.port,
      token: 'rotated-different-token-999999',
      certPem: certA.certPem,
      keyPem: certA.keyPem,
      onUpgradeAttempt: () => {
        rotatedUpgradeAttempts += 1;
      },
    });
    activeServers.push(authServer2);
    await authServer2.start();

    await Promise.race([
      authFailedPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Timed out waiting for 401 reconnect abort')), 3_000),
      ),
    ]);

    expect(authFailedReason).toMatch(/401|authentication rejected/i);
    expect(authClient.isConnected()).toBe(false);
    expect(authClient.getConnectionMetrics().reconnecting).toBe(false);

    const authAttemptsAtAbort = authReconnectingCount;
    await new Promise((r) => setTimeout(r, 180));
    expect(authReconnectingCount).toBe(authAttemptsAtAbort);
    expect(rotatedUpgradeAttempts).toBe(1);
  });

  it('cancels pending reconnect backoff cleanly on close() and stays disconnected after server restarts', async () => {
    const cert = await generateSelfSignedTlsCert({ commonName: 'close-during-backoff.local' });
    const token = 'close-during-backoff-token-123456';

    const server1 = new TunnelServer({
      host: '127.0.0.1',
      port: 0,
      token,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(server1);
    const info1 = await server1.start();
    const boundPort = info1.port;

    let resolveReconnecting!: () => void;
    const reconnectingPromise = new Promise<void>((resolve) => {
      resolveReconnecting = resolve;
    });
    let reconnectedCount = 0;
    let failedCount = 0;

    const client = new TunnelClient({
      endpointUrl: info1.endpointUrl,
      pinnedCertSha256: cert.fingerprintSha256,
      token,
      sessionId: 'cancel-backoff-session',
      heartbeatIntervalMs: 50,
      heartbeatTimeoutMs: 250,
      autoReconnect: true,
      reconnectBaseDelayMs: 120,
      reconnectMaxDelayMs: 500,
      maxReconnectAttempts: 10,
      onReconnecting: () => {
        resolveReconnecting();
      },
      onReconnected: () => {
        reconnectedCount += 1;
      },
      onReconnectFailed: () => {
        failedCount += 1;
      },
    });
    activeClients.push(client);

    await client.connect();
    await server1.stop();

    await Promise.race([
      reconnectingPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Timed out waiting for onReconnecting')), 2_000),
      ),
    ]);

    expect(client.getConnectionMetrics().reconnecting).toBe(true);

    // Close client during backoff window
    await client.close();
    expect(client.isConnected()).toBe(false);
    expect(client.getConnectionMetrics().reconnecting).toBe(false);

    // Restart server on the exact same port & cert; client MUST remain closed and never reconnect
    const server2 = new TunnelServer({
      host: '127.0.0.1',
      port: boundPort,
      token,
      certPem: cert.certPem,
      keyPem: cert.keyPem,
    });
    activeServers.push(server2);
    await server2.start();

    await new Promise((r) => setTimeout(r, 260));
    expect(client.isConnected()).toBe(false);
    expect(client.getConnectionMetrics()).toEqual({
      connected: false,
      reconnectCount: 0,
      lastPingMs: null,
      reconnecting: false,
    });
    expect(reconnectedCount).toBe(0);
    expect(failedCount).toBe(0);
    expect(server2.isClientConnected()).toBe(false);
  });

  it('accepts zh_CN.UTF-8 on JailedProjectBridge ONLY with localeMode zh_CN while keeping host exec env en_US.UTF-8', async () => {
    const rwMount = validateAuthorizedMount(
      {
        hostPath: rwProjectDir,
        guestAlias: 'zh-repo',
        readOnly: false,
      },
      [],
      { homeDir: '/tmp/claudedeck-nonexistent-home-zh' },
    );

    // Fail-closed: zh_CN.UTF-8 rejected when localeMode is omitted or en_US
    expect(
      () =>
        new JailedProjectBridge({
          authorizedMounts: [rwMount],
          scratchToolDir,
          alignedTz: 'America/Los_Angeles',
          alignedLocale: 'zh_CN.UTF-8',
          hostHomeDir: '/tmp/claudedeck-nonexistent-home-zh',
        }),
    ).toThrow(MountSecurityError);

    expect(
      () =>
        new JailedProjectBridge({
          authorizedMounts: [rwMount],
          scratchToolDir,
          alignedTz: 'America/Los_Angeles',
          alignedLocale: 'zh_CN.UTF-8',
          localeMode: 'en_US',
          hostHomeDir: '/tmp/claudedeck-nonexistent-home-zh',
        }),
    ).toThrow(MountSecurityError);

    // Mismatched en_US.UTF-8 rejected when localeMode is explicitly zh_CN
    expect(
      () =>
        new JailedProjectBridge({
          authorizedMounts: [rwMount],
          scratchToolDir,
          alignedTz: 'America/Los_Angeles',
          alignedLocale: 'en_US.UTF-8',
          localeMode: 'zh_CN',
          hostHomeDir: '/tmp/claudedeck-nonexistent-home-zh',
        }),
    ).toThrow(MountSecurityError);

    // Explicit localeMode: 'zh_CN' with alignedLocale: 'zh_CN.UTF-8' constructs cleanly
    const zhBridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
      allowExec: true,
      allowedCommands: ['node'],
      alignedTz: 'America/Los_Angeles',
      alignedLocale: 'zh_CN.UTF-8',
      localeMode: 'zh_CN',
      hostHomeDir: '/tmp/claudedeck-nonexistent-home-zh',
    });

    await fs.promises.writeFile(
      path.join(rwProjectDir, '_probe_locale.cjs'),
      'console.log(JSON.stringify({ TZ: process.env.TZ, LANG: process.env.LANG, LC_ALL: process.env.LC_ALL }));\n',
      'utf8',
    );
    const execRes = await zhBridge.execInProject('zh-repo', 'node', ['_probe_locale.cjs']);
    expect(execRes.exitCode).toBe(0);
    const parsed = JSON.parse(execRes.stdout.trim()) as {
      TZ: string;
      LANG: string;
      LC_ALL: string;
    };
    expect(parsed.TZ).toBe('America/Los_Angeles');
    // Host-side exec tool environment stays clean English UTF-8
    expect(parsed.LANG).toBe('en_US.UTF-8');
    expect(parsed.LC_ALL).toBe('en_US.UTF-8');
  });

  it('treats HTTP 429 during reconnect as retryable with backoff and invokes onReconnectExhausted when maxReconnectAttempts are exhausted', async () => {
    const cert = await generateSelfSignedTlsCert({ commonName: 'rate-limit-reconnect.local' });
    const token = 'rate-limit-reconnect-token-123456';

    // Build custom TLS WSS server that returns 429 on the first 2 reconnect attempts, then succeeds on attempt 3
    let allowUpgrade = true;
    let remaining429s = 0;
    const activeWssSockets = new Set<WebSocket>();

    const httpsSrv = https.createServer({
      cert: cert.certPem,
      key: cert.keyPem,
    });
    const wss = new WebSocketServer({ noServer: true });
    httpsSrv.on('upgrade', (req, socket, head) => {
      socket.on('error', () => socket.destroy());
      if (!allowUpgrade || remaining429s > 0) {
        if (remaining429s > 0) {
          remaining429s -= 1;
        }
        socket.write(
          'HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nToo Many Requests\r\n',
        );
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit('connection', ws, req);
      });
    });

    wss.on('connection', (ws) => {
      activeWssSockets.add(ws);
      ws.on('error', () => ws.terminate());
      ws.once('close', () => activeWssSockets.delete(ws));
      ws.on('message', (raw) => {
        const parsed = JSON.parse(decodeWsFrameUtf8(raw)) as { type?: string; sessionId?: string };
        if (parsed.type === 'hello' && parsed.sessionId) {
          ws.send(
            JSON.stringify({
              type: 'hello_ack',
              sessionId: parsed.sessionId,
              serverTime: new Date().toISOString(),
            }),
          );
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      httpsSrv.once('error', reject);
      httpsSrv.listen(0, '127.0.0.1', () => resolve());
    });

    try {
      const addr = httpsSrv.address() as net.AddressInfo;
      const endpointUrl = `wss://127.0.0.1:${addr.port}/tunnel`;

      // 1. Recoverable 429 rate limiting during reconnect retries with backoff and reconnects!
      const reconnectingAttempts: number[] = [];
      const failedCalls: string[] = [];
      const exhaustedErrors: Error[] = [];
      let reconnectedAttempt = 0;
      let resolveReconnected!: () => void;
      const reconnectedPromise = new Promise<void>((resolve) => {
        resolveReconnected = resolve;
      });

      const client = new TunnelClient({
        endpointUrl,
        pinnedCertSha256: cert.fingerprintSha256,
        token,
        sessionId: 'retryable-429-session',
        autoReconnect: true,
        reconnectBaseDelayMs: 20,
        reconnectMaxDelayMs: 80,
        maxReconnectAttempts: 5,
        onReconnecting: (attempt) => {
          reconnectingAttempts.push(attempt);
        },
        onReconnected: (attempt) => {
          reconnectedAttempt = attempt;
          resolveReconnected();
        },
        onReconnectFailed: (reason) => {
          failedCalls.push(reason);
        },
        onReconnectExhausted: (err) => {
          exhaustedErrors.push(err);
        },
      });
      activeClients.push(client);

      await client.connect();
      expect(client.isConnected()).toBe(true);

      // Trigger 2 transient 429 responses followed by normal upgrade acceptance, then drop active socket
      remaining429s = 2;
      for (const s of activeWssSockets) {
        s.terminate();
      }

      await Promise.race([
        reconnectedPromise,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('Timed out waiting for 429 backoff reconnect')), 3_000),
        ),
      ]);

      expect(reconnectedAttempt).toBe(3);
      expect(reconnectingAttempts).toEqual([1, 2, 3]);
      expect(failedCalls).toEqual([]);
      expect(exhaustedErrors).toEqual([]);
      expect(client.isConnected()).toBe(true);
      await client.close();

      // 2. Persistent 429 exhausting maxReconnectAttempts invokes onReconnectExhausted(err)
      let resolveExhausted!: (err: Error) => void;
      const exhaustedPromise = new Promise<Error>((resolve) => {
        resolveExhausted = resolve;
      });
      const exhaustedFailedReasons: string[] = [];

      allowUpgrade = true;
      remaining429s = 0;
      const client2 = new TunnelClient({
        endpointUrl,
        pinnedCertSha256: cert.fingerprintSha256,
        token,
        sessionId: 'exhausted-429-session',
        autoReconnect: true,
        reconnectBaseDelayMs: 15,
        reconnectMaxDelayMs: 40,
        maxReconnectAttempts: 2,
        onReconnectFailed: (reason) => {
          exhaustedFailedReasons.push(reason);
        },
        onReconnectExhausted: (err) => {
          resolveExhausted(err);
        },
      });
      activeClients.push(client2);

      await client2.connect();
      allowUpgrade = false;
      for (const s of activeWssSockets) {
        s.terminate();
      }

      const exhaustedErr = await Promise.race([
        exhaustedPromise,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('Timed out waiting for onReconnectExhausted')), 3_000),
        ),
      ]);

      expect(exhaustedErr).toBeInstanceOf(Error);
      expect(exhaustedErr.message).toMatch(/Reconnect aborted after 2 attempts.*429/i);
      expect(exhaustedFailedReasons).toHaveLength(1);
      expect(client2.isConnected()).toBe(false);
      expect(client2.getConnectionMetrics().reconnecting).toBe(false);
    } finally {
      for (const s of activeWssSockets) s.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      httpsSrv.closeAllConnections();
      await new Promise<void>((resolve) => httpsSrv.close(() => resolve()));
    }
  });

  it('rejects Windows drive-letter, UNC, backslash, and symlink-escaping backslash paths in execInProject and writes node.cmd shim on win32 without symlink()', async () => {
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'win-jail-repo',
      readOnly: false,
    });

    await fs.promises.symlink(
      outsideSecretDir,
      path.join(rwProjectDir, 'escaped-dir-link'),
    );

    const bridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
      allowExec: true,
      allowedCommands: ['node'],
    });

    const forbiddenCwds = [
      'C:\\Users\\alice\\.ssh',
      'C:/Users/alice/.ssh',
      '\\\\server\\share\\secret',
      '\\Windows\\System32',
      '..\\outside-secrets',
      'src\\nested',
    ];
    for (const badCwd of forbiddenCwds) {
      await expect(
        bridge.execInProject('win-jail-repo', 'node', ['--version'], {
          relativeCwd: badCwd,
        }),
      ).rejects.toBeInstanceOf(MountSecurityError);
    }

    const forbiddenArgsList: string[][] = [
      ['C:\\Users\\alice\\.ssh\\id_rsa'],
      ['C:/Users/alice/.ssh/id_rsa'],
      ['d:secret.txt'],
      ['--require=C:\\Users\\alice\\.ssh\\id_rsa'],
      ['--env=KEY=C:\\Users\\alice\\.ssh\\id_rsa'],
      ['-IC:\\Users\\alice'],
      ['\\\\server\\share\\secret'],
      ['--config=\\\\server\\share\\secret'],
      ['..\\secret'],
      ['src\\..\\secret'],
      ['\\Windows\\System32'],
      ['--dir=\\Windows\\System32'],
      ['escaped-dir-link\\id_ed25519'],
      ['--require=escaped-dir-link\\id_ed25519'],
    ];
    for (const badArgs of forbiddenArgsList) {
      await expect(
        bridge.execInProject('win-jail-repo', 'node', badArgs),
      ).rejects.toBeInstanceOf(MountSecurityError);
    }

    // Verify win32 mode writes scratchBin/node.cmd without calling fs.promises.symlink (avoids Windows EPERM)
    const winScratchBin = path.join(scratchToolDir, 'win32-bin');
    await fs.promises.mkdir(winScratchBin, { recursive: true });
    const symlinkSpy = vi.spyOn(fs.promises, 'symlink');
    try {
      const sysShim = await ensureScratchNodeShim({
        scratchBin: winScratchBin,
        command: 'node',
        allowedCommands: new Set(['node', 'npm']),
        hostHomeRaw: 'C:\\Users\\alice',
        osHomeDir: 'C:\\Users\\alice',
        hostUsername: 'alice',
        execPath: 'C:\\Program Files\\nodejs\\node.exe',
        platform: 'win32',
      });
      expect(symlinkSpy).not.toHaveBeenCalled();
      expect(sysShim.executableToSpawn).toBe('C:\\Program Files\\nodejs\\node.exe');
      expect(sysShim.extraPathDirs).toEqual(['C:\\Program Files\\nodejs', winScratchBin]);

      const cmdShimPath = path.join(winScratchBin, 'node.cmd');
      expect(await fs.promises.readFile(cmdShimPath, 'utf8')).toBe(
        '@"C:\\Program Files\\nodejs\\node.exe" %*\r\n',
      );

      // When node.exe lives under user's HOME on Windows, PATH omits the leaking dir while executableToSpawn still resolves
      const userHomeShim = await ensureScratchNodeShim({
        scratchBin: winScratchBin,
        command: 'node',
        allowedCommands: new Set(['node']),
        hostHomeRaw: 'C:\\Users\\alice',
        osHomeDir: 'C:\\Users\\alice',
        hostUsername: 'alice',
        execPath: 'C:\\Users\\alice\\AppData\\Local\\fnm\\node.exe',
        platform: 'win32',
      });
      expect(symlinkSpy).not.toHaveBeenCalled();
      expect(userHomeShim.executableToSpawn).toBe(
        'C:\\Users\\alice\\AppData\\Local\\fnm\\node.exe',
      );
      expect(userHomeShim.extraPathDirs).toEqual([winScratchBin]);
      expect(await fs.promises.readFile(cmdShimPath, 'utf8')).toBe(
        '@"C:\\Users\\alice\\AppData\\Local\\fnm\\node.exe" %*\r\n',
      );
    } finally {
      symlinkSpy.mockRestore();
    }
  });

  it('validates targetDir once in listDirectory, preserves symlink-escape omission and in-jail symlink accuracy, and avoids per-entry realpathSync calls', async () => {
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'listdir-repo',
      readOnly: false,
    });

    const bulkDir = path.join(rwProjectDir, 'bulk');
    await fs.promises.mkdir(path.join(bulkDir, 'subdir'), { recursive: true });

    for (let i = 0; i < 25; i += 1) {
      const padded = String(i).padStart(2, '0');
      await fs.promises.writeFile(
        path.join(bulkDir, `file-${padded}.txt`),
        `payload-${padded}\n`,
        'utf8',
      );
    }

    // Valid in-jail symlinks (file and directory)
    await fs.promises.symlink(
      path.join(rwProjectDir, 'src', 'hello.ts'),
      path.join(bulkDir, 'valid-file-link'),
    );
    await fs.promises.symlink(
      path.join(rwProjectDir, 'src'),
      path.join(bulkDir, 'valid-dir-link'),
    );

    // Escaping and broken symlinks that MUST be omitted
    await fs.promises.symlink(
      path.join(outsideSecretDir, 'id_ed25519'),
      path.join(bulkDir, 'escaped-secret-link'),
    );
    await fs.promises.symlink(outsideSecretDir, path.join(bulkDir, 'escaped-dir-link'));
    await fs.promises.symlink(
      path.join(outsideSecretDir, 'missing.txt'),
      path.join(bulkDir, 'broken-outside-link'),
    );
    await fs.promises.symlink(
      path.join(rwProjectDir, 'src', 'missing-inside.ts'),
      path.join(bulkDir, 'broken-inside-link'),
    );

    const bridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
    });

    const realpathNativeSpy = vi.spyOn(fs.realpathSync, 'native');
    let entries;
    try {
      entries = await bridge.listDirectory('listdir-repo', 'bulk');
    } finally {
      const callCount = realpathNativeSpy.mock.calls.length;
      realpathNativeSpy.mockRestore();
      // 2 calls in assertPinnedMountRootIntact + 1 for targetDir + 6 for the 6 symlinks = 9 (NOT 25+ per regular entry!)
      expect(callCount).toBeLessThanOrEqual(10);
    }

    const names = entries.map((e) => e.name);
    expect(names).not.toContain('escaped-secret-link');
    expect(names).not.toContain('escaped-dir-link');
    expect(names).not.toContain('broken-outside-link');
    expect(names).not.toContain('broken-inside-link');
    expect(names).toContain('subdir');
    expect(names).toContain('valid-file-link');
    expect(names).toContain('valid-dir-link');
    expect(entries).toHaveLength(28); // 25 regular files + subdir + valid-file-link + valid-dir-link

    const expectedHelloSize = (await fs.promises.stat(path.join(rwProjectDir, 'src', 'hello.ts'))).size;
    expect(entries.find((e) => e.name === 'valid-file-link')).toEqual({
      name: 'valid-file-link',
      kind: 'file',
      size: expectedHelloSize,
    });
    expect(entries.find((e) => e.name === 'valid-dir-link')).toEqual({
      name: 'valid-dir-link',
      kind: 'dir',
      size: 0,
    });
    expect(entries.find((e) => e.name === 'subdir')).toEqual({
      name: 'subdir',
      kind: 'dir',
      size: 0,
    });
    expect(entries.find((e) => e.name === 'file-00.txt')).toEqual({
      name: 'file-00.txt',
      kind: 'file',
      size: Buffer.byteLength('payload-00\n', 'utf8'),
    });
  });

  it('enforces TunnelServer allowedPaths on HTTP upgrade, accepting / and /tunnel by default and rejecting unexpected paths with 404 Not Found', async () => {
    const token = 'allowed-paths-token-12345678';
    const server = new TunnelServer({ token });
    activeServers.push(server);
    const info = await server.start();

    // 1. Default /tunnel endpoint succeeds
    const tunnelClient = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'path-tunnel-session',
    });
    activeClients.push(tunnelClient);
    await tunnelClient.connect();
    expect((await tunnelClient.ping()).pong).toBe(true);

    // 2. Default / root endpoint also succeeds
    const rootUrl = `wss://127.0.0.1:${info.port}/`;
    const rootClient = new TunnelClient({
      endpointUrl: rootUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'path-root-session',
    });
    activeClients.push(rootClient);
    await rootClient.connect();
    expect((await rootClient.ping()).pong).toBe(true);

    // 3. Unexpected paths (/admin, /evil) are rejected with HTTP 404 Not Found
    for (const badPath of ['/admin', '/evil', '/tunnel/nested']) {
      const badClient = new TunnelClient({
        endpointUrl: `wss://127.0.0.1:${info.port}${badPath}`,
        pinnedCertSha256: info.fingerprintSha256,
        token,
        sessionId: `bad-path-${badPath}`,
      });
      activeClients.push(badClient);
      await expect(badClient.connect()).rejects.toThrow(/404/);
    }

    // Verify raw HTTP/1.1 404 Not Found wire response on unexpected upgrade path
    const rawResponse = await new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = [];
      const sock = tls.connect(
        {
          host: '127.0.0.1',
          port: info.port,
          rejectUnauthorized: false,
        },
        () => {
          sock.write(
            [
              'GET /evil HTTP/1.1',
              `Host: 127.0.0.1:${info.port}`,
              'Upgrade: websocket',
              'Connection: Upgrade',
              `Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}`,
              'Sec-WebSocket-Version: 13',
              `Authorization: Bearer ${token}`,
              '',
              '',
            ].join('\r\n'),
          );
        },
      );
      sock.on('data', (chunk: Buffer) => chunks.push(chunk));
      sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      sock.on('close', () => resolve(Buffer.concat(chunks).toString('utf8')));
      sock.on('error', reject);
    });
    expect(rawResponse).toContain('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');

    // 4. Custom allowedPaths restricts upgrades strictly to configured path(s)
    const customServer = new TunnelServer({
      token,
      allowedPaths: ['/custom-ws'],
    });
    activeServers.push(customServer);
    const customInfo = await customServer.start();

    const rejectedDefaultTunnel = new TunnelClient({
      endpointUrl: customInfo.endpointUrl, // /tunnel
      pinnedCertSha256: customInfo.fingerprintSha256,
      token,
      sessionId: 'rejected-default-tunnel',
    });
    activeClients.push(rejectedDefaultTunnel);
    await expect(rejectedDefaultTunnel.connect()).rejects.toThrow(/404/);

    const acceptedCustomClient = new TunnelClient({
      endpointUrl: `wss://127.0.0.1:${customInfo.port}/custom-ws`,
      pinnedCertSha256: customInfo.fingerprintSha256,
      token,
      sessionId: 'accepted-custom-tunnel',
    });
    activeClients.push(acceptedCustomClient);
    await acceptedCustomClient.connect();
    expect((await acceptedCustomClient.ping()).pong).toBe(true);
  });

  it('bounds TunnelClient inbound RPC concurrency (maxConcurrentRpc, maxConcurrentExec, maxQueuedRpc) and replies BUSY on queue overflow', async () => {
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'sem-repo',
      readOnly: false,
    });
    const bridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
      allowExec: true,
      allowedCommands: ['node'],
    });

    let activeReads = 0;
    let peakReads = 0;
    let releaseReads!: () => void;
    const readGate = new Promise<void>((resolve) => {
      releaseReads = resolve;
    });

    let activeExecs = 0;
    let peakExecs = 0;
    let releaseExecs!: () => void;
    const execGate = new Promise<void>((resolve) => {
      releaseExecs = resolve;
    });

    vi.spyOn(bridge, 'readFile').mockImplementation(async () => {
      activeReads += 1;
      peakReads = Math.max(peakReads, activeReads);
      await readGate;
      activeReads -= 1;
      return { contentBase64: Buffer.from('ok').toString('base64'), size: 2 };
    });

    vi.spyOn(bridge, 'execInProject').mockImplementation(async () => {
      activeExecs += 1;
      peakExecs = Math.max(peakExecs, activeExecs);
      await execGate;
      activeExecs -= 1;
      return { exitCode: 0, stdout: 'done', stderr: '' };
    });

    const token = 'inbound-semaphore-token-123456';
    const server = new TunnelServer({ token });
    activeServers.push(server);
    const info = await server.start();

    const client = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'sem-session',
      bridge,
      maxConcurrentRpc: 4,
      maxConcurrentExec: 2,
      maxQueuedRpc: 3,
    });
    activeClients.push(client);
    await client.connect();

    // Launch 3 exec calls: only 2 may run concurrently, 1 enters queue (exec slot cap = 2),
    // while 2 general RPC slots remain free for fast pingClient/readFile calls!
    const execPromises = [
      server.execInProject('sem-repo', 'node', ['--version'], undefined, 'sem-session'),
      server.execInProject('sem-repo', 'node', ['--version'], undefined, 'sem-session'),
      server.execInProject('sem-repo', 'node', ['--version'], undefined, 'sem-session'),
    ];

    const execWaitDeadline = Date.now() + 2_000;
    while (Date.now() < execWaitDeadline && activeExecs < 2) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(activeExecs).toBe(2);
    expect(peakExecs).toBe(2);

    // Non-exec pingClient still completes immediately even while 3rd exec is queued!
    expect((await server.pingClient('sem-session')).pong).toBe(true);

    // Fill remaining 2 concurrent RPC slots + 2 remaining queue slots (queue already has 1 queued exec -> 1 + 2 = 3 = maxQueuedRpc)
    const readPromises = [
      server.readProjectFile('sem-repo', 'src/hello.ts', 'sem-session'),
      server.readProjectFile('sem-repo', 'src/hello.ts', 'sem-session'),
      server.readProjectFile('sem-repo', 'src/hello.ts', 'sem-session'),
      server.readProjectFile('sem-repo', 'src/hello.ts', 'sem-session'),
    ];

    const readWaitDeadline = Date.now() + 2_000;
    while (Date.now() < readWaitDeadline && activeReads < 2) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(activeReads).toBe(2);
    expect(activeReads + activeExecs).toBe(4); // maxConcurrentRpc = 4

    // Next request exceeds maxQueuedRpc (3) and immediately rejects with TunnelRpcError('BUSY', ...)
    await expect(
      server.readProjectFile('sem-repo', 'src/hello.ts', 'sem-session'),
    ).rejects.toMatchObject({
      name: 'TunnelRpcError',
      code: 'BUSY',
      message: 'Too many concurrent tunnel RPC requests',
    });

    releaseReads();
    releaseExecs();

    const [execResults, readResults] = await Promise.all([
      Promise.all(execPromises),
      Promise.all(readPromises),
    ]);
    expect(execResults).toHaveLength(3);
    expect(readResults).toHaveLength(4);
    expect(peakExecs).toBeLessThanOrEqual(2);
    expect(peakReads).toBeLessThanOrEqual(4);
  });

  it('enforces TunnelServer HEAD /healthz, non-loopback 16-char token, maxSessions, pre-hello timeout, superseded pendingRpc rejection, and IPv6 /64 lockout eviction', async () => {
    // 1. Non-loopback host rejects <16-char token while loopback permits >=8-char fixture tokens
    expect(() => new TunnelServer({ host: '0.0.0.0', token: 'short12345' })).toThrow(
      TunnelAuthError,
    );
    expect(() => new TunnelServer({ host: '::', token: '123456789012345' })).toThrow(/16 characters/);
    expect(() => new TunnelServer({ host: '127.0.0.1', token: 'short123' })).not.toThrow();
    expect(() => new TunnelServer({ host: '::1', token: 'short123' })).not.toThrow();
    expect(() => new TunnelServer({ host: 'localhost', token: 'short123' })).not.toThrow();

    // 2. IPv6 /64 normalization and IPv4-mapped IPv6 preservation
    expect(normalizeClientAuthIp('2001:db8:abcd:1234::1')).toBe('2001:0db8:abcd:1234::/64');
    expect(normalizeClientAuthIp('2001:0DB8:ABCD:1234:ffff:eeee:dddd:cccc')).toBe(
      '2001:0db8:abcd:1234::/64',
    );
    expect(normalizeClientAuthIp('[fe80::abcd%en0]')).toBe('fe80:0000:0000:0000::/64');
    expect(normalizeClientAuthIp('::ffff:203.0.113.9')).toBe('203.0.113.9');
    expect(normalizeClientAuthIp('203.0.113.9')).toBe('203.0.113.9');

    // Verify failedAuthByIp evicts unlocked entries before active lockouts (blockedUntil > now)
    const rateServer = new TunnelServer({
      token: 'strong-server-token-1234567890',
      maxFailedAuthAttempts: 2,
      authLockoutWindowMs: 60_000,
      maxTrackedAuthIps: 3,
    });
    const now = Date.now();
    const recordAuth = (
      rateServer as unknown as {
        recordFailedAuthAttempt: (ip: string, ts: number) => void;
        failedAuthByIp: Map<string, { count: number; blockedUntil: number }>;
      }
    );
    // Lock out attacker /64 with 2 failures from different host suffixes in the same /64
    recordAuth.recordFailedAuthAttempt('2001:db8:1111:2222::1', now);
    recordAuth.recordFailedAuthAttempt('2001:db8:1111:2222::9999', now + 1);
    const lockedKey = '2001:0db8:1111:2222::/64';
    expect(recordAuth.failedAuthByIp.get(lockedKey)?.blockedUntil).toBeGreaterThan(now);

    // Spray 5 single-attempt failures from distinct IPs (unlocked: count=1, blockedUntil=0)
    for (let i = 1; i <= 5; i += 1) {
      recordAuth.recordFailedAuthAttempt(`198.51.100.${i}`, now + 2 + i);
    }
    expect(recordAuth.failedAuthByIp.size).toBeLessThanOrEqual(3);
    // Locked-out /64 MUST survive while unlocked 1-attempt entries were evicted!
    expect(recordAuth.failedAuthByIp.has(lockedKey)).toBe(true);
    expect(recordAuth.failedAuthByIp.get(lockedKey)!.blockedUntil).toBeGreaterThan(now);

    // 3. HEAD /healthz, pre-hello timeout, maxSessions, and immediate superseded pendingRpc rejection
    const token = 'hardened-server-token-0123456789';
    const server = new TunnelServer({
      token,
      maxSessions: 1,
      preHelloTimeoutMs: 120,
    });
    activeServers.push(server);
    const info = await server.start();

    const headRes = await new Promise<{
      status: number;
      headers: Record<string, string | string[] | undefined>;
      body: string;
    }>((resolve, reject) => {
      const req = https.request(
        {
          method: 'HEAD',
          host: '127.0.0.1',
          port: info.port,
          path: '/healthz',
          rejectUnauthorized: false,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        },
      );
      req.on('error', reject);
      req.end();
    });
    expect(headRes.status).toBe(200);
    expect(headRes.body).toBe('');
    expect(headRes.headers['x-content-type-options']).toBe('nosniff');

    // Pre-hello timeout closes idle upgraded WebSocket that never sends hello
    const silentWs = new WebSocket(info.endpointUrl, {
      rejectUnauthorized: false,
      headers: { Authorization: `Bearer ${token}` },
    });
    const silentCloseCode = await new Promise<number>((resolve, reject) => {
      const t = setTimeout(() => {
        silentWs.terminate();
        reject(new Error('Pre-hello timeout did not close idle WebSocket'));
      }, 2_000);
      silentWs.once('close', (code) => {
        clearTimeout(t);
        resolve(code);
      });
      silentWs.once('error', reject);
    });
    expect(silentCloseCode).toBe(4002);

    // Connect session-1 (raw WS that stalls RPC responses) and verify superseding immediately rejects pendingRpc
    const ws1 = new WebSocket(info.endpointUrl, {
      rejectUnauthorized: false,
      headers: {
        Authorization: `Bearer ${token}`,
        'x-claudedeck-session-id': 'superseded-session',
      },
    });
    await new Promise<void>((resolve, reject) => {
      ws1.once('open', () => {
        ws1.send(
          JSON.stringify({
            type: 'hello',
            sessionId: 'superseded-session',
            token,
            timestamp: new Date().toISOString(),
          }),
        );
      });
      ws1.once('message', () => resolve());
      ws1.once('error', reject);
    });

    // maxSessions=1 rejects a DIFFERENT second session with 503 Service Unavailable
    const overMaxClient = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'second-distinct-session',
    });
    activeClients.push(overMaxClient);
    await expect(overMaxClient.connect()).rejects.toThrow(/503/);

    // In-flight RPC on ws1 immediately rejects when SAME sessionId reconnects and supersedes ws1
    const inFlightRpc = server.callRpc(
      'project.listMounts',
      {},
      { sessionId: 'superseded-session', timeoutMs: 30_000 },
    );
    const inFlightRejection = expect(inFlightRpc).rejects.toMatchObject({
      name: 'TunnelRpcError',
      code: 'SESSION_SUPERSEDED',
    });
    const replacementClient = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'superseded-session',
    });
    activeClients.push(replacementClient);
    await replacementClient.connect();

    await inFlightRejection;
    ws1.terminate();
  });

  it('writes files atomically while preserving existing file mode and blocks inline eval/exec flags in execInProject', async () => {
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'atomic-repo',
      readOnly: false,
    });
    const bridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
      allowExec: true,
      allowedCommands: ['git', 'node', 'python3'],
    });

    // 1. New file defaults to 0o600 and leaves zero .claudedeck-tmp-* files
    await bridge.writeFile(
      'atomic-repo',
      'new-secret.txt',
      Buffer.from('new-file-body\n', 'utf8').toString('base64'),
    );
    const newFilePath = path.join(rwProjectDir, 'new-secret.txt');
    if (process.platform !== 'win32') {
      const newStat = await fs.promises.stat(newFilePath);
      expect(newStat.mode & 0o777).toBe(0o600);
    }

    // 2. Existing executable script (0o755) preserves 0o755 across atomic writeFile replacement
    const scriptPath = path.join(rwProjectDir, 'run.sh');
    await fs.promises.writeFile(scriptPath, '#!/bin/sh\necho v1\n', { mode: 0o755 });
    if (process.platform !== 'win32') {
      await fs.promises.chmod(scriptPath, 0o755);
    }
    await bridge.writeFile(
      'atomic-repo',
      'run.sh',
      Buffer.from('#!/bin/sh\necho v2\n', 'utf8').toString('base64'),
    );
    expect(await fs.promises.readFile(scriptPath, 'utf8')).toBe('#!/bin/sh\necho v2\n');
    if (process.platform !== 'win32') {
      const updatedStat = await fs.promises.stat(scriptPath);
      expect(updatedStat.mode & 0o777).toBe(0o755);
    }
    const leftoverTemps = (await fs.promises.readdir(rwProjectDir)).filter((name) =>
      name.startsWith('.claudedeck-tmp-'),
    );
    expect(leftoverTemps).toEqual([]);

    // 3. Dangerous inline code-evaluation / command-execution flags are rejected in execInProject
    const forbiddenFlagInvocations: Array<[string, string[]]> = [
      ['node', ['-e', 'process.exit(0)']],
      ['node', ['-eprocess.exit(0)']],
      ['node', ['--eval', 'process.exit(0)']],
      ['node', ['--eval=process.exit(0)']],
      ['node', ['-p', '1+1']],
      ['node', ['--print', '1+1']],
      ['node', ['--print=1+1']],
      ['node', ['--import', './src/hello.ts']],
      ['node', ['--import=./src/hello.ts']],
      ['node', ['--require', './src/hello.ts']],
      ['node', ['--require=./src/hello.ts']],
      ['python3', ['-c', 'print(1)']],
      ['git', ['-c', 'core.sshCommand=id', 'status']],
      ['git', ['fetch', '--upload-pack=id']],
      ['git', ['rebase', '--exec', 'id']],
      ['git', ['rebase', '--exec=id']],
      ['node', ['-r', './src/hello.ts']],
      ['node', ['-r./src/hello.ts']],
      ['node', ['--env-file=.env', 'src/hello.ts']],
      ['node', ['--env-file', '.env', 'src/hello.ts']],
      ['node', ['--env-file-if-exists=.env', 'src/hello.ts']],
      ['node', ['--inspect', 'src/hello.ts']],
      ['node', ['--inspect=0.0.0.0:9229', 'src/hello.ts']],
      ['node', ['--inspect-brk', 'src/hello.ts']],
      ['node', ['--inspect-brk=9229', 'src/hello.ts']],
    ];

    for (const [cmd, badArgs] of forbiddenFlagInvocations) {
      await expect(bridge.execInProject('atomic-repo', cmd, badArgs)).rejects.toBeInstanceOf(
        MountSecurityError,
      );
    }

    const rgBridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
      allowExec: true,
      allowedCommands: ['rg'],
    });
    for (const rgBadArgs of [
      ['--pre', 'sh', 'hello'],
      ['--pre=sh', 'hello'],
      ['--pre-glob', '*.ts', 'hello'],
      ['--pre-glob=*.ts', 'hello'],
    ]) {
      await expect(rgBridge.execInProject('atomic-repo', 'rg', rgBadArgs)).rejects.toBeInstanceOf(
        MountSecurityError,
      );
    }
  });

  it('generates pure-Node X.509 v3 ECDSA P-256 certs, protects active profileId sessions before hello auth, rejects pre-hello RPCs, caps write_file base64, and scrubs case/slash host path variants', async () => {
    // 1. Pure-Node X.509 v3 certificate self-verifies and encodes DNS + IPv4 + IPv6 SANs
    const generated = await generateSelfSignedTlsCert({
      commonName: 'pure-node-x509.local',
      days: 30,
      sanDns: ['localhost', 'tunnel.claude-vm.internal'],
      sanIps: ['127.0.0.1', '203.0.113.42', '::1'],
    });
    const x509 = new crypto.X509Certificate(generated.certPem);
    expect(x509.verify(x509.publicKey)).toBe(true);
    expect(x509.ca).toBe(false);
    expect(x509.subject).toContain('CN=pure-node-x509.local');
    expect(x509.subjectAltName).toContain('DNS:localhost');
    expect(x509.subjectAltName).toContain('DNS:tunnel.claude-vm.internal');
    expect(x509.subjectAltName).toContain('IP Address:127.0.0.1');
    expect(x509.subjectAltName).toContain('IP Address:203.0.113.42');

    // 2. Active authenticated profileId/sessionId session is NOT overwritten before hello token auth succeeds,
    //    and pre-hello rpc_request frames are rejected immediately!
    const token = 'pre-hello-session-guard-token-123456';
    const server = new TunnelServer({ token });
    activeServers.push(server);
    const info = await server.start();

    const legitClient = new TunnelClient({
      endpointUrl: info.endpointUrl,
      pinnedCertSha256: info.fingerprintSha256,
      token,
      sessionId: 'protected-session-1',
      profileId: 'protected-profile-alpha',
    });
    activeClients.push(legitClient);
    await legitClient.connect();
    expect(server.isClientConnected('protected-session-1')).toBe(true);

    // Incoming WS claiming the same sessionId & profileId in upgrade headers, then sending a BAD hello token:
    // legitClient MUST NOT be disconnected or superseded!
    const badHelloWs = new WebSocket(info.endpointUrl, {
      rejectUnauthorized: false,
      headers: {
        Authorization: `Bearer ${token}`,
        'x-claudedeck-session-id': 'protected-session-1',
        'x-claudedeck-profile-id': 'protected-profile-alpha',
      },
    });
    const badHelloCloseCode = await new Promise<number>((resolve, reject) => {
      badHelloWs.once('open', () => {
        // Verify legitClient is STILL alive and un-evicted right after upgrade before hello
        expect(legitClient.isConnected()).toBe(true);
        badHelloWs.send(
          JSON.stringify({
            type: 'hello',
            sessionId: 'protected-session-1',
            token: 'wrong-hello-frame-token-999999',
            timestamp: new Date().toISOString(),
          }),
        );
      });
      badHelloWs.once('close', (code) => resolve(code));
      badHelloWs.once('error', reject);
    });
    expect(badHelloCloseCode).toBe(4001);
    expect(legitClient.isConnected()).toBe(true);
    expect((await server.pingClient('protected-session-1')).pong).toBe(true);

    // Pre-hello rpc_request frame is rejected with UNAUTHENTICATED and closes with 4001
    const preHelloRpcWs = new WebSocket(info.endpointUrl, {
      rejectUnauthorized: false,
      headers: {
        Authorization: `Bearer ${token}`,
      },
    });
    const preHelloRpcOutcome = await new Promise<{
      response: Record<string, unknown> | null;
      closeCode: number;
    }>((resolve, reject) => {
      let resp: Record<string, unknown> | null = null;
      preHelloRpcWs.once('open', () => {
        preHelloRpcWs.send(
          JSON.stringify({
            type: 'rpc_request',
            id: 'unauthed-ping-1',
            method: 'session.ping',
            params: {},
          }),
        );
      });
      preHelloRpcWs.once('message', (raw) => {
        resp = JSON.parse(decodeWsFrameUtf8(raw)) as Record<string, unknown>;
      });
      preHelloRpcWs.once('close', (code) => {
        resolve({ response: resp, closeCode: code });
      });
      preHelloRpcWs.once('error', reject);
    });
    expect(preHelloRpcOutcome.closeCode).toBe(4001);
    expect(preHelloRpcOutcome.response).toMatchObject({
      type: 'rpc_response',
      id: 'unauthed-ping-1',
      ok: false,
      error: { code: 'UNAUTHENTICATED' },
    });

    // 3. ProjectWriteFileParamsSchema caps contentBase64 at <= 16 MiB chars before Buffer.from
    expect(MAX_WRITE_FILE_BASE64_CHARS).toBe(16 * 1024 * 1024);
    expect(
      ProjectWriteFileParamsSchema.safeParse({
        guestAlias: 'alpha-repo',
        relativePath: 'big.bin',
        contentBase64: 'A'.repeat(MAX_WRITE_FILE_BASE64_CHARS + 1),
      }).success,
    ).toBe(false);

    // 4. redactHostText normalizes slashes (/, \, \\) and case variants
    const rwMount = validateAuthorizedMount({
      hostPath: rwProjectDir,
      guestAlias: 'scrub-repo',
      readOnly: false,
    });
    const scrubBridge = new JailedProjectBridge({
      authorizedMounts: [rwMount],
      scratchToolDir,
    });
    const canonicalRoot = fs.realpathSync(rwProjectDir).replace(/[\\/]+$/, '');
    const upperForward = `${canonicalRoot.replace(/\\/g, '/').toUpperCase()}/src/secret.ts`;
    const backslashVariant = `${canonicalRoot.replace(/\//g, '\\')}\\src\\secret.ts`;
    const jsonEscapedVariant = JSON.stringify({
      cwd: `${canonicalRoot.replace(/\//g, '\\')}\\src`,
    });

    expect(scrubBridge.redactHostText(upperForward, rwMount)).toBe(
      '/workspace/projects/scrub-repo/src/secret.ts',
    );
    expect(scrubBridge.redactHostText(backslashVariant, rwMount)).toBe(
      '/workspace/projects/scrub-repo/src/secret.ts',
    );
    expect(JSON.parse(scrubBridge.redactHostText(jsonEscapedVariant, rwMount))).toEqual({
      cwd: '/workspace/projects/scrub-repo/src',
    });
  });
});
