import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { MountSecurityError, validateAuthorizedMount } from '@claudedeck/shared';
import WebSocket, { WebSocketServer } from 'ws';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  JailedProjectBridge,
  TunnelAuthError,
  TunnelClient,
  TunnelRpcError,
  TunnelServer,
  TunnelTlsPinError,
  computeCertSha256,
  decodeWsFrameUtf8,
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
    const envCheck = await bridge.execInProject('MyRepo', 'node', [
      '-e',
      'console.log(JSON.stringify({ home: process.env.HOME, tmp: process.env.TMPDIR }))',
    ]);
    expect(envCheck.exitCode).toBe(0);
    const envParsed = JSON.parse(envCheck.stdout.trim()) as { home: string; tmp: string };
    expect(envParsed.home.startsWith(os.homedir())).toBe(false);
    expect(envParsed.tmp.startsWith(os.homedir())).toBe(false);
    expect(envParsed.home).toContain('claudedeck-scratch');

    const staleShimPath = path.join(envParsed.home, 'bin', 'node');
    await fs.promises.rm(staleShimPath, { force: true });
    await fs.promises.symlink('/nonexistent/stale-node-binary', staleShimPath);
    const afterStaleShim = await bridge.execInProject('MyRepo', 'node', [
      '-e',
      'process.stdout.write("SHIM_REFRESHED")',
    ]);
    expect(afterStaleShim.exitCode).toBe(0);
    expect(afterStaleShim.stdout).toBe('SHIM_REFRESHED');
    expect(await fs.promises.readlink(staleShimPath)).toBe(process.execPath);

    // 5. Distinguish ERR_CHILD_PROCESS_STDIO_MAXBUFFER from command timeout
    await expect(
      bridge.execInProject('MyRepo', 'node', [
        '-e',
        'process.stdout.write("A".repeat(5 * 1024 * 1024));',
      ]),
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
});
