import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { promisify } from 'node:util';
import { TunnelClient, generateSelfSignedTlsCert } from '@claudedeck/tunnel';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  formatConnectionBanner,
  parseServerCliArgs,
  startRemoteServer,
  type RemoteServerInstance,
} from './index.js';

const execFileAsync = promisify(execFile);

function httpsGetJson(
  port: number,
  urlPath: string,
): Promise<{ status: number; body: string; headers: Record<string, string | string[] | undefined> }> {
  return new Promise((resolve, reject) => {
    const req = https.get(
      {
        host: '127.0.0.1',
        port,
        path: urlPath,
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
            headers: res.headers,
          });
        });
      },
    );
    req.on('error', reject);
  });
}

function httpsHead(
  port: number,
  urlPath: string,
): Promise<{ status: number; body: string; headers: Record<string, string | string[] | undefined> }> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        method: 'HEAD',
        host: '127.0.0.1',
        port,
        path: urlPath,
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
            headers: res.headers,
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

describe('@claudedeck/server', () => {
  const running: RemoteServerInstance[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (running.length > 0) {
      const inst = running.pop()!;
      await inst.stop();
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await fs.promises.rm(dir, { recursive: true, force: true });
    }
  });

  it('starts remote WSS daemon, formats connection banner, and accepts pinned TunnelClient', async () => {
    const parsed = parseServerCliArgs(
      ['--host', '127.0.0.1', '--port', '0', '--public-host', '127.0.0.1'],
      {},
    );
    expect(parsed.host).toBe('127.0.0.1');
    expect(parsed.port).toBe(0);

    const instance = await startRemoteServer(parsed);
    running.push(instance);

    expect(instance.endpointUrl).toMatch(/^wss:\/\/127\.0\.0\.1:\d+\/tunnel$/);
    expect(instance.fingerprintSha256).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    expect(instance.token.length).toBeGreaterThanOrEqual(24);

    const banner = formatConnectionBanner(instance);
    expect(banner).toContain(instance.endpointUrl);
    expect(banner).toContain(instance.fingerprintSha256);
    expect(banner).toContain(instance.token);

    const client = new TunnelClient({
      endpointUrl: instance.endpointUrl,
      pinnedCertSha256: instance.fingerprintSha256,
      token: instance.token,
      sessionId: 'vps-smoke-check',
    });
    await client.connect();
    const res = await client.ping();
    expect(res.pong).toBe(true);
    await client.close();
  });

  it('supports CLAUDEDECK_TUNNEL_TOKEN_FILE and --token-file without exposing secrets on argv', async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-srv-token-'));
    tempDirs.push(tmpDir);

    const tokenFile = path.join(tmpDir, 'tunnel.token');
    await fs.promises.writeFile(tokenFile, '  file-based-secret-token-987654321  \n', {
      mode: 0o600,
    });

    const parsedFromEnv = parseServerCliArgs(['--host', '127.0.0.1', '--port', '0'], {
      CLAUDEDECK_TUNNEL_TOKEN_FILE: tokenFile,
    });
    expect(parsedFromEnv.tokenFile).toBe(tokenFile);

    const instance = await startRemoteServer(parsedFromEnv);
    running.push(instance);
    expect(instance.token).toBe('file-based-secret-token-987654321');

    const shortTokenFile = path.join(tmpDir, 'short.token');
    await fs.promises.writeFile(shortTokenFile, 'short\n', { mode: 0o600 });
    await expect(
      startRemoteServer({ host: '127.0.0.1', port: 0, tokenFile: shortTokenFile }),
    ).rejects.toThrow(/at least 8 characters/);
  });

  it('serves zero-secret GET /healthz operational telemetry before, during, and after an authenticated TunnelClient session', async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-srv-healthz-'));
    tempDirs.push(tmpDir);
    const secretToken = 'healthz-secret-bearer-token-999999';
    const tokenFile = path.join(tmpDir, 'secret-tunnel.token');
    await fs.promises.writeFile(tokenFile, `${secretToken}\n`, { mode: 0o600 });

    const instance = await startRemoteServer({
      host: '127.0.0.1',
      port: 0,
      publicHost: '127.0.0.1',
      tokenFile,
    });
    running.push(instance);

    const assertCleanHealthzBody = (
      rawBody: string,
      expectedActiveSessions: number,
    ): { ok: boolean; status: string; activeSessions: number; uptimeSec: number } => {
      expect(rawBody).not.toContain(secretToken);
      expect(rawBody).not.toContain(instance.fingerprintSha256);
      expect(rawBody).not.toContain('private-profile-uuid-session');
      expect(rawBody).not.toContain(tokenFile);
      expect(rawBody).not.toContain(tmpDir);
      expect(rawBody).not.toContain(os.homedir());
      expect(rawBody).not.toContain(process.cwd());
      expect(rawBody).not.toContain('claudedeck-server');
      expect(rawBody).not.toContain('claude-vm-server');
      expect(rawBody).not.toContain('BEGIN ');

      const parsed = JSON.parse(rawBody) as {
        ok: boolean;
        status: string;
        activeSessions: number;
        uptimeSec: number;
      };
      expect(Object.keys(parsed).sort()).toEqual([
        'activeSessions',
        'ok',
        'status',
        'uptimeSec',
      ]);
      expect(parsed.ok).toBe(true);
      expect(parsed.status).toBe('healthy');
      expect(parsed.activeSessions).toBe(expectedActiveSessions);
      expect(Number.isInteger(parsed.uptimeSec)).toBe(true);
      expect(parsed.uptimeSec).toBeGreaterThanOrEqual(0);
      return parsed;
    };

    const beforeRes = await httpsGetJson(instance.port, '/healthz');
    expect(beforeRes.status).toBe(200);
    expect(beforeRes.headers['x-content-type-options']).toBe('nosniff');
    assertCleanHealthzBody(beforeRes.body, 0);

    const headBeforeRes = await httpsHead(instance.port, '/healthz');
    expect(headBeforeRes.status).toBe(200);
    expect(headBeforeRes.headers['x-content-type-options']).toBe('nosniff');
    expect(headBeforeRes.body).toBe('');

    // Connect an authenticated pinned TunnelClient and verify activeSessions increments to 1 without leaking secrets/paths/sessionId
    const client = new TunnelClient({
      endpointUrl: instance.endpointUrl,
      pinnedCertSha256: instance.fingerprintSha256,
      token: secretToken,
      sessionId: 'private-profile-uuid-session',
    });
    await client.connect();

    const duringRes = await httpsGetJson(instance.port, '/healthz');
    expect(duringRes.status).toBe(200);
    assertCleanHealthzBody(duringRes.body, 1);

    await client.close();
    await vi.waitFor(
      async () => {
        const afterRes = await httpsGetJson(instance.port, '/healthz');
        expect(afterRes.status).toBe(200);
        assertCleanHealthzBody(afterRes.body, 0);
      },
      { timeout: 2_000, interval: 15 },
    );

    // Non-healthz HTTP paths continue returning 426 Upgrade Required
    const rootRes = await httpsGetJson(instance.port, '/');
    expect(rootRes.status).toBe(426);
  });

  it('gracefully drains an active connected TunnelClient during stop() within <2s', async () => {
    const secretToken = 'graceful-drain-secret-token-123456';
    const instance = await startRemoteServer({
      host: '127.0.0.1',
      port: 0,
      publicHost: '127.0.0.1',
      token: secretToken,
    });
    running.push(instance);

    const client = new TunnelClient({
      endpointUrl: instance.endpointUrl,
      pinnedCertSha256: instance.fingerprintSha256,
      token: secretToken,
      sessionId: 'active-drain-session',
    });
    await client.connect();
    expect(client.isConnected()).toBe(true);
    expect((await client.ping()).pong).toBe(true);

    const beforeStopHealth = await httpsGetJson(instance.port, '/healthz');
    expect(beforeStopHealth.status).toBe(200);
    expect((JSON.parse(beforeStopHealth.body) as { activeSessions: number }).activeSessions).toBe(1);

    // Stop server while TunnelClient is live (and test concurrent idempotent stop())
    const stopStartMs = Date.now();
    await Promise.all([instance.stop(), instance.stop()]);
    const elapsedMs = Date.now() - stopStartMs;
    expect(elapsedMs).toBeLessThan(2_000);

    // Wait briefly for client's socket close callback to propagate
    const waitDeadline = Date.now() + 1_000;
    while (Date.now() < waitDeadline && client.isConnected()) {
      await new Promise((r) => setTimeout(r, 15));
    }
    expect(client.isConnected()).toBe(false);
    await expect(client.ping(500)).rejects.toThrow(/not connected|closed/i);
    await expect(httpsGetJson(instance.port, '/healthz')).rejects.toThrow();

    await client.close();
  });

  it('redacts file-loaded tokens in cli.ts stdout banner and --json output (--token-file and CLAUDEDECK_TUNNEL_TOKEN_FILE)', async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-cli-redact-'));
    tempDirs.push(tmpDir);

    const secretToken = 'cli-file-secret-token-MUST-BE-REDACTED-123456';
    const tokenFile = path.join(tmpDir, 'tunnel.token');
    await fs.promises.writeFile(tokenFile, `${secretToken}\n`, { mode: 0o600 });

    const cliDistPath = path.resolve(__dirname, '../dist/cli.js');
    const runCliAndCapture = (
      args: string[],
      envOverrides: Record<string, string | undefined>,
      untilPattern: RegExp,
    ): Promise<string> =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [cliDistPath, ...args], {
          env: {
            PATH: process.env.PATH,
            ...envOverrides,
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let out = '';
        let errOut = '';
        let settled = false;
        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            child.kill('SIGKILL');
            reject(new Error(`CLI timed out. stdout=${out} stderr=${errOut}`));
          }
        }, 8_000);

        child.stdout.on('data', (chunk: Buffer) => {
          out += chunk.toString('utf8');
          if (!settled && untilPattern.test(out)) {
            settled = true;
            clearTimeout(timer);
            child.kill('SIGTERM');
            child.once('exit', () => resolve(out));
          }
        });
        child.stderr.on('data', (chunk: Buffer) => {
          errOut += chunk.toString('utf8');
        });
        child.once('error', (err) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(err);
          }
        });
        child.once('exit', (code) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(new Error(`CLI exited early with code ${code}: ${errOut}`));
          }
        });
      });

    // 1. --token-file + --json mode
    const jsonStdout = await runCliAndCapture(
      ['--host', '127.0.0.1', '--port', '0', '--token-file', tokenFile, '--json'],
      {},
      /\n/,
    );
    expect(jsonStdout).not.toContain(secretToken);
    const parsedJson = JSON.parse(jsonStdout.trim()) as { token: string; endpointUrl: string };
    expect(parsedJson.token).toBe(`<loaded from ${tokenFile} (redacted)>`);

    // 2. CLAUDEDECK_TUNNEL_TOKEN_FILE + banner mode
    const bannerStdout = await runCliAndCapture(
      ['--host', '127.0.0.1', '--port', '0'],
      { CLAUDEDECK_TUNNEL_TOKEN_FILE: tokenFile },
      /Auth Bearer Token/,
    );
    expect(bannerStdout).not.toContain(secretToken);
    expect(bannerStdout).toContain(`<loaded from ${tokenFile} (redacted)>`);

    // 3. CLAUDE_VM_TUNNEL_TOKEN_FILE + --json mode + --version / --help checks
    const vmEnvStdout = await runCliAndCapture(
      ['--host', '127.0.0.1', '--port', '0', '--json'],
      { CLAUDE_VM_TUNNEL_TOKEN_FILE: tokenFile },
      /\n/,
    );
    expect(vmEnvStdout).not.toContain(secretToken);
    expect((JSON.parse(vmEnvStdout.trim()) as { token: string }).token).toBe(
      `<loaded from ${tokenFile} (redacted)>`,
    );

    const { stdout: versionOut } = await execFileAsync(process.execPath, [cliDistPath, '--version']);
    expect(versionOut.trim()).toMatch(/^\d+\.\d+\.\d+/);

    const { stdout: helpOut } = await execFileAsync(process.execPath, [cliDistPath, '--help']);
    expect(helpOut).toContain('--data-dir');
    expect(helpOut).toContain('CLAUDE_VM_DATA_DIR');
    expect(helpOut).toContain('CLAUDE_VM_TUNNEL_TOKEN_FILE');
  });

  it.skipIf(process.platform === 'win32')(
    'validates deploy/install-vps.sh provisioning (--no-start) and boots server with generated token & SAN TLS cert',
    async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claudedeck-vps-deploy-'));
    tempDirs.push(tmpDir);
    const dataDir = path.join(tmpDir, 'data');

    const installScript = path.resolve(__dirname, '../../../deploy/install-vps.sh');
    const syntaxCheck = await execFileAsync('bash', ['-n', installScript]);
    expect(syntaxCheck.stderr).toBe('');

    const { stdout } = await execFileAsync('bash', [
      installScript,
      '--public-host',
      '203.0.113.10',
      '--data-dir',
      dataDir,
      '--port',
      '8787',
      '--no-start',
    ]);

    const tokenFile = path.join(dataDir, 'tunnel.token');
    const certFile = path.join(dataDir, 'server.cert.pem');
    const keyFile = path.join(dataDir, 'server.key.pem');

    const [tokenRaw, certPem, tokenStat, keyStat] = await Promise.all([
      fs.promises.readFile(tokenFile, 'utf8'),
      fs.promises.readFile(certFile, 'utf8'),
      fs.promises.stat(tokenFile),
      fs.promises.stat(keyFile),
    ]);

    const tokenValue = tokenRaw.trim();
    expect(tokenValue).toMatch(/^[0-9a-f]{64}$/);
    expect(tokenStat.mode & 0o777).toBe(0o600);
    expect(keyStat.mode & 0o777).toBe(0o600);

    const x509 = new crypto.X509Certificate(certPem);
    expect(x509.subjectAltName).toContain('IP Address:203.0.113.10');
    expect(x509.subjectAltName).toContain('IP Address:127.0.0.1');
    expect(x509.subjectAltName).toContain('DNS:localhost');

    expect(stdout).toContain('wss://203.0.113.10:8787/tunnel');
    expect(stdout).toContain(tokenFile);
    expect(stdout).toContain('Pinned SHA-256');
    // Must NOT dump the raw secret token to stdout
    expect(stdout).not.toContain(tokenValue);

    // Boot real server using generated cert, key, and token file and verify /healthz
    const instance = await startRemoteServer({
      host: '127.0.0.1',
      port: 0,
      publicHost: '127.0.0.1',
      tokenFile,
      certPath: certFile,
      keyPath: keyFile,
    });
    running.push(instance);
    expect(stdout).toContain(instance.fingerprintSha256);

    const health = await httpsGetJson(instance.port, '/healthz');
    expect(health.status).toBe(200);
    expect(health.body).not.toContain(tokenValue);
    expect(health.body).not.toContain(tokenFile);
    expect(health.body).not.toContain(certFile);
    expect(health.body).not.toContain(keyFile);
    expect(health.body).not.toContain(dataDir);
    expect(JSON.parse(health.body)).toEqual({
      ok: true,
      status: 'healthy',
      activeSessions: 0,
      uptimeSec: expect.any(Number),
    });

    // Verify .env propagates CLAUDEDECK_PORT=8787 and CLAUDEDECK_PUBLIC_PORT=8787
    const envFileContent = await fs.promises.readFile(path.join(tmpDir, '.env'), 'utf8');
    expect(envFileContent).toContain('CLAUDEDECK_PORT=8787');
    expect(envFileContent).toContain('CLAUDEDECK_PUBLIC_PORT=8787');
    expect(envFileContent).toContain(`CLAUDEDECK_DATA_DIR=${dataDir}`);

    // Verify install-vps.sh rejects traversal/invalid --data-dir, top-level PARENT_DIR=='/', invalid --public-host, and symlinks
    await expect(
      execFileAsync('bash', [
        installScript,
        '--public-host',
        '203.0.113.10',
        '--data-dir',
        '/tmp/../evil',
        '--no-start',
      ]),
    ).rejects.toMatchObject({ code: 2 });

    await expect(
      execFileAsync('bash', [
        installScript,
        '--public-host',
        '203.0.113.10',
        '--data-dir',
        '/claudedeck-top-level',
        '--no-start',
      ]),
    ).rejects.toMatchObject({ code: 2 });

    await expect(
      execFileAsync('bash', [
        installScript,
        '--public-host',
        'foo:bar',
        '--data-dir',
        dataDir,
        '--no-start',
      ]),
    ).rejects.toMatchObject({ code: 2 });

    await expect(
      execFileAsync('bash', [
        installScript,
        '--public-host',
        'vps.example.com:8787',
        '--data-dir',
        dataDir,
        '--no-start',
      ]),
    ).rejects.toMatchObject({ code: 2 });

    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      await expect(
        execFileAsync('bash', [
          installScript,
          '--public-host',
          '203.0.113.10',
          '--data-dir',
          dataDir,
        ]),
      ).rejects.toMatchObject({ code: 1 });
    }

    const symlinkDataDir = path.join(tmpDir, 'symlink-data');
    await fs.promises.symlink(dataDir, symlinkDataDir);
    await expect(
      execFileAsync('bash', [
        installScript,
        '--public-host',
        '203.0.113.10',
        '--data-dir',
        symlinkDataDir,
        '--no-start',
      ]),
    ).rejects.toMatchObject({ code: 1 });
    },
  );

  it('brackets IPv6 advertised hosts, respects CLAUDEDECK_PUBLIC_PORT, enforces strict port regex and fail-closed partial cert/key checks, and validates deploy manifests', async () => {
    // 1. Strict --port and CLAUDEDECK_PORT validation
    expect(() => parseServerCliArgs(['--port', '8443abc'], {})).toThrow(/Invalid --port/i);
    expect(() => parseServerCliArgs(['--port', '70000'], {})).toThrow(/Invalid --port/i);
    expect(() => parseServerCliArgs([], { CLAUDEDECK_PORT: '8443xyz' })).toThrow(
      /Invalid CLAUDEDECK_PORT/i,
    );
    expect(() => parseServerCliArgs(['--public-port', '0'], {})).toThrow(/Invalid --public-port/i);

    // 2. Fail-closed partial cert/key configuration in both parseServerCliArgs and startRemoteServer
    expect(() => parseServerCliArgs(['--cert', '/tmp/only-cert.pem'], {})).toThrow(
      /Fail-closed.*both --cert/i,
    );
    expect(() => parseServerCliArgs(['--key', '/tmp/only-key.pem'], {})).toThrow(
      /Fail-closed.*both --cert/i,
    );
    await expect(
      startRemoteServer({ host: '127.0.0.1', port: 0, certPath: '/tmp/only-cert.pem' }),
    ).rejects.toThrow(/partial TLS keypair/i);
    await expect(
      startRemoteServer({ host: '127.0.0.1', port: 0, certPem: '-----BEGIN CERTIFICATE-----' }),
    ).rejects.toThrow(/partial TLS keypair/i);

    // 3. Bare IPv6 publicHost is bracketed and publicPort / CLAUDEDECK_PUBLIC_PORT is advertised
    const parsedIpv6 = parseServerCliArgs(
      ['--host', '127.0.0.1', '--port', '0', '--public-host', '2001:db8::1'],
      { CLAUDEDECK_PUBLIC_PORT: '9443' },
    );
    expect(parsedIpv6.publicPort).toBe(9443);

    const ipv6Instance = await startRemoteServer(parsedIpv6);
    running.push(ipv6Instance);
    expect(ipv6Instance.endpointUrl).toBe('wss://[2001:db8::1]:9443/tunnel');

    // 4. Verify deploy/Dockerfile includes packages/cli/package.json and docker-compose.yml uses host bind mount without empty named volume
    const [dockerfile, composeFile] = await Promise.all([
      fs.promises.readFile(path.resolve(__dirname, '../../../deploy/Dockerfile'), 'utf8'),
      fs.promises.readFile(path.resolve(__dirname, '../../../deploy/docker-compose.yml'), 'utf8'),
    ]);
    expect(dockerfile).toContain('COPY packages/cli/package.json ./packages/cli/package.json');
    expect(composeFile).toContain('CLAUDEDECK_PUBLIC_PORT');
    expect(composeFile).toContain('CLAUDE_VM_PUBLIC_PORT');
    expect(composeFile).toContain('/opt/claude-vm/data');
    expect(composeFile).toContain('CLAUDE_VM_VPS_DATA_DIR');
    expect(composeFile).not.toContain('claude-vm-data');
  });

  it('exposes zero-secret server session metrics refreshed by TunnelClient WS heartbeats while keeping /healthz strict', async () => {
    const secretToken = 'session-metrics-secret-token-654321';
    const instance = await startRemoteServer({
      host: '127.0.0.1',
      port: 0,
      publicHost: '127.0.0.1',
      token: secretToken,
    });
    running.push(instance);

    expect(instance.server.getSessionMetrics()).toEqual([]);

    const client = new TunnelClient({
      endpointUrl: instance.endpointUrl,
      pinnedCertSha256: instance.fingerprintSha256,
      token: secretToken,
      sessionId: 'srv-heartbeat-session-1',
      profileId: 'srv-profile-alpha',
      heartbeatIntervalMs: 30,
      heartbeatTimeoutMs: 250,
    });
    await client.connect();

    try {
      const deadline = Date.now() + 2_000;
      while (Date.now() < deadline && client.getConnectionMetrics().lastPingMs === null) {
        await new Promise((r) => setTimeout(r, 15));
      }
      expect(client.getConnectionMetrics().lastPingMs).not.toBeNull();

      const firstMetrics = instance.server.getSessionMetrics();
      expect(firstMetrics).toHaveLength(1);
      expect(firstMetrics[0]?.sessionId).toBe('srv-heartbeat-session-1');
      expect(firstMetrics[0]?.profileId).toBe('srv-profile-alpha');

      const serialized = JSON.stringify(firstMetrics);
      expect(serialized).not.toContain(secretToken);
      expect(serialized).not.toContain(instance.fingerprintSha256);
      expect(serialized).not.toContain(os.homedir());
      expect(serialized).not.toContain('BEGIN ');

      const firstActivityTs = Date.parse(firstMetrics[0]!.lastActivityAt);
      await new Promise((r) => setTimeout(r, 75));
      const refreshedMetrics = instance.server.getSessionMetrics();
      expect(Date.parse(refreshedMetrics[0]!.lastActivityAt)).toBeGreaterThan(firstActivityTs);

      // /healthz remains strictly 4 zero-secret operational keys
      const healthRes = await httpsGetJson(instance.port, '/healthz');
      expect(healthRes.status).toBe(200);
      const healthJson = JSON.parse(healthRes.body) as Record<string, unknown>;
      expect(Object.keys(healthJson).sort()).toEqual([
        'activeSessions',
        'ok',
        'status',
        'uptimeSec',
      ]);
      expect(healthJson.activeSessions).toBe(1);
    } finally {
      await client.close();
    }

    const cleanupDeadline = Date.now() + 1_000;
    while (Date.now() < cleanupDeadline && instance.server.getSessionMetrics().length > 0) {
      await new Promise((r) => setTimeout(r, 15));
    }
    expect(instance.server.getSessionMetrics()).toEqual([]);
  });

  it('resolves CLAUDE_VM_* env vars with fallback to CLAUDEDECK_* and boots from CLAUDE_VM_DATA_DIR', async () => {
    // 1. CLAUDE_VM_* takes precedence over CLAUDEDECK_* when both are set
    const precedenceCfg = parseServerCliArgs([], {
      CLAUDE_VM_TUNNEL_TOKEN_FILE: '/etc/claude-vm-vps/vm.token',
      CLAUDEDECK_TUNNEL_TOKEN_FILE: '/etc/claudedeck/legacy.token',
      CLAUDE_VM_PUBLIC_HOST: 'vm-edge.example.com',
      CLAUDEDECK_PUBLIC_HOST: 'legacy.example.com',
      CLAUDE_VM_PORT: '8991',
      CLAUDEDECK_PORT: '8787',
      CLAUDE_VM_PUBLIC_PORT: '9443',
      CLAUDEDECK_PUBLIC_PORT: '8443',
      CLAUDE_VM_CERT_PATH: '/etc/claude-vm-vps/cert.pem',
      CLAUDEDECK_CERT_PATH: '/etc/claudedeck/cert.pem',
      CLAUDE_VM_KEY_PATH: '/etc/claude-vm-vps/key.pem',
      CLAUDEDECK_KEY_PATH: '/etc/claudedeck/key.pem',
    });
    expect(precedenceCfg.tokenFile).toBe('/etc/claude-vm-vps/vm.token');
    expect(precedenceCfg.publicHost).toBe('vm-edge.example.com');
    expect(precedenceCfg.port).toBe(8991);
    expect(precedenceCfg.publicPort).toBe(9443);
    expect(precedenceCfg.certPath).toBe('/etc/claude-vm-vps/cert.pem');
    expect(precedenceCfg.keyPath).toBe('/etc/claude-vm-vps/key.pem');

    // 2. Blank CLAUDE_VM_* cleanly falls back to CLAUDEDECK_*
    const fallbackCfg = parseServerCliArgs([], {
      CLAUDE_VM_PUBLIC_HOST: '   ',
      CLAUDEDECK_PUBLIC_HOST: 'fallback.example.com',
      CLAUDE_VM_PORT: '',
      CLAUDEDECK_PORT: '8888',
    });
    expect(fallbackCfg.publicHost).toBe('fallback.example.com');
    expect(fallbackCfg.port).toBe(8888);

    // 3. Strict port validation and fail-closed partial cert/key checks apply to CLAUDE_VM_*
    expect(() => parseServerCliArgs([], { CLAUDE_VM_PORT: '99999' })).toThrow(
      /Invalid CLAUDE_VM_PORT/i,
    );
    expect(() => parseServerCliArgs([], { CLAUDE_VM_PUBLIC_PORT: '0' })).toThrow(
      /Invalid CLAUDE_VM_PUBLIC_PORT/i,
    );
    expect(() =>
      parseServerCliArgs([], { CLAUDE_VM_CERT_PATH: '/etc/claude-vm-vps/only-cert.pem' }),
    ).toThrow(/Fail-closed/i);

    // 4. CLAUDE_VM_DATA_DIR populates tokenFile, certPath, and keyPath and boots startRemoteServer
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claude-vm-datadir-'));
    tempDirs.push(tmpDir);

    const expectedToken = 'claude-vm-datadir-secret-token-123456';
    const generatedTls = await generateSelfSignedTlsCert({
      commonName: 'claude-vm-vps',
      sanDns: ['localhost', 'vps.claude-vm.test'],
      sanIps: ['127.0.0.1'],
    });
    await Promise.all([
      fs.promises.writeFile(path.join(tmpDir, 'tunnel.token'), `${expectedToken}\n`, {
        mode: 0o600,
      }),
      fs.promises.writeFile(path.join(tmpDir, 'server.cert.pem'), generatedTls.certPem, {
        mode: 0o644,
      }),
      fs.promises.writeFile(path.join(tmpDir, 'server.key.pem'), generatedTls.keyPem, {
        mode: 0o600,
      }),
    ]);

    const dataDirCfg = parseServerCliArgs(['--host', '127.0.0.1'], {
      CLAUDE_VM_DATA_DIR: tmpDir,
      CLAUDE_VM_PORT: '0',
      CLAUDE_VM_PUBLIC_HOST: 'vps.claude-vm.test',
      CLAUDE_VM_PUBLIC_PORT: '9876',
    });
    expect(dataDirCfg.dataDir).toBe(tmpDir);
    expect(dataDirCfg.tokenFile).toBe(path.join(tmpDir, 'tunnel.token'));
    expect(dataDirCfg.certPath).toBe(path.join(tmpDir, 'server.cert.pem'));
    expect(dataDirCfg.keyPath).toBe(path.join(tmpDir, 'server.key.pem'));

    const instance = await startRemoteServer(dataDirCfg);
    running.push(instance);
    expect(instance.token).toBe(expectedToken);
    expect(instance.fingerprintSha256).toBe(generatedTls.fingerprintSha256);
    expect(instance.endpointUrl).toBe('wss://vps.claude-vm.test:9876/tunnel');
  });

  it('rejects unknown WebSocket upgrade paths with HTTP 404 Not Found while allowing /tunnel and /', async () => {
    const token = 'upgrade-path-guard-secret-token-123456';
    const instance = await startRemoteServer({
      host: '127.0.0.1',
      port: 0,
      publicHost: '127.0.0.1',
      token,
    });
    running.push(instance);

    // 1. /tunnel and / succeed with valid auth
    for (const okPath of ['/tunnel', '/']) {
      const client = new TunnelClient({
        endpointUrl: `wss://127.0.0.1:${instance.port}${okPath}`,
        pinnedCertSha256: instance.fingerprintSha256,
        token,
        sessionId: `ok-upgrade-${okPath}`,
      });
      await client.connect();
      expect((await client.ping()).pong).toBe(true);
      await client.close();
    }

    // 2. Unknown upgrade paths fail with 404 Not Found even when presenting a valid Bearer token
    for (const badPath of ['/unknown', '/ws', '/healthz', '/tunnel/extra']) {
      const badClient = new TunnelClient({
        endpointUrl: `wss://127.0.0.1:${instance.port}${badPath}`,
        pinnedCertSha256: instance.fingerprintSha256,
        token,
        sessionId: `bad-upgrade-${badPath}`,
      });
      await expect(badClient.connect()).rejects.toThrow(/404/);
      await badClient.close();
    }

    const rawWireResponse = await new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = [];
      const sock = tls.connect(
        {
          host: '127.0.0.1',
          port: instance.port,
          rejectUnauthorized: false,
        },
        () => {
          sock.write(
            [
              'GET /unrecognized-ws-endpoint HTTP/1.1',
              `Host: 127.0.0.1:${instance.port}`,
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
    expect(rawWireResponse).toMatch(/^HTTP\/1\.1 404 Not Found\r\n/);
  });

  it('auto-bootstraps --data-dir on first boot, preserves exact TLS pin & token across restarts, rejects symlink dataDir, and fails closed on missing explicit files or invalid hosts', async () => {
    const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claude-vm-bootstrap-'));
    tempDirs.push(tmpRoot);
    const bootstrapDataDir = path.join(tmpRoot, 'daemon-state');

    // 1. First boot with non-existent --data-dir creates 0o700 dir + 0o600 tunnel.token + 0o600 server.key.pem + 0o644 server.cert.pem
    const firstCfg = parseServerCliArgs(
      [
        '--host',
        '127.0.0.1',
        '--port',
        '0',
        '--public-host',
        'edge.claude-vm.example',
        '--data-dir',
        bootstrapDataDir,
      ],
      {},
    );
    const firstInstance = await startRemoteServer(firstCfg);
    running.push(firstInstance);

    const tokenPath = path.join(bootstrapDataDir, 'tunnel.token');
    const certPath = path.join(bootstrapDataDir, 'server.cert.pem');
    const keyPath = path.join(bootstrapDataDir, 'server.key.pem');

    const [dirStat, tokenStat, certStat, keyStat, persistedToken] = await Promise.all([
      fs.promises.lstat(bootstrapDataDir),
      fs.promises.lstat(tokenPath),
      fs.promises.lstat(certPath),
      fs.promises.lstat(keyPath),
      fs.promises.readFile(tokenPath, 'utf8'),
    ]);

    if (process.platform !== 'win32') {
      expect(dirStat.mode & 0o777).toBe(0o700);
      expect(tokenStat.mode & 0o777).toBe(0o600);
      expect(keyStat.mode & 0o777).toBe(0o600);
      expect(certStat.mode & 0o777).toBe(0o644);
    }
    expect(persistedToken.trim()).toBe(firstInstance.token);
    expect(firstInstance.token.length).toBeGreaterThanOrEqual(40); // 32-byte base64url

    const firstPin = firstInstance.fingerprintSha256;
    const firstToken = firstInstance.token;
    await firstInstance.stop();
    running.pop();

    // 2. Restart with the same --data-dir preserves exact SHA-256 certificate pin and token!
    const secondCfg = parseServerCliArgs(
      [
        '--host',
        '127.0.0.1',
        '--port',
        '0',
        '--public-host',
        'edge.claude-vm.example',
        '--data-dir',
        bootstrapDataDir,
      ],
      {},
    );
    const secondInstance = await startRemoteServer(secondCfg);
    running.push(secondInstance);

    expect(secondInstance.fingerprintSha256).toBe(firstPin);
    expect(secondInstance.token).toBe(firstToken);

    const client = new TunnelClient({
      endpointUrl: `wss://127.0.0.1:${secondInstance.port}/tunnel`,
      pinnedCertSha256: firstPin,
      token: firstToken,
      sessionId: 'persisted-pin-check',
    });
    await client.connect();
    expect((await client.ping()).pong).toBe(true);
    await client.close();

    // 3. Symlinked dataDir AND symlinked ancestor components are rejected fail-closed
    const symlinkDir = path.join(tmpRoot, 'symlink-state');
    await fs.promises.symlink(bootstrapDataDir, symlinkDir);
    await expect(
      startRemoteServer({ host: '127.0.0.1', port: 0, dataDir: symlinkDir }),
    ).rejects.toThrow(/symlink/i);

    const nestedUnderSymlinkAncestor = path.join(symlinkDir, 'nested', 'daemon-state');
    await expect(
      startRemoteServer({ host: '127.0.0.1', port: 0, dataDir: nestedUnderSymlinkAncestor }),
    ).rejects.toThrow(/symlink/i);
    expect(fs.existsSync(path.join(bootstrapDataDir, 'nested'))).toBe(false);

    // 3b. Rejects Windows UNC/device paths and raw os.tmpdir() / os.homedir() directly as dataDir
    for (const uncPath of [
      '\\\\evil-smb\\share\\claude-vm-data',
      '\\\\?\\C:\\claude-vm-data',
      '\\\\.\\PhysicalDrive0',
      '//evil-smb/share/claude-vm-data',
    ]) {
      await expect(
        startRemoteServer({ host: '127.0.0.1', port: 0, dataDir: uncPath }),
      ).rejects.toThrow(/UNC|device/i);
    }

    await expect(
      startRemoteServer({ host: '127.0.0.1', port: 0, dataDir: os.tmpdir() }),
    ).rejects.toThrow(/os\.tmpdir\(\)|os\.homedir\(\)/i);
    await expect(
      startRemoteServer({
        host: '127.0.0.1',
        port: 0,
        dataDir: path.join(os.tmpdir(), 'transient-child', '..'),
      }),
    ).rejects.toThrow(/os\.tmpdir\(\)|os\.homedir\(\)/i);
    await expect(
      startRemoteServer({ host: '127.0.0.1', port: 0, dataDir: os.homedir() }),
    ).rejects.toThrow(/os\.tmpdir\(\)|os\.homedir\(\)/i);

    // 4. Explicit --token-file or --cert/--key pointing to missing files MUST still fail closed!
    const missingExplicitTokenCfg = parseServerCliArgs(
      [
        '--host',
        '127.0.0.1',
        '--port',
        '0',
        '--data-dir',
        bootstrapDataDir,
        '--token-file',
        path.join(tmpRoot, 'does-not-exist.token'),
      ],
      {},
    );
    await expect(startRemoteServer(missingExplicitTokenCfg)).rejects.toThrow(
      /Failed to read tunnel token file/i,
    );

    const missingExplicitTlsCfg = parseServerCliArgs(
      [
        '--host',
        '127.0.0.1',
        '--port',
        '0',
        '--data-dir',
        bootstrapDataDir,
        '--cert',
        path.join(tmpRoot, 'missing.cert.pem'),
        '--key',
        path.join(tmpRoot, 'missing.key.pem'),
      ],
      {},
    );
    await expect(startRemoteServer(missingExplicitTlsCfg)).rejects.toThrow(/Fail-closed/i);

    // 5. Rejects invalid --public-host and --host values (URLs, schemes, paths, ?, #, @, ports, whitespace, bad IPs)
    const invalidPublicHosts = [
      'https://vps.example.com',
      'wss://vps.example.com/tunnel',
      'vps.example.com/path',
      'vps.example.com?token=1',
      'vps.example.com#frag',
      'user@vps.example.com',
      'vps.example.com:8443',
      '127.0.0.1:8443',
      '[2001:db8::1]:8443',
      'vps example.com',
      ' vps.example.com',
      '999.999.999.999',
      '-bad-label.example.com',
    ];
    for (const badPublicHost of invalidPublicHosts) {
      expect(() => parseServerCliArgs(['--public-host', badPublicHost], {})).toThrow(
        /Invalid publicHost/i,
      );
      await expect(
        startRemoteServer({ host: '127.0.0.1', port: 0, publicHost: badPublicHost }),
      ).rejects.toThrow(/Invalid publicHost/i);
    }

    const invalidBindHosts = [
      'not-an-ip-or-localhost.example.com',
      '127.0.0.1:8443',
      'http://127.0.0.1',
      '127.0.0.1 ',
    ];
    for (const badHost of invalidBindHosts) {
      expect(() => parseServerCliArgs(['--host', badHost], {})).toThrow(/Invalid host/i);
      await expect(startRemoteServer({ host: badHost, port: 0 })).rejects.toThrow(/Invalid host/i);
    }
  });

  it('supports legacy CLAUDE_VM_TOKEN + CLAUDE_VM_TLS_CERT + CLAUDE_VM_TLS_KEY env vars and fails closed when partial or mismatched', async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'claude-vm-legacy-env-'));
    tempDirs.push(tmpDir);

    const legacyToken = 'legacy-vps-provisioner-token-abcdef123456';
    const tlsA = await generateSelfSignedTlsCert({
      commonName: 'claude-vm-legacy-a',
      sanDns: ['localhost'],
      sanIps: ['127.0.0.1'],
    });
    const tlsB = await generateSelfSignedTlsCert({
      commonName: 'claude-vm-legacy-b',
      sanDns: ['localhost'],
      sanIps: ['127.0.0.1'],
    });

    const certAPath = path.join(tmpDir, 'cert-a.pem');
    const keyAPath = path.join(tmpDir, 'key-a.pem');
    const keyBPath = path.join(tmpDir, 'key-b.pem');
    await Promise.all([
      fs.promises.writeFile(certAPath, tlsA.certPem, { mode: 0o644 }),
      fs.promises.writeFile(keyAPath, tlsA.keyPem, { mode: 0o600 }),
      fs.promises.writeFile(keyBPath, tlsB.keyPem, { mode: 0o600 }),
    ]);

    // 1. parseServerCliArgs accepts legacy CLAUDE_VM_TOKEN + CLAUDE_VM_TLS_CERT + CLAUDE_VM_TLS_KEY
    const legacyParsed = parseServerCliArgs(['--host', '127.0.0.1', '--port', '0'], {
      CLAUDE_VM_TOKEN: legacyToken,
      CLAUDE_VM_TLS_CERT: certAPath,
      CLAUDE_VM_TLS_KEY: keyAPath,
    });
    expect(legacyParsed.token).toBe(legacyToken);
    expect(legacyParsed.certPath).toBe(certAPath);
    expect(legacyParsed.keyPath).toBe(keyAPath);

    // 2. Canonical CLAUDE_VM_TUNNEL_TOKEN / CLAUDE_VM_CERT_PATH / CLAUDE_VM_KEY_PATH and CLAUDEDECK_* take precedence over legacy names
    const precedenceParsed = parseServerCliArgs([], {
      CLAUDE_VM_TUNNEL_TOKEN: 'canonical-token-12345678',
      CLAUDE_VM_TOKEN: legacyToken,
      CLAUDEDECK_CERT_PATH: '/etc/claudedeck/cert.pem',
      CLAUDE_VM_TLS_CERT: certAPath,
      CLAUDEDECK_KEY_PATH: '/etc/claudedeck/key.pem',
      CLAUDE_VM_TLS_KEY: keyAPath,
    });
    expect(precedenceParsed.token).toBe('canonical-token-12345678');
    expect(precedenceParsed.certPath).toBe('/etc/claudedeck/cert.pem');
    expect(precedenceParsed.keyPath).toBe('/etc/claudedeck/key.pem');

    // 3. parseServerCliArgs fails closed on short CLAUDE_VM_TOKEN or partial legacy TLS env vars
    expect(() => parseServerCliArgs([], { CLAUDE_VM_TOKEN: 'short' })).toThrow(
      /CLAUDE_VM_TOKEN requires a string of at least 8 characters/i,
    );
    expect(() => parseServerCliArgs([], { CLAUDE_VM_TLS_CERT: certAPath })).toThrow(
      /Fail-closed.*CLAUDE_VM_TLS_CERT/i,
    );
    expect(() => parseServerCliArgs([], { CLAUDE_VM_TLS_KEY: keyAPath })).toThrow(
      /Fail-closed.*CLAUDE_VM_TLS_KEY/i,
    );

    // 4. Boot startRemoteServer via parsed legacy config and verify pinned TunnelClient works
    const parsedInstance = await startRemoteServer(legacyParsed);
    running.push(parsedInstance);
    expect(parsedInstance.token).toBe(legacyToken);
    expect(parsedInstance.fingerprintSha256).toBe(tlsA.fingerprintSha256);

    const client = new TunnelClient({
      endpointUrl: parsedInstance.endpointUrl,
      pinnedCertSha256: tlsA.fingerprintSha256,
      token: legacyToken,
      sessionId: 'legacy-env-session',
    });
    await client.connect();
    expect((await client.ping()).pong).toBe(true);
    await client.close();

    // 5. Direct startRemoteServer() call picks up legacy process.env vars and fails closed on partial/mismatched TLS env vars
    const envKeys = [
      'CLAUDE_VM_TUNNEL_TOKEN',
      'CLAUDEDECK_TUNNEL_TOKEN',
      'CLAUDE_VM_TOKEN',
      'CLAUDE_VM_TUNNEL_TOKEN_FILE',
      'CLAUDEDECK_TUNNEL_TOKEN_FILE',
      'CLAUDE_VM_CERT_PATH',
      'CLAUDEDECK_CERT_PATH',
      'CLAUDE_VM_TLS_CERT',
      'CLAUDE_VM_KEY_PATH',
      'CLAUDEDECK_KEY_PATH',
      'CLAUDE_VM_TLS_KEY',
    ] as const;
    const savedEnv: Record<string, string | undefined> = {};
    for (const key of envKeys) {
      savedEnv[key] = process.env[key];
      delete process.env[key];
    }

    try {
      process.env.CLAUDE_VM_TOKEN = legacyToken;
      process.env.CLAUDE_VM_TLS_CERT = certAPath;
      process.env.CLAUDE_VM_TLS_KEY = keyAPath;

      const envInstance = await startRemoteServer({
        host: '127.0.0.1',
        port: 0,
        publicHost: '127.0.0.1',
      });
      running.push(envInstance);
      expect(envInstance.token).toBe(legacyToken);
      expect(envInstance.fingerprintSha256).toBe(tlsA.fingerprintSha256);

      // Partial legacy TLS keypair (only CLAUDE_VM_TLS_CERT set) fails closed
      delete process.env.CLAUDE_VM_TLS_KEY;
      await expect(
        startRemoteServer({ host: '127.0.0.1', port: 0 }),
      ).rejects.toThrow(/partial TLS keypair/i);

      // Partial legacy TLS keypair (only CLAUDE_VM_TLS_KEY set) fails closed
      delete process.env.CLAUDE_VM_TLS_CERT;
      process.env.CLAUDE_VM_TLS_KEY = keyAPath;
      await expect(
        startRemoteServer({ host: '127.0.0.1', port: 0 }),
      ).rejects.toThrow(/partial TLS keypair/i);

      // Mismatched legacy TLS cert + key (cert A with key B) fails closed on startup
      process.env.CLAUDE_VM_TLS_CERT = certAPath;
      process.env.CLAUDE_VM_TLS_KEY = keyBPath;
      await expect(
        startRemoteServer({ host: '127.0.0.1', port: 0 }),
      ).rejects.toThrow(/key values mismatch|mismatch/i);
    } finally {
      for (const key of envKeys) {
        if (savedEnv[key] === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = savedEnv[key];
        }
      }
    }
  });
});
