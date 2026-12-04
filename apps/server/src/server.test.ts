import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { TunnelClient } from '@claudedeck/tunnel';
import { afterEach, describe, expect, it } from 'vitest';
import {
  formatConnectionBanner,
  parseServerCliArgs,
  startRemoteServer,
  type RemoteServerInstance,
} from './index.js';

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
});
