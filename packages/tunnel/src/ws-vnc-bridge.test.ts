import { EventEmitter } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import WebSocket from 'ws';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WsVncBridge } from './index.js';

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 2_000,
  intervalMs = 15,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  if (!predicate()) {
    throw new Error(`Condition did not become true within ${timeoutMs}ms`);
  }
}

interface MockRfbServer {
  port: number;
  connectionCount: () => number;
  close: () => Promise<void>;
}

async function startMockRfbServer(options?: { echoPrefix?: string }): Promise<MockRfbServer> {
  const echoPrefix = options?.echoPrefix ?? 'ACK:';
  let connections = 0;
  const activeSockets = new Set<net.Socket>();

  const server = net.createServer((socket) => {
    connections += 1;
    activeSockets.add(socket);
    socket.setNoDelay(true);
    socket.on('close', () => activeSockets.delete(socket));
    socket.on('error', () => socket.destroy());

    // Emit standard RFB 3.8 server protocol greeting immediately upon connect
    socket.write(Buffer.from('RFB 003.008\n', 'ascii'));

    // Echo client binary RFB frames back (optionally with prefix)
    socket.on('data', (chunk: Buffer) => {
      if (echoPrefix.length > 0) {
        socket.write(Buffer.concat([Buffer.from(echoPrefix, 'ascii'), chunk]));
      } else {
        socket.write(chunk);
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind mock RFB TCP server');
  }

  return {
    port: addr.port,
    connectionCount: () => connections,
    close: async () => {
      for (const s of activeSockets) {
        s.destroy();
      }
      activeSockets.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function waitForNextWsMessage(ws: WebSocket, timeoutMs = 5_000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timed out waiting for WebSocket message after ${timeoutMs}ms`));
    }, timeoutMs);

    const onMessage = (data: WebSocket.RawData) => {
      cleanup();
      const buf = Buffer.isBuffer(data)
        ? data
        : Array.isArray(data)
          ? Buffer.concat(data)
          : Buffer.from(data as ArrayBuffer);
      resolve(buf);
    };

    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };

    const onClose = () => {
      cleanup();
      reject(new Error('WebSocket closed before message arrived'));
    };

    const cleanup = () => {
      clearTimeout(timer);
      ws.off('message', onMessage);
      ws.off('error', onError);
      ws.off('close', onClose);
    };

    ws.once('message', onMessage);
    ws.once('error', onError);
    ws.once('close', onClose);
  });
}

function expectWsUpgradeRejected(
  url: string,
  headers?: Record<string, string>,
): Promise<number> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    let settled = false;

    ws.once('unexpected-response', (_req, res) => {
      if (settled) return;
      settled = true;
      const status = res.statusCode ?? 0;
      res.resume();
      ws.terminate();
      resolve(status);
    });

    ws.once('open', () => {
      if (settled) return;
      settled = true;
      ws.terminate();
      reject(new Error(`Expected WebSocket upgrade to fail for ${url}, but it opened`));
    });

    ws.once('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

describe('WsVncBridge', () => {
  const bridges: WsVncBridge[] = [];
  const servers: MockRfbServer[] = [];
  const openSockets: WebSocket[] = [];

  afterEach(async () => {
    while (openSockets.length > 0) {
      const ws = openSockets.pop()!;
      try {
        ws.terminate();
      } catch {
        // ignore
      }
    }
    while (bridges.length > 0) {
      const bridge = bridges.pop()!;
      await bridge.stop();
    }
    while (servers.length > 0) {
      const srv = servers.pop()!;
      await srv.close();
    }
  });

  it('bridges binary RFB frames end-to-end with Bearer header and ?token query auth on 127.0.0.1', async () => {
    const rfb = await startMockRfbServer();
    servers.push(rfb);

    const bridge = new WsVncBridge({ targetPort: rfb.port });
    bridges.push(bridge);

    const endpoint = await bridge.start();
    expect(endpoint.wsUrl).toBe(`ws://127.0.0.1:${endpoint.port}/vnc`);
    expect(endpoint.port).toBeGreaterThan(0);
    // 256-bit random base64url token = 43 characters
    expect(endpoint.token.length).toBeGreaterThanOrEqual(43);

    // 1. Authenticate via Authorization: Bearer header
    const wsHeader = new WebSocket(endpoint.wsUrl, {
      headers: { Authorization: `Bearer ${endpoint.token}` },
    });
    openSockets.push(wsHeader);

    const greeting1Promise = waitForNextWsMessage(wsHeader);
    await new Promise<void>((resolve, reject) => {
      wsHeader.once('open', () => resolve());
      wsHeader.once('error', reject);
    });

    const greeting1 = await greeting1Promise;
    expect(greeting1.toString('ascii')).toBe('RFB 003.008\n');

    const binaryPayload = Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x42, 0x99]);
    const echo1Promise = waitForNextWsMessage(wsHeader);
    wsHeader.send(binaryPayload, { binary: true });
    const echo1 = await echo1Promise;
    expect(echo1).toEqual(Buffer.concat([Buffer.from('ACK:', 'ascii'), binaryPayload]));

    // 2. Authenticate via ?token= query parameter concurrently (maxConnections default = 2)
    const wsQuery = new WebSocket(
      `${endpoint.wsUrl}?token=${encodeURIComponent(endpoint.token)}`,
    );
    openSockets.push(wsQuery);

    const greeting2Promise = waitForNextWsMessage(wsQuery);
    await new Promise<void>((resolve, reject) => {
      wsQuery.once('open', () => resolve());
      wsQuery.once('error', reject);
    });
    expect((await greeting2Promise).toString('ascii')).toBe('RFB 003.008\n');
    expect(bridge.getActiveConnectionCount()).toBe(2);

    // 3. Exceeding maxConnections (2) is rejected with 503 Service Unavailable before upgrade
    const overLimitStatus = await expectWsUpgradeRejected(endpoint.wsUrl, {
      Authorization: `Bearer ${endpoint.token}`,
    });
    expect(overLimitStatus).toBe(503);
    expect(rfb.connectionCount()).toBe(2);

    // 4. Clean teardown closes active clients and releases server
    const closePromise = new Promise<void>((resolve) => wsHeader.once('close', () => resolve()));
    await bridge.stop();
    await closePromise;
    expect(bridge.getActiveConnectionCount()).toBe(0);
    expect(bridge.getEndpoint()).toBeNull();
  });

  it('rejects missing/invalid tokens with 401 before upgrading and never touches target TCP port', async () => {
    const rfb = await startMockRfbServer();
    servers.push(rfb);

    const bridge = new WsVncBridge({
      targetPort: rfb.port,
      token: 'fixed-vnc-bridge-secret-token-0123456789',
    });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    const missingStatus = await expectWsUpgradeRejected(endpoint.wsUrl);
    expect(missingStatus).toBe(401);

    const badHeaderStatus = await expectWsUpgradeRejected(endpoint.wsUrl, {
      Authorization: 'Bearer wrong-token-value-123456',
    });
    expect(badHeaderStatus).toBe(401);

    const badQueryStatus = await expectWsUpgradeRejected(
      `${endpoint.wsUrl}?token=wrong-query-token-123456`,
    );
    expect(badQueryStatus).toBe(401);

    const wrongPathStatus = await expectWsUpgradeRejected(
      `ws://127.0.0.1:${endpoint.port}/wrong?token=${endpoint.token}`,
    );
    expect(wrongPathStatus).toBe(404);

    // Non-upgrade HTTP request returns 426 Upgrade Required
    const httpStatus = await new Promise<number>((resolve, reject) => {
      const req = http.get(`http://127.0.0.1:${endpoint.port}/vnc`, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
      req.on('error', reject);
    });
    expect(httpStatus).toBe(426);

    // Crucially: zero TCP connections ever reached the backend VNC server!
    expect(rfb.connectionCount()).toBe(0);
  });

  it('handles unreachable TCP target and backpressure cleanly without crashing the host process', async () => {
    // Obtain a guaranteed closed ephemeral TCP port
    const tempServer = net.createServer();
    await new Promise<void>((resolve) => tempServer.listen(0, '127.0.0.1', () => resolve()));
    const closedPort = (tempServer.address() as net.AddressInfo).port;
    await new Promise<void>((resolve) => tempServer.close(() => resolve()));

    const bridge = new WsVncBridge({
      targetPort: closedPort,
      maxConnections: 1,
    });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    const ws = new WebSocket(endpoint.wsUrl, {
      headers: { Authorization: `Bearer ${endpoint.token}` },
    });
    openSockets.push(ws);

    await new Promise<void>((resolve) => {
      ws.once('close', () => resolve());
      ws.once('error', () => resolve());
    });

    // Wait for session cleanup after TCP ECONNREFUSED
    await waitForCondition(() => bridge.getActiveConnectionCount() === 0);
    expect(bridge.getActiveConnectionCount()).toBe(0);
    await bridge.stop();
  });

  it('transfers large binary chunks cleanly through backpressure thresholds', async () => {
    const rfb = await startMockRfbServer({ echoPrefix: '' });
    servers.push(rfb);

    const bridge = new WsVncBridge({
      targetPort: rfb.port,
      wsHighWaterMarkBytes: 4096,
    });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    const ws = new WebSocket(endpoint.wsUrl, {
      headers: { Authorization: `Bearer ${endpoint.token}` },
    });
    openSockets.push(ws);

    const greetingPromise = waitForNextWsMessage(ws);
    await new Promise<void>((resolve, reject) => {
      ws.once('open', () => resolve());
      ws.once('error', reject);
    });
    expect((await greetingPromise).toString('ascii')).toBe('RFB 003.008\n');

    const largeFrame = Buffer.alloc(256 * 1024);
    for (let i = 0; i < largeFrame.length; i += 1) {
      largeFrame[i] = i & 0xff;
    }
    const receivedChunks: Buffer[] = [];
    let receivedLen = 0;
    const expectedLen = largeFrame.length;

    const allReceived = new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out waiting for large frame')), 5_000);
      ws.on('message', (data: WebSocket.RawData) => {
        const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer);
        receivedChunks.push(chunk);
        receivedLen += chunk.length;
        if (receivedLen >= expectedLen) {
          clearTimeout(timer);
          resolve(Buffer.concat(receivedChunks));
        }
      });
    });

    ws.send(largeFrame, { binary: true });
    const full = await allReceived;
    expect(full.length).toBe(largeFrame.length);
    expect(full.equals(largeFrame)).toBe(true);
  });

  it('does not leak pendingUpgrades on malformed WebSocket upgrade handshakes and serializes concurrent start()', async () => {
    const rfb = await startMockRfbServer();
    servers.push(rfb);

    const bridge = new WsVncBridge({
      targetPort: rfb.port,
      maxConnections: 1,
    });
    bridges.push(bridge);

    // Concurrent start() calls must serialize onto a single bound port and identical token
    const [ep1, ep2] = await Promise.all([bridge.start(), bridge.start()]);
    expect(ep1).toEqual(ep2);

    // Send a malformed HTTP Upgrade request (valid token, missing Sec-WebSocket-Key)
    // so ws.handleUpgrade aborts without firing its success callback
    await new Promise<void>((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: ep1.port }, () => {
        sock.write(
          `GET /vnc HTTP/1.1\r\nHost: 127.0.0.1:${ep1.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAuthorization: Bearer ${ep1.token}\r\n\r\n`,
        );
      });
      sock.on('data', () => {});
      sock.once('close', () => resolve());
      sock.once('error', () => resolve());
      setTimeout(() => {
        sock.destroy();
        reject(new Error('Malformed upgrade socket did not close promptly'));
      }, 2_000);
    });

    // Verify maxConnections=1 slot was NOT leaked after malformed upgrade closed
    await waitForCondition(() => bridge.getActiveConnectionCount() === 0);
    const ws = new WebSocket(ep1.wsUrl, {
      headers: { Authorization: `Bearer ${ep1.token}` },
    });
    openSockets.push(ws);

    const greetingPromise = waitForNextWsMessage(ws);
    await new Promise<void>((resolve, reject) => {
      ws.once('open', () => resolve());
      ws.once('error', reject);
    });
    expect((await greetingPromise).toString('ascii')).toBe('RFB 003.008\n');
    expect(bridge.getActiveConnectionCount()).toBe(1);
  });

  it('enforces loopback targetHost default, >=16-char custom token, Origin allowlist, and per-IP failed auth 429 rate-limiting', async () => {
    const rfb = await startMockRfbServer();
    servers.push(rfb);

    // 1. Rejects non-loopback targetHost unless allowNonLoopbackTarget: true
    expect(() => new WsVncBridge({ targetHost: '192.168.1.50', targetPort: rfb.port })).toThrow(
      /loopback/i,
    );
    expect(
      () =>
        new WsVncBridge({
          targetHost: '192.168.1.50',
          targetPort: rfb.port,
          allowNonLoopbackTarget: true,
        }),
    ).not.toThrow();

    // 2. Rejects short (<16 char) custom tokens
    expect(
      () =>
        new WsVncBridge({
          targetPort: rfb.port,
          token: 'short-token-12',
        }),
    ).toThrow(/16 characters/i);

    // 3. Enforces Origin allowlist and per-IP failed auth rate-limiting (429)
    const bridge = new WsVncBridge({
      targetPort: rfb.port,
      maxFailedAuthAttempts: 2,
      authLockoutWindowMs: 5_000,
    });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    // Disallowed Origins are rejected with 403 Forbidden
    const evilOriginStatus = await expectWsUpgradeRejected(endpoint.wsUrl, {
      Authorization: `Bearer ${endpoint.token}`,
      Origin: 'https://evil.example',
    });
    expect(evilOriginStatus).toBe(403);

    const spoofOriginStatus = await expectWsUpgradeRejected(endpoint.wsUrl, {
      Authorization: `Bearer ${endpoint.token}`,
      Origin: 'http://localhost.evil.com:5173',
    });
    expect(spoofOriginStatus).toBe(403);

    // Sandboxed/opaque Origin: null MUST be rejected with 403 Forbidden
    const nullOriginStatus = await expectWsUpgradeRejected(endpoint.wsUrl, {
      Authorization: `Bearer ${endpoint.token}`,
      Origin: 'null',
    });
    expect(nullOriginStatus).toBe(403);

    const emptyOriginStatus = await expectWsUpgradeRejected(endpoint.wsUrl, {
      Authorization: `Bearer ${endpoint.token}`,
      Origin: '',
    });
    expect(emptyOriginStatus).toBe(403);

    // Allowed Origins (http://localhost:*, http://127.0.0.1:*, app://, file://) succeed
    for (const allowedOrigin of [
      'http://localhost:5173',
      'http://127.0.0.1:8080',
      'app://claudedeck',
      'file://',
    ]) {
      const ws = new WebSocket(endpoint.wsUrl, {
        headers: {
          Authorization: `Bearer ${endpoint.token}`,
          Origin: allowedOrigin,
        },
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      ws.terminate();
      await waitForCondition(() => bridge.getActiveConnectionCount() === 0);
    }

    // Two bad tokens return 401; third triggers 429 Too Many Requests
    expect(
      await expectWsUpgradeRejected(endpoint.wsUrl, { Authorization: 'Bearer bad-token-1' }),
    ).toBe(401);
    expect(
      await expectWsUpgradeRejected(endpoint.wsUrl, { Authorization: 'Bearer bad-token-2' }),
    ).toBe(401);
    expect(
      await expectWsUpgradeRejected(endpoint.wsUrl, {
        Authorization: `Bearer ${endpoint.token}`,
      }),
    ).toBe(429);
  });

  it('releases maxConnections slot promptly when outbound TCP connect times out', async () => {
    const bridge = new WsVncBridge({
      targetHost: '192.0.2.1',
      targetPort: 5902,
      allowNonLoopbackTarget: true,
      maxConnections: 1,
      connectTimeoutMs: 120,
    });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    let destroyedCount = 0;
    const fakeHangingSocket = Object.assign(new EventEmitter(), {
      destroyed: false,
      writable: false,
      setNoDelay: () => fakeHangingSocket,
      pause: () => fakeHangingSocket,
      resume: () => fakeHangingSocket,
      write: () => false,
      destroy: () => {
        if (!fakeHangingSocket.destroyed) {
          fakeHangingSocket.destroyed = true;
          destroyedCount += 1;
          fakeHangingSocket.emit('close');
        }
        return fakeHangingSocket;
      },
    });

    const spy = vi
      .spyOn(net, 'createConnection')
      .mockReturnValueOnce(fakeHangingSocket as unknown as net.Socket);

    try {
      const ws = new WebSocket(endpoint.wsUrl, {
        headers: { Authorization: `Bearer ${endpoint.token}` },
      });
      openSockets.push(ws);

      const closed = new Promise<void>((resolve) => {
        ws.once('close', () => resolve());
        ws.once('error', () => resolve());
      });
      await closed;
      await waitForCondition(() => bridge.getActiveConnectionCount() === 0);

      expect(destroyedCount).toBe(1);
      expect(bridge.getActiveConnectionCount()).toBe(0);
    } finally {
      spy.mockRestore();
    }
  });
});
