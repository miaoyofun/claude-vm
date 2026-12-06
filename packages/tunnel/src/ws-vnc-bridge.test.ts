import { EventEmitter } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import WebSocket from 'ws';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { VNC_WS_AUTH_PROTOCOL_PREFIX, WsVncBridge } from './index.js';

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

    const unreachableErrors: Error[] = [];
    const bridge = new WsVncBridge({
      targetPort: closedPort,
      maxConnections: 1,
      onTargetUnreachable: (err) => {
        unreachableErrors.push(err);
      },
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
    expect(unreachableErrors).toHaveLength(1);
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
    const timeoutErrors: Array<Error & { code?: string }> = [];
    const bridge = new WsVncBridge({
      targetHost: '192.0.2.1',
      targetPort: 5902,
      allowNonLoopbackTarget: true,
      maxConnections: 1,
      connectTimeoutMs: 120,
      onTargetUnreachable: (err) => {
        timeoutErrors.push(err as Error & { code?: string });
      },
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
      expect(timeoutErrors).toHaveLength(1);
      expect(timeoutErrors[0]?.code).toBe('ETIMEDOUT');
    } finally {
      spy.mockRestore();
    }
  });

  it('preserves RFB 3.8 VncAuth (2), DesktopSize (-223), and ServerCutText/ClientCutText byte-for-byte across split TCP writes and binary WS frames', async () => {
    class ExactByteReader {
      private chunks: Buffer[] = [];
      private totalBytes = 0;
      private ended = false;
      private streamErr: Error | null = null;
      private waiter: (() => void) | null = null;

      public push(buf: Buffer): void {
        if (buf.length === 0) return;
        this.chunks.push(buf);
        this.totalBytes += buf.length;
        const w = this.waiter;
        this.waiter = null;
        w?.();
      }

      public end(): void {
        this.ended = true;
        const w = this.waiter;
        this.waiter = null;
        w?.();
      }

      public fail(err: Error): void {
        this.streamErr = err;
        const w = this.waiter;
        this.waiter = null;
        w?.();
      }

      public async readExact(count: number, timeoutMs = 5_000): Promise<Buffer> {
        const deadline = Date.now() + timeoutMs;
        while (this.totalBytes < count) {
          if (this.streamErr) throw this.streamErr;
          if (this.ended) {
            throw new Error(`Stream closed with ${this.totalBytes}/${count} bytes buffered`);
          }
          const remaining = deadline - Date.now();
          if (remaining <= 0) {
            throw new Error(`Timed out waiting for ${count} bytes (have ${this.totalBytes})`);
          }
          await new Promise<void>((resolve, reject) => {
            const timer = setTimeout(() => {
              this.waiter = null;
              reject(new Error(`Timed out waiting for ${count} bytes`));
            }, remaining);
            this.waiter = () => {
              clearTimeout(timer);
              resolve();
            };
          });
        }
        const merged = Buffer.concat(this.chunks, this.totalBytes);
        const out = Buffer.from(merged.subarray(0, count));
        const rest = merged.subarray(count);
        this.chunks = rest.length > 0 ? [rest] : [];
        this.totalBytes = rest.length;
        return out;
      }
    }

    const writeSplitTcp = async (
      socket: net.Socket,
      payload: Buffer,
      splitOffsets: readonly number[],
    ): Promise<void> => {
      let cursor = 0;
      for (const offset of splitOffsets) {
        if (offset > cursor && offset < payload.length) {
          socket.write(payload.subarray(cursor, offset));
          cursor = offset;
          await new Promise((r) => setTimeout(r, 8));
        }
      }
      if (cursor < payload.length) {
        socket.write(payload.subarray(cursor));
      }
    };

    const rfbVersion = Buffer.from('RFB 003.008\n', 'ascii');
    const vncChallenge = Buffer.from([
      0x00, 0x11, 0x22, 0x33, 0x7f, 0x80, 0x81, 0x9a,
      0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0xfe, 0xff,
    ]);
    const expectedVncResponse = Buffer.from(
      vncChallenge.map((b, idx) => (b ^ (0xa5 + idx)) & 0xff),
    );
    const desktopName = Buffer.from('ClaudeDeck Guest :2', 'ascii');
    const serverInitFrame = Buffer.alloc(24 + desktopName.length);
    serverInitFrame.writeUInt16BE(1280, 0);
    serverInitFrame.writeUInt16BE(720, 2);
    serverInitFrame[4] = 32; // bits-per-pixel
    serverInitFrame[5] = 24; // depth
    serverInitFrame[6] = 0; // big-endian-flag
    serverInitFrame[7] = 1; // true-color-flag
    serverInitFrame.writeUInt16BE(255, 8);
    serverInitFrame.writeUInt16BE(255, 10);
    serverInitFrame.writeUInt16BE(255, 12);
    serverInitFrame[14] = 16;
    serverInitFrame[15] = 8;
    serverInitFrame[16] = 0;
    serverInitFrame.writeUInt32BE(desktopName.length, 20);
    desktopName.copy(serverInitFrame, 24);

    // FramebufferUpdate with 1 DesktopSize (-223 = 0xFFFFFF21) pseudo-encoding rectangle: 1920x1080
    const desktopSizeFrame = Buffer.alloc(16);
    desktopSizeFrame[0] = 0; // FramebufferUpdate
    desktopSizeFrame[1] = 0; // padding
    desktopSizeFrame.writeUInt16BE(1, 2); // number-of-rectangles
    desktopSizeFrame.writeUInt16BE(0, 4); // x
    desktopSizeFrame.writeUInt16BE(0, 6); // y
    desktopSizeFrame.writeUInt16BE(1920, 8); // new width
    desktopSizeFrame.writeUInt16BE(1080, 10); // new height
    desktopSizeFrame.writeInt32BE(-223, 12); // DesktopSize pseudo-encoding

    // ServerCutText (type 3) with non-ASCII Latin-1 high bytes to verify raw binary transparency
    const serverCutTextPayload = Buffer.from([
      ...Buffer.from('guest-clip: caf', 'latin1'),
      0xe9, 0x20, 0xa3, 0x31, 0x30, 0x30, 0x20, 0xdf, 0xfc, 0x80, 0xff,
    ]);
    const serverCutTextFrame = Buffer.alloc(8 + serverCutTextPayload.length);
    serverCutTextFrame[0] = 3; // ServerCutText
    serverCutTextFrame.writeUInt32BE(serverCutTextPayload.length, 4);
    serverCutTextPayload.copy(serverCutTextFrame, 8);

    // ClientCutText (type 6) with non-ASCII Latin-1 high bytes
    const clientCutTextPayload = Buffer.from([
      ...Buffer.from('host-clip: r', 'latin1'),
      0xe9, 0x73, 0x75, 0x6d, 0xe9, 0x20, 0xe4, 0xf6, 0xfc, 0x00, 0xfe,
    ]);
    const clientCutTextFrame = Buffer.alloc(8 + clientCutTextPayload.length);
    clientCutTextFrame[0] = 6; // ClientCutText
    clientCutTextFrame.writeUInt32BE(clientCutTextPayload.length, 4);
    clientCutTextPayload.copy(clientCutTextFrame, 8);

    // Ack ServerCutText after server validates ClientCutText byte-for-byte
    const ackCutTextPayload = Buffer.from('CLIPBOARD_ACK_OK', 'latin1');
    const ackCutTextFrame = Buffer.alloc(8 + ackCutTextPayload.length);
    ackCutTextFrame[0] = 3;
    ackCutTextFrame.writeUInt32BE(ackCutTextPayload.length, 4);
    ackCutTextPayload.copy(ackCutTextFrame, 8);

    let resolveServerDone!: () => void;
    let rejectServerDone!: (err: Error) => void;
    const serverSessionDone = new Promise<void>((resolve, reject) => {
      resolveServerDone = resolve;
      rejectServerDone = reject;
    });

    const activeTcpSockets = new Set<net.Socket>();
    const rfbServer = net.createServer((socket) => {
      activeTcpSockets.add(socket);
      socket.setNoDelay(true);
      const tcpReader = new ExactByteReader();
      socket.on('data', (chunk: Buffer) => tcpReader.push(chunk));
      socket.on('close', () => {
        activeTcpSockets.delete(socket);
        tcpReader.end();
      });
      socket.on('error', (err) => {
        tcpReader.fail(err);
        socket.destroy();
      });

      void (async () => {
        // 1. ProtocolVersion 3.8 (split TCP write)
        await writeSplitTcp(socket, rfbVersion, [7]);
        const clientVersion = await tcpReader.readExact(12);
        if (!clientVersion.equals(rfbVersion)) {
          throw new Error(`Unexpected client RFB version: ${clientVersion.toString('hex')}`);
        }

        // 2. SecurityTypes: [1, 2 (VncAuth)]
        socket.write(Buffer.from([0x01, 0x02]));
        const selectedSec = await tcpReader.readExact(1);
        if (selectedSec[0] !== 0x02) {
          throw new Error(`Expected VncAuth (2), got ${String(selectedSec[0])}`);
        }

        // 3. 16-byte VncAuth challenge (split 7 + 9 bytes) -> verify 16-byte response -> SecurityResult=0
        await writeSplitTcp(socket, vncChallenge, [7]);
        const clientResponse = await tcpReader.readExact(16);
        if (!clientResponse.equals(expectedVncResponse)) {
          throw new Error('VncAuth 16-byte response mismatch');
        }
        await writeSplitTcp(socket, Buffer.from([0x00, 0x00, 0x00, 0x00]), [2]);

        // 4. ClientInit -> ServerInit (split TCP write)
        const clientInit = await tcpReader.readExact(1);
        if (clientInit[0] !== 0x01) {
          throw new Error(`Expected shared ClientInit=1, got ${String(clientInit[0])}`);
        }
        await writeSplitTcp(socket, serverInitFrame, [11, 24]);

        // 5. Client SetEncodings (Raw=0, DesktopSize=-223) + FramebufferUpdateRequest
        const setEncHead = await tcpReader.readExact(4);
        if (setEncHead[0] !== 2) {
          throw new Error(`Expected SetEncodings (2), got ${String(setEncHead[0])}`);
        }
        const encCount = setEncHead.readUInt16BE(2);
        const encPayload = await tcpReader.readExact(encCount * 4);
        const encodings: number[] = [];
        for (let i = 0; i < encCount; i += 1) {
          encodings.push(encPayload.readInt32BE(i * 4));
        }
        if (!encodings.includes(-223)) {
          throw new Error(`Client SetEncodings missing DesktopSize (-223): ${encodings.join(',')}`);
        }

        const fbuReq = await tcpReader.readExact(10);
        if (fbuReq[0] !== 3) {
          throw new Error(`Expected FramebufferUpdateRequest (3), got ${String(fbuReq[0])}`);
        }

        // 6. Send DesktopSize (-223) resize frame (split 5 + 11 bytes)
        await writeSplitTcp(socket, desktopSizeFrame, [5]);

        // 7. Send ServerCutText (split into 3 TCP chunks)
        await writeSplitTcp(socket, serverCutTextFrame, [4, 12]);

        // 8. Receive ClientCutText sent across split binary WS frames and verify byte-for-byte
        const cutHead = await tcpReader.readExact(8);
        if (cutHead[0] !== 6) {
          throw new Error(`Expected ClientCutText (6), got ${String(cutHead[0])}`);
        }
        const cutLen = cutHead.readUInt32BE(4);
        const cutBody = await tcpReader.readExact(cutLen);
        if (!cutBody.equals(clientCutTextPayload)) {
          throw new Error(
            `ClientCutText payload mismatch: got ${cutBody.toString('hex')}, expected ${clientCutTextPayload.toString('hex')}`,
          );
        }

        // 9. Send final ServerCutText ack (split)
        await writeSplitTcp(socket, ackCutTextFrame, [6, 13]);
        resolveServerDone();
      })().catch((err: unknown) => {
        rejectServerDone(err instanceof Error ? err : new Error(String(err)));
        socket.destroy();
      });
    });

    await new Promise<void>((resolve, reject) => {
      rfbServer.once('error', reject);
      rfbServer.listen(0, '127.0.0.1', () => {
        rfbServer.removeListener('error', reject);
        resolve();
      });
    });
    const rfbPort = (rfbServer.address() as net.AddressInfo).port;
    servers.push({
      port: rfbPort,
      connectionCount: () => 1,
      close: async () => {
        for (const s of activeTcpSockets) {
          s.destroy();
        }
        activeTcpSockets.clear();
        await new Promise<void>((resolve) => rfbServer.close(() => resolve()));
      },
    });

    const bridge = new WsVncBridge({ targetPort: rfbPort });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    const ws = new WebSocket(endpoint.wsUrl, {
      headers: { Authorization: `Bearer ${endpoint.token}` },
    });
    openSockets.push(ws);

    let binaryFramesReceived = 0;
    let textFramesReceived = 0;
    const wsReader = new ExactByteReader();
    ws.on('message', (data: WebSocket.RawData, isBinary: boolean) => {
      if (isBinary) binaryFramesReceived += 1;
      else textFramesReceived += 1;
      const buf = Buffer.isBuffer(data)
        ? data
        : Array.isArray(data)
          ? Buffer.concat(data)
          : Buffer.from(data as ArrayBuffer);
      wsReader.push(buf);
    });
    ws.on('close', () => wsReader.end());
    ws.on('error', (err) => wsReader.fail(err));

    await new Promise<void>((resolve, reject) => {
      ws.once('open', () => resolve());
      ws.once('error', reject);
    });

    // 1. ProtocolVersion 3.8
    const srvVer = await wsReader.readExact(12);
    expect(srvVer.equals(rfbVersion)).toBe(true);
    ws.send(rfbVersion.subarray(0, 4), { binary: true });
    ws.send(rfbVersion.subarray(4), { binary: true });

    // 2. Security handshake -> VncAuth (2)
    const secTypes = await wsReader.readExact(2);
    expect(secTypes).toEqual(Buffer.from([0x01, 0x02]));
    ws.send(Buffer.from([0x02]), { binary: true });

    // 3. Receive 16-byte challenge -> send 16-byte response (split across 2 binary WS frames) -> SecurityResult=0
    const receivedChallenge = await wsReader.readExact(16);
    expect(receivedChallenge.equals(vncChallenge)).toBe(true);
    ws.send(expectedVncResponse.subarray(0, 6), { binary: true });
    ws.send(expectedVncResponse.subarray(6), { binary: true });

    const secResult = await wsReader.readExact(4);
    expect(secResult.readUInt32BE(0)).toBe(0);

    // 4. ClientInit -> ServerInit
    ws.send(Buffer.from([0x01]), { binary: true });
    const srvInitHead = await wsReader.readExact(24);
    expect(srvInitHead.readUInt16BE(0)).toBe(1280);
    expect(srvInitHead.readUInt16BE(2)).toBe(720);
    const nameLen = srvInitHead.readUInt32BE(20);
    const srvName = await wsReader.readExact(nameLen);
    expect(Buffer.concat([srvInitHead, srvName]).equals(serverInitFrame)).toBe(true);

    // 5. Send SetEncodings (Raw=0, DesktopSize=-223) + FramebufferUpdateRequest
    const setEncodings = Buffer.alloc(12);
    setEncodings[0] = 2; // SetEncodings
    setEncodings.writeUInt16BE(2, 2); // count = 2
    setEncodings.writeInt32BE(0, 4); // Raw
    setEncodings.writeInt32BE(-223, 8); // DesktopSize
    const fbuRequest = Buffer.alloc(10);
    fbuRequest[0] = 3; // FramebufferUpdateRequest
    fbuRequest[1] = 0; // non-incremental
    fbuRequest.writeUInt16BE(1280, 6);
    fbuRequest.writeUInt16BE(720, 8);
    ws.send(setEncodings, { binary: true });
    ws.send(fbuRequest, { binary: true });

    // 6. Receive DesktopSize (-223) resize frame byte-for-byte
    const resizeFrame = await wsReader.readExact(16);
    expect(resizeFrame.equals(desktopSizeFrame)).toBe(true);
    expect(resizeFrame[0]).toBe(0);
    expect(resizeFrame.readUInt16BE(2)).toBe(1);
    expect(resizeFrame.readUInt16BE(8)).toBe(1920);
    expect(resizeFrame.readUInt16BE(10)).toBe(1080);
    expect(resizeFrame.readInt32BE(12)).toBe(-223);

    // 7. Receive ServerCutText byte-for-byte
    const srvCutHead = await wsReader.readExact(8);
    expect(srvCutHead[0]).toBe(3);
    const srvCutLen = srvCutHead.readUInt32BE(4);
    const srvCutBody = await wsReader.readExact(srvCutLen);
    expect(srvCutBody.equals(serverCutTextPayload)).toBe(true);

    // 8. Send ClientCutText across 3 split binary WS frames
    ws.send(clientCutTextFrame.subarray(0, 5), { binary: true });
    ws.send(clientCutTextFrame.subarray(5, 14), { binary: true });
    ws.send(clientCutTextFrame.subarray(14), { binary: true });

    // 9. Receive final ServerCutText ack & confirm server verified every byte
    const ackHead = await wsReader.readExact(8);
    expect(ackHead[0]).toBe(3);
    const ackLen = ackHead.readUInt32BE(4);
    const ackBody = await wsReader.readExact(ackLen);
    expect(ackBody.equals(ackCutTextPayload)).toBe(true);

    await serverSessionDone;
    expect(binaryFramesReceived).toBeGreaterThan(0);
    expect(textFramesReceived).toBe(0);
  });

  it('prevents TCP backpressure deadlock by resuming tcp on WebSocket net.Socket drain and 50ms safety check', async () => {
    const rfb = await startMockRfbServer();
    servers.push(rfb);

    const bridge = new WsVncBridge({
      targetPort: rfb.port,
      wsHighWaterMarkBytes: 2048,
      maxConnections: 2,
    });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    let pauseCount = 0;
    let resumeCount = 0;
    const fakeTcp = Object.assign(new EventEmitter(), {
      destroyed: false,
      writable: true,
      setNoDelay: () => fakeTcp,
      pause: () => {
        pauseCount += 1;
        return fakeTcp;
      },
      resume: () => {
        resumeCount += 1;
        return fakeTcp;
      },
      write: () => true,
      destroy: () => {
        if (!fakeTcp.destroyed) {
          fakeTcp.destroyed = true;
          fakeTcp.emit('close');
        }
        return fakeTcp;
      },
    });

    const createConnSpy = vi
      .spyOn(net, 'createConnection')
      .mockReturnValueOnce(fakeTcp as unknown as net.Socket);

    try {
      const ws = new WebSocket(endpoint.wsUrl, {
        headers: { Authorization: `Bearer ${endpoint.token}` },
      });
      openSockets.push(ws);

      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      fakeTcp.emit('connect');

      // Find the server-side WebSocket and simulate high writableLength AFTER ws.send's callback has already fired
      const serverWss = (bridge as unknown as { wss: { clients: Set<WebSocket> } }).wss;
      const serverWs = Array.from(serverWss.clients)[0]!;
      expect(serverWs).toBeTruthy();

      const rawWsSocket = (serverWs as unknown as { _socket: net.Socket })._socket;
      let simulatedWritableLength = 8192;
      Object.defineProperty(rawWsSocket, 'writableLength', {
        configurable: true,
        get: () => simulatedWritableLength,
      });

      // Emit a TCP chunk: ws.send callback fires while simulatedWritableLength (8192) > lowWaterMark (1024),
      // so without the drain / 50ms timer fix, tcp would stay paused forever!
      fakeTcp.emit('data', Buffer.alloc(64, 0x41));
      expect(pauseCount).toBe(1);
      expect(resumeCount).toBe(0);

      // Case 1: Drop writableLength below low-water mark and emit 'drain' on rawWsSocket -> immediate resume!
      simulatedWritableLength = 0;
      rawWsSocket.emit('drain');
      expect(resumeCount).toBe(1);

      // Case 2: Pause again, drop writableLength to 0 WITHOUT emitting 'drain' -> 50ms safety timer resumes tcp!
      simulatedWritableLength = 8192;
      fakeTcp.emit('data', Buffer.alloc(64, 0x42));
      expect(pauseCount).toBe(2);
      expect(resumeCount).toBe(1);

      simulatedWritableLength = 0;
      await waitForCondition(() => resumeCount === 2, 1_000);
      expect(resumeCount).toBe(2);

      // Closing cleans up drain listener and safety timer cleanly
      ws.close();
      await waitForCondition(() => bridge.getActiveConnectionCount() === 0);
    } finally {
      createConnSpy.mockRestore();
    }
  });

  it('authenticates via Sec-WebSocket-Protocol (claudedeck-vnc-v1.<token>), tightens file:// origin check, caps maxPayload at 4.5 MiB, and pauses ws while tcp.connecting', async () => {
    const rfb = await startMockRfbServer();
    servers.push(rfb);

    const bridge = new WsVncBridge({
      targetPort: rfb.port,
      maxConnections: 3,
      maxFailedAuthAttempts: 3,
    });
    bridges.push(bridge);
    const endpoint = await bridge.start();

    // 1. Subprotocol auth: [subprotoToken, 'binary'] and ['binary', subprotoToken] BOTH echo ONLY 'binary'
    //    (NEVER echoing the secret claudedeck-vnc-v1.<token> back in HTTP 101 response headers!)
    const subprotoToken = `${VNC_WS_AUTH_PROTOCOL_PREFIX}${endpoint.token}`;
    let upgradeResponseProtocolHeader = '';
    const wsSubproto = new WebSocket(endpoint.wsUrl, [subprotoToken, 'binary']);
    wsSubproto.once('upgrade', (res) => {
      const h = res.headers['sec-websocket-protocol'];
      upgradeResponseProtocolHeader = Array.isArray(h) ? h.join(',') : (h ?? '');
    });
    openSockets.push(wsSubproto);
    const g1 = waitForNextWsMessage(wsSubproto);
    await new Promise<void>((resolve, reject) => {
      wsSubproto.once('open', () => resolve());
      wsSubproto.once('error', reject);
    });
    expect(wsSubproto.protocol).toBe('binary');
    expect(upgradeResponseProtocolHeader).toBe('binary');
    expect(upgradeResponseProtocolHeader).not.toContain(endpoint.token);
    expect((await g1).toString('ascii')).toBe('RFB 003.008\n');

    // 2. Subprotocol auth with ['binary', subprotoToken] + query string auth with ['binary']
    const wsBinarySub = new WebSocket(endpoint.wsUrl, ['binary', subprotoToken]);
    openSockets.push(wsBinarySub);
    const g2 = waitForNextWsMessage(wsBinarySub);
    await new Promise<void>((resolve, reject) => {
      wsBinarySub.once('open', () => resolve());
      wsBinarySub.once('error', reject);
    });
    expect(wsBinarySub.protocol).toBe('binary');
    expect((await g2).toString('ascii')).toBe('RFB 003.008\n');

    const wsQueryBinary = new WebSocket(
      `${endpoint.wsUrl}?token=${encodeURIComponent(endpoint.token)}`,
      ['binary'],
    );
    openSockets.push(wsQueryBinary);
    const g3 = waitForNextWsMessage(wsQueryBinary);
    await new Promise<void>((resolve, reject) => {
      wsQueryBinary.once('open', () => resolve());
      wsQueryBinary.once('error', reject);
    });
    expect(wsQueryBinary.protocol).toBe('binary');
    expect((await g3).toString('ascii')).toBe('RFB 003.008\n');

    wsSubproto.close();
    wsBinarySub.close();
    wsQueryBinary.close();
    await waitForCondition(() => bridge.getActiveConnectionCount() === 0);

    // 3. Invalid subprotocol token is rejected with 401 before upgrade
    const badProtoStatus = await new Promise<number>((resolve, reject) => {
      const badWs = new WebSocket(endpoint.wsUrl, [
        `${VNC_WS_AUTH_PROTOCOL_PREFIX}wrong-subprotocol-token-999999`,
      ]);
      badWs.once('unexpected-response', (_req, res) => {
        const code = res.statusCode ?? 0;
        res.resume();
        badWs.terminate();
        resolve(code);
      });
      badWs.once('open', () => {
        badWs.terminate();
        reject(new Error('Expected wrong subprotocol token to fail'));
      });
      badWs.once('error', reject);
    });
    expect(badProtoStatus).toBe(401);

    // 4. Non-exact file:// origins (e.g. file:///etc/passwd or file://evil.host) are rejected with 403
    for (const badFileOrigin of ['file:///etc/passwd', 'file://evil.example/index.html']) {
      const status = await expectWsUpgradeRejected(endpoint.wsUrl, {
        Authorization: `Bearer ${endpoint.token}`,
        Origin: badFileOrigin,
      });
      expect(status).toBe(403);
    }

    // 5. 4 MiB Extended Clipboard frame succeeds while > 4.5 MiB frame triggers maxPayload termination
    const ws4MiB = new WebSocket(endpoint.wsUrl, ['binary', subprotoToken]);
    openSockets.push(ws4MiB);
    const g4 = waitForNextWsMessage(ws4MiB);
    await new Promise<void>((resolve, reject) => {
      ws4MiB.once('open', () => resolve());
      ws4MiB.once('error', reject);
    });
    expect((await g4).toString('ascii')).toBe('RFB 003.008\n');
    const fourMiB = Buffer.alloc(4 * 1024 * 1024, 0x58);
    const echo4MiB = new Promise<number>((resolve, reject) => {
      let total = 0;
      const expected = fourMiB.length + 4; // 'ACK:' + 4 MiB
      const t = setTimeout(() => reject(new Error('Timed out echoing 4 MiB frame')), 5_000);
      ws4MiB.on('message', (data: WebSocket.RawData) => {
        const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer);
        total += chunk.length;
        if (total >= expected) {
          clearTimeout(t);
          resolve(total);
        }
      });
    });
    ws4MiB.send(fourMiB, { binary: true });
    expect(await echo4MiB).toBeGreaterThanOrEqual(fourMiB.length + 4);
    ws4MiB.close();
    await waitForCondition(() => bridge.getActiveConnectionCount() === 0);

    const wsOversized = new WebSocket(endpoint.wsUrl, ['binary', subprotoToken]);
    openSockets.push(wsOversized);
    wsOversized.on('error', () => {
      // ignore ECONNRESET if server terminates mid-write of 5 MiB frame
    });
    await new Promise<void>((resolve, reject) => {
      wsOversized.once('open', () => resolve());
      wsOversized.once('error', reject);
    });
    const closedOnOversized = new Promise<number>((resolve) => {
      wsOversized.once('close', (code) => resolve(code));
    });
    wsOversized.send(Buffer.alloc(5 * 1024 * 1024, 0x61), { binary: true });
    const oversizedCloseCode = await closedOnOversized;
    expect([1006, 1009]).toContain(oversizedCloseCode);
    await waitForCondition(() => bridge.getActiveConnectionCount() === 0);

    // 6. Pauses server WebSocket while tcp.connecting === true and resumes on tcp 'connect'
    const fakeConnectingTcp = Object.assign(new EventEmitter(), {
      connecting: true,
      destroyed: false,
      writable: true,
      setNoDelay: () => fakeConnectingTcp,
      pause: () => fakeConnectingTcp,
      resume: () => fakeConnectingTcp,
      write: () => true,
      destroy: () => {
        if (!fakeConnectingTcp.destroyed) {
          fakeConnectingTcp.destroyed = true;
          fakeConnectingTcp.emit('close');
        }
        return fakeConnectingTcp;
      },
    });

    const connSpy = vi
      .spyOn(net, 'createConnection')
      .mockReturnValueOnce(fakeConnectingTcp as unknown as net.Socket);
    try {
      const wsPausedCheck = new WebSocket(endpoint.wsUrl, ['binary', subprotoToken]);
      openSockets.push(wsPausedCheck);
      await new Promise<void>((resolve, reject) => {
        wsPausedCheck.once('open', () => resolve());
        wsPausedCheck.once('error', reject);
      });

      const serverWss = (bridge as unknown as { wss: { clients: Set<WebSocket> } }).wss;
      const serverWs = Array.from(serverWss.clients)[0]!;
      expect(serverWs.isPaused).toBe(true);

      fakeConnectingTcp.connecting = false;
      fakeConnectingTcp.emit('connect');
      expect(serverWs.isPaused).toBe(false);

      wsPausedCheck.close();
      await waitForCondition(() => bridge.getActiveConnectionCount() === 0);
    } finally {
      connSpy.mockRestore();
    }
  });
});
