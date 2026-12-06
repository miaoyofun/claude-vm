import crypto from 'node:crypto';
import http, { type IncomingMessage } from 'node:http';
import net from 'node:net';
import type { Duplex } from 'node:stream';
import WebSocket, { WebSocketServer, type RawData } from 'ws';
import { verifyBearerTokenConstantTime } from './cert-pin.js';

const DEFAULT_TARGET_HOST = '127.0.0.1';
const DEFAULT_MAX_CONNECTIONS = 2;
const DEFAULT_WS_HIGH_WATER_MARK_BYTES = 512 * 1024;
const MAX_WS_PAYLOAD_BYTES = 4.5 * 1024 * 1024;
export const VNC_WS_AUTH_PROTOCOL_PREFIX = 'claudedeck-vnc-v1.';
const MIN_CUSTOM_TOKEN_LENGTH = 16;
const DEFAULT_MAX_FAILED_AUTH_ATTEMPTS = 10;
const DEFAULT_AUTH_LOCKOUT_WINDOW_MS = 60_000;
const MAX_TRACKED_AUTH_IPS = 4096;
const REJECTION_DESTROY_FALLBACK_MS = 250;
const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const BACKPRESSURE_SAFETY_CHECK_INTERVAL_MS = 50;

export interface WsVncBridgeOptions {
  targetHost?: string;
  targetPort: number;
  token?: string;
  maxConnections?: number;
  wsHighWaterMarkBytes?: number;
  allowNonLoopbackTarget?: boolean;
  allowedOrigins?: readonly string[];
  maxFailedAuthAttempts?: number;
  authLockoutWindowMs?: number;
  connectTimeoutMs?: number;
  onTargetUnreachable?: (err: Error) => void;
}

export interface WsVncBridgeEndpoint {
  wsUrl: string;
  port: number;
  token: string;
}

interface ActiveBridgeSession {
  ws: WebSocket;
  tcp: net.Socket;
  cleanup: (isError: boolean) => void;
}

interface FailedAuthRecord {
  count: number;
  windowStartedAt: number;
  blockedUntil: number;
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1';
}

function isAllowedOrigin(
  rawOrigin: string | undefined,
  extraAllowedOrigins: ReadonlySet<string>,
): boolean {
  if (rawOrigin === undefined) {
    return true;
  }
  const trimmed = rawOrigin.trim();
  if (trimmed === 'null' || trimmed.length === 0 || trimmed.toLowerCase() === 'null') {
    return false;
  }
  if (trimmed === 'file://') {
    return true;
  }
  if (extraAllowedOrigins.has(trimmed)) {
    return true;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.username !== '' || parsed.password !== '' || parsed.search !== '' || parsed.hash !== '') {
    return false;
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    return false;
  }
  if (parsed.protocol === 'app:') {
    return parsed.hostname.length > 0;
  }
  if (parsed.protocol !== 'http:') {
    return false;
  }
  const hostname = parsed.hostname.toLowerCase();
  return hostname === 'localhost' || hostname === '127.0.0.1';
}

function parseOfferedSubprotocols(req: IncomingMessage): string[] {
  const rawHeader = req.headers['sec-websocket-protocol'];
  if (rawHeader === undefined) {
    return [];
  }
  const combined = Array.isArray(rawHeader) ? rawHeader.join(',') : rawHeader;
  return combined
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
}

function extractUpgradeToken(
  req: IncomingMessage,
  parsedUrl: URL,
): { token: string | null; invalidSubprotocolAuth: boolean } {
  const offeredProtocols = parseOfferedSubprotocols(req);
  const authProtocols = offeredProtocols.filter((p) =>
    p.startsWith(VNC_WS_AUTH_PROTOCOL_PREFIX),
  );
  if (authProtocols.length > 1) {
    return { token: null, invalidSubprotocolAuth: true };
  }
  if (authProtocols.length === 1) {
    const candidate = authProtocols[0]!.slice(VNC_WS_AUTH_PROTOCOL_PREFIX.length).trim();
    if (candidate.length === 0) {
      return { token: null, invalidSubprotocolAuth: true };
    }
    return { token: candidate, invalidSubprotocolAuth: false };
  }

  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string') {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      return { token: match[1].trim(), invalidSubprotocolAuth: false };
    }
  }

  const queryToken = parsedUrl.searchParams.get('token');
  if (queryToken && queryToken.trim().length > 0) {
    return { token: queryToken.trim(), invalidSubprotocolAuth: false };
  }

  return { token: null, invalidSubprotocolAuth: false };
}

function rawDataToBuffer(data: RawData): Buffer {
  if (Buffer.isBuffer(data)) {
    return data;
  }
  if (Array.isArray(data)) {
    return Buffer.concat(data);
  }
  if (data instanceof ArrayBuffer) {
    return Buffer.from(data);
  }
  return Buffer.from(String(data), 'utf8');
}

function writeRawHttpRejection(
  socket: Duplex,
  statusLine: string,
  body: string,
  extraHeaders: Record<string, string> = {},
): void {
  const headerLines = [
    `HTTP/1.1 ${statusLine}`,
    'Content-Type: text/plain',
    'Connection: close',
    ...Object.entries(extraHeaders).map(([k, v]) => `${k}: ${v}`),
  ];
  const payload = `${headerLines.join('\r\n')}\r\n\r\n${body}\r\n`;

  const fallbackTimer = setTimeout(() => {
    try {
      if (!socket.destroyed) {
        socket.destroy();
      }
    } catch {
      // ignore destroy errors
    }
  }, REJECTION_DESTROY_FALLBACK_MS);
  fallbackTimer.unref?.();

  socket.once('close', () => {
    clearTimeout(fallbackTimer);
  });

  try {
    socket.end(payload);
  } catch {
    clearTimeout(fallbackTimer);
    try {
      socket.destroy();
    } catch {
      // ignore destroy errors
    }
  }
}

/**
 * Localhost-only (`127.0.0.1`) authenticated WebSocket <-> raw TCP RFB (VNC) proxy.
 *
 * Enforces constant-time Bearer/query token authentication before WebSocket upgrade,
 * caps concurrent connections, applies bidirectional TCP/WS backpressure, and attaches
 * persistent error listeners so rogue frames or target resets never crash the host process.
 */
export class WsVncBridge {
  private readonly targetHost: string;
  private readonly targetPort: number;
  private readonly maxConnections: number;
  private readonly wsHighWaterMarkBytes: number;
  private readonly wsLowWaterMarkBytes: number;
  private readonly allowedOrigins: ReadonlySet<string>;
  private readonly maxFailedAuthAttempts: number;
  private readonly authLockoutWindowMs: number;
  private readonly connectTimeoutMs: number;
  private readonly onTargetUnreachable?: (err: Error) => void;
  private token: string | null;

  private httpServer: http.Server | null = null;
  private wss: WebSocketServer | null = null;
  private endpoint: WsVncBridgeEndpoint | null = null;
  private inFlightStartPromise: Promise<WsVncBridgeEndpoint> | null = null;
  private stopping = false;
  private pendingUpgrades = 0;
  private readonly activeRawSockets = new Set<Duplex>();
  private readonly activeSessions = new Set<ActiveBridgeSession>();
  private readonly failedAuthByIp = new Map<string, FailedAuthRecord>();

  constructor(options: WsVncBridgeOptions) {
    const host = (options.targetHost ?? DEFAULT_TARGET_HOST).trim();
    if (!host) {
      throw new Error('WsVncBridge targetHost must be a non-empty hostname or IP address.');
    }
    if (!options.allowNonLoopbackTarget && !isLoopbackHost(host)) {
      throw new Error(
        `WsVncBridge targetHost "${host}" must be a loopback address (127.0.0.1, localhost, or ::1) unless allowNonLoopbackTarget is explicitly enabled.`,
      );
    }
    if (
      !Number.isInteger(options.targetPort) ||
      options.targetPort < 1 ||
      options.targetPort > 65535
    ) {
      throw new Error(`Invalid WsVncBridge targetPort: ${String(options.targetPort)}`);
    }

    const maxConnections = options.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
    if (!Number.isInteger(maxConnections) || maxConnections < 1) {
      throw new Error(`Invalid WsVncBridge maxConnections: ${String(maxConnections)}`);
    }

    const highWaterMark = options.wsHighWaterMarkBytes ?? DEFAULT_WS_HIGH_WATER_MARK_BYTES;
    if (!Number.isInteger(highWaterMark) || highWaterMark < 1024) {
      throw new Error(`Invalid WsVncBridge wsHighWaterMarkBytes: ${String(highWaterMark)}`);
    }

    if (options.token !== undefined) {
      const trimmed = options.token.trim();
      if (trimmed.length < MIN_CUSTOM_TOKEN_LENGTH) {
        throw new Error(
          `WsVncBridge token must be at least ${MIN_CUSTOM_TOKEN_LENGTH} characters when provided.`,
        );
      }
      this.token = trimmed;
    } else {
      this.token = null;
    }

    const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    if (!Number.isInteger(connectTimeoutMs) || connectTimeoutMs < 50) {
      throw new Error(`Invalid WsVncBridge connectTimeoutMs: ${String(connectTimeoutMs)}`);
    }

    this.targetHost = host;
    this.targetPort = options.targetPort;
    this.maxConnections = maxConnections;
    this.wsHighWaterMarkBytes = highWaterMark;
    this.wsLowWaterMarkBytes = Math.max(512, Math.floor(highWaterMark / 2));
    this.allowedOrigins = new Set(
      (options.allowedOrigins ?? []).map((o) => o.trim()).filter((o) => o.length > 0),
    );
    this.maxFailedAuthAttempts = Math.max(
      1,
      options.maxFailedAuthAttempts ?? DEFAULT_MAX_FAILED_AUTH_ATTEMPTS,
    );
    this.authLockoutWindowMs = Math.max(
      250,
      options.authLockoutWindowMs ?? DEFAULT_AUTH_LOCKOUT_WINDOW_MS,
    );
    this.connectTimeoutMs = connectTimeoutMs;
    this.onTargetUnreachable = options.onTargetUnreachable;
  }

  private pruneFailedAuthMap(now: number): void {
    for (const [ip, entry] of this.failedAuthByIp.entries()) {
      const windowExpired = now - entry.windowStartedAt > this.authLockoutWindowMs;
      const lockoutExpired = entry.blockedUntil <= now;
      if (windowExpired && lockoutExpired) {
        this.failedAuthByIp.delete(ip);
      }
    }
    while (this.failedAuthByIp.size >= MAX_TRACKED_AUTH_IPS) {
      const oldestKey = this.failedAuthByIp.keys().next().value;
      if (oldestKey === undefined) break;
      this.failedAuthByIp.delete(oldestKey);
    }
  }

  private recordFailedAuthAttempt(remoteIp: string, now: number): void {
    this.pruneFailedAuthMap(now);
    const existing = this.failedAuthByIp.get(remoteIp);
    const windowExpired = !existing || now - existing.windowStartedAt > this.authLockoutWindowMs;
    const count = windowExpired ? 1 : existing.count + 1;
    const windowStartedAt = windowExpired ? now : existing.windowStartedAt;

    let blockedUntil = existing?.blockedUntil ?? 0;
    if (count >= this.maxFailedAuthAttempts) {
      const over = Math.min(count - this.maxFailedAuthAttempts, 4);
      const backoffMs = Math.min(
        this.authLockoutWindowMs * Math.pow(2, over),
        15 * 60_000,
      );
      blockedUntil = now + backoffMs;
    }

    this.failedAuthByIp.set(remoteIp, {
      count,
      windowStartedAt,
      blockedUntil,
    });
  }

  public async start(): Promise<WsVncBridgeEndpoint> {
    if (this.endpoint) {
      return { ...this.endpoint };
    }
    if (this.inFlightStartPromise) {
      return { ...(await this.inFlightStartPromise) };
    }

    const startPromise = this.startInternal().finally(() => {
      if (this.inFlightStartPromise === startPromise) {
        this.inFlightStartPromise = null;
      }
    });
    this.inFlightStartPromise = startPromise;
    return { ...(await startPromise) };
  }

  private async startInternal(): Promise<WsVncBridgeEndpoint> {
    this.stopping = false;
    const activeToken = this.token ?? crypto.randomBytes(32).toString('base64url');
    this.token = activeToken;

    const httpServer = http.createServer((_req, res) => {
      res.writeHead(426, {
        'Content-Type': 'application/json',
        Connection: 'close',
      });
      res.end(JSON.stringify({ error: 'Upgrade Required: WebSocket VNC bridge only' }));
    });

    httpServer.headersTimeout = 5_000;
    httpServer.requestTimeout = 5_000;
    httpServer.keepAliveTimeout = 1_000;

    const maxRawSockets = this.maxConnections * 4;
    httpServer.on('connection', (sock: Duplex) => {
      if (this.activeRawSockets.size >= maxRawSockets) {
        sock.on('error', () => {
          // ignore rejected raw socket errors
        });
        try {
          sock.destroy();
        } catch {
          // ignore destroy errors
        }
        return;
      }
      this.activeRawSockets.add(sock);
      sock.once('close', () => {
        this.activeRawSockets.delete(sock);
      });
    });

    const wss = new WebSocketServer({
      noServer: true,
      maxPayload: MAX_WS_PAYLOAD_BYTES,
      handleProtocols: (protocols: Set<string>): string | false => {
        // Never echo raw bearer auth subprotocols (claudedeck-vnc-v1.<token>) back in HTTP 101 headers;
        // only select the standard non-secret 'binary' subprotocol when offered.
        if (protocols.has('binary')) {
          return 'binary';
        }
        return false;
      },
    });

    wss.on('error', () => {
      // Prevent unhandled WebSocketServer errors from crashing the process
    });

    httpServer.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
      socket.on('error', () => {
        try {
          socket.destroy();
        } catch {
          // ignore upgrade socket cleanup errors
        }
      });

      let parsedUrl: URL;
      try {
        parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      } catch {
        writeRawHttpRejection(socket, '400 Bad Request', 'Invalid Request URL');
        return;
      }

      if (parsedUrl.pathname !== '/vnc') {
        writeRawHttpRejection(socket, '404 Not Found', 'Not Found');
        return;
      }

      const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      if (!isAllowedOrigin(rawOrigin, this.allowedOrigins)) {
        writeRawHttpRejection(socket, '403 Forbidden', 'Forbidden Origin');
        return;
      }

      const remoteIp = (req.socket?.remoteAddress ?? 'unknown').trim() || 'unknown';
      const now = Date.now();
      const authState = this.failedAuthByIp.get(remoteIp);
      if (authState && authState.blockedUntil > now) {
        const retryAfterSec = Math.max(1, Math.ceil((authState.blockedUntil - now) / 1000));
        writeRawHttpRejection(
          socket,
          '429 Too Many Requests',
          'Too Many Failed Authentication Attempts',
          { 'Retry-After': String(retryAfterSec) },
        );
        return;
      }

      const extractedAuth = extractUpgradeToken(req, parsedUrl);
      const providedToken = extractedAuth.token ?? '';
      if (
        extractedAuth.invalidSubprotocolAuth ||
        !verifyBearerTokenConstantTime(providedToken, activeToken)
      ) {
        this.recordFailedAuthAttempt(remoteIp, now);
        writeRawHttpRejection(socket, '401 Unauthorized', 'Unauthorized');
        return;
      }

      this.failedAuthByIp.delete(remoteIp);

      if (this.activeSessions.size + this.pendingUpgrades >= this.maxConnections) {
        writeRawHttpRejection(socket, '503 Service Unavailable', 'Too Many Connections');
        return;
      }

      this.pendingUpgrades += 1;
      let settled = false;
      const releasePendingUpgrade = () => {
        if (settled) return;
        settled = true;
        this.pendingUpgrades = Math.max(0, this.pendingUpgrades - 1);
      };
      socket.once('close', releasePendingUpgrade);
      socket.once('error', releasePendingUpgrade);

      try {
        wss.handleUpgrade(req, socket, head, (ws) => {
          socket.off('close', releasePendingUpgrade);
          socket.off('error', releasePendingUpgrade);
          releasePendingUpgrade();
          wss.emit('connection', ws, req);
        });
      } catch {
        socket.off('close', releasePendingUpgrade);
        socket.off('error', releasePendingUpgrade);
        releasePendingUpgrade();
        try {
          socket.destroy();
        } catch {
          // ignore
        }
      }
    });

    wss.on('connection', (ws: WebSocket) => {
      this.handleBridgedConnection(ws);
    });

    await new Promise<void>((resolve, reject) => {
      httpServer.once('error', reject);
      httpServer.listen(0, '127.0.0.1', () => {
        httpServer.removeListener('error', reject);
        resolve();
      });
    });

    // Attach persistent post-bind error listener so accept/runtime socket errors never crash Node
    httpServer.on('error', () => {
      // safely swallow post-bind server errors
    });

    const addr = httpServer.address();
    if (!addr || typeof addr === 'string') {
      httpServer.closeAllConnections?.();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      throw new Error('Failed to bind WsVncBridge on 127.0.0.1 ephemeral port.');
    }

    const endpoint: WsVncBridgeEndpoint = {
      wsUrl: `ws://127.0.0.1:${addr.port}/vnc`,
      port: addr.port,
      token: activeToken,
    };

    this.httpServer = httpServer;
    this.wss = wss;
    this.endpoint = endpoint;
    return { ...endpoint };
  }

  private handleBridgedConnection(ws: WebSocket): void {
    const tcp = net.createConnection({
      host: this.targetHost,
      port: this.targetPort,
    });
    tcp.setNoDelay(true);

    let closed = false;
    let tcpConnected = false;
    let unreachableNotified = false;
    let tcpPaused = false;
    let wsPaused = false;
    let wsPausedForConnect = Boolean(tcp.connecting);
    let connectTimer: NodeJS.Timeout | null = null;
    let backpressureSafetyTimer: NodeJS.Timeout | null = null;
    let attachedDrainSocket: net.Socket | null = null;

    const notifyTargetUnreachableOnce = (err: Error): void => {
      if (unreachableNotified || tcpConnected || this.stopping) {
        return;
      }
      unreachableNotified = true;
      try {
        this.onTargetUnreachable?.(err);
      } catch {
        // Never allow observer callbacks to disrupt session cleanup
      }
    };

    if (wsPausedForConnect) {
      try {
        ws.pause();
      } catch {
        // ignore if ws already closed
      }
    }

    const getUnderlyingWsSocket = (): net.Socket | null => {
      const candidate = (ws as unknown as { _socket?: net.Socket | null })._socket;
      return candidate ?? null;
    };

    const getWsBufferedBytes = (): number => {
      const wsSocket = getUnderlyingWsSocket();
      const socketWritable = wsSocket ? wsSocket.writableLength : 0;
      return Math.max(ws.bufferedAmount, socketWritable);
    };

    const clearBackpressureWatchers = (): void => {
      if (backpressureSafetyTimer !== null) {
        clearInterval(backpressureSafetyTimer);
        backpressureSafetyTimer = null;
      }
      if (attachedDrainSocket !== null) {
        attachedDrainSocket.off('drain', onWsSocketDrain);
        attachedDrainSocket = null;
      }
    };

    const tryResumeTcp = (): void => {
      if (closed || tcp.destroyed) {
        clearBackpressureWatchers();
        return;
      }
      if (!tcpPaused) {
        clearBackpressureWatchers();
        return;
      }
      if (getWsBufferedBytes() <= this.wsLowWaterMarkBytes) {
        tcpPaused = false;
        clearBackpressureWatchers();
        tcp.resume();
      }
    };

    function onWsSocketDrain(): void {
      tryResumeTcp();
    }

    const pauseTcpForBackpressure = (): void => {
      if (closed || tcpPaused || tcp.destroyed) {
        return;
      }
      tcpPaused = true;
      tcp.pause();

      const wsSocket = getUnderlyingWsSocket();
      if (wsSocket && attachedDrainSocket !== wsSocket) {
        if (attachedDrainSocket !== null) {
          attachedDrainSocket.off('drain', onWsSocketDrain);
        }
        attachedDrainSocket = wsSocket;
        wsSocket.on('drain', onWsSocketDrain);
      }

      if (backpressureSafetyTimer === null) {
        backpressureSafetyTimer = setInterval(() => {
          tryResumeTcp();
        }, BACKPRESSURE_SAFETY_CHECK_INTERVAL_MS);
        backpressureSafetyTimer.unref?.();
      }
    };

    const session: ActiveBridgeSession = {
      ws,
      tcp,
      cleanup: (isError: boolean) => {
        if (closed) return;
        closed = true;
        clearBackpressureWatchers();
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
        this.activeSessions.delete(session);

        try {
          if (!tcp.destroyed) {
            tcp.destroy();
          }
        } catch {
          // ignore tcp cleanup error
        }

        try {
          if (isError) {
            ws.terminate();
          } else if (ws.readyState === WebSocket.OPEN) {
            ws.close(1000, 'VNC session closed');
          } else if (ws.readyState === WebSocket.CONNECTING) {
            ws.terminate();
          }
        } catch {
          try {
            ws.terminate();
          } catch {
            // ignore ws cleanup error
          }
        }
      },
    };

    this.activeSessions.add(session);

    connectTimer = setTimeout(() => {
      connectTimer = null;
      if (!closed && !tcpConnected) {
        const timeoutErr = Object.assign(
          new Error(
            `Upstream VNC TCP connect to ${this.targetHost}:${this.targetPort} timed out after ${this.connectTimeoutMs}ms.`,
          ),
          { code: 'ETIMEDOUT' },
        );
        notifyTargetUnreachableOnce(timeoutErr);
      }
      session.cleanup(true);
    }, this.connectTimeoutMs);
    connectTimer.unref?.();

    tcp.once('connect', () => {
      tcpConnected = true;
      if (connectTimer) {
        clearTimeout(connectTimer);
        connectTimer = null;
      }
      if (wsPausedForConnect) {
        wsPausedForConnect = false;
        if (!closed && !wsPaused && ws.readyState === WebSocket.OPEN) {
          try {
            ws.resume();
          } catch {
            // ignore if ws closed concurrently
          }
        }
      }
    });

    // Persistent error handlers on both ws and tcp so errors never become uncaught exceptions
    ws.on('error', () => {
      session.cleanup(true);
    });
    tcp.on('error', (err: Error) => {
      if (!closed && !tcpConnected) {
        notifyTargetUnreachableOnce(err);
      }
      session.cleanup(true);
    });

    // TCP RFB -> Binary WebSocket frames with backpressure
    tcp.on('data', (chunk: Buffer) => {
      if (closed || ws.readyState !== WebSocket.OPEN) {
        session.cleanup(true);
        return;
      }

      try {
        ws.send(chunk, { binary: true }, (err) => {
          if (err) {
            session.cleanup(true);
            return;
          }
          tryResumeTcp();
        });
      } catch {
        session.cleanup(true);
        return;
      }

      if (!closed && !tcpPaused && getWsBufferedBytes() > this.wsHighWaterMarkBytes) {
        pauseTcpForBackpressure();
      }
    });

    // Binary WebSocket frames -> TCP RFB with backpressure
    ws.on('message', (rawData: RawData) => {
      if (closed || tcp.destroyed || !tcp.writable) {
        session.cleanup(true);
        return;
      }

      const payload = rawDataToBuffer(rawData);
      if (payload.byteLength === 0) {
        return;
      }

      let canContinue: boolean;
      try {
        canContinue = tcp.write(payload);
      } catch {
        session.cleanup(true);
        return;
      }

      if (!canContinue && !wsPaused) {
        wsPaused = true;
        try {
          ws.pause();
        } catch {
          // ignore if ws already closed
        }
        tcp.once('drain', () => {
          wsPaused = false;
          if (!closed && !wsPausedForConnect && ws.readyState === WebSocket.OPEN) {
            try {
              ws.resume();
            } catch {
              // ignore if ws closed concurrently
            }
          }
        });
      }
    });

    tcp.on('end', () => {
      session.cleanup(false);
    });
    tcp.on('close', () => {
      session.cleanup(false);
    });
    ws.on('close', () => {
      session.cleanup(false);
    });
  }

  public getEndpoint(): WsVncBridgeEndpoint | null {
    return this.endpoint ? { ...this.endpoint } : null;
  }

  public getActiveConnectionCount(): number {
    return this.activeSessions.size;
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    if (this.inFlightStartPromise) {
      await this.inFlightStartPromise.catch(() => undefined);
    }

    for (const session of Array.from(this.activeSessions)) {
      session.cleanup(true);
    }
    this.activeSessions.clear();
    this.failedAuthByIp.clear();
    this.pendingUpgrades = 0;

    if (this.wss) {
      const wss = this.wss;
      this.wss = null;
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }

    for (const sock of Array.from(this.activeRawSockets)) {
      try {
        sock.destroy();
      } catch {
        // ignore raw socket destroy errors
      }
    }
    this.activeRawSockets.clear();

    if (this.httpServer) {
      const server = this.httpServer;
      this.httpServer = null;
      const closePromise = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections?.();
      await closePromise;
    }

    this.endpoint = null;
  }
}
