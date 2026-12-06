import crypto from 'node:crypto';
import fs from 'node:fs';
import type { IncomingMessage } from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { Duplex } from 'node:stream';
import tls from 'node:tls';
import { MountSecurityError } from '@claudedeck/shared';
import WebSocket, { WebSocketServer, type RawData } from 'ws';
import {
  TunnelTlsPinError,
  computeCertSha256,
  generateSelfSignedTlsCert,
  normalizeCertFingerprintSha256,
  verifyBearerTokenConstantTime,
  verifyPinnedCertSha256,
} from './cert-pin.js';
import type {
  JailedDirEntry,
  JailedExecOptions,
  JailedExecResult,
  JailedMountInfo,
  JailedProjectBridge,
  JailedReadResult,
  JailedStatResult,
} from './jailed-bridge.js';
import {
  ProjectExecParamsSchema,
  ProjectListDirParamsSchema,
  ProjectReadFileParamsSchema,
  ProjectStatParamsSchema,
  ProjectWriteFileParamsSchema,
  TunnelFrameSchema,
  type TunnelFrame,
  type TunnelRpcMethod,
  type TunnelRpcRequestFrame,
  type TunnelRpcResponseFrame,
} from './protocol.js';

export class TunnelAuthError extends Error {
  public readonly statusCode?: number;
  public readonly retryable: boolean;

  constructor(message: string, options?: { statusCode?: number; retryable?: boolean }) {
    super(message);
    this.name = 'TunnelAuthError';
    this.statusCode = options?.statusCode;
    this.retryable = options?.retryable ?? false;
  }
}

export class TunnelRpcError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'TunnelRpcError';
    this.code = code;
  }
}

interface PendingRpc {
  ws: WebSocket;
  resolve: (val: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

interface FailedAuthRecord {
  count: number;
  windowStartedAt: number;
  blockedUntil: number;
}

const DEFAULT_MAX_FAILED_AUTH_ATTEMPTS = 10;
const DEFAULT_AUTH_LOCKOUT_WINDOW_MS = 60_000;
const MAX_TRACKED_AUTH_IPS = 4096;
const GRACEFUL_DRAIN_TIMEOUT_MS = 300;
const DEFAULT_ALLOWED_TUNNEL_PATHS = ['/', '/tunnel'] as const;
const UPGRADE_REJECTION_DESTROY_FALLBACK_MS = 250;

export interface TunnelHealthzPayload {
  ok: true;
  status: 'healthy';
  activeSessions: number;
  uptimeSec: number;
}

export interface TunnelSessionMetric {
  sessionId: string;
  profileId: string;
  connectedAt: string;
  lastActivityAt: string;
}

export interface TunnelConnectionMetrics {
  connected: boolean;
  reconnectCount: number;
  lastPingMs: number | null;
  reconnecting: boolean;
}

export interface TunnelServerOptions {
  host?: string;
  port?: number;
  token: string;
  serviceName?: string;
  certPem?: string;
  keyPem?: string;
  allowedPaths?: readonly string[];
  maxFailedAuthAttempts?: number;
  authLockoutWindowMs?: number;
  onUpgradeAttempt?: (info: {
    authorized: boolean;
    url: string;
    rateLimited?: boolean;
  }) => void;
}

export interface TunnelEndpointInfo {
  host: string;
  port: number;
  endpointUrl: string;
  fingerprintSha256: string;
}

interface RegisteredClientSession {
  sessionId: string;
  profileId: string;
  ws: WebSocket;
  connectedAt: string;
  lastActivityAt: string;
}

function extractBearerToken(req: IncomingMessage): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string') {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  }
  const customHeader = req.headers['x-claudedeck-token'];
  if (typeof customHeader === 'string' && customHeader.trim().length > 0) {
    return customHeader.trim();
  }
  return null;
}

export function decodeWsFrameUtf8(rawData: RawData | string): string {
  if (typeof rawData === 'string') {
    return rawData;
  }
  if (Buffer.isBuffer(rawData)) {
    return rawData.toString('utf8');
  }
  if (Array.isArray(rawData)) {
    return Buffer.concat(rawData).toString('utf8');
  }
  return Buffer.from(rawData).toString('utf8');
}

function formatEndpointHost(host: string): string {
  const trimmed = host.trim();
  if (trimmed.includes(':') && !trimmed.startsWith('[')) {
    return `[${trimmed}]`;
  }
  return trimmed;
}

function sendJsonFrame(ws: WebSocket, frame: TunnelFrame): void {
  if (ws.readyState !== WebSocket.OPEN) {
    throw new Error('Tunnel WebSocket is not open.');
  }
  ws.send(JSON.stringify(frame));
}

function redactFallbackHostPaths(message: string): string {
  if (!message) return message;
  const rawHome = path.resolve(os.homedir()).replace(/[\\/]+$/, '');
  let realHome = rawHome;
  try {
    realHome = fs.realpathSync(rawHome).replace(/[\\/]+$/, '');
  } catch {
    // ignore
  }
  let out = message;
  if (realHome && realHome !== '/') {
    out = out.split(realHome).join('/home/claudedeck');
  }
  if (rawHome && rawHome !== '/') {
    out = out.split(rawHome).join('/home/claudedeck');
  }
  return out;
}

/**
 * Encrypted WSS server authenticating clients via constant-time Bearer/frame token
 * comparison, enforcing per-IP upgrade auth rate limiting, and dispatching RPC calls
 * to a paired `TunnelClient`'s `JailedProjectBridge`.
 */
export class TunnelServer {
  private readonly host: string;
  private readonly requestedPort: number;
  private readonly token: string;
  private readonly allowedPaths: ReadonlySet<string>;
  private readonly maxFailedAuthAttempts: number;
  private readonly authLockoutWindowMs: number;
  private certPem?: string;
  private keyPem?: string;
  private fingerprintSha256: string | null = null;
  private httpsServer: https.Server | null = null;
  private wss: WebSocketServer | null = null;
  private endpointInfo: TunnelEndpointInfo | null = null;
  private inFlightStartPromise: Promise<TunnelEndpointInfo> | null = null;
  private readonly activeRawSockets = new Set<Duplex>();

  private readonly sessions = new Map<string, RegisteredClientSession>();
  private readonly pendingRpcs = new Map<string, PendingRpc>();
  private readonly failedAuthByIp = new Map<string, FailedAuthRecord>();
  private readonly sessionWaiters = new Set<{
    targetSessionId?: string;
    resolve: (sessionId: string) => void;
    reject: (err: Error) => void;
    timer: NodeJS.Timeout;
  }>();
  private readonly onUpgradeAttempt?: (info: {
    authorized: boolean;
    url: string;
    rateLimited?: boolean;
  }) => void;

  constructor(options: TunnelServerOptions) {
    if (!options.token || options.token.trim().length < 8) {
      throw new TunnelAuthError('TunnelServer token must be at least 8 characters.');
    }
    this.host = options.host ?? '127.0.0.1';
    this.requestedPort = options.port ?? 0;
    this.token = options.token;
    const configuredPaths = options.allowedPaths ?? DEFAULT_ALLOWED_TUNNEL_PATHS;
    this.allowedPaths = new Set(
      configuredPaths
        .map((p) => p.trim())
        .filter((p) => p.length > 0)
        .map((p) => (p.startsWith('/') ? p : `/${p}`)),
    );
    this.certPem = options.certPem;
    this.keyPem = options.keyPem;
    this.maxFailedAuthAttempts = Math.max(
      1,
      options.maxFailedAuthAttempts ?? DEFAULT_MAX_FAILED_AUTH_ATTEMPTS,
    );
    this.authLockoutWindowMs = Math.max(
      250,
      options.authLockoutWindowMs ?? DEFAULT_AUTH_LOCKOUT_WINDOW_MS,
    );
    this.onUpgradeAttempt = options.onUpgradeAttempt;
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
    const count =
      !existing || now - existing.windowStartedAt > this.authLockoutWindowMs
        ? 1
        : existing.count + 1;
    const windowStartedAt =
      !existing || now - existing.windowStartedAt > this.authLockoutWindowMs
        ? now
        : existing.windowStartedAt;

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

  public async start(): Promise<TunnelEndpointInfo> {
    if (this.endpointInfo) {
      return { ...this.endpointInfo };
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

  private async startInternal(): Promise<TunnelEndpointInfo> {
    if (!this.certPem || !this.keyPem) {
      const strippedHost = this.host.trim().replace(/^\[|\]$/g, '');
      const sanIps = ['127.0.0.1'];
      if (
        net.isIP(strippedHost) !== 0 &&
        strippedHost !== '0.0.0.0' &&
        strippedHost !== '::' &&
        !sanIps.includes(strippedHost)
      ) {
        sanIps.push(strippedHost);
      }
      const generated = await generateSelfSignedTlsCert({
        commonName: 'claudedeck-tunnel-server',
        sanDns: ['localhost'],
        sanIps,
      });
      this.certPem = generated.certPem;
      this.keyPem = generated.keyPem;
      this.fingerprintSha256 = generated.fingerprintSha256;
    } else {
      const x509 = new crypto.X509Certificate(this.certPem);
      this.fingerprintSha256 = computeCertSha256(x509.raw);
    }

    const httpsServer = https.createServer(
      {
        cert: this.certPem,
        key: this.keyPem,
        minVersion: 'TLSv1.2',
      },
      (req, res) => {
        let pathname = '/';
        try {
          pathname = new URL(req.url ?? '/', 'https://localhost').pathname;
        } catch {
          pathname = '/';
        }

        if (req.method === 'GET' && pathname === '/healthz') {
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store',
            Connection: 'close',
          });
          res.end(JSON.stringify(this.getHealthSnapshot()));
          return;
        }

        res.writeHead(426, {
          'Content-Type': 'application/json',
          Connection: 'close',
        });
        res.end(JSON.stringify({ error: 'Upgrade Required: WSS tunnel only' }));
      },
    );

    httpsServer.on('connection', (sock: Duplex) => {
      this.activeRawSockets.add(sock);
      sock.once('close', () => {
        this.activeRawSockets.delete(sock);
      });
    });

    httpsServer.on('tlsClientError', (_err, tlsSocket) => {
      try {
        tlsSocket.destroy();
      } catch {
        // ignore TLS handshake socket errors
      }
    });

    const wss = new WebSocketServer({
      noServer: true,
      maxPayload: 16 * 1024 * 1024,
    });

    wss.on('error', () => {
      // Prevent unhandled WebSocketServer errors from crashing the process
    });

    httpsServer.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
      socket.on('error', () => {
        try {
          socket.destroy();
        } catch {
          // ignore upgrade socket errors
        }
      });

      const rawUrl = req.url ?? '/';
      let upgradePathname: string | null = null;
      if (rawUrl.startsWith('/')) {
        try {
          upgradePathname = new URL(rawUrl, 'https://localhost').pathname;
        } catch {
          upgradePathname = null;
        }
      }

      if (!upgradePathname || !this.allowedPaths.has(upgradePathname)) {
        const destroyTimer = setTimeout(() => {
          try {
            if (!socket.destroyed) {
              socket.destroy();
            }
          } catch {
            // ignore destroy error
          }
        }, UPGRADE_REJECTION_DESTROY_FALLBACK_MS);
        destroyTimer.unref?.();
        socket.once('close', () => {
          clearTimeout(destroyTimer);
        });
        try {
          socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
        } catch {
          clearTimeout(destroyTimer);
          try {
            socket.destroy();
          } catch {
            // ignore destroy error
          }
        }
        return;
      }

      const remoteIp = (req.socket?.remoteAddress ?? 'unknown').trim() || 'unknown';
      const now = Date.now();
      const authState = this.failedAuthByIp.get(remoteIp);

      if (authState && authState.blockedUntil > now) {
        this.onUpgradeAttempt?.({
          authorized: false,
          url: req.url ?? '/',
          rateLimited: true,
        });
        const retryAfterSec = Math.max(1, Math.ceil((authState.blockedUntil - now) / 1000));
        try {
          socket.write(
            `HTTP/1.1 429 Too Many Requests\r\nRetry-After: ${retryAfterSec}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nToo Many Failed Authentication Attempts\r\n`,
          );
        } catch {
          // ignore write error
        }
        socket.destroy();
        return;
      }

      const providedToken = extractBearerToken(req) ?? '';
      const authorized = verifyBearerTokenConstantTime(providedToken, this.token);
      this.onUpgradeAttempt?.({ authorized, url: req.url ?? '/' });

      if (!authorized) {
        this.recordFailedAuthAttempt(remoteIp, now);
        try {
          socket.write(
            'HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nUnauthorized\r\n',
          );
        } catch {
          // ignore write error
        }
        socket.destroy();
        return;
      }

      this.failedAuthByIp.delete(remoteIp);

      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit('connection', ws, req);
      });
    });

    wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
      this.handleClientSocket(ws, req);
    });

    await new Promise<void>((resolve, reject) => {
      httpsServer.once('error', reject);
      httpsServer.listen(this.requestedPort, this.host, () => {
        httpsServer.removeListener('error', reject);
        resolve();
      });
    });

    // Attach persistent error handler post-bind so runtime socket/accept errors never crash Node
    httpsServer.on('error', () => {
      // swallow post-bind server-level errors safely
    });

    const addr = httpsServer.address();
    if (!addr || typeof addr === 'string') {
      httpsServer.closeAllConnections?.();
      await new Promise<void>((resolve) => httpsServer.close(() => resolve()));
      throw new Error('Failed to bind TunnelServer TCP port.');
    }

    const connectHost = this.host === '0.0.0.0' || this.host === '::' ? '127.0.0.1' : this.host;
    const info: TunnelEndpointInfo = {
      host: this.host,
      port: addr.port,
      endpointUrl: `wss://${formatEndpointHost(connectHost)}:${addr.port}/tunnel`,
      fingerprintSha256: this.fingerprintSha256,
    };

    this.httpsServer = httpsServer;
    this.wss = wss;
    this.endpointInfo = info;
    return info;
  }

  private handleClientSocket(ws: WebSocket, req: IncomingMessage): void {
    // Persistent error listener prevents oversized/malformed frames (e.g. >16MiB maxPayload) from crashing TunnelServer
    ws.on('error', () => {
      try {
        ws.terminate();
      } catch {
        // ignore cleanup errors
      }
    });

    const remoteIp = (req.socket?.remoteAddress ?? 'unknown').trim() || 'unknown';
    const headerSession = req.headers['x-claudedeck-session-id'];
    let registeredSessionId: string | null =
      typeof headerSession === 'string' && headerSession.trim().length > 0
        ? headerSession.trim()
        : null;
    const headerProfile = req.headers['x-claudedeck-profile-id'];
    const resolvedProfileId: string | undefined =
      typeof headerProfile === 'string' &&
      headerProfile.trim().length > 0 &&
      headerProfile.trim().length <= 128
        ? headerProfile.trim()
        : undefined;

    const touchSessionActivity = (): void => {
      if (!registeredSessionId) return;
      const current = this.sessions.get(registeredSessionId);
      if (current && current.ws === ws) {
        current.lastActivityAt = new Date().toISOString();
      }
    };

    if (registeredSessionId) {
      this.registerSession(registeredSessionId, ws, resolvedProfileId);
    }

    // ws auto-replies pong to client ping frames; record live heartbeat activity cleanly
    ws.on('ping', () => {
      touchSessionActivity();
    });

    ws.on('pong', () => {
      touchSessionActivity();
    });

    ws.on('message', (rawData) => {
      let parsedJson: unknown;
      try {
        const text = decodeWsFrameUtf8(rawData);
        parsedJson = JSON.parse(text);
      } catch {
        try {
          ws.close(1003, 'Invalid JSON frame');
        } catch {
          try {
            ws.terminate();
          } catch {
            // ignore
          }
        }
        return;
      }

      const frameResult = TunnelFrameSchema.safeParse(parsedJson);
      if (!frameResult.success) {
        try {
          ws.close(1002, 'Invalid tunnel protocol frame');
        } catch {
          try {
            ws.terminate();
          } catch {
            // ignore
          }
        }
        return;
      }

      const frame = frameResult.data;
      if (frame.type === 'hello') {
        if (frame.token !== undefined && !verifyBearerTokenConstantTime(frame.token, this.token)) {
          this.recordFailedAuthAttempt(remoteIp, Date.now());
          try {
            ws.close(4001, 'Invalid hello token');
          } catch {
            try {
              ws.terminate();
            } catch {
              // ignore
            }
          }
          return;
        }
        if (registeredSessionId && registeredSessionId !== frame.sessionId) {
          const existing = this.sessions.get(registeredSessionId);
          if (existing?.ws === ws) {
            this.sessions.delete(registeredSessionId);
          }
        }
        registeredSessionId = frame.sessionId;
        this.registerSession(frame.sessionId, ws, resolvedProfileId);
        try {
          sendJsonFrame(ws, {
            type: 'hello_ack',
            sessionId: frame.sessionId,
            serverTime: new Date().toISOString(),
          });
        } catch {
          // ignore if socket closed concurrently
        }
        return;
      }

      touchSessionActivity();

      if (frame.type === 'rpc_response') {
        const pending = this.pendingRpcs.get(frame.id);
        if (!pending || pending.ws !== ws) return;
        this.pendingRpcs.delete(frame.id);
        clearTimeout(pending.timer);
        if (frame.ok) {
          pending.resolve(frame.result);
        } else {
          pending.reject(new TunnelRpcError(frame.error.code, frame.error.message));
        }
        return;
      }

      if (frame.type === 'rpc_request') {
        void this.handleServerInboundRpc(ws, frame);
      }
    });

    ws.on('close', () => {
      if (registeredSessionId) {
        const current = this.sessions.get(registeredSessionId);
        if (current?.ws === ws) {
          this.sessions.delete(registeredSessionId);
        }
      }
      for (const [id, pending] of this.pendingRpcs.entries()) {
        if (pending.ws === ws) {
          clearTimeout(pending.timer);
          this.pendingRpcs.delete(id);
          pending.reject(
            new TunnelRpcError(
              'CONNECTION_CLOSED',
              'Tunnel client disconnected before RPC completed.',
            ),
          );
        }
      }
    });
  }

  private registerSession(sessionId: string, ws: WebSocket, profileId?: string): void {
    const existing = this.sessions.get(sessionId);
    const nowIso = new Date().toISOString();
    if (existing && existing.ws === ws) {
      existing.lastActivityAt = nowIso;
      if (profileId) {
        existing.profileId = profileId;
      }
    } else {
      if (existing && existing.ws.readyState === WebSocket.OPEN) {
        try {
          existing.ws.close(4000, 'Replaced by newer tunnel session');
        } catch {
          try {
            existing.ws.terminate();
          } catch {
            // ignore
          }
        }
      }
      this.sessions.set(sessionId, {
        sessionId,
        profileId: profileId ?? sessionId,
        ws,
        connectedAt: nowIso,
        lastActivityAt: nowIso,
      });
    }

    for (const waiter of Array.from(this.sessionWaiters)) {
      if (!waiter.targetSessionId || waiter.targetSessionId === sessionId) {
        this.sessionWaiters.delete(waiter);
        clearTimeout(waiter.timer);
        waiter.resolve(sessionId);
      }
    }
  }

  private async handleServerInboundRpc(
    ws: WebSocket,
    req: TunnelRpcRequestFrame,
  ): Promise<void> {
    if (req.method === 'session.ping') {
      const response: TunnelRpcResponseFrame = {
        type: 'rpc_response',
        id: req.id,
        ok: true,
        result: {
          pong: true,
          serverTime: new Date().toISOString(),
        },
      };
      if (ws.readyState === WebSocket.OPEN) {
        try {
          sendJsonFrame(ws, response);
        } catch {
          // ignore
        }
      }
      return;
    }

    const unsupported: TunnelRpcResponseFrame = {
      type: 'rpc_response',
      id: req.id,
      ok: false,
      error: {
        code: 'METHOD_NOT_SUPPORTED_ON_SERVER',
        message: `Method "${req.method}" must be invoked from server to client bridge.`,
      },
    };
    if (ws.readyState === WebSocket.OPEN) {
      try {
        sendJsonFrame(ws, unsupported);
      } catch {
        // ignore
      }
    }
  }

  public getEndpointInfo(): TunnelEndpointInfo | null {
    return this.endpointInfo ? { ...this.endpointInfo } : null;
  }

  public getHealthSnapshot(): TunnelHealthzPayload {
    let activeSessions = 0;
    for (const session of this.sessions.values()) {
      if (session.ws.readyState === WebSocket.OPEN) {
        activeSessions += 1;
      }
    }
    return {
      ok: true,
      status: 'healthy',
      activeSessions,
      uptimeSec: Math.floor(process.uptime()),
    };
  }

  public getSessionMetrics(): TunnelSessionMetric[] {
    const metrics: TunnelSessionMetric[] = [];
    for (const session of this.sessions.values()) {
      if (session.ws.readyState === WebSocket.OPEN) {
        metrics.push({
          sessionId: session.sessionId,
          profileId: session.profileId,
          connectedAt: session.connectedAt,
          lastActivityAt: session.lastActivityAt,
        });
      }
    }
    return metrics;
  }

  public getConnectedSessionIds(): string[] {
    return Array.from(this.sessions.keys());
  }

  public isClientConnected(sessionId?: string): boolean {
    if (sessionId) {
      const s = this.sessions.get(sessionId);
      return Boolean(s && s.ws.readyState === WebSocket.OPEN);
    }
    for (const s of this.sessions.values()) {
      if (s.ws.readyState === WebSocket.OPEN) return true;
    }
    return false;
  }

  public async waitForClient(timeoutMs = 5_000, sessionId?: string): Promise<string> {
    if (sessionId) {
      const s = this.sessions.get(sessionId);
      if (s && s.ws.readyState === WebSocket.OPEN) return sessionId;
    } else {
      for (const [id, s] of this.sessions.entries()) {
        if (s.ws.readyState === WebSocket.OPEN) return id;
      }
    }

    return await new Promise<string>((resolve, reject) => {
      const waiter = {
        targetSessionId: sessionId,
        resolve,
        reject,
        timer: setTimeout(() => {
          this.sessionWaiters.delete(waiter);
          reject(new Error(`Timed out waiting for TunnelClient connection after ${timeoutMs}ms.`));
        }, timeoutMs),
      };
      this.sessionWaiters.add(waiter);
    });
  }

  private resolveTargetSocket(sessionId?: string): WebSocket {
    if (sessionId) {
      const entry = this.sessions.get(sessionId);
      if (!entry || entry.ws.readyState !== WebSocket.OPEN) {
        throw new TunnelRpcError(
          'SESSION_NOT_CONNECTED',
          `Tunnel session "${sessionId}" is not connected.`,
        );
      }
      return entry.ws;
    }
    for (const entry of this.sessions.values()) {
      if (entry.ws.readyState === WebSocket.OPEN) {
        return entry.ws;
      }
    }
    throw new TunnelRpcError('NO_CLIENT_CONNECTED', 'No active TunnelClient is connected.');
  }

  public async callRpc<T = unknown>(
    method: TunnelRpcMethod,
    params: Record<string, unknown> = {},
    options?: { sessionId?: string; timeoutMs?: number },
  ): Promise<T> {
    const ws = this.resolveTargetSocket(options?.sessionId);
    const id = crypto.randomUUID();
    const timeoutMs = options?.timeoutMs ?? 30_000;

    return await new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRpcs.delete(id);
        reject(new TunnelRpcError('RPC_TIMEOUT', `RPC "${method}" timed out after ${timeoutMs}ms.`));
      }, timeoutMs);

      this.pendingRpcs.set(id, {
        ws,
        resolve: (val) => resolve(val as T),
        reject,
        timer,
      });

      try {
        sendJsonFrame(ws, {
          type: 'rpc_request',
          id,
          method,
          params,
        });
      } catch (err) {
        clearTimeout(timer);
        this.pendingRpcs.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  public async pingClient(
    sessionId?: string,
  ): Promise<{ pong: true; clientTime: string }> {
    return await this.callRpc('session.ping', {}, { sessionId });
  }

  public async listProjectMounts(sessionId?: string): Promise<JailedMountInfo[]> {
    return await this.callRpc('project.listMounts', {}, { sessionId });
  }

  public async listProjectDir(
    guestAlias: string,
    relativePath?: string,
    sessionId?: string,
  ): Promise<JailedDirEntry[]> {
    return await this.callRpc(
      'project.listDir',
      { guestAlias, relativePath },
      { sessionId },
    );
  }

  public async statProjectPath(
    guestAlias: string,
    relativePath?: string,
    sessionId?: string,
  ): Promise<JailedStatResult> {
    return await this.callRpc(
      'project.stat',
      { guestAlias, relativePath },
      { sessionId },
    );
  }

  public async readProjectFile(
    guestAlias: string,
    relativePath: string,
    sessionId?: string,
  ): Promise<JailedReadResult> {
    return await this.callRpc(
      'project.readFile',
      { guestAlias, relativePath },
      { sessionId },
    );
  }

  public async writeProjectFile(
    guestAlias: string,
    relativePath: string,
    contentBase64: string,
    sessionId?: string,
  ): Promise<void> {
    await this.callRpc(
      'project.writeFile',
      { guestAlias, relativePath, contentBase64 },
      { sessionId },
    );
  }

  public async execInProject(
    guestAlias: string,
    command: string,
    args: string[] = [],
    execOptions?: JailedExecOptions,
    sessionId?: string,
  ): Promise<JailedExecResult> {
    return await this.callRpc(
      'project.exec',
      { guestAlias, command, args, options: execOptions },
      { sessionId, timeoutMs: (execOptions?.timeoutMs ?? 30_000) + 5_000 },
    );
  }

  public async stop(): Promise<void> {
    if (this.inFlightStartPromise) {
      await this.inFlightStartPromise.catch(() => undefined);
    }

    for (const [id, pending] of this.pendingRpcs.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new TunnelRpcError('SERVER_STOPPING', 'TunnelServer is shutting down.'));
      this.pendingRpcs.delete(id);
    }
    for (const waiter of this.sessionWaiters) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error('TunnelServer stopped before client connected.'));
    }
    this.sessionWaiters.clear();
    this.failedAuthByIp.clear();

    const clientsToDrain = new Set<WebSocket>();
    for (const session of this.sessions.values()) {
      clientsToDrain.add(session.ws);
    }
    this.sessions.clear();
    if (this.wss) {
      for (const client of this.wss.clients) {
        clientsToDrain.add(client);
      }
    }

    if (clientsToDrain.size > 0) {
      const closePromises: Array<Promise<void>> = [];
      for (const ws of clientsToDrain) {
        if (ws.readyState === WebSocket.CLOSED) {
          continue;
        }
        closePromises.push(
          new Promise<void>((resolve) => {
            ws.once('close', () => resolve());
            try {
              if (ws.readyState === WebSocket.OPEN) {
                ws.close(1001, 'Server shutting down');
              } else {
                ws.terminate();
              }
            } catch {
              try {
                ws.terminate();
              } catch {
                // ignore socket cleanup errors
              }
              resolve();
            }
          }),
        );
      }

      if (closePromises.length > 0) {
        let drainTimer: NodeJS.Timeout | undefined;
        await Promise.race([
          Promise.all(closePromises).then(() => undefined),
          new Promise<void>((resolve) => {
            drainTimer = setTimeout(resolve, GRACEFUL_DRAIN_TIMEOUT_MS);
            drainTimer.unref?.();
          }),
        ]);
        if (drainTimer !== undefined) {
          clearTimeout(drainTimer);
        }
      }

      for (const ws of clientsToDrain) {
        if (ws.readyState !== WebSocket.CLOSED) {
          try {
            ws.terminate();
          } catch {
            // ignore socket cleanup errors
          }
        }
      }
    }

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

    if (this.httpsServer) {
      const server = this.httpsServer;
      this.httpsServer = null;
      const closePromise = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await closePromise;
    }

    this.endpointInfo = null;
  }
}

export interface TunnelClientOptions {
  endpointUrl: string;
  pinnedCertSha256: string;
  token: string;
  sessionId?: string;
  profileId?: string;
  bridge?: JailedProjectBridge;
  handshakeTimeoutMs?: number;
  heartbeatIntervalMs?: number;
  heartbeatTimeoutMs?: number;
  autoReconnect?: boolean;
  reconnectBaseDelayMs?: number;
  reconnectMaxDelayMs?: number;
  maxReconnectAttempts?: number;
  onReconnecting?: (attempt: number, delayMs: number, reason: string) => void;
  onReconnected?: (attempt: number) => void;
  onReconnectFailed?: (reason: string) => void;
  onReconnectExhausted?: (err: Error) => void;
}

/**
 * Connects over `wss://` with mandatory X.509 raw DER SHA-256 certificate pinning
 * verified during `secureConnect` BEFORE any HTTP Upgrade or Bearer token bytes
 * are sent over the socket.
 */
export class TunnelClient {
  private readonly endpointUrl: string;
  private readonly normalizedPin: string;
  private readonly token: string;
  private readonly sessionId: string;
  private readonly profileId?: string;
  private readonly bridge?: JailedProjectBridge;
  private readonly handshakeTimeoutMs: number;
  private readonly heartbeatIntervalMs: number;
  private readonly heartbeatTimeoutMs: number;
  private readonly autoReconnect: boolean;
  private readonly reconnectBaseDelayMs: number;
  private readonly reconnectMaxDelayMs: number;
  private readonly maxReconnectAttempts: number;
  private readonly onReconnecting?: (attempt: number, delayMs: number, reason: string) => void;
  private readonly onReconnected?: (attempt: number) => void;
  private readonly onReconnectFailed?: (reason: string) => void;
  private readonly onReconnectExhausted?: (err: Error) => void;

  private ws: WebSocket | null = null;
  private inFlightConnectPromise: Promise<void> | null = null;
  private closeGeneration = 0;
  private inFlightTlsSocket: tls.TLSSocket | null = null;
  private inFlightWs: WebSocket | null = null;
  private readonly pendingRpcs = new Map<string, PendingRpc>();

  private heartbeatTimer: NodeJS.Timeout | null = null;
  private pongTimeoutTimer: NodeJS.Timeout | null = null;
  private heartbeatPingSentAt: number | null = null;
  private lastPingMs: number | null = null;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private reconnecting = false;
  private reconnectAttempt = 0;
  private reconnectCount = 0;
  private pendingDisconnectReason: string | null = null;

  constructor(options: TunnelClientOptions) {
    let parsed: URL;
    try {
      parsed = new URL(options.endpointUrl);
    } catch {
      throw new TunnelTlsPinError(`Invalid tunnel endpoint URL: "${options.endpointUrl}"`);
    }
    if (parsed.protocol !== 'wss:') {
      throw new TunnelTlsPinError(
        `TunnelClient requires encrypted wss:// protocol, got "${parsed.protocol}"`,
      );
    }
    if (!options.token || options.token.trim().length === 0) {
      throw new TunnelAuthError('TunnelClient requires a non-empty auth token.');
    }

    this.endpointUrl = options.endpointUrl;
    this.normalizedPin = normalizeCertFingerprintSha256(options.pinnedCertSha256);
    this.token = options.token;
    this.sessionId = options.sessionId ?? crypto.randomUUID();
    this.profileId = options.profileId?.trim() || undefined;
    this.bridge = options.bridge;
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? 10_000;

    this.heartbeatIntervalMs =
      options.heartbeatIntervalMs !== undefined &&
      Number.isFinite(options.heartbeatIntervalMs) &&
      options.heartbeatIntervalMs > 0
        ? Math.floor(options.heartbeatIntervalMs)
        : 0;
    this.heartbeatTimeoutMs =
      this.heartbeatIntervalMs > 0
        ? options.heartbeatTimeoutMs !== undefined &&
          Number.isFinite(options.heartbeatTimeoutMs) &&
          options.heartbeatTimeoutMs > 0
          ? Math.floor(options.heartbeatTimeoutMs)
          : Math.max(this.heartbeatIntervalMs * 2, 1_000)
        : 0;

    this.autoReconnect = options.autoReconnect ?? false;
    this.reconnectBaseDelayMs =
      options.reconnectBaseDelayMs !== undefined &&
      Number.isFinite(options.reconnectBaseDelayMs) &&
      options.reconnectBaseDelayMs >= 0
        ? Math.floor(options.reconnectBaseDelayMs)
        : 500;
    this.reconnectMaxDelayMs =
      options.reconnectMaxDelayMs !== undefined &&
      Number.isFinite(options.reconnectMaxDelayMs) &&
      options.reconnectMaxDelayMs >= 0
        ? Math.max(this.reconnectBaseDelayMs, Math.floor(options.reconnectMaxDelayMs))
        : Math.max(this.reconnectBaseDelayMs, 15_000);
    this.maxReconnectAttempts =
      options.maxReconnectAttempts !== undefined &&
      Number.isFinite(options.maxReconnectAttempts) &&
      options.maxReconnectAttempts >= 0
        ? Math.floor(options.maxReconnectAttempts)
        : 10;

    this.onReconnecting = options.onReconnecting;
    this.onReconnected = options.onReconnected;
    this.onReconnectFailed = options.onReconnectFailed;
    this.onReconnectExhausted = options.onReconnectExhausted;
  }

  public getSessionId(): string {
    return this.sessionId;
  }

  public isConnected(): boolean {
    return Boolean(this.ws && this.ws.readyState === WebSocket.OPEN);
  }

  public getConnectionMetrics(): TunnelConnectionMetrics {
    return {
      connected: this.isConnected(),
      reconnectCount: this.reconnectCount,
      lastPingMs: this.lastPingMs,
      reconnecting: this.reconnecting,
    };
  }

  private safeCallback(fn: () => void): void {
    try {
      fn();
    } catch {
      // Never allow observer callbacks to disrupt transport lifecycle cleanup
    }
  }

  private clearHeartbeatTimers(): void {
    if (this.heartbeatTimer !== null) {
      clearTimeout(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.pongTimeoutTimer !== null) {
      clearTimeout(this.pongTimeoutTimer);
      this.pongTimeoutTimer = null;
    }
    this.heartbeatPingSentAt = null;
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private startHeartbeat(ws: WebSocket, gen: number): void {
    this.clearHeartbeatTimers();
    if (this.heartbeatIntervalMs <= 0) {
      return;
    }

    const scheduleNextPing = (): void => {
      if (this.ws !== ws || ws.readyState !== WebSocket.OPEN || this.closeGeneration !== gen) {
        return;
      }
      if (this.heartbeatTimer !== null) {
        clearTimeout(this.heartbeatTimer);
        this.heartbeatTimer = null;
      }

      const timer = setTimeout(() => {
        if (this.heartbeatTimer === timer) {
          this.heartbeatTimer = null;
        }
        if (this.ws !== ws || ws.readyState !== WebSocket.OPEN || this.closeGeneration !== gen) {
          return;
        }

        this.heartbeatPingSentAt = Date.now();
        const pongTimer = setTimeout(() => {
          if (this.pongTimeoutTimer === pongTimer) {
            this.pongTimeoutTimer = null;
          }
          if (this.ws !== ws || this.closeGeneration !== gen) {
            return;
          }
          this.pendingDisconnectReason = `Heartbeat pong timed out after ${this.heartbeatTimeoutMs}ms`;
          this.clearHeartbeatTimers();
          try {
            ws.terminate();
          } catch {
            // ignore terminate errors
          }
        }, this.heartbeatTimeoutMs);
        pongTimer.unref?.();
        this.pongTimeoutTimer = pongTimer;

        try {
          ws.ping(undefined, undefined, (err) => {
            if (err && this.ws === ws && this.closeGeneration === gen) {
              this.pendingDisconnectReason = `Heartbeat ping failed: ${err.message}`;
              this.clearHeartbeatTimers();
              try {
                ws.terminate();
              } catch {
                // ignore terminate errors
              }
            }
          });
        } catch (err) {
          this.pendingDisconnectReason = `Heartbeat ping failed: ${err instanceof Error ? err.message : String(err)}`;
          this.clearHeartbeatTimers();
          try {
            ws.terminate();
          } catch {
            // ignore terminate errors
          }
        }
      }, this.heartbeatIntervalMs);
      timer.unref?.();
      this.heartbeatTimer = timer;
    };

    ws.on('pong', () => {
      if (this.ws !== ws || this.closeGeneration !== gen) {
        return;
      }
      if (this.heartbeatPingSentAt === null) {
        return;
      }
      this.lastPingMs = Math.max(0, Date.now() - this.heartbeatPingSentAt);
      this.heartbeatPingSentAt = null;
      if (this.pongTimeoutTimer !== null) {
        clearTimeout(this.pongTimeoutTimer);
        this.pongTimeoutTimer = null;
      }
      scheduleNextPing();
    });

    scheduleNextPing();
  }

  private scheduleReconnect(gen: number, reason: string): void {
    if (!this.autoReconnect || this.closeGeneration !== gen) {
      return;
    }

    const attempt = this.reconnectAttempt + 1;
    if (this.maxReconnectAttempts > 0 && attempt > this.maxReconnectAttempts) {
      this.reconnecting = false;
      this.reconnectAttempt = 0;
      this.clearReconnectTimer();
      const exhaustedMessage = `Reconnect aborted after ${this.maxReconnectAttempts} attempts: ${reason}`;
      const exhaustedError = new Error(exhaustedMessage);
      this.safeCallback(() => {
        this.onReconnectFailed?.(exhaustedMessage);
      });
      this.safeCallback(() => {
        this.onReconnectExhausted?.(exhaustedError);
      });
      return;
    }

    this.reconnectAttempt = attempt;
    this.reconnecting = true;
    const exponent = Math.min(attempt - 1, 30);
    const delayMs = Math.min(
      this.reconnectMaxDelayMs,
      Math.max(0, Math.round(this.reconnectBaseDelayMs * Math.pow(2, exponent))),
    );

    this.clearReconnectTimer();
    this.safeCallback(() => {
      this.onReconnecting?.(attempt, delayMs, reason);
    });

    // If onReconnecting synchronously called close(), abort immediately without arming a timer
    if (this.closeGeneration !== gen) {
      this.reconnecting = false;
      this.reconnectAttempt = 0;
      return;
    }

    const timer = setTimeout(() => {
      if (this.reconnectTimer === timer) {
        this.reconnectTimer = null;
      }
      void this.attemptReconnect(gen, attempt);
    }, delayMs);
    timer.unref?.();
    this.reconnectTimer = timer;
  }

  private async attemptReconnect(gen: number, attempt: number): Promise<void> {
    if (this.closeGeneration !== gen || this.isConnected()) {
      return;
    }

    try {
      // Executes FULL Phase-1 raw DER X.509 SHA-256 pin verification before Upgrade or Bearer auth
      await this.runDedupedConnect();
      if (this.closeGeneration !== gen) {
        return;
      }
      this.reconnectCount += 1;
      if (this.isConnected()) {
        this.reconnecting = false;
        this.reconnectAttempt = 0;
      }
      this.safeCallback(() => {
        this.onReconnected?.(attempt);
      });
    } catch (err) {
      if (this.closeGeneration !== gen) {
        this.reconnecting = false;
        this.reconnectAttempt = 0;
        return;
      }

      // Hard Invariant #4: Fail closed immediately on TLS pin mismatch or permanent auth rejection (401/403/4001).
      // HTTP 429 (Too Many Requests) is transient rate-limiting (`err.retryable === true`) and retries with backoff.
      if (
        err instanceof TunnelTlsPinError ||
        (err instanceof TunnelAuthError && !err.retryable)
      ) {
        this.reconnecting = false;
        this.reconnectAttempt = 0;
        this.clearReconnectTimer();
        this.safeCallback(() => {
          this.onReconnectFailed?.(err.message);
        });
        return;
      }

      const reason = err instanceof Error ? err.message : String(err);
      this.scheduleReconnect(gen, reason);
    }
  }

  /**
   * Establishes a TLS connection, verifies the server's raw DER X.509 certificate
   * against `pinnedCertSha256` in constant time, and only then performs the
   * authenticated WebSocket upgrade and hello handshake.
   */
  public async connect(): Promise<void> {
    if (this.isConnected()) {
      return;
    }
    if (this.inFlightConnectPromise) {
      return await this.inFlightConnectPromise;
    }

    this.clearReconnectTimer();
    this.reconnecting = false;
    this.reconnectAttempt = 0;
    return await this.runDedupedConnect();
  }

  private async runDedupedConnect(): Promise<void> {
    if (this.isConnected()) {
      return;
    }
    if (this.inFlightConnectPromise) {
      return await this.inFlightConnectPromise;
    }

    const connectPromise = this.connectInternal().finally(() => {
      if (this.inFlightConnectPromise === connectPromise) {
        this.inFlightConnectPromise = null;
      }
    });
    this.inFlightConnectPromise = connectPromise;
    return await connectPromise;
  }

  private async connectInternal(): Promise<void> {
    if (this.isConnected()) {
      return;
    }

    const gen = this.closeGeneration;
    const parsedUrl = new URL(this.endpointUrl);
    const rawHostname = parsedUrl.hostname.startsWith('[')
      ? parsedUrl.hostname.slice(1, -1)
      : parsedUrl.hostname;
    const port = parsedUrl.port ? Number.parseInt(parsedUrl.port, 10) : 443;
    const servername = net.isIP(rawHostname) === 0 ? rawHostname : undefined;

    let phase1Socket: tls.TLSSocket | null = null;
    let phase2Ws: WebSocket | null = null;

    try {
      // Phase 1: Establish TLS and verify certificate SHA-256 pin BEFORE transmitting
      // any HTTP Upgrade headers or Bearer credentials!
      const verifiedTlsSocket = await new Promise<tls.TLSSocket>((resolve, reject) => {
        let settled = false;
        const socket = tls.connect({
          host: rawHostname,
          port,
          servername,
          rejectUnauthorized: false,
          ALPNProtocols: ['http/1.1'],
          minVersion: 'TLSv1.2',
        });
        phase1Socket = socket;
        this.inFlightTlsSocket = socket;

        const rejectPhase1 = (err: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          socket.off('close', onEarlyClose);
          socket.destroy();
          reject(err);
        };

        const timer = setTimeout(() => {
          rejectPhase1(
            new Error(`TLS handshake timed out after ${this.handshakeTimeoutMs}ms.`),
          );
        }, this.handshakeTimeoutMs);

        const onEarlyClose = () => {
          rejectPhase1(
            new TunnelRpcError('CLIENT_CLOSING', 'TunnelClient closed during TLS handshake.'),
          );
        };

        socket.once('error', (err) => {
          rejectPhase1(err);
        });
        socket.once('close', onEarlyClose);

        socket.once('secureConnect', () => {
          if (settled) return;
          clearTimeout(timer);
          socket.off('close', onEarlyClose);

          if (this.closeGeneration !== gen) {
            rejectPhase1(
              new TunnelRpcError('CLIENT_CLOSING', 'TunnelClient closed during TLS handshake.'),
            );
            return;
          }

          const peerCert = socket.getPeerCertificate(false);
          const rawDer = peerCert?.raw;
          if (!rawDer || !Buffer.isBuffer(rawDer) || !verifyPinnedCertSha256(rawDer, this.normalizedPin)) {
            const actual =
              rawDer && Buffer.isBuffer(rawDer) && rawDer.byteLength > 0
                ? computeCertSha256(rawDer)
                : 'empty-certificate';
            rejectPhase1(
              new TunnelTlsPinError(
                `Server TLS certificate SHA-256 pin mismatch: expected ${this.normalizedPin}, received ${actual}.`,
              ),
            );
            return;
          }

          // Attach persistent error handler after TLS verification so later socket errors never go unhandled
          socket.on('error', () => {
            try {
              socket.destroy();
            } catch {
              // ignore
            }
          });

          socket.pause();
          settled = true;
          resolve(socket);
        });
      });

      if (this.closeGeneration !== gen) {
        try {
          verifiedTlsSocket.destroy();
        } catch {
          // ignore
        }
        throw new TunnelRpcError('CLIENT_CLOSING', 'TunnelClient closed during connect.');
      }

      // Phase 2: Upgrade the already-pinned TLS socket to WebSocket and complete hello_ack
      await new Promise<void>((resolve, reject) => {
        let handshakeDone = false;

        let ws: WebSocket;
        try {
          const headers: Record<string, string> = {
            Authorization: `Bearer ${this.token}`,
            'x-claudedeck-session-id': this.sessionId,
          };
          if (this.profileId) {
            headers['x-claudedeck-profile-id'] = this.profileId;
          }
          ws = new WebSocket(this.endpointUrl, {
            handshakeTimeout: this.handshakeTimeoutMs,
            maxPayload: 16 * 1024 * 1024,
            headers,
            createConnection: () => {
              verifiedTlsSocket.resume();
              return verifiedTlsSocket;
            },
          });
          phase2Ws = ws;
          this.inFlightWs = ws;
        } catch (err) {
          try {
            verifiedTlsSocket.destroy();
          } catch {
            // ignore cleanup errors
          }
          reject(err instanceof Error ? err : new Error(String(err)));
          return;
        }

        const timer = setTimeout(() => {
          if (handshakeDone) return;
          handshakeDone = true;
          try {
            ws.terminate();
          } catch {
            // ignore
          }
          reject(new Error(`Tunnel hello handshake timed out after ${this.handshakeTimeoutMs}ms.`));
        }, this.handshakeTimeoutMs);

        ws.on('unexpected-response', (_req, res) => {
          if (handshakeDone) return;
          handshakeDone = true;
          clearTimeout(timer);
          try {
            ws.terminate();
          } catch {
            // ignore
          }
          if (res.statusCode === 401 || res.statusCode === 403) {
            reject(
              new TunnelAuthError(`Tunnel authentication rejected (HTTP ${res.statusCode}).`, {
                statusCode: res.statusCode,
                retryable: false,
              }),
            );
          } else if (res.statusCode === 429) {
            reject(
              new TunnelAuthError('Tunnel rate limited (HTTP 429 Too Many Requests).', {
                statusCode: 429,
                retryable: true,
              }),
            );
          } else {
            reject(new Error(`Unexpected HTTP status during WSS upgrade: ${res.statusCode}`));
          }
        });

        // Persistent error listener handles both handshake failures and post-open WS protocol/payload errors
        ws.on('error', (err) => {
          if (!handshakeDone) {
            handshakeDone = true;
            clearTimeout(timer);
            reject(err);
          }
          try {
            ws.terminate();
          } catch {
            // ignore
          }
        });

        ws.once('open', () => {
          if (this.closeGeneration !== gen) {
            if (!handshakeDone) {
              handshakeDone = true;
              clearTimeout(timer);
              try {
                ws.terminate();
              } catch {
                // ignore
              }
              reject(new TunnelRpcError('CLIENT_CLOSING', 'TunnelClient closed during connect.'));
            }
            return;
          }
          try {
            sendJsonFrame(ws, {
              type: 'hello',
              sessionId: this.sessionId,
              token: this.token,
              timestamp: new Date().toISOString(),
            });
          } catch (err) {
            if (!handshakeDone) {
              handshakeDone = true;
              clearTimeout(timer);
              reject(err instanceof Error ? err : new Error(String(err)));
            }
          }
        });

        ws.on('message', (rawData) => {
          let parsedJson: unknown;
          try {
            const text = decodeWsFrameUtf8(rawData);
            parsedJson = JSON.parse(text);
          } catch {
            return;
          }

          const frameResult = TunnelFrameSchema.safeParse(parsedJson);
          if (!frameResult.success) return;
          const frame = frameResult.data;

          if (frame.type === 'hello_ack') {
            if (!handshakeDone) {
              handshakeDone = true;
              clearTimeout(timer);
              if (this.closeGeneration !== gen) {
                try {
                  ws.terminate();
                } catch {
                  // ignore
                }
                reject(new TunnelRpcError('CLIENT_CLOSING', 'TunnelClient closed during connect.'));
                return;
              }
              this.ws = ws;
              this.pendingDisconnectReason = null;
              this.startHeartbeat(ws, gen);
              resolve();
            }
            return;
          }

          if (frame.type === 'rpc_response') {
            const pending = this.pendingRpcs.get(frame.id);
            if (!pending || pending.ws !== ws) return;
            this.pendingRpcs.delete(frame.id);
            clearTimeout(pending.timer);
            if (frame.ok) {
              pending.resolve(frame.result);
            } else {
              pending.reject(new TunnelRpcError(frame.error.code, frame.error.message));
            }
            return;
          }

          if (frame.type === 'rpc_request') {
            void this.handleServerRequest(ws, frame);
          }
        });

        ws.once('close', (code, reason) => {
          if (!handshakeDone) {
            handshakeDone = true;
            clearTimeout(timer);
            if (code === 4001) {
              reject(new TunnelAuthError(`Tunnel hello rejected: ${reason.toString()}`));
            } else {
              reject(new Error(`Tunnel closed during handshake (code ${code})`));
            }
            return;
          }

          const wasActiveSocket = this.ws === ws;
          if (wasActiveSocket) {
            this.ws = null;
            this.clearHeartbeatTimers();
          }

          for (const [id, pending] of this.pendingRpcs.entries()) {
            if (pending.ws === ws) {
              clearTimeout(pending.timer);
              pending.reject(new TunnelRpcError('CONNECTION_CLOSED', 'Tunnel connection closed.'));
              this.pendingRpcs.delete(id);
            }
          }

          if (wasActiveSocket && this.closeGeneration === gen) {
            const reasonText = reason.toString('utf8').trim();
            const disconnectReason =
              this.pendingDisconnectReason ??
              (reasonText
                ? `Tunnel closed (code ${code}: ${reasonText})`
                : `Tunnel closed (code ${code})`);
            this.pendingDisconnectReason = null;
            if (this.autoReconnect) {
              this.scheduleReconnect(gen, disconnectReason);
            }
          }
        });
      });
    } finally {
      if (phase1Socket && this.inFlightTlsSocket === phase1Socket) {
        this.inFlightTlsSocket = null;
      }
      if (phase2Ws && this.inFlightWs === phase2Ws) {
        this.inFlightWs = null;
      }
    }
  }

  private redactErrorMessage(rawMessage: string): string {
    const redactedByBridge = this.bridge
      ? this.bridge.redactHostText(rawMessage, undefined, { redactScratchToolDir: true })
      : rawMessage;
    return redactFallbackHostPaths(redactedByBridge);
  }

  private async handleServerRequest(
    ws: WebSocket,
    req: TunnelRpcRequestFrame,
  ): Promise<void> {
    const replyOk = (result: unknown) => {
      if (ws.readyState === WebSocket.OPEN) {
        try {
          sendJsonFrame(ws, {
            type: 'rpc_response',
            id: req.id,
            ok: true,
            result,
          });
        } catch {
          // ignore
        }
      }
    };

    const replyErr = (code: string, message: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        try {
          sendJsonFrame(ws, {
            type: 'rpc_response',
            id: req.id,
            ok: false,
            error: {
              code,
              message: this.redactErrorMessage(message),
            },
          });
        } catch {
          // ignore
        }
      }
    };

    try {
      if (req.method === 'session.ping') {
        replyOk({
          pong: true,
          clientTime: new Date().toISOString(),
        });
        return;
      }

      if (!this.bridge) {
        replyErr('NO_PROJECT_BRIDGE', 'TunnelClient has no JailedProjectBridge attached.');
        return;
      }

      switch (req.method) {
        case 'project.listMounts': {
          replyOk(this.bridge.listMounts());
          return;
        }
        case 'project.listDir': {
          const params = ProjectListDirParamsSchema.parse(req.params);
          const entries = await this.bridge.listDirectory(params.guestAlias, params.relativePath);
          replyOk(entries);
          return;
        }
        case 'project.stat': {
          const params = ProjectStatParamsSchema.parse(req.params);
          const st = await this.bridge.stat(params.guestAlias, params.relativePath);
          replyOk(st);
          return;
        }
        case 'project.readFile': {
          const params = ProjectReadFileParamsSchema.parse(req.params);
          const data = await this.bridge.readFile(params.guestAlias, params.relativePath);
          replyOk(data);
          return;
        }
        case 'project.writeFile': {
          const params = ProjectWriteFileParamsSchema.parse(req.params);
          await this.bridge.writeFile(
            params.guestAlias,
            params.relativePath,
            params.contentBase64,
          );
          replyOk({ written: true });
          return;
        }
        case 'project.exec': {
          const params = ProjectExecParamsSchema.parse(req.params);
          // Do not forward untrusted remote tz or posixLocale overrides; bridge locks aligned values
          const res = await this.bridge.execInProject(
            params.guestAlias,
            params.command,
            params.args,
            {
              relativeCwd: params.options?.relativeCwd,
              timeoutMs: params.options?.timeoutMs,
            },
          );
          replyOk(res);
          return;
        }
      }
    } catch (err) {
      if (err instanceof MountSecurityError) {
        replyErr('MOUNT_SECURITY_ERROR', err.message);
        return;
      }
      replyErr(
        'BRIDGE_EXECUTION_ERROR',
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  public async ping(timeoutMs = 5_000): Promise<{ pong: true; serverTime: string }> {
    return await this.callRpc('session.ping', {}, timeoutMs);
  }

  public async callRpc<T = unknown>(
    method: TunnelRpcMethod,
    params: Record<string, unknown> = {},
    timeoutMs = 15_000,
  ): Promise<T> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new TunnelRpcError('NOT_CONNECTED', 'TunnelClient is not connected.');
    }
    const ws = this.ws;
    const id = crypto.randomUUID();

    return await new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRpcs.delete(id);
        reject(new TunnelRpcError('RPC_TIMEOUT', `RPC "${method}" timed out after ${timeoutMs}ms.`));
      }, timeoutMs);

      this.pendingRpcs.set(id, {
        ws,
        resolve: (val) => resolve(val as T),
        reject,
        timer,
      });

      try {
        sendJsonFrame(ws, {
          type: 'rpc_request',
          id,
          method,
          params,
        });
      } catch (err) {
        clearTimeout(timer);
        this.pendingRpcs.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  public async close(): Promise<void> {
    this.closeGeneration += 1;
    this.clearHeartbeatTimers();
    this.clearReconnectTimer();
    this.reconnecting = false;
    this.reconnectAttempt = 0;
    this.pendingDisconnectReason = null;

    for (const [id, pending] of this.pendingRpcs.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new TunnelRpcError('CLIENT_CLOSING', 'TunnelClient is closing.'));
      this.pendingRpcs.delete(id);
    }

    const inFlightTls = this.inFlightTlsSocket;
    this.inFlightTlsSocket = null;
    if (inFlightTls) {
      try {
        inFlightTls.destroy();
      } catch {
        // ignore
      }
    }

    const inFlightWs = this.inFlightWs;
    this.inFlightWs = null;
    if (inFlightWs) {
      try {
        inFlightWs.terminate();
      } catch {
        // ignore
      }
    }

    await this.inFlightConnectPromise?.catch(() => undefined);
    this.clearHeartbeatTimers();
    this.clearReconnectTimer();
    this.reconnecting = false;
    this.reconnectAttempt = 0;

    if (!this.ws) return;
    const ws = this.ws;
    this.ws = null;

    if (ws.readyState === WebSocket.CLOSED) return;

    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        try {
          ws.terminate();
        } catch {
          // ignore
        }
        resolve();
      }, 1_500);
      timer.unref?.();
      ws.once('close', () => {
        clearTimeout(timer);
        resolve();
      });
      try {
        ws.close(1000, 'Client closed');
      } catch {
        clearTimeout(timer);
        try {
          ws.terminate();
        } catch {
          // ignore
        }
        resolve();
      }
    });
  }
}
