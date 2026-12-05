import { spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import type * as stream from 'node:stream';
import * as tls from 'node:tls';
import { buildIsolatedHostToolEnv, type ProxyNode } from '@claudedeck/shared';
import { compileMihomoConfig, type CompileMihomoParams } from './compiler.js';

const DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS = 10_000;
const DEFAULT_PORT_READY_TIMEOUT_MS = 2_500;
const MAX_STDERR_RING_BYTES = 16 * 1024;

export interface MihomoSidecarOptions {
  workDir: string;
  binaryPath?: string;
  bridgeHandshakeTimeoutMs?: number;
  portReadyTimeoutMs?: number;
  onUnexpectedExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

export interface ApplyMihomoResult {
  running: boolean;
  binaryPath: string | null;
  configPath: string;
  fallbackBridgePorts: number[];
}

interface ActiveLocalBridge {
  port: number;
  isListening: () => boolean;
  close: () => Promise<void>;
}

function isExecutableFileSync(
  candidatePath: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!candidatePath) return false;
  try {
    const stat = fs.statSync(candidatePath);
    if (!stat.isFile()) return false;
    if (platform === 'win32') {
      fs.accessSync(candidatePath, fs.constants.R_OK);
      return true;
    }
    fs.accessSync(candidatePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

class SocketByteReader {
  private chunks: Buffer[] = [];
  private totalBytes = 0;
  private ended = false;
  private socketError: Error | null = null;
  private waiter: (() => void) | null = null;

  private readonly onData = (chunk: Buffer) => {
    this.chunks.push(chunk);
    this.totalBytes += chunk.length;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w();
    }
  };

  private readonly onEnd = () => {
    this.ended = true;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w();
    }
  };

  private readonly onError = (err: Error) => {
    this.socketError = err;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w();
    }
  };

  constructor(private readonly socket: net.Socket) {
    socket.on('data', this.onData);
    socket.once('end', this.onEnd);
    socket.once('close', this.onEnd);
    socket.once('error', this.onError);
  }

  async readExact(byteCount: number, timeoutMs = 8000): Promise<Buffer> {
    const deadline = Date.now() + timeoutMs;
    while (this.totalBytes < byteCount) {
      if (this.socketError) throw this.socketError;
      if (this.ended) {
        throw new Error('Socket closed prematurely during proxy handshake.');
      }
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        throw new Error('Timed out during proxy handshake.');
      }
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          if (this.waiter) this.waiter = null;
          reject(new Error('Timed out during proxy handshake.'));
        }, remainingMs);
        this.waiter = () => {
          clearTimeout(timer);
          resolve();
        };
      });
    }

    const full = Buffer.concat(this.chunks, this.totalBytes);
    const out = full.subarray(0, byteCount);
    const rest = full.subarray(byteCount);
    this.chunks = rest.length > 0 ? [rest] : [];
    this.totalBytes = rest.length;
    return out;
  }

  async readUntilHeaderEnd(maxBytes = 16384, timeoutMs = 8000): Promise<string> {
    const delimiter = Buffer.from('\r\n\r\n');
    const deadline = Date.now() + timeoutMs;

    while (true) {
      if (this.totalBytes > 0) {
        const merged = Buffer.concat(this.chunks, this.totalBytes);
        const idx = merged.indexOf(delimiter);
        if (idx !== -1) {
          const headerPart = merged.subarray(0, idx + delimiter.length).toString('latin1');
          const rest = merged.subarray(idx + delimiter.length);
          this.chunks = rest.length > 0 ? [rest] : [];
          this.totalBytes = rest.length;
          return headerPart;
        }
        if (this.totalBytes > maxBytes) {
          throw new Error('Proxy response headers exceeded maximum allowed size.');
        }
      }
      if (this.socketError) throw this.socketError;
      if (this.ended) {
        throw new Error('Upstream proxy closed connection before completing headers.');
      }
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        throw new Error('Timed out waiting for upstream proxy headers.');
      }
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          if (this.waiter) this.waiter = null;
          reject(new Error('Timed out waiting for upstream proxy headers.'));
        }, remainingMs);
        this.waiter = () => {
          clearTimeout(timer);
          resolve();
        };
      });
    }
  }

  detachAndUnshiftRemainder(): void {
    this.socket.off('data', this.onData);
    this.socket.off('end', this.onEnd);
    this.socket.off('close', this.onEnd);
    this.socket.off('error', this.onError);

    if (this.totalBytes > 0) {
      const remainder = Buffer.concat(this.chunks, this.totalBytes);
      this.chunks = [];
      this.totalBytes = 0;
      this.socket.unshift(remainder);
    }
  }
}

function getUpstreamCredentials(node: ProxyNode): {
  username?: string;
  password?: string;
} {
  const username =
    typeof node.outboundConfig.username === 'string' && node.outboundConfig.username.length > 0
      ? node.outboundConfig.username
      : undefined;
  const password =
    typeof node.outboundConfig.password === 'string' && node.outboundConfig.password.length > 0
      ? node.outboundConfig.password
      : undefined;
  return { username, password };
}

function stripHostBrackets(host: string): string {
  return host.trim().replace(/^\[|\]$/g, '');
}

function isSafeProxyTargetHost(targetHost: string): boolean {
  if (!targetHost || targetHost.length > 255) {
    return false;
  }
  for (let i = 0; i < targetHost.length; i++) {
    const code = targetHost.charCodeAt(i);
    if (
      code <= 0x20 ||
      code === 0x7f ||
      code === 0x2f || // '/'
      code === 0x40 || // '@'
      code === 0x5c // '\\'
    ) {
      return false;
    }
  }
  return true;
}

function openRawUpstreamSocket(
  node: ProxyNode,
  timeoutMs: number,
  onSocket?: (socket: net.Socket) => void,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const rawHost = stripHostBrackets(node.server);
    const rawSocket: net.Socket = node.tls
      ? tls.connect({
          host: rawHost,
          port: node.port,
          servername: node.sni || (net.isIP(rawHost) ? undefined : rawHost),
          rejectUnauthorized: !node.skipCertVerify,
        })
      : net.connect({
          host: rawHost,
          port: node.port,
        });

    const connectEvent = node.tls ? 'secureConnect' : 'connect';
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      rawSocket.off('close', onEarlyClose);
      rawSocket.destroy();
      reject(new Error(`Timed out connecting to upstream proxy ${node.server}:${node.port}`));
    }, timeoutMs);

    const onEarlyClose = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`Upstream proxy socket ${node.server}:${node.port} closed during connect`));
    };

    rawSocket.once(connectEvent, () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rawSocket.off('close', onEarlyClose);
      resolve(rawSocket);
    });

    rawSocket.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rawSocket.off('close', onEarlyClose);
      rawSocket.destroy();
      reject(err);
    });

    rawSocket.once('close', onEarlyClose);

    onSocket?.(rawSocket);
  });
}

async function connectTunnelViaHttpUpstream(
  node: ProxyNode,
  targetHost: string,
  targetPort: number,
  timeoutMs = 8000,
): Promise<net.Socket> {
  if (
    !isSafeProxyTargetHost(targetHost) ||
    !Number.isInteger(targetPort) ||
    targetPort < 1 ||
    targetPort > 65535
  ) {
    throw new Error('Invalid proxy CONNECT target host or port.');
  }
  const socket = await openRawUpstreamSocket(node, timeoutMs);
  const reader = new SocketByteReader(socket);

  try {
    const formattedHost = net.isIPv6(targetHost) ? `[${targetHost}]` : targetHost;
    const { username, password } = getUpstreamCredentials(node);
    const lines = [
      `CONNECT ${formattedHost}:${targetPort} HTTP/1.1`,
      `Host: ${formattedHost}:${targetPort}`,
      'Proxy-Connection: close',
    ];
    if (username !== undefined || password !== undefined) {
      const token = Buffer.from(`${username ?? ''}:${password ?? ''}`, 'utf8').toString(
        'base64',
      );
      lines.push(`Proxy-Authorization: Basic ${token}`);
    }
    socket.write(`${lines.join('\r\n')}\r\n\r\n`);

    const headerText = await reader.readUntilHeaderEnd(16384, timeoutMs);
    const firstLine = headerText.split('\r\n')[0] ?? '';
    const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/i.exec(firstLine);
    const statusCode = statusMatch?.[1] ? Number.parseInt(statusMatch[1], 10) : 0;
    if (statusCode !== 200) {
      throw new Error(
        `Upstream HTTP proxy ${node.server}:${node.port} rejected CONNECT with status ${statusCode || 'unknown'}`,
      );
    }

    reader.detachAndUnshiftRemainder();
    return socket;
  } catch (err) {
    reader.detachAndUnshiftRemainder();
    socket.destroy();
    throw err;
  }
}

export function encodeIpv6Bytes(ipv6: string): Buffer {
  // Expand IPv6 literal (including IPv4-mapped/embedded dotted-quad suffixes like ::ffff:192.0.2.1) into 16 bytes
  const withoutBrackets = stripHostBrackets(ipv6);
  const withoutZone = withoutBrackets.split('%')[0] ?? withoutBrackets;
  let normalized = withoutZone.toLowerCase();

  const lastColon = normalized.lastIndexOf(':');
  if (lastColon !== -1) {
    const tail = normalized.slice(lastColon + 1);
    if (tail.includes('.')) {
      const octets = tail.split('.').map((o) => Number.parseInt(o, 10));
      if (
        octets.length !== 4 ||
        octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)
      ) {
        throw new Error(`Invalid IPv4-embedded IPv6 address "${ipv6}".`);
      }
      const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
      const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
      normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
    }
  }

  const parts = normalized.split('::');
  if (parts.length > 2) {
    throw new Error(`Invalid IPv6 address "${ipv6}".`);
  }
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = parts.length === 2 ? 8 - (left.length + right.length) : 0;
  if (
    (parts.length === 1 && left.length !== 8) ||
    (parts.length === 2 && missing < 1)
  ) {
    throw new Error(`Invalid IPv6 address "${ipv6}".`);
  }

  const groups = [
    ...left,
    ...Array.from({ length: missing }, () => '0'),
    ...right,
  ];
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const groupHex = groups[i] ?? '0';
    if (!/^[0-9a-f]{1,4}$/.test(groupHex)) {
      throw new Error(`Invalid IPv6 group "${groupHex}" in "${ipv6}".`);
    }
    buf.writeUInt16BE(Number.parseInt(groupHex, 16), i * 2);
  }
  return buf;
}

async function connectTunnelViaSocks5Upstream(
  node: ProxyNode,
  targetHost: string,
  targetPort: number,
  timeoutMs = 8000,
  onSocket?: (socket: net.Socket) => void,
): Promise<net.Socket> {
  if (
    !isSafeProxyTargetHost(targetHost) ||
    !Number.isInteger(targetPort) ||
    targetPort < 1 ||
    targetPort > 65535
  ) {
    throw new Error('Invalid proxy SOCKS5 target host or port.');
  }
  const socket = await openRawUpstreamSocket(node, timeoutMs, onSocket);
  const reader = new SocketByteReader(socket);

  try {
    const { username, password } = getUpstreamCredentials(node);
    const hasAuth = username !== undefined || password !== undefined;

    socket.write(
      hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]),
    );

    const methodResp = await reader.readExact(2, timeoutMs);
    if (methodResp[0] !== 0x05) {
      throw new Error('Upstream SOCKS5 server returned invalid protocol version.');
    }
    const chosenMethod = methodResp[1];
    if (chosenMethod === 0x02) {
      const uBuf = Buffer.from(username ?? '', 'utf8');
      const pBuf = Buffer.from(password ?? '', 'utf8');
      if (uBuf.length > 255 || pBuf.length > 255) {
        throw new Error('SOCKS5 username/password exceeds 255 bytes.');
      }
      socket.write(
        Buffer.concat([
          Buffer.from([0x01, uBuf.length]),
          uBuf,
          Buffer.from([pBuf.length]),
          pBuf,
        ]),
      );
      const authResp = await reader.readExact(2, timeoutMs);
      if (authResp[1] !== 0x00) {
        throw new Error('Upstream SOCKS5 proxy rejected username/password credentials.');
      }
    } else if (chosenMethod !== 0x00) {
      throw new Error(
        `Upstream SOCKS5 proxy rejected authentication methods (code 0x${(chosenMethod ?? 0xff).toString(16)}).`,
      );
    }

    let addrPayload: Buffer;
    if (net.isIPv4(targetHost)) {
      const octets = targetHost.split('.').map((o) => Number.parseInt(o, 10));
      addrPayload = Buffer.from([0x01, ...octets]);
    } else if (net.isIPv6(targetHost)) {
      addrPayload = Buffer.concat([Buffer.from([0x04]), encodeIpv6Bytes(targetHost)]);
    } else {
      const domainBuf = Buffer.from(targetHost, 'utf8');
      if (domainBuf.length > 255) {
        throw new Error('Target hostname exceeds 255 bytes for SOCKS5.');
      }
      addrPayload = Buffer.concat([Buffer.from([0x03, domainBuf.length]), domainBuf]);
    }

    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);

    socket.write(
      Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPayload, portBuf]),
    );

    const replyHead = await reader.readExact(4, timeoutMs);
    if (replyHead[0] !== 0x05 || replyHead[1] !== 0x00) {
      throw new Error(
        `Upstream SOCKS5 CONNECT failed with reply code 0x${(replyHead[1] ?? 0xff).toString(16)}.`,
      );
    }

    const atyp = replyHead[3];
    if (atyp === 0x01) {
      await reader.readExact(6, timeoutMs);
    } else if (atyp === 0x04) {
      await reader.readExact(18, timeoutMs);
    } else if (atyp === 0x03) {
      const lenBuf = await reader.readExact(1, timeoutMs);
      await reader.readExact((lenBuf[0] ?? 0) + 2, timeoutMs);
    } else {
      throw new Error(`Unexpected SOCKS5 ATYP 0x${(atyp ?? 0).toString(16)}`);
    }

    reader.detachAndUnshiftRemainder();
    return socket;
  } catch (err) {
    reader.detachAndUnshiftRemainder();
    socket.destroy();
    throw err;
  }
}

export class Socks5UpstreamAgent extends http.Agent {
  private destroyed = false;
  private readonly inFlightSockets = new Set<net.Socket>();
  private readonly tlsHandshakeTimers = new Set<ReturnType<typeof setTimeout>>();

  constructor(
    private readonly upstreamNode: ProxyNode,
    private readonly targetHost: string,
    private readonly targetPort: number,
    private readonly isHttpsTarget: boolean,
    private readonly timeoutMs: number,
    private readonly activeSockets?: Set<net.Socket>,
  ) {
    super({ keepAlive: false });
  }

  private trackSocket(socket: net.Socket): () => void {
    this.inFlightSockets.add(socket);
    this.activeSockets?.add(socket);

    const untrackAll = () => {
      this.inFlightSockets.delete(socket);
      this.activeSockets?.delete(socket);
    };
    socket.once('close', untrackAll);

    return () => {
      this.inFlightSockets.delete(socket);
    };
  }

  override destroy(): void {
    this.destroyed = true;
    for (const timer of this.tlsHandshakeTimers) {
      clearTimeout(timer);
    }
    this.tlsHandshakeTimers.clear();

    for (const socket of Array.from(this.inFlightSockets)) {
      this.inFlightSockets.delete(socket);
      this.activeSockets?.delete(socket);
      try {
        if (socket.listenerCount('error') === 0) {
          socket.on('error', () => {
            // swallow post-destroy cleanup errors
          });
        }
        socket.destroy();
      } catch {
        // ignore cleanup errors
      }
    }
    super.destroy();
  }

  override createConnection(
    _options: http.ClientRequestArgs,
    callback?: (err: Error | null, stream: stream.Duplex) => void,
  ): stream.Duplex | null | undefined {
    let callbackInvoked = false;
    const notifyError = (err: Error) => {
      if (callbackInvoked) return;
      callbackInvoked = true;
      (callback as ((error: Error) => void) | undefined)?.(err);
    };
    const notifySuccess = (sock: stream.Duplex) => {
      if (callbackInvoked) return;
      callbackInvoked = true;
      callback?.(null, sock);
    };

    if (this.destroyed) {
      queueMicrotask(() => {
        notifyError(new Error('SOCKS5 upstream agent was already destroyed.'));
      });
      return undefined;
    }

    let untrackTunnelInFlight: (() => void) | null = null;

    void connectTunnelViaSocks5Upstream(
      this.upstreamNode,
      this.targetHost,
      this.targetPort,
      this.timeoutMs,
      (rawSock) => {
        if (this.destroyed) {
          rawSock.destroy();
          return;
        }
        untrackTunnelInFlight = this.trackSocket(rawSock);
      },
    )
      .then((tunnelSocket) => {
        if (!untrackTunnelInFlight) {
          untrackTunnelInFlight = this.trackSocket(tunnelSocket);
        }
        if (this.destroyed) {
          tunnelSocket.destroy();
          notifyError(new Error('SOCKS5 upstream agent was destroyed before tunnel completed.'));
          return;
        }
        if (!this.isHttpsTarget) {
          untrackTunnelInFlight();
          notifySuccess(tunnelSocket);
          return;
        }

        const tlsSocket = tls.connect({
          socket: tunnelSocket,
          servername: net.isIP(this.targetHost) ? undefined : this.targetHost,
        });
        const untrackTlsInFlight = this.trackSocket(tlsSocket);

        let tlsDone = false;
        const tlsTimeoutMs = this.timeoutMs > 0 ? this.timeoutMs : 10_000;

        const destroyPairSafely = () => {
          if (tlsSocket.listenerCount('error') === 0) {
            tlsSocket.on('error', () => {
              // ignore post-abort TLS socket errors
            });
          }
          if (tunnelSocket.listenerCount('error') === 0) {
            tunnelSocket.on('error', () => {
              // ignore post-abort tunnel socket errors
            });
          }
          tlsSocket.destroy();
          tunnelSocket.destroy();
        };

        const cleanupTlsListeners = () => {
          clearTimeout(tlsTimer);
          this.tlsHandshakeTimers.delete(tlsTimer);
          tlsSocket.off('error', onTlsError);
          tlsSocket.off('close', onTlsClose);
          tlsSocket.off('secureConnect', onSecureConnect);
        };

        const tlsTimer = setTimeout(() => {
          if (tlsDone) return;
          tlsDone = true;
          cleanupTlsListeners();
          destroyPairSafely();
          notifyError(
            new Error(`TLS handshake over SOCKS5 upstream timed out after ${tlsTimeoutMs}ms.`),
          );
        }, tlsTimeoutMs);
        this.tlsHandshakeTimers.add(tlsTimer);

        const onTlsError = (tlsErr: Error) => {
          if (tlsDone) return;
          tlsDone = true;
          cleanupTlsListeners();
          destroyPairSafely();
          notifyError(tlsErr);
        };

        const onTlsClose = () => {
          if (tlsDone) return;
          tlsDone = true;
          cleanupTlsListeners();
          destroyPairSafely();
          notifyError(
            new Error(
              this.destroyed
                ? 'SOCKS5 upstream agent was destroyed during TLS handshake.'
                : 'TLS socket closed before handshake completed over SOCKS5 upstream.',
            ),
          );
        };

        const onSecureConnect = () => {
          if (tlsDone) return;
          tlsDone = true;
          cleanupTlsListeners();
          if (this.destroyed) {
            destroyPairSafely();
            notifyError(new Error('SOCKS5 upstream agent was destroyed during TLS handshake.'));
            return;
          }
          untrackTunnelInFlight?.();
          untrackTlsInFlight();
          notifySuccess(tlsSocket);
        };

        tlsSocket.once('error', onTlsError);
        tlsSocket.once('close', onTlsClose);
        tlsSocket.once('secureConnect', onSecureConnect);
      })
      .catch((err: unknown) => {
        notifyError(err instanceof Error ? err : new Error(String(err)));
      });

    return undefined;
  }
}

async function connectViaUpstreamNode(
  node: ProxyNode,
  targetHost: string,
  targetPort: number,
  timeoutMs = 8000,
): Promise<net.Socket> {
  if (node.protocol === 'socks5') {
    return connectTunnelViaSocks5Upstream(node, targetHost, targetPort, timeoutMs);
  }
  return connectTunnelViaHttpUpstream(node, targetHost, targetPort, timeoutMs);
}

function pipeBidirectional(
  clientSocket: net.Socket,
  upstreamSocket: net.Socket,
  activeSockets: Set<net.Socket>,
): void {
  activeSockets.add(upstreamSocket);
  upstreamSocket.once('close', () => activeSockets.delete(upstreamSocket));
  upstreamSocket.on('error', () => {
    clientSocket.destroy();
    upstreamSocket.destroy();
  });
  clientSocket.on('error', () => {
    upstreamSocket.destroy();
    clientSocket.destroy();
  });

  clientSocket.pipe(upstreamSocket);
  upstreamSocket.pipe(clientSocket);
}

async function handleInboundSocks5Client(
  clientSocket: net.Socket,
  upstreamNode: ProxyNode,
  activeSockets: Set<net.Socket>,
  handshakeTimeoutMs = DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS,
): Promise<void> {
  const reader = new SocketByteReader(clientSocket);
  const handshakeTimer = setTimeout(() => {
    clientSocket.destroy();
  }, handshakeTimeoutMs);
  try {
    const greetHead = await reader.readExact(2, handshakeTimeoutMs);
    if (greetHead[0] !== 0x05) {
      clientSocket.destroy();
      return;
    }
    const nmethods = greetHead[1] ?? 0;
    if (nmethods > 0) {
      await reader.readExact(nmethods, handshakeTimeoutMs);
    }
    // Reply No-Auth (bound to 127.0.0.1 loopback only)
    clientSocket.write(Buffer.from([0x05, 0x00]));

    const reqHead = await reader.readExact(4, handshakeTimeoutMs);
    if (reqHead[0] !== 0x05 || reqHead[1] !== 0x01) {
      // Only CONNECT (0x01) supported
      clientSocket.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      clientSocket.end();
      return;
    }

    const atyp = reqHead[3];
    let targetHost = '';
    if (atyp === 0x01) {
      const ipBuf = await reader.readExact(4, handshakeTimeoutMs);
      targetHost = `${ipBuf[0]}.${ipBuf[1]}.${ipBuf[2]}.${ipBuf[3]}`;
    } else if (atyp === 0x03) {
      const lenBuf = await reader.readExact(1, handshakeTimeoutMs);
      const domBuf = await reader.readExact(lenBuf[0] ?? 0, handshakeTimeoutMs);
      targetHost = domBuf.toString('utf8');
    } else if (atyp === 0x04) {
      const ip6Buf = await reader.readExact(16, handshakeTimeoutMs);
      const parts: string[] = [];
      for (let i = 0; i < 16; i += 2) {
        parts.push(ip6Buf.readUInt16BE(i).toString(16));
      }
      targetHost = parts.join(':');
    } else {
      clientSocket.write(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      clientSocket.end();
      return;
    }

    const portBuf = await reader.readExact(2, handshakeTimeoutMs);
    const targetPort = portBuf.readUInt16BE(0);

    if (!isSafeProxyTargetHost(targetHost) || targetPort < 1 || targetPort > 65535) {
      clearTimeout(handshakeTimer);
      reader.detachAndUnshiftRemainder();
      if (!clientSocket.destroyed) {
        clientSocket.write(Buffer.from([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        clientSocket.end();
      }
      return;
    }

    const upstreamSocket = await connectViaUpstreamNode(
      upstreamNode,
      targetHost,
      targetPort,
      handshakeTimeoutMs,
    );

    clearTimeout(handshakeTimer);
    if (clientSocket.destroyed) {
      upstreamSocket.destroy();
      return;
    }
    reader.detachAndUnshiftRemainder();
    clientSocket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    pipeBidirectional(clientSocket, upstreamSocket, activeSockets);
  } catch {
    reader.detachAndUnshiftRemainder();
    if (!clientSocket.destroyed) {
      try {
        clientSocket.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      } catch {
        // ignore write failure
      }
      clientSocket.destroy();
    }
  } finally {
    clearTimeout(handshakeTimer);
  }
}

export function parseConnectAuthority(rawUrl: string): { host: string; port: number } | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) return null;
    const host = trimmed.slice(1, closeIdx);
    if (!host || !isSafeProxyTargetHost(host) || !net.isIPv6(host)) {
      return null;
    }
    const rest = trimmed.slice(closeIdx + 1);
    if (!rest.startsWith(':')) return null;
    const portStr = rest.slice(1);
    if (!/^\d{1,5}$/.test(portStr)) return null;
    const port = Number.parseInt(portStr, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port };
  }

  const colonIdx = trimmed.lastIndexOf(':');
  if (colonIdx === -1) {
    if (!isSafeProxyTargetHost(trimmed)) return null;
    return { host: trimmed, port: 443 };
  }
  const host = trimmed.slice(0, colonIdx);
  const portStr = trimmed.slice(colonIdx + 1);
  if (!isSafeProxyTargetHost(host) || host.includes(':')) return null;
  if (!/^\d{1,5}$/.test(portStr)) return null;
  const port = Number.parseInt(portStr, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  return { host, port };
}

function startLocalMixedBridge(
  dedicatedPort: number,
  upstreamNode: ProxyNode,
  handshakeTimeoutMs = DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS,
): Promise<ActiveLocalBridge> {
  return new Promise((resolve, reject) => {
    const activeSockets = new Set<net.Socket>();

    const httpServer = http.createServer((req, res) => {
      // Forward plain HTTP proxy requests strictly through upstreamNode (never direct!)
      const rawUrl = req.url ?? '';
      let targetUrl: URL;
      try {
        targetUrl = rawUrl.startsWith('http://') || rawUrl.startsWith('https://')
          ? new URL(rawUrl)
          : new URL(`http://${req.headers.host ?? ''}${rawUrl}`);
      } catch {
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('Bad proxy request URL');
        return;
      }

      const forwardHeaders: http.OutgoingHttpHeaders = { ...req.headers };
      delete forwardHeaders['proxy-authorization'];
      delete forwardHeaders['proxy-connection'];
      forwardHeaders.connection = 'close';

      if (upstreamNode.protocol === 'http') {
        const { username, password } = getUpstreamCredentials(upstreamNode);
        if (username !== undefined || password !== undefined) {
          const auth = Buffer.from(`${username ?? ''}:${password ?? ''}`, 'utf8').toString(
            'base64',
          );
          forwardHeaders['Proxy-Authorization'] = `Basic ${auth}`;
        }

        const upstreamHost = stripHostBrackets(upstreamNode.server);
        const transport = upstreamNode.tls ? https : http;
        const upstreamReq = transport.request(
          {
            host: upstreamHost,
            port: upstreamNode.port,
            method: req.method ?? 'GET',
            path: targetUrl.href,
            headers: forwardHeaders,
            agent: false,
            ...(upstreamNode.tls
              ? {
                  servername:
                    upstreamNode.sni ||
                    (net.isIP(upstreamHost) ? undefined : upstreamHost),
                  rejectUnauthorized: !upstreamNode.skipCertVerify,
                }
              : {}),
          },
          (upstreamRes) => {
            clearTimeout(upstreamHandshakeTimer);
            upstreamRes.on('error', () => {
              clearTimeout(upstreamHandshakeTimer);
              if (!res.headersSent) {
                res.writeHead(502, { 'Content-Type': 'text/plain' });
                res.end('Bad Gateway via upstream HTTP proxy');
              } else {
                res.destroy();
              }
            });
            res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
            upstreamRes.pipe(res);
          },
        );
        const upstreamHandshakeTimer = setTimeout(() => {
          upstreamReq.destroy(new Error('Timed out waiting for upstream HTTP proxy response'));
        }, handshakeTimeoutMs);
        res.once('close', () => {
          upstreamReq.destroy();
        });
        req.on('error', () => {
          upstreamReq.destroy();
        });
        upstreamReq.once('close', () => clearTimeout(upstreamHandshakeTimer));
        upstreamReq.on('error', (err) => {
          clearTimeout(upstreamHandshakeTimer);
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
            res.end(`Bad Gateway via upstream HTTP proxy: ${err.message}`);
          } else {
            res.destroy();
          }
        });
        req.pipe(upstreamReq);
      } else {
        // Upstream SOCKS5 / SOCKS5-TLS proxy via custom http.Agent using connectTunnelViaSocks5Upstream
        const targetHost = stripHostBrackets(targetUrl.hostname);
        const targetPort = targetUrl.port
          ? Number.parseInt(targetUrl.port, 10)
          : targetUrl.protocol === 'https:'
            ? 443
            : 80;
        if (
          !isSafeProxyTargetHost(targetHost) ||
          !Number.isInteger(targetPort) ||
          targetPort < 1 ||
          targetPort > 65535
        ) {
          res.writeHead(400, { 'Content-Type': 'text/plain' });
          res.end('Bad proxy target host or port');
          return;
        }

        const socksAgent = new Socks5UpstreamAgent(
          upstreamNode,
          targetHost,
          targetPort,
          targetUrl.protocol === 'https:',
          handshakeTimeoutMs,
          activeSockets,
        );
        let agentDestroyed = false;
        const destroySocksAgent = () => {
          if (agentDestroyed) return;
          agentDestroyed = true;
          socksAgent.destroy();
        };

        const client = targetUrl.protocol === 'https:' ? https : http;
        const upstreamReq = client.request(
          targetUrl,
          {
            method: req.method ?? 'GET',
            headers: forwardHeaders,
            agent: socksAgent,
          },
          (upstreamRes) => {
            clearTimeout(upstreamHandshakeTimer);
            upstreamRes.once('end', destroySocksAgent);
            upstreamRes.once('close', destroySocksAgent);
            upstreamRes.on('error', () => {
              clearTimeout(upstreamHandshakeTimer);
              destroySocksAgent();
              if (!res.headersSent) {
                res.writeHead(502, { 'Content-Type': 'text/plain' });
                res.end('Bad Gateway via upstream SOCKS5 proxy');
              } else {
                res.destroy();
              }
            });
            res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
            upstreamRes.pipe(res);
          },
        );
        const upstreamHandshakeTimer = setTimeout(() => {
          upstreamReq.destroy(new Error('Timed out waiting for upstream SOCKS5 proxy response'));
          destroySocksAgent();
        }, handshakeTimeoutMs);
        res.once('close', () => {
          upstreamReq.destroy();
          destroySocksAgent();
        });
        req.on('error', () => {
          upstreamReq.destroy();
          destroySocksAgent();
        });
        upstreamReq.once('close', () => clearTimeout(upstreamHandshakeTimer));
        upstreamReq.on('error', (err) => {
          clearTimeout(upstreamHandshakeTimer);
          destroySocksAgent();
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
            res.end(`Bad Gateway via upstream SOCKS5 proxy: ${err.message}`);
          } else {
            res.destroy();
          }
        });
        req.pipe(upstreamReq);
      }
    });

    httpServer.headersTimeout = handshakeTimeoutMs;
    httpServer.requestTimeout = Math.max(handshakeTimeoutMs, 30_000);

    httpServer.on('connect', (req, clientSocket, head) => {
      const sock = clientSocket as net.Socket;
      const target = parseConnectAuthority(req.url ?? '');
      if (!target) {
        sock.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        sock.destroy();
        return;
      }

      const connectHandshakeTimer = setTimeout(() => {
        sock.destroy();
      }, handshakeTimeoutMs);

      void connectViaUpstreamNode(upstreamNode, target.host, target.port, handshakeTimeoutMs)
        .then((upstreamSocket) => {
          clearTimeout(connectHandshakeTimer);
          if (sock.destroyed) {
            upstreamSocket.destroy();
            return;
          }
          sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (head.length > 0) {
            upstreamSocket.write(head);
          }
          pipeBidirectional(sock, upstreamSocket, activeSockets);
        })
        .catch((err: unknown) => {
          clearTimeout(connectHandshakeTimer);
          if (!sock.destroyed) {
            const msg = err instanceof Error ? err.message : 'Upstream connection failed';
            sock.write(
              `HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${msg}`,
            );
            sock.destroy();
          }
        });
    });

    const netServer = net.createServer((clientSocket) => {
      activeSockets.add(clientSocket);
      const initialDataTimer = setTimeout(() => {
        clientSocket.destroy();
      }, handshakeTimeoutMs);
      clientSocket.once('close', () => {
        clearTimeout(initialDataTimer);
        activeSockets.delete(clientSocket);
      });
      clientSocket.on('error', () => clientSocket.destroy());

      clientSocket.once('data', (firstChunk: Buffer) => {
        clearTimeout(initialDataTimer);
        if (firstChunk.length === 0) return;
        clientSocket.pause();
        clientSocket.unshift(firstChunk);

        if (firstChunk[0] === 0x05) {
          clientSocket.resume();
          void handleInboundSocks5Client(
            clientSocket,
            upstreamNode,
            activeSockets,
            handshakeTimeoutMs,
          );
        } else {
          httpServer.emit('connection', clientSocket);
          clientSocket.resume();
        }
      });
    });

    const onInitialError = (err: Error) => {
      reject(err);
    };
    netServer.once('error', onInitialError);

    netServer.listen(dedicatedPort, '127.0.0.1', () => {
      netServer.off('error', onInitialError);
      netServer.on('error', () => {
        // Keep bridge running on transient accept/socket errors after listen
      });
      let closed = false;
      netServer.once('close', () => {
        closed = true;
      });
      resolve({
        port: dedicatedPort,
        isListening: () => !closed && netServer.listening,
        close: () => {
          if (closed) {
            return Promise.resolve();
          }
          closed = true;
          return new Promise<void>((resolveClose) => {
            for (const s of activeSockets) {
              s.destroy();
            }
            activeSockets.clear();
            httpServer.close();
            if (!netServer.listening) {
              resolveClose();
              return;
            }
            netServer.close(() => resolveClose());
          });
        },
      });
    });
  });
}

async function waitForPortsReady(
  targets: ReadonlyArray<{ host: string; port: number }>,
  isAlive: () => boolean,
  maxWaitMs = DEFAULT_PORT_READY_TIMEOUT_MS,
): Promise<boolean> {
  if (targets.length === 0) {
    await new Promise((r) => setTimeout(r, 120));
    return isAlive();
  }

  const deadline = Date.now() + maxWaitMs;
  for (const target of targets) {
    const probeHost = stripHostBrackets(target.host) || '127.0.0.1';
    const port = target.port;
    let portReady = false;
    while (Date.now() < deadline && isAlive()) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;
      const probeTimeoutMs = Math.max(1, Math.min(250, remainingMs));
      const reachable = await new Promise<boolean>((resolve) => {
        let done = false;
        const finishProbe = (ok: boolean) => {
          if (done) return;
          done = true;
          clearTimeout(probeTimer);
          probe.destroy();
          resolve(ok);
        };
        const probe = net.createConnection({ host: probeHost, port });
        const probeTimer = setTimeout(() => finishProbe(false), probeTimeoutMs);
        probe.once('connect', () => finishProbe(true));
        probe.once('error', () => finishProbe(false));
        probe.once('close', () => finishProbe(false));
      });
      if (reachable) {
        portReady = true;
        break;
      }
      const sleepMs = Math.min(40, Math.max(0, deadline - Date.now()));
      if (sleepMs > 0) {
        await new Promise((r) => setTimeout(r, sleepMs));
      }
    }
    if (!portReady) {
      return false;
    }
  }
  return isAlive();
}

export class MihomoSidecarManager {
  private readonly workDir: string;
  private readonly explicitBinaryPath: string | undefined;
  private readonly bridgeHandshakeTimeoutMs: number;
  private readonly portReadyTimeoutMs: number;
  private readonly onUnexpectedExit:
    | ((code: number | null, signal: NodeJS.Signals | null) => void)
    | undefined;
  private childProcess: ChildProcess | null = null;
  private fallbackBridges: ActiveLocalBridge[] = [];
  private mutexChain: Promise<void> = Promise.resolve();
  private lastAppliedHash: string | null = null;
  private activeBinaryPath: string | null = null;
  private recentStderr = '';

  constructor(options: MihomoSidecarOptions) {
    this.workDir = path.resolve(options.workDir);
    this.explicitBinaryPath = options.binaryPath;
    this.bridgeHandshakeTimeoutMs =
      options.bridgeHandshakeTimeoutMs ?? DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS;
    this.portReadyTimeoutMs =
      options.portReadyTimeoutMs ?? DEFAULT_PORT_READY_TIMEOUT_MS;
    this.onUnexpectedExit = options.onUnexpectedExit;
  }

  private runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.mutexChain.then(fn, fn);
    this.mutexChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  getRecentStderr(): string {
    return this.recentStderr;
  }

  findBinaryPath(platform: NodeJS.Platform = process.platform): string | null {
    if (this.explicitBinaryPath !== undefined) {
      if (!this.explicitBinaryPath) return null;
      const resolved = path.resolve(this.explicitBinaryPath);
      return isExecutableFileSync(resolved, platform) ? resolved : null;
    }

    const candidates =
      platform === 'win32'
        ? [
            path.join(this.workDir, 'bin', 'mihomo.exe'),
            'C:\\ProgramData\\chocolatey\\bin\\mihomo.exe',
          ]
        : [
            path.join(this.workDir, 'bin', 'mihomo'),
            '/opt/homebrew/bin/mihomo',
            '/usr/local/bin/mihomo',
            ...(platform === 'linux' ? ['/usr/bin/mihomo'] : []),
          ];

    for (const candidate of candidates) {
      if (isExecutableFileSync(candidate, platform)) {
        return candidate;
      }
    }
    return null;
  }

  private isChildProcessAlive(): boolean {
    return (
      this.childProcess !== null &&
      this.childProcess.exitCode === null &&
      !this.childProcess.killed
    );
  }

  private areFallbackBridgesHealthy(): boolean {
    return (
      this.fallbackBridges.length > 0 &&
      this.fallbackBridges.every((b) => b.isListening())
    );
  }

  isRunning(): boolean {
    return this.isChildProcessAlive() || this.areFallbackBridgesHealthy();
  }

  async applyConfig(params: CompileMihomoParams): Promise<ApplyMihomoResult> {
    return this.runExclusive(() => this.applyConfigUnlocked(params));
  }

  private async applyConfigUnlocked(params: CompileMihomoParams): Promise<ApplyMihomoResult> {
    const compiled = compileMihomoConfig(params);
    const binaryPath = this.findBinaryPath();
    const configPath = path.join(this.workDir, 'mihomo.yaml');
    let binaryIdentity = 'fallback';
    if (binaryPath !== null) {
      try {
        const stat = fs.statSync(binaryPath);
        binaryIdentity = `${binaryPath}::size=${stat.size}::mtimeMs=${stat.mtimeMs}`;
      } catch {
        binaryIdentity = `${binaryPath}::stat-unavailable`;
      }
    }
    const configHash = createHash('sha256')
      .update(`${binaryIdentity}::${compiled.yaml}`)
      .digest('hex');

    const alreadyLiveForMode =
      binaryPath === null
        ? this.activeBinaryPath === null && this.areFallbackBridgesHealthy()
        : this.activeBinaryPath === binaryPath &&
          this.isChildProcessAlive() &&
          fs.existsSync(configPath);
    if (this.lastAppliedHash === configHash && alreadyLiveForMode) {
      return {
        running: true,
        binaryPath: this.activeBinaryPath,
        configPath,
        fallbackBridgePorts: this.fallbackBridges.map((b) => b.port),
      };
    }

    await this.stopUnlocked();

    if (binaryPath !== null) {
      await fsp.mkdir(this.workDir, { recursive: true, mode: 0o700 });
      await fsp.writeFile(configPath, compiled.yaml, {
        encoding: 'utf8',
        mode: 0o600,
      });
      await fsp.chmod(configPath, 0o600);

      // Keep Mihomo's scratch HOME/TMPDIR strictly under os.tmpdir(), never under workDir/$HOME
      const workDirHash = createHash('sha256').update(this.workDir).digest('hex').slice(0, 16);
      const scratchHomeDir = path.join(os.tmpdir(), 'claudedeck-mihomo-home', workDirHash);
      await fsp.mkdir(path.join(scratchHomeDir, 'tmp'), { recursive: true, mode: 0o700 });

      const isolatedEnv = buildIsolatedHostToolEnv({
        scratchHomeDir,
      });

      this.recentStderr = '';
      const proc = spawn(binaryPath, ['-d', this.workDir, '-f', configPath], {
        cwd: this.workDir,
        env: isolatedEnv,
        stdio: ['ignore', 'pipe', 'pipe'],
      });

      // Drain stdout and bound stderr in a ring buffer so pipe backpressure NEVER deadlocks Mihomo
      proc.stdout?.resume();
      proc.stdout?.on('error', () => {});
      proc.stderr?.on('data', (chunk: Buffer | string) => {
        const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
        if (this.recentStderr.length + text.length > MAX_STDERR_RING_BYTES) {
          this.recentStderr = (this.recentStderr + text).slice(-MAX_STDERR_RING_BYTES);
        } else {
          this.recentStderr += text;
        }
      });
      proc.stderr?.on('error', () => {});

      this.childProcess = proc;
      let notifiedUnexpectedExit = false;
      const handleUnexpectedDeath = (
        code: number | null,
        signal: NodeJS.Signals | null,
      ) => {
        if (this.childProcess !== proc) {
          return;
        }
        this.childProcess = null;
        this.lastAppliedHash = null;
        this.activeBinaryPath = null;
        if (!notifiedUnexpectedExit) {
          notifiedUnexpectedExit = true;
          try {
            this.onUnexpectedExit?.(code, signal);
          } catch {
            // Protect sidecar manager against throwing user callbacks
          }
        }
      };

      proc.once('exit', (code, signal) => {
        handleUnexpectedDeath(code, signal);
      });
      proc.once('error', () => {
        handleUnexpectedDeath(null, null);
      });

      const defaultListenHost = params.listenAddress?.trim() || '127.0.0.1';
      const boundTargets = params.profileBindings.map((pb) => ({
        host: pb.listenAddress?.trim() || defaultListenHost,
        port: pb.binding.dedicatedMixedPort,
      }));
      const portsReady = await waitForPortsReady(
        boundTargets,
        () =>
          this.childProcess === proc &&
          proc.exitCode === null &&
          !proc.killed,
        this.portReadyTimeoutMs,
      );

      const running = portsReady && this.isRunning();
      if (!running) {
        await this.stopUnlocked();
        return {
          running: false,
          binaryPath,
          configPath,
          fallbackBridgePorts: [],
        };
      }

      this.activeBinaryPath = binaryPath;
      this.lastAppliedHash = configHash;

      return {
        running: true,
        binaryPath,
        configPath,
        fallbackBridgePorts: [],
      };
    }

    // Fallback mode when Mihomo binary is absent:
    // Never write plaintext credentials to mihomo.yaml on disk (and clean up any stale file).
    await fsp.rm(configPath, { force: true }).catch(() => {});

    // Start pure-Node local 127.0.0.1:<dedicatedMixedPort> mixed proxy bridges ONLY for
    // profiles directly bound to a single standard `http` or `socks5` ProxyNode.
    // Profiles bound to encrypted protocols (VLESS/VMess/Trojan/Hysteria2/TUIC/SS) or missing targets
    // keep their listener closed so fail-closed preflight blocks cleanly.
    const nodeById = new Map<string, ProxyNode>();
    for (const n of params.nodes) {
      nodeById.set(n.id, n);
    }

    const boundPorts = new Set<number>();
    const fallbackBridgePorts: number[] = [];
    const newlyStartedBridges: ActiveLocalBridge[] = [];

    try {
      for (const { binding } of params.profileBindings) {
        if (boundPorts.has(binding.dedicatedMixedPort)) {
          continue;
        }
        if (binding.mode !== 'node' || !binding.targetId) {
          continue;
        }
        const targetNode = nodeById.get(binding.targetId);
        if (
          !targetNode ||
          (targetNode.protocol !== 'http' && targetNode.protocol !== 'socks5')
        ) {
          continue;
        }

        const bridge = await startLocalMixedBridge(
          binding.dedicatedMixedPort,
          targetNode,
          this.bridgeHandshakeTimeoutMs,
        );
        boundPorts.add(binding.dedicatedMixedPort);
        newlyStartedBridges.push(bridge);
        fallbackBridgePorts.push(binding.dedicatedMixedPort);
      }
      this.fallbackBridges = newlyStartedBridges;
    } catch (err) {
      await Promise.allSettled(newlyStartedBridges.map((b) => b.close()));
      this.fallbackBridges = [];
      this.lastAppliedHash = null;
      this.activeBinaryPath = null;
      throw err;
    }

    const running = this.isRunning();
    this.activeBinaryPath = null;
    this.lastAppliedHash = running ? configHash : null;

    return {
      running,
      binaryPath: null,
      configPath,
      fallbackBridgePorts,
    };
  }

  async stop(): Promise<void> {
    return this.runExclusive(() => this.stopUnlocked());
  }

  private async stopUnlocked(): Promise<void> {
    this.lastAppliedHash = null;
    this.activeBinaryPath = null;

    const bridgesToClose = this.fallbackBridges.splice(0, this.fallbackBridges.length);
    await Promise.all(bridgesToClose.map((b) => b.close()));

    const proc = this.childProcess;
    this.childProcess = null;
    if (proc && proc.exitCode === null && !proc.killed) {
      await new Promise<void>((resolve) => {
        let done = false;
        let postKillTimer: ReturnType<typeof setTimeout> | undefined;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(killTimer);
          if (postKillTimer !== undefined) {
            clearTimeout(postKillTimer);
          }
          resolve();
        };
        proc.once('exit', finish);
        proc.once('close', finish);
        proc.once('error', finish);
        try {
          proc.kill('SIGTERM');
        } catch {
          finish();
          return;
        }
        const killTimer = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {
            finish();
            return;
          }
          // Wait briefly after SIGKILL for the kernel to reap the process before resolving
          postKillTimer = setTimeout(finish, 500);
        }, 1500);
      });
    }

    // Unlink mihomo.yaml so plaintext proxy credentials never linger on disk after stop
    await fsp.rm(path.join(this.workDir, 'mihomo.yaml'), { force: true }).catch(() => {});
  }
}
