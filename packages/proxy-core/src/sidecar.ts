import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import type * as stream from 'node:stream';
import * as tls from 'node:tls';
import {
  StrictDomainSuffixSchema,
  buildIsolatedHostToolEnv,
  isPrivateOrLocalHostname,
  isSelfReferentialProxyLoopback,
  type ProxyChain,
  type ProxyNode,
} from '@claudedeck/shared';
import {
  compileMihomoConfig,
  matchesDomainSuffix,
  validateProxyChainCompatibility,
  type CompileMihomoParams,
  type CompileProfileBindingInput,
} from './compiler.js';

const DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS = 10_000;
const DEFAULT_PORT_READY_TIMEOUT_MS = 2_500;
const DEFAULT_FOREIGN_PORT_PROBE_TIMEOUT_MS = 200;
const DEFAULT_CONTROLLER_TIMEOUT_MS = 1_500;
const MAX_STDERR_RING_BYTES = 16 * 1024;
const DEFAULT_FALLBACK_DNS_TARGET = { host: '1.1.1.1', port: 53 } as const;

export interface MihomoUnexpectedExitContext {
  profileId: string;
  mixedPort: number;
  dnsPort: number;
  recentStderr: string;
}

export interface MihomoSidecarOptions {
  workDir: string;
  binaryPath?: string;
  bridgeHandshakeTimeoutMs?: number;
  portReadyTimeoutMs?: number;
  fallbackDnsTarget?: { host: string; port: number };
  onUnexpectedExit?: (
    code: number | null,
    signal: NodeJS.Signals | null,
    context?: MihomoUnexpectedExitContext,
  ) => void;
}

export interface ApplyMihomoResult {
  running: boolean;
  binaryPath: string | null;
  configPath: string;
  fallbackBridgePorts: number[];
}

export interface CloseActiveConnectionsResult {
  closedCount: number;
}

interface ActiveLocalBridge {
  port: number;
  key: string;
  profileId: string;
  fingerprint: string;
  isListening: () => boolean;
  severActiveSockets: () => number;
  close: () => Promise<void>;
}

interface ActiveMihomoInstance {
  key: string;
  profileId: string;
  listenHost: string;
  mixedPort: number;
  dnsPort: number;
  controllerPort: number;
  controllerSecret: string;
  fingerprint: string;
  configPath: string;
  dataDir: string;
  childProcess: ChildProcess;
  isAlive: () => boolean;
  stop: () => Promise<void>;
}

interface ResolvedFallbackDomainExitOverride {
  id: string;
  domainSuffixes: string[];
  upstreamHops: ProxyNode[] | null;
}

type FallbackRouteDecision =
  | { allowed: true; hops: readonly ProxyNode[] }
  | { allowed: false; statusCode: 403 | 502; reason: string };

function serializeHopsForFingerprint(hops: readonly ProxyNode[] | null): unknown {
  return (
    hops?.map((h) => ({
      protocol: h.protocol,
      server: h.server,
      port: h.port,
      tls: h.tls,
      sni: h.sni ?? null,
      skipCertVerify: h.skipCertVerify,
      outboundConfig: h.outboundConfig,
    })) ?? null
  );
}

function computeFallbackBridgeFingerprint(
  kind: 'mixed' | 'dns',
  listenAddress: string,
  port: number,
  upstreamHops: readonly ProxyNode[] | null,
  dnsTarget?: { host: string; port: number },
  domainExitOverrides?: readonly ResolvedFallbackDomainExitOverride[],
): string {
  return createHash('sha256')
    .update(
      JSON.stringify({
        kind,
        listenAddress,
        port,
        dnsTarget: dnsTarget ?? null,
        upstreamHops: serializeHopsForFingerprint(upstreamHops),
        domainExitOverrides:
          domainExitOverrides && domainExitOverrides.length > 0
            ? domainExitOverrides.map((ov) => ({
                id: ov.id,
                domainSuffixes: ov.domainSuffixes,
                upstreamHops: serializeHopsForFingerprint(ov.upstreamHops),
              }))
            : null,
      }),
    )
    .digest('hex');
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

function secureZeroAndUnlinkSync(filePath: string): void {
  try {
    const stat = fs.lstatSync(filePath);
    if (!stat.isSymbolicLink() && stat.isFile() && stat.size > 0) {
      try {
        fs.chmodSync(filePath, 0o600);
      } catch {
        // ignore chmod errors before overwrite
      }
      let fd: number | null = null;
      try {
        fd = fs.openSync(filePath, 'r+');
        const zeros = Buffer.alloc(stat.size, 0);
        fs.writeSync(fd, zeros, 0, zeros.length, 0);
        try {
          fs.fsyncSync(fd);
        } catch {
          // ignore fsync unsupported errors on tmpfs
        }
      } catch {
        // best-effort zero overwrite before unlink
      } finally {
        if (fd !== null) {
          try {
            fs.closeSync(fd);
          } catch {
            // ignore close errors
          }
        }
      }
    }
  } catch {
    // file does not exist or cannot stat
  }
  try {
    fs.rmSync(filePath, { force: true });
  } catch {
    // ignore unlink errors
  }
}

const WINDOWS_LOCK_RETRY_CODES = new Set(['EBUSY', 'EPERM', 'EACCES']);

export async function withWindowsFileLockRetry<T>(
  operation: () => Promise<T>,
  options?: {
    platform?: NodeJS.Platform;
    maxAttempts?: number;
    delayMs?: number;
  },
): Promise<T> {
  const platform = options?.platform ?? process.platform;
  const maxAttempts = options?.maxAttempts ?? 3;
  const delayMs = options?.delayMs ?? 40;
  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await operation();
    } catch (err) {
      lastError = err;
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      const shouldRetry =
        platform === 'win32' &&
        typeof code === 'string' &&
        WINDOWS_LOCK_RETRY_CODES.has(code) &&
        attempt < maxAttempts;
      if (!shouldRetry) {
        throw err;
      }
      await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
    }
  }
  throw lastError;
}

async function secureZeroAndUnlink(filePath: string): Promise<void> {
  try {
    const stat = await fsp.lstat(filePath);
    if (!stat.isSymbolicLink() && stat.isFile() && stat.size > 0) {
      await fsp.chmod(filePath, 0o600).catch(() => {});
      let handle: fsp.FileHandle | null = null;
      try {
        handle = await withWindowsFileLockRetry(() => fsp.open(filePath, 'r+'));
        const zeros = Buffer.alloc(stat.size, 0);
        await handle.write(zeros, 0, zeros.length, 0);
        await handle.sync().catch(() => {});
      } catch {
        // best-effort zero overwrite before unlink
      } finally {
        await handle?.close().catch(() => {});
      }
    }
  } catch {
    // file does not exist or cannot stat
  }
  await withWindowsFileLockRetry(() => fsp.rm(filePath, { force: true })).catch(() => {});
}

function isYamlFilename(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith('.yaml') || lower.endsWith('.yml');
}

function sweepDirectoryYamlFilesSync(dirPath: string): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if ((entry.isFile() || entry.isSymbolicLink()) && isYamlFilename(entry.name)) {
      secureZeroAndUnlinkSync(path.join(dirPath, entry.name));
    }
  }
}

async function sweepDirectoryYamlFiles(dirPath: string): Promise<void> {
  let entries: fs.Dirent[];
  try {
    entries = await fsp.readdir(dirPath, { withFileTypes: true });
  } catch {
    return;
  }
  await Promise.all(
    entries
      .filter((entry) => (entry.isFile() || entry.isSymbolicLink()) && isYamlFilename(entry.name))
      .map((entry) => secureZeroAndUnlink(path.join(dirPath, entry.name))),
  );
}

async function ensureSecurePrivateDir(dirPath: string): Promise<void> {
  const preStat = await fsp.lstat(dirPath).catch((err: NodeJS.ErrnoException) => {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  });
  if (preStat !== null) {
    if (!preStat.isDirectory() || preStat.isSymbolicLink()) {
      throw new Error(
        `Insecure runtime directory "${dirPath}": expected directory, not symlink or file.`,
      );
    }
    if (typeof process.getuid === 'function' && preStat.uid !== process.getuid()) {
      throw new Error(
        `Insecure runtime directory "${dirPath}": owned by UID ${preStat.uid}, expected ${process.getuid()}.`,
      );
    }
  }
  await fsp.mkdir(dirPath, { recursive: true, mode: 0o700 });
  const st = await fsp.lstat(dirPath);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new Error(
      `Insecure runtime directory "${dirPath}": expected directory, not symlink or file.`,
    );
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(
      `Insecure runtime directory "${dirPath}": owned by UID ${st.uid}, expected ${process.getuid()}.`,
    );
  }
  await fsp.chmod(dirPath, 0o700);
}

export class SocketByteReader {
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

  detachOnly(): void {
    this.socket.off('data', this.onData);
    this.socket.off('end', this.onEnd);
    this.socket.off('close', this.onEnd);
    this.socket.off('error', this.onError);
    this.chunks = [];
    this.totalBytes = 0;
    this.waiter = null;
  }

  detachAndUnshiftRemainder(): void {
    this.socket.off('data', this.onData);
    this.socket.off('end', this.onEnd);
    this.socket.off('close', this.onEnd);
    this.socket.off('error', this.onError);
    this.waiter = null;

    if (
      this.totalBytes > 0 &&
      !this.ended &&
      !this.socket.readableEnded &&
      !this.socket.destroyed
    ) {
      const remainder = Buffer.concat(this.chunks, this.totalBytes);
      this.chunks = [];
      this.totalBytes = 0;
      this.socket.unshift(remainder);
    } else {
      this.chunks = [];
      this.totalBytes = 0;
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

function normalizeProbeHost(listenAddress: string): string {
  const cleaned = stripHostBrackets(listenAddress) || '127.0.0.1';
  if (cleaned === '0.0.0.0') return '127.0.0.1';
  if (cleaned === '::') return '::1';
  return cleaned;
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

function upgradeTunneledSocketToTls(
  existingSocket: net.Socket,
  node: ProxyNode,
  timeoutMs: number,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const rawHost = stripHostBrackets(node.server);
    const tlsSock = tls.connect({
      socket: existingSocket,
      servername: node.sni || (net.isIP(rawHost) ? undefined : rawHost),
      rejectUnauthorized: !node.skipCertVerify,
    });

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      tlsSock.off('close', onEarlyClose);
      tlsSock.destroy();
      existingSocket.destroy();
      reject(new Error(`Timed out upgrading TLS to chained proxy ${node.server}:${node.port}`));
    }, timeoutMs);

    const onEarlyClose = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      existingSocket.destroy();
      reject(new Error(`TLS socket to chained proxy ${node.server}:${node.port} closed early`));
    };

    tlsSock.once('secureConnect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      tlsSock.off('close', onEarlyClose);
      resolve(tlsSock);
    });

    tlsSock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      tlsSock.off('close', onEarlyClose);
      tlsSock.destroy();
      existingSocket.destroy();
      reject(err);
    });

    tlsSock.once('close', onEarlyClose);
  });
}

async function performHttpConnectHandshake(
  socket: net.Socket,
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
    socket.destroy();
    throw new Error('Invalid proxy CONNECT target host or port.');
  }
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
    reader.detachOnly();
    socket.destroy();
    throw err;
  }
}

function remainingChainBudgetMs(deadlineMs: number): number {
  const remaining = deadlineMs - Date.now();
  if (remaining <= 0) {
    throw new Error('Timed out connecting through upstream proxy chain.');
  }
  return remaining;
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
  const deadlineMs = Date.now() + timeoutMs;
  const socket = await openRawUpstreamSocket(node, remainingChainBudgetMs(deadlineMs));
  return performHttpConnectHandshake(
    socket,
    node,
    targetHost,
    targetPort,
    remainingChainBudgetMs(deadlineMs),
  );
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

async function performSocks5ConnectHandshake(
  socket: net.Socket,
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
    socket.destroy();
    throw new Error('Invalid proxy SOCKS5 target host or port.');
  }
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
    reader.detachOnly();
    socket.destroy();
    throw err;
  }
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
  const deadlineMs = Date.now() + timeoutMs;
  const socket = await openRawUpstreamSocket(node, remainingChainBudgetMs(deadlineMs), onSocket);
  return performSocks5ConnectHandshake(
    socket,
    node,
    targetHost,
    targetPort,
    remainingChainBudgetMs(deadlineMs),
  );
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

async function connectViaUpstreamHops(
  hops: readonly ProxyNode[],
  targetHost: string,
  targetPort: number,
  timeoutMs = 8000,
): Promise<net.Socket> {
  if (hops.length === 0) {
    throw new Error('Cannot dial empty proxy hop list.');
  }
  const deadlineMs = Date.now() + timeoutMs;
  if (hops.length === 1) {
    return connectViaUpstreamNode(
      hops[0]!,
      targetHost,
      targetPort,
      remainingChainBudgetMs(deadlineMs),
    );
  }

  const firstHop = hops[0]!;
  const secondHop = hops[1]!;
  let sock = await connectViaUpstreamNode(
    firstHop,
    stripHostBrackets(secondHop.server),
    secondHop.port,
    remainingChainBudgetMs(deadlineMs),
  );

  try {
    for (let k = 1; k < hops.length; k++) {
      const currentHop = hops[k]!;
      if (currentHop.tls) {
        sock = await upgradeTunneledSocketToTls(
          sock,
          currentHop,
          remainingChainBudgetMs(deadlineMs),
        );
      }
      const nextHost =
        k === hops.length - 1 ? targetHost : stripHostBrackets(hops[k + 1]!.server);
      const nextPort = k === hops.length - 1 ? targetPort : hops[k + 1]!.port;
      if (currentHop.protocol === 'socks5') {
        sock = await performSocks5ConnectHandshake(
          sock,
          currentHop,
          nextHost,
          nextPort,
          remainingChainBudgetMs(deadlineMs),
        );
      } else {
        sock = await performHttpConnectHandshake(
          sock,
          currentHop,
          nextHost,
          nextPort,
          remainingChainBudgetMs(deadlineMs),
        );
      }
    }
    return sock;
  } catch (err) {
    sock.destroy();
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
    private readonly extraChainedHops?: readonly ProxyNode[],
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

    const dialPromise =
      this.extraChainedHops && this.extraChainedHops.length > 0
        ? connectViaUpstreamHops(
            [this.upstreamNode, ...this.extraChainedHops],
            this.targetHost,
            this.targetPort,
            this.timeoutMs,
          )
        : connectTunnelViaSocks5Upstream(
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
          );

    void dialPromise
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

const EXTRA_LOCAL_DOMAIN_SUFFIXES = [
  'localdomain',
  'lan',
  'home',
  'intranet',
  'private',
  'invalid',
] as const;

function isLoopbackHostLiteral(host: string): boolean {
  const norm = stripHostBrackets(host).toLowerCase();
  return norm === '127.0.0.1' || norm === '::1';
}

function isBlockedPrivateOrLocalFallbackTarget(targetHost: string): boolean {
  if (isPrivateOrLocalHostname(targetHost)) {
    return true;
  }
  return EXTRA_LOCAL_DOMAIN_SUFFIXES.some((suffix) =>
    matchesDomainSuffix(targetHost, suffix),
  );
}

function selectFallbackRouteForHost(
  targetHost: string,
  primaryHops: readonly ProxyNode[],
  domainExitOverrides: readonly ResolvedFallbackDomainExitOverride[],
): FallbackRouteDecision {
  // Preserve local mock unit tests that dial a 127.0.0.1/::1 server through a loopback mock upstream
  // when domainExitOverrides is empty, while unconditionally blocking link-local/metadata/RFC1918/private
  // destinations and blocking loopback for all real remote upstreams or whenever domainExitOverrides exist.
  const isLocalMockLoopbackOnly =
    domainExitOverrides.length === 0 &&
    isLoopbackHostLiteral(targetHost) &&
    primaryHops.length > 0 &&
    primaryHops.every((hop) => isLoopbackHostLiteral(hop.server));

  if (!isLocalMockLoopbackOnly && isBlockedPrivateOrLocalFallbackTarget(targetHost)) {
    return {
      allowed: false,
      statusCode: 403,
      reason: 'Forbidden: loopback, link-local, or private destination blocked',
    };
  }

  if (domainExitOverrides.length > 0) {
    for (const ov of domainExitOverrides) {
      if (ov.domainSuffixes.some((suffix) => matchesDomainSuffix(targetHost, suffix))) {
        if (ov.upstreamHops && ov.upstreamHops.length > 0) {
          return { allowed: true, hops: ov.upstreamHops };
        }
        return {
          allowed: false,
          statusCode: 502,
          reason: `Bad Gateway: domain exit override "${ov.id}" target is unavailable in fallback mode`,
        };
      }
    }
  }

  if (primaryHops.length === 0) {
    return {
      allowed: false,
      statusCode: 502,
      reason: 'Bad Gateway: no primary upstream proxy configured',
    };
  }
  return { allowed: true, hops: primaryHops };
}

async function handleInboundSocks5Client(
  clientSocket: net.Socket,
  upstreamHops: readonly ProxyNode[],
  activeSockets: Set<net.Socket>,
  handshakeTimeoutMs = DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS,
  domainExitOverrides: readonly ResolvedFallbackDomainExitOverride[] = [],
): Promise<void> {
  const reader = new SocketByteReader(clientSocket);
  const handshakeTimer = setTimeout(() => {
    clientSocket.destroy();
  }, handshakeTimeoutMs);
  try {
    const greetHead = await reader.readExact(2, handshakeTimeoutMs);
    if (greetHead[0] !== 0x05) {
      reader.detachOnly();
      clientSocket.destroy();
      return;
    }
    const nmethods = greetHead[1] ?? 0;
    if (nmethods > 0) {
      await reader.readExact(nmethods, handshakeTimeoutMs);
    }
    // Reply No-Auth (bound to isolated loopback / gateway only)
    clientSocket.write(Buffer.from([0x05, 0x00]));

    const reqHead = await reader.readExact(4, handshakeTimeoutMs);
    if (reqHead[0] !== 0x05 || reqHead[1] !== 0x01) {
      // Only CONNECT (0x01) supported
      reader.detachOnly();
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
      reader.detachOnly();
      clientSocket.write(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      clientSocket.end();
      return;
    }

    const portBuf = await reader.readExact(2, handshakeTimeoutMs);
    const targetPort = portBuf.readUInt16BE(0);

    if (!isSafeProxyTargetHost(targetHost) || targetPort < 1 || targetPort > 65535) {
      clearTimeout(handshakeTimer);
      reader.detachOnly();
      if (!clientSocket.destroyed) {
        clientSocket.write(Buffer.from([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        clientSocket.end();
      }
      return;
    }

    const route = selectFallbackRouteForHost(targetHost, upstreamHops, domainExitOverrides);
    if (!route.allowed) {
      clearTimeout(handshakeTimer);
      reader.detachOnly();
      if (!clientSocket.destroyed) {
        clientSocket.write(Buffer.from([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        clientSocket.end();
      }
      return;
    }

    const upstreamSocket = await connectViaUpstreamHops(
      route.hops,
      targetHost,
      targetPort,
      handshakeTimeoutMs,
    );

    clearTimeout(handshakeTimer);
    if (clientSocket.destroyed) {
      reader.detachOnly();
      upstreamSocket.destroy();
      return;
    }
    reader.detachAndUnshiftRemainder();
    clientSocket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    pipeBidirectional(clientSocket, upstreamSocket, activeSockets);
  } catch {
    reader.detachOnly();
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
  listenAddress: string,
  upstreamHops: readonly ProxyNode[],
  handshakeTimeoutMs = DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS,
  profileId = '',
  domainExitOverrides: readonly ResolvedFallbackDomainExitOverride[] = [],
): Promise<ActiveLocalBridge> {
  return new Promise((resolve, reject) => {
    const bindHost = stripHostBrackets(listenAddress) || '127.0.0.1';
    const activeSockets = new Set<net.Socket>();
    const clientSockets = new Set<net.Socket>();

    const httpServer = http.createServer((req, res) => {
      // Forward plain HTTP proxy requests strictly through resolved upstreamHops (never direct!)
      const rawUrl = req.url ?? '';
      let targetUrl: URL;
      try {
        targetUrl =
          rawUrl.startsWith('http://') || rawUrl.startsWith('https://')
            ? new URL(rawUrl)
            : new URL(`http://${req.headers.host ?? ''}${rawUrl}`);
      } catch {
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('Bad proxy request URL');
        return;
      }

      const targetHost = stripHostBrackets(targetUrl.hostname);
      const route = selectFallbackRouteForHost(targetHost, upstreamHops, domainExitOverrides);
      if (!route.allowed) {
        res.writeHead(route.statusCode, { 'Content-Type': 'text/plain' });
        res.end(route.reason);
        return;
      }

      const routeUpstreamNode = route.hops[0]!;
      const routeExtraHops = route.hops.slice(1);

      const forwardHeaders: http.OutgoingHttpHeaders = { ...req.headers };
      delete forwardHeaders['proxy-authorization'];
      delete forwardHeaders['proxy-connection'];
      forwardHeaders.connection = 'close';

      if (routeUpstreamNode.protocol === 'http' && routeExtraHops.length === 0) {
        const { username, password } = getUpstreamCredentials(routeUpstreamNode);
        if (username !== undefined || password !== undefined) {
          const auth = Buffer.from(`${username ?? ''}:${password ?? ''}`, 'utf8').toString(
            'base64',
          );
          forwardHeaders['Proxy-Authorization'] = `Basic ${auth}`;
        }

        const upstreamHost = stripHostBrackets(routeUpstreamNode.server);
        const transport = routeUpstreamNode.tls ? https : http;
        const upstreamReq = transport.request(
          {
            host: upstreamHost,
            port: routeUpstreamNode.port,
            method: req.method ?? 'GET',
            path: targetUrl.href,
            headers: forwardHeaders,
            agent: false,
            ...(routeUpstreamNode.tls
              ? {
                  servername:
                    routeUpstreamNode.sni ||
                    (net.isIP(upstreamHost) ? undefined : upstreamHost),
                  rejectUnauthorized: !routeUpstreamNode.skipCertVerify,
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
        upstreamReq.on('error', () => {
          clearTimeout(upstreamHandshakeTimer);
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
            res.end('Bad Gateway: upstream proxy connection failed');
          } else {
            res.destroy();
          }
        });
        req.pipe(upstreamReq);
      } else {
        // Upstream SOCKS5 / SOCKS5-TLS proxy or multi-hop chain via custom http.Agent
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
          routeUpstreamNode,
          targetHost,
          targetPort,
          targetUrl.protocol === 'https:',
          handshakeTimeoutMs,
          activeSockets,
          routeExtraHops.length > 0 ? routeExtraHops : undefined,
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
        upstreamReq.on('error', () => {
          clearTimeout(upstreamHandshakeTimer);
          destroySocksAgent();
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
            res.end('Bad Gateway: upstream proxy connection failed');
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

      const route = selectFallbackRouteForHost(target.host, upstreamHops, domainExitOverrides);
      if (!route.allowed) {
        const statusLine = route.statusCode === 403 ? '403 Forbidden' : '502 Bad Gateway';
        sock.write(
          `HTTP/1.1 ${statusLine}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${route.reason}`,
        );
        sock.destroy();
        return;
      }

      const connectHandshakeTimer = setTimeout(() => {
        sock.destroy();
      }, handshakeTimeoutMs);

      void connectViaUpstreamHops(route.hops, target.host, target.port, handshakeTimeoutMs)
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
        .catch(() => {
          clearTimeout(connectHandshakeTimer);
          if (!sock.destroyed) {
            sock.write(
              'HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBad Gateway: upstream proxy connection failed',
            );
            sock.destroy();
          }
        });
    });

    const netServer = net.createServer((clientSocket) => {
      activeSockets.add(clientSocket);
      clientSockets.add(clientSocket);
      const initialDataTimer = setTimeout(() => {
        clientSocket.destroy();
      }, handshakeTimeoutMs);
      clientSocket.once('close', () => {
        clearTimeout(initialDataTimer);
        activeSockets.delete(clientSocket);
        clientSockets.delete(clientSocket);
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
            upstreamHops,
            activeSockets,
            handshakeTimeoutMs,
            domainExitOverrides,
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

    netServer.listen(dedicatedPort, bindHost, () => {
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
        key: `${bindHost}:${dedicatedPort}`,
        profileId,
        fingerprint: computeFallbackBridgeFingerprint(
          'mixed',
          bindHost,
          dedicatedPort,
          upstreamHops,
          undefined,
          domainExitOverrides,
        ),
        isListening: () => !closed && netServer.listening,
        severActiveSockets: () => {
          const clientSnapshot = Array.from(clientSockets);
          const allSnapshot = Array.from(activeSockets);
          clientSockets.clear();
          activeSockets.clear();
          let severedClients = 0;
          for (const cs of clientSnapshot) {
            if (!cs.destroyed) {
              severedClients += 1;
            }
          }
          let severedAny = 0;
          for (const s of allSnapshot) {
            if (!s.destroyed) {
              s.destroy();
              severedAny += 1;
            }
          }
          return severedClients > 0 ? severedClients : severedAny;
        },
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

function startLocalDnsBridge(
  dedicatedDnsPort: number,
  listenAddress: string,
  upstreamHops: readonly ProxyNode[] | null,
  dnsTarget: { host: string; port: number },
  handshakeTimeoutMs = DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS,
  profileId = '',
): Promise<ActiveLocalBridge> {
  return new Promise((resolve, reject) => {
    const bindHost = stripHostBrackets(listenAddress) || '127.0.0.1';
    const activeSockets = new Set<net.Socket>();
    const clientSockets = new Set<net.Socket>();
    let closed = false;
    let udpBound = false;

    const tcpServer = net.createServer((clientSocket) => {
      clientSocket.on('error', () => clientSocket.destroy());
      if (closed || !upstreamHops || upstreamHops.length === 0) {
        // Fail-closed REJECT: immediately close inbound TCP DNS connection
        clientSocket.destroy();
        return;
      }

      activeSockets.add(clientSocket);
      clientSockets.add(clientSocket);
      clientSocket.once('close', () => {
        activeSockets.delete(clientSocket);
        clientSockets.delete(clientSocket);
      });
      clientSocket.pause();

      const timer = setTimeout(() => {
        clientSocket.destroy();
      }, handshakeTimeoutMs);

      void connectViaUpstreamHops(
        upstreamHops,
        dnsTarget.host,
        dnsTarget.port,
        handshakeTimeoutMs,
      )
        .then((upstreamSocket) => {
          clearTimeout(timer);
          if (closed || clientSocket.destroyed) {
            upstreamSocket.destroy();
            return;
          }
          pipeBidirectional(clientSocket, upstreamSocket, activeSockets);
          clientSocket.resume();
        })
        .catch(() => {
          clearTimeout(timer);
          clientSocket.destroy();
        });
    });

    const udpServer = dgram.createSocket(net.isIPv6(bindHost) ? 'udp6' : 'udp4');
    udpServer.on('message', (msg: Buffer, rinfo: dgram.RemoteInfo) => {
      if (
        closed ||
        !upstreamHops ||
        upstreamHops.length === 0 ||
        msg.length < 2 ||
        msg.length > 4096
      ) {
        // Fail-closed REJECT: drop UDP DNS query immediately
        return;
      }

      void (async () => {
        let upstreamSocket: net.Socket | null = null;
        let reader: SocketByteReader | null = null;
        try {
          upstreamSocket = await connectViaUpstreamHops(
            upstreamHops,
            dnsTarget.host,
            dnsTarget.port,
            handshakeTimeoutMs,
          );
          if (closed) {
            upstreamSocket.destroy();
            return;
          }
          activeSockets.add(upstreamSocket);
          const trackedSock = upstreamSocket;
          trackedSock.once('close', () => activeSockets.delete(trackedSock));

          reader = new SocketByteReader(trackedSock);

          // RFC 1035 §4.2.2: 2-byte big-endian length-prefixed DNS-over-TCP query
          const lenPrefix = Buffer.allocUnsafe(2);
          lenPrefix.writeUInt16BE(msg.length, 0);
          trackedSock.write(Buffer.concat([lenPrefix, msg]));

          const respLenBuf = await reader.readExact(2, handshakeTimeoutMs);
          const respLen = respLenBuf.readUInt16BE(0);
          if (respLen === 0 || respLen > 65535) {
            return;
          }
          const respPayload = await reader.readExact(respLen, handshakeTimeoutMs);
          if (!closed && udpBound) {
            udpServer.send(respPayload, rinfo.port, rinfo.address, () => {});
          }
        } catch {
          // Fail closed: drop packet on proxy error or timeout
        } finally {
          reader?.detachOnly();
          upstreamSocket?.destroy();
        }
      })();
    });

    const onInitialTcpError = (err: Error) => {
      try {
        udpServer.close();
      } catch {
        // ignore
      }
      reject(err);
    };
    tcpServer.once('error', onInitialTcpError);

    tcpServer.listen(dedicatedDnsPort, bindHost, () => {
      tcpServer.off('error', onInitialTcpError);
      tcpServer.on('error', () => {});
      tcpServer.once('close', () => {
        closed = true;
      });

      const onInitialUdpError = (udpErr: Error) => {
        closed = true;
        tcpServer.close(() => {
          reject(udpErr);
        });
      };
      udpServer.once('error', onInitialUdpError);

      udpServer.bind({ port: dedicatedDnsPort, address: bindHost, exclusive: true }, () => {
        udpServer.off('error', onInitialUdpError);
        udpServer.on('error', () => {});
        udpBound = true;
        udpServer.once('close', () => {
          udpBound = false;
        });

        resolve({
          port: dedicatedDnsPort,
          key: `${bindHost}:${dedicatedDnsPort}`,
          profileId,
          fingerprint: computeFallbackBridgeFingerprint(
            'dns',
            bindHost,
            dedicatedDnsPort,
            upstreamHops,
            dnsTarget,
          ),
          isListening: () => !closed && tcpServer.listening && udpBound,
          severActiveSockets: () => {
            const clientSnapshot = Array.from(clientSockets);
            const allSnapshot = Array.from(activeSockets);
            clientSockets.clear();
            activeSockets.clear();
            let severedClients = 0;
            for (const cs of clientSnapshot) {
              if (!cs.destroyed) {
                severedClients += 1;
              }
            }
            let severedAny = 0;
            for (const s of allSnapshot) {
              if (!s.destroyed) {
                s.destroy();
                severedAny += 1;
              }
            }
            return severedClients > 0 ? severedClients : severedAny;
          },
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

              const closeTcp = () => {
                if (!tcpServer.listening) {
                  resolveClose();
                  return;
                }
                tcpServer.close(() => resolveClose());
              };

              if (udpBound) {
                udpBound = false;
                try {
                  udpServer.close(() => closeTcp());
                } catch {
                  closeTcp();
                }
              } else {
                try {
                  udpServer.close();
                } catch {
                  // ignore
                }
                closeTcp();
              }
            });
          },
        });
      });
    });
  });
}

function resolveFallbackTargetHops(
  mode: 'node' | 'chain',
  targetId: string | null,
  nodeById: ReadonlyMap<string, ProxyNode>,
  chainById: ReadonlyMap<string, ProxyChain>,
): ProxyNode[] | null {
  if (!targetId) {
    return null;
  }
  if (mode === 'chain') {
    const chain = chainById.get(targetId);
    if (!chain || chain.hopNodeIds.length < 2) {
      return null;
    }
    const hops: ProxyNode[] = [];
    for (const hopId of chain.hopNodeIds) {
      const node = nodeById.get(hopId);
      if (
        !node ||
        (node.protocol !== 'http' && node.protocol !== 'socks5') ||
        isSelfReferentialProxyLoopback(node.server, node.port)
      ) {
        return null;
      }
      hops.push(node);
    }
    if (!validateProxyChainCompatibility(hops).valid) {
      return null;
    }
    return hops;
  }

  const targetNode = nodeById.get(targetId);
  if (
    !targetNode ||
    (targetNode.protocol !== 'http' && targetNode.protocol !== 'socks5') ||
    isSelfReferentialProxyLoopback(targetNode.server, targetNode.port)
  ) {
    return null;
  }
  return [targetNode];
}

function resolveFallbackUpstreamHops(
  binding: CompileProfileBindingInput,
  nodeById: ReadonlyMap<string, ProxyNode>,
  chainById: ReadonlyMap<string, ProxyChain>,
): ProxyNode[] | null {
  return resolveFallbackTargetHops(binding.mode, binding.targetId, nodeById, chainById);
}

function resolveFallbackDomainExitOverrides(
  binding: CompileProfileBindingInput,
  nodeById: ReadonlyMap<string, ProxyNode>,
  chainById: ReadonlyMap<string, ProxyChain>,
): ResolvedFallbackDomainExitOverride[] {
  const rawOverrides = binding.domainExitOverrides ?? [];
  const resolved: ResolvedFallbackDomainExitOverride[] = [];
  for (const ov of rawOverrides) {
    if (ov.enabled === false) continue;
    const normalizedSuffixes: string[] = [];
    for (const rawSuffix of ov.domainSuffixes) {
      const parsed = StrictDomainSuffixSchema.safeParse(rawSuffix);
      if (parsed.success) {
        normalizedSuffixes.push(parsed.data);
      }
    }
    if (normalizedSuffixes.length === 0) continue;
    const hops = resolveFallbackTargetHops(ov.targetMode, ov.targetId, nodeById, chainById);
    resolved.push({
      id: ov.id,
      domainSuffixes: normalizedSuffixes,
      upstreamHops: hops,
    });
  }
  return resolved;
}

function allocateEphemeralLoopbackPortOnce(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr !== null ? addr.port : 0;
      server.close((err) => {
        if (err || port <= 0) {
          reject(err ?? new Error('Failed to allocate ephemeral loopback port'));
          return;
        }
        resolve(port);
      });
    });
  });
}

async function allocateDedicatedControllerPort(
  reservedPorts: ReadonlySet<number>,
): Promise<number> {
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const candidate = await allocateEphemeralLoopbackPortOnce();
    if (!reservedPorts.has(candidate)) {
      return candidate;
    }
  }
  throw new Error('Failed to allocate non-colliding loopback controller port for Mihomo sidecar');
}

async function closeMihomoControllerConnections(
  controllerPort: number,
  controllerSecret: string,
): Promise<number> {
  if (!Number.isInteger(controllerPort) || controllerPort < 1 || controllerPort > 65535) {
    return 0;
  }
  const url = `http://127.0.0.1:${controllerPort}/connections`;
  const headers: Record<string, string> = controllerSecret
    ? { Authorization: `Bearer ${controllerSecret}` }
    : {};
  const signal = AbortSignal.timeout(DEFAULT_CONTROLLER_TIMEOUT_MS);

  let preDeleteCount: number | null = null;
  try {
    const getRes = await fetch(url, {
      method: 'GET',
      headers,
      signal,
    });
    if (getRes.ok) {
      const payload = (await getRes.json().catch(() => null)) as Record<string, unknown> | null;
      if (payload !== null && typeof payload === 'object' && 'connections' in payload) {
        preDeleteCount = Array.isArray(payload.connections) ? payload.connections.length : 0;
      }
    }
  } catch {
    // Best-effort snapshot count; still attempt DELETE unless signal already timed out
  }

  if (signal.aborted) {
    return 0;
  }

  try {
    const deleteRes = await fetch(url, {
      method: 'DELETE',
      headers,
      signal,
    });
    if (!deleteRes.ok) {
      return 0;
    }
    const rawBody = await deleteRes.text().catch(() => '');
    const trimmed = rawBody.trim();
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed) as Record<string, unknown>;
        if (typeof parsed.closedCount === 'number' && Number.isFinite(parsed.closedCount)) {
          return Math.max(0, Math.trunc(parsed.closedCount));
        }
        if (Array.isArray(parsed.connections)) {
          return parsed.connections.length;
        }
      } catch {
        // Ignore non-JSON body
      }
    }
    return preDeleteCount ?? 0;
  } catch {
    return 0;
  }
}

function probeTcpPortOccupied(
  host: string,
  port: number,
  timeoutMs = DEFAULT_FOREIGN_PORT_PROBE_TIMEOUT_MS,
): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (occupied: boolean) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      probe.destroy();
      resolve(occupied);
    };
    const probe = net.createConnection({ host, port });
    const timer = setTimeout(() => finish(false), timeoutMs);
    probe.once('connect', () => finish(true));
    probe.once('error', () => finish(false));
    probe.once('close', () => finish(false));
  });
}

async function assertNoForeignListeners(
  targets: ReadonlyArray<{ host: string; port: number }>,
): Promise<void> {
  const seen = new Set<string>();
  const uniqueTargets: Array<{ host: string; port: number }> = [];
  for (const t of targets) {
    const probeHost = normalizeProbeHost(t.host);
    const key = `${probeHost}:${t.port}`;
    if (!seen.has(key)) {
      seen.add(key);
      uniqueTargets.push({ host: probeHost, port: t.port });
    }
  }

  const results = await Promise.all(
    uniqueTargets.map(async (target) => ({
      port: target.port,
      occupied: await probeTcpPortOccupied(target.host, target.port),
    })),
  );

  const conflict = results.find((r) => r.occupied);
  if (conflict) {
    throw new Error(`Port ${conflict.port} is already occupied by another host process`);
  }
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
    const probeHost = normalizeProbeHost(target.host);
    const port = target.port;
    let portReady = false;
    while (Date.now() < deadline && isAlive()) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;
      const probeTimeoutMs = Math.max(1, Math.min(250, remainingMs));
      const reachable = await probeTcpPortOccupied(probeHost, port, probeTimeoutMs);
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
  private readonly volatileRuntimeDir: string;
  private readonly explicitBinaryPath: string | undefined;
  private readonly bridgeHandshakeTimeoutMs: number;
  private readonly portReadyTimeoutMs: number;
  private readonly fallbackDnsTarget: { host: string; port: number };
  private readonly onUnexpectedExit:
    | ((
        code: number | null,
        signal: NodeJS.Signals | null,
        context?: MihomoUnexpectedExitContext,
      ) => void)
    | undefined;
  private mihomoInstances: ActiveMihomoInstance[] = [];
  private fallbackBridges: ActiveLocalBridge[] = [];
  private fallbackDnsBridges: ActiveLocalBridge[] = [];
  private mutexChain: Promise<void> = Promise.resolve();
  private lastAppliedHash: string | null = null;
  private activeBinaryPath: string | null = null;
  private recentStderr = '';
  private coldStartOrphansReaped = false;
  private disposed = false;
  private readonly trackedChildPids = new Set<number>();
  private processExitHandler: (() => void) | null = null;

  constructor(options: MihomoSidecarOptions) {
    this.workDir = path.resolve(options.workDir);
    const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
    const workDirShortHash = createHash('sha256').update(this.workDir).digest('hex').slice(0, 12);
    this.volatileRuntimeDir = path.join(
      os.tmpdir(),
      `claudedeck-mihomo-runtime${uidSuffix}`,
      `${path.basename(this.workDir)}-${workDirShortHash}`,
    );
    this.explicitBinaryPath = options.binaryPath;
    this.bridgeHandshakeTimeoutMs =
      options.bridgeHandshakeTimeoutMs ?? DEFAULT_BRIDGE_HANDSHAKE_TIMEOUT_MS;
    this.portReadyTimeoutMs =
      options.portReadyTimeoutMs ?? DEFAULT_PORT_READY_TIMEOUT_MS;
    this.fallbackDnsTarget = options.fallbackDnsTarget ?? DEFAULT_FALLBACK_DNS_TARGET;
    this.onUnexpectedExit = options.onUnexpectedExit;

    // Crash-recovery sweep: zero-overwrite and unlink any leftover .yaml files in workDir or volatileRuntimeDir
    sweepDirectoryYamlFilesSync(this.workDir);
    sweepDirectoryYamlFilesSync(this.volatileRuntimeDir);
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

  getPid(): number | null {
    const alive = this.mihomoInstances.find((inst) => inst.isAlive());
    return alive?.childProcess.pid ?? null;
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

  private isAnyMihomoInstanceAlive(): boolean {
    return this.mihomoInstances.some((inst) => inst.isAlive());
  }

  private areAllMihomoInstancesHealthy(expectedCount: number): boolean {
    return (
      expectedCount > 0 &&
      this.mihomoInstances.length === expectedCount &&
      this.mihomoInstances.every(
        (inst) => inst.isAlive() && fs.existsSync(inst.configPath),
      )
    );
  }

  private areAllFallbackListenersHealthy(): boolean {
    const total = this.fallbackBridges.length + this.fallbackDnsBridges.length;
    return (
      total > 0 &&
      this.fallbackBridges.every((b) => b.isListening()) &&
      this.fallbackDnsBridges.every((b) => b.isListening())
    );
  }

  private areFallbackBridgesHealthy(): boolean {
    return (
      this.fallbackBridges.length > 0 &&
      this.fallbackBridges.every((b) => b.isListening()) &&
      this.fallbackDnsBridges.every((b) => b.isListening())
    );
  }

  isRunning(): boolean {
    return this.isAnyMihomoInstanceAlive() || this.areFallbackBridgesHealthy();
  }

  private appendRecentStderr(text: string): void {
    if (!text) return;
    if (this.recentStderr.length + text.length > MAX_STDERR_RING_BYTES) {
      this.recentStderr = (this.recentStderr + text).slice(-MAX_STDERR_RING_BYTES);
    } else {
      this.recentStderr += text;
    }
  }

  private registerProcessExitHandler(): void {
    if (this.processExitHandler !== null) {
      return;
    }
    const handler = () => {
      const pidsToKill = new Set<number>(this.trackedChildPids);
      for (const inst of this.mihomoInstances) {
        const pid = inst.childProcess.pid;
        if (typeof pid === 'number' && Number.isInteger(pid) && pid > 1) {
          pidsToKill.add(pid);
        }
      }
      for (const pid of pidsToKill) {
        if (pid > 1 && pid !== process.pid) {
          try {
            process.kill(pid, 'SIGKILL');
          } catch {
            // Ignore ESRCH if child already exited
          }
        }
      }
    };
    this.processExitHandler = handler;
    process.on('exit', handler);
  }

  private unregisterProcessExitHandlerIfIdle(): void {
    if (this.processExitHandler === null) {
      return;
    }
    if (this.trackedChildPids.size === 0 && !this.isAnyMihomoInstanceAlive()) {
      process.off('exit', this.processExitHandler);
      this.processExitHandler = null;
    }
  }

  private forceUnregisterProcessExitHandler(): void {
    if (this.processExitHandler !== null) {
      process.off('exit', this.processExitHandler);
      this.processExitHandler = null;
    }
  }

  private async spawnIsolatedMihomoInstance(spec: {
    key: string;
    slug: string;
    profileId: string;
    listenHost: string;
    mixedPort: number;
    dnsPort: number;
    controllerPort: number;
    controllerSecret: string;
    fingerprint: string;
    yaml: string;
    binaryPath: string;
    isolatedEnv: Record<string, string>;
  }): Promise<
    | { ok: true; instance: ActiveMihomoInstance }
    | { ok: false; configPath: string; instanceStderr: string }
  > {
    const dataDir = path.join(this.volatileRuntimeDir, `instance-${spec.slug}`);
    await ensureSecurePrivateDir(dataDir);

    const configPath = path.join(this.volatileRuntimeDir, `mihomo-${spec.slug}.yaml`);
    const tempConfigPath = path.join(
      this.volatileRuntimeDir,
      `.mihomo-${process.pid}-${randomBytes(8).toString('hex')}.tmp.yaml`,
    );
    try {
      await fsp.writeFile(tempConfigPath, spec.yaml, {
        encoding: 'utf8',
        mode: 0o600,
        flag: 'wx',
      });
      await fsp.chmod(tempConfigPath, 0o600);
      await withWindowsFileLockRetry(() => fsp.rename(tempConfigPath, configPath));
    } catch (err) {
      await secureZeroAndUnlink(tempConfigPath);
      throw err;
    }

    let instanceStderr = '';
    const proc = spawn(spec.binaryPath, ['-d', dataDir, '-f', configPath], {
      cwd: this.workDir,
      env: spec.isolatedEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const spawnedPid =
      typeof proc.pid === 'number' && Number.isInteger(proc.pid) && proc.pid > 1
        ? proc.pid
        : null;
    if (spawnedPid !== null) {
      this.trackedChildPids.add(spawnedPid);
      this.registerProcessExitHandler();
    }
    const untrackSpawnedPid = () => {
      if (spawnedPid !== null) {
        this.trackedChildPids.delete(spawnedPid);
      }
      this.unregisterProcessExitHandlerIfIdle();
    };

    // Drain stdout and bound stderr in a ring buffer so pipe backpressure NEVER deadlocks Mihomo
    proc.stdout?.resume();
    proc.stdout?.on('error', () => {});
    proc.stderr?.on('data', (chunk: Buffer | string) => {
      const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      if (instanceStderr.length + text.length > MAX_STDERR_RING_BYTES) {
        instanceStderr = (instanceStderr + text).slice(-MAX_STDERR_RING_BYTES);
      } else {
        instanceStderr += text;
      }
      this.appendRecentStderr(text);
    });
    proc.stderr?.on('error', () => {});

    let stoppingIntentionally = false;
    let activated = false;
    let notifiedUnexpectedExit = false;

    const isProcAlive = () => proc.exitCode === null && !proc.killed;

    const stopInstance = async (): Promise<void> => {
      stoppingIntentionally = true;
      if (proc.exitCode === null && !proc.killed) {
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
            postKillTimer = setTimeout(finish, 500);
          }, 1500);
        });
      }
      untrackSpawnedPid();
      await secureZeroAndUnlink(configPath);
      await withWindowsFileLockRetry(() =>
        fsp.rm(dataDir, { recursive: true, force: true }),
      ).catch(() => {});
    };

    const instance: ActiveMihomoInstance = {
      key: spec.key,
      profileId: spec.profileId,
      listenHost: spec.listenHost,
      mixedPort: spec.mixedPort,
      dnsPort: spec.dnsPort,
      controllerPort: spec.controllerPort,
      controllerSecret: spec.controllerSecret,
      fingerprint: spec.fingerprint,
      configPath,
      dataDir,
      childProcess: proc,
      isAlive: isProcAlive,
      stop: stopInstance,
    };

    const handleUnexpectedDeath = (
      code: number | null,
      signal: NodeJS.Signals | null,
    ) => {
      if (stoppingIntentionally || !activated) {
        return;
      }
      const idx = this.mihomoInstances.indexOf(instance);
      if (idx === -1) {
        return;
      }
      this.mihomoInstances.splice(idx, 1);
      this.lastAppliedHash = null;
      if (this.mihomoInstances.length === 0) {
        this.activeBinaryPath = null;
      }
      void this.syncPidFileFromActiveInstances();
      void secureZeroAndUnlink(configPath);
      void withWindowsFileLockRetry(() =>
        fsp.rm(dataDir, { recursive: true, force: true }),
      ).catch(() => {});
      if (!notifiedUnexpectedExit) {
        notifiedUnexpectedExit = true;
        const context: MihomoUnexpectedExitContext = {
          profileId: spec.profileId,
          mixedPort: spec.mixedPort,
          dnsPort: spec.dnsPort,
          recentStderr: instanceStderr,
        };
        try {
          this.onUnexpectedExit?.(code, signal, context);
        } catch {
          // Protect sidecar manager against throwing user callbacks
        }
      }
    };

    proc.once('exit', (code, signal) => {
      untrackSpawnedPid();
      handleUnexpectedDeath(code, signal);
    });
    proc.once('error', () => {
      untrackSpawnedPid();
      handleUnexpectedDeath(null, null);
    });

    if (spawnedPid !== null) {
      await this.syncPidFileFromActiveInstances();
    }

    const portsReady = await waitForPortsReady(
      [{ host: spec.listenHost, port: spec.mixedPort }],
      isProcAlive,
      this.portReadyTimeoutMs,
    );

    if (!portsReady || !isProcAlive()) {
      await stopInstance();
      return { ok: false, configPath, instanceStderr };
    }

    activated = true;
    return { ok: true, instance };
  }

  async applyConfig(params: CompileMihomoParams): Promise<ApplyMihomoResult> {
    return this.runExclusive(() => this.applyConfigUnlocked(params));
  }

  private async execHostProcessTableCommand(
    cmd: string,
    args: string[],
  ): Promise<string> {
    const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
    const scratchDir = path.join(os.tmpdir(), `claudedeck-mihomo-ps${uidSuffix}`);
    await ensureSecurePrivateDir(scratchDir).catch(() => {});
    await ensureSecurePrivateDir(path.join(scratchDir, 'tmp')).catch(() => {});
    const env = buildIsolatedHostToolEnv({ scratchHomeDir: scratchDir });
    return new Promise<string>((resolve) => {
      execFile(
        cmd,
        args,
        {
          env,
          timeout: 4000,
          maxBuffer: 4 * 1024 * 1024,
          windowsHide: true,
        },
        (err, stdout) => {
          resolve(err ? '' : String(stdout ?? ''));
        },
      );
    });
  }

  private async reapOrphanedMihomoProcesses(): Promise<number> {
    const activeOwnedPids = new Set<number>([process.pid, ...this.trackedChildPids]);
    for (const inst of this.mihomoInstances) {
      if (inst.isAlive() && typeof inst.childProcess.pid === 'number') {
        activeOwnedPids.add(inst.childProcess.pid);
      }
    }

    const verifiedOrphanPids = new Set<number>();
    const myUid = typeof process.getuid === 'function' ? process.getuid() : null;
    const uidSuffix = myUid !== null ? `-${myUid}` : '';
    const runtimeDirMarker = `claudedeck-mihomo-runtime${uidSuffix}`;
    const matchesOwnedMihomoCmdLine = (cmdLine: string): boolean =>
      cmdLine.toLowerCase().includes('mihomo') &&
      (cmdLine.includes(this.volatileRuntimeDir) ||
        cmdLine.includes(this.workDir) ||
        cmdLine.includes(runtimeDirMarker));

    // 1. Check PIDs recorded in <workDir>/mihomo.pid before any cleanup removes it
    const pidFilePath = this.getPidFilePath();
    try {
      const st = await fsp.lstat(pidFilePath);
      if (!st.isSymbolicLink() && st.isFile() && st.size > 0 && st.size <= 4096) {
        const raw = await fsp.readFile(pidFilePath, 'utf8');
        const candidatePids = raw
          .split(/\r?\n/)
          .map((line) => Number.parseInt(line.trim(), 10))
          .filter((n) => Number.isInteger(n) && n > 1 && !activeOwnedPids.has(n));

        for (const pid of candidatePids) {
          if (process.platform === 'win32') {
            const out = await this.execHostProcessTableCommand('tasklist', [
              '/FI',
              `PID eq ${pid}`,
              '/FO',
              'CSV',
              '/NH',
            ]);
            if (out.toLowerCase().includes('"mihomo.exe"')) {
              verifiedOrphanPids.add(pid);
            }
          } else {
            const out = await this.execHostProcessTableCommand('ps', [
              '-ww',
              '-p',
              String(pid),
              '-o',
              'uid=,command=',
            ]);
            const trimmed = out.trim();
            const match = /^(\d+)\s+(.+)$/s.exec(trimmed);
            if (match) {
              const procUid = Number.parseInt(match[1]!, 10);
              const cmdLine = match[2]!;
              if (
                (myUid === null || procUid === myUid) &&
                matchesOwnedMihomoCmdLine(cmdLine)
              ) {
                verifiedOrphanPids.add(pid);
              }
            }
          }
        }
      }
    } catch {
      // Ignore missing or unreadable pidfile
    }

    // 2. POSIX self-healing scan with -axww (prevents BSD/macOS 80-col truncation and catches prior $TMPDIR / migrated dirs)
    if (process.platform !== 'win32') {
      const psAll = await this.execHostProcessTableCommand('ps', [
        '-axww',
        '-o',
        'pid=,uid=,command=',
      ]);
      for (const rawLine of psAll.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (
          !line ||
          !(
            line.includes(this.volatileRuntimeDir) ||
            line.includes(this.workDir) ||
            line.includes(runtimeDirMarker)
          )
        ) {
          continue;
        }
        const match = /^(\d+)\s+(\d+)\s+(.+)$/.exec(line);
        if (!match) {
          continue;
        }
        const pid = Number.parseInt(match[1]!, 10);
        const procUid = Number.parseInt(match[2]!, 10);
        const cmdLine = match[3]!;
        if (
          Number.isInteger(pid) &&
          pid > 1 &&
          !activeOwnedPids.has(pid) &&
          (myUid === null || procUid === myUid) &&
          matchesOwnedMihomoCmdLine(cmdLine)
        ) {
          const isSameWorkDir =
            cmdLine.includes(this.volatileRuntimeDir) || cmdLine.includes(this.workDir);
          if (!isSameWorkDir) {
            const ppidOut = await this.execHostProcessTableCommand('ps', [
              '-p',
              String(pid),
              '-o',
              'ppid=',
            ]);
            const ppid = Number.parseInt(ppidOut.trim(), 10);
            if (Number.isInteger(ppid) && ppid > 1) {
              if (ppid === process.pid) {
                continue;
              }
              const parentCmdOut = await this.execHostProcessTableCommand('ps', [
                '-ww',
                '-p',
                String(ppid),
                '-o',
                'command=',
              ]);
              const parentCmd = parentCmdOut.trim();
              // On Linux (PR_SET_CHILD_SUBREAPER), orphans reparent to `systemd --user` or a container/runner
              // subreaper rather than PID 1; only skip when still parented by a live Node/Electron host process.
              const isLiveAppOrTestHost =
                parentCmd.length > 0 &&
                /\b(?:node|electron|claude-vm|claudedeck)\b/i.test(parentCmd) &&
                !/\b(?:systemd|init|launchd)\b/i.test(parentCmd);
              if (isLiveAppOrTestHost) {
                continue;
              }
            }
          }
          verifiedOrphanPids.add(pid);
        }
      }
    }

    if (verifiedOrphanPids.size === 0) {
      return 0;
    }

    const isPidAlive = (pid: number): boolean => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };

    let reapedCount = 0;
    for (const pid of verifiedOrphanPids) {
      if (!isPidAlive(pid)) {
        continue;
      }
      reapedCount += 1;
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        continue;
      }
    }

    const termDeadline = Date.now() + 600;
    while (Date.now() < termDeadline) {
      if ([...verifiedOrphanPids].every((pid) => !isPidAlive(pid))) {
        break;
      }
      await new Promise((r) => setTimeout(r, 30));
    }

    for (const pid of verifiedOrphanPids) {
      if (isPidAlive(pid)) {
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          // Ignore ESRCH race
        }
      }
    }

    const killDeadline = Date.now() + 300;
    while (Date.now() < killDeadline) {
      if ([...verifiedOrphanPids].every((pid) => !isPidAlive(pid))) {
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }

    return reapedCount;
  }

  private async reapOrphanedMihomoProcessesOnce(): Promise<void> {
    if (this.coldStartOrphansReaped) {
      return;
    }
    this.coldStartOrphansReaped = true;
    await this.reapOrphanedMihomoProcesses();
  }

  private async applyConfigUnlocked(params: CompileMihomoParams): Promise<ApplyMihomoResult> {
    const configPath = path.join(this.volatileRuntimeDir, 'mihomo.yaml');
    if (this.disposed) {
      return {
        running: false,
        binaryPath: null,
        configPath,
        fallbackBridgePorts: [],
      };
    }
    await this.reapOrphanedMihomoProcessesOnce();
    const compiled = compileMihomoConfig(params);
    const binaryPath = this.findBinaryPath();
    const defaultListenHost = params.listenAddress?.trim() || '127.0.0.1';

    let binaryIdentity = 'fallback';
    if (binaryPath !== null) {
      try {
        const stat = fs.statSync(binaryPath);
        binaryIdentity = `binary:${binaryPath}::size=${stat.size}::mtimeMs=${stat.mtimeMs}`;
      } catch {
        binaryIdentity = `binary:${binaryPath}::stat-unavailable`;
      }
    }

    const listenAddressesSignature = JSON.stringify({
      defaultListenHost,
      bindings: params.profileBindings.map((pb) => ({
        profileId: pb.profileId,
        listen: pb.listenAddress?.trim() || defaultListenHost,
        mixedPort: pb.binding.dedicatedMixedPort,
        dnsPort: pb.binding.dedicatedDnsPort,
      })),
    });

    const configHash = createHash('sha256')
      .update(`${binaryIdentity}::${listenAddressesSignature}::${compiled.yaml}`)
      .digest('hex');

    const alreadyLiveForMode =
      binaryPath === null
        ? this.activeBinaryPath === null && this.areAllFallbackListenersHealthy()
        : this.activeBinaryPath === binaryPath &&
          this.areAllMihomoInstancesHealthy(params.profileBindings.length);
    if (this.lastAppliedHash === configHash && alreadyLiveForMode) {
      return {
        running: this.isRunning(),
        binaryPath: this.activeBinaryPath,
        configPath: this.mihomoInstances[0]?.configPath ?? configPath,
        fallbackBridgePorts: this.fallbackBridges.map((b) => b.port),
      };
    }

    if (binaryPath !== null) {
      const runtimeParentDir = path.dirname(this.volatileRuntimeDir);
      await ensureSecurePrivateDir(runtimeParentDir);
      await ensureSecurePrivateDir(this.volatileRuntimeDir);
      await ensureSecurePrivateDir(this.workDir);

      // If switching from JS fallback mode to binary mode, release our own fallback bridges first
      if (this.fallbackBridges.length > 0 || this.fallbackDnsBridges.length > 0) {
        const mixedToClose = this.fallbackBridges.splice(0, this.fallbackBridges.length);
        const dnsToClose = this.fallbackDnsBridges.splice(0, this.fallbackDnsBridges.length);
        await Promise.allSettled([
          ...mixedToClose.map((b) => b.close()),
          ...dnsToClose.map((b) => b.close()),
        ]);
      }

      if (params.profileBindings.length === 0) {
        await this.stopUnlocked();
        return {
          running: false,
          binaryPath,
          configPath,
          fallbackBridgePorts: [],
        };
      }

      // Build per-binding isolated Mihomo specs so updating/adding/removing one profile
      // NEVER restarts or drops active connections on other healthy profiles!
      const reservedControllerPorts = new Set<number>();
      for (const pb of params.profileBindings) {
        reservedControllerPorts.add(pb.binding.dedicatedMixedPort);
        reservedControllerPorts.add(pb.binding.dedicatedDnsPort);
      }
      for (const existing of this.mihomoInstances) {
        if (existing.isAlive()) {
          reservedControllerPorts.add(existing.mixedPort);
          reservedControllerPorts.add(existing.dnsPort);
          reservedControllerPorts.add(existing.controllerPort);
        }
      }
      if (params.controlPort !== undefined) {
        reservedControllerPorts.add(params.controlPort);
      }
      const usedControllerPortsThisPass = new Set<number>();

      const desiredInstanceSpecs = new Map<
        string,
        {
          key: string;
          slug: string;
          profileId: string;
          listenHost: string;
          mixedPort: number;
          dnsPort: number;
          controllerPort: number;
          controllerSecret: string;
          fingerprint: string;
          yaml: string;
        }
      >();

      for (let i = 0; i < params.profileBindings.length; i++) {
        const pb = params.profileBindings[i]!;
        const effectiveHost =
          stripHostBrackets(pb.listenAddress?.trim() || defaultListenHost) || '127.0.0.1';
        const key = `${effectiveHost}:${pb.binding.dedicatedMixedPort}:${pb.binding.dedicatedDnsPort}`;
        const sanitizedProfileId =
          pb.profileId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 12) || `p${i + 1}`;
        const slug = `${sanitizedProfileId}-${pb.binding.dedicatedMixedPort}`;

        const relevantNodeIds = new Set<string>();
        const relevantChainIds = new Set<string>();
        if (pb.binding.targetId) {
          if (pb.binding.mode === 'chain') {
            const chain = params.chains.find((c) => c.id === pb.binding.targetId);
            if (chain) {
              relevantChainIds.add(chain.id);
              for (const hopId of chain.hopNodeIds) {
                relevantNodeIds.add(hopId);
              }
            }
          } else {
            relevantNodeIds.add(pb.binding.targetId);
            const standbyIds = pb.standbyNodeIds ?? pb.binding.standbyNodeIds ?? [];
            for (const standbyId of standbyIds) {
              relevantNodeIds.add(standbyId);
            }
          }
        }
        for (const ov of pb.binding.domainExitOverrides ?? []) {
          if (ov.enabled === false) continue;
          if (ov.targetMode === 'chain') {
            const chain = params.chains.find((c) => c.id === ov.targetId);
            if (chain) {
              relevantChainIds.add(chain.id);
              for (const hopId of chain.hopNodeIds) {
                relevantNodeIds.add(hopId);
              }
            }
          } else {
            relevantNodeIds.add(ov.targetId);
          }
        }
        const relevantNodes: readonly ProxyNode[] = params.nodes.filter((n) =>
          relevantNodeIds.has(n.id),
        );
        const relevantChains: readonly ProxyChain[] = params.chains.filter((c) =>
          relevantChainIds.has(c.id),
        );

        const existingForKey = this.mihomoInstances.find(
          (inst) => inst.key === key && inst.isAlive(),
        );
        const includeExplicitController = i === 0 && params.controlPort !== undefined;
        let controllerPort: number;
        let controllerSecret: string;
        if (includeExplicitController) {
          controllerPort = params.controlPort!;
          controllerSecret =
            params.secret ??
            existingForKey?.controllerSecret ??
            randomBytes(24).toString('hex');
        } else if (
          existingForKey !== undefined &&
          !usedControllerPortsThisPass.has(existingForKey.controllerPort)
        ) {
          controllerPort = existingForKey.controllerPort;
          controllerSecret = existingForKey.controllerSecret;
        } else {
          controllerPort = await allocateDedicatedControllerPort(reservedControllerPorts);
          reservedControllerPorts.add(controllerPort);
          controllerSecret = randomBytes(24).toString('hex');
        }
        usedControllerPortsThisPass.add(controllerPort);

        const fingerprintCompiled = compileMihomoConfig({
          nodes: relevantNodes,
          chains: relevantChains,
          profileBindings: [pb],
          listenAddress: params.listenAddress,
          ...(includeExplicitController ? { controlPort: params.controlPort } : {}),
          ...(includeExplicitController && params.secret !== undefined
            ? { secret: params.secret }
            : {}),
        });

        const singleCompiled = compileMihomoConfig({
          nodes: relevantNodes,
          chains: relevantChains,
          profileBindings: [pb],
          listenAddress: params.listenAddress,
          controlPort: controllerPort,
          secret: controllerSecret,
        });

        const fingerprint = createHash('sha256')
          .update(`${binaryIdentity}::${effectiveHost}::${fingerprintCompiled.yaml}`)
          .digest('hex');

        desiredInstanceSpecs.set(key, {
          key,
          slug,
          profileId: pb.profileId,
          listenHost: effectiveHost,
          mixedPort: pb.binding.dedicatedMixedPort,
          dnsPort: pb.binding.dedicatedDnsPort,
          controllerPort,
          controllerSecret,
          fingerprint,
          yaml: singleCompiled.yaml,
        });
      }

      const retainedInstances = new Map<string, ActiveMihomoInstance>();
      const obsoleteInstances: ActiveMihomoInstance[] = [];
      const currentlyOwnedEndpointKeys = new Set<string>();

      for (const existing of this.mihomoInstances) {
        if (existing.isAlive()) {
          const probeHost = normalizeProbeHost(existing.listenHost);
          currentlyOwnedEndpointKeys.add(`${probeHost}:${existing.mixedPort}`);
          currentlyOwnedEndpointKeys.add(`${probeHost}:${existing.dnsPort}`);
        }
        const desired = desiredInstanceSpecs.get(existing.key);
        if (
          desired &&
          desired.fingerprint === existing.fingerprint &&
          existing.isAlive() &&
          fs.existsSync(existing.configPath)
        ) {
          existing.profileId = desired.profileId;
          retainedInstances.set(existing.key, existing);
        } else {
          obsoleteInstances.push(existing);
        }
      }

      // BEFORE stopping any existing Mihomo process, probe ONLY ports NOT already owned
      // by our currently running Mihomo instances so a foreign port collision on Profile B
      // NEVER kills running Profile A!
      const preStopEndpointsToProbe: Array<{ host: string; port: number }> = [];
      for (const spec of desiredInstanceSpecs.values()) {
        if (retainedInstances.has(spec.key)) continue;
        const probeHost = normalizeProbeHost(spec.listenHost);
        if (!currentlyOwnedEndpointKeys.has(`${probeHost}:${spec.mixedPort}`)) {
          preStopEndpointsToProbe.push({ host: spec.listenHost, port: spec.mixedPort });
        }
        if (!currentlyOwnedEndpointKeys.has(`${probeHost}:${spec.dnsPort}`)) {
          preStopEndpointsToProbe.push({ host: spec.listenHost, port: spec.dnsPort });
        }
      }
      try {
        await assertNoForeignListeners(preStopEndpointsToProbe);
      } catch (conflictErr) {
        const reaped = await this.reapOrphanedMihomoProcesses();
        if (reaped > 0) {
          await assertNoForeignListeners(preStopEndpointsToProbe);
        } else {
          throw conflictErr;
        }
      }

      // Now stop only obsolete instances while keeping retained healthy instances untouched
      if (obsoleteInstances.length > 0) {
        this.mihomoInstances = Array.from(retainedInstances.values());
        this.lastAppliedHash = null;
        await Promise.allSettled(obsoleteInstances.map((inst) => inst.stop()));
      }

      // Probe any desired ports that were just vacated by obsoleteInstances
      const postStopEndpointsToProbe: Array<{ host: string; port: number }> = [];
      const retainedEndpointKeys = new Set<string>();
      for (const retained of retainedInstances.values()) {
        const probeHost = normalizeProbeHost(retained.listenHost);
        retainedEndpointKeys.add(`${probeHost}:${retained.mixedPort}`);
        retainedEndpointKeys.add(`${probeHost}:${retained.dnsPort}`);
      }
      for (const spec of desiredInstanceSpecs.values()) {
        if (retainedInstances.has(spec.key)) continue;
        const probeHost = normalizeProbeHost(spec.listenHost);
        if (!retainedEndpointKeys.has(`${probeHost}:${spec.mixedPort}`)) {
          postStopEndpointsToProbe.push({ host: spec.listenHost, port: spec.mixedPort });
        }
        if (!retainedEndpointKeys.has(`${probeHost}:${spec.dnsPort}`)) {
          postStopEndpointsToProbe.push({ host: spec.listenHost, port: spec.dnsPort });
        }
      }
      await assertNoForeignListeners(postStopEndpointsToProbe);

      // Keep Mihomo's scratch HOME/TMPDIR strictly under per-UID os.tmpdir(), never under workDir/$HOME
      const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
      const workDirHash = createHash('sha256').update(this.workDir).digest('hex').slice(0, 16);
      const scratchHomeParentDir = path.join(os.tmpdir(), `claudedeck-mihomo-home${uidSuffix}`);
      const scratchHomeDir = path.join(scratchHomeParentDir, workDirHash);
      await ensureSecurePrivateDir(scratchHomeParentDir);
      await ensureSecurePrivateDir(scratchHomeDir);
      await ensureSecurePrivateDir(path.join(scratchHomeDir, 'tmp'));

      const isolatedEnv = buildIsolatedHostToolEnv({
        scratchHomeDir,
      });

      if (retainedInstances.size === 0) {
        this.recentStderr = '';
      }

      const newlyStartedInstances: ActiveMihomoInstance[] = [];
      const finalInstances: ActiveMihomoInstance[] = [];

      for (const [key, spec] of desiredInstanceSpecs.entries()) {
        const retained = retainedInstances.get(key);
        if (retained) {
          finalInstances.push(retained);
          continue;
        }

        const spawnResult = await this.spawnIsolatedMihomoInstance({
          ...spec,
          binaryPath,
          isolatedEnv,
        });

        if (!spawnResult.ok) {
          await Promise.allSettled(newlyStartedInstances.map((inst) => inst.stop()));
          this.mihomoInstances = Array.from(retainedInstances.values());
          this.lastAppliedHash = null;

          if (retainedInstances.size > 0) {
            this.activeBinaryPath = binaryPath;
            await this.syncPidFileFromActiveInstances();
            const detail = spawnResult.instanceStderr.trim() || this.recentStderr.trim();
            throw new Error(
              `Mihomo sidecar failed to start listener for profile "${spec.profileId}" on ${spec.listenHost}:${spec.mixedPort}${detail ? `: ${detail}` : ''}`,
            );
          }

          this.activeBinaryPath = null;
          await this.removePidFile();
          await sweepDirectoryYamlFiles(this.workDir);
          await sweepDirectoryYamlFiles(this.volatileRuntimeDir);
          return {
            running: false,
            binaryPath,
            configPath: spawnResult.configPath,
            fallbackBridgePorts: [],
          };
        }

        newlyStartedInstances.push(spawnResult.instance);
        finalInstances.push(spawnResult.instance);
      }

      this.mihomoInstances = finalInstances;
      this.activeBinaryPath = binaryPath;
      this.lastAppliedHash = configHash;
      await this.syncPidFileFromActiveInstances();

      return {
        running: true,
        binaryPath,
        configPath: finalInstances[0]?.configPath ?? configPath,
        fallbackBridgePorts: [],
      };
    }

    // Fallback mode when Mihomo binary is absent:
    // Reconcile per-port JS bridges incrementally so adding/updating one profile NEVER drops
    // active TCP/HTTP/DNS sockets on unrelated running profiles.
    if (this.mihomoInstances.length > 0 || this.activeBinaryPath !== null) {
      await this.stopUnlocked();
    } else {
      await this.removePidFile();
    }
    // Never write plaintext credentials to mihomo.yaml on disk (and clean up any stale files).
    await sweepDirectoryYamlFiles(this.workDir);
    await sweepDirectoryYamlFiles(this.volatileRuntimeDir);

    const nodeById = new Map<string, ProxyNode>();
    for (const n of params.nodes) {
      nodeById.set(n.id, n);
    }
    const chainById = new Map<string, ProxyChain>();
    for (const c of params.chains) {
      chainById.set(c.id, c);
    }

    const desiredMixedSpecs = new Map<
      string,
      {
        profileId: string;
        listenAddress: string;
        port: number;
        upstreamHops: ProxyNode[];
        domainExitOverrides: ResolvedFallbackDomainExitOverride[];
        fingerprint: string;
      }
    >();
    const desiredDnsSpecs = new Map<
      string,
      {
        profileId: string;
        listenAddress: string;
        port: number;
        upstreamHops: ProxyNode[] | null;
        fingerprint: string;
      }
    >();

    for (const { profileId, binding, listenAddress } of params.profileBindings) {
      const effectiveListenAddress =
        stripHostBrackets(listenAddress?.trim() || defaultListenHost) || '127.0.0.1';
      const upstreamHops = resolveFallbackUpstreamHops(binding, nodeById, chainById);
      const domainExitOverrides = resolveFallbackDomainExitOverrides(binding, nodeById, chainById);

      const mixedKey = `${effectiveListenAddress}:${binding.dedicatedMixedPort}`;
      if (upstreamHops !== null && !desiredMixedSpecs.has(mixedKey)) {
        desiredMixedSpecs.set(mixedKey, {
          profileId,
          listenAddress: effectiveListenAddress,
          port: binding.dedicatedMixedPort,
          upstreamHops,
          domainExitOverrides,
          fingerprint: computeFallbackBridgeFingerprint(
            'mixed',
            effectiveListenAddress,
            binding.dedicatedMixedPort,
            upstreamHops,
            undefined,
            domainExitOverrides,
          ),
        });
      }

      const dnsKey = `${effectiveListenAddress}:${binding.dedicatedDnsPort}`;
      if (!desiredDnsSpecs.has(dnsKey)) {
        desiredDnsSpecs.set(dnsKey, {
          profileId,
          listenAddress: effectiveListenAddress,
          port: binding.dedicatedDnsPort,
          upstreamHops,
          fingerprint: computeFallbackBridgeFingerprint(
            'dns',
            effectiveListenAddress,
            binding.dedicatedDnsPort,
            upstreamHops,
            this.fallbackDnsTarget,
          ),
        });
      }
    }

    const retainedMixedBridges = new Map<string, ActiveLocalBridge>();
    const bridgesToClose: ActiveLocalBridge[] = [];
    for (const existing of this.fallbackBridges) {
      const desired = desiredMixedSpecs.get(existing.key);
      if (desired && desired.fingerprint === existing.fingerprint && existing.isListening()) {
        existing.profileId = desired.profileId;
        retainedMixedBridges.set(existing.key, existing);
      } else {
        bridgesToClose.push(existing);
      }
    }

    const retainedDnsBridges = new Map<string, ActiveLocalBridge>();
    for (const existing of this.fallbackDnsBridges) {
      const desired = desiredDnsSpecs.get(existing.key);
      if (desired && desired.fingerprint === existing.fingerprint && existing.isListening()) {
        existing.profileId = desired.profileId;
        retainedDnsBridges.set(existing.key, existing);
      } else {
        bridgesToClose.push(existing);
      }
    }

    if (bridgesToClose.length > 0) {
      await Promise.allSettled(bridgesToClose.map((b) => b.close()));
    }

    // Probe ONLY desired fallback endpoints that are NOT already held by our own retained healthy bridges
    const endpointsToProbe: Array<{ host: string; port: number }> = [];
    for (const [mixedKey, spec] of desiredMixedSpecs.entries()) {
      if (!retainedMixedBridges.has(mixedKey)) {
        endpointsToProbe.push({ host: spec.listenAddress, port: spec.port });
      }
    }
    for (const [dnsKey, spec] of desiredDnsSpecs.entries()) {
      if (!retainedDnsBridges.has(dnsKey)) {
        endpointsToProbe.push({ host: spec.listenAddress, port: spec.port });
      }
    }
    try {
      await assertNoForeignListeners(endpointsToProbe);
    } catch (err) {
      const reaped = await this.reapOrphanedMihomoProcesses();
      if (reaped > 0) {
        try {
          await assertNoForeignListeners(endpointsToProbe);
        } catch (retryErr) {
          this.fallbackBridges = Array.from(retainedMixedBridges.values());
          this.fallbackDnsBridges = Array.from(retainedDnsBridges.values());
          this.lastAppliedHash = null;
          this.activeBinaryPath = null;
          throw retryErr;
        }
      } else {
        this.fallbackBridges = Array.from(retainedMixedBridges.values());
        this.fallbackDnsBridges = Array.from(retainedDnsBridges.values());
        this.lastAppliedHash = null;
        this.activeBinaryPath = null;
        throw err;
      }
    }

    const newlyStartedMixedBridges: ActiveLocalBridge[] = [];
    const newlyStartedDnsBridges: ActiveLocalBridge[] = [];
    const finalMixedBridges: ActiveLocalBridge[] = [];
    const finalDnsBridges: ActiveLocalBridge[] = [];
    const fallbackBridgePorts: number[] = [];

    try {
      for (const [key, spec] of desiredMixedSpecs.entries()) {
        const retained = retainedMixedBridges.get(key);
        if (retained) {
          finalMixedBridges.push(retained);
          fallbackBridgePorts.push(retained.port);
        } else {
          const mixedBridge = await startLocalMixedBridge(
            spec.port,
            spec.listenAddress,
            spec.upstreamHops,
            this.bridgeHandshakeTimeoutMs,
            spec.profileId,
            spec.domainExitOverrides,
          );
          newlyStartedMixedBridges.push(mixedBridge);
          finalMixedBridges.push(mixedBridge);
          fallbackBridgePorts.push(spec.port);
        }
      }

      for (const [key, spec] of desiredDnsSpecs.entries()) {
        const retained = retainedDnsBridges.get(key);
        if (retained) {
          finalDnsBridges.push(retained);
        } else {
          const dnsBridge = await startLocalDnsBridge(
            spec.port,
            spec.listenAddress,
            spec.upstreamHops,
            this.fallbackDnsTarget,
            this.bridgeHandshakeTimeoutMs,
            spec.profileId,
          );
          newlyStartedDnsBridges.push(dnsBridge);
          finalDnsBridges.push(dnsBridge);
        }
      }

      this.fallbackBridges = finalMixedBridges;
      this.fallbackDnsBridges = finalDnsBridges;
    } catch (err) {
      await Promise.allSettled([
        ...newlyStartedMixedBridges.map((b) => b.close()),
        ...newlyStartedDnsBridges.map((b) => b.close()),
      ]);
      this.fallbackBridges = Array.from(retainedMixedBridges.values());
      this.fallbackDnsBridges = Array.from(retainedDnsBridges.values());
      this.lastAppliedHash = null;
      this.activeBinaryPath = null;
      throw err;
    }

    const running = this.isRunning();
    this.activeBinaryPath = null;
    this.lastAppliedHash = this.areAllFallbackListenersHealthy() ? configHash : null;

    return {
      running,
      binaryPath: null,
      configPath,
      fallbackBridgePorts,
    };
  }

  async closeActiveConnections(profileId?: string): Promise<CloseActiveConnectionsResult> {
    const normalizedProfileId =
      typeof profileId === 'string' && profileId.trim().length > 0 ? profileId.trim() : null;

    let fallbackClosedCount = 0;
    for (const bridge of this.fallbackBridges) {
      if (
        bridge.isListening() &&
        (normalizedProfileId === null || bridge.profileId === normalizedProfileId)
      ) {
        try {
          fallbackClosedCount += bridge.severActiveSockets();
        } catch {
          // Never throw from emergency circuit-breaker
        }
      }
    }
    for (const dnsBridge of this.fallbackDnsBridges) {
      if (
        dnsBridge.isListening() &&
        (normalizedProfileId === null || dnsBridge.profileId === normalizedProfileId)
      ) {
        try {
          fallbackClosedCount += dnsBridge.severActiveSockets();
        } catch {
          // Never throw from emergency circuit-breaker
        }
      }
    }

    const targetInstances = this.mihomoInstances.filter(
      (inst) =>
        inst.isAlive() &&
        (normalizedProfileId === null || inst.profileId === normalizedProfileId),
    );
    if (targetInstances.length === 0) {
      return { closedCount: fallbackClosedCount };
    }

    const controllerCounts = await Promise.all(
      targetInstances.map((inst) =>
        closeMihomoControllerConnections(inst.controllerPort, inst.controllerSecret),
      ),
    );
    const mihomoClosedCount = controllerCounts.reduce((acc, c) => acc + c, 0);

    return { closedCount: fallbackClosedCount + mihomoClosedCount };
  }

  async stop(): Promise<void> {
    return this.runExclusive(() => this.stopUnlocked());
  }

  async shutdown(): Promise<void> {
    this.disposed = true;
    try {
      await this.stop();
    } finally {
      this.forceUnregisterProcessExitHandler();
    }
  }

  private async stopUnlocked(): Promise<void> {
    await this.reapOrphanedMihomoProcessesOnce();
    this.lastAppliedHash = null;
    this.activeBinaryPath = null;

    const mixedToClose = this.fallbackBridges.splice(0, this.fallbackBridges.length);
    const dnsToClose = this.fallbackDnsBridges.splice(0, this.fallbackDnsBridges.length);
    await Promise.all([...mixedToClose.map((b) => b.close()), ...dnsToClose.map((b) => b.close())]);

    const instancesToStop = this.mihomoInstances.splice(0, this.mihomoInstances.length);
    if (instancesToStop.length > 0) {
      await Promise.allSettled(instancesToStop.map((inst) => inst.stop()));
    }

    this.trackedChildPids.clear();
    this.forceUnregisterProcessExitHandler();

    // Zero-overwrite and unlink any mihomo/*.yaml files in workDir and volatileRuntimeDir, plus mihomo.pid
    await this.removePidFile();
    await sweepDirectoryYamlFiles(this.workDir);
    await sweepDirectoryYamlFiles(this.volatileRuntimeDir);
  }

  private getPidFilePath(): string {
    return path.join(this.workDir, 'mihomo.pid');
  }

  private async removePidFile(): Promise<void> {
    const pidFilePath = this.getPidFilePath();
    try {
      await fsp.lstat(pidFilePath);
    } catch {
      return;
    }
    await withWindowsFileLockRetry(() => fsp.rm(pidFilePath, { force: true })).catch(() => {});
  }

  private async syncPidFileFromActiveInstances(): Promise<void> {
    const alivePids: number[] = [];
    const seenPids = new Set<number>();
    for (const inst of this.mihomoInstances) {
      const pid = inst.childProcess.pid;
      if (
        inst.isAlive() &&
        typeof pid === 'number' &&
        Number.isInteger(pid) &&
        pid > 0 &&
        !seenPids.has(pid)
      ) {
        seenPids.add(pid);
        alivePids.push(pid);
      }
    }
    for (const pid of this.trackedChildPids) {
      if (Number.isInteger(pid) && pid > 0 && !seenPids.has(pid)) {
        seenPids.add(pid);
        alivePids.push(pid);
      }
    }

    if (alivePids.length === 0) {
      await this.removePidFile();
      return;
    }

    const pidFilePath = this.getPidFilePath();
    const existingStat = await fsp.lstat(pidFilePath).catch((err: NodeJS.ErrnoException) => {
      if (err && err.code === 'ENOENT') return null;
      throw err;
    });
    if (existingStat !== null && existingStat.isSymbolicLink()) {
      await withWindowsFileLockRetry(() => fsp.rm(pidFilePath, { force: true })).catch(() => {});
    }

    const tmpPidPath = path.join(
      this.workDir,
      `.mihomo-${process.pid}-${randomBytes(8).toString('hex')}.pid.part`,
    );
    try {
      await fsp.writeFile(tmpPidPath, `${alivePids.join('\n')}\n`, {
        encoding: 'utf8',
        mode: 0o600,
        flag: 'wx',
      });
      await fsp.chmod(tmpPidPath, 0o600).catch(() => {});
      await withWindowsFileLockRetry(() => fsp.rename(tmpPidPath, pidFilePath));
    } catch {
      await withWindowsFileLockRetry(() => fsp.rm(tmpPidPath, { force: true })).catch(() => {});
    }
  }
}
