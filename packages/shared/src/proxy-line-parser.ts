import { isSelfReferentialProxyLoopback, isValidIpv6Address } from './network-guard.js';
import type { ProxyProtocol } from './schemas.js';

export type DefaultProxyProtocol = 'socks5' | 'http' | 'https' | 'ssh';

export type AutoProxyDetectedKind =
  | 'proxy-lines'
  | 'clash-yaml'
  | 'surge-conf'
  | 'subscription-url'
  | 'empty';

export interface ParsedAutoProxyLine {
  lineNumber: number;
  rawLine: string;
  status: 'valid' | 'duplicate' | 'invalid';
  protocol?: ProxyProtocol;
  tls?: boolean;
  server?: string;
  port?: number;
  username?: string;
  password?: string;
  remark?: string;
  refreshUrl?: string;
  /** Canonical URI representation that `@claudedeck/proxy-core` can parse directly. */
  normalizedUri?: string;
  dedupKey?: string;
  reason?: string;
  reasonEn?: string;
}

export interface AutoProxyParseSummary {
  detectedKind: AutoProxyDetectedKind;
  totalNonEmptyLines: number;
  truncatedCount: number;
  validLines: ParsedAutoProxyLine[];
  duplicateLines: ParsedAutoProxyLine[];
  invalidLines: ParsedAutoProxyLine[];
  allLines: ParsedAutoProxyLine[];
  /** Normalized content ready to hand to `importProxyContent`. */
  normalizedContent: string;
  /** Suggested `ImportProxyContentInput['kind']`. */
  recommendedImportKind: 'yaml-import' | 'uri-list' | 'subscription-url' | 'surge-import';
}

export const MAX_AUTO_PROXY_LINES = 2000;
export const MAX_AUTO_PARSE_LINES = MAX_AUTO_PROXY_LINES;

const ADVANCED_SCHEME_MAP: Readonly<Record<string, ProxyProtocol>> = {
  vless: 'vless',
  vmess: 'vmess',
  trojan: 'trojan',
  ss: 'ss',
  shadowsocks: 'ss',
  hysteria2: 'hysteria2',
  hy2: 'hysteria2',
  tuic: 'tuic',
  anytls: 'anytls',
};

const SIMPLE_SCHEME_MAP: Readonly<
  Record<string, { protocol: ProxyProtocol; tls: boolean }>
> = {
  socks5: { protocol: 'socks5', tls: false },
  socks5h: { protocol: 'socks5', tls: false },
  socks: { protocol: 'socks5', tls: false },
  http: { protocol: 'http', tls: false },
  https: { protocol: 'http', tls: true },
  ssh: { protocol: 'ssh', tls: false },
};

const VALID_HOSTNAME_RE =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)$/;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const utf8Encoder = new TextEncoder();
const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/**
 * Pure TypeScript FIPS 180-4 SHA-256 hex digest (zero Node built-ins; 100% browser/Vite-safe).
 */
export function sha256HexPure(input: string): string {
  const data = utf8Encoder.encode(input);
  const bitLen = data.length * 8;
  const totalLen = (data.length + 9 + 63) & ~63;
  const padded = new Uint8Array(totalLen);
  padded.set(data);
  padded[data.length] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000) >>> 0, false);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15]!;
      const w2 = w[i - 2]!;
      const s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => (word >>> 0).toString(16).padStart(8, '0'))
    .join('');
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function decodeBase64Utf8Pure(input: string): string | null {
  const cleaned = input.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (!cleaned || cleaned.length % 4 === 1) {
    return null;
  }
  const outLen = Math.floor((cleaned.length * 3) / 4);
  const bytes = new Uint8Array(outLen);
  let outIdx = 0;
  let acc = 0;
  let bits = 0;

  for (let i = 0; i < cleaned.length; i += 1) {
    const val = BASE64_ALPHABET.indexOf(cleaned[i]!);
    if (val === -1) {
      return null;
    }
    acc = (acc << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes[outIdx] = (acc >>> bits) & 0xff;
      outIdx += 1;
    }
  }

  try {
    const text = utf8FatalDecoder.decode(bytes);
    for (let i = 0; i < text.length; i += 1) {
      const code = text.charCodeAt(i);
      if (code < 0x20 && code !== 9 && code !== 10 && code !== 13) {
        return null;
      }
    }
    return text;
  } catch {
    return null;
  }
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function parseStrictPort(rawPort: string): number | null {
  if (!/^\d{1,5}$/.test(rawPort)) {
    return null;
  }
  const num = Number(rawPort);
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    return null;
  }
  return num;
}

function isValidDottedIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isValidProxyHost(rawHost: string): boolean {
  const host = rawHost.trim();
  if (!host || host.length > 255 || hasControlChars(host) || /\s/.test(host)) {
    return false;
  }
  if (host.includes(':')) {
    // Bare IPv6 address (brackets already stripped) — strict RFC 4291 check
    return isValidIpv6Address(host);
  }
  if (/^\d+(?:\.\d+){3}$/.test(host)) {
    return isValidDottedIpv4(host);
  }
  return VALID_HOSTNAME_RE.test(host);
}

function formatHostForUri(host: string): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

function resolveDefaultScheme(defaultProtocol: DefaultProxyProtocol): {
  protocol: ProxyProtocol;
  tls: boolean;
  uriScheme: string;
} {
  switch (defaultProtocol) {
    case 'http':
      return { protocol: 'http', tls: false, uriScheme: 'http' };
    case 'https':
      return { protocol: 'http', tls: true, uriScheme: 'https' };
    case 'ssh':
      return { protocol: 'ssh', tls: false, uriScheme: 'ssh' };
    case 'socks5':
    default:
      return { protocol: 'socks5', tls: false, uriScheme: 'socks5' };
  }
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

export interface AutoProxyDedupKeyParams {
  protocol: ProxyProtocol;
  tls?: boolean;
  server: string;
  port: number;
  username?: string;
  password?: string;
  uuid?: string;
  privateKey?: string;
  token?: string;
  sni?: string;
  wsPath?: string;
  grpcServiceName?: string;
  outboundConfig?: Readonly<Record<string, unknown>>;
}

export function buildAutoProxyDedupKey(params: AutoProxyDedupKeyParams): string {
  const oc = params.outboundConfig;
  const normalizedHost = params.server.trim().toLowerCase().replace(/^\[|\]$/g, '');

  const username =
    params.username ??
    (typeof oc?.username === 'string' && oc.username.length > 0 ? oc.username : '');
  const password =
    params.password ??
    (typeof oc?.password === 'string' && oc.password.length > 0 ? oc.password : '');
  const uuid =
    params.uuid ?? (typeof oc?.uuid === 'string' && oc.uuid.length > 0 ? oc.uuid : '');
  const privateKey =
    params.privateKey ??
    (typeof oc?.['private-key'] === 'string' && oc['private-key'].length > 0
      ? oc['private-key'].trim()
      : '');
  const token =
    params.token ?? (typeof oc?.token === 'string' && oc.token.length > 0 ? oc.token : '');

  const hasSecretIdentity =
    password.length > 0 || uuid.length > 0 || privateKey.length > 0 || token.length > 0;
  const secretDigest = hasSecretIdentity
    ? sha256HexPure(
        `claudedeck-proxy-secret-v1\0${password}\0${uuid}\0${privateKey}\0${token}`,
      ).slice(0, 32)
    : '';

  const rawSni =
    params.sni ??
    (typeof oc?.servername === 'string'
      ? oc.servername
      : typeof oc?.sni === 'string'
        ? oc.sni
        : '');
  const normalizedSni = rawSni.trim().toLowerCase();

  const rawWsOpts = oc?.['ws-opts'];
  const wsPath = (
    params.wsPath ??
    (isPlainObject(rawWsOpts) && typeof rawWsOpts.path === 'string' ? rawWsOpts.path : '')
  ).trim();

  const rawGrpcOpts = oc?.['grpc-opts'];
  const grpcServiceName = (
    params.grpcServiceName ??
    (isPlainObject(rawGrpcOpts) && typeof rawGrpcOpts['grpc-service-name'] === 'string'
      ? rawGrpcOpts['grpc-service-name']
      : '')
  ).trim();

  const tuple = `${params.protocol}|${params.tls ? 'tls' : 'plain'}|${normalizedHost}|${params.port}|${username}|${secretDigest}|${normalizedSni}|${wsPath}|${grpcServiceName}`;
  if (tuple.length <= 240) {
    return tuple;
  }
  return `${params.protocol}|${params.tls ? 'tls' : 'plain'}|${normalizedHost.slice(0, 64)}|${params.port}|h:${sha256HexPure(tuple)}`;
}

function decodeFragmentSafe(fragment: string): string | undefined {
  const trimmed = fragment.trim();
  if (!trimmed) return undefined;
  try {
    const decoded = decodeURIComponent(trimmed).trim();
    if (decoded && !hasControlChars(decoded)) {
      return decoded.slice(0, 120);
    }
  } catch {
    if (!hasControlChars(trimmed)) {
      return trimmed.slice(0, 120);
    }
  }
  return undefined;
}

function canStripTrailingBraceRemark(prefixBeforeBrace: string, hasScheme: boolean): boolean {
  if (!prefixBeforeBrace || prefixBeforeBrace.endsWith(':')) {
    return false;
  }
  if (!hasScheme && !prefixBeforeBrace.includes('@')) {
    const parsed = parseHostPortSegment(prefixBeforeBrace);
    // Do not strip `{...}` if doing so leaves a bare `host:port:onlyuser` with missing password
    if (parsed && parsed.trailingParts.length === 1) {
      return false;
    }
  }
  return true;
}

function extractTrailingRemarkAndRefreshUrl(
  raw: string,
  options?: { hasScheme?: boolean },
): {
  core: string;
  remark?: string;
  refreshUrl?: string;
} {
  const hasScheme = options?.hasScheme ?? false;
  let working = raw.trim();
  let remark: string | undefined;
  let refreshUrl: string | undefined;

  // 1. Extract URI `#fragment` (for scheme URIs) or whitespace-delimited `\s+#comment` (for scheme-less lines)
  //    BEFORE brace/refresh checks, while preserving `#` inside scheme-less passwords (`host:port:user:My#Secret`).
  if (hasScheme) {
    const hashIdx = working.indexOf('#');
    if (hashIdx >= 0) {
      const fragment = working.slice(hashIdx + 1);
      working = working.slice(0, hashIdx).trim();
      remark = decodeFragmentSafe(fragment);
    }
  } else {
    const wsHashMatch = /\s+#(.*)$/.exec(working);
    if (wsHashMatch) {
      const fragment = wsHashMatch[1] ?? '';
      working = working.slice(0, wsHashMatch.index).trim();
      remark = decodeFragmentSafe(fragment);
    }
  }

  // 2. Extract trailing `{remark}` (e.g. `198.51.100.1:8000:u:p{US-Note}`) when not breaking credentials
  const braceMatch = /\{([^{}]{1,120})\}$/.exec(working);
  if (braceMatch) {
    const beforeBrace = working.slice(0, braceMatch.index).trim();
    if (canStripTrailingBraceRemark(beforeBrace, hasScheme)) {
      const candidate = braceMatch[1]!.trim();
      if (!remark && candidate && !hasControlChars(candidate)) {
        remark = candidate;
      }
      working = beforeBrace;
    }
  }

  // 3. Extract trailing `[refreshUrl]` ONLY if it starts with http:// or https://
  //    (so IPv6 `[2001:db8::1]:8000` is never confused with a refresh URL)
  const refreshMatch = /\[(https?:\/\/[^[\]\s]{4,512})\]$/i.exec(working);
  if (refreshMatch) {
    const candidate = refreshMatch[1]!.trim();
    if (candidate && !hasControlChars(candidate)) {
      refreshUrl = candidate;
    }
    working = working.slice(0, refreshMatch.index).trim();
  }

  // 4. Re-check `{remark}` in case `[refreshUrl]` came after `{remark}`
  if (!remark) {
    const secondBrace = /\{([^{}]{1,120})\}$/.exec(working);
    if (secondBrace) {
      const beforeBrace = working.slice(0, secondBrace.index).trim();
      if (canStripTrailingBraceRemark(beforeBrace, hasScheme)) {
        const candidate = secondBrace[1]!.trim();
        if (candidate && !hasControlChars(candidate)) {
          remark = candidate;
        }
        working = beforeBrace;
      }
    }
  }

  return { core: working, remark, refreshUrl };
}

function buildCanonicalSimpleUri(params: {
  uriScheme: string;
  server: string;
  port: number;
  username?: string;
  password?: string;
  remark?: string;
}): string {
  const auth =
    params.username !== undefined && params.username.length > 0
      ? `${encodeURIComponent(params.username)}:${encodeURIComponent(params.password ?? '')}@`
      : '';
  const host = formatHostForUri(params.server);
  const name = params.remark ?? `${params.server}:${params.port}`;
  return `${params.uriScheme}://${auth}${host}:${params.port}#${encodeURIComponent(name)}`;
}

function parseHostPortSegment(segment: string): {
  server: string;
  port: number;
  trailingParts: string[];
} | null {
  const trimmed = segment.trim();
  if (!trimmed) return null;

  // Bracketed IPv6: `[2001:db8::1]:8000` or `[2001:db8::1]:8000:user:pass`
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx <= 1) return null;
    const ipv6Host = trimmed.slice(1, closeIdx).trim();
    if (!isValidProxyHost(ipv6Host)) return null;
    const afterBracket = trimmed.slice(closeIdx + 1);
    if (!afterBracket.startsWith(':')) return null;
    const colonParts = afterBracket.slice(1).split(':');
    const port = parseStrictPort(colonParts[0] ?? '');
    if (port === null) return null;
    return {
      server: ipv6Host,
      port,
      trailingParts: colonParts.slice(1),
    };
  }

  const parts = trimmed.split(':');
  if (parts.length < 2) return null;
  const host = (parts[0] ?? '').trim();
  const port = parseStrictPort((parts[1] ?? '').trim());
  if (!isValidProxyHost(host) || port === null) {
    return null;
  }
  return {
    server: host,
    port,
    trailingParts: parts.slice(2),
  };
}

function safeDecodePercent(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}

function parseTruthyQueryFlag(val: string | null | undefined): boolean {
  if (!val) return false;
  const lower = val.trim().toLowerCase();
  return lower === '1' || lower === 'true' || lower === 'tls' || lower === 'yes';
}

function splitAuthorityAndQueryAfterScheme(afterSchemeNoHash: string): {
  userInfo: string | null;
  hostPortRaw: string;
  queryStr: string;
} {
  let searchEnd = afterSchemeNoHash.length;
  while (searchEnd > 0) {
    const atIdx = afterSchemeNoHash.lastIndexOf('@', searchEnd - 1);
    if (atIdx === -1) break;
    const afterAt = afterSchemeNoHash.slice(atIdx + 1);
    const qIdx = afterAt.indexOf('?');
    const slashIdx = afterAt.indexOf('/');
    let hostEnd = afterAt.length;
    if (qIdx !== -1 && qIdx < hostEnd) hostEnd = qIdx;
    if (slashIdx !== -1 && slashIdx < hostEnd) hostEnd = slashIdx;
    const candidateHp = afterAt.slice(0, hostEnd);
    const hy2BaseCandidate = candidateHp.includes(',') ? candidateHp.split(',')[0]! : candidateHp;
    if (parseHostPortSegment(hy2BaseCandidate) !== null) {
      return {
        userInfo: afterSchemeNoHash.slice(0, atIdx),
        hostPortRaw: hy2BaseCandidate,
        queryStr: qIdx !== -1 ? afterAt.slice(qIdx + 1) : '',
      };
    }
    searchEnd = atIdx;
  }

  const qIdx = afterSchemeNoHash.indexOf('?');
  const beforeQuery = qIdx !== -1 ? afterSchemeNoHash.slice(0, qIdx) : afterSchemeNoHash;
  const queryStr = qIdx !== -1 ? afterSchemeNoHash.slice(qIdx + 1) : '';
  const hostPortCandidate = beforeQuery.replace(/\/.*$/, '');
  const hy2Base = hostPortCandidate.includes(',')
    ? hostPortCandidate.split(',')[0]!
    : hostPortCandidate;
  return {
    userInfo: null,
    hostPortRaw: hy2Base,
    queryStr,
  };
}

function parseAdvancedUriPreview(
  scheme: string,
  protocol: ProxyProtocol,
  rawLine: string,
  lineNumber: number,
  remark?: string,
): ParsedAutoProxyLine {
  const afterScheme = rawLine.slice(`${scheme}://`.length).split('#')[0] ?? '';
  const mainB64 = (afterScheme.split('?')[0] ?? '').replace(/\/+$/, '').trim();

  // Handle vmess://<base64-json> preview & deduplication without leaking plaintext UUIDs
  if (protocol === 'vmess' && !mainB64.includes('@') && !mainB64.includes(':')) {
    const vmessQueryStr = afterScheme.includes('?')
      ? afterScheme.slice(afterScheme.indexOf('?') + 1)
      : '';
    const vmessQueryParams = vmessQueryStr ? new URLSearchParams(vmessQueryStr) : null;
    const rawQueryRemark = (
      vmessQueryParams?.get('remarks') ??
      vmessQueryParams?.get('remark') ??
      ''
    ).trim();
    const queryRemark =
      rawQueryRemark && !hasControlChars(rawQueryRemark)
        ? rawQueryRemark.slice(0, 120)
        : undefined;
    const decoded = decodeBase64Utf8Pure(mainB64);
    if (decoded && decoded.trim().startsWith('{')) {
      try {
        const obj: unknown = JSON.parse(decoded);
        if (isPlainObject(obj)) {
          const server = String(obj.add ?? '').trim().replace(/^\[|\]$/g, '');
          const port = parseStrictPort(String(obj.port ?? '').trim());
          const uuid = String(obj.id ?? '').trim();
          if (server && isValidProxyHost(server) && port !== null && uuid) {
            if (isSelfReferentialProxyLoopback(server, port)) {
              return {
                lineNumber,
                rawLine,
                status: 'invalid',
                reason: `拒绝指向本机回环保留端口 (${server}:${port})`,
                reasonEn: `Refusing self-referential loopback reserved port (${server}:${port})`,
              };
            }
            const tls = parseTruthyQueryFlag(String(obj.tls ?? ''));
            const sni = String(obj.sni || (tls ? obj.host : '') || '').trim() || undefined;
            const netType = String(obj.net ?? '').trim().toLowerCase();
            const wsPath =
              netType === 'ws' || netType === 'websocket'
                ? String(obj.path || '/').trim()
                : undefined;
            const grpcServiceName =
              netType === 'grpc' ? String(obj.path || '').trim() : undefined;
            const vmessName =
              remark ?? (String(obj.ps ?? '').trim() || queryRemark || `vmess-${server}:${port}`);
            return {
              lineNumber,
              rawLine,
              status: 'valid',
              protocol,
              tls,
              server,
              port,
              remark: vmessName,
              normalizedUri: rawLine.trim(),
              dedupKey: buildAutoProxyDedupKey({
                protocol,
                tls,
                server,
                port,
                uuid,
                sni,
                wsPath,
                grpcServiceName,
              }),
            };
          }
        }
      } catch {
        // Fall through to opaque hashed preview
      }
    }
    return {
      lineNumber,
      rawLine,
      status: 'valid',
      protocol,
      tls: false,
      server: 'vmess-encoded',
      port: 443,
      remark: remark ?? queryRemark ?? 'VMess Node',
      normalizedUri: rawLine.trim(),
      dedupKey: `vmess|encoded|${sha256HexPure(afterScheme.trim()).slice(0, 32)}`,
    };
  }

  // Handle legacy base64 `ss://<base64(method:password@host:port)>`
  if (protocol === 'ss' && !afterScheme.includes('@')) {
    const ssMain = (afterScheme.split('?')[0] ?? '').replace(/\/+$/, '').trim();
    const decodedSs = decodeBase64Utf8Pure(ssMain);
    if (decodedSs && decodedSs.includes('@')) {
      const atIdx = decodedSs.lastIndexOf('@');
      const creds = decodedSs.slice(0, atIdx);
      const hp = parseHostPortSegment(decodedSs.slice(atIdx + 1));
      const colonIdx = creds.indexOf(':');
      if (hp && colonIdx >= 0) {
        if (isSelfReferentialProxyLoopback(hp.server, hp.port)) {
          return {
            lineNumber,
            rawLine,
            status: 'invalid',
            reason: `拒绝指向本机回环保留端口 (${hp.server}:${hp.port})`,
            reasonEn: `Refusing self-referential loopback reserved port (${hp.server}:${hp.port})`,
          };
        }
        const ssPassword = creds.slice(colonIdx + 1);
        return {
          lineNumber,
          rawLine,
          status: 'valid',
          protocol: 'ss',
          tls: false,
          server: hp.server,
          port: hp.port,
          remark: remark ?? `${hp.server}:${hp.port}`,
          normalizedUri: rawLine.trim(),
          dedupKey: buildAutoProxyDedupKey({
            protocol: 'ss',
            tls: false,
            server: hp.server,
            port: hp.port,
            password: ssPassword,
          }),
        };
      }
    }
  }

  const { userInfo, hostPortRaw, queryStr } = splitAuthorityAndQueryAfterScheme(afterScheme);
  const parsedHp = parseHostPortSegment(hostPortRaw);
  if (!parsedHp) {
    return {
      lineNumber,
      rawLine,
      status: 'valid',
      protocol,
      tls:
        protocol === 'vless' ||
        protocol === 'trojan' ||
        protocol === 'hysteria2' ||
        protocol === 'tuic' ||
        protocol === 'anytls',
      server: hostPortRaw || scheme,
      port: 443,
      remark: remark ?? `${protocol.toUpperCase()} Node`,
      normalizedUri: rawLine.trim(),
      dedupKey: `${protocol}|raw|${sha256HexPure(afterScheme.trim()).slice(0, 32)}`,
    };
  }

  if (isSelfReferentialProxyLoopback(parsedHp.server, parsedHp.port)) {
    return {
      lineNumber,
      rawLine,
      status: 'invalid',
      reason: `拒绝指向本机回环保留端口 (${parsedHp.server}:${parsedHp.port})`,
      reasonEn: `Refusing self-referential loopback reserved port (${parsedHp.server}:${parsedHp.port})`,
    };
  }

  const params = new URLSearchParams(queryStr);
  const security = (params.get('security') ?? '').toLowerCase();
  const tls =
    protocol === 'hysteria2' ||
    protocol === 'tuic' ||
    protocol === 'anytls' ||
    (protocol === 'trojan' && security !== 'none') ||
    security === 'tls' ||
    security === 'reality' ||
    Boolean(params.get('pbk')) ||
    parseTruthyQueryFlag(params.get('tls'));

  const rawSni =
    params.get('sni') ??
    params.get('peer') ??
    params.get('servername') ??
    (protocol === 'vless' && tls ? params.get('host') : null) ??
    undefined;

  const transportRaw = (
    params.get('type') ??
    params.get('net') ??
    params.get('obfs') ??
    params.get('network') ??
    ''
  )
    .trim()
    .toLowerCase();
  const wsPath =
    transportRaw === 'ws' || transportRaw === 'websocket'
      ? params.get('path') || '/'
      : undefined;
  const grpcServiceName =
    transportRaw === 'grpc'
      ? (params.get('serviceName') ?? params.get('grpc-service-name') ?? params.get('path') ?? '')
      : undefined;

  let uuid: string | undefined;
  let password: string | undefined;
  const token = params.get('token') ?? undefined;
  const decodedUserInfo = userInfo !== null ? safeDecodePercent(userInfo) : '';

  if (protocol === 'vless' || protocol === 'vmess') {
    const colonIdx = decodedUserInfo.indexOf(':');
    uuid = (colonIdx >= 0 ? decodedUserInfo.slice(colonIdx + 1) : decodedUserInfo).trim() || undefined;
  } else if (protocol === 'tuic') {
    const colonIdx = decodedUserInfo.indexOf(':');
    if (colonIdx >= 0) {
      uuid = decodedUserInfo.slice(0, colonIdx) || undefined;
      password = decodedUserInfo.slice(colonIdx + 1) || undefined;
    } else {
      uuid = decodedUserInfo || undefined;
      password = safeDecodePercent(params.get('password') ?? '') || undefined;
    }
  } else if (protocol === 'ss') {
    let ssCreds = decodedUserInfo;
    if (ssCreds && !ssCreds.includes(':')) {
      const b64 = decodeBase64Utf8Pure(ssCreds);
      if (b64 && b64.includes(':')) {
        ssCreds = b64;
      }
    }
    const colonIdx = ssCreds.indexOf(':');
    password = colonIdx >= 0 ? ssCreds.slice(colonIdx + 1) : ssCreds || undefined;
  } else {
    password =
      decodedUserInfo ||
      safeDecodePercent(params.get('auth') ?? params.get('password') ?? '') ||
      undefined;
  }

  return {
    lineNumber,
    rawLine,
    status: 'valid',
    protocol,
    tls,
    server: parsedHp.server,
    port: parsedHp.port,
    remark: remark ?? `${parsedHp.server}:${parsedHp.port}`,
    normalizedUri: rawLine.trim(),
    dedupKey: buildAutoProxyDedupKey({
      protocol,
      tls,
      server: parsedHp.server,
      port: parsedHp.port,
      uuid,
      password,
      token,
      sni: rawSni,
      wsPath,
      grpcServiceName,
    }),
  };
}

/**
 * Automatically recognizes a single proxy line across standard URIs (`socks5://`, `http://`,
 * `https://`, `ssh://`, `vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`,
 * `anytls://`) as well as plain formats (`ip:port`, `ip:port:user:pass`, `user:pass@ip:port`,
 * `[ipv6]:port:user:pass`, optional `{remark}`, ` #remark`, and `[refreshUrl]`).
 */
export function parseAutoProxyLine(
  rawInputLine: string,
  defaultProtocol: DefaultProxyProtocol = 'socks5',
  lineNumber = 1,
): ParsedAutoProxyLine {
  const rawLine = rawInputLine.trim();
  if (!rawLine) {
    return {
      lineNumber,
      rawLine,
      status: 'invalid',
      reason: '空行',
      reasonEn: 'Empty line',
    };
  }
  if (hasControlChars(rawLine)) {
    return {
      lineNumber,
      rawLine,
      status: 'invalid',
      reason: '包含非法控制字符',
      reasonEn: 'Contains invalid control characters',
    };
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(rawLine);
  if (schemeMatch) {
    const schemeLower = schemeMatch[1]!.toLowerCase();
    const advancedProto = ADVANCED_SCHEME_MAP[schemeLower];
    if (advancedProto) {
      const { remark } = extractTrailingRemarkAndRefreshUrl(rawLine, { hasScheme: true });
      return parseAdvancedUriPreview(schemeLower, advancedProto, rawLine, lineNumber, remark);
    }

    const simpleProto = SIMPLE_SCHEME_MAP[schemeLower];
    if (!simpleProto) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: `不支持的代理协议 "${schemeLower}://"`,
        reasonEn: `Unsupported proxy protocol "${schemeLower}://"`,
      };
    }

    const { core, remark, refreshUrl } = extractTrailingRemarkAndRefreshUrl(rawLine, {
      hasScheme: true,
    });
    const remainder = core.slice(schemeMatch[0].length);

    let username: string | undefined;
    let password: string | undefined;
    let hostPortSegment: string;

    // Check `scheme://host:port:user:pass` first when `@` might appear inside password
    const directSchemeHp = parseHostPortSegment(remainder.replace(/\/+$/, ''));
    const atIdx = remainder.lastIndexOf('@');

    if (
      directSchemeHp !== null &&
      directSchemeHp.trailingParts.length >= 2 &&
      (atIdx === -1 ||
        directSchemeHp.server.includes('.') ||
        directSchemeHp.server.includes(':') ||
        directSchemeHp.server.toLowerCase() === 'localhost')
    ) {
      hostPortSegment = `${formatHostForUri(directSchemeHp.server)}:${directSchemeHp.port}`;
      username = directSchemeHp.trailingParts[0]!;
      password = directSchemeHp.trailingParts.slice(1).join(':');
    } else if (atIdx >= 0) {
      const credsPart = remainder.slice(0, atIdx);
      hostPortSegment = remainder.slice(atIdx + 1).replace(/\/+$/, '');
      const colonIdx = credsPart.indexOf(':');
      if (colonIdx >= 0) {
        username = safeDecodePercent(credsPart.slice(0, colonIdx));
        password = safeDecodePercent(credsPart.slice(colonIdx + 1));
      } else if (credsPart) {
        username = safeDecodePercent(credsPart);
      }
    } else {
      hostPortSegment = remainder.replace(/\/+$/, '');
    }

    // Reject URL paths on plain proxy URI lines (e.g. https://sub.example.com/api/sub)
    if (hostPortSegment.includes('/') || hostPortSegment.includes('?')) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: '包含路径或查询参数，若为订阅链接请单独粘贴单条 HTTPS 订阅地址',
        reasonEn:
          'Contains URL path or query parameters; paste a single HTTPS subscription URL separately',
      };
    }

    const parsedHp = parseHostPortSegment(hostPortSegment);
    if (!parsedHp) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: '无法识别主机地址或端口（端口须为 1–65535）',
        reasonEn: 'Invalid host address or port (port must be 1–65535)',
      };
    }

    // Also allow `socks5://host:port:user:pass`
    if (username === undefined && parsedHp.trailingParts.length >= 2) {
      username = parsedHp.trailingParts[0]!;
      password = parsedHp.trailingParts.slice(1).join(':');
    } else if (parsedHp.trailingParts.length > 0 && username !== undefined) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: '代理凭据与端口格式冲突',
        reasonEn: 'Conflicting proxy credentials and host:port format',
      };
    }

    if (isSelfReferentialProxyLoopback(parsedHp.server, parsedHp.port)) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: `拒绝指向本机回环保留端口 (${parsedHp.server}:${parsedHp.port})`,
        reasonEn: `Refusing self-referential loopback reserved port (${parsedHp.server}:${parsedHp.port})`,
      };
    }

    const uriScheme =
      simpleProto.protocol === 'http'
        ? simpleProto.tls
          ? 'https'
          : 'http'
        : simpleProto.protocol;

    return {
      lineNumber,
      rawLine,
      status: 'valid',
      protocol: simpleProto.protocol,
      tls: simpleProto.tls,
      server: parsedHp.server,
      port: parsedHp.port,
      username,
      password,
      remark,
      refreshUrl,
      normalizedUri: buildCanonicalSimpleUri({
        uriScheme,
        server: parsedHp.server,
        port: parsedHp.port,
        username,
        password,
        remark,
      }),
      dedupKey: buildAutoProxyDedupKey({
        protocol: simpleProto.protocol,
        tls: simpleProto.tls,
        server: parsedHp.server,
        port: parsedHp.port,
        username,
        password,
      }),
    };
  }

  // Scheme-less line: ip:port, ip:port:user:pass, user:pass@ip:port, [ipv6]:port:user:pass
  const { core, remark, refreshUrl } = extractTrailingRemarkAndRefreshUrl(rawLine, {
    hasScheme: false,
  });
  const fallback = resolveDefaultScheme(defaultProtocol);

  let username: string | undefined;
  let password: string | undefined;
  let server: string;
  let port: number;

  // FIRST check if `core` starts with `validHost:validPort:user:pass` so `@` inside password
  // (`198.51.100.1:8000:myuser:p@ssw0rd` or `198.51.100.1:8000:myuser:p@ss:99`) is preserved!
  const directHp = parseHostPortSegment(core);
  const hasLeadingHostPortCreds =
    directHp !== null &&
    directHp.trailingParts.length >= 2 &&
    (!core.includes('@') ||
      directHp.server.includes('.') ||
      directHp.server.includes(':') ||
      directHp.server.toLowerCase() === 'localhost');

  if (hasLeadingHostPortCreds && directHp !== null) {
    server = directHp.server;
    port = directHp.port;
    username = directHp.trailingParts[0]!;
    password = directHp.trailingParts.slice(1).join(':');
  } else {
    const atIdx = core.lastIndexOf('@');
    if (atIdx >= 0) {
      const credsPart = core.slice(0, atIdx);
      const hostPortPart = core.slice(atIdx + 1);
      const parsedHp = parseHostPortSegment(hostPortPart);
      if (!parsedHp || parsedHp.trailingParts.length > 0) {
        return {
          lineNumber,
          rawLine,
          status: 'invalid',
          reason: '无法识别账号@主机:端口格式',
          reasonEn: 'Invalid user:pass@host:port format',
        };
      }
      const colonIdx = credsPart.indexOf(':');
      if (colonIdx >= 0) {
        username = credsPart.slice(0, colonIdx);
        password = credsPart.slice(colonIdx + 1);
      } else if (credsPart) {
        username = credsPart;
      }
      server = parsedHp.server;
      port = parsedHp.port;
    } else {
      if (!directHp) {
        return {
          lineNumber,
          rawLine,
          status: 'invalid',
          reason: '格式无法识别（支持 ip:port、ip:port:账号:密码、协议://账号:密码@主机:端口）',
          reasonEn:
            'Unrecognized proxy format (expected host:port, host:port:user:pass, or scheme://user:pass@host:port)',
        };
      }
      if (directHp.trailingParts.length === 1) {
        return {
          lineNumber,
          rawLine,
          status: 'invalid',
          reason: '缺少代理密码（标准格式为 主机:端口:账号:密码）',
          reasonEn: 'Missing proxy password (expected host:port:user:password)',
        };
      }
      server = directHp.server;
      port = directHp.port;
    }
  }

  if (isSelfReferentialProxyLoopback(server, port)) {
    return {
      lineNumber,
      rawLine,
      status: 'invalid',
      reason: `拒绝指向本机回环保留端口 (${server}:${port})`,
      reasonEn: `Refusing self-referential loopback reserved port (${server}:${port})`,
    };
  }

  return {
    lineNumber,
    rawLine,
    status: 'valid',
    protocol: fallback.protocol,
    tls: fallback.tls,
    server,
    port,
    username,
    password,
    remark,
    refreshUrl,
    normalizedUri: buildCanonicalSimpleUri({
      uriScheme: fallback.uriScheme,
      server,
      port,
      username,
      password,
      remark,
    }),
    dedupKey: buildAutoProxyDedupKey({
      protocol: fallback.protocol,
      tls: fallback.tls,
      server,
      port,
      username,
      password,
    }),
  };
}

/**
 * Detects input format automatically (Clash YAML, Surge `.conf`, HTTPS subscription URL, or
 * line-by-line proxy list including Webshare `ip:port:user:pass`) and parses live preview rows.
 */
export function parseAutoProxyInput(
  rawText: string,
  options?: {
    defaultProtocol?: DefaultProxyProtocol;
    deduplicate?: boolean;
    existingDedupKeys?: ReadonlySet<string>;
    maxLines?: number;
  },
): AutoProxyParseSummary {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return {
      detectedKind: 'empty',
      totalNonEmptyLines: 0,
      truncatedCount: 0,
      validLines: [],
      duplicateLines: [],
      invalidLines: [],
      allLines: [],
      normalizedContent: '',
      recommendedImportKind: 'uri-list',
    };
  }

  // 1. Surge `.conf`
  if (/^\s*\[Proxy\]\s*$/im.test(trimmed)) {
    return {
      detectedKind: 'surge-conf',
      totalNonEmptyLines: trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0).length,
      truncatedCount: 0,
      validLines: [],
      duplicateLines: [],
      invalidLines: [],
      allLines: [],
      normalizedContent: trimmed,
      recommendedImportKind: 'surge-import',
    };
  }

  // 2. Clash / Mihomo YAML
  if (/^\s*proxies\s*:/im.test(trimmed)) {
    return {
      detectedKind: 'clash-yaml',
      totalNonEmptyLines: trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0).length,
      truncatedCount: 0,
      validLines: [],
      duplicateLines: [],
      invalidLines: [],
      allLines: [],
      normalizedContent: trimmed,
      recommendedImportKind: 'yaml-import',
    };
  }

  const rawLines = rawText.split(/\r?\n/);
  const nonEmptyEntries: Array<{ lineNumber: number; text: string }> = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i]!.trim();
    if (!line) continue;
    // Skip pure comment lines unless it's a comment-free proxy line
    if (line.startsWith('#') || line.startsWith('//') || line.startsWith(';')) continue;
    nonEmptyEntries.push({ lineNumber: i + 1, text: line });
  }

  if (nonEmptyEntries.length === 0) {
    return {
      detectedKind: 'empty',
      totalNonEmptyLines: 0,
      truncatedCount: 0,
      validLines: [],
      duplicateLines: [],
      invalidLines: [],
      allLines: [],
      normalizedContent: '',
      recommendedImportKind: 'uri-list',
    };
  }

  // 3. Single-line HTTPS subscription URL (has a path/query, no `@` proxy creds, no `{remark}`)
  if (nonEmptyEntries.length === 1) {
    const single = nonEmptyEntries[0]!.text;
    if (/^https:\/\//i.test(single) && !single.includes('@') && !/\{[^{}]+\}$/.test(single)) {
      try {
        const u = new URL(single);
        if (u.pathname.length > 1 || u.search.length > 0) {
          return {
            detectedKind: 'subscription-url',
            totalNonEmptyLines: 1,
            truncatedCount: 0,
            validLines: [],
            duplicateLines: [],
            invalidLines: [],
            allLines: [],
            normalizedContent: single,
            recommendedImportKind: 'subscription-url',
          };
        }
      } catch {
        // Fall through to line parser
      }
    }
  }

  // 4. Line-by-line auto-recognition (Webshare ip:port:user:pass, ip:port, URIs, etc.)
  const defaultProtocol = options?.defaultProtocol ?? 'socks5';
  const deduplicate = options?.deduplicate ?? true;
  const maxLines = Math.max(
    1,
    Math.min(options?.maxLines ?? MAX_AUTO_PARSE_LINES, MAX_AUTO_PARSE_LINES),
  );

  const limitedEntries = nonEmptyEntries.slice(0, maxLines);
  const truncatedCount = Math.max(0, nonEmptyEntries.length - limitedEntries.length);

  const seenKeys = new Set<string>(options?.existingDedupKeys ?? []);
  const validLines: ParsedAutoProxyLine[] = [];
  const duplicateLines: ParsedAutoProxyLine[] = [];
  const invalidLines: ParsedAutoProxyLine[] = [];
  const allLines: ParsedAutoProxyLine[] = [];

  for (const entry of limitedEntries) {
    const parsed = parseAutoProxyLine(entry.text, defaultProtocol, entry.lineNumber);
    if (parsed.status === 'invalid') {
      invalidLines.push(parsed);
      allLines.push(parsed);
      continue;
    }

    if (deduplicate && parsed.dedupKey && seenKeys.has(parsed.dedupKey)) {
      const dup: ParsedAutoProxyLine = {
        ...parsed,
        status: 'duplicate',
        reason: '与已有代理或本批次内条目重复',
        reasonEn: 'Duplicate of an existing proxy or earlier entry in this batch',
      };
      duplicateLines.push(dup);
      allLines.push(dup);
      continue;
    }

    if (parsed.dedupKey) {
      seenKeys.add(parsed.dedupKey);
    }
    validLines.push(parsed);
    allLines.push(parsed);
  }

  return {
    detectedKind: 'proxy-lines',
    totalNonEmptyLines: nonEmptyEntries.length,
    truncatedCount,
    validLines,
    duplicateLines,
    invalidLines,
    allLines,
    normalizedContent: validLines
      .map((item) => item.normalizedUri)
      .filter((uri): uri is string => Boolean(uri))
      .join('\n'),
    recommendedImportKind: 'uri-list',
  };
}
