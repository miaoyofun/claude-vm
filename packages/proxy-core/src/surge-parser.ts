import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  ProxyChainSchema,
  ProxyNodeSchema,
  buildAutoProxyDedupKey,
  isSelfReferentialProxyLoopback,
  type ProxyChain,
  type ProxyNode,
  type ProxyProtocol,
  type ProxyTransport,
} from '@claudedeck/shared';

export interface ParseSurgeConfigInput {
  sourceId: string;
  content: string;
  baseDir?: string;
  entryFilePath?: string;
}

export interface ParseSurgeConfigResult {
  nodes: ProxyNode[];
  chains: ProxyChain[];
  warnings: string[];
}

const MAX_INCLUDE_FILE_BYTES = 4 * 1024 * 1024;
const MAX_TOTAL_INCLUDE_BYTES = 8 * 1024 * 1024;
const MAX_INCLUDE_DEPTH = 5;

const INLINE_PEM_PRIVATE_KEY_RE =
  /^-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]+-----END [A-Z0-9 ]+PRIVATE KEY-----\s*$/;

function isValidInlinePemPrivateKey(value: string): boolean {
  return !value.includes('\0') && INLINE_PEM_PRIVATE_KEY_RE.test(value.trim());
}

function isRelativePathEscaping(rel: string): boolean {
  return (
    rel === '..' ||
    rel.startsWith(`..${path.sep}`) ||
    rel.startsWith('../') ||
    rel.startsWith('..\\') ||
    path.isAbsolute(rel)
  );
}

const SUPPORTED_SURGE_PROTOCOLS: Readonly<
  Record<string, { protocol: ProxyProtocol; inherentTls: boolean }>
> = {
  http: { protocol: 'http', inherentTls: false },
  https: { protocol: 'http', inherentTls: true },
  socks5: { protocol: 'socks5', inherentTls: false },
  'socks5-tls': { protocol: 'socks5', inherentTls: true },
  ss: { protocol: 'ss', inherentTls: false },
  shadowsocks: { protocol: 'ss', inherentTls: false },
  trojan: { protocol: 'trojan', inherentTls: true },
  vmess: { protocol: 'vmess', inherentTls: false },
  vless: { protocol: 'vless', inherentTls: false },
  hysteria2: { protocol: 'hysteria2', inherentTls: true },
  hy2: { protocol: 'hysteria2', inherentTls: true },
  tuic: { protocol: 'tuic', inherentTls: true },
  'tuic-v5': { protocol: 'tuic', inherentTls: true },
  ssh: { protocol: 'ssh', inherentTls: false },
};

const KNOWN_SURGE_OPTION_KEYS = new Set<string>([
  'username',
  'password',
  'uuid',
  'auth',
  'token',
  'encrypt-method',
  'cipher',
  'tls',
  'sni',
  'servername',
  'skip-cert-verify',
  'udp-relay',
  'udp',
  'tfo',
  'underlying-proxy',
  'ws',
  'ws-path',
  'ws-headers',
  'grpc',
  'grpc-service-name',
  'service-name',
  'network',
  'path',
  'host',
  'vmess-aead',
  'aead',
  'alterid',
  'alter-id',
  'flow',
  'reality-public-key',
  'reality-short-id',
  'public-key',
  'short-id',
  'pbk',
  'sid',
  'fp',
  'client-fingerprint',
  'fingerprint',
  'server-cert-fingerprint-sha256',
  'tls-cert-sha256',
  'alpn',
  'obfs',
  'obfs-host',
  'obfs-uri',
  'obfs-password',
  'port-hopping',
  'port-hopping-interval',
  'ports',
  'hop-interval',
  'download-bandwidth',
  'upload-bandwidth',
  'down',
  'up',
  'congestion-controller',
  'congestion-control',
  'udp-relay-mode',
  'reduce-rtt',
  'disable-sni',
  'private-key',
  'private-key-passphrase',
  'server-fingerprint',
  'host-key',
  'host-key-algorithms',
  'idle-timeout',
  'ecn',
  'version',
  'test-url',
  'interface',
  'no-error-alert',
  'hybrid',
  'block-quic',
  'ip-version',
  'tos',
  'mptcp',
  'shadow-tls-password',
  'shadow-tls-sni',
  'shadow-tls-version',
]);

function isSelfReferentialLoopback(server: string, port: number): boolean {
  return isSelfReferentialProxyLoopback(server, port);
}

function buildDeterministicNodeId(
  sourceId: string,
  index: number,
  protocol: ProxyProtocol,
  server: string,
  port: number,
  name: string,
): string {
  const digest = createHash('sha256')
    .update(`${sourceId}:${index}:${protocol}:${server}:${port}:${name}`)
    .digest('hex')
    .slice(0, 16);
  return `node-${digest}`;
}

function buildDeterministicChainId(sourceId: string, hopNodeIds: readonly string[]): string {
  const digest = createHash('sha256')
    .update(`${sourceId}:chain:${hopNodeIds.join('>')}`)
    .digest('hex')
    .slice(0, 16);
  return `chain-${digest}`;
}

function parseTruthyFlag(val: string | undefined): boolean {
  if (!val) return false;
  const lower = val.trim().toLowerCase();
  return lower === '1' || lower === 'true' || lower === 'yes' || lower === 'on';
}

function parseBooleanWithDefault(val: string | undefined, defaultValue: boolean): boolean {
  if (val === undefined) return defaultValue;
  const lower = val.trim().toLowerCase();
  if (lower === '1' || lower === 'true' || lower === 'yes' || lower === 'on') return true;
  if (lower === '0' || lower === 'false' || lower === 'no' || lower === 'off') return false;
  return defaultValue;
}

function unquote(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function splitSurgeTokens(rhs: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quoteChar: '"' | "'" | null = null;

  for (let i = 0; i < rhs.length; i++) {
    const ch = rhs[i]!;
    if (quoteChar !== null) {
      if (ch === '\\' && i + 1 < rhs.length && rhs[i + 1] === quoteChar) {
        current += rhs[i + 1]!;
        i++;
        continue;
      }
      if (ch === quoteChar) {
        quoteChar = null;
      }
      current += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quoteChar = ch;
      current += ch;
      continue;
    }

    if (ch === ',') {
      tokens.push(current.trim());
      current = '';
      continue;
    }

    current += ch;
  }

  if (current.trim().length > 0 || tokens.length > 0) {
    tokens.push(current.trim());
  }

  return tokens.filter((t) => t.length > 0);
}

function parseSurgeWsHeaders(rawHeaders: string): Record<string, string> {
  const headers: Record<string, string> = {};
  const cleaned = unquote(rawHeaders);
  // Surge separates ws-headers with '|' (occasionally ',' inside quotes)
  const parts = cleaned.split('|');
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1) continue;
    const key = trimmed.slice(0, colonIdx).trim();
    const val = trimmed.slice(colonIdx + 1).trim();
    if (key && val) {
      headers[key] = val;
    }
  }
  return headers;
}

function parseSurgeTransport(
  kv: Map<string, string>,
  protocol: ProxyProtocol,
  outboundConfig: Record<string, unknown>,
): ProxyTransport {
  const rawNetwork = kv.get('network')?.trim().toLowerCase();
  const isWs = parseTruthyFlag(kv.get('ws')) || rawNetwork === 'ws' || rawNetwork === 'websocket';
  const isGrpc = parseTruthyFlag(kv.get('grpc')) || rawNetwork === 'grpc';
  const isH2 = rawNetwork === 'h2' || rawNetwork === 'http';

  if (isWs) {
    outboundConfig.network = 'ws';
    const wsOpts: Record<string, unknown> = {
      path: kv.get('ws-path') ?? kv.get('path') ?? '/',
    };
    const headers: Record<string, string> = {};
    const rawWsHeaders = kv.get('ws-headers');
    if (rawWsHeaders) {
      Object.assign(headers, parseSurgeWsHeaders(rawWsHeaders));
    }
    const hostOpt = kv.get('host');
    if (hostOpt && !Object.keys(headers).some((k) => k.toLowerCase() === 'host')) {
      headers.Host = hostOpt;
    }
    if (Object.keys(headers).length > 0) {
      wsOpts.headers = headers;
    }
    outboundConfig['ws-opts'] = wsOpts;
    return 'ws';
  }

  if (isGrpc) {
    outboundConfig.network = 'grpc';
    outboundConfig['grpc-opts'] = {
      'grpc-service-name':
        kv.get('grpc-service-name') ?? kv.get('service-name') ?? kv.get('path') ?? '',
    };
    return 'grpc';
  }

  if (isH2) {
    outboundConfig.network = 'h2';
    const h2Opts: Record<string, unknown> = {
      path: kv.get('path') ?? '/',
    };
    const hostOpt = kv.get('host');
    if (hostOpt) {
      h2Opts.host = hostOpt
        .split(/[|,]/)
        .map((h) => h.trim())
        .filter(Boolean);
    }
    outboundConfig['h2-opts'] = h2Opts;
    return 'h2';
  }

  return protocol === 'hysteria2' || protocol === 'tuic' ? 'udp' : 'tcp';
}

function applyCommonTlsExtras(
  kv: Map<string, string>,
  outboundConfig: Record<string, unknown>,
): void {
  const clientFp = kv.get('client-fingerprint') ?? kv.get('fp');
  if (clientFp) {
    outboundConfig['client-fingerprint'] = clientFp;
  }

  const alpnRaw = kv.get('alpn');
  if (alpnRaw) {
    const alpnList = alpnRaw
      .split(/[|,]/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (alpnList.length > 0) {
      outboundConfig.alpn = alpnList;
    }
  }

  const certFp =
    kv.get('server-cert-fingerprint-sha256') ??
    kv.get('tls-cert-sha256') ??
    kv.get('fingerprint');
  if (certFp) {
    outboundConfig.fingerprint = certFp;
  }
}

interface ParsedSurgeEntry {
  node: ProxyNode;
  underlyingProxy?: string;
}

interface IncludeContext {
  realBaseDir: string | null;
  baseDirError: string | null;
  visitedFiles: Set<string>;
  totalIncludedBytes: number;
  nodeCounter: number;
  entries: ParsedSurgeEntry[];
  warnings: string[];
}

function stripOutsideQuoteInlineComment(input: string): string {
  let cleaned = '';
  let quoteChar: '"' | "'" | null = null;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (quoteChar !== null) {
      if (ch === '\\' && i + 1 < input.length && input[i + 1] === quoteChar) {
        cleaned += ch + input[i + 1]!;
        i++;
        continue;
      }
      if (ch === quoteChar) {
        quoteChar = null;
      }
      cleaned += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quoteChar = ch;
      cleaned += ch;
      continue;
    }

    if ((ch === '#' || ch === ';') && (i === 0 || /\s/.test(input[i - 1]!))) {
      break;
    }

    cleaned += ch;
  }

  return cleaned.trim();
}

function parseIncludeTargets(rawArg: string): string[] {
  const cleaned = stripOutsideQuoteInlineComment(rawArg);
  return splitSurgeTokens(cleaned)
    .map((t) => unquote(t))
    .filter((t) => t.length > 0);
}

function isRemoteUrl(target: string): boolean {
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(target);
}

function hasUnsafePathSyntax(target: string): { unsafe: boolean; reason: string } {
  if (target.includes('\0')) {
    return { unsafe: true, reason: 'contains null byte' };
  }
  if (isRemoteUrl(target)) {
    return { unsafe: true, reason: 'remote URLs are blocked' };
  }
  if (
    path.isAbsolute(target) ||
    target.startsWith('/') ||
    target.startsWith('\\') ||
    /^[a-zA-Z]:[\\/]/.test(target)
  ) {
    return { unsafe: true, reason: 'absolute paths are blocked' };
  }
  const segments = target.split(/[\\/]+/);
  if (segments.some((seg) => seg === '..')) {
    return { unsafe: true, reason: 'parent directory traversal ("..") is blocked' };
  }
  return { unsafe: false, reason: '' };
}

function resolveAndReadInclude(
  rawTarget: string,
  ctx: IncludeContext,
  depth: number,
  currentDir: string | null,
): { realPath: string; content: string } | null {
  const target = rawTarget.trim();
  if (!target) return null;

  if (ctx.realBaseDir === null) {
    ctx.warnings.push(
      `Skipped #!include "${target}": ${ctx.baseDirError ?? 'baseDir is required for local includes.'}`,
    );
    return null;
  }

  const syntaxCheck = hasUnsafePathSyntax(target);
  if (syntaxCheck.unsafe) {
    ctx.warnings.push(`Blocked #!include "${target}": ${syntaxCheck.reason}.`);
    return null;
  }

  if (depth >= MAX_INCLUDE_DEPTH) {
    ctx.warnings.push(
      `Skipped #!include "${target}": exceeded maximum include depth (${MAX_INCLUDE_DEPTH}).`,
    );
    return null;
  }

  const resolveRoot = currentDir ?? ctx.realBaseDir;
  const candidatePath = path.resolve(resolveRoot, target);
  let realTarget: string;
  try {
    realTarget = fs.realpathSync(candidatePath);
  } catch {
    ctx.warnings.push(`Skipped #!include "${target}": file not found or unreadable.`);
    return null;
  }

  const rel = path.relative(ctx.realBaseDir, realTarget);
  if (!rel || isRelativePathEscaping(rel)) {
    ctx.warnings.push(
      `Blocked #!include "${target}": resolved path escapes baseDir.`,
    );
    return null;
  }

  if (ctx.visitedFiles.has(realTarget)) {
    ctx.warnings.push(`Skipped recursive #!include cycle "${target}".`);
    return null;
  }

  let fd: number;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    fd = fs.openSync(realTarget, flags);
  } catch {
    ctx.warnings.push(`Skipped #!include "${target}": failed to open file.`);
    return null;
  }

  try {
    let stat: fs.Stats;
    try {
      stat = fs.fstatSync(fd);
    } catch {
      ctx.warnings.push(`Skipped #!include "${target}": unable to stat file.`);
      return null;
    }

    if (!stat.isFile()) {
      ctx.warnings.push(`Skipped #!include "${target}": target is not a regular file.`);
      return null;
    }

    if (stat.size > MAX_INCLUDE_FILE_BYTES) {
      ctx.warnings.push(
        `Skipped #!include "${target}": file exceeds 4 MiB limit (${stat.size} bytes).`,
      );
      return null;
    }

    const remainingBudget = MAX_TOTAL_INCLUDE_BYTES - ctx.totalIncludedBytes;
    if (stat.size > remainingBudget) {
      ctx.warnings.push(
        `Skipped #!include "${target}": cumulative include size exceeds 8 MiB limit.`,
      );
      return null;
    }

    const maxReadBytes = Math.min(MAX_INCLUDE_FILE_BYTES, remainingBudget);
    const limitPlusOne = maxReadBytes + 1;
    const chunks: Buffer[] = [];
    let totalRead = 0;
    const chunkSize = 64 * 1024;
    while (totalRead < limitPlusOne) {
      const toRead = Math.min(chunkSize, limitPlusOne - totalRead);
      const buf = Buffer.allocUnsafe(toRead);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) break;
      chunks.push(bytesRead === toRead ? buf : buf.subarray(0, bytesRead));
      totalRead += bytesRead;
    }

    if (totalRead > MAX_INCLUDE_FILE_BYTES) {
      ctx.warnings.push(
        `Skipped #!include "${target}": file exceeds 4 MiB limit (${totalRead} bytes).`,
      );
      return null;
    }

    if (ctx.totalIncludedBytes + totalRead > MAX_TOTAL_INCLUDE_BYTES) {
      ctx.warnings.push(
        `Skipped #!include "${target}": cumulative include size exceeds 8 MiB limit.`,
      );
      return null;
    }

    const fullBuf = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, totalRead);
    ctx.totalIncludedBytes += totalRead;
    return { realPath: realTarget, content: fullBuf.toString('utf8') };
  } catch {
    ctx.warnings.push(`Skipped #!include "${target}": failed to read file.`);
    return null;
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}

function parseProxyOptionTokens(
  rawTokens: readonly string[],
  maxPositionalArgs: number,
): { positional: string[]; kv: Map<string, string> } {
  const positional: string[] = [];
  const kv = new Map<string, string>();
  let seenKv = false;

  for (const token of rawTokens) {
    const eqIdx = token.indexOf('=');
    const isQuotedToken =
      (token.startsWith('"') && token.endsWith('"')) ||
      (token.startsWith("'") && token.endsWith("'"));

    if (eqIdx > 0 && !isQuotedToken) {
      const rawCandidateKey = token.slice(0, eqIdx).trim();
      const candidateKey = rawCandidateKey.toLowerCase();
      const candidateVal = unquote(token.slice(eqIdx + 1).trim());

      // While positional arguments (such as SS/SOCKS5/HTTP password) are still expected,
      // ONLY classify a token as `key=value` if `candidateKey` is a known Surge option key.
      // That way positional passwords containing `-`/`_` and `=` (like `My_Pass=123`) are
      // never misclassified as options!
      const isKnownSurgeKey = KNOWN_SURGE_OPTION_KEYS.has(candidateKey);

      if (isKnownSurgeKey || seenKv || positional.length >= maxPositionalArgs) {
        if (/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(rawCandidateKey)) {
          kv.set(candidateKey, candidateVal);
          seenKv = true;
          continue;
        }
      }
    }

    if (!seenKv && positional.length < maxPositionalArgs) {
      positional.push(unquote(token));
    }
  }

  return { positional, kv };
}

function parseSurgeProxyLine(
  line: string,
  lineNumber: number,
  sourceId: string,
  ctx: IncludeContext,
): ParsedSurgeEntry | null {
  const eqIdx = line.indexOf('=');
  if (eqIdx === -1) {
    ctx.warnings.push(`Malformed Surge [Proxy] line ${lineNumber}: missing "=" delimiter.`);
    return null;
  }

  const name = line.slice(0, eqIdx).trim();
  const rhs = stripOutsideQuoteInlineComment(line.slice(eqIdx + 1));
  if (!name || !rhs) {
    ctx.warnings.push(
      `Malformed Surge [Proxy] line ${lineNumber}: missing proxy name or definition.`,
    );
    return null;
  }

  const tokens = splitSurgeTokens(rhs);
  const rawProtocol = (tokens[0] ?? '').trim().toLowerCase();
  if (!rawProtocol) {
    ctx.warnings.push(`Missing protocol in Surge proxy "${name}" at line ${lineNumber}.`);
    return null;
  }

  const protocolSpec = SUPPORTED_SURGE_PROTOCOLS[rawProtocol];
  if (!protocolSpec) {
    ctx.warnings.push(
      `Skipped unsupported Surge proxy protocol "${rawProtocol}" on node "${name}" at line ${lineNumber}.`,
    );
    return null;
  }

  const serverRaw = tokens[1] ? unquote(tokens[1]) : '';
  const server = serverRaw.trim().replace(/^\[|\]$/g, '');
  const portRaw = tokens[2] ? unquote(tokens[2]).trim() : '';
  const port = /^\d{1,5}$/.test(portRaw) ? Number.parseInt(portRaw, 10) : Number.NaN;

  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
    ctx.warnings.push(
      `Invalid server or port on Surge node "${name}" at line ${lineNumber}; skipped.`,
    );
    return null;
  }

  if (isSelfReferentialLoopback(server, port)) {
    ctx.warnings.push(
      `Skipped self-referential loopback proxy ${server}:${port} ("${name}") to prevent routing loops.`,
    );
    return null;
  }

  const { protocol, inherentTls } = protocolSpec;
  const maxPositionalArgs =
    protocol === 'http' || protocol === 'socks5' || protocol === 'ss' || protocol === 'ssh'
      ? 2
      : 1;
  const { positional, kv } = parseProxyOptionTokens(tokens.slice(3), maxPositionalArgs);

  const sni = (kv.get('sni') ?? kv.get('servername'))?.trim() || undefined;
  const skipCertVerify = parseTruthyFlag(kv.get('skip-cert-verify'));
  const underlyingProxy = kv.get('underlying-proxy')?.trim() || undefined;

  const index = ctx.nodeCounter++;
  const outboundConfig: Record<string, unknown> = {};
  let tls = inherentTls;
  let transport: ProxyTransport =
    protocol === 'hysteria2' || protocol === 'tuic' ? 'udp' : 'tcp';

  switch (protocol) {
    case 'http': {
      const username = kv.get('username') ?? positional[0];
      const password = kv.get('password') ?? positional[1];
      if (username) outboundConfig.username = username;
      if (password) outboundConfig.password = password;
      tls = inherentTls || parseTruthyFlag(kv.get('tls'));
      applyCommonTlsExtras(kv, outboundConfig);
      break;
    }

    case 'socks5': {
      const username = kv.get('username') ?? positional[0];
      const password = kv.get('password') ?? positional[1];
      if (username) outboundConfig.username = username;
      if (password) outboundConfig.password = password;
      outboundConfig.udp = parseBooleanWithDefault(
        kv.get('udp-relay') ?? kv.get('udp'),
        true,
      );
      tls = inherentTls || parseTruthyFlag(kv.get('tls'));
      applyCommonTlsExtras(kv, outboundConfig);
      break;
    }

    case 'ss': {
      const cipher = kv.get('encrypt-method') ?? kv.get('cipher') ?? positional[0];
      const password = kv.get('password') ?? positional[1];
      if (!cipher || !password) {
        ctx.warnings.push(
          `Incomplete Shadowsocks parameters (encrypt-method/password) on Surge node "${name}"; skipped.`,
        );
        return null;
      }
      outboundConfig.cipher = cipher;
      outboundConfig.password = password;
      outboundConfig.udp = parseBooleanWithDefault(
        kv.get('udp-relay') ?? kv.get('udp'),
        true,
      );
      const obfs = kv.get('obfs')?.trim().toLowerCase();
      if (obfs === 'http' || obfs === 'tls') {
        const pluginOpts: Record<string, unknown> = { mode: obfs };
        const obfsHost = kv.get('obfs-host');
        const obfsUri = kv.get('obfs-uri');
        if (obfsHost) pluginOpts.host = obfsHost;
        if (obfsUri) pluginOpts.path = obfsUri;
        outboundConfig.plugin = 'obfs';
        outboundConfig['plugin-opts'] = pluginOpts;
      }
      tls = false;
      break;
    }

    case 'trojan': {
      const password = kv.get('password') ?? positional[0];
      if (!password) {
        ctx.warnings.push(`Missing password on Surge trojan node "${name}"; skipped.`);
        return null;
      }
      outboundConfig.password = password;
      outboundConfig.udp = parseBooleanWithDefault(
        kv.get('udp-relay') ?? kv.get('udp'),
        true,
      );
      tls = parseBooleanWithDefault(kv.get('tls'), true);
      transport = parseSurgeTransport(kv, protocol, outboundConfig);
      applyCommonTlsExtras(kv, outboundConfig);
      break;
    }

    case 'vmess': {
      const uuid = kv.get('username') ?? kv.get('uuid') ?? positional[0];
      if (!uuid) {
        ctx.warnings.push(`Missing UUID/username on Surge vmess node "${name}"; skipped.`);
        return null;
      }
      const cipher = kv.get('encrypt-method') ?? kv.get('cipher') ?? 'auto';
      const alterIdRaw = kv.get('alterid') ?? kv.get('alter-id');
      const alterId = alterIdRaw ? Number.parseInt(alterIdRaw, 10) || 0 : 0;
      outboundConfig.uuid = uuid;
      outboundConfig.alterId = alterId;
      outboundConfig.cipher = cipher;
      outboundConfig.udp = parseBooleanWithDefault(
        kv.get('udp-relay') ?? kv.get('udp'),
        true,
      );
      tls = parseTruthyFlag(kv.get('tls'));
      transport = parseSurgeTransport(kv, protocol, outboundConfig);
      applyCommonTlsExtras(kv, outboundConfig);
      break;
    }

    case 'vless': {
      const uuid = kv.get('username') ?? kv.get('uuid') ?? positional[0];
      if (!uuid) {
        ctx.warnings.push(`Missing UUID/username on Surge vless node "${name}"; skipped.`);
        return null;
      }
      outboundConfig.uuid = uuid;
      outboundConfig.udp = parseBooleanWithDefault(
        kv.get('udp-relay') ?? kv.get('udp'),
        true,
      );

      const flow = kv.get('flow');
      if (flow) outboundConfig.flow = flow;

      const realityPublicKey =
        kv.get('reality-public-key') ?? kv.get('public-key') ?? kv.get('pbk');
      const realityShortId =
        kv.get('reality-short-id') ?? kv.get('short-id') ?? kv.get('sid');
      if (realityPublicKey) {
        outboundConfig['reality-opts'] = {
          'public-key': realityPublicKey,
          ...(realityShortId ? { 'short-id': realityShortId } : {}),
        };
      }

      tls = parseTruthyFlag(kv.get('tls')) || Boolean(realityPublicKey);
      transport = parseSurgeTransport(kv, protocol, outboundConfig);
      applyCommonTlsExtras(kv, outboundConfig);
      break;
    }

    case 'hysteria2': {
      const password = kv.get('password') ?? kv.get('auth') ?? positional[0];
      if (!password) {
        ctx.warnings.push(`Missing password on Surge hysteria2 node "${name}"; skipped.`);
        return null;
      }
      outboundConfig.password = password;
      const obfs = kv.get('obfs');
      const obfsPassword = kv.get('obfs-password');
      if (obfs && obfs.toLowerCase() !== 'none') {
        outboundConfig.obfs = obfs;
        if (obfsPassword) outboundConfig['obfs-password'] = obfsPassword;
      }
      const portHopping = kv.get('port-hopping') ?? kv.get('ports');
      if (portHopping) outboundConfig.ports = portHopping;
      const hopIntervalRaw = kv.get('port-hopping-interval') ?? kv.get('hop-interval');
      if (hopIntervalRaw) {
        const parsedInt = Number.parseInt(hopIntervalRaw, 10);
        outboundConfig['hop-interval'] = Number.isFinite(parsedInt) ? parsedInt : hopIntervalRaw;
      }
      const down = kv.get('download-bandwidth') ?? kv.get('down');
      if (down) outboundConfig.down = down;
      const up = kv.get('upload-bandwidth') ?? kv.get('up');
      if (up) outboundConfig.up = up;
      tls = true;
      transport = 'udp';
      applyCommonTlsExtras(kv, outboundConfig);
      break;
    }

    case 'tuic': {
      const uuid = kv.get('uuid') ?? kv.get('username');
      const password = kv.get('password');
      const token = kv.get('token');
      if (!uuid && !token) {
        ctx.warnings.push(
          `Missing UUID/token credentials on Surge tuic node "${name}"; skipped.`,
        );
        return null;
      }
      if (uuid) {
        outboundConfig.uuid = uuid;
        outboundConfig.password = password ?? '';
      }
      if (token) {
        outboundConfig.token = token;
      }
      outboundConfig['congestion-controller'] =
        kv.get('congestion-controller') ?? kv.get('congestion-control') ?? 'bbr';
      const udpRelayMode = kv.get('udp-relay-mode');
      if (udpRelayMode) outboundConfig['udp-relay-mode'] = udpRelayMode;
      if (kv.has('reduce-rtt')) {
        outboundConfig['reduce-rtt'] = parseTruthyFlag(kv.get('reduce-rtt'));
      }
      if (kv.has('disable-sni')) {
        outboundConfig['disable-sni'] = parseTruthyFlag(kv.get('disable-sni'));
      }
      tls = true;
      transport = 'udp';
      applyCommonTlsExtras(kv, outboundConfig);
      break;
    }

    case 'ssh': {
      const username = kv.get('username') ?? positional[0];
      const password = kv.get('password') ?? positional[1];
      if (username) outboundConfig.username = username;
      if (password) outboundConfig.password = password;
      const privateKey = kv.get('private-key');
      if (privateKey) {
        if (isValidInlinePemPrivateKey(privateKey)) {
          outboundConfig['private-key'] = privateKey.trim();
        } else {
          ctx.warnings.push(
            `Skipped unsafe non-PEM "private-key" on Surge node "${name}"; only inline PEM private keys are allowed.`,
          );
        }
      }
      const passphrase = kv.get('private-key-passphrase');
      if (passphrase) outboundConfig['private-key-passphrase'] = passphrase;
      const serverFp = kv.get('server-fingerprint') ?? kv.get('host-key');
      if (serverFp) {
        outboundConfig['host-key'] = serverFp
          .split(/[|,]/)
          .map((item) => item.trim())
          .filter(Boolean);
      }
      tls = false;
      transport = 'tcp';
      break;
    }

    default:
      ctx.warnings.push(`Unsupported Surge protocol "${rawProtocol}" on node "${name}".`);
      return null;
  }

  const node = ProxyNodeSchema.parse({
    id: buildDeterministicNodeId(sourceId, index, protocol, server, port, name),
    name,
    sourceId,
    protocol,
    server,
    port,
    tls,
    ...(sni ? { sni } : {}),
    skipCertVerify,
    transport,
    outboundConfig,
    dedupKey: buildAutoProxyDedupKey({
      protocol,
      tls,
      server,
      port,
      sni,
      outboundConfig,
    }),
    secretRefId: null,
    latencyMs: null,
    lastError: null,
  });

  return { node, underlyingProxy };
}

function parseSurgeTextRecursive(
  content: string,
  sourceId: string,
  ctx: IncludeContext,
  inheritedSection: string | null,
  depth: number,
  currentDir: string | null,
): void {
  const lines = content.replace(/^\uFEFF/, '').split(/\r?\n/);
  let currentSection = inheritedSection;

  for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
    const rawLine = lines[lineIndex]!;
    const lineNumber = lineIndex + 1;
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    // Handle #!include directives anywhere in the document
    const includeMatch = /^#!include\s+(.+)$/i.exec(trimmed);
    if (includeMatch?.[1]) {
      const targets = parseIncludeTargets(includeMatch[1]);
      for (const target of targets) {
        const included = resolveAndReadInclude(target, ctx, depth, currentDir);
        if (!included) continue;
        ctx.visitedFiles.add(included.realPath);
        parseSurgeTextRecursive(
          included.content,
          sourceId,
          ctx,
          currentSection,
          depth + 1,
          path.dirname(included.realPath),
        );
      }
      continue;
    }

    // Ignore comments (including #!MANAGED-CONFIG)
    if (trimmed.startsWith('#') || trimmed.startsWith(';') || trimmed.startsWith('//')) {
      continue;
    }

    // Section headers like [General], [Proxy], [Proxy Group], [Rule], etc.
    const sectionMatch = /^\[([^\]]+)\](?:\s*(?:#|;|\/\/).*)?$/.exec(trimmed);
    if (sectionMatch?.[1]) {
      currentSection = sectionMatch[1].trim().toLowerCase();
      continue;
    }

    if (currentSection !== 'proxy') {
      continue;
    }

    const parsedEntry = parseSurgeProxyLine(trimmed, lineNumber, sourceId, ctx);
    if (parsedEntry) {
      ctx.entries.push(parsedEntry);
    }
  }
}

export function isSurgeConfig(content: string): boolean {
  const stripped = content.replace(/^\uFEFF/, '').trim();
  if (!stripped) return false;

  // Guard against Clash YAML documents containing top-level proxies:/payload: mappings
  if (/^\s*(?:proxies|payload)\s*:/m.test(stripped)) {
    return false;
  }

  if (/^\s*\[Proxy\]\s*(?:(?:#|;|\/\/).*)?$/im.test(stripped)) {
    return true;
  }

  if (/^\s*#!MANAGED-CONFIG\b/im.test(stripped)) {
    return true;
  }

  const hasSurgeSection =
    /^\s*\[(?:General|Proxy Group|Rule)\]\s*(?:(?:#|;|\/\/).*)?$/im.test(stripped);
  if (
    hasSurgeSection &&
    (/^\s*#!include\s+/im.test(stripped) ||
      /^\s*\[(?:Proxy Group|Rule|MITM|Host)\]\s*(?:(?:#|;|\/\/).*)?$/im.test(stripped))
  ) {
    return true;
  }

  return false;
}

export function parseSurgeConfig(input: ParseSurgeConfigInput): ParseSurgeConfigResult {
  let realBaseDir: string | null = null;
  let baseDirError: string | null = null;

  if (input.baseDir !== undefined) {
    try {
      const resolved = fs.realpathSync(input.baseDir);
      const stat = fs.statSync(resolved);
      if (stat.isDirectory()) {
        realBaseDir = resolved;
      } else {
        baseDirError = 'provided baseDir is not a directory';
      }
    } catch {
      baseDirError = 'provided baseDir does not exist or is unreadable';
    }
  }

  const visitedFiles = new Set<string>();
  let initialCurrentDir: string | null = realBaseDir;
  if (input.entryFilePath !== undefined && input.entryFilePath.trim().length > 0) {
    let resolvedEntry: string;
    try {
      resolvedEntry = fs.realpathSync(input.entryFilePath);
    } catch {
      resolvedEntry = path.resolve(input.entryFilePath);
    }
    visitedFiles.add(resolvedEntry);
    if (realBaseDir !== null) {
      const entryDir = path.dirname(resolvedEntry);
      const rel = path.relative(realBaseDir, entryDir);
      if (rel === '' || !isRelativePathEscaping(rel)) {
        initialCurrentDir = entryDir;
      }
    }
  }

  const ctx: IncludeContext = {
    realBaseDir,
    baseDirError,
    visitedFiles,
    totalIncludedBytes: 0,
    nodeCounter: 0,
    entries: [],
    warnings: [],
  };

  parseSurgeTextRecursive(input.content, input.sourceId, ctx, null, 0, initialCurrentDir);

  const nodes: ProxyNode[] = ctx.entries.map((entry) => entry.node);
  const nodeByName = new Map<string, ProxyNode>();
  const underlyingByNodeId = new Map<string, string>();

  for (const entry of ctx.entries) {
    nodeByName.set(entry.node.name, entry.node);
    if (entry.underlyingProxy) {
      underlyingByNodeId.set(entry.node.id, entry.underlyingProxy);
    }
  }

  const chains: ProxyChain[] = [];
  const seenChainIds = new Set<string>();

  for (const entry of ctx.entries) {
    if (!entry.underlyingProxy) continue;

    const hopNodes: ProxyNode[] = [entry.node];
    const visitedIds = new Set<string>([entry.node.id]);
    let currentUnderlyingName: string | undefined = entry.underlyingProxy;
    let invalid = false;

    while (currentUnderlyingName) {
      const targetNode = nodeByName.get(currentUnderlyingName);
      if (!targetNode) {
        ctx.warnings.push(
          `Proxy "${entry.node.name}" references unknown underlying-proxy "${currentUnderlyingName}"; skipped chain synthesis.`,
        );
        invalid = true;
        break;
      }
      if (visitedIds.has(targetNode.id)) {
        ctx.warnings.push(
          `Detected underlying-proxy cycle involving "${entry.node.name}" and "${targetNode.name}"; skipped chain synthesis.`,
        );
        invalid = true;
        break;
      }
      visitedIds.add(targetNode.id);
      // underlying proxy is dialed first (entry hop), so prepend it
      hopNodes.unshift(targetNode);
      currentUnderlyingName = underlyingByNodeId.get(targetNode.id);
    }

    if (invalid || hopNodes.length < 2) {
      continue;
    }

    if (hopNodes.length > 5) {
      ctx.warnings.push(
        `Underlying-proxy chain for "${entry.node.name}" has ${hopNodes.length} hops (maximum supported is 5); skipped.`,
      );
      continue;
    }

    const hopNodeIds = hopNodes.map((n) => n.id);
    const chainId = buildDeterministicChainId(input.sourceId, hopNodeIds);
    if (seenChainIds.has(chainId)) {
      continue;
    }
    seenChainIds.add(chainId);

    const chainName = `${entry.node.name} (via ${entry.underlyingProxy})`;
    chains.push(
      ProxyChainSchema.parse({
        id: chainId,
        name: chainName,
        hopNodeIds,
      }),
    );
  }

  return {
    nodes,
    chains,
    warnings: ctx.warnings,
  };
}
