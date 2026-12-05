import { isSelfReferentialProxyLoopback } from './network-guard.js';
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

export const MAX_AUTO_PROXY_LINES = 500;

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
const VALID_IPV6_RE = /^[0-9a-fA-F:.]+$/;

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

function isValidProxyHost(rawHost: string): boolean {
  const host = rawHost.trim();
  if (!host || host.length > 255 || hasControlChars(host) || /\s/.test(host)) {
    return false;
  }
  if (host.includes(':')) {
    // Bare IPv6 address (brackets already stripped)
    return VALID_IPV6_RE.test(host) && host.includes(':');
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

export function buildAutoProxyDedupKey(params: {
  protocol: ProxyProtocol;
  tls?: boolean;
  server: string;
  port: number;
  username?: string;
}): string {
  const normalizedHost = params.server.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return `${params.protocol}|${params.tls ? 'tls' : 'plain'}|${normalizedHost}|${params.port}|${params.username ?? ''}`;
}

function extractTrailingRemarkAndRefreshUrl(raw: string): {
  core: string;
  remark?: string;
  refreshUrl?: string;
} {
  let working = raw.trim();
  let remark: string | undefined;
  let refreshUrl: string | undefined;

  // 1. Extract trailing `{remark}` (e.g. `198.51.100.1:8000:u:p{US-Note}`)
  const braceMatch = /\{([^{}]{1,120})\}$/.exec(working);
  if (braceMatch) {
    const candidate = braceMatch[1]!.trim();
    if (candidate && !hasControlChars(candidate)) {
      remark = candidate;
    }
    working = working.slice(0, braceMatch.index).trim();
  }

  // 2. Extract trailing `[refreshUrl]` ONLY if it starts with http:// or https://
  //    (so IPv6 `[2001:db8::1]:8000` is never confused with a refresh URL)
  const refreshMatch = /\[(https?:\/\/[^[\]\s]{4,512})\]$/i.exec(working);
  if (refreshMatch) {
    const candidate = refreshMatch[1]!.trim();
    if (candidate && !hasControlChars(candidate)) {
      refreshUrl = candidate;
    }
    working = working.slice(0, refreshMatch.index).trim();
  }

  // 3. Re-check `{remark}` in case `[refreshUrl]` came after `{remark}`
  if (!remark) {
    const secondBrace = /\{([^{}]{1,120})\}$/.exec(working);
    if (secondBrace) {
      const candidate = secondBrace[1]!.trim();
      if (candidate && !hasControlChars(candidate)) {
        remark = candidate;
      }
      working = working.slice(0, secondBrace.index).trim();
    }
  }

  // 4. Extract standard URI `#fragment` remark if no `{remark}` was present
  const hashIdx = working.indexOf('#');
  if (hashIdx >= 0) {
    const fragment = working.slice(hashIdx + 1).trim();
    working = working.slice(0, hashIdx).trim();
    if (!remark && fragment) {
      try {
        const decoded = decodeURIComponent(fragment).trim();
        if (decoded && !hasControlChars(decoded)) {
          remark = decoded.slice(0, 120);
        }
      } catch {
        if (!hasControlChars(fragment)) {
          remark = fragment.slice(0, 120);
        }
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

function parseAdvancedUriPreview(
  scheme: string,
  protocol: ProxyProtocol,
  rawLine: string,
  lineNumber: number,
  remark?: string,
): ParsedAutoProxyLine {
  // Handle vmess://<base64-json> best-effort preview while keeping normalizedUri verbatim
  const afterScheme = rawLine.slice(`${scheme}://`.length).split('#')[0] ?? '';
  if (protocol === 'vmess' && !afterScheme.includes('@') && !afterScheme.includes(':')) {
    return {
      lineNumber,
      rawLine,
      status: 'valid',
      protocol,
      tls: false,
      server: 'vmess-encoded',
      port: 443,
      remark: remark ?? 'VMess Node',
      normalizedUri: rawLine.trim(),
      dedupKey: `vmess|raw|${afterScheme.trim()}`,
    };
  }

  const beforeQuery = afterScheme.split('?')[0] ?? '';
  const atIdx = beforeQuery.lastIndexOf('@');
  const hostPortRaw = (atIdx >= 0 ? beforeQuery.slice(atIdx + 1) : beforeQuery).replace(/\/.*$/, '');
  const parsedHp = parseHostPortSegment(hostPortRaw);
  if (!parsedHp) {
    return {
      lineNumber,
      rawLine,
      status: 'valid',
      protocol,
      tls: protocol === 'vless' || protocol === 'trojan' || protocol === 'hysteria2' || protocol === 'tuic',
      server: hostPortRaw || scheme,
      port: 443,
      remark: remark ?? `${protocol.toUpperCase()} Node`,
      normalizedUri: rawLine.trim(),
      dedupKey: `${protocol}|raw|${rawLine.trim()}`,
    };
  }

  if (isSelfReferentialProxyLoopback(parsedHp.server, parsedHp.port)) {
    return {
      lineNumber,
      rawLine,
      status: 'invalid',
      reason: `拒绝指向本机回环保留端口 (${parsedHp.server}:${parsedHp.port})`,
    };
  }

  const tls =
    protocol === 'trojan' ||
    protocol === 'hysteria2' ||
    protocol === 'tuic' ||
    /security=(?:tls|reality)/i.test(afterScheme);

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
    }),
  };
}

/**
 * Automatically recognizes a single proxy line across standard URIs (`socks5://`, `http://`,
 * `https://`, `ssh://`, `vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`,
 * `anytls://`) as well as plain formats (`ip:port`, `ip:port:user:pass`, `user:pass@ip:port`,
 * `[ipv6]:port:user:pass`, optional `{remark}` and `[refreshUrl]`).
 */
export function parseAutoProxyLine(
  rawInputLine: string,
  defaultProtocol: DefaultProxyProtocol = 'socks5',
  lineNumber = 1,
): ParsedAutoProxyLine {
  const rawLine = rawInputLine.trim();
  if (!rawLine) {
    return { lineNumber, rawLine, status: 'invalid', reason: '空行' };
  }
  if (hasControlChars(rawLine)) {
    return { lineNumber, rawLine, status: 'invalid', reason: '包含非法控制字符' };
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(rawLine);
  if (schemeMatch) {
    const schemeLower = schemeMatch[1]!.toLowerCase();
    const advancedProto = ADVANCED_SCHEME_MAP[schemeLower];
    if (advancedProto) {
      const { remark } = extractTrailingRemarkAndRefreshUrl(rawLine);
      return parseAdvancedUriPreview(schemeLower, advancedProto, rawLine, lineNumber, remark);
    }

    const simpleProto = SIMPLE_SCHEME_MAP[schemeLower];
    if (!simpleProto) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: `不支持的代理协议 "${schemeLower}://"`,
      };
    }

    const { core, remark, refreshUrl } = extractTrailingRemarkAndRefreshUrl(rawLine);
    const remainder = core.slice(schemeMatch[0].length);
    const atIdx = remainder.lastIndexOf('@');

    let username: string | undefined;
    let password: string | undefined;
    let hostPortSegment: string;

    if (atIdx >= 0) {
      const credsPart = remainder.slice(0, atIdx);
      hostPortSegment = remainder.slice(atIdx + 1).replace(/\/+$/, '');
      const colonIdx = credsPart.indexOf(':');
      if (colonIdx >= 0) {
        try {
          username = decodeURIComponent(credsPart.slice(0, colonIdx));
          password = decodeURIComponent(credsPart.slice(colonIdx + 1));
        } catch {
          username = credsPart.slice(0, colonIdx);
          password = credsPart.slice(colonIdx + 1);
        }
      } else if (credsPart) {
        try {
          username = decodeURIComponent(credsPart);
        } catch {
          username = credsPart;
        }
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
      };
    }

    const parsedHp = parseHostPortSegment(hostPortSegment);
    if (!parsedHp) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: '无法识别主机地址或端口（端口须为 1–65535）',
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
      };
    }

    if (isSelfReferentialProxyLoopback(parsedHp.server, parsedHp.port)) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: `拒绝指向本机回环保留端口 (${parsedHp.server}:${parsedHp.port})`,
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
      }),
    };
  }

  // Scheme-less line: ip:port, ip:port:user:pass, user:pass@ip:port, [ipv6]:port:user:pass
  const { core, remark, refreshUrl } = extractTrailingRemarkAndRefreshUrl(rawLine);
  const fallback = resolveDefaultScheme(defaultProtocol);

  let username: string | undefined;
  let password: string | undefined;
  let server: string;
  let port: number;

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
    const parsedHp = parseHostPortSegment(core);
    if (!parsedHp) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: '格式无法识别（支持 ip:port、ip:port:账号:密码、协议://账号:密码@主机:端口）',
      };
    }
    if (parsedHp.trailingParts.length === 1) {
      return {
        lineNumber,
        rawLine,
        status: 'invalid',
        reason: '缺少代理密码（标准格式为 主机:端口:账号:密码）',
      };
    }
    if (parsedHp.trailingParts.length >= 2) {
      username = parsedHp.trailingParts[0]!;
      password = parsedHp.trailingParts.slice(1).join(':');
    }
    server = parsedHp.server;
    port = parsedHp.port;
  }

  if (isSelfReferentialProxyLoopback(server, port)) {
    return {
      lineNumber,
      rawLine,
      status: 'invalid',
      reason: `拒绝指向本机回环保留端口 (${server}:${port})`,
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
  const maxLines = Math.max(1, Math.min(options?.maxLines ?? MAX_AUTO_PROXY_LINES, MAX_AUTO_PROXY_LINES));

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
