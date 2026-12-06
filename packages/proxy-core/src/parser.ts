import { createHash, randomUUID } from 'node:crypto';
import YAML from 'yaml';
import {
  AddManualProxyInputSchema,
  ProxyNodeSchema,
  buildAutoProxyDedupKey,
  isSelfReferentialProxyLoopback,
  parseAutoProxyLine,
  type AddManualProxyInput,
  type DefaultProxyProtocol,
  type ParsedAutoProxyLine,
  type ProxyChain,
  type ProxyNode,
  type ProxyProtocol,
  type ProxyTransport,
} from '@claudedeck/shared';
import { isSurgeConfig, parseSurgeConfig } from './surge-parser.js';

export interface ParseProxyResult {
  nodes: ProxyNode[];
  chains?: ProxyChain[];
  warnings: string[];
}

const SUPPORTED_PROTOCOLS = new Set<ProxyProtocol>([
  'vless',
  'vmess',
  'trojan',
  'ss',
  'hysteria2',
  'tuic',
  'anytls',
  'socks5',
  'http',
  'ssh',
]);

const PROTOCOL_ALIASES: Readonly<Record<string, ProxyProtocol>> = {
  vless: 'vless',
  vmess: 'vmess',
  trojan: 'trojan',
  ss: 'ss',
  shadowsocks: 'ss',
  hysteria2: 'hysteria2',
  hy2: 'hysteria2',
  tuic: 'tuic',
  anytls: 'anytls',
  socks5: 'socks5',
  socks5h: 'socks5',
  socks: 'socks5',
  http: 'http',
  https: 'http',
  ssh: 'ssh',
};

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function decodeBase64Flexible(input: string): string | null {
  const cleaned = input.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!cleaned || !/^[A-Za-z0-9+/]+=*$/.test(cleaned)) {
    return null;
  }
  const padLen = (4 - (cleaned.length % 4)) % 4;
  if (padLen === 3) {
    return null;
  }
  const padded = cleaned + '='.repeat(padLen);
  try {
    const buf = Buffer.from(padded, 'base64');
    if (buf.length === 0) return null;
    const text = buf.toString('utf8');
    if (text.includes('\uFFFD')) return null;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code < 32 && code !== 9 && code !== 10 && code !== 13) {
        return null;
      }
    }
    return text;
  } catch {
    return null;
  }
}

function isSelfReferentialLoopback(server: string, port: number): boolean {
  return isSelfReferentialProxyLoopback(server, port);
}

const INLINE_PEM_CERTIFICATE_RE =
  /^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----\s*$/;

const INLINE_PEM_PRIVATE_KEY_RE =
  /^-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]+-----END [A-Z0-9 ]+PRIVATE KEY-----\s*$/;

function isValidInlinePemCertificate(val: unknown): val is string {
  return (
    typeof val === 'string' &&
    !val.includes('\0') &&
    INLINE_PEM_CERTIFICATE_RE.test(val.trim())
  );
}

function isValidInlinePemPrivateKey(val: unknown): val is string {
  return (
    typeof val === 'string' &&
    !val.includes('\0') &&
    INLINE_PEM_PRIVATE_KEY_RE.test(val.trim())
  );
}

const SAFE_MIHOMO_OUTBOUND_KEYS = new Set<string>([
  'uuid',
  'password',
  'username',
  'cipher',
  'alterId',
  'udp',
  'servername',
  'sni',
  'fingerprint',
  'client-fingerprint',
  'alpn',
  'network',
  'flow',
  'packet-encoding',
  'xudp',
  'udp-over-tcp',
  'udp-over-tcp-version',
  'global-padding',
  'authenticated-length',
  'reality-opts',
  'ws-opts',
  'grpc-opts',
  'h2-opts',
  'http-opts',
  'ech-opts',
  'smux',
  'plugin',
  'plugin-opts',
  'ports',
  'hop-interval',
  'up',
  'down',
  'obfs',
  'obfs-password',
  'ca-str',
  'token',
  'ip',
  'heartbeat-interval',
  'reduce-rtt',
  'request-timeout',
  'udp-relay-mode',
  'congestion-controller',
  'max-udp-relay-packet-size',
  'fast-open',
  'disable-sni',
  'max-open-streams',
  'idle-session-check-interval',
  'idle-session-timeout',
  'min-idle-session',
  'headers',
  'private-key',
  'private-key-passphrase',
  'host-key',
  'host-key-algorithms',
]);

function parseProxyNodeWithDedupKey(rawNode: {
  id: string;
  name: string;
  sourceId: string;
  protocol: ProxyProtocol;
  server: string;
  port: number;
  tls: boolean;
  sni?: string;
  skipCertVerify: boolean;
  transport: ProxyTransport;
  outboundConfig: Record<string, unknown>;
  secretRefId: string | null;
  latencyMs: number | null;
  lastError: string | null;
}): ProxyNode {
  return ProxyNodeSchema.parse({
    ...rawNode,
    dedupKey: buildAutoProxyDedupKey({
      protocol: rawNode.protocol,
      tls: rawNode.tls,
      server: rawNode.server,
      port: rawNode.port,
      sni: rawNode.sni,
      outboundConfig: rawNode.outboundConfig,
    }),
  });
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

type ResolvedTransportSpec =
  | { kind: 'ok'; transport: ProxyTransport; httpUpgrade: boolean }
  | { kind: 'unsupported'; rawNetwork: string };

function resolveTransportSpec(raw: unknown, protocol: ProxyProtocol): ResolvedTransportSpec {
  const net = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (net === 'xhttp' || net === 'splithttp' || net === 'split-http') {
    return { kind: 'unsupported', rawNetwork: net };
  }
  if (net === 'httpupgrade' || net === 'http-upgrade') {
    return { kind: 'ok', transport: 'ws', httpUpgrade: true };
  }
  switch (net) {
    case 'ws':
    case 'websocket':
      return { kind: 'ok', transport: 'ws', httpUpgrade: false };
    case 'grpc':
      return { kind: 'ok', transport: 'grpc', httpUpgrade: false };
    case 'h2':
    case 'http':
      return { kind: 'ok', transport: 'h2', httpUpgrade: false };
    case 'udp':
    case 'quic':
      return { kind: 'ok', transport: 'udp', httpUpgrade: false };
    case 'tcp':
      return { kind: 'ok', transport: 'tcp', httpUpgrade: false };
    default:
      return {
        kind: 'ok',
        transport: protocol === 'hysteria2' || protocol === 'tuic' ? 'udp' : 'tcp',
        httpUpgrade: false,
      };
  }
}

function parseTruthyFlag(val: unknown): boolean {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val === 1;
  if (typeof val === 'string') {
    const lower = val.trim().toLowerCase();
    return lower === '1' || lower === 'true' || lower === 'tls' || lower === 'yes';
  }
  return false;
}

interface SplitUriParts {
  scheme: string;
  userInfo: string | null;
  host: string;
  port: number;
  extraPortSpec?: string;
  params: URLSearchParams;
  fragment: string;
}

function normalizePortHoppingSpec(
  rawSpec: string,
): { firstPort: number; normalizedSpec: string } | null {
  const segments = rawSpec.split(',');
  const normalizedSegments: string[] = [];
  let firstPort: number | null = null;

  for (const seg of segments) {
    const trimmedSeg = seg.trim();
    if (!trimmedSeg) return null;
    const rangeMatch = /^(\d{1,5})[-:](\d{1,5})$/.exec(trimmedSeg);
    if (rangeMatch?.[1] && rangeMatch[2]) {
      const startPort = parseValidPortNumber(rangeMatch[1]);
      const endPort = parseValidPortNumber(rangeMatch[2]);
      if (startPort === null || endPort === null || startPort > endPort) {
        return null;
      }
      if (firstPort === null) firstPort = startPort;
      normalizedSegments.push(`${startPort}-${endPort}`);
      continue;
    }
    const segPort = parseValidPortNumber(trimmedSeg);
    if (segPort === null) return null;
    if (firstPort === null) firstPort = segPort;
    normalizedSegments.push(String(segPort));
  }

  if (firstPort === null || normalizedSegments.length === 0) return null;
  return { firstPort, normalizedSpec: normalizedSegments.join(',') };
}

function normalizeRealitySpiderX(
  rawSpx: string | null | undefined,
  nodeName: string,
  warnings: string[],
): string | undefined {
  if (rawSpx === null || rawSpx === undefined) return undefined;
  const trimmed = rawSpx.trim();
  if (!trimmed) return undefined;
  if (!/^\/[\x21-\x7e]{0,511}$/.test(trimmed)) {
    warnings.push(
      `Ignored invalid Reality spider-x (spx) path on "${nodeName}"; expected printable "/" path.`,
    );
    return undefined;
  }
  return trimmed;
}

function normalizeHy2Bandwidth(rawBw: string | null | undefined): string | null {
  if (!rawBw) return null;
  const trimmed = rawBw.trim();
  if (!trimmed) return null;
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const val = Number.parseFloat(trimmed);
    return val > 0 ? `${trimmed} Mbps` : null;
  }
  if (/^\d+(?:\.\d+)?\s*[kmgt]?bps$/i.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function parseValidPortNumber(raw: string): number | null {
  if (!/^\d{1,5}$/.test(raw)) return null;
  const port = Number.parseInt(raw, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

function splitHostAndPort(
  hostPortRaw: string,
  options?: { allowPortHopping?: boolean },
): {
  host: string;
  port: number;
  extraPortSpec?: string;
} | null {
  const trimmed = hostPortRaw.replace(/\/+$/, '').trim();
  if (!trimmed) return null;

  let host = '';
  let portPart = '';

  if (trimmed.startsWith('[')) {
    const closeBracket = trimmed.indexOf(']');
    if (closeBracket === -1) return null;
    host = trimmed.slice(1, closeBracket);
    const rest = trimmed.slice(closeBracket + 1);
    if (!rest.startsWith(':')) return null;
    portPart = rest.slice(1);
  } else {
    const colonIdx = trimmed.lastIndexOf(':');
    if (colonIdx === -1) return null;
    host = trimmed.slice(0, colonIdx);
    portPart = trimmed.slice(colonIdx + 1);
  }

  if (!host || !portPart) return null;

  const singlePort = parseValidPortNumber(portPart);
  if (singlePort !== null) {
    return { host, port: singlePort };
  }

  if (!options?.allowPortHopping) {
    return null;
  }

  // Strictly validate hysteria2 port hopping syntax like 443,8443 or 20000-30000
  const segments = portPart.split(',');
  let firstPort: number | null = null;
  for (const seg of segments) {
    if (!seg) return null;
    const rangeMatch = /^(\d{1,5})-(\d{1,5})$/.exec(seg);
    if (rangeMatch?.[1] && rangeMatch[2]) {
      const startPort = parseValidPortNumber(rangeMatch[1]);
      const endPort = parseValidPortNumber(rangeMatch[2]);
      if (startPort === null || endPort === null || startPort > endPort) {
        return null;
      }
      if (firstPort === null) firstPort = startPort;
      continue;
    }
    const segPort = parseValidPortNumber(seg);
    if (segPort === null) return null;
    if (firstPort === null) firstPort = segPort;
  }

  if (firstPort === null) return null;
  return { host, port: firstPort, extraPortSpec: portPart };
}

function splitProxyUri(rawUri: string): SplitUriParts | null {
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/.exec(rawUri.trim());
  if (!schemeMatch?.[1] || schemeMatch[2] === undefined) {
    return null;
  }
  const scheme = schemeMatch[1].toLowerCase();
  let remainder = schemeMatch[2];

  let fragment = '';
  const hashIdx = remainder.indexOf('#');
  if (hashIdx !== -1) {
    fragment = safeDecodeURIComponent(remainder.slice(hashIdx + 1).trim());
    remainder = remainder.slice(0, hashIdx);
  }

  const allowPortHopping = scheme === 'hysteria2' || scheme === 'hy2';

  // Split around '@' in the authority section BEFORE splitting '?query' so credentials
  // containing '?' or '/' before '@' (e.g. `socks5://user:pa?ss@198.51.100.1:1080?tls=1`)
  // are preserved intact, while '@' inside a trailing path or query is ignored.
  let queryStr = '';
  let userInfo: string | null = null;
  let hp: { host: string; port: number; extraPortSpec?: string } | null = null;
  let searchEnd = remainder.length;
  while (searchEnd > 0) {
    const atIdx = remainder.lastIndexOf('@', searchEnd - 1);
    if (atIdx === -1) break;
    const afterAt = remainder.slice(atIdx + 1);
    const qIdxInAfter = afterAt.indexOf('?');
    const pathSlashIdx = afterAt.indexOf('/');
    let hostEnd = afterAt.length;
    if (qIdxInAfter !== -1 && qIdxInAfter < hostEnd) hostEnd = qIdxInAfter;
    if (pathSlashIdx !== -1 && pathSlashIdx < hostEnd) hostEnd = pathSlashIdx;
    const candidateHostPort = afterAt.slice(0, hostEnd);
    const parsedHp = splitHostAndPort(candidateHostPort, { allowPortHopping });
    if (parsedHp !== null) {
      userInfo = remainder.slice(0, atIdx);
      hp = parsedHp;
      queryStr = qIdxInAfter !== -1 ? afterAt.slice(qIdxInAfter + 1) : '';
      break;
    }
    searchEnd = atIdx;
  }

  if (!hp) {
    const qIdx = remainder.indexOf('?');
    const beforeQuery = qIdx !== -1 ? remainder.slice(0, qIdx) : remainder;
    queryStr = qIdx !== -1 ? remainder.slice(qIdx + 1) : '';
    const slashIdx = beforeQuery.indexOf('/');
    const authority = slashIdx !== -1 ? beforeQuery.slice(0, slashIdx) : beforeQuery;
    const atIdx = authority.lastIndexOf('@');
    userInfo = atIdx !== -1 ? authority.slice(0, atIdx) : null;
    const hostPortPart = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
    hp = splitHostAndPort(hostPortPart, { allowPortHopping });
  }

  if (!hp) return null;

  return {
    scheme,
    userInfo,
    host: hp.host,
    port: hp.port,
    extraPortSpec: hp.extraPortSpec,
    params: new URLSearchParams(queryStr),
    fragment,
  };
}

function applyTransportOptsFromQuery(
  transport: ProxyTransport,
  params: URLSearchParams,
  outboundConfig: Record<string, unknown>,
  options?: { httpUpgrade?: boolean },
): void {
  const pathParam = params.get('path');
  const hostParam = params.get('host') ?? params.get('obfsParam');
  const serviceName = params.get('serviceName') ?? params.get('grpc-service-name');

  if (transport === 'ws') {
    outboundConfig.network = 'ws';
    const wsOpts: Record<string, unknown> = {
      path: pathParam || '/',
    };
    if (hostParam) {
      wsOpts.headers = { Host: hostParam };
    }
    if (options?.httpUpgrade) {
      wsOpts['v2ray-http-upgrade'] = true;
    }
    outboundConfig['ws-opts'] = wsOpts;
  } else if (transport === 'grpc') {
    outboundConfig.network = 'grpc';
    outboundConfig['grpc-opts'] = {
      'grpc-service-name': serviceName || pathParam || '',
    };
  } else if (transport === 'h2') {
    outboundConfig.network = 'h2';
    const h2Opts: Record<string, unknown> = {
      path: pathParam || '/',
    };
    if (hostParam) {
      h2Opts.host = hostParam.split(',').map((h) => h.trim()).filter(Boolean);
    }
    outboundConfig['h2-opts'] = h2Opts;
  }
}

function parseVmessUri(
  rawUri: string,
  sourceId: string,
  index: number,
  warnings: string[],
): ProxyNode | null {
  const withoutScheme = rawUri.trim().slice('vmess://'.length);
  let fragment = '';
  let mainPart = withoutScheme;
  const hashIdx = mainPart.indexOf('#');
  if (hashIdx !== -1) {
    fragment = safeDecodeURIComponent(mainPart.slice(hashIdx + 1).trim());
    mainPart = mainPart.slice(0, hashIdx);
  }

  let queryPart = '';
  const qIdx = mainPart.indexOf('?');
  if (qIdx !== -1) {
    queryPart = mainPart.slice(qIdx + 1);
    mainPart = mainPart.slice(0, qIdx);
  }

  const decodedJsonCandidate = decodeBase64Flexible(mainPart.replace(/\/+$/, ''));
  if (decodedJsonCandidate && decodedJsonCandidate.trim().startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(decodedJsonCandidate);
      if (!isRecord(parsed)) {
        warnings.push(`Malformed vmess JSON payload at entry ${index + 1}`);
        return null;
      }
      const server = String(parsed.add ?? '').trim().replace(/^\[|\]$/g, '');
      const port = Number.parseInt(String(parsed.port ?? ''), 10);
      const uuid = String(parsed.id ?? '').trim();
      if (!server || !Number.isInteger(port) || port < 1 || port > 65535 || !uuid) {
        warnings.push(`Incomplete vmess JSON fields (add/port/id) at entry ${index + 1}`);
        return null;
      }

      const name =
        fragment || String(parsed.ps ?? '').trim() || `vmess-${server}:${port}`;
      if (isSelfReferentialLoopback(server, port)) {
        warnings.push(
          `Skipped self-referential loopback proxy ${server}:${port} ("${name}") to prevent routing loops.`,
        );
        return null;
      }

      const transportSpec = resolveTransportSpec(parsed.net, 'vmess');
      if (transportSpec.kind === 'unsupported') {
        warnings.push(
          `Skipped vmess proxy "${name}" because transport "${transportSpec.rawNetwork}" is unsupported by Mihomo.`,
        );
        return null;
      }
      const transport = transportSpec.transport;
      const tls = parseTruthyFlag(parsed.tls);
      const rawSni =
        String(parsed.sni || (tls ? parsed.host : '') || '').trim() || undefined;
      const skipCertVerify = parseTruthyFlag(parsed.allowInsecure ?? parsed.verify_cert === false);
      const alterId = Number.parseInt(String(parsed.aid ?? '0'), 10) || 0;
      const cipher = String(parsed.scy || parsed.cipher || 'auto').trim() || 'auto';

      const outboundConfig: Record<string, unknown> = {
        uuid,
        alterId,
        cipher,
        udp: true,
      };
      if (typeof parsed.fp === 'string' && parsed.fp.trim()) {
        outboundConfig['client-fingerprint'] = parsed.fp.trim();
      }
      if (typeof parsed.alpn === 'string' && parsed.alpn.trim()) {
        outboundConfig.alpn = parsed.alpn.split(',').map((a) => a.trim()).filter(Boolean);
      }

      const synthParams = new URLSearchParams();
      if (typeof parsed.path === 'string' && parsed.path) synthParams.set('path', parsed.path);
      if (typeof parsed.host === 'string' && parsed.host) synthParams.set('host', parsed.host);
      if (typeof parsed.serviceName === 'string' && parsed.serviceName.trim()) {
        synthParams.set('serviceName', parsed.serviceName.trim());
      } else if (
        typeof parsed['grpc-service-name'] === 'string' &&
        parsed['grpc-service-name'].trim()
      ) {
        synthParams.set('serviceName', parsed['grpc-service-name'].trim());
      }
      applyTransportOptsFromQuery(transport, synthParams, outboundConfig, {
        httpUpgrade: transportSpec.httpUpgrade,
      });

      return parseProxyNodeWithDedupKey({
        id: buildDeterministicNodeId(sourceId, index, 'vmess', server, port, name),
        name,
        sourceId,
        protocol: 'vmess',
        server,
        port,
        tls,
        ...(rawSni ? { sni: rawSni } : {}),
        skipCertVerify,
        transport,
        outboundConfig,
        secretRefId: null,
        latencyMs: null,
        lastError: null,
      });
    } catch {
      warnings.push(
        `Failed to parse vmess JSON at entry ${index + 1}: invalid JSON syntax.`,
      );
      return null;
    }
  }

  // Variant 2: vmess://<base64(cipher:uuid@host:port)>?remarks=...
  const authorityText = decodedJsonCandidate ?? mainPart;
  const atIdx = authorityText.lastIndexOf('@');
  if (atIdx === -1) {
    warnings.push(`Unrecognized vmess URI format at entry ${index + 1}`);
    return null;
  }
  const userInfo = authorityText.slice(0, atIdx);
  const hp = splitHostAndPort(authorityText.slice(atIdx + 1));
  if (!hp) {
    warnings.push(`Invalid host:port in vmess URI at entry ${index + 1}`);
    return null;
  }

  const colonIdx = userInfo.indexOf(':');
  const cipher = colonIdx !== -1 ? userInfo.slice(0, colonIdx) || 'auto' : 'auto';
  const uuid = colonIdx !== -1 ? userInfo.slice(colonIdx + 1) : userInfo;
  if (!uuid) {
    warnings.push(`Missing UUID in vmess URI at entry ${index + 1}`);
    return null;
  }

  const params = new URLSearchParams(queryPart);
  const name =
    fragment || params.get('remarks') || `vmess-${hp.host}:${hp.port}`;
  if (isSelfReferentialLoopback(hp.host, hp.port)) {
    warnings.push(
      `Skipped self-referential loopback proxy ${hp.host}:${hp.port} ("${name}") to prevent routing loops.`,
    );
    return null;
  }

  const rawObfs = params.get('obfs') ?? params.get('type') ?? params.get('network');
  const transportSpec = resolveTransportSpec(rawObfs, 'vmess');
  if (transportSpec.kind === 'unsupported') {
    warnings.push(
      `Skipped vmess proxy "${name}" because transport "${transportSpec.rawNetwork}" is unsupported by Mihomo.`,
    );
    return null;
  }
  const transport = transportSpec.transport;
  const tls = parseTruthyFlag(params.get('tls'));
  const sni = params.get('sni') ?? params.get('peer') ?? undefined;
  const skipCertVerify = parseTruthyFlag(
    params.get('allowInsecure') ?? params.get('insecure'),
  );
  const alterId = Number.parseInt(params.get('alterId') ?? '0', 10) || 0;

  const outboundConfig: Record<string, unknown> = {
    uuid,
    alterId,
    cipher,
    udp: true,
  };
  applyTransportOptsFromQuery(transport, params, outboundConfig, {
    httpUpgrade: transportSpec.httpUpgrade,
  });

  return parseProxyNodeWithDedupKey({
    id: buildDeterministicNodeId(sourceId, index, 'vmess', hp.host, hp.port, name),
    name,
    sourceId,
    protocol: 'vmess',
    server: hp.host,
    port: hp.port,
    tls,
    ...(sni ? { sni } : {}),
    skipCertVerify,
    transport,
    outboundConfig,
    secretRefId: null,
    latencyMs: null,
    lastError: null,
  });
}

function parseShadowsocksUri(
  rawUri: string,
  sourceId: string,
  index: number,
  warnings: string[],
): ProxyNode | null {
  let remainder = rawUri.trim().slice('ss://'.length);
  let fragment = '';
  const hashIdx = remainder.indexOf('#');
  if (hashIdx !== -1) {
    fragment = safeDecodeURIComponent(remainder.slice(hashIdx + 1).trim());
    remainder = remainder.slice(0, hashIdx);
  }

  let queryStr = '';
  if (remainder.includes('@')) {
    const lastAt = remainder.lastIndexOf('@');
    const qAfterAt = remainder.indexOf('?', lastAt + 1);
    if (qAfterAt !== -1) {
      queryStr = remainder.slice(qAfterAt + 1);
      remainder = remainder.slice(0, qAfterAt);
    }
  } else {
    const qIdx = remainder.indexOf('?');
    if (qIdx !== -1) {
      queryStr = remainder.slice(qIdx + 1);
      remainder = remainder.slice(0, qIdx);
    }
  }
  remainder = remainder.replace(/\/+$/, '');

  let method = '';
  let password = '';
  let host = '';
  let port = 0;

  if (remainder.includes('@')) {
    // SIP002: ss://<base64(method:password)>@host:port or ss://method:password@host:port
    const atIdx = remainder.lastIndexOf('@');
    const rawUser = safeDecodeURIComponent(remainder.slice(0, atIdx));
    const hp = splitHostAndPort(remainder.slice(atIdx + 1));
    if (!hp) {
      warnings.push(`Invalid host:port in ss URI at entry ${index + 1}`);
      return null;
    }
    host = hp.host;
    port = hp.port;

    let decodedCreds = rawUser;
    if (!rawUser.includes(':')) {
      const b64 = decodeBase64Flexible(rawUser);
      if (!b64 || !b64.includes(':')) {
        warnings.push(`Invalid SIP002 credentials in ss URI at entry ${index + 1}`);
        return null;
      }
      decodedCreds = b64;
    }
    const colonIdx = decodedCreds.indexOf(':');
    method = decodedCreds.slice(0, colonIdx);
    password = decodedCreds.slice(colonIdx + 1);
  } else {
    // Legacy: ss://<base64(method:password@host:port)>
    const decoded = decodeBase64Flexible(remainder);
    if (!decoded || !decoded.includes('@')) {
      warnings.push(`Invalid legacy base64 payload in ss URI at entry ${index + 1}`);
      return null;
    }
    const atIdx = decoded.lastIndexOf('@');
    const creds = decoded.slice(0, atIdx);
    const hp = splitHostAndPort(decoded.slice(atIdx + 1));
    if (!hp) {
      warnings.push(`Invalid host:port in legacy ss URI at entry ${index + 1}`);
      return null;
    }
    host = hp.host;
    port = hp.port;
    const colonIdx = creds.indexOf(':');
    if (colonIdx === -1) {
      warnings.push(`Missing cipher:password in legacy ss URI at entry ${index + 1}`);
      return null;
    }
    method = creds.slice(0, colonIdx);
    password = creds.slice(colonIdx + 1);
  }

  if (!method || !host || !port) {
    warnings.push(`Incomplete ss URI fields at entry ${index + 1}`);
    return null;
  }

  const name = fragment || `ss-${host}:${port}`;
  if (isSelfReferentialLoopback(host, port)) {
    warnings.push(
      `Skipped self-referential loopback proxy ${host}:${port} ("${name}") to prevent routing loops.`,
    );
    return null;
  }

  const outboundConfig: Record<string, unknown> = {
    cipher: method,
    password,
    udp: true,
  };

  if (queryStr) {
    const params = new URLSearchParams(queryStr);
    const pluginRaw = params.get('plugin');
    if (pluginRaw) {
      const tokens: string[] = [];
      let current = '';
      for (let i = 0; i < pluginRaw.length; i++) {
        const ch = pluginRaw[i]!;
        if (ch === '\\' && i + 1 < pluginRaw.length) {
          current += pluginRaw[i + 1]!;
          i++;
          continue;
        }
        if (ch === ';') {
          tokens.push(current.trim());
          current = '';
          continue;
        }
        current += ch;
      }
      tokens.push(current.trim());
      const nonEmptyTokens = tokens.filter(Boolean);
      const rawPluginName = nonEmptyTokens[0];
      if (rawPluginName) {
        const lowerPlugin = rawPluginName.toLowerCase();
        const normalizedPlugin =
          lowerPlugin === 'obfs-local' ||
          lowerPlugin === 'simple-obfs' ||
          lowerPlugin === 'obfs'
            ? 'obfs'
            : rawPluginName;

        const pluginOpts: Record<string, unknown> = {};
        for (const optToken of nonEmptyTokens.slice(1)) {
          const eqIdx = optToken.indexOf('=');
          if (eqIdx === -1) {
            pluginOpts[optToken] = true;
            continue;
          }
          const rawKey = optToken.slice(0, eqIdx).trim();
          const rawVal = optToken.slice(eqIdx + 1).trim();
          if (!rawKey) continue;

          if (normalizedPlugin === 'obfs') {
            if (rawKey === 'obfs') {
              pluginOpts.mode = rawVal;
            } else if (rawKey === 'obfs-host') {
              pluginOpts.host = rawVal;
            } else if (rawKey === 'obfs-uri') {
              pluginOpts.path = rawVal;
            } else {
              pluginOpts[rawKey] = rawVal;
            }
          } else if (
            normalizedPlugin === 'v2ray-plugin' &&
            (rawKey === 'tls' ||
              rawKey === 'mux' ||
              rawKey === 'skip-cert-verify' ||
              rawKey === 'v2ray-http-upgrade')
          ) {
            pluginOpts[rawKey] = parseTruthyFlag(rawVal);
          } else {
            pluginOpts[rawKey] = rawVal;
          }
        }

        outboundConfig.plugin = normalizedPlugin;
        if (Object.keys(pluginOpts).length > 0) {
          outboundConfig['plugin-opts'] = pluginOpts;
        }
      }
    }
  }

  return parseProxyNodeWithDedupKey({
    id: buildDeterministicNodeId(sourceId, index, 'ss', host, port, name),
    name,
    sourceId,
    protocol: 'ss',
    server: host,
    port,
    tls: false,
    skipCertVerify: false,
    transport: 'tcp',
    outboundConfig,
    secretRefId: null,
    latencyMs: null,
    lastError: null,
  });
}

function parseSingleShareUri(
  rawLine: string,
  sourceId: string,
  index: number,
  warnings: string[],
): ProxyNode | null {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) {
    return null;
  }

  const lower = trimmed.toLowerCase();
  if (lower.startsWith('vmess://')) {
    return parseVmessUri(trimmed, sourceId, index, warnings);
  }
  if (lower.startsWith('ss://')) {
    return parseShadowsocksUri(trimmed, sourceId, index, warnings);
  }

  const parts = splitProxyUri(trimmed);
  if (!parts) {
    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    const reason = hasScheme
      ? 'invalid or missing host:port authority'
      : 'missing valid URI scheme';
    warnings.push(`Malformed proxy URI at line ${index + 1}: ${reason}.`);
    return null;
  }

  const protocol = PROTOCOL_ALIASES[parts.scheme];
  if (!protocol) {
    warnings.push(`Skipped unsupported URI scheme "${parts.scheme}://" at line ${index + 1}`);
    return null;
  }

  const name = parts.fragment || `${protocol}-${parts.host}:${parts.port}`;
  if (isSelfReferentialLoopback(parts.host, parts.port)) {
    warnings.push(
      `Skipped self-referential loopback proxy ${parts.host}:${parts.port} ("${name}") to prevent routing loops.`,
    );
    return null;
  }

  const params = parts.params;
  const sniParam =
    params.get('sni') ?? params.get('peer') ?? params.get('servername') ?? undefined;
  const skipCertVerify = parseTruthyFlag(
    params.get('allowInsecure') ?? params.get('allow_insecure') ?? params.get('insecure'),
  );
  const fp = params.get('fp') ?? params.get('client-fingerprint') ?? undefined;
  const alpnParam = params.get('alpn');
  const alpn = alpnParam
    ? alpnParam.split(',').map((a) => a.trim()).filter(Boolean)
    : undefined;

  if (protocol === 'vless') {
    const uuid = safeDecodeURIComponent(parts.userInfo ?? '').trim();
    if (!uuid) {
      warnings.push(`Missing UUID in vless URI "${name}"`);
      return null;
    }
    const security = (params.get('security') ?? 'none').toLowerCase();
    const pbk = params.get('pbk');
    const sid = params.get('sid');
    const flow = params.get('flow');
    const tls = security === 'tls' || security === 'reality' || Boolean(pbk);
    const transportSpec = resolveTransportSpec(
      params.get('type') ?? params.get('net'),
      'vless',
    );
    if (transportSpec.kind === 'unsupported') {
      warnings.push(
        `Skipped vless proxy "${name}" because transport "${transportSpec.rawNetwork}" is unsupported by Mihomo.`,
      );
      return null;
    }
    const transport = transportSpec.transport;

    const outboundConfig: Record<string, unknown> = {
      uuid,
      udp: true,
    };
    if (flow) outboundConfig.flow = flow;
    if (fp) outboundConfig['client-fingerprint'] = fp;
    if (alpn && alpn.length > 0) outboundConfig.alpn = alpn;
    if (security === 'reality' || pbk) {
      if (!pbk) {
        warnings.push(`VLESS Reality URI "${name}" is missing public key (pbk)`);
        return null;
      }
      const spiderX = normalizeRealitySpiderX(
        params.get('spx') ?? params.get('spider-x'),
        name,
        warnings,
      );
      outboundConfig['reality-opts'] = {
        'public-key': pbk,
        ...(sid ? { 'short-id': sid } : {}),
        ...(spiderX ? { 'spider-x': spiderX } : {}),
      };
    }
    applyTransportOptsFromQuery(transport, params, outboundConfig, {
      httpUpgrade: transportSpec.httpUpgrade,
    });

    const resolvedSni = sniParam ?? (tls ? params.get('host') ?? undefined : undefined);
    return parseProxyNodeWithDedupKey({
      id: buildDeterministicNodeId(sourceId, index, 'vless', parts.host, parts.port, name),
      name,
      sourceId,
      protocol: 'vless',
      server: parts.host,
      port: parts.port,
      tls,
      ...(resolvedSni ? { sni: resolvedSni } : {}),
      skipCertVerify,
      transport,
      outboundConfig,
      secretRefId: null,
      latencyMs: null,
      lastError: null,
    });
  }

  if (protocol === 'trojan') {
    const password = safeDecodeURIComponent(parts.userInfo ?? '');
    if (!password) {
      warnings.push(`Missing password in trojan URI "${name}"`);
      return null;
    }
    const security = (params.get('security') ?? 'tls').toLowerCase();
    const tls = security !== 'none';
    const transportSpec = resolveTransportSpec(
      params.get('type') ?? params.get('net'),
      'trojan',
    );
    if (transportSpec.kind === 'unsupported') {
      warnings.push(
        `Skipped trojan proxy "${name}" because transport "${transportSpec.rawNetwork}" is unsupported by Mihomo.`,
      );
      return null;
    }
    const transport = transportSpec.transport;
    const pbk = params.get('pbk');
    const sid = params.get('sid');

    const outboundConfig: Record<string, unknown> = {
      password,
      udp: true,
    };
    if (fp) outboundConfig['client-fingerprint'] = fp;
    if (alpn && alpn.length > 0) outboundConfig.alpn = alpn;
    if (security === 'reality' && pbk) {
      const spiderX = normalizeRealitySpiderX(
        params.get('spx') ?? params.get('spider-x'),
        name,
        warnings,
      );
      outboundConfig['reality-opts'] = {
        'public-key': pbk,
        ...(sid ? { 'short-id': sid } : {}),
        ...(spiderX ? { 'spider-x': spiderX } : {}),
      };
    }
    applyTransportOptsFromQuery(transport, params, outboundConfig, {
      httpUpgrade: transportSpec.httpUpgrade,
    });

    return parseProxyNodeWithDedupKey({
      id: buildDeterministicNodeId(sourceId, index, 'trojan', parts.host, parts.port, name),
      name,
      sourceId,
      protocol: 'trojan',
      server: parts.host,
      port: parts.port,
      tls,
      ...(sniParam ? { sni: sniParam } : {}),
      skipCertVerify,
      transport,
      outboundConfig,
      secretRefId: null,
      latencyMs: null,
      lastError: null,
    });
  }

  if (protocol === 'hysteria2') {
    const auth = safeDecodeURIComponent(parts.userInfo ?? params.get('auth') ?? '');
    if (!auth) {
      warnings.push(`Missing auth password in hysteria2 URI "${name}"`);
      return null;
    }
    const outboundConfig: Record<string, unknown> = {
      password: auth,
    };
    const obfs = params.get('obfs')?.trim();
    const obfsPassword =
      params.get('obfs-password') ??
      params.get('obfs_password') ??
      params.get('obfsParam');
    if (obfs && obfs.toLowerCase() !== 'none') {
      outboundConfig.obfs = obfs;
      if (obfsPassword) {
        outboundConfig['obfs-password'] = obfsPassword;
      }
    } else if (!obfs && obfsPassword) {
      outboundConfig.obfs = 'salamander';
      outboundConfig['obfs-password'] = obfsPassword;
    }

    const rawMport = params.get('mport') ?? params.get('ports');
    if (parts.extraPortSpec) {
      outboundConfig.ports = parts.extraPortSpec;
    } else if (rawMport && rawMport.trim()) {
      const normalizedMport = normalizePortHoppingSpec(rawMport.trim());
      if (normalizedMport) {
        outboundConfig.ports = normalizedMport.normalizedSpec;
      } else {
        warnings.push(`Ignored invalid hysteria2 mport "${rawMport}" on "${name}".`);
      }
    }

    const hopIntervalRaw = (
      params.get('hop-interval') ?? params.get('hop_interval')
    )?.trim();
    if (hopIntervalRaw) {
      const hopMatch = /^(\d+)s?$/i.exec(hopIntervalRaw);
      const parsedHop = hopMatch?.[1] ? Number.parseInt(hopMatch[1], 10) : Number.NaN;
      if (Number.isInteger(parsedHop) && parsedHop > 0) {
        outboundConfig['hop-interval'] = parsedHop;
      } else {
        warnings.push(
          `Ignored invalid hysteria2 hop-interval "${hopIntervalRaw}" on "${name}".`,
        );
      }
    }

    const upBw = normalizeHy2Bandwidth(params.get('upmbps') ?? params.get('up'));
    if (upBw) outboundConfig.up = upBw;
    const downBw = normalizeHy2Bandwidth(params.get('downmbps') ?? params.get('down'));
    if (downBw) outboundConfig.down = downBw;

    if (alpn && alpn.length > 0) outboundConfig.alpn = alpn;
    const rawPinSha256 = (params.get('pinSHA256') ?? params.get('pin-sha256'))?.trim();
    if (rawPinSha256) {
      const normalizedPin = rawPinSha256.replace(/^sha256\//i, '').trim();
      if (normalizedPin) {
        outboundConfig.fingerprint = normalizedPin;
      }
    }

    return parseProxyNodeWithDedupKey({
      id: buildDeterministicNodeId(sourceId, index, 'hysteria2', parts.host, parts.port, name),
      name,
      sourceId,
      protocol: 'hysteria2',
      server: parts.host,
      port: parts.port,
      tls: true,
      ...(sniParam ? { sni: sniParam } : {}),
      skipCertVerify,
      transport: 'udp',
      outboundConfig,
      secretRefId: null,
      latencyMs: null,
      lastError: null,
    });
  }

  if (protocol === 'tuic') {
    const rawUserInfo = parts.userInfo ?? '';
    const colonIdx = rawUserInfo.indexOf(':');
    const uuid = safeDecodeURIComponent(
      colonIdx !== -1 ? rawUserInfo.slice(0, colonIdx) : rawUserInfo,
    );
    const password =
      colonIdx !== -1
        ? safeDecodeURIComponent(rawUserInfo.slice(colonIdx + 1))
        : safeDecodeURIComponent(params.get('password') ?? '');
    if (!uuid) {
      warnings.push(`Missing UUID in tuic URI "${name}"`);
      return null;
    }

    const congestionControl =
      params.get('congestion_control') ?? params.get('congestion-controller') ?? 'bbr';
    const udpRelayMode = params.get('udp_relay_mode') ?? params.get('udp-relay-mode');

    const outboundConfig: Record<string, unknown> = {
      uuid,
      password,
      'congestion-controller': congestionControl,
    };
    if (udpRelayMode) outboundConfig['udp-relay-mode'] = udpRelayMode;
    const disableSniRaw = params.get('disable_sni') ?? params.get('disable-sni');
    if (disableSniRaw !== null) {
      outboundConfig['disable-sni'] = parseTruthyFlag(disableSniRaw);
    }
    const reduceRttRaw = params.get('reduce_rtt') ?? params.get('reduce-rtt');
    if (reduceRttRaw !== null) {
      outboundConfig['reduce-rtt'] = parseTruthyFlag(reduceRttRaw);
    }
    if (alpn && alpn.length > 0) outboundConfig.alpn = alpn;

    return parseProxyNodeWithDedupKey({
      id: buildDeterministicNodeId(sourceId, index, 'tuic', parts.host, parts.port, name),
      name,
      sourceId,
      protocol: 'tuic',
      server: parts.host,
      port: parts.port,
      tls: true,
      ...(sniParam ? { sni: sniParam } : {}),
      skipCertVerify,
      transport: 'udp',
      outboundConfig,
      secretRefId: null,
      latencyMs: null,
      lastError: null,
    });
  }

  if (protocol === 'anytls') {
    const password = safeDecodeURIComponent(parts.userInfo ?? params.get('password') ?? '');
    if (!password) {
      warnings.push(`Missing password in anytls URI "${name}"`);
      return null;
    }
    const outboundConfig: Record<string, unknown> = {
      password,
      udp: true,
    };
    if (fp) outboundConfig['client-fingerprint'] = fp;
    if (alpn && alpn.length > 0) outboundConfig.alpn = alpn;

    return parseProxyNodeWithDedupKey({
      id: buildDeterministicNodeId(sourceId, index, 'anytls', parts.host, parts.port, name),
      name,
      sourceId,
      protocol: 'anytls',
      server: parts.host,
      port: parts.port,
      tls: true,
      ...(sniParam ? { sni: sniParam } : {}),
      skipCertVerify,
      transport: 'tcp',
      outboundConfig,
      secretRefId: null,
      latencyMs: null,
      lastError: null,
    });
  }

  // socks5, http, ssh
  let username: string | undefined;
  let password: string | undefined;
  if (parts.userInfo !== null && parts.userInfo.length > 0) {
    let rawAuth = parts.userInfo;
    if (protocol === 'socks5' && !rawAuth.includes(':')) {
      const maybeDecoded = decodeBase64Flexible(rawAuth);
      if (maybeDecoded && maybeDecoded.includes(':')) {
        rawAuth = maybeDecoded;
      }
    }
    const colonIdx = rawAuth.indexOf(':');
    if (colonIdx !== -1) {
      username = safeDecodeURIComponent(rawAuth.slice(0, colonIdx));
      password = safeDecodeURIComponent(rawAuth.slice(colonIdx + 1));
    } else {
      username = safeDecodeURIComponent(rawAuth);
    }
  }

  const outboundConfig: Record<string, unknown> = {};
  if (username !== undefined && username.length > 0) outboundConfig.username = username;
  if (password !== undefined && password.length > 0) outboundConfig.password = password;
  if (protocol === 'socks5') outboundConfig.udp = true;

  const tls = parts.scheme === 'https' || parseTruthyFlag(params.get('tls'));

  return parseProxyNodeWithDedupKey({
    id: buildDeterministicNodeId(sourceId, index, protocol, parts.host, parts.port, name),
    name,
    sourceId,
    protocol,
    server: parts.host,
    port: parts.port,
    tls,
    ...(sniParam ? { sni: sniParam } : {}),
    skipCertVerify,
    transport: 'tcp',
    outboundConfig,
    secretRefId: null,
    latencyMs: null,
    lastError: null,
  });
}

const SIMPLE_AUTO_SCHEMES = new Set<string>([
  'socks5',
  'socks5h',
  'socks',
  'http',
  'https',
  'ssh',
]);

const TRAILING_AUTO_PROXY_SUFFIX_RE =
  /(?:\{[^{}]{1,120}\}|\[https?:\/\/[^[\]\s]{4,512}\])$/i;

function buildProxyNodeFromAutoLine(
  parsed: ParsedAutoProxyLine,
  sourceId: string,
  index: number,
  warnings: string[],
): ProxyNode | null {
  if (
    parsed.status !== 'valid' ||
    !parsed.protocol ||
    !parsed.server ||
    parsed.port === undefined
  ) {
    return null;
  }

  // Advanced URI protocols (vless/vmess/trojan/ss/hysteria2/tuic/anytls) must be parsed
  // by the full share-URI parser so protocol-specific outboundConfig fields & validations apply.
  if (
    parsed.protocol !== 'socks5' &&
    parsed.protocol !== 'http' &&
    parsed.protocol !== 'ssh'
  ) {
    return parsed.normalizedUri
      ? parseSingleShareUri(parsed.normalizedUri, sourceId, index, warnings)
      : null;
  }

  const name = parsed.remark || `${parsed.server}:${parsed.port}`;
  if (isSelfReferentialLoopback(parsed.server, parsed.port)) {
    warnings.push(
      `Skipped self-referential loopback proxy ${parsed.server}:${parsed.port} ("${name}") to prevent routing loops.`,
    );
    return null;
  }

  const outboundConfig: Record<string, unknown> = {};
  if (parsed.username !== undefined && parsed.username.length > 0) {
    outboundConfig.username = parsed.username;
  }
  if (parsed.password !== undefined && parsed.password.length > 0) {
    outboundConfig.password = parsed.password;
  }
  if (parsed.protocol === 'socks5') {
    outboundConfig.udp = true;
  }

  return parseProxyNodeWithDedupKey({
    id: buildDeterministicNodeId(sourceId, index, parsed.protocol, parsed.server, parsed.port, name),
    name,
    sourceId,
    protocol: parsed.protocol,
    server: parsed.server,
    port: parsed.port,
    tls: Boolean(parsed.tls),
    skipCertVerify: false,
    transport: 'tcp',
    outboundConfig,
    secretRefId: null,
    latencyMs: null,
    lastError: null,
  });
}

function parseAutoOrShareLine(
  rawLine: string,
  sourceId: string,
  index: number,
  defaultProtocol: DefaultProxyProtocol,
  warnings: string[],
): ProxyNode | null {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith(';')) {
    return null;
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(trimmed);

  // Scheme-less plain lines (Webshare `ip:port:user:pass`, `ip:port`, `user:pass@ip:port`, `[ipv6]:port:user:pass`)
  if (!schemeMatch) {
    const autoParsed = parseAutoProxyLine(trimmed, defaultProtocol, index + 1);
    if (autoParsed.status === 'valid') {
      return buildProxyNodeFromAutoLine(autoParsed, sourceId, index, warnings);
    }
    warnings.push(
      `Malformed proxy line at line ${index + 1}: ${autoParsed.reason ?? 'unrecognized format'}.`,
    );
    return null;
  }

  const schemeLower = schemeMatch[1]!.toLowerCase();

  // Simple URI schemes with trailing `{remark}` or `[refreshUrl]` suffix (no `#` fragment)
  if (
    SIMPLE_AUTO_SCHEMES.has(schemeLower) &&
    !trimmed.includes('#') &&
    TRAILING_AUTO_PROXY_SUFFIX_RE.test(trimmed)
  ) {
    const autoParsed = parseAutoProxyLine(trimmed, defaultProtocol, index + 1);
    if (autoParsed.status === 'valid') {
      return buildProxyNodeFromAutoLine(autoParsed, sourceId, index, warnings);
    }
  }

  // Standard 12-scheme URI parser (preserves VLESS/VMess/Trojan/SS/Hy2/TUIC/AnyTLS, query params, base64 creds, etc.)
  const uriWarnings: string[] = [];
  const uriNode = parseSingleShareUri(trimmed, sourceId, index, uriWarnings);
  if (uriNode) {
    warnings.push(...uriWarnings);
    return uriNode;
  }

  // Fallback to auto-line parser for simple-scheme extended variants (e.g. `socks5://host:port:user:pass`)
  if (SIMPLE_AUTO_SCHEMES.has(schemeLower)) {
    const autoParsed = parseAutoProxyLine(trimmed, defaultProtocol, index + 1);
    if (autoParsed.status === 'valid') {
      return buildProxyNodeFromAutoLine(autoParsed, sourceId, index, warnings);
    }
    if (autoParsed.reason) {
      warnings.push(`Malformed proxy URI at line ${index + 1}: ${autoParsed.reason}.`);
      return null;
    }
  }

  warnings.push(...uriWarnings);
  return null;
}

function hasNonEmptyStringField(val: unknown): val is string {
  return typeof val === 'string' && val.trim().length > 0;
}

function validateYamlProtocolFields(
  protocol: ProxyProtocol,
  outboundConfig: Record<string, unknown>,
): string | null {
  switch (protocol) {
    case 'vless':
    case 'vmess':
      return hasNonEmptyStringField(outboundConfig.uuid)
        ? null
        : 'missing required non-empty "uuid"';
    case 'ss':
      if (!hasNonEmptyStringField(outboundConfig.cipher)) {
        return 'missing required non-empty "cipher"';
      }
      if (!hasNonEmptyStringField(outboundConfig.password)) {
        return 'missing required non-empty "password"';
      }
      return null;
    case 'trojan':
    case 'hysteria2':
    case 'anytls':
      return hasNonEmptyStringField(outboundConfig.password)
        ? null
        : 'missing required non-empty "password"';
    case 'tuic': {
      const hasToken = hasNonEmptyStringField(outboundConfig.token);
      const hasUuidAndPassword =
        hasNonEmptyStringField(outboundConfig.uuid) &&
        typeof outboundConfig.password === 'string';
      return hasToken || hasUuidAndPassword
        ? null
        : 'missing required "token" or ("uuid" + "password")';
    }
    default:
      return null;
  }
}

function parseYamlProxyEntries(
  entries: readonly unknown[],
  sourceId: string,
  sourceName: string,
  defaultProtocol: DefaultProxyProtocol,
  warnings: string[],
): ProxyNode[] {
  const nodes: ProxyNode[] = [];

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (typeof entry === 'string') {
      const parsed = parseAutoOrShareLine(entry, sourceId, i, defaultProtocol, warnings);
      if (parsed) nodes.push(parsed);
      continue;
    }
    if (!isRecord(entry)) {
      warnings.push(`Invalid non-object proxy entry at index ${i}`);
      continue;
    }

    const rawName = String(entry.name ?? '').trim() || `${sourceName}-${i + 1}`;
    const rawType = String(entry.type ?? '').trim().toLowerCase();
    const protocol = PROTOCOL_ALIASES[rawType];

    if (!protocol || !SUPPORTED_PROTOCOLS.has(protocol)) {
      warnings.push(
        `Skipped unsupported proxy protocol "${rawType || 'unknown'}" on node "${rawName}".`,
      );
      continue;
    }

    const server = String(entry.server ?? '').trim().replace(/^\[|\]$/g, '');
    const port = Number.parseInt(String(entry.port ?? ''), 10);
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
      warnings.push(
        `Invalid server or port on node "${rawName}" at index ${i}; skipped.`,
      );
      continue;
    }

    if (isSelfReferentialLoopback(server, port)) {
      warnings.push(
        `Skipped self-referential loopback proxy ${server}:${port} ("${rawName}") to prevent routing loops.`,
      );
      continue;
    }

    const transportSpec = resolveTransportSpec(entry.network, protocol);
    if (transportSpec.kind === 'unsupported') {
      warnings.push(
        `Skipped ${protocol} node "${rawName}" at index ${i} because transport "${transportSpec.rawNetwork}" is unsupported by Mihomo.`,
      );
      continue;
    }
    const transport = transportSpec.transport;
    const inherentTls =
      protocol === 'trojan' ||
      protocol === 'hysteria2' ||
      protocol === 'tuic' ||
      protocol === 'anytls' ||
      rawType === 'https';
    const tls = inherentTls
      ? entry.tls === false
        ? false
        : true
      : Boolean(parseTruthyFlag(entry.tls) || isRecord(entry['reality-opts']));

    const sniCandidate = entry.servername ?? entry.sni ?? entry.peer;
    const sni =
      typeof sniCandidate === 'string' && sniCandidate.trim().length > 0
        ? sniCandidate.trim()
        : undefined;
    const skipCertVerify = Boolean(
      parseTruthyFlag(entry['skip-cert-verify'] ?? entry.skipCertVerify),
    );

    if (entry.ca !== undefined) {
      warnings.push(
        `Skipped unsafe file-path key "ca" on node "${rawName}"; only inline PEM "ca-str" is allowed.`,
      );
    }

    const outboundConfig: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(entry)) {
      if (!SAFE_MIHOMO_OUTBOUND_KEYS.has(key)) {
        continue;
      }
      if (key === 'ca-str') {
        if (!isValidInlinePemCertificate(val)) {
          warnings.push(
            `Skipped invalid non-PEM "ca-str" on node "${rawName}"; only inline PEM certificates are allowed.`,
          );
          continue;
        }
        outboundConfig[key] = val.trim();
        continue;
      }
      if (key === 'private-key') {
        if (!isValidInlinePemPrivateKey(val)) {
          warnings.push(
            `Skipped unsafe non-PEM "private-key" on node "${rawName}"; only inline PEM private keys are allowed.`,
          );
          continue;
        }
        outboundConfig[key] = val.trim();
        continue;
      }
      if (
        (key === 'password' ||
          key === 'token' ||
          key === 'uuid' ||
          key === 'username' ||
          key === 'cipher') &&
        typeof val === 'number' &&
        Number.isFinite(val)
      ) {
        outboundConfig[key] = String(val);
        continue;
      }
      outboundConfig[key] = val;
    }

    if (transportSpec.httpUpgrade) {
      outboundConfig.network = 'ws';
      const existingWsOpts = isRecord(outboundConfig['ws-opts'])
        ? { ...outboundConfig['ws-opts'] }
        : {};
      existingWsOpts['v2ray-http-upgrade'] = true;
      outboundConfig['ws-opts'] = existingWsOpts;
    }

    const missingFieldReason = validateYamlProtocolFields(protocol, outboundConfig);
    if (missingFieldReason !== null) {
      warnings.push(
        `Skipped invalid ${protocol} node "${rawName}" at index ${i}: ${missingFieldReason}.`,
      );
      continue;
    }

    nodes.push(
      parseProxyNodeWithDedupKey({
        id: buildDeterministicNodeId(sourceId, i, protocol, server, port, rawName),
        name: rawName,
        sourceId,
        protocol,
        server,
        port,
        tls,
        ...(sni ? { sni } : {}),
        skipCertVerify,
        transport,
        outboundConfig,
        secretRefId: null,
        latencyMs: null,
        lastError: null,
      }),
    );
  }

  return nodes;
}

function tryParseAsClashYaml(
  text: string,
  sourceId: string,
  sourceName: string,
  defaultProtocol: DefaultProxyProtocol,
  warnings: string[],
): ProxyNode[] | null {
  const looksLikeYaml = /(?:^|\n)\s*(?:proxies|payload)\s*:/m.test(text);
  if (!looksLikeYaml) {
    return null;
  }
  try {
    const doc: unknown = YAML.parse(text);
    if (!isRecord(doc)) {
      warnings.push('YAML content did not parse into a mapping object.');
      return [];
    }
    const entries = Array.isArray(doc.proxies)
      ? doc.proxies
      : Array.isArray(doc.payload)
        ? doc.payload
        : null;
    if (!entries) {
      warnings.push('YAML content does not contain a "proxies" or "payload" array.');
      return [];
    }
    return parseYamlProxyEntries(entries, sourceId, sourceName, defaultProtocol, warnings);
  } catch {
    warnings.push('YAML parse error: invalid YAML syntax.');
    return [];
  }
}

export function parseProxyContent(input: {
  sourceId: string;
  sourceName: string;
  content: string;
  baseDir?: string;
  entryFilePath?: string;
  defaultProtocol?: DefaultProxyProtocol;
}): ParseProxyResult {
  const warnings: string[] = [];
  const defaultProtocol: DefaultProxyProtocol = input.defaultProtocol ?? 'socks5';
  const raw = input.content.replace(/^\uFEFF/, '').trim();

  if (!raw) {
    warnings.push('Proxy content is empty.');
    return { nodes: [], warnings };
  }

  // 1. Direct Clash / Mihomo YAML
  const yamlNodes = tryParseAsClashYaml(
    raw,
    input.sourceId,
    input.sourceName,
    defaultProtocol,
    warnings,
  );
  if (yamlNodes !== null) {
    return { nodes: yamlNodes, warnings };
  }

  // 2. Direct Surge .conf format
  if (isSurgeConfig(raw)) {
    const surgeResult = parseSurgeConfig({
      sourceId: input.sourceId,
      content: raw,
      baseDir: input.baseDir,
      entryFilePath: input.entryFilePath,
    });
    return {
      nodes: surgeResult.nodes,
      chains: surgeResult.chains,
      warnings: [...warnings, ...surgeResult.warnings],
    };
  }

  // 3. Strip '#' comment lines before checking URI schemes / attempting Base64 subscription decode
  const nonCommentLines = raw
    .split(/\r?\n/)
    .filter((line) => {
      const trimmedLine = line.trim();
      return trimmedLine.length > 0 && !trimmedLine.startsWith('#');
    });
  const strippedForB64 = nonCommentLines.join('\n').trim();

  const hasExplicitScheme =
    /(?:^|\s)[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(strippedForB64);

  let textToParseAsUris = raw;
  if (!hasExplicitScheme && strippedForB64.length > 0) {
    const decoded = decodeBase64Flexible(strippedForB64);
    if (decoded) {
      const decodedTrimmed = decoded.replace(/^\uFEFF/, '').trim();
      const decodedYamlNodes = tryParseAsClashYaml(
        decodedTrimmed,
        input.sourceId,
        input.sourceName,
        defaultProtocol,
        warnings,
      );
      if (decodedYamlNodes !== null) {
        return { nodes: decodedYamlNodes, warnings };
      }
      if (isSurgeConfig(decodedTrimmed)) {
        const surgeResult = parseSurgeConfig({
          sourceId: input.sourceId,
          content: decodedTrimmed,
          baseDir: input.baseDir,
          entryFilePath: input.entryFilePath,
        });
        return {
          nodes: surgeResult.nodes,
          chains: surgeResult.chains,
          warnings: [...warnings, ...surgeResult.warnings],
        };
      }
      textToParseAsUris = decodedTrimmed;
    }
  }

  // 4. Line-separated share URIs & universal plain-line proxies
  const lines = textToParseAsUris.split(/\r?\n/);
  const nodes: ProxyNode[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]?.trim();
    if (!line || line.startsWith('#') || line.startsWith('//') || line.startsWith(';')) continue;
    const node = parseAutoOrShareLine(line, input.sourceId, i, defaultProtocol, warnings);
    if (node) {
      nodes.push(node);
    }
  }

  if (nodes.length === 0 && warnings.length === 0) {
    warnings.push('No recognizable proxy nodes found in content.');
  }

  return { nodes, warnings };
}

export function createManualProxyNode(
  sourceId: string,
  rawInput: AddManualProxyInput,
): ProxyNode {
  const input = AddManualProxyInputSchema.parse(rawInput);
  const protocol = input.protocol;
  const server = input.server.trim().replace(/^\[|\]$/g, '');
  if (!server) {
    throw new Error('Proxy server address must not be empty.');
  }
  if (isSelfReferentialLoopback(server, input.port)) {
    throw new Error(
      `Refusing self-referential loopback proxy ${server}:${input.port} to prevent routing loops.`,
    );
  }

  const inherentTls =
    protocol === 'trojan' ||
    protocol === 'hysteria2' ||
    protocol === 'tuic' ||
    protocol === 'anytls';
  const tls = Boolean(input.tls || inherentTls);
  const sni = input.sni?.trim() || undefined;
  const transport: ProxyTransport =
    protocol === 'hysteria2' || protocol === 'tuic' ? 'udp' : 'tcp';

  const outboundConfig: Record<string, unknown> = {};
  switch (protocol) {
    case 'http':
      if (input.username) outboundConfig.username = input.username;
      if (input.password) outboundConfig.password = input.password;
      break;
    case 'socks5':
      if (input.username) outboundConfig.username = input.username;
      if (input.password) outboundConfig.password = input.password;
      outboundConfig.udp = true;
      break;
    case 'ssh':
      if (input.username) outboundConfig.username = input.username;
      if (input.password) outboundConfig.password = input.password;
      if (input.privateKeyPem) {
        if (!isValidInlinePemPrivateKey(input.privateKeyPem)) {
          throw new Error(
            'Manual ssh proxy privateKeyPem must be an inline PEM private key, not a file path.',
          );
        }
        outboundConfig['private-key'] = input.privateKeyPem.trim();
      }
      break;
    case 'vless': {
      const uuid = (input.username || input.password || '').trim();
      if (!uuid) {
        throw new Error('Manual vless proxy requires a non-empty UUID.');
      }
      outboundConfig.uuid = uuid;
      outboundConfig.udp = true;
      break;
    }
    case 'vmess': {
      const uuid = (input.username || input.password || '').trim();
      if (!uuid) {
        throw new Error('Manual vmess proxy requires a non-empty UUID.');
      }
      outboundConfig.uuid = uuid;
      outboundConfig.alterId = 0;
      outboundConfig.cipher = 'auto';
      outboundConfig.udp = true;
      break;
    }
    case 'trojan':
    case 'anytls': {
      const password = (input.password || input.username || '').trim();
      if (!password) {
        throw new Error(`Manual ${protocol} proxy requires a non-empty password.`);
      }
      outboundConfig.password = password;
      outboundConfig.udp = true;
      break;
    }
    case 'hysteria2': {
      const password = (input.password || input.username || '').trim();
      if (!password) {
        throw new Error('Manual hysteria2 proxy requires a non-empty password.');
      }
      outboundConfig.password = password;
      break;
    }
    case 'tuic': {
      const uuid = (input.username || '').trim();
      const password = (input.password || '').trim();
      if (!uuid || !password) {
        throw new Error('Manual tuic proxy requires non-empty UUID and password.');
      }
      outboundConfig.uuid = uuid;
      outboundConfig.password = password;
      outboundConfig['congestion-controller'] = 'bbr';
      break;
    }
    case 'ss': {
      const password = (input.password || '').trim();
      if (!password) {
        throw new Error('Manual ss proxy requires a non-empty password.');
      }
      outboundConfig.cipher = (input.username || '').trim() || 'aes-256-gcm';
      outboundConfig.password = password;
      outboundConfig.udp = true;
      break;
    }
  }

  return parseProxyNodeWithDedupKey({
    id: `manual-${randomUUID()}`,
    name: input.name.trim(),
    sourceId,
    protocol,
    server,
    port: input.port,
    tls,
    ...(sni ? { sni } : {}),
    skipCertVerify: false,
    transport,
    outboundConfig,
    secretRefId: null,
    latencyMs: null,
    lastError: null,
  });
}
