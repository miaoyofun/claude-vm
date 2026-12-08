import * as dns from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import { performance } from 'node:perf_hooks';
import * as tls from 'node:tls';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { SocksProxyAgent } from 'socks-proxy-agent';
import {
  EgressCheckResultSchema,
  EgressServiceProbeItemSchema,
  EgressServiceReachabilityMatrixSchema,
  GeoAlignmentError,
  isForbiddenPrivateIp,
  isPrivateOrLocalHostname,
  resolveAlignedGeoLocale,
  type EgressCheckResult,
  type EgressServiceProbeItem,
  type EgressServiceProbeStatus,
  type EgressServiceReachabilityMatrix,
  type IpReputationClass,
  type IpReputationRisk,
  type LocaleMode,
  type ProxyNode,
} from '@claudedeck/shared';

export interface ProbeNodeTcpLatencyOptions {
  /** Test-only override allowing loopback/private TCP targets in unit tests; MUST default to false. */
  allowPrivateTestTarget?: boolean;
  /** Optional custom socket dialer for deterministic multi-record unit testing. */
  connectImpl?: (options: net.NetConnectOpts) => net.Socket;
}

export interface ClassifyIpReputationInput {
  asn?: string | null;
  ispOrg?: string | null;
  hostname?: string | null;
}

export interface ClassifyIpReputationResult {
  ipClass: IpReputationClass;
  reputationRisk: IpReputationRisk;
}

export type ServiceMatrixKey = keyof Omit<EgressServiceReachabilityMatrix, 'checkedAt'>;

export interface ServiceProbeRequest {
  serviceKey: ServiceMatrixKey;
  url: string;
  proxyHost: string;
  mixedPort: number;
  timeoutMs: number;
  proxyAuth?: {
    username?: string;
    password?: string;
  };
}

export type ServiceProbeRawOutcome =
  | {
      kind: 'http';
      httpStatus: number;
      headers: Record<string, string | string[] | undefined>;
      bodySnippet: string;
      latencyMs: number;
    }
  | {
      kind: 'tls-error';
      detail: string;
      latencyMs?: number | null;
    }
  | {
      kind: 'connect-error';
      httpStatus?: number | null;
      detail: string;
      latencyMs?: number | null;
    }
  | {
      kind: 'timeout';
      detail?: string;
      latencyMs?: number | null;
    };

export type ServiceProbeFunction = (
  req: ServiceProbeRequest,
) => Promise<ServiceProbeRawOutcome>;

export interface ProbeServiceReachabilityMatrixOptions {
  /** Loopback/gateway host of the profile's mixed proxy listener; defaults to '127.0.0.1'. */
  proxyHost?: string;
  proxyAuth?: {
    username?: string;
    password?: string;
  };
  /** Hard per-probe timeout in milliseconds; defaults to 3500ms. */
  timeoutMs?: number;
  /** Optional verified exit IP used to scope the 5-minute reachability matrix cache. */
  exitIpCacheKey?: string | null;
  /** When true, bypasses the 5-minute reachability cache and probes fresh. */
  forceRefresh?: boolean;
  /** Optional custom probe implementation for deterministic testing (also bypasses cache). */
  customProbeFn?: ServiceProbeFunction;
  /** Test-only override allowing self-signed TLS certs against local mock TLS servers; defaults to false. */
  insecureTestTls?: boolean;
  /** Optional clock override for deterministic TTL testing. */
  now?: () => number;
}

export interface VerifyExitOptions {
  proxyHost?: string; // defaults to '127.0.0.1'
  mixedPort: number;
  proxyProtocol?: 'http' | 'socks5'; // defaults to 'http'
  proxyAuth?: {
    username?: string;
    password?: string;
  };
  expectedCountryCode?: string | null;
  localeMode?: LocaleMode;
  timeoutMs?: number;
  endpointUrls?: readonly string[]; // defaults to ['https://ipwho.is/', 'https://ipinfo.io/json', ...]
  /** Deterministic rotation offset selecting which GeoIP provider endpoint is tried first. */
  providerOffset?: number;
  /** Alias for providerOffset. */
  rotateProviderOffset?: number;
  /** Test-only override allowing private/loopback/reserved exit IPs in GeoIP responses; defaults to false. */
  allowPrivateExitIp?: boolean;
  /** When true, also verifies mixed-port SOCKS5 handshake support within the deadline. */
  verifySocks5Handshake?: boolean;
  /** When true and GeoIP succeeds, runs parallel 5-service reachability probes through the proxy. Defaults to false. */
  probeServiceMatrix?: boolean;
  /** When true alongside probeServiceMatrix, bypasses the 5-minute reachability cache. */
  forceServiceMatrixRefresh?: boolean;
  /** Optional per-probe timeout for serviceMatrix probes (defaults to 3500ms). */
  serviceMatrixTimeoutMs?: number;
  /** Optional test/custom probe function passed to probeServiceReachabilityMatrix. */
  customServiceProbeFn?: ServiceProbeFunction;
  /** Test-only override for self-signed TLS certs in serviceMatrix probes; defaults to false. */
  insecureTestTls?: boolean;
}

export type VerifyEgressOptions = VerifyExitOptions;

const DEFAULT_EGRESS_ENDPOINTS: readonly string[] = [
  'https://ipwho.is/',
  'https://ipinfo.io/json',
  'https://get.geojs.io/v1/ip/geo.json',
  'https://ipapi.co/json/',
];

const MAX_GEO_RESPONSE_BYTES = 256 * 1024;

export function resolveRedirectUrl(currentUrl: URL, locationHeader: string): URL {
  const nextUrl = new URL(locationHeader, currentUrl);
  if (currentUrl.protocol === 'https:' && nextUrl.protocol === 'http:') {
    throw new Error(
      `Blocked insecure HTTPS to HTTP redirect downgrade from ${currentUrl.origin} to ${nextUrl.origin}`,
    );
  }
  if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
    throw new Error(`Unsupported redirect URL protocol "${nextUrl.protocol}"`);
  }
  return nextUrl;
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

const GEO_SENTINEL_STRINGS: ReadonlySet<string> = new Set([
  'nil',
  'null',
  'unknown',
  'n/a',
  'none',
  'undefined',
  '-',
  '--',
]);

function nonEmptyString(val: unknown): string | null {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function cleanGeoString(val: unknown): string | null {
  const s = nonEmptyString(val);
  if (!s) return null;
  if (GEO_SENTINEL_STRINGS.has(s.toLowerCase())) return null;
  return s;
}

function normalizeIsoCountryCode(val: unknown): string | null {
  const s = nonEmptyString(val);
  if (!s) return null;
  if (!/^[A-Za-z]{2}$/.test(s)) return null;
  return s.toUpperCase();
}

export interface ParsedGeoPayload {
  exitIp: string;
  countryCode: string | null;
  countryName: string | null;
  city: string | null;
  asn: string | null;
  timezone: string | null;
  ispOrg: string | null;
  hostname: string | null;
}

function cleanIspOrgString(val: unknown): string | null {
  const raw = cleanGeoString(val);
  if (!raw) return null;
  const stripped = raw.replace(/^AS\d+\s+/i, '').trim();
  if (!stripped || /^AS\d+$/i.test(stripped)) {
    return null;
  }
  return stripped;
}

const KNOWN_DATACENTER_ASNS: ReadonlySet<string> = new Set([
  'AS16509', // Amazon AWS
  'AS14618', // Amazon AES
  'AS15169', // Google LLC / GCP
  'AS396982', // Google Cloud
  'AS8075', // Microsoft Azure
  'AS14061', // DigitalOcean
  'AS63949', // Akamai Connected Cloud / Linode
  'AS20473', // The Constant Company / Vultr / Choopa
  'AS24940', // Hetzner Online
  'AS16276', // OVH SAS
  'AS31898', // Oracle Cloud
  'AS12876', // Scaleway / Online SAS
  'AS9009', // M247
  'AS212238', // DataCamp Limited
  'AS60068', // DataCamp / CDN77
  'AS51167', // Contabo
  'AS13335', // Cloudflare
  'AS40676', // Psychz Networks
  'AS36352', // ColoCrossing
  'AS46562', // Performive / Total Server Solutions
]);

const PROXY_VPN_PATTERNS: readonly RegExp[] = [
  /\bnordvpn\b/i,
  /\bnordlayer\b/i,
  /\bmullvad\b/i,
  /\bexpressvpn\b/i,
  /\bsurfshark\b/i,
  /\bproton\s?vpn\b/i,
  /\bproton\s+ag\b/i,
  /\bprivate\s+internet\s+access\b/i,
  /\bcyberghost\b/i,
  /\bwindscribe\b/i,
  /\bivpn\b/i,
  /\bipvanish\b/i,
  /\bpurevpn\b/i,
  /\bvyprvpn\b/i,
  /\bhidemyass\b/i,
  /\btorguard\b/i,
  /\bairvpn\b/i,
  /\bbright\s?data\b/i,
  /\bluminati\b/i,
  /\boxylabs\b/i,
  /\bsmartproxy\b/i,
  /\bdecodo\b/i,
  /\biproyal\b/i,
  /\bpacketstream\b/i,
  /\bsoax\b/i,
  /\bwebshare\b/i,
  /\bnetnut\b/i,
  /\bgeosurf\b/i,
  /\bproxyrack\b/i,
  /\bproxy-cheap\b/i,
  /\bstormproxies\b/i,
  /\btor[\s-]?exit\b/i,
  /\btorproject\b/i,
  /\banonymizer\b/i,
  /\bexit[\s-]?node\b/i,
  /\bvpn\b/i,
  /\bprox(?:y|ies)\b/i,
];

const DATACENTER_HOSTING_PATTERNS: readonly RegExp[] = [
  /\bamazon(?:\.com|aws|\s+web\s+services|\s+technologies|\s+data\s+services)?\b/i,
  /\baws\b/i,
  /\bgoogle\s+cloud\b/i,
  /\bgoogle\s+llc\b/i,
  /\bgoogleusercontent\b/i,
  /\bgcp\b/i,
  /\bmicrosoft\s+(?:azure|corporation)\b/i,
  /\bazure\b/i,
  /\bdigitalocean\b/i,
  /\blinode\b/i,
  /\bakamai\s+connected\s+cloud\b/i,
  /\bvultr\b/i,
  /\bchoopa\b/i,
  /\bhetzner\b/i,
  /\bovh(?:cloud|\s+sas|\s+hosting)?\b/i,
  /\boracle\s+(?:cloud|corporation)\b/i,
  /\bscaleway\b/i,
  /\bonline\s+sas\b/i,
  /\bleaseweb\b/i,
  /\bcogent\b/i,
  /\bm247\b/i,
  /\bclouvider\b/i,
  /\bcontabo\b/i,
  /\bdatacamp\b/i,
  /\bpackethub\b/i,
  /\bpsychz\b/i,
  /\bsharktech\b/i,
  /\bcloudflare\b/i,
  /\balibaba\s+cloud\b/i,
  /\baliyun\b/i,
  /\btencent\s+cloud\b/i,
  /\bhuawei\s+cloud\b/i,
  /\bkamatera\b/i,
  /\bupcloud\b/i,
  /\brackspace\b/i,
  /\bsoftlayer\b/i,
  /\bibm\s+cloud\b/i,
  /\bequinix\b/i,
  /\bquadranet\b/i,
  /\bcolocrossing\b/i,
  /\bfrantech\b/i,
  /\bbuyvm\b/i,
  /\bhostinger\b/i,
  /\bionos\b/i,
  /\bfastly\b/i,
  /\bzenlayer\b/i,
  /\bserverius\b/i,
  /\bworldstream\b/i,
  /\bcdn77\b/i,
  /\bg-?core\b/i,
  /\bhosting\b/i,
  /\bdata\s?cent(?:er|re)s?\b/i,
  /\bservers?\b/i,
  /\bvps\b/i,
  /\bcloud\b/i,
  /\bcolocation\b/i,
  /\bcolo\b/i,
  /\bcompute-\d+\.amazonaws\.com\b/i,
  /\byour-server\.de\b/i,
  /\bcontaboserver\.net\b/i,
];

const MOBILE_CARRIER_PATTERNS: readonly RegExp[] = [
  /\bt-?mobile\b/i,
  /\bverizon\s+wireless\b/i,
  /\bcellco\s+partnership\b/i,
  /\bat&?t\s+mobility\b/i,
  /\bvodafone\b/i,
  /\borange\s+mobile\b/i,
  /\b(?:ntt\s+)?docomo\b/i,
  /\bsoftbank\s+mobile\b/i,
  /\bkddi\s+(?:mobile|au)\b/i,
  /\brakuten\s+mobile\b/i,
  /\bthree\s+uk\b/i,
  /\bhutchison\s+3g\b/i,
  /\bcricket\s+wireless\b/i,
  /\bus\s+cellular\b/i,
  /\bdish\s+wireless\b/i,
  /\brogers\s+wireless\b/i,
  /\btelus\s+mobility\b/i,
  /\bbell\s+mobility\b/i,
  /\bsk\s+telecom\b/i,
  /\bchina\s+mobile\b/i,
  /\bcellular\b/i,
  /\bwireless\b/i,
  /\bmobile\b/i,
  /\bmobility\b/i,
];

const BUSINESS_ORG_PATTERNS: readonly RegExp[] = [
  /\bbusiness\b/i,
  /\benterprise\b/i,
  /\buniversity\b/i,
  /\bcollege\b/i,
  /\beducation(?:al)?\b/i,
  /\bacademic\b/i,
  /\binstitute\s+of\s+technology\b/i,
];

const RESIDENTIAL_ISP_PATTERNS: readonly RegExp[] = [
  /\bcomcast\b/i,
  /\bxfinity\b/i,
  /\bcharter\b/i,
  /\bspectrum\b/i,
  /\bcox\b/i,
  /\bat&?t\s+(?:internet|services|u-?verse|corp)\b/i,
  /\bsbc\s+global\b/i,
  /\bverizon\s+(?:fios|online|internet)\b/i,
  /\bfrontier\b/i,
  /\bcenturylink\b/i,
  /\blumen\b/i,
  /\bgoogle\s+fiber\b/i,
  /\bstarlink\b/i,
  /\bbritish\s+telecommunications\b/i,
  /\bbt\b/i,
  /\bvirgin\s+media\b/i,
  /\bsky\s+uk\b/i,
  /\bdeutsche\s+telekom\b/i,
  /\bfree\s+sas\b/i,
  /\bproxad\b/i,
  /\brogers\b/i,
  /\bbell\s+canada\b/i,
  /\btelus\b/i,
  /\btelstra\b/i,
  /\bntt\b/i,
  /\bocn\b/i,
  /\bkt\b/i,
  /\bkorea\s+telecom\b/i,
  /\bsk\s+broadband\b/i,
  /\bbroadband\b/i,
  /\bcable\b/i,
  /\bfib(?:er|re)\b/i,
  /\btelecom(?:munications?)?\b/i,
  /\bcommunications\b/i,
  /\bisp\b/i,
];

function extractNormalizedAsnToken(asn: string | null | undefined): string | null {
  if (typeof asn !== 'string') return null;
  const trimmed = asn.trim();
  if (!trimmed) return null;
  const asMatch = /\bAS(\d+)\b/i.exec(trimmed);
  if (asMatch?.[1]) {
    return `AS${asMatch[1]}`;
  }
  if (/^\d+$/.test(trimmed)) {
    return `AS${trimmed}`;
  }
  return null;
}

export function classifyIpReputation(
  input: ClassifyIpReputationInput,
): ClassifyIpReputationResult {
  const asnToken = extractNormalizedAsnToken(input.asn);
  const combinedParts = [input.ispOrg, input.asn, input.hostname]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map((v) => v.trim());
  const combinedText = combinedParts.join(' ');

  if (!asnToken && !combinedText) {
    return { ipClass: 'unknown', reputationRisk: 'medium' };
  }

  // 1. Proxy / VPN providers take highest precedence (even if hosted on a datacenter ASN)
  if (combinedText && PROXY_VPN_PATTERNS.some((re) => re.test(combinedText))) {
    return { ipClass: 'proxy-vpn', reputationRisk: 'high' };
  }

  // 2. Well-known datacenter/cloud ASNs or hosting/cloud/server keywords
  if (
    (asnToken !== null && KNOWN_DATACENTER_ASNS.has(asnToken)) ||
    (combinedText && DATACENTER_HOSTING_PATTERNS.some((re) => re.test(combinedText)))
  ) {
    return { ipClass: 'datacenter-hosting', reputationRisk: 'high' };
  }

  // 3. Mobile carriers
  if (combinedText && MOBILE_CARRIER_PATTERNS.some((re) => re.test(combinedText))) {
    return { ipClass: 'mobile', reputationRisk: 'low' };
  }

  // 4. Business / Enterprise / Education (checked before residential so e.g. "Comcast Business" classifies as business)
  if (combinedText && BUSINESS_ORG_PATTERNS.some((re) => re.test(combinedText))) {
    return { ipClass: 'business', reputationRisk: 'medium' };
  }

  // 5. Residential consumer ISPs
  if (combinedText && RESIDENTIAL_ISP_PATTERNS.some((re) => re.test(combinedText))) {
    return { ipClass: 'residential-isp', reputationRisk: 'low' };
  }

  return { ipClass: 'unknown', reputationRisk: 'medium' };
}

export function extractGeoPayload(
  rawJson: string,
  options?: { allowPrivateExitIp?: boolean },
): ParsedGeoPayload {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('GeoIP endpoint returned non-JSON payload.');
  }

  if (!isRecord(parsed)) {
    throw new Error('GeoIP endpoint returned unexpected JSON shape.');
  }

  if (parsed.success === false) {
    const msg = nonEmptyString(parsed.message) ?? 'GeoIP lookup reported success=false';
    throw new Error(msg);
  }
  if (parsed.bogon === true) {
    throw new Error('GeoIP lookup reported bogon (non-routable/private) IP address.');
  }
  if (parsed.error === true) {
    const reason =
      nonEmptyString(parsed.reason) ??
      nonEmptyString(parsed.message) ??
      'GeoIP lookup reported error=true';
    throw new Error(reason);
  }
  if (typeof parsed.error === 'string' && parsed.error.trim().length > 0) {
    throw new Error(parsed.error.trim());
  }
  if (isRecord(parsed.error)) {
    const errDetail =
      nonEmptyString(parsed.error.message) ??
      nonEmptyString(parsed.error.title) ??
      'GeoIP lookup returned error payload';
    throw new Error(errDetail);
  }

  const rawIp = cleanGeoString(parsed.ip) ?? cleanGeoString(parsed.query);
  if (!rawIp) {
    throw new Error('GeoIP response did not include an exit IP address.');
  }
  const exitIp = stripHostBrackets(rawIp);
  if (net.isIP(exitIp) === 0) {
    throw new Error(`GeoIP response returned invalid IP address "${rawIp}".`);
  }
  if (!options?.allowPrivateExitIp && isForbiddenPrivateIp(exitIp)) {
    throw new Error(
      `GeoIP response returned forbidden private or reserved exit IP "${exitIp}".`,
    );
  }

  const rawCountry = cleanGeoString(parsed.country);
  const countryCode =
    normalizeIsoCountryCode(parsed.country_code) ??
    normalizeIsoCountryCode(parsed.countryCode) ??
    normalizeIsoCountryCode(parsed.country);

  const countryName =
    cleanGeoString(parsed.country_name) ??
    cleanGeoString(parsed.countryName) ??
    (rawCountry && !/^[A-Za-z]{2}$/.test(rawCountry) ? rawCountry : null);

  const city = cleanGeoString(parsed.city);

  let timezone: string | null = null;
  if (typeof parsed.timezone === 'string') {
    timezone = cleanGeoString(parsed.timezone);
  } else if (isRecord(parsed.timezone)) {
    timezone = cleanGeoString(parsed.timezone.id) ?? cleanGeoString(parsed.timezone.name);
  } else if (typeof parsed.time_zone === 'string') {
    timezone = cleanGeoString(parsed.time_zone);
  } else if (isRecord(parsed.time_zone)) {
    timezone = cleanGeoString(parsed.time_zone.name) ?? cleanGeoString(parsed.time_zone.id);
  }

  let asn: string | null = null;
  if (typeof parsed.asn === 'number' && Number.isFinite(parsed.asn)) {
    asn = `AS${parsed.asn}`;
  } else if (typeof parsed.asn === 'string') {
    asn = cleanGeoString(parsed.asn);
  }
  if (!asn && isRecord(parsed.connection)) {
    if (typeof parsed.connection.asn === 'number' && Number.isFinite(parsed.connection.asn)) {
      asn = `AS${parsed.connection.asn}`;
    } else if (typeof parsed.connection.asn === 'string') {
      asn = cleanGeoString(parsed.connection.asn);
    }
    if (!asn) {
      asn = cleanGeoString(parsed.connection.org);
    }
  }
  if (!asn) {
    asn =
      cleanGeoString(parsed.as) ??
      cleanGeoString(parsed.org) ??
      cleanGeoString(parsed.organization) ??
      cleanGeoString(parsed.organization_name);
  }

  let ispOrg: string | null = null;
  if (isRecord(parsed.connection)) {
    ispOrg =
      cleanIspOrgString(parsed.connection.isp) ?? cleanIspOrgString(parsed.connection.org);
  }
  if (!ispOrg) {
    ispOrg =
      cleanIspOrgString(parsed.isp) ??
      cleanIspOrgString(parsed.asOrganization) ??
      cleanIspOrgString(parsed.as_name) ??
      cleanIspOrgString(parsed.asname) ??
      cleanIspOrgString(parsed.organization_name) ??
      cleanIspOrgString(parsed.org) ??
      cleanIspOrgString(parsed.organization) ??
      cleanIspOrgString(parsed.as);
  }

  const hostname =
    cleanGeoString(parsed.hostname) ??
    cleanGeoString(parsed.reverse) ??
    cleanGeoString(parsed.rdns) ??
    cleanGeoString(parsed.domain) ??
    (isRecord(parsed.connection) ? cleanGeoString(parsed.connection.domain) : null);

  return {
    exitIp,
    countryCode,
    countryName,
    city,
    asn,
    timezone,
    ispOrg,
    hostname,
  };
}

function formatProxyHostForUrl(proxyHost: string): string {
  const trimmed = proxyHost.trim();
  return trimmed.includes(':') && !trimmed.startsWith('[') ? `[${trimmed}]` : trimmed;
}

function stripHostBrackets(host: string): string {
  return host.trim().replace(/^\[|\]$/g, '');
}

function executeRequestWithAgent(
  targetUrl: URL,
  agent: http.Agent,
  remainingTimeoutMs: number,
  totalTimeoutMs: number,
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const client = targetUrl.protocol === 'https:' ? https : http;
    let settled = false;

    const finish = (
      err: Error | null,
      res?: { statusCode: number; headers: http.IncomingHttpHeaders; body: string },
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else if (res) resolve(res);
    };

    const req = client.request(
      targetUrl,
      {
        method: 'GET',
        agent,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'curl/8.7.1',
          Connection: 'close',
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          totalBytes += chunk.length;
          if (totalBytes > MAX_GEO_RESPONSE_BYTES) {
            const err = new Error(
              `GeoIP response exceeded maximum size of ${MAX_GEO_RESPONSE_BYTES} bytes`,
            );
            req.destroy(err);
            finish(err);
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (!res.complete) {
            finish(new Error('GeoIP response stream ended prematurely before completion.'));
            return;
          }
          finish(null, {
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('aborted', () => {
          finish(new Error('GeoIP response stream was aborted by the remote server.'));
        });
        res.on('close', () => {
          if (!settled && !res.complete) {
            finish(new Error('GeoIP response stream closed prematurely before completion.'));
          }
        });
        res.on('error', (err) => finish(err));
      },
    );

    const effectiveTimeoutMs = Math.max(1, remainingTimeoutMs);
    const timer = setTimeout(() => {
      const err = new Error(`Proxy egress verification timed out after ${totalTimeoutMs}ms`);
      req.destroy(err);
      finish(err);
    }, effectiveTimeoutMs);

    req.on('error', (err) => finish(err));
    req.end();
  });
}

function executeHttpForwardProxyRequest(
  targetUrl: URL,
  proxyHost: string,
  mixedPort: number,
  remainingTimeoutMs: number,
  totalTimeoutMs: number,
  proxyAuth?: { username?: string; password?: string },
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (
      err: Error | null,
      res?: { statusCode: number; headers: http.IncomingHttpHeaders; body: string },
    ) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else if (res) resolve(res);
    };

    const headers: Record<string, string> = {
      Host: targetUrl.host,
      Accept: 'application/json',
      'User-Agent': 'curl/8.7.1',
      Connection: 'close',
    };
    if (proxyAuth && (proxyAuth.username !== undefined || proxyAuth.password !== undefined)) {
      const token = Buffer.from(
        `${proxyAuth.username ?? ''}:${proxyAuth.password ?? ''}`,
        'utf8',
      ).toString('base64');
      headers['Proxy-Authorization'] = `Basic ${token}`;
    }

    // Strictly connect ONLY to proxyHost:mixedPort using full absolute request-URI
    const req = http.request(
      {
        host: stripHostBrackets(proxyHost),
        port: mixedPort,
        method: 'GET',
        path: targetUrl.href,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          totalBytes += chunk.length;
          if (totalBytes > MAX_GEO_RESPONSE_BYTES) {
            const err = new Error(
              `GeoIP response exceeded maximum size of ${MAX_GEO_RESPONSE_BYTES} bytes`,
            );
            req.destroy(err);
            finish(err);
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (!res.complete) {
            finish(new Error('GeoIP response stream ended prematurely before completion.'));
            return;
          }
          finish(null, {
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('aborted', () => {
          finish(new Error('GeoIP response stream was aborted by the remote server.'));
        });
        res.on('close', () => {
          if (!settled && !res.complete) {
            finish(new Error('GeoIP response stream closed prematurely before completion.'));
          }
        });
        res.on('error', (err) => finish(err));
      },
    );

    const effectiveTimeoutMs = Math.max(1, remainingTimeoutMs);
    const timer = setTimeout(() => {
      const err = new Error(`Proxy egress verification timed out after ${totalTimeoutMs}ms`);
      req.destroy(err);
      finish(err);
    }, effectiveTimeoutMs);

    req.on('error', (err) => finish(err));
    req.end();
  });
}

function probeSocks5Handshake(
  proxyHost: string,
  proxyPort: number,
  deadlineMs: number,
  totalTimeoutMs: number,
  proxyAuth?: { username?: string; password?: string },
): Promise<void> {
  return new Promise((resolve, reject) => {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      reject(new Error(`Proxy egress verification timed out after ${totalTimeoutMs}ms`));
      return;
    }

    let settled = false;
    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve();
    };

    const socket = net.createConnection({
      host: stripHostBrackets(proxyHost),
      port: proxyPort,
    });

    const timer = setTimeout(() => {
      finish(new Error(`Proxy egress verification timed out after ${totalTimeoutMs}ms`));
    }, Math.max(1, remainingMs));

    const hasAuth = Boolean(
      proxyAuth && (proxyAuth.username !== undefined || proxyAuth.password !== undefined),
    );
    let stage: 'greeting' | 'auth' = 'greeting';
    let rxBuf = Buffer.alloc(0);

    socket.once('connect', () => {
      socket.write(
        hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]),
      );
    });

    socket.on('data', (chunk: Buffer) => {
      if (settled) return;
      rxBuf = Buffer.concat([rxBuf, chunk]);

      if (stage === 'greeting') {
        if (rxBuf.length < 2) return;
        const ver = rxBuf[0]!;
        const method = rxBuf[1]!;
        rxBuf = rxBuf.subarray(2);

        if (ver !== 0x05) {
          finish(
            new Error(
              `SOCKS5 handshake probe failed: expected version 0x05, received 0x${ver.toString(16)}.`,
            ),
          );
          return;
        }

        if (method === 0x00) {
          finish();
          return;
        }

        if (method === 0x02 && hasAuth) {
          const uBuf = Buffer.from(proxyAuth?.username ?? '', 'utf8');
          const pBuf = Buffer.from(proxyAuth?.password ?? '', 'utf8');
          if (uBuf.length > 255 || pBuf.length > 255) {
            finish(new Error('SOCKS5 handshake probe failed: credentials exceed 255 bytes.'));
            return;
          }
          stage = 'auth';
          socket.write(
            Buffer.concat([
              Buffer.from([0x01, uBuf.length]),
              uBuf,
              Buffer.from([pBuf.length]),
              pBuf,
            ]),
          );
        } else {
          finish(
            new Error(
              `SOCKS5 handshake probe failed: listener rejected authentication methods (0x${method.toString(16)}).`,
            ),
          );
          return;
        }
      }

      if (stage === 'auth') {
        if (rxBuf.length < 2) return;
        const authVer = rxBuf[0]!;
        const authStatus = rxBuf[1]!;
        if (authVer === 0x01 && authStatus === 0x00) {
          finish();
        } else {
          finish(
            new Error(
              `SOCKS5 handshake probe failed: username/password authentication rejected (status 0x${authStatus.toString(16)}).`,
            ),
          );
        }
      }
    });

    socket.once('end', () => {
      finish(new Error('SOCKS5 handshake probe failed: listener closed connection prematurely.'));
    });

    socket.once('close', () => {
      finish(new Error('SOCKS5 handshake probe failed: listener closed connection prematurely.'));
    });

    socket.once('error', (err) => {
      finish(err);
    });
  });
}

async function fetchJsonViaProxyOnly(
  rawEndpointUrl: string,
  proxyHost: string,
  mixedPort: number,
  proxyProtocol: 'http' | 'socks5',
  deadlineMs: number,
  totalTimeoutMs: number,
  proxyAuth?: { username?: string; password?: string },
): Promise<{ body: string; latencyMs: number }> {
  const start = performance.now();
  let currentUrl = new URL(rawEndpointUrl);
  const urlProxyHost = formatProxyHostForUrl(proxyHost);
  const authPrefix =
    proxyAuth && (proxyAuth.username !== undefined || proxyAuth.password !== undefined)
      ? `${encodeURIComponent(proxyAuth.username ?? '')}:${encodeURIComponent(proxyAuth.password ?? '')}@`
      : '';

  const createAgent = (remainingMs: number): http.Agent => {
    const effectiveTimeout = Math.max(1, remainingMs);
    if (proxyProtocol === 'socks5') {
      return new SocksProxyAgent(`socks5h://${authPrefix}${urlProxyHost}:${mixedPort}`, {
        timeout: effectiveTimeout,
      });
    }
    return new HttpsProxyAgent(`http://${authPrefix}${urlProxyHost}:${mixedPort}`, {
      timeout: effectiveTimeout,
    });
  };

  for (let redirectCount = 0; redirectCount <= 2; redirectCount++) {
    if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
      throw new Error(`Unsupported egress check URL protocol "${currentUrl.protocol}"`);
    }

    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Proxy egress verification timed out after ${totalTimeoutMs}ms`);
    }

    const agent = createAgent(remainingMs);
    let response: { statusCode: number; headers: http.IncomingHttpHeaders; body: string };
    try {
      try {
        response = await executeRequestWithAgent(
          currentUrl,
          agent,
          remainingMs,
          totalTimeoutMs,
        );
        // If a plain http:// endpoint was sent via CONNECT to a forward-only HTTP proxy that rejected CONNECT:
        if (
          currentUrl.protocol === 'http:' &&
          proxyProtocol === 'http' &&
          (response.statusCode === 400 ||
            response.statusCode === 405 ||
            response.statusCode === 501)
        ) {
          const fallbackRemainingMs = deadlineMs - Date.now();
          if (fallbackRemainingMs <= 0) {
            throw new Error(`Proxy egress verification timed out after ${totalTimeoutMs}ms`);
          }
          response = await executeHttpForwardProxyRequest(
            currentUrl,
            proxyHost,
            mixedPort,
            fallbackRemainingMs,
            totalTimeoutMs,
            proxyAuth,
          );
        }
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        const isProxyRefusedOrTimedOut =
          errMsg.includes('ECONNREFUSED') ||
          errMsg.includes('timed out') ||
          errMsg.includes('exceeded maximum size');
        if (
          currentUrl.protocol === 'http:' &&
          proxyProtocol === 'http' &&
          !isProxyRefusedOrTimedOut
        ) {
          const fallbackRemainingMs = deadlineMs - Date.now();
          if (fallbackRemainingMs <= 0) {
            throw new Error(`Proxy egress verification timed out after ${totalTimeoutMs}ms`);
          }
          response = await executeHttpForwardProxyRequest(
            currentUrl,
            proxyHost,
            mixedPort,
            fallbackRemainingMs,
            totalTimeoutMs,
            proxyAuth,
          );
        } else {
          throw err;
        }
      }
    } finally {
      agent.destroy();
    }

    if (
      (response.statusCode === 301 ||
        response.statusCode === 302 ||
        response.statusCode === 303 ||
        response.statusCode === 307 ||
        response.statusCode === 308) &&
      typeof response.headers.location === 'string'
    ) {
      currentUrl = resolveRedirectUrl(currentUrl, response.headers.location);
      continue;
    }

    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw new Error(`GeoIP endpoint ${currentUrl.href} returned HTTP ${response.statusCode}`);
    }

    const latencyMs = Math.max(1, Math.round(performance.now() - start));
    return { body: response.body, latencyMs };
  }

  throw new Error('Too many redirects from GeoIP endpoint.');
}

function formatProxyConnectionError(
  err: unknown,
  proxyHost: string,
  mixedPort: number,
): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes('ECONNREFUSED')) {
    const formattedHost = formatProxyHostForUrl(proxyHost);
    return `Connection refused by dedicated proxy listener ${formattedHost}:${mixedPort} (fail-closed). Ensure the proxy is running; for encrypted protocols (VLESS/VMess/Trojan/Hysteria2/TUIC/SS), install the mihomo binary at <workDir>/bin/mihomo or /opt/homebrew/bin/mihomo.`;
  }
  return msg;
}

const SERVICE_MATRIX_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const SERVICE_MATRIX_MAX_CACHE_ENTRIES = 256;
const DEFAULT_SERVICE_PROBE_TIMEOUT_MS = 3_500;
const MAX_PROBE_CONNECT_HEADER_BYTES = 16 * 1024;
const MAX_PROBE_HTTP_HEADER_BYTES = 32 * 1024;
const MAX_PROBE_BODY_SNIPPET_BYTES = 8 * 1024;
const EARLY_BODY_SUFFICIENT_BYTES = 4 * 1024;

interface ServiceMatrixCacheEntry {
  expiresAtMs: number;
  matrix: EgressServiceReachabilityMatrix;
}

const serviceReachabilityCache = new Map<string, ServiceMatrixCacheEntry>();

export function clearServiceReachabilityCache(): void {
  serviceReachabilityCache.clear();
}

function cloneServiceMatrix(
  matrix: EgressServiceReachabilityMatrix,
): EgressServiceReachabilityMatrix {
  return {
    checkedAt: matrix.checkedAt,
    claudeWeb: { ...matrix.claudeWeb },
    anthropicApi: { ...matrix.anthropicApi },
    googleOauth: { ...matrix.googleOauth },
    stripeCheckout: { ...matrix.stripeCheckout },
    cloudflareTurnstile: { ...matrix.cloudflareTurnstile },
  };
}

function truncateProbeDetail(detail: string | null | undefined): string | null {
  if (typeof detail !== 'string') return null;
  const normalized = detail.replace(/\s+/g, ' ').trim();
  if (!normalized) return null;
  return normalized.length <= 240 ? normalized : `${normalized.slice(0, 237)}...`;
}

function normalizeHttpStatus(code: number | null | undefined): number | null {
  if (typeof code !== 'number' || !Number.isInteger(code) || code < 100 || code > 599) {
    return null;
  }
  return code;
}

function normalizeLatencyMs(ms: number | null | undefined): number | null {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return null;
  return Math.max(0, Math.round(ms));
}

function formatProbeErrorDetail(err: unknown): string {
  if (err && typeof err === 'object') {
    const e = err as NodeJS.ErrnoException & { reason?: string };
    const code = typeof e.code === 'string' && e.code.trim() ? e.code.trim() : '';
    const msg = typeof e.message === 'string' && e.message.trim() ? e.message.trim() : '';
    if (code && msg && !msg.includes(code)) {
      return `${code}: ${msg}`;
    }
    if (msg) return msg;
    if (code) return code;
  }
  return String(err);
}

function getHeaderLower(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string {
  const lowerName = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lowerName) continue;
    if (Array.isArray(v)) return v.join(', ').toLowerCase();
    if (typeof v === 'string') return v.toLowerCase();
  }
  return '';
}

function parseRawHttpHeadersBlock(headerBlock: string): {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
} | null {
  const lines = headerBlock.split('\r\n');
  const statusLine = lines[0] ?? '';
  const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/i.exec(statusLine);
  if (!statusMatch?.[1]) {
    return null;
  }
  const statusCode = Number.parseInt(statusMatch[1], 10);
  const headers: Record<string, string | string[] | undefined> = {};
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i]!;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    const existing = headers[key];
    if (existing === undefined) {
      headers[key] = val;
    } else if (Array.isArray(existing)) {
      existing.push(val);
    } else {
      headers[key] = [existing, val];
    }
  }
  return { statusCode, headers };
}

function safeDestroySocket(socket: net.Socket | tls.TLSSocket | null): void {
  if (!socket) return;
  try {
    if (socket.listenerCount('error') === 0) {
      socket.on('error', () => {
        // swallow post-cleanup socket error events
      });
    }
    if (!socket.destroyed) {
      socket.destroy();
    }
  } catch {
    // ignore cleanup errors
  }
}

function probeHttpsUrlViaConnectProxy(
  req: ServiceProbeRequest,
  insecureTestTls = false,
): Promise<ServiceProbeRawOutcome> {
  return new Promise((resolve) => {
    const startMs = performance.now();
    const elapsedMs = () => Math.max(1, Math.round(performance.now() - startMs));
    const timeoutMs = Math.max(10, Math.trunc(req.timeoutMs));

    let targetUrl: URL;
    try {
      targetUrl = new URL(req.url);
    } catch {
      resolve({
        kind: 'connect-error',
        httpStatus: null,
        detail: `Invalid probe URL "${req.url}"`,
        latencyMs: elapsedMs(),
      });
      return;
    }

    if (targetUrl.protocol !== 'https:') {
      resolve({
        kind: 'connect-error',
        httpStatus: null,
        detail: `Unsupported probe protocol "${targetUrl.protocol}"`,
        latencyMs: elapsedMs(),
      });
      return;
    }

    const targetHost = stripHostBrackets(targetUrl.hostname);
    const targetPort = targetUrl.port ? Number.parseInt(targetUrl.port, 10) : 443;
    const formattedTargetHost = net.isIPv6(targetHost) ? `[${targetHost}]` : targetHost;
    const hostHeader =
      targetPort === 443 ? formattedTargetHost : `${formattedTargetHost}:${targetPort}`;
    const requestPath = `${targetUrl.pathname || '/'}${targetUrl.search || ''}`;

    let settled = false;
    let rawSocket: net.Socket | null = null;
    let tlsSocket: tls.TLSSocket | null = null;

    const finish = (outcome: ServiceProbeRawOutcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      safeDestroySocket(tlsSocket);
      safeDestroySocket(rawSocket);
      resolve(outcome);
    };

    const timer = setTimeout(() => {
      finish({
        kind: 'timeout',
        detail: `Timed out after ${timeoutMs}ms`,
        latencyMs: elapsedMs(),
      });
    }, timeoutMs);

    // Strictly connect ONLY to the profile's loopback HTTP CONNECT proxy (NEVER direct internet)
    rawSocket = net.createConnection({
      host: stripHostBrackets(req.proxyHost),
      port: req.mixedPort,
    });

    let connectBuf = Buffer.alloc(0);
    const headerDelimiter = Buffer.from('\r\n\r\n');
    let connectDone = false;

    const onRawError = (err: Error) => {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ETIMEDOUT') {
        finish({
          kind: 'timeout',
          detail: formatProbeErrorDetail(err),
          latencyMs: elapsedMs(),
        });
        return;
      }
      finish({
        kind: connectDone ? 'tls-error' : 'connect-error',
        httpStatus: null,
        detail: formatProbeErrorDetail(err),
        latencyMs: elapsedMs(),
      });
    };

    const onRawEarlyClose = () => {
      if (!connectDone) {
        finish({
          kind: 'connect-error',
          httpStatus: null,
          detail: 'Proxy closed connection before CONNECT completed',
          latencyMs: elapsedMs(),
        });
      }
    };

    const onConnectData = (chunk: Buffer) => {
      if (settled || connectDone) return;
      connectBuf = Buffer.concat([connectBuf, chunk]);
      const delimIdx = connectBuf.indexOf(headerDelimiter);
      if (delimIdx === -1) {
        if (connectBuf.length > MAX_PROBE_CONNECT_HEADER_BYTES) {
          finish({
            kind: 'connect-error',
            httpStatus: null,
            detail: 'Proxy CONNECT headers exceeded limit',
            latencyMs: elapsedMs(),
          });
        }
        return;
      }

      const headerBlock = connectBuf.subarray(0, delimIdx).toString('latin1');
      const remainder = connectBuf.subarray(delimIdx + headerDelimiter.length);
      connectBuf = Buffer.alloc(0);

      const parsedConnect = parseRawHttpHeadersBlock(headerBlock);
      if (!parsedConnect) {
        finish({
          kind: 'connect-error',
          httpStatus: null,
          detail: 'Proxy returned malformed CONNECT response',
          latencyMs: elapsedMs(),
        });
        return;
      }

      if (parsedConnect.statusCode !== 200) {
        finish({
          kind: 'connect-error',
          httpStatus: parsedConnect.statusCode,
          detail: `Proxy CONNECT rejected (HTTP ${parsedConnect.statusCode})`,
          latencyMs: elapsedMs(),
        });
        return;
      }

      connectDone = true;
      rawSocket!.off('data', onConnectData);
      rawSocket!.off('close', onRawEarlyClose);
      rawSocket!.off('end', onRawEarlyClose);
      rawSocket!.off('error', onRawError);

      if (remainder.length > 0 && !rawSocket!.destroyed) {
        rawSocket!.unshift(remainder);
      }

      // Upgrade tunneled socket to TLS with HTTP/1.1 ALPN so we receive plain HTTP/1.1 framing
      tlsSocket = tls.connect({
        socket: rawSocket!,
        servername: net.isIP(targetHost) ? undefined : targetHost,
        rejectUnauthorized: !insecureTestTls,
        ALPNProtocols: ['http/1.1'],
      });

      let httpHeaderParsed = false;
      let httpStatus = 0;
      let httpHeaders: Record<string, string | string[] | undefined> = {};
      let contentLength: number | null = null;
      let isChunked = false;
      let rxHeaderBuf = Buffer.alloc(0);
      const bodyChunks: Buffer[] = [];
      let bodyBytes = 0;

      const completeHttp = () => {
        finish({
          kind: 'http',
          httpStatus,
          headers: httpHeaders,
          bodySnippet: Buffer.concat(bodyChunks, bodyBytes).toString('utf8'),
          latencyMs: elapsedMs(),
        });
      };

      const handlePostConnectError = (err: Error) => {
        if (settled) return;
        if (httpHeaderParsed) {
          completeHttp();
          return;
        }
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'ETIMEDOUT') {
          finish({
            kind: 'timeout',
            detail: formatProbeErrorDetail(err),
            latencyMs: elapsedMs(),
          });
          return;
        }
        finish({
          kind: 'tls-error',
          detail: formatProbeErrorDetail(err),
          latencyMs: elapsedMs(),
        });
      };

      rawSocket!.on('error', handlePostConnectError);

      const appendBodyBytes = (slice: Buffer) => {
        if (slice.length > 0 && bodyBytes < MAX_PROBE_BODY_SNIPPET_BYTES) {
          const allowed = Math.min(slice.length, MAX_PROBE_BODY_SNIPPET_BYTES - bodyBytes);
          bodyChunks.push(slice.subarray(0, allowed));
          bodyBytes += allowed;
        }

        if (httpStatus === 204 || httpStatus === 304) {
          completeHttp();
          return;
        }
        if (contentLength !== null && bodyBytes >= Math.min(contentLength, MAX_PROBE_BODY_SNIPPET_BYTES)) {
          completeHttp();
          return;
        }
        if (bodyBytes >= EARLY_BODY_SUFFICIENT_BYTES) {
          completeHttp();
          return;
        }
        if (isChunked && bodyBytes >= 5) {
          const preview = Buffer.concat(bodyChunks, bodyBytes).toString('latin1');
          if (preview.includes('0\r\n\r\n')) {
            completeHttp();
          }
        }
      };

      tlsSocket.once('secureConnect', () => {
        if (settled || !tlsSocket || tlsSocket.destroyed) return;
        const reqLines = [
          `GET ${requestPath} HTTP/1.1`,
          `Host: ${hostHeader}`,
          'User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
          'Accept: */*',
          'Accept-Encoding: identity',
          'Connection: close',
        ];
        tlsSocket.write(`${reqLines.join('\r\n')}\r\n\r\n`);
      });

      tlsSocket.on('data', (dataChunk: Buffer) => {
        if (settled) return;
        if (!httpHeaderParsed) {
          rxHeaderBuf = Buffer.concat([rxHeaderBuf, dataChunk]);
          const idx = rxHeaderBuf.indexOf(headerDelimiter);
          if (idx === -1) {
            if (rxHeaderBuf.length > MAX_PROBE_HTTP_HEADER_BYTES) {
              finish({
                kind: 'tls-error',
                detail: 'HTTP response headers exceeded limit',
                latencyMs: elapsedMs(),
              });
            }
            return;
          }
          const rawHeaderText = rxHeaderBuf.subarray(0, idx).toString('latin1');
          const trailingBody = rxHeaderBuf.subarray(idx + headerDelimiter.length);
          rxHeaderBuf = Buffer.alloc(0);

          const parsed = parseRawHttpHeadersBlock(rawHeaderText);
          if (!parsed) {
            finish({
              kind: 'tls-error',
              detail: 'Remote server returned malformed HTTP response',
              latencyMs: elapsedMs(),
            });
            return;
          }

          httpHeaderParsed = true;
          httpStatus = parsed.statusCode;
          httpHeaders = parsed.headers;

          const clRaw = getHeaderLower(httpHeaders, 'content-length');
          if (/^\d+$/.test(clRaw)) {
            contentLength = Number.parseInt(clRaw, 10);
          }
          const teRaw = getHeaderLower(httpHeaders, 'transfer-encoding');
          isChunked = teRaw.includes('chunked');

          if (httpStatus === 204 || httpStatus === 304 || contentLength === 0) {
            completeHttp();
            return;
          }
          appendBodyBytes(trailingBody);
          return;
        }

        appendBodyBytes(dataChunk);
      });

      tlsSocket.on('error', handlePostConnectError);

      const onTlsEndedOrClosed = () => {
        if (settled) return;
        if (httpHeaderParsed) {
          completeHttp();
          return;
        }
        finish({
          kind: 'tls-error',
          detail: 'Connection closed prematurely before HTTP response',
          latencyMs: elapsedMs(),
        });
      };

      tlsSocket.once('end', onTlsEndedOrClosed);
      tlsSocket.once('close', onTlsEndedOrClosed);
    };

    rawSocket.once('connect', () => {
      if (settled || !rawSocket || rawSocket.destroyed) return;
      const lines = [
        `CONNECT ${formattedTargetHost}:${targetPort} HTTP/1.1`,
        `Host: ${formattedTargetHost}:${targetPort}`,
        'Proxy-Connection: close',
      ];
      if (
        req.proxyAuth &&
        (req.proxyAuth.username !== undefined || req.proxyAuth.password !== undefined)
      ) {
        const token = Buffer.from(
          `${req.proxyAuth.username ?? ''}:${req.proxyAuth.password ?? ''}`,
          'utf8',
        ).toString('base64');
        lines.push(`Proxy-Authorization: Basic ${token}`);
      }
      rawSocket.write(`${lines.join('\r\n')}\r\n\r\n`);
    });

    rawSocket.on('data', onConnectData);
    rawSocket.on('error', onRawError);
    rawSocket.once('end', onRawEarlyClose);
    rawSocket.once('close', onRawEarlyClose);
  });
}

function isCloudflareChallengeResponse(
  httpStatus: number,
  headers: Record<string, string | string[] | undefined>,
  bodySnippet: string,
): boolean {
  if (httpStatus !== 403 && httpStatus !== 429 && httpStatus !== 503) {
    return false;
  }
  const cfMitigated = getHeaderLower(headers, 'cf-mitigated');
  if (cfMitigated.includes('challenge')) {
    return true;
  }
  const lowerBody = bodySnippet.toLowerCase();
  return (
    lowerBody.includes('just a moment') ||
    lowerBody.includes('challenge-platform') ||
    lowerBody.includes('_cf_chl_opt') ||
    lowerBody.includes('cf-browser-verification')
  );
}

function isAcceptableOkHttpStatus(
  serviceKey: ServiceMatrixKey,
  hostLabel: string,
  httpStatus: number,
): boolean {
  if (httpStatus >= 200 && httpStatus <= 299) {
    return true;
  }
  if (serviceKey === 'anthropicApi') {
    return httpStatus === 400 || httpStatus === 401 || httpStatus === 404 || httpStatus === 405;
  }
  if (serviceKey === 'googleOauth') {
    return httpStatus === 301 || httpStatus === 302 || httpStatus === 304 || httpStatus === 307 || httpStatus === 308;
  }
  if (serviceKey === 'stripeCheckout') {
    if (hostLabel === 'api.stripe.com') {
      return httpStatus === 400 || httpStatus === 401 || httpStatus === 404 || httpStatus === 405;
    }
    return httpStatus === 301 || httpStatus === 302 || httpStatus === 304 || httpStatus === 307 || httpStatus === 308;
  }
  return httpStatus === 301 || httpStatus === 302 || httpStatus === 304 || httpStatus === 307 || httpStatus === 308;
}

function classifySingleServiceProbeOutcome(
  serviceKey: ServiceMatrixKey,
  hostLabel: string,
  outcome: ServiceProbeRawOutcome,
): EgressServiceProbeItem {
  if (outcome.kind === 'timeout') {
    return EgressServiceProbeItemSchema.parse({
      status: 'timeout',
      httpStatus: null,
      latencyMs: normalizeLatencyMs(outcome.latencyMs),
      detail: truncateProbeDetail(outcome.detail ? `${hostLabel}: ${outcome.detail}` : `${hostLabel}: timed out`),
    });
  }

  if (outcome.kind === 'tls-error') {
    return EgressServiceProbeItemSchema.parse({
      status: 'tls-blocked',
      httpStatus: null,
      latencyMs: normalizeLatencyMs(outcome.latencyMs),
      detail: truncateProbeDetail(`${hostLabel}: ${outcome.detail}`),
    });
  }

  if (outcome.kind === 'connect-error') {
    const connectStatus = normalizeHttpStatus(outcome.httpStatus);
    const status: EgressServiceProbeStatus =
      connectStatus === 407 ? 'http-blocked' : 'tls-blocked';
    return EgressServiceProbeItemSchema.parse({
      status,
      httpStatus: connectStatus,
      latencyMs: normalizeLatencyMs(outcome.latencyMs),
      detail: truncateProbeDetail(`${hostLabel}: ${outcome.detail}`),
    });
  }

  const httpStatus = normalizeHttpStatus(outcome.httpStatus);
  const latencyMs = normalizeLatencyMs(outcome.latencyMs);
  if (httpStatus === null) {
    return EgressServiceProbeItemSchema.parse({
      status: 'tls-blocked',
      httpStatus: null,
      latencyMs,
      detail: truncateProbeDetail(`${hostLabel}: invalid HTTP status ${String(outcome.httpStatus)}`),
    });
  }

  if (isCloudflareChallengeResponse(httpStatus, outcome.headers, outcome.bodySnippet)) {
    return EgressServiceProbeItemSchema.parse({
      status: 'challenged',
      httpStatus,
      latencyMs,
      detail: truncateProbeDetail(`${hostLabel}: Cloudflare challenge (HTTP ${httpStatus})`),
    });
  }

  if (httpStatus === 403 || httpStatus === 407 || httpStatus === 451) {
    return EgressServiceProbeItemSchema.parse({
      status: 'http-blocked',
      httpStatus,
      latencyMs,
      detail: truncateProbeDetail(`${hostLabel}: HTTP ${httpStatus} blocked`),
    });
  }

  if (isAcceptableOkHttpStatus(serviceKey, hostLabel, httpStatus)) {
    return EgressServiceProbeItemSchema.parse({
      status: 'ok',
      httpStatus,
      latencyMs,
      detail: null,
    });
  }

  return EgressServiceProbeItemSchema.parse({
    status: 'http-blocked',
    httpStatus,
    latencyMs,
    detail: truncateProbeDetail(`${hostLabel}: HTTP ${httpStatus}`),
  });
}

const PROBE_FAILURE_PRIORITY: Record<EgressServiceProbeStatus, number> = {
  'tls-blocked': 5,
  timeout: 4,
  challenged: 3,
  'http-blocked': 2,
  skipped: 1,
  ok: 0,
};

function combineStripeProbeItems(
  jsItem: EgressServiceProbeItem,
  apiItem: EgressServiceProbeItem,
): EgressServiceProbeItem {
  const latencyCandidates = [jsItem.latencyMs, apiItem.latencyMs].filter(
    (v): v is number => typeof v === 'number',
  );
  const combinedLatency =
    latencyCandidates.length > 0 ? Math.max(...latencyCandidates) : null;

  if (jsItem.status === 'ok' && apiItem.status === 'ok') {
    return EgressServiceProbeItemSchema.parse({
      status: 'ok',
      httpStatus: jsItem.httpStatus ?? apiItem.httpStatus,
      latencyMs: combinedLatency,
      detail: null,
    });
  }

  const jsPriority = PROBE_FAILURE_PRIORITY[jsItem.status];
  const apiPriority = PROBE_FAILURE_PRIORITY[apiItem.status];
  const dominant = jsPriority >= apiPriority ? jsItem : apiItem;
  const failureDetails: string[] = [];
  if (jsItem.status !== 'ok') {
    failureDetails.push(jsItem.detail ?? `js.stripe.com: ${jsItem.status}`);
  }
  if (apiItem.status !== 'ok') {
    failureDetails.push(apiItem.detail ?? `api.stripe.com: ${apiItem.status}`);
  }

  return EgressServiceProbeItemSchema.parse({
    status: dominant.status,
    httpStatus: dominant.httpStatus,
    latencyMs: combinedLatency,
    detail: truncateProbeDetail(failureDetails.join('; ')),
  });
}

const SERVICE_PROBE_ENDPOINTS = {
  claudeWeb: { url: 'https://claude.ai/robots.txt', hostLabel: 'claude.ai' },
  anthropicApi: { url: 'https://api.anthropic.com/', hostLabel: 'api.anthropic.com' },
  googleOauth: {
    url: 'https://accounts.google.com/generate_204',
    hostLabel: 'accounts.google.com',
  },
  stripeJs: { url: 'https://js.stripe.com/v3/', hostLabel: 'js.stripe.com' },
  stripeApi: { url: 'https://api.stripe.com/', hostLabel: 'api.stripe.com' },
  cloudflareTurnstile: {
    url: 'https://challenges.cloudflare.com/turnstile/v0/api.js',
    hostLabel: 'challenges.cloudflare.com',
  },
} as const;

export async function probeServiceReachabilityMatrix(
  mixedPort: number,
  options?: ProbeServiceReachabilityMatrixOptions,
): Promise<EgressServiceReachabilityMatrix> {
  const rawProxyHost = options?.proxyHost?.trim() || '127.0.0.1';
  const proxyHost = stripHostBrackets(rawProxyHost);
  if (proxyHost !== '127.0.0.1' && proxyHost !== '::1') {
    throw new Error(
      `Refusing to probe service reachability through non-loopback proxyHost "${rawProxyHost}". Only 127.0.0.1 or ::1 is permitted.`,
    );
  }
  const timeoutMs = Math.max(10, Math.trunc(options?.timeoutMs ?? DEFAULT_SERVICE_PROBE_TIMEOUT_MS));
  const nowFn = options?.now ?? (() => Date.now());
  const nowMs = nowFn();

  if (!Number.isInteger(mixedPort) || mixedPort < 1 || mixedPort > 65535) {
    const skippedItem = EgressServiceProbeItemSchema.parse({
      status: 'skipped',
      httpStatus: null,
      latencyMs: null,
      detail: `Invalid dedicated proxy port: ${String(mixedPort)}`,
    });
    return EgressServiceReachabilityMatrixSchema.parse({
      checkedAt: new Date(nowMs).toISOString(),
      claudeWeb: { ...skippedItem },
      anthropicApi: { ...skippedItem },
      googleOauth: { ...skippedItem },
      stripeCheckout: { ...skippedItem },
      cloudflareTurnstile: { ...skippedItem },
    });
  }

  const bypassCache = options?.forceRefresh === true || options?.customProbeFn !== undefined;
  const normalizedIpKey = options?.exitIpCacheKey?.trim() || 'default';
  const cacheKey = `${stripHostBrackets(proxyHost)}:${mixedPort}::${normalizedIpKey}`;

  if (!bypassCache) {
    const cached = serviceReachabilityCache.get(cacheKey);
    if (cached) {
      if (cached.expiresAtMs > nowMs) {
        return cloneServiceMatrix(cached.matrix);
      }
      serviceReachabilityCache.delete(cacheKey);
    }
  }

  const executeProbe: ServiceProbeFunction =
    options?.customProbeFn ??
    ((req) => probeHttpsUrlViaConnectProxy(req, options?.insecureTestTls === true));

  const runSingle = async (
    serviceKey: ServiceMatrixKey,
    endpoint: { url: string; hostLabel: string },
  ): Promise<EgressServiceProbeItem> => {
    try {
      const raw = await executeProbe({
        serviceKey,
        url: endpoint.url,
        proxyHost,
        mixedPort,
        timeoutMs,
        proxyAuth: options?.proxyAuth,
      });
      return classifySingleServiceProbeOutcome(serviceKey, endpoint.hostLabel, raw);
    } catch (err) {
      return classifySingleServiceProbeOutcome(serviceKey, endpoint.hostLabel, {
        kind: 'tls-error',
        detail: formatProbeErrorDetail(err),
        latencyMs: null,
      });
    }
  };

  const [claudeWeb, anthropicApi, googleOauth, stripeCheckout, cloudflareTurnstile] =
    await Promise.all([
      runSingle('claudeWeb', SERVICE_PROBE_ENDPOINTS.claudeWeb),
      runSingle('anthropicApi', SERVICE_PROBE_ENDPOINTS.anthropicApi),
      runSingle('googleOauth', SERVICE_PROBE_ENDPOINTS.googleOauth),
      Promise.all([
        runSingle('stripeCheckout', SERVICE_PROBE_ENDPOINTS.stripeJs),
        runSingle('stripeCheckout', SERVICE_PROBE_ENDPOINTS.stripeApi),
      ]).then(([jsItem, apiItem]) => combineStripeProbeItems(jsItem, apiItem)),
      runSingle('cloudflareTurnstile', SERVICE_PROBE_ENDPOINTS.cloudflareTurnstile),
    ]);

  const matrix = EgressServiceReachabilityMatrixSchema.parse({
    checkedAt: new Date(nowFn()).toISOString(),
    claudeWeb,
    anthropicApi,
    googleOauth,
    stripeCheckout,
    cloudflareTurnstile,
  });

  if (options?.customProbeFn === undefined) {
    if (serviceReachabilityCache.size >= SERVICE_MATRIX_MAX_CACHE_ENTRIES) {
      for (const [k, entry] of serviceReachabilityCache.entries()) {
        if (entry.expiresAtMs <= nowMs) {
          serviceReachabilityCache.delete(k);
        }
      }
      if (serviceReachabilityCache.size >= SERVICE_MATRIX_MAX_CACHE_ENTRIES) {
        const oldestKey = serviceReachabilityCache.keys().next().value;
        if (oldestKey !== undefined) {
          serviceReachabilityCache.delete(oldestKey);
        }
      }
    }
    serviceReachabilityCache.set(cacheKey, {
      expiresAtMs: nowFn() + SERVICE_MATRIX_CACHE_TTL_MS,
      matrix: cloneServiceMatrix(matrix),
    });
  }

  return matrix;
}

export async function verifyExitThroughProxy(
  options: VerifyExitOptions,
): Promise<EgressCheckResult> {
  const proxyHost = options.proxyHost ?? '127.0.0.1';
  const mixedPort = options.mixedPort;
  const proxyProtocol = options.proxyProtocol ?? 'http';
  const localeMode = options.localeMode ?? 'en_US';
  const timeoutMs = options.timeoutMs ?? 14_000;
  const rawEndpoints =
    options.endpointUrls && options.endpointUrls.length > 0
      ? options.endpointUrls
      : DEFAULT_EGRESS_ENDPOINTS;

  const rawProviderOffset = options.providerOffset ?? options.rotateProviderOffset ?? 0;
  const normalizedOffset =
    Number.isFinite(rawProviderOffset) && rawEndpoints.length > 0
      ? ((Math.trunc(rawProviderOffset) % rawEndpoints.length) + rawEndpoints.length) %
        rawEndpoints.length
      : 0;
  const endpoints =
    normalizedOffset === 0
      ? rawEndpoints
      : [...rawEndpoints.slice(normalizedOffset), ...rawEndpoints.slice(0, normalizedOffset)];

  if (!Number.isInteger(mixedPort) || mixedPort < 1 || mixedPort > 65535) {
    return EgressCheckResultSchema.parse({
      ok: false,
      exitIp: null,
      countryCode: null,
      countryName: null,
      city: null,
      asn: null,
      timezone: null,
      alignedLocale: null,
      alignedBrowserLang: null,
      latencyMs: null,
      checkedAt: new Date().toISOString(),
      error: `Invalid dedicated proxy port: ${String(mixedPort)}`,
    });
  }

  let savedAlignmentFailure: EgressCheckResult | null = null;
  let lastErrorMsg = 'No egress check endpoints configured.';
  const deadlineMs = Date.now() + timeoutMs;

  if (options.verifySocks5Handshake === true) {
    try {
      await probeSocks5Handshake(
        proxyHost,
        mixedPort,
        deadlineMs,
        timeoutMs,
        options.proxyAuth,
      );
    } catch (err) {
      return EgressCheckResultSchema.parse({
        ok: false,
        exitIp: null,
        countryCode: null,
        countryName: null,
        city: null,
        asn: null,
        timezone: null,
        alignedLocale: null,
        alignedBrowserLang: null,
        latencyMs: null,
        checkedAt: new Date().toISOString(),
        error: formatProxyConnectionError(err, proxyHost, mixedPort),
      });
    }
  }

  for (let i = 0; i < endpoints.length; i++) {
    const endpointUrl = endpoints[i]!;
    const remainingTotalMs = deadlineMs - Date.now();
    if (remainingTotalMs <= 0) {
      lastErrorMsg = `Proxy egress verification timed out after ${timeoutMs}ms`;
      break;
    }
    const remainingEndpoints = endpoints.length - i;
    const minAttemptFloorMs = Math.min(2500, Math.ceil(timeoutMs / endpoints.length));
    const perAttemptBudgetMs =
      endpoints.length > 1
        ? Math.min(
            remainingTotalMs,
            Math.max(minAttemptFloorMs, Math.ceil(remainingTotalMs / remainingEndpoints)),
          )
        : remainingTotalMs;
    const attemptDeadlineMs = Date.now() + perAttemptBudgetMs;
    try {
      const { body, latencyMs } = await fetchJsonViaProxyOnly(
        endpointUrl,
        proxyHost,
        mixedPort,
        proxyProtocol,
        attemptDeadlineMs,
        perAttemptBudgetMs,
        options.proxyAuth,
      );
      const geo = extractGeoPayload(body, {
        allowPrivateExitIp: options.allowPrivateExitIp,
      });
      const reputation = classifyIpReputation({
        asn: geo.asn,
        ispOrg: geo.ispOrg,
        hostname: geo.hostname,
      });

      const expectedCc = options.expectedCountryCode?.trim().toUpperCase() ?? null;
      if (expectedCc) {
        if (geo.countryCode === null) {
          lastErrorMsg = `Exit country mismatch: expected "${expectedCc}", but proxy exited in "UNKNOWN" (IP ${geo.exitIp}).`;
          savedAlignmentFailure = EgressCheckResultSchema.parse({
            ok: false,
            exitIp: geo.exitIp,
            countryCode: null,
            countryName: geo.countryName,
            city: geo.city,
            asn: geo.asn,
            timezone: geo.timezone,
            alignedLocale: null,
            alignedBrowserLang: null,
            latencyMs,
            checkedAt: new Date().toISOString(),
            error: lastErrorMsg,
            ispOrg: geo.ispOrg,
            ipClass: reputation.ipClass,
            reputationRisk: reputation.reputationRisk,
          });
          continue;
        }
        if (geo.countryCode !== expectedCc) {
          return EgressCheckResultSchema.parse({
            ok: false,
            exitIp: geo.exitIp,
            countryCode: geo.countryCode,
            countryName: geo.countryName,
            city: geo.city,
            asn: geo.asn,
            timezone: geo.timezone,
            alignedLocale: null,
            alignedBrowserLang: null,
            latencyMs,
            checkedAt: new Date().toISOString(),
            error: `Exit country mismatch: expected "${expectedCc}", but proxy exited in "${geo.countryCode}" (IP ${geo.exitIp}).`,
            ispOrg: geo.ispOrg,
            ipClass: reputation.ipClass,
            reputationRisk: reputation.reputationRisk,
          });
        }
      }

      try {
        const aligned = resolveAlignedGeoLocale(
          {
            timezone: geo.timezone,
            countryCode: geo.countryCode,
          },
          localeMode,
        );

        let serviceMatrix: EgressServiceReachabilityMatrix | undefined;
        if (options.probeServiceMatrix === true) {
          serviceMatrix = await probeServiceReachabilityMatrix(mixedPort, {
            proxyHost,
            proxyAuth: options.proxyAuth,
            timeoutMs: options.serviceMatrixTimeoutMs,
            exitIpCacheKey: geo.exitIp,
            forceRefresh: options.forceServiceMatrixRefresh,
            customProbeFn: options.customServiceProbeFn,
            insecureTestTls: options.insecureTestTls,
          });
        }

        return EgressCheckResultSchema.parse({
          ok: true,
          exitIp: geo.exitIp,
          countryCode: geo.countryCode,
          countryName: geo.countryName,
          city: geo.city,
          asn: geo.asn,
          timezone: aligned.tz,
          alignedLocale: aligned.posixLocale,
          alignedBrowserLang: aligned.browserLang,
          latencyMs,
          checkedAt: new Date().toISOString(),
          error: null,
          ispOrg: geo.ispOrg,
          ipClass: reputation.ipClass,
          reputationRisk: reputation.reputationRisk,
          ...(serviceMatrix !== undefined ? { serviceMatrix } : {}),
        });
      } catch (alignErr) {
        const failure = EgressCheckResultSchema.parse({
          ok: false,
          exitIp: geo.exitIp,
          countryCode: geo.countryCode,
          countryName: geo.countryName,
          city: geo.city,
          asn: geo.asn,
          timezone: geo.timezone,
          alignedLocale: null,
          alignedBrowserLang: null,
          latencyMs,
          checkedAt: new Date().toISOString(),
          error:
            alignErr instanceof GeoAlignmentError || alignErr instanceof Error
              ? alignErr.message
              : String(alignErr),
          ispOrg: geo.ispOrg,
          ipClass: reputation.ipClass,
          reputationRisk: reputation.reputationRisk,
        });
        savedAlignmentFailure = failure;
        // If an explicit invalid timezone was returned (e.g. "+08:00"), fail closed immediately
        if (geo.timezone !== null) {
          return failure;
        }
        // Otherwise if timezone field was omitted by this provider, try next fallback endpoint if available
      }
    } catch (err) {
      lastErrorMsg = formatProxyConnectionError(err, proxyHost, mixedPort);
    }
  }

  if (savedAlignmentFailure) {
    return savedAlignmentFailure;
  }

  return EgressCheckResultSchema.parse({
    ok: false,
    exitIp: null,
    countryCode: null,
    countryName: null,
    city: null,
    asn: null,
    timezone: null,
    alignedLocale: null,
    alignedBrowserLang: null,
    latencyMs: null,
    checkedAt: new Date().toISOString(),
    error: lastErrorMsg,
  });
}

export const verifyProxyEgress = verifyExitThroughProxy;

async function lookupAllBounded(
  hostname: string,
  timeoutMs: number,
): Promise<dns.LookupAddress[] | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const lookupPromise = dns.promises
      .lookup(hostname, { all: true, verbatim: true })
      .catch(() => null);
    const timeoutPromise = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), Math.max(1, timeoutMs));
    });
    const result = await Promise.race([lookupPromise, timeoutPromise]);
    return result;
  } catch {
    return null;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export async function probeNodeTcpLatency(
  node: Pick<ProxyNode, 'server' | 'port'>,
  timeoutMs = 4000,
  options?: ProbeNodeTcpLatencyOptions,
): Promise<number | null> {
  if (
    !node.server ||
    !Number.isInteger(node.port) ||
    node.port < 1 ||
    node.port > 65535 ||
    !Number.isFinite(timeoutMs) ||
    timeoutMs <= 0
  ) {
    return null;
  }

  const host = stripHostBrackets(node.server);
  if (!host) {
    return null;
  }

  const allowPrivateTestTarget = options?.allowPrivateTestTarget === true;
  const connectFn = options?.connectImpl ?? net.createConnection;
  const deadlineMs = Date.now() + timeoutMs;

  let dialCandidates: Array<{ host: string; family?: 4 | 6 }> = [{ host }];

  if (!allowPrivateTestTarget) {
    if (isPrivateOrLocalHostname(host)) {
      return null;
    }

    const ipVersion = net.isIP(host);
    if (ipVersion !== 0) {
      if (isForbiddenPrivateIp(host)) {
        return null;
      }
      dialCandidates = [{ host, family: ipVersion === 6 ? 6 : 4 }];
    } else {
      const remainingDnsMs = deadlineMs - Date.now();
      if (remainingDnsMs <= 0) {
        return null;
      }
      const resolved = await lookupAllBounded(host, remainingDnsMs);
      if (!resolved || resolved.length === 0) {
        return null;
      }
      // Fail closed if ANY resolved A/AAAA record points to a private, loopback, or metadata IP
      if (resolved.some((entry) => isForbiddenPrivateIp(entry.address))) {
        return null;
      }

      // Prefer IPv4 (family === 4) first, then fall back to IPv6 (family === 6)
      const seenAddresses = new Set<string>();
      const ipv4Candidates: Array<{ host: string; family: 4 | 6 }> = [];
      const ipv6Candidates: Array<{ host: string; family: 4 | 6 }> = [];
      for (const entry of resolved) {
        if (seenAddresses.has(entry.address)) continue;
        seenAddresses.add(entry.address);
        if (entry.family === 4) {
          ipv4Candidates.push({ host: entry.address, family: 4 });
        } else {
          ipv6Candidates.push({ host: entry.address, family: 6 });
        }
      }
      dialCandidates = [...ipv4Candidates, ...ipv6Candidates];
    }
  }

  for (let idx = 0; idx < dialCandidates.length; idx++) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      return null;
    }
    const candidate = dialCandidates[idx]!;
    const remainingCandidates = dialCandidates.length - idx;
    const attemptTimeoutMs = Math.max(1, Math.ceil(remainingMs / remainingCandidates));
    const attemptStart = performance.now();

    const connectedElapsed = await new Promise<number | null>((resolve) => {
      let settled = false;

      const socket = connectFn({
        host: candidate.host,
        port: node.port,
        ...(candidate.family !== undefined ? { family: candidate.family } : {}),
      });

      const finish = (result: number | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        resolve(result);
      };

      const timer = setTimeout(() => {
        finish(null);
      }, attemptTimeoutMs);

      socket.once('connect', () => {
        const elapsed = Math.max(1, Math.round(performance.now() - attemptStart));
        finish(elapsed);
      });

      socket.once('error', () => {
        finish(null);
      });
    });

    if (connectedElapsed !== null) {
      return connectedElapsed;
    }
  }

  return null;
}
