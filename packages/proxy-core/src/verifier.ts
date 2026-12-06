import * as dns from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import { performance } from 'node:perf_hooks';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { SocksProxyAgent } from 'socks-proxy-agent';
import {
  EgressCheckResultSchema,
  GeoAlignmentError,
  isForbiddenPrivateIp,
  isPrivateOrLocalHostname,
  resolveAlignedGeoLocale,
  type EgressCheckResult,
  type LocaleMode,
  type ProxyNode,
} from '@claudedeck/shared';

export interface ProbeNodeTcpLatencyOptions {
  /** Test-only override allowing loopback/private TCP targets in unit tests; MUST default to false. */
  allowPrivateTestTarget?: boolean;
  /** Optional custom socket dialer for deterministic multi-record unit testing. */
  connectImpl?: (options: net.NetConnectOpts) => net.Socket;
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
  endpointUrls?: readonly string[]; // defaults to ['https://ipwho.is/', 'https://ipapi.co/json/']
  /** Test-only override allowing private/loopback/reserved exit IPs in GeoIP responses; defaults to false. */
  allowPrivateExitIp?: boolean;
  /** When true, also verifies mixed-port SOCKS5 handshake support within the deadline. */
  verifySocks5Handshake?: boolean;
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

interface ParsedGeoPayload {
  exitIp: string;
  countryCode: string | null;
  countryName: string | null;
  city: string | null;
  asn: string | null;
  timezone: string | null;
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

  return {
    exitIp,
    countryCode,
    countryName,
    city,
    asn,
    timezone,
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

export async function verifyExitThroughProxy(
  options: VerifyExitOptions,
): Promise<EgressCheckResult> {
  const proxyHost = options.proxyHost ?? '127.0.0.1';
  const mixedPort = options.mixedPort;
  const proxyProtocol = options.proxyProtocol ?? 'http';
  const localeMode = options.localeMode ?? 'en_US';
  const timeoutMs = options.timeoutMs ?? 14_000;
  const endpoints =
    options.endpointUrls && options.endpointUrls.length > 0
      ? options.endpointUrls
      : DEFAULT_EGRESS_ENDPOINTS;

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
