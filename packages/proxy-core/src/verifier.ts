import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import { performance } from 'node:perf_hooks';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { SocksProxyAgent } from 'socks-proxy-agent';
import {
  EgressCheckResultSchema,
  GeoAlignmentError,
  resolveAlignedGeoLocale,
  type EgressCheckResult,
  type LocaleMode,
  type ProxyNode,
} from '@claudedeck/shared';

export interface VerifyExitOptions {
  proxyHost?: string; // defaults to '127.0.0.1'
  mixedPort: number;
  proxyProtocol?: 'http' | 'socks5'; // defaults to 'http'
  expectedCountryCode?: string | null;
  localeMode?: LocaleMode;
  timeoutMs?: number;
  endpointUrls?: readonly string[]; // defaults to ['https://ipwho.is/', 'https://ipapi.co/json/']
}

const DEFAULT_EGRESS_ENDPOINTS: readonly string[] = [
  'https://ipwho.is/',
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

function nonEmptyString(val: unknown): string | null {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

interface ParsedGeoPayload {
  exitIp: string;
  countryCode: string | null;
  countryName: string | null;
  city: string | null;
  asn: string | null;
  timezone: string | null;
}

function extractGeoPayload(rawJson: string): ParsedGeoPayload {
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
  if (parsed.error === true) {
    const reason = nonEmptyString(parsed.reason) ?? 'GeoIP lookup reported error=true';
    throw new Error(reason);
  }

  const exitIp = nonEmptyString(parsed.ip) ?? nonEmptyString(parsed.query);
  if (!exitIp) {
    throw new Error('GeoIP response did not include an exit IP address.');
  }

  const rawCountry = nonEmptyString(parsed.country);
  const rawCountryCode =
    nonEmptyString(parsed.country_code) ??
    nonEmptyString(parsed.countryCode) ??
    (rawCountry && /^[A-Za-z]{2}$/.test(rawCountry) ? rawCountry : null);
  const countryCode = rawCountryCode ? rawCountryCode.toUpperCase() : null;

  const countryName =
    nonEmptyString(parsed.country_name) ??
    nonEmptyString(parsed.countryName) ??
    (rawCountry && rawCountry.length > 2 ? rawCountry : null);

  const city = nonEmptyString(parsed.city);

  let timezone: string | null = null;
  if (typeof parsed.timezone === 'string') {
    timezone = nonEmptyString(parsed.timezone);
  } else if (isRecord(parsed.timezone)) {
    timezone = nonEmptyString(parsed.timezone.id) ?? nonEmptyString(parsed.timezone.name);
  } else if (typeof parsed.time_zone === 'string') {
    timezone = nonEmptyString(parsed.time_zone);
  } else if (isRecord(parsed.time_zone)) {
    timezone = nonEmptyString(parsed.time_zone.name) ?? nonEmptyString(parsed.time_zone.id);
  }

  let asn: string | null = null;
  if (typeof parsed.asn === 'number') {
    asn = `AS${parsed.asn}`;
  } else if (typeof parsed.asn === 'string' && parsed.asn.trim()) {
    asn = parsed.asn.trim();
  } else if (isRecord(parsed.connection)) {
    if (typeof parsed.connection.asn === 'number') {
      asn = `AS${parsed.connection.asn}`;
    } else if (typeof parsed.connection.asn === 'string' && parsed.connection.asn.trim()) {
      asn = parsed.connection.asn.trim();
    } else {
      asn = nonEmptyString(parsed.connection.org);
    }
  }
  if (!asn) {
    asn = nonEmptyString(parsed.as) ?? nonEmptyString(parsed.org);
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

function executeRequestWithAgent(
  targetUrl: URL,
  agent: http.Agent,
  timeoutMs: number,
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
          finish(null, {
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('error', (err) => finish(err));
      },
    );

    const timer = setTimeout(() => {
      req.destroy(new Error(`Proxy egress verification timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    req.on('error', (err) => finish(err));
    req.end();
  });
}

function executeHttpForwardProxyRequest(
  targetUrl: URL,
  proxyHost: string,
  mixedPort: number,
  timeoutMs: number,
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

    // Strictly connect ONLY to proxyHost:mixedPort using full absolute request-URI
    const req = http.request(
      {
        host: proxyHost,
        port: mixedPort,
        method: 'GET',
        path: targetUrl.href,
        headers: {
          Host: targetUrl.host,
          Accept: 'application/json',
          'User-Agent': 'curl/8.7.1',
          Connection: 'close',
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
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
          finish(null, {
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('error', (err) => finish(err));
      },
    );

    const timer = setTimeout(() => {
      req.destroy(new Error(`Proxy egress verification timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    req.on('error', (err) => finish(err));
    req.end();
  });
}

async function fetchJsonViaProxyOnly(
  rawEndpointUrl: string,
  proxyHost: string,
  mixedPort: number,
  proxyProtocol: 'http' | 'socks5',
  timeoutMs: number,
): Promise<{ body: string; latencyMs: number }> {
  const start = performance.now();
  let currentUrl = new URL(rawEndpointUrl);

  const createAgent = (): http.Agent => {
    if (proxyProtocol === 'socks5') {
      return new SocksProxyAgent(`socks5h://${proxyHost}:${mixedPort}`, {
        timeout: timeoutMs,
      });
    }
    return new HttpsProxyAgent(`http://${proxyHost}:${mixedPort}`, {
      timeout: timeoutMs,
    });
  };

  for (let redirectCount = 0; redirectCount <= 2; redirectCount++) {
    if (currentUrl.protocol !== 'http:' && currentUrl.protocol !== 'https:') {
      throw new Error(`Unsupported egress check URL protocol "${currentUrl.protocol}"`);
    }

    const agent = createAgent();
    let response: { statusCode: number; headers: http.IncomingHttpHeaders; body: string };
    try {
      try {
        response = await executeRequestWithAgent(currentUrl, agent, timeoutMs);
        // If a plain http:// endpoint was sent via CONNECT to a forward-only HTTP proxy that rejected CONNECT:
        if (
          currentUrl.protocol === 'http:' &&
          proxyProtocol === 'http' &&
          (response.statusCode === 400 ||
            response.statusCode === 405 ||
            response.statusCode === 501)
        ) {
          response = await executeHttpForwardProxyRequest(
            currentUrl,
            proxyHost,
            mixedPort,
            timeoutMs,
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
          response = await executeHttpForwardProxyRequest(
            currentUrl,
            proxyHost,
            mixedPort,
            timeoutMs,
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
    return `Connection refused by dedicated proxy listener ${proxyHost}:${mixedPort} (fail-closed). Ensure the proxy is running; for encrypted protocols (VLESS/VMess/Trojan/Hysteria2/TUIC/SS), install the mihomo binary at <workDir>/bin/mihomo or /opt/homebrew/bin/mihomo.`;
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
  const timeoutMs = options.timeoutMs ?? 8000;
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

  for (const endpointUrl of endpoints) {
    try {
      const { body, latencyMs } = await fetchJsonViaProxyOnly(
        endpointUrl,
        proxyHost,
        mixedPort,
        proxyProtocol,
        timeoutMs,
      );
      const geo = extractGeoPayload(body);

      const expectedCc = options.expectedCountryCode?.trim().toUpperCase() ?? null;
      if (expectedCc) {
        if (!geo.countryCode || geo.countryCode !== expectedCc) {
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
            error: `Exit country mismatch: expected "${expectedCc}", but proxy exited in "${geo.countryCode ?? 'UNKNOWN'}" (IP ${geo.exitIp}).`,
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

export function probeNodeTcpLatency(
  node: Pick<ProxyNode, 'server' | 'port'>,
  timeoutMs = 4000,
): Promise<number | null> {
  if (
    !node.server ||
    !Number.isInteger(node.port) ||
    node.port < 1 ||
    node.port > 65535
  ) {
    return Promise.resolve(null);
  }

  return new Promise((resolve) => {
    const start = performance.now();
    let settled = false;

    const socket = net.createConnection({
      host: node.server,
      port: node.port,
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
    }, timeoutMs);

    socket.once('connect', () => {
      const elapsed = Math.max(1, Math.round(performance.now() - start));
      finish(elapsed);
    });

    socket.once('error', () => {
      finish(null);
    });
  });
}
