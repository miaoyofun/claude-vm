import { isPrivateOrLocalHostname, type Profile } from '@claudedeck/shared';

const BASE_CONNECT_SOURCES = [
  "'self'",
  'ws://127.0.0.1:*',
  'ws://localhost:*',
  'wss://127.0.0.1:*',
  'wss://localhost:*',
] as const;

/**
 * Extracts exact, deduplicated, public `wss://<host>` origins from configured remote VPS profiles.
 * Rejects malformed URLs, non-wss schemes, embedded credentials, wildcard/meta characters,
 * and private/local/loopback/metadata hostnames.
 */
export function extractAllowedRemoteWssOrigins(profiles: readonly Profile[]): Set<string> {
  const origins = new Set<string>();

  for (const profile of profiles) {
    const rawUrl = profile.remoteVps?.endpointUrl?.trim();
    if (!rawUrl) {
      continue;
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }

    if (parsed.protocol !== 'wss:' || parsed.username || parsed.password) {
      continue;
    }

    const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
    if (!rawHostname || isPrivateOrLocalHostname(rawHostname)) {
      continue;
    }

    if (!parsed.host || /[\s;,'"*]/.test(parsed.host)) {
      continue;
    }

    origins.add(`wss://${parsed.host}`);
  }

  return origins;
}

/**
 * Builds the dynamic HTTP response Content-Security-Policy for the main desktop console.
 * Never emits a blanket `wss:` wildcard or `ws://[::1]:*`; instead, authorizes only loopback
 * WebSockets plus exact, deduplicated, public `wss://<host>` origins from configured remote VPS profiles.
 */
export function buildMainConsoleCsp(profiles: readonly Profile[]): string {
  const connectSources = new Set<string>(BASE_CONNECT_SOURCES);

  for (const origin of extractAllowedRemoteWssOrigins(profiles)) {
    connectSources.add(origin);
  }

  return (
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "font-src 'self' data:",
      `connect-src ${Array.from(connectSources).join(' ')}`,
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
      "form-action 'self'",
    ].join('; ') + ';'
  );
}

/**
 * Fail-closed live request filter for the main desktop console session.
 * - Always allows `file:` (local packaged assets) and `devtools:` (only when `trustedDevOrigin` is set).
 * - For `http:`/`https:`, allows ONLY `trustedDevOrigin` (when set, with no embedded credentials).
 * - For `ws:`/`wss:`, allows loopback `127.0.0.1` / `localhost` (any port), `trustedDevOrigin` host
 *   (for Vite HMR in dev), OR an exact configured public `wss://<host>` origin currently present in `profiles`.
 * - Rejects everything else (arbitrary `wss://`, private/metadata hosts, IPv6 `[::1]`, external `http:`/`https:`).
 */
export function isAllowedMainConsoleRequestUrl(
  rawUrl: string,
  profiles: readonly Profile[],
  trustedDevOrigin?: string | null,
): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }

  let parsedDevOrigin: URL | null = null;
  const trimmedDevOrigin = trustedDevOrigin?.trim();
  if (trimmedDevOrigin) {
    try {
      const devUrl = new URL(trimmedDevOrigin);
      if (
        (devUrl.protocol === 'http:' || devUrl.protocol === 'https:') &&
        !devUrl.username &&
        !devUrl.password
      ) {
        parsedDevOrigin = devUrl;
      }
    } catch {
      parsedDevOrigin = null;
    }
  }

  if (parsed.protocol === 'file:') {
    return true;
  }

  if (parsed.protocol === 'devtools:') {
    return parsedDevOrigin !== null;
  }

  if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
    if (parsedDevOrigin === null || parsed.username || parsed.password) {
      return false;
    }
    return parsed.origin === parsedDevOrigin.origin;
  }

  if (parsed.protocol === 'ws:' || parsed.protocol === 'wss:') {
    if (parsed.username || parsed.password) {
      return false;
    }

    if (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') {
      return true;
    }

    if (parsedDevOrigin !== null && parsed.host === parsedDevOrigin.host) {
      return true;
    }

    if (parsed.protocol === 'wss:') {
      const allowedRemoteOrigins = extractAllowedRemoteWssOrigins(profiles);
      return allowedRemoteOrigins.has(`wss://${parsed.host}`);
    }

    return false;
  }

  return false;
}
