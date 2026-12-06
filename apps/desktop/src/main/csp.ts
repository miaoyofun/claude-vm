import crypto from 'node:crypto';
import {
  isPrivateOrLocalHostname,
  type Profile,
  type RuntimeInstanceInfo,
} from '@claudedeck/shared';

export const GUEST_CLIPBOARD_CROSS_PROFILE_TTL_MS = 120_000;

export const CSP_META_TAG_REGEX = /<meta\b(?=[^>]*\bhttp-equiv=(["'])Content-Security-Policy\1)[^>]*>/i;

export interface GuestClipboardWriteRecord {
  sha256: string;
  senderId?: number;
  originKey?: string;
  at: number;
}

export function hashClipboardTextSha256(text: string): string {
  const canonical = text.replace(/\r\n?/g, '\n');
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Enforces focus gating and cross-profile auto-relay protection for `CLIPBOARD_READ_TEXT`.
 * - Denies reads (`''`) when no trusted Claude-VM window is focused (unless `isSmokeTest`).
 * - Blocks automatic background/focus clipboard reads (`!userInitiated`) for as long as the
 *   current host clipboard SHA-256 matches text written by a DIFFERENT `originKey`
 *   (or fallback `webContents.id`), preventing Guest A's clipboard write from auto-syncing into Guest B.
 */
export function evaluateHostClipboardReadGuard(params: {
  boundedText: string;
  senderId?: number;
  originKey?: string;
  hasFocusedWindow: boolean;
  isSmokeTest: boolean;
  lastGuestClipWrite: GuestClipboardWriteRecord | null;
  rawOptions?: unknown;
  nowMs?: number;
}): string {
  if (!params.isSmokeTest && !params.hasFocusedWindow) {
    return '';
  }
  if (!params.boundedText) {
    return '';
  }

  const userInitiated =
    typeof params.rawOptions === 'object' &&
    params.rawOptions !== null &&
    !Array.isArray(params.rawOptions) &&
    (params.rawOptions as { userInitiated?: unknown }).userInitiated === true;

  if (!userInitiated && params.lastGuestClipWrite !== null) {
    const lastWrite = params.lastGuestClipWrite;
    const effectiveWriterOrigin =
      lastWrite.originKey ?? `wc:${String(lastWrite.senderId ?? '')}`;
    const effectiveReaderOrigin =
      params.originKey ?? `wc:${String(params.senderId ?? '')}`;
    if (effectiveWriterOrigin !== effectiveReaderOrigin) {
      const currentSha256 = hashClipboardTextSha256(params.boundedText);
      if (currentSha256 === lastWrite.sha256) {
        return '';
      }
    }
  }

  return params.boundedText;
}

/**
 * Strips sensitive host/account metadata before returning a profile DTO to a single-profile VNC popout frame.
 */
export function redactProfileForPopout(profile: Profile): Profile {
  return {
    ...profile,
    notes: '',
    authorizedMounts: [],
    remoteVps: null,
    geo: {
      ...profile.geo,
      resolvedExitIp: null,
      resolvedAsn: null,
    },
    proxy: {
      ...profile.proxy,
      targetId: null,
    },
    claudeAccount: {
      ...profile.claudeAccount,
      email: null,
    },
    lastError: null,
  };
}

/**
 * Strips host filesystem paths, launch commands, VM/session IDs, and guest environment variables before
 * returning runtime status to a single-profile VNC popout frame while preserving VNC connection fields.
 */
export function redactRuntimeStatusForPopout(
  status: RuntimeInstanceInfo | null,
): RuntimeInstanceInfo | null {
  if (!status) {
    return null;
  }
  return {
    ...status,
    bundleDir: '',
    limaVmName: null,
    claudeCodeLaunchCmd: null,
    codeSessionId: null,
    mountedPaths: [],
    appliedEnv: {},
  };
}

function isAllowedPinnedViewNavigationUrl(
  expectedView: 'vnc-popout' | 'translator-companion',
  targetUrl: string,
  profileId: string,
  allowedIndexFilePathname: string,
  allowedDevOrigin: string | null,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!targetUrl || !profileId) {
    return false;
  }
  try {
    const parsed = new URL(targetUrl);
    if (
      parsed.searchParams.get('view') !== expectedView ||
      parsed.searchParams.get('profileId') !== profileId
    ) {
      return false;
    }
    if (allowedDevOrigin) {
      return parsed.origin === allowedDevOrigin;
    }
    if (parsed.protocol !== 'file:') {
      return false;
    }
    const normalizePathname = (pathname: string): string =>
      platform === 'win32' ? pathname.toLowerCase() : pathname;
    return normalizePathname(parsed.pathname) === normalizePathname(allowedIndexFilePathname);
  } catch {
    return false;
  }
}

/**
 * Pins VNC popout window top-level navigations strictly to the exact `?view=vnc-popout&profileId=<id>` URL.
 */
export function isAllowedPopoutNavigationUrl(
  targetUrl: string,
  profileId: string,
  allowedIndexFilePathname: string,
  allowedDevOrigin: string | null,
  platform: NodeJS.Platform = process.platform,
): boolean {
  return isAllowedPinnedViewNavigationUrl(
    'vnc-popout',
    targetUrl,
    profileId,
    allowedIndexFilePathname,
    allowedDevOrigin,
    platform,
  );
}

/**
 * Pins translator companion window top-level navigations strictly to the exact
 * `?view=translator-companion&profileId=<id>` URL.
 */
export function isAllowedCompanionNavigationUrl(
  targetUrl: string,
  profileId: string,
  allowedIndexFilePathname: string,
  allowedDevOrigin: string | null,
  platform: NodeJS.Platform = process.platform,
): boolean {
  return isAllowedPinnedViewNavigationUrl(
    'translator-companion',
    targetUrl,
    profileId,
    allowedIndexFilePathname,
    allowedDevOrigin,
    platform,
  );
}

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

    if (!parsed.host || !/^(?:[a-z0-9.-]+|\[[0-9a-f:]+\])(?::\d{1,5})?$/i.test(parsed.host)) {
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
