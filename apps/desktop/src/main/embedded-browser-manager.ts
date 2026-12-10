import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { WebPreferences } from 'electron';
import type { z } from 'zod/v3';
import {
  EmbeddedBrowserBoundsSchema,
  EmbeddedBrowserDownloadItemSchema,
  EmbeddedBrowserFindStateSchema,
  EmbeddedBrowserLoadErrorSchema,
  EmbeddedBrowserStateSnapshotSchema,
  EmbeddedBrowserTabSchema,
  EmbeddedOAuthRelayEventSchema,
  ManageEmbeddedBrowserInputSchema,
  WorkbenchNavigationEventSchema,
  type AlignedGeoLocale,
  type EmbeddedBrowserBounds,
  type EmbeddedBrowserDownloadItem,
  type EmbeddedBrowserFindState,
  type EmbeddedBrowserLoadError,
  type EmbeddedBrowserRedirectSource,
  type EmbeddedBrowserStateSnapshot,
  type EmbeddedBrowserTab,
  type EmbeddedOAuthRelayEvent,
  type IsolatedWindowTarget,
  type ManageEmbeddedBrowserInput,
  type Profile,
  type WorkbenchNavigationEvent,
  type WorkbenchViewId,
} from '@claudedeck/shared';
import {
  buildSelfTestDataUrl,
  escapeHtml,
  isAllowedIsolatedNavigationUrl,
  resolveProfilePartition,
  validateStrictPublicHttpsUrl,
  type AttachedIsolatedAntiDetectHandle,
  type IsolatedWindowManager,
  type IsolatedWindowSessionLike,
  type IsolatedWindowWebContentsLike,
  type PreparedIsolatedProfileSession,
} from './isolated-window-manager.js';

export const MAX_EMBEDDED_TABS_PER_PROFILE = 16;
export const DEFAULT_EMBEDDED_NEW_TAB_URL = 'https://www.google.com/';
export const MAX_EMBEDDED_DOWNLOADS_PER_PROFILE = 20;
export const MIN_EMBEDDED_ZOOM_FACTOR = 0.5;
export const MAX_EMBEDDED_ZOOM_FACTOR = 2.0;
export const EMBEDDED_ZOOM_STEP = 0.1;
export const DEFAULT_OAUTH_AUTO_CLOSE_DELAY_MS = 1500;
const DOWNLOAD_PROGRESS_THROTTLE_MS = 150;
const MAX_DOWNLOAD_FILENAME_LENGTH = 180;
const WINDOWS_RESERVED_FILENAME_REGEX = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

export type ManageEmbeddedBrowserCommandInput = z.input<typeof ManageEmbeddedBrowserInputSchema>;

export const STRICT_CLAUDE_PROTOCOL_REGEX =
  /^claude:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/;

const LOOPBACK_HTTP_AUTHORITY_REGEX =
  /^http:\/\/(localhost|127\.0\.0\.1|\[::1\]):(\d{1,5})(?:[/?#]|$)/i;

const EXPLICIT_SCHEME_SLASH_REGEX = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const NON_HIERARCHICAL_FORBIDDEN_SCHEME_REGEX =
  /^(?:javascript|data|file|about|blob|mailto|tel|chrome|devtools|view-source|ws|wss|ftp):/i;
const OAUTH_DEDUP_WINDOW_MS = 1000;

function hasAsciiControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export interface EmbeddedBrowserContentViewLike {
  readonly children?: readonly unknown[];
  addChildView(view: unknown, index?: number): void;
  removeChildView(view: unknown): void;
}

export interface HostBaseWindowLike {
  readonly contentView: EmbeddedBrowserContentViewLike;
  readonly webContents?: {
    isDestroyed?(): boolean;
    getZoomFactor?(): number;
  };
  isDestroyed(): boolean;
}

export interface EmbeddedWebContentsNavigationHistoryLike {
  canGoBack(): boolean;
  canGoForward(): boolean;
  goBack(): void;
  goForward(): void;
}

export interface EmbeddedTabWebContentsLike extends IsolatedWindowWebContentsLike {
  isDestroyed?(): boolean;
  isFocused?(): boolean;
  getTitle?(): string;
  isLoading?(): boolean;
  canGoBack?(): boolean;
  canGoForward?(): boolean;
  goBack?(): void;
  goForward?(): void;
  reload?(): void;
  stop?(): void;
  undo?(): void;
  redo?(): void;
  cut?(): void;
  copy?(): void;
  paste?(): void;
  selectAll?(): void;
  findInPage?(
    text: string,
    options?: {
      forward?: boolean;
      findNext?: boolean;
      matchCase?: boolean;
    },
  ): number;
  stopFindInPage?(action: 'clearSelection' | 'keepSelection' | 'activateSelection'): void;
  setZoomFactor?(factor: number): void;
  getZoomFactor?(): number;
  close?(opts?: { waitForBeforeUnload?: boolean }): void;
  destroy?(): void;
  focus?(): void;
  readonly navigationHistory?: EmbeddedWebContentsNavigationHistoryLike;
}

export interface EmbeddedDownloadItemLike {
  getFilename(): string;
  setSavePath(savePath: string): void;
  getSavePath?(): string;
  getTotalBytes(): number;
  getReceivedBytes(): number;
  cancel?(): void;
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  once?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export interface EmbeddedWebContentsViewLike {
  readonly webContents: EmbeddedTabWebContentsLike;
  setBounds(bounds: EmbeddedBrowserBounds): void;
  getBounds?(): EmbeddedBrowserBounds;
  setVisible?(visible: boolean): void;
  getVisible?(): boolean;
  setBackgroundColor?(color: string): void;
}

export type EmbeddedWebPreferences = WebPreferences & {
  navigateOnDrop?: boolean;
};

export interface EmbeddedWebContentsViewConstructorOptions {
  webPreferences?: EmbeddedWebPreferences;
}

export interface EmbeddedElectronRuntimeLike {
  app?: {
    isPackaged?: boolean;
    getName?(): string;
    getPath?(name: string): string;
  };
  shell?: {
    showItemInFolder(fullPath: string): void;
  };
  WebContentsView?: new (
    options?: EmbeddedWebContentsViewConstructorOptions,
  ) => EmbeddedWebContentsViewLike;
  session?: {
    fromPartition(partition: string): IsolatedWindowSessionLike;
  };
}

export interface LoopbackOAuthCallbackParams {
  profileId: string;
  url: string;
  source: EmbeddedBrowserRedirectSource;
}

export interface LoopbackOAuthCallbackResult {
  ok: boolean;
  statusCode: number | null;
  bodyPreview?: string;
  deliveredClaudeProtocol?: boolean;
  error?: string | null;
}

export interface ClaudeProtocolCallbackParams {
  profileId: string;
  claudeUrl: string;
  source: EmbeddedBrowserRedirectSource;
}

export interface ClaudeProtocolCallbackResult {
  ok: boolean;
  detail: string;
}

export interface EmbeddedBrowserManagerOptions {
  isolatedWindowManager: IsolatedWindowManager;
  hostWindowResolver: () => HostBaseWindowLike | null;
  electronModule?: EmbeddedElectronRuntimeLike;
  webContentsViewFactory?: (
    options: EmbeddedWebContentsViewConstructorOptions,
  ) => EmbeddedWebContentsViewLike;
  preloadPath?: string;
  /**
   * Optional async hook allowing callers (such as DeckService) to verify/refresh stale profile
   * egress before preparing an isolated browser session. When omitted, `prepareProfileIsolatedSession`
   * enforces fail-closed validation directly against `profile.geo` and `profile.proxy`.
   */
  ensureProfileEgressVerified?: (profile: Profile) => Promise<{
    profile: Profile;
    alignedGeo?: AlignedGeoLocale;
  }>;
  onStateChanged?: (snapshot: EmbeddedBrowserStateSnapshot) => void;
  onWorkbenchNavigate?: (event: WorkbenchNavigationEvent) => void;
  onLoopbackOAuthCallback?: (
    params: LoopbackOAuthCallbackParams,
  ) => Promise<LoopbackOAuthCallbackResult>;
  onClaudeProtocolCallback?: (
    params: ClaudeProtocolCallbackParams,
  ) => Promise<ClaudeProtocolCallbackResult>;
  /**
   * Optional resolver for the host Downloads root directory (defaults to Electron
   * `app.getPath('downloads')` with fallback to `os.homedir() + '/Downloads'`).
   */
  getDownloadsRootDir?: () => string;
  /**
   * Optional callback to reveal a completed download file in the host file manager
   * (defaults to Electron `shell.showItemInFolder(filePath)`).
   */
  revealHostFile?: (filePath: string) => void | Promise<void>;
  /**
   * Optional callback wired by DeckService to push a downloaded host file directly into the guest VM.
   */
  pushHostFileToVm?: (
    profileId: string,
    hostFilePath: string,
    fileName: string,
  ) => Promise<void>;
  /**
   * Delay in milliseconds before automatically closing a temporary guest-redirected OAuth tab
   * after a successful callback relay (defaults to 1500ms).
   */
  oauthAutoCloseDelayMs?: number;
}

export interface ParsedLoopbackOAuthCallback {
  url: string;
  callbackOrigin: string;
  port: number;
}

const TRUSTED_EXACT_OAUTH_IDP_HOSTS = new Set<string>([
  'claude.ai',
  'anthropic.com',
  'accounts.google.com',
  'appleid.apple.com',
  'login.microsoftonline.com',
  'github.com',
]);

const TRUSTED_WILDCARD_OAUTH_IDP_SUFFIXES = [
  '.claude.ai',
  '.anthropic.com',
  '.okta.com',
  '.auth0.com',
] as const;

export function isTrustedOAuthIdpHttpsUrl(rawUrl: string): boolean {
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
  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    return false;
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (TRUSTED_EXACT_OAUTH_IDP_HOSTS.has(host)) {
    return true;
  }
  return TRUSTED_WILDCARD_OAUTH_IDP_SUFFIXES.some(
    (suffix) => host.length > suffix.length && host.endsWith(suffix),
  );
}

export function sanitizeUrlForDisplay(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return `${parsed.origin}${parsed.pathname}`;
    }
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  } catch {
    const stripped = trimmed.split(/[?#]/, 1)[0]?.trim() ?? '';
    return stripped || null;
  }
}

export function isClaudeProtocolDeepLinkUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  return /^claude:/i.test(trimmed);
}

export function isValidClaudeProtocolDeepLinkUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 4096 || hasAsciiControlCharacters(trimmed)) {
    return false;
  }
  return STRICT_CLAUDE_PROTOCOL_REGEX.test(trimmed);
}

export function parseLoopbackOAuthCallbackUrl(
  rawUrl: string,
): ParsedLoopbackOAuthCallback | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 4096 || hasAsciiControlCharacters(trimmed)) {
    return null;
  }

  const authorityMatch = LOOPBACK_HTTP_AUTHORITY_REGEX.exec(trimmed);
  if (!authorityMatch) {
    return null;
  }

  const hostToken = authorityMatch[1]!.toLowerCase();
  const portRaw = authorityMatch[2]!;
  if (portRaw.length > 1 && portRaw.startsWith('0')) {
    return null;
  }
  const port = Number.parseInt(portRaw, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' || parsed.username || parsed.password) {
    return null;
  }

  const normalizedHost = parsed.hostname.toLowerCase();
  if (
    normalizedHost !== 'localhost' &&
    normalizedHost !== '127.0.0.1' &&
    normalizedHost !== '[::1]'
  ) {
    return null;
  }

  return {
    url: parsed.href,
    callbackOrigin: `http://${hostToken}:${port}`,
    port,
  };
}

export type ClassifiedEmbeddedDestination =
  | { kind: 'self-test' }
  | { kind: 'https'; url: string }
  | { kind: 'loopback-oauth'; parsed: ParsedLoopbackOAuthCallback }
  | { kind: 'claude-protocol'; rawUrl: string };

export function normalizeEmbeddedBrowserInputUrl(
  rawUrl?: string,
  target?: IsolatedWindowTarget,
): ClassifiedEmbeddedDestination {
  if (target === 'self-test') {
    return { kind: 'self-test' };
  }

  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (target === 'ip-check' && !trimmed) {
    return { kind: 'https', url: 'https://ipwho.is/' };
  }
  if (target === 'claude-web' && !trimmed) {
    return { kind: 'https', url: 'https://claude.ai/' };
  }
  if (!trimmed) {
    if (target === 'custom-url') {
      throw new Error('Target "custom-url" requires a valid https:// URL.');
    }
    return { kind: 'https', url: DEFAULT_EMBEDDED_NEW_TAB_URL };
  }

  if (hasAsciiControlCharacters(trimmed)) {
    throw new Error('Rejected URL containing control characters.');
  }

  if (isClaudeProtocolDeepLinkUrl(trimmed)) {
    return { kind: 'claude-protocol', rawUrl: trimmed };
  }

  if (NON_HIERARCHICAL_FORBIDDEN_SCHEME_REGEX.test(trimmed)) {
    const scheme = trimmed.split(':')[0] ?? trimmed;
    throw new Error(
      `Embedded browser strictly requires public https:// URLs (rejected "${scheme}:").`,
    );
  }

  const loopbackCandidate = parseLoopbackOAuthCallbackUrl(trimmed);
  if (loopbackCandidate) {
    return { kind: 'loopback-oauth', parsed: loopbackCandidate };
  }

  const withScheme = EXPLICIT_SCHEME_SLASH_REGEX.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  const validHttps = validateStrictPublicHttpsUrl(withScheme);
  return { kind: 'https', url: validHttps };
}

export interface OAuthConfirmationPageParams {
  ok: boolean;
  blocked?: boolean;
  kind: 'loopback-http' | 'claude-protocol';
  callbackOrigin: string;
  targetView: WorkbenchViewId;
  statusCode: number | null;
  detail: string;
}

export function buildOAuthConfirmationDataUrl(params: OAuthConfirmationPageParams): string {
  const targetLabelEn =
    params.targetView === 'claude-code' ? 'Claude Code Terminal' : 'Claude Desktop';
  const targetLabelZh =
    params.targetView === 'claude-code' ? 'Claude Code 终端' : 'Claude Desktop 桌面端';
  const statusBadge = params.ok
    ? 'RELAYED · 已安全转发'
    : params.blocked
      ? 'BLOCKED · 已安全拦截'
      : 'RELAY FAILED · 转发未完成';
  const headingZh = params.ok
    ? '授权回调已安全转发至隔离虚拟机'
    : params.blocked
      ? '已拦截非信任来源的授权回调请求'
      : '授权回调转发未完成';
  const headingEn = params.ok
    ? 'OAuth Callback Relayed to Isolated Guest VM'
    : params.blocked
      ? 'Blocked Untrusted OAuth Callback Request'
      : 'OAuth Callback Relay Incomplete';
  const safeOrigin = escapeHtml(params.callbackOrigin);
  const safeDetail = escapeHtml(params.detail);
  const safeStatus =
    params.statusCode !== null ? escapeHtml(`HTTP ${params.statusCode}`) : escapeHtml(params.kind);
  const accentBg = params.ok ? 'rgba(16, 185, 129, 0.16)' : 'rgba(239, 68, 68, 0.18)';
  const accentFg = params.ok ? '#34d399' : '#f87171';
  const pageTitle = params.ok
    ? 'OAuth Authorization Relayed'
    : params.blocked
      ? 'OAuth Callback Blocked'
      : 'OAuth Relay Failed';

  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${pageTitle}</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 28px;
      background: #0b0f17;
      color: #f3f4f6;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .card {
      width: 100%;
      max-width: 560px;
      background: #111827;
      border: 1px solid #1f2937;
      border-radius: 14px;
      padding: 24px 26px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.05em;
      background: ${accentBg};
      color: ${accentFg};
      margin-bottom: 14px;
    }
    h1 { margin: 0 0 4px; font-size: 19px; font-weight: 700; }
    .sub { margin: 0 0 18px; font-size: 13px; color: #9ca3af; }
    .meta {
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid #1f2937;
      border-radius: 10px;
      padding: 12px 14px;
      font-size: 12px;
      line-height: 1.7;
      color: #d1d5db;
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      color: #a5b4fc;
    }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">${statusBadge}</span>
    <h1>${headingZh}</h1>
    <p class="sub">${headingEn}</p>
    <div class="meta">
      <div><strong>回调源 / Callback Origin:</strong> <code>${safeOrigin}</code></div>
      <div><strong>目标工作区 / Target Surface:</strong> ${escapeHtml(targetLabelZh)} (${escapeHtml(targetLabelEn)})</div>
      <div><strong>状态 / Status:</strong> <code>${safeStatus}</code></div>
      <div><strong>详情 / Detail:</strong> ${safeDetail}</div>
    </div>
  </div>
</body>
</html>`;

  return `data:text/html;charset=utf-8,${encodeURIComponent(html)}`;
}

export function classifyChromiumLoadError(
  errorCode: number,
  errorDescription: string,
): EmbeddedBrowserLoadError['category'] {
  if (
    errorCode === -130 ||
    errorCode === -111 ||
    errorCode === -101 ||
    errorCode === -102 ||
    errorCode === -138
  ) {
    return 'proxy-blocked';
  }
  if (errorCode === -107 || errorCode === -113 || (errorCode <= -200 && errorCode >= -299)) {
    return 'tls-error';
  }
  if (errorCode === -105 || errorCode === -137) {
    return 'dns-error';
  }
  if (errorCode === -7 || errorCode === -118) {
    return 'timeout';
  }

  const descUpper = String(errorDescription || '').toUpperCase();
  if (
    descUpper.includes('PROXY') ||
    descUpper.includes('TUNNEL') ||
    descUpper.includes('CONNECTION_RESET')
  ) {
    return 'proxy-blocked';
  }
  if (descUpper.includes('SSL') || descUpper.includes('CERT') || descUpper.includes('TLS')) {
    return 'tls-error';
  }
  if (descUpper.includes('NAME_NOT_RESOLVED') || descUpper.includes('DNS')) {
    return 'dns-error';
  }
  if (descUpper.includes('TIMED_OUT')) {
    return 'timeout';
  }

  return 'network-error';
}

export function clampEmbeddedZoomFactor(factor: number): number {
  if (typeof factor !== 'number' || !Number.isFinite(factor)) {
    return 1;
  }
  const clamped = Math.min(MAX_EMBEDDED_ZOOM_FACTOR, Math.max(MIN_EMBEDDED_ZOOM_FACTOR, factor));
  return Math.round(clamped * 100) / 100;
}

export function sanitizeDownloadFileName(rawFileName: string): string {
  const raw = typeof rawFileName === 'string' ? rawFileName : '';
  // Strip null bytes and ASCII control characters
  let cleaned = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code > 0x1f && code !== 0x7f) {
      cleaned += raw[i]!;
    }
  }

  // Keep only the final path segment if path separators were present
  const segments = cleaned.split(/[/\\]+/).filter((seg) => seg.length > 0);
  cleaned = segments.at(-1) ?? '';

  // Remove any remaining separators, parent traversal sequences, and unsafe filename characters
  cleaned = cleaned.replace(/[/\\]/g, '');
  while (cleaned.includes('..')) {
    cleaned = cleaned.replace(/\.\./g, '');
  }
  cleaned = cleaned.replace(/[:*?"<>|]/g, '_');

  // Strip leading dots/whitespace and trailing dots/whitespace
  cleaned = cleaned.replace(/^[\s.]+/, '').replace(/[\s.]+$/, '');

  // Neutralize Windows reserved device filenames (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
  if (WINDOWS_RESERVED_FILENAME_REGEX.test(cleaned)) {
    cleaned = `_${cleaned}`;
  }

  // Truncate to MAX_DOWNLOAD_FILENAME_LENGTH while preserving a reasonable file extension
  if (cleaned.length > MAX_DOWNLOAD_FILENAME_LENGTH) {
    const ext = path.extname(cleaned);
    if (ext && ext.length > 1 && ext.length <= 20 && ext.length < cleaned.length) {
      const stem = cleaned
        .slice(0, cleaned.length - ext.length)
        .slice(0, MAX_DOWNLOAD_FILENAME_LENGTH - ext.length)
        .replace(/[\s.]+$/, '');
      cleaned = stem ? `${stem}${ext}` : cleaned.slice(0, MAX_DOWNLOAD_FILENAME_LENGTH);
    } else {
      cleaned = cleaned.slice(0, MAX_DOWNLOAD_FILENAME_LENGTH).replace(/[\s.]+$/, '');
    }
  }

  cleaned = cleaned.replace(/^[\s.]+/, '').replace(/[\s.]+$/, '');
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'download.bin';
  }
  if (WINDOWS_RESERVED_FILENAME_REGEX.test(cleaned)) {
    const prefixed = `_${cleaned}`;
    cleaned =
      prefixed.length > MAX_DOWNLOAD_FILENAME_LENGTH
        ? prefixed.slice(0, MAX_DOWNLOAD_FILENAME_LENGTH)
        : prefixed;
  }
  return cleaned;
}

export function buildSafeProfileDownloadSlug(profile: Pick<Profile, 'id' | 'name'>): string {
  const nameSlug = (typeof profile.name === 'string' ? profile.name : '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '')
    .slice(0, 40);
  const idPrefix = (typeof profile.id === 'string' ? profile.id : '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .slice(0, 8) || 'profile';
  return nameSlug ? `${nameSlug}-${idPrefix}` : `profile-${idPrefix}`;
}

function getEmbeddedTabDataUrlOwnerId(tabId: string): string {
  return `embedded-tab:${tabId}`;
}

function isPathStrictlyInsideDir(targetPath: string, containerDir: string): boolean {
  const resolvedContainer = path.resolve(containerDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedContainer, resolvedTarget);
  return Boolean(rel && rel !== '.' && !rel.startsWith('..') && !path.isAbsolute(rel));
}

function pathEntryExistsIncludingSymlinks(targetPath: string): boolean {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === 'ENOENT') {
      return false;
    }
    // Fail-closed: treat unreadable/permission-denied paths as occupied
    return true;
  }
}

function allocateUniqueDownloadSavePath(
  profileDir: string,
  sanitizedFileName: string,
  reservedPaths: ReadonlySet<string>,
): { savePath: string; fileName: string } {
  const resolvedDir = path.resolve(profileDir);
  const rawExt = path.extname(sanitizedFileName);
  const ext =
    rawExt && rawExt.length > 1 && rawExt.length <= 20 && rawExt.length < sanitizedFileName.length
      ? rawExt
      : '';
  const stem = ext ? sanitizedFileName.slice(0, -ext.length) : sanitizedFileName;

  for (let attempt = 0; attempt < 1000; attempt += 1) {
    let candidateName: string;
    if (attempt === 0) {
      candidateName = sanitizedFileName;
    } else {
      const suffix = ` (${attempt})`;
      const maxStemLen = Math.max(1, MAX_DOWNLOAD_FILENAME_LENGTH - ext.length - suffix.length);
      const trimmedStem = stem.slice(0, maxStemLen).replace(/[\s.]+$/, '') || 'download';
      candidateName = `${trimmedStem}${suffix}${ext}`;
    }

    const candidatePath = path.resolve(resolvedDir, candidateName);
    if (!isPathStrictlyInsideDir(candidatePath, resolvedDir)) {
      throw new Error(`Refused unsafe download path outside isolated profile directory.`);
    }
    if (!reservedPaths.has(candidatePath) && !pathEntryExistsIncludingSymlinks(candidatePath)) {
      return { savePath: candidatePath, fileName: candidateName };
    }
  }

  for (let retry = 0; retry < 16; retry += 1) {
    const randomSuffix = ` (${crypto.randomBytes(4).toString('hex')})`;
    const maxStemLen = Math.max(1, MAX_DOWNLOAD_FILENAME_LENGTH - ext.length - randomSuffix.length);
    const trimmedStem = stem.slice(0, maxStemLen).replace(/[\s.]+$/, '') || 'download';
    const fallbackName = `${trimmedStem}${randomSuffix}${ext}`;
    const fallbackPath = path.resolve(resolvedDir, fallbackName);
    if (!isPathStrictlyInsideDir(fallbackPath, resolvedDir)) {
      throw new Error(`Refused unsafe download path outside isolated profile directory.`);
    }
    if (!reservedPaths.has(fallbackPath) && !pathEntryExistsIncludingSymlinks(fallbackPath)) {
      return { savePath: fallbackPath, fileName: fallbackName };
    }
  }

  throw new Error('Unable to allocate a unique safe download path.');
}

interface TrackedEmbeddedTab {
  tabId: string;
  profileId: string;
  view: EmbeddedWebContentsViewLike;
  antiDetectHandle: AttachedIsolatedAntiDetectHandle;
  url: string;
  lastCommittedUrl: string;
  syntheticDisplayUrl: string | null;
  currentAllowedDataUrl: string | null;
  title: string;
  isLoading: boolean;
  lastLoadFailed: boolean;
  failedLoadCommitPending: boolean;
  loadError: EmbeddedBrowserLoadError | null;
  zoomFactor: number;
  unreadRedirect: boolean;
  openedFromGuestRedirect: boolean;
  redirectSource: EmbeddedBrowserRedirectSource;
  createdAt: string;
  initializingAboutBlank: boolean;
  closing: boolean;
  inFlightOAuthUrl: string | null;
  lastHandledOAuthUrl: string | null;
  lastHandledOAuthAtMs: number;
  oauthAutoCloseTimer: ReturnType<typeof setTimeout> | null;
}

interface ProfileEmbeddedBrowserSession {
  profileId: string;
  profileSnapshot: Profile;
  partition: string;
  proxyPort: number;
  appliedTz: string | null;
  appliedLocale: string;
  cdpOverridesApplied: boolean;
  prepared: PreparedIsolatedProfileSession | null;
  activeTabId: string | null;
  viewportVisible: boolean;
  viewportBounds: EmbeddedBrowserBounds;
  tabs: Map<string, TrackedEmbeddedTab>;
  lastOAuthEvent: EmbeddedOAuthRelayEvent | null;
  downloads: EmbeddedBrowserDownloadItem[];
  downloadsSlug: string | null;
  reservedDownloadPaths: Set<string>;
  activeDownloadItems: Set<EmbeddedDownloadItemLike>;
  downloadListenerDisposer: (() => void) | null;
  downloadListenerPartition: string | null;
  findState: EmbeddedBrowserFindState | null;
  findTabId: string | null;
  generation: number;
}

function isWebContentsDestroyed(wc: EmbeddedTabWebContentsLike | null | undefined): boolean {
  if (!wc) {
    return true;
  }
  try {
    return typeof wc.isDestroyed === 'function' ? Boolean(wc.isDestroyed()) : false;
  } catch {
    return true;
  }
}

function deriveFallbackTabTitle(displayUrl: string): string {
  if (!displayUrl || displayUrl === 'about:blank') {
    return 'New Tab';
  }
  if (displayUrl === 'self-test') {
    return 'Claude-VM Isolation Self-Test';
  }
  if (displayUrl.startsWith('claude://')) {
    return 'Claude Desktop OAuth Callback';
  }
  try {
    const parsed = new URL(displayUrl);
    return parsed.hostname || displayUrl;
  } catch {
    return displayUrl;
  }
}

async function loadDefaultElectronModule(): Promise<EmbeddedElectronRuntimeLike | null> {
  try {
    type RawElectronMod = EmbeddedElectronRuntimeLike;
    const mod = (await import('electron')) as unknown as RawElectronMod & {
      default?: RawElectronMod | string;
    };
    if (mod.app || mod.shell || mod.WebContentsView) {
      return mod;
    }
    if (mod.default && typeof mod.default === 'object') {
      return mod.default;
    }
  } catch {
    // Non-Electron runtime (e.g. unit tests)
  }
  return null;
}

async function loadDefaultWebContentsViewCtor(): Promise<
  new (options?: EmbeddedWebContentsViewConstructorOptions) => EmbeddedWebContentsViewLike
> {
  const mod = await loadDefaultElectronModule();
  if (typeof mod?.WebContentsView === 'function') {
    return mod.WebContentsView;
  }
  throw new Error(
    'Electron WebContentsView API is only available inside the Electron 45+ main process.',
  );
}

export class EmbeddedBrowserManager {
  private readonly isolatedWindowManager: IsolatedWindowManager;
  private readonly hostWindowResolver: () => HostBaseWindowLike | null;
  private readonly customElectron: EmbeddedElectronRuntimeLike | null;
  private readonly webContentsViewFactory:
    | ((options: EmbeddedWebContentsViewConstructorOptions) => EmbeddedWebContentsViewLike)
    | null;
  private readonly preloadPath: string;
  private readonly ensureProfileEgressVerified?: (profile: Profile) => Promise<{
    profile: Profile;
    alignedGeo?: AlignedGeoLocale;
  }>;
  private readonly onStateChanged?: (snapshot: EmbeddedBrowserStateSnapshot) => void;
  private readonly onWorkbenchNavigate?: (event: WorkbenchNavigationEvent) => void;
  private readonly onLoopbackOAuthCallback?: (
    params: LoopbackOAuthCallbackParams,
  ) => Promise<LoopbackOAuthCallbackResult>;
  private readonly onClaudeProtocolCallback?: (
    params: ClaudeProtocolCallbackParams,
  ) => Promise<ClaudeProtocolCallbackResult>;
  private readonly getDownloadsRootDir?: () => string;
  private readonly revealHostFile?: (filePath: string) => void | Promise<void>;
  private readonly pushHostFileToVm?: (
    profileId: string,
    hostFilePath: string,
    fileName: string,
  ) => Promise<void>;
  private readonly oauthAutoCloseDelayMs: number;
  private cachedDefaultElectron: EmbeddedElectronRuntimeLike | null = null;
  private electronRuntimeProbeAttempted = false;

  private readonly sessions = new Map<string, ProfileEmbeddedBrowserSession>();
  private readonly profileLocks = new Map<string, Promise<void>>();
  private readonly pendingBackgroundTasks = new Set<Promise<void>>();
  private visibleProfileId: string | null = null;
  private mountedView: {
    profileId: string;
    tabId: string;
    view: EmbeddedWebContentsViewLike;
    hostWindow: HostBaseWindowLike;
  } | null = null;
  private globalCloseGeneration = 0;

  constructor(options: EmbeddedBrowserManagerOptions) {
    this.isolatedWindowManager = options.isolatedWindowManager;
    this.hostWindowResolver = options.hostWindowResolver;
    this.customElectron = options.electronModule ?? null;
    this.webContentsViewFactory = options.webContentsViewFactory ?? null;
    this.preloadPath = options.preloadPath ?? options.isolatedWindowManager.getPreloadPath();
    this.ensureProfileEgressVerified = options.ensureProfileEgressVerified;
    this.onStateChanged = options.onStateChanged;
    this.onWorkbenchNavigate = options.onWorkbenchNavigate;
    this.onLoopbackOAuthCallback = options.onLoopbackOAuthCallback;
    this.onClaudeProtocolCallback = options.onClaudeProtocolCallback;
    this.getDownloadsRootDir = options.getDownloadsRootDir;
    this.revealHostFile = options.revealHostFile;
    this.pushHostFileToVm = options.pushHostFileToVm;
    this.oauthAutoCloseDelayMs =
      typeof options.oauthAutoCloseDelayMs === 'number' &&
      Number.isFinite(options.oauthAutoCloseDelayMs) &&
      options.oauthAutoCloseDelayMs >= 0
        ? Math.trunc(options.oauthAutoCloseDelayMs)
        : DEFAULT_OAUTH_AUTO_CLOSE_DELAY_MS;

    this.isolatedWindowManager.registerExternalSenderFrameResolver?.((senderFrame) =>
      this.resolveEmbeddedSenderFrame(senderFrame),
    );
    this.isolatedWindowManager.registerExternalProfileCleanupHandler?.((profileId) =>
      this.closeProfileTabs(profileId),
    );
  }

  public resolveEmbeddedSenderFrame(
    senderFrame: unknown,
  ): { profileId: string; currentUrl: string } | null {
    if (senderFrame === null || senderFrame === undefined) {
      return null;
    }
    for (const [profileId, session] of this.sessions.entries()) {
      for (const tab of session.tabs.values()) {
        if (tab.closing || isWebContentsDestroyed(tab.view.webContents)) {
          continue;
        }
        const mainFrame = tab.view.webContents.mainFrame;
        if (mainFrame !== undefined && mainFrame === senderFrame) {
          const liveUrl =
            typeof tab.view.webContents.getURL === 'function'
              ? tab.view.webContents.getURL()
              : '';
          const currentUrl =
            typeof liveUrl === 'string' && liveUrl.trim().length > 0 && isAllowedIsolatedNavigationUrl(liveUrl.trim())
              ? liveUrl.trim()
              : tab.lastCommittedUrl !== 'about:blank'
                ? tab.lastCommittedUrl
                : tab.url;
          return { profileId, currentUrl };
        }
      }
    }
    return null;
  }

  public getFocusedTabWebContents(hostWindow?: unknown): EmbeddedTabWebContentsLike | null {
    if (!this.mountedView) {
      return null;
    }
    if (hostWindow && this.hostWindowResolver() !== hostWindow) {
      return null;
    }
    if (this.mountedView.hostWindow.isDestroyed()) {
      return null;
    }
    const wc = this.mountedView.view.webContents;
    if (isWebContentsDestroyed(wc)) {
      return null;
    }
    const focused = typeof wc.isFocused === 'function' ? Boolean(wc.isFocused()) : false;
    return focused ? wc : null;
  }

  public hasOpenTabs(profileId: string): boolean {
    const session = this.sessions.get(profileId);
    if (!session) {
      return false;
    }
    for (const tab of session.tabs.values()) {
      if (!tab.closing && !isWebContentsDestroyed(tab.view.webContents)) {
        return true;
      }
    }
    return false;
  }

  public listActiveProfileIds(): string[] {
    const ids: string[] = [];
    for (const profileId of this.sessions.keys()) {
      if (this.hasOpenTabs(profileId)) {
        ids.push(profileId);
      }
    }
    return ids;
  }

  public async flushPendingOperations(): Promise<void> {
    while (this.pendingBackgroundTasks.size > 0) {
      const current = Array.from(this.pendingBackgroundTasks);
      await Promise.allSettled(current);
    }
  }

  private trackBackgroundTask(task: Promise<void>): void {
    const wrapped = task
      .catch(() => undefined)
      .finally(() => {
        this.pendingBackgroundTasks.delete(wrapped);
      });
    this.pendingBackgroundTasks.add(wrapped);
  }

  private runExclusiveForProfile<T>(profileId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.profileLocks.get(profileId) ?? Promise.resolve();
    const result = previous.then(fn, fn);
    const tail = result.then(
      () => undefined,
      () => undefined,
    );
    this.profileLocks.set(profileId, tail);
    void tail.finally(() => {
      if (this.profileLocks.get(profileId) === tail) {
        this.profileLocks.delete(profileId);
      }
    });
    return result;
  }

  private async createWebContentsView(
    options: EmbeddedWebContentsViewConstructorOptions,
  ): Promise<EmbeddedWebContentsViewLike> {
    if (this.webContentsViewFactory) {
      return this.webContentsViewFactory(options);
    }
    if (this.customElectron?.WebContentsView) {
      return new this.customElectron.WebContentsView(options);
    }
    const Ctor = await loadDefaultWebContentsViewCtor();
    return new Ctor(options);
  }

  private getOrCreateMetadataSession(profile: Profile): ProfileEmbeddedBrowserSession {
    const resolvedPartition = resolveProfilePartition(profile.id, profile.partitionEpoch ?? 0);
    let session = this.sessions.get(profile.id);
    if (!session) {
      session = {
        profileId: profile.id,
        profileSnapshot: profile,
        partition: resolvedPartition,
        proxyPort: profile.proxy.dedicatedMixedPort,
        appliedTz: profile.geo.resolvedTimezone ?? null,
        appliedLocale: profile.geo.resolvedBrowserLang,
        cdpOverridesApplied: false,
        prepared: null,
        activeTabId: null,
        viewportVisible: false,
        viewportBounds: { x: 0, y: 0, width: 0, height: 0 },
        tabs: new Map<string, TrackedEmbeddedTab>(),
        lastOAuthEvent: null,
        downloads: [],
        downloadsSlug: null,
        reservedDownloadPaths: new Set<string>(),
        activeDownloadItems: new Set<EmbeddedDownloadItemLike>(),
        downloadListenerDisposer: null,
        downloadListenerPartition: null,
        findState: null,
        findTabId: null,
        generation: 0,
      };
      this.sessions.set(profile.id, session);
    } else {
      session.profileSnapshot = profile;
      session.proxyPort = profile.proxy.dedicatedMixedPort;
      if (session.tabs.size === 0 && session.partition !== resolvedPartition) {
        this.detachSessionDownloadListener(session);
        session.partition = resolvedPartition;
        session.prepared = null;
      }
      if (!session.prepared) {
        session.partition = resolvedPartition;
        session.appliedTz = profile.geo.resolvedTimezone ?? null;
        session.appliedLocale = profile.geo.resolvedBrowserLang;
      }
    }
    return session;
  }

  private toTabSnapshot(tab: TrackedEmbeddedTab): EmbeddedBrowserTab {
    const wc = tab.view.webContents;
    let displayUrl = tab.url !== 'about:blank' ? tab.url : tab.lastCommittedUrl;
    if (tab.syntheticDisplayUrl !== null) {
      displayUrl = tab.syntheticDisplayUrl;
    } else if (
      !tab.lastLoadFailed &&
      !isWebContentsDestroyed(wc) &&
      typeof wc.getURL === 'function'
    ) {
      const liveUrl = wc.getURL();
      if (typeof liveUrl === 'string') {
        const trimmedLive = liveUrl.trim();
        if (trimmedLive.length > 0 && isAllowedIsolatedNavigationUrl(trimmedLive)) {
          displayUrl = trimmedLive;
        }
      }
    }

    let title = tab.title.trim();
    if (!title && !isWebContentsDestroyed(wc) && typeof wc.getTitle === 'function') {
      const liveTitle = wc.getTitle();
      if (typeof liveTitle === 'string' && liveTitle.trim().length > 0) {
        title = liveTitle.trim();
      }
    }
    if (!title) {
      title = deriveFallbackTabTitle(displayUrl);
    }

    let isLoading = tab.isLoading;
    if (!tab.lastLoadFailed && tab.isLoading && !isWebContentsDestroyed(wc)) {
      if (typeof wc.isLoading === 'function') {
        isLoading = Boolean(wc.isLoading());
      } else if (typeof wc.isLoadingMainFrame === 'function') {
        isLoading = Boolean(wc.isLoadingMainFrame());
      }
    }

    let canGoBack = false;
    let canGoForward = false;
    if (!isWebContentsDestroyed(wc)) {
      if (wc.navigationHistory && typeof wc.navigationHistory.canGoBack === 'function') {
        canGoBack = Boolean(wc.navigationHistory.canGoBack());
      } else if (typeof wc.canGoBack === 'function') {
        canGoBack = Boolean(wc.canGoBack());
      }

      if (wc.navigationHistory && typeof wc.navigationHistory.canGoForward === 'function') {
        canGoForward = Boolean(wc.navigationHistory.canGoForward());
      } else if (typeof wc.canGoForward === 'function') {
        canGoForward = Boolean(wc.canGoForward());
      }
    }

    return EmbeddedBrowserTabSchema.parse({
      tabId: tab.tabId,
      url: displayUrl,
      title,
      isLoading,
      canGoBack,
      canGoForward,
      unreadRedirect: tab.unreadRedirect,
      redirectSource: tab.redirectSource,
      loadError: tab.loadError ? EmbeddedBrowserLoadErrorSchema.parse(tab.loadError) : null,
      zoomFactor: clampEmbeddedZoomFactor(tab.zoomFactor),
      createdAt: tab.createdAt,
    });
  }

  public getProfileStateSnapshot(profile: Profile): EmbeddedBrowserStateSnapshot {
    const session = this.sessions.get(profile.id);
    if (!session) {
      return EmbeddedBrowserStateSnapshotSchema.parse({
        profileId: profile.id,
        partition: resolveProfilePartition(profile.id, profile.partitionEpoch ?? 0),
        proxyPort: profile.proxy.dedicatedMixedPort,
        appliedTz: profile.geo.resolvedTimezone ?? null,
        appliedLocale: profile.geo.resolvedBrowserLang,
        cdpOverridesApplied: false,
        activeTabId: null,
        unreadRedirectCount: 0,
        viewportVisible: false,
        tabs: [],
        lastOAuthEvent: null,
        downloads: [],
        findState: null,
      });
    }

    const tabs: EmbeddedBrowserTab[] = [];
    let unreadRedirectCount = 0;
    for (const [tabId, tab] of session.tabs.entries()) {
      if (tab.closing || isWebContentsDestroyed(tab.view.webContents)) {
        session.tabs.delete(tabId);
        if (session.activeTabId === tabId) {
          session.activeTabId = null;
        }
        continue;
      }
      if (tab.unreadRedirect) {
        unreadRedirectCount += 1;
      }
      tabs.push(this.toTabSnapshot(tab));
    }

    if (session.activeTabId && !session.tabs.has(session.activeTabId)) {
      const lastRemaining = Array.from(session.tabs.keys()).at(-1) ?? null;
      session.activeTabId = lastRemaining;
    }

    return EmbeddedBrowserStateSnapshotSchema.parse({
      profileId: session.profileId,
      partition: session.partition,
      proxyPort: session.proxyPort,
      appliedTz: session.appliedTz,
      appliedLocale: session.appliedLocale,
      cdpOverridesApplied: session.cdpOverridesApplied && session.tabs.size > 0,
      activeTabId: session.activeTabId,
      unreadRedirectCount,
      viewportVisible: session.viewportVisible,
      tabs,
      lastOAuthEvent: session.lastOAuthEvent,
      downloads: session.downloads
        .slice(0, MAX_EMBEDDED_DOWNLOADS_PER_PROFILE)
        .map((d) => EmbeddedBrowserDownloadItemSchema.parse(d)),
      findState: session.findState ? EmbeddedBrowserFindStateSchema.parse(session.findState) : null,
    });
  }

  private emitStateChangedForSession(session: ProfileEmbeddedBrowserSession): EmbeddedBrowserStateSnapshot {
    const snapshot = this.getProfileStateSnapshot(session.profileSnapshot);
    try {
      this.onStateChanged?.(snapshot);
    } catch {
      // Never allow observer errors to disrupt embedded browser execution
    }
    return snapshot;
  }

  private emitWorkbenchNavigateEvent(event: WorkbenchNavigationEvent): void {
    const parsed = WorkbenchNavigationEventSchema.parse(event);
    try {
      this.onWorkbenchNavigate?.(parsed);
    } catch {
      // Never allow observer errors to disrupt embedded browser execution
    }
  }

  private unmountCurrentView(): void {
    if (!this.mountedView) {
      return;
    }
    const { view, hostWindow } = this.mountedView;
    this.mountedView = null;
    try {
      view.setVisible?.(false);
    } catch {
      // Ignore view visibility errors during teardown
    }
    try {
      if (!hostWindow.isDestroyed()) {
        hostWindow.contentView.removeChildView(view);
      }
    } catch {
      // Ignore contentView removal errors during window teardown
    }
  }

  private syncMountedView(): void {
    const hostWindow = this.hostWindowResolver();
    const activeSession = this.visibleProfileId
      ? (this.sessions.get(this.visibleProfileId) ?? null)
      : null;
    const activeTab =
      activeSession && activeSession.viewportVisible && activeSession.activeTabId
        ? (activeSession.tabs.get(activeSession.activeTabId) ?? null)
        : null;
    const bounds = activeSession?.viewportBounds ?? { x: 0, y: 0, width: 0, height: 0 };

    const shouldMount = Boolean(
      hostWindow &&
        !hostWindow.isDestroyed() &&
        activeSession &&
        activeTab &&
        !activeTab.closing &&
        !isWebContentsDestroyed(activeTab.view.webContents) &&
        activeSession.viewportVisible &&
        activeTab.loadError === null &&
        bounds.width > 0 &&
        bounds.height > 0,
    );

    if (!shouldMount || !hostWindow || !activeSession || !activeTab) {
      this.unmountCurrentView();
      if (activeTab && !activeTab.closing && activeTab.loadError !== null) {
        try {
          activeTab.view.setVisible?.(false);
        } catch {
          // Ignore view visibility errors when hiding for error recovery card
        }
      }
      return;
    }

    if (
      this.mountedView &&
      (this.mountedView.view !== activeTab.view || this.mountedView.hostWindow !== hostWindow)
    ) {
      this.unmountCurrentView();
    }

    let zoomFactor = 1;
    try {
      if (!hostWindow.webContents?.isDestroyed?.()) {
        const rawZoom = hostWindow.webContents?.getZoomFactor?.();
        if (typeof rawZoom === 'number' && Number.isFinite(rawZoom) && rawZoom > 0) {
          zoomFactor = rawZoom;
        }
      }
    } catch {
      zoomFactor = 1;
    }

    const exactBounds: EmbeddedBrowserBounds =
      zoomFactor === 1
        ? {
            x: bounds.x,
            y: bounds.y,
            width: bounds.width,
            height: bounds.height,
          }
        : {
            x: Math.round(bounds.x * zoomFactor),
            y: Math.round(bounds.y * zoomFactor),
            width: Math.max(1, Math.round(bounds.width * zoomFactor)),
            height: Math.max(1, Math.round(bounds.height * zoomFactor)),
          };

    activeTab.view.setBounds(exactBounds);
    activeTab.view.setVisible?.(true);

    if (!this.mountedView) {
      hostWindow.contentView.addChildView(activeTab.view);
      activeTab.view.setBounds(exactBounds);
      this.mountedView = {
        profileId: activeSession.profileId,
        tabId: activeTab.tabId,
        view: activeTab.view,
        hostWindow,
      };
    }
  }

  private cancelTabOAuthAutoCloseTimer(tab: TrackedEmbeddedTab): void {
    if (tab.oauthAutoCloseTimer !== null) {
      clearTimeout(tab.oauthAutoCloseTimer);
      tab.oauthAutoCloseTimer = null;
    }
  }

  private scheduleOAuthTabAutoClose(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
  ): void {
    if (!tab.openedFromGuestRedirect || tab.redirectSource === 'manual' || tab.closing) {
      return;
    }
    this.cancelTabOAuthAutoCloseTimer(tab);
    const timer = setTimeout(() => {
      tab.oauthAutoCloseTimer = null;
      if (tab.closing) {
        return;
      }
      this.trackBackgroundTask(
        this.runExclusiveForProfile(session.profileId, async () => {
          const currentSession = this.sessions.get(session.profileId);
          if (!currentSession) {
            return;
          }
          const currentTab = currentSession.tabs.get(tab.tabId);
          if (!currentTab || currentTab !== tab || currentTab.closing) {
            return;
          }
          if (this.removeTabFromSession(currentSession, tab.tabId)) {
            this.emitStateChangedForSession(currentSession);
          }
        }),
      );
    }, this.oauthAutoCloseDelayMs);
    (timer as { unref?: () => void }).unref?.();
    tab.oauthAutoCloseTimer = timer;
  }

  private clearTabAllowedDataUrls(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
  ): void {
    const ownerId = getEmbeddedTabDataUrlOwnerId(tab.tabId);
    if (tab.currentAllowedDataUrl) {
      session.prepared?.revokeGeneratedDataUrl(tab.currentAllowedDataUrl, ownerId);
      tab.currentAllowedDataUrl = null;
    }
    if (session.prepared?.clearOwnerDataUrls) {
      session.prepared.clearOwnerDataUrls(ownerId);
    } else {
      this.isolatedWindowManager.clearAllowedDataUrls?.(session.partition, ownerId);
    }
  }

  private destroyTabResources(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
  ): void {
    tab.closing = true;
    this.cancelTabOAuthAutoCloseTimer(tab);
    if (this.mountedView?.view === tab.view) {
      this.unmountCurrentView();
    }
    this.clearTabAllowedDataUrls(session, tab);
    tab.antiDetectHandle.detachCleanly();
    const wc = tab.view.webContents;
    if (!isWebContentsDestroyed(wc)) {
      try {
        wc.close?.({ waitForBeforeUnload: false });
      } catch {
        // Fall through to destroy()
      }
      if (!isWebContentsDestroyed(wc)) {
        try {
          wc.destroy?.();
        } catch {
          // Ignore final webContents teardown errors
        }
      }
    }
  }

  private handleUnexpectedTabCdpDetach(profileId: string, tabId: string): void {
    const session = this.sessions.get(profileId);
    if (!session) {
      return;
    }
    const tab = session.tabs.get(tabId);
    if (!tab || tab.closing) {
      return;
    }
    this.removeTabFromSession(session, tabId);
    this.emitStateChangedForSession(session);
  }

  private removeTabFromSession(
    session: ProfileEmbeddedBrowserSession,
    tabId: string,
  ): boolean {
    const tab = session.tabs.get(tabId);
    if (!tab) {
      return false;
    }
    const orderedIds = Array.from(session.tabs.keys());
    const removedIdx = orderedIds.indexOf(tabId);
    session.tabs.delete(tabId);

    if (session.findTabId === tabId || session.tabs.size === 0) {
      session.findState = null;
      session.findTabId = null;
    }

    if (session.activeTabId === tabId) {
      const nextId =
        orderedIds[removedIdx + 1] ??
        (removedIdx > 0 ? orderedIds[removedIdx - 1] : undefined) ??
        null;
      session.activeTabId = nextId;
      if (nextId && session.viewportVisible) {
        const nextTab = session.tabs.get(nextId);
        if (nextTab) {
          nextTab.unreadRedirect = false;
        }
      }
    }

    this.syncMountedView();
    this.destroyTabResources(session, tab);
    return true;
  }

  private isDuplicateOAuthInterception(tab: TrackedEmbeddedTab, rawUrl: string): boolean {
    const now = Date.now();
    if (tab.inFlightOAuthUrl === rawUrl) {
      return true;
    }
    if (
      tab.lastHandledOAuthUrl === rawUrl &&
      now - tab.lastHandledOAuthAtMs < OAUTH_DEDUP_WINDOW_MS
    ) {
      return true;
    }
    return false;
  }

  private isOAuthRelayPermittedForTab(
    tab: TrackedEmbeddedTab,
    wc: EmbeddedTabWebContentsLike,
    explicitAddressBarAction = false,
  ): boolean {
    if (explicitAddressBarAction) {
      return true;
    }
    const rawLiveUrl =
      !isWebContentsDestroyed(wc) && typeof wc.getURL === 'function' ? wc.getURL().trim() : '';
    const liveUrl =
      rawLiveUrl && rawLiveUrl !== tab.currentAllowedDataUrl ? rawLiveUrl : '';
    const candidateUrl =
      tab.lastCommittedUrl && tab.lastCommittedUrl !== 'about:blank'
        ? tab.lastCommittedUrl
        : liveUrl && liveUrl !== 'about:blank'
          ? liveUrl
          : tab.redirectSource !== 'manual' && tab.url && tab.url !== 'about:blank'
            ? tab.url
            : '';
    if (!candidateUrl) {
      return false;
    }
    return isTrustedOAuthIdpHttpsUrl(candidateUrl);
  }

  private async blockUntrustedOAuthRelay(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
    params: {
      kind: 'loopback-http' | 'claude-protocol';
      callbackOrigin: string;
      displayUrl: string;
      dedupKey: string;
    },
  ): Promise<void> {
    if (this.isDuplicateOAuthInterception(tab, params.dedupKey)) {
      return;
    }
    tab.inFlightOAuthUrl = params.dedupKey;
    try {
      tab.lastHandledOAuthUrl = params.dedupKey;
      tab.lastHandledOAuthAtMs = Date.now();

      const detail =
        'Blocked automatic OAuth callback relay from untrusted origin in manual browser tab.';
      const nowIso = new Date().toISOString();
      session.lastOAuthEvent = EmbeddedOAuthRelayEventSchema.parse({
        kind: params.kind,
        callbackOrigin: params.callbackOrigin,
        ok: false,
        statusCode: null,
        targetView: 'claude-desktop',
        detail,
        completedAt: nowIso,
      });

      const noticeDataUrl = buildOAuthConfirmationDataUrl({
        ok: false,
        blocked: true,
        kind: params.kind,
        callbackOrigin: params.callbackOrigin,
        targetView: 'claude-desktop',
        statusCode: null,
        detail,
      });

      await this.renderDataUrlInTab(
        session,
        tab,
        noticeDataUrl,
        params.displayUrl,
        'OAuth Callback Blocked',
      );

      this.emitStateChangedForSession(session);
    } finally {
      if (tab.inFlightOAuthUrl === params.dedupKey) {
        tab.inFlightOAuthUrl = null;
      }
    }
  }

  private async renderDataUrlInTab(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
    dataUrl: string,
    displayUrl: string,
    title: string,
  ): Promise<void> {
    if (tab.closing || isWebContentsDestroyed(tab.view.webContents)) {
      return;
    }
    const ownerId = getEmbeddedTabDataUrlOwnerId(tab.tabId);
    if (tab.currentAllowedDataUrl && tab.currentAllowedDataUrl !== dataUrl) {
      session.prepared?.revokeGeneratedDataUrl(tab.currentAllowedDataUrl, ownerId);
    }
    session.prepared?.allowGeneratedDataUrl(dataUrl, ownerId);
    const hadError = tab.loadError !== null;
    tab.currentAllowedDataUrl = dataUrl;
    tab.syntheticDisplayUrl = displayUrl;
    tab.url = displayUrl;
    tab.lastLoadFailed = false;
    tab.failedLoadCommitPending = false;
    tab.loadError = null;
    tab.title = title;
    tab.isLoading = false;
    if (hadError) {
      this.syncMountedView();
    }
    if (typeof tab.view.webContents.loadURL === 'function') {
      await tab.view.webContents.loadURL(dataUrl).catch(() => undefined);
    }
  }

  private async interceptLoopbackHttpCallback(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
    parsedCallback: ParsedLoopbackOAuthCallback,
  ): Promise<void> {
    if (this.isDuplicateOAuthInterception(tab, parsedCallback.url)) {
      return;
    }
    tab.inFlightOAuthUrl = parsedCallback.url;
    try {
      let relayResult: LoopbackOAuthCallbackResult;
      if (!this.onLoopbackOAuthCallback) {
        relayResult = {
          ok: false,
          statusCode: null,
          error: 'Loopback OAuth callback relay handler is not configured.',
        };
      } else {
        try {
          relayResult = await this.onLoopbackOAuthCallback({
            profileId: session.profileId,
            url: parsedCallback.url,
            source: tab.redirectSource,
          });
        } catch (err) {
          relayResult = {
            ok: false,
            statusCode: null,
            error: err instanceof Error ? err.message : String(err),
          };
        }
      }

      tab.lastHandledOAuthUrl = parsedCallback.url;
      tab.lastHandledOAuthAtMs = Date.now();

      const targetView: WorkbenchViewId =
        relayResult.deliveredClaudeProtocol === true
          ? 'claude-desktop'
          : tab.redirectSource === 'claude-code'
            ? 'claude-code'
            : 'claude-desktop';

      const detail = relayResult.ok
        ? relayResult.deliveredClaudeProtocol
          ? 'OAuth callback relayed to Guest loopback listener and delivered claude:// deep link to Claude Desktop.'
          : `OAuth callback relayed to isolated Guest VM (${parsedCallback.callbackOrigin}).`
        : relayResult.error?.trim() ||
          `Failed to relay OAuth callback to isolated Guest VM (${parsedCallback.callbackOrigin}).`;

      const nowIso = new Date().toISOString();
      session.lastOAuthEvent = EmbeddedOAuthRelayEventSchema.parse({
        kind: 'loopback-http',
        callbackOrigin: parsedCallback.callbackOrigin,
        ok: Boolean(relayResult.ok),
        statusCode: relayResult.statusCode ?? null,
        targetView,
        detail,
        completedAt: nowIso,
      });

      const confirmationDataUrl = buildOAuthConfirmationDataUrl({
        ok: Boolean(relayResult.ok),
        kind: 'loopback-http',
        callbackOrigin: parsedCallback.callbackOrigin,
        targetView,
        statusCode: relayResult.statusCode ?? null,
        detail,
      });

      await this.renderDataUrlInTab(
        session,
        tab,
        confirmationDataUrl,
        `${parsedCallback.callbackOrigin}/oauth-callback`,
        relayResult.ok ? 'OAuth Authorization Relayed' : 'OAuth Relay Failed',
      );

      this.emitStateChangedForSession(session);

      if (relayResult.ok) {
        this.emitWorkbenchNavigateEvent({
          profileId: session.profileId,
          targetView,
          reason: 'oauth-callback-complete',
          url: null,
          tabId: tab.tabId,
          source: tab.redirectSource,
          message: 'OAuth callback relayed to isolated Guest VM',
          timestamp: new Date().toISOString(),
        });
        this.scheduleOAuthTabAutoClose(session, tab);
      }
    } finally {
      if (tab.inFlightOAuthUrl === parsedCallback.url) {
        tab.inFlightOAuthUrl = null;
      }
    }
  }

  private async interceptClaudeProtocolCallback(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
    rawClaudeUrl: string,
  ): Promise<void> {
    const trimmed = rawClaudeUrl.trim();
    if (this.isDuplicateOAuthInterception(tab, trimmed)) {
      return;
    }
    tab.inFlightOAuthUrl = trimmed;
    try {
      let relayResult: ClaudeProtocolCallbackResult;
      if (!isValidClaudeProtocolDeepLinkUrl(trimmed)) {
        relayResult = {
          ok: false,
          detail: 'Rejected malformed claude:// deep-link callback URL.',
        };
      } else if (!this.onClaudeProtocolCallback) {
        relayResult = {
          ok: false,
          detail: 'Claude protocol callback relay handler is not configured.',
        };
      } else {
        try {
          relayResult = await this.onClaudeProtocolCallback({
            profileId: session.profileId,
            claudeUrl: trimmed,
            source: tab.redirectSource,
          });
        } catch (err) {
          relayResult = {
            ok: false,
            detail: err instanceof Error ? err.message : String(err),
          };
        }
      }

      tab.lastHandledOAuthUrl = trimmed;
      tab.lastHandledOAuthAtMs = Date.now();

      const nowIso = new Date().toISOString();
      const detail =
        relayResult.detail?.trim() ||
        (relayResult.ok
          ? 'claude:// OAuth callback delivered to Guest Claude Desktop.'
          : 'Failed to deliver claude:// OAuth callback to Guest Claude Desktop.');

      session.lastOAuthEvent = EmbeddedOAuthRelayEventSchema.parse({
        kind: 'claude-protocol',
        callbackOrigin: 'claude://callback',
        ok: Boolean(relayResult.ok),
        statusCode: null,
        targetView: 'claude-desktop',
        detail,
        completedAt: nowIso,
      });

      const confirmationDataUrl = buildOAuthConfirmationDataUrl({
        ok: Boolean(relayResult.ok),
        kind: 'claude-protocol',
        callbackOrigin: 'claude://callback',
        targetView: 'claude-desktop',
        statusCode: null,
        detail,
      });

      await this.renderDataUrlInTab(
        session,
        tab,
        confirmationDataUrl,
        'claude://callback',
        relayResult.ok
          ? 'Claude Desktop Authorization Relayed'
          : 'Claude Desktop Authorization Failed',
      );

      this.emitStateChangedForSession(session);

      if (relayResult.ok) {
        this.emitWorkbenchNavigateEvent({
          profileId: session.profileId,
          targetView: 'claude-desktop',
          reason: 'oauth-callback-complete',
          url: null,
          tabId: tab.tabId,
          source: 'claude-protocol',
          message: 'claude:// OAuth callback delivered to Guest Claude Desktop',
          timestamp: new Date().toISOString(),
        });
        this.scheduleOAuthTabAutoClose(session, tab);
      }
    } finally {
      if (tab.inFlightOAuthUrl === trimmed) {
        tab.inFlightOAuthUrl = null;
      }
    }
  }

  private attachTabWebContentsListeners(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
  ): void {
    const wc = tab.view.webContents;

    const handleNavigationGuard = (
      eventOrDetails: unknown,
      maybeUrl?: unknown,
      _maybeIsInPlace?: unknown,
      maybeIsMainFrame?: unknown,
    ): void => {
      const rec =
        typeof eventOrDetails === 'object' && eventOrDetails !== null
          ? (eventOrDetails as {
              url?: unknown;
              isMainFrame?: unknown;
              preventDefault?: () => void;
            })
          : null;
      const rawUrl =
        typeof maybeUrl === 'string'
          ? maybeUrl
          : typeof rec?.url === 'string'
            ? rec.url
            : '';
      const trimmed = rawUrl.trim();

      const isMainFrame =
        typeof rec?.isMainFrame === 'boolean'
          ? rec.isMainFrame
          : typeof maybeIsMainFrame === 'boolean'
            ? maybeIsMainFrame
            : true;

      if (!trimmed) {
        rec?.preventDefault?.();
        return;
      }

      if (tab.initializingAboutBlank && trimmed === 'about:blank') {
        return;
      }

      if (tab.currentAllowedDataUrl !== null && trimmed === tab.currentAllowedDataUrl) {
        return;
      }

      // 1. Custom claude:// deep-link interception (main frame only; subframes blocked fail-closed)
      if (isClaudeProtocolDeepLinkUrl(trimmed)) {
        rec?.preventDefault?.();
        if (isMainFrame && !tab.closing) {
          if (!this.isOAuthRelayPermittedForTab(tab, wc, false)) {
            this.trackBackgroundTask(
              this.blockUntrustedOAuthRelay(session, tab, {
                kind: 'claude-protocol',
                callbackOrigin: 'claude://callback',
                displayUrl: 'claude://callback',
                dedupKey: `blocked:${trimmed}`,
              }),
            );
            return;
          }
          this.trackBackgroundTask(
            this.interceptClaudeProtocolCallback(session, tab, trimmed),
          );
        }
        return;
      }

      // 2. Loopback HTTP OAuth callback interception (main frame only; subframes blocked fail-closed)
      const parsedLoopback = parseLoopbackOAuthCallbackUrl(trimmed);
      if (parsedLoopback) {
        rec?.preventDefault?.();
        if (isMainFrame && !tab.closing) {
          if (!this.isOAuthRelayPermittedForTab(tab, wc, false)) {
            this.trackBackgroundTask(
              this.blockUntrustedOAuthRelay(session, tab, {
                kind: 'loopback-http',
                callbackOrigin: parsedLoopback.callbackOrigin,
                displayUrl: `${parsedLoopback.callbackOrigin}/oauth-callback`,
                dedupKey: `blocked:${parsedLoopback.url}`,
              }),
            );
            return;
          }
          this.trackBackgroundTask(
            this.interceptLoopbackHttpCallback(session, tab, parsedLoopback),
          );
        }
        return;
      }

      // 3. Standard public HTTPS navigation
      if (!isAllowedIsolatedNavigationUrl(trimmed)) {
        rec?.preventDefault?.();
        return;
      }

      if (isMainFrame) {
        this.cancelTabOAuthAutoCloseTimer(tab);
        if (tab.currentAllowedDataUrl) {
          this.clearTabAllowedDataUrls(session, tab);
        }
        tab.syntheticDisplayUrl = null;
      }
    };

    wc.on('will-navigate', (ev, url) => handleNavigationGuard(ev, url));
    wc.on(
      'will-redirect',
      (ev, url, isInPlace, isMainFrame) =>
        handleNavigationGuard(ev, url, isInPlace, isMainFrame),
    );
    wc.on('will-frame-navigate', (details) => handleNavigationGuard(details));

    wc.setWindowOpenHandler((details) => {
      const trimmed = typeof details?.url === 'string' ? details.url.trim() : '';
      if (!trimmed || tab.closing) {
        return { action: 'deny' };
      }

      const isFromSubframe = Boolean(
        (details as { frame?: unknown }).frame &&
          wc.mainFrame &&
          (details as { frame?: unknown }).frame !== wc.mainFrame,
      );

      if (isClaudeProtocolDeepLinkUrl(trimmed)) {
        if (isFromSubframe) {
          return { action: 'deny' };
        }
        if (!this.isOAuthRelayPermittedForTab(tab, wc, false)) {
          this.trackBackgroundTask(
            this.blockUntrustedOAuthRelay(session, tab, {
              kind: 'claude-protocol',
              callbackOrigin: 'claude://callback',
              displayUrl: 'claude://callback',
              dedupKey: `blocked:${trimmed}`,
            }),
          );
          return { action: 'deny' };
        }
        this.trackBackgroundTask(
          this.interceptClaudeProtocolCallback(session, tab, trimmed),
        );
        return { action: 'deny' };
      }

      const parsedLoopback = parseLoopbackOAuthCallbackUrl(trimmed);
      if (parsedLoopback) {
        if (isFromSubframe) {
          return { action: 'deny' };
        }
        if (!this.isOAuthRelayPermittedForTab(tab, wc, false)) {
          this.trackBackgroundTask(
            this.blockUntrustedOAuthRelay(session, tab, {
              kind: 'loopback-http',
              callbackOrigin: parsedLoopback.callbackOrigin,
              displayUrl: `${parsedLoopback.callbackOrigin}/oauth-callback`,
              dedupKey: `blocked:${parsedLoopback.url}`,
            }),
          );
          return { action: 'deny' };
        }
        this.trackBackgroundTask(
          this.interceptLoopbackHttpCallback(session, tab, parsedLoopback),
        );
        return { action: 'deny' };
      }

      if (isAllowedIsolatedNavigationUrl(trimmed)) {
        const liveOpenerUrl =
          !isWebContentsDestroyed(wc) && typeof wc.getURL === 'function'
            ? wc.getURL().trim()
            : '';
        const openerCandidateUrl =
          tab.lastCommittedUrl && tab.lastCommittedUrl !== 'about:blank'
            ? tab.lastCommittedUrl
            : liveOpenerUrl && liveOpenerUrl !== 'about:blank'
              ? liveOpenerUrl
              : tab.url;
        const inheritedRedirectSource: EmbeddedBrowserRedirectSource =
          !isFromSubframe &&
          tab.redirectSource !== 'manual' &&
          tab.syntheticDisplayUrl === null &&
          Boolean(openerCandidateUrl) &&
          isTrustedOAuthIdpHttpsUrl(openerCandidateUrl)
            ? tab.redirectSource
            : 'manual';
        this.trackBackgroundTask(
          this.openPopupAsInternalTab(
            session.profileSnapshot,
            tab,
            trimmed,
            inheritedRedirectSource,
          ),
        );
      }

      return { action: 'deny' };
    });

    const onDidNavigate = (_event: unknown, navUrl: unknown): void => {
      if (tab.closing || typeof navUrl !== 'string' || !navUrl.trim()) {
        return;
      }
      const trimmed = navUrl.trim();
      if (trimmed === 'about:blank' && tab.initializingAboutBlank) {
        return;
      }
      if (tab.currentAllowedDataUrl && trimmed === tab.currentAllowedDataUrl) {
        const hadError = tab.loadError !== null;
        tab.loadError = null;
        tab.lastLoadFailed = false;
        tab.failedLoadCommitPending = false;
        if (hadError) {
          this.syncMountedView();
        }
        this.emitStateChangedForSession(session);
        return;
      }
      if (isAllowedIsolatedNavigationUrl(trimmed)) {
        this.cancelTabOAuthAutoCloseTimer(tab);
        const hadError = tab.loadError !== null;
        tab.syntheticDisplayUrl = null;
        tab.lastLoadFailed = false;
        tab.failedLoadCommitPending = false;
        tab.loadError = null;
        tab.lastCommittedUrl = trimmed;
        tab.url = trimmed;
        if (!tab.title || tab.title === 'New Tab') {
          tab.title = deriveFallbackTabTitle(trimmed);
        }
        if (hadError) {
          this.syncMountedView();
        }
        this.emitStateChangedForSession(session);
      }
    };

    wc.on('did-navigate', onDidNavigate);
    wc.on('did-navigate-in-page', onDidNavigate);

    wc.on('page-title-updated', (_event: unknown, nextTitle: unknown) => {
      if (tab.closing || typeof nextTitle !== 'string') {
        return;
      }
      const trimmed = nextTitle.trim();
      if (trimmed) {
        tab.title = trimmed;
        this.emitStateChangedForSession(session);
      }
    });

    wc.on(
      'did-start-navigation',
      (
        eventOrDetails: unknown,
        maybeUrl?: unknown,
        maybeIsInPlace?: unknown,
        maybeIsMainFrame?: unknown,
      ) => {
        if (tab.closing || tab.initializingAboutBlank) {
          return;
        }
        const rec =
          typeof eventOrDetails === 'object' && eventOrDetails !== null
            ? (eventOrDetails as {
                url?: unknown;
                isSameDocument?: unknown;
                isInPlace?: unknown;
                isMainFrame?: unknown;
              })
            : null;
        const isMainFrame =
          typeof rec?.isMainFrame === 'boolean'
            ? rec.isMainFrame
            : typeof maybeIsMainFrame === 'boolean'
              ? maybeIsMainFrame
              : true;
        const isSameDocument =
          typeof rec?.isSameDocument === 'boolean'
            ? rec.isSameDocument
            : typeof rec?.isInPlace === 'boolean'
              ? rec.isInPlace
              : typeof maybeIsInPlace === 'boolean'
                ? maybeIsInPlace
                : false;
        const navUrl =
          typeof maybeUrl === 'string'
            ? maybeUrl.trim()
            : typeof rec?.url === 'string'
              ? rec.url.trim()
              : '';
        if (isMainFrame && !isSameDocument && !navUrl.startsWith('chrome-error://')) {
          tab.failedLoadCommitPending = false;
        }
      },
    );

    wc.on('did-start-loading', () => {
      if (tab.closing || tab.initializingAboutBlank) {
        return;
      }
      const hadError = tab.loadError !== null;
      tab.isLoading = true;
      tab.loadError = null;
      tab.lastLoadFailed = false;
      tab.failedLoadCommitPending = false;
      if (hadError) {
        this.syncMountedView();
      }
      this.emitStateChangedForSession(session);
    });

    wc.on('did-stop-loading', () => {
      if (tab.closing || tab.initializingAboutBlank) {
        return;
      }
      tab.isLoading = false;
      this.emitStateChangedForSession(session);
    });

    wc.on('did-finish-load', () => {
      if (tab.closing || tab.initializingAboutBlank) {
        return;
      }
      tab.isLoading = false;
      if (tab.failedLoadCommitPending) {
        tab.failedLoadCommitPending = false;
        this.emitStateChangedForSession(session);
        return;
      }
      const liveUrl =
        !isWebContentsDestroyed(wc) && typeof wc.getURL === 'function'
          ? String(wc.getURL() ?? '').trim()
          : '';
      if (!liveUrl.startsWith('chrome-error://')) {
        const hadError = tab.loadError !== null;
        tab.loadError = null;
        tab.lastLoadFailed = false;
        if (hadError) {
          this.syncMountedView();
        }
      }
      this.emitStateChangedForSession(session);
    });

    wc.on(
      'did-fail-load',
      (
        _event: unknown,
        errorCode: unknown,
        errorDescription: unknown,
        validatedURL: unknown,
        isMainFrame?: unknown,
      ) => {
        if (tab.closing || tab.initializingAboutBlank) {
          return;
        }
        if (errorCode === -3) {
          return;
        }
        if (typeof isMainFrame === 'boolean' && !isMainFrame) {
          return;
        }
        const numericErrorCode =
          typeof errorCode === 'number' && Number.isFinite(errorCode) ? Math.trunc(errorCode) : -2;
        const normalizedDescription = String(errorDescription ?? '').slice(0, 300);
        tab.isLoading = false;
        tab.lastLoadFailed = true;
        tab.failedLoadCommitPending = true;
        if (typeof validatedURL === 'string') {
          const trimmedFailedUrl = validatedURL.trim();
          if (isAllowedIsolatedNavigationUrl(trimmedFailedUrl)) {
            tab.url = trimmedFailedUrl;
            if (!tab.title || tab.title === 'New Tab') {
              tab.title = deriveFallbackTabTitle(trimmedFailedUrl);
            }
          }
        }
        const rawFailedUrl =
          typeof validatedURL === 'string' &&
          validatedURL.trim().length > 0 &&
          !validatedURL.trim().startsWith('chrome-error://')
            ? validatedURL.trim()
            : tab.url;
        tab.loadError = {
          errorCode: numericErrorCode,
          errorDescription: normalizedDescription,
          failedUrl: String(rawFailedUrl || tab.url).slice(0, 4096),
          category: classifyChromiumLoadError(numericErrorCode, normalizedDescription),
          occurredAt: new Date().toISOString(),
        };
        this.syncMountedView();
        this.emitStateChangedForSession(session);
      },
    );

    wc.on('found-in-page', (_event: unknown, result: unknown) => {
      if (tab.closing || !session.findState?.active) {
        return;
      }
      if (session.findTabId !== null && session.findTabId !== tab.tabId) {
        return;
      }
      const res =
        typeof result === 'object' && result !== null
          ? (result as { activeMatchOrdinal?: unknown; matches?: unknown })
          : null;
      const matches =
        typeof res?.matches === 'number' && Number.isFinite(res.matches)
          ? Math.max(0, Math.trunc(res.matches))
          : 0;
      const activeMatchOrdinal =
        typeof res?.activeMatchOrdinal === 'number' && Number.isFinite(res.activeMatchOrdinal)
          ? Math.max(0, Math.trunc(res.activeMatchOrdinal))
          : 0;
      session.findState = {
        active: true,
        query: session.findState.query,
        activeMatchOrdinal,
        matches,
      };
      this.emitStateChangedForSession(session);
    });

    wc.on('before-input-event', (event: unknown, input: unknown) => {
      if (tab.closing || tab.initializingAboutBlank) {
        return;
      }
      const ev =
        typeof event === 'object' && event !== null
          ? (event as { preventDefault?: () => void })
          : null;
      const keyInput =
        typeof input === 'object' && input !== null
          ? (input as {
              type?: unknown;
              key?: unknown;
              meta?: unknown;
              control?: unknown;
              alt?: unknown;
              shift?: unknown;
            })
          : null;
      if (!keyInput || keyInput.type !== 'keyDown' || typeof keyInput.key !== 'string') {
        return;
      }

      const key = keyInput.key;
      const keyLower = key.toLowerCase();
      const hasMeta = Boolean(keyInput.meta);
      const hasControl = Boolean(keyInput.control);
      const hasAlt = Boolean(keyInput.alt);
      const hasShift = Boolean(keyInput.shift);

      if (key === 'Escape' && !hasMeta && !hasControl && !hasAlt && session.findState?.active) {
        ev?.preventDefault?.();
        this.stopFindInPageForSession(session, tab.tabId);
        this.emitStateChangedForSession(session);
        return;
      }

      const cmdOrCtrl = process.platform === 'darwin' ? hasMeta : hasControl;
      if (!cmdOrCtrl || hasAlt) {
        return;
      }

      const activeTab =
        (session.activeTabId ? session.tabs.get(session.activeTabId) : null) ?? tab;

      if (keyLower === 't' && !hasShift) {
        ev?.preventDefault?.();
        this.trackBackgroundTask(
          this.openTabInternal(session.profileSnapshot, {
            activate: true,
            fromGuestRedirect: false,
            redirectSource: 'manual',
          }).then(() => undefined),
        );
        return;
      }

      if (keyLower === 'w' && !hasShift) {
        ev?.preventDefault?.();
        const targetTabId = activeTab.tabId;
        this.trackBackgroundTask(
          this.runExclusiveForProfile(session.profileId, async () => {
            const currentSession = this.sessions.get(session.profileId);
            if (!currentSession) {
              return;
            }
            if (this.removeTabFromSession(currentSession, targetTabId)) {
              this.emitStateChangedForSession(currentSession);
            }
          }),
        );
        return;
      }

      if (keyLower === 'r') {
        ev?.preventDefault?.();
        const activeWc = activeTab.view.webContents;
        if (!activeTab.closing && !isWebContentsDestroyed(activeWc)) {
          const hadError = activeTab.loadError !== null;
          activeTab.loadError = null;
          activeTab.lastLoadFailed = false;
          activeTab.failedLoadCommitPending = false;
          if (hadError) {
            this.syncMountedView();
          }
          activeWc.reload?.();
          this.emitStateChangedForSession(session);
        }
        return;
      }

      if (keyLower === 'f' && !hasShift) {
        ev?.preventDefault?.();
        session.findTabId = activeTab.tabId;
        session.findState = {
          active: true,
          query: session.findState?.query ?? '',
          activeMatchOrdinal: 0,
          matches: 0,
        };
        this.emitStateChangedForSession(session);
        return;
      }

      if (key === '=' || key === '+') {
        ev?.preventDefault?.();
        this.applyZoomToTab(activeTab, { zoomDelta: 'in' });
        this.emitStateChangedForSession(session);
        return;
      }

      if (key === '-' || key === '_') {
        ev?.preventDefault?.();
        this.applyZoomToTab(activeTab, { zoomDelta: 'out' });
        this.emitStateChangedForSession(session);
        return;
      }

      if (key === '0' && !hasShift) {
        ev?.preventDefault?.();
        this.applyZoomToTab(activeTab, { zoomDelta: 'reset' });
        this.emitStateChangedForSession(session);
      }
    });

    wc.on('destroyed', () => {
      if (tab.closing) {
        return;
      }
      if (this.removeTabFromSession(session, tab.tabId)) {
        this.emitStateChangedForSession(session);
      }
    });
  }

  private async warmDefaultElectronRuntime(): Promise<void> {
    if (this.customElectron || this.electronRuntimeProbeAttempted) {
      return;
    }
    this.electronRuntimeProbeAttempted = true;
    this.cachedDefaultElectron = await loadDefaultElectronModule();
  }

  private resolveDownloadsRootDir(): string {
    if (this.getDownloadsRootDir) {
      try {
        const customRoot = this.getDownloadsRootDir();
        if (typeof customRoot === 'string' && customRoot.trim().length > 0) {
          return path.resolve(customRoot.trim());
        }
      } catch {
        // Fall through to Electron app.getPath / os.homedir fallback
      }
    }
    try {
      const electronDownloads = this.customElectron?.app?.getPath?.('downloads');
      if (typeof electronDownloads === 'string' && electronDownloads.trim().length > 0) {
        return path.resolve(electronDownloads.trim());
      }
    } catch {
      // Fall through
    }
    try {
      const cachedDownloads = this.cachedDefaultElectron?.app?.getPath?.('downloads');
      if (typeof cachedDownloads === 'string' && cachedDownloads.trim().length > 0) {
        return path.resolve(cachedDownloads.trim());
      }
    } catch {
      // Fall through
    }
    return path.join(os.homedir(), 'Downloads');
  }

  private resolveProfileDownloadsDir(
    profile: Profile,
    session?: ProfileEmbeddedBrowserSession,
  ): string {
    const downloadsRoot = this.resolveDownloadsRootDir();
    const baseDir = path.resolve(downloadsRoot, 'Claude-VM');
    const safeSlug = session?.downloadsSlug ?? buildSafeProfileDownloadSlug(profile);
    if (session && !session.downloadsSlug) {
      session.downloadsSlug = safeSlug;
    }
    const profileDir = path.resolve(baseDir, safeSlug);
    if (!isPathStrictlyInsideDir(profileDir, baseDir)) {
      throw new Error(`Refused unsafe isolated downloads directory for profile "${profile.id}".`);
    }
    return profileDir;
  }

  private attachSessionDownloadListener(
    session: ProfileEmbeddedBrowserSession,
    prepared: PreparedIsolatedProfileSession,
  ): void {
    if (
      session.downloadListenerPartition === prepared.partition &&
      session.downloadListenerDisposer
    ) {
      return;
    }
    this.detachSessionDownloadListener(session);
    if (typeof this.isolatedWindowManager.registerPartitionDownloadListener !== 'function') {
      return;
    }
    session.downloadListenerPartition = prepared.partition;
    session.downloadListenerDisposer =
      this.isolatedWindowManager.registerPartitionDownloadListener(
        prepared.partition,
        (_event, item, wc) => {
          this.handlePartitionDownload(
            session,
            item as unknown as EmbeddedDownloadItemLike,
            wc as unknown,
          );
        },
        prepared.session,
      );
  }

  private detachSessionDownloadListener(session: ProfileEmbeddedBrowserSession): void {
    if (session.downloadListenerDisposer) {
      try {
        session.downloadListenerDisposer();
      } catch {
        // Ignore disposer errors during teardown
      }
      session.downloadListenerDisposer = null;
    }
    session.downloadListenerPartition = null;
  }

  private resolveVerifiedProfileDownloadsDir(
    profile: Profile,
    session: ProfileEmbeddedBrowserSession,
    options: { createIfMissing: boolean },
  ): { baseDir: string; profileDir: string; realBaseDir: string; realProfileDir: string } {
    const downloadsRoot = this.resolveDownloadsRootDir();
    const baseDir = path.resolve(downloadsRoot, 'Claude-VM');
    const profileDir = this.resolveProfileDownloadsDir(profile, session);

    if (options.createIfMissing) {
      const preBaseStat = fs.lstatSync(baseDir, { throwIfNoEntry: false });
      if (preBaseStat) {
        if (preBaseStat.isSymbolicLink() || !preBaseStat.isDirectory()) {
          throw new Error('Refused unsafe downloads base directory (symlinks forbidden).');
        }
      } else {
        fs.mkdirSync(baseDir, { recursive: true, mode: 0o700 });
      }
      const preProfileStat = fs.lstatSync(profileDir, { throwIfNoEntry: false });
      if (preProfileStat) {
        if (preProfileStat.isSymbolicLink() || !preProfileStat.isDirectory()) {
          throw new Error(
            'Refused unsafe isolated profile downloads directory (symlinks forbidden).',
          );
        }
      } else {
        fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
      }
    }

    const baseStat = fs.lstatSync(baseDir, { throwIfNoEntry: false });
    if (!baseStat || baseStat.isSymbolicLink() || !baseStat.isDirectory()) {
      throw new Error('Refused unsafe downloads base directory (symlinks forbidden).');
    }
    const profileStat = fs.lstatSync(profileDir, { throwIfNoEntry: false });
    if (!profileStat || profileStat.isSymbolicLink() || !profileStat.isDirectory()) {
      throw new Error('Refused unsafe isolated profile downloads directory (symlinks forbidden).');
    }

    const realBaseDir = fs.realpathSync(baseDir);
    const realProfileDir = fs.realpathSync(profileDir);
    if (!isPathStrictlyInsideDir(realProfileDir, realBaseDir)) {
      throw new Error(
        `Refused symlink escape for isolated profile downloads directory "${profile.id}".`,
      );
    }

    return { baseDir, profileDir, realBaseDir, realProfileDir };
  }

  private handlePartitionDownload(
    session: ProfileEmbeddedBrowserSession,
    item: EmbeddedDownloadItemLike,
    wc: unknown,
  ): void {
    const ownsWebContents = Array.from(session.tabs.values()).some(
      (tab) => !tab.closing && (tab.view.webContents as unknown) === wc,
    );
    if (!ownsWebContents) {
      return;
    }

    let savePath: string;
    let fileName: string;
    try {
      const { realProfileDir } = this.resolveVerifiedProfileDownloadsDir(
        session.profileSnapshot,
        session,
        { createIfMissing: true },
      );

      const rawFileName = typeof item.getFilename === 'function' ? item.getFilename() : '';
      const sanitizedFileName = sanitizeDownloadFileName(rawFileName);
      const allocated = allocateUniqueDownloadSavePath(
        realProfileDir,
        sanitizedFileName,
        session.reservedDownloadPaths,
      );
      if (!isPathStrictlyInsideDir(allocated.savePath, realProfileDir)) {
        throw new Error('Refused download save path escaping isolated profile downloads directory.');
      }
      const existingLeafStat = fs.lstatSync(allocated.savePath, { throwIfNoEntry: false });
      if (existingLeafStat) {
        throw new Error('Refused download save path targeting an existing file or symlink.');
      }
      savePath = allocated.savePath;
      fileName = allocated.fileName;
      session.reservedDownloadPaths.add(savePath);
      session.activeDownloadItems.add(item);
      item.setSavePath(savePath);
    } catch {
      try {
        item.cancel?.();
      } catch {
        // Ignore cancel errors when aborting invalid download target
      }
      return;
    }

    const totalBytes = Math.max(0, Math.trunc(Number(item.getTotalBytes?.() ?? 0) || 0));
    const receivedBytes = Math.max(0, Math.trunc(Number(item.getReceivedBytes?.() ?? 0) || 0));
    const record: EmbeddedBrowserDownloadItem = {
      id: `dl_${crypto.randomBytes(6).toString('hex')}`,
      fileName,
      savePath,
      totalBytes,
      receivedBytes,
      state: 'progressing',
      startedAt: new Date().toISOString(),
      completedAt: null,
    };

    session.downloads.unshift(record);
    if (session.downloads.length > MAX_EMBEDDED_DOWNLOADS_PER_PROFILE) {
      session.downloads.length = MAX_EMBEDDED_DOWNLOADS_PER_PROFILE;
    }
    this.emitStateChangedForSession(session);

    let lastProgressEmitMs = 0;
    item.on('updated', (_ev: unknown, state: unknown) => {
      if (this.sessions.get(session.profileId) !== session) {
        return;
      }
      record.receivedBytes = Math.max(
        0,
        Math.trunc(Number(item.getReceivedBytes?.() ?? record.receivedBytes) || 0),
      );
      const latestTotal = Math.max(
        0,
        Math.trunc(Number(item.getTotalBytes?.() ?? record.totalBytes) || 0),
      );
      if (latestTotal > 0) {
        record.totalBytes = latestTotal;
      }
      const prevState = record.state;
      if (state === 'interrupted') {
        record.state = 'interrupted';
      } else if (state === 'progressing') {
        record.state = 'progressing';
      }
      const now = Date.now();
      if (prevState !== record.state || now - lastProgressEmitMs >= DOWNLOAD_PROGRESS_THROTTLE_MS) {
        lastProgressEmitMs = now;
        this.emitStateChangedForSession(session);
      }
    });

    const onDone = (_ev: unknown, state: unknown): void => {
      session.reservedDownloadPaths.delete(savePath);
      session.activeDownloadItems.delete(item);
      if (this.sessions.get(session.profileId) !== session) {
        return;
      }
      record.receivedBytes = Math.max(
        0,
        Math.trunc(Number(item.getReceivedBytes?.() ?? record.receivedBytes) || 0),
      );
      const latestTotal = Math.max(
        0,
        Math.trunc(Number(item.getTotalBytes?.() ?? record.totalBytes) || 0),
      );
      if (latestTotal > 0) {
        record.totalBytes = latestTotal;
      } else if (state === 'completed' && record.receivedBytes > record.totalBytes) {
        record.totalBytes = record.receivedBytes;
      }
      record.state =
        state === 'completed' || state === 'cancelled' || state === 'interrupted'
          ? state
          : 'interrupted';
      record.completedAt = new Date().toISOString();
      this.emitStateChangedForSession(session);
    };

    if (typeof item.once === 'function') {
      item.once('done', onDone);
    } else {
      item.on('done', onDone);
    }
  }

  private resolveValidatedCompletedDownload(
    session: ProfileEmbeddedBrowserSession,
    downloadId?: string,
  ): { item: EmbeddedBrowserDownloadItem; savePath: string } {
    const candidate = downloadId
      ? session.downloads.find((d) => d.id === downloadId)
      : session.downloads.find((d) => d.state === 'completed');

    if (!candidate) {
      throw new Error(
        downloadId
          ? `Embedded browser download "${downloadId}" not found.`
          : `No completed downloads found for profile "${session.profileSnapshot.name}".`,
      );
    }
    if (candidate.state !== 'completed') {
      throw new Error(
        `Embedded browser download "${candidate.fileName}" is not completed (state: ${candidate.state}).`,
      );
    }
    if (!candidate.savePath) {
      throw new Error(`Embedded browser download "${candidate.fileName}" has no local save path.`);
    }

    const { profileDir, realProfileDir } = this.resolveVerifiedProfileDownloadsDir(
      session.profileSnapshot,
      session,
      { createIfMissing: false },
    );
    if (
      !isPathStrictlyInsideDir(candidate.savePath, profileDir) &&
      !isPathStrictlyInsideDir(candidate.savePath, realProfileDir)
    ) {
      throw new Error(
        `Refused access to download "${candidate.fileName}" outside isolated profile downloads directory.`,
      );
    }
    const leafStat = fs.lstatSync(candidate.savePath, { throwIfNoEntry: false });
    if (!leafStat) {
      throw new Error(`Downloaded file "${candidate.fileName}" no longer exists on disk.`);
    }
    if (leafStat.isSymbolicLink()) {
      throw new Error(
        `Refused symlink escape for download "${candidate.fileName}" outside isolated profile downloads directory.`,
      );
    }
    if (!leafStat.isFile()) {
      throw new Error(`Downloaded path for "${candidate.fileName}" is not a regular file.`);
    }
    const realSavePath = fs.realpathSync(candidate.savePath);
    if (!isPathStrictlyInsideDir(realSavePath, realProfileDir)) {
      throw new Error(
        `Refused symlink escape for download "${candidate.fileName}" outside isolated profile downloads directory.`,
      );
    }

    return { item: candidate, savePath: realSavePath };
  }

  private async revealFileInHostManager(filePath: string): Promise<void> {
    if (this.revealHostFile) {
      await this.revealHostFile(filePath);
      return;
    }
    if (typeof this.customElectron?.shell?.showItemInFolder === 'function') {
      this.customElectron.shell.showItemInFolder(filePath);
      return;
    }
    await this.warmDefaultElectronRuntime();
    if (typeof this.cachedDefaultElectron?.shell?.showItemInFolder === 'function') {
      this.cachedDefaultElectron.shell.showItemInFolder(filePath);
      return;
    }
    throw new Error('Host file reveal API is not available in this environment.');
  }

  private applyZoomToTab(
    tab: TrackedEmbeddedTab,
    params: { zoomFactor?: number; zoomDelta?: 'in' | 'out' | 'reset' },
  ): void {
    let nextZoom = tab.zoomFactor;
    if (typeof params.zoomFactor === 'number') {
      nextZoom = clampEmbeddedZoomFactor(params.zoomFactor);
    } else if (params.zoomDelta === 'in') {
      nextZoom = clampEmbeddedZoomFactor(tab.zoomFactor + EMBEDDED_ZOOM_STEP);
    } else if (params.zoomDelta === 'out') {
      nextZoom = clampEmbeddedZoomFactor(tab.zoomFactor - EMBEDDED_ZOOM_STEP);
    } else if (params.zoomDelta === 'reset') {
      nextZoom = 1;
    } else {
      nextZoom = clampEmbeddedZoomFactor(tab.zoomFactor);
    }

    tab.zoomFactor = nextZoom;
    const wc = tab.view.webContents;
    if (!tab.closing && !isWebContentsDestroyed(wc)) {
      wc.setZoomFactor?.(nextZoom);
    }
  }

  private stopFindInPageForSession(
    session: ProfileEmbeddedBrowserSession,
    preferredTabId?: string,
  ): void {
    const candidateIds = new Set<string>();
    if (preferredTabId) {
      candidateIds.add(preferredTabId);
    }
    if (session.findTabId) {
      candidateIds.add(session.findTabId);
    }
    if (session.activeTabId) {
      candidateIds.add(session.activeTabId);
    }
    for (const candidateId of candidateIds) {
      const candidateTab = session.tabs.get(candidateId);
      if (candidateTab && !candidateTab.closing && !isWebContentsDestroyed(candidateTab.view.webContents)) {
        candidateTab.view.webContents.stopFindInPage?.('clearSelection');
      }
    }
    session.findState = null;
    session.findTabId = null;
  }

  private async openPopupAsInternalTab(
    profile: Profile,
    originatingTab: TrackedEmbeddedTab,
    popupHttpsUrl: string,
    redirectSource: EmbeddedBrowserRedirectSource = originatingTab.redirectSource,
  ): Promise<void> {
    const session = this.sessions.get(profile.id);
    if (session && session.tabs.size >= MAX_EMBEDDED_TABS_PER_PROFILE) {
      // Reuse active or originating tab cleanly when already at the 16-tab cap
      await this.handleManage(profile, {
        action: 'navigate',
        profileId: profile.id,
        tabId: originatingTab.tabId,
        navAction: 'goto',
        url: popupHttpsUrl,
      });
      return;
    }

    await this.openTabInternal(profile, {
      url: popupHttpsUrl,
      activate: true,
      fromGuestRedirect: false,
      redirectSource,
    });
  }

  private async ensurePreparedSession(
    profile: Profile,
    session: ProfileEmbeddedBrowserSession,
    expectedGlobalGen: number,
    expectedSessionGen: number,
  ): Promise<{ effectiveProfile: Profile; prepared: PreparedIsolatedProfileSession }> {
    let effectiveProfile = profile;
    let alignedGeoOverride: AlignedGeoLocale | undefined;
    if (this.ensureProfileEgressVerified) {
      const verified = await this.ensureProfileEgressVerified(profile);
      effectiveProfile = verified.profile;
      alignedGeoOverride = verified.alignedGeo;
    }

    const assertActive = (): void => {
      if (
        this.globalCloseGeneration !== expectedGlobalGen ||
        session.generation !== expectedSessionGen
      ) {
        throw new Error(
          `Aborted opening embedded browser tab for "${effectiveProfile.name}": session was closed while initializing.`,
        );
      }
    };

    assertActive();
    await this.warmDefaultElectronRuntime();
    assertActive();
    const prepared = await this.isolatedWindowManager.prepareProfileIsolatedSession(
      effectiveProfile,
      alignedGeoOverride,
      {
        ownerId: `embedded-browser:${effectiveProfile.id}`,
        surfaceLabel: 'embedded browser',
        assertActive,
      },
    );

    session.profileSnapshot = effectiveProfile;
    session.partition = prepared.partition;
    session.proxyPort = prepared.proxyPort;
    session.appliedTz = prepared.alignedGeo.tz;
    session.appliedLocale = prepared.alignedGeo.browserLang;
    session.prepared = prepared;
    this.attachSessionDownloadListener(session, prepared);

    return { effectiveProfile, prepared };
  }

  private async openTabInternal(
    profile: Profile,
    params: {
      url?: string;
      target?: IsolatedWindowTarget;
      activate: boolean;
      fromGuestRedirect: boolean;
      redirectSource: EmbeddedBrowserRedirectSource;
    },
  ): Promise<{ snapshot: EmbeddedBrowserStateSnapshot; openedTabId: string }> {
    // Validate & classify destination URL up front (before spawning native WebContentsView)
    const destination = normalizeEmbeddedBrowserInputUrl(params.url, params.target);

    return this.runExclusiveForProfile(profile.id, () =>
      this.openTabUnlocked(profile, destination, params),
    );
  }

  private async openTabUnlocked(
    profile: Profile,
    destination: ClassifiedEmbeddedDestination,
    params: {
      url?: string;
      target?: IsolatedWindowTarget;
      activate: boolean;
      fromGuestRedirect: boolean;
      redirectSource: EmbeddedBrowserRedirectSource;
    },
  ): Promise<{ snapshot: EmbeddedBrowserStateSnapshot; openedTabId: string }> {
    const session = this.getOrCreateMetadataSession(profile);
    if (session.tabs.size >= MAX_EMBEDDED_TABS_PER_PROFILE) {
      throw new Error(
        `Maximum of ${MAX_EMBEDDED_TABS_PER_PROFILE} embedded browser tabs reached for profile "${profile.name}". Close an unused tab first.`,
      );
    }

    const expectedGlobalGen = this.globalCloseGeneration;
    const expectedSessionGen = session.generation;
    const { effectiveProfile, prepared } = await this.ensurePreparedSession(
      profile,
      session,
      expectedGlobalGen,
      expectedSessionGen,
    );

    const tabId = `tab_${crypto.randomBytes(6).toString('hex')}`;
    const view = await this.createWebContentsView({
      webPreferences: {
        partition: prepared.partition,
        preload: this.preloadPath,
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        webSecurity: true,
        devTools: false,
        spellcheck: false,
        navigateOnDragDrop: false,
        navigateOnDrop: false,
        disableDialogs: false,
        additionalArguments: [`--claudedeck-fp-b64=${prepared.fpPayloadBase64}`],
      },
    });
    try {
      view.setBackgroundColor?.('#0b0f17');
    } catch {
      // Optional View styling API
    }

    const effectiveRedirectSource: EmbeddedBrowserRedirectSource =
      params.fromGuestRedirect && params.redirectSource === 'manual'
        ? 'xdg-open'
        : params.redirectSource;

    let antiDetectHandle: AttachedIsolatedAntiDetectHandle | null = null;
    const placeholderHandle: AttachedIsolatedAntiDetectHandle = {
      markIntentionalDetach: () => {
        antiDetectHandle?.markIntentionalDetach();
      },
      detachCleanly: () => {
        antiDetectHandle?.detachCleanly();
      },
    };

    const tab: TrackedEmbeddedTab = {
      tabId,
      profileId: effectiveProfile.id,
      view,
      antiDetectHandle: placeholderHandle,
      url: destination.kind === 'https' ? destination.url : 'about:blank',
      lastCommittedUrl: 'about:blank',
      syntheticDisplayUrl: null,
      currentAllowedDataUrl: null,
      title: 'New Tab',
      isLoading: false,
      lastLoadFailed: false,
      failedLoadCommitPending: false,
      loadError: null,
      zoomFactor: 1,
      unreadRedirect: params.fromGuestRedirect,
      openedFromGuestRedirect: params.fromGuestRedirect,
      redirectSource: effectiveRedirectSource,
      createdAt: new Date().toISOString(),
      initializingAboutBlank: true,
      closing: false,
      inFlightOAuthUrl: null,
      lastHandledOAuthUrl: null,
      lastHandledOAuthAtMs: 0,
      oauthAutoCloseTimer: null,
    };

    this.attachTabWebContentsListeners(session, tab);

    try {
      antiDetectHandle = await this.isolatedWindowManager.attachAntiDetectToWebContents(
        effectiveProfile,
        prepared,
        view.webContents,
        {
          assertActive: () => {
            if (
              this.globalCloseGeneration !== expectedGlobalGen ||
              session.generation !== expectedSessionGen
            ) {
              throw new Error(
                `Aborted opening embedded browser tab for "${effectiveProfile.name}": session was closed while applying CDP overrides.`,
              );
            }
          },
          isTargetDestroyed: () => tab.closing || isWebContentsDestroyed(view.webContents),
          onUnexpectedDetach: () => this.handleUnexpectedTabCdpDetach(effectiveProfile.id, tabId),
        },
      );
      tab.antiDetectHandle = antiDetectHandle;
      tab.initializingAboutBlank = false;
      session.cdpOverridesApplied = true;
    } catch (err) {
      tab.initializingAboutBlank = false;
      this.destroyTabResources(session, tab);
      throw err;
    }

    session.tabs.set(tabId, tab);
    if (params.activate || session.activeTabId === null) {
      session.activeTabId = tabId;
    }
    this.syncMountedView();

    try {
      if (destination.kind === 'self-test') {
        const selfTestDataUrl = buildSelfTestDataUrl(effectiveProfile, prepared.alignedGeo);
        await this.renderDataUrlInTab(
          session,
          tab,
          selfTestDataUrl,
          'self-test',
          `Claude-VM Isolation Self-Test — ${effectiveProfile.name}`,
        );
      } else if (destination.kind === 'https') {
        tab.url = destination.url;
        tab.syntheticDisplayUrl = null;
        tab.lastLoadFailed = false;
        tab.title = deriveFallbackTabTitle(destination.url);
        if (typeof view.webContents.loadURL === 'function') {
          tab.isLoading = true;
          const loadTask = Promise.resolve(view.webContents.loadURL(destination.url))
            .then(() => {
              if (!tab.closing && !isWebContentsDestroyed(view.webContents)) {
                tab.isLoading =
                  typeof view.webContents.isLoading === 'function'
                    ? Boolean(view.webContents.isLoading())
                    : false;
                this.emitStateChangedForSession(session);
              }
            })
            .catch(() => {
              if (!tab.closing && !isWebContentsDestroyed(view.webContents)) {
                tab.isLoading = false;
                this.emitStateChangedForSession(session);
              }
            });
          this.trackBackgroundTask(loadTask);
        }
      } else if (
        destination.kind === 'loopback-oauth' &&
        this.isOAuthRelayPermittedForTab(tab, view.webContents, true)
      ) {
        await this.interceptLoopbackHttpCallback(session, tab, destination.parsed);
      } else if (
        destination.kind === 'claude-protocol' &&
        this.isOAuthRelayPermittedForTab(tab, view.webContents, true)
      ) {
        await this.interceptClaudeProtocolCallback(session, tab, destination.rawUrl);
      }
    } catch (err) {
      this.removeTabFromSession(session, tabId);
      throw err;
    }

    const snapshot = this.emitStateChangedForSession(session);
    return { snapshot, openedTabId: tabId };
  }

  public async openGuestRedirectUrl(
    profile: Profile,
    params: {
      url: string;
      source: 'claude-desktop' | 'claude-code' | 'xdg-open';
    },
  ): Promise<EmbeddedBrowserStateSnapshot> {
    const { snapshot, openedTabId } = await this.openTabInternal(profile, {
      url: params.url,
      activate: true,
      fromGuestRedirect: true,
      redirectSource: params.source,
    });

    this.emitWorkbenchNavigateEvent({
      profileId: profile.id,
      targetView: 'browser',
      reason: 'guest-open-url',
      url: sanitizeUrlForDisplay(params.url),
      tabId: openedTabId,
      source: params.source,
      message: null,
      timestamp: new Date().toISOString(),
    });

    return snapshot;
  }

  public async handleManage(
    profile: Profile,
    rawInput: ManageEmbeddedBrowserCommandInput | ManageEmbeddedBrowserInput,
  ): Promise<EmbeddedBrowserStateSnapshot> {
    const input = ManageEmbeddedBrowserInputSchema.parse(rawInput);
    if (input.profileId !== profile.id) {
      throw new Error(
        `Profile ID mismatch: input "${input.profileId}" does not match profile "${profile.id}".`,
      );
    }

    switch (input.action) {
      case 'get-state': {
        return this.getProfileStateSnapshot(profile);
      }

      case 'open-tab': {
        const { snapshot } = await this.openTabInternal(profile, {
          url: input.url,
          target: input.target,
          activate: input.activate,
          fromGuestRedirect: false,
          redirectSource: 'manual',
        });
        return snapshot;
      }

      case 'activate-tab': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            throw new Error(`Embedded browser tab "${input.tabId}" not found.`);
          }
          session.profileSnapshot = profile;
          const tab = session.tabs.get(input.tabId);
          if (!tab || tab.closing || isWebContentsDestroyed(tab.view.webContents)) {
            throw new Error(`Embedded browser tab "${input.tabId}" not found.`);
          }
          const prevFindTabId = session.findTabId;
          session.activeTabId = tab.tabId;
          if (session.findState?.active && prevFindTabId && prevFindTabId !== tab.tabId) {
            const prevFindTab = session.tabs.get(prevFindTabId);
            if (prevFindTab && !prevFindTab.closing && !isWebContentsDestroyed(prevFindTab.view.webContents)) {
              prevFindTab.view.webContents.stopFindInPage?.('clearSelection');
            }
            session.findTabId = tab.tabId;
            session.findState = {
              active: true,
              query: session.findState.query,
              activeMatchOrdinal: 0,
              matches: 0,
            };
          }
          if (session.viewportVisible) {
            tab.unreadRedirect = false;
          }
          this.syncMountedView();
          return this.emitStateChangedForSession(session);
        });
      }

      case 'close-tab': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            return this.getProfileStateSnapshot(profile);
          }
          session.profileSnapshot = profile;
          this.removeTabFromSession(session, input.tabId);
          return this.emitStateChangedForSession(session);
        });
      }

      case 'navigate': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if ((!session || session.tabs.size === 0) && !input.tabId && input.navAction === 'goto') {
            if (typeof input.url !== 'string' || !input.url.trim()) {
              throw new Error('Navigation action "goto" requires a non-empty URL.');
            }
            const destination = normalizeEmbeddedBrowserInputUrl(input.url);
            const { snapshot } = await this.openTabUnlocked(profile, destination, {
              url: input.url,
              activate: true,
              fromGuestRedirect: false,
              redirectSource: 'manual',
            });
            return snapshot;
          }

          if (!session) {
            throw new Error(`No open embedded browser tabs for profile "${profile.name}".`);
          }
          session.profileSnapshot = profile;

          const targetTabId = input.tabId ?? session.activeTabId;
          if (!targetTabId) {
            throw new Error(`No active embedded browser tab for profile "${profile.name}".`);
          }
          const tab = session.tabs.get(targetTabId);
          if (!tab || tab.closing || isWebContentsDestroyed(tab.view.webContents)) {
            throw new Error(`Embedded browser tab "${targetTabId}" not found.`);
          }

          const wc = tab.view.webContents;
          switch (input.navAction) {
            case 'goto': {
              if (typeof input.url !== 'string' || !input.url.trim()) {
                throw new Error('Navigation action "goto" requires a non-empty URL.');
              }
              const destination = normalizeEmbeddedBrowserInputUrl(input.url);
              this.cancelTabOAuthAutoCloseTimer(tab);
              tab.redirectSource = 'manual';
              tab.openedFromGuestRedirect = false;
              if (destination.kind === 'https') {
                if (tab.currentAllowedDataUrl) {
                  this.clearTabAllowedDataUrls(session, tab);
                }
                if (!tab.lastCommittedUrl.startsWith('https://')) {
                  tab.lastCommittedUrl = 'about:blank';
                }
                const hadError = tab.loadError !== null;
                tab.syntheticDisplayUrl = null;
                tab.lastLoadFailed = false;
                tab.failedLoadCommitPending = false;
                tab.loadError = null;
                tab.url = destination.url;
                tab.title = deriveFallbackTabTitle(destination.url);
                if (hadError) {
                  this.syncMountedView();
                }
                if (typeof wc.loadURL === 'function') {
                  tab.isLoading = true;
                  const loadTask = Promise.resolve(wc.loadURL(destination.url))
                    .then(() => {
                      if (!tab.closing && !isWebContentsDestroyed(wc)) {
                        tab.isLoading =
                          typeof wc.isLoading === 'function' ? Boolean(wc.isLoading()) : false;
                        this.emitStateChangedForSession(session);
                      }
                    })
                    .catch(() => {
                      if (!tab.closing && !isWebContentsDestroyed(wc)) {
                        tab.isLoading = false;
                        this.emitStateChangedForSession(session);
                      }
                    });
                  this.trackBackgroundTask(loadTask);
                }
              } else if (
                destination.kind === 'loopback-oauth' &&
                this.isOAuthRelayPermittedForTab(tab, wc, true)
              ) {
                await this.interceptLoopbackHttpCallback(session, tab, destination.parsed);
                return this.getProfileStateSnapshot(profile);
              } else if (
                destination.kind === 'claude-protocol' &&
                this.isOAuthRelayPermittedForTab(tab, wc, true)
              ) {
                await this.interceptClaudeProtocolCallback(session, tab, destination.rawUrl);
                return this.getProfileStateSnapshot(profile);
              }
              break;
            }
            case 'back': {
              if (wc.navigationHistory && typeof wc.navigationHistory.canGoBack === 'function') {
                if (wc.navigationHistory.canGoBack()) {
                  wc.navigationHistory.goBack();
                }
              } else if (typeof wc.canGoBack === 'function' && wc.canGoBack()) {
                wc.goBack?.();
              }
              break;
            }
            case 'forward': {
              if (
                wc.navigationHistory &&
                typeof wc.navigationHistory.canGoForward === 'function'
              ) {
                if (wc.navigationHistory.canGoForward()) {
                  wc.navigationHistory.goForward();
                }
              } else if (typeof wc.canGoForward === 'function' && wc.canGoForward()) {
                wc.goForward?.();
              }
              break;
            }
            case 'reload': {
              const prevFailedUrl = tab.loadError?.failedUrl ?? null;
              const hadError = tab.loadError !== null;
              tab.loadError = null;
              tab.lastLoadFailed = false;
              tab.failedLoadCommitPending = false;
              if (hadError) {
                this.syncMountedView();
              }
              const liveUrl =
                typeof wc.getURL === 'function' ? String(wc.getURL() ?? '').trim() : '';
              const reloadUrl =
                prevFailedUrl && isAllowedIsolatedNavigationUrl(prevFailedUrl)
                  ? prevFailedUrl
                  : tab.lastCommittedUrl.startsWith('https://')
                    ? tab.lastCommittedUrl
                    : tab.url;
              if (
                (hadError || liveUrl.startsWith('chrome-error://')) &&
                tab.syntheticDisplayUrl === null &&
                reloadUrl.startsWith('https://') &&
                typeof wc.loadURL === 'function'
              ) {
                tab.isLoading = true;
                const reloadTask = Promise.resolve(wc.loadURL(reloadUrl))
                  .then(() => {
                    if (!tab.closing && !isWebContentsDestroyed(wc)) {
                      tab.isLoading =
                        typeof wc.isLoading === 'function' ? Boolean(wc.isLoading()) : false;
                      this.emitStateChangedForSession(session);
                    }
                  })
                  .catch(() => {
                    if (!tab.closing && !isWebContentsDestroyed(wc)) {
                      tab.isLoading = false;
                      this.emitStateChangedForSession(session);
                    }
                  });
                this.trackBackgroundTask(reloadTask);
              } else if (typeof wc.reload === 'function') {
                wc.reload();
              } else if (
                tab.syntheticDisplayUrl === null &&
                reloadUrl.startsWith('https://') &&
                typeof wc.loadURL === 'function'
              ) {
                tab.isLoading = true;
                const reloadTask = Promise.resolve(wc.loadURL(reloadUrl))
                  .then(() => {
                    if (!tab.closing && !isWebContentsDestroyed(wc)) {
                      tab.isLoading =
                        typeof wc.isLoading === 'function' ? Boolean(wc.isLoading()) : false;
                      this.emitStateChangedForSession(session);
                    }
                  })
                  .catch(() => {
                    if (!tab.closing && !isWebContentsDestroyed(wc)) {
                      tab.isLoading = false;
                      this.emitStateChangedForSession(session);
                    }
                  });
                this.trackBackgroundTask(reloadTask);
              }
              break;
            }
            case 'stop': {
              wc.stop?.();
              tab.isLoading = false;
              break;
            }
          }

          return this.emitStateChangedForSession(session);
        });
      }

      case 'set-viewport': {
        const bounds = EmbeddedBrowserBoundsSchema.parse(input.bounds);
        if (!input.visible && !this.sessions.has(profile.id)) {
          if (this.visibleProfileId === profile.id) {
            this.visibleProfileId = null;
          }
          this.syncMountedView();
          return this.getProfileStateSnapshot(profile);
        }

        const session = this.getOrCreateMetadataSession(profile);
        session.viewportBounds = bounds;

        if (input.visible) {
          this.visibleProfileId = profile.id;
          for (const [otherId, otherSession] of this.sessions.entries()) {
            if (otherId !== profile.id) {
              otherSession.viewportVisible = false;
            }
          }
          session.viewportVisible = true;
          if (session.activeTabId) {
            const activeTab = session.tabs.get(session.activeTabId);
            if (activeTab) {
              activeTab.unreadRedirect = false;
            }
          }
        } else {
          session.viewportVisible = false;
          if (this.visibleProfileId === profile.id) {
            this.visibleProfileId = null;
          }
        }

        this.syncMountedView();
        return this.emitStateChangedForSession(session);
      }

      case 'mark-read': {
        const session = this.sessions.get(profile.id);
        if (!session) {
          return this.getProfileStateSnapshot(profile);
        }
        session.profileSnapshot = profile;
        if (input.tabId) {
          const tab = session.tabs.get(input.tabId);
          if (tab) {
            tab.unreadRedirect = false;
          }
        } else {
          for (const tab of session.tabs.values()) {
            tab.unreadRedirect = false;
          }
        }
        return this.emitStateChangedForSession(session);
      }

      case 'find-in-page': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            throw new Error(`No open embedded browser tabs for profile "${profile.name}".`);
          }
          session.profileSnapshot = profile;
          const targetTabId = input.tabId ?? session.activeTabId;
          if (!targetTabId) {
            throw new Error(`No active embedded browser tab for profile "${profile.name}".`);
          }
          const tab = session.tabs.get(targetTabId);
          if (!tab || tab.closing || isWebContentsDestroyed(tab.view.webContents)) {
            throw new Error(`Embedded browser tab "${targetTabId}" not found.`);
          }
          const wc = tab.view.webContents;
          if (session.findTabId && session.findTabId !== tab.tabId) {
            const prevTab = session.tabs.get(session.findTabId);
            if (prevTab && !prevTab.closing && !isWebContentsDestroyed(prevTab.view.webContents)) {
              prevTab.view.webContents.stopFindInPage?.('clearSelection');
            }
          }

          const query = typeof input.findQuery === 'string' ? input.findQuery.slice(0, 200) : '';
          session.findTabId = tab.tabId;
          if (!query) {
            wc.stopFindInPage?.('clearSelection');
            session.findState = {
              active: true,
              query: '',
              activeMatchOrdinal: 0,
              matches: 0,
            };
          } else {
            const queryChanged = session.findState?.query !== query;
            session.findState = {
              active: true,
              query,
              activeMatchOrdinal: queryChanged ? 0 : (session.findState?.activeMatchOrdinal ?? 0),
              matches: queryChanged ? 0 : (session.findState?.matches ?? 0),
            };
            wc.findInPage?.(query, {
              forward: input.findForward ?? true,
              findNext: input.findNext ?? false,
            });
          }
          return this.emitStateChangedForSession(session);
        });
      }

      case 'stop-find-in-page': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            return this.getProfileStateSnapshot(profile);
          }
          session.profileSnapshot = profile;
          this.stopFindInPageForSession(session, input.tabId);
          return this.emitStateChangedForSession(session);
        });
      }

      case 'set-zoom': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            throw new Error(`No open embedded browser tabs for profile "${profile.name}".`);
          }
          session.profileSnapshot = profile;
          const targetTabId = input.tabId ?? session.activeTabId;
          if (!targetTabId) {
            throw new Error(`No active embedded browser tab for profile "${profile.name}".`);
          }
          const tab = session.tabs.get(targetTabId);
          if (!tab || tab.closing || isWebContentsDestroyed(tab.view.webContents)) {
            throw new Error(`Embedded browser tab "${targetTabId}" not found.`);
          }
          this.applyZoomToTab(tab, {
            zoomFactor: input.zoomFactor,
            zoomDelta: input.zoomDelta,
          });
          return this.emitStateChangedForSession(session);
        });
      }

      case 'reveal-download': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            throw new Error(`No completed downloads found for profile "${profile.name}".`);
          }
          session.profileSnapshot = profile;
          const { savePath } = this.resolveValidatedCompletedDownload(session, input.downloadId);
          await this.revealFileInHostManager(savePath);
          return this.getProfileStateSnapshot(profile);
        });
      }

      case 'push-download-to-vm': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            throw new Error(`No completed downloads found for profile "${profile.name}".`);
          }
          session.profileSnapshot = profile;
          const { item, savePath } = this.resolveValidatedCompletedDownload(
            session,
            input.downloadId,
          );
          if (!this.pushHostFileToVm) {
            throw new Error('Pushing downloads to the guest VM is not configured in this host.');
          }
          await this.pushHostFileToVm(profile.id, savePath, item.fileName);
          return this.getProfileStateSnapshot(profile);
        });
      }

      case 'clear-downloads': {
        return this.runExclusiveForProfile(profile.id, async () => {
          const session = this.sessions.get(profile.id);
          if (!session) {
            return this.getProfileStateSnapshot(profile);
          }
          session.profileSnapshot = profile;
          session.downloads = session.downloads.filter((d) => d.state === 'progressing');
          return this.emitStateChangedForSession(session);
        });
      }
    }
  }

  public async closeProfileTabs(profileId: string): Promise<void> {
    const existing = this.sessions.get(profileId);
    if (existing) {
      existing.generation += 1;
    }

    await this.runExclusiveForProfile(profileId, async () => {
      const session = this.sessions.get(profileId);
      if (!session) {
        return;
      }
      const profileSnap = session.profileSnapshot;
      session.viewportVisible = false;
      if (this.visibleProfileId === profileId) {
        this.visibleProfileId = null;
      }
      this.syncMountedView();

      this.detachSessionDownloadListener(session);
      for (const activeItem of Array.from(session.activeDownloadItems)) {
        try {
          activeItem.cancel?.();
        } catch {
          // Ignore download cancellation errors during teardown
        }
      }
      session.activeDownloadItems.clear();
      session.reservedDownloadPaths.clear();
      session.findState = null;
      session.findTabId = null;

      const tabs = Array.from(session.tabs.values());
      session.tabs.clear();
      session.activeTabId = null;
      for (const tab of tabs) {
        this.destroyTabResources(session, tab);
      }
      this.sessions.delete(profileId);
      if (profileSnap) {
        try {
          this.onStateChanged?.(this.getProfileStateSnapshot(profileSnap));
        } catch {
          // Never allow observer errors to disrupt embedded browser teardown
        }
      }
    });
  }

  public async closeAll(): Promise<void> {
    this.globalCloseGeneration += 1;
    this.visibleProfileId = null;
    this.unmountCurrentView();

    const profileIds = Array.from(
      new Set([...this.sessions.keys(), ...this.profileLocks.keys()]),
    );
    for (const profileId of profileIds) {
      await this.closeProfileTabs(profileId);
    }
    await this.flushPendingOperations();
  }
}
