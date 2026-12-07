import crypto from 'node:crypto';
import type { WebPreferences } from 'electron';
import type { z } from 'zod';
import {
  EmbeddedBrowserBoundsSchema,
  EmbeddedBrowserStateSnapshotSchema,
  EmbeddedBrowserTabSchema,
  EmbeddedOAuthRelayEventSchema,
  ManageEmbeddedBrowserInputSchema,
  WorkbenchNavigationEventSchema,
  type AlignedGeoLocale,
  type EmbeddedBrowserBounds,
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
  validateStrictPublicHttpsUrl,
  type AttachedIsolatedAntiDetectHandle,
  type IsolatedWindowManager,
  type IsolatedWindowSessionLike,
  type IsolatedWindowWebContentsLike,
  type PreparedIsolatedProfileSession,
} from './isolated-window-manager.js';

export const MAX_EMBEDDED_TABS_PER_PROFILE = 16;
export const DEFAULT_EMBEDDED_NEW_TAB_URL = 'https://www.google.com/';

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
  close?(opts?: { waitForBeforeUnload?: boolean }): void;
  destroy?(): void;
  focus?(): void;
  readonly navigationHistory?: EmbeddedWebContentsNavigationHistoryLike;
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
  unreadRedirect: boolean;
  openedFromGuestRedirect: boolean;
  redirectSource: EmbeddedBrowserRedirectSource;
  createdAt: string;
  initializingAboutBlank: boolean;
  closing: boolean;
  inFlightOAuthUrl: string | null;
  lastHandledOAuthUrl: string | null;
  lastHandledOAuthAtMs: number;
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

async function loadDefaultWebContentsViewCtor(): Promise<
  new (options?: EmbeddedWebContentsViewConstructorOptions) => EmbeddedWebContentsViewLike
> {
  type RawElectronMod = {
    WebContentsView?: unknown;
  };
  const mod = (await import('electron')) as unknown as RawElectronMod & {
    default?: RawElectronMod | string;
  };
  if (typeof mod.WebContentsView === 'function') {
    return mod.WebContentsView as new (
      options?: EmbeddedWebContentsViewConstructorOptions,
    ) => EmbeddedWebContentsViewLike;
  }
  if (
    mod.default &&
    typeof mod.default === 'object' &&
    typeof mod.default.WebContentsView === 'function'
  ) {
    return mod.default.WebContentsView as new (
      options?: EmbeddedWebContentsViewConstructorOptions,
    ) => EmbeddedWebContentsViewLike;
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
    let session = this.sessions.get(profile.id);
    if (!session) {
      session = {
        profileId: profile.id,
        profileSnapshot: profile,
        partition: `persist:claudedeck-p-${profile.id}`,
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
        generation: 0,
      };
      this.sessions.set(profile.id, session);
    } else {
      session.profileSnapshot = profile;
      session.proxyPort = profile.proxy.dedicatedMixedPort;
      if (!session.prepared) {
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
      createdAt: tab.createdAt,
    });
  }

  public getProfileStateSnapshot(profile: Profile): EmbeddedBrowserStateSnapshot {
    const session = this.sessions.get(profile.id);
    if (!session) {
      return EmbeddedBrowserStateSnapshotSchema.parse({
        profileId: profile.id,
        partition: `persist:claudedeck-p-${profile.id}`,
        proxyPort: profile.proxy.dedicatedMixedPort,
        appliedTz: profile.geo.resolvedTimezone ?? null,
        appliedLocale: profile.geo.resolvedBrowserLang,
        cdpOverridesApplied: false,
        activeTabId: null,
        unreadRedirectCount: 0,
        viewportVisible: false,
        tabs: [],
        lastOAuthEvent: null,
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
        bounds.width > 0 &&
        bounds.height > 0,
    );

    if (!shouldMount || !hostWindow || !activeSession || !activeTab) {
      this.unmountCurrentView();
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

  private destroyTabResources(
    session: ProfileEmbeddedBrowserSession,
    tab: TrackedEmbeddedTab,
  ): void {
    tab.closing = true;
    if (this.mountedView?.view === tab.view) {
      this.unmountCurrentView();
    }
    if (tab.currentAllowedDataUrl) {
      session.prepared?.revokeGeneratedDataUrl(tab.currentAllowedDataUrl);
      tab.currentAllowedDataUrl = null;
    }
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
    if (tab.currentAllowedDataUrl && tab.currentAllowedDataUrl !== dataUrl) {
      session.prepared?.revokeGeneratedDataUrl(tab.currentAllowedDataUrl);
    }
    session.prepared?.allowGeneratedDataUrl(dataUrl);
    tab.currentAllowedDataUrl = dataUrl;
    tab.syntheticDisplayUrl = displayUrl;
    tab.url = displayUrl;
    tab.lastLoadFailed = false;
    tab.title = title;
    tab.isLoading = false;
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
        if (tab.currentAllowedDataUrl) {
          session.prepared?.revokeGeneratedDataUrl(tab.currentAllowedDataUrl);
          tab.currentAllowedDataUrl = null;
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
        this.emitStateChangedForSession(session);
        return;
      }
      if (isAllowedIsolatedNavigationUrl(trimmed)) {
        tab.syntheticDisplayUrl = null;
        tab.lastLoadFailed = false;
        tab.lastCommittedUrl = trimmed;
        tab.url = trimmed;
        if (!tab.title || tab.title === 'New Tab') {
          tab.title = deriveFallbackTabTitle(trimmed);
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

    wc.on('did-start-loading', () => {
      if (tab.closing || tab.initializingAboutBlank) {
        return;
      }
      tab.isLoading = true;
      this.emitStateChangedForSession(session);
    });

    const onLoadStopped = (): void => {
      if (tab.closing || tab.initializingAboutBlank) {
        return;
      }
      tab.isLoading = false;
      this.emitStateChangedForSession(session);
    };
    wc.on('did-stop-loading', onLoadStopped);
    wc.on('did-finish-load', onLoadStopped);
    wc.on(
      'did-fail-load',
      (
        _event: unknown,
        errorCode: unknown,
        _errorDescription: unknown,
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
        tab.isLoading = false;
        tab.lastLoadFailed = true;
        if (typeof validatedURL === 'string') {
          const trimmedFailedUrl = validatedURL.trim();
          if (isAllowedIsolatedNavigationUrl(trimmedFailedUrl)) {
            tab.url = trimmedFailedUrl;
            if (!tab.title || tab.title === 'New Tab') {
              tab.title = deriveFallbackTabTitle(trimmedFailedUrl);
            }
          }
        }
        this.emitStateChangedForSession(session);
      },
    );

    wc.on('destroyed', () => {
      if (tab.closing) {
        return;
      }
      if (this.removeTabFromSession(session, tab.tabId)) {
        this.emitStateChangedForSession(session);
      }
    });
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
    const prepared = await this.isolatedWindowManager.prepareProfileIsolatedSession(
      effectiveProfile,
      alignedGeoOverride,
      {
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
      unreadRedirect: params.fromGuestRedirect,
      openedFromGuestRedirect: params.fromGuestRedirect,
      redirectSource: effectiveRedirectSource,
      createdAt: new Date().toISOString(),
      initializingAboutBlank: true,
      closing: false,
      inFlightOAuthUrl: null,
      lastHandledOAuthUrl: null,
      lastHandledOAuthAtMs: 0,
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
          session.activeTabId = tab.tabId;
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
              tab.redirectSource = 'manual';
              tab.openedFromGuestRedirect = false;
              if (destination.kind === 'https') {
                if (tab.currentAllowedDataUrl) {
                  session.prepared?.revokeGeneratedDataUrl(tab.currentAllowedDataUrl);
                  tab.currentAllowedDataUrl = null;
                }
                if (!tab.lastCommittedUrl.startsWith('https://')) {
                  tab.lastCommittedUrl = 'about:blank';
                }
                tab.syntheticDisplayUrl = null;
                tab.lastLoadFailed = false;
                tab.url = destination.url;
                tab.title = deriveFallbackTabTitle(destination.url);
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
              if (typeof wc.reload === 'function') {
                wc.reload();
              } else {
                const reloadUrl = tab.lastCommittedUrl.startsWith('https://')
                  ? tab.lastCommittedUrl
                  : tab.url;
                if (
                  tab.syntheticDisplayUrl === null &&
                  reloadUrl.startsWith('https://') &&
                  typeof wc.loadURL === 'function'
                ) {
                  tab.lastLoadFailed = false;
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
