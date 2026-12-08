import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  CheckCircle2,
  Download,
  ExternalLink,
  FolderOpen,
  Globe,
  Languages,
  Lock,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  EmbeddedBrowserBounds,
  EmbeddedBrowserDownloadItem,
  EmbeddedBrowserLoadError,
  EmbeddedBrowserRedirectSource,
  EmbeddedBrowserStateSnapshot,
  EmbeddedBrowserTab,
  IsolatedWindowTarget,
  Profile,
} from '@claudedeck/shared';
import { isMockBridgeActive } from '../bridge/mock-bridge.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { TranslationDrawer, formatBridgeErrorMessage } from './TranslationDrawer.js';

export interface EmbeddedBrowserViewProps {
  profile: Profile;
  api: ClaudeDeckBridgeApi;
  isVisible: boolean;
  hasModalOverlay?: boolean;
  layoutShiftKey?: string | number | boolean;
  browserState?: EmbeddedBrowserStateSnapshot | null;
  isProfileBusy?: boolean;
  onBrowserStateChange?: (snapshot: EmbeddedBrowserStateSnapshot) => void;
  onOpenIsolatedWindow?: (target: IsolatedWindowTarget) => void;
  onLaunchProfile?: () => void;
  onVerifyEgress?: (profileId: string) => Promise<void> | void;
}

const EMPTY_BROWSER_TABS: readonly EmbeddedBrowserTab[] = [];
export const DEFAULT_NEW_TAB_URL = 'https://www.google.com/';

const KNOWN_NON_HIERARCHICAL_SCHEME_REGEX =
  /^(?:about|data|claude|javascript|vbscript|blob|mailto):/i;

function isValidPortSuffix(portStr: string): boolean {
  if (!/^\d{1,5}$/.test(portStr)) return false;
  const num = Number(portStr);
  return Number.isInteger(num) && num >= 1 && num <= 65535;
}

export function resolveOmniboxInputToUrl(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return DEFAULT_NEW_TAB_URL;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return trimmed;
  }
  if (KNOWN_NON_HIERARCHICAL_SCHEME_REGEX.test(trimmed)) {
    return trimmed;
  }
  if (/\s/.test(trimmed)) {
    return `https://www.google.com/search?q=${encodeURIComponent(trimmed)}`;
  }

  const authority = trimmed.split(/[/?#]/, 1)[0] ?? '';
  let hasValidHostPort = false;
  if (authority.startsWith('[')) {
    const ipv6Match = /^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$/.exec(authority);
    if (!ipv6Match || (ipv6Match[2] !== undefined && !isValidPortSuffix(ipv6Match[2]))) {
      return `https://www.google.com/search?q=${encodeURIComponent(trimmed)}`;
    }
    hasValidHostPort = Boolean(ipv6Match[2]);
  } else if (authority.includes(':')) {
    const colonIdx = authority.lastIndexOf(':');
    const hostPart = authority.slice(0, colonIdx);
    const portPart = authority.slice(colonIdx + 1);
    if (!hostPart || !/^[a-zA-Z0-9.-]+$/.test(hostPart) || !isValidPortSuffix(portPart)) {
      return `https://www.google.com/search?q=${encodeURIComponent(trimmed)}`;
    }
    hasValidHostPort = true;
  }

  const lowerAuthority = authority.toLowerCase();
  const isLoopback =
    lowerAuthority === 'localhost' ||
    lowerAuthority.startsWith('localhost:') ||
    lowerAuthority === '127.0.0.1' ||
    lowerAuthority.startsWith('127.0.0.1:') ||
    lowerAuthority === '[::1]' ||
    lowerAuthority.startsWith('[::1]:');

  if (!isLoopback && !hasValidHostPort && !trimmed.includes('.') && !trimmed.includes('/')) {
    return `https://www.google.com/search?q=${encodeURIComponent(trimmed)}`;
  }

  return isLoopback ? `http://${trimmed}` : `https://${trimmed}`;
}
const SENSITIVE_QUERY_PARAM_REGEX =
  /([?&](?:[a-z0-9_.-]*[_-])?(?:code|state|token|auth|pass(?:word|wd)?|secret|key|session|cred(?:ential)?s?|sig(?:nature)?|nonce|verifier|assertion|ticket|otp)=)[^&#\s]*/gi;

export function redactBrowserDisplayUrl(rawUrl: string | null | undefined): string {
  if (!rawUrl) return '';
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  return trimmed
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s?#]+@/gi, '$1[REDACTED]@')
    .replace(SENSITIVE_QUERY_PARAM_REGEX, '$1[REDACTED]')
    .replace(/#.+$/, '#[REDACTED]');
}

function formatRedirectSourceLabel(
  source: EmbeddedBrowserRedirectSource,
  isEn: boolean,
): string | null {
  if (source === 'claude-desktop') {
    return 'Desktop';
  }
  if (source === 'claude-code') {
    return 'Code';
  }
  if (source === 'xdg-open') {
    return isEn ? 'VM Link' : 'VM 外链';
  }
  return null;
}

function formatLoadErrorHeading(
  category: EmbeddedBrowserLoadError['category'],
  isEn: boolean,
): string {
  switch (category) {
    case 'proxy-blocked':
      return isEn ? 'Proxy Exit Blocked' : '代理出口连接被拦截';
    case 'tls-error':
      return isEn ? 'TLS Handshake Failed' : 'TLS 安全连接失败';
    case 'dns-error':
      return isEn ? 'DNS Lookup Failed' : '域名解析失败';
    case 'timeout':
      return isEn ? 'Connection Timed Out' : '连接超时';
    case 'network-error':
    default:
      return isEn ? 'Page Failed to Load' : '页面加载失败';
  }
}

function extractErrorHostname(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.host || redactBrowserDisplayUrl(rawUrl);
  } catch {
    return redactBrowserDisplayUrl(rawUrl) || rawUrl;
  }
}

const COMPLETED_DOWNLOAD_PILL_TTL_MS = 10_000;

function pickLatestManagedDownload(
  downloads: readonly EmbeddedBrowserDownloadItem[],
  dismissedIds: ReadonlySet<string>,
): EmbeddedBrowserDownloadItem | null {
  if (downloads.length === 0) return null;
  const progressing = downloads.filter(
    (d) => d.state === 'progressing' && !dismissedIds.has(d.id),
  );
  if (progressing.length > 0) {
    return progressing.reduce((best, cur) => (cur.startedAt >= best.startedAt ? cur : best));
  }
  const completed = downloads.filter((d) => d.state === 'completed' && !dismissedIds.has(d.id));
  if (completed.length > 0) {
    const latest = completed.reduce((best, cur) =>
      (cur.completedAt ?? cur.startedAt) >= (best.completedAt ?? best.startedAt) ? cur : best,
    );
    if (latest.completedAt) {
      const completedMs = Date.parse(latest.completedAt);
      if (Number.isFinite(completedMs) && Date.now() - completedMs >= COMPLETED_DOWNLOAD_PILL_TTL_MS) {
        return null;
      }
    }
    return latest;
  }
  return null;
}

function measureStageBounds(el: HTMLElement | null): EmbeddedBrowserBounds {
  if (!el) {
    return { x: 0, y: 0, width: 0, height: 0 };
  }
  const rect = el.getBoundingClientRect();
  return {
    x: Math.max(0, Math.min(16384, Math.round(rect.left))),
    y: Math.max(0, Math.min(16384, Math.round(rect.top))),
    width: Math.max(0, Math.min(16384, Math.round(rect.width))),
    height: Math.max(0, Math.min(16384, Math.round(rect.height))),
  };
}

export function EmbeddedBrowserView({
  profile,
  api,
  isVisible,
  hasModalOverlay = false,
  layoutShiftKey,
  browserState = null,
  isProfileBusy = false,
  onBrowserStateChange,
  onOpenIsolatedWindow,
  onLaunchProfile,
  onVerifyEgress,
}: EmbeddedBrowserViewProps) {
  const { isEn, t } = useUiLanguage();
  const canManageBrowser = typeof api.manageEmbeddedBrowser === 'function';
  const isInstanceRunning = profile.status === 'running';

  const [internalSnapshot, setInternalSnapshot] = useState<EmbeddedBrowserStateSnapshot | null>(
    browserState && browserState.profileId === profile.id ? browserState : null,
  );
  const [urlInput, setUrlInput] = useState('');
  const [urlFocused, setUrlFocused] = useState(false);
  const [busyAction, setBusyAction] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [showTranslator, setShowTranslator] = useState(false);
  const [browserTranslatorSettingsOpen, setBrowserTranslatorSettingsOpen] = useState(false);
  const [findOpen, setFindOpen] = useState(false);
  const [findQuery, setFindQuery] = useState('');
  const [verifyingExit, setVerifyingExit] = useState(false);
  const [dismissedDownloadIds, setDismissedDownloadIds] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  const [anyDomDialogOpen, setAnyDomDialogOpen] = useState<boolean>(() =>
    typeof document !== 'undefined' ? Boolean(document.querySelector('dialog[open]')) : false,
  );

  const shellRef = useRef<HTMLDivElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const urlInputRef = useRef<HTMLInputElement | null>(null);
  const findBarRef = useRef<HTMLDivElement | null>(null);
  const findInputRef = useRef<HTMLInputElement | null>(null);
  const tabButtonRefs = useRef<Map<string, HTMLButtonElement | null>>(new Map());
  const urlFocusedRef = useRef(false);
  urlFocusedRef.current = urlFocused;
  const profileIdRef = useRef(profile.id);
  profileIdRef.current = profile.id;
  const onBrowserStateChangeRef = useRef(onBrowserStateChange);
  onBrowserStateChangeRef.current = onBrowserStateChange;
  const lastViewportKeyRef = useRef<string>('');
  const markingReadTabIdRef = useRef<string | null>(null);
  const prevNativeFindActiveRef = useRef(false);

  // Sync controlled browserState prop when matching profile
  useEffect(() => {
    if (browserState && browserState.profileId === profile.id) {
      setInternalSnapshot(browserState);
    }
  }, [browserState, profile.id]);

  const snapshot =
    browserState && browserState.profileId === profile.id ? browserState : internalSnapshot;
  const tabs = snapshot?.tabs ?? EMPTY_BROWSER_TABS;

  const activeTab: EmbeddedBrowserTab | null = useMemo(() => {
    if (tabs.length === 0) return null;
    if (snapshot?.activeTabId) {
      const found = tabs.find((item) => item.tabId === snapshot.activeTabId);
      if (found) return found;
    }
    return tabs[tabs.length - 1] ?? null;
  }, [snapshot?.activeTabId, tabs]);

  const activeLoadError = activeTab?.loadError ?? null;
  const activeZoomFactor = activeTab?.zoomFactor ?? 1;
  const showZoomBadge = Boolean(activeTab && Math.abs(activeZoomFactor - 1) > 0.01);

  const visibleDownload = useMemo(
    () => pickLatestManagedDownload(snapshot?.downloads ?? [], dismissedDownloadIds),
    [snapshot?.downloads, dismissedDownloadIds],
  );

  const applySnapshot = useCallback((next: EmbeddedBrowserStateSnapshot) => {
    if (next.profileId !== profileIdRef.current) return;
    setInternalSnapshot(next);
    onBrowserStateChangeRef.current?.(next);
  }, []);

  // Initial fetch & subscription for standalone or live updates
  useEffect(() => {
    setErrorMessage(null);
    setFindOpen(false);
    setFindQuery('');
    setDismissedDownloadIds(new Set());
    prevNativeFindActiveRef.current = false;
    lastViewportKeyRef.current = '';
    markingReadTabIdRef.current = null;
    if (!canManageBrowser) {
      setInternalSnapshot(null);
      return;
    }

    let cancelled = false;
    void api
      .manageEmbeddedBrowser({ action: 'get-state', profileId: profile.id })
      .then((res) => {
        if (!cancelled && res.profileId === profile.id) {
          setInternalSnapshot(res);
          onBrowserStateChangeRef.current?.(res);
        }
      })
      .catch(() => {
        // Handled gracefully if profile not yet initialized
      });

    const unsub = api.onEmbeddedBrowserState?.((next) => {
      if (!cancelled && next.profileId === profile.id) {
        setInternalSnapshot(next);
        onBrowserStateChangeRef.current?.(next);
      }
    });

    return () => {
      cancelled = true;
      if (typeof unsub === 'function') {
        unsub();
      }
    };
  }, [api, canManageBrowser, profile.id]);

  // Sync URL address bar whenever active tab URL changes while input is not focused
  useEffect(() => {
    if (!urlFocusedRef.current) {
      setUrlInput(redactBrowserDisplayUrl(activeTab?.url ?? ''));
    }
  }, [activeTab?.tabId, activeTab?.url]);

  // Scroll selected tab smoothly into view on activeTab change (Modern Web Guidance `tabs`)
  useEffect(() => {
    if (!activeTab) return;
    const btn = tabButtonRefs.current.get(activeTab.tabId);
    if (btn && typeof btn.scrollIntoView === 'function') {
      try {
        btn.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      } catch {
        // Fallback for older or jsdom environments
      }
    }
  }, [activeTab]);

  // Universal DOM safety net: hide native WebContentsView whenever ANY <dialog[open]> is open in document.body
  useEffect(() => {
    if (
      typeof document === 'undefined' ||
      !document.body ||
      typeof MutationObserver === 'undefined'
    ) {
      return;
    }
    const syncDialogOpenState = () => {
      const hasOpenDialog = Boolean(document.querySelector('dialog[open]'));
      setAnyDomDialogOpen((prev) => (prev === hasOpenDialog ? prev : hasOpenDialog));
    };
    syncDialogOpenState();
    const observer = new MutationObserver(syncDialogOpenState);
    observer.observe(document.body, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ['open'],
    });
    return () => {
      observer.disconnect();
    };
  }, []);

  // Sync native WebContentsView Cmd+F / Escape findState transitions into React find bar
  const nativeFindActive = Boolean(snapshot?.findState?.active);
  useEffect(() => {
    const wasActive = prevNativeFindActiveRef.current;
    prevNativeFindActiveRef.current = nativeFindActive;
    if (nativeFindActive && !wasActive) {
      setFindOpen(true);
      if (
        snapshot?.findState?.query &&
        typeof document !== 'undefined' &&
        document.activeElement !== findInputRef.current
      ) {
        setFindQuery(snapshot.findState.query);
      }
    } else if (!nativeFindActive && wasActive) {
      setFindOpen(false);
    }
  }, [nativeFindActive, snapshot?.findState?.query]);

  // Focus & select find input when find bar opens
  useEffect(() => {
    if (!findOpen) return;
    const input = findInputRef.current;
    if (input) {
      input.focus();
      input.select();
    }
  }, [findOpen]);

  // Close find bar automatically when all tabs are closed
  useEffect(() => {
    if (tabs.length === 0 && findOpen) {
      setFindOpen(false);
      setFindQuery('');
    }
  }, [tabs.length, findOpen]);

  // Auto-dismiss transient download pill 10s after completion
  useEffect(() => {
    if (!visibleDownload || visibleDownload.state !== 'completed') {
      return;
    }
    const completedMs = visibleDownload.completedAt
      ? Date.parse(visibleDownload.completedAt)
      : Number.NaN;
    const elapsed = Number.isFinite(completedMs) ? Math.max(0, Date.now() - completedMs) : 0;
    const remainingMs = Math.max(0, COMPLETED_DOWNLOAD_PILL_TTL_MS - elapsed);
    const targetId = visibleDownload.id;
    const timer = globalThis.setTimeout(() => {
      setDismissedDownloadIds((prev) => {
        if (prev.has(targetId)) return prev;
        const next = new Set(prev);
        next.add(targetId);
        return next;
      });
    }, remainingMs);
    return () => {
      globalThis.clearTimeout(timer);
    };
  }, [visibleDownload]);

  const showFindBar = Boolean(
    findOpen && isInstanceRunning && tabs.length > 0 && !activeLoadError,
  );

  const shouldShowNativeViewport = Boolean(
    isVisible &&
      isInstanceRunning &&
      !hasModalOverlay &&
      !browserTranslatorSettingsOpen &&
      !anyDomDialogOpen &&
      !activeLoadError &&
      tabs.length > 0,
  );

  const syncViewportBounds = useCallback(
    (forceVisibleOverride?: boolean) => {
      if (!canManageBrowser) return;
      const effectiveVisible =
        forceVisibleOverride !== undefined ? forceVisibleOverride : shouldShowNativeViewport;
      const rawBounds = effectiveVisible
        ? measureStageBounds(stageRef.current)
        : { x: 0, y: 0, width: 0, height: 0 };
      let bounds = rawBounds;
      if (effectiveVisible && showFindBar) {
        const measuredFindHeight = findBarRef.current
          ? Math.ceil(findBarRef.current.getBoundingClientRect().height)
          : 0;
        const topInset = measuredFindHeight > 0 ? measuredFindHeight + 12 : 44;
        if (rawBounds.height > topInset) {
          bounds = {
            ...rawBounds,
            y: Math.min(16384, rawBounds.y + topInset),
            height: Math.max(0, rawBounds.height - topInset),
          };
        }
      }
      const viewportKey = `${profile.id}|${effectiveVisible ? '1' : '0'}|${bounds.x},${bounds.y},${bounds.width},${bounds.height}`;
      if (lastViewportKeyRef.current === viewportKey) {
        return;
      }
      lastViewportKeyRef.current = viewportKey;
      void api
        .manageEmbeddedBrowser({
          action: 'set-viewport',
          profileId: profile.id,
          visible: effectiveVisible,
          bounds,
        })
        .catch(() => {
          if (lastViewportKeyRef.current === viewportKey) {
            lastViewportKeyRef.current = '';
          }
        });
    },
    [api, canManageBrowser, profile.id, shouldShowNativeViewport, showFindBar],
  );

  // Synchronously update or hide native WebContentsView before paint on view switch, modal open, error card, find bar, or layout shift
  useLayoutEffect(() => {
    syncViewportBounds();
  }, [syncViewportBounds, showTranslator, errorMessage, layoutShiftKey, showFindBar, activeLoadError]);

  // Guarantee native WebContentsView hides immediately when switching profiles or unmounting
  useLayoutEffect(() => {
    const currentProfileId = profile.id;
    return () => {
      if (!canManageBrowser) return;
      lastViewportKeyRef.current = '';
      void api
        .manageEmbeddedBrowser({
          action: 'set-viewport',
          profileId: currentProfileId,
          visible: false,
          bounds: { x: 0, y: 0, width: 0, height: 0 },
        })
        .catch(() => undefined);
    };
  }, [api, canManageBrowser, profile.id]);

  // Observe stage, shell, main-pane resize/banner mutations, and window scroll/resize while visible
  useEffect(() => {
    if (!isVisible || !canManageBrowser) return;
    const stageEl = stageRef.current;
    const shellEl = shellRef.current;
    const mainPaneEl =
      stageEl?.closest('.main-pane') ??
      (typeof document !== 'undefined' ? document.querySelector('.main-pane') : null);
    const noticeBannerEl =
      typeof document !== 'undefined'
        ? document.querySelector('[data-testid="app-notice-banner"]')
        : null;

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(() => {
        syncViewportBounds();
      });
      if (stageEl) {
        resizeObserver.observe(stageEl);
      }
      if (shellEl) {
        resizeObserver.observe(shellEl);
      }
      if (mainPaneEl) {
        resizeObserver.observe(mainPaneEl);
      }
      if (noticeBannerEl) {
        resizeObserver.observe(noticeBannerEl);
      }
    }

    let layoutMutationObserver: MutationObserver | null = null;
    if (mainPaneEl && typeof MutationObserver !== 'undefined') {
      layoutMutationObserver = new MutationObserver(() => {
        syncViewportBounds();
      });
      layoutMutationObserver.observe(mainPaneEl, {
        childList: true,
        attributes: true,
        attributeFilter: ['class', 'style', 'hidden'],
      });
      if (noticeBannerEl && noticeBannerEl.parentElement === mainPaneEl) {
        layoutMutationObserver.observe(noticeBannerEl, {
          attributes: true,
          attributeFilter: ['class', 'style', 'hidden'],
        });
      }
    }

    const handleLayoutChange = () => {
      syncViewportBounds();
    };
    window.addEventListener('resize', handleLayoutChange);
    window.addEventListener('scroll', handleLayoutChange, true);
    return () => {
      resizeObserver?.disconnect();
      layoutMutationObserver?.disconnect();
      window.removeEventListener('resize', handleLayoutChange);
      window.removeEventListener('scroll', handleLayoutChange, true);
    };
  }, [canManageBrowser, isVisible, syncViewportBounds]);

  // When browser view becomes visible with an existing redirected tab, activate & mark read
  useEffect(() => {
    if (!isVisible || !canManageBrowser || tabs.length === 0) return;

    if (!snapshot?.activeTabId && activeTab) {
      void api
        .manageEmbeddedBrowser({
          action: 'activate-tab',
          profileId: profile.id,
          tabId: activeTab.tabId,
        })
        .then(applySnapshot)
        .catch(() => undefined);
      return;
    }

    if (activeTab?.unreadRedirect && markingReadTabIdRef.current !== activeTab.tabId) {
      markingReadTabIdRef.current = activeTab.tabId;
      void api
        .manageEmbeddedBrowser({
          action: 'mark-read',
          profileId: profile.id,
          tabId: activeTab.tabId,
        })
        .then((next) => {
          markingReadTabIdRef.current = null;
          applySnapshot(next);
        })
        .catch(() => {
          markingReadTabIdRef.current = null;
        });
    }
  }, [activeTab, api, applySnapshot, canManageBrowser, isVisible, profile.id, snapshot?.activeTabId, tabs.length]);

  const handleOpenTab = async (options?: {
    url?: string;
    target?: IsolatedWindowTarget;
  }) => {
    if (!canManageBrowser || busyAction) return;
    setBusyAction(true);
    setErrorMessage(null);
    try {
      const next = await api.manageEmbeddedBrowser({
        action: 'open-tab',
        profileId: profile.id,
        ...(options?.url ? { url: options.url } : {}),
        ...(options?.target ? { target: options.target } : {}),
        activate: true,
        fromGuestRedirect: false,
        redirectSource: 'manual',
      });
      applySnapshot(next);
    } catch (err) {
      setErrorMessage(
        formatBridgeErrorMessage(
          err,
          t('打开内嵌浏览器标签页失败', 'Failed to open embedded browser tab'),
        ),
      );
    } finally {
      setBusyAction(false);
    }
  };

  const handleActivateTab = async (tabId: string) => {
    if (!canManageBrowser) return;
    setErrorMessage(null);
    try {
      const next = await api.manageEmbeddedBrowser({
        action: 'activate-tab',
        profileId: profile.id,
        tabId,
      });
      applySnapshot(next);
    } catch (err) {
      setErrorMessage(formatBridgeErrorMessage(err));
    }
  };

  const handleCloseTab = async (tabId: string) => {
    if (!canManageBrowser) return;
    setErrorMessage(null);
    try {
      const next = await api.manageEmbeddedBrowser({
        action: 'close-tab',
        profileId: profile.id,
        tabId,
      });
      applySnapshot(next);
    } catch (err) {
      setErrorMessage(formatBridgeErrorMessage(err));
    }
  };

  const handleNavAction = async (
    navAction: 'goto' | 'back' | 'forward' | 'reload' | 'stop',
    rawTargetUrl?: string,
  ) => {
    if (!canManageBrowser) return;
    if (
      navAction === 'goto' &&
      rawTargetUrl !== undefined &&
      /^(?:javascript|vbscript):/i.test(rawTargetUrl.trim())
    ) {
      setErrorMessage(t('页面导航被安全门禁拦截', 'Navigation blocked by gate'));
      return;
    }
    if (!activeTab) {
      if (navAction === 'goto' && rawTargetUrl?.trim()) {
        await handleOpenTab({ url: rawTargetUrl.trim() });
      }
      return;
    }
    setErrorMessage(null);
    try {
      const next = await api.manageEmbeddedBrowser({
        action: 'navigate',
        profileId: profile.id,
        tabId: activeTab.tabId,
        navAction,
        ...(rawTargetUrl !== undefined ? { url: rawTargetUrl } : {}),
      });
      applySnapshot(next);
    } catch (err) {
      setErrorMessage(
        formatBridgeErrorMessage(err, t('页面导航被安全门禁拦截', 'Navigation blocked by gate')),
      );
    }
  };

  const handleAddressSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) return;
    setUrlFocused(false);
    urlFocusedRef.current = false;
    const resolvedUrl = resolveOmniboxInputToUrl(trimmed);
    setUrlInput(redactBrowserDisplayUrl(resolvedUrl));
    void handleNavAction('goto', resolvedUrl);
  };

  const handleFindInPage = async (
    query: string,
    options?: { findForward?: boolean; findNext?: boolean },
  ) => {
    if (!canManageBrowser || !activeTab) return;
    try {
      const next = await api.manageEmbeddedBrowser({
        action: 'find-in-page',
        profileId: profile.id,
        tabId: activeTab.tabId,
        findQuery: query,
        ...(options?.findForward !== undefined ? { findForward: options.findForward } : {}),
        ...(options?.findNext !== undefined ? { findNext: options.findNext } : {}),
      });
      applySnapshot(next);
    } catch (err) {
      setErrorMessage(formatBridgeErrorMessage(err));
    }
  };

  const handleCloseFind = async () => {
    setFindOpen(false);
    if (!canManageBrowser) return;
    try {
      const next = await api.manageEmbeddedBrowser({
        action: 'stop-find-in-page',
        profileId: profile.id,
        ...(activeTab ? { tabId: activeTab.tabId } : {}),
      });
      applySnapshot(next);
    } catch {
      // Non-fatal on close
    }
  };

  const handleZoom = async (zoomDelta: 'in' | 'out' | 'reset') => {
    if (!canManageBrowser || !activeTab) return;
    try {
      const next = await api.manageEmbeddedBrowser({
        action: 'set-zoom',
        profileId: profile.id,
        tabId: activeTab.tabId,
        zoomDelta,
      });
      applySnapshot(next);
    } catch (err) {
      setErrorMessage(formatBridgeErrorMessage(err));
    }
  };

  const handleDownloadAction = async (
    action: 'reveal-download' | 'push-download-to-vm',
    downloadId: string,
  ) => {
    if (!canManageBrowser) return;
    try {
      const next = await api.manageEmbeddedBrowser({
        action,
        profileId: profile.id,
        downloadId,
      });
      applySnapshot(next);
    } catch (err) {
      setErrorMessage(formatBridgeErrorMessage(err));
    }
  };

  const handleDismissDownloadPill = (downloadId: string) => {
    setDismissedDownloadIds((prev) => {
      if (prev.has(downloadId)) return prev;
      const next = new Set(prev);
      next.add(downloadId);
      return next;
    });
  };

  const handleVerifyExitFromError = async () => {
    if (verifyingExit) return;
    setVerifyingExit(true);
    try {
      if (onVerifyEgress) {
        await onVerifyEgress(profile.id);
      } else if (typeof api.verifyProfileEgress === 'function') {
        await api.verifyProfileEgress(profile.id);
      }
    } catch (err) {
      setErrorMessage(
        formatBridgeErrorMessage(err, t('出口核验失败', 'Failed to verify exit')),
      );
    } finally {
      setVerifyingExit(false);
    }
  };

  // Browser keyboard shortcuts while view is active & unobstructed
  const shortcutHandlersRef = useRef({
    activeTab,
    activeLoadError,
    findOpen,
    openNewTab: () => void handleOpenTab({ url: DEFAULT_NEW_TAB_URL }),
    closeActiveTab: (tabId: string) => void handleCloseTab(tabId),
    reloadActiveTab: () => void handleNavAction('reload'),
    zoom: (delta: 'in' | 'out' | 'reset') => void handleZoom(delta),
    closeFind: () => void handleCloseFind(),
  });
  shortcutHandlersRef.current = {
    activeTab,
    activeLoadError,
    findOpen,
    openNewTab: () => void handleOpenTab({ url: DEFAULT_NEW_TAB_URL }),
    closeActiveTab: (tabId: string) => void handleCloseTab(tabId),
    reloadActiveTab: () => void handleNavAction('reload'),
    zoom: (delta: 'in' | 'out' | 'reset') => void handleZoom(delta),
    closeFind: () => void handleCloseFind(),
  };

  useEffect(() => {
    if (
      !isVisible ||
      !isInstanceRunning ||
      hasModalOverlay ||
      anyDomDialogOpen ||
      browserTranslatorSettingsOpen
    ) {
      return;
    }

    const handleGlobalKeyDown = (e: globalThis.KeyboardEvent) => {
      const target = e.target;
      if (
        target instanceof HTMLElement &&
        target.closest('.eb-translator-slot') &&
        (target.tagName === 'TEXTAREA' || target.tagName === 'INPUT')
      ) {
        return;
      }

      const current = shortcutHandlersRef.current;

      if (e.key === 'Escape' && current.findOpen) {
        e.preventDefault();
        current.closeFind();
        return;
      }

      const hasMod = (e.metaKey || e.ctrlKey) && !e.altKey;
      if (!hasMod) return;

      const lower = e.key.toLowerCase();
      if (!e.shiftKey && lower === 't') {
        e.preventDefault();
        current.openNewTab();
        return;
      }
      if (!e.shiftKey && lower === 'w' && current.activeTab) {
        e.preventDefault();
        current.closeActiveTab(current.activeTab.tabId);
        return;
      }
      if (!e.shiftKey && lower === 'l') {
        e.preventDefault();
        urlInputRef.current?.focus();
        urlInputRef.current?.select();
        return;
      }
      if (lower === 'r' && current.activeTab) {
        e.preventDefault();
        current.reloadActiveTab();
        return;
      }
      if (!e.shiftKey && lower === 'f' && current.activeTab && !current.activeLoadError) {
        e.preventDefault();
        setFindOpen(true);
        if (findInputRef.current) {
          findInputRef.current.focus();
          findInputRef.current.select();
        }
        return;
      }
      if ((e.key === '=' || e.key === '+') && current.activeTab) {
        e.preventDefault();
        current.zoom('in');
        return;
      }
      if ((e.key === '-' || e.key === '_') && current.activeTab) {
        e.preventDefault();
        current.zoom('out');
        return;
      }
      if (e.key === '0' && current.activeTab) {
        e.preventDefault();
        current.zoom('reset');
      }
    };

    window.addEventListener('keydown', handleGlobalKeyDown);
    return () => {
      window.removeEventListener('keydown', handleGlobalKeyDown);
    };
  }, [
    anyDomDialogOpen,
    browserTranslatorSettingsOpen,
    hasModalOverlay,
    isInstanceRunning,
    isVisible,
  ]);

  const handleTablistKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (tabs.length <= 1) return;
    const currentIdx = Math.max(
      0,
      tabs.findIndex((item) => item.tabId === activeTab?.tabId),
    );
    let nextIdx = currentIdx;
    if (e.key === 'ArrowRight') {
      nextIdx = (currentIdx + 1) % tabs.length;
    } else if (e.key === 'ArrowLeft') {
      nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = tabs.length - 1;
    } else {
      return;
    }
    e.preventDefault();
    const nextTab = tabs[nextIdx];
    if (nextTab) {
      void handleActivateTab(nextTab.tabId);
      tabButtonRefs.current.get(nextTab.tabId)?.focus();
    }
  };

  const egressVerified = Boolean(
    profile.proxy.targetId &&
      profile.geo.resolvedExitIp &&
      profile.geo.resolvedTimezone &&
      (!profile.proxy.expectedCountryCode ||
        profile.geo.resolvedCountryCode === profile.proxy.expectedCountryCode),
  );
  const countryCode = profile.geo.resolvedCountryCode ?? profile.proxy.expectedCountryCode ?? '--';
  const resolvedTz = snapshot?.appliedTz ?? profile.geo.resolvedTimezone ?? t('待核验', 'Pending');
  const mockActive = isMockBridgeActive();

  return (
    <div ref={shellRef} className="embedded-browser-shell" data-testid="embedded-browser-view">
      {/* Row 1: Compact Multi-Tab Strip (Modern Web Guidance Strategy 1 + 3) */}
      <div className="eb-tabstrip" data-testid="embedded-browser-tabstrip">
        <div
          role="tablist"
          aria-label={t('内嵌反关联浏览器标签页', 'Embedded Anti-Detect Browser Tabs')}
          className="eb-tabstrip__tabs"
          onKeyDown={handleTablistKeyDown}
        >
          {tabs.map((tab) => {
            const selected = activeTab?.tabId === tab.tabId;
            const redirectBadge = formatRedirectSourceLabel(tab.redirectSource, isEn);
            const safeTabUrl = redactBrowserDisplayUrl(tab.url);
            const displayLabel = tab.title.trim() || safeTabUrl || t('新标签页', 'New Tab');
            return (
              <div
                key={tab.tabId}
                className={selected ? 'eb-tab eb-tab--active' : 'eb-tab'}
                data-testid={`embedded-browser-tab-${tab.tabId}`}
                onMouseDown={(e) => {
                  if (e.button === 1) {
                    e.preventDefault();
                  }
                }}
                onAuxClick={(e) => {
                  if (e.button === 1) {
                    e.preventDefault();
                    e.stopPropagation();
                    void handleCloseTab(tab.tabId);
                  }
                }}
              >
                <button
                  ref={(el) => {
                    if (el) {
                      tabButtonRefs.current.set(tab.tabId, el);
                    } else {
                      tabButtonRefs.current.delete(tab.tabId);
                    }
                  }}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  className="eb-tab__main"
                  title={safeTabUrl || displayLabel}
                  onClick={() => void handleActivateTab(tab.tabId)}
                >
                  {tab.isLoading ? (
                    <RefreshCw
                      size={12}
                      className="eb-tab__icon onboarding-spin"
                      aria-hidden="true"
                    />
                  ) : (
                    <Globe size={12} className="eb-tab__icon" aria-hidden="true" />
                  )}
                  {tab.unreadRedirect ? (
                    <span
                      className="eb-tab__unread-dot"
                      data-testid="browser-tab-unread-dot"
                      aria-label={t('未读跳转标签页', 'Unread redirected tab')}
                    />
                  ) : null}
                  <span className="eb-tab__title">{displayLabel}</span>
                  {redirectBadge ? (
                    <span className="eb-tab__source-pill">{redirectBadge}</span>
                  ) : null}
                </button>
                <button
                  type="button"
                  className="eb-tab__close"
                  data-testid={`embedded-browser-close-tab-${tab.tabId}`}
                  aria-label={t(`关闭标签页 ${displayLabel}`, `Close tab ${displayLabel}`)}
                  onClick={() => void handleCloseTab(tab.tabId)}
                >
                  <X size={11} aria-hidden="true" />
                </button>
              </div>
            );
          })}
        </div>

        <div className="eb-tabstrip__actions">
          <button
            type="button"
            className="btn btn--sm"
            data-testid="embedded-browser-new-tab-btn"
            disabled={!isInstanceRunning || busyAction || isProfileBusy}
            onClick={() => void handleOpenTab({ url: DEFAULT_NEW_TAB_URL })}
            title={t('新建隔离标签页 (Google 搜索)', 'Open new isolated tab (Google Search)')}
          >
            <Plus size={12} aria-hidden="true" />
            {t('新建标签页', 'New Tab')}
          </button>
          <button
            type="button"
            className="pill-btn eb-preset-pill"
            data-testid="embedded-browser-preset-claude"
            disabled={!isInstanceRunning || busyAction || isProfileBusy}
            onClick={() => void handleOpenTab({ target: 'claude-web', url: 'https://claude.ai/' })}
          >
            claude.ai
          </button>
          <button
            type="button"
            className="pill-btn eb-preset-pill"
            data-testid="embedded-browser-preset-selftest"
            disabled={!isInstanceRunning || busyAction || isProfileBusy}
            onClick={() => void handleOpenTab({ target: 'self-test' })}
          >
            {t('指纹自检页', 'Self-Test')}
          </button>
        </div>
      </div>

      {/* Row 2: Single-Row Navigation & Address Bar */}
      <div className="eb-navbar" data-testid="embedded-browser-navbar">
        <div className="eb-navbar__nav-btns">
          <button
            type="button"
            className="btn btn--sm"
            data-testid="embedded-browser-back-btn"
            aria-label={t('后退', 'Back')}
            disabled={!activeTab?.canGoBack}
            onClick={() => void handleNavAction('back')}
          >
            <ArrowLeft size={13} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="btn btn--sm"
            data-testid="embedded-browser-forward-btn"
            aria-label={t('前进', 'Forward')}
            disabled={!activeTab?.canGoForward}
            onClick={() => void handleNavAction('forward')}
          >
            <ArrowRight size={13} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="btn btn--sm"
            data-testid="embedded-browser-reload-btn"
            aria-label={
              activeTab?.isLoading ? t('停止加载', 'Stop loading') : t('刷新页面', 'Reload page')
            }
            disabled={!activeTab}
            onClick={() => void handleNavAction(activeTab?.isLoading ? 'stop' : 'reload')}
          >
            {activeTab?.isLoading ? (
              <X size={13} aria-hidden="true" />
            ) : (
              <RotateCw size={13} aria-hidden="true" />
            )}
          </button>
        </div>

        <span
          className={egressVerified ? 'badge badge--ok mono' : 'badge badge--warn mono'}
          data-testid="embedded-browser-egress-pill"
          title={`TZ: ${resolvedTz}`}
        >
          <Lock size={10} aria-hidden="true" />
          {countryCode} · :{profile.proxy.dedicatedMixedPort}
        </span>

        <form className="eb-navbar__address-form" onSubmit={handleAddressSubmit}>
          <input
            ref={urlInputRef}
            type="text"
            className="input input--mono eb-navbar__url-input"
            data-testid="embedded-browser-url-input"
            aria-label={t('内嵌浏览器地址栏', 'Embedded browser URL')}
            placeholder={t('搜索 Google 或输入网址...', 'Search Google or enter URL...')}
            disabled={!isInstanceRunning}
            value={urlInput}
            onFocus={() => {
              urlFocusedRef.current = true;
              setUrlFocused(true);
            }}
            onBlur={() => {
              urlFocusedRef.current = false;
              setUrlFocused(false);
            }}
            onChange={(e) => setUrlInput(e.target.value)}
          />
        </form>

        <div className="eb-navbar__right">
          {visibleDownload ? (
            <div
              className="eb-download-pill"
              data-testid="eb-download-pill"
              role="status"
              aria-live="polite"
            >
              <Download size={11} className="eb-download-pill__icon" aria-hidden="true" />
              <span className="eb-download-pill__name" title={visibleDownload.fileName}>
                {visibleDownload.fileName}
              </span>
              {visibleDownload.state === 'progressing' ? (
                <span className="eb-download-pill__pct mono" data-testid="eb-download-progress">
                  {visibleDownload.totalBytes > 0
                    ? `${Math.min(100, Math.round((visibleDownload.receivedBytes / visibleDownload.totalBytes) * 100))}%`
                    : '…'}
                </span>
              ) : (
                <span className="eb-download-pill__actions">
                  <button
                    type="button"
                    className="eb-download-pill__btn"
                    data-testid="eb-download-reveal-btn"
                    title={t('在访达中显示', 'Reveal in Finder')}
                    onClick={() => void handleDownloadAction('reveal-download', visibleDownload.id)}
                  >
                    <FolderOpen size={11} aria-hidden="true" />
                    {t('访达显示', 'Reveal')}
                  </button>
                  <button
                    type="button"
                    className="eb-download-pill__btn"
                    data-testid="eb-download-push-vm-btn"
                    title={t('传入虚拟机下载目录', 'Push to VM Downloads')}
                    onClick={() =>
                      void handleDownloadAction('push-download-to-vm', visibleDownload.id)
                    }
                  >
                    <Send size={11} aria-hidden="true" />
                    {t('传入虚拟机', 'To VM')}
                  </button>
                  <button
                    type="button"
                    className="eb-download-pill__dismiss"
                    data-testid="eb-download-dismiss-btn"
                    aria-label={t('关闭下载提示', 'Dismiss download pill')}
                    onClick={() => handleDismissDownloadPill(visibleDownload.id)}
                  >
                    <X size={11} aria-hidden="true" />
                  </button>
                </span>
              )}
            </div>
          ) : null}
          {showZoomBadge ? (
            <button
              type="button"
              className="pill-btn eb-zoom-pill mono"
              data-testid="eb-zoom-pill"
              title={t('重置缩放为 100% (⌘0)', 'Reset zoom to 100% (⌘0)')}
              onClick={() => void handleZoom('reset')}
            >
              {Math.round(activeZoomFactor * 100)}%
            </button>
          ) : null}
          <button
            type="button"
            className="pill-btn"
            data-testid="embedded-browser-translator-btn"
            aria-pressed={showTranslator}
            onClick={() => setShowTranslator((prev) => !prev)}
          >
            <Languages size={12} aria-hidden="true" />
            {t('翻译', 'Translate')}
          </button>
          {onOpenIsolatedWindow || typeof api.openIsolatedWindow === 'function' ? (
            <button
              type="button"
              className="btn btn--sm"
              data-testid="embedded-browser-popout-btn"
              disabled={isProfileBusy}
              onClick={() => {
                if (onOpenIsolatedWindow) {
                  onOpenIsolatedWindow('claude-web');
                } else {
                  void api.openIsolatedWindow({
                    profileId: profile.id,
                    target: 'claude-web',
                  });
                }
              }}
              title={t('在独立窗口中打开', 'Open in standalone window')}
            >
              <ExternalLink size={12} aria-hidden="true" />
              {t('独立窗口', 'Pop-out')}
            </button>
          ) : null}
        </div>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          className="alert alert--error eb-error-banner"
          data-testid="embedded-browser-error-banner"
        >
          <AlertTriangle size={15} aria-hidden="true" />
          <span style={{ flex: 1 }}>{errorMessage}</span>
          <button type="button" className="btn btn--sm" onClick={() => setErrorMessage(null)}>
            {t('关闭', 'Dismiss')}
          </button>
        </div>
      ) : null}

      {showTranslator ? (
        <div className="eb-translator-slot" data-testid="embedded-browser-translator-drawer">
          <TranslationDrawer
            profileId={profile.id}
            profileName={profile.name}
            surface="isolated-web"
            api={api}
            compact={true}
            allowSettingsModal={true}
            onSettingsModalOpenChange={setBrowserTranslatorSettingsOpen}
          />
        </div>
      ) : null}

      {/* Row 3: Main Native WebContentsView Stage */}
      <div
        ref={stageRef}
        className="embedded-browser-stage"
        data-testid="embedded-browser-stage"
      >
        {showFindBar ? (
          <div
            ref={findBarRef}
            className="eb-find-bar"
            data-testid="eb-find-bar"
            role="search"
            aria-label={t('页内查找', 'Find in page')}
          >
            <Search size={12} className="eb-find-bar__icon" aria-hidden="true" />
            <input
              ref={findInputRef}
              type="text"
              className="eb-find-bar__input"
              data-testid="eb-find-input"
              aria-label={t('页内查找关键字', 'Find in page query')}
              placeholder={t('页内查找…', 'Find in page…')}
              value={findQuery}
              onChange={(e) => {
                const nextVal = e.target.value;
                setFindQuery(nextVal);
                void handleFindInPage(nextVal, { findForward: true, findNext: false });
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void handleFindInPage(findQuery, {
                    findForward: !e.shiftKey,
                    findNext: true,
                  });
                } else if (e.key === 'Escape') {
                  e.preventDefault();
                  void handleCloseFind();
                }
              }}
            />
            {findQuery.trim().length > 0 ? (
              <span className="eb-find-bar__count mono" data-testid="eb-find-count">
                {snapshot?.findState?.activeMatchOrdinal ?? 0}/{snapshot?.findState?.matches ?? 0}
              </span>
            ) : null}
            <button
              type="button"
              className="eb-find-bar__btn"
              data-testid="eb-find-prev-btn"
              aria-label={t('上一个匹配', 'Previous match')}
              title={t('上一个匹配 (Shift+Enter)', 'Previous match (Shift+Enter)')}
              disabled={!findQuery.trim()}
              onClick={() =>
                void handleFindInPage(findQuery, { findForward: false, findNext: true })
              }
            >
              <ArrowUp size={12} aria-hidden="true" />
            </button>
            <button
              type="button"
              className="eb-find-bar__btn"
              data-testid="eb-find-next-btn"
              aria-label={t('下一个匹配', 'Next match')}
              title={t('下一个匹配 (Enter)', 'Next match (Enter)')}
              disabled={!findQuery.trim()}
              onClick={() =>
                void handleFindInPage(findQuery, { findForward: true, findNext: true })
              }
            >
              <ArrowDown size={12} aria-hidden="true" />
            </button>
            <button
              type="button"
              className="eb-find-bar__btn"
              data-testid="eb-find-close-btn"
              aria-label={t('关闭查找栏', 'Close find bar')}
              title={t('关闭 (Esc)', 'Close (Esc)')}
              onClick={() => void handleCloseFind()}
            >
              <X size={12} aria-hidden="true" />
            </button>
          </div>
        ) : null}

        {!isInstanceRunning ? (
          <div className="eb-speed-dial" data-testid="embedded-browser-stopped-overlay">
            <div className="eb-speed-dial__card">
              <h3 className="eb-speed-dial__title">
                {t('实例未运行', 'Instance Stopped')}
              </h3>
              {onLaunchProfile ? (
                <div className="eb-speed-dial__actions">
                  <button
                    type="button"
                    className="btn btn--success"
                    data-testid="embedded-browser-launch-btn"
                    disabled={isProfileBusy}
                    onClick={onLaunchProfile}
                  >
                    <Play size={14} aria-hidden="true" />
                    {t('启动实例', 'Start Instance')}
                  </button>
                </div>
              ) : null}
            </div>
          </div>
        ) : tabs.length === 0 ? (
          <div className="eb-speed-dial" data-testid="embedded-browser-speed-dial">
            <div className="eb-speed-dial__actions">
              <button
                type="button"
                className="btn btn--primary"
                data-testid="speed-dial-google-btn"
                disabled={busyAction || isProfileBusy}
                onClick={() => void handleOpenTab({ url: DEFAULT_NEW_TAB_URL })}
              >
                <Globe size={14} aria-hidden="true" />
                {t('Google 搜索', 'Google Search')}
              </button>
              <button
                type="button"
                className="btn"
                data-testid="speed-dial-claude-btn"
                disabled={busyAction || isProfileBusy}
                onClick={() =>
                  void handleOpenTab({ target: 'claude-web', url: 'https://claude.ai/' })
                }
              >
                <Sparkles size={14} aria-hidden="true" />
                claude.ai
              </button>
              <button
                type="button"
                className="btn"
                data-testid="speed-dial-selftest-btn"
                disabled={busyAction || isProfileBusy}
                onClick={() => void handleOpenTab({ target: 'self-test' })}
              >
                <ShieldCheck size={14} aria-hidden="true" />
                {t('指纹自检', 'Self-Test')}
              </button>
              <button
                type="button"
                className="btn"
                data-testid="speed-dial-ipcheck-btn"
                disabled={busyAction || isProfileBusy}
                onClick={() => void handleOpenTab({ target: 'ip-check' })}
              >
                <Globe size={14} aria-hidden="true" />
                {t('检测出口 IP', 'Check IP')}
              </button>
            </div>
          </div>
        ) : activeLoadError ? (
          <div className="eb-stage-backdrop" data-testid="eb-error-card">
            <div className="eb-error-card" role="alert">
              <div className="eb-error-card__icon" aria-hidden="true">
                <ShieldAlert size={22} />
              </div>
              <h3 className="eb-error-card__title">
                {formatLoadErrorHeading(activeLoadError.category, isEn)}
              </h3>
              <p className="eb-error-card__meta mono" data-testid="eb-error-meta">
                {extractErrorHostname(activeLoadError.failedUrl)} ·{' '}
                {activeLoadError.errorDescription} · :
                {snapshot?.proxyPort ?? profile.proxy.dedicatedMixedPort}
              </p>
              <div className="eb-error-card__actions">
                <button
                  type="button"
                  className="btn btn--primary btn--sm"
                  data-testid="eb-error-retry-btn"
                  disabled={busyAction || isProfileBusy}
                  onClick={() => void handleNavAction('reload')}
                >
                  <RotateCw size={12} aria-hidden="true" />
                  {t('重试', 'Retry')}
                </button>
                {onVerifyEgress || typeof api.verifyProfileEgress === 'function' ? (
                  <button
                    type="button"
                    className="btn btn--sm"
                    data-testid="eb-error-verify-btn"
                    disabled={verifyingExit || isProfileBusy}
                    onClick={() => void handleVerifyExitFromError()}
                  >
                    <ShieldCheck size={12} aria-hidden="true" />
                    {verifyingExit ? t('核验中…', 'Verifying…') : t('核验出口', 'Verify Exit')}
                  </button>
                ) : null}
              </div>
            </div>
          </div>
        ) : (
          <div
            className="eb-stage-backdrop"
            data-testid="embedded-browser-active-surface"
          >
            <div className="eb-stage-backdrop__card">
              <p className="eb-stage-backdrop__url mono" data-testid="embedded-browser-active-url">
                {redactBrowserDisplayUrl(activeTab?.url)}
              </p>
              {snapshot?.lastOAuthEvent ? (
                <div
                  className="alert alert--ok"
                  data-testid="embedded-browser-oauth-relay-status"
                  style={{ maxInlineSize: '520px' }}
                >
                  <CheckCircle2 size={14} aria-hidden="true" />
                  <span>{snapshot.lastOAuthEvent.detail}</span>
                </div>
              ) : null}
              {mockActive ? (
                <button
                  type="button"
                  className="btn btn--sm"
                  data-testid="embedded-browser-simulate-oauth-btn"
                  onClick={() =>
                    void handleNavAction(
                      'goto',
                      'http://127.0.0.1:54545/callback?code=preview_oauth_code&state=ok',
                    )
                  }
                >
                  {t('模拟 OAuth 回调', 'Simulate OAuth Callback')}
                </button>
              ) : null}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
