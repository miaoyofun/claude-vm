import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  Globe,
  Layers,
  LayoutDashboard,
  Monitor,
  MonitorPlay,
  Network,
  Play,
  RefreshCw,
  Rocket,
  ShieldCheck,
  Square,
  Terminal,
  Users,
} from 'lucide-react';
import type {
  AppUpdateStatus,
  EmbeddedBrowserStateSnapshot,
  InstallAppUpdateResult,
  IsolatedWindowTarget,
  Profile,
  ProxiesStateSnapshot,
  ResetIdentityMode,
  UpdateProfileInput,
  WorkbenchNavigationEvent,
  WorkbenchViewId,
} from '@claudedeck/shared';
import { getBridgeApi } from './bridge/mock-bridge.js';
import { BrandLogo } from './components/BrandLogo.js';
import { ModalDialog } from './components/ModalDialog.js';
import { OnboardingWizardModal } from './components/OnboardingWizardModal.js';
import { ProfileFormModal } from './components/ProfileFormModal.js';
import { ProfilesView } from './components/ProfilesView.js';
import { LocaleProvider, useUiLanguage } from './i18n/LocaleContext.js';

const AccountPoolView = lazy(() =>
  import('./components/AccountPoolView.js').then((m) => ({ default: m.AccountPoolView })),
);
const ActiveWorkbenchView = lazy(() =>
  import('./components/ActiveWorkbenchView.js').then((m) => ({ default: m.ActiveWorkbenchView })),
);
const ProxyPoolView = lazy(() =>
  import('./components/ProxyPoolView.js').then((m) => ({ default: m.ProxyPoolView })),
);
const SecurityGuardrailsView = lazy(() =>
  import('./components/SecurityGuardrailsView.js').then((m) => ({
    default: m.SecurityGuardrailsView,
  })),
);
const VncPopoutView = lazy(() =>
  import('./components/VncPopoutView.js').then((m) => ({ default: m.VncPopoutView })),
);
const TranslatorCompanionView = lazy(() =>
  import('./components/TranslationDrawer.js').then((m) => ({
    default: m.TranslatorCompanionView,
  })),
);

type ConsoleSection = 'profiles' | 'accounts' | 'proxies' | 'workbenches' | 'guardrails';

export type ColorSchemePreference = 'light' | 'system' | 'dark';

const COLOR_SCHEME_STORAGE_KEY = 'claudedeck:color-scheme';
const ONBOARDING_DISMISSED_STORAGE_KEY = 'claudedeck:onboarding-dismissed-v1';

function readOnboardingDismissed(): boolean {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return false;
    }
    return window.localStorage.getItem(ONBOARDING_DISMISSED_STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function writeOnboardingDismissed(): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return;
    }
    window.localStorage.setItem(ONBOARDING_DISMISSED_STORAGE_KEY, '1');
  } catch {
    // Restricted storage environment: dismiss in-memory for current session
  }
}

function parseStoredColorScheme(raw: string | null): ColorSchemePreference {
  if (raw === 'light' || raw === 'dark') {
    return raw;
  }
  return 'system';
}

function readStoredColorScheme(): ColorSchemePreference {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return 'system';
    }
    return parseStoredColorScheme(window.localStorage.getItem(COLOR_SCHEME_STORAGE_KEY));
  } catch {
    return 'system';
  }
}

function writeStoredColorScheme(pref: ColorSchemePreference): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) {
      return;
    }
    if (pref === 'system') {
      window.localStorage.removeItem(COLOR_SCHEME_STORAGE_KEY);
    } else {
      window.localStorage.setItem(COLOR_SCHEME_STORAGE_KEY, pref);
    }
  } catch {
    // Restricted storage environment: apply in-page color-scheme anyway
  }
}

function syncColorSchemeMeta(pref: ColorSchemePreference): void {
  if (typeof document === 'undefined' || !document.head) {
    return;
  }
  let meta = document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) {
    meta = document.createElement('meta');
    meta.name = 'color-scheme';
    document.head.appendChild(meta);
  }
  meta.content = pref === 'light' ? 'light' : pref === 'dark' ? 'dark' : 'light dark';
}

interface BannerNotice {
  tone: 'ok' | 'warn' | 'error' | 'info';
  message: string;
}

export function formatBridgeErrorMessage(err: unknown, fallback = 'Unknown error'): string {
  const raw =
    err instanceof Error
      ? err.message
      : err === null || err === undefined
        ? ''
        : String(err);
  const stripped = raw
    .replace(/^(?:Error:\s*)*Error invoking remote method ['"][^'"]+['"]:\s*/i, '')
    .replace(/^(?:Error:\s*)+/i, '')
    .replace(/\s*\r?\n\s*/g, ' ')
    .trim();
  const normalized = stripped || fallback;
  return normalized.length > 360 ? `${normalized.slice(0, 357)}...` : normalized;
}

const EMPTY_PROXIES_STATE: ProxiesStateSnapshot = {
  sources: [],
  nodes: [],
  chains: [],
  mihomoRunning: false,
  mihomoBinaryPath: null,
};

export function App() {
  const standaloneRoute = useMemo(():
    | { view: 'vnc-popout'; profileId: string }
    | { view: 'translator-companion'; profileId: string }
    | null => {
    if (typeof window === 'undefined') return null;
    const params = new URLSearchParams(window.location.search);
    const view = params.get('view');
    const profileId = params.get('profileId')?.trim() || null;
    if (!profileId) return null;
    if (view === 'vnc-popout') {
      return { view: 'vnc-popout', profileId };
    }
    if (view === 'translator-companion') {
      return { view: 'translator-companion', profileId };
    }
    return null;
  }, []);

  return (
    <LocaleProvider>
      {standaloneRoute?.view === 'vnc-popout' ? (
        <Suspense
          fallback={
            <div className="vnc-popout-shell vnc-popout-shell--center" data-testid="vnc-popout-shell" />
          }
        >
          <VncPopoutView profileId={standaloneRoute.profileId} />
        </Suspense>
      ) : standaloneRoute?.view === 'translator-companion' ? (
        <Suspense
          fallback={
            <div
              className="translator-companion-shell translator-companion-shell--loading"
              data-testid="translator-companion-shell"
            />
          }
        >
          <TranslatorCompanionView profileId={standaloneRoute.profileId} />
        </Suspense>
      ) : (
        <AppContent />
      )}
    </LocaleProvider>
  );
}

function AppContent() {
  const { lang, setLang, isEn, t } = useUiLanguage();
  const api = useMemo(() => getBridgeApi(), []);
  const [activeSection, setActiveSection] = useState<ConsoleSection>('profiles');
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [proxiesState, setProxiesState] = useState<ProxiesStateSnapshot>(EMPTY_PROXIES_STATE);
  const [busyCountsByProfileId, setBusyCountsByProfileId] = useState<ReadonlyMap<string, number>>(
    () => new Map(),
  );

  const busyProfileIds = useMemo<ReadonlySet<string>>(
    () => new Set(busyCountsByProfileId.keys()),
    [busyCountsByProfileId],
  );

  const [modalOpen, setModalOpen] = useState(false);
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);
  const [selectedWorkbenchProfileId, setSelectedWorkbenchProfileId] = useState<string | null>(null);
  const [workbenchView, setWorkbenchView] = useState<WorkbenchViewId>('claude-desktop');
  const [embeddedBrowserStates, setEmbeddedBrowserStates] = useState<
    ReadonlyMap<string, EmbeddedBrowserStateSnapshot>
  >(() => new Map());
  const [notice, setNotice] = useState<BannerNotice | null>(null);
  const [seeding, setSeeding] = useState(false);
  const [batchVerifying, setBatchVerifying] = useState(false);
  const [colorScheme, setColorScheme] = useState<ColorSchemePreference>(() =>
    readStoredColorScheme(),
  );

  // In-App Supply-Chain Self-Updater state
  const [updateStatus, setUpdateStatus] = useState<AppUpdateStatus | null>(null);
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [installResult, setInstallResult] = useState<InstallAppUpdateResult | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);

  const reloadReqSeqRef = useRef(0);
  const hasCheckedInitialOnboardingRef = useRef(false);
  const seedingRef = useRef(false);
  const batchVerifyingRef = useRef(false);
  const checkingUpdatesRef = useRef(false);
  const installingUpdateRef = useRef(false);
  const unmountedRef = useRef(false);
  const inFlightProfileIdsRef = useRef<Set<string>>(new Set());
  const busyCountsRef = useRef<Map<string, number>>(new Map());
  const profilesRef = useRef<Profile[]>([]);
  profilesRef.current = profiles;
  const activeSectionRef = useRef<ConsoleSection>(activeSection);
  activeSectionRef.current = activeSection;
  const selectedWorkbenchProfileIdRef = useRef<string | null>(selectedWorkbenchProfileId);
  selectedWorkbenchProfileIdRef.current = selectedWorkbenchProfileId;

  useEffect(() => {
    if (!notice || (notice.tone !== 'ok' && notice.tone !== 'info')) {
      return;
    }
    const timer = globalThis.setTimeout(() => {
      setNotice((prev) => (prev === notice ? null : prev));
    }, 4000);
    return () => {
      globalThis.clearTimeout(timer);
    };
  }, [notice]);

  const navigateSectionClean = useCallback((nextSection: ConsoleSection) => {
    setNotice((prev) => (prev && (prev.tone === 'ok' || prev.tone === 'info') ? null : prev));
    setActiveSection(nextSection);
  }, []);

  const upsertEmbeddedBrowserState = useCallback((snap: EmbeddedBrowserStateSnapshot) => {
    setEmbeddedBrowserStates((prev) => {
      const next = new Map(prev);
      next.set(snap.profileId, snap);
      return next;
    });
  }, []);

  const activeWorkbenchProfile = useMemo<Profile | null>(() => {
    if (profiles.length === 0) return null;
    if (selectedWorkbenchProfileId) {
      const found = profiles.find((p) => p.id === selectedWorkbenchProfileId);
      if (found) return found;
    }
    return profiles.find((p) => p.status === 'running') ?? profiles[0] ?? null;
  }, [profiles, selectedWorkbenchProfileId]);

  const activeWorkbenchProfileId = activeWorkbenchProfile?.id ?? null;

  useEffect(() => {
    if (!activeWorkbenchProfileId || typeof api.manageEmbeddedBrowser !== 'function') {
      return;
    }
    let cancelled = false;
    void api
      .manageEmbeddedBrowser({
        action: 'get-state',
        profileId: activeWorkbenchProfileId,
      })
      .then((snap) => {
        if (!cancelled && !unmountedRef.current) {
          upsertEmbeddedBrowserState(snap);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [activeWorkbenchProfileId, api, upsertEmbeddedBrowserState]);

  useEffect(() => {
    if (typeof api.onEmbeddedBrowserState !== 'function') {
      return;
    }
    const unsubscribe = api.onEmbeddedBrowserState((snap) => {
      if (!unmountedRef.current) {
        upsertEmbeddedBrowserState(snap);
      }
    });
    return () => {
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [api, upsertEmbeddedBrowserState]);

  useEffect(() => {
    if (typeof api.onWorkbenchNavigate !== 'function') {
      return;
    }
    const unsubscribe = api.onWorkbenchNavigate((event: WorkbenchNavigationEvent) => {
      if (unmountedRef.current) return;
      setSelectedWorkbenchProfileId(event.profileId);
      setActiveSection('workbenches');
      setWorkbenchView(event.targetView);
      if (event.reason === 'guest-open-url') {
        setNotice({
          tone: 'info',
          message: t(
            '已拦截虚拟机外链并在内嵌浏览器打开',
            'Intercepted Guest VM external link and opened in Embedded Browser',
          ),
        });
      } else if (event.reason === 'oauth-callback-complete') {
        setNotice({
          tone: 'ok',
          message: t(
            'OAuth 登录回调已自动交接至隔离环境',
            'OAuth login callback automatically handed off to isolated environment',
          ),
        });
      }
    });
    return () => {
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [api, t]);

  useEffect(() => {
    syncColorSchemeMeta(colorScheme);
  }, [colorScheme]);

  useEffect(() => {
    const handleStorage = (event: StorageEvent) => {
      if (event.key !== null && event.key !== COLOR_SCHEME_STORAGE_KEY) {
        return;
      }
      const next =
        event.key === null ? 'system' : parseStoredColorScheme(event.newValue);
      setColorScheme(next);
      syncColorSchemeMeta(next);
    };
    window.addEventListener('storage', handleStorage);
    return () => {
      window.removeEventListener('storage', handleStorage);
    };
  }, []);

  const handleSelectColorScheme = (next: ColorSchemePreference) => {
    setColorScheme(next);
    writeStoredColorScheme(next);
    syncColorSchemeMeta(next);
  };

  useEffect(() => {
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
      reloadReqSeqRef.current += 1;
    };
  }, []);

  useEffect(() => {
    if (typeof api.checkAppUpdates !== 'function') {
      return;
    }
    let cancelled = false;
    void api
      .checkAppUpdates({ forceRefresh: false })
      .then((status) => {
        if (!cancelled && !unmountedRef.current) {
          setUpdateStatus(status);
        }
      })
      .catch(() => {
        // Silent in offline or test environments
      });
    return () => {
      cancelled = true;
    };
  }, [api]);

  const handleCheckAppUpdates = useCallback(
    async (forceRefresh = true) => {
      if (checkingUpdatesRef.current || typeof api.checkAppUpdates !== 'function') {
        return;
      }
      checkingUpdatesRef.current = true;
      setCheckingUpdates(true);
      setUpdateError(null);
      try {
        const status = await api.checkAppUpdates({ forceRefresh });
        if (!unmountedRef.current) {
          setUpdateStatus(status);
          if (status.error) {
            setUpdateError(status.error);
          }
        }
      } catch (err) {
        if (!unmountedRef.current) {
          setUpdateError(formatBridgeErrorMessage(err));
        }
      } finally {
        checkingUpdatesRef.current = false;
        if (!unmountedRef.current) {
          setCheckingUpdates(false);
        }
      }
    },
    [api],
  );

  const handleOpenUpdateModal = () => {
    setUpdateError(null);
    setUpdateModalOpen(true);
    if (!updateStatus && typeof api.checkAppUpdates === 'function') {
      void handleCheckAppUpdates(false);
    }
  };

  const handleInstallAppUpdate = async (relaunchAfterInstall: boolean) => {
    if (installingUpdateRef.current || typeof api.installAppUpdate !== 'function') {
      return;
    }
    installingUpdateRef.current = true;
    setInstallingUpdate(true);
    setUpdateError(null);
    try {
      const targetVer =
        installResult?.installedVersion ?? updateStatus?.latestVersion ?? undefined;
      const res = await api.installAppUpdate({
        ...(targetVer ? { expectedVersion: targetVer } : {}),
        relaunchAfterInstall,
      });
      if (!unmountedRef.current) {
        setInstallResult(res);
      }
      if (typeof api.checkAppUpdates === 'function') {
        try {
          const refreshed = await api.checkAppUpdates({ forceRefresh: false });
          if (!unmountedRef.current) {
            setUpdateStatus(refreshed);
          }
        } catch {
          // Ignore post-install status refresh error
        }
      }
    } catch (err) {
      if (!unmountedRef.current) {
        setUpdateError(formatBridgeErrorMessage(err));
      }
    } finally {
      installingUpdateRef.current = false;
      if (!unmountedRef.current) {
        setInstallingUpdate(false);
      }
    }
  };

  const handleCloseOnboarding = useCallback(() => {
    writeOnboardingDismissed();
    setOnboardingOpen(false);
  }, []);

  const loadInitialState = useCallback(async () => {
    const reqId = ++reloadReqSeqRef.current;
    try {
      const [loadedProfiles, loadedProxies] = await Promise.all([
        api.listProfiles(),
        api.getProxiesState(),
      ]);
      if (reqId !== reloadReqSeqRef.current) return;
      const nextProfiles = Array.isArray(loadedProfiles) ? [...loadedProfiles] : loadedProfiles;
      setProfiles(nextProfiles);
      setProxiesState(loadedProxies);
      if (Array.isArray(nextProfiles)) {
        const validIds = new Set(nextProfiles.map((p) => p.id));
        setEmbeddedBrowserStates((prev) => {
          if (prev.size === 0) return prev;
          let hasDeleted = false;
          for (const key of prev.keys()) {
            if (!validIds.has(key)) {
              hasDeleted = true;
              break;
            }
          }
          if (!hasDeleted) return prev;
          const next = new Map<string, EmbeddedBrowserStateSnapshot>();
          for (const [key, val] of prev) {
            if (validIds.has(key)) {
              next.set(key, val);
            }
          }
          return next;
        });
        if (
          selectedWorkbenchProfileIdRef.current !== null &&
          !validIds.has(selectedWorkbenchProfileIdRef.current)
        ) {
          setSelectedWorkbenchProfileId(nextProfiles[0]?.id ?? null);
        }
      }
      if (!hasCheckedInitialOnboardingRef.current) {
        hasCheckedInitialOnboardingRef.current = true;
        if (
          Array.isArray(nextProfiles) &&
          nextProfiles.length === 0 &&
          !readOnboardingDismissed() &&
          typeof api.getLimaInstallInfo === 'function'
        ) {
          setOnboardingOpen(true);
        }
      }
    } catch (err) {
      if (reqId !== reloadReqSeqRef.current) return;
      setNotice({
        tone: 'error',
        message: formatBridgeErrorMessage(err),
      });
    }
  }, [api]);

  const reloadAll = loadInitialState;

  useEffect(() => {
    void loadInitialState();
  }, [loadInitialState]);

  useEffect(() => {
    const subscribe = (
      api as { onStateChanged?: (listener: () => void) => (() => void) | void }
    ).onStateChanged;
    if (typeof subscribe !== 'function') {
      return;
    }

    let unmounted = false;
    let scheduled = false;
    let inFlight = false;
    let rerunNeeded = false;

    const flushStateReload = async () => {
      scheduled = false;
      if (unmounted) return;
      if (inFlight) {
        rerunNeeded = true;
        return;
      }
      inFlight = true;
      try {
        do {
          rerunNeeded = false;
          await loadInitialState();
        } while (rerunNeeded && !unmounted);
      } finally {
        inFlight = false;
      }
    };

    const unsubscribe = subscribe(() => {
      if (unmounted) return;
      if (inFlight) {
        rerunNeeded = true;
        return;
      }
      if (scheduled) return;
      scheduled = true;
      queueMicrotask(() => {
        void flushStateReload();
      });
    });

    return () => {
      unmounted = true;
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [api, loadInitialState]);

  const incrementBusyCounts = (profileIds: readonly string[]) => {
    if (profileIds.length === 0) return;
    for (const id of profileIds) {
      busyCountsRef.current.set(id, (busyCountsRef.current.get(id) ?? 0) + 1);
    }
    setBusyCountsByProfileId(new Map(busyCountsRef.current));
  };

  const decrementBusyCounts = (profileIds: readonly string[]) => {
    if (profileIds.length === 0) return;
    for (const id of profileIds) {
      const nextCount = (busyCountsRef.current.get(id) ?? 0) - 1;
      if (nextCount > 0) {
        busyCountsRef.current.set(id, nextCount);
      } else {
        busyCountsRef.current.delete(id);
      }
    }
    setBusyCountsByProfileId(new Map(busyCountsRef.current));
  };

  const tryAcquireProfileOp = (profileId: string): boolean => {
    if (inFlightProfileIdsRef.current.has(profileId)) {
      return false;
    }
    inFlightProfileIdsRef.current.add(profileId);
    incrementBusyCounts([profileId]);
    return true;
  };

  const releaseProfileOp = (profileId: string) => {
    inFlightProfileIdsRef.current.delete(profileId);
    decrementBusyCounts([profileId]);
  };

  const runningCount = useMemo(
    () => profiles.filter((p) => p.status === 'running').length,
    [profiles],
  );

  const autoDispatchCount = useMemo(
    () => profiles.filter((p) => p.claudeAccount.autoDispatch).length,
    [profiles],
  );

  const liveEditingProfile = useMemo(
    () =>
      editingProfile
        ? (profiles.find((p) => p.id === editingProfile.id) ?? editingProfile)
        : null,
    [editingProfile, profiles],
  );

  const handleSeedDemoSetup = async () => {
    if (seedingRef.current) return;
    seedingRef.current = true;
    setSeeding(true);
    try {
      const existingProfiles = await api.listProfiles();
      const imported = await api.importProxyContent({
        sourceName: 'Demo Residential Pool',
        kind: 'uri-list',
        contentOrUrl: [
          'vless://3b219a01-9f30-4e82-9a11-77a9e0011223@sg-relay.edge-transit.example.net:443?security=tls&sni=cdn.example.net&type=ws#SG-Transit-Relay',
          'socks5://acct01:pass01@us-sjc.isp-egress.example.net:1080#US-SJC-Comcast-Residential',
        ].join('\n'),
      });
      setProxiesState(imported);

      if (existingProfiles.length === 0 && imported.nodes.length > 0) {
        const exitNode = imported.nodes[imported.nodes.length - 1]!;
        await api.createProfile({
          name: 'Claude-US-Residential-01',
          group: 'Production',
          tags: ['max-plan', 'us-west'],
          notes: '',
          accentColor: '#0ea5e9',
          runtimeMode: 'local-container',
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: exitNode.id,
          expectedCountryCode: 'US',
          initialMounts: [],
        });
      }
      await reloadAll();
      setNotice({
        tone: 'ok',
        message: t(
          '已注入示例代理池与隔离环境配置，可点击「测出口」或「启动」验证完整隔离链路。',
          'Demo proxy pool and sample profile created. Click Verify IP or Launch to test the isolated pipeline.',
        ),
      });
    } catch (err) {
      setNotice({
        tone: 'error',
        message: formatBridgeErrorMessage(err),
      });
    } finally {
      seedingRef.current = false;
      setSeeding(false);
    }
  };

  const handleVerifyEgress = async (profileId: string) => {
    if (!tryAcquireProfileOp(profileId)) return;
    try {
      const res = await api.verifyProfileEgress(profileId);
      await reloadAll();
      if (res.ok) {
        setNotice({
          tone: 'ok',
          message: t(
            `出口验证通过：Exit IP ${res.exitIp} (${res.countryCode}) · TZ 已锁定为 ${res.timezone} · Locale 锁定为 ${res.alignedLocale}`,
            `Egress verified: Exit IP ${res.exitIp} (${res.countryCode}) · TZ locked to ${res.timezone} · Locale locked to ${res.alignedLocale}`,
          ),
        });
      } else {
        setNotice({
          tone: 'error',
          message: t(
            `出口验证拦截 (Fail-Closed)：${res.error ?? 'Unknown proxy error'}`,
            `Egress blocked (Fail-Closed): ${res.error ?? 'Unknown proxy error'}`,
          ),
        });
      }
    } catch (err) {
      setNotice({
        tone: 'error',
        message: formatBridgeErrorMessage(err),
      });
    } finally {
      releaseProfileOp(profileId);
    }
  };

  const handleLaunchProfile = async (profileId: string) => {
    if (!tryAcquireProfileOp(profileId)) return;
    try {
      await api.startProfileRuntime(profileId);
      await reloadAll();
      if (
        activeSectionRef.current !== 'workbenches' ||
        selectedWorkbenchProfileIdRef.current !== profileId
      ) {
        setWorkbenchView('claude-desktop');
      }
      setSelectedWorkbenchProfileId(profileId);
      setActiveSection('workbenches');
      setNotice({
        tone: 'ok',
        message: t(
          '隔离运行环境已通过安全预检并启动，已切换至隔离工作台。',
          'Isolated runtime passed preflight checks and started. Switched to Active Workbenches.',
        ),
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: t(
          `启动已被安全门禁阻断：${formatBridgeErrorMessage(err)}`,
          `Launch blocked by preflight gate: ${formatBridgeErrorMessage(err)}`,
        ),
      });
    } finally {
      releaseProfileOp(profileId);
    }
  };

  const handleStopProfile = async (profileId: string) => {
    if (!tryAcquireProfileOp(profileId)) return;
    try {
      await api.stopProfileRuntime(profileId);
      await reloadAll();
      setNotice({
        tone: 'info',
        message: t('隔离环境实例已安全停止。', 'Isolated runtime stopped cleanly.'),
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: formatBridgeErrorMessage(err),
      });
    } finally {
      releaseProfileOp(profileId);
    }
  };

  const handleCloneProfile = async (profileId: string) => {
    if (!tryAcquireProfileOp(profileId)) return;
    try {
      const cloned = await api.cloneProfile(profileId);
      await reloadAll();
      setNotice({
        tone: 'ok',
        message: t(
          `已克隆环境 "${cloned.name}" 并重新生成全部反关联硬件指纹 (${cloned.fingerprint.hostname}) 与独立代理端口 (:${cloned.proxy.dedicatedMixedPort})。`,
          `Cloned "${cloned.name}" with fresh hardware fingerprint (${cloned.fingerprint.hostname}) and dedicated proxy port (:${cloned.proxy.dedicatedMixedPort}).`,
        ),
      });
    } catch (err) {
      setNotice({
        tone: 'error',
        message: formatBridgeErrorMessage(err),
      });
    } finally {
      releaseProfileOp(profileId);
    }
  };

  const handleResetIdentity = async (profileId: string, mode: ResetIdentityMode) => {
    if (!tryAcquireProfileOp(profileId)) return;
    try {
      const rotated = await api.resetProfileIdentity(profileId, mode);
      await reloadAll();
      setNotice({
        tone: 'ok',
        message: t(
          `已完成${mode === 'full' ? '全量净室重置 (Full Reset)' : '快速换机旋转 (Quick Reset)'}：新主机名 ${rotated.fingerprint.hostname} · 新 MAC ${rotated.fingerprint.macAddress}`,
          `Completed ${mode === 'full' ? 'Full Clean-Room Reset' : 'Quick Identity Reset'}: Hostname ${rotated.fingerprint.hostname} · MAC ${rotated.fingerprint.macAddress}`,
        ),
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: formatBridgeErrorMessage(err),
      });
    } finally {
      releaseProfileOp(profileId);
    }
  };

  const handleDeleteProfile = async (profileId: string) => {
    if (!tryAcquireProfileOp(profileId)) return;
    try {
      await api.deleteProfile(profileId);
      setEmbeddedBrowserStates((prev) => {
        if (!prev.has(profileId)) return prev;
        const next = new Map(prev);
        next.delete(profileId);
        return next;
      });
      if (selectedWorkbenchProfileIdRef.current === profileId) {
        const remaining = profilesRef.current.filter((p) => p.id !== profileId);
        setSelectedWorkbenchProfileId(remaining[0]?.id ?? null);
      }
      await reloadAll();
      setNotice({
        tone: 'info',
        message: t(
          '隔离环境及关联加密凭据已移除。',
          'Profile and associated encrypted credentials removed.',
        ),
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: formatBridgeErrorMessage(err),
      });
    } finally {
      releaseProfileOp(profileId);
    }
  };

  const acquireManyBusy = useCallback((profileIds: readonly string[]): string[] => {
    const uniqueIds = Array.from(new Set(profileIds));
    incrementBusyCounts(uniqueIds);
    return uniqueIds;
  }, []);

  const releaseManyBusy = useCallback((acquiredIds: readonly string[]) => {
    decrementBusyCounts(acquiredIds);
  }, []);

  const handleVerifyAllProfilesEgress = useCallback(async () => {
    if (batchVerifyingRef.current) return;
    if (typeof api.verifyAllProfilesEgress !== 'function') {
      setNotice({
        tone: 'error',
        message: 'Current Electron bridge does not expose verifyAllProfilesEgress.',
      });
      return;
    }
    batchVerifyingRef.current = true;
    setBatchVerifying(true);
    const acquiredIds = acquireManyBusy(profilesRef.current.map((p) => p.id));
    try {
      const res = await api.verifyAllProfilesEgress();
      await reloadAll();
      setNotice({
        tone: res.failedCount > 0 ? 'warn' : 'ok',
        message: t(
          `批量出口验证完成：通过 ${res.verifiedCount} / 失败 ${res.failedCount} / 跳过 ${res.skippedCount}`,
          `Batch egress verification complete: ${res.verifiedCount} verified / ${res.failedCount} failed / ${res.skippedCount} skipped`,
        ),
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: t(
          `批量出口验证失败：${formatBridgeErrorMessage(err)}`,
          `Batch egress verification failed: ${formatBridgeErrorMessage(err)}`,
        ),
      });
    } finally {
      releaseManyBusy(acquiredIds);
      batchVerifyingRef.current = false;
      setBatchVerifying(false);
    }
  }, [acquireManyBusy, api, releaseManyBusy, reloadAll, t]);

  const handleBatchVerifyEgress = async (profileIds: string[]) => {
    if (profileIds.length === 0 || batchVerifyingRef.current) return;
    batchVerifyingRef.current = true;
    setBatchVerifying(true);
    const acquiredIds = acquireManyBusy(profileIds);
    try {
      if (typeof api.verifyAllProfilesEgress === 'function') {
        const res = await api.verifyAllProfilesEgress({ profileIds });
        await reloadAll();
        setNotice({
          tone: res.failedCount > 0 ? 'warn' : 'ok',
          message: t(
            `批量出口验证完成：通过 ${res.verifiedCount} / 失败 ${res.failedCount} / 跳过 ${res.skippedCount}`,
            `Batch egress verification complete: ${res.verifiedCount} verified / ${res.failedCount} failed / ${res.skippedCount} skipped`,
          ),
        });
      } else {
        let okCount = 0;
        let failCount = 0;
        for (const id of profileIds) {
          try {
            const res = await api.verifyProfileEgress(id);
            if (res.ok) okCount += 1;
            else failCount += 1;
          } catch {
            failCount += 1;
          }
        }
        await reloadAll();
        setNotice({
          tone: failCount > 0 ? 'warn' : 'ok',
          message: t(
            `批量出口验证完成：通过 ${okCount} / 失败 ${failCount} / 跳过 0`,
            `Batch egress verification complete: ${okCount} verified / ${failCount} failed / 0 skipped`,
          ),
        });
      }
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: t(
          `批量出口验证失败：${formatBridgeErrorMessage(err)}`,
          `Batch egress verification failed: ${formatBridgeErrorMessage(err)}`,
        ),
      });
    } finally {
      releaseManyBusy(acquiredIds);
      batchVerifyingRef.current = false;
      setBatchVerifying(false);
    }
  };

  const handleBatchLaunchProfiles = async (profileIds: string[]) => {
    if (profileIds.length === 0) return;
    const profileById = new Map(profiles.map((p) => [p.id, p]));
    const toLaunch: string[] = [];
    let skippedRunning = 0;

    for (const id of Array.from(new Set(profileIds))) {
      const prof = profileById.get(id);
      if (!prof) continue;
      if (prof.status === 'running') {
        skippedRunning += 1;
        continue;
      }
      if (inFlightProfileIdsRef.current.has(id)) {
        continue;
      }
      toLaunch.push(id);
    }

    if (toLaunch.length === 0) {
      if (skippedRunning > 0) {
        setNotice({
          tone: 'info',
          message: t(
            `所选 ${skippedRunning} 个隔离环境已在运行中，无需重复启动。`,
            `All ${skippedRunning} selected profile(s) are already running.`,
          ),
        });
      }
      return;
    }

    for (const id of toLaunch) {
      inFlightProfileIdsRef.current.add(id);
    }
    const acquiredIds = acquireManyBusy(toLaunch);
    try {
      let okCount = 0;
      let failCount = 0;
      for (const id of toLaunch) {
        try {
          await api.startProfileRuntime(id);
          okCount += 1;
        } catch {
          failCount += 1;
        }
      }
      await reloadAll();
      const skippedSuffixZh = skippedRunning > 0 ? `，已跳过 ${skippedRunning} 个运行中环境` : '';
      const skippedSuffixEn = skippedRunning > 0 ? `, skipped ${skippedRunning} already running` : '';
      setNotice({
        tone: failCount > 0 ? (okCount > 0 ? 'warn' : 'error') : 'ok',
        message: t(
          `批量启动完成：${okCount} 个隔离环境已运行，${failCount} 个被安全门禁拦截${skippedSuffixZh}。`,
          `Batch launch complete: ${okCount} running, ${failCount} blocked by preflight gate${skippedSuffixEn}.`,
        ),
      });
    } finally {
      for (const id of toLaunch) {
        inFlightProfileIdsRef.current.delete(id);
      }
      releaseManyBusy(acquiredIds);
    }
  };

  const handleBatchStopProfiles = async (profileIds: string[]) => {
    if (profileIds.length === 0) return;
    const profileById = new Map(profiles.map((p) => [p.id, p]));
    const toStop: string[] = [];
    let skippedStopped = 0;

    for (const id of Array.from(new Set(profileIds))) {
      const prof = profileById.get(id);
      if (!prof) continue;
      if (prof.status === 'stopped') {
        skippedStopped += 1;
        continue;
      }
      if (inFlightProfileIdsRef.current.has(id)) {
        continue;
      }
      toStop.push(id);
    }

    if (toStop.length === 0) {
      if (skippedStopped > 0) {
        setNotice({
          tone: 'info',
          message: t(
            `所选 ${skippedStopped} 个隔离环境均已停止，无需重复停止。`,
            `All ${skippedStopped} selected profile(s) are already stopped.`,
          ),
        });
      }
      return;
    }

    for (const id of toStop) {
      inFlightProfileIdsRef.current.add(id);
    }
    const acquiredIds = acquireManyBusy(toStop);
    try {
      let stoppedCount = 0;
      let failCount = 0;
      for (const id of toStop) {
        try {
          await api.stopProfileRuntime(id);
          stoppedCount += 1;
        } catch {
          failCount += 1;
        }
      }
      await reloadAll();
      const skippedSuffixZh = skippedStopped > 0 ? `，已跳过 ${skippedStopped} 个已停止环境` : '';
      const failSuffixZh = failCount > 0 ? `，${failCount} 个停止失败` : '';
      const skippedSuffixEn = skippedStopped > 0 ? `, skipped ${skippedStopped} already stopped` : '';
      const failSuffixEn = failCount > 0 ? `, ${failCount} failed` : '';
      setNotice({
        tone: failCount > 0 ? (stoppedCount > 0 ? 'warn' : 'error') : 'info',
        message: t(
          `批量停止完成：已安全停止 ${stoppedCount} 个隔离环境实例${skippedSuffixZh}${failSuffixZh}。`,
          `Batch stop complete: stopped ${stoppedCount} profile(s)${skippedSuffixEn}${failSuffixEn}.`,
        ),
      });
    } finally {
      for (const id of toStop) {
        inFlightProfileIdsRef.current.delete(id);
      }
      releaseManyBusy(acquiredIds);
    }
  };

  const handleTileTwoProfiles = async (profileIds: [string, string]) => {
    if (!api.tileIsolatedWindows) {
      setNotice({
        tone: 'error',
        message: 'Current Electron bridge does not expose tileIsolatedWindows.',
      });
      return;
    }
    if (
      inFlightProfileIdsRef.current.has(profileIds[0]) ||
      inFlightProfileIdsRef.current.has(profileIds[1])
    ) {
      return;
    }
    inFlightProfileIdsRef.current.add(profileIds[0]);
    inFlightProfileIdsRef.current.add(profileIds[1]);
    const acquiredIds = acquireManyBusy(profileIds);
    try {
      const windows = await api.tileIsolatedWindows(profileIds);
      await reloadAll();
      setNotice({
        tone: 'ok',
        message: t(
          `已并排双开 ${windows.length} 个独立反关联隔离窗口（${windows.map((w) => `:${w.proxyPort}`).join(' + ')}）。`,
          `Tiled ${windows.length} isolated anti-detect windows side-by-side (${windows.map((w) => `:${w.proxyPort}`).join(' + ')}).`,
        ),
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: t(
          `并排双开窗口失败：${formatBridgeErrorMessage(err)}`,
          `Failed to tile windows: ${formatBridgeErrorMessage(err)}`,
        ),
      });
    } finally {
      inFlightProfileIdsRef.current.delete(profileIds[0]);
      inFlightProfileIdsRef.current.delete(profileIds[1]);
      releaseManyBusy(acquiredIds);
    }
  };

  const handleOpenIsolatedWindow = async (
    profileId: string,
    target: IsolatedWindowTarget,
  ) => {
    if (!api.openIsolatedWindow) {
      setNotice({
        tone: 'error',
        message: 'Current Electron bridge does not expose openIsolatedWindow.',
      });
      return;
    }
    if (!tryAcquireProfileOp(profileId)) return;
    try {
      const info = await api.openIsolatedWindow({ profileId, target });
      await reloadAll();
      setNotice({
        tone: 'ok',
        message: t(
          `已打开独立反关联窗口 (${info.partition}) · TZ ${info.appliedTz} · Locale ${info.appliedLocale} · 端口 :${info.proxyPort}`,
          `Opened isolated window (${info.partition}) · TZ ${info.appliedTz} · Locale ${info.appliedLocale} · Port :${info.proxyPort}`,
        ),
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: t(
          `打开独立窗口失败：${formatBridgeErrorMessage(err)}`,
          `Failed to open isolated window: ${formatBridgeErrorMessage(err)}`,
        ),
      });
    } finally {
      releaseProfileOp(profileId);
    }
  };

  const handleUpdateProfileInline = useCallback(
    async (input: UpdateProfileInput): Promise<Profile> => {
      const updated = await api.updateProfile(input);
      await reloadAll();
      return updated;
    },
    [api, reloadAll],
  );

  const handleProfilesImported = async (imported: Profile[]) => {
    await reloadAll();
    setNotice({
      tone: 'ok',
      message: t(
        `已从加密 .cdeck 备份成功导入 ${imported.length} 个隔离环境（宿主机挂载路径与本地凭据引用已剥离）。`,
        `Imported ${imported.length} profile(s) from encrypted .cdeck backup (host mounts and local secret refs stripped).`,
      ),
    });
  };

  const isScopedWorkbenchSidebar =
    activeSection === 'workbenches' && activeWorkbenchProfile !== null;
  const shouldKeepWorkbenchMounted =
    activeSection === 'workbenches' || selectedWorkbenchProfileId !== null;
  const noticeLayoutShiftKey = notice ? `${notice.tone}:${notice.message}` : '';
  const hasModalOverlay = Boolean(modalOpen || onboardingOpen || updateModalOpen);
  const activeWorkbenchBrowserState = activeWorkbenchProfile
    ? (embeddedBrowserStates.get(activeWorkbenchProfile.id) ?? null)
    : null;
  const activeBrowserUnreadCount = activeWorkbenchBrowserState?.unreadRedirectCount ?? 0;
  const isWorkbenchProfileBusy = activeWorkbenchProfile
    ? busyProfileIds.has(activeWorkbenchProfile.id)
    : false;

  return (
    <div className="app-shell">
      <aside className="nav-rail">
        <div>
          <div className="brand-box">
            <div className="brand-box__row">
              <span className="brand-mark brand-mark--logo" aria-hidden="true">
                <BrandLogo size={32} />
              </span>
              <div>
                <p className="brand-title">Claude-VM</p>
                <p className="brand-caption">
                  {isScopedWorkbenchSidebar
                    ? t('隔离工作台', 'Profile Workbench')
                    : t('隔离控制台', 'Isolated Console')}
                </p>
              </div>
            </div>
          </div>

          {isScopedWorkbenchSidebar && activeWorkbenchProfile ? (
            <div className="wb-sidebar-scope" data-testid="workbench-scoped-sidebar">
              <button
                type="button"
                className="nav-btn wb-sidebar-back-btn"
                data-testid="workbench-back-to-profiles-btn"
                onClick={() => navigateSectionClean('profiles')}
              >
                <span className="nav-btn__left">
                  <ArrowLeft size={15} aria-hidden="true" />
                  <span className="nav-btn__labels">
                    <span className="nav-btn__zh">
                      {t('返回环境列表', 'Back to Profiles')}
                      {!isEn ? (
                        <span className="sr-only"> (环境管理 · Back to Profiles)</span>
                      ) : null}
                    </span>
                  </span>
                </span>
              </button>

              <div
                className="wb-sidebar-profile-card"
                data-testid="sidebar-workbench-profile-card"
              >
                <div className="wb-sidebar-profile-card__top">
                  <div className="wb-sidebar-profile-card__title">
                    <span
                      className="accent-dot"
                      style={{ backgroundColor: activeWorkbenchProfile.accentColor }}
                      aria-hidden="true"
                    />
                    <strong title={activeWorkbenchProfile.name}>
                      {activeWorkbenchProfile.name}
                    </strong>
                  </div>

                  {activeWorkbenchProfile.status === 'running' ? (
                    <button
                      type="button"
                      className="btn btn--sm btn--danger wb-sidebar-power-btn"
                      data-testid="sidebar-workbench-power-btn"
                      disabled={isWorkbenchProfileBusy}
                      onClick={() => void handleStopProfile(activeWorkbenchProfile.id)}
                    >
                      <Square size={10} aria-hidden="true" />
                      {t('停止', 'Stop')}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn--sm btn--success wb-sidebar-power-btn"
                      data-testid="sidebar-workbench-power-btn"
                      disabled={isWorkbenchProfileBusy}
                      onClick={() => void handleLaunchProfile(activeWorkbenchProfile.id)}
                    >
                      <Play size={10} aria-hidden="true" />
                      {t('启动', 'Start')}
                    </button>
                  )}
                </div>

                <div className="wb-sidebar-profile-card__meta">
                  <span className="wb-sidebar-status">
                    <span
                      className={
                        activeWorkbenchProfile.status === 'running'
                          ? 'status-dot status-dot--ok'
                          : activeWorkbenchProfile.status === 'error'
                            ? 'status-dot status-dot--err'
                            : activeWorkbenchProfile.status === 'verifying_egress' ||
                                activeWorkbenchProfile.status === 'provisioning' ||
                                activeWorkbenchProfile.status === 'stopping'
                              ? 'status-dot status-dot--warn'
                              : 'status-dot'
                      }
                      aria-hidden="true"
                    />
                    {activeWorkbenchProfile.status === 'running'
                      ? t('运行中', 'Running')
                      : activeWorkbenchProfile.status === 'verifying_egress'
                        ? t('核验中', 'Verifying')
                        : activeWorkbenchProfile.status === 'provisioning'
                          ? t('启动中', 'Starting')
                          : activeWorkbenchProfile.status === 'stopping'
                            ? t('停止中', 'Stopping')
                            : activeWorkbenchProfile.status === 'error'
                              ? t('异常', 'Error')
                              : t('已停止', 'Stopped')}
                  </span>
                  <span className="wb-sidebar-egress mono">
                    {activeWorkbenchProfile.geo.resolvedCountryCode ?? '--'} ·{' '}
                    {activeWorkbenchProfile.geo.resolvedExitIp ?? t('待核验', 'Pending')} · :
                    {activeWorkbenchProfile.proxy.dedicatedMixedPort}
                  </span>
                </div>

                {profiles.length > 1 ? (
                  <select
                    className="select select--compact wb-sidebar-profile-select"
                    data-testid="sidebar-workbench-profile-select"
                    aria-label={t('切换工作台环境', 'Switch workbench profile')}
                    value={activeWorkbenchProfile.id}
                    onChange={(e) => setSelectedWorkbenchProfileId(e.target.value)}
                  >
                    {profiles.map((prof) => (
                      <option key={prof.id} value={prof.id}>
                        {prof.status === 'running' ? '● ' : '○ '}
                        {prof.name} (:{prof.proxy.dedicatedMixedPort})
                      </option>
                    ))}
                  </select>
                ) : null}
              </div>

              <nav aria-label="Workbench Views" className="nav-list">
                <button
                  type="button"
                  className="nav-btn"
                  data-testid="workbench-nav-overview"
                  aria-current={workbenchView === 'overview' ? 'page' : undefined}
                  onClick={() => setWorkbenchView('overview')}
                >
                  <span className="nav-btn__left">
                    <LayoutDashboard size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('工作台总览', 'Overview')}</span>
                    </span>
                  </span>
                </button>

                <button
                  type="button"
                  className="nav-btn"
                  data-testid="workbench-nav-browser"
                  aria-current={workbenchView === 'browser' ? 'page' : undefined}
                  onClick={() => setWorkbenchView('browser')}
                >
                  <span className="nav-btn__left">
                    <Globe size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('浏览器', 'Browser')}</span>
                    </span>
                  </span>
                  {activeBrowserUnreadCount > 0 ? (
                    <span
                      className="badge badge--cyan"
                      data-testid="sidebar-browser-unread-badge"
                    >
                      {activeBrowserUnreadCount}
                    </span>
                  ) : null}
                </button>

                <button
                  type="button"
                  className="nav-btn"
                  data-testid="workbench-nav-claude-desktop"
                  aria-current={workbenchView === 'claude-desktop' ? 'page' : undefined}
                  onClick={() => setWorkbenchView('claude-desktop')}
                >
                  <span className="nav-btn__left">
                    <Monitor size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">Claude Desktop</span>
                    </span>
                  </span>
                  {activeWorkbenchProfile.status === 'running' ? (
                    <span
                      className="status-dot status-dot--ok"
                      data-testid="sidebar-desktop-running-dot"
                      aria-hidden="true"
                    />
                  ) : null}
                </button>

                <button
                  type="button"
                  className="nav-btn"
                  data-testid="workbench-nav-claude-code"
                  aria-current={workbenchView === 'claude-code' ? 'page' : undefined}
                  onClick={() => setWorkbenchView('claude-code')}
                >
                  <span className="nav-btn__left">
                    <Terminal size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">
                        {t('Claude Code 终端', 'Claude Code CLI')}
                      </span>
                    </span>
                  </span>
                </button>
              </nav>
            </div>
          ) : (
            <>
              <nav aria-label="Primary Console Navigation" className="nav-list">
                <button
                  type="button"
                  className="nav-btn"
                  aria-current={activeSection === 'profiles' ? 'page' : undefined}
                  onClick={() => navigateSectionClean('profiles')}
                >
                  <span className="nav-btn__left">
                    <Layers size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('环境管理', 'Profiles')}</span>
                    </span>
                  </span>
                  <span className="badge">{profiles.length}</span>
                </button>

                <button
                  type="button"
                  className="nav-btn"
                  aria-current={activeSection === 'accounts' ? 'page' : undefined}
                  onClick={() => navigateSectionClean('accounts')}
                >
                  <span className="nav-btn__left">
                    <Users size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('账号池与调度', 'Accounts')}</span>
                    </span>
                  </span>
                  <span className={autoDispatchCount > 0 ? 'badge badge--cyan' : 'badge'}>
                    {autoDispatchCount}/{profiles.length}
                  </span>
                </button>

                <button
                  type="button"
                  className="nav-btn"
                  aria-current={activeSection === 'proxies' ? 'page' : undefined}
                  onClick={() => navigateSectionClean('proxies')}
                >
                  <span className="nav-btn__left">
                    <Network size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('代理与链路', 'Proxies')}</span>
                    </span>
                  </span>
                  <span className="badge">{proxiesState.nodes.length}</span>
                </button>

                <button
                  type="button"
                  className="nav-btn"
                  aria-current={activeSection === 'workbenches' ? 'page' : undefined}
                  onClick={() => {
                    const fallback =
                      (selectedWorkbenchProfileId &&
                        profiles.find((p) => p.id === selectedWorkbenchProfileId)) ||
                      profiles.find((p) => p.status === 'running') ||
                      profiles[0] ||
                      null;
                    setSelectedWorkbenchProfileId(fallback ? fallback.id : null);
                    navigateSectionClean('workbenches');
                  }}
                >
                  <span className="nav-btn__left">
                    <MonitorPlay size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('隔离工作台', 'Workbenches')}</span>
                    </span>
                  </span>
                  <span className={runningCount > 0 ? 'badge badge--ok' : 'badge'}>
                    {runningCount}
                  </span>
                </button>

                <button
                  type="button"
                  className="nav-btn"
                  aria-current={activeSection === 'guardrails' ? 'page' : undefined}
                  onClick={() => navigateSectionClean('guardrails')}
                >
                  <span className="nav-btn__left">
                    <ShieldCheck size={16} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('安全基线说明', 'Guardrails')}</span>
                    </span>
                  </span>
                </button>
              </nav>

              <div className="sidebar-onboarding-slot">
                <button
                  type="button"
                  data-testid="sidebar-open-onboarding-btn"
                  className="nav-btn sidebar-onboarding-btn"
                  title={
                    profiles.length > 0 && proxiesState.nodes.length > 0
                      ? t('运行环境与代理池已就绪', 'Runtime & proxy pool ready')
                      : t('打开零命令行环境配置向导', 'Open zero-CLI environment setup guide')
                  }
                  onClick={() => setOnboardingOpen(true)}
                >
                  <span className="nav-btn__left">
                    <Rocket size={15} aria-hidden="true" />
                    <span className="nav-btn__labels">
                      <span className="nav-btn__zh">{t('环境配置向导', 'Setup Guide')}</span>
                    </span>
                  </span>
                  {profiles.length > 0 && proxiesState.nodes.length > 0 ? (
                    <CheckCircle2
                      size={14}
                      className="sidebar-onboarding-btn__icon-ok"
                      aria-hidden="true"
                    />
                  ) : (
                    <span className="status-dot status-dot--warn" aria-hidden="true" />
                  )}
                </button>
              </div>
            </>
          )}
        </div>

        <div className="rail-footer" aria-label="Security Engine Telemetry">
          <div
            className="theme-switcher theme-switcher--lang"
            role="group"
            aria-label={t('界面语言', 'Interface Language')}
          >
            <button
              type="button"
              className="theme-switcher__btn"
              aria-pressed={lang === 'zh'}
              onClick={() => setLang('zh')}
            >
              中文
            </button>
            <button
              type="button"
              className="theme-switcher__btn"
              aria-pressed={lang === 'en'}
              onClick={() => setLang('en')}
            >
              EN
            </button>
          </div>

          <div className="theme-switcher" role="group" aria-label={t('外观模式', 'Appearance')}>
            <button
              type="button"
              className="theme-switcher__btn"
              aria-pressed={colorScheme === 'light'}
              onClick={() => handleSelectColorScheme('light')}
            >
              {t('浅色', 'Light')}
            </button>
            <button
              type="button"
              className="theme-switcher__btn"
              aria-pressed={colorScheme === 'system'}
              onClick={() => handleSelectColorScheme('system')}
            >
              {t('自动', 'Auto')}
            </button>
            <button
              type="button"
              className="theme-switcher__btn"
              aria-pressed={colorScheme === 'dark'}
              onClick={() => handleSelectColorScheme('dark')}
            >
              {t('深色', 'Dark')}
            </button>
          </div>

          <button
            type="button"
            data-testid="sidebar-check-updates-btn"
            className="nav-btn sidebar-update-btn"
            onClick={handleOpenUpdateModal}
          >
            <span className="nav-btn__left">
              <Download size={14} aria-hidden="true" />
              <span className="nav-btn__labels">
                <span className="nav-btn__zh">{t('检查更新', 'Check Updates')}</span>
              </span>
            </span>
            {updateStatus?.updateAvailable && updateStatus.latestVersion ? (
              <span
                className="badge badge--cyan cd-update-pill"
                data-testid="sidebar-update-pill"
              >
                {t(`新版本 v${updateStatus.latestVersion}`, `New v${updateStatus.latestVersion}`)}
              </span>
            ) : (
              <span className="badge mono">
                v{updateStatus?.currentVersion || '0.2.2'}
              </span>
            )}
          </button>
        </div>
      </aside>

      <main
        className={
          isScopedWorkbenchSidebar && workbenchView !== 'overview'
            ? 'main-pane main-pane--workbench-bleed'
            : isScopedWorkbenchSidebar
              ? 'main-pane main-pane--workbench'
              : 'main-pane'
        }
      >
        <div className="window-drag-strip" aria-hidden="true" />
        <div
          role={notice?.tone === 'error' ? 'alert' : 'status'}
          aria-live={notice?.tone === 'error' ? 'assertive' : 'polite'}
          aria-atomic="true"
          data-testid="app-notice-banner"
          className={
            notice
              ? notice.tone === 'error'
                ? 'alert alert--error'
                : notice.tone === 'warn'
                  ? 'alert alert--warn'
                  : notice.tone === 'ok'
                    ? 'alert alert--ok'
                    : 'alert alert--info'
              : 'sr-only'
          }
        >
          {notice ? (
            <>
              {notice.tone === 'error' || notice.tone === 'warn' ? (
                <AlertTriangle size={16} aria-hidden="true" />
              ) : (
                <CheckCircle2 size={16} aria-hidden="true" />
              )}
              <span style={{ flex: 1 }}>{notice.message}</span>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => setNotice(null)}
              >
                {t('关闭', 'Dismiss')}
              </button>
            </>
          ) : null}
        </div>

        {activeSection === 'profiles' ? (
          <ProfilesView
            profiles={profiles}
            proxyNodes={proxiesState.nodes}
            proxyChains={proxiesState.chains}
            busyProfileIds={busyProfileIds}
            seedingDemo={seeding}
            batchVerifying={batchVerifying}
            api={api}
            onOpenCreateModal={() => {
              setEditingProfile(null);
              setModalOpen(true);
            }}
            onOpenEditModal={(prof) => {
              setEditingProfile(prof);
              setModalOpen(true);
              void reloadAll();
            }}
            onLaunchProfile={(id) => void handleLaunchProfile(id)}
            onStopProfile={(id) => void handleStopProfile(id)}
            onOpenWorkbench={(id) => {
              if (activeWorkbenchProfile?.id !== id) {
                setWorkbenchView('claude-desktop');
              }
              setSelectedWorkbenchProfileId(id);
              navigateSectionClean('workbenches');
            }}
            onVerifyEgress={(id) => void handleVerifyEgress(id)}
            onCloneProfile={(id) => void handleCloneProfile(id)}
            onResetIdentity={(id, mode) => void handleResetIdentity(id, mode)}
            onDeleteProfile={(id) => void handleDeleteProfile(id)}
            onSeedDemoSetup={() => void handleSeedDemoSetup()}
            onBatchVerifyEgress={(ids) => void handleBatchVerifyEgress(ids)}
            onVerifyAllEgress={() => void handleVerifyAllProfilesEgress()}
            onRefresh={reloadAll}
            onUpdateProfile={handleUpdateProfileInline}
            onNotify={setNotice}
            onBatchLaunchProfiles={(ids) => void handleBatchLaunchProfiles(ids)}
            onBatchStopProfiles={(ids) => void handleBatchStopProfiles(ids)}
            onTileTwoProfiles={(pair) => void handleTileTwoProfiles(pair)}
            onOpenIsolatedWindow={(id, target) => void handleOpenIsolatedWindow(id, target)}
            onProfilesImported={(imported) => void handleProfilesImported(imported)}
            onOpenOnboardingWizard={() => setOnboardingOpen(true)}
          />
        ) : null}

        {activeSection === 'accounts' ||
        activeSection === 'proxies' ||
        activeSection === 'guardrails' ? (
          <Suspense
            fallback={
              <div className="card" role="status" aria-busy="true">
                <span className="field__hint">{t('正在加载模块...', 'Loading view...')}</span>
              </div>
            }
          >
            {activeSection === 'accounts' ? (
              <AccountPoolView
                profiles={profiles}
                busyProfileIds={busyProfileIds}
                api={api}
                onProfilesChanged={reloadAll}
                onOpenIsolatedWindow={(id, target) => void handleOpenIsolatedWindow(id, target)}
                onOpenWorkbench={(id) => {
                  if (activeWorkbenchProfile?.id !== id) {
                    setWorkbenchView('claude-desktop');
                  }
                  setSelectedWorkbenchProfileId(id);
                  navigateSectionClean('workbenches');
                }}
                onVerifyEgress={(id) => void handleVerifyEgress(id)}
                onNotify={setNotice}
              />
            ) : null}

            {activeSection === 'proxies' ? (
              <ProxyPoolView
                proxiesState={proxiesState}
                api={api}
                onProxiesUpdated={(next) => {
                  setProxiesState(next);
                  void reloadAll();
                }}
              />
            ) : null}

            {activeSection === 'guardrails' ? (
              <SecurityGuardrailsView
                profiles={profiles}
                proxiesState={proxiesState}
                api={api}
                batchVerifying={batchVerifying}
                onVerifyAllEgress={() => void handleVerifyAllProfilesEgress()}
                onRefresh={reloadAll}
              />
            ) : null}
          </Suspense>
        ) : null}

        {shouldKeepWorkbenchMounted ? (
          <div
            className={
              activeSection === 'workbenches'
                ? 'wb-section-keepalive'
                : 'wb-section-keepalive wb-section-keepalive--hidden'
            }
            data-testid="workbench-section-keepalive"
            hidden={activeSection !== 'workbenches'}
            aria-hidden={activeSection !== 'workbenches'}
            style={{ display: activeSection === 'workbenches' ? undefined : 'none' }}
          >
            <Suspense
              fallback={
                activeSection === 'workbenches' ? (
                  <div className="card" role="status" aria-busy="true">
                    <span className="field__hint">{t('正在加载模块...', 'Loading view...')}</span>
                  </div>
                ) : null
              }
            >
              <ActiveWorkbenchView
                profiles={profiles}
                selectedProfileId={activeWorkbenchProfile?.id ?? selectedWorkbenchProfileId}
                busyProfileIds={busyProfileIds}
                api={api}
                activeView={workbenchView}
                isSectionActive={activeSection === 'workbenches'}
                layoutShiftKey={noticeLayoutShiftKey}
                hasModalOverlay={hasModalOverlay}
                embeddedBrowserState={activeWorkbenchBrowserState}
                onEmbeddedBrowserStateChange={upsertEmbeddedBrowserState}
                onSelectView={setWorkbenchView}
                onBackToProfiles={() => navigateSectionClean('profiles')}
                onSelectProfileId={setSelectedWorkbenchProfileId}
                onLaunchProfile={(id) => void handleLaunchProfile(id)}
                onStopProfile={(id) => void handleStopProfile(id)}
                onVerifyEgress={(id) => handleVerifyEgress(id)}
                onStateChanged={reloadAll}
              />
            </Suspense>
          </div>
        ) : null}
      </main>

      <ProfileFormModal
        open={modalOpen}
        editingProfile={liveEditingProfile}
        proxyNodes={proxiesState.nodes}
        proxyChains={proxiesState.chains}
        api={api}
        onClose={() => setModalOpen(false)}
        onProfileMutated={(mutated) => {
          setProfiles((prev) => prev.map((p) => (p.id === mutated.id ? mutated : p)));
          setEditingProfile((prev) => (prev && prev.id === mutated.id ? mutated : prev));
          void reloadAll();
        }}
        onSaved={(saved) => {
          setProfiles((prev) => {
            const exists = prev.some((p) => p.id === saved.id);
            return exists ? prev.map((p) => (p.id === saved.id ? saved : p)) : [...prev, saved];
          });
          setEditingProfile((prev) => (prev && prev.id === saved.id ? saved : prev));
          void reloadAll();
        }}
      />

      {onboardingOpen ? (
        <OnboardingWizardModal
          open={onboardingOpen}
          api={api}
          profiles={profiles}
          proxiesState={proxiesState}
          onClose={handleCloseOnboarding}
          onDismissForLater={handleCloseOnboarding}
          onProxiesUpdated={(next) => {
            setProxiesState(next);
            void reloadAll();
          }}
          onProfileCreated={(created) => {
            setProfiles((prev) => {
              const exists = prev.some((p) => p.id === created.id);
              return exists
                ? prev.map((p) => (p.id === created.id ? created : p))
                : [...prev, created];
            });
          }}
          onRefreshState={reloadAll}
          onLaunchProfile={(id) => void handleLaunchProfile(id)}
          onOpenIsolatedWindow={(id, target) => void handleOpenIsolatedWindow(id, target)}
        />
      ) : null}

      <ModalDialog
        open={updateModalOpen}
        disableClose={installingUpdate}
        title={t('应用内安全更新', 'Software Update')}
        onClose={() => {
          if (installingUpdate) return;
          setUpdateModalOpen(false);
          setUpdateError(null);
        }}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={installingUpdate || checkingUpdates}
              onClick={() => void handleCheckAppUpdates(true)}
            >
              <RefreshCw size={13} aria-hidden="true" />
              {checkingUpdates ? t('检查中...', 'Checking...') : t('重新检查', 'Check Again')}
            </button>
            <button
              type="button"
              className="btn"
              disabled={installingUpdate}
              onClick={() => {
                setUpdateModalOpen(false);
                setUpdateError(null);
              }}
            >
              {t('关闭', 'Close')}
            </button>
            {installResult?.ok && !installResult.relaunchScheduled ? (
              <button
                type="button"
                className="btn btn--primary"
                data-testid="relaunch-after-update-btn"
                disabled={installingUpdate}
                onClick={() => void handleInstallAppUpdate(true)}
              >
                {t('立即重启体验新版本', 'Relaunch Now')}
              </button>
            ) : updateStatus?.updateAvailable ? (
              <button
                type="button"
                className="btn btn--primary"
                data-testid="install-app-update-btn"
                disabled={
                  installingUpdate ||
                  !updateStatus.canAutoInstall ||
                  typeof api.installAppUpdate !== 'function'
                }
                onClick={() => void handleInstallAppUpdate(false)}
              >
                <Download size={14} aria-hidden="true" />
                {installingUpdate
                  ? t('正在校验并安装...', 'Verifying & Installing...')
                  : t('校验 SHA-256 并一键安装更新', 'Verify SHA-256 & Install Update')}
              </button>
            ) : null}
          </>
        }
      >
        {updateError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>{updateError}</span>
          </div>
        ) : null}

        {installResult?.ok ? (
          <div role="status" className="alert alert--ok" data-testid="update-install-result">
            <CheckCircle2 size={16} aria-hidden="true" />
            <span>{installResult.detail}</span>
          </div>
        ) : null}

        <div className="grid-2">
          <div className="kv-item">
            <span className="kv-item__key">{t('当前运行版本', 'Current Version')}</span>
            <span className="kv-item__val mono">
              v{updateStatus?.currentVersion || '0.2.2'}
            </span>
          </div>
          <div className="kv-item">
            <span className="kv-item__key">{t('最新发布版本', 'Latest Release')}</span>
            <span className="kv-item__val">
              {updateStatus?.latestVersion ? (
                <span
                  className={
                    updateStatus.updateAvailable ? 'badge badge--cyan mono' : 'badge badge--ok mono'
                  }
                >
                  v{updateStatus.latestVersion}{' '}
                  {updateStatus.updateAvailable
                    ? t('(可升级)', '(Available)')
                    : t('(已是最新)', '(Up to date)')}
                </span>
              ) : (
                <span className="badge">{t('待检查', 'Pending')}</span>
              )}
            </span>
          </div>
        </div>

        {updateStatus?.assetName ? (
          <div className="kv-item">
            <span className="kv-item__key">
              {t('目标架构安装包', 'Target Platform Asset')}
            </span>
            <span className="kv-item__val mono" data-testid="update-asset-name">
              {updateStatus.assetName} ({updateStatus.platform}/{updateStatus.arch})
            </span>
          </div>
        ) : null}

        {updateStatus?.expectedSha256 ? (
          <div className="field">
            <span className="field__label">
              {t('官方签名 SHA-256 摘要校验码', 'Expected SHA-256 Supply-Chain Digest')}
            </span>
            <code className="cd-update-digest mono" data-testid="update-expected-sha256">
              {updateStatus.expectedSha256}
            </code>
          </div>
        ) : null}

        {updateStatus?.releaseNotes ? (
          <div className="field">
            <span className="field__label">{t('版本更新说明', 'Release Notes')}</span>
            <pre className="cd-update-notes" data-testid="update-release-notes">
              {updateStatus.releaseNotes}
            </pre>
          </div>
        ) : null}
      </ModalDialog>
    </div>
  );
}
