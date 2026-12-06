import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import {
  AlertTriangle,
  AppWindow,
  ArrowUp,
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  FileCode2,
  Folder,
  FolderLock,
  Globe,
  Languages,
  Monitor,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
  XCircle,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  IsolatedWindowInfo,
  IsolatedWindowTarget,
  JailedMountDirEntry,
  JailedMountFilePreview,
  Profile,
  ProfileDiagnosticsReport,
  RuntimeInstanceInfo,
  WorkbenchSurface,
} from '@claudedeck/shared';
import {
  ClipboardUnavailableError,
  copyConsoleTextToClipboard,
} from '../bridge/clipboard.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { TranslationDrawer } from './TranslationDrawer.js';
import { VncCanvasViewer } from './VncCanvasViewer.js';

export interface ActiveWorkbenchViewProps {
  profiles: readonly Profile[];
  selectedProfileId: string | null;
  busyProfileIds?: ReadonlySet<string>;
  api: ClaudeDeckBridgeApi;
  onSelectProfileId: (profileId: string) => void;
  onLaunchProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
  onStateChanged?: () => Promise<void> | void;
}

const SURFACE_TABS: ReadonlyArray<{
  id: WorkbenchSurface;
  zh: string;
  en: string;
  enLabel: string;
}> = [
  { id: 'claude-desktop', zh: 'Claude Desktop', en: 'Isolated GUI', enLabel: 'Claude Desktop' },
  { id: 'auth-browser', zh: '独立授权浏览器', en: 'Auth Browser', enLabel: 'Auth Browser' },
  { id: 'claude-code', zh: 'Claude Code 终端', en: 'Clean-Room CLI', enLabel: 'Claude Code CLI' },
  { id: 'project-files', zh: '项目挂载隧道', en: 'Project Mounts', enLabel: 'Project Mounts' },
  { id: 'diagnostics', zh: '安全与指纹自检', en: 'Security Audit', enLabel: 'Security Audit' },
];

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(2)} MB`;
}

function sanitizeUrlOriginOnly(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return `${parsed.protocol}//${parsed.host}`;
    }
    return `${parsed.protocol}//[redacted]`;
  } catch {
    return null;
  }
}

const BEARER_TOKEN_REGEX = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}/gi;
const GENERIC_HOST_HOME_PATH_REGEX =
  /(?:\/Users\/|\/home\/|[A-Za-z]:\\Users\\)[^/\s\\'",;)}\]]+(?:[\\/][^\s'",;)}\]]*)*/gi;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Redacts host OS home directory prefixes (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`)
 * to `~` for safe UI display so screenshots never leak the host OS username.
 */
export function redactHostHomeForDisplay(rawPath: string): string {
  const normalized = rawPath.trim().replace(/[\\/]+$/, '');
  return normalized
    .replace(/^\/Users\/[^/]+(?=\/|$)/i, '~')
    .replace(/^\/home\/[^/]+(?=\/|$)/i, '~')
    .replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/i, '~');
}

function deriveSensitivePathPrefixes(rawPath: string): string[] {
  const trimmed = rawPath.trim().replace(/[\\/]+$/, '');
  if (trimmed.length < 2) {
    return [];
  }

  const results = new Set<string>([trimmed]);
  const isWindows = /^[A-Za-z]:\\/.test(trimmed);
  const sep = isWindows ? '\\' : '/';

  const homeMatch = /^(?:\/Users\/[^/]+|\/home\/[^/]+|[A-Za-z]:\\Users\\[^\\]+)/i.exec(trimmed);
  if (homeMatch?.[0]) {
    results.add(homeMatch[0]);
  }

  // Derive ancestor directories (e.g. runtimes/<id> -> runtimes -> dataDir -> userData)
  // while keeping at least 2 path segments so broad roots ("/", "/Users", "C:\Users") are never added.
  const parts = trimmed.split(sep).filter((segment) => segment.length > 0);
  const minParts = isWindows ? 3 : 2;
  let currentParts = parts;
  for (let up = 0; up < 3 && currentParts.length > minParts; up += 1) {
    currentParts = currentParts.slice(0, -1);
    const candidate = isWindows ? currentParts.join(sep) : `${sep}${currentParts.join(sep)}`;
    if (candidate.length >= 2 && !/^(\/Users|\/home|[A-Za-z]:\\Users)$/i.test(candidate)) {
      results.add(candidate);
    }
  }

  return Array.from(results);
}

export function sanitizeDiagnosticText(
  raw: string | null,
  sensitiveSubstrings: readonly string[],
): string | null {
  if (!raw) return null;
  let cleaned = raw
    .replace(/([?&](?:token|auth|password|secret|key|credential)=)[^&\s]+/gi, '$1[REDACTED]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s@]+@/gi, '$1[REDACTED]@')
    .replace(BEARER_TOKEN_REGEX, '$1[REDACTED]');

  const sortedSubstrings = Array.from(
    new Set(sensitiveSubstrings.filter((sub) => sub && sub.length >= 2)),
  ).sort((a, b) => b.length - a.length);

  // Scrub whitespace-containing host paths first (with contiguous non-whitespace file tail)
  // so spaces such as "Application Support" do not truncate generic home-path scrubbing.
  for (const sub of sortedSubstrings) {
    if (/\s/.test(sub)) {
      const pattern = new RegExp(`${escapeRegExp(sub)}(?:[\\\\/][^\\s'",;)}\\]]*)*`, 'g');
      cleaned = cleaned.replace(pattern, '[REDACTED_HOST_PATH]');
    }
  }

  // Scrub generic host home paths (/Users/..., /home/..., C:\Users\...) before shorter home
  // prefixes can strip only "/Users/<name>" and leave sensitive suffixes like "/Library/.../.vault.key".
  cleaned = cleaned.replace(GENERIC_HOST_HOME_PATH_REGEX, '[REDACTED_HOST_PATH]');

  // Finally scrub remaining exact sensitive substrings longest-first.
  for (const sub of sortedSubstrings) {
    cleaned = cleaned.split(sub).join('[REDACTED]');
  }
  return cleaned;
}

export interface RedactedDiagnosticSnapshot {
  schemaVersion: 1;
  exportedAt: string;
  redactionPolicy: {
    secretsRedacted: true;
    credentialsStripped: true;
    mountsJailedOnly: true;
  };
  profile: {
    id: string;
    name: string;
    group: string;
    tags: string[];
    runtimeMode: Profile['runtimeMode'];
    status: Profile['status'];
    lastError: string | null;
  };
  proxyAndGeo: {
    proxyMode: Profile['proxy']['mode'];
    proxyBound: boolean;
    dedicatedMixedPort: number;
    dedicatedDnsPort: number;
    expectedCountryCode: string | null;
    timezoneMode: Profile['geo']['timezoneMode'];
    localeMode: Profile['geo']['localeMode'];
    resolvedExitIp: string | null;
    resolvedCountryCode: string | null;
    resolvedCity: string | null;
    resolvedAsn: string | null;
    resolvedTimezone: string | null;
    resolvedLocale: string;
    resolvedBrowserLang: string;
    lastVerifiedAt: string | null;
    egressVerified: boolean;
  };
  fingerprintSummary: {
    hostname: string;
    macAddress: string;
    display: {
      screenWidth: number;
      screenHeight: number;
      windowWidth: number;
      windowHeight: number;
      pixelRatio: number;
    };
    hardware: {
      smbiosVendor: string;
      smbiosProductModel: string;
      audioVendor: string;
      audioModel: string;
      audioSinkName: string;
    };
    browserPolicy: {
      webgl: Profile['fingerprint']['browserPolicy']['webgl'];
      canvas: Profile['fingerprint']['browserPolicy']['canvas'];
      graphicsBackend: Profile['fingerprint']['browserPolicy']['graphicsBackend'];
    };
  };
  jailedMounts: Array<{
    guestPath: string;
    guestAlias: string;
    readOnly: boolean;
  }>;
  runtime: {
    status: RuntimeInstanceInfo['status'];
    runtimeMode: RuntimeInstanceInfo['runtimeMode'];
    activeSurfaces: RuntimeInstanceInfo['activeSurfaces'];
    tunnelConnected: boolean;
    codeSessionActive: boolean;
    vncEndpointConfigured: boolean;
    vncWsEndpointConfigured: boolean;
    startedAt: string | null;
    appliedEnvSummary: {
      TZ: string | null;
      LANG: string | null;
      LC_ALL: string | null;
      keyCount: number;
    };
  } | null;
  isolatedWindow: {
    windowId: number;
    partition: string;
    appliedTz: string;
    appliedLocale: string;
    appliedAcceptLanguage: string;
    proxyPort: number;
    screenWidth: number;
    screenHeight: number;
    cdpOverridesApplied: boolean;
    openedAt: string;
    currentUrlOrigin: string | null;
  } | null;
  securityChecks: Array<{
    id: string;
    label: string;
    passed: boolean;
  }>;
}

/**
 * Builds an allowlist-only operational diagnostic JSON snapshot of the active profile.
 * Strictly strips all secrets, `vncWsToken`/`vncAuthToken`, raw `hostPath`s, and `bundleDir` host paths.
 */
export function buildRedactedDiagnosticSnapshot(
  profile: Profile,
  runtimeInfo: RuntimeInstanceInfo | null,
  isolatedWindowInfo: IsolatedWindowInfo | null,
  diagnostics: ProfileDiagnosticsReport | null,
): RedactedDiagnosticSnapshot {
  const sensitiveTokens: string[] = [];
  for (const m of profile.authorizedMounts) {
    if (m.hostPath) {
      sensitiveTokens.push(...deriveSensitivePathPrefixes(m.hostPath));
    }
  }
  if (runtimeInfo?.vncWsToken) {
    sensitiveTokens.push(runtimeInfo.vncWsToken);
  }
  if (runtimeInfo?.vncAuthPassword) {
    sensitiveTokens.push(runtimeInfo.vncAuthPassword);
  }
  if (runtimeInfo?.bundleDir) {
    sensitiveTokens.push(...deriveSensitivePathPrefixes(runtimeInfo.bundleDir));
  }

  const countryMismatch = Boolean(
    profile.proxy.expectedCountryCode &&
      profile.geo.resolvedCountryCode &&
      profile.geo.resolvedCountryCode.trim().toUpperCase() !==
        profile.proxy.expectedCountryCode.trim().toUpperCase(),
  );

  return {
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    redactionPolicy: {
      secretsRedacted: true,
      credentialsStripped: true,
      mountsJailedOnly: true,
    },
    profile: {
      id: profile.id,
      name: profile.name,
      group: profile.group,
      tags: [...profile.tags],
      runtimeMode: profile.runtimeMode,
      status: profile.status,
      lastError: sanitizeDiagnosticText(profile.lastError, sensitiveTokens),
    },
    proxyAndGeo: {
      proxyMode: profile.proxy.mode,
      proxyBound: Boolean(profile.proxy.targetId),
      dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
      dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
      expectedCountryCode: profile.proxy.expectedCountryCode,
      timezoneMode: profile.geo.timezoneMode,
      localeMode: profile.geo.localeMode,
      resolvedExitIp: profile.geo.resolvedExitIp,
      resolvedCountryCode: profile.geo.resolvedCountryCode,
      resolvedCity: profile.geo.resolvedCity,
      resolvedAsn: profile.geo.resolvedAsn,
      resolvedTimezone: profile.geo.resolvedTimezone,
      resolvedLocale: profile.geo.resolvedLocale,
      resolvedBrowserLang: profile.geo.resolvedBrowserLang,
      lastVerifiedAt: profile.geo.lastVerifiedAt,
      egressVerified: Boolean(
        profile.proxy.targetId &&
          profile.geo.resolvedExitIp &&
          profile.geo.resolvedTimezone &&
          !countryMismatch,
      ),
    },
    fingerprintSummary: {
      hostname: profile.fingerprint.hostname,
      macAddress: profile.fingerprint.macAddress,
      display: {
        screenWidth: profile.fingerprint.display.screenWidth,
        screenHeight: profile.fingerprint.display.screenHeight,
        windowWidth: profile.fingerprint.display.windowWidth,
        windowHeight: profile.fingerprint.display.windowHeight,
        pixelRatio: profile.fingerprint.display.pixelRatio,
      },
      hardware: {
        smbiosVendor: profile.fingerprint.smbios.vendor,
        smbiosProductModel: profile.fingerprint.smbios.productModel,
        audioVendor: profile.fingerprint.audioDevice.vendor,
        audioModel: profile.fingerprint.audioDevice.model,
        audioSinkName: profile.fingerprint.audioDevice.sinkName,
      },
      browserPolicy: {
        webgl: profile.fingerprint.browserPolicy.webgl,
        canvas: profile.fingerprint.browserPolicy.canvas,
        graphicsBackend: profile.fingerprint.browserPolicy.graphicsBackend,
      },
    },
    jailedMounts: profile.authorizedMounts.map((m) => ({
      guestPath: `/workspace/projects/${m.guestAlias}`,
      guestAlias: m.guestAlias,
      readOnly: m.readOnly,
    })),
    runtime: runtimeInfo
      ? {
          status: runtimeInfo.status,
          runtimeMode: runtimeInfo.runtimeMode,
          activeSurfaces: [...runtimeInfo.activeSurfaces],
          tunnelConnected: runtimeInfo.tunnelConnected,
          codeSessionActive: Boolean(runtimeInfo.codeSessionId),
          vncEndpointConfigured: Boolean(runtimeInfo.vncEndpoint),
          vncWsEndpointConfigured: Boolean(runtimeInfo.vncWsEndpoint),
          startedAt: runtimeInfo.startedAt,
          appliedEnvSummary: {
            TZ: runtimeInfo.appliedEnv.TZ ?? null,
            LANG: runtimeInfo.appliedEnv.LANG ?? null,
            LC_ALL: runtimeInfo.appliedEnv.LC_ALL ?? null,
            keyCount: Object.keys(runtimeInfo.appliedEnv).length,
          },
        }
      : null,
    isolatedWindow: isolatedWindowInfo
      ? {
          windowId: isolatedWindowInfo.windowId,
          partition: isolatedWindowInfo.partition,
          appliedTz: isolatedWindowInfo.appliedTz,
          appliedLocale: isolatedWindowInfo.appliedLocale,
          appliedAcceptLanguage: isolatedWindowInfo.appliedAcceptLanguage,
          proxyPort: isolatedWindowInfo.proxyPort,
          screenWidth: isolatedWindowInfo.screenWidth,
          screenHeight: isolatedWindowInfo.screenHeight,
          cdpOverridesApplied: isolatedWindowInfo.cdpOverridesApplied,
          openedAt: isolatedWindowInfo.openedAt,
          currentUrlOrigin: sanitizeUrlOriginOnly(isolatedWindowInfo.currentUrl),
        }
      : null,
    securityChecks: diagnostics
      ? diagnostics.securityChecks.map((chk) => ({
          id: chk.id,
          label: chk.label,
          passed: chk.passed,
        }))
      : [],
  };
}

interface IsolatedWindowControlBarProps {
  profile: Profile;
  windowInfo: IsolatedWindowInfo | null;
  busy: boolean;
  isBusy?: boolean;
  error: string | null;
  onOpen: (target: IsolatedWindowTarget) => void;
  onClose: () => void;
}

function IsolatedWindowControlBar({
  profile,
  windowInfo,
  busy,
  isBusy = false,
  error,
  onOpen,
  onClose,
}: IsolatedWindowControlBarProps) {
  const { isEn, t } = useUiLanguage();
  const controlsDisabled = busy || isBusy;
  return (
    <div className="isolated-window-bar" aria-label="Isolated Anti-Detect Window Controls">
      <div className="card__header">
        <div className="badge-row">
          <AppWindow size={15} aria-hidden="true" />
          <strong className="card__title">
            {isEn ? (
              'Isolated Anti-Detect Window'
            ) : (
              <>
                独立反关联隔离窗口<span className="sr-only"> (Isolated Anti-Detect Window)</span>
              </>
            )}
          </strong>
          {windowInfo ? (
            <span className="badge badge--ok">
              {t(`● 窗口已打开 (#${windowInfo.windowId})`, `● Window Open (#${windowInfo.windowId})`)}
            </span>
          ) : (
            <span className="badge">{t('待命', 'Standby')}</span>
          )}
        </div>
        <span className="badge mono">
          {t(
            `代理: 127.0.0.1:${profile.proxy.dedicatedMixedPort}`,
            `Proxy: 127.0.0.1:${profile.proxy.dedicatedMixedPort}`,
          )}
        </span>
      </div>

      <div className="toolbar-group">
        <button
          type="button"
          className="btn btn--sm btn--primary"
          disabled={controlsDisabled}
          onClick={() => onOpen('claude-web')}
        >
          <AppWindow size={13} aria-hidden="true" />
          {t('打开 Claude.ai 独立隔离窗口', 'Open Claude.ai Window')}
        </button>
        <button
          type="button"
          className="btn btn--sm"
          disabled={controlsDisabled}
          onClick={() => onOpen('ip-check')}
        >
          <Globe size={13} aria-hidden="true" />
          {isEn ? (
            'Verify Exit IP'
          ) : (
            <>
              出口 IP 核验<span className="sr-only"> (ip.sb)</span>
            </>
          )}
        </button>
        <button
          type="button"
          className="btn btn--sm"
          disabled={controlsDisabled}
          onClick={() => onOpen('self-test')}
        >
          <ShieldCheck size={13} aria-hidden="true" />
          {isEn ? (
            'Fingerprint Self-Test'
          ) : (
            <>
              离线指纹自检页<span className="sr-only"> / TZ / WebRTC 自检页</span>
            </>
          )}
        </button>
        <button
          type="button"
          className="btn btn--sm btn--danger"
          disabled={controlsDisabled || !windowInfo}
          onClick={onClose}
        >
          <XCircle size={13} aria-hidden="true" />
          {t('关闭独立窗口', 'Close Window')}
        </button>
      </div>

      {error ? (
        <div role="alert" className="alert alert--error">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>{error}</span>
        </div>
      ) : null}

      {windowInfo ? (
        <div
          className="telemetry-strip"
          role="status"
          aria-label="Isolated Window Live Telemetry"
        >
          <span className="badge badge--cyan mono">
            {t(`分区: ${windowInfo.partition}`, `Partition: ${windowInfo.partition}`)}
            {!isEn ? <span className="sr-only"> (Partition: {windowInfo.partition})</span> : null}
          </span>
          <span className="badge badge--ok mono">
            {t(`时区: ${windowInfo.appliedTz}`, `TZ: ${windowInfo.appliedTz}`)}
            {!isEn ? <span className="sr-only"> (TZ: {windowInfo.appliedTz})</span> : null}
          </span>
          <span className="badge badge--cyan mono">
            {t(`语言: ${windowInfo.appliedLocale}`, `Locale: ${windowInfo.appliedLocale}`)}
            {!isEn ? <span className="sr-only"> (Locale: {windowInfo.appliedLocale})</span> : null}
          </span>
          <span className={windowInfo.cdpOverridesApplied ? 'badge badge--ok' : 'badge badge--warn'}>
            {windowInfo.cdpOverridesApplied
              ? t('CDP 覆盖: 已激活', 'CDP Overrides: Active')
              : t('CDP 覆盖: 未激活', 'CDP Overrides: Inactive')}
            {!isEn ? (
              <span className="sr-only">
                {' '}
                (CDP Overrides: {windowInfo.cdpOverridesApplied ? 'Active' : 'Inactive'})
              </span>
            ) : null}
          </span>
          <span className="badge mono">
            {t(`代理端口: :${windowInfo.proxyPort}`, `Proxy Port: :${windowInfo.proxyPort}`)}
            {!isEn ? <span className="sr-only"> (Proxy Port: :{windowInfo.proxyPort})</span> : null}
          </span>
          <span className="badge mono">
            {t(
              `视口: ${windowInfo.screenWidth}×${windowInfo.screenHeight}`,
              `Viewport: ${windowInfo.screenWidth}×${windowInfo.screenHeight}`,
            )}
            {!isEn ? (
              <span className="sr-only">
                {' '}
                (Viewport: {windowInfo.screenWidth}×{windowInfo.screenHeight})
              </span>
            ) : null}
          </span>
          <span className="badge mono" title={windowInfo.currentUrl}>
            URL: {windowInfo.currentUrl.slice(0, 44)}
            {windowInfo.currentUrl.length > 44 ? '…' : ''}
          </span>
        </div>
      ) : null}
    </div>
  );
}

export function ActiveWorkbenchView({
  profiles,
  selectedProfileId,
  busyProfileIds,
  api,
  onSelectProfileId,
  onLaunchProfile,
  onStopProfile,
  onStateChanged,
}: ActiveWorkbenchViewProps) {
  const { isEn, t } = useUiLanguage();
  const runningProfiles = profiles.filter((p) => p.status === 'running');
  const activeProfile =
    profiles.find((p) => p.id === selectedProfileId) ??
    runningProfiles[0] ??
    profiles[0] ??
    null;

  const [activeSurface, setActiveSurface] = useState<WorkbenchSurface>('claude-desktop');
  const [runtimeInfo, setRuntimeInfo] = useState<RuntimeInstanceInfo | null>(null);
  const [diagnostics, setDiagnostics] = useState<ProfileDiagnosticsReport | null>(null);
  const [loadingDiag, setLoadingDiag] = useState(false);
  const [diagCopyFeedback, setDiagCopyFeedback] = useState('');
  const [diagCopied, setDiagCopied] = useState(false);
  const [copiedLaunchCmd, setCopiedLaunchCmd] = useState(false);
  const [openingTerminalProfileId, setOpeningTerminalProfileId] = useState<string | null>(null);
  const [terminalFeedback, setTerminalFeedback] = useState<{
    profileId: string;
    tone: 'ok' | 'error';
    message: string;
    launcherPath: string | null;
  } | null>(null);
  const [headerTranslatorOpen, setHeaderTranslatorOpen] = useState(false);
  const [authBrowserTranslatorOpen, setAuthBrowserTranslatorOpen] = useState(true);

  // Isolated Anti-Detect Window state (scoped per profile ID so switching profiles never leaks state or freezes controls)
  const [isolatedWindowInfo, setIsolatedWindowInfo] = useState<IsolatedWindowInfo | null>(null);
  const [busyWindowProfileIds, setBusyWindowProfileIds] = useState<Set<string>>(() => new Set());
  const [windowError, setWindowError] = useState<{ profileId: string; message: string } | null>(
    null,
  );

  // Jailed Project File Explorer state
  const [selectedMountAlias, setSelectedMountAlias] = useState<string | null>(null);
  const [explorerRelPath, setExplorerRelPath] = useState('');
  const [explorerFilterQuery, setExplorerFilterQuery] = useState('');
  const [dirEntries, setDirEntries] = useState<JailedMountDirEntry[]>([]);
  const [loadingDir, setLoadingDir] = useState(false);
  const [filePreview, setFilePreview] = useState<JailedMountFilePreview | null>(null);
  const [loadingFile, setLoadingFile] = useState(false);
  const [explorerError, setExplorerError] = useState<string | null>(null);
  const [copiedGuestPath, setCopiedGuestPath] = useState(false);
  const [copiedFileContent, setCopiedFileContent] = useState(false);

  const baseTabId = useId();
  const profileTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const surfaceTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const telemetryReqSeqRef = useRef(0);
  const dirReqSeqRef = useRef(0);
  const fileReqSeqRef = useRef(0);
  const busyWindowProfileIdsRef = useRef<Set<string>>(new Set());
  const openingTerminalIdsRef = useRef<Set<string>>(new Set());
  const prevProfileIdRef = useRef<string | null>(activeProfile?.id ?? null);
  const activeProfileIdRef = useRef<string | null>(activeProfile?.id ?? null);
  const diagCopyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const cmdCopyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const guestPathCopyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const fileContentCopyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastDiagAnnounceRef = useRef('');

  activeProfileIdRef.current = activeProfile?.id ?? null;

  const clearDiagCopyTimer = () => {
    if (diagCopyTimerRef.current !== null) {
      globalThis.clearTimeout(diagCopyTimerRef.current);
      diagCopyTimerRef.current = null;
    }
  };

  const clearCmdCopyTimer = () => {
    if (cmdCopyTimerRef.current !== null) {
      globalThis.clearTimeout(cmdCopyTimerRef.current);
      cmdCopyTimerRef.current = null;
    }
  };

  const clearGuestPathCopyTimer = () => {
    if (guestPathCopyTimerRef.current !== null) {
      globalThis.clearTimeout(guestPathCopyTimerRef.current);
      guestPathCopyTimerRef.current = null;
    }
  };

  const clearFileContentCopyTimer = () => {
    if (fileContentCopyTimerRef.current !== null) {
      globalThis.clearTimeout(fileContentCopyTimerRef.current);
      fileContentCopyTimerRef.current = null;
    }
  };

  const announceDiagCopyFeedback = (message: string, ok: boolean) => {
    clearDiagCopyTimer();
    let nextMessage = message;
    if (nextMessage === lastDiagAnnounceRef.current) {
      nextMessage += '\u00A0';
    }
    lastDiagAnnounceRef.current = nextMessage;
    setDiagCopied(ok);
    setDiagCopyFeedback(nextMessage);
    diagCopyTimerRef.current = globalThis.setTimeout(() => {
      diagCopyTimerRef.current = null;
      setDiagCopied(false);
      setDiagCopyFeedback('');
    }, 3000);
  };

  const setProfileWindowBusy = (profileId: string, busy: boolean) => {
    if (busy) {
      busyWindowProfileIdsRef.current.add(profileId);
    } else {
      busyWindowProfileIdsRef.current.delete(profileId);
    }
    setBusyWindowProfileIds((prev) => {
      const next = new Set(prev);
      if (busy) next.add(profileId);
      else next.delete(profileId);
      return next;
    });
  };

  useEffect(() => {
    return () => {
      telemetryReqSeqRef.current += 1;
      dirReqSeqRef.current += 1;
      fileReqSeqRef.current += 1;
      activeProfileIdRef.current = null;
      clearDiagCopyTimer();
      clearCmdCopyTimer();
      clearGuestPathCopyTimer();
      clearFileContentCopyTimer();
    };
  }, []);

  const refreshTelemetry = async (profileId: string) => {
    const reqId = ++telemetryReqSeqRef.current;
    setLoadingDiag(true);
    try {
      const [rt, diag, openWindows] = await Promise.all([
        api.getRuntimeStatus(profileId),
        api.getProfileDiagnostics(profileId),
        api.listIsolatedWindows ? api.listIsolatedWindows() : Promise.resolve([]),
      ]);
      if (reqId !== telemetryReqSeqRef.current || activeProfileIdRef.current !== profileId) {
        return;
      }
      setRuntimeInfo(rt && rt.profileId === profileId ? rt : null);
      setDiagnostics(diag && diag.profile.id === profileId ? diag : null);
      setIsolatedWindowInfo(openWindows.find((w) => w.profileId === profileId) ?? null);
    } catch {
      // Handled gracefully if profile was deleted concurrently
    } finally {
      if (reqId === telemetryReqSeqRef.current) {
        setLoadingDiag(false);
      }
    }
  };

  useEffect(() => {
    const nextProfileId = activeProfile?.id ?? null;
    const profileChanged = prevProfileIdRef.current !== nextProfileId;
    prevProfileIdRef.current = nextProfileId;

    dirReqSeqRef.current += 1;
    fileReqSeqRef.current += 1;
    setSelectedMountAlias(null);
    setExplorerRelPath('');
    setExplorerFilterQuery('');
    setDirEntries([]);
    setLoadingDir(false);
    setFilePreview(null);
    setLoadingFile(false);
    setExplorerError(null);
    clearGuestPathCopyTimer();
    clearFileContentCopyTimer();
    setCopiedGuestPath(false);
    setCopiedFileContent(false);

    if (profileChanged || !activeProfile) {
      telemetryReqSeqRef.current += 1;
      setRuntimeInfo(null);
      setDiagnostics(null);
      setIsolatedWindowInfo(null);
      setWindowError(null);
      setTerminalFeedback(null);
      clearDiagCopyTimer();
      clearCmdCopyTimer();
      setDiagCopied(false);
      setCopiedLaunchCmd(false);
      setDiagCopyFeedback('');
    }

    if (!activeProfile) {
      setLoadingDiag(false);
      return;
    }
    void refreshTelemetry(activeProfile.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeProfile?.id, activeProfile?.status]);

  useEffect(() => {
    const subscribe = (
      api as { onStateChanged?: (listener: () => void) => (() => void) | void }
    ).onStateChanged;
    if (typeof subscribe !== 'function') {
      return;
    }
    let unmounted = false;
    let scheduled = false;
    const unsubscribe = subscribe(() => {
      if (unmounted || scheduled) return;
      scheduled = true;
      queueMicrotask(() => {
        scheduled = false;
        if (unmounted) return;
        const currentId = activeProfileIdRef.current;
        if (currentId) {
          void refreshTelemetry(currentId);
        }
      });
    });
    return () => {
      unmounted = true;
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  const handleOpenIsolatedWindow = async (target: IsolatedWindowTarget) => {
    if (!activeProfile) return;
    const targetProfileId = activeProfile.id;
    if (!api.openIsolatedWindow) {
      setWindowError({
        profileId: targetProfileId,
        message: 'Current Electron bridge does not expose openIsolatedWindow.',
      });
      return;
    }
    if (busyWindowProfileIdsRef.current.has(targetProfileId) || busyProfileIds?.has(targetProfileId)) {
      return;
    }
    setProfileWindowBusy(targetProfileId, true);
    setWindowError((prev) => (prev?.profileId === targetProfileId ? null : prev));
    try {
      const info = await api.openIsolatedWindow({
        profileId: targetProfileId,
        target,
      });
      if (activeProfileIdRef.current === targetProfileId) {
        setIsolatedWindowInfo(info.profileId === targetProfileId ? info : null);
      }
      await Promise.all([
        onStateChanged ? Promise.resolve(onStateChanged()) : Promise.resolve(),
        activeProfileIdRef.current === targetProfileId
          ? refreshTelemetry(targetProfileId)
          : Promise.resolve(),
      ]);
    } catch (err) {
      if (activeProfileIdRef.current === targetProfileId) {
        setWindowError({
          profileId: targetProfileId,
          message: err instanceof Error ? err.message : String(err),
        });
      }
      void Promise.resolve(onStateChanged?.()).catch(() => undefined);
      if (activeProfileIdRef.current === targetProfileId) {
        void refreshTelemetry(targetProfileId);
      }
    } finally {
      setProfileWindowBusy(targetProfileId, false);
    }
  };

  const handleCloseIsolatedWindow = async () => {
    if (!activeProfile || !api.closeIsolatedWindow) return;
    const targetProfileId = activeProfile.id;
    if (busyWindowProfileIdsRef.current.has(targetProfileId) || busyProfileIds?.has(targetProfileId)) {
      return;
    }
    setProfileWindowBusy(targetProfileId, true);
    setWindowError((prev) => (prev?.profileId === targetProfileId ? null : prev));
    try {
      await api.closeIsolatedWindow(targetProfileId);
      if (activeProfileIdRef.current === targetProfileId) {
        setIsolatedWindowInfo(null);
      }
      await Promise.all([
        onStateChanged ? Promise.resolve(onStateChanged()) : Promise.resolve(),
        activeProfileIdRef.current === targetProfileId
          ? refreshTelemetry(targetProfileId)
          : Promise.resolve(),
      ]);
    } catch (err) {
      if (activeProfileIdRef.current === targetProfileId) {
        setWindowError({
          profileId: targetProfileId,
          message: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setProfileWindowBusy(targetProfileId, false);
    }
  };

  const handleOpenVncPopout = async (profileId: string): Promise<void> => {
    setWindowError((prev) => (prev?.profileId === profileId ? null : prev));
    try {
      await api.openVncPopoutWindow(profileId);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      if (activeProfileIdRef.current === profileId) {
        setWindowError({
          profileId,
          message: t(
            `打开 VNC 独立窗口失败：${detail}`,
            `Failed to open VNC pop-out window: ${detail}`,
          ),
        });
      }
      throw err;
    }
  };

  const loadJailedDirectory = async (guestAlias: string, relativePath: string) => {
    if (!activeProfile) return;
    if (!api.listJailedMountDir) {
      setExplorerError('Current Electron bridge does not expose listJailedMountDir.');
      return;
    }
    const reqId = ++dirReqSeqRef.current;
    fileReqSeqRef.current += 1;
    const targetProfileId = activeProfile.id;
    if (selectedMountAlias !== guestAlias) {
      setExplorerFilterQuery('');
    }
    setSelectedMountAlias(guestAlias);
    setExplorerRelPath(relativePath);
    setLoadingDir(true);
    setLoadingFile(false);
    setExplorerError(null);
    setFilePreview(null);
    clearGuestPathCopyTimer();
    clearFileContentCopyTimer();
    setCopiedGuestPath(false);
    setCopiedFileContent(false);
    try {
      const entries = await api.listJailedMountDir({
        profileId: targetProfileId,
        guestAlias,
        relativePath,
      });
      if (reqId !== dirReqSeqRef.current || activeProfileIdRef.current !== targetProfileId) {
        return;
      }
      setDirEntries(entries);
    } catch (err) {
      if (reqId === dirReqSeqRef.current && activeProfileIdRef.current === targetProfileId) {
        setExplorerError(err instanceof Error ? err.message : String(err));
        setDirEntries([]);
      }
    } finally {
      if (reqId === dirReqSeqRef.current && activeProfileIdRef.current === targetProfileId) {
        setLoadingDir(false);
      }
    }
  };

  const handleOpenJailedFile = async (entry: JailedMountDirEntry) => {
    if (!activeProfile || !selectedMountAlias) return;
    if (!api.readJailedMountFile) {
      setExplorerError('Current Electron bridge does not expose readJailedMountFile.');
      return;
    }
    const relativePath = explorerRelPath ? `${explorerRelPath}/${entry.name}` : entry.name;
    const reqId = ++fileReqSeqRef.current;
    const targetProfileId = activeProfile.id;
    setLoadingFile(true);
    setExplorerError(null);
    clearFileContentCopyTimer();
    setCopiedFileContent(false);
    try {
      const preview = await api.readJailedMountFile({
        profileId: targetProfileId,
        guestAlias: selectedMountAlias,
        relativePath,
      });
      if (reqId !== fileReqSeqRef.current || activeProfileIdRef.current !== targetProfileId) {
        return;
      }
      setFilePreview(preview);
    } catch (err) {
      if (reqId === fileReqSeqRef.current && activeProfileIdRef.current === targetProfileId) {
        setExplorerError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (reqId === fileReqSeqRef.current && activeProfileIdRef.current === targetProfileId) {
        setLoadingFile(false);
      }
    }
  };

  const handleActivateSurface = async (surface: WorkbenchSurface) => {
    setActiveSurface(surface);
    if (activeProfile && activeProfile.status === 'running') {
      const targetProfileId = activeProfile.id;
      try {
        const updatedRt = await api.openWorkbenchSurface(targetProfileId, surface);
        if (activeProfileIdRef.current === targetProfileId) {
          setRuntimeInfo(updatedRt);
        }
      } catch {
        // Non-fatal
      }
    }
  };

  // Selection-follows-focus roving keyboard handler per Modern Web Guidance
  const handleProfileTabsKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (runningProfiles.length === 0) return;
    const currentIdx = Math.max(
      0,
      runningProfiles.findIndex((p) => p.id === activeProfile?.id),
    );
    let nextIdx = currentIdx;
    if (e.key === 'ArrowRight') {
      nextIdx = (currentIdx + 1) % runningProfiles.length;
    } else if (e.key === 'ArrowLeft') {
      nextIdx = (currentIdx - 1 + runningProfiles.length) % runningProfiles.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = runningProfiles.length - 1;
    } else {
      return;
    }
    e.preventDefault();
    const target = runningProfiles[nextIdx];
    if (target) {
      onSelectProfileId(target.id);
      profileTabRefs.current[nextIdx]?.focus();
    }
  };

  const handleSurfaceTabsKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const currentIdx = Math.max(
      0,
      SURFACE_TABS.findIndex((t) => t.id === activeSurface),
    );
    let nextIdx = currentIdx;
    if (e.key === 'ArrowRight') {
      nextIdx = (currentIdx + 1) % SURFACE_TABS.length;
    } else if (e.key === 'ArrowLeft') {
      nextIdx = (currentIdx - 1 + SURFACE_TABS.length) % SURFACE_TABS.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = SURFACE_TABS.length - 1;
    } else {
      return;
    }
    e.preventDefault();
    const nextTab = SURFACE_TABS[nextIdx];
    if (nextTab) {
      void handleActivateSurface(nextTab.id);
      surfaceTabRefs.current[nextIdx]?.focus();
    }
  };

  if (runningProfiles.length === 0 && !activeProfile) {
    return (
      <section aria-labelledby="wb-heading" className="cell-stack" style={{ gap: '1rem' }}>
        <header className="page-header">
          <div>
            <h1 id="wb-heading" className="page-title">
              {isEn ? (
                'Active Workbenches'
              ) : (
                <>
                  隔离工作台<span className="sr-only"> · Multi-Profile Isolated Workbenches</span>
                </>
              )}
            </h1>
            <p className="page-subtitle">
              {t(
                '并行运行多个完全隔离的 Claude Desktop、独立授权浏览器与终端会话',
                'Run multiple isolated Claude Desktop, Auth Browser, and CLI sessions in parallel',
              )}
            </p>
          </div>
        </header>
        <div role="status" className="empty-state">
          <div className="empty-state__icon" aria-hidden="true">
            <Monitor size={26} />
          </div>
          <h2 className="empty-state__title">
            {isEn ? (
              'No Running Workbenches'
            ) : (
              <>
                暂无运行中的隔离环境<span className="sr-only"> (0 Running Workbenches)</span>
              </>
            )}
          </h2>
          <p className="empty-state__desc">
            {t(
              '前往「环境管理」启动任一环境，通过出口 IP 与时区安全预检后即可进入隔离工作台。',
              'Launch any profile from Profiles after egress IP & timezone verification to open its workbench.',
            )}
          </p>
        </div>
      </section>
    );
  }

  const breadcrumbSegments = explorerRelPath ? explorerRelPath.split('/').filter(Boolean) : [];
  const isActiveBusy = activeProfile ? Boolean(busyProfileIds?.has(activeProfile.id)) : false;
  const activeRuntimeInfo =
    activeProfile && runtimeInfo && runtimeInfo.profileId === activeProfile.id ? runtimeInfo : null;
  const activeDiagnostics =
    activeProfile && diagnostics && diagnostics.profile.id === activeProfile.id
      ? diagnostics
      : null;
  const activeIsolatedWindowInfo =
    activeProfile && isolatedWindowInfo && isolatedWindowInfo.profileId === activeProfile.id
      ? isolatedWindowInfo
      : null;
  const activeWindowError =
    activeProfile && windowError && windowError.profileId === activeProfile.id
      ? windowError.message
      : null;
  const activeTerminalFeedback =
    activeProfile && terminalFeedback && terminalFeedback.profileId === activeProfile.id
      ? terminalFeedback
      : null;
  const isActiveWindowBusy = activeProfile
    ? busyWindowProfileIds.has(activeProfile.id)
    : false;
  const activeProfileIsRunning = Boolean(
    activeProfile && runningProfiles.some((p) => p.id === activeProfile.id),
  );
  const profilePanelId = `${baseTabId}-prof-panel`;

  const handleOpenHostTerminal = async () => {
    if (!activeProfile) return;
    const targetProfile = activeProfile;
    const targetProfileId = targetProfile.id;
    if (openingTerminalIdsRef.current.has(targetProfileId)) return;

    const sensitiveTokens: string[] = [];
    for (const m of targetProfile.authorizedMounts) {
      if (m.hostPath) {
        sensitiveTokens.push(...deriveSensitivePathPrefixes(m.hostPath));
      }
    }
    if (activeRuntimeInfo?.vncWsToken) {
      sensitiveTokens.push(activeRuntimeInfo.vncWsToken);
    }
    if (activeRuntimeInfo?.vncAuthPassword) {
      sensitiveTokens.push(activeRuntimeInfo.vncAuthPassword);
    }
    if (activeRuntimeInfo?.bundleDir) {
      sensitiveTokens.push(...deriveSensitivePathPrefixes(activeRuntimeInfo.bundleDir));
    }

    if (typeof api.openHostTerminal !== 'function') {
      setTerminalFeedback({
        profileId: targetProfileId,
        tone: 'error',
        message: 'Current Electron bridge does not expose openHostTerminal.',
        launcherPath: null,
      });
      return;
    }

    openingTerminalIdsRef.current.add(targetProfileId);
    setOpeningTerminalProfileId(targetProfileId);
    setTerminalFeedback((prev) => (prev?.profileId === targetProfileId ? null : prev));
    try {
      const res = await api.openHostTerminal(targetProfileId);
      if (activeProfileIdRef.current === targetProfileId) {
        setTerminalFeedback({
          profileId: targetProfileId,
          tone: 'ok',
          message: t(
            '已在宿主机终端启动净室 Claude Code 会话',
            'Launched clean-room Claude Code session in host terminal',
          ),
          launcherPath: res.launcherPath ? redactHostHomeForDisplay(res.launcherPath) : null,
        });
      }
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const sanitizedMsg =
        sanitizeDiagnosticText(rawMsg, sensitiveTokens) ??
        t('无法打开宿主机终端', 'Failed to open host terminal');
      if (activeProfileIdRef.current === targetProfileId) {
        setTerminalFeedback({
          profileId: targetProfileId,
          tone: 'error',
          message: sanitizedMsg,
          launcherPath: null,
        });
      }
    } finally {
      openingTerminalIdsRef.current.delete(targetProfileId);
      setOpeningTerminalProfileId((prev) => (prev === targetProfileId ? null : prev));
    }
  };

  const handleCopyGuestPath = async (guestPath: string) => {
    try {
      await copyConsoleTextToClipboard(guestPath);
      clearGuestPathCopyTimer();
      setCopiedGuestPath(true);
      guestPathCopyTimerRef.current = globalThis.setTimeout(() => {
        guestPathCopyTimerRef.current = null;
        setCopiedGuestPath(false);
      }, 2200);
    } catch (err) {
      setCopiedGuestPath(false);
      setExplorerError(
        err instanceof ClipboardUnavailableError
          ? t('剪贴板不可用，无法复制容器路径', 'Clipboard API unavailable; cannot copy guest path')
          : err instanceof Error
            ? err.message
            : String(err),
      );
    }
  };

  const handleCopyPreviewContent = async (content: string) => {
    try {
      await copyConsoleTextToClipboard(content);
      clearFileContentCopyTimer();
      setCopiedFileContent(true);
      fileContentCopyTimerRef.current = globalThis.setTimeout(() => {
        fileContentCopyTimerRef.current = null;
        setCopiedFileContent(false);
      }, 2200);
    } catch (err) {
      setCopiedFileContent(false);
      setExplorerError(
        err instanceof ClipboardUnavailableError
          ? t('剪贴板不可用，无法复制文件内容', 'Clipboard API unavailable; cannot copy file content')
          : err instanceof Error
            ? err.message
            : String(err),
      );
    }
  };

  const handleCopyRedactedDiagnostics = async () => {
    if (!activeProfile) return;
    const snapshot = buildRedactedDiagnosticSnapshot(
      activeProfile,
      activeRuntimeInfo,
      activeIsolatedWindowInfo,
      activeDiagnostics,
    );
    const json = JSON.stringify(snapshot, null, 2);
    try {
      await copyConsoleTextToClipboard(json);
      announceDiagCopyFeedback(
        t(
          '已复制脱敏诊断 JSON（已剥离密钥、VNC 凭据与宿主机路径）',
          'Copied redacted diagnostic JSON (secrets, VNC tokens, and host paths stripped)',
        ),
        true,
      );
    } catch (err) {
      if (err instanceof ClipboardUnavailableError) {
        announceDiagCopyFeedback(
          t(
            '剪贴板 API 不可用，无法复制脱敏诊断 JSON',
            'Clipboard API unavailable; cannot copy diagnostic JSON',
          ),
          false,
        );
        return;
      }
      announceDiagCopyFeedback(
        t(
          `复制脱敏诊断 JSON 失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to copy diagnostic JSON: ${err instanceof Error ? err.message : String(err)}`,
        ),
        false,
      );
    }
  };

  const handleCopyClaudeCodeCmd = async (cmd: string) => {
    try {
      await copyConsoleTextToClipboard(cmd);
      clearCmdCopyTimer();
      setCopiedLaunchCmd(true);
      cmdCopyTimerRef.current = globalThis.setTimeout(() => {
        cmdCopyTimerRef.current = null;
        setCopiedLaunchCmd(false);
      }, 2500);
    } catch (err) {
      setCopiedLaunchCmd(false);
      if (err instanceof ClipboardUnavailableError) {
        announceDiagCopyFeedback(
          t(
            '剪贴板 API 不可用，请手动复制启动命令',
            'Clipboard API unavailable; please copy launch command manually',
          ),
          false,
        );
        return;
      }
      announceDiagCopyFeedback(
        t(
          `复制启动命令失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to copy launch command: ${err instanceof Error ? err.message : String(err)}`,
        ),
        false,
      );
    }
  };

  const parentExplorerRelPath = breadcrumbSegments.slice(0, -1).join('/');
  const filteredDirEntries = explorerFilterQuery.trim()
    ? dirEntries.filter((entry) =>
        entry.name.toLowerCase().includes(explorerFilterQuery.trim().toLowerCase()),
      )
    : dirEntries;
  const activeExplorerGuestPath = selectedMountAlias
    ? (filePreview?.guestPath ??
      (explorerRelPath
        ? `/workspace/projects/${selectedMountAlias}/${explorerRelPath}`
        : `/workspace/projects/${selectedMountAlias}`))
    : '';
  const isTranslatorToggleActive =
    activeSurface === 'claude-code'
      ? true
      : activeSurface === 'auth-browser'
        ? authBrowserTranslatorOpen
        : headerTranslatorOpen;

  return (
    <section aria-labelledby="wb-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="wb-heading" className="page-title">
            {isEn ? (
              'Active Workbenches'
            ) : (
              <>
                隔离工作台<span className="sr-only"> · Active Multi-Profile Workbench</span>
              </>
            )}
          </h1>
          <p className="page-subtitle">
            {t(
              '每个标签页对应独立隔离实例，互不共享 Cookie、机器码与宿主机环境变量',
              'Each tab runs a fully isolated instance with separate cookies, hardware IDs, and sanitized env',
            )}
          </p>
        </div>
        {activeProfile ? (
          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn--sm"
              data-testid="workbench-translation-toggle-btn"
              aria-pressed={isTranslatorToggleActive}
              onClick={() => {
                if (activeSurface === 'claude-code') {
                  return;
                }
                if (activeSurface === 'auth-browser') {
                  setAuthBrowserTranslatorOpen((prev) => !prev);
                } else {
                  setHeaderTranslatorOpen((prev) => !prev);
                }
              }}
            >
              <Languages size={13} aria-hidden="true" />
              {isEn ? (
                'I/O Translator'
              ) : (
                <>
                  双向翻译助手<span className="sr-only"> (I/O Translator)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => void handleCopyRedactedDiagnostics()}
            >
              {diagCopied ? (
                <Check size={13} aria-hidden="true" />
              ) : (
                <Copy size={13} aria-hidden="true" />
              )}
              {t('复制脱敏诊断 JSON', 'Copy Redacted JSON')}
            </button>
            <span
              className="diag-copy-status field__hint"
              role="status"
              aria-live="polite"
              data-testid="workbench-diag-copy-status"
            >
              {diagCopyFeedback}
            </span>
            <button
              type="button"
              className="btn btn--sm"
              disabled={loadingDiag}
              onClick={() => void refreshTelemetry(activeProfile.id)}
            >
              <RefreshCw size={13} aria-hidden="true" />
              {isEn ? (
                'Refresh Telemetry'
              ) : (
                <>
                  刷新自检<span className="sr-only"> (Refresh Telemetry)</span>
                </>
              )}
            </button>
            {activeProfile.status === 'running' ? (
              <button
                type="button"
                className="btn btn--sm btn--danger"
                disabled={isActiveBusy}
                onClick={() => onStopProfile(activeProfile.id)}
              >
                <Square size={12} aria-hidden="true" />
                {isEn ? (
                  'Stop Runtime'
                ) : (
                  <>
                    停止实例<span className="sr-only"> (Stop Runtime)</span>
                  </>
                )}
              </button>
            ) : (
              <button
                type="button"
                className="btn btn--sm btn--success"
                disabled={isActiveBusy}
                onClick={() => onLaunchProfile(activeProfile.id)}
              >
                <Play size={12} aria-hidden="true" />
                {isEn ? (
                  'Launch Runtime'
                ) : (
                  <>
                    启动实例<span className="sr-only"> (Launch Runtime)</span>
                  </>
                )}
              </button>
            )}
          </div>
        ) : null}
      </header>

      {/* Top Running Profile Switcher Tablist */}
      {runningProfiles.length > 0 ? (
        <div
          role="tablist"
          aria-label="Running Isolated Profiles"
          className="tablist"
          onKeyDown={handleProfileTabsKeyDown}
        >
          {runningProfiles.map((prof, idx) => {
            const selected = prof.id === activeProfile?.id;
            return (
              <button
                key={prof.id}
                ref={(el) => {
                  profileTabRefs.current[idx] = el;
                }}
                type="button"
                role="tab"
                id={`${baseTabId}-prof-${prof.id}`}
                aria-controls={profilePanelId}
                aria-selected={selected}
                tabIndex={selected || (!activeProfileIsRunning && idx === 0) ? 0 : -1}
                onClick={() => onSelectProfileId(prof.id)}
              >
                <span
                  className="accent-dot"
                  style={{ backgroundColor: prof.accentColor }}
                />
                <span>{prof.name}</span>
                <span className="badge badge--ok mono">
                  {prof.geo.resolvedCountryCode ?? 'IP'} · :{prof.proxy.dedicatedMixedPort}
                </span>
              </button>
            );
          })}
        </div>
      ) : null}

      {activeProfile ? (
        <div
          id={activeProfileIsRunning ? profilePanelId : undefined}
          role={activeProfileIsRunning ? 'tabpanel' : undefined}
          aria-labelledby={
            activeProfileIsRunning ? `${baseTabId}-prof-${activeProfile.id}` : undefined
          }
        >
          {/* Header-toggled Translation Drawer when on non-auth-browser / non-claude-code surfaces */}
          {headerTranslatorOpen &&
          activeSurface !== 'auth-browser' &&
          activeSurface !== 'claude-code' ? (
            <div style={{ marginBlockEnd: '0.75rem' }}>
              <TranslationDrawer
                profileId={activeProfile.id}
                profileName={activeProfile.name}
                surface="isolated-web"
                api={api}
                allowSettingsModal={true}
              />
            </div>
          ) : null}

          {/* Workbench Surface Sub-Tabs */}
          <div
            role="tablist"
            aria-label="Workbench Isolated Surfaces"
            className="tablist"
            onKeyDown={handleSurfaceTabsKeyDown}
          >
            {SURFACE_TABS.map((surf, idx) => {
              const selected = activeSurface === surf.id;
              return (
                <button
                  key={surf.id}
                  ref={(el) => {
                    surfaceTabRefs.current[idx] = el;
                  }}
                  type="button"
                  role="tab"
                  id={`${baseTabId}-surf-${surf.id}`}
                  aria-controls={`${baseTabId}-surf-panel-${surf.id}`}
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => void handleActivateSurface(surf.id)}
                >
                  <span>{isEn ? surf.enLabel : surf.zh}</span>
                  {!isEn ? <span className="sr-only"> ({surf.en})</span> : null}
                </button>
              );
            })}
          </div>

          {/* Panel 1: Claude Desktop */}
          <div
            id={`${baseTabId}-surf-panel-claude-desktop`}
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-claude-desktop`}
            hidden={activeSurface !== 'claude-desktop'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    {t(
                      `Claude Desktop 隔离图形桌面 (${activeProfile.fingerprint.hostname})`,
                      `Claude Desktop Isolated GUI (${activeProfile.fingerprint.hostname})`,
                    )}
                  </h2>
                  <span className="field__hint">
                    {t(
                      `运行于独立普通账户 ${activeProfile.fingerprint.guestUsers.workspaceUser} (${activeProfile.fingerprint.guestUsers.workspaceHome})，与授权浏览器账户物理分离`,
                      `Runs under isolated guest account ${activeProfile.fingerprint.guestUsers.workspaceUser} (${activeProfile.fingerprint.guestUsers.workspaceHome}), separated from browser user`,
                    )}
                  </span>
                </div>
                <span className="badge badge--ok">
                  {activeRuntimeInfo?.vncWsEndpoint ??
                    activeRuntimeInfo?.vncEndpoint ??
                    t(
                      '隔离 Xvnc / Wayland 合成器就绪',
                      'Isolated Xvnc / Wayland Compositor Ready',
                    )}
                </span>
              </div>

              <IsolatedWindowControlBar
                profile={activeProfile}
                windowInfo={activeIsolatedWindowInfo}
                busy={isActiveWindowBusy}
                isBusy={isActiveBusy}
                error={activeWindowError}
                onOpen={(target) => void handleOpenIsolatedWindow(target)}
                onClose={() => void handleCloseIsolatedWindow()}
              />

              <div className="grid-4">
                <div className="kv-item">
                  <span className="kv-item__key">{t('虚拟显示器', 'Virtual Display')}</span>
                  <span className="kv-item__val">
                    {activeProfile.fingerprint.display.screenWidth}×
                    {activeProfile.fingerprint.display.screenHeight} @
                    {activeProfile.fingerprint.display.customConfigured
                      ? activeProfile.fingerprint.display.pixelRatio
                      : activeProfile.fingerprint.display.screenWidth >= 2000
                        ? 2
                        : activeProfile.fingerprint.display.pixelRatio}
                    x
                  </span>
                </div>
                <div className="kv-item">
                  <span className="kv-item__key">{t('出口 IP 与国家', 'Exit IP & Country')}</span>
                  <span className="kv-item__val">
                    {activeProfile.geo.resolvedExitIp ?? t('待核验', 'Pending')} (
                    {activeProfile.geo.resolvedCountryCode ?? '--'})
                  </span>
                </div>
                <div className="kv-item">
                  <span className="kv-item__key">{t('锁定时区 (TZ)', 'Locked Guest TZ')}</span>
                  <span className="kv-item__val">
                    {activeRuntimeInfo?.appliedEnv.TZ ??
                      activeProfile.geo.resolvedTimezone ??
                      t('未核验', 'Unverified')}
                  </span>
                </div>
                <div className="kv-item">
                  <span className="kv-item__key">
                    {t('锁定语言 (Locale)', 'Locked Guest Locale')}
                  </span>
                  <span className="kv-item__val">
                    {activeRuntimeInfo?.appliedEnv.LANG ?? activeProfile.geo.resolvedLocale}
                  </span>
                </div>
              </div>

              <VncCanvasViewer
                key={activeProfile.id}
                profileId={activeProfile.id}
                endpoint={activeRuntimeInfo?.vncEndpoint ?? null}
                wsEndpoint={activeRuntimeInfo?.vncWsEndpoint ?? null}
                wsToken={activeRuntimeInfo?.vncWsToken ?? null}
                autoVncPassword={activeRuntimeInfo?.vncAuthPassword ?? null}
                hostname={activeProfile.fingerprint.hostname}
                profileName={activeProfile.name}
                runtimeMode={activeProfile.runtimeMode}
                screenWidth={activeProfile.fingerprint.display.screenWidth}
                screenHeight={activeProfile.fingerprint.display.screenHeight}
                isRunning={activeProfile.status === 'running'}
                compactManagedControls={Boolean(activeRuntimeInfo?.vncWsEndpoint)}
                onOpenPopout={
                  activeRuntimeInfo?.vncWsEndpoint
                    ? () => handleOpenVncPopout(activeProfile.id)
                    : undefined
                }
              />

              <details className="workbench-telemetry-details">
                <summary className="workbench-telemetry-summary">
                  {t('查看底层隔离硬件身份摘要', 'View Isolated Guest Hardware Summary')}
                </summary>
                <pre className="code-pre">
                  {[
                    `# Isolated Guest Desktop Session (${activeProfile.runtimeMode})`,
                    `Host Machine-ID : ${activeProfile.fingerprint.machineId}`,
                    `SMBIOS Hardware : ${activeProfile.fingerprint.smbios.vendor} ${activeProfile.fingerprint.smbios.productModel} (SN: ${activeProfile.fingerprint.smbios.systemSerial})`,
                    `USB Audio Sink  : ${activeProfile.fingerprint.audioDevice.description} (${activeProfile.fingerprint.audioDevice.sinkName})`,
                    `Active Surfaces : ${activeRuntimeInfo?.activeSurfaces.join(', ') || 'claude-desktop'}`,
                  ].join('\n')}
                </pre>
              </details>
            </div>
          </div>

          {/* Panel 2: Dedicated Auth Browser */}
          <div
            id={`${baseTabId}-surf-panel-auth-browser`}
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-auth-browser`}
            hidden={activeSurface !== 'auth-browser'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    <Globe size={15} aria-hidden="true" />{' '}
                    {isEn ? (
                      'Isolated Auth Browser'
                    ) : (
                      <>
                        独立授权浏览器
                        <span className="sr-only"> · Isolated OAuth &amp; Web Session Browser</span>
                      </>
                    )}
                  </h2>
                  <span className="field__hint">
                    {t(
                      `使用独立 Linux 用户 ${activeProfile.fingerprint.guestUsers.browserUser} (${activeProfile.fingerprint.guestUsers.browserHome}) 运行，阻断 WebRTC 非代理 UDP 与语言/时区指纹穿透`,
                      `Runs under separate Linux user ${activeProfile.fingerprint.guestUsers.browserUser} (${activeProfile.fingerprint.guestUsers.browserHome}), blocking WebRTC UDP and locale/timezone leaks`,
                    )}
                  </span>
                </div>
                <div className="toolbar-group">
                  <button
                    type="button"
                    className="btn btn--sm"
                    data-testid="auth-browser-translation-toggle-btn"
                    aria-pressed={authBrowserTranslatorOpen}
                    onClick={() => setAuthBrowserTranslatorOpen((prev) => !prev)}
                  >
                    <Languages size={13} aria-hidden="true" />
                    {t('双向翻译助手', 'I/O Translator')}
                  </button>
                  <span className="badge badge--cyan">
                    Lang: {activeProfile.geo.resolvedBrowserLang}
                  </span>
                </div>
              </div>

              <IsolatedWindowControlBar
                profile={activeProfile}
                windowInfo={activeIsolatedWindowInfo}
                busy={isActiveWindowBusy}
                isBusy={isActiveBusy}
                error={activeWindowError}
                onOpen={(target) => void handleOpenIsolatedWindow(target)}
                onClose={() => void handleCloseIsolatedWindow()}
              />

              {activeSurface === 'auth-browser' && authBrowserTranslatorOpen ? (
                <TranslationDrawer
                  profileId={activeProfile.id}
                  profileName={activeProfile.name}
                  surface="isolated-web"
                  api={api}
                  allowSettingsModal={true}
                />
              ) : null}

              <pre className="code-pre">
                {[
                  `chromium \\`,
                  `  --user-data-dir=${activeProfile.fingerprint.guestUsers.browserHome}/.config/chromium \\`,
                  `  --proxy-server=socks5://127.0.0.1:${activeProfile.proxy.dedicatedMixedPort} \\`,
                  `  --lang=${activeProfile.geo.resolvedBrowserLang} \\`,
                  `  --window-size=${activeProfile.fingerprint.display.windowWidth},${activeProfile.fingerprint.display.windowHeight} \\`,
                  `  --force-webrtc-ip-handling-policy=disable_non_proxied_udp \\`,
                  `  --enforce-webrtc-ip-permission-check \\`,
                  activeProfile.fingerprint.browserPolicy.canvas === 'block-readback'
                    ? `  --disable-reading-from-canvas \\`
                    : `  # canvas: native \\`,
                  activeProfile.fingerprint.browserPolicy.webgl === 'disabled'
                    ? `  --disable-webgl --disable-3d-apis`
                    : `  --use-gl=angle # graphicsBackend=${activeProfile.fingerprint.browserPolicy.graphicsBackend}`,
                ].join('\n')}
              </pre>
            </div>
          </div>

          {/* Panel 3: Claude Code Clean-Room CLI */}
          <div
            id={`${baseTabId}-surf-panel-claude-code`}
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-claude-code`}
            hidden={activeSurface !== 'claude-code'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    <Terminal size={15} aria-hidden="true" />{' '}
                    {isEn ? (
                      'Claude Code Clean-Room CLI'
                    ) : (
                      <>
                        Claude Code 净室终端环境
                        <span className="sr-only"> (Clean-Room Guest Environment)</span>
                      </>
                    )}
                  </h2>
                  <span className="field__hint">
                    {t(
                      '完全从空对象构造环境变量，零继承宿主机 process.env（ANTHROPIC_*、SSH_*、$HOME 全部剥离）',
                      'Constructed from a clean empty object with zero host process.env inheritance (ANTHROPIC_*, SSH_*, $HOME stripped)',
                    )}
                  </span>
                </div>
                <span className="badge mono">
                  {t(
                    `会话: ${activeRuntimeInfo?.codeSessionId ?? '待命'}`,
                    `Session: ${activeRuntimeInfo?.codeSessionId ?? 'Standby'}`,
                  )}
                </span>
              </div>

              {activeRuntimeInfo?.claudeCodeLaunchCmd ? (
                <div className="cell-stack" style={{ gap: '0.45rem' }}>
                  <div className="card__header">
                    <span className="field__hint">
                      {t(
                        '在宿主机终端运行下方命令，即可直接进入该环境的独立 netns 与 /workspace/projects 净室 Claude Code CLI：',
                        'Run the command below in a host terminal to enter this profile isolated netns and /workspace/projects clean-room Claude Code CLI:',
                      )}
                    </span>
                    <div className="toolbar-group">
                      {activeProfile.runtimeMode !== 'remote-vps' &&
                      activeProfile.runtimeMode !== 'preview-sandbox' ? (
                        <button
                          type="button"
                          className="btn btn--sm btn--primary"
                          data-testid="open-host-terminal-btn"
                          disabled={
                            openingTerminalProfileId === activeProfile.id ||
                            isActiveBusy ||
                            activeProfile.status !== 'running'
                          }
                          onClick={() => void handleOpenHostTerminal()}
                        >
                          <Terminal size={12} aria-hidden="true" />
                          {openingTerminalProfileId === activeProfile.id ? (
                            t('启动中...', 'Opening...')
                          ) : isEn ? (
                            'Open in Terminal'
                          ) : (
                            <>
                              在终端打开<span className="sr-only"> (Open in Terminal)</span>
                            </>
                          )}
                        </button>
                      ) : null}
                      <button
                        type="button"
                        className="btn btn--sm"
                        data-testid="copy-claude-code-cmd-btn"
                        onClick={() =>
                          void handleCopyClaudeCodeCmd(activeRuntimeInfo.claudeCodeLaunchCmd!)
                        }
                      >
                        {copiedLaunchCmd ? (
                          <>
                            <Check size={12} aria-hidden="true" />
                            {t('已复制', 'Copied')}
                          </>
                        ) : (
                          <>
                            <Copy size={12} aria-hidden="true" />
                            {isEn ? (
                              'Copy'
                            ) : (
                              <>
                                复制命令<span className="sr-only"> (Copy)</span>
                              </>
                            )}
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                  <pre className="code-pre">{activeRuntimeInfo.claudeCodeLaunchCmd}</pre>
                </div>
              ) : activeProfile.runtimeMode !== 'remote-vps' &&
                activeProfile.runtimeMode !== 'preview-sandbox' ? (
                <div className="toolbar-group">
                  <button
                    type="button"
                    className="btn btn--sm btn--primary"
                    data-testid="open-host-terminal-btn"
                    disabled={
                      openingTerminalProfileId === activeProfile.id ||
                      isActiveBusy ||
                      activeProfile.status !== 'running'
                    }
                    onClick={() => void handleOpenHostTerminal()}
                  >
                    <Terminal size={12} aria-hidden="true" />
                    {openingTerminalProfileId === activeProfile.id ? (
                      t('启动中...', 'Opening...')
                    ) : isEn ? (
                      'Open in Terminal'
                    ) : (
                      <>
                        在终端打开<span className="sr-only"> (Open in Terminal)</span>
                      </>
                    )}
                  </button>
                </div>
              ) : null}

              {activeTerminalFeedback ? (
                <div
                  role={activeTerminalFeedback.tone === 'error' ? 'alert' : 'status'}
                  data-testid="host-terminal-feedback"
                  className={
                    activeTerminalFeedback.tone === 'error'
                      ? 'alert alert--error'
                      : 'alert alert--ok'
                  }
                >
                  {activeTerminalFeedback.tone === 'error' ? (
                    <AlertTriangle size={15} aria-hidden="true" />
                  ) : (
                    <CheckCircle2 size={15} aria-hidden="true" />
                  )}
                  <span>
                    {activeTerminalFeedback.message}
                    {activeTerminalFeedback.launcherPath ? (
                      <>
                        {' · '}
                        <code className="mono">{activeTerminalFeedback.launcherPath}</code>
                      </>
                    ) : null}
                  </span>
                </div>
              ) : null}

              {activeRuntimeInfo && Object.keys(activeRuntimeInfo.appliedEnv).length > 0 ? (
                <div className="kv-list">
                  {Object.entries(activeRuntimeInfo.appliedEnv).map(([k, v]) => (
                    <div key={k} className="kv-item">
                      <span className="kv-item__key">{k}</span>
                      <span className="kv-item__val" title={v}>
                        {v}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="field__hint" style={{ margin: 0 }}>
                  {t(
                    '启动该隔离环境后将在此处实时展示注入容器的净室环境变量快照 (appliedEnv)。',
                    'Start this isolated profile to inspect the live sanitized guest environment snapshot (appliedEnv).',
                  )}
                </p>
              )}

              {activeSurface === 'claude-code' ? (
                <div className="cell-stack" style={{ gap: '0.5rem' }}>
                  <div className="translation-preview-hint" role="note">
                    {t(
                      '交互式 TUI 保持零标准输出注入（保护 ANSI 光标与 diff 布局）；可在此编写中文提示词转英文，或粘贴终端英文输出按段落译为中文',
                      'Interactive TUI keeps zero stdout injection (preserving ANSI cursor & diff layout); compose Chinese prompts to English here, or paste English CLI output for paragraph-level Chinese translation.',
                    )}
                  </div>
                  <TranslationDrawer
                    profileId={activeProfile.id}
                    profileName={activeProfile.name}
                    surface="claude-code"
                    api={api}
                    allowSettingsModal={true}
                  />
                </div>
              ) : null}
            </div>
          </div>

          {/* Panel 4: Project Mounts & Jailed Project File Explorer */}
          <div
            id={`${baseTabId}-surf-panel-project-files`}
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-project-files`}
            hidden={activeSurface !== 'project-files'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    <FolderLock size={15} aria-hidden="true" />{' '}
                    {isEn ? (
                      'Jailed Project Mounts & Explorer'
                    ) : (
                      <>
                        白名单项目隧道与沙箱文件浏览器
                        <span className="sr-only"> (Jailed Mounts &amp; Explorer)</span>
                      </>
                    )}
                  </h2>
                  <span className="field__hint">
                    {t(
                      '点击下方任一已授权挂载目录，即可通过只读沙箱通道浏览 /workspace/projects/<alias> 内文件',
                      'Click any authorized mount below to browse /workspace/projects/<alias> read-only',
                    )}
                  </span>
                </div>
                {activeProfile.runtimeMode === 'remote-vps' ? (
                  <span
                    className={
                      activeRuntimeInfo?.tunnelConnected ? 'badge badge--ok' : 'badge badge--warn'
                    }
                  >
                    {t(
                      `WSS 证书固定隧道: ${activeRuntimeInfo?.tunnelConnected ? '已连接' : '待命'}`,
                      `WSS Cert-Pinned Tunnel: ${activeRuntimeInfo?.tunnelConnected ? 'CONNECTED' : 'STANDBY'}`,
                    )}
                  </span>
                ) : null}
              </div>

              {activeProfile.authorizedMounts.length === 0 ? (
                <div className="alert alert--info">
                  <ShieldCheck size={16} aria-hidden="true" />
                  <span>
                    {t(
                      '当前环境未挂载任何宿主机目录（Strict Zero-Mount 模式，宿主机文件系统 100% 不可见）。',
                      'No host directories mounted (Strict Zero-Mount mode; host filesystem is completely invisible).',
                    )}
                  </span>
                </div>
              ) : (
                <>
                  <div className="cell-stack">
                    {activeProfile.authorizedMounts.map((m) => {
                      const isActiveMount = selectedMountAlias === m.guestAlias;
                      return (
                        <button
                          key={m.id}
                          type="button"
                          className={
                            isActiveMount
                              ? 'check-row mount-row-btn mount-row-btn--active'
                              : 'check-row mount-row-btn'
                          }
                          aria-pressed={isActiveMount}
                          onClick={() => void loadJailedDirectory(m.guestAlias, '')}
                        >
                          <div className="cell-stack" style={{ textAlign: 'start' }}>
                            <span className="badge badge--cyan mono">
                              /workspace/projects/{m.guestAlias}
                            </span>
                            <span className="field__hint">
                              {t(
                                '点击浏览沙箱项目文件',
                                'Click to open jailed read-only file explorer',
                              )}
                            </span>
                          </div>
                          <span className={m.readOnly ? 'badge badge--warn' : 'badge badge--ok'}>
                            {m.readOnly
                              ? t('只读 (RO)', 'READ-ONLY')
                              : t('读写 (RW)', 'READ-WRITE')}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Jailed Project File Explorer */}
                  {selectedMountAlias ? (
                    <div
                      className="file-explorer"
                      aria-label="Jailed Project File Explorer"
                    >
                      <div className="file-explorer__header">
                        <div className="toolbar-group">
                          {explorerRelPath !== '' ? (
                            <button
                              type="button"
                              className="btn btn--sm"
                              data-testid="explorer-parent-dir-btn"
                              onClick={() =>
                                void loadJailedDirectory(selectedMountAlias, parentExplorerRelPath)
                              }
                            >
                              <ArrowUp size={12} aria-hidden="true" />
                              {isEn ? (
                                'Up (..)'
                              ) : (
                                <>
                                  返回上级 (..)<span className="sr-only"> (Up ..)</span>
                                </>
                              )}
                            </button>
                          ) : null}
                          <nav aria-label="Jailed mount breadcrumbs" className="breadcrumbs">
                            <button
                              type="button"
                              className="breadcrumb-btn mono"
                              onClick={() => void loadJailedDirectory(selectedMountAlias, '')}
                            >
                              /workspace/projects/{selectedMountAlias}
                            </button>
                            {breadcrumbSegments.map((seg, idx) => {
                              const nextPath = breadcrumbSegments.slice(0, idx + 1).join('/');
                              return (
                                <span key={nextPath} className="badge-row">
                                  <ChevronRight size={12} aria-hidden="true" />
                                  <button
                                    type="button"
                                    className="breadcrumb-btn mono"
                                    onClick={() =>
                                      void loadJailedDirectory(selectedMountAlias, nextPath)
                                    }
                                  >
                                    {seg}
                                  </button>
                                </span>
                              );
                            })}
                          </nav>
                        </div>
                        <div className="toolbar-group">
                          <input
                            type="search"
                            className="input input--compact"
                            data-testid="explorer-filter-input"
                            aria-label={t('搜索文件名', 'Filter files')}
                            placeholder={t('搜索文件名...', 'Filter files...')}
                            value={explorerFilterQuery}
                            onChange={(e) => setExplorerFilterQuery(e.target.value)}
                          />
                          <button
                            type="button"
                            className="btn btn--sm"
                            data-testid="explorer-copy-guest-path-btn"
                            onClick={() => void handleCopyGuestPath(activeExplorerGuestPath)}
                          >
                            {copiedGuestPath ? (
                              <>
                                <Check size={12} aria-hidden="true" />
                                {t('已复制路径', 'Copied Path')}
                              </>
                            ) : (
                              <>
                                <Copy size={12} aria-hidden="true" />
                                {isEn ? (
                                  'Copy Guest Path'
                                ) : (
                                  <>
                                    复制容器路径<span className="sr-only"> (Copy Guest Path)</span>
                                  </>
                                )}
                              </>
                            )}
                          </button>
                          <span className="badge badge--ok">
                            <ShieldCheck size={11} aria-hidden="true" />{' '}
                            {isEn ? (
                              'Host path redacted · Jailed read-only explorer'
                            ) : (
                              <>
                                宿主机路径已脱敏 · 沙箱只读浏览
                                <span className="sr-only">
                                  Host path redacted · Jailed read-only explorer
                                </span>
                              </>
                            )}
                          </span>
                        </div>
                      </div>

                      {explorerError ? (
                        <div role="alert" className="alert alert--error">
                          <AlertTriangle size={15} aria-hidden="true" />
                          <span>{explorerError}</span>
                        </div>
                      ) : null}

                      <div className="file-explorer__layout">
                        <div className="file-explorer__list" aria-label="Directory entries">
                          {loadingDir ? (
                            <span className="field__hint">
                              {t('正在读取目录...', 'Loading directory...')}
                            </span>
                          ) : dirEntries.length === 0 ? (
                            <span className="field__hint">
                              {t('目录为空', 'Empty directory')}
                            </span>
                          ) : filteredDirEntries.length === 0 ? (
                            <span className="field__hint">
                              {t('无匹配文件', 'No matching files')}
                            </span>
                          ) : (
                            filteredDirEntries.map((entry) => {
                              const isSelectedFile =
                                filePreview?.guestPath === entry.guestPath;
                              return (
                                <button
                                  key={entry.guestPath}
                                  type="button"
                                  className={
                                    isSelectedFile
                                      ? 'explorer-entry explorer-entry--active'
                                      : 'explorer-entry'
                                  }
                                  onClick={() => {
                                    if (entry.kind === 'dir') {
                                      const nextRel = explorerRelPath
                                        ? `${explorerRelPath}/${entry.name}`
                                        : entry.name;
                                      void loadJailedDirectory(selectedMountAlias, nextRel);
                                    } else {
                                      void handleOpenJailedFile(entry);
                                    }
                                  }}
                                >
                                  <span className="badge-row">
                                    {entry.kind === 'dir' ? (
                                      <Folder
                                        size={14}
                                        style={{ color: 'var(--accent-cyan)' }}
                                        aria-hidden="true"
                                      />
                                    ) : (
                                      <FileCode2
                                        size={14}
                                        style={{ color: 'var(--text-muted)' }}
                                        aria-hidden="true"
                                      />
                                    )}
                                    <span className="mono">{entry.name}</span>
                                  </span>
                                  <span className="badge mono">
                                    {entry.kind === 'dir' ? 'DIR' : formatBytes(entry.size)}
                                  </span>
                                </button>
                              );
                            })
                          )}
                        </div>

                        <div className="file-explorer__preview" aria-label="Jailed file preview">
                          {loadingFile ? (
                            <span className="field__hint">
                              {t('正在加载文件只读预览...', 'Loading read-only preview...')}
                            </span>
                          ) : filePreview ? (
                            <div className="cell-stack" style={{ gap: '0.5rem' }}>
                              <div className="card__header">
                                <span className="badge badge--cyan mono">
                                  {filePreview.guestPath}
                                </span>
                                <div className="badge-row">
                                  <span className="badge mono">
                                    {formatBytes(filePreview.size)}
                                  </span>
                                  {filePreview.truncated ? (
                                    <span className="badge badge--warn">
                                      {isEn ? (
                                        'TRUNCATED'
                                      ) : (
                                        <>
                                          已截断<span className="sr-only">TRUNCATED</span>
                                        </>
                                      )}
                                    </span>
                                  ) : null}
                                  {filePreview.isBinary ? (
                                    <span className="badge badge--warn">
                                      {isEn ? (
                                        'BINARY'
                                      ) : (
                                        <>
                                          二进制<span className="sr-only">BINARY</span>
                                        </>
                                      )}
                                    </span>
                                  ) : (
                                    <>
                                      <span className="badge badge--ok">
                                        {isEn ? (
                                          'UTF-8 TEXT'
                                        ) : (
                                          <>
                                            UTF-8 文本<span className="sr-only">UTF-8 TEXT</span>
                                          </>
                                        )}
                                      </span>
                                      <button
                                        type="button"
                                        className="btn btn--sm"
                                        data-testid="explorer-copy-file-content-btn"
                                        onClick={() =>
                                          void handleCopyPreviewContent(
                                            filePreview.textContent ?? '',
                                          )
                                        }
                                      >
                                        {copiedFileContent ? (
                                          <>
                                            <Check size={12} aria-hidden="true" />
                                            {t('已复制', 'Copied')}
                                          </>
                                        ) : (
                                          <>
                                            <Copy size={12} aria-hidden="true" />
                                            {isEn ? (
                                              'Copy Content'
                                            ) : (
                                              <>
                                                复制内容
                                                <span className="sr-only"> (Copy Content)</span>
                                              </>
                                            )}
                                          </>
                                        )}
                                      </button>
                                    </>
                                  )}
                                </div>
                              </div>
                              <span className="field__hint">
                                {t(
                                  '宿主机路径已脱敏 · 沙箱只读浏览',
                                  'Host path redacted · Jailed read-only explorer',
                                )}
                              </span>
                              {filePreview.isBinary ? (
                                <div className="alert alert--info">
                                  <span>
                                    {t(
                                      `二进制文件不支持纯文本预览 (Binary payload — ${formatBytes(filePreview.size)})。`,
                                      `Binary payload cannot be previewed as plain text (${formatBytes(filePreview.size)}).`,
                                    )}
                                  </span>
                                </div>
                              ) : (
                                <pre className="code-pre">{filePreview.textContent ?? ''}</pre>
                              )}
                            </div>
                          ) : (
                            <span className="field__hint">
                              {t(
                                '点击左侧任一文件即可在此只读预览内容（宿主机真实路径已完全脱敏）。',
                                'Select any file on the left for read-only preview (host paths are fully redacted).',
                              )}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  ) : null}
                </>
              )}

              {activeRuntimeInfo?.bundleDir ? (
                <pre className="code-pre">
                  {(() => {
                    const safeBundleDir = redactHostHomeForDisplay(activeRuntimeInfo.bundleDir);
                    return [
                      `# Materialized Isolation Bundle Artifacts`,
                      `${safeBundleDir}/nftables.conf        #inet policy drop (IPv4 + IPv6 fail-closed)`,
                      `${safeBundleDir}/lima-base.yaml       #Debian 13 VM spec (mounts: authorized projects only)`,
                      `${safeBundleDir}/guest-env.json       #Clean-room TZ + ${activeProfile.geo.resolvedLocale} snapshot`,
                      `${safeBundleDir}/chromium-flags.json  #WebRTC/Canvas/WebGL/Locale flags`,
                      `${safeBundleDir}/launch-manifest.json #Claude Desktop & Claude Code entrypoint`,
                    ].join('\n');
                  })()}
                </pre>
              ) : null}
            </div>
          </div>

          {/* Panel 5: 5-Point Security & Fingerprint Audit */}
          <div
            id={`${baseTabId}-surf-panel-diagnostics`}
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-diagnostics`}
            hidden={activeSurface !== 'diagnostics'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <h2 className="card__title">
                  {isEn ? (
                    '5-Point Security Diagnostics'
                  ) : (
                    <>
                      五项强制安全基线实时审计
                      <span className="sr-only"> (5-Point Security Diagnostics)</span>
                    </>
                  )}
                </h2>
                <span className="badge badge--cyan">
                  {t('预检与实时不变量', 'Preflight & Live Invariants')}
                </span>
              </div>

              {activeDiagnostics ? (
                <div className="cell-stack">
                  {activeDiagnostics.securityChecks.map((chk) => (
                    <div key={chk.id} className="check-row">
                      <div className="cell-stack">
                        <div className="badge-row">
                          {chk.passed ? (
                            <CheckCircle2
                              size={15}
                              style={{ color: 'var(--status-ok)' }}
                              aria-hidden="true"
                            />
                          ) : (
                            <ShieldAlert
                              size={15}
                              style={{ color: 'var(--status-warn)' }}
                              aria-hidden="true"
                            />
                          )}
                          <strong>{chk.label}</strong>
                          <span className="badge mono">{chk.id}</span>
                        </div>
                        <span className="field__hint">{chk.detail}</span>
                      </div>
                      <span className={chk.passed ? 'badge badge--ok' : 'badge badge--warn'}>
                        {chk.passed
                          ? t('通过 (PASS)', 'PASS')
                          : t('待处理 / 已阻断', 'PENDING / BLOCKED')}
                      </span>
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
}
