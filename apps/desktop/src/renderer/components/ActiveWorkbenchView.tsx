import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  AppWindow,
  Archive,
  ArrowLeft,
  ArrowUp,
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  DownloadCloud,
  FileCode2,
  Folder,
  FolderArchive,
  FolderLock,
  Globe,
  History,
  Languages,
  Monitor,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Square,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  resolveEffectiveDisplayScale,
  type ClaudeDeckBridgeApi,
  type EmbeddedBrowserStateSnapshot,
  type GuestPackageInfoResult,
  type IsolatedWindowInfo,
  type IsolatedWindowTarget,
  type JailedMountDirEntry,
  type JailedMountFilePreview,
  type Profile,
  type ProfileDiagnosticsReport,
  type ProfileSnapshotEntry,
  type RuntimeInstanceInfo,
  type WorkbenchSurface,
  type WorkbenchViewId,
} from '@claudedeck/shared';
import {
  ClipboardUnavailableError,
  copyConsoleTextToClipboard,
} from '../bridge/clipboard.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { EmbeddedBrowserView } from './EmbeddedBrowserView.js';
import { EmbeddedTerminalView } from './EmbeddedTerminalView.js';
import { TranslationDrawer, formatBridgeErrorMessage } from './TranslationDrawer.js';
import { VncCanvasViewer } from './VncCanvasViewer.js';
import { GuestFileOutboxDrawer } from './VncPopoutView.js';

export interface ActiveWorkbenchViewProps {
  profiles: readonly Profile[];
  selectedProfileId: string | null;
  busyProfileIds?: ReadonlySet<string>;
  api: ClaudeDeckBridgeApi;
  activeView?: WorkbenchViewId;
  isSectionActive?: boolean;
  layoutShiftKey?: string | number | boolean;
  hasModalOverlay?: boolean;
  embeddedBrowserState?: EmbeddedBrowserStateSnapshot | null;
  onEmbeddedBrowserStateChange?: (snapshot: EmbeddedBrowserStateSnapshot) => void;
  onSelectView?: (view: WorkbenchViewId) => void;
  onBackToProfiles?: () => void;
  onSelectProfileId: (profileId: string) => void;
  onLaunchProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
  onVerifyEgress?: (profileId: string) => Promise<void> | void;
  onStateChanged?: () => Promise<void> | void;
}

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
const DIAGNOSTIC_SENSITIVE_URL_PARAM_REGEX =
  /((?:#|[?&])(?:[a-z0-9_.-]*[_-])?(?:code|state|token|auth|pass(?:word|wd)?|secret|key|session|cred(?:ential)?s?|sig(?:nature)?|nonce|verifier|assertion|ticket|otp|access_token|refresh_token|id_token|client_secret|api_key)=)[^&#\s'")\]]*/gi;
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
    .replace(DIAGNOSTIC_SENSITIVE_URL_PARAM_REGEX, '$1[REDACTED]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s?#@]+@/gi, '$1[REDACTED]@')
    .replace(BEARER_TOKEN_REGEX, '$1[REDACTED]');

  const sortedSubstrings = Array.from(
    new Set(sensitiveSubstrings.filter((sub) => sub && sub.length >= 2)),
  ).sort((a, b) => b.length - a.length);

  for (const sub of sortedSubstrings) {
    if (/\s/.test(sub)) {
      const pattern = new RegExp(`${escapeRegExp(sub)}(?:[\\\\/][^\\s'",;)}\\]]*)*`, 'g');
      cleaned = cleaned.replace(pattern, '[REDACTED_HOST_PATH]');
    }
  }

  cleaned = cleaned.replace(GENERIC_HOST_HOME_PATH_REGEX, '[REDACTED_HOST_PATH]');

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

interface SnapshotsAndGuestUpdaterPanelProps {
  profile: Profile;
  api: Partial<ClaudeDeckBridgeApi>;
  isProfileBusy: boolean;
  onStateChanged?: () => Promise<void> | void;
}

function formatSnapshotTime(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString([], {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

function SnapshotsAndGuestUpdaterPanel({
  profile,
  api,
  isProfileBusy,
  onStateChanged,
}: SnapshotsAndGuestUpdaterPanelProps) {
  const { t } = useUiLanguage();
  const canManageSnapshots = typeof api.manageProfileSnapshots === 'function';
  const canCheckPkg = typeof api.getGuestPackageInfo === 'function';
  const canUpgradePkg = typeof api.upgradeGuestPackages === 'function';

  const [snapshots, setSnapshots] = useState<ProfileSnapshotEntry[]>([]);
  const [snapshotLabel, setSnapshotLabel] = useState('');
  const [snapshotBusy, setSnapshotBusy] = useState<string | null>(null);
  const [snapshotFeedback, setSnapshotFeedback] = useState<{
    tone: 'ok' | 'err';
    text: string;
  } | null>(null);

  const [pkgInfo, setPkgInfo] = useState<GuestPackageInfoResult | null>(null);
  const [upgradeClaudeDesktop, setUpgradeClaudeDesktop] = useState(true);
  const [upgradeClaudeCode, setUpgradeClaudeCode] = useState(true);
  const [pkgBusy, setPkgBusy] = useState<'check' | 'upgrade' | null>(null);
  const [pkgFeedback, setPkgFeedback] = useState<{
    tone: 'ok' | 'err';
    text: string;
  } | null>(null);

  const snapReqSeqRef = useRef(0);
  const unmountedRef = useRef(false);
  const profileIdRef = useRef(profile.id);
  profileIdRef.current = profile.id;

  useEffect(() => {
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
      snapReqSeqRef.current += 1;
    };
  }, []);

  const loadSnapshots = useCallback(
    async (silent = false) => {
      if (!canManageSnapshots) return;
      const targetProfileId = profile.id;
      const reqId = ++snapReqSeqRef.current;
      if (!silent) {
        setSnapshotBusy('list');
      }
      try {
        const res = await api.manageProfileSnapshots!({
          action: 'list',
          profileId: targetProfileId,
        });
        if (
          unmountedRef.current ||
          profileIdRef.current !== targetProfileId ||
          reqId !== snapReqSeqRef.current
        ) {
          return;
        }
        setSnapshots(res.snapshots);
      } catch (err) {
        if (
          unmountedRef.current ||
          profileIdRef.current !== targetProfileId ||
          reqId !== snapReqSeqRef.current ||
          silent
        ) {
          return;
        }
        const msg = formatBridgeErrorMessage(err, 'Failed to list checkpoints');
        setSnapshotFeedback({ tone: 'err', text: msg });
      } finally {
        if (
          !unmountedRef.current &&
          profileIdRef.current === targetProfileId &&
          reqId === snapReqSeqRef.current &&
          !silent
        ) {
          setSnapshotBusy(null);
        }
      }
    },
    [api, canManageSnapshots, profile.id],
  );

  useEffect(() => {
    snapReqSeqRef.current += 1;
    setSnapshots([]);
    setSnapshotBusy(null);
    setSnapshotFeedback(null);
    setPkgInfo(null);
    setPkgBusy(null);
    setPkgFeedback(null);
    void loadSnapshots(true);
  }, [profile.id, loadSnapshots]);

  const isStopped = profile.status === 'stopped';

  const handleCreateSnapshot = async () => {
    if (!canManageSnapshots || !isStopped || snapshotBusy !== null || isProfileBusy) return;
    const targetProfileId = profile.id;
    setSnapshotBusy('create');
    setSnapshotFeedback(null);
    try {
      const labelToUse = snapshotLabel.trim() || 'Manual Checkpoint';
      const res = await api.manageProfileSnapshots!({
        action: 'create',
        profileId: targetProfileId,
        label: labelToUse,
      });
      if (unmountedRef.current || profileIdRef.current !== targetProfileId) {
        return;
      }
      setSnapshots(res.snapshots);
      setSnapshotLabel('');
      setSnapshotFeedback({
        tone: 'ok',
        text: res.detail || t(`已创建环境快照「${labelToUse}」`, `Created checkpoint "${labelToUse}"`),
      });
      await Promise.resolve(onStateChanged?.()).catch(() => undefined);
    } catch (err) {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setSnapshotFeedback({
          tone: 'err',
          text: formatBridgeErrorMessage(err, t('创建快照失败', 'Failed to create checkpoint')),
        });
      }
    } finally {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setSnapshotBusy(null);
      }
    }
  };

  const handleRestoreSnapshot = async (snap: ProfileSnapshotEntry) => {
    if (!canManageSnapshots || !isStopped || snapshotBusy !== null || isProfileBusy) return;
    const targetProfileId = profile.id;
    setSnapshotBusy(`restore:${snap.snapshotId}`);
    setSnapshotFeedback(null);
    try {
      const res = await api.manageProfileSnapshots!({
        action: 'restore',
        profileId: targetProfileId,
        snapshotId: snap.snapshotId,
      });
      if (unmountedRef.current || profileIdRef.current !== targetProfileId) {
        return;
      }
      setSnapshots(res.snapshots);
      setSnapshotFeedback({
        tone: 'ok',
        text:
          res.detail ||
          t(`已回滚至快照「${snap.label}」`, `Restored checkpoint "${snap.label}"`),
      });
      await Promise.resolve(onStateChanged?.()).catch(() => undefined);
    } catch (err) {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setSnapshotFeedback({
          tone: 'err',
          text: formatBridgeErrorMessage(err, t('回滚快照失败', 'Failed to restore checkpoint')),
        });
      }
    } finally {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setSnapshotBusy(null);
      }
    }
  };

  const handleDeleteSnapshot = async (snap: ProfileSnapshotEntry) => {
    if (!canManageSnapshots || snapshotBusy !== null || isProfileBusy) return;
    const targetProfileId = profile.id;
    setSnapshotBusy(`delete:${snap.snapshotId}`);
    setSnapshotFeedback(null);
    try {
      const res = await api.manageProfileSnapshots!({
        action: 'delete',
        profileId: targetProfileId,
        snapshotId: snap.snapshotId,
      });
      if (unmountedRef.current || profileIdRef.current !== targetProfileId) {
        return;
      }
      setSnapshots(res.snapshots);
      setSnapshotFeedback({
        tone: 'ok',
        text: res.detail || t(`已删除快照「${snap.label}」`, `Deleted checkpoint "${snap.label}"`),
      });
    } catch (err) {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setSnapshotFeedback({
          tone: 'err',
          text: formatBridgeErrorMessage(err, t('删除快照失败', 'Failed to delete checkpoint')),
        });
      }
    } finally {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setSnapshotBusy(null);
      }
    }
  };

  const handleCheckGuestPackages = async () => {
    if (!canCheckPkg || pkgBusy !== null) return;
    const targetProfileId = profile.id;
    setPkgBusy('check');
    setPkgFeedback(null);
    try {
      const info = await api.getGuestPackageInfo!({
        proxyProfileId: targetProfileId,
        checkRemoteLatest: true,
      });
      if (unmountedRef.current || profileIdRef.current !== targetProfileId) {
        return;
      }
      setPkgInfo(info);
    } catch (err) {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setPkgFeedback({
          tone: 'err',
          text: formatBridgeErrorMessage(err, t('检测版本失败', 'Failed to check versions')),
        });
      }
    } finally {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setPkgBusy(null);
      }
    }
  };

  const handleUpgradeGuestPackages = async () => {
    if (
      !canUpgradePkg ||
      pkgBusy !== null ||
      (!upgradeClaudeDesktop && !upgradeClaudeCode)
    ) {
      return;
    }
    const targetProfileId = profile.id;
    setPkgBusy('upgrade');
    setPkgFeedback(null);
    try {
      const res = await api.upgradeGuestPackages!({
        proxyProfileId: targetProfileId,
        upgradeClaudeDesktop,
        upgradeClaudeCode,
      });
      if (unmountedRef.current || profileIdRef.current !== targetProfileId) {
        return;
      }
      setPkgFeedback({
        tone: res.ok ? 'ok' : 'err',
        text:
          res.detail ||
          t(
            `更新完成 · Desktop: ${res.claudeDesktopVersion ?? '--'} · Code: ${res.claudeCodeVersion ?? '--'}`,
            `Upgrade complete · Desktop: ${res.claudeDesktopVersion ?? '--'} · Code: ${res.claudeCodeVersion ?? '--'}`,
          ),
      });
      if (canCheckPkg) {
        const refreshed = await api
          .getGuestPackageInfo!({
            proxyProfileId: targetProfileId,
            checkRemoteLatest: false,
          })
          .catch(() => null);
        if (refreshed && !unmountedRef.current && profileIdRef.current === targetProfileId) {
          setPkgInfo(refreshed);
        }
      }
    } catch (err) {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setPkgFeedback({
          tone: 'err',
          text: formatBridgeErrorMessage(err, t('更新组件失败', 'Failed to upgrade packages')),
        });
      }
    } finally {
      if (!unmountedRef.current && profileIdRef.current === targetProfileId) {
        setPkgBusy(null);
      }
    }
  };

  if (!canManageSnapshots && !canCheckPkg && !canUpgradePkg) {
    return null;
  }

  return (
    <div
      className="card"
      data-testid="workbench-snapshots-updater-panel"
      aria-label={t('快照与升级面板 (Snapshots & Guest Updater)', 'Snapshots & Guest Updater')}
      style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}
    >
      <div className="card__header" style={{ flexWrap: 'wrap', gap: '0.45rem' }}>
        <div className="badge-row">
          <Archive size={15} aria-hidden="true" />
          <strong className="card__title">
            {t('快照与升级 · 环境状态检查点与代理内组件热更新', 'Snapshots & Guest Package Updater')}
          </strong>
        </div>
        <span className="badge badge--cyan">
          {t('全程遵循专属代理出口 · 零宿主机直连泄露', 'Proxy-Routed · Zero Direct Leak')}
        </span>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))',
          gap: '0.75rem',
        }}
      >
        {canManageSnapshots ? (
          <div className="card card--inset" style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
            <div className="card__header">
              <div className="badge-row">
                <History size={14} aria-hidden="true" />
                <strong className="card__title">{t('环境快照', 'Profile Checkpoints')}</strong>
                <span className="badge mono">{snapshots.length}</span>
              </div>
              <button
                type="button"
                className="btn btn--sm"
                disabled={snapshotBusy !== null}
                onClick={() => void loadSnapshots(false)}
              >
                <RefreshCw size={11} aria-hidden="true" />
                {t('刷新', 'Refresh')}
              </button>
            </div>

            {!isStopped ? (
              <div
                role="status"
                className="alert alert--warn"
                data-testid="snapshot-stop-required-hint"
                style={{ padding: '0.45rem 0.6rem', fontSize: '0.78rem' }}
              >
                <AlertTriangle size={14} aria-hidden="true" />
                <span>
                  {t(
                    '当前实例正在运行或启停中：创建快照或回滚前请先停止运行环境，以确保会话与磁盘状态一致性。',
                    'Runtime must be stopped before creating or restoring a checkpoint to ensure clean state.',
                  )}
                </span>
              </div>
            ) : (
              <span className="field__hint">
                {t(
                  '实例已停止，可安全创建登录态/工作区检查点快照或一键回滚。',
                  'Profile runtime is stopped; safe to create or restore checkpoints.',
                )}
              </span>
            )}

            <div className="toolbar-group" style={{ flexWrap: 'nowrap', gap: '0.4rem' }}>
              <input
                type="text"
                className="input"
                maxLength={120}
                aria-label={t('快照标签', 'Checkpoint label')}
                placeholder={t('快照备注（如 OAuth 已登录基线）...', 'Checkpoint label...')}
                value={snapshotLabel}
                disabled={!isStopped || snapshotBusy !== null || isProfileBusy}
                onChange={(e) => setSnapshotLabel(e.target.value)}
                style={{ flex: 1, minInlineSize: 0 }}
              />
              <button
                type="button"
                className="btn btn--sm btn--primary"
                data-testid="snapshot-create-btn"
                disabled={!isStopped || snapshotBusy !== null || isProfileBusy}
                onClick={() => void handleCreateSnapshot()}
              >
                <Plus size={12} aria-hidden="true" />
                {snapshotBusy === 'create'
                  ? t('创建中…', 'Creating…')
                  : t('创建快照', 'Create Snapshot')}
              </button>
            </div>

            {snapshotFeedback ? (
              <div
                role={snapshotFeedback.tone === 'err' ? 'alert' : 'status'}
                className={snapshotFeedback.tone === 'err' ? 'alert alert--error' : 'alert alert--ok'}
                style={{ padding: '0.4rem 0.6rem', fontSize: '0.78rem' }}
              >
                <span>{snapshotFeedback.text}</span>
              </div>
            ) : null}

            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: '0.35rem',
                maxBlockSize: '190px',
                overflowY: 'auto',
              }}
            >
              {snapshots.length === 0 ? (
                <span className="field__hint">
                  {t('暂无快照检查点。', 'No checkpoints saved yet.')}
                </span>
              ) : (
                snapshots.map((snap) => (
                  <div
                    key={snap.snapshotId}
                    className="check-row"
                    data-testid="snapshot-entry-row"
                    style={{ padding: '0.4rem 0.55rem', gap: '0.45rem', flexWrap: 'wrap' }}
                  >
                    <div className="cell-stack" style={{ gap: '0.15rem', minInlineSize: 0, flex: 1 }}>
                      <div className="badge-row">
                        <strong style={{ fontSize: '0.8rem' }}>{snap.label}</strong>
                        <span className="badge mono">{formatBytes(snap.sizeBytes)}</span>
                      </div>
                      <span className="field__hint mono" style={{ fontSize: '0.72rem' }}>
                        {formatSnapshotTime(snap.createdAt)} · {snap.snapshotId.slice(0, 12)}
                      </span>
                    </div>
                    <div className="toolbar-group" style={{ gap: '0.3rem' }}>
                      <button
                        type="button"
                        className="btn btn--sm"
                        disabled={!isStopped || snapshotBusy !== null || isProfileBusy}
                        onClick={() => void handleRestoreSnapshot(snap)}
                        title={
                          !isStopped
                            ? t('请先停止实例再回滚快照', 'Stop runtime before restoring')
                            : t('回滚到此快照', 'Restore this checkpoint')
                        }
                      >
                        <RotateCcw size={11} aria-hidden="true" />
                        {t('回滚', 'Restore')}
                      </button>
                      <button
                        type="button"
                        className="btn btn--sm btn--danger"
                        disabled={snapshotBusy !== null || isProfileBusy}
                        onClick={() => void handleDeleteSnapshot(snap)}
                      >
                        <Trash2 size={11} aria-hidden="true" />
                        {t('删除', 'Delete')}
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        ) : null}

        {canCheckPkg || canUpgradePkg ? (
          <div className="card card--inset" style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
            <div className="card__header">
              <div className="badge-row">
                <DownloadCloud size={14} aria-hidden="true" />
                <strong className="card__title">{t('VM 组件更新', 'VM Package Updater')}</strong>
                {pkgInfo ? (
                  <span className={pkgInfo.proxyRouted ? 'badge badge--ok' : 'badge'}>
                    {pkgInfo.proxyRouted
                      ? t('经代理由出口探测', 'Proxy-Routed')
                      : pkgInfo.vmStatus}
                  </span>
                ) : null}
              </div>
              {canCheckPkg ? (
                <button
                  type="button"
                  className="btn btn--sm"
                  data-testid="guest-pkg-check-btn"
                  disabled={pkgBusy !== null}
                  onClick={() => void handleCheckGuestPackages()}
                >
                  <RefreshCw size={11} aria-hidden="true" />
                  {pkgBusy === 'check'
                    ? t('检测中…', 'Checking…')
                    : t('检测版本', 'Check Versions')}
                </button>
              ) : null}
            </div>

            <div className="kv-list">
              <div className="kv-item">
                <span className="kv-item__key">Claude Desktop</span>
                <span className="kv-item__val mono">
                  {pkgInfo
                    ? (pkgInfo.claudeDesktopInstalledVersion ?? t('未安装', 'Not installed'))
                    : t('待点击「检测版本」', 'Click Check Versions')}
                </span>
              </div>
              <div className="kv-item">
                <span className="kv-item__key">Claude Code CLI</span>
                <span className="kv-item__val mono">
                  {pkgInfo
                    ? `${pkgInfo.claudeCodeInstalledVersion ?? t('未安装', 'Not installed')}${
                        pkgInfo.claudeCodeLatestVersion
                          ? ` (${t('最新', 'latest')}: ${pkgInfo.claudeCodeLatestVersion})`
                          : ''
                      }`
                    : t('待点击「检测版本」', 'Click Check Versions')}
                </span>
              </div>
            </div>

            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.45rem',
              }}
            >
              <div className="badge-row" style={{ gap: '0.5rem' }}>
                <label className="badge" style={{ cursor: 'pointer', gap: '0.3rem' }}>
                  <input
                    type="checkbox"
                    checked={upgradeClaudeDesktop}
                    disabled={pkgBusy !== null}
                    onChange={(e) => setUpgradeClaudeDesktop(e.target.checked)}
                  />
                  Claude Desktop
                </label>
                <label className="badge" style={{ cursor: 'pointer', gap: '0.3rem' }}>
                  <input
                    type="checkbox"
                    checked={upgradeClaudeCode}
                    disabled={pkgBusy !== null}
                    onChange={(e) => setUpgradeClaudeCode(e.target.checked)}
                  />
                  Claude Code
                </label>
              </div>

              {canUpgradePkg ? (
                <button
                  type="button"
                  className="btn btn--sm btn--primary"
                  data-testid="guest-pkg-upgrade-btn"
                  disabled={
                    pkgBusy !== null || (!upgradeClaudeDesktop && !upgradeClaudeCode)
                  }
                  onClick={() => void handleUpgradeGuestPackages()}
                >
                  <DownloadCloud size={12} aria-hidden="true" />
                  {pkgBusy === 'upgrade'
                    ? t('经代理更新中…', 'Upgrading via Proxy…')
                    : t('经代理一键更新', 'Upgrade via Proxy')}
                </button>
              ) : null}
            </div>

            <span className="field__hint">
              {t(
                '升级流量强制经过当前环境绑定的专属代理隧道下载并校验，杜绝宿主机直连 IP 暴露。',
                'Downloads and upgrades strictly through this profile bound proxy tunnel.',
              )}
            </span>

            {pkgFeedback ? (
              <div
                role={pkgFeedback.tone === 'err' ? 'alert' : 'status'}
                className={pkgFeedback.tone === 'err' ? 'alert alert--error' : 'alert alert--ok'}
                style={{ padding: '0.4rem 0.6rem', fontSize: '0.78rem' }}
              >
                <span>{pkgFeedback.text}</span>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function ActiveWorkbenchView({
  profiles,
  selectedProfileId,
  busyProfileIds,
  api,
  activeView,
  isSectionActive = true,
  layoutShiftKey,
  hasModalOverlay = false,
  embeddedBrowserState = null,
  onEmbeddedBrowserStateChange,
  onBackToProfiles,
  onLaunchProfile,
  onStopProfile,
  onVerifyEgress,
  onStateChanged,
}: ActiveWorkbenchViewProps) {
  const { isEn, t } = useUiLanguage();
  const runningProfiles = profiles.filter((p) => p.status === 'running');
  const activeProfile =
    profiles.find((p) => p.id === selectedProfileId) ??
    runningProfiles[0] ??
    profiles[0] ??
    null;

  const [internalView] = useState<WorkbenchViewId>('overview');
  const effectiveView: WorkbenchViewId = activeView ?? internalView;

  const [runtimeInfo, setRuntimeInfo] = useState<RuntimeInstanceInfo | null>(null);
  const [diagnostics, setDiagnostics] = useState<ProfileDiagnosticsReport | null>(null);
  const [loadingDiag, setLoadingDiag] = useState(false);
  const [diagCopyFeedback, setDiagCopyFeedback] = useState('');
  const [diagCopied, setDiagCopied] = useState(false);
  const [headerTranslatorOpen, setHeaderTranslatorOpen] = useState(false);
  const [headerTranslatorSettingsOpen, setHeaderTranslatorSettingsOpen] = useState(false);
  const [guestOutboxOpen, setGuestOutboxOpen] = useState(false);

  const safeApi = api as Partial<ClaudeDeckBridgeApi>;
  const canUseGuestOutbox = typeof safeApi.listGuestFiles === 'function';
  const canUseSnapshotsOrUpdater =
    typeof safeApi.manageProfileSnapshots === 'function' ||
    typeof safeApi.getGuestPackageInfo === 'function' ||
    typeof safeApi.upgradeGuestPackages === 'function';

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

  const snapshotsSectionRef = useRef<HTMLDivElement | null>(null);
  const telemetryReqSeqRef = useRef(0);
  const dirReqSeqRef = useRef(0);
  const fileReqSeqRef = useRef(0);
  const busyWindowProfileIdsRef = useRef<Set<string>>(new Set());
  const prevProfileIdRef = useRef<string | null>(activeProfile?.id ?? null);
  const activeProfileIdRef = useRef<string | null>(activeProfile?.id ?? null);
  const diagCopyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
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
      setGuestOutboxOpen(false);
      clearDiagCopyTimer();
      setDiagCopied(false);
      setDiagCopyFeedback('');
    }

    if (!activeProfile) {
      setLoadingDiag(false);
      return;
    }
    void refreshTelemetry(activeProfile.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeProfile?.id, activeProfile?.status]);

  // Auto-close floating Guest File Outbox overlay whenever leaving claude-desktop or hiding workbench section
  useEffect(() => {
    if (!isSectionActive || effectiveView !== 'claude-desktop') {
      setGuestOutboxOpen(false);
    }
  }, [effectiveView, isSectionActive]);

  // Notify backend runtime surface tracker on view changes when running and section is active
  useEffect(() => {
    if (!isSectionActive) return;
    if (!activeProfile || activeProfile.status !== 'running') return;
    if (typeof api.openWorkbenchSurface !== 'function') return;
    const mappedSurface: WorkbenchSurface =
      effectiveView === 'browser'
        ? 'auth-browser'
        : effectiveView === 'claude-code'
          ? 'claude-code'
          : effectiveView === 'overview'
            ? 'diagnostics'
            : 'claude-desktop';
    const targetId = activeProfile.id;
    void api
      .openWorkbenchSurface(targetId, mappedSurface)
      .then((updatedRt) => {
        if (activeProfileIdRef.current === targetId) {
          setRuntimeInfo(updatedRt);
        }
      })
      .catch(() => undefined);
  }, [activeProfile, api, effectiveView, isSectionActive]);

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
          message: formatBridgeErrorMessage(
            err,
            t('打开独立窗口失败', 'Failed to open isolated window'),
          ),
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
          message: formatBridgeErrorMessage(
            err,
            t('关闭独立窗口失败', 'Failed to close isolated window'),
          ),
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
      const detail = formatBridgeErrorMessage(
        err,
        t('无法打开窗口', 'Unable to open window'),
      );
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
        setExplorerError(
          formatBridgeErrorMessage(err, t('读取目录失败', 'Failed to read directory')),
        );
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
        setExplorerError(formatBridgeErrorMessage(err, t('读取文件失败', 'Failed to read file')));
      }
    } finally {
      if (reqId === fileReqSeqRef.current && activeProfileIdRef.current === targetProfileId) {
        setLoadingFile(false);
      }
    }
  };

  if (!activeProfile) {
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
          </div>
        </header>
        <div role="status" className="empty-state">
          <div className="empty-state__icon" aria-hidden="true">
            <Monitor size={26} />
          </div>
          <h2 className="empty-state__title">
            {isEn ? (
              'No Isolated Profiles Yet'
            ) : (
              <>
                暂无隔离环境<span className="sr-only"> (0 Isolated Profiles)</span>
              </>
            )}
          </h2>
          {onBackToProfiles ? (
            <button
              type="button"
              className="btn btn--primary"
              data-testid="workbench-empty-back-btn"
              onClick={onBackToProfiles}
            >
              <ArrowLeft size={14} aria-hidden="true" />
              {t('返回环境管理', 'Back to Profiles')}
            </button>
          ) : null}
        </div>
      </section>
    );
  }

  const breadcrumbSegments = explorerRelPath ? explorerRelPath.split('/').filter(Boolean) : [];
  const isActiveBusy = Boolean(busyProfileIds?.has(activeProfile.id));
  const activeRuntimeInfo =
    runtimeInfo && runtimeInfo.profileId === activeProfile.id ? runtimeInfo : null;
  const activeDiagnostics =
    diagnostics && diagnostics.profile.id === activeProfile.id ? diagnostics : null;
  const activeIsolatedWindowInfo =
    isolatedWindowInfo && isolatedWindowInfo.profileId === activeProfile.id
      ? isolatedWindowInfo
      : null;
  const activeWindowError =
    windowError && windowError.profileId === activeProfile.id ? windowError.message : null;
  const isActiveWindowBusy = busyWindowProfileIds.has(activeProfile.id);

  const currentSensitiveTokens: string[] = [];
  for (const m of activeProfile.authorizedMounts) {
    if (m.hostPath) {
      currentSensitiveTokens.push(...deriveSensitivePathPrefixes(m.hostPath));
    }
  }
  if (activeRuntimeInfo?.vncWsToken) {
    currentSensitiveTokens.push(activeRuntimeInfo.vncWsToken);
  }
  if (activeRuntimeInfo?.vncAuthPassword) {
    currentSensitiveTokens.push(activeRuntimeInfo.vncAuthPassword);
  }
  if (activeRuntimeInfo?.bundleDir) {
    currentSensitiveTokens.push(...deriveSensitivePathPrefixes(activeRuntimeInfo.bundleDir));
  }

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
          : formatBridgeErrorMessage(err, t('复制容器路径失败', 'Failed to copy guest path')),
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
          : formatBridgeErrorMessage(err, t('复制文件内容失败', 'Failed to copy file content')),
      );
    }
  };

  const handleCopyRedactedDiagnostics = async () => {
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
      const reason = formatBridgeErrorMessage(err);
      announceDiagCopyFeedback(
        t(
          `复制脱敏诊断 JSON 失败：${reason}`,
          `Failed to copy diagnostic JSON: ${reason}`,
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
  const effectiveScale = resolveEffectiveDisplayScale(activeProfile.fingerprint.display);
  const isBrowserPaneVisible = Boolean(isSectionActive && effectiveView === 'browser');
  const isDesktopPaneVisible = Boolean(isSectionActive && effectiveView === 'claude-desktop');
  const isTerminalPaneVisible = Boolean(isSectionActive && effectiveView === 'claude-code');
  const effectiveHasOverlay = Boolean(
    hasModalOverlay || guestOutboxOpen || headerTranslatorSettingsOpen,
  );

  return (
    <section
      aria-label={t('隔离工作台主视口', 'Isolated Workbench Main Viewport')}
      className="wb-keepalive-host"
      data-testid="active-workbench-host"
    >
      {/* Floating Guest File Outbox Overlay Drawer (never shifts VNC / Browser / Terminal stage) */}
      {canUseGuestOutbox && guestOutboxOpen ? (
        <GuestFileOutboxDrawer
          open={guestOutboxOpen}
          profileId={activeProfile.id}
          profileName={activeProfile.name}
          api={safeApi}
          overlayMode={true}
          onClose={() => setGuestOutboxOpen(false)}
        />
      ) : null}

      {/* =====================================================================
          Keep-Alive Pane 1: 工作台总览 ('overview')
          ===================================================================== */}
      <div
        className={
          effectiveView === 'overview'
            ? 'wb-keepalive-pane wb-keepalive-pane--active wb-keepalive-pane--scroll'
            : 'wb-keepalive-pane wb-keepalive-pane--hidden'
        }
        data-testid="wb-pane-overview"
        aria-hidden={effectiveView !== 'overview'}
      >
        <div className="wb-overview-stack">
          {/* 1. Environment Summary Header + Quick Actions */}
          <header className="page-header wb-overview-header">
            <div className="cell-stack" style={{ gap: '0.25rem' }}>
              <div className="badge-row">
                <span
                  className="accent-dot"
                  style={{ backgroundColor: activeProfile.accentColor }}
                  aria-hidden="true"
                />
                <h1 id="wb-heading" className="page-title">
                  {activeProfile.name}
                </h1>
                <span className="badge mono">{activeProfile.fingerprint.hostname}</span>
                <span
                  className={
                    activeProfile.status === 'running'
                      ? 'badge badge--ok'
                      : activeProfile.status === 'verifying_egress' ||
                          activeProfile.status === 'provisioning'
                        ? 'badge badge--cyan'
                        : activeProfile.status === 'stopping'
                          ? 'badge badge--warn'
                          : activeProfile.status === 'error'
                            ? 'badge badge--err'
                            : 'badge'
                  }
                >
                  {activeProfile.status === 'running'
                    ? t('运行中', 'Running')
                    : activeProfile.status === 'verifying_egress'
                      ? t('核验中', 'Verifying')
                      : activeProfile.status === 'provisioning'
                        ? t('启动中', 'Starting')
                        : activeProfile.status === 'stopping'
                          ? t('停止中', 'Stopping')
                          : activeProfile.status === 'error'
                            ? t('异常', 'Error')
                            : t('已停止', 'Stopped')}
                </span>
                <span className="badge mono">{activeProfile.runtimeMode}</span>
              </div>
            </div>

            <div className="toolbar-group">
              {canUseGuestOutbox ? (
                <button
                  type="button"
                  className="btn btn--sm"
                  data-testid="workbench-guest-outbox-btn"
                  aria-pressed={guestOutboxOpen}
                  onClick={() => setGuestOutboxOpen((prev) => !prev)}
                >
                  <FolderArchive size={13} aria-hidden="true" />
                  {t('文件箱', 'File Outbox')}
                </button>
              ) : null}

              {canUseSnapshotsOrUpdater ? (
                <button
                  type="button"
                  className="btn btn--sm"
                  data-testid="workbench-snapshots-updater-btn"
                  onClick={() => {
                    if (
                      snapshotsSectionRef.current &&
                      typeof snapshotsSectionRef.current.scrollIntoView === 'function'
                    ) {
                      snapshotsSectionRef.current.scrollIntoView({
                        behavior: 'smooth',
                        block: 'nearest',
                      });
                    }
                  }}
                >
                  <Archive size={13} aria-hidden="true" />
                  {t('快照与升级', 'Snapshots & Updates')}
                </button>
              ) : null}

              <button
                type="button"
                className="btn btn--sm"
                data-testid="workbench-translation-toggle-btn"
                aria-pressed={headerTranslatorOpen}
                onClick={() => setHeaderTranslatorOpen((prev) => !prev)}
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
          </header>

          {headerTranslatorOpen ? (
            <TranslationDrawer
              profileId={activeProfile.id}
              profileName={activeProfile.name}
              surface="isolated-web"
              api={api}
              allowSettingsModal={true}
              onSettingsModalOpenChange={setHeaderTranslatorSettingsOpen}
            />
          ) : null}

          {/* 2. 4-Metric Isolation Card */}
          <div className="grid-4" data-testid="workbench-overview-metrics">
            <div className="kv-item">
              <span className="kv-item__key">{t('虚拟显示器', 'Virtual Display')}</span>
              <span className="kv-item__val">
                {activeProfile.fingerprint.display.screenWidth}×
                {activeProfile.fingerprint.display.screenHeight} @{effectiveScale}x
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">{t('出口 IP 与国家', 'Exit IP & Country')}</span>
              <span className="kv-item__val">
                {activeProfile.geo.resolvedExitIp ?? t('待核验', 'Pending')} (
                {activeProfile.geo.resolvedCountryCode ?? '--'}) · :
                {activeProfile.proxy.dedicatedMixedPort}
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
                {t('统一隔离账户 (WORKSPACE_USER)', 'Isolated Account (WORKSPACE_USER)')}
              </span>
              <span
                className="kv-item__val"
                title={`${activeProfile.fingerprint.guestUsers.workspaceUser} (${activeProfile.fingerprint.guestUsers.workspaceHome}) · ${activeRuntimeInfo?.appliedEnv.LANG ?? activeProfile.geo.resolvedLocale}`}
              >
                {activeProfile.fingerprint.guestUsers.workspaceUser} ·{' '}
                {activeRuntimeInfo?.appliedEnv.LANG ?? activeProfile.geo.resolvedLocale}
              </span>
            </div>
          </div>

          {/* 3. Jailed Project Mounts & Read-Only Sandbox Explorer */}
          <div className="card" data-testid="workbench-overview-mounts">
            <div className="card__header">
              <div>
                <h2 className="card__title">
                  <FolderLock size={15} aria-hidden="true" />{' '}
                  {isEn ? (
                    'Project Mounts'
                  ) : (
                    <>
                      项目挂载
                      <span className="sr-only"> (Jailed Mounts &amp; Explorer)</span>
                    </>
                  )}
                </h2>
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
              <span className="field__hint">
                {t('未挂载宿主机目录', 'No host directories mounted')}
              </span>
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

                {selectedMountAlias ? (
                  <div className="file-explorer" aria-label="Jailed Project File Explorer">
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
                        <span className="sr-only">
                          Host path redacted · Jailed read-only explorer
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
                            const isSelectedFile = filePreview?.guestPath === entry.guestPath;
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
                            {t('选择左侧文件预览', 'Select a file to preview')}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                ) : null}
              </>
            )}
          </div>

          {/* 4. Snapshots & Guest Package Updater */}
          {canUseSnapshotsOrUpdater ? (
            <div ref={snapshotsSectionRef}>
              <SnapshotsAndGuestUpdaterPanel
                key={activeProfile.id}
                profile={activeProfile}
                api={safeApi}
                isProfileBusy={isActiveBusy}
                onStateChanged={onStateChanged}
              />
            </div>
          ) : null}

          {/* 5. Security Preflight Checks & Redacted Hardware/Env Diagnostics */}
          <div className="card" data-testid="workbench-overview-diagnostics">
            <div className="card__header">
              <h2 className="card__title">
                {isEn ? (
                  '5-Point Security Diagnostics & Clean-Room Env'
                ) : (
                  <>
                    五项强制安全基线与净室环境变量审计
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

            {activeRuntimeInfo && Object.keys(activeRuntimeInfo.appliedEnv).length > 0 ? (
              <div className="kv-list" data-testid="workbench-applied-env-list">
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

            <details className="workbench-telemetry-details">
              <summary className="workbench-telemetry-summary">
                {t(
                  '查看底层隔离硬件身份摘要与外部独立窗口控制',
                  'View Isolated Guest Hardware Summary & External Window Controls',
                )}
              </summary>
              <div className="cell-stack" style={{ gap: '0.65rem' }}>
                <pre className="code-pre">
                  {[
                    `# Isolated Guest Desktop Session (${activeProfile.runtimeMode})`,
                    `Host Machine-ID : ${activeProfile.fingerprint.machineId}`,
                    `SMBIOS Hardware : ${activeProfile.fingerprint.smbios.vendor} ${activeProfile.fingerprint.smbios.productModel} (SN: ${activeProfile.fingerprint.smbios.systemSerial})`,
                    `USB Audio Sink  : ${activeProfile.fingerprint.audioDevice.description} (${activeProfile.fingerprint.audioDevice.sinkName})`,
                    `Workspace User  : ${activeProfile.fingerprint.guestUsers.workspaceUser} (${activeProfile.fingerprint.guestUsers.workspaceHome})`,
                    `Active Surfaces : ${activeRuntimeInfo?.activeSurfaces.join(', ') || 'claude-desktop'}`,
                    ...(activeRuntimeInfo?.bundleDir
                      ? [
                          `Firewall Config : ${redactHostHomeForDisplay(activeRuntimeInfo.bundleDir)}/nftables.conf`,
                        ]
                      : []),
                  ].join('\n')}
                </pre>

                <div className="toolbar-group">
                  <button
                    type="button"
                    className="btn btn--sm"
                    disabled={isActiveWindowBusy || isActiveBusy}
                    onClick={() => void handleOpenIsolatedWindow('claude-web')}
                  >
                    <AppWindow size={13} aria-hidden="true" />
                    {t('打开 Claude.ai 独立隔离窗口', 'Open Claude.ai Window')}
                  </button>
                  <button
                    type="button"
                    className="btn btn--sm"
                    disabled={isActiveWindowBusy || isActiveBusy}
                    onClick={() => void handleOpenIsolatedWindow('ip-check')}
                  >
                    <Globe size={13} aria-hidden="true" />
                    {t('出口 IP 核验', 'Verify Exit IP')}
                  </button>
                  <button
                    type="button"
                    className="btn btn--sm btn--danger"
                    disabled={isActiveWindowBusy || isActiveBusy || !activeIsolatedWindowInfo}
                    onClick={() => void handleCloseIsolatedWindow()}
                  >
                    <XCircle size={13} aria-hidden="true" />
                    {t('关闭独立窗口', 'Close Window')}
                  </button>
                </div>

                {activeWindowError ? (
                  <div role="alert" className="alert alert--error">
                    <AlertTriangle size={15} aria-hidden="true" />
                    <span>{activeWindowError}</span>
                  </div>
                ) : null}

                {activeIsolatedWindowInfo ? (
                  <div
                    className="telemetry-strip"
                    role="status"
                    aria-label="Isolated Window Live Telemetry"
                  >
                    <span className="badge badge--cyan mono">
                      Partition: {activeIsolatedWindowInfo.partition}
                    </span>
                    <span className="badge badge--ok mono">
                      TZ: {activeIsolatedWindowInfo.appliedTz}
                    </span>
                    <span className="badge badge--cyan mono">
                      Locale: {activeIsolatedWindowInfo.appliedLocale}
                    </span>
                    <span
                      className={
                        activeIsolatedWindowInfo.cdpOverridesApplied
                          ? 'badge badge--ok'
                          : 'badge badge--warn'
                      }
                    >
                      CDP Overrides:{' '}
                      {activeIsolatedWindowInfo.cdpOverridesApplied ? 'Active' : 'Inactive'}
                    </span>
                    <span className="badge mono">
                      Proxy Port: :{activeIsolatedWindowInfo.proxyPort}
                    </span>
                  </div>
                ) : null}
              </div>
            </details>
          </div>
        </div>
      </div>

      {/* =====================================================================
          Keep-Alive Pane 2: 浏览器 ('browser')
          ===================================================================== */}
      <div
        className={
          effectiveView === 'browser'
            ? 'wb-keepalive-pane wb-keepalive-pane--active wb-keepalive-pane--bleed'
            : 'wb-keepalive-pane wb-keepalive-pane--hidden'
        }
        data-testid="wb-pane-browser"
        aria-hidden={effectiveView !== 'browser'}
      >
        <EmbeddedBrowserView
          key={activeProfile.id}
          profile={activeProfile}
          api={api}
          isVisible={isBrowserPaneVisible}
          hasModalOverlay={effectiveHasOverlay}
          layoutShiftKey={layoutShiftKey}
          browserState={embeddedBrowserState}
          isProfileBusy={isActiveBusy}
          onBrowserStateChange={onEmbeddedBrowserStateChange}
          onOpenIsolatedWindow={(target) => void handleOpenIsolatedWindow(target)}
          onLaunchProfile={() => onLaunchProfile(activeProfile.id)}
          onVerifyEgress={onVerifyEgress}
        />
      </div>

      {/* =====================================================================
          Keep-Alive Pane 3: Claude Desktop ('claude-desktop') — Streamlined VNC
          ===================================================================== */}
      <div
        className={
          effectiveView === 'claude-desktop'
            ? 'wb-keepalive-pane wb-keepalive-pane--active wb-keepalive-pane--bleed'
            : 'wb-keepalive-pane wb-keepalive-pane--hidden'
        }
        data-testid="wb-pane-claude-desktop"
        aria-hidden={effectiveView !== 'claude-desktop'}
      >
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
          pixelRatio={effectiveScale}
          api={api}
          isRunning={activeProfile.status === 'running'}
          isVisible={isDesktopPaneVisible}
          autoConnect={true}
          compactManagedControls={true}
          streamlinedWorkbenchMode={true}
          onLaunchRuntime={
            activeProfile.status !== 'running' && !isActiveBusy
              ? () => onLaunchProfile(activeProfile.id)
              : undefined
          }
          extraToolbarActions={
            canUseGuestOutbox ? (
              <button
                type="button"
                className="pill-btn"
                data-testid="vnc-toolbar-guest-outbox-btn"
                aria-pressed={guestOutboxOpen}
                onClick={() => setGuestOutboxOpen((prev) => !prev)}
                title={t('展开/收起虚拟机文件箱', 'Toggle Guest File Outbox')}
              >
                <FolderArchive size={11} aria-hidden="true" />{' '}
                {t('文件箱', 'File Outbox')}
              </button>
            ) : null
          }
          onOpenPopout={
            activeProfile.status === 'running'
              ? () => handleOpenVncPopout(activeProfile.id)
              : undefined
          }
        />
      </div>

      {/* =====================================================================
          Keep-Alive Pane 4: Claude Code 终端 ('claude-code')
          ===================================================================== */}
      <div
        className={
          effectiveView === 'claude-code'
            ? 'wb-keepalive-pane wb-keepalive-pane--active wb-keepalive-pane--bleed'
            : 'wb-keepalive-pane wb-keepalive-pane--hidden'
        }
        data-testid="wb-pane-claude-code"
        aria-hidden={effectiveView !== 'claude-code'}
      >
        <EmbeddedTerminalView
          key={activeProfile.id}
          profile={activeProfile}
          runtimeInfo={activeRuntimeInfo}
          api={api}
          isVisible={isTerminalPaneVisible}
          isProfileBusy={isActiveBusy}
          onLaunchProfile={onLaunchProfile}
          redactHostPath={redactHostHomeForDisplay}
          sanitizeErrorText={(raw) =>
            sanitizeDiagnosticText(raw, currentSensitiveTokens) ?? raw
          }
        />
      </div>
    </section>
  );
}
