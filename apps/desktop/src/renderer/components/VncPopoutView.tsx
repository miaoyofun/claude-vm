import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUp,
  CheckCircle2,
  Download,
  FileText,
  Folder,
  FolderArchive,
  RefreshCw,
  Save,
  X,
} from 'lucide-react';
import {
  resolveEffectiveDisplayScale,
  type ClaudeDeckBridgeApi,
  type GuestFileEntry,
  type GuestFileRoot,
  type Profile,
  type RuntimeInstanceInfo,
} from '@claudedeck/shared';
import { getBridgeApi } from '../bridge/mock-bridge.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { VncCanvasViewer } from './VncCanvasViewer.js';

export interface VncPopoutViewProps {
  profileId: string;
}

export type VncPopoutErrorCode = 'not_found' | 'not_running' | 'custom' | null;

const COLOR_SCHEME_STORAGE_KEY = 'claudedeck:color-scheme';

function formatOutboxBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  if (size < 1024 * 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(2)} MB`;
  return `${(size / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatOutboxTimestamp(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString([], {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export interface GuestFileOutboxDrawerProps {
  open: boolean;
  profileId: string;
  profileName?: string;
  api: Partial<ClaudeDeckBridgeApi>;
  overlayMode?: boolean;
  onClose: () => void;
}

export function GuestFileOutboxDrawer({
  open,
  profileId,
  profileName,
  api,
  overlayMode = false,
  onClose,
}: GuestFileOutboxDrawerProps) {
  const { t } = useUiLanguage();
  const [root, setRoot] = useState<GuestFileRoot>('downloads');
  const [subpath, setSubpath] = useState('');
  const [entries, setEntries] = useState<GuestFileEntry[]>([]);
  const [loadingList, setLoadingList] = useState(false);
  const [pullingKey, setPullingKey] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [pullBanner, setPullBanner] = useState<string | null>(null);
  const reqSeqRef = useRef(0);

  const loadEntries = useCallback(
    async (targetRoot: GuestFileRoot, targetSubpath: string) => {
      if (typeof api.listGuestFiles !== 'function') {
        setErrorMsg(
          t('当前运行桥接未启用虚拟机文件箱接口。', 'Guest file outbox bridge API is unavailable.'),
        );
        return;
      }
      const reqId = ++reqSeqRef.current;
      setLoadingList(true);
      setErrorMsg(null);
      try {
        const res = await api.listGuestFiles({
          profileId,
          root: targetRoot,
          subpath: targetSubpath,
        });
        if (reqId !== reqSeqRef.current) return;
        setEntries(res.entries);
      } catch (err) {
        if (reqId !== reqSeqRef.current) return;
        const raw = err instanceof Error ? err.message : String(err);
        setErrorMsg(raw.replace(/^Error invoking remote method '[^']+':\s*(?:Error:\s*)?/i, ''));
        setEntries([]);
      } finally {
        if (reqId === reqSeqRef.current) {
          setLoadingList(false);
        }
      }
    },
    [api, profileId, t],
  );

  useEffect(() => {
    if (!open) {
      reqSeqRef.current += 1;
      return;
    }
    void loadEntries(root, subpath);
  }, [open, profileId, root, subpath, loadEntries]);

  useEffect(() => {
    setSubpath('');
    setEntries([]);
    setPullBanner(null);
    setErrorMsg(null);
  }, [profileId]);

  useEffect(() => {
    if (!open || !overlayMode || typeof window === 'undefined') return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, open, overlayMode]);

  if (!open || typeof api.listGuestFiles !== 'function') {
    return null;
  }

  const parentSubpath = subpath
    .split('/')
    .filter(Boolean)
    .slice(0, -1)
    .join('/');

  const handlePull = async (entry: GuestFileEntry, askDestination: boolean) => {
    if (typeof api.pullGuestFile !== 'function' || pullingKey !== null) return;
    const opKey = `${entry.relativePath}:${askDestination ? 'saveas' : 'pull'}`;
    setPullingKey(opKey);
    setErrorMsg(null);
    setPullBanner(null);
    try {
      const res = await api.pullGuestFile({
        profileId,
        root,
        relativePath: entry.relativePath,
        revealInFolder: true,
        askDestination,
      });
      if (res.ok) {
        const shortHash = (res.sha256 || '').slice(0, 8);
        setPullBanner(
          t(
            `已保存 ${res.savedFileName} (${shortHash})`,
            `Saved ${res.savedFileName} (${shortHash})`,
          ),
        );
      } else {
        setPullBanner(t('已取消保存', 'Save cancelled'));
      }
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      setErrorMsg(raw.replace(/^Error invoking remote method '[^']+':\s*(?:Error:\s*)?/i, ''));
    } finally {
      setPullingKey(null);
    }
  };

  const displayRootPrefix = root === 'downloads' ? '~/Downloads' : '/workspace';
  const displayPath = subpath ? `${displayRootPrefix}/${subpath}` : displayRootPrefix;

  return (
    <aside
      className="card"
      role="region"
      aria-label={t('虚拟机文件箱 (Guest File Outbox)', 'Guest File Outbox')}
      data-testid="guest-file-outbox-drawer"
      style={
        overlayMode
          ? {
              position: 'fixed',
              insetBlockStart: '2.75rem',
              insetInlineEnd: '0.75rem',
              inlineSize: 'min(520px, calc(100vw - 1.5rem))',
              maxBlockSize: 'calc(100dvh - 3.5rem)',
              display: 'flex',
              flexDirection: 'column',
              gap: '0.6rem',
              padding: '0.85rem',
              zIndex: 60,
              boxShadow: '0 16px 40px rgba(0, 0, 0, 0.45)',
              overflow: 'hidden',
            }
          : {
              display: 'flex',
              flexDirection: 'column',
              gap: '0.6rem',
              padding: '0.85rem',
            }
      }
    >
      <div className="card__header" style={{ gap: '0.5rem', flexWrap: 'wrap' }}>
        <div className="badge-row">
          <FolderArchive size={15} aria-hidden="true" />
          <strong className="card__title">
            {t('文件箱 · 虚拟机产物取回', 'Guest File Outbox')}
            {profileName ? ` (${profileName})` : ''}
          </strong>
        </div>
        <div className="toolbar-group">
          <div className="toolbar-group" role="group" aria-label={t('目录源切换', 'Guest root directory')}>
            <button
              type="button"
              className="pill-btn"
              data-testid="guest-outbox-root-downloads"
              aria-pressed={root === 'downloads'}
              onClick={() => {
                if (root !== 'downloads') {
                  setRoot('downloads');
                  setSubpath('');
                }
              }}
            >
              {t('Downloads (下载目录)', 'Downloads')}
            </button>
            <button
              type="button"
              className="pill-btn"
              data-testid="guest-outbox-root-workspace"
              aria-pressed={root === 'workspace'}
              onClick={() => {
                if (root !== 'workspace') {
                  setRoot('workspace');
                  setSubpath('');
                }
              }}
            >
              {t('workspace (工作区)', 'workspace')}
            </button>
          </div>
          <button
            type="button"
            className="btn btn--sm"
            disabled={loadingList}
            onClick={() => void loadEntries(root, subpath)}
            title={t('刷新文件列表', 'Refresh file list')}
          >
            <RefreshCw size={12} aria-hidden="true" />
            {t('刷新', 'Refresh')}
          </button>
          <button
            type="button"
            className="btn btn--sm"
            onClick={onClose}
            aria-label={t('关闭文件箱', 'Close file outbox')}
          >
            <X size={13} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '0.5rem',
          flexWrap: 'wrap',
        }}
      >
        <div className="badge-row" style={{ minInlineSize: 0 }}>
          {subpath ? (
            <button
              type="button"
              className="btn btn--sm"
              data-testid="guest-outbox-up-btn"
              onClick={() => setSubpath(parentSubpath)}
            >
              <ArrowUp size={12} aria-hidden="true" />
              {t('返回上级', 'Up')}
            </button>
          ) : null}
          <span className="badge badge--cyan mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
            {displayPath}
          </span>
        </div>
        <span className="field__hint">
          {t('单向安全取回 · 自动校验 SHA-256', 'Safe host pull · SHA-256 verified')}
        </span>
      </div>

      {pullBanner ? (
        <div
          role="status"
          aria-live="polite"
          className="alert alert--ok"
          data-testid="guest-outbox-pull-toast"
          style={{ padding: '0.45rem 0.65rem', fontSize: '0.8rem' }}
        >
          <CheckCircle2 size={14} aria-hidden="true" />
          <span>{pullBanner}</span>
        </div>
      ) : null}

      {errorMsg ? (
        <div
          role="alert"
          className="alert alert--error"
          style={{ padding: '0.45rem 0.65rem', fontSize: '0.8rem' }}
        >
          <AlertTriangle size={14} aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      ) : null}

      <div
        style={{
          overflowY: 'auto',
          maxBlockSize: overlayMode ? 'min(420px, 58dvh)' : '280px',
          display: 'flex',
          flexDirection: 'column',
          gap: '0.35rem',
        }}
      >
        {loadingList ? (
          <span className="field__hint" style={{ padding: '0.75rem 0.25rem' }}>
            {t('正在读取虚拟机目录...', 'Listing guest files...')}
          </span>
        ) : entries.length === 0 ? (
          <span className="field__hint" style={{ padding: '0.75rem 0.25rem' }}>
            {t(
              '当前目录暂无文件。在虚拟机浏览器下载或 Claude 生成的文件将显示在此处。',
              'Directory is empty. Files downloaded or generated inside the VM will appear here.',
            )}
          </span>
        ) : (
          entries.map((entry) => {
            const isDir = entry.kind === 'dir';
            const pullKey = `${entry.relativePath}:pull`;
            const saveAsKey = `${entry.relativePath}:saveas`;
            return (
              <div
                key={entry.relativePath}
                className="check-row"
                data-testid="guest-outbox-entry"
                style={{ padding: '0.45rem 0.6rem', gap: '0.5rem', flexWrap: 'wrap' }}
              >
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.45rem',
                    minInlineSize: 0,
                    flex: 1,
                  }}
                >
                  {isDir ? (
                    <Folder size={14} style={{ color: 'var(--accent-cyan)', flexShrink: 0 }} aria-hidden="true" />
                  ) : (
                    <FileText size={14} style={{ color: 'var(--text-muted)', flexShrink: 0 }} aria-hidden="true" />
                  )}
                  {isDir ? (
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => setSubpath(entry.relativePath)}
                      style={{ fontWeight: 600 }}
                    >
                      <span className="mono">{entry.name}/</span>
                    </button>
                  ) : (
                    <span
                      className="mono"
                      title={entry.name}
                      style={{
                        fontSize: '0.8rem',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {entry.name}
                    </span>
                  )}
                  <span className="badge mono">
                    {isDir ? 'DIR' : formatOutboxBytes(entry.sizeBytes)}
                  </span>
                  <span className="field__hint mono" style={{ fontSize: '0.72rem' }}>
                    {formatOutboxTimestamp(entry.modifiedAt)}
                  </span>
                </div>

                {isDir ? (
                  <button
                    type="button"
                    className="btn btn--sm"
                    onClick={() => setSubpath(entry.relativePath)}
                  >
                    {t('打开目录', 'Open')}
                  </button>
                ) : (
                  <div className="toolbar-group" style={{ gap: '0.3rem' }}>
                    <button
                      type="button"
                      className="btn btn--sm btn--primary"
                      disabled={pullingKey !== null || typeof api.pullGuestFile !== 'function'}
                      onClick={() => void handlePull(entry, false)}
                    >
                      <Download size={12} aria-hidden="true" />
                      {pullingKey === pullKey
                        ? t('取回中…', 'Pulling…')
                        : t('取回宿主机', 'Pull to Host')}
                    </button>
                    <button
                      type="button"
                      className="btn btn--sm"
                      disabled={pullingKey !== null || typeof api.pullGuestFile !== 'function'}
                      onClick={() => void handlePull(entry, true)}
                    >
                      <Save size={12} aria-hidden="true" />
                      {pullingKey === saveAsKey
                        ? t('保存中…', 'Saving…')
                        : t('另存为…', 'Save As…')}
                    </button>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
}

function syncPopoutColorSchemeFromStorage(): void {
  if (typeof document === 'undefined' || !document.head) {
    return;
  }
  let raw: string | null = null;
  try {
    raw = typeof window !== 'undefined' ? window.localStorage?.getItem(COLOR_SCHEME_STORAGE_KEY) : null;
  } catch {
    raw = null;
  }
  let meta = document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) {
    meta = document.createElement('meta');
    meta.name = 'color-scheme';
    document.head.appendChild(meta);
  }
  meta.content = raw === 'light' ? 'light' : raw === 'dark' ? 'dark' : 'light dark';
}

/**
 * Full-bleed dedicated macOS/desktop window hosting a single profile's isolated
 * Linux Claude Desktop VNC viewport with automatic in-memory token + VncAuth connection.
 */
export function VncPopoutView({ profileId }: VncPopoutViewProps) {
  const { t } = useUiLanguage();
  const api = useMemo(() => getBridgeApi(), []);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [runtimeInfo, setRuntimeInfo] = useState<RuntimeInstanceInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorCode, setErrorCode] = useState<VncPopoutErrorCode>(null);
  const [customError, setCustomError] = useState<string | null>(null);
  const [reconnectSignal, setReconnectSignal] = useState(0);
  const [outboxOpen, setOutboxOpen] = useState(false);

  const safeApi = api as Partial<ClaudeDeckBridgeApi>;
  const isCompanionOnlyMode =
    typeof window !== 'undefined' &&
    new URLSearchParams(window.location.search).get('view') === 'translator-companion';
  const canUseGuestOutbox =
    !isCompanionOnlyMode && typeof safeApi.listGuestFiles === 'function';

  const initialLoadedRef = useRef(false);
  const runtimeInfoRef = useRef<RuntimeInstanceInfo | null>(null);
  const prevProfileStatusRef = useRef<Profile['status'] | null>(null);
  const reqSeqRef = useRef(0);

  runtimeInfoRef.current = runtimeInfo;

  useEffect(() => {
    syncPopoutColorSchemeFromStorage();
    const handleStorage = (event: StorageEvent) => {
      if (event.key !== null && event.key !== COLOR_SCHEME_STORAGE_KEY) {
        return;
      }
      syncPopoutColorSchemeFromStorage();
    };
    window.addEventListener('storage', handleStorage);
    return () => {
      window.removeEventListener('storage', handleStorage);
    };
  }, []);

  useEffect(() => {
    initialLoadedRef.current = false;
    prevProfileStatusRef.current = null;
    return () => {
      reqSeqRef.current += 1;
    };
  }, [profileId]);

  const refreshSession = useCallback(
    async (options?: { silent?: boolean }) => {
      const silent = Boolean(options?.silent);
      const reqId = ++reqSeqRef.current;

      if (!silent) {
        setLoading(true);
        setErrorCode(null);
        setCustomError(null);
      }

      try {
        const [profiles, status] = await Promise.all([
          api.listProfiles(),
          api.getRuntimeStatus(profileId),
        ]);
        if (reqId !== reqSeqRef.current) {
          return;
        }

        const matched = profiles.find((p) => p.id === profileId) ?? null;
        const prevProfileStatus = prevProfileStatusRef.current;
        prevProfileStatusRef.current = matched?.status ?? null;
        const transitionedToRunning =
          prevProfileStatus !== null &&
          prevProfileStatus !== 'running' &&
          matched?.status === 'running';
        const hadMountedViewer = Boolean(runtimeInfoRef.current?.vncWsEndpoint);

        setProfile(matched);

        if (!matched) {
          setRuntimeInfo(null);
          setErrorCode('not_found');
          setCustomError(null);
        } else if (!status || status.status !== 'running' || !status.vncWsEndpoint) {
          setRuntimeInfo(status);
          setErrorCode('not_running');
          setCustomError(null);
        } else {
          setErrorCode(null);
          setCustomError(null);
          if (transitionedToRunning && hadMountedViewer) {
            setReconnectSignal((n) => n + 1);
          }
          setRuntimeInfo((prev) => {
            // Preserve an already healthy running session on silent background refreshes
            // unless the runtime stopped or VNC endpoint/credentials rotated (e.g. profile restart).
            if (
              silent &&
              !transitionedToRunning &&
              prev &&
              prev.status === 'running' &&
              prev.vncWsEndpoint &&
              prev.vncWsEndpoint === status.vncWsEndpoint &&
              prev.vncWsToken === status.vncWsToken &&
              prev.vncAuthPassword === status.vncAuthPassword
            ) {
              return prev;
            }
            return status;
          });
        }
      } catch (err) {
        if (reqId !== reqSeqRef.current) {
          return;
        }
        const prevRt = runtimeInfoRef.current;
        const hasHealthySession = Boolean(
          silent && prevRt && prevRt.status === 'running' && prevRt.vncWsEndpoint,
        );
        if (!hasHealthySession) {
          setErrorCode('custom');
          setCustomError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (reqId === reqSeqRef.current) {
          initialLoadedRef.current = true;
          if (!silent) {
            setLoading(false);
          }
        }
      }
    },
    [api, profileId],
  );

  useEffect(() => {
    void refreshSession({ silent: false });
  }, [refreshSession]);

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

    const flushSilentRefresh = async () => {
      scheduled = false;
      if (unmounted) return;
      if (!initialLoadedRef.current) {
        return;
      }
      if (inFlight) {
        rerunNeeded = true;
        return;
      }
      inFlight = true;
      try {
        do {
          rerunNeeded = false;
          await refreshSession({ silent: true });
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
        void flushSilentRefresh();
      });
    });

    return () => {
      unmounted = true;
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [api, refreshSession]);

  const resolvedErrorMessage =
    errorCode === 'not_found'
      ? t('未找到对应的隔离环境。', 'Isolated profile not found.')
      : errorCode === 'not_running'
        ? t(
            '该隔离环境的 Linux 桌面实例未运行或 VNC 通道尚未就绪，请在主控制台点击「启动」后重试。',
            'Isolated Linux desktop runtime is not running or VNC bridge is unavailable. Start the profile from the main console first.',
          )
        : errorCode === 'custom'
          ? (customError ?? t('桌面会话不可用。', 'Desktop session unavailable.'))
          : null;

  if (loading) {
    return (
      <div className="vnc-popout-shell vnc-popout-shell--center" data-testid="vnc-popout-shell">
        <header className="vnc-popout-titlebar" data-testid="vnc-popout-titlebar">
          <span className="vnc-popout-titlebar__title">
            Claude-VM · {profile?.name ?? 'Claude Desktop'}
          </span>
        </header>
        <div className="vnc-popout-center-body">
          <span className="field__hint">
            {t('正在连接隔离 Claude Desktop 桌面...', 'Connecting to isolated Claude Desktop...')}
          </span>
        </div>
      </div>
    );
  }

  if (errorCode || !profile || !runtimeInfo) {
    return (
      <div className="vnc-popout-shell vnc-popout-shell--center" data-testid="vnc-popout-shell">
        <header className="vnc-popout-titlebar" data-testid="vnc-popout-titlebar">
          <span className="vnc-popout-titlebar__title">
            Claude-VM · {profile?.name ?? 'Claude Desktop'}
          </span>
          <div className="toolbar-group">
            {canUseGuestOutbox && profile ? (
              <button
                type="button"
                className="btn btn--sm"
                data-testid="vnc-popout-outbox-btn"
                aria-pressed={outboxOpen}
                onClick={() => setOutboxOpen((prev) => !prev)}
              >
                <FolderArchive size={12} aria-hidden="true" />
                {t('文件箱', 'File Outbox')}
              </button>
            ) : null}
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => void refreshSession({ silent: false })}
            >
              <RefreshCw size={11} aria-hidden="true" />
              {t('重试', 'Retry')}
            </button>
          </div>
        </header>
        {canUseGuestOutbox && profile ? (
          <GuestFileOutboxDrawer
            open={outboxOpen}
            profileId={profile.id}
            profileName={profile.name}
            api={safeApi}
            overlayMode={true}
            onClose={() => setOutboxOpen(false)}
          />
        ) : null}
        <div className="vnc-popout-center-body">
          <div className="card" style={{ maxInlineSize: '460px', gap: '0.85rem' }}>
            <h1 className="card__title">
              Claude-VM · {profile?.name ?? 'Claude Desktop'}
            </h1>
            <p className="field__hint" style={{ margin: 0 }}>
              {resolvedErrorMessage ?? t('桌面会话不可用。', 'Desktop session unavailable.')}
            </p>
            <div>
              <button
                type="button"
                className="btn btn--sm btn--primary"
                onClick={() => void refreshSession({ silent: false })}
              >
                <RefreshCw size={12} aria-hidden="true" />
                {t('重新检测会话', 'Retry Session')}
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="vnc-popout-shell" data-testid="vnc-popout-shell">
      <VncCanvasViewer
        key={profile.id}
        profileId={profile.id}
        endpoint={runtimeInfo.vncEndpoint ?? null}
        wsEndpoint={runtimeInfo.vncWsEndpoint ?? null}
        wsToken={runtimeInfo.vncWsToken ?? null}
        autoVncPassword={runtimeInfo.vncAuthPassword ?? null}
        hostname={profile.fingerprint.hostname}
        profileName={profile.name}
        runtimeMode={profile.runtimeMode}
        screenWidth={profile.fingerprint.display.screenWidth}
        screenHeight={profile.fingerprint.display.screenHeight}
        pixelRatio={resolveEffectiveDisplayScale(profile.fingerprint.display)}
        api={api}
        isRunning={profile.status === 'running' && runtimeInfo.status === 'running'}
        autoConnect={true}
        reconnectSignal={reconnectSignal}
        popoutMode={true}
        extraToolbarActions={
          canUseGuestOutbox ? (
            <button
              type="button"
              className="pill-btn"
              data-testid="vnc-popout-outbox-btn"
              aria-pressed={outboxOpen}
              onClick={() => setOutboxOpen((prev) => !prev)}
              title={t(
                '打开虚拟机文件箱，浏览 ~/Downloads 与 /workspace 并取回文件到宿主机',
                'Open Guest File Outbox to pull files from ~/Downloads or /workspace to host',
              )}
            >
              <FolderArchive size={11} aria-hidden="true" />{' '}
              {t('文件箱', 'File Outbox')}
            </button>
          ) : undefined
        }
      />
      {canUseGuestOutbox ? (
        <GuestFileOutboxDrawer
          open={outboxOpen}
          profileId={profile.id}
          profileName={profile.name}
          api={safeApi}
          overlayMode={true}
          onClose={() => setOutboxOpen(false)}
        />
      ) : null}
    </div>
  );
}
