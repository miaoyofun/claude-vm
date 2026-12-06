import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  resolveEffectiveDisplayScale,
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
          <button
            type="button"
            className="btn btn--sm"
            onClick={() => void refreshSession({ silent: false })}
          >
            <RefreshCw size={11} aria-hidden="true" />
            {t('重试', 'Retry')}
          </button>
        </header>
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
      />
    </div>
  );
}
