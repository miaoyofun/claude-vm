import { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { Profile, RuntimeInstanceInfo } from '@claudedeck/shared';
import { getBridgeApi } from '../bridge/mock-bridge.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { VncCanvasViewer } from './VncCanvasViewer.js';

export interface VncPopoutViewProps {
  profileId: string;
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
  const [error, setError] = useState<string | null>(null);

  const loadSession = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [profiles, status] = await Promise.all([
        api.listProfiles(),
        api.getRuntimeStatus(profileId),
      ]);
      const matched = profiles.find((p) => p.id === profileId) ?? null;
      setProfile(matched);
      setRuntimeInfo(status);
      if (!matched) {
        setError(t('未找到对应的隔离环境。', 'Isolated profile not found.'));
      } else if (!status || status.status !== 'running' || !status.vncWsEndpoint) {
        setError(
          t(
            '该隔离环境的 Linux 桌面实例未运行或 VNC 通道尚未就绪，请在主控制台点击「启动」后重试。',
            'Isolated Linux desktop runtime is not running or VNC bridge is unavailable. Start the profile from the main console first.',
          ),
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [api, profileId, t]);

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

  if (loading) {
    return (
      <div className="vnc-popout-shell vnc-popout-shell--center">
        <span className="field__hint">
          {t('正在连接隔离 Claude Desktop 桌面...', 'Connecting to isolated Claude Desktop...')}
        </span>
      </div>
    );
  }

  if (error || !profile || !runtimeInfo) {
    return (
      <div className="vnc-popout-shell vnc-popout-shell--center">
        <div className="card" style={{ maxInlineSize: '460px', gap: '0.85rem' }}>
          <h1 className="card__title">Claude-VM · Claude Desktop</h1>
          <p className="field__hint" style={{ margin: 0 }}>
            {error ?? t('桌面会话不可用。', 'Desktop session unavailable.')}
          </p>
          <div>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              onClick={() => void loadSession()}
            >
              <RefreshCw size={12} aria-hidden="true" />
              {t('重新检测会话', 'Retry Session')}
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="vnc-popout-shell" data-testid="vnc-popout-shell">
      <VncCanvasViewer
        key={profile.id}
        endpoint={runtimeInfo.vncEndpoint ?? null}
        wsEndpoint={runtimeInfo.vncWsEndpoint ?? null}
        wsToken={runtimeInfo.vncWsToken ?? null}
        autoVncPassword={runtimeInfo.vncAuthPassword ?? null}
        hostname={profile.fingerprint.hostname}
        profileName={profile.name}
        runtimeMode={profile.runtimeMode}
        screenWidth={profile.fingerprint.display.screenWidth}
        screenHeight={profile.fingerprint.display.screenHeight}
        isRunning={runtimeInfo.status === 'running'}
        autoConnect={true}
        popoutMode={true}
      />
    </div>
  );
}
