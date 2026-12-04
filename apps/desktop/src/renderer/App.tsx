import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Layers,
  MonitorPlay,
  Network,
  ShieldCheck,
} from 'lucide-react';
import type {
  Profile,
  ProxiesStateSnapshot,
  ResetIdentityMode,
} from '@claudedeck/shared';
import { getBridgeApi, isMockBridgeActive } from './bridge/mock-bridge.js';
import { ActiveWorkbenchView } from './components/ActiveWorkbenchView.js';
import { ProfileFormModal } from './components/ProfileFormModal.js';
import { ProfilesView } from './components/ProfilesView.js';
import { ProxyPoolView } from './components/ProxyPoolView.js';
import { SecurityGuardrailsView } from './components/SecurityGuardrailsView.js';

type ConsoleSection = 'profiles' | 'proxies' | 'workbenches' | 'guardrails';

interface BannerNotice {
  tone: 'ok' | 'error' | 'info';
  message: string;
}

const EMPTY_PROXIES_STATE: ProxiesStateSnapshot = {
  sources: [],
  nodes: [],
  chains: [],
  mihomoRunning: false,
  mihomoBinaryPath: null,
};

export function App() {
  const api = useMemo(() => getBridgeApi(), []);
  const [activeSection, setActiveSection] = useState<ConsoleSection>('profiles');
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [proxiesState, setProxiesState] = useState<ProxiesStateSnapshot>(EMPTY_PROXIES_STATE);
  const [busyProfileIds, setBusyProfileIds] = useState<Set<string>>(new Set());

  const [modalOpen, setModalOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);
  const [selectedWorkbenchProfileId, setSelectedWorkbenchProfileId] = useState<string | null>(null);
  const [notice, setNotice] = useState<BannerNotice | null>(null);

  const reloadAll = useCallback(async () => {
    try {
      const [loadedProfiles, loadedProxies] = await Promise.all([
        api.listProfiles(),
        api.getProxiesState(),
      ]);
      setProfiles(loadedProfiles);
      setProxiesState(loadedProxies);
    } catch (err) {
      setNotice({
        tone: 'error',
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }, [api]);

  useEffect(() => {
    void reloadAll();
  }, [reloadAll]);

  const markBusy = (profileId: string, busy: boolean) => {
    setBusyProfileIds((prev) => {
      const next = new Set(prev);
      if (busy) next.add(profileId);
      else next.delete(profileId);
      return next;
    });
  };

  const runningCount = useMemo(
    () => profiles.filter((p) => p.status === 'running').length,
    [profiles],
  );

  const handleSeedDemoSetup = async () => {
    try {
      const imported = await api.importProxyContent({
        sourceName: 'Demo Residential Pool',
        kind: 'uri-list',
        contentOrUrl: [
          'vless://3b219a01-9f30-4e82-9a11-77a9e0011223@sg-relay.edge-transit.example.net:443?security=tls&sni=cdn.example.net&type=ws#SG-Transit-Relay',
          'socks5://acct01:pass01@us-sjc.isp-egress.example.net:1080#US-SJC-Comcast-Residential',
        ].join('\n'),
      });
      setProxiesState(imported);

      if (profiles.length === 0 && imported.nodes.length > 0) {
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
        message: '已注入示例代理池与隔离环境配置，可点击「测出口」或「启动」验证完整隔离链路。',
      });
    } catch (err) {
      setNotice({
        tone: 'error',
        message: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const handleVerifyEgress = async (profileId: string) => {
    markBusy(profileId, true);
    try {
      const res = await api.verifyProfileEgress(profileId);
      await reloadAll();
      if (res.ok) {
        setNotice({
          tone: 'ok',
          message: `出口验证通过：Exit IP ${res.exitIp} (${res.countryCode}) · TZ 已锁定为 ${res.timezone} · Locale 锁定为 ${res.alignedLocale}`,
        });
      } else {
        setNotice({
          tone: 'error',
          message: `出口验证拦截 (Fail-Closed)：${res.error ?? 'Unknown proxy error'}`,
        });
      }
    } catch (err) {
      setNotice({
        tone: 'error',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      markBusy(profileId, false);
    }
  };

  const handleLaunchProfile = async (profileId: string) => {
    markBusy(profileId, true);
    try {
      await api.startProfileRuntime(profileId);
      await reloadAll();
      setSelectedWorkbenchProfileId(profileId);
      setActiveSection('workbenches');
      setNotice({
        tone: 'ok',
        message: '隔离运行环境已通过安全预检并启动，已切换至隔离工作台。',
      });
    } catch (err) {
      await reloadAll();
      setNotice({
        tone: 'error',
        message: `启动已被安全门禁阻断：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      markBusy(profileId, false);
    }
  };

  const handleStopProfile = async (profileId: string) => {
    markBusy(profileId, true);
    try {
      await api.stopProfileRuntime(profileId);
      await reloadAll();
      setNotice({
        tone: 'info',
        message: '隔离环境实例已安全停止。',
      });
    } catch (err) {
      setNotice({
        tone: 'error',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      markBusy(profileId, false);
    }
  };

  const handleCloneProfile = async (profileId: string) => {
    markBusy(profileId, true);
    try {
      const cloned = await api.cloneProfile(profileId);
      await reloadAll();
      setNotice({
        tone: 'ok',
        message: `已克隆环境 "${cloned.name}" 并重新生成全部反关联硬件指纹 (${cloned.fingerprint.hostname}) 与独立代理端口 (:${cloned.proxy.dedicatedMixedPort})。`,
      });
    } catch (err) {
      setNotice({
        tone: 'error',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      markBusy(profileId, false);
    }
  };

  const handleResetIdentity = async (profileId: string, mode: ResetIdentityMode) => {
    markBusy(profileId, true);
    try {
      const rotated = await api.resetProfileIdentity(profileId, mode);
      await reloadAll();
      setNotice({
        tone: 'ok',
        message: `已完成${mode === 'full' ? '全量净室重置 (Full Reset)' : '快速换机旋转 (Quick Reset)'}：新主机名 ${rotated.fingerprint.hostname} · 新 MAC ${rotated.fingerprint.macAddress}`,
      });
    } catch (err) {
      setNotice({
        tone: 'error',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      markBusy(profileId, false);
    }
  };

  const handleDeleteProfile = async (profileId: string) => {
    markBusy(profileId, true);
    try {
      await api.deleteProfile(profileId);
      await reloadAll();
      setNotice({
        tone: 'info',
        message: '隔离环境及关联加密凭据已移除。',
      });
    } catch (err) {
      setNotice({
        tone: 'error',
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      markBusy(profileId, false);
    }
  };

  return (
    <div className="app-shell">
      <aside className="nav-rail">
        <div>
          <div className="brand-box">
            <div className="brand-box__row">
              <span className="brand-mark" aria-hidden="true">
                <ShieldCheck size={18} />
              </span>
              <div>
                <p className="brand-title">ClaudeDeck</p>
              </div>
            </div>
            <p className="brand-caption">Anti-Detect Claude Console</p>
          </div>

          <nav aria-label="Primary Console Navigation" className="nav-list">
            <button
              type="button"
              className="nav-btn"
              aria-current={activeSection === 'profiles' ? 'page' : undefined}
              onClick={() => setActiveSection('profiles')}
            >
              <span className="nav-btn__left">
                <Layers size={16} aria-hidden="true" />
                <span className="nav-btn__labels">
                  <span className="nav-btn__zh">环境管理</span>
                  <span className="nav-btn__en">Profiles</span>
                </span>
              </span>
              <span className="badge">{profiles.length}</span>
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={activeSection === 'proxies' ? 'page' : undefined}
              onClick={() => setActiveSection('proxies')}
            >
              <span className="nav-btn__left">
                <Network size={16} aria-hidden="true" />
                <span className="nav-btn__labels">
                  <span className="nav-btn__zh">代理与链路</span>
                  <span className="nav-btn__en">Proxy Pool &amp; Chains</span>
                </span>
              </span>
              <span className="badge">{proxiesState.nodes.length}</span>
            </button>

            <button
              type="button"
              className="nav-btn"
              aria-current={activeSection === 'workbenches' ? 'page' : undefined}
              onClick={() => setActiveSection('workbenches')}
            >
              <span className="nav-btn__left">
                <MonitorPlay size={16} aria-hidden="true" />
                <span className="nav-btn__labels">
                  <span className="nav-btn__zh">隔离工作台</span>
                  <span className="nav-btn__en">Active Workbenches</span>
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
              onClick={() => setActiveSection('guardrails')}
            >
              <span className="nav-btn__left">
                <ShieldCheck size={16} aria-hidden="true" />
                <span className="nav-btn__labels">
                  <span className="nav-btn__zh">安全基线说明</span>
                  <span className="nav-btn__en">Security Guardrails</span>
                </span>
              </span>
            </button>
          </nav>
        </div>

        <div className="rail-footer" aria-label="Security Engine Telemetry">
          <div className="rail-status-row">
            <span className="field__hint">Routing Policy</span>
            <span className="badge badge--ok">MATCH,REJECT</span>
          </div>
          <div className="rail-status-row">
            <span className="field__hint">Guest Locale</span>
            <span className="badge badge--cyan">en_US.UTF-8</span>
          </div>
          <div className="rail-status-row">
            <span className="field__hint">Bridge Mode</span>
            <span className="badge">
              {isMockBridgeActive() ? 'In-Memory Preview' : 'Electron IPC'}
            </span>
          </div>
        </div>
      </aside>

      <main className="main-pane">
        {notice ? (
          <div
            role={notice.tone === 'error' ? 'alert' : 'status'}
            className={
              notice.tone === 'error'
                ? 'alert alert--error'
                : notice.tone === 'ok'
                  ? 'alert alert--ok'
                  : 'alert alert--info'
            }
          >
            {notice.tone === 'error' ? (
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
              关闭
            </button>
          </div>
        ) : null}

        {activeSection === 'profiles' ? (
          <ProfilesView
            profiles={profiles}
            proxyNodes={proxiesState.nodes}
            proxyChains={proxiesState.chains}
            busyProfileIds={busyProfileIds}
            onOpenCreateModal={() => {
              setEditingProfile(null);
              setModalOpen(true);
            }}
            onOpenEditModal={(prof) => {
              setEditingProfile(prof);
              setModalOpen(true);
            }}
            onLaunchProfile={(id) => void handleLaunchProfile(id)}
            onStopProfile={(id) => void handleStopProfile(id)}
            onOpenWorkbench={(id) => {
              setSelectedWorkbenchProfileId(id);
              setActiveSection('workbenches');
            }}
            onVerifyEgress={(id) => void handleVerifyEgress(id)}
            onCloneProfile={(id) => void handleCloneProfile(id)}
            onResetIdentity={(id, mode) => void handleResetIdentity(id, mode)}
            onDeleteProfile={(id) => void handleDeleteProfile(id)}
            onSeedDemoSetup={() => void handleSeedDemoSetup()}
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

        {activeSection === 'workbenches' ? (
          <ActiveWorkbenchView
            profiles={profiles}
            selectedProfileId={selectedWorkbenchProfileId}
            api={api}
            onSelectProfileId={setSelectedWorkbenchProfileId}
            onLaunchProfile={(id) => void handleLaunchProfile(id)}
            onStopProfile={(id) => void handleStopProfile(id)}
          />
        ) : null}

        {activeSection === 'guardrails' ? (
          <SecurityGuardrailsView profiles={profiles} proxiesState={proxiesState} />
        ) : null}
      </main>

      <ProfileFormModal
        open={modalOpen}
        editingProfile={editingProfile}
        proxyNodes={proxiesState.nodes}
        proxyChains={proxiesState.chains}
        api={api}
        onClose={() => setModalOpen(false)}
        onSaved={(saved) => {
          setEditingProfile((prev) => (prev && prev.id === saved.id ? saved : prev));
          void reloadAll();
        }}
      />
    </div>
  );
}
