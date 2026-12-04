import { useMemo, useState } from 'react';
import {
  Activity,
  Copy,
  Edit3,
  FolderLock,
  Globe,
  MonitorPlay,
  Play,
  Plus,
  RotateCcw,
  Shield,
  Sparkles,
  Square,
  Trash2,
} from 'lucide-react';
import type {
  Profile,
  ProxyChain,
  ProxyNode,
  ResetIdentityMode,
  RuntimeMode,
} from '@claudedeck/shared';

export interface ProfilesViewProps {
  profiles: readonly Profile[];
  proxyNodes: readonly ProxyNode[];
  proxyChains: readonly ProxyChain[];
  busyProfileIds: ReadonlySet<string>;
  onOpenCreateModal: () => void;
  onOpenEditModal: (profile: Profile) => void;
  onLaunchProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
  onOpenWorkbench: (profileId: string) => void;
  onVerifyEgress: (profileId: string) => void;
  onCloneProfile: (profileId: string) => void;
  onResetIdentity: (profileId: string, mode: ResetIdentityMode) => void;
  onDeleteProfile: (profileId: string) => void;
  onSeedDemoSetup: () => void;
}

const RUNTIME_LABELS: Readonly<Record<RuntimeMode, string>> = {
  'local-container': 'Local Container',
  'local-vm': 'Local VM',
  'remote-vps': 'Remote VPS',
  'preview-sandbox': 'Sandbox',
};

export function ProfilesView({
  profiles,
  proxyNodes,
  proxyChains,
  busyProfileIds,
  onOpenCreateModal,
  onOpenEditModal,
  onLaunchProfile,
  onStopProfile,
  onOpenWorkbench,
  onVerifyEgress,
  onCloneProfile,
  onResetIdentity,
  onDeleteProfile,
  onSeedDemoSetup,
}: ProfilesViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedGroup, setSelectedGroup] = useState<string>('ALL');

  const groups = useMemo(() => {
    const set = new Set<string>();
    for (const p of profiles) {
      set.add(p.group);
    }
    return Array.from(set).sort();
  }, [profiles]);

  const filteredProfiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return profiles.filter((p) => {
      if (selectedGroup !== 'ALL' && p.group !== selectedGroup) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        p.name,
        p.group,
        ...p.tags,
        p.fingerprint.hostname,
        p.fingerprint.macAddress,
        p.geo.resolvedExitIp ?? '',
        p.geo.resolvedCountryCode ?? '',
        p.geo.resolvedTimezone ?? '',
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [profiles, searchQuery, selectedGroup]);

  const resolveBoundProxyInfo = (
    profile: Profile,
  ): { name: string; missing: boolean } | null => {
    if (!profile.proxy.targetId) return null;
    if (profile.proxy.mode === 'node') {
      const node = proxyNodes.find((n) => n.id === profile.proxy.targetId);
      return node ? { name: node.name, missing: false } : { name: 'Missing Node', missing: true };
    }
    const chain = proxyChains.find((c) => c.id === profile.proxy.targetId);
    return chain
      ? { name: chain.name, missing: false }
      : { name: 'Missing Chain', missing: true };
  };

  return (
    <section aria-labelledby="profiles-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="profiles-heading" className="page-title">
            环境管理 · Isolated Browser &amp; Claude Profiles
          </h1>
          <p className="page-subtitle">
            多账号指纹隔离矩阵：独立设备标识、独立 Mihomo 混合端口、代理出口 IANA 时区与 en_US.UTF-8 强制锁
          </p>
        </div>
        <div className="toolbar-group">
          {proxyNodes.length === 0 ? (
            <button type="button" className="btn" onClick={onSeedDemoSetup}>
              <Sparkles size={14} aria-hidden="true" />
              快速注入示例节点 (Seed Demo Proxy)
            </button>
          ) : null}
          <button type="button" className="btn btn--primary" onClick={onOpenCreateModal}>
            <Plus size={15} aria-hidden="true" />+ 新建隔离环境 (New Profile)
          </button>
        </div>
      </header>

      <div className="toolbar">
        <div className="toolbar-group">
          <input
            type="search"
            className="input input--search"
            aria-label="Search isolated profiles"
            placeholder="搜索名称 / Hostname / Exit IP / 标签..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <div className="toolbar-group" role="group" aria-label="Filter by profile group">
            <button
              type="button"
              className="pill-btn"
              aria-pressed={selectedGroup === 'ALL'}
              onClick={() => setSelectedGroup('ALL')}
            >
              全部 (All · {profiles.length})
            </button>
            {groups.map((grp) => (
              <button
                key={grp}
                type="button"
                className="pill-btn"
                aria-pressed={selectedGroup === grp}
                onClick={() => setSelectedGroup(grp)}
              >
                {grp}
              </button>
            ))}
          </div>
        </div>
        <div className="badge-row">
          <span className="badge badge--ok">
            Running: {profiles.filter((p) => p.status === 'running').length}
          </span>
          <span className="badge">Total Profiles: {profiles.length}</span>
        </div>
      </div>

      {profiles.length === 0 ? (
        <div role="status" className="empty-state">
          <Shield size={28} color="#22d3ee" aria-hidden="true" />
          <h2 className="empty-state__title">尚未创建隔离环境 (No Isolated Profiles Yet)</h2>
          <p className="empty-state__desc">
            建议先导入 Mihomo/Clash 订阅或点击「快速注入示例节点」，然后创建独立的 Claude Desktop + Claude Code
            指纹隔离工作环境。每个环境均强制执行 MATCH,REJECT 防泄漏、出口时区对齐与 en_US.UTF-8 锁定。
          </p>
          <div className="toolbar-group">
            <button type="button" className="btn" onClick={onSeedDemoSetup}>
              <Sparkles size={14} aria-hidden="true" />
              一键创建演示代理与示例环境 (Quick Guide Seed)
            </button>
            <button type="button" className="btn btn--primary" onClick={onOpenCreateModal}>
              <Plus size={14} aria-hidden="true" />+ 新建隔离环境 (New Profile)
            </button>
          </div>
        </div>
      ) : (
        <div
          tabIndex={0}
          role="region"
          aria-label="Isolated Claude Profiles"
          className="table-wrapper"
        >
          <table className="deck-table deck-table--profiles">
            <thead>
              <tr>
                <th scope="col">Profile</th>
                <th scope="col">设备指纹 (Fingerprint)</th>
                <th scope="col">出口与时区对齐 (Egress &amp; TZ/Locale)</th>
                <th scope="col">项目隧道白名单 (Jailed Mounts)</th>
                <th scope="col">状态与操作 (Actions)</th>
              </tr>
            </thead>
            <tbody>
              {filteredProfiles.map((profile) => {
                const boundProxy = resolveBoundProxyInfo(profile);
                const isBusy = busyProfileIds.has(profile.id);
                const isRunning = profile.status === 'running';
                const countryMismatch = Boolean(
                  profile.proxy.expectedCountryCode &&
                    profile.geo.resolvedCountryCode &&
                    profile.geo.resolvedCountryCode !== profile.proxy.expectedCountryCode,
                );

                return (
                  <tr key={profile.id}>
                    <th scope="row">
                      <div className="cell-stack">
                        <div className="badge-row">
                          <span
                            className="accent-dot"
                            style={{ backgroundColor: profile.accentColor }}
                          />
                          <span>{profile.name}</span>
                        </div>
                        <div className="badge-row">
                          <span className="badge">{profile.group}</span>
                          <span className="badge badge--cyan">
                            {RUNTIME_LABELS[profile.runtimeMode]}
                          </span>
                        </div>
                        {profile.tags.length > 0 ? (
                          <div className="badge-row">
                            {profile.tags.map((t) => (
                              <span key={t} className="badge">
                                #{t}
                              </span>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    </th>

                    <td>
                      <div className="cell-stack">
                        <div className="badge-row">
                          <span className="badge mono">{profile.fingerprint.hostname}</span>
                          <span className="badge mono">{profile.fingerprint.macAddress}</span>
                        </div>
                        <div className="badge-row">
                          <span className="badge">
                            {profile.fingerprint.display.screenWidth}×
                            {profile.fingerprint.display.screenHeight}
                          </span>
                          <span className="badge">
                            {profile.fingerprint.audioDevice.vendor}{' '}
                            {profile.fingerprint.audioDevice.model}
                          </span>
                        </div>
                        <div className="badge-row">
                          <span className="badge badge--ok">
                            <Shield size={11} aria-hidden="true" /> WebGL:
                            {profile.fingerprint.browserPolicy.webgl}
                          </span>
                          <span className="badge badge--ok">
                            <Shield size={11} aria-hidden="true" /> Canvas:
                            {profile.fingerprint.browserPolicy.canvas}
                          </span>
                        </div>
                      </div>
                    </td>

                    <td>
                      <div className="cell-stack">
                        <div className="badge-row">
                          {boundProxy ? (
                            <span
                              className={
                                boundProxy.missing ? 'badge badge--err' : 'badge badge--cyan'
                              }
                            >
                              {profile.proxy.mode === 'chain' ? '⛓ ' : '⇄ '}
                              {boundProxy.name}
                            </span>
                          ) : (
                            <span className="badge badge--err">Unbound (Fail-Closed)</span>
                          )}
                          <span className="badge mono">:{profile.proxy.dedicatedMixedPort}</span>
                        </div>

                        <div className="badge-row">
                          {profile.geo.resolvedExitIp ? (
                            <span
                              className={
                                countryMismatch ? 'badge badge--err' : 'badge badge--ok'
                              }
                            >
                              <Globe size={11} aria-hidden="true" /> {profile.geo.resolvedExitIp} (
                              {profile.geo.resolvedCountryCode ?? '??'})
                            </span>
                          ) : (
                            <span className="badge badge--warn">Exit Unverified</span>
                          )}
                        </div>

                        <div className="badge-row">
                          <span
                            className={
                              profile.geo.resolvedTimezone ? 'badge badge--ok' : 'badge badge--warn'
                            }
                          >
                            TZ: {profile.geo.resolvedTimezone ?? 'Auto-from-Proxy'}
                          </span>
                          <span className="badge badge--cyan">
                            LOCK: {profile.geo.resolvedLocale}
                          </span>
                        </div>
                      </div>
                    </td>

                    <td>
                      <div className="cell-stack">
                        {profile.authorizedMounts.length === 0 ? (
                          <span className="badge">
                            <FolderLock size={11} aria-hidden="true" /> 0 Mounts (Zero Host FS)
                          </span>
                        ) : (
                          <>
                            <span className="badge badge--cyan">
                              <FolderLock size={11} aria-hidden="true" />{' '}
                              {profile.authorizedMounts.length} Jailed Project(s)
                            </span>
                            <div className="badge-row">
                              {profile.authorizedMounts.map((m) => (
                                <span key={m.id} className="badge mono">
                                  /workspace/projects/{m.guestAlias}{' '}
                                  <strong>{m.readOnly ? '[RO]' : '[RW]'}</strong>
                                </span>
                              ))}
                            </div>
                          </>
                        )}
                      </div>
                    </td>

                    <td>
                      <div className="cell-stack">
                        <div className="badge-row">
                          <span
                            className={
                              isRunning
                                ? 'badge badge--ok'
                                : profile.status === 'error'
                                  ? 'badge badge--err'
                                  : 'badge'
                            }
                          >
                            ● {profile.status.toUpperCase()}
                          </span>
                          {profile.lastError ? (
                            <span className="badge badge--err" title={profile.lastError}>
                              {profile.lastError.slice(0, 38)}
                              {profile.lastError.length > 38 ? '…' : ''}
                            </span>
                          ) : null}
                        </div>

                        <div className="badge-row">
                          {isRunning ? (
                            <>
                              <button
                                type="button"
                                className="btn btn--sm btn--primary"
                                onClick={() => onOpenWorkbench(profile.id)}
                              >
                                <MonitorPlay size={13} aria-hidden="true" />
                                进入工作台 (Workbench)
                              </button>
                              <button
                                type="button"
                                className="btn btn--sm btn--danger"
                                disabled={isBusy}
                                onClick={() => onStopProfile(profile.id)}
                              >
                                <Square size={12} aria-hidden="true" />
                                停止 (Stop)
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              className="btn btn--sm btn--success"
                              disabled={isBusy}
                              onClick={() => onLaunchProfile(profile.id)}
                            >
                              <Play size={13} aria-hidden="true" />
                              启动 (Launch)
                            </button>
                          )}

                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            onClick={() => onVerifyEgress(profile.id)}
                          >
                            <Activity size={13} aria-hidden="true" />
                            测出口 (Verify IP &amp; TZ)
                          </button>
                        </div>

                        <div className="badge-row">
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            onClick={() => onCloneProfile(profile.id)}
                          >
                            <Copy size={12} aria-hidden="true" />
                            克隆 (Clone)
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            title="Rotate hardware/MAC/SMBIOS while keeping guest accounts"
                            onClick={() => onResetIdentity(profile.id, 'quick')}
                          >
                            <RotateCcw size={12} aria-hidden="true" />
                            一键换机 (Quick)
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            title="Full clean-room identity reset including fresh Linux users"
                            onClick={() => onResetIdentity(profile.id, 'full')}
                          >
                            Full Reset
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            onClick={() => onOpenEditModal(profile)}
                          >
                            <Edit3 size={12} aria-hidden="true" />
                            编辑 (Edit)
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm btn--danger"
                            disabled={isBusy}
                            onClick={() => onDeleteProfile(profile.id)}
                          >
                            <Trash2 size={12} aria-hidden="true" />
                            删除 (Delete)
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
