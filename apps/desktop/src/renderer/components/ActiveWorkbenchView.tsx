import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import {
  CheckCircle2,
  FolderLock,
  Globe,
  Monitor,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  Profile,
  ProfileDiagnosticsReport,
  RuntimeInstanceInfo,
  WorkbenchSurface,
} from '@claudedeck/shared';

export interface ActiveWorkbenchViewProps {
  profiles: readonly Profile[];
  selectedProfileId: string | null;
  api: ClaudeDeckBridgeApi;
  onSelectProfileId: (profileId: string) => void;
  onLaunchProfile: (profileId: string) => void;
  onStopProfile: (profileId: string) => void;
}

const SURFACE_TABS: ReadonlyArray<{
  id: WorkbenchSurface;
  zh: string;
  en: string;
}> = [
  { id: 'claude-desktop', zh: 'Claude Desktop', en: 'Isolated GUI' },
  { id: 'auth-browser', zh: '独立授权浏览器', en: 'Auth Browser' },
  { id: 'claude-code', zh: 'Claude Code 终端', en: 'Clean-Room CLI' },
  { id: 'project-files', zh: '项目挂载隧道', en: 'Project Mounts' },
  { id: 'diagnostics', zh: '安全与指纹自检', en: 'Security Audit' },
];

export function ActiveWorkbenchView({
  profiles,
  selectedProfileId,
  api,
  onSelectProfileId,
  onLaunchProfile,
  onStopProfile,
}: ActiveWorkbenchViewProps) {
  const runningProfiles = profiles.filter((p) => p.status === 'running');
  const activeProfile =
    runningProfiles.find((p) => p.id === selectedProfileId) ??
    runningProfiles[0] ??
    profiles.find((p) => p.id === selectedProfileId) ??
    null;

  const [activeSurface, setActiveSurface] = useState<WorkbenchSurface>('claude-desktop');
  const [runtimeInfo, setRuntimeInfo] = useState<RuntimeInstanceInfo | null>(null);
  const [diagnostics, setDiagnostics] = useState<ProfileDiagnosticsReport | null>(null);
  const [loadingDiag, setLoadingDiag] = useState(false);

  const baseTabId = useId();
  const profileTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const surfaceTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const telemetryReqSeqRef = useRef(0);
  const activeProfileIdRef = useRef<string | null>(activeProfile?.id ?? null);

  activeProfileIdRef.current = activeProfile?.id ?? null;

  useEffect(() => {
    return () => {
      telemetryReqSeqRef.current += 1;
      activeProfileIdRef.current = null;
    };
  }, []);

  const refreshTelemetry = async (profileId: string) => {
    const reqId = ++telemetryReqSeqRef.current;
    setLoadingDiag(true);
    try {
      const [rt, diag] = await Promise.all([
        api.getRuntimeStatus(profileId),
        api.getProfileDiagnostics(profileId),
      ]);
      if (reqId !== telemetryReqSeqRef.current || activeProfileIdRef.current !== profileId) {
        return;
      }
      setRuntimeInfo(rt);
      setDiagnostics(diag);
    } catch {
      // Handled gracefully if profile was deleted concurrently
    } finally {
      if (reqId === telemetryReqSeqRef.current) {
        setLoadingDiag(false);
      }
    }
  };

  useEffect(() => {
    if (!activeProfile) {
      telemetryReqSeqRef.current += 1;
      setRuntimeInfo(null);
      setDiagnostics(null);
      setLoadingDiag(false);
      return;
    }
    void refreshTelemetry(activeProfile.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeProfile?.id, activeProfile?.status]);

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
              隔离工作台 · Multi-Profile Isolated Workbenches
            </h1>
            <p className="page-subtitle">
              同时并行运行多个完全隔离的 Claude Desktop、独立授权浏览器与 Claude Code 终端会话
            </p>
          </div>
        </header>
        <div role="status" className="empty-state">
          <Monitor size={28} color="#22d3ee" aria-hidden="true" />
          <h2 className="empty-state__title">当前没有正在运行的隔离环境 (0 Running Workbenches)</h2>
          <p className="empty-state__desc">
            请在「环境管理」中点击任一环境的「启动 (Launch)」，通过出口 IP 与时区对齐预检后即可进入多实例隔离工作台。
          </p>
        </div>
      </section>
    );
  }

  return (
    <section aria-labelledby="wb-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="wb-heading" className="page-title">
            隔离工作台 · Active Multi-Profile Workbench
          </h1>
          <p className="page-subtitle">
            每个标签页对应一个独立 Linux NetNS / VM / 远程加密隧道实例，互不共享 Cookie、机器码与宿主机环境变量
          </p>
        </div>
        {activeProfile ? (
          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn--sm"
              disabled={loadingDiag}
              onClick={() => void refreshTelemetry(activeProfile.id)}
            >
              <RefreshCw size={13} aria-hidden="true" />
              刷新自检 (Refresh Telemetry)
            </button>
            {activeProfile.status === 'running' ? (
              <button
                type="button"
                className="btn btn--sm btn--danger"
                onClick={() => onStopProfile(activeProfile.id)}
              >
                <Square size={12} aria-hidden="true" />
                停止实例 (Stop Runtime)
              </button>
            ) : (
              <button
                type="button"
                className="btn btn--sm btn--success"
                onClick={() => onLaunchProfile(activeProfile.id)}
              >
                <Play size={12} aria-hidden="true" />
                启动实例 (Launch Runtime)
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
                aria-selected={selected}
                tabIndex={selected ? 0 : -1}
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
        <div>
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
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => void handleActivateSurface(surf.id)}
                >
                  <span>{surf.zh}</span>
                  <span className="badge">{surf.en}</span>
                </button>
              );
            })}
          </div>

          {/* Panel 1: Claude Desktop */}
          <div
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-claude-desktop`}
            hidden={activeSurface !== 'claude-desktop'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    Claude Desktop 隔离图形桌面 ({activeProfile.fingerprint.hostname})
                  </h2>
                  <span className="field__hint">
                    运行于独立普通账户 {activeProfile.fingerprint.guestUsers.workspaceUser} (
                    {activeProfile.fingerprint.guestUsers.workspaceHome})，与授权浏览器账户物理分离
                  </span>
                </div>
                <span className="badge badge--ok">
                  {runtimeInfo?.vncEndpoint ?? 'Isolated Xvnc / Wayland Compositor Ready'}
                </span>
              </div>

              <div className="grid-4">
                <div className="kv-item">
                  <span className="kv-item__key">Virtual Display</span>
                  <span className="kv-item__val">
                    {activeProfile.fingerprint.display.screenWidth}×
                    {activeProfile.fingerprint.display.screenHeight} @
                    {activeProfile.fingerprint.display.pixelRatio}x
                  </span>
                </div>
                <div className="kv-item">
                  <span className="kv-item__key">Exit IP &amp; Country</span>
                  <span className="kv-item__val">
                    {activeProfile.geo.resolvedExitIp ?? 'Pending'} (
                    {activeProfile.geo.resolvedCountryCode ?? '--'})
                  </span>
                </div>
                <div className="kv-item">
                  <span className="kv-item__key">Locked Guest TZ</span>
                  <span className="kv-item__val">
                    {runtimeInfo?.appliedEnv.TZ ?? activeProfile.geo.resolvedTimezone ?? 'Unverified'}
                  </span>
                </div>
                <div className="kv-item">
                  <span className="kv-item__key">Locked Guest Locale</span>
                  <span className="kv-item__val">
                    {runtimeInfo?.appliedEnv.LANG ?? activeProfile.geo.resolvedLocale}
                  </span>
                </div>
              </div>

              <pre className="code-pre">
                {[
                  `# Isolated Guest Desktop Session (${activeProfile.runtimeMode})`,
                  `Host Machine-ID : ${activeProfile.fingerprint.machineId}`,
                  `SMBIOS Hardware : ${activeProfile.fingerprint.smbios.vendor} ${activeProfile.fingerprint.smbios.productModel} (SN: ${activeProfile.fingerprint.smbios.systemSerial})`,
                  `USB Audio Sink  : ${activeProfile.fingerprint.audioDevice.description} (${activeProfile.fingerprint.audioDevice.sinkName})`,
                  `Active Surfaces : ${runtimeInfo?.activeSurfaces.join(', ') || 'claude-desktop'}`,
                ].join('\n')}
              </pre>
            </div>
          </div>

          {/* Panel 2: Dedicated Auth Browser */}
          <div
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-auth-browser`}
            hidden={activeSurface !== 'auth-browser'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    <Globe size={15} aria-hidden="true" /> 独立授权浏览器 · Isolated OAuth &amp; Web Session Browser
                  </h2>
                  <span className="field__hint">
                    使用独立 Linux 用户 {activeProfile.fingerprint.guestUsers.browserUser} (
                    {activeProfile.fingerprint.guestUsers.browserHome}) 运行，阻断 WebRTC 非代理 UDP 与语言/时区指纹穿透
                  </span>
                </div>
                <span className="badge badge--cyan">
                  Lang: {activeProfile.geo.resolvedBrowserLang}
                </span>
              </div>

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
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-claude-code`}
            hidden={activeSurface !== 'claude-code'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    <Terminal size={15} aria-hidden="true" /> Claude Code 净室终端环境 (Clean-Room Guest Environment)
                  </h2>
                  <span className="field__hint">
                    完全从空对象构造环境变量，零继承宿主机 process.env（ANTHROPIC_*、SSH_*、$HOME、zh_CN 全部剥离）
                  </span>
                </div>
                <span className="badge mono">
                  Session: {runtimeInfo?.codeSessionId ?? 'Standby'}
                </span>
              </div>

              {runtimeInfo && Object.keys(runtimeInfo.appliedEnv).length > 0 ? (
                <div className="kv-list">
                  {Object.entries(runtimeInfo.appliedEnv).map(([k, v]) => (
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
                  启动该隔离环境后将在此处实时展示注入容器的净室环境变量快照 (appliedEnv)。
                </p>
              )}
            </div>
          </div>

          {/* Panel 4: Project Mounts & Runtime Bundle */}
          <div
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-project-files`}
            hidden={activeSurface !== 'project-files'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <div>
                  <h2 className="card__title">
                    <FolderLock size={15} aria-hidden="true" /> 白名单项目隧道与运行时隔离清单 (Jailed Mounts &amp; Bundle)
                  </h2>
                  <span className="field__hint">
                    宿主机真实路径经 realpath 规范化校验后，仅映射至容器内 /workspace/projects/&lt;alias&gt;
                  </span>
                </div>
                {activeProfile.runtimeMode === 'remote-vps' ? (
                  <span
                    className={
                      runtimeInfo?.tunnelConnected ? 'badge badge--ok' : 'badge badge--warn'
                    }
                  >
                    WSS Cert-Pinned Tunnel:{' '}
                    {runtimeInfo?.tunnelConnected ? 'CONNECTED' : 'STANDBY'}
                  </span>
                ) : null}
              </div>

              {activeProfile.authorizedMounts.length === 0 ? (
                <div className="alert alert--info">
                  <ShieldCheck size={16} aria-hidden="true" />
                  <span>当前环境未挂载任何宿主机目录（Strict Zero-Mount 模式，宿主机文件系统 100% 不可见）。</span>
                </div>
              ) : (
                <div className="cell-stack">
                  {activeProfile.authorizedMounts.map((m) => (
                    <div key={m.id} className="check-row">
                      <div className="cell-stack">
                        <span className="badge badge--cyan mono">
                          /workspace/projects/{m.guestAlias}
                        </span>
                        <span className="mono field__hint">Canonical Host: {m.hostPath}</span>
                      </div>
                      <span className={m.readOnly ? 'badge badge--warn' : 'badge badge--ok'}>
                        {m.readOnly ? 'READ-ONLY' : 'READ-WRITE'}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {runtimeInfo?.bundleDir ? (
                <pre className="code-pre">
                  {[
                    `# Materialized Isolation Bundle Artifacts`,
                    `${runtimeInfo.bundleDir}/nftables.conf        #inet policy drop (IPv4 + IPv6 fail-closed)`,
                    `${runtimeInfo.bundleDir}/lima-base.yaml       #Debian 13 VM spec (mounts: authorized projects only)`,
                    `${runtimeInfo.bundleDir}/guest-env.json       #Clean-room TZ + en_US.UTF-8 snapshot`,
                    `${runtimeInfo.bundleDir}/chromium-flags.json  #WebRTC/Canvas/WebGL/Locale flags`,
                    `${runtimeInfo.bundleDir}/launch-manifest.json #Claude Desktop & Claude Code entrypoint`,
                  ].join('\n')}
                </pre>
              ) : null}
            </div>
          </div>

          {/* Panel 5: 5-Point Security & Fingerprint Audit */}
          <div
            role="tabpanel"
            aria-labelledby={`${baseTabId}-surf-diagnostics`}
            hidden={activeSurface !== 'diagnostics'}
          >
            <div className="tabpanel-body">
              <div className="card__header">
                <h2 className="card__title">五项强制安全基线实时审计 (5-Point Security Diagnostics)</h2>
                <span className="badge badge--cyan">Preflight &amp; Live Invariants</span>
              </div>

              {diagnostics ? (
                <div className="cell-stack">
                  {diagnostics.securityChecks.map((chk) => (
                    <div key={chk.id} className="check-row">
                      <div className="cell-stack">
                        <div className="badge-row">
                          {chk.passed ? (
                            <CheckCircle2 size={15} color="#10b981" aria-hidden="true" />
                          ) : (
                            <ShieldAlert size={15} color="#f59e0b" aria-hidden="true" />
                          )}
                          <strong>{chk.label}</strong>
                          <span className="badge mono">{chk.id}</span>
                        </div>
                        <span className="field__hint">{chk.detail}</span>
                      </div>
                      <span className={chk.passed ? 'badge badge--ok' : 'badge badge--warn'}>
                        {chk.passed ? 'PASS' : 'PENDING / BLOCKED'}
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
