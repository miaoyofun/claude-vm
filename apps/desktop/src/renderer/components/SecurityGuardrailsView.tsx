import {
  AlertTriangle,
  CheckCircle2,
  FolderLock,
  Globe,
  Lock,
  Network,
  ShieldCheck,
} from 'lucide-react';
import type { Profile, ProxiesStateSnapshot } from '@claudedeck/shared';

export interface SecurityGuardrailsViewProps {
  profiles: readonly Profile[];
  proxiesState: ProxiesStateSnapshot;
}

export function SecurityGuardrailsView({
  profiles,
  proxiesState,
}: SecurityGuardrailsViewProps) {
  const verifiedCount = profiles.filter((p) =>
    Boolean(
      p.proxy.targetId &&
        p.geo.resolvedExitIp &&
        p.geo.resolvedTimezone &&
        p.status !== 'error' &&
        !p.lastError,
    ),
  ).length;
  const hasBlockedOrError = profiles.some(
    (p) => !p.proxy.targetId || p.status === 'error' || Boolean(p.lastError),
  );
  const verifiedBadgeClass =
    profiles.length === 0
      ? 'badge badge--ok'
      : hasBlockedOrError
        ? 'badge badge--err'
        : verifiedCount < profiles.length
          ? 'badge badge--warn'
          : 'badge badge--ok';

  return (
    <section aria-labelledby="guardrails-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="guardrails-heading" className="page-title">
            安全基线说明 · Anti-Correlation &amp; Fail-Closed Security Guardrails
          </h1>
          <p className="page-subtitle">
            ClaudeDeck 四层硬核隔离防线：网络防直连泄漏、出口时区与英文 Locale 强绑定、项目白名单沙箱、净室环境变量
          </p>
        </div>
        <span className="badge badge--ok">
          <ShieldCheck size={13} aria-hidden="true" /> All Guardrails Enforced
        </span>
      </header>

      <div className="grid-2">
        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <Network size={15} aria-hidden="true" /> 1. Mihomo 独立端口与 Fail-Closed 防泄漏路由
            </h2>
            <span className="badge badge--ok">MATCH,REJECT</span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            每个 Profile 分配独立本地混合端口（24100+）与独立 DNS 端口（34100+）。Mihomo 配置强制启用{' '}
            <code className="mono">rules: [&apos;MATCH,REJECT&apos;]</code>、禁用 IPv6、启用 Fake-IP + DoH；容器内{' '}
            <code className="mono">nftables</code> 默认 <code className="mono">policy drop</code>，彻底阻断 WebRTC
            STUN UDP、QUIC 直连与 DNS 抢答泄漏。
          </p>
          <div className="badge-row">
            <span className="badge badge--cyan">
              Mihomo Running: {proxiesState.mihomoRunning ? 'YES' : 'ON-DEMAND'}
            </span>
            <span className="badge">Nodes: {proxiesState.nodes.length}</span>
            <span className="badge">Chains: {proxiesState.chains.length}</span>
          </div>
        </div>

        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <Globe size={15} aria-hidden="true" /> 2. 代理出口时区自动对齐 &amp; en_US.UTF-8 锁定
            </h2>
            <span className="badge badge--cyan">Zero TZ / zh_CN Leak</span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            启动前预检（Preflight Gate）强制通过专属代理端口探测真实公网出口 IP 与有效 IANA 时区（如{' '}
            <code className="mono">America/Los_Angeles</code>），自动锁定容器{' '}
            <code className="mono">TZ</code>，并将 <code className="mono">LANG / LC_ALL</code> 锁定为{' '}
            <code className="mono">en_US.UTF-8</code>，杜绝宿主机系统时区或中文语言环境泄露。
          </p>
          <div className="badge-row">
            <span className={verifiedBadgeClass}>
              Verified Profiles: {verifiedCount} / {profiles.length}
            </span>
            <span className="badge">Browser Lang: en-US</span>
          </div>
        </div>

        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <FolderLock size={15} aria-hidden="true" /> 3. 白名单项目挂载与证书固定远程隧道
            </h2>
            <span className="badge badge--ok">Canonical realpath Guard</span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            严禁挂载根目录 <code className="mono">/</code>、宿主机 <code className="mono">$HOME</code>、系统目录及任何隐藏点目录（
            <code className="mono">~/.ssh</code>、<code className="mono">~/.claude</code>、
            <code className="mono">~/.config</code>）。所有项目经符号链接逃逸校验后仅挂载至{' '}
            <code className="mono">/workspace/projects/&lt;alias&gt;</code>；Remote VPS 模式强制使用 WSS +
            常量时间 SHA-256 TLS 证书指纹校验。
          </p>
        </div>

        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <Lock size={15} aria-hidden="true" /> 4. 硬件指纹反关联与净室环境变量
            </h2>
            <span className="badge badge--ok">Crypto Rejection Sampled</span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            基于真实 Lenovo / Dell / HP / ASRock 硬件目录与 USB 声卡生成无模偏差随机标识（RFC-1123 Hostname、LAA
            单播 MAC、SMBIOS 序列号、独立双普通用户、32 位扩展 ID）。环境变量由空对象白名单构建，严禁传入{' '}
            <code className="mono">process.env</code>。
          </p>
        </div>
      </div>

      <div className="card">
        <div className="card__header">
          <h2 className="card__title">各环境实时对齐快照 (Live Profile Guardrail Matrix)</h2>
        </div>
        {profiles.length === 0 ? (
          <p className="field__hint" style={{ margin: 0 }}>
            创建隔离环境后，此处将汇总展示所有环境的出口时区、Locale 锁与白名单挂载审计状态。
          </p>
        ) : (
          <div className="cell-stack">
            {profiles.map((p) => {
              const countryMismatch = Boolean(
                p.proxy.expectedCountryCode &&
                  p.geo.resolvedCountryCode &&
                  p.geo.resolvedCountryCode !== p.proxy.expectedCountryCode,
              );
              const isRed =
                !p.proxy.targetId ||
                p.status === 'error' ||
                Boolean(p.lastError) ||
                countryMismatch;
              const isGreen =
                !isRed && Boolean(p.geo.resolvedExitIp && p.geo.resolvedTimezone);

              return (
                <div key={p.id} className="check-row">
                  <div className="badge-row">
                    {isGreen ? (
                      <CheckCircle2 size={14} color="#10b981" aria-hidden="true" />
                    ) : isRed ? (
                      <AlertTriangle size={14} color="#f43f5e" aria-hidden="true" />
                    ) : (
                      <AlertTriangle size={14} color="#f59e0b" aria-hidden="true" />
                    )}
                    <strong>{p.name}</strong>
                    <span className="badge mono">{p.fingerprint.hostname}</span>
                    <span className="badge mono">:{p.proxy.dedicatedMixedPort}</span>
                  </div>
                  <div className="badge-row">
                    <span
                      className={
                        isGreen
                          ? 'badge badge--ok'
                          : isRed
                            ? 'badge badge--err'
                            : 'badge badge--warn'
                      }
                    >
                      {isGreen
                        ? `Egress Verified (${p.geo.resolvedExitIp})`
                        : !p.proxy.targetId
                          ? 'Unbound · Blocked'
                          : isRed
                            ? 'Egress Error'
                            : 'Unverified Egress'}
                    </span>
                    <span
                      className={
                        isGreen
                          ? 'badge badge--ok'
                          : isRed
                            ? 'badge badge--err'
                            : 'badge badge--warn'
                      }
                    >
                      TZ: {p.geo.resolvedTimezone ?? 'Pending Preflight'}
                    </span>
                    <span className="badge badge--cyan">LANG: {p.geo.resolvedLocale}</span>
                    <span className="badge">Mounts: {p.authorizedMounts.length}</span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
