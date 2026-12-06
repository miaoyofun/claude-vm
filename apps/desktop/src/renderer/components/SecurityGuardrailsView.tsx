import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FolderLock,
  Globe,
  Info,
  Lock,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  FleetAuditFinding,
  FleetAuditReport,
  HostRuntimeCapabilities,
  Profile,
  ProxiesStateSnapshot,
} from '@claudedeck/shared';
import { useUiLanguage } from '../i18n/LocaleContext.js';

export interface SecurityGuardrailsViewProps {
  profiles: readonly Profile[];
  proxiesState: ProxiesStateSnapshot;
  api?: ClaudeDeckBridgeApi;
  batchVerifying?: boolean;
  onVerifyAllEgress?: () => Promise<void> | void;
  onRefresh?: () => Promise<void> | void;
}

export function SecurityGuardrailsView({
  profiles,
  proxiesState,
  api,
  batchVerifying = false,
  onVerifyAllEgress,
  onRefresh,
}: SecurityGuardrailsViewProps) {
  const { isEn, t } = useUiLanguage();
  const [hostCaps, setHostCaps] = useState<HostRuntimeCapabilities | null>(null);
  const [auditReport, setAuditReport] = useState<FleetAuditReport | null>(null);
  const [auditing, setAuditing] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [localBatchVerifying, setLocalBatchVerifying] = useState(false);
  const [localBatchNotice, setLocalBatchNotice] = useState<{
    tone: 'ok' | 'warn' | 'error';
    message: string;
  } | null>(null);
  const auditReqSeqRef = useRef(0);
  const localBatchVerifyingRef = useRef(false);
  const isBatchVerifying = batchVerifying || localBatchVerifying;

  useEffect(() => {
    return () => {
      auditReqSeqRef.current += 1;
    };
  }, []);

  const runFleetAudit = useCallback(async () => {
    if (!api?.runFleetIsolationAudit) return;
    const reqId = ++auditReqSeqRef.current;
    setAuditing(true);
    setAuditError(null);
    try {
      const report = await api.runFleetIsolationAudit();
      if (reqId !== auditReqSeqRef.current) return;
      setAuditReport(report);
    } catch (err) {
      if (reqId !== auditReqSeqRef.current) return;
      setAuditError(err instanceof Error ? err.message : String(err));
    } finally {
      if (reqId === auditReqSeqRef.current) {
        setAuditing(false);
      }
    }
  }, [api]);

  useEffect(() => {
    let active = true;
    if (api?.getHostRuntimeCapabilities) {
      void api
        .getHostRuntimeCapabilities()
        .then((caps) => {
          if (active) setHostCaps(caps);
        })
        .catch(() => {
          // Non-fatal
        });
    }
    return () => {
      active = false;
    };
  }, [api]);

  const securityProfileFingerprint = useMemo(
    () =>
      JSON.stringify(
        profiles.map((p) => ({
          id: p.id,
          name: p.name,
          runtimeMode: p.runtimeMode,
          fingerprint: p.fingerprint,
          geo: p.geo,
          proxy: p.proxy,
          authorizedMounts: p.authorizedMounts,
          status: p.status,
        })),
      ),
    [profiles],
  );

  useEffect(() => {
    void runFleetAudit();
  }, [runFleetAudit, securityProfileFingerprint]);

  const handleVerifyAllEgressClick = async () => {
    if (isBatchVerifying || localBatchVerifyingRef.current) return;
    if (onVerifyAllEgress) {
      await onVerifyAllEgress();
      return;
    }
    if (typeof api?.verifyAllProfilesEgress !== 'function') {
      setLocalBatchNotice({
        tone: 'error',
        message: 'Current Electron bridge does not expose verifyAllProfilesEgress.',
      });
      return;
    }
    localBatchVerifyingRef.current = true;
    setLocalBatchVerifying(true);
    setLocalBatchNotice(null);
    try {
      const res = await api.verifyAllProfilesEgress();
      await onRefresh?.();
      await runFleetAudit();
      setLocalBatchNotice({
        tone: res.failedCount > 0 ? 'warn' : 'ok',
        message: t(
          `批量出口验证完成：通过 ${res.verifiedCount} / 失败 ${res.failedCount} / 跳过 ${res.skippedCount}`,
          `Batch egress verification complete: ${res.verifiedCount} verified / ${res.failedCount} failed / ${res.skippedCount} skipped`,
        ),
      });
    } catch (err) {
      await onRefresh?.();
      await runFleetAudit();
      setLocalBatchNotice({
        tone: 'error',
        message: t(
          `批量出口验证失败：${err instanceof Error ? err.message : String(err)}`,
          `Batch egress verification failed: ${err instanceof Error ? err.message : String(err)}`,
        ),
      });
    } finally {
      localBatchVerifyingRef.current = false;
      setLocalBatchVerifying(false);
    }
  };

  const isCountryMismatch = (p: Profile): boolean =>
    Boolean(
      p.proxy.expectedCountryCode &&
        p.geo.resolvedCountryCode &&
        p.geo.resolvedCountryCode.trim().toUpperCase() !==
          p.proxy.expectedCountryCode.trim().toUpperCase(),
    );

  const verifiedCount = profiles.filter((p) =>
    Boolean(
      p.proxy.targetId &&
        p.geo.resolvedExitIp &&
        p.geo.resolvedTimezone &&
        p.status !== 'error' &&
        !p.lastError &&
        !isCountryMismatch(p),
    ),
  ).length;
  const hasBlockedOrError = profiles.some(
    (p) =>
      !p.proxy.targetId ||
      p.status === 'error' ||
      Boolean(p.lastError) ||
      isCountryMismatch(p),
  );
  const verifiedBadgeClass =
    profiles.length === 0
      ? 'badge badge--ok'
      : hasBlockedOrError
        ? 'badge badge--err'
        : verifiedCount < profiles.length
          ? 'badge badge--warn'
          : 'badge badge--ok';

  const resolveProfileLabel = (profileId: string): string => {
    const found = profiles.find((p) => p.id === profileId);
    return found ? `${found.name} (${found.fingerprint.hostname})` : profileId;
  };

  const severityBadgeClass = (severity: FleetAuditFinding['severity']): string => {
    if (severity === 'critical') return 'badge badge--err';
    if (severity === 'warning') return 'badge badge--warn';
    return 'badge badge--cyan';
  };

  const criticalAuditCount =
    auditReport?.findings.filter((f) => f.severity === 'critical').length ?? 0;
  const warningAuditCount =
    auditReport?.findings.filter((f) => f.severity === 'warning').length ?? 0;
  const totalAuditFindings = auditReport?.findings.length ?? 0;
  const hasCriticalAuditFinding = criticalAuditCount > 0;
  const auditScoreClass =
    !auditReport || (auditReport.scorePercent >= 90 && !hasCriticalAuditFinding)
      ? 'badge badge--ok'
      : hasCriticalAuditFinding || auditReport.scorePercent < 60
        ? 'badge badge--err'
        : 'badge badge--warn';

  const headerBadge = (() => {
    if (auditError) {
      return {
        className: 'badge badge--err',
        icon: 'alert' as const,
        zh: '全队列审计异常',
        en: 'Fleet Audit Error',
      };
    }
    if (hasCriticalAuditFinding) {
      return {
        className: 'badge badge--err',
        icon: 'shield-alert' as const,
        zh: `严重安全告警 (${criticalAuditCount} 项高危)`,
        en: `Critical Guardrail Alert (${criticalAuditCount} Critical)`,
      };
    }
    if (warningAuditCount > 0 || totalAuditFindings > 0) {
      return {
        className: 'badge badge--warn',
        icon: 'alert' as const,
        zh: `安全基线待处理 (${totalAuditFindings} 项)`,
        en: `Guardrail Warnings (${totalAuditFindings} ${totalAuditFindings === 1 ? 'Issue' : 'Issues'})`,
      };
    }
    if (api?.runFleetIsolationAudit && !auditReport) {
      return {
        className: 'badge badge--cyan',
        icon: 'refresh' as const,
        zh: '正在审计安全基线...',
        en: 'Auditing Guardrails...',
      };
    }
    if (!api?.runFleetIsolationAudit && hasBlockedOrError) {
      return {
        className: 'badge badge--err',
        icon: 'shield-alert' as const,
        zh: '检测到安全基线异常',
        en: 'Guardrail Issues Detected',
      };
    }
    if (!api?.runFleetIsolationAudit && profiles.length > 0 && verifiedCount < profiles.length) {
      return {
        className: 'badge badge--warn',
        icon: 'alert' as const,
        zh: '安全基线提醒（出口待核验）',
        en: 'Guardrail Warnings (Unverified Egress)',
      };
    }
    return {
      className: 'badge badge--ok',
      icon: 'shield-check' as const,
      zh: '全部安全基线已生效',
      en: 'All Guardrails Enforced',
    };
  })();

  return (
    <section aria-labelledby="guardrails-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="guardrails-heading" className="page-title">
            {isEn ? (
              'Security Guardrails'
            ) : (
              <>
                安全基线
                <span className="sr-only">
                  说明 · Anti-Correlation &amp; Fail-Closed Security Guardrails
                </span>
              </>
            )}
          </h1>
          <p className="page-subtitle">
            {t(
              '网络防直连泄漏、出口时区与语言锁、白名单挂载与硬件指纹碰撞审计',
              'Fail-closed routing, exit timezone & guest locale locks, jailed mounts, and fleet fingerprint collision audit',
            )}
          </p>
        </div>
        <span className={headerBadge.className} data-testid="guardrails-header-badge">
          {headerBadge.icon === 'shield-alert' ? (
            <ShieldAlert size={13} aria-hidden="true" />
          ) : headerBadge.icon === 'alert' ? (
            <AlertTriangle size={13} aria-hidden="true" />
          ) : headerBadge.icon === 'refresh' ? (
            <RefreshCw size={13} aria-hidden="true" />
          ) : (
            <ShieldCheck size={13} aria-hidden="true" />
          )}{' '}
          {isEn ? (
            headerBadge.en
          ) : (
            <>
              {headerBadge.zh}
              <span className="sr-only"> ({headerBadge.en})</span>
            </>
          )}
        </span>
      </header>

      {!onVerifyAllEgress ? (
        <div
          role={localBatchNotice?.tone === 'error' ? 'alert' : 'status'}
          aria-live={localBatchNotice?.tone === 'error' ? 'assertive' : 'polite'}
          aria-atomic="true"
          data-testid="guardrails-batch-egress-status"
          className={
            localBatchNotice
              ? localBatchNotice.tone === 'error'
                ? 'alert alert--error'
                : localBatchNotice.tone === 'warn'
                  ? 'alert alert--warn'
                  : 'alert alert--ok'
              : 'sr-only'
          }
        >
          {localBatchNotice ? (
            <>
              {localBatchNotice.tone === 'ok' ? (
                <CheckCircle2 size={16} aria-hidden="true" />
              ) : (
                <AlertTriangle size={16} aria-hidden="true" />
              )}
              <span>{localBatchNotice.message}</span>
            </>
          ) : null}
        </div>
      ) : null}

      {/* Host Runtime Capabilities Matrix */}
      <div className="card" aria-label="Host Runtime Capabilities Matrix">
        <div className="card__header">
          <div className="badge-row">
            <Cpu size={15} aria-hidden="true" />
            <h2 className="card__title">
              {isEn ? (
                'Host Runtime Capabilities Matrix'
              ) : (
                <>
                  宿主机隔离运行时能力矩阵
                  <span className="sr-only"> (Host Runtime Capabilities Matrix)</span>
                </>
              )}
            </h2>
          </div>
          {hostCaps ? (
            <div className="badge-row">
              <span className="badge badge--cyan mono">
                {isEn ? (
                  `OS/Arch: ${hostCaps.platform}/${hostCaps.arch}`
                ) : (
                  <>
                    系统架构: {hostCaps.platform}/{hostCaps.arch}
                    <span className="sr-only">OS/Arch: {hostCaps.platform}/{hostCaps.arch}</span>
                  </>
                )}
              </span>
              <span className="badge badge--ok">
                {t(`推荐模式: ${hostCaps.recommendedMode}`, `Recommended: ${hostCaps.recommendedMode}`)}
              </span>
            </div>
          ) : null}
        </div>

        {hostCaps ? (
          <div className="grid-4">
            <div className="kv-item">
              <span className="kv-item__key">
                {isEn ? (
                  'Native Isolated Anti-Detect Window'
                ) : (
                  <>
                    原生独立反关联窗口
                    <span className="sr-only">Native Isolated Anti-Detect Window</span>
                  </>
                )}
              </span>
              <span className="kv-item__val">
                <span
                  className={
                    hostCaps.supportsNativeIsolatedWindow ? 'badge badge--ok' : 'badge badge--err'
                  }
                >
                  {hostCaps.supportsNativeIsolatedWindow
                    ? t('已就绪', 'Ready')
                    : t('不可用', 'Unavailable')}
                </span>
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">
                {isEn ? (
                  'Lima Linux VM (limactl)'
                ) : (
                  <>
                    Lima 虚拟机引擎 (limactl)
                    <span className="sr-only">Lima Linux VM (limactl)</span>
                  </>
                )}
              </span>
              <span className="kv-item__val" title={hostCaps.limactlPath ?? undefined}>
                <span className={hostCaps.hasLimactl ? 'badge badge--ok' : 'badge'}>
                  {hostCaps.hasLimactl
                    ? t(
                        `已就绪 · ${hostCaps.limactlPath ?? 'limactl'}`,
                        `Ready · ${hostCaps.limactlPath ?? 'limactl'}`,
                      )
                    : t('未安装', 'Not Installed')}
                </span>
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">
                {isEn ? (
                  'Docker Container Engine'
                ) : (
                  <>
                    Docker 容器引擎
                    <span className="sr-only">Docker Container Engine</span>
                  </>
                )}
              </span>
              <span className="kv-item__val" title={hostCaps.dockerPath ?? undefined}>
                <span className={hostCaps.hasDocker ? 'badge badge--ok' : 'badge'}>
                  {hostCaps.hasDocker
                    ? t(
                        `已就绪 · ${hostCaps.dockerPath ?? 'docker'}`,
                        `Ready · ${hostCaps.dockerPath ?? 'docker'}`,
                      )
                    : t('未安装', 'Not Installed')}
                </span>
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">{t('Mihomo 代理内核', 'Mihomo Proxy Core')}</span>
              <span className="kv-item__val" title={hostCaps.mihomoPath ?? undefined}>
                <span className={hostCaps.hasMihomo ? 'badge badge--ok' : 'badge badge--cyan'}>
                  {hostCaps.hasMihomo
                    ? t(
                        `已安装 · ${hostCaps.mihomoPath ?? 'mihomo'}`,
                        `Installed · ${hostCaps.mihomoPath ?? 'mihomo'}`,
                      )
                    : t('Pure-Node 回退引擎', 'Pure-Node Fallback')}
                </span>
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">
                {isEn ? (
                  'Native Linux NetNS'
                ) : (
                  <>
                    原生 Linux 网络命名空间 (NetNS)
                    <span className="sr-only">Native Linux NetNS</span>
                  </>
                )}
              </span>
              <span className="kv-item__val">
                <span className={hostCaps.hasNativeNetns ? 'badge badge--ok' : 'badge'}>
                  {hostCaps.hasNativeNetns
                    ? t('可用', 'Available')
                    : t('仅限 Linux 宿主机', 'Linux Host Only')}
                </span>
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">
                {isEn ? (
                  'Windows WSL2'
                ) : (
                  <>
                    Windows WSL2 子系统
                    <span className="sr-only">Windows WSL2</span>
                  </>
                )}
              </span>
              <span className="kv-item__val">
                <span className={hostCaps.hasWsl ? 'badge badge--ok' : 'badge'}>
                  {hostCaps.hasWsl
                    ? t('可用', 'Available')
                    : t('仅限 Windows 宿主机', 'Windows Host Only')}
                </span>
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">
                {t('宿主机平台 / 架构', 'Host Platform / Arch')}
              </span>
              <span className="kv-item__val">
                {hostCaps.platform} ({hostCaps.arch})
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">
                {t('推荐隔离运行模式', 'Recommended Isolation Mode')}
              </span>
              <span className="kv-item__val">{hostCaps.recommendedMode}</span>
            </div>
          </div>
        ) : (
          <span className="field__hint">
            {t(
              '正在探测宿主机虚拟化与隔离能力...',
              'Probing host virtualization and isolation capabilities...',
            )}
          </span>
        )}
      </div>

      {/* Fleet Isolation Audit Dashboard */}
      <div className="card" aria-label="Fleet Isolation Audit Dashboard">
        <div className="card__header">
          <div>
            <h2 className="card__title">
              <ShieldAlert size={15} aria-hidden="true" />{' '}
              {isEn ? (
                'Fleet Isolation Audit'
              ) : (
                <>
                  全队列防关联碰撞审计
                  <span className="sr-only"> (Fleet Isolation Audit Dashboard)</span>
                </>
              )}
            </h2>
            <span className="field__hint">
              {t(
                '全量扫描主机名、MAC、machineId、hardwareUuid、SMBIOS 序列号、访客账号、代理端口、/30 虚拟子网槽位与出口对齐状态',
                'Scans hostnames, MACs, machineId, hardwareUuid, SMBIOS serials, guest accounts, proxy ports, /30 subnets, and egress alignment',
              )}
            </span>
          </div>
          <div className="toolbar-group">
            {auditReport ? (
              <span className={`${auditScoreClass} audit-score`} data-testid="fleet-audit-score">
                {isEn ? (
                  `${auditReport.scorePercent}% · ${auditReport.passedChecks} / ${auditReport.totalChecks} Checks`
                ) : (
                  <>
                    {auditReport.scorePercent}% · 通过 {auditReport.passedChecks} /{' '}
                    {auditReport.totalChecks} 项
                    <span className="sr-only">
                      {' '}
                      ({auditReport.passedChecks} / {auditReport.totalChecks} Checks)
                    </span>
                  </>
                )}
              </span>
            ) : null}
            <button
              type="button"
              className="btn btn--sm"
              disabled={
                isBatchVerifying ||
                profiles.length === 0 ||
                (!onVerifyAllEgress && typeof api?.verifyAllProfilesEgress !== 'function')
              }
              onClick={() => void handleVerifyAllEgressClick()}
            >
              <Activity size={13} aria-hidden="true" />
              {isBatchVerifying
                ? t('批量验证中...', 'Verifying...')
                : t('批量验证出口', 'Verify All Egress')}
            </button>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              disabled={auditing}
              onClick={() => void runFleetAudit()}
            >
              <RefreshCw size={13} aria-hidden="true" />
              {auditing ? (
                t('审计执行中...', 'Auditing...')
              ) : isEn ? (
                'Re-run Fleet Audit'
              ) : (
                <>
                  重新执行全队列审计<span className="sr-only"> (Re-run Fleet Audit)</span>
                </>
              )}
            </button>
          </div>
        </div>

        {auditError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>{auditError}</span>
          </div>
        ) : null}

        {auditReport ? (
          auditReport.findings.length === 0 ? (
            <div role="status" className="alert alert--ok">
              <CheckCircle2 size={16} aria-hidden="true" />
              <span>
                {t(
                  `全队列 ${auditReport.totalProfiles} 个隔离环境零防关联碰撞、零策略告警 (${auditReport.passedChecks}/${auditReport.totalChecks} Passed · ${auditReport.scorePercent}%)。`,
                  `All ${auditReport.totalProfiles} isolated profile(s) passed with zero fingerprint collisions and zero warnings (${auditReport.passedChecks}/${auditReport.totalChecks} Passed · ${auditReport.scorePercent}%).`,
                )}
              </span>
            </div>
          ) : (
            <div className="cell-stack" style={{ gap: '0.625rem' }}>
              {auditReport.findings.map((finding) => (
                <div
                  key={finding.id}
                  className={`audit-finding audit-finding--${finding.severity}`}
                >
                  <div className="card__header">
                    <div className="badge-row">
                      {finding.severity === 'critical' ? (
                        <AlertTriangle
                          size={14}
                          style={{ color: 'var(--status-err)' }}
                          aria-hidden="true"
                        />
                      ) : finding.severity === 'warning' ? (
                        <AlertTriangle
                          size={14}
                          style={{ color: 'var(--status-warn)' }}
                          aria-hidden="true"
                        />
                      ) : (
                        <Info
                          size={14}
                          style={{ color: 'var(--accent-cyan)' }}
                          aria-hidden="true"
                        />
                      )}
                      <span className={severityBadgeClass(finding.severity)}>
                        {finding.severity.toUpperCase()}
                      </span>
                      <span className="badge mono">{finding.category}</span>
                    </div>
                    <span className="badge mono">{finding.id}</span>
                  </div>

                  <p className="audit-finding__summary">{finding.summary}</p>

                  {finding.profileIds.length > 0 ? (
                    <div className="badge-row">
                      <span className="field__hint">
                        {isEn ? (
                          'Affected:'
                        ) : (
                          <>
                            受影响环境<span className="sr-only"> (Affected)</span>:
                          </>
                        )}
                      </span>
                      {finding.profileIds.map((pid) => (
                        <span key={pid} className="badge mono">
                          {resolveProfileLabel(pid)}
                        </span>
                      ))}
                    </div>
                  ) : null}

                  <p className="audit-finding__remediation">
                    <strong>
                      {isEn ? (
                        'Remediation:'
                      ) : (
                        <>
                          修复建议<span className="sr-only"> (Remediation)</span>:
                        </>
                      )}
                    </strong>{' '}
                    {finding.remediation}
                  </p>
                </div>
              ))}
            </div>
          )
        ) : (
          <span className="field__hint">
            {t(
              '正在执行全队列跨 Profile 防关联审计...',
              'Running fleet-wide anti-correlation audit...',
            )}
          </span>
        )}
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <Network size={15} aria-hidden="true" />{' '}
              {t(
                '1. Mihomo 独立端口与 Fail-Closed 防泄漏路由',
                '1. Dedicated Proxy Port & Fail-Closed Routing',
              )}
            </h2>
            <span className="badge badge--ok">MATCH,REJECT</span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            {isEn ? (
              <>
                Each profile gets an isolated local mixed port (24100+) and DNS port (34100+).
                Mihomo enforces <code className="mono">rules: [&apos;MATCH,REJECT&apos;]</code>,
                IPv6 off, and Fake-IP + DoH; guest <code className="mono">nftables</code> defaults
                to <code className="mono">policy drop</code> to block WebRTC UDP, QUIC, and DNS leaks.
              </>
            ) : (
              <>
                每个 Profile 分配独立本地混合端口（24100+）与独立 DNS 端口（34100+）。Mihomo 配置强制启用{' '}
                <code className="mono">rules: [&apos;MATCH,REJECT&apos;]</code>、禁用 IPv6、启用 Fake-IP + DoH；容器内{' '}
                <code className="mono">nftables</code> 默认 <code className="mono">policy drop</code>，彻底阻断 WebRTC
                STUN UDP、QUIC 直连与 DNS 抢答泄漏。
              </>
            )}
          </p>
          <div className="badge-row">
            <span className="badge badge--cyan">
              {t(
                `Mihomo 状态: ${proxiesState.mihomoRunning ? '运行中' : '按需唤起'}`,
                `Mihomo Running: ${proxiesState.mihomoRunning ? 'YES' : 'ON-DEMAND'}`,
              )}
            </span>
            <span className="badge">
              {t(`节点: ${proxiesState.nodes.length}`, `Nodes: ${proxiesState.nodes.length}`)}
            </span>
            <span className="badge">
              {t(`代理链: ${proxiesState.chains.length}`, `Chains: ${proxiesState.chains.length}`)}
            </span>
          </div>
        </div>

        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <Globe size={15} aria-hidden="true" />{' '}
              {t(
                '2. 代理出口时区自动对齐与独立语言锁',
                '2. Exit Timezone Alignment & Explicit Locale Lock',
              )}
            </h2>
            <span className="badge badge--cyan">
              {t('零宿主机时区/变量泄漏', 'Zero Host TZ / Env Leak')}
            </span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            {isEn ? (
              <>
                Preflight Gate probes the live public exit IP and valid IANA timezone (e.g.{' '}
                <code className="mono">America/Los_Angeles</code>) through the profile&apos;s proxy,
                locks guest <code className="mono">TZ</code>, and defaults{' '}
                <code className="mono">LANG / LC_ALL</code> to{' '}
                <code className="mono">en_US.UTF-8</code> (or explicit per-profile{' '}
                <code className="mono">zh_CN.UTF-8</code> opt-in with zero host env inheritance).
              </>
            ) : (
              <>
                启动前预检（Preflight Gate）强制通过专属代理端口探测真实公网出口 IP 与有效 IANA 时区（如{' '}
                <code className="mono">America/Los_Angeles</code>），自动锁定容器{' '}
                <code className="mono">TZ</code>，并将 <code className="mono">LANG / LC_ALL</code> 默认锁定为{' '}
                <code className="mono">en_US.UTF-8</code>（亦支持单环境手动显式选择{' '}
                <code className="mono">zh_CN.UTF-8</code>，绝不继承宿主机环境变量）。
              </>
            )}
          </p>
          <div className="badge-row">
            <span className={verifiedBadgeClass}>
              {isEn ? (
                `Verified Profiles: ${verifiedCount} / ${profiles.length}`
              ) : (
                <>
                  已核验环境: {verifiedCount} / {profiles.length}
                  <span className="sr-only">
                    Verified Profiles: {verifiedCount} / {profiles.length}
                  </span>
                </>
              )}
            </span>
            <span className="badge">
              {t('默认语言: en_US.UTF-8', 'Default Locale: en_US.UTF-8')}
            </span>
          </div>
        </div>

        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <FolderLock size={15} aria-hidden="true" />{' '}
              {t(
                '3. 白名单项目挂载与证书固定远程隧道',
                '3. Jailed Project Mounts & Cert-Pinned WSS Tunnel',
              )}
            </h2>
            <span className="badge badge--ok">
              {t('真实路径逃逸守卫', 'Canonical realpath Guard')}
            </span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            {isEn ? (
              <>
                Forbids mounting <code className="mono">/</code>, host{' '}
                <code className="mono">$HOME</code>, OS dirs, and any hidden dot-directories (
                <code className="mono">~/.ssh</code>, <code className="mono">~/.claude</code>,{' '}
                <code className="mono">~/.config</code>). Authorized projects mount solely at{' '}
                <code className="mono">/workspace/projects/&lt;alias&gt;</code>; Remote VPS enforces
                WSS with constant-time SHA-256 certificate pinning.
              </>
            ) : (
              <>
                严禁挂载根目录 <code className="mono">/</code>、宿主机 <code className="mono">$HOME</code>、系统目录及任何隐藏点目录（
                <code className="mono">~/.ssh</code>、<code className="mono">~/.claude</code>、
                <code className="mono">~/.config</code>）。所有项目经符号链接逃逸校验后仅挂载至{' '}
                <code className="mono">/workspace/projects/&lt;alias&gt;</code>；Remote VPS 模式强制使用 WSS +
                常量时间 SHA-256 TLS 证书指纹校验。
              </>
            )}
          </p>
        </div>

        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              <Lock size={15} aria-hidden="true" />{' '}
              {t(
                '4. 硬件指纹反关联与净室环境变量',
                '4. Anti-Correlation Fingerprints & Clean-Room Env',
              )}
            </h2>
            <span className="badge badge--ok">
              {t('密码学无偏采样', 'Crypto Rejection Sampled')}
            </span>
          </div>
          <p className="field__hint" style={{ margin: 0 }}>
            {isEn ? (
              <>
                Generates unbiased cryptographic identities (RFC-1123 hostname, LAA MAC, SMBIOS
                serials, dual isolated Linux users, 32-char extension ID) from real Lenovo / Dell /
                HP / ASRock hardware catalogs. Guest environments are built from an empty allowlist
                without inheriting host <code className="mono">process.env</code>.
              </>
            ) : (
              <>
                基于真实 Lenovo / Dell / HP / ASRock 硬件目录与 USB 声卡生成无模偏差随机标识（RFC-1123 Hostname、LAA
                单播 MAC、SMBIOS 序列号、独立双普通用户、32 位扩展 ID）。环境变量由空对象白名单构建，严禁传入{' '}
                <code className="mono">process.env</code>。
              </>
            )}
          </p>
        </div>
      </div>

      <div className="card">
        <div className="card__header">
          <h2 className="card__title">
            {isEn ? (
              'Live Profile Guardrail Matrix'
            ) : (
              <>
                各环境实时对齐快照<span className="sr-only"> (Live Profile Guardrail Matrix)</span>
              </>
            )}
          </h2>
        </div>
        {profiles.length === 0 ? (
          <p className="field__hint" style={{ margin: 0 }}>
            {t(
              '创建隔离环境后，此处将汇总展示所有环境的出口时区、Locale 锁与白名单挂载审计状态。',
              'Create isolated profiles to monitor exit timezone, locale lock, and jailed mount status across your fleet.',
            )}
          </p>
        ) : (
          <div className="cell-stack">
            {profiles.map((p) => {
              const countryMismatch = isCountryMismatch(p);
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
                      <CheckCircle2
                        size={14}
                        style={{ color: 'var(--status-ok)' }}
                        aria-hidden="true"
                      />
                    ) : isRed ? (
                      <AlertTriangle
                        size={14}
                        style={{ color: 'var(--status-err)' }}
                        aria-hidden="true"
                      />
                    ) : (
                      <AlertTriangle
                        size={14}
                        style={{ color: 'var(--status-warn)' }}
                        aria-hidden="true"
                      />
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
                      {isGreen ? (
                        isEn ? (
                          `Egress Verified (${p.geo.resolvedExitIp})`
                        ) : (
                          <>
                            出口已核验 ({p.geo.resolvedExitIp})
                            <span className="sr-only">
                              Egress Verified ({p.geo.resolvedExitIp})
                            </span>
                          </>
                        )
                      ) : !p.proxy.targetId ? (
                        isEn ? (
                          'Unbound · Blocked'
                        ) : (
                          <>
                            未绑代理 · 已阻断
                            <span className="sr-only">Unbound · Blocked</span>
                          </>
                        )
                      ) : countryMismatch ? (
                        isEn ? (
                          'Egress Error (Country Mismatch)'
                        ) : (
                          <>
                            出口异常（国家不匹配）
                            <span className="sr-only">Egress Error (Country Mismatch)</span>
                          </>
                        )
                      ) : isRed ? (
                        isEn ? (
                          'Egress Error'
                        ) : (
                          <>
                            出口异常
                            <span className="sr-only">Egress Error</span>
                          </>
                        )
                      ) : isEn ? (
                        'Unverified Egress'
                      ) : (
                        <>
                          待核验出口
                          <span className="sr-only">Unverified Egress</span>
                        </>
                      )}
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
                      TZ: {p.geo.resolvedTimezone ?? t('待预检', 'Pending Preflight')}
                    </span>
                    <span className="badge badge--cyan">LANG: {p.geo.resolvedLocale}</span>
                    <span className="badge">
                      {t(
                        `挂载: ${p.authorizedMounts.length}`,
                        `Mounts: ${p.authorizedMounts.length}`,
                      )}
                    </span>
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
