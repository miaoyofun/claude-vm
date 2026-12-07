import { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  AppWindow,
  ArrowRightLeft,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Edit3,
  Gauge,
  Globe,
  MonitorPlay,
  PlayCircle,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Users,
  X,
} from 'lucide-react';
import type {
  AccountDispatchDecision,
  AccountDispatchStrategy,
  AccountTelemetrySource,
  ClaudeDeckBridgeApi,
  HandoffAccountSessionResult,
  HandoffSurfaceTarget,
  IsolatedWindowTarget,
  Profile,
} from '@claudedeck/shared';
import { copyConsoleTextToClipboard } from '../bridge/clipboard.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { ModalDialog } from './ModalDialog.js';

function formatBridgeErrorMessage(err: unknown, fallback = 'Unknown error'): string {
  const raw =
    err instanceof Error
      ? err.message
      : err === null || err === undefined
        ? ''
        : String(err);
  const stripped = raw
    .replace(/^(?:Error:\s*)*Error invoking remote method ['"][^'"]+['"]:\s*/i, '')
    .replace(/^(?:Error:\s*)+/i, '')
    .replace(/\s*\r?\n\s*/g, ' ')
    .trim();
  const normalized = stripped || fallback;
  return normalized.length > 360 ? `${normalized.slice(0, 357)}...` : normalized;
}

export interface AccountPoolViewProps {
  profiles: readonly Profile[];
  busyProfileIds: ReadonlySet<string>;
  api: ClaudeDeckBridgeApi;
  onProfilesChanged: () => Promise<void> | void;
  onOpenIsolatedWindow: (profileId: string, target: IsolatedWindowTarget) => void;
  onOpenWorkbench: (profileId: string) => void;
  onVerifyEgress: (profileId: string) => void;
  onNotify?: (notice: { tone: 'ok' | 'warn' | 'error' | 'info'; message: string }) => void;
}

function isProfileCountryMismatch(p: Profile): boolean {
  return Boolean(
    p.proxy.expectedCountryCode &&
      p.geo.resolvedCountryCode &&
      p.proxy.expectedCountryCode.trim().toUpperCase() !==
        p.geo.resolvedCountryCode.trim().toUpperCase(),
  );
}

function isProfileVerified(p: Profile): boolean {
  return Boolean(
    p.proxy.targetId &&
      p.geo.resolvedExitIp &&
      p.geo.resolvedTimezone &&
      p.status !== 'error' &&
      !p.lastError &&
      (!p.proxy.expectedCountryCode ||
        !p.geo.resolvedCountryCode ||
        p.proxy.expectedCountryCode.toUpperCase() === p.geo.resolvedCountryCode.toUpperCase()),
  );
}

function formatAccountProfileStatus(
  status: Profile['status'],
  t: (zh: string, en: string) => string,
): string {
  switch (status) {
    case 'running':
      return t('运行中', 'Running');
    case 'stopped':
      return t('已停止', 'Stopped');
    case 'error':
      return t('异常', 'Error');
    case 'verifying_egress':
      return t('核验出口中', 'Verifying Egress');
    case 'provisioning':
      return t('初始化中', 'Provisioning');
    case 'stopping':
      return t('停止中', 'Stopping');
    default:
      return String(status);
  }
}

const KNOWN_PLANS = ['Free', 'Pro', 'Max 5x', 'Max 20x', 'Team'] as const;

function parseStrictNumber(raw: string): number {
  if (raw.trim() === '') {
    return Number.NaN;
  }
  return Number(raw);
}

type QuotaTone = 'ok' | 'warn' | 'err';

function getQuotaTone(percent: number): QuotaTone {
  if (percent >= 90) return 'err';
  if (percent >= 70) return 'warn';
  return 'ok';
}

function getPlanBadgeClass(plan: string | null): string {
  if (!plan) return 'badge';
  const lower = plan.trim().toLowerCase();
  if (lower.includes('max 20x')) return 'badge plan-badge--max20x';
  if (lower.includes('max 5x') || lower.includes('max')) return 'badge plan-badge--max5x';
  if (lower.includes('team') || lower.includes('enterprise')) return 'badge plan-badge--team';
  if (lower.includes('pro')) return 'badge plan-badge--pro';
  if (lower.includes('free')) return 'badge plan-badge--free';
  return 'badge badge--cyan';
}

interface QuotaBarProps {
  windowLabel: '5h' | '7d';
  percent: number;
  profileName: string;
}

function QuotaBar({ windowLabel, percent, profileName }: QuotaBarProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(percent * 10) / 10));
  const tone = getQuotaTone(clamped);
  return (
    <div className="quota-bar-row">
      <div className="quota-bar-row__meta">
        <span className="quota-bar-row__label mono">{windowLabel}</span>
        <span
          className={
            tone === 'err'
              ? 'quota-bar-row__pct quota-bar-row__pct--err mono'
              : tone === 'warn'
                ? 'quota-bar-row__pct quota-bar-row__pct--warn mono'
                : 'quota-bar-row__pct quota-bar-row__pct--ok mono'
          }
        >
          {clamped}%
        </span>
      </div>
      <progress
        className={`cd-progress quota-progress cd-progress--${tone} quota-progress--${tone}`}
        max={100}
        value={clamped}
        aria-label={`${profileName} ${windowLabel} quota usage ${clamped}%`}
      />
    </div>
  );
}

function formatTelemetrySourceLabel(
  source: AccountTelemetrySource | undefined,
  isEn: boolean,
): { label: string; badgeClass: string } {
  switch (source) {
    case 'cdp-headers':
    case 'web-usage-api':
      return {
        label: isEn ? 'Live Auto (Web)' : '实时自动感知 (Web)',
        badgeClass: 'badge badge--ok cd-telemetry-badge',
      };
    case 'guest-credentials':
      return {
        label: isEn ? 'VM Auto-Sync' : 'VM 自动同步',
        badgeClass: 'badge badge--cyan cd-telemetry-badge',
      };
    case 'manual':
    default:
      return {
        label: isEn ? 'Manual' : '手动登记',
        badgeClass: 'badge cd-telemetry-badge',
      };
  }
}

function formatRelativeTelemetryAge(
  iso: string | null | undefined,
  isEn: boolean,
  nowMs: number = Date.now(),
): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return null;
  const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  if (diffSec < 60) return isEn ? 'just now' : '刚刚';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return isEn ? `${diffMin}m ago` : `${diffMin} 分钟前`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 24) return isEn ? `${diffHours}h ago` : `${diffHours} 小时前`;
  const diffDays = Math.floor(diffHours / 24);
  return isEn ? `${diffDays}d ago` : `${diffDays} 天前`;
}

function formatLocalHhMm(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return null;
  const d = new Date(parsed);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function toDatetimeLocalValue(iso: string | null | undefined): string {
  if (!iso) return '';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return '';
  const d = new Date(parsed);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function isProfileRateLimited(profile: Profile, nowMs: number = Date.now()): boolean {
  const raw = profile.claudeAccount.rateLimitedUntil;
  if (!raw) return false;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) && ms > nowMs;
}

interface AccountEditFormState {
  email: string;
  plan: string;
  desktopAuthorized: boolean;
  codeAuthorized: boolean;
  autoDispatch: boolean;
  priority: string;
  fiveHourUsagePercent: string;
  sevenDayUsagePercent: string;
  activeSessionCount: string;
  rateLimitedUntilLocal: string;
}

export type AccountPoolSortOrder =
  | 'default'
  | 'balanced-score'
  | 'remaining-5h'
  | 'reset-soonest';

export function getEffectiveFiveHourUsagePercent(
  profile: Profile,
  nowMs: number = Date.now(),
): number {
  const { quotaResetAt, fiveHourUsagePercent } = profile.claudeAccount;
  if (quotaResetAt !== null && quotaResetAt !== undefined) {
    const resetMs = Date.parse(quotaResetAt);
    if (Number.isFinite(resetMs) && resetMs <= nowMs) {
      return 0;
    }
  }
  return fiveHourUsagePercent;
}

export function computeAccountBalancedLoadScore(
  profile: Profile,
  nowMs: number = Date.now(),
): number {
  const effectiveFiveHour = getEffectiveFiveHourUsagePercent(profile, nowMs);
  const { sevenDayUsagePercent, activeSessionCount, priority } = profile.claudeAccount;
  const rawScore =
    effectiveFiveHour * 1.0 +
    sevenDayUsagePercent * 0.4 +
    activeSessionCount * 12 +
    (priority - 100) * 0.05;
  return Math.round(rawScore * 10_000) / 10_000;
}

export function formatRelativeQuotaResetCountdown(
  quotaResetAt: string | null | undefined,
  isEn: boolean,
  nowMs: number = Date.now(),
): string | null {
  if (!quotaResetAt) {
    return null;
  }
  const resetMs = Date.parse(quotaResetAt);
  if (!Number.isFinite(resetMs) || resetMs <= nowMs) {
    return null;
  }
  const totalMinutes = Math.max(1, Math.ceil((resetMs - nowMs) / 60_000));
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (isEn) {
    return `Resets in ${hours}h ${minutes}m`;
  }
  return `${hours} 小时 ${minutes} 分后重置`;
}

function profileToFormState(profile: Profile): AccountEditFormState {
  const activeCooldown = isProfileRateLimited(profile)
    ? toDatetimeLocalValue(profile.claudeAccount.rateLimitedUntil)
    : '';
  return {
    email: profile.claudeAccount.email ?? '',
    plan: profile.claudeAccount.plan ?? '',
    desktopAuthorized: profile.claudeAccount.desktopAuthorized,
    codeAuthorized: profile.claudeAccount.codeAuthorized,
    autoDispatch: profile.claudeAccount.autoDispatch,
    priority: String(profile.claudeAccount.priority),
    fiveHourUsagePercent: String(getEffectiveFiveHourUsagePercent(profile)),
    sevenDayUsagePercent: String(profile.claudeAccount.sevenDayUsagePercent),
    activeSessionCount: String(profile.claudeAccount.activeSessionCount),
    rateLimitedUntilLocal: activeCooldown,
  };
}

export function AccountPoolView({
  profiles,
  busyProfileIds,
  api,
  onProfilesChanged,
  onOpenIsolatedWindow,
  onOpenWorkbench,
  onVerifyEgress,
  onNotify,
}: AccountPoolViewProps) {
  const { isEn, t } = useUiLanguage();
  const [searchQuery, setSearchQuery] = useState('');
  const [onlyAutoDispatch, setOnlyAutoDispatch] = useState(false);
  const [sortOrder, setSortOrder] = useState<AccountPoolSortOrder>('default');
  const [sortAnnouncement, setSortAnnouncement] = useState('');

  // Smart Account Dispatcher state
  const [strategy, setStrategy] = useState<AccountDispatchStrategy>('balanced');
  const [maxFiveHourPercent, setMaxFiveHourPercent] = useState('90');
  const [maxSevenDayPercent, setMaxSevenDayPercent] = useState('95');
  const [requireVerifiedEgress, setRequireVerifiedEgress] = useState(true);
  const [dispatching, setDispatching] = useState(false);
  const [dispatchError, setDispatchError] = useState<string | null>(null);
  const [dispatchDecision, setDispatchDecision] = useState<AccountDispatchDecision | null>(null);

  // Per-row quick toggle busy tracking
  const [togglingProfileIds, setTogglingProfileIds] = useState<Set<string>>(() => new Set());

  // Edit Account Modal state
  const [editingProfile, setEditingProfile] = useState<Profile | null>(null);
  const [form, setForm] = useState<AccountEditFormState>({
    email: '',
    plan: '',
    desktopAuthorized: false,
    codeAuthorized: false,
    autoDispatch: false,
    priority: '100',
    fiveHourUsagePercent: '0',
    sevenDayUsagePercent: '0',
    activeSessionCount: '0',
    rateLimitedUntilLocal: '',
  });
  const [savingAccount, setSavingAccount] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);

  // Clean-Room Session Handoff Modal state
  const [handoffSourceProfile, setHandoffSourceProfile] = useState<Profile | null>(null);
  const [handoffTargetProfileId, setHandoffTargetProfileId] = useState<string>('');
  const [handoffStrategy, setHandoffStrategy] = useState<AccountDispatchStrategy>('balanced');
  const [handoffSurface, setHandoffSurface] = useState<HandoffSurfaceTarget>('isolated-web');
  const [handoffCopyMounts, setHandoffCopyMounts] = useState(true);
  const [handoffMarkRateLimited, setHandoffMarkRateLimited] = useState(true);
  const [handoffSummary, setHandoffSummary] = useState('');
  const [handingOff, setHandingOff] = useState(false);
  const [handoffError, setHandoffError] = useState<string | null>(null);
  const [handoffResult, setHandoffResult] = useState<HandoffAccountSessionResult | null>(null);
  const [copiedHandoffPrompt, setCopiedHandoffPrompt] = useState(false);

  const dispatchReqSeqRef = useRef(0);
  const savingAccountRef = useRef(false);
  const handingOffRef = useRef(false);
  const accountSearchInputRef = useRef<HTMLInputElement | null>(null);
  const profilesRef = useRef(profiles);
  profilesRef.current = profiles;

  useEffect(() => {
    return () => {
      dispatchReqSeqRef.current += 1;
    };
  }, []);

  const strategySelectId = useId();
  const max5hInputId = useId();
  const max7dInputId = useId();
  const requireEgressId = useId();
  const searchInputId = useId();
  const sortSelectId = useId();
  const emailInputId = useId();
  const planSelectId = useId();
  const priorityInputId = useId();
  const fiveHourInputId = useId();
  const sevenDayInputId = useId();
  const activeSessionsInputId = useId();
  const rateLimitInputId = useId();
  const handoffTargetSelectId = useId();
  const handoffStrategySelectId = useId();
  const handoffSurfaceSelectId = useId();
  const handoffSummaryTextareaId = useId();

  const saturatedOrCooldownProfiles = useMemo(() => {
    const nowMs = Date.now();
    return profiles.filter(
      (p) =>
        getEffectiveFiveHourUsagePercent(p, nowMs) >= 90 || isProfileRateLimited(p, nowMs),
    );
  }, [profiles]);

  const stats = useMemo(() => {
    let autoDispatchCount = 0;
    let verifiedCount = 0;
    let highQuotaCount = 0;
    const nowMs = Date.now();
    for (const p of profiles) {
      if (p.claudeAccount.autoDispatch) autoDispatchCount += 1;
      if (isProfileVerified(p)) verifiedCount += 1;
      const effectiveFiveHour = getEffectiveFiveHourUsagePercent(p, nowMs);
      if (effectiveFiveHour >= 90 || p.claudeAccount.sevenDayUsagePercent >= 90) {
        highQuotaCount += 1;
      }
    }
    return { autoDispatchCount, verifiedCount, highQuotaCount };
  }, [profiles]);

  const filteredProfiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const matched = profiles.filter((p) => {
      if (onlyAutoDispatch && !p.claudeAccount.autoDispatch) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        p.name,
        p.group,
        p.claudeAccount.email ?? '',
        p.claudeAccount.plan ?? '',
        p.geo.resolvedExitIp ?? '',
        p.geo.resolvedTimezone ?? '',
        p.geo.resolvedCountryCode ?? '',
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });

    if (sortOrder === 'default') {
      return matched;
    }

    const nowMs = Date.now();
    return [...matched].sort((a, b) => {
      if (sortOrder === 'balanced-score') {
        const scoreDiff =
          computeAccountBalancedLoadScore(a, nowMs) -
          computeAccountBalancedLoadScore(b, nowMs);
        if (scoreDiff !== 0) return scoreDiff;
        return a.name.localeCompare(b.name);
      }

      if (sortOrder === 'remaining-5h') {
        const usageDiff =
          getEffectiveFiveHourUsagePercent(a, nowMs) -
          getEffectiveFiveHourUsagePercent(b, nowMs);
        if (usageDiff !== 0) return usageDiff;
        const sevenDayDiff =
          a.claudeAccount.sevenDayUsagePercent - b.claudeAccount.sevenDayUsagePercent;
        if (sevenDayDiff !== 0) return sevenDayDiff;
        return a.claudeAccount.priority - b.claudeAccount.priority;
      }

      // sortOrder === 'reset-soonest'
      const rawResetA = a.claudeAccount.quotaResetAt
        ? Date.parse(a.claudeAccount.quotaResetAt)
        : Number.NaN;
      const rawResetB = b.claudeAccount.quotaResetAt
        ? Date.parse(b.claudeAccount.quotaResetAt)
        : Number.NaN;
      const aFuture = Number.isFinite(rawResetA) && rawResetA > nowMs;
      const bFuture = Number.isFinite(rawResetB) && rawResetB > nowMs;
      if (aFuture && bFuture) {
        return rawResetA - rawResetB;
      }
      if (aFuture) return -1;
      if (bFuture) return 1;
      return a.name.localeCompare(b.name);
    });
  }, [profiles, searchQuery, onlyAutoDispatch, sortOrder]);

  const winnerProfile = useMemo(() => {
    if (!dispatchDecision?.selectedProfileId) return null;
    return profiles.find((p) => p.id === dispatchDecision.selectedProfileId) ?? null;
  }, [dispatchDecision, profiles]);

  // Clear dispatchDecision only when the selected winner profile has been deleted
  useEffect(() => {
    if (
      dispatchDecision?.selectedProfileId &&
      !profiles.some((p) => p.id === dispatchDecision.selectedProfileId)
    ) {
      setDispatchDecision(null);
    }
  }, [dispatchDecision, profiles]);

  const openEditModal = (profile: Profile) => {
    setEditingProfile(profile);
    setForm(profileToFormState(profile));
    setEditError(null);
  };

  const closeEditModal = () => {
    setEditingProfile(null);
    setEditError(null);
  };

  const handleToggleAutoDispatch = async (profile: Profile, nextEnabled: boolean) => {
    if (!api.updateClaudeAccountMeta) {
      onNotify?.({
        tone: 'error',
        message: 'Current Electron bridge does not expose updateClaudeAccountMeta.',
      });
      return;
    }

    setTogglingProfileIds((prev) => {
      const next = new Set(prev);
      next.add(profile.id);
      return next;
    });

    try {
      await api.updateClaudeAccountMeta({
        profileId: profile.id,
        autoDispatch: nextEnabled,
      });
      await onProfilesChanged();
      onNotify?.({
        tone: 'ok',
        message: t(
          `已${nextEnabled ? '开启' : '关闭'}环境 "${profile.name}" 的智能自动调度 (autoDispatch=${String(nextEnabled)})。`,
          `${nextEnabled ? 'Enabled' : 'Disabled'} smart auto-dispatch for "${profile.name}".`,
        ),
      });
    } catch (err) {
      onNotify?.({
        tone: 'error',
        message: formatBridgeErrorMessage(
          err,
          t('更新自动调度状态失败', 'Failed to toggle auto-dispatch'),
        ),
      });
    } finally {
      setTogglingProfileIds((prev) => {
        const next = new Set(prev);
        next.delete(profile.id);
        return next;
      });
    }
  };

  const handleSaveAccountMeta = async () => {
    if (!editingProfile) return;
    if (!api.updateClaudeAccountMeta) {
      setEditError('Current Electron bridge does not expose updateClaudeAccountMeta.');
      return;
    }

    const trimmedEmail = form.email.trim();
    if (trimmedEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setEditError(
        t(
          '请输入有效的 Claude 账号邮箱地址 (Invalid email address).',
          'Invalid email address.',
        ),
      );
      return;
    }

    const parsedPriority = parseStrictNumber(form.priority);
    if (!Number.isInteger(parsedPriority) || parsedPriority < 1 || parsedPriority > 999) {
      setEditError(
        t(
          '优先级必须为 1 到 999 之间的整数 (Priority must be integer 1..999).',
          'Priority must be integer 1..999.',
        ),
      );
      return;
    }

    const parsed5h = parseStrictNumber(form.fiveHourUsagePercent);
    if (!Number.isFinite(parsed5h) || parsed5h < 0 || parsed5h > 100) {
      setEditError(
        t(
          '5h 滚动使用率必须在 0 到 100 之间 (5h usage must be 0..100).',
          '5h usage must be 0..100.',
        ),
      );
      return;
    }

    const parsed7d = parseStrictNumber(form.sevenDayUsagePercent);
    if (!Number.isFinite(parsed7d) || parsed7d < 0 || parsed7d > 100) {
      setEditError(
        t(
          '7d 周额度使用率必须在 0 到 100 之间 (7d usage must be 0..100).',
          '7d usage must be 0..100.',
        ),
      );
      return;
    }

    const parsedSessions = parseStrictNumber(form.activeSessionCount);
    if (!Number.isInteger(parsedSessions) || parsedSessions < 0) {
      setEditError(
        t(
          '活跃会话数必须为非负整数 (Active sessions must be integer >= 0).',
          'Active sessions must be integer >= 0.',
        ),
      );
      return;
    }

    let parsedRateLimitedUntil: string | null = null;
    if (form.rateLimitedUntilLocal.trim() !== '') {
      const parsedCooldownMs = Date.parse(form.rateLimitedUntilLocal.trim());
      if (!Number.isFinite(parsedCooldownMs)) {
        setEditError(
          t(
            '限流冷却截止时间格式无效 (Invalid rate-limit cooldown datetime).',
            'Invalid rate-limit cooldown datetime.',
          ),
        );
        return;
      }
      parsedRateLimitedUntil = new Date(parsedCooldownMs).toISOString();
    }

    if (savingAccountRef.current) return;
    savingAccountRef.current = true;
    setSavingAccount(true);
    setEditError(null);
    try {
      const resetExpired =
        editingProfile.claudeAccount.quotaResetAt !== null &&
        editingProfile.claudeAccount.quotaResetAt !== undefined &&
        Date.parse(editingProfile.claudeAccount.quotaResetAt) <= Date.now();
      await api.updateClaudeAccountMeta({
        profileId: editingProfile.id,
        email: trimmedEmail || null,
        plan: form.plan.trim() || null,
        desktopAuthorized: form.desktopAuthorized,
        codeAuthorized: form.codeAuthorized,
        autoDispatch: form.autoDispatch,
        priority: parsedPriority,
        fiveHourUsagePercent: parsed5h,
        sevenDayUsagePercent: parsed7d,
        rateLimitedUntil: parsedRateLimitedUntil,
        ...(resetExpired ? { quotaResetAt: null } : {}),
        activeSessionCount: parsedSessions,
      });
      await onProfilesChanged();
      const savedName = editingProfile.name;
      closeEditModal();
      onNotify?.({
        tone: 'ok',
        message: t(
          `已保存环境 "${savedName}" 的 Claude 账号与额度配置 (5h ${parsed5h}% · 7d ${parsed7d}% · Priority #${parsedPriority})。`,
          `Saved account & quota settings for "${savedName}" (5h ${parsed5h}% · 7d ${parsed7d}% · Priority #${parsedPriority}).`,
        ),
      });
    } catch (err) {
      setEditError(
        formatBridgeErrorMessage(err, t('保存账号配置失败', 'Failed to save account settings')),
      );
    } finally {
      savingAccountRef.current = false;
      setSavingAccount(false);
    }
  };

  const handleClearCooldown = async (profile: Profile) => {
    if (!api.updateClaudeAccountMeta) return;
    setTogglingProfileIds((prev) => new Set(prev).add(profile.id));
    try {
      await api.updateClaudeAccountMeta({
        profileId: profile.id,
        rateLimitedUntil: null,
      });
      await onProfilesChanged();
      onNotify?.({
        tone: 'ok',
        message: t(
          `已手动解除环境 "${profile.name}" 的限流冷却状态。`,
          `Cleared rate-limit cooldown for "${profile.name}".`,
        ),
      });
    } catch (err) {
      onNotify?.({
        tone: 'error',
        message: formatBridgeErrorMessage(
          err,
          t('解除限流冷却失败', 'Failed to clear cooldown'),
        ),
      });
    } finally {
      setTogglingProfileIds((prev) => {
        const next = new Set(prev);
        next.delete(profile.id);
        return next;
      });
    }
  };

  const openHandoffModal = (sourceProf: Profile) => {
    setHandoffSourceProfile(sourceProf);
    setHandoffTargetProfileId('');
    setHandoffStrategy('balanced');
    setHandoffSurface('isolated-web');
    setHandoffCopyMounts(true);
    setHandoffMarkRateLimited(true);
    setHandoffSummary('');
    setHandoffError(null);
    setHandoffResult(null);
    setCopiedHandoffPrompt(false);
  };

  const closeHandoffModal = () => {
    if (handingOffRef.current) return;
    setHandoffSourceProfile(null);
    setHandoffError(null);
    setHandoffResult(null);
    setCopiedHandoffPrompt(false);
  };

  const handleExecuteHandoff = async () => {
    if (!handoffSourceProfile || handingOffRef.current) return;
    if (typeof api.handoffAccountSession !== 'function') {
      setHandoffError('Current Electron bridge does not expose handoffAccountSession.');
      return;
    }
    handingOffRef.current = true;
    setHandingOff(true);
    setHandoffError(null);
    setCopiedHandoffPrompt(false);
    try {
      const res = await api.handoffAccountSession({
        sourceProfileId: handoffSourceProfile.id,
        ...(handoffTargetProfileId ? { targetProfileId: handoffTargetProfileId } : {}),
        strategy: handoffStrategy,
        contextSummary: handoffSummary,
        copyAuthorizedMounts: handoffCopyMounts,
        markSourceRateLimited: handoffMarkRateLimited,
        launchTargetSurface: handoffSurface,
      });
      setHandoffResult(res);
      await onProfilesChanged();
      onNotify?.({
        tone: 'ok',
        message: t(
          `纯净切号接力完成：已从 "${handoffSourceProfile.name}" 切换至 "${res.targetProfileName}"（同步挂载 ${res.copiedMountCount} 项，零凭据/指纹迁移）。`,
          `Clean-room handoff complete: "${handoffSourceProfile.name}" -> "${res.targetProfileName}" (${res.copiedMountCount} mounts synced; zero cookies/fingerprints copied).`,
        ),
      });
    } catch (err) {
      setHandoffError(
        formatBridgeErrorMessage(err, t('执行切号接力失败', 'Failed to execute handoff')),
      );
    } finally {
      handingOffRef.current = false;
      setHandingOff(false);
    }
  };

  const handleCopyHandoffPrompt = async () => {
    if (!handoffResult?.stagedPromptText) return;
    setHandoffError(null);
    try {
      await copyConsoleTextToClipboard(handoffResult.stagedPromptText);
      setCopiedHandoffPrompt(true);
    } catch (err) {
      setCopiedHandoffPrompt(false);
      setHandoffError(
        formatBridgeErrorMessage(err, t('复制接力提示词失败', 'Failed to copy handoff prompt')),
      );
    }
  };

  const handleDispatchNext = async () => {
    if (!api.dispatchNextClaudeAccount) {
      setDispatchError('Current Electron bridge does not expose dispatchNextClaudeAccount.');
      return;
    }

    const parsedMax5h = parseStrictNumber(maxFiveHourPercent);
    if (!Number.isFinite(parsedMax5h) || parsedMax5h < 1 || parsedMax5h > 100) {
      setDispatchError(
        t(
          '5h 额度上限必须在 1 到 100 之间 (Max 5h threshold must be 1..100).',
          'Max 5h threshold must be 1..100.',
        ),
      );
      return;
    }
    const parsedMax7d = parseStrictNumber(maxSevenDayPercent);
    if (!Number.isFinite(parsedMax7d) || parsedMax7d < 1 || parsedMax7d > 100) {
      setDispatchError(
        t(
          '7d 周额度上限必须在 1 到 100 之间 (Max 7d threshold must be 1..100).',
          'Max 7d threshold must be 1..100.',
        ),
      );
      return;
    }

    const reqId = ++dispatchReqSeqRef.current;
    setDispatching(true);
    setDispatchError(null);
    try {
      const decision = await api.dispatchNextClaudeAccount({
        strategy,
        requireVerifiedEgress,
        maxFiveHourPercent: parsedMax5h,
        maxSevenDayPercent: parsedMax7d,
      });
      if (reqId !== dispatchReqSeqRef.current) return;
      if (
        decision.selectedProfileId &&
        !profilesRef.current.some((p) => p.id === decision.selectedProfileId)
      ) {
        setDispatchDecision(null);
        return;
      }
      setDispatchDecision(decision);
    } catch (err) {
      if (reqId !== dispatchReqSeqRef.current) return;
      setDispatchError(
        formatBridgeErrorMessage(err, t('智能账号调度失败', 'Failed to dispatch account')),
      );
    } finally {
      if (reqId === dispatchReqSeqRef.current) {
        setDispatching(false);
      }
    }
  };

  const rawPreview5h = parseStrictNumber(form.fiveHourUsagePercent);
  const editPreview5h = Number.isFinite(rawPreview5h)
    ? Math.max(0, Math.min(100, rawPreview5h))
    : 0;
  const rawPreview7d = parseStrictNumber(form.sevenDayUsagePercent);
  const editPreview7d = Number.isFinite(rawPreview7d)
    ? Math.max(0, Math.min(100, rawPreview7d))
    : 0;

  return (
    <section aria-labelledby="accounts-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="accounts-heading" className="page-title">
            {isEn ? (
              'Accounts & Quota'
            ) : (
              <>
                账号池与调度<span className="sr-only"> · Multi-Account Pool &amp; Quota Scheduler</span>
              </>
            )}
          </h1>
        </div>
        <div className="toolbar-meta">
          <span className="status-meta">
            {t(`共 ${profiles.length} 个`, `${profiles.length} Total`)}
          </span>
          <span className="toolbar-meta__sep" aria-hidden="true">
            ·
          </span>
          <span className="status-meta">
            <span
              className={stats.autoDispatchCount > 0 ? 'status-dot status-dot--ok' : 'status-dot'}
              aria-hidden="true"
            />
            <span>
              {t(`自动调度 ${stats.autoDispatchCount}`, `Auto-Dispatch ${stats.autoDispatchCount}`)}
            </span>
          </span>
          <span className="sr-only">Auto-Dispatch: {stats.autoDispatchCount}</span>
          <span className="toolbar-meta__sep" aria-hidden="true">
            ·
          </span>
          <span className="status-meta">
            {t(
              `已验出口 ${stats.verifiedCount}/${profiles.length}`,
              `Verified ${stats.verifiedCount}/${profiles.length}`,
            )}
          </span>
          {stats.highQuotaCount > 0 ? (
            <>
              <span className="toolbar-meta__sep" aria-hidden="true">
                ·
              </span>
              <span className="badge badge--err">
                {t(`额度 ≥ 90%: ${stats.highQuotaCount}`, `Quota ≥ 90%: ${stats.highQuotaCount}`)}
              </span>
            </>
          ) : null}
        </div>
      </header>

      {/* Non-blocking 1-Click Clean-Room Session Handoff Callout when saturated or rate-limited */}
      {saturatedOrCooldownProfiles.length > 0 ? (
        <div
          role="status"
          aria-live="polite"
          data-testid="account-handoff-callout"
          className="cd-handoff-callout"
        >
          <div className="cd-handoff-callout__info">
            <ShieldAlert size={16} className="cd-handoff-callout__icon" aria-hidden="true" />
            <div className="cell-stack" style={{ gap: '0.15rem' }}>
              <strong className="cd-handoff-callout__title">
                {t(
                  `检测到 ${saturatedOrCooldownProfiles.length} 个账号接近限流或处于冷却中（${saturatedOrCooldownProfiles
                    .slice(0, 2)
                    .map((p) => p.name)
                    .join('、')}）`,
                  `${saturatedOrCooldownProfiles.length} account(s) saturated or in rate-limit cooldown (${saturatedOrCooldownProfiles
                    .slice(0, 2)
                    .map((p) => p.name)
                    .join(', ')})`,
                )}
              </strong>
              <span className="field__hint">
                {t(
                  '可发起一键纯净切号接力：仅携带脱敏任务摘要与白名单挂载目录切换至待命号，绝不复制任何 Cookie 或设备指纹。',
                  'Switch cleanly to a standby account with redacted task context & verified mounts — zero cookies or device fingerprints copied.',
                )}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="btn btn--sm btn--primary"
            data-testid="callout-one-click-handoff-btn"
            disabled={profiles.length < 2}
            onClick={() => openHandoffModal(saturatedOrCooldownProfiles[0]!)}
          >
            <ArrowRightLeft size={13} aria-hidden="true" />
            {t('一键切号接力', '1-Click Handoff')}
          </button>
        </div>
      ) : null}

      {/* Top Smart Account Dispatcher Card */}
      <section className="card dispatch-card" aria-label="Smart Account Dispatcher">
        <div className="card__header">
          <div className="badge-row">
            <Sparkles size={16} style={{ color: 'var(--accent-cyan)' }} aria-hidden="true" />
            <h2 className="card__title">
              {isEn ? (
                'Smart Account Dispatcher'
              ) : (
                <>
                  智能账号调度器<span className="sr-only"> (Smart Account Dispatcher)</span>
                </>
              )}
            </h2>
            <span className="badge badge--cyan">
              <ShieldCheck size={11} aria-hidden="true" />{' '}
              {t('Fail-Closed 门禁', 'Fail-Closed Gate')}
            </span>
          </div>
          <span className="field__hint">
            {t(
              '自动过滤未核验出口、缺少时区对齐、额度触顶或未启用自动调度的隔离环境',
              'Automatically excludes profiles with unverified egress, missing timezone lock, saturated quota, or auto-dispatch disabled',
            )}
          </span>
        </div>

        <div className="dispatch-controls">
          <div className="field" style={{ flex: '1.4 1 220px' }}>
            <label htmlFor={strategySelectId} className="field__label">
              {isEn ? (
                'Dispatch Strategy'
              ) : (
                <>
                  调度策略<span className="sr-only"> (Dispatch Strategy)</span>
                </>
              )}
            </label>
            <select
              id={strategySelectId}
              className="select"
              value={strategy}
              onChange={(e) => setStrategy(e.target.value as AccountDispatchStrategy)}
            >
              <option value="balanced">{t('均衡分配', 'Balanced Load')}</option>
              <option value="priority-order">{t('按优先级顺序', 'Priority Order')}</option>
            </select>
          </div>

          <div className="field" style={{ flex: '0.8 1 130px' }}>
            <label htmlFor={max5hInputId} className="field__label">
              {isEn ? (
                'Max 5h Quota (%)'
              ) : (
                <>
                  5h 额度上限<span className="sr-only"> (Max 5h %)</span>
                </>
              )}
            </label>
            <input
              id={max5hInputId}
              type="number"
              min={1}
              max={100}
              className="input input--mono"
              value={maxFiveHourPercent}
              onChange={(e) => setMaxFiveHourPercent(e.target.value)}
            />
          </div>

          <div className="field" style={{ flex: '0.8 1 130px' }}>
            <label htmlFor={max7dInputId} className="field__label">
              {isEn ? (
                'Max 7d Quota (%)'
              ) : (
                <>
                  7d 额度上限<span className="sr-only"> (Max 7d %)</span>
                </>
              )}
            </label>
            <input
              id={max7dInputId}
              type="number"
              min={1}
              max={100}
              className="input input--mono"
              value={maxSevenDayPercent}
              onChange={(e) => setMaxSevenDayPercent(e.target.value)}
            />
          </div>

          <div className="dispatch-controls__action">
            <label htmlFor={requireEgressId} className="table-select-label field__label">
              <input
                id={requireEgressId}
                type="checkbox"
                className="deck-checkbox"
                checked={requireVerifiedEgress}
                onChange={(e) => setRequireVerifiedEgress(e.target.checked)}
              />
              <span>
                {isEn ? (
                  'Require Verified Egress & TZ'
                ) : (
                  <>
                    仅调度已核验出口 IP &amp; TZ<span className="sr-only"> (Verified Egress)</span>
                  </>
                )}
              </span>
            </label>

            <button
              type="button"
              className="btn btn--primary"
              disabled={dispatching}
              onClick={() => void handleDispatchNext()}
            >
              <PlayCircle size={15} aria-hidden="true" />
              {dispatching ? (
                t('调度计算中...', 'Dispatching...')
              ) : isEn ? (
                'Dispatch Next Account'
              ) : (
                <>
                  智能分配下一可用账号
                  <span className="sr-only"> (Dispatch Next Account)</span>
                </>
              )}
            </button>
          </div>
        </div>

        {dispatchError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>{dispatchError}</span>
          </div>
        ) : null}

        {dispatchDecision ? (
          <div className="cell-stack" style={{ gap: '0.75rem' }}>
            {dispatchDecision.selectedProfileId ? (
              <div
                className="dispatch-winner"
                role="status"
                data-testid="dispatch-winner-card"
              >
                <div className="card__header">
                  <div className="badge-row">
                    <CheckCircle2
                      size={16}
                      style={{ color: 'var(--status-ok)' }}
                      aria-hidden="true"
                    />
                    <strong className="card__title">
                      {t(
                        `推荐调度目标：${dispatchDecision.selectedProfileName}`,
                        `Selected Target: ${dispatchDecision.selectedProfileName}`,
                      )}
                    </strong>
                    <span className="badge badge--ok">
                      {dispatchDecision.strategy === 'balanced'
                        ? t('均衡分配', 'Balanced')
                        : t('按优先级顺序', 'Priority Order')}
                    </span>
                    {winnerProfile?.claudeAccount.plan ? (
                      <span className={getPlanBadgeClass(winnerProfile.claudeAccount.plan)}>
                        {winnerProfile.claudeAccount.plan}
                      </span>
                    ) : null}
                    {dispatchDecision.rankedCandidates[0] ? (
                      <span className="badge badge--cyan mono">
                        {t(
                          `优先级 #${dispatchDecision.rankedCandidates[0].priority} · 评分 ${dispatchDecision.rankedCandidates[0].score}`,
                          `Priority #${dispatchDecision.rankedCandidates[0].priority} · Score ${dispatchDecision.rankedCandidates[0].score}`,
                        )}
                      </span>
                    ) : null}
                  </div>

                  <div className="toolbar-group">
                    <button
                      type="button"
                      className="btn btn--sm btn--primary"
                      disabled={busyProfileIds.has(dispatchDecision.selectedProfileId)}
                      onClick={() =>
                        onOpenIsolatedWindow(dispatchDecision.selectedProfileId!, 'claude-web')
                      }
                    >
                      <AppWindow size={13} aria-hidden="true" />
                      {t('打开隔离窗口', 'Open Window')}
                    </button>
                    <button
                      type="button"
                      className="btn btn--sm btn--success"
                      onClick={() => onOpenWorkbench(dispatchDecision.selectedProfileId!)}
                    >
                      <MonitorPlay size={13} aria-hidden="true" />
                      {t('进入工作台', 'Workbench')}
                    </button>
                  </div>
                </div>

                <p className="field__hint" style={{ margin: 0, color: 'var(--text-secondary)' }}>
                  {dispatchDecision.reason}
                </p>

                {dispatchDecision.rankedCandidates[0] ? (
                  <div className="badge-row">
                    {winnerProfile?.claudeAccount.email ? (
                      <span className="badge mono">{winnerProfile.claudeAccount.email}</span>
                    ) : null}
                    <span className="badge mono">
                      5h: {dispatchDecision.rankedCandidates[0].fiveHourUsagePercent}%
                    </span>
                    <span className="badge mono">
                      7d: {dispatchDecision.rankedCandidates[0].sevenDayUsagePercent}%
                    </span>
                    <span className="badge badge--ok mono">
                      {t(
                        `出口: ${dispatchDecision.rankedCandidates[0].exitIp ?? '未核验'}`,
                        `Exit: ${dispatchDecision.rankedCandidates[0].exitIp ?? 'Unverified'}`,
                      )}
                    </span>
                    <span className="badge badge--cyan mono">
                      {t(
                        `时区: ${dispatchDecision.rankedCandidates[0].timezone ?? '待核验'}`,
                        `TZ: ${dispatchDecision.rankedCandidates[0].timezone ?? 'Pending'}`,
                      )}
                    </span>
                  </div>
                ) : null}

                {dispatchDecision.rankedCandidates.length > 1 ? (
                  <div className="badge-row">
                    <span className="field__hint">{t('候选队列:', 'Ranked Queue:')}</span>
                    {dispatchDecision.rankedCandidates.map((cand, index) => (
                      <span
                        key={cand.profileId}
                        className={index === 0 ? 'badge badge--ok mono' : 'badge mono'}
                      >
                        #{index + 1} {cand.profileName} (5h {cand.fiveHourUsagePercent}% · P
                        {cand.priority})
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : (
              <div role="status" className="alert alert--error" data-testid="dispatch-empty-alert">
                <ShieldAlert size={16} aria-hidden="true" />
                <span>{dispatchDecision.reason}</span>
              </div>
            )}

            {dispatchDecision.skippedProfiles.length > 0 ? (
              <div className="card card--inset" style={{ gap: '0.5rem' }}>
                <div className="card__header">
                  <strong className="card__title">
                    {t(
                      `已安全跳过的不可用环境 (${dispatchDecision.skippedProfiles.length})`,
                      `Skipped Ineligible Profiles (${dispatchDecision.skippedProfiles.length})`,
                    )}
                  </strong>
                  <span className="badge badge--warn">
                    {t('透明门禁审计', 'Transparent Fail-Closed Audit')}
                  </span>
                </div>
                <div
                  tabIndex={0}
                  role="region"
                  aria-label="Skipped Ineligible Profiles"
                  className="table-wrapper table-wrapper--compact"
                >
                  <table className="deck-table deck-table--skipped">
                    <thead>
                      <tr>
                        <th scope="col">{t('隔离环境', 'Profile')}</th>
                        <th scope="col">{t('安全跳过原因', 'Skip Reason')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dispatchDecision.skippedProfiles.map((item) => (
                        <tr key={item.profileId}>
                          <th scope="row">{item.profileName}</th>
                          <td data-label={t('安全跳过原因', 'Skip Reason')}>
                            <span className="badge badge--warn">{item.reason}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      {/* Filter Toolbar */}
      <div className="toolbar">
        <div className="toolbar-group">
          <div className="search-field search-field--clearable">
            <input
              ref={accountSearchInputRef}
              id={searchInputId}
              type="search"
              className="input input--search"
              aria-label="Search account pool profiles"
              placeholder={t(
                '搜索环境名 / 邮箱 / 方案 / IP / 时区...',
                'Search profile, email, plan, IP, or TZ...',
              )}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            {searchQuery.length > 0 ? (
              <button
                type="button"
                className="proxy-search-clear"
                aria-label={t('清除搜索 (Clear account search)', 'Clear account search')}
                onClick={() => {
                  setSearchQuery('');
                  accountSearchInputRef.current?.focus();
                }}
              >
                <X size={12} aria-hidden="true" />
              </button>
            ) : null}
          </div>
          <div className="segmented-control" role="group" aria-label="Filter accounts by dispatch status">
            <button
              type="button"
              className="pill-btn"
              aria-pressed={!onlyAutoDispatch}
              onClick={() => setOnlyAutoDispatch(false)}
            >
              {t(`全部环境 (${profiles.length})`, `All Profiles (${profiles.length})`)}
            </button>
            <button
              type="button"
              className="pill-btn"
              aria-pressed={onlyAutoDispatch}
              onClick={() => setOnlyAutoDispatch(true)}
            >
              {t(
                `仅看自动调度 (${stats.autoDispatchCount})`,
                `Auto-Dispatch (${stats.autoDispatchCount})`,
              )}
            </button>
          </div>
          <label htmlFor={sortSelectId} className="sr-only">
            {t('账号排序方式', 'Sort accounts by')}
          </label>
          <select
            id={sortSelectId}
            aria-label={t('账号排序方式', 'Sort accounts by')}
            data-testid="account-sort-select"
            className="select select--compact"
            value={sortOrder}
            onChange={(e) => {
              const nextOrder = e.target.value as AccountPoolSortOrder;
              setSortOrder(nextOrder);
              const orderLabel =
                nextOrder === 'balanced-score'
                  ? t('智能负载分优先', 'Smart Load Score')
                  : nextOrder === 'remaining-5h'
                    ? t('5h 剩余额度优先', 'Most 5h Quota Remaining')
                    : nextOrder === 'reset-soonest'
                      ? t('重置时间最近', 'Resetting Soonest')
                      : t('默认顺序', 'Default Order');
              setSortAnnouncement(
                t(
                  `已按「${orderLabel}」排序，共 ${filteredProfiles.length} 个账号`,
                  `Sorted ${filteredProfiles.length} accounts by ${orderLabel}`,
                ),
              );
            }}
          >
            <option value="default">{t('默认顺序', 'Default Order')}</option>
            <option value="balanced-score">{t('智能负载分优先', 'Smart Load Score')}</option>
            <option value="remaining-5h">
              {t('5h 剩余额度优先', 'Most 5h Quota Remaining')}
            </option>
            <option value="reset-soonest">{t('重置时间最近', 'Resetting Soonest')}</option>
          </select>
          <p role="status" aria-live="polite" className="sr-only">
            {sortAnnouncement}
          </p>
        </div>

        <div className="badge-row">
          <span className="badge badge--ok">{t('额度 < 70%', 'Quota < 70%')}</span>
          <span className="badge badge--warn">70–89%</span>
          <span className="badge badge--err">{t('≥ 90% 饱和', '≥ 90% Saturated')}</span>
        </div>
      </div>

      {/* Account Pool Responsive Sticky Table */}
      {profiles.length === 0 ? (
        <div role="status" className="empty-state">
          <div className="empty-state__icon" aria-hidden="true">
            <Users size={26} />
          </div>
          <h2 className="empty-state__title">
            {isEn ? (
              'No Profiles in Account Pool'
            ) : (
              <>
                暂无隔离环境账号<span className="sr-only"> (0 Profiles in Account Pool)</span>
              </>
            )}
          </h2>
          <p className="empty-state__desc">
            {t(
              '前往「环境管理」创建隔离环境后，即可在此配置 Claude 订阅方案、额度水位与自动调度优先级。',
              'Create isolated profiles in Profiles to configure Claude plans, quota levels, and auto-dispatch priority here.',
            )}
          </p>
        </div>
      ) : filteredProfiles.length === 0 ? (
        <div role="status" className="empty-state">
          <div className="empty-state__icon" aria-hidden="true">
            <Sliders size={22} />
          </div>
          <h2 className="empty-state__title">
            {t('当前筛选条件下无匹配账号', 'No accounts match the current filter')}
          </h2>
          <button
            type="button"
            className="btn btn--sm"
            onClick={() => {
              setSearchQuery('');
              setOnlyAutoDispatch(false);
              setSortOrder('default');
            }}
          >
            {isEn ? (
              'Reset Filters'
            ) : (
              <>
                重置筛选<span className="sr-only"> (Reset Filters)</span>
              </>
            )}
          </button>
        </div>
      ) : (
        <div
          tabIndex={0}
          role="region"
          aria-label="Claude Account Pool"
          className="table-wrapper"
        >
          <table className="deck-table deck-table--accounts">
            <thead>
              <tr>
                <th scope="col">
                  {isEn ? (
                    'Profile & Account'
                  ) : (
                    <>
                      环境与账号<span className="sr-only"> Profile &amp; Claude Account</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Authorization'
                  ) : (
                    <>
                      授权状态<span className="sr-only"> Auth</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    '5h / 7d Quota'
                  ) : (
                    <>
                      5h / 7d 额度水位<span className="sr-only"> Quota</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Egress & Locale'
                  ) : (
                    <>
                      出口与时区<span className="sr-only"> Egress &amp; TZ</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Auto-Dispatch'
                  ) : (
                    <>
                      自动调度<span className="sr-only"> Dispatch</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Actions'
                  ) : (
                    <>
                      操作<span className="sr-only"> Actions</span>
                    </>
                  )}
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredProfiles.map((prof) => {
                const isBusy = busyProfileIds.has(prof.id);
                const isToggling = togglingProfileIds.has(prof.id);
                const countryMismatch = isProfileCountryMismatch(prof);
                const egressVerified = isProfileVerified(prof);
                const shortLocale = prof.geo.resolvedLocale.replace(/\.UTF-8$/i, '');

                return (
                  <tr
                    key={prof.id}
                    className={
                      dispatchDecision?.selectedProfileId === prof.id
                        ? 'deck-table__row--selected'
                        : undefined
                    }
                  >
                    <th scope="row">
                      <div className="cell-stack">
                        <div className="badge-row">
                          <span
                            className="accent-dot"
                            style={{ backgroundColor: prof.accentColor }}
                            aria-hidden="true"
                          />
                          <span>{prof.name}</span>
                          <span
                            className={
                              prof.status === 'running'
                                ? 'badge badge--ok'
                                : prof.status === 'error'
                                  ? 'badge badge--err'
                                  : prof.status === 'verifying_egress' ||
                                      prof.status === 'provisioning' ||
                                      prof.status === 'stopping'
                                    ? 'badge badge--cyan'
                                    : 'badge'
                            }
                          >
                            {formatAccountProfileStatus(prof.status, t)}
                          </span>
                        </div>
                        <span className="field__hint mono">
                          {prof.claudeAccount.email ?? t('未绑定邮箱', 'No Email Linked')}
                        </span>
                        <div className="badge-row">
                          <span className={getPlanBadgeClass(prof.claudeAccount.plan)}>
                            {prof.claudeAccount.plan ?? t('未设置方案', 'Unspecified Plan')}
                          </span>
                          <span className="badge">{prof.group}</span>
                        </div>
                      </div>
                    </th>

                    <td data-label={t('授权状态', 'Authorization')}>
                      <div className="cell-stack">
                        <div className="badge-row">
                          <span
                            className={
                              prof.claudeAccount.desktopAuthorized
                                ? 'badge badge--ok'
                                : 'badge'
                            }
                          >
                            Desktop {prof.claudeAccount.desktopAuthorized ? '✓' : '✗'}
                          </span>
                          <span
                            className={
                              prof.claudeAccount.codeAuthorized
                                ? 'badge badge--ok'
                                : 'badge'
                            }
                          >
                            Code {prof.claudeAccount.codeAuthorized ? '✓' : '✗'}
                          </span>
                        </div>
                        {prof.claudeAccount.activeSessionCount > 0 ? (
                          <span className="badge badge--cyan mono">
                            {t(
                              `活跃会话: ${prof.claudeAccount.activeSessionCount}`,
                              `Sessions: ${prof.claudeAccount.activeSessionCount}`,
                            )}
                          </span>
                        ) : (
                          <span className="field__hint">
                            {t('空闲（0 个活跃会话）', 'Idle (0 active sessions)')}
                          </span>
                        )}
                      </div>
                    </td>

                    <td
                      style={{ minInlineSize: '190px' }}
                      data-label={t('5h / 7d 额度水位', '5h / 7d Quota')}
                    >
                      <div className="cell-stack">
                        <QuotaBar
                          windowLabel="5h"
                          percent={getEffectiveFiveHourUsagePercent(prof)}
                          profileName={prof.name}
                        />
                        <QuotaBar
                          windowLabel="7d"
                          percent={prof.claudeAccount.sevenDayUsagePercent}
                          profileName={prof.name}
                        />
                        {(() => {
                          const nowMs = Date.now();
                          const rateLimited = isProfileRateLimited(prof, nowMs);
                          const cooldownHhMm = rateLimited
                            ? formatLocalHhMm(prof.claudeAccount.rateLimitedUntil)
                            : null;
                          const countdown = formatRelativeQuotaResetCountdown(
                            prof.claudeAccount.quotaResetAt,
                            isEn,
                            nowMs,
                          );
                          const resetHhMm = countdown
                            ? formatLocalHhMm(prof.claudeAccount.quotaResetAt)
                            : null;
                          const telemetryMeta = formatTelemetrySourceLabel(
                            prof.claudeAccount.telemetrySource,
                            isEn,
                          );
                          const telemetryAge = formatRelativeTelemetryAge(
                            prof.claudeAccount.lastTelemetryAt,
                            isEn,
                            nowMs,
                          );

                          return (
                            <>
                              {rateLimited && cooldownHhMm ? (
                                <div className="badge-row">
                                  <span
                                    className="badge badge--err mono"
                                    data-testid={`rate-limited-badge-${prof.id}`}
                                    title={prof.claudeAccount.rateLimitedUntil ?? undefined}
                                  >
                                    <Clock size={11} aria-hidden="true" />{' '}
                                    {t(`限流冷却至 ${cooldownHhMm}`, `Cooldown until ${cooldownHhMm}`)}
                                  </span>
                                  <button
                                    type="button"
                                    className="btn btn--sm cd-inline-clear-btn"
                                    data-testid={`clear-cooldown-btn-${prof.id}`}
                                    disabled={isToggling}
                                    onClick={() => void handleClearCooldown(prof)}
                                  >
                                    {t('解除冷却', 'Clear')}
                                  </button>
                                </div>
                              ) : null}
                              {countdown ? (
                                <div className="badge-row">
                                  <span
                                    className="badge badge--cyan mono"
                                    data-testid={`quota-reset-countdown-${prof.id}`}
                                    title={prof.claudeAccount.quotaResetAt ?? undefined}
                                  >
                                    {countdown}
                                  </span>
                                  {resetHhMm ? (
                                    <span className="badge mono">
                                      {t(`预计重置 ${resetHhMm}`, `Est. ${resetHhMm}`)}
                                    </span>
                                  ) : null}
                                </div>
                              ) : null}
                              <div className="badge-row">
                                <span
                                  className={telemetryMeta.badgeClass}
                                  data-testid={`telemetry-source-badge-${prof.id}`}
                                >
                                  <Radio size={10} aria-hidden="true" /> {telemetryMeta.label}
                                  {telemetryAge ? ` · ${telemetryAge}` : ''}
                                </span>
                              </div>
                            </>
                          );
                        })()}
                      </div>
                    </td>

                    <td data-label={t('出口与时区', 'Egress & Locale')}>
                      <div className="cell-stack">
                        <div className="badge-row">
                          {egressVerified ? (
                            <span className="badge badge--ok mono">
                              <Globe size={11} aria-hidden="true" /> {prof.geo.resolvedExitIp} (
                              {prof.geo.resolvedCountryCode ?? '--'})
                            </span>
                          ) : countryMismatch ? (
                            <span
                              className="badge badge--err"
                              title={prof.lastError ?? undefined}
                            >
                              <AlertTriangle size={11} aria-hidden="true" />{' '}
                              {t(
                                `国家不匹配 (${prof.geo.resolvedCountryCode} ≠ ${prof.proxy.expectedCountryCode})`,
                                `Country Mismatch (${prof.geo.resolvedCountryCode} ≠ ${prof.proxy.expectedCountryCode})`,
                              )}
                            </span>
                          ) : prof.lastError || prof.status === 'error' ? (
                            <span
                              className="badge badge--err"
                              title={prof.lastError ?? undefined}
                            >
                              <AlertTriangle size={11} aria-hidden="true" />{' '}
                              {t('出口校验异常', 'Unverified · Egress Error')}
                            </span>
                          ) : (
                            <span className="badge badge--warn">
                              <AlertTriangle size={11} aria-hidden="true" />{' '}
                              {isEn ? (
                                'Unverified Egress'
                              ) : (
                                <>
                                  出口待核验
                                  <span className="sr-only">Unverified Egress</span>
                                </>
                              )}
                            </span>
                          )}
                        </div>
                        <div className="badge-row">
                          <span
                            className={
                              prof.geo.resolvedTimezone
                                ? 'badge badge--cyan mono'
                                : 'badge badge--warn mono'
                            }
                          >
                            TZ: {prof.geo.resolvedTimezone ?? t('待核验', 'Pending')}
                          </span>
                          <span className="badge badge--cyan mono">{shortLocale}</span>
                        </div>
                        {!egressVerified ? (
                          <div>
                            <button
                              type="button"
                              className="btn btn--sm"
                              disabled={isBusy}
                              onClick={() => onVerifyEgress(prof.id)}
                            >
                              <Activity size={12} aria-hidden="true" />
                              {isEn ? (
                                'Verify IP'
                              ) : (
                                <>
                                  测出口<span className="sr-only"> (Verify IP &amp; TZ)</span>
                                </>
                              )}
                            </button>
                          </div>
                        ) : null}
                      </div>
                    </td>

                    <td data-label={t('自动调度', 'Auto-Dispatch')}>
                      <div className="cell-stack">
                        <label className="table-select-label">
                          <input
                            type="checkbox"
                            className="deck-checkbox"
                            aria-label={`Toggle auto-dispatch for ${prof.name}`}
                            checked={prof.claudeAccount.autoDispatch}
                            disabled={isToggling}
                            onChange={(e) =>
                              void handleToggleAutoDispatch(prof, e.target.checked)
                            }
                          />
                          <span
                            className={
                              prof.claudeAccount.autoDispatch
                                ? 'badge badge--ok'
                                : 'badge'
                            }
                          >
                            {prof.claudeAccount.autoDispatch
                              ? t('已开启', 'Auto ON')
                              : t('已关闭', 'Auto OFF')}
                          </span>
                        </label>
                        <span className="badge mono">
                          <Gauge size={11} aria-hidden="true" />{' '}
                          {isEn ? (
                            `Priority #${prof.claudeAccount.priority}`
                          ) : (
                            <>
                              优先级 #{prof.claudeAccount.priority}
                              <span className="sr-only">Priority #{prof.claudeAccount.priority}</span>
                            </>
                          )}
                        </span>
                      </div>
                    </td>

                    <td data-label={t('操作', 'Actions')}>
                      <div className="cell-stack">
                        <button
                          type="button"
                          className="btn btn--sm btn--primary"
                          onClick={() => openEditModal(prof)}
                        >
                          <Edit3 size={12} aria-hidden="true" />
                          {isEn ? (
                            'Edit Account'
                          ) : (
                            <>
                              编辑账号
                              <span className="sr-only"> · 编辑额度/账号 (Edit Account)</span>
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          className="btn btn--sm"
                          data-testid={`handoff-btn-${prof.id}`}
                          disabled={profiles.length < 2}
                          title={
                            profiles.length < 2
                              ? t('至少需要 2 个隔离环境才能执行切号接力', 'At least 2 profiles are required for handoff')
                              : undefined
                          }
                          onClick={() => openHandoffModal(prof)}
                        >
                          <ArrowRightLeft size={12} aria-hidden="true" />
                          {t('切号接力', 'Handoff')}
                        </button>
                        <button
                          type="button"
                          className="btn btn--sm"
                          onClick={() => onOpenWorkbench(prof.id)}
                        >
                          <MonitorPlay size={12} aria-hidden="true" />
                          {t('进入工作台', 'Workbench')}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Native <dialog> Edit Account & Quota Modal */}
      <ModalDialog
        open={Boolean(editingProfile)}
        disableClose={savingAccount}
        title={
          editingProfile
            ? t(
                `编辑额度与账号 · ${editingProfile.name}`,
                `Edit Account & Quota · ${editingProfile.name}`,
              )
            : t('编辑额度与账号', 'Edit Account & Quota')
        }
        subtitle={t(
          '配置绑定 Claude 邮箱、订阅套餐、5h/7d 额度水位及智能调度优先级',
          'Configure Claude email, subscription plan, 5h/7d quota usage, and dispatch priority',
        )}
        onClose={closeEditModal}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={savingAccount}
              onClick={closeEditModal}
            >
              {isEn ? (
                'Cancel'
              ) : (
                <>
                  取消<span className="sr-only"> (Cancel)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={savingAccount}
              onClick={() => void handleSaveAccountMeta()}
            >
              {savingAccount ? (
                t('保存中...', 'Saving...')
              ) : isEn ? (
                'Save Account'
              ) : (
                <>
                  保存账号配置<span className="sr-only"> (Save Account)</span>
                </>
              )}
            </button>
          </>
        }
      >
        {editError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>{editError}</span>
          </div>
        ) : null}

        <div className="grid-2">
          <div className="field">
            <label htmlFor={emailInputId} className="field__label">
              {t('Claude 账号邮箱', 'Claude Email')}
            </label>
            <input
              id={emailInputId}
              type="email"
              className="input input--mono"
              placeholder="account@example.com"
              value={form.email}
              onChange={(e) => setForm((prev) => ({ ...prev, email: e.target.value }))}
              autoFocus
              data-autofocus="true"
            />
          </div>

          <div className="field">
            <label htmlFor={planSelectId} className="field__label">
              {t('订阅方案', 'Subscription Plan')}
            </label>
            <select
              id={planSelectId}
              className="select"
              value={form.plan}
              onChange={(e) => setForm((prev) => ({ ...prev, plan: e.target.value }))}
            >
              <option value="">{t('未设置', 'Unspecified')}</option>
              {KNOWN_PLANS.map((planName) => (
                <option key={planName} value={planName}>
                  {planName}
                </option>
              ))}
              {form.plan &&
              !KNOWN_PLANS.includes(form.plan as (typeof KNOWN_PLANS)[number]) ? (
                <option value={form.plan}>{form.plan}</option>
              ) : null}
            </select>
          </div>
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor={fiveHourInputId} className="field__label">
              {t('5h 滚动额度使用率 (%)', '5h Rolling Usage (%)')}
            </label>
            <input
              id={fiveHourInputId}
              type="number"
              min={0}
              max={100}
              step={1}
              className="input input--mono"
              value={form.fiveHourUsagePercent}
              onChange={(e) =>
                setForm((prev) => ({ ...prev, fiveHourUsagePercent: e.target.value }))
              }
            />
            <progress
              className={`cd-progress quota-progress cd-progress--${getQuotaTone(editPreview5h)} quota-progress--${getQuotaTone(editPreview5h)}`}
              max={100}
              value={editPreview5h}
              aria-label={`5h usage preview ${editPreview5h}%`}
            />
          </div>

          <div className="field">
            <label htmlFor={sevenDayInputId} className="field__label">
              {t('7d 周额度使用率 (%)', '7d Weekly Usage (%)')}
            </label>
            <input
              id={sevenDayInputId}
              type="number"
              min={0}
              max={100}
              step={1}
              className="input input--mono"
              value={form.sevenDayUsagePercent}
              onChange={(e) =>
                setForm((prev) => ({ ...prev, sevenDayUsagePercent: e.target.value }))
              }
            />
            <progress
              className={`cd-progress quota-progress cd-progress--${getQuotaTone(editPreview7d)} quota-progress--${getQuotaTone(editPreview7d)}`}
              max={100}
              value={editPreview7d}
              aria-label={`7d usage preview ${editPreview7d}%`}
            />
          </div>
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor={priorityInputId} className="field__label">
              {t('调度优先级 (1–999)', 'Dispatch Priority (1–999)')}
            </label>
            <input
              id={priorityInputId}
              type="number"
              min={1}
              max={999}
              step={1}
              className="input input--mono"
              value={form.priority}
              onChange={(e) => setForm((prev) => ({ ...prev, priority: e.target.value }))}
            />
            <span className="field__hint">
              {t('数值越小优先级越高（1 为最高优先级）', 'Lower number = higher priority (1 is highest)')}
            </span>
          </div>

          <div className="field">
            <label htmlFor={activeSessionsInputId} className="field__label">
              {t('当前活跃会话数', 'Active Sessions')}
            </label>
            <input
              id={activeSessionsInputId}
              type="number"
              min={0}
              step={1}
              className="input input--mono"
              value={form.activeSessionCount}
              onChange={(e) =>
                setForm((prev) => ({ ...prev, activeSessionCount: e.target.value }))
              }
            />
          </div>
        </div>

        <div className="field">
          <label htmlFor={rateLimitInputId} className="field__label">
            {t('限流冷却截止时间（可选）', 'Rate-Limit Cooldown Until (Optional)')}
          </label>
          <div className="toolbar-group" style={{ flexWrap: 'nowrap' }}>
            <input
              id={rateLimitInputId}
              type="datetime-local"
              className="input input--mono"
              value={form.rateLimitedUntilLocal}
              onChange={(e) =>
                setForm((prev) => ({ ...prev, rateLimitedUntilLocal: e.target.value }))
              }
            />
            {form.rateLimitedUntilLocal ? (
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => setForm((prev) => ({ ...prev, rateLimitedUntilLocal: '' }))}
              >
                {t('清除冷却', 'Clear')}
              </button>
            ) : null}
          </div>
          <span className="field__hint">
            {t(
              '留空或点击「清除冷却」即可立即恢复该账号参与自动调度',
              'Leave empty or click Clear to immediately restore dispatch eligibility',
            )}
          </span>
        </div>

        <div className="card card--inset" style={{ gap: '0.5rem' }}>
          <span className="field__label">{t('授权与自动调度开关', 'Authorizations & Dispatch')}</span>
          <div className="toolbar-group" style={{ gap: '1rem' }}>
            <label className="table-select-label">
              <input
                type="checkbox"
                className="deck-checkbox"
                checked={form.desktopAuthorized}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, desktopAuthorized: e.target.checked }))
                }
              />
              <span>{t('Desktop 已授权', 'Desktop Authorized')}</span>
            </label>

            <label className="table-select-label">
              <input
                type="checkbox"
                className="deck-checkbox"
                checked={form.codeAuthorized}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, codeAuthorized: e.target.checked }))
                }
              />
              <span>{t('Code 已授权', 'Code Authorized')}</span>
            </label>

            <label className="table-select-label">
              <input
                type="checkbox"
                className="deck-checkbox"
                checked={form.autoDispatch}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, autoDispatch: e.target.checked }))
                }
              />
              <span>{t('启用自动调度', 'Auto-Dispatch')}</span>
            </label>
          </div>
        </div>
      </ModalDialog>

      {/* Native <dialog> Clean-Room Session Handoff Modal */}
      <ModalDialog
        open={Boolean(handoffSourceProfile)}
        disableClose={handingOff}
        title={
          handoffSourceProfile
            ? t(
                `纯净切号接力 · ${handoffSourceProfile.name}`,
                `Clean-Room Session Handoff · ${handoffSourceProfile.name}`,
              )
            : t('纯净切号接力', 'Clean-Room Session Handoff')
        }
        subtitle={t(
          '在完全隔离的新账号环境中无缝续接当前工程任务',
          'Continue your engineering task seamlessly in a clean isolated standby profile',
        )}
        onClose={closeHandoffModal}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={handingOff}
              onClick={closeHandoffModal}
            >
              {handoffResult ? t('完成关闭', 'Done') : t('取消', 'Cancel')}
            </button>
            <button
              type="button"
              className="btn btn--primary"
              data-testid="confirm-handoff-btn"
              disabled={handingOff || !handoffSourceProfile}
              onClick={() => void handleExecuteHandoff()}
            >
              <ArrowRightLeft size={14} aria-hidden="true" />
              {handingOff
                ? t('正在切换环境...', 'Handing off...')
                : t('执行纯净切号接力', 'Execute Clean-Room Handoff')}
            </button>
          </>
        }
      >
        <div className="cd-cleanroom-guarantee" role="note">
          <ShieldCheck size={16} className="cd-cleanroom-guarantee__icon" aria-hidden="true" />
          <span>
            {t(
              '净室防关联承诺：仅迁移脱敏对话摘要与已校验项目挂载目录；绝不迁移 Cookie / Token / 设备指纹。',
              'Clean-Room Guarantee: Transfers ONLY redacted conversation summary & verified project mounts; NEVER copies Cookies, Tokens, or device fingerprints.',
            )}
          </span>
        </div>

        {handoffError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>{handoffError}</span>
          </div>
        ) : null}

        <div className="grid-2">
          <div className="field">
            <label htmlFor={handoffTargetSelectId} className="field__label">
              {t('接力目标账号', 'Target Standby Profile')}
            </label>
            <select
              id={handoffTargetSelectId}
              className="select"
              value={handoffTargetProfileId}
              disabled={handingOff}
              onChange={(e) => setHandoffTargetProfileId(e.target.value)}
              autoFocus
              data-autofocus="true"
            >
              <option value="">
                {t('自动调度最优待命号', 'Auto-Dispatch Optimal Standby Account')}
              </option>
              {profiles
                .filter((p) => p.id !== handoffSourceProfile?.id)
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} (5h {getEffectiveFiveHourUsagePercent(p)}% ·{' '}
                    {p.claudeAccount.plan ?? t('未设方案', 'No Plan')})
                  </option>
                ))}
            </select>
          </div>

          <div className="field">
            <label htmlFor={handoffSurfaceSelectId} className="field__label">
              {t('目标启动终端', 'Launch Target Surface')}
            </label>
            <select
              id={handoffSurfaceSelectId}
              className="select"
              value={handoffSurface}
              disabled={handingOff}
              onChange={(e) => setHandoffSurface(e.target.value as HandoffSurfaceTarget)}
            >
              <option value="isolated-web">
                {t('独立反检测浏览器', 'Isolated Anti-Detect Browser')}
              </option>
              <option value="claude-desktop">VM Claude Desktop</option>
              <option value="claude-code">VM Claude Code</option>
              <option value="none">{t('仅预备环境', 'Stage Environment Only')}</option>
            </select>
          </div>
        </div>

        {!handoffTargetProfileId ? (
          <div className="field">
            <label htmlFor={handoffStrategySelectId} className="field__label">
              {t('自动寻优策略', 'Auto-Dispatch Strategy')}
            </label>
            <select
              id={handoffStrategySelectId}
              className="select"
              value={handoffStrategy}
              disabled={handingOff}
              onChange={(e) => setHandoffStrategy(e.target.value as AccountDispatchStrategy)}
            >
              <option value="balanced">{t('均衡负载优先', 'Balanced Load')}</option>
              <option value="priority-order">{t('按优先级顺序', 'Priority Order')}</option>
            </select>
          </div>
        ) : null}

        <div className="card card--inset" style={{ gap: '0.5rem' }}>
          <div className="toolbar-group" style={{ gap: '1rem' }}>
            <label className="table-select-label">
              <input
                type="checkbox"
                className="deck-checkbox"
                checked={handoffCopyMounts}
                disabled={handingOff}
                onChange={(e) => setHandoffCopyMounts(e.target.checked)}
              />
              <span>
                {t(
                  `同步已校验项目挂载目录 (${handoffSourceProfile?.authorizedMounts.length ?? 0})`,
                  `Copy Verified Project Mounts (${handoffSourceProfile?.authorizedMounts.length ?? 0})`,
                )}
              </span>
            </label>

            <label className="table-select-label">
              <input
                type="checkbox"
                className="deck-checkbox"
                checked={handoffMarkRateLimited}
                disabled={handingOff}
                onChange={(e) => setHandoffMarkRateLimited(e.target.checked)}
              />
              <span>
                {t(
                  '将原账号标记为限流冷却',
                  'Mark source account rate-limited',
                )}
              </span>
            </label>
          </div>
        </div>

        <div className="field">
          <label htmlFor={handoffSummaryTextareaId} className="field__label">
            {t('脱敏上下文摘要（可选，留空自动从翻译流提取）', 'Redacted Context Summary (Optional — auto-extracted if blank)')}
          </label>
          <textarea
            id={handoffSummaryTextareaId}
            className="textarea textarea--mono"
            rows={3}
            disabled={handingOff}
            placeholder={t(
              '留空将自动从后端最近对话流提取脱敏摘要（自动剥离宿主机路径与敏感凭据）...',
              'Leave blank to auto-extract a redacted summary from recent translation stream...',
            )}
            value={handoffSummary}
            onChange={(e) => setHandoffSummary(e.target.value)}
          />
        </div>

        {handoffResult ? (
          <div
            className="cd-handoff-result"
            role="status"
            data-testid="handoff-result-card"
          >
            <div className="card__header">
              <div className="badge-row">
                <CheckCircle2
                  size={15}
                  style={{ color: 'var(--status-ok)' }}
                  aria-hidden="true"
                />
                <strong>
                  {t(
                    `已切换至：${handoffResult.targetProfileName}`,
                    `Handed Off To: ${handoffResult.targetProfileName}`,
                  )}
                </strong>
                <span className="badge badge--ok mono">
                  {t(
                    `同步挂载 ${handoffResult.copiedMountCount} 项`,
                    `${handoffResult.copiedMountCount} Mount(s)`,
                  )}
                </span>
                <span className="badge badge--cyan mono">{handoffResult.launchedSurface}</span>
              </div>
              <button
                type="button"
                className="btn btn--sm btn--primary"
                data-testid="copy-handoff-prompt-btn"
                onClick={() => void handleCopyHandoffPrompt()}
              >
                {copiedHandoffPrompt ? (
                  <>
                    <Check size={12} aria-hidden="true" />
                    {t('已复制提示词', 'Copied')}
                  </>
                ) : (
                  <>
                    <Copy size={12} aria-hidden="true" />
                    {t('复制接力提示词', 'Copy Handoff Prompt')}
                  </>
                )}
              </button>
            </div>
            <pre className="cd-handoff-result__prompt mono">{handoffResult.stagedPromptText}</pre>
          </div>
        ) : null}
      </ModalDialog>
    </section>
  );
}
