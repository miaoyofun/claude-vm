import { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  AppWindow,
  Check,
  CheckCircle2,
  Columns2,
  Copy,
  Download,
  Edit3,
  FolderInput,
  FolderLock,
  Globe,
  MonitorPlay,
  Network,
  Play,
  Plus,
  Rocket,
  RotateCcw,
  Shield,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  DomainExitOverride,
  EgressServiceProbeItem,
  EgressServiceReachabilityMatrix,
  IpReputationClass,
  IsolatedWindowTarget,
  Profile,
  ProxyChain,
  ProxyNode,
  ResetIdentityMode,
  RuntimeMode,
  UpdateProfileInput,
} from '@claudedeck/shared';
import {
  ClipboardUnavailableError,
  copyConsoleTextToClipboard,
} from '../bridge/clipboard.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { ModalDialog } from './ModalDialog.js';

export interface ProfilesViewProps {
  profiles: readonly Profile[];
  proxyNodes: readonly ProxyNode[];
  proxyChains: readonly ProxyChain[];
  busyProfileIds: ReadonlySet<string>;
  seedingDemo?: boolean;
  batchVerifying?: boolean;
  api: ClaudeDeckBridgeApi;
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
  onBatchVerifyEgress: (profileIds: string[]) => void;
  onVerifyAllEgress?: () => Promise<void> | void;
  onRefresh?: () => Promise<void> | void;
  onUpdateProfile?: (input: UpdateProfileInput) => Promise<Profile> | Promise<void> | void;
  onNotify?: (notice: { tone: 'ok' | 'warn' | 'error' | 'info'; message: string }) => void;
  onBatchLaunchProfiles: (profileIds: string[]) => void;
  onBatchStopProfiles: (profileIds: string[]) => void;
  onTileTwoProfiles: (profileIds: [string, string]) => void;
  onOpenIsolatedWindow: (profileId: string, target: IsolatedWindowTarget) => void;
  onProfilesImported: (imported: Profile[]) => void;
  onOpenOnboardingWizard?: () => void;
}

const RUNTIME_LABELS_ZH: Readonly<Record<RuntimeMode, string>> = {
  'local-container': '本地容器',
  'local-vm': '本地虚拟机',
  'remote-vps': '远程 VPS',
  'preview-sandbox': '预览沙箱',
};

const RUNTIME_LABELS_EN: Readonly<Record<RuntimeMode, string>> = {
  'local-container': 'Local Container',
  'local-vm': 'Local VM',
  'remote-vps': 'Remote VPS',
  'preview-sandbox': 'Sandbox',
};

function formatProfileStatusLabel(status: Profile['status'], isEn: boolean): string {
  if (isEn) return status.toUpperCase();
  switch (status) {
    case 'running':
      return '运行中';
    case 'stopped':
      return '已停止';
    case 'error':
      return '异常';
    case 'verifying_egress':
      return '核验出口中';
    case 'provisioning':
      return '初始化中';
    case 'stopping':
      return '停止中';
    default:
      return String(status).toUpperCase();
  }
}

type ProfileStatusFilter = 'all' | 'running' | 'verified' | 'pending';

function isProfileCountryMismatch(profile: Profile): boolean {
  return Boolean(
    profile.proxy.expectedCountryCode &&
      profile.geo.resolvedCountryCode &&
      profile.geo.resolvedCountryCode.trim().toUpperCase() !==
        profile.proxy.expectedCountryCode.trim().toUpperCase(),
  );
}

function isProfileVerified(profile: Profile): boolean {
  return Boolean(
    profile.proxy.targetId &&
      profile.geo.resolvedExitIp &&
      profile.geo.resolvedTimezone &&
      profile.status !== 'error' &&
      !profile.lastError &&
      !isProfileCountryMismatch(profile),
  );
}

function formatProfileIpClassPill(
  ipClass: IpReputationClass | undefined,
  isEn: boolean,
): { label: string; warn: boolean } | null {
  switch (ipClass) {
    case 'residential-isp':
      return { label: isEn ? 'Res' : '住宅', warn: false };
    case 'mobile':
      return { label: isEn ? 'Mob' : '移动', warn: false };
    case 'business':
      return { label: isEn ? 'Biz' : '商宽', warn: false };
    case 'datacenter-hosting':
      return { label: isEn ? 'DC' : '机房', warn: true };
    case 'proxy-vpn':
      return { label: isEn ? 'VPN' : '代理', warn: true };
    default:
      return null;
  }
}

interface ProfileServiceReachabilityChip {
  key: string;
  label: string;
  symbol: '✓' | '!' | '✗';
  tone: 'ok' | 'warn' | 'err';
  title: string;
}

function buildProfileServiceMatrixChips(
  matrix: EgressServiceReachabilityMatrix | null | undefined,
): ProfileServiceReachabilityChip[] {
  if (!matrix) return [];
  const rows: ReadonlyArray<{ key: string; label: string; probe: EgressServiceProbeItem }> = [
    { key: 'claudeWeb', label: 'Claude', probe: matrix.claudeWeb },
    { key: 'anthropicApi', label: 'API', probe: matrix.anthropicApi },
    { key: 'googleOauth', label: 'Google', probe: matrix.googleOauth },
    { key: 'stripeCheckout', label: 'Stripe', probe: matrix.stripeCheckout },
    { key: 'cloudflareTurnstile', label: 'CF', probe: matrix.cloudflareTurnstile },
  ];
  const chips: ProfileServiceReachabilityChip[] = [];
  for (const { key, label, probe } of rows) {
    if (probe.status === 'skipped') continue;
    const symbol: '✓' | '!' | '✗' =
      probe.status === 'ok' ? '✓' : probe.status === 'challenged' ? '!' : '✗';
    const tone: 'ok' | 'warn' | 'err' =
      probe.status === 'ok' ? 'ok' : probe.status === 'challenged' ? 'warn' : 'err';
    const titleParts = [`${label}: ${probe.status}`];
    if (probe.httpStatus !== null) titleParts.push(`HTTP ${probe.httpStatus}`);
    if (probe.latencyMs !== null) titleParts.push(`${probe.latencyMs}ms`);
    if (probe.detail) titleParts.push(probe.detail);
    chips.push({ key, label, symbol, tone, title: titleParts.join(' · ') });
  }
  return chips;
}

function formatProfileDomainOverridesPill(
  overrides: readonly DomainExitOverride[] | undefined,
  isEn: boolean,
): { label: string; title: string } | null {
  const enabled = (overrides ?? []).filter((r) => r.enabled);
  if (enabled.length === 0) return null;
  const title = enabled.map((r) => `${r.label}: ${r.domainSuffixes.join(', ')}`).join(' | ');
  if (enabled.length === 1) {
    const first = enabled[0]!;
    const isStripe =
      first.id === 'stripe-checkout' ||
      first.domainSuffixes.some((d) => d.toLowerCase().includes('stripe'));
    const shortName = isStripe
      ? 'Stripe'
      : first.label.trim().slice(0, 12) || first.domainSuffixes[0] || 'Rule';
    return {
      label: isEn ? `Split · ${shortName}` : `分流 · ${shortName}`,
      title,
    };
  }
  return {
    label: isEn ? `Split ×${enabled.length}` : `分流 ×${enabled.length}`,
    title,
  };
}

export function ProfilesView({
  profiles,
  proxyNodes,
  proxyChains,
  busyProfileIds,
  seedingDemo = false,
  batchVerifying = false,
  api,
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
  onBatchVerifyEgress,
  onVerifyAllEgress,
  onRefresh,
  onUpdateProfile,
  onNotify,
  onBatchLaunchProfiles,
  onBatchStopProfiles,
  onTileTwoProfiles,
  onOpenIsolatedWindow,
  onProfilesImported,
  onOpenOnboardingWizard,
}: ProfilesViewProps) {
  const { isEn, t } = useUiLanguage();
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedGroup, setSelectedGroup] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<ProfileStatusFilter>('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());

  // Export .cdeck Backup Modal state
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [exportBusy, setExportBusy] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportedPayload, setExportedPayload] = useState<string | null>(null);
  const [exportedCount, setExportedCount] = useState(0);
  const [copiedPayload, setCopiedPayload] = useState(false);

  // Import .cdeck Backup Modal state
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [importPassphrase, setImportPassphrase] = useState('');
  const [importPayload, setImportPayload] = useState('');
  const [regenerateFingerprints, setRegenerateFingerprints] = useState(false);
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importSuccess, setImportSuccess] = useState<string | null>(null);

  // Standalone one-click batch egress verification state (used when onVerifyAllEgress is not provided)
  const [localBatchVerifying, setLocalBatchVerifying] = useState(false);
  const [localBatchNotice, setLocalBatchNotice] = useState<{
    tone: 'ok' | 'warn' | 'error';
    message: string;
  } | null>(null);
  const localBatchVerifyingRef = useRef(false);
  const exportBusyRef = useRef(false);
  const importBusyRef = useRef(false);
  const batchMutatingRef = useRef(false);

  // Destructive delete confirmation modal state (single or batch)
  const [deleteConfirmTarget, setDeleteConfirmTarget] = useState<
    | { mode: 'single'; profile: Profile }
    | { mode: 'batch'; profiles: Profile[] }
    | null
  >(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  // Batch Proxy Rebind modal state
  const [batchProxyModalOpen, setBatchProxyModalOpen] = useState(false);
  const [batchProxyMode, setBatchProxyMode] = useState<'node' | 'chain'>('node');
  const [batchProxyTargetId, setBatchProxyTargetId] = useState<string>('');
  const [batchProxyBusy, setBatchProxyBusy] = useState(false);
  const [batchProxyError, setBatchProxyError] = useState<string | null>(null);

  // Batch Move Group modal state
  const [batchGroupModalOpen, setBatchGroupModalOpen] = useState(false);
  const [batchGroupValue, setBatchGroupValue] = useState<string>('');
  const [batchGroupBusy, setBatchGroupBusy] = useState(false);
  const [batchGroupError, setBatchGroupError] = useState<string | null>(null);
  const [openingCliIds, setOpeningCliIds] = useState<Set<string>>(() => new Set());
  const openingCliIdsRef = useRef<Set<string>>(new Set());

  const selectAllRef = useRef<HTMLInputElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const exportPassId = useId();
  const exportPayloadId = useId();
  const importPassId = useId();
  const importPayloadId = useId();
  const batchProxyModeId = useId();
  const batchProxyTargetIdAttr = useId();
  const batchGroupInputId = useId();

  useEffect(() => {
    const handleGlobalKeyDown = (e: globalThis.KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return;
      if (e.key.toLowerCase() !== 'k') return;
      if (typeof document !== 'undefined' && document.querySelector('dialog[open]')) {
        return;
      }

      const isEditableOrDialog = (el: EventTarget | null): boolean => {
        if (!(el instanceof HTMLElement)) return false;
        if (el.closest('dialog:not([open])')) return false;
        const tag = el.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
        if (el.isContentEditable) return true;
        return Boolean(el.closest('dialog[open]'));
      };

      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      if (isEditableOrDialog(e.target) || isEditableOrDialog(activeEl)) {
        return;
      }

      const input = searchInputRef.current;
      if (!input) return;
      e.preventDefault();
      input.focus();
      input.select();
    };

    window.addEventListener('keydown', handleGlobalKeyDown);
    return () => {
      window.removeEventListener('keydown', handleGlobalKeyDown);
    };
  }, []);

  const existingProfileIdSet = useMemo(() => new Set(profiles.map((p) => p.id)), [profiles]);

  const activeSelectedIds = useMemo(
    () => Array.from(selectedIds).filter((id) => existingProfileIdSet.has(id)),
    [selectedIds, existingProfileIdSet],
  );

  const groups = useMemo(() => {
    const set = new Set<string>();
    for (const p of profiles) {
      set.add(p.group);
    }
    return Array.from(set).sort();
  }, [profiles]);

  const statusCounts = useMemo(() => {
    let running = 0;
    let verified = 0;
    let pending = 0;
    for (const p of profiles) {
      if (p.status === 'running') running += 1;
      if (isProfileVerified(p)) verified += 1;
      else pending += 1;
    }
    return { all: profiles.length, running, verified, pending };
  }, [profiles]);

  const filteredProfiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return profiles.filter((p) => {
      if (selectedGroup !== 'ALL' && p.group !== selectedGroup) {
        return false;
      }
      if (statusFilter === 'running' && p.status !== 'running') {
        return false;
      }
      if (statusFilter === 'verified' && !isProfileVerified(p)) {
        return false;
      }
      if (statusFilter === 'pending' && isProfileVerified(p)) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        p.name,
        p.group,
        p.notes,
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
  }, [profiles, searchQuery, selectedGroup, statusFilter]);

  useEffect(() => {
    if (selectedGroup !== 'ALL' && !groups.includes(selectedGroup)) {
      setSelectedGroup('ALL');
    }
  }, [groups, selectedGroup]);

  const visibleProfileIdSet = useMemo(
    () => new Set(filteredProfiles.map((p) => p.id)),
    [filteredProfiles],
  );
  const visibleSelectedIds = useMemo(
    () => activeSelectedIds.filter((id) => visibleProfileIdSet.has(id)),
    [activeSelectedIds, visibleProfileIdSet],
  );
  const hiddenSelectedCount = activeSelectedIds.length - visibleSelectedIds.length;

  const allVisibleSelected =
    filteredProfiles.length > 0 && filteredProfiles.every((p) => selectedIds.has(p.id));
  const someVisibleSelected =
    filteredProfiles.some((p) => selectedIds.has(p.id)) && !allVisibleSelected;

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someVisibleSelected;
    }
  }, [someVisibleSelected]);

  const toggleSelectAllVisible = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) {
        for (const p of filteredProfiles) {
          next.delete(p.id);
        }
      } else {
        for (const p of filteredProfiles) {
          next.add(p.id);
        }
      }
      return next;
    });
  };

  const toggleSelectOne = (profileId: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(profileId)) next.delete(profileId);
      else next.add(profileId);
      return next;
    });
  };

  const resolveBoundProxyInfo = (
    profile: Profile,
  ): { name: string; missing: boolean } | null => {
    if (!profile.proxy.targetId) return null;
    if (profile.proxy.mode === 'node') {
      const node = proxyNodes.find((n) => n.id === profile.proxy.targetId);
      return node
        ? { name: node.name, missing: false }
        : { name: t('节点已失效', 'Missing Node'), missing: true };
    }
    const chain = proxyChains.find((c) => c.id === profile.proxy.targetId);
    return chain
      ? { name: chain.name, missing: false }
      : { name: t('代理链已失效', 'Missing Chain'), missing: true };
  };

  const openExportBackupModal = () => {
    setExportPassphrase('');
    setExportError(null);
    setExportedPayload(null);
    setExportedCount(0);
    setCopiedPayload(false);
    setExportModalOpen(true);
  };

  const closeExportBackupModal = () => {
    setExportModalOpen(false);
    setExportPassphrase('');
    setExportedPayload(null);
    setExportedCount(0);
    setExportError(null);
    setCopiedPayload(false);
  };

  const handleGenerateBackup = async () => {
    if (exportBusyRef.current) return;
    if (activeSelectedIds.length === 0) {
      setExportError(t('请至少选择一个隔离环境。', 'Select at least one profile.'));
      return;
    }
    if (exportPassphrase.length < 8) {
      setExportError(
        t(
          '加密密码长度至少为 8 位 (Passphrase must be at least 8 characters).',
          'Passphrase must be at least 8 characters.',
        ),
      );
      return;
    }
    if (!api.exportProfilesBackup) {
      setExportError('Current Electron bridge does not expose exportProfilesBackup.');
      return;
    }

    exportBusyRef.current = true;
    setExportBusy(true);
    setExportError(null);
    setCopiedPayload(false);
    try {
      const res = await api.exportProfilesBackup({
        profileIds: activeSelectedIds,
        passphrase: exportPassphrase,
      });
      setExportedPayload(res.payload);
      setExportedCount(res.count);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : String(err));
    } finally {
      exportBusyRef.current = false;
      setExportBusy(false);
    }
  };

  const handleCopyBackupPayload = async () => {
    if (!exportedPayload) return;
    setExportError(null);
    try {
      await copyConsoleTextToClipboard(exportedPayload);
      setCopiedPayload(true);
    } catch (err) {
      setCopiedPayload(false);
      if (err instanceof ClipboardUnavailableError) {
        setExportError(
          t(
            '剪贴板写入不可用，请手动复制下方 .cdeck 载荷 (Clipboard API unavailable; please copy manually).',
            'Clipboard API unavailable; please copy the .cdeck payload below manually.',
          ),
        );
        return;
      }
      setExportError(
        t(
          `复制到剪贴板失败，请手动复制下方 .cdeck 载荷 (Clipboard copy failed: ${err instanceof Error ? err.message : String(err)})`,
          `Clipboard copy failed: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    }
  };

  const openImportBackupModal = () => {
    setImportPassphrase('');
    setImportPayload('');
    setRegenerateFingerprints(false);
    setImportError(null);
    setImportSuccess(null);
    setImportModalOpen(true);
  };

  const closeImportBackupModal = () => {
    setImportModalOpen(false);
    setImportPassphrase('');
    setImportPayload('');
    setImportError(null);
    setImportSuccess(null);
  };

  const handleImportBackupSubmit = async () => {
    if (importBusyRef.current) return;
    if (importPassphrase.length < 8) {
      setImportError(
        t(
          '解密密码长度至少为 8 位 (Passphrase must be at least 8 characters).',
          'Passphrase must be at least 8 characters.',
        ),
      );
      return;
    }
    if (!importPayload.trim()) {
      setImportError(
        t(
          '请粘贴加密的 .cdeck JSON 备份内容 (Paste encrypted .cdeck payload).',
          'Please paste the encrypted .cdeck JSON backup payload.',
        ),
      );
      return;
    }
    if (!api.importProfilesBackup) {
      setImportError('Current Electron bridge does not expose importProfilesBackup.');
      return;
    }

    importBusyRef.current = true;
    setImportBusy(true);
    setImportError(null);
    setImportSuccess(null);
    try {
      const imported = await api.importProfilesBackup({
        payload: importPayload.trim(),
        passphrase: importPassphrase,
        regenerateFingerprints,
      });
      onProfilesImported(imported);
      setImportSuccess(
        t(
          `成功导入 ${imported.length} 个隔离环境${regenerateFingerprints ? '（已全部重新生成防关联硬件指纹）' : ''}。`,
          `Imported ${imported.length} profile(s)${regenerateFingerprints ? ' with regenerated hardware fingerprints' : ''}.`,
        ),
      );
      setImportPassphrase('');
      setImportPayload('');
    } catch (err) {
      setImportError(err instanceof Error ? err.message : String(err));
    } finally {
      importBusyRef.current = false;
      setImportBusy(false);
    }
  };

  const isBatchVerifying = batchVerifying || localBatchVerifying;
  const anySelectedBusy =
    isBatchVerifying || activeSelectedIds.some((id) => busyProfileIds.has(id));

  const selectedProfileObjects = useMemo(() => {
    const map = new Map(profiles.map((p) => [p.id, p]));
    return activeSelectedIds
      .map((id) => map.get(id))
      .filter((p): p is Profile => Boolean(p));
  }, [activeSelectedIds, profiles]);

  const isProfileStoppedForMutation = (p: Profile): boolean =>
    p.status !== 'running' && p.status !== 'provisioning' && p.status !== 'stopping';

  const applyProfileUpdate = async (input: UpdateProfileInput): Promise<void> => {
    if (onUpdateProfile) {
      await onUpdateProfile(input);
    } else {
      await api.updateProfile(input);
    }
  };

  const emitBatchFeedback = (tone: 'ok' | 'warn' | 'error' | 'info', message: string) => {
    if (onNotify) {
      onNotify({ tone, message });
    } else if (tone !== 'info') {
      setLocalBatchNotice({ tone, message });
    } else {
      setLocalBatchNotice({ tone: 'ok', message });
    }
  };

  const handleOpenProfileCli = async (profile: Profile) => {
    if (typeof api.openHostTerminal !== 'function') return;
    if (openingCliIdsRef.current.has(profile.id)) return;
    openingCliIdsRef.current.add(profile.id);
    setOpeningCliIds((prev) => new Set(prev).add(profile.id));
    try {
      await api.openHostTerminal(profile.id);
      emitBatchFeedback(
        'ok',
        t(
          `已在宿主机终端启动 "${profile.name}" 的净室 Claude Code 会话`,
          `Launched clean-room Claude Code session in host terminal for "${profile.name}"`,
        ),
      );
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      const safeMsg = raw
        .replace(/(?:\/Users\/|\/home\/|[A-Za-z]:\\Users\\)[^/\s\\'",;)}\]]+/gi, '~')
        .trim();
      emitBatchFeedback(
        'error',
        t(
          `打开宿主机终端失败：${safeMsg}`,
          `Failed to open host terminal: ${safeMsg}`,
        ),
      );
    } finally {
      openingCliIdsRef.current.delete(profile.id);
      setOpeningCliIds((prev) => {
        const next = new Set(prev);
        next.delete(profile.id);
        return next;
      });
    }
  };

  const openBatchProxyModal = () => {
    setBatchProxyMode('node');
    setBatchProxyTargetId(proxyNodes[0]?.id ?? '');
    setBatchProxyError(null);
    setBatchProxyModalOpen(true);
  };

  const handleConfirmBatchProxy = async () => {
    if (batchMutatingRef.current) return;
    const stoppedTargets = selectedProfileObjects.filter(isProfileStoppedForMutation);
    const skippedRunning = selectedProfileObjects.length - stoppedTargets.length;
    if (stoppedTargets.length === 0) {
      setBatchProxyError(
        t(
          '所选环境均在运行中，请先停止环境后再批量改绑代理。',
          'All selected profiles are currently running. Stop them before rebinding proxies.',
        ),
      );
      return;
    }

    batchMutatingRef.current = true;
    setBatchProxyBusy(true);
    setBatchProxyError(null);
    try {
      let updatedCount = 0;
      for (const prof of stoppedTargets) {
        await applyProfileUpdate({
          id: prof.id,
          proxyMode: batchProxyMode,
          proxyTargetId: batchProxyTargetId || null,
        });
        updatedCount += 1;
      }
      await onRefresh?.();
      setBatchProxyModalOpen(false);
      const skippedZh = skippedRunning > 0 ? `（已跳过 ${skippedRunning} 个运行中环境）` : '';
      const skippedEn = skippedRunning > 0 ? ` (skipped ${skippedRunning} running)` : '';
      emitBatchFeedback(
        skippedRunning > 0 ? 'warn' : 'ok',
        t(
          `批量改绑代理完成：已更新 ${updatedCount} 个已停止环境${skippedZh}。`,
          `Batch proxy rebind complete: updated ${updatedCount} stopped profile(s)${skippedEn}.`,
        ),
      );
    } catch (err) {
      setBatchProxyError(err instanceof Error ? err.message : String(err));
    } finally {
      batchMutatingRef.current = false;
      setBatchProxyBusy(false);
    }
  };

  const openBatchGroupModal = () => {
    setBatchGroupValue(selectedProfileObjects[0]?.group ?? 'Production');
    setBatchGroupError(null);
    setBatchGroupModalOpen(true);
  };

  const handleConfirmBatchGroup = async () => {
    if (batchMutatingRef.current) return;
    const trimmedGroup = batchGroupValue.trim();
    if (!trimmedGroup || trimmedGroup.length > 48) {
      setBatchGroupError(
        t(
          '请输入 1–48 字符的目标分组名称。',
          'Enter a target group name between 1 and 48 characters.',
        ),
      );
      return;
    }
    const stoppedTargets = selectedProfileObjects.filter(isProfileStoppedForMutation);
    const skippedRunning = selectedProfileObjects.length - stoppedTargets.length;
    if (stoppedTargets.length === 0) {
      setBatchGroupError(
        t(
          '所选环境均在运行中，请先停止环境后再批量移动分组。',
          'All selected profiles are currently running. Stop them before moving groups.',
        ),
      );
      return;
    }

    batchMutatingRef.current = true;
    setBatchGroupBusy(true);
    setBatchGroupError(null);
    try {
      let movedCount = 0;
      for (const prof of stoppedTargets) {
        await applyProfileUpdate({
          id: prof.id,
          group: trimmedGroup,
        });
        movedCount += 1;
      }
      await onRefresh?.();
      setBatchGroupModalOpen(false);
      const skippedZh = skippedRunning > 0 ? `（已跳过 ${skippedRunning} 个运行中环境）` : '';
      const skippedEn = skippedRunning > 0 ? ` (skipped ${skippedRunning} running)` : '';
      emitBatchFeedback(
        skippedRunning > 0 ? 'warn' : 'ok',
        t(
          `批量移动分组完成：已将 ${movedCount} 个环境移至「${trimmedGroup}」${skippedZh}。`,
          `Batch group move complete: moved ${movedCount} profile(s) to "${trimmedGroup}"${skippedEn}.`,
        ),
      );
    } catch (err) {
      setBatchGroupError(err instanceof Error ? err.message : String(err));
    } finally {
      batchMutatingRef.current = false;
      setBatchGroupBusy(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteConfirmTarget || batchMutatingRef.current) return;
    if (deleteConfirmTarget.mode === 'single') {
      const targetId = deleteConfirmTarget.profile.id;
      setDeleteConfirmTarget(null);
      setSelectedIds((prev) => {
        if (!prev.has(targetId)) return prev;
        const next = new Set(prev);
        next.delete(targetId);
        return next;
      });
      onDeleteProfile(targetId);
      return;
    }

    const targets = deleteConfirmTarget.profiles;
    const deletable = targets.filter(isProfileStoppedForMutation);
    const skippedRunning = targets.length - deletable.length;
    if (deletable.length === 0) {
      setDeleteConfirmTarget(null);
      emitBatchFeedback(
        'warn',
        t(
          '所选环境均在运行中，请先停止后再批量删除。',
          'All selected profiles are running; stop them before batch deleting.',
        ),
      );
      return;
    }

    batchMutatingRef.current = true;
    setDeleteBusy(true);
    try {
      const removedIds = new Set<string>();
      for (const prof of deletable) {
        await api.deleteProfile(prof.id);
        removedIds.add(prof.id);
      }
      await onRefresh?.();
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const id of removedIds) {
          next.delete(id);
        }
        return next;
      });
      setDeleteConfirmTarget(null);
      const skippedZh = skippedRunning > 0 ? `（已跳过 ${skippedRunning} 个运行中环境）` : '';
      const skippedEn = skippedRunning > 0 ? ` (skipped ${skippedRunning} running)` : '';
      emitBatchFeedback(
        skippedRunning > 0 ? 'warn' : 'info',
        t(
          `已批量移除 ${removedIds.size} 个隔离环境及关联加密凭据${skippedZh}。`,
          `Removed ${removedIds.size} profile(s) and associated encrypted credentials${skippedEn}.`,
        ),
      );
    } catch (err) {
      emitBatchFeedback('error', err instanceof Error ? err.message : String(err));
    } finally {
      batchMutatingRef.current = false;
      setDeleteBusy(false);
    }
  };

  const handleVerifyAllEgressClick = async () => {
    if (isBatchVerifying || localBatchVerifyingRef.current) return;
    if (onVerifyAllEgress) {
      await onVerifyAllEgress();
      return;
    }
    if (typeof api.verifyAllProfilesEgress !== 'function') {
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
      setLocalBatchNotice({
        tone: res.failedCount > 0 ? 'warn' : 'ok',
        message: t(
          `批量出口验证完成：通过 ${res.verifiedCount} / 失败 ${res.failedCount} / 跳过 ${res.skippedCount}`,
          `Batch egress verification complete: ${res.verifiedCount} verified / ${res.failedCount} failed / ${res.skippedCount} skipped`,
        ),
      });
    } catch (err) {
      await onRefresh?.();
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

  return (
    <section aria-labelledby="profiles-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="profiles-heading" className="page-title">
            {isEn ? (
              'Isolated Profiles'
            ) : (
              <>
                隔离环境<span className="sr-only"> · Isolated Browser &amp; Claude Profiles</span>
              </>
            )}
          </h1>
        </div>
        <div className="toolbar-group">
          {proxyNodes.length === 0 ? (
            <button
              type="button"
              className="btn"
              disabled={seedingDemo}
              onClick={onSeedDemoSetup}
            >
              <Sparkles size={14} aria-hidden="true" />
              {seedingDemo ? (
                t('注入中...', 'Seeding...')
              ) : isEn ? (
                'Seed Demo'
              ) : (
                <>
                  注入示例
                  <span className="sr-only"> 快速注入示例节点 (Seed Demo Proxy)</span>
                </>
              )}
            </button>
          ) : null}
          <button
            type="button"
            className="btn"
            disabled={isBatchVerifying || profiles.length === 0}
            onClick={() => void handleVerifyAllEgressClick()}
          >
            <Activity size={14} aria-hidden="true" />
            {isBatchVerifying
              ? t('批量验证中...', 'Verifying...')
              : t('批量验证出口', 'Verify All Egress')}
          </button>
          <button type="button" className="btn" onClick={openImportBackupModal}>
            <Upload size={14} aria-hidden="true" />
            {isEn ? (
              'Import .cdeck'
            ) : (
              <>
                导入<span className="sr-only"> .cdeck </span>备份
                <span className="sr-only"> (Import Backup)</span>
              </>
            )}
          </button>
          <button type="button" className="btn btn--primary" onClick={onOpenCreateModal}>
            <Plus size={15} aria-hidden="true" />
            {isEn ? (
              'New Profile'
            ) : (
              <>
                <span className="sr-only">+ </span>新建隔离环境
                <span className="sr-only"> (New Profile)</span>
              </>
            )}
          </button>
        </div>
      </header>

      {!onVerifyAllEgress ? (
        <div
          role={localBatchNotice?.tone === 'error' ? 'alert' : 'status'}
          aria-live={localBatchNotice?.tone === 'error' ? 'assertive' : 'polite'}
          aria-atomic="true"
          data-testid="profiles-batch-egress-status"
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

      <div className="toolbar">
        <div className="toolbar-group">
          <div className="search-field search-field--clearable">
            <input
              ref={searchInputRef}
              type="search"
              className="input input--search"
              aria-label="Search isolated profiles"
              placeholder={t(
                '搜索环境、备注、主机名或出口 IP...',
                'Search profiles, notes, hostname, or exit IP...',
              )}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            {searchQuery.length > 0 ? (
              <button
                type="button"
                className="proxy-search-clear"
                aria-label={t('清除搜索 (Clear profile search)', 'Clear profile search')}
                onClick={() => {
                  setSearchQuery('');
                  searchInputRef.current?.focus();
                }}
              >
                <X size={12} aria-hidden="true" />
              </button>
            ) : (
              <kbd className="kbd-shortcut" aria-hidden="true">
                ⌘K
              </kbd>
            )}
          </div>
          <div className="segmented-control" role="group" aria-label="Filter by profile status">
            <button
              type="button"
              className="pill-btn"
              aria-pressed={statusFilter === 'all'}
              onClick={() => setStatusFilter('all')}
            >
              {t(`全部 (${statusCounts.all})`, `All (${statusCounts.all})`)}
            </button>
            <button
              type="button"
              className="pill-btn"
              aria-pressed={statusFilter === 'running'}
              onClick={() => setStatusFilter('running')}
            >
              {t(`运行中 (${statusCounts.running})`, `Running (${statusCounts.running})`)}
            </button>
            <button
              type="button"
              className="pill-btn"
              aria-pressed={statusFilter === 'verified'}
              onClick={() => setStatusFilter('verified')}
            >
              {t(`已验证 (${statusCounts.verified})`, `Verified (${statusCounts.verified})`)}
            </button>
            <button
              type="button"
              className="pill-btn"
              aria-pressed={statusFilter === 'pending'}
              onClick={() => setStatusFilter('pending')}
            >
              {t(`待处理 (${statusCounts.pending})`, `Pending (${statusCounts.pending})`)}
            </button>
          </div>
          {groups.length > 0 ? (
            <div className="segmented-control" role="group" aria-label="Filter by profile group">
              <button
                type="button"
                className="pill-btn"
                aria-pressed={selectedGroup === 'ALL'}
                onClick={() => setSelectedGroup('ALL')}
              >
                {isEn ? (
                  'All Groups'
                ) : (
                  <>
                    全部分组<span className="sr-only"> (All · {profiles.length})</span>
                  </>
                )}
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
          ) : null}
        </div>
        <div className="toolbar-meta">
          <span className="status-meta">
            <span
              className={statusCounts.running > 0 ? 'status-dot status-dot--ok' : 'status-dot'}
              aria-hidden="true"
            />
            <span>{t(`运行中 ${statusCounts.running}`, `${statusCounts.running} Running`)}</span>
          </span>
          <span className="toolbar-meta__sep" aria-hidden="true">
            ·
          </span>
          <span className="status-meta">
            {t(`共 ${profiles.length} 个`, `${profiles.length} Total`)}
          </span>
          <span className="sr-only">Total Profiles: {profiles.length}</span>
        </div>
      </div>

      {/* Batch Action Toolbar when >= 1 profile is selected */}
      {activeSelectedIds.length >= 1 ? (
        <div
          role="region"
          aria-label="Batch Profile Actions"
          className="batch-toolbar batch-action-bar"
        >
          <div className="badge-row">
            <span className="badge badge--cyan">
              {isEn ? (
                `${activeSelectedIds.length} Selected`
              ) : (
                <>
                  已选 {activeSelectedIds.length} 个环境
                  <span className="sr-only"> ({activeSelectedIds.length} Selected)</span>
                </>
              )}
            </span>
            {hiddenSelectedCount > 0 ? (
              <>
                <span className="badge badge--warn">
                  {isEn ? (
                    `${hiddenSelectedCount} Hidden by Filter`
                  ) : (
                    <>
                      含 {hiddenSelectedCount} 个被筛选隐藏
                      <span className="sr-only"> ({hiddenSelectedCount} Hidden by Filter)</span>
                    </>
                  )}
                </span>
                <button
                  type="button"
                  className="btn btn--sm"
                  onClick={() => setSelectedIds(new Set(visibleSelectedIds))}
                >
                  {t(
                    `仅保留可见 (${visibleSelectedIds.length})`,
                    `Keep Visible (${visibleSelectedIds.length})`,
                  )}
                </button>
              </>
            ) : null}
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => setSelectedIds(new Set())}
            >
              {isEn ? (
                'Clear'
              ) : (
                <>
                  清空选择<span className="sr-only"> (Clear)</span>
                </>
              )}
            </button>
          </div>

          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn--sm"
              disabled={anySelectedBusy || isBatchVerifying}
              onClick={() => onBatchVerifyEgress(activeSelectedIds)}
            >
              <Activity size={13} aria-hidden="true" />
              {isEn ? (
                'Verify Egress'
              ) : (
                <>
                  批量核验出口<span className="sr-only"> (Batch Verify Egress &amp; TZ)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm btn--success"
              disabled={anySelectedBusy}
              onClick={() => onBatchLaunchProfiles(activeSelectedIds)}
            >
              <Play size={13} aria-hidden="true" />
              {isEn ? (
                'Batch Launch'
              ) : (
                <>
                  批量启动<span className="sr-only"> (Batch Launch)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm btn--danger"
              disabled={anySelectedBusy}
              onClick={() => onBatchStopProfiles(activeSelectedIds)}
            >
              <Square size={12} aria-hidden="true" />
              {isEn ? (
                'Batch Stop'
              ) : (
                <>
                  批量停止<span className="sr-only"> (Batch Stop)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              disabled={activeSelectedIds.length !== 2 || anySelectedBusy}
              title={
                activeSelectedIds.length === 2
                  ? t(
                      '将所选 2 个环境并排打开独立反关联隔离窗口',
                      'Open both selected profiles side-by-side in isolated anti-detect windows',
                    )
                  : t(
                      '请勾选恰好 2 个环境以并排双开窗口',
                      'Select exactly 2 profiles to tile side-by-side',
                    )
              }
              onClick={() => {
                if (activeSelectedIds.length === 2) {
                  onTileTwoProfiles([activeSelectedIds[0]!, activeSelectedIds[1]!]);
                }
              }}
            >
              <Columns2 size={13} aria-hidden="true" />
              {isEn ? (
                'Tile 2 Windows'
              ) : (
                <>
                  并排双开窗口<span className="sr-only"> (Tile 2 Selected Side-by-Side)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm"
              disabled={anySelectedBusy}
              onClick={openBatchProxyModal}
            >
              <Network size={13} aria-hidden="true" />
              {isEn ? (
                'Batch Bind Proxy'
              ) : (
                <>
                  批量改绑代理<span className="sr-only"> (Batch Bind Proxy)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm"
              disabled={anySelectedBusy}
              onClick={openBatchGroupModal}
            >
              <FolderInput size={13} aria-hidden="true" />
              {isEn ? (
                'Batch Move Group'
              ) : (
                <>
                  批量移动分组<span className="sr-only"> (Batch Move Group)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm"
              onClick={openExportBackupModal}
            >
              <Download size={13} aria-hidden="true" />
              {isEn ? (
                'Export .cdeck'
              ) : (
                <>
                  导出加密备份<span className="sr-only"> .cdeck (Export Encrypted Backup)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--sm btn--danger"
              disabled={anySelectedBusy}
              onClick={() =>
                setDeleteConfirmTarget({
                  mode: 'batch',
                  profiles: selectedProfileObjects,
                })
              }
            >
              <Trash2 size={12} aria-hidden="true" />
              {isEn ? (
                'Batch Delete'
              ) : (
                <>
                  批量删除<span className="sr-only"> (Batch Delete)</span>
                </>
              )}
            </button>
          </div>
        </div>
      ) : null}

      {profiles.length === 0 ? (
        <div role="status" className="empty-state">
          <div className="empty-state__icon" aria-hidden="true">
            <Shield size={26} />
          </div>
          <h2 className="empty-state__title">
            {isEn ? (
              'No Isolated Profiles Yet'
            ) : (
              <>
                尚未创建隔离环境<span className="sr-only"> (No Isolated Profiles Yet)</span>
              </>
            )}
          </h2>
          <div className="toolbar-group">
            <button type="button" className="btn btn--primary" onClick={onOpenCreateModal}>
              <Plus size={15} aria-hidden="true" />
              {isEn ? (
                'New Profile'
              ) : (
                <>
                  <span className="sr-only">+ </span>新建隔离环境
                  <span className="sr-only"> (New Profile)</span>
                </>
              )}
            </button>
            {onOpenOnboardingWizard ? (
              <button
                type="button"
                data-testid="empty-open-onboarding-btn"
                className="btn"
                onClick={onOpenOnboardingWizard}
              >
                <Rocket size={14} aria-hidden="true" />
                {t('运行环境配置向导', 'Environment Setup Guide')}
              </button>
            ) : null}
            <button
              type="button"
              className="btn"
              disabled={seedingDemo}
              onClick={onSeedDemoSetup}
            >
              <Sparkles size={14} aria-hidden="true" />
              {seedingDemo ? (
                t('创建中...', 'Creating...')
              ) : isEn ? (
                'Create Demo Setup'
              ) : (
                <>
                  快速创建示例环境
                  <span className="sr-only"> 一键创建演示代理与示例环境 (Quick Guide Seed)</span>
                </>
              )}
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
                <th scope="col">
                  <label className="table-select-label">
                    <input
                      ref={selectAllRef}
                      type="checkbox"
                      className="deck-checkbox"
                      aria-label="Select all visible profiles"
                      checked={allVisibleSelected}
                      disabled={filteredProfiles.length === 0}
                      onChange={toggleSelectAllVisible}
                    />
                    <span>
                      {isEn ? (
                        'Profile'
                      ) : (
                        <>
                          环境<span className="sr-only"> (Profile)</span>
                        </>
                      )}
                    </span>
                  </label>
                </th>
                <th scope="col">
                  {isEn ? (
                    'Fingerprint'
                  ) : (
                    <>
                      设备指纹<span className="sr-only"> (Fingerprint)</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Egress & Locale'
                  ) : (
                    <>
                      出口与时区<span className="sr-only"> (Egress &amp; TZ/Locale)</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Jailed Mounts'
                  ) : (
                    <>
                      项目挂载<span className="sr-only"> (Jailed Mounts)</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Status & Actions'
                  ) : (
                    <>
                      状态与操作<span className="sr-only"> (Actions)</span>
                    </>
                  )}
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredProfiles.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '2rem' }}>
                    <div className="cell-stack" style={{ alignItems: 'center', gap: '0.5rem' }}>
                      <span role="status">
                        {isEn ? (
                          'No profiles match the current search or group filter.'
                        ) : (
                          <>
                            当前筛选条件下无匹配的隔离环境
                            <span className="sr-only">
                              {' '}
                              (No profiles match the current search or group filter).
                            </span>
                          </>
                        )}
                      </span>
                      <button
                        type="button"
                        className="btn btn--sm"
                        onClick={() => {
                          setSearchQuery('');
                          setSelectedGroup('ALL');
                          setStatusFilter('all');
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
                  </td>
                </tr>
              ) : (
                filteredProfiles.map((profile) => {
                const boundProxy = resolveBoundProxyInfo(profile);
                const isBusy = isBatchVerifying || busyProfileIds.has(profile.id);
                const isRunning = profile.status === 'running';
                const isSelected = selectedIds.has(profile.id);
                const countryMismatch = Boolean(
                  profile.proxy.expectedCountryCode &&
                    profile.geo.resolvedCountryCode &&
                    profile.geo.resolvedCountryCode !== profile.proxy.expectedCountryCode,
                );
                const ipClassPill = formatProfileIpClassPill(profile.geo.ipClass, isEn);
                const serviceMatrixChips = buildProfileServiceMatrixChips(profile.geo.serviceMatrix);
                const domainOverridePill = formatProfileDomainOverridesPill(
                  profile.proxy.domainExitOverrides,
                  isEn,
                );

                return (
                  <tr
                    key={profile.id}
                    className={isSelected ? 'deck-table__row--selected' : undefined}
                  >
                    <th scope="row">
                      <div className="cell-stack">
                        <div className="badge-row">
                          <input
                            type="checkbox"
                            className="deck-checkbox"
                            aria-label={`Select profile ${profile.name}`}
                            checked={isSelected}
                            onChange={() => toggleSelectOne(profile.id)}
                          />
                          <span
                            className="accent-dot"
                            style={{ backgroundColor: profile.accentColor }}
                          />
                          <span>{profile.name}</span>
                        </div>
                        <div className="badge-row">
                          <span className="badge">{profile.group}</span>
                          <span className="badge badge--cyan">
                            {(isEn ? RUNTIME_LABELS_EN : RUNTIME_LABELS_ZH)[profile.runtimeMode]}
                          </span>
                        </div>
                        {profile.tags.length > 0 ? (
                          <div className="badge-row">
                            {profile.tags.map((tag) => (
                              <span key={tag} className="badge">
                                #{tag}
                              </span>
                            ))}
                          </div>
                        ) : null}
                        {profile.notes.trim().length > 0 ? (
                          <span
                            className="profile-note-chip"
                            data-testid={`profile-note-${profile.id}`}
                            title={profile.notes.trim().slice(0, 512)}
                          >
                            {profile.notes.trim().length > 72
                              ? `${profile.notes.trim().slice(0, 71)}…`
                              : profile.notes.trim()}
                          </span>
                        ) : null}
                      </div>
                    </th>

                    <td data-label={t('设备指纹', 'Fingerprint')}>
                      <div className="cell-stack">
                        <div className="badge-row">
                          <span className="badge mono">{profile.fingerprint.hostname}</span>
                          <span className="badge mono">{profile.fingerprint.macAddress}</span>
                        </div>
                        <div className="badge-row">
                          <span className="badge">
                            {profile.fingerprint.display.screenWidth}×
                            {profile.fingerprint.display.screenHeight} ·{' '}
                            {profile.fingerprint.display.customConfigured
                              ? profile.fingerprint.display.pixelRatio
                              : profile.fingerprint.display.screenWidth >= 2000
                                ? 2
                                : profile.fingerprint.display.pixelRatio}
                            x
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

                    <td data-label={t('出口与时区', 'Egress & Locale')}>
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
                            <span className="badge badge--err">
                              {t('未绑代理（门禁阻断）', 'Unbound (Fail-Closed)')}
                            </span>
                          )}
                          <span className="badge mono">:{profile.proxy.dedicatedMixedPort}</span>
                          {domainOverridePill ? (
                            <span
                              className="badge badge--cyan domain-override-pill"
                              data-testid="profile-domain-override-pill"
                              title={domainOverridePill.title}
                            >
                              {domainOverridePill.label}
                            </span>
                          ) : null}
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
                            <span className="badge badge--warn">
                              {t('出口待核验', 'Exit Unverified')}
                            </span>
                          )}
                          {ipClassPill ? (
                            <span
                              className={
                                ipClassPill.warn
                                  ? 'ip-class-pill ip-class-pill--warn'
                                  : 'ip-class-pill'
                              }
                              data-testid={`profile-ip-class-${profile.id}`}
                              title={[
                                profile.geo.ispOrg,
                                profile.geo.resolvedAsn,
                                profile.geo.ipClass,
                                profile.geo.reputationRisk,
                              ]
                                .filter(Boolean)
                                .join(' · ')}
                            >
                              {ipClassPill.label}
                            </span>
                          ) : null}
                        </div>

                        <div className="badge-row">
                          <span
                            className={
                              profile.geo.resolvedTimezone ? 'badge badge--ok' : 'badge badge--warn'
                            }
                          >
                            TZ: {profile.geo.resolvedTimezone ?? t('按代理自动对齐', 'Auto-from-Proxy')}
                          </span>
                          <span className="badge badge--cyan">
                            LOCK: {profile.geo.resolvedLocale}
                          </span>
                        </div>

                        {serviceMatrixChips.length > 0 ? (
                          <div
                            className="service-matrix-strip"
                            data-testid="profile-service-matrix"
                            aria-label={t('服务可达性矩阵', 'Service Reachability Matrix')}
                          >
                            {serviceMatrixChips.map((chip) => (
                              <span
                                key={chip.key}
                                className={`service-matrix-item service-matrix-item--${chip.tone}`}
                                title={chip.title}
                              >
                                {chip.label} {chip.symbol}
                              </span>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    </td>

                    <td data-label={t('项目挂载', 'Jailed Mounts')}>
                      <div className="cell-stack">
                        {profile.authorizedMounts.length === 0 ? (
                          <span className="badge">
                            <FolderLock size={11} aria-hidden="true" />{' '}
                            {t('0 挂载（零宿主机暴露）', '0 Mounts (Zero Host FS)')}
                          </span>
                        ) : (
                          <>
                            <span className="badge badge--cyan">
                              <FolderLock size={11} aria-hidden="true" />{' '}
                              {t(
                                `${profile.authorizedMounts.length} 个沙箱挂载`,
                                `${profile.authorizedMounts.length} Jailed Project(s)`,
                              )}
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

                    <td data-label={t('状态与操作', 'Status & Actions')}>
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
                            ● {formatProfileStatusLabel(profile.status, isEn)}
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
                                {isEn ? (
                                  'Workbench'
                                ) : (
                                  <>
                                    进入工作台<span className="sr-only"> (Workbench)</span>
                                  </>
                                )}
                              </button>
                              {profile.runtimeMode !== 'remote-vps' &&
                              profile.runtimeMode !== 'preview-sandbox' &&
                              typeof api.openHostTerminal === 'function' ? (
                                <button
                                  type="button"
                                  className="btn btn--sm"
                                  data-testid={`open-cli-btn-${profile.id}`}
                                  disabled={isBusy || openingCliIds.has(profile.id)}
                                  title={t(
                                    '在宿主机终端一键打开净室 Claude Code 会话',
                                    'Open clean-room Claude Code CLI in host terminal',
                                  )}
                                  onClick={() => void handleOpenProfileCli(profile)}
                                >
                                  <Terminal size={12} aria-hidden="true" />
                                  {isEn ? (
                                    'Open CLI'
                                  ) : (
                                    <>
                                      终端<span className="sr-only"> (Open CLI)</span>
                                    </>
                                  )}
                                </button>
                              ) : null}
                              <button
                                type="button"
                                className="btn btn--sm btn--danger"
                                disabled={isBusy}
                                onClick={() => onStopProfile(profile.id)}
                              >
                                <Square size={12} aria-hidden="true" />
                                {isEn ? (
                                  'Stop'
                                ) : (
                                  <>
                                    停止<span className="sr-only"> (Stop)</span>
                                  </>
                                )}
                              </button>
                            </>
                          ) : (
                            <>
                              <button
                                type="button"
                                className="btn btn--sm btn--success"
                                disabled={isBusy}
                                onClick={() => onLaunchProfile(profile.id)}
                              >
                                <Play size={13} aria-hidden="true" />
                                {isEn ? (
                                  'Launch'
                                ) : (
                                  <>
                                    启动<span className="sr-only"> (Launch)</span>
                                  </>
                                )}
                              </button>
                              <button
                                type="button"
                                className="btn btn--sm"
                                onClick={() => onOpenWorkbench(profile.id)}
                                title={t(
                                  '查看该隔离环境工作台',
                                  'Open profile workbench',
                                )}
                              >
                                <MonitorPlay size={13} aria-hidden="true" />
                                {isEn ? (
                                  'Workbench'
                                ) : (
                                  <>
                                    进入工作台<span className="sr-only"> (Workbench)</span>
                                  </>
                                )}
                              </button>
                            </>
                          )}

                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            onClick={() => onVerifyEgress(profile.id)}
                          >
                            <Activity size={13} aria-hidden="true" />
                            {isEn ? (
                              'Verify IP'
                            ) : (
                              <>
                                测出口<span className="sr-only"> (Verify IP &amp; TZ)</span>
                              </>
                            )}
                          </button>

                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            title={t(
                              '打开该环境的独立反关联 Claude.ai 隔离窗口',
                              'Open isolated anti-detect Claude.ai window for this profile',
                            )}
                            onClick={() => onOpenIsolatedWindow(profile.id, 'claude-web')}
                          >
                            <AppWindow size={12} aria-hidden="true" />
                            {isEn ? (
                              'Isolated Window'
                            ) : (
                              <>
                                独立窗口<span className="sr-only"> (Isolated Window)</span>
                              </>
                            )}
                          </button>

                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            title={t(
                              '打开离线硬件指纹 / 时区 / WebRTC 防泄漏自检页',
                              'Open offline fingerprint / TZ / WebRTC self-test window',
                            )}
                            onClick={() => onOpenIsolatedWindow(profile.id, 'self-test')}
                          >
                            <ShieldCheck size={12} aria-hidden="true" />
                            {isEn ? (
                              'Self-Test'
                            ) : (
                              <>
                                自检页<span className="sr-only"> (Self-Test)</span>
                              </>
                            )}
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
                            {isEn ? (
                              'Clone'
                            ) : (
                              <>
                                克隆<span className="sr-only"> (Clone)</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            title={t(
                              '轮换主机名 / MAC / SMBIOS 指纹，保留容器访客账户',
                              'Rotate hardware/MAC/SMBIOS while keeping guest accounts',
                            )}
                            onClick={() => onResetIdentity(profile.id, 'quick')}
                          >
                            <RotateCcw size={12} aria-hidden="true" />
                            {isEn ? (
                              'Quick Reset'
                            ) : (
                              <>
                                一键换机<span className="sr-only"> (Quick)</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            title={t(
                              '全量净室身份重置（含全新 Linux 访客账户与登录态清理）',
                              'Full clean-room identity reset including fresh Linux users',
                            )}
                            onClick={() => onResetIdentity(profile.id, 'full')}
                          >
                            {isEn ? (
                              'Full Reset'
                            ) : (
                              <>
                                净室重置<span className="sr-only"> (Full Reset)</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={isBusy}
                            onClick={() => onOpenEditModal(profile)}
                          >
                            <Edit3 size={12} aria-hidden="true" />
                            {isEn ? (
                              'Edit'
                            ) : (
                              <>
                                编辑<span className="sr-only"> (Edit)</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            className="btn btn--sm btn--danger"
                            disabled={isBusy}
                            onClick={() =>
                              setDeleteConfirmTarget({ mode: 'single', profile })
                            }
                          >
                            <Trash2 size={12} aria-hidden="true" />
                            {isEn ? (
                              'Delete'
                            ) : (
                              <>
                                删除<span className="sr-only"> (Delete)</span>
                              </>
                            )}
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                );
              })
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Export Encrypted .cdeck Backup Modal */}
      <ModalDialog
        open={exportModalOpen}
        disableClose={exportBusy}
        title={t('导出加密备份 .cdeck', 'Export Encrypted .cdeck Backup')}
        onClose={closeExportBackupModal}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={exportBusy}
              onClick={closeExportBackupModal}
            >
              {isEn ? (
                'Close'
              ) : (
                <>
                  关闭<span className="sr-only"> (Close)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={exportBusy}
              onClick={() => void handleGenerateBackup()}
            >
              <Download size={13} aria-hidden="true" />
              {exportBusy ? (
                t('加密生成中...', 'Encrypting...')
              ) : isEn ? (
                'Generate .cdeck Backup'
              ) : (
                <>
                  生成加密 .cdeck 备份<span className="sr-only"> (Generate Backup)</span>
                </>
              )}
            </button>
          </>
        }
      >
        <div className="alert alert--info">
          <ShieldCheck size={16} aria-hidden="true" />
          <span>
            {t(
              '安全剥离说明：所有宿主机项目挂载路径与本地 SecretVault 凭据引用已自动剥离，绝不会写入 .cdeck 导出载荷。',
              'Security notice: Host project mount paths and local SecretVault secret references are automatically stripped from the exported .cdeck payload.',
            )}
          </span>
        </div>

        <div className="badge-row">
          <span className="badge badge--cyan">
            {t(
              `即将导出 ${activeSelectedIds.length} 个环境`,
              `Exporting ${activeSelectedIds.length} Profile(s)`,
            )}
          </span>
          <span className="badge">
            {t('加密算法: scrypt + AES-256-GCM', 'Cipher: scrypt + AES-256-GCM')}
          </span>
        </div>

        {exportError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{exportError}</span>
          </div>
        ) : null}

        <div className="field">
          <label htmlFor={exportPassId} className="field__label">
            {t('备份加密口令（至少 8 位）', 'Backup Passphrase (min 8 chars)')}
          </label>
          <input
            id={exportPassId}
            type="password"
            autoComplete="new-password"
            className="input input--mono"
            placeholder={t('请输入至少 8 位高强度密码...', 'Enter a strong passphrase (min 8 chars)...')}
            value={exportPassphrase}
            onChange={(e) => setExportPassphrase(e.target.value)}
            data-autofocus="true"
          />
        </div>

        {exportedPayload ? (
          <div className="cell-stack" style={{ gap: '0.5rem' }}>
            <div className="alert alert--ok">
              <CheckCircle2 size={16} aria-hidden="true" />
              <span>
                {t(
                  `已成功加密打包 ${exportedCount} 个环境（宿主机挂载路径与本地密钥已剥离）。请妥善保管口令与下方 .cdeck 载荷。`,
                  `Encrypted ${exportedCount} profile(s) with host mounts and local secrets stripped. Store your passphrase and .cdeck payload safely.`,
                )}
              </span>
            </div>
            <div className="card__header">
              <label htmlFor={exportPayloadId} className="field__label">
                {t('加密 .cdeck JSON 载荷', 'Encrypted .cdeck JSON Payload')}
              </label>
              <button
                type="button"
                className="btn btn--sm btn--primary"
                onClick={() => void handleCopyBackupPayload()}
              >
                {copiedPayload ? (
                  <>
                    <Check size={12} aria-hidden="true" />
                    {isEn ? (
                      'Copied'
                    ) : (
                      <>
                        <span aria-hidden="true">已复制</span>
                        <span className="sr-only">已复制 (Copied)</span>
                      </>
                    )}
                  </>
                ) : (
                  <>
                    <Copy size={12} aria-hidden="true" />
                    {isEn ? (
                      'Copy .cdeck'
                    ) : (
                      <>
                        一键复制 .cdeck<span className="sr-only"> (Copy Payload)</span>
                      </>
                    )}
                  </>
                )}
              </button>
            </div>
            <textarea
              id={exportPayloadId}
              className="textarea textarea--mono"
              readOnly
              value={exportedPayload}
            />
          </div>
        ) : null}
      </ModalDialog>

      {/* Import Encrypted .cdeck Backup Modal */}
      <ModalDialog
        open={importModalOpen}
        disableClose={importBusy}
        title={t('导入加密 .cdeck 备份', 'Import Encrypted .cdeck Backup')}
        subtitle={t(
          '解密导入环境配置并自动分配不冲突的独立代理端口；可选重新生成全部防关联硬件指纹',
          'Decrypt profiles and allocate conflict-free proxy ports; optionally regenerate hardware fingerprints',
        )}
        onClose={closeImportBackupModal}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={importBusy}
              onClick={closeImportBackupModal}
            >
              {isEn ? (
                'Close'
              ) : (
                <>
                  关闭<span className="sr-only"> (Close)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={importBusy}
              onClick={() => void handleImportBackupSubmit()}
            >
              <Upload size={13} aria-hidden="true" />
              {importBusy ? (
                t('解密导入中...', 'Decrypting...')
              ) : isEn ? (
                'Decrypt & Import'
              ) : (
                <>
                  确认解密导入<span className="sr-only"> (Import .cdeck)</span>
                </>
              )}
            </button>
          </>
        }
      >
        {importError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{importError}</span>
          </div>
        ) : null}

        {importSuccess ? (
          <div role="status" className="alert alert--ok">
            <CheckCircle2 size={16} aria-hidden="true" />
            <span>{importSuccess}</span>
          </div>
        ) : null}

        <div className="field">
          <label htmlFor={importPassId} className="field__label">
            {t('备份解密口令', 'Backup Passphrase')}
          </label>
          <input
            id={importPassId}
            type="password"
            autoComplete="off"
            className="input input--mono"
            placeholder={t('输入导出时设置的加密口令（至少 8 位）...', 'Enter backup passphrase (min 8 chars)...')}
            value={importPassphrase}
            onChange={(e) => setImportPassphrase(e.target.value)}
            data-autofocus="true"
          />
        </div>

        <div className="field">
          <label htmlFor={importPayloadId} className="field__label">
            {t('粘贴 .cdeck 加密 JSON 载荷', 'Encrypted .cdeck JSON Payload')}
          </label>
          <textarea
            id={importPayloadId}
            className="textarea textarea--mono"
            placeholder='{"format":"claudedeck-backup","version":3,"kdf":"scrypt",...}'
            value={importPayload}
            onChange={(e) => setImportPayload(e.target.value)}
          />
        </div>

        <label className="badge" style={{ cursor: 'pointer', padding: '0.45rem 0.7rem', inlineSize: 'fit-content' }}>
          <input
            type="checkbox"
            className="deck-checkbox"
            checked={regenerateFingerprints}
            onChange={(e) => setRegenerateFingerprints(e.target.checked)}
          />
          <span>
            {isEn ? (
              'Regenerate all hardware fingerprints'
            ) : (
              <>
                重新生成全部硬件指纹<span className="sr-only"> (Regenerate Fingerprints)</span>
              </>
            )}
          </span>
        </label>
      </ModalDialog>

      {/* Batch Bind Proxy Modal */}
      <ModalDialog
        open={batchProxyModalOpen}
        disableClose={batchProxyBusy}
        title={t('批量改绑代理', 'Batch Bind Proxy')}
        subtitle={t(
          '为所选已停止环境统一绑定目标代理节点或代理链，并清空旧出口核验缓存（运行中环境将安全跳过）',
          'Rebind selected stopped profiles to a target proxy node or chain and reset stale egress verification',
        )}
        onClose={() => {
          if (!batchProxyBusy) setBatchProxyModalOpen(false);
        }}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={batchProxyBusy}
              onClick={() => setBatchProxyModalOpen(false)}
            >
              {t('取消', 'Cancel')}
              {!isEn ? <span className="sr-only"> (Cancel)</span> : null}
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={batchProxyBusy}
              onClick={() => void handleConfirmBatchProxy()}
            >
              {batchProxyBusy
                ? t('改绑中...', 'Applying...')
                : t('确认批量改绑', 'Apply Proxy Binding')}
            </button>
          </>
        }
      >
        {batchProxyError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{batchProxyError}</span>
          </div>
        ) : null}

        <div className="badge-row">
          <span className="badge badge--cyan">
            {t(
              `已选 ${selectedProfileObjects.length} 个环境（已停止 ${selectedProfileObjects.filter(isProfileStoppedForMutation).length} 个）`,
              `${selectedProfileObjects.length} selected (${selectedProfileObjects.filter(isProfileStoppedForMutation).length} stopped)`,
            )}
          </span>
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor={batchProxyModeId} className="field__label">
              {t('代理绑定模式', 'Proxy Binding Mode')}
            </label>
            <select
              id={batchProxyModeId}
              className="select"
              value={batchProxyMode}
              disabled={batchProxyBusy}
              onChange={(e) => {
                const next = e.target.value as 'node' | 'chain';
                setBatchProxyMode(next);
                setBatchProxyTargetId(
                  next === 'node' ? (proxyNodes[0]?.id ?? '') : (proxyChains[0]?.id ?? ''),
                );
              }}
            >
              <option value="node">{t('单节点直绑', 'Single Proxy Node')}</option>
              <option value="chain">{t('多跳链式代理', 'Multi-Hop Chain')}</option>
            </select>
          </div>

          <div className="field">
            <label htmlFor={batchProxyTargetIdAttr} className="field__label">
              {t('目标代理节点 / 代理链', 'Target Proxy Node / Chain')}
            </label>
            <select
              id={batchProxyTargetIdAttr}
              className="select"
              value={batchProxyTargetId}
              disabled={batchProxyBusy}
              onChange={(e) => setBatchProxyTargetId(e.target.value)}
            >
              <option value="">
                {t('-- 解除绑定（启动门禁阻断） --', '-- Unbind (Blocked at Preflight) --')}
              </option>
              {batchProxyMode === 'node'
                ? proxyNodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      [{n.protocol.toUpperCase()}] {n.name} ({n.server}:{n.port})
                    </option>
                  ))
                : proxyChains.map((c) => (
                    <option key={c.id} value={c.id}>
                      [CHAIN {c.hopNodeIds.length}-HOP] {c.name}
                    </option>
                  ))}
            </select>
          </div>
        </div>
      </ModalDialog>

      {/* Batch Move Group Modal */}
      <ModalDialog
        open={batchGroupModalOpen}
        disableClose={batchGroupBusy}
        title={t('批量移动分组', 'Batch Move Group')}
        subtitle={t(
          '将所选已停止隔离环境批量归类至指定分组',
          'Move selected stopped profiles into a target group',
        )}
        onClose={() => {
          if (!batchGroupBusy) setBatchGroupModalOpen(false);
        }}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={batchGroupBusy}
              onClick={() => setBatchGroupModalOpen(false)}
            >
              {t('取消', 'Cancel')}
              {!isEn ? <span className="sr-only"> (Cancel)</span> : null}
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={batchGroupBusy}
              onClick={() => void handleConfirmBatchGroup()}
            >
              {batchGroupBusy ? t('移动中...', 'Moving...') : t('确认移动分组', 'Move to Group')}
            </button>
          </>
        }
      >
        {batchGroupError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{batchGroupError}</span>
          </div>
        ) : null}

        <div className="field">
          <label htmlFor={batchGroupInputId} className="field__label">
            {t('目标分组名称', 'Target Group Name')}
          </label>
          <input
            id={batchGroupInputId}
            className="input"
            maxLength={48}
            placeholder="Production / Research / Team-B"
            value={batchGroupValue}
            disabled={batchGroupBusy}
            onChange={(e) => setBatchGroupValue(e.target.value)}
            data-autofocus="true"
          />
        </div>

        {groups.length > 0 ? (
          <div className="badge-row">
            <span className="field__hint">{t('已有分组:', 'Existing Groups:')}</span>
            {groups.map((grp) => (
              <button
                key={grp}
                type="button"
                className="pill-btn"
                aria-pressed={batchGroupValue === grp}
                onClick={() => setBatchGroupValue(grp)}
              >
                {grp}
              </button>
            ))}
          </div>
        ) : null}
      </ModalDialog>

      {/* Destructive Delete Confirmation Modal */}
      <ModalDialog
        open={deleteConfirmTarget !== null}
        disableClose={deleteBusy}
        title={
          deleteConfirmTarget?.mode === 'batch'
            ? t(
                `确认批量删除 ${deleteConfirmTarget.profiles.length} 个隔离环境`,
                `Confirm Batch Delete (${deleteConfirmTarget.profiles.length} Profiles)`,
              )
            : t(
                `确认删除隔离环境 · ${deleteConfirmTarget?.profile.name ?? ''}`,
                `Confirm Delete Profile · ${deleteConfirmTarget?.profile.name ?? ''}`,
              )
        }
        subtitle={t(
          '此操作不可撤销，关联加密凭据引用与本地环境元数据将被永久移除',
          'This action cannot be undone. Associated encrypted secret references and profile metadata will be permanently removed',
        )}
        onClose={() => {
          if (!deleteBusy) setDeleteConfirmTarget(null);
        }}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={deleteBusy}
              onClick={() => setDeleteConfirmTarget(null)}
            >
              {t('取消', 'Cancel')}
              {!isEn ? <span className="sr-only"> (Cancel)</span> : null}
            </button>
            <button
              type="button"
              className="btn btn--danger"
              disabled={deleteBusy}
              data-testid="confirm-delete-profile-btn"
              onClick={() => void handleConfirmDelete()}
            >
              <Trash2 size={13} aria-hidden="true" />
              {deleteBusy ? (
                t('删除中...', 'Deleting...')
              ) : isEn ? (
                'Confirm Delete'
              ) : (
                <>
                  确认删除<span className="sr-only"> (Confirm Delete)</span>
                </>
              )}
            </button>
          </>
        }
      >
        <div role="alert" className="alert alert--warn">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>
            {deleteConfirmTarget?.mode === 'batch'
              ? t(
                  `即将永久删除所选中的已停止隔离环境（共选择 ${deleteConfirmTarget.profiles.length} 个：${deleteConfirmTarget.profiles
                    .slice(0, 4)
                    .map((p) => p.name)
                    .join('、')}${deleteConfirmTarget.profiles.length > 4 ? ' 等' : ''}）。`,
                  `Permanently deleting stopped profiles from ${deleteConfirmTarget.profiles.length} selected (${deleteConfirmTarget.profiles
                    .slice(0, 4)
                    .map((p) => p.name)
                    .join(', ')}${deleteConfirmTarget.profiles.length > 4 ? '...' : ''}).`,
                )
              : t(
                  `确定要永久删除隔离环境「${deleteConfirmTarget?.profile.name ?? ''}」(${deleteConfirmTarget?.profile.fingerprint.hostname ?? ''}) 吗？`,
                  `Permanently delete isolated profile "${deleteConfirmTarget?.profile.name ?? ''}" (${deleteConfirmTarget?.profile.fingerprint.hostname ?? ''})?`,
                )}
          </span>
        </div>
      </ModalDialog>
    </section>
  );
}
