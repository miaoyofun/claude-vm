import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import {
  DomainExitOverrideSchema,
  type AuthorizedMount,
  type CanvasPolicy,
  type ClaudeDeckBridgeApi,
  type CreateProfileInput,
  type DomainExitOverride,
  type EgressLockMode,
  type FingerprintIdentity,
  type GraphicsBackend,
  type LocaleMode,
  type Profile,
  type ProxyChain,
  type ProxyNode,
  type RuntimeMode,
  type WebGLPolicy,
} from '@claudedeck/shared';
import { validateMountPathClientPreview } from '../bridge/mount-preview-validator.js';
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

export interface ProfileFormModalProps {
  open: boolean;
  editingProfile: Profile | null;
  proxyNodes: readonly ProxyNode[];
  proxyChains: readonly ProxyChain[];
  api: ClaudeDeckBridgeApi;
  onClose: () => void;
  onSaved: (profile: Profile) => void;
  onProfileMutated?: (profile: Profile) => void;
}

const ACCENT_PALETTE = [
  '#0ea5e9',
  '#10b981',
  '#f59e0b',
  '#06b6d4',
  '#ec4899',
  '#3b82f6',
] as const;

interface DisplayPresetOption {
  key: string;
  width: number;
  height: number;
  scale: 1 | 2;
  zhLabel: string;
  enLabel: string;
}

const DISPLAY_PRESET_OPTIONS: readonly DisplayPresetOption[] = [
  {
    key: '2560x1440@2',
    width: 2560,
    height: 1440,
    scale: 2,
    zhLabel: '2560 × 1440 · 2x Retina 推荐（等效 1280×720 清晰视野）',
    enLabel: '2560 × 1440 · 2x Retina Recommended (1280×720 logical)',
  },
  {
    key: '2560x1600@2',
    width: 2560,
    height: 1600,
    scale: 2,
    zhLabel: '2560 × 1600 · 2x MacBook Retina（等效 1280×800 清晰视野）',
    enLabel: '2560 × 1600 · 2x MacBook Retina (1280×800 logical)',
  },
  {
    key: '2880x1800@2',
    width: 2880,
    height: 1800,
    scale: 2,
    zhLabel: '2880 × 1800 · 2x Retina 宽屏（等效 1440×900 清晰视野）',
    enLabel: '2880 × 1800 · 2x Retina Wide (1440×900 logical)',
  },
  {
    key: '1920x1080@1',
    width: 1920,
    height: 1080,
    scale: 1,
    zhLabel: '1920 × 1080 · 1x 标准全高清 (1080p)',
    enLabel: '1920 × 1080 · 1x Standard Full HD (1080p)',
  },
  {
    key: '1920x1200@1',
    width: 1920,
    height: 1200,
    scale: 1,
    zhLabel: '1920 × 1200 · 1x 办公宽屏 (16:10)',
    enLabel: '1920 × 1200 · 1x WUXGA (16:10)',
  },
  {
    key: '1600x900@1',
    width: 1600,
    height: 900,
    scale: 1,
    zhLabel: '1600 × 900 · 1x 紧凑轻量窗口',
    enLabel: '1600 × 900 · 1x Compact HD+',
  },
  {
    key: '3840x2160@2',
    width: 3840,
    height: 2160,
    scale: 2,
    zhLabel: '3840 × 2160 · 2x 4K 超清（等效 1920×1080 视野）',
    enLabel: '3840 × 2160 · 2x 4K UHD (1920×1080 logical)',
  },
] as const;

function resolveEffectiveScaleForDisplay(d: FingerprintIdentity['display']): 1 | 2 {
  if (d.customConfigured) {
    return d.pixelRatio;
  }
  return d.screenWidth >= 2000 ? 2 : d.pixelRatio;
}

function matchDisplayPresetKey(width: number, height: number, scale: 1 | 2): string {
  const found = DISPLAY_PRESET_OPTIONS.find(
    (opt) => opt.width === width && opt.height === height && opt.scale === scale,
  );
  return found ? found.key : 'custom';
}

interface DraftMount {
  id?: string;
  hostPath: string;
  guestAlias: string;
  readOnly: boolean;
}

interface DraftDomainExitOverride {
  id: string;
  label: string;
  domainsInput: string;
  targetMode: 'node' | 'chain';
  targetId: string;
  enabled: boolean;
}

function extractAutoGuestAlias(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed === '/' || trimmed === '\\') {
    return '';
  }
  const withoutTrailing = trimmed.replace(/[\\/]+$/, '');
  if (!withoutTrailing || /^[a-zA-Z]:$/.test(withoutTrailing)) {
    return '';
  }
  const segments = withoutTrailing.split(/[\\/]+/).filter(Boolean);
  const lastSeg = segments[segments.length - 1] ?? '';
  if (!lastSeg || /^[a-zA-Z]:$/.test(lastSeg)) {
    return '';
  }
  const sanitized = lastSeg
    .replace(/[^a-zA-Z0-9._-]/g, '-')
    .replace(/^[^a-zA-Z0-9]+/, '');
  return sanitized.slice(0, 48);
}

function inferGuestAliasFromPath(rawPath: string): string {
  return extractAutoGuestAlias(rawPath) || 'project';
}

export function ProfileFormModal({
  open,
  editingProfile,
  proxyNodes,
  proxyChains,
  api,
  onClose,
  onSaved,
  onProfileMutated,
}: ProfileFormModalProps) {
  const { isEn, t } = useUiLanguage();
  const [name, setName] = useState('');
  const [group, setGroup] = useState('Production');
  const [tagsInput, setTagsInput] = useState('');
  const [notes, setNotes] = useState('');
  const [accentColor, setAccentColor] = useState<string>('#0ea5e9');
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>('local-container');
  const [localeMode, setLocaleMode] = useState<LocaleMode>('en_US');
  const [proxyMode, setProxyMode] = useState<'node' | 'chain'>('node');
  const [proxyTargetId, setProxyTargetId] = useState<string>('');
  const [expectedCountryCode, setExpectedCountryCode] = useState<string>('');
  const [egressLockMode, setEgressLockMode] = useState<EgressLockMode>('strict-asn-tz');
  const [osPersonaInput, setOsPersonaInput] = useState<'' | 'macos' | 'windows' | 'linux'>('');
  const [enableSameTzFailover, setEnableSameTzFailover] = useState<boolean>(false);
  const [standbyNodeIds, setStandbyNodeIds] = useState<string[]>([]);
  const [domainOverrides, setDomainOverrides] = useState<DraftDomainExitOverride[]>([]);

  // Fingerprint preview & overrides
  const [fpPreview, setFpPreview] = useState<FingerprintIdentity | null>(null);
  const [webglPolicy, setWebglPolicy] = useState<WebGLPolicy>('native');
  const [canvasPolicy, setCanvasPolicy] = useState<CanvasPolicy>('block-readback');
  const [graphicsBackend, setGraphicsBackend] = useState<GraphicsBackend>('auto');
  const [displayPreset, setDisplayPreset] = useState<string>('auto');
  const [customWidthInput, setCustomWidthInput] = useState<string>('2560');
  const [customHeightInput, setCustomHeightInput] = useState<string>('1440');
  const [customScale, setCustomScale] = useState<1 | 2>(2);

  // Remote VPS fields
  const [vpsEndpoint, setVpsEndpoint] = useState('wss://vps-edge.example.com:8443');
  const [vpsCertPin, setVpsCertPin] = useState('');
  const [vpsToken, setVpsToken] = useState('');

  // Ephemeral 1-Click Remote VPS SSH Provisioning Wizard state (secrets wiped immediately post-provision)
  const [sshHost, setSshHost] = useState('');
  const [sshPortInput, setSshPortInput] = useState('22');
  const [sshUsername, setSshUsername] = useState('root');
  const [sshAuthMode, setSshAuthMode] = useState<'password' | 'private-key'>('password');
  const [sshPassword, setSshPassword] = useState('');
  const [sshPrivateKeyPem, setSshPrivateKeyPem] = useState('');
  const [sshTunnelPortInput, setSshTunnelPortInput] = useState('8443');
  const [probedHostKey, setProbedHostKey] = useState<{
    host: string;
    sshPort: number;
    hostKeyType: string | null;
    hostKeySha256: string;
    detail: string;
  } | null>(null);
  const [vpsWizardBusy, setVpsWizardBusy] = useState<'probe' | 'provision' | null>(null);
  const [vpsWizardFeedback, setVpsWizardFeedback] = useState<{
    tone: 'ok' | 'err';
    text: string;
  } | null>(null);

  // Authorized project mounts
  const [mounts, setMounts] = useState<DraftMount[]>([]);
  const [mountHostPath, setMountHostPath] = useState('');
  const [mountAlias, setMountAlias] = useState('');
  const [mountReadOnly, setMountReadOnly] = useState(false);
  const [mountError, setMountError] = useState<string | null>(null);

  const [submitError, setSubmitError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [hasOpenIsolatedWin, setHasOpenIsolatedWin] = useState(false);
  const fpReqSeqRef = useRef(0);
  const savingRef = useRef(false);
  const mountAliasManuallyEditedRef = useRef(false);
  const persistedMountsRef = useRef<AuthorizedMount[]>([]);
  const isEditingRunning = Boolean(
    editingProfile &&
      (editingProfile.status === 'running' ||
        editingProfile.status === 'provisioning' ||
        editingProfile.status === 'stopping' ||
        (editingProfile.claudeAccount.activeSessionCount ?? 0) > 0 ||
        hasOpenIsolatedWin),
  );

  useEffect(() => {
    if (!open || !editingProfile?.id || typeof api.listIsolatedWindows !== 'function') {
      setHasOpenIsolatedWin(false);
      return;
    }
    let active = true;
    const targetId = editingProfile.id;
    void api
      .listIsolatedWindows()
      .then((wins) => {
        if (active && Array.isArray(wins)) {
          setHasOpenIsolatedWin(wins.some((w) => w.profileId === targetId));
        }
      })
      .catch(() => {
        // Non-fatal
      });
    return () => {
      active = false;
    };
  }, [api, editingProfile?.id, open]);

  useEffect(() => {
    return () => {
      fpReqSeqRef.current += 1;
    };
  }, []);

  const loadFingerprintPreview = async (showError: boolean) => {
    const reqId = ++fpReqSeqRef.current;
    try {
      const fresh = await api.previewFingerprint();
      if (reqId !== fpReqSeqRef.current) return;
      setFpPreview(fresh);
    } catch (err) {
      if (showError && reqId === fpReqSeqRef.current) {
        setSubmitError(
          formatBridgeErrorMessage(err, t('获取指纹预览失败', 'Failed to preview fingerprint')),
        );
      }
    }
  };

  useEffect(() => {
    if (!open) {
      fpReqSeqRef.current += 1;
      setSshPassword('');
      setSshPrivateKeyPem('');
      setProbedHostKey(null);
      setVpsWizardBusy(null);
      setVpsWizardFeedback(null);
      return;
    }
    setSubmitError(null);
    setMountError(null);
    setMountHostPath('');
    setMountAlias('');
    mountAliasManuallyEditedRef.current = false;
    setMountReadOnly(false);
    setSshHost('');
    setSshPortInput('22');
    setSshUsername('root');
    setSshAuthMode('password');
    setSshPassword('');
    setSshPrivateKeyPem('');
    setSshTunnelPortInput('8443');
    setProbedHostKey(null);
    setVpsWizardBusy(null);
    setVpsWizardFeedback(null);

    if (editingProfile) {
      fpReqSeqRef.current += 1;
      setName(editingProfile.name);
      setGroup(editingProfile.group);
      setTagsInput(editingProfile.tags.join(', '));
      setNotes(editingProfile.notes ?? '');
      setAccentColor(editingProfile.accentColor);
      setRuntimeMode(editingProfile.runtimeMode);
      setLocaleMode(editingProfile.geo.localeMode);
      setProxyMode(editingProfile.proxy.mode);
      setProxyTargetId(editingProfile.proxy.targetId ?? '');
      setExpectedCountryCode(editingProfile.proxy.expectedCountryCode ?? '');
      setEgressLockMode(editingProfile.proxy.egressLockMode ?? 'strict-asn-tz');
      setEnableSameTzFailover(Boolean(editingProfile.proxy.enableSameTzFailover));
      const validNodeIds = new Set(proxyNodes.map((n) => n.id));
      setStandbyNodeIds(
        Array.from(
          new Set(
            (editingProfile.proxy.standbyNodeIds ?? []).filter(
              (id) => id !== editingProfile.proxy.targetId && validNodeIds.has(id),
            ),
          ),
        ).slice(0, 4),
      );
      setDomainOverrides(
        (editingProfile.proxy.domainExitOverrides ?? []).map((rule) => ({
          id: rule.id,
          label: rule.label,
          domainsInput: rule.domainSuffixes.join(', '),
          targetMode: rule.targetMode,
          targetId: rule.targetId,
          enabled: rule.enabled,
        })),
      );
      const rawPersona = editingProfile.fingerprint.osPersona as string | undefined;
      setOsPersonaInput(
        rawPersona === 'macos' || rawPersona === 'windows' || rawPersona === 'linux'
          ? rawPersona
          : '',
      );
      setFpPreview(editingProfile.fingerprint);
      setWebglPolicy(editingProfile.fingerprint.browserPolicy.webgl);
      setCanvasPolicy(editingProfile.fingerprint.browserPolicy.canvas);
      setGraphicsBackend(editingProfile.fingerprint.browserPolicy.graphicsBackend);
      const effScale = resolveEffectiveScaleForDisplay(editingProfile.fingerprint.display);
      setDisplayPreset(
        matchDisplayPresetKey(
          editingProfile.fingerprint.display.screenWidth,
          editingProfile.fingerprint.display.screenHeight,
          effScale,
        ),
      );
      setCustomWidthInput(String(editingProfile.fingerprint.display.screenWidth));
      setCustomHeightInput(String(editingProfile.fingerprint.display.screenHeight));
      setCustomScale(effScale);
      setMounts(
        editingProfile.authorizedMounts.map((m) => ({
          id: m.id,
          hostPath: m.hostPath,
          guestAlias: m.guestAlias,
          readOnly: m.readOnly,
        })),
      );
      persistedMountsRef.current = [...editingProfile.authorizedMounts];
      if (editingProfile.remoteVps) {
        setVpsEndpoint(editingProfile.remoteVps.endpointUrl);
        setVpsCertPin(editingProfile.remoteVps.pinnedCertSha256);
        setVpsToken('');
      } else {
        setVpsEndpoint('');
        setVpsCertPin('');
        setVpsToken('');
      }
    } else {
      setName('');
      setGroup('Production');
      setTagsInput('');
      setNotes('');
      setAccentColor('#0ea5e9');
      setRuntimeMode('local-container');
      setLocaleMode('en_US');
      setProxyMode('node');
      setProxyTargetId(proxyNodes[0]?.id ?? '');
      setExpectedCountryCode('');
      setEgressLockMode('strict-asn-tz');
      setOsPersonaInput('');
      setEnableSameTzFailover(false);
      setStandbyNodeIds([]);
      setDomainOverrides([]);
      setWebglPolicy('native');
      setCanvasPolicy('block-readback');
      setGraphicsBackend('auto');
      setDisplayPreset('auto');
      setCustomWidthInput('2560');
      setCustomHeightInput('1440');
      setCustomScale(2);
      setMounts([]);
      persistedMountsRef.current = [];
      setVpsEndpoint('wss://vps-edge.example.com:8443');
      setVpsCertPin('');
      setVpsToken('');
      void loadFingerprintPreview(false);
    }
    // Intentionally depend only on [open, editingProfile?.id] so background refreshes don't wipe active form edits
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, editingProfile?.id]);

  // Live instant validation banner as user types a forbidden path like /, $HOME, ~/.ssh, ~/.claude
  const handleMountPathChange = (nextPath: string) => {
    setMountHostPath(nextPath);
    if (!nextPath.trim()) {
      if (!mountAliasManuallyEditedRef.current) {
        setMountAlias('');
      }
      setMountError(null);
      return;
    }
    let effectiveAlias = mountAlias;
    if (!mountAliasManuallyEditedRef.current) {
      const autoAlias = extractAutoGuestAlias(nextPath);
      effectiveAlias = autoAlias;
      setMountAlias(autoAlias);
    }
    const aliasForPreview = effectiveAlias.trim() || inferGuestAliasFromPath(nextPath);
    const previewErr = validateMountPathClientPreview(nextPath, aliasForPreview, mounts);
    setMountError(previewErr);
  };

  const handlePickFolder = async () => {
    try {
      const picked = await api.pickProjectDirectory();
      if (picked) {
        handleMountPathChange(picked);
      }
    } catch (err) {
      setMountError(
        formatBridgeErrorMessage(err, t('选择项目目录失败', 'Failed to pick project directory')),
      );
    }
  };

  const handleAddMount = () => {
    if (mounts.length >= 16) {
      setMountError(
        t(
          '单个环境最多允许挂载 16 个项目目录。',
          'At most 16 project mounts are allowed per profile.',
        ),
      );
      return;
    }
    const trimmedPath = mountHostPath.trim();
    const aliasToUse =
      mountAlias.trim() || (trimmedPath ? inferGuestAliasFromPath(trimmedPath) : '');
    const previewErr = validateMountPathClientPreview(mountHostPath, aliasToUse, mounts);
    if (previewErr) {
      setMountError(previewErr);
      return;
    }

    setMounts((prev) => [
      ...prev,
      {
        hostPath: trimmedPath,
        guestAlias: aliasToUse,
        readOnly: mountReadOnly,
      },
    ]);
    setMountHostPath('');
    setMountAlias('');
    mountAliasManuallyEditedRef.current = false;
    setMountReadOnly(false);
    setMountError(null);
  };

  const handleRemoveMount = (index: number) => {
    setMounts((prev) => prev.filter((_, idx) => idx !== index));
    setMountError(null);
  };

  const resolveDefaultDomainOverrideTarget = (): {
    targetMode: 'node' | 'chain';
    targetId: string;
  } => {
    const secondaryNode = proxyNodes.find((n) => n.id !== proxyTargetId);
    if (secondaryNode) {
      return { targetMode: 'node', targetId: secondaryNode.id };
    }
    if (proxyNodes.length > 0) {
      return { targetMode: 'node', targetId: proxyNodes[0]!.id };
    }
    if (proxyChains.length > 0) {
      return { targetMode: 'chain', targetId: proxyChains[0]!.id };
    }
    return { targetMode: 'node', targetId: '' };
  };

  const hasStripeOverridePreset = domainOverrides.some((r) => r.id === 'stripe-checkout');
  const hasAnyOverrideTarget = proxyNodes.length > 0 || proxyChains.length > 0;

  const handleAddStripeOverride = () => {
    if (isEditingRunning || hasStripeOverridePreset || domainOverrides.length >= 8) return;
    const defTarget = resolveDefaultDomainOverrideTarget();
    setDomainOverrides((prev) => [
      ...prev,
      {
        id: 'stripe-checkout',
        label: t('Stripe 支付专用出口', 'Stripe Checkout Exit'),
        domainsInput: 'stripe.com, stripe.network, stripecdn.com',
        targetMode: defTarget.targetMode,
        targetId: defTarget.targetId,
        enabled: true,
      },
    ]);
  };

  const handleAddCustomOverride = () => {
    if (isEditingRunning || domainOverrides.length >= 8) return;
    const defTarget = resolveDefaultDomainOverrideTarget();
    const id = `rule-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
    setDomainOverrides((prev) => [
      ...prev,
      {
        id,
        label: t('自定义分流', 'Custom Split'),
        domainsInput: '',
        targetMode: defTarget.targetMode,
        targetId: defTarget.targetId,
        enabled: true,
      },
    ]);
  };

  const handleUpdateDomainOverride = (
    idx: number,
    patch: Partial<DraftDomainExitOverride>,
  ) => {
    setDomainOverrides((prev) =>
      prev.map((item, i) => (i === idx ? { ...item, ...patch } : item)),
    );
  };

  const handleRemoveDomainOverride = (idx: number) => {
    setDomainOverrides((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleRandomizeFingerprint = async () => {
    await loadFingerprintPreview(true);
  };

  const parsedSshPort = (() => {
    const n = Number.parseInt(sshPortInput.trim(), 10);
    return Number.isFinite(n) && n >= 1 && n <= 65535 ? n : 22;
  })();

  const parsedTunnelPort = (() => {
    const n = Number.parseInt(sshTunnelPortInput.trim(), 10);
    return Number.isFinite(n) && n >= 1024 && n <= 65535 ? n : 8443;
  })();

  const isHostKeyVerifiedForCurrentInput = Boolean(
    probedHostKey &&
      probedHostKey.host === sshHost.trim() &&
      probedHostKey.sshPort === parsedSshPort,
  );

  const handleProbeVpsHostKey = async () => {
    if (vpsWizardBusy !== null || isEditingRunning) return;
    if (typeof api.provisionRemoteVps !== 'function') {
      setVpsWizardFeedback({
        tone: 'err',
        text: t(
          '当前运行桥接未启用远程 VPS 自动部署接口。',
          'Remote VPS provisioning API is unavailable in this bridge.',
        ),
      });
      return;
    }
    const trimmedHost = sshHost.trim();
    if (!trimmedHost) {
      setVpsWizardFeedback({
        tone: 'err',
        text: t('请输入 VPS 公网 IP 或域名。', 'Enter the VPS public IP or hostname first.'),
      });
      return;
    }
    setVpsWizardBusy('probe');
    setVpsWizardFeedback(null);
    setProbedHostKey(null);
    try {
      const res = await api.provisionRemoteVps({
        action: 'probe-host-key',
        host: trimmedHost,
        sshPort: parsedSshPort,
      });
      setProbedHostKey({
        host: trimmedHost,
        sshPort: parsedSshPort,
        hostKeyType: res.hostKeyType,
        hostKeySha256: res.hostKeySha256,
        detail: res.detail,
      });
      setVpsWizardFeedback({
        tone: 'ok',
        text:
          res.detail ||
          t(
            '已获取远端主机公钥指纹，请核对无误后执行第 2 步一键部署。',
            'Fetched remote SSH host key fingerprint. Verify TOFU fingerprint below before provisioning.',
          ),
      });
    } catch (err) {
      setVpsWizardFeedback({
        tone: 'err',
        text: formatBridgeErrorMessage(
          err,
          t('获取主机指纹失败', 'Failed to probe SSH host key'),
        ),
      });
    } finally {
      setVpsWizardBusy(null);
    }
  };

  const handleProvisionRemoteVps = async () => {
    if (
      vpsWizardBusy !== null ||
      isEditingRunning ||
      !probedHostKey ||
      !isHostKeyVerifiedForCurrentInput
    ) {
      return;
    }
    if (typeof api.provisionRemoteVps !== 'function') {
      return;
    }
    if (sshAuthMode === 'password' && !sshPassword) {
      setVpsWizardFeedback({
        tone: 'err',
        text: t('请输入一次性 SSH 登录密码。', 'SSH password is required for provisioning.'),
      });
      return;
    }
    if (sshAuthMode === 'private-key' && !sshPrivateKeyPem.trim()) {
      setVpsWizardFeedback({
        tone: 'err',
        text: t('请粘贴一次性 SSH 私钥 PEM 内容。', 'SSH private key PEM is required.'),
      });
      return;
    }

    setVpsWizardBusy('provision');
    setVpsWizardFeedback(null);
    try {
      const res = await api.provisionRemoteVps({
        action: 'provision',
        host: probedHostKey.host,
        sshPort: probedHostKey.sshPort,
        sshUsername: sshUsername.trim() || 'root',
        ...(sshAuthMode === 'password'
          ? { sshPassword }
          : { sshPrivateKeyPem: sshPrivateKeyPem.trim() }),
        expectedHostKeySha256: probedHostKey.hostKeySha256,
        tunnelPort: parsedTunnelPort,
      });
      // Immediately wipe ephemeral SSH credentials from React state
      setSshPassword('');
      setSshPrivateKeyPem('');

      if (res.endpointUrl) {
        setVpsEndpoint(res.endpointUrl);
      }
      if (res.pinnedCertSha256) {
        setVpsCertPin(res.pinnedCertSha256);
      }
      if (res.credentialToken) {
        setVpsToken(res.credentialToken);
      }
      setVpsWizardFeedback({
        tone: 'ok',
        text:
          res.detail ||
          t(
            '远端加密节点部署成功！已自动填入 WSS 地址、证书 SHA-256 指纹与 Bearer 令牌，并已从内存彻底擦除 SSH 凭据。',
            'Remote encrypted node provisioned! Auto-filled WSS endpoint, cert SHA-256 pin, and Bearer token; SSH credentials wiped from memory.',
          ),
      });
    } catch (err) {
      setVpsWizardFeedback({
        tone: 'err',
        text: formatBridgeErrorMessage(
          err,
          t('远端节点部署失败', 'Failed to provision remote VPS'),
        ),
      });
    } finally {
      setVpsWizardBusy(null);
    }
  };

  const handleSave = async () => {
    if (savingRef.current) return;
    const trimmedName = name.trim();
    if (!trimmedName) {
      setSubmitError(t('请输入隔离环境名称。', 'Profile name is required.'));
      return;
    }
    if (trimmedName.length > 80) {
      setSubmitError(
        t(
          '隔离环境名称不能超过 80 个字符。',
          'Profile name must be 80 characters or fewer.',
        ),
      );
      return;
    }
    const trimmedGroup = group.trim();
    if (trimmedGroup.length > 48) {
      setSubmitError(
        t(
          '分组名称不能超过 48 个字符。',
          'Group name must be 48 characters or fewer.',
        ),
      );
      return;
    }
    const ccTrimmed = expectedCountryCode.trim().toUpperCase();
    if (ccTrimmed && !/^[A-Z]{2}$/.test(ccTrimmed)) {
      setSubmitError(
        t(
          '期望出口国家码必须为 2 位 ISO 字母（例如 US、SG、JP、GB）。',
          'Expected Country Code must be a 2-letter ISO code (e.g. US, SG, JP, GB).',
        ),
      );
      return;
    }

    let resolvedDisplayOverride: {
      screenWidth: number;
      screenHeight: number;
      pixelRatio: 1 | 2;
    } | null = null;
    if (displayPreset !== 'auto') {
      const matchedOpt = DISPLAY_PRESET_OPTIONS.find((opt) => opt.key === displayPreset);
      if (matchedOpt) {
        resolvedDisplayOverride = {
          screenWidth: matchedOpt.width,
          screenHeight: matchedOpt.height,
          pixelRatio: matchedOpt.scale,
        };
      } else {
        const wRaw = customWidthInput.trim();
        const hRaw = customHeightInput.trim();
        const wNum = Number.parseInt(wRaw, 10);
        const hNum = Number.parseInt(hRaw, 10);
        if (
          !/^\d+$/.test(wRaw) ||
          !/^\d+$/.test(hRaw) ||
          wNum < 800 ||
          wNum > 3840 ||
          hNum < 600 ||
          hNum > 2400
        ) {
          setSubmitError(
            t(
              '自定义屏幕分辨率范围需在 800–3840（宽）与 600–2400（高）整数像素之间。',
              'Custom screen resolution must be an integer between 800–3840 (width) and 600–2400 (height).',
            ),
          );
          return;
        }
        resolvedDisplayOverride = {
          screenWidth: wNum,
          screenHeight: hNum,
          pixelRatio: customScale,
        };
      }
    }

    let normalizedVpsEndpoint = '';
    let normalizedVpsCertPin = '';
    const trimmedVpsToken = vpsToken.trim();
    if (runtimeMode === 'remote-vps') {
      const candidateEndpoint = vpsEndpoint.trim();
      let validWssUrl = false;
      if (candidateEndpoint) {
        try {
          const parsedUrl = new URL(candidateEndpoint);
          validWssUrl = parsedUrl.protocol === 'wss:' && Boolean(parsedUrl.hostname);
        } catch {
          validWssUrl = false;
        }
      }
      if (!validWssUrl) {
        setSubmitError(
          t(
            '远程 VPS 隧道地址必须为有效的加密 wss:// URL（例如 wss://198.51.100.12:8443）。',
            'Remote VPS endpoint must be a valid encrypted wss:// URL (e.g. wss://198.51.100.12:8443).',
          ),
        );
        return;
      }
      normalizedVpsEndpoint = candidateEndpoint;

      const strippedPin = vpsCertPin.trim().replace(/[:\s]/g, '');
      if (!/^[0-9a-fA-F]{64}$/.test(strippedPin)) {
        setSubmitError(
          t(
            '固定证书 SHA-256 指纹必须为 64 位十六进制字符（可含冒号或空格分隔）。',
            'Pinned certificate SHA-256 fingerprint must be 64 hex characters (colons or spaces allowed).',
          ),
        );
        return;
      }
      normalizedVpsCertPin = strippedPin.toLowerCase();

      const requiresNewToken = !editingProfile || !editingProfile.remoteVps;
      if (
        requiresNewToken
          ? trimmedVpsToken.length < 8
          : vpsToken.length > 0 && trimmedVpsToken.length < 8
      ) {
        setSubmitError(
          t(
            '远程 VPS Bearer 认证令牌长度至少为 8 位字符。',
            'Remote VPS Bearer credential token must be at least 8 characters.',
          ),
        );
        return;
      }
    }

    // Validate & auto-include pending mount input if user typed/picked a path without clicking "+ Add Mount"
    let effectiveMounts = mounts;
    const pendingPath = mountHostPath.trim();
    if (pendingPath) {
      if (mounts.length >= 16) {
        setMountError(
          t(
            '单个环境最多允许挂载 16 个项目目录。',
            'At most 16 project mounts are allowed per profile.',
          ),
        );
        return;
      }
      const pendingAlias = mountAlias.trim() || inferGuestAliasFromPath(pendingPath);
      const pendingErr = validateMountPathClientPreview(pendingPath, pendingAlias, mounts);
      if (pendingErr) {
        setMountError(pendingErr);
        return;
      }
      effectiveMounts = [
        ...mounts,
        {
          hostPath: pendingPath,
          guestAlias: pendingAlias,
          readOnly: mountReadOnly,
        },
      ];
    }

    const validNodeIds = new Set(proxyNodes.map((n) => n.id));
    const validChainIds = new Set(proxyChains.map((c) => c.id));
    const cleanedDomainOverrides: DomainExitOverride[] = [];
    if (!isEditingRunning) {
      for (const draft of domainOverrides) {
        const suffixes = Array.from(
          new Set(
            draft.domainsInput
              .split(/[,;\s]+/)
              .map((s) => s.trim().toLowerCase())
              .filter(Boolean),
          ),
        );
        const targetExists =
          draft.targetMode === 'node'
            ? validNodeIds.has(draft.targetId)
            : validChainIds.has(draft.targetId);
        if (!targetExists) {
          setSubmitError(
            t(
              `域名分流规则「${draft.label || draft.id}」未绑定有效的目标代理节点或代理链。`,
              `Domain exit override "${draft.label || draft.id}" requires a valid target node or chain.`,
            ),
          );
          return;
        }
        const parsedRule = DomainExitOverrideSchema.safeParse({
          id: draft.id.trim(),
          label: draft.label.trim() || suffixes[0] || 'Domain Rule',
          domainSuffixes: suffixes,
          targetMode: draft.targetMode,
          targetId: draft.targetId,
          enabled: draft.enabled,
        });
        if (!parsedRule.success) {
          setSubmitError(
            t(
              `域名分流规则「${draft.label || draft.id}」包含无效域名后缀（请使用逗号分隔公网域名，如 stripe.com）。`,
              `Domain exit override "${draft.label || draft.id}" has invalid domain suffixes (use comma-separated public domains, e.g. stripe.com).`,
            ),
          );
          return;
        }
        cleanedDomainOverrides.push(parsedRule.data);
      }
    }

    savingRef.current = true;
    setSaving(true);
    setSubmitError(null);
    setMountError(null);
    try {
      const tags = tagsInput
        .split(',')
        .map((tag) => tag.trim())
        .filter(Boolean);

      const effectiveFailoverEnabled =
        proxyMode === 'node' && Boolean(proxyTargetId) ? enableSameTzFailover : false;
      const effectiveStandbyNodeIds = effectiveFailoverEnabled
        ? Array.from(
            new Set(
              standbyNodeIds.filter((id) => id !== proxyTargetId && validNodeIds.has(id)),
            ),
          ).slice(0, 4)
        : [];

      if (editingProfile) {
        const currentEffScale = resolveEffectiveScaleForDisplay(editingProfile.fingerprint.display);
        const shouldSendDisplayUpdate =
          resolvedDisplayOverride !== null &&
          (resolvedDisplayOverride.screenWidth !== editingProfile.fingerprint.display.screenWidth ||
            resolvedDisplayOverride.screenHeight !==
              editingProfile.fingerprint.display.screenHeight ||
            resolvedDisplayOverride.pixelRatio !== currentEffScale ||
            (resolvedDisplayOverride.pixelRatio !== editingProfile.fingerprint.display.pixelRatio &&
              !isEditingRunning));

        let latestProfile = await api.updateProfile({
          id: editingProfile.id,
          name: trimmedName,
          group: trimmedGroup || 'Default',
          tags,
          notes: notes.trim().slice(0, 1000),
          accentColor,
          runtimeMode,
          localeMode,
          proxyMode,
          proxyTargetId: proxyTargetId || null,
          expectedCountryCode: ccTrimmed || null,
          egressLockMode,
          enableSameTzFailover: effectiveFailoverEnabled,
          standbyNodeIds: effectiveStandbyNodeIds,
          ...(isEditingRunning ? {} : { domainExitOverrides: cleanedDomainOverrides }),
          osPersona: osPersonaInput ? osPersonaInput : null,
          ...(shouldSendDisplayUpdate && resolvedDisplayOverride
            ? { display: resolvedDisplayOverride }
            : {}),
          remoteVps:
            runtimeMode === 'remote-vps'
              ? {
                  endpointUrl: normalizedVpsEndpoint,
                  pinnedCertSha256: normalizedVpsCertPin,
                  ...(trimmedVpsToken ? { credentialToken: trimmedVpsToken } : {}),
                }
              : null,
        });

        const syncDraftMountIds = (persisted: readonly AuthorizedMount[]) => {
          setMounts((prev) =>
            prev.map((dm) => {
              const byId = dm.id ? persisted.find((pm) => pm.id === dm.id) : undefined;
              if (byId) {
                return { ...dm, id: byId.id, hostPath: byId.hostPath };
              }
              const byIdentity = persisted.find(
                (pm) =>
                  pm.guestAlias.toLowerCase() === dm.guestAlias.trim().toLowerCase() &&
                  pm.hostPath.trim() === dm.hostPath.trim() &&
                  pm.readOnly === dm.readOnly,
              );
              if (byIdentity) {
                return { ...dm, id: byIdentity.id, hostPath: byIdentity.hostPath };
              }
              const byAlias = persisted.find(
                (pm) => pm.guestAlias.toLowerCase() === dm.guestAlias.trim().toLowerCase(),
              );
              if (byAlias) {
                return { ...dm, id: byAlias.id, hostPath: byAlias.hostPath };
              }
              return { ...dm, id: undefined };
            }),
          );
        };

        const keptIds = new Set(
          effectiveMounts.map((m) => m.id).filter((id): id is string => Boolean(id)),
        );
        const mountsToRemove = persistedMountsRef.current.filter((m) => !keptIds.has(m.id));
        const mountsToAdd = effectiveMounts.filter((m) => !m.id);

        if (mountsToRemove.length > 0 || mountsToAdd.length > 0) {
          const removedOriginals: AuthorizedMount[] = [];
          const addedMountIds: string[] = [];
          try {
            for (const rem of mountsToRemove) {
              latestProfile = await api.removeAuthorizedMount(editingProfile.id, rem.id);
              persistedMountsRef.current = latestProfile.authorizedMounts;
              removedOriginals.push(rem);
            }
            for (const add of mountsToAdd) {
              const prevIds = new Set(latestProfile.authorizedMounts.map((m) => m.id));
              latestProfile = await api.addAuthorizedMount(editingProfile.id, {
                hostPath: add.hostPath,
                guestAlias: add.guestAlias,
                readOnly: add.readOnly,
              });
              persistedMountsRef.current = latestProfile.authorizedMounts;
              for (const m of latestProfile.authorizedMounts) {
                if (!prevIds.has(m.id)) {
                  addedMountIds.push(m.id);
                }
              }
            }
            syncDraftMountIds(persistedMountsRef.current);
          } catch (mountTxErr) {
            for (const addedId of addedMountIds) {
              try {
                latestProfile = await api.removeAuthorizedMount(editingProfile.id, addedId);
                persistedMountsRef.current = latestProfile.authorizedMounts;
              } catch {
                // Best-effort rollback
              }
            }
            for (const orig of removedOriginals) {
              try {
                latestProfile = await api.addAuthorizedMount(editingProfile.id, {
                  hostPath: orig.hostPath,
                  guestAlias: orig.guestAlias,
                  readOnly: orig.readOnly,
                });
                persistedMountsRef.current = latestProfile.authorizedMounts;
              } catch {
                // Best-effort rollback
              }
            }
            syncDraftMountIds(persistedMountsRef.current);
            onProfileMutated?.(latestProfile);
            throw mountTxErr;
          }
        }

        onSaved(latestProfile);
      } else {
        const createPayload: CreateProfileInput = {
          name: trimmedName,
          group: trimmedGroup || 'Default',
          tags,
          notes: notes.trim().slice(0, 1000),
          accentColor,
          runtimeMode,
          localeMode,
          proxyMode,
          proxyTargetId: proxyTargetId || null,
          expectedCountryCode: ccTrimmed || null,
          egressLockMode,
          enableSameTzFailover: effectiveFailoverEnabled,
          standbyNodeIds: effectiveStandbyNodeIds,
          domainExitOverrides: cleanedDomainOverrides,
          fingerprintOverrides: {
            hostname: fpPreview?.hostname,
            ...(osPersonaInput ? { osPersona: osPersonaInput } : {}),
            webgl: webglPolicy,
            canvas: canvasPolicy,
            graphicsBackend,
            screenWidth: resolvedDisplayOverride?.screenWidth ?? fpPreview?.display.screenWidth,
            screenHeight: resolvedDisplayOverride?.screenHeight ?? fpPreview?.display.screenHeight,
            ...(resolvedDisplayOverride
              ? {
                  pixelRatio: resolvedDisplayOverride.pixelRatio,
                  customDisplay: true,
                }
              : {}),
          },
          remoteVps:
            runtimeMode === 'remote-vps'
              ? {
                  endpointUrl: normalizedVpsEndpoint,
                  pinnedCertSha256: normalizedVpsCertPin,
                  credentialToken: trimmedVpsToken,
                }
              : null,
          initialMounts: effectiveMounts.map((m) => ({
            hostPath: m.hostPath,
            guestAlias: m.guestAlias,
            readOnly: m.readOnly,
          })),
        };
        const created = await api.createProfile(createPayload);
        onSaved(created);
      }
      onClose();
    } catch (err) {
      setSubmitError(
        formatBridgeErrorMessage(err, t('保存隔离环境失败', 'Failed to save profile')),
      );
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      wide
      disableClose={saving}
      title={
        editingProfile
          ? t(`编辑隔离环境 · ${editingProfile.name}`, `Edit Profile · ${editingProfile.name}`)
          : t('新建隔离环境', 'New Isolated Profile')
      }
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" disabled={saving} onClick={onClose}>
            {t('取消', 'Cancel')}
            {!isEn ? <span className="sr-only"> (Cancel)</span> : null}
          </button>
          <button
            type="button"
            className="btn btn--primary"
            disabled={saving}
            onClick={() => void handleSave()}
          >
            {saving
              ? t('保存中...', 'Saving...')
              : editingProfile
                ? t('保存修改', 'Save Changes')
                : t('创建隔离环境', 'Create Profile')}
          </button>
        </>
      }
    >
      {submitError ? (
        <div role="alert" className="alert alert--error">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{submitError}</span>
        </div>
      ) : null}

      {isEditingRunning ? (
        <div
          role="status"
          className="alert alert--warn"
          data-testid="running-profile-lock-hint"
        >
          <Lock size={15} aria-hidden="true" />
          <span>
            {editingProfile?.status === 'running'
              ? t(
                  '运行中的隔离环境已锁定代理与语言配置，请先停止实例再修改',
                  'Stop the running profile before changing runtime, proxy, or locale bindings',
                )
              : t(
                  '当前隔离环境正在启停或存在活跃会话/独立窗口，已锁定代理与语言配置，请先停止实例并关闭会话后再修改',
                  'Stop active runtime transitions or close open sessions/windows before changing runtime, proxy, or locale bindings',
                )}
          </span>
        </div>
      ) : null}

      {/* Basic Identity & Runtime Mode */}
      <div className="grid-3">
        <div className="field">
          <label htmlFor="pf-name" className="field__label">
            {t('环境名称', 'Profile Name')}
          </label>
          <input
            id="pf-name"
            className="input"
            placeholder="e.g. Claude-US-Pro-01"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
            data-autofocus="true"
          />
        </div>
        <div className="field">
          <label htmlFor="pf-group" className="field__label">
            {t('分组', 'Group')}
          </label>
          <input
            id="pf-group"
            className="input"
            placeholder="Production / Research"
            value={group}
            onChange={(e) => setGroup(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="pf-runtime" className="field__label">
            {t('隔离运行模式', 'Runtime Mode')}
          </label>
          <select
            id="pf-runtime"
            className="select"
            value={runtimeMode}
            disabled={isEditingRunning}
            onChange={(e) => setRuntimeMode(e.target.value as RuntimeMode)}
          >
            <option value="local-container">
              {t('本地容器 (NetNS + nftables)', 'Local Container (NetNS + nftables)')}
            </option>
            <option value="local-vm">
              {t('本地虚拟机 (Apple VZ / Lima Debian 13)', 'Local VM (Apple VZ / Lima Debian 13)')}
            </option>
            <option value="remote-vps">
              {t('远程 VPS 隧道 (WSS SHA-256 证书固定)', 'Remote VPS (WSS SHA-256 Cert-Pinned)')}
            </option>
            <option value="preview-sandbox">
              {t('预览沙箱 (配置包校验)', 'Preview Sandbox (Bundle Verify)')}
            </option>
          </select>
        </div>
      </div>

      <div className="grid-2">
        <div className="field">
          <label htmlFor="pf-tags" className="field__label">
            {t('标签（逗号分隔）', 'Tags (comma separated)')}
          </label>
          <input
            id="pf-tags"
            className="input"
            placeholder="max-plan, team-a, residential"
            value={tagsInput}
            onChange={(e) => setTagsInput(e.target.value)}
          />
        </div>
        <div className="field">
          <span className="field__label">{t('环境标识色', 'Profile Accent')}</span>
          <div className="badge-row">
            {ACCENT_PALETTE.map((hex) => (
              <button
                key={hex}
                type="button"
                className="pill-btn"
                aria-pressed={accentColor === hex}
                aria-label={`Select accent color ${hex}`}
                onClick={() => setAccentColor(hex)}
              >
                <span className="accent-dot" style={{ backgroundColor: hex }} />{' '}
                <span className="mono">{hex}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="field">
        <label htmlFor="pf-notes" className="field__label">
          {isEn ? (
            'Notes'
          ) : (
            <>
              备注<span className="sr-only"> (Notes)</span>
            </>
          )}
        </label>
        <textarea
          id="pf-notes"
          className="textarea"
          rows={2}
          maxLength={1000}
          placeholder={t(
            '可选备注（如账号归属、业务用途、住宅 ISP 续费日期，最多 1000 字）...',
            'Optional operator notes (account owner, project purpose, ISP renewal date, max 1000 chars)...',
          )}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
        />
      </div>

      {/* Conditional Remote VPS WSS + Cert Pinning Section */}
      {runtimeMode === 'remote-vps' ? (
        <div className="card card--inset">
          <div className="card__header">
            <h2 className="card__title">
              {t('远程 VPS 加密隧道配置', 'Remote VPS Encrypted Tunnel')}
            </h2>
            <span className="badge badge--cyan">
              {t('零明文 · SecretVault 加密', 'Zero Plaintext · SecretVault Encrypted')}
            </span>
          </div>
          <div className="grid-3">
            <div className="field">
              <label htmlFor="pf-vps-url" className="field__label">
                {t('WSS 隧道地址', 'WSS Endpoint URL')}
              </label>
              <input
                id="pf-vps-url"
                className="input input--mono"
                placeholder="wss://198.51.100.12:8443"
                value={vpsEndpoint}
                disabled={isEditingRunning}
                onChange={(e) => setVpsEndpoint(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="pf-vps-pin" className="field__label">
                {t('固定证书 SHA-256 指纹', 'Pinned Cert SHA-256 Fingerprint')}
              </label>
              <input
                id="pf-vps-pin"
                className="input input--mono"
                placeholder={t('64 位十六进制或 AA:BB:... 指纹', '64-hex or AA:BB:... SHA-256')}
                value={vpsCertPin}
                disabled={isEditingRunning}
                onChange={(e) => setVpsCertPin(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="pf-vps-token" className="field__label">
                {t('Bearer 认证令牌', 'Bearer Credential Token')}
              </label>
              <input
                id="pf-vps-token"
                type="password"
                className="input input--mono"
                placeholder={
                  editingProfile
                    ? t('留空则保持不变', 'Unchanged if blank')
                    : t('至少 8 位字符', 'Min 8 chars')
                }
                value={vpsToken}
                disabled={isEditingRunning}
                onChange={(e) => setVpsToken(e.target.value)}
              />
            </div>
          </div>

          <details
            className="card"
            data-testid="remote-vps-ssh-wizard"
            style={{ marginBlockStart: '0.5rem', padding: '0.7rem 0.85rem' }}
          >
            <summary
              style={{
                cursor: 'pointer',
                fontWeight: 600,
                fontSize: '0.84rem',
                display: 'flex',
                alignItems: 'center',
                gap: '0.45rem',
                userSelect: 'none',
              }}
            >
              <Server size={14} aria-hidden="true" />
              <span>
                {t(
                  '一键 SSH 自动引导部署远端加密节点（免手动运维）',
                  '1-Click SSH Automated Remote Encrypted Node Provisioning',
                )}
              </span>
            </summary>

            <div
              style={{
                marginBlockStart: '0.7rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.65rem',
              }}
            >
              <span className="field__hint">
                {t(
                  '先读取远端服务器 SSH 公钥指纹进行人工首次信任核验 (TOFU)，确认后再自动部署自签名 TLS 固定证书隧道；SSH 密码/私钥仅在内存瞬时使用，部署完成后立即清零。',
                  'Verify the remote server SSH host key (TOFU) in Step 1, then auto-deploy the cert-pinned WSS daemon in Step 2. SSH credentials are wiped from memory immediately after provisioning.',
                )}
              </span>

              <div className="grid-3">
                <div className="field">
                  <label htmlFor="pf-ssh-host" className="field__label">
                    {t('VPS 公网 IP / 域名', 'VPS Public IP / Domain')}
                  </label>
                  <input
                    id="pf-ssh-host"
                    className="input input--mono"
                    placeholder="198.51.100.12"
                    value={sshHost}
                    disabled={isEditingRunning || vpsWizardBusy !== null}
                    onChange={(e) => {
                      setSshHost(e.target.value);
                      setProbedHostKey(null);
                    }}
                  />
                </div>
                <div className="field">
                  <label htmlFor="pf-ssh-port" className="field__label">
                    {t('SSH 端口 (22)', 'SSH Port (22)')}
                  </label>
                  <input
                    id="pf-ssh-port"
                    type="number"
                    min={1}
                    max={65535}
                    className="input input--mono"
                    value={sshPortInput}
                    disabled={isEditingRunning || vpsWizardBusy !== null}
                    onChange={(e) => {
                      setSshPortInput(e.target.value);
                      setProbedHostKey(null);
                    }}
                  />
                </div>
                <div className="field">
                  <label htmlFor="pf-ssh-user" className="field__label">
                    {t('SSH 用户名 (root)', 'SSH Username (root)')}
                  </label>
                  <input
                    id="pf-ssh-user"
                    className="input input--mono"
                    placeholder="root"
                    value={sshUsername}
                    disabled={isEditingRunning || vpsWizardBusy !== null}
                    onChange={(e) => setSshUsername(e.target.value)}
                  />
                </div>
              </div>

              <div className="grid-3">
                <div className="field">
                  <label htmlFor="pf-ssh-auth-mode" className="field__label">
                    {t('SSH 认证方式', 'SSH Auth Mode')}
                  </label>
                  <select
                    id="pf-ssh-auth-mode"
                    className="select"
                    value={sshAuthMode}
                    disabled={isEditingRunning || vpsWizardBusy !== null}
                    onChange={(e) => {
                      const nextMode = e.target.value === 'private-key' ? 'private-key' : 'password';
                      setSshAuthMode(nextMode);
                      setSshPassword('');
                      setSshPrivateKeyPem('');
                    }}
                  >
                    <option value="password">{t('密码', 'Password')}</option>
                    <option value="private-key">{t('私钥 PEM', 'Private Key PEM')}</option>
                  </select>
                </div>

                <div className="field">
                  {sshAuthMode === 'password' ? (
                    <>
                      <label htmlFor="pf-ssh-pw" className="field__label">
                        <KeyRound size={11} aria-hidden="true" />{' '}
                        {t('SSH 密码（部署后自动擦除）', 'SSH Password (Wiped After Deploy)')}
                      </label>
                      <input
                        id="pf-ssh-pw"
                        type="password"
                        autoComplete="off"
                        className="input input--mono"
                        placeholder={t('一次性 SSH 登录密码', 'One-time SSH password')}
                        value={sshPassword}
                        disabled={isEditingRunning || vpsWizardBusy !== null}
                        onChange={(e) => setSshPassword(e.target.value)}
                      />
                    </>
                  ) : (
                    <>
                      <label htmlFor="pf-ssh-pem" className="field__label">
                        <KeyRound size={11} aria-hidden="true" />{' '}
                        {t('SSH 私钥 PEM（部署后自动擦除）', 'SSH Private Key PEM (Wiped After Deploy)')}
                      </label>
                      <textarea
                        id="pf-ssh-pem"
                        rows={2}
                        autoComplete="off"
                        spellCheck={false}
                        className="textarea mono"
                        placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                        value={sshPrivateKeyPem}
                        disabled={isEditingRunning || vpsWizardBusy !== null}
                        onChange={(e) => setSshPrivateKeyPem(e.target.value)}
                      />
                    </>
                  )}
                </div>

                <div className="field">
                  <label htmlFor="pf-ssh-tunnel-port" className="field__label">
                    {t('隧道端口 (8443)', 'Tunnel Port (8443)')}
                  </label>
                  <input
                    id="pf-ssh-tunnel-port"
                    type="number"
                    min={1024}
                    max={65535}
                    className="input input--mono"
                    value={sshTunnelPortInput}
                    disabled={isEditingRunning || vpsWizardBusy !== null}
                    onChange={(e) => setSshTunnelPortInput(e.target.value)}
                  />
                </div>
              </div>

              {probedHostKey && isHostKeyVerifiedForCurrentInput ? (
                <div
                  role="status"
                  className="alert alert--info"
                  data-testid="remote-vps-host-key-box"
                  style={{ padding: '0.5rem 0.7rem', fontSize: '0.8rem' }}
                >
                  <ShieldCheck size={15} aria-hidden="true" />
                  <div className="cell-stack" style={{ gap: '0.18rem' }}>
                    <strong>
                      {t('请核对远端主机 SSH 指纹 (TOFU)：', 'Verify Remote SSH Host Key (TOFU):')}
                    </strong>
                    <code className="mono">
                      {probedHostKey.host}:{probedHostKey.sshPort} ·{' '}
                      {probedHostKey.hostKeyType ?? 'ssh-key'} · {probedHostKey.hostKeySha256}
                    </code>
                  </div>
                </div>
              ) : null}

              {vpsWizardFeedback ? (
                <div
                  role={vpsWizardFeedback.tone === 'err' ? 'alert' : 'status'}
                  className={
                    vpsWizardFeedback.tone === 'err' ? 'alert alert--error' : 'alert alert--ok'
                  }
                  style={{ padding: '0.45rem 0.65rem', fontSize: '0.8rem' }}
                >
                  {vpsWizardFeedback.tone === 'err' ? (
                    <AlertTriangle size={14} aria-hidden="true" />
                  ) : (
                    <CheckCircle2 size={14} aria-hidden="true" />
                  )}
                  <span>{vpsWizardFeedback.text}</span>
                </div>
              ) : null}

              <div className="toolbar-group">
                <button
                  type="button"
                  className="btn btn--sm"
                  data-testid="vps-step1-probe-btn"
                  disabled={!sshHost.trim() || vpsWizardBusy !== null || isEditingRunning}
                  onClick={() => void handleProbeVpsHostKey()}
                >
                  <ShieldCheck size={12} aria-hidden="true" />
                  {vpsWizardBusy === 'probe'
                    ? t('正在读取指纹…', 'Probing Host Key…')
                    : t('1. 获取主机指纹', '1. Probe Host Key')}
                </button>
                <button
                  type="button"
                  className="btn btn--sm btn--primary"
                  data-testid="vps-step2-provision-btn"
                  disabled={
                    !isHostKeyVerifiedForCurrentInput ||
                    vpsWizardBusy !== null ||
                    isEditingRunning
                  }
                  onClick={() => void handleProvisionRemoteVps()}
                >
                  <Server size={12} aria-hidden="true" />
                  {vpsWizardBusy === 'provision'
                    ? t('正在自动部署…', 'Provisioning…')
                    : t('2. 确认指纹并一键部署', '2. Confirm Key & Provision')}
                </button>
              </div>
            </div>
          </details>
        </div>
      ) : null}

      {/* Live Anti-Correlation Hardware Fingerprint Card */}
      <div className="card card--inset">
        <div className="card__header">
          <div>
            <h2 className="card__title">
              {t('硬件与浏览器反关联指纹预览', 'Live Fingerprint Identity')}
            </h2>
          </div>
          {!editingProfile ? (
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => void handleRandomizeFingerprint()}
            >
              <RefreshCw size={13} aria-hidden="true" />
              {t('重新随机指纹', 'Randomize')}
            </button>
          ) : (
            <span className="badge">
              {t('请在列表中通过换机/重置轮换', 'Use Quick/Full Reset in table to rotate')}
            </span>
          )}
        </div>

        {fpPreview ? (
          <div className="kv-list">
            <div className="kv-item">
              <span className="kv-item__key">{t('主机名 / SMBIOS', 'Hostname / SMBIOS')}</span>
              <span className="kv-item__val">
                {fpPreview.hostname} · {fpPreview.smbios.vendor} {fpPreview.smbios.productModel}
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">
                {t('网卡 MAC / 网关 MAC', 'NIC LAA MAC / Gateway MAC')}
              </span>
              <span className="kv-item__val">
                {fpPreview.macAddress} / {fpPreview.gatewayMacAddress}
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">{t('隔离访客账户', 'Guest Accounts (Isolated)')}</span>
              <span className="kv-item__val">
                ws:{fpPreview.guestUsers.workspaceUser} · br:{fpPreview.guestUsers.browserUser}
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-item__key">{t('USB 音频与显示器', 'USB Audio & Display')}</span>
              <span className="kv-item__val">
                {fpPreview.audioDevice.vendor} {fpPreview.audioDevice.model} ·{' '}
                {displayPreset === 'auto'
                  ? `${fpPreview.display.screenWidth}×${fpPreview.display.screenHeight} · ${resolveEffectiveScaleForDisplay(fpPreview.display)}x`
                  : `${customWidthInput || fpPreview.display.screenWidth}×${customHeightInput || fpPreview.display.screenHeight} · ${customScale}x`}
              </span>
            </div>
          </div>
        ) : null}

        <div className="grid-3">
          <div className="field" style={{ gridColumn: displayPreset === 'custom' ? 'span 1' : '1 / -1' }}>
            <label htmlFor="pf-display-preset" className="field__label">
              {t('屏幕分辨率与缩放比例', 'Screen Resolution & HiDPI Scale')}
            </label>
            <select
              id="pf-display-preset"
              className="select"
              value={displayPreset}
              disabled={isEditingRunning}
              onChange={(e) => {
                const nextKey = e.target.value;
                setDisplayPreset(nextKey);
                const opt = DISPLAY_PRESET_OPTIONS.find((item) => item.key === nextKey);
                if (opt) {
                  setCustomWidthInput(String(opt.width));
                  setCustomHeightInput(String(opt.height));
                  setCustomScale(opt.scale);
                } else if (nextKey === 'auto' && fpPreview) {
                  setCustomWidthInput(String(fpPreview.display.screenWidth));
                  setCustomHeightInput(String(fpPreview.display.screenHeight));
                  setCustomScale(resolveEffectiveScaleForDisplay(fpPreview.display));
                }
              }}
            >
              {!editingProfile ? (
                <option value="auto">
                  {fpPreview
                    ? t(
                        `跟随随机指纹预设（当前 ${fpPreview.display.screenWidth}×${fpPreview.display.screenHeight} · ${resolveEffectiveScaleForDisplay(fpPreview.display)}x）`,
                        `Auto from Fingerprint (${fpPreview.display.screenWidth}×${fpPreview.display.screenHeight} · ${resolveEffectiveScaleForDisplay(fpPreview.display)}x)`,
                      )
                    : t('跟随随机指纹预设', 'Auto from Fingerprint')}
                </option>
              ) : null}
              {DISPLAY_PRESET_OPTIONS.map((opt) => (
                <option key={opt.key} value={opt.key}>
                  {t(opt.zhLabel, opt.enLabel)}
                </option>
              ))}
              <option value="custom">
                {t('自定义宽高与缩放 (800–3840 × 600–2400)...', 'Custom Width × Height & Scale...')}
              </option>
            </select>
            <span className="field__hint">
              {t(
                '高分辨率（≥ 2560）建议使用 2x Retina 缩放，字体清晰且界面大小适中；环境停止状态下可随时修改。',
                '2x Retina scale is recommended for ≥ 2560px widths so guest UI text renders crisp and comfortable. Editable whenever profile is stopped.',
              )}
            </span>
          </div>

          {displayPreset === 'custom' ? (
            <>
              <div className="field">
                <label htmlFor="pf-custom-res" className="field__label">
                  {t('自定义像素宽高 (W × H)', 'Custom Width × Height (px)')}
                </label>
                <div className="toolbar-group" style={{ flexWrap: 'nowrap' }}>
                  <input
                    id="pf-custom-res"
                    type="number"
                    min={800}
                    max={3840}
                    step={8}
                    className="input input--mono"
                    aria-label={t('屏幕宽度', 'Screen Width')}
                    placeholder="2560"
                    value={customWidthInput}
                    disabled={isEditingRunning}
                    onChange={(e) => setCustomWidthInput(e.target.value)}
                  />
                  <span className="mono" aria-hidden="true">
                    ×
                  </span>
                  <input
                    type="number"
                    min={600}
                    max={2400}
                    step={8}
                    className="input input--mono"
                    aria-label={t('屏幕高度', 'Screen Height')}
                    placeholder="1440"
                    value={customHeightInput}
                    disabled={isEditingRunning}
                    onChange={(e) => setCustomHeightInput(e.target.value)}
                  />
                </div>
              </div>

              <div className="field">
                <label htmlFor="pf-custom-scale" className="field__label">
                  {t('界面缩放倍率', 'UI Scale Factor')}
                </label>
                <select
                  id="pf-custom-scale"
                  className="select"
                  value={String(customScale)}
                  disabled={isEditingRunning}
                  onChange={(e) => setCustomScale(e.target.value === '2' ? 2 : 1)}
                >
                  <option value="2">
                    {t('2x Retina 高清放大（推荐 ≥2K）', '2x Retina HiDPI (Recommended ≥2K)')}
                  </option>
                  <option value="1">
                    {t('1x 原始像素比例（适合 1080p）', '1x Native 1:1 (Best for 1080p)')}
                  </option>
                </select>
              </div>
            </>
          ) : null}
        </div>

        <div className="field">
          <label htmlFor="pf-os-persona" className="field__label">
            {t('系统指纹画像 (OS Persona)', 'OS Fingerprint Persona')}
          </label>
          <select
            id="pf-os-persona"
            className="select"
            value={osPersonaInput}
            disabled={isEditingRunning}
            onChange={(e) =>
              setOsPersonaInput(e.target.value as '' | 'macos' | 'windows' | 'linux')
            }
          >
            <option value="">{t('跟随宿主/默认', 'Follow Host / Default')}</option>
            <option value="macos">macOS (Apple Silicon / Desktop)</option>
            <option value="windows">Windows 11 Desktop</option>
            <option value="linux">Linux Workstation</option>
          </select>
          <span className="field__hint">
            {t(
              '统一对齐隔离浏览器 User-Agent、Client Hints (Sec-CH-UA-Platform) 与 navigator.platform 画像。',
              'Aligns User-Agent, Sec-CH-UA-Platform Client Hints, and navigator.platform across isolated browser sessions.',
            )}
          </span>
        </div>

        {!editingProfile ? (
          <div className="grid-3">
            <div className="field">
              <label htmlFor="pf-webgl" className="field__label">
                {t('WebGL 策略', 'WebGL Policy')}
              </label>
              <select
                id="pf-webgl"
                className="select"
                value={webglPolicy}
                onChange={(e) => setWebglPolicy(e.target.value as WebGLPolicy)}
              >
                <option value="native">
                  {t('原生硬件 ANGLE (native)', 'Native (Hardware ANGLE)')}
                </option>
                <option value="disabled">
                  {t('禁用 (--disable-webgl)', 'Disabled (--disable-webgl)')}
                </option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="pf-canvas" className="field__label">
                {t('Canvas 读取策略', 'Canvas Readback Policy')}
              </label>
              <select
                id="pf-canvas"
                className="select"
                value={canvasPolicy}
                onChange={(e) => setCanvasPolicy(e.target.value as CanvasPolicy)}
              >
                <option value="block-readback">
                  {t('阻断读取（防指纹追踪）', 'Block Readback (Anti-Fingerprint)')}
                </option>
                <option value="native">{t('原生 (native)', 'Native')}</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="pf-gfx" className="field__label">
                {t('图形渲染后端', 'Graphics Backend')}
              </label>
              <select
                id="pf-gfx"
                className="select"
                value={graphicsBackend}
                onChange={(e) => setGraphicsBackend(e.target.value as GraphicsBackend)}
              >
                <option value="auto">auto</option>
                <option value="angle-opengl">angle-opengl</option>
                <option value="angle-vulkan">angle-vulkan</option>
                <option value="swiftshader">swiftshader</option>
              </select>
            </div>
          </div>
        ) : null}
      </div>

      {/* Proxy Binding + Mandatory Timezone & Guest Language Lock */}
      <div className="card card--inset">
        <div className="card__header">
          <h2 className="card__title">
            {t('专属代理绑定与时区语言策略', 'Proxy Binding & Geo/Locale Policy')}
          </h2>
          <span className="badge badge--ok">
            <ShieldCheck size={12} aria-hidden="true" /> MATCH,REJECT ·{' '}
            {t('零直连', 'Zero Direct')}
          </span>
        </div>

        <div className="grid-3">
          <div className="field">
            <label htmlFor="pf-proxy-mode" className="field__label">
              {t('路由模式', 'Proxy Binding Mode')}
            </label>
            <select
              id="pf-proxy-mode"
              className="select"
              value={proxyMode}
              disabled={isEditingRunning}
              onChange={(e) => {
                const next = e.target.value as 'node' | 'chain';
                setProxyMode(next);
                setProxyTargetId(
                  next === 'node' ? (proxyNodes[0]?.id ?? '') : (proxyChains[0]?.id ?? ''),
                );
              }}
            >
              <option value="node">{t('单节点直绑', 'Single Proxy Node')}</option>
              <option value="chain">{t('多跳链式代理', 'Multi-Hop Chain')}</option>
            </select>
          </div>

          <div className="field">
            <label htmlFor="pf-proxy-target" className="field__label">
              {t('目标节点 / 代理链', 'Target Node or Chain')}
            </label>
            <select
              id="pf-proxy-target"
              className="select"
              value={proxyTargetId}
              disabled={isEditingRunning}
              onChange={(e) => {
                const nextTarget = e.target.value;
                setProxyTargetId(nextTarget);
                setStandbyNodeIds((prev) => prev.filter((id) => id !== nextTarget));
              }}
            >
              <option value="">
                {t('-- 未绑定（启动预检拦截） --', '-- Unbound (Blocked at Preflight) --')}
              </option>
              {proxyMode === 'node'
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

          <div className="field">
            <label htmlFor="pf-cc-guard" className="field__label">
              {t('期望出口国家守卫', 'Expected Country Guard')}
            </label>
            <input
              id="pf-cc-guard"
              className="input input--mono"
              maxLength={2}
              placeholder={t('可选 2 位国家码，如 US', 'Optional ISO-2, e.g. US')}
              value={expectedCountryCode}
              disabled={isEditingRunning}
              onChange={(e) => setExpectedCountryCode(e.target.value.toUpperCase())}
            />
          </div>
        </div>

        <div className="field">
          <label htmlFor="pf-egress-lock" className="field__label">
            <Lock size={11} aria-hidden="true" />{' '}
            {t('出口漂移锁策略 (Egress Lock)', 'Egress Drift Lock Policy')}
          </label>
          <select
            id="pf-egress-lock"
            className="select"
            value={egressLockMode}
            disabled={isEditingRunning}
            onChange={(e) => setEgressLockMode(e.target.value as EgressLockMode)}
          >
            <option value="strict-asn-tz">
              {t(
                '默认：锁国家/时区与运营商 ASN',
                'Default: Lock Country/Timezone & ISP ASN (strict-asn-tz)',
              )}
            </option>
            <option value="strict-ip">
              {t(
                '严格：锁死单一出口 IP，适合静态独享住宅',
                'Strict: Lock Single Exit IP for Static Dedicated Residential (strict-ip)',
              )}
            </option>
            <option value="country-tz">
              {t(
                '宽松：仅锁国家与时区，允许同地区住宅轮换',
                'Relaxed: Lock Country & Timezone Only for Same-Region Rotation (country-tz)',
              )}
            </option>
          </select>
        </div>

        {proxyMode === 'node' && proxyTargetId ? (
          <div
            className="card"
            data-testid="same-tz-failover-section"
            style={{ padding: '0.65rem 0.8rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}
          >
            {(() => {
              const primaryNode = proxyNodes.find((n) => n.id === proxyTargetId) ?? null;
              const primaryCc =
                (primaryNode?.verifiedCountryCode ??
                  (editingProfile?.proxy.targetId === proxyTargetId
                    ? editingProfile?.geo.resolvedCountryCode
                    : null) ??
                  expectedCountryCode.trim().toUpperCase()) ||
                null;
              const primaryTz =
                primaryNode?.verifiedTimezone ??
                (editingProfile?.proxy.targetId === proxyTargetId
                  ? editingProfile?.geo.resolvedTimezone
                  : null) ??
                null;
              const validNodeIdSet = new Set(proxyNodes.map((n) => n.id));
              const activeStandbyIds = standbyNodeIds.filter(
                (id) => id !== proxyTargetId && validNodeIdSet.has(id),
              );
              const candidateStandbys = proxyNodes.filter((n) => n.id !== proxyTargetId);

              return (
                <>
                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '0.45rem',
                    }}
                  >
                    <label
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.45rem',
                        cursor: isEditingRunning ? 'not-allowed' : 'pointer',
                        fontWeight: 600,
                        fontSize: '0.83rem',
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={enableSameTzFailover}
                        disabled={isEditingRunning}
                        onChange={(e) => setEnableSameTzFailover(e.target.checked)}
                      />
                      <span>
                        {t(
                          '同国家/同时区备用节点自动容灾',
                          'Same-Country / Same-Timezone Standby Failover',
                        )}
                      </span>
                    </label>
                    <span className="badge badge--cyan mono">
                      {t(
                        `已选 ${activeStandbyIds.length} / 4 个备用节点`,
                        `${activeStandbyIds.length} / 4 Standby Selected`,
                      )}
                    </span>
                  </div>

                  <span className="field__hint">
                    {t(
                      'Fail-Closed 同时区铁律：仅当主节点故障且备用节点实测出口国家码与 IANA 时区与主节点 100% 一致时才自动切换；一旦检测到跨时区或跨国漂移将立即熔断阻断，绝不发生静默时区跳变。',
                      'Fail-Closed Same-TZ Invariant: Fails over only if primary is unreachable AND standby verifies to the exact same Country & IANA Timezone; any geo/TZ mismatch fails closed.',
                    )}
                  </span>

                  {enableSameTzFailover ? (
                    candidateStandbys.length === 0 ? (
                      <span className="field__hint">
                        {t(
                          '代理池中暂无其他可选备用节点，请先在「代理池」导入同地区备用节点。',
                          'No additional proxy nodes available in pool to select as standby.',
                        )}
                      </span>
                    ) : (
                      <div
                        style={{
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '0.35rem',
                          maxBlockSize: '180px',
                          overflowY: 'auto',
                        }}
                      >
                        {candidateStandbys.map((cand) => {
                          const checked = activeStandbyIds.includes(cand.id);
                          const limitReached = !checked && activeStandbyIds.length >= 4;
                          const candCc = cand.verifiedCountryCode ?? null;
                          const candTz = cand.verifiedTimezone ?? null;
                          const bothVerified = Boolean(primaryCc && primaryTz && candCc && candTz);
                          const isCompatible = Boolean(
                            bothVerified &&
                              candCc!.toUpperCase() === primaryCc!.toUpperCase() &&
                              candTz === primaryTz,
                          );
                          const hasCountryMismatch = Boolean(
                            primaryCc &&
                              candCc &&
                              candCc.toUpperCase() !== primaryCc.toUpperCase(),
                          );
                          const hasTzMismatch = Boolean(
                            primaryTz && candTz && candTz !== primaryTz,
                          );

                          return (
                            <label
                              key={cand.id}
                              className="check-row"
                              style={{
                                padding: '0.38rem 0.55rem',
                                cursor:
                                  isEditingRunning || limitReached ? 'not-allowed' : 'pointer',
                                opacity: limitReached ? 0.6 : 1,
                              }}
                            >
                              <div className="badge-row" style={{ minInlineSize: 0 }}>
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  disabled={isEditingRunning || limitReached}
                                  onChange={() => {
                                    setStandbyNodeIds((prev) => {
                                      const cleaned = prev.filter(
                                        (id) => id !== proxyTargetId && validNodeIdSet.has(id),
                                      );
                                      if (cleaned.includes(cand.id)) {
                                        return cleaned.filter((id) => id !== cand.id);
                                      }
                                      if (cleaned.length >= 4) {
                                        return cleaned;
                                      }
                                      return [...cleaned, cand.id];
                                    });
                                  }}
                                />
                                <span className="mono" style={{ fontSize: '0.79rem' }}>
                                  [{cand.protocol.toUpperCase()}] {cand.name}
                                </span>
                              </div>

                              {isCompatible ? (
                                <span className="badge badge--ok mono">
                                  {t(
                                    `✓ 同国家/同时区 (${candCc} · ${candTz})`,
                                    `✓ Same Geo/TZ (${candCc} · ${candTz})`,
                                  )}
                                </span>
                              ) : hasCountryMismatch || hasTzMismatch ? (
                                <span className="badge badge--warn mono">
                                  {t(
                                    `⚠ 不一致 (${candCc ?? '?'} · ${candTz ?? '?'}) · 切换将拦截`,
                                    `⚠ Mismatch (${candCc ?? '?'} · ${candTz ?? '?'}) · Blocked`,
                                  )}
                                </span>
                              ) : candCc || candTz ? (
                                <span className="badge badge--cyan mono">
                                  {candCc ?? '--'}
                                  {candTz ? ` · ${candTz}` : ''}
                                </span>
                              ) : (
                                <span className="badge">
                                  {t('待实测核验国家/时区', 'Geo/TZ Unverified')}
                                </span>
                              )}
                            </label>
                          );
                        })}
                      </div>
                    )
                  ) : null}
                </>
              );
            })()}
          </div>
        ) : null}

        {/* Compact Domain Exit Overrides (collapsed until added) */}
        <div className="domain-overrides-box" data-testid="domain-exit-overrides-section">
          <div className="domain-overrides-box__header">
            <div className="badge-row">
              <span className="field__label" style={{ margin: 0 }}>
                {t('域名分流出口', 'Domain Exit Overrides')}
              </span>
              {domainOverrides.length > 0 ? (
                <span className="badge badge--cyan mono">{domainOverrides.length}/8</span>
              ) : null}
            </div>
            <div className="toolbar-group">
              <button
                type="button"
                className="btn btn--sm"
                data-testid="add-stripe-override-btn"
                disabled={
                  isEditingRunning ||
                  hasStripeOverridePreset ||
                  domainOverrides.length >= 8 ||
                  !hasAnyOverrideTarget
                }
                onClick={handleAddStripeOverride}
              >
                <Plus size={12} aria-hidden="true" />
                {t('Stripe 支付专用出口', 'Stripe Checkout Exit')}
              </button>
              <button
                type="button"
                className="btn btn--sm"
                data-testid="add-custom-override-btn"
                disabled={
                  isEditingRunning || domainOverrides.length >= 8 || !hasAnyOverrideTarget
                }
                onClick={handleAddCustomOverride}
              >
                <Plus size={12} aria-hidden="true" />
                {t('自定义规则', 'Custom Rule')}
              </button>
            </div>
          </div>

          {domainOverrides.length > 0 ? (
            <div className="domain-overrides-list">
              {domainOverrides.map((rule, idx) => {
                const targetExists = Boolean(
                  rule.targetId &&
                    (rule.targetMode === 'node'
                      ? proxyNodes.some((n) => n.id === rule.targetId)
                      : proxyChains.some((c) => c.id === rule.targetId)),
                );
                return (
                  <div
                    key={rule.id}
                    className="domain-override-row"
                    data-testid={`domain-override-row-${rule.id}`}
                  >
                    <input
                      type="checkbox"
                      className="deck-checkbox"
                      checked={rule.enabled}
                      disabled={isEditingRunning}
                      aria-label={t(`启用规则 ${rule.label}`, `Enable rule ${rule.label}`)}
                      onChange={(e) =>
                        handleUpdateDomainOverride(idx, { enabled: e.target.checked })
                      }
                    />
                    <input
                      type="text"
                      className="input input--compact domain-override-row__label"
                      aria-label={t('分流规则名称', 'Override rule label')}
                      placeholder={t('规则名称', 'Rule label')}
                      value={rule.label}
                      disabled={isEditingRunning}
                      onChange={(e) =>
                        handleUpdateDomainOverride(idx, { label: e.target.value })
                      }
                    />
                    <input
                      type="text"
                      className="input input--compact input--mono domain-override-row__domains"
                      data-testid={`domain-override-domains-${rule.id}`}
                      aria-label={t('域名后缀列表', 'Domain suffixes')}
                      placeholder="stripe.com, stripe.network, stripecdn.com"
                      value={rule.domainsInput}
                      disabled={isEditingRunning}
                      onChange={(e) =>
                        handleUpdateDomainOverride(idx, { domainsInput: e.target.value })
                      }
                    />
                    <select
                      className="select select--compact domain-override-row__target"
                      data-testid={`domain-override-target-${rule.id}`}
                      aria-label={t('目标分流出口', 'Override target exit')}
                      value={targetExists ? `${rule.targetMode}:${rule.targetId}` : ''}
                      disabled={isEditingRunning}
                      onChange={(e) => {
                        const val = e.target.value;
                        const sepIdx = val.indexOf(':');
                        if (sepIdx === -1) return;
                        const mode = val.slice(0, sepIdx) === 'chain' ? 'chain' : 'node';
                        const targetId = val.slice(sepIdx + 1);
                        handleUpdateDomainOverride(idx, { targetMode: mode, targetId });
                      }}
                    >
                      {!targetExists ? (
                        <option value="" disabled>
                          {rule.targetId
                            ? t('目标已删除 — 请重新绑定出口', 'Target removed — select a new exit')
                            : t('请选择目标分流出口…', 'Select target exit…')}
                        </option>
                      ) : null}
                      {proxyNodes.length > 0 ? (
                        <optgroup label={t('代理节点', 'Proxy Nodes')}>
                          {proxyNodes.map((n) => (
                            <option key={n.id} value={`node:${n.id}`}>
                              [{n.protocol.toUpperCase()}] {n.name}
                            </option>
                          ))}
                        </optgroup>
                      ) : null}
                      {proxyChains.length > 0 ? (
                        <optgroup label={t('多跳代理链', 'Proxy Chains')}>
                          {proxyChains.map((c) => (
                            <option key={c.id} value={`chain:${c.id}`}>
                              [CHAIN] {c.name}
                            </option>
                          ))}
                        </optgroup>
                      ) : null}
                    </select>
                    <button
                      type="button"
                      className="domain-override-row__remove"
                      data-testid={`domain-override-remove-${rule.id}`}
                      disabled={isEditingRunning}
                      aria-label={t(`移除规则 ${rule.label}`, `Remove rule ${rule.label}`)}
                      onClick={() => handleRemoveDomainOverride(idx)}
                    >
                      <X size={13} aria-hidden="true" />
                    </button>
                  </div>
                );
              })}
            </div>
          ) : null}
        </div>

        <div className="grid-2">
          <div className="kv-item">
            <span className="kv-item__key">
              <Lock size={11} aria-hidden="true" /> {t('时区策略', 'Timezone Policy')}
            </span>
            <span className="kv-item__val">
              {isEn ? (
                'Timezone: Auto-aligned from Proxy Exit IP (Mandatory)'
              ) : (
                <>
                  按代理出口 IP 自动对齐（强制）
                  <span className="sr-only">
                    {' '}
                    Timezone: Auto-aligned from Proxy Exit IP (Mandatory)
                  </span>
                </>
              )}
            </span>
          </div>
          <div className="field">
            <label htmlFor="pf-locale-mode" className="field__label">
              <Lock size={11} aria-hidden="true" />{' '}
              {isEn ? (
                'Guest Language'
              ) : (
                <>
                  语言策略<span className="sr-only"> 英文语言策略</span>
                </>
              )}
            </label>
            <select
              id="pf-locale-mode"
              className="select"
              value={localeMode}
              disabled={isEditingRunning}
              onChange={(e) => setLocaleMode(e.target.value as LocaleMode)}
            >
              <option value="en_US">
                {t('英文 · 推荐默认 (en_US.UTF-8)', 'English · Default (en_US.UTF-8)')}
              </option>
              <option value="auto-english-by-country">
                {t(
                  '按出口国家英文 (en_GB / en_CA / en_AU)',
                  'Country-Matched English (en_GB / en_CA / en_AU)',
                )}
              </option>
              <option value="zh_CN">
                {t('简体中文 (zh_CN.UTF-8)', 'Simplified Chinese (zh_CN.UTF-8)')}
              </option>
            </select>
            {localeMode === 'zh_CN' ? (
              <span className="field__hint field__hint--warn" data-testid="profile-locale-zh-hint">
                {t(
                  '已手动启用简体中文（zh_CN.UTF-8，绝不继承宿主机变量）；如使用海外节点且注重防关联，建议保持默认英文。',
                  'Simplified Chinese (zh_CN.UTF-8) explicitly enabled (zero host env inheritance). For overseas proxies, default en_US is recommended to minimize locale mismatch.',
                )}
              </span>
            ) : localeMode === 'en_US' ? (
              <span className="field__hint">
                {isEn ? (
                  'Locale: en_US.UTF-8 (Locked · Zero zh_CN Leak)'
                ) : (
                  <>
                    默认锁定 en_US.UTF-8，绝不继承宿主机变量
                    <span className="sr-only">
                      {' '}
                      Locale: en_US.UTF-8 (Locked · Zero zh_CN Leak)
                    </span>
                  </>
                )}
              </span>
            ) : (
              <span className="field__hint">
                {t(
                  '按出口国家自动匹配英文区域（en_GB / en_CA / en_AU），绝不继承宿主机变量。',
                  'Auto-matches English locale to exit country (en_GB / en_CA / en_AU) with zero host env inheritance.',
                )}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Authorized Project Mounts Editor */}
      <div className="card card--inset">
        <div className="card__header">
          <div>
            <h2 className="card__title">
              {t('项目目录白名单挂载', 'Authorized Project Mounts')}
            </h2>
            <span className="field__hint">
              {t(
                '仅挂载至容器内 /workspace/projects/<alias>；严禁挂载 /、$HOME、~/.ssh、~/.claude 等宿主机敏感目录',
                'Mounted strictly at /workspace/projects/<alias>; root /, $HOME, ~/.ssh, and ~/.claude are forbidden.',
              )}
            </span>
          </div>
          <span className="badge">
            {t(`${mounts.length} / 16 已挂载`, `${mounts.length} / 16 Mounted`)}
          </span>
        </div>

        {mountError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{mountError}</span>
          </div>
        ) : null}

        <div className="grid-3">
          <div className="field">
            <label htmlFor="pf-mount-path" className="field__label">
              {t('宿主机项目路径', 'Host Project Folder')}
            </label>
            <div className="toolbar-group" style={{ flexWrap: 'nowrap' }}>
              <input
                id="pf-mount-path"
                className="input input--mono"
                placeholder="/Users/dev/work/my-app"
                value={mountHostPath}
                disabled={isEditingRunning}
                onChange={(e) => handleMountPathChange(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                disabled={isEditingRunning}
                onClick={() => void handlePickFolder()}
                aria-label="Browse host project folder"
              >
                <FolderOpen size={14} aria-hidden="true" />
                {t('浏览', 'Browse')}
              </button>
            </div>
          </div>

          <div className="field">
            <label htmlFor="pf-mount-alias" className="field__label">
              {t('容器内别名', 'Guest Alias')}
            </label>
            <input
              id="pf-mount-alias"
              className="input input--mono"
              placeholder="my-app"
              value={mountAlias}
              disabled={isEditingRunning}
              onChange={(e) => {
                const nextAlias = e.target.value;
                mountAliasManuallyEditedRef.current = nextAlias !== '';
                setMountAlias(nextAlias);
                if (mountHostPath.trim()) {
                  const aliasForPreview =
                    nextAlias.trim() || inferGuestAliasFromPath(mountHostPath);
                  setMountError(
                    validateMountPathClientPreview(mountHostPath, aliasForPreview, mounts),
                  );
                }
              }}
            />
          </div>

          <div className="field">
            <span className="field__label">{t('挂载权限', 'Access Mode')}</span>
            <div className="toolbar-group">
              <label className="badge" style={{ cursor: 'pointer', padding: '0.35rem 0.6rem' }}>
                <input
                  type="checkbox"
                  checked={mountReadOnly}
                  disabled={isEditingRunning}
                  onChange={(e) => setMountReadOnly(e.target.checked)}
                />
                {t('只读', 'Read-Only')}
              </label>
              <button
                type="button"
                className="btn"
                disabled={isEditingRunning}
                onClick={handleAddMount}
              >
                <Plus size={14} aria-hidden="true" />
                {t('添加挂载', 'Add Mount')}
                {!isEn ? <span className="sr-only"> (Add Mount)</span> : null}
              </button>
            </div>
          </div>
        </div>

        {mounts.length > 0 ? (
          <div className="cell-stack">
            {mounts.map((m, idx) => (
              <div key={m.id ?? `${m.guestAlias}-${idx}`} className="check-row">
                <div className="cell-stack">
                  <div className="badge-row">
                    <span className="badge badge--cyan">
                      /workspace/projects/{m.guestAlias}
                    </span>
                    <span className={m.readOnly ? 'badge badge--warn' : 'badge badge--ok'}>
                      {m.readOnly
                        ? t('只读 (RO)', 'Read-Only')
                        : t('读写 (RW)', 'Read-Write')}
                    </span>
                  </div>
                  <span className="mono field__hint">{m.hostPath}</span>
                </div>
                <button
                  type="button"
                  className="btn btn--sm btn--danger"
                  disabled={isEditingRunning}
                  aria-label={`Remove mount ${m.guestAlias}`}
                  onClick={() => handleRemoveMount(idx)}
                >
                  <Trash2 size={13} aria-hidden="true" />
                  {t('移除', 'Remove')}
                </button>
              </div>
            ))}
          </div>
        ) : (
          <p className="field__hint" style={{ margin: 0 }}>
            {t(
              '当前为 0 挂载模式（完全文件隔离，宿主机文件系统零暴露）。',
              'Zero-mount mode active (complete filesystem isolation; zero host paths exposed).',
            )}
          </p>
        )}
      </div>
    </ModalDialog>
  );
}
