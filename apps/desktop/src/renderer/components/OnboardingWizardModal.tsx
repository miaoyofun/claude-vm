import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type MouseEvent,
} from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  Languages,
  Loader2,
  Play,
  RefreshCw,
  Rocket,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  parseAutoProxyInput,
  type BaseVmStatus,
  type ClaudeDeckBridgeApi,
  type CustomTranslationChannel,
  type EgressCheckResult,
  type HostRuntimeCapabilities,
  type IsolatedWindowTarget,
  type LimaInstallInfo,
  type LocalProxyClientDiscovery,
  type MihomoInstallInfo,
  type Profile,
  type ProxiesStateSnapshot,
  type RuntimeMode,
  type TranslationStateSnapshot,
  type UpdateTranslationSettingsInput,
} from '@claudedeck/shared';
import {
  ClipboardUnavailableError,
  copyConsoleTextToClipboard,
} from '../bridge/clipboard.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { ModalDialog } from './ModalDialog.js';

export interface OnboardingWizardModalProps {
  open: boolean;
  api: ClaudeDeckBridgeApi;
  profiles: readonly Profile[];
  proxiesState: ProxiesStateSnapshot;
  onClose: () => void;
  onDismissForLater?: () => void;
  onProxiesUpdated: (next: ProxiesStateSnapshot) => void;
  onProfileCreated: (profile: Profile) => void;
  onRefreshState: () => Promise<void> | void;
  onLaunchProfile: (profileId: string) => void;
  onOpenIsolatedWindow: (profileId: string, target: IsolatedWindowTarget) => void;
}

type OnboardingStepIndex = 0 | 1 | 2 | 3;
type OnboardingTranslationChannel = 'google-free' | 'deepseek' | 'openai';
type OnboardingUsageModeChoice = 'vm-desktop' | 'isolated-web';

function formatBridgeErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const stripped = raw
    .replace(/^Error invoking remote method '[^']+':\s*/i, '')
    .replace(/^(?:Error:\s*)+/i, '')
    .replace(/\s*\r?\n\s*/g, ' ')
    .trim();
  const normalized = stripped || raw.trim() || 'Unknown error';
  return normalized.length > 360 ? `${normalized.slice(0, 357)}...` : normalized;
}

export function redactDisplayHomePath(rawPath: string): string {
  return rawPath
    .trim()
    .replace(/^\/Users\/[^/]+(?=\/|$)/i, '~')
    .replace(/^\/home\/[^/]+(?=\/|$)/i, '~')
    .replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/i, '~');
}

function normalizeVersionLabel(
  rawVersion: string | null | undefined,
  fallback = '2.3.0',
): string {
  const stripped = (rawVersion ?? '').trim().replace(/^v/i, '').trim();
  return stripped || fallback;
}

function mapEngineToOnboardingChannel(engine: string | undefined): OnboardingTranslationChannel {
  if (!engine) return 'google-free';
  const normalized = engine.trim().toLowerCase();
  if (normalized === 'deepseek') return 'deepseek';
  if (normalized === 'openai' || normalized === 'channel:openai' || normalized === 'custom:openai') {
    return 'openai';
  }
  return 'google-free';
}

function extractHasOpenAiApiKey(snap: TranslationStateSnapshot | null): boolean {
  if (!snap) return false;
  return snap.settings.customChannels.some(
    (ch) => ch.id.trim().toLowerCase() === 'openai' && ch.hasApiKey,
  );
}

function isImeComposingKeyEvent(e: KeyboardEvent<HTMLElement>): boolean {
  return Boolean(e.nativeEvent.isComposing || e.keyCode === 229);
}

export function OnboardingWizardModal({
  open,
  api,
  profiles,
  proxiesState,
  onClose,
  onDismissForLater,
  onProxiesUpdated,
  onProfileCreated,
  onRefreshState,
  onLaunchProfile,
  onOpenIsolatedWindow,
}: OnboardingWizardModalProps) {
  const { t } = useUiLanguage();

  // Unique IDs for strict WCAG label-control association
  const proxySourceNameId = useId();
  const proxyContentInputId = useId();
  const proxyContentHintId = useId();
  const txEnabledId = useId();
  const txAutoInputId = useId();
  const txAutoOutputId = useId();
  const txChannelId = useId();
  const txApiKeyId = useId();
  const txApiKeyHintId = useId();
  const profileNameId = useId();
  const modeVmRadioId = useId();
  const modeWebRadioId = useId();
  const proxySelectId = useId();

  // Stepper, lifecycle & synchronous re-entrancy refs
  const [activeStep, setActiveStep] = useState<OnboardingStepIndex>(0);
  const stepHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const pendingStepFocusRef = useRef(false);
  const loadSeqRef = useRef(0);
  const openSessionRef = useRef(0);
  const isMountedRef = useRef(true);
  const isOpenRef = useRef(open);
  isOpenRef.current = open;
  const busyActionRef = useRef<string | null>(null);
  const checkingRuntimeRef = useRef(false);
  const copyingBrewRef = useRef(false);

  const isCurrentSession = useCallback(
    (session: number) =>
      isMountedRef.current && isOpenRef.current && session === openSessionRef.current,
    [],
  );

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      busyActionRef.current = null;
    };
  }, []);

  // Step 1: Host Runtime & Lima / Base VM state
  const [hostCaps, setHostCaps] = useState<HostRuntimeCapabilities | null>(null);
  const [limaInfo, setLimaInfo] = useState<LimaInstallInfo | null>(null);
  const [checkingRuntime, setCheckingRuntime] = useState(false);
  const [installingLima, setInstallingLima] = useState(false);
  const [preparingVm, setPreparingVm] = useState(false);
  const [copiedBrewCmd, setCopiedBrewCmd] = useState(false);
  const [step1Feedback, setStep1Feedback] = useState<{
    tone: 'ok' | 'warn' | 'error';
    message: string;
  } | null>(null);

  // Step 2: Mihomo & Proxy Import state
  const [mihomoInfo, setMihomoInfo] = useState<MihomoInstallInfo | null>(null);
  const [installingMihomo, setInstallingMihomo] = useState(false);
  const [discoveringClients, setDiscoveringClients] = useState(false);
  const [discoveredClients, setDiscoveredClients] = useState<LocalProxyClientDiscovery[] | null>(
    null,
  );
  const [importingClientId, setImportingClientId] = useState<string | null>(null);
  const [proxySourceName, setProxySourceName] = useState(() =>
    t('新手引导导入', 'Onboarding Import'),
  );
  const [proxyContentInput, setProxyContentInput] = useState('');
  const [importingProxyContent, setImportingProxyContent] = useState(false);
  const [step2Feedback, setStep2Feedback] = useState<{
    tone: 'ok' | 'warn' | 'error';
    message: string;
  } | null>(null);

  // Step 3: Bidirectional Translation state
  const [translationState, setTranslationState] = useState<TranslationStateSnapshot | null>(null);
  const [hasDeepseekApiKey, setHasDeepseekApiKey] = useState(false);
  const [hasOpenAiApiKey, setHasOpenAiApiKey] = useState(false);
  const [txEnabled, setTxEnabled] = useState(true);
  const [txAutoInput, setTxAutoInput] = useState(true);
  const [txAutoOutput, setTxAutoOutput] = useState(true);
  const [txChannel, setTxChannel] = useState<OnboardingTranslationChannel>('google-free');
  const [txApiKey, setTxApiKey] = useState('');
  const [showTxApiKey, setShowTxApiKey] = useState(false);
  const [txDirty, setTxDirty] = useState(false);
  const [txSavedInWizard, setTxSavedInWizard] = useState(false);
  const [savingTx, setSavingTx] = useState(false);
  const [step3Feedback, setStep3Feedback] = useState<{
    tone: 'ok' | 'error';
    message: string;
  } | null>(null);
  const txDirtyRef = useRef(false);
  txDirtyRef.current = txDirty;

  // Step 4: First Isolated Profile state
  const [profileName, setProfileName] = useState(() =>
    t('Claude 主力环境', 'Claude Workspace'),
  );
  const [modeChoice, setModeChoice] = useState<OnboardingUsageModeChoice>('vm-desktop');
  const [modeTouched, setModeTouched] = useState(false);
  const [selectedProxyId, setSelectedProxyId] = useState<string>(
    () => proxiesState.nodes[0]?.id ?? '',
  );
  const [creatingProfile, setCreatingProfile] = useState(false);
  const [createdProfile, setCreatedProfile] = useState<Profile | null>(null);
  const [createdModeChoice, setCreatedModeChoice] =
    useState<OnboardingUsageModeChoice>('vm-desktop');
  const [verifiedEgress, setVerifiedEgress] = useState<EgressCheckResult | null>(null);
  const [step4Error, setStep4Error] = useState<string | null>(null);

  const isLimaReady = Boolean(limaInfo?.installed || hostCaps?.hasLimactl);
  const resolvedLimactlPath = limaInfo?.binaryPath ?? hostCaps?.limactlPath ?? null;
  const effectiveBaseVmStatus: BaseVmStatus =
    limaInfo?.baseVmStatus && limaInfo.baseVmStatus !== 'unavailable'
      ? limaInfo.baseVmStatus
      : 'not-created';
  const isMihomoReady = Boolean(
    proxiesState.mihomoBinaryPath || mihomoInfo?.installed || hostCaps?.hasMihomo,
  );
  const resolvedMihomoPath =
    proxiesState.mihomoBinaryPath ?? mihomoInfo?.binaryPath ?? hostCaps?.mihomoPath ?? null;

  const isBusy =
    installingLima ||
    preparingVm ||
    installingMihomo ||
    discoveringClients ||
    importingClientId !== null ||
    importingProxyContent ||
    savingTx ||
    creatingProfile;

  const isStep4Locked = creatingProfile || Boolean(verifiedEgress?.ok);

  // Keep Step 4 selectedProxyId auto-aligned with available proxy nodes
  useEffect(() => {
    if (proxiesState.nodes.length === 0) {
      if (selectedProxyId !== '') {
        setSelectedProxyId('');
      }
      return;
    }
    const stillExists = proxiesState.nodes.some((n) => n.id === selectedProxyId);
    if (!selectedProxyId || !stillExists) {
      setSelectedProxyId(proxiesState.nodes[0]!.id);
    }
  }, [proxiesState.nodes, selectedProxyId]);

  // Move focus to step heading when navigating between steps
  useEffect(() => {
    if (!open || !pendingStepFocusRef.current) return;
    pendingStepFocusRef.current = false;
    stepHeadingRef.current?.focus();
  }, [activeStep, open]);

  const applyStepTransition = useCallback((nextStep: OnboardingStepIndex) => {
    pendingStepFocusRef.current = true;
    setActiveStep(nextStep);
  }, []);

  const refreshRuntimeStatus = useCallback(
    async (announceSuccess = false) => {
      if (announceSuccess && (checkingRuntimeRef.current || busyActionRef.current !== null)) {
        return;
      }
      const reqId = ++loadSeqRef.current;
      const session = openSessionRef.current;
      checkingRuntimeRef.current = true;
      setCheckingRuntime(true);
      if (announceSuccess) {
        setStep1Feedback(null);
      }
      try {
        const capsPromise =
          typeof api.getHostRuntimeCapabilities === 'function'
            ? api.getHostRuntimeCapabilities().then((caps) => {
                if (caps && isCurrentSession(session) && reqId === loadSeqRef.current) {
                  setHostCaps(caps);
                  if (caps.platform === 'win32' && !modeTouched) {
                    setModeChoice('isolated-web');
                  }
                }
                return caps;
              })
            : Promise.resolve(null);
        const limaPromise =
          typeof api.getLimaInstallInfo === 'function'
            ? api.getLimaInstallInfo()
            : Promise.resolve(null);

        const [, lima] = await Promise.all([capsPromise, limaPromise]);
        if (!isCurrentSession(session) || reqId !== loadSeqRef.current) return;
        if (lima) {
          setLimaInfo(lima);
        }
        if (announceSuccess) {
          setStep1Feedback({
            tone: 'ok',
            message: t('运行环境检测状态已刷新。', 'Runtime environment status refreshed.'),
          });
        }
      } catch (err) {
        if (isCurrentSession(session) && reqId === loadSeqRef.current && announceSuccess) {
          setStep1Feedback({
            tone: 'error',
            message: formatBridgeErrorMessage(err),
          });
        }
      } finally {
        if (reqId === loadSeqRef.current) {
          checkingRuntimeRef.current = false;
          if (isMountedRef.current) {
            setCheckingRuntime(false);
          }
        }
      }
    },
    [api, isCurrentSession, modeTouched, t],
  );

  // Preload runtime, Lima, Mihomo, and Translation state whenever modal opens
  useEffect(() => {
    openSessionRef.current += 1;
    const session = openSessionRef.current;
    if (!open) {
      loadSeqRef.current += 1;
      checkingRuntimeRef.current = false;
      busyActionRef.current = null;
      return;
    }

    let active = true;
    void refreshRuntimeStatus(false);

    if (typeof api.getMihomoInstallInfo === 'function') {
      void api
        .getMihomoInstallInfo()
        .then((info) => {
          if (active && isCurrentSession(session)) {
            setMihomoInfo(info);
          }
        })
        .catch(() => {
          // Non-fatal
        });
    }

    if (typeof api.getTranslationState === 'function') {
      void api
        .getTranslationState()
        .then((snap) => {
          if (!active || !isCurrentSession(session)) return;
          setTranslationState(snap);
          setHasDeepseekApiKey(Boolean(snap.secretPresence.hasDeepseekApiKey));
          setHasOpenAiApiKey(extractHasOpenAiApiKey(snap));
          if (!txDirtyRef.current) {
            setTxEnabled(snap.settings.enabled);
            setTxAutoInput(snap.settings.inputEnabled);
            setTxAutoOutput(snap.settings.outputEnabled);
            setTxChannel(mapEngineToOnboardingChannel(snap.settings.engine));
          }
        })
        .catch(() => {
          // Non-fatal
        });
    }

    return () => {
      active = false;
    };
  }, [api, isCurrentSession, open, refreshRuntimeStatus]);

  // Step 1 handlers
  const handleInstallLima = async () => {
    if (
      busyActionRef.current !== null ||
      installingLima ||
      typeof api.installLimaRuntime !== 'function'
    ) {
      return;
    }
    const session = openSessionRef.current;
    busyActionRef.current = 'install-lima';
    setInstallingLima(true);
    setStep1Feedback(null);
    try {
      const result = await api.installLimaRuntime({ usePinnedOfficialRelease: true });
      const [caps, lima] = await Promise.all([
        typeof api.getHostRuntimeCapabilities === 'function'
          ? api.getHostRuntimeCapabilities()
          : Promise.resolve(null),
        typeof api.getLimaInstallInfo === 'function'
          ? api.getLimaInstallInfo()
          : Promise.resolve(null),
      ]);
      if (!isCurrentSession(session)) return;
      if (caps) setHostCaps(caps);
      if (lima) setLimaInfo(lima);
      const cleanVersion = normalizeVersionLabel(result.version);
      const cleanPath = redactDisplayHomePath(result.binaryPath);
      setStep1Feedback({
        tone: 'ok',
        message: t(
          `Lima 引擎 (v${cleanVersion}) 已通过 SHA-256 校验并安装至 ${cleanPath}。`,
          `Lima engine (v${cleanVersion}) verified via SHA-256 and installed to ${cleanPath}.`,
        ),
      });
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep1Feedback({
          tone: 'error',
          message: formatBridgeErrorMessage(err),
        });
      }
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setInstallingLima(false);
      }
    }
  };

  const handleCopyBrewLima = async () => {
    if (copyingBrewRef.current || busyActionRef.current !== null) return;
    const cmd = limaInfo?.brewCommand ?? 'brew install lima';
    const session = openSessionRef.current;
    copyingBrewRef.current = true;
    setStep1Feedback(null);
    try {
      await copyConsoleTextToClipboard(cmd);
      if (isCurrentSession(session)) {
        setCopiedBrewCmd(true);
      }
    } catch (err) {
      if (isCurrentSession(session)) {
        setCopiedBrewCmd(false);
        setStep1Feedback({
          tone: 'warn',
          message:
            err instanceof ClipboardUnavailableError
              ? t(
                  `剪贴板不可用，请手动执行：${cmd}`,
                  `Clipboard unavailable; run manually: ${cmd}`,
                )
              : formatBridgeErrorMessage(err),
        });
      }
    } finally {
      copyingBrewRef.current = false;
    }
  };

  const handlePrepareBaseVm = async () => {
    if (
      busyActionRef.current !== null ||
      preparingVm ||
      typeof api.prepareLimaBaseVm !== 'function'
    ) {
      return;
    }
    const session = openSessionRef.current;
    busyActionRef.current = 'prepare-vm';
    setPreparingVm(true);
    setStep1Feedback(null);
    try {
      const result = await api.prepareLimaBaseVm({ installGuestPackages: true });
      const [caps, lima] = await Promise.all([
        typeof api.getHostRuntimeCapabilities === 'function'
          ? api.getHostRuntimeCapabilities()
          : Promise.resolve(null),
        typeof api.getLimaInstallInfo === 'function'
          ? api.getLimaInstallInfo()
          : Promise.resolve(null),
      ]);
      if (!isCurrentSession(session)) return;
      if (caps) setHostCaps(caps);
      if (lima) {
        setLimaInfo(lima);
      } else {
        setLimaInfo((prev) => (prev ? { ...prev, baseVmStatus: result.vmStatus } : prev));
      }
      setStep1Feedback({
        tone: 'ok',
        message: t(
          `Debian 13 隔离桌面底座 (${result.vmName}) 预热完成，已进入运行就绪状态！`,
          `Debian 13 Guest Base VM (${result.vmName}) is pre-warmed and running!`,
        ),
      });
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep1Feedback({
          tone: 'error',
          message: formatBridgeErrorMessage(err),
        });
      }
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setPreparingVm(false);
      }
    }
  };

  // Step 2 handlers
  const handleInstallMihomo = async () => {
    if (
      busyActionRef.current !== null ||
      installingMihomo ||
      typeof api.installMihomoBinary !== 'function'
    ) {
      return;
    }
    const session = openSessionRef.current;
    busyActionRef.current = 'install-mihomo';
    setInstallingMihomo(true);
    setStep2Feedback(null);
    try {
      const result = await api.installMihomoBinary({ usePinnedOfficialRelease: true });
      const refreshed =
        typeof api.getMihomoInstallInfo === 'function'
          ? await api.getMihomoInstallInfo()
          : null;
      const nextProxies = await api.getProxiesState();
      if (!isCurrentSession(session)) return;
      if (refreshed) {
        setMihomoInfo(refreshed);
      } else {
        setMihomoInfo((prev) =>
          prev ? { ...prev, installed: result.installed, binaryPath: result.binaryPath } : prev,
        );
      }
      onProxiesUpdated(nextProxies);
      const cleanPath = redactDisplayHomePath(result.binaryPath);
      setStep2Feedback({
        tone: 'ok',
        message: t(
          `Mihomo 内核已校验并安装至 ${cleanPath}。`,
          `Mihomo core verified and installed to ${cleanPath}.`,
        ),
      });
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep2Feedback({
          tone: 'error',
          message: formatBridgeErrorMessage(err),
        });
      }
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setInstallingMihomo(false);
      }
    }
  };

  const handleDiscoverLocalProxies = async () => {
    if (
      busyActionRef.current !== null ||
      discoveringClients ||
      typeof api.discoverLocalProxyClients !== 'function'
    ) {
      return;
    }
    const session = openSessionRef.current;
    busyActionRef.current = 'discover-proxies';
    setDiscoveringClients(true);
    setStep2Feedback(null);
    try {
      const list = await api.discoverLocalProxyClients();
      if (!isCurrentSession(session)) return;
      setDiscoveredClients(list);
      const importableCount = list.filter((c) => c.importable).length;
      if (importableCount === 0) {
        setStep2Feedback({
          tone: 'warn',
          message: t(
            '未检测到可直接导入的本机 Clash / Surge 明文配置，请在下方粘贴订阅链接或代理节点。',
            'No importable local Clash / Surge profiles detected. Paste a subscription URL or node URIs below.',
          ),
        });
      }
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep2Feedback({
          tone: 'error',
          message: formatBridgeErrorMessage(err),
        });
      }
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setDiscoveringClients(false);
      }
    }
  };

  const handleImportLocalClient = async (client: LocalProxyClientDiscovery) => {
    if (
      busyActionRef.current !== null ||
      importingClientId !== null ||
      typeof api.importLocalProxyClient !== 'function'
    ) {
      return;
    }
    const session = openSessionRef.current;
    busyActionRef.current = 'import-local-client';
    setImportingClientId(client.id);
    setStep2Feedback(null);
    const prevCount = proxiesState.nodes.length;
    try {
      const next = await api.importLocalProxyClient(client.id);
      if (!isCurrentSession(session)) return;
      onProxiesUpdated(next);
      const added = Math.max(0, next.nodes.length - prevCount);
      setStep2Feedback({
        tone: 'ok',
        message: t(
          `已从「${client.clientName} · ${client.profileName}」导入 ${added} 个节点（共 ${next.nodes.length} 个就绪节点）。`,
          `Imported ${added} node(s) from "${client.clientName} · ${client.profileName}" (${next.nodes.length} ready).`,
        ),
      });
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep2Feedback({
          tone: 'error',
          message: formatBridgeErrorMessage(err),
        });
      }
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setImportingClientId(null);
      }
    }
  };

  const submitProxyContentImport = async () => {
    if (busyActionRef.current !== null || importingProxyContent) return;
    const raw = proxyContentInput.trim();
    if (!raw) {
      setStep2Feedback({
        tone: 'error',
        message: t(
          '请先粘贴订阅链接、代理节点 URI 或 Clash YAML 内容。',
          'Please paste a subscription URL, proxy node URIs, or Clash YAML content first.',
        ),
      });
      return;
    }

    const summary = parseAutoProxyInput(raw, {
      defaultProtocol: 'socks5',
      deduplicate: true,
    });
    const cleanName = proxySourceName.trim() || t('新手引导导入', 'Onboarding Import');
    const prevCount = proxiesState.nodes.length;
    const session = openSessionRef.current;

    busyActionRef.current = 'import-proxy-content';
    setImportingProxyContent(true);
    setStep2Feedback(null);
    try {
      const next = await api.importProxyContent({
        sourceName: cleanName,
        kind: summary.recommendedImportKind,
        contentOrUrl: summary.normalizedContent || raw,
        defaultProtocol: 'socks5',
        deduplicate: true,
      });
      if (!isCurrentSession(session)) return;
      onProxiesUpdated(next);
      setProxyContentInput('');
      const added = Math.max(0, next.nodes.length - prevCount);
      setStep2Feedback({
        tone: 'ok',
        message: t(
          `成功导入代理源「${cleanName}」（新增 ${added} 个节点，当前共 ${next.nodes.length} 个节点）。`,
          `Imported "${cleanName}" (+${added} node(s), ${next.nodes.length} total ready).`,
        ),
      });
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep2Feedback({
          tone: 'error',
          message: formatBridgeErrorMessage(err),
        });
      }
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setImportingProxyContent(false);
      }
    }
  };

  const handleImportProxyFormSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    void submitProxyContentImport();
  };

  // Step 3 handlers
  const persistTranslationSettings = useCallback(async (): Promise<boolean> => {
    if (busyActionRef.current !== null || savingTx) {
      return false;
    }
    if (typeof api.updateTranslationSettings !== 'function') {
      setTxSavedInWizard(true);
      setTxDirty(false);
      txDirtyRef.current = false;
      return true;
    }

    const trimmedKey = txApiKey.trim();
    const existingChannels = translationState?.settings.customChannels ?? [];
    let resolvedEngine = 'google';
    let nextCustomChannels: CustomTranslationChannel[] | undefined;
    let nextCustomKeys: Record<string, string | null> | undefined;

    if (txChannel === 'deepseek') {
      resolvedEngine = 'deepseek';
    } else if (txChannel === 'openai') {
      resolvedEngine = 'channel:openai';
      const existingOpenAi = existingChannels.find(
        (ch) => ch.id.trim().toLowerCase() === 'openai',
      );
      const openAiChannel: CustomTranslationChannel = {
        id: 'openai',
        name: existingOpenAi?.name ?? 'OpenAI API',
        apiHost: existingOpenAi?.apiHost ?? 'https://api.openai.com/v1',
        model: existingOpenAi?.model ?? 'gpt-4o-mini',
        hasApiKey: Boolean(trimmedKey || existingOpenAi?.hasApiKey || hasOpenAiApiKey),
      };
      nextCustomChannels = [
        ...existingChannels.filter((ch) => ch.id.trim().toLowerCase() !== 'openai'),
        openAiChannel,
      ];
      if (trimmedKey) {
        nextCustomKeys = { openai: trimmedKey };
      }
    }

    const payload: UpdateTranslationSettingsInput = {
      enabled: txEnabled,
      inputEnabled: txAutoInput,
      outputEnabled: txAutoOutput,
      engine: resolvedEngine,
      ...(txChannel === 'deepseek' && trimmedKey ? { deepseekApiKey: trimmedKey } : {}),
      ...(nextCustomChannels ? { customChannels: nextCustomChannels } : {}),
      ...(nextCustomKeys ? { customChannelApiKeys: nextCustomKeys } : {}),
    };

    const session = openSessionRef.current;
    busyActionRef.current = 'save-tx';
    setSavingTx(true);
    setStep3Feedback(null);
    try {
      const updated = await api.updateTranslationSettings(payload);
      if (!isCurrentSession(session)) return false;
      setTranslationState(updated);
      setHasDeepseekApiKey(Boolean(updated.secretPresence.hasDeepseekApiKey));
      setHasOpenAiApiKey(extractHasOpenAiApiKey(updated));
      setTxApiKey('');
      setTxDirty(false);
      txDirtyRef.current = false;
      setTxSavedInWizard(true);
      setStep3Feedback({
        tone: 'ok',
        message: t('双向翻译设置已保存。', 'Translation settings saved.'),
      });
      return true;
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep3Feedback({
          tone: 'error',
          message: formatBridgeErrorMessage(err),
        });
      }
      return false;
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setSavingTx(false);
      }
    }
  }, [
    api,
    hasOpenAiApiKey,
    isCurrentSession,
    savingTx,
    t,
    translationState,
    txApiKey,
    txAutoInput,
    txAutoOutput,
    txChannel,
    txEnabled,
  ]);

  const goToStep = useCallback(
    async (nextStep: OnboardingStepIndex) => {
      if (busyActionRef.current !== null || isBusy || nextStep === activeStep) return;
      if (activeStep === 2 && txDirtyRef.current) {
        const ok = await persistTranslationSettings();
        if (!ok) return;
      }
      applyStepTransition(nextStep);
    },
    [activeStep, applyStepTransition, isBusy, persistTranslationSettings],
  );

  const handleSaveTranslationAndNext = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busyActionRef.current !== null || savingTx || isBusy) return;
    const ok = await persistTranslationSettings();
    if (ok) {
      applyStepTransition(3);
    }
  };

  // Step 4 handlers
  const handleSelectModeCard = (
    nextMode: OnboardingUsageModeChoice,
    e: MouseEvent<HTMLDivElement>,
  ) => {
    if (isStep4Locked) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest('button, a')) return;
    if (modeChoice !== nextMode) {
      setModeChoice(nextMode);
      setModeTouched(true);
      if (step4Error) setStep4Error(null);
    }
  };

  const handleCreateAndVerifyProfile = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busyActionRef.current !== null || creatingProfile) return;

    const trimmedName = profileName.trim();
    if (!trimmedName) {
      setStep4Error(t('请填写隔离环境名称。', 'Please enter a profile name.'));
      document.getElementById(profileNameId)?.focus();
      return;
    }
    if (!selectedProxyId) {
      setStep4Error(
        t(
          '请先选择代理节点（如尚未导入代理，请返回第 2 步导入）。',
          'Please select a proxy node first (go back to Step 2 to import one if needed).',
        ),
      );
      document.getElementById(proxySelectId)?.focus();
      return;
    }

    const resolvedRuntimeMode: RuntimeMode =
      modeChoice === 'vm-desktop'
        ? 'local-vm'
        : isLimaReady
          ? 'local-container'
          : 'preview-sandbox';

    const session = openSessionRef.current;
    busyActionRef.current = 'create-verify-profile';
    setCreatingProfile(true);
    setStep4Error(null);
    setVerifiedEgress(null);
    try {
      let targetProfile: Profile;
      if (!createdProfile) {
        const created = await api.createProfile({
          name: trimmedName,
          group: 'Production',
          tags: [],
          notes: '',
          accentColor: '#0ea5e9',
          runtimeMode: resolvedRuntimeMode,
          localeMode: 'en_US',
          proxyMode: 'node',
          proxyTargetId: selectedProxyId,
          expectedCountryCode: null,
          initialMounts: [],
        });
        targetProfile = created;
        if (isCurrentSession(session)) {
          setCreatedProfile(created);
          setCreatedModeChoice(modeChoice);
        }
        onProfileCreated(created);
        await onRefreshState();
      } else {
        const updated = await api.updateProfile({
          id: createdProfile.id,
          name: trimmedName,
          runtimeMode: resolvedRuntimeMode,
          proxyMode: 'node',
          proxyTargetId: selectedProxyId,
          expectedCountryCode: '',
        });
        targetProfile = updated;
        if (isCurrentSession(session)) {
          setCreatedProfile(updated);
          setCreatedModeChoice(modeChoice);
        }
        await onRefreshState();
      }

      const egress = await api.verifyProfileEgress(targetProfile.id);
      if (isCurrentSession(session)) {
        setVerifiedEgress(egress);
      }
      await onRefreshState();
      if (!egress.ok && isCurrentSession(session)) {
        setStep4Error(
          egress.error ??
            t(
              '代理出口核验未通过，请检查节点连通性后重试。',
              'Proxy egress verification failed; check node connectivity and retry.',
            ),
        );
      }
    } catch (err) {
      if (isCurrentSession(session)) {
        setStep4Error(formatBridgeErrorMessage(err));
      }
    } finally {
      busyActionRef.current = null;
      if (isMountedRef.current) {
        setCreatingProfile(false);
      }
    }
  };

  const handleNextStep = async () => {
    if (busyActionRef.current !== null || isBusy || activeStep >= 3) return;
    await goToStep((activeStep + 1) as OnboardingStepIndex);
  };

  const handlePrevStep = () => {
    if (busyActionRef.current !== null || isBusy || activeStep <= 0) return;
    applyStepTransition((activeStep - 1) as OnboardingStepIndex);
  };

  const handleGuardImeEnter = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && isImeComposingKeyEvent(e)) {
      e.preventDefault();
    }
  };

  const stepItems: ReadonlyArray<{
    index: OnboardingStepIndex;
    label: string;
    completed: boolean;
  }> = [
    {
      index: 0,
      label: t('1. 运行底座', '1. Runtime'),
      completed: activeStep > 0 || isLimaReady || hostCaps?.platform === 'win32',
    },
    {
      index: 1,
      label: t('2. 代理与内核', '2. Proxy & Core'),
      completed: proxiesState.nodes.length > 0,
    },
    {
      index: 2,
      label: t('3. 双向翻译', '3. Translation'),
      completed: txSavedInWizard || activeStep > 2,
    },
    {
      index: 3,
      label: t('4. 创建环境', '4. First Profile'),
      completed: createdProfile !== null || profiles.length > 0,
    },
  ];

  const limaVersionLabel = normalizeVersionLabel(limaInfo?.pinnedVersion, '2.3.0');
  const isWindowsHost = hostCaps?.platform === 'win32';
  const canManagedInstallLima =
    limaInfo?.managedInstallSupported !== false && !isWindowsHost;
  const hasSelectedChannelSavedKey =
    txChannel === 'deepseek'
      ? hasDeepseekApiKey
      : txChannel === 'openai'
        ? hasOpenAiApiKey
        : false;

  return (
    <ModalDialog
      open={open}
      wide={true}
      disableClose={isBusy}
      onClose={onClose}
      title={t('运行环境配置向导', 'Environment Setup Guide')}
      subtitle={t(
        '零命令行完成虚拟化底座、代理内核、双向翻译与首个隔离环境配置',
        'Zero-CLI setup for virtualization runtime, proxy engine, translation, and your first isolated profile',
      )}
      footer={
        <div className="onboarding-footer">
          <button
            type="button"
            className="btn"
            disabled={isBusy}
            onClick={() => (onDismissForLater ?? onClose)()}
          >
            {t('稍后自行配置', 'Configure Later')}
          </button>

          <div className="toolbar-group">
            {activeStep > 0 ? (
              <button
                type="button"
                className="btn"
                disabled={isBusy}
                enterKeyHint="previous"
                onClick={handlePrevStep}
              >
                {t('上一步', 'Back')}
              </button>
            ) : null}

            {activeStep < 3 ? (
              <button
                type="button"
                className="btn btn--primary"
                disabled={isBusy}
                enterKeyHint="next"
                onClick={() => void handleNextStep()}
              >
                {t('下一步', 'Next')}
              </button>
            ) : (
              <button
                type="button"
                className="btn btn--primary"
                disabled={isBusy}
                enterKeyHint="done"
                onClick={onClose}
              >
                {t('完成', 'Finish')}
              </button>
            )}
          </div>
        </div>
      }
    >
      {/* Stepper Navigation */}
      <nav
        aria-label={t('配置步骤', 'Setup steps')}
        className="onboarding-stepper"
      >
        <ol className="onboarding-stepper__list">
          {stepItems.map((step) => {
            const isActive = activeStep === step.index;
            return (
              <li key={step.index} className="onboarding-stepper__item">
                <button
                  type="button"
                  disabled={isBusy}
                  aria-current={isActive ? 'step' : undefined}
                  className={[
                    'btn',
                    'onboarding-step-btn',
                    isActive ? 'btn--primary' : step.completed ? 'btn--success' : '',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  onClick={() => void goToStep(step.index)}
                >
                  {step.completed && !isActive ? (
                    <Check size={14} aria-hidden="true" />
                  ) : null}
                  <span>{step.label}</span>
                </button>
              </li>
            );
          })}
        </ol>
      </nav>

      {/* Step 1: Runtime Base */}
      {activeStep === 0 ? (
        <div className="cell-stack onboarding-step-panel">
          <div className="card__header onboarding-step-header">
            <h2
              ref={stepHeadingRef}
              tabIndex={-1}
              data-testid="onboarding-step-heading"
              className="card__title onboarding-step-heading"
            >
              {t('步骤 1 · 检测与准备隔离运行底座', 'Step 1 · Isolate Runtime Foundation')}
            </h2>
            <button
              type="button"
              className="btn btn--sm"
              disabled={checkingRuntime || isBusy}
              onClick={() => void refreshRuntimeStatus(true)}
            >
              <RefreshCw size={13} aria-hidden="true" />
              {t('重新检测', 'Re-check')}
            </button>
          </div>

          {step1Feedback ? (
            <div
              role={step1Feedback.tone === 'error' ? 'alert' : 'status'}
              className={`alert alert--${step1Feedback.tone === 'error' ? 'error' : step1Feedback.tone}`}
            >
              {step1Feedback.tone === 'ok' ? (
                <CheckCircle2 size={16} aria-hidden="true" />
              ) : (
                <AlertTriangle size={16} aria-hidden="true" />
              )}
              <span>{step1Feedback.message}</span>
            </div>
          ) : null}

          <div className="onboarding-grid">
            {/* Card A: claude.ai Isolated Anti-Detect Window */}
            <div className="card onboarding-check-card">
              <div className="card__header">
                <span className="card__title onboarding-card-title">
                  <Globe size={16} aria-hidden="true" />
                  {t('claude.ai 独立反关联窗口', 'claude.ai Isolated Anti-Detect Window')}
                </span>
                <span className="badge badge--ok">
                  {t('已内置就绪', 'Ready (Built-in)')}
                </span>
              </div>
              <p className="field__hint onboarding-card-desc">
                {t(
                  '内置独立 Chromium 分区、硬件指纹防关联、专属代理端口与自动时区对齐，无需任何外部依赖即可立即使用。',
                  'Built-in isolated Chromium partitions, anti-detect hardware fingerprints, per-profile proxy port, and automatic timezone alignment — works out of the box with zero external dependencies.',
                )}
              </p>
            </div>

            {/* Card B: Lima Linux VM Engine */}
            <div className="card onboarding-check-card">
              <div className="card__header">
                <span className="card__title onboarding-card-title">
                  <Cpu size={16} aria-hidden="true" />
                  {t('Lima 本地 Linux 虚拟机引擎', 'Lima Linux VM Engine')}
                </span>
                {checkingRuntime && hostCaps === null && limaInfo === null ? (
                  <span className="badge">
                    <Loader2 size={12} className="onboarding-spin" aria-hidden="true" />{' '}
                    {t('检测中…', 'Checking…')}
                  </span>
                ) : isLimaReady ? (
                  <span className="badge badge--ok">{t('已就绪', 'Installed')}</span>
                ) : canManagedInstallLima ? (
                  <span className="badge badge--warn">{t('待安装', 'Not Installed')}</span>
                ) : (
                  <span className="badge badge--cyan">
                    {t('Windows 原生独立窗口已就绪', 'Native Isolated Window Ready')}
                  </span>
                )}
              </div>

              <p className="field__hint onboarding-card-desc">
                {t(
                  '驱动完整隔离的 Linux 桌面版 Claude Desktop (VNC) 与洁净室 Claude Code 终端环境。',
                  'Powers full isolated Linux Claude Desktop (VNC) and clean-room Claude Code CLI sessions.',
                )}
              </p>

              {checkingRuntime && hostCaps === null && limaInfo === null ? null : isLimaReady ? (
                <div className="badge-row">
                  <span className="field__hint">{t('执行路径:', 'Binary path:')}</span>
                  <code className="mono badge">
                    {resolvedLimactlPath ? redactDisplayHomePath(resolvedLimactlPath) : 'limactl'}
                  </code>
                </div>
              ) : canManagedInstallLima ? (
                <div className="toolbar-group">
                  <button
                    type="button"
                    data-testid="onboarding-install-lima-btn"
                    className="btn btn--primary"
                    disabled={installingLima || isBusy}
                    onClick={() => void handleInstallLima()}
                  >
                    {installingLima ? (
                      <>
                        <Loader2 size={14} className="onboarding-spin" aria-hidden="true" />
                        {t(
                          '正在下载并解压校验 Lima 引擎…',
                          'Downloading & verifying Lima engine…',
                        )}
                      </>
                    ) : (
                      t(
                        `一键自动安装 Lima 引擎 (v${limaVersionLabel} · SHA-256 校验)`,
                        `1-Click Auto-Install Lima Engine (v${limaVersionLabel} · SHA-256 Verified)`,
                      )
                    )}
                  </button>

                  <button
                    type="button"
                    className="btn btn--sm"
                    disabled={isBusy}
                    onClick={() => void handleCopyBrewLima()}
                  >
                    {copiedBrewCmd ? (
                      <Check size={13} aria-hidden="true" />
                    ) : (
                      <Copy size={13} aria-hidden="true" />
                    )}
                    {copiedBrewCmd
                      ? t('已复制 brew install lima', 'Copied brew install lima')
                      : t('复制 brew install lima', 'Copy brew install lima')}
                  </button>
                </div>
              ) : (
                <p className="field__hint onboarding-card-desc">
                  {t(
                    'claude.ai 独立反关联窗口与远程 VPS 零依赖即开即用；如需在本地运行 Linux 虚拟机桌面可后续安装 WSL2 + Lima。',
                    'claude.ai isolated anti-detect windows and remote VPS work out of the box with zero dependencies; install WSL2 + Lima later if you need a local Linux VM desktop.',
                  )}
                </p>
              )}
            </div>

            {/* Card C: Debian 13 Guest Base VM */}
            <div className="card onboarding-check-card">
              <div className="card__header">
                <span className="card__title onboarding-card-title">
                  <ShieldCheck size={16} aria-hidden="true" />
                  {t('Debian 13 隔离桌面底座', 'Debian 13 Guest Base VM')}
                </span>
                {checkingRuntime && limaInfo === null ? (
                  <span className="badge">
                    <Loader2 size={12} className="onboarding-spin" aria-hidden="true" />{' '}
                    {t('检测中…', 'Checking…')}
                  </span>
                ) : effectiveBaseVmStatus === 'running' ? (
                  <span className="badge badge--ok">
                    {t('运行中 · 已就绪', 'Running')}
                  </span>
                ) : effectiveBaseVmStatus === 'stopped' ? (
                  <span className="badge badge--cyan">
                    {t('已创建（启动环境时自动唤醒）', 'Created (Auto-wakes)')}
                  </span>
                ) : (
                  <span className="badge badge--warn">
                    {t('按需自动拉取', 'Auto-downloads on first launch')}
                  </span>
                )}
              </div>

              {effectiveBaseVmStatus === 'not-created' ? (
                <p className="field__hint onboarding-card-desc">
                  {t(
                    '无需手动下载 Debian 镜像！首次启动环境会自动拉取官方 Debian 13 镜像并装好桌面与 Claude。',
                    'No manual Debian ISO download needed! Launching your first profile automatically pulls the official Debian 13 cloud image and provisions the desktop and Claude.',
                  )}
                </p>
              ) : effectiveBaseVmStatus === 'stopped' ? (
                <p className="field__hint onboarding-card-desc">
                  {t(
                    'Debian 13 底座镜像已就绪，启动任一隔离环境时将自动唤醒。',
                    'Debian 13 base VM is created and will wake automatically when a profile starts.',
                  )}
                </p>
              ) : (
                <p className="field__hint onboarding-card-desc">
                  {t(
                    'Debian 13 隔离桌面底座正在运行，Openbox / TigerVNC / Claude 组件已就绪。',
                    'Debian 13 base VM is running with Openbox / TigerVNC / Claude packages ready.',
                  )}
                </p>
              )}

              {preparingVm ? (
                <div role="status" className="alert alert--info">
                  <Loader2 size={15} className="onboarding-spin" aria-hidden="true" />
                  <span>
                    {t(
                      '正在拉取 Debian 13 镜像并初始化 Openbox / TigerVNC / Claude 环境，首次约需数分钟…',
                      'Pulling Debian 13 image and initializing Openbox / TigerVNC / Claude environment, first run takes a few minutes…',
                    )}
                  </span>
                </div>
              ) : null}

              {isLimaReady && effectiveBaseVmStatus !== 'running' ? (
                <div className="cell-stack onboarding-sub-stack">
                  <div className="toolbar-group">
                    <button
                      type="button"
                      data-testid="onboarding-prepare-vm-btn"
                      className="btn"
                      disabled={preparingVm || isBusy}
                      onClick={() => void handlePrepareBaseVm()}
                    >
                      {t('现在一键预热 Debian 13 底座（可选）', 'Pre-warm Debian 13 Base VM Now (Optional)')}
                    </button>
                  </div>
                  <span className="field__hint">
                    {t(
                      '提示：可直接跳过此步，首次启动环境时也会后台自动完成初始化。',
                      'Tip: Skipping this is completely fine — first profile launch initializes it automatically.',
                    )}
                  </span>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}

      {/* Step 2: Proxy & Mihomo Core */}
      {activeStep === 1 ? (
        <div className="cell-stack onboarding-step-panel">
          <h2
            ref={stepHeadingRef}
            tabIndex={-1}
            data-testid="onboarding-step-heading"
            className="card__title onboarding-step-heading"
          >
            {t('步骤 2 · 代理协议内核与节点导入', 'Step 2 · Proxy Core & Node Import')}
          </h2>

          {step2Feedback ? (
            <div
              role={step2Feedback.tone === 'error' ? 'alert' : 'status'}
              className={`alert alert--${step2Feedback.tone === 'error' ? 'error' : step2Feedback.tone}`}
            >
              {step2Feedback.tone === 'ok' ? (
                <CheckCircle2 size={16} aria-hidden="true" />
              ) : (
                <AlertTriangle size={16} aria-hidden="true" />
              )}
              <span>{step2Feedback.message}</span>
            </div>
          ) : null}

          {/* Card A: Mihomo Multi-Protocol Core */}
          <div className="card onboarding-check-card">
            <div className="card__header">
              <span className="card__title">
                {t('代理协议内核 (Mihomo Multi-Protocol Core)', 'Mihomo Multi-Protocol Core')}
              </span>
              {isMihomoReady ? (
                <span className="badge badge--ok">
                  {t('Mihomo 已就绪', 'Installed')}
                </span>
              ) : (
                <span className="badge badge--warn">
                  {t('按需安装', 'Optional Install')}
                </span>
              )}
            </div>

            <p className="field__hint onboarding-card-desc">
              {t(
                'HTTP / SOCKS5 代理通过内置桥接器即开即用；VLESS / VMess / Trojan / Hysteria2 / Shadowsocks 节点由 Mihomo 内核驱动。',
                'HTTP / SOCKS5 proxies work immediately via the built-in bridge; VLESS / VMess / Trojan / Hysteria2 / Shadowsocks use the Mihomo core.',
              )}
            </p>

            {isMihomoReady ? (
              resolvedMihomoPath ? (
                <div className="badge-row">
                  <span className="field__hint">{t('内核路径:', 'Core path:')}</span>
                  <code className="mono badge">{redactDisplayHomePath(resolvedMihomoPath)}</code>
                </div>
              ) : null
            ) : (
              <div className="toolbar-group">
                <button
                  type="button"
                  data-testid="onboarding-install-mihomo-btn"
                  className="btn btn--primary"
                  disabled={installingMihomo || isBusy}
                  onClick={() => void handleInstallMihomo()}
                >
                  {installingMihomo ? (
                    <>
                      <Loader2 size={14} className="onboarding-spin" aria-hidden="true" />
                      {t('正在下载并校验 Mihomo 内核…', 'Downloading & verifying Mihomo core…')}
                    </>
                  ) : (
                    t('一键自动安装 Mihomo 内核 (v1.19.10)', '1-Click Auto-Install Mihomo Core (v1.19.10)')
                  )}
                </button>
              </div>
            )}
          </div>

          {/* Card B: Import Proxy Nodes */}
          <div className="card onboarding-check-card">
            <div className="card__header">
              <span className="card__title">
                {t('导入代理节点', 'Import Proxy Nodes')}
              </span>
              <span
                className={
                  proxiesState.nodes.length > 0 ? 'badge badge--ok' : 'badge badge--warn'
                }
              >
                {t(
                  `已就绪节点: ${proxiesState.nodes.length}`,
                  `${proxiesState.nodes.length} Node(s) Ready`,
                )}
              </span>
            </div>

            <div className="toolbar-group">
              <button
                type="button"
                data-testid="onboarding-discover-proxies-btn"
                className="btn"
                disabled={discoveringClients || isBusy}
                onClick={() => void handleDiscoverLocalProxies()}
              >
                {discoveringClients ? (
                  <Loader2 size={14} className="onboarding-spin" aria-hidden="true" />
                ) : (
                  <Search size={14} aria-hidden="true" />
                )}
                {t(
                  '扫描本机 Clash / Surge 客户端一键导入',
                  'Scan Local Clash / Surge Clients for 1-Click Import',
                )}
              </button>
            </div>

            {discoveredClients && discoveredClients.length > 0 ? (
              <div className="cell-stack onboarding-client-list">
                {discoveredClients
                  .filter((client) => client.importable)
                  .map((client) => (
                    <div key={client.id} className="check-row">
                      <div className="cell-stack onboarding-client-meta">
                        <strong className="onboarding-client-title">
                          {client.clientName} · {client.profileName}
                        </strong>
                        <span className="field__hint mono">
                          {redactDisplayHomePath(client.configPath)}
                        </span>
                      </div>
                      <div className="toolbar-group">
                        <span className="badge badge--cyan">
                          {t(
                            `约 ${client.estimatedNodeCount} 节点`,
                            `~${client.estimatedNodeCount} nodes`,
                          )}
                        </span>
                        <button
                          type="button"
                          className="btn btn--primary btn--sm"
                          disabled={importingClientId !== null || isBusy}
                          aria-label={t(
                            `导入 ${client.clientName} ${client.profileName}`,
                            `Import ${client.clientName} ${client.profileName}`,
                          )}
                          onClick={() => void handleImportLocalClient(client)}
                        >
                          {importingClientId === client.id
                            ? t('导入中…', 'Importing…')
                            : t('导入', 'Import')}
                        </button>
                      </div>
                    </div>
                  ))}
              </div>
            ) : null}

            <form
              onSubmit={handleImportProxyFormSubmit}
              className="cell-stack onboarding-proxy-form"
            >
              <div className="field">
                <label htmlFor={proxySourceNameId} className="field__label">
                  {t('代理分组名称', 'Proxy Source Name')}
                </label>
                <input
                  id={proxySourceNameId}
                  name="proxySourceName"
                  type="text"
                  className="input"
                  value={proxySourceName}
                  onKeyDown={handleGuardImeEnter}
                  onChange={(e) => setProxySourceName(e.target.value)}
                />
              </div>

              <div className="field">
                <label htmlFor={proxyContentInputId} className="field__label">
                  {t(
                    '快速粘贴订阅链接 / 节点 URI / Clash YAML',
                    'Quick Paste Subscription URL / Node URIs / Clash YAML',
                  )}
                </label>
                <span id={proxyContentHintId} className="field__hint">
                  {t(
                    '支持 https:// 订阅地址、vless:// / ss:// / trojan:// / socks5:// / http:// 单条或批量节点，以及 Clash YAML。',
                    'Supports https:// subscription URLs, single/batch vless://, ss://, trojan://, socks5://, http:// URIs, or Clash YAML.',
                  )}
                </span>
                <textarea
                  id={proxyContentInputId}
                  name="proxyContent"
                  data-testid="onboarding-proxy-content-input"
                  aria-describedby={proxyContentHintId}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="textarea textarea--mono"
                  placeholder="socks5://user:pass@us-res.example.com:1080#US-Residential"
                  value={proxyContentInput}
                  onKeyDown={(e) => {
                    if (
                      (e.metaKey || e.ctrlKey) &&
                      e.key === 'Enter' &&
                      !isImeComposingKeyEvent(e)
                    ) {
                      e.preventDefault();
                      void submitProxyContentImport();
                    }
                  }}
                  onChange={(e) => {
                    setProxyContentInput(e.target.value);
                    if (step2Feedback?.tone === 'error') {
                      setStep2Feedback(null);
                    }
                  }}
                />
              </div>

              <div className="toolbar-group">
                <button
                  type="submit"
                  data-testid="onboarding-import-proxy-btn"
                  className="btn btn--primary"
                  disabled={importingProxyContent || isBusy}
                >
                  {importingProxyContent ? (
                    <>
                      <Loader2 size={14} className="onboarding-spin" aria-hidden="true" />
                      {t('正在解析并导入…', 'Parsing & importing…')}
                    </>
                  ) : (
                    t('解析并导入代理', 'Parse & Import Proxies')
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {/* Step 3: Bidirectional Translation */}
      {activeStep === 2 ? (
        <form
          onSubmit={(e) => void handleSaveTranslationAndNext(e)}
          className="cell-stack onboarding-step-panel"
        >
          <div className="card__header">
            <h2
              ref={stepHeadingRef}
              tabIndex={-1}
              data-testid="onboarding-step-heading"
              className="card__title onboarding-step-heading"
            >
              <Languages size={16} aria-hidden="true" />
              {t('步骤 3 · 双向中英翻译设置', 'Step 3 · Bidirectional Translation')}
            </h2>
            <span className="badge badge--ok">
              {t('免 Key 双端点翻译已内置就绪', 'Built-in Keyless Translation Ready')}
            </span>
          </div>

          {step3Feedback ? (
            <div
              role={step3Feedback.tone === 'error' ? 'alert' : 'status'}
              className={`alert alert--${step3Feedback.tone === 'error' ? 'error' : 'ok'}`}
            >
              {step3Feedback.tone === 'ok' ? (
                <CheckCircle2 size={16} aria-hidden="true" />
              ) : (
                <AlertTriangle size={16} aria-hidden="true" />
              )}
              <span>{step3Feedback.message}</span>
            </div>
          ) : null}

          <div className="card onboarding-check-card">
            <fieldset className="onboarding-fieldset">
              <legend className="field__label onboarding-legend">
                {t(
                  '自动化翻译开关（自动跳过代码块、路径与命令行参数）',
                  'Translation Automation (Preserves code blocks, paths & CLI flags)',
                )}
              </legend>

              <div className="check-row onboarding-check-row">
                <input
                  id={txEnabledId}
                  name="enabled"
                  type="checkbox"
                  className="deck-checkbox"
                  checked={txEnabled}
                  onChange={(e) => {
                    setTxEnabled(e.target.checked);
                    setTxDirty(true);
                    txDirtyRef.current = true;
                  }}
                />
                <label htmlFor={txEnabledId} className="onboarding-check-label">
                  {t('启用双向翻译助手', 'Enable Bidirectional Translation Assistant')}
                </label>
              </div>

              <div className="check-row onboarding-check-row">
                <input
                  id={txAutoInputId}
                  name="autoTranslateInput"
                  type="checkbox"
                  className="deck-checkbox"
                  checked={txAutoInput}
                  onChange={(e) => {
                    setTxAutoInput(e.target.checked);
                    setTxDirty(true);
                    txDirtyRef.current = true;
                  }}
                />
                <label htmlFor={txAutoInputId} className="onboarding-check-label">
                  {t('输入中文自动译为英文发送', 'Auto-translate Chinese input to English')}
                </label>
              </div>

              <div className="check-row onboarding-check-row">
                <input
                  id={txAutoOutputId}
                  name="autoTranslateOutput"
                  type="checkbox"
                  className="deck-checkbox"
                  checked={txAutoOutput}
                  onChange={(e) => {
                    setTxAutoOutput(e.target.checked);
                    setTxDirty(true);
                    txDirtyRef.current = true;
                  }}
                />
                <label htmlFor={txAutoOutputId} className="onboarding-check-label">
                  {t('Claude 回复自动译为中文对照', 'Auto-translate Claude replies to Chinese')}
                </label>
              </div>
            </fieldset>

            <div className="field">
              <label htmlFor={txChannelId} className="field__label">
                {t('翻译引擎渠道', 'Translation Engine Channel')}
              </label>
              <select
                id={txChannelId}
                name="translationChannel"
                className="select"
                value={txChannel}
                onChange={(e) => {
                  setTxChannel(e.target.value as OnboardingTranslationChannel);
                  setTxDirty(true);
                  txDirtyRef.current = true;
                }}
              >
                <option value="google-free">
                  {t('免费双端点免配置（默认推荐）', 'Free Dual-Endpoint Keyless (Recommended)')}
                </option>
                <option value="deepseek">{t('DeepSeek API', 'DeepSeek API')}</option>
                <option value="openai">{t('OpenAI API', 'OpenAI API')}</option>
              </select>
            </div>

            {txChannel === 'deepseek' || txChannel === 'openai' ? (
              <div className="field">
                <label htmlFor={txApiKeyId} className="field__label">
                  {txChannel === 'deepseek'
                    ? t('DeepSeek API Key（可选）', 'DeepSeek API Key (Optional)')
                    : t('OpenAI API Key（可选）', 'OpenAI API Key (Optional)')}
                </label>
                <span id={txApiKeyHintId} className="field__hint">
                  {t(
                    '密钥通过系统级 SecretVault 加密存储，且所有翻译请求强制经由环境代理发出。',
                    'Encrypted at rest via OS SecretVault; all translation requests route strictly through the profile proxy.',
                  )}
                </span>
                <div className="onboarding-api-key-row">
                  <input
                    id={txApiKeyId}
                    name="translationApiKey"
                    type={showTxApiKey ? 'text' : 'password'}
                    aria-describedby={txApiKeyHintId}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    className="input input--mono"
                    placeholder={
                      hasSelectedChannelSavedKey
                        ? t('已加密保存（留空保持不变）', 'Saved in SecretVault (leave blank to keep)')
                        : 'sk-...'
                    }
                    value={txApiKey}
                    onKeyDown={handleGuardImeEnter}
                    onChange={(e) => {
                      setTxApiKey(e.target.value);
                      setTxDirty(true);
                      txDirtyRef.current = true;
                    }}
                  />
                  <button
                    type="button"
                    className="btn btn--sm"
                    aria-pressed={showTxApiKey}
                    aria-label={
                      showTxApiKey
                        ? t('隐藏 API Key', 'Hide API Key')
                        : t('显示 API Key', 'Show API Key')
                    }
                    onClick={() => setShowTxApiKey((prev) => !prev)}
                  >
                    {showTxApiKey ? (
                      <EyeOff size={14} aria-hidden="true" />
                    ) : (
                      <Eye size={14} aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>
            ) : null}

            <div className="toolbar-group">
              <button
                type="submit"
                data-testid="onboarding-save-translation-btn"
                className="btn btn--primary"
                disabled={savingTx || isBusy}
              >
                {savingTx ? (
                  <>
                    <Loader2 size={14} className="onboarding-spin" aria-hidden="true" />
                    {t('正在保存翻译设置…', 'Saving translation settings…')}
                  </>
                ) : (
                  t('保存翻译设置并下一步', 'Save Translation Settings & Next')
                )}
              </button>
            </div>
          </div>
        </form>
      ) : null}

      {/* Step 4: First Isolated Profile */}
      {activeStep === 3 ? (
        <div className="cell-stack onboarding-step-panel">
          <h2
            ref={stepHeadingRef}
            tabIndex={-1}
            data-testid="onboarding-step-heading"
            className="card__title onboarding-step-heading"
          >
            <Rocket size={16} aria-hidden="true" />
            {t('步骤 4 · 创建首个隔离环境并核验出口', 'Step 4 · Create & Verify Your First Profile')}
          </h2>

          {profiles.length > 0 && !createdProfile ? (
            <div className="alert alert--info onboarding-existing-banner">
              <span>
                {t(
                  `当前已有 ${profiles.length} 个隔离环境，可直接完成向导，或在下方继续创建新环境。`,
                  `You already have ${profiles.length} isolated profile(s). Finish setup now or create another one below.`,
                )}
              </span>
              <button type="button" className="btn btn--sm" onClick={onClose}>
                {t('直接完成向导', 'Finish Setup Now')}
              </button>
            </div>
          ) : null}

          {step4Error ? (
            <div role="alert" className="alert alert--error">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{step4Error}</span>
            </div>
          ) : null}

          {createdProfile && verifiedEgress?.ok ? (
            <div
              data-testid="onboarding-verified-card"
              className="card onboarding-verified-card"
            >
              <div className="card__header">
                <span className="card__title onboarding-card-title">
                  <CheckCircle2 size={17} aria-hidden="true" />
                  {t(
                    `「${createdProfile.name}」创建并核验通过`,
                    `"${createdProfile.name}" Created & Verified`,
                  )}
                </span>
                <span className="badge badge--ok">
                  {t('Fail-Closed 核验通过', 'Egress Verified')}
                </span>
              </div>

              <p className="mono onboarding-verified-summary">
                {t(
                  `出口 IP: ${verifiedEgress.exitIp ?? '—'} (${verifiedEgress.countryCode ?? '—'}) · 锁定时区: ${verifiedEgress.timezone ?? '—'}`,
                  `Exit IP: ${verifiedEgress.exitIp ?? '—'} (${verifiedEgress.countryCode ?? '—'}) · Locked Timezone: ${verifiedEgress.timezone ?? '—'}`,
                )}
              </p>

              <div className="toolbar-group onboarding-verified-actions">
                {createdModeChoice === 'vm-desktop' ? (
                  <>
                    <button
                      type="button"
                      data-testid="onboarding-launch-vm-btn"
                      className="btn btn--primary"
                      onClick={() => {
                        onLaunchProfile(createdProfile.id);
                        onClose();
                      }}
                    >
                      <Play size={14} aria-hidden="true" />
                      {t('立即启动 Linux 虚拟机工作台', 'Launch Linux VM Workbench Now')}
                    </button>
                    <button
                      type="button"
                      data-testid="onboarding-open-web-btn"
                      className="btn"
                      onClick={() => {
                        onOpenIsolatedWindow(createdProfile.id, 'claude-web');
                        onClose();
                      }}
                    >
                      <Globe size={14} aria-hidden="true" />
                      {t('打开 claude.ai 独立窗口', 'Open claude.ai Isolated Window')}
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    data-testid="onboarding-open-web-btn"
                    className="btn btn--primary"
                    onClick={() => {
                      onOpenIsolatedWindow(createdProfile.id, 'claude-web');
                      onClose();
                    }}
                  >
                    <Globe size={14} aria-hidden="true" />
                    {t('立即打开 claude.ai 独立窗口', 'Open claude.ai Isolated Window Now')}
                  </button>
                )}

                <button
                  type="button"
                  data-testid="onboarding-finish-console-btn"
                  className="btn"
                  onClick={onClose}
                >
                  {t('完成并进入控制台', 'Finish & Enter Console')}
                </button>
              </div>
            </div>
          ) : (
            <form
              onSubmit={(e) => void handleCreateAndVerifyProfile(e)}
              className="card cell-stack onboarding-profile-form"
            >
              <div className="field">
                <label htmlFor={profileNameId} className="field__label">
                  {t('环境名称', 'Profile Name')}
                </label>
                <input
                  id={profileNameId}
                  name="profileName"
                  data-testid="onboarding-profile-name-input"
                  type="text"
                  required
                  aria-invalid={step4Error && !profileName.trim() ? 'true' : undefined}
                  className="input"
                  value={profileName}
                  disabled={isStep4Locked}
                  onKeyDown={handleGuardImeEnter}
                  onChange={(e) => {
                    setProfileName(e.target.value);
                    if (step4Error) setStep4Error(null);
                  }}
                />
              </div>

              <fieldset className="onboarding-fieldset onboarding-fieldset--compact">
                <legend className="field__label onboarding-legend--compact">
                  {t('选择运行方式', 'Choose Usage Mode')}
                </legend>

                {/* Radio Option 1: Local Linux VM Desktop */}
                <div
                  data-testid="onboarding-mode-card-vm"
                  className={[
                    'onboarding-mode-card',
                    modeChoice === 'vm-desktop' ? 'onboarding-mode-card--selected' : '',
                    isStep4Locked ? 'onboarding-mode-card--disabled' : '',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  onClick={(e) => handleSelectModeCard('vm-desktop', e)}
                >
                  <div className="onboarding-mode-card__top">
                    <div className="onboarding-mode-card__choice">
                      <input
                        id={modeVmRadioId}
                        type="radio"
                        name="onboardingUsageMode"
                        value="vm-desktop"
                        checked={modeChoice === 'vm-desktop'}
                        disabled={isStep4Locked}
                        onChange={() => {
                          setModeChoice('vm-desktop');
                          setModeTouched(true);
                          if (step4Error) setStep4Error(null);
                        }}
                      />
                      <label htmlFor={modeVmRadioId} className="onboarding-mode-card__label">
                        {t(
                          '本地 Linux 虚拟机桌面（Claude Desktop + Claude Code 终端）',
                          'Local Linux VM Desktop (Claude Desktop + Claude Code CLI)',
                        )}
                      </label>
                    </div>

                    {isLimaReady ? (
                      <span className="badge badge--ok">
                        {t('Lima 已就绪', 'Lima Ready')}
                      </span>
                    ) : (
                      <span className="badge badge--warn">
                        {t('未安装 Lima', 'Lima Not Installed')}
                      </span>
                    )}
                  </div>

                  {!isLimaReady ? (
                    <div className="toolbar-group onboarding-mode-card__hint-row">
                      <span className="field__hint">
                        {t(
                          '启动本地 Linux 虚拟机需先安装 Lima 引擎：',
                          'Local Linux VM requires Lima engine:',
                        )}
                      </span>
                      <button
                        type="button"
                        className="btn btn--sm"
                        disabled={isBusy}
                        onClick={() => void goToStep(0)}
                      >
                        {t('前往第 1 步一键安装 Lima', 'Go to Step 1 to Install Lima')}
                      </button>
                    </div>
                  ) : null}
                </div>

                {/* Radio Option 2: Isolated Anti-Detect Web Window */}
                <div
                  data-testid="onboarding-mode-card-web"
                  className={[
                    'onboarding-mode-card',
                    modeChoice === 'isolated-web' ? 'onboarding-mode-card--selected' : '',
                    isStep4Locked ? 'onboarding-mode-card--disabled' : '',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  onClick={(e) => handleSelectModeCard('isolated-web', e)}
                >
                  <div className="onboarding-mode-card__top">
                    <div className="onboarding-mode-card__choice">
                      <input
                        id={modeWebRadioId}
                        type="radio"
                        name="onboardingUsageMode"
                        value="isolated-web"
                        checked={modeChoice === 'isolated-web'}
                        disabled={isStep4Locked}
                        onChange={() => {
                          setModeChoice('isolated-web');
                          setModeTouched(true);
                          if (step4Error) setStep4Error(null);
                        }}
                      />
                      <label htmlFor={modeWebRadioId} className="onboarding-mode-card__label">
                        {t(
                          '独立反关联窗口（claude.ai 网页端 · 零虚拟化依赖）',
                          'Isolated Anti-Detect Window (claude.ai Web · Zero VM Dependencies)',
                        )}
                      </label>
                    </div>

                    <span className="badge badge--ok">
                      {t('全平台即开即用', 'Ready on All OS')}
                    </span>
                  </div>
                </div>
              </fieldset>

              <div className="field">
                <label htmlFor={proxySelectId} className="field__label">
                  {t('绑定专属代理节点（Fail-Closed 强隔离）', 'Bind Dedicated Proxy Node (Fail-Closed)')}
                </label>
                <select
                  id={proxySelectId}
                  name="proxyNodeId"
                  data-testid="onboarding-proxy-select"
                  aria-invalid={step4Error && !selectedProxyId ? 'true' : undefined}
                  className="select"
                  value={selectedProxyId}
                  disabled={isStep4Locked || proxiesState.nodes.length === 0}
                  onChange={(e) => {
                    setSelectedProxyId(e.target.value);
                    if (step4Error) setStep4Error(null);
                  }}
                >
                  {proxiesState.nodes.length === 0 ? (
                    <option value="">
                      {t('暂无可用代理节点', 'No proxy nodes available')}
                    </option>
                  ) : (
                    proxiesState.nodes.map((node) => (
                      <option key={node.id} value={node.id}>
                        {node.name} ({node.protocol.toUpperCase()} · {node.server}:{node.port})
                      </option>
                    ))
                  )}
                </select>

                {proxiesState.nodes.length === 0 ? (
                  <div className="field__hint field__hint--warn onboarding-empty-proxy-hint">
                    <span>
                      {t(
                        '当前代理池为空，为防止本机真实 IP 泄露，请先导入至少 1 个代理节点。',
                        'Proxy pool is empty. Import at least 1 proxy node first to prevent host IP leaks.',
                      )}
                    </span>
                    <button
                      type="button"
                      className="btn btn--sm"
                      disabled={isBusy}
                      onClick={() => void goToStep(1)}
                    >
                      {t('返回第 2 步导入代理', 'Go to Step 2 to Import Proxy')}
                    </button>
                  </div>
                ) : null}
              </div>

              <div className="toolbar-group">
                <button
                  type="submit"
                  data-testid="onboarding-create-verify-btn"
                  className="btn btn--primary"
                  disabled={creatingProfile || isBusy}
                >
                  {creatingProfile ? (
                    <>
                      <Loader2 size={14} className="onboarding-spin" aria-hidden="true" />
                      {t('正在创建环境并核验代理出口…', 'Creating profile & verifying egress IP…')}
                    </>
                  ) : createdProfile ? (
                    t('重新核验出口 IP', 'Re-verify Egress IP')
                  ) : (
                    t('一键创建并核验出口 IP', '1-Click Create & Verify Egress IP')
                  )}
                </button>
              </div>
            </form>
          )}
        </div>
      ) : null}
    </ModalDialog>
  );
}
