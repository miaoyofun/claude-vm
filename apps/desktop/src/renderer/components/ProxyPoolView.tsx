import {
  useDeferredValue,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
} from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpDown,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  FileText,
  Globe,
  Link2,
  Lock,
  Plus,
  Radar,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import {
  buildAutoProxyDedupKey,
  parseAutoProxyInput,
  type ClaudeDeckBridgeApi,
  type DefaultProxyProtocol,
  type ImportProxyContentInput,
  type IpReputationClass,
  type LocalProxyClientDiscovery,
  type MihomoInstallInfo,
  type ParsedAutoProxyLine,
  type ProxiesStateSnapshot,
  type ProxyProtocol,
  type ProxySource,
} from '@claudedeck/shared';
import {
  ClipboardUnavailableError,
  copyConsoleTextToClipboard,
} from '../bridge/clipboard.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { ModalDialog } from './ModalDialog.js';

export interface ProxyPoolViewProps {
  proxiesState: ProxiesStateSnapshot;
  api: ClaudeDeckBridgeApi;
  onProxiesUpdated: (next: ProxiesStateSnapshot) => void;
}

const MAX_IMPORT_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB strict client-side guard
const INITIAL_RENDER_ROW_CAP = 200;
const LARGE_QUICK_PASTE_CHAR_THRESHOLD = 2000;

function formatNodeIpClassPill(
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

const AUTO_FORMAT_EXAMPLES_ZH = [
  '198.51.100.1:8000:账号:密码',
  '198.51.100.1:8000{备注}',
  'socks5://账号:密码@198.51.100.1:8000',
  'vless:// · Clash YAML · Surge · HTTPS 订阅',
] as const;

const AUTO_FORMAT_EXAMPLES_EN = [
  '198.51.100.1:8000:user:pass',
  '198.51.100.1:8000{remark}',
  'socks5://user:pass@198.51.100.1:8000',
  'vless:// · Clash YAML · Surge · HTTPS Subscription',
] as const;

const SAMPLE_URI_TEMPLATE = [
  'vless://3b219a01-9f30-4e82-9a11-77a9e0011223@sg-relay.edge-transit.example.net:443?security=tls&sni=cdn.example.net&type=ws#SG-Transit-Relay',
  'socks5://user01:pass01@us-sjc.isp-egress.example.net:1080#US-SJC-Residential-Exit',
].join('\n');

const SAMPLE_SURGE_TEMPLATE = [
  '[Proxy]',
  'US-SJC-Surge-Static = socks5, us-sjc.isp-egress.example.net, 1080, username=acct01, password=pass01',
  'SG-Surge-Relay = trojan, sg-relay.edge-transit.example.net, 443, password=secret, sni=cdn.example.net',
].join('\n');

const PROTOCOL_DISPLAY_LABELS: Readonly<Record<ProxyProtocol, string>> = {
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  ss: 'SS',
  hysteria2: 'Hysteria2',
  tuic: 'TUIC',
  anytls: 'AnyTLS',
  socks5: 'SOCKS5',
  http: 'HTTP',
  ssh: 'SSH',
};

const PROTOCOL_ORDER: readonly ProxyProtocol[] = [
  'vless',
  'vmess',
  'trojan',
  'ss',
  'hysteria2',
  'tuic',
  'anytls',
  'socks5',
  'http',
  'ssh',
];

function stripControlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += value[i];
    }
  }
  return out;
}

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

function redactDisplayHomePath(rawPath: string): string {
  return rawPath
    .trim()
    .replace(/^\/Users\/[^/]+(?=\/|$)/i, '~')
    .replace(/^\/home\/[^/]+(?=\/|$)/i, '~')
    .replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/i, '~');
}

function sanitizeImportFileName(
  rawName: string,
  fallbackStem: string,
): {
  displayName: string;
  sourceStem: string;
} {
  // Strictly strip any host directory prefix so zero directory paths ever appear in UI
  const baseSegment = rawName.split(/[\\/]/).pop() ?? '';
  const cleaned = stripControlChars(baseSegment).trim();
  const displayName = cleaned.slice(0, 120) || 'proxies.txt';
  const withoutExt = displayName.replace(/\.[^.]+$/, '').trim();
  const sourceStem = (withoutExt || displayName).slice(0, 80) || fallbackStem;
  return { displayName, sourceStem };
}

function readFileTextSafely(file: File, readErrorMessage: string): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
  }
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(new Error(readErrorMessage));
    reader.readAsText(file);
  });
}

function formatPreviewProtocol(line: ParsedAutoProxyLine): string {
  if (!line.protocol) return '—';
  if (line.protocol === 'http' && line.tls) return 'HTTPS';
  return PROTOCOL_DISPLAY_LABELS[line.protocol];
}

const AUTO_REFRESH_INTERVAL_OPTIONS = [
  { minutes: 0, zh: '手动刷新 (0)', en: 'Manual (0)' },
  { minutes: 60, zh: '每 1 小时 (60)', en: 'Every 1h (60)' },
  { minutes: 360, zh: '每 6 小时 (360)', en: 'Every 6h (360)' },
  { minutes: 720, zh: '每 12 小时 (720)', en: 'Every 12h (720)' },
  { minutes: 1440, zh: '每 24 小时 (1440)', en: 'Every 24h (1440)' },
] as const;

function formatSubscriptionBytesGb(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes <= 0) {
    return '0 GB';
  }
  const gb = bytes / (1024 * 1024 * 1024);
  return gb >= 10 ? `${gb.toFixed(1)} GB` : `${gb.toFixed(2)} GB`;
}

function formatSubscriptionExpireDate(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return null;
  const d = new Date(parsed);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

type ProxyNodeHealthFilter = 'ALL' | 'HEALTHY' | 'FAILED' | 'UNPROBED';

function isChainHopSkippedNode(node: { lastError: string | null }): boolean {
  return Boolean(node.lastError && /skipped direct tcp probe/i.test(node.lastError));
}

function classifyProxyNodeHealth(node: {
  latencyMs: number | null;
  lastError: string | null;
}): 'HEALTHY' | 'FAILED' | 'UNPROBED' {
  if (node.latencyMs !== null && Number.isFinite(node.latencyMs)) {
    return node.latencyMs < 800 && !node.lastError ? 'HEALTHY' : 'FAILED';
  }
  if (node.lastError && !isChainHopSkippedNode(node)) {
    return 'FAILED';
  }
  return 'UNPROBED';
}

export function ProxyPoolView({
  proxiesState,
  api,
  onProxiesUpdated,
}: ProxyPoolViewProps) {
  const { isEn, t } = useUiLanguage();
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [manualModalOpen, setManualModalOpen] = useState(false);
  const [probing, setProbing] = useState(false);
  const [viewError, setViewError] = useState<string | null>(null);
  const [viewInfo, setViewInfo] = useState<string | null>(null);
  const [viewInfoTone, setViewInfoTone] = useState<'ok' | 'warn'>('ok');
  const [importModalError, setImportModalError] = useState<string | null>(null);
  const [manualModalError, setManualModalError] = useState<string | null>(null);

  // Smart Auto-Recognize Quick Import state
  const [quickInputText, setQuickInputText] = useState('');
  const [quickDefaultProtocol, setQuickDefaultProtocol] =
    useState<DefaultProxyProtocol>('socks5');
  const [quickSourceName, setQuickSourceName] = useState<string | null>(null);
  const resolvedQuickSourceName = quickSourceName ?? t('代理池', 'Proxy Pool');
  const [quickDedup, setQuickDedup] = useState(true);
  const [quickImporting, setQuickImporting] = useState(false);
  const [quickFileError, setQuickFileError] = useState<string | null>(null);
  const [quickLoadedFileName, setQuickLoadedFileName] = useState<string | null>(null);
  const [isDragActive, setIsDragActive] = useState(false);

  // Mihomo Install Guide & Verified SHA-256 Installer state
  const [mihomoInfo, setMihomoInfo] = useState<MihomoInstallInfo | null>(null);
  const [copiedBrew, setCopiedBrew] = useState(false);
  const [mihomoDownloadUrl, setMihomoDownloadUrl] = useState('');
  const [mihomoExpectedSha256, setMihomoExpectedSha256] = useState('');
  const [installingMihomo, setInstallingMihomo] = useState(false);
  const [installingOfficialMihomo, setInstallingOfficialMihomo] = useState(false);
  const [mihomoInstallError, setMihomoInstallError] = useState<string | null>(null);

  // Local Proxy Client Discovery state
  const [discoveredClients, setDiscoveredClients] = useState<LocalProxyClientDiscovery[]>([]);
  const [hasScannedLocal, setHasScannedLocal] = useState(false);
  const [scanningLocal, setScanningLocal] = useState(false);
  const [importingClientId, setImportingClientId] = useState<string | null>(null);

  // Import Modal state
  const [sourceName, setSourceName] = useState('Primary Pool');
  const [importKind, setImportKind] =
    useState<ImportProxyContentInput['kind']>('uri-list');
  const [contentOrUrl, setContentOrUrl] = useState('');
  const [importing, setImporting] = useState(false);

  // Manual Node Modal state
  const [manualName, setManualName] = useState('');
  const [manualProtocol, setManualProtocol] = useState<ProxyProtocol>('socks5');
  const [manualServer, setManualServer] = useState('');
  const [manualPort, setManualPort] = useState('1080');
  const [manualUsername, setManualUsername] = useState('');
  const [manualPassword, setManualPassword] = useState('');
  const [manualPrivateKeyPem, setManualPrivateKeyPem] = useState('');
  const [manualTls, setManualTls] = useState(false);
  const [manualSni, setManualSni] = useState('');
  const [savingManual, setSavingManual] = useState(false);

  // Chain Studio state (2–5 hops: Relay -> ... -> Exit)
  const [chainName, setChainName] = useState('');
  const [hopIds, setHopIds] = useState<string[]>(['', '']);
  const [savingChain, setSavingChain] = useState(false);
  const [deletingChainIds, setDeletingChainIds] = useState<Set<string>>(() => new Set());
  const [deletingSourceIds, setDeletingSourceIds] = useState<Set<string>>(() => new Set());
  const [refreshingSourceId, setRefreshingSourceId] = useState<string | null>(null);
  const [updatingSourceIds, setUpdatingSourceIds] = useState<Set<string>>(() => new Set());

  // Instant node search, protocol filter pills, health filter pills, & latency sort state
  const [nodeSearchQuery, setNodeSearchQuery] = useState('');
  const [selectedProtocol, setSelectedProtocol] = useState<ProxyProtocol | 'ALL'>('ALL');
  const [healthFilter, setHealthFilter] = useState<ProxyNodeHealthFilter>('ALL');
  const [sortByLatency, setSortByLatency] = useState(false);
  const [sortAnnouncement, setSortAnnouncement] = useState('');
  const [showAllPreviewRows, setShowAllPreviewRows] = useState(false);
  const [showAllProxyRows, setShowAllProxyRows] = useState(false);

  // Duplicate-submit in-flight guards
  const quickImportingRef = useRef(false);
  const probingRef = useRef(false);
  const scanningLocalRef = useRef(false);
  const importingClientIdsRef = useRef<Set<string>>(new Set());
  const importingRef = useRef(false);
  const savingManualRef = useRef(false);
  const savingChainRef = useRef(false);
  const installingMihomoRef = useRef(false);
  const deletingChainIdsRef = useRef<Set<string>>(new Set());
  const deletingSourceIdsRef = useRef<Set<string>>(new Set());
  const refreshingSourceIdRef = useRef<string | null>(null);
  const updatingSourceIdsRef = useRef<Set<string>>(new Set());
  const proxySearchInputRef = useRef<HTMLInputElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const quickProtoId = useId();
  const quickSourceId = useId();
  const quickDedupId = useId();
  const quickTextareaId = useId();
  const quickFileInputId = useId();
  const mihomoUrlInputId = useId();
  const mihomoShaInputId = useId();
  const proxySearchInputId = useId();

  useEffect(() => {
    let active = true;
    if (api.getMihomoInstallInfo) {
      void api
        .getMihomoInstallInfo()
        .then((info) => {
          if (active) setMihomoInfo(info);
        })
        .catch(() => {
          // Non-fatal
        });
    }
    return () => {
      active = false;
    };
  }, [api]);

  useEffect(() => {
    const validNodeIds = new Set(proxiesState.nodes.map((n) => n.id));
    setHopIds((prev) => {
      let changed = false;
      const next = prev.map((id) => {
        if (id && !validNodeIds.has(id)) {
          changed = true;
          return '';
        }
        return id;
      });
      return changed ? next : prev;
    });
  }, [proxiesState.nodes]);

  const existingDedupKeys = useMemo(() => {
    const keys = new Set<string>();
    for (const node of proxiesState.nodes) {
      if (node.dedupKey) {
        keys.add(node.dedupKey);
        continue;
      }
      const rawUsername = node.outboundConfig?.username;
      const username =
        typeof rawUsername === 'string' && rawUsername.length > 0 ? rawUsername : undefined;
      keys.add(
        buildAutoProxyDedupKey({
          protocol: node.protocol,
          tls: node.tls,
          server: node.server,
          port: node.port,
          username,
          sni: node.sni,
          outboundConfig: node.outboundConfig,
        }),
      );
    }
    return keys;
  }, [proxiesState.nodes]);

  const deferredQuickInputText = useDeferredValue(quickInputText);
  const effectiveQuickInputText =
    quickInputText.length > LARGE_QUICK_PASTE_CHAR_THRESHOLD
      ? deferredQuickInputText
      : quickInputText;

  const quickSummary = useMemo(
    () =>
      parseAutoProxyInput(effectiveQuickInputText, {
        defaultProtocol: quickDefaultProtocol,
        deduplicate: quickDedup,
        existingDedupKeys: quickDedup ? existingDedupKeys : undefined,
      }),
    [effectiveQuickInputText, quickDefaultProtocol, quickDedup, existingDedupKeys],
  );

  const visiblePreviewLines = useMemo(
    () =>
      showAllPreviewRows || quickSummary.allLines.length <= INITIAL_RENDER_ROW_CAP
        ? quickSummary.allLines
        : quickSummary.allLines.slice(0, INITIAL_RENDER_ROW_CAP),
    [quickSummary.allLines, showAllPreviewRows],
  );

  const canQuickImport =
    !quickImporting &&
    (quickSummary.detectedKind === 'clash-yaml' ||
      quickSummary.detectedKind === 'surge-conf' ||
      quickSummary.detectedKind === 'subscription-url' ||
      (quickSummary.detectedKind === 'proxy-lines' && quickSummary.validLines.length > 0));

  const handleLoadImportFile = async (file: File) => {
    setQuickFileError(null);
    setViewError(null);
    if (file.size > MAX_IMPORT_FILE_BYTES) {
      setQuickFileError(
        t(
          '所选文件超过 2 MiB 上限，请拆分后再导入。',
          'Selected file exceeds the 2 MiB limit; please split it before importing.',
        ),
      );
      return;
    }
    try {
      const text = await readFileTextSafely(
        file,
        t('读取文件内容失败，请重试。', 'Failed to read file contents. Please try again.'),
      );
      const { displayName, sourceStem } = sanitizeImportFileName(
        file.name,
        t('代理池', 'Proxy Pool'),
      );
      setQuickInputText(text);
      setShowAllPreviewRows(false);
      setQuickLoadedFileName(displayName);
      setQuickSourceName(sourceStem);
    } catch (err) {
      setQuickFileError(
        err instanceof Error
          ? formatBridgeErrorMessage(err)
          : t('读取文件失败，请重试。', 'Failed to read file; please try again.'),
      );
    }
  };

  const handleFileInputChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    await handleLoadImportFile(file);
  };

  const handleDropZoneDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isDragActive) setIsDragActive(true);
  };

  const handleDropZoneDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
      setIsDragActive(false);
    }
  };

  const handleDropZoneDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragActive(false);
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    void handleLoadImportFile(file);
  };

  const handleQuickImportSubmit = async () => {
    if (quickImportingRef.current || !canQuickImport) return;
    const latestSummary =
      effectiveQuickInputText === quickInputText
        ? quickSummary
        : parseAutoProxyInput(quickInputText, {
            defaultProtocol: quickDefaultProtocol,
            deduplicate: quickDedup,
            existingDedupKeys: quickDedup ? existingDedupKeys : undefined,
          });
    const targetSourceName = resolvedQuickSourceName.trim() || t('代理池', 'Proxy Pool');
    const prevNodeCount = proxiesState.nodes.length;
    const detectedKind = latestSummary.detectedKind;

    quickImportingRef.current = true;
    setQuickImporting(true);
    setQuickFileError(null);
    setViewError(null);
    setViewInfo(null);
    try {
      const next = await api.importProxyContent({
        sourceName: targetSourceName,
        kind: latestSummary.recommendedImportKind,
        contentOrUrl: latestSummary.normalizedContent,
        defaultProtocol: quickDefaultProtocol,
        deduplicate: quickDedup,
      });
      const actualAdded = Math.max(0, next.nodes.length - prevNodeCount);
      onProxiesUpdated(next);
      setQuickInputText('');
      setShowAllPreviewRows(false);
      setQuickLoadedFileName(null);
      if (actualAdded === 0) {
        setViewInfoTone('warn');
        setViewInfo(
          t(
            '未新增节点（全部为重复代理，已自动跳过）。',
            'No new nodes added (all entries were duplicates and skipped).',
          ),
        );
      } else {
        setViewInfoTone('ok');
        setViewInfo(
          detectedKind === 'proxy-lines'
            ? t(
                `已添加 ${actualAdded} 条代理至「${targetSourceName}」（代理池共 ${next.nodes.length} 个节点）。`,
                `Added ${actualAdded} proxy node(s) to "${targetSourceName}" (${next.nodes.length} total in pool).`,
              )
            : t(
                `已成功导入「${targetSourceName}」（代理池共 ${next.nodes.length} 个节点）。`,
                `Imported "${targetSourceName}" (${next.nodes.length} total nodes in pool).`,
              ),
        );
      }
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      quickImportingRef.current = false;
      setQuickImporting(false);
    }
  };

  const handleCopyBrew = async (cmd: string) => {
    setViewError(null);
    try {
      await copyConsoleTextToClipboard(cmd);
      setCopiedBrew(true);
    } catch (err) {
      setCopiedBrew(false);
      if (err instanceof ClipboardUnavailableError) {
        setViewError(
          t(
            '剪贴板写入不可用，请手动复制安装命令 (Clipboard API unavailable; please copy manually).',
            'Clipboard API unavailable; please copy the install command manually.',
          ),
        );
        return;
      }
      const cleanErr = formatBridgeErrorMessage(err);
      setViewError(
        t(
          `复制安装命令到剪贴板失败 (Clipboard copy failed: ${cleanErr})`,
          `Clipboard copy failed: ${cleanErr}`,
        ),
      );
    }
  };

  const handleInstallMihomo = async () => {
    if (installingMihomoRef.current) return;
    if (!api.installMihomoBinary) {
      setMihomoInstallError('Current bridge does not expose installMihomoBinary.');
      return;
    }
    const trimmedSha = mihomoExpectedSha256.trim();
    if (!/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
      setMihomoInstallError(
        t(
          '安装 Mihomo 前必须填写有效的 64 位十六进制 SHA-256 校验摘要 (expectedSha256 must be exactly 64 hex characters).',
          'expectedSha256 must be exactly 64 hex characters before installing Mihomo.',
        ),
      );
      return;
    }
    const trimmedUrl = mihomoDownloadUrl.trim();
    if (trimmedUrl) {
      let parsed: URL;
      try {
        parsed = new URL(trimmedUrl);
      } catch {
        setMihomoInstallError(
          t('Mihomo 下载链接 URL 格式无效 (Invalid download URL).', 'Invalid Mihomo download URL.'),
        );
        return;
      }
      if (parsed.protocol !== 'https:') {
        setMihomoInstallError(
          t(
            'Mihomo 下载链接必须使用 https:// 协议 (Only HTTPS GitHub release URLs are permitted).',
            'Only HTTPS GitHub release URLs are permitted for Mihomo download.',
          ),
        );
        return;
      }
    }

    installingMihomoRef.current = true;
    setInstallingMihomo(true);
    setMihomoInstallError(null);
    setViewError(null);
    setViewInfo(null);
    try {
      const result = await api.installMihomoBinary({
        ...(trimmedUrl ? { downloadUrl: trimmedUrl } : {}),
        expectedSha256: trimmedSha.toLowerCase(),
      });
      if (api.getMihomoInstallInfo) {
        const refreshedInfo = await api.getMihomoInstallInfo();
        setMihomoInfo(refreshedInfo);
      } else {
        setMihomoInfo((prev) =>
          prev ? { ...prev, installed: result.installed, binaryPath: result.binaryPath } : prev,
        );
      }
      const nextProxies = await api.getProxiesState();
      onProxiesUpdated(nextProxies);
      setMihomoDownloadUrl('');
      setMihomoExpectedSha256('');
      const redactedBinaryPath = redactDisplayHomePath(result.binaryPath);
      setViewInfoTone('ok');
      setViewInfo(
        t(
          `Mihomo 核心已通过 SHA-256 校验并安全安装至 ${redactedBinaryPath} (${result.sha256.slice(0, 12)}…)。`,
          `Mihomo core verified via SHA-256 and installed to ${redactedBinaryPath} (${result.sha256.slice(0, 12)}…).`,
        ),
      );
    } catch (err) {
      setMihomoInstallError(formatBridgeErrorMessage(err));
    } finally {
      installingMihomoRef.current = false;
      setInstallingMihomo(false);
    }
  };

  const handleOneClickInstallMihomo = async () => {
    if (installingMihomoRef.current) return;
    if (typeof api.installMihomoBinary !== 'function') {
      setMihomoInstallError('Current bridge does not expose installMihomoBinary.');
      return;
    }

    installingMihomoRef.current = true;
    setInstallingOfficialMihomo(true);
    setMihomoInstallError(null);
    setViewError(null);
    setViewInfo(null);
    try {
      const result = await api.installMihomoBinary({ usePinnedOfficialRelease: true });
      if (api.getMihomoInstallInfo) {
        const refreshedInfo = await api.getMihomoInstallInfo();
        setMihomoInfo(refreshedInfo);
      } else {
        setMihomoInfo((prev) =>
          prev ? { ...prev, installed: result.installed, binaryPath: result.binaryPath } : prev,
        );
      }
      const nextProxies = await api.getProxiesState();
      onProxiesUpdated(nextProxies);
      const redactedBinaryPath = redactDisplayHomePath(result.binaryPath);
      setViewInfoTone('ok');
      setViewInfo(
        t(
          `官方 Mihomo 核心已通过内置 SHA-256 校验并安全安装至 ${redactedBinaryPath} (${result.sha256.slice(0, 12)}…)。`,
          `Official Mihomo core verified via pinned SHA-256 and installed to ${redactedBinaryPath} (${result.sha256.slice(0, 12)}…).`,
        ),
      );
    } catch (err) {
      setMihomoInstallError(formatBridgeErrorMessage(err));
    } finally {
      installingMihomoRef.current = false;
      setInstallingOfficialMihomo(false);
    }
  };

  const handleScanLocalClients = async () => {
    if (scanningLocalRef.current) return;
    if (!api.discoverLocalProxyClients) {
      setViewError('Current bridge does not expose discoverLocalProxyClients.');
      return;
    }
    scanningLocalRef.current = true;
    setScanningLocal(true);
    setViewError(null);
    setViewInfo(null);
    try {
      const results = await api.discoverLocalProxyClients();
      setDiscoveredClients(results);
      setHasScannedLocal(true);
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      scanningLocalRef.current = false;
      setScanningLocal(false);
    }
  };

  const handleImportLocalClient = async (client: LocalProxyClientDiscovery) => {
    if (importingClientIdsRef.current.has(client.id)) return;
    if (!api.importLocalProxyClient) {
      setViewError('Current bridge does not expose importLocalProxyClient.');
      return;
    }
    importingClientIdsRef.current.add(client.id);
    setImportingClientId(client.id);
    setViewError(null);
    setViewInfo(null);
    try {
      const next = await api.importLocalProxyClient(client.id);
      onProxiesUpdated(next);
      setViewInfoTone('ok');
      setViewInfo(
        t(
          `已只读导入本机配置「${client.clientName} · ${client.profileName}」（共 ${next.nodes.length} 个可用节点，原客户端文件零修改）。`,
          `Imported "${client.clientName} · ${client.profileName}" read-only (${next.nodes.length} nodes in pool; original files untouched).`,
        ),
      );
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      importingClientIdsRef.current.delete(client.id);
      setImportingClientId((prev) => (prev === client.id ? null : prev));
    }
  };

  const handleProbeAll = async () => {
    if (probingRef.current) return;
    probingRef.current = true;
    setProbing(true);
    setViewError(null);
    try {
      const next = await api.probeNodesLatency();
      onProxiesUpdated(next);
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      probingRef.current = false;
      setProbing(false);
    }
  };

  const handleRetryFailedNodes = async (targetNodeIds: string[]) => {
    if (probingRef.current || targetNodeIds.length === 0) return;
    probingRef.current = true;
    setProbing(true);
    setViewError(null);
    try {
      const next = await api.probeNodesLatency(targetNodeIds);
      onProxiesUpdated(next);
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      probingRef.current = false;
      setProbing(false);
    }
  };

  const handleImportSubmit = async () => {
    if (importingRef.current) return;
    if (!sourceName.trim() || !contentOrUrl.trim()) {
      setImportModalError(
        t(
          '请填写订阅/来源名称与节点内容 (Source name and content/URL required).',
          'Source name and content or URL are required.',
        ),
      );
      return;
    }
    importingRef.current = true;
    setImporting(true);
    setImportModalError(null);
    try {
      const next = await api.importProxyContent({
        sourceName: sourceName.trim(),
        kind: importKind,
        contentOrUrl: contentOrUrl.trim(),
      });
      onProxiesUpdated(next);
      setImportModalOpen(false);
      setImportModalError(null);
      setContentOrUrl('');
    } catch (err) {
      setImportModalError(formatBridgeErrorMessage(err));
    } finally {
      importingRef.current = false;
      setImporting(false);
    }
  };

  const closeAndResetManualModal = () => {
    setManualModalOpen(false);
    setManualModalError(null);
    setManualName('');
    setManualProtocol('socks5');
    setManualServer('');
    setManualPort('1080');
    setManualUsername('');
    setManualPassword('');
    setManualPrivateKeyPem('');
    setManualTls(false);
    setManualSni('');
  };

  const handleAddManualSubmit = async () => {
    if (savingManualRef.current) return;
    const trimmedName = manualName.trim();
    const trimmedServer = manualServer.trim();
    if (!trimmedName || !trimmedServer) {
      setManualModalError(
        t(
          '请填写完整节点名称、服务器地址与有效端口。',
          'Node name, server host, and a valid port are required.',
        ),
      );
      return;
    }
    if (trimmedName.length > 80) {
      setManualModalError(
        t(
          '节点名称不能超过 80 个字符。',
          'Node name must be 80 characters or fewer.',
        ),
      );
      return;
    }
    const trimmedPort = manualPort.trim();
    const portNum = /^\d+$/.test(trimmedPort) ? Number.parseInt(trimmedPort, 10) : Number.NaN;
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setManualModalError(
        t(
          '端口必须为 1 到 65535 之间的有效整数。',
          'Port must be a valid integer between 1 and 65535.',
        ),
      );
      return;
    }
    savingManualRef.current = true;
    setSavingManual(true);
    setManualModalError(null);
    try {
      const next = await api.addManualProxy({
        name: trimmedName,
        protocol: manualProtocol,
        server: trimmedServer,
        port: portNum,
        username: manualUsername.trim() || undefined,
        password: manualPassword || undefined,
        privateKeyPem:
          manualProtocol === 'ssh' && manualPrivateKeyPem.trim()
            ? manualPrivateKeyPem.trim()
            : undefined,
        tls: manualTls,
        sni: manualSni.trim() || undefined,
      });
      onProxiesUpdated(next);
      closeAndResetManualModal();
    } catch (err) {
      setManualModalError(formatBridgeErrorMessage(err));
    } finally {
      savingManualRef.current = false;
      setSavingManual(false);
    }
  };

  const handleAddHopSlot = () => {
    setHopIds((prev) => (prev.length < 5 ? [...prev, ''] : prev));
  };

  const handleRemoveHopSlot = (idx: number) => {
    setHopIds((prev) => (prev.length > 2 ? prev.filter((_, i) => i !== idx) : prev));
  };

  const handleSaveChain = async () => {
    if (savingChainRef.current) return;
    const trimmedChainName = chainName.trim();
    const validHops = hopIds.map((id) => id.trim()).filter(Boolean);
    if (
      !trimmedChainName ||
      validHops.length < 2 ||
      validHops.length > 5 ||
      validHops.length !== hopIds.length
    ) {
      setViewError(
        t(
          '链式代理需填写名称并完整选择 2 至 5 个有序节点（中转 Relay -> ... -> 落地 Exit）。',
          'Provide a chain name and select 2 to 5 ordered nodes (Relay -> ... -> Exit).',
        ),
      );
      return;
    }
    if (trimmedChainName.length > 80) {
      setViewError(
        t(
          '代理链名称不能超过 80 个字符。',
          'Chain name must be 80 characters or fewer.',
        ),
      );
      return;
    }
    if (new Set(validHops).size !== validHops.length) {
      setViewError(
        t(
          '代理链中不能重复选择同一个节点（禁止自环路由）。',
          'Proxy chain hops must be distinct nodes (self-loops are forbidden).',
        ),
      );
      return;
    }
    savingChainRef.current = true;
    setSavingChain(true);
    setViewError(null);
    try {
      const next = await api.saveProxyChain({
        name: trimmedChainName,
        hopNodeIds: validHops,
      });
      onProxiesUpdated(next);
      setChainName('');
      setHopIds(['', '']);
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      savingChainRef.current = false;
      setSavingChain(false);
    }
  };

  const handleDeleteChain = async (chainId: string) => {
    if (deletingChainIdsRef.current.has(chainId)) return;
    deletingChainIdsRef.current.add(chainId);
    setDeletingChainIds((prev) => new Set(prev).add(chainId));
    setViewError(null);
    try {
      const next = await api.deleteProxyChain(chainId);
      onProxiesUpdated(next);
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      deletingChainIdsRef.current.delete(chainId);
      setDeletingChainIds((prev) => {
        const next = new Set(prev);
        next.delete(chainId);
        return next;
      });
    }
  };

  const handleDeleteSource = async (sourceId: string) => {
    if (deletingSourceIdsRef.current.has(sourceId) || refreshingSourceIdRef.current === sourceId) {
      return;
    }
    deletingSourceIdsRef.current.add(sourceId);
    setDeletingSourceIds((prev) => new Set(prev).add(sourceId));
    setViewError(null);
    try {
      const next = await api.deleteProxySource(sourceId);
      onProxiesUpdated(next);
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      deletingSourceIdsRef.current.delete(sourceId);
      setDeletingSourceIds((prev) => {
        const next = new Set(prev);
        next.delete(sourceId);
        return next;
      });
    }
  };

  const handleRefreshSource = async (source: ProxySource) => {
    if (
      refreshingSourceIdRef.current !== null ||
      deletingSourceIdsRef.current.has(source.id)
    ) {
      return;
    }
    if (typeof api.refreshProxySource !== 'function') {
      setViewError('Current bridge does not expose refreshProxySource.');
      return;
    }
    refreshingSourceIdRef.current = source.id;
    setRefreshingSourceId(source.id);
    setViewError(null);
    setViewInfo(null);
    try {
      const res = await api.refreshProxySource(source.id);
      onProxiesUpdated(res.snapshot);
      const preservedSuffixZh =
        typeof res.preservedBindingsCount === 'number'
          ? ` · 已保护绑定 ${res.preservedBindingsCount} 项`
          : '';
      const preservedSuffixEn =
        typeof res.preservedBindingsCount === 'number'
          ? ` · ${res.preservedBindingsCount} binding(s) preserved`
          : '';
      const warningSuffixZh =
        res.warnings.length > 0 ? ` · 警告：${res.warnings.join('；')}` : '';
      const warningSuffixEn =
        res.warnings.length > 0 ? ` · Warnings: ${res.warnings.join('; ')}` : '';
      setViewInfoTone('ok');
      setViewInfo(
        t(
          `订阅已刷新（${source.name}）：新增 ${res.addedCount} / 更新 ${res.updatedCount} / 移除 ${res.removedCount} 个节点${preservedSuffixZh}${warningSuffixZh}`,
          `Subscription refreshed (${source.name}): +${res.addedCount} added / ${res.updatedCount} updated / -${res.removedCount} removed${preservedSuffixEn}${warningSuffixEn}`,
        ),
      );
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      refreshingSourceIdRef.current = null;
      setRefreshingSourceId(null);
    }
  };

  const handleUpdateSourceAutoRefresh = async (source: ProxySource, autoRefreshMinutes: number) => {
    if (updatingSourceIdsRef.current.has(source.id) || deletingSourceIdsRef.current.has(source.id)) {
      return;
    }
    if (typeof api.updateProxySource !== 'function') {
      setViewError('Current bridge does not expose updateProxySource.');
      return;
    }
    updatingSourceIdsRef.current.add(source.id);
    setUpdatingSourceIds((prev) => new Set(prev).add(source.id));
    setViewError(null);
    setViewInfo(null);
    try {
      const next = await api.updateProxySource({
        sourceId: source.id,
        autoRefreshMinutes,
      });
      onProxiesUpdated(next);
      setViewInfoTone('ok');
      setViewInfo(
        autoRefreshMinutes === 0
          ? t(
              `已将订阅「${source.name}」设为手动刷新。`,
              `Set subscription "${source.name}" to manual refresh.`,
            )
          : t(
              `已设置订阅「${source.name}」每 ${autoRefreshMinutes} 分钟自动刷新。`,
              `Scheduled auto-refresh for "${source.name}" every ${autoRefreshMinutes} minutes.`,
            ),
      );
    } catch (err) {
      setViewError(formatBridgeErrorMessage(err));
    } finally {
      updatingSourceIdsRef.current.delete(source.id);
      setUpdatingSourceIds((prev) => {
        const next = new Set(prev);
        next.delete(source.id);
        return next;
      });
    }
  };

  const protocolCounts = useMemo(() => {
    const counts = new Map<ProxyProtocol, number>();
    for (const node of proxiesState.nodes) {
      counts.set(node.protocol, (counts.get(node.protocol) ?? 0) + 1);
    }
    return PROTOCOL_ORDER.filter((proto) => counts.has(proto)).map((proto) => ({
      protocol: proto,
      count: counts.get(proto) ?? 0,
    }));
  }, [proxiesState.nodes]);

  useEffect(() => {
    if (
      selectedProtocol !== 'ALL' &&
      !protocolCounts.some((entry) => entry.protocol === selectedProtocol)
    ) {
      setSelectedProtocol('ALL');
    }
  }, [protocolCounts, selectedProtocol]);

  const healthStats = useMemo(() => {
    let healthy = 0;
    let failed = 0;
    let unprobed = 0;
    const failedNodeIds: string[] = [];
    for (const node of proxiesState.nodes) {
      const kind = classifyProxyNodeHealth(node);
      if (kind === 'HEALTHY') {
        healthy += 1;
      } else if (kind === 'FAILED') {
        failed += 1;
        failedNodeIds.push(node.id);
      } else {
        unprobed += 1;
      }
    }
    return { healthy, failed, unprobed, failedNodeIds };
  }, [proxiesState.nodes]);

  const displayedNodes = useMemo(() => {
    const q = nodeSearchQuery.trim().toLowerCase();
    const filtered = proxiesState.nodes.filter((node) => {
      if (selectedProtocol !== 'ALL' && node.protocol !== selectedProtocol) {
        return false;
      }
      if (healthFilter !== 'ALL' && classifyProxyNodeHealth(node) !== healthFilter) {
        return false;
      }
      if (!q) return true;
      const endpoint = `${node.server}:${node.port}`.toLowerCase();
      return (
        node.name.toLowerCase().includes(q) ||
        node.server.toLowerCase().includes(q) ||
        node.protocol.toLowerCase().includes(q) ||
        PROTOCOL_DISPLAY_LABELS[node.protocol].toLowerCase().includes(q) ||
        String(node.port).includes(q) ||
        endpoint.includes(q) ||
        Boolean(node.verifiedCountryCode && node.verifiedCountryCode.toLowerCase().includes(q)) ||
        Boolean(node.verifiedTimezone && node.verifiedTimezone.toLowerCase().includes(q))
      );
    });
    if (!sortByLatency) return filtered;
    return [...filtered].sort((a, b) => {
      const aHasLatency = a.latencyMs !== null && Number.isFinite(a.latencyMs);
      const bHasLatency = b.latencyMs !== null && Number.isFinite(b.latencyMs);
      if (aHasLatency && bHasLatency) {
        return (a.latencyMs as number) - (b.latencyMs as number);
      }
      if (aHasLatency) return -1;
      if (bHasLatency) return 1;
      return 0;
    });
  }, [proxiesState.nodes, nodeSearchQuery, selectedProtocol, healthFilter, sortByLatency]);

  const visibleProxyNodes = useMemo(
    () =>
      showAllProxyRows || displayedNodes.length <= INITIAL_RENDER_ROW_CAP
        ? displayedNodes
        : displayedNodes.slice(0, INITIAL_RENDER_ROW_CAP),
    [displayedNodes, showAllProxyRows],
  );

  const chainHopOptions = useMemo(
    () =>
      proxiesState.nodes.map((n) => (
        <option key={n.id} value={n.id}>
          [{n.protocol.toUpperCase()}] {n.name}
        </option>
      )),
    [proxiesState.nodes],
  );

  const handleToggleSortByLatency = () => {
    const next = !sortByLatency;
    setSortByLatency(next);
    setSortAnnouncement(
      next
        ? t(
            `已按延迟从低到高排序，共 ${displayedNodes.length} 个代理节点`,
            `Sorted ${displayedNodes.length} proxy nodes by latency ascending`,
          )
        : t(
            `已恢复默认排序，共 ${displayedNodes.length} 个代理节点`,
            `Restored default order for ${displayedNodes.length} proxy nodes`,
          ),
    );
  };

  const resolveNodeName = (id: string) =>
    proxiesState.nodes.find((n) => n.id === id)?.name ?? id;

  const autoFormatExamples = isEn ? AUTO_FORMAT_EXAMPLES_EN : AUTO_FORMAT_EXAMPLES_ZH;

  return (
    <section aria-labelledby="proxies-heading" className="cell-stack" style={{ gap: '1.125rem' }}>
      <header className="page-header">
        <div>
          <h1 id="proxies-heading" className="page-title">
            {isEn ? (
              'Proxy Pool & Chains'
            ) : (
              <>
                代理与链路<span className="sr-only"> · Mihomo Proxy Pool &amp; Multi-Hop Chain Studio</span>
              </>
            )}
          </h1>
        </div>
        <div className="toolbar-group">
          <button
            type="button"
            className="btn"
            disabled={probing || proxiesState.nodes.length === 0}
            onClick={() => void handleProbeAll()}
          >
            <Activity size={14} aria-hidden="true" />
            {probing ? (
              t('测速中...', 'Probing...')
            ) : isEn ? (
              'Probe Latency'
            ) : (
              <>
                批量测速<span className="sr-only"> (Probe Latency)</span>
              </>
            )}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              closeAndResetManualModal();
              setManualModalOpen(true);
            }}
          >
            <Plus size={14} aria-hidden="true" />
            {isEn ? (
              'Manual Proxy'
            ) : (
              <>
                手动节点<span className="sr-only"> (Manual Proxy)</span>
              </>
            )}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              setImportModalError(null);
              setImportModalOpen(true);
            }}
          >
            <Download size={14} aria-hidden="true" />
            {isEn ? (
              'Import Subscription'
            ) : (
              <>
                订阅导入<span className="sr-only">导入代理 · 导入订阅 / YAML / Surge / URI</span>
              </>
            )}
          </button>
        </div>
      </header>

      {viewError ? (
        <div role="alert" className="alert alert--error">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{viewError}</span>
        </div>
      ) : null}

      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        data-testid="proxy-pool-status"
        className={
          viewInfo
            ? viewInfoTone === 'warn'
              ? 'alert alert--warn'
              : 'alert alert--ok'
            : 'sr-only'
        }
      >
        {viewInfo ? (
          <>
            {viewInfoTone === 'warn' ? (
              <AlertTriangle size={16} aria-hidden="true" />
            ) : (
              <CheckCircle2 size={16} aria-hidden="true" />
            )}
            <span>{viewInfo}</span>
          </>
        ) : null}
      </div>

      {/* Hero Section #1 — Smart Auto-Recognize Quick Import Card */}
      <div
        className="card quick-import-card"
        aria-label={t('自动识别批量导入代理', 'Smart Auto-Detect Proxy Import')}
      >
        <div className="quick-import-grid">
          {/* Left column: Compact Format Guide + File Drop Zone */}
          <div className="quick-import-guide">
            <div className="cell-stack" style={{ gap: '0.5rem' }}>
              <h2 className="quick-import-guide__title">
                {t('支持格式（自动识别）', 'Supported Formats (Auto-Detect)')}
              </h2>
              <ul className="quick-import-guide__examples">
                {autoFormatExamples.map((example) => (
                  <li key={example} className="quick-import-example mono">
                    {example}
                  </li>
                ))}
              </ul>
            </div>

            <div
              className={`file-drop-zone${isDragActive ? ' file-drop-zone--active' : ''}`}
              onDragEnter={handleDropZoneDragOver}
              onDragOver={handleDropZoneDragOver}
              onDragLeave={handleDropZoneDragLeave}
              onDrop={handleDropZoneDrop}
            >
              <Upload size={16} className="file-drop-zone__icon" aria-hidden="true" />
              <p className="file-drop-zone__hint">
                {t('拖入文本或配置文件自动识别', 'Drop a proxy list or config file here')}
              </p>
              <input
                ref={fileInputRef}
                id={quickFileInputId}
                type="file"
                accept=".txt,.conf,.yaml,.yml,.list"
                className="sr-only"
                aria-label={t(
                  '选择代理文件 (.txt / .yaml / .conf)',
                  'Choose proxy file (.txt / .yaml / .conf)',
                )}
                disabled={quickImporting}
                onChange={(e) => void handleFileInputChange(e)}
              />
              <button
                type="button"
                className="btn btn--sm"
                disabled={quickImporting}
                onClick={() => fileInputRef.current?.click()}
              >
                <FileText size={12} aria-hidden="true" />
                {t('选择文件 (.txt / .yaml / .conf)', 'Choose File (.txt / .yaml / .conf)')}
              </button>
              {quickLoadedFileName ? (
                <span className="badge mono quick-import-file-pill" title={quickLoadedFileName}>
                  {quickLoadedFileName}
                </span>
              ) : null}
            </div>
          </div>

          {/* Right column: Controls + Auto-Recognize Textarea + Action Row */}
          <div className="quick-import-workspace">
            <div className="quick-import-controls">
              <div className="quick-import-control">
                <label htmlFor={quickProtoId} className="quick-import-control-label">
                  {t('默认协议', 'Default Protocol')}
                </label>
                <select
                  id={quickProtoId}
                  aria-label={t('默认代理协议', 'Default Proxy Protocol')}
                  className="select select--compact"
                  value={quickDefaultProtocol}
                  disabled={quickImporting}
                  onChange={(e) =>
                    setQuickDefaultProtocol(e.target.value as DefaultProxyProtocol)
                  }
                >
                  <option value="socks5">SOCKS5</option>
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                  <option value="ssh">SSH</option>
                </select>
              </div>

              <div className="quick-import-control">
                <label htmlFor={quickSourceId} className="quick-import-control-label">
                  {t('分组名称', 'Group Name')}
                </label>
                <input
                  id={quickSourceId}
                  aria-label={t('代理来源名称', 'Proxy Source Name')}
                  className="input input--compact"
                  placeholder={t('代理池', 'Proxy Pool')}
                  maxLength={80}
                  value={resolvedQuickSourceName}
                  disabled={quickImporting}
                  onChange={(e) => setQuickSourceName(e.target.value)}
                />
              </div>

              <label htmlFor={quickDedupId} className="quick-import-dedup">
                <input
                  id={quickDedupId}
                  type="checkbox"
                  className="deck-checkbox"
                  checked={quickDedup}
                  disabled={quickImporting}
                  onChange={(e) => setQuickDedup(e.target.checked)}
                />
                <span>{t('校验重复项', 'Deduplicate')}</span>
              </label>
            </div>

            <textarea
              id={quickTextareaId}
              aria-label={t('批量粘贴代理 IP', 'Paste proxy list')}
              className="textarea textarea--mono quick-import-textarea"
              rows={5}
              spellCheck={false}
              disabled={quickImporting}
              placeholder={
                isEn
                  ? [
                      'Paste Webshare (ip:port:user:pass), ip:port{remark}, socks5://, vless://, Clash YAML, or HTTPS subscription:',
                      '198.51.100.10:8000:user01:pass01',
                      '203.0.113.20:1080{US-Static}',
                      'socks5://user01:pass01@198.51.100.11:8000#US-Residential',
                    ].join('\n')
                  : [
                      '粘贴 Webshare (ip:port:账号:密码)、ip:port{备注}、socks5://、vless://、Clash YAML 或 HTTPS 订阅：',
                      '198.51.100.10:8000:user01:pass01',
                      '203.0.113.20:1080{US-Static}',
                      'socks5://user01:pass01@198.51.100.11:8000#US-Residential',
                    ].join('\n')
              }
              value={quickInputText}
              onChange={(e) => {
                setQuickInputText(e.target.value);
                if (!e.target.value) {
                  setShowAllPreviewRows(false);
                }
                if (quickFileError) setQuickFileError(null);
              }}
            />

            {quickFileError ? (
              <div role="alert" className="alert alert--error">
                <AlertTriangle size={14} aria-hidden="true" />
                <span>{quickFileError}</span>
              </div>
            ) : null}

            <div className="quick-import-footer">
              <div className="quick-import-summary" aria-live="polite">
                {quickSummary.detectedKind === 'empty' ? (
                  <span className="field__hint">
                    {t(
                      '粘贴或拖入文件后立即自动识别，密码仅加密落盘',
                      'Instant auto-detection on paste or drop; credentials are encrypted at rest',
                    )}
                  </span>
                ) : quickSummary.detectedKind === 'proxy-lines' ? (
                  <>
                    <span
                      className={
                        quickSummary.validLines.length > 0 ? 'badge badge--ok' : 'badge'
                      }
                    >
                      {t(
                        `已识别 ${quickSummary.validLines.length} 条`,
                        `${quickSummary.validLines.length} Valid`,
                      )}
                    </span>
                    {quickSummary.duplicateLines.length > 0 ? (
                      <span className="badge badge--warn">
                        {t(
                          `重复 ${quickSummary.duplicateLines.length} 条`,
                          `${quickSummary.duplicateLines.length} Duplicate`,
                        )}
                      </span>
                    ) : null}
                    {quickSummary.invalidLines.length > 0 ? (
                      <span className="badge badge--err">
                        {t(
                          `无效 ${quickSummary.invalidLines.length} 条`,
                          `${quickSummary.invalidLines.length} Invalid`,
                        )}
                      </span>
                    ) : null}
                    {quickSummary.truncatedCount > 0 ? (
                      <span className="badge badge--warn">
                        {t(
                          `超出上限已截断 ${quickSummary.truncatedCount} 条`,
                          `Truncated ${quickSummary.truncatedCount} over limit`,
                        )}
                      </span>
                    ) : null}
                  </>
                ) : quickSummary.detectedKind === 'clash-yaml' ? (
                  <span className="badge badge--cyan">
                    {t('已自动识别为 Clash YAML', 'Detected Clash YAML')}
                  </span>
                ) : quickSummary.detectedKind === 'surge-conf' ? (
                  <span className="badge badge--cyan">
                    {t('已自动识别为 Surge 配置', 'Detected Surge Config')}
                  </span>
                ) : (
                  <span className="badge badge--cyan">
                    {t('已自动识别为 HTTPS 订阅链接', 'Detected HTTPS Subscription')}
                  </span>
                )}
              </div>

              <div className="toolbar-group">
                {quickInputText.length > 0 ? (
                  <button
                    type="button"
                    className="btn btn--sm"
                    disabled={quickImporting}
                    onClick={() => {
                      setQuickInputText('');
                      setShowAllPreviewRows(false);
                      setQuickLoadedFileName(null);
                      setQuickFileError(null);
                    }}
                  >
                    {t('清空', 'Clear')}
                  </button>
                ) : null}
                <button
                  type="button"
                  className="btn btn--primary"
                  disabled={!canQuickImport}
                  onClick={() => void handleQuickImportSubmit()}
                >
                  {quickImporting
                    ? t('导入中...', 'Importing...')
                    : quickSummary.detectedKind === 'proxy-lines' &&
                        quickSummary.validLines.length > 0
                      ? t(
                          `添加到代理池 (${quickSummary.validLines.length})`,
                          `Add to Pool (${quickSummary.validLines.length})`,
                        )
                      : t('添加到代理池', 'Add to Pool')}
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Live Auto-Recognition Preview Table (passwords strictly masked as ••••••) */}
        {quickSummary.allLines.length > 0 ? (
          <div
            tabIndex={0}
            role="region"
            aria-label={t('自动识别代理预览', 'Auto-Detected Proxy Preview')}
            className="quick-import-preview"
          >
            <table className="quick-import-preview__table">
              <thead>
                <tr>
                  <th scope="col">{t('代理类型', 'Type')}</th>
                  <th scope="col">{t('代理主机', 'Host')}</th>
                  <th scope="col">{t('代理端口', 'Port')}</th>
                  <th scope="col">{t('代理账号', 'Username')}</th>
                  <th scope="col">{t('代理密码', 'Password')}</th>
                  <th scope="col">{t('备注', 'Remark')}</th>
                  <th scope="col">{t('状态', 'Status')}</th>
                </tr>
              </thead>
              <tbody>
                {visiblePreviewLines.map((line) => (
                  <tr key={`preview-line-${line.lineNumber}`}>
                    <td>
                      {line.protocol ? (
                        <span className="badge badge--cyan">{formatPreviewProtocol(line)}</span>
                      ) : (
                        <span className="field__hint">—</span>
                      )}
                    </td>
                    <td className="mono">
                      {line.server ?? (
                        <span className="field__hint">
                          {t(`第 ${line.lineNumber} 行`, `Line ${line.lineNumber}`)}
                        </span>
                      )}
                    </td>
                    <td className="mono">
                      {line.port !== undefined ? String(line.port) : '—'}
                    </td>
                    <td className="mono">{line.username ? line.username : '—'}</td>
                    <td>
                      {line.password ? (
                        <span
                          className="password-mask"
                          aria-label={t('已隐藏密码', 'Masked password')}
                        >
                          ••••••
                        </span>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td>{line.remark ?? '—'}</td>
                    <td>
                      {line.status === 'valid' ? (
                        <span className="badge badge--ok">{t('有效', 'Valid')}</span>
                      ) : line.status === 'duplicate' ? (
                        <div className="badge-row">
                          <span
                            className="badge badge--warn"
                            title={isEn ? (line.reasonEn ?? line.reason) : line.reason}
                          >
                            {t('重复', 'Duplicate')}
                          </span>
                          {(isEn ? (line.reasonEn ?? line.reason) : line.reason) ? (
                            <span className="field__hint">
                              {isEn ? (line.reasonEn ?? line.reason) : line.reason}
                            </span>
                          ) : null}
                        </div>
                      ) : (
                        <div className="badge-row">
                          <span
                            className="badge badge--err"
                            title={isEn ? (line.reasonEn ?? line.reason) : line.reason}
                          >
                            {t('无效', 'Invalid')}
                          </span>
                          {(isEn ? (line.reasonEn ?? line.reason) : line.reason) ? (
                            <span className="field__hint">
                              {isEn ? (line.reasonEn ?? line.reason) : line.reason}
                            </span>
                          ) : null}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!showAllPreviewRows && quickSummary.allLines.length > INITIAL_RENDER_ROW_CAP ? (
              <div className="table-cap-footer">
                <span className="field__hint">
                  {t(
                    `当前仅预览前 ${INITIAL_RENDER_ROW_CAP} 条（共 ${quickSummary.allLines.length} 条）`,
                    `Showing first ${INITIAL_RENDER_ROW_CAP} of ${quickSummary.allLines.length} rows`,
                  )}
                </span>
                <button
                  type="button"
                  className="btn btn--sm"
                  onClick={() => setShowAllPreviewRows(true)}
                >
                  {isEn ? (
                    `Show all ${quickSummary.allLines.length} rows`
                  ) : (
                    <>
                      展开全部 {quickSummary.allLines.length} 条
                      <span className="sr-only">
                        {' '}
                        (Show all {quickSummary.allLines.length} rows)
                      </span>
                    </>
                  )}
                </button>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>

      {/* Section #2 — Clean Proxy List Table */}
      <div className="cell-stack proxy-pool-section" style={{ gap: '0.75rem' }}>
        <div className="toolbar">
          <div className="toolbar-group">
            <h2 className="card__title">
              {isEn ? (
                'Proxy Nodes'
              ) : (
                <>
                  已添加代理<span className="sr-only"> (Proxy Pool List)</span>
                </>
              )}
            </h2>
            <span className="badge">{proxiesState.nodes.length}</span>
          </div>

          {proxiesState.sources.length > 0 ? (
            <div
              className="proxy-sources-list"
              aria-label={t('代理来源分组', 'Proxy Sources')}
            >
              {proxiesState.sources.map((src) => {
                const isSubscriptionKind = src.kind === 'subscription-url';
                const isSubscription = isSubscriptionKind && Boolean(src.secretRefId);
                const isRefreshing = refreshingSourceId === src.id;
                const isDeleting = deletingSourceIds.has(src.id);
                const isUpdatingSource = updatingSourceIds.has(src.id);
                const currentAutoRefresh = src.autoRefreshMinutes ?? 0;
                const hasPresetInterval = AUTO_REFRESH_INTERVAL_OPTIONS.some(
                  (opt) => opt.minutes === currentAutoRefresh,
                );
                const quota = isSubscriptionKind ? (src.subscriptionQuota ?? null) : null;
                const usedBytes = quota
                  ? (quota.uploadBytes ?? 0) + (quota.downloadBytes ?? 0)
                  : 0;
                const totalBytes = quota?.totalBytes ?? null;
                const usedPercent =
                  totalBytes && totalBytes > 0
                    ? Math.max(0, Math.min(100, Math.round((usedBytes / totalBytes) * 1000) / 10))
                    : 0;
                const quotaTone =
                  usedPercent >= 90 ? 'err' : usedPercent >= 75 ? 'warn' : 'ok';
                const expireDateStr = quota
                  ? formatSubscriptionExpireDate(quota.expireAt)
                  : null;

                return (
                  <div
                    key={src.id}
                    className={
                      isSubscriptionKind
                        ? 'proxy-source-card proxy-source-card--subscription'
                        : 'proxy-source-card'
                    }
                    data-testid={`proxy-source-card-${src.id}`}
                  >
                    <div className="proxy-source-card__top">
                      <div className="badge-row">
                        <Server size={12} aria-hidden="true" />
                        <span className="proxy-source-card__name">{src.name}</span>
                        <span className="badge mono">{src.nodeCount}</span>
                        {src.lastRefreshError ? (
                          <span
                            className="badge badge--warn"
                            data-testid={`source-refresh-error-${src.id}`}
                            title={src.lastRefreshError}
                          >
                            <AlertTriangle size={11} aria-hidden="true" />
                            {t('刷新异常', 'Refresh Warning')}
                          </span>
                        ) : null}
                      </div>
                      <div className="toolbar-group">
                        {isSubscriptionKind ? (
                          <label className="proxy-source-card__autorefresh">
                            <Clock size={11} aria-hidden="true" />
                            <span className="sr-only">
                              {t(`自动刷新 ${src.name}`, `Auto-refresh ${src.name}`)}
                            </span>
                            <select
                              aria-label={t(`自动刷新 ${src.name}`, `Auto-refresh ${src.name}`)}
                              data-testid={`source-autorefresh-select-${src.id}`}
                              className="select select--compact proxy-source-card__select"
                              value={String(currentAutoRefresh)}
                              disabled={isUpdatingSource || isDeleting || isRefreshing}
                              onChange={(e) =>
                                void handleUpdateSourceAutoRefresh(
                                  src,
                                  Number.parseInt(e.target.value, 10),
                                )
                              }
                            >
                              {AUTO_REFRESH_INTERVAL_OPTIONS.map((opt) => (
                                <option key={opt.minutes} value={String(opt.minutes)}>
                                  {isEn ? opt.en : opt.zh}
                                </option>
                              ))}
                              {!hasPresetInterval ? (
                                <option value={String(currentAutoRefresh)}>
                                  {t(
                                    `每 ${currentAutoRefresh} 分钟 (${currentAutoRefresh})`,
                                    `Every ${currentAutoRefresh}m (${currentAutoRefresh})`,
                                  )}
                                </option>
                              ) : null}
                            </select>
                          </label>
                        ) : null}
                        {isSubscription ? (
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled={refreshingSourceId !== null || isDeleting}
                            onClick={() => void handleRefreshSource(src)}
                          >
                            <RefreshCw size={11} aria-hidden="true" />
                            {isRefreshing
                              ? t('刷新中...', 'Refreshing...')
                              : t('刷新订阅', 'Refresh')}
                            <span className="sr-only"> {src.name}</span>
                          </button>
                        ) : null}
                        <button
                          type="button"
                          className="btn btn--sm btn--danger"
                          aria-label={`Delete proxy source ${src.name}`}
                          disabled={isDeleting || isRefreshing}
                          onClick={() => void handleDeleteSource(src.id)}
                        >
                          <Trash2 size={11} aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {quota ? (
                      <div
                        className="proxy-source-card__quota"
                        data-testid={`source-quota-bar-${src.id}`}
                      >
                        <div className="proxy-source-card__quota-meta mono">
                          <span>
                            {t(
                              `已用 ${formatSubscriptionBytesGb(usedBytes)} / 总计 ${totalBytes !== null ? formatSubscriptionBytesGb(totalBytes) : '--'}`,
                              `Used ${formatSubscriptionBytesGb(usedBytes)} / Total ${totalBytes !== null ? formatSubscriptionBytesGb(totalBytes) : '--'}`,
                            )}
                          </span>
                          {expireDateStr ? (
                            <span>
                              {t(`到期 ${expireDateStr}`, `Expires ${expireDateStr}`)}
                            </span>
                          ) : null}
                        </div>
                        <progress
                          className={`cd-progress cd-progress--${quotaTone}`}
                          max={100}
                          value={usedPercent}
                          aria-label={`${src.name} subscription traffic usage ${usedPercent}%`}
                        />
                      </div>
                    ) : null}

                    {src.lastRefreshError ? (
                      <span className="proxy-source-card__err-detail mono">
                        {src.lastRefreshError}
                      </span>
                    ) : null}
                  </div>
                );
              })}
            </div>
          ) : null}
        </div>

        {/* Proxy Node Search, Protocol Filter Pills & Latency Sort Toolbar */}
        {proxiesState.nodes.length > 0 ? (
          <div className="proxy-filter-bar">
            <div className="toolbar-group">
              <div className="search-field search-field--clearable">
                <label htmlFor={proxySearchInputId} className="sr-only">
                  {t('搜索代理节点 (Search proxy nodes)', 'Search proxy nodes')}
                </label>
                <input
                  ref={proxySearchInputRef}
                  id={proxySearchInputId}
                  type="search"
                  className="input input--search"
                  placeholder={t(
                    '搜索节点名称 / 服务器 / 协议 / 端口...',
                    'Search node, host, protocol, or port...',
                  )}
                  value={nodeSearchQuery}
                  onChange={(e) => {
                    setNodeSearchQuery(e.target.value);
                    setShowAllProxyRows(false);
                  }}
                />
                {nodeSearchQuery.length > 0 ? (
                  <button
                    type="button"
                    className="proxy-search-clear"
                    aria-label={t('清除搜索 (Clear proxy search)', 'Clear proxy search')}
                    onClick={() => {
                      setNodeSearchQuery('');
                      setShowAllProxyRows(false);
                      proxySearchInputRef.current?.focus();
                    }}
                  >
                    <X size={12} aria-hidden="true" />
                  </button>
                ) : null}
              </div>

              <div
                className="segmented-control"
                role="group"
                aria-label={t(
                  '按协议筛选代理节点 (Filter proxy nodes by protocol)',
                  'Filter proxy nodes by protocol',
                )}
              >
                <button
                  type="button"
                  className="pill-btn"
                  aria-pressed={selectedProtocol === 'ALL'}
                  onClick={() => {
                    setSelectedProtocol('ALL');
                    setShowAllProxyRows(false);
                  }}
                >
                  {t(`全部 (${proxiesState.nodes.length})`, `All (${proxiesState.nodes.length})`)}
                </button>
                {protocolCounts.map(({ protocol, count }) => (
                  <button
                    key={protocol}
                    type="button"
                    className="pill-btn"
                    aria-pressed={selectedProtocol === protocol}
                    onClick={() => {
                      setSelectedProtocol(protocol);
                      setShowAllProxyRows(false);
                    }}
                  >
                    {PROTOCOL_DISPLAY_LABELS[protocol]} ({count})
                  </button>
                ))}
              </div>

              <div
                className="segmented-control"
                role="group"
                data-testid="proxy-health-filter-bar"
                aria-label={t(
                  '按健康状态筛选代理节点 (Filter proxy nodes by health)',
                  'Filter proxy nodes by health',
                )}
              >
                <button
                  type="button"
                  className="pill-btn"
                  aria-pressed={healthFilter === 'ALL'}
                  onClick={() => {
                    setHealthFilter('ALL');
                    setShowAllProxyRows(false);
                  }}
                >
                  {t('全部', 'All')}
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  aria-pressed={healthFilter === 'HEALTHY'}
                  onClick={() => {
                    setHealthFilter('HEALTHY');
                    setShowAllProxyRows(false);
                  }}
                >
                  {t(
                    `健康 (<800ms) (${healthStats.healthy})`,
                    `Healthy (<800ms) (${healthStats.healthy})`,
                  )}
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  aria-pressed={healthFilter === 'FAILED'}
                  onClick={() => {
                    setHealthFilter('FAILED');
                    setShowAllProxyRows(false);
                  }}
                >
                  {t(
                    `异常/超时 (${healthStats.failed})`,
                    `Failed / Timeout (${healthStats.failed})`,
                  )}
                </button>
                <button
                  type="button"
                  className="pill-btn"
                  aria-pressed={healthFilter === 'UNPROBED'}
                  onClick={() => {
                    setHealthFilter('UNPROBED');
                    setShowAllProxyRows(false);
                  }}
                >
                  {t(`未测速 (${healthStats.unprobed})`, `Unprobed (${healthStats.unprobed})`)}
                </button>
              </div>
            </div>

            <div className="toolbar-group">
              {healthStats.failedNodeIds.length > 0 ? (
                <button
                  type="button"
                  className="btn btn--sm"
                  data-testid="retry-failed-nodes-btn"
                  disabled={probing}
                  onClick={() => void handleRetryFailedNodes(healthStats.failedNodeIds)}
                >
                  <RefreshCw size={12} aria-hidden="true" />
                  {isEn ? (
                    `Retry Failed (${healthStats.failedNodeIds.length})`
                  ) : (
                    <>
                      重测异常节点 ({healthStats.failedNodeIds.length})
                      <span className="sr-only"> (Retry Failed)</span>
                    </>
                  )}
                </button>
              ) : null}
              <button
                type="button"
                className="pill-btn proxy-sort-btn"
                aria-pressed={sortByLatency}
                onClick={handleToggleSortByLatency}
              >
                <ArrowUpDown size={12} aria-hidden="true" />
                {t('按延迟排序', 'Sort by Latency')}
              </button>
              <span className="badge">
                {t(
                  `显示 ${displayedNodes.length} / ${proxiesState.nodes.length}`,
                  `Showing ${displayedNodes.length} / ${proxiesState.nodes.length}`,
                )}
              </span>
            </div>
            <p role="status" aria-live="polite" className="sr-only">
              {sortAnnouncement}
            </p>
          </div>
        ) : null}

        {/* Proxy Nodes Table */}
        <div
          tabIndex={0}
          role="region"
          aria-label="Proxy Pool Nodes"
          className="table-wrapper"
        >
          <table className="deck-table deck-table--proxies">
            <thead>
              <tr>
                <th scope="col">
                  {isEn ? (
                    'Node Name'
                  ) : (
                    <>
                      节点名称<span className="sr-only"> (Node Name)</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Protocol'
                  ) : (
                    <>
                      协议<span className="sr-only"> (Protocol)</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Endpoint'
                  ) : (
                    <>
                      服务器与端口<span className="sr-only"> (Endpoint)</span>
                    </>
                  )}
                </th>
                <th scope="col">
                  {isEn ? (
                    'Transport & TLS'
                  ) : (
                    <>
                      传输与 TLS<span className="sr-only"> (Transport)</span>
                    </>
                  )}
                </th>
                <th scope="col" aria-sort={sortByLatency ? 'ascending' : undefined}>
                  {isEn ? (
                    'TCP Latency'
                  ) : (
                    <>
                      TCP 延迟<span className="sr-only"> (Latency)</span>
                    </>
                  )}
                </th>
              </tr>
            </thead>
            <tbody>
              {proxiesState.nodes.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '2.25rem 1.5rem' }}>
                    <div className="cell-stack" style={{ alignItems: 'center', gap: '0.625rem' }}>
                      <div className="empty-state__icon" aria-hidden="true">
                        <Server size={22} />
                      </div>
                      <strong className="empty-state__title">
                        {t('暂无代理节点', 'No Proxy Nodes Yet')}
                      </strong>
                      <span className="empty-state__desc">
                        {t(
                          '在上方粘贴代理 IP 列表或拖入文件自动识别，也可使用右上角「手动节点」或「订阅导入」。',
                          'Paste proxy lines or drop a file above for auto-detection, or use Manual Proxy / Import Subscription.',
                        )}
                      </span>
                    </div>
                  </td>
                </tr>
              ) : displayedNodes.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: '2rem' }}>
                    <div className="cell-stack" style={{ alignItems: 'center', gap: '0.5rem' }}>
                      <span role="status" aria-live="polite">
                        {isEn ? (
                          'No proxy nodes match the current search or protocol filter.'
                        ) : (
                          <>
                            没有匹配的代理节点
                            <span className="sr-only">
                              {' '}
                              (No proxy nodes match the current search or protocol filter).
                            </span>
                          </>
                        )}
                      </span>
                      <button
                        type="button"
                        className="btn btn--sm"
                        onClick={() => {
                          setNodeSearchQuery('');
                          setSelectedProtocol('ALL');
                          setHealthFilter('ALL');
                        }}
                      >
                        {t('重置筛选', 'Reset Filters')}
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                visibleProxyNodes.map((node) => {
                  const ipClassPill = formatNodeIpClassPill(node.ipClass, isEn);
                  const hasGeoMeta = Boolean(node.verifiedCountryCode || node.verifiedTimezone);
                  return (
                    <tr key={node.id}>
                      <th scope="row">
                        <div className="cell-stack" style={{ gap: '0.25rem' }}>
                          <span>{node.name}</span>
                          {hasGeoMeta || ipClassPill ? (
                            <div className="badge-row">
                              {hasGeoMeta ? (
                                <span
                                  className="badge badge--ok mono"
                                  data-testid={`node-verified-geo-${node.id}`}
                                  title={
                                    node.verifiedExitIp
                                      ? `Verified Exit IP: ${node.verifiedExitIp}`
                                      : undefined
                                  }
                                >
                                  <Globe size={10} aria-hidden="true" />
                                  {[node.verifiedCountryCode, node.verifiedTimezone]
                                    .filter(Boolean)
                                    .join(' · ')}
                                </span>
                              ) : null}
                              {ipClassPill ? (
                                <span
                                  className={
                                    ipClassPill.warn
                                      ? 'ip-class-pill ip-class-pill--warn'
                                      : 'ip-class-pill'
                                  }
                                  data-testid={`node-ip-class-${node.id}`}
                                  title={[node.ispOrg, node.ipClass, node.reputationRisk]
                                    .filter(Boolean)
                                    .join(' · ')}
                                >
                                  {ipClassPill.label}
                                </span>
                              ) : null}
                            </div>
                          ) : null}
                        </div>
                      </th>
                    <td data-label={t('协议', 'Protocol')}>
                      <span className="badge badge--cyan">{node.protocol.toUpperCase()}</span>
                    </td>
                    <td data-label={t('服务器与端口', 'Endpoint')}>
                      <span className="mono">
                        {node.server}:{node.port}
                      </span>
                    </td>
                    <td data-label={t('传输与 TLS', 'Transport')}>
                      <div className="badge-row">
                        <span className="badge">{node.transport.toUpperCase()}</span>
                        {node.tls ? (
                          <span className="badge badge--ok">
                            <ShieldCheck size={11} aria-hidden="true" /> TLS
                            {node.sni ? ` · ${node.sni}` : ''}
                          </span>
                        ) : (
                          <span className="badge">{t('明文', 'Plain')}</span>
                        )}
                      </div>
                    </td>
                    <td data-label={t('TCP 延迟', 'Latency')}>
                      {node.latencyMs !== null ? (
                        <span
                          className={
                            node.latencyMs < 150 ? 'badge badge--ok' : 'badge badge--warn'
                          }
                        >
                          {node.latencyMs} ms
                        </span>
                      ) : node.lastError ? (
                        /skipped direct tcp probe/i.test(node.lastError) ? (
                          <span className="badge badge--cyan" title={node.lastError}>
                            {t('防关联跳过', 'Chain Hop')}
                          </span>
                        ) : (
                          <span className="badge badge--err" title={node.lastError}>
                            {t('超时', 'Timeout')}
                          </span>
                        )
                      ) : (
                        <span className="badge">{t('未测速', 'Unprobed')}</span>
                      )}
                    </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
          {!showAllProxyRows && displayedNodes.length > INITIAL_RENDER_ROW_CAP ? (
            <div className="table-cap-footer">
              <span className="field__hint">
                {t(
                  `当前仅显示前 ${INITIAL_RENDER_ROW_CAP} 条（共 ${displayedNodes.length} 条）`,
                  `Showing first ${INITIAL_RENDER_ROW_CAP} of ${displayedNodes.length} rows`,
                )}
              </span>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => setShowAllProxyRows(true)}
              >
                {isEn ? (
                  `Show all ${displayedNodes.length} rows`
                ) : (
                  <>
                    展开全部 {displayedNodes.length} 条
                    <span className="sr-only"> (Show all {displayedNodes.length} rows)</span>
                  </>
                )}
              </button>
            </div>
          ) : null}
        </div>
      </div>

      {/* Section #3 — Collapsed-by-Default Advanced Disclosures */}
      <div className="cell-stack" style={{ gap: '0.75rem' }}>
        {/* 1. Multi-Hop Chain Studio */}
        <details className="card deck-disclosure">
          <summary className="deck-disclosure__summary">
            <span className="deck-disclosure__label">
              <Link2 size={15} aria-hidden="true" />
              <span>
                {isEn ? (
                  'Multi-Hop Proxy Chains (Advanced)'
                ) : (
                  <>
                    多跳链式代理（进阶）
                    <span className="sr-only">
                      {' '}
                      · 链式代理工坊 (Multi-Hop dialer-proxy Chain Studio)
                    </span>
                  </>
                )}
              </span>
            </span>
            <span className="badge badge--cyan">
              {t(
                `${proxiesState.chains.length} 条生效链路`,
                `${proxiesState.chains.length} Active Chains`,
              )}
            </span>
          </summary>

          <div className="deck-disclosure__body">
            <div className="toolbar">
              <span className="field__hint">
                {t(
                  '按顺序选择 2 至 5 个节点（中转 Relay → 落地 Exit），自动编译 Mihomo dialer-proxy 链路',
                  'Select 2 to 5 ordered nodes (Relay → Exit) to compile a Mihomo dialer-proxy chain',
                )}
              </span>
              <button
                type="button"
                className="btn btn--sm"
                disabled={hopIds.length >= 5}
                onClick={handleAddHopSlot}
              >
                <Plus size={12} aria-hidden="true" />
                {isEn ? (
                  `Add Hop (${hopIds.length}/5)`
                ) : (
                  <>
                    添加跳点 ({hopIds.length}/5)<span className="sr-only"> (+ Add Hop)</span>
                  </>
                )}
              </button>
            </div>

            <div className="grid-3">
              <div className="field">
                <label htmlFor="chain-name" className="field__label">
                  {isEn ? (
                    'Chain Name'
                  ) : (
                    <>
                      链路名称<span className="sr-only"> (Chain Name)</span>
                    </>
                  )}
                </label>
                <input
                  id="chain-name"
                  className="input"
                  placeholder="e.g. SG-Relay -> US-Residential-Exit"
                  value={chainName}
                  onChange={(e) => setChainName(e.target.value)}
                />
              </div>

              {hopIds.map((hopVal, idx) => {
                const isFirst = idx === 0;
                const isLast = idx === hopIds.length - 1;
                const hopLabel = isFirst
                  ? t('第 1 跳：中转入口', 'Hop 1 · Relay Entry')
                  : isLast
                    ? t(`第 ${idx + 1} 跳：落地出口`, `Hop ${idx + 1} · Exit Node`)
                    : t(`第 ${idx + 1} 跳：中间中转`, `Hop ${idx + 1} · Transit Relay`);
                const placeholderText = isFirst
                  ? t('-- 选择中转节点 --', '-- Select Relay Node --')
                  : isLast
                    ? t('-- 选择落地节点 --', '-- Select Exit Node --')
                    : t(`-- 选择第 ${idx + 1} 跳中转节点 --`, `-- Select Hop ${idx + 1} Node --`);

                return (
                  <div key={`hop-slot-${idx}`} className="field">
                    <label htmlFor={`chain-hop-${idx}`} className="field__label">
                      {hopLabel}
                    </label>
                    <div className="toolbar-group" style={{ flexWrap: 'nowrap' }}>
                      <select
                        id={`chain-hop-${idx}`}
                        className="select"
                        value={hopVal}
                        onChange={(e) => {
                          const next = [...hopIds];
                          next[idx] = e.target.value;
                          setHopIds(next);
                        }}
                      >
                        <option value="">{placeholderText}</option>
                        {chainHopOptions}
                      </select>
                      {hopIds.length > 2 ? (
                        <button
                          type="button"
                          className="btn btn--sm btn--danger"
                          aria-label={`Remove hop ${idx + 1}`}
                          onClick={() => handleRemoveHopSlot(idx)}
                        >
                          <Trash2 size={12} aria-hidden="true" />
                        </button>
                      ) : null}
                      {isLast ? (
                        <button
                          type="button"
                          className="btn btn--primary"
                          disabled={savingChain}
                          onClick={() => void handleSaveChain()}
                        >
                          {savingChain ? (
                            t('保存中...', 'Saving...')
                          ) : isEn ? (
                            'Save Chain'
                          ) : (
                            <>
                              合成链路<span className="sr-only"> (Save Chain)</span>
                            </>
                          )}
                        </button>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>

            {proxiesState.chains.length > 0 ? (
              <div className="cell-stack">
                {proxiesState.chains.map((chain) => (
                  <div key={chain.id} className="check-row">
                    <div className="cell-stack">
                      <div className="badge-row">
                        <strong>{chain.name}</strong>
                        <span className="badge badge--cyan">
                          {t(`${chain.hopNodeIds.length} 跳`, `${chain.hopNodeIds.length} Hops`)}
                        </span>
                      </div>
                      <div className="badge-row">
                        {chain.hopNodeIds.map((hopId, idx) => (
                          <span key={`${hopId}-${idx}`} className="badge-row">
                            <span className="badge mono">
                              {idx === 0
                                ? t('中转: ', 'Relay: ')
                                : idx === chain.hopNodeIds.length - 1
                                  ? t('出口: ', 'Exit: ')
                                  : t(`第 ${idx + 1} 跳: `, `Hop ${idx + 1}: `)}
                              {resolveNodeName(hopId)}
                            </span>
                            {idx < chain.hopNodeIds.length - 1 ? (
                              <ArrowRight size={12} aria-hidden="true" />
                            ) : null}
                          </span>
                        ))}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn--sm btn--danger"
                      disabled={deletingChainIds.has(chain.id)}
                      onClick={() => void handleDeleteChain(chain.id)}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                      {t('删除链路', 'Delete Chain')}
                    </button>
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        </details>

        {/* 2. Local Proxy Client Discovery */}
        <details className="card deck-disclosure">
          <summary className="deck-disclosure__summary">
            <span className="deck-disclosure__label">
              <Radar size={15} aria-hidden="true" />
              <span>
                {isEn ? (
                  'Local Proxy Client Discovery'
                ) : (
                  <>
                    本机代理软件只读发现<span className="sr-only"> (Auto-Discover Local Clients)</span>
                  </>
                )}
              </span>
            </span>
            <span className="badge">
              Clash Verge Rev · Mihomo Party · ClashX · Surge · FlClash
            </span>
          </summary>

          <div className="deck-disclosure__body">
            <div className="toolbar">
              <span className="field__hint">
                {t(
                  '仅以只读模式扫描常见本地代理客户端配置文件，绝不修改原客户端配置或篡改系统代理设置。',
                  'Scans common local proxy client configs strictly read-only without modifying client files or system proxy settings.',
                )}
              </span>
              <button
                type="button"
                className="btn btn--sm btn--primary"
                disabled={scanningLocal}
                onClick={() => void handleScanLocalClients()}
              >
                <Radar size={13} aria-hidden="true" />
                {scanningLocal ? (
                  t('扫描中...', 'Scanning...')
                ) : isEn ? (
                  'Scan Local Clients'
                ) : (
                  <>
                    扫描本机配置<span className="sr-only"> (Scan Local Clients)</span>
                  </>
                )}
              </button>
            </div>

            {hasScannedLocal ? (
              discoveredClients.length === 0 ? (
                <div role="status" className="alert alert--info">
                  <span>
                    {t(
                      '未在默认目录发现已知代理客户端配置文件，可直接使用上方自动识别粘贴区导入。',
                      'No known local proxy client configs found in default folders; paste or drop files above instead.',
                    )}
                  </span>
                </div>
              ) : (
                <div className="cell-stack">
                  {discoveredClients.map((client) => (
                    <div key={client.id} className="check-row">
                      <div className="cell-stack">
                        <div className="badge-row">
                          <strong>{client.clientName}</strong>
                          <span className="badge badge--cyan">{client.profileName}</span>
                          <span className="badge mono">{client.format}</span>
                          {client.importable ? (
                            <span className="badge badge--ok">
                              {t(
                                `~${client.estimatedNodeCount} 个节点`,
                                `~${client.estimatedNodeCount} Nodes`,
                              )}
                            </span>
                          ) : null}
                        </div>
                        <span className="field__hint mono">{redactDisplayHomePath(client.configPath)}</span>
                        {client.reason ? (
                          <span className="field__hint">{client.reason}</span>
                        ) : null}
                      </div>

                      <div className="toolbar-group">
                        {client.importable ? (
                          <button
                            type="button"
                            className="btn btn--sm btn--primary"
                            disabled={importingClientId === client.id}
                            onClick={() => void handleImportLocalClient(client)}
                          >
                            <Download size={12} aria-hidden="true" />
                            {importingClientId === client.id ? (
                              t('导入中...', 'Importing...')
                            ) : isEn ? (
                              'Import'
                            ) : (
                              <>
                                导入<span className="sr-only"> (Import)</span>
                              </>
                            )}
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn--sm"
                            disabled
                            title={
                              client.reason ??
                              (client.format === 'encrypted-unsupported'
                                ? t(
                                    '加密配置不支持直接读取',
                                    'Encrypted configuration cannot be read directly',
                                  )
                                : t('该配置无法导入', 'Configuration cannot be imported'))
                            }
                          >
                            {client.format === 'encrypted-unsupported' ? (
                              <>
                                <Lock size={12} aria-hidden="true" />
                                {t('加密配置 · 不支持直读', 'Encrypted · Not Readable')}
                              </>
                            ) : (
                              <>
                                <AlertTriangle size={12} aria-hidden="true" />
                                {client.reason ?? t('不可导入', 'Not Importable')}
                              </>
                            )}
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )
            ) : (
              <span className="field__hint">
                {t(
                  '点击「扫描本机配置」立即发现本机 Clash Verge Rev、Mihomo Party、ClashX、Surge 与 FlClash 配置文件。',
                  'Click Scan Local Clients to discover Clash Verge Rev, Mihomo Party, ClashX, Surge, and FlClash configs.',
                )}
              </span>
            )}
          </div>
        </details>

        {/* 3. Mihomo Core & Fallback Engine */}
        <details
          className="card deck-disclosure"
          aria-label="Mihomo Core Status and Install Guide"
        >
          <summary className="deck-disclosure__summary">
            <span className="deck-disclosure__label">
              <Terminal size={15} aria-hidden="true" />
              <span>
                {isEn ? (
                  'Mihomo Core & Fallback Engine'
                ) : (
                  <>
                    Mihomo 代理内核与回退引擎
                    <span className="sr-only"> (Mihomo Core &amp; Fallback Engine)</span>
                  </>
                )}
              </span>
            </span>
            <span className="badge-row">
              {mihomoInfo ? (
                mihomoInfo.installed ? (
                  <span className="badge badge--ok">
                    {t('Mihomo 内核已安装', 'Mihomo Core Installed')}
                  </span>
                ) : (
                  <span className="badge badge--cyan">
                    {t('Pure-Node HTTP/SOCKS5 已就绪', 'Pure-Node HTTP/SOCKS5 Ready')}
                  </span>
                )
              ) : (
                <span className="badge">{t('检测中...', 'Checking...')}</span>
              )}
              {mihomoInfo ? (
                <span className="badge mono">
                  {mihomoInfo.platform}/{mihomoInfo.arch}
                </span>
              ) : null}
            </span>
          </summary>

          <div className="deck-disclosure__body">
            {mihomoInstallError ? (
              <div role="alert" className="alert alert--error">
                <AlertTriangle size={14} aria-hidden="true" />
                <span>{mihomoInstallError}</span>
              </div>
            ) : null}

            {typeof api.installMihomoBinary === 'function' ? (
              <div className="toolbar-group">
                <button
                  type="button"
                  data-testid="one-click-install-mihomo-btn"
                  className={
                    mihomoInfo?.installed || proxiesState.mihomoBinaryPath
                      ? 'btn btn--sm'
                      : 'btn btn--sm btn--primary'
                  }
                  disabled={installingMihomo || installingOfficialMihomo}
                  onClick={() => void handleOneClickInstallMihomo()}
                >
                  <Download size={13} aria-hidden="true" />
                  {installingOfficialMihomo
                    ? t(
                        '正在安装官方 Mihomo (v1.19.10)...',
                        'Installing Official Mihomo (v1.19.10)...',
                      )
                    : mihomoInfo?.installed || proxiesState.mihomoBinaryPath
                      ? t(
                          '一键重装/更新官方 Mihomo (v1.19.10)',
                          'Reinstall Official Mihomo (v1.19.10)',
                        )
                      : t(
                          '一键自动安装 Mihomo 内核 (v1.19.10 · 免填校验码)',
                          '1-Click Install Mihomo Core (v1.19.10)',
                        )}
                </button>
              </div>
            ) : null}

            {mihomoInfo ? (
              mihomoInfo.installed && mihomoInfo.binaryPath ? (
                <div className="badge-row">
                  <span className="field__hint">{t('内核路径:', 'Binary Path:')}</span>
                  <code className="badge badge--ok mono">{redactDisplayHomePath(mihomoInfo.binaryPath)}</code>
                </div>
              ) : (
                <div className="cell-stack" style={{ gap: '0.5rem' }}>
                  <div className="badge-row">
                    <span className="badge badge--warn">
                      {t(
                        '未安装 Mihomo（VLESS/Trojan/Hysteria2 可选安装）',
                        'Mihomo Not Installed (Optional for VLESS/Trojan/Hysteria2)',
                      )}
                    </span>
                    <span className="badge badge--cyan">
                      {t(
                        'Pure-Node HTTP/SOCKS5 回退桥接已激活',
                        'Pure-Node HTTP/SOCKS5 Bridge Fallback Active',
                      )}
                    </span>
                  </div>
                  <div className="badge-row">
                    {mihomoInfo.brewCommand ? (
                      <>
                        <span className="field__hint">
                          {t('Homebrew 推荐安装命令:', 'Homebrew Install:')}
                        </span>
                        <code className="badge badge--cyan mono">{mihomoInfo.brewCommand}</code>
                        <button
                          type="button"
                          className="btn btn--sm"
                          onClick={() => void handleCopyBrew(mihomoInfo.brewCommand!)}
                        >
                          {copiedBrew ? (
                            <>
                              <Check size={11} aria-hidden="true" /> {t('已复制', 'Copied')}
                            </>
                          ) : (
                            <>
                              <Copy size={11} aria-hidden="true" /> {t('复制命令', 'Copy Command')}
                            </>
                          )}
                        </button>
                      </>
                    ) : null}
                    <span className="field__hint">{t('推荐安装包:', 'Release Asset:')}</span>
                    <code className="badge mono">{mihomoInfo.recommendedAssetName}</code>
                    <span className="field__hint">{t('目标安装路径:', 'Target Path:')}</span>
                    <code className="badge mono">{redactDisplayHomePath(mihomoInfo.targetInstallPath)}</code>
                  </div>
                  {mihomoInfo.recommendedReleaseUrl ? (
                    <div className="badge-row">
                      <span className="field__hint">{t('官方发布页:', 'Official Releases URL:')}</span>
                      <code className="badge mono">{mihomoInfo.recommendedReleaseUrl}</code>
                    </div>
                  ) : null}
                  <span className="field__hint">
                    {t(
                      '未安装 Mihomo 时，HTTP / SOCKS5 节点依然由内置 Pure-Node Fail-Closed Bridge 无缝承载；安装 Mihomo 后可解锁 VLESS / VMess / Trojan / Hysteria2 / 多跳 dialer-proxy。',
                      'Without Mihomo, HTTP and SOCKS5 nodes run seamlessly via the built-in Pure-Node fail-closed bridge. Install Mihomo to unlock VLESS, VMess, Trojan, Hysteria2, and multi-hop dialer-proxy.',
                    )}
                  </span>
                  {typeof api.installMihomoBinary === 'function' ? (
                    <div
                      className="cell-stack"
                      style={{ gap: '0.5rem', marginBlockStart: '0.25rem' }}
                      aria-label="SHA-256 Verified Mihomo Installer"
                    >
                      <div className="grid-2">
                        <div className="field">
                          <label htmlFor={mihomoShaInputId} className="field__label">
                            {t('SHA-256 校验摘要（64 位十六进制）', 'SHA-256 Digest (64 hex chars)')}
                          </label>
                          <input
                            id={mihomoShaInputId}
                            className="input input--mono"
                            placeholder={t(
                              '粘贴 MetaCubeX/mihomo 官方发布的 64 位十六进制 SHA-256 摘要',
                              '64-hex SHA-256 digest from official MetaCubeX/mihomo release',
                            )}
                            value={mihomoExpectedSha256}
                            onChange={(e) => {
                              setMihomoExpectedSha256(e.target.value);
                              if (mihomoInstallError) setMihomoInstallError(null);
                            }}
                            disabled={installingMihomo || installingOfficialMihomo}
                            maxLength={64}
                            spellCheck={false}
                          />
                          <span className="field__hint">
                            {t(
                              '安全策略强制要求 64 位十六进制 SHA-256 摘要，安装前执行常量时间完整性校验。',
                              'Requires an exact 64-character hex SHA-256 digest verified in constant time before install.',
                            )}
                          </span>
                        </div>
                        <div className="field">
                          <label htmlFor={mihomoUrlInputId} className="field__label">
                            {t(
                              'Mihomo Release 下载链接（可选 HTTPS）',
                              'Mihomo Release URL (Optional HTTPS)',
                            )}
                          </label>
                          <div className="toolbar-group" style={{ flexWrap: 'nowrap' }}>
                            <input
                              id={mihomoUrlInputId}
                              className="input input--mono"
                              placeholder={`https://github.com/MetaCubeX/mihomo/releases/download/.../${mihomoInfo.recommendedAssetName}`}
                              value={mihomoDownloadUrl}
                              onChange={(e) => {
                                setMihomoDownloadUrl(e.target.value);
                                if (mihomoInstallError) setMihomoInstallError(null);
                              }}
                              disabled={installingMihomo || installingOfficialMihomo}
                              spellCheck={false}
                            />
                            <button
                              type="button"
                              className="btn btn--sm btn--primary"
                              disabled={installingMihomo || installingOfficialMihomo}
                              onClick={() => void handleInstallMihomo()}
                            >
                              <Download size={12} aria-hidden="true" />
                              {installingMihomo
                                ? t('校验安装中...', 'Installing...')
                                : t('校验并安装 Mihomo', 'Verify & Install Mihomo')}
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  ) : null}
                </div>
              )
            ) : (
              <span className="field__hint">
                {t(
                  '正在检测本机 Mihomo 二进制状态与 Pure-Node HTTP/SOCKS5 回退引擎...',
                  'Checking local Mihomo binary and Pure-Node HTTP/SOCKS5 fallback engine...',
                )}
              </span>
            )}
          </div>
        </details>
      </div>

      {/* Import YAML / Surge / URI / Subscription Modal */}
      <ModalDialog
        open={importModalOpen}
        disableClose={importing}
        title={t('导入代理池配置', 'Import Proxy Pool Config')}
        subtitle={t(
          '凭据与订阅链接将在落盘时通过 SecretVault (AES-256-GCM / OS DPAPI) 自动加密',
          'Credentials and subscription URLs are encrypted at rest via SecretVault (AES-256-GCM / OS DPAPI)',
        )}
        onClose={() => {
          setImportModalError(null);
          setImportModalOpen(false);
        }}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={importing}
              onClick={() =>
                setContentOrUrl(
                  importKind === 'surge-import' ? SAMPLE_SURGE_TEMPLATE : SAMPLE_URI_TEMPLATE,
                )
              }
            >
              {importKind === 'surge-import'
                ? t('填入 Surge 示例模板', 'Fill Surge Example')
                : t('填入示例 URI 模板', 'Fill Sample URIs')}
            </button>
            <button
              type="button"
              className="btn"
              disabled={importing}
              onClick={() => {
                setImportModalError(null);
                setImportModalOpen(false);
              }}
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
              disabled={importing}
              onClick={() => void handleImportSubmit()}
            >
              {importing ? (
                t('解析导入中...', 'Importing...')
              ) : isEn ? (
                'Import Nodes'
              ) : (
                <>
                  确认导入<span className="sr-only"> (Import Nodes)</span>
                </>
              )}
            </button>
          </>
        }
      >
        {importModalError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{importModalError}</span>
          </div>
        ) : null}

        <div className="grid-2">
          <div className="field">
            <label htmlFor="imp-name" className="field__label">
              {t('来源名称', 'Source Name')}
            </label>
            <input
              id="imp-name"
              className="input"
              value={sourceName}
              onChange={(e) => setSourceName(e.target.value)}
              autoFocus
              data-autofocus="true"
            />
          </div>
          <div className="field">
            <label htmlFor="imp-kind" className="field__label">
              {t('导入格式', 'Import Format')}
            </label>
            <select
              id="imp-kind"
              className="select"
              value={importKind}
              onChange={(e) =>
                setImportKind(e.target.value as ImportProxyContentInput['kind'])
              }
            >
              <option value="uri-list">
                {t(
                  'Base64 / 分享链接列表 (vless/vmess/trojan/ss/hy2/socks5)',
                  'Base64 / Share URI List (vless/vmess/trojan/ss/hy2/socks5)',
                )}
              </option>
              <option value="yaml-import">
                {t('Clash / Mihomo YAML 粘贴', 'Clash / Mihomo YAML')}
              </option>
              <option value="surge-import">
                {t('Surge (.conf) 配置粘贴', 'Surge (.conf) Config')}
              </option>
              <option value="subscription-url">
                {t('HTTPS 远程订阅 URL (Strict https://)', 'HTTPS Subscription URL (Strict https://)')}
              </option>
            </select>
          </div>
        </div>

        <div className="field">
          <label htmlFor="imp-content" className="field__label">
            {importKind === 'subscription-url'
              ? t('HTTPS 订阅地址', 'HTTPS Subscription URL')
              : importKind === 'surge-import'
                ? t('Surge (.conf) [Proxy] 配置内容', 'Surge (.conf) [Proxy] Content')
                : t('节点内容（粘贴 YAML / Base64 / 分享链接）', 'Node Content (YAML / Base64 / Share URIs)')}
          </label>
          <textarea
            id="imp-content"
            className="textarea textarea--mono"
            placeholder={
              importKind === 'subscription-url'
                ? 'https://sub.provider.example.com/api/v1/client/subscribe?token=...'
                : importKind === 'surge-import'
                  ? SAMPLE_SURGE_TEMPLATE
                  : SAMPLE_URI_TEMPLATE
            }
            value={contentOrUrl}
            onChange={(e) => setContentOrUrl(e.target.value)}
          />
        </div>
      </ModalDialog>

      {/* Manual Proxy Node Modal */}
      <ModalDialog
        open={manualModalOpen}
        disableClose={savingManual}
        title={t('添加手动代理节点', 'Add Manual Proxy Node')}
        subtitle={t(
          '支持静态住宅 ISP HTTP / SOCKS5 / SSH / Trojan / VLESS 节点直连绑定',
          'Add static residential HTTP, SOCKS5, SSH, Trojan, or VLESS proxy nodes',
        )}
        onClose={closeAndResetManualModal}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={savingManual}
              onClick={closeAndResetManualModal}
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
              disabled={savingManual}
              onClick={() => void handleAddManualSubmit()}
            >
              {savingManual ? (
                t('保存中...', 'Saving...')
              ) : isEn ? (
                'Add Node'
              ) : (
                <>
                  保存节点<span className="sr-only"> (Add Node)</span>
                </>
              )}
            </button>
          </>
        }
      >
        {manualModalError ? (
          <div role="alert" className="alert alert--error">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{manualModalError}</span>
          </div>
        ) : null}

        <div className="grid-2">
          <div className="field">
            <label htmlFor="man-name" className="field__label">
              {t('节点名称', 'Node Name')}
            </label>
            <input
              id="man-name"
              className="input"
              placeholder="US-Comcast-Static-01"
              value={manualName}
              onChange={(e) => setManualName(e.target.value)}
              autoFocus
              data-autofocus="true"
            />
          </div>
          <div className="field">
            <label htmlFor="man-proto" className="field__label">
              {t('协议类型', 'Protocol')}
            </label>
            <select
              id="man-proto"
              className="select"
              value={manualProtocol}
              onChange={(e) => setManualProtocol(e.target.value as ProxyProtocol)}
            >
              <option value="socks5">SOCKS5</option>
              <option value="http">HTTP / HTTPS CONNECT</option>
              <option value="vless">VLESS</option>
              <option value="trojan">Trojan</option>
              <option value="ssh">SSH Tunnel</option>
            </select>
          </div>
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor="man-server" className="field__label">
              {t('服务器地址', 'Server Host / IP')}
            </label>
            <input
              id="man-server"
              className="input input--mono"
              placeholder="198.51.100.10"
              value={manualServer}
              onChange={(e) => setManualServer(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="man-port" className="field__label">
              {t('端口', 'Port')}
            </label>
            <input
              id="man-port"
              type="number"
              min={1}
              max={65535}
              className="input input--mono"
              value={manualPort}
              onChange={(e) => setManualPort(e.target.value)}
            />
          </div>
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor="man-user" className="field__label">
              {manualProtocol === 'vless'
                ? t('UUID（VLESS 用户 ID · 加密存储）', 'UUID (VLESS User ID · Encrypted)')
                : t('用户名（可选）', 'Username (Optional)')}
            </label>
            <input
              id="man-user"
              className="input input--mono"
              placeholder={
                manualProtocol === 'vless' ? 'e.g. 3b219a01-9f30-4e82-9a11-77a9e0011223' : ''
              }
              value={manualUsername}
              onChange={(e) => setManualUsername(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="man-pass" className="field__label">
              {t('密码（加密存储）', 'Password (Encrypted)')}
            </label>
            <input
              id="man-pass"
              type="password"
              className="input input--mono"
              value={manualPassword}
              onChange={(e) => setManualPassword(e.target.value)}
            />
          </div>
        </div>

        {manualProtocol === 'ssh' ? (
          <div className="field">
            <label htmlFor="man-ssh-key" className="field__label">
              {t('SSH 私钥 PEM（可选 · 加密存储）', 'SSH Private Key PEM (Optional · Encrypted)')}
            </label>
            <textarea
              id="man-ssh-key"
              className="textarea textarea--mono"
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;..."
              value={manualPrivateKeyPem}
              onChange={(e) => setManualPrivateKeyPem(e.target.value)}
            />
          </div>
        ) : null}

        <div className="grid-2">
          <div className="field">
            <span className="field__label">{t('TLS 加密传输', 'TLS Transport')}</span>
            <label className="badge" style={{ cursor: 'pointer', padding: '0.4rem 0.65rem' }}>
              <input
                type="checkbox"
                className="deck-checkbox"
                checked={manualTls}
                onChange={(e) => setManualTls(e.target.checked)}
              />
              {t('启用 TLS', 'Enable TLS')}
            </label>
          </div>
          <div className="field">
            <label htmlFor="man-sni" className="field__label">
              {t('SNI（可选）', 'SNI (Optional)')}
            </label>
            <input
              id="man-sni"
              className="input input--mono"
              value={manualSni}
              onChange={(e) => setManualSni(e.target.value)}
            />
          </div>
        </div>
      </ModalDialog>
    </section>
  );
}
