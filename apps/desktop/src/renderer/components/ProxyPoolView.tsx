import { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpDown,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Link2,
  Lock,
  Plus,
  Radar,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  ImportProxyContentInput,
  LocalProxyClientDiscovery,
  MihomoInstallInfo,
  ProxiesStateSnapshot,
  ProxyProtocol,
  ProxySource,
} from '@claudedeck/shared';
import { ModalDialog } from './ModalDialog.js';

export interface ProxyPoolViewProps {
  proxiesState: ProxiesStateSnapshot;
  api: ClaudeDeckBridgeApi;
  onProxiesUpdated: (next: ProxiesStateSnapshot) => void;
}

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

export function ProxyPoolView({
  proxiesState,
  api,
  onProxiesUpdated,
}: ProxyPoolViewProps) {
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [manualModalOpen, setManualModalOpen] = useState(false);
  const [probing, setProbing] = useState(false);
  const [viewError, setViewError] = useState<string | null>(null);
  const [viewInfo, setViewInfo] = useState<string | null>(null);
  const [importModalError, setImportModalError] = useState<string | null>(null);
  const [manualModalError, setManualModalError] = useState<string | null>(null);

  // Mihomo Install Guide & Verified SHA-256 Installer state
  const [mihomoInfo, setMihomoInfo] = useState<MihomoInstallInfo | null>(null);
  const [copiedBrew, setCopiedBrew] = useState(false);
  const [mihomoDownloadUrl, setMihomoDownloadUrl] = useState('');
  const [mihomoExpectedSha256, setMihomoExpectedSha256] = useState('');
  const [installingMihomo, setInstallingMihomo] = useState(false);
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

  // Instant node search, protocol filter pills, & latency sort state
  const [nodeSearchQuery, setNodeSearchQuery] = useState('');
  const [selectedProtocol, setSelectedProtocol] = useState<ProxyProtocol | 'ALL'>('ALL');
  const [sortByLatency, setSortByLatency] = useState(false);
  const [sortAnnouncement, setSortAnnouncement] = useState('');

  // Duplicate-submit in-flight guards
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
  const proxySearchInputRef = useRef<HTMLInputElement | null>(null);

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

  const handleCopyBrew = async (cmd: string) => {
    setViewError(null);
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopiedBrew(false);
      setViewError(
        '剪贴板写入不可用，请手动复制安装命令 (Clipboard API unavailable; please copy manually).',
      );
      return;
    }
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedBrew(true);
    } catch (err) {
      setCopiedBrew(false);
      setViewError(
        `复制安装命令到剪贴板失败 (Clipboard copy failed: ${err instanceof Error ? err.message : String(err)})`,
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
        '安装 Mihomo 前必须填写有效的 64 位十六进制 SHA-256 校验摘要 (expectedSha256 must be exactly 64 hex characters).',
      );
      return;
    }
    const trimmedUrl = mihomoDownloadUrl.trim();
    if (trimmedUrl) {
      let parsed: URL;
      try {
        parsed = new URL(trimmedUrl);
      } catch {
        setMihomoInstallError('Mihomo 下载链接 URL 格式无效 (Invalid download URL).');
        return;
      }
      if (parsed.protocol !== 'https:') {
        setMihomoInstallError(
          'Mihomo 下载链接必须使用 https:// 协议 (Only HTTPS GitHub release URLs are permitted).',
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
      setViewInfo(
        `Mihomo 核心已通过 SHA-256 校验并安全安装至 ${result.binaryPath} (${result.sha256.slice(0, 12)}…)。`,
      );
    } catch (err) {
      setMihomoInstallError(err instanceof Error ? err.message : String(err));
    } finally {
      installingMihomoRef.current = false;
      setInstallingMihomo(false);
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
      setViewError(err instanceof Error ? err.message : String(err));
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
      setViewInfo(
        `已只读导入本机配置「${client.clientName} · ${client.profileName}」（共 ${next.nodes.length} 个可用节点，原客户端文件零修改）。`,
      );
    } catch (err) {
      setViewError(err instanceof Error ? err.message : String(err));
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
      setViewError(err instanceof Error ? err.message : String(err));
    } finally {
      probingRef.current = false;
      setProbing(false);
    }
  };

  const handleImportSubmit = async () => {
    if (importingRef.current) return;
    if (!sourceName.trim() || !contentOrUrl.trim()) {
      setImportModalError(
        '请填写订阅/来源名称与节点内容 (Source name and content/URL required).',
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
      setImportModalError(err instanceof Error ? err.message : String(err));
    } finally {
      importingRef.current = false;
      setImporting(false);
    }
  };

  const handleAddManualSubmit = async () => {
    if (savingManualRef.current) return;
    const portNum = Number.parseInt(manualPort, 10);
    if (!manualName.trim() || !manualServer.trim() || Number.isNaN(portNum)) {
      setManualModalError('请填写完整节点名称、服务器地址与有效端口。');
      return;
    }
    savingManualRef.current = true;
    setSavingManual(true);
    setManualModalError(null);
    try {
      const next = await api.addManualProxy({
        name: manualName.trim(),
        protocol: manualProtocol,
        server: manualServer.trim(),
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
      setManualModalOpen(false);
      setManualModalError(null);
      setManualName('');
      setManualServer('');
      setManualUsername('');
      setManualPassword('');
      setManualPrivateKeyPem('');
      setManualSni('');
    } catch (err) {
      setManualModalError(err instanceof Error ? err.message : String(err));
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
    const validHops = hopIds.map((id) => id.trim()).filter(Boolean);
    if (
      !chainName.trim() ||
      validHops.length < 2 ||
      validHops.length > 5 ||
      validHops.length !== hopIds.length
    ) {
      setViewError(
        '链式代理需填写名称并完整选择 2 至 5 个有序节点（中转 Relay -> ... -> 落地 Exit）。',
      );
      return;
    }
    savingChainRef.current = true;
    setSavingChain(true);
    setViewError(null);
    try {
      const next = await api.saveProxyChain({
        name: chainName.trim(),
        hopNodeIds: validHops,
      });
      onProxiesUpdated(next);
      setChainName('');
      setHopIds(['', '']);
    } catch (err) {
      setViewError(err instanceof Error ? err.message : String(err));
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
      setViewError(err instanceof Error ? err.message : String(err));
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
      setViewError(err instanceof Error ? err.message : String(err));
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
      const warningSuffix =
        res.warnings.length > 0 ? ` · 警告：${res.warnings.join('；')}` : '';
      setViewInfo(
        `订阅已刷新（${source.name}）：新增 ${res.addedCount} / 更新 ${res.updatedCount} / 移除 ${res.removedCount} 个节点${warningSuffix}`,
      );
    } catch (err) {
      setViewError(err instanceof Error ? err.message : String(err));
    } finally {
      refreshingSourceIdRef.current = null;
      setRefreshingSourceId(null);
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

  const displayedNodes = useMemo(() => {
    const q = nodeSearchQuery.trim().toLowerCase();
    const filtered = proxiesState.nodes.filter((node) => {
      if (selectedProtocol !== 'ALL' && node.protocol !== selectedProtocol) {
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
        endpoint.includes(q)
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
  }, [proxiesState.nodes, nodeSearchQuery, selectedProtocol, sortByLatency]);

  const handleToggleSortByLatency = () => {
    const next = !sortByLatency;
    setSortByLatency(next);
    setSortAnnouncement(
      next
        ? `已按延迟从低到高排序，共 ${displayedNodes.length} 个代理节点`
        : `已恢复默认排序，共 ${displayedNodes.length} 个代理节点`,
    );
  };

  const resolveNodeName = (id: string) =>
    proxiesState.nodes.find((n) => n.id === id)?.name ?? id;

  return (
    <section aria-labelledby="proxies-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="proxies-heading" className="page-title">
            代理与链路<span className="sr-only"> · Mihomo Proxy Pool &amp; Multi-Hop Chain Studio</span>
          </h1>
          <p className="page-subtitle">
            管理 Clash/Surge 节点、HTTPS 订阅与多跳住宅落地链路
          </p>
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
              '测速中...'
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
              setManualModalError(null);
              setManualModalOpen(true);
            }}
          >
            <Plus size={14} aria-hidden="true" />
            手动节点<span className="sr-only"> (Manual Proxy)</span>
          </button>
          <button
            type="button"
            className="btn btn--primary"
            onClick={() => {
              setImportModalError(null);
              setImportModalOpen(true);
            }}
          >
            <Download size={14} aria-hidden="true" />
            导入代理<span className="sr-only"> · 导入订阅 / YAML / Surge / URI</span>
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
        className={viewInfo ? 'alert alert--ok' : 'sr-only'}
      >
        {viewInfo ? (
          <>
            <CheckCircle2 size={16} aria-hidden="true" />
            <span>{viewInfo}</span>
          </>
        ) : null}
      </div>

      {/* Engine Status Banner */}
      <div className="grid-4">
        <div className="kv-item">
          <span className="kv-item__key">Mihomo Sidecar / Bridge</span>
          <span className="kv-item__val">
            {proxiesState.mihomoRunning ? 'ACTIVE · Listening' : 'STANDBY · On-Demand'}
          </span>
        </div>
        <div className="kv-item">
          <span className="kv-item__key">Fail-Closed Routing Policy</span>
          <span className="kv-item__val">rules: [MATCH,REJECT] (Zero Direct)</span>
        </div>
        <div className="kv-item">
          <span className="kv-item__key">Imported Sources / Nodes</span>
          <span className="kv-item__val">
            {proxiesState.sources.length} Sources · {proxiesState.nodes.length} Nodes
          </span>
        </div>
        <div className="kv-item">
          <span className="kv-item__key">Mihomo Binary Path</span>
          <span className="kv-item__val">
            {mihomoInfo?.binaryPath ??
              proxiesState.mihomoBinaryPath ??
              'Pure-Node HTTP/SOCKS5 Fallback Ready'}
          </span>
        </div>
      </div>

      {/* Mihomo Core Status & Installation Guide Bar */}
      <div className="card card--inset" aria-label="Mihomo Core Status and Install Guide">
        <div className="card__header">
          <div className="badge-row">
            <Terminal size={15} aria-hidden="true" />
            <h2 className="card__title">
              Mihomo 核心与回退引擎
              <span className="sr-only"> (Mihomo Core &amp; Fallback Engine)</span>
            </h2>
            {mihomoInfo ? (
              mihomoInfo.installed ? (
                <span className="badge badge--ok">Mihomo Core Installed</span>
              ) : (
                <>
                  <span className="badge badge--warn">
                    Mihomo Not Installed (Optional for VLESS/Trojan/Hysteria2)
                  </span>
                  <span className="badge badge--cyan">
                    Pure-Node HTTP/SOCKS5 Bridge Fallback Active
                  </span>
                </>
              )
            ) : null}
          </div>
          {mihomoInfo ? (
            <span className="badge mono">
              {mihomoInfo.platform}/{mihomoInfo.arch}
            </span>
          ) : null}
        </div>

        {mihomoInfo ? (
          mihomoInfo.installed && mihomoInfo.binaryPath ? (
            <div className="badge-row">
              <span className="field__hint">Binary Path:</span>
              <code className="badge badge--ok mono">{mihomoInfo.binaryPath}</code>
            </div>
          ) : (
            <div className="cell-stack" style={{ gap: '0.5rem' }}>
              <div className="badge-row">
                {mihomoInfo.brewCommand ? (
                  <>
                    <span className="field__hint">Homebrew 推荐安装命令:</span>
                    <code className="badge badge--cyan mono">{mihomoInfo.brewCommand}</code>
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => void handleCopyBrew(mihomoInfo.brewCommand!)}
                    >
                      {copiedBrew ? (
                        <>
                          <Check size={11} aria-hidden="true" /> 已复制
                        </>
                      ) : (
                        <>
                          <Copy size={11} aria-hidden="true" /> 复制命令
                        </>
                      )}
                    </button>
                  </>
                ) : null}
                <span className="field__hint">Release Asset:</span>
                <code className="badge mono">{mihomoInfo.recommendedAssetName}</code>
                <span className="field__hint">Target Path:</span>
                <code className="badge mono">{mihomoInfo.targetInstallPath}</code>
              </div>
              {mihomoInfo.recommendedReleaseUrl ? (
                <div className="badge-row">
                  <span className="field__hint">Official Releases URL:</span>
                  <code className="badge mono">{mihomoInfo.recommendedReleaseUrl}</code>
                </div>
              ) : null}
              <span className="field__hint">
                未安装 Mihomo 时，HTTP / SOCKS5 节点依然由内置 Pure-Node Fail-Closed Bridge 无缝承载；安装 Mihomo 后可解锁 VLESS / VMess / Trojan / Hysteria2 / 多跳 dialer-proxy。
              </span>
              {typeof api.installMihomoBinary === 'function' ? (
                <div
                  className="cell-stack"
                  style={{ gap: '0.5rem', marginBlockStart: '0.25rem' }}
                  aria-label="SHA-256 Verified Mihomo Installer"
                >
                  {mihomoInstallError ? (
                    <div role="alert" className="alert alert--error">
                      <AlertTriangle size={14} aria-hidden="true" />
                      <span>{mihomoInstallError}</span>
                    </div>
                  ) : null}
                  <div className="grid-2">
                    <div className="field">
                      <label htmlFor={mihomoShaInputId} className="field__label">
                        SHA-256 校验摘要 (Required 64-Hex SHA-256 Digest)
                      </label>
                      <input
                        id={mihomoShaInputId}
                        className="input input--mono"
                        placeholder="64-hex SHA-256 digest from official MetaCubeX/mihomo release"
                        value={mihomoExpectedSha256}
                        onChange={(e) => {
                          setMihomoExpectedSha256(e.target.value);
                          if (mihomoInstallError) setMihomoInstallError(null);
                        }}
                        disabled={installingMihomo}
                        maxLength={64}
                        spellCheck={false}
                      />
                      <span className="field__hint">
                        安全策略强制要求 64 位十六进制 SHA-256 摘要，安装前执行常量时间完整性校验。
                      </span>
                    </div>
                    <div className="field">
                      <label htmlFor={mihomoUrlInputId} className="field__label">
                        Mihomo Release 下载链接 (Optional HTTPS GitHub URL)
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
                          disabled={installingMihomo}
                          spellCheck={false}
                        />
                        <button
                          type="button"
                          className="btn btn--sm btn--primary"
                          disabled={installingMihomo}
                          onClick={() => void handleInstallMihomo()}
                        >
                          <Download size={12} aria-hidden="true" />
                          {installingMihomo ? '校验安装中...' : '校验并安装 Mihomo'}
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
            正在检测本机 Mihomo 二进制状态与 Pure-Node HTTP/SOCKS5 回退引擎...
          </span>
        )}
      </div>

      {/* Auto-Discover Local Proxy Clients (Native <details> Disclosure) */}
      <details className="card deck-disclosure" open>
        <summary className="deck-disclosure__summary">
          <span className="deck-disclosure__label">
            <Radar size={15} aria-hidden="true" />
            <span>
              本机代理软件只读发现<span className="sr-only"> (Auto-Discover Local Clients)</span>
            </span>
          </span>
          <span className="badge">
            Clash Verge Rev · Mihomo Party · ClashX · Surge · FlClash
          </span>
        </summary>

        <div className="deck-disclosure__body">
          <div className="toolbar">
            <span className="field__hint">
              仅以只读模式扫描常见本地代理客户端配置文件，绝不修改原客户端配置或篡改系统代理设置。
            </span>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              disabled={scanningLocal}
              onClick={() => void handleScanLocalClients()}
            >
              <Radar size={13} aria-hidden="true" />
              {scanningLocal ? (
                '扫描中...'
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
                <span>未在默认目录发现已知代理客户端配置文件，可直接使用上方「导入订阅 / YAML / Surge / URI」。</span>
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
                            ~{client.estimatedNodeCount} Nodes
                          </span>
                        ) : null}
                      </div>
                      <span className="field__hint mono">{client.configPath}</span>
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
                            '导入中...'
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
                              ? 'Encrypted configuration cannot be read directly'
                              : 'Configuration cannot be imported')
                          }
                        >
                          {client.format === 'encrypted-unsupported' ? (
                            <>
                              <Lock size={12} aria-hidden="true" />
                              加密配置 · 不支持直读
                            </>
                          ) : (
                            <>
                              <AlertTriangle size={12} aria-hidden="true" />
                              {client.reason ?? '不可导入'}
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
              点击「扫描本机配置 (Scan Local Clients)」立即发现本机 Clash Verge Rev、Mihomo Party、ClashX、Surge 与 FlClash 配置文件。
            </span>
          )}
        </div>
      </details>

      {/* Multi-Hop Chain Studio */}
      <div className="card">
        <div className="card__header">
          <div>
            <h2 className="card__title">
              <Link2 size={15} aria-hidden="true" /> 链式代理工坊
              <span className="sr-only"> (Multi-Hop dialer-proxy Chain Studio)</span>
            </h2>
            <span className="field__hint">
              按顺序选择 2 至 5 个节点（中转 Relay → 落地 Exit），自动编译 Mihomo dialer-proxy 链路
            </span>
          </div>
          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn--sm"
              disabled={hopIds.length >= 5}
              onClick={handleAddHopSlot}
            >
              <Plus size={12} aria-hidden="true" />
              添加跳点 ({hopIds.length}/5)<span className="sr-only"> (+ Add Hop)</span>
            </button>
            <span className="badge badge--cyan">{proxiesState.chains.length} Active Chains</span>
          </div>
        </div>

        <div className="grid-3">
          <div className="field">
            <label htmlFor="chain-name" className="field__label">
              链路名称<span className="sr-only"> (Chain Name)</span>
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
              ? '第 1 跳：中转入口 (Hop 1 · Relay Node)'
              : isLast
                ? `第 ${idx + 1} 跳：落地出口 (Hop ${idx + 1} · Exit Node)`
                : `第 ${idx + 1} 跳：中间中转 (Hop ${idx + 1} · Transit Relay)`;
            const placeholderText = isFirst
              ? '-- 选择中转节点 (Select Relay) --'
              : isLast
                ? '-- 选择落地节点 (Select Exit) --'
                : `-- 选择第 ${idx + 1} 跳中转节点 --`;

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
                    {proxiesState.nodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        [{n.protocol.toUpperCase()}] {n.name}
                      </option>
                    ))}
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
                        '保存中...'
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
                    <span className="badge badge--cyan">{chain.hopNodeIds.length} Hops</span>
                  </div>
                  <div className="badge-row">
                    {chain.hopNodeIds.map((hopId, idx) => (
                      <span key={hopId} className="badge-row">
                        <span className="badge mono">
                          {idx === 0
                            ? 'Relay: '
                            : idx === chain.hopNodeIds.length - 1
                              ? 'Exit: '
                              : `Hop ${idx + 1}: `}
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
                  删除链路
                </button>
              </div>
            ))}
          </div>
        ) : null}
      </div>

      {/* Sources Strip */}
      {proxiesState.sources.length > 0 ? (
        <div className="card">
          <div className="card__header">
            <h2 className="card__title">
              订阅与导入源<span className="sr-only"> (Proxy Sources)</span>
            </h2>
          </div>
          <div className="proxy-sources-list">
            {proxiesState.sources.map((src) => {
              const isSubscription = src.kind === 'subscription-url' && Boolean(src.secretRefId);
              const isRefreshing = refreshingSourceId === src.id;
              const isDeleting = deletingSourceIds.has(src.id);
              return (
                <div key={src.id} className="proxy-source-card">
                  <div className="badge-row">
                    <Server size={12} aria-hidden="true" />
                    <span className="proxy-source-card__name">{src.name}</span>
                    <span className="badge mono">
                      {src.kind} · {src.nodeCount} nodes
                    </span>
                  </div>
                  <div className="toolbar-group">
                    {isSubscription ? (
                      <button
                        type="button"
                        className="btn btn--sm"
                        disabled={refreshingSourceId !== null || isDeleting}
                        onClick={() => void handleRefreshSource(src)}
                      >
                        <RefreshCw size={11} aria-hidden="true" />
                        {isRefreshing ? '刷新中...' : '刷新订阅'}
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
              );
            })}
          </div>
        </div>
      ) : null}

      {/* Proxy Node Search, Protocol Filter Pills & Latency Sort Toolbar */}
      {proxiesState.nodes.length > 0 ? (
        <div className="proxy-filter-bar">
          <div className="toolbar-group">
            <div className="search-field search-field--clearable">
              <label htmlFor={proxySearchInputId} className="sr-only">
                搜索代理节点 (Search proxy nodes)
              </label>
              <input
                ref={proxySearchInputRef}
                id={proxySearchInputId}
                type="search"
                className="input input--search"
                placeholder="搜索节点名称 / 服务器 / 协议 / 端口..."
                value={nodeSearchQuery}
                onChange={(e) => setNodeSearchQuery(e.target.value)}
              />
              {nodeSearchQuery.length > 0 ? (
                <button
                  type="button"
                  className="proxy-search-clear"
                  aria-label="清除搜索 (Clear proxy search)"
                  onClick={() => {
                    setNodeSearchQuery('');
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
              aria-label="按协议筛选代理节点 (Filter proxy nodes by protocol)"
            >
              <button
                type="button"
                className="pill-btn"
                aria-pressed={selectedProtocol === 'ALL'}
                onClick={() => setSelectedProtocol('ALL')}
              >
                全部 ({proxiesState.nodes.length})
              </button>
              {protocolCounts.map(({ protocol, count }) => (
                <button
                  key={protocol}
                  type="button"
                  className="pill-btn"
                  aria-pressed={selectedProtocol === protocol}
                  onClick={() => setSelectedProtocol(protocol)}
                >
                  {PROTOCOL_DISPLAY_LABELS[protocol]} ({count})
                </button>
              ))}
            </div>
          </div>

          <div className="toolbar-group">
            <button
              type="button"
              className="pill-btn proxy-sort-btn"
              aria-pressed={sortByLatency}
              onClick={handleToggleSortByLatency}
            >
              <ArrowUpDown size={12} aria-hidden="true" />
              按延迟排序
            </button>
            <span className="badge">
              显示 {displayedNodes.length} / {proxiesState.nodes.length}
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
                节点名称<span className="sr-only"> (Node Name)</span>
              </th>
              <th scope="col">
                协议<span className="sr-only"> (Protocol)</span>
              </th>
              <th scope="col">
                服务器与端口<span className="sr-only"> (Endpoint)</span>
              </th>
              <th scope="col">
                传输与 TLS<span className="sr-only"> (Transport)</span>
              </th>
              <th scope="col" aria-sort={sortByLatency ? 'ascending' : undefined}>
                TCP 延迟<span className="sr-only"> (Latency)</span>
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
                    <strong className="empty-state__title">暂无代理节点</strong>
                    <span className="empty-state__desc">
                      点击右上角「导入代理」、「手动节点」或使用上方本机配置扫描添加代理池。
                    </span>
                  </div>
                </td>
              </tr>
            ) : displayedNodes.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', padding: '2rem' }}>
                  <div className="cell-stack" style={{ alignItems: 'center', gap: '0.5rem' }}>
                    <span role="status" aria-live="polite">
                      没有匹配的代理节点
                      <span className="sr-only">
                        {' '}
                        (No proxy nodes match the current search or protocol filter).
                      </span>
                    </span>
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => {
                        setNodeSearchQuery('');
                        setSelectedProtocol('ALL');
                      }}
                    >
                      重置筛选
                    </button>
                  </div>
                </td>
              </tr>
            ) : (
              displayedNodes.map((node) => (
                <tr key={node.id}>
                  <th scope="row">{node.name}</th>
                  <td data-label="协议 Protocol">
                    <span className="badge badge--cyan">{node.protocol.toUpperCase()}</span>
                  </td>
                  <td data-label="服务器与端口 Endpoint">
                    <span className="mono">
                      {node.server}:{node.port}
                    </span>
                  </td>
                  <td data-label="传输与 TLS Transport">
                    <div className="badge-row">
                      <span className="badge">{node.transport.toUpperCase()}</span>
                      {node.tls ? (
                        <span className="badge badge--ok">
                          <ShieldCheck size={11} aria-hidden="true" /> TLS
                          {node.sni ? ` · ${node.sni}` : ''}
                        </span>
                      ) : (
                        <span className="badge">Plain</span>
                      )}
                    </div>
                  </td>
                  <td data-label="TCP 延迟 Latency">
                    {node.latencyMs !== null ? (
                      <span
                        className={
                          node.latencyMs < 150 ? 'badge badge--ok' : 'badge badge--warn'
                        }
                      >
                        {node.latencyMs} ms
                      </span>
                    ) : node.lastError ? (
                      <span className="badge badge--err">Timeout</span>
                    ) : (
                      <span className="badge">Unprobed</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Import YAML / Surge / URI / Subscription Modal */}
      <ModalDialog
        open={importModalOpen}
        disableClose={importing}
        title="导入代理池配置"
        subtitle="凭据与订阅链接将在落盘时通过 SecretVault (safeStorage / AES-256-GCM) 自动加密"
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
              {importKind === 'surge-import' ? '填入 Surge 示例模板' : '填入示例 URI 模板'}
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
              取消<span className="sr-only"> (Cancel)</span>
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={importing}
              onClick={() => void handleImportSubmit()}
            >
              {importing ? (
                '解析导入中...'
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
              来源名称 (Source Name)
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
              导入格式 (Import Kind)
            </label>
            <select
              id="imp-kind"
              className="select"
              value={importKind}
              onChange={(e) =>
                setImportKind(e.target.value as ImportProxyContentInput['kind'])
              }
            >
              <option value="uri-list">Base64 / 分享链接列表 (vless/vmess/trojan/ss/hy2/socks5)</option>
              <option value="yaml-import">Clash / Mihomo YAML 粘贴</option>
              <option value="surge-import">Surge (.conf) 配置粘贴</option>
              <option value="subscription-url">HTTPS 远程订阅 URL (Strict https://)</option>
            </select>
          </div>
        </div>

        <div className="field">
          <label htmlFor="imp-content" className="field__label">
            {importKind === 'subscription-url'
              ? 'HTTPS 订阅地址 (Subscription URL)'
              : importKind === 'surge-import'
                ? 'Surge (.conf) [Proxy] 配置内容'
                : '节点内容 (Paste YAML / Base64 / Share URIs)'}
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
        title="添加手动代理节点"
        subtitle="支持静态住宅 ISP HTTP / SOCKS5 / SSH / Trojan / VLESS 节点直连绑定"
        onClose={() => {
          setManualModalError(null);
          setManualModalOpen(false);
        }}
        footer={
          <>
            <button
              type="button"
              className="btn"
              disabled={savingManual}
              onClick={() => {
                setManualModalError(null);
                setManualModalOpen(false);
              }}
            >
              取消<span className="sr-only"> (Cancel)</span>
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={savingManual}
              onClick={() => void handleAddManualSubmit()}
            >
              {savingManual ? (
                '保存中...'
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
              节点名称 (Node Name)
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
              协议类型 (Protocol)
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
              服务器地址 (Server Host / IP)
            </label>
            <input
              id="man-server"
              className="input input--mono"
              placeholder="us-sjc.isp.example.net"
              value={manualServer}
              onChange={(e) => setManualServer(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="man-port" className="field__label">
              端口 (Port)
            </label>
            <input
              id="man-port"
              type="number"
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
                ? 'UUID (VLESS User ID · Stored Encrypted)'
                : '用户名 (Username · Optional)'}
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
              密码 (Password · Stored Encrypted)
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
              SSH 私钥 PEM (SSH Private Key PEM · Optional, Stored Encrypted)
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
            <span className="field__label">TLS 加密传输</span>
            <label className="badge" style={{ cursor: 'pointer', padding: '0.4rem 0.65rem' }}>
              <input
                type="checkbox"
                className="deck-checkbox"
                checked={manualTls}
                onChange={(e) => setManualTls(e.target.checked)}
              />
              启用 TLS (Enable TLS)
            </label>
          </div>
          <div className="field">
            <label htmlFor="man-sni" className="field__label">
              SNI (Optional)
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
