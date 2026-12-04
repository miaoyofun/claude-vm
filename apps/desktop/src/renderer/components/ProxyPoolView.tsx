import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Download,
  Link2,
  Plus,
  Server,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  ProxiesStateSnapshot,
  ProxyProtocol,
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

export function ProxyPoolView({
  proxiesState,
  api,
  onProxiesUpdated,
}: ProxyPoolViewProps) {
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [manualModalOpen, setManualModalOpen] = useState(false);
  const [probing, setProbing] = useState(false);
  const [viewError, setViewError] = useState<string | null>(null);
  const [importModalError, setImportModalError] = useState<string | null>(null);
  const [manualModalError, setManualModalError] = useState<string | null>(null);

  // Import Modal state
  const [sourceName, setSourceName] = useState('Primary Pool');
  const [importKind, setImportKind] = useState<'yaml-import' | 'uri-list' | 'subscription-url'>(
    'uri-list',
  );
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

  // Chain Studio state (2–5 hops: Relay -> ... -> Exit)
  const [chainName, setChainName] = useState('');
  const [hopIds, setHopIds] = useState<string[]>(['', '']);

  const handleProbeAll = async () => {
    setProbing(true);
    setViewError(null);
    try {
      const next = await api.probeNodesLatency();
      onProxiesUpdated(next);
    } catch (err) {
      setViewError(err instanceof Error ? err.message : String(err));
    } finally {
      setProbing(false);
    }
  };

  const handleImportSubmit = async () => {
    if (!sourceName.trim() || !contentOrUrl.trim()) {
      setImportModalError(
        '请填写订阅/来源名称与节点内容 (Source name and content/URL required).',
      );
      return;
    }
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
      setImporting(false);
    }
  };

  const handleAddManualSubmit = async () => {
    const portNum = Number.parseInt(manualPort, 10);
    if (!manualName.trim() || !manualServer.trim() || Number.isNaN(portNum)) {
      setManualModalError('请填写完整节点名称、服务器地址与有效端口。');
      return;
    }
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
    }
  };

  const handleAddHopSlot = () => {
    setHopIds((prev) => (prev.length < 5 ? [...prev, ''] : prev));
  };

  const handleRemoveHopSlot = (idx: number) => {
    setHopIds((prev) => (prev.length > 2 ? prev.filter((_, i) => i !== idx) : prev));
  };

  const handleSaveChain = async () => {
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
    }
  };

  const resolveNodeName = (id: string) =>
    proxiesState.nodes.find((n) => n.id === id)?.name ?? id;

  return (
    <section aria-labelledby="proxies-heading" className="cell-stack" style={{ gap: '1rem' }}>
      <header className="page-header">
        <div>
          <h1 id="proxies-heading" className="page-title">
            代理与链路 · Mihomo Proxy Pool &amp; Multi-Hop Chain Studio
          </h1>
          <p className="page-subtitle">
            支持 Clash/Mihomo YAML、VLESS/VMess/Trojan/SS/Hysteria2 分享链接、HTTPS 订阅与 dialer-proxy 多跳住宅落地链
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
            {probing ? '测速中...' : '批量测速 (Probe Latency)'}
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
            手动节点 (Manual Proxy)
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
            导入订阅 / YAML / URI
          </button>
        </div>
      </header>

      {viewError ? (
        <div role="alert" className="alert alert--error">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{viewError}</span>
        </div>
      ) : null}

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
            {proxiesState.mihomoBinaryPath ?? 'Pure-Node HTTP/SOCKS5 Fallback Ready'}
          </span>
        </div>
      </div>

      {/* Multi-Hop Chain Studio */}
      <div className="card">
        <div className="card__header">
          <div>
            <h2 className="card__title">
              <Link2 size={15} aria-hidden="true" /> 链式代理工坊 (Multi-Hop dialer-proxy Chain Studio)
            </h2>
            <span className="field__hint">
              按顺序选择 2 至 5 个节点（例如：专线中转节点 Relay -&gt; ... -&gt; 原生住宅落地节点 Exit），自动编译 Mihomo dialer-proxy 链路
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
              添加跳点 (+ Add Hop · {hopIds.length}/5)
            </button>
            <span className="badge badge--cyan">{proxiesState.chains.length} Active Chains</span>
          </div>
        </div>

        <div className="grid-3">
          <div className="field">
            <label htmlFor="chain-name" className="field__label">
              链路名称 (Chain Name)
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
                      onClick={() => void handleSaveChain()}
                    >
                      合成链路 (Save Chain)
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
                  onClick={() =>
                    void api
                      .deleteProxyChain(chain.id)
                      .then(onProxiesUpdated)
                      .catch((err) =>
                        setViewError(err instanceof Error ? err.message : String(err)),
                      )
                  }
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
            <h2 className="card__title">订阅与导入源 (Proxy Sources)</h2>
          </div>
          <div className="badge-row">
            {proxiesState.sources.map((src) => (
              <div key={src.id} className="badge" style={{ padding: '0.35rem 0.6rem', gap: '0.5rem' }}>
                <Server size={12} aria-hidden="true" />
                <span>
                  {src.name} ({src.kind} · {src.nodeCount} nodes)
                </span>
                <button
                  type="button"
                  className="btn btn--sm btn--danger"
                  aria-label={`Delete proxy source ${src.name}`}
                  onClick={() =>
                    void api
                      .deleteProxySource(src.id)
                      .then(onProxiesUpdated)
                      .catch((err) =>
                        setViewError(err instanceof Error ? err.message : String(err)),
                      )
                  }
                >
                  <Trash2 size={11} aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {/* Proxy Nodes Table */}
      <div
        tabIndex={0}
        role="region"
        aria-label="Proxy Pool Nodes"
        className="table-wrapper"
      >
        <table className="deck-table">
          <thead>
            <tr>
              <th scope="col">节点名称 (Node Name)</th>
              <th scope="col">协议 (Protocol)</th>
              <th scope="col">服务器与端口 (Endpoint)</th>
              <th scope="col">传输与 TLS (Transport)</th>
              <th scope="col">TCP 延迟 (Latency)</th>
            </tr>
          </thead>
          <tbody>
            {proxiesState.nodes.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ textAlign: 'center', padding: '2rem' }}>
                  暂无代理节点，请点击右上角「导入订阅 / YAML / URI」或「手动节点」。
                </td>
              </tr>
            ) : (
              proxiesState.nodes.map((node) => (
                <tr key={node.id}>
                  <th scope="row">{node.name}</th>
                  <td>
                    <span className="badge badge--cyan">{node.protocol.toUpperCase()}</span>
                  </td>
                  <td>
                    <span className="mono">
                      {node.server}:{node.port}
                    </span>
                  </td>
                  <td>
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
                  <td>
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

      {/* Import YAML / URI / Subscription Modal */}
      <ModalDialog
        open={importModalOpen}
        title="导入代理池配置 · Import Clash YAML / Share URIs / Subscription"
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
              onClick={() => setContentOrUrl(SAMPLE_URI_TEMPLATE)}
            >
              填入示例 URI 模板
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setImportModalError(null);
                setImportModalOpen(false);
              }}
            >
              取消 (Cancel)
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={importing}
              onClick={() => void handleImportSubmit()}
            >
              {importing ? '解析导入中...' : '确认导入 (Import Nodes)'}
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
                setImportKind(
                  e.target.value as 'yaml-import' | 'uri-list' | 'subscription-url',
                )
              }
            >
              <option value="uri-list">Base64 / 分享链接列表 (vless/vmess/trojan/ss/hy2/socks5)</option>
              <option value="yaml-import">Clash / Mihomo YAML 粘贴</option>
              <option value="subscription-url">HTTPS 远程订阅 URL (Strict https://)</option>
            </select>
          </div>
        </div>

        <div className="field">
          <label htmlFor="imp-content" className="field__label">
            {importKind === 'subscription-url'
              ? 'HTTPS 订阅地址 (Subscription URL)'
              : '节点内容 (Paste YAML / Base64 / Share URIs)'}
          </label>
          <textarea
            id="imp-content"
            className="textarea textarea--mono"
            placeholder={
              importKind === 'subscription-url'
                ? 'https://sub.provider.example.com/api/v1/client/subscribe?token=...'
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
        title="添加手动代理节点 · Add Manual Proxy Node"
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
              onClick={() => {
                setManualModalError(null);
                setManualModalOpen(false);
              }}
            >
              取消 (Cancel)
            </button>
            <button
              type="button"
              className="btn btn--primary"
              onClick={() => void handleAddManualSubmit()}
            >
              保存节点 (Add Node)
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
