import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  FolderOpen,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type {
  CanvasPolicy,
  ClaudeDeckBridgeApi,
  CreateProfileInput,
  FingerprintIdentity,
  GraphicsBackend,
  LocaleMode,
  Profile,
  ProxyChain,
  ProxyNode,
  RuntimeMode,
  WebGLPolicy,
} from '@claudedeck/shared';
import { validateMountPathClientPreview } from '../bridge/mock-bridge.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { ModalDialog } from './ModalDialog.js';

export interface ProfileFormModalProps {
  open: boolean;
  editingProfile: Profile | null;
  proxyNodes: readonly ProxyNode[];
  proxyChains: readonly ProxyChain[];
  api: ClaudeDeckBridgeApi;
  onClose: () => void;
  onSaved: (profile: Profile) => void;
}

const ACCENT_PALETTE = [
  '#0ea5e9',
  '#10b981',
  '#f59e0b',
  '#06b6d4',
  '#ec4899',
  '#3b82f6',
] as const;

interface DraftMount {
  id?: string;
  hostPath: string;
  guestAlias: string;
  readOnly: boolean;
}

export function ProfileFormModal({
  open,
  editingProfile,
  proxyNodes,
  proxyChains,
  api,
  onClose,
  onSaved,
}: ProfileFormModalProps) {
  const { isEn, t } = useUiLanguage();
  const [name, setName] = useState('');
  const [group, setGroup] = useState('Production');
  const [tagsInput, setTagsInput] = useState('');
  const [accentColor, setAccentColor] = useState<string>('#0ea5e9');
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>('local-container');
  const [localeMode, setLocaleMode] = useState<LocaleMode>('en_US');
  const [proxyMode, setProxyMode] = useState<'node' | 'chain'>('node');
  const [proxyTargetId, setProxyTargetId] = useState<string>('');
  const [expectedCountryCode, setExpectedCountryCode] = useState<string>('');

  // Fingerprint preview & overrides
  const [fpPreview, setFpPreview] = useState<FingerprintIdentity | null>(null);
  const [webglPolicy, setWebglPolicy] = useState<WebGLPolicy>('native');
  const [canvasPolicy, setCanvasPolicy] = useState<CanvasPolicy>('block-readback');
  const [graphicsBackend, setGraphicsBackend] = useState<GraphicsBackend>('auto');

  // Remote VPS fields
  const [vpsEndpoint, setVpsEndpoint] = useState('wss://vps-edge.example.com:8443');
  const [vpsCertPin, setVpsCertPin] = useState('');
  const [vpsToken, setVpsToken] = useState('');

  // Authorized project mounts
  const [mounts, setMounts] = useState<DraftMount[]>([]);
  const [mountHostPath, setMountHostPath] = useState('');
  const [mountAlias, setMountAlias] = useState('');
  const [mountReadOnly, setMountReadOnly] = useState(false);
  const [mountError, setMountError] = useState<string | null>(null);

  const [submitError, setSubmitError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const fpReqSeqRef = useRef(0);
  const savingRef = useRef(false);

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
        setSubmitError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  useEffect(() => {
    if (!open) {
      fpReqSeqRef.current += 1;
      return;
    }
    setSubmitError(null);
    setMountError(null);
    setMountHostPath('');
    setMountAlias('');
    setMountReadOnly(false);

    if (editingProfile) {
      fpReqSeqRef.current += 1;
      setName(editingProfile.name);
      setGroup(editingProfile.group);
      setTagsInput(editingProfile.tags.join(', '));
      setAccentColor(editingProfile.accentColor);
      setRuntimeMode(editingProfile.runtimeMode);
      setLocaleMode(editingProfile.geo.localeMode);
      setProxyMode(editingProfile.proxy.mode);
      setProxyTargetId(editingProfile.proxy.targetId ?? '');
      setExpectedCountryCode(editingProfile.proxy.expectedCountryCode ?? '');
      setFpPreview(editingProfile.fingerprint);
      setWebglPolicy(editingProfile.fingerprint.browserPolicy.webgl);
      setCanvasPolicy(editingProfile.fingerprint.browserPolicy.canvas);
      setGraphicsBackend(editingProfile.fingerprint.browserPolicy.graphicsBackend);
      setMounts(
        editingProfile.authorizedMounts.map((m) => ({
          id: m.id,
          hostPath: m.hostPath,
          guestAlias: m.guestAlias,
          readOnly: m.readOnly,
        })),
      );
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
      setAccentColor('#0ea5e9');
      setRuntimeMode('local-container');
      setLocaleMode('en_US');
      setProxyMode('node');
      setProxyTargetId(proxyNodes[0]?.id ?? '');
      setExpectedCountryCode('');
      setWebglPolicy('native');
      setCanvasPolicy('block-readback');
      setGraphicsBackend('auto');
      setMounts([]);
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
      setMountError(null);
      return;
    }
    const inferredAlias =
      mountAlias.trim() ||
      nextPath
        .trim()
        .replace(/[\\/]+$/, '')
        .split(/[\\/]+/)
        .pop()
        ?.replace(/[^a-zA-Z0-9._-]/g, '-') ||
      'project';
    if (!mountAlias.trim() && /^[a-zA-Z0-9]/.test(inferredAlias)) {
      setMountAlias(inferredAlias.slice(0, 48));
    }
    const previewErr = validateMountPathClientPreview(nextPath, inferredAlias, mounts);
    setMountError(previewErr);
  };

  const handlePickFolder = async () => {
    try {
      const picked = await api.pickProjectDirectory();
      if (picked) {
        handleMountPathChange(picked);
      }
    } catch (err) {
      setMountError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddMount = async () => {
    const aliasToUse = mountAlias.trim();
    const previewErr = validateMountPathClientPreview(mountHostPath, aliasToUse, mounts);
    if (previewErr) {
      setMountError(previewErr);
      return;
    }

    if (editingProfile) {
      try {
        const updated = await api.addAuthorizedMount(editingProfile.id, {
          hostPath: mountHostPath.trim(),
          guestAlias: aliasToUse,
          readOnly: mountReadOnly,
        });
        setMounts(
          updated.authorizedMounts.map((m) => ({
            id: m.id,
            hostPath: m.hostPath,
            guestAlias: m.guestAlias,
            readOnly: m.readOnly,
          })),
        );
        setMountHostPath('');
        setMountAlias('');
        setMountReadOnly(false);
        setMountError(null);
        onSaved(updated);
      } catch (err) {
        setMountError(err instanceof Error ? err.message : String(err));
      }
      return;
    }

    setMounts((prev) => [
      ...prev,
      {
        hostPath: mountHostPath.trim(),
        guestAlias: aliasToUse,
        readOnly: mountReadOnly,
      },
    ]);
    setMountHostPath('');
    setMountAlias('');
    setMountReadOnly(false);
    setMountError(null);
  };

  const handleRemoveMount = async (index: number, mountItem: DraftMount) => {
    if (editingProfile && mountItem.id) {
      try {
        const updated = await api.removeAuthorizedMount(editingProfile.id, mountItem.id);
        setMounts(
          updated.authorizedMounts.map((m) => ({
            id: m.id,
            hostPath: m.hostPath,
            guestAlias: m.guestAlias,
            readOnly: m.readOnly,
          })),
        );
        onSaved(updated);
      } catch (err) {
        setMountError(err instanceof Error ? err.message : String(err));
      }
      return;
    }
    setMounts((prev) => prev.filter((_, idx) => idx !== index));
  };

  const handleRandomizeFingerprint = async () => {
    await loadFingerprintPreview(true);
  };

  const handleSave = async () => {
    if (savingRef.current) return;
    if (!name.trim()) {
      setSubmitError(t('请输入隔离环境名称。', 'Profile name is required.'));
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

    savingRef.current = true;
    setSaving(true);
    setSubmitError(null);
    try {
      const tags = tagsInput
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);

      if (editingProfile) {
        const updated = await api.updateProfile({
          id: editingProfile.id,
          name: name.trim(),
          group: group.trim() || 'Default',
          tags,
          accentColor,
          runtimeMode,
          localeMode,
          proxyMode,
          proxyTargetId: proxyTargetId || null,
          expectedCountryCode: ccTrimmed || null,
          remoteVps:
            runtimeMode === 'remote-vps'
              ? {
                  endpointUrl: vpsEndpoint.trim(),
                  pinnedCertSha256: vpsCertPin.trim(),
                  ...(vpsToken.trim() ? { credentialToken: vpsToken.trim() } : {}),
                }
              : null,
        });
        onSaved(updated);
      } else {
        const createPayload: CreateProfileInput = {
          name: name.trim(),
          group: group.trim() || 'Default',
          tags,
          notes: '',
          accentColor,
          runtimeMode,
          localeMode,
          proxyMode,
          proxyTargetId: proxyTargetId || null,
          expectedCountryCode: ccTrimmed || null,
          fingerprintOverrides: {
            hostname: fpPreview?.hostname,
            webgl: webglPolicy,
            canvas: canvasPolicy,
            graphicsBackend,
            screenWidth: fpPreview?.display.screenWidth,
            screenHeight: fpPreview?.display.screenHeight,
          },
          remoteVps:
            runtimeMode === 'remote-vps'
              ? {
                  endpointUrl: vpsEndpoint.trim(),
                  pinnedCertSha256: vpsCertPin.trim(),
                  credentialToken: vpsToken.trim(),
                }
              : null,
          initialMounts: mounts.map((m) => ({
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
      setSubmitError(err instanceof Error ? err.message : String(err));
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
      subtitle={t(
        '每个环境拥有独立硬件指纹、专属代理监听端口、出口时区对齐与白名单项目挂载',
        'Dedicated hardware fingerprint, isolated proxy listener, exit timezone alignment, and jailed project mounts',
      )}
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
                onChange={(e) => setVpsToken(e.target.value)}
              />
            </div>
          </div>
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
                {fpPreview.display.screenWidth}×{fpPreview.display.screenHeight}
              </span>
            </div>
          </div>
        ) : null}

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
              onChange={(e) => setProxyTargetId(e.target.value)}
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
              onChange={(e) => setExpectedCountryCode(e.target.value.toUpperCase())}
            />
          </div>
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
                onChange={(e) => handleMountPathChange(e.target.value)}
              />
              <button
                type="button"
                className="btn"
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
              onChange={(e) => {
                setMountAlias(e.target.value);
                if (mountHostPath.trim()) {
                  setMountError(
                    validateMountPathClientPreview(mountHostPath, e.target.value, mounts),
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
                  onChange={(e) => setMountReadOnly(e.target.checked)}
                />
                {t('只读', 'Read-Only')}
              </label>
              <button
                type="button"
                className="btn"
                onClick={() => void handleAddMount()}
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
                  aria-label={`Remove mount ${m.guestAlias}`}
                  onClick={() => void handleRemoveMount(idx, m)}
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
