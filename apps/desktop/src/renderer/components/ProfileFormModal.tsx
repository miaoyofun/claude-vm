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
  AuthorizedMount,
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
import { validateMountPathClientPreview } from '../bridge/mount-preview-validator.js';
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
    mountAliasManuallyEditedRef.current = false;
    setMountReadOnly(false);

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
      setMountError(err instanceof Error ? err.message : String(err));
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

  const handleRandomizeFingerprint = async () => {
    await loadFingerprintPreview(true);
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

    savingRef.current = true;
    setSaving(true);
    setSubmitError(null);
    setMountError(null);
    try {
      const tags = tagsInput
        .split(',')
        .map((tag) => tag.trim())
        .filter(Boolean);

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
          fingerprintOverrides: {
            hostname: fpPreview?.hostname,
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
              disabled={isEditingRunning}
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
