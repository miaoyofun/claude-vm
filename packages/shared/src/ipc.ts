import { z } from 'zod';
import {
  AuthorizedMountSchema,
  CanvasPolicySchema,
  CustomTranslationChannelSchema,
  DropVncFilesInputSchema,
  DropVncFilesResultSchema,
  DroppedHostFileItemSchema,
  EgressCheckResultSchema,
  FingerprintIdentitySchema,
  GraphicsBackendSchema,
  LocaleModeSchema,
  OpenHostTerminalResultSchema,
  ProfileSchema,
  ProfileTranslationStreamSnapshotSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxyProtocolSchema,
  ProxySourceSchema,
  RemoteVpsConfigSchema,
  RuntimeInstanceInfoSchema,
  RuntimeModeSchema,
  TranslateTextInputSchema,
  TranslateTextResultSchema,
  TranslatedStreamBlockSchema,
  TranslationDirectionSchema,
  TranslationSettingsSchema,
  TranslationStateSnapshotSchema,
  TranslationSurfaceSchema,
  TranslationUsageSnapshotSchema,
  UpdateTranslationSettingsInputSchema,
  VncTranslatorControlCommandSchema,
  VncTranslatorControlResultSchema,
  WebGLPolicySchema,
  WorkbenchSurfaceSchema,
  type CustomTranslationChannel,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type DroppedHostFileItem,
  type EgressCheckResult,
  type FingerprintIdentity,
  type OpenHostTerminalResult,
  type Profile,
  type ProfileTranslationStreamSnapshot,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
  type RuntimeInstanceInfo,
  type TranslateTextInput,
  type TranslateTextResult,
  type TranslatedStreamBlock,
  type TranslationDirection,
  type TranslationSettings,
  type TranslationStateSnapshot,
  type TranslationSurface,
  type TranslationUsageSnapshot,
  type UpdateTranslationSettingsInput,
  type VncTranslatorControlCommand,
  type VncTranslatorControlResult,
  type WorkbenchSurface,
} from './schemas.js';

export const IPC_CHANNELS = {
  PROFILES_LIST: 'claudedeck:profiles:list',
  PROFILES_CREATE: 'claudedeck:profiles:create',
  PROFILES_UPDATE: 'claudedeck:profiles:update',
  PROFILES_DELETE: 'claudedeck:profiles:delete',
  PROFILES_CLONE: 'claudedeck:profiles:clone',
  PROFILES_RESET_IDENTITY: 'claudedeck:profiles:reset-identity',
  PROFILES_PREVIEW_FINGERPRINT: 'claudedeck:profiles:preview-fingerprint',
  PROFILES_ADD_MOUNT: 'claudedeck:profiles:add-mount',
  PROFILES_REMOVE_MOUNT: 'claudedeck:profiles:remove-mount',
  PROFILES_PICK_DIRECTORY: 'claudedeck:profiles:pick-directory',

  PROXIES_STATE: 'claudedeck:proxies:state',
  PROXIES_IMPORT_CONTENT: 'claudedeck:proxies:import-content',
  PROXIES_ADD_MANUAL: 'claudedeck:proxies:add-manual',
  PROXIES_DELETE_SOURCE: 'claudedeck:proxies:delete-source',
  PROXIES_SAVE_CHAIN: 'claudedeck:proxies:save-chain',
  PROXIES_DELETE_CHAIN: 'claudedeck:proxies:delete-chain',
  PROXIES_PROBE_LATENCY: 'claudedeck:proxies:probe-latency',
  PROXIES_VERIFY_PROFILE_EGRESS: 'claudedeck:proxies:verify-profile-egress',
  PROXIES_REFRESH_SOURCE: 'claudedeck:proxies:refresh-source',
  PROXIES_VERIFY_ALL_EGRESS: 'claudedeck:proxies:verify-all-egress',
  PROXIES_DISCOVER_LOCAL: 'claudedeck:proxies:discover-local',
  PROXIES_IMPORT_LOCAL_CLIENT: 'claudedeck:proxies:import-local-client',
  PROXIES_MIHOMO_INSTALL_INFO: 'claudedeck:proxies:mihomo-install-info',
  PROXIES_INSTALL_MIHOMO: 'claudedeck:proxies:install-mihomo',

  ACCOUNTS_UPDATE_META: 'claudedeck:accounts:update-meta',
  ACCOUNTS_DISPATCH_NEXT: 'claudedeck:accounts:dispatch-next',

  RUNTIME_START: 'claudedeck:runtime:start',
  RUNTIME_STOP: 'claudedeck:runtime:stop',
  RUNTIME_OPEN_SURFACE: 'claudedeck:runtime:open-surface',
  RUNTIME_OPEN_VNC_WINDOW: 'claudedeck:runtime:open-vnc-window',
  RUNTIME_OPEN_HOST_TERMINAL: 'claudedeck:runtime:open-host-terminal',
  RUNTIME_DROP_VNC_FILES: 'claudedeck:runtime:drop-vnc-files',
  RUNTIME_STATUS: 'claudedeck:runtime:status',
  RUNTIME_DIAGNOSTICS: 'claudedeck:runtime:diagnostics',
  RUNTIME_HOST_CAPABILITIES: 'claudedeck:runtime:host-capabilities',
  RUNTIME_LIMA_INSTALL_INFO: 'claudedeck:runtime:lima-install-info',
  RUNTIME_INSTALL_LIMA: 'claudedeck:runtime:install-lima',
  RUNTIME_PREPARE_BASE_VM: 'claudedeck:runtime:prepare-base-vm',

  WINDOW_OPEN_ISOLATED: 'claudedeck:window:open-isolated',
  WINDOW_CLOSE_ISOLATED: 'claudedeck:window:close-isolated',
  WINDOW_TILE_SIDE_BY_SIDE: 'claudedeck:window:tile-side-by-side',
  WINDOW_LIST_OPEN: 'claudedeck:window:list-open',

  MOUNTS_LIST_DIR: 'claudedeck:mounts:list-dir',
  MOUNTS_READ_FILE: 'claudedeck:mounts:read-file',

  AUDIT_FLEET: 'claudedeck:audit:fleet',
  PROFILES_EXPORT_BACKUP: 'claudedeck:profiles:export-backup',
  PROFILES_IMPORT_BACKUP: 'claudedeck:profiles:import-backup',

  CLIPBOARD_READ_TEXT: 'claudedeck:clipboard:read-text',
  CLIPBOARD_WRITE_TEXT: 'claudedeck:clipboard:write-text',

  STORAGE_DIAGNOSTICS: 'claudedeck:storage:diagnostics',
  STORAGE_PRUNE_CACHES: 'claudedeck:storage:prune-caches',

  TRANSLATION_GET_STATE: 'claudedeck:translation:get-state',
  TRANSLATION_UPDATE_SETTINGS: 'claudedeck:translation:update-settings',
  TRANSLATION_TRANSLATE_TEXT: 'claudedeck:translation:translate-text',
  TRANSLATION_GET_STREAM: 'claudedeck:translation:get-stream',
  TRANSLATION_CLEAR_STREAM: 'claudedeck:translation:clear-stream',
  TRANSLATION_CONTROL_VNC: 'claudedeck:translation:control-vnc',
} as const;

export const CreateProfileInputSchema = z.object({
  name: z.string().min(1).max(80),
  group: z.string().min(1).max(48).default('Default'),
  tags: z.array(z.string().min(1).max(32)).max(16).default([]),
  notes: z.string().max(1000).default(''),
  accentColor: z.string().regex(/^#[0-9A-Fa-f]{6}$/).default('#6366f1'),
  runtimeMode: RuntimeModeSchema.default('local-container'),
  localeMode: LocaleModeSchema.default('en_US'),
  proxyMode: z.enum(['node', 'chain']).default('node'),
  proxyTargetId: z.string().nullable().default(null),
  expectedCountryCode: z.string().regex(/^[A-Z]{2}$/).nullable().default(null),
  fingerprintOverrides: z
    .object({
      hostname: z.string().optional(),
      webgl: WebGLPolicySchema.optional(),
      canvas: CanvasPolicySchema.optional(),
      graphicsBackend: GraphicsBackendSchema.optional(),
      screenWidth: z.number().int().min(800).max(3840).optional(),
      screenHeight: z.number().int().min(600).max(2400).optional(),
      pixelRatio: z.union([z.literal(1), z.literal(2)]).optional(),
      customDisplay: z.boolean().optional(),
    })
    .optional(),
  remoteVps: z
    .object({
      endpointUrl: z.string().url(),
      pinnedCertSha256: z.string(),
      credentialToken: z.string().min(8),
    })
    .nullable()
    .optional(),
  initialMounts: z
    .array(
      z.object({
        hostPath: z.string().min(1),
        guestAlias: z.string().min(1).max(48),
        readOnly: z.boolean().default(false),
      }),
    )
    .default([]),
});
export type CreateProfileInput = z.infer<typeof CreateProfileInputSchema>;

export const UpdateProfileInputSchema = z.object({
  id: z.string().uuid(),
  name: z.string().min(1).max(80).optional(),
  group: z.string().min(1).max(48).optional(),
  tags: z.array(z.string().min(1).max(32)).max(16).optional(),
  notes: z.string().max(1000).optional(),
  accentColor: z.string().regex(/^#[0-9A-Fa-f]{6}$/).optional(),
  runtimeMode: RuntimeModeSchema.optional(),
  localeMode: LocaleModeSchema.optional(),
  proxyMode: z.enum(['node', 'chain']).optional(),
  proxyTargetId: z.string().nullable().optional(),
  expectedCountryCode: z.string().regex(/^[A-Z]{2}$/).nullable().optional(),
  display: z
    .object({
      screenWidth: z.number().int().min(800).max(3840),
      screenHeight: z.number().int().min(600).max(2400),
      pixelRatio: z.union([z.literal(1), z.literal(2)]),
    })
    .nullable()
    .optional(),
  remoteVps: z
    .object({
      endpointUrl: z.string().url(),
      pinnedCertSha256: z.string(),
      credentialToken: z.string().min(8).optional(),
    })
    .nullable()
    .optional(),
});
export type UpdateProfileInput = z.infer<typeof UpdateProfileInputSchema>;

export const ImportProxyContentInputSchema = z.object({
  sourceName: z.string().min(1).max(80),
  kind: z.enum(['yaml-import', 'uri-list', 'subscription-url', 'surge-import']),
  contentOrUrl: z.string().min(1).max(8 * 1024 * 1024),
  defaultProtocol: z.enum(['socks5', 'http', 'https', 'ssh']).optional(),
  deduplicate: z.boolean().optional(),
});
export type ImportProxyContentInput = z.infer<typeof ImportProxyContentInputSchema>;

export const AddManualProxyInputSchema = z.object({
  name: z.string().min(1).max(80),
  protocol: ProxyProtocolSchema,
  server: z.string().min(1).max(255),
  port: z.number().int().min(1).max(65535),
  username: z.string().optional(),
  password: z.string().optional(),
  privateKeyPem: z.string().optional(),
  tls: z.boolean().default(false),
  sni: z.string().optional(),
});
export type AddManualProxyInput = z.infer<typeof AddManualProxyInputSchema>;

export const SaveProxyChainInputSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1).max(80),
  hopNodeIds: z.array(z.string().min(1)).min(2).max(5),
});
export type SaveProxyChainInput = z.infer<typeof SaveProxyChainInputSchema>;

export const ResetIdentityModeSchema = z.enum(['quick', 'full']);
export type ResetIdentityMode = z.infer<typeof ResetIdentityModeSchema>;

export const IsolatedWindowTargetSchema = z.enum([
  'claude-web',
  'ip-check',
  'self-test',
  'custom-url',
]);
export type IsolatedWindowTarget = z.infer<typeof IsolatedWindowTargetSchema>;

export const OpenIsolatedWindowInputSchema = z.object({
  profileId: z.string().uuid(),
  target: IsolatedWindowTargetSchema.default('claude-web'),
  customUrl: z.string().url().optional(),
});
export type OpenIsolatedWindowInput = z.infer<typeof OpenIsolatedWindowInputSchema>;

export const IsolatedWindowInfoSchema = z.object({
  profileId: z.string().uuid(),
  windowId: z.number().int(),
  partition: z.string(),
  currentUrl: z.string(),
  appliedTz: z.string(),
  appliedLocale: z.string(),
  appliedAcceptLanguage: z.string(),
  proxyPort: z.number().int(),
  screenWidth: z.number().int(),
  screenHeight: z.number().int(),
  cdpOverridesApplied: z.boolean(),
  openedAt: z.string().datetime(),
});
export type IsolatedWindowInfo = z.infer<typeof IsolatedWindowInfoSchema>;

export const LocalProxyClientDiscoverySchema = z.object({
  id: z.string().min(1),
  clientName: z.string().min(1),
  profileName: z.string().min(1),
  configPath: z.string().min(1),
  format: z.enum(['clash-yaml', 'surge-conf', 'encrypted-unsupported']),
  importable: z.boolean(),
  estimatedNodeCount: z.number().int().nonnegative(),
  reason: z.string().nullable(),
});
export type LocalProxyClientDiscovery = z.infer<typeof LocalProxyClientDiscoverySchema>;

export const MihomoInstallInfoSchema = z.object({
  installed: z.boolean(),
  binaryPath: z.string().nullable(),
  platform: z.string(),
  arch: z.string(),
  recommendedAssetName: z.string(),
  recommendedReleaseUrl: z.string().url(),
  targetInstallPath: z.string(),
  brewCommand: z.string().nullable(),
});
export type MihomoInstallInfo = z.infer<typeof MihomoInstallInfoSchema>;

export const JailedMountDirEntrySchema = z.object({
  name: z.string(),
  guestPath: z.string(),
  kind: z.enum(['file', 'dir']),
  size: z.number().int().nonnegative(),
});
export type JailedMountDirEntry = z.infer<typeof JailedMountDirEntrySchema>;

export const JailedMountFilePreviewSchema = z.object({
  guestAlias: z.string(),
  guestPath: z.string(),
  size: z.number().int().nonnegative(),
  isBinary: z.boolean(),
  truncated: z.boolean(),
  textContent: z.string().nullable(),
});
export type JailedMountFilePreview = z.infer<typeof JailedMountFilePreviewSchema>;

export const FleetAuditFindingSchema = z.object({
  id: z.string(),
  severity: z.enum(['critical', 'warning', 'info']),
  category: z.enum([
    'fingerprint-collision',
    'network-collision',
    'geo-alignment',
    'mount-isolation',
    'proxy-binding',
  ]),
  profileIds: z.array(z.string()),
  summary: z.string(),
  remediation: z.string(),
});
export type FleetAuditFinding = z.infer<typeof FleetAuditFindingSchema>;

export const FleetAuditReportSchema = z.object({
  auditedAt: z.string().datetime(),
  totalProfiles: z.number().int().nonnegative(),
  passedChecks: z.number().int().nonnegative(),
  totalChecks: z.number().int().nonnegative(),
  scorePercent: z.number().int().min(0).max(100),
  findings: z.array(FleetAuditFindingSchema),
});
export type FleetAuditReport = z.infer<typeof FleetAuditReportSchema>;

export const HostRuntimeCapabilitiesSchema = z.object({
  platform: z.string(),
  arch: z.string(),
  hasLimactl: z.boolean(),
  limactlPath: z.string().nullable(),
  hasDocker: z.boolean(),
  dockerPath: z.string().nullable(),
  hasMihomo: z.boolean(),
  mihomoPath: z.string().nullable(),
  hasNativeNetns: z.boolean(),
  hasWsl: z.boolean(),
  supportsNativeIsolatedWindow: z.boolean(),
  recommendedMode: RuntimeModeSchema,
});
export type HostRuntimeCapabilities = z.infer<typeof HostRuntimeCapabilitiesSchema>;

export const ExportProfilesBackupInputSchema = z.object({
  profileIds: z.array(z.string().uuid()).min(1).max(200),
  passphrase: z.string().min(8).max(256),
});
export type ExportProfilesBackupInput = z.infer<typeof ExportProfilesBackupInputSchema>;

export const ImportProfilesBackupInputSchema = z.object({
  payload: z.string().min(32).max(16 * 1024 * 1024),
  passphrase: z.string().min(8).max(256),
  regenerateFingerprints: z.boolean().default(false),
});
export type ImportProfilesBackupInput = z.infer<typeof ImportProfilesBackupInputSchema>;

export const ListJailedMountDirInputSchema = z.object({
  profileId: z.string().uuid(),
  guestAlias: z.string().min(1).max(48),
  relativePath: z.string().max(1024).default(''),
});
export type ListJailedMountDirInput = z.infer<typeof ListJailedMountDirInputSchema>;

export const ReadJailedMountFileInputSchema = z.object({
  profileId: z.string().uuid(),
  guestAlias: z.string().min(1).max(48),
  relativePath: z.string().min(1).max(1024),
});
export type ReadJailedMountFileInput = z.infer<typeof ReadJailedMountFileInputSchema>;

export const UpdateClaudeAccountMetaInputSchema = z.object({
  profileId: z.string().uuid(),
  email: z.string().email().nullable().optional(),
  plan: z.string().max(40).nullable().optional(),
  desktopAuthorized: z.boolean().optional(),
  codeAuthorized: z.boolean().optional(),
  autoDispatch: z.boolean().optional(),
  priority: z.number().int().min(1).max(999).optional(),
  fiveHourUsagePercent: z.number().min(0).max(100).optional(),
  sevenDayUsagePercent: z.number().min(0).max(100).optional(),
  quotaResetAt: z.string().datetime().nullable().optional(),
  activeSessionCount: z.number().int().nonnegative().optional(),
});
export type UpdateClaudeAccountMetaInput = z.infer<typeof UpdateClaudeAccountMetaInputSchema>;

export const AccountDispatchStrategySchema = z.enum(['balanced', 'priority-order']);
export type AccountDispatchStrategy = z.infer<typeof AccountDispatchStrategySchema>;

export const DispatchAccountInputSchema = z.object({
  strategy: AccountDispatchStrategySchema.default('balanced'),
  requireVerifiedEgress: z.boolean().default(true),
  maxFiveHourPercent: z.number().min(1).max(100).default(90),
  maxSevenDayPercent: z.number().min(1).max(100).default(95),
  excludeProfileIds: z.array(z.string().uuid()).default([]),
});
export type DispatchAccountInput = z.infer<typeof DispatchAccountInputSchema>;

export const AccountDispatchDecisionSchema = z.object({
  selectedProfileId: z.string().uuid().nullable(),
  selectedProfileName: z.string().nullable(),
  strategy: AccountDispatchStrategySchema,
  reason: z.string(),
  rankedCandidates: z.array(
    z.object({
      profileId: z.string().uuid(),
      profileName: z.string(),
      score: z.number(),
      fiveHourUsagePercent: z.number(),
      sevenDayUsagePercent: z.number(),
      priority: z.number().int(),
      exitIp: z.string().nullable(),
      timezone: z.string().nullable(),
    }),
  ),
  skippedProfiles: z.array(
    z.object({
      profileId: z.string().uuid(),
      profileName: z.string(),
      reason: z.string(),
    }),
  ),
  decidedAt: z.string().datetime(),
});
export type AccountDispatchDecision = z.infer<typeof AccountDispatchDecisionSchema>;

export const InstallMihomoInputSchema = z.object({
  downloadUrl: z.string().url().optional(),
  expectedSha256: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
  usePinnedOfficialRelease: z.boolean().optional(),
});
export type InstallMihomoInput = z.infer<typeof InstallMihomoInputSchema>;

export const MihomoInstallResultSchema = z.object({
  installed: z.boolean(),
  binaryPath: z.string(),
  sha256: z.string(),
  bytesWritten: z.number().int().nonnegative(),
  installedAt: z.string().datetime(),
});
export type MihomoInstallResult = z.infer<typeof MihomoInstallResultSchema>;

export const BaseVmStatusSchema = z.enum([
  'running',
  'stopped',
  'not-created',
  'unavailable',
]);
export type BaseVmStatus = z.infer<typeof BaseVmStatusSchema>;

export const LimaInstallInfoSchema = z.object({
  installed: z.boolean(),
  binaryPath: z.string().nullable(),
  managedInstallSupported: z.boolean(),
  platform: z.string(),
  arch: z.string(),
  pinnedVersion: z.string(),
  recommendedAssetName: z.string(),
  recommendedReleaseUrl: z.string().url(),
  targetInstallDir: z.string(),
  brewCommand: z.string().nullable(),
  baseVmName: z.string(),
  baseVmStatus: BaseVmStatusSchema,
});
export type LimaInstallInfo = z.infer<typeof LimaInstallInfoSchema>;

export const InstallLimaInputSchema = z.object({
  downloadUrl: z.string().url().optional(),
  expectedSha256: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
  usePinnedOfficialRelease: z.boolean().optional(),
});
export type InstallLimaInput = z.infer<typeof InstallLimaInputSchema>;

export const LimaInstallResultSchema = z.object({
  installed: z.boolean(),
  binaryPath: z.string(),
  installRootDir: z.string(),
  version: z.string(),
  sha256: z.string(),
  bytesWritten: z.number().int().nonnegative(),
  installedAt: z.string().datetime(),
});
export type LimaInstallResult = z.infer<typeof LimaInstallResultSchema>;

export const PrepareBaseVmInputSchema = z.object({
  installGuestPackages: z.boolean().default(true),
});
export type PrepareBaseVmInput = z.infer<typeof PrepareBaseVmInputSchema>;

export const PrepareBaseVmResultSchema = z.object({
  ready: z.boolean(),
  vmName: z.string(),
  vmStatus: BaseVmStatusSchema,
  guestPackagesReady: z.boolean(),
  preparedAt: z.string().datetime(),
  detail: z.string(),
});
export type PrepareBaseVmResult = z.infer<typeof PrepareBaseVmResultSchema>;

export const StorageCategoryIdSchema = z.enum([
  'app-bundle',
  'user-data',
  'electron-cache',
  'mihomo-cache',
  'lima-cache',
  'vm-disk',
]);
export type StorageCategoryId = z.infer<typeof StorageCategoryIdSchema>;

export const StorageCategoryEntrySchema = z.object({
  id: StorageCategoryIdSchema,
  label: z.string(),
  available: z.boolean(),
  allocatedBytes: z.number().int().nonnegative(),
  logicalBytes: z.number().int().nonnegative(),
  reclaimableBytes: z.number().int().nonnegative(),
  prunable: z.boolean(),
  statusNote: z.string().nullable(),
});
export type StorageCategoryEntry = z.infer<typeof StorageCategoryEntrySchema>;

export const StorageDiagnosticsReportSchema = z.object({
  collectedAt: z.string().datetime(),
  platform: z.string(),
  arch: z.string(),
  vmStatus: z.enum(['running', 'stopped', 'not-created', 'unavailable']),
  guestRootUsedBytes: z.number().int().nonnegative().nullable(),
  guestRootTotalBytes: z.number().int().nonnegative().nullable(),
  totalAllocatedBytes: z.number().int().nonnegative(),
  totalLogicalBytes: z.number().int().nonnegative(),
  totalReclaimableBytes: z.number().int().nonnegative(),
  categories: z.array(StorageCategoryEntrySchema),
});
export type StorageDiagnosticsReport = z.infer<typeof StorageDiagnosticsReportSchema>;

export const PruneCachesInputSchema = z.object({
  limaDownloadCache: z.boolean().default(true),
  guestVmCaches: z.boolean().default(true),
  electronHttpCache: z.boolean().default(true),
  mihomoAndScratchCache: z.boolean().default(true),
});
export type PruneCachesInput = z.infer<typeof PruneCachesInputSchema>;

export const PruneCachesResultSchema = z.object({
  prunedAt: z.string().datetime(),
  reclaimedAllocatedBytes: z.number().int().nonnegative(),
  reclaimedLogicalBytes: z.number().int().nonnegative(),
  steps: z.array(
    z.object({
      id: z.string(),
      status: z.enum(['pruned', 'skipped', 'failed']),
      reclaimedBytes: z.number().int().nonnegative(),
      detail: z.string(),
    }),
  ),
  diagnostics: StorageDiagnosticsReportSchema,
});
export type PruneCachesResult = z.infer<typeof PruneCachesResultSchema>;

export interface ProxiesStateSnapshot {
  sources: ProxySource[];
  nodes: ProxyNode[];
  chains: ProxyChain[];
  mihomoRunning: boolean;
  mihomoBinaryPath: string | null;
}

export const RefreshProxySourceInputSchema = z.object({
  sourceId: z.string().min(1),
});
export type RefreshProxySourceInput = z.infer<typeof RefreshProxySourceInputSchema>;

export interface RefreshProxySourceResult {
  snapshot: ProxiesStateSnapshot;
  sourceId: string;
  addedCount: number;
  updatedCount: number;
  removedCount: number;
  warnings: string[];
}

export const VerifyAllProfilesEgressInputSchema = z.object({
  profileIds: z.array(z.string().uuid()).max(200).optional(),
});
export type VerifyAllProfilesEgressInput = z.infer<typeof VerifyAllProfilesEgressInputSchema>;

export interface BatchProfileEgressEntry {
  profileId: string;
  profileName: string;
  status: 'verified' | 'failed' | 'skipped';
  egress: EgressCheckResult | null;
  reason?: string;
}

export interface VerifyAllProfilesEgressResult {
  checkedAt: string;
  total: number;
  verifiedCount: number;
  failedCount: number;
  skippedCount: number;
  results: BatchProfileEgressEntry[];
}

export interface ProfileDiagnosticsReport {
  profile: Profile;
  runtime: RuntimeInstanceInfo | null;
  lastEgress: EgressCheckResult | null;
  securityChecks: Array<{
    id: string;
    label: string;
    passed: boolean;
    detail: string;
  }>;
}

export interface ClaudeDeckBridgeApi {
  listProfiles(): Promise<Profile[]>;
  createProfile(input: CreateProfileInput): Promise<Profile>;
  updateProfile(input: UpdateProfileInput): Promise<Profile>;
  deleteProfile(profileId: string): Promise<void>;
  cloneProfile(profileId: string, newName?: string): Promise<Profile>;
  resetProfileIdentity(profileId: string, mode: ResetIdentityMode): Promise<Profile>;
  previewFingerprint(): Promise<FingerprintIdentity>;
  addAuthorizedMount(
    profileId: string,
    mount: { hostPath: string; guestAlias: string; readOnly?: boolean },
  ): Promise<Profile>;
  removeAuthorizedMount(profileId: string, mountId: string): Promise<Profile>;
  pickProjectDirectory(): Promise<string | null>;

  getProxiesState(): Promise<ProxiesStateSnapshot>;
  importProxyContent(input: ImportProxyContentInput): Promise<ProxiesStateSnapshot>;
  addManualProxy(input: AddManualProxyInput): Promise<ProxiesStateSnapshot>;
  deleteProxySource(sourceId: string): Promise<ProxiesStateSnapshot>;
  saveProxyChain(input: SaveProxyChainInput): Promise<ProxiesStateSnapshot>;
  deleteProxyChain(chainId: string): Promise<ProxiesStateSnapshot>;
  probeNodesLatency(nodeIds?: string[]): Promise<ProxiesStateSnapshot>;
  verifyProfileEgress(profileId: string): Promise<EgressCheckResult>;
  refreshProxySource(sourceId: string): Promise<RefreshProxySourceResult>;
  verifyAllProfilesEgress(
    input?: VerifyAllProfilesEgressInput,
  ): Promise<VerifyAllProfilesEgressResult>;
  discoverLocalProxyClients(): Promise<LocalProxyClientDiscovery[]>;
  importLocalProxyClient(clientId: string): Promise<ProxiesStateSnapshot>;
  getMihomoInstallInfo(): Promise<MihomoInstallInfo>;
  installMihomoBinary(input?: InstallMihomoInput): Promise<MihomoInstallResult>;

  updateClaudeAccountMeta(input: UpdateClaudeAccountMetaInput): Promise<Profile>;
  dispatchNextClaudeAccount(input?: Partial<DispatchAccountInput>): Promise<AccountDispatchDecision>;

  startProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo>;
  stopProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo>;
  openWorkbenchSurface(
    profileId: string,
    surface: WorkbenchSurface,
  ): Promise<RuntimeInstanceInfo>;
  openVncPopoutWindow(profileId: string): Promise<{ opened: boolean }>;
  openHostTerminal(profileId: string): Promise<OpenHostTerminalResult>;
  dropFilesToVnc(
    input: DropVncFilesInput,
    rawDomFiles?: readonly unknown[],
  ): Promise<DropVncFilesResult>;
  getRuntimeStatus(profileId: string): Promise<RuntimeInstanceInfo | null>;
  getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport>;
  getHostRuntimeCapabilities(): Promise<HostRuntimeCapabilities>;
  getLimaInstallInfo(): Promise<LimaInstallInfo>;
  installLimaRuntime(input?: InstallLimaInput): Promise<LimaInstallResult>;
  prepareLimaBaseVm(input?: Partial<PrepareBaseVmInput>): Promise<PrepareBaseVmResult>;

  openIsolatedWindow(input: OpenIsolatedWindowInput): Promise<IsolatedWindowInfo>;
  closeIsolatedWindow(profileId: string): Promise<void>;
  tileIsolatedWindows(profileIds: [string, string]): Promise<IsolatedWindowInfo[]>;
  listIsolatedWindows(): Promise<IsolatedWindowInfo[]>;

  listJailedMountDir(input: ListJailedMountDirInput): Promise<JailedMountDirEntry[]>;
  readJailedMountFile(input: ReadJailedMountFileInput): Promise<JailedMountFilePreview>;

  runFleetIsolationAudit(): Promise<FleetAuditReport>;
  exportProfilesBackup(
    input: ExportProfilesBackupInput,
  ): Promise<{ payload: string; count: number }>;
  importProfilesBackup(input: ImportProfilesBackupInput): Promise<Profile[]>;

  readClipboardText(options?: { userInitiated?: boolean; profileId?: string }): Promise<string>;
  writeClipboardText(text: string, options?: { profileId?: string }): Promise<void>;

  getStorageDiagnostics(): Promise<StorageDiagnosticsReport>;
  pruneCaches(input?: Partial<PruneCachesInput>): Promise<PruneCachesResult>;

  getTranslationState(): Promise<TranslationStateSnapshot>;
  updateTranslationSettings(input: UpdateTranslationSettingsInput): Promise<TranslationStateSnapshot>;
  translateText(input: TranslateTextInput): Promise<TranslateTextResult>;
  getProfileTranslationStream(profileId: string): Promise<ProfileTranslationStreamSnapshot>;
  clearProfileTranslationStream(profileId: string, clearCache?: boolean): Promise<void>;
  controlVncDesktop(input: VncTranslatorControlCommand): Promise<VncTranslatorControlResult>;

  onStateChanged?(listener: () => void): () => void;
  onVncControlCommand?(listener: (command: VncTranslatorControlCommand) => void): () => void;
}

export {
  AuthorizedMountSchema,
  CustomTranslationChannelSchema,
  DropVncFilesInputSchema,
  DropVncFilesResultSchema,
  DroppedHostFileItemSchema,
  EgressCheckResultSchema,
  FingerprintIdentitySchema,
  OpenHostTerminalResultSchema,
  ProfileSchema,
  ProfileTranslationStreamSnapshotSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  RemoteVpsConfigSchema,
  RuntimeInstanceInfoSchema,
  TranslateTextInputSchema,
  TranslateTextResultSchema,
  TranslatedStreamBlockSchema,
  TranslationDirectionSchema,
  TranslationSettingsSchema,
  TranslationStateSnapshotSchema,
  TranslationSurfaceSchema,
  TranslationUsageSnapshotSchema,
  UpdateTranslationSettingsInputSchema,
  VncTranslatorControlCommandSchema,
  VncTranslatorControlResultSchema,
  WorkbenchSurfaceSchema,
  type CustomTranslationChannel,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type DroppedHostFileItem,
  type OpenHostTerminalResult,
  type ProfileTranslationStreamSnapshot,
  type TranslateTextInput,
  type TranslateTextResult,
  type TranslatedStreamBlock,
  type TranslationDirection,
  type TranslationSettings,
  type TranslationStateSnapshot,
  type TranslationSurface,
  type TranslationUsageSnapshot,
  type UpdateTranslationSettingsInput,
  type VncTranslatorControlCommand,
  type VncTranslatorControlResult,
};
