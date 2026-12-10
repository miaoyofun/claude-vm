import { z } from 'zod/v3';
import {
  AccountTelemetrySourceSchema,
  AuthorizedMountSchema,
  CanvasPolicySchema,
  CustomTranslationChannelSchema,
  DomainExitOverrideSchema,
  DropVncFilesInputSchema,
  DropVncFilesResultSchema,
  DroppedHostFileItemSchema,
  EgressCheckResultSchema,
  EgressLockModeSchema,
  EgressServiceProbeItemSchema,
  EgressServiceProbeStatusSchema,
  EgressServiceReachabilityMatrixSchema,
  FingerprintIdentitySchema,
  GraphicsBackendSchema,
  IpReputationClassSchema,
  IpReputationRiskSchema,
  LocaleModeSchema,
  OpenHostTerminalResultSchema,
  OsPersonaSchema,
  ProfileSchema,
  ProfileTranslationStreamSnapshotSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxyProtocolSchema,
  ProxySourceSchema,
  RemoteVpsConfigSchema,
  RuntimeInstanceInfoSchema,
  RuntimeModeSchema,
  RuntimeSettingsSchema,
  StrictDomainSuffixSchema,
  SubscriptionQuotaInfoSchema,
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
  type AccountTelemetrySource,
  type CustomTranslationChannel,
  type DomainExitOverride,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type DroppedHostFileItem,
  type EgressCheckResult,
  type EgressLockMode,
  type EgressServiceProbeItem,
  type EgressServiceProbeStatus,
  type EgressServiceReachabilityMatrix,
  type FingerprintIdentity,
  type IpReputationClass,
  type IpReputationRisk,
  type OpenHostTerminalResult,
  type OsPersona,
  type Profile,
  type ProfileTranslationStreamSnapshot,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
  type RuntimeInstanceInfo,
  type RuntimeSettings,
  type StrictDomainSuffix,
  type SubscriptionQuotaInfo,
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
  PROXIES_UPDATE_SOURCE: 'claudedeck:proxies:update-source',
  PROXIES_VERIFY_ALL_EGRESS: 'claudedeck:proxies:verify-all-egress',
  PROXIES_DISCOVER_LOCAL: 'claudedeck:proxies:discover-local',
  PROXIES_IMPORT_LOCAL_CLIENT: 'claudedeck:proxies:import-local-client',
  PROXIES_MIHOMO_INSTALL_INFO: 'claudedeck:proxies:mihomo-install-info',
  PROXIES_INSTALL_MIHOMO: 'claudedeck:proxies:install-mihomo',

  ACCOUNTS_UPDATE_META: 'claudedeck:accounts:update-meta',
  ACCOUNTS_DISPATCH_NEXT: 'claudedeck:accounts:dispatch-next',
  ACCOUNTS_HANDOFF_SESSION: 'claudedeck:accounts:handoff-session',

  RUNTIME_START: 'claudedeck:runtime:start',
  RUNTIME_STOP: 'claudedeck:runtime:stop',
  RUNTIME_OPEN_SURFACE: 'claudedeck:runtime:open-surface',
  RUNTIME_OPEN_VNC_WINDOW: 'claudedeck:runtime:open-vnc-window',
  RUNTIME_OPEN_HOST_TERMINAL: 'claudedeck:runtime:open-host-terminal',
  RUNTIME_DROP_VNC_FILES: 'claudedeck:runtime:drop-vnc-files',
  RUNTIME_PASTE_VNC_IMAGE: 'claudedeck:runtime:paste-vnc-image',
  RUNTIME_LIST_GUEST_FILES: 'claudedeck:runtime:list-guest-files',
  RUNTIME_PULL_GUEST_FILE: 'claudedeck:runtime:pull-guest-file',
  RUNTIME_GUEST_PACKAGE_INFO: 'claudedeck:runtime:guest-package-info',
  RUNTIME_UPGRADE_GUEST_PACKAGES: 'claudedeck:runtime:upgrade-guest-packages',
  RUNTIME_MANAGE_SNAPSHOTS: 'claudedeck:runtime:manage-snapshots',
  RUNTIME_PROVISION_REMOTE_VPS: 'claudedeck:runtime:provision-remote-vps',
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
  SECURITY_WATCHDOG_STATUS: 'claudedeck:security:watchdog-status',
  PROFILES_EXPORT_BACKUP: 'claudedeck:profiles:export-backup',
  PROFILES_IMPORT_BACKUP: 'claudedeck:profiles:import-backup',

  CLIPBOARD_READ_TEXT: 'claudedeck:clipboard:read-text',
  CLIPBOARD_WRITE_TEXT: 'claudedeck:clipboard:write-text',
  CLIPBOARD_READ_IMAGE_PNG: 'claudedeck:clipboard:read-image-png',

  STORAGE_DIAGNOSTICS: 'claudedeck:storage:diagnostics',
  STORAGE_PRUNE_CACHES: 'claudedeck:storage:prune-caches',

  TRANSLATION_GET_STATE: 'claudedeck:translation:get-state',
  TRANSLATION_UPDATE_SETTINGS: 'claudedeck:translation:update-settings',
  TRANSLATION_TRANSLATE_TEXT: 'claudedeck:translation:translate-text',
  TRANSLATION_GET_STREAM: 'claudedeck:translation:get-stream',
  TRANSLATION_CLEAR_STREAM: 'claudedeck:translation:clear-stream',
  TRANSLATION_EXPORT_HISTORY: 'claudedeck:translation:export-history',
  TRANSLATION_CONTROL_VNC: 'claudedeck:translation:control-vnc',

  APP_CHECK_UPDATES: 'claudedeck:app:check-updates',
  APP_INSTALL_UPDATE: 'claudedeck:app:install-update',

  BROWSER_EMBEDDED_MANAGE: 'claudedeck:browser:embedded-manage',
  TERMINAL_GUEST_MANAGE: 'claudedeck:terminal:guest-manage',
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
  egressLockMode: EgressLockModeSchema.optional(),
  enableSameTzFailover: z.boolean().optional(),
  standbyNodeIds: z.array(z.string().min(1)).max(8).optional(),
  domainExitOverrides: z.array(DomainExitOverrideSchema).max(8).optional(),
  fingerprintOverrides: z
    .object({
      hostname: z.string().optional(),
      osPersona: OsPersonaSchema.optional(),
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
  egressLockMode: EgressLockModeSchema.optional(),
  enableSameTzFailover: z.boolean().optional(),
  standbyNodeIds: z.array(z.string().min(1)).max(8).optional(),
  domainExitOverrides: z.array(DomainExitOverrideSchema).max(8).optional(),
  osPersona: OsPersonaSchema.nullable().optional(),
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
  autoRefreshMinutes: z.number().int().min(0).max(10080).optional(),
});
export type ImportProxyContentInput = z.infer<typeof ImportProxyContentInputSchema>;

export const UpdateProxySourceInputSchema = z.object({
  sourceId: z.string().min(1),
  name: z.string().min(1).max(80).optional(),
  autoRefreshMinutes: z.number().int().min(0).max(10080).optional(),
});
export type UpdateProxySourceInput = z.infer<typeof UpdateProxySourceInputSchema>;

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
  rateLimitedUntil: z.string().datetime().nullable().optional(),
  lastTelemetryAt: z.string().datetime().nullable().optional(),
  telemetrySource: AccountTelemetrySourceSchema.optional(),
  activeSessionCount: z.number().int().nonnegative().optional(),
});
export type UpdateClaudeAccountMetaInput = z.infer<typeof UpdateClaudeAccountMetaInputSchema>;

export const HandoffSurfaceTargetSchema = z.enum([
  'isolated-web',
  'claude-desktop',
  'claude-code',
  'none',
]);
export type HandoffSurfaceTarget = z.infer<typeof HandoffSurfaceTargetSchema>;

export const HandoffAccountSessionInputSchema = z.object({
  sourceProfileId: z.string().uuid(),
  targetProfileId: z.string().uuid().optional(),
  strategy: z.enum(['balanced', 'priority-order']).default('balanced'),
  contextSummary: z.string().max(32 * 1024).default(''),
  copyAuthorizedMounts: z.boolean().default(true),
  markSourceRateLimited: z.boolean().default(true),
  launchTargetSurface: HandoffSurfaceTargetSchema.default('isolated-web'),
});
export type HandoffAccountSessionInput = z.infer<typeof HandoffAccountSessionInputSchema>;

export const HandoffAccountSessionResultSchema = z.object({
  sourceProfileId: z.string().uuid(),
  targetProfileId: z.string().uuid(),
  targetProfileName: z.string(),
  copiedMountCount: z.number().int().nonnegative(),
  stagedPromptText: z.string(),
  launchedSurface: HandoffSurfaceTargetSchema,
  handedOffAt: z.string().datetime(),
});
export type HandoffAccountSessionResult = z.infer<typeof HandoffAccountSessionResultSchema>;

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
  preservedBindingsCount?: number;
  deferredActiveProfileIds?: string[];
  warnings: string[];
}

export const GuestFileRootSchema = z.enum(['downloads', 'workspace']);
export type GuestFileRoot = z.infer<typeof GuestFileRootSchema>;

export const GuestFileEntrySchema = z.object({
  name: z.string().min(1),
  relativePath: z.string().min(1),
  root: GuestFileRootSchema,
  kind: z.enum(['file', 'dir']),
  sizeBytes: z.number().int().nonnegative(),
  modifiedAt: z.string().datetime(),
});
export type GuestFileEntry = z.infer<typeof GuestFileEntrySchema>;

export const ListGuestFilesInputSchema = z.object({
  profileId: z.string().uuid(),
  root: GuestFileRootSchema.default('downloads'),
  subpath: z.string().max(512).default(''),
});
export type ListGuestFilesInput = z.infer<typeof ListGuestFilesInputSchema>;

export const ListGuestFilesResultSchema = z.object({
  profileId: z.string().uuid(),
  root: GuestFileRootSchema,
  subpath: z.string(),
  entries: z.array(GuestFileEntrySchema),
  listedAt: z.string().datetime(),
});
export type ListGuestFilesResult = z.infer<typeof ListGuestFilesResultSchema>;

export const PullGuestFileInputSchema = z.object({
  profileId: z.string().uuid(),
  root: GuestFileRootSchema.default('downloads'),
  relativePath: z.string().min(1).max(1024),
  revealInFolder: z.boolean().default(true),
  askDestination: z.boolean().default(false),
});
export type PullGuestFileInput = z.infer<typeof PullGuestFileInputSchema>;

export const PullGuestFileResultSchema = z.object({
  ok: z.boolean(),
  savedFileName: z.string(),
  bytesWritten: z.number().int().nonnegative(),
  sha256: z.string(),
  revealedInFolder: z.boolean(),
  pulledAt: z.string().datetime(),
});
export type PullGuestFileResult = z.infer<typeof PullGuestFileResultSchema>;

export const GetGuestPackageInfoInputSchema = z.object({
  proxyProfileId: z.string().uuid().optional(),
  checkRemoteLatest: z.boolean().default(false),
});
export type GetGuestPackageInfoInput = z.infer<typeof GetGuestPackageInfoInputSchema>;

export const GuestPackageInfoResultSchema = z.object({
  vmStatus: BaseVmStatusSchema,
  claudeDesktopInstalledVersion: z.string().nullable(),
  claudeCodeInstalledVersion: z.string().nullable(),
  claudeCodeLatestVersion: z.string().nullable(),
  proxyRouted: z.boolean(),
  checkedAt: z.string().datetime(),
});
export type GuestPackageInfoResult = z.infer<typeof GuestPackageInfoResultSchema>;

export const UpgradeGuestPackagesInputSchema = z.object({
  proxyProfileId: z.string().uuid(),
  upgradeClaudeDesktop: z.boolean().default(true),
  upgradeClaudeCode: z.boolean().default(true),
});
export type UpgradeGuestPackagesInput = z.infer<typeof UpgradeGuestPackagesInputSchema>;

export const UpgradeGuestPackagesResultSchema = z.object({
  ok: z.boolean(),
  claudeDesktopVersion: z.string().nullable(),
  claudeCodeVersion: z.string().nullable(),
  proxyExitIp: z.string().nullable(),
  upgradedAt: z.string().datetime(),
  detail: z.string(),
});
export type UpgradeGuestPackagesResult = z.infer<typeof UpgradeGuestPackagesResultSchema>;

export const ProfileSnapshotEntrySchema = z.object({
  snapshotId: z.string().min(1).max(80),
  profileId: z.string().uuid(),
  label: z.string().min(1).max(120),
  sizeBytes: z.number().int().nonnegative(),
  createdAt: z.string().datetime(),
});
export type ProfileSnapshotEntry = z.infer<typeof ProfileSnapshotEntrySchema>;

export const ManageProfileSnapshotsInputSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('list'),
    profileId: z.string().uuid(),
  }),
  z.object({
    action: z.literal('create'),
    profileId: z.string().uuid(),
    label: z.string().min(1).max(120).default('Manual Checkpoint'),
  }),
  z.object({
    action: z.literal('restore'),
    profileId: z.string().uuid(),
    snapshotId: z.string().min(1).max(80),
  }),
  z.object({
    action: z.literal('delete'),
    profileId: z.string().uuid(),
    snapshotId: z.string().min(1).max(80),
  }),
]);
export type ManageProfileSnapshotsInput = z.infer<typeof ManageProfileSnapshotsInputSchema>;

export const ManageProfileSnapshotsResultSchema = z.object({
  profileId: z.string().uuid(),
  snapshots: z.array(ProfileSnapshotEntrySchema),
  activeAction: z.enum(['list', 'create', 'restore', 'delete']),
  detail: z.string(),
});
export type ManageProfileSnapshotsResult = z.infer<typeof ManageProfileSnapshotsResultSchema>;

export const ProvisionRemoteVpsInputSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('probe-host-key'),
    host: z.string().min(1).max(255),
    sshPort: z.number().int().min(1).max(65535).default(22),
  }),
  z.object({
    action: z.literal('provision'),
    host: z.string().min(1).max(255),
    sshPort: z.number().int().min(1).max(65535).default(22),
    sshUsername: z.string().min(1).max(64).default('root'),
    sshPassword: z.string().max(512).optional(),
    sshPrivateKeyPem: z.string().max(32768).optional(),
    expectedHostKeySha256: z.string().min(16).max(128),
    tunnelPort: z.number().int().min(1024).max(65535).default(8443),
  }),
]);
export type ProvisionRemoteVpsInput = z.infer<typeof ProvisionRemoteVpsInputSchema>;

export const ProvisionRemoteVpsResultSchema = z.object({
  action: z.enum(['probe-host-key', 'provision']),
  host: z.string(),
  sshPort: z.number().int(),
  hostKeyType: z.string().nullable(),
  hostKeySha256: z.string(),
  endpointUrl: z.string().url().nullable().default(null),
  pinnedCertSha256: z.string().nullable().default(null),
  credentialToken: z.string().nullable().default(null),
  detail: z.string(),
});
export type ProvisionRemoteVpsResult = z.infer<typeof ProvisionRemoteVpsResultSchema>;

export const ExportTranslationHistoryInputSchema = z.object({
  profileId: z.string().uuid(),
  query: z.string().max(256).default(''),
  format: z.enum(['markdown', 'json']).default('markdown'),
  saveToDisk: z.boolean().default(false),
});
export type ExportTranslationHistoryInput = z.infer<typeof ExportTranslationHistoryInputSchema>;

export const ExportTranslationHistoryResultSchema = z.object({
  profileId: z.string().uuid(),
  matchedCount: z.number().int().nonnegative(),
  format: z.enum(['markdown', 'json']),
  content: z.string(),
  saved: z.boolean(),
  exportedAt: z.string().datetime(),
});
export type ExportTranslationHistoryResult = z.infer<typeof ExportTranslationHistoryResultSchema>;

export const CheckAppUpdatesInputSchema = z.object({
  forceRefresh: z.boolean().default(false),
});
export type CheckAppUpdatesInput = z.infer<typeof CheckAppUpdatesInputSchema>;

export const AppUpdateStatusSchema = z.object({
  currentVersion: z.string(),
  latestVersion: z.string().nullable(),
  updateAvailable: z.boolean(),
  platform: z.string(),
  arch: z.string(),
  assetName: z.string().nullable(),
  assetDownloadUrl: z.string().url().nullable(),
  expectedSha256: z.string().nullable(),
  releaseNotes: z.string().nullable(),
  releaseHtmlUrl: z.string().url().nullable(),
  canAutoInstall: z.boolean(),
  checkedAt: z.string().datetime(),
  error: z.string().nullable().default(null),
  signatureMode: z.enum(['optional', 'enforced']).optional(),
  signatureAssetUrl: z.string().nullable().optional(),
  signaturePresent: z.boolean().optional(),
});
export type AppUpdateStatus = z.infer<typeof AppUpdateStatusSchema>;

export const InstallAppUpdateInputSchema = z.object({
  expectedVersion: z.string().optional(),
  relaunchAfterInstall: z.boolean().default(false),
});
export type InstallAppUpdateInput = z.infer<typeof InstallAppUpdateInputSchema>;

export const InstallAppUpdateResultSchema = z.object({
  ok: z.boolean(),
  installedVersion: z.string(),
  assetName: z.string(),
  sha256: z.string(),
  bytesDownloaded: z.number().int().nonnegative(),
  installMethod: z.enum([
    'macos-dmg-app-swap',
    'windows-installer-launch',
    'linux-appimage-swap',
    'staged-download',
  ]),
  relaunchScheduled: z.boolean(),
  detail: z.string(),
  installedAt: z.string().datetime(),
  signatureVerified: z.boolean().optional(),
});
export type InstallAppUpdateResult = z.infer<typeof InstallAppUpdateResultSchema>;

export const HostClipboardImageResultSchema = z.object({
  hasImage: z.boolean(),
  pngBase64: z.string().nullable(),
  width: z.number().int().min(0),
  height: z.number().int().min(0),
  byteLength: z.number().int().min(0),
});
export type HostClipboardImageResult = z.infer<typeof HostClipboardImageResultSchema>;

export const PasteVncImageInputSchema = z.object({
  profileId: z.string().min(1),
  pngBase64: z.string().min(1).max(18_000_000),
  width: z.number().int().min(0).max(16384).optional(),
  height: z.number().int().min(0).max(16384).optional(),
});
export type PasteVncImageInput = z.infer<typeof PasteVncImageInputSchema>;

export const PasteVncImageResultSchema = z.object({
  ok: z.boolean(),
  method: z.enum(['xclip-image', 'staged-fallback']),
  width: z.number().int().min(0),
  height: z.number().int().min(0),
  detail: z.string(),
});
export type PasteVncImageResult = z.infer<typeof PasteVncImageResultSchema>;

export const EgressWatchdogAlertSchema = z.object({
  id: z.string().min(1),
  profileId: z.string().uuid(),
  profileName: z.string(),
  reason: z.enum([
    'ip-changed',
    'asn-changed',
    'country-or-tz-changed',
    'fleet-ip-collision',
    'probe-failed',
  ]),
  previousExitIp: z.string().nullable(),
  currentExitIp: z.string().nullable(),
  previousAsn: z.string().nullable(),
  currentAsn: z.string().nullable(),
  collidingProfileId: z.string().uuid().nullable().default(null),
  severedAt: z.string().datetime(),
  detail: z.string(),
});
export type EgressWatchdogAlert = z.infer<typeof EgressWatchdogAlertSchema>;

export const ManageEgressWatchdogInputSchema = z.object({
  action: z.enum(['status', 'probe-now', 'clear-alerts']).default('status'),
});
export type ManageEgressWatchdogInput = z.infer<typeof ManageEgressWatchdogInputSchema>;

export const EgressWatchdogStateSchema = z.object({
  running: z.boolean(),
  monitoredProfileIds: z.array(z.string().uuid()),
  lastSweepAt: z.string().datetime().nullable(),
  totalSweeps: z.number().int().nonnegative(),
  totalSeveredCount: z.number().int().nonnegative(),
  alerts: z.array(EgressWatchdogAlertSchema),
});
export type EgressWatchdogState = z.infer<typeof EgressWatchdogStateSchema>;

export const VerifyAllProfilesEgressInputSchema = z.object({
  profileIds: z.array(z.string().uuid()).max(200).optional(),
});
export type VerifyAllProfilesEgressInput = z.infer<typeof VerifyAllProfilesEgressInputSchema>;

export const WorkbenchViewIdSchema = z.enum([
  'overview',
  'browser',
  'claude-desktop',
  'claude-code',
]);
export type WorkbenchViewId = z.infer<typeof WorkbenchViewIdSchema>;

export const EmbeddedBrowserRedirectSourceSchema = z.enum([
  'manual',
  'claude-desktop',
  'claude-code',
  'xdg-open',
]);
export type EmbeddedBrowserRedirectSource = z.infer<typeof EmbeddedBrowserRedirectSourceSchema>;

export const EmbeddedBrowserLoadErrorSchema = z.object({
  errorCode: z.number().int(),
  errorDescription: z.string().max(300),
  failedUrl: z.string().max(4096),
  category: z.enum(['proxy-blocked', 'tls-error', 'dns-error', 'timeout', 'network-error']),
  occurredAt: z.string(),
});
export type EmbeddedBrowserLoadError = z.infer<typeof EmbeddedBrowserLoadErrorSchema>;

export const EmbeddedBrowserTabSchema = z.object({
  tabId: z.string().min(1).max(64),
  url: z.string(),
  title: z.string(),
  isLoading: z.boolean(),
  canGoBack: z.boolean(),
  canGoForward: z.boolean(),
  unreadRedirect: z.boolean().default(false),
  redirectSource: EmbeddedBrowserRedirectSourceSchema.default('manual'),
  loadError: EmbeddedBrowserLoadErrorSchema.nullable().default(null),
  zoomFactor: z.number().min(0.5).max(2.0).default(1),
  createdAt: z.string().datetime(),
});
export type EmbeddedBrowserTab = z.infer<typeof EmbeddedBrowserTabSchema>;

export const EmbeddedBrowserDownloadItemSchema = z.object({
  id: z.string().min(1),
  fileName: z.string().min(1).max(255),
  savePath: z.string().max(1024).nullable().default(null),
  totalBytes: z.number().int().min(0),
  receivedBytes: z.number().int().min(0),
  state: z.enum(['progressing', 'completed', 'cancelled', 'interrupted']),
  startedAt: z.string(),
  completedAt: z.string().nullable().default(null),
});
export type EmbeddedBrowserDownloadItem = z.infer<typeof EmbeddedBrowserDownloadItemSchema>;

export const EmbeddedBrowserFindStateSchema = z.object({
  active: z.boolean(),
  query: z.string().max(200),
  activeMatchOrdinal: z.number().int().min(0),
  matches: z.number().int().min(0),
});
export type EmbeddedBrowserFindState = z.infer<typeof EmbeddedBrowserFindStateSchema>;

export const EmbeddedOAuthRelayEventSchema = z.object({
  kind: z.enum(['loopback-http', 'claude-protocol']),
  callbackOrigin: z.string(),
  ok: z.boolean(),
  statusCode: z.number().int().nullable().default(null),
  targetView: WorkbenchViewIdSchema,
  detail: z.string(),
  completedAt: z.string().datetime(),
});
export type EmbeddedOAuthRelayEvent = z.infer<typeof EmbeddedOAuthRelayEventSchema>;

export const EmbeddedBrowserBoundsSchema = z.object({
  x: z.number().int().min(0).max(16384),
  y: z.number().int().min(0).max(16384),
  width: z.number().int().min(0).max(16384),
  height: z.number().int().min(0).max(16384),
});
export type EmbeddedBrowserBounds = z.infer<typeof EmbeddedBrowserBoundsSchema>;

export const ManageEmbeddedBrowserInputSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('get-state'),
    profileId: z.string().uuid(),
  }),
  z.object({
    action: z.literal('open-tab'),
    profileId: z.string().uuid(),
    url: z.string().max(4096).optional(),
    target: IsolatedWindowTargetSchema.optional(),
    activate: z.boolean().default(true),
    fromGuestRedirect: z.boolean().default(false),
    redirectSource: EmbeddedBrowserRedirectSourceSchema.default('manual'),
  }),
  z.object({
    action: z.literal('activate-tab'),
    profileId: z.string().uuid(),
    tabId: z.string().min(1).max(64),
  }),
  z.object({
    action: z.literal('close-tab'),
    profileId: z.string().uuid(),
    tabId: z.string().min(1).max(64),
  }),
  z.object({
    action: z.literal('navigate'),
    profileId: z.string().uuid(),
    tabId: z.string().min(1).max(64).optional(),
    navAction: z.enum(['goto', 'back', 'forward', 'reload', 'stop']),
    url: z.string().max(4096).optional(),
  }),
  z.object({
    action: z.literal('set-viewport'),
    profileId: z.string().uuid(),
    visible: z.boolean(),
    bounds: EmbeddedBrowserBoundsSchema,
  }),
  z.object({
    action: z.literal('mark-read'),
    profileId: z.string().uuid(),
    tabId: z.string().min(1).max(64).optional(),
  }),
  z.object({
    action: z.literal('find-in-page'),
    profileId: z.string().uuid(),
    tabId: z.string().min(1).max(64).optional(),
    findQuery: z.string().max(200).optional(),
    findForward: z.boolean().optional(),
    findNext: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('stop-find-in-page'),
    profileId: z.string().uuid(),
    tabId: z.string().min(1).max(64).optional(),
  }),
  z.object({
    action: z.literal('set-zoom'),
    profileId: z.string().uuid(),
    tabId: z.string().min(1).max(64).optional(),
    zoomFactor: z.number().min(0.5).max(2.0).optional(),
    zoomDelta: z.enum(['in', 'out', 'reset']).optional(),
  }),
  z.object({
    action: z.literal('reveal-download'),
    profileId: z.string().uuid(),
    downloadId: z.string().min(1).max(128).optional(),
  }),
  z.object({
    action: z.literal('push-download-to-vm'),
    profileId: z.string().uuid(),
    downloadId: z.string().min(1).max(128).optional(),
  }),
  z.object({
    action: z.literal('clear-downloads'),
    profileId: z.string().uuid(),
  }),
]);
export type ManageEmbeddedBrowserInput = z.infer<typeof ManageEmbeddedBrowserInputSchema>;

export const EmbeddedBrowserStateSnapshotSchema = z.object({
  profileId: z.string().uuid(),
  partition: z.string(),
  proxyPort: z.number().int(),
  appliedTz: z.string().nullable(),
  appliedLocale: z.string(),
  cdpOverridesApplied: z.boolean().default(false),
  activeTabId: z.string().nullable(),
  unreadRedirectCount: z.number().int().nonnegative(),
  viewportVisible: z.boolean(),
  tabs: z.array(EmbeddedBrowserTabSchema),
  lastOAuthEvent: EmbeddedOAuthRelayEventSchema.nullable().default(null),
  downloads: z.array(EmbeddedBrowserDownloadItemSchema).max(20).default([]),
  findState: EmbeddedBrowserFindStateSchema.nullable().default(null),
});
export type EmbeddedBrowserStateSnapshot = z.infer<typeof EmbeddedBrowserStateSnapshotSchema>;

export const WorkbenchNavigationEventSchema = z.object({
  profileId: z.string().uuid(),
  targetView: WorkbenchViewIdSchema,
  reason: z.enum(['guest-open-url', 'oauth-callback-complete', 'manual']),
  url: z.string().nullable().default(null),
  tabId: z.string().nullable().default(null),
  source: z
    .enum(['claude-desktop', 'claude-code', 'xdg-open', 'claude-protocol', 'manual'])
    .nullable()
    .default(null),
  message: z.string().nullable().default(null),
  timestamp: z.string().datetime(),
});
export type WorkbenchNavigationEvent = z.infer<typeof WorkbenchNavigationEventSchema>;

export const ManageGuestTerminalInputSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('open'),
    profileId: z.string().uuid(),
    cols: z.number().int().min(20).max(500).default(100),
    rows: z.number().int().min(6).max(200).default(28),
  }),
  z.object({
    action: z.literal('write'),
    profileId: z.string().uuid(),
    sessionId: z.string().min(1).max(80).optional(),
    data: z.string().max(65536),
  }),
  z.object({
    action: z.literal('resize'),
    profileId: z.string().uuid(),
    sessionId: z.string().min(1).max(80).optional(),
    cols: z.number().int().min(20).max(500),
    rows: z.number().int().min(6).max(200),
  }),
  z.object({
    action: z.literal('close'),
    profileId: z.string().uuid(),
    sessionId: z.string().min(1).max(80).optional(),
  }),
  z.object({
    action: z.literal('status'),
    profileId: z.string().uuid(),
  }),
]);
export type ManageGuestTerminalInput = z.infer<typeof ManageGuestTerminalInputSchema>;

export const GuestTerminalSessionSnapshotSchema = z.object({
  profileId: z.string().uuid(),
  sessionId: z.string().nullable(),
  running: z.boolean(),
  cols: z.number().int().positive(),
  rows: z.number().int().positive(),
  workspaceUser: z.string().nullable(),
  bufferedOutput: z.string().default(''),
});
export type GuestTerminalSessionSnapshot = z.infer<typeof GuestTerminalSessionSnapshotSchema>;

export const GuestTerminalOutputEventSchema = z.object({
  profileId: z.string().uuid(),
  sessionId: z.string().min(1).max(80),
  kind: z.enum(['data', 'exit']),
  data: z.string().optional(),
  exitCode: z.number().int().nullable().optional(),
});
export type GuestTerminalOutputEvent = z.infer<typeof GuestTerminalOutputEventSchema>;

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
  updateProxySource(input: UpdateProxySourceInput): Promise<ProxiesStateSnapshot>;
  verifyAllProfilesEgress(
    input?: VerifyAllProfilesEgressInput,
  ): Promise<VerifyAllProfilesEgressResult>;
  discoverLocalProxyClients(): Promise<LocalProxyClientDiscovery[]>;
  importLocalProxyClient(clientId: string): Promise<ProxiesStateSnapshot>;
  getMihomoInstallInfo(): Promise<MihomoInstallInfo>;
  installMihomoBinary(input?: InstallMihomoInput): Promise<MihomoInstallResult>;

  updateClaudeAccountMeta(input: UpdateClaudeAccountMetaInput): Promise<Profile>;
  dispatchNextClaudeAccount(input?: Partial<DispatchAccountInput>): Promise<AccountDispatchDecision>;
  handoffAccountSession(input: HandoffAccountSessionInput): Promise<HandoffAccountSessionResult>;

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
  pasteImageToVnc(input: PasteVncImageInput): Promise<PasteVncImageResult>;
  listGuestFiles(input: Partial<ListGuestFilesInput> & { profileId: string }): Promise<ListGuestFilesResult>;
  pullGuestFile(input: Partial<PullGuestFileInput> & { profileId: string; relativePath: string }): Promise<PullGuestFileResult>;
  getGuestPackageInfo(input?: Partial<GetGuestPackageInfoInput>): Promise<GuestPackageInfoResult>;
  upgradeGuestPackages(input: UpgradeGuestPackagesInput): Promise<UpgradeGuestPackagesResult>;
  manageProfileSnapshots(input: ManageProfileSnapshotsInput): Promise<ManageProfileSnapshotsResult>;
  provisionRemoteVps(input: ProvisionRemoteVpsInput): Promise<ProvisionRemoteVpsResult>;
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
  manageEgressWatchdog(input?: Partial<ManageEgressWatchdogInput>): Promise<EgressWatchdogState>;
  exportProfilesBackup(
    input: ExportProfilesBackupInput,
  ): Promise<{ payload: string; count: number }>;
  importProfilesBackup(input: ImportProfilesBackupInput): Promise<Profile[]>;

  readClipboardText(options?: { userInitiated?: boolean; profileId?: string }): Promise<string>;
  writeClipboardText(text: string, options?: { profileId?: string }): Promise<void>;
  readHostClipboardImagePng(): Promise<HostClipboardImageResult>;

  getStorageDiagnostics(): Promise<StorageDiagnosticsReport>;
  pruneCaches(input?: Partial<PruneCachesInput>): Promise<PruneCachesResult>;

  getTranslationState(): Promise<TranslationStateSnapshot>;
  updateTranslationSettings(input: UpdateTranslationSettingsInput): Promise<TranslationStateSnapshot>;
  translateText(input: TranslateTextInput): Promise<TranslateTextResult>;
  getProfileTranslationStream(profileId: string): Promise<ProfileTranslationStreamSnapshot>;
  clearProfileTranslationStream(profileId: string, clearCache?: boolean): Promise<void>;
  exportTranslationHistory(
    input: Partial<ExportTranslationHistoryInput> & { profileId: string },
  ): Promise<ExportTranslationHistoryResult>;
  controlVncDesktop(input: VncTranslatorControlCommand): Promise<VncTranslatorControlResult>;

  checkAppUpdates(input?: Partial<CheckAppUpdatesInput>): Promise<AppUpdateStatus>;
  installAppUpdate(input?: Partial<InstallAppUpdateInput>): Promise<InstallAppUpdateResult>;

  manageEmbeddedBrowser(input: ManageEmbeddedBrowserInput): Promise<EmbeddedBrowserStateSnapshot>;
  manageGuestTerminal(input: ManageGuestTerminalInput): Promise<GuestTerminalSessionSnapshot>;

  onStateChanged?(listener: () => void): () => void;
  onVncControlCommand?(listener: (command: VncTranslatorControlCommand) => void): () => void;
  onEmbeddedBrowserState?(listener: (state: EmbeddedBrowserStateSnapshot) => void): () => void;
  onWorkbenchNavigate?(listener: (event: WorkbenchNavigationEvent) => void): () => void;
  onGuestTerminalEvent?(listener: (event: GuestTerminalOutputEvent) => void): () => void;
}

export {
  AccountTelemetrySourceSchema,
  AuthorizedMountSchema,
  CustomTranslationChannelSchema,
  DomainExitOverrideSchema,
  DropVncFilesInputSchema,
  DropVncFilesResultSchema,
  DroppedHostFileItemSchema,
  EgressCheckResultSchema,
  EgressLockModeSchema,
  EgressServiceProbeItemSchema,
  EgressServiceProbeStatusSchema,
  EgressServiceReachabilityMatrixSchema,
  FingerprintIdentitySchema,
  IpReputationClassSchema,
  IpReputationRiskSchema,
  OpenHostTerminalResultSchema,
  OsPersonaSchema,
  ProfileSchema,
  ProfileTranslationStreamSnapshotSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  RemoteVpsConfigSchema,
  RuntimeInstanceInfoSchema,
  RuntimeSettingsSchema,
  StrictDomainSuffixSchema,
  SubscriptionQuotaInfoSchema,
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
  type AccountTelemetrySource,
  type CustomTranslationChannel,
  type DomainExitOverride,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type DroppedHostFileItem,
  type EgressLockMode,
  type EgressServiceProbeItem,
  type EgressServiceProbeStatus,
  type EgressServiceReachabilityMatrix,
  type IpReputationClass,
  type IpReputationRisk,
  type OpenHostTerminalResult,
  type OsPersona,
  type ProfileTranslationStreamSnapshot,
  type RuntimeSettings,
  type StrictDomainSuffix,
  type SubscriptionQuotaInfo,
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
