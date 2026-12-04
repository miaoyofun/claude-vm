import { z } from 'zod';
import {
  AuthorizedMountSchema,
  CanvasPolicySchema,
  EgressCheckResultSchema,
  FingerprintIdentitySchema,
  GraphicsBackendSchema,
  LocaleModeSchema,
  ProfileSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxyProtocolSchema,
  ProxySourceSchema,
  RemoteVpsConfigSchema,
  RuntimeInstanceInfoSchema,
  RuntimeModeSchema,
  WebGLPolicySchema,
  WorkbenchSurfaceSchema,
  type EgressCheckResult,
  type FingerprintIdentity,
  type Profile,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
  type RuntimeInstanceInfo,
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

  RUNTIME_START: 'claudedeck:runtime:start',
  RUNTIME_STOP: 'claudedeck:runtime:stop',
  RUNTIME_OPEN_SURFACE: 'claudedeck:runtime:open-surface',
  RUNTIME_STATUS: 'claudedeck:runtime:status',
  RUNTIME_DIAGNOSTICS: 'claudedeck:runtime:diagnostics',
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
      screenWidth: z.number().int().optional(),
      screenHeight: z.number().int().optional(),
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
  kind: z.enum(['yaml-import', 'uri-list', 'subscription-url']),
  contentOrUrl: z.string().min(1).max(8 * 1024 * 1024),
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

export interface ProxiesStateSnapshot {
  sources: ProxySource[];
  nodes: ProxyNode[];
  chains: ProxyChain[];
  mihomoRunning: boolean;
  mihomoBinaryPath: string | null;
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

  startProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo>;
  stopProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo>;
  openWorkbenchSurface(
    profileId: string,
    surface: WorkbenchSurface,
  ): Promise<RuntimeInstanceInfo>;
  getRuntimeStatus(profileId: string): Promise<RuntimeInstanceInfo | null>;
  getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport>;
}

export {
  AuthorizedMountSchema,
  EgressCheckResultSchema,
  FingerprintIdentitySchema,
  ProfileSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  RemoteVpsConfigSchema,
  RuntimeInstanceInfoSchema,
  WorkbenchSurfaceSchema,
};
