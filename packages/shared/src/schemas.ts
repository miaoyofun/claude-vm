import { z } from 'zod/v3';

export const RuntimeModeSchema = z.enum([
  'local-container',
  'local-vm',
  'remote-vps',
  'preview-sandbox',
]);
export type RuntimeMode = z.infer<typeof RuntimeModeSchema>;

export const ProfileStatusSchema = z.enum([
  'stopped',
  'verifying_egress',
  'provisioning',
  'running',
  'stopping',
  'error',
]);
export type ProfileStatus = z.infer<typeof ProfileStatusSchema>;

export const LocaleModeSchema = z.enum(['en_US', 'auto-english-by-country', 'zh_CN']);
export type LocaleMode = z.infer<typeof LocaleModeSchema>;

export const TimezoneModeSchema = z.literal('auto-from-proxy');
export type TimezoneMode = z.infer<typeof TimezoneModeSchema>;

export const WebGLPolicySchema = z.enum(['native', 'disabled']);
export type WebGLPolicy = z.infer<typeof WebGLPolicySchema>;

export const CanvasPolicySchema = z.enum(['native', 'block-readback']);
export type CanvasPolicy = z.infer<typeof CanvasPolicySchema>;

export const GraphicsBackendSchema = z.enum([
  'auto',
  'angle-opengl',
  'angle-vulkan',
  'swiftshader',
]);
export type GraphicsBackend = z.infer<typeof GraphicsBackendSchema>;

export const OsPersonaSchema = z.enum(['macos', 'windows', 'linux']);
export type OsPersona = z.infer<typeof OsPersonaSchema>;

export const EgressLockModeSchema = z.enum(['strict-ip', 'strict-asn-tz', 'country-tz']);
export type EgressLockMode = z.infer<typeof EgressLockModeSchema>;

const FORBIDDEN_HOSTNAME_PREFIXES = [
  'claude',
  'cage',
  'lima',
  'deck',
  'claudedeck',
  'docker',
  'container',
  'sandbox',
];

export const HostnameSchema = z
  .string()
  .min(3)
  .max(15)
  .regex(/^[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]$/, 'Invalid RFC-1123 hostname')
  .refine(
    (val) => {
      const lower = val.toLowerCase();
      return !FORBIDDEN_HOSTNAME_PREFIXES.some((prefix) => lower.startsWith(prefix));
    },
    { message: 'Hostname must not start with telltale virtualization or tool prefixes' },
  );

export const LocallyAdministeredUnicastMacSchema = z
  .string()
  .regex(/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/, 'MAC address must be lowercase colon-separated hex')
  .refine(
    (mac) => {
      const firstOctet = Number.parseInt(mac.slice(0, 2), 16);
      // Bit 0 (multicast) === 0 (unicast), Bit 1 (locally administered) === 1
      return (firstOctet & 0b11) === 0b10;
    },
    { message: 'MAC address must be locally-administered unicast ((octet0 & 0x03) === 0x02)' },
  );

export const GuestUsersSchema = z
  .object({
    workspaceUser: z
      .string()
      .min(3)
      .max(24)
      .regex(/^[a-z][a-z0-9_]*$/),
    workspaceHome: z.string().regex(/^\/home\/[a-zA-Z][a-zA-Z0-9._-]{0,62}$/),
    browserUser: z
      .string()
      .min(3)
      .max(24)
      .regex(/^[a-z][a-z0-9_]*$/),
    browserHome: z.string().regex(/^\/home\/[a-zA-Z][a-zA-Z0-9._-]{0,62}$/),
  })
  .refine(
    (u) =>
      u.workspaceUser !== u.browserUser &&
      u.workspaceHome !== u.browserHome &&
      !['root', 'cage', 'cage-browser', 'claude', 'ubuntu', 'debian'].includes(u.workspaceUser) &&
      !['root', 'cage', 'cage-browser', 'claude', 'ubuntu', 'debian'].includes(u.browserUser),
    { message: 'Workspace and browser users/homes must be distinct non-reserved accounts' },
  );
export type GuestUsers = z.infer<typeof GuestUsersSchema>;

const SAFE_HARDWARE_IDENTITY_TEXT_REGEX = /^[A-Za-z0-9 ._()/-]{2,96}$/;

export const SmbiosIdentitySchema = z.object({
  vendor: z
    .string()
    .min(2)
    .max(64)
    .regex(SAFE_HARDWARE_IDENTITY_TEXT_REGEX, 'SMBIOS vendor contains forbidden characters'),
  productModel: z
    .string()
    .min(2)
    .max(64)
    .regex(SAFE_HARDWARE_IDENTITY_TEXT_REGEX, 'SMBIOS productModel contains forbidden characters'),
  systemSerial: z.string().regex(/^[A-Z0-9]{10,16}$/),
  boardSerial: z.string().regex(/^[A-Z0-9]{10,16}$/),
  chassisSerial: z.string().regex(/^[A-Z0-9]{10,16}$/),
});
export type SmbiosIdentity = z.infer<typeof SmbiosIdentitySchema>;

export const AudioDeviceIdentitySchema = z.object({
  vendor: z
    .string()
    .min(2)
    .max(64)
    .regex(SAFE_HARDWARE_IDENTITY_TEXT_REGEX, 'Audio vendor contains forbidden characters'),
  model: z
    .string()
    .min(2)
    .max(64)
    .regex(SAFE_HARDWARE_IDENTITY_TEXT_REGEX, 'Audio model contains forbidden characters'),
  sinkName: z.string().regex(/^[a-z0-9_-]{4,64}$/),
  description: z
    .string()
    .min(3)
    .max(96)
    .regex(SAFE_HARDWARE_IDENTITY_TEXT_REGEX, 'Audio description contains forbidden characters'),
});
export type AudioDeviceIdentity = z.infer<typeof AudioDeviceIdentitySchema>;

export const DisplayIdentitySchema = z
  .object({
    screenWidth: z.number().int().min(800).max(3840),
    screenHeight: z.number().int().min(600).max(2400),
    windowWidth: z.number().int().min(800).max(3840),
    windowHeight: z.number().int().min(600).max(2400),
    pixelRatio: z.union([z.literal(1), z.literal(2)]),
    customConfigured: z.boolean().optional(),
  })
  .refine(
    (d) => d.windowWidth <= d.screenWidth && d.windowHeight <= d.screenHeight,
    { message: 'Initial window dimensions must not exceed virtual display dimensions' },
  );
export type DisplayIdentity = z.infer<typeof DisplayIdentitySchema>;

export function resolveEffectiveDisplayScale(display: {
  screenWidth: number;
  pixelRatio: number;
  customConfigured?: boolean;
}): 1 | 2 {
  if (display.customConfigured === true) {
    return display.pixelRatio >= 2 ? 2 : 1;
  }
  return display.pixelRatio >= 2 || display.screenWidth >= 2000 ? 2 : 1;
}

export const BrowserFingerprintPolicySchema = z.object({
  webgl: WebGLPolicySchema,
  canvas: CanvasPolicySchema,
  graphicsBackend: GraphicsBackendSchema,
  extensionName: z.string().min(3).max(64).regex(/^[A-Za-z0-9 _-]+$/),
  extensionId: z.string().regex(/^[a-p]{32}$/),
});
export type BrowserFingerprintPolicy = z.infer<typeof BrowserFingerprintPolicySchema>;

export const FingerprintIdentitySchema = z
  .object({
    hostname: HostnameSchema,
    machineId: z.string().regex(/^[0-9a-f]{32}$/),
    hardwareUuid: z.string().uuid(),
    macAddress: LocallyAdministeredUnicastMacSchema,
    gatewayMacAddress: LocallyAdministeredUnicastMacSchema,
    osPersona: OsPersonaSchema.optional(),
    smbios: SmbiosIdentitySchema,
    guestUsers: GuestUsersSchema,
    audioDevice: AudioDeviceIdentitySchema,
    display: DisplayIdentitySchema,
    browserPolicy: BrowserFingerprintPolicySchema,
    createdAt: z.string().datetime(),
    rotatedAt: z.string().datetime(),
  })
  .refine((f) => f.macAddress !== f.gatewayMacAddress, {
    message: 'Guest MAC and gateway MAC must differ',
  });
export type FingerprintIdentity = z.infer<typeof FingerprintIdentitySchema>;

export const IpReputationClassSchema = z.enum([
  'residential-isp',
  'mobile',
  'business',
  'datacenter-hosting',
  'proxy-vpn',
  'unknown',
]);
export type IpReputationClass = z.infer<typeof IpReputationClassSchema>;

export const IpReputationRiskSchema = z.enum(['low', 'medium', 'high']);
export type IpReputationRisk = z.infer<typeof IpReputationRiskSchema>;

export const EgressServiceProbeStatusSchema = z.enum([
  'ok',
  'challenged',
  'tls-blocked',
  'http-blocked',
  'timeout',
  'skipped',
]);
export type EgressServiceProbeStatus = z.infer<typeof EgressServiceProbeStatusSchema>;

export const EgressServiceProbeItemSchema = z.object({
  status: EgressServiceProbeStatusSchema,
  httpStatus: z.number().int().min(100).max(599).nullable().default(null),
  latencyMs: z.number().int().min(0).nullable().default(null),
  detail: z.string().max(240).nullable().default(null),
});
export type EgressServiceProbeItem = z.infer<typeof EgressServiceProbeItemSchema>;

export const EgressServiceReachabilityMatrixSchema = z.object({
  checkedAt: z.string(),
  claudeWeb: EgressServiceProbeItemSchema,
  anthropicApi: EgressServiceProbeItemSchema,
  googleOauth: EgressServiceProbeItemSchema,
  stripeCheckout: EgressServiceProbeItemSchema,
  cloudflareTurnstile: EgressServiceProbeItemSchema,
});
export type EgressServiceReachabilityMatrix = z.infer<
  typeof EgressServiceReachabilityMatrixSchema
>;

export const GeoAlignmentStateSchema = z
  .object({
    timezoneMode: TimezoneModeSchema.default('auto-from-proxy'),
    localeMode: LocaleModeSchema.default('en_US'),
    resolvedExitIp: z.string().nullable().default(null),
    resolvedCountryCode: z.string().regex(/^[A-Z]{2}$/).nullable().default(null),
    resolvedCity: z.string().nullable().default(null),
    resolvedAsn: z.string().nullable().default(null),
    resolvedTimezone: z.string().nullable().default(null),
    resolvedLocale: z.string().regex(/^(?:en_[A-Z]{2}|zh_CN)\.UTF-8$/).default('en_US.UTF-8'),
    resolvedBrowserLang: z.string().regex(/^(?:en-[A-Z]{2}|zh-CN)$/).default('en-US'),
    lastVerifiedAt: z.string().datetime().nullable().default(null),
    ispOrg: z.string().nullable().optional(),
    ipClass: IpReputationClassSchema.optional(),
    reputationRisk: IpReputationRiskSchema.optional(),
    serviceMatrix: EgressServiceReachabilityMatrixSchema.nullable().optional(),
  })
  .superRefine((geo, ctx) => {
    const expectsZh = geo.localeMode === 'zh_CN';
    if (expectsZh) {
      if (geo.resolvedLocale !== 'zh_CN.UTF-8') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['resolvedLocale'],
          message: 'zh_CN localeMode requires resolvedLocale "zh_CN.UTF-8"',
        });
      }
      if (geo.resolvedBrowserLang !== 'zh-CN') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['resolvedBrowserLang'],
          message: 'zh_CN localeMode requires resolvedBrowserLang "zh-CN"',
        });
      }
    } else {
      if (!/^en_[A-Z]{2}\.UTF-8$/.test(geo.resolvedLocale)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['resolvedLocale'],
          message: 'English localeMode forbids non-English resolvedLocale',
        });
      }
      if (!/^en-[A-Z]{2}$/.test(geo.resolvedBrowserLang)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['resolvedBrowserLang'],
          message: 'English localeMode forbids non-English resolvedBrowserLang',
        });
      }
    }
  });
export type GeoAlignmentState = z.infer<typeof GeoAlignmentStateSchema>;

export const AuthorizedMountSchema = z.object({
  id: z.string().min(1),
  hostPath: z.string().min(1),
  guestAlias: z
    .string()
    .min(1)
    .max(48)
    .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/, 'Alias must be safe ASCII identifier'),
  readOnly: z.boolean().default(false),
});
export type AuthorizedMount = z.infer<typeof AuthorizedMountSchema>;

export const ProxyProtocolSchema = z.enum([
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
]);
export type ProxyProtocol = z.infer<typeof ProxyProtocolSchema>;

export const ProxyTransportSchema = z.enum(['tcp', 'ws', 'grpc', 'h2', 'udp']);
export type ProxyTransport = z.infer<typeof ProxyTransportSchema>;

export const ProxyNodeSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  sourceId: z.string().min(1),
  protocol: ProxyProtocolSchema,
  server: z.string().min(1),
  port: z.number().int().min(1).max(65535),
  tls: z.boolean().default(false),
  sni: z.string().optional(),
  skipCertVerify: z.boolean().default(false),
  transport: ProxyTransportSchema.default('tcp'),
  outboundConfig: z.record(z.string(), z.unknown()),
  dedupKey: z.string().min(1).max(256).optional(),
  secretRefId: z.string().nullable().default(null),
  latencyMs: z.number().nullable().default(null),
  lastError: z.string().nullable().default(null),
  verifiedExitIp: z.string().nullable().default(null),
  verifiedCountryCode: z.string().regex(/^[A-Z]{2}$/).nullable().default(null),
  verifiedTimezone: z.string().nullable().default(null),
  ispOrg: z.string().nullable().optional(),
  ipClass: IpReputationClassSchema.optional(),
  reputationRisk: IpReputationRiskSchema.optional(),
  serviceMatrix: EgressServiceReachabilityMatrixSchema.nullable().optional(),
});
export type ProxyNode = z.infer<typeof ProxyNodeSchema>;

export const ProxyChainSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  hopNodeIds: z.array(z.string().min(1)).min(2).max(5),
});
export type ProxyChain = z.infer<typeof ProxyChainSchema>;

export const ProxySourceKindSchema = z.enum([
  'subscription-url',
  'yaml-import',
  'uri-list',
  'surge-import',
  'manual',
  'local-client',
]);
export type ProxySourceKind = z.infer<typeof ProxySourceKindSchema>;

export const SubscriptionQuotaInfoSchema = z.object({
  uploadBytes: z.number().int().nonnegative().nullable().default(null),
  downloadBytes: z.number().int().nonnegative().nullable().default(null),
  totalBytes: z.number().int().nonnegative().nullable().default(null),
  expireAt: z.string().datetime().nullable().default(null),
});
export type SubscriptionQuotaInfo = z.infer<typeof SubscriptionQuotaInfoSchema>;

export const ProxySourceSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: ProxySourceKindSchema,
  nodeCount: z.number().int().nonnegative(),
  secretRefId: z.string().nullable().default(null),
  autoRefreshMinutes: z.number().int().min(0).max(10080).default(0),
  lastRefreshError: z.string().nullable().default(null),
  subscriptionQuota: SubscriptionQuotaInfoSchema.nullable().default(null),
  updatedAt: z.string().datetime(),
});
export type ProxySource = z.infer<typeof ProxySourceSchema>;

const FORBIDDEN_DOMAIN_SUFFIX_TLDS = new Set([
  'localhost',
  'local',
  'internal',
  'localdomain',
  'arpa',
  'lan',
  'home',
  'intranet',
  'private',
  'invalid',
]);

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const DOMAIN_TLD_REGEX = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

export const StrictDomainSuffixSchema = z
  .string()
  .min(3)
  .max(128)
  .refine((val) => !/\s/.test(val), {
    message: 'Domain suffix must not contain whitespace',
  })
  .transform((val) => val.toLowerCase())
  .refine(
    (val) => {
      if (
        val.includes('://') ||
        val.includes('*') ||
        val.startsWith('.') ||
        val.endsWith('.') ||
        val.includes('..')
      ) {
        return false;
      }
      const labels = val.split('.');
      if (labels.length < 2) {
        return false;
      }
      for (const label of labels) {
        if (!DOMAIN_LABEL_REGEX.test(label)) {
          return false;
        }
      }
      const tld = labels[labels.length - 1]!;
      if (!DOMAIN_TLD_REGEX.test(tld)) {
        return false;
      }
      if (FORBIDDEN_DOMAIN_SUFFIX_TLDS.has(tld)) {
        return false;
      }
      return true;
    },
    {
      message:
        'Domain suffix must be a valid public DNS suffix (e.g. stripe.com) without wildcards, schemes, IPs, or local/internal TLDs',
    },
  );
export type StrictDomainSuffix = z.infer<typeof StrictDomainSuffixSchema>;

export const DomainExitOverrideSchema = z.object({
  id: z.string().min(1).max(64),
  label: z.string().min(1).max(80),
  domainSuffixes: z.array(StrictDomainSuffixSchema).min(1).max(16),
  targetMode: z.enum(['node', 'chain']),
  targetId: z.string().min(1).max(128),
  enabled: z.boolean().default(true),
});
export type DomainExitOverride = z.infer<typeof DomainExitOverrideSchema>;

export const ProxyBindingSchema = z.object({
  mode: z.enum(['node', 'chain']).default('node'),
  targetId: z.string().nullable().default(null),
  expectedCountryCode: z.string().regex(/^[A-Z]{2}$/).nullable().default(null),
  egressLockMode: EgressLockModeSchema.default('strict-asn-tz'),
  enableSameTzFailover: z.boolean().default(false),
  standbyNodeIds: z.array(z.string().min(1)).max(8).default([]),
  domainExitOverrides: z.array(DomainExitOverrideSchema).max(8).default([]),
  dedicatedMixedPort: z.number().int().min(1024).max(65535),
  dedicatedDnsPort: z.number().int().min(1024).max(65535),
});
export type ProxyBinding = z.infer<typeof ProxyBindingSchema>;

export const RemoteVpsConfigSchema = z.object({
  endpointUrl: z.string().url().refine((u) => u.startsWith('wss://'), {
    message: 'Remote VPS endpoint must use encrypted wss:// transport',
  }),
  pinnedCertSha256: z
    .string()
    .regex(/^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{64}$/, 'Invalid SHA-256 fingerprint'),
  credentialSecretId: z.string().min(1),
});
export type RemoteVpsConfig = z.infer<typeof RemoteVpsConfigSchema>;

export const AccountTelemetrySourceSchema = z.enum([
  'manual',
  'cdp-headers',
  'web-usage-api',
  'guest-credentials',
]);
export type AccountTelemetrySource = z.infer<typeof AccountTelemetrySourceSchema>;

export const ClaudeAccountMetaSchema = z.object({
  email: z.string().email().nullable().default(null),
  plan: z.string().nullable().default(null),
  desktopAuthorized: z.boolean().default(false),
  codeAuthorized: z.boolean().default(false),
  autoDispatch: z.boolean().default(false),
  priority: z.number().int().min(1).max(999).default(100),
  fiveHourUsagePercent: z.number().min(0).max(100).default(0),
  sevenDayUsagePercent: z.number().min(0).max(100).default(0),
  quotaResetAt: z.string().datetime().nullable().default(null),
  rateLimitedUntil: z.string().datetime().nullable().default(null),
  lastTelemetryAt: z.string().datetime().nullable().default(null),
  telemetrySource: AccountTelemetrySourceSchema.default('manual'),
  activeSessionCount: z.number().int().nonnegative().default(0),
});
export type ClaudeAccountMeta = z.infer<typeof ClaudeAccountMetaSchema>;

export const ProfileSchema = z.object({
  id: z.string().uuid(),
  name: z.string().min(1).max(80),
  group: z.string().min(1).max(48).default('Default'),
  tags: z.array(z.string().min(1).max(32)).max(16).default([]),
  notes: z.string().max(1000).default(''),
  accentColor: z.string().regex(/^#[0-9A-Fa-f]{6}$/).default('#6366f1'),
  runtimeMode: RuntimeModeSchema.default('local-container'),
  partitionEpoch: z.number().int().min(0).default(0),
  fingerprint: FingerprintIdentitySchema,
  geo: GeoAlignmentStateSchema,
  proxy: ProxyBindingSchema,
  authorizedMounts: z.array(AuthorizedMountSchema).max(16).default([]),
  remoteVps: RemoteVpsConfigSchema.nullable().default(null),
  claudeAccount: ClaudeAccountMetaSchema.default({}),
  status: ProfileStatusSchema.default('stopped'),
  lastError: z.string().nullable().default(null),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type Profile = z.infer<typeof ProfileSchema>;

export const EgressCheckResultSchema = z.object({
  ok: z.boolean(),
  exitIp: z.string().nullable(),
  countryCode: z.string().nullable(),
  countryName: z.string().nullable(),
  city: z.string().nullable(),
  asn: z.string().nullable(),
  timezone: z.string().nullable(),
  alignedLocale: z.string().nullable(),
  alignedBrowserLang: z.string().nullable(),
  latencyMs: z.number().nullable(),
  checkedAt: z.string().datetime(),
  error: z.string().nullable(),
  ispOrg: z.string().nullable().optional(),
  ipClass: IpReputationClassSchema.optional(),
  reputationRisk: IpReputationRiskSchema.optional(),
  serviceMatrix: EgressServiceReachabilityMatrixSchema.nullable().optional(),
});
export type EgressCheckResult = z.infer<typeof EgressCheckResultSchema>;

export const WorkbenchSurfaceSchema = z.enum([
  'claude-desktop',
  'auth-browser',
  'claude-code',
  'project-files',
  'diagnostics',
]);
export type WorkbenchSurface = z.infer<typeof WorkbenchSurfaceSchema>;

export const RuntimeInstanceInfoSchema = z.object({
  profileId: z.string().uuid(),
  status: ProfileStatusSchema,
  runtimeMode: RuntimeModeSchema,
  activeSurfaces: z.array(WorkbenchSurfaceSchema),
  vncEndpoint: z.string().nullable(),
  vncWsEndpoint: z.string().nullable().optional().default(null),
  vncWsToken: z.string().nullable().optional().default(null),
  vncAuthPassword: z.string().nullable().optional(),
  limaVmName: z.string().nullable().optional(),
  claudeCodeLaunchCmd: z.string().nullable().optional(),
  codeSessionId: z.string().nullable(),
  tunnelConnected: z.boolean(),
  appliedEnv: z.record(z.string(), z.string()),
  mountedPaths: z.array(
    z.object({
      guestPath: z.string(),
      guestAlias: z.string(),
      readOnly: z.boolean(),
    }),
  ),
  bundleDir: z.string().nullable(),
  startedAt: z.string().datetime().nullable(),
});
export type RuntimeInstanceInfo = z.infer<typeof RuntimeInstanceInfoSchema>;

export const TranslationSurfaceSchema = z.enum([
  'vnc',
  'isolated-web',
  'claude-code',
  'manual',
]);
export type TranslationSurface = z.infer<typeof TranslationSurfaceSchema>;

export const TranslationDirectionSchema = z.enum(['input', 'output']);
export type TranslationDirection = z.infer<typeof TranslationDirectionSchema>;

export const CustomTranslationChannelSchema = z.object({
  id: z.string().min(1).max(64),
  name: z.string().min(1).max(80),
  apiHost: z.string().url().max(512),
  model: z.string().min(1).max(120),
  hasApiKey: z.boolean().default(false),
});
export type CustomTranslationChannel = z.infer<typeof CustomTranslationChannelSchema>;

export const TranslationSettingsSchema = z.object({
  enabled: z.boolean().default(true),
  inputEnabled: z.boolean().default(true),
  outputEnabled: z.boolean().default(true),
  engine: z.string().min(1).max(80).default('google'),
  autoSendAfterTranslate: z.boolean().default(false),
  isolatedSidePanelOpen: z.boolean().default(true),
  allowLocalOllama: z.boolean().default(true),
  deepseekApiHost: z.string().max(512).default('https://api.deepseek.com'),
  deepseekModel: z.string().max(120).default('deepseek-chat'),
  deepseekCustomPrompt: z.string().max(4000).default(''),
  ollamaApiHost: z.string().max(512).default('http://127.0.0.1:11434/v1'),
  ollamaModel: z.string().max(120).default('qwen2.5:7b'),
  deeplApiHost: z.string().max(512).default(''),
  azureRegion: z.string().max(64).default(''),
  azureMonthlyCharLimit: z.number().int().min(1000).max(100_000_000).default(1_800_000),
  dailyUsageEnabled: z.boolean().default(true),
  dailyCharLimit: z.number().int().min(1000).max(50_000_000).default(200_000),
  dailyTokenLimit: z.number().int().min(1000).max(50_000_000).default(100_000),
  glossaryText: z.string().max(65536).default(''),
  customChannels: z.array(CustomTranslationChannelSchema).max(16).default([]),
  externalCorePath: z.string().max(1024).nullable().default(null),
});
export type TranslationSettings = z.infer<typeof TranslationSettingsSchema>;

export const RuntimeSettingsSchema = z.object({
  baseVmKeepWarmMinutes: z.number().int().min(0).max(120).default(20),
});
export type RuntimeSettings = z.infer<typeof RuntimeSettingsSchema>;

export const DeckStateSchema = z.object({
  version: z.literal(1),
  profiles: z.array(ProfileSchema).default([]),
  proxySources: z.array(ProxySourceSchema).default([]),
  proxyNodes: z.array(ProxyNodeSchema).default([]),
  proxyChains: z.array(ProxyChainSchema).default([]),
  translationSettings: TranslationSettingsSchema.optional(),
  runtimeSettings: RuntimeSettingsSchema.default({ baseVmKeepWarmMinutes: 20 }),
});
export type DeckState = z.infer<typeof DeckStateSchema>;

export const UpdateTranslationSettingsInputSchema = TranslationSettingsSchema.partial().extend({
  deepseekApiKey: z.string().max(512).nullable().optional(),
  deeplApiKey: z.string().max(512).nullable().optional(),
  azureApiKey: z.string().max(512).nullable().optional(),
  ollamaApiKey: z.string().max(512).nullable().optional(),
  customChannelApiKeys: z
    .record(z.string().min(1).max(64), z.string().max(512).nullable())
    .optional(),
});
export type UpdateTranslationSettingsInput = z.infer<typeof UpdateTranslationSettingsInputSchema>;

export const TranslationUsageSnapshotSchema = z.object({
  dailyAi: z.object({
    date: z.string(),
    characters: z.number().int().nonnegative(),
    tokens: z.number().int().nonnegative(),
  }),
  monthlyAzure: z.object({
    month: z.string(),
    characters: z.number().int().nonnegative(),
  }),
});
export type TranslationUsageSnapshot = z.infer<typeof TranslationUsageSnapshotSchema>;

export const TranslationStateSnapshotSchema = z.object({
  settings: TranslationSettingsSchema,
  secretPresence: z.object({
    hasDeepseekApiKey: z.boolean(),
    hasDeeplApiKey: z.boolean(),
    hasAzureApiKey: z.boolean(),
    hasOllamaApiKey: z.boolean(),
  }),
  coreInfo: z.object({
    source: z.enum(['external-dynamic', 'bundled-fallback']),
    displayPath: z.string(),
    loadedAt: z.string().datetime(),
  }),
  usage: TranslationUsageSnapshotSchema,
});
export type TranslationStateSnapshot = z.infer<typeof TranslationStateSnapshotSchema>;

export const TranslateTextInputSchema = z.object({
  profileId: z.string().uuid(),
  text: z.string().max(64 * 1024),
  direction: TranslationDirectionSchema,
  surface: TranslationSurfaceSchema.default('manual'),
  engine: z.string().min(1).max(80).optional(),
  recordInStream: z.boolean().optional(),
});
export type TranslateTextInput = z.infer<typeof TranslateTextInputSchema>;

export const VncTranslatorControlCommandSchema = z.discriminatedUnion('action', [
  z.object({
    profileId: z.string().uuid(),
    action: z.literal('send-input'),
    text: z.string().min(1).max(64 * 1024),
    submit: z.boolean().default(true),
  }),
  z.object({
    profileId: z.string().uuid(),
    action: z.literal('capture-selection'),
  }),
  z.object({
    profileId: z.string().uuid(),
    action: z.literal('dock-companion'),
    maximizeWorkArea: z.boolean().default(false),
  }),
]);
export type VncTranslatorControlCommand = z.infer<typeof VncTranslatorControlCommandSchema>;

export const VncTranslatorControlResultSchema = z.object({
  ok: z.boolean(),
  deliveredToPopout: z.boolean(),
  companionOpened: z.boolean(),
});
export type VncTranslatorControlResult = z.infer<typeof VncTranslatorControlResultSchema>;

export const TranslateTextResultSchema = z.object({
  text: z.string(),
  originalText: z.string(),
  translated: z.boolean(),
  skipped: z.boolean(),
  protectedCount: z.number().int().nonnegative(),
  engine: z.string(),
  direction: TranslationDirectionSchema,
  warnings: z.array(z.object({ engine: z.string(), error: z.string() })).default([]),
});
export type TranslateTextResult = z.infer<typeof TranslateTextResultSchema>;

export const TranslatedStreamBlockSchema = z.object({
  id: z.string().min(1),
  profileId: z.string().uuid(),
  surface: TranslationSurfaceSchema,
  direction: TranslationDirectionSchema,
  originalText: z.string(),
  translatedText: z.string(),
  engine: z.string(),
  status: z.enum(['translating', 'done', 'skipped', 'error']),
  error: z.string().nullable().default(null),
  updatedAt: z.string().datetime(),
});
export type TranslatedStreamBlock = z.infer<typeof TranslatedStreamBlockSchema>;

export const ProfileTranslationStreamSnapshotSchema = z.object({
  profileId: z.string().uuid(),
  blocks: z.array(TranslatedStreamBlockSchema),
  updatedAt: z.string().datetime(),
});
export type ProfileTranslationStreamSnapshot = z.infer<
  typeof ProfileTranslationStreamSnapshotSchema
>;

export const OpenHostTerminalResultSchema = z.object({
  profileId: z.string().uuid(),
  launched: z.boolean(),
  launcherPath: z.string().nullable(),
  commandPreview: z.string(),
});
export type OpenHostTerminalResult = z.infer<typeof OpenHostTerminalResultSchema>;

export const DroppedHostFileItemSchema = z.object({
  name: z.string().trim().min(1).max(255),
  hostPath: z.string().trim().max(4096).optional(),
  base64Data: z.string().max(36 * 1024 * 1024).optional(),
});
export type DroppedHostFileItem = z.infer<typeof DroppedHostFileItemSchema>;

export const DropVncFilesInputSchema = z.object({
  profileId: z.string().uuid(),
  dropX: z.number().int().min(0).max(16384),
  dropY: z.number().int().min(0).max(16384),
  files: z.array(DroppedHostFileItemSchema).min(1).max(20),
});
export type DropVncFilesInput = z.infer<typeof DropVncFilesInputSchema>;

export const DropVncFilesResultSchema = z.object({
  ok: z.boolean(),
  deliveredCount: z.number().int().nonnegative(),
  guestPaths: z.array(z.string()),
  method: z.enum(['xdnd', 'clipboard', 'staged-only']),
});
export type DropVncFilesResult = z.infer<typeof DropVncFilesResultSchema>;
