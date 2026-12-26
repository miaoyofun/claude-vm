import {
  AppUpdateStatusSchema,
  CheckAppUpdatesInputSchema,
  DropVncFilesInputSchema,
  DropVncFilesResultSchema,
  EgressWatchdogStateSchema,
  EmbeddedBrowserStateSnapshotSchema,
  ExportTranslationHistoryInputSchema,
  ExportTranslationHistoryResultSchema,
  GetGuestPackageInfoInputSchema,
  GuestPackageInfoResultSchema,
  GuestTerminalOutputEventSchema,
  GuestTerminalSessionSnapshotSchema,
  HandoffAccountSessionInputSchema,
  HandoffAccountSessionResultSchema,
  HostClipboardImageResultSchema,
  InstallAppUpdateInputSchema,
  InstallAppUpdateResultSchema,
  LimaInstallInfoSchema,
  LimaInstallResultSchema,
  ListGuestFilesInputSchema,
  ListGuestFilesResultSchema,
  ManageEgressWatchdogInputSchema,
  ManageEmbeddedBrowserInputSchema,
  ManageGuestTerminalInputSchema,
  ManageProfileSnapshotsInputSchema,
  ManageProfileSnapshotsResultSchema,
  OpenHostTerminalResultSchema,
  PasteVncImageInputSchema,
  PasteVncImageResultSchema,
  PrepareBaseVmInputSchema,
  PrepareBaseVmResultSchema,
  ProfileTranslationStreamSnapshotSchema,
  ProvisionRemoteVpsInputSchema,
  ProvisionRemoteVpsResultSchema,
  PullGuestFileInputSchema,
  PullGuestFileResultSchema,
  TranslateTextInputSchema,
  TranslateTextResultSchema,
  TranslatedStreamBlockSchema,
  TranslationSettingsSchema,
  TranslationStateSnapshotSchema,
  UpdateProxySourceInputSchema,
  UpdateTranslationSettingsInputSchema,
  UpgradeGuestPackagesInputSchema,
  UpgradeGuestPackagesResultSchema,
  VncTranslatorControlCommandSchema,
  VncTranslatorControlResultSchema,
  WorkbenchNavigationEventSchema,
  buildAutoProxyDedupKey,
  computeProfileSubnetSlot,
  getDefaultLocaleForMode,
  isAllowedPosixLocaleForMode,
  parseAutoProxyInput,
  resolveAlignedGeoLocale,
  type AccountDispatchDecision,
  type AddManualProxyInput,
  type AppUpdateStatus,
  type AuthorizedMount,
  type BaseVmStatus,
  type BatchProfileEgressEntry,
  type CheckAppUpdatesInput,
  type ClaudeDeckBridgeApi,
  type CreateProfileInput,
  type CustomTranslationChannel,
  type DispatchAccountInput,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type EgressCheckResult,
  type EgressServiceReachabilityMatrix,
  type EgressWatchdogAlert,
  type EgressWatchdogState,
  type EmbeddedBrowserBounds,
  type EmbeddedBrowserDownloadItem,
  type EmbeddedBrowserFindState,
  type EmbeddedBrowserRedirectSource,
  type EmbeddedBrowserStateSnapshot,
  type EmbeddedBrowserTab,
  type EmbeddedOAuthRelayEvent,
  type ExportProfilesBackupInput,
  type ExportTranslationHistoryInput,
  type ExportTranslationHistoryResult,
  type FingerprintIdentity,
  type FleetAuditFinding,
  type FleetAuditReport,
  type GetGuestPackageInfoInput,
  type GuestFileEntry,
  type GuestPackageInfoResult,
  type GuestTerminalOutputEvent,
  type GuestTerminalSessionSnapshot,
  type HandoffAccountSessionInput,
  type HandoffAccountSessionResult,
  type HostClipboardImageResult,
  type HostRuntimeCapabilities,
  type ImportProfilesBackupInput,
  type ImportProxyContentInput,
  type InstallAppUpdateInput,
  type InstallAppUpdateResult,
  type InstallLimaInput,
  type InstallMihomoInput,
  type IpReputationClass,
  type IpReputationRisk,
  type IsolatedWindowInfo,
  type IsolatedWindowTarget,
  type JailedMountDirEntry,
  type JailedMountFilePreview,
  type LimaInstallInfo,
  type LimaInstallResult,
  type ListGuestFilesInput,
  type ListGuestFilesResult,
  type ListJailedMountDirInput,
  type LocalProxyClientDiscovery,
  type ManageEgressWatchdogInput,
  type ManageEmbeddedBrowserInput,
  type ManageGuestTerminalInput,
  type ManageProfileSnapshotsInput,
  type ManageProfileSnapshotsResult,
  type MihomoInstallInfo,
  type MihomoInstallResult,
  type OpenHostTerminalResult,
  type OpenIsolatedWindowInput,
  type PasteVncImageInput,
  type PasteVncImageResult,
  type PrepareBaseVmInput,
  type PrepareBaseVmResult,
  type Profile,
  type ProfileDiagnosticsReport,
  type ProfileSnapshotEntry,
  type ProfileTranslationStreamSnapshot,
  type ProvisionRemoteVpsInput,
  type ProvisionRemoteVpsResult,
  type ProxiesStateSnapshot,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
  type PruneCachesInput,
  type PruneCachesResult,
  type PullGuestFileInput,
  type PullGuestFileResult,
  type ReadJailedMountFileInput,
  type RefreshProxySourceResult,
  type ResetIdentityMode,
  type RuntimeInstanceInfo,
  type SaveProxyChainInput,
  type StorageCategoryEntry,
  type StorageDiagnosticsReport,
  type SubscriptionQuotaInfo,
  type TranslateTextInput,
  type TranslateTextResult,
  type TranslatedStreamBlock,
  type TranslationSettings,
  type TranslationStateSnapshot,
  type UpdateClaudeAccountMetaInput,
  type UpdateProfileInput,
  type UpdateProxySourceInput,
  type UpdateTranslationSettingsInput,
  type UpgradeGuestPackagesInput,
  type UpgradeGuestPackagesResult,
  type VerifyAllProfilesEgressInput,
  type VerifyAllProfilesEgressResult,
  type VncTranslatorControlCommand,
  type VncTranslatorControlResult,
  type WorkbenchNavigationEvent,
  type WorkbenchSurface,
  type WorkbenchViewId,
} from '@claudedeck/shared';
import { guestDiagnostics } from '../../guest-diagnostics.js';
import {
  validateMountPathClientPreview,
  type MountClientValidationPreview,
} from './mount-preview-validator.js';

export { validateMountPathClientPreview, type MountClientValidationPreview };

const DEMO_MODELS = [
  { vendor: 'Lenovo', model: 'ThinkPad T14 Gen 4', code: 'T14G4' },
  { vendor: 'Dell', model: 'Latitude 7440', code: 'LAT7440' },
  { vendor: 'HP', model: 'EliteBook 840 G10', code: 'ELB840' },
  { vendor: 'ASRock', model: 'B760M Pro RS', code: 'B760MRS' },
] as const;

const DEMO_AUDIO = [
  {
    vendor: 'Focusrite',
    model: 'Scarlett 2i2 4th Gen',
    sinkPrefix: 'scarlett_2i2_usb',
    description: 'Focusrite Scarlett 2i2 USB Audio',
  },
  {
    vendor: 'Steinberg',
    model: 'UR22C',
    sinkPrefix: 'steinberg_ur22c',
    description: 'Steinberg UR22C USB Audio Interface',
  },
  {
    vendor: 'Yamaha',
    model: 'AG03MK2',
    sinkPrefix: 'yamaha_ag03mk2',
    description: 'Yamaha AG03MK2 Live Streaming Mixer',
  },
] as const;

const DEMO_USERS = ['alex73', 'ryan28', 'evan41', 'noah64', 'liam52', 'owen19'] as const;

let mockSeq = 1;

function randomHex(len: number): string {
  const bytes = new Uint8Array(Math.ceil(len / 2));
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, len);
}

function randomUpperAlnum(len: number): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = new Uint8Array(len);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
}

function randomExtensionId(): string {
  const alphabet = 'abcdefghijklmnop';
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % 16]).join('');
}

function randomLaaMac(): string {
  const bytes = new Uint8Array(6);
  globalThis.crypto.getRandomValues(bytes);
  bytes[0] = (bytes[0]! & 0xfc) | 0x02;
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(':');
}

function synthesizeMockFingerprint(
  overrides?: CreateProfileInput['fingerprintOverrides'],
  preserveUsers?: FingerprintIdentity['guestUsers'],
): FingerprintIdentity {
  const idx = mockSeq++;
  const hw = DEMO_MODELS[idx % DEMO_MODELS.length]!;
  const audio = DEMO_AUDIO[idx % DEMO_AUDIO.length]!;
  const u1 = DEMO_USERS[idx % DEMO_USERS.length]!;
  const u2 = DEMO_USERS[(idx + 2) % DEMO_USERS.length]!;
  const mac1 = randomLaaMac();
  let mac2 = randomLaaMac();
  if (mac2 === mac1) {
    mac2 = `06:${mac2.slice(3)}`;
  }
  const screenWidth = overrides?.screenWidth ?? 1920;
  const screenHeight = overrides?.screenHeight ?? 1080;
  const nowIso = new Date().toISOString();

  return {
    hostname: overrides?.hostname ?? `${hw.code}-${randomUpperAlnum(6)}`,
    machineId: randomHex(32),
    hardwareUuid: globalThis.crypto.randomUUID(),
    macAddress: mac1,
    gatewayMacAddress: mac2,
    ...(overrides?.osPersona ? { osPersona: overrides.osPersona } : {}),
    smbios: {
      vendor: hw.vendor,
      productModel: hw.model,
      systemSerial: randomUpperAlnum(12),
      boardSerial: randomUpperAlnum(12),
      chassisSerial: randomUpperAlnum(12),
    },
    guestUsers: preserveUsers ?? {
      workspaceUser: u1,
      workspaceHome: `/home/${u1}`,
      browserUser: u2,
      browserHome: `/home/${u2}`,
    },
    audioDevice: {
      vendor: audio.vendor,
      model: audio.model,
      sinkName: `${audio.sinkPrefix}_${randomHex(4)}`,
      description: audio.description,
    },
    display: {
      screenWidth,
      screenHeight,
      windowWidth: Math.min(1440, screenWidth),
      windowHeight: Math.min(900, screenHeight),
      pixelRatio: overrides?.pixelRatio ?? (screenWidth >= 2000 ? 2 : 1),
      ...(overrides?.customDisplay ? { customConfigured: true } : {}),
    },
    browserPolicy: {
      webgl: overrides?.webgl ?? 'native',
      canvas: overrides?.canvas ?? 'block-readback',
      graphicsBackend: overrides?.graphicsBackend ?? 'auto',
      extensionName: 'Window Layout Helper',
      extensionId: randomExtensionId(),
    },
    createdAt: nowIso,
    rotatedAt: nowIso,
  };
}

function clearStaleGeoVerification(geo: Profile['geo']): Profile['geo'] {
  const defaultLocale = getDefaultLocaleForMode(geo.localeMode);
  return {
    timezoneMode: 'auto-from-proxy',
    localeMode: geo.localeMode,
    resolvedExitIp: null,
    resolvedCountryCode: null,
    resolvedCity: null,
    resolvedAsn: null,
    resolvedTimezone: null,
    resolvedLocale: defaultLocale.posixLocale,
    resolvedBrowserLang: defaultLocale.browserLang,
    lastVerifiedAt: null,
    ispOrg: null,
    serviceMatrix: null,
  };
}

function inferMockGeoFromServer(server: string): {
  ip: string;
  cc: string;
  country: string;
  city: string;
  tz: string;
  asn: string;
} {
  const lower = server.toLowerCase();
  if (lower.includes('sg') || lower.includes('singapore')) {
    return {
      ip: '138.75.214.88',
      cc: 'SG',
      country: 'Singapore',
      city: 'Singapore',
      tz: 'Asia/Singapore',
      asn: 'AS4773 MyRepublic Residential',
    };
  }
  if (lower.includes('jp') || lower.includes('tokyo')) {
    return {
      ip: '126.186.42.19',
      cc: 'JP',
      country: 'Japan',
      city: 'Tokyo',
      tz: 'Asia/Tokyo',
      asn: 'AS17676 SoftBank BB Corp.',
    };
  }
  if (lower.includes('uk') || lower.includes('gb') || lower.includes('london')) {
    return {
      ip: '81.104.192.54',
      cc: 'GB',
      country: 'United Kingdom',
      city: 'London',
      tz: 'Europe/London',
      asn: 'AS5089 Virgin Media Limited',
    };
  }
  if (lower.includes('ca-') || lower.includes('.ca') || lower.includes('toronto') || lower.includes('vancouver')) {
    return {
      ip: '99.224.18.77',
      cc: 'CA',
      country: 'Canada',
      city: 'Toronto',
      tz: 'America/Toronto',
      asn: 'AS812 Rogers Communications Canada',
    };
  }
  if (lower.includes('au-') || lower.includes('.au') || lower.includes('sydney') || lower.includes('melbourne')) {
    return {
      ip: '101.165.42.11',
      cc: 'AU',
      country: 'Australia',
      city: 'Sydney',
      tz: 'Australia/Sydney',
      asn: 'AS1221 Telstra Corporation Ltd',
    };
  }
  if (lower.includes('nz-') || lower.includes('.nz') || lower.includes('auckland')) {
    return {
      ip: '122.58.144.30',
      cc: 'NZ',
      country: 'New Zealand',
      city: 'Auckland',
      tz: 'Pacific/Auckland',
      asn: 'AS4771 Spark New Zealand',
    };
  }
  if (lower.includes('ie-') || lower.includes('.ie') || lower.includes('dublin')) {
    return {
      ip: '89.101.64.22',
      cc: 'IE',
      country: 'Ireland',
      city: 'Dublin',
      tz: 'Europe/Dublin',
      asn: 'AS6830 Virgin Media Ireland',
    };
  }
  return {
    ip: '73.162.88.141',
    cc: 'US',
    country: 'United States',
    city: 'San Jose',
    tz: 'America/Los_Angeles',
    asn: 'AS7922 Comcast Cable Communications',
  };
}

function inferMockIpReputation(
  server: string,
  asn: string,
): { ispOrg: string; ipClass: IpReputationClass; reputationRisk: IpReputationRisk } {
  const combined = `${server} ${asn}`.toLowerCase();
  const ispOrg = asn.replace(/^AS\d+\s+/i, '').trim() || asn;
  if (
    /(?:datacenter|hosting|digitalocean|aws|amazon|vultr|hetzner|ovh|linode|akamai|cloud|vps|dc-|\bdc\b)/i.test(
      combined,
    )
  ) {
    return { ispOrg, ipClass: 'datacenter-hosting', reputationRisk: 'medium' };
  }
  if (/(?:vpn|wireguard|mullvad|nord|surfshark)/i.test(combined)) {
    return { ispOrg, ipClass: 'proxy-vpn', reputationRisk: 'medium' };
  }
  if (/(?:mobile|cellular|4g|5g|lte)/i.test(combined)) {
    return { ispOrg, ipClass: 'mobile', reputationRisk: 'low' };
  }
  if (
    /(?:business|enterprise|office)/i.test(combined) &&
    !/(?:residential|cable|comcast|virgin media|rogers|telstra|spark|softbank)/i.test(combined)
  ) {
    return { ispOrg, ipClass: 'business', reputationRisk: 'low' };
  }
  return { ispOrg, ipClass: 'residential-isp', reputationRisk: 'low' };
}

const MOCK_ZOOM_STEPS = [0.5, 0.67, 0.75, 0.8, 0.9, 1, 1.1, 1.25, 1.5, 1.75, 2] as const;

function stepMockZoomFactor(current: number, delta: 'in' | 'out' | 'reset'): number {
  if (delta === 'reset') return 1;
  if (delta === 'in') {
    const next = MOCK_ZOOM_STEPS.find((v) => v > current + 0.005);
    return next ?? 2;
  }
  for (let i = MOCK_ZOOM_STEPS.length - 1; i >= 0; i -= 1) {
    if (MOCK_ZOOM_STEPS[i]! < current - 0.005) {
      return MOCK_ZOOM_STEPS[i]!;
    }
  }
  return 0.5;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function fnv1a32(data: Uint8Array, seed = 0x811c9dc5): number {
  let h = seed >>> 0;
  for (let i = 0; i < data.length; i += 1) {
    h ^= data[i]!;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

function deriveMockMaskBytes(
  passphrase: string,
  salt: Uint8Array,
  iv: Uint8Array,
  length: number,
): Uint8Array {
  const enc = new TextEncoder();
  const keySeed = enc.encode(`${passphrase}|claudedeck-backup-v1`);
  const combined = new Uint8Array(keySeed.length + salt.length + iv.length);
  combined.set(keySeed, 0);
  combined.set(salt, keySeed.length);
  combined.set(iv, keySeed.length + salt.length);
  let state = fnv1a32(combined);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    state = (Math.imul(state ^ (i + 1), 1664525) + 1013904223) >>> 0;
    out[i] = (state >>> 16) & 0xff;
  }
  return out;
}

function computeMockAuthTag(
  passphrase: string,
  salt: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  version: 1 | 2 | 3 = 1,
): Uint8Array {
  const enc = new TextEncoder();
  const keyBytes = enc.encode(version === 1 ? passphrase : `${passphrase}|v${version}`);
  const material = new Uint8Array(keyBytes.length + salt.length + iv.length + ciphertext.length);
  material.set(keyBytes, 0);
  material.set(salt, keyBytes.length);
  material.set(iv, keyBytes.length + salt.length);
  material.set(ciphertext, keyBytes.length + salt.length + iv.length);
  const tag = new Uint8Array(16);
  for (let block = 0; block < 4; block += 1) {
    const h = fnv1a32(material, (0x811c9dc5 + block * 0x9e3779b9) >>> 0);
    tag[block * 4] = (h >>> 24) & 0xff;
    tag[block * 4 + 1] = (h >>> 16) & 0xff;
    tag[block * 4 + 2] = (h >>> 8) & 0xff;
    tag[block * 4 + 3] = h & 0xff;
  }
  return tag;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

const MOCK_LOCAL_CLIENTS: readonly LocalProxyClientDiscovery[] = [
  {
    id: 'local-clash-verge-work',
    clientName: 'Clash Verge Rev',
    profileName: 'Work Residential & Transit',
    configPath: '~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles/work.yaml',
    format: 'clash-yaml',
    importable: true,
    estimatedNodeCount: 3,
    reason: null,
  },
  {
    id: 'local-mihomo-party-main',
    clientName: 'Mihomo Party',
    profileName: 'JP & UK ISP Pool',
    configPath: '~/Library/Application Support/mihomo-party/profiles/default.yaml',
    format: 'clash-yaml',
    importable: true,
    estimatedNodeCount: 2,
    reason: null,
  },
  {
    id: 'local-surge-mac',
    clientName: 'Surge 5',
    profileName: 'Office-Surge.conf',
    configPath: '~/Library/Application Support/Surge/Profiles/Office-Surge.conf',
    format: 'surge-conf',
    importable: true,
    estimatedNodeCount: 2,
    reason: null,
  },
  {
    id: 'local-flclash-encrypted',
    clientName: 'FlClash (Encrypted Vault)',
    profileName: 'Locked-Enterprise-Profile',
    configPath: '~/Library/Application Support/com.follow.clash/encrypted.vault',
    format: 'encrypted-unsupported',
    importable: false,
    estimatedNodeCount: 0,
    reason: 'Encrypted client vault; read-only plaintext import is not supported.',
  },
];

interface MockVirtualFile {
  kind: 'file' | 'dir';
  size: number;
  isBinary?: boolean;
  truncated?: boolean;
  textContent?: string;
}

function buildMockMountFiles(guestAlias: string): Record<string, MockVirtualFile> {
  return {
    src: { kind: 'dir', size: 0 },
    'README.md': {
      kind: 'file',
      size: 286,
      textContent: [
        `# ${guestAlias}`,
        '',
        'Jailed workspace project mounted at /workspace/projects/' + guestAlias + '.',
        'Host filesystem paths are strictly redacted from guest and explorer responses.',
        '',
        '## Scripts',
        '- `pnpm dev`',
        '- `pnpm test`',
      ].join('\n'),
    },
    'package.json': {
      kind: 'file',
      size: 214,
      textContent: JSON.stringify(
        {
          name: guestAlias,
          version: '1.0.0',
          private: true,
          scripts: { dev: 'vite', test: 'vitest run' },
        },
        null,
        2,
      ),
    },
    'src/index.ts': {
      kind: 'file',
      size: 162,
      textContent: [
        `export function greetWorkspace(): string {`,
        `  return 'Running inside jailed /workspace/projects/${guestAlias}';`,
        `}`,
      ].join('\n'),
    },
    'src/assets': { kind: 'dir', size: 0 },
    'src/assets/banner.png': {
      kind: 'file',
      size: 18432,
      isBinary: true,
    },
  };
}

function isValidMockIanaTimezone(tz: string): boolean {
  const trimmed = tz.trim();
  if (!trimmed || trimmed.length > 64) return false;
  if (!/^[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+)*$/.test(trimmed)) {
    return false;
  }
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: trimmed });
    return true;
  } catch {
    return false;
  }
}

function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function getEffectiveMockFiveHourUsagePercent(
  profile: Profile,
  nowMs: number = Date.now(),
): number {
  const { quotaResetAt, fiveHourUsagePercent } = profile.claudeAccount;
  if (quotaResetAt !== null && quotaResetAt !== undefined) {
    const resetMs = Date.parse(quotaResetAt);
    if (Number.isFinite(resetMs) && resetMs <= nowMs) {
      return 0;
    }
  }
  return fiveHourUsagePercent;
}

function computeMockBalancedLoadScore(profile: Profile, nowMs: number = Date.now()): number {
  const effectiveFiveHour = getEffectiveMockFiveHourUsagePercent(profile, nowMs);
  const { sevenDayUsagePercent, activeSessionCount, priority } = profile.claudeAccount;
  const rawScore =
    effectiveFiveHour * 1.0 +
    sevenDayUsagePercent * 0.4 +
    activeSessionCount * 12 +
    (priority - 100) * 0.05;
  return Math.round(rawScore * 10_000) / 10_000;
}

const MAX_MOCK_STREAM_BLOCKS_PER_PROFILE = 80;
const MOCK_UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MOCK_PINNED_MIHOMO_SHA256 =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const MOCK_PINNED_LIMA_SHA256 =
  '8f4d9c7e2b1a6f3058d2e1c4a9b7f6e50123456789abcdef0123456789abcdef';
const MOCK_PINNED_APP_UPDATE_SHA256 =
  '4a7c8b2e9f1d603582c1e7a9b4d8f2061234567890abcdef1234567890abcdef';

function buildMockSubscriptionQuota(refreshSeq = 0): SubscriptionQuotaInfo {
  const uploadBytes = 4_294_967_296 + refreshSeq * 67_108_864;
  const downloadBytes = 38_654_705_664 + refreshSeq * 268_435_456;
  const totalBytes = 214_748_364_800; // 200 GiB
  const expireAt = new Date(Date.now() + 42 * 86_400_000).toISOString();
  return {
    uploadBytes,
    downloadBytes,
    totalBytes,
    expireAt,
  };
}

function getMockLocalDateKey(now = new Date()): string {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
}

function getMockLocalMonthKey(now = new Date()): string {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
}

function redactMockHomeForDisplay(rawPath: string): string {
  return rawPath
    .trim()
    .replace(/^\/Users\/[^/]+(?=\/|$)/i, '~')
    .replace(/^\/home\/[^/]+(?=\/|$)/i, '~')
    .replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/i, '~');
}

function parseMockGlossaryEntries(
  glossaryText: string,
): Array<{ source: string; target: string }> {
  const entries: Array<{ source: string; target: string }> = [];
  for (const rawLine of glossaryText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const arrowIdx = line.indexOf('->');
    const eqIdx = line.indexOf('=');
    const tabIdx = line.indexOf('\t');
    let src = '';
    let dst = '';
    if (arrowIdx > 0) {
      src = line.slice(0, arrowIdx).trim();
      dst = line.slice(arrowIdx + 2).trim();
    } else if (eqIdx > 0) {
      src = line.slice(0, eqIdx).trim();
      dst = line.slice(eqIdx + 1).trim();
    } else if (tabIdx > 0) {
      src = line.slice(0, tabIdx).trim();
      dst = line.slice(tabIdx + 1).trim();
    }
    if (src && dst) {
      entries.push({ source: src, target: dst });
    }
  }
  entries.sort((a, b) => b.source.length - a.source.length);
  return entries;
}

function protectMockTechnicalText(rawText: string): {
  masked: string;
  placeholders: string[];
} {
  // Strip any accidental private-use sentinel collision before masking
  let masked = rawText.replace(/[\uE000\uE001]/g, '');
  const placeholders: string[] = [];

  const pushPlaceholder = (token: string): string => {
    const idx = placeholders.length;
    placeholders.push(token);
    return `\uE000${idx}\uE001`;
  };

  // 1. Fenced code blocks (```...``` or ~~~...~~~)
  masked = masked.replace(/```[\s\S]*?```|~~~[\s\S]*?~~~/g, (m) => pushPlaceholder(m));
  // 2. Inline code spans (`...`)
  masked = masked.replace(/`[^`\r\n]+`/g, (m) => pushPlaceholder(m));
  // 3. ANSI escape sequences
  // eslint-disable-next-line no-control-regex
  masked = masked.replace(/\x1b\[[0-9;]*[A-Za-z]/g, (m) => pushPlaceholder(m));
  // 4. URLs
  masked = masked.replace(/https?:\/\/[^\s<>)"'`\uE000\uE001]+/g, (m) => pushPlaceholder(m));
  // 5. Jailed /workspace/projects/... and Unix/home paths
  masked = masked.replace(
    /(?:~|\.\.?|\/workspace\/projects|\/(?:Users|home|etc|usr|var|opt|tmp|dev|proc|sys))\/[A-Za-z0-9._~/-]+|(?:^|(?<=[\s([{"'`:=,;，。（）【】]))\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+/gm,
    (m) => pushPlaceholder(m),
  );
  // 6. CLI flags (--flag, --key=val, -f)
  masked = masked.replace(
    /(?:^|(?<=[\s([{"'`,;，。（）【】]))--[A-Za-z0-9][A-Za-z0-9_-]*(?:=[^\s,;)\uE000\uE001]+)?|(?:^|(?<=\s))-[A-Za-z](?=\s|$)/gm,
    (m) => pushPlaceholder(m),
  );
  // 7. Environment variables ($VAR or UPPER_SNAKE=value)
  masked = masked.replace(
    /\b[A-Z][A-Z0-9_]{2,}=[^\s,;)\uE000\uE001]+|\$[A-Z_][A-Z0-9_]*\b/g,
    (m) => pushPlaceholder(m),
  );

  return { masked, placeholders };
}

function restoreMockTechnicalText(masked: string, placeholders: readonly string[]): string {
  return masked.replace(/\uE000(\d+)\uE001/g, (_, rawIdx: string) => {
    const idx = Number(rawIdx);
    return placeholders[idx] ?? '';
  });
}

const MOCK_ZH_TO_EN_PHRASES: ReadonlyArray<readonly [string, string]> = [
  ['请帮我检查', 'Please inspect'],
  ['请帮我修复', 'Please fix'],
  ['请帮我重构', 'Please refactor'],
  ['请帮我分析', 'Please analyze'],
  ['请帮我', 'Please'],
  ['请协助', 'Please'],
  ['并保留', 'and preserve'],
  ['并运行', 'and run'],
  ['并执行', 'and execute'],
  ['并更新', 'and update'],
  ['类型错误', 'type errors'],
  ['单元测试', 'unit tests'],
  ['集成测试', 'integration tests'],
  ['环境变量', 'environment variables'],
  ['代理配置', 'proxy configuration'],
  ['工作区', 'workspace'],
  ['时间复杂度', 'time complexity'],
  ['空间复杂度', 'space complexity'],
  ['请', 'Please'],
  ['检查', 'inspect'],
  ['查看', 'view'],
  ['重构', 'refactor'],
  ['修复', 'fix'],
  ['优化', 'optimize'],
  ['分析', 'analyze'],
  ['解释', 'explain'],
  ['更新', 'update'],
  ['添加', 'add'],
  ['删除', 'remove'],
  ['创建', 'create'],
  ['运行', 'run'],
  ['执行', 'execute'],
  ['验证', 'verify'],
  ['测试', 'tests'],
  ['代码', 'code'],
  ['文件', 'file'],
  ['目录', 'directory'],
  ['路径', 'path'],
  ['函数', 'function'],
  ['组件', 'component'],
  ['模块', 'module'],
  ['接口', 'interface'],
  ['参数', 'options'],
  ['选项', 'options'],
  ['错误', 'errors'],
  ['告警', 'warnings'],
  ['问题', 'issues'],
  ['性能', 'performance'],
  ['安全', 'security'],
  ['翻译', 'translate'],
  ['输出', 'output'],
  ['输入', 'input'],
  ['中的', 'in'],
  ['以及', 'and'],
  ['并且', 'and'],
  ['使用', 'with'],
  ['通过', 'via'],
  ['你好', 'Hello'],
  ['谢谢', 'Thanks'],
  ['并', 'and'],
  ['的', ''],
];

const MOCK_EN_TO_ZH_PHRASES: ReadonlyArray<readonly [RegExp, string]> = [
  [/\ball unit tests passed\b/gi, '全部单元测试已通过'],
  [/\ball tests passed\b/gi, '全部测试已通过'],
  [/\bno issues found\b/gi, '未发现问题'],
  [/\bbuild succeeded\b/gi, '构建成功'],
  [/\bcompilation succeeded\b/gi, '编译成功'],
  [/\banalyzed\b/gi, '已分析'],
  [/\brefactored\b/gi, '已重构'],
  [/\bupdated\b/gi, '已更新'],
  [/\bfixed\b/gi, '已修复'],
  [/\bcreated\b/gi, '已创建'],
  [/\bverified\b/gi, '已验证'],
  [/\binspected\b/gi, '已检查'],
  [/\bcompleted\b/gi, '已完成'],
  [/\brunning\b/gi, '正在运行'],
  [/\bpassed\b/gi, '已通过'],
  [/\bfailed\b/gi, '失败'],
  [/\berrors?\b/gi, '错误'],
  [/\bwarnings?\b/gi, '警告'],
  [/\bfiles?\b/gi, '文件'],
  [/\bdirectory\b/gi, '目录'],
  [/\bfunctions?\b/gi, '函数'],
  [/\bcomponents?\b/gi, '组件'],
  [/\btests?\b/gi, '测试'],
  [/\bplease\b/gi, '请'],
  [/\bcheck\b/gi, '检查'],
  [/\bwith\b/gi, '配合'],
  [/\band\b/gi, '并'],
  [/\bin\b/gi, '位于'],
  [/\bhello\b/gi, '你好'],
  [/\bworld\b/gi, '世界'],
];

function simulateMockMaskedTranslation(
  masked: string,
  direction: 'input' | 'output',
  glossaryEntries: ReadonlyArray<{ source: string; target: string }>,
): string {
  const parts = masked.split(/(\uE000\d+\uE001|\r?\n)/g);

  if (direction === 'input') {
    const mapped = parts
      .map((part) => {
        if (!part || /^\uE000\d+\uE001$/.test(part) || /^\r?\n$/.test(part)) {
          return part;
        }
        let seg = part;
        for (const g of glossaryEntries) {
          if (seg.includes(g.source)) {
            seg = seg.split(g.source).join(` ${g.target} `);
          }
        }
        for (const [zh, en] of MOCK_ZH_TO_EN_PHRASES) {
          if (seg.includes(zh)) {
            seg = seg.split(zh).join(en ? ` ${en} ` : ' ');
          }
        }
        seg = seg
          .replace(/，/g, ', ')
          .replace(/。/g, '. ')
          .replace(/：/g, ': ')
          .replace(/；/g, '; ')
          .replace(/？/g, '? ')
          .replace(/！/g, '! ')
          .replace(/、/g, ', ')
          .replace(/（/g, ' (')
          .replace(/）/g, ') ')
          .replace(/[\u3400-\u9FFF\uF900-\uFAFF]+/g, ' requested changes ');
        return seg;
      })
      .join('');

    return mapped
      .split(/\r?\n/)
      .map((line) =>
        line
          .replace(/[ \t]+/g, ' ')
          .replace(/\s+([,.:;?!])/g, '$1')
          .trim(),
      )
      .join('\n');
  }

  // direction === 'output' (en -> zh-CN), preserving paragraph breaks
  const paragraphs = masked.split(/(\r?\n\r?\n)/g);
  return paragraphs
    .map((para) => {
      if (!para || /^\r?\n\r?\n$/.test(para)) {
        return para;
      }
      const subParts = para.split(/(\uE000\d+\uE001|\r?\n)/g);
      const translatedPara = subParts
        .map((part) => {
          if (!part || /^\uE000\d+\uE001$/.test(part) || /^\r?\n$/.test(part)) {
            return part;
          }
          let seg = part;
          for (const g of glossaryEntries) {
            if (seg.includes(g.source)) {
              seg = seg.split(g.source).join(g.target);
            }
          }
          for (const [pattern, zh] of MOCK_EN_TO_ZH_PHRASES) {
            seg = seg.replace(pattern, zh);
          }
          seg = seg.replace(/\.\s*$/g, '。').replace(/,\s+/g, '，');
          return seg;
        })
        .join('');

      const proseCheck = translatedPara.replace(/\uE000\d+\uE001/g, '').trim();
      if (proseCheck.length > 0 && !/[\u3400-\u9FFF]/.test(proseCheck)) {
        return `译文：${translatedPara}`;
      }
      return translatedPara;
    })
    .join('');
}

function createInMemoryMockBridge(): ClaudeDeckBridgeApi {
  let sources: ProxySource[] = [];
  let nodes: ProxyNode[] = [];
  let chains: ProxyChain[] = [];
  let profiles: Profile[] = [];
  const runtimes = new Map<string, RuntimeInstanceInfo>();
  const lastEgressMap = new Map<string, EgressCheckResult>();
  const isolatedWindows = new Map<string, IsolatedWindowInfo>();
  const subscriptionRefreshSeq = new Map<string, number>();
  const ephemeralSyncedNodeIds = new Map<string, string>();
  let nextWindowId = 1001;
  let mockMihomoBinaryPath: string | null = null;
  let mockLimaInstalled = false;
  let mockLimactlPath: string | null = null;
  let mockBaseVmStatus: BaseVmStatus = 'unavailable';
  let mockElectronCacheBytes = 134_217_728; // 128 MiB
  let mockMihomoScratchBytes = 44_040_192; // 42 MiB
  let mockLimaDownloadCacheBytes = 641_728_512; // 612 MiB
  let mockGuestVmCacheBytes = 293_601_280; // 280 MiB

  // v0.1.5 Mock Translation & Stream State
  let mockTranslationSettings: TranslationSettings = TranslationSettingsSchema.parse({});
  const mockSecretPresence = {
    hasDeepseekApiKey: false,
    hasDeeplApiKey: false,
    hasAzureApiKey: false,
    hasOllamaApiKey: false,
  };
  const mockChannelApiKeys = new Set<string>();
  let mockCoreLoadedAt = new Date().toISOString();
  let mockDailyAiChars = 0;
  let mockDailyAiTokens = 0;
  let mockMonthlyAzureChars = 0;
  const mockStreamByProfile = new Map<
    string,
    { blocks: TranslatedStreamBlock[]; updatedAt: string }
  >();
  const mockDroppedGuestFilesByProfile = new Map<string, GuestFileEntry[]>();
  const mockSnapshotsByProfile = new Map<
    string,
    Array<{ entry: ProfileSnapshotEntry; state: Profile }>
  >();
  let mockClaudeDesktopVersion = '0.9.2';
  let mockClaudeCodeVersion = '1.0.24';
  const mockClaudeCodeLatestVersion = '1.0.27';
  let mockCurrentAppVersion = '0.2.2';
  const mockLatestAppVersion = '0.2.3';
  let mockWatchdogTotalSweeps = 0;
  let mockWatchdogLastSweepAt: string | null = null;
  let mockWatchdogTotalSeveredCount = 0;
  let mockWatchdogAlerts: EgressWatchdogAlert[] = [];
  const stateListeners = new Set<() => void>();
  const vncControlListeners = new Set<(cmd: VncTranslatorControlCommand) => void>();
  const embeddedBrowserListeners = new Set<(state: EmbeddedBrowserStateSnapshot) => void>();
  const workbenchNavigateListeners = new Set<(event: WorkbenchNavigationEvent) => void>();
  const guestTerminalListeners = new Set<(event: GuestTerminalOutputEvent) => void>();

  interface MockEmbeddedTabInternal extends EmbeddedBrowserTab {
    history: string[];
    historyIndex: number;
  }

  interface MockEmbeddedBrowserSession {
    activeTabId: string | null;
    viewportVisible: boolean;
    bounds: EmbeddedBrowserBounds;
    tabs: MockEmbeddedTabInternal[];
    lastOAuthEvent: EmbeddedOAuthRelayEvent | null;
    downloads: EmbeddedBrowserDownloadItem[];
    findState: EmbeddedBrowserFindState | null;
  }

  interface MockGuestTerminalSession {
    sessionId: string | null;
    running: boolean;
    cols: number;
    rows: number;
    bufferedOutput: string;
    lineBuffer: string;
  }

  const mockEmbeddedBrowsers = new Map<string, MockEmbeddedBrowserSession>();
  const mockGuestTerminals = new Map<string, MockGuestTerminalSession>();

  const emitEmbeddedBrowserState = (snapshot: EmbeddedBrowserStateSnapshot): void => {
    for (const listener of embeddedBrowserListeners) {
      try {
        listener(snapshot);
      } catch {
        // Ignore listener error
      }
    }
  };

  const emitWorkbenchNavigation = (event: WorkbenchNavigationEvent): void => {
    const validated = WorkbenchNavigationEventSchema.parse(event);
    for (const listener of workbenchNavigateListeners) {
      try {
        listener(validated);
      } catch {
        // Ignore listener error
      }
    }
  };

  const emitGuestTerminalEvent = (event: GuestTerminalOutputEvent): void => {
    const validated = GuestTerminalOutputEventSchema.parse(event);
    for (const listener of guestTerminalListeners) {
      try {
        listener(validated);
      } catch {
        // Ignore listener error
      }
    }
  };

  const getOrCreateMockEmbeddedBrowserSession = (profileId: string): MockEmbeddedBrowserSession => {
    let session = mockEmbeddedBrowsers.get(profileId);
    if (!session) {
      session = {
        activeTabId: null,
        viewportVisible: false,
        bounds: { x: 0, y: 0, width: 0, height: 0 },
        tabs: [],
        lastOAuthEvent: null,
        downloads: [],
        findState: null,
      };
      mockEmbeddedBrowsers.set(profileId, session);
    }
    return session;
  };

  const buildMockEmbeddedBrowserSnapshot = (profile: Profile): EmbeddedBrowserStateSnapshot => {
    const session = getOrCreateMockEmbeddedBrowserSession(profile.id);
    const countryGuardOk =
      !profile.proxy.expectedCountryCode ||
      profile.geo.resolvedCountryCode === profile.proxy.expectedCountryCode;
    const cdpOverridesApplied = Boolean(
      profile.proxy.targetId &&
        profile.geo.resolvedExitIp &&
        profile.geo.resolvedTimezone &&
        countryGuardOk,
    );
    const tabs: EmbeddedBrowserTab[] = session.tabs.map((tab) => ({
      tabId: tab.tabId,
      url: tab.url,
      title: tab.title,
      isLoading: tab.isLoading,
      canGoBack: tab.historyIndex > 0,
      canGoForward: tab.historyIndex < tab.history.length - 1,
      unreadRedirect: tab.unreadRedirect,
      redirectSource: tab.redirectSource,
      loadError: tab.loadError ? { ...tab.loadError } : null,
      zoomFactor: tab.zoomFactor ?? 1,
      createdAt: tab.createdAt,
    }));
    const unreadRedirectCount = tabs.filter((t) => t.unreadRedirect).length;

    return EmbeddedBrowserStateSnapshotSchema.parse({
      profileId: profile.id,
      partition: `persist:claudedeck-${profile.id}`,
      proxyPort: profile.proxy.dedicatedMixedPort,
      appliedTz: profile.geo.resolvedTimezone,
      appliedLocale: profile.geo.resolvedBrowserLang,
      cdpOverridesApplied,
      activeTabId: session.activeTabId,
      unreadRedirectCount,
      viewportVisible: session.viewportVisible,
      tabs,
      lastOAuthEvent: session.lastOAuthEvent,
      downloads: structuredClone(session.downloads),
      findState: session.findState ? { ...session.findState } : null,
    });
  };

  const deriveMockPageTitle = (url: string): string => {
    if (url === 'self-test' || url.startsWith('claudedeck://self-test')) {
      return 'Anti-Detect Fingerprint Self-Test';
    }
    if (url.startsWith('claude://')) {
      return 'Claude Desktop OAuth Handoff';
    }
    try {
      const u = new URL(url);
      if (u.hostname === 'www.google.com' || u.hostname === 'google.com') {
        return u.pathname === '/search' ? 'Google Search' : 'Google';
      }
      if (u.hostname.includes('claude.ai')) {
        return u.pathname.includes('oauth') ? 'Claude OAuth Authorization' : 'Claude';
      }
      if (u.hostname.includes('ip.sb')) {
        return 'Exit IP Geo Check (ip.sb)';
      }
      if (u.hostname === '127.0.0.1' || u.hostname === 'localhost') {
        return `OAuth Callback (${u.host})`;
      }
      return u.hostname;
    } catch {
      return url.slice(0, 48) || 'New Tab';
    }
  };

  const normalizeMockBrowserUrl = (
    rawUrl?: string,
    target?: IsolatedWindowTarget,
  ): string => {
    const trimmed = rawUrl?.trim() ?? '';
    if (trimmed) {
      if (/^(?:https?:|claude:|claudedeck:|data:|about:)/i.test(trimmed)) {
        return trimmed;
      }
      if (/^(?:127\.0\.0\.1|localhost)(?::\d+)?(?:\/|$)/i.test(trimmed)) {
        return `http://${trimmed}`;
      }
      return `https://${trimmed}`;
    }
    if (target === 'ip-check') {
      return 'https://api.ip.sb/geoip';
    }
    if (target === 'self-test') {
      return 'claudedeck://self-test';
    }
    if (target === 'claude-web') {
      return 'https://claude.ai/';
    }
    return 'https://www.google.com/';
  };

  const detectAndRelayMockOAuthCallback = (
    profile: Profile,
    session: MockEmbeddedBrowserSession,
    tab: MockEmbeddedTabInternal,
    url: string,
  ): WorkbenchNavigationEvent | null => {
    const nowIso = new Date().toISOString();
    if (url.startsWith('claude://')) {
      const targetView: WorkbenchViewId =
        tab.redirectSource === 'claude-code' ? 'claude-code' : 'claude-desktop';
      session.lastOAuthEvent = {
        kind: 'claude-protocol',
        callbackOrigin: 'claude://oauth-callback',
        ok: true,
        statusCode: null,
        targetView,
        detail: 'Relayed claude:// deep-link callback into isolated Guest VM.',
        completedAt: nowIso,
      };
      return {
        profileId: profile.id,
        targetView,
        reason: 'oauth-callback-complete',
        url,
        tabId: tab.tabId,
        source: 'claude-protocol',
        message: 'OAuth claude:// callback relayed to isolated Guest runtime.',
        timestamp: nowIso,
      };
    }

    try {
      const parsed = new URL(url);
      const isLoopback =
        parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
      const looksLikeOAuth =
        isLoopback &&
        (/(?:callback|oauth|auth)/i.test(parsed.pathname) ||
          parsed.searchParams.has('code') ||
          parsed.searchParams.has('state'));
      if (looksLikeOAuth) {
        const targetView: WorkbenchViewId =
          tab.redirectSource === 'claude-code' ? 'claude-code' : 'claude-desktop';
        session.lastOAuthEvent = {
          kind: 'loopback-http',
          callbackOrigin: parsed.origin,
          ok: true,
          statusCode: 200,
          targetView,
          detail: `Relayed loopback OAuth callback (${parsed.origin}) into isolated Guest netns.`,
          completedAt: nowIso,
        };
        return {
          profileId: profile.id,
          targetView,
          reason: 'oauth-callback-complete',
          url,
          tabId: tab.tabId,
          source: tab.redirectSource === 'claude-code' ? 'claude-code' : 'claude-desktop',
          message: 'Loopback OAuth callback relayed into isolated Guest runtime.',
          timestamp: nowIso,
        };
      }
    } catch {
      // Non-standard URL
    }
    return null;
  };

  const notifyMockStateChanged = (): void => {
    for (const listener of stateListeners) {
      try {
        listener();
      } catch {
        // Ignore listener error
      }
    }
  };

  const buildMockTranslationStateSnapshot = (): TranslationStateSnapshot => {
    const hydratedSettings: TranslationSettings = TranslationSettingsSchema.parse({
      ...mockTranslationSettings,
      customChannels: mockTranslationSettings.customChannels.map((ch) => ({
        ...ch,
        hasApiKey: mockChannelApiKeys.has(ch.id),
      })),
    });
    const hasExtCore = Boolean(
      hydratedSettings.externalCorePath && hydratedSettings.externalCorePath.trim().length > 0,
    );
    return TranslationStateSnapshotSchema.parse({
      settings: hydratedSettings,
      secretPresence: { ...mockSecretPresence },
      coreInfo: {
        source: hasExtCore ? 'external-dynamic' : 'bundled-fallback',
        displayPath: hasExtCore
          ? redactMockHomeForDisplay(hydratedSettings.externalCorePath!)
          : 'translator-core/core/index.mjs',
        loadedAt: mockCoreLoadedAt,
      },
      usage: {
        dailyAi: {
          date: getMockLocalDateKey(),
          characters: mockDailyAiChars,
          tokens: mockDailyAiTokens,
        },
        monthlyAzure: {
          month: getMockLocalMonthKey(),
          characters: mockMonthlyAzureChars,
        },
      },
    });
  };

  const buildMockStorageDiagnostics = (): StorageDiagnosticsReport => {
    const anyRunning = profiles.some(
      (p) => p.status === 'running' || runtimes.get(p.id)?.status === 'running',
    );
    const vmStatus: StorageDiagnosticsReport['vmStatus'] = anyRunning ? 'running' : 'stopped';
    const appBundleBytes = 256_901_120; // 245 MiB
    const userDataBytes = (18 + profiles.length * 2) * 1024 * 1024;
    const vmBaseAllocatedBytes = 3_355_443_200; // 3.125 GiB sparse blocks
    const vmAllocatedBytes = vmBaseAllocatedBytes + mockGuestVmCacheBytes;
    const vmLogicalBytes = 68_719_476_736; // 64 GiB sparse qcow2/raw virtual capacity

    const categories: StorageCategoryEntry[] = [
      {
        id: 'app-bundle',
        label: 'Claude-VM Application Bundle',
        available: true,
        allocatedBytes: appBundleBytes,
        logicalBytes: appBundleBytes,
        reclaimableBytes: 0,
        prunable: false,
        statusNote: 'Signed read-only application binary & runtime assets',
      },
      {
        id: 'user-data',
        label: 'Profiles, Login Cookies & Encrypted SecretVault',
        available: true,
        allocatedBytes: userDataBytes,
        logicalBytes: userDataBytes,
        reclaimableBytes: 0,
        prunable: false,
        statusNote: 'Protected: login Cookies, LocalStorage & SecretVault are never pruned',
      },
      {
        id: 'electron-cache',
        label: 'Electron HTTP & Code Cache',
        available: true,
        allocatedBytes: mockElectronCacheBytes,
        logicalBytes: mockElectronCacheBytes,
        reclaimableBytes: mockElectronCacheBytes,
        prunable: true,
        statusNote:
          mockElectronCacheBytes > 0
            ? 'Safe to prune HTTP disk cache & V8 bytecode cache'
            : 'Clean (0 B cached)',
      },
      {
        id: 'mihomo-cache',
        label: 'Mihomo Rule-Set & Scratch Cache',
        available: true,
        allocatedBytes: mockMihomoScratchBytes,
        logicalBytes: mockMihomoScratchBytes,
        reclaimableBytes: mockMihomoScratchBytes,
        prunable: true,
        statusNote:
          mockMihomoScratchBytes > 0
            ? 'Safe to prune transient GeoIP/rule-set & runtime scratch bundles'
            : 'Clean (0 B cached)',
      },
      {
        id: 'lima-cache',
        label: 'Lima OS Image Download Cache',
        available: true,
        allocatedBytes: mockLimaDownloadCacheBytes,
        logicalBytes: mockLimaDownloadCacheBytes,
        reclaimableBytes: mockLimaDownloadCacheBytes,
        prunable: true,
        statusNote:
          mockLimaDownloadCacheBytes > 0
            ? 'Cached Debian cloud-image tarballs in ~/Library/Caches/lima'
            : 'Clean (0 B cached)',
      },
      {
        id: 'vm-disk',
        label: 'Isolated Linux VM Sparse Disk',
        available: true,
        allocatedBytes: vmAllocatedBytes,
        logicalBytes: vmLogicalBytes,
        reclaimableBytes: mockGuestVmCacheBytes,
        prunable: true,
        statusNote:
          mockGuestVmCacheBytes > 0
            ? 'APFS sparse image; guest apt/npm/pip/journal caches + fstrim reclaimable'
            : 'Compacted via guest cache cleanup & sparse fstrim',
      },
    ];

    const totalAllocatedBytes = categories.reduce((sum, c) => sum + c.allocatedBytes, 0);
    const totalLogicalBytes = categories.reduce((sum, c) => sum + c.logicalBytes, 0);
    const totalReclaimableBytes = categories.reduce((sum, c) => sum + c.reclaimableBytes, 0);

    return {
      collectedAt: new Date().toISOString(),
      platform: 'darwin',
      arch: 'arm64',
      vmStatus,
      guestRootUsedBytes: 3_093_299_200 + mockGuestVmCacheBytes,
      guestRootTotalBytes: vmLogicalBytes,
      totalAllocatedBytes,
      totalLogicalBytes,
      totalReclaimableBytes,
      categories,
    };
  };

  const snapshotProxies = (): ProxiesStateSnapshot => ({
    sources: structuredClone(sources),
    nodes: structuredClone(nodes),
    chains: structuredClone(chains),
    mihomoRunning: nodes.length > 0,
    mihomoBinaryPath: mockMihomoBinaryPath,
  });

  return {
    async listProfiles() {
      return structuredClone(profiles);
    },

    async previewFingerprint() {
      return synthesizeMockFingerprint();
    },

    async createProfile(input: CreateProfileInput) {
      const mounts: AuthorizedMount[] = [];
      for (const m of input.initialMounts ?? []) {
        const err = validateMountPathClientPreview(m.hostPath, m.guestAlias, mounts);
        if (err) {
          throw new Error(err);
        }
        mounts.push({
          id: globalThis.crypto.randomUUID(),
          hostPath: m.hostPath.trim(),
          guestAlias: m.guestAlias.trim(),
          readOnly: Boolean(m.readOnly),
        });
      }

      const usedMixed = new Set(profiles.map((p) => p.proxy.dedicatedMixedPort));
      let mixedPort = 24100;
      while (usedMixed.has(mixedPort)) mixedPort++;
      const dnsPort = 34100 + (mixedPort - 24100);
      const nowIso = new Date().toISOString();

      const localeMode = input.localeMode ?? 'en_US';
      const defaultLocale = getDefaultLocaleForMode(localeMode);

      const profile: Profile = {
        id: globalThis.crypto.randomUUID(),
        name: input.name.trim(),
        group: input.group || 'Default',
        tags: input.tags ?? [],
        notes: input.notes ?? '',
        accentColor: input.accentColor ?? '#0ea5e9',
        runtimeMode: input.runtimeMode ?? 'local-container',
        partitionEpoch: 0,
        fingerprint: synthesizeMockFingerprint(input.fingerprintOverrides),
        geo: {
          timezoneMode: 'auto-from-proxy',
          localeMode,
          resolvedExitIp: null,
          resolvedCountryCode: null,
          resolvedCity: null,
          resolvedAsn: null,
          resolvedTimezone: null,
          resolvedLocale: defaultLocale.posixLocale,
          resolvedBrowserLang: defaultLocale.browserLang,
          lastVerifiedAt: null,
        },
        proxy: {
          mode: input.proxyMode ?? 'node',
          targetId: input.proxyTargetId ?? null,
          expectedCountryCode: input.expectedCountryCode ?? null,
          egressLockMode: input.egressLockMode ?? 'strict-asn-tz',
          enableSameTzFailover: input.enableSameTzFailover ?? false,
          standbyNodeIds: input.standbyNodeIds ? [...input.standbyNodeIds] : [],
          domainExitOverrides: input.domainExitOverrides
            ? structuredClone(input.domainExitOverrides)
            : [],
          dedicatedMixedPort: mixedPort,
          dedicatedDnsPort: dnsPort,
        },
        authorizedMounts: mounts,
        remoteVps: input.remoteVps
          ? {
              endpointUrl: input.remoteVps.endpointUrl,
              pinnedCertSha256: input.remoteVps.pinnedCertSha256,
              credentialSecretId: `sec_${randomHex(12)}`,
            }
          : null,
        claudeAccount: {
          email: null,
          plan: null,
          desktopAuthorized: false,
          codeAuthorized: false,
          autoDispatch: false,
          priority: 100,
          fiveHourUsagePercent: 0,
          sevenDayUsagePercent: 0,
          quotaResetAt: null,
          rateLimitedUntil: null,
          lastTelemetryAt: null,
          telemetrySource: 'manual',
          activeSessionCount: 0,
        },
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      profiles = [...profiles, profile];
      return structuredClone(profile);
    },

    async updateProfile(input: UpdateProfileInput) {
      const idx = profiles.findIndex((p) => p.id === input.id);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;

      const nextProxyMode = input.proxyMode ?? existing.proxy.mode;
      const nextProxyTargetId =
        input.proxyTargetId !== undefined ? input.proxyTargetId : existing.proxy.targetId;
      const nextExpectedCountryCode =
        input.expectedCountryCode !== undefined
          ? input.expectedCountryCode?.trim().toUpperCase() || null
          : existing.proxy.expectedCountryCode;
      const nextLocaleMode = input.localeMode ?? existing.geo.localeMode;
      const nextRuntimeMode = input.runtimeMode ?? existing.runtimeMode;
      const remoteVpsChanging =
        input.remoteVps !== undefined &&
        ((input.remoteVps === null && existing.remoteVps !== null) ||
          (input.remoteVps !== null &&
            (existing.remoteVps === null ||
              input.remoteVps.endpointUrl !== existing.remoteVps.endpointUrl ||
              input.remoteVps.pinnedCertSha256 !== existing.remoteVps.pinnedCertSha256 ||
              Boolean(input.remoteVps.credentialToken))));

      const isRunning =
        existing.status === 'running' || runtimes.get(existing.id)?.status === 'running';
      const hasOpenIsolatedWindow = isolatedWindows.has(existing.id);
      const displayChanging =
        input.display !== undefined &&
        (input.display === null
          ? Boolean(existing.fingerprint.display.customConfigured)
          : input.display.screenWidth !== existing.fingerprint.display.screenWidth ||
            input.display.screenHeight !== existing.fingerprint.display.screenHeight ||
            input.display.pixelRatio !== existing.fingerprint.display.pixelRatio);
      const nextOsPersona =
        input.osPersona === null
          ? undefined
          : input.osPersona !== undefined
            ? input.osPersona
            : existing.fingerprint.osPersona;
      const osPersonaChanging = nextOsPersona !== existing.fingerprint.osPersona;
      const domainOverridesChanging =
        input.domainExitOverrides !== undefined &&
        JSON.stringify(input.domainExitOverrides) !==
          JSON.stringify(existing.proxy.domainExitOverrides ?? []);
      const securityFieldChanging =
        nextProxyMode !== existing.proxy.mode ||
        nextProxyTargetId !== existing.proxy.targetId ||
        nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
        nextLocaleMode !== existing.geo.localeMode ||
        nextRuntimeMode !== existing.runtimeMode ||
        osPersonaChanging ||
        displayChanging ||
        remoteVpsChanging ||
        domainOverridesChanging;

      if ((isRunning || hasOpenIsolatedWindow) && securityFieldChanging) {
        throw new Error(
          'Cannot modify proxy, locale, or runtime target while profile is running or has an open isolated window. Stop the profile and close its isolated window first.',
        );
      }

      if (nextProxyTargetId !== null) {
        const exists =
          nextProxyMode === 'node'
            ? nodes.some((n) => n.id === nextProxyTargetId)
            : chains.some((c) => c.id === nextProxyTargetId);
        if (!exists) {
          throw new Error(
            `Proxy ${nextProxyMode} "${nextProxyTargetId}" does not exist.`,
          );
        }
      }

      const proxyChanged =
        nextProxyMode !== existing.proxy.mode || nextProxyTargetId !== existing.proxy.targetId;
      const localeModeChanged = nextLocaleMode !== existing.geo.localeMode;
      if (
        proxyChanged ||
        nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
        localeModeChanged
      ) {
        lastEgressMap.delete(existing.id);
      }

      const defaultNextLocale = getDefaultLocaleForMode(nextLocaleMode);
      const nextGeo: Profile['geo'] = proxyChanged
        ? clearStaleGeoVerification({ ...existing.geo, localeMode: nextLocaleMode })
        : localeModeChanged
          ? {
              ...existing.geo,
              localeMode: nextLocaleMode,
              resolvedLocale: defaultNextLocale.posixLocale,
              resolvedBrowserLang: defaultNextLocale.browserLang,
            }
          : {
              ...existing.geo,
              localeMode: nextLocaleMode,
            };

      const baseNextFingerprint: Profile['fingerprint'] =
        input.display === null
          ? {
              ...existing.fingerprint,
              display: {
                screenWidth: 1920,
                screenHeight: 1080,
                windowWidth: 1440,
                windowHeight: 900,
                pixelRatio: 1,
              },
            }
          : input.display !== undefined
            ? {
                ...existing.fingerprint,
                display: {
                  screenWidth: input.display.screenWidth,
                  screenHeight: input.display.screenHeight,
                  windowWidth: Math.max(
                    800,
                    Math.min(
                      input.display.screenWidth,
                      Math.floor(input.display.screenWidth * 0.85),
                    ),
                  ),
                  windowHeight: Math.max(
                    600,
                    Math.min(
                      input.display.screenHeight,
                      Math.floor(input.display.screenHeight * 0.85),
                    ),
                  ),
                  pixelRatio: input.display.pixelRatio,
                  customConfigured: true,
                },
              }
            : existing.fingerprint;

      let nextFingerprint: Profile['fingerprint'] = baseNextFingerprint;
      if (input.osPersona === null) {
        const { osPersona: _removedPersona, ...restFp } = baseNextFingerprint;
        nextFingerprint = restFp;
      } else if (input.osPersona !== undefined) {
        nextFingerprint = { ...baseNextFingerprint, osPersona: input.osPersona };
      }

      const updated: Profile = {
        ...existing,
        name: input.name ?? existing.name,
        group: input.group ?? existing.group,
        tags: input.tags ?? existing.tags,
        notes: input.notes ?? existing.notes,
        accentColor: input.accentColor ?? existing.accentColor,
        runtimeMode: nextRuntimeMode,
        fingerprint: nextFingerprint,
        geo: nextGeo,
        proxy: {
          ...existing.proxy,
          mode: nextProxyMode,
          targetId: nextProxyTargetId,
          expectedCountryCode: nextExpectedCountryCode,
          egressLockMode: input.egressLockMode ?? existing.proxy.egressLockMode,
          enableSameTzFailover: input.enableSameTzFailover ?? existing.proxy.enableSameTzFailover,
          standbyNodeIds: input.standbyNodeIds
            ? [...input.standbyNodeIds]
            : existing.proxy.standbyNodeIds,
          domainExitOverrides:
            input.domainExitOverrides !== undefined
              ? structuredClone(input.domainExitOverrides)
              : structuredClone(existing.proxy.domainExitOverrides ?? []),
        },
        remoteVps:
          input.remoteVps === null
            ? null
            : input.remoteVps
              ? {
                  endpointUrl: input.remoteVps.endpointUrl,
                  pinnedCertSha256: input.remoteVps.pinnedCertSha256,
                  credentialSecretId:
                    existing.remoteVps?.credentialSecretId ?? `sec_${randomHex(12)}`,
                }
              : existing.remoteVps,
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async deleteProfile(profileId: string) {
      runtimes.delete(profileId);
      isolatedWindows.delete(profileId);
      lastEgressMap.delete(profileId);
      mockStreamByProfile.delete(profileId);
      mockDroppedGuestFilesByProfile.delete(profileId);
      mockSnapshotsByProfile.delete(profileId);
      mockEmbeddedBrowsers.delete(profileId);
      mockGuestTerminals.delete(profileId);
      profiles = profiles.filter((p) => p.id !== profileId);
    },

    async cloneProfile(profileId: string, newName?: string) {
      const src = profiles.find((p) => p.id === profileId);
      if (!src) throw new Error('Profile not found.');
      const isRunning =
        src.status === 'running' || runtimes.get(profileId)?.status === 'running';
      if (isRunning || isolatedWindows.has(profileId)) {
        throw new Error(
          'Cannot clone profile while it is running or has an open isolated window. Stop the profile and close its isolated window first.',
        );
      }

      const usedMixed = new Set(profiles.map((p) => p.proxy.dedicatedMixedPort));
      let mixedPort = 24100;
      while (usedMixed.has(mixedPort)) mixedPort++;
      const nowIso = new Date().toISOString();

      const cloned: Profile = {
        ...structuredClone(src),
        id: globalThis.crypto.randomUUID(),
        name: newName?.trim() || `${src.name} (Clone)`,
        partitionEpoch: 0,
        fingerprint: synthesizeMockFingerprint({
          webgl: src.fingerprint.browserPolicy.webgl,
          canvas: src.fingerprint.browserPolicy.canvas,
          graphicsBackend: src.fingerprint.browserPolicy.graphicsBackend,
          screenWidth: src.fingerprint.display.screenWidth,
          screenHeight: src.fingerprint.display.screenHeight,
        }),
        geo: clearStaleGeoVerification(src.geo),
        proxy: {
          ...src.proxy,
          domainExitOverrides: structuredClone(src.proxy.domainExitOverrides ?? []),
          dedicatedMixedPort: mixedPort,
          dedicatedDnsPort: 34100 + (mixedPort - 24100),
        },
        claudeAccount: {
          email: null,
          plan: null,
          desktopAuthorized: false,
          codeAuthorized: false,
          autoDispatch: false,
          priority: 100,
          fiveHourUsagePercent: 0,
          sevenDayUsagePercent: 0,
          quotaResetAt: null,
          rateLimitedUntil: null,
          lastTelemetryAt: null,
          telemetrySource: 'manual',
          activeSessionCount: 0,
        },
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      profiles = [...profiles, cloned];
      return structuredClone(cloned);
    },

    async resetProfileIdentity(profileId: string, mode: ResetIdentityMode) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;
      const isRunning =
        existing.status === 'running' || runtimes.get(profileId)?.status === 'running';
      if (isRunning || isolatedWindows.has(profileId)) {
        throw new Error(
          'Cannot reset profile identity while it is running or has an open isolated window. Stop the profile and close its isolated window first.',
        );
      }

      const nextFp = synthesizeMockFingerprint(
        {
          webgl: existing.fingerprint.browserPolicy.webgl,
          canvas: existing.fingerprint.browserPolicy.canvas,
          graphicsBackend: existing.fingerprint.browserPolicy.graphicsBackend,
        },
        mode === 'quick' ? existing.fingerprint.guestUsers : undefined,
      );
      const normalizedGeo = isAllowedPosixLocaleForMode(
        existing.geo.resolvedLocale,
        existing.geo.localeMode,
      )
        ? existing.geo
        : {
            ...existing.geo,
            resolvedLocale: getDefaultLocaleForMode(existing.geo.localeMode).posixLocale,
            resolvedBrowserLang: getDefaultLocaleForMode(existing.geo.localeMode).browserLang,
          };
      const updated: Profile = {
        ...existing,
        fingerprint: { ...nextFp, createdAt: existing.fingerprint.createdAt },
        geo: normalizedGeo,
        claudeAccount:
          mode === 'full'
            ? {
                email: null,
                plan: null,
                desktopAuthorized: false,
                codeAuthorized: false,
                autoDispatch: false,
                priority: 100,
                fiveHourUsagePercent: 0,
                sevenDayUsagePercent: 0,
                quotaResetAt: null,
                rateLimitedUntil: null,
                lastTelemetryAt: null,
                telemetrySource: 'manual',
                activeSessionCount: 0,
              }
            : existing.claudeAccount,
        status: 'stopped',
        lastError: null,
        updatedAt: new Date().toISOString(),
      };
      if (mode === 'full') {
        mockStreamByProfile.delete(profileId);
      }
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async addAuthorizedMount(profileId, mount) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;
      if (
        existing.status === 'running' ||
        runtimes.get(profileId)?.status === 'running' ||
        isolatedWindows.has(profileId)
      ) {
        throw new Error(
          'Cannot modify authorized project mounts while profile runtime is running or has an open isolated window.',
        );
      }
      const err = validateMountPathClientPreview(
        mount.hostPath,
        mount.guestAlias,
        existing.authorizedMounts,
      );
      if (err) throw new Error(err);

      const updated: Profile = {
        ...existing,
        authorizedMounts: [
          ...existing.authorizedMounts,
          {
            id: globalThis.crypto.randomUUID(),
            hostPath: mount.hostPath.trim(),
            guestAlias: mount.guestAlias.trim(),
            readOnly: Boolean(mount.readOnly),
          },
        ],
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async removeAuthorizedMount(profileId, mountId) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const existing = profiles[idx]!;
      if (
        existing.status === 'running' ||
        runtimes.get(profileId)?.status === 'running' ||
        isolatedWindows.has(profileId)
      ) {
        throw new Error(
          'Cannot modify authorized project mounts while profile runtime is running or has an open isolated window.',
        );
      }
      const updated: Profile = {
        ...existing,
        authorizedMounts: existing.authorizedMounts.filter((m) => m.id !== mountId),
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async pickProjectDirectory() {
      return '/workspace-host/demo-app';
    },

    async getProxiesState() {
      return snapshotProxies();
    },

    async importProxyContent(input: ImportProxyContentInput) {
      const srcId = `src_${randomHex(8)}`;
      const parsedNodes: ProxyNode[] = [];

      if (input.kind === 'uri-list') {
        const shouldDeduplicate = input.deduplicate ?? true;
        const existingDedupKeys = shouldDeduplicate
          ? new Set<string>(
              nodes.map((n) => {
                if (n.dedupKey) {
                  return n.dedupKey;
                }
                const rawUser = n.outboundConfig?.username;
                const username =
                  typeof rawUser === 'string' && rawUser.length > 0 ? rawUser : undefined;
                return buildAutoProxyDedupKey({
                  protocol: n.protocol,
                  tls: n.tls,
                  server: n.server,
                  port: n.port,
                  username,
                  sni: n.sni,
                  outboundConfig: n.outboundConfig,
                });
              }),
            )
          : undefined;

        const summary = parseAutoProxyInput(input.contentOrUrl, {
          defaultProtocol: input.defaultProtocol ?? 'socks5',
          deduplicate: shouldDeduplicate,
          existingDedupKeys,
        });

        for (const item of summary.validLines) {
          if (!item.protocol || !item.server || item.port === undefined) {
            continue;
          }
          const protocol = item.protocol;
          const server = item.server;
          const port = item.port;
          const tls = Boolean(item.tls);
          const sniMatch = /[?&]sni=([^&#]+)/i.exec(item.rawLine);
          let sni: string | undefined;
          if (sniMatch?.[1]) {
            try {
              sni = decodeURIComponent(sniMatch[1]);
            } catch {
              sni = sniMatch[1];
            }
          }
          const transport: ProxyNode['transport'] = item.rawLine.includes('type=ws')
            ? 'ws'
            : protocol === 'hysteria2' || protocol === 'tuic'
              ? 'udp'
              : 'tcp';
          const name = item.remark?.trim() || `${server}:${port}`;
          const outboundConfig: Record<string, unknown> = {
            type: protocol,
            server,
            port,
            ...(item.username ? { username: item.username } : {}),
          };

          parsedNodes.push({
            id: `node_${randomHex(8)}`,
            name,
            sourceId: srcId,
            protocol,
            server,
            port,
            tls,
            ...(sni ? { sni } : {}),
            transport,
            skipCertVerify: false,
            outboundConfig,
            dedupKey:
              item.dedupKey ??
              buildAutoProxyDedupKey({
                protocol,
                tls,
                server,
                port,
                username: item.username,
                password: item.password,
                sni,
                outboundConfig,
              }),
            secretRefId: `sec_${randomHex(8)}`,
            latencyMs: 38 + ((parsedNodes.length * 17) % 90),
            lastError: null,
            verifiedExitIp: null,
            verifiedCountryCode: null,
            verifiedTimezone: null,
          });
        }

        if (parsedNodes.length === 0) {
          if (summary.duplicateLines.length > 0 && summary.invalidLines.length === 0) {
            throw new Error('所有代理条目均与已有代理重复，未新增节点。');
          }
          throw new Error('未识别到有效代理节点，请检查代理格式。');
        }
      } else {
        const lines = input.contentOrUrl
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);

        for (const line of lines) {
          if (input.kind === 'surge-import') {
            const surgeMatch =
              /^([^=#[]+?)\s*=\s*(socks5|http|https|trojan|ss|vmess|vless|snell)\s*,\s*([^,\s]+)\s*,\s*(\d+)/i.exec(
                line,
              );
            if (surgeMatch) {
              const name = surgeMatch[1]!.trim();
              const rawProto = surgeMatch[2]!.toLowerCase();
              const protocol = (
                rawProto === 'https' ? 'http' : rawProto === 'snell' ? 'socks5' : rawProto
              ) as ProxyNode['protocol'];
              const server = surgeMatch[3]!.trim();
              const port = Number.parseInt(surgeMatch[4]!, 10);
              const tls = rawProto === 'https' || rawProto === 'trojan' || line.includes('tls=true');
              const userMatch = /(?:^|,)\s*username\s*=\s*([^,\s]+)/i.exec(line);
              const passMatch = /(?:^|,)\s*password\s*=\s*([^,\s]+)/i.exec(line);
              const sniMatch = /(?:^|,)\s*sni\s*=\s*([^,\s]+)/i.exec(line);
              const surgeUsername = userMatch?.[1]?.trim() || undefined;
              const surgePassword = passMatch?.[1]?.trim() || undefined;
              const surgeSni = sniMatch?.[1]?.trim() || undefined;
              parsedNodes.push({
                id: `node_${randomHex(8)}`,
                name,
                sourceId: srcId,
                protocol,
                server,
                port,
                tls,
                ...(surgeSni ? { sni: surgeSni } : {}),
                transport: 'tcp',
                skipCertVerify: false,
                outboundConfig: {
                  type: protocol,
                  server,
                  port,
                  ...(surgeUsername ? { username: surgeUsername } : {}),
                },
                dedupKey: buildAutoProxyDedupKey({
                  protocol,
                  tls,
                  server,
                  port,
                  username: surgeUsername,
                  password: surgePassword,
                  sni: surgeSni,
                }),
                secretRefId: `sec_${randomHex(8)}`,
                latencyMs: 34 + ((parsedNodes.length * 13) % 70),
                lastError: null,
                verifiedExitIp: null,
                verifiedCountryCode: null,
                verifiedTimezone: null,
              });
              continue;
            }
          }
          const uriMatch =
            /^(vless|vmess|trojan|ss|hysteria2|hy2|socks5|http):\/\/(?:[^@]+@)?([^:/?#]+):(\d+)(?:[^#]*#(.+))?/i.exec(
              line,
            );
          if (uriMatch) {
            const rawProto = uriMatch[1]!.toLowerCase();
            const protocol = (rawProto === 'hy2' ? 'hysteria2' : rawProto) as ProxyNode['protocol'];
            const server = uriMatch[2]!;
            const port = Number.parseInt(uriMatch[3]!, 10);
            const name = decodeURIComponent(uriMatch[4] ?? `${protocol.toUpperCase()}-${server}`);
            const tls = ['vless', 'trojan', 'hysteria2'].includes(protocol);
            parsedNodes.push({
              id: `node_${randomHex(8)}`,
              name,
              sourceId: srcId,
              protocol,
              server,
              port,
              tls,
              transport: line.includes('type=ws') ? 'ws' : 'tcp',
              skipCertVerify: false,
              outboundConfig: { type: protocol, server, port },
              dedupKey: buildAutoProxyDedupKey({ protocol, tls, server, port }),
              secretRefId: `sec_${randomHex(8)}`,
              latencyMs: 38 + ((parsedNodes.length * 17) % 90),
              lastError: null,
              verifiedExitIp: null,
              verifiedCountryCode: null,
              verifiedTimezone: null,
            });
          }
        }

        if (parsedNodes.length === 0) {
          // Fallback minimal YAML / subscription simulation for standalone browser preview
          parsedNodes.push(
            {
              id: `node_${randomHex(8)}`,
              name: `${input.sourceName} · US-West Residential`,
              sourceId: srcId,
              protocol: 'vless',
              server: 'us-sjc.isp-egress.example.net',
              port: 443,
              tls: true,
              sni: 'www.cloudflare.com',
              transport: 'tcp',
              skipCertVerify: false,
              outboundConfig: { type: 'vless' },
              dedupKey: buildAutoProxyDedupKey({
                protocol: 'vless',
                tls: true,
                server: 'us-sjc.isp-egress.example.net',
                port: 443,
                sni: 'www.cloudflare.com',
              }),
              secretRefId: `sec_${randomHex(8)}`,
              latencyMs: 42,
              lastError: null,
              verifiedExitIp: null,
              verifiedCountryCode: null,
              verifiedTimezone: null,
            },
            {
              id: `node_${randomHex(8)}`,
              name: `${input.sourceName} · SG Transit Relay`,
              sourceId: srcId,
              protocol: 'hysteria2',
              server: 'sg-relay.edge-transit.example.net',
              port: 8443,
              tls: true,
              transport: 'udp',
              skipCertVerify: false,
              outboundConfig: { type: 'hysteria2' },
              dedupKey: buildAutoProxyDedupKey({
                protocol: 'hysteria2',
                tls: true,
                server: 'sg-relay.edge-transit.example.net',
                port: 8443,
              }),
              secretRefId: `sec_${randomHex(8)}`,
              latencyMs: 29,
              lastError: null,
              verifiedExitIp: null,
              verifiedCountryCode: null,
              verifiedTimezone: null,
            },
          );
        }
      }

      sources = [
        ...sources,
        {
          id: srcId,
          name: input.sourceName.trim(),
          kind: input.kind,
          nodeCount: parsedNodes.length,
          secretRefId: input.kind === 'subscription-url' ? `sec_${randomHex(8)}` : null,
          autoRefreshMinutes: input.autoRefreshMinutes ?? 0,
          lastRefreshError: null,
          subscriptionQuota:
            input.kind === 'subscription-url' ? buildMockSubscriptionQuota(0) : null,
          updatedAt: new Date().toISOString(),
        },
      ];
      nodes = [...nodes, ...parsedNodes];
      return snapshotProxies();
    },

    async addManualProxy(input: AddManualProxyInput) {
      let manualSrc = sources.find((s) => s.kind === 'manual');
      if (!manualSrc) {
        manualSrc = {
          id: 'src_manual_default',
          name: 'Manual Nodes',
          kind: 'manual',
          nodeCount: 0,
          secretRefId: null,
          autoRefreshMinutes: 0,
          lastRefreshError: null,
          subscriptionQuota: null,
          updatedAt: new Date().toISOString(),
        };
        sources = [...sources, manualSrc];
      }
      const trimmedServer = input.server.trim();
      const trimmedUser = input.username?.trim() || undefined;
      const trimmedSni = input.sni?.trim() || undefined;
      const trimmedPrivateKey =
        input.protocol === 'ssh' && input.privateKeyPem?.trim()
          ? input.privateKeyPem.trim()
          : undefined;
      const newNode: ProxyNode = {
        id: `node_${randomHex(8)}`,
        name: input.name.trim(),
        sourceId: manualSrc.id,
        protocol: input.protocol,
        server: trimmedServer,
        port: input.port,
        tls: Boolean(input.tls),
        sni: trimmedSni,
        skipCertVerify: false,
        transport: 'tcp',
        outboundConfig: {
          type: input.protocol,
          server: trimmedServer,
          port: input.port,
          ...(trimmedUser && input.protocol !== 'vless' ? { username: trimmedUser } : {}),
        },
        dedupKey: buildAutoProxyDedupKey({
          protocol: input.protocol,
          tls: Boolean(input.tls),
          server: trimmedServer,
          port: input.port,
          username: input.protocol === 'vless' ? undefined : trimmedUser,
          uuid: input.protocol === 'vless' ? trimmedUser : undefined,
          password: input.password || undefined,
          privateKey: trimmedPrivateKey,
          sni: trimmedSni,
        }),
        secretRefId: input.password || trimmedPrivateKey || (input.protocol === 'vless' && trimmedUser)
          ? `sec_${randomHex(8)}`
          : null,
        latencyMs: 24,
        lastError: null,
        verifiedExitIp: null,
        verifiedCountryCode: null,
        verifiedTimezone: null,
      };
      nodes = [...nodes, newNode];
      manualSrc.nodeCount = nodes.filter((n) => n.sourceId === manualSrc!.id).length;
      manualSrc.updatedAt = new Date().toISOString();
      return snapshotProxies();
    },

    async deleteProxySource(sourceId: string) {
      subscriptionRefreshSeq.delete(sourceId);
      ephemeralSyncedNodeIds.delete(sourceId);
      sources = sources.filter((s) => s.id !== sourceId);
      const removedNodeIds = new Set(
        nodes.filter((n) => n.sourceId === sourceId).map((n) => n.id),
      );
      const removedChainIds = new Set(
        chains
          .filter((c) => c.hopNodeIds.some((id) => removedNodeIds.has(id)))
          .map((c) => c.id),
      );
      nodes = nodes.filter((n) => n.sourceId !== sourceId);
      chains = chains.filter((c) => !removedChainIds.has(c.id));
      profiles = profiles.map((p) => {
        const prevStandbys = p.proxy.standbyNodeIds ?? [];
        const nextStandbyNodeIds = prevStandbys.filter((id) => !removedNodeIds.has(id));
        const standbyChanged = nextStandbyNodeIds.length !== prevStandbys.length;
        const affected =
          (p.proxy.mode === 'node' && p.proxy.targetId && removedNodeIds.has(p.proxy.targetId)) ||
          (p.proxy.mode === 'chain' && p.proxy.targetId && removedChainIds.has(p.proxy.targetId));
        if (!affected && !standbyChanged) return p;
        if (!affected) {
          return {
            ...p,
            proxy: { ...p.proxy, standbyNodeIds: nextStandbyNodeIds },
            updatedAt: new Date().toISOString(),
          };
        }
        const wasRunning = runtimes.get(p.id)?.status === 'running' || p.status === 'running';
        const hadWindow = isolatedWindows.delete(p.id);
        runtimes.delete(p.id);
        lastEgressMap.delete(p.id);
        const existingBrowser = mockEmbeddedBrowsers.get(p.id);
        const hadEmbeddedTabs = Boolean(existingBrowser && existingBrowser.tabs.length > 0);
        if (existingBrowser && existingBrowser.tabs.length > 0) {
          existingBrowser.tabs = [];
          existingBrowser.activeTabId = null;
          existingBrowser.viewportVisible = false;
        }
        const closedSessions =
          (wasRunning ? 1 : 0) + (hadWindow ? 1 : 0) + (hadEmbeddedTabs ? 1 : 0);
        return {
          ...p,
          status: p.status === 'running' ? 'stopped' : p.status,
          geo: clearStaleGeoVerification(p.geo),
          proxy: { ...p.proxy, targetId: null, standbyNodeIds: nextStandbyNodeIds },
          claudeAccount:
            closedSessions > 0
              ? {
                  ...p.claudeAccount,
                  activeSessionCount: Math.max(
                    0,
                    p.claudeAccount.activeSessionCount - closedSessions,
                  ),
                }
              : p.claudeAccount,
          updatedAt: new Date().toISOString(),
        };
      });
      return snapshotProxies();
    },

    async saveProxyChain(input: SaveProxyChainInput) {
      if (new Set(input.hopNodeIds).size !== input.hopNodeIds.length) {
        throw new Error('Proxy chain cannot contain duplicate hop nodes.');
      }
      const record: ProxyChain = {
        id: input.id ?? `chain_${randomHex(8)}`,
        name: input.name.trim(),
        hopNodeIds: [...input.hopNodeIds],
      };
      const existingIdx = chains.findIndex((c) => c.id === record.id);
      if (existingIdx >= 0) {
        chains[existingIdx] = record;
      } else {
        chains = [...chains, record];
      }
      return snapshotProxies();
    },

    async deleteProxyChain(chainId: string) {
      chains = chains.filter((c) => c.id !== chainId);
      profiles = profiles.map((p) => {
        if (p.proxy.mode === 'chain' && p.proxy.targetId === chainId) {
          runtimes.delete(p.id);
          isolatedWindows.delete(p.id);
          lastEgressMap.delete(p.id);
          return {
            ...p,
            status: p.status === 'running' ? 'stopped' : p.status,
            geo: clearStaleGeoVerification(p.geo),
            proxy: { ...p.proxy, targetId: null },
            updatedAt: new Date().toISOString(),
          };
        }
        return p;
      });
      return snapshotProxies();
    },

    async probeNodesLatency(nodeIds?: string[]) {
      const filterSet = nodeIds ? new Set(nodeIds) : null;
      nodes = nodes.map((n, i) =>
        !filterSet || filterSet.has(n.id)
          ? { ...n, latencyMs: 22 + ((i * 19 + 11) % 75), lastError: null }
          : n,
      );
      return snapshotProxies();
    },

    async verifyProfileEgress(profileId: string) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const profile = profiles[idx]!;
      const checkedAt = new Date().toISOString();

      if (!profile.proxy.targetId) {
        const failed: EgressCheckResult = {
          ok: false,
          exitIp: null,
          countryCode: null,
          countryName: null,
          city: null,
          asn: null,
          timezone: null,
          alignedLocale: null,
          alignedBrowserLang: null,
          latencyMs: null,
          checkedAt,
          error: 'Fail-Closed Gate: No proxy node or chain bound to profile.',
        };
        lastEgressMap.set(profileId, failed);
        profiles[idx] = {
          ...profile,
          geo: clearStaleGeoVerification(profile.geo),
          lastError: failed.error,
          updatedAt: checkedAt,
        };
        return failed;
      }

      let exitServer = 'us-sjc.isp.net';
      let verifiedNodeId: string | null = null;
      if (profile.proxy.mode === 'node') {
        const node = nodes.find((n) => n.id === profile.proxy.targetId);
        if (node) {
          exitServer = node.server;
          verifiedNodeId = node.id;
        }
      } else {
        const chain = chains.find((c) => c.id === profile.proxy.targetId);
        const lastHopId = chain?.hopNodeIds[chain.hopNodeIds.length - 1];
        const exitNode = nodes.find((n) => n.id === lastHopId);
        if (exitNode) {
          exitServer = exitNode.server;
          verifiedNodeId = exitNode.id;
        }
      }

      const geoInfo = inferMockGeoFromServer(exitServer);
      if (
        profile.proxy.expectedCountryCode &&
        profile.proxy.expectedCountryCode !== geoInfo.cc
      ) {
        const mismatch: EgressCheckResult = {
          ok: false,
          exitIp: geoInfo.ip,
          countryCode: geoInfo.cc,
          countryName: geoInfo.country,
          city: geoInfo.city,
          asn: geoInfo.asn,
          timezone: geoInfo.tz,
          alignedLocale: null,
          alignedBrowserLang: null,
          latencyMs: 49,
          checkedAt,
          error: `Country mismatch: expected ${profile.proxy.expectedCountryCode}, got ${geoInfo.cc}.`,
        };
        lastEgressMap.set(profileId, mismatch);
        profiles[idx] = {
          ...profile,
          geo: clearStaleGeoVerification(profile.geo),
          lastError: mismatch.error,
          updatedAt: checkedAt,
        };
        return mismatch;
      }

      const aligned = resolveAlignedGeoLocale(
        { timezone: geoInfo.tz, countryCode: geoInfo.cc },
        profile.geo.localeMode,
      );
      const alignedLocale = aligned.posixLocale;
      const alignedBrowserLang = aligned.browserLang;
      const reputation = inferMockIpReputation(exitServer, geoInfo.asn);
      const serviceMatrix: EgressServiceReachabilityMatrix = {
        checkedAt,
        claudeWeb: { status: 'ok', httpStatus: 200, latencyMs: 118, detail: null },
        anthropicApi: { status: 'ok', httpStatus: 200, latencyMs: 84, detail: null },
        googleOauth: { status: 'ok', httpStatus: 200, latencyMs: 92, detail: null },
        stripeCheckout: { status: 'ok', httpStatus: 200, latencyMs: 105, detail: null },
        cloudflareTurnstile: { status: 'ok', httpStatus: 200, latencyMs: 76, detail: null },
      };

      const okRes: EgressCheckResult = {
        ok: true,
        exitIp: geoInfo.ip,
        countryCode: geoInfo.cc,
        countryName: geoInfo.country,
        city: geoInfo.city,
        asn: geoInfo.asn,
        timezone: geoInfo.tz,
        alignedLocale,
        alignedBrowserLang,
        latencyMs: 46,
        checkedAt,
        error: null,
        ispOrg: reputation.ispOrg,
        ipClass: reputation.ipClass,
        reputationRisk: reputation.reputationRisk,
        serviceMatrix,
      };
      if (verifiedNodeId) {
        nodes = nodes.map((n) =>
          n.id === verifiedNodeId
            ? {
                ...n,
                verifiedExitIp: geoInfo.ip,
                verifiedCountryCode: geoInfo.cc,
                verifiedTimezone: geoInfo.tz,
                ispOrg: reputation.ispOrg,
                ipClass: reputation.ipClass,
                reputationRisk: reputation.reputationRisk,
                serviceMatrix,
              }
            : n,
        );
      }
      lastEgressMap.set(profileId, okRes);
      profiles[idx] = {
        ...profile,
        geo: {
          ...profile.geo,
          resolvedExitIp: geoInfo.ip,
          resolvedCountryCode: geoInfo.cc,
          resolvedCity: geoInfo.city,
          resolvedAsn: geoInfo.asn,
          resolvedTimezone: geoInfo.tz,
          resolvedLocale: alignedLocale,
          resolvedBrowserLang: alignedBrowserLang,
          lastVerifiedAt: checkedAt,
          ispOrg: reputation.ispOrg,
          ipClass: reputation.ipClass,
          reputationRisk: reputation.reputationRisk,
          serviceMatrix,
        },
        lastError: null,
        updatedAt: checkedAt,
      };
      return okRes;
    },

    async refreshProxySource(sourceId: string): Promise<RefreshProxySourceResult> {
      const trimmedId = sourceId.trim();
      const srcIdx = sources.findIndex((s) => s.id === trimmedId);
      if (srcIdx === -1) {
        throw new Error(`Proxy source "${sourceId}" not found.`);
      }
      const source = sources[srcIdx]!;
      if (source.kind !== 'subscription-url' || !source.secretRefId) {
        throw new Error(
          `Proxy source "${source.name}" (${source.kind}) is not an HTTPS subscription source and cannot be refreshed.`,
        );
      }

      const refreshSeq = (subscriptionRefreshSeq.get(source.id) ?? 0) + 1;
      subscriptionRefreshSeq.set(source.id, refreshSeq);

      const boundNodeIds = new Set<string>();
      for (const p of profiles) {
        if (p.proxy.mode === 'node' && p.proxy.targetId) {
          boundNodeIds.add(p.proxy.targetId);
        }
      }
      for (const chain of chains) {
        for (const hopId of chain.hopNodeIds) {
          boundNodeIds.add(hopId);
        }
      }

      const prevEphemeralId = ephemeralSyncedNodeIds.get(source.id) ?? null;
      let removedCount = 0;
      let updatedCount = 0;
      let preservedBindingsCount = 0;
      const warnings: string[] = [];

      const nextNodes: ProxyNode[] = [];
      for (const node of nodes) {
        if (node.sourceId !== source.id) {
          nextNodes.push(node);
          continue;
        }
        if (prevEphemeralId && node.id === prevEphemeralId) {
          if (!boundNodeIds.has(node.id)) {
            removedCount += 1;
            continue;
          }
          preservedBindingsCount += 1;
          warnings.push(
            `保留了已被环境或链路绑定的旧节点 "${node.name}" 以防止断开连接。`,
          );
        } else if (boundNodeIds.has(node.id)) {
          preservedBindingsCount += 1;
        }
        updatedCount += 1;
        nextNodes.push({
          ...node,
          latencyMs: 26 + ((updatedCount * 17 + refreshSeq * 7) % 68),
          lastError: null,
        });
      }

      const syncedNodeTemplates: ReadonlyArray<{
        suffix: string;
        protocol: ProxyNode['protocol'];
        server: string;
        port: number;
        tls: boolean;
        transport: ProxyNode['transport'];
        latencyMs: number;
      }> = [
        {
          suffix: 'JP-Tokyo Sync',
          protocol: 'trojan',
          server: 'jp-tokyo.sub-sync.example.net',
          port: 443,
          tls: true,
          transport: 'tcp',
          latencyMs: 39,
        },
        {
          suffix: 'UK-London Sync',
          protocol: 'tuic',
          server: 'uk-london.sub-sync.example.net',
          port: 8443,
          tls: true,
          transport: 'udp',
          latencyMs: 58,
        },
        {
          suffix: 'DE-Frankfurt Sync',
          protocol: 'vless',
          server: 'de-fra.sub-sync.example.net',
          port: 443,
          tls: true,
          transport: 'ws',
          latencyMs: 64,
        },
      ];
      const tpl = syncedNodeTemplates[(refreshSeq - 1) % syncedNodeTemplates.length]!;
      const addedNode: ProxyNode = {
        id: `node_${randomHex(8)}`,
        name: `${source.name} · ${tpl.suffix} #${refreshSeq}`,
        sourceId: source.id,
        protocol: tpl.protocol,
        server: tpl.server,
        port: tpl.port,
        tls: tpl.tls,
        sni: tpl.tls ? 'cdn.example.net' : undefined,
        skipCertVerify: false,
        transport: tpl.transport,
        outboundConfig: { type: tpl.protocol, server: tpl.server, port: tpl.port },
        dedupKey: buildAutoProxyDedupKey({
          protocol: tpl.protocol,
          tls: tpl.tls,
          server: tpl.server,
          port: tpl.port,
          sni: tpl.tls ? 'cdn.example.net' : undefined,
        }),
        secretRefId: `sec_${randomHex(8)}`,
        latencyMs: tpl.latencyMs,
        lastError: null,
        verifiedExitIp: null,
        verifiedCountryCode: null,
        verifiedTimezone: null,
      };
      nextNodes.push(addedNode);
      ephemeralSyncedNodeIds.set(source.id, addedNode.id);

      nodes = nextNodes;
      const sourceNodeCount = nodes.filter((n) => n.sourceId === source.id).length;
      const prevMs = Date.parse(source.updatedAt);
      const nextMs = Math.max(Date.now(), Number.isFinite(prevMs) ? prevMs + 1 : Date.now());
      sources[srcIdx] = {
        ...source,
        nodeCount: sourceNodeCount,
        lastRefreshError: null,
        subscriptionQuota: source.subscriptionQuota
          ? {
              ...source.subscriptionQuota,
              downloadBytes:
                (source.subscriptionQuota.downloadBytes ?? 0) + 67_108_864,
            }
          : buildMockSubscriptionQuota(refreshSeq),
        updatedAt: new Date(nextMs).toISOString(),
      };

      return {
        snapshot: snapshotProxies(),
        sourceId: source.id,
        addedCount: 1,
        updatedCount,
        removedCount,
        preservedBindingsCount,
        deferredActiveProfileIds: [],
        warnings,
      };
    },

    async updateProxySource(rawInput: UpdateProxySourceInput): Promise<ProxiesStateSnapshot> {
      const parsed = UpdateProxySourceInputSchema.parse(rawInput);
      const srcIdx = sources.findIndex((s) => s.id === parsed.sourceId.trim());
      if (srcIdx === -1) {
        throw new Error(`Proxy source "${parsed.sourceId}" not found.`);
      }
      const existing = sources[srcIdx]!;
      sources[srcIdx] = {
        ...existing,
        name: parsed.name !== undefined ? parsed.name.trim() : existing.name,
        autoRefreshMinutes:
          parsed.autoRefreshMinutes !== undefined
            ? parsed.autoRefreshMinutes
            : existing.autoRefreshMinutes,
        updatedAt: new Date().toISOString(),
      };
      notifyMockStateChanged();
      return snapshotProxies();
    },

    async verifyAllProfilesEgress(
      input?: VerifyAllProfilesEgressInput,
    ): Promise<VerifyAllProfilesEgressResult> {
      const requestedIds = input?.profileIds ? new Set(input.profileIds) : null;
      const targetProfiles = requestedIds
        ? profiles.filter((p) => requestedIds.has(p.id))
        : [...profiles];

      const results: BatchProfileEgressEntry[] = [];
      let verifiedCount = 0;
      let failedCount = 0;
      let skippedCount = 0;

      for (const profile of targetProfiles) {
        if (!profile.proxy.targetId || profile.proxy.targetId.trim() === '') {
          skippedCount += 1;
          results.push({
            profileId: profile.id,
            profileName: profile.name,
            status: 'skipped',
            egress: null,
            reason: 'No proxy node or chain bound to profile.',
          });
          continue;
        }

        try {
          const egress = await this.verifyProfileEgress(profile.id);
          if (egress.ok) {
            verifiedCount += 1;
            results.push({
              profileId: profile.id,
              profileName: profile.name,
              status: 'verified',
              egress,
            });
          } else {
            failedCount += 1;
            results.push({
              profileId: profile.id,
              profileName: profile.name,
              status: 'failed',
              egress,
              reason: egress.error ?? 'Egress verification failed.',
            });
          }
        } catch (err) {
          failedCount += 1;
          results.push({
            profileId: profile.id,
            profileName: profile.name,
            status: 'failed',
            egress: null,
            reason: err instanceof Error ? err.message : String(err),
          });
        }
      }

      return {
        checkedAt: new Date().toISOString(),
        total: targetProfiles.length,
        verifiedCount,
        failedCount,
        skippedCount,
        results,
      };
    },

    async startProfileRuntime(profileId: string) {
      const egress = await this.verifyProfileEgress(profileId);
      const idx = profiles.findIndex((p) => p.id === profileId);
      const profile = profiles[idx]!;
      if (!egress.ok || !egress.timezone) {
        profiles[idx] = {
          ...profile,
          status: 'error',
          lastError: egress.error ?? 'Preflight egress verification failed.',
        };
        throw new Error(egress.error ?? 'Preflight egress verification failed.');
      }

      const fallbackLocale = getDefaultLocaleForMode(profile.geo.localeMode).posixLocale;
      const appliedLocale = egress.alignedLocale ?? fallbackLocale;

      const instance: RuntimeInstanceInfo = {
        profileId,
        status: 'running',
        runtimeMode: profile.runtimeMode,
        activeSurfaces: ['claude-desktop', 'claude-code'],
        vncEndpoint: `vnc://127.0.0.1:${5900 + (idx % 50)}`,
        vncWsEndpoint: null,
        vncWsToken: null,
        vncAuthPassword: null,
        limaVmName: null,
        claudeCodeLaunchCmd: `limactl shell claude-vm -- sudo -iu ${profile.fingerprint.guestUsers.workspaceUser} claude`,
        codeSessionId: `pty_${profileId.slice(0, 8)}`,
        tunnelConnected: profile.runtimeMode === 'remote-vps',
        appliedEnv: {
          HOME: profile.fingerprint.guestUsers.workspaceHome,
          USER: profile.fingerprint.guestUsers.workspaceUser,
          LOGNAME: profile.fingerprint.guestUsers.workspaceUser,
          SHELL: '/bin/bash',
          TZ: egress.timezone,
          LANG: appliedLocale,
          LC_ALL: appliedLocale,
          ALL_PROXY: `socks5h://127.0.0.1:${profile.proxy.dedicatedMixedPort}`,
          HTTPS_PROXY: `http://127.0.0.1:${profile.proxy.dedicatedMixedPort}`,
          NO_PROXY: '127.0.0.1,localhost',
        },
        mountedPaths: profile.authorizedMounts.map((m) => ({
          guestPath: `/workspace/projects/${m.guestAlias}`,
          guestAlias: m.guestAlias,
          readOnly: m.readOnly,
        })),
        bundleDir: `/var/lib/claudedeck/runtimes/${profileId}`,
        startedAt: new Date().toISOString(),
      };

      const wasRunning =
        runtimes.get(profileId)?.status === 'running' || profile.status === 'running';
      runtimes.set(profileId, instance);
      profiles[idx] = {
        ...profile,
        status: 'running',
        lastError: null,
        claudeAccount: wasRunning
          ? profile.claudeAccount
          : {
              ...profile.claudeAccount,
              activeSessionCount: profile.claudeAccount.activeSessionCount + 1,
            },
      };
      return structuredClone(instance);
    },

    async stopProfileRuntime(profileId: string) {
      const idx = profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) throw new Error('Profile not found.');
      const profile = profiles[idx]!;
      const hadWindow = isolatedWindows.delete(profileId);
      const wasRunning =
        runtimes.get(profileId)?.status === 'running' || profile.status === 'running';
      runtimes.delete(profileId);
      const existingTerm = mockGuestTerminals.get(profileId);
      if (existingTerm?.running && existingTerm.sessionId) {
        const closedSessionId = existingTerm.sessionId;
        existingTerm.running = false;
        existingTerm.sessionId = null;
        emitGuestTerminalEvent({
          profileId,
          sessionId: closedSessionId,
          kind: 'exit',
          exitCode: 0,
        });
      }
      const existingBrowser = mockEmbeddedBrowsers.get(profileId);
      const hadEmbeddedTabs = Boolean(existingBrowser && existingBrowser.tabs.length > 0);
      if (existingBrowser && existingBrowser.tabs.length > 0) {
        existingBrowser.tabs = [];
        existingBrowser.activeTabId = null;
        existingBrowser.viewportVisible = false;
      }
      const closedSessions =
        (wasRunning ? 1 : 0) + (hadWindow ? 1 : 0) + (hadEmbeddedTabs ? 1 : 0);
      profiles[idx] = {
        ...profile,
        status: 'stopped',
        claudeAccount:
          closedSessions > 0
            ? {
                ...profile.claudeAccount,
                activeSessionCount: Math.max(
                  0,
                  profile.claudeAccount.activeSessionCount - closedSessions,
                ),
              }
            : profile.claudeAccount,
      };
      if (hadEmbeddedTabs) {
        emitEmbeddedBrowserState(buildMockEmbeddedBrowserSnapshot(profiles[idx]!));
      }
      return {
        profileId,
        status: 'stopped',
        runtimeMode: profile.runtimeMode,
        activeSurfaces: [],
        vncEndpoint: null,
        vncWsEndpoint: null,
        vncWsToken: null,
        vncAuthPassword: null,
        limaVmName: null,
        claudeCodeLaunchCmd: null,
        codeSessionId: null,
        tunnelConnected: false,
        appliedEnv: {},
        mountedPaths: [],
        bundleDir: null,
        startedAt: null,
      };
    },

    async openWorkbenchSurface(profileId: string, surface: WorkbenchSurface) {
      const current = runtimes.get(profileId);
      if (!current) {
        throw new Error('Profile runtime is not running.');
      }
      if (!current.activeSurfaces.includes(surface)) {
        current.activeSurfaces = [...current.activeSurfaces, surface];
      }
      return structuredClone(current);
    },

    async getRuntimeStatus(profileId: string) {
      const current = runtimes.get(profileId);
      return current ? structuredClone(current) : null;
    },

    async getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport> {
      const profile = profiles.find((p) => p.id === profileId);
      if (!profile) throw new Error('Profile not found.');
      const runtime = runtimes.get(profileId) ?? null;
      const lastEgress = lastEgressMap.get(profileId) ?? null;
      const proxyBound = Boolean(profile.proxy.targetId);
      const egressOk = Boolean(profile.geo.resolvedExitIp && profile.geo.lastVerifiedAt);
      const tzOk = Boolean(
        profile.geo.resolvedTimezone &&
          isAllowedPosixLocaleForMode(profile.geo.resolvedLocale, profile.geo.localeMode),
      );

      return {
        profile: structuredClone(profile),
        runtime: runtime ? structuredClone(runtime) : null,
        lastEgress,
        securityChecks: [
          {
            id: 'proxy-bound',
            label: 'Dedicated Fail-Closed Proxy Bound (MATCH,REJECT)',
            passed: proxyBound,
            detail: proxyBound
              ? `Listener 127.0.0.1:${profile.proxy.dedicatedMixedPort} bound with MATCH,REJECT.`
              : 'No proxy bound; launch blocked.',
          },
          {
            id: 'egress-verified',
            label: 'Public Exit IP Verified via Dedicated Listener',
            passed: egressOk,
            detail: egressOk
              ? `Exit IP ${profile.geo.resolvedExitIp} (${profile.geo.resolvedCountryCode}) verified.`
              : 'Exit IP not yet verified.',
          },
          {
            id: 'tz-locale-aligned',
            label:
              profile.geo.localeMode === 'zh_CN'
                ? 'Proxy Timezone & Explicit zh_CN.UTF-8 Locale Lock'
                : 'Proxy Timezone & en_US.UTF-8 Locale Lock',
            passed: tzOk,
            detail: tzOk
              ? `TZ=${profile.geo.resolvedTimezone} · LANG=${profile.geo.resolvedLocale} (zero host TZ/Locale leak).`
              : 'Awaiting verified proxy exit IANA timezone.',
          },
          {
            id: 'mounts-jailed',
            label: 'Project-Only Jailed Mounts (/workspace/projects/<alias>)',
            passed: true,
            detail:
              profile.authorizedMounts.length === 0
                ? '0 host mounts exposed ($HOME and dotfiles unmounted).'
                : `${profile.authorizedMounts.length} canonicalized project mount(s) restricted to /workspace/projects/<alias>.`,
          },
          {
            id: 'env-sanitized',
            label: 'Clean-Room Environment Sanitization',
            passed: true,
            detail: `Zero host process.env inheritance — ANTHROPIC_*, SSH_*, $HOME stripped; guest HOME=${profile.fingerprint.guestUsers.workspaceHome}.`,
          },
          ...guestDiagnostics(profile, profiles, runtime, {
            desktop: true,
            unixVnc: true,
            dmiPermissions: true,
            git: true,
            network: proxyBound,
          }, true),
        ],
      };
    },

    async discoverLocalProxyClients(): Promise<LocalProxyClientDiscovery[]> {
      return structuredClone(Array.from(MOCK_LOCAL_CLIENTS));
    },

    async importLocalProxyClient(clientId: string): Promise<ProxiesStateSnapshot> {
      const client = MOCK_LOCAL_CLIENTS.find((c) => c.id === clientId);
      if (!client) {
        throw new Error(`Discovered local proxy client "${clientId}" not found.`);
      }
      if (!client.importable) {
        throw new Error(
          client.reason ?? `Client "${client.clientName}" is encrypted and cannot be imported.`,
        );
      }

      const srcId = `src_${randomHex(8)}`;
      const templateNodes: Array<{
        name: string;
        protocol: ProxyNode['protocol'];
        server: string;
        port: number;
        tls: boolean;
      }> =
        client.id === 'local-clash-verge-work'
          ? [
              {
                name: 'Verge · US-SJC Residential',
                protocol: 'socks5',
                server: 'us-sjc.verge-isp.example.net',
                port: 1080,
                tls: false,
              },
              {
                name: 'Verge · SG Transit VLESS',
                protocol: 'vless',
                server: 'sg-relay.verge-edge.example.net',
                port: 443,
                tls: true,
              },
              {
                name: 'Verge · JP Tokyo Trojan',
                protocol: 'trojan',
                server: 'jp-tokyo.verge-isp.example.net',
                port: 443,
                tls: true,
              },
            ]
          : client.id === 'local-mihomo-party-main'
            ? [
                {
                  name: 'Party · JP Tokyo Residential',
                  protocol: 'vless',
                  server: 'jp-tokyo.party-isp.example.net',
                  port: 443,
                  tls: true,
                },
                {
                  name: 'Party · UK London Residential',
                  protocol: 'trojan',
                  server: 'uk-london.party-isp.example.net',
                  port: 443,
                  tls: true,
                },
              ]
            : [
                {
                  name: 'Surge · US West Static',
                  protocol: 'socks5',
                  server: 'us-sjc.surge-static.example.net',
                  port: 1080,
                  tls: false,
                },
                {
                  name: 'Surge · UK London HTTPS',
                  protocol: 'http',
                  server: 'uk-london.surge-static.example.net',
                  port: 8443,
                  tls: true,
                },
              ];

      const importedNodes: ProxyNode[] = templateNodes.map((tpl, idx) => ({
        id: `node_${randomHex(8)}`,
        name: tpl.name,
        sourceId: srcId,
        protocol: tpl.protocol,
        server: tpl.server,
        port: tpl.port,
        tls: tpl.tls,
        sni: tpl.tls ? 'cdn.example.net' : undefined,
        skipCertVerify: false,
        transport: 'tcp',
        outboundConfig: { type: tpl.protocol, server: tpl.server, port: tpl.port },
        dedupKey: buildAutoProxyDedupKey({
          protocol: tpl.protocol,
          tls: tpl.tls,
          server: tpl.server,
          port: tpl.port,
          sni: tpl.tls ? 'cdn.example.net' : undefined,
        }),
        secretRefId: `sec_${randomHex(8)}`,
        latencyMs: 28 + idx * 14,
        lastError: null,
        verifiedExitIp: null,
        verifiedCountryCode: null,
        verifiedTimezone: null,
      }));

      sources = [
        ...sources,
        {
          id: srcId,
          name: `${client.clientName} · ${client.profileName}`,
          kind: 'local-client',
          nodeCount: importedNodes.length,
          secretRefId: null,
          autoRefreshMinutes: 0,
          lastRefreshError: null,
          subscriptionQuota: null,
          updatedAt: new Date().toISOString(),
        },
      ];
      nodes = [...nodes, ...importedNodes];
      return snapshotProxies();
    },

    async getMihomoInstallInfo(): Promise<MihomoInstallInfo> {
      return {
        installed: mockMihomoBinaryPath !== null,
        binaryPath: mockMihomoBinaryPath,
        platform: 'darwin',
        arch: 'arm64',
        recommendedAssetName: 'mihomo-darwin-arm64-v1.19.2.gz',
        recommendedReleaseUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest',
        targetInstallPath: '/usr/local/bin/mihomo',
        brewCommand: 'brew install mihomo',
      };
    },

    async installMihomoBinary(input?: InstallMihomoInput): Promise<MihomoInstallResult> {
      const usePinned = input?.usePinnedOfficialRelease === true;
      const trimmedSha = input?.expectedSha256?.trim() ?? '';
      if (!usePinned && !/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
        throw new Error(
          'Invalid expectedSha256: a 64-character hexadecimal SHA-256 digest is strictly required.',
        );
      }
      if (trimmedSha.length > 0 && !/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
        throw new Error(
          'Invalid expectedSha256: a 64-character hexadecimal SHA-256 digest is strictly required.',
        );
      }
      if (input?.downloadUrl !== undefined) {
        let parsed: URL;
        try {
          parsed = new URL(input.downloadUrl);
        } catch {
          throw new Error(`Invalid Mihomo download URL: "${input.downloadUrl}"`);
        }
        if (parsed.protocol !== 'https:') {
          throw new Error('Blocked insecure Mihomo download protocol. Only HTTPS URLs are allowed.');
        }
      }

      const resolvedSha = trimmedSha ? trimmedSha.toLowerCase() : MOCK_PINNED_MIHOMO_SHA256;
      mockMihomoBinaryPath = '/usr/local/bin/mihomo';
      notifyMockStateChanged();
      return {
        installed: true,
        binaryPath: mockMihomoBinaryPath,
        sha256: resolvedSha,
        bytesWritten: 28_450_816,
        installedAt: new Date().toISOString(),
      };
    },

    async openVncPopoutWindow(profileId: string): Promise<{ opened: boolean }> {
      const rt = runtimes.get(profileId);
      if (!rt || rt.status !== 'running') {
        throw new Error(
          `Cannot open Claude Desktop window: profile "${profileId}" runtime is not running.`,
        );
      }
      return { opened: true };
    },

    async openHostTerminal(profileId: string): Promise<OpenHostTerminalResult> {
      const profile = profiles.find((p) => p.id === profileId);
      if (!profile) {
        throw new Error(`Profile "${profileId}" not found.`);
      }
      const runtimeInfo = runtimes.get(profileId);
      if (
        !runtimeInfo ||
        runtimeInfo.status !== 'running' ||
        profile.status !== 'running'
      ) {
        throw new Error(
          `Cannot open host terminal: profile "${profile.name}" runtime is not running.`,
        );
      }
      return OpenHostTerminalResultSchema.parse({
        profileId,
        launched: true,
        launcherPath: `~/Library/Application Support/Claude-VM/claude-vm-data/runtimes/${profileId}/launch-claude-code.command`,
        commandPreview: runtimeInfo.claudeCodeLaunchCmd ?? '',
      });
    },

    async readClipboardText(): Promise<string> {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.readText) {
        try {
          return await navigator.clipboard.readText();
        } catch {
          return '';
        }
      }
      return '';
    },

    async writeClipboardText(text: string): Promise<void> {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(text);
        } catch {
          // Ignore clipboard permission errors in browser preview
        }
      }
    },

    async readHostClipboardImagePng(): Promise<HostClipboardImageResult> {
      return HostClipboardImageResultSchema.parse({
        hasImage: false,
        pngBase64: null,
        width: 0,
        height: 0,
        byteLength: 0,
      });
    },

    async getHostRuntimeCapabilities(): Promise<HostRuntimeCapabilities> {
      return {
        platform: 'darwin',
        arch: 'arm64',
        hasLimactl: mockLimaInstalled,
        limactlPath: mockLimactlPath,
        hasDocker: true,
        dockerPath: '/usr/local/bin/docker',
        hasMihomo: mockMihomoBinaryPath !== null,
        mihomoPath: mockMihomoBinaryPath,
        hasNativeNetns: false,
        hasWsl: false,
        supportsNativeIsolatedWindow: true,
        recommendedMode: mockLimaInstalled ? 'local-vm' : 'local-container',
      };
    },

    async getLimaInstallInfo(): Promise<LimaInstallInfo> {
      return LimaInstallInfoSchema.parse({
        installed: mockLimaInstalled,
        binaryPath: mockLimactlPath,
        managedInstallSupported: true,
        platform: 'darwin',
        arch: 'arm64',
        pinnedVersion: 'v2.3.0',
        recommendedAssetName: 'lima-2.3.0-Darwin-arm64.tar.gz',
        recommendedReleaseUrl:
          'https://github.com/lima-vm/lima/releases/download/v2.3.0/lima-2.3.0-Darwin-arm64.tar.gz',
        targetInstallDir: '~/Library/Application Support/Claude-VM/claude-vm-data/lima',
        brewCommand: 'brew install lima',
        baseVmName: 'claudedeck-base',
        baseVmStatus: mockBaseVmStatus,
      });
    },

    async installLimaRuntime(input?: InstallLimaInput): Promise<LimaInstallResult> {
      const usePinned = input?.usePinnedOfficialRelease === true;
      const trimmedSha = input?.expectedSha256?.trim() ?? '';
      if (!usePinned && !/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
        throw new Error(
          'Invalid expectedSha256: pass usePinnedOfficialRelease: true or a 64-character hexadecimal SHA-256 digest.',
        );
      }
      if (trimmedSha.length > 0 && !/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
        throw new Error(
          'Invalid expectedSha256: a 64-character hexadecimal SHA-256 digest is strictly required.',
        );
      }
      if (input?.downloadUrl !== undefined) {
        let parsed: URL;
        try {
          parsed = new URL(input.downloadUrl);
        } catch {
          throw new Error(`Invalid Lima download URL: "${input.downloadUrl}"`);
        }
        if (parsed.protocol !== 'https:') {
          throw new Error('Blocked insecure Lima download protocol. Only HTTPS URLs are allowed.');
        }
      }

      const resolvedSha = trimmedSha ? trimmedSha.toLowerCase() : MOCK_PINNED_LIMA_SHA256;
      const installRootDir = '~/Library/Application Support/Claude-VM/claude-vm-data/lima';
      mockLimaInstalled = true;
      mockLimactlPath = `${installRootDir}/bin/limactl`;
      mockBaseVmStatus = 'not-created';
      notifyMockStateChanged();

      return LimaInstallResultSchema.parse({
        installed: true,
        binaryPath: mockLimactlPath,
        installRootDir,
        version: 'v2.3.0',
        sha256: resolvedSha,
        bytesWritten: 46_821_376,
        installedAt: new Date().toISOString(),
      });
    },

    async prepareLimaBaseVm(
      rawInput?: Partial<PrepareBaseVmInput>,
    ): Promise<PrepareBaseVmResult> {
      const parsed = PrepareBaseVmInputSchema.parse(rawInput ?? {});
      if (!mockLimaInstalled) {
        throw new Error(
          'Lima runtime is not installed. Install Lima first before preparing the Debian 13 base VM.',
        );
      }
      mockBaseVmStatus = 'running';
      notifyMockStateChanged();

      return PrepareBaseVmResultSchema.parse({
        ready: true,
        vmName: 'claudedeck-base',
        vmStatus: mockBaseVmStatus,
        guestPackagesReady: parsed.installGuestPackages,
        preparedAt: new Date().toISOString(),
        detail: parsed.installGuestPackages
          ? 'Debian 13 base VM running with Openbox, TigerVNC, Chromium, and Claude CLI ready.'
          : 'Debian 13 base VM running.',
      });
    },

    async openIsolatedWindow(input: OpenIsolatedWindowInput): Promise<IsolatedWindowInfo> {
      let profile = profiles.find((p) => p.id === input.profileId);
      if (!profile) {
        throw new Error('Profile not found.');
      }
      if (!profile.proxy.targetId) {
        throw new Error('Fail-Closed Gate: Bind a proxy node or chain before opening an isolated window.');
      }
      const countryGuardOk =
        !profile.proxy.expectedCountryCode ||
        profile.geo.resolvedCountryCode === profile.proxy.expectedCountryCode;
      if (!profile.geo.resolvedTimezone || !profile.geo.lastVerifiedAt || !countryGuardOk) {
        const check = await this.verifyProfileEgress(profile.id);
        if (!check.ok || !check.timezone) {
          throw new Error(check.error ?? 'Fail-Closed Gate: Proxy egress verification failed.');
        }
        profile = profiles.find((p) => p.id === input.profileId)!;
      }

      const target = input.target ?? 'claude-web';
      let currentUrl: string;
      if (target === 'claude-web') {
        currentUrl = 'https://claude.ai';
      } else if (target === 'ip-check') {
        currentUrl = 'https://ip.sb';
      } else if (target === 'self-test') {
        currentUrl = 'self-test';
      } else {
        if (!input.customUrl?.trim()) {
          throw new Error('Target "custom-url" requires a valid https:// customUrl.');
        }
        let parsedCustom: URL;
        try {
          parsedCustom = new URL(input.customUrl.trim());
        } catch {
          throw new Error(`Invalid custom URL "${input.customUrl}".`);
        }
        if (parsedCustom.protocol !== 'https:') {
          throw new Error(
            `Isolated windows strictly require https:// URLs (rejected protocol "${parsedCustom.protocol}").`,
          );
        }
        currentUrl = parsedCustom.href;
      }

      const acceptLanguage =
        profile.geo.localeMode === 'zh_CN'
          ? getDefaultLocaleForMode('zh_CN').acceptLanguage
          : profile.geo.resolvedBrowserLang === 'en-US'
            ? 'en-US,en;q=0.9'
            : `${profile.geo.resolvedBrowserLang},en-US;q=0.9,en;q=0.8`;

      const existing = isolatedWindows.get(profile.id);
      const info: IsolatedWindowInfo = {
        profileId: profile.id,
        windowId: existing?.windowId ?? nextWindowId++,
        partition: `persist:claudedeck-p-${profile.id}`,
        currentUrl,
        appliedTz: profile.geo.resolvedTimezone ?? 'America/Los_Angeles',
        appliedLocale: profile.geo.resolvedBrowserLang,
        appliedAcceptLanguage: acceptLanguage,
        proxyPort: profile.proxy.dedicatedMixedPort,
        screenWidth: profile.fingerprint.display.screenWidth,
        screenHeight: profile.fingerprint.display.screenHeight,
        cdpOverridesApplied: true,
        openedAt: new Date().toISOString(),
      };
      isolatedWindows.set(profile.id, info);
      if (!existing) {
        const profIdx = profiles.findIndex((p) => p.id === profile.id);
        if (profIdx !== -1) {
          const current = profiles[profIdx]!;
          profiles[profIdx] = {
            ...current,
            claudeAccount: {
              ...current.claudeAccount,
              activeSessionCount: current.claudeAccount.activeSessionCount + 1,
            },
          };
        }
      }
      return structuredClone(info);
    },

    async closeIsolatedWindow(profileId: string): Promise<void> {
      const hadWindow = isolatedWindows.delete(profileId);
      if (hadWindow) {
        const profIdx = profiles.findIndex((p) => p.id === profileId);
        if (profIdx !== -1) {
          const current = profiles[profIdx]!;
          profiles[profIdx] = {
            ...current,
            claudeAccount: {
              ...current.claudeAccount,
              activeSessionCount: Math.max(0, current.claudeAccount.activeSessionCount - 1),
            },
          };
        }
      }
    },

    async tileIsolatedWindows(profileIds: [string, string]): Promise<IsolatedWindowInfo[]> {
      if (profileIds[0] === profileIds[1]) {
        throw new Error('Select two distinct profiles to tile side-by-side.');
      }
      const first = await this.openIsolatedWindow!({
        profileId: profileIds[0],
        target: 'claude-web',
      });
      const second = await this.openIsolatedWindow!({
        profileId: profileIds[1],
        target: 'claude-web',
      });
      return [first, second];
    },

    async listIsolatedWindows(): Promise<IsolatedWindowInfo[]> {
      return Array.from(isolatedWindows.values()).map((w) => structuredClone(w));
    },

    async listJailedMountDir(input: ListJailedMountDirInput): Promise<JailedMountDirEntry[]> {
      const profile = profiles.find((p) => p.id === input.profileId);
      if (!profile) {
        throw new Error('Profile not found.');
      }
      const mount = profile.authorizedMounts.find((m) => m.guestAlias === input.guestAlias);
      if (!mount) {
        throw new Error(`Authorized mount "${input.guestAlias}" not found in profile.`);
      }
      const rel = (input.relativePath ?? '').replace(/^\/+|\/+$/g, '');
      if (rel.split('/').some((seg) => seg === '..')) {
        throw new Error('Path traversal outside jailed mount is strictly forbidden.');
      }

      const vfs = buildMockMountFiles(mount.guestAlias);
      const prefix = rel ? `${rel}/` : '';
      const entries: JailedMountDirEntry[] = [];

      for (const [key, meta] of Object.entries(vfs)) {
        if (!key.startsWith(prefix)) continue;
        const remainder = key.slice(prefix.length);
        if (!remainder || remainder.includes('/')) continue;
        entries.push({
          name: remainder,
          guestPath: `/workspace/projects/${mount.guestAlias}/${key}`,
          kind: meta.kind,
          size: meta.size,
        });
      }

      entries.sort((a, b) => {
        if (a.kind !== b.kind) return a.kind === 'dir' ? -1 : 1;
        return a.name.localeCompare(b.name);
      });
      return entries;
    },

    async readJailedMountFile(input: ReadJailedMountFileInput): Promise<JailedMountFilePreview> {
      const profile = profiles.find((p) => p.id === input.profileId);
      if (!profile) {
        throw new Error('Profile not found.');
      }
      const mount = profile.authorizedMounts.find((m) => m.guestAlias === input.guestAlias);
      if (!mount) {
        throw new Error(`Authorized mount "${input.guestAlias}" not found in profile.`);
      }
      const rel = input.relativePath.replace(/^\/+|\/+$/g, '');
      if (!rel || rel.split('/').some((seg) => seg === '..')) {
        throw new Error('Invalid or forbidden relative file path.');
      }

      const vfs = buildMockMountFiles(mount.guestAlias);
      const entry = vfs[rel];
      if (!entry || entry.kind !== 'file') {
        throw new Error(`File "${rel}" not found inside /workspace/projects/${mount.guestAlias}.`);
      }

      return {
        guestAlias: mount.guestAlias,
        guestPath: `/workspace/projects/${mount.guestAlias}/${rel}`,
        size: entry.size,
        isBinary: Boolean(entry.isBinary),
        truncated: Boolean(entry.truncated),
        textContent: entry.isBinary ? null : (entry.textContent ?? ''),
      };
    },

    async runFleetIsolationAudit(): Promise<FleetAuditReport> {
      const auditedAt = new Date().toISOString();
      if (profiles.length === 0) {
        return {
          auditedAt,
          totalProfiles: 0,
          passedChecks: 0,
          totalChecks: 0,
          scorePercent: 100,
          findings: [],
        };
      }

      const findings: FleetAuditFinding[] = [];
      let totalChecks = 0;
      let passedChecks = 0;

      const checkUnique = (
        idPrefix: string,
        category: FleetAuditFinding['category'],
        label: string,
        remediation: string,
        extractor: (p: Profile) => string[],
      ) => {
        totalChecks += 1;
        const map = new Map<string, Array<{ id: string; name: string }>>();
        for (const p of profiles) {
          for (const rawKey of extractor(p)) {
            const key = rawKey.trim().toLowerCase();
            const list = map.get(key) ?? [];
            list.push({ id: p.id, name: p.name });
            map.set(key, list);
          }
        }
        let foundCollision = false;
        let idx = 0;
        for (const [key, list] of map.entries()) {
          if (list.length > 1) {
            foundCollision = true;
            idx += 1;
            const uniqueIds = Array.from(new Set(list.map((i) => i.id)));
            findings.push({
              id: `${idPrefix}-${idx}`,
              severity: 'critical',
              category,
              profileIds: uniqueIds,
              summary: `Duplicate ${label} "${key}" detected across: ${list.map((i) => i.name).join(', ')}.`,
              remediation,
            });
          }
        }
        if (!foundCollision) {
          passedChecks += 1;
        }
      };

      checkUnique(
        'collision-hostname',
        'fingerprint-collision',
        'hostname',
        'Run Quick or Full Identity Reset on affected profiles to assign unique hostnames.',
        (p) => [p.fingerprint.hostname],
      );
      checkUnique(
        'collision-mac',
        'fingerprint-collision',
        'MAC address',
        'Run Quick or Full Identity Reset so every profile has distinct guest and gateway MAC addresses.',
        (p) => [p.fingerprint.macAddress, p.fingerprint.gatewayMacAddress],
      );
      checkUnique(
        'collision-machine-id',
        'fingerprint-collision',
        'machineId',
        'Rotate fingerprint identity on affected profiles to regenerate unique /etc/machine-id values.',
        (p) => [p.fingerprint.machineId],
      );
      checkUnique(
        'collision-hardware-uuid',
        'fingerprint-collision',
        'hardwareUuid',
        'Rotate fingerprint identity on affected profiles to regenerate unique DMI hardware UUIDs.',
        (p) => [p.fingerprint.hardwareUuid],
      );
      checkUnique(
        'collision-smbios-serial',
        'fingerprint-collision',
        'SMBIOS serial',
        'Rotate fingerprint identity so systemSerial and boardSerial are unique across the fleet.',
        (p) => [p.fingerprint.smbios.systemSerial, p.fingerprint.smbios.boardSerial],
      );
      checkUnique(
        'collision-guest-user',
        'fingerprint-collision',
        'guest username',
        'Run Full Identity Reset on affected profiles to regenerate non-overlapping guest accounts.',
        (p) => [p.fingerprint.guestUsers.workspaceUser, p.fingerprint.guestUsers.browserUser],
      );
      checkUnique(
        'collision-mixed-port',
        'network-collision',
        'dedicated mixed proxy port',
        'Re-allocate dedicated mixed proxy ports so no two profiles share the same listener.',
        (p) => [String(p.proxy.dedicatedMixedPort)],
      );
      checkUnique(
        'collision-dns-port',
        'network-collision',
        'dedicated DNS port',
        'Re-allocate dedicated DNS ports so each profile isolates its DNS listener cleanly.',
        (p) => [String(p.proxy.dedicatedDnsPort)],
      );
      checkUnique(
        'collision-subnet-slot',
        'network-collision',
        '/30 virtual subnet slot',
        'Re-assign dedicatedMixedPort values so virtual subnet slots are unique per profile.',
        (p) => [`10.200.${computeProfileSubnetSlot(p.proxy.dedicatedMixedPort)}.0/30`],
      );

      for (const p of profiles) {
        totalChecks += 1;
        if (!p.proxy.targetId) {
          findings.push({
            id: `proxy-unbound-${p.id}`,
            severity: 'warning',
            category: 'proxy-binding',
            profileIds: [p.id],
            summary: `Profile "${p.name}" has no bound proxy node or proxy chain.`,
            remediation: 'Bind a dedicated proxy node or multi-hop proxy chain before launching this profile.',
          });
        } else {
          passedChecks += 1;
        }

        totalChecks += 1;
        const hasValidTz = Boolean(
          p.geo.resolvedTimezone && isValidMockIanaTimezone(p.geo.resolvedTimezone),
        );
        const hasValidLocale = isAllowedPosixLocaleForMode(
          p.geo.resolvedLocale,
          p.geo.localeMode,
        );
        if (!hasValidTz || !hasValidLocale) {
          findings.push({
            id: `geo-alignment-${p.id}`,
            severity: p.status === 'running' ? 'critical' : 'warning',
            category: 'geo-alignment',
            profileIds: [p.id],
            summary: `Profile "${p.name}" failed geo/locale alignment: ${!hasValidTz ? 'missing verified IANA timezone' : 'invalid locale'}.`,
            remediation:
              p.geo.localeMode === 'zh_CN'
                ? 'Verify profile egress through its bound proxy to align IANA timezone and zh_CN.UTF-8 locale.'
                : 'Verify profile egress through its bound proxy to align IANA timezone and en_XX.UTF-8 locale.',
          });
        } else {
          passedChecks += 1;
        }

        if (p.authorizedMounts.length === 0) {
          totalChecks += 1;
          passedChecks += 1;
        } else {
          const checkedMounts: AuthorizedMount[] = [];
          for (const mount of p.authorizedMounts) {
            totalChecks += 1;
            const err = validateMountPathClientPreview(
              mount.hostPath,
              mount.guestAlias,
              checkedMounts,
            );
            if (err) {
              findings.push({
                id: `mount-invalid-${p.id}-${mount.id}`,
                severity: 'critical',
                category: 'mount-isolation',
                profileIds: [p.id],
                summary: `Profile "${p.name}" mount "${mount.guestAlias}" failed isolation guard: ${err}`,
                remediation: 'Remove this mount and replace it with an explicit non-sensitive project directory.',
              });
            } else {
              checkedMounts.push(mount);
              passedChecks += 1;
            }
          }
        }
      }

      const scorePercent =
        totalChecks === 0 ? 100 : Math.round((passedChecks / totalChecks) * 100);
      return {
        auditedAt,
        totalProfiles: profiles.length,
        passedChecks,
        totalChecks,
        scorePercent,
        findings,
      };
    },

    async exportProfilesBackup(
      input: ExportProfilesBackupInput,
    ): Promise<{ payload: string; count: number }> {
      if (!input.passphrase || input.passphrase.length < 8 || input.passphrase.length > 256) {
        throw new Error('Backup passphrase must be between 8 and 256 characters.');
      }
      const idSet = new Set(input.profileIds);
      const selected = profiles.filter((p) => idSet.has(p.id));
      if (selected.length === 0) {
        throw new Error('At least one existing profile is required to export a backup.');
      }

      const sanitized = selected.map((p) => ({
        ...structuredClone(p),
        geo: clearStaleGeoVerification(p.geo),
        authorizedMounts: [],
        remoteVps: null,
        status: 'stopped' as const,
        lastError: null,
      }));

      const envelopeVersion = 3 as const;
      const plaintext = JSON.stringify({
        version: envelopeVersion,
        exportedAt: new Date().toISOString(),
        profiles: sanitized,
      });
      const plainBytes = new TextEncoder().encode(plaintext);
      const salt = new Uint8Array(32);
      const iv = new Uint8Array(12);
      globalThis.crypto.getRandomValues(salt);
      globalThis.crypto.getRandomValues(iv);
      const mask = deriveMockMaskBytes(input.passphrase, salt, iv, plainBytes.length);
      const cipherBytes = new Uint8Array(plainBytes.length);
      for (let i = 0; i < plainBytes.length; i += 1) {
        cipherBytes[i] = plainBytes[i]! ^ mask[i]!;
      }
      const tag = computeMockAuthTag(input.passphrase, salt, iv, cipherBytes, envelopeVersion);

      const envelope = {
        format: 'claudedeck-backup',
        version: envelopeVersion,
        kdf: 'scrypt',
        kdfParams: { N: 131072, r: 8, p: 1 },
        cipher: 'aes-256-gcm',
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        tag: bytesToBase64(tag),
        ciphertext: bytesToBase64(cipherBytes),
      };

      return {
        payload: JSON.stringify(envelope),
        count: sanitized.length,
      };
    },

    async importProfilesBackup(input: ImportProfilesBackupInput): Promise<Profile[]> {
      if (!input.passphrase || input.passphrase.length < 8 || input.passphrase.length > 256) {
        throw new Error('Backup passphrase must be between 8 and 256 characters.');
      }
      if (!input.payload || input.payload.trim().length < 32) {
        throw new Error('Invalid backup payload: expected encrypted .cdeck JSON envelope.');
      }

      let env: Record<string, unknown>;
      try {
        env = JSON.parse(input.payload) as Record<string, unknown>;
      } catch {
        throw new Error('Invalid backup payload: failed to parse JSON envelope.');
      }

      const rawVersion = env?.version;
      const isSupportedVersion = rawVersion === 1 || rawVersion === 2 || rawVersion === 3;
      if (
        !env ||
        typeof env !== 'object' ||
        env.format !== 'claudedeck-backup' ||
        !isSupportedVersion ||
        env.cipher !== 'aes-256-gcm'
      ) {
        throw new Error('Unsupported or corrupted .cdeck backup envelope.');
      }

      let salt: Uint8Array;
      let iv: Uint8Array;
      let tag: Uint8Array;
      let cipherBytes: Uint8Array;
      try {
        salt = base64ToBytes(String(env.salt));
        iv = base64ToBytes(String(env.iv));
        tag = base64ToBytes(String(env.tag));
        cipherBytes = base64ToBytes(String(env.ciphertext));
      } catch {
        throw new Error('Invalid or tampered backup envelope: malformed base64 fields.');
      }

      const expectedTag = computeMockAuthTag(
        input.passphrase,
        salt,
        iv,
        cipherBytes,
        rawVersion,
      );
      if (!bytesEqual(tag, expectedTag)) {
        throw new Error(
          'Failed to decrypt backup: incorrect passphrase or tampered/corrupted backup payload.',
        );
      }

      const mask = deriveMockMaskBytes(input.passphrase, salt, iv, cipherBytes.length);
      const plainBytes = new Uint8Array(cipherBytes.length);
      for (let i = 0; i < cipherBytes.length; i += 1) {
        plainBytes[i] = cipherBytes[i]! ^ mask[i]!;
      }

      let parsed: { version?: number; profiles?: Profile[] };
      try {
        parsed = JSON.parse(new TextDecoder().decode(plainBytes)) as {
          version?: number;
          profiles?: Profile[];
        };
      } catch {
        throw new Error('Decrypted backup payload contained invalid JSON.');
      }

      if (
        parsed.version !== rawVersion ||
        !Array.isArray(parsed.profiles) ||
        parsed.profiles.length === 0
      ) {
        throw new Error('Decrypted backup payload has an invalid structure or zero profiles.');
      }

      const usedIds = new Set(profiles.map((p) => p.id));
      const usedMixed = new Set(profiles.map((p) => p.proxy.dedicatedMixedPort));
      const usedHostnames = new Set(profiles.map((p) => p.fingerprint.hostname.toLowerCase()));
      const usedMacs = new Set(
        profiles.flatMap((p) => [
          p.fingerprint.macAddress.toLowerCase(),
          p.fingerprint.gatewayMacAddress.toLowerCase(),
        ]),
      );
      const usedMachineIds = new Set(profiles.map((p) => p.fingerprint.machineId.toLowerCase()));
      const usedHardwareUuids = new Set(
        profiles.map((p) => p.fingerprint.hardwareUuid.toLowerCase()),
      );
      const validNodeIds = new Set(nodes.map((n) => n.id));
      const validChainIds = new Set(chains.map((c) => c.id));
      const nowIso = new Date().toISOString();
      const imported: Profile[] = [];

      for (const raw of parsed.profiles) {
        const nextId = usedIds.has(raw.id) ? globalThis.crypto.randomUUID() : raw.id;
        usedIds.add(nextId);

        let mixedPort = 24100;
        while (usedMixed.has(mixedPort)) mixedPort++;
        usedMixed.add(mixedPort);

        const collides =
          usedHostnames.has(raw.fingerprint.hostname.toLowerCase()) ||
          usedMacs.has(raw.fingerprint.macAddress.toLowerCase()) ||
          usedMacs.has(raw.fingerprint.gatewayMacAddress.toLowerCase()) ||
          usedMachineIds.has(raw.fingerprint.machineId.toLowerCase()) ||
          usedHardwareUuids.has(raw.fingerprint.hardwareUuid.toLowerCase());
        const nextFp =
          input.regenerateFingerprints || collides
            ? synthesizeMockFingerprint({
                webgl: raw.fingerprint.browserPolicy.webgl,
                canvas: raw.fingerprint.browserPolicy.canvas,
                graphicsBackend: raw.fingerprint.browserPolicy.graphicsBackend,
                screenWidth: raw.fingerprint.display.screenWidth,
                screenHeight: raw.fingerprint.display.screenHeight,
              })
            : structuredClone(raw.fingerprint);
        usedHostnames.add(nextFp.hostname.toLowerCase());
        usedMacs.add(nextFp.macAddress.toLowerCase());
        usedMacs.add(nextFp.gatewayMacAddress.toLowerCase());
        usedMachineIds.add(nextFp.machineId.toLowerCase());
        usedHardwareUuids.add(nextFp.hardwareUuid.toLowerCase());

        const targetExists =
          raw.proxy.targetId !== null &&
          (raw.proxy.mode === 'node'
            ? validNodeIds.has(raw.proxy.targetId)
            : validChainIds.has(raw.proxy.targetId));

        const nextProfile: Profile = {
          ...structuredClone(raw),
          id: nextId,
          partitionEpoch: typeof raw.partitionEpoch === 'number' ? raw.partitionEpoch : 0,
          fingerprint: nextFp,
          geo: clearStaleGeoVerification(raw.geo),
          proxy: {
            ...raw.proxy,
            targetId: targetExists ? raw.proxy.targetId : null,
            domainExitOverrides: Array.isArray(raw.proxy.domainExitOverrides)
              ? structuredClone(raw.proxy.domainExitOverrides)
              : [],
            dedicatedMixedPort: mixedPort,
            dedicatedDnsPort: 34100 + (mixedPort - 24100),
          },
          claudeAccount: {
            email: raw.claudeAccount?.email ?? null,
            plan: raw.claudeAccount?.plan ?? null,
            desktopAuthorized: Boolean(raw.claudeAccount?.desktopAuthorized),
            codeAuthorized: Boolean(raw.claudeAccount?.codeAuthorized),
            autoDispatch: Boolean(raw.claudeAccount?.autoDispatch),
            priority:
              typeof raw.claudeAccount?.priority === 'number' ? raw.claudeAccount.priority : 100,
            fiveHourUsagePercent:
              typeof raw.claudeAccount?.fiveHourUsagePercent === 'number'
                ? raw.claudeAccount.fiveHourUsagePercent
                : 0,
            sevenDayUsagePercent:
              typeof raw.claudeAccount?.sevenDayUsagePercent === 'number'
                ? raw.claudeAccount.sevenDayUsagePercent
                : 0,
            quotaResetAt: raw.claudeAccount?.quotaResetAt ?? null,
            rateLimitedUntil: raw.claudeAccount?.rateLimitedUntil ?? null,
            lastTelemetryAt: raw.claudeAccount?.lastTelemetryAt ?? null,
            telemetrySource: raw.claudeAccount?.telemetrySource ?? 'manual',
            activeSessionCount:
              typeof raw.claudeAccount?.activeSessionCount === 'number'
                ? raw.claudeAccount.activeSessionCount
                : 0,
          },
          authorizedMounts: [],
          remoteVps: null,
          status: 'stopped',
          lastError: null,
          updatedAt: nowIso,
        };
        imported.push(nextProfile);
      }

      profiles = [...profiles, ...imported];
      return structuredClone(imported);
    },

    async updateClaudeAccountMeta(input: UpdateClaudeAccountMetaInput): Promise<Profile> {
      const idx = profiles.findIndex((p) => p.id === input.profileId);
      if (idx === -1) {
        throw new Error(`Profile "${input.profileId}" not found.`);
      }
      const existing = profiles[idx]!;

      let nextEmail = existing.claudeAccount.email;
      if (input.email !== undefined) {
        if (input.email === null) {
          nextEmail = null;
        } else {
          const trimmed = input.email.trim();
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
            throw new Error(`Invalid Claude account email: "${input.email}"`);
          }
          nextEmail = trimmed;
        }
      }

      let nextPlan = existing.claudeAccount.plan;
      if (input.plan !== undefined) {
        if (input.plan === null) {
          nextPlan = null;
        } else {
          const trimmed = input.plan.trim();
          if (trimmed.length > 40) {
            throw new Error('Claude plan label must be 40 characters or fewer.');
          }
          nextPlan = trimmed || null;
        }
      }

      const nextPriority = input.priority ?? existing.claudeAccount.priority;
      if (!Number.isInteger(nextPriority) || nextPriority < 1 || nextPriority > 999) {
        throw new Error('Account dispatch priority must be an integer between 1 and 999.');
      }

      const nextFiveHour = input.fiveHourUsagePercent ?? existing.claudeAccount.fiveHourUsagePercent;
      if (!Number.isFinite(nextFiveHour) || nextFiveHour < 0 || nextFiveHour > 100) {
        throw new Error('5h usage percent must be between 0 and 100.');
      }

      const nextSevenDay = input.sevenDayUsagePercent ?? existing.claudeAccount.sevenDayUsagePercent;
      if (!Number.isFinite(nextSevenDay) || nextSevenDay < 0 || nextSevenDay > 100) {
        throw new Error('7d usage percent must be between 0 and 100.');
      }

      const nextActiveSessions =
        input.activeSessionCount ?? existing.claudeAccount.activeSessionCount;
      if (!Number.isInteger(nextActiveSessions) || nextActiveSessions < 0) {
        throw new Error('Active session count must be a non-negative integer.');
      }

      let nextQuotaResetAt = existing.claudeAccount.quotaResetAt;
      if (input.quotaResetAt !== undefined) {
        if (input.quotaResetAt === null) {
          nextQuotaResetAt = null;
        } else if (Number.isNaN(Date.parse(input.quotaResetAt))) {
          throw new Error('quotaResetAt must be a valid ISO-8601 datetime string.');
        } else {
          nextQuotaResetAt = new Date(input.quotaResetAt).toISOString();
        }
      }

      let nextRateLimitedUntil = existing.claudeAccount.rateLimitedUntil;
      if (input.rateLimitedUntil !== undefined) {
        if (input.rateLimitedUntil === null) {
          nextRateLimitedUntil = null;
        } else if (Number.isNaN(Date.parse(input.rateLimitedUntil))) {
          throw new Error('rateLimitedUntil must be a valid ISO-8601 datetime string.');
        } else {
          nextRateLimitedUntil = new Date(input.rateLimitedUntil).toISOString();
        }
      }

      let nextLastTelemetryAt = existing.claudeAccount.lastTelemetryAt;
      if (input.lastTelemetryAt !== undefined) {
        if (input.lastTelemetryAt === null) {
          nextLastTelemetryAt = null;
        } else if (Number.isNaN(Date.parse(input.lastTelemetryAt))) {
          throw new Error('lastTelemetryAt must be a valid ISO-8601 datetime string.');
        } else {
          nextLastTelemetryAt = new Date(input.lastTelemetryAt).toISOString();
        }
      } else if (
        input.fiveHourUsagePercent !== undefined ||
        input.sevenDayUsagePercent !== undefined ||
        input.quotaResetAt !== undefined ||
        input.rateLimitedUntil !== undefined ||
        input.telemetrySource !== undefined
      ) {
        nextLastTelemetryAt = new Date().toISOString();
      }

      const nextTelemetrySource =
        input.telemetrySource ?? existing.claudeAccount.telemetrySource ?? 'manual';

      const updated: Profile = {
        ...existing,
        claudeAccount: {
          email: nextEmail,
          plan: nextPlan,
          desktopAuthorized: input.desktopAuthorized ?? existing.claudeAccount.desktopAuthorized,
          codeAuthorized: input.codeAuthorized ?? existing.claudeAccount.codeAuthorized,
          autoDispatch: input.autoDispatch ?? existing.claudeAccount.autoDispatch,
          priority: nextPriority,
          fiveHourUsagePercent: Math.round(nextFiveHour * 10) / 10,
          sevenDayUsagePercent: Math.round(nextSevenDay * 10) / 10,
          quotaResetAt: nextQuotaResetAt,
          rateLimitedUntil: nextRateLimitedUntil,
          lastTelemetryAt: nextLastTelemetryAt,
          telemetrySource: nextTelemetrySource,
          activeSessionCount: nextActiveSessions,
        },
        updatedAt: new Date().toISOString(),
      };
      profiles[idx] = updated;
      return structuredClone(updated);
    },

    async dispatchNextClaudeAccount(
      rawInput?: Partial<DispatchAccountInput>,
    ): Promise<AccountDispatchDecision> {
      const strategy = rawInput?.strategy ?? 'balanced';
      const requireVerifiedEgress = rawInput?.requireVerifiedEgress ?? true;
      const maxFiveHourPercent = Math.min(100, Math.max(1, rawInput?.maxFiveHourPercent ?? 90));
      const maxSevenDayPercent = Math.min(100, Math.max(1, rawInput?.maxSevenDayPercent ?? 95));
      const excludeSet = new Set(rawInput?.excludeProfileIds ?? []);
      const nowMs = Date.now();
      const decidedAt = new Date(nowMs).toISOString();

      const skippedProfiles: AccountDispatchDecision['skippedProfiles'] = [];
      const eligible: Array<{
        profile: Profile;
        score: number;
        effectiveFiveHour: number;
      }> = [];

      for (const p of profiles) {
        // 1. Caller exclusion list
        if (excludeSet.has(p.id)) {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason: 'Excluded via excludeProfileIds',
          });
          continue;
        }

        // 2. Hard fail-closed proxy binding invariant
        if (!p.proxy.targetId || p.proxy.targetId.trim() === '') {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason: 'No proxy bound (fail-closed)',
          });
          continue;
        }

        // 3. Explicit POSIX locale lock (en_XX.UTF-8 by default, or zh_CN.UTF-8 when explicitly opted in)
        if (!isAllowedPosixLocaleForMode(p.geo.resolvedLocale, p.geo.localeMode)) {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason:
              p.geo.localeMode === 'zh_CN'
                ? `Guest locale "${p.geo.resolvedLocale}" is not locked to zh_CN.UTF-8`
                : `Guest locale "${p.geo.resolvedLocale}" is not locked to en_XX.UTF-8`,
          });
          continue;
        }

        // 4. Verified egress, IANA timezone, and expected exit country invariant
        const resolvedExitIp = p.geo.resolvedExitIp?.trim() ?? '';
        const resolvedTimezone = p.geo.resolvedTimezone?.trim() ?? '';
        const expectedCountry = p.proxy.expectedCountryCode?.trim().toUpperCase() ?? '';
        const resolvedCountry = p.geo.resolvedCountryCode?.trim().toUpperCase() ?? '';

        if (requireVerifiedEgress) {
          if (
            !resolvedExitIp ||
            !resolvedTimezone ||
            !isValidMockIanaTimezone(resolvedTimezone)
          ) {
            skippedProfiles.push({
              profileId: p.id,
              profileName: p.name,
              reason: 'Unverified egress / IANA timezone (verify proxy egress first)',
            });
            continue;
          }
          if (expectedCountry && resolvedCountry !== expectedCountry) {
            skippedProfiles.push({
              profileId: p.id,
              profileName: p.name,
              reason: 'Exit country mismatch',
            });
            continue;
          }
        } else {
          if (resolvedTimezone && !isValidMockIanaTimezone(resolvedTimezone)) {
            skippedProfiles.push({
              profileId: p.id,
              profileName: p.name,
              reason: 'Invalid IANA timezone on profile',
            });
            continue;
          }
          if (expectedCountry && resolvedCountry && resolvedCountry !== expectedCountry) {
            skippedProfiles.push({
              profileId: p.id,
              profileName: p.name,
              reason: 'Exit country mismatch',
            });
            continue;
          }
        }

        // 5. Auto-dispatch opt-in
        if (!p.claudeAccount.autoDispatch) {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason: 'Auto-dispatch disabled on profile',
          });
          continue;
        }

        // 6. At least one Claude surface authorized
        if (!(p.claudeAccount.desktopAuthorized || p.claudeAccount.codeAuthorized)) {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason: 'Neither Claude Desktop nor Claude Code is authorized',
          });
          continue;
        }

        // 7. Rolling 5h, weekly 7d, and active rate-limit cooldown guardrails
        if (p.claudeAccount.rateLimitedUntil) {
          const cooldownMs = Date.parse(p.claudeAccount.rateLimitedUntil);
          if (Number.isFinite(cooldownMs) && cooldownMs > nowMs) {
            skippedProfiles.push({
              profileId: p.id,
              profileName: p.name,
              reason: `Rate-limited cooldown active until ${p.claudeAccount.rateLimitedUntil}`,
            });
            continue;
          }
        }
        const effectiveFiveHour = getEffectiveMockFiveHourUsagePercent(p, nowMs);
        if (effectiveFiveHour >= maxFiveHourPercent) {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason: `5h rolling quota reached limit (${effectiveFiveHour}% >= ${maxFiveHourPercent}%)`,
          });
          continue;
        }
        if (p.claudeAccount.sevenDayUsagePercent >= maxSevenDayPercent) {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason: `7d weekly quota reached limit (${p.claudeAccount.sevenDayUsagePercent}% >= ${maxSevenDayPercent}%)`,
          });
          continue;
        }

        // 8. Healthy profile status (skip both 'error' and 'stopping')
        if (p.status === 'error' || p.status === 'stopping') {
          skippedProfiles.push({
            profileId: p.id,
            profileName: p.name,
            reason:
              p.status === 'stopping'
                ? 'Profile is currently stopping'
                : 'Profile is currently in error state',
          });
          continue;
        }

        eligible.push({
          profile: p,
          score: computeMockBalancedLoadScore(p, nowMs),
          effectiveFiveHour,
        });
      }

      if (strategy === 'balanced') {
        eligible.sort((a, b) => {
          if (a.score !== b.score) {
            return a.score - b.score;
          }
          return compareAscii(a.profile.id, b.profile.id);
        });
      } else {
        eligible.sort((a, b) => {
          if (a.profile.claudeAccount.priority !== b.profile.claudeAccount.priority) {
            return a.profile.claudeAccount.priority - b.profile.claudeAccount.priority;
          }
          if (a.effectiveFiveHour !== b.effectiveFiveHour) {
            return a.effectiveFiveHour - b.effectiveFiveHour;
          }
          if (
            a.profile.claudeAccount.activeSessionCount !==
            b.profile.claudeAccount.activeSessionCount
          ) {
            return (
              a.profile.claudeAccount.activeSessionCount -
              b.profile.claudeAccount.activeSessionCount
            );
          }
          return compareAscii(a.profile.id, b.profile.id);
        });
      }

      const rankedCandidates: AccountDispatchDecision['rankedCandidates'] = eligible.map(
        ({ profile, score, effectiveFiveHour }) => ({
          profileId: profile.id,
          profileName: profile.name,
          score,
          fiveHourUsagePercent: effectiveFiveHour,
          sevenDayUsagePercent: profile.claudeAccount.sevenDayUsagePercent,
          priority: profile.claudeAccount.priority,
          exitIp: profile.geo.resolvedExitIp,
          timezone: profile.geo.resolvedTimezone,
        }),
      );

      const winner = rankedCandidates[0] ?? null;
      if (!winner) {
        return {
          selectedProfileId: null,
          selectedProfileName: null,
          strategy,
          reason:
            profiles.length === 0
              ? 'No Claude profiles available for dispatch.'
              : `No eligible Claude accounts available (${skippedProfiles.length} of ${profiles.length} profiles skipped by hard-invariant or quota gates).`,
          rankedCandidates: [],
          skippedProfiles,
          decidedAt,
        };
      }

      const winnerSessions = eligible[0]!.profile.claudeAccount.activeSessionCount;
      return {
        selectedProfileId: winner.profileId,
        selectedProfileName: winner.profileName,
        strategy,
        reason:
          strategy === 'priority-order'
            ? `Selected "${winner.profileName}" via priority-order dispatch (priority=${winner.priority}, 5h=${winner.fiveHourUsagePercent}%, sessions=${winnerSessions}).`
            : `Selected "${winner.profileName}" via balanced load scoring (score=${winner.score}, 5h=${winner.fiveHourUsagePercent}%, 7d=${winner.sevenDayUsagePercent}%, sessions=${winnerSessions}, priority=${winner.priority}).`,
        rankedCandidates,
        skippedProfiles,
        decidedAt,
      };
    },

    async getStorageDiagnostics(): Promise<StorageDiagnosticsReport> {
      return buildMockStorageDiagnostics();
    },

    async pruneCaches(rawInput?: Partial<PruneCachesInput>): Promise<PruneCachesResult> {
      const limaDownloadCache = rawInput?.limaDownloadCache ?? true;
      const guestVmCaches = rawInput?.guestVmCaches ?? true;
      const electronHttpCache = rawInput?.electronHttpCache ?? true;
      const mihomoAndScratchCache = rawInput?.mihomoAndScratchCache ?? true;

      let reclaimedAllocatedBytes = 0;
      const steps: PruneCachesResult['steps'] = [];

      if (electronHttpCache) {
        const freed = mockElectronCacheBytes;
        mockElectronCacheBytes = 0;
        reclaimedAllocatedBytes += freed;
        steps.push({
          id: 'electron-cache',
          status: 'pruned',
          reclaimedBytes: freed,
          detail: 'Cleared Electron HTTP & code caches across partitions (Cookies & LocalStorage preserved).',
        });
      } else {
        steps.push({
          id: 'electron-cache',
          status: 'skipped',
          reclaimedBytes: 0,
          detail: 'Skipped Electron HTTP cache.',
        });
      }

      if (mihomoAndScratchCache) {
        const freed = mockMihomoScratchBytes;
        mockMihomoScratchBytes = 0;
        reclaimedAllocatedBytes += freed;
        steps.push({
          id: 'mihomo-cache',
          status: 'pruned',
          reclaimedBytes: freed,
          detail: 'Removed stale Mihomo rule-set cache & stopped scratch bundles.',
        });
      } else {
        steps.push({
          id: 'mihomo-cache',
          status: 'skipped',
          reclaimedBytes: 0,
          detail: 'Skipped Mihomo & scratch cache.',
        });
      }

      if (limaDownloadCache) {
        const freed = mockLimaDownloadCacheBytes;
        mockLimaDownloadCacheBytes = 0;
        reclaimedAllocatedBytes += freed;
        steps.push({
          id: 'lima-cache',
          status: 'pruned',
          reclaimedBytes: freed,
          detail: 'Pruned cached Lima OS download tarballs.',
        });
      } else {
        steps.push({
          id: 'lima-cache',
          status: 'skipped',
          reclaimedBytes: 0,
          detail: 'Skipped Lima download cache.',
        });
      }

      if (guestVmCaches) {
        const freed = mockGuestVmCacheBytes;
        mockGuestVmCacheBytes = 0;
        reclaimedAllocatedBytes += freed;
        steps.push({
          id: 'vm-disk',
          status: 'pruned',
          reclaimedBytes: freed,
          detail: 'Cleared guest apt/npm/pip/journal caches and ran fstrim on sparse disk.',
        });
      } else {
        steps.push({
          id: 'vm-disk',
          status: 'skipped',
          reclaimedBytes: 0,
          detail: 'Skipped guest VM cache cleanup.',
        });
      }

      return {
        prunedAt: new Date().toISOString(),
        reclaimedAllocatedBytes,
        reclaimedLogicalBytes: reclaimedAllocatedBytes,
        steps,
        diagnostics: buildMockStorageDiagnostics(),
      };
    },

    async getTranslationState(): Promise<TranslationStateSnapshot> {
      return buildMockTranslationStateSnapshot();
    },

    async updateTranslationSettings(
      rawInput: UpdateTranslationSettingsInput,
    ): Promise<TranslationStateSnapshot> {
      const input = UpdateTranslationSettingsInputSchema.parse(rawInput);

      const applySecretFlag = (
        current: boolean,
        val: string | null | undefined,
      ): boolean => {
        if (val === undefined) return current;
        if (val === null || val.trim().length === 0) return false;
        return true;
      };

      mockSecretPresence.hasDeepseekApiKey = applySecretFlag(
        mockSecretPresence.hasDeepseekApiKey,
        input.deepseekApiKey,
      );
      mockSecretPresence.hasDeeplApiKey = applySecretFlag(
        mockSecretPresence.hasDeeplApiKey,
        input.deeplApiKey,
      );
      mockSecretPresence.hasAzureApiKey = applySecretFlag(
        mockSecretPresence.hasAzureApiKey,
        input.azureApiKey,
      );
      mockSecretPresence.hasOllamaApiKey = applySecretFlag(
        mockSecretPresence.hasOllamaApiKey,
        input.ollamaApiKey,
      );

      const explicitlyUpdatedChannels = new Set<string>();
      if (input.customChannelApiKeys !== undefined) {
        for (const [channelId, rawKey] of Object.entries(input.customChannelApiKeys)) {
          const cleanId = channelId.trim();
          if (!cleanId) continue;
          explicitlyUpdatedChannels.add(cleanId);
          if (rawKey === null || rawKey.trim().length === 0) {
            mockChannelApiKeys.delete(cleanId);
          } else {
            mockChannelApiKeys.add(cleanId);
          }
        }
      }

      const rawNextChannels =
        input.customChannels !== undefined
          ? input.customChannels
          : mockTranslationSettings.customChannels;
      const nextChannelIdSet = new Set(rawNextChannels.map((ch) => ch.id.trim()));
      if (input.customChannels !== undefined) {
        for (const prevCh of mockTranslationSettings.customChannels) {
          if (
            !nextChannelIdSet.has(prevCh.id) &&
            !explicitlyUpdatedChannels.has(prevCh.id)
          ) {
            mockChannelApiKeys.delete(prevCh.id);
          }
        }
      }

      const hydratedChannels: CustomTranslationChannel[] = rawNextChannels.map((ch) => {
        const cleanId = ch.id.trim();
        return {
          ...ch,
          id: cleanId,
          hasApiKey: mockChannelApiKeys.has(cleanId),
        };
      });

      const nextExternalCorePath =
        input.externalCorePath !== undefined
          ? input.externalCorePath && input.externalCorePath.trim().length > 0
            ? input.externalCorePath.trim()
            : null
          : mockTranslationSettings.externalCorePath;

      if (nextExternalCorePath !== mockTranslationSettings.externalCorePath) {
        mockCoreLoadedAt = new Date().toISOString();
      }

      mockTranslationSettings = TranslationSettingsSchema.parse({
        enabled: input.enabled ?? mockTranslationSettings.enabled,
        inputEnabled: input.inputEnabled ?? mockTranslationSettings.inputEnabled,
        outputEnabled: input.outputEnabled ?? mockTranslationSettings.outputEnabled,
        engine: input.engine ?? mockTranslationSettings.engine,
        autoSendAfterTranslate:
          input.autoSendAfterTranslate ?? mockTranslationSettings.autoSendAfterTranslate,
        isolatedSidePanelOpen:
          input.isolatedSidePanelOpen ?? mockTranslationSettings.isolatedSidePanelOpen,
        allowLocalOllama:
          input.allowLocalOllama ?? mockTranslationSettings.allowLocalOllama,
        deepseekApiHost:
          input.deepseekApiHost ?? mockTranslationSettings.deepseekApiHost,
        deepseekModel: input.deepseekModel ?? mockTranslationSettings.deepseekModel,
        deepseekCustomPrompt:
          input.deepseekCustomPrompt ?? mockTranslationSettings.deepseekCustomPrompt,
        ollamaApiHost: input.ollamaApiHost ?? mockTranslationSettings.ollamaApiHost,
        ollamaModel: input.ollamaModel ?? mockTranslationSettings.ollamaModel,
        deeplApiHost: input.deeplApiHost ?? mockTranslationSettings.deeplApiHost,
        azureRegion: input.azureRegion ?? mockTranslationSettings.azureRegion,
        azureMonthlyCharLimit:
          input.azureMonthlyCharLimit ?? mockTranslationSettings.azureMonthlyCharLimit,
        dailyUsageEnabled:
          input.dailyUsageEnabled ?? mockTranslationSettings.dailyUsageEnabled,
        dailyCharLimit: input.dailyCharLimit ?? mockTranslationSettings.dailyCharLimit,
        dailyTokenLimit:
          input.dailyTokenLimit ?? mockTranslationSettings.dailyTokenLimit,
        glossaryText: input.glossaryText ?? mockTranslationSettings.glossaryText,
        customChannels: hydratedChannels,
        externalCorePath: nextExternalCorePath,
      });

      const nextSnap = buildMockTranslationStateSnapshot();
      notifyMockStateChanged();
      return nextSnap;
    },

    async translateText(rawInput: TranslateTextInput): Promise<TranslateTextResult> {
      const input = TranslateTextInputSchema.parse(rawInput);
      const effectiveEngine = input.engine ?? mockTranslationSettings.engine;
      const directionEnabled =
        mockTranslationSettings.enabled &&
        (input.direction === 'input'
          ? mockTranslationSettings.inputEnabled
          : mockTranslationSettings.outputEnabled);

      if (!directionEnabled || input.text.trim().length === 0) {
        return TranslateTextResultSchema.parse({
          text: input.text,
          originalText: input.text,
          translated: false,
          skipped: true,
          protectedCount: 0,
          engine: 'none',
          direction: input.direction,
          warnings: [],
        });
      }

      const { masked, placeholders } = protectMockTechnicalText(input.text);
      const protectedCount = placeholders.length;
      const proseOnly = masked.replace(/\uE000\d+\uE001/g, '').trim();

      const shouldSkip =
        proseOnly.length === 0 ||
        (input.direction === 'input'
          ? !/[^\x20-\x7E\r\n\t]/.test(proseOnly)
          : !/[A-Za-z]/.test(proseOnly));

      let outputText = input.text;
      if (!shouldSkip) {
        const glossaryEntries = parseMockGlossaryEntries(mockTranslationSettings.glossaryText);
        const translatedMasked = simulateMockMaskedTranslation(
          masked,
          input.direction,
          glossaryEntries,
        );
        outputText = restoreMockTechnicalText(translatedMasked, placeholders);

        if (
          effectiveEngine === 'deepseek' ||
          effectiveEngine === 'ollama' ||
          effectiveEngine.startsWith('custom:') ||
          effectiveEngine.startsWith('channel:')
        ) {
          mockDailyAiChars += input.text.length;
          mockDailyAiTokens += Math.max(1, Math.ceil(input.text.length / 4));
        } else if (effectiveEngine === 'azure') {
          mockMonthlyAzureChars += input.text.length;
        }
      }

      const result = TranslateTextResultSchema.parse({
        text: outputText,
        originalText: input.text,
        translated: !shouldSkip && outputText !== input.text,
        skipped: shouldSkip,
        protectedCount,
        engine: effectiveEngine,
        direction: input.direction,
        warnings: [],
      });

      if (input.recordInStream !== false) {
        const nowIso = new Date().toISOString();
        const block = TranslatedStreamBlockSchema.parse({
          id: `tx:${globalThis.crypto.randomUUID()}`,
          profileId: input.profileId,
          surface: input.surface,
          direction: input.direction,
          originalText: input.text,
          translatedText: result.text,
          engine: result.engine,
          status: result.skipped ? 'skipped' : 'done',
          error: null,
          updatedAt: nowIso,
        });

        const prevStream = mockStreamByProfile.get(input.profileId);
        const nextBlocks = [...(prevStream?.blocks ?? []), block].slice(
          -MAX_MOCK_STREAM_BLOCKS_PER_PROFILE,
        );
        mockStreamByProfile.set(input.profileId, {
          blocks: nextBlocks,
          updatedAt: nowIso,
        });
        notifyMockStateChanged();
      }

      return result;
    },

    async getProfileTranslationStream(
      profileId: string,
    ): Promise<ProfileTranslationStreamSnapshot> {
      if (!MOCK_UUID_REGEX.test(profileId)) {
        throw new Error(`Invalid profile UUID "${profileId}".`);
      }
      const existing = mockStreamByProfile.get(profileId);
      return ProfileTranslationStreamSnapshotSchema.parse({
        profileId,
        blocks: existing ? structuredClone(existing.blocks) : [],
        updatedAt: existing?.updatedAt ?? new Date().toISOString(),
      });
    },

    async clearProfileTranslationStream(
      profileId: string,
      _clearCache?: boolean,
    ): Promise<void> {
      if (!MOCK_UUID_REGEX.test(profileId)) {
        throw new Error(`Invalid profile UUID "${profileId}".`);
      }
      mockStreamByProfile.set(profileId, {
        blocks: [],
        updatedAt: new Date().toISOString(),
      });
      notifyMockStateChanged();
    },

    async controlVncDesktop(
      rawInput: VncTranslatorControlCommand,
    ): Promise<VncTranslatorControlResult> {
      const cmd = VncTranslatorControlCommandSchema.parse(rawInput);
      for (const listener of vncControlListeners) {
        try {
          listener(cmd);
        } catch {
          // Ignore listener error
        }
      }
      return VncTranslatorControlResultSchema.parse({
        ok: true,
        deliveredToPopout: false,
        companionOpened: true,
      });
    },

    async dropFilesToVnc(rawInput: DropVncFilesInput): Promise<DropVncFilesResult> {
      const parsed = DropVncFilesInputSchema.parse(rawInput);
      const profile = profiles.find((p) => p.id === parsed.profileId);
      if (!profile) {
        throw new Error(`Profile "${parsed.profileId}" not found.`);
      }
      const wsHome = profile.fingerprint.guestUsers.workspaceHome;
      const nowIso = new Date().toISOString();
      const prevDropped = mockDroppedGuestFilesByProfile.get(parsed.profileId) ?? [];
      const nextDropped = [...prevDropped];
      for (const f of parsed.files) {
        const cleanName = f.name.split(/[\\/]/).pop() || 'dropped-file.bin';
        const filtered = nextDropped.filter((item) => item.name !== cleanName);
        filtered.push({
          name: cleanName,
          relativePath: cleanName,
          root: 'downloads',
          kind: 'file',
          sizeBytes: f.base64Data ? Math.max(1, Math.floor((f.base64Data.length * 3) / 4)) : 1024,
          modifiedAt: nowIso,
        });
        nextDropped.splice(0, nextDropped.length, ...filtered);
      }
      mockDroppedGuestFilesByProfile.set(parsed.profileId, nextDropped);
      const guestPaths = parsed.files.map((f) => `${wsHome}/Downloads/${f.name}`);
      return DropVncFilesResultSchema.parse({
        ok: true,
        deliveredCount: guestPaths.length,
        guestPaths,
        method: 'xdnd',
      });
    },

    async pasteImageToVnc(rawInput: PasteVncImageInput): Promise<PasteVncImageResult> {
      const parsed = PasteVncImageInputSchema.parse(rawInput);
      return PasteVncImageResultSchema.parse({
        ok: true,
        method: 'xclip-image',
        width: parsed.width ?? 0,
        height: parsed.height ?? 0,
        detail: 'Preview sandbox clipboard PNG staged',
      });
    },

    async handoffAccountSession(
      rawInput: HandoffAccountSessionInput,
    ): Promise<HandoffAccountSessionResult> {
      const parsed = HandoffAccountSessionInputSchema.parse(rawInput);
      const srcIdx = profiles.findIndex((p) => p.id === parsed.sourceProfileId);
      if (srcIdx === -1) {
        throw new Error(`Source profile "${parsed.sourceProfileId}" not found.`);
      }
      const sourceProfile = profiles[srcIdx]!;
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();

      let targetProfile: Profile | undefined;
      if (parsed.targetProfileId) {
        if (parsed.targetProfileId === parsed.sourceProfileId) {
          throw new Error('Target profile must be distinct from source profile.');
        }
        targetProfile = profiles.find((p) => p.id === parsed.targetProfileId);
        if (!targetProfile) {
          throw new Error(`Target profile "${parsed.targetProfileId}" not found.`);
        }
      } else {
        const decision = await this.dispatchNextClaudeAccount({
          strategy: parsed.strategy,
          requireVerifiedEgress: false,
          excludeProfileIds: [parsed.sourceProfileId],
        });
        if (decision.selectedProfileId) {
          targetProfile = profiles.find((p) => p.id === decision.selectedProfileId);
        }
        if (!targetProfile) {
          const fallbackCandidates = profiles
            .filter((p) => {
              if (p.id === parsed.sourceProfileId) return false;
              if (p.status === 'error' || p.status === 'stopping') return false;
              if (parsed.launchTargetSurface !== 'none' && !p.proxy.targetId) return false;
              if (p.claudeAccount.rateLimitedUntil) {
                const cd = Date.parse(p.claudeAccount.rateLimitedUntil);
                if (Number.isFinite(cd) && cd > nowMs) return false;
              }
              return true;
            })
            .sort((a, b) => computeMockBalancedLoadScore(a, nowMs) - computeMockBalancedLoadScore(b, nowMs));
          targetProfile = fallbackCandidates[0];
        }
        if (!targetProfile) {
          throw new Error(
            'No eligible standby Claude account available for clean-room handoff.',
          );
        }
      }

      if (parsed.markSourceRateLimited) {
        const existingCooldownMs = sourceProfile.claudeAccount.rateLimitedUntil
          ? Date.parse(sourceProfile.claudeAccount.rateLimitedUntil)
          : Number.NaN;
        const nextCooldownIso =
          Number.isFinite(existingCooldownMs) && existingCooldownMs > nowMs
            ? sourceProfile.claudeAccount.rateLimitedUntil
            : new Date(nowMs + 2 * 3_600_000).toISOString();
        profiles[srcIdx] = {
          ...sourceProfile,
          claudeAccount: {
            ...sourceProfile.claudeAccount,
            fiveHourUsagePercent: Math.max(sourceProfile.claudeAccount.fiveHourUsagePercent, 95),
            rateLimitedUntil: nextCooldownIso,
            lastTelemetryAt: nowIso,
          },
          updatedAt: nowIso,
        };
      }

      let copiedMountCount = 0;
      const targetIdx = profiles.findIndex((p) => p.id === targetProfile!.id);
      if (parsed.copyAuthorizedMounts && targetIdx !== -1 && sourceProfile.authorizedMounts.length > 0) {
        const currentTarget = profiles[targetIdx]!;
        const mergedMounts = [...currentTarget.authorizedMounts];
        for (const srcMount of sourceProfile.authorizedMounts) {
          const conflict = validateMountPathClientPreview(
            srcMount.hostPath,
            srcMount.guestAlias,
            mergedMounts,
          );
          if (!conflict && mergedMounts.length < 16) {
            mergedMounts.push({
              id: globalThis.crypto.randomUUID(),
              hostPath: srcMount.hostPath,
              guestAlias: srcMount.guestAlias,
              readOnly: srcMount.readOnly,
            });
            copiedMountCount += 1;
          }
        }
        if (copiedMountCount > 0) {
          profiles[targetIdx] = {
            ...currentTarget,
            authorizedMounts: mergedMounts,
            updatedAt: nowIso,
          };
          targetProfile = profiles[targetIdx]!;
        }
      }

      const rawCustomSummary = redactMockHomeForDisplay(parsed.contextSummary.trim());
      const streamBlocks = mockStreamByProfile.get(sourceProfile.id)?.blocks ?? [];
      const autoStreamSummary =
        streamBlocks.length > 0
          ? streamBlocks
              .slice(-3)
              .map(
                (b) =>
                  `- [${b.direction.toUpperCase()} · ${b.surface}] ${redactMockHomeForDisplay(b.originalText).slice(0, 240)}`,
              )
              .join('\n')
          : 'Continue the engineering task cleanly in this isolated workspace.';
      const effectiveSummary = rawCustomSummary || autoStreamSummary;
      const latestTarget = profiles.find((p) => p.id === targetProfile!.id) ?? targetProfile;
      const mountLines =
        latestTarget.authorizedMounts.length > 0
          ? latestTarget.authorizedMounts
              .map((m) => `- /workspace/projects/${m.guestAlias}${m.readOnly ? ' (read-only)' : ''}`)
              .join('\n')
          : '- (No project mounts attached)';

      const stagedPromptText = [
        '# Clean-Room Session Handoff Brief',
        'Zero cookies, session tokens, or device fingerprints were transferred.',
        '',
        '## Authorized Workspace Mounts',
        mountLines,
        '',
        '## Redacted Context Summary',
        effectiveSummary,
      ].join('\n');

      if (parsed.launchTargetSurface === 'isolated-web') {
        await this.openIsolatedWindow({
          profileId: latestTarget.id,
          target: 'claude-web',
        });
      } else if (
        parsed.launchTargetSurface === 'claude-desktop' ||
        parsed.launchTargetSurface === 'claude-code'
      ) {
        const existingRt = runtimes.get(latestTarget.id);
        if (!existingRt || existingRt.status !== 'running') {
          await this.startProfileRuntime(latestTarget.id);
        }
        await this.openWorkbenchSurface(latestTarget.id, parsed.launchTargetSurface);
      }

      notifyMockStateChanged();
      return HandoffAccountSessionResultSchema.parse({
        sourceProfileId: parsed.sourceProfileId,
        targetProfileId: latestTarget.id,
        targetProfileName: latestTarget.name,
        copiedMountCount,
        stagedPromptText,
        launchedSurface: parsed.launchTargetSurface,
        handedOffAt: nowIso,
      });
    },

    async listGuestFiles(
      rawInput: Partial<ListGuestFilesInput> & { profileId: string },
    ): Promise<ListGuestFilesResult> {
      const parsed = ListGuestFilesInputSchema.parse(rawInput);
      const profile = profiles.find((p) => p.id === parsed.profileId);
      if (!profile) {
        throw new Error(`Profile "${parsed.profileId}" not found.`);
      }
      const cleanSubpath = parsed.subpath.replace(/^\/+|\/+$/g, '');
      if (cleanSubpath.split('/').some((seg) => seg === '..')) {
        throw new Error('Path traversal outside guest root is strictly forbidden.');
      }

      const nowIso = new Date().toISOString();
      let entries: GuestFileEntry[] = [];
      if (parsed.root === 'downloads') {
        const dropped = mockDroppedGuestFilesByProfile.get(parsed.profileId) ?? [];
        const defaults: GuestFileEntry[] = cleanSubpath
          ? []
          : [
              {
                name: 'session-report.md',
                relativePath: 'session-report.md',
                root: 'downloads',
                kind: 'file',
                sizeBytes: 2_048,
                modifiedAt: nowIso,
              },
              {
                name: 'artifacts',
                relativePath: 'artifacts',
                root: 'downloads',
                kind: 'dir',
                sizeBytes: 0,
                modifiedAt: nowIso,
              },
            ];
        const byName = new Map<string, GuestFileEntry>();
        for (const item of [...defaults, ...(cleanSubpath ? [] : dropped)]) {
          byName.set(item.name, item);
        }
        entries = Array.from(byName.values());
      } else {
        entries = cleanSubpath
          ? [
              {
                name: 'README.md',
                relativePath: `${cleanSubpath}/README.md`,
                root: 'workspace',
                kind: 'file',
                sizeBytes: 512,
                modifiedAt: nowIso,
              },
            ]
          : profile.authorizedMounts.map((m) => ({
              name: m.guestAlias,
              relativePath: `projects/${m.guestAlias}`,
              root: 'workspace' as const,
              kind: 'dir' as const,
              sizeBytes: 0,
              modifiedAt: nowIso,
            }));
      }

      return ListGuestFilesResultSchema.parse({
        profileId: parsed.profileId,
        root: parsed.root,
        subpath: cleanSubpath,
        entries,
        listedAt: nowIso,
      });
    },

    async pullGuestFile(
      rawInput: Partial<PullGuestFileInput> & { profileId: string; relativePath: string },
    ): Promise<PullGuestFileResult> {
      const parsed = PullGuestFileInputSchema.parse(rawInput);
      const profile = profiles.find((p) => p.id === parsed.profileId);
      if (!profile) {
        throw new Error(`Profile "${parsed.profileId}" not found.`);
      }
      const cleanRel = parsed.relativePath.replace(/^\/+|\/+$/g, '');
      if (!cleanRel || cleanRel.split('/').some((seg) => seg === '..')) {
        throw new Error('Invalid or forbidden guest relative file path.');
      }
      const savedFileName = cleanRel.split('/').pop() || 'guest-export.bin';
      const dropped = (mockDroppedGuestFilesByProfile.get(parsed.profileId) ?? []).find(
        (f) => f.relativePath === cleanRel || f.name === savedFileName,
      );
      return PullGuestFileResultSchema.parse({
        ok: true,
        savedFileName,
        bytesWritten: dropped?.sizeBytes ?? 2_048,
        sha256: randomHex(64),
        revealedInFolder: parsed.revealInFolder,
        pulledAt: new Date().toISOString(),
      });
    },

    async getGuestPackageInfo(
      rawInput?: Partial<GetGuestPackageInfoInput>,
    ): Promise<GuestPackageInfoResult> {
      const parsed = GetGuestPackageInfoInputSchema.parse(rawInput ?? {});
      const proxyRouted = parsed.proxyProfileId
        ? Boolean(profiles.find((p) => p.id === parsed.proxyProfileId)?.proxy.targetId)
        : false;
      return GuestPackageInfoResultSchema.parse({
        vmStatus: mockBaseVmStatus,
        claudeDesktopInstalledVersion: mockClaudeDesktopVersion,
        claudeCodeInstalledVersion: mockClaudeCodeVersion,
        claudeCodeLatestVersion: parsed.checkRemoteLatest
          ? mockClaudeCodeLatestVersion
          : mockClaudeCodeVersion,
        proxyRouted,
        checkedAt: new Date().toISOString(),
      });
    },

    async upgradeGuestPackages(
      rawInput: UpgradeGuestPackagesInput,
    ): Promise<UpgradeGuestPackagesResult> {
      const parsed = UpgradeGuestPackagesInputSchema.parse(rawInput);
      const proxyProfile = profiles.find((p) => p.id === parsed.proxyProfileId);
      if (!proxyProfile) {
        throw new Error(`Proxy routing profile "${parsed.proxyProfileId}" not found.`);
      }
      if (!proxyProfile.proxy.targetId) {
        throw new Error(
          'Fail-Closed Gate: Proxy routing profile must have a bound proxy before upgrading guest packages.',
        );
      }
      const egress = await this.verifyProfileEgress(proxyProfile.id);
      if (!egress.ok) {
        throw new Error(egress.error ?? 'Fail-Closed Gate: Proxy egress verification failed.');
      }
      if (parsed.upgradeClaudeDesktop) {
        mockClaudeDesktopVersion = '0.9.4';
      }
      if (parsed.upgradeClaudeCode) {
        mockClaudeCodeVersion = mockClaudeCodeLatestVersion;
      }
      notifyMockStateChanged();
      return UpgradeGuestPackagesResultSchema.parse({
        ok: true,
        claudeDesktopVersion: mockClaudeDesktopVersion,
        claudeCodeVersion: mockClaudeCodeVersion,
        proxyExitIp: egress.exitIp,
        upgradedAt: new Date().toISOString(),
        detail: `Upgraded guest packages exclusively via proxy exit ${egress.exitIp ?? 'verified'} (Desktop v${mockClaudeDesktopVersion}, Code v${mockClaudeCodeVersion}).`,
      });
    },

    async manageProfileSnapshots(
      rawInput: ManageProfileSnapshotsInput,
    ): Promise<ManageProfileSnapshotsResult> {
      const parsed = ManageProfileSnapshotsInputSchema.parse(rawInput);
      const profIdx = profiles.findIndex((p) => p.id === parsed.profileId);
      if (profIdx === -1) {
        throw new Error(`Profile "${parsed.profileId}" not found.`);
      }
      const currentProfile = profiles[profIdx]!;
      const currentList = mockSnapshotsByProfile.get(parsed.profileId) ?? [];

      if (parsed.action === 'list') {
        return ManageProfileSnapshotsResultSchema.parse({
          profileId: parsed.profileId,
          snapshots: currentList.map((item) => structuredClone(item.entry)),
          activeAction: 'list',
          detail: `${currentList.length} snapshot(s) available for "${currentProfile.name}".`,
        });
      }

      if (parsed.action === 'create') {
        const snapEntry: ProfileSnapshotEntry = {
          snapshotId: `snap_${randomHex(10)}`,
          profileId: parsed.profileId,
          label: parsed.label.trim() || 'Manual Checkpoint',
          sizeBytes: 38_797_312 + currentList.length * 4_194_304,
          createdAt: new Date().toISOString(),
        };
        const nextList = [
          { entry: snapEntry, state: structuredClone(currentProfile) },
          ...currentList,
        ];
        mockSnapshotsByProfile.set(parsed.profileId, nextList);
        notifyMockStateChanged();
        return ManageProfileSnapshotsResultSchema.parse({
          profileId: parsed.profileId,
          snapshots: nextList.map((item) => structuredClone(item.entry)),
          activeAction: 'create',
          detail: `Created checkpoint "${snapEntry.label}" (${snapEntry.snapshotId}).`,
        });
      }

      if (parsed.action === 'restore') {
        if (
          currentProfile.status === 'running' ||
          runtimes.get(parsed.profileId)?.status === 'running' ||
          isolatedWindows.has(parsed.profileId)
        ) {
          throw new Error(
            'Stop the profile runtime and close its isolated window before restoring a snapshot.',
          );
        }
        const found = currentList.find((item) => item.entry.snapshotId === parsed.snapshotId);
        if (!found) {
          throw new Error(`Snapshot "${parsed.snapshotId}" not found.`);
        }
        profiles[profIdx] = {
          ...structuredClone(found.state),
          status: 'stopped',
          updatedAt: new Date().toISOString(),
        };
        notifyMockStateChanged();
        return ManageProfileSnapshotsResultSchema.parse({
          profileId: parsed.profileId,
          snapshots: currentList.map((item) => structuredClone(item.entry)),
          activeAction: 'restore',
          detail: `Restored profile "${currentProfile.name}" from snapshot "${found.entry.label}".`,
        });
      }

      // action === 'delete'
      const nextList = currentList.filter((item) => item.entry.snapshotId !== parsed.snapshotId);
      if (nextList.length === currentList.length) {
        throw new Error(`Snapshot "${parsed.snapshotId}" not found.`);
      }
      mockSnapshotsByProfile.set(parsed.profileId, nextList);
      notifyMockStateChanged();
      return ManageProfileSnapshotsResultSchema.parse({
        profileId: parsed.profileId,
        snapshots: nextList.map((item) => structuredClone(item.entry)),
        activeAction: 'delete',
        detail: `Deleted snapshot "${parsed.snapshotId}".`,
      });
    },

    async provisionRemoteVps(
      rawInput: ProvisionRemoteVpsInput,
    ): Promise<ProvisionRemoteVpsResult> {
      const parsed = ProvisionRemoteVpsInputSchema.parse(rawInput);
      const cleanHost = parsed.host.trim();
      const seedBytes = new TextEncoder().encode(`ssh-ed25519:${cleanHost}:${parsed.sshPort}`);
      const h1 = fnv1a32(seedBytes, 0x811c9dc5).toString(16).padStart(8, '0');
      const h2 = fnv1a32(seedBytes, 0x9e3779b9).toString(16).padStart(8, '0');
      const h3 = fnv1a32(seedBytes, 0x85ebca6b).toString(16).padStart(8, '0');
      const h4 = fnv1a32(seedBytes, 0xc2b2ae35).toString(16).padStart(8, '0');
      const hostKeySha256 = `SHA256:${h1}${h2}${h3}${h4}`;

      if (parsed.action === 'probe-host-key') {
        return ProvisionRemoteVpsResultSchema.parse({
          action: 'probe-host-key',
          host: cleanHost,
          sshPort: parsed.sshPort,
          hostKeyType: 'ssh-ed25519',
          hostKeySha256,
          endpointUrl: null,
          pinnedCertSha256: null,
          credentialToken: null,
          detail: `Probed SSH host key (${hostKeySha256}) from ${cleanHost}:${parsed.sshPort}.`,
        });
      }

      if (parsed.expectedHostKeySha256.trim() !== hostKeySha256) {
        throw new Error(
          `SSH host key mismatch: expected "${parsed.expectedHostKeySha256}", got "${hostKeySha256}".`,
        );
      }

      const pinnedCertSha256 = `${h1}${h2}${h3}${h4}${h4}${h3}${h2}${h1}`;
      const credentialToken = `cdvps_${randomHex(24)}`;
      return ProvisionRemoteVpsResultSchema.parse({
        action: 'provision',
        host: cleanHost,
        sshPort: parsed.sshPort,
        hostKeyType: 'ssh-ed25519',
        hostKeySha256,
        endpointUrl: `wss://${cleanHost}:${parsed.tunnelPort}/claudedeck`,
        pinnedCertSha256,
        credentialToken,
        detail: `Provisioned encrypted WSS tunnel on ${cleanHost}:${parsed.tunnelPort} with pinned TLS certificate.`,
      });
    },

    async exportTranslationHistory(
      rawInput: Partial<ExportTranslationHistoryInput> & { profileId: string },
    ): Promise<ExportTranslationHistoryResult> {
      const parsed = ExportTranslationHistoryInputSchema.parse(rawInput);
      const stream = mockStreamByProfile.get(parsed.profileId);
      const q = parsed.query.trim().toLowerCase();
      const blocks = (stream?.blocks ?? []).filter((b) => {
        if (!q) return true;
        return (
          b.originalText.toLowerCase().includes(q) ||
          b.translatedText.toLowerCase().includes(q) ||
          b.surface.toLowerCase().includes(q) ||
          b.engine.toLowerCase().includes(q)
        );
      });
      const exportedAt = new Date().toISOString();
      const content =
        parsed.format === 'json'
          ? JSON.stringify(
              {
                profileId: parsed.profileId,
                exportedAt,
                matchedCount: blocks.length,
                blocks,
              },
              null,
              2,
            )
          : [
              `# Translation Stream Export (${parsed.profileId})`,
              `Exported at: ${exportedAt} · Matched blocks: ${blocks.length}`,
              '',
              ...blocks.map(
                (b, idx) =>
                  `## #${idx + 1} [${b.direction.toUpperCase()} · ${b.surface} · ${b.engine}]\n**Original:**\n${b.originalText}\n\n**Translated:**\n${b.translatedText}\n`,
              ),
            ].join('\n');

      return ExportTranslationHistoryResultSchema.parse({
        profileId: parsed.profileId,
        matchedCount: blocks.length,
        format: parsed.format,
        content,
        saved: parsed.saveToDisk,
        exportedAt,
      });
    },

    async checkAppUpdates(rawInput?: Partial<CheckAppUpdatesInput>): Promise<AppUpdateStatus> {
      CheckAppUpdatesInputSchema.parse(rawInput ?? {});
      const updateAvailable = mockCurrentAppVersion !== mockLatestAppVersion;
      const assetName = `Claude-VM-${mockLatestAppVersion}-arm64.dmg`;
      return AppUpdateStatusSchema.parse({
        currentVersion: mockCurrentAppVersion,
        latestVersion: mockLatestAppVersion,
        updateAvailable,
        platform: 'darwin',
        arch: 'arm64',
        assetName,
        assetDownloadUrl: `https://github.com/claudedeck/claude-vm/releases/download/v${mockLatestAppVersion}/${assetName}`,
        expectedSha256: MOCK_PINNED_APP_UPDATE_SHA256,
        releaseNotes: [
          '• 实时多账号额度感知与一键纯净切号接力 (Clean-Room Session Handoff)',
          '• 订阅源 Subscription-Userinfo 流量进度条与定时自动刷新',
          '• 实时出口漂移与同 IP 碰撞熔断监控 (Egress Drift Watchdog)',
          '• SHA-256 常量时间供应链校验应用内自动更新',
        ].join('\n'),
        releaseHtmlUrl: `https://github.com/claudedeck/claude-vm/releases/tag/v${mockLatestAppVersion}`,
        canAutoInstall: updateAvailable,
        checkedAt: new Date().toISOString(),
        error: null,
      });
    },

    async installAppUpdate(
      rawInput?: Partial<InstallAppUpdateInput>,
    ): Promise<InstallAppUpdateResult> {
      const parsed = InstallAppUpdateInputSchema.parse(rawInput ?? {});
      if (parsed.expectedVersion && parsed.expectedVersion !== mockLatestAppVersion) {
        throw new Error(
          `Expected update version "${parsed.expectedVersion}" does not match latest release "${mockLatestAppVersion}".`,
        );
      }
      const assetName = `Claude-VM-${mockLatestAppVersion}-arm64.dmg`;
      mockCurrentAppVersion = mockLatestAppVersion;
      notifyMockStateChanged();
      return InstallAppUpdateResultSchema.parse({
        ok: true,
        installedVersion: mockLatestAppVersion,
        assetName,
        sha256: MOCK_PINNED_APP_UPDATE_SHA256,
        bytesDownloaded: 98_566_144,
        installMethod: 'macos-dmg-app-swap',
        relaunchScheduled: parsed.relaunchAfterInstall,
        detail: parsed.relaunchAfterInstall
          ? `SHA-256 verified (${MOCK_PINNED_APP_UPDATE_SHA256.slice(0, 12)}…) and scheduled relaunch into v${mockLatestAppVersion}.`
          : `SHA-256 verified (${MOCK_PINNED_APP_UPDATE_SHA256.slice(0, 12)}…) and installed v${mockLatestAppVersion}; relaunch when ready.`,
        installedAt: new Date().toISOString(),
      });
    },

    async manageEgressWatchdog(
      rawInput?: Partial<ManageEgressWatchdogInput>,
    ): Promise<EgressWatchdogState> {
      const parsed = ManageEgressWatchdogInputSchema.parse(rawInput ?? {});
      const getMonitoredProfileIds = (): string[] =>
        profiles
          .filter(
            (p) =>
              p.status === 'running' ||
              runtimes.get(p.id)?.status === 'running' ||
              isolatedWindows.has(p.id),
          )
          .map((p) => p.id);

      if (parsed.action === 'clear-alerts') {
        mockWatchdogAlerts = [];
        notifyMockStateChanged();
      } else if (parsed.action === 'probe-now') {
        const nowIso = new Date().toISOString();
        mockWatchdogTotalSweeps += 1;
        mockWatchdogLastSweepAt = nowIso;
        const activeIds = getMonitoredProfileIds();
        const ipOwners = new Map<string, Profile>();

        for (const pid of activeIds) {
          const idx = profiles.findIndex((p) => p.id === pid);
          if (idx === -1) continue;
          const prof = profiles[idx]!;
          const prevIp = prof.geo.resolvedExitIp;
          const prevAsn = prof.geo.resolvedAsn;
          const prevCountry = prof.geo.resolvedCountryCode;
          const prevTz = prof.geo.resolvedTimezone;

          const check = await this.verifyProfileEgress(pid);
          const refreshed = profiles[idx]!;

          let severReason: EgressWatchdogAlert['reason'] | null = null;
          let collidingProfileId: string | null = null;
          let detail = '';

          if (!check.ok || !check.exitIp) {
            severReason = 'probe-failed';
            detail = `Live egress probe failed (${check.error ?? 'unreachable proxy'}); runtime severed fail-closed.`;
          } else if (prevCountry && check.countryCode && prevCountry !== check.countryCode) {
            severReason = 'country-or-tz-changed';
            detail = `Exit country drifted from ${prevCountry} to ${check.countryCode}; runtime severed fail-closed.`;
          } else if (prevTz && check.timezone && prevTz !== check.timezone) {
            severReason = 'country-or-tz-changed';
            detail = `Exit timezone drifted from ${prevTz} to ${check.timezone}; runtime severed fail-closed.`;
          } else if (
            prof.proxy.egressLockMode === 'strict-ip' &&
            prevIp &&
            check.exitIp !== prevIp
          ) {
            severReason = 'ip-changed';
            detail = `Strict IP lock triggered: exit IP changed (${prevIp} -> ${check.exitIp}).`;
          } else if (
            prof.proxy.egressLockMode !== 'country-tz' &&
            prevAsn &&
            check.asn &&
            prevAsn !== check.asn
          ) {
            severReason = 'asn-changed';
            detail = `Exit ASN drifted (${prevAsn} -> ${check.asn}); runtime severed fail-closed.`;
          } else if (ipOwners.has(check.exitIp)) {
            const owner = ipOwners.get(check.exitIp)!;
            severReason = 'fleet-ip-collision';
            collidingProfileId = owner.id;
            detail = `Concurrent active exit IP collision (${check.exitIp}) with "${owner.name}"; colliding session severed.`;
          } else {
            ipOwners.set(check.exitIp, refreshed);
          }

          if (severReason) {
            runtimes.delete(pid);
            isolatedWindows.delete(pid);
            profiles[idx] = {
              ...refreshed,
              status: 'error',
              lastError: detail,
              updatedAt: nowIso,
            };
            mockWatchdogTotalSeveredCount += 1;
            mockWatchdogAlerts = [
              {
                id: `wd_${randomHex(8)}`,
                profileId: pid,
                profileName: refreshed.name,
                reason: severReason,
                previousExitIp: prevIp,
                currentExitIp: check.exitIp,
                previousAsn: prevAsn,
                currentAsn: check.asn,
                collidingProfileId,
                severedAt: nowIso,
                detail,
              },
              ...mockWatchdogAlerts,
            ].slice(0, 50);
          }
        }
        notifyMockStateChanged();
      }

      const monitoredProfileIds = getMonitoredProfileIds();
      return EgressWatchdogStateSchema.parse({
        running: monitoredProfileIds.length > 0,
        monitoredProfileIds,
        lastSweepAt: mockWatchdogLastSweepAt,
        totalSweeps: mockWatchdogTotalSweeps,
        totalSeveredCount: mockWatchdogTotalSeveredCount,
        alerts: structuredClone(mockWatchdogAlerts),
      });
    },

    async manageEmbeddedBrowser(
      rawInput: ManageEmbeddedBrowserInput,
    ): Promise<EmbeddedBrowserStateSnapshot> {
      const parsed = ManageEmbeddedBrowserInputSchema.parse(rawInput);
      let profile = profiles.find((p) => p.id === parsed.profileId);
      if (!profile) {
        throw new Error(`Profile "${parsed.profileId}" not found.`);
      }
      const session = getOrCreateMockEmbeddedBrowserSession(profile.id);

      if (parsed.action === 'get-state') {
        return buildMockEmbeddedBrowserSnapshot(profile);
      }

      if (parsed.action === 'set-viewport') {
        const prevVisible = session.viewportVisible;
        session.viewportVisible = parsed.visible;
        session.bounds = { ...parsed.bounds };
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        if (prevVisible !== parsed.visible) {
          emitEmbeddedBrowserState(snap);
        }
        return snap;
      }

      if (parsed.action === 'mark-read') {
        let changed = false;
        for (const tab of session.tabs) {
          if ((!parsed.tabId || tab.tabId === parsed.tabId) && tab.unreadRedirect) {
            tab.unreadRedirect = false;
            changed = true;
          }
        }
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        if (changed) {
          emitEmbeddedBrowserState(snap);
        }
        return snap;
      }

      if (parsed.action === 'activate-tab') {
        const found = session.tabs.find((t) => t.tabId === parsed.tabId);
        if (!found) {
          throw new Error(`Embedded browser tab "${parsed.tabId}" not found.`);
        }
        session.activeTabId = found.tabId;
        found.unreadRedirect = false;
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        return snap;
      }

      if (parsed.action === 'close-tab') {
        const idx = session.tabs.findIndex((t) => t.tabId === parsed.tabId);
        if (idx !== -1) {
          session.tabs.splice(idx, 1);
          if (session.activeTabId === parsed.tabId) {
            const fallback = session.tabs[Math.min(idx, session.tabs.length - 1)] ?? null;
            session.activeTabId = fallback ? fallback.tabId : null;
          }
        }
        if (session.tabs.length === 0) {
          session.viewportVisible = false;
          session.findState = null;
        }
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        return snap;
      }

      if (parsed.action === 'find-in-page') {
        const query = (parsed.findQuery ?? '').trim();
        if (!query) {
          session.findState = {
            active: true,
            query: '',
            activeMatchOrdinal: 0,
            matches: 0,
          };
        } else if (
          parsed.findNext &&
          session.findState &&
          session.findState.query === query &&
          session.findState.matches > 0
        ) {
          const dir = parsed.findForward === false ? -1 : 1;
          const prevOrd = session.findState.activeMatchOrdinal || 1;
          const nextOrd =
            ((prevOrd - 1 + dir + session.findState.matches) % session.findState.matches) + 1;
          session.findState = {
            active: true,
            query,
            activeMatchOrdinal: nextOrd,
            matches: session.findState.matches,
          };
        } else {
          session.findState = {
            active: true,
            query,
            activeMatchOrdinal: 1,
            matches: 3,
          };
        }
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        return snap;
      }

      if (parsed.action === 'stop-find-in-page') {
        session.findState = null;
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        return snap;
      }

      if (parsed.action === 'set-zoom') {
        const targetTabId = parsed.tabId ?? session.activeTabId;
        const tab = targetTabId
          ? session.tabs.find((t) => t.tabId === targetTabId)
          : session.tabs[0];
        if (tab) {
          if (parsed.zoomDelta) {
            tab.zoomFactor = stepMockZoomFactor(tab.zoomFactor ?? 1, parsed.zoomDelta);
          } else if (typeof parsed.zoomFactor === 'number') {
            tab.zoomFactor = Math.max(0.5, Math.min(2.0, parsed.zoomFactor));
          }
        }
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        return snap;
      }

      if (parsed.action === 'reveal-download') {
        return buildMockEmbeddedBrowserSnapshot(profile);
      }

      if (parsed.action === 'push-download-to-vm') {
        const dl = parsed.downloadId
          ? session.downloads.find((d) => d.id === parsed.downloadId)
          : session.downloads.find((d) => d.state === 'completed');
        if (dl) {
          const prevDropped = mockDroppedGuestFilesByProfile.get(profile.id) ?? [];
          const cleanName = dl.fileName.split(/[\\/]/).pop() || 'download.bin';
          const filtered = prevDropped.filter((item) => item.name !== cleanName);
          filtered.push({
            name: cleanName,
            relativePath: cleanName,
            root: 'downloads',
            kind: 'file',
            sizeBytes: Math.max(0, dl.totalBytes || dl.receivedBytes),
            modifiedAt: new Date().toISOString(),
          });
          mockDroppedGuestFilesByProfile.set(profile.id, filtered);
        }
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        return snap;
      }

      if (parsed.action === 'clear-downloads') {
        session.downloads = [];
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        return snap;
      }

      // Enforce Fail-Closed Egress Gate for open-tab and navigate
      if (!profile.proxy.targetId) {
        throw new Error(
          'Fail-Closed Gate: Bind a proxy node or chain before opening an embedded browser tab.',
        );
      }
      const countryGuardOk =
        !profile.proxy.expectedCountryCode ||
        profile.geo.resolvedCountryCode === profile.proxy.expectedCountryCode;
      if (!profile.geo.resolvedTimezone || !profile.geo.lastVerifiedAt || !countryGuardOk) {
        const check = await this.verifyProfileEgress(profile.id);
        if (!check.ok || !check.timezone) {
          throw new Error(check.error ?? 'Fail-Closed Gate: Proxy egress verification failed.');
        }
        profile = profiles.find((p) => p.id === parsed.profileId)!;
      }

      if (parsed.action === 'open-tab') {
        const nowIso = new Date().toISOString();
        const resolvedUrl = normalizeMockBrowserUrl(parsed.url, parsed.target);
        const redirectSource: EmbeddedBrowserRedirectSource = parsed.fromGuestRedirect
          ? parsed.redirectSource === 'manual'
            ? 'xdg-open'
            : parsed.redirectSource
          : parsed.redirectSource;
        const newTab: MockEmbeddedTabInternal = {
          tabId: `tab_${randomHex(8)}`,
          url: resolvedUrl,
          title: deriveMockPageTitle(resolvedUrl),
          isLoading: false,
          canGoBack: false,
          canGoForward: false,
          unreadRedirect: Boolean(parsed.fromGuestRedirect),
          redirectSource,
          loadError: null,
          zoomFactor: 1,
          createdAt: nowIso,
          history: [resolvedUrl],
          historyIndex: 0,
        };
        session.tabs.push(newTab);
        if (parsed.activate || !session.activeTabId) {
          session.activeTabId = newTab.tabId;
        }
        const oauthNavEvent = detectAndRelayMockOAuthCallback(
          profile,
          session,
          newTab,
          resolvedUrl,
        );
        const snap = buildMockEmbeddedBrowserSnapshot(profile);
        emitEmbeddedBrowserState(snap);
        if (oauthNavEvent) {
          emitWorkbenchNavigation(oauthNavEvent);
        } else if (parsed.fromGuestRedirect) {
          emitWorkbenchNavigation({
            profileId: profile.id,
            targetView: 'browser',
            reason: 'guest-open-url',
            url: resolvedUrl,
            tabId: newTab.tabId,
            source: redirectSource,
            message: `Intercepted Guest link (${resolvedUrl})`,
            timestamp: nowIso,
          });
        }
        return snap;
      }

      // action === 'navigate'
      const targetTabId = parsed.tabId ?? session.activeTabId;
      const tab = targetTabId
        ? session.tabs.find((t) => t.tabId === targetTabId)
        : session.tabs[0];
      if (!tab) {
        throw new Error('No active embedded browser tab available to navigate.');
      }

      let oauthNavEvent: WorkbenchNavigationEvent | null = null;
      if (parsed.navAction === 'goto') {
        const nextUrl = normalizeMockBrowserUrl(parsed.url);
        tab.history = tab.history.slice(0, tab.historyIndex + 1);
        tab.history.push(nextUrl);
        tab.historyIndex = tab.history.length - 1;
        tab.url = nextUrl;
        tab.title = deriveMockPageTitle(nextUrl);
        tab.isLoading = false;
        tab.loadError = null;
        oauthNavEvent = detectAndRelayMockOAuthCallback(profile, session, tab, nextUrl);
      } else if (parsed.navAction === 'back' && tab.historyIndex > 0) {
        tab.historyIndex -= 1;
        tab.url = tab.history[tab.historyIndex]!;
        tab.title = deriveMockPageTitle(tab.url);
        tab.isLoading = false;
        tab.loadError = null;
      } else if (parsed.navAction === 'forward' && tab.historyIndex < tab.history.length - 1) {
        tab.historyIndex += 1;
        tab.url = tab.history[tab.historyIndex]!;
        tab.title = deriveMockPageTitle(tab.url);
        tab.isLoading = false;
        tab.loadError = null;
      } else if (parsed.navAction === 'reload') {
        tab.isLoading = false;
        tab.loadError = null;
      } else if (parsed.navAction === 'stop') {
        tab.isLoading = false;
      }

      const snap = buildMockEmbeddedBrowserSnapshot(profile);
      emitEmbeddedBrowserState(snap);
      if (oauthNavEvent) {
        emitWorkbenchNavigation(oauthNavEvent);
      }
      return snap;
    },

    async manageGuestTerminal(
      rawInput: ManageGuestTerminalInput,
    ): Promise<GuestTerminalSessionSnapshot> {
      const parsed = ManageGuestTerminalInputSchema.parse(rawInput);
      const profile = profiles.find((p) => p.id === parsed.profileId);
      if (!profile) {
        throw new Error(`Profile "${parsed.profileId}" not found.`);
      }
      const workspaceUser = profile.fingerprint.guestUsers.workspaceUser;
      const hostname = profile.fingerprint.hostname;
      let termSession = mockGuestTerminals.get(profile.id);
      if (!termSession) {
        termSession = {
          sessionId: null,
          running: false,
          cols: 100,
          rows: 28,
          bufferedOutput: '',
          lineBuffer: '',
        };
        mockGuestTerminals.set(profile.id, termSession);
      }

      const toSnapshot = (): GuestTerminalSessionSnapshot =>
        GuestTerminalSessionSnapshotSchema.parse({
          profileId: profile.id,
          sessionId: termSession.sessionId,
          running: termSession.running,
          cols: termSession.cols,
          rows: termSession.rows,
          workspaceUser,
          bufferedOutput: termSession.bufferedOutput,
        });

      if (parsed.action === 'status') {
        return toSnapshot();
      }

      if (parsed.action === 'close') {
        const prevSessionId = termSession.sessionId;
        termSession.running = false;
        termSession.sessionId = null;
        termSession.lineBuffer = '';
        if (prevSessionId) {
          emitGuestTerminalEvent({
            profileId: profile.id,
            sessionId: prevSessionId,
            kind: 'exit',
            exitCode: 0,
          });
        }
        return toSnapshot();
      }

      if (profile.status !== 'running' && !runtimes.has(profile.id)) {
        throw new Error(
          `Profile "${profile.name}" is not running. Start the isolated runtime before opening Guest terminal.`,
        );
      }

      if (parsed.action === 'open') {
        termSession.cols = parsed.cols;
        termSession.rows = parsed.rows;
        if (!termSession.running || !termSession.sessionId) {
          termSession.sessionId = `pty_${randomHex(8)}`;
          termSession.running = true;
          const tz = profile.geo.resolvedTimezone ?? 'UTC';
          const welcome = [
            `[Claude-VM Clean-Room PTY] Isolated netns · TZ=${tz} · Proxy=127.0.0.1:${profile.proxy.dedicatedMixedPort}`,
            `${workspaceUser}@${hostname}:/workspace/projects$ `,
          ].join('\r\n');
          termSession.bufferedOutput = welcome;
        }
        return toSnapshot();
      }

      if (parsed.action === 'resize') {
        termSession.cols = parsed.cols;
        termSession.rows = parsed.rows;
        return toSnapshot();
      }

      // action === 'write'
      if (!termSession.running || !termSession.sessionId) {
        throw new Error('No active Guest PTY session. Open a terminal session first.');
      }
      const activeSessionId = termSession.sessionId;
      let outputChunk = '';
      for (const ch of parsed.data) {
        if (ch === '\r' || ch === '\n') {
          const cmd = termSession.lineBuffer.trim();
          termSession.lineBuffer = '';
          if (cmd === 'claude' || cmd.startsWith('claude ')) {
            outputChunk += [
              '\r\n╭─── Claude Code Clean-Room CLI ───╮',
              `│ User: ${workspaceUser}@${hostname} · Proxy :${profile.proxy.dedicatedMixedPort} │`,
              '╰──────────────────────────────────╯',
              `> `,
            ].join('\r\n');
          } else if (cmd === 'clear') {
            termSession.bufferedOutput = '';
            outputChunk += `\x1bc${workspaceUser}@${hostname}:/workspace/projects$ `;
          } else if (cmd.length > 0) {
            outputChunk += `\r\n[clean-room] executed: ${cmd}\r\n${workspaceUser}@${hostname}:/workspace/projects$ `;
          } else {
            outputChunk += `\r\n${workspaceUser}@${hostname}:/workspace/projects$ `;
          }
        } else if (ch === '\u007f' || ch === '\b') {
          if (termSession.lineBuffer.length > 0) {
            termSession.lineBuffer = termSession.lineBuffer.slice(0, -1);
            outputChunk += '\b \b';
          }
        } else {
          termSession.lineBuffer += ch;
          outputChunk += ch;
        }
      }

      if (outputChunk) {
        termSession.bufferedOutput = (termSession.bufferedOutput + outputChunk).slice(-32768);
        emitGuestTerminalEvent({
          profileId: profile.id,
          sessionId: activeSessionId,
          kind: 'data',
          data: outputChunk,
        });
      }
      return toSnapshot();
    },

    onEmbeddedBrowserState(
      listener: (state: EmbeddedBrowserStateSnapshot) => void,
    ): () => void {
      if (typeof listener !== 'function') {
        return () => undefined;
      }
      embeddedBrowserListeners.add(listener);
      return () => {
        embeddedBrowserListeners.delete(listener);
      };
    },

    onWorkbenchNavigate(
      listener: (event: WorkbenchNavigationEvent) => void,
    ): () => void {
      if (typeof listener !== 'function') {
        return () => undefined;
      }
      workbenchNavigateListeners.add(listener);
      return () => {
        workbenchNavigateListeners.delete(listener);
      };
    },

    onGuestTerminalEvent(
      listener: (event: GuestTerminalOutputEvent) => void,
    ): () => void {
      if (typeof listener !== 'function') {
        return () => undefined;
      }
      guestTerminalListeners.add(listener);
      return () => {
        guestTerminalListeners.delete(listener);
      };
    },

    onVncControlCommand(
      listener: (command: VncTranslatorControlCommand) => void,
    ): () => void {
      if (typeof listener !== 'function') {
        return () => undefined;
      }
      vncControlListeners.add(listener);
      return () => {
        vncControlListeners.delete(listener);
      };
    },

    onStateChanged(listener: () => void): () => void {
      if (typeof listener !== 'function') {
        return () => undefined;
      }
      stateListeners.add(listener);
      return () => {
        stateListeners.delete(listener);
      };
    },
  };
}

let singletonMockBridge: ClaudeDeckBridgeApi | null = null;

export function resetMockBridgeForTesting(): void {
  singletonMockBridge = null;
}

interface ViteImportMeta {
  env?: { DEV?: boolean; MODE?: string };
}

export function isMockFallbackAllowed(envOverride?: { DEV?: boolean; MODE?: string }): boolean {
  const env = envOverride ?? (import.meta as unknown as ViteImportMeta).env;
  return Boolean(env?.DEV || env?.MODE === 'test');
}

export function isMockBridgeActive(): boolean {
  return (typeof window === 'undefined' || !window.claudedeck) && isMockFallbackAllowed();
}

export function getBridgeApi(envOverride?: { DEV?: boolean; MODE?: string }): ClaudeDeckBridgeApi {
  if (typeof window !== 'undefined' && window.claudedeck) {
    return window.claudedeck;
  }
  if (!isMockFallbackAllowed(envOverride)) {
    throw new Error(
      'Claude-VM Preload initialization error: window.claudedeck is unavailable in production mode.',
    );
  }
  if (!singletonMockBridge) {
    singletonMockBridge = createInMemoryMockBridge();
  }
  return singletonMockBridge;
}
