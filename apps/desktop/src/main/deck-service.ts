import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod/v3';
import {
  buildChromiumFingerprintArgs,
  cloneFingerprintIdentity,
  generateDisplayIdentity,
  generateFingerprint,
  rotateFingerprintIdentity,
} from '@claudedeck/fingerprint';
import {
  MihomoSidecarManager,
  allocateDedicatedPorts,
  assertAllowedMihomoDownloadUrl,
  createManualProxyNode,
  discoverLocalProxyClients as discoverLocalProxyClientsCore,
  getMihomoInstallInfo as getMihomoInstallInfoCore,
  installMihomoBinary as installMihomoBinaryCore,
  parseProxyContent,
  parseSubscriptionUserinfoHeader,
  probeNodeTcpLatency,
  readDiscoveredProxyClientContent,
  reconcileRefreshedSourceNodes,
  redactHomeDirForDisplay,
  resolvePinnedMihomoReleaseSpec,
  selectSafeSameTzStandbyNodes,
  validateProxyChainCompatibility,
  verifyExitThroughProxy,
  type ProfileProxyAssignment,
} from '@claudedeck/proxy-core';
import {
  ProfileRuntimeManager,
  assertAllowedLimaDownloadUrl,
  detectHostRuntimeCapabilities,
  getLimaInstallInfo as getLimaInstallInfoCore,
  installLimaBinary as installLimaBinaryCore,
  resolvePinnedLimaReleaseSpec,
  selectNextClaudeAccount,
  type BaseVmInspectionResult,
  type DeliverGuestClaudeProtocolResult,
  type GetGuestPackageInfoOptions,
  type GuestClaudeAuthTelemetry,
  type GuestLoopbackOAuthRelayInput,
  type GuestLoopbackOAuthRelayResult,
  type GuestOpenUrlEvent,
  type GuestPackageInfoResult as DriverGuestPackageInfoResult,
  type ListGuestFilesInput as DriverListGuestFilesInput,
  type ListGuestFilesResult as DriverListGuestFilesResult,
  type ManageProfileSnapshotsInput as DriverManageProfileSnapshotsInput,
  type ManageProfileSnapshotsResult as DriverManageProfileSnapshotsResult,
  type OpenGuestTerminalPtyOptions,
  type PollGuestClaudeStreamEventsResult,
  type PollGuestOpenUrlEventsResult,
  type PullGuestFileToHostInput,
  type PullGuestFileToHostResult,
  type PushHostFileToGuestInput,
  type PushHostFileToGuestResult,
  type RemoteTunnelResilienceOptions,
  type StartRuntimeOptions,
  type StopAllRuntimeOptions,
  type UpgradeGuestPackagesOptions,
  type UpgradeGuestPackagesResult as DriverUpgradeGuestPackagesResult,
} from '@claudedeck/runtime-driver';
import { JailedProjectBridge } from '@claudedeck/tunnel';
import {
  AddManualProxyInputSchema,
  AppUpdateStatusSchema,
  CheckAppUpdatesInputSchema,
  CreateProfileInputSchema,
  DispatchAccountInputSchema,
  DomainExitOverrideSchema,
  DropVncFilesInputSchema,
  EgressWatchdogStateSchema,
  ExportProfilesBackupInputSchema,
  ExportTranslationHistoryInputSchema,
  ExportTranslationHistoryResultSchema,
  GetGuestPackageInfoInputSchema,
  GuestPackageInfoResultSchema,
  GuestTerminalOutputEventSchema,
  GuestTerminalSessionSnapshotSchema,
  HandoffAccountSessionInputSchema,
  HandoffAccountSessionResultSchema,
  ImportProfilesBackupInputSchema,
  ImportProxyContentInputSchema,
  InstallAppUpdateInputSchema,
  InstallAppUpdateResultSchema,
  InstallLimaInputSchema,
  InstallMihomoInputSchema,
  JailedMountDirEntrySchema,
  JailedMountFilePreviewSchema,
  ListGuestFilesInputSchema,
  ListGuestFilesResultSchema,
  ListJailedMountDirInputSchema,
  ManageEgressWatchdogInputSchema,
  ManageEmbeddedBrowserInputSchema,
  ManageGuestTerminalInputSchema,
  ManageProfileSnapshotsInputSchema,
  ManageProfileSnapshotsResultSchema,
  OpenHostTerminalResultSchema,
  OpenIsolatedWindowInputSchema,
  PasteVncImageInputSchema,
  PasteVncImageResultSchema,
  PrepareBaseVmInputSchema,
  ProfileSchema,
  ProvisionRemoteVpsInputSchema,
  ProvisionRemoteVpsResultSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  PruneCachesInputSchema,
  PruneCachesResultSchema,
  PullGuestFileInputSchema,
  PullGuestFileResultSchema,
  ReadJailedMountFileInputSchema,
  RefreshProxySourceInputSchema,
  RemoteVpsConfigSchema,
  ResetIdentityModeSchema,
  RuntimeSettingsSchema,
  SaveProxyChainInputSchema,
  StorageDiagnosticsReportSchema,
  UpdateClaudeAccountMetaInputSchema,
  UpdateProfileInputSchema,
  UpdateProxySourceInputSchema,
  UpgradeGuestPackagesInputSchema,
  UpgradeGuestPackagesResultSchema,
  VerifyAllProfilesEgressInputSchema,
  VncTranslatorControlCommandSchema,
  WorkbenchNavigationEventSchema,
  WorkbenchSurfaceSchema,
  assertZeroHostEnvLeak,
  buildAutoProxyDedupKey,
  buildIsolatedGuestEnv,
  computeProfileSubnetSlot,
  getDefaultLocaleForMode,
  isAllowedBrowserLangForMode,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  toGuestMountPath,
  validateAuthorizedMount,
  type AccountDispatchDecision,
  type AccountTelemetrySource,
  type AddManualProxyInput,
  type AlignedGeoLocale,
  type AppUpdateStatus,
  type AuthorizedMount,
  type BatchProfileEgressEntry,
  type CheckAppUpdatesInput,
  type ClaudeDeckBridgeApi,
  type CreateProfileInput,
  type DispatchAccountInput,
  type DomainExitOverride,
  type DropVncFilesInput,
  type DropVncFilesResult,
  type EgressCheckResult,
  type EgressWatchdogAlert,
  type EgressWatchdogState,
  type EmbeddedBrowserRedirectSource,
  type EmbeddedBrowserStateSnapshot,
  type ExportProfilesBackupInput,
  type ExportTranslationHistoryInput,
  type ExportTranslationHistoryResult,
  type FingerprintIdentity,
  type FleetAuditReport,
  type GetGuestPackageInfoInput,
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
  type IsolatedWindowInfo,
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
  type RemoteVpsConfig,
  type ResetIdentityMode,
  type RuntimeInstanceInfo,
  type RuntimeMode,
  type RuntimeSettings,
  type SaveProxyChainInput,
  type StorageCategoryEntry,
  type StorageDiagnosticsReport,
  type TranslateTextInput,
  type TranslateTextResult,
  type TranslationStateSnapshot,
  type TranslationSurface,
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
} from '@claudedeck/shared';
import { AppUpdaterService, type AppUpdaterServiceOptions } from './app-updater.js';
import {
  EgressDriftWatchdog,
  type EgressDriftWatchdogOptions,
  type ProbeProfileEgressOptions,
} from './egress-watchdog.js';
import type { EmbeddedBrowserManager } from './embedded-browser-manager.js';
import { runFleetIsolationAudit as runFleetIsolationAuditCore } from './fleet-audit.js';
import {
  resolveProfilePartitionDirName,
  type IsolatedWindowManager,
} from './isolated-window-manager.js';
import {
  decryptProfilesBackupPayloadAsync,
  exportEncryptedProfilesBackupAsync,
  prepareImportedProfiles,
  type BackupProxyNodeDescriptor,
} from './profile-backup.js';
import {
  SENSITIVE_OUTBOUND_KEYS,
  deepMergeOutboundRecords,
  extractAndStripNodeSecrets,
  isPlainRecord,
  rehydrateProxyNode,
} from './proxy-secrets.js';
import { SecretVault, type SafeStorageAdapter } from './secret-vault.js';
import { DeckStateStore } from './state-store.js';
import { guestDiagnostics } from '../guest-diagnostics.js';
import { inspectGuestPolicy } from './guest-policy.js';
import {
  isForbiddenSubscriptionIp,
  isPrivateOrLoopbackHost,
} from './subscription-fetcher.js';
import { TranslationService, type TranslationServiceOptions } from './translation-service.js';
import { RemoteVpsProvisioner } from './vps-provisioner.js';

export {
  SENSITIVE_OUTBOUND_KEYS,
  extractAndStripNodeSecrets,
  isForbiddenSubscriptionIp,
  isPrivateOrLoopbackHost,
};

const __deckServiceDir = path.dirname(fileURLToPath(import.meta.url));
const JAILED_PREVIEW_BINARY_SNIFF_BYTES = 4 * 1024;
const JAILED_PREVIEW_MAX_UTF8_BYTES = 128 * 1024;
const EGRESS_FRESHNESS_MAX_AGE_MS = 5 * 60 * 1000;
const BATCH_EGRESS_MAX_CONCURRENCY = 3;
const MAX_HISTORICAL_PROXY_ENTRIES = 2048;
const SUBSCRIPTION_AUTO_REFRESH_CHECK_MS = 60_000;
const GUEST_TELEMETRY_POLL_INTERVAL_MS = 400;
const GUEST_STREAM_POLL_MIN_INTERVAL_MS = 1_500;
const GUEST_AUTH_TELEMETRY_INTERVAL_MS = 30_000;
const GUEST_OPEN_URL_STALE_GRACE_MS = 5_000;
const MAX_SEEN_GUEST_OPEN_URL_IDS_PER_PROFILE = 128;
const POST_OAUTH_TELEMETRY_PROBE_DELAY_MS = 1_500;
const MAX_SUBSCRIPTION_RESPONSE_BYTES = 8 * 1024 * 1024;
const SUBSCRIPTION_RESPONSE_TIMEOUT_MS = 15_000;

const WINDOWS_RESERVED_FILENAMES = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

function resolveFallbackDesktopVersion(): string {
  try {
    const pkgPath = path.resolve(__deckServiceDir, '..', '..', 'package.json');
    const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: unknown };
    if (typeof raw.version === 'string' && raw.version.trim().length > 0) {
      return raw.version.trim();
    }
  } catch {
    // Fall back to static semver when package.json cannot be read
  }
  return '0.2.3';
}

function sanitizeHostDownloadBasename(rawRelativePath: string): string {
  const normalized = rawRelativePath.replace(/\\/g, '/').trim();
  const base = path.posix.basename(normalized);
  let strippedControls = '';
  for (let i = 0; i < base.length; i += 1) {
    const code = base.charCodeAt(i);
    strippedControls += code <= 0x1f || code === 0x7f ? '_' : base[i]!;
  }
  let cleaned = strippedControls
    .replace(/[<>:"/\\|?*]+/g, '_')
    .replace(/^\.+/, '')
    .replace(/[. ]+$/, '')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    cleaned = 'downloaded-file';
  }
  const parsed = path.posix.parse(cleaned);
  if (WINDOWS_RESERVED_FILENAMES.test(parsed.name)) {
    cleaned = `_${cleaned}`;
  }
  return cleaned.length > 180 ? cleaned.slice(-180) : cleaned;
}

function allocateNonCollidingDownloadPath(dirPath: string, safeBaseName: string): string {
  const initial = path.join(dirPath, safeBaseName);
  if (!fs.existsSync(initial)) {
    return initial;
  }
  const parsed = path.parse(safeBaseName);
  for (let idx = 1; idx <= 9999; idx += 1) {
    const candidate = path.join(dirPath, `${parsed.name} (${idx})${parsed.ext}`);
    if (!fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return path.join(dirPath, `${parsed.name} (${Date.now()})${parsed.ext}`);
}

async function defaultFetchSubscriptionWithHeaders(
  urlString: string,
  redirectsLeft = 3,
  deadlineMs = Date.now() + SUBSCRIPTION_RESPONSE_TIMEOUT_MS,
): Promise<{ body: string; subscriptionUserinfoHeader: string | null }> {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error('Invalid subscription URL.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Subscription URLs must strictly use https:// transport.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Subscription URLs with embedded credentials are not allowed.');
  }
  const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateOrLoopbackHost(rawHostname)) {
    throw new Error(`Refusing subscription fetch to private or loopback host "${parsed.hostname}".`);
  }
  const remainingBeforeDns = deadlineMs - Date.now();
  if (remainingBeforeDns <= 0) {
    throw new Error('Subscription HTTPS fetch timed out.');
  }

  let dnsTimer: NodeJS.Timeout | null = null;
  let resolvedRecords: dns.LookupAddress[];
  try {
    resolvedRecords = await Promise.race([
      dns.promises.lookup(rawHostname, { all: true, verbatim: true }),
      new Promise<never>((_resolve, reject) => {
        dnsTimer = setTimeout(() => {
          reject(new Error('Subscription HTTPS fetch timed out.'));
        }, remainingBeforeDns);
      }),
    ]);
  } finally {
    if (dnsTimer !== null) {
      clearTimeout(dnsTimer);
    }
  }
  if (resolvedRecords.length === 0) {
    throw new Error(`Unable to resolve subscription host "${rawHostname}".`);
  }
  for (const rec of resolvedRecords) {
    if (isForbiddenSubscriptionIp(rec.address)) {
      throw new Error(
        `Refusing subscription fetch to "${rawHostname}": resolved to forbidden private or local IP "${rec.address}".`,
      );
    }
  }

  const pinnedLookup: net.LookupFunction = (_hostname, opts, cb) => {
    const wantAll =
      typeof opts === 'object' && opts !== null && Boolean((opts as { all?: boolean }).all);
    if (wantAll) {
      (cb as unknown as (err: NodeJS.ErrnoException | null, addresses: dns.LookupAddress[]) => void)(
        null,
        resolvedRecords,
      );
      return;
    }
    const chosen = resolvedRecords[0]!;
    cb(null, chosen.address, chosen.family);
  };

  return new Promise<{ body: string; subscriptionUserinfoHeader: string | null }>(
    (resolve, reject) => {
      let settled = false;
      let redirected = false;
      let deadlineTimer: NodeJS.Timeout | null = null;
      const clearDeadline = (): void => {
        if (deadlineTimer !== null) {
          clearTimeout(deadlineTimer);
          deadlineTimer = null;
        }
      };
      const resolveOnce = (val: { body: string; subscriptionUserinfoHeader: string | null }): void => {
        if (settled) return;
        settled = true;
        clearDeadline();
        resolve(val);
      };
      const rejectOnce = (err: unknown): void => {
        if (settled) return;
        settled = true;
        clearDeadline();
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        rejectOnce(new Error('Subscription HTTPS fetch timed out.'));
        return;
      }

      const req = https.get(
        parsed,
        {
          agent: false,
          timeout: remainingMs,
          lookup: pinnedLookup,
          headers: {
            'User-Agent': 'clash-verge/v1.7.7',
            Accept: 'text/plain, application/yaml, */*',
          },
        },
        (res) => {
          if (settled) {
            res.resume();
            return;
          }
          const status = res.statusCode ?? 0;
          if (status >= 300 && status < 400 && res.headers.location) {
            res.resume();
            if (redirectsLeft <= 0) {
              rejectOnce(new Error('Subscription URL exceeded maximum redirect depth.'));
              req.destroy();
              return;
            }
            const rawLoc = Array.isArray(res.headers.location)
              ? (res.headers.location[0] ?? '')
              : res.headers.location;
            let nextUrl: string;
            try {
              nextUrl = new URL(rawLoc, parsed).toString();
            } catch {
              rejectOnce(new Error(`Invalid redirect Location header "${rawLoc}".`));
              req.destroy();
              return;
            }
            redirected = true;
            clearDeadline();
            req.destroy();
            defaultFetchSubscriptionWithHeaders(nextUrl, redirectsLeft - 1, deadlineMs).then(
              resolveOnce,
              rejectOnce,
            );
            return;
          }
          if (status < 200 || status >= 300) {
            res.resume();
            rejectOnce(new Error(`Subscription fetch failed with HTTP ${status}.`));
            return;
          }
          const rawContentLength = res.headers['content-length'];
          const contentLengthHeader = Array.isArray(rawContentLength)
            ? rawContentLength[0]
            : rawContentLength;
          if (contentLengthHeader !== undefined) {
            const declaredBytes = Number.parseInt(contentLengthHeader, 10);
            if (Number.isFinite(declaredBytes) && declaredBytes > MAX_SUBSCRIPTION_RESPONSE_BYTES) {
              const err = new Error('Subscription payload exceeds 8 MiB safety limit.');
              res.resume();
              req.destroy(err);
              rejectOnce(err);
              return;
            }
          }

          let userinfoHeader: string | null = null;
          for (const [hKey, hVal] of Object.entries(res.headers)) {
            if (hKey.toLowerCase() === 'subscription-userinfo') {
              const joined = Array.isArray(hVal) ? hVal.join('; ') : hVal;
              if (typeof joined === 'string' && joined.trim().length > 0) {
                userinfoHeader = joined.trim();
              }
              break;
            }
          }

          const chunks: Buffer[] = [];
          let totalBytes = 0;
          res.on('data', (chunk: Buffer) => {
            if (settled) return;
            totalBytes += chunk.length;
            if (totalBytes > MAX_SUBSCRIPTION_RESPONSE_BYTES) {
              const err = new Error('Subscription payload exceeds 8 MiB safety limit.');
              req.destroy(err);
              rejectOnce(err);
              return;
            }
            chunks.push(chunk);
          });
          res.on('aborted', () => {
            rejectOnce(new Error('Subscription HTTPS response was aborted before completion.'));
          });
          res.on('end', () => {
            if (!res.complete) {
              rejectOnce(
                new Error('Subscription HTTPS response ended prematurely before completion.'),
              );
              return;
            }
            resolveOnce({
              body: Buffer.concat(chunks).toString('utf8'),
              subscriptionUserinfoHeader: userinfoHeader,
            });
          });
          res.on('error', rejectOnce);
        },
      );

      deadlineTimer = setTimeout(() => {
        const err = new Error('Subscription HTTPS fetch timed out.');
        req.destroy(err);
        rejectOnce(err);
      }, remainingMs);

      req.on('timeout', () => {
        if (redirected) return;
        const err = new Error('Subscription HTTPS fetch timed out.');
        req.destroy(err);
        rejectOnce(err);
      });
      req.on('error', (err) => {
        if (redirected) return;
        rejectOnce(err);
      });
    },
  );
}

const MIHOMO_BINARY_REQUIRED_PROTOCOLS = new Set<string>([
  'vless',
  'vmess',
  'trojan',
  'ss',
  'hysteria2',
  'tuic',
  'anytls',
  'ssh',
]);

const CHROMIUM_CACHE_DIR_NAMES = [
  'Cache',
  'Code Cache',
  'GPUCache',
  'DawnGraphiteCache',
  'DawnWebGPUCache',
] as const;

const IGNORABLE_PRUNE_RM_CODES = new Set(['ENOENT', 'EBUSY', 'EPERM', 'EACCES']);

const ClientIdSchema = z.string().min(1).max(128);
const BoundedEntityIdSchema = z.string().trim().min(1).max(128);
const OptionalCloneNameSchema = z.string().max(120).optional();
const NodeIdsListSchema = z.array(BoundedEntityIdSchema).max(4096);
const ProfileIdUuidSchema = z.string().uuid();
const TileProfileIdsSchema = z.tuple([z.string().uuid(), z.string().uuid()]);

function resolveHostScratchRootName(): string {
  if (process.platform === 'win32') {
    return 'claudedeck-scratch';
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
  return `claudedeck-scratch-${String(uid)}`;
}

function profileUsesTargetInEnabledOverrides(
  profile: Profile,
  nodeIds: ReadonlySet<string>,
  chainIds: ReadonlySet<string>,
): boolean {
  return (profile.proxy.domainExitOverrides ?? []).some(
    (ov) =>
      ov.enabled &&
      ((ov.targetMode === 'node' && nodeIds.has(ov.targetId)) ||
        (ov.targetMode === 'chain' && chainIds.has(ov.targetId))),
  );
}

function findFirstBrokenEnabledOverrideForTargets(
  profile: Profile,
  removedNodeIds: ReadonlySet<string>,
  removedChainIds: ReadonlySet<string>,
): DomainExitOverride | null {
  return (
    (profile.proxy.domainExitOverrides ?? []).find(
      (ov) =>
        ov.enabled &&
        ((ov.targetMode === 'node' && removedNodeIds.has(ov.targetId)) ||
          (ov.targetMode === 'chain' && removedChainIds.has(ov.targetId))),
    ) ?? null
  );
}

function findBrokenEnabledDomainExitOverride(
  state: { proxyNodes: readonly ProxyNode[]; proxyChains: readonly ProxyChain[] },
  profile: Profile,
): DomainExitOverride | null {
  const overrides = profile.proxy.domainExitOverrides ?? [];
  if (overrides.length === 0) {
    return null;
  }
  const nodeIds = new Set(state.proxyNodes.map((n) => n.id));
  const chainById = new Map(state.proxyChains.map((c) => [c.id, c]));
  for (const ov of overrides) {
    if (!ov.enabled) {
      continue;
    }
    if (ov.targetMode === 'node') {
      if (!nodeIds.has(ov.targetId)) {
        return ov;
      }
    } else if (ov.targetMode === 'chain') {
      const chain = chainById.get(ov.targetId);
      if (!chain || chain.hopNodeIds.some((hopId) => !nodeIds.has(hopId))) {
        return ov;
      }
    }
  }
  return null;
}

function formatRemovedDomainOverrideError(override: Pick<DomainExitOverride, 'label'>): string {
  return `Domain exit override "${override.label}" target was removed; please rebind or delete the override.`;
}

function setBoundedMapEntry<K, V>(
  map: Map<K, V>,
  key: K,
  value: V,
  maxEntries = MAX_HISTORICAL_PROXY_ENTRIES,
): void {
  if (map.has(key)) {
    map.delete(key);
  }
  map.set(key, value);
  while (map.size > maxEntries) {
    const oldestKey = map.keys().next().value;
    if (oldestKey === undefined) {
      break;
    }
    map.delete(oldestKey);
  }
}

function formatCompactBytes(bytes: number): string {
  const safe = Math.max(0, Math.trunc(bytes));
  if (safe < 1024) {
    return `${safe} B`;
  }
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = safe / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return `${value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${units[unitIdx]!}`;
}

function extractNodeCredentialsForStorage(outboundConfig: Record<string, unknown>): {
  sanitizedOutbound: Record<string, unknown>;
  secretPayload: Record<string, unknown>;
} {
  const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(outboundConfig);
  if (Object.prototype.hasOwnProperty.call(sanitizedOutbound, 'username')) {
    const rawUsername = sanitizedOutbound.username;
    delete sanitizedOutbound.username;
    if (typeof rawUsername === 'string' && rawUsername.length > 0) {
      secretPayload.username = rawUsername;
    }
  }
  return { sanitizedOutbound, secretPayload };
}

function canonicalizeJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJsonValue(item));
  }
  if (isPlainRecord(value)) {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      const entry = value[key];
      if (entry !== undefined) {
        sorted[key] = canonicalizeJsonValue(entry);
      }
    }
    return sorted;
  }
  return value;
}

function areCanonicalValuesEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(canonicalizeJsonValue(a)) === JSON.stringify(canonicalizeJsonValue(b));
}

function buildClearedGeoAlignment(localeMode: Profile['geo']['localeMode']): Profile['geo'] {
  const defaultLocale = getDefaultLocaleForMode(localeMode);
  return {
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
  };
}

function readPersistedRuntimeSettingsBestEffort(dataDir: string): RuntimeSettings {
  const fallback = RuntimeSettingsSchema.parse({});
  const statePath = path.join(path.resolve(dataDir), 'state.json');
  try {
    const stat = fs.lstatSync(statePath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return fallback;
    }
    const raw = fs.readFileSync(statePath, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const candidate = (parsed as { runtimeSettings?: unknown }).runtimeSettings;
      if (candidate !== undefined) {
        const checked = RuntimeSettingsSchema.safeParse(candidate);
        if (checked.success) {
          return checked.data;
        }
      }
    }
  } catch {
    // Fall back to default runtimeSettings when state.json does not exist or cannot be parsed
  }
  return fallback;
}

class AbortedRuntimeStartError extends Error {
  public readonly reason: 'shutdown' | 'mihomo-exit' | 'stopped';

  constructor(message: string, reason: 'shutdown' | 'mihomo-exit' | 'stopped') {
    super(message);
    this.name = 'AbortedRuntimeStartError';
    this.reason = reason;
  }
}

export interface RuntimeDriverLike {
  resolveHostGuestScriptsDir?(): string | null;
  getGuestVncTransport?(profileId: string): 'unix' | 'tcp' | null;
  start(
    profile: Profile,
    secretLookup?: (secretId: string) => string | null,
    options?: StartRuntimeOptions,
  ): Promise<RuntimeInstanceInfo>;
  stop(profileId: string): Promise<RuntimeInstanceInfo>;
  stopAll?(options?: StopAllRuntimeOptions): Promise<void>;
  cleanupColdStartOrphans?(preserveProfileIds?: readonly string[]): Promise<string[]>;
  openSurface(profileId: string, surface: WorkbenchSurface): Promise<RuntimeInstanceInfo>;
  getStatus(profileId: string): RuntimeInstanceInfo | null;
  launchHostTerminal?(
    profileId: string,
    options?: {
      profileName?: string;
    },
  ): Promise<{
    launched: boolean;
    launcherPath: string | null;
    commandPreview: string;
  }>;
  dropFilesToGuestVnc?(
    profile: Profile,
    input: DropVncFilesInput,
  ): Promise<DropVncFilesResult>;
  pasteImageToGuestVnc?(
    profile: Profile,
    input: {
      profileId?: string;
      pngBase64: string;
      width?: number;
      height?: number;
    },
  ): Promise<PasteVncImageResult>;
  listGuestFiles?(
    profile: Profile,
    input?: DriverListGuestFilesInput,
  ): Promise<DriverListGuestFilesResult>;
  pullGuestFileToHost?(
    profile: Profile,
    input: PullGuestFileToHostInput,
  ): Promise<PullGuestFileToHostResult>;
  pushHostFileToGuest?(
    profile: Profile,
    input: PushHostFileToGuestInput,
  ): Promise<PushHostFileToGuestResult>;
  getGuestPackageInfo?(
    options?: GetGuestPackageInfoOptions,
  ): Promise<DriverGuestPackageInfoResult>;
  upgradeGuestPackages?(
    options: UpgradeGuestPackagesOptions,
  ): Promise<DriverUpgradeGuestPackagesResult>;
  manageProfileSnapshots?(
    profile: Profile,
    input: DriverManageProfileSnapshotsInput,
  ): Promise<DriverManageProfileSnapshotsResult>;
  pollGuestClaudeStreamEvents?(
    profile: Profile,
    cursorByteOffset?: number,
  ): Promise<PollGuestClaudeStreamEventsResult>;
  probeGuestClaudeAuthTelemetry?(
    profile: Profile,
  ): Promise<GuestClaudeAuthTelemetry | null>;
  pollGuestOpenUrlEvents?(
    profile: Profile,
    fromByteOffset?: number,
  ): Promise<PollGuestOpenUrlEventsResult>;
  watchGuestOpenUrlEvents?(
    profile: Profile,
    options: {
      fromByteOffset?: number;
      onEvent: (event: GuestOpenUrlEvent, nextByteOffset: number) => void;
    },
  ): (() => void) | null;
  relayGuestLoopbackOAuthCallback?(
    profile: Profile,
    input: GuestLoopbackOAuthRelayInput,
  ): Promise<GuestLoopbackOAuthRelayResult>;
  deliverGuestClaudeProtocolUrl?(
    profile: Profile,
    claudeUrl: string,
  ): Promise<DeliverGuestClaudeProtocolResult>;
  openGuestTerminalPty?(
    profile: Profile,
    options?: OpenGuestTerminalPtyOptions,
  ): Promise<GuestTerminalSessionSnapshot>;
  writeGuestTerminalPty?(
    profile: Profile,
    data: string,
    sessionId?: string,
  ): GuestTerminalSessionSnapshot;
  resizeGuestTerminalPty?(
    profile: Profile,
    cols: number,
    rows: number,
    sessionId?: string,
  ): GuestTerminalSessionSnapshot;
  closeGuestTerminalPty?(
    profile: Profile,
    sessionId?: string,
  ): GuestTerminalSessionSnapshot;
  getGuestTerminalPtyStatus?(profile: Profile): GuestTerminalSessionSnapshot;
  inspectBaseVmStatus?(): Promise<BaseVmInspectionResult>;
  prepareBaseVm?(input?: Partial<PrepareBaseVmInput>): Promise<PrepareBaseVmResult>;
  stopBaseVmIfIdle?(): Promise<boolean>;
  removeProfileArtifacts?(
    profileId: string,
    options?: { runtimeMode?: RuntimeMode },
  ): Promise<void> | void;
  setOnReconnectExhausted?(handler: (profileId: string, err: Error) => void): void;
  setOnRuntimeUnexpectedExit?(
    handler: ((profileId: string, reason: string) => void) | undefined,
  ): void;
}

interface RuntimeStorageFootprintSnapshot {
  vmStatus: 'running' | 'stopped' | 'not-created' | 'unavailable';
  vmAllocatedBytes: number;
  vmLogicalBytes: number;
  vmReclaimableBytes: number;
  guestRootUsedBytes: number | null;
  guestRootTotalBytes: number | null;
  limaCacheAllocatedBytes: number;
  limaCacheLogicalBytes?: number;
  limaCacheReclaimableBytes: number;
  statusNote: string | null;
}

interface RuntimePruneStorageResult {
  limaReclaimedBytes: number;
  guestReclaimedBytes: number;
  limaStatus: 'pruned' | 'skipped' | 'failed';
  limaDetail: string;
  guestStatus: 'pruned' | 'skipped' | 'failed';
  guestDetail: string;
}

interface RuntimeStorageCapable {
  stopAll?(options?: StopAllRuntimeOptions): Promise<void>;
  inspectStorageFootprint?(
    knownProfileIds?: readonly string[],
  ): Promise<RuntimeStorageFootprintSnapshot>;
  pruneStorageCaches?(options?: {
    limaDownloadCache?: boolean;
    guestVmCaches?: boolean;
    knownProfileIds?: readonly string[];
    stoppedProfileIds?: readonly string[];
  }): Promise<RuntimePruneStorageResult>;
  pruneLimaGuestCaches?(options?: {
    knownProfileIds?: readonly string[];
    stoppedProfileIds?: readonly string[];
  }): Promise<RuntimePruneStorageResult>;
}

export interface MihomoUnexpectedExitContext {
  profileId?: string;
  mixedPort?: number;
  dnsPort?: number;
  recentStderr?: string;
}

export interface MihomoManagerLike {
  findBinaryPath(): string | null;
  isRunning(): boolean;
  applyConfig(params: {
    nodes: readonly ProxyNode[];
    chains: readonly ProxyChain[];
    profileBindings: ReadonlyArray<ProfileProxyAssignment>;
  }): Promise<{
    running: boolean;
    binaryPath: string | null;
    usingBinary?: boolean;
    configPath: string;
    fallbackBridgePorts: number[];
  }>;
  closeActiveConnections?(profileId?: string): Promise<{ closedCount: number }>;
  shutdown?(): Promise<void>;
  stop(): Promise<void>;
  setOnUnexpectedExit?(
    handler: (
      code: number | null,
      signal: NodeJS.Signals | null,
      context?: MihomoUnexpectedExitContext,
    ) => void,
  ): void;
}

export type SubscriptionFetchResultLike =
  | string
  | {
      body: string;
      subscriptionUserinfoHeader?: string | null;
      headers?:
        | { get(name: string): string | null }
        | Readonly<Record<string, string | readonly string[] | undefined>>;
    };

export interface SaveFilePickerOptions {
  title: string;
  defaultPath: string;
  filters?: Array<{ name: string; extensions: string[] }>;
}

export interface DeckServiceOptions {
  dataDir: string;
  userDataDir?: string;
  appBundlePath?: string;
  appVersion?: string;
  homeDir?: string;
  downloadsDir?: string;
  safeStorage?: SafeStorageAdapter | null;
  directoryPicker?: () => Promise<string | null>;
  saveFilePicker?: (options: SaveFilePickerOptions) => Promise<string | null>;
  revealItemInFolder?: (fullPath: string) => void;
  vncPopoutOpener?: (profileId: string) => Promise<{ opened: boolean }>;
  vncPopoutCloser?: (profileId: string) => void;
  onStateBroadcast?: (reason: string) => void;
  httpsFetch?: (url: string) => Promise<SubscriptionFetchResultLike>;
  fetchSubscriptionFn?: (url: string) => Promise<SubscriptionFetchResultLike>;
  mihomoManager?: MihomoManagerLike;
  runtimeManager?: RuntimeDriverLike;
  isolatedWindowManager?: IsolatedWindowManager;
  embeddedBrowserManager?: EmbeddedBrowserManager;
  onEmbeddedBrowserState?: (snapshot: EmbeddedBrowserStateSnapshot) => void;
  onWorkbenchNavigate?: (event: WorkbenchNavigationEvent) => void;
  onGuestTerminalEvent?: (event: GuestTerminalOutputEvent) => void;
  appUpdater?: AppUpdaterService;
  appUpdaterOptions?: Partial<AppUpdaterServiceOptions>;
  vpsProvisioner?: RemoteVpsProvisioner;
  serverBundlePath?: string;
  watchdogOptions?: Partial<
    Pick<
      EgressDriftWatchdogOptions,
      | 'baseIntervalMs'
      | 'jitterMs'
      | 'maxAlerts'
      | 'maxConcurrency'
      | 'retryDelayMs'
      | 'localTunnelCheckTimeoutMs'
      | 'sleep'
      | 'checkLocalTunnelAlive'
      | 'now'
      | 'random'
    >
  > & {
    autoStart?: boolean;
  };
  enableSubscriptionAutoRefresh?: boolean;
  /** Explicit opt-in for legacy 1.5s guest Claude stream polling (disabled by default since Wave 1D). */
  enableLegacyStreamPoll?: boolean;
  /** Optional runtime settings override (defaults to persisted runtimeSettings or baseVmKeepWarmMinutes=20). */
  runtimeSettings?: Partial<RuntimeSettings>;
  verifyExitFn?: typeof verifyExitThroughProxy;
  probeLatencyFn?: typeof probeNodeTcpLatency;
  installMihomoFn?: typeof installMihomoBinaryCore;
  installLimaFn?: typeof installLimaBinaryCore;
  /** Enable live Lima Debian 13 hypervisor execution on macOS when `limactl` is installed. */
  autoExecLima?: boolean;
  /** Optional host path containing `profile-netns-init.sh` and `install-claude-guest.sh`. */
  guestScriptsDir?: string;
  /** Optional resilience overrides for remote-vps WSS tunnels. */
  tunnelResilience?: RemoteTunnelResilienceOptions;
  /** Test/smoke-only GeoIP endpoint override; never set in normal desktop runtime. */
  egressEndpointUrls?: readonly string[];
  /** Override whether host loopback TCP ports are probed on profile allocation. */
  probeHostPorts?: boolean;
  /** Optional custom loopback port availability probe (used in deterministic unit tests). */
  portFreeProbe?: (port: number, checkUdp?: boolean) => Promise<boolean>;
  /** Optional TranslationService overrides (primarily for deterministic testing). */
  translationOptions?: Partial<
    Pick<
      TranslationServiceOptions,
      'allowHostAutoDiscovery' | 'allowPrivateTestUpstream' | 'streamDebounceMs' | 'loadCoreModuleFn'
    >
  >;
}

export interface ImportProfilesBackupRemapOptions {
  proxyNodeIdMap?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  proxyChainIdMap?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  sourceProxyNodes?: readonly BackupProxyNodeDescriptor[];
  sourceProxyChains?: readonly ProxyChain[];
}

export class DeckService implements ClaudeDeckBridgeApi {
  public readonly dataDir: string;
  public readonly vault: SecretVault;
  public readonly store: DeckStateStore;
  public readonly translationService: TranslationService;
  public readonly egressWatchdog: EgressDriftWatchdog;
  public readonly appUpdater: AppUpdaterService;
  public readonly vpsProvisioner: RemoteVpsProvisioner;

  private readonly homeDir?: string;
  private readonly downloadsDirOverride?: string;
  private readonly userDataDir: string | null;
  private readonly appBundlePath: string | null;
  private readonly directoryPicker?: () => Promise<string | null>;
  private readonly saveFilePicker?: (options: SaveFilePickerOptions) => Promise<string | null>;
  private readonly revealItemInFolder?: (fullPath: string) => void;
  private readonly vncPopoutOpener?: (profileId: string) => Promise<{ opened: boolean }>;
  private readonly vncPopoutCloser?: (profileId: string) => void;
  private readonly onStateBroadcast?: (reason: string) => void;
  private readonly customSubscriptionFetcher?: (
    url: string,
  ) => Promise<SubscriptionFetchResultLike>;
  private readonly mihomo: MihomoManagerLike;
  private readonly runtimeManager: RuntimeDriverLike;
  private readonly hasCustomRuntimeManager: boolean;
  private readonly isolatedWindowManager?: IsolatedWindowManager;
  private embeddedBrowserManager?: EmbeddedBrowserManager;
  private onEmbeddedBrowserStateCallback?: (snapshot: EmbeddedBrowserStateSnapshot) => void;
  private onWorkbenchNavigateCallback?: (event: WorkbenchNavigationEvent) => void;
  private onGuestTerminalEventCallback?: (event: GuestTerminalOutputEvent) => void;
  private readonly serverBundlePathOverride?: string;
  private readonly verifyExitFn: typeof verifyExitThroughProxy;
  private readonly probeLatencyFn: typeof probeNodeTcpLatency;
  private readonly installMihomoFn: typeof installMihomoBinaryCore;
  private readonly installLimaFn: typeof installLimaBinaryCore;
  private readonly egressEndpointUrls?: readonly string[];
  private readonly lastEgressByProfile = new Map<string, EgressCheckResult>();
  private readonly discoveredLocalClients = new Map<string, LocalProxyClientDiscovery>();
  private readonly proxyRefreshLocks = new Map<string, Promise<void>>();
  private proxyPoolMutationLock: Promise<void> = Promise.resolve();
  private profileAllocationLock: Promise<void> = Promise.resolve();
  private readonly inFlightRuntimeStarts = new Map<string, Promise<RuntimeInstanceInfo>>();
  private readonly abortedInFlightStarts = new WeakMap<
    Promise<RuntimeInstanceInfo>,
    {
      reason: 'shutdown' | 'mihomo-exit' | 'stopped';
      errorMessage: string;
      scopedErrorStatus?: boolean;
    }
  >();
  private readonly pendingProfileDeletions = new Set<string>();
  private readonly managedSessionCounts = new Map<string, number>();
  private readonly profileActivatedAtMs = new Map<string, number>();
  private readonly deferredMihomoSyncProfiles = new Set<string>();
  private readonly frozenActiveProfileNodes = new Map<string, Map<string, ProxyNode>>();
  private readonly pendingEgressResetOnStop = new Set<string>();
  private readonly guestStreamCursors = new Map<string, number>();
  private readonly lastGuestStreamPollAt = new Map<string, number>();
  private readonly lastGuestAuthProbeAt = new Map<string, number>();
  private readonly guestOpenUrlCursors = new Map<string, number>();
  private readonly guestOpenUrlWatcherDisposers = new Map<string, () => void>();
  private readonly seenGuestOpenUrlIds = new Map<string, Set<string>>();
  private readonly guestRuntimeStartedAtMs = new Map<string, number>();
  private readonly pendingPostOAuthProbeTimers = new Set<ReturnType<typeof setTimeout>>();
  private subscriptionAutoRefreshTimer: ReturnType<typeof setInterval> | null = null;
  private guestTelemetryTimer: ReturnType<typeof setInterval> | null = null;
  private guestTelemetryTickInFlight = false;
  private readonly historicalProxyNodesById = new Map<string, BackupProxyNodeDescriptor>();
  private readonly historicalProxyChainsById = new Map<string, ProxyChain>();
  private readonly probeHostPortsOnAllocate: boolean;
  private readonly portFreeProbe: (port: number, checkUdp?: boolean) => Promise<boolean>;
  private readonly autoExecLima: boolean;
  private readonly enableLegacyStreamPoll: boolean;
  private readonly runtimeSettings: RuntimeSettings;
  private coldStartOrphanSweepTriggered = false;
  private coldStartOrphanSweepPromise: Promise<void> | null = null;
  private installingMihomo = false;
  private installingLima = false;
  private preparingLimaBaseVm = false;
  private isShuttingDown = false;

  constructor(options: DeckServiceOptions) {
    this.dataDir = path.resolve(options.dataDir);
    this.userDataDir =
      typeof options.userDataDir === 'string' && options.userDataDir.trim().length > 0
        ? path.resolve(options.userDataDir)
        : path.basename(this.dataDir) === 'claude-vm-data'
          ? path.dirname(this.dataDir)
          : null;
    this.appBundlePath =
      typeof options.appBundlePath === 'string' && options.appBundlePath.trim().length > 0
        ? path.resolve(options.appBundlePath)
        : null;
    this.autoExecLima = options.autoExecLima ?? false;
    this.enableLegacyStreamPoll =
      options.enableLegacyStreamPoll ??
      process.env.CLAUDE_VM_ENABLE_LEGACY_STREAM_POLL === '1';
    const persistedRuntimeSettings = readPersistedRuntimeSettingsBestEffort(this.dataDir);
    this.runtimeSettings = RuntimeSettingsSchema.parse({
      ...persistedRuntimeSettings,
      ...(options.runtimeSettings ?? {}),
    });
    this.probeHostPortsOnAllocate = options.probeHostPorts ?? options.mihomoManager === undefined;
    this.portFreeProbe =
      options.portFreeProbe ?? ((port, checkUdp = false) => this.isLoopbackPortFree(port, checkUdp));
    this.homeDir = options.homeDir ? path.resolve(options.homeDir) : undefined;
    this.downloadsDirOverride = options.downloadsDir
      ? path.resolve(options.downloadsDir)
      : undefined;
    this.vault = new SecretVault({
      dataDir: this.dataDir,
      safeStorage: options.safeStorage ?? null,
    });
    this.store = new DeckStateStore({ dataDir: this.dataDir });
    this.directoryPicker = options.directoryPicker;
    this.saveFilePicker = options.saveFilePicker;
    this.revealItemInFolder = options.revealItemInFolder;
    this.vncPopoutOpener = options.vncPopoutOpener;
    this.vncPopoutCloser = options.vncPopoutCloser;
    this.onStateBroadcast = options.onStateBroadcast;
    this.customSubscriptionFetcher = options.fetchSubscriptionFn ?? options.httpsFetch;
    this.hasCustomRuntimeManager = options.runtimeManager !== undefined;
    this.isolatedWindowManager = options.isolatedWindowManager;
    this.embeddedBrowserManager = options.embeddedBrowserManager;
    this.onEmbeddedBrowserStateCallback = options.onEmbeddedBrowserState;
    this.onWorkbenchNavigateCallback = options.onWorkbenchNavigate;
    this.onGuestTerminalEventCallback = options.onGuestTerminalEvent;
    this.serverBundlePathOverride = options.serverBundlePath;
    this.verifyExitFn = options.verifyExitFn ?? verifyExitThroughProxy;
    this.probeLatencyFn = options.probeLatencyFn ?? probeNodeTcpLatency;
    this.installMihomoFn = options.installMihomoFn ?? installMihomoBinaryCore;
    this.installLimaFn = options.installLimaFn ?? installLimaBinaryCore;
    this.egressEndpointUrls = options.egressEndpointUrls;

    const onMihomoUnexpectedExit = (
      code: number | null,
      signal: NodeJS.Signals | null,
      context?: MihomoUnexpectedExitContext,
    ): void => {
      void this.handleMihomoUnexpectedExit(code, signal, context);
    };
    const mihomoOptions: ConstructorParameters<typeof MihomoSidecarManager>[0] & {
      onUnexpectedExit?: (
        code: number | null,
        signal: NodeJS.Signals | null,
        context?: MihomoUnexpectedExitContext,
      ) => void;
    } = {
      workDir: path.join(this.dataDir, 'mihomo'),
      onUnexpectedExit: onMihomoUnexpectedExit,
    };

    this.mihomo = options.mihomoManager ?? new MihomoSidecarManager(mihomoOptions);
    if (options.mihomoManager && typeof options.mihomoManager.setOnUnexpectedExit === 'function') {
      options.mihomoManager.setOnUnexpectedExit(onMihomoUnexpectedExit);
    }

    const onTunnelReconnectExhausted = (profileId: string, err: Error): void => {
      options.tunnelResilience?.onReconnectExhausted?.(profileId, err);
      void this.handleRemoteTunnelReconnectExhausted(profileId, err);
    };
    const onRuntimeUnexpectedExit = (profileId: string, reason: string): void => {
      void this.handleRuntimeUnexpectedExit(profileId, reason);
    };

    const managedLimaBinDir = path.join(this.dataDir, 'lima', 'bin');

    this.runtimeManager =
      options.runtimeManager ??
      new ProfileRuntimeManager({
        workRootDir: this.dataDir,
        verifyEgress: (profile: Profile) => this.verifyProfileEgress(profile.id),
        buildChromiumArgs: (fp: FingerprintIdentity, geo: { tz: string; browserLang: string }) =>
          buildChromiumFingerprintArgs(fp, geo),
        resolveSecret: (secretId: string) => this.vault.getSecret(secretId),
        autoExecLima: options.autoExecLima ?? false,
        extraBinDirs: [managedLimaBinDir],
        guestScriptsDir: options.guestScriptsDir,
        onRuntimeUnexpectedExit,
        tunnelResilience: {
          ...options.tunnelResilience,
          onReconnectExhausted: onTunnelReconnectExhausted,
        },
      });
    if (
      options.runtimeManager &&
      typeof options.runtimeManager.setOnReconnectExhausted === 'function'
    ) {
      options.runtimeManager.setOnReconnectExhausted(onTunnelReconnectExhausted);
    }
    if (
      options.runtimeManager &&
      typeof options.runtimeManager.setOnRuntimeUnexpectedExit === 'function'
    ) {
      options.runtimeManager.setOnRuntimeUnexpectedExit(onRuntimeUnexpectedExit);
    }

    this.translationService = new TranslationService({
      dataDir: this.dataDir,
      store: this.store,
      vault: this.vault,
      resolveProfileMixedPort: (profileId: string) =>
        this.resolveProfileMixedPortForTranslation(profileId),
      onStateChanged: (reason: string) => this.safeBroadcastState(reason),
      homeDir: this.homeDir,
      ...options.translationOptions,
    });

    this.isolatedWindowManager?.setOnAccountTelemetrySignal?.((signal) => {
      this.ingestAccountTelemetrySignal(signal);
    });

    this.egressWatchdog = new EgressDriftWatchdog({
      baseIntervalMs: options.watchdogOptions?.baseIntervalMs,
      jitterMs: options.watchdogOptions?.jitterMs,
      maxAlerts: options.watchdogOptions?.maxAlerts,
      maxConcurrency: options.watchdogOptions?.maxConcurrency,
      retryDelayMs: options.watchdogOptions?.retryDelayMs,
      localTunnelCheckTimeoutMs: options.watchdogOptions?.localTunnelCheckTimeoutMs,
      sleep: options.watchdogOptions?.sleep,
      checkLocalTunnelAlive: options.watchdogOptions?.checkLocalTunnelAlive,
      now: options.watchdogOptions?.now,
      random: options.watchdogOptions?.random,
      listActiveTargets: () => this.listActiveWatchdogTargets(),
      probeProfileEgress: (profileId: string, probeOptions?: ProbeProfileEgressOptions) =>
        this.probeLiveProfileEgressRaw(profileId, probeOptions),
      severActiveSockets: async (profileId: string) => {
        const targetProfile = this.store.getState().profiles.find((p) => p.id === profileId);
        await Promise.allSettled([
          this.sidecar.closeActiveConnections?.(profileId),
          this.isolatedWindowManager?.closeAllConnectionsForProfile(
            profileId,
            targetProfile?.partitionEpoch ?? 0,
          ),
        ]);
      },
      onDriftSevered: async (alert: EgressWatchdogAlert) => {
        await this.handleWatchdogDriftSevered(alert);
      },
    });
    if (options.watchdogOptions?.autoStart !== false) {
      this.egressWatchdog.start();
    }

    const effectiveVersion = options.appVersion?.trim() || resolveFallbackDesktopVersion();
    this.appUpdater =
      options.appUpdater ??
      new AppUpdaterService({
        currentVersion: effectiveVersion,
        ...(this.appBundlePath && process.platform === 'darwin' && this.appBundlePath.endsWith('.app')
          ? { darwinAppPath: this.appBundlePath }
          : {}),
        ...options.appUpdaterOptions,
      });

    this.vpsProvisioner =
      options.vpsProvisioner ??
      new RemoteVpsProvisioner({
        defaultServerBundlePath: this.resolveServerBundlePath() ?? undefined,
      });

    this.migratePlaintextNodeSecretsIfNeeded();
    if (options.enableSubscriptionAutoRefresh !== false) {
      this.startSubscriptionAutoRefreshTimer();
    }
    if (this.autoExecLima) {
      void this.triggerColdStartOrphanSweepOnce();
    }
  }

  private get sidecar(): MihomoManagerLike {
    return this.mihomo;
  }

  public setEmbeddedBrowserManager(manager: EmbeddedBrowserManager | undefined): void {
    this.embeddedBrowserManager = manager;
  }

  public setOnEmbeddedBrowserState(
    handler: ((snapshot: EmbeddedBrowserStateSnapshot) => void) | undefined,
  ): void {
    this.onEmbeddedBrowserStateCallback = handler;
  }

  public setOnWorkbenchNavigate(
    handler: ((event: WorkbenchNavigationEvent) => void) | undefined,
  ): void {
    this.onWorkbenchNavigateCallback = handler;
  }

  public setOnGuestTerminalEvent(
    handler: ((event: GuestTerminalOutputEvent) => void) | undefined,
  ): void {
    this.onGuestTerminalEventCallback = handler;
  }

  public async init(): Promise<void> {
    if (!this.isShuttingDown) {
      this.egressWatchdog.start();
    }
    await this.triggerColdStartOrphanSweepOnce();
  }

  private triggerColdStartOrphanSweepOnce(): Promise<void> {
    if (this.coldStartOrphanSweepTriggered) {
      return this.coldStartOrphanSweepPromise ?? Promise.resolve();
    }
    this.coldStartOrphanSweepTriggered = true;
    if (
      !this.autoExecLima ||
      typeof this.runtimeManager.cleanupColdStartOrphans !== 'function'
    ) {
      return Promise.resolve();
    }
    const sweep = this.runtimeManager
      .cleanupColdStartOrphans()
      .then(() => undefined)
      .catch(() => undefined);
    this.coldStartOrphanSweepPromise = sweep;
    return sweep;
  }

  public async listProfiles(): Promise<Profile[]> {
    const { profiles } = this.store.getState();
    const openWindowProfileIds = new Set(
      (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
    );
    const reconciledCounts: Array<{ profileId: string; count: number }> = [];

    const mapped = profiles.map((p) => {
      const live = this.runtimeManager.getStatus(p.id);
      const effectiveStatus = this.inFlightRuntimeStarts.has(p.id)
        ? 'provisioning'
        : live && live.status !== p.status
          ? live.status
          : p.status;
      const hasEmbeddedTabs = Boolean(this.embeddedBrowserManager?.hasOpenTabs(p.id));
      const liveSessionCount =
        (effectiveStatus === 'running' ? 1 : 0) +
        (openWindowProfileIds.has(p.id) ? 1 : 0) +
        (hasEmbeddedTabs ? 1 : 0);

      let effectiveActiveCount = p.claudeAccount.activeSessionCount;
      if (liveSessionCount > 0) {
        this.managedSessionCounts.set(p.id, liveSessionCount);
        effectiveActiveCount = liveSessionCount;
      } else if (this.managedSessionCounts.has(p.id)) {
        this.managedSessionCounts.set(p.id, 0);
        effectiveActiveCount = 0;
      }

      if (effectiveActiveCount !== p.claudeAccount.activeSessionCount) {
        reconciledCounts.push({ profileId: p.id, count: effectiveActiveCount });
      }

      if (
        effectiveStatus !== p.status ||
        effectiveActiveCount !== p.claudeAccount.activeSessionCount
      ) {
        return {
          ...p,
          status: effectiveStatus,
          claudeAccount: {
            ...p.claudeAccount,
            activeSessionCount: effectiveActiveCount,
          },
        };
      }
      return p;
    });

    if (reconciledCounts.length > 0) {
      const byId = new Map(reconciledCounts.map((item) => [item.profileId, item.count]));
      this.store.mutate((draft) => {
        for (const target of draft.profiles) {
          const nextCount = byId.get(target.id);
          if (nextCount !== undefined) {
            target.claudeAccount = {
              ...target.claudeAccount,
              activeSessionCount: nextCount,
            };
          }
        }
      });
    }

    return mapped;
  }

  public async previewFingerprint(): Promise<FingerprintIdentity> {
    const existingFingerprints = this.store.getState().profiles.map((p) => p.fingerprint);
    return generateFingerprint(undefined, existingFingerprints);
  }

  public async createProfile(rawInput: CreateProfileInput): Promise<Profile> {
    const input = CreateProfileInputSchema.parse(rawInput);

    // Validate all authorized mounts upfront (blocks /, $HOME, ~/.ssh, ~/.claude, symlinks, overlaps)
    const validatedMounts: AuthorizedMount[] = [];
    for (const m of input.initialMounts) {
      const checked = validateAuthorizedMount(m, validatedMounts, { homeDir: this.homeDir });
      validatedMounts.push(checked);
    }

    // Pre-validate remote VPS schema BEFORE acquiring allocation lock or writing any SecretVault entry.
    let plannedRemoteVpsSecretId: string | null = null;
    let remoteVps: RemoteVpsConfig | null = null;
    if (input.remoteVps) {
      plannedRemoteVpsSecretId = `sec_${crypto.randomUUID()}`;
      remoteVps = RemoteVpsConfigSchema.parse({
        endpointUrl: input.remoteVps.endpointUrl,
        pinnedCertSha256: input.remoteVps.pinnedCertSha256,
        credentialSecretId: plannedRemoteVpsSecretId,
      });
    }

    const profile = await this.runExclusiveProfileAllocation(async () => {
      const current = this.store.getState();

      // Validate proxy target & standby nodes exist if specified
      if (input.proxyTargetId !== null) {
        this.assertValidProxyTarget(current, input.proxyMode, input.proxyTargetId);
      }
      const normalizedStandbyIds = this.validateAndDedupeStandbyNodeIds(
        current,
        input.standbyNodeIds ?? [],
        input.proxyMode === 'node' ? input.proxyTargetId : null,
      );
      const normalizedDomainExitOverrides = this.validateAndNormalizeDomainExitOverrides(
        current,
        input.domainExitOverrides ?? [],
      );

      const existingFingerprints = current.profiles.map((p) => p.fingerprint);
      const ports = await this.allocateHostAvailablePorts(current.profiles);
      this.assertUniqueProfilePortsAndSubnetSlot(current.profiles, ports);
      const rawFingerprint = generateFingerprint(input.fingerprintOverrides, existingFingerprints);
      const fingerprint =
        input.fingerprintOverrides?.osPersona !== undefined
          ? { ...rawFingerprint, osPersona: input.fingerprintOverrides.osPersona }
          : rawFingerprint;
      const nowIso = new Date().toISOString();

      const candidate = ProfileSchema.parse({
        id: crypto.randomUUID(),
        name: input.name.trim(),
        group: input.group.trim() || 'Default',
        tags: input.tags.map((t) => t.trim()).filter(Boolean),
        notes: input.notes,
        accentColor: input.accentColor,
        runtimeMode: input.runtimeMode,
        partitionEpoch: 0,
        fingerprint,
        geo: buildClearedGeoAlignment(input.localeMode),
        proxy: {
          mode: input.proxyMode,
          targetId: input.proxyTargetId,
          expectedCountryCode: input.expectedCountryCode,
          ...(input.egressLockMode !== undefined ? { egressLockMode: input.egressLockMode } : {}),
          ...(input.enableSameTzFailover !== undefined
            ? { enableSameTzFailover: input.enableSameTzFailover }
            : {}),
          standbyNodeIds: normalizedStandbyIds,
          domainExitOverrides: normalizedDomainExitOverrides,
          dedicatedMixedPort: ports.dedicatedMixedPort,
          dedicatedDnsPort: ports.dedicatedDnsPort,
        },
        authorizedMounts: validatedMounts,
        remoteVps,
        claudeAccount: {
          email: null,
          plan: null,
          desktopAuthorized: false,
          codeAuthorized: false,
          autoDispatch: false,
        },
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      });

      if (input.remoteVps && plannedRemoteVpsSecretId) {
        this.vault.putSecret(input.remoteVps.credentialToken, plannedRemoteVpsSecretId);
      }

      try {
        this.store.mutate((draft) => {
          this.assertUniqueProfilePortsAndSubnetSlot(draft.profiles, candidate.proxy);
          draft.profiles.push(candidate);
        });
      } catch (err) {
        if (plannedRemoteVpsSecretId) {
          this.vault.deleteSecret(plannedRemoteVpsSecretId);
        }
        throw err;
      }

      return candidate;
    });

    if (profile.proxy.targetId) {
      await this.syncMihomoSidecarSafe();
    }

    return profile;
  }

  public async updateProfile(rawInput: UpdateProfileInput): Promise<Profile> {
    const input = UpdateProfileInputSchema.parse(rawInput);

    const currentState = this.store.getState();
    const existing = currentState.profiles.find((p) => p.id === input.id);
    if (!existing) {
      throw new Error(`Profile "${input.id}" not found.`);
    }

    const nextProxyMode = input.proxyMode ?? existing.proxy.mode;
    const nextProxyTargetId =
      input.proxyTargetId !== undefined ? input.proxyTargetId : existing.proxy.targetId;
    const nextExpectedCountryCode =
      input.expectedCountryCode !== undefined
        ? input.expectedCountryCode
        : existing.proxy.expectedCountryCode;
    const nextEgressLockMode = input.egressLockMode ?? existing.proxy.egressLockMode;
    const nextEnableSameTzFailover =
      input.enableSameTzFailover ?? existing.proxy.enableSameTzFailover;
    const nextStandbyNodeIds =
      input.standbyNodeIds !== undefined
        ? this.validateAndDedupeStandbyNodeIds(
            currentState,
            input.standbyNodeIds,
            nextProxyMode === 'node' ? nextProxyTargetId : null,
          )
        : existing.proxy.standbyNodeIds.filter(
            (id) => nextProxyMode !== 'node' || id !== nextProxyTargetId,
          );
    const nextDomainExitOverrides =
      input.domainExitOverrides !== undefined
        ? this.validateAndNormalizeDomainExitOverrides(currentState, input.domainExitOverrides)
        : existing.proxy.domainExitOverrides;
    const nextLocaleMode = input.localeMode ?? existing.geo.localeMode;
    const nextRuntimeMode = input.runtimeMode ?? existing.runtimeMode;
    const normalizedInputOsPersona = input.osPersona === null ? undefined : input.osPersona;
    const osPersonaChanging =
      input.osPersona !== undefined &&
      normalizedInputOsPersona !== existing.fingerprint.osPersona;

    const remoteVpsChanging = (() => {
      if (input.remoteVps === undefined) {
        return false;
      }
      if (input.remoteVps === null) {
        return existing.remoteVps !== null;
      }
      if (existing.remoteVps === null) {
        return true;
      }
      if (
        input.remoteVps.endpointUrl !== existing.remoteVps.endpointUrl ||
        input.remoteVps.pinnedCertSha256 !== existing.remoteVps.pinnedCertSha256
      ) {
        return true;
      }
      if (input.remoteVps.credentialToken !== undefined) {
        const currentToken = this.vault.getSecret(existing.remoteVps.credentialSecretId);
        return input.remoteVps.credentialToken !== currentToken;
      }
      return false;
    })();

    const displayChanging =
      input.display !== undefined &&
      (input.display === null
        ? true
        : input.display.screenWidth !== existing.fingerprint.display.screenWidth ||
          input.display.screenHeight !== existing.fingerprint.display.screenHeight ||
          input.display.pixelRatio !== existing.fingerprint.display.pixelRatio ||
          existing.fingerprint.display.customConfigured !== true);

    const domainExitOverridesChanging =
      input.domainExitOverrides !== undefined &&
      JSON.stringify(nextDomainExitOverrides) !==
        JSON.stringify(existing.proxy.domainExitOverrides ?? []);

    const securityFieldChanging =
      nextProxyMode !== existing.proxy.mode ||
      nextProxyTargetId !== existing.proxy.targetId ||
      nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
      nextLocaleMode !== existing.geo.localeMode ||
      nextRuntimeMode !== existing.runtimeMode ||
      domainExitOverridesChanging ||
      osPersonaChanging ||
      displayChanging ||
      remoteVpsChanging;

    const hasOpenIsolatedWindow =
      this.isolatedWindowManager?.listOpen().some((w) => w.profileId === existing.id) ?? false;
    const hasOpenEmbeddedTabs = Boolean(this.embeddedBrowserManager?.hasOpenTabs(existing.id));

    if (
      (this.isProfileRuntimeBusy(existing.id) || hasOpenIsolatedWindow || hasOpenEmbeddedTabs) &&
      securityFieldChanging
    ) {
      throw new Error(
        'Cannot modify proxy, locale, display, or runtime target while profile is running or has an open isolated window (including domain exit overrides). Stop the profile and close its isolated window first.',
      );
    }

    if (nextProxyTargetId !== null) {
      this.assertValidProxyTarget(currentState, nextProxyMode, nextProxyTargetId);
    }

    const proxyChanged =
      nextProxyMode !== existing.proxy.mode || nextProxyTargetId !== existing.proxy.targetId;
    const localeModeChanged = nextLocaleMode !== existing.geo.localeMode;
    const shouldClearLastEgress =
      proxyChanged ||
      domainExitOverridesChanging ||
      nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
      localeModeChanged;

    // Validate RemoteVpsConfigSchema & ProfileSchema BEFORE mutating SecretVault or lastEgressByProfile.
    let nextRemoteVps = existing.remoteVps;
    let newSecretIdToWrite: string | null = null;
    let newSecretTokenToWrite: string | null = null;
    let supersededSecretId: string | null = null;

    if (input.remoteVps === null) {
      supersededSecretId = existing.remoteVps?.credentialSecretId ?? null;
      nextRemoteVps = null;
    } else if (input.remoteVps !== undefined) {
      let credentialSecretId = existing.remoteVps?.credentialSecretId ?? '';
      if (input.remoteVps.credentialToken) {
        newSecretIdToWrite = `sec_${crypto.randomUUID()}`;
        newSecretTokenToWrite = input.remoteVps.credentialToken;
        supersededSecretId = existing.remoteVps?.credentialSecretId ?? null;
        credentialSecretId = newSecretIdToWrite;
      } else if (!credentialSecretId) {
        throw new Error('Remote VPS configuration requires a credential token.');
      }
      nextRemoteVps = RemoteVpsConfigSchema.parse({
        endpointUrl: input.remoteVps.endpointUrl,
        pinnedCertSha256: input.remoteVps.pinnedCertSha256,
        credentialSecretId,
      });
    }

    const nextDefaultLocale = getDefaultLocaleForMode(nextLocaleMode);
    const resetLocaleFields =
      proxyChanged || localeModeChanged
        ? {
            resolvedLocale: nextDefaultLocale.posixLocale,
            resolvedBrowserLang: nextDefaultLocale.browserLang,
          }
        : {};

    const nextGeo = proxyChanged
      ? buildClearedGeoAlignment(nextLocaleMode)
      : (() => {
          const updatedGeo = {
            ...existing.geo,
            localeMode: nextLocaleMode,
            ...resetLocaleFields,
          };
          if (domainExitOverridesChanging) {
            const { serviceMatrix: _clearedServiceMatrix, ...restGeo } = updatedGeo;
            return restGeo;
          }
          return updatedGeo;
        })();

    const baseNextFingerprint =
      input.display === null
        ? {
            ...existing.fingerprint,
            display: generateDisplayIdentity({
              excludeResolution: {
                screenWidth: existing.fingerprint.display.screenWidth,
                screenHeight: existing.fingerprint.display.screenHeight,
              },
            }),
          }
        : input.display !== undefined
          ? {
              ...existing.fingerprint,
              display: {
                screenWidth: input.display.screenWidth,
                screenHeight: input.display.screenHeight,
                windowWidth: Math.max(
                  800,
                  Math.min(input.display.screenWidth, Math.floor(input.display.screenWidth * 0.85)),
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

    let nextFingerprint = baseNextFingerprint;
    if (input.osPersona === null) {
      const { osPersona: _removedOsPersona, ...restFingerprint } = baseNextFingerprint;
      nextFingerprint = restFingerprint;
    } else if (input.osPersona !== undefined) {
      nextFingerprint = { ...baseNextFingerprint, osPersona: input.osPersona };
    }

    const candidate = ProfileSchema.parse({
      ...existing,
      name: input.name !== undefined ? input.name.trim() : existing.name,
      group: input.group !== undefined ? input.group.trim() : existing.group,
      tags: input.tags !== undefined ? input.tags : existing.tags,
      notes: input.notes !== undefined ? input.notes : existing.notes,
      accentColor: input.accentColor ?? existing.accentColor,
      runtimeMode: nextRuntimeMode,
      fingerprint: nextFingerprint,
      geo: nextGeo,
      proxy: {
        ...existing.proxy,
        mode: nextProxyMode,
        targetId: nextProxyTargetId,
        expectedCountryCode: nextExpectedCountryCode,
        egressLockMode: nextEgressLockMode,
        enableSameTzFailover: nextEnableSameTzFailover,
        standbyNodeIds: nextStandbyNodeIds,
        domainExitOverrides: nextDomainExitOverrides,
      },
      remoteVps: nextRemoteVps,
      lastError:
        domainExitOverridesChanging && existing.lastError?.startsWith('Domain exit override "')
          ? null
          : existing.lastError,
      updatedAt: new Date().toISOString(),
    });

    this.assertUniqueProfilePortsAndSubnetSlot(currentState.profiles, candidate.proxy, existing.id);

    if (newSecretIdToWrite && newSecretTokenToWrite) {
      this.vault.putSecret(newSecretTokenToWrite, newSecretIdToWrite);
    }

    let updated: Profile;
    try {
      updated = this.store.mutate((draft) => {
        const idx = draft.profiles.findIndex((p) => p.id === input.id);
        if (idx === -1) {
          throw new Error(`Profile "${input.id}" not found.`);
        }
        if (nextProxyTargetId !== null) {
          this.assertValidProxyTarget(draft, nextProxyMode, nextProxyTargetId);
        }
        if (input.domainExitOverrides !== undefined) {
          this.validateAndNormalizeDomainExitOverrides(draft, nextDomainExitOverrides);
        }
        this.assertUniqueProfilePortsAndSubnetSlot(draft.profiles, candidate.proxy, existing.id);
        draft.profiles[idx] = candidate;
        return candidate;
      });
    } catch (err) {
      if (newSecretIdToWrite) {
        this.vault.deleteSecret(newSecretIdToWrite);
      }
      throw err;
    }

    if (shouldClearLastEgress) {
      this.lastEgressByProfile.delete(existing.id);
    }
    if (supersededSecretId && supersededSecretId !== newSecretIdToWrite) {
      this.vault.deleteSecret(supersededSecretId);
    }

    await this.syncMihomoSidecarSafe();
    return updated;
  }

  public async deleteProfile(rawProfileId: string): Promise<void> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const existing = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!existing) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    this.pendingProfileDeletions.add(profileId);
    try {
      this.safeCloseVncPopout(profileId);
      this.stopGuestOpenUrlRealtimeWatcher(profileId);
      this.closeProfileGuestTerminalPtyBestEffort(existing);
      await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
      await this.runtimeManager.stop(profileId).catch(() => undefined);
      await this.isolatedWindowManager
        ?.clearProfilePartition(profileId, { partitionEpoch: existing.partitionEpoch ?? 0 })
        .catch(() => undefined);
      this.managedSessionCounts.delete(profileId);

      const secretIdsToRemove: string[] = [];
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (!target) {
          throw new Error(`Profile "${profileId}" not found.`);
        }
        if (target.remoteVps?.credentialSecretId) {
          secretIdsToRemove.push(target.remoteVps.credentialSecretId);
        }
        draft.profiles = draft.profiles.filter((p) => p.id !== profileId);
      });

      for (const secretId of secretIdsToRemove) {
        this.vault.deleteSecret(secretId);
      }

      await this.cleanupProfileRuntimeArtifacts(profileId, { runtimeMode: existing.runtimeMode });
      this.translationService.deleteProfileHistory(profileId);
      this.lastEgressByProfile.delete(profileId);
      this.profileActivatedAtMs.delete(profileId);
      this.deferredMihomoSyncProfiles.delete(profileId);
      this.frozenActiveProfileNodes.delete(profileId);
      this.pendingEgressResetOnStop.delete(profileId);
      this.guestStreamCursors.delete(profileId);
      this.lastGuestStreamPollAt.delete(profileId);
      this.lastGuestAuthProbeAt.delete(profileId);
      this.guestOpenUrlCursors.delete(profileId);
      this.seenGuestOpenUrlIds.delete(profileId);
      this.guestRuntimeStartedAtMs.delete(profileId);
      this.syncGuestTelemetryPollingLoop();
      await this.syncMihomoSidecarSafe();
    } finally {
      this.pendingProfileDeletions.delete(profileId);
    }
  }

  public async cloneProfile(rawProfileId: string, rawNewName?: string): Promise<Profile> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const newName = OptionalCloneNameSchema.parse(rawNewName);
    const cloned = await this.runExclusiveProfileAllocation(async () => {
      const snapshot = this.store.getState();
      const sourceSnapshot = snapshot.profiles.find((p) => p.id === profileId);
      if (!sourceSnapshot) {
        throw new Error(`Profile "${profileId}" not found.`);
      }

      // Re-validate authorized mounts through MountGuard so stale/symlinked paths cannot bypass isolation
      const validatedMounts: AuthorizedMount[] = [];
      for (const m of sourceSnapshot.authorizedMounts) {
        const checked = validateAuthorizedMount(
          { hostPath: m.hostPath, guestAlias: m.guestAlias, readOnly: m.readOnly },
          validatedMounts,
          { homeDir: this.homeDir },
        );
        validatedMounts.push(checked);
      }

      const ports = await this.allocateHostAvailablePorts(snapshot.profiles);
      this.assertUniqueProfilePortsAndSubnetSlot(snapshot.profiles, ports);

      let existingRemoteToken: string | null = null;
      let plannedRemoteVpsSecretId: string | null = null;
      let clonedRemoteVps: RemoteVpsConfig | null = null;
      if (sourceSnapshot.remoteVps) {
        existingRemoteToken = this.vault.getSecret(sourceSnapshot.remoteVps.credentialSecretId);
        if (existingRemoteToken) {
          plannedRemoteVpsSecretId = `sec_${crypto.randomUUID()}`;
          clonedRemoteVps = RemoteVpsConfigSchema.parse({
            ...sourceSnapshot.remoteVps,
            credentialSecretId: plannedRemoteVpsSecretId,
          });
        }
      }

      const existingFingerprints = snapshot.profiles.map((p) => p.fingerprint);
      const freshFp = cloneFingerprintIdentity(
        sourceSnapshot.fingerprint,
        undefined,
        existingFingerprints,
      );
      const nowIso = new Date().toISOString();

      const candidate = ProfileSchema.parse({
        ...sourceSnapshot,
        id: crypto.randomUUID(),
        name: (newName?.trim() || `${sourceSnapshot.name} (Clone)`).slice(0, 80),
        partitionEpoch: 0,
        fingerprint: freshFp,
        geo: buildClearedGeoAlignment(sourceSnapshot.geo.localeMode),
        proxy: {
          ...sourceSnapshot.proxy,
          dedicatedMixedPort: ports.dedicatedMixedPort,
          dedicatedDnsPort: ports.dedicatedDnsPort,
        },
        authorizedMounts: validatedMounts,
        remoteVps: clonedRemoteVps,
        claudeAccount: {
          email: null,
          plan: sourceSnapshot.claudeAccount.plan,
          desktopAuthorized: false,
          codeAuthorized: false,
          autoDispatch: false,
          priority: sourceSnapshot.claudeAccount.priority,
          fiveHourUsagePercent: 0,
          sevenDayUsagePercent: 0,
          quotaResetAt: null,
          activeSessionCount: 0,
        },
        status: 'stopped',
        lastError: null,
        createdAt: nowIso,
        updatedAt: nowIso,
      });

      if (existingRemoteToken && plannedRemoteVpsSecretId) {
        this.vault.putSecret(existingRemoteToken, plannedRemoteVpsSecretId);
      }

      try {
        this.store.mutate((draft) => {
          if (!draft.profiles.some((p) => p.id === profileId)) {
            throw new Error(`Profile "${profileId}" not found.`);
          }
          this.assertUniqueProfilePortsAndSubnetSlot(draft.profiles, candidate.proxy);
          draft.profiles.push(candidate);
        });
      } catch (err) {
        if (plannedRemoteVpsSecretId) {
          this.vault.deleteSecret(plannedRemoteVpsSecretId);
        }
        throw err;
      }

      return candidate;
    });

    if (cloned.proxy.targetId) {
      await this.syncMihomoSidecarSafe();
    }

    return cloned;
  }

  public async resetProfileIdentity(
    rawProfileId: string,
    rawMode: ResetIdentityMode,
  ): Promise<Profile> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const mode = ResetIdentityModeSchema.parse(rawMode);

    const existingBeforeReset = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!existingBeforeReset) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    this.safeCloseVncPopout(profileId);
    this.stopGuestOpenUrlRealtimeWatcher(profileId);
    this.closeProfileGuestTerminalPtyBestEffort(existingBeforeReset);
    if (this.isProfileRuntimeBusy(profileId)) {
      await this.runtimeManager.stop(profileId);
    }
    const hadEmbeddedTabsBeforeReset = Boolean(
      this.embeddedBrowserManager?.hasOpenTabs(profileId),
    );
    const previousPartitionEpoch = existingBeforeReset.partitionEpoch ?? 0;
    await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
    if (mode === 'full') {
      await this.isolatedWindowManager?.clearProfilePartition(profileId, {
        partitionEpoch: previousPartitionEpoch,
      });
      this.translationService.clearProfileStream(profileId, true);
      this.guestStreamCursors.delete(profileId);
      this.lastGuestStreamPollAt.delete(profileId);
      this.guestOpenUrlCursors.delete(profileId);
      this.seenGuestOpenUrlIds.delete(profileId);
      this.guestRuntimeStartedAtMs.delete(profileId);
    } else {
      await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
    }
    const postResetSessionCount = mode === 'full' ? 0 : this.getLiveSessionCount(profileId);
    this.managedSessionCounts.set(profileId, postResetSessionCount);
    if (postResetSessionCount === 0) {
      this.profileActivatedAtMs.delete(profileId);
    }

    const updatedProfile = this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) {
        throw new Error(`Profile "${profileId}" not found.`);
      }
      const existing = draft.profiles[idx]!;
      const otherFingerprints = draft.profiles
        .filter((p) => p.id !== profileId)
        .map((p) => p.fingerprint);
      const rotated = rotateFingerprintIdentity(
        existing.fingerprint,
        mode,
        undefined,
        otherFingerprints,
      );
      const nextPartitionEpoch =
        mode === 'full' ? (existing.partitionEpoch ?? 0) + 1 : (existing.partitionEpoch ?? 0);

      const updated = ProfileSchema.parse({
        ...existing,
        partitionEpoch: nextPartitionEpoch,
        fingerprint: rotated,
        claudeAccount:
          mode === 'full'
            ? {
                email: null,
                plan: null,
                desktopAuthorized: false,
                codeAuthorized: false,
                autoDispatch: false,
                activeSessionCount: 0,
              }
            : {
                ...existing.claudeAccount,
                activeSessionCount: postResetSessionCount,
              },
        status: 'stopped',
        lastError: null,
        updatedAt: new Date().toISOString(),
      });

      draft.profiles[idx] = updated;
      return updated;
    });

    if (mode === 'full') {
      await this.cleanupProfileRuntimeArtifacts(profileId, {
        runtimeMode: existingBeforeReset.runtimeMode,
      });
    }
    if (hadEmbeddedTabsBeforeReset && this.embeddedBrowserManager) {
      this.safeEmitEmbeddedBrowserState(
        this.embeddedBrowserManager.getProfileStateSnapshot(updatedProfile),
      );
    }

    return updatedProfile;
  }

  public async addAuthorizedMount(
    rawProfileId: string,
    mount: { hostPath: string; guestAlias: string; readOnly?: boolean },
  ): Promise<Profile> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    return this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) {
        throw new Error(`Profile "${profileId}" not found.`);
      }
      if (this.isProfileRuntimeBusy(profileId)) {
        throw new Error(
          'Cannot modify authorized project mounts while profile runtime is running. Stop the profile first.',
        );
      }
      const existing = draft.profiles[idx]!;
      if (existing.authorizedMounts.length >= 16) {
        throw new Error('Maximum of 16 authorized project mounts reached for this profile.');
      }
      const checked = validateAuthorizedMount(mount, existing.authorizedMounts, {
        homeDir: this.homeDir,
      });
      const updated = ProfileSchema.parse({
        ...existing,
        authorizedMounts: [...existing.authorizedMounts, checked],
        updatedAt: new Date().toISOString(),
      });
      draft.profiles[idx] = updated;
      return updated;
    });
  }

  public async removeAuthorizedMount(rawProfileId: string, rawMountId: string): Promise<Profile> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const mountId = BoundedEntityIdSchema.parse(rawMountId);
    return this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) {
        throw new Error(`Profile "${profileId}" not found.`);
      }
      if (this.isProfileRuntimeBusy(profileId)) {
        throw new Error(
          'Cannot modify authorized project mounts while profile runtime is running. Stop the profile first.',
        );
      }
      const existing = draft.profiles[idx]!;
      const nextMounts = existing.authorizedMounts.filter((m) => m.id !== mountId);
      const updated = ProfileSchema.parse({
        ...existing,
        authorizedMounts: nextMounts,
        updatedAt: new Date().toISOString(),
      });
      draft.profiles[idx] = updated;
      return updated;
    });
  }

  public async pickProjectDirectory(): Promise<string | null> {
    if (!this.directoryPicker) {
      return null;
    }
    return this.directoryPicker();
  }

  public async getProxiesState(): Promise<ProxiesStateSnapshot> {
    const state = this.store.getState();
    return {
      sources: state.proxySources,
      nodes: state.proxyNodes.map((n) => ({
        ...n,
        dedupKey: n.dedupKey ?? this.buildNodeDedupKey(n),
        outboundConfig: extractNodeCredentialsForStorage(n.outboundConfig).sanitizedOutbound,
      })),
      chains: state.proxyChains,
      mihomoRunning: this.mihomo.isRunning(),
      mihomoBinaryPath: this.mihomo.findBinaryPath(),
    };
  }

  public async importProxyContent(rawInput: ImportProxyContentInput): Promise<ProxiesStateSnapshot> {
    const input = ImportProxyContentInputSchema.parse(rawInput);
    return this.runExclusiveProxyPoolMutation(async () => {
      const sourceId = `src_${crypto.randomUUID()}`;
      let rawContent = input.contentOrUrl;
      let sourceSecretId: string | null = null;
      let subscriptionQuota: ProxySource['subscriptionQuota'] = null;

      if (input.kind === 'subscription-url') {
        const urlTrimmed = input.contentOrUrl.trim();
        const fetched = await this.fetchSubscriptionPayload(urlTrimmed);
        rawContent = fetched.body;
        subscriptionQuota = parseSubscriptionUserinfoHeader(fetched.subscriptionUserinfoHeader);
        sourceSecretId = this.vault.putSecret(urlTrimmed);
      }

      const parsed = parseProxyContent({
        sourceId,
        sourceName: input.sourceName.trim(),
        content: rawContent,
        ...(input.defaultProtocol ? { defaultProtocol: input.defaultProtocol } : {}),
      });

      if (parsed.nodes.length === 0) {
        if (sourceSecretId) {
          this.vault.deleteSecret(sourceSecretId);
        }
        const warningSuffix = parsed.warnings.length > 0 ? ` (${parsed.warnings.join('; ')})` : '';
        throw new Error(`No supported proxy nodes found in imported content.${warningSuffix}`);
      }

      let nodesToImport = parsed.nodes;
      if (input.deduplicate === true) {
        const existingNodes = this.store.getState().proxyNodes;
        const seenKeys = new Set<string>(existingNodes.map((n) => this.buildNodeDedupKey(n)));
        const uniqueNodes: ProxyNode[] = [];
        for (const node of parsed.nodes) {
          const key = this.computePreVaultDedupKey(node);
          if (seenKeys.has(key)) {
            continue;
          }
          seenKeys.add(key);
          uniqueNodes.push({ ...node, dedupKey: key });
        }
        nodesToImport = uniqueNodes;

        if (nodesToImport.length === 0) {
          if (sourceSecretId) {
            this.vault.deleteSecret(sourceSecretId);
          }
          return this.getProxiesState();
        }
      }

      const nowIso = new Date().toISOString();
      const sourceRecord: ProxySource = ProxySourceSchema.parse({
        id: sourceId,
        name: input.sourceName.trim(),
        kind: input.kind,
        nodeCount: nodesToImport.length,
        secretRefId: sourceSecretId,
        autoRefreshMinutes:
          input.kind === 'subscription-url' ? Math.max(0, Math.trunc(input.autoRefreshMinutes ?? 0)) : 0,
        lastRefreshError: null,
        subscriptionQuota,
        updatedAt: nowIso,
      });

      const sanitizedNodes = this.sanitizeImportedNodes(nodesToImport);
      const importedChains = this.collectValidatedImportedChains(parsed.chains, sanitizedNodes);

      this.store.mutate((draft) => {
        draft.proxySources.push(sourceRecord);
        draft.proxyNodes.push(...sanitizedNodes);
        for (const chain of importedChains) {
          const existingIdx = draft.proxyChains.findIndex((c) => c.id === chain.id);
          if (existingIdx >= 0) {
            draft.proxyChains[existingIdx] = chain;
          } else {
            draft.proxyChains.push(chain);
          }
        }
      });

      this.recordProxyCatalogHistory(sanitizedNodes, importedChains);
      await this.syncMihomoSidecarSafe();
      return this.getProxiesState();
    });
  }

  public async updateProxySource(rawInput: UpdateProxySourceInput): Promise<ProxiesStateSnapshot> {
    const input = UpdateProxySourceInputSchema.parse(rawInput);
    return this.runExclusiveForSource(input.sourceId, () =>
      this.withProxyPoolMutationLock(async () => {
        this.store.mutate((draft) => {
          const idx = draft.proxySources.findIndex((s) => s.id === input.sourceId);
          if (idx === -1) {
            throw new Error(`Proxy source "${input.sourceId}" not found.`);
          }
          const existing = draft.proxySources[idx]!;
          if (
            input.autoRefreshMinutes !== undefined &&
            input.autoRefreshMinutes > 0 &&
            existing.kind !== 'subscription-url'
          ) {
            throw new Error(
              `Auto-refresh interval can only be enabled on "subscription-url" proxy sources (got "${existing.kind}").`,
            );
          }
          const nextName = input.name !== undefined ? input.name.trim() : existing.name;
          if (!nextName) {
            throw new Error('Proxy source name cannot be empty.');
          }
          draft.proxySources[idx] = ProxySourceSchema.parse({
            ...existing,
            name: nextName,
            autoRefreshMinutes:
              input.autoRefreshMinutes !== undefined
                ? Math.max(0, Math.trunc(input.autoRefreshMinutes))
                : existing.autoRefreshMinutes,
            updatedAt: new Date().toISOString(),
          });
        });
        return this.getProxiesState();
      }),
    );
  }

  public async refreshProxySource(
    rawSourceId: string,
    options?: { deferActiveSessions?: boolean },
  ): Promise<RefreshProxySourceResult> {
    const deferActiveSessions = options?.deferActiveSessions === true;
    const { sourceId } = RefreshProxySourceInputSchema.parse({ sourceId: rawSourceId });
    return this.runExclusiveForSource(sourceId, async () => {
      const initialState = this.store.getState();
      const initialSource = initialState.proxySources.find((s) => s.id === sourceId);
      if (!initialSource) {
        throw new Error(`Proxy source "${sourceId}" not found.`);
      }
      if (initialSource.kind !== 'subscription-url') {
        throw new Error(
          `Proxy source "${initialSource.name}" (kind "${initialSource.kind}") is not a refreshable subscription URL source.`,
        );
      }

      const subscriptionUrl = initialSource.secretRefId
        ? (this.vault.getSecret(initialSource.secretRefId)?.trim() ?? null)
        : null;
      if (!subscriptionUrl) {
        throw new Error(
          `Proxy source "${initialSource.name}" is missing its encrypted subscription URL in SecretVault.`,
        );
      }

      const recordRefreshError = (err: unknown): void => {
        const msg = this.redactErrorForState(err instanceof Error ? err.message : String(err));
        try {
          this.store.mutate((draft) => {
            const target = draft.proxySources.find((s) => s.id === sourceId);
            if (target) {
              target.lastRefreshError = msg;
            }
          });
        } catch {
          // Ignore error persistence failure
        }
      };

      let fetched: { body: string; subscriptionUserinfoHeader: string | null };
      try {
        fetched = await this.fetchSubscriptionPayload(subscriptionUrl);
      } catch (err) {
        recordRefreshError(err);
        throw err;
      }

      const parsed = parseProxyContent({
        sourceId: initialSource.id,
        sourceName: initialSource.name,
        content: fetched.body,
      });

      if (parsed.nodes.length === 0) {
        const warningSuffix = parsed.warnings.length > 0 ? ` (${parsed.warnings.join('; ')})` : '';
        const emptyErr = new Error(
          `Subscription refresh for "${initialSource.name}" returned 0 supported proxy nodes; existing nodes were preserved.${warningSuffix}`,
        );
        recordRefreshError(emptyErr);
        throw emptyErr;
      }

      const parsedQuota =
        fetched.subscriptionUserinfoHeader !== null
          ? parseSubscriptionUserinfoHeader(fetched.subscriptionUserinfoHeader)
          : undefined;

      const preCommitState = this.store.getState();
      const latestSource = preCommitState.proxySources.find((s) => s.id === sourceId);
      if (!latestSource || latestSource.kind !== 'subscription-url') {
        throw new Error(`Proxy source "${sourceId}" was removed while refresh was in progress.`);
      }

      const existingSourceNodes = preCommitState.proxyNodes.filter((n) => n.sourceId === sourceId);
      const existingById = new Map<string, ProxyNode>(existingSourceNodes.map((n) => [n.id, n]));

      const reconciled = reconcileRefreshedSourceNodes({
        sourceId,
        existingSourceNodes,
        incomingParsedNodes: parsed.nodes,
      });

      const usedNodeIds = new Set<string>(
        preCommitState.proxyNodes.filter((n) => n.sourceId !== sourceId).map((n) => n.id),
      );
      const nextSourceNodes: ProxyNode[] = [];
      const changedNodeIds = new Set<string>();
      const secretsToWrite: Array<{ secretRefId: string; payload: string }> = [];
      const obsoleteSecretIds: string[] = [];

      let addedCount = 0;
      let updatedCount = 0;

      const parseExistingSecretRecord = (secretRefId: string | null): Record<string, unknown> => {
        if (!secretRefId) {
          return {};
        }
        try {
          const raw = this.vault.getSecret(secretRefId);
          if (!raw) {
            return {};
          }
          const decoded: unknown = JSON.parse(raw);
          return isPlainRecord(decoded) ? decoded : {};
        } catch {
          return {};
        }
      };

      for (const mergedNode of reconciled.mergedNodes) {
        const existing = existingById.get(mergedNode.id);
        const dedupKey = this.computePreVaultDedupKey(mergedNode);
        const { sanitizedOutbound, secretPayload } = extractNodeCredentialsForStorage(
          mergedNode.outboundConfig,
        );
        const hasNewSecrets = Object.keys(secretPayload).length > 0;

        if (existing) {
          usedNodeIds.add(existing.id);

          const existingSanitized = extractNodeCredentialsForStorage(
            existing.outboundConfig,
          ).sanitizedOutbound;
          const existingSecrets = parseExistingSecretRecord(existing.secretRefId);

          const sameEndpoint =
            existing.protocol === mergedNode.protocol &&
            existing.server.toLowerCase() === mergedNode.server.toLowerCase() &&
            existing.port === mergedNode.port;

          const connectionChanged =
            !sameEndpoint ||
            existing.tls !== mergedNode.tls ||
            (existing.sni ?? undefined) !== (mergedNode.sni ?? undefined) ||
            existing.skipCertVerify !== mergedNode.skipCertVerify ||
            existing.transport !== mergedNode.transport ||
            !areCanonicalValuesEqual(existingSanitized, sanitizedOutbound) ||
            !areCanonicalValuesEqual(existingSecrets, secretPayload);

          const nameChanged = existing.name !== mergedNode.name;

          if (connectionChanged || nameChanged) {
            updatedCount += 1;
            if (connectionChanged) {
              changedNodeIds.add(existing.id);
            }

            let nextSecretRefId = existing.secretRefId;
            if (connectionChanged) {
              nextSecretRefId = null;
              if (hasNewSecrets) {
                nextSecretRefId = `sec_${crypto.randomUUID()}`;
                secretsToWrite.push({
                  secretRefId: nextSecretRefId,
                  payload: JSON.stringify(secretPayload),
                });
              }
              if (existing.secretRefId) {
                obsoleteSecretIds.push(existing.secretRefId);
              }
            }

            nextSourceNodes.push(
              ProxyNodeSchema.parse({
                ...mergedNode,
                id: existing.id,
                sourceId,
                outboundConfig: sanitizedOutbound,
                dedupKey,
                secretRefId: nextSecretRefId,
                latencyMs: connectionChanged ? null : existing.latencyMs,
                lastError: connectionChanged ? null : existing.lastError,
                verifiedExitIp: connectionChanged ? null : existing.verifiedExitIp,
                verifiedCountryCode: connectionChanged ? null : existing.verifiedCountryCode,
                verifiedTimezone: connectionChanged ? null : existing.verifiedTimezone,
              }),
            );
          } else {
            nextSourceNodes.push({
              ...existing,
              outboundConfig: existingSanitized,
              dedupKey: existing.dedupKey ?? dedupKey,
            });
          }
        } else {
          addedCount += 1;
          let candidateId = mergedNode.id;
          while (usedNodeIds.has(candidateId)) {
            candidateId = `node-${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
          }
          usedNodeIds.add(candidateId);

          let nextSecretRefId: string | null = null;
          if (hasNewSecrets) {
            nextSecretRefId = `sec_${crypto.randomUUID()}`;
            secretsToWrite.push({
              secretRefId: nextSecretRefId,
              payload: JSON.stringify(secretPayload),
            });
          }

          nextSourceNodes.push(
            ProxyNodeSchema.parse({
              ...mergedNode,
              id: candidateId,
              sourceId,
              outboundConfig: sanitizedOutbound,
              dedupKey,
              secretRefId: nextSecretRefId,
              latencyMs: null,
              lastError: null,
              verifiedExitIp: null,
              verifiedCountryCode: null,
              verifiedTimezone: null,
            }),
          );
        }
      }

      const survivingNodeIdSet = new Set(nextSourceNodes.map((n) => n.id));
      const removedNodeIds = new Set<string>();
      let removedCount = 0;
      for (const existing of existingSourceNodes) {
        if (!survivingNodeIdSet.has(existing.id)) {
          removedCount += 1;
          removedNodeIds.add(existing.id);
          this.recordProxyCatalogHistory([existing], []);
          if (existing.secretRefId) {
            obsoleteSecretIds.push(existing.secretRefId);
          }
        }
      }

      const computeChainImpact = (chains: readonly ProxyChain[]) => {
        const broken = new Set<string>();
        const changed = new Set<string>();
        const touchingSource = new Set<string>();
        for (const chain of chains) {
          if (chain.hopNodeIds.some((hopId) => removedNodeIds.has(hopId))) {
            broken.add(chain.id);
          } else {
            if (chain.hopNodeIds.some((hopId) => survivingNodeIdSet.has(hopId))) {
              touchingSource.add(chain.id);
            }
            if (chain.hopNodeIds.some((hopId) => changedNodeIds.has(hopId))) {
              changed.add(chain.id);
            }
          }
        }
        return { broken, changed, touchingSource };
      };

      const isPrimaryRemoved = (profile: Profile, brokenChainIds: ReadonlySet<string>): boolean =>
        (profile.proxy.mode === 'node' &&
          profile.proxy.targetId !== null &&
          removedNodeIds.has(profile.proxy.targetId)) ||
        (profile.proxy.mode === 'chain' &&
          profile.proxy.targetId !== null &&
          brokenChainIds.has(profile.proxy.targetId));

      const isProfileRemoved = (profile: Profile, brokenChainIds: ReadonlySet<string>): boolean =>
        isPrimaryRemoved(profile, brokenChainIds) ||
        profileUsesTargetInEnabledOverrides(profile, removedNodeIds, brokenChainIds);

      const isProfileChanged = (profile: Profile, changedChainIds: ReadonlySet<string>): boolean =>
        (profile.proxy.mode === 'node' &&
          profile.proxy.targetId !== null &&
          changedNodeIds.has(profile.proxy.targetId)) ||
        (profile.proxy.mode === 'chain' &&
          profile.proxy.targetId !== null &&
          changedChainIds.has(profile.proxy.targetId)) ||
        profileUsesTargetInEnabledOverrides(profile, changedNodeIds, changedChainIds);

      const doesProfileUseSource = (
        profile: Profile,
        touchingChainIds: ReadonlySet<string>,
      ): boolean =>
        (profile.proxy.mode === 'node' &&
          profile.proxy.targetId !== null &&
          survivingNodeIdSet.has(profile.proxy.targetId)) ||
        (profile.proxy.mode === 'chain' &&
          profile.proxy.targetId !== null &&
          touchingChainIds.has(profile.proxy.targetId)) ||
        profile.proxy.standbyNodeIds.some((id) => survivingNodeIdSet.has(id)) ||
        profileUsesTargetInEnabledOverrides(profile, survivingNodeIdSet, touchingChainIds);

      // Tear down active profiles whose bound node or chain was REMOVED, or CHANGED when not deferring active sessions.
      // During background scheduled auto-refresh (deferActiveSessions=true), active profiles whose bound slot was preserved keep running non-disruptively and defer Mihomo restart until stop!
      const stopAffectedProfiles = async (): Promise<void> => {
        for (let pass = 0; pass < 3; pass += 1) {
          const liveState = this.store.getState();
          const { broken, changed } = computeChainImpact(liveState.proxyChains);
          const openWindowProfileIds = new Set(
            (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
          );
          const affectedActive = liveState.profiles.filter(
            (profile) =>
              (isProfileRemoved(profile, broken) ||
                (!deferActiveSessions && isProfileChanged(profile, changed))) &&
              (this.isProfileRuntimeBusy(profile.id) ||
                openWindowProfileIds.has(profile.id) ||
                Boolean(this.embeddedBrowserManager?.hasOpenTabs(profile.id))),
          );
          if (affectedActive.length === 0) {
            return;
          }
          for (const profile of affectedActive) {
            this.safeCloseVncPopout(profile.id);
            if (this.isProfileRuntimeBusy(profile.id)) {
              await this.stopProfileRuntime(profile.id);
            }
            if (this.embeddedBrowserManager?.hasOpenTabs(profile.id)) {
              await this.embeddedBrowserManager.closeProfileTabs(profile.id).catch(() => undefined);
            }
            if (openWindowProfileIds.has(profile.id)) {
              await this.isolatedWindowManager?.closeWindow(profile.id).catch(() => undefined);
            }
            this.syncPersistedActiveSessionCount(profile.id);
            this.lastEgressByProfile.delete(profile.id);
          }
        }
      };

      await stopAffectedProfiles();

      // Snapshot pre-refresh rehydrated nodes for any active running profile using this source BEFORE rotating vault secrets (when deferring active sessions)
      const preRefreshState = this.store.getState();
      const preRefreshOpenWindows = new Set(
        (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
      );
      const preRefreshChains = computeChainImpact(preRefreshState.proxyChains);
      const newlyFrozenByProfile = new Map<string, Map<string, ProxyNode>>();
      if (deferActiveSessions) {
        for (const profile of preRefreshState.profiles) {
          const isActive =
            this.isProfileRuntimeBusy(profile.id) ||
            preRefreshOpenWindows.has(profile.id) ||
            Boolean(this.embeddedBrowserManager?.hasOpenTabs(profile.id));
          if (
            isActive &&
            !isProfileRemoved(profile, preRefreshChains.broken) &&
            doesProfileUseSource(profile, preRefreshChains.touchingSource) &&
            !this.frozenActiveProfileNodes.has(profile.id)
          ) {
            const frozenMap = new Map<string, ProxyNode>();
            for (const exNode of existingSourceNodes) {
              frozenMap.set(
                exNode.id,
                rehydrateProxyNode(exNode, (secretId) => this.vault.getSecret(secretId), {
                  strict: false,
                }),
              );
            }
            newlyFrozenByProfile.set(profile.id, frozenMap);
          }
        }
      }

      const nowIso = new Date().toISOString();
      const writtenSecretIds: string[] = [];
      let preservedBindingsCount = 0;
      const deferredActiveProfileIds: string[] = [];

      try {
        for (const entry of secretsToWrite) {
          this.vault.putSecret(entry.payload, entry.secretRefId);
          writtenSecretIds.push(entry.secretRefId);
        }

        this.store.mutate((draft) => {
          const draftSource = draft.proxySources.find((s) => s.id === sourceId);
          if (!draftSource || draftSource.kind !== 'subscription-url') {
            throw new Error(`Proxy source "${sourceId}" was removed while refresh was in progress.`);
          }

          const {
            broken: liveBrokenChainIds,
            changed: liveChangedChainIds,
            touchingSource: liveTouchingChainIds,
          } = computeChainImpact(draft.proxyChains);
          for (const chain of draft.proxyChains) {
            if (liveBrokenChainIds.has(chain.id)) {
              setBoundedMapEntry(this.historicalProxyChainsById, chain.id, structuredClone(chain));
            }
          }

          draft.proxyNodes = [
            ...draft.proxyNodes.filter((n) => n.sourceId !== sourceId),
            ...nextSourceNodes,
          ];
          draft.proxyChains = draft.proxyChains.filter((c) => !liveBrokenChainIds.has(c.id));
          draftSource.nodeCount = nextSourceNodes.length;
          draftSource.lastRefreshError = null;
          if (parsedQuota !== undefined) {
            draftSource.subscriptionQuota = parsedQuota;
          }
          draftSource.updatedAt = nowIso;

          const liveOpenWindows = new Set(
            (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
          );
          preservedBindingsCount = 0;
          deferredActiveProfileIds.length = 0;

          for (const profile of draft.profiles) {
            if (removedNodeIds.size > 0 && profile.proxy.standbyNodeIds.length > 0) {
              profile.proxy.standbyNodeIds = profile.proxy.standbyNodeIds.filter(
                (id) => !removedNodeIds.has(id),
              );
            }
            if (
              (removedNodeIds.size > 0 || liveBrokenChainIds.size > 0) &&
              (profile.proxy.domainExitOverrides?.length ?? 0) > 0
            ) {
              // Only strip DISABLED dangling overrides; NEVER strip enabled overrides (must fail closed!).
              profile.proxy.domainExitOverrides = (profile.proxy.domainExitOverrides ?? []).filter(
                (ov) =>
                  ov.enabled ||
                  !(
                    (ov.targetMode === 'node' && removedNodeIds.has(ov.targetId)) ||
                    (ov.targetMode === 'chain' && liveBrokenChainIds.has(ov.targetId))
                  ),
              );
            }
            const primaryRemoved = isPrimaryRemoved(profile, liveBrokenChainIds);
            const brokenEnabledOverride = findFirstBrokenEnabledOverrideForTargets(
              profile,
              removedNodeIds,
              liveBrokenChainIds,
            );
            const removedBinding = primaryRemoved || brokenEnabledOverride !== null;
            const changedBinding = !removedBinding && isProfileChanged(profile, liveChangedChainIds);
            const usesSource = !removedBinding && doesProfileUseSource(profile, liveTouchingChainIds);
            const isActive =
              this.isProfileRuntimeBusy(profile.id) ||
              liveOpenWindows.has(profile.id) ||
              Boolean(this.embeddedBrowserManager?.hasOpenTabs(profile.id));

            if (
              !removedBinding &&
              ((profile.proxy.mode === 'node' &&
                profile.proxy.targetId !== null &&
                survivingNodeIdSet.has(profile.proxy.targetId)) ||
                (profile.proxy.mode === 'chain' &&
                  profile.proxy.targetId !== null &&
                  liveTouchingChainIds.has(profile.proxy.targetId)))
            ) {
              preservedBindingsCount += 1;
            }

            if (removedBinding) {
              this.safeCloseVncPopout(profile.id);
              if (primaryRemoved) {
                profile.proxy.targetId = null;
              }
              if (brokenEnabledOverride && !primaryRemoved) {
                profile.lastError = formatRemovedDomainOverrideError(brokenEnabledOverride);
              }
              profile.geo = buildClearedGeoAlignment(profile.geo.localeMode);
              profile.claudeAccount.activeSessionCount = this.getLiveSessionCount(profile.id);
              profile.updatedAt = nowIso;
              this.lastEgressByProfile.delete(profile.id);
              this.deferredMihomoSyncProfiles.delete(profile.id);
              this.frozenActiveProfileNodes.delete(profile.id);
              this.pendingEgressResetOnStop.delete(profile.id);
            } else if (deferActiveSessions && usesSource && isActive) {
              deferredActiveProfileIds.push(profile.id);
              this.deferredMihomoSyncProfiles.add(profile.id);
              const frozenMap = newlyFrozenByProfile.get(profile.id);
              if (frozenMap && !this.frozenActiveProfileNodes.has(profile.id)) {
                this.frozenActiveProfileNodes.set(profile.id, frozenMap);
              }
              if (changedBinding) {
                this.pendingEgressResetOnStop.add(profile.id);
              }
            } else if (changedBinding) {
              this.safeCloseVncPopout(profile.id);
              profile.geo = buildClearedGeoAlignment(profile.geo.localeMode);
              profile.claudeAccount.activeSessionCount = this.getLiveSessionCount(profile.id);
              profile.updatedAt = nowIso;
              this.lastEgressByProfile.delete(profile.id);
            }
          }
        });
      } catch (err) {
        for (const secretId of writtenSecretIds) {
          this.vault.deleteSecret(secretId);
        }
        throw err;
      }

      for (const obsoleteId of obsoleteSecretIds) {
        this.vault.deleteSecret(obsoleteId);
      }

      this.recordProxyCatalogHistory(nextSourceNodes, []);
      if (deferredActiveProfileIds.length === 0) {
        await this.syncMihomoSidecarSafe();
      }
      return {
        snapshot: await this.getProxiesState(),
        sourceId,
        addedCount,
        updatedCount,
        removedCount,
        preservedBindingsCount,
        deferredActiveProfileIds,
        warnings: parsed.warnings,
      };
    });
  }

  public async verifyAllProfilesEgress(
    rawInput?: VerifyAllProfilesEgressInput,
  ): Promise<VerifyAllProfilesEgressResult> {
    const input = VerifyAllProfilesEgressInputSchema.parse(rawInput ?? {});
    const allProfiles = this.store.getState().profiles;
    const targets: Array<{ profileId: string; profile: Profile | null }> = [];

    if (input.profileIds !== undefined) {
      const byId = new Map(allProfiles.map((p) => [p.id, p]));
      const seen = new Set<string>();
      for (const profileId of input.profileIds) {
        if (seen.has(profileId)) {
          continue;
        }
        seen.add(profileId);
        targets.push({ profileId, profile: byId.get(profileId) ?? null });
      }
    } else {
      for (const profile of allProfiles) {
        targets.push({ profileId: profile.id, profile });
      }
    }

    const results = new Array<BatchProfileEgressEntry>(targets.length);
    let nextIndex = 0;

    const worker = async (): Promise<void> => {
      while (true) {
        const index = nextIndex;
        nextIndex += 1;
        if (index >= targets.length) {
          return;
        }
        const target = targets[index]!;
        if (!target.profile) {
          results[index] = {
            profileId: target.profileId,
            profileName: target.profileId,
            status: 'failed',
            egress: null,
            reason: 'Profile not found.',
          };
          continue;
        }

        const profile = target.profile;
        if (profile.proxy.targetId === null) {
          results[index] = {
            profileId: profile.id,
            profileName: profile.name,
            status: 'skipped',
            egress: null,
            reason: 'No proxy node or chain bound',
          };
          continue;
        }

        try {
          const egress = await this.verifyProfileEgress(profile.id);
          const mountPaths = profile.authorizedMounts.map((m) => m.hostPath);
          const safeEgress: EgressCheckResult =
            egress.error !== null
              ? { ...egress, error: this.redactErrorForState(egress.error, mountPaths) }
              : egress;
          const countryMismatch = Boolean(
            profile.proxy.expectedCountryCode &&
              safeEgress.countryCode !== profile.proxy.expectedCountryCode,
          );
          if (safeEgress.ok && Boolean(safeEgress.timezone) && !countryMismatch) {
            results[index] = {
              profileId: profile.id,
              profileName: profile.name,
              status: 'verified',
              egress: safeEgress,
            };
          } else {
            const rawReason =
              safeEgress.error ??
              (countryMismatch
                ? `Exit country mismatch: expected "${profile.proxy.expectedCountryCode}", got "${safeEgress.countryCode ?? 'UNKNOWN'}".`
                : !safeEgress.timezone
                  ? 'Proxy exit verification returned no valid IANA timezone.'
                  : 'Proxy egress verification failed.');
            results[index] = {
              profileId: profile.id,
              profileName: profile.name,
              status: 'failed',
              egress: safeEgress,
              reason: this.redactErrorForState(rawReason, mountPaths),
            };
          }
        } catch (err) {
          const rawReason = err instanceof Error ? err.message : String(err);
          results[index] = {
            profileId: profile.id,
            profileName: profile.name,
            status: 'failed',
            egress: null,
            reason: this.redactErrorForState(
              rawReason,
              profile.authorizedMounts.map((m) => m.hostPath),
            ),
          };
        }
      }
    };

    const workerCount = Math.min(BATCH_EGRESS_MAX_CONCURRENCY, targets.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    let verifiedCount = 0;
    let failedCount = 0;
    let skippedCount = 0;
    for (const entry of results) {
      if (entry.status === 'verified') {
        verifiedCount += 1;
      } else if (entry.status === 'failed') {
        failedCount += 1;
      } else {
        skippedCount += 1;
      }
    }

    return {
      checkedAt: new Date().toISOString(),
      total: results.length,
      verifiedCount,
      failedCount,
      skippedCount,
      results,
    };
  }

  public async discoverLocalProxyClients(): Promise<LocalProxyClientDiscovery[]> {
    const discovered = discoverLocalProxyClientsCore({ homeDir: this.homeDir });
    this.discoveredLocalClients.clear();
    for (const item of discovered) {
      this.discoveredLocalClients.set(item.id, item);
    }
    return discovered;
  }

  public async importLocalProxyClient(rawClientId: string): Promise<ProxiesStateSnapshot> {
    const clientId = ClientIdSchema.parse(rawClientId);
    return this.runExclusiveProxyPoolMutation(async () => {
      if (this.discoveredLocalClients.size === 0) {
        await this.discoverLocalProxyClients();
      }

      const item = this.discoveredLocalClients.get(clientId);
      if (!item) {
        throw new Error(
          `Discovered local proxy client "${clientId}" was not found. Run discovery before importing.`,
        );
      }
      if (!item.importable) {
        throw new Error(
          item.reason ??
            `Local proxy client "${item.clientName} — ${item.profileName}" is not importable.`,
        );
      }

      const readResult = readDiscoveredProxyClientContent(item);
      const sourceId = `src_${crypto.randomUUID()}`;
      const sourceName = `${item.clientName} — ${item.profileName}`.slice(0, 80);

      const parsed = parseProxyContent({
        sourceId,
        sourceName,
        content: readResult.content,
        baseDir: path.dirname(item.configPath),
        entryFilePath: item.configPath,
      });

      if (parsed.nodes.length === 0) {
        const warningSuffix = parsed.warnings.length > 0 ? ` (${parsed.warnings.join('; ')})` : '';
        throw new Error(
          `No supported proxy nodes found in local client config "${sourceName}".${warningSuffix}`,
        );
      }

      const nowIso = new Date().toISOString();
      const sourceRecord: ProxySource = ProxySourceSchema.parse({
        id: sourceId,
        name: sourceName,
        kind: 'local-client',
        nodeCount: parsed.nodes.length,
        secretRefId: null,
        updatedAt: nowIso,
      });

      const sanitizedNodes = this.sanitizeImportedNodes(parsed.nodes);
      const importedChains = this.collectValidatedImportedChains(parsed.chains, sanitizedNodes);

      this.store.mutate((draft) => {
        draft.proxySources.push(sourceRecord);
        draft.proxyNodes.push(...sanitizedNodes);
        for (const chain of importedChains) {
          const existingIdx = draft.proxyChains.findIndex((c) => c.id === chain.id);
          if (existingIdx >= 0) {
            draft.proxyChains[existingIdx] = chain;
          } else {
            draft.proxyChains.push(chain);
          }
        }
      });

      this.recordProxyCatalogHistory(sanitizedNodes, importedChains);
      await this.syncMihomoSidecarSafe();
      return this.getProxiesState();
    });
  }

  public async getMihomoInstallInfo(): Promise<MihomoInstallInfo> {
    return getMihomoInstallInfoCore({
      workDir: path.join(this.dataDir, 'mihomo'),
      binaryPath: this.mihomo.findBinaryPath(),
    });
  }

  public async installMihomoBinary(
    rawInput?: InstallMihomoInput,
  ): Promise<MihomoInstallResult> {
    if (this.isShuttingDown) {
      throw new Error('Cannot install Mihomo binary while DeckService is shutting down.');
    }
    if (this.installingMihomo) {
      throw new Error(
        'A Mihomo binary installation is already in progress. Wait for the current installation to complete.',
      );
    }

    const input = InstallMihomoInputSchema.parse(rawInput ?? {});

    // Refuse replacing the Mihomo binary while any profile runtime is active or any isolated window is open.
    const currentState = this.store.getState();
    const hasRunningRuntime = currentState.profiles.some((p) =>
      this.isProfileRuntimeBusy(p.id),
    );
    const hasOpenIsolatedWindow = (this.isolatedWindowManager?.listOpen().length ?? 0) > 0;
    const hasOpenEmbeddedTabs = (this.embeddedBrowserManager?.listActiveProfileIds().length ?? 0) > 0;
    if (hasRunningRuntime || hasOpenIsolatedWindow || hasOpenEmbeddedTabs) {
      throw new Error(
        'Cannot install or replace the Mihomo binary while a profile runtime is running or an isolated window is open. Stop all running profiles and close all isolated windows first.',
      );
    }

    // Validate downloadUrl and mandatory expectedSha256 (or pinned release spec) BEFORE stopping the live sidecar.
    if (input.downloadUrl !== undefined) {
      const rawUrl = input.downloadUrl.trim();
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(rawUrl);
      } catch {
        throw new Error(`Invalid Mihomo download URL "${rawUrl}".`);
      }
      assertAllowedMihomoDownloadUrl(parsedUrl, false, false, rawUrl);
      if (process.platform !== 'win32' && parsedUrl.pathname.toLowerCase().endsWith('.zip')) {
        throw new Error(
          `ZIP archives are not supported by installMihomoBinary on platform "${process.platform}"; supply a .gz archive or raw mihomo executable URL.`,
        );
      }
    }

    const trimmedSha = input.expectedSha256?.trim() ?? '';
    let installOptions: Parameters<typeof installMihomoBinaryCore>[0];
    if (input.usePinnedOfficialRelease === true) {
      if (input.downloadUrl !== undefined && !trimmedSha) {
        throw new Error(
          'Cannot combine custom downloadUrl with usePinnedOfficialRelease without an explicit expectedSha256.',
        );
      }
      let effectiveDownloadUrl = input.downloadUrl;
      let effectiveSha256 = trimmedSha;
      if (!effectiveDownloadUrl || !effectiveSha256) {
        const pinned = resolvePinnedMihomoReleaseSpec(process.platform, process.arch);
        if (!pinned) {
          throw new Error(
            `No pinned official Mihomo release is configured for platform "${process.platform}" and arch "${process.arch}".`,
          );
        }
        effectiveDownloadUrl = effectiveDownloadUrl ?? pinned.downloadUrl;
        effectiveSha256 = effectiveSha256 || pinned.sha256;
      }
      installOptions = {
        workDir: path.join(this.dataDir, 'mihomo'),
        usePinnedOfficialRelease: true,
        downloadUrl: effectiveDownloadUrl,
        expectedSha256: effectiveSha256,
      };
    } else {
      if (!/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
        throw new Error(
          'Mihomo binary installation requires a valid 64-character hexadecimal expectedSha256 digest (fail-closed).',
        );
      }
      installOptions = {
        workDir: path.join(this.dataDir, 'mihomo'),
        downloadUrl: input.downloadUrl,
        expectedSha256: trimmedSha,
      };
    }

    this.installingMihomo = true;
    try {
      const wasRunning = this.mihomo.isRunning();
      if (wasRunning) {
        await this.mihomo.stop();
      }
      if (this.isShuttingDown) {
        throw new Error('Cannot install Mihomo binary while DeckService is shutting down.');
      }
      try {
        const result = await this.installMihomoFn(installOptions);
        if (result.installed && !this.isShuttingDown) {
          await this.syncMihomoSidecarSafe();
        }
        return result;
      } catch (err) {
        if (wasRunning && !this.isShuttingDown) {
          await this.syncMihomoSidecarSafe();
        }
        throw err;
      }
    } finally {
      this.installingMihomo = false;
    }
  }

  public async updateClaudeAccountMeta(
    rawInput: UpdateClaudeAccountMetaInput,
  ): Promise<Profile> {
    const input = UpdateClaudeAccountMetaInputSchema.parse(rawInput);
    if (input.activeSessionCount !== undefined) {
      this.managedSessionCounts.delete(input.profileId);
    }

    return this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === input.profileId);
      if (idx === -1) {
        throw new Error(`Profile "${input.profileId}" not found.`);
      }
      const existing = draft.profiles[idx]!;
      const currentMeta = existing.claudeAccount;

      const nextPlan =
        input.plan !== undefined
          ? input.plan === null
            ? null
            : input.plan.trim() || null
          : currentMeta.plan;

      const updated = ProfileSchema.parse({
        ...existing,
        claudeAccount: {
          ...currentMeta,
          email: input.email !== undefined ? input.email : currentMeta.email,
          plan: nextPlan,
          desktopAuthorized: input.desktopAuthorized ?? currentMeta.desktopAuthorized,
          codeAuthorized: input.codeAuthorized ?? currentMeta.codeAuthorized,
          autoDispatch: input.autoDispatch ?? currentMeta.autoDispatch,
          priority: input.priority ?? currentMeta.priority,
          fiveHourUsagePercent: input.fiveHourUsagePercent ?? currentMeta.fiveHourUsagePercent,
          sevenDayUsagePercent: input.sevenDayUsagePercent ?? currentMeta.sevenDayUsagePercent,
          quotaResetAt:
            input.quotaResetAt !== undefined ? input.quotaResetAt : currentMeta.quotaResetAt,
          rateLimitedUntil:
            input.rateLimitedUntil !== undefined
              ? input.rateLimitedUntil
              : currentMeta.rateLimitedUntil,
          lastTelemetryAt:
            input.lastTelemetryAt !== undefined
              ? input.lastTelemetryAt
              : currentMeta.lastTelemetryAt,
          telemetrySource: input.telemetrySource ?? currentMeta.telemetrySource,
          activeSessionCount: input.activeSessionCount ?? currentMeta.activeSessionCount,
        },
        updatedAt: new Date().toISOString(),
      });

      draft.profiles[idx] = updated;
      return updated;
    });
  }

  public ingestAccountTelemetrySignal(signal: {
    profileId: string;
    email?: string | null;
    plan?: string | null;
    desktopAuthorized?: boolean;
    codeAuthorized?: boolean;
    fiveHourUsagePercent?: number;
    sevenDayUsagePercent?: number;
    quotaResetAt?: string | null;
    rateLimitedUntil?: string | null;
    source: AccountTelemetrySource;
  }): Profile | null {
    if (this.isShuttingDown || this.pendingProfileDeletions.has(signal.profileId)) {
      return null;
    }
    const existing = this.store.getState().profiles.find((p) => p.id === signal.profileId);
    if (!existing) {
      return null;
    }

    const cur = existing.claudeAccount;
    const clampPct = (val: number | undefined, fallback: number): number => {
      if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
      return Math.min(100, Math.max(0, Math.round(val * 100) / 100));
    };
    const sanitizeIsoOrNull = (
      val: string | null | undefined,
      fallback: string | null,
    ): string | null => {
      if (val === undefined) return fallback;
      if (val === null) return null;
      const ms = Date.parse(val);
      return Number.isFinite(ms) ? new Date(ms).toISOString() : fallback;
    };

    const nextEmail =
      signal.email !== undefined &&
      signal.email !== null &&
      /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(signal.email.trim())
        ? signal.email.trim()
        : cur.email;
    const nextPlan =
      signal.plan !== undefined && signal.plan !== null && signal.plan.trim().length > 0
        ? signal.plan.trim().slice(0, 64)
        : cur.plan;
    const nextDesktopAuth = signal.desktopAuthorized ?? cur.desktopAuthorized;
    const nextCodeAuth = signal.codeAuthorized ?? cur.codeAuthorized;
    const next5h = clampPct(signal.fiveHourUsagePercent, cur.fiveHourUsagePercent);
    const next7d = clampPct(signal.sevenDayUsagePercent, cur.sevenDayUsagePercent);
    const nextQuotaReset = sanitizeIsoOrNull(signal.quotaResetAt, cur.quotaResetAt);
    const nextRateLimitedUntil = sanitizeIsoOrNull(signal.rateLimitedUntil, cur.rateLimitedUntil);

    const pctChanged = (prev: number, next: number): boolean =>
      Math.abs(next - prev) >= 0.5 ||
      (next === 100 && prev !== 100) ||
      (next === 0 && prev !== 0);

    const meaningfullyChanged =
      nextEmail !== cur.email ||
      nextPlan !== cur.plan ||
      nextDesktopAuth !== cur.desktopAuthorized ||
      nextCodeAuth !== cur.codeAuthorized ||
      pctChanged(cur.fiveHourUsagePercent, next5h) ||
      pctChanged(cur.sevenDayUsagePercent, next7d) ||
      nextQuotaReset !== cur.quotaResetAt ||
      nextRateLimitedUntil !== cur.rateLimitedUntil;

    if (!meaningfullyChanged) {
      return null;
    }

    const nowIso = new Date().toISOString();
    const updated = this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === signal.profileId);
      if (idx === -1) return null;
      const target = draft.profiles[idx]!;
      const nextProfile = ProfileSchema.parse({
        ...target,
        claudeAccount: {
          ...target.claudeAccount,
          email: nextEmail,
          plan: nextPlan,
          desktopAuthorized: nextDesktopAuth,
          codeAuthorized: nextCodeAuth,
          fiveHourUsagePercent: next5h,
          sevenDayUsagePercent: next7d,
          quotaResetAt: nextQuotaReset,
          rateLimitedUntil: nextRateLimitedUntil,
          lastTelemetryAt: nowIso,
          telemetrySource: signal.source,
        },
        updatedAt: nowIso,
      });
      draft.profiles[idx] = nextProfile;
      return nextProfile;
    });

    if (updated) {
      this.safeBroadcastState(`account-telemetry:${signal.profileId}`);
    }
    return updated;
  }

  public async handoffAccountSession(
    rawInput: HandoffAccountSessionInput,
  ): Promise<HandoffAccountSessionResult> {
    const input = HandoffAccountSessionInputSchema.parse(rawInput);
    const initialProfiles = this.store.getState().profiles;
    const sourceProfile = initialProfiles.find((p) => p.id === input.sourceProfileId);
    if (!sourceProfile) {
      throw new Error(`Source profile "${input.sourceProfileId}" not found.`);
    }

    let targetProfileId: string;
    if (input.targetProfileId !== undefined) {
      if (input.targetProfileId === sourceProfile.id) {
        throw new Error('Cannot hand off session to the same source profile.');
      }
      const explicitTarget = initialProfiles.find((p) => p.id === input.targetProfileId);
      if (!explicitTarget) {
        throw new Error(`Target profile "${input.targetProfileId}" not found.`);
      }
      targetProfileId = explicitTarget.id;
    } else {
      const decision = await this.dispatchNextClaudeAccount({
        strategy: input.strategy,
        excludeProfileIds: [sourceProfile.id],
      });
      if (!decision.selectedProfileId) {
        throw new Error(
          `No eligible standby Claude account available for session handoff: ${decision.reason}`,
        );
      }
      targetProfileId = decision.selectedProfileId;
    }

    if (targetProfileId === sourceProfile.id) {
      throw new Error('Cannot hand off session to the same source profile.');
    }

    const preCheckTarget = initialProfiles.find((p) => p.id === targetProfileId);
    if (!preCheckTarget) {
      throw new Error(`Target profile "${targetProfileId}" not found.`);
    }
    if (preCheckTarget.proxy.targetId === null) {
      throw new Error(
        `Cannot hand off session to target profile "${preCheckTarget.name}": no proxy node or chain is bound (fail-closed).`,
      );
    }
    if (
      preCheckTarget.status === 'error' ||
      this.runtimeManager.getStatus(preCheckTarget.id)?.status === 'error'
    ) {
      throw new Error(
        `Cannot hand off session to target profile "${preCheckTarget.name}": target profile is in error state.`,
      );
    }

    const mountPathsForScrub = [
      ...sourceProfile.authorizedMounts.map((m) => m.hostPath),
      ...preCheckTarget.authorizedMounts.map((m) => m.hostPath),
    ];

    let copiedMountCount = 0;
    const nowIso = new Date().toISOString();

    this.store.mutate((draft) => {
      const srcIdx = draft.profiles.findIndex((p) => p.id === sourceProfile.id);
      const tgtIdx = draft.profiles.findIndex((p) => p.id === targetProfileId);
      if (srcIdx === -1) {
        throw new Error(`Source profile "${sourceProfile.id}" not found.`);
      }
      if (tgtIdx === -1) {
        throw new Error(`Target profile "${targetProfileId}" not found.`);
      }
      const tgtCheck = draft.profiles[tgtIdx]!;
      if (tgtCheck.proxy.targetId === null) {
        throw new Error(
          `Cannot hand off session to target profile "${tgtCheck.name}": no proxy node or chain is bound (fail-closed).`,
        );
      }
      if (
        tgtCheck.status === 'error' ||
        this.runtimeManager.getStatus(tgtCheck.id)?.status === 'error'
      ) {
        throw new Error(
          `Cannot hand off session to target profile "${tgtCheck.name}": target profile is in error state.`,
        );
      }

      if (input.markSourceRateLimited) {
        const src = draft.profiles[srcIdx]!;
        draft.profiles[srcIdx] = ProfileSchema.parse({
          ...src,
          claudeAccount: {
            ...src.claudeAccount,
            fiveHourUsagePercent: 100,
            rateLimitedUntil:
              src.claudeAccount.rateLimitedUntil ??
              new Date(Date.now() + 60 * 60 * 1000).toISOString(),
            lastTelemetryAt: nowIso,
          },
          updatedAt: nowIso,
        });
      }

      if (input.copyAuthorizedMounts && !this.isProfileRuntimeBusy(targetProfileId)) {
        const src = draft.profiles[srcIdx]!;
        const tgt = draft.profiles[tgtIdx]!;
        const nextMounts: AuthorizedMount[] = [];
        for (const existingMount of tgt.authorizedMounts) {
          const checked = validateAuthorizedMount(
            {
              hostPath: existingMount.hostPath,
              guestAlias: existingMount.guestAlias,
              readOnly: existingMount.readOnly,
            },
            nextMounts,
            { homeDir: this.homeDir, id: existingMount.id },
          );
          nextMounts.push(checked);
        }

        for (const srcMount of src.authorizedMounts) {
          if (nextMounts.length >= 16) {
            break;
          }
          const alreadyPresent = nextMounts.some(
            (m) => m.hostPath === srcMount.hostPath || m.guestAlias === srcMount.guestAlias,
          );
          if (alreadyPresent) {
            continue;
          }
          try {
            const checked = validateAuthorizedMount(
              {
                hostPath: srcMount.hostPath,
                guestAlias: srcMount.guestAlias,
                readOnly: srcMount.readOnly,
              },
              nextMounts,
              { homeDir: this.homeDir },
            );
            nextMounts.push(checked);
            copiedMountCount += 1;
          } catch {
            // Skip any mount that fails clean-room validation or overlaps on target
          }
        }

        if (copiedMountCount > 0) {
          draft.profiles[tgtIdx] = ProfileSchema.parse({
            ...tgt,
            authorizedMounts: nextMounts,
            updatedAt: nowIso,
          });
        }
      }
    });

    // Clean-room prompt construction: NEVER copy cookies, OAuth tokens, secrets, or machineId!
    const rawExplicitSummary = input.contextSummary.trim();
    let stagedPromptText = '';
    if (rawExplicitSummary.length > 0) {
      stagedPromptText = this.scrubCleanRoomHandoffText(
        rawExplicitSummary,
        mountPathsForScrub,
        sourceProfile,
      );
    } else {
      const stream = this.translationService.getProfileStream(sourceProfile.id);
      const recentSettled = stream.blocks
        .filter((b) => b.status !== 'translating' && b.originalText.trim().length > 0)
        .slice(-4);
      if (recentSettled.length > 0) {
        const lines = ['Continue the task from the following clean-room context summary:', ''];
        for (const block of recentSettled) {
          const roleLabel = block.direction === 'input' ? 'User' : 'Assistant';
          const scrubbed = this.scrubCleanRoomHandoffText(
            block.originalText.trim(),
            mountPathsForScrub,
            sourceProfile,
          );
          lines.push(`[${roleLabel}] ${scrubbed}`);
        }
        stagedPromptText = lines.join('\n');
      }
    }

    if (input.launchTargetSurface === 'isolated-web') {
      await this.openIsolatedWindow({ profileId: targetProfileId, target: 'claude-web' });
    } else if (
      input.launchTargetSurface === 'claude-desktop' ||
      input.launchTargetSurface === 'claude-code'
    ) {
      await this.startProfileRuntime(targetProfileId);
      await this.openWorkbenchSurface(targetProfileId, input.launchTargetSurface);
    }

    const latestTarget = this.store.getState().profiles.find((p) => p.id === targetProfileId);
    if (!latestTarget) {
      throw new Error(`Target profile "${targetProfileId}" not found after handoff.`);
    }

    this.safeBroadcastState(`account-handoff:${sourceProfile.id}->${targetProfileId}`);

    return HandoffAccountSessionResultSchema.parse({
      sourceProfileId: sourceProfile.id,
      targetProfileId: latestTarget.id,
      targetProfileName: latestTarget.name,
      copiedMountCount,
      stagedPromptText,
      launchedSurface: input.launchTargetSurface,
      handedOffAt: nowIso,
    });
  }

  public async dispatchNextClaudeAccount(
    rawInput?: Partial<DispatchAccountInput>,
  ): Promise<AccountDispatchDecision> {
    const input = DispatchAccountInputSchema.parse(rawInput ?? {});
    const profiles = await this.listProfiles();
    return selectNextClaudeAccount(profiles, input);
  }

  public async addManualProxy(rawInput: AddManualProxyInput): Promise<ProxiesStateSnapshot> {
    const input = AddManualProxyInputSchema.parse(rawInput);
    return this.runExclusiveProxyPoolMutation(async () => {
      let persistedManualNode: ProxyNode | null = null;
      this.store.mutate((draft) => {
        let manualSource = draft.proxySources.find((s) => s.kind === 'manual');
        const nowIso = new Date().toISOString();

        if (!manualSource) {
          manualSource = ProxySourceSchema.parse({
            id: 'src_manual_default',
            name: 'Manual Nodes',
            kind: 'manual',
            nodeCount: 0,
            secretRefId: null,
            updatedAt: nowIso,
          });
          draft.proxySources.push(manualSource);
        }

        const createdNode = createManualProxyNode(manualSource.id, input);
        const dedupKey = this.computePreVaultDedupKey(createdNode, {
          username: input.username,
          password: input.password,
          privateKey: input.privateKeyPem,
        });
        const { sanitizedOutbound, secretPayload } = extractNodeCredentialsForStorage(
          createdNode.outboundConfig,
        );
        if (input.privateKeyPem && secretPayload['private-key'] === undefined) {
          secretPayload['private-key'] = input.privateKeyPem;
        }
        if (
          input.password &&
          secretPayload.password === undefined &&
          secretPayload.uuid === undefined
        ) {
          secretPayload.password = input.password;
        }
        const secretRefId =
          Object.keys(secretPayload).length > 0
            ? this.vault.putSecret(
                JSON.stringify(secretPayload),
                createdNode.secretRefId ?? undefined,
              )
            : null;

        persistedManualNode = ProxyNodeSchema.parse({
          ...createdNode,
          outboundConfig: sanitizedOutbound,
          dedupKey,
          secretRefId,
        });
        draft.proxyNodes.push(persistedManualNode);

        manualSource.nodeCount = draft.proxyNodes.filter(
          (n) => n.sourceId === manualSource!.id,
        ).length;
        manualSource.updatedAt = nowIso;
      });

      if (persistedManualNode) {
        this.recordProxyCatalogHistory([persistedManualNode], []);
      }
      await this.syncMihomoSidecarSafe();
      return this.getProxiesState();
    });
  }

  public async deleteProxySource(rawSourceId: string): Promise<ProxiesStateSnapshot> {
    const sourceId = BoundedEntityIdSchema.parse(rawSourceId);
    return this.runExclusiveForSource(sourceId, () =>
      this.withProxyPoolMutationLock(async () => {
        const initialState = this.store.getState();
        const initialSource = initialState.proxySources.find((s) => s.id === sourceId);
        if (!initialSource) {
          throw new Error(`Proxy source "${sourceId}" not found.`);
        }

        const isProfileAffectedBySource = (
          profile: Profile,
          state: { proxyNodes: readonly ProxyNode[]; proxyChains: readonly ProxyChain[] },
        ): boolean => {
          const removedNodeIds = new Set(
            state.proxyNodes.filter((n) => n.sourceId === sourceId).map((n) => n.id),
          );
          const removedChainIds = new Set(
            state.proxyChains
              .filter((chain) => chain.hopNodeIds.some((hopId) => removedNodeIds.has(hopId)))
              .map((chain) => chain.id),
          );
          return (
            (profile.proxy.mode === 'node' &&
              profile.proxy.targetId !== null &&
              removedNodeIds.has(profile.proxy.targetId)) ||
            (profile.proxy.mode === 'chain' &&
              profile.proxy.targetId !== null &&
              removedChainIds.has(profile.proxy.targetId)) ||
            profileUsesTargetInEnabledOverrides(profile, removedNodeIds, removedChainIds)
          );
        };

        await this.stopAffectedProfilesLoop(isProfileAffectedBySource);

        const secretIdsToRemove: string[] = [];
        this.store.mutate((draft) => {
          const source = draft.proxySources.find((s) => s.id === sourceId);
          if (!source) {
            throw new Error(`Proxy source "${sourceId}" not found.`);
          }

          const removedNodeIds = new Set(
            draft.proxyNodes.filter((n) => n.sourceId === sourceId).map((n) => n.id),
          );
          const previewBrokenChainIds = new Set(
            draft.proxyChains
              .filter((chain) => chain.hopNodeIds.some((hopId) => removedNodeIds.has(hopId)))
              .map((chain) => chain.id),
          );

          this.assertNoAffectedProfilesBusy(
            draft.profiles,
            (profile) =>
              (profile.proxy.mode === 'node' &&
                profile.proxy.targetId !== null &&
                removedNodeIds.has(profile.proxy.targetId)) ||
              (profile.proxy.mode === 'chain' &&
                profile.proxy.targetId !== null &&
                previewBrokenChainIds.has(profile.proxy.targetId)) ||
              profileUsesTargetInEnabledOverrides(profile, removedNodeIds, previewBrokenChainIds),
            'proxy source deletion',
          );

          if (source.secretRefId) {
            secretIdsToRemove.push(source.secretRefId);
          }
          for (const node of draft.proxyNodes) {
            if (node.sourceId === sourceId) {
              this.recordProxyCatalogHistory([node], []);
              if (node.secretRefId) {
                secretIdsToRemove.push(node.secretRefId);
              }
            }
          }

          draft.proxySources = draft.proxySources.filter((s) => s.id !== sourceId);
          draft.proxyNodes = draft.proxyNodes.filter((n) => n.sourceId !== sourceId);

          const removedChainIds = new Set<string>();
          draft.proxyChains = draft.proxyChains.filter((chain) => {
            const broken = chain.hopNodeIds.some((hopId) => removedNodeIds.has(hopId));
            if (broken) {
              removedChainIds.add(chain.id);
              setBoundedMapEntry(this.historicalProxyChainsById, chain.id, structuredClone(chain));
            }
            return !broken;
          });

          const nowIso = new Date().toISOString();
          for (const profile of draft.profiles) {
            if (removedNodeIds.size > 0 && profile.proxy.standbyNodeIds.length > 0) {
              const filteredStandbys = profile.proxy.standbyNodeIds.filter(
                (id) => !removedNodeIds.has(id),
              );
              if (filteredStandbys.length !== profile.proxy.standbyNodeIds.length) {
                profile.proxy.standbyNodeIds = filteredStandbys;
                profile.updatedAt = nowIso;
              }
            }
            if (
              (removedNodeIds.size > 0 || removedChainIds.size > 0) &&
              (profile.proxy.domainExitOverrides?.length ?? 0) > 0
            ) {
              // Only strip DISABLED dangling overrides; NEVER strip enabled overrides (must fail closed!).
              const filteredOverrides = (profile.proxy.domainExitOverrides ?? []).filter(
                (ov) =>
                  ov.enabled ||
                  !(
                    (ov.targetMode === 'node' && removedNodeIds.has(ov.targetId)) ||
                    (ov.targetMode === 'chain' && removedChainIds.has(ov.targetId))
                  ),
              );
              if (filteredOverrides.length !== (profile.proxy.domainExitOverrides?.length ?? 0)) {
                profile.proxy.domainExitOverrides = filteredOverrides;
                profile.updatedAt = nowIso;
              }
            }
            const primaryRemoved =
              (profile.proxy.mode === 'node' &&
                profile.proxy.targetId !== null &&
                removedNodeIds.has(profile.proxy.targetId)) ||
              (profile.proxy.mode === 'chain' &&
                profile.proxy.targetId !== null &&
                removedChainIds.has(profile.proxy.targetId));
            const brokenEnabledOverride = findFirstBrokenEnabledOverrideForTargets(
              profile,
              removedNodeIds,
              removedChainIds,
            );
            if (primaryRemoved || brokenEnabledOverride) {
              this.safeCloseVncPopout(profile.id);
              if (primaryRemoved) {
                profile.proxy.targetId = null;
              }
              if (brokenEnabledOverride && !primaryRemoved) {
                profile.lastError = formatRemovedDomainOverrideError(brokenEnabledOverride);
              }
              profile.geo = buildClearedGeoAlignment(profile.geo.localeMode);
              profile.claudeAccount.activeSessionCount = this.getLiveSessionCount(profile.id);
              profile.updatedAt = nowIso;
              this.lastEgressByProfile.delete(profile.id);
              this.deferredMihomoSyncProfiles.delete(profile.id);
              this.frozenActiveProfileNodes.delete(profile.id);
              this.pendingEgressResetOnStop.delete(profile.id);
            }
          }

          if (removedNodeIds.size > 0) {
            for (const [frozenProfileId, frozenNodeMap] of this.frozenActiveProfileNodes.entries()) {
              for (const removedId of removedNodeIds) {
                frozenNodeMap.delete(removedId);
              }
              if (frozenNodeMap.size === 0) {
                this.frozenActiveProfileNodes.delete(frozenProfileId);
                this.deferredMihomoSyncProfiles.delete(frozenProfileId);
                this.pendingEgressResetOnStop.delete(frozenProfileId);
              }
            }
          }
        });

        for (const secretId of secretIdsToRemove) {
          this.vault.deleteSecret(secretId);
        }

        await this.syncMihomoSidecarSafe();
        return this.getProxiesState();
      }),
    );
  }

  public async saveProxyChain(rawInput: SaveProxyChainInput): Promise<ProxiesStateSnapshot> {
    const input = SaveProxyChainInputSchema.parse(rawInput);
    const uniqueHops = new Set(input.hopNodeIds);
    if (uniqueHops.size !== input.hopNodeIds.length) {
      throw new Error('Proxy chain cannot contain duplicate hop nodes (self-loop forbidden).');
    }

    return this.withProxyPoolMutationLock(async () => {
      const initialState = this.store.getState();
      const initialNodeById = new Map(initialState.proxyNodes.map((n) => [n.id, n]));
      const initialHopNodes: ProxyNode[] = [];
      for (const hopId of input.hopNodeIds) {
        const hopNode = initialNodeById.get(hopId);
        if (!hopNode) {
          throw new Error(`Proxy node "${hopId}" in chain does not exist.`);
        }
        initialHopNodes.push(hopNode);
      }
      const initialCompat = validateProxyChainCompatibility(initialHopNodes);
      if (!initialCompat.valid) {
        throw new Error(initialCompat.reason ?? 'Incompatible proxy chain configuration.');
      }

      const trimmedChainId = input.id?.trim() || null;
      const areChainHopsMutated = (state: { proxyChains: readonly ProxyChain[] }): boolean => {
        if (!trimmedChainId) {
          return false;
        }
        const existingChain = state.proxyChains.find((c) => c.id === trimmedChainId);
        return (
          existingChain !== undefined &&
          (existingChain.hopNodeIds.length !== input.hopNodeIds.length ||
            existingChain.hopNodeIds.some((hopId, idx) => hopId !== input.hopNodeIds[idx]))
        );
      };

      const emptyNodeIdSet = new Set<string>();
      const mutatedChainIdSet = trimmedChainId ? new Set([trimmedChainId]) : new Set<string>();

      if (trimmedChainId) {
        await this.stopAffectedProfilesLoop(
          (profile, state) =>
            areChainHopsMutated(state) &&
            ((profile.proxy.mode === 'chain' && profile.proxy.targetId === trimmedChainId) ||
              profileUsesTargetInEnabledOverrides(profile, emptyNodeIdSet, mutatedChainIdSet)),
        );
      }

      let savedChain: ProxyChain | null = null;
      this.store.mutate((draft) => {
        const draftNodeById = new Map(draft.proxyNodes.map((n) => [n.id, n]));
        const draftHopNodes: ProxyNode[] = [];
        for (const hopId of input.hopNodeIds) {
          const hopNode = draftNodeById.get(hopId);
          if (!hopNode) {
            throw new Error(`Proxy node "${hopId}" in chain does not exist.`);
          }
          draftHopNodes.push(hopNode);
        }
        const draftCompat = validateProxyChainCompatibility(draftHopNodes);
        if (!draftCompat.valid) {
          throw new Error(draftCompat.reason ?? 'Incompatible proxy chain configuration.');
        }

        const liveHopsChanged = areChainHopsMutated(draft);
        if (liveHopsChanged && trimmedChainId) {
          this.assertNoAffectedProfilesBusy(
            draft.profiles,
            (profile) =>
              (profile.proxy.mode === 'chain' && profile.proxy.targetId === trimmedChainId) ||
              profileUsesTargetInEnabledOverrides(profile, emptyNodeIdSet, mutatedChainIdSet),
            'proxy chain update',
          );
        }

        const chainRecord = ProxyChainSchema.parse({
          id: trimmedChainId || `chain_${crypto.randomUUID()}`,
          name: input.name.trim(),
          hopNodeIds: input.hopNodeIds,
        });
        savedChain = chainRecord;

        const existingIdx = draft.proxyChains.findIndex((c) => c.id === chainRecord.id);
        if (existingIdx >= 0) {
          draft.proxyChains[existingIdx] = chainRecord;
        } else {
          draft.proxyChains.push(chainRecord);
        }

        if (liveHopsChanged && trimmedChainId) {
          const nowIso = new Date().toISOString();
          for (const profile of draft.profiles) {
            if (
              (profile.proxy.mode === 'chain' && profile.proxy.targetId === trimmedChainId) ||
              profileUsesTargetInEnabledOverrides(profile, emptyNodeIdSet, mutatedChainIdSet)
            ) {
              this.safeCloseVncPopout(profile.id);
              profile.geo = buildClearedGeoAlignment(profile.geo.localeMode);
              profile.claudeAccount.activeSessionCount = this.getLiveSessionCount(profile.id);
              profile.updatedAt = nowIso;
              this.lastEgressByProfile.delete(profile.id);
            }
          }
        }
      });

      if (savedChain) {
        setBoundedMapEntry(
          this.historicalProxyChainsById,
          (savedChain as ProxyChain).id,
          structuredClone(savedChain),
        );
      }
      await this.syncMihomoSidecarSafe();
      return this.getProxiesState();
    });
  }

  public async deleteProxyChain(rawChainId: string): Promise<ProxiesStateSnapshot> {
    const chainId = BoundedEntityIdSchema.parse(rawChainId);
    const emptyNodeIdSet = new Set<string>();
    const removedChainIdSet = new Set([chainId]);
    return this.withProxyPoolMutationLock(async () => {
      await this.stopAffectedProfilesLoop(
        (profile) =>
          (profile.proxy.mode === 'chain' && profile.proxy.targetId === chainId) ||
          profileUsesTargetInEnabledOverrides(profile, emptyNodeIdSet, removedChainIdSet),
      );

      this.store.mutate((draft) => {
        this.assertNoAffectedProfilesBusy(
          draft.profiles,
          (profile) =>
            (profile.proxy.mode === 'chain' && profile.proxy.targetId === chainId) ||
            profileUsesTargetInEnabledOverrides(profile, emptyNodeIdSet, removedChainIdSet),
          'proxy chain deletion',
        );

        for (const chain of draft.proxyChains) {
          if (chain.id === chainId) {
            setBoundedMapEntry(this.historicalProxyChainsById, chain.id, structuredClone(chain));
          }
        }
        draft.proxyChains = draft.proxyChains.filter((c) => c.id !== chainId);
        const nowIso = new Date().toISOString();
        for (const profile of draft.profiles) {
          if ((profile.proxy.domainExitOverrides?.length ?? 0) > 0) {
            // Only strip DISABLED dangling overrides; NEVER strip enabled overrides (must fail closed!).
            const filteredOverrides = (profile.proxy.domainExitOverrides ?? []).filter(
              (ov) => ov.enabled || !(ov.targetMode === 'chain' && ov.targetId === chainId),
            );
            if (filteredOverrides.length !== (profile.proxy.domainExitOverrides?.length ?? 0)) {
              profile.proxy.domainExitOverrides = filteredOverrides;
              profile.updatedAt = nowIso;
            }
          }
          const primaryRemoved =
            profile.proxy.mode === 'chain' && profile.proxy.targetId === chainId;
          const brokenEnabledOverride = findFirstBrokenEnabledOverrideForTargets(
            profile,
            emptyNodeIdSet,
            removedChainIdSet,
          );
          if (primaryRemoved || brokenEnabledOverride) {
            this.safeCloseVncPopout(profile.id);
            if (primaryRemoved) {
              profile.proxy.targetId = null;
            }
            if (brokenEnabledOverride && !primaryRemoved) {
              profile.lastError = formatRemovedDomainOverrideError(brokenEnabledOverride);
            }
            profile.geo = buildClearedGeoAlignment(profile.geo.localeMode);
            profile.claudeAccount.activeSessionCount = this.getLiveSessionCount(profile.id);
            profile.updatedAt = nowIso;
            this.lastEgressByProfile.delete(profile.id);
            this.deferredMihomoSyncProfiles.delete(profile.id);
            this.frozenActiveProfileNodes.delete(profile.id);
            this.pendingEgressResetOnStop.delete(profile.id);
          }
        }
      });

      await this.syncMihomoSidecarSafe();
      return this.getProxiesState();
    });
  }

  public async probeNodesLatency(rawNodeIds?: string[]): Promise<ProxiesStateSnapshot> {
    const nodeIds = rawNodeIds !== undefined ? NodeIdsListSchema.parse(rawNodeIds) : undefined;
    const state = this.store.getState();
    const targetSet = nodeIds && nodeIds.length > 0 ? new Set(nodeIds) : null;
    const targets = state.proxyNodes.filter((n) => (targetSet ? targetSet.has(n.id) : true));

    // Never directly TCP-probe nodes that appear ONLY as non-entry hops (index > 0) in proxyChains,
    // preventing the host's real IP from connecting directly to downstream/exit chain hops.
    const entryHopNodeIds = new Set<string>();
    const nonEntryHopNodeIds = new Set<string>();
    for (const chain of state.proxyChains) {
      for (let idx = 0; idx < chain.hopNodeIds.length; idx += 1) {
        const hopId = chain.hopNodeIds[idx];
        if (!hopId) {
          continue;
        }
        if (idx === 0) {
          entryHopNodeIds.add(hopId);
        } else {
          nonEntryHopNodeIds.add(hopId);
        }
      }
    }

    const results = new Map<string, { latencyMs: number | null; lastError: string | null }>();
    const probeableTargets: ProxyNode[] = [];
    for (const node of targets) {
      if (nonEntryHopNodeIds.has(node.id) && !entryHopNodeIds.has(node.id)) {
        results.set(node.id, {
          latencyMs: null,
          lastError:
            'Skipped direct TCP probe: non-entry chain hop (prevents host IP correlation).',
        });
      } else {
        probeableTargets.push(node);
      }
    }

    const concurrency = 6;
    for (let i = 0; i < probeableTargets.length; i += concurrency) {
      const batch = probeableTargets.slice(i, i + concurrency);
      await Promise.all(
        batch.map(async (node) => {
          try {
            const latency = await this.probeLatencyFn(
              { server: node.server, port: node.port },
              4000,
            );
            results.set(node.id, {
              latencyMs: latency,
              lastError: latency === null ? 'TCP handshake timeout / unreachable' : null,
            });
          } catch (err) {
            results.set(node.id, {
              latencyMs: null,
              lastError: err instanceof Error ? err.message : String(err),
            });
          }
        }),
      );
    }

    this.store.mutate((draft) => {
      for (const node of draft.proxyNodes) {
        const res = results.get(node.id);
        if (res) {
          node.latencyMs = res.latencyMs;
          node.lastError = res.lastError;
        }
      }
    });

    return this.getProxiesState();
  }

  public async verifyProfileEgress(rawProfileId: string): Promise<EgressCheckResult> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    if (this.installingMihomo) {
      throw new Error(
        'Cannot verify profile egress while Mihomo binary installation is in progress. Wait for installation to finish.',
      );
    }
    const state = this.store.getState();
    const profile = state.profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    if (!profile.proxy.targetId) {
      const failResult: EgressCheckResult = {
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
        checkedAt: new Date().toISOString(),
        error: 'Fail-Closed Gate: No proxy node or chain is bound to this profile.',
      };
      const isActiveRuntime = this.runtimeManager.getStatus(profileId)?.status === 'running';
      const hasActiveWindow =
        this.isolatedWindowManager?.listOpen().some((w) => w.profileId === profileId) ?? false;
      const hasActiveEmbeddedTabs = Boolean(this.embeddedBrowserManager?.hasOpenTabs(profileId));
      this.safeCloseVncPopout(profileId);
      this.stopGuestOpenUrlRealtimeWatcher(profileId);
      await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
      if (hasActiveWindow) {
        await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
      }
      if (isActiveRuntime) {
        await this.runtimeManager.stop(profileId).catch(() => undefined);
      }
      const nextSessionCount = this.getLiveSessionCount(profileId);
      this.managedSessionCounts.set(profileId, nextSessionCount);
      this.lastEgressByProfile.set(profileId, failResult);
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          target.geo = buildClearedGeoAlignment(target.geo.localeMode);
          if (isActiveRuntime) {
            target.status = 'stopped';
          }
          target.claudeAccount = {
            ...target.claudeAccount,
            activeSessionCount: nextSessionCount,
          };
          target.lastError = failResult.error;
          target.updatedAt = new Date().toISOString();
        }
      });
      if (isActiveRuntime || hasActiveWindow || hasActiveEmbeddedTabs) {
        this.safeBroadcastState('egress-unbound-fail-closed');
      }
      return failResult;
    }

    const initialBinding = {
      mode: profile.proxy.mode,
      targetId: profile.proxy.targetId,
      expectedCountryCode: profile.proxy.expectedCountryCode,
      localeMode: profile.geo.localeMode,
    };
    const previousAlignedState = {
      timezone: profile.geo.resolvedTimezone,
      countryCode: profile.geo.resolvedCountryCode,
    };

    let strictNodeIds: Set<string>;
    try {
      strictNodeIds = this.assertBoundProxyNodesRehydratableStrict(state, profile);
      await this.syncMihomoSidecar({ strictNodeIds, targetProfile: profile });
    } catch (err) {
      const isRunningBeforeErr = this.runtimeManager.getStatus(profileId)?.status === 'running';
      const hasOpenWinBeforeErr =
        this.isolatedWindowManager?.listOpen().some((w) => w.profileId === profileId) ?? false;
      const hasEmbeddedBeforeErr = Boolean(this.embeddedBrowserManager?.hasOpenTabs(profileId));
      this.stopGuestOpenUrlRealtimeWatcher(profileId);
      await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
      if (isRunningBeforeErr || hasOpenWinBeforeErr || hasEmbeddedBeforeErr) {
        this.safeCloseVncPopout(profileId);
        await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
        if (isRunningBeforeErr) {
          await this.runtimeManager.stop(profileId).catch(() => undefined);
        }
      }
      const nextCount = this.getLiveSessionCount(profileId);
      this.managedSessionCounts.set(profileId, nextCount);
      const rawErrMsg = err instanceof Error ? err.message : String(err);
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (!target) return;
        target.geo = buildClearedGeoAlignment(target.geo.localeMode);
        if (isRunningBeforeErr) {
          target.status = 'stopped';
        }
        target.claudeAccount = {
          ...target.claudeAccount,
          activeSessionCount: nextCount,
        };
        target.lastError = this.redactErrorForState(
          rawErrMsg,
          target.authorizedMounts.map((m) => m.hostPath),
        );
        target.updatedAt = new Date().toISOString();
      });
      if (isRunningBeforeErr || hasOpenWinBeforeErr || hasEmbeddedBeforeErr) {
        this.safeBroadcastState('egress-vault-decrypt-fail-closed');
      }
      throw err;
    }

    const checkResult = await this.verifyExitFn({
      mixedPort: profile.proxy.dedicatedMixedPort,
      expectedCountryCode: profile.proxy.expectedCountryCode,
      localeMode: profile.geo.localeMode,
      verifySocks5Handshake: true,
      probeServiceMatrix: true,
      forceServiceMatrixRefresh: true,
      ...(this.egressEndpointUrls && this.egressEndpointUrls.length > 0
        ? { endpointUrls: this.egressEndpointUrls }
        : {}),
    });

    // Guard against mid-flight proxy/geo binding mutations before persisting verification results.
    const latestProfile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!latestProfile) {
      throw new Error(
        `Profile "${profileId}" was deleted while egress verification was in progress.`,
      );
    }
    const bindingChanged =
      latestProfile.proxy.mode !== initialBinding.mode ||
      latestProfile.proxy.targetId !== initialBinding.targetId ||
      latestProfile.proxy.expectedCountryCode !== initialBinding.expectedCountryCode ||
      latestProfile.geo.localeMode !== initialBinding.localeMode;
    if (bindingChanged) {
      throw new Error(
        `Profile "${latestProfile.name}" proxy or locale binding changed during egress verification; stale egress result discarded.`,
      );
    }

    // Fail-closed: if the profile is actively running or has an open isolated window,
    // and verification failed OR detected a timezone/country change from its active aligned state,
    // immediately stop the runtime and close the isolated window.
    const liveRuntimeBefore = this.runtimeManager.getStatus(profileId);
    const isRunning = liveRuntimeBefore?.status === 'running';
    const openWindow =
      this.isolatedWindowManager?.listOpen().find((w) => w.profileId === profileId) ?? null;
    const hasEmbeddedTabs = Boolean(this.embeddedBrowserManager?.hasOpenTabs(profileId));
    const hasActiveSession = isRunning || openWindow !== null || hasEmbeddedTabs;

    const activeTz =
      openWindow?.appliedTz ??
      (isRunning &&
      liveRuntimeBefore?.appliedEnv.TZ &&
      isValidIanaTimezone(liveRuntimeBefore.appliedEnv.TZ)
        ? liveRuntimeBefore.appliedEnv.TZ
        : null) ??
      previousAlignedState.timezone;
    const activeCountryCode = previousAlignedState.countryCode;

    const verificationFailed = !checkResult.ok || !checkResult.timezone;
    const timezoneChanged =
      !verificationFailed && activeTz !== null && checkResult.timezone !== activeTz;
    const countryChanged =
      !verificationFailed &&
      activeCountryCode !== null &&
      checkResult.countryCode !== activeCountryCode;
    const driftedWhileActive = hasActiveSession && (timezoneChanged || countryChanged);
    const mustFailClosed = hasActiveSession && (verificationFailed || driftedWhileActive);

    if (mustFailClosed) {
      this.safeCloseVncPopout(profileId);
      this.stopGuestOpenUrlRealtimeWatcher(profileId);
      await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
      await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
      if (isRunning) {
        await this.runtimeManager.stop(profileId).catch(() => undefined);
      }
    }

    const mountPaths = latestProfile.authorizedMounts.map((m) => m.hostPath);
    const sanitizedError = verificationFailed
      ? this.redactErrorForState(
          checkResult.error ??
            (!checkResult.timezone
              ? 'Proxy exit verification returned no valid IANA timezone.'
              : 'Proxy egress verification failed.'),
          mountPaths,
        )
      : checkResult.error !== null
        ? this.redactErrorForState(checkResult.error, mountPaths)
        : null;
    const sanitizedResult: EgressCheckResult = {
      ...checkResult,
      ok: !verificationFailed,
      error: sanitizedError,
    };

    this.lastEgressByProfile.set(profileId, sanitizedResult);

    const liveRuntimeAfter = this.runtimeManager.getStatus(profileId);
    this.store.mutate((draft) => {
      const target = draft.profiles.find((p) => p.id === profileId);
      if (!target) return;

      const defaultLocale = getDefaultLocaleForMode(target.geo.localeMode);
      if (sanitizedResult.ok && sanitizedResult.timezone) {
        target.geo = {
          timezoneMode: 'auto-from-proxy',
          localeMode: target.geo.localeMode,
          resolvedExitIp: sanitizedResult.exitIp,
          resolvedCountryCode: sanitizedResult.countryCode,
          resolvedCity: sanitizedResult.city,
          resolvedAsn: sanitizedResult.asn,
          resolvedTimezone: sanitizedResult.timezone,
          resolvedLocale:
            sanitizedResult.alignedLocale &&
            isAllowedPosixLocaleForMode(sanitizedResult.alignedLocale, target.geo.localeMode)
              ? sanitizedResult.alignedLocale
              : defaultLocale.posixLocale,
          resolvedBrowserLang:
            sanitizedResult.alignedBrowserLang &&
            isAllowedBrowserLangForMode(sanitizedResult.alignedBrowserLang, target.geo.localeMode)
              ? sanitizedResult.alignedBrowserLang
              : defaultLocale.browserLang,
          lastVerifiedAt: sanitizedResult.checkedAt,
          ...(sanitizedResult.ispOrg !== undefined ? { ispOrg: sanitizedResult.ispOrg } : {}),
          ...(sanitizedResult.ipClass !== undefined ? { ipClass: sanitizedResult.ipClass } : {}),
          ...(sanitizedResult.reputationRisk !== undefined
            ? { reputationRisk: sanitizedResult.reputationRisk }
            : {}),
          ...(sanitizedResult.serviceMatrix !== undefined
            ? { serviceMatrix: sanitizedResult.serviceMatrix }
            : {}),
        };
        target.lastError = driftedWhileActive
          ? 'Proxy exit timezone/country changed while profile was active; runtime stopped and isolated window closed (fail-closed).'
          : null;
        if (target.proxy.mode === 'node' && target.proxy.targetId) {
          const boundNode = draft.proxyNodes.find((n) => n.id === target.proxy.targetId);
          if (boundNode) {
            boundNode.verifiedExitIp = sanitizedResult.exitIp;
            boundNode.verifiedCountryCode = sanitizedResult.countryCode;
            boundNode.verifiedTimezone = sanitizedResult.timezone;
            boundNode.lastError = null;
            if (sanitizedResult.latencyMs !== null) {
              boundNode.latencyMs = sanitizedResult.latencyMs;
            }
            if (sanitizedResult.ispOrg !== undefined) {
              boundNode.ispOrg = sanitizedResult.ispOrg;
            } else {
              delete boundNode.ispOrg;
            }
            if (sanitizedResult.ipClass !== undefined) {
              boundNode.ipClass = sanitizedResult.ipClass;
            } else {
              delete boundNode.ipClass;
            }
            if (sanitizedResult.reputationRisk !== undefined) {
              boundNode.reputationRisk = sanitizedResult.reputationRisk;
            } else {
              delete boundNode.reputationRisk;
            }
            if ((target.proxy.domainExitOverrides ?? []).every((r) => !r.enabled)) {
              if (sanitizedResult.serviceMatrix !== undefined) {
                boundNode.serviceMatrix = sanitizedResult.serviceMatrix;
              } else {
                delete boundNode.serviceMatrix;
              }
            }
          }
        }
      } else {
        target.geo = buildClearedGeoAlignment(target.geo.localeMode);
        target.lastError = sanitizedResult.error ?? 'Proxy egress verification failed.';
      }

      if (mustFailClosed) {
        target.status = 'stopped';
      } else if (this.inFlightRuntimeStarts.has(profileId)) {
        target.status = 'provisioning';
      } else if (liveRuntimeAfter) {
        target.status = liveRuntimeAfter.status;
      } else if (
        sanitizedResult.ok &&
        sanitizedResult.timezone &&
        target.status === 'error' &&
        !driftedWhileActive
      ) {
        target.status = 'stopped';
      }
      if (mustFailClosed || this.managedSessionCounts.has(profileId)) {
        const liveSessionCount = this.getLiveSessionCount(profileId);
        this.managedSessionCounts.set(profileId, liveSessionCount);
        target.claudeAccount = {
          ...target.claudeAccount,
          activeSessionCount: liveSessionCount,
        };
      }
      target.updatedAt = new Date().toISOString();
    });

    if (mustFailClosed) {
      this.safeBroadcastState('egress-fail-closed');
    }

    return sanitizedResult;
  }

  public async startProfileRuntime(rawProfileId: string): Promise<RuntimeInstanceInfo> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const state = this.store.getState();
    const profile = state.profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    if (this.pendingProfileDeletions.has(profileId)) {
      throw new Error(`Profile "${profileId}" was deleted during runtime provisioning.`);
    }
    if (this.isShuttingDown) {
      throw new Error('Cannot start profile runtime while DeckService is shutting down.');
    }
    if (this.installingMihomo) {
      throw new Error(
        'Cannot start profile runtime while Mihomo binary installation is in progress. Wait for installation to finish.',
      );
    }
    if (this.installingLima) {
      throw new Error('Cannot start profile runtime while Lima installation is in progress.');
    }

    const existingStart = this.inFlightRuntimeStarts.get(profileId);
    if (existingStart) {
      return existingStart;
    }

    const startPromise: Promise<RuntimeInstanceInfo> = Promise.resolve().then(
      async (): Promise<RuntimeInstanceInfo> => {
      try {
        const preAbort = this.abortedInFlightStarts.get(startPromise);
        if (preAbort || this.isShuttingDown) {
          throw new AbortedRuntimeStartError(
            preAbort?.errorMessage ??
              'Profile runtime start aborted because DeckService is shutting down.',
            preAbort?.reason ?? 'shutdown',
          );
        }

        if (this.autoExecLima) {
          await this.triggerColdStartOrphanSweepOnce();
        }

        const latestState = this.store.getState();
        const latestProfile = latestState.profiles.find((p) => p.id === profileId);
        if (!latestProfile || this.pendingProfileDeletions.has(profileId)) {
          throw new Error(`Profile "${profileId}" was deleted during runtime provisioning.`);
        }

        if (latestProfile.proxy.targetId) {
          this.assertBoundProxyNodesRehydratableStrict(latestState, latestProfile);
          if (this.mihomo.findBinaryPath() === null) {
            const requiredProto = this.getRequiredMihomoProtocolForProfile(
              latestState,
              latestProfile,
            );
            if (requiredProto) {
              throw new Error(
                `Mihomo proxy binary is not installed, which is required for "${requiredProto.toUpperCase()}" outbound nodes on profile "${latestProfile.name}". Install Mihomo in Proxies & Network before starting this profile.`,
              );
            }
          }
        }

        this.store.mutate((draft) => {
          const target = draft.profiles.find((p) => p.id === profileId);
          if (target && target.status !== 'running') {
            target.status = 'provisioning';
            target.lastError = null;
            target.updatedAt = new Date().toISOString();
          }
        });

        const allConfiguredMounts = latestState.profiles
          .filter((p) => p.runtimeMode === 'local-vm' || p.runtimeMode === 'local-container')
          .flatMap((p) => p.authorizedMounts.map((m) => ({ ...m, profileId: p.id })));

        const runtimeBootStartedAtMs = Date.now();
        // runtimeManager.start runs verifyProfileEgress preflight, which syncs Mihomo once
        const instance = await this.runtimeManager.start(
          latestProfile,
          (secretId) => this.vault.getSecret(secretId),
          { allConfiguredMounts },
        );

        // Fail-closed if deleteProfile is in progress or removed the profile while runtimeManager.start was in flight
        if (
          this.pendingProfileDeletions.has(profileId) ||
          !this.store.getState().profiles.some((p) => p.id === profileId)
        ) {
          await this.runtimeManager.stop(profileId).catch(() => undefined);
          if (!this.pendingProfileDeletions.has(profileId)) {
            await this.cleanupProfileRuntimeArtifacts(profileId, {
              runtimeMode: latestProfile.runtimeMode,
            }).catch(() => undefined);
          }
          throw new Error(`Profile "${profileId}" was deleted during runtime provisioning.`);
        }

        const postAbort = this.abortedInFlightStarts.get(startPromise);
        if (postAbort || this.isShuttingDown) {
          this.safeCloseVncPopout(profileId);
          await this.runtimeManager.stop(profileId).catch(() => undefined);
          const effectiveReason = postAbort?.reason ?? 'shutdown';
          const effectiveError =
            postAbort?.errorMessage ??
            'Profile runtime start aborted because DeckService is shutting down.';
          if (!this.isShuttingDown) {
            const liveCount = this.getLiveSessionCount(profileId);
            this.managedSessionCounts.set(profileId, liveCount);
            this.store.mutate((draft) => {
              const target = draft.profiles.find((p) => p.id === profileId);
              if (target) {
                target.status = postAbort?.scopedErrorStatus ? 'error' : 'stopped';
                target.claudeAccount = {
                  ...target.claudeAccount,
                  activeSessionCount: liveCount,
                };
                if (effectiveReason === 'mihomo-exit') {
                  target.lastError = effectiveError;
                }
                target.updatedAt = new Date().toISOString();
              }
            });
          }
          throw new AbortedRuntimeStartError(effectiveError, effectiveReason);
        }

        if (this.inFlightRuntimeStarts.get(profileId) === startPromise) {
          this.inFlightRuntimeStarts.delete(profileId);
        }

        const liveSessionCount = this.getLiveSessionCount(profileId);
        const effectiveCount =
          instance.status === 'running' ? Math.max(1, liveSessionCount) : liveSessionCount;
        this.managedSessionCounts.set(profileId, effectiveCount);
        if (instance.status === 'running') {
          this.guestOpenUrlCursors.set(profileId, 0);
          this.guestRuntimeStartedAtMs.set(profileId, runtimeBootStartedAtMs);
          if (!this.profileActivatedAtMs.has(profileId)) {
            this.profileActivatedAtMs.set(profileId, Date.now());
          }
          if (!this.isShuttingDown) {
            this.egressWatchdog.start();
          }
        }

        this.store.mutate((draft) => {
          const target = draft.profiles.find((p) => p.id === profileId);
          if (target) {
            target.status = instance.status;
            target.lastError = null;
            target.claudeAccount = {
              ...target.claudeAccount,
              activeSessionCount: effectiveCount,
            };
            if (instance.appliedEnv.TZ && isValidIanaTimezone(instance.appliedEnv.TZ)) {
              target.geo.resolvedTimezone = instance.appliedEnv.TZ;
            }
            if (
              instance.appliedEnv.LANG &&
              isAllowedPosixLocaleForMode(instance.appliedEnv.LANG, target.geo.localeMode)
            ) {
              target.geo.resolvedLocale = instance.appliedEnv.LANG;
            }
            target.updatedAt = new Date().toISOString();
          }
        });

        const updatedProfile = this.store.getState().profiles.find((p) => p.id === profileId);
        if (instance.status === 'running' && updatedProfile) {
          this.startGuestOpenUrlRealtimeWatcher(updatedProfile);
        }
        this.syncGuestTelemetryPollingLoop();
        return instance;
      } catch (err) {
        if (this.inFlightRuntimeStarts.get(profileId) === startPromise) {
          this.inFlightRuntimeStarts.delete(profileId);
        }
        const abortInfo = this.abortedInFlightStarts.get(startPromise);
        if (err instanceof AbortedRuntimeStartError || abortInfo || this.isShuttingDown) {
          if (
            abortInfo &&
            !(err instanceof AbortedRuntimeStartError) &&
            !this.pendingProfileDeletions.has(profileId) &&
            !this.isShuttingDown
          ) {
            const liveCount = this.getLiveSessionCount(profileId);
            this.managedSessionCounts.set(profileId, liveCount);
            this.store.mutate((draft) => {
              const target = draft.profiles.find((p) => p.id === profileId);
              if (target) {
                target.status = abortInfo.scopedErrorStatus ? 'error' : 'stopped';
                target.claudeAccount = {
                  ...target.claudeAccount,
                  activeSessionCount: liveCount,
                };
                if (abortInfo.reason === 'mihomo-exit') {
                  target.lastError = abortInfo.errorMessage;
                }
                target.updatedAt = new Date().toISOString();
              }
            });
          }
          throw err;
        }

        if (!this.pendingProfileDeletions.has(profileId)) {
          const liveSessionCount = this.getLiveSessionCount(profileId);
          this.managedSessionCounts.set(profileId, liveSessionCount);
          const message = err instanceof Error ? err.message : String(err);
          this.store.mutate((draft) => {
            const target = draft.profiles.find((p) => p.id === profileId);
            if (target) {
              target.status = 'error';
              target.claudeAccount = {
                ...target.claudeAccount,
                activeSessionCount: liveSessionCount,
              };
              target.lastError = this.redactErrorForState(
                message,
                target.authorizedMounts.map((m) => m.hostPath),
              );
              target.updatedAt = new Date().toISOString();
            }
          });
        }
        throw err;
      } finally {
        if (this.inFlightRuntimeStarts.get(profileId) === startPromise) {
          this.inFlightRuntimeStarts.delete(profileId);
        }
      }
    });

    this.inFlightRuntimeStarts.set(profileId, startPromise);
    return startPromise;
  }

  public async stopProfileRuntime(rawProfileId: string): Promise<RuntimeInstanceInfo> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const inFlight = this.inFlightRuntimeStarts.get(profileId);
    if (inFlight) {
      this.abortedInFlightStarts.set(inFlight, {
        reason: 'stopped',
        errorMessage: `Profile "${profileId}" runtime start was cancelled by stopProfileRuntime.`,
      });
      this.inFlightRuntimeStarts.delete(profileId);
    }
    this.safeCloseVncPopout(profileId);
    this.stopGuestOpenUrlRealtimeWatcher(profileId);
    const stoppingProfile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (stoppingProfile) {
      this.closeProfileGuestTerminalPtyBestEffort(stoppingProfile);
    }
    await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
    await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
    try {
      const instance = await this.runtimeManager.stop(profileId);
      const liveSessionCount = this.getLiveSessionCount(profileId);
      this.managedSessionCounts.set(profileId, liveSessionCount);
      if (liveSessionCount === 0) {
        this.profileActivatedAtMs.delete(profileId);
      }
      this.guestStreamCursors.delete(profileId);
      this.lastGuestStreamPollAt.delete(profileId);
      this.guestOpenUrlCursors.delete(profileId);
      this.guestRuntimeStartedAtMs.delete(profileId);
      this.syncGuestTelemetryPollingLoop();
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          if (target.status === 'error') {
            target.lastError = null;
          }
          target.status = 'stopped';
          target.claudeAccount = {
            ...target.claudeAccount,
            activeSessionCount: liveSessionCount,
          };
          target.updatedAt = new Date().toISOString();
        }
      });
      if (liveSessionCount === 0) {
        await this.flushDeferredProfileProxySync(profileId);
      }
      return instance;
    } catch (err) {
      if (!this.pendingProfileDeletions.has(profileId)) {
        const liveSessionCount = this.getLiveSessionCount(profileId);
        this.managedSessionCounts.set(profileId, liveSessionCount);
        const message = err instanceof Error ? err.message : String(err);
        this.store.mutate((draft) => {
          const target = draft.profiles.find((p) => p.id === profileId);
          if (target) {
            target.status = 'error';
            target.claudeAccount = {
              ...target.claudeAccount,
              activeSessionCount: liveSessionCount,
            };
            target.lastError = this.redactErrorForState(
              message,
              target.authorizedMounts.map((m) => m.hostPath),
            );
            target.updatedAt = new Date().toISOString();
          }
        });
      }
      throw err;
    }
  }

  public async openWorkbenchSurface(
    rawProfileId: string,
    rawSurface: WorkbenchSurface,
  ): Promise<RuntimeInstanceInfo> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const surface = WorkbenchSurfaceSchema.parse(rawSurface);
    return this.runtimeManager.openSurface(profileId, surface);
  }

  public async openVncPopoutWindow(rawProfileId: string): Promise<{ opened: boolean }> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const status = this.runtimeManager.getStatus(profileId);
    if (!status || status.status !== 'running') {
      throw new Error(
        `Cannot open Claude Desktop window: profile "${profileId}" runtime is not running.`,
      );
    }
    if (!this.vncPopoutOpener) {
      return { opened: false };
    }
    return this.vncPopoutOpener(profileId);
  }

  public async openHostTerminal(rawProfileId: string): Promise<OpenHostTerminalResult> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const profile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    const status = this.runtimeManager.getStatus(profileId);
    if (
      !status ||
      status.status !== 'running' ||
      typeof status.claudeCodeLaunchCmd !== 'string' ||
      status.claudeCodeLaunchCmd.trim().length === 0
    ) {
      throw new Error(
        `Cannot open host terminal: profile "${profile.name}" runtime is not running with an active Claude Code command.`,
      );
    }
    if (typeof this.runtimeManager.launchHostTerminal !== 'function') {
      throw new Error('Host terminal launcher is not supported by the active runtime driver.');
    }

    const launchRes = await this.runtimeManager.launchHostTerminal(profileId, {
      profileName: profile.name,
    });
    const effectiveHome = this.homeDir ?? os.homedir();

    return OpenHostTerminalResultSchema.parse({
      profileId,
      launched: launchRes.launched,
      launcherPath: launchRes.launcherPath
        ? this.redactHomeDirAnywhere(launchRes.launcherPath, effectiveHome)
        : null,
      commandPreview: this.redactHomeDirAnywhere(launchRes.commandPreview, effectiveHome),
    });
  }

  public async getTranslationState(): Promise<TranslationStateSnapshot> {
    return this.translationService.getState();
  }

  public async updateTranslationSettings(
    rawInput: UpdateTranslationSettingsInput,
  ): Promise<TranslationStateSnapshot> {
    return this.translationService.updateSettings(rawInput);
  }

  public async translateText(rawInput: TranslateTextInput): Promise<TranslateTextResult> {
    const profileId = ProfileIdUuidSchema.parse(rawInput.profileId);
    if (!this.store.getState().profiles.some((p) => p.id === profileId)) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    return this.translationService.translateText(rawInput);
  }

  public async getProfileTranslationStream(
    rawProfileId: string,
  ): Promise<ProfileTranslationStreamSnapshot> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    if (!this.store.getState().profiles.some((p) => p.id === profileId)) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    return this.translationService.getProfileStream(profileId);
  }

  public async clearProfileTranslationStream(
    rawProfileId: string,
    clearCache?: boolean,
  ): Promise<void> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    if (!this.store.getState().profiles.some((p) => p.id === profileId)) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    this.translationService.clearProfileStream(profileId, clearCache === true);
  }

  public async pushIsolatedOutputStream(params: {
    profileId: string;
    streamKey: string;
    fullText: string;
    isStreaming: boolean;
    surface?: TranslationSurface;
  }): Promise<ProfileTranslationStreamSnapshot> {
    const profileId = ProfileIdUuidSchema.parse(params.profileId);
    if (!this.store.getState().profiles.some((p) => p.id === profileId)) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    return this.translationService.pushIncrementalStream({
      profileId,
      surface: params.surface ?? 'isolated-web',
      streamKey: params.streamKey,
      fullText: params.fullText,
      isStreaming: params.isStreaming,
    });
  }

  public async getRuntimeStatus(rawProfileId: string): Promise<RuntimeInstanceInfo | null> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    return this.runtimeManager.getStatus(profileId);
  }

  public async getProfileDiagnostics(rawProfileId: string): Promise<ProfileDiagnosticsReport> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const state = this.store.getState();
    const profile = state.profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    const runtime = this.runtimeManager.getStatus(profileId);
    const lastEgress = this.lastEgressByProfile.get(profileId) ?? null;

    // 1. proxy-bound
    let boundTargetLabel: string | null = null;
    if (profile.proxy.targetId) {
      if (profile.proxy.mode === 'node') {
        const node = state.proxyNodes.find((n) => n.id === profile.proxy.targetId);
        if (node) {
          boundTargetLabel = `${node.name} (${node.protocol.toUpperCase()} ${node.server}:${node.port})`;
        }
      } else {
        const chain = state.proxyChains.find((c) => c.id === profile.proxy.targetId);
        if (chain) {
          boundTargetLabel = `${chain.name} (${chain.hopNodeIds.length}-hop chain)`;
        }
      }
    }
    const proxyBoundPassed = Boolean(boundTargetLabel);

    // 2. egress-verified
    const countryGuardOk =
      !profile.proxy.expectedCountryCode ||
      profile.geo.resolvedCountryCode === profile.proxy.expectedCountryCode;
    const egressVerifiedPassed = Boolean(
      profile.geo.resolvedExitIp && profile.geo.lastVerifiedAt && countryGuardOk,
    );

    // 3. tz-locale-aligned
    const isRuntimeRunning = runtime?.status === 'running';
    const hasValidTz = Boolean(
      profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone),
    );
    const hasValidLocale = isAllowedPosixLocaleForMode(
      profile.geo.resolvedLocale,
      profile.geo.localeMode,
    );
    const runtimeTzMatches =
      !isRuntimeRunning ||
      (runtime.appliedEnv.TZ === profile.geo.resolvedTimezone &&
        runtime.appliedEnv.LANG === profile.geo.resolvedLocale);
    const tzLocalePassed = hasValidTz && hasValidLocale && runtimeTzMatches;

    // 4. mounts-jailed
    let mountsPassed = true;
    let mountsDetail = '';
    if (profile.authorizedMounts.length === 0) {
      mountsDetail =
        '0 host mounts exposed (strict zero-mount isolation; $HOME and dotfiles unmounted).';
    } else {
      try {
        const checkedSoFar: AuthorizedMount[] = [];
        for (const m of profile.authorizedMounts) {
          const revalidated = validateAuthorizedMount(
            { hostPath: m.hostPath, guestAlias: m.guestAlias, readOnly: m.readOnly },
            checkedSoFar,
            { homeDir: this.homeDir, id: m.id },
          );
          checkedSoFar.push(revalidated);
        }
        const guestAliases = profile.authorizedMounts
          .map((m) => `${toGuestMountPath(m.guestAlias)}${m.readOnly ? ':ro' : ':rw'}`)
          .join(', ');
        mountsDetail = `All ${profile.authorizedMounts.length} project mounts canonicalized & jailed (${guestAliases}); zero $HOME / dotfile mount.`;
      } catch (err) {
        mountsPassed = false;
        mountsDetail = err instanceof Error ? err.message : String(err);
      }
    }

    // 5. env-sanitized
    let envPassed = true;
    let envDetail = '';
    try {
      const candidateTz =
        profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone)
          ? profile.geo.resolvedTimezone
          : 'UTC';
      const envToCheck = isRuntimeRunning
        ? runtime.appliedEnv
        : buildIsolatedGuestEnv({
            tz: candidateTz,
            posixLocale: profile.geo.resolvedLocale,
            localeMode: profile.geo.localeMode,
            workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
            workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
            proxyHost: '127.0.0.1',
            proxyPort: profile.proxy.dedicatedMixedPort,
          });

      let hostUsername: string | undefined;
      try {
        hostUsername = os.userInfo().username;
      } catch {
        hostUsername = undefined;
      }
      assertZeroHostEnvLeak(envToCheck, {
        hostHomeDir: os.homedir(),
        hostUsername,
        localeMode: profile.geo.localeMode,
      });
      envDetail = `Zero host process.env inheritance — ANTHROPIC_*, CLAUDE_*, SSH_*, $HOME, and $USER stripped (guest HOME=${profile.fingerprint.guestUsers.workspaceHome}).`;
    } catch (err) {
      envPassed = false;
      envDetail = err instanceof Error ? err.message : String(err);
    }

    const scriptsDir = this.runtimeManager.resolveHostGuestScriptsDir
      ? this.runtimeManager.resolveHostGuestScriptsDir()
      : fileURLToPath(new URL('../../../../guest/', import.meta.url));
    const guestPolicy = await inspectGuestPolicy(scriptsDir, profile, state, mountsPassed);
    guestPolicy.transport = this.runtimeManager.getGuestVncTransport?.(profileId) ?? null;
    return {
      profile: runtime ? { ...profile, status: runtime.status } : profile,
      runtime,
      lastEgress,
      securityChecks: [
        {
          id: 'proxy-bound',
          label: 'Dedicated Fail-Closed Proxy Bound (MATCH,REJECT)',
          passed: proxyBoundPassed,
          detail: proxyBoundPassed
            ? `Bound to ${boundTargetLabel} on 127.0.0.1:${profile.proxy.dedicatedMixedPort} (MATCH,REJECT — zero DIRECT fallback).`
            : 'No valid proxy node or chain bound; profile launch is blocked until bound.',
        },
        {
          id: 'egress-verified',
          label: 'Public Exit IP Verified via Dedicated Listener',
          passed: egressVerifiedPassed,
          detail: egressVerifiedPassed
            ? `Verified exit IP ${profile.geo.resolvedExitIp} (${profile.geo.resolvedCountryCode ?? '??'}${profile.geo.resolvedCity ? ` · ${profile.geo.resolvedCity}` : ''}) via :${profile.proxy.dedicatedMixedPort}.`
            : 'Exit IP not yet verified (or country guard mismatch); preflight gate will verify before launch.',
        },
        {
          id: 'tz-locale-aligned',
          label:
            profile.geo.localeMode === 'zh_CN'
              ? 'Proxy Timezone & zh_CN.UTF-8 Locale Lock (Opt-In)'
              : 'Proxy Timezone & en_US.UTF-8 Locale Lock',
          passed: tzLocalePassed,
          detail: tzLocalePassed
            ? `TZ locked to ${profile.geo.resolvedTimezone} · LANG=${profile.geo.resolvedLocale} · Browser=${profile.geo.resolvedBrowserLang} (zero host TZ/Locale leak).`
            : profile.geo.localeMode === 'zh_CN'
              ? 'Awaiting verified proxy exit IANA timezone to lock guest TZ alongside opt-in zh_CN.UTF-8.'
              : 'Awaiting verified proxy exit IANA timezone to lock guest TZ alongside en_US.UTF-8.',
        },
        {
          id: 'mounts-jailed',
          label: 'Project-Only Jailed Mounts (/workspace/projects/<alias>)',
          passed: mountsPassed,
          detail: mountsDetail,
        },
        {
          id: 'env-sanitized',
          label: 'Clean-Room Environment Sanitization',
          passed: envPassed,
          detail: envDetail,
        },
        ...guestDiagnostics(profile, state.profiles, runtime, guestPolicy),
      ],
    };
  }

  public async getHostRuntimeCapabilities(): Promise<HostRuntimeCapabilities> {
    const managedLimaBinDir = path.join(this.dataDir, 'lima', 'bin');
    return detectHostRuntimeCapabilities({
      extraBinDirs: [path.join(this.dataDir, 'mihomo', 'bin'), managedLimaBinDir],
    });
  }

  public async getLimaInstallInfo(): Promise<LimaInstallInfo> {
    const fallbackVmInfo: BaseVmInspectionResult = {
      vmName: 'claudedeck-base',
      vmStatus: 'unavailable',
      limactlPath: null,
    };
    const [caps, vmInfo] = await Promise.all([
      this.getHostRuntimeCapabilities(),
      typeof this.runtimeManager.inspectBaseVmStatus === 'function'
        ? this.runtimeManager.inspectBaseVmStatus().catch(() => fallbackVmInfo)
        : Promise.resolve(fallbackVmInfo),
    ]);
    return getLimaInstallInfoCore({
      workDir: path.join(this.dataDir, 'lima'),
      binaryPath: caps.limactlPath,
      baseVmName: vmInfo.vmName,
      baseVmStatus: vmInfo.vmStatus,
    });
  }

  public async installLimaRuntime(rawInput?: InstallLimaInput): Promise<LimaInstallResult> {
    if (this.isShuttingDown) {
      throw new Error('Cannot install Lima runtime while DeckService is shutting down.');
    }
    if (this.installingLima) {
      throw new Error(
        'A Lima runtime installation is already in progress. Wait for the current installation to complete.',
      );
    }
    if (this.preparingLimaBaseVm) {
      throw new Error(
        'Cannot install or replace the Lima runtime while Debian 13 base VM preparation is in progress. Wait for base VM preparation to finish.',
      );
    }

    const currentState = this.store.getState();
    const hasBusyRuntime = currentState.profiles.some((p) => this.isProfileRuntimeBusy(p.id));
    if (hasBusyRuntime) {
      throw new Error(
        'Cannot install or replace the Lima runtime while a profile runtime is running or provisioning. Stop all running profiles first.',
      );
    }

    const input = InstallLimaInputSchema.parse(rawInput ?? {});
    if (input.downloadUrl !== undefined) {
      const rawUrl = input.downloadUrl.trim();
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(rawUrl);
      } catch {
        throw new Error(`Invalid Lima download URL "${rawUrl}".`);
      }
      assertAllowedLimaDownloadUrl(parsedUrl, false, false, rawUrl);
    }

    const trimmedSha = input.expectedSha256?.trim() ?? '';
    if (input.usePinnedOfficialRelease === true) {
      if (input.downloadUrl !== undefined && !trimmedSha) {
        throw new Error(
          'Cannot combine custom downloadUrl with usePinnedOfficialRelease without an explicit expectedSha256.',
        );
      }
      if (!input.downloadUrl) {
        const pinned = resolvePinnedLimaReleaseSpec(process.platform, process.arch);
        if (!pinned) {
          throw new Error(
            `No pinned official Lima release is configured for platform "${process.platform}" and arch "${process.arch}".`,
          );
        }
      }
    } else if (!/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
      throw new Error(
        'Lima runtime installation requires a valid 64-character hexadecimal expectedSha256 digest (fail-closed).',
      );
    }

    this.installingLima = true;
    try {
      if (typeof this.runtimeManager.stopBaseVmIfIdle === 'function') {
        await this.runtimeManager.stopBaseVmIfIdle().catch(() => false);
      }
      if (this.isShuttingDown) {
        throw new Error('Cannot install Lima runtime while DeckService is shutting down.');
      }
      const result = await this.installLimaFn({
        workDir: path.join(this.dataDir, 'lima'),
        downloadUrl: input.downloadUrl,
        expectedSha256: trimmedSha || undefined,
        usePinnedOfficialRelease: input.usePinnedOfficialRelease,
      });
      if (result.installed && !this.isShuttingDown) {
        this.safeBroadcastState('lima-installed');
      }
      return result;
    } finally {
      this.installingLima = false;
    }
  }

  public async prepareLimaBaseVm(
    rawInput?: Partial<PrepareBaseVmInput>,
  ): Promise<PrepareBaseVmResult> {
    if (this.isShuttingDown) {
      throw new Error('Cannot prepare Lima base VM while DeckService is shutting down.');
    }
    if (this.installingLima) {
      throw new Error('Cannot prepare Lima base VM while Lima installation is in progress.');
    }
    if (this.preparingLimaBaseVm) {
      throw new Error(
        'Lima base VM preparation is already in progress. Wait for the current preparation to complete.',
      );
    }
    const input = PrepareBaseVmInputSchema.parse(rawInput ?? {});
    if (typeof this.runtimeManager.prepareBaseVm !== 'function') {
      throw new Error('Base VM preparation is not supported by the active runtime driver.');
    }
    this.preparingLimaBaseVm = true;
    try {
      const res = await this.runtimeManager.prepareBaseVm(input);
      if (!this.isShuttingDown) {
        this.safeBroadcastState('base-vm-prepared');
      }
      return res;
    } finally {
      this.preparingLimaBaseVm = false;
    }
  }

  private isFreshVerifiedEgress(profile: Profile, nowMs = Date.now()): boolean {
    const countryGuardOk =
      !profile.proxy.expectedCountryCode ||
      profile.geo.resolvedCountryCode === profile.proxy.expectedCountryCode;
    const lastVerifiedMs = profile.geo.lastVerifiedAt
      ? Date.parse(profile.geo.lastVerifiedAt)
      : Number.NaN;
    const isTimestampFresh =
      Number.isFinite(lastVerifiedMs) &&
      nowMs - lastVerifiedMs <= EGRESS_FRESHNESS_MAX_AGE_MS &&
      lastVerifiedMs <= nowMs + 60_000;

    const sessionEgress = this.lastEgressByProfile.get(profile.id);
    const sessionCheckedMs = sessionEgress?.checkedAt
      ? Date.parse(sessionEgress.checkedAt)
      : Number.NaN;
    const hasVerifiedSessionEgress = Boolean(
      sessionEgress?.ok &&
        sessionEgress.timezone &&
        Number.isFinite(sessionCheckedMs) &&
        nowMs - sessionCheckedMs <= EGRESS_FRESHNESS_MAX_AGE_MS,
    );

    return Boolean(
      profile.geo.resolvedTimezone &&
        isValidIanaTimezone(profile.geo.resolvedTimezone) &&
        countryGuardOk &&
        isTimestampFresh &&
        hasVerifiedSessionEgress,
    );
  }

  public async ensureProfileReadyForEmbeddedBrowser(
    rawProfileId: string,
  ): Promise<{ profile: Profile; alignedGeo: AlignedGeoLocale }> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    if (this.installingMihomo) {
      throw new Error(
        'Cannot open embedded browser while Mihomo binary installation is in progress. Wait for installation to finish.',
      );
    }
    const initialProfile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!initialProfile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    if (!initialProfile.proxy.targetId) {
      throw new Error(
        `Fail-Closed Gate: Profile "${initialProfile.name}" has no bound proxy node or chain.`,
      );
    }

    if (!this.isFreshVerifiedEgress(initialProfile)) {
      const egress = await this.verifyProfileEgress(initialProfile.id);
      if (!egress.ok || !egress.timezone) {
        throw new Error(
          egress.error ??
            `Fail-Closed Gate: Proxy egress verification failed for profile "${initialProfile.name}".`,
        );
      }
    }

    const updatedProfile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!updatedProfile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    if (!updatedProfile.proxy.targetId) {
      throw new Error(
        `Fail-Closed Gate: Profile "${updatedProfile.name}" has no bound proxy node or chain.`,
      );
    }

    const alignedGeo = resolveAlignedGeoLocale(
      {
        timezone: updatedProfile.geo.resolvedTimezone,
        countryCode: updatedProfile.geo.resolvedCountryCode,
      },
      updatedProfile.geo.localeMode,
    );

    const latestState = this.store.getState();
    const strictNodeIds = this.assertBoundProxyNodesRehydratableStrict(latestState, updatedProfile);
    await this.syncMihomoSidecar({ strictNodeIds, targetProfile: updatedProfile });

    if (!this.profileActivatedAtMs.has(updatedProfile.id)) {
      this.profileActivatedAtMs.set(updatedProfile.id, Date.now());
    }
    if (!this.isShuttingDown) {
      this.egressWatchdog.start();
    }

    return { profile: updatedProfile, alignedGeo };
  }

  public async openIsolatedWindow(
    rawInput: OpenIsolatedWindowInput,
  ): Promise<IsolatedWindowInfo> {
    const parsed = OpenIsolatedWindowInputSchema.parse(rawInput);
    if (this.installingMihomo) {
      throw new Error(
        'Cannot open isolated window while Mihomo binary installation is in progress. Wait for installation to finish.',
      );
    }
    const initialProfile = this.store.getState().profiles.find((p) => p.id === parsed.profileId);
    if (!initialProfile) {
      throw new Error(`Profile "${parsed.profileId}" not found.`);
    }

    if (!initialProfile.proxy.targetId) {
      throw new Error(
        `Fail-Closed Gate: Profile "${initialProfile.name}" has no bound proxy node or chain.`,
      );
    }

    if (!this.isFreshVerifiedEgress(initialProfile)) {
      const egress = await this.verifyProfileEgress(initialProfile.id);
      if (!egress.ok || !egress.timezone) {
        throw new Error(
          egress.error ??
            `Fail-Closed Gate: Proxy egress verification failed for profile "${initialProfile.name}".`,
        );
      }
    }

    const updatedProfile = this.store.getState().profiles.find((p) => p.id === parsed.profileId);
    if (!updatedProfile) {
      throw new Error(`Profile "${parsed.profileId}" not found.`);
    }
    if (!updatedProfile.proxy.targetId) {
      throw new Error(
        `Fail-Closed Gate: Profile "${updatedProfile.name}" has no bound proxy node or chain.`,
      );
    }

    const alignedGeo = resolveAlignedGeoLocale(
      {
        timezone: updatedProfile.geo.resolvedTimezone,
        countryCode: updatedProfile.geo.resolvedCountryCode,
      },
      updatedProfile.geo.localeMode,
    );

    const latestState = this.store.getState();
    const strictNodeIds = this.assertBoundProxyNodesRehydratableStrict(latestState, updatedProfile);
    await this.syncMihomoSidecar({ strictNodeIds, targetProfile: updatedProfile });

    if (!this.isolatedWindowManager) {
      throw new Error(
        'Isolated window manager is unavailable in headless mode. Launch inside Electron desktop app to open isolated browser windows.',
      );
    }

    const windowInfo = await this.isolatedWindowManager.openWindow(updatedProfile, alignedGeo, parsed);
    if (!this.profileActivatedAtMs.has(updatedProfile.id)) {
      this.profileActivatedAtMs.set(updatedProfile.id, Date.now());
    }
    if (!this.isShuttingDown) {
      this.egressWatchdog.start();
    }
    this.syncPersistedActiveSessionCount(updatedProfile.id);
    return windowInfo;
  }

  public async closeIsolatedWindow(rawProfileId: string): Promise<void> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    if (!this.isolatedWindowManager) {
      return;
    }
    await this.isolatedWindowManager.closeWindow(profileId);
    this.syncPersistedActiveSessionCount(profileId);
    if (this.getLiveSessionCount(profileId) === 0) {
      this.profileActivatedAtMs.delete(profileId);
      await this.flushDeferredProfileProxySync(profileId);
    }
  }

  public async tileIsolatedWindows(
    rawProfileIds: [string, string],
  ): Promise<IsolatedWindowInfo[]> {
    const profileIds = TileProfileIdsSchema.parse(rawProfileIds);
    const [idA, idB] = profileIds;
    if (idA === idB) {
      throw new Error('Cannot tile side-by-side: select two distinct profiles.');
    }
    if (!this.isolatedWindowManager) {
      throw new Error(
        'Isolated window manager is unavailable in headless mode. Launch inside Electron desktop app to tile isolated windows.',
      );
    }

    const openIds = new Set(this.isolatedWindowManager.listOpen().map((w) => w.profileId));
    const newlyOpenedIds: string[] = [];

    try {
      if (!openIds.has(idA)) {
        await this.openIsolatedWindow({ profileId: idA, target: 'claude-web' });
        newlyOpenedIds.push(idA);
      }
      if (!openIds.has(idB)) {
        await this.openIsolatedWindow({ profileId: idB, target: 'claude-web' });
        newlyOpenedIds.push(idB);
      }
      return await this.isolatedWindowManager.tileSideBySide([idA, idB]);
    } catch (err) {
      for (const openedId of newlyOpenedIds) {
        await this.isolatedWindowManager.closeWindow(openedId).catch(() => undefined);
        this.syncPersistedActiveSessionCount(openedId);
      }
      throw err;
    }
  }

  public async listIsolatedWindows(): Promise<IsolatedWindowInfo[]> {
    if (!this.isolatedWindowManager) {
      return [];
    }
    return this.isolatedWindowManager.listOpen();
  }

  public async listJailedMountDir(
    rawInput: ListJailedMountDirInput,
  ): Promise<JailedMountDirEntry[]> {
    const parsed = ListJailedMountDirInputSchema.parse(rawInput);
    const bridge = this.createJailedBridgeForProfile(parsed.profileId);
    const entries = await bridge.listDirectory(parsed.guestAlias, parsed.relativePath);

    const guestRoot = toGuestMountPath(parsed.guestAlias);
    const cleanRel = parsed.relativePath.trim().replace(/\\/g, '/').replace(/^\/+/, '');

    return entries.map((entry) => {
      const guestPath = path.posix.join(guestRoot, cleanRel, entry.name);
      return JailedMountDirEntrySchema.parse({
        name: entry.name,
        guestPath,
        kind: entry.kind,
        size: entry.size,
      });
    });
  }

  public async readJailedMountFile(
    rawInput: ReadJailedMountFileInput,
  ): Promise<JailedMountFilePreview> {
    const parsed = ReadJailedMountFileInputSchema.parse(rawInput);
    const bridge = this.createJailedBridgeForProfile(parsed.profileId);
    const readResult = await bridge.readFile(parsed.guestAlias, parsed.relativePath);

    const guestRoot = toGuestMountPath(parsed.guestAlias);
    const cleanRel = parsed.relativePath.trim().replace(/\\/g, '/').replace(/^\/+/, '');
    const guestPath = path.posix.join(guestRoot, cleanRel);

    const buf = Buffer.from(readResult.contentBase64, 'base64');
    const sniffLen = Math.min(buf.length, JAILED_PREVIEW_BINARY_SNIFF_BYTES);
    const isBinary = buf.subarray(0, sniffLen).includes(0);

    if (isBinary) {
      return JailedMountFilePreviewSchema.parse({
        guestAlias: parsed.guestAlias,
        guestPath,
        size: readResult.size,
        isBinary: true,
        truncated: false,
        textContent: null,
      });
    }

    const truncated = buf.length > JAILED_PREVIEW_MAX_UTF8_BYTES;
    let sliceEnd = Math.min(buf.length, JAILED_PREVIEW_MAX_UTF8_BYTES);
    if (truncated && sliceEnd < buf.length) {
      while (sliceEnd > 0 && (buf[sliceEnd]! & 0xc0) === 0x80) {
        sliceEnd -= 1;
      }
    }

    const textContent = (truncated ? buf.subarray(0, sliceEnd) : buf).toString('utf8');

    return JailedMountFilePreviewSchema.parse({
      guestAlias: parsed.guestAlias,
      guestPath,
      size: readResult.size,
      isBinary: false,
      truncated,
      textContent,
    });
  }

  public async runFleetIsolationAudit(): Promise<FleetAuditReport> {
    const state = this.store.getState();
    return runFleetIsolationAuditCore(state.profiles, {
      homeDir: this.homeDir,
      proxyNodes: state.proxyNodes,
      proxyChains: state.proxyChains,
    });
  }

  public async exportProfilesBackup(
    rawInput: ExportProfilesBackupInput,
  ): Promise<{ payload: string; count: number }> {
    const parsed = ExportProfilesBackupInputSchema.parse(rawInput);
    const snapshot = this.store.getState();
    const byId = new Map(snapshot.profiles.map((p) => [p.id, p]));

    const seen = new Set<string>();
    const selected: Profile[] = [];
    for (const id of parsed.profileIds) {
      if (seen.has(id)) {
        continue;
      }
      seen.add(id);
      const match = byId.get(id);
      if (!match) {
        throw new Error(`Profile "${id}" not found.`);
      }
      selected.push({
        ...match,
        claudeAccount: {
          ...match.claudeAccount,
          activeSessionCount: 0,
        },
      });
    }

    this.recordProxyCatalogHistory(snapshot.proxyNodes, snapshot.proxyChains);
    return exportEncryptedProfilesBackupAsync(selected, parsed.passphrase);
  }

  public async importProfilesBackup(
    rawInput: ImportProfilesBackupInput,
    remapOptions?: ImportProfilesBackupRemapOptions,
  ): Promise<Profile[]> {
    const parsed = ImportProfilesBackupInputSchema.parse(rawInput);
    const decryptedProfiles = await decryptProfilesBackupPayloadAsync(
      parsed.payload,
      parsed.passphrase,
    );

    const imported = await this.runExclusiveProfileAllocation(async () => {
      const snapshot = this.store.getState();
      const validNodeIds = new Set(snapshot.proxyNodes.map((n) => n.id));
      const validChainIds = new Set(snapshot.proxyChains.map((c) => c.id));

      const mergedSourceNodes = new Map<string, BackupProxyNodeDescriptor>();
      for (const desc of this.historicalProxyNodesById.values()) {
        mergedSourceNodes.set(desc.id, desc);
      }
      for (const node of snapshot.proxyNodes) {
        mergedSourceNodes.set(node.id, {
          id: node.id,
          dedupKey: this.buildNodeDedupKey(node),
          protocol: node.protocol,
          tls: node.tls,
          server: node.server,
          port: node.port,
          sni: node.sni,
          outboundConfig: extractNodeCredentialsForStorage(node.outboundConfig).sanitizedOutbound,
        });
      }
      for (const extNode of remapOptions?.sourceProxyNodes ?? []) {
        mergedSourceNodes.set(extNode.id, extNode);
      }

      const mergedSourceChains = new Map<string, ProxyChain>();
      for (const ch of this.historicalProxyChainsById.values()) {
        mergedSourceChains.set(ch.id, ch);
      }
      for (const ch of snapshot.proxyChains) {
        mergedSourceChains.set(ch.id, ch);
      }
      for (const extCh of remapOptions?.sourceProxyChains ?? []) {
        mergedSourceChains.set(extCh.id, extCh);
      }

      const targetDescriptors: BackupProxyNodeDescriptor[] = snapshot.proxyNodes.map((node) => ({
        id: node.id,
        dedupKey: this.buildNodeDedupKey(node),
        protocol: node.protocol,
        tls: node.tls,
        server: node.server,
        port: node.port,
        sni: node.sni,
        outboundConfig: extractNodeCredentialsForStorage(node.outboundConfig).sanitizedOutbound,
      }));

      const rawPrepared = prepareImportedProfiles(decryptedProfiles, {
        existingProfiles: snapshot.profiles,
        regenerateFingerprints: parsed.regenerateFingerprints,
        validNodeIds,
        validChainIds,
        proxyNodeIdMap: remapOptions?.proxyNodeIdMap,
        proxyChainIdMap: remapOptions?.proxyChainIdMap,
        sourceProxyNodes: Array.from(mergedSourceNodes.values()),
        targetProxyNodes: targetDescriptors,
        sourceProxyChains: Array.from(mergedSourceChains.values()),
        targetProxyChains: snapshot.proxyChains,
      });

      const accumulatedProfiles: Profile[] = [...snapshot.profiles];
      const nextProfiles: Profile[] = [];
      for (const preparedProfile of rawPrepared) {
        let resolvedBinding = {
          dedicatedMixedPort: preparedProfile.proxy.dedicatedMixedPort,
          dedicatedDnsPort: preparedProfile.proxy.dedicatedDnsPort,
        };
        if (this.probeHostPortsOnAllocate) {
          const slot = computeProfileSubnetSlot(resolvedBinding.dedicatedMixedPort);
          const workspaceVncPort = 5900 + slot * 2;
          const browserVncPort = 5900 + slot * 2 + 1;
          const [mixedFree, dnsFree, wsVncFree, brVncFree] = await Promise.all([
            this.portFreeProbe(resolvedBinding.dedicatedMixedPort),
            this.portFreeProbe(resolvedBinding.dedicatedDnsPort, true),
            this.portFreeProbe(workspaceVncPort),
            this.portFreeProbe(browserVncPort),
          ]);
          if (
            !mixedFree ||
            !dnsFree ||
            !wsVncFree ||
            !brVncFree ||
            this.hasPortOrSlotConflict(accumulatedProfiles, resolvedBinding)
          ) {
            resolvedBinding = await this.allocateHostAvailablePorts(accumulatedProfiles);
          }
        }

        const filteredOverrides = (preparedProfile.proxy.domainExitOverrides ?? []).filter((ov) =>
          ov.targetMode === 'node'
            ? validNodeIds.has(ov.targetId)
            : validChainIds.has(ov.targetId),
        );
        const validated = ProfileSchema.parse({
          ...preparedProfile,
          partitionEpoch: 0,
          proxy: {
            ...preparedProfile.proxy,
            domainExitOverrides: filteredOverrides,
            dedicatedMixedPort: resolvedBinding.dedicatedMixedPort,
            dedicatedDnsPort: resolvedBinding.dedicatedDnsPort,
          },
          geo: buildClearedGeoAlignment(preparedProfile.geo.localeMode),
          claudeAccount: {
            ...preparedProfile.claudeAccount,
            activeSessionCount: 0,
          },
        });
        this.assertUniqueProfilePortsAndSubnetSlot(accumulatedProfiles, validated.proxy);
        accumulatedProfiles.push(validated);
        nextProfiles.push(validated);
      }

      return this.store.mutate((draft) => {
        for (const nextProfile of nextProfiles) {
          this.assertUniqueProfilePortsAndSubnetSlot(draft.profiles, nextProfile.proxy);
          draft.profiles.push(nextProfile);
          this.managedSessionCounts.delete(nextProfile.id);
        }
        return nextProfiles;
      });
    });

    await this.syncMihomoSidecarSafe();
    return imported;
  }

  public async shutdown(options?: {
    stopBaseVm?: boolean;
    forceStopBaseVm?: boolean;
  }): Promise<void> {
    this.isShuttingDown = true;
    this.stopSubscriptionAutoRefreshTimer();
    this.stopGuestTelemetryPollingLoop();
    this.stopAllGuestOpenUrlRealtimeWatchers();
    this.egressWatchdog.stop();
    for (const timer of this.pendingPostOAuthProbeTimers) {
      clearTimeout(timer);
    }
    this.pendingPostOAuthProbeTimers.clear();

    const inFlightIds = Array.from(this.inFlightRuntimeStarts.keys());
    for (const [profileId, startPromise] of this.inFlightRuntimeStarts.entries()) {
      this.abortedInFlightStarts.set(startPromise, {
        reason: 'shutdown',
        errorMessage: 'Profile runtime start aborted because DeckService is shutting down.',
      });
      this.inFlightRuntimeStarts.delete(profileId);
    }

    const state = this.store.getState();
    for (const profile of state.profiles) {
      this.safeCloseVncPopout(profile.id);
      this.closeProfileGuestTerminalPtyBestEffort(profile);
    }
    for (const profileId of inFlightIds) {
      this.safeCloseVncPopout(profileId);
    }

    if (this.embeddedBrowserManager) {
      await this.withBoundedShutdownTimeout(
        this.embeddedBrowserManager.closeAll().catch(() => undefined),
        5_000,
      );
    }
    if (this.isolatedWindowManager) {
      await this.withBoundedShutdownTimeout(
        this.isolatedWindowManager.closeAll().catch(() => undefined),
        5_000,
      );
    }

    await (typeof this.mihomo.shutdown === 'function'
      ? this.mihomo.shutdown()
      : this.mihomo.stop()
    ).catch(() => undefined);

    const persistedRuntimeSettings = (
      state as { runtimeSettings?: Partial<RuntimeSettings> }
    ).runtimeSettings;
    const rawKeepWarm =
      persistedRuntimeSettings?.baseVmKeepWarmMinutes ??
      this.runtimeSettings.baseVmKeepWarmMinutes;
    const configuredKeepWarm =
      typeof rawKeepWarm === 'number' && Number.isInteger(rawKeepWarm) && rawKeepWarm >= 0
        ? Math.min(120, rawKeepWarm)
        : 20;
    const stopBaseVm =
      options?.forceStopBaseVm === true || options?.stopBaseVm === true
        ? true
        : options?.stopBaseVm === false
          ? false
          : configuredKeepWarm === 0;
    const armIdleVmShutdownMinutes =
      !stopBaseVm && configuredKeepWarm > 0 ? configuredKeepWarm : undefined;

    const runtimeWithStopAll = this.runtimeManager as RuntimeStorageCapable;
    if (typeof runtimeWithStopAll.stopAll === 'function') {
      const stopAllOptions: StopAllRuntimeOptions =
        armIdleVmShutdownMinutes !== undefined
          ? { stopBaseVm, armIdleVmShutdownMinutes }
          : { stopBaseVm };
      await this.withBoundedShutdownTimeout(
        runtimeWithStopAll.stopAll(stopAllOptions).catch(() => undefined),
        30_000,
      );
    } else {
      const busyIds = new Set<string>(inFlightIds);
      for (const profile of state.profiles) {
        if (this.isProfileRuntimeBusy(profile.id)) {
          busyIds.add(profile.id);
        }
      }
      await Promise.allSettled(
        Array.from(busyIds).map((profileId) => this.runtimeManager.stop(profileId)),
      );
    }

    await this.mihomo.stop().catch(() => undefined);
    this.translationService.flushPersistedStreamsSync();
    this.translationService.dispose();

    this.managedSessionCounts.clear();
    this.profileActivatedAtMs.clear();
    this.deferredMihomoSyncProfiles.clear();
    this.frozenActiveProfileNodes.clear();
    this.pendingEgressResetOnStop.clear();
    this.guestStreamCursors.clear();
    this.lastGuestStreamPollAt.clear();
    this.lastGuestAuthProbeAt.clear();
    this.guestOpenUrlCursors.clear();
    this.seenGuestOpenUrlIds.clear();
    this.guestRuntimeStartedAtMs.clear();
  }

  private async withBoundedShutdownTimeout(work: Promise<void>, timeoutMs: number): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        work,
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
          timer.unref?.();
        }),
      ]);
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  }

  private getProfileScratchToolDir(profileId: string): string {
    return path.join(os.tmpdir(), resolveHostScratchRootName(), 'scratch-tools', profileId);
  }

  private createJailedBridgeForProfile(profileId: string): JailedProjectBridge {
    const profile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    const validatedMounts: AuthorizedMount[] = [];
    for (const mount of profile.authorizedMounts) {
      const checked = validateAuthorizedMount(
        { hostPath: mount.hostPath, guestAlias: mount.guestAlias, readOnly: mount.readOnly },
        validatedMounts,
        { homeDir: this.homeDir, id: mount.id },
      );
      validatedMounts.push(checked);
    }

    const alignedTz =
      profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone)
        ? profile.geo.resolvedTimezone
        : 'UTC';
    const defaultLocale = getDefaultLocaleForMode(profile.geo.localeMode);
    const alignedLocale = isAllowedPosixLocaleForMode(
      profile.geo.resolvedLocale,
      profile.geo.localeMode,
    )
      ? profile.geo.resolvedLocale
      : defaultLocale.posixLocale;

    return new JailedProjectBridge({
      authorizedMounts: validatedMounts,
      scratchToolDir: this.getProfileScratchToolDir(profile.id),
      allowExec: false,
      alignedTz,
      alignedLocale,
      localeMode: profile.geo.localeMode,
    });
  }

  private computePreVaultDedupKey(
    node: ProxyNode,
    extraCreds?: {
      username?: string;
      password?: string;
      uuid?: string;
      privateKey?: string;
      token?: string;
    },
  ): string {
    if (node.dedupKey && node.dedupKey.trim().length > 0) {
      return node.dedupKey;
    }
    return buildAutoProxyDedupKey({
      protocol: node.protocol,
      tls: node.tls,
      server: node.server,
      port: node.port,
      username: extraCreds?.username,
      password: extraCreds?.password,
      uuid: extraCreds?.uuid,
      privateKey: extraCreds?.privateKey,
      token: extraCreds?.token,
      sni: node.sni,
      outboundConfig: node.outboundConfig,
    });
  }

  private buildNodeDedupKey(node: ProxyNode): string {
    if (node.dedupKey && node.dedupKey.trim().length > 0) {
      return node.dedupKey;
    }
    const rehydrated = node.secretRefId
      ? rehydrateProxyNode(node, (secretId) => this.vault.getSecret(secretId), { strict: false })
      : node;
    return buildAutoProxyDedupKey({
      protocol: rehydrated.protocol,
      tls: rehydrated.tls,
      server: rehydrated.server,
      port: rehydrated.port,
      sni: rehydrated.sni,
      outboundConfig: rehydrated.outboundConfig,
    });
  }

  private sanitizeImportedNodes(nodes: readonly ProxyNode[]): ProxyNode[] {
    return nodes.map((node) => {
      const dedupKey = this.computePreVaultDedupKey(node);
      const { sanitizedOutbound, secretPayload } = extractNodeCredentialsForStorage(
        node.outboundConfig,
      );
      const secretRefId =
        Object.keys(secretPayload).length > 0
          ? this.vault.putSecret(JSON.stringify(secretPayload), node.secretRefId ?? undefined)
          : null;
      return {
        ...node,
        outboundConfig: sanitizedOutbound,
        dedupKey,
        secretRefId,
      };
    });
  }

  private recordProxyCatalogHistory(
    nodes: readonly ProxyNode[],
    chains: readonly ProxyChain[],
  ): void {
    for (const node of nodes) {
      setBoundedMapEntry(this.historicalProxyNodesById, node.id, {
        id: node.id,
        dedupKey: this.buildNodeDedupKey(node),
        protocol: node.protocol,
        tls: node.tls,
        server: node.server,
        port: node.port,
        sni: node.sni,
        outboundConfig: extractNodeCredentialsForStorage(node.outboundConfig).sanitizedOutbound,
      });
    }
    for (const chain of chains) {
      setBoundedMapEntry(this.historicalProxyChainsById, chain.id, structuredClone(chain));
    }
  }

  private hasPortOrSlotConflict(
    existingProfiles: readonly Profile[],
    candidateBinding: Pick<Profile['proxy'], 'dedicatedMixedPort' | 'dedicatedDnsPort'>,
  ): boolean {
    try {
      this.assertUniqueProfilePortsAndSubnetSlot(existingProfiles, candidateBinding);
      return false;
    } catch {
      return true;
    }
  }

  private runExclusiveProfileAllocation<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.profileAllocationLock.then(fn, fn);
    this.profileAllocationLock = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private isProfileRuntimeBusy(profileId: string): boolean {
    const status = this.runtimeManager.getStatus(profileId)?.status;
    return (
      this.inFlightRuntimeStarts.has(profileId) ||
      status === 'running' ||
      status === 'provisioning' ||
      status === 'verifying_egress'
    );
  }

  public async isLoopbackPortFree(port: number, checkUdp = false): Promise<boolean> {
    const tcpAccepting = await new Promise<boolean>((resolve) => {
      const sock = net.createConnection({ host: '127.0.0.1', port });
      sock.unref();
      let settled = false;
      const finish = (inUse: boolean): void => {
        if (settled) {
          return;
        }
        settled = true;
        sock.removeAllListeners();
        sock.destroy();
        resolve(inUse);
      };
      sock.setTimeout(100, () => finish(false));
      sock.once('connect', () => finish(true));
      sock.once('error', (err: NodeJS.ErrnoException) => {
        if (err.code === 'EACCES') {
          finish(true);
          return;
        }
        finish(false);
      });
    });
    if (tcpAccepting) {
      return false;
    }

    const tcpBindable = await new Promise<boolean>((resolve) => {
      const probe = net.createServer();
      probe.unref();
      probe.once('error', () => {
        resolve(false);
      });
      probe.listen({ port, host: '127.0.0.1', exclusive: true }, () => {
        probe.close(() => resolve(true));
      });
    });
    if (!tcpBindable) {
      return false;
    }

    if (!checkUdp) {
      return true;
    }

    return new Promise<boolean>((resolve) => {
      const udpSocket = dgram.createSocket('udp4');
      udpSocket.unref();
      let settled = false;
      const finish = (free: boolean): void => {
        if (settled) {
          return;
        }
        settled = true;
        udpSocket.removeAllListeners();
        try {
          udpSocket.close(() => resolve(free));
        } catch {
          resolve(free);
        }
      };
      udpSocket.once('error', () => {
        if (settled) {
          return;
        }
        settled = true;
        udpSocket.removeAllListeners();
        try {
          udpSocket.close();
        } catch {
          // Socket may remain unbound after EADDRINUSE
        }
        resolve(false);
      });
      try {
        udpSocket.bind({ port, address: '127.0.0.1', exclusive: true }, () => {
          finish(true);
        });
      } catch {
        finish(false);
      }
    });
  }

  private async allocateHostAvailablePorts(
    existingProfiles: readonly Profile[],
  ): Promise<{ dedicatedMixedPort: number; dedicatedDnsPort: number }> {
    const busyBindings: Array<Pick<Profile['proxy'], 'dedicatedMixedPort' | 'dedicatedDnsPort'>> =
      existingProfiles.map((p) => ({
        dedicatedMixedPort: p.proxy.dedicatedMixedPort,
        dedicatedDnsPort: p.proxy.dedicatedDnsPort,
      }));
    if (!this.probeHostPortsOnAllocate) {
      return allocateDedicatedPorts(busyBindings);
    }

    const usedPorts = new Set<number>();
    const usedSlots = new Set<number>();
    for (const b of busyBindings) {
      usedPorts.add(b.dedicatedMixedPort);
      usedPorts.add(b.dedicatedDnsPort);
      usedSlots.add(computeProfileSubnetSlot(b.dedicatedMixedPort));
    }
    if (usedSlots.size >= 250) {
      throw new Error('Exhausted isolated /30 subnet slots (max 250 concurrent profiles)');
    }

    let selectedMixedPort = -1;
    for (let slot = 1; slot <= 250; slot += 1) {
      if (usedSlots.has(slot)) {
        continue;
      }
      const workspaceVncPort = 5900 + slot * 2;
      const browserVncPort = 5900 + slot * 2 + 1;
      if (usedPorts.has(workspaceVncPort) || usedPorts.has(browserVncPort)) {
        continue;
      }
      const [wsVncFree, brVncFree] = await Promise.all([
        this.portFreeProbe(workspaceVncPort),
        this.portFreeProbe(browserVncPort),
      ]);
      if (!wsVncFree || !brVncFree) {
        continue;
      }

      for (let mixedPort = 24100 + (slot - 1); mixedPort <= 28999; mixedPort += 250) {
        if (usedPorts.has(mixedPort)) {
          continue;
        }
        if (await this.portFreeProbe(mixedPort)) {
          selectedMixedPort = mixedPort;
          break;
        }
      }
      if (selectedMixedPort !== -1) {
        break;
      }
    }

    if (selectedMixedPort === -1) {
      throw new Error(
        'No host-available loopback port bundle found across remaining /30 profile subnet slots.',
      );
    }

    let selectedDnsPort = -1;
    for (let dnsPort = 34100; dnsPort <= 38999; dnsPort += 1) {
      if (usedPorts.has(dnsPort) || dnsPort === selectedMixedPort) {
        continue;
      }
      if (await this.portFreeProbe(dnsPort, true)) {
        selectedDnsPort = dnsPort;
        break;
      }
    }

    if (selectedDnsPort === -1) {
      throw new Error(
        'No host-available loopback DNS port found in dedicated range (34100..38999).',
      );
    }

    return {
      dedicatedMixedPort: selectedMixedPort,
      dedicatedDnsPort: selectedDnsPort,
    };
  }

  private assertUniqueProfilePortsAndSubnetSlot(
    existingProfiles: readonly Profile[],
    candidateBinding: Pick<Profile['proxy'], 'dedicatedMixedPort' | 'dedicatedDnsPort'>,
    excludeProfileId?: string,
  ): void {
    if (candidateBinding.dedicatedMixedPort === candidateBinding.dedicatedDnsPort) {
      throw new Error(
        `dedicatedMixedPort and dedicatedDnsPort must differ (got ${candidateBinding.dedicatedMixedPort}).`,
      );
    }
    const candidateSlot = computeProfileSubnetSlot(candidateBinding.dedicatedMixedPort);
    for (const other of existingProfiles) {
      if (excludeProfileId && other.id === excludeProfileId) {
        continue;
      }
      if (
        other.proxy.dedicatedMixedPort === candidateBinding.dedicatedMixedPort ||
        other.proxy.dedicatedDnsPort === candidateBinding.dedicatedMixedPort
      ) {
        throw new Error(
          `dedicatedMixedPort ${candidateBinding.dedicatedMixedPort} collides with existing profile "${other.name}".`,
        );
      }
      if (
        other.proxy.dedicatedDnsPort === candidateBinding.dedicatedDnsPort ||
        other.proxy.dedicatedMixedPort === candidateBinding.dedicatedDnsPort
      ) {
        throw new Error(
          `dedicatedDnsPort ${candidateBinding.dedicatedDnsPort} collides with existing profile "${other.name}".`,
        );
      }
      const otherSlot = computeProfileSubnetSlot(other.proxy.dedicatedMixedPort);
      if (otherSlot === candidateSlot) {
        throw new Error(
          `Isolated /30 subnet slot ${candidateSlot} (port ${candidateBinding.dedicatedMixedPort}) collides with existing profile "${other.name}" (port ${other.proxy.dedicatedMixedPort}).`,
        );
      }
    }
  }

  private assertBoundProxyNodesRehydratableStrict(
    state: { proxyNodes: ProxyNode[]; proxyChains: ProxyChain[] },
    profile: Profile,
  ): Set<string> {
    const requiredNodeIds = new Set<string>();
    const targetId = profile.proxy.targetId;
    if (!targetId) {
      return requiredNodeIds;
    }

    if (profile.proxy.mode === 'node') {
      requiredNodeIds.add(targetId);
    } else {
      const chain = state.proxyChains.find((c) => c.id === targetId);
      if (!chain) {
        throw new Error(`Proxy chain "${targetId}" bound to profile "${profile.name}" does not exist.`);
      }
      for (const hopId of chain.hopNodeIds) {
        requiredNodeIds.add(hopId);
      }
    }

    const nodeById = new Map(state.proxyNodes.map((n) => [n.id, n]));
    for (const override of profile.proxy.domainExitOverrides ?? []) {
      if (!override.enabled) {
        continue;
      }
      if (override.targetMode === 'node') {
        if (!nodeById.has(override.targetId)) {
          throw new Error(formatRemovedDomainOverrideError(override));
        }
        requiredNodeIds.add(override.targetId);
      } else {
        const overrideChain = state.proxyChains.find((c) => c.id === override.targetId);
        if (!overrideChain || overrideChain.hopNodeIds.some((hopId) => !nodeById.has(hopId))) {
          throw new Error(formatRemovedDomainOverrideError(override));
        }
        for (const hopId of overrideChain.hopNodeIds) {
          requiredNodeIds.add(hopId);
        }
      }
    }

    for (const nodeId of requiredNodeIds) {
      const node = nodeById.get(nodeId);
      if (!node) {
        throw new Error(`Proxy node "${nodeId}" bound to profile "${profile.name}" does not exist.`);
      }
      rehydrateProxyNode(node, (secretId) => this.vault.getSecret(secretId), { strict: true });
    }
    return requiredNodeIds;
  }

  private safeCloseVncPopout(profileId: string): void {
    try {
      this.vncPopoutCloser?.(profileId);
    } catch {
      // Never allow UI popout teardown errors to disrupt fail-closed runtime teardown
    }
  }

  private safeBroadcastState(reason: string): void {
    if (this.isShuttingDown) {
      return;
    }
    try {
      this.onStateBroadcast?.(reason);
    } catch {
      // Never allow renderer broadcast errors to disrupt fail-closed background handlers
    }
  }

  private safeEmitEmbeddedBrowserState(snapshot: EmbeddedBrowserStateSnapshot): void {
    if (this.isShuttingDown) {
      return;
    }
    try {
      this.onEmbeddedBrowserStateCallback?.(snapshot);
    } catch {
      // Never allow renderer broadcast errors to disrupt embedded browser state notifications
    }
  }

  private safeEmitWorkbenchNavigate(event: WorkbenchNavigationEvent): void {
    if (this.isShuttingDown) {
      return;
    }
    try {
      this.onWorkbenchNavigateCallback?.(WorkbenchNavigationEventSchema.parse(event));
    } catch {
      // Never allow renderer broadcast errors to disrupt workbench navigation notifications
    }
  }

  private safeEmitGuestTerminalEvent(event: GuestTerminalOutputEvent): void {
    if (this.isShuttingDown) {
      return;
    }
    try {
      this.onGuestTerminalEventCallback?.(GuestTerminalOutputEventSchema.parse(event));
    } catch {
      // Never allow renderer broadcast errors to disrupt guest terminal PTY streams
    }
  }

  private closeProfileGuestTerminalPtyBestEffort(profile: Profile): void {
    if (typeof this.runtimeManager.closeGuestTerminalPty !== 'function') {
      return;
    }
    try {
      this.runtimeManager.closeGuestTerminalPty(profile);
    } catch {
      // Ignore best-effort PTY teardown errors when runtime is already stopped
    }
  }

  private getLiveSessionCount(profileId: string): number {
    const runtimeRunning = this.runtimeManager.getStatus(profileId)?.status === 'running';
    const isolatedWinOpen =
      this.isolatedWindowManager?.listOpen().some((w) => w.profileId === profileId) ?? false;
    const embeddedTabsOpen = Boolean(this.embeddedBrowserManager?.hasOpenTabs(profileId));
    return (runtimeRunning ? 1 : 0) + (isolatedWinOpen ? 1 : 0) + (embeddedTabsOpen ? 1 : 0);
  }

  private syncPersistedActiveSessionCount(profileId: string): void {
    const liveCount = this.getLiveSessionCount(profileId);
    this.managedSessionCounts.set(profileId, liveCount);
    const existing = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!existing || existing.claudeAccount.activeSessionCount === liveCount) {
      return;
    }
    this.store.mutate((draft) => {
      const target = draft.profiles.find((p) => p.id === profileId);
      if (target && target.claudeAccount.activeSessionCount !== liveCount) {
        target.claudeAccount = {
          ...target.claudeAccount,
          activeSessionCount: liveCount,
        };
      }
    });
  }

  private collectValidatedImportedChains(
    rawChains: readonly ProxyChain[] | undefined,
    importedNodes: readonly ProxyNode[],
  ): ProxyChain[] {
    if (!rawChains || rawChains.length === 0) {
      return [];
    }
    const nodeById = new Map(importedNodes.map((n) => [n.id, n]));
    const validated: ProxyChain[] = [];
    for (const rawChain of rawChains) {
      const parsed = ProxyChainSchema.safeParse(rawChain);
      if (!parsed.success) {
        continue;
      }
      const uniqueHops = new Set(parsed.data.hopNodeIds);
      if (uniqueHops.size !== parsed.data.hopNodeIds.length) {
        continue;
      }
      const hopNodes: ProxyNode[] = [];
      let allHopsExist = true;
      for (const hopId of parsed.data.hopNodeIds) {
        const node = nodeById.get(hopId);
        if (!node) {
          allHopsExist = false;
          break;
        }
        hopNodes.push(node);
      }
      if (!allHopsExist || !validateProxyChainCompatibility(hopNodes).valid) {
        continue;
      }
      validated.push(parsed.data);
    }
    return validated;
  }

  private assertValidProxyTarget(
    state: { proxyNodes: ProxyNode[]; proxyChains: ProxyChain[] },
    mode: 'node' | 'chain',
    targetId: string,
  ): void {
    if (mode === 'node') {
      if (!state.proxyNodes.some((n) => n.id === targetId)) {
        throw new Error(`Proxy node "${targetId}" does not exist.`);
      }
    } else if (!state.proxyChains.some((c) => c.id === targetId)) {
      throw new Error(`Proxy chain "${targetId}" does not exist.`);
    }
  }

  private redactHomeDirAnywhere(rawText: string, primaryHomeDir: string): string {
    let out = redactHomeDirForDisplay(rawText, primaryHomeDir);
    for (const candidate of [primaryHomeDir, os.homedir()]) {
      const normalized = candidate.trim().replace(/[\\/]+$/, '');
      if (normalized.length > 1) {
        out = out.split(normalized).join('~');
        try {
          const real = fs.realpathSync(normalized).replace(/[\\/]+$/, '');
          if (real.length > 1) {
            out = out.split(real).join('~');
          }
        } catch {
          // Ignore non-existent homeDir override in tests
        }
      }
    }
    out = out.replace(/(^|['"\s=])\/Users\/[^/' "\s]+(?=\/|['"\s]|$)/g, '$1~');
    out = out.replace(/\/home\/[^/\s"']+/g, '~');
    out = out.replace(/(^|['"\s=])[A-Za-z]:\\Users\\[^\\'"\s]+(?=\\|['"\s]|$)/gi, '$1~');
    return out;
  }

  private redactErrorForState(rawMessage: string, extraPaths: readonly string[] = []): string {
    let cleaned = rawMessage
      .replace(
        /([?&#](?:[a-z0-9_.-]*?(?:token|auth|password|secret|key|credential|code|state|session|ticket)[a-z0-9_.-]*?)=)[^&#\s]+/gi,
        '$1[REDACTED]',
      )
      .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s@]+@/gi, '$1[REDACTED]@')
      .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}/gi, '$1[REDACTED]');

    const needles = new Set<string>();
    const addPathVariants = (rawPath: string): void => {
      const trimmed = rawPath.trim().replace(/[\\/]+$/, '');
      if (trimmed.length <= 1 || /^[A-Za-z]:$/.test(trimmed)) {
        return;
      }
      needles.add(trimmed);
      try {
        const resolved = path.resolve(trimmed).replace(/[\\/]+$/, '');
        if (resolved.length > 1 && !/^[A-Za-z]:$/.test(resolved)) {
          needles.add(resolved);
        }
        const real = fs.realpathSync(resolved).replace(/[\\/]+$/, '');
        if (real.length > 1 && !/^[A-Za-z]:$/.test(real)) {
          needles.add(real);
        }
      } catch {
        // Ignore non-existent paths during error redaction
      }
    };

    addPathVariants(this.dataDir);
    if (this.userDataDir) {
      addPathVariants(this.userDataDir);
    }
    if (this.appBundlePath) {
      addPathVariants(this.appBundlePath);
    }
    addPathVariants(os.homedir());
    if (this.homeDir) {
      addPathVariants(this.homeDir);
    }
    for (const extraPath of extraPaths) {
      if (extraPath) {
        addPathVariants(extraPath);
      }
    }

    const sortedNeedles = Array.from(needles).sort((a, b) => b.length - a.length);
    for (const needle of sortedNeedles) {
      cleaned = cleaned.split(needle).join('[REDACTED_PATH]');
    }
    return cleaned;
  }

  private async stopAffectedProfilesLoop(
    isProfileAffected: (
      profile: Profile,
      state: ReturnType<DeckStateStore['getState']>,
    ) => boolean,
    maxPasses = 4,
  ): Promise<void> {
    for (let pass = 0; pass < maxPasses; pass += 1) {
      const liveState = this.store.getState();
      const openWindowProfileIds = new Set(
        (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
      );
      const affectedToStop = liveState.profiles.filter(
        (profile) =>
          isProfileAffected(profile, liveState) &&
          (this.isProfileRuntimeBusy(profile.id) ||
            openWindowProfileIds.has(profile.id) ||
            Boolean(this.embeddedBrowserManager?.hasOpenTabs(profile.id))),
      );
      if (affectedToStop.length === 0) {
        return;
      }
      for (const profile of affectedToStop) {
        this.safeCloseVncPopout(profile.id);
        if (this.isProfileRuntimeBusy(profile.id)) {
          await this.stopProfileRuntime(profile.id);
        }
        if (this.embeddedBrowserManager?.hasOpenTabs(profile.id)) {
          await this.embeddedBrowserManager.closeProfileTabs(profile.id).catch(() => undefined);
        }
        if (
          openWindowProfileIds.has(profile.id) ||
          (this.isolatedWindowManager?.listOpen().some((w) => w.profileId === profile.id) ?? false)
        ) {
          await this.isolatedWindowManager?.closeWindow(profile.id).catch(() => undefined);
        }
        this.syncPersistedActiveSessionCount(profile.id);
        this.lastEgressByProfile.delete(profile.id);
      }
    }
  }

  private assertNoAffectedProfilesBusy(
    profiles: readonly Profile[],
    isProfileAffected: (profile: Profile) => boolean,
    operationLabel: string,
  ): void {
    const openWindowProfileIds = new Set(
      (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
    );
    for (const profile of profiles) {
      if (!isProfileAffected(profile)) {
        continue;
      }
      if (
        this.isProfileRuntimeBusy(profile.id) ||
        openWindowProfileIds.has(profile.id) ||
        Boolean(this.embeddedBrowserManager?.hasOpenTabs(profile.id))
      ) {
        throw new Error(
          `Cannot complete ${operationLabel}: affected profile "${profile.name}" became active concurrently. Stop the profile and retry.`,
        );
      }
    }
  }

  private async withProxyPoolMutationLock<T>(fn: () => Promise<T>): Promise<T> {
    const previous = this.proxyPoolMutationLock;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const nextChain = previous.then(
      () => gate,
      () => gate,
    );
    this.proxyPoolMutationLock = nextChain;

    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private async runExclusiveProxyPoolMutation<T>(fn: () => Promise<T>): Promise<T> {
    return this.withProxyPoolMutationLock(fn);
  }

  private async runExclusiveForSource<T>(sourceId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.proxyRefreshLocks.get(sourceId) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const nextChain = previous.then(
      () => gate,
      () => gate,
    );
    this.proxyRefreshLocks.set(sourceId, nextChain);

    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.proxyRefreshLocks.get(sourceId) === nextChain) {
        this.proxyRefreshLocks.delete(sourceId);
      }
    }
  }

  private async cleanupProfileRuntimeArtifacts(
    profileId: string,
    options?: { runtimeMode?: RuntimeMode },
  ): Promise<void> {
    if (typeof this.runtimeManager.removeProfileArtifacts === 'function') {
      await this.runtimeManager.removeProfileArtifacts(
        profileId,
        options?.runtimeMode ? { runtimeMode: options.runtimeMode } : undefined,
      );
    }
    const runtimesRoot = path.resolve(this.dataDir, 'runtimes');
    const runtimeDir = path.resolve(runtimesRoot, profileId);
    if (runtimeDir.startsWith(`${runtimesRoot}${path.sep}`)) {
      fs.rmSync(runtimeDir, { recursive: true, force: true });
    }
    for (const scratchRootName of new Set([resolveHostScratchRootName(), 'claudedeck-scratch'])) {
      const tmpScratchRoot = path.resolve(os.tmpdir(), scratchRootName, 'scratch-tools');
      const tmpScratchDir = path.resolve(tmpScratchRoot, profileId);
      if (tmpScratchDir.startsWith(`${tmpScratchRoot}${path.sep}`)) {
        try {
          fs.rmSync(tmpScratchDir, { recursive: true, force: true });
        } catch {
          // Ignore permissions on legacy shared scratch root owned by another UID
        }
      }
    }
    const legacyScratchToolsRoot = path.resolve(this.dataDir, 'scratch-tools');
    const legacyScratchToolDir = path.resolve(legacyScratchToolsRoot, profileId);
    if (legacyScratchToolDir.startsWith(`${legacyScratchToolsRoot}${path.sep}`)) {
      fs.rmSync(legacyScratchToolDir, { recursive: true, force: true });
    }
  }

  private getRequiredMihomoProtocolForProfile(
    state: { proxyNodes: readonly ProxyNode[]; proxyChains: readonly ProxyChain[] },
    profile: Profile,
  ): string | null {
    const targetId = profile.proxy.targetId;
    if (!targetId) {
      return null;
    }
    const nodeById = new Map(state.proxyNodes.map((n) => [n.id, n]));
    const candidateNodes: ProxyNode[] = [];
    if (profile.proxy.mode === 'node') {
      const node = nodeById.get(targetId);
      if (node) {
        candidateNodes.push(node);
      }
    } else if (profile.proxy.mode === 'chain') {
      const chain = state.proxyChains.find((c) => c.id === targetId);
      if (chain) {
        for (const hopId of chain.hopNodeIds) {
          const hop = nodeById.get(hopId);
          if (hop) {
            candidateNodes.push(hop);
          }
        }
      }
    }
    for (const override of profile.proxy.domainExitOverrides ?? []) {
      if (!override.enabled) {
        continue;
      }
      if (override.targetMode === 'node') {
        const node = nodeById.get(override.targetId);
        if (node) {
          candidateNodes.push(node);
        }
      } else if (override.targetMode === 'chain') {
        const overrideChain = state.proxyChains.find((c) => c.id === override.targetId);
        if (overrideChain) {
          for (const hopId of overrideChain.hopNodeIds) {
            const hop = nodeById.get(hopId);
            if (hop) {
              candidateNodes.push(hop);
            }
          }
        }
      }
    }
    for (const node of candidateNodes) {
      const proto = node.protocol.toLowerCase();
      if (MIHOMO_BINARY_REQUIRED_PROTOCOLS.has(proto)) {
        return proto;
      }
    }
    return null;
  }

  public async handleMihomoUnexpectedExit(
    code: number | null = null,
    signal: NodeJS.Signals | null = null,
    context?: MihomoUnexpectedExitContext,
  ): Promise<void> {
    if (this.isShuttingDown) {
      return;
    }

    const scopedProfileId =
      typeof context?.profileId === 'string' && context.profileId.trim().length > 0
        ? context.profileId.trim()
        : null;

    const exitSummaryParts: string[] = [];
    if (code !== null && code !== undefined) {
      exitSummaryParts.push(`code=${String(code)}`);
    }
    if (signal) {
      exitSummaryParts.push(`signal=${String(signal)}`);
    }
    const exitMeta = exitSummaryParts.length > 0 ? ` (${exitSummaryParts.join(', ')})` : '';
    const rawStderrSnippet =
      typeof context?.recentStderr === 'string'
        ? context.recentStderr.replace(/\s+/g, ' ').trim().slice(0, 320)
        : '';

    if (scopedProfileId) {
      this.lastEgressByProfile.delete(scopedProfileId);
      const targetProfile = this.store.getState().profiles.find((p) => p.id === scopedProfileId);
      const mountPaths = targetProfile ? targetProfile.authorizedMounts.map((m) => m.hostPath) : [];
      const rawScopedMessage = rawStderrSnippet
        ? `Mihomo proxy sidecar exited unexpectedly${exitMeta}: ${rawStderrSnippet}; runtime stopped (fail-closed).`
        : `Mihomo proxy sidecar exited unexpectedly${exitMeta}; runtime stopped (fail-closed).`;
      const sanitizedScopedMessage = this.redactErrorForState(rawScopedMessage, mountPaths);

      const inFlightStart = this.inFlightRuntimeStarts.get(scopedProfileId);
      if (inFlightStart) {
        this.abortedInFlightStarts.set(inFlightStart, {
          reason: 'mihomo-exit',
          errorMessage: sanitizedScopedMessage,
          scopedErrorStatus: true,
        });
        this.inFlightRuntimeStarts.delete(scopedProfileId);
      }

      this.safeCloseVncPopout(scopedProfileId);
      this.stopGuestOpenUrlRealtimeWatcher(scopedProfileId);
      await this.embeddedBrowserManager?.closeProfileTabs(scopedProfileId).catch(() => undefined);
      await this.isolatedWindowManager?.closeWindow(scopedProfileId).catch(() => undefined);
      await this.runtimeManager.stop(scopedProfileId).catch(() => undefined);
      this.managedSessionCounts.set(scopedProfileId, 0);

      if (targetProfile) {
        const nowIso = new Date().toISOString();
        this.store.mutate((draft) => {
          const target = draft.profiles.find((p) => p.id === scopedProfileId);
          if (target) {
            target.status = 'error';
            target.claudeAccount = {
              ...target.claudeAccount,
              activeSessionCount: 0,
            };
            target.lastError = this.redactErrorForState(
              rawScopedMessage,
              target.authorizedMounts.map((m) => m.hostPath),
            );
            target.updatedAt = nowIso;
          }
        });
      }

      this.safeBroadcastState('mihomo-unexpected-exit');
      return;
    }

    this.lastEgressByProfile.clear();
    const inFlightIds = Array.from(this.inFlightRuntimeStarts.keys());
    for (const [profileId, startPromise] of this.inFlightRuntimeStarts.entries()) {
      this.abortedInFlightStarts.set(startPromise, {
        reason: 'mihomo-exit',
        errorMessage: 'Mihomo proxy sidecar exited unexpectedly; runtime stopped (fail-closed).',
      });
      this.inFlightRuntimeStarts.delete(profileId);
    }

    const closedWindowIds = new Set([
      ...(this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
      ...(this.embeddedBrowserManager?.listActiveProfileIds() ?? []),
    ]);
    this.stopAllGuestOpenUrlRealtimeWatchers();
    await this.embeddedBrowserManager?.closeAll().catch(() => undefined);
    await this.isolatedWindowManager?.closeAll().catch(() => undefined);
    const state = this.store.getState();
    const stoppedSet = new Set<string>(inFlightIds);
    for (const profileId of inFlightIds) {
      this.safeCloseVncPopout(profileId);
      await this.runtimeManager.stop(profileId).catch(() => undefined);
      this.managedSessionCounts.set(profileId, 0);
    }
    for (const profile of state.profiles) {
      const live = this.runtimeManager.getStatus(profile.id);
      if (
        live &&
        (live.status === 'running' ||
          live.status === 'provisioning' ||
          live.status === 'verifying_egress')
      ) {
        this.safeCloseVncPopout(profile.id);
        await this.runtimeManager.stop(profile.id).catch(() => undefined);
        stoppedSet.add(profile.id);
      } else if (closedWindowIds.has(profile.id)) {
        this.safeCloseVncPopout(profile.id);
      }
      this.managedSessionCounts.set(profile.id, 0);
    }
    await this.runtimeManager.stopAll?.().catch(() => undefined);
    if (
      stoppedSet.size > 0 ||
      closedWindowIds.size > 0 ||
      state.profiles.some((p) => p.claudeAccount.activeSessionCount > 0)
    ) {
      const nowIso = new Date().toISOString();
      this.store.mutate((draft) => {
        for (const profile of draft.profiles) {
          if (stoppedSet.has(profile.id) || closedWindowIds.has(profile.id)) {
            if (
              stoppedSet.has(profile.id) ||
              profile.status === 'running' ||
              profile.status === 'provisioning' ||
              profile.status === 'verifying_egress'
            ) {
              profile.status = 'stopped';
            }
            profile.claudeAccount = {
              ...profile.claudeAccount,
              activeSessionCount: 0,
            };
            profile.lastError = stoppedSet.has(profile.id)
              ? 'Mihomo proxy sidecar exited unexpectedly; runtime stopped (fail-closed).'
              : 'Mihomo proxy sidecar exited unexpectedly; isolated window closed (fail-closed).';
            profile.updatedAt = nowIso;
          } else if (profile.claudeAccount.activeSessionCount > 0) {
            profile.claudeAccount = {
              ...profile.claudeAccount,
              activeSessionCount: 0,
            };
          }
        }
      });
    }
    this.safeBroadcastState('mihomo-unexpected-exit');
  }

  private async handleRemoteTunnelReconnectExhausted(
    profileId: string,
    err: Error,
  ): Promise<void> {
    this.lastEgressByProfile.delete(profileId);
    this.safeCloseVncPopout(profileId);
    this.stopGuestOpenUrlRealtimeWatcher(profileId);
    await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
    await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
    await this.runtimeManager.stop(profileId).catch(() => undefined);
    const nextCount = this.getLiveSessionCount(profileId);
    this.managedSessionCounts.set(profileId, nextCount);

    const existing = this.store.getState().profiles.find((p) => p.id === profileId);
    if (existing) {
      const nowIso = new Date().toISOString();
      const rawReason = err?.message
        ? `Remote VPS tunnel reconnects exhausted (${err.message}); runtime stopped (fail-closed).`
        : 'Remote VPS tunnel reconnects exhausted; runtime stopped (fail-closed).';
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          target.status = 'stopped';
          target.claudeAccount = {
            ...target.claudeAccount,
            activeSessionCount: nextCount,
          };
          target.lastError = this.redactErrorForState(
            rawReason,
            target.authorizedMounts.map((m) => m.hostPath),
          );
          target.updatedAt = nowIso;
        }
      });
    }

    this.safeBroadcastState('remote-tunnel-reconnect-exhausted');
  }

  private async handleRuntimeUnexpectedExit(profileId: string, reason: string): Promise<void> {
    if (this.isShuttingDown || this.pendingProfileDeletions.has(profileId)) {
      return;
    }

    this.lastEgressByProfile.delete(profileId);
    this.safeCloseVncPopout(profileId);
    this.stopGuestOpenUrlRealtimeWatcher(profileId);
    await this.embeddedBrowserManager?.closeProfileTabs(profileId).catch(() => undefined);
    const liveCount = this.getLiveSessionCount(profileId);
    this.managedSessionCounts.set(profileId, liveCount);
    this.syncGuestTelemetryPollingLoop();

    const existing = this.store.getState().profiles.find((p) => p.id === profileId);
    if (existing) {
      const nowIso = new Date().toISOString();
      const rawMessage = reason.trim().length > 0
        ? reason.trim()
        : 'Profile runtime exited unexpectedly (fail-closed).';
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          target.status = 'error';
          target.claudeAccount = {
            ...target.claudeAccount,
            activeSessionCount: liveCount,
          };
          target.lastError = this.redactErrorForState(
            rawMessage,
            target.authorizedMounts.map((m) => m.hostPath),
          );
          target.updatedAt = nowIso;
        }
      });
    }

    this.safeBroadcastState(`runtime-unexpected-exit:${profileId}`);
  }

  private isLocalPortListening(port: number, timeoutMs = 200): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      const sock = net.createConnection({ host: '127.0.0.1', port });
      sock.unref();
      let settled = false;
      const finish = (listening: boolean): void => {
        if (settled) return;
        settled = true;
        sock.removeAllListeners();
        sock.destroy();
        resolve(listening);
      };
      sock.setTimeout(timeoutMs, () => finish(false));
      sock.once('connect', () => finish(true));
      sock.once('error', () => finish(false));
    });
  }

  private async resolveProfileMixedPortForTranslation(profileId: string): Promise<number | null> {
    if (this.isShuttingDown || this.pendingProfileDeletions.has(profileId)) {
      return null;
    }
    const state = this.store.getState();
    const profile = state.profiles.find((p) => p.id === profileId);
    if (!profile || !profile.proxy.targetId) {
      return null;
    }

    let strictNodeIds: Set<string>;
    try {
      strictNodeIds = this.assertBoundProxyNodesRehydratableStrict(state, profile);
    } catch {
      return null;
    }

    if (await this.isLocalPortListening(profile.proxy.dedicatedMixedPort)) {
      return profile.proxy.dedicatedMixedPort;
    }

    try {
      await this.syncMihomoSidecar({ strictNodeIds, targetProfile: profile });
      if (await this.isLocalPortListening(profile.proxy.dedicatedMixedPort)) {
        return profile.proxy.dedicatedMixedPort;
      }
      return null;
    } catch {
      return null;
    }
  }

  private migratePlaintextNodeSecretsIfNeeded(): void {
    const current = this.store.getState();
    const hasPlaintextSecrets = current.proxyNodes.some(
      (n) => Object.keys(extractNodeCredentialsForStorage(n.outboundConfig).secretPayload).length > 0,
    );
    if (!hasPlaintextSecrets) {
      return;
    }

    this.store.mutate((draft) => {
      draft.proxyNodes = draft.proxyNodes.map((node) => {
        const dedupKey = this.computePreVaultDedupKey(node);
        const { sanitizedOutbound, secretPayload } = extractNodeCredentialsForStorage(
          node.outboundConfig,
        );
        if (Object.keys(secretPayload).length === 0) {
          return {
            ...node,
            outboundConfig: sanitizedOutbound,
            dedupKey,
          };
        }

        let mergedSecret: Record<string, unknown> = secretPayload;
        if (node.secretRefId) {
          const existingRaw = this.vault.getSecret(node.secretRefId);
          if (existingRaw) {
            try {
              const parsed = JSON.parse(existingRaw) as unknown;
              if (isPlainRecord(parsed)) {
                mergedSecret = deepMergeOutboundRecords(parsed, secretPayload);
              }
            } catch {
              // Replace malformed secret payload
            }
          }
        }

        const secretRefId = this.vault.putSecret(
          JSON.stringify(mergedSecret),
          node.secretRefId ?? undefined,
        );
        return {
          ...node,
          outboundConfig: sanitizedOutbound,
          dedupKey,
          secretRefId,
        };
      });
    });
  }

  private async syncMihomoSidecar(options?: {
    strictNodeIds?: ReadonlySet<string>;
    targetProfile?: Profile;
  }): Promise<void> {
    if (this.isShuttingDown) {
      return;
    }
    const state = this.store.getState();
    const chainById = new Map(state.proxyChains.map((c) => [c.id, c]));
    const nodeById = new Map(state.proxyNodes.map((n) => [n.id, n]));
    const referencedNodeIds = new Set<string>();
    const referencedChainIds = new Set<string>();
    const standbyByProfile = new Map<string, string[]>();

    if (options?.targetProfile) {
      const brokenTargetOverride = findBrokenEnabledDomainExitOverride(
        state,
        options.targetProfile,
      );
      if (brokenTargetOverride) {
        throw new Error(formatRemovedDomainOverrideError(brokenTargetOverride));
      }
    }

    const brokenOverrideProfileIds = new Set<string>();
    for (const profile of state.profiles) {
      const brokenOverride = findBrokenEnabledDomainExitOverride(state, profile);
      if (brokenOverride) {
        brokenOverrideProfileIds.add(profile.id);
        continue;
      }
      const { mode, targetId } = profile.proxy;
      if (!targetId) {
        continue;
      }
      if (mode === 'node') {
        referencedNodeIds.add(targetId);
        if (profile.proxy.enableSameTzFailover && profile.proxy.standbyNodeIds.length > 0) {
          const safeStandbys = selectSafeSameTzStandbyNodes({
            primaryNodeId: targetId,
            primaryCountryCode: profile.geo.resolvedCountryCode,
            primaryTimezone: profile.geo.resolvedTimezone,
            candidateNodeIds: profile.proxy.standbyNodeIds,
            nodesById: nodeById,
          });
          const acceptedIds = safeStandbys.acceptedNodes.map((n) => n.id);
          standbyByProfile.set(profile.id, acceptedIds);
          for (const standbyId of acceptedIds) {
            referencedNodeIds.add(standbyId);
          }
        }
      } else if (mode === 'chain') {
        const chain = chainById.get(targetId);
        if (chain) {
          referencedChainIds.add(chain.id);
          for (const hopId of chain.hopNodeIds) {
            referencedNodeIds.add(hopId);
          }
        }
      }
      for (const override of profile.proxy.domainExitOverrides ?? []) {
        if (!override.enabled) {
          continue;
        }
        if (override.targetMode === 'node') {
          if (nodeById.has(override.targetId)) {
            referencedNodeIds.add(override.targetId);
          }
        } else if (override.targetMode === 'chain') {
          const overrideChain = chainById.get(override.targetId);
          if (overrideChain) {
            referencedChainIds.add(overrideChain.id);
            for (const hopId of overrideChain.hopNodeIds) {
              referencedNodeIds.add(hopId);
            }
          }
        }
      }
    }

    // Preserve pre-refresh frozen node definitions for active profiles deferring sidecar restart
    const frozenOverrideByNodeId = new Map<string, ProxyNode>();
    for (const [profileId, frozenNodes] of this.frozenActiveProfileNodes.entries()) {
      if (this.deferredMihomoSyncProfiles.has(profileId)) {
        for (const [nodeId, frozenNode] of frozenNodes.entries()) {
          frozenOverrideByNodeId.set(nodeId, frozenNode);
        }
      }
    }

    // Never pass unbound pool nodes or their secrets to Mihomo.
    const rehydratedNodes = state.proxyNodes
      .filter((node) => referencedNodeIds.has(node.id))
      .map((node) => {
        const frozen = frozenOverrideByNodeId.get(node.id);
        if (frozen && options?.targetProfile === undefined) {
          return frozen;
        }
        return rehydrateProxyNode(node, (secretId) => this.vault.getSecret(secretId), {
          strict: options?.strictNodeIds?.has(node.id) === true,
        });
      });
    const activeChains = state.proxyChains.filter((chain) => referencedChainIds.has(chain.id));

    const profileBindings: ProfileProxyAssignment[] = state.profiles.map((p) =>
      brokenOverrideProfileIds.has(p.id)
        ? {
            profileId: p.id,
            binding: {
              ...p.proxy,
              targetId: null,
              standbyNodeIds: [],
              domainExitOverrides: [],
            },
            enableSameTzFailover: false,
            standbyNodeIds: [],
            primaryVerifiedCountryCode: null,
            primaryVerifiedTimezone: null,
          }
        : {
            profileId: p.id,
            binding: {
              ...p.proxy,
              domainExitOverrides: p.proxy.domainExitOverrides ?? [],
            },
            enableSameTzFailover: p.proxy.enableSameTzFailover,
            standbyNodeIds: standbyByProfile.get(p.id) ?? p.proxy.standbyNodeIds,
            primaryVerifiedCountryCode: p.geo.resolvedCountryCode,
            primaryVerifiedTimezone: p.geo.resolvedTimezone,
          },
    );

    const applyRes = await this.mihomo.applyConfig({
      nodes: rehydratedNodes,
      chains: activeChains,
      profileBindings,
    });

    const hasRequiredProxyBinding = profileBindings.some(
      (b) => (b.binding.mode as string) !== 'direct' && b.binding.targetId !== null,
    );
    const usingBinary =
      typeof applyRes.usingBinary === 'boolean'
        ? applyRes.usingBinary
        : Boolean(applyRes.binaryPath);
    if (!usingBinary && options?.targetProfile) {
      const requiredProto = this.getRequiredMihomoProtocolForProfile(state, options.targetProfile);
      if (requiredProto) {
        throw new Error(
          `Mihomo proxy binary is not installed, which is required for "${requiredProto.toUpperCase()}" outbound nodes on profile "${options.targetProfile.name}". Install Mihomo in Proxies & Network before verifying or launching this profile.`,
        );
      }
    }
    if (hasRequiredProxyBinding && applyRes.running === false && usingBinary) {
      throw new Error(
        'Mihomo proxy sidecar failed to start required profile listeners; aborting fail-closed.',
      );
    }
  }

  private async measurePathFootprint(
    targetPath: string,
    seenInodes = new Set<string>(),
    shouldSkip?: (absPath: string, entryName: string) => boolean,
  ): Promise<{ exists: boolean; allocatedBytes: number; logicalBytes: number }> {
    let stat: fs.Stats;
    try {
      stat = await fs.promises.lstat(targetPath);
    } catch {
      return { exists: false, allocatedBytes: 0, logicalBytes: 0 };
    }
    if (stat.isSymbolicLink()) {
      return { exists: true, allocatedBytes: 0, logicalBytes: 0 };
    }
    if (stat.isFile()) {
      if (stat.dev > 0 && stat.ino > 0) {
        const inodeKey = `${stat.dev}:${stat.ino}`;
        if (seenInodes.has(inodeKey)) {
          return { exists: true, allocatedBytes: 0, logicalBytes: 0 };
        }
        seenInodes.add(inodeKey);
      }
      const logicalBytes = Math.max(0, Math.trunc(stat.size));
      const allocatedBytes =
        typeof stat.blocks === 'number' && stat.blocks > 0
          ? Math.max(0, Math.trunc(stat.blocks * 512))
          : logicalBytes;
      return { exists: true, allocatedBytes, logicalBytes };
    }
    if (!stat.isDirectory()) {
      return { exists: true, allocatedBytes: 0, logicalBytes: 0 };
    }

    let dirEntries: fs.Dirent[];
    try {
      dirEntries = await fs.promises.readdir(targetPath, { withFileTypes: true });
    } catch {
      return { exists: true, allocatedBytes: 0, logicalBytes: 0 };
    }

    let allocatedBytes = 0;
    let logicalBytes = 0;
    for (const entry of dirEntries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      const childPath = path.join(targetPath, entry.name);
      if (shouldSkip?.(childPath, entry.name)) {
        continue;
      }
      const child = await this.measurePathFootprint(childPath, seenInodes, shouldSkip);
      allocatedBytes += child.allocatedBytes;
      logicalBytes += child.logicalBytes;
    }
    return { exists: true, allocatedBytes, logicalBytes };
  }

  private collectPrunableElectronCacheTargets(
    profiles: readonly Profile[],
    openWindowIds: ReadonlySet<string>,
  ): string[] {
    if (!this.userDataDir || !fs.existsSync(this.userDataDir)) {
      return [];
    }
    const targets: string[] = [];
    const normalizedDataDir = path.resolve(this.dataDir);
    const livePartitionDirToProfileId = new Map<string, string>();
    for (const profile of profiles) {
      livePartitionDirToProfileId.set(
        resolveProfilePartitionDirName(profile.id, profile.partitionEpoch ?? 0),
        profile.id,
      );
    }

    const pushIfSafeInsideUserData = (candidate: string): void => {
      const resolved = path.resolve(candidate);
      if (
        !resolved.startsWith(`${this.userDataDir!}${path.sep}`) ||
        resolved === normalizedDataDir ||
        resolved.startsWith(`${normalizedDataDir}${path.sep}`)
      ) {
        return;
      }
      try {
        const st = fs.lstatSync(resolved);
        if (!st.isSymbolicLink()) {
          targets.push(resolved);
        }
      } catch {
        // Entry does not exist
      }
    };

    for (const cacheDirName of CHROMIUM_CACHE_DIR_NAMES) {
      pushIfSafeInsideUserData(path.join(this.userDataDir, cacheDirName));
    }

    const partitionsRoot = path.join(this.userDataDir, 'Partitions');
    try {
      const partStat = fs.lstatSync(partitionsRoot);
      if (partStat.isDirectory() && !partStat.isSymbolicLink()) {
        for (const entry of fs.readdirSync(partitionsRoot, { withFileTypes: true })) {
          if (!entry.isDirectory() || entry.isSymbolicLink()) {
            continue;
          }
          const partPath = path.join(partitionsRoot, entry.name);
          if (entry.name.startsWith('claudedeck-p-')) {
            const liveOwnerId = livePartitionDirToProfileId.get(entry.name);
            if (liveOwnerId !== undefined) {
              if (openWindowIds.has(liveOwnerId)) {
                // Never unlink cache directories underneath an open Isolated Window mid-session!
                continue;
              }
            } else {
              // Orphaned partition (deleted profile or superseded previous partitionEpoch)
              pushIfSafeInsideUserData(partPath);
              continue;
            }
          }
          // Known stopped live partition: ONLY target safe Chromium cache subdirectories, NEVER Cookies / Local Storage / IndexedDB!
          for (const cacheDirName of CHROMIUM_CACHE_DIR_NAMES) {
            pushIfSafeInsideUserData(path.join(partPath, cacheDirName));
          }
        }
      }
    } catch {
      // No Partitions directory yet
    }

    return targets;
  }

  private async removePrunableTargetBestEffort(target: string): Promise<void> {
    try {
      await fs.promises.rm(target, { recursive: true, force: true });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (typeof code === 'string' && IGNORABLE_PRUNE_RM_CODES.has(code)) {
        return;
      }
      throw err;
    }
  }

  private collectPrunableMihomoAndScratchTargets(
    profiles: readonly Profile[],
    knownProfileIds: ReadonlySet<string>,
    busyProfileIds: ReadonlySet<string>,
  ): string[] {
    const targets: string[] = [];
    const mihomoRunning = this.mihomo.isRunning();
    const mihomoWorkDir = path.join(this.dataDir, 'mihomo');

    // 1. Inside <dataDir>/mihomo: NEVER remove bin/mihomo* executables!
    try {
      const workStat = fs.lstatSync(mihomoWorkDir);
      if (workStat.isDirectory() && !workStat.isSymbolicLink()) {
        for (const entry of fs.readdirSync(mihomoWorkDir, { withFileTypes: true })) {
          if (entry.isSymbolicLink()) {
            continue;
          }
          const fullPath = path.join(mihomoWorkDir, entry.name);
          if (entry.name === 'bin') {
            try {
              for (const binEntry of fs.readdirSync(fullPath, { withFileTypes: true })) {
                if (binEntry.isSymbolicLink()) {
                  continue;
                }
                const lower = binEntry.name.toLowerCase();
                if (
                  lower.endsWith('.tmp') ||
                  lower.endsWith('.download') ||
                  lower.endsWith('.gz') ||
                  lower.endsWith('.zip')
                ) {
                  targets.push(path.join(fullPath, binEntry.name));
                }
              }
            } catch {
              // Ignore unreadable bin dir
            }
            continue;
          }
          const lowerName = entry.name.toLowerCase();
          const isAlwaysSafeCache =
            lowerName === 'cache.db' ||
            lowerName === 'logs' ||
            lowerName === 'temp' ||
            lowerName === 'tmp' ||
            lowerName.endsWith('.tmp') ||
            lowerName.endsWith('.log') ||
            lowerName.endsWith('.bak') ||
            lowerName.endsWith('.gz') ||
            lowerName.endsWith('.zip');
          if (isAlwaysSafeCache || !mihomoRunning) {
            targets.push(fullPath);
          }
        }
      }
    } catch {
      // No mihomo workDir yet
    }

    // 2. Volatile Mihomo runtime directory in os.tmpdir()
    const uidSuffix = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
    const workDirShortHash = crypto
      .createHash('sha256')
      .update(path.resolve(mihomoWorkDir))
      .digest('hex')
      .slice(0, 12);
    const volatileMihomoDir = path.join(
      os.tmpdir(),
      `claudedeck-mihomo-runtime${uidSuffix}`,
      `${path.basename(mihomoWorkDir)}-${workDirShortHash}`,
    );
    const activeSlugs = new Set<string>();
    profiles.forEach((p, idx) => {
      const sanitized12 = p.id.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 12);
      if (sanitized12) {
        activeSlugs.add(`${sanitized12}-${p.proxy.dedicatedMixedPort}`);
      }
      activeSlugs.add(`p${idx + 1}-${p.proxy.dedicatedMixedPort}`);
      activeSlugs.add(p.id.replace(/[^A-Za-z0-9_-]/g, '_'));
      const fullSanitized = p.id.replace(/[^a-zA-Z0-9_-]/g, '');
      if (fullSanitized) {
        activeSlugs.add(fullSanitized);
      }
    });
    for (const id of knownProfileIds) {
      activeSlugs.add(id.replace(/[^A-Za-z0-9_-]/g, '_'));
      const fullSanitized = id.replace(/[^a-zA-Z0-9_-]/g, '');
      if (fullSanitized) {
        activeSlugs.add(fullSanitized);
      }
    }
    try {
      const volStat = fs.lstatSync(volatileMihomoDir);
      if (volStat.isDirectory() && !volStat.isSymbolicLink()) {
        for (const entry of fs.readdirSync(volatileMihomoDir, { withFileTypes: true })) {
          if (entry.isSymbolicLink()) {
            continue;
          }
          const entryPath = path.join(volatileMihomoDir, entry.name);
          if (!mihomoRunning) {
            targets.push(entryPath);
            continue;
          }
          if (entry.name.endsWith('.tmp') || entry.name.endsWith('.tmp.yaml')) {
            targets.push(entryPath);
            continue;
          }
          if (entry.name.startsWith('instance-')) {
            const slug = entry.name.slice('instance-'.length);
            if (!activeSlugs.has(slug)) {
              targets.push(entryPath);
            }
          }
        }
      }
    } catch {
      // No volatile mihomo runtime dir
    }

    // 3. Per-UID scratch-tools & legacy scratch-tools (only for profiles not currently busy)
    const scratchRoots = [
      path.join(os.tmpdir(), resolveHostScratchRootName(), 'scratch-tools'),
      path.join(this.dataDir, 'scratch-tools'),
    ];
    for (const scratchRoot of scratchRoots) {
      try {
        const st = fs.lstatSync(scratchRoot);
        if (st.isDirectory() && !st.isSymbolicLink()) {
          for (const entry of fs.readdirSync(scratchRoot, { withFileTypes: true })) {
            if (entry.isSymbolicLink()) {
              continue;
            }
            if (!busyProfileIds.has(entry.name)) {
              targets.push(path.join(scratchRoot, entry.name));
            }
          }
        }
      } catch {
        // Scratch root not present
      }
    }

    // 4. Orphaned <dataDir>/runtimes/<deletedProfileId> for deleted profiles
    const runtimesRoot = path.join(this.dataDir, 'runtimes');
    try {
      const rtStat = fs.lstatSync(runtimesRoot);
      if (rtStat.isDirectory() && !rtStat.isSymbolicLink()) {
        for (const entry of fs.readdirSync(runtimesRoot, { withFileTypes: true })) {
          if (entry.isSymbolicLink()) {
            continue;
          }
          if (!knownProfileIds.has(entry.name) && !busyProfileIds.has(entry.name)) {
            targets.push(path.join(runtimesRoot, entry.name));
          }
        }
      }
    } catch {
      // Runtimes root not present
    }

    return targets;
  }

  public async getStorageDiagnostics(): Promise<StorageDiagnosticsReport> {
    const state = this.store.getState();
    const knownProfileIds = new Set(state.profiles.map((p) => p.id));
    const openWindowIds = new Set([
      ...(this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
      ...(this.embeddedBrowserManager?.listActiveProfileIds() ?? []),
    ]);
    const busyProfileIds = new Set(
      state.profiles
        .map((p) => p.id)
        .filter((id) => this.isProfileRuntimeBusy(id) || openWindowIds.has(id)),
    );

    const electronCacheTargets = this.collectPrunableElectronCacheTargets(
      state.profiles,
      openWindowIds,
    );
    const electronCacheTargetSet = new Set(electronCacheTargets.map((p) => path.resolve(p)));

    const mihomoCacheTargets = this.collectPrunableMihomoAndScratchTargets(
      state.profiles,
      knownProfileIds,
      busyProfileIds,
    );
    const mihomoCacheTargetSet = new Set(mihomoCacheTargets.map((p) => path.resolve(p)));

    const isInsideTargetSet = (absPath: string, targetSet: ReadonlySet<string>): boolean => {
      const resolved = path.resolve(absPath);
      if (targetSet.has(resolved)) {
        return true;
      }
      for (const root of targetSet) {
        if (resolved.startsWith(`${root}${path.sep}`)) {
          return true;
        }
      }
      return false;
    };

    // 1. app-bundle (read-only)
    const appBundleFootprint = this.appBundlePath
      ? await this.measurePathFootprint(this.appBundlePath, new Set())
      : { exists: false, allocatedBytes: 0, logicalBytes: 0 };
    const appBundleEntry: StorageCategoryEntry = {
      id: 'app-bundle',
      label: this.redactErrorForState('Application Bundle'),
      available: appBundleFootprint.exists,
      allocatedBytes: appBundleFootprint.allocatedBytes,
      logicalBytes: appBundleFootprint.logicalBytes,
      reclaimableBytes: 0,
      prunable: false,
      statusNote: this.redactErrorForState(
        appBundleFootprint.exists
          ? 'Read-only packaged application runtime.'
          : 'Application bundle path is not configured in headless mode.',
      ),
    };

    // 2. electron-cache (prunable)
    const electronSeen = new Set<string>();
    let electronAllocated = 0;
    let electronLogical = 0;
    for (const target of electronCacheTargets) {
      const fp = await this.measurePathFootprint(target, electronSeen);
      electronAllocated += fp.allocatedBytes;
      electronLogical += fp.logicalBytes;
    }
    const userDataAvailable = Boolean(this.userDataDir && fs.existsSync(this.userDataDir));
    const electronCacheEntry: StorageCategoryEntry = {
      id: 'electron-cache',
      label: this.redactErrorForState('Chromium & Orphaned Partition Caches'),
      available: userDataAvailable,
      allocatedBytes: electronAllocated,
      logicalBytes: electronLogical,
      reclaimableBytes: electronAllocated,
      prunable: true,
      statusNote: this.redactErrorForState(
        userDataAvailable
          ? 'HTTP/GPU/Code caches and deleted profile partitions (Cookies & IndexedDB preserved).'
          : 'Electron userData directory is not active in headless mode.',
      ),
    };

    // 3. mihomo-cache (prunable)
    const mihomoSeen = new Set<string>();
    let mihomoAllocated = 0;
    let mihomoLogical = 0;
    for (const target of mihomoCacheTargets) {
      const fp = await this.measurePathFootprint(target, mihomoSeen);
      mihomoAllocated += fp.allocatedBytes;
      mihomoLogical += fp.logicalBytes;
    }
    const mihomoCacheEntry: StorageCategoryEntry = {
      id: 'mihomo-cache',
      label: this.redactErrorForState('Mihomo & Scratch Runtime Artifacts'),
      available: true,
      allocatedBytes: mihomoAllocated,
      logicalBytes: mihomoLogical,
      reclaimableBytes: mihomoAllocated,
      prunable: true,
      statusNote: this.redactErrorForState(
        'Temporary sidecar logs, stopped scratch tools, and orphaned bundles (mihomo binary preserved).',
      ),
    };

    // 4. user-data (read-only: vault, state.json, mihomo binary, and live session Cookies/Storage)
    const userDataSeen = new Set<string>();
    const resolvedUserData = this.userDataDir ? path.resolve(this.userDataDir) : null;
    const resolvedDataDir = path.resolve(this.dataDir);
    const dataDirFootprint = await this.measurePathFootprint(
      resolvedDataDir,
      userDataSeen,
      (absPath) => {
        const resolvedChild = path.resolve(absPath);
        if (
          resolvedUserData &&
          resolvedUserData !== resolvedDataDir &&
          resolvedChild === resolvedUserData
        ) {
          return true;
        }
        return (
          isInsideTargetSet(resolvedChild, mihomoCacheTargetSet) ||
          isInsideTargetSet(resolvedChild, electronCacheTargetSet)
        );
      },
    );
    const userDataExtraFootprint =
      resolvedUserData &&
      resolvedUserData !== resolvedDataDir &&
      fs.existsSync(resolvedUserData)
        ? await this.measurePathFootprint(resolvedUserData, userDataSeen, (absPath) => {
            const resolvedChild = path.resolve(absPath);
            if (resolvedChild === resolvedDataDir) {
              return true;
            }
            return (
              isInsideTargetSet(resolvedChild, electronCacheTargetSet) ||
              isInsideTargetSet(resolvedChild, mihomoCacheTargetSet)
            );
          })
        : { exists: false, allocatedBytes: 0, logicalBytes: 0 };
    const userDataEntry: StorageCategoryEntry = {
      id: 'user-data',
      label: this.redactErrorForState('Profiles, SecretVault & Session Data'),
      available: dataDirFootprint.exists || userDataExtraFootprint.exists,
      allocatedBytes: dataDirFootprint.allocatedBytes + userDataExtraFootprint.allocatedBytes,
      logicalBytes: dataDirFootprint.logicalBytes + userDataExtraFootprint.logicalBytes,
      reclaimableBytes: 0,
      prunable: false,
      statusNote: this.redactErrorForState(
        'Encrypted SecretVault, profile state, Mihomo binary, and active Cookies/IndexedDB (protected).',
      ),
    };

    // 5 & 6. lima-cache & vm-disk (delegated to runtimeManager when supported)
    const runtimeWithStorage = this.runtimeManager as RuntimeStorageCapable;
    let vmStatus: StorageDiagnosticsReport['vmStatus'] = 'unavailable';
    let guestRootUsedBytes: number | null = null;
    let guestRootTotalBytes: number | null = null;
    let limaCacheEntry: StorageCategoryEntry;
    let vmDiskEntry: StorageCategoryEntry;

    if (typeof runtimeWithStorage.inspectStorageFootprint === 'function') {
      const vmSnap = await runtimeWithStorage.inspectStorageFootprint(Array.from(knownProfileIds));
      vmStatus = vmSnap.vmStatus;
      guestRootUsedBytes =
        typeof vmSnap.guestRootUsedBytes === 'number' && Number.isFinite(vmSnap.guestRootUsedBytes)
          ? Math.max(0, Math.trunc(vmSnap.guestRootUsedBytes))
          : null;
      guestRootTotalBytes =
        typeof vmSnap.guestRootTotalBytes === 'number' &&
        Number.isFinite(vmSnap.guestRootTotalBytes)
          ? Math.max(0, Math.trunc(vmSnap.guestRootTotalBytes))
          : null;
      const safeVmNote = vmSnap.statusNote ? this.redactErrorForState(vmSnap.statusNote) : null;
      const limaAllocated = Math.max(0, Math.trunc(vmSnap.limaCacheAllocatedBytes));
      const limaLogical = Math.max(
        0,
        Math.trunc(vmSnap.limaCacheLogicalBytes ?? vmSnap.limaCacheAllocatedBytes),
      );
      const limaReclaimable = Math.max(0, Math.trunc(vmSnap.limaCacheReclaimableBytes));

      limaCacheEntry = {
        id: 'lima-cache',
        label: this.redactErrorForState('Lima Host Download Cache'),
        available: vmSnap.vmStatus !== 'unavailable' || limaAllocated > 0,
        allocatedBytes: limaAllocated,
        logicalBytes: limaLogical,
        reclaimableBytes: limaReclaimable,
        prunable: true,
        statusNote: this.redactErrorForState(
          limaReclaimable > 0
            ? 'Cached cloud image archives eligible for host cleanup.'
            : 'No cached Lima image downloads pending cleanup.',
        ),
      };

      const vmAllocated = Math.max(0, Math.trunc(vmSnap.vmAllocatedBytes));
      const vmLogical = Math.max(0, Math.trunc(vmSnap.vmLogicalBytes));
      const vmReclaimable = Math.max(0, Math.trunc(vmSnap.vmReclaimableBytes));
      vmDiskEntry = {
        id: 'vm-disk',
        label: this.redactErrorForState('Shared Debian 13 Lima VM Disk'),
        available:
          vmSnap.vmStatus === 'running' || vmSnap.vmStatus === 'stopped' || vmAllocated > 0,
        allocatedBytes: vmAllocated,
        logicalBytes: vmLogical,
        reclaimableBytes: vmReclaimable,
        prunable: true,
        statusNote: safeVmNote,
      };
    } else {
      limaCacheEntry = {
        id: 'lima-cache',
        label: this.redactErrorForState('Lima Host Download Cache'),
        available: false,
        allocatedBytes: 0,
        logicalBytes: 0,
        reclaimableBytes: 0,
        prunable: true,
        statusNote: this.redactErrorForState('Lima VM driver is not enabled for this runtime.'),
      };
      vmDiskEntry = {
        id: 'vm-disk',
        label: this.redactErrorForState('Shared Debian 13 Lima VM Disk'),
        available: false,
        allocatedBytes: 0,
        logicalBytes: 0,
        reclaimableBytes: 0,
        prunable: true,
        statusNote: this.redactErrorForState('Lima VM driver is not enabled for this runtime.'),
      };
    }

    const categories: StorageCategoryEntry[] = [
      appBundleEntry,
      userDataEntry,
      electronCacheEntry,
      mihomoCacheEntry,
      limaCacheEntry,
      vmDiskEntry,
    ];

    const totalAllocatedBytes = categories.reduce((sum, c) => sum + c.allocatedBytes, 0);
    const totalLogicalBytes = categories.reduce((sum, c) => sum + c.logicalBytes, 0);
    const totalReclaimableBytes = categories.reduce((sum, c) => sum + c.reclaimableBytes, 0);

    return StorageDiagnosticsReportSchema.parse({
      collectedAt: new Date().toISOString(),
      platform: process.platform,
      arch: process.arch,
      vmStatus,
      guestRootUsedBytes,
      guestRootTotalBytes,
      totalAllocatedBytes,
      totalLogicalBytes,
      totalReclaimableBytes,
      categories,
    });
  }

  public async pruneCaches(rawInput?: Partial<PruneCachesInput>): Promise<PruneCachesResult> {
    const input = PruneCachesInputSchema.parse(rawInput ?? {});
    const beforeDiagnostics = await this.getStorageDiagnostics();

    const state = this.store.getState();
    const knownProfileIds = new Set(state.profiles.map((p) => p.id));
    const openWindowIds = new Set([
      ...(this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
      ...(this.embeddedBrowserManager?.listActiveProfileIds() ?? []),
    ]);
    const busyProfileIds = new Set(
      state.profiles
        .map((p) => p.id)
        .filter((id) => this.isProfileRuntimeBusy(id) || openWindowIds.has(id)),
    );

    const steps: PruneCachesResult['steps'] = [];

    // Step 1: Electron HTTP/GPU/Code cache + orphaned Partitions
    if (!input.electronHttpCache) {
      steps.push({
        id: 'electron-cache',
        status: 'skipped',
        reclaimedBytes: 0,
        detail: 'Chromium & orphaned partition cache prune was not requested.',
      });
    } else if (!this.userDataDir || !fs.existsSync(this.userDataDir)) {
      steps.push({
        id: 'electron-cache',
        status: 'skipped',
        reclaimedBytes: 0,
        detail: 'Electron userData directory is not active in headless mode.',
      });
    } else {
      try {
        const targets = this.collectPrunableElectronCacheTargets(state.profiles, openWindowIds);
        const seenBefore = new Set<string>();
        let beforeBytes = 0;
        for (const target of targets) {
          const fp = await this.measurePathFootprint(target, seenBefore);
          beforeBytes += fp.allocatedBytes;
        }
        for (const target of targets) {
          await this.removePrunableTargetBestEffort(target);
        }
        const seenAfter = new Set<string>();
        let afterBytes = 0;
        for (const target of targets) {
          const fp = await this.measurePathFootprint(target, seenAfter);
          afterBytes += fp.allocatedBytes;
        }
        const reclaimedBytes = Math.max(0, beforeBytes - afterBytes);
        steps.push({
          id: 'electron-cache',
          status: 'pruned',
          reclaimedBytes,
          detail: this.redactErrorForState(
            reclaimedBytes > 0
              ? `Reclaimed ${formatCompactBytes(reclaimedBytes)} from Chromium caches and orphaned partitions.`
              : 'Chromium caches and orphaned partitions were already clean (0 B reclaimed).',
          ),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        steps.push({
          id: 'electron-cache',
          status: 'failed',
          reclaimedBytes: 0,
          detail: this.redactErrorForState(`Failed to prune Chromium caches: ${msg}`),
        });
      }
    }

    // Step 2: Mihomo temp/stale artifacts & stopped scratch dirs (keeping bin/mihomo* and live instances)
    if (!input.mihomoAndScratchCache) {
      steps.push({
        id: 'mihomo-cache',
        status: 'skipped',
        reclaimedBytes: 0,
        detail: 'Mihomo & scratch artifact prune was not requested.',
      });
    } else {
      try {
        const targets = this.collectPrunableMihomoAndScratchTargets(
          state.profiles,
          knownProfileIds,
          busyProfileIds,
        );
        const seenBefore = new Set<string>();
        let beforeBytes = 0;
        for (const target of targets) {
          const fp = await this.measurePathFootprint(target, seenBefore);
          beforeBytes += fp.allocatedBytes;
        }
        for (const target of targets) {
          await this.removePrunableTargetBestEffort(target);
        }
        const seenAfter = new Set<string>();
        let afterBytes = 0;
        for (const target of targets) {
          const fp = await this.measurePathFootprint(target, seenAfter);
          afterBytes += fp.allocatedBytes;
        }
        const reclaimedBytes = Math.max(0, beforeBytes - afterBytes);
        steps.push({
          id: 'mihomo-cache',
          status: 'pruned',
          reclaimedBytes,
          detail: this.redactErrorForState(
            reclaimedBytes > 0
              ? `Reclaimed ${formatCompactBytes(reclaimedBytes)} from stale Mihomo and scratch artifacts.`
              : 'Mihomo and scratch directories had no stale artifacts (0 B reclaimed).',
          ),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        steps.push({
          id: 'mihomo-cache',
          status: 'failed',
          reclaimedBytes: 0,
          detail: this.redactErrorForState(`Failed to prune Mihomo/scratch artifacts: ${msg}`),
        });
      }
    }

    // Steps 3 & 4: Lima host download cache & Guest VM caches (delegated to runtimeManager when present)
    const runtimeWithStorage = this.runtimeManager as RuntimeStorageCapable;
    const stoppedProfileIds = state.profiles
      .filter((p) => p.status === 'stopped' && !this.isProfileRuntimeBusy(p.id))
      .map((p) => p.id);
    const knownProfileIdsList = Array.from(knownProfileIds);

    if (!input.limaDownloadCache && !input.guestVmCaches) {
      steps.push({
        id: 'lima-cache',
        status: 'skipped',
        reclaimedBytes: 0,
        detail: 'Lima download cache prune was not requested.',
      });
      steps.push({
        id: 'vm-disk',
        status: 'skipped',
        reclaimedBytes: 0,
        detail: 'Guest VM cache compaction was not requested.',
      });
    } else if (
      input.guestVmCaches &&
      typeof runtimeWithStorage.pruneLimaGuestCaches === 'function'
    ) {
      try {
        let limaStatus: 'pruned' | 'skipped' | 'failed' = 'skipped';
        let limaReclaimedBytes = 0;
        let limaDetail = 'Lima download cache prune was not requested.';
        if (input.limaDownloadCache) {
          if (typeof runtimeWithStorage.pruneStorageCaches === 'function') {
            const limaOnly = await runtimeWithStorage.pruneStorageCaches({
              limaDownloadCache: true,
              guestVmCaches: false,
              knownProfileIds: knownProfileIdsList,
            });
            limaStatus = limaOnly.limaStatus;
            limaReclaimedBytes = limaOnly.limaReclaimedBytes;
            limaDetail = limaOnly.limaDetail;
          } else {
            limaDetail = 'Lima download cache prune is not supported in this mode.';
          }
        }
        const guestPrune = await runtimeWithStorage.pruneLimaGuestCaches({
          knownProfileIds: knownProfileIdsList,
          stoppedProfileIds,
        });
        steps.push({
          id: 'lima-cache',
          status: limaStatus,
          reclaimedBytes: Math.max(0, Math.trunc(limaReclaimedBytes)),
          detail: this.redactErrorForState(limaDetail),
        });
        steps.push({
          id: 'vm-disk',
          status: guestPrune.guestStatus,
          reclaimedBytes: Math.max(0, Math.trunc(guestPrune.guestReclaimedBytes)),
          detail: this.redactErrorForState(guestPrune.guestDetail),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        steps.push({
          id: 'lima-cache',
          status: input.limaDownloadCache ? 'failed' : 'skipped',
          reclaimedBytes: 0,
          detail: input.limaDownloadCache
            ? this.redactErrorForState(`Lima cache prune failed: ${msg}`)
            : 'Lima download cache prune was not requested.',
        });
        steps.push({
          id: 'vm-disk',
          status: 'failed',
          reclaimedBytes: 0,
          detail: this.redactErrorForState(`Guest VM cache compaction failed: ${msg}`),
        });
      }
    } else if (typeof runtimeWithStorage.pruneStorageCaches === 'function') {
      try {
        const vmPrune = await runtimeWithStorage.pruneStorageCaches({
          limaDownloadCache: input.limaDownloadCache,
          guestVmCaches: input.guestVmCaches,
          knownProfileIds: knownProfileIdsList,
          ...(input.guestVmCaches ? { stoppedProfileIds } : {}),
        });
        steps.push({
          id: 'lima-cache',
          status: vmPrune.limaStatus,
          reclaimedBytes: Math.max(0, Math.trunc(vmPrune.limaReclaimedBytes)),
          detail: this.redactErrorForState(vmPrune.limaDetail),
        });
        steps.push({
          id: 'vm-disk',
          status: vmPrune.guestStatus,
          reclaimedBytes: Math.max(0, Math.trunc(vmPrune.guestReclaimedBytes)),
          detail: this.redactErrorForState(vmPrune.guestDetail),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        steps.push({
          id: 'lima-cache',
          status: input.limaDownloadCache ? 'failed' : 'skipped',
          reclaimedBytes: 0,
          detail: input.limaDownloadCache
            ? this.redactErrorForState(`Lima cache prune failed: ${msg}`)
            : 'Lima download cache prune was not requested.',
        });
        steps.push({
          id: 'vm-disk',
          status: input.guestVmCaches ? 'failed' : 'skipped',
          reclaimedBytes: 0,
          detail: input.guestVmCaches
            ? this.redactErrorForState(`Guest VM cache compaction failed: ${msg}`)
            : 'Guest VM cache compaction was not requested.',
        });
      }
    } else {
      steps.push({
        id: 'lima-cache',
        status: 'skipped',
        reclaimedBytes: 0,
        detail: input.limaDownloadCache
          ? 'Lima VM runtime driver is not active in this mode.'
          : 'Lima download cache prune was not requested.',
      });
      steps.push({
        id: 'vm-disk',
        status: 'skipped',
        reclaimedBytes: 0,
        detail: input.guestVmCaches
          ? 'Lima VM runtime driver is not active in this mode.'
          : 'Guest VM cache compaction was not requested.',
      });
    }

    const diagnostics = await this.getStorageDiagnostics();
    const stepReclaimedSum = steps.reduce((sum, s) => sum + s.reclaimedBytes, 0);
    const reclaimedAllocatedBytes = Math.max(
      stepReclaimedSum,
      Math.max(0, beforeDiagnostics.totalAllocatedBytes - diagnostics.totalAllocatedBytes),
    );
    const reclaimedLogicalBytes = Math.max(
      stepReclaimedSum,
      Math.max(0, beforeDiagnostics.totalLogicalBytes - diagnostics.totalLogicalBytes),
    );

    return PruneCachesResultSchema.parse({
      prunedAt: new Date().toISOString(),
      reclaimedAllocatedBytes,
      reclaimedLogicalBytes,
      steps,
      diagnostics,
    });
  }

  public async readClipboardText(): Promise<string> {
    return '';
  }

  public async writeClipboardText(_text: string): Promise<void> {
    // Handled directly by Electron main process clipboard IPC in desktop runtime
  }

  public async readHostClipboardImagePng(): Promise<HostClipboardImageResult> {
    // Handled directly by Electron main process clipboard IPC in desktop runtime
    return {
      hasImage: false,
      pngBase64: null,
      width: 0,
      height: 0,
      byteLength: 0,
    };
  }

  public async controlVncDesktop(
    rawInput: VncTranslatorControlCommand,
  ): Promise<VncTranslatorControlResult> {
    const parsed = VncTranslatorControlCommandSchema.parse(rawInput);
    if (parsed.action === 'dock-companion') {
      const res = await this.openVncPopoutWindow(parsed.profileId);
      return {
        ok: res.opened,
        deliveredToPopout: res.opened,
        companionOpened: res.opened,
      };
    }
    return {
      ok: true,
      deliveredToPopout: false,
      companionOpened: false,
    };
  }

  public async dropFilesToVnc(rawInput: DropVncFilesInput): Promise<DropVncFilesResult> {
    const parsed = DropVncFilesInputSchema.parse(rawInput);
    const profile = this.store.getState().profiles.find((p) => p.id === parsed.profileId);
    if (!profile) {
      throw new Error(`Profile "${parsed.profileId}" not found.`);
    }
    if (typeof this.runtimeManager.dropFilesToGuestVnc !== 'function') {
      throw new Error('VNC file drop is not supported by the active runtime driver.');
    }
    return this.runtimeManager.dropFilesToGuestVnc(profile, parsed);
  }

  public async pasteImageToVnc(rawInput: PasteVncImageInput): Promise<PasteVncImageResult> {
    const parsed = PasteVncImageInputSchema.parse(rawInput);
    const profileId = ProfileIdUuidSchema.parse(parsed.profileId);
    const profile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    if (typeof this.runtimeManager.pasteImageToGuestVnc !== 'function') {
      throw new Error('VNC PNG image paste is not supported by the active runtime driver.');
    }
    const result = await this.runtimeManager.pasteImageToGuestVnc(profile, {
      profileId: profile.id,
      pngBase64: parsed.pngBase64,
      ...(parsed.width !== undefined ? { width: parsed.width } : {}),
      ...(parsed.height !== undefined ? { height: parsed.height } : {}),
    });
    return PasteVncImageResultSchema.parse(result);
  }

  public async pushHostFileToVm(
    rawProfileId: string,
    hostFilePath: string,
    fileName: string,
  ): Promise<void> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    const profile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }
    if (typeof this.runtimeManager.pushHostFileToGuest !== 'function') {
      throw new Error(
        'Pushing host files to the guest VM is not supported by the active runtime driver.',
      );
    }
    await this.runtimeManager.pushHostFileToGuest(profile, {
      hostFilePath,
      root: 'downloads',
      guestFileName: fileName,
    });
  }

  public async manageEgressWatchdog(
    rawInput?: Partial<ManageEgressWatchdogInput>,
  ): Promise<EgressWatchdogState> {
    const input = ManageEgressWatchdogInputSchema.parse(rawInput ?? {});
    const state = await this.egressWatchdog.handleAction(input.action);
    return EgressWatchdogStateSchema.parse(state);
  }

  public async manageEmbeddedBrowser(
    rawInput: ManageEmbeddedBrowserInput,
  ): Promise<EmbeddedBrowserStateSnapshot> {
    const input = ManageEmbeddedBrowserInputSchema.parse(rawInput);
    const profile = this.store.getState().profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile "${input.profileId}" not found.`);
    }
    if (!this.embeddedBrowserManager) {
      throw new Error('Embedded browser manager is not available in this host environment.');
    }

    const requiresEgressReady =
      input.action === 'open-tab' ||
      (input.action === 'navigate' &&
        (input.navAction === 'goto' || input.navAction === 'reload'));

    let effectiveProfile = profile;
    if (requiresEgressReady) {
      const ready = await this.ensureProfileReadyForEmbeddedBrowser(profile.id);
      effectiveProfile = ready.profile;
    }

    let snapshot: EmbeddedBrowserStateSnapshot;
    try {
      snapshot = await this.embeddedBrowserManager.handleManage(effectiveProfile, input);
    } catch (err) {
      if (requiresEgressReady && this.getLiveSessionCount(profile.id) === 0) {
        this.profileActivatedAtMs.delete(profile.id);
      }
      throw err;
    }

    if (
      input.action === 'open-tab' ||
      input.action === 'close-tab' ||
      input.action === 'navigate'
    ) {
      this.syncPersistedActiveSessionCount(profile.id);
      if (input.action === 'close-tab' && this.getLiveSessionCount(profile.id) === 0) {
        this.profileActivatedAtMs.delete(profile.id);
        await this.flushDeferredProfileProxySync(profile.id);
      }
    }

    return snapshot;
  }

  public async manageGuestTerminal(
    rawInput: ManageGuestTerminalInput,
  ): Promise<GuestTerminalSessionSnapshot> {
    const input = ManageGuestTerminalInputSchema.parse(rawInput);
    const profile = this.store.getState().profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile "${input.profileId}" not found.`);
    }

    const buildIdleSnapshot = (cols = 100, rows = 28): GuestTerminalSessionSnapshot =>
      GuestTerminalSessionSnapshotSchema.parse({
        profileId: profile.id,
        sessionId: null,
        running: false,
        cols,
        rows,
        workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
        bufferedOutput: '',
      });

    switch (input.action) {
      case 'status': {
        if (typeof this.runtimeManager.getGuestTerminalPtyStatus !== 'function') {
          return buildIdleSnapshot(100, 28);
        }
        const runtimeStatus = this.runtimeManager.getStatus(profile.id);
        const ptySnapshot = this.runtimeManager.getGuestTerminalPtyStatus(profile);
        if (!runtimeStatus || runtimeStatus.status !== 'running') {
          if (ptySnapshot.running) {
            return GuestTerminalSessionSnapshotSchema.parse(ptySnapshot);
          }
          return buildIdleSnapshot(100, 28);
        }
        if (!ptySnapshot.running) {
          return GuestTerminalSessionSnapshotSchema.parse({
            ...ptySnapshot,
            workspaceUser:
              ptySnapshot.workspaceUser ?? profile.fingerprint.guestUsers.workspaceUser,
          });
        }
        return GuestTerminalSessionSnapshotSchema.parse(ptySnapshot);
      }

      case 'open': {
        if (this.isShuttingDown) {
          throw new Error('Cannot open guest terminal while DeckService is shutting down.');
        }
        if (typeof this.runtimeManager.openGuestTerminalPty !== 'function') {
          throw new Error('Guest terminal PTY is not supported by the active runtime driver.');
        }
        const runtimeStatus = this.runtimeManager.getStatus(profile.id);
        if (!runtimeStatus || runtimeStatus.status !== 'running') {
          throw new Error(
            `Cannot open guest terminal: profile "${profile.name}" runtime is not running.`,
          );
        }

        let resolvedSessionId: string | null =
          typeof this.runtimeManager.getGuestTerminalPtyStatus === 'function'
            ? (this.runtimeManager.getGuestTerminalPtyStatus(profile).sessionId ?? null)
            : null;
        let openSettled = false;
        const pendingEarlyEvents: Array<
          | { kind: 'data'; data: string }
          | { kind: 'exit'; exitCode: number | null }
        > = [];

        const resolveLiveSessionId = (): string | null => {
          if (resolvedSessionId) {
            return resolvedSessionId;
          }
          if (typeof this.runtimeManager.getGuestTerminalPtyStatus === 'function') {
            const current = this.runtimeManager.getGuestTerminalPtyStatus(profile).sessionId;
            if (current) {
              resolvedSessionId = current;
              return current;
            }
          }
          return null;
        };

        const snapshot = await this.runtimeManager.openGuestTerminalPty(profile, {
          cols: input.cols,
          rows: input.rows,
          onData: (chunk: string) => {
            if (!chunk) {
              return;
            }
            const sid = resolveLiveSessionId();
            if (sid) {
              this.safeEmitGuestTerminalEvent({
                profileId: profile.id,
                sessionId: sid,
                kind: 'data',
                data: chunk,
              });
            } else if (!openSettled) {
              pendingEarlyEvents.push({ kind: 'data', data: chunk });
            }
          },
          onExit: (exitCode: number | null) => {
            const sid = resolveLiveSessionId();
            if (sid) {
              this.safeEmitGuestTerminalEvent({
                profileId: profile.id,
                sessionId: sid,
                kind: 'exit',
                exitCode,
              });
            } else if (!openSettled) {
              pendingEarlyEvents.push({ kind: 'exit', exitCode });
            }
          },
        });

        openSettled = true;
        resolvedSessionId =
          snapshot.sessionId ?? resolvedSessionId ?? `pty-${profile.id.slice(0, 8)}`;

        for (const early of pendingEarlyEvents) {
          if (early.kind === 'data') {
            this.safeEmitGuestTerminalEvent({
              profileId: profile.id,
              sessionId: resolvedSessionId,
              kind: 'data',
              data: early.data,
            });
          } else {
            this.safeEmitGuestTerminalEvent({
              profileId: profile.id,
              sessionId: resolvedSessionId,
              kind: 'exit',
              exitCode: early.exitCode,
            });
          }
        }

        return GuestTerminalSessionSnapshotSchema.parse({
          ...snapshot,
          workspaceUser: snapshot.workspaceUser ?? profile.fingerprint.guestUsers.workspaceUser,
        });
      }

      case 'write': {
        if (typeof this.runtimeManager.writeGuestTerminalPty !== 'function') {
          throw new Error('Guest terminal PTY is not supported by the active runtime driver.');
        }
        return GuestTerminalSessionSnapshotSchema.parse(
          this.runtimeManager.writeGuestTerminalPty(profile, input.data, input.sessionId),
        );
      }

      case 'resize': {
        if (typeof this.runtimeManager.resizeGuestTerminalPty !== 'function') {
          throw new Error('Guest terminal PTY is not supported by the active runtime driver.');
        }
        return GuestTerminalSessionSnapshotSchema.parse(
          this.runtimeManager.resizeGuestTerminalPty(
            profile,
            input.cols,
            input.rows,
            input.sessionId,
          ),
        );
      }

      case 'close': {
        if (typeof this.runtimeManager.closeGuestTerminalPty !== 'function') {
          return buildIdleSnapshot(100, 28);
        }
        return GuestTerminalSessionSnapshotSchema.parse(
          this.runtimeManager.closeGuestTerminalPty(profile, input.sessionId),
        );
      }
    }
  }

  private schedulePostOAuthTelemetryProbe(profileId: string): void {
    if (this.isShuttingDown) {
      return;
    }
    const timer = setTimeout(() => {
      this.pendingPostOAuthProbeTimers.delete(timer);
      if (!this.isShuttingDown) {
        void this.probeSingleGuestAuthTelemetry(profileId);
      }
    }, POST_OAUTH_TELEMETRY_PROBE_DELAY_MS);
    timer.unref?.();
    this.pendingPostOAuthProbeTimers.add(timer);
  }

  public async probeSingleGuestAuthTelemetry(rawProfileId: string): Promise<void> {
    if (this.isShuttingDown || this.pendingProfileDeletions.has(rawProfileId)) {
      return;
    }
    const profile = this.store.getState().profiles.find((p) => p.id === rawProfileId);
    if (!profile) {
      return;
    }
    if (profile.runtimeMode === 'preview-sandbox' && !this.hasCustomRuntimeManager) {
      return;
    }
    if (this.runtimeManager.getStatus(profile.id)?.status !== 'running') {
      return;
    }
    if (typeof this.runtimeManager.probeGuestClaudeAuthTelemetry !== 'function') {
      return;
    }
    this.lastGuestAuthProbeAt.set(profile.id, Date.now());
    try {
      const auth = await this.runtimeManager.probeGuestClaudeAuthTelemetry(profile);
      if (auth) {
        this.ingestAccountTelemetrySignal({
          profileId: profile.id,
          desktopAuthorized: auth.desktopAuthorized,
          codeAuthorized: auth.codeAuthorized,
          ...(auth.email ? { email: auth.email } : {}),
          ...(auth.plan ? { plan: auth.plan } : {}),
          source: 'guest-credentials',
        });
      }
    } catch {
      // Best-effort guest auth probe after OAuth callback
    }
  }

  public async relayLoopbackOAuthToGuest(params: {
    profileId: string;
    url: string;
    source: EmbeddedBrowserRedirectSource;
  }): Promise<{
    ok: boolean;
    statusCode: number | null;
    bodyPreview?: string;
    deliveredClaudeProtocol?: boolean;
    error?: string | null;
  }> {
    const profileId = ProfileIdUuidSchema.parse(params.profileId);
    const profile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!profile) {
      return {
        ok: false,
        statusCode: null,
        error: `Profile "${profileId}" not found.`,
      };
    }
    const runtimeStatus = this.runtimeManager.getStatus(profile.id);
    if (!runtimeStatus || runtimeStatus.status !== 'running') {
      return {
        ok: false,
        statusCode: null,
        error: `Guest VM runtime for profile "${profile.name}" is not running. Start the profile runtime before completing OAuth authorization.`,
      };
    }
    if (typeof this.runtimeManager.relayGuestLoopbackOAuthCallback !== 'function') {
      return {
        ok: false,
        statusCode: null,
        error: 'Guest loopback OAuth callback relay is not supported by the active runtime driver.',
      };
    }

    const mountPaths = profile.authorizedMounts.map((m) => m.hostPath);
    try {
      const relayed = await this.runtimeManager.relayGuestLoopbackOAuthCallback(profile, {
        url: params.url,
      });
      if (relayed.ok) {
        this.schedulePostOAuthTelemetryProbe(profile.id);
        if (!this.embeddedBrowserManager || !this.embeddedBrowserManager.hasOpenTabs(profile.id)) {
          const targetView =
            relayed.deliveredClaudeProtocol === true
              ? 'claude-desktop'
              : params.source === 'claude-code'
                ? 'claude-code'
                : 'claude-desktop';
          this.safeEmitWorkbenchNavigate({
            profileId: profile.id,
            targetView,
            reason: 'oauth-callback-complete',
            url: null,
            tabId: null,
            source: params.source,
            message: 'OAuth callback relayed to isolated Guest VM',
            timestamp: new Date().toISOString(),
          });
        }
      }
      return {
        ok: relayed.ok,
        statusCode: relayed.statusCode,
        bodyPreview:
          typeof relayed.bodyPreview === 'string'
            ? this.scrubCleanRoomHandoffText(relayed.bodyPreview, mountPaths, profile)
            : relayed.bodyPreview,
        deliveredClaudeProtocol: relayed.deliveredClaudeProtocol,
        error: relayed.ok ? null : this.redactErrorForState(relayed.detail, mountPaths),
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        statusCode: null,
        error: this.redactErrorForState(msg, mountPaths),
      };
    }
  }

  public async deliverClaudeProtocolToGuest(params: {
    profileId: string;
    claudeUrl: string;
    source: EmbeddedBrowserRedirectSource;
  }): Promise<{ ok: boolean; detail: string }> {
    const profileId = ProfileIdUuidSchema.parse(params.profileId);
    const profile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!profile) {
      return {
        ok: false,
        detail: `Profile "${profileId}" not found.`,
      };
    }
    const runtimeStatus = this.runtimeManager.getStatus(profile.id);
    if (!runtimeStatus || runtimeStatus.status !== 'running') {
      return {
        ok: false,
        detail: `Guest VM runtime for profile "${profile.name}" is not running. Start the profile runtime before completing Claude Desktop authorization.`,
      };
    }
    if (typeof this.runtimeManager.deliverGuestClaudeProtocolUrl !== 'function') {
      return {
        ok: false,
        detail: 'Guest claude:// protocol delivery is not supported by the active runtime driver.',
      };
    }

    const mountPaths = profile.authorizedMounts.map((m) => m.hostPath);
    try {
      const delivered = await this.runtimeManager.deliverGuestClaudeProtocolUrl(
        profile,
        params.claudeUrl,
      );
      if (delivered.ok) {
        this.schedulePostOAuthTelemetryProbe(profile.id);
        if (!this.embeddedBrowserManager || !this.embeddedBrowserManager.hasOpenTabs(profile.id)) {
          this.safeEmitWorkbenchNavigate({
            profileId: profile.id,
            targetView: 'claude-desktop',
            reason: 'oauth-callback-complete',
            url: null,
            tabId: null,
            source: 'claude-protocol',
            message: 'claude:// OAuth callback delivered to Guest Claude Desktop',
            timestamp: new Date().toISOString(),
          });
        }
      }
      return {
        ok: delivered.ok,
        detail: this.redactErrorForState(delivered.detail, mountPaths),
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        detail: this.redactErrorForState(msg, mountPaths),
      };
    }
  }

  public async listGuestFiles(
    rawInput: Partial<ListGuestFilesInput> & { profileId: string },
  ): Promise<ListGuestFilesResult> {
    const input = ListGuestFilesInputSchema.parse(rawInput);
    const profile = this.store.getState().profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile "${input.profileId}" not found.`);
    }
    if (typeof this.runtimeManager.listGuestFiles !== 'function') {
      throw new Error('Guest file listing is not supported by the active runtime driver.');
    }
    const res = await this.runtimeManager.listGuestFiles(profile, {
      root: input.root,
      subpath: input.subpath,
    });
    return ListGuestFilesResultSchema.parse({
      profileId: profile.id,
      root: res.root,
      subpath: res.subpath,
      entries: res.entries.map((entry) => ({
        name: entry.name,
        relativePath: entry.relativePath,
        root: res.root,
        kind: entry.kind === 'directory' ? 'dir' : 'file',
        sizeBytes: entry.sizeBytes,
        modifiedAt: entry.modifiedAt,
      })),
      listedAt: new Date().toISOString(),
    });
  }

  public async pullGuestFile(
    rawInput: Partial<PullGuestFileInput> & { profileId: string; relativePath: string },
  ): Promise<PullGuestFileResult> {
    const input = PullGuestFileInputSchema.parse(rawInput);
    const profile = this.store.getState().profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile "${input.profileId}" not found.`);
    }
    if (typeof this.runtimeManager.pullGuestFileToHost !== 'function') {
      throw new Error('Guest file download is not supported by the active runtime driver.');
    }

    const safeBaseName = sanitizeHostDownloadBasename(input.relativePath);
    const downloadsDir = this.resolveDownloadsDir();
    fs.mkdirSync(downloadsDir, { recursive: true });

    let destHostFilePath: string;
    if (input.askDestination && this.saveFilePicker) {
      const chosen = await this.saveFilePicker({
        title: 'Save Guest File to Host',
        defaultPath: path.join(downloadsDir, safeBaseName),
      });
      if (!chosen) {
        throw new Error('Guest file download was cancelled.');
      }
      destHostFilePath = path.resolve(chosen);
    } else {
      destHostFilePath = allocateNonCollidingDownloadPath(downloadsDir, safeBaseName);
    }

    const pulled = await this.runtimeManager.pullGuestFileToHost(profile, {
      root: input.root,
      relativePath: input.relativePath,
      destHostFilePath,
    });

    let revealedInFolder = false;
    if (input.revealInFolder && this.revealItemInFolder) {
      try {
        this.revealItemInFolder(destHostFilePath);
        revealedInFolder = true;
      } catch {
        revealedInFolder = false;
      }
    }

    return PullGuestFileResultSchema.parse({
      ok: true,
      savedFileName: path.basename(destHostFilePath),
      bytesWritten: pulled.bytesWritten,
      sha256: pulled.sha256,
      revealedInFolder,
      pulledAt: new Date().toISOString(),
    });
  }

  public async getGuestPackageInfo(
    rawInput?: Partial<GetGuestPackageInfoInput>,
  ): Promise<GuestPackageInfoResult> {
    const input = GetGuestPackageInfoInputSchema.parse(rawInput ?? {});
    if (typeof this.runtimeManager.getGuestPackageInfo !== 'function') {
      throw new Error('Guest package inspection is not supported by the active runtime driver.');
    }

    let proxyUrl: string | null = null;
    if (input.proxyProfileId) {
      const state = this.store.getState();
      const proxyProfile = state.profiles.find((p) => p.id === input.proxyProfileId);
      if (!proxyProfile) {
        throw new Error(`Proxy profile "${input.proxyProfileId}" not found.`);
      }
      if (proxyProfile.proxy.targetId) {
        const strictNodeIds = this.assertBoundProxyNodesRehydratableStrict(state, proxyProfile);
        await this.syncMihomoSidecar({ strictNodeIds, targetProfile: proxyProfile });
        const proxyHost = process.platform === 'darwin' ? '192.168.5.2' : '127.0.0.1';
        proxyUrl = `http://${proxyHost}:${proxyProfile.proxy.dedicatedMixedPort}`;
      }
    }

    const res = await this.runtimeManager.getGuestPackageInfo({
      proxyUrl,
      checkRemoteLatest: input.checkRemoteLatest,
    });

    return GuestPackageInfoResultSchema.parse({
      vmStatus: res.vmStatus,
      claudeDesktopInstalledVersion: res.claudeDesktopVersion,
      claudeCodeInstalledVersion: res.claudeCodeInstalledVersion,
      claudeCodeLatestVersion: res.claudeCodeLatestVersion,
      proxyRouted: Boolean(proxyUrl),
      checkedAt: res.checkedAt,
    });
  }

  public async upgradeGuestPackages(
    rawInput: UpgradeGuestPackagesInput,
  ): Promise<UpgradeGuestPackagesResult> {
    const input = UpgradeGuestPackagesInputSchema.parse(rawInput);
    if (typeof this.runtimeManager.upgradeGuestPackages !== 'function') {
      throw new Error('Guest package upgrade is not supported by the active runtime driver.');
    }

    const initialProfile = this.store.getState().profiles.find((p) => p.id === input.proxyProfileId);
    if (!initialProfile) {
      throw new Error(`Proxy profile "${input.proxyProfileId}" not found.`);
    }
    if (!initialProfile.proxy.targetId) {
      throw new Error(
        `Fail-Closed Gate: Proxy profile "${initialProfile.name}" has no bound proxy node or chain.`,
      );
    }

    const egress = await this.verifyProfileEgress(initialProfile.id);
    if (!egress.ok || !egress.timezone) {
      throw new Error(
        egress.error ??
          `Fail-Closed Gate: Proxy egress verification failed for profile "${initialProfile.name}".`,
      );
    }

    const latestState = this.store.getState();
    const latestProfile = latestState.profiles.find((p) => p.id === input.proxyProfileId);
    if (!latestProfile || !latestProfile.proxy.targetId) {
      throw new Error(`Proxy profile "${input.proxyProfileId}" is no longer bound to a valid proxy.`);
    }
    const strictNodeIds = this.assertBoundProxyNodesRehydratableStrict(latestState, latestProfile);
    await this.syncMihomoSidecar({ strictNodeIds, targetProfile: latestProfile });

    const proxyHost = process.platform === 'darwin' ? '192.168.5.2' : '127.0.0.1';
    const proxyUrl = `http://${proxyHost}:${latestProfile.proxy.dedicatedMixedPort}`;

    const upgraded = await this.runtimeManager.upgradeGuestPackages({
      proxyUrl,
      proxyExitIp: egress.exitIp,
      upgradeClaudeDesktop: input.upgradeClaudeDesktop,
      upgradeClaudeCode: input.upgradeClaudeCode,
    });

    const upgradedParts: string[] = [];
    if (upgraded.upgradedClaudeDesktop) {
      upgradedParts.push(`Claude Desktop (${upgraded.claudeDesktopVersion ?? 'installed'})`);
    }
    if (upgraded.upgradedClaudeCode) {
      upgradedParts.push(`Claude Code (${upgraded.claudeCodeInstalledVersion ?? 'installed'})`);
    }
    const detail =
      upgradedParts.length > 0
        ? `Upgraded ${upgradedParts.join(' & ')} via verified proxy exit ${upgraded.proxyExitIp ?? egress.exitIp ?? 'unknown'}.`
        : 'No guest package upgrades were selected.';

    return UpgradeGuestPackagesResultSchema.parse({
      ok: upgraded.ok,
      claudeDesktopVersion: upgraded.claudeDesktopVersion,
      claudeCodeVersion: upgraded.claudeCodeInstalledVersion,
      proxyExitIp: upgraded.proxyExitIp ?? egress.exitIp,
      upgradedAt: upgraded.upgradedAt,
      detail,
    });
  }

  public async manageProfileSnapshots(
    rawInput: ManageProfileSnapshotsInput,
  ): Promise<ManageProfileSnapshotsResult> {
    const input = ManageProfileSnapshotsInputSchema.parse(rawInput);
    const profile = this.store.getState().profiles.find((p) => p.id === input.profileId);
    if (!profile) {
      throw new Error(`Profile "${input.profileId}" not found.`);
    }
    if (typeof this.runtimeManager.manageProfileSnapshots !== 'function') {
      throw new Error('Profile snapshots are not supported by the active runtime driver.');
    }
    if (
      (input.action === 'create' || input.action === 'restore') &&
      this.isProfileRuntimeBusy(profile.id)
    ) {
      throw new Error(
        `Cannot ${input.action} snapshot while profile "${profile.name}" runtime is running. Stop the profile first.`,
      );
    }

    const res = await this.runtimeManager.manageProfileSnapshots(
      profile,
      input.action === 'create'
        ? { action: 'create', label: input.label }
        : input.action === 'restore' || input.action === 'delete'
          ? { action: input.action, snapshotId: input.snapshotId }
          : { action: 'list' },
    );

    const detail =
      res.action === 'create'
        ? `Created snapshot "${res.snapshot?.label ?? res.snapshot?.snapshotId ?? ''}" for "${profile.name}".`
        : res.action === 'restore'
          ? `Restored snapshot "${input.action === 'restore' ? input.snapshotId : ''}" for "${profile.name}".`
          : res.action === 'delete'
            ? `Deleted snapshot "${input.action === 'delete' ? input.snapshotId : ''}" for "${profile.name}".`
            : `Listed ${res.snapshots.length} snapshot(s) for "${profile.name}".`;

    return ManageProfileSnapshotsResultSchema.parse({
      profileId: res.profileId,
      snapshots: res.snapshots,
      activeAction: res.action,
      detail,
    });
  }

  public async provisionRemoteVps(
    rawInput: ProvisionRemoteVpsInput,
  ): Promise<ProvisionRemoteVpsResult> {
    const input = ProvisionRemoteVpsInputSchema.parse(rawInput);
    const serverBundlePath = this.resolveServerBundlePath() ?? undefined;
    const res = await this.vpsProvisioner.execute(input, { serverBundlePath });
    return ProvisionRemoteVpsResultSchema.parse({
      ...res,
      detail: this.redactErrorForState(res.detail),
    });
  }

  public async exportTranslationHistory(
    rawInput: Partial<ExportTranslationHistoryInput> & { profileId: string },
  ): Promise<ExportTranslationHistoryResult> {
    const input = ExportTranslationHistoryInputSchema.parse(rawInput);
    if (!this.store.getState().profiles.some((p) => p.id === input.profileId)) {
      throw new Error(`Profile "${input.profileId}" not found.`);
    }
    const exported = this.translationService.exportProfileHistory({
      profileId: input.profileId,
      query: input.query,
      format: input.format,
    });

    let saved = false;
    if (input.saveToDisk && this.saveFilePicker) {
      const ext = input.format === 'json' ? 'json' : 'md';
      const defaultFileName = `claude-vm-translations-${input.profileId.slice(0, 8)}.${ext}`;
      const chosen = await this.saveFilePicker({
        title: 'Export Bilingual Translation History',
        defaultPath: path.join(this.resolveDownloadsDir(), defaultFileName),
        filters:
          input.format === 'json'
            ? [{ name: 'JSON', extensions: ['json'] }]
            : [{ name: 'Markdown', extensions: ['md'] }],
      });
      if (chosen) {
        const destPath = this.assertSafeTranslationExportPath(chosen);
        const parentDir = path.dirname(destPath);
        fs.mkdirSync(parentDir, { recursive: true });
        // Re-validate canonical realpath after mkdirSync in case parent directories were symlinks
        this.assertSafeTranslationExportPath(
          path.join(fs.realpathSync(parentDir), path.basename(destPath)),
        );
        const existingStat = fs.lstatSync(destPath, { throwIfNoEntry: false });
        if (existingStat && (existingStat.isSymbolicLink() || existingStat.isDirectory())) {
          throw new Error('Refusing to overwrite symlink or directory during translation export.');
        }

        const tmpPath = path.join(
          parentDir,
          `.${path.basename(destPath)}.${crypto.randomUUID()}.tmp`,
        );
        const fd = fs.openSync(tmpPath, 'wx', 0o600);
        try {
          fs.writeFileSync(fd, exported.content, { encoding: 'utf8' });
          fs.fsyncSync(fd);
        } catch (err) {
          try {
            fs.closeSync(fd);
          } catch {
            // ignore close error on failed write
          }
          fs.rmSync(tmpPath, { force: true });
          throw err;
        }
        fs.closeSync(fd);
        try {
          fs.chmodSync(tmpPath, 0o600);
          fs.renameSync(tmpPath, destPath);
        } catch (err) {
          fs.rmSync(tmpPath, { force: true });
          throw err;
        }
        saved = true;
      }
    }

    return ExportTranslationHistoryResultSchema.parse({
      profileId: input.profileId,
      matchedCount: exported.matchedCount,
      format: exported.format,
      content: exported.content,
      saved,
      exportedAt: exported.exportedAt,
    });
  }

  public async checkAppUpdates(
    rawInput?: Partial<CheckAppUpdatesInput>,
  ): Promise<AppUpdateStatus> {
    const input = CheckAppUpdatesInputSchema.parse(rawInput ?? {});
    const status = await this.appUpdater.checkForUpdates({
      forceRefresh: input.forceRefresh,
    });
    return AppUpdateStatusSchema.parse({
      ...status,
      error: status.error ? this.redactErrorForState(status.error) : null,
    });
  }

  public async installAppUpdate(
    rawInput?: Partial<InstallAppUpdateInput>,
  ): Promise<InstallAppUpdateResult> {
    const input = InstallAppUpdateInputSchema.parse(rawInput ?? {});
    const res = await this.appUpdater.downloadAndInstallUpdate({
      expectedVersion: input.expectedVersion,
      relaunchAfterInstall: input.relaunchAfterInstall,
    });
    return InstallAppUpdateResultSchema.parse({
      ...res,
      detail: this.redactErrorForState(res.detail),
    });
  }

  private resolveDownloadsDir(): string {
    if (this.downloadsDirOverride) {
      return this.downloadsDirOverride;
    }
    return path.join(this.homeDir ?? os.homedir(), 'Downloads');
  }

  private resolveServerBundlePath(): string | null {
    const candidates: string[] = [];
    if (this.serverBundlePathOverride && this.serverBundlePathOverride.trim().length > 0) {
      candidates.push(path.resolve(this.serverBundlePathOverride));
    }
    if (typeof process.resourcesPath === 'string' && process.resourcesPath.trim().length > 0) {
      candidates.push(path.join(process.resourcesPath, 'server', 'claude-vm-server.bundle.cjs'));
    }
    candidates.push(
      path.resolve(__deckServiceDir, '..', '..', '..', 'server', 'dist', 'claude-vm-server.bundle.cjs'),
    );
    candidates.push(
      path.resolve(process.cwd(), 'apps', 'server', 'dist', 'claude-vm-server.bundle.cjs'),
    );
    for (const candidate of candidates) {
      try {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate;
        }
      } catch {
        // Try next candidate
      }
    }
    return candidates[0] ?? null;
  }

  private validateAndNormalizeDomainExitOverrides(
    state: { proxyNodes: ProxyNode[]; proxyChains: ProxyChain[] },
    rawOverrides: readonly DomainExitOverride[],
  ): DomainExitOverride[] {
    if (rawOverrides.length > 8) {
      throw new Error('At most 8 domainExitOverrides are allowed per profile.');
    }
    const seenIds = new Set<string>();
    const out: DomainExitOverride[] = [];
    for (const rawOverride of rawOverrides) {
      const parsed = DomainExitOverrideSchema.parse(rawOverride);
      if (seenIds.has(parsed.id)) {
        throw new Error(`Duplicate domainExitOverride id "${parsed.id}".`);
      }
      seenIds.add(parsed.id);
      const dedupedSuffixes = Array.from(new Set(parsed.domainSuffixes));
      const normalized: DomainExitOverride = {
        ...parsed,
        domainSuffixes: dedupedSuffixes,
      };
      if (normalized.enabled) {
        this.assertValidProxyTarget(state, normalized.targetMode, normalized.targetId);
      }
      out.push(normalized);
    }
    return out;
  }

  private validateAndDedupeStandbyNodeIds(
    state: { proxyNodes: readonly ProxyNode[] },
    standbyNodeIds: readonly string[],
    primaryNodeId: string | null,
  ): string[] {
    const validIds = new Set(state.proxyNodes.map((n) => n.id));
    const seen = new Set<string>();
    const out: string[] = [];
    for (const rawId of standbyNodeIds) {
      const trimmed = rawId.trim();
      if (!trimmed || trimmed === primaryNodeId || seen.has(trimmed)) {
        continue;
      }
      if (!validIds.has(trimmed)) {
        throw new Error(`Standby proxy node "${trimmed}" does not exist.`);
      }
      seen.add(trimmed);
      out.push(trimmed);
    }
    return out;
  }

  private async fetchSubscriptionPayload(
    urlString: string,
  ): Promise<{ body: string; subscriptionUserinfoHeader: string | null }> {
    if (this.customSubscriptionFetcher) {
      const res = await this.customSubscriptionFetcher(urlString);
      if (typeof res === 'string') {
        return { body: res, subscriptionUserinfoHeader: null };
      }
      let headerVal: string | null = res.subscriptionUserinfoHeader ?? null;
      if (headerVal === null && res.headers) {
        if (typeof (res.headers as { get?: unknown }).get === 'function') {
          headerVal = (res.headers as { get(name: string): string | null }).get(
            'subscription-userinfo',
          );
        } else {
          const rec = res.headers as Readonly<Record<string, string | readonly string[] | undefined>>;
          for (const [k, v] of Object.entries(rec)) {
            if (k.toLowerCase() === 'subscription-userinfo') {
              const joined = Array.isArray(v) ? v.join('; ') : v;
              headerVal = typeof joined === 'string' && joined.trim() ? joined.trim() : null;
              break;
            }
          }
        }
      }
      return { body: res.body, subscriptionUserinfoHeader: headerVal };
    }
    return defaultFetchSubscriptionWithHeaders(urlString);
  }

  private async flushDeferredProfileProxySync(profileId: string): Promise<void> {
    const hadDeferred = this.deferredMihomoSyncProfiles.delete(profileId);
    this.frozenActiveProfileNodes.delete(profileId);
    const shouldResetGeo = this.pendingEgressResetOnStop.delete(profileId);
    if (shouldResetGeo) {
      this.lastEgressByProfile.delete(profileId);
      const nowIso = new Date().toISOString();
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (!target) return;
        target.geo = buildClearedGeoAlignment(target.geo.localeMode);
        target.updatedAt = nowIso;
      });
    }
    if (hadDeferred && !this.isShuttingDown) {
      await this.syncMihomoSidecarSafe();
    }
  }

  private listActiveWatchdogTargets() {
    if (this.isShuttingDown) {
      return [];
    }
    const state = this.store.getState();
    const openWinIds = new Set(
      (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
    );
    const targets = [];
    for (const profile of state.profiles) {
      if (this.pendingProfileDeletions.has(profile.id) || !profile.proxy.targetId) {
        continue;
      }
      const runtimeRunning = this.runtimeManager.getStatus(profile.id)?.status === 'running';
      const windowOpen = openWinIds.has(profile.id);
      const embeddedTabsOpen = Boolean(this.embeddedBrowserManager?.hasOpenTabs(profile.id));
      if (!runtimeRunning && !windowOpen && !embeddedTabsOpen) {
        continue;
      }
      targets.push({
        profileId: profile.id,
        profileName: profile.name,
        egressLockMode: profile.proxy.egressLockMode ?? 'strict-ip',
        baselineExitIp: profile.geo.resolvedExitIp,
        baselineAsn: profile.geo.resolvedAsn,
        baselineCountryCode: profile.geo.resolvedCountryCode,
        baselineTimezone: profile.geo.resolvedTimezone,
        activatedAtMs: this.profileActivatedAtMs.get(profile.id),
        mixedPort: profile.proxy.dedicatedMixedPort,
        proxyHost: '127.0.0.1',
      });
    }
    return targets;
  }

  private async probeLiveProfileEgressRaw(
    profileId: string,
    options?: ProbeProfileEgressOptions,
  ): Promise<EgressCheckResult> {
    const profile = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!profile || !profile.proxy.targetId) {
      return {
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
        checkedAt: new Date().toISOString(),
        error: 'Profile is unbound or missing.',
      };
    }
    const check = await this.verifyExitFn({
      mixedPort: profile.proxy.dedicatedMixedPort,
      expectedCountryCode: profile.proxy.expectedCountryCode,
      localeMode: profile.geo.localeMode,
      verifySocks5Handshake: true,
      probeServiceMatrix: false,
      ...(options?.providerOffset !== undefined
        ? { providerOffset: options.providerOffset }
        : {}),
      ...(this.egressEndpointUrls && this.egressEndpointUrls.length > 0
        ? { endpointUrls: this.egressEndpointUrls }
        : {}),
    });
    if (check.ok && check.timezone) {
      this.lastEgressByProfile.set(profileId, check);
    }
    return check;
  }

  private async handleWatchdogDriftSevered(alert: EgressWatchdogAlert): Promise<void> {
    if (this.isShuttingDown || this.pendingProfileDeletions.has(alert.profileId)) {
      return;
    }
    const hadEmbeddedTabs = Boolean(this.embeddedBrowserManager?.hasOpenTabs(alert.profileId));
    const existingBeforeSever = this.store
      .getState()
      .profiles.find((p) => p.id === alert.profileId);
    if (existingBeforeSever) {
      this.closeProfileGuestTerminalPtyBestEffort(existingBeforeSever);
    }
    this.lastEgressByProfile.delete(alert.profileId);
    this.profileActivatedAtMs.delete(alert.profileId);
    this.guestStreamCursors.delete(alert.profileId);
    this.lastGuestStreamPollAt.delete(alert.profileId);
    this.guestOpenUrlCursors.delete(alert.profileId);
    this.guestRuntimeStartedAtMs.delete(alert.profileId);
    this.safeCloseVncPopout(alert.profileId);
    this.stopGuestOpenUrlRealtimeWatcher(alert.profileId);

    const inFlight = this.inFlightRuntimeStarts.get(alert.profileId);
    if (inFlight) {
      this.abortedInFlightStarts.set(inFlight, {
        reason: 'stopped',
        errorMessage: `[Watchdog:${alert.reason}] ${alert.detail}`,
        scopedErrorStatus: true,
      });
      this.inFlightRuntimeStarts.delete(alert.profileId);
    }

    await Promise.allSettled([
      this.embeddedBrowserManager?.closeProfileTabs(alert.profileId).catch(() => undefined),
      this.isolatedWindowManager?.closeWindow(alert.profileId),
      this.runtimeManager.stop(alert.profileId),
    ]);
    this.managedSessionCounts.set(alert.profileId, 0);
    this.syncGuestTelemetryPollingLoop();

    const nowIso = new Date().toISOString();
    let updatedTarget: Profile | null = null;
    this.store.mutate((draft) => {
      const target = draft.profiles.find((p) => p.id === alert.profileId);
      if (!target) return;
      const sanitizedDetail = this.redactErrorForState(
        `[Watchdog:${alert.reason}] ${alert.detail}`,
        target.authorizedMounts.map((m) => m.hostPath),
      );
      target.status = 'error';
      target.lastError = sanitizedDetail;
      target.claudeAccount = {
        ...target.claudeAccount,
        activeSessionCount: 0,
      };
      target.updatedAt = nowIso;
      updatedTarget = target;
    });

    if (hadEmbeddedTabs && updatedTarget && this.embeddedBrowserManager) {
      this.safeEmitEmbeddedBrowserState(
        this.embeddedBrowserManager.getProfileStateSnapshot(updatedTarget),
      );
    }

    await this.flushDeferredProfileProxySync(alert.profileId);
    this.safeBroadcastState(`watchdog-severed:${alert.profileId}`);
  }

  private startSubscriptionAutoRefreshTimer(): void {
    if (this.subscriptionAutoRefreshTimer !== null || this.isShuttingDown) {
      return;
    }
    const timer = setInterval(() => {
      if (this.isShuttingDown) {
        return;
      }
      void this.checkAndAutoRefreshSubscriptionsOnce();
    }, SUBSCRIPTION_AUTO_REFRESH_CHECK_MS);
    timer.unref?.();
    this.subscriptionAutoRefreshTimer = timer;
  }

  private stopSubscriptionAutoRefreshTimer(): void {
    if (this.subscriptionAutoRefreshTimer !== null) {
      clearInterval(this.subscriptionAutoRefreshTimer);
      this.subscriptionAutoRefreshTimer = null;
    }
  }

  public async checkAndAutoRefreshSubscriptionsOnce(nowMs = Date.now()): Promise<string[]> {
    if (this.isShuttingDown) {
      return [];
    }
    const sources = this.store.getState().proxySources;
    const refreshedIds: string[] = [];
    for (const source of sources) {
      if (this.isShuttingDown) {
        break;
      }
      if (source.kind !== 'subscription-url' || source.autoRefreshMinutes <= 0) {
        continue;
      }
      if (this.proxyRefreshLocks.has(source.id)) {
        continue;
      }
      const updatedMs = Date.parse(source.updatedAt);
      const dueMs = source.autoRefreshMinutes * 60_000;
      if (Number.isFinite(updatedMs) && nowMs - updatedMs < dueMs) {
        continue;
      }
      try {
        await this.refreshProxySource(source.id, { deferActiveSessions: true });
        refreshedIds.push(source.id);
        this.safeBroadcastState(`proxy-source-auto-refreshed:${source.id}`);
      } catch {
        // Non-disruptive background refresh swallows transient upstream errors
      }
    }
    return refreshedIds;
  }

  private rememberSeenGuestOpenUrlId(profileId: string, eventId: string): boolean {
    let seen = this.seenGuestOpenUrlIds.get(profileId);
    if (!seen) {
      seen = new Set<string>();
      this.seenGuestOpenUrlIds.set(profileId, seen);
    }
    if (seen.has(eventId)) {
      return false;
    }
    seen.add(eventId);
    while (seen.size > MAX_SEEN_GUEST_OPEN_URL_IDS_PER_PROFILE) {
      const oldest = seen.values().next().value;
      if (oldest === undefined) {
        break;
      }
      seen.delete(oldest);
    }
    return true;
  }

  private stopGuestOpenUrlRealtimeWatcher(profileId: string): void {
    const dispose = this.guestOpenUrlWatcherDisposers.get(profileId);
    if (!dispose) {
      return;
    }
    this.guestOpenUrlWatcherDisposers.delete(profileId);
    try {
      dispose();
    } catch {
      // Ignore watcher teardown errors
    }
  }

  private stopAllGuestOpenUrlRealtimeWatchers(): void {
    for (const profileId of Array.from(this.guestOpenUrlWatcherDisposers.keys())) {
      this.stopGuestOpenUrlRealtimeWatcher(profileId);
    }
  }

  private async handleIngestedGuestOpenUrlEvent(
    profileId: string,
    ev: GuestOpenUrlEvent,
  ): Promise<void> {
    if (
      this.isShuttingDown ||
      this.pendingProfileDeletions.has(profileId) ||
      this.runtimeManager.getStatus(profileId)?.status !== 'running'
    ) {
      return;
    }
    if (!this.rememberSeenGuestOpenUrlId(profileId, ev.id)) {
      return;
    }
    const runtimeStartedAtMs = this.guestRuntimeStartedAtMs.get(profileId);
    const createdAtMs = Date.parse(ev.createdAt);
    if (
      runtimeStartedAtMs !== undefined &&
      Number.isFinite(createdAtMs) &&
      createdAtMs < runtimeStartedAtMs - GUEST_OPEN_URL_STALE_GRACE_MS
    ) {
      return;
    }
    if (this.embeddedBrowserManager && !this.isShuttingDown) {
      try {
        const { profile: readyProfile } = await this.ensureProfileReadyForEmbeddedBrowser(
          profileId,
        );
        await this.embeddedBrowserManager.openGuestRedirectUrl(readyProfile, {
          url: ev.url,
          source: ev.source,
        });
        this.syncPersistedActiveSessionCount(profileId);
      } catch {
        // Best-effort guest xdg-open forwarding; reject invalid/disallowed URLs without halting loop
      }
    }
  }

  private startGuestOpenUrlRealtimeWatcher(profile: Profile): void {
    this.stopGuestOpenUrlRealtimeWatcher(profile.id);
    if (
      this.isShuttingDown ||
      typeof this.runtimeManager.watchGuestOpenUrlEvents !== 'function' ||
      (profile.runtimeMode === 'preview-sandbox' && !this.hasCustomRuntimeManager)
    ) {
      return;
    }
    const fromByteOffset = this.guestOpenUrlCursors.get(profile.id) ?? 0;
    const dispose = this.runtimeManager.watchGuestOpenUrlEvents(profile, {
      fromByteOffset,
      onEvent: (ev, nextByteOffset) => {
        if (Number.isFinite(nextByteOffset) && nextByteOffset >= 0) {
          this.guestOpenUrlCursors.set(profile.id, nextByteOffset);
        }
        void this.handleIngestedGuestOpenUrlEvent(profile.id, ev);
      },
    });
    if (dispose) {
      this.guestOpenUrlWatcherDisposers.set(profile.id, dispose);
    }
  }

  private syncGuestTelemetryPollingLoop(): void {
    if (this.isShuttingDown) {
      this.stopGuestTelemetryPollingLoop();
      return;
    }
    const hasPollableFunctions =
      typeof this.runtimeManager.pollGuestOpenUrlEvents === 'function' ||
      (this.enableLegacyStreamPoll &&
        typeof this.runtimeManager.pollGuestClaudeStreamEvents === 'function') ||
      typeof this.runtimeManager.probeGuestClaudeAuthTelemetry === 'function';
    const hasActiveVmRuntime =
      hasPollableFunctions &&
      this.store.getState().profiles.some((p) => {
        if (p.runtimeMode === 'preview-sandbox' && !this.hasCustomRuntimeManager) {
          return false;
        }
        return this.runtimeManager.getStatus(p.id)?.status === 'running';
      });

    if (!hasActiveVmRuntime) {
      this.stopGuestTelemetryPollingLoop();
      return;
    }

    if (this.guestTelemetryTimer === null) {
      const timer = setInterval(() => {
        void this.pollActiveGuestRuntimesOnce();
      }, GUEST_TELEMETRY_POLL_INTERVAL_MS);
      timer.unref?.();
      this.guestTelemetryTimer = timer;
    }
  }

  private stopGuestTelemetryPollingLoop(): void {
    if (this.guestTelemetryTimer !== null) {
      clearInterval(this.guestTelemetryTimer);
      this.guestTelemetryTimer = null;
    }
  }

  public async pollActiveGuestRuntimesOnce(nowMs = Date.now()): Promise<void> {
    if (this.isShuttingDown || this.guestTelemetryTickInFlight) {
      return;
    }
    this.guestTelemetryTickInFlight = true;
    try {
      const profiles = this.store.getState().profiles;
      let anyActive = false;
      for (const profile of profiles) {
        if (this.isShuttingDown || this.pendingProfileDeletions.has(profile.id)) {
          continue;
        }
        if (profile.runtimeMode === 'preview-sandbox' && !this.hasCustomRuntimeManager) {
          continue;
        }
        if (this.runtimeManager.getStatus(profile.id)?.status !== 'running') {
          continue;
        }
        anyActive = true;

        if (
          !this.guestOpenUrlWatcherDisposers.has(profile.id) &&
          typeof this.runtimeManager.pollGuestOpenUrlEvents === 'function'
        ) {
          try {
            const openUrlCursor = this.guestOpenUrlCursors.get(profile.id) ?? 0;
            const polledUrls = await this.runtimeManager.pollGuestOpenUrlEvents(
              profile,
              openUrlCursor,
            );
            if (
              Number.isFinite(polledUrls.nextByteOffset) &&
              polledUrls.nextByteOffset >= 0
            ) {
              this.guestOpenUrlCursors.set(profile.id, polledUrls.nextByteOffset);
            }

            for (const ev of polledUrls.events) {
              await this.handleIngestedGuestOpenUrlEvent(profile.id, ev);
            }
          } catch {
            // Best-effort guest xdg-open polling
          }
        }

        if (
          this.enableLegacyStreamPoll &&
          typeof this.runtimeManager.pollGuestClaudeStreamEvents === 'function'
        ) {
          const lastStreamAt = this.lastGuestStreamPollAt.get(profile.id) ?? 0;
          if (nowMs - lastStreamAt >= GUEST_STREAM_POLL_MIN_INTERVAL_MS) {
            this.lastGuestStreamPollAt.set(profile.id, nowMs);
            try {
              const cursor = this.guestStreamCursors.get(profile.id) ?? 0;
              const polled = await this.runtimeManager.pollGuestClaudeStreamEvents(
                profile,
                cursor,
              );
              this.guestStreamCursors.set(profile.id, polled.nextByteOffset);
              for (const ev of polled.events) {
                const snap = await this.translationService.ingestGuestDesktopStreamEvent({
                  profileId: profile.id,
                  turnId: ev.turnId,
                  text: ev.text,
                  isFinal: ev.isFinal,
                });
                if (snap !== null) {
                  this.safeBroadcastState(`guest-stream:${profile.id}`);
                }
              }
            } catch {
              // Best-effort zero-copy stream polling
            }
          }
        }

        if (typeof this.runtimeManager.probeGuestClaudeAuthTelemetry === 'function') {
          const lastAuthAt = this.lastGuestAuthProbeAt.get(profile.id) ?? 0;
          if (nowMs - lastAuthAt >= GUEST_AUTH_TELEMETRY_INTERVAL_MS) {
            this.lastGuestAuthProbeAt.set(profile.id, nowMs);
            try {
              const auth = await this.runtimeManager.probeGuestClaudeAuthTelemetry(profile);
              if (auth) {
                this.ingestAccountTelemetrySignal({
                  profileId: profile.id,
                  desktopAuthorized: auth.desktopAuthorized,
                  codeAuthorized: auth.codeAuthorized,
                  ...(auth.email ? { email: auth.email } : {}),
                  ...(auth.plan ? { plan: auth.plan } : {}),
                  source: 'guest-credentials',
                });
              }
            } catch {
              // Best-effort guest auth probe
            }
          }
        }
      }
      if (!anyActive) {
        this.stopGuestTelemetryPollingLoop();
      }
    } finally {
      this.guestTelemetryTickInFlight = false;
    }
  }

  private resolveCanonicalPathForComparison(rawPath: string): string {
    const abs = path.resolve(rawPath);
    const tailSegments: string[] = [];
    let cursor = abs;
    while (true) {
      try {
        const realBase = fs.realpathSync(cursor);
        const joined =
          tailSegments.length > 0 ? path.join(realBase, ...tailSegments.reverse()) : realBase;
        return process.platform === 'win32' || process.platform === 'darwin'
          ? joined.toLowerCase()
          : joined;
      } catch {
        const parent = path.dirname(cursor);
        if (parent === cursor) {
          return process.platform === 'win32' || process.platform === 'darwin'
            ? abs.toLowerCase()
            : abs;
        }
        tailSegments.push(path.basename(cursor));
        cursor = parent;
      }
    }
  }

  private assertSafeTranslationExportPath(rawChosenPath: string): string {
    const destPath = path.resolve(rawChosenPath);
    const existingStat = fs.lstatSync(destPath, { throwIfNoEntry: false });
    if (existingStat && (existingStat.isSymbolicLink() || existingStat.isDirectory())) {
      throw new Error('Refusing to overwrite symlink or directory during translation export.');
    }

    const forbiddenRoots: string[] = [this.dataDir];
    if (this.userDataDir) {
      forbiddenRoots.push(this.userDataDir);
    }
    if (this.appBundlePath) {
      forbiddenRoots.push(this.appBundlePath);
    }
    const homeCandidates = new Set<string>([os.homedir()]);
    if (this.homeDir) {
      homeCandidates.add(this.homeDir);
    }
    for (const home of homeCandidates) {
      forbiddenRoots.push(
        path.join(home, '.ssh'),
        path.join(home, '.gnupg'),
        path.join(home, '.claude'),
        path.join(home, '.config', 'claude'),
        path.join(home, '.aws'),
        path.join(home, '.kube'),
      );
    }

    const canonicalDest = this.resolveCanonicalPathForComparison(destPath);
    for (const root of forbiddenRoots) {
      const canonicalRoot = this.resolveCanonicalPathForComparison(root).replace(/[\\/]+$/, '');
      if (
        canonicalRoot.length > 1 &&
        (canonicalDest === canonicalRoot || canonicalDest.startsWith(`${canonicalRoot}${path.sep}`))
      ) {
        throw new Error(
          'Refusing to export translation history into a sensitive host or application data directory.',
        );
      }
    }

    return destPath;
  }

  private scrubCleanRoomHandoffText(
    rawText: string,
    extraPaths: readonly string[] = [],
    sourceProfile?: Profile,
  ): string {
    const allPaths = [...extraPaths];
    if (sourceProfile) {
      allPaths.push(
        sourceProfile.fingerprint.guestUsers.workspaceHome,
        sourceProfile.fingerprint.guestUsers.browserHome,
      );
    }
    let scrubbed = this.redactErrorForState(rawText, allPaths);

    if (sourceProfile) {
      const identitySecrets = [
        sourceProfile.fingerprint.machineId,
        sourceProfile.fingerprint.hardwareUuid,
        sourceProfile.fingerprint.hostname,
        sourceProfile.fingerprint.guestUsers.workspaceUser,
        sourceProfile.fingerprint.guestUsers.browserUser,
      ]
        .map((v) => v.trim())
        .filter((v) => v.length >= 3)
        .sort((a, b) => b.length - a.length);

      for (const ident of identitySecrets) {
        const escaped = ident.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        scrubbed = scrubbed.replace(new RegExp(escaped, 'gi'), '[REDACTED_IDENTITY]');
      }
    }

    scrubbed = scrubbed
      .replace(
        /\b(?:sessionKey|session_key|oauth_token|access_token|refresh_token|api_key|apiKey|anthropic_api_key)\b\s*["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s;,`"')\]]+)/gi,
        '[REDACTED_SESSION]',
      )
      .replace(/\bBearer\s+[^\s'"`;,\])>]{4,}/gi, 'Bearer [REDACTED_TOKEN]')
      .replace(/\beyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{1,})+\b/g, '[REDACTED_JWT]')
      .replace(/\beyJ[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_JWT]')
      .replace(/\bsk-ant-[A-Za-z0-9_-]{6,}\b/gi, '[REDACTED_TOKEN]')
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}/g, '[REDACTED_EMAIL]')
      .replace(/file:\/\/\/(?:Users|home)\/[^\s'"`)\]>;,]+/g, '[REDACTED_PATH]')
      .replace(/(?<![A-Za-z0-9_/:])\/(?:Users|home)\/[^\s'"`)\]>;,]+/g, '[REDACTED_PATH]')
      .replace(/file:\/\/\/[A-Za-z]:[\\/]+Users[\\/][^\s'"`)\]>;,]*/gi, '[REDACTED_PATH]')
      .replace(/(?<![A-Za-z0-9_])[A-Za-z]:[\\/]+Users[\\/][^\s'"`)\]>;,]*/gi, '[REDACTED_PATH]');
    return scrubbed;
  }

  private async syncMihomoSidecarSafe(): Promise<void> {
    try {
      await this.syncMihomoSidecar();
    } catch {
      // Non-fatal during CRUD config edits; preflight & verifyProfileEgress enforce hard errors.
    }
  }
}
