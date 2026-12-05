import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import {
  buildChromiumFingerprintArgs,
  cloneFingerprintIdentity,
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
  probeNodeTcpLatency,
  readDiscoveredProxyClientContent,
  verifyExitThroughProxy,
} from '@claudedeck/proxy-core';
import {
  ProfileRuntimeManager,
  detectHostRuntimeCapabilities,
  selectNextClaudeAccount,
} from '@claudedeck/runtime-driver';
import { JailedProjectBridge } from '@claudedeck/tunnel';
import {
  AddManualProxyInputSchema,
  CreateProfileInputSchema,
  DispatchAccountInputSchema,
  ExportProfilesBackupInputSchema,
  ImportProfilesBackupInputSchema,
  ImportProxyContentInputSchema,
  InstallMihomoInputSchema,
  JailedMountDirEntrySchema,
  JailedMountFilePreviewSchema,
  ListJailedMountDirInputSchema,
  OpenIsolatedWindowInputSchema,
  ProfileSchema,
  ProxyChainSchema,
  ProxyNodeSchema,
  ProxySourceSchema,
  ReadJailedMountFileInputSchema,
  RefreshProxySourceInputSchema,
  RemoteVpsConfigSchema,
  ResetIdentityModeSchema,
  SaveProxyChainInputSchema,
  UpdateClaudeAccountMetaInputSchema,
  UpdateProfileInputSchema,
  VerifyAllProfilesEgressInputSchema,
  WorkbenchSurfaceSchema,
  assertZeroHostEnvLeak,
  buildAutoProxyDedupKey,
  buildIsolatedGuestEnv,
  getDefaultLocaleForMode,
  isAllowedBrowserLangForMode,
  isAllowedPosixLocaleForMode,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  toGuestMountPath,
  validateAuthorizedMount,
  type AccountDispatchDecision,
  type AddManualProxyInput,
  type AuthorizedMount,
  type BatchProfileEgressEntry,
  type ClaudeDeckBridgeApi,
  type CreateProfileInput,
  type DispatchAccountInput,
  type EgressCheckResult,
  type ExportProfilesBackupInput,
  type FingerprintIdentity,
  type FleetAuditReport,
  type HostRuntimeCapabilities,
  type ImportProfilesBackupInput,
  type ImportProxyContentInput,
  type InstallMihomoInput,
  type IsolatedWindowInfo,
  type JailedMountDirEntry,
  type JailedMountFilePreview,
  type ListJailedMountDirInput,
  type LocalProxyClientDiscovery,
  type MihomoInstallInfo,
  type MihomoInstallResult,
  type OpenIsolatedWindowInput,
  type Profile,
  type ProfileDiagnosticsReport,
  type ProxiesStateSnapshot,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
  type ReadJailedMountFileInput,
  type RefreshProxySourceResult,
  type RemoteVpsConfig,
  type ResetIdentityMode,
  type RuntimeInstanceInfo,
  type SaveProxyChainInput,
  type UpdateClaudeAccountMetaInput,
  type UpdateProfileInput,
  type VerifyAllProfilesEgressInput,
  type VerifyAllProfilesEgressResult,
  type WorkbenchSurface,
} from '@claudedeck/shared';
import { runFleetIsolationAudit as runFleetIsolationAuditCore } from './fleet-audit.js';
import type { IsolatedWindowManager } from './isolated-window-manager.js';
import {
  exportEncryptedProfilesBackup,
  importEncryptedProfilesBackup,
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
import {
  defaultFetchHttpsText,
  isForbiddenSubscriptionIp,
  isPrivateOrLoopbackHost,
} from './subscription-fetcher.js';

export {
  SENSITIVE_OUTBOUND_KEYS,
  extractAndStripNodeSecrets,
  isForbiddenSubscriptionIp,
  isPrivateOrLoopbackHost,
};

const JAILED_PREVIEW_BINARY_SNIFF_BYTES = 4 * 1024;
const JAILED_PREVIEW_MAX_UTF8_BYTES = 128 * 1024;
const EGRESS_FRESHNESS_MAX_AGE_MS = 5 * 60 * 1000;
const BATCH_EGRESS_MAX_CONCURRENCY = 3;

const ClientIdSchema = z.string().min(1).max(128);
const ProfileIdUuidSchema = z.string().uuid();
const TileProfileIdsSchema = z.tuple([z.string().uuid(), z.string().uuid()]);

function buildNodeRefreshIdentityKey(
  node: Pick<ProxyNode, 'protocol' | 'server' | 'port' | 'name'>,
): string {
  return `${node.protocol}|${node.server.toLowerCase()}|${node.port}|${node.name}`;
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

export interface RuntimeDriverLike {
  start(
    profile: Profile,
    secretLookup?: (secretId: string) => string | null,
  ): Promise<RuntimeInstanceInfo>;
  stop(profileId: string): Promise<RuntimeInstanceInfo>;
  stopAll?(): Promise<void>;
  openSurface(profileId: string, surface: WorkbenchSurface): Promise<RuntimeInstanceInfo>;
  getStatus(profileId: string): RuntimeInstanceInfo | null;
  removeProfileArtifacts?(profileId: string): Promise<void> | void;
}

export interface MihomoManagerLike {
  findBinaryPath(): string | null;
  isRunning(): boolean;
  applyConfig(params: {
    nodes: readonly ProxyNode[];
    chains: readonly ProxyChain[];
    profileBindings: ReadonlyArray<{ profileId: string; binding: Profile['proxy'] }>;
  }): Promise<{
    running: boolean;
    binaryPath: string | null;
    configPath: string;
    fallbackBridgePorts: number[];
  }>;
  stop(): Promise<void>;
  setOnUnexpectedExit?(
    handler: (code: number | null, signal: NodeJS.Signals | null) => void,
  ): void;
}

export interface DeckServiceOptions {
  dataDir: string;
  homeDir?: string;
  safeStorage?: SafeStorageAdapter | null;
  directoryPicker?: () => Promise<string | null>;
  vncPopoutOpener?: (profileId: string) => Promise<{ opened: boolean }>;
  httpsFetch?: (url: string) => Promise<string>;
  fetchSubscriptionFn?: (url: string) => Promise<string>;
  mihomoManager?: MihomoManagerLike;
  runtimeManager?: RuntimeDriverLike;
  isolatedWindowManager?: IsolatedWindowManager;
  verifyExitFn?: typeof verifyExitThroughProxy;
  probeLatencyFn?: typeof probeNodeTcpLatency;
  installMihomoFn?: typeof installMihomoBinaryCore;
  /** Enable live Lima Debian 13 hypervisor execution on macOS when `limactl` is installed. */
  autoExecLima?: boolean;
  /** Optional host path containing `profile-netns-init.sh` and `install-claude-guest.sh`. */
  guestScriptsDir?: string;
  /** Test/smoke-only GeoIP endpoint override; never set in normal desktop runtime. */
  egressEndpointUrls?: readonly string[];
}

export class DeckService implements ClaudeDeckBridgeApi {
  public readonly dataDir: string;
  public readonly vault: SecretVault;
  public readonly store: DeckStateStore;

  private readonly homeDir?: string;
  private readonly directoryPicker?: () => Promise<string | null>;
  private readonly vncPopoutOpener?: (profileId: string) => Promise<{ opened: boolean }>;
  private readonly httpsFetch: (url: string) => Promise<string>;
  private readonly mihomo: MihomoManagerLike;
  private readonly runtimeManager: RuntimeDriverLike;
  private readonly isolatedWindowManager?: IsolatedWindowManager;
  private readonly verifyExitFn: typeof verifyExitThroughProxy;
  private readonly probeLatencyFn: typeof probeNodeTcpLatency;
  private readonly installMihomoFn: typeof installMihomoBinaryCore;
  private readonly egressEndpointUrls?: readonly string[];
  private readonly lastEgressByProfile = new Map<string, EgressCheckResult>();
  private readonly discoveredLocalClients = new Map<string, LocalProxyClientDiscovery>();
  private readonly proxyRefreshLocks = new Map<string, Promise<void>>();

  constructor(options: DeckServiceOptions) {
    this.dataDir = path.resolve(options.dataDir);
    this.homeDir = options.homeDir ? path.resolve(options.homeDir) : undefined;
    this.vault = new SecretVault({
      dataDir: this.dataDir,
      safeStorage: options.safeStorage ?? null,
    });
    this.store = new DeckStateStore({ dataDir: this.dataDir });
    this.directoryPicker = options.directoryPicker;
    this.vncPopoutOpener = options.vncPopoutOpener;
    this.httpsFetch =
      options.fetchSubscriptionFn ?? options.httpsFetch ?? ((url) => defaultFetchHttpsText(url));
    this.isolatedWindowManager = options.isolatedWindowManager;
    this.verifyExitFn = options.verifyExitFn ?? verifyExitThroughProxy;
    this.probeLatencyFn = options.probeLatencyFn ?? probeNodeTcpLatency;
    this.installMihomoFn = options.installMihomoFn ?? installMihomoBinaryCore;
    this.egressEndpointUrls = options.egressEndpointUrls;

    const onMihomoUnexpectedExit = (): void => {
      void this.handleMihomoUnexpectedExit();
    };
    const mihomoOptions: ConstructorParameters<typeof MihomoSidecarManager>[0] & {
      onUnexpectedExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
    } = {
      workDir: path.join(this.dataDir, 'mihomo'),
      onUnexpectedExit: onMihomoUnexpectedExit,
    };

    this.mihomo = options.mihomoManager ?? new MihomoSidecarManager(mihomoOptions);
    if (options.mihomoManager && typeof options.mihomoManager.setOnUnexpectedExit === 'function') {
      options.mihomoManager.setOnUnexpectedExit(onMihomoUnexpectedExit);
    }

    this.runtimeManager =
      options.runtimeManager ??
      new ProfileRuntimeManager({
        workRootDir: this.dataDir,
        verifyEgress: (profile: Profile) => this.verifyProfileEgress(profile.id),
        buildChromiumArgs: (fp: FingerprintIdentity, geo: { tz: string; browserLang: string }) =>
          buildChromiumFingerprintArgs(fp, geo),
        resolveSecret: (secretId: string) => this.vault.getSecret(secretId),
        autoExecLima: options.autoExecLima ?? false,
        guestScriptsDir: options.guestScriptsDir,
      });

    this.migratePlaintextNodeSecretsIfNeeded();
  }

  public async listProfiles(): Promise<Profile[]> {
    const { profiles } = this.store.getState();
    return profiles.map((p) => {
      const live = this.runtimeManager.getStatus(p.id);
      if (live && live.status !== p.status) {
        return { ...p, status: live.status };
      }
      return p;
    });
  }

  public async previewFingerprint(): Promise<FingerprintIdentity> {
    return generateFingerprint();
  }

  public async createProfile(rawInput: CreateProfileInput): Promise<Profile> {
    const input = CreateProfileInputSchema.parse(rawInput);
    const current = this.store.getState();

    // Validate all authorized mounts upfront (blocks /, $HOME, ~/.ssh, ~/.claude, symlinks, overlaps)
    const validatedMounts: AuthorizedMount[] = [];
    for (const m of input.initialMounts) {
      const checked = validateAuthorizedMount(m, validatedMounts, { homeDir: this.homeDir });
      validatedMounts.push(checked);
    }

    // Validate proxy target exists if specified
    if (input.proxyTargetId !== null) {
      this.assertValidProxyTarget(current, input.proxyMode, input.proxyTargetId);
    }

    // Pre-validate remote VPS and full Profile schema BEFORE writing any SecretVault entry.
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

    const ports = allocateDedicatedPorts(current.profiles.map((p) => p.proxy));
    const fingerprint = generateFingerprint(input.fingerprintOverrides);
    const defaultLocale = getDefaultLocaleForMode(input.localeMode);
    const nowIso = new Date().toISOString();

    const profile = ProfileSchema.parse({
      id: crypto.randomUUID(),
      name: input.name.trim(),
      group: input.group.trim() || 'Default',
      tags: input.tags.map((t) => t.trim()).filter(Boolean),
      notes: input.notes,
      accentColor: input.accentColor,
      runtimeMode: input.runtimeMode,
      fingerprint,
      geo: {
        timezoneMode: 'auto-from-proxy',
        localeMode: input.localeMode,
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
        mode: input.proxyMode,
        targetId: input.proxyTargetId,
        expectedCountryCode: input.expectedCountryCode,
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
        draft.profiles.push(profile);
      });
    } catch (err) {
      if (plannedRemoteVpsSecretId) {
        this.vault.deleteSecret(plannedRemoteVpsSecretId);
      }
      throw err;
    }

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
    const nextLocaleMode = input.localeMode ?? existing.geo.localeMode;
    const nextRuntimeMode = input.runtimeMode ?? existing.runtimeMode;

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

    const securityFieldChanging =
      nextProxyMode !== existing.proxy.mode ||
      nextProxyTargetId !== existing.proxy.targetId ||
      nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
      nextLocaleMode !== existing.geo.localeMode ||
      nextRuntimeMode !== existing.runtimeMode ||
      remoteVpsChanging;

    const hasOpenIsolatedWindow =
      this.isolatedWindowManager?.listOpen().some((w) => w.profileId === existing.id) ?? false;

    if (
      (this.runtimeManager.getStatus(existing.id)?.status === 'running' ||
        hasOpenIsolatedWindow) &&
      securityFieldChanging
    ) {
      throw new Error(
        'Cannot modify proxy, locale, or runtime target while profile is running or has an open isolated window. Stop the profile and close its isolated window first.',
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
      ? {
          ...existing.geo,
          localeMode: nextLocaleMode,
          resolvedExitIp: null,
          resolvedCountryCode: null,
          resolvedCity: null,
          resolvedAsn: null,
          resolvedTimezone: null,
          ...resetLocaleFields,
          lastVerifiedAt: null,
        }
      : {
          ...existing.geo,
          localeMode: nextLocaleMode,
          ...resetLocaleFields,
        };

    const candidate = ProfileSchema.parse({
      ...existing,
      name: input.name !== undefined ? input.name.trim() : existing.name,
      group: input.group !== undefined ? input.group.trim() : existing.group,
      tags: input.tags !== undefined ? input.tags : existing.tags,
      notes: input.notes !== undefined ? input.notes : existing.notes,
      accentColor: input.accentColor ?? existing.accentColor,
      runtimeMode: nextRuntimeMode,
      geo: nextGeo,
      proxy: {
        ...existing.proxy,
        mode: nextProxyMode,
        targetId: nextProxyTargetId,
        expectedCountryCode: nextExpectedCountryCode,
      },
      remoteVps: nextRemoteVps,
      updatedAt: new Date().toISOString(),
    });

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

  public async deleteProfile(profileId: string): Promise<void> {
    const existing = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!existing) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    const live = this.runtimeManager.getStatus(profileId);
    if (live && live.status === 'running') {
      await this.runtimeManager.stop(profileId).catch(() => undefined);
    }
    await this.isolatedWindowManager?.clearProfilePartition(profileId).catch(() => undefined);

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

    await this.cleanupProfileRuntimeArtifacts(profileId);
    this.lastEgressByProfile.delete(profileId);
    await this.syncMihomoSidecarSafe();
  }

  public async cloneProfile(profileId: string, newName?: string): Promise<Profile> {
    const cloned = this.store.mutate((draft) => {
      const source = draft.profiles.find((p) => p.id === profileId);
      if (!source) {
        throw new Error(`Profile "${profileId}" not found.`);
      }

      const ports = allocateDedicatedPorts(draft.profiles.map((p) => p.proxy));
      const freshFp = cloneFingerprintIdentity(source.fingerprint);
      const nowIso = new Date().toISOString();

      const clonedMounts = source.authorizedMounts.map((m) => ({
        ...m,
        id: crypto.randomUUID(),
      }));

      let clonedRemoteVps: RemoteVpsConfig | null = null;
      if (source.remoteVps) {
        const existingToken = this.vault.getSecret(source.remoteVps.credentialSecretId);
        if (existingToken) {
          const newSecretId = this.vault.putSecret(existingToken);
          clonedRemoteVps = {
            ...source.remoteVps,
            credentialSecretId: newSecretId,
          };
        }
      }

      const sourceDefaultLocale = getDefaultLocaleForMode(source.geo.localeMode);
      const candidate = ProfileSchema.parse({
        ...source,
        id: crypto.randomUUID(),
        name: (newName?.trim() || `${source.name} (Clone)`).slice(0, 80),
        fingerprint: freshFp,
        geo: {
          timezoneMode: 'auto-from-proxy',
          localeMode: source.geo.localeMode,
          resolvedExitIp: null,
          resolvedCountryCode: null,
          resolvedCity: null,
          resolvedAsn: null,
          resolvedTimezone: null,
          resolvedLocale: sourceDefaultLocale.posixLocale,
          resolvedBrowserLang: sourceDefaultLocale.browserLang,
          lastVerifiedAt: null,
        },
        proxy: {
          ...source.proxy,
          dedicatedMixedPort: ports.dedicatedMixedPort,
          dedicatedDnsPort: ports.dedicatedDnsPort,
        },
        authorizedMounts: clonedMounts,
        remoteVps: clonedRemoteVps,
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

      draft.profiles.push(candidate);
      return candidate;
    });

    if (cloned.proxy.targetId) {
      await this.syncMihomoSidecarSafe();
    }

    return cloned;
  }

  public async resetProfileIdentity(
    profileId: string,
    rawMode: ResetIdentityMode,
  ): Promise<Profile> {
    const mode = ResetIdentityModeSchema.parse(rawMode);

    const existingBeforeReset = this.store.getState().profiles.find((p) => p.id === profileId);
    if (!existingBeforeReset) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    const live = this.runtimeManager.getStatus(profileId);
    if (live && live.status === 'running') {
      await this.runtimeManager.stop(profileId);
    }
    if (mode === 'full') {
      await this.isolatedWindowManager?.clearProfilePartition(profileId);
    } else {
      await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
    }

    const updatedProfile = this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) {
        throw new Error(`Profile "${profileId}" not found.`);
      }
      const existing = draft.profiles[idx]!;
      const rotated = rotateFingerprintIdentity(existing.fingerprint, mode);

      const updated = ProfileSchema.parse({
        ...existing,
        fingerprint: rotated,
        claudeAccount:
          mode === 'full'
            ? {
                email: null,
                plan: null,
                desktopAuthorized: false,
                codeAuthorized: false,
                autoDispatch: false,
              }
            : existing.claudeAccount,
        status: 'stopped',
        lastError: null,
        updatedAt: new Date().toISOString(),
      });

      draft.profiles[idx] = updated;
      return updated;
    });

    if (mode === 'full') {
      await this.cleanupProfileRuntimeArtifacts(profileId);
    }

    return updatedProfile;
  }

  public async addAuthorizedMount(
    profileId: string,
    mount: { hostPath: string; guestAlias: string; readOnly?: boolean },
  ): Promise<Profile> {
    return this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) {
        throw new Error(`Profile "${profileId}" not found.`);
      }
      if (this.runtimeManager.getStatus(profileId)?.status === 'running') {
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

  public async removeAuthorizedMount(profileId: string, mountId: string): Promise<Profile> {
    return this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === profileId);
      if (idx === -1) {
        throw new Error(`Profile "${profileId}" not found.`);
      }
      if (this.runtimeManager.getStatus(profileId)?.status === 'running') {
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
        outboundConfig: extractNodeCredentialsForStorage(n.outboundConfig).sanitizedOutbound,
      })),
      chains: state.proxyChains,
      mihomoRunning: this.mihomo.isRunning(),
      mihomoBinaryPath: this.mihomo.findBinaryPath(),
    };
  }

  public async importProxyContent(rawInput: ImportProxyContentInput): Promise<ProxiesStateSnapshot> {
    const input = ImportProxyContentInputSchema.parse(rawInput);
    const sourceId = `src_${crypto.randomUUID()}`;
    let rawContent = input.contentOrUrl;
    let sourceSecretId: string | null = null;

    if (input.kind === 'subscription-url') {
      const urlTrimmed = input.contentOrUrl.trim();
      rawContent = await this.httpsFetch(urlTrimmed);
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
        const key = this.buildNodeDedupKey(node);
        if (seenKeys.has(key)) {
          continue;
        }
        seenKeys.add(key);
        uniqueNodes.push(node);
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

    await this.syncMihomoSidecarSafe();
    return this.getProxiesState();
  }

  public async refreshProxySource(rawSourceId: string): Promise<RefreshProxySourceResult> {
    const { sourceId } = RefreshProxySourceInputSchema.parse({ sourceId: rawSourceId });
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

    const rawContent = await this.httpsFetch(subscriptionUrl);
    const parsed = parseProxyContent({
      sourceId: initialSource.id,
      sourceName: initialSource.name,
      content: rawContent,
    });

    if (parsed.nodes.length === 0) {
      const warningSuffix = parsed.warnings.length > 0 ? ` (${parsed.warnings.join('; ')})` : '';
      throw new Error(
        `Subscription refresh for "${initialSource.name}" returned 0 supported proxy nodes; existing nodes were preserved.${warningSuffix}`,
      );
    }

    return this.runExclusiveForSource(sourceId, async () => {
      const preCommitState = this.store.getState();
      const latestSource = preCommitState.proxySources.find((s) => s.id === sourceId);
      if (!latestSource || latestSource.kind !== 'subscription-url') {
        throw new Error(`Proxy source "${sourceId}" was removed while refresh was in progress.`);
      }

      const existingSourceNodes = preCommitState.proxyNodes.filter((n) => n.sourceId === sourceId);
      const existingByKey = new Map<string, ProxyNode[]>();
      for (const node of existingSourceNodes) {
        const key = buildNodeRefreshIdentityKey(node);
        const bucket = existingByKey.get(key);
        if (bucket) {
          bucket.push(node);
        } else {
          existingByKey.set(key, [node]);
        }
      }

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
      const raw = this.vault.getSecret(secretRefId);
      if (!raw) {
        return {};
      }
      try {
        const decoded: unknown = JSON.parse(raw);
        return isPlainRecord(decoded) ? decoded : {};
      } catch {
        return {};
      }
    };

    for (const parsedNode of parsed.nodes) {
      const key = buildNodeRefreshIdentityKey(parsedNode);
      const bucket = existingByKey.get(key);
      const { sanitizedOutbound, secretPayload } = extractNodeCredentialsForStorage(
        parsedNode.outboundConfig,
      );
      const hasNewSecrets = Object.keys(secretPayload).length > 0;

      if (bucket && bucket.length > 0) {
        const existing = bucket.shift()!;
        usedNodeIds.add(existing.id);

        const existingSanitized = extractNodeCredentialsForStorage(
          existing.outboundConfig,
        ).sanitizedOutbound;
        const existingSecrets = parseExistingSecretRecord(existing.secretRefId);

        const changed =
          existing.server !== parsedNode.server ||
          existing.tls !== parsedNode.tls ||
          (existing.sni ?? undefined) !== (parsedNode.sni ?? undefined) ||
          existing.skipCertVerify !== parsedNode.skipCertVerify ||
          existing.transport !== parsedNode.transport ||
          !areCanonicalValuesEqual(existingSanitized, sanitizedOutbound) ||
          !areCanonicalValuesEqual(existingSecrets, secretPayload);

        if (changed) {
          updatedCount += 1;
          changedNodeIds.add(existing.id);

          let nextSecretRefId: string | null = null;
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

          nextSourceNodes.push(
            ProxyNodeSchema.parse({
              ...parsedNode,
              id: existing.id,
              sourceId,
              outboundConfig: sanitizedOutbound,
              secretRefId: nextSecretRefId,
              latencyMs: null,
              lastError: null,
            }),
          );
        } else {
          nextSourceNodes.push({
            ...existing,
            outboundConfig: existingSanitized,
          });
        }
      } else {
        addedCount += 1;
        let candidateId = parsedNode.id;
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
            ...parsedNode,
            id: candidateId,
            sourceId,
            outboundConfig: sanitizedOutbound,
            secretRefId: nextSecretRefId,
            latencyMs: null,
            lastError: null,
          }),
        );
      }
    }

    const removedNodeIds = new Set<string>();
    let removedCount = 0;
    for (const remaining of existingByKey.values()) {
      for (const removed of remaining) {
        removedCount += 1;
        removedNodeIds.add(removed.id);
        if (removed.secretRefId) {
          obsoleteSecretIds.push(removed.secretRefId);
        }
      }
    }

    const computeChainImpact = (chains: readonly ProxyChain[]) => {
      const broken = new Set<string>();
      const changed = new Set<string>();
      for (const chain of chains) {
        if (chain.hopNodeIds.some((hopId) => removedNodeIds.has(hopId))) {
          broken.add(chain.id);
        } else if (chain.hopNodeIds.some((hopId) => changedNodeIds.has(hopId))) {
          changed.add(chain.id);
        }
      }
      return { broken, changed };
    };

    const isProfileRemoved = (profile: Profile, brokenChainIds: ReadonlySet<string>): boolean =>
      (profile.proxy.mode === 'node' &&
        profile.proxy.targetId !== null &&
        removedNodeIds.has(profile.proxy.targetId)) ||
      (profile.proxy.mode === 'chain' &&
        profile.proxy.targetId !== null &&
        brokenChainIds.has(profile.proxy.targetId));

    const isProfileChanged = (profile: Profile, changedChainIds: ReadonlySet<string>): boolean =>
      (profile.proxy.mode === 'node' &&
        profile.proxy.targetId !== null &&
        changedNodeIds.has(profile.proxy.targetId)) ||
      (profile.proxy.mode === 'chain' &&
        profile.proxy.targetId !== null &&
        changedChainIds.has(profile.proxy.targetId));

    const stopAffectedProfiles = async (): Promise<void> => {
      for (let pass = 0; pass < 3; pass += 1) {
        const liveState = this.store.getState();
        const { broken, changed } = computeChainImpact(liveState.proxyChains);
        const openWindowProfileIds = new Set(
          (this.isolatedWindowManager?.listOpen() ?? []).map((w) => w.profileId),
        );
        const affectedToStop = liveState.profiles.filter(
          (profile) =>
            (isProfileRemoved(profile, broken) || isProfileChanged(profile, changed)) &&
            (this.runtimeManager.getStatus(profile.id)?.status === 'running' ||
              openWindowProfileIds.has(profile.id)),
        );
        if (affectedToStop.length === 0) {
          return;
        }
        for (const profile of affectedToStop) {
          if (this.runtimeManager.getStatus(profile.id)?.status === 'running') {
            await this.stopProfileRuntime(profile.id);
          }
          if (openWindowProfileIds.has(profile.id)) {
            await this.isolatedWindowManager?.closeWindow(profile.id).catch(() => undefined);
          }
          this.lastEgressByProfile.delete(profile.id);
        }
      }
    };

    await stopAffectedProfiles();

    const nowIso = new Date().toISOString();
    const writtenSecretIds: string[] = [];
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

        const { broken: liveBrokenChainIds, changed: liveChangedChainIds } = computeChainImpact(
          draft.proxyChains,
        );

        draft.proxyNodes = [
          ...draft.proxyNodes.filter((n) => n.sourceId !== sourceId),
          ...nextSourceNodes,
        ];
        draft.proxyChains = draft.proxyChains.filter((c) => !liveBrokenChainIds.has(c.id));
        draftSource.nodeCount = nextSourceNodes.length;
        draftSource.updatedAt = nowIso;

        for (const profile of draft.profiles) {
          const removedBinding = isProfileRemoved(profile, liveBrokenChainIds);
          const changedBinding = !removedBinding && isProfileChanged(profile, liveChangedChainIds);
          if (removedBinding || changedBinding) {
            if (removedBinding) {
              profile.proxy.targetId = null;
            }
            const defaultLocale = getDefaultLocaleForMode(profile.geo.localeMode);
            profile.geo.resolvedExitIp = null;
            profile.geo.resolvedCountryCode = null;
            profile.geo.resolvedCity = null;
            profile.geo.resolvedAsn = null;
            profile.geo.resolvedTimezone = null;
            profile.geo.resolvedLocale = defaultLocale.posixLocale;
            profile.geo.resolvedBrowserLang = defaultLocale.browserLang;
            profile.geo.lastVerifiedAt = null;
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

    await this.syncMihomoSidecarSafe();
    return {
      snapshot: await this.getProxiesState(),
      sourceId,
      addedCount,
      updatedCount,
      removedCount,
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
        item.reason ?? `Local proxy client "${item.clientName} — ${item.profileName}" is not importable.`,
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

    await this.syncMihomoSidecarSafe();
    return this.getProxiesState();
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
    const input = InstallMihomoInputSchema.parse(rawInput ?? {});

    // Refuse replacing the Mihomo binary while any profile runtime is active or any isolated window is open.
    const currentState = this.store.getState();
    const hasRunningRuntime = currentState.profiles.some(
      (p) => this.runtimeManager.getStatus(p.id)?.status === 'running',
    );
    const hasOpenIsolatedWindow = (this.isolatedWindowManager?.listOpen().length ?? 0) > 0;
    if (hasRunningRuntime || hasOpenIsolatedWindow) {
      throw new Error(
        'Cannot install or replace the Mihomo binary while a profile runtime is running or an isolated window is open. Stop all running profiles and close all isolated windows first.',
      );
    }

    // Validate downloadUrl and mandatory expectedSha256 BEFORE stopping the live sidecar.
    if (input.downloadUrl !== undefined) {
      const rawUrl = input.downloadUrl.trim();
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(rawUrl);
      } catch {
        throw new Error(`Invalid Mihomo download URL "${rawUrl}".`);
      }
      assertAllowedMihomoDownloadUrl(parsedUrl, false, false, rawUrl);
      if (parsedUrl.pathname.toLowerCase().endsWith('.zip')) {
        throw new Error(
          'ZIP archives are not supported by installMihomoBinary; supply a .gz archive or raw mihomo executable URL.',
        );
      }
    }
    const trimmedSha = input.expectedSha256?.trim() ?? '';
    if (!/^[0-9a-fA-F]{64}$/.test(trimmedSha)) {
      throw new Error(
        'Mihomo binary installation requires a valid 64-character hexadecimal expectedSha256 digest (fail-closed).',
      );
    }

    const wasRunning = this.mihomo.isRunning();
    if (wasRunning) {
      await this.mihomo.stop();
    }
    try {
      const result = await this.installMihomoFn({
        workDir: path.join(this.dataDir, 'mihomo'),
        downloadUrl: input.downloadUrl,
        expectedSha256: trimmedSha,
      });
      if (result.installed) {
        await this.syncMihomoSidecarSafe();
      }
      return result;
    } catch (err) {
      if (wasRunning) {
        await this.syncMihomoSidecarSafe();
      }
      throw err;
    }
  }

  public async updateClaudeAccountMeta(
    rawInput: UpdateClaudeAccountMetaInput,
  ): Promise<Profile> {
    const input = UpdateClaudeAccountMetaInputSchema.parse(rawInput);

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
          activeSessionCount: input.activeSessionCount ?? currentMeta.activeSessionCount,
        },
        updatedAt: new Date().toISOString(),
      });

      draft.profiles[idx] = updated;
      return updated;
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

      draft.proxyNodes.push({
        ...createdNode,
        outboundConfig: sanitizedOutbound,
        secretRefId,
      });

      manualSource.nodeCount = draft.proxyNodes.filter((n) => n.sourceId === manualSource!.id).length;
      manualSource.updatedAt = nowIso;
    });

    await this.syncMihomoSidecarSafe();
    return this.getProxiesState();
  }

  public async deleteProxySource(sourceId: string): Promise<ProxiesStateSnapshot> {
    const initialState = this.store.getState();
    const initialSource = initialState.proxySources.find((s) => s.id === sourceId);
    if (!initialSource) {
      throw new Error(`Proxy source "${sourceId}" not found.`);
    }

    const previewRemovedNodeIds = new Set(
      initialState.proxyNodes.filter((n) => n.sourceId === sourceId).map((n) => n.id),
    );
    const previewRemovedChainIds = new Set(
      initialState.proxyChains
        .filter((chain) => chain.hopNodeIds.some((hopId) => previewRemovedNodeIds.has(hopId)))
        .map((chain) => chain.id),
    );

    for (const p of initialState.profiles) {
      const boundToAffected =
        (p.proxy.mode === 'node' &&
          p.proxy.targetId !== null &&
          previewRemovedNodeIds.has(p.proxy.targetId)) ||
        (p.proxy.mode === 'chain' &&
          p.proxy.targetId !== null &&
          previewRemovedChainIds.has(p.proxy.targetId));
      if (boundToAffected) {
        if (this.runtimeManager.getStatus(p.id)?.status === 'running') {
          await this.stopProfileRuntime(p.id);
        } else {
          await this.isolatedWindowManager?.closeWindow(p.id).catch(() => undefined);
        }
        this.lastEgressByProfile.delete(p.id);
      }
    }

    const secretIdsToRemove: string[] = [];
    this.store.mutate((draft) => {
      const source = draft.proxySources.find((s) => s.id === sourceId);
      if (!source) {
        throw new Error(`Proxy source "${sourceId}" not found.`);
      }
      if (source.secretRefId) {
        secretIdsToRemove.push(source.secretRefId);
      }

      const removedNodeIds = new Set<string>();
      for (const node of draft.proxyNodes) {
        if (node.sourceId === sourceId) {
          removedNodeIds.add(node.id);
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
        }
        return !broken;
      });

      for (const profile of draft.profiles) {
        if (
          (profile.proxy.mode === 'node' &&
            profile.proxy.targetId &&
            removedNodeIds.has(profile.proxy.targetId)) ||
          (profile.proxy.mode === 'chain' &&
            profile.proxy.targetId &&
            removedChainIds.has(profile.proxy.targetId))
        ) {
          profile.proxy.targetId = null;
          const defaultLocale = getDefaultLocaleForMode(profile.geo.localeMode);
          profile.geo.resolvedExitIp = null;
          profile.geo.resolvedCountryCode = null;
          profile.geo.resolvedCity = null;
          profile.geo.resolvedAsn = null;
          profile.geo.resolvedTimezone = null;
          profile.geo.resolvedLocale = defaultLocale.posixLocale;
          profile.geo.resolvedBrowserLang = defaultLocale.browserLang;
          profile.geo.lastVerifiedAt = null;
          profile.updatedAt = new Date().toISOString();
        }
      }
    });

    for (const secretId of secretIdsToRemove) {
      this.vault.deleteSecret(secretId);
    }

    await this.syncMihomoSidecarSafe();
    return this.getProxiesState();
  }

  public async saveProxyChain(rawInput: SaveProxyChainInput): Promise<ProxiesStateSnapshot> {
    const input = SaveProxyChainInputSchema.parse(rawInput);
    const uniqueHops = new Set(input.hopNodeIds);
    if (uniqueHops.size !== input.hopNodeIds.length) {
      throw new Error('Proxy chain cannot contain duplicate hop nodes (self-loop forbidden).');
    }

    const initialState = this.store.getState();
    const initialNodeIdSet = new Set(initialState.proxyNodes.map((n) => n.id));
    for (const hopId of input.hopNodeIds) {
      if (!initialNodeIdSet.has(hopId)) {
        throw new Error(`Proxy node "${hopId}" in chain does not exist.`);
      }
    }

    const trimmedChainId = input.id?.trim() || null;
    let hopsChanged = false;
    let affectedProfileIds: string[] = [];
    if (trimmedChainId) {
      const existingChain = initialState.proxyChains.find((c) => c.id === trimmedChainId);
      hopsChanged =
        existingChain !== undefined &&
        (existingChain.hopNodeIds.length !== input.hopNodeIds.length ||
          existingChain.hopNodeIds.some((hopId, idx) => hopId !== input.hopNodeIds[idx]));
      if (hopsChanged) {
        affectedProfileIds = initialState.profiles
          .filter((p) => p.proxy.mode === 'chain' && p.proxy.targetId === trimmedChainId)
          .map((p) => p.id);
      }
    }

    if (hopsChanged) {
      for (const profileId of affectedProfileIds) {
        if (this.runtimeManager.getStatus(profileId)?.status === 'running') {
          await this.stopProfileRuntime(profileId);
        } else {
          await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
        }
        this.lastEgressByProfile.delete(profileId);
      }
    }

    this.store.mutate((draft) => {
      const nodeIdSet = new Set(draft.proxyNodes.map((n) => n.id));
      for (const hopId of input.hopNodeIds) {
        if (!nodeIdSet.has(hopId)) {
          throw new Error(`Proxy node "${hopId}" in chain does not exist.`);
        }
      }

      const chainRecord = ProxyChainSchema.parse({
        id: trimmedChainId || `chain_${crypto.randomUUID()}`,
        name: input.name.trim(),
        hopNodeIds: input.hopNodeIds,
      });

      const existingIdx = draft.proxyChains.findIndex((c) => c.id === chainRecord.id);
      if (existingIdx >= 0) {
        draft.proxyChains[existingIdx] = chainRecord;
      } else {
        draft.proxyChains.push(chainRecord);
      }

      if (hopsChanged && trimmedChainId) {
        const nowIso = new Date().toISOString();
        for (const profile of draft.profiles) {
          if (profile.proxy.mode === 'chain' && profile.proxy.targetId === trimmedChainId) {
            const defaultLocale = getDefaultLocaleForMode(profile.geo.localeMode);
            profile.geo.resolvedExitIp = null;
            profile.geo.resolvedCountryCode = null;
            profile.geo.resolvedCity = null;
            profile.geo.resolvedAsn = null;
            profile.geo.resolvedTimezone = null;
            profile.geo.resolvedLocale = defaultLocale.posixLocale;
            profile.geo.resolvedBrowserLang = defaultLocale.browserLang;
            profile.geo.lastVerifiedAt = null;
            profile.updatedAt = nowIso;
            this.lastEgressByProfile.delete(profile.id);
          }
        }
      }
    });

    await this.syncMihomoSidecarSafe();
    return this.getProxiesState();
  }

  public async deleteProxyChain(chainId: string): Promise<ProxiesStateSnapshot> {
    const initialState = this.store.getState();
    for (const p of initialState.profiles) {
      if (p.proxy.mode === 'chain' && p.proxy.targetId === chainId) {
        if (this.runtimeManager.getStatus(p.id)?.status === 'running') {
          await this.stopProfileRuntime(p.id);
        } else {
          await this.isolatedWindowManager?.closeWindow(p.id).catch(() => undefined);
        }
        this.lastEgressByProfile.delete(p.id);
      }
    }

    this.store.mutate((draft) => {
      draft.proxyChains = draft.proxyChains.filter((c) => c.id !== chainId);
      for (const profile of draft.profiles) {
        if (profile.proxy.mode === 'chain' && profile.proxy.targetId === chainId) {
          profile.proxy.targetId = null;
          const defaultLocale = getDefaultLocaleForMode(profile.geo.localeMode);
          profile.geo.resolvedExitIp = null;
          profile.geo.resolvedCountryCode = null;
          profile.geo.resolvedCity = null;
          profile.geo.resolvedAsn = null;
          profile.geo.resolvedTimezone = null;
          profile.geo.resolvedLocale = defaultLocale.posixLocale;
          profile.geo.resolvedBrowserLang = defaultLocale.browserLang;
          profile.geo.lastVerifiedAt = null;
          profile.updatedAt = new Date().toISOString();
        }
      }
    });

    await this.syncMihomoSidecarSafe();
    return this.getProxiesState();
  }

  public async probeNodesLatency(nodeIds?: string[]): Promise<ProxiesStateSnapshot> {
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

  public async verifyProfileEgress(profileId: string): Promise<EgressCheckResult> {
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
      if (hasActiveWindow) {
        await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
      }
      if (isActiveRuntime) {
        await this.runtimeManager.stop(profileId).catch(() => undefined);
      }
      this.lastEgressByProfile.set(profileId, failResult);
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          const defaultLocale = getDefaultLocaleForMode(target.geo.localeMode);
          target.geo = {
            ...target.geo,
            resolvedExitIp: null,
            resolvedCountryCode: null,
            resolvedCity: null,
            resolvedAsn: null,
            resolvedTimezone: null,
            resolvedLocale: defaultLocale.posixLocale,
            resolvedBrowserLang: defaultLocale.browserLang,
            lastVerifiedAt: null,
          };
          if (isActiveRuntime) {
            target.status = 'stopped';
          }
          target.lastError = failResult.error;
          target.updatedAt = new Date().toISOString();
        }
      });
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

    await this.syncMihomoSidecar();

    const checkResult = await this.verifyExitFn({
      mixedPort: profile.proxy.dedicatedMixedPort,
      expectedCountryCode: profile.proxy.expectedCountryCode,
      localeMode: profile.geo.localeMode,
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
    const hasActiveSession = isRunning || openWindow !== null;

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
        };
        target.lastError = driftedWhileActive
          ? 'Proxy exit timezone/country changed while profile was active; runtime stopped and isolated window closed (fail-closed).'
          : null;
      } else {
        target.geo = {
          ...target.geo,
          resolvedExitIp: null,
          resolvedCountryCode: null,
          resolvedCity: null,
          resolvedAsn: null,
          resolvedTimezone: null,
          resolvedLocale: defaultLocale.posixLocale,
          resolvedBrowserLang: defaultLocale.browserLang,
          lastVerifiedAt: null,
        };
        target.lastError = sanitizedResult.error ?? 'Proxy egress verification failed.';
      }

      if (mustFailClosed) {
        target.status = 'stopped';
      } else if (liveRuntimeAfter) {
        target.status = liveRuntimeAfter.status;
      }
      target.updatedAt = new Date().toISOString();
    });

    return sanitizedResult;
  }

  public async startProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo> {
    const state = this.store.getState();
    const profile = state.profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error(`Profile "${profileId}" not found.`);
    }

    try {
      // runtimeManager.start runs verifyProfileEgress preflight, which syncs Mihomo once
      const instance = await this.runtimeManager.start(profile, (secretId) =>
        this.vault.getSecret(secretId),
      );

      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          target.status = instance.status;
          target.lastError = null;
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

      return instance;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          target.status = 'error';
          target.lastError = this.redactErrorForState(
            message,
            target.authorizedMounts.map((m) => m.hostPath),
          );
          target.updatedAt = new Date().toISOString();
        }
      });
      throw err;
    }
  }

  public async stopProfileRuntime(profileId: string): Promise<RuntimeInstanceInfo> {
    await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
    const instance = await this.runtimeManager.stop(profileId);
    this.store.mutate((draft) => {
      const target = draft.profiles.find((p) => p.id === profileId);
      if (target) {
        target.status = 'stopped';
        target.updatedAt = new Date().toISOString();
      }
    });
    return instance;
  }

  public async openWorkbenchSurface(
    profileId: string,
    rawSurface: WorkbenchSurface,
  ): Promise<RuntimeInstanceInfo> {
    const surface = WorkbenchSurfaceSchema.parse(rawSurface);
    return this.runtimeManager.openSurface(profileId, surface);
  }

  public async openVncPopoutWindow(profileId: string): Promise<{ opened: boolean }> {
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

  public async getRuntimeStatus(profileId: string): Promise<RuntimeInstanceInfo | null> {
    return this.runtimeManager.getStatus(profileId);
  }

  public async getProfileDiagnostics(profileId: string): Promise<ProfileDiagnosticsReport> {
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
      ],
    };
  }

  public async getHostRuntimeCapabilities(): Promise<HostRuntimeCapabilities> {
    return detectHostRuntimeCapabilities({
      extraBinDirs: [path.join(this.dataDir, 'mihomo', 'bin')],
    });
  }

  public async openIsolatedWindow(
    rawInput: OpenIsolatedWindowInput,
  ): Promise<IsolatedWindowInfo> {
    const parsed = OpenIsolatedWindowInputSchema.parse(rawInput);
    const initialProfile = this.store.getState().profiles.find((p) => p.id === parsed.profileId);
    if (!initialProfile) {
      throw new Error(`Profile "${parsed.profileId}" not found.`);
    }

    if (!initialProfile.proxy.targetId) {
      throw new Error(
        `Fail-Closed Gate: Profile "${initialProfile.name}" has no bound proxy node or chain.`,
      );
    }

    const countryGuardOk =
      !initialProfile.proxy.expectedCountryCode ||
      initialProfile.geo.resolvedCountryCode === initialProfile.proxy.expectedCountryCode;
    const nowMs = Date.now();
    const lastVerifiedMs = initialProfile.geo.lastVerifiedAt
      ? Date.parse(initialProfile.geo.lastVerifiedAt)
      : Number.NaN;
    const isTimestampFresh =
      Number.isFinite(lastVerifiedMs) &&
      nowMs - lastVerifiedMs <= EGRESS_FRESHNESS_MAX_AGE_MS &&
      lastVerifiedMs <= nowMs + 60_000;

    const sessionEgress = this.lastEgressByProfile.get(initialProfile.id);
    const sessionCheckedMs = sessionEgress?.checkedAt
      ? Date.parse(sessionEgress.checkedAt)
      : Number.NaN;
    const hasVerifiedSessionEgress = Boolean(
      sessionEgress?.ok &&
        sessionEgress.timezone &&
        Number.isFinite(sessionCheckedMs) &&
        nowMs - sessionCheckedMs <= EGRESS_FRESHNESS_MAX_AGE_MS,
    );

    const hasFreshVerifiedEgress = Boolean(
      initialProfile.geo.resolvedTimezone &&
        isValidIanaTimezone(initialProfile.geo.resolvedTimezone) &&
        countryGuardOk &&
        isTimestampFresh &&
        hasVerifiedSessionEgress,
    );

    if (!hasFreshVerifiedEgress) {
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

    await this.syncMihomoSidecar();

    if (!this.isolatedWindowManager) {
      throw new Error(
        'Isolated window manager is unavailable in headless mode. Launch inside Electron desktop app to open isolated browser windows.',
      );
    }

    return this.isolatedWindowManager.openWindow(updatedProfile, alignedGeo, parsed);
  }

  public async closeIsolatedWindow(rawProfileId: string): Promise<void> {
    const profileId = ProfileIdUuidSchema.parse(rawProfileId);
    if (!this.isolatedWindowManager) {
      return;
    }
    await this.isolatedWindowManager.closeWindow(profileId);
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
    return runFleetIsolationAuditCore(this.store.getState().profiles, {
      homeDir: this.homeDir,
    });
  }

  public async exportProfilesBackup(
    rawInput: ExportProfilesBackupInput,
  ): Promise<{ payload: string; count: number }> {
    const parsed = ExportProfilesBackupInputSchema.parse(rawInput);
    const allProfiles = this.store.getState().profiles;
    const byId = new Map(allProfiles.map((p) => [p.id, p]));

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
      selected.push(match);
    }

    return exportEncryptedProfilesBackup(selected, parsed.passphrase);
  }

  public async importProfilesBackup(
    rawInput: ImportProfilesBackupInput,
  ): Promise<Profile[]> {
    const parsed = ImportProfilesBackupInputSchema.parse(rawInput);
    const imported = this.store.mutate((draft) => {
      const validNodeIds = new Set(draft.proxyNodes.map((n) => n.id));
      const validChainIds = new Set(draft.proxyChains.map((c) => c.id));

      const nextProfiles = importEncryptedProfilesBackup({
        payload: parsed.payload,
        passphrase: parsed.passphrase,
        existingProfiles: draft.profiles,
        regenerateFingerprints: parsed.regenerateFingerprints,
      }).map((profile) => {
        const targetExists =
          profile.proxy.targetId !== null &&
          (profile.proxy.mode === 'node'
            ? validNodeIds.has(profile.proxy.targetId)
            : validChainIds.has(profile.proxy.targetId));

        const defaultLocale = getDefaultLocaleForMode(profile.geo.localeMode);
        return ProfileSchema.parse({
          ...profile,
          geo: {
            ...profile.geo,
            timezoneMode: 'auto-from-proxy',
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
            ...profile.proxy,
            targetId: targetExists ? profile.proxy.targetId : null,
          },
        });
      });

      draft.profiles.push(...nextProfiles);
      return nextProfiles;
    });

    await this.syncMihomoSidecarSafe();
    return imported;
  }

  public async shutdown(): Promise<void> {
    await this.isolatedWindowManager?.closeAll().catch(() => undefined);
    const state = this.store.getState();
    for (const profile of state.profiles) {
      const live = this.runtimeManager.getStatus(profile.id);
      if (live && live.status === 'running') {
        await this.runtimeManager.stop(profile.id).catch(() => undefined);
      }
    }
    await this.runtimeManager.stopAll?.().catch(() => undefined);
    await this.mihomo.stop().catch(() => undefined);
  }

  private getProfileScratchToolDir(profileId: string): string {
    return path.join(os.tmpdir(), 'claudedeck-scratch', 'scratch-tools', profileId);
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

  private buildNodeDedupKey(node: ProxyNode): string {
    let rehydrated = node;
    if (node.secretRefId) {
      try {
        rehydrated = rehydrateProxyNode(node, (secretId) => this.vault.getSecret(secretId));
      } catch {
        // An unrelated pool entry with an unreadable vault secret must not block new imports;
        // actual proxy execution via syncMihomoSidecar remains strictly fail-closed.
        rehydrated = node;
      }
    }
    const username =
      typeof rehydrated.outboundConfig.username === 'string' &&
      rehydrated.outboundConfig.username.length > 0
        ? rehydrated.outboundConfig.username
        : undefined;
    return buildAutoProxyDedupKey({
      protocol: node.protocol,
      tls: node.tls,
      server: node.server,
      port: node.port,
      username,
    });
  }

  private sanitizeImportedNodes(nodes: readonly ProxyNode[]): ProxyNode[] {
    return nodes.map((node) => {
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
        secretRefId,
      };
    });
  }

  private collectValidatedImportedChains(
    rawChains: readonly ProxyChain[] | undefined,
    importedNodes: readonly ProxyNode[],
  ): ProxyChain[] {
    if (!rawChains || rawChains.length === 0) {
      return [];
    }
    const validNodeIds = new Set(importedNodes.map((n) => n.id));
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
      if (!parsed.data.hopNodeIds.every((hopId) => validNodeIds.has(hopId))) {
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

  private redactErrorForState(rawMessage: string, extraPaths: readonly string[] = []): string {
    let cleaned = rawMessage
      .replace(/([?&](?:token|auth|password|secret|key|credential)=)[^&\s]+/gi, '$1[REDACTED]')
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

  private async cleanupProfileRuntimeArtifacts(profileId: string): Promise<void> {
    if (typeof this.runtimeManager.removeProfileArtifacts === 'function') {
      await this.runtimeManager.removeProfileArtifacts(profileId);
    }
    const runtimesRoot = path.resolve(this.dataDir, 'runtimes');
    const runtimeDir = path.resolve(runtimesRoot, profileId);
    if (runtimeDir.startsWith(`${runtimesRoot}${path.sep}`)) {
      fs.rmSync(runtimeDir, { recursive: true, force: true });
    }
    const tmpScratchRoot = path.resolve(os.tmpdir(), 'claudedeck-scratch', 'scratch-tools');
    const tmpScratchDir = path.resolve(tmpScratchRoot, profileId);
    if (tmpScratchDir.startsWith(`${tmpScratchRoot}${path.sep}`)) {
      fs.rmSync(tmpScratchDir, { recursive: true, force: true });
    }
    const legacyScratchToolsRoot = path.resolve(this.dataDir, 'scratch-tools');
    const legacyScratchToolDir = path.resolve(legacyScratchToolsRoot, profileId);
    if (legacyScratchToolDir.startsWith(`${legacyScratchToolsRoot}${path.sep}`)) {
      fs.rmSync(legacyScratchToolDir, { recursive: true, force: true });
    }
  }

  private async handleMihomoUnexpectedExit(): Promise<void> {
    this.lastEgressByProfile.clear();
    await this.isolatedWindowManager?.closeAll().catch(() => undefined);
    const state = this.store.getState();
    const stoppedIds: string[] = [];
    for (const profile of state.profiles) {
      const live = this.runtimeManager.getStatus(profile.id);
      if (live && live.status === 'running') {
        await this.runtimeManager.stop(profile.id).catch(() => undefined);
        stoppedIds.push(profile.id);
      }
    }
    await this.runtimeManager.stopAll?.().catch(() => undefined);
    if (stoppedIds.length > 0) {
      const stoppedSet = new Set(stoppedIds);
      const nowIso = new Date().toISOString();
      this.store.mutate((draft) => {
        for (const profile of draft.profiles) {
          if (stoppedSet.has(profile.id)) {
            profile.status = 'stopped';
            profile.lastError =
              'Mihomo proxy sidecar exited unexpectedly; runtime stopped (fail-closed).';
            profile.updatedAt = nowIso;
          }
        }
      });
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
        const { sanitizedOutbound, secretPayload } = extractNodeCredentialsForStorage(
          node.outboundConfig,
        );
        if (Object.keys(secretPayload).length === 0) {
          return {
            ...node,
            outboundConfig: sanitizedOutbound,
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
          secretRefId,
        };
      });
    });
  }

  private async syncMihomoSidecar(): Promise<void> {
    const state = this.store.getState();
    const chainById = new Map(state.proxyChains.map((c) => [c.id, c]));
    const referencedNodeIds = new Set<string>();
    const referencedChainIds = new Set<string>();

    for (const profile of state.profiles) {
      const { mode, targetId } = profile.proxy;
      if (!targetId) {
        continue;
      }
      if (mode === 'node') {
        referencedNodeIds.add(targetId);
      } else if (mode === 'chain') {
        const chain = chainById.get(targetId);
        if (chain) {
          referencedChainIds.add(chain.id);
          for (const hopId of chain.hopNodeIds) {
            referencedNodeIds.add(hopId);
          }
        }
      }
    }

    // Never pass unbound pool nodes or their secrets to Mihomo.
    const rehydratedNodes = state.proxyNodes
      .filter((node) => referencedNodeIds.has(node.id))
      .map((node) => rehydrateProxyNode(node, (secretId) => this.vault.getSecret(secretId)));
    const activeChains = state.proxyChains.filter((chain) => referencedChainIds.has(chain.id));

    await this.mihomo.applyConfig({
      nodes: rehydratedNodes,
      chains: activeChains,
      profileBindings: state.profiles.map((p) => ({
        profileId: p.id,
        binding: p.proxy,
      })),
    });
  }

  public async readClipboardText(): Promise<string> {
    return '';
  }

  public async writeClipboardText(_text: string): Promise<void> {
    // Handled directly by Electron main process clipboard IPC in desktop runtime
  }

  private async syncMihomoSidecarSafe(): Promise<void> {
    try {
      await this.syncMihomoSidecar();
    } catch {
      // Non-fatal during CRUD config edits; preflight & verifyProfileEgress enforce hard errors.
    }
  }
}
