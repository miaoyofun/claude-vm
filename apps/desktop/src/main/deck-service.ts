import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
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
  createManualProxyNode,
  discoverLocalProxyClients as discoverLocalProxyClientsCore,
  getMihomoInstallInfo as getMihomoInstallInfoCore,
  parseProxyContent,
  probeNodeTcpLatency,
  readDiscoveredProxyClientContent,
  verifyExitThroughProxy,
} from '@claudedeck/proxy-core';
import {
  ProfileRuntimeManager,
  detectHostRuntimeCapabilities,
} from '@claudedeck/runtime-driver';
import { JailedProjectBridge } from '@claudedeck/tunnel';
import {
  AddManualProxyInputSchema,
  CreateProfileInputSchema,
  ExportProfilesBackupInputSchema,
  ImportProfilesBackupInputSchema,
  ImportProxyContentInputSchema,
  JailedMountDirEntrySchema,
  JailedMountFilePreviewSchema,
  ListJailedMountDirInputSchema,
  OpenIsolatedWindowInputSchema,
  ProfileSchema,
  ProxyChainSchema,
  ProxySourceSchema,
  ReadJailedMountFileInputSchema,
  RemoteVpsConfigSchema,
  ResetIdentityModeSchema,
  SaveProxyChainInputSchema,
  UpdateProfileInputSchema,
  WorkbenchSurfaceSchema,
  assertZeroHostEnvLeak,
  buildIsolatedGuestEnv,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  toGuestMountPath,
  validateAuthorizedMount,
  type AddManualProxyInput,
  type AuthorizedMount,
  type ClaudeDeckBridgeApi,
  type CreateProfileInput,
  type EgressCheckResult,
  type ExportProfilesBackupInput,
  type FingerprintIdentity,
  type FleetAuditReport,
  type HostRuntimeCapabilities,
  type ImportProfilesBackupInput,
  type ImportProxyContentInput,
  type IsolatedWindowInfo,
  type JailedMountDirEntry,
  type JailedMountFilePreview,
  type ListJailedMountDirInput,
  type LocalProxyClientDiscovery,
  type MihomoInstallInfo,
  type OpenIsolatedWindowInput,
  type Profile,
  type ProfileDiagnosticsReport,
  type ProxiesStateSnapshot,
  type ProxyChain,
  type ProxyNode,
  type ProxySource,
  type ReadJailedMountFileInput,
  type RemoteVpsConfig,
  type ResetIdentityMode,
  type RuntimeInstanceInfo,
  type SaveProxyChainInput,
  type UpdateProfileInput,
  type WorkbenchSurface,
} from '@claudedeck/shared';
import { runFleetIsolationAudit as runFleetIsolationAuditCore } from './fleet-audit.js';
import type { IsolatedWindowManager } from './isolated-window-manager.js';
import {
  exportEncryptedProfilesBackup,
  importEncryptedProfilesBackup,
} from './profile-backup.js';
import { SecretVault, type SafeStorageAdapter } from './secret-vault.js';
import { DeckStateStore } from './state-store.js';

const MAX_SUBSCRIPTION_BYTES = 8 * 1024 * 1024;
const SUBSCRIPTION_TIMEOUT_MS = 15_000;
const JAILED_PREVIEW_BINARY_SNIFF_BYTES = 4 * 1024;
const JAILED_PREVIEW_MAX_UTF8_BYTES = 128 * 1024;
const EGRESS_FRESHNESS_MAX_AGE_MS = 5 * 60 * 1000;
const MAX_OUTBOUND_SECRET_DEPTH = 12;

const ClientIdSchema = z.string().min(1).max(128);
const ProfileIdUuidSchema = z.string().uuid();
const TileProfileIdsSchema = z.tuple([z.string().uuid(), z.string().uuid()]);

export const SENSITIVE_OUTBOUND_KEYS = [
  'password',
  'uuid',
  'private-key',
  'private-key-passphrase',
  'privateKeyPem',
  'obfs-password',
  'auth',
  'auth-str',
  'token',
  'plugin-raw',
  'secret',
  'passphrase',
  'authorization',
  'proxy-authorization',
  'cookie',
] as const;

const SENSITIVE_OUTBOUND_KEY_LOWER_SET = new Set<string>(
  SENSITIVE_OUTBOUND_KEYS.map((key) => key.toLowerCase()),
);

const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isSensitiveOutboundKey(key: string): boolean {
  const lower = key.trim().toLowerCase();
  if (SENSITIVE_OUTBOUND_KEY_LOWER_SET.has(lower)) {
    return true;
  }
  return (
    lower.includes('password') ||
    lower.includes('passphrase') ||
    lower.includes('private-key') ||
    lower.includes('privatekey') ||
    lower === 'auth' ||
    lower.endsWith('-auth') ||
    lower.endsWith('_auth') ||
    lower === 'secret' ||
    lower.endsWith('-secret') ||
    lower.endsWith('_secret') ||
    lower === 'token' ||
    lower.endsWith('-token') ||
    lower.endsWith('_token')
  );
}

function hasNonEmptySecretValue(value: unknown): boolean {
  if (value === undefined || value === null || value === '') {
    return false;
  }
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (isPlainRecord(value)) {
    return Object.keys(value).length > 0;
  }
  return true;
}

export function extractAndStripNodeSecrets(
  outboundConfig: Record<string, unknown>,
  depth = 0,
): {
  sanitizedOutbound: Record<string, unknown>;
  secretPayload: Record<string, unknown>;
} {
  const sanitizedOutbound: Record<string, unknown> = {};
  const secretPayload: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(outboundConfig)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      continue;
    }

    if (isSensitiveOutboundKey(key)) {
      if (hasNonEmptySecretValue(value)) {
        secretPayload[key] = structuredClone(value);
      }
      continue;
    }

    if (depth < MAX_OUTBOUND_SECRET_DEPTH && isPlainRecord(value)) {
      const origKeys = Object.keys(value);
      const child = extractAndStripNodeSecrets(value, depth + 1);
      if (Object.keys(child.secretPayload).length > 0) {
        secretPayload[key] = child.secretPayload;
      }
      if (origKeys.length === 0 || Object.keys(child.sanitizedOutbound).length > 0) {
        sanitizedOutbound[key] = child.sanitizedOutbound;
      }
      continue;
    }

    sanitizedOutbound[key] = value;
  }

  return { sanitizedOutbound, secretPayload };
}

function deepMergeOutboundRecords(
  base: Record<string, unknown>,
  patch: Record<string, unknown>,
  depth = 0,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (FORBIDDEN_PROTO_KEYS.has(key) || value === undefined || value === null) {
      continue;
    }
    const existing = merged[key];
    if (depth < MAX_OUTBOUND_SECRET_DEPTH && isPlainRecord(existing) && isPlainRecord(value)) {
      merged[key] = deepMergeOutboundRecords(existing, value, depth + 1);
    } else {
      merged[key] = structuredClone(value);
    }
  }
  return merged;
}

function parseIpv6Words(ipv6: string): number[] | null {
  let normalized = ipv6.toLowerCase();
  const lastColon = normalized.lastIndexOf(':');
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
    const ipv4Part = normalized.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Part)) {
      return null;
    }
    const octets = ipv4Part.split('.').map((part) => Number.parseInt(part, 10));
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  let hexGroups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 1) {
      return null;
    }
    hexGroups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    hexGroups = normalized.split(':');
  }

  if (hexGroups.length !== 8) {
    return null;
  }

  const words: number[] = [];
  for (const group of hexGroups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) {
      return null;
    }
    words.push(Number.parseInt(group, 16));
  }
  return words;
}

export function isForbiddenSubscriptionIp(rawIp: string): boolean {
  const cleaned = (rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '').trim();
  if (!cleaned) {
    return true;
  }

  if (net.isIPv4(cleaned)) {
    const parts = cleaned.split('.').map((p) => Number.parseInt(p, 10));
    const a = parts[0]!;
    const b = parts[1]!;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  if (net.isIPv6(cleaned)) {
    const words = parseIpv6Words(cleaned);
    if (!words) {
      return true;
    }

    const allZeroPrefix5 =
      words[0] === 0 &&
      words[1] === 0 &&
      words[2] === 0 &&
      words[3] === 0 &&
      words[4] === 0;

    if (allZeroPrefix5 && words[5] === 0) {
      // :: (unspecified) and ::1 (loopback)
      if (words[6] === 0 && (words[7] === 0 || words[7] === 1)) {
        return true;
      }
      // IPv4-compatible ::w.x.y.z
      const a = (words[6]! >> 8) & 0xff;
      const b = words[6]! & 0xff;
      const c = (words[7]! >> 8) & 0xff;
      const d = words[7]! & 0xff;
      return isForbiddenSubscriptionIp(`${a}.${b}.${c}.${d}`);
    }

    // IPv4-mapped IPv6 ::ffff:0:0/96
    if (allZeroPrefix5 && words[5] === 0xffff) {
      const a = (words[6]! >> 8) & 0xff;
      const b = words[6]! & 0xff;
      const c = (words[7]! >> 8) & 0xff;
      const d = words[7]! & 0xff;
      return isForbiddenSubscriptionIp(`${a}.${b}.${c}.${d}`);
    }

    // fc00::/7 (Unique Local)
    if ((words[0]! & 0xfe00) === 0xfc00) {
      return true;
    }
    // fe80::/10 (Link-Local)
    if ((words[0]! & 0xffc0) === 0xfe80) {
      return true;
    }
    // ff00::/8 (Multicast)
    if ((words[0]! & 0xff00) === 0xff00) {
      return true;
    }
    return false;
  }

  return false;
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  if (
    !lower ||
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }
  const withoutZone = (lower.split('%')[0] ?? '').trim();
  if (net.isIP(withoutZone) !== 0) {
    return isForbiddenSubscriptionIp(withoutZone);
  }
  return false;
}

async function defaultFetchHttpsText(urlString: string, redirectsLeft = 3): Promise<string> {
  const parsed = new URL(urlString);
  if (parsed.protocol !== 'https:') {
    throw new Error('Subscription URLs must strictly use https:// transport.');
  }
  const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateOrLoopbackHost(rawHostname)) {
    throw new Error(`Refusing subscription fetch to private or loopback host "${parsed.hostname}".`);
  }

  const resolvedRecords = await dns.promises.lookup(rawHostname, { all: true, verbatim: true });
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

  return new Promise<string>((resolve, reject) => {
    const req = https.get(
      parsed,
      {
        timeout: SUBSCRIPTION_TIMEOUT_MS,
        lookup: pinnedLookup,
        headers: {
          'User-Agent': 'ClashMetaForClaudeDeck/1.0',
          Accept: 'text/plain, application/yaml, */*',
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          if (redirectsLeft <= 0) {
            reject(new Error('Subscription URL exceeded maximum redirect depth.'));
            return;
          }
          const nextUrl = new URL(res.headers.location, parsed).toString();
          defaultFetchHttpsText(nextUrl, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          reject(new Error(`Subscription fetch failed with HTTP ${status}.`));
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > MAX_SUBSCRIPTION_BYTES) {
            req.destroy(new Error('Subscription payload exceeds 8 MiB safety limit.'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve(Buffer.concat(chunks).toString('utf8'));
        });
        res.on('error', reject);
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error('Subscription HTTPS fetch timed out.'));
    });
    req.on('error', reject);
  });
}

export interface RuntimeDriverLike {
  start(
    profile: Profile,
    secretLookup?: (secretId: string) => string | null,
  ): Promise<RuntimeInstanceInfo>;
  stop(profileId: string): Promise<RuntimeInstanceInfo>;
  openSurface(profileId: string, surface: WorkbenchSurface): Promise<RuntimeInstanceInfo>;
  getStatus(profileId: string): RuntimeInstanceInfo | null;
  removeProfileArtifacts?(profileId: string): void;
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
  httpsFetch?: (url: string) => Promise<string>;
  mihomoManager?: MihomoManagerLike;
  runtimeManager?: RuntimeDriverLike;
  isolatedWindowManager?: IsolatedWindowManager;
  verifyExitFn?: typeof verifyExitThroughProxy;
  probeLatencyFn?: typeof probeNodeTcpLatency;
}

export class DeckService implements ClaudeDeckBridgeApi {
  public readonly dataDir: string;
  public readonly vault: SecretVault;
  public readonly store: DeckStateStore;

  private readonly homeDir?: string;
  private readonly directoryPicker?: () => Promise<string | null>;
  private readonly httpsFetch: (url: string) => Promise<string>;
  private readonly mihomo: MihomoManagerLike;
  private readonly runtimeManager: RuntimeDriverLike;
  private readonly isolatedWindowManager?: IsolatedWindowManager;
  private readonly verifyExitFn: typeof verifyExitThroughProxy;
  private readonly probeLatencyFn: typeof probeNodeTcpLatency;
  private readonly lastEgressByProfile = new Map<string, EgressCheckResult>();
  private readonly discoveredLocalClients = new Map<string, LocalProxyClientDiscovery>();

  constructor(options: DeckServiceOptions) {
    this.dataDir = path.resolve(options.dataDir);
    this.homeDir = options.homeDir ? path.resolve(options.homeDir) : undefined;
    this.vault = new SecretVault({
      dataDir: this.dataDir,
      safeStorage: options.safeStorage ?? null,
    });
    this.store = new DeckStateStore({ dataDir: this.dataDir });
    this.directoryPicker = options.directoryPicker;
    this.httpsFetch = options.httpsFetch ?? ((url) => defaultFetchHttpsText(url));
    this.isolatedWindowManager = options.isolatedWindowManager;
    this.verifyExitFn = options.verifyExitFn ?? verifyExitThroughProxy;
    this.probeLatencyFn = options.probeLatencyFn ?? probeNodeTcpLatency;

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

    // Encrypt remote VPS credential token at rest if configured
    let remoteVps: RemoteVpsConfig | null = null;
    if (input.remoteVps) {
      const secretId = this.vault.putSecret(input.remoteVps.credentialToken);
      remoteVps = RemoteVpsConfigSchema.parse({
        endpointUrl: input.remoteVps.endpointUrl,
        pinnedCertSha256: input.remoteVps.pinnedCertSha256,
        credentialSecretId: secretId,
      });
    }

    const ports = allocateDedicatedPorts(current.profiles.map((p) => p.proxy));
    const fingerprint = generateFingerprint(input.fingerprintOverrides);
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
        resolvedLocale: 'en_US.UTF-8',
        resolvedBrowserLang: 'en-US',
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

    this.store.mutate((draft) => {
      draft.profiles.push(profile);
    });

    if (profile.proxy.targetId) {
      await this.syncMihomoSidecarSafe();
    }

    return profile;
  }

  public async updateProfile(rawInput: UpdateProfileInput): Promise<Profile> {
    const input = UpdateProfileInputSchema.parse(rawInput);

    const updated = this.store.mutate((draft) => {
      const idx = draft.profiles.findIndex((p) => p.id === input.id);
      if (idx === -1) {
        throw new Error(`Profile "${input.id}" not found.`);
      }
      const existing = draft.profiles[idx]!;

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
        this.assertValidProxyTarget(draft, nextProxyMode, nextProxyTargetId);
      }

      const proxyChanged =
        nextProxyMode !== existing.proxy.mode || nextProxyTargetId !== existing.proxy.targetId;
      if (
        proxyChanged ||
        nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
        nextLocaleMode !== existing.geo.localeMode
      ) {
        this.lastEgressByProfile.delete(existing.id);
      }

      let nextRemoteVps = existing.remoteVps;
      if (input.remoteVps === null) {
        if (existing.remoteVps?.credentialSecretId) {
          this.vault.deleteSecret(existing.remoteVps.credentialSecretId);
        }
        nextRemoteVps = null;
      } else if (input.remoteVps !== undefined) {
        let credentialSecretId = existing.remoteVps?.credentialSecretId ?? '';
        if (input.remoteVps.credentialToken) {
          credentialSecretId = this.vault.putSecret(
            input.remoteVps.credentialToken,
            credentialSecretId || undefined,
          );
        } else if (!credentialSecretId) {
          throw new Error('Remote VPS configuration requires a credential token.');
        }
        nextRemoteVps = RemoteVpsConfigSchema.parse({
          endpointUrl: input.remoteVps.endpointUrl,
          pinnedCertSha256: input.remoteVps.pinnedCertSha256,
          credentialSecretId,
        });
      }

      const nextGeo = proxyChanged
        ? {
            ...existing.geo,
            localeMode: nextLocaleMode,
            resolvedExitIp: null,
            resolvedCountryCode: null,
            resolvedCity: null,
            resolvedAsn: null,
            resolvedTimezone: null,
            lastVerifiedAt: null,
          }
        : {
            ...existing.geo,
            localeMode: nextLocaleMode,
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

      draft.profiles[idx] = candidate;
      return candidate;
    });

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

    this.cleanupProfileRuntimeArtifacts(profileId);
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
          resolvedLocale: 'en_US.UTF-8',
          resolvedBrowserLang: 'en-US',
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

    const live = this.runtimeManager.getStatus(profileId);
    if (live && live.status === 'running') {
      await this.runtimeManager.stop(profileId);
    }
    if (mode === 'full') {
      await this.isolatedWindowManager?.clearProfilePartition(profileId).catch(() => undefined);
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
      this.cleanupProfileRuntimeArtifacts(profileId);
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
        outboundConfig: extractAndStripNodeSecrets(n.outboundConfig).sanitizedOutbound,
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
    });

    if (parsed.nodes.length === 0) {
      if (sourceSecretId) {
        this.vault.deleteSecret(sourceSecretId);
      }
      const warningSuffix = parsed.warnings.length > 0 ? ` (${parsed.warnings.join('; ')})` : '';
      throw new Error(`No supported proxy nodes found in imported content.${warningSuffix}`);
    }

    const nowIso = new Date().toISOString();
    const sourceRecord: ProxySource = ProxySourceSchema.parse({
      id: sourceId,
      name: input.sourceName.trim(),
      kind: input.kind,
      nodeCount: parsed.nodes.length,
      secretRefId: sourceSecretId,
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
      const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(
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
          profile.geo.resolvedExitIp = null;
          profile.geo.resolvedCountryCode = null;
          profile.geo.resolvedCity = null;
          profile.geo.resolvedAsn = null;
          profile.geo.resolvedTimezone = null;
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

    const trimmedChainId = input.id?.trim() || null;
    let affectedProfileIds: string[] = [];
    if (trimmedChainId) {
      const initialState = this.store.getState();
      const existingChain = initialState.proxyChains.find((c) => c.id === trimmedChainId);
      const hopsChanged =
        existingChain !== undefined &&
        (existingChain.hopNodeIds.length !== input.hopNodeIds.length ||
          existingChain.hopNodeIds.some((hopId, idx) => hopId !== input.hopNodeIds[idx]));
      if (hopsChanged) {
        affectedProfileIds = initialState.profiles
          .filter((p) => p.proxy.mode === 'chain' && p.proxy.targetId === trimmedChainId)
          .map((p) => p.id);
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
    });

    for (const profileId of affectedProfileIds) {
      await this.isolatedWindowManager?.closeWindow(profileId).catch(() => undefined);
      this.lastEgressByProfile.delete(profileId);
    }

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
          profile.geo.resolvedExitIp = null;
          profile.geo.resolvedCountryCode = null;
          profile.geo.resolvedCity = null;
          profile.geo.resolvedAsn = null;
          profile.geo.resolvedTimezone = null;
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

    const results = new Map<string, { latencyMs: number | null; lastError: string | null }>();
    const concurrency = 6;
    for (let i = 0; i < targets.length; i += concurrency) {
      const batch = targets.slice(i, i + concurrency);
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
      this.lastEgressByProfile.set(profileId, failResult);
      this.store.mutate((draft) => {
        const target = draft.profiles.find((p) => p.id === profileId);
        if (target) {
          target.lastError = failResult.error;
          target.updatedAt = new Date().toISOString();
        }
      });
      return failResult;
    }

    await this.syncMihomoSidecar();

    const checkResult = await this.verifyExitFn({
      mixedPort: profile.proxy.dedicatedMixedPort,
      expectedCountryCode: profile.proxy.expectedCountryCode,
      localeMode: profile.geo.localeMode,
    });

    this.lastEgressByProfile.set(profileId, checkResult);

    const liveRuntime = this.runtimeManager.getStatus(profileId);
    this.store.mutate((draft) => {
      const target = draft.profiles.find((p) => p.id === profileId);
      if (!target) return;

      if (checkResult.ok && checkResult.timezone) {
        target.geo = {
          timezoneMode: 'auto-from-proxy',
          localeMode: target.geo.localeMode,
          resolvedExitIp: checkResult.exitIp,
          resolvedCountryCode: checkResult.countryCode,
          resolvedCity: checkResult.city,
          resolvedAsn: checkResult.asn,
          resolvedTimezone: checkResult.timezone,
          resolvedLocale: checkResult.alignedLocale ?? 'en_US.UTF-8',
          resolvedBrowserLang: checkResult.alignedBrowserLang ?? 'en-US',
          lastVerifiedAt: checkResult.checkedAt,
        };
        target.lastError = null;
      } else {
        target.lastError = checkResult.error ?? 'Proxy egress verification failed.';
      }

      if (liveRuntime) {
        target.status = liveRuntime.status;
      }
      target.updatedAt = new Date().toISOString();
    });

    return checkResult;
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
          if (instance.appliedEnv.LANG && /^en_[A-Z]{2}\.UTF-8$/.test(instance.appliedEnv.LANG)) {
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
          target.lastError = message;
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
    const hasValidTz = Boolean(
      profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone),
    );
    const hasValidEnglishLocale = /^en_[A-Z]{2}\.UTF-8$/.test(profile.geo.resolvedLocale);
    const runtimeTzMatches =
      !runtime ||
      (runtime.appliedEnv.TZ === profile.geo.resolvedTimezone &&
        runtime.appliedEnv.LANG === profile.geo.resolvedLocale);
    const tzLocalePassed = hasValidTz && hasValidEnglishLocale && runtimeTzMatches;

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
      const envToCheck =
        runtime?.appliedEnv ??
        buildIsolatedGuestEnv({
          tz: candidateTz,
          posixLocale: profile.geo.resolvedLocale,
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
          label: 'Proxy Timezone & en_US.UTF-8 Locale Lock',
          passed: tzLocalePassed,
          detail: tzLocalePassed
            ? `TZ locked to ${profile.geo.resolvedTimezone} · LANG=${profile.geo.resolvedLocale} · Browser=${profile.geo.resolvedBrowserLang} (zero host TZ/Locale leak).`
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
            resolvedLocale: 'en_US.UTF-8',
            resolvedBrowserLang: 'en-US',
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
    await this.mihomo.stop().catch(() => undefined);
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
    const alignedLocale = /^en_[A-Z]{2}\.UTF-8$/.test(profile.geo.resolvedLocale)
      ? profile.geo.resolvedLocale
      : 'en_US.UTF-8';

    return new JailedProjectBridge({
      authorizedMounts: validatedMounts,
      scratchToolDir: path.join(this.dataDir, 'scratch-tools', profile.id),
      allowExec: false,
      alignedTz,
      alignedLocale,
    });
  }

  private sanitizeImportedNodes(nodes: readonly ProxyNode[]): ProxyNode[] {
    return nodes.map((node) => {
      const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(node.outboundConfig);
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

  private cleanupProfileRuntimeArtifacts(profileId: string): void {
    if (typeof this.runtimeManager.removeProfileArtifacts === 'function') {
      this.runtimeManager.removeProfileArtifacts(profileId);
    }
    const runtimesRoot = path.resolve(this.dataDir, 'runtimes');
    const runtimeDir = path.resolve(runtimesRoot, profileId);
    if (runtimeDir.startsWith(`${runtimesRoot}${path.sep}`)) {
      fs.rmSync(runtimeDir, { recursive: true, force: true });
    }
  }

  private async handleMihomoUnexpectedExit(): Promise<void> {
    this.lastEgressByProfile.clear();
    await this.isolatedWindowManager?.closeAll().catch(() => undefined);
  }

  private migratePlaintextNodeSecretsIfNeeded(): void {
    const current = this.store.getState();
    const hasPlaintextSecrets = current.proxyNodes.some(
      (n) => Object.keys(extractAndStripNodeSecrets(n.outboundConfig).secretPayload).length > 0,
    );
    if (!hasPlaintextSecrets) {
      return;
    }

    this.store.mutate((draft) => {
      draft.proxyNodes = draft.proxyNodes.map((node) => {
        const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(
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

  private rehydrateProxyNode(node: ProxyNode): ProxyNode {
    if (!node.secretRefId) {
      return node;
    }
    const rawSecret = this.vault.getSecret(node.secretRefId);
    if (!rawSecret) {
      return node;
    }
    try {
      const parsed = JSON.parse(rawSecret) as unknown;
      if (isPlainRecord(parsed)) {
        const mergedOutbound = deepMergeOutboundRecords(node.outboundConfig, parsed);
        return {
          ...node,
          outboundConfig: mergedOutbound,
        };
      }
    } catch {
      // Ignore malformed secret payload
    }
    return node;
  }

  private async syncMihomoSidecar(): Promise<void> {
    const state = this.store.getState();
    const rehydratedNodes = state.proxyNodes.map((node) => this.rehydrateProxyNode(node));
    await this.mihomo.applyConfig({
      nodes: rehydratedNodes,
      chains: state.proxyChains,
      profileBindings: state.profiles.map((p) => ({
        profileId: p.id,
        binding: p.proxy,
      })),
    });
  }

  private async syncMihomoSidecarSafe(): Promise<void> {
    try {
      await this.syncMihomoSidecar();
    } catch {
      // Non-fatal during CRUD config edits; preflight & verifyProfileEgress enforce hard errors.
    }
  }
}
