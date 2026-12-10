import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod/v3';
import {
  IncrementalStreamTranslator,
  createProfileProxyFetch,
  loadTranslatorCoreModule,
  redactHomeDirForDisplay,
  type CustomChannel,
  type IncrementalStreamSnapshot,
  type LoadedTranslatorCoreModule,
  type ResolveTranslatorCoreOptions,
  type TranslatorCore,
  type TranslatorCoreConfig,
  type UsageStore,
} from '@claudedeck/proxy-core';
import {
  ProfileTranslationStreamSnapshotSchema,
  TranslateTextInputSchema,
  TranslateTextResultSchema,
  TranslatedStreamBlockSchema,
  TranslationSettingsSchema,
  TranslationStateSnapshotSchema,
  TranslationSurfaceSchema,
  TranslationUsageSnapshotSchema,
  UpdateTranslationSettingsInputSchema,
  type CustomTranslationChannel,
  type ProfileTranslationStreamSnapshot,
  type TranslateTextInput,
  type TranslateTextResult,
  type TranslatedStreamBlock,
  type TranslationSettings,
  type TranslationStateSnapshot,
  type TranslationSurface,
  type TranslationUsageSnapshot,
  type UpdateTranslationSettingsInput,
} from '@claudedeck/shared';
import type { SecretVault } from './secret-vault.js';
import type { DeckStateStore } from './state-store.js';

export const TRANSLATION_SECRET_IDS = {
  DEEPSEEK: 'translation.deepseekApiKey',
  DEEPL: 'translation.deeplApiKey',
  AZURE: 'translation.azureApiKey',
  OLLAMA: 'translation.ollamaApiKey',
  channelApiKey(channelId: string): string {
    return `translation.channel.${channelId}.apiKey`;
  },
} as const;

export const MAX_PERSISTED_BLOCKS_PER_PROFILE = 300;
export const MAX_STREAM_BLOCKS_PER_PROFILE = 332;
const MAX_ACTIVE_STREAM_TRANSLATORS_PER_PROFILE = 32;
const DEFAULT_HISTORY_PERSIST_DEBOUNCE_MS = 250;
const MAX_RECENT_GUEST_STREAM_HASHES_PER_PROFILE = 512;
const DEFAULT_GUEST_STREAM_DEDUP_TTL_MS = 30 * 60 * 1000;
const DEFAULT_OLLAMA_PORT = 11434;
const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);
const SAFE_CHANNEL_ID_REGEX = /^[A-Za-z0-9._:-]{1,64}$/;
const STRICT_PROFILE_UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const PushIncrementalStreamInputSchema = z.object({
  profileId: z.string().uuid(),
  surface: TranslationSurfaceSchema,
  streamKey: z.string().min(1).max(128),
  fullText: z.string().max(131072),
  isStreaming: z.boolean(),
});

const IngestGuestDesktopStreamEventInputSchema = z.object({
  profileId: z.string().uuid(),
  turnId: z.string().trim().min(1).max(128),
  text: z.string().max(131072),
  isFinal: z.boolean(),
});

const ExportProfileHistoryInputSchema = z.object({
  profileId: z.string().uuid(),
  query: z.string().max(4096).optional(),
  format: z.enum(['markdown', 'json']).default('markdown'),
});

export interface PushIncrementalStreamParams {
  profileId: string;
  surface: TranslationSurface;
  streamKey: string;
  fullText: string;
  isStreaming: boolean;
}

export interface IngestGuestDesktopStreamEventParams {
  profileId: string;
  turnId: string;
  text: string;
  isFinal: boolean;
}

export type TranslationHistoryExportFormat = 'markdown' | 'json';

export interface ExportProfileHistoryInput {
  profileId: string;
  query?: string;
  format?: TranslationHistoryExportFormat;
}

export interface ExportProfileHistoryResult {
  matchedCount: number;
  format: TranslationHistoryExportFormat;
  content: string;
  exportedAt: string;
}

export interface TranslationServiceOptions {
  dataDir: string;
  store: DeckStateStore;
  vault: SecretVault;
  resolveProfileMixedPort: (profileId: string) => number | null | Promise<number | null>;
  onStateChanged?: (reason: string) => void;
  homeDir?: string;
  allowHostAutoDiscovery?: boolean;
  allowPrivateTestUpstream?: boolean;
  streamDebounceMs?: number;
  historyPersistDebounceMs?: number;
  guestStreamDedupTtlMs?: number;
  loadCoreModuleFn?: (options?: ResolveTranslatorCoreOptions) => Promise<LoadedTranslatorCoreModule>;
}

interface PersistedUsageEnvelope {
  version: 1;
  entries: Record<string, unknown>;
}

interface PersistedProfileHistoryEnvelope {
  version: 1;
  profileId: string;
  updatedAt: string;
  blocks: TranslatedStreamBlock[];
}

function assertValidProfileId(rawProfileId: unknown): string {
  if (
    typeof rawProfileId !== 'string' ||
    rawProfileId.length !== 36 ||
    !STRICT_PROFILE_UUID_REGEX.test(rawProfileId)
  ) {
    throw new Error(
      `Invalid profileId "${String(rawProfileId)}": expected strict RFC-4122/UUID hex identifier.`,
    );
  }
  return rawProfileId;
}

function normalizeProfileKey(validProfileId: string): string {
  return validProfileId.toLowerCase();
}

function normalizeTextForGuestStreamHash(rawText: string): string {
  return rawText.replace(/\r\n?/g, '\n').trim();
}

function sha256TextHex(normalizedText: string): string {
  return crypto.createHash('sha256').update(normalizedText, 'utf8').digest('hex');
}

function computeMarkdownFence(content: string): string {
  let maxRun = 2;
  const matches = content.match(/`+/g);
  if (matches) {
    for (const run of matches) {
      if (run.length > maxRun) {
        maxRun = run.length;
      }
    }
  }
  return '`'.repeat(Math.max(3, maxRun + 1));
}

function getNoFollowFlag(): number {
  return process.platform !== 'win32' ? (fs.constants.O_NOFOLLOW ?? 0) : 0;
}

function getLocalDateKey(now = new Date()): string {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
}

function getLocalMonthKey(now = new Date()): string {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
}

function sanitizeChannelId(rawId: string): string {
  const trimmed = rawId.trim();
  if (!trimmed || FORBIDDEN_PROTO_KEYS.has(trimmed) || !SAFE_CHANNEL_ID_REGEX.test(trimmed)) {
    throw new Error(`Invalid custom translation channel ID "${rawId}".`);
  }
  return trimmed;
}

function extractAllowedLoopbackPorts(ollamaApiHost: string): number[] {
  const ports = new Set<number>([DEFAULT_OLLAMA_PORT]);
  const trimmed = ollamaApiHost.trim();
  if (trimmed) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'http:') {
        const host = parsed.hostname.toLowerCase();
        if (host === '127.0.0.1' || host === 'localhost') {
          const port = parsed.port ? Number(parsed.port) : 80;
          if (Number.isInteger(port) && port >= 1 && port <= 65535) {
            ports.add(port);
          }
        }
      }
    } catch {
      // Ignore malformed Ollama host URL; createProfileProxyFetch enforces strict URL validation
    }
  }
  return Array.from(ports).sort((a, b) => a - b);
}

function sanitizeTranslationError(err: unknown, homeDir: string): string {
  const raw = err instanceof Error ? err.message : String(err);
  const withoutTokens = raw
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}/gi, '$1[REDACTED]')
    .replace(/([?&](?:key|api_key|apikey|token|secret)=)[^&\s]+/gi, '$1[REDACTED]');
  return redactHomeDirForDisplay(withoutTokens, homeDir);
}

/**
 * Atomic, `0o600`, `lstat`-hardened persistent usage counter store (`<dataDir>/translation-usage.json`).
 */
export class PersistentTranslationUsageStore implements UsageStore {
  private readonly dataDir: string;
  private readonly usageFilePath: string;
  private entries: Record<string, unknown> = Object.create(null) as Record<string, unknown>;

  constructor(dataDir: string) {
    this.dataDir = path.resolve(dataDir);
    this.usageFilePath = path.join(this.dataDir, 'translation-usage.json');
    this.assertSafeDataDirectory();
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    this.assertSafeDataDirectory();
    this.loadFromDisk();
  }

  public get(key: string): unknown {
    if (!key || FORBIDDEN_PROTO_KEYS.has(key)) {
      return undefined;
    }
    if (!Object.prototype.hasOwnProperty.call(this.entries, key)) {
      return undefined;
    }
    return structuredClone(this.entries[key]);
  }

  public set(key: string, value: unknown): void {
    if (!key || FORBIDDEN_PROTO_KEYS.has(key)) {
      return;
    }
    const nextEntries = Object.assign(
      Object.create(null) as Record<string, unknown>,
      this.entries,
    );
    nextEntries[key] = structuredClone(value);
    this.persistAtomically(nextEntries);
    this.entries = nextEntries;
  }

  public getSnapshot(now = new Date()): TranslationUsageSnapshot {
    const today = getLocalDateKey(now);
    const month = getLocalMonthKey(now);
    const rawDaily = this.entries.dailyUsage;
    const rawAzure = this.entries.azureUsage;

    let dailyChars = 0;
    let dailyTokens = 0;
    if (rawDaily && typeof rawDaily === 'object' && !Array.isArray(rawDaily)) {
      const rec = rawDaily as Record<string, unknown>;
      if (rec.date === today) {
        if (typeof rec.characters === 'number' && Number.isFinite(rec.characters)) {
          dailyChars = Math.max(0, Math.trunc(rec.characters));
        }
        if (typeof rec.tokens === 'number' && Number.isFinite(rec.tokens)) {
          dailyTokens = Math.max(0, Math.trunc(rec.tokens));
        }
      }
    }

    let azureChars = 0;
    if (rawAzure && typeof rawAzure === 'object' && !Array.isArray(rawAzure)) {
      const rec = rawAzure as Record<string, unknown>;
      if (rec.month === month) {
        if (typeof rec.characters === 'number' && Number.isFinite(rec.characters)) {
          azureChars = Math.max(0, Math.trunc(rec.characters));
        }
      }
    }

    return TranslationUsageSnapshotSchema.parse({
      dailyAi: {
        date: today,
        characters: dailyChars,
        tokens: dailyTokens,
      },
      monthlyAzure: {
        month,
        characters: azureChars,
      },
    });
  }

  private assertSafeDataDirectory(): void {
    try {
      const st = fs.lstatSync(this.dataDir);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(
          `Refusing unsafe or symlink translation dataDir at "${this.dataDir}" (O_NOFOLLOW security policy).`,
        );
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return;
      }
      throw err;
    }
  }

  private assertRegularFileOrMissing(targetPath: string): boolean {
    try {
      const st = fs.lstatSync(targetPath);
      if (st.isSymbolicLink()) {
        throw new Error(
          `Refusing symbolic link for translation-usage.json at "${targetPath}" (O_NOFOLLOW security policy).`,
        );
      }
      if (!st.isFile()) {
        throw new Error(
          `Invalid translation-usage.json at "${targetPath}": expected regular file.`,
        );
      }
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  private loadFromDisk(): void {
    if (!this.assertRegularFileOrMissing(this.usageFilePath)) {
      this.entries = Object.create(null) as Record<string, unknown>;
      return;
    }

    let fd: number;
    try {
      fd = fs.openSync(this.usageFilePath, fs.constants.O_RDONLY | getNoFollowFlag());
    } catch (err) {
      const errno = err as NodeJS.ErrnoException;
      if (errno?.code === 'ENOENT') {
        this.entries = Object.create(null) as Record<string, unknown>;
        return;
      }
      if (errno?.code === 'ELOOP') {
        throw new Error(
          `Refusing symbolic link for translation-usage.json at "${this.usageFilePath}" (O_NOFOLLOW security policy).`,
        );
      }
      throw err;
    }

    let raw = '';
    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new Error(
          `Invalid translation-usage.json at "${this.usageFilePath}": expected regular file.`,
        );
      }
      raw = fs.readFileSync(fd, 'utf8');
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }

    try {
      const parsed = JSON.parse(raw) as Partial<PersistedUsageEnvelope>;
      const clean = Object.create(null) as Record<string, unknown>;
      if (
        parsed &&
        typeof parsed === 'object' &&
        !Array.isArray(parsed) &&
        parsed.entries &&
        typeof parsed.entries === 'object' &&
        !Array.isArray(parsed.entries)
      ) {
        for (const [k, v] of Object.entries(parsed.entries)) {
          if (FORBIDDEN_PROTO_KEYS.has(k)) {
            continue;
          }
          clean[k] = v;
        }
      }
      this.entries = clean;
    } catch {
      // Usage counters are non-secret telemetry; reset corrupted counters cleanly while keeping strict symlink rejection
      this.entries = Object.create(null) as Record<string, unknown>;
    }
  }

  private persistAtomically(entriesToPersist: Record<string, unknown>): void {
    this.assertSafeDataDirectory();
    this.assertRegularFileOrMissing(this.usageFilePath);

    const envelope: PersistedUsageEnvelope = {
      version: 1,
      entries: entriesToPersist,
    };
    const serialized = `${JSON.stringify(envelope, null, 2)}\n`;
    const tmpPath = `${this.usageFilePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    let fd: number | null = null;
    try {
      fd = fs.openSync(
        tmpPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | getNoFollowFlag(),
        0o600,
      );
      fs.writeFileSync(fd, serialized, 'utf8');
      try {
        fs.fchmodSync(fd, 0o600);
      } catch {
        // Ignore on filesystems without fchmodSync
      }
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      fs.chmodSync(tmpPath, 0o600);
      this.assertRegularFileOrMissing(this.usageFilePath);
      fs.renameSync(tmpPath, this.usageFilePath);
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close error
        }
      }
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore rm error
      }
      throw err;
    }
  }
}

interface ProfileStreamBuffer {
  blocks: TranslatedStreamBlock[];
  updatedAt: string;
}

interface TrackedStreamTranslator {
  key: string;
  profileId: string;
  surface: TranslationSurface;
  streamKey: string;
  isStreaming: boolean;
  translator: IncrementalStreamTranslator;
}

export class TranslationService {
  private readonly dataDir: string;
  private readonly translationsDir: string;
  private readonly store: DeckStateStore;
  private readonly vault: SecretVault;
  private readonly usageStore: PersistentTranslationUsageStore;
  private readonly resolveProfileMixedPort: (
    profileId: string,
  ) => number | null | Promise<number | null>;
  private readonly onStateChanged?: (reason: string) => void;
  private readonly homeDir: string;
  private readonly allowHostAutoDiscovery: boolean;
  private readonly allowPrivateTestUpstream: boolean;
  private readonly streamDebounceMs?: number;
  private readonly historyPersistDebounceMs: number;
  private readonly guestStreamDedupTtlMs: number;
  private readonly loadCoreModuleFn: (
    options?: ResolveTranslatorCoreOptions,
  ) => Promise<LoadedTranslatorCoreModule>;

  private loadedCore: LoadedTranslatorCoreModule | null = null;
  private loadingCorePromise: Promise<LoadedTranslatorCoreModule> | null = null;
  private loadedExternalCoreSetting: string | null | undefined = undefined;

  private readonly coresByProfile = new Map<string, TranslatorCore>();
  private readonly streamBlocksByProfile = new Map<string, ProfileStreamBuffer>();
  private readonly streamTranslatorsByProfile = new Map<
    string,
    Map<string, TrackedStreamTranslator>
  >();
  private readonly dirtyHistoryProfiles = new Set<string>();
  private readonly historyPersistTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly recentGuestStreamHashesByProfile = new Map<string, Map<string, number>>();

  constructor(options: TranslationServiceOptions) {
    this.dataDir = path.resolve(options.dataDir);
    this.translationsDir = path.join(this.dataDir, 'translations');
    this.store = options.store;
    this.vault = options.vault;
    this.usageStore = new PersistentTranslationUsageStore(this.dataDir);
    this.resolveProfileMixedPort = options.resolveProfileMixedPort;
    this.onStateChanged = options.onStateChanged;
    this.homeDir = options.homeDir ? path.resolve(options.homeDir) : os.homedir();
    this.allowHostAutoDiscovery = options.allowHostAutoDiscovery ?? true;
    this.allowPrivateTestUpstream = options.allowPrivateTestUpstream === true;
    this.streamDebounceMs = options.streamDebounceMs;
    this.historyPersistDebounceMs = Math.max(
      0,
      options.historyPersistDebounceMs ?? DEFAULT_HISTORY_PERSIST_DEBOUNCE_MS,
    );
    this.guestStreamDedupTtlMs = Math.max(
      1_000,
      options.guestStreamDedupTtlMs ?? DEFAULT_GUEST_STREAM_DEDUP_TTL_MS,
    );
    this.loadCoreModuleFn = options.loadCoreModuleFn ?? loadTranslatorCoreModule;
  }

  public getSettings(): TranslationSettings {
    const rawSettings = TranslationSettingsSchema.parse(
      this.store.getState().translationSettings ?? {},
    );
    const hydratedChannels: CustomTranslationChannel[] = rawSettings.customChannels.map((ch) => ({
      ...ch,
      hasApiKey: this.vault.hasSecret(TRANSLATION_SECRET_IDS.channelApiKey(ch.id)),
    }));
    return {
      ...rawSettings,
      customChannels: hydratedChannels,
    };
  }

  public async getState(): Promise<TranslationStateSnapshot> {
    const settings = this.getSettings();
    const loaded = await this.ensureCoreLoaded(settings.externalCorePath);
    const usage = this.usageStore.getSnapshot();

    return TranslationStateSnapshotSchema.parse({
      settings,
      secretPresence: {
        hasDeepseekApiKey: this.vault.hasSecret(TRANSLATION_SECRET_IDS.DEEPSEEK),
        hasDeeplApiKey: this.vault.hasSecret(TRANSLATION_SECRET_IDS.DEEPL),
        hasAzureApiKey: this.vault.hasSecret(TRANSLATION_SECRET_IDS.AZURE),
        hasOllamaApiKey: this.vault.hasSecret(TRANSLATION_SECRET_IDS.OLLAMA),
      },
      coreInfo: {
        source: loaded.source,
        displayPath: redactHomeDirForDisplay(loaded.resolvedPath, this.homeDir),
        loadedAt: loaded.loadedAt,
      },
      usage,
    });
  }

  public async updateSettings(
    rawInput: UpdateTranslationSettingsInput,
  ): Promise<TranslationStateSnapshot> {
    const input = UpdateTranslationSettingsInputSchema.parse(rawInput);
    const prevSettings = this.getSettings();

    const nextChannelsRaw =
      input.customChannels !== undefined ? input.customChannels : prevSettings.customChannels;
    const seenChannelIds = new Set<string>();
    const sanitizedChannels: CustomTranslationChannel[] = nextChannelsRaw.map((ch) => {
      const cleanId = sanitizeChannelId(ch.id);
      if (seenChannelIds.has(cleanId)) {
        throw new Error(`Duplicate custom translation channel ID "${cleanId}".`);
      }
      seenChannelIds.add(cleanId);
      return {
        ...ch,
        id: cleanId,
      };
    });

    // Pre-validate customChannelApiKeys IDs before mutating SecretVault
    const pendingChannelKeyUpdates: Array<[string, string | null]> = [];
    if (input.customChannelApiKeys !== undefined) {
      for (const [rawChannelId, rawKeyValue] of Object.entries(input.customChannelApiKeys)) {
        if (FORBIDDEN_PROTO_KEYS.has(rawChannelId)) {
          continue;
        }
        const cleanChannelId = sanitizeChannelId(rawChannelId);
        pendingChannelKeyUpdates.push([cleanChannelId, rawKeyValue]);
      }
    }

    const candidateSettings = TranslationSettingsSchema.parse({
      enabled: input.enabled ?? prevSettings.enabled,
      inputEnabled: input.inputEnabled ?? prevSettings.inputEnabled,
      outputEnabled: input.outputEnabled ?? prevSettings.outputEnabled,
      engine: input.engine ?? prevSettings.engine,
      autoSendAfterTranslate: input.autoSendAfterTranslate ?? prevSettings.autoSendAfterTranslate,
      isolatedSidePanelOpen: input.isolatedSidePanelOpen ?? prevSettings.isolatedSidePanelOpen,
      allowLocalOllama: input.allowLocalOllama ?? prevSettings.allowLocalOllama,
      deepseekApiHost: input.deepseekApiHost ?? prevSettings.deepseekApiHost,
      deepseekModel: input.deepseekModel ?? prevSettings.deepseekModel,
      deepseekCustomPrompt: input.deepseekCustomPrompt ?? prevSettings.deepseekCustomPrompt,
      ollamaApiHost: input.ollamaApiHost ?? prevSettings.ollamaApiHost,
      ollamaModel: input.ollamaModel ?? prevSettings.ollamaModel,
      deeplApiHost: input.deeplApiHost ?? prevSettings.deeplApiHost,
      azureRegion: input.azureRegion ?? prevSettings.azureRegion,
      azureMonthlyCharLimit: input.azureMonthlyCharLimit ?? prevSettings.azureMonthlyCharLimit,
      dailyUsageEnabled: input.dailyUsageEnabled ?? prevSettings.dailyUsageEnabled,
      dailyCharLimit: input.dailyCharLimit ?? prevSettings.dailyCharLimit,
      dailyTokenLimit: input.dailyTokenLimit ?? prevSettings.dailyTokenLimit,
      glossaryText: input.glossaryText ?? prevSettings.glossaryText,
      customChannels: sanitizedChannels,
      externalCorePath:
        input.externalCorePath !== undefined
          ? input.externalCorePath && input.externalCorePath.trim().length > 0
            ? input.externalCorePath.trim()
            : null
          : prevSettings.externalCorePath,
    });

    let anySecretMutated = false;
    anySecretMutated =
      this.applySecretFieldUpdate(TRANSLATION_SECRET_IDS.DEEPSEEK, input.deepseekApiKey) ||
      anySecretMutated;
    anySecretMutated =
      this.applySecretFieldUpdate(TRANSLATION_SECRET_IDS.DEEPL, input.deeplApiKey) ||
      anySecretMutated;
    anySecretMutated =
      this.applySecretFieldUpdate(TRANSLATION_SECRET_IDS.AZURE, input.azureApiKey) ||
      anySecretMutated;
    anySecretMutated =
      this.applySecretFieldUpdate(TRANSLATION_SECRET_IDS.OLLAMA, input.ollamaApiKey) ||
      anySecretMutated;

    const explicitlyUpdatedChannelIds = new Set<string>();
    for (const [channelId, rawKeyValue] of pendingChannelKeyUpdates) {
      explicitlyUpdatedChannelIds.add(channelId);
      anySecretMutated =
        this.applySecretFieldUpdate(
          TRANSLATION_SECRET_IDS.channelApiKey(channelId),
          rawKeyValue,
        ) || anySecretMutated;
    }

    if (input.customChannels !== undefined) {
      for (const prevCh of prevSettings.customChannels) {
        if (!seenChannelIds.has(prevCh.id) && !explicitlyUpdatedChannelIds.has(prevCh.id)) {
          if (this.vault.deleteSecret(TRANSLATION_SECRET_IDS.channelApiKey(prevCh.id))) {
            anySecretMutated = true;
          }
        }
      }
    }

    const finalSettings: TranslationSettings = TranslationSettingsSchema.parse({
      ...candidateSettings,
      customChannels: candidateSettings.customChannels.map((ch) => ({
        ...ch,
        hasApiKey: this.vault.hasSecret(TRANSLATION_SECRET_IDS.channelApiKey(ch.id)),
      })),
    });

    this.store.mutate((draft) => {
      draft.translationSettings = finalSettings;
    });

    const externalCoreChanged = finalSettings.externalCorePath !== prevSettings.externalCorePath;
    if (externalCoreChanged) {
      this.loadedCore = null;
      this.loadingCorePromise = null;
      this.loadedExternalCoreSetting = undefined;
    }

    const coreConfigChanged =
      externalCoreChanged ||
      anySecretMutated ||
      finalSettings.engine !== prevSettings.engine ||
      finalSettings.allowLocalOllama !== prevSettings.allowLocalOllama ||
      finalSettings.deepseekApiHost !== prevSettings.deepseekApiHost ||
      finalSettings.deepseekModel !== prevSettings.deepseekModel ||
      finalSettings.deepseekCustomPrompt !== prevSettings.deepseekCustomPrompt ||
      finalSettings.ollamaApiHost !== prevSettings.ollamaApiHost ||
      finalSettings.ollamaModel !== prevSettings.ollamaModel ||
      finalSettings.deeplApiHost !== prevSettings.deeplApiHost ||
      finalSettings.azureRegion !== prevSettings.azureRegion ||
      finalSettings.azureMonthlyCharLimit !== prevSettings.azureMonthlyCharLimit ||
      finalSettings.dailyUsageEnabled !== prevSettings.dailyUsageEnabled ||
      finalSettings.dailyCharLimit !== prevSettings.dailyCharLimit ||
      finalSettings.dailyTokenLimit !== prevSettings.dailyTokenLimit ||
      finalSettings.glossaryText !== prevSettings.glossaryText ||
      JSON.stringify(finalSettings.customChannels) !== JSON.stringify(prevSettings.customChannels);

    if (coreConfigChanged) {
      this.invalidateAllCachedProfileCores();
    }

    const nextSnapshot = await this.getState();
    this.notifyStateChanged('translation-settings-updated');
    return nextSnapshot;
  }

  public async translateText(rawInput: TranslateTextInput): Promise<TranslateTextResult> {
    assertValidProfileId(rawInput?.profileId);
    const input = TranslateTextInputSchema.parse(rawInput);
    const recordInStream = input.recordInStream !== false;
    const settings = this.getSettings();
    const effectiveEngine = input.engine ?? settings.engine;

    if (recordInStream) {
      this.ensureProfileStreamBuffer(input.profileId);
    }

    const directionEnabled =
      settings.enabled &&
      (input.direction === 'input' ? settings.inputEnabled : settings.outputEnabled);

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

    if (
      recordInStream &&
      input.surface === 'vnc' &&
      input.direction === 'output' &&
      this.isRecentGuestDesktopStreamText(input.profileId, input.text)
    ) {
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

    const core = await this.getOrCreateProfileCore(input.profileId);
    const blockId = `tx:${crypto.randomUUID()}`;
    const nowIso = new Date().toISOString();

    try {
      const richRes = await core.translateRichText(input.text, {
        direction: input.direction,
        engine: effectiveEngine,
      });

      const resolvedWarnings = (richRes.warnings ?? []).map((w) => ({
        engine: w.engine,
        error: sanitizeTranslationError(w.error, this.homeDir),
      }));

      const result = TranslateTextResultSchema.parse({
        text: richRes.text,
        originalText: input.text,
        translated: richRes.translated,
        skipped: richRes.skipped,
        protectedCount: richRes.protectedCount,
        engine: richRes.engine || effectiveEngine,
        direction: input.direction,
        warnings: resolvedWarnings,
      });

      if (recordInStream) {
        this.upsertStreamBlock(
          input.profileId,
          TranslatedStreamBlockSchema.parse({
            id: blockId,
            profileId: input.profileId,
            surface: input.surface,
            direction: input.direction,
            originalText: input.text,
            translatedText: result.text,
            engine: result.engine,
            status: result.skipped ? 'skipped' : 'done',
            error: null,
            updatedAt: new Date().toISOString(),
          }),
        );
        this.notifyStateChanged(`translation-completed:${input.profileId}`);
      }

      return result;
    } catch (err) {
      const sanitizedMsg = sanitizeTranslationError(err, this.homeDir);
      if (recordInStream) {
        this.upsertStreamBlock(
          input.profileId,
          TranslatedStreamBlockSchema.parse({
            id: blockId,
            profileId: input.profileId,
            surface: input.surface,
            direction: input.direction,
            originalText: input.text,
            translatedText: '',
            engine: effectiveEngine,
            status: 'error',
            error: sanitizedMsg,
            updatedAt: nowIso,
          }),
        );
        this.notifyStateChanged(`translation-error:${input.profileId}`);
      }
      throw new Error(sanitizedMsg);
    }
  }

  public async pushIncrementalStream(
    rawParams: PushIncrementalStreamParams,
  ): Promise<ProfileTranslationStreamSnapshot> {
    assertValidProfileId(rawParams?.profileId);
    const params = PushIncrementalStreamInputSchema.parse(rawParams);
    this.ensureProfileStreamBuffer(params.profileId);
    const settings = this.getSettings();

    if (!settings.enabled || !settings.outputEnabled || params.fullText.trim().length === 0) {
      return this.getProfileStream(params.profileId);
    }

    return this.runIncrementalOutputTranslation({
      profileId: params.profileId,
      surface: params.surface,
      streamKey: params.streamKey,
      fullText: params.fullText,
      isStreaming: params.isStreaming,
      engine: settings.engine,
    });
  }

  public async pushStreamChunk(
    rawParams: PushIncrementalStreamParams,
  ): Promise<ProfileTranslationStreamSnapshot> {
    return this.pushIncrementalStream(rawParams);
  }

  public async ingestGuestDesktopStreamEvent(
    rawParams: IngestGuestDesktopStreamEventParams,
  ): Promise<ProfileTranslationStreamSnapshot | null> {
    assertValidProfileId(rawParams?.profileId);
    const params = IngestGuestDesktopStreamEventInputSchema.parse(rawParams);
    const settings = this.getSettings();

    if (!settings.enabled || !settings.outputEnabled) {
      return null;
    }

    this.ensureProfileStreamBuffer(params.profileId);
    this.recordGuestDesktopStreamHashes(params.profileId, params.text);

    const blockId = `stream:vnc:${params.turnId}`;
    if (params.text.trim().length === 0 && !this.findStreamBlock(params.profileId, blockId)) {
      return this.getProfileStream(params.profileId);
    }

    return this.runIncrementalOutputTranslation({
      profileId: params.profileId,
      surface: 'vnc',
      streamKey: params.turnId,
      fullText: params.text,
      isStreaming: !params.isFinal,
      engine: settings.engine,
    });
  }

  public isRecentGuestDesktopStreamText(rawProfileId: string, rawText: string): boolean {
    const profileId = assertValidProfileId(rawProfileId);
    const normalized = normalizeTextForGuestStreamHash(rawText);
    if (!normalized) {
      return false;
    }
    const profileKey = normalizeProfileKey(profileId);
    const map = this.recentGuestStreamHashesByProfile.get(profileKey);
    if (!map || map.size === 0) {
      return false;
    }
    const now = Date.now();
    this.pruneExpiredGuestStreamHashes(map, now);
    const hash = sha256TextHex(normalized);
    const recordedAt = map.get(hash);
    if (recordedAt === undefined) {
      return false;
    }
    if (now - recordedAt > this.guestStreamDedupTtlMs) {
      map.delete(hash);
      return false;
    }
    return true;
  }

  public exportProfileHistory(rawInput: ExportProfileHistoryInput): ExportProfileHistoryResult {
    assertValidProfileId(rawInput?.profileId);
    const input = ExportProfileHistoryInputSchema.parse(rawInput);
    const allBlocks = this.getMergedProfileHistoryBlocks(input.profileId);
    const trimmedQuery = (input.query ?? '').trim();
    const needle = trimmedQuery.toLowerCase();

    const matchedBlocks =
      needle.length === 0
        ? allBlocks
        : allBlocks.filter(
            (block) =>
              block.originalText.toLowerCase().includes(needle) ||
              block.translatedText.toLowerCase().includes(needle) ||
              block.surface.toLowerCase().includes(needle),
          );

    const exportedAt = new Date().toISOString();
    const format: TranslationHistoryExportFormat = input.format;

    if (format === 'json') {
      const payload = {
        profileId: input.profileId,
        exportedAt,
        query: trimmedQuery.length > 0 ? trimmedQuery : null,
        matchedCount: matchedBlocks.length,
        blocks: matchedBlocks,
      };
      return {
        matchedCount: matchedBlocks.length,
        format: 'json',
        content: `${JSON.stringify(payload, null, 2)}\n`,
        exportedAt,
      };
    }

    const lines: string[] = [
      '# Claude-VM 双语翻译记录',
      '',
      `- **Profile ID**: \`${input.profileId}\``,
      `- **Exported At**: \`${exportedAt}\``,
      ...(trimmedQuery.length > 0 ? [`- **Filter Query**: \`${trimmedQuery}\``] : []),
      `- **Matched Blocks**: ${matchedBlocks.length}`,
      '',
    ];

    if (matchedBlocks.length === 0) {
      lines.push('_No matching bilingual translation records found._', '');
    } else {
      matchedBlocks.forEach((block, index) => {
        const directionLabel = block.direction === 'input' ? 'input (输入)' : 'output (输出)';
        lines.push(
          `## #${index + 1} · \`${block.updatedAt}\` · [${directionLabel}] [${block.surface}] (${block.engine} · ${block.status})`,
          '',
          '### 原文 (Original)',
        );
        const origFence = computeMarkdownFence(block.originalText);
        lines.push(`${origFence}text`, block.originalText, origFence, '');

        lines.push('### 译文 (Translation)');
        const txFence = computeMarkdownFence(block.translatedText);
        lines.push(`${txFence}text`, block.translatedText, txFence, '');

        if (block.error) {
          lines.push(`> **Error**: ${block.error}`, '');
        }
      });
    }

    return {
      matchedCount: matchedBlocks.length,
      format: 'markdown',
      content: lines.join('\n'),
      exportedAt,
    };
  }

  public getProfileStream(rawProfileId: string): ProfileTranslationStreamSnapshot {
    const profileId = assertValidProfileId(rawProfileId);
    const buffer = this.ensureProfileStreamBuffer(profileId);
    return ProfileTranslationStreamSnapshotSchema.parse({
      profileId,
      blocks: buffer.blocks,
      updatedAt: buffer.updatedAt,
    });
  }

  public clearProfileStream(rawProfileId: string, clearCache = false): void {
    const profileId = assertValidProfileId(rawProfileId);
    const profileKey = normalizeProfileKey(profileId);
    this.cancelScheduledHistoryPersist(profileKey);
    this.disposeProfileStreamTranslators(profileKey);
    this.recentGuestStreamHashesByProfile.delete(profileKey);
    this.streamBlocksByProfile.set(profileKey, {
      blocks: [],
      updatedAt: new Date().toISOString(),
    });
    this.deletePersistedProfileHistoryFileSync(profileId);
    if (clearCache) {
      this.coresByProfile.get(profileKey)?.clearCache();
      this.coresByProfile.delete(profileKey);
    }
    this.notifyStateChanged(`translation-stream-cleared:${profileId}`);
  }

  public deleteProfileHistory(rawProfileId: string): void {
    const profileId = assertValidProfileId(rawProfileId);
    const profileKey = normalizeProfileKey(profileId);
    this.cancelScheduledHistoryPersist(profileKey);
    this.disposeProfileStreamTranslators(profileKey);
    this.recentGuestStreamHashesByProfile.delete(profileKey);
    this.streamBlocksByProfile.delete(profileKey);
    this.coresByProfile.get(profileKey)?.clearCache();
    this.coresByProfile.delete(profileKey);
    this.deletePersistedProfileHistoryFileSync(profileId);
  }

  public flushPersistedStreamsSync(): void {
    for (const timer of this.historyPersistTimers.values()) {
      clearTimeout(timer);
    }
    this.historyPersistTimers.clear();

    const dirtyKeys = Array.from(this.dirtyHistoryProfiles);
    this.dirtyHistoryProfiles.clear();
    for (const profileKey of dirtyKeys) {
      this.persistProfileHistorySync(profileKey);
    }
  }

  public dispose(): void {
    for (const profileKey of Array.from(this.streamTranslatorsByProfile.keys())) {
      this.disposeProfileStreamTranslators(profileKey);
    }
    this.streamTranslatorsByProfile.clear();
    this.flushPersistedStreamsSync();
    this.coresByProfile.clear();
    this.recentGuestStreamHashesByProfile.clear();
  }

  private applySecretFieldUpdate(secretId: string, value: string | null | undefined): boolean {
    if (value === undefined) {
      return false;
    }
    if (value === null || value.trim().length === 0) {
      return this.vault.deleteSecret(secretId);
    }
    this.vault.putSecret(value.trim(), secretId);
    return true;
  }

  private invalidateAllCachedProfileCores(): void {
    for (const profileKey of Array.from(this.streamTranslatorsByProfile.keys())) {
      this.disposeProfileStreamTranslators(profileKey);
    }
    this.streamTranslatorsByProfile.clear();
    for (const core of this.coresByProfile.values()) {
      core.clearCache();
    }
    this.coresByProfile.clear();
  }

  private disposeProfileStreamTranslators(profileId: string): void {
    const map = this.streamTranslatorsByProfile.get(profileId);
    if (!map) {
      return;
    }
    for (const entry of map.values()) {
      entry.translator.dispose();
    }
    map.clear();
    this.streamTranslatorsByProfile.delete(profileId);
  }

  private async ensureCoreLoaded(
    externalCorePath: string | null,
  ): Promise<LoadedTranslatorCoreModule> {
    const normalizedExt =
      externalCorePath && externalCorePath.trim().length > 0 ? externalCorePath.trim() : null;
    if (this.loadedCore && this.loadedExternalCoreSetting === normalizedExt) {
      return this.loadedCore;
    }
    if (this.loadingCorePromise && this.loadedExternalCoreSetting === normalizedExt) {
      return this.loadingCorePromise;
    }

    this.loadedExternalCoreSetting = normalizedExt;
    const loadPromise = this.loadCoreModuleFn({
      externalCorePath: normalizedExt ?? undefined,
      homeDir: this.homeDir,
      allowHostAutoDiscovery: this.allowHostAutoDiscovery,
    });
    this.loadingCorePromise = loadPromise;

    try {
      const loaded = await loadPromise;
      if (this.loadingCorePromise === loadPromise) {
        this.loadedCore = loaded;
        this.loadingCorePromise = null;
      }
      return loaded;
    } catch (err) {
      if (this.loadingCorePromise === loadPromise) {
        this.loadingCorePromise = null;
        this.loadedExternalCoreSetting = undefined;
      }
      throw err;
    }
  }

  private buildTranslatorCoreConfig(loaded: LoadedTranslatorCoreModule): TranslatorCoreConfig {
    const settings = this.getSettings();
    const glossary = settings.glossaryText.trim()
      ? loaded.exports.parseGlossary(settings.glossaryText).entries
      : [];

    const customChannels: CustomChannel[] = settings.customChannels.map((ch) => ({
      id: ch.id,
      name: ch.name,
      apiHost: ch.apiHost,
      apiKey: this.vault.getSecret(TRANSLATION_SECRET_IDS.channelApiKey(ch.id)) ?? '',
      model: ch.model,
    }));

    return {
      defaultEngine: settings.engine,
      deepseekApiKey: this.vault.getSecret(TRANSLATION_SECRET_IDS.DEEPSEEK) ?? '',
      deepseekApiHost: settings.deepseekApiHost,
      deepseekModel: settings.deepseekModel,
      deepseekCustomPrompt: settings.deepseekCustomPrompt,
      ollamaApiHost: settings.ollamaApiHost,
      ollamaApiKey: this.vault.getSecret(TRANSLATION_SECRET_IDS.OLLAMA) ?? '',
      ollamaModel: settings.ollamaModel,
      deeplApiKey: this.vault.getSecret(TRANSLATION_SECRET_IDS.DEEPL) ?? '',
      deeplApiHost: settings.deeplApiHost,
      azureApiKey: this.vault.getSecret(TRANSLATION_SECRET_IDS.AZURE) ?? '',
      azureRegion: settings.azureRegion,
      azureMonthlyCharLimit: settings.azureMonthlyCharLimit,
      customChannels,
      dailyUsageEnabled: settings.dailyUsageEnabled,
      dailyCharLimit: settings.dailyCharLimit,
      dailyTokenLimit: settings.dailyTokenLimit,
      glossary,
    };
  }

  private async getOrCreateProfileCore(rawProfileId: string): Promise<TranslatorCore> {
    const profileId = assertValidProfileId(rawProfileId);
    const profileKey = normalizeProfileKey(profileId);
    const settings = this.getSettings();
    const loaded = await this.ensureCoreLoaded(settings.externalCorePath);

    const existing = this.coresByProfile.get(profileKey);
    if (existing) {
      return existing;
    }

    const allowedLoopbackPorts = extractAllowedLoopbackPorts(settings.ollamaApiHost);
    const profileProxyFetch = createProfileProxyFetch({
      getMixedPort: () => this.resolveProfileMixedPort(profileId),
      allowLocalOllama: settings.allowLocalOllama,
      allowedLoopbackPorts,
      ollamaApiHost: () => this.getSettings().ollamaApiHost,
      allowPrivateTestUpstream: this.allowPrivateTestUpstream,
    });

    const core = loaded.createTranslatorCore({
      fetch: profileProxyFetch,
      requireProxyFetch: true,
      usageStore: this.usageStore,
      getConfig: () => this.buildTranslatorCoreConfig(loaded),
    });

    this.coresByProfile.set(profileKey, core);
    return core;
  }

  private async runIncrementalOutputTranslation(params: {
    profileId: string;
    surface: TranslationSurface;
    streamKey: string;
    fullText: string;
    isStreaming: boolean;
    engine: string;
  }): Promise<ProfileTranslationStreamSnapshot> {
    const core = await this.getOrCreateProfileCore(params.profileId);
    const blockId = `stream:${params.surface}:${params.streamKey}`;
    const tracked = this.getOrCreateTrackedStreamTranslator({
      profileId: params.profileId,
      surface: params.surface,
      streamKey: params.streamKey,
      core,
      defaultEngine: params.engine,
      blockId,
    });
    tracked.isStreaming = params.isStreaming;

    try {
      const snap = await tracked.translator.push(params.fullText, {
        final: !params.isStreaming,
        engine: params.engine,
      });
      this.applyIncrementalSnapshotToBlock({
        profileId: params.profileId,
        surface: params.surface,
        blockId,
        engine: params.engine,
        isStreaming: params.isStreaming,
        snapshot: snap,
      });
    } catch (err) {
      const sanitizedMsg = sanitizeTranslationError(err, this.homeDir);
      const existing = this.findStreamBlock(params.profileId, blockId);
      this.upsertStreamBlock(
        params.profileId,
        TranslatedStreamBlockSchema.parse({
          id: blockId,
          profileId: params.profileId,
          surface: params.surface,
          direction: 'output',
          originalText: params.fullText.replace(/\r\n/g, '\n'),
          translatedText: existing?.translatedText ?? '',
          engine: params.engine,
          status: 'error',
          error: sanitizedMsg,
          updatedAt: new Date().toISOString(),
        }),
      );
      this.notifyStateChanged(`translation-stream-error:${params.profileId}`);
    }

    return this.getProfileStream(params.profileId);
  }

  private getOrCreateTrackedStreamTranslator(params: {
    profileId: string;
    surface: TranslationSurface;
    streamKey: string;
    core: TranslatorCore;
    defaultEngine: string;
    blockId: string;
  }): TrackedStreamTranslator {
    const profileKey = normalizeProfileKey(assertValidProfileId(params.profileId));
    let profileMap = this.streamTranslatorsByProfile.get(profileKey);
    if (!profileMap) {
      profileMap = new Map<string, TrackedStreamTranslator>();
      this.streamTranslatorsByProfile.set(profileKey, profileMap);
    }

    const compositeKey = `${params.surface}\0${params.streamKey}`;
    const existing = profileMap.get(compositeKey);
    if (existing) {
      profileMap.delete(compositeKey);
      profileMap.set(compositeKey, existing);
      return existing;
    }

    while (profileMap.size >= MAX_ACTIVE_STREAM_TRANSLATORS_PER_PROFILE) {
      const oldestKey = profileMap.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      const oldest = profileMap.get(oldestKey);
      oldest?.translator.dispose();
      profileMap.delete(oldestKey);
    }

    let trackedRef: TrackedStreamTranslator | null = null;
    const translator = new IncrementalStreamTranslator({
      core: params.core,
      defaultEngine: params.defaultEngine,
      direction: 'output',
      debounceMs: this.streamDebounceMs,
      onUpdate: (snapshot) => {
        const currentEngine = this.getSettings().engine;
        const stillStreaming = trackedRef ? trackedRef.isStreaming : false;
        this.applyIncrementalSnapshotToBlock({
          profileId: params.profileId,
          surface: params.surface,
          blockId: params.blockId,
          engine: currentEngine,
          isStreaming: stillStreaming,
          snapshot,
        });
      },
      onError: (err) => {
        const sanitizedMsg = sanitizeTranslationError(err, this.homeDir);
        const current = this.findStreamBlock(params.profileId, params.blockId);
        this.upsertStreamBlock(
          params.profileId,
          TranslatedStreamBlockSchema.parse({
            id: params.blockId,
            profileId: params.profileId,
            surface: params.surface,
            direction: 'output',
            originalText: current?.originalText ?? '',
            translatedText: current?.translatedText ?? '',
            engine: this.getSettings().engine,
            status: 'error',
            error: sanitizedMsg,
            updatedAt: new Date().toISOString(),
          }),
        );
        this.notifyStateChanged(`translation-stream-error:${params.profileId}`);
      },
    });

    const tracked: TrackedStreamTranslator = {
      key: compositeKey,
      profileId: params.profileId,
      surface: params.surface,
      streamKey: params.streamKey,
      isStreaming: true,
      translator,
    };
    trackedRef = tracked;
    profileMap.set(compositeKey, tracked);
    return tracked;
  }

  private applyIncrementalSnapshotToBlock(params: {
    profileId: string;
    surface: TranslationSurface;
    blockId: string;
    engine: string;
    isStreaming: boolean;
    snapshot: IncrementalStreamSnapshot;
  }): void {
    const isStillTranslating =
      !params.snapshot.isComplete && (params.isStreaming || params.snapshot.pendingTailDebounce);
    const status: TranslatedStreamBlock['status'] = isStillTranslating ? 'translating' : 'done';

    const nextBlock = TranslatedStreamBlockSchema.parse({
      id: params.blockId,
      profileId: params.profileId,
      surface: params.surface,
      direction: 'output',
      originalText: params.snapshot.rawText,
      translatedText: params.snapshot.translatedText,
      engine: params.engine,
      status,
      error: null,
      updatedAt: new Date().toISOString(),
    });

    const prev = this.findStreamBlock(params.profileId, params.blockId);
    const changed =
      !prev ||
      prev.originalText !== nextBlock.originalText ||
      prev.translatedText !== nextBlock.translatedText ||
      prev.status !== nextBlock.status ||
      prev.error !== nextBlock.error ||
      prev.engine !== nextBlock.engine;

    this.upsertStreamBlock(params.profileId, nextBlock);
    if (changed) {
      this.notifyStateChanged(`translation-stream:${params.profileId}`);
    }
  }

  private findStreamBlock(rawProfileId: string, blockId: string): TranslatedStreamBlock | undefined {
    const buffer = this.ensureProfileStreamBuffer(rawProfileId);
    return buffer.blocks.find((b) => b.id === blockId);
  }

  private upsertStreamBlock(rawProfileId: string, block: TranslatedStreamBlock): void {
    const profileId = assertValidProfileId(rawProfileId);
    const profileKey = normalizeProfileKey(profileId);
    const existing = this.ensureProfileStreamBuffer(profileId);
    const blocks = [...existing.blocks];
    const idx = blocks.findIndex((b) => b.id === block.id);
    const prevBlock = idx >= 0 ? blocks[idx] : undefined;
    if (idx >= 0) {
      blocks[idx] = block;
    } else {
      blocks.push(block);
    }
    const capped =
      blocks.length > MAX_STREAM_BLOCKS_PER_PROFILE
        ? blocks.slice(blocks.length - MAX_STREAM_BLOCKS_PER_PROFILE)
        : blocks;
    this.streamBlocksByProfile.set(profileKey, {
      blocks: capped,
      updatedAt: block.updatedAt,
    });

    if (block.status !== 'translating' || (prevBlock && prevBlock.status !== 'translating')) {
      this.scheduleProfileHistoryPersist(profileKey);
    }
  }

  private recordGuestDesktopStreamHashes(rawProfileId: string, rawText: string): void {
    const profileId = assertValidProfileId(rawProfileId);
    const normalizedFull = normalizeTextForGuestStreamHash(rawText);
    if (!normalizedFull) {
      return;
    }
    const profileKey = normalizeProfileKey(profileId);
    let map = this.recentGuestStreamHashesByProfile.get(profileKey);
    if (!map) {
      map = new Map<string, number>();
      this.recentGuestStreamHashesByProfile.set(profileKey, map);
    }
    const now = Date.now();
    this.pruneExpiredGuestStreamHashes(map, now);

    const candidates = new Set<string>([normalizedFull]);
    for (const paragraph of normalizedFull.split(/\n{2,}/)) {
      const trimmedPara = paragraph.trim();
      if (trimmedPara.length > 0) {
        candidates.add(trimmedPara);
      }
    }
    const fencedRegex = /```[^\n]*\n([\s\S]*?)```/g;
    let match: RegExpExecArray | null;
    while ((match = fencedRegex.exec(normalizedFull)) !== null) {
      const innerCode = (match[1] ?? '').trim();
      if (innerCode.length > 0) {
        candidates.add(innerCode);
      }
    }

    for (const segment of candidates) {
      const hash = sha256TextHex(segment);
      map.delete(hash);
      map.set(hash, now);
    }

    while (map.size > MAX_RECENT_GUEST_STREAM_HASHES_PER_PROFILE) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) {
        break;
      }
      map.delete(oldest);
    }
  }

  private pruneExpiredGuestStreamHashes(map: Map<string, number>, nowMs: number): void {
    for (const [hash, ts] of map.entries()) {
      if (nowMs - ts > this.guestStreamDedupTtlMs) {
        map.delete(hash);
      }
    }
  }

  private resolveSafeProfileHistoryFilePath(rawProfileId: string): string {
    const validId = assertValidProfileId(rawProfileId);
    const fileName = `${normalizeProfileKey(validId)}.json`;
    const resolved = path.resolve(this.translationsDir, fileName);
    if (path.dirname(resolved) !== this.translationsDir || path.basename(resolved) !== fileName) {
      throw new Error('Refusing out-of-bounds translation history file path.');
    }
    return resolved;
  }

  private assertSafeTranslationsDir(requireExists = false): boolean {
    try {
      const dataStat = fs.lstatSync(this.dataDir);
      if (dataStat.isSymbolicLink() || !dataStat.isDirectory()) {
        throw new Error(
          `Refusing unsafe or symlink translation dataDir at "${this.dataDir}" (O_NOFOLLOW security policy).`,
        );
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
      if (requireExists) {
        return false;
      }
    }

    try {
      const dirStat = fs.lstatSync(this.translationsDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw new Error(
          `Refusing unsafe or symlink translations directory at "${this.translationsDir}" (O_NOFOLLOW security policy).`,
        );
      }
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  private ensureSafeTranslationsDir(): void {
    this.assertSafeTranslationsDir(false);
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.translationsDir, { recursive: true, mode: 0o700 });
    if (!this.assertSafeTranslationsDir(true)) {
      throw new Error(`Failed to create translations directory at "${this.translationsDir}".`);
    }
    if (process.platform !== 'win32') {
      fs.chmodSync(this.translationsDir, 0o700);
    }
  }

  private assertRegularHistoryFileOrMissing(targetPath: string): boolean {
    try {
      const st = fs.lstatSync(targetPath);
      if (st.isSymbolicLink()) {
        throw new Error(
          `Refusing symbolic link for profile translation history at "${targetPath}" (O_NOFOLLOW security policy).`,
        );
      }
      if (!st.isFile()) {
        throw new Error(
          `Invalid profile translation history at "${targetPath}": expected regular file.`,
        );
      }
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  private ensureProfileStreamBuffer(rawProfileId: string): ProfileStreamBuffer {
    const profileId = assertValidProfileId(rawProfileId);
    const profileKey = normalizeProfileKey(profileId);
    const existing = this.streamBlocksByProfile.get(profileKey);
    if (existing) {
      return existing;
    }
    const loaded = this.loadPersistedProfileHistorySync(profileId);
    this.streamBlocksByProfile.set(profileKey, loaded);
    return loaded;
  }

  private getMergedProfileHistoryBlocks(rawProfileId: string): TranslatedStreamBlock[] {
    const profileId = assertValidProfileId(rawProfileId);
    const inMemory = this.ensureProfileStreamBuffer(profileId).blocks;
    const persisted = this.loadPersistedProfileHistorySync(profileId).blocks;
    if (persisted.length === 0) {
      return [...inMemory];
    }
    const mergedById = new Map<string, TranslatedStreamBlock>();
    for (const block of persisted) {
      mergedById.set(block.id, block);
    }
    for (const block of inMemory) {
      mergedById.set(block.id, block);
    }
    return Array.from(mergedById.values());
  }

  private loadPersistedProfileHistorySync(rawProfileId: string): ProfileStreamBuffer {
    const profileId = assertValidProfileId(rawProfileId);
    const historyFilePath = this.resolveSafeProfileHistoryFilePath(profileId);
    const fallbackNow = new Date().toISOString();

    if (!this.assertSafeTranslationsDir(false)) {
      return { blocks: [], updatedAt: fallbackNow };
    }
    if (!this.assertRegularHistoryFileOrMissing(historyFilePath)) {
      return { blocks: [], updatedAt: fallbackNow };
    }

    let fd: number;
    try {
      fd = fs.openSync(historyFilePath, fs.constants.O_RDONLY | getNoFollowFlag());
    } catch (err) {
      const errno = err as NodeJS.ErrnoException;
      if (errno?.code === 'ENOENT') {
        return { blocks: [], updatedAt: fallbackNow };
      }
      if (errno?.code === 'ELOOP') {
        throw new Error(
          `Refusing symbolic link for profile translation history at "${historyFilePath}" (O_NOFOLLOW security policy).`,
        );
      }
      throw err;
    }

    let raw = '';
    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new Error(
          `Invalid profile translation history at "${historyFilePath}": expected regular file.`,
        );
      }
      raw = fs.readFileSync(fd, 'utf8');
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }

    try {
      const parsed = JSON.parse(raw) as
        | Partial<PersistedProfileHistoryEnvelope>
        | TranslatedStreamBlock[];
      const rawBlocks = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === 'object' && Array.isArray(parsed.blocks)
          ? parsed.blocks
          : [];
      const validBlocks: TranslatedStreamBlock[] = [];
      for (const item of rawBlocks) {
        const res = TranslatedStreamBlockSchema.safeParse(item);
        if (res.success && res.data.status !== 'translating') {
          validBlocks.push(res.data);
        }
      }
      const capped =
        validBlocks.length > MAX_PERSISTED_BLOCKS_PER_PROFILE
          ? validBlocks.slice(validBlocks.length - MAX_PERSISTED_BLOCKS_PER_PROFILE)
          : validBlocks;
      const updatedAt =
        !Array.isArray(parsed) &&
        parsed &&
        typeof parsed === 'object' &&
        typeof parsed.updatedAt === 'string' &&
        parsed.updatedAt.length > 0
          ? parsed.updatedAt
          : (capped[capped.length - 1]?.updatedAt ?? fallbackNow);
      return {
        blocks: capped,
        updatedAt,
      };
    } catch {
      return { blocks: [], updatedAt: fallbackNow };
    }
  }

  private scheduleProfileHistoryPersist(profileKey: string): void {
    const validKey = normalizeProfileKey(assertValidProfileId(profileKey));
    this.dirtyHistoryProfiles.add(validKey);
    const existingTimer = this.historyPersistTimers.get(validKey);
    if (existingTimer !== undefined) {
      clearTimeout(existingTimer);
    }
    const timer = setTimeout(() => {
      this.historyPersistTimers.delete(validKey);
      if (!this.dirtyHistoryProfiles.delete(validKey)) {
        return;
      }
      try {
        this.persistProfileHistorySync(validKey);
      } catch {
        // Avoid unhandled exception in async timer; synchronous flush/tests surface filesystem policy errors
      }
    }, this.historyPersistDebounceMs);
    timer.unref?.();
    this.historyPersistTimers.set(validKey, timer);
  }

  private cancelScheduledHistoryPersist(profileKey: string): void {
    const existingTimer = this.historyPersistTimers.get(profileKey);
    if (existingTimer !== undefined) {
      clearTimeout(existingTimer);
      this.historyPersistTimers.delete(profileKey);
    }
    this.dirtyHistoryProfiles.delete(profileKey);
  }

  private persistProfileHistorySync(profileKey: string): void {
    const validKey = normalizeProfileKey(assertValidProfileId(profileKey));
    const buffer = this.streamBlocksByProfile.get(validKey);
    if (!buffer) {
      return;
    }

    const settledBlocks = buffer.blocks.filter((b) => b.status !== 'translating');
    const persistedBlocks =
      settledBlocks.length > MAX_PERSISTED_BLOCKS_PER_PROFILE
        ? settledBlocks.slice(settledBlocks.length - MAX_PERSISTED_BLOCKS_PER_PROFILE)
        : settledBlocks;

    const targetPath = this.resolveSafeProfileHistoryFilePath(validKey);
    this.ensureSafeTranslationsDir();
    this.assertRegularHistoryFileOrMissing(targetPath);

    const envelope: PersistedProfileHistoryEnvelope = {
      version: 1,
      profileId: validKey,
      updatedAt: buffer.updatedAt,
      blocks: persistedBlocks,
    };
    const serialized = `${JSON.stringify(envelope, null, 2)}\n`;
    const tmpPath = `${targetPath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    let fd: number | null = null;
    try {
      fd = fs.openSync(
        tmpPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | getNoFollowFlag(),
        0o600,
      );
      fs.writeFileSync(fd, serialized, 'utf8');
      try {
        fs.fchmodSync(fd, 0o600);
      } catch {
        // Ignore on filesystems without fchmodSync
      }
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      if (process.platform !== 'win32') {
        fs.chmodSync(tmpPath, 0o600);
      }
      this.assertRegularHistoryFileOrMissing(targetPath);
      fs.renameSync(tmpPath, targetPath);
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close error
        }
      }
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore rm error
      }
      throw err;
    }
  }

  private deletePersistedProfileHistoryFileSync(rawProfileId: string): void {
    const targetPath = this.resolveSafeProfileHistoryFilePath(rawProfileId);
    if (!this.assertSafeTranslationsDir(false)) {
      return;
    }
    try {
      const st = fs.lstatSync(targetPath);
      if (st.isDirectory()) {
        throw new Error(`Expected file for profile history at "${targetPath}", found directory.`);
      }
      fs.unlinkSync(targetPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return;
      }
      throw err;
    }
  }

  private notifyStateChanged(reason: string): void {
    try {
      this.onStateChanged?.(reason);
    } catch {
      // Never allow listener errors to disrupt translation execution
    }
  }
}
