import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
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

const MAX_STREAM_BLOCKS_PER_PROFILE = 80;
const MAX_ACTIVE_STREAM_TRANSLATORS_PER_PROFILE = 32;
const DEFAULT_OLLAMA_PORT = 11434;
const FORBIDDEN_PROTO_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);
const SAFE_CHANNEL_ID_REGEX = /^[A-Za-z0-9._:-]{1,64}$/;

const PushIncrementalStreamInputSchema = z.object({
  profileId: z.string().uuid(),
  surface: TranslationSurfaceSchema,
  streamKey: z.string().min(1).max(128),
  fullText: z.string().max(131072),
  isStreaming: z.boolean(),
});

export interface PushIncrementalStreamParams {
  profileId: string;
  surface: TranslationSurface;
  streamKey: string;
  fullText: string;
  isStreaming: boolean;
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
  loadCoreModuleFn?: (options?: ResolveTranslatorCoreOptions) => Promise<LoadedTranslatorCoreModule>;
}

interface PersistedUsageEnvelope {
  version: 1;
  entries: Record<string, unknown>;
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

  constructor(options: TranslationServiceOptions) {
    this.store = options.store;
    this.vault = options.vault;
    this.usageStore = new PersistentTranslationUsageStore(options.dataDir);
    this.resolveProfileMixedPort = options.resolveProfileMixedPort;
    this.onStateChanged = options.onStateChanged;
    this.homeDir = options.homeDir ? path.resolve(options.homeDir) : os.homedir();
    this.allowHostAutoDiscovery = options.allowHostAutoDiscovery ?? true;
    this.allowPrivateTestUpstream = options.allowPrivateTestUpstream === true;
    this.streamDebounceMs = options.streamDebounceMs;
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
    const input = TranslateTextInputSchema.parse(rawInput);
    const recordInStream = input.recordInStream !== false;
    const settings = this.getSettings();
    const effectiveEngine = input.engine ?? settings.engine;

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
    const params = PushIncrementalStreamInputSchema.parse(rawParams);
    const settings = this.getSettings();

    if (!settings.enabled || !settings.outputEnabled || params.fullText.trim().length === 0) {
      return this.getProfileStream(params.profileId);
    }

    const core = await this.getOrCreateProfileCore(params.profileId);
    const blockId = `stream:${params.surface}:${params.streamKey}`;
    const tracked = this.getOrCreateTrackedStreamTranslator({
      profileId: params.profileId,
      surface: params.surface,
      streamKey: params.streamKey,
      core,
      defaultEngine: settings.engine,
      blockId,
    });
    tracked.isStreaming = params.isStreaming;

    try {
      const snap = await tracked.translator.push(params.fullText, {
        final: !params.isStreaming,
        engine: settings.engine,
      });
      this.applyIncrementalSnapshotToBlock({
        profileId: params.profileId,
        surface: params.surface,
        blockId,
        engine: settings.engine,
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
          engine: settings.engine,
          status: 'error',
          error: sanitizedMsg,
          updatedAt: new Date().toISOString(),
        }),
      );
      this.notifyStateChanged(`translation-stream-error:${params.profileId}`);
    }

    return this.getProfileStream(params.profileId);
  }

  public getProfileStream(rawProfileId: string): ProfileTranslationStreamSnapshot {
    const profileId = z.string().uuid().parse(rawProfileId);
    const buffer = this.streamBlocksByProfile.get(profileId);
    if (!buffer) {
      return ProfileTranslationStreamSnapshotSchema.parse({
        profileId,
        blocks: [],
        updatedAt: new Date().toISOString(),
      });
    }
    return ProfileTranslationStreamSnapshotSchema.parse({
      profileId,
      blocks: buffer.blocks,
      updatedAt: buffer.updatedAt,
    });
  }

  public clearProfileStream(rawProfileId: string, clearCache = false): void {
    const profileId = z.string().uuid().parse(rawProfileId);
    this.disposeProfileStreamTranslators(profileId);
    this.streamBlocksByProfile.set(profileId, {
      blocks: [],
      updatedAt: new Date().toISOString(),
    });
    if (clearCache) {
      this.coresByProfile.get(profileId)?.clearCache();
      this.coresByProfile.delete(profileId);
    }
    this.notifyStateChanged(`translation-stream-cleared:${profileId}`);
  }

  public dispose(): void {
    for (const profileId of this.streamTranslatorsByProfile.keys()) {
      this.disposeProfileStreamTranslators(profileId);
    }
    this.streamTranslatorsByProfile.clear();
    this.coresByProfile.clear();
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
    for (const profileId of this.streamTranslatorsByProfile.keys()) {
      this.disposeProfileStreamTranslators(profileId);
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

  private async getOrCreateProfileCore(profileId: string): Promise<TranslatorCore> {
    const settings = this.getSettings();
    const loaded = await this.ensureCoreLoaded(settings.externalCorePath);

    const existing = this.coresByProfile.get(profileId);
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

    this.coresByProfile.set(profileId, core);
    return core;
  }

  private getOrCreateTrackedStreamTranslator(params: {
    profileId: string;
    surface: TranslationSurface;
    streamKey: string;
    core: TranslatorCore;
    defaultEngine: string;
    blockId: string;
  }): TrackedStreamTranslator {
    let profileMap = this.streamTranslatorsByProfile.get(params.profileId);
    if (!profileMap) {
      profileMap = new Map<string, TrackedStreamTranslator>();
      this.streamTranslatorsByProfile.set(params.profileId, profileMap);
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

  private findStreamBlock(profileId: string, blockId: string): TranslatedStreamBlock | undefined {
    return this.streamBlocksByProfile.get(profileId)?.blocks.find((b) => b.id === blockId);
  }

  private upsertStreamBlock(profileId: string, block: TranslatedStreamBlock): void {
    const existing = this.streamBlocksByProfile.get(profileId);
    const blocks = existing ? [...existing.blocks] : [];
    const idx = blocks.findIndex((b) => b.id === block.id);
    if (idx >= 0) {
      blocks[idx] = block;
    } else {
      blocks.push(block);
    }
    const capped =
      blocks.length > MAX_STREAM_BLOCKS_PER_PROFILE
        ? blocks.slice(blocks.length - MAX_STREAM_BLOCKS_PER_PROFILE)
        : blocks;
    this.streamBlocksByProfile.set(profileId, {
      blocks: capped,
      updatedAt: block.updatedAt,
    });
  }

  private notifyStateChanged(reason: string): void {
    try {
      this.onStateChanged?.(reason);
    } catch {
      // Never allow listener errors to disrupt translation execution
    }
  }
}
