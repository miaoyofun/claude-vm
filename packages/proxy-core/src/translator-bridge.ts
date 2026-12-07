import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { HttpsProxyAgent } from 'https-proxy-agent';
import { isForbiddenPrivateIp, isPrivateOrLocalHostname } from '@claudedeck/shared';

export interface GlossaryEntry {
  source: string;
  target: string;
  site?: string;
}

export interface CustomChannel {
  id: string;
  name: string;
  apiHost: string;
  apiKey: string;
  model: string;
}

export interface TranslatorCoreConfig {
  defaultEngine?: string;
  targetLang?: string;
  deepseekApiKey?: string;
  deepseekApiHost?: string;
  deepseekModel?: string;
  deepseekCustomPrompt?: string;
  ollamaApiHost?: string;
  ollamaApiKey?: string;
  ollamaModel?: string;
  azureApiKey?: string;
  azureRegion?: string;
  azureMonthlyCharLimit?: number;
  deeplApiKey?: string;
  deeplApiHost?: string;
  customChannels?: CustomChannel[];
  dailyUsageEnabled?: boolean;
  dailyCharLimit?: number;
  dailyTokenLimit?: number;
  glossary?: GlossaryEntry[];
}

export interface UsageStore {
  get(key: string): Promise<unknown> | unknown;
  set(key: string, value: unknown): Promise<void> | void;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface TranslatorCoreOptions {
  /** Proxy-bound fetch function (mandatory unless requireProxyFetch is explicitly false). */
  fetch?: FetchLike;
  /** Defaults to true (fail-closed) so callers cannot accidentally leak direct host traffic. */
  requireProxyFetch?: boolean;
  config?: TranslatorCoreConfig;
  getConfig?: () => TranslatorCoreConfig | Promise<TranslatorCoreConfig>;
  usageStore?: UsageStore;
  cacheLimit?: number;
  requestTimeoutMs?: number;
  aiTimeoutMs?: number;
}

export interface TranslateParams {
  engine?: string;
  sourceLang?: string;
  targetLang?: string;
  hostname?: string;
  skipIdentifiers?: boolean;
  config?: TranslatorCoreConfig;
}

export interface TranslateResult {
  engine: string;
  channelName?: string;
  originalText: string;
  translation: string;
  detectedLang?: string;
  reasoning?: string;
  sourceLang?: string;
  targetLang?: string;
  cached?: boolean;
  skipped?: boolean;
}

export interface BatchWarning {
  engine: string;
  error: string;
}

export interface BatchTranslateResult {
  translations: Array<string | null>;
  warnings: BatchWarning[];
}

export interface RichTextParams extends TranslateParams {
  /** 'input' defaults targetLang to 'en'; 'output' defaults targetLang to 'zh-CN'. */
  direction?: 'input' | 'output';
  /** Defaults to true: protects ANSI escapes, Markdown code blocks, inline code, URLs, paths, flags, env vars, and @handles. */
  protectCode?: boolean;
}

export interface RichTextResult {
  text: string;
  translated: boolean;
  skipped: boolean;
  protectedCount: number;
  engine: string;
  warnings?: BatchWarning[];
}

export interface UsageSnapshot {
  dailyAi: { date: string; characters: number; tokens: number };
  monthlyAzure: { month: string; characters: number };
}

export interface TranslatorCore {
  translate(text: string, params?: TranslateParams): Promise<TranslateResult>;
  batchTranslate(texts: string[], params?: TranslateParams): Promise<BatchTranslateResult>;
  translateRichText(text: string, params?: RichTextParams): Promise<RichTextResult>;
  getUsage(): Promise<UsageSnapshot>;
  clearCache(): void;
}

export interface ProtectedTextResult {
  masked: string;
  placeholders: string[];
}

export interface TranslatorCoreModuleExports {
  readonly SUPPORTED_LANGUAGES: ReadonlyArray<{ code: string; name: string }>;
  readonly DEFAULT_CONFIG: Readonly<Record<string, unknown>>;
  readonly GLOSSARY_LIMIT: number;
  parseGlossary(text: string): { entries: GlossaryEntry[]; errors: number[]; truncated: boolean };
  formatGlossary(entries: GlossaryEntry[]): string;
  findGlossaryEntry(text: string, hostname: string, entries?: GlossaryEntry[]): GlossaryEntry | null;
  expandCompactDuration(text: string): string;
  isModelOrSpecText(text: string): boolean;
  isNonTranslatableIdentifier(text: string): boolean;
  protectTechnicalText(text: string): ProtectedTextResult;
  restoreTechnicalText(text: string, placeholders: string[]): string;
  createTranslatorCore(options?: TranslatorCoreOptions): TranslatorCore;
}

export type TranslatorCoreSource = 'external-dynamic' | 'bundled-fallback';

export interface TranslatorCoreMetadata {
  source: TranslatorCoreSource;
  resolvedPath: string;
  displayPath: string;
  loadedAt: string;
}

export interface VerifySafeTranslatorCoreOptions {
  uid?: number;
  platform?: NodeJS.Platform;
}

export type VerifySafeTranslatorCoreResult =
  | {
      ok: true;
      corePath: string;
      constantsPath: string;
      maxMtimeMs: number;
    }
  | {
      ok: false;
      corePath: string;
      constantsPath: string;
      reason: string;
    };

export interface ResolveTranslatorCoreOptions {
  externalCorePath?: string;
  allowHostAutoDiscovery?: boolean;
  homeDir?: string;
  resourcesPath?: string;
  env?: NodeJS.ProcessEnv;
  uid?: number;
  platform?: NodeJS.Platform;
}

export interface ResolvedTranslatorCoreModule {
  source: TranslatorCoreSource;
  resolvedPath: string;
  constantsPath: string;
  displayPath: string;
  maxMtimeMs: number;
}

export interface LoadedTranslatorCoreModule extends TranslatorCoreMetadata {
  module: TranslatorCoreModuleExports;
  exports: TranslatorCoreModuleExports;
  metadata: TranslatorCoreMetadata;
  createTranslatorCore: TranslatorCoreModuleExports['createTranslatorCore'];
  protectTechnicalText: TranslatorCoreModuleExports['protectTechnicalText'];
  restoreTechnicalText: TranslatorCoreModuleExports['restoreTechnicalText'];
}

export interface CreateProfileProxyFetchOptions {
  getMixedPort: () => number | null | Promise<number | null>;
  proxyHost?: string;
  allowLocalOllama?: boolean;
  allowedLoopbackPorts?: readonly number[];
  ollamaApiHost?: string | (() => string | undefined | Promise<string | undefined>);
  maxResponseBytes?: number;
  requestTimeoutMs?: number;
  allowPrivateTestUpstream?: boolean;
  ca?: string | Buffer | ReadonlyArray<string | Buffer>;
}

export interface StreamingParagraphSplitResult {
  completedBlocks: string[];
  activeTail: string;
  separators: string[];
  leadingPrefix: string;
  hasUnclosedFence: boolean;
}

export interface IncrementalStreamTranslatorOptions {
  core: Pick<TranslatorCore, 'translateRichText'>;
  defaultEngine?: string;
  direction?: 'input' | 'output';
  targetLang?: string;
  sourceLang?: string;
  debounceMs?: number;
  onUpdate?: (snapshot: IncrementalStreamSnapshot) => void;
  onError?: (error: unknown) => void;
}

export interface IncrementalStreamPushOptions {
  final?: boolean;
  engine?: string;
  targetLang?: string;
  sourceLang?: string;
}

export interface IncrementalStreamSnapshot {
  rawText: string;
  translatedText: string;
  completedBlocks: string[];
  translatedBlocks: string[];
  activeTail: string;
  translatedTail: string | null;
  isComplete: boolean;
  pendingTailDebounce: boolean;
}

export const TRANSLATOR_PROXY_NOT_READY_MESSAGE =
  '当前环境专属代理端口未就绪，已按 Fail-Closed 策略阻断翻译外发（严禁宿主机直连）。';

const DEFAULT_MAX_TRANSLATION_RESPONSE_BYTES = 4 * 1024 * 1024;
const DEFAULT_TRANSLATION_FETCH_TIMEOUT_MS = 30_000;
const DEFAULT_STREAM_DEBOUNCE_MS = 650;
const MAX_SAFE_REDIRECTS = 2;
const DEFAULT_OLLAMA_LOOPBACK_PORT = 11434;

const dynamicImportEsm = new Function(
  'specifier',
  'return import(specifier)',
) as (specifier: string) => Promise<unknown>;

async function executeDynamicEsmImport(
  _resolvedCorePath: string,
  fileHrefWithQuery: string,
  _mtimeQuery: string,
): Promise<unknown> {
  try {
    return await dynamicImportEsm(fileHrefWithQuery);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (!msg.includes('dynamic import callback was not specified')) {
      throw err;
    }
  }

  // Fallback for VM-isolated test runners (e.g. Vitest without --experimental-vm-modules):
  // delegate to Node's native ESM loader via an inline data: module re-exporting file://...?mtime=...
  const bridgeSource = `export * from ${JSON.stringify(fileHrefWithQuery)};\n`;
  const dataUrl = `data:text/javascript;base64,${Buffer.from(bridgeSource, 'utf8').toString('base64')}`;
  return await import(/* @vite-ignore */ dataUrl);
}

export function redactHomeDirForDisplay(filePath: string, homeDir = os.homedir()): string {
  const normalizedHome = homeDir.trim().replace(/[\\/]+$/, '');
  let out = filePath;
  if (normalizedHome.length > 0) {
    if (out === normalizedHome) {
      out = '~';
    } else if (out.startsWith(`${normalizedHome}/`) || out.startsWith(`${normalizedHome}\\`)) {
      out = `~${out.slice(normalizedHome.length)}`;
    } else if (process.platform === 'win32') {
      const lowerOut = out.toLowerCase();
      const lowerHome = normalizedHome.toLowerCase();
      if (lowerOut === lowerHome) {
        out = '~';
      } else if (lowerOut.startsWith(`${lowerHome}\\`) || lowerOut.startsWith(`${lowerHome}/`)) {
        out = `~${out.slice(normalizedHome.length)}`;
      }
    }
  }
  const macUsersPrefixRe = new RegExp(`^/${'Users'}/[^/]+(?=/|$)`);
  const winUsersPrefixRe = new RegExp(`^[A-Za-z]:\\\\${'Users'}\\\\[^\\\\]+(?=\\\\|$)`, 'i');
  out = out.replace(macUsersPrefixRe, '~');
  out = out.replace(winUsersPrefixRe, '~');
  out = out.replace(/(^|[\s"']|file:\/\/)\/home\/[^/\s"']+(?=\/|$|[\s"'])/g, '$1~');
  return out;
}

function normalizeExternalCoreCandidatePath(rawInputPath: string): string {
  const resolved = path.resolve(rawInputPath.trim());
  const lower = resolved.toLowerCase();
  if (lower.endsWith('.mjs') || lower.endsWith('.js')) {
    return resolved;
  }
  const nestedCoreIndex = path.join(resolved, 'core', 'index.mjs');
  const directIndex = path.join(resolved, 'index.mjs');
  try {
    fs.lstatSync(nestedCoreIndex);
    return nestedCoreIndex;
  } catch {
    try {
      fs.lstatSync(directIndex);
      return directIndex;
    } catch {
      return nestedCoreIndex;
    }
  }
}

export function verifySafeTranslatorCoreFile(
  coreFile: string,
  options?: VerifySafeTranslatorCoreOptions,
): VerifySafeTranslatorCoreResult {
  const corePath = path.resolve(coreFile);
  const coreDir = path.dirname(corePath);
  const rootDir = path.resolve(coreDir, '..');
  const constantsPath = path.resolve(coreDir, '..', 'utils', 'constants.js');
  const utilsDir = path.dirname(constantsPath);

  const platform = options?.platform ?? process.platform;
  const expectedUid =
    options?.uid ?? (typeof process.getuid === 'function' ? process.getuid() : undefined);

  for (const [label, dirPath] of [
    ['translator root directory', rootDir],
    ['core directory', coreDir],
    ['utils directory', utilsDir],
  ] as const) {
    let dirStat: fs.Stats;
    try {
      dirStat = fs.lstatSync(dirPath);
    } catch {
      return {
        ok: false,
        corePath,
        constantsPath,
        reason: `Missing ${label}: ${dirPath}`,
      };
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return {
        ok: false,
        corePath,
        constantsPath,
        reason: `Unsafe ${label} (must be a non-symlink directory): ${dirPath}`,
      };
    }
    if (platform !== 'win32' && expectedUid !== undefined) {
      if (dirStat.uid !== expectedUid) {
        return {
          ok: false,
          corePath,
          constantsPath,
          reason: `Unsafe ${label} owner UID ${dirStat.uid} (expected ${expectedUid}).`,
        };
      }
      if ((dirStat.mode & 0o022) !== 0) {
        return {
          ok: false,
          corePath,
          constantsPath,
          reason: `Unsafe group/world-writable ${label} permissions (${(dirStat.mode & 0o777).toString(8)}).`,
        };
      }
    }
  }

  let coreStat: fs.Stats;
  let constantsStat: fs.Stats;
  try {
    coreStat = fs.lstatSync(corePath);
  } catch {
    return {
      ok: false,
      corePath,
      constantsPath,
      reason: `External translator core file does not exist: ${corePath}`,
    };
  }
  try {
    constantsStat = fs.lstatSync(constantsPath);
  } catch {
    return {
      ok: false,
      corePath,
      constantsPath,
      reason: `External translator constants file does not exist: ${constantsPath}`,
    };
  }

  for (const [label, st] of [
    ['core/index.mjs', coreStat],
    ['utils/constants.js', constantsStat],
  ] as const) {
    if (st.isSymbolicLink()) {
      return {
        ok: false,
        corePath,
        constantsPath,
        reason: `Refusing symbolic link for external ${label}.`,
      };
    }
    if (!st.isFile()) {
      return {
        ok: false,
        corePath,
        constantsPath,
        reason: `External ${label} is not a regular file.`,
      };
    }
    if (platform !== 'win32' && expectedUid !== undefined) {
      if (st.uid !== expectedUid) {
        return {
          ok: false,
          corePath,
          constantsPath,
          reason: `External ${label} is owned by UID ${st.uid}, expected ${expectedUid}.`,
        };
      }
      if ((st.mode & 0o022) !== 0) {
        return {
          ok: false,
          corePath,
          constantsPath,
          reason: `External ${label} is group/world-writable (${(st.mode & 0o777).toString(8)}).`,
        };
      }
    }
  }

  return {
    ok: true,
    corePath,
    constantsPath,
    maxMtimeMs: Math.max(coreStat.mtimeMs, constantsStat.mtimeMs),
  };
}

function collectHostSiblingCoreCandidates(homeDir: string): string[] {
  const normalizedHome = homeDir.trim();
  if (!normalizedHome) return [];

  const docsDir = path.join(normalizedHome, 'Documents');
  const candidates: string[] = [
    path.join(docsDir, 'deepseek-translator', 'core', 'index.mjs'),
  ];

  try {
    const docsStat = fs.lstatSync(docsDir);
    if (!docsStat.isSymbolicLink() && docsStat.isDirectory()) {
      const subDirs = fs
        .readdirSync(docsDir, { withFileTypes: true })
        .filter((entry) => entry.isDirectory() && !entry.isSymbolicLink() && !entry.name.startsWith('.'))
        .map((entry) => entry.name)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

      for (const subDir of subDirs) {
        candidates.push(path.join(docsDir, subDir, 'deepseek-translator', 'core', 'index.mjs'));
      }
    }
  } catch {
    // Ignore missing or unreadable ~/Documents directory
  }

  return candidates;
}

function resolveBundledTranslatorCoreCandidate(resourcesPath?: string): {
  corePath: string;
  constantsPath: string;
  maxMtimeMs: number;
} {
  const candidates: string[] = [];
  const effectiveResourcesPath = (
    resourcesPath ??
    (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath ??
    ''
  ).trim();

  if (effectiveResourcesPath) {
    candidates.push(path.join(effectiveResourcesPath, 'translator-core', 'core', 'index.mjs'));
    candidates.push(
      path.join(effectiveResourcesPath, 'app', 'translator-core', 'core', 'index.mjs'),
    );
  }

  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  candidates.push(path.resolve(moduleDir, '..', 'translator-core', 'core', 'index.mjs'));

  let cursor = moduleDir;
  for (let depth = 0; depth < 5; depth += 1) {
    candidates.push(
      path.join(cursor, 'packages', 'proxy-core', 'translator-core', 'core', 'index.mjs'),
    );
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }

  for (const candidate of candidates) {
    const corePath = path.resolve(candidate);
    const constantsPath = path.resolve(path.dirname(corePath), '..', 'utils', 'constants.js');
    try {
      const coreStat = fs.lstatSync(corePath);
      const constantsStat = fs.lstatSync(constantsPath);
      if (
        !coreStat.isSymbolicLink() &&
        coreStat.isFile() &&
        !constantsStat.isSymbolicLink() &&
        constantsStat.isFile()
      ) {
        return {
          corePath,
          constantsPath,
          maxMtimeMs: Math.max(coreStat.mtimeMs, constantsStat.mtimeMs),
        };
      }
    } catch {
      // Try next bundled candidate
    }
  }

  throw new Error('Bundled translator-core snapshot could not be located.');
}

function collectOrderedExternalCandidates(options?: ResolveTranslatorCoreOptions): string[] {
  const env = options?.env ?? process.env;
  const explicitRaw = (
    options?.externalCorePath ??
    env.CLAUDE_VM_TRANSLATOR_CORE_PATH ??
    ''
  ).trim();

  if (explicitRaw.length > 0) {
    return [normalizeExternalCoreCandidatePath(explicitRaw)];
  }

  if (options?.allowHostAutoDiscovery === false) {
    return [];
  }

  const homeDir = options?.homeDir ?? os.homedir();
  return collectHostSiblingCoreCandidates(homeDir);
}

export function resolveTranslatorCoreModule(
  options?: ResolveTranslatorCoreOptions,
): ResolvedTranslatorCoreModule {
  const homeDir = options?.homeDir ?? os.homedir();
  const externalCandidates = collectOrderedExternalCandidates(options);

  for (const candidate of externalCandidates) {
    const verified = verifySafeTranslatorCoreFile(candidate, {
      uid: options?.uid,
      platform: options?.platform,
    });
    if (verified.ok) {
      return {
        source: 'external-dynamic',
        resolvedPath: verified.corePath,
        constantsPath: verified.constantsPath,
        displayPath: redactHomeDirForDisplay(verified.corePath, homeDir),
        maxMtimeMs: verified.maxMtimeMs,
      };
    }
  }

  const bundled = resolveBundledTranslatorCoreCandidate(options?.resourcesPath);
  return {
    source: 'bundled-fallback',
    resolvedPath: bundled.corePath,
    constantsPath: bundled.constantsPath,
    displayPath: redactHomeDirForDisplay(bundled.corePath, homeDir),
    maxMtimeMs: bundled.maxMtimeMs,
  };
}

function isTranslatorCoreModuleExports(value: unknown): value is TranslatorCoreModuleExports {
  if (typeof value !== 'object' || value === null) return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.createTranslatorCore === 'function' &&
    typeof rec.protectTechnicalText === 'function' &&
    typeof rec.restoreTechnicalText === 'function' &&
    typeof rec.parseGlossary === 'function' &&
    typeof rec.formatGlossary === 'function' &&
    typeof rec.findGlossaryEntry === 'function' &&
    typeof rec.expandCompactDuration === 'function' &&
    typeof rec.isModelOrSpecText === 'function' &&
    typeof rec.isNonTranslatableIdentifier === 'function' &&
    Array.isArray(rec.SUPPORTED_LANGUAGES)
  );
}

export async function importEsmFile(
  resolvedCorePath: string,
  maxMtimeMs?: number,
): Promise<TranslatorCoreModuleExports> {
  const absPath = path.resolve(resolvedCorePath);
  const baseHref = pathToFileURL(absPath).href;
  const mtimeQuery =
    maxMtimeMs !== undefined && Number.isFinite(maxMtimeMs)
      ? `?mtime=${Math.trunc(maxMtimeMs)}`
      : '';
  const specifier = `${baseHref}${mtimeQuery}`;
  const imported = await executeDynamicEsmImport(absPath, specifier, mtimeQuery);
  if (!isTranslatorCoreModuleExports(imported)) {
    throw new Error(`Loaded ESM file does not export a valid TranslatorCore contract: ${baseHref}`);
  }
  return imported;
}

function buildLoadedTranslatorCoreResult(
  mod: TranslatorCoreModuleExports,
  source: TranslatorCoreSource,
  resolvedPath: string,
  homeDir: string,
): LoadedTranslatorCoreModule {
  const metadata: TranslatorCoreMetadata = {
    source,
    resolvedPath,
    displayPath: redactHomeDirForDisplay(resolvedPath, homeDir),
    loadedAt: new Date().toISOString(),
  };
  return {
    ...metadata,
    metadata,
    module: mod,
    exports: mod,
    createTranslatorCore: mod.createTranslatorCore,
    protectTechnicalText: mod.protectTechnicalText,
    restoreTechnicalText: mod.restoreTechnicalText,
  };
}

export async function loadTranslatorCoreModule(
  options?: ResolveTranslatorCoreOptions,
): Promise<LoadedTranslatorCoreModule> {
  const homeDir = options?.homeDir ?? os.homedir();
  const externalCandidates = collectOrderedExternalCandidates(options);

  for (const candidate of externalCandidates) {
    const verified = verifySafeTranslatorCoreFile(candidate, {
      uid: options?.uid,
      platform: options?.platform,
    });
    if (!verified.ok) {
      continue;
    }
    try {
      const mod = await importEsmFile(verified.corePath, verified.maxMtimeMs);
      return buildLoadedTranslatorCoreResult(mod, 'external-dynamic', verified.corePath, homeDir);
    } catch {
      // Fall through to next candidate or bundled snapshot
    }
  }

  const bundled = resolveBundledTranslatorCoreCandidate(options?.resourcesPath);
  const bundledMod = await importEsmFile(bundled.corePath, bundled.maxMtimeMs);
  return buildLoadedTranslatorCoreResult(
    bundledMod,
    'bundled-fallback',
    bundled.corePath,
    homeDir,
  );
}

function stripHostBrackets(host: string): string {
  return host.trim().replace(/^\[|\]$/g, '');
}

function formatProxyHostForUrl(proxyHost: string): string {
  const trimmed = proxyHost.trim() || '127.0.0.1';
  return trimmed.includes(':') && !trimmed.startsWith('[') ? `[${trimmed}]` : trimmed;
}

function createAbortError(): Error {
  if (typeof DOMException === 'function') {
    return new DOMException('The operation was aborted.', 'AbortError');
  }
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

function normalizeRequestHeaders(headersInit?: RequestInit['headers']): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headersInit) return out;
  if (headersInit instanceof Headers) {
    headersInit.forEach((value, key) => {
      out[key] = value;
    });
    return out;
  }
  if (Array.isArray(headersInit)) {
    for (const pair of headersInit) {
      const key = pair[0];
      const val = pair[1];
      if (typeof key === 'string' && typeof val === 'string') {
        out[key] = val;
      }
    }
    return out;
  }
  for (const [key, val] of Object.entries(headersInit)) {
    if (typeof val === 'string') {
      out[key] = val;
    }
  }
  return out;
}

function normalizeRequestBody(bodyInit: RequestInit['body']): Buffer | null {
  if (bodyInit === undefined || bodyInit === null) {
    return null;
  }
  if (typeof bodyInit === 'string') {
    return Buffer.from(bodyInit, 'utf8');
  }
  if (Buffer.isBuffer(bodyInit)) {
    return bodyInit;
  }
  if (bodyInit instanceof URLSearchParams) {
    return Buffer.from(bodyInit.toString(), 'utf8');
  }
  if (bodyInit instanceof ArrayBuffer) {
    return Buffer.from(bodyInit);
  }
  if (ArrayBuffer.isView(bodyInit)) {
    return Buffer.from(bodyInit.buffer, bodyInit.byteOffset, bodyInit.byteLength);
  }
  throw new Error('Unsupported RequestInit body type in createProfileProxyFetch.');
}

function hasHeaderIgnoreCase(headers: Record<string, string>, targetName: string): boolean {
  const lower = targetName.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === lower);
}

function deleteHeadersIgnoreCase(headers: Record<string, string>, names: readonly string[]): void {
  const lowerSet = new Set(names.map((n) => n.toLowerCase()));
  for (const key of Object.keys(headers)) {
    if (lowerSet.has(key.toLowerCase())) {
      delete headers[key];
    }
  }
}

function toFetchHeaders(incoming: http.IncomingHttpHeaders): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(incoming)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else {
      headers.set(key, value);
    }
  }
  return headers;
}

function isNullBodyStatus(statusCode: number): boolean {
  return statusCode === 101 || statusCode === 204 || statusCode === 205 || statusCode === 304;
}

function extractLoopbackPortFromOllamaHost(rawOllamaHost: string | undefined): number | null {
  if (!rawOllamaHost || !rawOllamaHost.trim()) return null;
  try {
    const parsed = new URL(rawOllamaHost.trim());
    if (parsed.protocol !== 'http:') return null;
    const host = parsed.hostname.toLowerCase();
    if (host !== '127.0.0.1' && host !== 'localhost') return null;
    const port = parsed.port ? Number(parsed.port) : 80;
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
  } catch {
    return null;
  }
}

async function resolveAllowedOllamaLoopbackPorts(
  options: CreateProfileProxyFetchOptions,
): Promise<Set<number>> {
  const ports = new Set<number>();
  if (options.allowedLoopbackPorts !== undefined) {
    for (const p of options.allowedLoopbackPorts) {
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        ports.add(p);
      }
    }
  } else {
    ports.add(DEFAULT_OLLAMA_LOOPBACK_PORT);
  }

  const rawOllamaHost =
    typeof options.ollamaApiHost === 'function'
      ? await options.ollamaApiHost()
      : options.ollamaApiHost;
  const extractedPort = extractLoopbackPortFromOllamaHost(rawOllamaHost);
  if (extractedPort !== null && options.allowedLoopbackPorts === undefined) {
    ports.add(extractedPort);
  }
  return ports;
}

function isAllowedLoopbackOllamaTarget(
  parsed: URL,
  allowLocalOllama: boolean,
  allowedPorts: ReadonlySet<number>,
): boolean {
  if (!allowLocalOllama) return false;
  if (parsed.protocol !== 'http:') return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase();
  if (host !== '127.0.0.1' && host !== 'localhost') return false;
  if (!parsed.port) return false;
  const port = Number(parsed.port);
  return Number.isInteger(port) && allowedPorts.has(port);
}

function assertSafeCloudUpstreamUrl(parsed: URL, allowPrivateTestUpstream: boolean): void {
  if (parsed.username || parsed.password) {
    throw new Error('Blocked translation URL containing embedded credentials.');
  }

  if (parsed.protocol !== 'https:') {
    if (!(allowPrivateTestUpstream && parsed.protocol === 'http:')) {
      throw new Error(
        `Blocked non-HTTPS translation request protocol "${parsed.protocol}" (HTTPS required).`,
      );
    }
  }

  if (!allowPrivateTestUpstream) {
    const bareHost = stripHostBrackets(parsed.hostname);
    if (!bareHost || isPrivateOrLocalHostname(bareHost)) {
      throw new Error(
        `Blocked private or local translation target hostname "${parsed.hostname}".`,
      );
    }
    if (net.isIP(bareHost) !== 0 && isForbiddenPrivateIp(bareHost)) {
      throw new Error(`Blocked private or reserved translation target IP "${bareHost}".`);
    }
  }
}

interface RawHttpResult {
  statusCode: number;
  statusMessage: string;
  headers: http.IncomingHttpHeaders;
  body: Buffer<ArrayBuffer>;
}

function sendNodeHttpRequest(params: {
  client: typeof http | typeof https;
  requestOptions: https.RequestOptions;
  body: Buffer | null;
  maxResponseBytes: number;
  timeoutMs: number;
  signal?: AbortSignal | null;
}): Promise<RawHttpResult> {
  const { client, requestOptions, body, maxResponseBytes, timeoutMs, signal } = params;
  if (signal?.aborted) {
    return Promise.reject(createAbortError());
  }

  return new Promise<RawHttpResult>((resolve, reject) => {
    let settled = false;

    const cleanupAndFinish = (err: Error | null, result?: RawHttpResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      if (err) {
        reject(err);
      } else if (result) {
        resolve(result);
      }
    };

    const req = client.request(requestOptions, (res) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;

      res.on('data', (chunk: Buffer) => {
        if (settled) return;
        totalBytes += chunk.length;
        if (totalBytes > maxResponseBytes) {
          const sizeErr = new Error(
            `Translation response exceeded maximum allowed size of ${maxResponseBytes} bytes.`,
          );
          req.destroy(sizeErr);
          cleanupAndFinish(sizeErr);
          return;
        }
        chunks.push(chunk);
      });

      res.on('end', () => {
        if (!res.complete) {
          cleanupAndFinish(
            new Error('Translation upstream response ended prematurely before completion.'),
          );
          return;
        }
        const concatenated = Buffer.concat(chunks, totalBytes);
        const arrayBuf = new ArrayBuffer(concatenated.byteLength);
        const copied = Buffer.from(arrayBuf);
        concatenated.copy(copied);
        cleanupAndFinish(null, {
          statusCode: res.statusCode ?? 0,
          statusMessage: res.statusMessage ?? '',
          headers: res.headers,
          body: copied,
        });
      });

      res.on('aborted', () => {
        cleanupAndFinish(new Error('Translation upstream response stream was aborted.'));
      });

      res.on('close', () => {
        if (!settled && !res.complete) {
          cleanupAndFinish(
            new Error('Translation upstream response socket closed prematurely.'),
          );
        }
      });

      res.on('error', (err) => cleanupAndFinish(err));
    });

    const onAbort = () => {
      const abortErr = createAbortError();
      req.destroy(abortErr);
      cleanupAndFinish(abortErr);
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      const timeoutErr = new Error(
        `Translation upstream request timed out after ${timeoutMs}ms.`,
      );
      req.destroy(timeoutErr);
      cleanupAndFinish(timeoutErr);
    }, Math.max(1, timeoutMs));

    req.on('error', (err) => cleanupAndFinish(err));

    if (body !== null && body.length > 0) {
      req.write(body);
    }
    req.end();
  });
}

export function createProfileProxyFetch(options: CreateProfileProxyFetchOptions): FetchLike {
  const proxyHost = options.proxyHost ?? '127.0.0.1';
  const allowLocalOllama = options.allowLocalOllama !== false;
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_TRANSLATION_RESPONSE_BYTES;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_TRANSLATION_FETCH_TIMEOUT_MS;
  const allowPrivateTestUpstream = options.allowPrivateTestUpstream === true;

  return async (input: string, init?: RequestInit): Promise<Response> => {
    if (init?.signal?.aborted) {
      throw createAbortError();
    }

    let initialUrl: URL;
    try {
      initialUrl = new URL(String(input));
    } catch {
      throw new Error(`Invalid translation request URL: "${String(input)}"`);
    }

    let method = (init?.method ?? 'GET').toUpperCase();
    const headers = normalizeRequestHeaders(init?.headers);
    let bodyBuffer = normalizeRequestBody(init?.body);
    if (bodyBuffer !== null && !hasHeaderIgnoreCase(headers, 'content-length')) {
      headers['Content-Length'] = String(bodyBuffer.byteLength);
    }
    if (!hasHeaderIgnoreCase(headers, 'connection')) {
      headers.Connection = 'close';
    }

    const allowedLoopbackPorts = await resolveAllowedOllamaLoopbackPorts(options);

    // Loopback Ollama Exception: strict IPv4 127.0.0.1 direct socket, zero redirects allowed
    if (isAllowedLoopbackOllamaTarget(initialUrl, allowLocalOllama, allowedLoopbackPorts)) {
      const targetPort = Number(initialUrl.port);
      const loopbackHeaders: Record<string, string> = {
        ...headers,
        Host: initialUrl.host,
      };
      const rawRes = await sendNodeHttpRequest({
        client: http,
        requestOptions: {
          host: '127.0.0.1',
          port: targetPort,
          method,
          path: `${initialUrl.pathname}${initialUrl.search}`,
          headers: loopbackHeaders,
          agent: false,
        },
        body: bodyBuffer,
        maxResponseBytes,
        timeoutMs: requestTimeoutMs,
        signal: init?.signal,
      });

      if (rawRes.statusCode >= 300 && rawRes.statusCode < 400) {
        throw new Error(
          `Blocked HTTP ${rawRes.statusCode} redirect from local loopback Ollama endpoint (zero redirects allowed).`,
        );
      }

      return new Response(isNullBodyStatus(rawRes.statusCode) ? null : rawRes.body, {
        status: rawRes.statusCode,
        statusText: rawRes.statusMessage,
        headers: toFetchHeaders(rawRes.headers),
      });
    }

    // All non-loopback requests: enforce HTTPS + non-private target + mandatory active mixedPort
    assertSafeCloudUpstreamUrl(initialUrl, allowPrivateTestUpstream);

    const mixedPort = await options.getMixedPort();
    if (
      mixedPort === null ||
      typeof mixedPort !== 'number' ||
      !Number.isInteger(mixedPort) ||
      mixedPort <= 0 ||
      mixedPort > 65535
    ) {
      throw new Error(TRANSLATOR_PROXY_NOT_READY_MESSAGE);
    }

    const formattedProxyHost = formatProxyHostForUrl(proxyHost);
    const bareProxyHost = stripHostBrackets(proxyHost) || '127.0.0.1';
    let currentUrl = initialUrl;
    const deadlineMs = Date.now() + requestTimeoutMs;

    for (let redirectIndex = 0; redirectIndex <= MAX_SAFE_REDIRECTS; redirectIndex += 1) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        throw new Error(`Translation upstream request timed out after ${requestTimeoutMs}ms.`);
      }

      let rawRes: RawHttpResult;
      if (currentUrl.protocol === 'https:') {
        const proxyAgent = new HttpsProxyAgent(`http://${formattedProxyHost}:${mixedPort}`, {
          timeout: Math.max(1, remainingMs),
        });
        try {
          const targetPort = currentUrl.port ? Number(currentUrl.port) : 443;
          const bareTargetHost = stripHostBrackets(currentUrl.hostname);
          rawRes = await sendNodeHttpRequest({
            client: https,
            requestOptions: {
              protocol: 'https:',
              hostname: bareTargetHost,
              port: targetPort,
              method,
              path: `${currentUrl.pathname}${currentUrl.search}`,
              headers: {
                ...headers,
                Host: currentUrl.host,
              },
              agent: proxyAgent,
              servername: net.isIP(bareTargetHost) === 0 ? bareTargetHost : undefined,
              rejectUnauthorized: true,
              ...(options.ca !== undefined
                ? {
                    ca: Array.isArray(options.ca)
                      ? [...options.ca]
                      : (options.ca as string | Buffer),
                  }
                : {}),
            },
            body: bodyBuffer,
            maxResponseBytes,
            timeoutMs: remainingMs,
            signal: init?.signal,
          });
        } finally {
          proxyAgent.destroy();
        }
      } else {
        // Test-only HTTP forward-proxy path when allowPrivateTestUpstream === true
        rawRes = await sendNodeHttpRequest({
          client: http,
          requestOptions: {
            host: bareProxyHost,
            port: mixedPort,
            method,
            path: currentUrl.href,
            headers: {
              ...headers,
              Host: currentUrl.host,
            },
            agent: false,
          },
          body: bodyBuffer,
          maxResponseBytes,
          timeoutMs: remainingMs,
          signal: init?.signal,
        });
      }

      const isRedirectStatus =
        rawRes.statusCode === 301 ||
        rawRes.statusCode === 302 ||
        rawRes.statusCode === 303 ||
        rawRes.statusCode === 307 ||
        rawRes.statusCode === 308;

      if (isRedirectStatus && typeof rawRes.headers.location === 'string') {
        if (redirectIndex >= MAX_SAFE_REDIRECTS) {
          throw new Error('Too many redirects from translation upstream.');
        }
        const nextUrl = new URL(rawRes.headers.location, currentUrl);
        if (currentUrl.protocol === 'https:' && nextUrl.protocol !== 'https:') {
          throw new Error(
            `Blocked insecure HTTPS redirect downgrade from ${currentUrl.origin} to ${nextUrl.origin}.`,
          );
        }
        assertSafeCloudUpstreamUrl(nextUrl, allowPrivateTestUpstream);

        if (nextUrl.origin !== currentUrl.origin) {
          deleteHeadersIgnoreCase(headers, [
            'authorization',
            'cookie',
            'ocp-apim-subscription-key',
            'x-goog-api-key',
          ]);
        }

        if (
          rawRes.statusCode === 303 ||
          ((rawRes.statusCode === 301 || rawRes.statusCode === 302) && method === 'POST')
        ) {
          method = 'GET';
          bodyBuffer = null;
          deleteHeadersIgnoreCase(headers, ['content-length', 'content-type']);
        }

        currentUrl = nextUrl;
        continue;
      }

      return new Response(isNullBodyStatus(rawRes.statusCode) ? null : rawRes.body, {
        status: rawRes.statusCode,
        statusText: rawRes.statusMessage,
        headers: toFetchHeaders(rawRes.headers),
      });
    }

    throw new Error('Too many redirects from translation upstream.');
  };
}

interface OpenCodeFenceState {
  char: '`' | '~';
  length: number;
  openOffset: number;
}

const FENCE_OPEN_RE = /^[ ]{0,3}(`{3,}|~{3,})(.*)$/;
const FENCE_CLOSE_RE = /^[ ]{0,3}(`{3,}|~{3,})[ \t]*$/;
const BLANK_LINE_RE = /^[ \t]*$/;

export function splitCompletedStreamingParagraphs(
  rawStreamText: string,
): StreamingParagraphSplitResult {
  const normalized = String(rawStreamText ?? '').replace(/\r\n/g, '\n');
  if (normalized.length === 0) {
    return {
      completedBlocks: [],
      activeTail: '',
      separators: [],
      leadingPrefix: '',
      hasUnclosedFence: false,
    };
  }

  const completedBlocks: string[] = [];
  const separators: string[] = [];
  let leadingPrefix = '';
  let openFence: OpenCodeFenceState | null = null;
  let blockStart = 0;
  let hasContentInCurrentBlock = false;
  let lastContentLineEnd = 0;
  let seenAnyContent = false;

  let pos = 0;
  while (pos < normalized.length) {
    const nlIdx = normalized.indexOf('\n', pos);
    const hasNewline = nlIdx !== -1;
    const lineEnd = hasNewline ? nlIdx : normalized.length;
    const nextPos = hasNewline ? nlIdx + 1 : normalized.length;
    const lineText = normalized.slice(pos, lineEnd);

    if (openFence !== null) {
      hasContentInCurrentBlock = true;
      lastContentLineEnd = lineEnd;
      const closeMatch = FENCE_CLOSE_RE.exec(lineText);
      if (closeMatch?.[1]) {
        const marker = closeMatch[1];
        const markerChar = marker[0] as '`' | '~';
        if (markerChar === openFence.char && marker.length >= openFence.length) {
          openFence = null;
        }
      }
      pos = nextPos;
      continue;
    }

    const openMatch = FENCE_OPEN_RE.exec(lineText);
    if (openMatch?.[1]) {
      const marker = openMatch[1];
      const info = openMatch[2] ?? '';
      const markerChar = marker[0] as '`' | '~';
      if (!(markerChar === '`' && info.includes('`'))) {
        if (!seenAnyContent) {
          leadingPrefix = normalized.slice(0, pos);
          blockStart = pos;
          seenAnyContent = true;
        }
        openFence = {
          char: markerChar,
          length: marker.length,
          openOffset: pos,
        };
        hasContentInCurrentBlock = true;
        lastContentLineEnd = lineEnd;
        pos = nextPos;
        continue;
      }
    }

    if (BLANK_LINE_RE.test(lineText) && hasNewline) {
      if (!hasContentInCurrentBlock) {
        if (!seenAnyContent) {
          leadingPrefix = normalized.slice(0, nextPos);
        }
        blockStart = nextPos;
        pos = nextPos;
        continue;
      }

      // Consume one or more consecutive completed blank lines (\n[ \t]*\n+)
      let blankEndPos = nextPos;
      while (blankEndPos < normalized.length) {
        const nextNlIdx = normalized.indexOf('\n', blankEndPos);
        if (nextNlIdx === -1) {
          break;
        }
        const candidateBlankLine = normalized.slice(blankEndPos, nextNlIdx);
        if (!BLANK_LINE_RE.test(candidateBlankLine)) {
          break;
        }
        blankEndPos = nextNlIdx + 1;
      }

      completedBlocks.push(normalized.slice(blockStart, lastContentLineEnd));
      separators.push(normalized.slice(lastContentLineEnd, blankEndPos));
      blockStart = blankEndPos;
      hasContentInCurrentBlock = false;
      pos = blankEndPos;
      continue;
    }

    if (!BLANK_LINE_RE.test(lineText)) {
      if (!seenAnyContent) {
        leadingPrefix = normalized.slice(0, pos);
        blockStart = pos;
        seenAnyContent = true;
      }
      hasContentInCurrentBlock = true;
      lastContentLineEnd = lineEnd;
    }

    pos = nextPos;
  }

  if (!seenAnyContent) {
    return {
      completedBlocks: [],
      activeTail: normalized,
      separators: [],
      leadingPrefix: '',
      hasUnclosedFence: false,
    };
  }

  return {
    completedBlocks,
    activeTail: normalized.slice(blockStart),
    separators,
    leadingPrefix,
    hasUnclosedFence: openFence !== null,
  };
}

function splitTailAtUnclosedFence(tail: string): {
  translatablePrefix: string;
  unclosedFenceSuffix: string;
} {
  let openFence: OpenCodeFenceState | null = null;
  let pos = 0;
  while (pos < tail.length) {
    const nlIdx = tail.indexOf('\n', pos);
    const lineEnd = nlIdx !== -1 ? nlIdx : tail.length;
    const nextPos = nlIdx !== -1 ? nlIdx + 1 : tail.length;
    const lineText = tail.slice(pos, lineEnd);

    if (openFence !== null) {
      const closeMatch = FENCE_CLOSE_RE.exec(lineText);
      if (closeMatch?.[1]) {
        const marker = closeMatch[1];
        const markerChar = marker[0] as '`' | '~';
        if (markerChar === openFence.char && marker.length >= openFence.length) {
          openFence = null;
        }
      }
    } else {
      const openMatch = FENCE_OPEN_RE.exec(lineText);
      if (openMatch?.[1]) {
        const marker = openMatch[1];
        const info = openMatch[2] ?? '';
        const markerChar = marker[0] as '`' | '~';
        if (!(markerChar === '`' && info.includes('`'))) {
          openFence = { char: markerChar, length: marker.length, openOffset: pos };
        }
      }
    }
    pos = nextPos;
  }

  if (openFence === null) {
    return { translatablePrefix: tail, unclosedFenceSuffix: '' };
  }
  return {
    translatablePrefix: tail.slice(0, openFence.openOffset),
    unclosedFenceSuffix: tail.slice(openFence.openOffset),
  };
}

function assembleStreamTranslation(
  split: StreamingParagraphSplitResult,
  translatedBlocks: readonly string[],
  effectiveTail: string,
): string {
  if (translatedBlocks.length === 0) {
    return `${split.leadingPrefix}${effectiveTail}`;
  }
  let out = split.leadingPrefix;
  for (let i = 0; i < translatedBlocks.length; i += 1) {
    out += translatedBlocks[i] ?? split.completedBlocks[i] ?? '';
    out += split.separators[i] ?? '\n\n';
  }
  out += effectiveTail;
  return out;
}

export class IncrementalStreamTranslator {
  private readonly core: Pick<TranslatorCore, 'translateRichText'>;
  private readonly defaultEngine: string;
  private readonly direction: 'input' | 'output';
  private readonly defaultTargetLang: string | undefined;
  private readonly defaultSourceLang: string | undefined;
  private readonly debounceMs: number;
  private readonly onUpdate: ((snapshot: IncrementalStreamSnapshot) => void) | undefined;
  private readonly onError: ((error: unknown) => void) | undefined;

  private readonly blockPromiseCache = new Map<string, Promise<string>>();
  private debounceTimer: ReturnType<typeof setTimeout> | null = null;
  private debounceTaskPromise: Promise<void> | null = null;
  private latestSeq = 0;
  private disposed = false;
  private lastTailCacheKey: string | null = null;
  private lastTranslatedTail: string | null = null;
  private latestPushOptions: IncrementalStreamPushOptions | undefined;

  private currentSnapshot: IncrementalStreamSnapshot = {
    rawText: '',
    translatedText: '',
    completedBlocks: [],
    translatedBlocks: [],
    activeTail: '',
    translatedTail: null,
    isComplete: false,
    pendingTailDebounce: false,
  };

  constructor(options: IncrementalStreamTranslatorOptions) {
    this.core = options.core;
    this.defaultEngine = options.defaultEngine ?? 'google';
    this.direction = options.direction ?? 'output';
    this.defaultTargetLang = options.targetLang;
    this.defaultSourceLang = options.sourceLang;
    this.debounceMs = options.debounceMs ?? DEFAULT_STREAM_DEBOUNCE_MS;
    this.onUpdate = options.onUpdate;
    this.onError = options.onError;
  }

  getSnapshot(): IncrementalStreamSnapshot {
    return this.currentSnapshot;
  }

  private clearDebounceTimer(): void {
    if (this.debounceTimer !== null) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
  }

  reset(): void {
    this.clearDebounceTimer();
    this.debounceTaskPromise = null;
    this.latestSeq += 1;
    this.blockPromiseCache.clear();
    this.lastTailCacheKey = null;
    this.lastTranslatedTail = null;
    this.latestPushOptions = undefined;
    this.currentSnapshot = {
      rawText: '',
      translatedText: '',
      completedBlocks: [],
      translatedBlocks: [],
      activeTail: '',
      translatedTail: null,
      isComplete: false,
      pendingTailDebounce: false,
    };
  }

  dispose(): void {
    this.disposed = true;
    this.clearDebounceTimer();
    this.debounceTaskPromise = null;
    this.latestSeq += 1;
  }

  private translateBlockCached(
    block: string,
    options?: IncrementalStreamPushOptions,
  ): Promise<string> {
    if (!block.trim()) {
      return Promise.resolve(block);
    }
    const engine = options?.engine ?? this.defaultEngine;
    const sourceLang = options?.sourceLang ?? this.defaultSourceLang ?? 'auto';
    const targetLang =
      options?.targetLang ??
      this.defaultTargetLang ??
      (this.direction === 'input' ? 'en' : 'zh-CN');
    const cacheKey = `${engine}\0${this.direction}\0${sourceLang}\0${targetLang}\0${block}`;

    const existing = this.blockPromiseCache.get(cacheKey);
    if (existing) {
      return existing;
    }

    const promise = this.core
      .translateRichText(block, {
        direction: this.direction,
        engine,
        sourceLang,
        targetLang,
      })
      .then((res) => res.text)
      .catch((err: unknown) => {
        this.blockPromiseCache.delete(cacheKey);
        throw err;
      });

    this.blockPromiseCache.set(cacheKey, promise);
    return promise;
  }

  private async translateTailSegment(
    activeTail: string,
    hasUnclosedFence: boolean,
    options?: IncrementalStreamPushOptions,
  ): Promise<string> {
    if (!activeTail.trim()) {
      return activeTail;
    }

    const engine = options?.engine ?? this.defaultEngine;
    const sourceLang = options?.sourceLang ?? this.defaultSourceLang ?? 'auto';
    const targetLang =
      options?.targetLang ??
      this.defaultTargetLang ??
      (this.direction === 'input' ? 'en' : 'zh-CN');
    const tailKey = `${engine}\0${this.direction}\0${sourceLang}\0${targetLang}\0${activeTail}`;

    if (this.lastTailCacheKey === tailKey && this.lastTranslatedTail !== null) {
      return this.lastTranslatedTail;
    }

    let translated: string;
    if (hasUnclosedFence) {
      const { translatablePrefix, unclosedFenceSuffix } = splitTailAtUnclosedFence(activeTail);
      if (!translatablePrefix.trim()) {
        translated = activeTail;
      } else {
        const prefixText = await this.translateBlockCached(translatablePrefix, options);
        translated = `${prefixText}${unclosedFenceSuffix}`;
      }
    } else {
      translated = await this.translateBlockCached(activeTail, options);
    }

    this.lastTailCacheKey = tailKey;
    this.lastTranslatedTail = translated;
    return translated;
  }

  async push(
    fullText: string,
    options?: IncrementalStreamPushOptions,
  ): Promise<IncrementalStreamSnapshot> {
    if (this.disposed) {
      return this.currentSnapshot;
    }

    this.clearDebounceTimer();
    const seq = ++this.latestSeq;
    this.latestPushOptions = options;
    const isFinal = options?.final === true;

    const normalizedRaw = String(fullText ?? '').replace(/\r\n/g, '\n');
    const split = splitCompletedStreamingParagraphs(normalizedRaw);

    const translatedBlocks = await Promise.all(
      split.completedBlocks.map((block) => this.translateBlockCached(block, options)),
    );

    if (this.disposed || seq !== this.latestSeq) {
      return this.currentSnapshot;
    }

    if (isFinal || !split.activeTail.trim()) {
      const translatedTail = split.activeTail.trim()
        ? await this.translateTailSegment(split.activeTail, split.hasUnclosedFence, options)
        : split.activeTail;

      if (this.disposed || seq !== this.latestSeq) {
        return this.currentSnapshot;
      }

      const snapshot: IncrementalStreamSnapshot = {
        rawText: normalizedRaw,
        translatedText: assembleStreamTranslation(split, translatedBlocks, translatedTail),
        completedBlocks: split.completedBlocks,
        translatedBlocks,
        activeTail: split.activeTail,
        translatedTail: split.activeTail.length > 0 ? translatedTail : null,
        isComplete: isFinal,
        pendingTailDebounce: false,
      };
      this.currentSnapshot = snapshot;
      this.onUpdate?.(snapshot);
      return snapshot;
    }

    // While actively streaming inside an unclosed code fence with no natural prose prefix,
    // skip scheduling a redundant debounce timer for pure in-flight code tokens.
    const { translatablePrefix } = split.hasUnclosedFence
      ? splitTailAtUnclosedFence(split.activeTail)
      : { translatablePrefix: split.activeTail };
    const shouldScheduleDebounce = translatablePrefix.trim().length > 0;

    const interimSnapshot: IncrementalStreamSnapshot = {
      rawText: normalizedRaw,
      translatedText: assembleStreamTranslation(split, translatedBlocks, split.activeTail),
      completedBlocks: split.completedBlocks,
      translatedBlocks,
      activeTail: split.activeTail,
      translatedTail: null,
      isComplete: false,
      pendingTailDebounce: shouldScheduleDebounce,
    };
    this.currentSnapshot = interimSnapshot;
    this.onUpdate?.(interimSnapshot);

    if (shouldScheduleDebounce) {
      this.debounceTaskPromise = new Promise<void>((resolve) => {
        this.debounceTimer = setTimeout(() => {
          this.debounceTimer = null;
          void (async () => {
            try {
              if (this.disposed || seq !== this.latestSeq) {
                return;
              }
              const translatedTail = await this.translateTailSegment(
                split.activeTail,
                split.hasUnclosedFence,
                options,
              );
              if (this.disposed || seq !== this.latestSeq) {
                return;
              }
              const debouncedSnapshot: IncrementalStreamSnapshot = {
                rawText: normalizedRaw,
                translatedText: assembleStreamTranslation(split, translatedBlocks, translatedTail),
                completedBlocks: split.completedBlocks,
                translatedBlocks,
                activeTail: split.activeTail,
                translatedTail,
                isComplete: false,
                pendingTailDebounce: false,
              };
              this.currentSnapshot = debouncedSnapshot;
              this.onUpdate?.(debouncedSnapshot);
            } catch (err) {
              this.onError?.(err);
            } finally {
              resolve();
            }
          })();
        }, Math.max(0, this.debounceMs));
      });
    } else {
      this.debounceTaskPromise = null;
    }

    return interimSnapshot;
  }

  async flush(): Promise<IncrementalStreamSnapshot> {
    if (this.debounceTimer !== null) {
      return this.push(this.currentSnapshot.rawText, {
        ...this.latestPushOptions,
        final: true,
      });
    }
    if (this.debounceTaskPromise !== null) {
      await this.debounceTaskPromise;
    }
    return this.currentSnapshot;
  }
}
