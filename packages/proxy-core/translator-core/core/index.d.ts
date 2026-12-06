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
  /** Defaults to true (fail-closed) so callers like Claude-VM cannot accidentally leak direct host traffic. */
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

export const SUPPORTED_LANGUAGES: ReadonlyArray<{ code: string; name: string }>;
export const DEFAULT_CONFIG: Readonly<Record<string, unknown>>;
export const GLOSSARY_LIMIT: number;

export function parseGlossary(text: string): { entries: GlossaryEntry[]; errors: number[]; truncated: boolean };
export function formatGlossary(entries: GlossaryEntry[]): string;
export function findGlossaryEntry(text: string, hostname: string, entries?: GlossaryEntry[]): GlossaryEntry | null;
export function expandCompactDuration(text: string): string;
export function isModelOrSpecText(text: string): boolean;
export function isNonTranslatableIdentifier(text: string): boolean;
export function protectTechnicalText(text: string): ProtectedTextResult;
export function restoreTechnicalText(text: string, placeholders: string[]): string;
export function createTranslatorCore(options?: TranslatorCoreOptions): TranslatorCore;
