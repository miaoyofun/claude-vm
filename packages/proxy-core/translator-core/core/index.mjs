/* eslint-disable @typescript-eslint/no-unused-vars, no-control-regex */
// Shared, browser-independent translation core for AI翻译助手 and local integrations (e.g. Claude-VM).
// Dynamically loads rules from ../utils/constants.js so glossary, spec, handle, and duration
// rules stay in sync with the Chrome extension with zero code duplication.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = dirname(fileURLToPath(import.meta.url));
const constantsPath = resolve(__dirname, '../utils/constants.js');
const constantsSandbox = vm.createContext({ globalThis: {} });
constantsSandbox.globalThis = constantsSandbox;
vm.runInContext(readFileSync(constantsPath, 'utf8'), constantsSandbox);

export const SUPPORTED_LANGUAGES = constantsSandbox.SUPPORTED_LANGUAGES;
export const DEFAULT_CONFIG = constantsSandbox.DEFAULT_CONFIG;
export const GLOSSARY_LIMIT = constantsSandbox.GLOSSARY_LIMIT;
export const getEngineOptions = constantsSandbox.getEngineOptions;
export const getStandardTranslationEngine = constantsSandbox.getStandardTranslationEngine;
export const isAIChatPage = constantsSandbox.isAIChatPage;
export const isAITranslationCandidate = constantsSandbox.isAITranslationCandidate;
export const expandCompactDuration = constantsSandbox.expandCompactDuration;
export const isModelOrSpecText = constantsSandbox.isModelOrSpecText;
export const isNonTranslatableIdentifier = constantsSandbox.isNonTranslatableIdentifier;
export const parseGlossary = constantsSandbox.parseGlossary;
export const formatGlossary = constantsSandbox.formatGlossary;
export const findGlossaryEntry = constantsSandbox.findGlossaryEntry;
export const splitGlossaryChunks = constantsSandbox.splitGlossaryChunks;
export const utf8ByteLength = constantsSandbox.utf8ByteLength;

const GOOGLE_PA_URL = 'https://translate-pa.googleapis.com/v1/translateHtml';
const GOOGLE_PA_KEY = 'AIzaSyATBXajvzQLTDHEQbcpq0Ihe0vWDHmO520';
const GOOGLE_AVOID_TTL_MS = 600000;
const GOOGLE_PA_RETRY_DELAY_MS = 300;
const DEFAULT_REQUEST_TIMEOUT_MS = 15000;
const DEFAULT_AI_TIMEOUT_MS = 60000;

const AZURE_LANG_MAP = { 'zh-CN': 'zh-Hans', 'zh-TW': 'zh-Hant' };
const DEEPL_LANG_MAP = {
  'zh-CN': 'ZH-HANS',
  'zh-TW': 'ZH-HANT',
  en: 'EN-US',
  ja: 'JA',
  ko: 'KO',
  fr: 'FR',
  de: 'DE',
  es: 'ES',
  ru: 'RU',
  it: 'IT',
  pt: 'PT-PT',
  id: 'ID',
  ar: 'AR'
};

function escapeGoogleHtml(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function unescapeGoogleHtml(text) {
  const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
  return String(text).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, code) => {
    if (code[0] === '#') {
      const value = code[1].toLowerCase() === 'x' ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
      return Number.isInteger(value) && value > 0 && value <= 0x10ffff ? String.fromCodePoint(value) : match;
    }
    return Object.hasOwn(named, code.toLowerCase()) ? named[code.toLowerCase()] : match;
  });
}

function getLocalDateKey(now = new Date()) {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
}

function getLocalMonthKey(now = new Date()) {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
}

function estimateTokens(text) {
  const str = String(text || '');
  const cjk = (str.match(/[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/g) || []).length;
  return Math.ceil(cjk * 1.5 + (str.length - cjk) / 3.5);
}

function isLoopbackHost(apiHost) {
  try {
    const { protocol, hostname } = new URL(apiHost);
    return (protocol === 'http:' || protocol === 'https:') &&
      (hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1');
  } catch (_) {
    return false;
  }
}

function normalizeChatCompletionsEndpoint(apiHost) {
  let host = String(apiHost || 'https://api.deepseek.com').trim().replace(/\/+$/, '');
  if (!host.endsWith('/chat/completions')) {
    host = host.endsWith('/v1') ? `${host}/chat/completions` : `${host}/v1/chat/completions`;
  }
  return host;
}

function getLanguageName(code) {
  const found = SUPPORTED_LANGUAGES.find(lang => lang.code === code);
  return found ? found.name : code;
}

// Protect ANSI escapes, Markdown fenced/inline code, URLs, emails, handles, file paths,
// env vars, CLI flags, and bare domains before translating plain/rich text.
const TECHNICAL_SEGMENT_PATTERNS = [
  // 1. ANSI escape sequences (terminal wrapper output)
  /\u001b\[[0-9;?]*[ -/]*[@-~]/g,
  // 2. Markdown fenced code blocks (``` or ~~~)
  /(^|\n)([ \t]*)(`{3,}|~{3,})[^\n]*\n[\s\S]*?\n\2\3[ \t]*(?=\n|$)/g,
  // 3. Inline code spans
  /`[^`\r\n]+`/g,
  // 4. URLs and emails
  /(?:https?:\/\/|mailto:|www\.)[^\s<>"'`\])]+/gi,
  /\b[^\s@]+@[^\s@]+\.[a-z]{2,24}\b/gi,
  // 5. @handles and Reddit u/ r/ identifiers
  /(?<![\w/])@[\p{L}\p{N}_][\p{L}\p{N}_.-]{0,63}/gu,
  /(?<![\w/])[ur]\/[A-Za-z0-9_-]{2,64}/g,
  // 6. Unix/Windows file paths (e.g. /workspace/projects/app/src/index.ts, ./foo/bar, ~/dir, C:\Users\foo)
  /(?<![A-Za-z0-9_])(?:(?:~|\.\.?)(?:\/[A-Za-z0-9._@+-]+)+|(?:\/[A-Za-z0-9._@+-]+){2,}|[A-Za-z]:\\(?:[^\s\\/:*?"<>|]+\\)*[^\s\\/:*?"<>|]+)/g,
  // 7. Environment variables and CLI flags
  /\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Z_][A-Z0-9_]*/g,
  /(?<=\s|^)--[a-z0-9][a-z0-9-]*(?:=[^\s]+)?/gi
];

export function protectTechnicalText(text) {
  const placeholders = [];
  let masked = String(text ?? '');
  for (const pattern of TECHNICAL_SEGMENT_PATTERNS) {
    masked = masked.replace(pattern, (match, lead) => {
      // Pattern 2 captures optional leading newline in group 1 so block fence aligns cleanly.
      if (pattern === TECHNICAL_SEGMENT_PATTERNS[1] && typeof lead === 'string' && lead === '\n') {
        const idx = placeholders.length;
        placeholders.push(match.slice(1));
        return `\n[[T${idx}]]`;
      }
      const idx = placeholders.length;
      placeholders.push(match);
      return `[[T${idx}]]`;
    });
  }
  return { masked, placeholders };
}

export function restoreTechnicalText(text, placeholders) {
  if (!placeholders?.length) return String(text ?? '');
  return String(text ?? '').replace(/(?:\[\[|【【)\s*T(\d+)\s*(?:\]\]|】】)/gi, (full, num) => {
    const idx = Number(num);
    return Number.isInteger(idx) && idx >= 0 && idx < placeholders.length ? placeholders[idx] : full;
  });
}

function hasTranslatableNaturalText(masked, targetLang) {
  const stripped = String(masked || '').replace(/\[\[T\d+\]\]/g, '').trim();
  if (!stripped || !/\p{L}/u.test(stripped)) return false;
  if (isModelOrSpecText(stripped) || isNonTranslatableIdentifier(stripped)) return false;
  const targetIsChinese = targetLang === 'zh-CN' || targetLang === 'zh-TW';
  if (targetIsChinese && /[\u4e00-\u9fff]/.test(stripped) && !/[A-Za-z\u3040-\u30ff\uac00-\ud7af\u0400-\u04ff]/.test(stripped)) {
    return false;
  }
  if (targetLang === 'en' && /^[A-Za-z0-9\s.,!?;:'"()\-_/\\[\]{}+=*&^%$#@~<>|]+$/.test(stripped)) {
    return false;
  }
  return true;
}

function parseAIBatchResponse(content, chunkIndices) {
  const clean = String(content || '').trim().replace(/^\uFEFF/, '')
    .replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '').trim();
  let parsed;
  try {
    parsed = JSON.parse(clean);
  } catch (_) {
    for (const [open, close] of [['[', ']'], ['{', '}']]) {
      const start = clean.indexOf(open);
      const end = clean.lastIndexOf(close);
      if (start < 0 || end <= start) continue;
      try { parsed = JSON.parse(clean.slice(start, end + 1)); break; } catch (_) {}
    }
  }
  const items = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.translations) ? parsed.translations : null);
  if (!items) throw new Error('AI 渠道批量返回无法解析为 JSON');
  const validIds = new Set(chunkIndices);
  const byId = new Map();
  const duplicateIds = new Set();
  if (items.every(item => typeof item === 'string')) {
    if (items.length !== chunkIndices.length) throw new Error('AI 渠道批量返回条数不匹配');
    chunkIndices.forEach((id, i) => byId.set(id, items[i]));
    return byId;
  }
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const id = typeof item.id === 'number' ? item.id : Number.NaN;
    const translation = typeof item.translation === 'string' ? item.translation : '';
    if (!Number.isInteger(id) || !validIds.has(id)) continue;
    if (byId.has(id)) {
      duplicateIds.add(id);
      byId.delete(id);
    } else if (!duplicateIds.has(id) && translation.trim()) {
      byId.set(id, translation);
    }
  }
  if (byId.size === 0) throw new Error('AI 渠道批量返回缺少有效译文');
  return byId;
}

export function createTranslatorCore(options = {}) {
  const requireProxyFetch = options.requireProxyFetch !== false;
  const fetchFn = options.fetch || (requireProxyFetch ? null : globalThis.fetch);
  if (typeof fetchFn !== 'function') {
    throw new Error('TranslatorCore requires an injected proxy-bound fetch (pass { fetch } or explicitly set { requireProxyFetch: false })');
  }

  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const aiTimeoutMs = options.aiTimeoutMs ?? DEFAULT_AI_TIMEOUT_MS;
  const cacheLimit = options.cacheLimit ?? 2000;
  const memoryCache = new Map();
  const inFlight = new Map();
  const usageMemory = new Map();
  const usageStore = options.usageStore || {
    async get(key) { return usageMemory.get(key); },
    async set(key, value) { usageMemory.set(key, value); }
  };
  let googleAvoided = null;
  let usageQueue = Promise.resolve();

  async function resolveConfig(override = {}) {
    const base = typeof options.getConfig === 'function'
      ? await options.getConfig()
      : (options.config || {});
    return { ...DEFAULT_CONFIG, ...base, ...override };
  }

  function getCached(key) {
    if (!memoryCache.has(key)) return undefined;
    const value = memoryCache.get(key);
    memoryCache.delete(key);
    memoryCache.set(key, value);
    return value;
  }

  function setCached(key, value) {
    if (memoryCache.has(key)) memoryCache.delete(key);
    memoryCache.set(key, value);
    if (memoryCache.size > cacheLimit) {
      memoryCache.delete(memoryCache.keys().next().value);
    }
  }

  async function fetchWithTimeout(url, init, parse, timeoutMs = requestTimeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchFn(url, { ...init, signal: controller.signal });
      return await parse(response);
    } catch (error) {
      if (error?.name === 'AbortError' || /abort/i.test(error?.message || '')) {
        throw new Error(`请求超时（${Math.round(timeoutMs / 1000)} 秒），请重试`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  async function reserveDailyAiUsage(chars, tokens, config) {
    if (config.dailyUsageEnabled === false) return;
    const charLimit = Number(config.dailyCharLimit) || DEFAULT_CONFIG.dailyCharLimit;
    const tokenLimit = Number(config.dailyTokenLimit) || DEFAULT_CONFIG.dailyTokenLimit;
    const operation = usageQueue.then(async () => {
      const today = getLocalDateKey();
      const saved = await usageStore.get('dailyUsage');
      const current = saved?.date === today ? saved : { date: today, characters: 0, tokens: 0 };
      if (current.characters + chars > charLimit || current.tokens + tokens > tokenLimit) {
        throw new Error(`已达到每日 AI 用量上限（${charLimit.toLocaleString()} 字符 / ${tokenLimit.toLocaleString()} 估算 tokens）`);
      }
      await usageStore.set('dailyUsage', {
        date: today,
        characters: current.characters + chars,
        tokens: current.tokens + tokens
      });
    });
    usageQueue = operation.catch(() => {});
    return operation;
  }

  async function reserveAzureUsage(chars, config) {
    const limit = Number(config.azureMonthlyCharLimit) || DEFAULT_CONFIG.azureMonthlyCharLimit;
    const operation = usageQueue.then(async () => {
      const month = getLocalMonthKey();
      const saved = await usageStore.get('azureUsage');
      const current = saved?.month === month ? saved : { month, characters: 0 };
      if (current.characters + chars > limit) {
        throw new Error(`已达到 Azure 月度字符上限（${limit.toLocaleString()} 字符）`);
      }
      await usageStore.set('azureUsage', { month, characters: current.characters + chars });
    });
    usageQueue = operation.catch(() => {});
    return operation;
  }

  async function withGoogleEndpoints(handlers, order) {
    const avoided = googleAvoided && Date.now() < googleAvoided.until ? googleAvoided.endpoint : null;
    const attempts = order.includes(avoided) ? [...order.filter(item => item !== avoided), avoided] : order;
    const errors = [];
    for (const [index, endpoint] of attempts.entries()) {
      try {
        const result = await handlers[endpoint]();
        if (index > 0) googleAvoided = { endpoint: attempts[0], until: Date.now() + GOOGLE_AVOID_TTL_MS };
        return result;
      } catch (error) {
        errors.push(error);
      }
    }
    const err = errors.find(item => /429/.test(item?.message || '')) || errors[0];
    if (err?.message === 'GOOGLE_429' || err?.message?.includes('429')) {
      throw new Error('谷歌翻译已被 IP 频率限制 (HTTP 429)。请切换渠道或稍后重试。');
    }
    throw err;
  }

  async function requestGooglePa(texts, sourceLang, targetLang) {
    const body = JSON.stringify([[texts.map(escapeGoogleHtml), sourceLang || 'auto', targetLang || 'zh-CN'], 'te_lib']);
    let data;
    for (let attempt = 0; ; attempt++) {
      try {
        data = await fetchWithTimeout(GOOGLE_PA_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json+protobuf', 'X-Goog-API-Key': GOOGLE_PA_KEY },
          body
        }, async res => {
          if (!res.ok) {
            if (res.status === 429) throw new Error('GOOGLE_429');
            const err = new Error(`Google HTTP ${res.status}`);
            err.retryable = res.status >= 500;
            throw err;
          }
          return res.json();
        });
        break;
      } catch (error) {
        if (!error.retryable || attempt >= 1) throw error;
        await new Promise(resolve => setTimeout(resolve, GOOGLE_PA_RETRY_DELAY_MS));
      }
    }
    const translations = data?.[0];
    if (!Array.isArray(translations) || translations.length !== texts.length ||
        translations.some(t => typeof t !== 'string')) {
      throw new Error('谷歌翻译返回格式异常');
    }
    return {
      translations: translations.map(t => unescapeGoogleHtml(t).trim()),
      detected: Array.isArray(data[1]) ? data[1] : []
    };
  }

  async function translateGoogleGtxSingle(text, sl, tl) {
    const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=${encodeURIComponent(sl)}&tl=${encodeURIComponent(tl)}&dt=t&q=${encodeURIComponent(text)}`;
    const raw = await fetchWithTimeout(url, { method: 'GET', headers: { Accept: 'application/json' } }, async res => {
      if (!res.ok) {
        if (res.status === 429) throw new Error('GOOGLE_429');
        throw new Error(`谷歌翻译请求失败: HTTP ${res.status}`);
      }
      return res.json();
    });
    const translation = Array.isArray(raw?.[0]) ? raw[0].map(seg => seg?.[0] || '').join('') : '';
    return { engine: 'google', originalText: text, translation: translation || text, detectedLang: raw?.[2] || sl, sourceLang: sl, targetLang: tl };
  }

  async function requestGoogleGtxChunk(cleaned, originalTexts, sl, tl) {
    const body = new URLSearchParams({ client: 'gtx', sl, tl, dt: 't', q: cleaned.join('\n') });
    const data = await fetchWithTimeout('https://translate.googleapis.com/translate_a/single', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString()
    }, async res => {
      if (!res.ok) {
        if (res.status === 429) throw new Error('GOOGLE_429');
        throw new Error(`Google HTTP ${res.status}`);
      }
      return res.json();
    });
    const full = Array.isArray(data?.[0]) ? data[0].map(seg => seg?.[0] || '').join('') : '';
    const lines = full.split('\n');
    if (lines.length === originalTexts.length) {
      return originalTexts.map((t, i) => (lines[i] ? lines[i].trim() : t));
    }
    try {
      return (await requestGooglePa(cleaned, sl, tl)).translations;
    } catch (_) {
      const out = [];
      for (const text of originalTexts) {
        out.push((await translateGoogleGtxSingle(text, sl, tl)).translation || text);
      }
      return out;
    }
  }

  function resolveAiChannel(engine, config) {
    if (engine?.startsWith('channel:')) {
      const id = engine.slice('channel:'.length);
      const channel = (config.customChannels || []).find(item => item && item.id === id);
      if (!channel) throw new Error('翻译渠道不存在或已被删除');
      return {
        engineId: engine,
        channelName: channel.name,
        apiHost: channel.apiHost,
        apiKey: channel.apiKey || '',
        model: channel.model,
        customPrompt: config.deepseekCustomPrompt || DEFAULT_CONFIG.deepseekCustomPrompt
      };
    }
    if (engine === 'ollama') {
      return {
        engineId: 'ollama',
        channelName: 'Local Ollama',
        apiHost: config.ollamaApiHost || 'http://127.0.0.1:11434/v1',
        apiKey: config.ollamaApiKey || '',
        model: config.ollamaModel || 'qwen2.5:7b',
        customPrompt: config.deepseekCustomPrompt || DEFAULT_CONFIG.deepseekCustomPrompt
      };
    }
    return {
      engineId: engine || 'deepseek',
      channelName: 'DeepSeek AI',
      apiHost: config.deepseekApiHost || 'https://api.deepseek.com',
      apiKey: config.deepseekApiKey || '',
      model: config.deepseekModel || 'deepseek-chat',
      customPrompt: config.deepseekCustomPrompt || DEFAULT_CONFIG.deepseekCustomPrompt
    };
  }

  async function translateWithOpenAi(text, sourceLang, targetLang, ai, config) {
    if (!ai.apiKey && !isLoopbackHost(ai.apiHost)) {
      throw new Error(`未配置 ${ai.channelName} API Key`);
    }
    const endpoint = normalizeChatCompletionsEndpoint(ai.apiHost);
    const targetName = getLanguageName(targetLang);
    const systemPrompt = `${ai.customPrompt}\n目标语言：${targetName}。严禁修改形如 [[T0]] 的占位符，必须原样保留。`;
    const userPrompt = sourceLang && sourceLang !== 'auto'
      ? `请将以下 ${getLanguageName(sourceLang)} 文本翻译为 ${targetName}：\n\n${text}`
      : `请将以下文本翻译为 ${targetName}：\n\n${text}`;
    if (!isLoopbackHost(ai.apiHost)) {
      await reserveDailyAiUsage(text.length, estimateTokens(systemPrompt) + estimateTokens(userPrompt) * 2, config);
    }
    const headers = { 'Content-Type': 'application/json' };
    if (ai.apiKey) headers.Authorization = `Bearer ${ai.apiKey}`;
    const payload = {
      model: ai.model,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt }
      ],
      stream: false
    };
    if (!/reasoner|r1/i.test(ai.model)) payload.temperature = 0.2;
    const data = await fetchWithTimeout(endpoint, {
      method: 'POST', headers, body: JSON.stringify(payload)
    }, async res => {
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        let detail = body;
        try { detail = JSON.parse(body).error?.message || body; } catch (_) {}
        throw new Error(`AI 渠道请求失败 (HTTP ${res.status}): ${detail || res.statusText}`);
      }
      return res.json();
    }, aiTimeoutMs);
    const translation = data?.choices?.[0]?.message?.content?.trim();
    if (!translation) throw new Error('AI 渠道返回内容为空');
    return {
      engine: ai.engineId,
      channelName: ai.channelName,
      originalText: text,
      translation,
      reasoning: data?.choices?.[0]?.message?.reasoning_content || '',
      sourceLang,
      targetLang
    };
  }

  async function batchTranslateWithOpenAi(texts, sourceLang, targetLang, ai, config) {
    if (!ai.apiKey && !isLoopbackHost(ai.apiHost)) {
      throw new Error(`未配置 ${ai.channelName} API Key`);
    }
    const endpoint = normalizeChatCompletionsEndpoint(ai.apiHost);
    const targetName = getLanguageName(targetLang);
    const systemPrompt = `${ai.customPrompt}\n输入是 JSON 数组 [{"id":数字,"text":"原文"}]，请将每项翻译为 ${targetName}，只输出 JSON 数组 [{"id":数字,"translation":"译文"}]。严禁修改形如 [[T0]] 的占位符。`;
    const results = new Array(texts.length).fill(null);
    const missing = new Map();
    texts.forEach((text, idx) => {
      const key = JSON.stringify(['ai', endpoint, ai.model, ai.customPrompt, sourceLang, targetLang, text]);
      const cached = getCached(key);
      if (cached !== undefined) results[idx] = cached;
      else {
        if (!missing.has(key)) missing.set(key, { text, indices: [] });
        missing.get(key).indices.push(idx);
      }
    });
    const pending = [...missing.entries()];
    const chunks = [];
    let current = [];
    let chars = 0;
    for (const entry of pending) {
      const len = entry[1].text.length;
      if (current.length > 0 && (current.length >= 10 || chars + len > 6000)) {
        chunks.push(current);
        current = [];
        chars = 0;
      }
      current.push(entry);
      chars += len;
    }
    if (current.length) chunks.push(current);

    let failure = null;
    for (const chunk of chunks) {
      if (failure) break;
      const chunkIds = chunk.map((_, i) => i);
      const userContent = JSON.stringify(chunk.map(([, item], i) => ({ id: i, text: item.text })));
      try {
        if (!isLoopbackHost(ai.apiHost)) {
          const totalChars = chunk.reduce((sum, [, item]) => sum + item.text.length, 0);
          await reserveDailyAiUsage(totalChars, estimateTokens(systemPrompt) + estimateTokens(userContent) * 2, config);
        }
        const headers = { 'Content-Type': 'application/json' };
        if (ai.apiKey) headers.Authorization = `Bearer ${ai.apiKey}`;
        const payload = {
          model: ai.model,
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userContent }
          ],
          stream: false
        };
        if (!/reasoner|r1/i.test(ai.model)) payload.temperature = 0.2;
        const data = await fetchWithTimeout(endpoint, {
          method: 'POST', headers, body: JSON.stringify(payload)
        }, async res => {
          if (!res.ok) {
            const body = await res.text().catch(() => '');
            let detail = body;
            try { detail = JSON.parse(body).error?.message || body; } catch (_) {}
            throw new Error(`AI 渠道请求失败 (HTTP ${res.status}): ${detail || res.statusText}`);
          }
          return res.json();
        }, aiTimeoutMs);
        const byId = parseAIBatchResponse(data?.choices?.[0]?.message?.content, chunkIds);
        chunk.forEach(([cacheKey, item], i) => {
          const trans = byId.get(i);
          if (trans) {
            item.indices.forEach(pos => { results[pos] = trans; });
            setCached(cacheKey, trans);
          }
        });
      } catch (err) {
        failure = err;
      }
    }
    if (!failure) return { translations: results, warnings: [] };
    if (results.every(v => v === null)) throw failure;
    return { translations: results, warnings: [{ engine: ai.engineId, error: failure.message }] };
  }

  async function requestAzureBatch(texts, sourceLang, targetLang, config) {
    if (!config.azureApiKey) throw new Error('未配置 Azure Translator API Key');
    const totalChars = texts.reduce((sum, item) => sum + String(item || '').length, 0);
    await reserveAzureUsage(totalChars, config);
    const params = new URLSearchParams({ 'api-version': '3.0', to: AZURE_LANG_MAP[targetLang] || targetLang });
    if (sourceLang && sourceLang !== 'auto') params.set('from', AZURE_LANG_MAP[sourceLang] || sourceLang);
    const headers = { 'Content-Type': 'application/json', 'Ocp-Apim-Subscription-Key': config.azureApiKey };
    if (config.azureRegion) headers['Ocp-Apim-Subscription-Region'] = config.azureRegion;
    const data = await fetchWithTimeout(`https://api.cognitive.microsofttranslator.com/translate?${params}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(texts.map(text => ({ Text: text })))
    }, async res => {
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        let detail = body;
        try { detail = JSON.parse(body).error?.message || body; } catch (_) {}
        throw new Error(`Azure Translator 请求失败 (HTTP ${res.status}): ${detail || res.statusText}`);
      }
      return res.json();
    });
    if (!Array.isArray(data) || data.length !== texts.length) {
      throw new Error('Azure Translator 返回数据格式异常');
    }
    return data.map(item => item?.translations?.[0]?.text ?? '');
  }

  async function requestDeepLBatch(texts, sourceLang, targetLang, config) {
    const key = String(config.deeplApiKey || '').trim();
    if (!key) throw new Error('未配置 DeepL API Key');
    const defaultHost = key.endsWith(':fx') ? 'https://api-free.deepl.com' : 'https://api.deepl.com';
    const host = String(config.deeplApiHost || defaultHost).trim().replace(/\/+$/, '');
    const body = {
      text: texts,
      target_lang: DEEPL_LANG_MAP[targetLang] || String(targetLang || 'EN-US').toUpperCase()
    };
    if (sourceLang && sourceLang !== 'auto') {
      body.source_lang = String(sourceLang).split('-')[0].toUpperCase();
    }
    const data = await fetchWithTimeout(`${host}/v2/translate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `DeepL-Auth-Key ${key}` },
      body: JSON.stringify(body)
    }, async res => {
      if (!res.ok) {
        const raw = await res.text().catch(() => '');
        throw new Error(`DeepL 请求失败 (HTTP ${res.status}): ${raw || res.statusText}`);
      }
      return res.json();
    });
    const list = data?.translations;
    if (!Array.isArray(list) || list.length !== texts.length) {
      throw new Error('DeepL 返回数据格式异常');
    }
    return list.map(item => item.text || '');
  }

  async function translate(text, params = {}) {
    const raw = String(text ?? '');
    if (!raw.trim()) return { engine: 'none', originalText: raw, translation: raw, skipped: true };
    const config = await resolveConfig(params.config);
    const engine = params.engine || config.defaultEngine || 'google';
    const sl = params.sourceLang || 'auto';
    const tl = params.targetLang || config.targetLang || 'zh-CN';

    const glossary = findGlossaryEntry(raw, params.hostname || '', config.glossary);
    if (glossary) {
      return { engine: 'glossary', channelName: '术语表', originalText: raw, translation: glossary.target || raw.trim(), sourceLang: sl, targetLang: tl };
    }
    if (params.skipIdentifiers && (isModelOrSpecText(raw) || isNonTranslatableIdentifier(raw))) {
      return { engine: 'none', originalText: raw, translation: raw, skipped: true };
    }
    const prepared = expandCompactDuration(raw);
    const dedupKey = JSON.stringify(['single', engine, sl, tl, prepared, config.deepseekModel, config.deepseekApiHost, config.ollamaModel]);
    const cached = getCached(dedupKey);
    if (cached) return { ...cached, originalText: raw, cached: true };
    if (inFlight.has(dedupKey)) return inFlight.get(dedupKey);

    const task = (async () => {
      let result;
      if (engine === 'google') {
        result = await withGoogleEndpoints({
          gtx: () => translateGoogleGtxSingle(prepared, sl, tl),
          pa: async () => {
            const { translations, detected } = await requestGooglePa([prepared], sl, tl);
            return { engine: 'google', originalText: raw, translation: translations[0] || raw, detectedLang: detected[0] || sl, sourceLang: sl, targetLang: tl };
          }
        }, ['gtx', 'pa']);
      } else if (engine === 'azure') {
        const [translation] = await requestAzureBatch([prepared], sl, tl, config);
        result = { engine: 'azure', channelName: 'Azure Translator', originalText: raw, translation: translation || raw, sourceLang: sl, targetLang: tl };
      } else if (engine === 'deepl') {
        const [translation] = await requestDeepLBatch([prepared], sl, tl, config);
        result = { engine: 'deepl', channelName: 'DeepL', originalText: raw, translation: translation || raw, sourceLang: sl, targetLang: tl };
      } else {
        result = await translateWithOpenAi(prepared, sl, tl, resolveAiChannel(engine, config), config);
      }
      setCached(dedupKey, result);
      return result;
    })();
    inFlight.set(dedupKey, task);
    try {
      return await task;
    } finally {
      inFlight.delete(dedupKey);
    }
  }

  async function batchTranslate(texts, params = {}) {
    if (!Array.isArray(texts) || texts.length === 0) return { translations: [], warnings: [] };
    const config = await resolveConfig(params.config);
    const engine = params.engine || config.defaultEngine || 'google';
    const sl = params.sourceLang || 'auto';
    const tl = params.targetLang || config.targetLang || 'zh-CN';
    const hostname = params.hostname || '';

    const results = new Array(texts.length).fill(null);
    const pendingIndices = [];
    const pendingTexts = [];
    texts.forEach((raw, idx) => {
      const entry = findGlossaryEntry(raw, hostname, config.glossary);
      if (entry) {
        results[idx] = entry.target || String(raw).trim();
      } else {
        pendingIndices.push(idx);
        pendingTexts.push(expandCompactDuration(raw));
      }
    });
    if (pendingIndices.length === 0) return { translations: results, warnings: [] };

    let batchOut;
    if (engine === 'google') {
      const out = new Array(pendingTexts.length).fill(null);
      const toFetch = [];
      pendingTexts.forEach((t, i) => {
        const cached = getCached(`g:${sl}:${tl}:${t}`);
        if (cached !== undefined) out[i] = cached;
        else toFetch.push(i);
      });
      let failure = null;
      for (let i = 0; i < toFetch.length && !failure; i += 25) {
        const idxs = toFetch.slice(i, i + 25);
        const slice = idxs.map(k => pendingTexts[k]);
        const cleaned = slice.map(t => String(t || '').replace(/[\r\n]+/g, ' ').trim());
        try {
          const translated = await withGoogleEndpoints({
            pa: async () => (await requestGooglePa(cleaned, sl, tl)).translations,
            gtx: () => requestGoogleGtxChunk(cleaned, slice, sl, tl)
          }, ['pa', 'gtx']);
          idxs.forEach((origIdx, j) => {
            const val = translated[j] || slice[j];
            out[origIdx] = val;
            setCached(`g:${sl}:${tl}:${pendingTexts[origIdx]}`, val);
          });
        } catch (err) {
          failure = err;
        }
      }
      if (failure && out.every(v => v === null)) throw failure;
      batchOut = { translations: out, warnings: failure ? [{ engine: 'google', error: failure.message }] : [] };
    } else if (engine === 'azure') {
      const out = await requestAzureBatch(pendingTexts, sl, tl, config);
      batchOut = { translations: out, warnings: [] };
    } else if (engine === 'deepl') {
      const out = await requestDeepLBatch(pendingTexts, sl, tl, config);
      batchOut = { translations: out, warnings: [] };
    } else {
      batchOut = await batchTranslateWithOpenAi(pendingTexts, sl, tl, resolveAiChannel(engine, config), config);
    }

    pendingIndices.forEach((origIdx, offset) => {
      results[origIdx] = batchOut.translations[offset];
    });
    return { translations: results, warnings: batchOut.warnings || [] };
  }

  // Bidirectional rich/plain text translator for input (zh -> en), output (en -> zh-CN),
  // VNC clipboard, and Claude Code terminal layers. Preserves line breaks, code blocks,
  // inline code, file paths, CLI flags, env vars, URLs, handles, and ANSI escapes.
  async function translateRichText(text, params = {}) {
    const raw = String(text ?? '');
    if (!raw.trim()) {
      return { text: raw, translated: false, skipped: true, protectedCount: 0, engine: 'none' };
    }
    const direction = params.direction;
    const targetLang = params.targetLang || (direction === 'input' ? 'en' : 'zh-CN');
    const sourceLang = params.sourceLang || 'auto';
    const engine = params.engine || 'google';
    const protectCode = params.protectCode !== false;

    const { masked, placeholders } = protectCode
      ? protectTechnicalText(raw)
      : { masked: raw, placeholders: [] };

    const lines = masked.split('\n');
    const toTranslateIdx = [];
    const toTranslateLines = [];
    lines.forEach((line, index) => {
      if (hasTranslatableNaturalText(line, targetLang)) {
        toTranslateIdx.push(index);
        toTranslateLines.push(line);
      }
    });

    if (toTranslateLines.length === 0) {
      return { text: raw, translated: false, skipped: true, protectedCount: placeholders.length, engine: 'none' };
    }

    const { translations, warnings } = await batchTranslate(toTranslateLines, {
      engine,
      sourceLang,
      targetLang,
      hostname: params.hostname,
      config: params.config
    });

    const mergedLines = lines.slice();
    let translatedCount = 0;
    toTranslateIdx.forEach((lineIdx, offset) => {
      const translatedLine = translations[offset];
      if (typeof translatedLine === 'string' && translatedLine.trim()) {
        const leading = lines[lineIdx].match(/^[ \t]*/)[0];
        const trailing = lines[lineIdx].match(/[ \t]*$/)[0];
        mergedLines[lineIdx] = leading + translatedLine.trim() + trailing;
        translatedCount++;
      }
    });

    const restored = restoreTechnicalText(mergedLines.join('\n'), placeholders);
    return {
      text: restored,
      translated: translatedCount > 0,
      skipped: translatedCount === 0,
      protectedCount: placeholders.length,
      engine,
      warnings
    };
  }

  async function getUsage() {
    const today = getLocalDateKey();
    const month = getLocalMonthKey();
    const daily = await usageStore.get('dailyUsage');
    const azure = await usageStore.get('azureUsage');
    return {
      dailyAi: daily?.date === today ? daily : { date: today, characters: 0, tokens: 0 },
      monthlyAzure: azure?.month === month ? azure : { month, characters: 0 }
    };
  }

  function clearCache() {
    memoryCache.clear();
  }

  return {
    translate,
    batchTranslate,
    translateRichText,
    getUsage,
    clearCache
  };
}
