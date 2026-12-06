/* eslint-disable no-useless-escape */
// 语言列表与通用常量定义
const SUPPORTED_LANGUAGES = [
  { code: 'auto', name: '自动检测 (Auto Detect)' },
  { code: 'zh-CN', name: '简体中文 (Simplified Chinese)' },
  { code: 'zh-TW', name: '繁体中文 (Traditional Chinese)' },
  { code: 'en', name: '英语 (English)' },
  { code: 'id', name: '印尼语 (Indonesian)' },
  { code: 'ja', name: '日语 (Japanese)' },
  { code: 'ko', name: '韩语 (Korean)' },
  { code: 'fr', name: '法语 (French)' },
  { code: 'de', name: '德语 (German)' },
  { code: 'es', name: '西班牙语 (Spanish)' },
  { code: 'ru', name: '俄语 (Russian)' },
  { code: 'it', name: '意大利语 (Italian)' },
  { code: 'pt', name: '葡萄牙语 (Portuguese)' },
  { code: 'ar', name: '阿拉伯语 (Arabic)' },
  { code: 'vi', name: '越南语 (Vietnamese)' },
  { code: 'th', name: '泰语 (Thai)' }
];

const DEFAULT_CONFIG = {
  defaultEngine: 'google', // 'google' | 'deepseek' | 'channel:<id>'
  pageEngine: 'smart', // 网页、划词与快捷回复默认使用本地优先智能路由
  smartAiEngine: 'deepseek', // AI 渠道用于聊天俚语；可选 deepseek 或 channel:<id>
  smartStandardEngine: 'chrome-local', // 普通网页使用本地模型、Google 或 Azure
  smartGoogleFallback: true, // 仅智能路由允许将本地失败项发至 Google，可在设置中关闭
  uiLanguage: 'auto', // 'auto' | 'zh' | 'en'
  targetLang: 'zh-CN',
  sourceLang: 'auto',
  deepseekApiKey: '',
  azureApiKey: '',
  azureRegion: '',
  deepseekApiHost: 'https://api.deepseek.com',
  deepseekModel: 'deepseek-chat', // 'deepseek-chat' | 'deepseek-reasoner'
  deepseekCustomPrompt: '你是一名精通多语言的专业翻译官。请将给定的文本翻译成指定的目标语言。要求：准确、流畅、符合目标语言母语表达习惯，保留原文的情感与语气。仅输出最终翻译结果，不要输出任何解释、寒暄或额外的标记符号。',
  customChannels: [],
  showFloatingIcon: true,
  autoTranslateOnSelect: false,
  showFloatingBall: true, // 页面常驻悬浮图标/悬浮球
  pageTranslateMode: 'replace', // 'bilingual' (双语对照) | 'replace' (直接替换)
  alwaysTranslatePages: false, // 自动翻译每次打开或跳转的网页
  autoTranslateNewContent: true, // 动态加载内容/新消息自动翻译 (如 Discord 聊天)
  dailyUsageEnabled: true,
  dailyCharLimit: 200000,
  dailyTokenLimit: 100000,
  azureMonthlyCharLimit: 1800000,
  glossary: [] // 用户术语表：[{ source, target, site? }]，target 为空表示保持原文
};

function getEngineOptions(config, options = {}) {
  const channels = Array.isArray(config?.customChannels) ? config.customChannels : [];
  const engines = [
    { value: 'google', label: '谷歌翻译' },
    { value: 'azure', label: 'Azure Translator' },
    { value: 'deepseek', label: 'DeepSeek AI' },
    ...channels.filter(channel => channel && channel.id && channel.name).map(channel => ({
      value: `channel:${channel.id}`,
      label: channel.name
    }))
  ];
  if (options.includeLocal) {
    engines.unshift({ value: 'chrome-local', label: 'Chrome 本地翻译' });
    engines.unshift({ value: 'smart', label: '智能路由（网页省费/聊天增强）' });
  }
  return engines;
}

function getStandardTranslationEngine(config) {
  return ['chrome-local', 'google', 'azure'].includes(config?.smartStandardEngine)
    ? config.smartStandardEngine : 'chrome-local';
}

function isAIChatPage(hostname) {
  return /^(?:.*\.)?(?:discord\.com|discordapp\.com|x\.com|twitter\.com)$/.test(String(hostname || '').toLowerCase()) ||
    String(hostname || '').toLowerCase() === 'web.telegram.org';
}

function isAITranslationCandidate(text) {
  // Length and ordinary words such as token, wallet, alpha and yield do not
  // justify a paid request. Only explicit slang signals qualify for chat AI.
  return /\b(?:ngmi|wagmi|rekt|hodl|fud|fomo|degen|rug pull|to the moon)\b/i.test(text) ||
    /\b(?:gw|gue|benerin|gass|wkwk|tudey|gak|nggak)\b/i.test(text);
}

// Compact durations such as "1 mon 11d", "5 mon." or "2h 15m" are read as ordinary words when translated
// ("mon" → 周一 / 我的, "14 mon" → 14岁). Spell the units out before sending so every engine
// sees an unambiguous duration. Single-letter units count only in multi-part durations and in
// lower case, so a lone "3D" or "5m" (metres) is left alone.
const DURATION_UNITS = [
  ['year', /^(?:yrs?|years?)$/i, 'y'],
  ['month', /^(?:mos?|mons?|mths?|months?)$/i],
  ['week', /^(?:wks?|weeks?)$/i, 'w'],
  ['day', /^(?:days?)$/i, 'd'],
  ['hour', /^(?:hrs?|hours?)$/i, 'h'],
  ['minute', /^(?:mins?|minutes?)$/i, 'm'],
  ['second', /^(?:secs?|seconds?)$/i, 's']
];

function expandCompactDuration(text) {
  const source = String(text ?? '');
  // Abbreviations may carry a trailing period ("5 mon.", "3 hrs.").
  if (!/^\s*(?:\d+(?:\.\d+)?\s*[A-Za-z]+\.?[\s,]*)+$/.test(source)) return text;
  const parts = [...source.matchAll(/(\d+(?:\.\d+)?)\s*([A-Za-z]+)\.?/g)];
  const words = [];
  for (const [, amount, unit] of parts) {
    const match = DURATION_UNITS.find(([, pattern, letter]) => pattern.test(unit) || (parts.length > 1 && unit === letter));
    if (!match) return text;
    words.push(`${amount} ${match[0]}${Number(amount) === 1 ? '' : 's'}`);
  }
  return source.match(/^\s*/)[0] + words.join(' ') + source.match(/\s*$/)[0];
}

// Specifications and model numbers ("1x RTX 5090", "Xeon® E5-2673 v4", "32 GB", "26.5 GB/s")
// translate badly on their own ("GB" → 英国, "1x RTX 5090" → "1块RTX 5090显卡") and are usually
// meant to stay as written. Text made only of numbers, codes mixing letters and digits, acronyms,
// units and ®/™ names is left untranslated. Ordinary words ("Page 2", "124 ports") still translate.
const SPEC_UNITS = new Set(['s', 'ms', 'x', 'k', 'px', 'fps', 'bps', 'kbps', 'mbps', 'gbps', 'h', 'hr', 'hrs', 'min', 'mins']);

function isModelOrSpecText(text) {
  const source = String(text ?? '').trim();
  if (!/\d/.test(source) || !/\p{L}/u.test(source) || expandCompactDuration(source) !== source) return false;
  return source.split(/[\s,/|()[\]:;]+/).filter(Boolean).every(token =>
    /[®™]/.test(token) ||
    /^[^\p{L}]+$/u.test(token) ||
    (/\d/.test(token) && /^[A-Za-z\d.\-_+#]+$/.test(token)) ||
    /^[A-Z][A-Z\d_\-]{1,9}$/.test(token) ||
    /^(?=(?:[^A-Z]*[A-Z]){2})[A-Za-z]{2,10}$/.test(token) ||
    SPEC_UNITS.has(token.toLowerCase()));
}

// Standalone handles (@username, u/user, r/sub), URLs, emails, and bare domains (example.top)
// should stay verbatim instead of being transliterated or case-mangled by translation engines.
const BARE_DOMAIN_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|org|net|io|ai|co|dev|app|top|xyz|me|gg|tv|cc|cn|jp|uk|de|fr|kr|tw|hk|sg|us|ca|au|edu|gov|info|biz|site|tech|cloud|pro|live|news|blog|shop|store|online|link|page|so|sh|to|ly|fm|im|is|it|nl|se|ch|eu|vip|icu|win|fun|run|bot|lol|social|world|space|studio|design|games|finance|exchange|market|network|digital|systems|services|solutions|academy|agency|media|works|tools|zone|one|ink|art|pub|wiki|moe|bio|fyi)(?:\/[^\s]*)?$/;

function isNonTranslatableIdentifier(text) {
  const source = String(text ?? '').trim();
  if (!source || /\s/.test(source)) return false;
  if (/^@[\p{L}\p{N}_][\p{L}\p{N}_.-]{0,63}$/u.test(source)) return true;
  if (/^[ur]\/[A-Za-z0-9_-]{2,64}$/.test(source)) return true;
  if (/^(?:https?:\/\/|mailto:|www\.)\S+$/i.test(source)) return true;
  if (/^[^\s@]+@[^\s@]+\.[a-z]{2,24}$/i.test(source)) return true;
  return BARE_DOMAIN_PATTERN.test(source);
}

// User glossary, one entry per line: "原文 = 译文". An empty translation keeps the original text.
// An optional "example.com | " prefix limits the entry to that site and its subdomains.
// Lines starting with # are comments. Entries match whole text units, ignoring case.
const GLOSSARY_LIMIT = 300;
// chrome.storage.sync limits a single item to 8,192 bytes and all items to 102,400 bytes.
// Split larger glossaries across multiple sync keys while capping total glossary sync size.
const GLOSSARY_CHUNK_BYTES = 7500;
const GLOSSARY_MAX_BYTES = 65536;

function utf8ByteLength(value) {
  const str = String(value ?? '');
  let bytes = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length && (str.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      bytes += 4;
      i++;
    } else bytes += 3;
  }
  return bytes;
}

function splitGlossaryChunks(entries) {
  const list = Array.isArray(entries) ? entries : [];
  if (list.length === 0) {
    return { chunks: [[]], totalBytes: utf8ByteLength('glossary') + 2 };
  }
  const chunks = [];
  let current = [];
  let currentJsonBytes = 2;
  let totalBytes = 0;
  for (const entry of list) {
    const normalized = entry.site
      ? { source: entry.source, target: entry.target, site: entry.site }
      : { source: entry.source, target: entry.target };
    const itemBytes = utf8ByteLength(JSON.stringify(normalized));
    const keyName = chunks.length === 0 ? 'glossary' : `glossary:${chunks.length}`;
    const addedBytes = (current.length > 0 ? 1 : 0) + itemBytes;
    if (current.length > 0 && utf8ByteLength(keyName) + currentJsonBytes + addedBytes > GLOSSARY_CHUNK_BYTES) {
      totalBytes += utf8ByteLength(keyName) + currentJsonBytes;
      chunks.push(current);
      current = [entry];
      currentJsonBytes = 2 + itemBytes;
    } else {
      current.push(entry);
      currentJsonBytes += addedBytes;
    }
  }
  const lastKey = chunks.length === 0 ? 'glossary' : `glossary:${chunks.length}`;
  totalBytes += utf8ByteLength(lastKey) + currentJsonBytes;
  chunks.push(current);
  return { chunks, totalBytes };
}

function parseGlossary(text) {
  const entries = [];
  const errors = [];
  String(text ?? '').split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    let site = '';
    let body = line;
    const bar = line.indexOf('|');
    if (bar !== -1) {
      const candidate = line.slice(0, bar).trim();
      if (candidate.length <= 253 && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(candidate)) {
        site = candidate.toLowerCase();
        body = line.slice(bar + 1).trim();
      }
    }
    const equals = body.indexOf('=');
    const source = equals === -1 ? '' : body.slice(0, equals).trim();
    const target = equals === -1 ? '' : body.slice(equals + 1).trim();
    if (!source || source.length > 100 || target.length > 200) {
      errors.push(index + 1);
      return;
    }
    entries.push(site ? { source, target, site } : { source, target });
  });
  return { entries: entries.slice(0, GLOSSARY_LIMIT), errors, truncated: entries.length > GLOSSARY_LIMIT };
}

function formatGlossary(entries) {
  return (Array.isArray(entries) ? entries : [])
    .map(entry => `${entry.site ? `${entry.site} | ` : ''}${entry.source} = ${entry.target}`.trimEnd()).join('\n');
}

function findGlossaryEntry(text, hostname, entries) {
  if (!Array.isArray(entries) || entries.length === 0) return null;
  const key = String(text ?? '').trim().toLowerCase();
  const host = String(hostname || '').toLowerCase();
  let general = null;
  for (const entry of entries) {
    if (entry?.source?.toLowerCase() !== key) continue;
    if (!entry.site) general ??= entry;
    else if (host === entry.site || host.endsWith(`.${entry.site}`)) return entry; // site entries win
  }
  return general;
}

if (typeof globalThis !== 'undefined') {
  globalThis.SUPPORTED_LANGUAGES = SUPPORTED_LANGUAGES;
  globalThis.DEFAULT_CONFIG = DEFAULT_CONFIG;
  globalThis.getEngineOptions = getEngineOptions;
  globalThis.getStandardTranslationEngine = getStandardTranslationEngine;
  globalThis.isAIChatPage = isAIChatPage;
  globalThis.isAITranslationCandidate = isAITranslationCandidate;
  globalThis.expandCompactDuration = expandCompactDuration;
  globalThis.isModelOrSpecText = isModelOrSpecText;
  globalThis.isNonTranslatableIdentifier = isNonTranslatableIdentifier;
  globalThis.parseGlossary = parseGlossary;
  globalThis.formatGlossary = formatGlossary;
  globalThis.findGlossaryEntry = findGlossaryEntry;
  globalThis.splitGlossaryChunks = splitGlossaryChunks;
  globalThis.utf8ByteLength = utf8ByteLength;
  globalThis.GLOSSARY_LIMIT = GLOSSARY_LIMIT;
  globalThis.GLOSSARY_CHUNK_BYTES = GLOSSARY_CHUNK_BYTES;
  globalThis.GLOSSARY_MAX_BYTES = GLOSSARY_MAX_BYTES;
}
