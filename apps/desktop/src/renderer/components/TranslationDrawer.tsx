import {
  memo,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type CompositionEvent,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import {
  ArrowRightLeft,
  Check,
  ClipboardPaste,
  Copy,
  Download,
  Eraser,
  Languages,
  Search,
  Send,
  Settings2,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type {
  ClaudeDeckBridgeApi,
  Profile,
  ProfileTranslationStreamSnapshot,
  RuntimeInstanceInfo,
  TranslatedStreamBlock,
  TranslationSettings,
  TranslationStateSnapshot,
  TranslationSurface,
  UpdateTranslationSettingsInput,
} from '@claudedeck/shared';
import { copyConsoleTextToClipboard } from '../bridge/clipboard.js';
import { getBridgeApi } from '../bridge/mock-bridge.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { ModalDialog } from './ModalDialog.js';

export function formatBridgeErrorMessage(err: unknown, fallback = 'Unknown error'): string {
  const raw =
    err instanceof Error
      ? err.message
      : err === null || err === undefined
        ? ''
        : String(err);
  const stripped = raw
    .replace(/^(?:Error:\s*)*Error invoking remote method ['"][^'"]+['"]:\s*/i, '')
    .replace(/^(?:Error:\s*)+/i, '')
    .replace(/\s*\r?\n\s*/g, ' ')
    .trim();
  const normalized = stripped || fallback;
  return normalized.length > 360 ? `${normalized.slice(0, 357)}...` : normalized;
}

export interface TranslationDrawerProps {
  profileId: string;
  profileName?: string;
  surface: TranslationSurface;
  api: ClaudeDeckBridgeApi;
  /** Optional callback to send/paste translated English text into the target surface (e.g., VNC guest paste). */
  onSendTranslatedInput?: (englishText: string, submit?: boolean) => void | Promise<void>;
  /** Optional callback to trigger selection copy (Ctrl+C) on the paired VNC desktop for output translation. */
  onCaptureVncSelection?: () => void | Promise<void>;
  /** Enables real-time debounced zh -> en preview while typing AND single-Enter dispatch when paired with a target. */
  autoLiveInputTranslate?: boolean;
  /** Tailored split-screen I/O control mode for driving Claude Desktop on the left VNC window. */
  vncControlMode?: boolean;
  /** Minimalist model conversation output-only mode (no input composer; clean translated reply feed). */
  outputOnlyMode?: boolean;
  /** Optional callback to re-align split-screen workspace bounds from the minimalist header. */
  onAlignSplit?: () => void;
  /** Compact layout for VNC bar or 360px companion window. */
  compact?: boolean;
  /** Allow opening the full Translation Engine & Quota Settings modal (default true in console, false in popout/companion). */
  allowSettingsModal?: boolean;
  /** Optional callback notifying parent whenever the internal Settings ModalDialog opens or closes. */
  onSettingsModalOpenChange?: (open: boolean) => void;
}

export interface TranslatorCompanionViewProps {
  profileId: string;
}

const CJK_REGEX = /[\u3400-\u9fff]/;
const COLOR_SCHEME_STORAGE_KEY = 'claudedeck:color-scheme';
const IME_POST_COMPOSITION_GUARD_MS = 40;

function syncCompanionColorSchemeFromStorage(): void {
  if (typeof document === 'undefined' || !document.head) {
    return;
  }
  let raw: string | null = null;
  try {
    raw =
      typeof window !== 'undefined' ? window.localStorage?.getItem(COLOR_SCHEME_STORAGE_KEY) : null;
  } catch {
    raw = null;
  }
  let meta = document.head.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) {
    meta = document.createElement('meta');
    meta.name = 'color-scheme';
    document.head.appendChild(meta);
  }
  meta.content = raw === 'light' ? 'light' : raw === 'dark' ? 'dark' : 'light dark';
}

function createFallbackTranslationState(): TranslationStateSnapshot {
  const nowIso = new Date().toISOString();
  return {
    settings: {
      enabled: true,
      inputEnabled: true,
      outputEnabled: true,
      engine: 'google',
      autoSendAfterTranslate: false,
      isolatedSidePanelOpen: true,
      allowLocalOllama: true,
      deepseekApiHost: 'https://api.deepseek.com',
      deepseekModel: 'deepseek-chat',
      deepseekCustomPrompt: '',
      ollamaApiHost: 'http://127.0.0.1:11434/v1',
      ollamaModel: 'qwen2.5:7b',
      deeplApiHost: '',
      azureRegion: '',
      azureMonthlyCharLimit: 1_800_000,
      dailyUsageEnabled: true,
      dailyCharLimit: 200_000,
      dailyTokenLimit: 100_000,
      glossaryText: '',
      customChannels: [],
      externalCorePath: null,
    },
    secretPresence: {
      hasDeepseekApiKey: false,
      hasDeeplApiKey: false,
      hasAzureApiKey: false,
      hasOllamaApiKey: false,
    },
    coreInfo: {
      source: 'bundled-fallback',
      displayPath: 'builtin://translation-core',
      loadedAt: nowIso,
    },
    usage: {
      dailyAi: {
        date: nowIso.slice(0, 10),
        characters: 0,
        tokens: 0,
      },
      monthlyAzure: {
        month: nowIso.slice(0, 7),
        characters: 0,
      },
    },
  };
}

function getSurfaceLabel(
  surface: TranslationSurface,
  t: (zh: string, en: string) => string,
): string {
  switch (surface) {
    case 'vnc':
      return 'Claude Desktop VNC';
    case 'isolated-web':
      return t('claude.ai 独立窗口', 'claude.ai Window');
    case 'claude-code':
      return t('Claude Code 旁路', 'Claude Code Sidecar');
    case 'manual':
      return t('手动翻译台', 'Manual Translator');
  }
}

function getEngineLabel(
  engine: string,
  settings: TranslationSettings,
  t: (zh: string, en: string) => string,
): string {
  switch (engine) {
    case 'google':
      return t('Google 双端点', 'Google Dual-Endpoint');
    case 'deepseek':
      return 'DeepSeek AI';
    case 'ollama':
      return 'Local Ollama';
    case 'deepl':
      return 'DeepL';
    case 'azure':
      return 'Azure';
    default: {
      const custom = settings.customChannels.find((ch) => ch.id === engine);
      return custom ? custom.name : engine;
    }
  }
}

function renderInlineCodeSegments(line: string, keyPrefix: string): ReactNode[] {
  const normalizedBold = line.replace(/＊＊([^＊\n]+)＊＊/g, '**$1**');
  const tokens = normalizedBold.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/g);
  return tokens.map((segment, idx) => {
    if (segment.length >= 2 && segment.startsWith('`') && segment.endsWith('`')) {
      return (
        <code
          key={`${keyPrefix}-ic-${idx}`}
          className="mono"
          style={{
            padding: '0.08rem 0.32rem',
            borderRadius: '4px',
            background: 'var(--bg-control)',
            fontSize: '0.87em',
          }}
        >
          {segment.slice(1, -1)}
        </code>
      );
    }
    if (segment.length >= 4 && segment.startsWith('**') && segment.endsWith('**')) {
      return (
        <strong key={`${keyPrefix}-bd-${idx}`} style={{ fontWeight: 650 }}>
          {segment.slice(2, -2)}
        </strong>
      );
    }
    return <span key={`${keyPrefix}-tx-${idx}`}>{segment}</span>;
  });
}

function renderStructuredProseBlock(prose: string, keyPrefix: string): ReactNode {
  const lines = prose.replace(/\r\n/g, '\n').split('\n');
  const elements: ReactNode[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed) {
      if (elements.length > 0 && i < lines.length - 1) {
        elements.push(<div key={`${keyPrefix}-sp-${i}`} style={{ blockSize: '0.35rem' }} />);
      }
      continue;
    }
    const headingMatch = /^([#＃]{1,4})\s*(.+)$/.exec(trimmed);
    if (headingMatch) {
      const level = headingMatch[1]!.length;
      elements.push(
        <div
          key={`${keyPrefix}-hd-${i}`}
          className="translation-md-heading"
          style={{
            fontWeight: 650,
            fontSize: level <= 2 ? '0.94rem' : '0.88rem',
            marginTop: elements.length > 0 ? '0.35rem' : 0,
            marginBottom: '0.1rem',
            lineHeight: 1.4,
          }}
        >
          {renderInlineCodeSegments(headingMatch[2]!, `${keyPrefix}-hd-${i}`)}
        </div>,
      );
      continue;
    }
    const bulletMatch = /^(?:[-*•])\s+(.+)$/.exec(trimmed);
    if (bulletMatch) {
      elements.push(
        <div
          key={`${keyPrefix}-ul-${i}`}
          className="translation-md-list-item"
          style={{ display: 'flex', alignItems: 'baseline', gap: '0.42rem', lineHeight: 1.58 }}
        >
          <span aria-hidden="true" style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
            •
          </span>
          <span style={{ minInlineSize: 0, flex: 1 }}>
            {renderInlineCodeSegments(bulletMatch[1]!, `${keyPrefix}-ul-${i}`)}
          </span>
        </div>,
      );
      continue;
    }
    const orderedMatch = /^(\d+\.)\s+(.+)$/.exec(trimmed);
    if (orderedMatch) {
      elements.push(
        <div
          key={`${keyPrefix}-ol-${i}`}
          className="translation-md-list-item"
          style={{ display: 'flex', alignItems: 'baseline', gap: '0.42rem', lineHeight: 1.58 }}
        >
          <span
            className="mono"
            style={{
              color: 'var(--text-muted)',
              fontSize: '0.82em',
              fontVariantNumeric: 'tabular-nums',
              flexShrink: 0,
            }}
          >
            {orderedMatch[1]}
          </span>
          <span style={{ minInlineSize: 0, flex: 1 }}>
            {renderInlineCodeSegments(orderedMatch[2]!, `${keyPrefix}-ol-${i}`)}
          </span>
        </div>,
      );
      continue;
    }
    elements.push(
      <div
        key={`${keyPrefix}-ln-${i}`}
        style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', lineHeight: 1.6 }}
      >
        {renderInlineCodeSegments(rawLine, `${keyPrefix}-ln-${i}`)}
      </div>,
    );
  }
  return (
    <div
      key={keyPrefix}
      className="translation-drawer__prose"
      style={{ display: 'flex', flexDirection: 'column', gap: '0.18rem' }}
    >
      {elements}
    </div>
  );
}

/**
 * Safely formats translated markdown-like text into React elements, preserving
 * headings, lists, bold spans, fenced `<pre><code>` blocks, and inline `` `code` `` spans
 * with zero raw HTML injection.
 */
function renderFormattedTranslatedContent(text: string): ReactNode {
  if (!text) {
    return null;
  }
  const fenceRegex = /```([a-zA-Z0-9_-]*)\n?([\s\S]*?)```/g;
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let segmentIndex = 0;

  while ((match = fenceRegex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      const prose = text.slice(lastIndex, match.index);
      nodes.push(renderStructuredProseBlock(prose, `prose-${segmentIndex}`));
      segmentIndex += 1;
    }
    const lang = match[1] ?? '';
    const codeBody = (match[2] ?? '').replace(/\n$/, '');
    nodes.push(
      <pre
        key={`code-${segmentIndex}`}
        className="translation-drawer__code mono"
        data-lang={lang || undefined}
        style={{
          margin: '0.35rem 0',
          padding: '0.5rem 0.65rem',
          borderRadius: '6px',
          background: 'var(--bg-inset)',
          border: '1px solid var(--border-subtle)',
          overflowX: 'auto',
          fontSize: '0.78rem',
          lineHeight: 1.45,
        }}
      >
        <code>{codeBody}</code>
      </pre>,
    );
    segmentIndex += 1;
    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < text.length) {
    const trailing = text.slice(lastIndex);
    nodes.push(renderStructuredProseBlock(trailing, `prose-${segmentIndex}`));
  }

  return nodes;
}

async function readClipboardForTranslation(
  api: Partial<ClaudeDeckBridgeApi>,
  profileId: string,
): Promise<string | null> {
  if (typeof window !== 'undefined' && typeof window.claudedeck?.readClipboardText === 'function') {
    try {
      return await window.claudedeck.readClipboardText({ userInitiated: true, profileId });
    } catch {
      // Fall through to api / navigator fallback
    }
  }
  if (typeof api.readClipboardText === 'function') {
    try {
      return await api.readClipboardText({ userInitiated: true, profileId });
    } catch {
      // Fall through to Web Clipboard API
    }
  }
  if (typeof navigator !== 'undefined' && typeof navigator.clipboard?.readText === 'function') {
    try {
      return await navigator.clipboard.readText();
    } catch {
      return null;
    }
  }
  return null;
}

interface SettingsFormState {
  enabled: boolean;
  inputEnabled: boolean;
  outputEnabled: boolean;
  autoSendAfterTranslate: boolean;
  isolatedSidePanelOpen: boolean;
  allowLocalOllama: boolean;
  engine: string;
  deepseekApiHost: string;
  deepseekModel: string;
  deepseekApiKey: string;
  ollamaApiHost: string;
  ollamaModel: string;
  deeplApiHost: string;
  deeplApiKey: string;
  azureRegion: string;
  azureApiKey: string;
  dailyCharLimit: string;
  dailyTokenLimit: string;
  glossaryText: string;
}

function buildSettingsFormState(settings: TranslationSettings): SettingsFormState {
  return {
    enabled: settings.enabled,
    inputEnabled: settings.inputEnabled,
    outputEnabled: settings.outputEnabled,
    autoSendAfterTranslate: settings.autoSendAfterTranslate,
    isolatedSidePanelOpen: settings.isolatedSidePanelOpen,
    allowLocalOllama: settings.allowLocalOllama,
    engine: settings.engine,
    deepseekApiHost: settings.deepseekApiHost,
    deepseekModel: settings.deepseekModel,
    deepseekApiKey: '',
    ollamaApiHost: settings.ollamaApiHost,
    ollamaModel: settings.ollamaModel,
    deeplApiHost: settings.deeplApiHost,
    deeplApiKey: '',
    azureRegion: settings.azureRegion,
    azureApiKey: '',
    dailyCharLimit: String(settings.dailyCharLimit),
    dailyTokenLimit: String(settings.dailyTokenLimit),
    glossaryText: settings.glossaryText,
  };
}

export const TranslationDrawer = memo(function TranslationDrawer({
  profileId,
  profileName,
  surface,
  api,
  onSendTranslatedInput,
  onCaptureVncSelection,
  autoLiveInputTranslate = false,
  vncControlMode = false,
  outputOnlyMode = false,
  onAlignSplit,
  compact = false,
  allowSettingsModal = true,
  onSettingsModalOpenChange,
}: TranslationDrawerProps) {
  const { t } = useUiLanguage();
  const safeApi = useMemo(() => api as Partial<ClaudeDeckBridgeApi>, [api]);

  const [translationState, setTranslationState] = useState<TranslationStateSnapshot>(() =>
    createFallbackTranslationState(),
  );
  const [blocks, setBlocks] = useState<TranslatedStreamBlock[]>([]);
  const [composerText, setComposerText] = useState('');
  const [stagedPreview, setStagedPreview] = useState<string | null>(null);
  const [livePreview, setLivePreview] = useState<{ source: string; english: string } | null>(null);
  const [compositionEndTick, setCompositionEndTick] = useState(0);
  const [autoSubmitInGuest, setAutoSubmitInGuest] = useState(true);
  const [busyAction, setBusyAction] = useState<'input' | 'output' | 'paste' | 'clear' | null>(null);
  const [feedback, setFeedback] = useState<string>('');
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [copiedBlockId, setCopiedBlockId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [exportingHistory, setExportingHistory] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [settingsForm, setSettingsForm] = useState<SettingsFormState>(() =>
    buildSettingsFormState(createFallbackTranslationState().settings),
  );

  const isComposingRef = useRef(false);
  const lastCompositionEndAtRef = useRef(-Infinity);
  const reqSeqRef = useRef(0);
  const livePreviewSeqRef = useRef(0);
  const livePreviewRef = useRef<{ source: string; english: string } | null>(null);
  livePreviewRef.current = livePreview;
  const feedbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const streamListRef = useRef<HTMLDivElement | null>(null);
  const onSettingsModalOpenChangeRef = useRef(onSettingsModalOpenChange);
  onSettingsModalOpenChangeRef.current = onSettingsModalOpenChange;

  const effectiveSettingsModalOpen = Boolean(allowSettingsModal && settingsOpen);

  useEffect(() => {
    onSettingsModalOpenChangeRef.current?.(effectiveSettingsModalOpen);
  }, [effectiveSettingsModalOpen]);

  useEffect(() => {
    return () => {
      onSettingsModalOpenChangeRef.current?.(false);
    };
  }, []);

  const composerId = useId();
  const engineSelectId = useId();
  const deepseekHostId = useId();
  const deepseekModelId = useId();
  const deepseekKeyId = useId();
  const ollamaHostId = useId();
  const ollamaModelId = useId();
  const deeplKeyId = useId();
  const deeplHostId = useId();
  const azureRegionId = useId();
  const azureKeyId = useId();
  const dailyCharId = useId();
  const dailyTokenId = useId();
  const glossaryId = useId();

  const announceFeedback = useCallback((message: string) => {
    if (feedbackTimerRef.current !== null) {
      globalThis.clearTimeout(feedbackTimerRef.current);
    }
    setFeedback(message);
    feedbackTimerRef.current = globalThis.setTimeout(() => {
      feedbackTimerRef.current = null;
      setFeedback('');
    }, 3200);
  }, []);

  useEffect(() => {
    return () => {
      if (feedbackTimerRef.current !== null) {
        globalThis.clearTimeout(feedbackTimerRef.current);
      }
      if (copiedTimerRef.current !== null) {
        globalThis.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const refreshData = useCallback(
    async (options?: { silent?: boolean }) => {
      const reqId = ++reqSeqRef.current;
      const getStateFn =
        typeof safeApi.getTranslationState === 'function'
          ? safeApi.getTranslationState.bind(api)
          : null;
      const getStreamFn =
        typeof safeApi.getProfileTranslationStream === 'function' && profileId
          ? safeApi.getProfileTranslationStream.bind(api)
          : null;

      if (!getStateFn && !getStreamFn) {
        return;
      }

      try {
        const [nextState, nextStream] = await Promise.all([
          getStateFn ? getStateFn() : Promise.resolve<TranslationStateSnapshot | null>(null),
          getStreamFn
            ? getStreamFn(profileId)
            : Promise.resolve<ProfileTranslationStreamSnapshot | null>(null),
        ]);
        if (reqId !== reqSeqRef.current) {
          return;
        }
        if (nextState) {
          setTranslationState(nextState);
        }
        if (nextStream) {
          setBlocks(nextStream.blocks);
        }
        if (!options?.silent) {
          setErrorBanner(null);
        }
      } catch (err) {
        if (reqId !== reqSeqRef.current || options?.silent) {
          return;
        }
        setErrorBanner(formatBridgeErrorMessage(err, 'Failed to load translation state'));
      }
    },
    [api, profileId, safeApi.getProfileTranslationStream, safeApi.getTranslationState],
  );

  useEffect(() => {
    setStagedPreview(null);
    setSearchQuery('');
    livePreviewSeqRef.current += 1;
    setLivePreview(null);
    void refreshData({ silent: false });
    return () => {
      reqSeqRef.current += 1;
      livePreviewSeqRef.current += 1;
    };
  }, [profileId, refreshData]);

  // Subscribe to live state/stream updates with microtask coalescing for real-time streaming blocks
  useEffect(() => {
    const subscribe = (
      api as { onStateChanged?: (listener: () => void) => (() => void) | void }
    ).onStateChanged;
    if (typeof subscribe !== 'function') {
      return;
    }

    let unmounted = false;
    let scheduled = false;
    let inFlight = false;
    let rerunNeeded = false;

    const flushSilentRefresh = async () => {
      scheduled = false;
      if (unmounted) return;
      if (inFlight) {
        rerunNeeded = true;
        return;
      }
      inFlight = true;
      try {
        do {
          rerunNeeded = false;
          await refreshData({ silent: true });
        } while (rerunNeeded && !unmounted);
      } finally {
        inFlight = false;
      }
    };

    const unsubscribe = subscribe(() => {
      if (unmounted) return;
      if (inFlight) {
        rerunNeeded = true;
        return;
      }
      if (scheduled) return;
      scheduled = true;
      queueMicrotask(() => {
        void flushSilentRefresh();
      });
    });

    return () => {
      unmounted = true;
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [api, refreshData]);

  const baseBlocks = useMemo(
    () => (outputOnlyMode ? blocks.filter((b) => b.direction === 'output') : blocks),
    [blocks, outputOnlyMode],
  );

  const displayedBlocks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return baseBlocks;
    }
    return baseBlocks.filter(
      (b) =>
        b.translatedText.toLowerCase().includes(q) ||
        b.originalText.toLowerCase().includes(q),
    );
  }, [baseBlocks, searchQuery]);

  // Keep scrollable stream pinned near bottom when new blocks stream in (unless actively filtering)
  useEffect(() => {
    if (searchQuery.trim().length > 0) return;
    const el = streamListRef.current;
    if (!el || displayedBlocks.length === 0) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    if (distanceFromBottom < 140) {
      el.scrollTop = el.scrollHeight;
    }
  }, [displayedBlocks, searchQuery]);

  const { settings, secretPresence, coreInfo, usage } = translationState;

  // Real-time debounced (350ms) Chinese -> English live preview when autoLiveInputTranslate or VNC surface is active
  useEffect(() => {
    const trimmed = composerText.trim();
    const livePreviewEnabled =
      (autoLiveInputTranslate || surface === 'vnc') &&
      settings.enabled &&
      settings.inputEnabled &&
      typeof safeApi.translateText === 'function';

    if (!livePreviewEnabled || !trimmed || !CJK_REGEX.test(trimmed)) {
      livePreviewSeqRef.current += 1;
      if (livePreviewRef.current !== null) {
        setLivePreview(null);
      }
      return;
    }

    if (isComposingRef.current) {
      return;
    }

    if (livePreviewRef.current?.source === trimmed) {
      return;
    }

    const seq = ++livePreviewSeqRef.current;
    const rawSlice = composerText.slice(0, 64 * 1024);
    const timer = globalThis.setTimeout(() => {
      if (isComposingRef.current || seq !== livePreviewSeqRef.current) {
        return;
      }
      void safeApi
        .translateText!({
          profileId,
          text: rawSlice,
          direction: 'input',
          surface,
          recordInStream: false,
        })
        .then((res) => {
          if (seq !== livePreviewSeqRef.current) {
            return;
          }
          if (res.text && res.text.trim().length > 0) {
            setLivePreview({ source: trimmed, english: res.text });
          }
        })
        .catch(() => {
          // Non-fatal live preview error
        });
    }, 350);

    return () => {
      globalThis.clearTimeout(timer);
    };
  }, [
    autoLiveInputTranslate,
    composerText,
    compositionEndTick,
    profileId,
    safeApi,
    settings.enabled,
    settings.inputEnabled,
    surface,
  ]);

  const deliverOrCopyEnglish = useCallback(
    async (englishText: string, translatedFromCjk = false) => {
      livePreviewSeqRef.current += 1;
      if (onSendTranslatedInput) {
        if (vncControlMode) {
          await onSendTranslatedInput(englishText, autoSubmitInGuest);
          announceFeedback(
            translatedFromCjk
              ? autoSubmitInGuest
                ? t(
                    '已自动译为英文并发往 Claude Desktop',
                    'Auto-translated to English & sent to Claude Desktop',
                  )
                : t(
                    '已自动译为英文并填入 Claude Desktop 输入框',
                    'Auto-translated to English & pasted into Claude Desktop input',
                  )
              : autoSubmitInGuest
                ? t('已发往 Claude Desktop', 'Sent English prompt to Claude Desktop')
                : t(
                    '已填入 Claude Desktop 输入框',
                    'Pasted English prompt into Claude Desktop input',
                  ),
          );
        } else {
          await onSendTranslatedInput(englishText);
          announceFeedback(t('已发送英文提示词到目标会话', 'Sent English prompt to target session'));
        }
      } else {
        await copyConsoleTextToClipboard(englishText);
        announceFeedback(t('已复制英文提示词', 'Copied English prompt'));
      }
      setComposerText('');
      setStagedPreview(null);
      setLivePreview(null);
    },
    [announceFeedback, autoSubmitInGuest, onSendTranslatedInput, t, vncControlMode],
  );

  const handleTranslateInputOrDispatch = useCallback(
    async (forceTranslate = false) => {
      const rawText = composerText;
      const trimmed = rawText.trim();
      if (!trimmed || busyAction !== null) {
        return;
      }
      setErrorBanner(null);

      // VNC split-screen companion control mode: single-Enter / button translates CJK & dispatches immediately
      if (vncControlMode) {
        livePreviewSeqRef.current += 1;
        const hasCjk = CJK_REGEX.test(trimmed);
        if (!hasCjk || typeof safeApi.translateText !== 'function') {
          try {
            await deliverOrCopyEnglish(rawText, false);
          } catch (err) {
            setErrorBanner(
              formatBridgeErrorMessage(err, t('发送英文提示词失败', 'Failed to send English prompt')),
            );
          }
          return;
        }

        setBusyAction('input');
        try {
          const res = await safeApi.translateText({
            profileId,
            text: rawText.slice(0, 64 * 1024),
            direction: 'input',
            surface,
          });
          const nextEnglish = res.text || rawText;
          await deliverOrCopyEnglish(nextEnglish, true);
          await refreshData({ silent: true });
        } catch (err) {
          setErrorBanner(
            formatBridgeErrorMessage(err, t('中译英失败', 'Failed to translate input')),
          );
        } finally {
          setBusyAction(null);
        }
        return;
      }

      const isAlreadyStaged = stagedPreview !== null && trimmed === stagedPreview;
      const shouldTranslate =
        !isAlreadyStaged &&
        typeof safeApi.translateText === 'function' &&
        (forceTranslate || CJK_REGEX.test(trimmed));

      if (!shouldTranslate) {
        try {
          await deliverOrCopyEnglish(rawText, false);
        } catch (err) {
          setErrorBanner(
            formatBridgeErrorMessage(err, t('发送英文提示词失败', 'Failed to send English prompt')),
          );
        }
        return;
      }

      livePreviewSeqRef.current += 1;
      setBusyAction('input');
      try {
        const res = await safeApi.translateText!({
          profileId,
          text: rawText.slice(0, 64 * 1024),
          direction: 'input',
          surface,
        });
        const nextEnglish = res.text || rawText;
        const shouldDirectSend = Boolean(
          settings.autoSendAfterTranslate || (autoLiveInputTranslate && onSendTranslatedInput),
        );
        if (shouldDirectSend) {
          await deliverOrCopyEnglish(nextEnglish, true);
        } else {
          setComposerText(nextEnglish);
          setStagedPreview(nextEnglish.trim());
          setLivePreview(null);
          announceFeedback(
            t(
              '已生成英文预览：再按 Enter 复制/发送，编辑可重译',
              'English preview ready: press Enter again to copy/send, or edit to re-translate',
            ),
          );
        }
        await refreshData({ silent: true });
      } catch (err) {
        setErrorBanner(
          formatBridgeErrorMessage(err, t('中译英失败', 'Failed to translate input')),
        );
      } finally {
        setBusyAction(null);
      }
    },
    [
      announceFeedback,
      autoLiveInputTranslate,
      busyAction,
      composerText,
      deliverOrCopyEnglish,
      onSendTranslatedInput,
      profileId,
      refreshData,
      safeApi,
      settings.autoSendAfterTranslate,
      stagedPreview,
      surface,
      t,
      vncControlMode,
    ],
  );

  const handleTranslateOutputText = useCallback(
    async (sourceText: string, mode: 'output' | 'paste') => {
      const trimmed = sourceText.trim();
      if (!trimmed || busyAction !== null) {
        return;
      }
      if (typeof safeApi.translateText !== 'function') {
        setErrorBanner(t('当前桥接环境未启用翻译通道。', 'Translation bridge API is unavailable.'));
        return;
      }
      setErrorBanner(null);
      setBusyAction(mode);
      try {
        await safeApi.translateText({
          profileId,
          text: sourceText.slice(0, 64 * 1024),
          direction: 'output',
          surface,
        });
        if (mode === 'output') {
          livePreviewSeqRef.current += 1;
          setComposerText('');
          setStagedPreview(null);
          setLivePreview(null);
        }
        announceFeedback(t('已译为中文并加入记录流', 'Translated to Chinese in stream'));
        await refreshData({ silent: true });
      } catch (err) {
        setErrorBanner(
          formatBridgeErrorMessage(err, t('英译中失败', 'Failed to translate output')),
        );
      } finally {
        setBusyAction(null);
      }
    },
    [announceFeedback, busyAction, profileId, refreshData, safeApi, surface, t],
  );

  const handlePasteAndTranslateOutput = useCallback(async () => {
    if (busyAction !== null) return;
    setErrorBanner(null);
    const clipText = await readClipboardForTranslation(safeApi, profileId);
    if (!clipText || !clipText.trim()) {
      announceFeedback(t('剪贴板为空或无法读取文本', 'Clipboard is empty or unavailable'));
      return;
    }
    await handleTranslateOutputText(clipText, 'paste');
  }, [announceFeedback, busyAction, handleTranslateOutputText, profileId, safeApi, t]);

  const handleCaptureVncSelection = useCallback(async () => {
    if (!onCaptureVncSelection || busyAction !== null) {
      return;
    }
    setErrorBanner(null);
    try {
      await onCaptureVncSelection();
      announceFeedback(
        t(
          '已请求抓取左侧 Claude Desktop 选中文本并自动译为中文...',
          'Requested selection capture from Claude Desktop for Chinese translation...',
        ),
      );
    } catch (err) {
      setErrorBanner(
        formatBridgeErrorMessage(err, t('抓取选中内容失败', 'Failed to capture selection')),
      );
    }
  }, [announceFeedback, busyAction, onCaptureVncSelection, t]);

  const handleClearStream = useCallback(async () => {
    if (busyAction !== null) return;
    setBusyAction('clear');
    setErrorBanner(null);
    try {
      if (typeof safeApi.clearProfileTranslationStream === 'function') {
        await safeApi.clearProfileTranslationStream(profileId, false);
      }
      setBlocks([]);
      announceFeedback(t('已清空当前环境翻译记录', 'Cleared profile translation stream'));
    } catch (err) {
      setErrorBanner(
        formatBridgeErrorMessage(err, t('清空翻译记录失败', 'Failed to clear translation stream')),
      );
    } finally {
      setBusyAction(null);
    }
  }, [announceFeedback, busyAction, profileId, safeApi, t]);

  const handleExportHistory = useCallback(async () => {
    if (exportingHistory || typeof safeApi.exportTranslationHistory !== 'function') {
      return;
    }
    setExportingHistory(true);
    setErrorBanner(null);
    try {
      const res = await safeApi.exportTranslationHistory({
        profileId,
        query: searchQuery,
        format: 'markdown',
        saveToDisk: true,
      });
      if (res.saved) {
        announceFeedback(
          t(
            `已导出 ${res.matchedCount} 条双语记录 (Markdown)`,
            `Exported ${res.matchedCount} bilingual entries (Markdown)`,
          ),
        );
      } else {
        announceFeedback(t('已取消导出保存', 'Export cancelled'));
      }
    } catch (err) {
      setErrorBanner(
        formatBridgeErrorMessage(err, t('导出翻译记录失败', 'Failed to export history')),
      );
    } finally {
      setExportingHistory(false);
    }
  }, [announceFeedback, exportingHistory, profileId, safeApi, searchQuery, t]);

  const handleCopyBlock = useCallback(
    async (block: TranslatedStreamBlock) => {
      const payload = block.translatedText || block.originalText;
      if (!payload) return;
      try {
        await copyConsoleTextToClipboard(payload);
        setCopiedBlockId(block.id);
        if (copiedTimerRef.current !== null) {
          globalThis.clearTimeout(copiedTimerRef.current);
        }
        copiedTimerRef.current = globalThis.setTimeout(() => {
          copiedTimerRef.current = null;
          setCopiedBlockId((prev) => (prev === block.id ? null : prev));
        }, 2000);
        announceFeedback(t('已复制译文', 'Copied translation'));
      } catch (err) {
        setErrorBanner(
          formatBridgeErrorMessage(err, t('复制译文失败', 'Failed to copy translation')),
        );
      }
    },
    [announceFeedback, t],
  );

  const handleComposerCompositionStart = () => {
    isComposingRef.current = true;
  };

  const handleComposerCompositionEnd = (_e: CompositionEvent<HTMLTextAreaElement>) => {
    isComposingRef.current = false;
    lastCompositionEndAtRef.current = Date.now();
    setCompositionEndTick((n) => n + 1);
  };

  const handleComposerChange = (e: ChangeEvent<HTMLTextAreaElement>) => {
    const nextValue = e.target.value;
    setComposerText(nextValue);
    setStagedPreview(null);
    const trimmed = nextValue.trim();
    if (!trimmed || !CJK_REGEX.test(trimmed)) {
      livePreviewSeqRef.current += 1;
      setLivePreview(null);
    }
  };

  const handleComposerKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key !== 'Enter' || e.shiftKey) {
      return;
    }
    e.preventDefault();
    if (
      isComposingRef.current ||
      e.nativeEvent.isComposing ||
      e.keyCode === 229 ||
      Date.now() - lastCompositionEndAtRef.current <= IME_POST_COMPOSITION_GUARD_MS
    ) {
      return;
    }
    void handleTranslateInputOrDispatch(false);
  };

  const openSettingsModal = () => {
    setSettingsForm(buildSettingsFormState(settings));
    setSettingsError(null);
    setSettingsOpen(true);
  };

  const handleSaveSettings = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (savingSettings) return;
    if (typeof safeApi.updateTranslationSettings !== 'function') {
      setSettingsOpen(false);
      return;
    }

    const parsedDailyChars = Number.parseInt(settingsForm.dailyCharLimit, 10);
    const parsedDailyTokens = Number.parseInt(settingsForm.dailyTokenLimit, 10);
    const dailyCharLimit = Number.isFinite(parsedDailyChars)
      ? Math.max(1000, Math.min(50_000_000, parsedDailyChars))
      : settings.dailyCharLimit;
    const dailyTokenLimit = Number.isFinite(parsedDailyTokens)
      ? Math.max(1000, Math.min(50_000_000, parsedDailyTokens))
      : settings.dailyTokenLimit;

    const payload: UpdateTranslationSettingsInput = {
      enabled: settingsForm.enabled,
      inputEnabled: settingsForm.inputEnabled,
      outputEnabled: settingsForm.outputEnabled,
      autoSendAfterTranslate: settingsForm.autoSendAfterTranslate,
      isolatedSidePanelOpen: settingsForm.isolatedSidePanelOpen,
      allowLocalOllama: settingsForm.allowLocalOllama,
      engine: settingsForm.engine,
      deepseekApiHost: settingsForm.deepseekApiHost.trim(),
      deepseekModel: settingsForm.deepseekModel.trim(),
      ollamaApiHost: settingsForm.ollamaApiHost.trim(),
      ollamaModel: settingsForm.ollamaModel.trim(),
      deeplApiHost: settingsForm.deeplApiHost.trim(),
      azureRegion: settingsForm.azureRegion.trim(),
      dailyCharLimit,
      dailyTokenLimit,
      glossaryText: settingsForm.glossaryText,
    };

    if (settingsForm.deepseekApiKey.trim().length > 0) {
      payload.deepseekApiKey = settingsForm.deepseekApiKey.trim();
    }
    if (settingsForm.deeplApiKey.trim().length > 0) {
      payload.deeplApiKey = settingsForm.deeplApiKey.trim();
    }
    if (settingsForm.azureApiKey.trim().length > 0) {
      payload.azureApiKey = settingsForm.azureApiKey.trim();
    }

    setSavingSettings(true);
    setSettingsError(null);
    try {
      const updated = await safeApi.updateTranslationSettings(payload);
      setTranslationState(updated);
      setSettingsOpen(false);
      announceFeedback(t('已保存翻译引擎与额度配置', 'Saved translation engine & quota settings'));
    } catch (err) {
      setSettingsError(
        formatBridgeErrorMessage(err, t('保存翻译设置失败', 'Failed to save translation settings')),
      );
    } finally {
      setSavingSettings(false);
    }
  };

  const isPreviewStaged = stagedPreview !== null && composerText.trim() === stagedPreview;
  const charPercent = Math.min(
    100,
    Math.round((usage.dailyAi.characters / Math.max(1, settings.dailyCharLimit)) * 100),
  );
  const tokenPercent = Math.min(
    100,
    Math.round((usage.dailyAi.tokens / Math.max(1, settings.dailyTokenLimit)) * 100),
  );

  return (
    <section
      className={[
        'translation-drawer',
        compact ? 'translation-drawer--compact' : '',
        outputOnlyMode ? 'translation-drawer--output-only' : '',
      ]
        .filter(Boolean)
        .join(' ')}
      aria-label={
        outputOnlyMode
          ? t('模型对话输出译文窗口', 'Model Output Translations')
          : t('双向翻译助手', 'I/O Translator')
      }
      data-testid="translation-drawer"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: outputOnlyMode ? '0.45rem' : compact ? '0.5rem' : '0.65rem',
        padding: outputOnlyMode ? '0.55rem 0.65rem' : compact ? '0.6rem 0.7rem' : '0.8rem 0.9rem',
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-subtle)',
        borderRadius: compact ? '8px' : '10px',
        minBlockSize: 0,
        flex: 1,
      }}
    >
      {/* Header Bar */}
      {outputOnlyMode ? (
        <header
          className="translation-drawer__header translation-drawer__header--minimal"
          data-testid="translator-companion-vnc-banner"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.4rem',
            paddingBottom: '0.42rem',
            borderBottom: '1px solid var(--border-subtle)',
          }}
        >
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.4rem',
              minInlineSize: 0,
              overflow: 'hidden',
            }}
          >
            <span className="translation-status-dot" aria-hidden="true" />
            <strong
              className="translation-drawer__title"
              style={{
                fontSize: '0.83rem',
                fontWeight: 600,
                whiteSpace: 'nowrap',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
              }}
            >
              {t('对话译文', 'Model Output')}
              {profileName ? ` · ${profileName}` : ''}
            </strong>
            <span
              className="mono"
              data-testid="translation-engine-pill"
              title={`${getEngineLabel(settings.engine, settings, t)} (${coreInfo.displayPath})`}
              style={{
                fontSize: '0.7rem',
                color: 'var(--text-muted)',
                padding: '0.06rem 0.36rem',
                borderRadius: '999px',
                background: 'var(--bg-inset)',
                border: '1px solid var(--border-subtle)',
                whiteSpace: 'nowrap',
                flexShrink: 0,
              }}
            >
              {getEngineLabel(settings.engine, settings, t)}
            </span>
          </div>

          <div
            className="toolbar-group"
            style={{ display: 'flex', alignItems: 'center', gap: '0.28rem', flexShrink: 0 }}
          >
            {onCaptureVncSelection ? (
              <button
                type="button"
                className="btn btn--sm"
                disabled={busyAction !== null}
                onClick={() => void handleCaptureVncSelection()}
                data-testid="translation-capture-vnc-btn"
                title={t(
                  '抓取左侧 Claude Desktop 当前选中的英文内容并译为中文',
                  'Capture selected text from Claude Desktop and translate to Chinese',
                )}
              >
                <Copy size={11} aria-hidden="true" />
                {t('抓取选中', 'Capture')}
              </button>
            ) : null}
            <button
              type="button"
              className="btn btn--sm"
              disabled={busyAction !== null}
              onClick={() => void handlePasteAndTranslateOutput()}
              data-testid="translation-paste-output-btn"
              title={t('读取剪贴板中的英文回复并译为中文', 'Translate clipboard text to Chinese')}
            >
              <ClipboardPaste size={11} aria-hidden="true" />
              {busyAction === 'paste' ? t('翻译中', '...') : t('粘贴', 'Paste')}
            </button>
            {onAlignSplit ? (
              <button
                type="button"
                className="btn btn--sm"
                onClick={onAlignSplit}
                data-testid="translator-companion-retile-btn"
                title={t(
                  '重新对齐左侧 Claude Desktop 与右侧译文窗口分屏比例',
                  'Re-align left Claude Desktop and right output translation split layout',
                )}
              >
                {t('分屏', 'Align')}
              </button>
            ) : null}
            <button
              type="button"
              className="btn btn--sm"
              disabled={baseBlocks.length === 0 || busyAction === 'clear'}
              onClick={() => void handleClearStream()}
              title={t('清空译文记录', 'Clear output translations')}
              aria-label={t('清空译文记录', 'Clear output translations')}
            >
              <Trash2 size={11} aria-hidden="true" />
            </button>
          </div>
        </header>
      ) : (
        <header
          className="translation-drawer__header"
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.45rem',
          }}
        >
          <div className="badge-row" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
            <Languages size={14} aria-hidden="true" />
            <strong className="translation-drawer__title" style={{ fontSize: '0.84rem' }}>
              {vncControlMode
                ? t('输入/输出翻译控制台', 'I/O Translation Controller')
                : t('双向翻译助手', 'I/O Translator')}
              {profileName ? ` · ${profileName}` : ''}
            </strong>
            <span className="badge badge--cyan" data-testid="translation-surface-badge">
              {getSurfaceLabel(surface, t)}
            </span>
            <span
              className={coreInfo.source === 'external-dynamic' ? 'badge badge--ok' : 'badge'}
              title={coreInfo.displayPath}
              data-testid="translation-core-badge"
            >
              {coreInfo.source === 'external-dynamic'
                ? t('本机核心已挂载', 'External Core Mounted')
                : t('内置核心快照', 'Bundled Core Snapshot')}
            </span>
            <span className="badge" data-testid="translation-engine-pill">
              <Sparkles size={10} aria-hidden="true" />{' '}
              {getEngineLabel(settings.engine, settings, t)}
            </span>
          </div>

          <div className="toolbar-group" style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
            <button
              type="button"
              className="btn btn--sm"
              disabled={blocks.length === 0 || busyAction === 'clear'}
              onClick={() => void handleClearStream()}
              title={t('清空当前隔离环境的翻译记录', 'Clear translation stream for this profile')}
            >
              <Trash2 size={11} aria-hidden="true" />
              {t('清空记录', 'Clear')}
            </button>
            {allowSettingsModal ? (
              <button
                type="button"
                className="btn btn--sm"
                onClick={openSettingsModal}
                data-testid="translation-open-settings-btn"
              >
                <Settings2 size={11} aria-hidden="true" />
                {t('引擎与额度设置', 'Engine & Quota')}
              </button>
            ) : null}
          </div>
        </header>
      )}

      {outputOnlyMode && feedback ? (
        <div
          role="status"
          aria-live="polite"
          className="field__hint"
          data-testid="translation-feedback"
          style={{ fontSize: '0.73rem', paddingInline: '0.15rem' }}
        >
          {feedback}
        </div>
      ) : null}

      {/* Sleek Compact Persistent History Search & 1-Click Markdown Export Subbar */}
      <div
        className="translation-drawer__searchbar"
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '0.35rem',
        }}
      >
        <div
          style={{
            position: 'relative',
            display: 'flex',
            alignItems: 'center',
            flex: 1,
            minInlineSize: 0,
          }}
        >
          <Search
            size={12}
            aria-hidden="true"
            style={{
              position: 'absolute',
              insetInlineStart: '0.5rem',
              color: 'var(--text-muted)',
              pointerEvents: 'none',
            }}
          />
          <input
            type="search"
            className="input input--compact"
            data-testid="translation-history-search-input"
            aria-label={t('搜索译文/原文…', 'Search translations…')}
            placeholder={t('搜索译文/原文…', 'Search translations…')}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            style={{
              inlineSize: '100%',
              paddingInlineStart: '1.55rem',
              fontSize: '0.76rem',
              blockSize: '1.75rem',
            }}
          />
        </div>
        {searchQuery.trim() ? (
          <span className="badge mono" style={{ flexShrink: 0, fontSize: '0.68rem' }}>
            {displayedBlocks.length}/{baseBlocks.length}
          </span>
        ) : null}
        <button
          type="button"
          className="btn btn--sm"
          data-testid="translation-export-history-btn"
          disabled={exportingHistory || typeof safeApi.exportTranslationHistory !== 'function'}
          onClick={() => void handleExportHistory()}
          title={t(
            '将当前环境的持久化双语对照记录一键导出为 Markdown 文件',
            'Export persistent bilingual translation history as Markdown',
          )}
          style={{ flexShrink: 0 }}
        >
          <Download size={11} aria-hidden="true" />
          {exportingHistory ? t('导出中…', '…') : t('导出', 'Export')}
        </button>
      </div>

      {/* Bidirectional Quick Composer (omitted in minimalist output-only mode) */}
      {!outputOnlyMode ? (
      <div
        className={
          isPreviewStaged
            ? 'translation-drawer__composer translation-drawer__composer--staged'
            : 'translation-drawer__composer'
        }
        style={{
          display: 'flex',
          flexDirection: 'column',
          gap: '0.4rem',
          padding: '0.5rem',
          borderRadius: '8px',
          background: isPreviewStaged ? 'var(--accent-cyan-bg)' : 'var(--bg-elevated)',
          border: isPreviewStaged
            ? '1px solid var(--accent-border)'
            : '1px solid var(--border-subtle)',
        }}
      >
        {vncControlMode ? (
          <div className="translation-drawer__control-row">
            <span className="translation-drawer__section-label">
              {t(
                '输入控制 · 中文自动译英 → 左侧 Claude Desktop',
                'Input Control · Auto zh→en → Left Claude Desktop',
              )}
            </span>
            <button
              type="button"
              className="pill-btn"
              data-testid="translation-vnc-autosubmit-toggle"
              aria-pressed={autoSubmitInGuest}
              onClick={() => setAutoSubmitInGuest((prev) => !prev)}
              title={t(
                '切换发送英文提示词到左侧 Claude Desktop 时是否自动按回车发送',
                'Toggle whether sending English to Claude Desktop also presses Enter to submit',
              )}
            >
              {autoSubmitInGuest
                ? t('回车直发 (Enter Submit)', 'Enter Submit')
                : t('仅填入输入框 (Paste Only)', 'Paste Only')}
            </button>
          </div>
        ) : null}
        <label htmlFor={composerId} className="sr-only">
          {t('双向翻译输入框', 'Bidirectional translation input')}
        </label>
        <textarea
          id={composerId}
          rows={2}
          value={composerText}
          onChange={handleComposerChange}
          onCompositionStart={handleComposerCompositionStart}
          onCompositionEnd={handleComposerCompositionEnd}
          onKeyDown={handleComposerKeyDown}
          data-testid="translation-composer-input"
          className="input translation-drawer__textarea"
          placeholder={
            vncControlMode
              ? t(
                  '输入中文实时预览英文，按一次 Enter 自动译英并发往左侧 Claude Desktop（Shift+Enter 换行）...',
                  'Type Chinese for live English preview; press Enter once to translate & send to Claude Desktop (Shift+Enter for newline)...',
                )
              : t(
                  '输入中文提示词按 Enter 生成英文预览（再按 Enter 复制/发送，Shift+Enter 换行）；或粘贴英文点击「英文 -> 中文」...',
                  'Type Chinese and press Enter to preview English (Enter again to copy/send, Shift+Enter for newline); or paste English...',
                )
          }
          style={{
            resize: 'vertical',
            minBlockSize: '2.9rem',
            fontSize: '0.82rem',
            lineHeight: 1.45,
          }}
        />

        {livePreview && !isPreviewStaged ? (
          <div
            role="status"
            aria-live="polite"
            className="translation-drawer__live-preview"
            data-testid="translation-live-auto-preview"
          >
            <strong className="translation-drawer__live-preview-label">
              {t('⚡ 自动英译预览:', '⚡ Auto English Preview:')}
            </strong>{' '}
            <span>{livePreview.english}</span>
          </div>
        ) : null}

        {isPreviewStaged ? (
          <div
            role="status"
            aria-live="polite"
            className="badge badge--cyan"
            data-testid="translation-staged-preview-banner"
            style={{ alignSelf: 'flex-start' }}
          >
            {t(
              '已生成英文预览：再按 Enter 复制/发送，编辑可重译',
              'English preview ready: press Enter again to copy/send, or edit to re-translate',
            )}
          </div>
        ) : null}

        <div
          className="translation-drawer__composer-actions"
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.35rem',
          }}
        >
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              disabled={!composerText.trim() || busyAction !== null}
              onClick={() => void handleTranslateInputOrDispatch(!vncControlMode)}
              data-testid="translation-zh-to-en-btn"
            >
              {vncControlMode ? (
                <>
                  <Send size={11} aria-hidden="true" />
                  {busyAction === 'input'
                    ? t('译英发送中...', 'Translating & sending...')
                    : t('译英并发往桌面', 'Send English to Desktop')}
                </>
              ) : isPreviewStaged ? (
                onSendTranslatedInput ? (
                  <>
                    <Send size={11} aria-hidden="true" />
                    {t('发送英文', 'Send English')}
                  </>
                ) : (
                  <>
                    <Copy size={11} aria-hidden="true" />
                    {t('复制英文', 'Copy English')}
                  </>
                )
              ) : (
                <>
                  <ArrowRightLeft size={11} aria-hidden="true" />
                  {busyAction === 'input'
                    ? t('中译英中...', 'Translating...')
                    : t('中文 -> 英文', 'zh -> en')}
                </>
              )}
            </button>

            {onCaptureVncSelection ? (
              <button
                type="button"
                className="btn btn--sm"
                disabled={busyAction !== null}
                onClick={() => void handleCaptureVncSelection()}
                data-testid="translation-capture-vnc-btn"
                title={t(
                  '向左侧 Claude Desktop 发送复制指令 (Ctrl+C)，自动抓取选中回复并译为中文',
                  'Send Ctrl+C to Claude Desktop on the left to capture selected text and auto-translate to Chinese',
                )}
              >
                <Copy size={11} aria-hidden="true" />
                {t('抓取桌面选中译中', 'Capture Desktop Selection')}
              </button>
            ) : null}

            <button
              type="button"
              className="btn btn--sm"
              disabled={!composerText.trim() || busyAction !== null}
              onClick={() => void handleTranslateOutputText(composerText, 'output')}
              data-testid="translation-en-to-zh-btn"
            >
              <Languages size={11} aria-hidden="true" />
              {busyAction === 'output'
                ? t('英译中中...', 'Translating...')
                : t('英文 -> 中文', 'en -> zh')}
            </button>

            <button
              type="button"
              className="btn btn--sm"
              disabled={busyAction !== null}
              onClick={() => void handlePasteAndTranslateOutput()}
              data-testid="translation-paste-output-btn"
              title={t(
                '读取系统剪贴板中的 Claude Code / 终端长段英文输出并译为中文（零破坏 TUI 布局）',
                'Read English output from clipboard and translate to Chinese without altering TUI ANSI layout',
              )}
            >
              <ClipboardPaste size={11} aria-hidden="true" />
              {busyAction === 'paste'
                ? t('读取翻译中...', 'Translating clipboard...')
                : t('粘贴剪贴板并译为中文', 'Paste & Translate Output -> 中文')}
            </button>

            {composerText.length > 0 ? (
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => {
                  livePreviewSeqRef.current += 1;
                  setComposerText('');
                  setStagedPreview(null);
                  setLivePreview(null);
                }}
                title={t('清空输入框', 'Clear input')}
              >
                <Eraser size={11} aria-hidden="true" />
              </button>
            ) : null}
          </div>

          {feedback ? (
            <span
              role="status"
              aria-live="polite"
              className="field__hint"
              data-testid="translation-feedback"
              style={{ fontSize: '0.75rem' }}
            >
              {feedback}
            </span>
          ) : null}
        </div>
      </div>
      ) : null}

      {errorBanner ? (
        <div role="alert" className="alert alert--warn" style={{ fontSize: '0.78rem', padding: '0.4rem 0.6rem' }}>
          {errorBanner}
        </div>
      ) : null}

      {vncControlMode && !outputOnlyMode ? (
        <div className="translation-drawer__stream-header">
          <span className="translation-drawer__section-label">
            {t(
              '输出译文流 · 左侧 Claude Desktop 回复自动译中',
              'Output Stream · Claude Desktop Replies Translated to Chinese',
            )}
          </span>
        </div>
      ) : null}

      {/* Translated Stream Cards List */}
      <div
        ref={streamListRef}
        className="translation-drawer__stream"
        data-testid="translation-stream-list"
        style={{
          contain: 'content',
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: outputOnlyMode ? '0.55rem' : '0.45rem',
          flex: 1,
          minBlockSize: compact ? '120px' : '180px',
          maxBlockSize: outputOnlyMode ? undefined : compact ? '320px' : undefined,
          paddingRight: '0.15rem',
        }}
      >
        {displayedBlocks.length === 0 ? (
          <div
            className="translation-drawer__empty field__hint"
            style={{
              padding: outputOnlyMode ? '1.6rem 1rem' : '0.85rem 0.65rem',
              textAlign: 'center',
              borderRadius: '8px',
              border: '1px dashed var(--border-subtle)',
              fontSize: '0.79rem',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '0.35rem',
              marginBlock: outputOnlyMode ? 'auto' : 0,
            }}
          >
            {baseBlocks.length > 0 && searchQuery.trim() ? (
              <span>
                {t(
                  `未找到匹配「${searchQuery.trim()}」的译文或原文记录。`,
                  `No translation entries matching "${searchQuery.trim()}".`,
                )}
              </span>
            ) : outputOnlyMode ? (
              <>
                <strong style={{ color: 'var(--text-secondary)', fontSize: '0.84rem', fontWeight: 600 }}>
                  {t('等待模型对话输出', 'Waiting for Model Output')}
                </strong>
                <span style={{ lineHeight: 1.55, maxInlineSize: '28ch' }}>
                  {t(
                    '在左侧 Claude Desktop 点击回复下方的「复制」图标，或选中文字点上方「抓取选中」，中文译文将自动呈现在此。',
                    'Click the Copy icon below any reply in Claude Desktop, or highlight text and click Capture above to read Chinese translations here.',
                  )}
                </span>
              </>
            ) : vncControlMode ? (
              t(
                '暂无翻译记录。在上方输入中文按一次 Enter 自动译英并发往左侧 Claude Desktop；在桌面复制回复或点击「抓取桌面选中译中」即可在此实时查看中文译文。',
                'No translation blocks yet. Type Chinese above and press Enter once to send English to Claude Desktop; copy any reply or click Capture Desktop Selection to view Chinese translations here.',
              )
            ) : (
              t(
                '暂无翻译记录。输入中文提示词按 Enter 预览英文，或在会话中复制/流式接收英文回复以实时查看中文译文。',
                'No translation blocks yet. Type Chinese and press Enter to preview English, or stream/copy English output to view Chinese translations.',
              )
            )}
          </div>
        ) : (
          displayedBlocks.map((block) => {
            const isInput = block.direction === 'input';
            const isCopied = copiedBlockId === block.id;
            const timeLabel = (() => {
              try {
                const d = new Date(block.updatedAt);
                return Number.isNaN(d.getTime())
                  ? ''
                  : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
              } catch {
                return '';
              }
            })();
            return (
              <article
                key={block.id}
                className={
                  outputOnlyMode
                    ? 'translation-drawer__card translation-drawer__card--minimal'
                    : 'translation-drawer__card'
                }
                data-testid="translation-stream-card"
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: outputOnlyMode ? '0.42rem' : '0.35rem',
                  padding: outputOnlyMode ? '0.68rem 0.78rem' : '0.55rem 0.65rem',
                  borderRadius: outputOnlyMode ? '10px' : '8px',
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: outputOnlyMode ? '0.85rem' : '0.82rem',
                }}
              >
                <div
                  className="translation-drawer__card-header"
                  style={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '0.35rem',
                  }}
                >
                  {outputOnlyMode ? (
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <span
                        style={{
                          fontSize: '0.73rem',
                          fontWeight: 600,
                          color: 'var(--text-secondary)',
                        }}
                      >
                        Claude
                      </span>
                      {timeLabel ? (
                        <span
                          className="mono"
                          style={{
                            fontSize: '0.7rem',
                            color: 'var(--text-muted)',
                            fontVariantNumeric: 'tabular-nums',
                          }}
                        >
                          {timeLabel}
                        </span>
                      ) : null}
                      {block.status === 'translating' ? (
                        <span className="badge badge--warn">{t('翻译中...', 'Translating...')}</span>
                      ) : block.status === 'error' ? (
                        <span className="badge badge--err">{t('失败', 'Failed')}</span>
                      ) : null}
                    </div>
                  ) : (
                    <div className="badge-row" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem', alignItems: 'center' }}>
                      <span className={isInput ? 'badge badge--cyan' : 'badge badge--ok'}>
                        {isInput ? t('输入 中→英', 'Input zh→en') : t('输出 英→中', 'Output en→zh')}
                      </span>
                      <span className="badge mono">{block.engine}</span>
                      {block.status === 'translating' ? (
                        <span className="badge badge--warn">{t('翻译中...', 'Translating...')}</span>
                      ) : block.status === 'error' ? (
                        <span className="badge badge--err">{t('失败', 'Failed')}</span>
                      ) : block.status === 'skipped' ? (
                        <span className="badge">{t('已跳过', 'Skipped')}</span>
                      ) : null}
                    </div>
                  )}

                  <div style={{ display: 'flex', gap: '0.3rem', alignItems: 'center' }}>
                    {!outputOnlyMode && isInput && onSendTranslatedInput && block.translatedText ? (
                      <button
                        type="button"
                        className="btn btn--sm"
                        onClick={() => void deliverOrCopyEnglish(block.translatedText)}
                      >
                        <Send size={11} aria-hidden="true" />
                        {t('发送', 'Send')}
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => void handleCopyBlock(block)}
                      title={t('复制中文译文', 'Copy translation')}
                    >
                      {isCopied ? (
                        <Check size={11} aria-hidden="true" />
                      ) : (
                        <Copy size={11} aria-hidden="true" />
                      )}
                      {isCopied
                        ? t('已复制', 'Copied')
                        : outputOnlyMode
                          ? t('复制', 'Copy')
                          : t('复制译文', 'Copy')}
                    </button>
                  </div>
                </div>

                {block.error ? (
                  <div className="field__hint" style={{ color: 'var(--status-err-text)' }}>
                    {block.error}
                  </div>
                ) : null}

                <div className="translation-drawer__translated">
                  {renderFormattedTranslatedContent(block.translatedText || block.originalText)}
                </div>

                {block.originalText ? (
                  <details className="translation-drawer__original" style={{ fontSize: '0.75rem' }}>
                    <summary
                      style={{
                        cursor: 'pointer',
                        color: 'var(--text-muted)',
                        userSelect: 'none',
                      }}
                    >
                      {t('查看原文', 'Original text')} ({block.originalText.length}{' '}
                      {t('字符', 'chars')})
                    </summary>
                    <pre
                      className="mono"
                      style={{
                        margin: '0.3rem 0 0',
                        padding: '0.4rem 0.5rem',
                        borderRadius: '6px',
                        background: 'var(--bg-inset)',
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-word',
                        fontSize: '0.74rem',
                      }}
                    >
                      {block.originalText}
                    </pre>
                  </details>
                ) : null}
              </article>
            );
          })
        )}
      </div>

      {/* Engine & Quota Settings Modal */}
      {allowSettingsModal ? (
        <ModalDialog
          open={settingsOpen}
          wide={true}
          disableClose={savingSettings}
          onClose={() => setSettingsOpen(false)}
          title={t('双向翻译引擎与额度设置', 'Translation Engine & Quota Settings')}
          subtitle={t(
            '所有 API 密钥均通过主进程 SecretVault (safeStorage / AES-256-GCM) 加密落盘，绝不明文暴露到渲染层。',
            'All API keys are encrypted at rest via main-process SecretVault and never echoed to the renderer.',
          )}
        >
          <form onSubmit={(e) => void handleSaveSettings(e)} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            {/* Daily AI Usage Meter */}
            <div
              className="card"
              style={{
                padding: '0.65rem 0.75rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '0.4rem',
              }}
            >
              <strong style={{ fontSize: '0.82rem' }}>
                {t('今日 AI 翻译额度用量', 'Daily AI Translation Usage')} ({usage.dailyAi.date})
              </strong>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.6rem' }}>
                <div>
                  <div className="field__hint" style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span>{t('字符数 (Characters)', 'Characters')}</span>
                    <span className="mono">
                      {usage.dailyAi.characters.toLocaleString()} /{' '}
                      {settings.dailyCharLimit.toLocaleString()} ({charPercent}%)
                    </span>
                  </div>
                  <progress
                    max={Math.max(1, settings.dailyCharLimit)}
                    value={Math.min(usage.dailyAi.characters, settings.dailyCharLimit)}
                    style={{ inlineSize: '100%' }}
                  />
                </div>
                <div>
                  <div className="field__hint" style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span>{t('Token 估算 (Tokens)', 'Estimated Tokens')}</span>
                    <span className="mono">
                      {usage.dailyAi.tokens.toLocaleString()} /{' '}
                      {settings.dailyTokenLimit.toLocaleString()} ({tokenPercent}%)
                    </span>
                  </div>
                  <progress
                    max={Math.max(1, settings.dailyTokenLimit)}
                    value={Math.min(usage.dailyAi.tokens, settings.dailyTokenLimit)}
                    style={{ inlineSize: '100%' }}
                  />
                </div>
              </div>
            </div>

            {/* Behavior Toggles */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))', gap: '0.45rem' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={settingsForm.enabled}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, enabled: e.target.checked }))
                  }
                />
                {t('启用翻译接管 (enabled)', 'Enable translation takeover')}
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={settingsForm.inputEnabled}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, inputEnabled: e.target.checked }))
                  }
                />
                {t('输入层中译英 (inputEnabled)', 'Enable input zh -> en')}
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={settingsForm.outputEnabled}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, outputEnabled: e.target.checked }))
                  }
                />
                {t('输出层英译中 (outputEnabled)', 'Enable output en -> zh')}
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={settingsForm.autoSendAfterTranslate}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({
                      ...prev,
                      autoSendAfterTranslate: e.target.checked,
                    }))
                  }
                />
                {t(
                  '译后直接发送（关闭则为二次 Enter 预览确认）',
                  'Auto-send after translate (off = Two-Enter preview)',
                )}
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={settingsForm.isolatedSidePanelOpen}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({
                      ...prev,
                      isolatedSidePanelOpen: e.target.checked,
                    }))
                  }
                />
                {t(
                  'claude.ai 窗口停靠右侧翻译栏',
                  'Dock translator side panel next to claude.ai window',
                )}
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.82rem' }}>
                <input
                  type="checkbox"
                  checked={settingsForm.allowLocalOllama}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, allowLocalOllama: e.target.checked }))
                  }
                />
                {t(
                  '允许本机 Ollama (127.0.0.1:11434) 免代理回环',
                  'Allow loopback Local Ollama (127.0.0.1:11434) without proxy',
                )}
              </label>
            </div>

            {/* Engine Selector */}
            <div className="field">
              <label htmlFor={engineSelectId} className="field__label">
                {t('主用翻译引擎', 'Active Translation Engine')}
              </label>
              <select
                id={engineSelectId}
                className="input"
                value={settingsForm.engine}
                onChange={(e) => setSettingsForm((prev) => ({ ...prev, engine: e.target.value }))}
              >
                <option value="google">
                  {t('Google 双端点 (pa + gtx 自动降级)', 'Google Dual-Endpoint (pa + gtx fallback)')}
                </option>
                <option value="deepseek">
                  {t('DeepSeek / OpenAI 兼容 API', 'DeepSeek / OpenAI-Compatible API')}
                </option>
                <option value="ollama">
                  {t('Local Ollama 本地模型', 'Local Ollama Model')}
                </option>
                <option value="deepl">DeepL API</option>
                <option value="azure">Azure Translator</option>
                {settings.customChannels.map((ch) => (
                  <option key={ch.id} value={ch.id}>
                    {ch.name} ({ch.model})
                  </option>
                ))}
              </select>
            </div>

            {/* Provider Endpoints, Models & Encrypted API Keys */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.6rem' }}>
              <div className="field">
                <label htmlFor={deepseekHostId} className="field__label">
                  DeepSeek API Host
                </label>
                <input
                  id={deepseekHostId}
                  type="url"
                  className="input input--mono"
                  value={settingsForm.deepseekApiHost}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, deepseekApiHost: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={deepseekModelId} className="field__label">
                  DeepSeek Model
                </label>
                <input
                  id={deepseekModelId}
                  type="text"
                  className="input input--mono"
                  value={settingsForm.deepseekModel}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, deepseekModel: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={deepseekKeyId} className="field__label">
                  DeepSeek API Key
                </label>
                <input
                  id={deepseekKeyId}
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  className="input input--mono"
                  placeholder={
                    secretPresence.hasDeepseekApiKey
                      ? t('已加密存入 SecretVault（留空保持不变）', 'Encrypted in SecretVault (leave blank to keep)')
                      : t('输入 API Key', 'Enter API Key')
                  }
                  value={settingsForm.deepseekApiKey}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, deepseekApiKey: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={ollamaHostId} className="field__label">
                  Ollama API Host
                </label>
                <input
                  id={ollamaHostId}
                  type="url"
                  className="input input--mono"
                  value={settingsForm.ollamaApiHost}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, ollamaApiHost: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={ollamaModelId} className="field__label">
                  Ollama Model
                </label>
                <input
                  id={ollamaModelId}
                  type="text"
                  className="input input--mono"
                  value={settingsForm.ollamaModel}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, ollamaModel: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={deeplKeyId} className="field__label">
                  DeepL API Key
                </label>
                <input
                  id={deeplKeyId}
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  className="input input--mono"
                  placeholder={
                    secretPresence.hasDeeplApiKey
                      ? t('已加密存入 SecretVault（留空保持不变）', 'Encrypted in SecretVault (leave blank to keep)')
                      : t('输入 API Key', 'Enter API Key')
                  }
                  value={settingsForm.deeplApiKey}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, deeplApiKey: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={deeplHostId} className="field__label">
                  DeepL API Host ({t('可选', 'Optional')})
                </label>
                <input
                  id={deeplHostId}
                  type="text"
                  className="input input--mono"
                  placeholder="https://api-free.deepl.com"
                  value={settingsForm.deeplApiHost}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, deeplApiHost: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={azureRegionId} className="field__label">
                  Azure Region ({t('可选', 'Optional')})
                </label>
                <input
                  id={azureRegionId}
                  type="text"
                  className="input input--mono"
                  placeholder="eastus"
                  value={settingsForm.azureRegion}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, azureRegion: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={azureKeyId} className="field__label">
                  Azure API Key
                </label>
                <input
                  id={azureKeyId}
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  className="input input--mono"
                  placeholder={
                    secretPresence.hasAzureApiKey
                      ? t('已加密存入 SecretVault（留空保持不变）', 'Encrypted in SecretVault (leave blank to keep)')
                      : t('输入 API Key', 'Enter API Key')
                  }
                  value={settingsForm.azureApiKey}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, azureApiKey: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={dailyCharId} className="field__label">
                  {t('每日 AI 字符上限 (dailyCharLimit)', 'Daily Character Limit')}
                </label>
                <input
                  id={dailyCharId}
                  type="number"
                  min={1000}
                  max={50_000_000}
                  className="input input--mono"
                  value={settingsForm.dailyCharLimit}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, dailyCharLimit: e.target.value }))
                  }
                />
              </div>

              <div className="field">
                <label htmlFor={dailyTokenId} className="field__label">
                  {t('每日 AI Token 上限 (dailyTokenLimit)', 'Daily Token Limit')}
                </label>
                <input
                  id={dailyTokenId}
                  type="number"
                  min={1000}
                  max={50_000_000}
                  className="input input--mono"
                  value={settingsForm.dailyTokenLimit}
                  onChange={(e) =>
                    setSettingsForm((prev) => ({ ...prev, dailyTokenLimit: e.target.value }))
                  }
                />
              </div>
            </div>

            {/* Custom Glossary */}
            <div className="field">
              <label htmlFor={glossaryId} className="field__label">
                {t('术语保护词表（每行一条：原文 = 译文）', 'Custom Glossary (one per line: source = target)')}
              </label>
              <textarea
                id={glossaryId}
                rows={4}
                className="input input--mono"
                placeholder={'Claude Code = Claude Code\nArtifacts = Artifacts'}
                value={settingsForm.glossaryText}
                onChange={(e) =>
                  setSettingsForm((prev) => ({ ...prev, glossaryText: e.target.value }))
                }
              />
            </div>

            {settingsError ? (
              <div role="alert" className="alert alert--warn">
                {settingsError}
              </div>
            ) : null}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
              <button
                type="button"
                className="btn btn--sm"
                disabled={savingSettings}
                onClick={() => setSettingsOpen(false)}
              >
                {t('取消', 'Cancel')}
              </button>
              <button
                type="submit"
                className="btn btn--sm btn--primary"
                disabled={savingSettings}
              >
                {savingSettings ? t('保存中...', 'Saving...') : t('保存设置', 'Save Settings')}
              </button>
            </div>
          </form>
        </ModalDialog>
      ) : null}
    </section>
  );
});

/**
 * Dedicated companion window (`?view=translator-companion&profileId=<id>`)
 * docked alongside either an isolated Linux `Claude Desktop` VNC window (split-screen I/O controller)
 * or an isolated `claude.ai` BrowserWindow (zero target-page DOM injection).
 */
export function TranslatorCompanionView({ profileId }: TranslatorCompanionViewProps) {
  const { t } = useUiLanguage();
  const api = useMemo(() => getBridgeApi(), []);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [runtimeStatus, setRuntimeStatus] = useState<RuntimeInstanceInfo | null>(null);

  useEffect(() => {
    syncCompanionColorSchemeFromStorage();
    const handleStorage = (event: StorageEvent) => {
      if (event.key !== null && event.key !== COLOR_SCHEME_STORAGE_KEY) {
        return;
      }
      syncCompanionColorSchemeFromStorage();
    };
    window.addEventListener('storage', handleStorage);
    return () => {
      window.removeEventListener('storage', handleStorage);
    };
  }, []);

  const loadProfile = useCallback(async () => {
    const safeApi = api as Partial<ClaudeDeckBridgeApi>;
    const [list, nextRuntimeStatus] = await Promise.all([
      typeof safeApi.listProfiles === 'function'
        ? safeApi.listProfiles().catch(() => null)
        : Promise.resolve(null),
      typeof safeApi.getRuntimeStatus === 'function'
        ? safeApi.getRuntimeStatus(profileId).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (list) {
      setProfile(list.find((p) => p.id === profileId) ?? null);
    }
    setRuntimeStatus(nextRuntimeStatus);
  }, [api, profileId]);

  useEffect(() => {
    void loadProfile();
    const subscribe = (
      api as { onStateChanged?: (listener: () => void) => (() => void) | void }
    ).onStateChanged;
    if (typeof subscribe !== 'function') {
      return;
    }
    const unsubscribe = subscribe(() => {
      void loadProfile();
    });
    return () => {
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [api, loadProfile]);

  const handleCaptureVncSelection = useCallback(async () => {
    const safeApi = api as Partial<ClaudeDeckBridgeApi>;
    await safeApi.controlVncDesktop?.({
      profileId,
      action: 'capture-selection',
    });
  }, [api, profileId]);

  const handleRetileSplit = useCallback(() => {
    const safeApi = api as Partial<ClaudeDeckBridgeApi>;
    void safeApi.controlVncDesktop?.({
      profileId,
      action: 'dock-companion',
      maximizeWorkArea: false,
    });
  }, [api, profileId]);

  const isVncDesktopActive = Boolean(
    runtimeStatus && runtimeStatus.status === 'running' && runtimeStatus.vncWsEndpoint,
  );

  return (
    <div
      className="translator-companion-shell"
      data-testid="translator-companion-shell"
      style={{
        blockSize: '100dvh',
        display: 'flex',
        flexDirection: 'column',
        gap: '0.45rem',
        padding: '0.5rem',
        background: 'var(--bg-canvas)',
        color: 'var(--text-primary)',
        overflow: 'hidden',
        boxSizing: 'border-box',
      }}
    >
      {!isVncDesktopActive ? (
        <div
          className="translator-companion-shell__hint alert alert--info"
          role="note"
          style={{
            margin: 0,
            padding: '0.45rem 0.6rem',
            fontSize: '0.75rem',
            lineHeight: 1.4,
          }}
        >
          {t(
            'claude.ai 输入框回车自动转英文预览（再按回车发送），回复段落实时同步至此侧栏（目标网页 0 DOM 注入）',
            'Press Enter in claude.ai to preview English (Enter again to send); reply paragraphs stream live here with zero target-page DOM injection.',
          )}
        </div>
      ) : null}

      {isVncDesktopActive ? (
        <TranslationDrawer
          profileId={profileId}
          profileName={profile?.name}
          surface="vnc"
          api={api}
          compact={true}
          allowSettingsModal={false}
          outputOnlyMode={true}
          onCaptureVncSelection={handleCaptureVncSelection}
          onAlignSplit={handleRetileSplit}
        />
      ) : (
        <TranslationDrawer
          profileId={profileId}
          profileName={profile?.name}
          surface="isolated-web"
          api={api}
          compact={true}
          allowSettingsModal={false}
        />
      )}
    </div>
  );
}
