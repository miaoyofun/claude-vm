import {
  memo,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type ClipboardEvent,
  type CompositionEvent,
  type DragEvent,
  type FocusEvent,
  type FormEvent,
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
} from 'react';
import {
  Check,
  Clipboard,
  Copy,
  Expand,
  ExternalLink,
  KeyRound,
  Keyboard,
  Languages,
  Lock,
  Maximize2,
  Minimize2,
  Monitor,
  Plug,
  RefreshCw,
  Send,
  Shrink,
  SlidersHorizontal,
  Unplug,
  Upload,
} from 'lucide-react';
import {
  resolveEffectiveDisplayScale,
  type ClaudeDeckBridgeApi,
  type DroppedHostFileItem,
  type HostClipboardImageResult,
  type RuntimeMode,
  type TranslationStateSnapshot,
  type VncTranslatorControlCommand,
} from '@claudedeck/shared';
import { getBridgeApi } from '../bridge/mock-bridge.js';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import { TranslationDrawer, formatBridgeErrorMessage } from './TranslationDrawer.js';
import {
  MAX_SET_DESKTOP_HEIGHT,
  MAX_SET_DESKTOP_WIDTH,
  RfbClient,
  clampDesktopSize,
  encodeKeyEvent,
  encodePointerEvent,
  fillOpaqueRgbaAlpha,
  mapDomKeyToX11Keysym,
  normalizeClipboardLineEndings,
} from '../rfb/rfb-client.js';

export type VncConnectionStatus = 'Disconnected' | 'Connecting' | 'Connected' | 'Preview Ready';
export type VncScaleMode = 'fit' | '1:1';
export type VncCursorStyle = 'dot' | 'pointer' | 'crosshair';

export interface VncCanvasViewerProps {
  profileId?: string;
  endpoint: string | null;
  wsEndpoint?: string | null;
  wsToken?: string | null;
  autoVncPassword?: string | null;
  hostname: string;
  profileName?: string;
  runtimeMode: RuntimeMode;
  screenWidth: number;
  screenHeight: number;
  /** Optional logical display scale (1 or 2) for Retina 1:1 viewport rendering. */
  pixelRatio?: 1 | 2;
  /** Optional bridge API override (falls back to window.claudedeck / getBridgeApi). */
  api?: Partial<ClaudeDeckBridgeApi>;
  isRunning: boolean;
  /** Whether this viewer pane is currently visible (default true). When false, RFB framebuffer polling pauses while keeping WebSocket & clipboard alive. */
  isVisible?: boolean;
  /** Automatically connect on mount when wsEndpoint is ready (used by dedicated pop-out window). */
  autoConnect?: boolean;
  /** Monotonic counter triggering clean reconnect when profile status transitions back to running. */
  reconnectSignal?: number;
  /** Full-bleed pop-out window chrome with compact top bar and 100% height canvas. */
  popoutMode?: boolean;
  /** Hides raw WebSocket/token/password inputs behind a toggle when auto-wired by Workbench. */
  compactManagedControls?: boolean;
  /** Full-bleed minimalist Workbench mode with single-row toolbar and collapsed <details> advanced settings. */
  streamlinedWorkbenchMode?: boolean;
  /** Optional callback to launch the profile runtime directly from the standby overlay. */
  onLaunchRuntime?: () => void;
  /** Dynamically adapts guest Xvnc desktop resolution to fill the viewport stage (default true). */
  initialAutoResize?: boolean;
  /** Optional extra action buttons rendered inside the VNC toolbar (e.g. Guest File Outbox). */
  extraToolbarActions?: ReactNode;
  /** Opens a dedicated large native Electron window for this profile's VNC desktop. */
  onOpenPopout?: () => void | Promise<void>;
}

export interface CanvasClientRectLike {
  left: number;
  top: number;
  width: number;
  height: number;
}

/**
 * Maps DOM client pointer coordinates to exact RFB framebuffer pixel coordinates.
 * Accounts for `object-fit: contain` aspect-ratio scaling and letterbox/pillarbox centering offsets,
 * clamping cleanly to `[0, fbWidth - 1]` and `[0, fbHeight - 1]`.
 */
export function mapClientPointToFramebuffer(
  clientX: number,
  clientY: number,
  rect: CanvasClientRectLike,
  fbWidth: number,
  fbHeight: number,
  objectFitContain = true,
): { x: number; y: number } {
  if (fbWidth <= 0 || fbHeight <= 0) {
    return { x: 0, y: 0 };
  }
  const maxX = Math.max(0, Math.floor(fbWidth) - 1);
  const maxY = Math.max(0, Math.floor(fbHeight) - 1);

  if (rect.width <= 0 || rect.height <= 0) {
    return {
      x: Math.max(0, Math.min(maxX, Math.round(clientX))),
      y: Math.max(0, Math.min(maxY, Math.round(clientY))),
    };
  }

  if (!objectFitContain) {
    const rawX = ((clientX - rect.left) / rect.width) * fbWidth;
    const rawY = ((clientY - rect.top) / rect.height) * fbHeight;
    return {
      x: Math.max(0, Math.min(maxX, Math.round(rawX))),
      y: Math.max(0, Math.min(maxY, Math.round(rawY))),
    };
  }

  const scale = Math.min(rect.width / fbWidth, rect.height / fbHeight);
  const renderedWidth = fbWidth * scale;
  const renderedHeight = fbHeight * scale;
  const offsetX = (rect.width - renderedWidth) / 2;
  const offsetY = (rect.height - renderedHeight) / 2;

  const localX = clientX - rect.left - offsetX;
  const localY = clientY - rect.top - offsetY;
  const rawX = renderedWidth > 0 ? (localX / renderedWidth) * fbWidth : 0;
  const rawY = renderedHeight > 0 ? (localY / renderedHeight) * fbHeight : 0;

  return {
    x: Math.max(0, Math.min(maxX, Math.round(rawX))),
    y: Math.max(0, Math.min(maxY, Math.round(rawY))),
  };
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return normalized === '127.0.0.1' || normalized === 'localhost';
}

function sanitizeVncDisplayUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  try {
    const u = new URL(trimmed);
    u.search = '';
    u.username = '';
    u.password = '';
    return u.toString();
  } catch {
    return trimmed.replace(/\/\/[^/@\s]+@/, '//').split('?')[0] ?? trimmed;
  }
}

function domButtonsToRfbMask(domButtons: number): number {
  let mask = 0;
  if (domButtons & 1) mask |= 1; // Left
  if (domButtons & 4) mask |= 2; // Middle
  if (domButtons & 2) mask |= 4; // Right
  return mask;
}

function domButtonToRfbBit(domButton: number): number {
  if (domButton === 0) return 1; // Left
  if (domButton === 1) return 2; // Middle
  if (domButton === 2) return 4; // Right
  return 0;
}

function isArrayBufferLike(value: unknown): value is ArrayBuffer {
  if (value instanceof ArrayBuffer) {
    return true;
  }
  return (
    typeof value === 'object' &&
    value !== null &&
    Object.prototype.toString.call(value) === '[object ArrayBuffer]' &&
    typeof (value as { byteLength?: unknown }).byteLength === 'number'
  );
}

function extractBinaryChunk(payload: unknown): Uint8Array | null {
  if (isArrayBufferLike(payload)) {
    return new Uint8Array(payload);
  }
  if (ArrayBuffer.isView(payload)) {
    return new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength);
  }
  return null;
}

function getCanvasContextSafe(canvas: HTMLCanvasElement | null): CanvasRenderingContext2D | null {
  if (!canvas) return null;
  try {
    return canvas.getContext('2d', { alpha: false }) ?? canvas.getContext('2d');
  } catch {
    try {
      return canvas.getContext('2d');
    } catch {
      return null;
    }
  }
}

const TELEMETRY_THROTTLE_MS = 200;
const PASTE_CTRL_V_LEAD_DELAY_MS = 40;
const PASTE_POST_PROVIDE_SETTLE_MS = 25;
const PASTE_PROVIDE_FALLBACK_TIMEOUT_MS = 180;
const CLIPBOARD_RESTORE_DELAY_MS = 160;
const TRANSIENT_IME_ECHO_TTL_MS = 2500;
const TRANSIENT_IME_MAX_ENTRIES = 32;
const AUTO_RECONNECT_DELAYS_MS = [600, 1200, 2500, 5000] as const;
const RFB_HANDSHAKE_TIMEOUT_MS = 10_000;
const MAX_CLIPBOARD_PREVIEW_CHARS = 240;
const MAX_CLIPBOARD_TITLE_CHARS = 512;
const WHEEL_PIXEL_STEP = 24;
const VNC_AUTO_RESIZE_DEBOUNCE_MS = 180;
const VNC_INITIAL_RESIZE_SYNC_DELAY_MS = 250;
const IME_SUBMIT_RACE_GUARD_MS = 40;
const MAX_TRANSLATE_TEXT_CHARS = 64 * 1024;
const CJK_INPUT_REGEX = /[\u3400-\u9fff]/;

const CJK_PUNCT_TO_ASCII_MAP: Readonly<Record<string, string>> = {
  '。': '. ',
  '，': ', ',
  '、': ', ',
  '？': '? ',
  '！': '! ',
  '：': ': ',
  '；': '; ',
  '（': '(',
  '）': ')',
  '\u201c': '"',
  '\u201d': '"',
  '\u2018': "'",
  '\u2019': "'",
  '…': '...',
};

/**
 * Maps standalone CJK punctuation (1–2 code points, e.g. `。`, `，`, `……`, `“”`)
 * to ASCII English punctuation with zero network latency. Returns `null` if any
 * non-punctuation character is present so full sentences go through translation.
 */
export function mapCjkPunctuationToAscii(text: string): string | null {
  if (!text) return null;
  const chars = Array.from(text);
  if (chars.length < 1 || chars.length > 2) {
    return null;
  }
  if (text === '……') {
    return '...';
  }
  let out = '';
  for (const ch of chars) {
    const mapped = CJK_PUNCT_TO_ASCII_MAP[ch];
    if (mapped === undefined) {
      return null;
    }
    out += mapped;
  }
  return out;
}
const X11_KEYSYM_CONTROL_L = 0xffe3;
const X11_KEYSYM_SHIFT_L = 0xffe1;
const X11_KEYSYM_SPACE = 0x0020;

const MODIFIER_KEYSYMS = new Set([
  0xffe1,
  0xffe2, // Shift_L, Shift_R
  0xffe3,
  0xffe4, // Control_L, Control_R
  0xffe5, // Caps_Lock
  0xffe7,
  0xffe8, // Meta_L, Meta_R
  0xffe9,
  0xffea, // Alt_L, Alt_R
  0xffeb,
  0xffec, // Super_L, Super_R
]);

type QueuedInputItem =
  | {
      kind: 'paste';
      text: string;
      restorePrevious?: boolean;
      readFromHost?: boolean;
    }
  | { kind: 'key'; down: boolean; keysym: number };

interface BilingualStatusDetail {
  zh: string;
  en: string;
}

function truncateWithEllipsis(text: string, maxChars: number): string {
  if (text.length <= maxChars) {
    return text;
  }
  return `${text.slice(0, Math.max(0, maxChars - 1))}…`;
}

const MAC_CMD_TO_CTRL_KEYS = new Set([
  'a',
  'c',
  'f',
  'k',
  'l',
  'n',
  'r',
  's',
  't',
  'v',
  'w',
  'x',
  'y',
  'z',
  '/',
  '[',
  ']',
]);

async function readHostClipboardText(
  options?: {
    userInitiated?: boolean;
    profileId?: string;
  },
  bridgeApi?: Partial<ClaudeDeckBridgeApi> | null,
): Promise<string | null> {
  const readFn =
    typeof bridgeApi?.readClipboardText === 'function'
      ? bridgeApi.readClipboardText.bind(bridgeApi)
      : typeof window !== 'undefined' && typeof window.claudedeck?.readClipboardText === 'function'
        ? window.claudedeck.readClipboardText.bind(window.claudedeck)
        : null;
  if (readFn) {
    try {
      const payload = {
        userInitiated: Boolean(options?.userInitiated),
        ...(options?.profileId ? { profileId: options.profileId } : {}),
      };
      return await readFn(payload);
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

async function writeHostClipboardText(
  text: string,
  options?: { profileId?: string },
  bridgeApi?: Partial<ClaudeDeckBridgeApi> | null,
): Promise<boolean> {
  const writeFn =
    typeof bridgeApi?.writeClipboardText === 'function'
      ? bridgeApi.writeClipboardText.bind(bridgeApi)
      : typeof window !== 'undefined' && typeof window.claudedeck?.writeClipboardText === 'function'
        ? window.claudedeck.writeClipboardText.bind(window.claudedeck)
        : null;
  if (writeFn) {
    try {
      if (options?.profileId) {
        await writeFn(text, { profileId: options.profileId });
      } else {
        await writeFn(text);
      }
      return true;
    } catch {
      // Fall through to Web Clipboard API
    }
  }
  if (typeof navigator !== 'undefined' && typeof navigator.clipboard?.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

function hasHostClipboardReadSupport(bridgeApi?: Partial<ClaudeDeckBridgeApi> | null): boolean {
  if (typeof bridgeApi?.readClipboardText === 'function') {
    return true;
  }
  if (typeof window !== 'undefined' && typeof window.claudedeck?.readClipboardText === 'function') {
    return true;
  }
  return typeof navigator !== 'undefined' && typeof navigator.clipboard?.readText === 'function';
}

function resolveHostClipboardImageApi(bridgeApi?: Partial<ClaudeDeckBridgeApi> | null): {
  readHostClipboardImagePng: NonNullable<ClaudeDeckBridgeApi['readHostClipboardImagePng']>;
  pasteImageToVnc: NonNullable<ClaudeDeckBridgeApi['pasteImageToVnc']>;
} | null {
  const readFn =
    typeof bridgeApi?.readHostClipboardImagePng === 'function'
      ? bridgeApi.readHostClipboardImagePng.bind(bridgeApi)
      : typeof window !== 'undefined' &&
          typeof window.claudedeck?.readHostClipboardImagePng === 'function'
        ? window.claudedeck.readHostClipboardImagePng.bind(window.claudedeck)
        : null;
  const pasteFn =
    typeof bridgeApi?.pasteImageToVnc === 'function'
      ? bridgeApi.pasteImageToVnc.bind(bridgeApi)
      : typeof window !== 'undefined' && typeof window.claudedeck?.pasteImageToVnc === 'function'
        ? window.claudedeck.pasteImageToVnc.bind(window.claudedeck)
        : null;
  if (readFn && pasteFn) {
    return {
      readHostClipboardImagePng: readFn,
      pasteImageToVnc: pasteFn,
    };
  }
  return null;
}

interface VncTelemetrySnapshot {
  frameCount: number;
  rectCount: number;
}

interface VncTelemetryStore {
  getSnapshot: () => VncTelemetrySnapshot;
  subscribe: (listener: () => void) => () => void;
  publish: (frameCount: number, rectCount: number) => void;
}

function createVncTelemetryStore(): VncTelemetryStore {
  let snapshot: VncTelemetrySnapshot = { frameCount: 0, rectCount: 0 };
  const listeners = new Set<() => void>();
  return {
    getSnapshot: () => snapshot,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    publish: (frameCount, rectCount) => {
      if (snapshot.frameCount === frameCount && snapshot.rectCount === rectCount) {
        return;
      }
      snapshot = { frameCount, rectCount };
      for (const listener of listeners) {
        listener();
      }
    },
  };
}

interface VncTelemetryBadgeProps {
  store: VncTelemetryStore;
  rfbReady: boolean;
  connected: boolean;
  activeWidth: number;
  activeHeight: number;
  desktopName: string | null;
  isEn: boolean;
  wrapInBadgeRow?: boolean;
}

const VncTelemetryBadge = memo(function VncTelemetryBadge({
  store,
  rfbReady,
  connected,
  activeWidth,
  activeHeight,
  desktopName,
  isEn,
  wrapInBadgeRow = false,
}: VncTelemetryBadgeProps) {
  const { frameCount, rectCount } = useSyncExternalStore(
    store.subscribe,
    store.getSnapshot,
    store.getSnapshot,
  );

  if (rfbReady) {
    const badge = (
      <span
        className="badge badge--ok mono"
        data-testid="vnc-rfb-telemetry"
        title={desktopName ?? undefined}
      >
        RFB 3.8 · {activeWidth}x{activeHeight} · {rectCount} rects
      </span>
    );
    return wrapInBadgeRow ? <div className="badge-row">{badge}</div> : badge;
  }

  if (connected && !wrapInBadgeRow) {
    return (
      <span className="badge badge--ok mono">
        {isEn ? `Frames: ${frameCount}` : `帧数: ${frameCount}`}
      </span>
    );
  }

  return null;
});

function createImageDataSafe(
  ctx: CanvasRenderingContext2D,
  rgba: Uint8ClampedArray<ArrayBuffer>,
  width: number,
  height: number,
  alreadyOpaque = true,
): ImageData | null {
  if (!alreadyOpaque && rgba.length >= 4 && (rgba[3] !== 255 || rgba[rgba.length - 1] !== 255)) {
    fillOpaqueRgbaAlpha(rgba);
  }
  if (typeof ImageData !== 'undefined') {
    return new ImageData(rgba, width, height);
  }
  if (typeof ctx.createImageData === 'function') {
    const img = ctx.createImageData(width, height);
    img.data.set(rgba);
    return img;
  }
  return null;
}

function getLocalizedStatusLabel(status: VncConnectionStatus): string {
  switch (status) {
    case 'Connected':
      return '已连接';
    case 'Connecting':
      return '连接中';
    case 'Preview Ready':
      return '预览就绪';
    case 'Disconnected':
      return '未连接';
  }
}

export function VncCanvasViewer({
  profileId,
  endpoint,
  wsEndpoint = null,
  wsToken = null,
  autoVncPassword = null,
  hostname,
  profileName,
  runtimeMode,
  screenWidth,
  screenHeight,
  pixelRatio,
  api: apiProp,
  isRunning,
  isVisible = true,
  autoConnect = false,
  reconnectSignal,
  popoutMode = false,
  compactManagedControls = false,
  streamlinedWorkbenchMode = false,
  onLaunchRuntime,
  initialAutoResize = true,
  extraToolbarActions,
  onOpenPopout,
}: VncCanvasViewerProps) {
  const { isEn, t } = useUiLanguage();
  const isEnRef = useRef(isEn);
  isEnRef.current = isEn;
  const effectiveEndpoint = wsEndpoint ?? endpoint ?? 'ws://127.0.0.1:6080/websockify';
  const hasRuntimeEndpoint = Boolean(wsEndpoint || endpoint);

  const [targetUrl, setTargetUrl] = useState(() => sanitizeVncDisplayUrl(effectiveEndpoint));
  // Auto-wired wsToken stays strictly in memory (autoWsTokenRef); DOM <input> only binds optional manual override
  const [overrideToken, setOverrideToken] = useState('');
  // Optional RFC 6143 SecurityType 2 (VncAuth) password stays strictly in ephemeral React memory
  const [vncPassword, setVncPassword] = useState('');
  const [scaleMode, setScaleMode] = useState<VncScaleMode>('fit');
  const [autoResizeEnabled, setAutoResizeEnabled] = useState<boolean>(initialAutoResize);
  const [status, setStatus] = useState<VncConnectionStatus>(() =>
    isRunning && hasRuntimeEndpoint ? 'Preview Ready' : 'Disconnected',
  );
  const [statusDetail, setStatusDetail] = useState<BilingualStatusDetail>(() =>
    isRunning && hasRuntimeEndpoint
      ? effectiveEndpoint.startsWith('vnc://')
        ? {
            zh: '虚拟机 / Guest Xvnc 预览就绪，请切换到 ws://127.0.0.1:<端口> 以启用实时 RFB 桌面流。',
            en: 'Hypervisor / Guest Xvnc bundle ready. Switch endpoint to ws://127.0.0.1:<port> for live RFB streaming.',
          }
        : {
            zh: 'RFB 3.8 WebSocket 桥接就绪，点击「连接 VNC」即可实时串流隔离 Linux 桌面。',
            en: 'RFB 3.8 WebSocket bridge ready. Click Connect to stream live isolated Linux desktop.',
          }
      : {
          zh: '运行环境待命。请先启动当前隔离环境，或输入本地 ws://127.0.0.1:<端口> / 远程 wss:// RFB 端点进行连接。',
          en: 'Runtime standby. Start this isolated profile or enter a local ws://127.0.0.1:<port> or remote wss:// RFB endpoint to connect.',
        },
  );
  const [isDocumentHidden, setIsDocumentHidden] = useState<boolean>(() =>
    typeof document !== 'undefined'
      ? Boolean(document.hidden || document.visibilityState === 'hidden')
      : false,
  );
  const effectivelyVisible = isVisible !== false && !isDocumentHidden;
  const effectivelyVisibleRef = useRef(effectivelyVisible);
  effectivelyVisibleRef.current = effectivelyVisible;
  const telemetryStoreRef = useRef<VncTelemetryStore | null>(null);
  if (telemetryStoreRef.current === null) {
    telemetryStoreRef.current = createVncTelemetryStore();
  }
  const telemetryStore = telemetryStoreRef.current;
  const [rfbReady, setRfbReady] = useState(false);
  const [fbSize, setFbSize] = useState<{ width: number; height: number } | null>(null);
  const [desktopName, setDesktopName] = useState<string | null>(null);
  const [guestClipboardMeta, setGuestClipboardMeta] = useState<{
    preview: string;
    title: string;
    length: number;
  }>({ preview: '', title: '', length: 0 });
  const [outgoingClipboard, setOutgoingClipboard] = useState('');
  const [clipboardFeedback, setClipboardFeedback] = useState('');
  const [copiedGuestClipboard, setCopiedGuestClipboard] = useState(false);
  const [autoClipboardSync, setAutoClipboardSync] = useState(true);
  const [extClipboardReady, setExtClipboardReady] = useState(false);
  const [imeAnchor, setImeAnchor] = useState<{ left: number; top: number }>({ left: 24, top: 24 });
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [isDraggingFiles, setIsDraggingFiles] = useState(false);
  const [fileDropNotice, setFileDropNotice] = useState<{
    tone: 'busy' | 'ok' | 'err';
    text: string;
  } | null>(null);
  const [showPopoutTools, setShowPopoutTools] = useState(false);
  const [showStreamlinedTools, setShowStreamlinedTools] = useState(false);
  const [showManualConnectionControls, setShowManualConnectionControls] = useState(false);
  const [cursorStyle, setCursorStyle] = useState<VncCursorStyle>('dot');
  const [vncInputTranslateEnabled, setVncInputTranslateEnabled] = useState(true);
  const [stagedVncEnglishPreview, setStagedVncEnglishPreview] = useState<string | null>(null);
  const [vncTranslatingInput, setVncTranslatingInput] = useState(false);
  const [imeCanvasTranslating, setImeCanvasTranslating] = useState(false);
  const [showTranslationDrawer, setShowTranslationDrawer] = useState(false);
  const [autoTranslateGuestCopy, setAutoTranslateGuestCopy] = useState(true);
  const [translationState, setTranslationState] = useState<TranslationStateSnapshot | null>(null);
  const [reconnectingState, setReconnectingState] = useState<{
    attempt: number;
    maxAttempts: number;
    delayMs: number;
  } | null>(null);

  const viewerRootRef = useRef<HTMLDivElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const canvasCtxRef = useRef<{
    canvas: HTMLCanvasElement;
    ctx: CanvasRenderingContext2D;
  } | null>(null);
  const fbImageDataRef = useRef<ImageData | null>(null);
  const dirtyBoxRef = useRef<{
    minX: number;
    minY: number;
    maxX: number;
    maxY: number;
  } | null>(null);
  const apiPropRef = useRef<Partial<ClaudeDeckBridgeApi> | undefined>(apiProp);
  apiPropRef.current = apiProp;
  const translationStateRef = useRef<TranslationStateSnapshot | null>(translationState);
  translationStateRef.current = translationState;
  const showTranslationDrawerRef = useRef(showTranslationDrawer);
  showTranslationDrawerRef.current = showTranslationDrawer;
  const autoTranslateGuestCopyRef = useRef(autoTranslateGuestCopy);
  autoTranslateGuestCopyRef.current = autoTranslateGuestCopy;
  const vncInputTranslateEnabledRef = useRef(vncInputTranslateEnabled);
  vncInputTranslateEnabledRef.current = vncInputTranslateEnabled;
  const imeTranslateChainRef = useRef<Promise<void>>(Promise.resolve());
  const imeTranslateInFlightRef = useRef(0);
  const vncInputComposingRef = useRef(false);
  const lastCompositionEndAtRef = useRef(-Infinity);
  const lastTranslatedGuestCutRef = useRef<string | null>(null);
  const lastTranslatedGuestCutAtRef = useRef(0);
  const dragDepthRef = useRef(0);
  const fileDropNoticeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const showTransientDropNoticeRef = useRef<
    (tone: 'busy' | 'ok' | 'err', text: string, ttlMs?: number) => void
  >(() => {});
  const unmountedRef = useRef(false);
  const handshakeWatchdogTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const imeInputRef = useRef<HTMLTextAreaElement | null>(null);
  const autoConnectTriggeredRef = useRef<string | null>(null);
  const popoutOpeningRef = useRef(false);
  const wsRef = useRef<WebSocket | null>(null);
  const rfbRef = useRef<RfbClient | null>(null);
  const autoWsTokenRef = useRef<string | null>(wsToken);
  autoWsTokenRef.current = wsToken;
  const autoVncPasswordRef = useRef<string | null>(autoVncPassword);
  autoVncPasswordRef.current = autoVncPassword;
  const profileIdRef = useRef<string | undefined>(profileId);
  profileIdRef.current = profileId;
  const isRunningRef = useRef(isRunning);
  isRunningRef.current = isRunning;
  const hasRuntimeEndpointRef = useRef(hasRuntimeEndpoint);
  hasRuntimeEndpointRef.current = hasRuntimeEndpoint;
  const autoConnectRef = useRef(autoConnect);
  autoConnectRef.current = autoConnect;
  const manualDisconnectRef = useRef(false);
  const everCompletedHandshakeRef = useRef(false);
  const reconnectAttemptRef = useRef(0);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastConnectedUrlRef = useRef<string | null>(null);
  const prevReconnectSignalRef = useRef(reconnectSignal);
  const autoClipboardSyncRef = useRef(autoClipboardSync);
  autoClipboardSyncRef.current = autoClipboardSync;
  const lastHostClipboardRef = useRef<string | null>(null);
  const guestClipboardRef = useRef('');
  const isComposingRef = useRef(false);
  const recentCompositionCommitRef = useRef<{ text: string; at: number } | null>(null);
  const inputQueueRef = useRef<QueuedInputItem[]>([]);
  const pasteDrainingRef = useRef(false);
  const activePasteProvidedHandlerRef = useRef<(() => void) | null>(null);
  const savedBeforeImeClipboardRef = useRef<string | null>(null);
  const recentTransientImeTextsRef = useRef<Map<string, number>>(new Map());
  const pasteDispatchTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());
  const restoreClipboardTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const activeButtonsMaskRef = useRef(0);
  const lastPointerPosRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const lastSentMoveRef = useRef<{ x: number; y: number; mask: number } | null>(null);
  const wheelAccumRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const pressedKeysRef = useRef<Map<string, number>>(new Map());
  const blobQueueRef = useRef<Promise<void>>(Promise.resolve());
  const pendingBlobCountRef = useRef(0);
  const rfbReadyRef = useRef(false);
  const frameCountRef = useRef(0);
  const flushedFrameCountRef = useRef(0);
  const lastFrameFlushRef = useRef(0);
  const frameFlushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const rectCountRef = useRef(0);
  const flushedRectCountRef = useRef(0);
  const lastRectFlushRef = useRef(0);
  const rectFlushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const clipboardFeedbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const autoResizeDebounceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const initialAutoResizeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const autoResizeEnabledRef = useRef(autoResizeEnabled);
  autoResizeEnabledRef.current = autoResizeEnabled;
  const scaleModeRef = useRef<VncScaleMode>(scaleMode);
  scaleModeRef.current = scaleMode;
  const statusRef = useRef<VncConnectionStatus>(status);
  statusRef.current = status;
  const lastClipboardAnnounceRef = useRef('');
  const endpointInputId = useId();
  const tokenInputId = useId();
  const vncPasswordInputId = useId();
  const clipboardInputId = useId();

  const clearClipboardFeedbackTimer = useCallback(() => {
    if (clipboardFeedbackTimerRef.current !== null) {
      globalThis.clearTimeout(clipboardFeedbackTimerRef.current);
      clipboardFeedbackTimerRef.current = null;
    }
  }, []);

  const announceClipboardFeedback = useCallback(
    (message: string, copiedFlag = false) => {
      clearClipboardFeedbackTimer();
      let nextMessage = message;
      if (nextMessage === lastClipboardAnnounceRef.current) {
        nextMessage += '\u00A0';
      }
      lastClipboardAnnounceRef.current = nextMessage;
      setCopiedGuestClipboard(copiedFlag);
      setClipboardFeedback(nextMessage);
      clipboardFeedbackTimerRef.current = globalThis.setTimeout(() => {
        clipboardFeedbackTimerRef.current = null;
        setCopiedGuestClipboard(false);
        setClipboardFeedback('');
      }, 3000);
    },
    [clearClipboardFeedbackTimer],
  );

  const clearTelemetryTimers = useCallback(() => {
    if (frameFlushTimerRef.current !== null) {
      globalThis.clearTimeout(frameFlushTimerRef.current);
      frameFlushTimerRef.current = null;
    }
    if (rectFlushTimerRef.current !== null) {
      globalThis.clearTimeout(rectFlushTimerRef.current);
      rectFlushTimerRef.current = null;
    }
  }, []);

  const resetTelemetryCounters = useCallback(() => {
    clearTelemetryTimers();
    rfbReadyRef.current = false;
    frameCountRef.current = 0;
    flushedFrameCountRef.current = 0;
    lastFrameFlushRef.current = 0;
    rectCountRef.current = 0;
    flushedRectCountRef.current = 0;
    lastRectFlushRef.current = 0;
    telemetryStore.publish(0, 0);
  }, [clearTelemetryTimers, telemetryStore]);

  const flushTelemetryThrottled = useCallback(
    (activeWs: WebSocket) => {
      if (!effectivelyVisibleRef.current) {
        return;
      }
      const now = Date.now();

      if (rectCountRef.current !== flushedRectCountRef.current) {
        const elapsedRect = now - lastRectFlushRef.current;
        if (lastRectFlushRef.current === 0 || elapsedRect >= TELEMETRY_THROTTLE_MS) {
          if (rectFlushTimerRef.current !== null) {
            globalThis.clearTimeout(rectFlushTimerRef.current);
            rectFlushTimerRef.current = null;
          }
          lastRectFlushRef.current = now;
          flushedRectCountRef.current = rectCountRef.current;
          telemetryStore.publish(flushedFrameCountRef.current, flushedRectCountRef.current);
        } else if (rectFlushTimerRef.current === null) {
          rectFlushTimerRef.current = globalThis.setTimeout(() => {
            rectFlushTimerRef.current = null;
            if (wsRef.current !== activeWs || !effectivelyVisibleRef.current) return;
            lastRectFlushRef.current = Date.now();
            flushedRectCountRef.current = rectCountRef.current;
            telemetryStore.publish(flushedFrameCountRef.current, flushedRectCountRef.current);
          }, TELEMETRY_THROTTLE_MS - elapsedRect);
        }
      }

      if (!rfbReadyRef.current && frameCountRef.current !== flushedFrameCountRef.current) {
        const elapsedFrame = now - lastFrameFlushRef.current;
        if (lastFrameFlushRef.current === 0 || elapsedFrame >= TELEMETRY_THROTTLE_MS) {
          if (frameFlushTimerRef.current !== null) {
            globalThis.clearTimeout(frameFlushTimerRef.current);
            frameFlushTimerRef.current = null;
          }
          lastFrameFlushRef.current = now;
          flushedFrameCountRef.current = frameCountRef.current;
          telemetryStore.publish(flushedFrameCountRef.current, flushedRectCountRef.current);
        } else if (frameFlushTimerRef.current === null) {
          frameFlushTimerRef.current = globalThis.setTimeout(() => {
            frameFlushTimerRef.current = null;
            if (wsRef.current !== activeWs || rfbReadyRef.current || !effectivelyVisibleRef.current) {
              return;
            }
            lastFrameFlushRef.current = Date.now();
            flushedFrameCountRef.current = frameCountRef.current;
            telemetryStore.publish(flushedFrameCountRef.current, flushedRectCountRef.current);
          }, TELEMETRY_THROTTLE_MS - elapsedFrame);
        }
      }
    },
    [telemetryStore],
  );

  const releaseAllHeldKeys = useCallback((sendKeyUp: boolean) => {
    if (pressedKeysRef.current.size === 0) return;
    const heldKeysyms = Array.from(pressedKeysRef.current.values());
    pressedKeysRef.current.clear();
    if (!sendKeyUp) return;
    const ws = wsRef.current;
    if (!rfbReadyRef.current || !ws || ws.readyState !== WebSocket.OPEN) {
      return;
    }
    for (const keysym of heldKeysyms) {
      try {
        ws.send(encodeKeyEvent(false, keysym));
      } catch {
        // Ignore send errors during teardown
      }
    }
  }, []);

  const recordTransientImeText = useCallback((normalizedText: string) => {
    if (!normalizedText) return;
    const now = Date.now();
    const map = recentTransientImeTextsRef.current;
    for (const [k, exp] of map) {
      if (exp <= now) {
        map.delete(k);
      }
    }
    map.delete(normalizedText);
    map.set(normalizedText, now + TRANSIENT_IME_ECHO_TTL_MS);
    while (map.size > TRANSIENT_IME_MAX_ENTRIES) {
      const oldestKey = map.keys().next().value;
      if (oldestKey === undefined) break;
      map.delete(oldestKey);
    }
  }, []);

  const isRecentTransientImeText = useCallback((normalizedText: string): boolean => {
    if (!normalizedText) return false;
    const map = recentTransientImeTextsRef.current;
    const exp = map.get(normalizedText);
    if (exp === undefined) return false;
    if (exp <= Date.now()) {
      map.delete(normalizedText);
      return false;
    }
    return true;
  }, []);

  const getCachedCanvasContext = useCallback((): CanvasRenderingContext2D | null => {
    const canvas = canvasRef.current;
    if (!canvas) {
      canvasCtxRef.current = null;
      return null;
    }
    const cached = canvasCtxRef.current;
    if (cached && cached.canvas === canvas) {
      return cached.ctx;
    }
    const ctx = getCanvasContextSafe(canvas);
    canvasCtxRef.current = ctx ? { canvas, ctx } : null;
    return ctx;
  }, []);

  const resolveLiveApi = useCallback((): Partial<ClaudeDeckBridgeApi> | null => {
    if (apiPropRef.current) {
      return apiPropRef.current;
    }
    if (typeof window !== 'undefined' && window.claudedeck) {
      return window.claudedeck as Partial<ClaudeDeckBridgeApi>;
    }
    try {
      return getBridgeApi();
    } catch {
      return null;
    }
  }, []);

  const ensureFramebufferImageData = useCallback((width: number, height: number) => {
    dirtyBoxRef.current = null;
    if (typeof ImageData !== 'function' || width <= 0 || height <= 0) {
      fbImageDataRef.current = null;
      return;
    }
    const existing = fbImageDataRef.current;
    if (existing && existing.width === width && existing.height === height) {
      return;
    }
    try {
      fbImageDataRef.current = new ImageData(width, height);
    } catch {
      fbImageDataRef.current = null;
    }
  }, []);

  const flushDirtyFramebuffer = useCallback(() => {
    const dirty = dirtyBoxRef.current;
    const fbImg = fbImageDataRef.current;
    if (!dirty || !fbImg) {
      dirtyBoxRef.current = null;
      return;
    }
    dirtyBoxRef.current = null;
    const dirtyW = dirty.maxX - dirty.minX;
    const dirtyH = dirty.maxY - dirty.minY;
    if (dirtyW <= 0 || dirtyH <= 0) {
      return;
    }
    const ctx = getCachedCanvasContext();
    if (!ctx) {
      return;
    }
    ctx.putImageData(fbImg, 0, 0, dirty.minX, dirty.minY, dirtyW, dirtyH);
  }, [getCachedCanvasContext]);

  const getRestorableClipboardSnapshot = useCallback((): string | null => {
    const candidate = autoClipboardSyncRef.current
      ? lastHostClipboardRef.current || guestClipboardRef.current
      : guestClipboardRef.current;
    return candidate && candidate.length > 0 ? candidate : null;
  }, []);

  const cancelPendingClipboardRestore = useCallback(() => {
    if (restoreClipboardTimerRef.current !== null) {
      globalThis.clearTimeout(restoreClipboardTimerRef.current);
      restoreClipboardTimerRef.current = null;
    }
    savedBeforeImeClipboardRef.current = null;
  }, []);

  const clearClipboardTimers = useCallback(() => {
    for (const timer of pasteDispatchTimersRef.current) {
      globalThis.clearTimeout(timer);
    }
    pasteDispatchTimersRef.current.clear();
    if (restoreClipboardTimerRef.current !== null) {
      globalThis.clearTimeout(restoreClipboardTimerRef.current);
      restoreClipboardTimerRef.current = null;
    }
    inputQueueRef.current = [];
    pasteDrainingRef.current = false;
    activePasteProvidedHandlerRef.current = null;
    savedBeforeImeClipboardRef.current = null;
  }, []);

  const clearHandshakeWatchdogTimer = useCallback(() => {
    if (handshakeWatchdogTimerRef.current !== null) {
      globalThis.clearTimeout(handshakeWatchdogTimerRef.current);
      handshakeWatchdogTimerRef.current = null;
    }
  }, []);

  const clearReconnectTimer = useCallback(() => {
    if (reconnectTimerRef.current !== null) {
      globalThis.clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
    setReconnectingState(null);
  }, []);

  const updateGuestClipboard = useCallback((text: string) => {
    guestClipboardRef.current = text;
    if (text.length === 0) {
      setGuestClipboardMeta((prev) =>
        prev.length === 0 ? prev : { preview: '', title: '', length: 0 },
      );
      return;
    }
    setGuestClipboardMeta({
      preview: truncateWithEllipsis(text, MAX_CLIPBOARD_PREVIEW_CHARS),
      title: truncateWithEllipsis(text, MAX_CLIPBOARD_TITLE_CHARS),
      length: text.length,
    });
  }, []);

  const clearAutoResizeTimers = useCallback(() => {
    if (autoResizeDebounceTimerRef.current !== null) {
      globalThis.clearTimeout(autoResizeDebounceTimerRef.current);
      autoResizeDebounceTimerRef.current = null;
    }
    if (initialAutoResizeTimerRef.current !== null) {
      globalThis.clearTimeout(initialAutoResizeTimerRef.current);
      initialAutoResizeTimerRef.current = null;
    }
  }, []);

  const closeActiveSocket = useCallback(() => {
    clearHandshakeWatchdogTimer();
    clearAutoResizeTimers();
    clearReconnectTimer();
    releaseAllHeldKeys(true);
    clearTelemetryTimers();
    clearClipboardFeedbackTimer();
    clearClipboardTimers();
    recentTransientImeTextsRef.current.clear();
    lastTranslatedGuestCutRef.current = null;
    fbImageDataRef.current = null;
    dirtyBoxRef.current = null;
    vncInputComposingRef.current = false;
    autoConnectTriggeredRef.current = null;
    popoutOpeningRef.current = false;
    rfbReadyRef.current = false;
    isComposingRef.current = false;
    recentCompositionCommitRef.current = null;
    if (imeInputRef.current) {
      imeInputRef.current.value = '';
    }
    lastHostClipboardRef.current = null;
    guestClipboardRef.current = '';
    pendingBlobCountRef.current = 0;
    blobQueueRef.current = Promise.resolve();
    imeTranslateChainRef.current = Promise.resolve();
    imeTranslateInFlightRef.current = 0;

    const rfb = rfbRef.current;
    rfbRef.current = null;
    if (rfb) {
      rfb.close();
    }
    activeButtonsMaskRef.current = 0;
    lastPointerPosRef.current = { x: 0, y: 0 };
    lastSentMoveRef.current = null;
    wheelAccumRef.current = { x: 0, y: 0 };

    const ws = wsRef.current;
    wsRef.current = null;
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          ws.close();
        }
      } catch {
        // Ignore teardown errors
      }
    }
  }, [
    clearAutoResizeTimers,
    clearClipboardFeedbackTimer,
    clearClipboardTimers,
    clearHandshakeWatchdogTimer,
    clearReconnectTimer,
    clearTelemetryTimers,
    releaseAllHeldKeys,
  ]);

  // Sync default endpoint, clear optional credentials & clean up previous socket on prop changes
  useEffect(() => {
    manualDisconnectRef.current = false;
    everCompletedHandshakeRef.current = false;
    reconnectAttemptRef.current = 0;
    lastConnectedUrlRef.current = null;
    closeActiveSocket();
    resetTelemetryCounters();
    setOverrideToken('');
    setVncPassword('');
    updateGuestClipboard('');
    setOutgoingClipboard('');
    setStagedVncEnglishPreview(null);
    setVncTranslatingInput(false);
    setImeCanvasTranslating(false);
    setClipboardFeedback('');
    setCopiedGuestClipboard(false);
    setExtClipboardReady(false);
    setTargetUrl(sanitizeVncDisplayUrl(effectiveEndpoint));
    setRfbReady(false);
    setFbSize(null);
    setDesktopName(null);
    if (isRunning && hasRuntimeEndpoint) {
      setStatus('Preview Ready');
      setStatusDetail(
        effectiveEndpoint.startsWith('vnc://')
          ? {
              zh: '虚拟机 / 容器 Xvnc 预览模式已激活，请指向本地 websockify ws://127.0.0.1:<端口> 以开启实时 RFB 串流。',
              en: 'Hypervisor VM / Container Xvnc bundle-preview mode active. Point to local websockify ws://127.0.0.1:<port> for live browser RFB stream.',
            }
          : {
              zh: 'RFB 3.8 WebSocket 端点就绪，点击「连接 VNC」即可实时访问隔离 Linux 桌面。',
              en: 'RFB 3.8 WebSocket endpoint ready. Click Connect to stream isolated Linux desktop.',
            },
      );
    } else {
      setStatus('Disconnected');
      setStatusDetail({
        zh: '隔离桌面流未连接。请启动当前环境运行时，或连接到 WebSocket RFB 桥接端点。',
        en: 'Isolated desktop stream disconnected. Launch the profile runtime or connect to a WebSocket RFB bridge.',
      });
    }
  }, [
    effectiveEndpoint,
    hasRuntimeEndpoint,
    wsToken,
    autoVncPassword,
    hostname,
    isRunning,
    closeActiveSocket,
    resetTelemetryCounters,
    updateGuestClipboard,
  ]);

  // Guaranteed WebSocket + RFB + timer cleanup on unmount
  useEffect(() => {
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
      if (fileDropNoticeTimerRef.current !== null) {
        globalThis.clearTimeout(fileDropNoticeTimerRef.current);
        fileDropNoticeTimerRef.current = null;
      }
      closeActiveSocket();
    };
  }, [closeActiveSocket]);

  // Track document visibility so hidden windows/tabs pause RFB framebuffer polling cleanly
  useEffect(() => {
    if (typeof document === 'undefined') return;
    const syncDocumentVisibility = () => {
      setIsDocumentHidden(Boolean(document.hidden || document.visibilityState === 'hidden'));
    };
    syncDocumentVisibility();
    document.addEventListener('visibilitychange', syncDocumentVisibility);
    return () => document.removeEventListener('visibilitychange', syncDocumentVisibility);
  }, []);

  // Track native Fullscreen API transitions cleanly
  useEffect(() => {
    if (typeof document === 'undefined') return;
    const onFsChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement && document.fullscreenElement === viewerRootRef.current));
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  const handleToggleFullscreen = () => {
    if (typeof document === 'undefined') return;
    const rootEl = viewerRootRef.current;
    if (!rootEl) return;
    if (document.fullscreenElement === rootEl) {
      void document.exitFullscreen?.().catch(() => undefined);
    } else if (typeof rootEl.requestFullscreen === 'function') {
      void rootEl.requestFullscreen().catch(() => undefined);
    }
  };

  const activeWidth = fbSize?.width ?? screenWidth;
  const activeHeight = fbSize?.height ?? screenHeight;
  const effectiveDisplayScale = useMemo(
    () =>
      resolveEffectiveDisplayScale({
        screenWidth,
        pixelRatio: pixelRatio ?? 1,
        customConfigured: pixelRatio !== undefined,
      }),
    [pixelRatio, screenWidth],
  );
  const effectiveDisplayScaleRef = useRef(effectiveDisplayScale);
  effectiveDisplayScaleRef.current = effectiveDisplayScale;

  const syncStageDesktopSizeNow = useCallback((): boolean => {
    if (
      !effectivelyVisibleRef.current ||
      statusRef.current !== 'Connected' ||
      !rfbReadyRef.current ||
      scaleModeRef.current !== 'fit' ||
      !autoResizeEnabledRef.current
    ) {
      return false;
    }
    const stageEl = stageRef.current;
    const client = rfbRef.current;
    if (!stageEl || !client || !client.supportsExtendedDesktopSize) {
      return false;
    }
    const cssWidth = stageEl.clientWidth;
    const cssHeight = stageEl.clientHeight;
    if (cssWidth <= 0 || cssHeight <= 0) {
      return false;
    }
    const desiredScale = effectiveDisplayScaleRef.current;
    const boundedScale = Math.min(
      desiredScale,
      MAX_SET_DESKTOP_WIDTH / cssWidth,
      MAX_SET_DESKTOP_HEIGHT / cssHeight,
    );
    const appliedScale = boundedScale > 0 ? boundedScale : 1;
    const clamped = clampDesktopSize(
      Math.round(cssWidth * appliedScale),
      Math.round(cssHeight * appliedScale),
    );
    return client.requestDesktopSize(clamped.width, clamped.height);
  }, []);

  const scheduleInitialStageDesktopSizeSync = useCallback(() => {
    if (initialAutoResizeTimerRef.current !== null) {
      globalThis.clearTimeout(initialAutoResizeTimerRef.current);
    }
    initialAutoResizeTimerRef.current = globalThis.setTimeout(() => {
      initialAutoResizeTimerRef.current = null;
      syncStageDesktopSizeNow();
    }, VNC_INITIAL_RESIZE_SYNC_DELAY_MS);
  }, [syncStageDesktopSizeNow]);

  const scheduleDebouncedStageDesktopSizeSync = useCallback(() => {
    if (
      statusRef.current !== 'Connected' ||
      !rfbReadyRef.current ||
      scaleModeRef.current !== 'fit' ||
      !autoResizeEnabledRef.current
    ) {
      return;
    }
    if (autoResizeDebounceTimerRef.current !== null) {
      globalThis.clearTimeout(autoResizeDebounceTimerRef.current);
    }
    autoResizeDebounceTimerRef.current = globalThis.setTimeout(() => {
      autoResizeDebounceTimerRef.current = null;
      syncStageDesktopSizeNow();
    }, VNC_AUTO_RESIZE_DEBOUNCE_MS);
  }, [syncStageDesktopSizeNow]);

  const prevEffectivelyVisibleRef = useRef(effectivelyVisible);

  // Pause/resume RFB framebuffer update polling, telemetry, and auto-resize sync when visibility changes
  useEffect(() => {
    const wasVisible = prevEffectivelyVisibleRef.current;
    prevEffectivelyVisibleRef.current = effectivelyVisible;
    rfbRef.current?.setPaused(!effectivelyVisible);
    if (!effectivelyVisible) {
      clearTelemetryTimers();
      return;
    }
    if (wsRef.current && rfbRef.current) {
      flushedFrameCountRef.current = frameCountRef.current;
      flushedRectCountRef.current = rectCountRef.current;
      telemetryStore.publish(flushedFrameCountRef.current, flushedRectCountRef.current);
    }
    if (!wasVisible && rfbReadyRef.current) {
      scheduleDebouncedStageDesktopSizeSync();
    }
  }, [
    clearTelemetryTimers,
    effectivelyVisible,
    scheduleDebouncedStageDesktopSizeSync,
    telemetryStore,
  ]);

  useEffect(() => {
    if (typeof ResizeObserver === 'undefined') {
      return;
    }
    const stageEl = stageRef.current;
    if (!stageEl) {
      return;
    }
    if (status !== 'Connected' || !rfbReady || scaleMode !== 'fit' || !autoResizeEnabled) {
      if (autoResizeDebounceTimerRef.current !== null) {
        globalThis.clearTimeout(autoResizeDebounceTimerRef.current);
        autoResizeDebounceTimerRef.current = null;
      }
      return;
    }

    const observer = new ResizeObserver(() => {
      scheduleDebouncedStageDesktopSizeSync();
    });
    observer.observe(stageEl);

    return () => {
      observer.disconnect();
      if (autoResizeDebounceTimerRef.current !== null) {
        globalThis.clearTimeout(autoResizeDebounceTimerRef.current);
        autoResizeDebounceTimerRef.current = null;
      }
    };
  }, [autoResizeEnabled, rfbReady, scaleMode, scheduleDebouncedStageDesktopSizeSync, status]);
  const nativeCanvasStyle = useMemo(() => {
    if (scaleMode !== '1:1') {
      return undefined;
    }
    const hostRetina =
      typeof window !== 'undefined' && Number.isFinite(window.devicePixelRatio)
        ? window.devicePixelRatio >= 2
        : false;
    if (pixelRatio === 2 || (effectiveDisplayScale === 2 && hostRetina)) {
      return {
        width: `${Math.max(1, Math.round(activeWidth / 2))}px`,
        height: `${Math.max(1, Math.round(activeHeight / 2))}px`,
      };
    }
    return undefined;
  }, [activeHeight, activeWidth, effectiveDisplayScale, pixelRatio, scaleMode]);

  const liveApiForRender = (() => {
    if (apiProp) return apiProp;
    if (typeof window !== 'undefined' && window.claudedeck) {
      return window.claudedeck as Partial<ClaudeDeckBridgeApi>;
    }
    try {
      return getBridgeApi();
    } catch {
      return null;
    }
  })();
  const canUseTranslation = Boolean(
    profileId && liveApiForRender && typeof liveApiForRender.translateText === 'function',
  );

  // Sync translation settings snapshot when translation bridge is active
  useEffect(() => {
    if (!canUseTranslation) {
      setTranslationState(null);
      return;
    }
    const liveApi = resolveLiveApi();
    if (!liveApi || typeof liveApi.getTranslationState !== 'function') {
      return;
    }
    let cancelled = false;
    const syncState = async () => {
      try {
        const snap = await liveApi.getTranslationState!();
        if (!cancelled) {
          setTranslationState(snap);
        }
      } catch {
        // Non-fatal in VNC viewer
      }
    };
    void syncState();

    const subscribe = (
      liveApi as { onStateChanged?: (cb: () => void) => (() => void) | void }
    ).onStateChanged;
    if (typeof subscribe !== 'function') {
      return () => {
        cancelled = true;
      };
    }
    let scheduled = false;
    const unsubscribe = subscribe(() => {
      if (cancelled || scheduled) return;
      scheduled = true;
      queueMicrotask(() => {
        scheduled = false;
        if (!cancelled) {
          void syncState();
        }
      });
    });
    return () => {
      cancelled = true;
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [canUseTranslation, profileId, resolveLiveApi]);

  // Keep canvas backing store synced to profile display dimensions only while RFB is inactive;
  // when RFB is active, onFramebufferInit owns canvas.width/height imperatively so React re-renders
  // never reset the canvas backing store and wipe decoded framebuffer pixels.
  useLayoutEffect(() => {
    if (rfbReady) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    if (canvas.width !== screenWidth) {
      canvas.width = screenWidth;
    }
    if (canvas.height !== screenHeight) {
      canvas.height = screenHeight;
    }
  }, [screenWidth, screenHeight, rfbReady]);

  // Draw crisp dark obsidian telemetry backdrop onto canvas when RFB framebuffer is not active (safe in jsdom)
  useEffect(() => {
    if (rfbReady) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    if (typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent)) {
      return;
    }
    const ctx = getCachedCanvasContext();
    if (!ctx) return;

    ctx.fillStyle = '#070b12';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // Subtle engineering coordinate grid
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.06)';
    ctx.lineWidth = 1;
    const step = 48;
    for (let x = 0; x <= canvas.width; x += step) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, canvas.height);
      ctx.stroke();
    }
    for (let y = 0; y <= canvas.height; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(canvas.width, y);
      ctx.stroke();
    }
  }, [screenWidth, screenHeight, status, rfbReady, getCachedCanvasContext]);

  const handleConnect = (overrideUrl?: string, options?: { isAutoRetry?: boolean }) => {
    if (!options?.isAutoRetry) {
      manualDisconnectRef.current = false;
      reconnectAttemptRef.current = 0;
    }
    closeActiveSocket();
    const rawCandidateUrl = typeof overrideUrl === 'string' ? overrideUrl : targetUrl;
    if (typeof overrideUrl === 'string' && overrideUrl !== targetUrl) {
      setTargetUrl(overrideUrl);
    }
    const trimmed = rawCandidateUrl.trim();
    if (!trimmed) {
      setStatus('Disconnected');
      setStatusDetail({
        zh: '请输入目标 RFB / WebSocket 端点地址。',
        en: 'Target RFB / WebSocket endpoint is required.',
      });
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      setStatus('Disconnected');
      setStatusDetail({
        zh: '无效的 RFB / WebSocket 端点 URL，请使用 ws://127.0.0.1:<端口>/...、wss://<主机>/... 或 vnc://...',
        en: 'Invalid RFB / WebSocket endpoint URL. Use ws://127.0.0.1:<port>/..., wss://<host>/..., or vnc://...',
      });
      return;
    }

    if (parsed.protocol === 'vnc:') {
      setStatus('Preview Ready');
      setStatusDetail({
        zh: '检测到原生 vnc:// 端点（预览模式）。浏览器内嵌 RFB 需要本地 ws://127.0.0.1:<端口> 或远程 wss:// websockify 桥接。',
        en: 'Raw vnc:// endpoint detected in bundle-preview mode. Native browser RFB requires a local ws://127.0.0.1:<port> or remote wss:// websockify bridge.',
      });
      return;
    }

    if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
      setStatus('Disconnected');
      setStatusDetail({
        zh: `不支持的协议 "${parsed.protocol}"：请使用 ws://127.0.0.1:...、wss://... 或 vnc://...`,
        en: `Unsupported scheme "${parsed.protocol}": use ws://127.0.0.1:... , wss://... , or vnc://...`,
      });
      return;
    }

    const loopback = isLoopbackHost(parsed.hostname);
    if (parsed.protocol === 'ws:' && !loopback) {
      setStatus('Disconnected');
      setStatusDetail({
        zh: '安全策略已拦截指向非回环或不支持的 IPv6 主机的明文 ws:// 连接；远程 VNC 流必须使用加密 wss://（CSP 仅允许 127.0.0.1 或 localhost 使用明文 ws://）。(Security policy blocked cleartext ws:// to a non-loopback or unsupported IPv6 host.)',
        en: 'Security policy blocked cleartext ws:// to a non-loopback or unsupported IPv6 host. Remote VNC streams require encrypted wss:// (cleartext ws:// is allowed only for 127.0.0.1 or localhost per CSP).',
      });
      return;
    }

    if (typeof WebSocket === 'undefined') {
      setStatus('Preview Ready');
      setStatusDetail({
        zh: '当前运行环境不支持 WebSocket 客户端。',
        en: 'WebSocket client unavailable in this environment.',
      });
      return;
    }

    // Attach bearer token strictly in memory for local loopback WsVncBridge without mutating DOM/state URL
    const connectUrl = new URL(parsed.toString());
    const trimmedOverride = overrideToken.trim();
    const trimmedAutoToken = (autoWsTokenRef.current ?? '').trim();
    let autoTokenMatchesTarget = false;
    if (!trimmedOverride && trimmedAutoToken && loopback) {
      try {
        const expected = new URL(effectiveEndpoint);
        autoTokenMatchesTarget =
          (expected.protocol === 'ws:' || expected.protocol === 'wss:') &&
          parsed.origin === expected.origin &&
          parsed.pathname === expected.pathname;
      } catch {
        // Fail-closed: never attach auto-wired token if expected endpoint cannot be parsed
        autoTokenMatchesTarget = false;
      }
    }
    const tokenToAttach = loopback
      ? trimmedOverride || (autoTokenMatchesTarget ? trimmedAutoToken : '')
      : '';
    if (tokenToAttach) {
      connectUrl.searchParams.set('token', tokenToAttach);
    }
    const remoteOverrideIgnored = !loopback && Boolean(trimmedOverride);
    lastConnectedUrlRef.current = trimmed;

    resetTelemetryCounters();
    setStatus('Connecting');
    setStatusDetail(
      remoteOverrideIgnored
        ? {
            zh: '正在建立远程加密 wss:// RFB 会话（安全保护已忽略远程 URL 查询参数令牌，请通过 TLS/隧道认证）...',
            en: 'Opening remote wss:// RFB session (override token omitted from remote query string; authenticate via TLS/tunnel)...',
          }
        : {
            zh: '正在建立隔离 RFB WebSocket 会话...',
            en: 'Opening isolated RFB WebSocket session...',
          },
    );
    setRfbReady(false);
    setFbSize(null);
    setDesktopName(null);
    updateGuestClipboard('');
    setOutgoingClipboard('');
    setStagedVncEnglishPreview(null);
    setVncTranslatingInput(false);
    setImeCanvasTranslating(false);
    setClipboardFeedback('');
    setCopiedGuestClipboard(false);
    setExtClipboardReady(false);

    try {
      const ws = new WebSocket(connectUrl.toString(), ['binary']);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;
      let hadProtocolError = false;
      let hadTransportError = false;
      let hadHandshakeTimeout = false;
      let initialExtDesktopSizeSynced = false;

      const armHandshakeWatchdog = () => {
        clearHandshakeWatchdogTimer();
        handshakeWatchdogTimerRef.current = globalThis.setTimeout(() => {
          handshakeWatchdogTimerRef.current = null;
          if (wsRef.current !== ws || rfbReadyRef.current) {
            return;
          }
          hadHandshakeTimeout = true;
          const closeHandler = ws.onclose;
          ws.onopen = null;
          ws.onmessage = null;
          ws.onerror = null;
          ws.onclose = null;
          try {
            ws.close();
          } catch {
            // Ignore close error on stalled transport
          }
          if (typeof closeHandler === 'function') {
            closeHandler.call(
              ws,
              { code: 4008, reason: 'RFB handshake timeout', wasClean: false } as CloseEvent,
            );
          }
        }, RFB_HANDSHAKE_TIMEOUT_MS);
      };
      armHandshakeWatchdog();

      const trimmedAutoVncPassword = (autoVncPasswordRef.current ?? '').trim();
      const effectiveVncPassword =
        vncPassword.length > 0
          ? vncPassword
          : loopback && autoTokenMatchesTarget && trimmedAutoVncPassword
            ? trimmedAutoVncPassword
            : undefined;

      const rfb = new RfbClient({
        vncPassword: effectiveVncPassword,
        send: (data: Uint8Array) => {
          if (wsRef.current !== ws || ws.readyState !== WebSocket.OPEN) {
            return;
          }
          try {
            ws.send(data);
          } catch {
            // Handled by socket error/close listeners
          }
        },
        onFramebufferInit: ({ width, height, desktopName: name }) => {
          if (wsRef.current !== ws) return;
          clearHandshakeWatchdogTimer();
          rfb.setPaused(!effectivelyVisibleRef.current);
          const canvas = canvasRef.current;
          if (canvas) {
            if (canvas.width !== width) {
              canvas.width = width;
            }
            if (canvas.height !== height) {
              canvas.height = height;
            }
          }
          ensureFramebufferImageData(width, height);
          rfbReadyRef.current = true;
          everCompletedHandshakeRef.current = true;
          reconnectAttemptRef.current = 0;
          setReconnectingState(null);
          setFbSize({ width, height });
          setDesktopName(name || null);
          setRfbReady(true);
          statusRef.current = 'Connected';
          setStatus('Connected');
          setStatusDetail({
            zh: `RFB 3.8 握手完成 (${width}x${height}${name ? ` · ${name}` : ''})，鼠标与键盘实时交互已激活。`,
            en: `RFB 3.8 handshake complete (${width}x${height}${name ? ` · ${name}` : ''}). Interactive pointer & keyboard forwarding active.`,
          });
          scheduleInitialStageDesktopSizeSync();
        },
        onExtendedDesktopSize: () => {
          if (wsRef.current !== ws || initialExtDesktopSizeSynced) return;
          initialExtDesktopSizeSynced = true;
          scheduleInitialStageDesktopSizeSync();
        },
        onDesktopResize: (width, height) => {
          if (wsRef.current !== ws) return;
          const canvas = canvasRef.current;
          if (canvas) {
            if (canvas.width !== width) {
              canvas.width = width;
            }
            if (canvas.height !== height) {
              canvas.height = height;
            }
          }
          ensureFramebufferImageData(width, height);
          setFbSize((prev) =>
            prev && prev.width === width && prev.height === height ? prev : { width, height },
          );
          setStatusDetail({
            zh: `RFB 3.8 远程桌面分辨率已动态调整为 ${width}x${height}，实时交互保持激活。`,
            en: `RFB 3.8 desktop dynamically resized to ${width}x${height}. Interactive session active.`,
          });
        },
        onServerCutText: (text) => {
          if (wsRef.current !== ws) return;
          const normalized = normalizeClipboardLineEndings(text);
          if (
            isRecentTransientImeText(normalized) ||
            isRecentTransientImeText(normalized.trim())
          ) {
            return;
          }
          if (pasteDrainingRef.current && normalized === lastHostClipboardRef.current) {
            return;
          }
          cancelPendingClipboardRestore();
          updateGuestClipboard(text);
          if (autoClipboardSyncRef.current && text.length > 0) {
            if (normalized !== lastHostClipboardRef.current) {
              lastHostClipboardRef.current = normalized;
              void writeHostClipboardText(
                text,
                profileIdRef.current ? { profileId: profileIdRef.current } : undefined,
                resolveLiveApi(),
              );
            }
          }

          const activeProfileId = profileIdRef.current;
          const liveApi = resolveLiveApi();
          const stateSnap = translationStateRef.current;
          const outputAllowed =
            (stateSnap?.settings.enabled ?? true) && (stateSnap?.settings.outputEnabled ?? true);
          const trimmedCut = normalized.trim();
          const nowMs = Date.now();
          if (
            activeProfileId &&
            liveApi &&
            typeof liveApi.translateText === 'function' &&
            outputAllowed &&
            (showTranslationDrawerRef.current || autoTranslateGuestCopyRef.current) &&
            trimmedCut.length > 0 &&
            trimmedCut.length <= MAX_TRANSLATE_TEXT_CHARS &&
            (lastTranslatedGuestCutRef.current !== normalized ||
              nowMs - lastTranslatedGuestCutAtRef.current > 3000)
          ) {
            lastTranslatedGuestCutRef.current = normalized;
            lastTranslatedGuestCutAtRef.current = nowMs;
            void liveApi
              .translateText({
                profileId: activeProfileId,
                text: text.slice(0, MAX_TRANSLATE_TEXT_CHARS),
                direction: 'output',
                surface: 'vnc',
              })
              .catch(() => {
                // Non-fatal background output translation error
              });
          }
        },
        onClipboardProvided: () => {
          if (wsRef.current !== ws) return;
          activePasteProvidedHandlerRef.current?.();
        },
        onExtendedClipboardReady: (supported) => {
          if (wsRef.current !== ws) return;
          setExtClipboardReady(supported);
          if (supported && autoClipboardSyncRef.current) {
            void readHostClipboardText(
              profileIdRef.current
                ? { userInitiated: false, profileId: profileIdRef.current }
                : { userInitiated: false },
              resolveLiveApi(),
            ).then((hostText) => {
              if (
                wsRef.current !== ws ||
                rfbRef.current !== rfb ||
                !rfbReadyRef.current ||
                hostText === null
              ) {
                return;
              }
              if (hostText.length === 0) {
                if (lastHostClipboardRef.current === null) {
                  lastHostClipboardRef.current = '';
                }
                return;
              }
              const normalized = normalizeClipboardLineEndings(hostText);
              lastHostClipboardRef.current = normalized;
              rfb.sendCutText(normalized);
            });
          }
        },
        onRawRect: ({ x, y, width, height, rgba }) => {
          if (wsRef.current !== ws) return;
          if (width > 0 && height > 0) {
            const fbImg = fbImageDataRef.current;
            if (
              fbImg &&
              x >= 0 &&
              y >= 0 &&
              x + width <= fbImg.width &&
              y + height <= fbImg.height
            ) {
              const dst = fbImg.data;
              const fbW = fbImg.width;
              if (x === 0 && width === fbW) {
                dst.set(rgba, y * fbW * 4);
              } else {
                const rowBytes = width * 4;
                for (let row = 0; row < height; row += 1) {
                  const srcOffset = row * rowBytes;
                  const dstOffset = ((y + row) * fbW + x) * 4;
                  dst.set(rgba.subarray(srcOffset, srcOffset + rowBytes), dstOffset);
                }
              }
              const prevDirty = dirtyBoxRef.current;
              if (prevDirty) {
                if (x < prevDirty.minX) prevDirty.minX = x;
                if (y < prevDirty.minY) prevDirty.minY = y;
                if (x + width > prevDirty.maxX) prevDirty.maxX = x + width;
                if (y + height > prevDirty.maxY) prevDirty.maxY = y + height;
              } else {
                dirtyBoxRef.current = {
                  minX: x,
                  minY: y,
                  maxX: x + width,
                  maxY: y + height,
                };
              }
            } else {
              const ctx = getCachedCanvasContext();
              if (ctx) {
                const imgData = createImageDataSafe(ctx, rgba, width, height, true);
                if (imgData) {
                  ctx.putImageData(imgData, x, y);
                }
              }
            }
          }
          rectCountRef.current += 1;
        },
        onCopyRect: ({ srcX, srcY, dstX, dstY, width, height }) => {
          if (wsRef.current !== ws) return;
          flushDirtyFramebuffer();
          const canvas = canvasRef.current;
          const ctx = getCachedCanvasContext();
          if (canvas && ctx && width > 0 && height > 0) {
            ctx.drawImage(canvas, srcX, srcY, width, height, dstX, dstY, width, height);
          }
          const fbImg = fbImageDataRef.current;
          if (
            fbImg &&
            width > 0 &&
            height > 0 &&
            srcX >= 0 &&
            srcY >= 0 &&
            dstX >= 0 &&
            dstY >= 0 &&
            srcX + width <= fbImg.width &&
            srcY + height <= fbImg.height &&
            dstX + width <= fbImg.width &&
            dstY + height <= fbImg.height
          ) {
            const data = fbImg.data;
            const fbW = fbImg.width;
            const rowBytes = width * 4;
            if (dstY > srcY) {
              for (let row = height - 1; row >= 0; row -= 1) {
                const sOff = ((srcY + row) * fbW + srcX) * 4;
                const dOff = ((dstY + row) * fbW + dstX) * 4;
                data.copyWithin(dOff, sOff, sOff + rowBytes);
              }
            } else {
              for (let row = 0; row < height; row += 1) {
                const sOff = ((srcY + row) * fbW + srcX) * 4;
                const dOff = ((dstY + row) * fbW + dstX) * 4;
                data.copyWithin(dOff, sOff, sOff + rowBytes);
              }
            }
          }
          rectCountRef.current += 1;
        },
        onError: (err) => {
          if (wsRef.current !== ws) return;
          hadProtocolError = true;
          rfbReadyRef.current = false;
          setRfbReady(false);
          setStatus('Disconnected');
          setStatusDetail({
            zh: `RFB 3.8 协议错误: ${err.message}`,
            en: `RFB 3.8 protocol error: ${err.message}`,
          });
          closeActiveSocket();
        },
      });
      rfb.setPaused(!effectivelyVisibleRef.current);
      rfbRef.current = rfb;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        if (!rfbReadyRef.current) {
          armHandshakeWatchdog();
        }
        setStatus('Connected');
        setStatusDetail(
          remoteOverrideIgnored
            ? {
                zh: '远程 wss:// RFB 流已建立（覆盖令牌未附加到远程 URL，请通过 TLS/隧道认证）。',
                en: 'Remote wss:// RFB stream established (override token not appended to remote URL; authenticate via TLS/tunnel).',
              }
            : {
                zh: 'RFB WebSocket 二进制流已建立（原生 RFB 3.8 协议 · 凭据全程隔离在内存中）。',
                en: 'RFB WebSocket stream established (raw binary RFB 3.8 stream · credentials kept out of DOM & logs).',
              },
        );
      };

      ws.onmessage = (ev: MessageEvent) => {
        if (wsRef.current !== ws || rfbRef.current !== rfb) return;
        frameCountRef.current += 1;
        const payload = ev.data as unknown;
        const chunk = extractBinaryChunk(payload);
        if (chunk) {
          if (pendingBlobCountRef.current > 0) {
            const queuedChunk = new Uint8Array(chunk);
            blobQueueRef.current = blobQueueRef.current
              .then(() => {
                if (wsRef.current !== ws || rfbRef.current !== rfb) return;
                rfb.feed(queuedChunk);
                if (wsRef.current === ws && rfbRef.current === rfb) {
                  flushDirtyFramebuffer();
                  flushTelemetryThrottled(ws);
                }
              })
              .catch(() => {
                // Handled by previous queue step or socket lifecycle
              });
          } else {
            rfb.feed(chunk);
            if (wsRef.current === ws && rfbRef.current === rfb) {
              flushDirtyFramebuffer();
              flushTelemetryThrottled(ws);
            }
          }
        } else if (typeof Blob !== 'undefined' && payload instanceof Blob) {
          const decodePromise = payload.arrayBuffer();
          pendingBlobCountRef.current += 1;
          blobQueueRef.current = blobQueueRef.current
            .then(() => decodePromise)
            .then((buf) => {
              if (wsRef.current !== ws || rfbRef.current !== rfb) return;
              rfb.feed(new Uint8Array(buf));
              if (wsRef.current === ws && rfbRef.current === rfb) {
                flushDirtyFramebuffer();
                flushTelemetryThrottled(ws);
              }
            })
            .catch((err) => {
              if (wsRef.current !== ws || rfbRef.current !== rfb) return;
              hadProtocolError = true;
              rfbReadyRef.current = false;
              setRfbReady(false);
              setStatus('Disconnected');
              const reason = err instanceof Error ? err.message : String(err);
              setStatusDetail({
                zh: `RFB 二进制帧解码失败: ${reason}`,
                en: `RFB binary frame decode failed: ${reason}`,
              });
              closeActiveSocket();
            })
            .finally(() => {
              if (wsRef.current === ws && rfbRef.current === rfb) {
                pendingBlobCountRef.current = Math.max(0, pendingBlobCountRef.current - 1);
              }
            });
        } else {
          flushTelemetryThrottled(ws);
        }
      };

      ws.onerror = () => {
        if (wsRef.current !== ws) return;
        hadTransportError = true;
        rfbReadyRef.current = false;
        setRfbReady(false);
        setStatus('Disconnected');
        setStatusDetail({
          zh: 'RFB WebSocket 连接失败或被目标端点拒绝 (RFB WebSocket connection failed or was refused by target endpoint).',
          en: 'RFB WebSocket connection failed or was refused by target endpoint.',
        });
      };

      ws.onclose = (ev) => {
        if (wsRef.current !== ws) return;
        clearHandshakeWatchdogTimer();
        clearAutoResizeTimers();
        releaseAllHeldKeys(true);
        clearTelemetryTimers();
        clearClipboardTimers();
        pendingBlobCountRef.current = 0;
        blobQueueRef.current = Promise.resolve();
        wsRef.current = null;
        if (rfbRef.current === rfb) {
          rfb.close();
          rfbRef.current = null;
        }
        activeButtonsMaskRef.current = 0;
        lastPointerPosRef.current = { x: 0, y: 0 };
        lastSentMoveRef.current = null;
        wheelAccumRef.current = { x: 0, y: 0 };
        isComposingRef.current = false;
        recentCompositionCommitRef.current = null;
        if (imeInputRef.current) {
          imeInputRef.current.value = '';
        }
        rfbReadyRef.current = false;
        setRfbReady(false);
        setImeCanvasTranslating(false);
        setExtClipboardReady(false);
        setStatus((prev) => (prev === 'Connected' || prev === 'Connecting' ? 'Disconnected' : prev));

        const isAbnormalClose = !ev || ev.code !== 1000;
        const shouldAutoReconnect =
          isAbnormalClose &&
          isRunningRef.current &&
          hasRuntimeEndpointRef.current &&
          !manualDisconnectRef.current &&
          !hadProtocolError &&
          (everCompletedHandshakeRef.current || autoConnectRef.current);

        if (shouldAutoReconnect && reconnectAttemptRef.current < AUTO_RECONNECT_DELAYS_MS.length) {
          const attemptIdx = reconnectAttemptRef.current;
          const delayMs = AUTO_RECONNECT_DELAYS_MS[attemptIdx]!;
          reconnectAttemptRef.current = attemptIdx + 1;
          const attemptNum = attemptIdx + 1;
          const maxAttempts = AUTO_RECONNECT_DELAYS_MS.length;
          setReconnectingState({ attempt: attemptNum, maxAttempts, delayMs });
          setStatusDetail({
            zh: `RFB 连接已中断，正在准备第 ${attemptNum}/${maxAttempts} 次自动重连 (${delayMs}ms)...`,
            en: `RFB connection dropped; scheduling auto-reconnect attempt ${attemptNum}/${maxAttempts} in ${delayMs}ms...`,
          });
          if (reconnectTimerRef.current !== null) {
            globalThis.clearTimeout(reconnectTimerRef.current);
          }
          const retryUrl = lastConnectedUrlRef.current ?? undefined;
          reconnectTimerRef.current = globalThis.setTimeout(() => {
            reconnectTimerRef.current = null;
            setReconnectingState(null);
            if (!isRunningRef.current || manualDisconnectRef.current) {
              return;
            }
            handleConnectRef.current(retryUrl, { isAutoRetry: true });
          }, delayMs);
        } else if (hadHandshakeTimeout) {
          const exhaustedSuffixZh =
            shouldAutoReconnect && reconnectAttemptRef.current >= AUTO_RECONNECT_DELAYS_MS.length
              ? `（已达自动重连上限 ${AUTO_RECONNECT_DELAYS_MS.length} 次）`
              : '';
          const exhaustedSuffixEn =
            shouldAutoReconnect && reconnectAttemptRef.current >= AUTO_RECONNECT_DELAYS_MS.length
              ? ` (auto-reconnect limit of ${AUTO_RECONNECT_DELAYS_MS.length} attempts reached)`
              : '';
          setStatusDetail({
            zh: `RFB 3.8 握手超时，连接已关闭${exhaustedSuffixZh}。`,
            en: `RFB 3.8 handshake timed out; connection closed${exhaustedSuffixEn}.`,
          });
        } else if (
          hadTransportError &&
          shouldAutoReconnect &&
          reconnectAttemptRef.current >= AUTO_RECONNECT_DELAYS_MS.length
        ) {
          setStatusDetail({
            zh: `RFB WebSocket 连接失败或被目标端点拒绝（已达自动重连上限 ${AUTO_RECONNECT_DELAYS_MS.length} 次）。`,
            en: `RFB WebSocket connection failed or was refused by target endpoint (auto-reconnect limit of ${AUTO_RECONNECT_DELAYS_MS.length} attempts reached).`,
          });
        } else if (!hadProtocolError && !hadTransportError) {
          const exhaustedSuffixZh =
            shouldAutoReconnect && reconnectAttemptRef.current >= AUTO_RECONNECT_DELAYS_MS.length
              ? `（已达自动重连上限 ${AUTO_RECONNECT_DELAYS_MS.length} 次）`
              : '';
          const exhaustedSuffixEn =
            shouldAutoReconnect && reconnectAttemptRef.current >= AUTO_RECONNECT_DELAYS_MS.length
              ? ` (auto-reconnect limit of ${AUTO_RECONNECT_DELAYS_MS.length} attempts reached)`
              : '';
          const codeSuffix =
            ev && typeof ev.code === 'number' && ev.code !== 1000 ? ` (code ${ev.code})` : '';
          setStatusDetail({
            zh: `RFB WebSocket 会话已关闭${codeSuffix}${exhaustedSuffixZh}。`,
            en: `RFB WebSocket session closed${codeSuffix}${exhaustedSuffixEn}.`,
          });
        }
      };
    } catch {
      closeActiveSocket();
      setRfbReady(false);
      setStatus('Disconnected');
      setStatusDetail({
        zh: '初始化 RFB WebSocket 连接失败。',
        en: 'Failed to initialize RFB WebSocket connection.',
      });
    }
  };

  const handleDisconnect = () => {
    manualDisconnectRef.current = true;
    everCompletedHandshakeRef.current = false;
    reconnectAttemptRef.current = 0;
    closeActiveSocket();
    resetTelemetryCounters();
    setStatus('Disconnected');
    setStatusDetail({
      zh: 'RFB 会话已手动断开连接。',
      en: 'RFB session manually disconnected.',
    });
    setRfbReady(false);
    setFbSize(null);
    setDesktopName(null);
    updateGuestClipboard('');
    setOutgoingClipboard('');
    setStagedVncEnglishPreview(null);
    setVncTranslatingInput(false);
    setImeCanvasTranslating(false);
    setClipboardFeedback('');
    setCopiedGuestClipboard(false);
    setExtClipboardReady(false);
  };

  const handleReconnectNow = () => {
    clearReconnectTimer();
    manualDisconnectRef.current = false;
    reconnectAttemptRef.current = 0;
    handleConnect(lastConnectedUrlRef.current ?? undefined);
  };

  const handleCancelAutoReconnect = () => {
    clearReconnectTimer();
    manualDisconnectRef.current = true;
    reconnectAttemptRef.current = 0;
    setStatusDetail({
      zh: '已取消自动重连。可点击「立即重连」恢复连接。',
      en: 'Auto-reconnect cancelled. Click Reconnect Now to reconnect.',
    });
  };

  const handleOpenPopout = () => {
    if (!onOpenPopout || popoutOpeningRef.current) return;
    const disconnectIfActive = () => {
      if (
        wsRef.current !== null ||
        rfbReadyRef.current ||
        status === 'Connected' ||
        status === 'Connecting'
      ) {
        handleDisconnect();
      }
    };
    const reportPopoutError = (err: unknown) => {
      const reason = formatBridgeErrorMessage(err);
      if (rfbReadyRef.current) {
        announceClipboardFeedback(
          t(`打开独立窗口失败：${reason}`, `Failed to open pop-out window: ${reason}`),
          false,
        );
      } else {
        setStatusDetail({
          zh: `打开独立窗口失败：${reason}`,
          en: `Failed to open pop-out window: ${reason}`,
        });
      }
    };

    let outcome: void | Promise<void>;
    try {
      outcome = onOpenPopout();
    } catch (err) {
      reportPopoutError(err);
      return;
    }

    if (
      outcome !== null &&
      typeof outcome === 'object' &&
      typeof (outcome as PromiseLike<void>).then === 'function'
    ) {
      popoutOpeningRef.current = true;
      void (outcome as PromiseLike<void>).then(
        () => {
          popoutOpeningRef.current = false;
          disconnectIfActive();
        },
        (err: unknown) => {
          popoutOpeningRef.current = false;
          reportPopoutError(err);
        },
      );
      return;
    }

    disconnectIfActive();
  };

  const handleCopyGuestClipboard = async () => {
    const fullGuestText = guestClipboardRef.current;
    if (!fullGuestText) return;
    const ok = await writeHostClipboardText(
      fullGuestText,
      profileIdRef.current ? { profileId: profileIdRef.current } : undefined,
      resolveLiveApi(),
    );
    if (ok) {
      lastHostClipboardRef.current = normalizeClipboardLineEndings(fullGuestText);
      announceClipboardFeedback(
        t(
          `已复制 Guest 剪贴板 (${fullGuestText.length} 字符)`,
          `Copied guest clipboard (${fullGuestText.length} chars)`,
        ),
        true,
      );
      return;
    }
    announceClipboardFeedback(
      t(
        '剪贴板 API 不可用，请手动复制 (Clipboard unavailable)',
        'Clipboard API unavailable; please copy manually',
      ),
      false,
    );
  };

  const handleSendClipboardToGuest = async () => {
    if (!rfbReady || !rfbRef.current || outgoingClipboard.length === 0 || vncTranslatingInput) {
      return;
    }

    const liveApi = resolveLiveApi();
    const stateSnap = translationStateRef.current;
    const inputTakeoverAllowed =
      Boolean(profileId) &&
      vncInputTranslateEnabled &&
      liveApi !== null &&
      typeof liveApi.translateText === 'function' &&
      (stateSnap?.settings.enabled ?? true) &&
      (stateSnap?.settings.inputEnabled ?? true);

    if (inputTakeoverAllowed && profileId && liveApi?.translateText) {
      const rawPayload = outgoingClipboard;
      const trimmedPayload = rawPayload.trim();
      if (!trimmedPayload) {
        return;
      }
      const autoSendAfterTranslate = Boolean(stateSnap?.settings.autoSendAfterTranslate);
      const isAlreadyStaged =
        stagedVncEnglishPreview !== null && trimmedPayload === stagedVncEnglishPreview;

      if (!isAlreadyStaged && CJK_INPUT_REGEX.test(trimmedPayload)) {
        setVncTranslatingInput(true);
        try {
          const res = await liveApi.translateText({
            profileId,
            text: rawPayload.slice(0, MAX_TRANSLATE_TEXT_CHARS),
            direction: 'input',
            surface: 'vnc',
          });
          if (!rfbReadyRef.current || !rfbRef.current) {
            return;
          }
          const translatedText = res.text || rawPayload;
          if (!autoSendAfterTranslate) {
            setOutgoingClipboard(translatedText);
            setStagedVncEnglishPreview(translatedText.trim());
            announceClipboardFeedback(
              t('英文预览就绪，再按 Enter 发送', 'English preview ready, press Enter again to send'),
              false,
            );
            return;
          }
          const normalizedSent = normalizeClipboardLineEndings(translatedText);
          recordTransientImeText(normalizedSent);
          if (translatedText.trim() !== normalizedSent) {
            recordTransientImeText(translatedText.trim());
          }
          pasteTextIntoGuest(translatedText, true);
          setOutgoingClipboard('');
          setStagedVncEnglishPreview(null);
          announceClipboardFeedback(
            t(
              `已译为英文并发送到 Guest (${translatedText.length} 字符)`,
              `Translated & sent to guest (${translatedText.length} chars)`,
            ),
            false,
          );
          return;
        } catch (err) {
          const reason = formatBridgeErrorMessage(err);
          announceClipboardFeedback(
            t(`翻译失败：${reason}`, `Translation failed: ${reason}`),
            false,
          );
          return;
        } finally {
          setVncTranslatingInput(false);
        }
      }

      const normalizedSent = normalizeClipboardLineEndings(rawPayload);
      recordTransientImeText(normalizedSent);
      if (rawPayload.trim() !== normalizedSent) {
        recordTransientImeText(rawPayload.trim());
      }
      pasteTextIntoGuest(rawPayload, true);
      setOutgoingClipboard('');
      setStagedVncEnglishPreview(null);
      announceClipboardFeedback(
        t(
          `已发送 ${rawPayload.length} 字符到 Guest`,
          `Sent ${rawPayload.length} chars to guest`,
        ),
        false,
      );
      return;
    }

    cancelPendingClipboardRestore();
    const payload = outgoingClipboard;
    const normalized = normalizeClipboardLineEndings(payload);
    lastHostClipboardRef.current = normalized;
    recentTransientImeTextsRef.current.delete(normalized);
    rfbRef.current.sendCutText(payload);
    setOutgoingClipboard('');
    setStagedVncEnglishPreview(null);
    announceClipboardFeedback(
      t(
        `已发送 ${payload.length} 字符到 Guest 剪贴板`,
        `Sent ${payload.length} chars to guest clipboard`,
      ),
      false,
    );
  };

  const sendCtrlComboImmediate = useCallback((lowerKey: string, withShift = false) => {
    const rfb = rfbRef.current;
    if (!rfbReadyRef.current || !rfb) return;
    const keysym = mapDomKeyToX11Keysym(withShift ? lowerKey.toUpperCase() : lowerKey);
    if (keysym === null) return;
    if (!withShift && inputQueueRef.current.length === 0 && pressedKeysRef.current.size > 0) {
      for (const [heldId, heldKeysym] of Array.from(pressedKeysRef.current.entries())) {
        if (
          MODIFIER_KEYSYMS.has(heldKeysym) &&
          heldKeysym !== X11_KEYSYM_CONTROL_L &&
          heldKeysym !== 0xffe4
        ) {
          pressedKeysRef.current.delete(heldId);
          rfb.sendKeyEvent(false, heldKeysym);
        }
      }
    }
    rfb.sendKeyEvent(true, X11_KEYSYM_CONTROL_L);
    if (withShift) {
      rfb.sendKeyEvent(true, X11_KEYSYM_SHIFT_L);
    }
    rfb.sendKeyEvent(true, keysym);
    rfb.sendKeyEvent(false, keysym);
    if (withShift) {
      rfb.sendKeyEvent(false, X11_KEYSYM_SHIFT_L);
    }
    rfb.sendKeyEvent(false, X11_KEYSYM_CONTROL_L);
  }, []);

  const drainInputQueue = useCallback(() => {
    if (pasteDrainingRef.current) return;
    const rfb = rfbRef.current;
    if (!rfbReadyRef.current || !rfb) {
      inputQueueRef.current = [];
      activePasteProvidedHandlerRef.current = null;
      savedBeforeImeClipboardRef.current = null;
      return;
    }

    while (inputQueueRef.current.length > 0 && inputQueueRef.current[0]!.kind === 'key') {
      const keyItem = inputQueueRef.current.shift() as {
        kind: 'key';
        down: boolean;
        keysym: number;
      };
      rfb.sendKeyEvent(keyItem.down, keyItem.keysym);
    }

    const nextItem = inputQueueRef.current.shift();
    if (!nextItem || nextItem.kind !== 'paste') {
      const saved = savedBeforeImeClipboardRef.current;
      savedBeforeImeClipboardRef.current = null;
      if (saved !== null && saved.length > 0) {
        if (restoreClipboardTimerRef.current !== null) {
          globalThis.clearTimeout(restoreClipboardTimerRef.current);
        }
        restoreClipboardTimerRef.current = globalThis.setTimeout(() => {
          restoreClipboardTimerRef.current = null;
          if (!rfbReadyRef.current || rfbRef.current !== rfb) return;
          rfb.sendCutText(saved);
        }, CLIPBOARD_RESTORE_DELAY_MS);
      }
      return;
    }

    pasteDrainingRef.current = true;

    const runPastePayload = (normalizedText: string, restorePrevious: boolean) => {
      if (!rfbReadyRef.current || rfbRef.current !== rfb) {
        pasteDrainingRef.current = false;
        activePasteProvidedHandlerRef.current = null;
        inputQueueRef.current = [];
        savedBeforeImeClipboardRef.current = null;
        return;
      }

      if (restoreClipboardTimerRef.current !== null) {
        globalThis.clearTimeout(restoreClipboardTimerRef.current);
        restoreClipboardTimerRef.current = null;
      }

      if (!restorePrevious) {
        lastHostClipboardRef.current = normalizedText;
        recentTransientImeTextsRef.current.delete(normalizedText);
        savedBeforeImeClipboardRef.current = null;
      } else {
        recordTransientImeText(normalizedText);
        if (savedBeforeImeClipboardRef.current === null) {
          savedBeforeImeClipboardRef.current = getRestorableClipboardSnapshot();
        }
      }

      let ctrlVSent = false;
      let clipboardProvided = false;
      let completed = false;
      let postProvideTimer: ReturnType<typeof setTimeout> | null = null;
      let fallbackTimer: ReturnType<typeof setTimeout> | null = null;

      const finishPasteStep = () => {
        if (completed) return;
        completed = true;
        if (postProvideTimer !== null) {
          globalThis.clearTimeout(postProvideTimer);
          pasteDispatchTimersRef.current.delete(postProvideTimer);
          postProvideTimer = null;
        }
        if (fallbackTimer !== null) {
          globalThis.clearTimeout(fallbackTimer);
          pasteDispatchTimersRef.current.delete(fallbackTimer);
          fallbackTimer = null;
        }
        if (activePasteProvidedHandlerRef.current === onProvided) {
          activePasteProvidedHandlerRef.current = null;
        }
        pasteDrainingRef.current = false;
        drainInputQueue();
      };

      const schedulePostProvideSettle = () => {
        if (completed || !ctrlVSent || !clipboardProvided || postProvideTimer !== null) {
          return;
        }
        postProvideTimer = globalThis.setTimeout(() => {
          if (postProvideTimer !== null) {
            pasteDispatchTimersRef.current.delete(postProvideTimer);
            postProvideTimer = null;
          }
          finishPasteStep();
        }, PASTE_POST_PROVIDE_SETTLE_MS);
        pasteDispatchTimersRef.current.add(postProvideTimer);
      };

      const onProvided = () => {
        if (completed) return;
        clipboardProvided = true;
        schedulePostProvideSettle();
      };
      activePasteProvidedHandlerRef.current = onProvided;

      rfb.sendCutText(normalizedText);

      const sendPasteTimer = globalThis.setTimeout(() => {
        pasteDispatchTimersRef.current.delete(sendPasteTimer);
        if (!rfbReadyRef.current || rfbRef.current !== rfb) {
          finishPasteStep();
          return;
        }
        sendCtrlComboImmediate('v');
        ctrlVSent = true;
        schedulePostProvideSettle();
        if (!completed && postProvideTimer === null) {
          fallbackTimer = globalThis.setTimeout(() => {
            if (fallbackTimer !== null) {
              pasteDispatchTimersRef.current.delete(fallbackTimer);
              fallbackTimer = null;
            }
            finishPasteStep();
          }, PASTE_PROVIDE_FALLBACK_TIMEOUT_MS);
          pasteDispatchTimersRef.current.add(fallbackTimer);
        }
      }, PASTE_CTRL_V_LEAD_DELAY_MS);
      pasteDispatchTimersRef.current.add(sendPasteTimer);
    };

    if (nextItem.readFromHost) {
      const liveApi = resolveLiveApi();
      const activeProfileId = profileIdRef.current;
      const imageApi = activeProfileId ? resolveHostClipboardImageApi(liveApi) : null;

      const continueTextPaste = () => {
        void readHostClipboardText(
          activeProfileId
            ? { userInitiated: true, profileId: activeProfileId }
            : { userInitiated: true },
          liveApi,
        ).then((hostText) => {
          if (!rfbReadyRef.current || rfbRef.current !== rfb) {
            pasteDrainingRef.current = false;
            activePasteProvidedHandlerRef.current = null;
            inputQueueRef.current = [];
            savedBeforeImeClipboardRef.current = null;
            return;
          }
          if (hostText && hostText.length > 0) {
            runPastePayload(normalizeClipboardLineEndings(hostText), false);
          } else {
            sendCtrlComboImmediate('v');
            pasteDrainingRef.current = false;
            drainInputQueue();
          }
        });
      };

      if (imageApi && activeProfileId) {
        void (async () => {
          let imgResult: HostClipboardImageResult | null = null;
          try {
            imgResult = await imageApi.readHostClipboardImagePng();
          } catch {
            imgResult = null;
          }

          if (!rfbReadyRef.current || rfbRef.current !== rfb) {
            pasteDrainingRef.current = false;
            activePasteProvidedHandlerRef.current = null;
            inputQueueRef.current = [];
            savedBeforeImeClipboardRef.current = null;
            return;
          }

          if (imgResult && imgResult.hasImage && imgResult.pngBase64) {
            try {
              const res = await imageApi.pasteImageToVnc({
                profileId: activeProfileId,
                pngBase64: imgResult.pngBase64,
                width: imgResult.width,
                height: imgResult.height,
              });
              if (!rfbReadyRef.current || rfbRef.current !== rfb) {
                pasteDrainingRef.current = false;
                activePasteProvidedHandlerRef.current = null;
                inputQueueRef.current = [];
                savedBeforeImeClipboardRef.current = null;
                return;
              }
              if (res.ok && res.method === 'xclip-image') {
                sendCtrlComboImmediate('v');
                const w = res.width || imgResult.width;
                const h = res.height || imgResult.height;
                showTransientDropNoticeRef.current(
                  'ok',
                  isEnRef.current
                    ? `Screenshot pasted ${w}×${h}`
                    : `已粘贴截图 ${w}×${h}`,
                  1500,
                );
              } else if (res.ok && res.method === 'staged-fallback') {
                showTransientDropNoticeRef.current(
                  'ok',
                  isEnRef.current
                    ? 'Screenshot saved to VM Downloads'
                    : '截图已存入虚拟机 Downloads',
                  1500,
                );
              } else {
                const detailMsg = res.detail?.trim();
                showTransientDropNoticeRef.current(
                  'err',
                  detailMsg ||
                    (isEnRef.current
                      ? 'Failed to paste screenshot to VM'
                      : '截图粘贴到虚拟机失败'),
                  2500,
                );
              }
            } catch (err) {
              if (!rfbReadyRef.current || rfbRef.current !== rfb) {
                pasteDrainingRef.current = false;
                activePasteProvidedHandlerRef.current = null;
                inputQueueRef.current = [];
                savedBeforeImeClipboardRef.current = null;
                return;
              }
              const cleanMsg = formatBridgeErrorMessage(
                err,
                isEnRef.current ? 'Failed to paste screenshot' : '截图粘贴失败',
              );
              showTransientDropNoticeRef.current('err', cleanMsg, 2500);
            }
            pasteDrainingRef.current = false;
            drainInputQueue();
            return;
          }

          continueTextPaste();
        })();
        return;
      }

      continueTextPaste();
      return;
    }

    runPastePayload(nextItem.text, Boolean(nextItem.restorePrevious));
  }, [
    getRestorableClipboardSnapshot,
    recordTransientImeText,
    resolveLiveApi,
    sendCtrlComboImmediate,
  ]);

  const sendOrEnqueueKeyEvent = useCallback(
    (down: boolean, keysym: number) => {
      if (!rfbReadyRef.current || !rfbRef.current) return;
      if (pasteDrainingRef.current || inputQueueRef.current.length > 0) {
        inputQueueRef.current.push({ kind: 'key', down, keysym });
        drainInputQueue();
        return;
      }
      rfbRef.current.sendKeyEvent(down, keysym);
    },
    [drainInputQueue],
  );

  const releaseHeldKeysOrdered = useCallback(() => {
    if (pressedKeysRef.current.size === 0) return;
    const heldKeysyms = Array.from(pressedKeysRef.current.values());
    pressedKeysRef.current.clear();
    for (const keysym of heldKeysyms) {
      sendOrEnqueueKeyEvent(false, keysym);
    }
  }, [sendOrEnqueueKeyEvent]);

  const sendCtrlComboToGuest = useCallback(
    (lowerKey: string, withShift = false) => {
      if (!rfbReadyRef.current || !rfbRef.current) return;
      const keysym = mapDomKeyToX11Keysym(withShift ? lowerKey.toUpperCase() : lowerKey);
      if (keysym === null) return;
      if ((lowerKey === 'c' || lowerKey === 'x') && !withShift) {
        cancelPendingClipboardRestore();
      }
      sendOrEnqueueKeyEvent(true, X11_KEYSYM_CONTROL_L);
      if (withShift) {
        sendOrEnqueueKeyEvent(true, X11_KEYSYM_SHIFT_L);
      }
      sendOrEnqueueKeyEvent(true, keysym);
      sendOrEnqueueKeyEvent(false, keysym);
      if (withShift) {
        sendOrEnqueueKeyEvent(false, X11_KEYSYM_SHIFT_L);
      }
      sendOrEnqueueKeyEvent(false, X11_KEYSYM_CONTROL_L);
    },
    [cancelPendingClipboardRestore, sendOrEnqueueKeyEvent],
  );

  const sendUnicodeKeysymsToGuest = useCallback(
    (text: string) => {
      if (!rfbReadyRef.current || !rfbRef.current) return;
      for (const ch of text) {
        if (ch === '\n' || ch === '\r') {
          sendOrEnqueueKeyEvent(true, 0xff0d);
          sendOrEnqueueKeyEvent(false, 0xff0d);
          continue;
        }
        const ks = mapDomKeyToX11Keysym(ch);
        if (ks !== null) {
          sendOrEnqueueKeyEvent(true, ks);
          sendOrEnqueueKeyEvent(false, ks);
        }
      }
    },
    [sendOrEnqueueKeyEvent],
  );

  const pasteTextIntoGuest = useCallback(
    (rawText: string, restorePreviousClipboard: boolean) => {
      const rfb = rfbRef.current;
      if (!rfbReadyRef.current || !rfb || rawText.length === 0) return;
      const normalized = normalizeClipboardLineEndings(rawText);

      if (restorePreviousClipboard && !rfb.supportsExtendedClipboard()) {
        sendUnicodeKeysymsToGuest(normalized);
        return;
      }

      releaseHeldKeysOrdered();

      if (restorePreviousClipboard) {
        recordTransientImeText(normalized);
        if (savedBeforeImeClipboardRef.current === null) {
          savedBeforeImeClipboardRef.current = getRestorableClipboardSnapshot();
        }
      } else {
        savedBeforeImeClipboardRef.current = null;
      }

      if (restoreClipboardTimerRef.current !== null) {
        globalThis.clearTimeout(restoreClipboardTimerRef.current);
        restoreClipboardTimerRef.current = null;
      }

      inputQueueRef.current.push({
        kind: 'paste',
        text: normalized,
        restorePrevious: restorePreviousClipboard,
      });
      drainInputQueue();
    },
    [
      drainInputQueue,
      getRestorableClipboardSnapshot,
      recordTransientImeText,
      releaseHeldKeysOrdered,
      sendUnicodeKeysymsToGuest,
    ],
  );

  const handlePasteFromHostToGuest = useCallback(() => {
    if (!rfbReadyRef.current || !rfbRef.current) return;
    releaseHeldKeysOrdered();
    cancelPendingClipboardRestore();
    inputQueueRef.current.push({
      kind: 'paste',
      text: '',
      restorePrevious: false,
      readFromHost: true,
    });
    drainInputQueue();
  }, [cancelPendingClipboardRestore, drainInputQueue, releaseHeldKeysOrdered]);

  const handleToggleGuestIme = () => {
    if (!rfbReady || !rfbRef.current) return;
    const rfb = rfbRef.current;
    rfb.sendKeyEvent(true, X11_KEYSYM_CONTROL_L);
    rfb.sendKeyEvent(true, X11_KEYSYM_SPACE);
    rfb.sendKeyEvent(false, X11_KEYSYM_SPACE);
    rfb.sendKeyEvent(false, X11_KEYSYM_CONTROL_L);
    imeInputRef.current?.focus({ preventScroll: true });
    announceClipboardFeedback(
      t('已切换虚拟机输入法 (Ctrl+Space · Fcitx5 拼音)', 'Toggled guest IME (Ctrl+Space · Fcitx5 Pinyin)'),
      false,
    );
  };

  const handleSendCtrlAltDel = () => {
    if (!rfbReady || !rfbRef.current) return;
    const rfb = rfbRef.current;
    const ALT_L = 0xffe9;
    const DELETE = 0xffff;
    rfb.sendKeyEvent(true, X11_KEYSYM_CONTROL_L);
    rfb.sendKeyEvent(true, ALT_L);
    rfb.sendKeyEvent(true, DELETE);
    rfb.sendKeyEvent(false, DELETE);
    rfb.sendKeyEvent(false, ALT_L);
    rfb.sendKeyEvent(false, X11_KEYSYM_CONTROL_L);
    announceClipboardFeedback(t('已发送组合键 Ctrl+Alt+Del', 'Sent Ctrl+Alt+Del'), false);
  };

  const syncHostClipboardIfChanged = useCallback(() => {
    const liveApi = resolveLiveApi();
    if (
      !rfbReadyRef.current ||
      !rfbRef.current ||
      !autoClipboardSyncRef.current ||
      pasteDrainingRef.current ||
      inputQueueRef.current.length > 0 ||
      restoreClipboardTimerRef.current !== null ||
      !hasHostClipboardReadSupport(liveApi)
    ) {
      return;
    }
    const activeRfb = rfbRef.current;
    void readHostClipboardText(
      profileIdRef.current
        ? { userInitiated: false, profileId: profileIdRef.current }
        : { userInitiated: false },
      liveApi,
    ).then((hostText) => {
      if (
        !rfbReadyRef.current ||
        rfbRef.current !== activeRfb ||
        pasteDrainingRef.current ||
        inputQueueRef.current.length > 0 ||
        restoreClipboardTimerRef.current !== null ||
        hostText === null
      ) {
        return;
      }
      if (hostText.length === 0) {
        if (lastHostClipboardRef.current === null) {
          lastHostClipboardRef.current = '';
        }
        return;
      }
      const normalized = normalizeClipboardLineEndings(hostText);
      if (normalized !== lastHostClipboardRef.current) {
        lastHostClipboardRef.current = normalized;
        activeRfb.sendCutText(normalized);
      }
    });
  }, [resolveLiveApi]);

  // Sync macOS host clipboard into VM whenever the VNC window regains focus
  useEffect(() => {
    if (typeof window === 'undefined') return;
    window.addEventListener('focus', syncHostClipboardIfChanged);
    return () => window.removeEventListener('focus', syncHostClipboardIfChanged);
  }, [syncHostClipboardIfChanged]);

  // Handle macOS native Edit menu commands (Cmd+C/V/X/A/Z/Shift+Z) when VNC surface is focused
  useEffect(() => {
    const rootEl = viewerRootRef.current;
    if (!rootEl) return;
    const onVncEditAction = (ev: Event) => {
      if (!rfbReadyRef.current || !rfbRef.current) return;
      const action = (ev as CustomEvent<string>).detail;
      releaseHeldKeysOrdered();
      switch (action) {
        case 'paste':
          handlePasteFromHostToGuest();
          break;
        case 'copy':
          sendCtrlComboToGuest('c');
          break;
        case 'cut':
          sendCtrlComboToGuest('x');
          break;
        case 'selectAll':
          sendCtrlComboToGuest('a');
          break;
        case 'undo':
          sendCtrlComboToGuest('z');
          break;
        case 'redo':
          sendCtrlComboToGuest('z', true);
          break;
        default:
          break;
      }
    };
    rootEl.addEventListener('claudedeck-vnc-edit', onVncEditAction);
    return () => rootEl.removeEventListener('claudedeck-vnc-edit', onVncEditAction);
  }, [handlePasteFromHostToGuest, releaseHeldKeysOrdered, sendCtrlComboToGuest]);

  const getCanvasCoords = useCallback(
    (point: { clientX: number; clientY: number }): { x: number; y: number } => {
      const canvas = canvasRef.current;
      if (!canvas) return { x: 0, y: 0 };
      const rect = canvas.getBoundingClientRect();
      return mapClientPointToFramebuffer(
        point.clientX,
        point.clientY,
        rect,
        canvas.width,
        canvas.height,
        scaleMode === 'fit',
      );
    },
    [scaleMode],
  );

  // Attach a non-passive native wheel listener so e.preventDefault() cleanly prevents page scroll
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const handleNativeWheel = (e: globalThis.WheelEvent) => {
      if (!rfbReadyRef.current || (e.deltaX === 0 && e.deltaY === 0)) return;
      e.preventDefault();
      const useHorizontal =
        Math.abs(e.deltaX) > Math.abs(e.deltaY) || (e.deltaY === 0 && e.deltaX !== 0);

      if (e.deltaMode === 0) {
        const delta = useHorizontal ? e.deltaX : e.deltaY;
        const axis = useHorizontal ? 'x' : 'y';
        let prevAccum = wheelAccumRef.current[axis];
        if (prevAccum * delta < 0) {
          prevAccum = 0;
        }
        const nextAccum = prevAccum + delta;
        if (Math.abs(nextAccum) < WHEEL_PIXEL_STEP) {
          wheelAccumRef.current[axis] = nextAccum;
          return;
        }
        wheelAccumRef.current[axis] = nextAccum % WHEEL_PIXEL_STEP;
      } else {
        wheelAccumRef.current = { x: 0, y: 0 };
      }

      const wheelBit = useHorizontal
        ? e.deltaX < 0
          ? 32 // X11 button 6 (wheel left)
          : 64 // X11 button 7 (wheel right)
        : e.deltaY < 0
          ? 8 // X11 button 4 (wheel up)
          : 16; // X11 button 5 (wheel down)
      const { x, y } = getCanvasCoords(e);
      const baseMask = domButtonsToRfbMask(e.buttons);
      activeButtonsMaskRef.current = baseMask;
      lastPointerPosRef.current = { x, y };
      lastSentMoveRef.current = { x, y, mask: baseMask };
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      try {
        ws.send(encodePointerEvent(baseMask | wheelBit, x, y));
        ws.send(encodePointerEvent(baseMask, x, y));
      } catch {
        // Ignore send errors during teardown
      }
    };

    canvas.addEventListener('wheel', handleNativeWheel, { passive: false });
    return () => {
      canvas.removeEventListener('wheel', handleNativeWheel);
    };
  }, [getCanvasCoords]);

  // Track pointer drags that leave <canvas> so releasing mouseup outside <canvas> never sticks X11 buttons
  useEffect(() => {
    if (typeof window === 'undefined') return;

    const handleWindowMouseMove = (e: globalThis.MouseEvent) => {
      if (
        !rfbReadyRef.current ||
        activeButtonsMaskRef.current === 0 ||
        e.target === canvasRef.current
      ) {
        return;
      }
      const { x, y } = getCanvasCoords(e);
      const mask = domButtonsToRfbMask(e.buttons);
      activeButtonsMaskRef.current = mask;
      lastPointerPosRef.current = { x, y };
      const prevSent = lastSentMoveRef.current;
      if (prevSent && prevSent.x === x && prevSent.y === y && prevSent.mask === mask) {
        return;
      }
      lastSentMoveRef.current = { x, y, mask };
      rfbRef.current?.sendPointerEvent(mask, x, y);
    };

    const handleWindowMouseUp = (e: globalThis.MouseEvent) => {
      if (
        !rfbReadyRef.current ||
        activeButtonsMaskRef.current === 0 ||
        e.target === canvasRef.current
      ) {
        return;
      }
      const { x, y } = getCanvasCoords(e);
      activeButtonsMaskRef.current = 0;
      lastPointerPosRef.current = { x, y };
      lastSentMoveRef.current = { x, y, mask: 0 };
      rfbRef.current?.sendPointerEvent(0, x, y);
    };

    const handleWindowBlur = () => {
      isComposingRef.current = false;
      recentCompositionCommitRef.current = null;
      if (imeInputRef.current) {
        imeInputRef.current.value = '';
      }
      if (!rfbReadyRef.current) return;
      if (activeButtonsMaskRef.current !== 0) {
        activeButtonsMaskRef.current = 0;
        const { x, y } = lastPointerPosRef.current;
        rfbRef.current?.sendPointerEvent(0, x, y);
      }
      releaseAllHeldKeys(true);
    };

    const handleVisibilityChange = () => {
      if (typeof document !== 'undefined' && (document.visibilityState === 'hidden' || document.hidden)) {
        handleWindowBlur();
      }
    };

    window.addEventListener('mousemove', handleWindowMouseMove);
    window.addEventListener('mouseup', handleWindowMouseUp);
    window.addEventListener('blur', handleWindowBlur);
    const preventStrayWindowFileDrop = (ev: globalThis.DragEvent) => {
      const types = ev.dataTransfer?.types ? Array.from(ev.dataTransfer.types) : [];
      if (types.includes('Files')) {
        ev.preventDefault();
      }
    };
    window.addEventListener('dragover', preventStrayWindowFileDrop);
    window.addEventListener('drop', preventStrayWindowFileDrop);
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', handleVisibilityChange);
    }
    return () => {
      if (fileDropNoticeTimerRef.current !== null) {
        globalThis.clearTimeout(fileDropNoticeTimerRef.current);
        fileDropNoticeTimerRef.current = null;
      }
      window.removeEventListener('mousemove', handleWindowMouseMove);
      window.removeEventListener('mouseup', handleWindowMouseUp);
      window.removeEventListener('blur', handleWindowBlur);
      window.removeEventListener('dragover', preventStrayWindowFileDrop);
      window.removeEventListener('drop', preventStrayWindowFileDrop);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', handleVisibilityChange);
      }
    };
  }, [getCanvasCoords, releaseAllHeldKeys]);

  const showTransientDropNotice = (tone: 'busy' | 'ok' | 'err', text: string, ttlMs = 3400) => {
    if (unmountedRef.current) {
      return;
    }
    if (fileDropNoticeTimerRef.current !== null) {
      globalThis.clearTimeout(fileDropNoticeTimerRef.current);
      fileDropNoticeTimerRef.current = null;
    }
    setFileDropNotice({ tone, text });
    if (tone !== 'busy') {
      fileDropNoticeTimerRef.current = globalThis.setTimeout(() => {
        fileDropNoticeTimerRef.current = null;
        if (!unmountedRef.current) {
          setFileDropNotice(null);
        }
      }, ttlMs);
    }
  };
  showTransientDropNoticeRef.current = showTransientDropNotice;

  const hasDraggedFiles = (dt: DataTransfer | null | undefined): boolean => {
    if (!dt) return false;
    if (dt.files && dt.files.length > 0) return true;
    const types = dt.types ? Array.from(dt.types) : [];
    return types.includes('Files');
  };

  const encodeBlobToBase64 = async (file: File): Promise<string> => {
    const ab = await file.arrayBuffer();
    const bytes = new Uint8Array(ab);
    const CHUNK = 0x8000;
    let binary = '';
    for (let i = 0; i < bytes.length; i += CHUNK) {
      binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
    }
    return globalThis.btoa(binary);
  };

  const handleStageDragEnter = (e: DragEvent<HTMLDivElement>) => {
    if (!hasDraggedFiles(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current += 1;
    setIsDraggingFiles(true);
  };

  const handleStageDragOver = (e: DragEvent<HTMLDivElement>) => {
    if (!hasDraggedFiles(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = rfbReady && profileId ? 'copy' : 'none';
    }
    if (!isDraggingFiles) {
      setIsDraggingFiles(true);
    }
  };

  const handleStageDragLeave = (e: DragEvent<HTMLDivElement>) => {
    if (!hasDraggedFiles(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDraggingFiles(false);
    }
  };

  const handleStageDrop = (e: DragEvent<HTMLDivElement>) => {
    if (!hasDraggedFiles(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = 0;
    setIsDraggingFiles(false);

    const domFiles = Array.from(e.dataTransfer?.files ?? []).slice(0, 20);
    if (domFiles.length === 0) {
      return;
    }
    const activeProfileId = profileIdRef.current;
    const liveApi = resolveLiveApi();
    if (!rfbReady || !activeProfileId || !liveApi || typeof liveApi.dropFilesToVnc !== 'function') {
      showTransientDropNotice(
        'err',
        t('请先连接远程桌面后再拖入外部文件。', 'Connect to the VNC desktop before dropping files.'),
      );
      return;
    }
    const dropFilesFn = liveApi.dropFilesToVnc.bind(liveApi);

    const safeClientX = Number.isFinite(e.clientX) ? e.clientX : 0;
    const safeClientY = Number.isFinite(e.clientY) ? e.clientY : 0;
    const mapped = getCanvasCoords({ clientX: safeClientX, clientY: safeClientY });
    const fallbackW = fbSize?.width ?? screenWidth;
    const fallbackH = fbSize?.height ?? screenHeight;
    const useFallbackCoords =
      !Number.isFinite(mapped.x) ||
      !Number.isFinite(mapped.y) ||
      (mapped.x === 0 && mapped.y === 0 && safeClientX === 0 && safeClientY === 0);
    const dropX = useFallbackCoords ? Math.round(fallbackW * 0.5) : Math.round(mapped.x);
    const dropY = useFallbackCoords ? Math.round(fallbackH * 0.85) : Math.round(mapped.y);

    rfbRef.current?.sendPointerEvent(0, dropX, dropY);

    const summaryLabel =
      domFiles.length === 1
        ? truncateWithEllipsis(domFiles[0]!.name || 'file', 36)
        : `${domFiles.length} ${t('个文件', 'files')}`;
    showTransientDropNotice(
      'busy',
      t(`正在传入 ${summaryLabel}...`, `Sending ${summaryLabel} to VM...`),
    );

    void (async () => {
      const buildItems = async (includeBase64Fallback: boolean): Promise<DroppedHostFileItem[]> => {
        const items: DroppedHostFileItem[] = [];
        for (const f of domFiles) {
          const legacyPath = (f as File & { path?: string }).path;
          const item: DroppedHostFileItem = {
            name: f.name || 'dropped-file',
            ...(typeof legacyPath === 'string' && legacyPath.trim().length > 0
              ? { hostPath: legacyPath.trim() }
              : {}),
          };
          if (
            includeBase64Fallback &&
            !item.hostPath &&
            typeof f.arrayBuffer === 'function' &&
            f.size <= 24 * 1024 * 1024
          ) {
            item.base64Data = await encodeBlobToBase64(f);
          }
          items.push(item);
        }
        return items;
      };

      try {
        const hasElectronPreload =
          typeof window !== 'undefined' && Boolean(window.claudedeck?.dropFilesToVnc);
        let items = await buildItems(!hasElectronPreload);
        let result;
        try {
          result = await dropFilesFn(
            {
              profileId: activeProfileId,
              dropX,
              dropY,
              files: items,
            },
            domFiles,
          );
        } catch (firstErr) {
          const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
          if (hasElectronPreload && /本地路径/.test(msg)) {
            items = await buildItems(true);
            result = await dropFilesFn(
              {
                profileId: activeProfileId,
                dropX,
                dropY,
                files: items,
              },
              domFiles,
            );
          } else {
            throw firstErr;
          }
        }

        if (result.method === 'clipboard') {
          showTransientDropNotice(
            'ok',
            t(
              `已传入 ${summaryLabel}（在桌面按 Ctrl+V 粘贴或见 ~/Downloads）`,
              `Staged ${summaryLabel} (press Ctrl+V in guest or see ~/Downloads)`,
            ),
            4500,
          );
        } else {
          showTransientDropNotice(
            'ok',
            t(`已拖入 ${summaryLabel}`, `Dropped ${summaryLabel} into desktop`),
          );
        }
      } catch (err) {
        const cleanMsg = formatBridgeErrorMessage(
          err,
          t('文件拖入失败', 'Failed to drop files into VM'),
        );
        showTransientDropNotice('err', cleanMsg, 5000);
      }
    })();
  };

  const handleCanvasMouseMove = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!rfbReady) return;
    const { x, y } = getCanvasCoords(e);
    const mask = domButtonsToRfbMask(e.buttons);
    activeButtonsMaskRef.current = mask;
    lastPointerPosRef.current = { x, y };
    const prevSent = lastSentMoveRef.current;
    if (prevSent && prevSent.x === x && prevSent.y === y && prevSent.mask === mask) {
      return;
    }
    lastSentMoveRef.current = { x, y, mask };
    rfbRef.current?.sendPointerEvent(mask, x, y);
  };

  const handleCanvasMouseDown = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!rfbReady) return;
    // CRITICAL for macOS native Chinese IME: prevent <canvas tabIndex={0}> default mousedown focus
    // from immediately stealing focus back from the hidden IME <textarea>.
    e.preventDefault();
    const stageEl = stageRef.current;
    if (stageEl) {
      const stageRect = stageEl.getBoundingClientRect();
      const scrollLeft = stageEl.scrollLeft || 0;
      const scrollTop = stageEl.scrollTop || 0;
      const viewportWidth = stageEl.clientWidth > 0 ? stageEl.clientWidth : stageRect.width;
      const viewportHeight = stageEl.clientHeight > 0 ? stageEl.clientHeight : stageRect.height;
      const minLeft = scrollLeft + 8;
      const maxLeft = scrollLeft + Math.max(8, viewportWidth - 248);
      const minTop = scrollTop + 8;
      const maxTop = scrollTop + Math.max(8, viewportHeight - 32);
      const relX = Math.round(e.clientX - stageRect.left + scrollLeft);
      const relY = Math.round(e.clientY - stageRect.top + scrollTop);
      const nextLeft = Math.max(minLeft, Math.min(maxLeft, relX));
      const nextTop = Math.max(minTop, Math.min(maxTop, relY));
      setImeAnchor({ left: nextLeft, top: nextTop });
    }
    if (imeInputRef.current) {
      imeInputRef.current.focus({ preventScroll: true });
    } else {
      canvasRef.current?.focus();
    }
    // Proactively sync changed host clipboard on click/right-click so right-click -> Paste in Chromium works immediately
    syncHostClipboardIfChanged();
    const { x, y } = getCanvasCoords(e);
    const bit = domButtonToRfbBit(e.button);
    const nextMask = domButtonsToRfbMask(e.buttons) | bit;
    activeButtonsMaskRef.current = nextMask;
    lastPointerPosRef.current = { x, y };
    lastSentMoveRef.current = { x, y, mask: nextMask };
    rfbRef.current?.sendPointerEvent(nextMask, x, y);
  };

  const handleCanvasMouseUp = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!rfbReady) return;
    const { x, y } = getCanvasCoords(e);
    const bit = domButtonToRfbBit(e.button);
    const nextMask = domButtonsToRfbMask(e.buttons) & ~bit;
    activeButtonsMaskRef.current = nextMask;
    lastPointerPosRef.current = { x, y };
    lastSentMoveRef.current = { x, y, mask: nextMask };
    rfbRef.current?.sendPointerEvent(nextMask, x, y);
  };

  const handleSurfaceBlur = (e: FocusEvent<HTMLElement>) => {
    const nextTarget = e.relatedTarget as Node | null;
    if (nextTarget && (nextTarget === imeInputRef.current || nextTarget === canvasRef.current)) {
      return;
    }
    isComposingRef.current = false;
    recentCompositionCommitRef.current = null;
    if (imeInputRef.current) {
      imeInputRef.current.value = '';
    }
    if (!rfbReady) return;
    if (activeButtonsMaskRef.current !== 0) {
      activeButtonsMaskRef.current = 0;
      const { x, y } = lastPointerPosRef.current;
      rfbRef.current?.sendPointerEvent(0, x, y);
    }
    releaseHeldKeysOrdered();
  };

  const handleCanvasContextMenu = (e: MouseEvent<HTMLCanvasElement>) => {
    if (rfbReady) {
      e.preventDefault();
    }
  };

  const shouldAutoTranslateCanvasIme = useCallback((): boolean => {
    return Boolean(
      profileIdRef.current &&
        vncInputTranslateEnabledRef.current &&
        (translationStateRef.current?.settings.enabled ?? true) &&
        (translationStateRef.current?.settings.inputEnabled ?? true) &&
        typeof resolveLiveApi()?.translateText === 'function',
    );
  }, [resolveLiveApi]);

  const deliverAutoTranslatedCanvasText = useCallback(
    (committedText: string): boolean => {
      if (!shouldAutoTranslateCanvasIme()) {
        return false;
      }
      const mappedPunct = mapCjkPunctuationToAscii(committedText);
      if (mappedPunct !== null) {
        const dispatchPunct = () => {
          if (!rfbReadyRef.current || !rfbRef.current) return;
          const normalizedPunct = normalizeClipboardLineEndings(mappedPunct);
          recordTransientImeText(normalizedPunct);
          if (mappedPunct.trim() !== normalizedPunct && mappedPunct.trim().length > 0) {
            recordTransientImeText(mappedPunct.trim());
          }
          pasteTextIntoGuest(mappedPunct, true);
        };
        if (imeTranslateInFlightRef.current > 0) {
          imeTranslateChainRef.current = imeTranslateChainRef.current
            .catch(() => undefined)
            .then(() => {
              dispatchPunct();
            });
        } else {
          dispatchPunct();
        }
        return true;
      }

      if (!CJK_INPUT_REGEX.test(committedText)) {
        return false;
      }

      const activeProfileId = profileIdRef.current;
      const liveApi = resolveLiveApi();
      if (!activeProfileId || typeof liveApi?.translateText !== 'function') {
        return false;
      }

      imeTranslateInFlightRef.current += 1;
      if (!unmountedRef.current) {
        setImeCanvasTranslating(true);
      }
      imeTranslateChainRef.current = imeTranslateChainRef.current
        .catch(() => undefined)
        .then(async () => {
          try {
            if (!rfbReadyRef.current || !rfbRef.current) {
              return;
            }
            const res = await liveApi.translateText!({
              profileId: activeProfileId,
              text: committedText.slice(0, MAX_TRANSLATE_TEXT_CHARS),
              direction: 'input',
              surface: 'vnc',
            });
            if (!rfbReadyRef.current || !rfbRef.current) {
              return;
            }
            const english = res.text || committedText;
            const normalized = normalizeClipboardLineEndings(english);
            recordTransientImeText(normalized);
            if (english.trim() !== normalized && english.trim().length > 0) {
              recordTransientImeText(english.trim());
            }
            pasteTextIntoGuest(english, true);
            announceClipboardFeedback(
              t(
                `已自动译英输入：${truncateWithEllipsis(english, 42)}`,
                `Auto-translated input: ${truncateWithEllipsis(english, 42)}`,
              ),
              false,
            );
          } catch {
            if (!rfbReadyRef.current || !rfbRef.current) {
              return;
            }
            const normalizedFallback = normalizeClipboardLineEndings(committedText);
            recordTransientImeText(normalizedFallback);
            if (committedText.trim() !== normalizedFallback && committedText.trim().length > 0) {
              recordTransientImeText(committedText.trim());
            }
            pasteTextIntoGuest(committedText, true);
            announceClipboardFeedback(
              t(
                '自动译英失败，已原样输入到桌面',
                'Auto-translation failed; sent original text to desktop',
              ),
              false,
            );
          } finally {
            imeTranslateInFlightRef.current = Math.max(0, imeTranslateInFlightRef.current - 1);
            if (imeTranslateInFlightRef.current === 0 && !unmountedRef.current) {
              setImeCanvasTranslating(false);
            }
          }
        });
      return true;
    },
    [
      announceClipboardFeedback,
      pasteTextIntoGuest,
      recordTransientImeText,
      resolveLiveApi,
      shouldAutoTranslateCanvasIme,
      t,
    ],
  );

  const deliverCommittedImeText = useCallback(
    (committedText: string) => {
      if (!rfbReadyRef.current || !rfbRef.current || committedText.length === 0) {
        return;
      }
      if (deliverAutoTranslatedCanvasText(committedText)) {
        return;
      }
      // Multi-char or non-ASCII text from macOS IME / emoji picker / dictation:
      // deliver losslessly via Extended Clipboard UTF-8 + Ctrl+V (restoring prior clipboard!),
      // or fall back to X11 Unicode keysyms on legacy VNC servers.
      const hasNonAscii = /[^\x20-\x7e]/.test(committedText);
      if (hasNonAscii || committedText.length > 1) {
        pasteTextIntoGuest(committedText, true);
      } else {
        sendUnicodeKeysymsToGuest(committedText);
      }
    },
    [deliverAutoTranslatedCanvasText, pasteTextIntoGuest, sendUnicodeKeysymsToGuest],
  );

  const handleImeCompositionStart = () => {
    isComposingRef.current = true;
    releaseHeldKeysOrdered();
  };

  const handleImeCompositionEnd = (e: CompositionEvent<HTMLTextAreaElement>) => {
    isComposingRef.current = false;
    const committed = e.data || e.currentTarget.value;
    e.currentTarget.value = '';
    recentCompositionCommitRef.current = { text: committed, at: Date.now() };
    if (!committed) return;
    deliverCommittedImeText(committed);
  };

  const handleImeInput = (e: FormEvent<HTMLTextAreaElement>) => {
    if (isComposingRef.current) return;
    const value = e.currentTarget.value;
    if (!value) return;
    e.currentTarget.value = '';
    const recent = recentCompositionCommitRef.current;
    if (recent && recent.text === value && Date.now() - recent.at < 80) {
      recentCompositionCommitRef.current = null;
      return;
    }
    deliverCommittedImeText(value);
  };

  const handleImePaste = (e: ClipboardEvent<HTMLTextAreaElement>) => {
    if (!rfbReady) return;
    e.preventDefault();
    const hasClipboardImage = Array.from(e.clipboardData?.items ?? []).some((item) =>
      item.type.startsWith('image/'),
    );
    const pasted = e.clipboardData?.getData('text/plain') ?? '';
    if (!hasClipboardImage && pasted.length > 0) {
      pasteTextIntoGuest(pasted, false);
    } else {
      handlePasteFromHostToGuest();
    }
  };

  const handleSurfaceKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    if (!rfbReady) return;
    const targetEl = e.target as HTMLElement | null;
    if (
      targetEl &&
      targetEl !== imeInputRef.current &&
      targetEl !== canvasRef.current &&
      (targetEl.tagName === 'INPUT' ||
        targetEl.tagName === 'TEXTAREA' ||
        targetEl.isContentEditable)
    ) {
      return;
    }
    // Let macOS / OS native IME compose without leaking raw Latin keystrokes to X11
    if (
      isComposingRef.current ||
      e.nativeEvent.isComposing ||
      e.key === 'Process' ||
      (e.key === 'Dead' && !e.altKey) ||
      e.keyCode === 229
    ) {
      return;
    }

    // Translate macOS Command shortcuts (Cmd+V/C/X/A/Z/F/K/L/R/T/W) into Linux Ctrl shortcuts
    if (e.metaKey && !e.ctrlKey && !e.altKey && e.key.length === 1) {
      const lower = e.key.toLowerCase();
      if (MAC_CMD_TO_CTRL_KEYS.has(lower)) {
        e.preventDefault();
        releaseHeldKeysOrdered();
        if (lower === 'v' && !e.shiftKey) {
          handlePasteFromHostToGuest();
        } else {
          sendCtrlComboToGuest(lower, e.shiftKey);
        }
        return;
      }
    }

    // Direct Ctrl+V when auto-sync + host clipboard reader (text or image) is available: sync host clipboard first
    const liveApiForPaste = resolveLiveApi();
    if (
      e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      !e.shiftKey &&
      e.key.toLowerCase() === 'v' &&
      autoClipboardSyncRef.current &&
      (hasHostClipboardReadSupport(liveApiForPaste) ||
        Boolean(profileIdRef.current && resolveHostClipboardImageApi(liveApiForPaste)))
    ) {
      e.preventDefault();
      releaseHeldKeysOrdered();
      handlePasteFromHostToGuest();
      return;
    }

    // Direct Ctrl+C / Ctrl+X cancels any pending post-IME clipboard restoration
    if (
      e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      !e.shiftKey &&
      (e.key.toLowerCase() === 'c' || e.key.toLowerCase() === 'x')
    ) {
      cancelPendingClipboardRestore();
    }

    // Direct non-ASCII single character (e.g. macOS Chinese punctuation ，。？！、；：（）《》
    // typed outside composition) -> auto-map/translate when enabled, or deliver via Extended Clipboard UTF-8
    if (
      !e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      e.key.length > 0 &&
      e.key.length <= 2 &&
      (rfbRef.current?.supportsExtendedClipboard() ||
        (shouldAutoTranslateCanvasIme() && mapCjkPunctuationToAscii(e.key) !== null))
    ) {
      const cp = e.key.codePointAt(0);
      const expectedLen = cp !== undefined && cp > 0xffff ? 2 : 1;
      if (cp !== undefined && cp > 0xff && e.key.length === expectedLen) {
        e.preventDefault();
        releaseHeldKeysOrdered();
        if (!deliverAutoTranslatedCanvasText(e.key)) {
          pasteTextIntoGuest(e.key, true);
        }
        return;
      }
    }

    const keysym = mapDomKeyToX11Keysym(e.key, e.code, {
      altKey: e.altKey,
      shiftKey: e.shiftKey,
    });
    if (keysym === null) return;
    e.preventDefault();
    const keyId = e.code || e.key;
    const prevKeysym = pressedKeysRef.current.get(keyId);
    if (prevKeysym !== undefined && prevKeysym !== keysym) {
      sendOrEnqueueKeyEvent(false, prevKeysym);
    }
    pressedKeysRef.current.set(keyId, keysym);
    sendOrEnqueueKeyEvent(true, keysym);
  };

  const handleSurfaceKeyUp = (e: KeyboardEvent<HTMLElement>) => {
    if (!rfbReady) return;
    if (
      isComposingRef.current ||
      e.nativeEvent.isComposing ||
      e.key === 'Process' ||
      e.keyCode === 229
    ) {
      return;
    }
    const isMetaRelease =
      e.key === 'Meta' || e.code === 'MetaLeft' || e.code === 'MetaRight';
    const keyId = e.code || e.key;
    const trackedKeysym = pressedKeysRef.current.get(keyId);

    if (isMetaRelease) {
      let releasedAny = false;
      if (trackedKeysym !== undefined) {
        pressedKeysRef.current.delete(keyId);
        sendOrEnqueueKeyEvent(false, trackedKeysym);
        releasedAny = true;
      }
      // macOS Chromium suppresses keyup for non-modifier keys released while Command (Meta) is held
      for (const [heldId, heldKeysym] of Array.from(pressedKeysRef.current.entries())) {
        if (!MODIFIER_KEYSYMS.has(heldKeysym)) {
          pressedKeysRef.current.delete(heldId);
          sendOrEnqueueKeyEvent(false, heldKeysym);
          releasedAny = true;
        }
      }
      if (releasedAny) {
        e.preventDefault();
      }
      return;
    }

    if (trackedKeysym !== undefined) {
      pressedKeysRef.current.delete(keyId);
      e.preventDefault();
      sendOrEnqueueKeyEvent(false, trackedKeysym);
    }
  };

  // Auto-focus macOS IME proxy when dedicated pop-out window finishes RFB handshake
  useEffect(() => {
    if (popoutMode && rfbReady) {
      imeInputRef.current?.focus({ preventScroll: true });
    }
  }, [popoutMode, rfbReady]);

  // Subscribe to paired VNC translator companion control commands (`send-input`, `capture-selection`)
  useEffect(() => {
    if (!profileId) {
      return;
    }
    const liveApi = resolveLiveApi();
    const subscribe = (
      liveApi as {
        onVncControlCommand?: (
          listener: (command: VncTranslatorControlCommand) => void,
        ) => (() => void) | void;
      } | null
    )?.onVncControlCommand;
    if (typeof subscribe !== 'function') {
      return;
    }

    const unsubscribe = subscribe((cmd) => {
      if (!cmd || cmd.profileId !== profileIdRef.current) {
        return;
      }
      if (cmd.action === 'send-input') {
        if (!rfbReadyRef.current || !rfbRef.current || !cmd.text) {
          return;
        }
        const normalized = normalizeClipboardLineEndings(cmd.text);
        recordTransientImeText(normalized);
        if (cmd.text.trim() !== normalized && cmd.text.trim().length > 0) {
          recordTransientImeText(cmd.text.trim());
        }
        pasteTextIntoGuest(cmd.text, true);
        if (cmd.submit) {
          inputQueueRef.current.push(
            { kind: 'key', down: true, keysym: 0xff0d },
            { kind: 'key', down: false, keysym: 0xff0d },
          );
          drainInputQueue();
        }
        announceClipboardFeedback(
          cmd.submit
            ? t(
                '已接收右侧控制窗英文提示词并回车发送',
                'Received English prompt from companion & submitted with Enter',
              )
            : t(
                '已接收右侧控制窗英文提示词并填入',
                'Received English prompt from companion & pasted',
              ),
          false,
        );
        return;
      }
      if (cmd.action === 'capture-selection') {
        if (!rfbReadyRef.current || !rfbRef.current) {
          return;
        }
        lastTranslatedGuestCutRef.current = null;
        sendCtrlComboToGuest('c');
        announceClipboardFeedback(
          t(
            '已向桌面发送复制指令 (Ctrl+C)，正在自动译为中文...',
            'Sent Copy (Ctrl+C) to desktop; translating to Chinese...',
          ),
          false,
        );
      }
    });

    return () => {
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [
    announceClipboardFeedback,
    apiProp,
    drainInputQueue,
    pasteTextIntoGuest,
    profileId,
    recordTransientImeText,
    resolveLiveApi,
    sendCtrlComboToGuest,
    t,
  ]);

  const handleConnectRef = useRef(handleConnect);
  handleConnectRef.current = handleConnect;

  // Auto-connect once per live wsEndpoint when opened inside dedicated pop-out window
  useEffect(() => {
    if (!autoConnect || !isRunning || !wsEndpoint) {
      autoConnectTriggeredRef.current = null;
      return;
    }
    const cleanUrl = sanitizeVncDisplayUrl(wsEndpoint);
    if (!cleanUrl) {
      return;
    }
    const connectKey = `${wsEndpoint}|${wsToken ?? ''}|${autoVncPassword ?? ''}`;
    if (autoConnectTriggeredRef.current === connectKey) {
      return;
    }
    handleConnectRef.current(cleanUrl);
    autoConnectTriggeredRef.current = connectKey;
  }, [autoConnect, isRunning, wsEndpoint, wsToken, autoVncPassword]);

  // Reconnect cleanly when parent signals profile.status transitioned back to 'running'
  useEffect(() => {
    if (reconnectSignal === undefined || reconnectSignal === prevReconnectSignalRef.current) {
      return;
    }
    prevReconnectSignalRef.current = reconnectSignal;
    if (!isRunning || !wsEndpoint || wsRef.current !== null) {
      return;
    }
    const cleanUrl = sanitizeVncDisplayUrl(wsEndpoint);
    if (!cleanUrl) return;
    manualDisconnectRef.current = false;
    reconnectAttemptRef.current = 0;
    handleConnectRef.current(cleanUrl);
  }, [reconnectSignal, isRunning, wsEndpoint]);

  const handleToggleVncInputTranslate = useCallback(() => {
    const stateSnap = translationStateRef.current;
    if (stateSnap && stateSnap.settings.enabled && !stateSnap.settings.inputEnabled) {
      setVncInputTranslateEnabled(true);
      setStagedVncEnglishPreview(null);
      const liveApi = resolveLiveApi();
      if (typeof liveApi?.updateTranslationSettings === 'function') {
        void liveApi
          .updateTranslationSettings({ inputEnabled: true })
          .then((updated) => {
            if (!unmountedRef.current) {
              setTranslationState(updated);
            }
          })
          .catch(() => undefined);
      }
      return;
    }
    setVncInputTranslateEnabled((prev) => !prev);
    setStagedVncEnglishPreview(null);
  }, [resolveLiveApi]);

  const globalTranslationEnabled = Boolean(
    canUseTranslation && translationState?.settings.enabled,
  );
  const effectiveInputTranslateActive = Boolean(
    globalTranslationEnabled &&
      (translationState?.settings.inputEnabled ?? true) &&
      vncInputTranslateEnabled,
  );
  const isTranslatingInput = vncTranslatingInput || imeCanvasTranslating;

  const isActiveSocket = status === 'Connected' || status === 'Connecting';
  const displayTargetUrl = sanitizeVncDisplayUrl(targetUrl);
  const isRemoteWssWithOverrideToken = (() => {
    if (!overrideToken.trim()) return false;
    try {
      const parsed = new URL(targetUrl.trim());
      return parsed.protocol === 'wss:' && !isLoopbackHost(parsed.hostname);
    } catch {
      return false;
    }
  })();
  const statusBadgeClass =
    status === 'Connected'
      ? 'badge badge--ok'
      : status === 'Preview Ready'
        ? 'badge badge--cyan'
        : status === 'Connecting'
          ? 'badge badge--warn'
          : 'badge';

  const localizedStatus = getLocalizedStatusLabel(status);

  const rootViewerClass = popoutMode
    ? 'vnc-viewer vnc-viewer--popout'
    : streamlinedWorkbenchMode
      ? 'vnc-viewer vnc-viewer--streamlined'
      : 'vnc-viewer';

  const toolbarClass = popoutMode
    ? 'vnc-viewer__toolbar vnc-viewer__toolbar--popout'
    : streamlinedWorkbenchMode
      ? 'vnc-viewer__toolbar vnc-viewer__toolbar--streamlined'
      : 'vnc-viewer__toolbar';

  return (
    <div
      ref={viewerRootRef}
      className={rootViewerClass}
      aria-label={t('RFB VNC 远程桌面视口 (RFB VNC Remote Desktop Viewport)', 'RFB VNC Remote Desktop Viewport')}
    >
      <div className={toolbarClass}>
        <div className="badge-row">
          <Monitor size={14} aria-hidden="true" />
          <strong className="vnc-viewer__heading">
            {popoutMode && profileName ? (
              `${profileName} · Claude Desktop`
            ) : streamlinedWorkbenchMode ? (
              <>
                {profileName ? `${profileName} · Claude Desktop` : 'Claude Desktop'}
                <span className="sr-only"> Linux Guest RFB / VNC Viewport</span>
              </>
            ) : isEn ? (
              'Linux Guest RFB / VNC Viewport'
            ) : (
              <>
                Linux 虚拟机远程桌面视口
                <span className="sr-only">Linux Guest RFB / VNC Viewport</span>
              </>
            )}
          </strong>
          <span className={statusBadgeClass} data-testid="vnc-status-badge">
            ●{' '}
            {isEn ? (
              status
            ) : (
              <>
                {localizedStatus}
                <span className="sr-only"> ({status})</span>
              </>
            )}
          </span>
          <span className="badge mono">
            {activeWidth}×{activeHeight}
          </span>
          {globalTranslationEnabled ? (
            <button
              type="button"
              className="pill-btn"
              data-testid="vnc-ime-translate-pill"
              aria-pressed={effectiveInputTranslateActive}
              onClick={handleToggleVncInputTranslate}
              style={{
                minBlockSize: '20px',
                padding: '1px 7px',
                fontSize: '11px',
                lineHeight: 1.25,
                flexShrink: 0,
                opacity: effectiveInputTranslateActive || isTranslatingInput ? 1 : 0.65,
              }}
              title={
                effectiveInputTranslateActive
                  ? t(
                      '中文输入自动译英已开启（点击暂停直通译英）',
                      'Chinese-to-English IME auto-translation active (click to pause)',
                    )
                  : t(
                      '中文输入自动译英已暂停（点击开启）',
                      'Chinese-to-English IME auto-translation paused (click to enable)',
                    )
              }
            >
              {isTranslatingInput
                ? t('译中...', 'Translating...')
                : effectiveInputTranslateActive
                  ? t('中→英', 'zh→en')
                  : t('中→英 关', 'zh→en Off')}
            </button>
          ) : null}
          {!popoutMode && !streamlinedWorkbenchMode ? (
            <span className="badge">{runtimeMode}</span>
          ) : null}
          {!streamlinedWorkbenchMode ? (
            <VncTelemetryBadge
              store={telemetryStore}
              rfbReady={rfbReady}
              connected={status === 'Connected'}
              activeWidth={activeWidth}
              activeHeight={activeHeight}
              desktopName={desktopName}
              isEn={isEn}
            />
          ) : null}
          {((popoutMode && !showPopoutTools) ||
            (streamlinedWorkbenchMode && !showStreamlinedTools)) &&
          clipboardFeedback ? (
            <span
              className="badge badge--cyan"
              role="status"
              aria-live="polite"
              data-testid="vnc-clipboard-feedback"
            >
              {clipboardFeedback}
            </span>
          ) : null}
        </div>

        <div className="toolbar-group">
          <div
            className="toolbar-group"
            role="group"
            aria-label={t('视口缩放模式 (Viewport scale mode)', 'Viewport scale mode')}
          >
            <button
              type="button"
              className="pill-btn"
              aria-pressed={scaleMode === 'fit'}
              onClick={() => {
                scaleModeRef.current = 'fit';
                setScaleMode('fit');
                scheduleDebouncedStageDesktopSizeSync();
              }}
            >
              <Minimize2 size={11} aria-hidden="true" />{' '}
              {isEn ? (
                'Fit'
              ) : streamlinedWorkbenchMode ? (
                <>
                  适配<span className="sr-only"> 缩放适配 (Fit)</span>
                </>
              ) : (
                <>
                  缩放适配<span className="sr-only"> (Fit)</span>
                </>
              )}
            </button>
            <button
              type="button"
              className="pill-btn"
              aria-pressed={scaleMode === '1:1'}
              onClick={() => {
                scaleModeRef.current = '1:1';
                setScaleMode('1:1');
              }}
            >
              <Maximize2 size={11} aria-hidden="true" /> 1:1
            </button>
            <button
              type="button"
              className="pill-btn"
              data-testid="vnc-auto-resize-toggle"
              aria-pressed={autoResizeEnabled}
              onClick={() => {
                const next = !autoResizeEnabled;
                autoResizeEnabledRef.current = next;
                setAutoResizeEnabled(next);
                if (next) {
                  scheduleDebouncedStageDesktopSizeSync();
                } else if (autoResizeDebounceTimerRef.current !== null) {
                  globalThis.clearTimeout(autoResizeDebounceTimerRef.current);
                  autoResizeDebounceTimerRef.current = null;
                }
              }}
              title={t(
                '动态调整虚拟机 Xvnc 分辨率以 100% 适配当前窗口/分屏视口（消除黑边）；点击可锁定固定分辨率',
                'Dynamically adapt guest Xvnc resolution to fill viewport with zero letterbox bars, or lock fixed resolution',
              )}
            >
              {autoResizeEnabled
                ? t('自适应', 'Auto-Resize')
                : t('固定分辨率', 'Fixed Res')}
            </button>
          </div>

          {streamlinedWorkbenchMode ? (
            <button
              type="button"
              className="pill-btn"
              data-testid="vnc-clipboard-ime-toggle"
              aria-pressed={showStreamlinedTools}
              onClick={() => setShowStreamlinedTools((prev) => !prev)}
              title={t(
                '展开/收起剪贴板同步与中文输入法辅助面板（默认 ⌘C/⌘V 与 macOS 输入法已自动直通）',
                'Toggle clipboard sync & Chinese IME helper panel (Cmd+C/V & macOS IME work automatically)',
              )}
            >
              <Clipboard size={11} aria-hidden="true" />{' '}
              {isEn ? (
                'Clipboard'
              ) : (
                <>
                  剪贴板<span className="sr-only">与中文输入 (Clipboard &amp; IME)</span>
                </>
              )}
            </button>
          ) : null}

          {canUseTranslation ? (
            <button
              type="button"
              className="pill-btn"
              aria-pressed={showTranslationDrawer}
              data-testid="vnc-translation-drawer-toggle"
              onClick={() => setShowTranslationDrawer((prev) => !prev)}
              title={t('展开/收起双向翻译抽屉', 'Toggle bidirectional translation drawer')}
            >
              <Languages size={11} aria-hidden="true" />{' '}
              {streamlinedWorkbenchMode ? (
                isEn ? (
                  'Translate'
                ) : (
                  <>
                    翻译<span className="sr-only"> (双向翻译 · Translator)</span>
                  </>
                )
              ) : (
                t('译文抽屉', 'Translator')
              )}
            </button>
          ) : null}

          {extraToolbarActions}

          {!popoutMode && onOpenPopout && isRunning && (Boolean(wsEndpoint) || streamlinedWorkbenchMode) ? (
            <button
              type="button"
              className={streamlinedWorkbenchMode ? 'btn btn--sm' : 'btn btn--sm btn--primary'}
              data-testid="vnc-open-popout-btn"
              onClick={handleOpenPopout}
              title={t('打开独立大窗口并自动连接 Claude Desktop', 'Open dedicated large window and auto-connect Claude Desktop')}
            >
              <ExternalLink size={12} aria-hidden="true" />
              {streamlinedWorkbenchMode ? (
                t('独立大窗', 'Pop-out')
              ) : isEn ? (
                'Pop-out Window'
              ) : (
                <>
                  独立窗口放大<span className="sr-only"> (Pop-out Window)</span>
                </>
              )}
            </button>
          ) : null}

          {popoutMode && profileId && typeof liveApiForRender?.controlVncDesktop === 'function' ? (
            <button
              type="button"
              className="btn btn--sm btn--primary"
              data-testid="vnc-dock-companion-btn"
              onClick={() => {
                void liveApiForRender.controlVncDesktop!({
                  profileId,
                  action: 'dock-companion',
                  maximizeWorkArea: true,
                });
              }}
              title={t(
                '缩小左侧 Claude Desktop 窗口并在右侧停靠弹出简洁的模型对话输出翻译窗口',
                'Shrink Claude Desktop on the left and dock the minimalist Model Output Translation window on the right',
              )}
            >
              <Languages size={12} aria-hidden="true" />{' '}
              {t('分屏译文窗', 'Split Output')}
            </button>
          ) : null}

          {rfbReady && popoutMode ? (
            <button
              type="button"
              className="pill-btn"
              aria-pressed={showPopoutTools}
              onClick={() => setShowPopoutTools((prev) => !prev)}
              title={t(
                '展开/收起手动剪贴板与输入法辅助工具（默认 ⌘C / ⌘V 与本机输入法已自动直通）',
                'Toggle clipboard & IME helper drawer (Cmd+C/V & native macOS IME work automatically)',
              )}
            >
              <SlidersHorizontal size={11} aria-hidden="true" />{' '}
              {t('工具栏', 'Tools')}
            </button>
          ) : null}

          {!popoutMode && !streamlinedWorkbenchMode && compactManagedControls ? (
            <button
              type="button"
              className="pill-btn"
              aria-pressed={showManualConnectionControls}
              onClick={() => setShowManualConnectionControls((prev) => !prev)}
              title={t('展开/收起底层 RFB 连接参数覆盖', 'Toggle manual RFB connection overrides')}
            >
              <SlidersHorizontal size={11} aria-hidden="true" />{' '}
              {t('连接参数', 'Connection')}
            </button>
          ) : null}

          <button
            type="button"
            className="btn btn--sm"
            onClick={handleToggleFullscreen}
            title={t('切换全屏显示', 'Toggle fullscreen')}
          >
            {isFullscreen ? (
              <Shrink size={12} aria-hidden="true" />
            ) : (
              <Expand size={12} aria-hidden="true" />
            )}
            {isFullscreen ? t('退出全屏', 'Exit Fullscreen') : t('全屏', 'Fullscreen')}
          </button>

          {streamlinedWorkbenchMode ? (
            <details
              className="vnc-advanced-details"
              data-testid="vnc-advanced-settings-details"
            >
              <summary className="pill-btn vnc-advanced-details__summary">
                <SlidersHorizontal size={11} aria-hidden="true" />{' '}
                {isEn ? (
                  <>
                    Advanced<span className="sr-only"> Connection Settings</span>
                  </>
                ) : (
                  <>
                    高级设置<span className="sr-only"> (高级连接设置 · Advanced Connection Settings)</span>
                  </>
                )}
              </summary>
              <div className="vnc-advanced-details__panel">
                <VncTelemetryBadge
                  store={telemetryStore}
                  rfbReady={rfbReady}
                  connected={status === 'Connected'}
                  activeWidth={activeWidth}
                  activeHeight={activeHeight}
                  desktopName={desktopName}
                  isEn={isEn}
                  wrapInBadgeRow={true}
                />
                <div className="field">
                  <label htmlFor={endpointInputId} className="field__label">
                    {t('RFB / WebSocket 端点', 'RFB / WebSocket Endpoint')}
                  </label>
                  <input
                    id={endpointInputId}
                    className="input input--mono"
                    placeholder="ws://127.0.0.1:6080/websockify or vnc://127.0.0.1:5900"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    disabled={isActiveSocket}
                  />
                </div>

                <div className="field">
                  <label htmlFor={tokenInputId} className="field__label">
                    <Lock size={11} aria-hidden="true" />{' '}
                    {t(
                      'Bearer Token（可选覆盖 · 仅存内存）',
                      'Bearer Token (Optional Override · In-Memory Only)',
                    )}
                  </label>
                  <input
                    id={tokenInputId}
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    className="input input--mono"
                    placeholder={
                      wsToken
                        ? t('已自动挂载桥接令牌', 'Auto-wired bridge token')
                        : t('可选 RFB 网关令牌', 'Optional RFB gateway token')
                    }
                    value={overrideToken}
                    onChange={(e) => setOverrideToken(e.target.value)}
                    disabled={isActiveSocket}
                  />
                </div>

                <div className="field">
                  <label htmlFor={vncPasswordInputId} className="field__label">
                    <KeyRound size={11} aria-hidden="true" />{' '}
                    {isEn ? (
                      'VNC Password (VncAuth · Optional)'
                    ) : (
                      <>
                        VNC 密码<span className="sr-only"> (VncAuth · Optional)</span>
                      </>
                    )}
                  </label>
                  <input
                    id={vncPasswordInputId}
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    className="input input--mono"
                    placeholder={
                      autoVncPassword
                        ? t('已自动挂载 VncAuth 密钥', 'Auto-wired VncAuth password')
                        : t('可选 SecurityType 2 密码', 'Optional SecurityType 2 password')
                    }
                    value={vncPassword}
                    onChange={(e) => setVncPassword(e.target.value)}
                    disabled={isActiveSocket}
                  />
                </div>

                <div className="vnc-advanced-details__footer">
                  <div
                    className="segmented-control"
                    role="group"
                    aria-label={t('光标样式 (Cursor style)', 'Cursor style')}
                  >
                    <button
                      type="button"
                      className="pill-btn"
                      data-testid="vnc-cursor-dot"
                      aria-pressed={cursorStyle === 'dot'}
                      onClick={() => setCursorStyle('dot')}
                    >
                      {t('圆点', 'Dot')}
                    </button>
                    <button
                      type="button"
                      className="pill-btn"
                      data-testid="vnc-cursor-pointer"
                      aria-pressed={cursorStyle === 'pointer'}
                      onClick={() => setCursorStyle('pointer')}
                    >
                      {t('箭头', 'Pointer')}
                    </button>
                    <button
                      type="button"
                      className="pill-btn"
                      data-testid="vnc-cursor-crosshair"
                      aria-pressed={cursorStyle === 'crosshair'}
                      onClick={() => setCursorStyle('crosshair')}
                    >
                      {t('十字', 'Crosshair')}
                    </button>
                  </div>

                  {isActiveSocket ? (
                    <button
                      type="button"
                      className="btn btn--sm btn--danger"
                      onClick={handleDisconnect}
                    >
                      <Unplug size={12} aria-hidden="true" />
                      {isEn ? (
                        'Disconnect'
                      ) : (
                        <>
                          断开<span className="sr-only"> (Disconnect)</span>
                        </>
                      )}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn--sm btn--primary"
                      onClick={() => handleConnect()}
                    >
                      <Plug size={12} aria-hidden="true" />
                      {isEn ? (
                        'Connect VNC'
                      ) : (
                        <>
                          连接 VNC<span className="sr-only"> (Connect)</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
              </div>
            </details>
          ) : isActiveSocket ? (
            <button
              type="button"
              className="btn btn--sm btn--danger"
              onClick={handleDisconnect}
            >
              <Unplug size={12} aria-hidden="true" />
              {isEn ? (
                'Disconnect'
              ) : (
                <>
                  断开<span className="sr-only"> (Disconnect)</span>
                </>
              )}
            </button>
          ) : (
            <button
              type="button"
              className={popoutMode || !onOpenPopout ? 'btn btn--sm btn--primary' : 'btn btn--sm'}
              onClick={() => handleConnect()}
            >
              <Plug size={12} aria-hidden="true" />
              {isEn ? (
                'Connect VNC'
              ) : (
                <>
                  连接 VNC<span className="sr-only"> (Connect)</span>
                </>
              )}
            </button>
          )}
        </div>
      </div>

      {!popoutMode && !streamlinedWorkbenchMode && (!compactManagedControls || showManualConnectionControls) ? (
        <div className="vnc-viewer__controls">
        <div className="field" style={{ flex: 2, minInlineSize: '220px' }}>
          <label htmlFor={endpointInputId} className="field__label">
            {t('RFB / WebSocket 端点', 'RFB / WebSocket Endpoint')}
          </label>
          <input
            id={endpointInputId}
            className="input input--mono"
            placeholder="ws://127.0.0.1:6080/websockify or vnc://127.0.0.1:5900"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            disabled={isActiveSocket}
          />
        </div>

        <div className="field" style={{ flex: 1, minInlineSize: '180px' }}>
          <label htmlFor={tokenInputId} className="field__label">
            <Lock size={11} aria-hidden="true" />{' '}
            {t(
              'Bearer Token（可选覆盖 · 仅存内存）',
              'Bearer Token (Optional Override · In-Memory Only)',
            )}
          </label>
          <input
            id={tokenInputId}
            type="password"
            autoComplete="off"
            spellCheck={false}
            className="input input--mono"
            placeholder={
              wsToken
                ? t(
                    '已自动挂载桥接令牌（输入可覆盖）',
                    'Auto-wired bridge token held in memory (enter to override)',
                  )
                : t('可选 RFB 网关令牌', 'Optional RFB gateway token')
            }
            value={overrideToken}
            onChange={(e) => setOverrideToken(e.target.value)}
            disabled={isActiveSocket}
          />
        </div>

        <div className="field" style={{ flex: 1, minInlineSize: '180px' }}>
          <label htmlFor={vncPasswordInputId} className="field__label">
            <KeyRound size={11} aria-hidden="true" />{' '}
            {isEn ? (
              'VNC Password (VncAuth · Optional)'
            ) : (
              <>
                VNC 密码<span className="sr-only"> (VncAuth · Optional)</span>
              </>
            )}
          </label>
          <input
            id={vncPasswordInputId}
            type="password"
            autoComplete="off"
            spellCheck={false}
            className="input input--mono"
            placeholder={
              autoVncPassword
                ? t(
                    '已自动挂载 VncAuth 密钥（直接点击连接）',
                    'Auto-wired VncAuth password in memory (click Connect)',
                  )
                : t('可选 SecurityType 2 密码', 'Optional SecurityType 2 password')
            }
            value={vncPassword}
            onChange={(e) => setVncPassword(e.target.value)}
            disabled={isActiveSocket}
          />
        </div>
        </div>
      ) : null}

      {(streamlinedWorkbenchMode
        ? showStreamlinedTools
        : rfbReady && (!popoutMode || showPopoutTools)) ? (
        <div
          className="vnc-clipboard"
          role="region"
          aria-label={t('远程剪贴板同步 (Clipboard Sync)', 'Clipboard Sync')}
          data-testid="vnc-clipboard-strip"
        >
          <div className="vnc-clipboard__row">
            <div className="vnc-clipboard__guest">
              <span className="badge badge--cyan">
                <Clipboard size={11} aria-hidden="true" />{' '}
                {t('远程剪贴板同步', 'Clipboard Sync')}
                {extClipboardReady ? ' · UTF-8' : ''}
              </span>
              <button
                type="button"
                className="pill-btn"
                aria-pressed={autoClipboardSync}
                onClick={() => setAutoClipboardSync((prev) => !prev)}
                title={t(
                  '自动双向同步本机 macOS 与虚拟机剪贴板（支持中文 UTF-8 与 ⌘C/⌘V）',
                  'Auto-sync host and guest clipboards bidirectionally (UTF-8 & Cmd+C/V)',
                )}
              >
                <RefreshCw size={11} aria-hidden="true" />
                {autoClipboardSync
                  ? t('双向自动同步', 'Auto Sync')
                  : t('手动同步', 'Manual Sync')}
              </button>
              <code
                className="vnc-clipboard__preview mono"
                data-testid="vnc-guest-clipboard-preview"
                title={guestClipboardMeta.title || undefined}
              >
                {guestClipboardMeta.preview ||
                  t(
                    '等待 Guest 剪贴板 (ServerCutText)...',
                    'Waiting for guest clipboard (ServerCutText)...',
                  )}
              </code>
              <button
                type="button"
                className="btn btn--sm"
                disabled={guestClipboardMeta.length === 0}
                onClick={() => void handleCopyGuestClipboard()}
              >
                {copiedGuestClipboard ? (
                  <Check size={12} aria-hidden="true" />
                ) : (
                  <Copy size={12} aria-hidden="true" />
                )}
                {t('复制 Guest 剪贴板', 'Copy Guest Clipboard')}
              </button>
              {canUseTranslation ? (
                <button
                  type="button"
                  className="pill-btn"
                  aria-pressed={autoTranslateGuestCopy}
                  data-testid="vnc-auto-translate-copy-toggle"
                  onClick={() => setAutoTranslateGuestCopy((prev) => !prev)}
                  title={t(
                    '在虚拟机中复制英文内容 (ServerCutText) 时自动在后台译为中文并同步到译文抽屉',
                    'Automatically translate guest copied text (ServerCutText) to Chinese in background',
                  )}
                >
                  <Languages size={11} aria-hidden="true" />{' '}
                  {t('复制自动译中', 'Auto en→zh')}
                </button>
              ) : null}
            </div>

            <div className="vnc-clipboard__actions">
              {canUseTranslation ? (
                <button
                  type="button"
                  className="pill-btn"
                  aria-pressed={vncInputTranslateEnabled}
                  data-testid="vnc-zh-en-toggle"
                  onClick={handleToggleVncInputTranslate}
                  title={t(
                    '开启后输入中文按 Enter 生成英文预览，再按 Enter 自动粘贴到虚拟机',
                    'Translate Chinese input to English preview on first Enter, then paste into guest on second Enter',
                  )}
                >
                  <Languages size={11} aria-hidden="true" />{' '}
                  {t('中→英', 'zh→en')}
                </button>
              ) : null}
              <label htmlFor={clipboardInputId} className="sr-only">
                {t('发送到 Guest 剪贴板文本', 'Text to send to guest clipboard')}
              </label>
              <textarea
                id={clipboardInputId}
                rows={1}
                autoComplete="off"
                data-testid="vnc-clipboard-input"
                className="input input--mono vnc-clipboard__input"
                placeholder={t(
                  '输入发送到 Guest 的文本 (ClientCutText)...',
                  'Type text to send to guest (ClientCutText)...',
                )}
                value={outgoingClipboard}
                onChange={(e) => {
                  setOutgoingClipboard(e.target.value);
                  setStagedVncEnglishPreview(null);
                }}
                onCompositionStart={() => {
                  vncInputComposingRef.current = true;
                }}
                onCompositionEnd={() => {
                  vncInputComposingRef.current = false;
                  lastCompositionEndAtRef.current = Date.now();
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    if (e.shiftKey) {
                      return;
                    }
                    e.preventDefault();
                    if (
                      vncInputComposingRef.current ||
                      e.nativeEvent.isComposing ||
                      e.keyCode === 229 ||
                      Date.now() - lastCompositionEndAtRef.current <= IME_SUBMIT_RACE_GUARD_MS
                    ) {
                      return;
                    }
                    void handleSendClipboardToGuest();
                  }
                }}
                style={{ resize: 'none', minBlockSize: '1.9rem', lineHeight: 1.35 }}
              />
              {stagedVncEnglishPreview !== null &&
              outgoingClipboard.trim() === stagedVncEnglishPreview ? (
                <span
                  className="badge badge--cyan"
                  data-testid="vnc-english-preview-hint"
                >
                  {t('英文预览就绪，再按 Enter 发送', 'English preview ready, press Enter again to send')}
                </span>
              ) : null}
              <button
                type="button"
                className="btn btn--sm btn--primary"
                disabled={outgoingClipboard.length === 0 || vncTranslatingInput}
                onClick={() => void handleSendClipboardToGuest()}
              >
                <Send size={12} aria-hidden="true" />
                {t('发送到 Guest', 'Send to Guest')}
              </button>
              <span
                className="badge badge--ok"
                title={t(
                  '点击画布后可直接使用本机 macOS 中文输入法（拼音 / 搜狗 / 微信 / 鼠须管）直接输入中文',
                  'Click canvas and type Chinese directly using your native macOS IME',
                )}
              >
                <Languages size={11} aria-hidden="true" />{' '}
                {t('macOS 输入法直通', 'macOS IME Direct')}
              </span>
              <button
                type="button"
                className="btn btn--sm"
                onClick={handleToggleGuestIme}
                title={t(
                  '备用：切换虚拟机内 Fcitx5 中文拼音输入法 (Ctrl+Space)',
                  'Backup: Toggle guest Fcitx5 Chinese Pinyin IME (Ctrl+Space)',
                )}
              >
                <Languages size={12} aria-hidden="true" />
                {t('切换 Guest IME', 'Guest IME')}
              </button>
              <button
                type="button"
                className="btn btn--sm"
                onClick={handleSendCtrlAltDel}
              >
                <Keyboard size={12} aria-hidden="true" />
                {t('发送 Ctrl+Alt+Del', 'Send Ctrl+Alt+Del')}
              </button>
              {!streamlinedWorkbenchMode ? (
                <div
                  className="segmented-control"
                  role="group"
                  aria-label={t('光标样式 (Cursor style)', 'Cursor style')}
                >
                  <button
                    type="button"
                    className="pill-btn"
                    data-testid="vnc-cursor-dot"
                    aria-pressed={cursorStyle === 'dot'}
                    onClick={() => setCursorStyle('dot')}
                  >
                    {t('圆点', 'Dot')}
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    data-testid="vnc-cursor-pointer"
                    aria-pressed={cursorStyle === 'pointer'}
                    onClick={() => setCursorStyle('pointer')}
                  >
                    {t('箭头', 'Pointer')}
                  </button>
                  <button
                    type="button"
                    className="pill-btn"
                    data-testid="vnc-cursor-crosshair"
                    aria-pressed={cursorStyle === 'crosshair'}
                    onClick={() => setCursorStyle('crosshair')}
                  >
                    {t('十字', 'Crosshair')}
                  </button>
                </div>
              ) : null}
            </div>
          </div>

          <span
            className="vnc-clipboard__feedback field__hint"
            role="status"
            aria-live="polite"
            data-testid="vnc-clipboard-feedback"
          >
            {clipboardFeedback}
          </span>
        </div>
      ) : null}

      {isRemoteWssWithOverrideToken ? (
        <div role="status" className="alert alert--info" data-testid="vnc-remote-token-notice">
          {isEn ? (
            <span>
              Override tokens are never appended to remote <code>wss://</code> URL query strings.
              Tokens are attached only for local loopback bridges (<code>127.0.0.1</code>,{' '}
              <code>localhost</code>); authenticate remote endpoints via TLS client cert or
              encrypted tunnel instead.
            </span>
          ) : (
            <span>
              覆盖令牌绝不会附加到远程 <code>wss://</code> URL 查询字符串中；令牌仅用于本地回环桥接（
              <code>127.0.0.1</code>、<code>localhost</code>），远程端点请改用 TLS 客户端证书或加密隧道认证。
            </span>
          )}
        </div>
      ) : null}

      <div
        ref={stageRef}
        onDragEnter={handleStageDragEnter}
        onDragOver={handleStageDragOver}
        onDragLeave={handleStageDragLeave}
        onDrop={handleStageDrop}
        className={[
          'vnc-viewer__stage',
          scaleMode === '1:1' ? 'vnc-viewer__stage--native' : 'vnc-viewer__stage--fit',
          isDraggingFiles ? 'vnc-viewer__stage--dragging-files' : '',
        ]
          .filter(Boolean)
          .join(' ')}
      >
        <textarea
          ref={imeInputRef}
          tabIndex={-1}
          data-vnc-surface="true"
          data-testid="vnc-ime-proxy"
          aria-label={`IME keyboard proxy for ${hostname}`}
          autoCapitalize="off"
          autoCorrect="off"
          autoComplete="off"
          spellCheck={false}
          className="vnc-viewer__ime-proxy"
          style={{ left: `${imeAnchor.left}px`, top: `${imeAnchor.top}px` }}
          onCompositionStart={handleImeCompositionStart}
          onCompositionEnd={handleImeCompositionEnd}
          onInput={handleImeInput}
          onPaste={handleImePaste}
          onKeyDown={handleSurfaceKeyDown}
          onKeyUp={handleSurfaceKeyUp}
          onBlur={handleSurfaceBlur}
        />

        <canvas
          ref={canvasRef}
          tabIndex={rfbReady ? 0 : -1}
          data-vnc-surface="true"
          aria-label={`Isolated desktop canvas for ${hostname}`}
          style={nativeCanvasStyle}
          onMouseMove={handleCanvasMouseMove}
          onMouseDown={handleCanvasMouseDown}
          onMouseUp={handleCanvasMouseUp}
          onBlur={handleSurfaceBlur}
          onContextMenu={handleCanvasContextMenu}
          onKeyDown={handleSurfaceKeyDown}
          onKeyUp={handleSurfaceKeyUp}
          className={[
            'vnc-viewer__canvas',
            scaleMode === '1:1' ? 'vnc-viewer__canvas--native' : 'vnc-viewer__canvas--fit',
            rfbReady ? 'vnc-viewer__canvas--interactive' : '',
            rfbReady ? `vnc-viewer__canvas--cursor-${cursorStyle}` : '',
          ]
            .filter(Boolean)
            .join(' ')}
        />

        {isDraggingFiles ? (
          <div
            className="vnc-viewer__drop-overlay"
            data-testid="vnc-file-drop-overlay"
            aria-live="polite"
          >
            <div className="vnc-viewer__drop-card">
              <Upload size={22} aria-hidden="true" />
              <strong>
                {t('释放鼠标以拖入虚拟机桌面', 'Drop files into VM Desktop')}
              </strong>
              <span>
                {t(
                  '自动传入当前鼠标指向的 Claude Desktop 对话框（同步保存至虚拟机 ~/Downloads）',
                  'Delivers directly to Claude Desktop at cursor position (also saved in ~/Downloads)',
                )}
              </span>
            </div>
          </div>
        ) : null}

        {fileDropNotice ? (
          <div
            role="status"
            aria-live="polite"
            data-testid="vnc-file-drop-toast"
            className={`vnc-viewer__drop-toast vnc-viewer__drop-toast--${fileDropNotice.tone}`}
          >
            {fileDropNotice.tone === 'ok' ? <Check size={13} aria-hidden="true" /> : null}
            <span>{fileDropNotice.text}</span>
          </div>
        ) : null}

        {status !== 'Connected' ? (
          <div className="vnc-viewer__overlay" role="status">
            <span className={statusBadgeClass}>
              {isEn ? (
                status
              ) : (
                <>
                  {localizedStatus}
                  <span className="sr-only"> ({status})</span>
                </>
              )}
            </span>
            {!streamlinedWorkbenchMode || isRunning ? (
              <p className="vnc-viewer__overlay-title mono">
                {hostname} · {displayTargetUrl}
              </p>
            ) : null}
            {!streamlinedWorkbenchMode || isRunning ? (
              <p className="vnc-viewer__overlay-desc">
                {isEn ? statusDetail.en : statusDetail.zh}
              </p>
            ) : (
              <p className="vnc-viewer__overlay-title">
                {t('实例未运行', 'Instance Stopped')}
              </p>
            )}
            {status === 'Disconnected' || reconnectingState !== null ? (
              <div className="toolbar-group" style={{ justifyContent: 'center' }}>
                {!isRunning && onLaunchRuntime ? (
                  <button
                    type="button"
                    className="btn btn--sm btn--success"
                    data-testid="vnc-overlay-launch-runtime-btn"
                    onClick={onLaunchRuntime}
                  >
                    {t('启动实例', 'Start Instance')}
                  </button>
                ) : null}
                {(!streamlinedWorkbenchMode || isRunning) ? (
                <button
                  type="button"
                  className={
                    !isRunning && onLaunchRuntime ? 'btn btn--sm' : 'btn btn--sm btn--primary'
                  }
                  data-testid="vnc-overlay-reconnect-btn"
                  onClick={handleReconnectNow}
                >
                  <RefreshCw size={12} aria-hidden="true" />
                  {isEn ? (
                    'Reconnect Now'
                  ) : (
                    <>
                      立即重连<span className="sr-only"> (Reconnect Now)</span>
                    </>
                  )}
                </button>
                ) : null}
                {reconnectingState !== null ? (
                  <button
                    type="button"
                    className="btn btn--sm"
                    data-testid="vnc-overlay-cancel-retry-btn"
                    onClick={handleCancelAutoReconnect}
                  >
                    {isEn ? (
                      'Cancel Retry'
                    ) : (
                      <>
                        取消自动重连<span className="sr-only"> (Cancel Retry)</span>
                      </>
                    )}
                  </button>
                ) : null}
              </div>
            ) : null}
            {!streamlinedWorkbenchMode ? (
              <div className="badge-row" style={{ justifyContent: 'center' }}>
                <span className="badge">
                  {t(
                    `缩放：${scaleMode === 'fit' ? '自适应视口' : '1:1 原始像素'}`,
                    `Scale: ${scaleMode === 'fit' ? 'Fit Viewport' : '1:1 Pixel'}`,
                  )}
                </span>
                <span className="badge">{t('密钥零回显保护', 'Zero Secret Echo')}</span>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>

      {canUseTranslation && showTranslationDrawer && profileId && liveApiForRender ? (
        <div
          className={
            streamlinedWorkbenchMode
              ? 'vnc-viewer__translation-drawer vnc-viewer__translation-drawer--floating'
              : 'vnc-viewer__translation-drawer'
          }
          data-testid="vnc-translation-drawer-panel"
          style={streamlinedWorkbenchMode ? undefined : { marginTop: '0.5rem' }}
        >
          <TranslationDrawer
            profileId={profileId}
            profileName={profileName}
            surface="vnc"
            api={liveApiForRender as ClaudeDeckBridgeApi}
            compact={true}
            allowSettingsModal={!popoutMode}
            onSendTranslatedInput={
              rfbReady
                ? (englishText: string, submit?: boolean) => {
                    const normalized = normalizeClipboardLineEndings(englishText);
                    recordTransientImeText(normalized);
                    if (englishText.trim() !== normalized) {
                      recordTransientImeText(englishText.trim());
                    }
                    pasteTextIntoGuest(englishText, true);
                    if (submit) {
                      inputQueueRef.current.push(
                        { kind: 'key', down: true, keysym: 0xff0d },
                        { kind: 'key', down: false, keysym: 0xff0d },
                      );
                      drainInputQueue();
                    }
                    announceClipboardFeedback(
                      t(
                        `已从译文抽屉发送英文到 Guest (${englishText.length} 字符)`,
                        `Sent translated English to guest (${englishText.length} chars)`,
                      ),
                      false,
                    );
                  }
                : undefined
            }
            onCaptureVncSelection={
              rfbReady
                ? () => {
                    lastTranslatedGuestCutRef.current = null;
                    sendCtrlComboToGuest('c');
                    announceClipboardFeedback(
                      t(
                        '已向桌面发送复制指令 (Ctrl+C)，正在自动译为中文...',
                        'Sent Copy (Ctrl+C) to desktop; translating to Chinese...',
                      ),
                      false,
                    );
                  }
                : undefined
            }
          />
        </div>
      ) : null}
    </div>
  );
}
