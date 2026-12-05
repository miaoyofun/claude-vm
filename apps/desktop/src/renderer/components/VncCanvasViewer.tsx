import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ClipboardEvent,
  type CompositionEvent,
  type FocusEvent,
  type FormEvent,
  type KeyboardEvent,
  type MouseEvent,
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
  Unplug,
} from 'lucide-react';
import type { RuntimeMode } from '@claudedeck/shared';
import { useUiLanguage } from '../i18n/LocaleContext.js';
import {
  RfbClient,
  encodeKeyEvent,
  encodePointerEvent,
  mapDomKeyToX11Keysym,
  normalizeClipboardLineEndings,
} from '../rfb/rfb-client.js';

export type VncConnectionStatus = 'Disconnected' | 'Connecting' | 'Connected' | 'Preview Ready';
export type VncScaleMode = 'fit' | '1:1';

export interface VncCanvasViewerProps {
  endpoint: string | null;
  wsEndpoint?: string | null;
  wsToken?: string | null;
  autoVncPassword?: string | null;
  hostname: string;
  profileName?: string;
  runtimeMode: RuntimeMode;
  screenWidth: number;
  screenHeight: number;
  isRunning: boolean;
  /** Automatically connect on mount when wsEndpoint is ready (used by dedicated pop-out window). */
  autoConnect?: boolean;
  /** Full-bleed pop-out window chrome with compact top bar and 100% height canvas. */
  popoutMode?: boolean;
  /** Opens a dedicated large native Electron window for this profile's VNC desktop. */
  onOpenPopout?: () => void;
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
    return canvas.getContext('2d');
  } catch {
    return null;
  }
}

const TELEMETRY_THROTTLE_MS = 200;
const X11_KEYSYM_CONTROL_L = 0xffe3;
const X11_KEYSYM_SHIFT_L = 0xffe1;
const X11_KEYSYM_SPACE = 0x0020;

const MAC_CMD_TO_CTRL_KEYS = new Set([
  'a',
  'c',
  'f',
  'k',
  'l',
  'r',
  't',
  'v',
  'w',
  'x',
  'y',
  'z',
]);

async function readHostClipboardText(): Promise<string | null> {
  if (typeof window !== 'undefined' && typeof window.claudedeck?.readClipboardText === 'function') {
    try {
      return await window.claudedeck.readClipboardText();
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

async function writeHostClipboardText(text: string): Promise<boolean> {
  if (typeof window !== 'undefined' && typeof window.claudedeck?.writeClipboardText === 'function') {
    try {
      await window.claudedeck.writeClipboardText(text);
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

function hasHostClipboardReadSupport(): boolean {
  if (typeof window !== 'undefined' && typeof window.claudedeck?.readClipboardText === 'function') {
    return true;
  }
  return typeof navigator !== 'undefined' && typeof navigator.clipboard?.readText === 'function';
}

function createImageDataSafe(
  ctx: CanvasRenderingContext2D,
  rgba: Uint8ClampedArray<ArrayBuffer>,
  width: number,
  height: number,
): ImageData | null {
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

export function VncCanvasViewer({
  endpoint,
  wsEndpoint = null,
  wsToken = null,
  autoVncPassword = null,
  hostname,
  profileName,
  runtimeMode,
  screenWidth,
  screenHeight,
  isRunning,
  autoConnect = false,
  popoutMode = false,
  onOpenPopout,
}: VncCanvasViewerProps) {
  const { isEn, t } = useUiLanguage();
  const effectiveEndpoint = wsEndpoint ?? endpoint ?? 'ws://127.0.0.1:6080/websockify';
  const hasRuntimeEndpoint = Boolean(wsEndpoint || endpoint);

  const [targetUrl, setTargetUrl] = useState(() => sanitizeVncDisplayUrl(effectiveEndpoint));
  // Auto-wired wsToken stays strictly in memory (autoWsTokenRef); DOM <input> only binds optional manual override
  const [overrideToken, setOverrideToken] = useState('');
  // Optional RFC 6143 SecurityType 2 (VncAuth) password stays strictly in ephemeral React memory
  const [vncPassword, setVncPassword] = useState('');
  const [scaleMode, setScaleMode] = useState<VncScaleMode>('fit');
  const [status, setStatus] = useState<VncConnectionStatus>(() =>
    isRunning && hasRuntimeEndpoint ? 'Preview Ready' : 'Disconnected',
  );
  const [statusDetail, setStatusDetail] = useState<string>(() =>
    isRunning && hasRuntimeEndpoint
      ? effectiveEndpoint.startsWith('vnc://')
        ? 'Hypervisor / Guest Xvnc bundle ready. Switch endpoint to ws://127.0.0.1:<port> for live RFB streaming.'
        : 'RFB 3.8 WebSocket bridge ready. Click Connect to stream live isolated Linux desktop.'
      : 'Runtime standby. Start this isolated profile or enter a local ws://127.0.0.1:<port> or remote wss:// RFB endpoint to connect.',
  );
  const [frameCount, setFrameCount] = useState(0);
  const [rectCount, setRectCount] = useState(0);
  const [rfbReady, setRfbReady] = useState(false);
  const [fbSize, setFbSize] = useState<{ width: number; height: number } | null>(null);
  const [desktopName, setDesktopName] = useState<string | null>(null);
  const [guestClipboard, setGuestClipboard] = useState('');
  const [outgoingClipboard, setOutgoingClipboard] = useState('');
  const [clipboardFeedback, setClipboardFeedback] = useState('');
  const [copiedGuestClipboard, setCopiedGuestClipboard] = useState(false);
  const [autoClipboardSync, setAutoClipboardSync] = useState(true);
  const [extClipboardReady, setExtClipboardReady] = useState(false);
  const [imeAnchor, setImeAnchor] = useState<{ left: number; top: number }>({ left: 24, top: 24 });
  const [isFullscreen, setIsFullscreen] = useState(false);

  const viewerRootRef = useRef<HTMLDivElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const imeInputRef = useRef<HTMLTextAreaElement | null>(null);
  const autoConnectTriggeredRef = useRef<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const rfbRef = useRef<RfbClient | null>(null);
  const autoWsTokenRef = useRef<string | null>(wsToken);
  autoWsTokenRef.current = wsToken;
  const autoVncPasswordRef = useRef<string | null>(autoVncPassword);
  autoVncPasswordRef.current = autoVncPassword;
  const autoClipboardSyncRef = useRef(autoClipboardSync);
  autoClipboardSyncRef.current = autoClipboardSync;
  const lastHostClipboardRef = useRef<string | null>(null);
  const isComposingRef = useRef(false);
  const recentCompositionCommitRef = useRef<{ text: string; at: number } | null>(null);
  const pasteQueueRef = useRef<Array<{ text: string; restorePrevious: boolean }>>([]);
  const pasteDrainingRef = useRef(false);
  const savedBeforeImeClipboardRef = useRef<string | null | undefined>(undefined);
  const pasteDispatchTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());
  const restoreClipboardTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const activeButtonsMaskRef = useRef(0);
  const lastPointerPosRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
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
    setFrameCount(0);
    setRectCount(0);
  }, [clearTelemetryTimers]);

  const flushTelemetryThrottled = useCallback((activeWs: WebSocket) => {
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
        setRectCount(rectCountRef.current);
      } else if (rectFlushTimerRef.current === null) {
        rectFlushTimerRef.current = globalThis.setTimeout(() => {
          rectFlushTimerRef.current = null;
          if (wsRef.current !== activeWs) return;
          lastRectFlushRef.current = Date.now();
          flushedRectCountRef.current = rectCountRef.current;
          setRectCount(rectCountRef.current);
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
        setFrameCount(frameCountRef.current);
      } else if (frameFlushTimerRef.current === null) {
        frameFlushTimerRef.current = globalThis.setTimeout(() => {
          frameFlushTimerRef.current = null;
          if (wsRef.current !== activeWs || rfbReadyRef.current) return;
          lastFrameFlushRef.current = Date.now();
          flushedFrameCountRef.current = frameCountRef.current;
          setFrameCount(frameCountRef.current);
        }, TELEMETRY_THROTTLE_MS - elapsedFrame);
      }
    }
  }, []);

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

  const clearClipboardTimers = useCallback(() => {
    for (const timer of pasteDispatchTimersRef.current) {
      globalThis.clearTimeout(timer);
    }
    pasteDispatchTimersRef.current.clear();
    if (restoreClipboardTimerRef.current !== null) {
      globalThis.clearTimeout(restoreClipboardTimerRef.current);
      restoreClipboardTimerRef.current = null;
    }
    pasteQueueRef.current = [];
    pasteDrainingRef.current = false;
    savedBeforeImeClipboardRef.current = undefined;
  }, []);

  const closeActiveSocket = useCallback(() => {
    releaseAllHeldKeys(true);
    clearTelemetryTimers();
    clearClipboardFeedbackTimer();
    clearClipboardTimers();
    rfbReadyRef.current = false;
    isComposingRef.current = false;
    lastHostClipboardRef.current = null;
    pendingBlobCountRef.current = 0;
    blobQueueRef.current = Promise.resolve();

    const rfb = rfbRef.current;
    rfbRef.current = null;
    if (rfb) {
      rfb.close();
    }
    activeButtonsMaskRef.current = 0;
    lastPointerPosRef.current = { x: 0, y: 0 };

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
  }, [clearClipboardFeedbackTimer, clearClipboardTimers, clearTelemetryTimers, releaseAllHeldKeys]);

  // Sync default endpoint, clear optional credentials & clean up previous socket on prop changes
  useEffect(() => {
    closeActiveSocket();
    resetTelemetryCounters();
    setOverrideToken('');
    setVncPassword('');
    setGuestClipboard('');
    setOutgoingClipboard('');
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
          ? 'Hypervisor VM / Container Xvnc bundle-preview mode active. Point to local websockify ws://127.0.0.1:<port> for live browser RFB stream.'
          : 'RFB 3.8 WebSocket endpoint ready. Click Connect to stream isolated Linux desktop.',
      );
    } else {
      setStatus('Disconnected');
      setStatusDetail(
        'Isolated desktop stream disconnected. Launch the profile runtime or connect to a WebSocket RFB bridge.',
      );
    }
  }, [
    effectiveEndpoint,
    hasRuntimeEndpoint,
    wsToken,
    hostname,
    isRunning,
    closeActiveSocket,
    resetTelemetryCounters,
  ]);

  // Guaranteed WebSocket + RFB + timer cleanup on unmount
  useEffect(() => {
    return () => {
      closeActiveSocket();
    };
  }, [closeActiveSocket]);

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
    const ctx = getCanvasContextSafe(canvas);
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
  }, [screenWidth, screenHeight, status, rfbReady]);

  const handleConnect = () => {
    closeActiveSocket();
    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setStatus('Disconnected');
      setStatusDetail('Target RFB / WebSocket endpoint is required.');
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      setStatus('Disconnected');
      setStatusDetail(
        'Invalid RFB / WebSocket endpoint URL. Use ws://127.0.0.1:<port>/..., wss://<host>/..., or vnc://...',
      );
      return;
    }

    if (parsed.protocol === 'vnc:') {
      setStatus('Preview Ready');
      setStatusDetail(
        'Raw vnc:// endpoint detected in bundle-preview mode. Native browser RFB requires a local ws://127.0.0.1:<port> or remote wss:// websockify bridge.',
      );
      return;
    }

    if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
      setStatus('Disconnected');
      setStatusDetail(
        `Unsupported scheme "${parsed.protocol}": use ws://127.0.0.1:... , wss://... , or vnc://...`,
      );
      return;
    }

    const loopback = isLoopbackHost(parsed.hostname);
    if (parsed.protocol === 'ws:' && !loopback) {
      setStatus('Disconnected');
      setStatusDetail(
        'Security policy blocked cleartext ws:// to a non-loopback or unsupported IPv6 host. Remote VNC streams require encrypted wss:// (cleartext ws:// is allowed only for 127.0.0.1 or localhost per CSP).',
      );
      return;
    }

    if (typeof WebSocket === 'undefined') {
      setStatus('Preview Ready');
      setStatusDetail('WebSocket client unavailable in this environment.');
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

    resetTelemetryCounters();
    setStatus('Connecting');
    setStatusDetail(
      remoteOverrideIgnored
        ? 'Opening remote wss:// RFB session (override token omitted from remote query string; authenticate via TLS/tunnel)...'
        : 'Opening isolated RFB WebSocket session...',
    );
    setRfbReady(false);
    setFbSize(null);
    setDesktopName(null);
    setGuestClipboard('');
    setOutgoingClipboard('');
    setClipboardFeedback('');
    setCopiedGuestClipboard(false);
    setExtClipboardReady(false);

    try {
      const ws = new WebSocket(connectUrl.toString(), ['binary']);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;
      let hadError = false;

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
          const canvas = canvasRef.current;
          if (canvas) {
            canvas.width = width;
            canvas.height = height;
          }
          rfbReadyRef.current = true;
          setFbSize({ width, height });
          setDesktopName(name || null);
          setRfbReady(true);
          setStatus('Connected');
          setStatusDetail(
            `RFB 3.8 handshake complete (${width}x${height}${name ? ` · ${name}` : ''}). Interactive pointer & keyboard forwarding active.`,
          );
        },
        onDesktopResize: (width, height) => {
          if (wsRef.current !== ws) return;
          const canvas = canvasRef.current;
          if (canvas) {
            canvas.width = width;
            canvas.height = height;
          }
          setFbSize({ width, height });
          setStatusDetail(
            `RFB 3.8 desktop dynamically resized to ${width}x${height}. Interactive session active.`,
          );
        },
        onServerCutText: (text) => {
          if (wsRef.current !== ws) return;
          setGuestClipboard(text);
          if (autoClipboardSyncRef.current && text.length > 0) {
            const normalized = normalizeClipboardLineEndings(text);
            if (normalized !== lastHostClipboardRef.current) {
              lastHostClipboardRef.current = normalized;
              void writeHostClipboardText(text);
            }
          }
        },
        onExtendedClipboardReady: (supported) => {
          if (wsRef.current !== ws) return;
          setExtClipboardReady(supported);
          if (supported && autoClipboardSyncRef.current) {
            void readHostClipboardText().then((hostText) => {
              if (
                wsRef.current !== ws ||
                rfbRef.current !== rfb ||
                !rfbReadyRef.current ||
                !hostText
              ) {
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
          const ctx = getCanvasContextSafe(canvasRef.current);
          if (ctx && width > 0 && height > 0) {
            const imgData = createImageDataSafe(ctx, rgba, width, height);
            if (imgData) {
              ctx.putImageData(imgData, x, y);
            }
          }
          rectCountRef.current += 1;
        },
        onCopyRect: ({ srcX, srcY, dstX, dstY, width, height }) => {
          if (wsRef.current !== ws) return;
          const canvas = canvasRef.current;
          const ctx = getCanvasContextSafe(canvas);
          if (canvas && ctx && width > 0 && height > 0) {
            ctx.drawImage(canvas, srcX, srcY, width, height, dstX, dstY, width, height);
          }
          rectCountRef.current += 1;
        },
        onError: (err) => {
          if (wsRef.current !== ws) return;
          hadError = true;
          rfbReadyRef.current = false;
          setRfbReady(false);
          setStatus('Disconnected');
          setStatusDetail(`RFB 3.8 protocol error: ${err.message}`);
          closeActiveSocket();
        },
      });
      rfbRef.current = rfb;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        setStatus('Connected');
        setStatusDetail(
          remoteOverrideIgnored
            ? 'Remote wss:// RFB stream established (override token not appended to remote URL; authenticate via TLS/tunnel).'
            : 'RFB WebSocket stream established (raw binary RFB 3.8 stream · credentials kept out of DOM & logs).',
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
                  flushTelemetryThrottled(ws);
                }
              })
              .catch(() => {
                // Handled by previous queue step or socket lifecycle
              });
          } else {
            rfb.feed(chunk);
            if (wsRef.current === ws && rfbRef.current === rfb) {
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
                flushTelemetryThrottled(ws);
              }
            })
            .catch((err) => {
              if (wsRef.current !== ws || rfbRef.current !== rfb) return;
              hadError = true;
              rfbReadyRef.current = false;
              setRfbReady(false);
              setStatus('Disconnected');
              setStatusDetail(
                `RFB binary frame decode failed: ${err instanceof Error ? err.message : String(err)}`,
              );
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
        hadError = true;
        rfbReadyRef.current = false;
        setRfbReady(false);
        setStatus('Disconnected');
        setStatusDetail('RFB WebSocket connection failed or was refused by target endpoint.');
      };

      ws.onclose = (ev) => {
        if (wsRef.current !== ws) return;
        releaseAllHeldKeys(true);
        clearTelemetryTimers();
        pendingBlobCountRef.current = 0;
        blobQueueRef.current = Promise.resolve();
        wsRef.current = null;
        if (rfbRef.current === rfb) {
          rfb.close();
          rfbRef.current = null;
        }
        activeButtonsMaskRef.current = 0;
        lastPointerPosRef.current = { x: 0, y: 0 };
        rfbReadyRef.current = false;
        setRfbReady(false);
        setExtClipboardReady(false);
        setStatus((prev) => (prev === 'Connected' || prev === 'Connecting' ? 'Disconnected' : prev));
        if (!hadError) {
          const codeSuffix =
            ev && typeof ev.code === 'number' && ev.code !== 1000 ? ` (code ${ev.code})` : '';
          setStatusDetail(`RFB WebSocket session closed${codeSuffix}.`);
        }
      };
    } catch {
      closeActiveSocket();
      setRfbReady(false);
      setStatus('Disconnected');
      setStatusDetail('Failed to initialize RFB WebSocket connection.');
    }
  };

  const handleDisconnect = () => {
    closeActiveSocket();
    resetTelemetryCounters();
    setStatus('Disconnected');
    setStatusDetail('RFB session manually disconnected.');
    setRfbReady(false);
    setFbSize(null);
    setDesktopName(null);
    setGuestClipboard('');
    setOutgoingClipboard('');
    setClipboardFeedback('');
    setCopiedGuestClipboard(false);
    setExtClipboardReady(false);
  };

  const handleCopyGuestClipboard = async () => {
    if (!guestClipboard) return;
    const ok = await writeHostClipboardText(guestClipboard);
    if (ok) {
      lastHostClipboardRef.current = normalizeClipboardLineEndings(guestClipboard);
      announceClipboardFeedback(
        t(
          `已复制 Guest 剪贴板 (${guestClipboard.length} 字符)`,
          `Copied guest clipboard (${guestClipboard.length} chars)`,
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

  const handleSendClipboardToGuest = () => {
    if (!rfbReady || !rfbRef.current || outgoingClipboard.length === 0) return;
    const payload = outgoingClipboard;
    lastHostClipboardRef.current = normalizeClipboardLineEndings(payload);
    rfbRef.current.sendCutText(payload);
    setOutgoingClipboard('');
    announceClipboardFeedback(
      t(
        `已发送 ${payload.length} 字符到 Guest 剪贴板`,
        `Sent ${payload.length} chars to guest clipboard`,
      ),
      false,
    );
  };

  const sendCtrlComboToGuest = useCallback((lowerKey: string, withShift = false) => {
    const rfb = rfbRef.current;
    if (!rfbReadyRef.current || !rfb) return;
    const keysym = mapDomKeyToX11Keysym(withShift ? lowerKey.toUpperCase() : lowerKey);
    if (keysym === null) return;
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

  const sendUnicodeKeysymsToGuest = useCallback((text: string) => {
    const rfb = rfbRef.current;
    if (!rfbReadyRef.current || !rfb) return;
    for (const ch of text) {
      if (ch === '\n' || ch === '\r') {
        rfb.sendKeyEvent(true, 0xff0d);
        rfb.sendKeyEvent(false, 0xff0d);
        continue;
      }
      const ks = mapDomKeyToX11Keysym(ch);
      if (ks !== null) {
        rfb.sendKeyEvent(true, ks);
        rfb.sendKeyEvent(false, ks);
      }
    }
  }, []);

  const drainPasteQueue = useCallback(() => {
    if (pasteDrainingRef.current) return;
    const rfb = rfbRef.current;
    if (!rfbReadyRef.current || !rfb) {
      pasteQueueRef.current = [];
      savedBeforeImeClipboardRef.current = undefined;
      return;
    }
    const nextItem = pasteQueueRef.current.shift();
    if (!nextItem) {
      const saved = savedBeforeImeClipboardRef.current;
      savedBeforeImeClipboardRef.current = undefined;
      if (saved !== undefined && saved !== null) {
        restoreClipboardTimerRef.current = globalThis.setTimeout(() => {
          restoreClipboardTimerRef.current = null;
          if (!rfbReadyRef.current || rfbRef.current !== rfb) return;
          rfb.sendCutText(saved);
        }, 160);
      }
      return;
    }

    pasteDrainingRef.current = true;
    if (!nextItem.restorePrevious) {
      lastHostClipboardRef.current = nextItem.text;
      savedBeforeImeClipboardRef.current = undefined;
    } else if (savedBeforeImeClipboardRef.current === undefined) {
      savedBeforeImeClipboardRef.current = lastHostClipboardRef.current;
    }

    rfb.sendCutText(nextItem.text);

    const sendPasteTimer = globalThis.setTimeout(() => {
      pasteDispatchTimersRef.current.delete(sendPasteTimer);
      if (!rfbReadyRef.current || rfbRef.current !== rfb) {
        pasteDrainingRef.current = false;
        pasteQueueRef.current = [];
        savedBeforeImeClipboardRef.current = undefined;
        return;
      }
      sendCtrlComboToGuest('v');

      // Wait briefly so guest X11 completes SelectionRequest -> ACTION_REQUEST -> PROVIDE
      // before advancing to the next queued IME commit or restoring prior clipboard.
      const settleTimer = globalThis.setTimeout(() => {
        pasteDispatchTimersRef.current.delete(settleTimer);
        pasteDrainingRef.current = false;
        drainPasteQueue();
      }, 55);
      pasteDispatchTimersRef.current.add(settleTimer);
    }, 40);
    pasteDispatchTimersRef.current.add(sendPasteTimer);
  }, [sendCtrlComboToGuest]);

  const pasteTextIntoGuest = useCallback(
    (rawText: string, restorePreviousClipboard: boolean) => {
      const rfb = rfbRef.current;
      if (!rfbReadyRef.current || !rfb || rawText.length === 0) return;
      const normalized = normalizeClipboardLineEndings(rawText);

      if (restorePreviousClipboard && !rfb.supportsExtendedClipboard()) {
        sendUnicodeKeysymsToGuest(normalized);
        return;
      }

      if (restoreClipboardTimerRef.current !== null) {
        globalThis.clearTimeout(restoreClipboardTimerRef.current);
        restoreClipboardTimerRef.current = null;
      }

      pasteQueueRef.current.push({
        text: normalized,
        restorePrevious: restorePreviousClipboard,
      });
      drainPasteQueue();
    },
    [drainPasteQueue, sendUnicodeKeysymsToGuest],
  );

  const handlePasteFromHostToGuest = useCallback(() => {
    if (!rfbReadyRef.current || !rfbRef.current) return;
    void readHostClipboardText().then((hostText) => {
      if (!rfbReadyRef.current || !rfbRef.current) return;
      if (hostText && hostText.length > 0) {
        pasteTextIntoGuest(hostText, false);
      } else {
        sendCtrlComboToGuest('v');
      }
    });
  }, [pasteTextIntoGuest, sendCtrlComboToGuest]);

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
    if (
      !rfbReadyRef.current ||
      !rfbRef.current ||
      !autoClipboardSyncRef.current ||
      pasteDrainingRef.current ||
      !hasHostClipboardReadSupport()
    ) {
      return;
    }
    const activeRfb = rfbRef.current;
    void readHostClipboardText().then((hostText) => {
      if (
        !rfbReadyRef.current ||
        rfbRef.current !== activeRfb ||
        pasteDrainingRef.current ||
        !hostText
      ) {
        return;
      }
      const normalized = normalizeClipboardLineEndings(hostText);
      if (normalized !== lastHostClipboardRef.current) {
        lastHostClipboardRef.current = normalized;
        activeRfb.sendCutText(normalized);
      }
    });
  }, []);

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
      releaseAllHeldKeys(true);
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
  }, [handlePasteFromHostToGuest, releaseAllHeldKeys, sendCtrlComboToGuest]);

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
      if (!rfbReadyRef.current || e.deltaY === 0) return;
      e.preventDefault();
      const { x, y } = getCanvasCoords(e);
      const wheelBit = e.deltaY < 0 ? 8 : 16;
      const baseMask = domButtonsToRfbMask(e.buttons);
      activeButtonsMaskRef.current = baseMask;
      lastPointerPosRef.current = { x, y };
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

  const sendBinaryFrame = (frame: Uint8Array) => {
    const ws = wsRef.current;
    if (!rfbReady || !ws || ws.readyState !== WebSocket.OPEN) {
      return;
    }
    try {
      ws.send(frame);
    } catch {
      // Ignore send errors during teardown
    }
  };

  const handleCanvasMouseMove = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!rfbReady) return;
    const { x, y } = getCanvasCoords(e);
    const mask = domButtonsToRfbMask(e.buttons);
    activeButtonsMaskRef.current = mask;
    lastPointerPosRef.current = { x, y };
    sendBinaryFrame(encodePointerEvent(mask, x, y));
  };

  const handleCanvasMouseDown = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!rfbReady) return;
    // CRITICAL for macOS native Chinese IME: prevent <canvas tabIndex={0}> default mousedown focus
    // from immediately stealing focus back from the hidden IME <textarea>.
    e.preventDefault();
    const stageEl = stageRef.current;
    if (stageEl) {
      const stageRect = stageEl.getBoundingClientRect();
      const maxLeft = Math.max(8, stageRect.width - 248);
      const maxTop = Math.max(8, stageRect.height - 32);
      const nextLeft = Math.max(8, Math.min(maxLeft, Math.round(e.clientX - stageRect.left)));
      const nextTop = Math.max(8, Math.min(maxTop, Math.round(e.clientY - stageRect.top)));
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
    sendBinaryFrame(encodePointerEvent(nextMask, x, y));
  };

  const handleCanvasMouseUp = (e: MouseEvent<HTMLCanvasElement>) => {
    if (!rfbReady) return;
    const { x, y } = getCanvasCoords(e);
    const bit = domButtonToRfbBit(e.button);
    const nextMask = domButtonsToRfbMask(e.buttons) & ~bit;
    activeButtonsMaskRef.current = nextMask;
    lastPointerPosRef.current = { x, y };
    sendBinaryFrame(encodePointerEvent(nextMask, x, y));
  };

  const handleSurfaceBlur = (e: FocusEvent<HTMLElement>) => {
    if (!rfbReady) return;
    const nextTarget = e.relatedTarget as Node | null;
    if (nextTarget && (nextTarget === imeInputRef.current || nextTarget === canvasRef.current)) {
      return;
    }
    isComposingRef.current = false;
    if (activeButtonsMaskRef.current !== 0) {
      activeButtonsMaskRef.current = 0;
      const { x, y } = lastPointerPosRef.current;
      sendBinaryFrame(encodePointerEvent(0, x, y));
    }
    releaseAllHeldKeys(true);
  };

  const handleCanvasContextMenu = (e: MouseEvent<HTMLCanvasElement>) => {
    if (rfbReady) {
      e.preventDefault();
    }
  };

  const deliverCommittedImeText = useCallback(
    (committedText: string) => {
      if (!rfbReadyRef.current || !rfbRef.current || committedText.length === 0) {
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
    [pasteTextIntoGuest, sendUnicodeKeysymsToGuest],
  );

  const handleImeCompositionStart = () => {
    isComposingRef.current = true;
    releaseAllHeldKeys(true);
  };

  const handleImeCompositionEnd = (e: CompositionEvent<HTMLTextAreaElement>) => {
    isComposingRef.current = false;
    const committed = e.data || e.currentTarget.value;
    e.currentTarget.value = '';
    if (!committed) return;
    recentCompositionCommitRef.current = { text: committed, at: Date.now() };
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
    const pasted = e.clipboardData?.getData('text/plain') ?? '';
    if (pasted.length > 0) {
      pasteTextIntoGuest(pasted, false);
    } else {
      handlePasteFromHostToGuest();
    }
  };

  const handleSurfaceKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    if (!rfbReady) return;
    // Let macOS / OS native IME compose without leaking raw Latin keystrokes to X11
    if (
      isComposingRef.current ||
      e.nativeEvent.isComposing ||
      e.key === 'Process' ||
      e.key === 'Dead' ||
      e.keyCode === 229
    ) {
      return;
    }

    // Translate macOS Command shortcuts (Cmd+V/C/X/A/Z/F/K/L/R/T/W) into Linux Ctrl shortcuts
    if (e.metaKey && !e.ctrlKey && !e.altKey && e.key.length === 1) {
      const lower = e.key.toLowerCase();
      if (MAC_CMD_TO_CTRL_KEYS.has(lower)) {
        e.preventDefault();
        releaseAllHeldKeys(true);
        if (lower === 'v' && !e.shiftKey) {
          handlePasteFromHostToGuest();
        } else {
          sendCtrlComboToGuest(lower, e.shiftKey);
        }
        return;
      }
    }

    // Direct Ctrl+V when auto-sync + host clipboard reader is available: sync host clipboard first
    if (
      e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      !e.shiftKey &&
      e.key.toLowerCase() === 'v' &&
      autoClipboardSyncRef.current &&
      hasHostClipboardReadSupport()
    ) {
      e.preventDefault();
      releaseAllHeldKeys(true);
      handlePasteFromHostToGuest();
      return;
    }

    // Direct non-ASCII single character (e.g. macOS Chinese punctuation ，。？！、；：（）《》
    // typed outside composition) -> deliver losslessly via Extended Clipboard UTF-8 when active
    if (
      !e.ctrlKey &&
      !e.metaKey &&
      !e.altKey &&
      e.key.length > 0 &&
      e.key.length <= 2 &&
      rfbRef.current?.supportsExtendedClipboard()
    ) {
      const cp = e.key.codePointAt(0);
      const expectedLen = cp !== undefined && cp > 0xffff ? 2 : 1;
      if (cp !== undefined && cp > 0xff && e.key.length === expectedLen) {
        e.preventDefault();
        pasteTextIntoGuest(e.key, true);
        return;
      }
    }

    const keysym = mapDomKeyToX11Keysym(e.key);
    if (keysym === null) return;
    e.preventDefault();
    const keyId = e.code || e.key;
    const prevKeysym = pressedKeysRef.current.get(keyId);
    if (prevKeysym !== undefined && prevKeysym !== keysym) {
      sendBinaryFrame(encodeKeyEvent(false, prevKeysym));
    }
    pressedKeysRef.current.set(keyId, keysym);
    sendBinaryFrame(encodeKeyEvent(true, keysym));
  };

  const handleSurfaceKeyUp = (e: KeyboardEvent<HTMLElement>) => {
    if (!rfbReady) return;
    if (isComposingRef.current || e.nativeEvent.isComposing || e.key === 'Process' || e.keyCode === 229) {
      return;
    }
    const keyId = e.code || e.key;
    const trackedKeysym = pressedKeysRef.current.get(keyId);
    if (trackedKeysym !== undefined) {
      pressedKeysRef.current.delete(keyId);
      e.preventDefault();
      sendBinaryFrame(encodeKeyEvent(false, trackedKeysym));
      return;
    }
    // Suppress stray Space/Enter/number keyup immediately after macOS IME commits a Chinese phrase
    const recentCommit = recentCompositionCommitRef.current;
    if (recentCommit && Date.now() - recentCommit.at < 120) {
      return;
    }
    // Suppress untracked non-ASCII keyup (handled via Extended Clipboard UTF-8 on keydown)
    if (e.key.length > 0 && e.key.length <= 2 && rfbRef.current?.supportsExtendedClipboard()) {
      const cp = e.key.codePointAt(0);
      if (cp !== undefined && cp > 0xff) {
        return;
      }
    }
    const keysym = mapDomKeyToX11Keysym(e.key);
    if (keysym === null) return;
    e.preventDefault();
    sendBinaryFrame(encodeKeyEvent(false, keysym));
  };

  // Auto-focus macOS IME proxy when dedicated pop-out window finishes RFB handshake
  useEffect(() => {
    if (popoutMode && rfbReady) {
      imeInputRef.current?.focus({ preventScroll: true });
    }
  }, [popoutMode, rfbReady]);

  const handleConnectRef = useRef(handleConnect);
  handleConnectRef.current = handleConnect;

  // Auto-connect once per live wsEndpoint when opened inside dedicated pop-out window
  useEffect(() => {
    if (!autoConnect || !isRunning || !wsEndpoint) {
      return;
    }
    const connectKey = `${wsEndpoint}|${wsToken ?? ''}`;
    if (autoConnectTriggeredRef.current === connectKey) {
      return;
    }
    autoConnectTriggeredRef.current = connectKey;
    handleConnectRef.current();
  }, [autoConnect, isRunning, wsEndpoint, wsToken]);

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

  return (
    <div
      ref={viewerRootRef}
      className={popoutMode ? 'vnc-viewer vnc-viewer--popout' : 'vnc-viewer'}
      aria-label="RFB VNC Remote Desktop Viewport"
    >
      <div className={popoutMode ? 'vnc-viewer__toolbar vnc-viewer__toolbar--popout' : 'vnc-viewer__toolbar'}>
        <div className="badge-row">
          <Monitor size={14} aria-hidden="true" />
          <strong className="vnc-viewer__heading">
            {popoutMode && profileName
              ? `${profileName} · Claude Desktop`
              : 'Linux Guest RFB / VNC Viewport'}
          </strong>
          <span className={statusBadgeClass} data-testid="vnc-status-badge">
            ● {status}
          </span>
          <span className="badge mono">
            {activeWidth}×{activeHeight}
          </span>
          {!popoutMode ? <span className="badge">{runtimeMode}</span> : null}
          {rfbReady ? (
            <span
              className="badge badge--ok mono"
              data-testid="vnc-rfb-telemetry"
              title={desktopName ?? undefined}
            >
              RFB 3.8 · {activeWidth}x{activeHeight} · {rectCount} rects
            </span>
          ) : status === 'Connected' ? (
            <span className="badge badge--ok mono">Frames: {frameCount}</span>
          ) : null}
        </div>

        <div className="toolbar-group">
          <div className="toolbar-group" role="group" aria-label="Viewport scale mode">
            <button
              type="button"
              className="pill-btn"
              aria-pressed={scaleMode === 'fit'}
              onClick={() => setScaleMode('fit')}
            >
              <Minimize2 size={11} aria-hidden="true" /> Fit
            </button>
            <button
              type="button"
              className="pill-btn"
              aria-pressed={scaleMode === '1:1'}
              onClick={() => setScaleMode('1:1')}
            >
              <Maximize2 size={11} aria-hidden="true" /> 1:1
            </button>
          </div>

          {!popoutMode && onOpenPopout && isRunning && Boolean(wsEndpoint) ? (
            <button
              type="button"
              className="btn btn--sm btn--primary"
              onClick={onOpenPopout}
              title={t('打开独立大窗口并自动连接 Claude Desktop', 'Open dedicated large window and auto-connect Claude Desktop')}
            >
              <ExternalLink size={12} aria-hidden="true" />
              {isEn ? (
                'Pop-out Window'
              ) : (
                <>
                  独立窗口放大<span className="sr-only"> (Pop-out Window)</span>
                </>
              )}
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
              className={popoutMode || !onOpenPopout ? 'btn btn--sm btn--primary' : 'btn btn--sm'}
              onClick={handleConnect}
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

      {!popoutMode ? (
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

      {rfbReady ? (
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
                title={guestClipboard || undefined}
              >
                {guestClipboard ||
                  t(
                    '等待 Guest 剪贴板 (ServerCutText)...',
                    'Waiting for guest clipboard (ServerCutText)...',
                  )}
              </code>
              <button
                type="button"
                className="btn btn--sm"
                disabled={!guestClipboard}
                onClick={() => void handleCopyGuestClipboard()}
              >
                {copiedGuestClipboard ? (
                  <Check size={12} aria-hidden="true" />
                ) : (
                  <Copy size={12} aria-hidden="true" />
                )}
                {t('复制 Guest 剪贴板', 'Copy Guest Clipboard')}
              </button>
            </div>

            <div className="vnc-clipboard__actions">
              <label htmlFor={clipboardInputId} className="sr-only">
                {t('发送到 Guest 剪贴板文本', 'Text to send to guest clipboard')}
              </label>
              <input
                id={clipboardInputId}
                type="text"
                autoComplete="off"
                className="input input--mono vnc-clipboard__input"
                placeholder={t(
                  '输入发送到 Guest 的文本 (ClientCutText)...',
                  'Type text to send to guest (ClientCutText)...',
                )}
                value={outgoingClipboard}
                onChange={(e) => setOutgoingClipboard(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    handleSendClipboardToGuest();
                  }
                }}
              />
              <button
                type="button"
                className="btn btn--sm btn--primary"
                disabled={outgoingClipboard.length === 0}
                onClick={handleSendClipboardToGuest}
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
          <span>
            Override tokens are never appended to remote <code>wss://</code> URL query strings.
            Tokens are attached only for local loopback bridges (<code>127.0.0.1</code>,{' '}
            <code>localhost</code>); authenticate remote endpoints via TLS client cert or encrypted
            tunnel instead.
          </span>
        </div>
      ) : null}

      <div
        ref={stageRef}
        className={
          scaleMode === '1:1'
            ? 'vnc-viewer__stage vnc-viewer__stage--native'
            : 'vnc-viewer__stage vnc-viewer__stage--fit'
        }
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
          ]
            .filter(Boolean)
            .join(' ')}
        />

        {status !== 'Connected' ? (
          <div className="vnc-viewer__overlay" role="status">
            <span className={statusBadgeClass}>{status}</span>
            <p className="vnc-viewer__overlay-title mono">
              {hostname} · {displayTargetUrl}
            </p>
            <p className="vnc-viewer__overlay-desc">{statusDetail}</p>
            <div className="badge-row" style={{ justifyContent: 'center' }}>
              <span className="badge">Scale: {scaleMode === 'fit' ? 'Fit Viewport' : '1:1 Pixel'}</span>
              <span className="badge">Zero Secret Echo</span>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
