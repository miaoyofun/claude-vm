import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  BrowserWindowConstructorOptions,
  ProxyConfig,
  Session as ElectronSession,
} from 'electron';
import {
  IsolatedWindowInfoSchema,
  IsolatedWindowTargetSchema,
  OpenIsolatedWindowInputSchema,
  isPrivateOrLocalHostname,
  isValidIanaTimezone,
  type AlignedGeoLocale,
  type CanvasPolicy,
  type IsolatedWindowInfo,
  type IsolatedWindowTarget,
  type OpenIsolatedWindowInput,
  type Profile,
  type WebGLPolicy,
} from '@claudedeck/shared';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SIDE_BY_SIDE_GUTTER_PX = 8;

export interface Bounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface SelfTestHtmlParams {
  profileName: string;
  hostname: string;
  expectedTz: string;
  expectedLocale: string;
  expectedExitIp: string | null;
  proxyPort: number;
  webgl: WebGLPolicy;
  canvas: CanvasPolicy;
  screenWidth: number;
  screenHeight: number;
}

export interface IsolatedWindowSessionLike {
  setProxy(config: ProxyConfig): Promise<void>;
  setPermissionRequestHandler(
    handler: ((
      webContents: unknown,
      permission: string,
      callback: (permissionGranted: boolean) => void,
    ) => void) | null,
  ): void;
  setPermissionCheckHandler?(handler: (() => boolean) | null): void;
  getUserAgent?(): string;
  setUserAgent?(userAgent: string, acceptLanguages?: string): void;
  webRequest?: {
    onBeforeRequest(
      listener:
        | ((
            details: { url: string; resourceType?: string },
            callback: (response: { cancel?: boolean }) => void,
          ) => void)
        | null,
    ): void;
  };
  clearStorageData?(options?: Record<string, unknown>): Promise<void>;
  clearCache?(): Promise<void>;
  clearAuthCache?(): Promise<void>;
}

export interface IsolatedWindowDebuggerLike {
  isAttached(): boolean;
  attach(protocolVersion?: string): void;
  detach(): void;
  sendCommand(method: string, commandParams?: Record<string, unknown>): Promise<unknown>;
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export interface IsolatedWindowWebContentsLike {
  readonly debugger: IsolatedWindowDebuggerLike;
  setWebRTCIPHandlingPolicy(
    policy:
      | 'default'
      | 'default_public_interface_only'
      | 'default_public_and_private_interfaces'
      | 'disable_non_proxied_udp',
  ): void;
  setWindowOpenHandler(
    handler: (details: { url: string }) => { action: 'allow' | 'deny' },
  ): void;
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  once?(event: string, listener: (...args: unknown[]) => void): unknown;
  removeListener?(event: string, listener: (...args: unknown[]) => void): unknown;
  isLoadingMainFrame?(): boolean;
  executeJavaScript?(code: string, userGesture?: boolean): Promise<unknown>;
  loadURL?(url: string): Promise<void>;
}

export interface IsolatedWindowSmokeInspection {
  observedTimeZone: string;
  observedLanguage: string;
  hasClaudeDeckBridge: boolean;
  hasNodeRequire: boolean;
  observedScreenWidth: number;
  observedScreenHeight: number;
  selfTestStatuses: Record<string, string>;
}

export interface IsolatedBrowserWindowLike {
  readonly id: number;
  readonly webContents: IsolatedWindowWebContentsLike;
  isDestroyed(): boolean;
  loadURL(url: string): Promise<void>;
  setBounds(bounds: Bounds): void;
  show(): void;
  close(): void;
  destroy(): void;
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  once?(event: string, listener: (...args: unknown[]) => void): unknown;
  removeListener?(event: string, listener: (...args: unknown[]) => void): unknown;
}

export interface ElectronRuntimeLike {
  app?: {
    isPackaged?: boolean;
  };
  BrowserWindow: new (options?: BrowserWindowConstructorOptions) => IsolatedBrowserWindowLike;
  session: {
    fromPartition(partition: string): IsolatedWindowSessionLike;
  };
  screen: {
    getPrimaryDisplay(): { workArea: Bounds };
  };
}

export interface IsolatedWindowManagerOptions {
  preloadPath?: string;
  electronModule?: ElectronRuntimeLike;
  /** Whether newly opened isolated windows are shown immediately (default true; false for headless smoke tests). */
  show?: boolean;
}

function validateStrictHttpsUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error('Custom URL is required for target "custom-url".');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid custom URL "${trimmed}".`);
  }

  if (parsed.protocol !== 'https:') {
    throw new Error(
      `Isolated windows strictly require https:// URLs (rejected protocol "${parsed.protocol}").`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new Error('Custom URLs with embedded credentials are not allowed.');
  }

  const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateOrLocalHostname(rawHostname)) {
    throw new Error(
      `Refusing isolated window navigation to private, local, or loopback host "${parsed.hostname}".`,
    );
  }

  return parsed.href;
}

export function isAllowedIsolatedNavigationUrl(rawUrl: string): boolean {
  return isAllowedIsolatedHttpsUrl(rawUrl);
}

export function isAllowedIsolatedRequestUrl(
  rawUrl: string,
  allowedSelfTestDataUrl: string | null = null,
): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return false;
  }
  if (allowedSelfTestDataUrl !== null && trimmed === allowedSelfTestDataUrl) {
    return true;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'wss:') {
    return false;
  }

  const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateOrLocalHostname(rawHostname)) {
    return false;
  }

  return true;
}

function isAllowedIsolatedHttpsUrl(rawUrl: string): boolean {
  try {
    validateStrictHttpsUrl(rawUrl);
    return true;
  } catch {
    return false;
  }
}

const BCP47_LANG_TAG_REGEX = /^[a-z]{2}(?:-[A-Z]{2})?$/;

function parseSanitizedLanguages(browserLangRaw: string, acceptLanguageRaw: string): string[] {
  const result: string[] = [];
  const pushValid = (candidate: string): void => {
    const trimmed = candidate.trim();
    if (!BCP47_LANG_TAG_REGEX.test(trimmed)) {
      return;
    }
    if (!result.includes(trimmed)) {
      result.push(trimmed);
    }
  };

  pushValid(browserLangRaw);
  if (acceptLanguageRaw.length <= 128) {
    for (const part of acceptLanguageRaw.split(',')) {
      const tag = part.split(';')[0] ?? '';
      pushValid(tag);
    }
  }

  if (result.length === 0) {
    result.push('en-US', 'en');
  } else {
    const primary = result[0]!;
    const baseLang = primary.split('-')[0];
    if (baseLang && BCP47_LANG_TAG_REGEX.test(baseLang) && !result.includes(baseLang)) {
      result.push(baseLang);
    }
  }

  return result;
}

export function buildIsolatedPageWorldScript(params: {
  screenWidth: number;
  screenHeight: number;
  pixelRatio: 1 | 2;
  webgl: WebGLPolicy;
  canvas: CanvasPolicy;
  browserLang: string;
  acceptLanguage: string;
}): string {
  const screenWidth = Number.isInteger(params.screenWidth)
    ? Math.min(3840, Math.max(800, params.screenWidth))
    : 1920;
  const screenHeight = Number.isInteger(params.screenHeight)
    ? Math.min(2160, Math.max(600, params.screenHeight))
    : 1080;
  const pixelRatio: 1 | 2 = params.pixelRatio === 2 ? 2 : 1;
  const disableWebgl = params.webgl === 'disabled';
  const blockCanvasReadback = params.canvas === 'block-readback';
  const languages = parseSanitizedLanguages(params.browserLang, params.acceptLanguage);

  const safeConfigLiteral = JSON.stringify({
    screenWidth,
    screenHeight,
    pixelRatio,
    disableWebgl,
    blockCanvasReadback,
    languages,
  });

  return `(() => {
    'use strict';
    const cfg = Object.freeze(${safeConfigLiteral});
    const safeDefine = (target, prop, getter) => {
      if (!target) return;
      try {
        Object.defineProperty(target, prop, {
          get: getter,
          configurable: true,
          enumerable: true,
        });
      } catch {}
    };

    if (typeof window !== 'undefined' && window.screen) {
      safeDefine(window.screen, 'width', () => cfg.screenWidth);
      safeDefine(window.screen, 'height', () => cfg.screenHeight);
      safeDefine(window.screen, 'availWidth', () => cfg.screenWidth);
      safeDefine(window.screen, 'availHeight', () => cfg.screenHeight);
      safeDefine(window, 'devicePixelRatio', () => cfg.pixelRatio);
    }

    if (typeof Navigator !== 'undefined' && Navigator.prototype) {
      const frozenLangs = Object.freeze(cfg.languages.slice());
      const primaryLang = frozenLangs[0] || 'en-US';
      safeDefine(Navigator.prototype, 'language', () => primaryLang);
      safeDefine(Navigator.prototype, 'languages', () => frozenLangs);
    }

    if (cfg.disableWebgl) {
      const isWebglType = (contextType) => {
        if (typeof contextType !== 'string') return false;
        const lower = contextType.toLowerCase();
        return (
          lower === 'webgl' ||
          lower === 'experimental-webgl' ||
          lower === 'webgl2' ||
          lower === 'experimental-webgl2'
        );
      };

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        const origGetContext = HTMLCanvasElement.prototype.getContext;
        if (typeof origGetContext === 'function') {
          HTMLCanvasElement.prototype.getContext = function patchedGetContext(type, ...rest) {
            if (isWebglType(type)) {
              return null;
            }
            return origGetContext.call(this, type, ...rest);
          };
        }
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype) {
        const origOffscreenGetContext = OffscreenCanvas.prototype.getContext;
        if (typeof origOffscreenGetContext === 'function') {
          OffscreenCanvas.prototype.getContext = function patchedOffscreenGetContext(type, ...rest) {
            if (isWebglType(type)) {
              return null;
            }
            return origOffscreenGetContext.call(this, type, ...rest);
          };
        }
      }
    }

    if (cfg.blockCanvasReadback) {
      const makeReadbackError = () =>
        new DOMException('Canvas readback is blocked by isolation policy.', 'SecurityError');

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        HTMLCanvasElement.prototype.toDataURL = function blockedToDataURL() {
          throw makeReadbackError();
        };
        HTMLCanvasElement.prototype.toBlob = function blockedToBlob() {
          throw makeReadbackError();
        };
      }

      if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
        CanvasRenderingContext2D.prototype.getImageData = function blockedGetImageData() {
          throw makeReadbackError();
        };
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype) {
        OffscreenCanvas.prototype.convertToBlob = function blockedConvertToBlob() {
          return Promise.reject(makeReadbackError());
        };
      }
    }
  })();`;
}

export function resolveIsolatedTargetUrl(
  target: IsolatedWindowTarget,
  customUrl?: string,
): string {
  const parsedTarget = IsolatedWindowTargetSchema.parse(target);
  switch (parsedTarget) {
    case 'claude-web':
      return 'https://claude.ai';
    case 'ip-check':
      return 'https://ip.sb';
    case 'self-test':
      return 'self-test';
    case 'custom-url': {
      if (typeof customUrl !== 'string' || !customUrl.trim()) {
        throw new Error('Target "custom-url" requires a valid https:// customUrl.');
      }
      return validateStrictHttpsUrl(customUrl);
    }
  }
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function serializeSafeInlineJson(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function buildSelfTestHtml(params: SelfTestHtmlParams): string {
  const safeProfileName = escapeHtml(params.profileName);
  const safeHostname = escapeHtml(params.hostname);
  const safeExpectedTz = escapeHtml(params.expectedTz);
  const safeExpectedLocale = escapeHtml(params.expectedLocale);
  const safeExpectedExitIp = escapeHtml(params.expectedExitIp ?? 'Unverified');
  const safeProxyPort = escapeHtml(String(params.proxyPort));
  const safeWebgl = escapeHtml(params.webgl);
  const safeCanvas = escapeHtml(params.canvas);
  const safeScreen = escapeHtml(`${params.screenWidth} × ${params.screenHeight}`);

  const scriptConfigJson = serializeSafeInlineJson({
    expectedTz: params.expectedTz,
    expectedLocale: params.expectedLocale,
    webglPolicy: params.webgl,
    canvasPolicy: params.canvas,
    expectedScreenWidth: params.screenWidth,
    expectedScreenHeight: params.screenHeight,
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ClaudeDeck Isolation Self-Test — ${safeProfileName}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0f17;
      --panel: #111827;
      --border: #1f2937;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --pass-bg: rgba(16, 185, 129, 0.16);
      --pass-fg: #34d399;
      --fail-bg: rgba(239, 68, 68, 0.18);
      --fail-fg: #f87171;
      --info-bg: rgba(99, 102, 241, 0.16);
      --info-fg: #a5b4fc;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.5;
    }
    .container { max-width: 920px; margin: 0 auto; }
    h1 { margin: 0 0 6px; font-size: 22px; font-weight: 700; }
    .subtitle { margin: 0 0 20px; color: var(--muted); font-size: 13px; }
    .meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
    }
    .card-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }
    .card-value {
      margin-top: 4px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 13px;
      word-break: break-all;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
    }
    th, td {
      text-align: left;
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
      vertical-align: top;
    }
    tr:last-child td { border-bottom: none; }
    th {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      background: rgba(255, 255, 255, 0.02);
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
    }
    .badge-pass { background: var(--pass-bg); color: var(--pass-fg); }
    .badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
    .badge-info { background: var(--info-bg); color: var(--info-fg); }
  </style>
</head>
<body>
  <div class="container">
    <h1>ClaudeDeck Isolated Window Self-Test</h1>
    <p class="subtitle">Zero-external-dependency runtime fingerprint &amp; anti-leak verification for <strong>${safeProfileName}</strong></p>

    <div class="meta-grid">
      <div class="card">
        <div class="card-label">Profile</div>
        <div class="card-value">${safeProfileName}</div>
      </div>
      <div class="card">
        <div class="card-label">Hostname</div>
        <div class="card-value">${safeHostname}</div>
      </div>
      <div class="card">
        <div class="card-label">Expected Exit IP</div>
        <div class="card-value">${safeExpectedExitIp}</div>
      </div>
      <div class="card">
        <div class="card-label">Dedicated Proxy Port</div>
        <div class="card-value">127.0.0.1:${safeProxyPort}</div>
      </div>
      <div class="card">
        <div class="card-label">Expected TZ / Locale</div>
        <div class="card-value">${safeExpectedTz} · ${safeExpectedLocale}</div>
      </div>
      <div class="card">
        <div class="card-label">Display / Policies</div>
        <div class="card-value">${safeScreen} · WebGL:${safeWebgl} · Canvas:${safeCanvas}</div>
      </div>
    </div>

    <table>
      <thead>
        <tr>
          <th>Probe</th>
          <th>Expected / Policy</th>
          <th>Live Observed</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>IANA Timezone</td>
          <td><code>${safeExpectedTz}</code></td>
          <td><code id="obs-tz">Running...</code></td>
          <td id="status-tz"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>Timezone Offset</td>
          <td>Matches <code>${safeExpectedTz}</code></td>
          <td><code id="obs-tz-offset">Running...</code></td>
          <td id="status-tz-offset"><span class="badge badge-info">INFO</span></td>
        </tr>
        <tr>
          <td>Navigator Language(s)</td>
          <td><code>${safeExpectedLocale}</code></td>
          <td><code id="obs-locale">Running...</code></td>
          <td id="status-locale"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>Screen &amp; DPR</td>
          <td><code>${safeScreen}</code></td>
          <td><code id="obs-screen">Running...</code></td>
          <td id="status-screen"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>WebGL Policy</td>
          <td><code>${safeWebgl}</code></td>
          <td><code id="obs-webgl">Running...</code></td>
          <td id="status-webgl"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>Canvas Readback</td>
          <td><code>${safeCanvas}</code></td>
          <td><code id="obs-canvas">Running...</code></td>
          <td id="status-canvas"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>WebRTC ICE Leak Probe</td>
          <td>0 local LAN IPs leaked</td>
          <td><code id="obs-webrtc">Running...</code></td>
          <td id="status-webrtc"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>Preload IPC Isolation</td>
          <td><code>window.claudedeck === undefined</code></td>
          <td><code id="obs-ipc">Running...</code></td>
          <td id="status-ipc"><span class="badge badge-info">PENDING</span></td>
        </tr>
      </tbody>
    </table>
  </div>

  <script>
    (() => {
      'use strict';
      const CFG = ${scriptConfigJson};

      function setRow(id, observedText, state) {
        const obsEl = document.getElementById('obs-' + id);
        const statusEl = document.getElementById('status-' + id);
        if (obsEl) obsEl.textContent = observedText;
        if (statusEl) {
          const span = document.createElement('span');
          span.className = 'badge ' + (state === 'PASS' ? 'badge-pass' : state === 'FAIL' ? 'badge-fail' : 'badge-info');
          span.textContent = state;
          statusEl.replaceChildren(span);
        }
      }

      // 1. Timezone & Offset
      const observedTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'unknown';
      setRow('tz', observedTz, observedTz === CFG.expectedTz ? 'PASS' : 'FAIL');

      const tzOffset = new Date().getTimezoneOffset();
      setRow('tz-offset', 'getTimezoneOffset() = ' + tzOffset + ' min', 'INFO');

      // 2. Navigator language & languages
      const expectedNormalized = String(CFG.expectedLocale || '')
        .replace(/\\.UTF-8$/i, '')
        .replace(/_/g, '-')
        .toLowerCase();
      const navLang = navigator.language || '';
      const navLangs = Array.isArray(navigator.languages) ? navigator.languages : [];
      const localeMatch =
        navLang.toLowerCase() === expectedNormalized ||
        navLangs.some((lang) => String(lang).toLowerCase() === expectedNormalized);
      setRow(
        'locale',
        'language=' + navLang + ' | languages=[' + navLangs.join(', ') + ']',
        localeMatch ? 'PASS' : 'FAIL',
      );

      // 3. Screen dimensions & DPR
      const observedW = window.screen ? window.screen.width : 0;
      const observedH = window.screen ? window.screen.height : 0;
      const observedDpr = window.devicePixelRatio || 1;
      const screenMatch =
        observedW === CFG.expectedScreenWidth && observedH === CFG.expectedScreenHeight;
      setRow(
        'screen',
        observedW + ' × ' + observedH + ' (DPR ' + observedDpr + ')',
        screenMatch ? 'PASS' : 'FAIL',
      );

      // 4. WebGL availability / renderer probe
      (() => {
        try {
          const canvas = document.createElement('canvas');
          const gl = canvas.getContext('webgl') || canvas.getContext('webgl2');
          if (!gl) {
            setRow(
              'webgl',
              'WebGL context unavailable (null)',
              CFG.webglPolicy === 'disabled' ? 'PASS' : 'INFO',
            );
            return;
          }
          let renderer = 'WebGL enabled';
          try {
            const dbg = gl.getExtension('WEBGL_debug_renderer_info');
            if (dbg) {
              renderer = String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || renderer);
            } else {
              renderer = String(gl.getParameter(gl.RENDERER) || renderer);
            }
          } catch {}
          setRow(
            'webgl',
            'Available: ' + renderer,
            CFG.webglPolicy === 'disabled' ? 'FAIL' : 'PASS',
          );
        } catch (err) {
          setRow(
            'webgl',
            'Blocked (' + (err && err.name ? err.name : 'Error') + ')',
            CFG.webglPolicy === 'disabled' ? 'PASS' : 'FAIL',
          );
        }
      })();

      // 5. Canvas toDataURL / getImageData readback probe
      (() => {
        try {
          const canvas = document.createElement('canvas');
          canvas.width = 64;
          canvas.height = 24;
          const ctx = canvas.getContext('2d');
          if (ctx) {
            ctx.fillStyle = '#6366f1';
            ctx.fillRect(0, 0, 64, 24);
            ctx.fillStyle = '#ffffff';
            ctx.fillText('CD', 8, 16);
          }
          const dataUrl = canvas.toDataURL('image/png');
          const allowed = typeof dataUrl === 'string' && dataUrl.startsWith('data:image/png;base64,');
          setRow(
            'canvas',
            allowed ? 'toDataURL readback allowed (' + dataUrl.length + ' chars)' : 'Readback blocked',
            CFG.canvasPolicy === 'block-readback' ? (allowed ? 'FAIL' : 'PASS') : 'PASS',
          );
        } catch (err) {
          setRow(
            'canvas',
            'Blocked (' + (err && err.name ? err.name : 'SecurityError') + ')',
            CFG.canvasPolicy === 'block-readback' ? 'PASS' : 'FAIL',
          );
        }
      })();

      // 6. WebRTC ICE local LAN leak probe
      (() => {
        const RTCPC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
        if (typeof RTCPC !== 'function') {
          setRow('webrtc', 'RTCPeerConnection unavailable (0 local IPs leaked)', 'PASS');
          return;
        }

        const leakedIps = new Set();
        const isPrivateIpv4 = (ip) => {
          const p = ip.split('.').map((n) => Number.parseInt(n, 10));
          if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
          return (
            p[0] === 10 ||
            p[0] === 127 ||
            (p[0] === 192 && p[1] === 168) ||
            (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
            (p[0] === 169 && p[1] === 254)
          );
        };
        const isLocalIpv6 = (ip) => /^(fe80:|fc|fd|::1$)/i.test(ip);

        let settled = false;
        let pc = null;
        const finish = () => {
          if (settled) return;
          settled = true;
          try { if (pc) pc.close(); } catch {}
          if (leakedIps.size === 0) {
            setRow('webrtc', '0 local LAN IPs leaked', 'PASS');
          } else {
            setRow('webrtc', 'Leaked local IP(s): ' + Array.from(leakedIps).join(', '), 'FAIL');
          }
        };

        try {
          pc = new RTCPC({ iceServers: [] });
          pc.createDataChannel('probe');
          pc.onicecandidate = (ev) => {
            if (!ev || !ev.candidate || !ev.candidate.candidate) {
              finish();
              return;
            }
            const cand = ev.candidate.candidate;
            const ipv4Matches = cand.match(/\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b/g) || [];
            for (const ip of ipv4Matches) {
              if (isPrivateIpv4(ip)) leakedIps.add(ip);
            }
            const parts = cand.split(/\\s+/);
            const addr = parts[4] || '';
            if (addr.includes(':') && isLocalIpv6(addr)) {
              leakedIps.add(addr);
            }
          };
          pc.createOffer()
            .then((offer) => pc.setLocalDescription(offer))
            .catch(() => finish());
          setTimeout(finish, 1500);
        } catch (err) {
          setRow('webrtc', 'RTCPeerConnection restricted (0 local IPs leaked)', 'PASS');
        }
      })();

      // 7. Preload IPC bridge isolation check
      const bridgeAbsent = typeof window.claudedeck === 'undefined';
      setRow(
        'ipc',
        bridgeAbsent ? 'window.claudedeck is undefined' : 'EXPOSED (unexpected IPC bridge)',
        bridgeAbsent ? 'PASS' : 'FAIL',
      );
    })();
  </script>
</body>
</html>`;
}

export function computeSideBySideBounds(workArea: Bounds): [Bounds, Bounds] {
  const x = Math.round(workArea.x);
  const y = Math.round(workArea.y);
  const totalWidth = Math.max(0, Math.floor(workArea.width));
  const height = Math.max(0, Math.floor(workArea.height));

  const usableWidth = Math.max(0, totalWidth - SIDE_BY_SIDE_GUTTER_PX);
  const leftWidth = Math.floor(usableWidth / 2);
  const rightWidth = usableWidth - leftWidth;

  const left: Bounds = {
    x,
    y,
    width: leftWidth,
    height,
  };

  const right: Bounds = {
    x: x + leftWidth + SIDE_BY_SIDE_GUTTER_PX,
    y,
    width: rightWidth,
    height,
  };

  return [left, right];
}

async function loadElectronRuntime(): Promise<ElectronRuntimeLike> {
  type RawElectronMod = {
    BrowserWindow?: unknown;
    session?: unknown;
    screen?: unknown;
  };
  const mod = (await import('electron')) as unknown as RawElectronMod & {
    default?: RawElectronMod | string;
  };

  if (typeof mod.BrowserWindow === 'function' && mod.session && mod.screen) {
    return mod as unknown as ElectronRuntimeLike;
  }
  if (
    mod.default &&
    typeof mod.default === 'object' &&
    typeof mod.default.BrowserWindow === 'function' &&
    mod.default.session &&
    mod.default.screen
  ) {
    return mod.default as unknown as ElectronRuntimeLike;
  }

  throw new Error(
    'Electron BrowserWindow/session/screen APIs are only available inside the Electron main process.',
  );
}

interface TrackedIsolatedWindow {
  window: IsolatedBrowserWindowLike;
  info: IsolatedWindowInfo;
  pixelRatio: 1 | 2;
}

function detachDebuggerSafely(win: IsolatedBrowserWindowLike): void {
  try {
    if (win.webContents?.debugger?.isAttached()) {
      win.webContents.debugger.detach();
    }
  } catch {
    // Ignore detach cleanup errors after close/destroy
  }
}

export class IsolatedWindowManager {
  private readonly preloadPath: string;
  private readonly customElectron: ElectronRuntimeLike | null;
  private readonly showWindows: boolean;
  private readonly windows = new Map<string, TrackedIsolatedWindow>();
  private readonly profileLocks = new Map<string, Promise<void>>();

  constructor(options: IsolatedWindowManagerOptions = {}) {
    this.preloadPath =
      options.preloadPath ?? path.resolve(__dirname, '..', 'preload', 'isolated-window.cjs');
    this.customElectron = options.electronModule ?? null;
    this.showWindows = options.show ?? true;
  }

  private async getElectron(): Promise<ElectronRuntimeLike> {
    if (this.customElectron) {
      return this.customElectron;
    }
    return loadElectronRuntime();
  }

  private runExclusiveForProfile<T>(profileId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.profileLocks.get(profileId) ?? Promise.resolve();
    const result = previous.then(fn, fn);
    const tail = result.then(
      () => undefined,
      () => undefined,
    );
    this.profileLocks.set(profileId, tail);
    void tail.finally(() => {
      if (this.profileLocks.get(profileId) === tail) {
        this.profileLocks.delete(profileId);
      }
    });
    return result;
  }

  private async closeWindowUnlocked(profileId: string): Promise<void> {
    const tracked = this.windows.get(profileId);
    if (!tracked) {
      return;
    }
    this.windows.delete(profileId);

    const win = tracked.window;
    if (win.isDestroyed()) {
      detachDebuggerSafely(win);
      return;
    }

    await new Promise<void>((resolve) => {
      let settled = false;
      let fallbackTimer: NodeJS.Timeout | null = null;

      const finish = (): void => {
        if (settled) {
          return;
        }
        settled = true;
        if (fallbackTimer !== null) {
          clearTimeout(fallbackTimer);
          fallbackTimer = null;
        }
        win.removeListener?.('closed', onClosed);
        resolve();
      };

      const onClosed = (): void => {
        detachDebuggerSafely(win);
        finish();
      };

      if (typeof win.once === 'function') {
        win.once('closed', onClosed);
      } else {
        win.on('closed', onClosed);
      }

      fallbackTimer = setTimeout(() => {
        if (settled) {
          return;
        }
        try {
          if (!win.isDestroyed()) {
            win.destroy();
          }
        } catch {
          // Ignore destroy cleanup errors
        }
        detachDebuggerSafely(win);
        finish();
      }, 500);
      fallbackTimer.unref?.();

      // Never detach CDP before a potentially cancellable close().
      // CDP detaches in 'closed' (or after destroy()).
      try {
        win.close();
      } catch {
        try {
          if (!win.isDestroyed()) {
            win.destroy();
          }
        } catch {
          // Ignore destroy cleanup errors
        }
        detachDebuggerSafely(win);
        finish();
        return;
      }

      if (win.isDestroyed()) {
        detachDebuggerSafely(win);
        finish();
      }
    });
  }

  public async openWindow(
    profile: Profile,
    alignedGeo: AlignedGeoLocale,
    input: OpenIsolatedWindowInput,
  ): Promise<IsolatedWindowInfo> {
    const parsedInput = OpenIsolatedWindowInputSchema.parse(input);
    if (parsedInput.profileId !== profile.id) {
      throw new Error(
        `Profile ID mismatch: input "${parsedInput.profileId}" does not match profile "${profile.id}".`,
      );
    }

    // Fail-closed preconditions: never launch without a bound proxy and verified IANA timezone.
    if (!profile.proxy.targetId) {
      throw new Error(
        `Cannot open isolated window for "${profile.name}": no proxy node or chain is bound (fail-closed).`,
      );
    }
    if (!alignedGeo.tz || !isValidIanaTimezone(alignedGeo.tz)) {
      throw new Error(
        `Cannot open isolated window for "${profile.name}": missing verified IANA timezone (fail-closed).`,
      );
    }
    const proxyPort = profile.proxy.dedicatedMixedPort;
    if (!Number.isInteger(proxyPort) || proxyPort < 1024 || proxyPort > 65535) {
      throw new Error(
        `Cannot open isolated window for "${profile.name}": invalid dedicatedMixedPort ${String(proxyPort)}.`,
      );
    }

    const resolvedTarget = resolveIsolatedTargetUrl(parsedInput.target, parsedInput.customUrl);
    const { display, browserPolicy } = profile.fingerprint;

    const selfTestDataUrl =
      resolvedTarget === 'self-test'
        ? `data:text/html;charset=utf-8,${encodeURIComponent(
            buildSelfTestHtml({
              profileName: profile.name,
              hostname: profile.fingerprint.hostname,
              expectedTz: alignedGeo.tz,
              expectedLocale: alignedGeo.browserLang,
              expectedExitIp: profile.geo.resolvedExitIp,
              proxyPort,
              webgl: browserPolicy.webgl,
              canvas: browserPolicy.canvas,
              screenWidth: display.screenWidth,
              screenHeight: display.screenHeight,
            }),
          )}`
        : null;
    const loadTargetUrl = selfTestDataUrl ?? resolvedTarget;

    return this.runExclusiveForProfile(profile.id, async () => {
      // Close any prior isolated window for this profile so new proxy/CDP/fingerprint settings always apply cleanly.
      if (this.windows.has(profile.id)) {
        await this.closeWindowUnlocked(profile.id);
      }

      const electron = await this.getElectron();
      const partition = `persist:claudedeck-p-${profile.id}`;
      const ses = electron.session.fromPartition(partition);

      const proxyRules = `http=http://127.0.0.1:${proxyPort};https=http://127.0.0.1:${proxyPort};socks=socks5://127.0.0.1:${proxyPort}`;
      await ses.setProxy({
        mode: 'fixed_servers',
        proxyRules,
        proxyBypassRules: '<-loopback>',
      });

      // Block geolocation, camera, mic, notifications, and all permission leaks.
      ses.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
      if (typeof ses.setPermissionCheckHandler === 'function') {
        ses.setPermissionCheckHandler(() => false);
      }
      if (typeof ses.getUserAgent === 'function' && typeof ses.setUserAgent === 'function') {
        ses.setUserAgent(ses.getUserAgent(), alignedGeo.acceptLanguage);
      }

      // Block loopback, private, and non-HTTPS/non-WSS subresources & iframes at the session level.
      // Only allow the exact generated selfTestDataUrl when target === 'self-test', plus public https:/wss:.
      ses.webRequest?.onBeforeRequest((details, callback) => {
        const allowed = isAllowedIsolatedRequestUrl(details.url, selfTestDataUrl);
        callback({ cancel: !allowed });
      });

      const fpPayload = {
        screenWidth: display.screenWidth,
        screenHeight: display.screenHeight,
        pixelRatio: display.pixelRatio,
        webgl: browserPolicy.webgl,
        canvas: browserPolicy.canvas,
        browserLang: alignedGeo.browserLang,
        acceptLanguage: alignedGeo.acceptLanguage,
      };
      const fpB64 = Buffer.from(JSON.stringify(fpPayload), 'utf8').toString('base64');

      const win = new electron.BrowserWindow({
        width: display.windowWidth,
        height: display.windowHeight,
        show: this.showWindows,
        backgroundColor: '#0b0f17',
        title: `${profile.name} — Isolated Window (${profile.fingerprint.hostname})`,
        webPreferences: {
          session: ses as unknown as ElectronSession,
          preload: this.preloadPath,
          contextIsolation: true,
          nodeIntegration: false,
          sandbox: true,
          webSecurity: true,
          devTools: false,
          spellcheck: false,
          additionalArguments: [`--claudedeck-fp-b64=${fpB64}`],
        },
      });

      win.webContents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');

      // Prevent pages from stalling or cancelling programmatic close() via beforeunload.
      win.webContents.on('will-prevent-unload', (event) => {
        const unloadEvent = event as { preventDefault?: () => void } | null | undefined;
        unloadEvent?.preventDefault?.();
      });

      // Enforce strict HTTPS public-origin navigation & redirect isolation across main frame and iframes.
      const guardNavigation = (eventOrDetails: unknown, maybeUrl?: unknown): void => {
        const rec = eventOrDetails as { url?: unknown; preventDefault?: () => void } | null | undefined;
        const targetUrl = typeof maybeUrl === 'string' ? maybeUrl : rec?.url;
        if (typeof targetUrl !== 'string' || !isAllowedIsolatedNavigationUrl(targetUrl)) {
          rec?.preventDefault?.();
        }
      };
      win.webContents.on('will-navigate', guardNavigation);
      win.webContents.on('will-redirect', guardNavigation);
      win.webContents.on('will-frame-navigate', guardNavigation);
      win.webContents.setWindowOpenHandler(({ url }) => {
        if (isAllowedIsolatedHttpsUrl(url) && !win.isDestroyed()) {
          void win.loadURL(url).catch(() => undefined);
        }
        return { action: 'deny' };
      });

      const pageWorldScript = buildIsolatedPageWorldScript({
        screenWidth: display.screenWidth,
        screenHeight: display.screenHeight,
        pixelRatio: display.pixelRatio,
        webgl: browserPolicy.webgl,
        canvas: browserPolicy.canvas,
        browserLang: alignedGeo.browserLang,
        acceptLanguage: alignedGeo.acceptLanguage,
      });

      let cdpOverridesApplied = false;
      try {
        // Electron 35+ requires an initialized Blink renderer frame before CDP Emulation commands
        // resolve; loading strictly local about:blank commits the renderer with zero network I/O.
        if (typeof win.webContents.loadURL === 'function') {
          await win.webContents.loadURL('about:blank');
        }
        if (!win.webContents.debugger.isAttached()) {
          win.webContents.debugger.attach('1.3');
        }
        // Fail-closed kill-switch: destroy window immediately if CDP debugger detaches unexpectedly.
        win.webContents.debugger.on?.('detach', () => {
          const current = this.windows.get(profile.id);
          if (current && current.window === win) {
            this.windows.delete(profile.id);
          }
          if (!win.isDestroyed()) {
            win.destroy();
          }
        });
        await win.webContents.debugger.sendCommand('Emulation.setTimezoneOverride', {
          timezoneId: alignedGeo.tz,
        });
        await win.webContents.debugger.sendCommand('Emulation.setLocaleOverride', {
          locale: alignedGeo.browserLang,
        });
        await win.webContents.debugger.sendCommand('Network.enable');
        await win.webContents.debugger.sendCommand('Network.setExtraHTTPHeaders', {
          headers: { 'Accept-Language': alignedGeo.acceptLanguage },
        });
        await win.webContents.debugger.sendCommand('Emulation.setDeviceMetricsOverride', {
          width: display.windowWidth,
          height: display.windowHeight,
          deviceScaleFactor: display.pixelRatio,
          mobile: false,
          screenWidth: display.screenWidth,
          screenHeight: display.screenHeight,
        });
        await win.webContents.debugger.sendCommand('Page.enable');
        await win.webContents.debugger.sendCommand('Page.addScriptToEvaluateOnNewDocument', {
          source: pageWorldScript,
        });
        cdpOverridesApplied = true;
      } catch (err) {
        if (!win.isDestroyed()) {
          win.destroy();
        }
        detachDebuggerSafely(win);
        const message = err instanceof Error ? err.message : String(err);
        throw new Error(
          `Failed to apply CDP anti-leak overrides for profile "${profile.name}": ${message}`,
        );
      }

      const info = IsolatedWindowInfoSchema.parse({
        profileId: profile.id,
        windowId: win.id,
        partition,
        currentUrl: resolvedTarget,
        appliedTz: alignedGeo.tz,
        appliedLocale: alignedGeo.browserLang,
        appliedAcceptLanguage: alignedGeo.acceptLanguage,
        proxyPort,
        screenWidth: display.screenWidth,
        screenHeight: display.screenHeight,
        cdpOverridesApplied,
        openedAt: new Date().toISOString(),
      });

      const tracked: TrackedIsolatedWindow = {
        window: win,
        info,
        pixelRatio: display.pixelRatio,
      };
      this.windows.set(profile.id, tracked);

      const updateCurrentUrl = (_event: unknown, navUrl: unknown): void => {
        if (typeof navUrl === 'string' && navUrl.length > 0) {
          tracked.info = {
            ...tracked.info,
            currentUrl:
              selfTestDataUrl !== null && navUrl === selfTestDataUrl ? 'self-test' : navUrl,
          };
        }
      };
      win.webContents.on('did-navigate', updateCurrentUrl);
      win.webContents.on('did-navigate-in-page', updateCurrentUrl);
      win.on('closed', () => {
        const current = this.windows.get(profile.id);
        if (current && current.window === win) {
          this.windows.delete(profile.id);
        }
        detachDebuggerSafely(win);
      });

      try {
        await win.loadURL(loadTargetUrl);
      } catch (err) {
        const current = this.windows.get(profile.id);
        if (current && current.window === win) {
          this.windows.delete(profile.id);
        }
        if (!win.isDestroyed()) {
          win.destroy();
        }
        detachDebuggerSafely(win);
        throw err;
      }

      return { ...tracked.info };
    });
  }

  public async closeWindow(profileId: string): Promise<void> {
    await this.runExclusiveForProfile(profileId, async () => {
      await this.closeWindowUnlocked(profileId);
    });
  }

  public async clearProfilePartition(profileId: string): Promise<void> {
    await this.runExclusiveForProfile(profileId, async () => {
      await this.closeWindowUnlocked(profileId);
      const electron = await this.getElectron();
      const partition = `persist:claudedeck-p-${profileId}`;
      const ses = electron.session.fromPartition(partition);
      if (typeof ses.clearStorageData === 'function') {
        await ses.clearStorageData();
      }
      if (typeof ses.clearCache === 'function') {
        await ses.clearCache();
      }
      if (typeof ses.clearAuthCache === 'function') {
        await ses.clearAuthCache();
      }
    });
  }

  public async closeAll(): Promise<void> {
    const openIds = Array.from(this.windows.keys());
    for (const profileId of openIds) {
      await this.closeWindow(profileId);
    }
  }

  public async tileSideBySide(profileIds: [string, string]): Promise<IsolatedWindowInfo[]> {
    const [leftId, rightId] = profileIds;
    if (leftId === rightId) {
      throw new Error('Cannot tile side-by-side: select two distinct open profiles.');
    }

    const leftEntry = this.getLiveEntry(leftId);
    const rightEntry = this.getLiveEntry(rightId);
    if (!leftEntry || !rightEntry) {
      const missing = [!leftEntry ? leftId : null, !rightEntry ? rightId : null]
        .filter(Boolean)
        .join(', ');
      throw new Error(`Cannot tile side-by-side: isolated window(s) not open for ${missing}.`);
    }

    const electron = await this.getElectron();
    const workArea = electron.screen.getPrimaryDisplay().workArea;
    const [leftBounds, rightBounds] = computeSideBySideBounds(workArea);

    if (leftEntry.window.isDestroyed() || rightEntry.window.isDestroyed()) {
      throw new Error(
        'Cannot tile side-by-side: an isolated window was closed before tiling completed.',
      );
    }

    leftEntry.window.setBounds(leftBounds);
    rightEntry.window.setBounds(rightBounds);

    const syncTiledDeviceMetrics = async (
      entry: TrackedIsolatedWindow,
      bounds: Bounds,
    ): Promise<void> => {
      if (entry.window.isDestroyed() || !entry.window.webContents.debugger.isAttached()) {
        return;
      }
      await entry.window.webContents.debugger.sendCommand('Emulation.setDeviceMetricsOverride', {
        width: bounds.width,
        height: bounds.height,
        deviceScaleFactor: entry.pixelRatio,
        mobile: false,
        screenWidth: entry.info.screenWidth,
        screenHeight: entry.info.screenHeight,
      });
    };

    await Promise.all([
      syncTiledDeviceMetrics(leftEntry, leftBounds),
      syncTiledDeviceMetrics(rightEntry, rightBounds),
    ]);

    if (!leftEntry.window.isDestroyed()) {
      leftEntry.window.show();
    }
    if (!rightEntry.window.isDestroyed()) {
      rightEntry.window.show();
    }

    return [{ ...leftEntry.info }, { ...rightEntry.info }];
  }

  public listOpen(): IsolatedWindowInfo[] {
    const results: IsolatedWindowInfo[] = [];
    for (const [profileId, tracked] of this.windows.entries()) {
      if (tracked.window.isDestroyed()) {
        this.windows.delete(profileId);
        continue;
      }
      results.push({ ...tracked.info });
    }
    return results;
  }

  /**
   * Read-only diagnostic inspection for automated headless Electron smoke tests.
   * Never exposed over IPC or renderer bridges.
   */
  public async inspectWindowForSmoke(
    profileId: string,
    timeoutMs = 5000,
  ): Promise<IsolatedWindowSmokeInspection> {
    const electron = await this.getElectron();
    if (electron?.app?.isPackaged) {
      throw new Error('inspectWindowForSmoke is strictly disabled in packaged builds.');
    }

    const entry = this.getLiveEntry(profileId);
    if (!entry) {
      throw new Error(`No live isolated window found for profile "${profileId}".`);
    }

    const wc = entry.window.webContents;
    if (typeof wc.executeJavaScript !== 'function') {
      throw new Error('Isolated window webContents does not support executeJavaScript.');
    }

    if (typeof wc.isLoadingMainFrame === 'function' && wc.isLoadingMainFrame()) {
      await new Promise<void>((resolve, reject) => {
        let done = false;
        const cleanup = (): void => {
          wc.removeListener?.('did-finish-load', onDone);
          wc.removeListener?.('did-stop-loading', onDone);
        };
        const onDone = (): void => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          cleanup();
          resolve();
        };
        const timer = setTimeout(() => {
          if (done) return;
          done = true;
          cleanup();
          reject(new Error(`Isolated window timed out waiting for page load (${timeoutMs}ms).`));
        }, timeoutMs);

        if (typeof wc.once === 'function') {
          wc.once('did-finish-load', onDone);
          wc.once('did-stop-loading', onDone);
        } else {
          wc.on('did-finish-load', onDone);
          wc.on('did-stop-loading', onDone);
        }
      });
    }

    const inspectionScript = `(async () => {
      if (document.readyState === 'loading') {
        await new Promise((resolve) => {
          window.addEventListener('DOMContentLoaded', () => resolve(), { once: true });
        });
      }
      const statusIds = ['tz', 'locale', 'screen', 'webgl', 'canvas', 'ipc'];
      const selfTestStatuses = {};
      for (const id of statusIds) {
        const el = document.getElementById('status-' + id);
        if (el && typeof el.textContent === 'string') {
          selfTestStatuses[id] = el.textContent.trim();
        }
      }
      return {
        observedTimeZone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
        observedLanguage: navigator.language || '',
        hasClaudeDeckBridge: typeof window.claudedeck !== 'undefined',
        hasNodeRequire: typeof window.require !== 'undefined',
        observedScreenWidth: window.screen ? window.screen.width : 0,
        observedScreenHeight: window.screen ? window.screen.height : 0,
        selfTestStatuses,
      };
    })()`;

    const raw = await wc.executeJavaScript(inspectionScript, false);
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new Error('Smoke inspection script returned non-object payload.');
    }

    const record = raw as Record<string, unknown>;
    const rawStatuses =
      typeof record.selfTestStatuses === 'object' &&
      record.selfTestStatuses !== null &&
      !Array.isArray(record.selfTestStatuses)
        ? (record.selfTestStatuses as Record<string, unknown>)
        : {};
    const selfTestStatuses: Record<string, string> = {};
    for (const [key, val] of Object.entries(rawStatuses)) {
      if (typeof val === 'string') {
        selfTestStatuses[key] = val;
      }
    }

    return {
      observedTimeZone: typeof record.observedTimeZone === 'string' ? record.observedTimeZone : '',
      observedLanguage: typeof record.observedLanguage === 'string' ? record.observedLanguage : '',
      hasClaudeDeckBridge: Boolean(record.hasClaudeDeckBridge),
      hasNodeRequire: Boolean(record.hasNodeRequire),
      observedScreenWidth:
        typeof record.observedScreenWidth === 'number' ? record.observedScreenWidth : 0,
      observedScreenHeight:
        typeof record.observedScreenHeight === 'number' ? record.observedScreenHeight : 0,
      selfTestStatuses,
    };
  }

  private getLiveEntry(profileId: string): TrackedIsolatedWindow | null {
    const entry = this.windows.get(profileId);
    if (!entry) {
      return null;
    }
    if (entry.window.isDestroyed()) {
      this.windows.delete(profileId);
      return null;
    }
    return entry;
  }
}
