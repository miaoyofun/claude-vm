import crypto from 'node:crypto';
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
  expectedHardwareConcurrency?: number;
  expectedDeviceMemory?: 4 | 8 | 16;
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
  clearHostResolverCache?(): Promise<void>;
  closeAllConnections?(): Promise<void>;
  clearCodeCaches?(options: Record<string, unknown>): Promise<void>;
}

export interface IsolatedWindowDebuggerLike {
  isAttached(): boolean;
  attach(protocolVersion?: string): void;
  detach(): void;
  sendCommand(
    method: string,
    commandParams?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<unknown>;
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
  removeListener?(event: string, listener: (...args: unknown[]) => void): unknown;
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
  expectedHardwareConcurrency: number;
  expectedDeviceMemory: 4 | 8 | 16;
  observedTimeZone: string;
  observedTimezoneOffset: number;
  observedLanguage: string;
  observedUserAgent: string;
  observedUserAgentBrands: string[];
  observedWebdriver: boolean | null;
  observedHardwareConcurrency: number;
  observedDeviceMemory: number | null;
  observedWorkerTimeZone: string;
  observedWorkerLanguage: string;
  observedWorkerUserAgent: string;
  observedWorkerHardwareConcurrency: number;
  observedAudioDeterministic: boolean;
  observedBatteryLevel: number | null;
  observedBatteryCharging: boolean | null;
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
    getName?(): string;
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
  /** Optional lifecycle callback fired once whenever an opened isolated window closes or is destroyed. */
  onWindowClosed?: (profileId: string) => void;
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

const DEFAULT_CLEAN_CHROME_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
const DEFAULT_CHROME_FULL_VERSION = '134.0.0.0';

const HARDWARE_CONCURRENCY_BUCKETS = [4, 6, 8, 10, 12, 16] as const;
const DEVICE_MEMORY_BUCKETS: readonly (4 | 8 | 16)[] = [8, 16];

export interface ChromeUserAgentBrandVersion {
  brand: string;
  version: string;
}

export interface ChromeUserAgentMetadata {
  brands: ChromeUserAgentBrandVersion[];
  fullVersionList: ChromeUserAgentBrandVersion[];
  fullVersion: string;
  platform: 'macOS' | 'Windows' | 'Linux';
  platformVersion: string;
  architecture: 'arm' | 'x86';
  model: string;
  mobile: boolean;
  bitness: '64';
  wow64: boolean;
}

export interface ProfileHardwareProfile {
  hardwareConcurrency: number;
  deviceMemory: 4 | 8 | 16;
  noiseSeed: number;
}

export interface ProfileWebglIdentity {
  vendor: string;
  renderer: string;
}

const WEBGL_TEXT_REGEX = /^[A-Za-z0-9 ._,():/-]{2,128}$/;
const REALM_GUARD_TOKEN_REGEX = /^[0-9a-f]{32}$/i;

const SWIFTSHADER_WEBGL_IDENTITY: ProfileWebglIdentity = {
  vendor: 'Google Inc. (Google)',
  renderer:
    'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)',
};

const DARWIN_METAL_WEBGL_POOL: readonly ProfileWebglIdentity[] = [
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Max, Unspecified Version)',
  },
];

const DARWIN_OPENGL_WEBGL_POOL: readonly ProfileWebglIdentity[] = [
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, Apple M2 Pro, OpenGL 4.1)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, Apple M3, OpenGL 4.1)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)',
  },
  {
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, Apple M1 Pro, OpenGL 4.1)',
  },
];

const WIN32_D3D11_WEBGL_POOL: readonly ProfileWebglIdentity[] = [
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer:
      'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)',
  },
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer:
      'ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 (0x00002484) Direct3D11 vs_5_0 ps_5_0, D3D11)',
  },
  {
    vendor: 'Google Inc. (AMD)',
    renderer: 'ANGLE (AMD, AMD Radeon RX 7700 XT (0x0000747E) Direct3D11 vs_5_0 ps_5_0, D3D11)',
  },
  {
    vendor: 'Google Inc. (Intel)',
    renderer:
      'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)',
  },
  {
    vendor: 'Google Inc. (Intel)',
    renderer:
      'ANGLE (Intel, Intel(R) UHD Graphics 770 (0x00004680) Direct3D11 vs_5_0 ps_5_0, D3D11)',
  },
];

const WIN32_VULKAN_WEBGL_POOL: readonly ProfileWebglIdentity[] = [
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer: 'ANGLE (NVIDIA, Vulkan 1.3.277 (NVIDIA GeForce RTX 4060 (0x00002882)), NVIDIA)',
  },
  {
    vendor: 'Google Inc. (AMD)',
    renderer:
      'ANGLE (AMD, Vulkan 1.3.279 (AMD Radeon RX 7700 XT (0x0000747E)), AMD proprietary driver)',
  },
  {
    vendor: 'Google Inc. (Intel)',
    renderer:
      'ANGLE (Intel, Vulkan 1.3.280 (Intel(R) Iris(R) Xe Graphics (0x000046A6)), Intel Corporation)',
  },
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer: 'ANGLE (NVIDIA, Vulkan 1.3.277 (NVIDIA GeForce RTX 3070 (0x00002484)), NVIDIA)',
  },
];

const WIN32_OPENGL_WEBGL_POOL: readonly ProfileWebglIdentity[] = [
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060/PCIe/SSE2, OpenGL 4.5.0)',
  },
  {
    vendor: 'Google Inc. (AMD)',
    renderer: 'ANGLE (AMD, AMD Radeon RX 7700 XT, OpenGL 4.6.0)',
  },
  {
    vendor: 'Google Inc. (Intel)',
    renderer: 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics, OpenGL 4.6.0)',
  },
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)',
  },
];

const LINUX_VULKAN_WEBGL_POOL: readonly ProfileWebglIdentity[] = [
  {
    vendor: 'Google Inc. (Intel)',
    renderer:
      'ANGLE (Intel, Vulkan 1.3.274 (Intel(R) UHD Graphics 770 (ADL-S GT1)), Intel open-source Mesa driver)',
  },
  {
    vendor: 'Google Inc. (AMD)',
    renderer: 'ANGLE (AMD, Vulkan 1.3.274 (AMD Radeon RX 6700 XT (RADV NAVI22)), radv)',
  },
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer: 'ANGLE (NVIDIA, Vulkan 1.3.277 (NVIDIA GeForce RTX 4060), NVIDIA)',
  },
  {
    vendor: 'Google Inc. (Intel)',
    renderer:
      'ANGLE (Intel, Vulkan 1.3.274 (Intel(R) Iris(R) Xe Graphics (ADL GT2)), Intel open-source Mesa driver)',
  },
];

const LINUX_OPENGL_WEBGL_POOL: readonly ProfileWebglIdentity[] = [
  {
    vendor: 'Google Inc. (Intel)',
    renderer: 'ANGLE (Intel, Mesa Intel(R) UHD Graphics 770 (ADL-S GT1), OpenGL 4.6)',
  },
  {
    vendor: 'Google Inc. (AMD)',
    renderer: 'ANGLE (AMD, AMD Radeon RX 6700 XT (radeonsi, navi22, LLVM 17.0.6), OpenGL 4.6)',
  },
  {
    vendor: 'Google Inc. (NVIDIA)',
    renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.6.0)',
  },
  {
    vendor: 'Google Inc. (Intel)',
    renderer: 'ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics (ADL GT2), OpenGL 4.6)',
  },
];

export function buildChromeUserAgentMetadata(
  cleanUa: string,
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): ChromeUserAgentMetadata {
  const versionMatch = /Chrome\/(\d+\.\d+\.\d+\.\d+)/i.exec(cleanUa);
  const fullVersion = versionMatch?.[1] ?? DEFAULT_CHROME_FULL_VERSION;
  const major = fullVersion.split('.')[0] ?? '134';

  let metadataPlatform: 'macOS' | 'Windows' | 'Linux';
  let platformVersion: string;
  if (platform === 'darwin') {
    metadataPlatform = 'macOS';
    platformVersion = '15.0.0';
  } else if (platform === 'win32') {
    metadataPlatform = 'Windows';
    platformVersion = '15.0.0';
  } else {
    metadataPlatform = 'Linux';
    platformVersion = '6.8.0';
  }

  const normalizedArch = arch.trim().toLowerCase();
  const architecture: 'arm' | 'x86' =
    normalizedArch === 'arm64' || normalizedArch === 'arm' ? 'arm' : 'x86';

  return {
    brands: [
      { brand: 'Not/A)Brand', version: '99' },
      { brand: 'Chromium', version: major },
      { brand: 'Google Chrome', version: major },
    ],
    fullVersionList: [
      { brand: 'Not/A)Brand', version: '99.0.0.0' },
      { brand: 'Chromium', version: fullVersion },
      { brand: 'Google Chrome', version: fullVersion },
    ],
    fullVersion,
    platform: metadataPlatform,
    platformVersion,
    architecture,
    model: '',
    mobile: false,
    bitness: '64',
    wow64: false,
  };
}

export function deriveProfileHardwareProfile(machineId: string): ProfileHardwareProfile {
  const digest = crypto.createHash('sha256').update(machineId, 'utf8').digest();
  const hardwareConcurrency =
    HARDWARE_CONCURRENCY_BUCKETS[digest.readUInt32BE(0) % HARDWARE_CONCURRENCY_BUCKETS.length]!;
  const deviceMemory =
    DEVICE_MEMORY_BUCKETS[digest.readUInt32BE(4) % DEVICE_MEMORY_BUCKETS.length]!;
  const rawSeed = digest.readUInt32BE(8);
  const noiseSeed = rawSeed === 0 ? 1 : rawSeed;

  return {
    hardwareConcurrency,
    deviceMemory,
    noiseSeed,
  };
}

export function deriveProfileWebglIdentity(
  machineId: string,
  graphicsBackend: string,
  platform: NodeJS.Platform = process.platform,
): ProfileWebglIdentity {
  const normalizedBackend = graphicsBackend.trim().toLowerCase();
  if (normalizedBackend === 'swiftshader') {
    return { ...SWIFTSHADER_WEBGL_IDENTITY };
  }

  let pool: readonly ProfileWebglIdentity[];
  if (platform === 'darwin') {
    pool =
      normalizedBackend === 'angle-opengl' ? DARWIN_OPENGL_WEBGL_POOL : DARWIN_METAL_WEBGL_POOL;
  } else if (platform === 'win32') {
    if (normalizedBackend === 'angle-vulkan') {
      pool = WIN32_VULKAN_WEBGL_POOL;
    } else if (normalizedBackend === 'angle-opengl') {
      pool = WIN32_OPENGL_WEBGL_POOL;
    } else {
      pool = WIN32_D3D11_WEBGL_POOL;
    }
  } else {
    pool =
      normalizedBackend === 'angle-opengl' ? LINUX_OPENGL_WEBGL_POOL : LINUX_VULKAN_WEBGL_POOL;
  }

  const digest = crypto.createHash('sha256').update(machineId, 'utf8').digest();
  const selected = pool[digest.readUInt32BE(12) % pool.length]!;
  return {
    vendor: selected.vendor,
    renderer: selected.renderer,
  };
}

const ISOLATED_CHILD_TARGET_TYPES = new Set([
  'worker',
  'shared_worker',
  'service_worker',
  'iframe',
]);

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function sanitizeIsolatedUserAgent(rawUa: string, appName?: string): string {
  let cleaned = typeof rawUa === 'string' ? rawUa : '';
  cleaned = cleaned
    .replace(/\s*Electron\/[^\s]+/gi, '')
    .replace(/\s*claude-vm(?:-[a-z0-9._-]+)?\/[^\s]+/gi, '')
    .replace(/\s*claudedeck(?:-[a-z0-9._-]+)?\/[^\s]+/gi, '');

  const trimmedAppName = typeof appName === 'string' ? appName.trim() : '';
  if (trimmedAppName.length > 0) {
    cleaned = cleaned.replace(
      new RegExp(`\\s*${escapeRegExp(trimmedAppName)}\\/[^\\s]+`, 'gi'),
      '',
    );
    const compactAppName = trimmedAppName.replace(/\s+/g, '');
    if (compactAppName && compactAppName !== trimmedAppName) {
      cleaned = cleaned.replace(
        new RegExp(`\\s*${escapeRegExp(compactAppName)}\\/[^\\s]+`, 'gi'),
        '',
      );
    }
  }

  cleaned = cleaned.replace(/\s{2,}/g, ' ').trim();
  return cleaned.length > 0 ? cleaned : DEFAULT_CLEAN_CHROME_UA;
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

  if (parsed.protocol === 'blob:') {
    if (allowedSelfTestDataUrl !== null && /^blob:null\/[0-9a-f-]+$/i.test(trimmed)) {
      return true;
    }
    return isAllowedIsolatedHttpsUrl(parsed.pathname);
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

export interface IsolatedWorldScriptParams {
  screenWidth: number;
  screenHeight: number;
  pixelRatio: 1 | 2;
  webgl: WebGLPolicy;
  canvas: CanvasPolicy;
  browserLang: string;
  acceptLanguage: string;
  hardwareConcurrency?: number;
  deviceMemory?: 4 | 8 | 16 | 32;
  noiseSeed?: number;
  webglVendor?: string;
  webglRenderer?: string;
  realmGuardToken?: string;
}

export function buildIsolatedWorkerWorldScript(params: IsolatedWorldScriptParams): string {
  return buildIsolatedPageWorldScript(params);
}

export function buildIsolatedPageWorldScript(params: IsolatedWorldScriptParams): string {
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
  const hardwareConcurrency =
    typeof params.hardwareConcurrency === 'number' &&
    Number.isInteger(params.hardwareConcurrency) &&
    params.hardwareConcurrency >= 2 &&
    params.hardwareConcurrency <= 32
      ? params.hardwareConcurrency
      : 8;
  const deviceMemory: 4 | 8 | 16 | 32 =
    params.deviceMemory === 4 ||
    params.deviceMemory === 8 ||
    params.deviceMemory === 16 ||
    params.deviceMemory === 32
      ? params.deviceMemory
      : 8;
  const noiseSeed =
    typeof params.noiseSeed === 'number' &&
    Number.isInteger(params.noiseSeed) &&
    params.noiseSeed >= 1 &&
    params.noiseSeed <= 0xffffffff
      ? params.noiseSeed
      : 0;
  const webglVendor =
    typeof params.webglVendor === 'string' && WEBGL_TEXT_REGEX.test(params.webglVendor)
      ? params.webglVendor
      : null;
  const webglRenderer =
    typeof params.webglRenderer === 'string' && WEBGL_TEXT_REGEX.test(params.webglRenderer)
      ? params.webglRenderer
      : null;
  const realmGuardToken =
    typeof params.realmGuardToken === 'string' && REALM_GUARD_TOKEN_REGEX.test(params.realmGuardToken)
      ? params.realmGuardToken.toLowerCase()
      : crypto.randomBytes(16).toString('hex');

  const safeConfigLiteral = JSON.stringify({
    screenWidth,
    screenHeight,
    pixelRatio,
    disableWebgl,
    blockCanvasReadback,
    languages,
    hardwareConcurrency,
    deviceMemory,
    noiseSeed,
    webglVendor,
    webglRenderer,
    realmGuardToken,
  });

  return `(() => {
    'use strict';
    const cfg = Object.freeze(${safeConfigLiteral});
    const REALM_GUARD_SYM = Symbol.for(cfg.realmGuardToken);
    const SHARED_WM_SYM = Symbol.for('__cd_wm_' + cfg.realmGuardToken);
    let realmAlreadyPatched = false;
    try {
      const probeFn = function () {};
      probeFn[REALM_GUARD_SYM] = true;
      if (Function.prototype.toString.call(probeFn) === cfg.realmGuardToken) {
        realmAlreadyPatched = true;
      }
    } catch {}
    if (realmAlreadyPatched) {
      return;
    }

    const tryAcquireSharedWeakMap = (winCandidate) => {
      try {
        if (!winCandidate || winCandidate === window) return null;
        const candidateToString =
          winCandidate.Function &&
          winCandidate.Function.prototype &&
          winCandidate.Function.prototype.toString;
        if (typeof candidateToString !== 'function') return null;
        const probe = function () {};
        probe[SHARED_WM_SYM] = cfg.realmGuardToken;
        const shared = candidateToString.call(probe);
        if (
          shared instanceof WeakMap ||
          (shared &&
            typeof shared === 'object' &&
            typeof shared.get === 'function' &&
            typeof shared.set === 'function' &&
            typeof shared.has === 'function')
        ) {
          return shared;
        }
      } catch {}
      return null;
    };

    let sharedMaskedNativeFns = null;
    if (typeof window !== 'undefined' && window) {
      sharedMaskedNativeFns =
        tryAcquireSharedWeakMap(window.top) || tryAcquireSharedWeakMap(window.parent);
    }
    const maskedNativeFns = sharedMaskedNativeFns || new WeakMap();
    const wmHas = Function.prototype.call.bind(maskedNativeFns.has);
    const wmGet = Function.prototype.call.bind(maskedNativeFns.get);
    const wmSet = Function.prototype.call.bind(maskedNativeFns.set);
    const markAsNative = (fn, name, expectedLength) => {
      if (typeof fn !== 'function') return fn;
      const safeName = typeof name === 'string' ? name : '';
      try {
        Object.defineProperty(fn, 'name', {
          value: safeName,
          writable: false,
          enumerable: false,
          configurable: true,
        });
      } catch {}
      if (typeof expectedLength === 'number') {
        try {
          Object.defineProperty(fn, 'length', {
            value: expectedLength,
            writable: false,
            enumerable: false,
            configurable: true,
          });
        } catch {}
      }
      wmSet(maskedNativeFns, fn, 'function ' + safeName + '() { [native code] }');
      return fn;
    };

    const origFnToString = Function.prototype.toString;
    const patchedFnToString = {
      toString(...args) {
        if (typeof this !== 'function') {
          return Reflect.apply(origFnToString, this, args);
        }
        if (wmHas(maskedNativeFns, this)) {
          return wmGet(maskedNativeFns, this);
        }
        const nativeSource = Reflect.apply(origFnToString, this, args);
        if (nativeSource === 'function () {}') {
          const guardDesc = Reflect.getOwnPropertyDescriptor(this, REALM_GUARD_SYM);
          if (guardDesc && guardDesc.value === true) {
            return cfg.realmGuardToken;
          }
          const wmDesc = Reflect.getOwnPropertyDescriptor(this, SHARED_WM_SYM);
          if (wmDesc && wmDesc.value === cfg.realmGuardToken) {
            return maskedNativeFns;
          }
        }
        return nativeSource;
      },
    }.toString;
    markAsNative(patchedFnToString, 'toString', 0);
    try {
      Object.defineProperty(Function.prototype, 'toString', {
        value: patchedFnToString,
        writable: true,
        enumerable: false,
        configurable: true,
      });
    } catch {}

    const protoIsPrototypeOf = Function.prototype.call.bind(Object.prototype.isPrototypeOf);
    const safeDefine = (target, prop, getter, brandCheckCtor) => {
      if (!target) return;
      try {
        const enforceReceiverCheck =
          typeof brandCheckCtor === 'function' ||
          (Boolean(brandCheckCtor) &&
            (typeof window === 'undefined' || target !== window) &&
            typeof target === 'object');
        const nativeGetter = {
          [prop]() {
            if (enforceReceiverCheck) {
              if (
                typeof this !== 'object' ||
                this === null ||
                this === target ||
                !protoIsPrototypeOf(target, this) ||
                (typeof brandCheckCtor === 'function' && !(this instanceof brandCheckCtor))
              ) {
                throw new TypeError('Illegal invocation');
              }
            }
            return getter.call(this);
          },
        }[prop];
        markAsNative(nativeGetter, 'get ' + prop, 0);
        Object.defineProperty(target, prop, {
          get: nativeGetter,
          configurable: true,
          enumerable: true,
        });
      } catch {}
    };

    if (typeof window !== 'undefined' && window && window.screen) {
      const rawScreenProto = Object.getPrototypeOf(window.screen);
      const hasDedicatedScreenProto = Boolean(
        rawScreenProto &&
          rawScreenProto !== Object.prototype &&
          Object.getPrototypeOf(rawScreenProto) !== null,
      );
      const screenTarget = hasDedicatedScreenProto ? rawScreenProto : window.screen;
      const screenBrandCheck = hasDedicatedScreenProto
        ? typeof Screen === 'function' && window.screen instanceof Screen
          ? Screen
          : true
        : false;
      const isMacUserAgent = () => {
        try {
          const nav =
            typeof navigator !== 'undefined' && navigator ? navigator : window.navigator;
          const ua = nav && typeof nav.userAgent === 'string' ? nav.userAgent : '';
          return /Macintosh|Mac OS X/i.test(ua);
        } catch {
          return false;
        }
      };
      safeDefine(screenTarget, 'width', () => cfg.screenWidth, screenBrandCheck);
      safeDefine(screenTarget, 'height', () => cfg.screenHeight, screenBrandCheck);
      safeDefine(screenTarget, 'availLeft', () => 0, screenBrandCheck);
      safeDefine(screenTarget, 'availTop', () => (isMacUserAgent() ? 25 : 0), screenBrandCheck);
      safeDefine(screenTarget, 'availWidth', () => cfg.screenWidth, screenBrandCheck);
      safeDefine(
        screenTarget,
        'availHeight',
        () => (isMacUserAgent() ? Math.max(200, cfg.screenHeight - 25) : cfg.screenHeight),
        screenBrandCheck,
      );
      if (hasDedicatedScreenProto) {
        for (const key of ['width', 'height', 'availLeft', 'availTop', 'availWidth', 'availHeight']) {
          try {
            if (Object.prototype.hasOwnProperty.call(window.screen, key)) {
              delete window.screen[key];
            }
          } catch {}
        }
      }
      try {
        const dprDesc = Object.getOwnPropertyDescriptor(window, 'devicePixelRatio');
        if (!dprDesc || dprDesc.configurable !== false) {
          Object.defineProperty(window, 'devicePixelRatio', {
            value: cfg.pixelRatio,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        }
      } catch {}
      const defineWindowCoord = (prop, calcVal) => {
        try {
          const existingDesc = Object.getOwnPropertyDescriptor(window, prop);
          if (existingDesc && existingDesc.configurable === false) return;
          const coordGetter = {
            [prop]() {
              if (
                this == null ||
                (this !== window &&
                  (typeof Window === 'function' ? !(this instanceof Window) : true))
              ) {
                throw new TypeError('Illegal invocation');
              }
              return calcVal();
            },
          }[prop];
          const coordSetter = {
            [prop](val) {
              if (
                this == null ||
                (this !== window &&
                  (typeof Window === 'function' ? !(this instanceof Window) : true))
              ) {
                throw new TypeError('Illegal invocation');
              }
              Object.defineProperty(this, prop, {
                value: val,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            },
          }[prop];
          markAsNative(coordGetter, 'get ' + prop, 0);
          markAsNative(coordSetter, 'set ' + prop, 1);
          Object.defineProperty(window, prop, {
            get: coordGetter,
            set: coordSetter,
            enumerable: true,
            configurable: true,
          });
        } catch {}
      };
      defineWindowCoord('screenX', () => 0);
      defineWindowCoord('screenLeft', () => 0);
      defineWindowCoord('screenY', () => (isMacUserAgent() ? 25 : 0));
      defineWindowCoord('screenTop', () => (isMacUserAgent() ? 25 : 0));
    }

    const frozenLangs = Object.freeze(cfg.languages.slice());
    const primaryLang = frozenLangs[0] || 'en-US';
    const patchNavigatorLikeProto = (navProto, includeWebdriver, brandCtor) => {
      if (!navProto) return;
      safeDefine(navProto, 'language', () => primaryLang, brandCtor);
      safeDefine(navProto, 'languages', () => frozenLangs, brandCtor);
      if (includeWebdriver) {
        safeDefine(navProto, 'webdriver', () => false, brandCtor);
      } else if (Object.prototype.hasOwnProperty.call(navProto, 'webdriver')) {
        try {
          delete navProto.webdriver;
        } catch {}
      }
      safeDefine(navProto, 'hardwareConcurrency', () => cfg.hardwareConcurrency, brandCtor);
      safeDefine(navProto, 'deviceMemory', () => cfg.deviceMemory, brandCtor);
    };

    if (typeof Navigator !== 'undefined' && Navigator.prototype) {
      const navBrand =
        typeof navigator !== 'undefined' && navigator instanceof Navigator ? Navigator : true;
      patchNavigatorLikeProto(Navigator.prototype, true, navBrand);
      if (typeof Navigator.prototype.getBattery === 'function') {
        const hasBatteryCtor =
          typeof BatteryManager === 'function' && Boolean(BatteryManager.prototype);
        const backingEventTarget =
          typeof EventTarget === 'function'
            ? (() => {
                try {
                  return new EventTarget();
                } catch {
                  return null;
                }
              })()
            : null;
        const eventTargetProto =
          typeof EventTarget === 'function' && EventTarget.prototype
            ? EventTarget.prototype
            : Object.prototype;
        const batteryProto = hasBatteryCtor
          ? BatteryManager.prototype
          : Object.create(eventTargetProto);
        const syntheticBattery = Object.create(batteryProto);
        const batteryBrand = hasBatteryCtor ? BatteryManager : true;

        safeDefine(batteryProto, 'charging', () => true, batteryBrand);
        safeDefine(batteryProto, 'chargingTime', () => 0, batteryBrand);
        safeDefine(batteryProto, 'dischargingTime', () => Infinity, batteryBrand);
        safeDefine(batteryProto, 'level', () => 1, batteryBrand);

        const handlerStore = new WeakMap();
        const getHandlerMap = (inst) => {
          let map = handlerStore.get(inst);
          if (!map) {
            map = Object.create(null);
            handlerStore.set(inst, map);
          }
          return map;
        };
        for (const evProp of [
          'onchargingchange',
          'onchargingtimechange',
          'ondischargingtimechange',
          'onlevelchange',
        ]) {
          try {
            const evGetter = {
              [evProp]() {
                if (
                  typeof this !== 'object' ||
                  this === null ||
                  this === batteryProto ||
                  !protoIsPrototypeOf(batteryProto, this) ||
                  (hasBatteryCtor && !(this instanceof BatteryManager))
                ) {
                  throw new TypeError('Illegal invocation');
                }
                const map = handlerStore.get(this);
                return map && evProp in map ? map[evProp] : null;
              },
            }[evProp];
            const evSetter = {
              [evProp](val) {
                if (
                  typeof this !== 'object' ||
                  this === null ||
                  this === batteryProto ||
                  !protoIsPrototypeOf(batteryProto, this) ||
                  (hasBatteryCtor && !(this instanceof BatteryManager))
                ) {
                  throw new TypeError('Illegal invocation');
                }
                const map = getHandlerMap(this);
                map[evProp] =
                  typeof val === 'function' || (typeof val === 'object' && val !== null)
                    ? val
                    : null;
              },
            }[evProp];
            markAsNative(evGetter, 'get ' + evProp, 0);
            markAsNative(evSetter, 'set ' + evProp, 1);
            Object.defineProperty(batteryProto, evProp, {
              get: evGetter,
              set: evSetter,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        }

        const addEv = markAsNative(
          {
            addEventListener(type, listener, options) {
              if (
                typeof this !== 'object' ||
                this === null ||
                this === batteryProto ||
                !protoIsPrototypeOf(batteryProto, this)
              ) {
                throw new TypeError('Illegal invocation');
              }
              if (backingEventTarget && typeof type === 'string') {
                try {
                  return backingEventTarget.addEventListener(type, listener, options);
                } catch {}
              }
            },
          }.addEventListener,
          'addEventListener',
          2,
        );
        const remEv = markAsNative(
          {
            removeEventListener(type, listener, options) {
              if (
                typeof this !== 'object' ||
                this === null ||
                this === batteryProto ||
                !protoIsPrototypeOf(batteryProto, this)
              ) {
                throw new TypeError('Illegal invocation');
              }
              if (backingEventTarget && typeof type === 'string') {
                try {
                  return backingEventTarget.removeEventListener(type, listener, options);
                } catch {}
              }
            },
          }.removeEventListener,
          'removeEventListener',
          2,
        );
        const dispEv = markAsNative(
          {
            dispatchEvent(event) {
              if (
                typeof this !== 'object' ||
                this === null ||
                this === batteryProto ||
                !protoIsPrototypeOf(batteryProto, this)
              ) {
                throw new TypeError('Illegal invocation');
              }
              if (backingEventTarget && event && typeof event === 'object') {
                try {
                  return backingEventTarget.dispatchEvent(event);
                } catch {}
              }
              return false;
            },
          }.dispatchEvent,
          'dispatchEvent',
          1,
        );

        for (const [fnName, fnImpl] of [
          ['addEventListener', addEv],
          ['removeEventListener', remEv],
          ['dispatchEvent', dispEv],
        ]) {
          try {
            Object.defineProperty(batteryProto, fnName, {
              value: fnImpl,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        }

        const patchedGetBattery = {
          getBattery() {
            if (
              typeof this !== 'object' ||
              this === null ||
              this === Navigator.prototype ||
              !protoIsPrototypeOf(Navigator.prototype, this)
            ) {
              return Promise.reject(new TypeError('Illegal invocation'));
            }
            return Promise.resolve(syntheticBattery);
          },
        }.getBattery;
        markAsNative(patchedGetBattery, 'getBattery', 0);
        Navigator.prototype.getBattery = patchedGetBattery;
      }
    }

    if (typeof WorkerNavigator !== 'undefined' && WorkerNavigator.prototype) {
      const workerNavBrand =
        typeof navigator !== 'undefined' && navigator instanceof WorkerNavigator
          ? WorkerNavigator
          : true;
      patchNavigatorLikeProto(WorkerNavigator.prototype, false, workerNavBrand);
    } else if (
      typeof Navigator === 'undefined' &&
      typeof navigator !== 'undefined' &&
      navigator
    ) {
      const isWorkerGlobal =
        typeof DedicatedWorkerGlobalScope !== 'undefined' ||
        typeof SharedWorkerGlobalScope !== 'undefined' ||
        typeof ServiceWorkerGlobalScope !== 'undefined' ||
        (typeof window === 'undefined' && typeof importScripts === 'function');
      const fallbackNavProto = Object.getPrototypeOf(navigator);
      const hasDedicatedNavProto = Boolean(
        fallbackNavProto &&
          fallbackNavProto !== Object.prototype &&
          Object.getPrototypeOf(fallbackNavProto) !== null,
      );
      patchNavigatorLikeProto(
        hasDedicatedNavProto ? fallbackNavProto : navigator,
        !isWorkerGlobal,
        hasDedicatedNavProto,
      );
    }

    const deriveWebGpuAdapterInfo = () => {
      const v = (cfg.webglVendor || '').toLowerCase();
      const r = (cfg.webglRenderer || '').toLowerCase();
      let vendor = 'apple';
      let architecture = 'metal-3';
      let isFallbackAdapter = false;
      let subgroupMinSize = 4;
      let subgroupMaxSize = 64;
      if (v.includes('(google)') || r.includes('swiftshader')) {
        vendor = 'google';
        architecture = 'swiftshader';
        isFallbackAdapter = true;
        subgroupMinSize = 4;
        subgroupMaxSize = 128;
      } else if (v.includes('(nvidia)') || r.includes('nvidia')) {
        vendor = 'nvidia';
        architecture = r.includes('rtx 40') ? 'ada-lovelace' : 'ampere';
        subgroupMinSize = 32;
        subgroupMaxSize = 32;
      } else if (v.includes('(amd)') || r.includes('radeon') || r.includes('amd')) {
        vendor = 'amd';
        architecture = r.includes('rx 7') ? 'rdna-3' : 'rdna-2';
        subgroupMinSize = 32;
        subgroupMaxSize = 64;
      } else if (v.includes('(intel)') || r.includes('intel')) {
        vendor = 'intel';
        architecture = 'gen-12lp';
        subgroupMinSize = 8;
        subgroupMaxSize = 32;
      } else if (v.includes('(apple)') || r.includes('apple')) {
        vendor = 'apple';
        architecture = 'metal-3';
        subgroupMinSize = 4;
        subgroupMaxSize = 64;
      } else if (v) {
        vendor = 'generic';
        architecture = '';
        subgroupMinSize = 32;
        subgroupMaxSize = 32;
      }
      const hasGpuInfoProto =
        typeof GPUAdapterInfo !== 'undefined' && Boolean(GPUAdapterInfo.prototype);
      const infoProto = hasGpuInfoProto ? GPUAdapterInfo.prototype : Object.prototype;
      const infoObj = Object.create(infoProto);
      const infoTarget = hasGpuInfoProto ? GPUAdapterInfo.prototype : infoObj;
      const infoBrand = hasGpuInfoProto ? GPUAdapterInfo : false;
      safeDefine(infoTarget, 'vendor', () => vendor, infoBrand);
      safeDefine(infoTarget, 'architecture', () => architecture, infoBrand);
      safeDefine(infoTarget, 'device', () => '', infoBrand);
      safeDefine(infoTarget, 'description', () => '', infoBrand);
      safeDefine(infoTarget, 'subgroupMinSize', () => subgroupMinSize, infoBrand);
      safeDefine(infoTarget, 'subgroupMaxSize', () => subgroupMaxSize, infoBrand);
      safeDefine(infoTarget, 'isFallbackAdapter', () => isFallbackAdapter, infoBrand);
      return Object.freeze(infoObj);
    };

    const spoofedGpuInfo = cfg.disableWebgl ? null : deriveWebGpuAdapterInfo();
    const sanitizedAdapters = new WeakSet();
    const sanitizeGpuAdapter = (adapter) => {
      if (!adapter || typeof adapter !== 'object' || !spoofedGpuInfo) return adapter;
      if (sanitizedAdapters.has(adapter)) return adapter;
      sanitizedAdapters.add(adapter);
      if (typeof GPUAdapter !== 'undefined' && GPUAdapter.prototype && adapter instanceof GPUAdapter) {
        if (Object.prototype.hasOwnProperty.call(adapter, 'info')) {
          try {
            delete adapter.info;
          } catch {}
        }
        if (Object.prototype.hasOwnProperty.call(adapter, 'info')) {
          safeDefine(adapter, 'info', () => spoofedGpuInfo);
        }
      } else {
        safeDefine(adapter, 'info', () => spoofedGpuInfo);
      }
      if (
        typeof adapter.requestAdapterInfo === 'function' &&
        Object.prototype.hasOwnProperty.call(adapter, 'requestAdapterInfo')
      ) {
        const patchedReqInfo = {
          requestAdapterInfo() {
            return Promise.resolve(spoofedGpuInfo);
          },
        }.requestAdapterInfo;
        markAsNative(patchedReqInfo, 'requestAdapterInfo', 0);
        try {
          adapter.requestAdapterInfo = patchedReqInfo;
        } catch {}
      }
      return adapter;
    };

    if (!cfg.disableWebgl && spoofedGpuInfo && typeof GPUAdapter !== 'undefined' && GPUAdapter.prototype) {
      safeDefine(GPUAdapter.prototype, 'info', () => spoofedGpuInfo, GPUAdapter);
      if (typeof GPUAdapter.prototype.requestAdapterInfo === 'function') {
        const protoReqInfo = {
          requestAdapterInfo() {
            return Promise.resolve(spoofedGpuInfo);
          },
        }.requestAdapterInfo;
        markAsNative(protoReqInfo, 'requestAdapterInfo', 0);
        try {
          GPUAdapter.prototype.requestAdapterInfo = protoReqInfo;
        } catch {}
      }
    }

    if (!cfg.disableWebgl && spoofedGpuInfo && typeof GPUDevice !== 'undefined' && GPUDevice.prototype) {
      safeDefine(GPUDevice.prototype, 'adapterInfo', () => spoofedGpuInfo, GPUDevice);
    }

    let gpuPrototypePatched = false;
    if (typeof GPU !== 'undefined' && GPU.prototype && typeof GPU.prototype.requestAdapter === 'function') {
      const origProtoRequestAdapter = GPU.prototype.requestAdapter;
      const patchedProtoRequestAdapter = cfg.disableWebgl
        ? {
            requestAdapter() {
              return Promise.resolve(null);
            },
          }.requestAdapter
        : {
            requestAdapter(...args) {
              return Promise.resolve(origProtoRequestAdapter.apply(this, args)).then((adapter) =>
                sanitizeGpuAdapter(adapter),
              );
            },
          }.requestAdapter;
      markAsNative(patchedProtoRequestAdapter, 'requestAdapter', 0);
      try {
        GPU.prototype.requestAdapter = patchedProtoRequestAdapter;
        gpuPrototypePatched = true;
      } catch {}
    }

    const patchedGpuObjects = new WeakSet();
    const wrapGpuInstance = (gpuObj) => {
      if (!gpuObj || typeof gpuObj !== 'object') return gpuObj;
      if (patchedGpuObjects.has(gpuObj)) return gpuObj;
      patchedGpuObjects.add(gpuObj);
      if (
        typeof gpuObj.requestAdapter === 'function' &&
        (!gpuPrototypePatched || Object.prototype.hasOwnProperty.call(gpuObj, 'requestAdapter'))
      ) {
        const origInstanceReq = gpuObj.requestAdapter;
        const patchedInstanceReq = cfg.disableWebgl
          ? {
              requestAdapter() {
                return Promise.resolve(null);
              },
            }.requestAdapter
          : {
              requestAdapter(...args) {
                return Promise.resolve(origInstanceReq.apply(this, args)).then((adapter) =>
                  sanitizeGpuAdapter(adapter),
                );
              },
            }.requestAdapter;
        markAsNative(patchedInstanceReq, 'requestAdapter', 0);
        try {
          Object.defineProperty(gpuObj, 'requestAdapter', {
            value: patchedInstanceReq,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        } catch {}
      }
      return gpuObj;
    };

    const wrapNavigatorGpuProperty = (targetObj, isProtoTarget = false) => {
      if (!targetObj || !('gpu' in targetObj)) return;
      const desc = Object.getOwnPropertyDescriptor(targetObj, 'gpu');
      if (!desc) return;
      if (typeof desc.get === 'function') {
        const origGpuGetter = desc.get;
        safeDefine(
          targetObj,
          'gpu',
          function () {
            const rawGpu = origGpuGetter.call(this);
            return wrapGpuInstance(rawGpu);
          },
          isProtoTarget,
        );
      } else if (desc.value && typeof desc.value === 'object') {
        wrapGpuInstance(desc.value);
      }
    };

    if (typeof Navigator !== 'undefined' && Navigator.prototype) {
      wrapNavigatorGpuProperty(Navigator.prototype, true);
    }
    if (typeof WorkerNavigator !== 'undefined' && WorkerNavigator.prototype) {
      wrapNavigatorGpuProperty(WorkerNavigator.prototype, true);
    }
    if (typeof navigator !== 'undefined' && navigator) {
      if (Object.prototype.hasOwnProperty.call(navigator, 'gpu')) {
        wrapNavigatorGpuProperty(navigator, false);
      } else {
        const navProto = Object.getPrototypeOf(navigator);
        if (
          navProto &&
          navProto !== Object.prototype &&
          Object.getPrototypeOf(navProto) !== null &&
          (typeof Navigator === 'undefined' || navProto !== Navigator.prototype) &&
          (typeof WorkerNavigator === 'undefined' || navProto !== WorkerNavigator.prototype)
        ) {
          wrapNavigatorGpuProperty(navProto, true);
        }
      }
    }

    const origDocCreateElement =
      typeof document !== 'undefined' && document && typeof document.createElement === 'function'
        ? document.createElement
        : null;
    const origHtmlGetContext =
      typeof HTMLCanvasElement !== 'undefined' &&
      HTMLCanvasElement.prototype &&
      typeof HTMLCanvasElement.prototype.getContext === 'function'
        ? HTMLCanvasElement.prototype.getContext
        : null;
    const origToDataURL =
      typeof HTMLCanvasElement !== 'undefined' &&
      HTMLCanvasElement.prototype &&
      typeof HTMLCanvasElement.prototype.toDataURL === 'function'
        ? HTMLCanvasElement.prototype.toDataURL
        : null;
    const origToBlob =
      typeof HTMLCanvasElement !== 'undefined' &&
      HTMLCanvasElement.prototype &&
      typeof HTMLCanvasElement.prototype.toBlob === 'function'
        ? HTMLCanvasElement.prototype.toBlob
        : null;
    const origCtx2dGetImageData =
      typeof CanvasRenderingContext2D !== 'undefined' &&
      CanvasRenderingContext2D.prototype &&
      typeof CanvasRenderingContext2D.prototype.getImageData === 'function'
        ? CanvasRenderingContext2D.prototype.getImageData
        : null;
    const origCtx2dPutImageData =
      typeof CanvasRenderingContext2D !== 'undefined' &&
      CanvasRenderingContext2D.prototype &&
      typeof CanvasRenderingContext2D.prototype.putImageData === 'function'
        ? CanvasRenderingContext2D.prototype.putImageData
        : null;
    const origCtx2dDrawImage =
      typeof CanvasRenderingContext2D !== 'undefined' &&
      CanvasRenderingContext2D.prototype &&
      typeof CanvasRenderingContext2D.prototype.drawImage === 'function'
        ? CanvasRenderingContext2D.prototype.drawImage
        : null;

    const OrigOffscreenCanvas = typeof OffscreenCanvas === 'function' ? OffscreenCanvas : null;
    const origOffscreenGetContext =
      typeof OffscreenCanvas !== 'undefined' &&
      OffscreenCanvas.prototype &&
      typeof OffscreenCanvas.prototype.getContext === 'function'
        ? OffscreenCanvas.prototype.getContext
        : null;
    const origOffscreenConvertToBlob =
      typeof OffscreenCanvas !== 'undefined' &&
      OffscreenCanvas.prototype &&
      typeof OffscreenCanvas.prototype.convertToBlob === 'function'
        ? OffscreenCanvas.prototype.convertToBlob
        : null;
    const origOffscreenCtx2dGetImageData =
      typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
      OffscreenCanvasRenderingContext2D.prototype &&
      typeof OffscreenCanvasRenderingContext2D.prototype.getImageData === 'function'
        ? OffscreenCanvasRenderingContext2D.prototype.getImageData
        : null;
    const origOffscreenCtx2dPutImageData =
      typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
      OffscreenCanvasRenderingContext2D.prototype &&
      typeof OffscreenCanvasRenderingContext2D.prototype.putImageData === 'function'
        ? OffscreenCanvasRenderingContext2D.prototype.putImageData
        : null;
    const origOffscreenCtx2dDrawImage =
      typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
      OffscreenCanvasRenderingContext2D.prototype &&
      typeof OffscreenCanvasRenderingContext2D.prototype.drawImage === 'function'
        ? OffscreenCanvasRenderingContext2D.prototype.drawImage
        : null;

    const canvas2dContexts = new WeakMap();
    const isBlockedGpuContextType = (contextType) => {
      if (typeof contextType !== 'string') return false;
      const lower = contextType.toLowerCase();
      return (
        lower === 'webgl' ||
        lower === 'experimental-webgl' ||
        lower === 'webgl2' ||
        lower === 'experimental-webgl2' ||
        lower === 'webgpu'
      );
    };

    const shouldTrack2d = !cfg.blockCanvasReadback && cfg.noiseSeed > 0;
    if (cfg.disableWebgl || shouldTrack2d) {
      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype && origHtmlGetContext) {
        const patchedHtmlGetContext = {
          getContext(type, ...rest) {
            if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
              return null;
            }
            const ctx = origHtmlGetContext.call(this, type, ...rest);
            if (shouldTrack2d && ctx && typeof type === 'string' && type.toLowerCase() === '2d') {
              canvas2dContexts.set(this, ctx);
            }
            return ctx;
          },
        }.getContext;
        markAsNative(patchedHtmlGetContext, 'getContext', 1);
        HTMLCanvasElement.prototype.getContext = patchedHtmlGetContext;
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype && origOffscreenGetContext) {
        const patchedOffscreenGetContext = {
          getContext(type, ...rest) {
            if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
              return null;
            }
            const ctx = origOffscreenGetContext.call(this, type, ...rest);
            if (shouldTrack2d && ctx && typeof type === 'string' && type.toLowerCase() === '2d') {
              canvas2dContexts.set(this, ctx);
            }
            return ctx;
          },
        }.getContext;
        markAsNative(patchedOffscreenGetContext, 'getContext', 1);
        OffscreenCanvas.prototype.getContext = patchedOffscreenGetContext;
      }
    }

    if (!cfg.disableWebgl && cfg.webglVendor && cfg.webglRenderer) {
      const wrapWebglGetParameter = (ctor) => {
        if (!ctor || !ctor.prototype || typeof ctor.prototype.getParameter !== 'function') return;
        const origGetParameter = ctor.prototype.getParameter;
        const patchedGetParameter = {
          getParameter(...args) {
            const nativeVal = Reflect.apply(origGetParameter, this, args);
            const pname = args[0];
            if (pname === 0x9245 && nativeVal !== null && nativeVal !== undefined) {
              return cfg.webglVendor;
            }
            if (pname === 0x9246 && nativeVal !== null && nativeVal !== undefined) {
              return cfg.webglRenderer;
            }
            return nativeVal;
          },
        }.getParameter;
        markAsNative(patchedGetParameter, 'getParameter', 1);
        ctor.prototype.getParameter = patchedGetParameter;
      };
      wrapWebglGetParameter(
        typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : null,
      );
      wrapWebglGetParameter(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
    }

    const hashPixelCoord = (gx, gy, seed) => {
      let h = ((seed >>> 0) ^ Math.imul(gx | 0, 0x27d4eb2d) ^ Math.imul(gy | 0, 0x165667b1)) >>> 0;
      h = Math.imul(h ^ (h >>> 15), 0x85ebca6b) >>> 0;
      h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35) >>> 0;
      return (h ^ (h >>> 16)) >>> 0;
    };

    const perturbImageDataAtOrigin = (data, width, height, originX, originY, seed, flipY = false) => {
      if (!data || typeof data.length !== 'number' || data.length < 4 || !seed) {
        return;
      }
      const pixelCount = data.length >>> 2;
      const w = (width | 0) > 0 ? (width | 0) : pixelCount;
      const h = (height | 0) > 0 ? (height | 0) : Math.max(1, Math.floor(pixelCount / w));
      const ox = originX | 0;
      const oy = originY | 0;
      let idx = 0;
      for (let y = 0; y < h && idx < pixelCount; y += 1) {
        const gy = flipY ? ((oy + (h - 1 - y)) | 0) : ((oy + y) | 0);
        for (let x = 0; x < w && idx < pixelCount; x += 1, idx += 1) {
          const base = idx << 2;
          if (data[base + 3] === 0) {
            continue;
          }
          const hv = hashPixelCoord((ox + x) | 0, gy, seed);
          if ((hv & 3) !== 0) {
            continue;
          }
          const mask = ((hv >>> 2) % 7) + 1;
          if (mask & 1) data[base] = data[base] ^ 1;
          if (mask & 2) data[base + 1] = data[base + 1] ^ 1;
          if (mask & 4) data[base + 2] = data[base + 2] ^ 1;
        }
      }
    };

    const lastPboReadParams = new WeakMap();
    const viewTagOf = Function.prototype.call.bind(Object.prototype.toString);
    const isDataViewObj = (v) => Boolean(v && ArrayBuffer.isView(v) && viewTagOf(v) === '[object DataView]');
    const perturbWebglPixelView = (pixels, dstOffset, ox, oy, w, h, fmt, maxElemCount) => {
      if (
        !pixels ||
        !ArrayBuffer.isView(pixels) ||
        isDataViewObj(pixels) ||
        typeof pixels.length !== 'number' ||
        pixels.length === 0
      ) {
        return;
      }
      const safeOffset = Math.max(0, dstOffset | 0);
      const totalAvail = pixels.length - safeOffset;
      const avail =
        typeof maxElemCount === 'number' && maxElemCount > 0
          ? Math.min(totalAvail, maxElemCount | 0)
          : totalAvail;
      if (avail <= 0 || fmt === 0x1906) return;
      const channels =
        fmt === 0x1908
          ? 4
          : fmt === 0x1907
            ? 3
            : avail >= w * h * 4
              ? 4
              : avail >= w * h * 3
                ? 3
                : avail % 4 === 0 && avail >= 4
                  ? 4
                  : avail >= 3
                    ? 3
                    : 0;
      if (channels < 3) return;
      const pTag = viewTagOf(pixels);
      const isFloat = pTag === '[object Float32Array]' || pTag === '[object Float64Array]';
      const maxPixels = Math.min(w * h, Math.floor(avail / channels));
      let pIdx = 0;
      for (let y = 0; y < h && pIdx < maxPixels; y += 1) {
        const gy = (oy + y) | 0;
        for (let x = 0; x < w && pIdx < maxPixels; x += 1, pIdx += 1) {
          const base = safeOffset + pIdx * channels;
          if (channels === 4 && pixels[base + 3] === 0) {
            continue;
          }
          const hv = hashPixelCoord((ox + x) | 0, gy, cfg.noiseSeed);
          if ((hv & 3) !== 0) {
            continue;
          }
          const mask = ((hv >>> 2) % 7) + 1;
          if (isFloat) {
            const delta = ((hv & 4) === 0 ? 1 : -1) * 1e-6;
            if (mask & 1) pixels[base] = pixels[base] + delta;
            if (mask & 2) pixels[base + 1] = pixels[base + 1] + delta;
            if (mask & 4) pixels[base + 2] = pixels[base + 2] + delta;
          } else {
            if (mask & 1) pixels[base] = pixels[base] ^ 1;
            if (mask & 2) pixels[base + 1] = pixels[base + 1] ^ 1;
            if (mask & 4) pixels[base + 2] = pixels[base + 2] ^ 1;
          }
        }
      }
    };

    const wrapWebglReadPixels = (ctor) => {
      if (!ctor || !ctor.prototype || typeof ctor.prototype.readPixels !== 'function') return;
      const origReadPixels = ctor.prototype.readPixels;
      const patchedReadPixels = cfg.blockCanvasReadback
        ? {
            readPixels(...args) {
              const pixels = args[6];
              if (pixels && ArrayBuffer.isView(pixels) && typeof pixels.fill === 'function') {
                const dstOffset =
                  args.length >= 8 && typeof args[7] === 'number' ? Math.max(0, args[7] | 0) : 0;
                pixels.fill(0, dstOffset);
              }
            },
          }.readPixels
        : {
            readPixels(...args) {
              const ret = Reflect.apply(origReadPixels, this, args);
              if (cfg.noiseSeed <= 0) return ret;
              const ox = args[0] | 0;
              const oy = args[1] | 0;
              const w = Math.max(1, args[2] | 0);
              const h = Math.max(1, args[3] | 0);
              const fmt = args[4] | 0;
              const pixels = args[6];
              if (typeof pixels === 'number') {
                if (this && typeof this === 'object') {
                  lastPboReadParams.set(this, { ox, oy, w, h, fmt });
                }
                return ret;
              }
              const dstOffset =
                args.length >= 8 && typeof args[7] === 'number' ? Math.max(0, args[7] | 0) : 0;
              perturbWebglPixelView(pixels, dstOffset, ox, oy, w, h, fmt, 0);
              return ret;
            },
          }.readPixels;
      markAsNative(patchedReadPixels, 'readPixels', 7);
      ctor.prototype.readPixels = patchedReadPixels;
    };

    const wrapWebgl2GetBufferSubData = (ctor) => {
      if (!ctor || !ctor.prototype || typeof ctor.prototype.getBufferSubData !== 'function') return;
      const origGetBufferSubData = ctor.prototype.getBufferSubData;
      const patchedGetBufferSubData = {
        getBufferSubData(...args) {
          const target = args[0] | 0;
          if (target !== 0x88eb) {
            return Reflect.apply(origGetBufferSubData, this, args);
          }
          if (cfg.blockCanvasReadback) {
            const dstData = args[2];
            if (dstData && ArrayBuffer.isView(dstData)) {
              if (isDataViewObj(dstData)) {
                new Uint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength).fill(0);
              } else if (typeof dstData.fill === 'function') {
                const dstOffset =
                  args.length >= 4 && typeof args[3] === 'number' ? Math.max(0, args[3] >>> 0) : 0;
                const reqLen =
                  args.length >= 5 && typeof args[4] === 'number' && args[4] >>> 0 > 0
                    ? args[4] >>> 0
                    : dstData.length - dstOffset;
                const end = Math.min(dstData.length, dstOffset + Math.max(0, reqLen));
                if (dstOffset < end) {
                  dstData.fill(0, dstOffset, end);
                }
              }
            }
            return;
          }
          const ret = Reflect.apply(origGetBufferSubData, this, args);
          if (cfg.noiseSeed <= 0) return ret;
          const dstData = args[2];
          if (!dstData || !ArrayBuffer.isView(dstData)) return ret;
          const dstOffset =
            args.length >= 4 && typeof args[3] === 'number' ? Math.max(0, args[3] >>> 0) : 0;
          const reqLen =
            args.length >= 5 && typeof args[4] === 'number' && args[4] >>> 0 > 0
              ? args[4] >>> 0
              : 0;
          const pboMeta = this && typeof this === 'object' ? lastPboReadParams.get(this) : null;
          if (isDataViewObj(dstData)) {
            const byteView = new Uint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength);
            const fallbackPixels = Math.max(1, byteView.length >>> 2);
            perturbWebglPixelView(
              byteView,
              0,
              pboMeta ? pboMeta.ox : 0,
              pboMeta ? pboMeta.oy : 0,
              pboMeta ? pboMeta.w : fallbackPixels,
              pboMeta ? pboMeta.h : 1,
              pboMeta ? pboMeta.fmt : 0x1908,
              0,
            );
          } else {
            const availElems =
              reqLen > 0
                ? Math.min(dstData.length - dstOffset, reqLen)
                : dstData.length - dstOffset;
            const fallbackPixels = Math.max(1, Math.floor(Math.max(0, availElems) / 4));
            perturbWebglPixelView(
              dstData,
              dstOffset,
              pboMeta ? pboMeta.ox : 0,
              pboMeta ? pboMeta.oy : 0,
              pboMeta ? pboMeta.w : fallbackPixels,
              pboMeta ? pboMeta.h : 1,
              pboMeta ? pboMeta.fmt : 0x1908,
              reqLen,
            );
          }
          return ret;
        },
      }.getBufferSubData;
      markAsNative(patchedGetBufferSubData, 'getBufferSubData', 3);
      ctor.prototype.getBufferSubData = patchedGetBufferSubData;
    };

    if (cfg.blockCanvasReadback || cfg.noiseSeed > 0) {
      wrapWebglReadPixels(
        typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : null,
      );
      wrapWebglReadPixels(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
      wrapWebgl2GetBufferSubData(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
    }

    if (cfg.blockCanvasReadback) {
      const makeReadbackError = () =>
        typeof DOMException === 'function'
          ? new DOMException('Canvas readback is blocked by isolation policy.', 'SecurityError')
          : Object.assign(new Error('Canvas readback is blocked by isolation policy.'), {
              name: 'SecurityError',
            });

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        const blockedToDataURL = {
          toDataURL() {
            throw makeReadbackError();
          },
        }.toDataURL;
        const blockedToBlob = {
          toBlob() {
            throw makeReadbackError();
          },
        }.toBlob;
        markAsNative(blockedToDataURL, 'toDataURL', 0);
        markAsNative(blockedToBlob, 'toBlob', 1);
        HTMLCanvasElement.prototype.toDataURL = blockedToDataURL;
        HTMLCanvasElement.prototype.toBlob = blockedToBlob;
      }

      if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
        const blockedGetImageData = {
          getImageData() {
            throw makeReadbackError();
          },
        }.getImageData;
        markAsNative(blockedGetImageData, 'getImageData', 4);
        CanvasRenderingContext2D.prototype.getImageData = blockedGetImageData;
      }

      if (
        typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
        OffscreenCanvasRenderingContext2D.prototype
      ) {
        const blockedOffscreenGetImageData = {
          getImageData() {
            throw makeReadbackError();
          },
        }.getImageData;
        markAsNative(blockedOffscreenGetImageData, 'getImageData', 4);
        OffscreenCanvasRenderingContext2D.prototype.getImageData = blockedOffscreenGetImageData;
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype) {
        const blockedConvertToBlob = {
          convertToBlob() {
            return Promise.reject(makeReadbackError());
          },
        }.convertToBlob;
        markAsNative(blockedConvertToBlob, 'convertToBlob', 0);
        OffscreenCanvas.prototype.convertToBlob = blockedConvertToBlob;
      }
    } else if (cfg.noiseSeed > 0) {
      const wrap2dGetImageData = (ctor, origGetImg) => {
        if (!ctor || !ctor.prototype || typeof origGetImg !== 'function') return;
        const patchedGetImageData = {
          getImageData(sx, sy, sw, sh, ...rest) {
            const imageData =
              rest.length > 0
                ? origGetImg.call(this, sx, sy, sw, sh, ...rest)
                : origGetImg.call(this, sx, sy, sw, sh);
            if (imageData && imageData.data && imageData.data.length >= 4) {
              const w =
                (imageData.width | 0) > 0 ? (imageData.width | 0) : Math.abs(sw | 0);
              const h =
                (imageData.height | 0) > 0 ? (imageData.height | 0) : Math.abs(sh | 0);
              const ox = (sw | 0) < 0 ? ((sx | 0) + (sw | 0)) : (sx | 0);
              const oy = (sh | 0) < 0 ? ((sy | 0) + (sh | 0)) : (sy | 0);
              perturbImageDataAtOrigin(imageData.data, w, h, ox, oy, cfg.noiseSeed, false);
            }
            return imageData;
          },
        }.getImageData;
        markAsNative(patchedGetImageData, 'getImageData', 4);
        ctor.prototype.getImageData = patchedGetImageData;
      };

      wrap2dGetImageData(
        typeof CanvasRenderingContext2D !== 'undefined' ? CanvasRenderingContext2D : null,
        origCtx2dGetImageData,
      );
      wrap2dGetImageData(
        typeof OffscreenCanvasRenderingContext2D !== 'undefined'
          ? OffscreenCanvasRenderingContext2D
          : null,
        origOffscreenCtx2dGetImageData,
      );

      const clonePerturbedHtmlCanvas = (srcCanvas) => {
        if (
          !srcCanvas ||
          !origDocCreateElement ||
          !origHtmlGetContext ||
          !origCtx2dGetImageData ||
          !origCtx2dPutImageData ||
          typeof document === 'undefined' ||
          !document
        ) {
          return null;
        }
        const w = srcCanvas.width | 0;
        const h = srcCanvas.height | 0;
        if (w <= 0 || h <= 0) return null;
        const scratch = origDocCreateElement.call(document, 'canvas');
        if (!scratch) return null;
        scratch.width = w;
        scratch.height = h;
        const scratchCtx = origHtmlGetContext.call(scratch, '2d');
        if (!scratchCtx) return null;
        const knownSrcCtx = canvas2dContexts.get(srcCanvas);
        let imgData = null;
        if (knownSrcCtx) {
          imgData = origCtx2dGetImageData.call(knownSrcCtx, 0, 0, w, h);
        } else if (origCtx2dDrawImage) {
          origCtx2dDrawImage.call(scratchCtx, srcCanvas, 0, 0);
          imgData = origCtx2dGetImageData.call(scratchCtx, 0, 0, w, h);
        }
        if (!imgData || !imgData.data) return null;
        perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, !knownSrcCtx);
        origCtx2dPutImageData.call(scratchCtx, imgData, 0, 0);
        return scratch;
      };

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        if (origToDataURL) {
          const patchedToDataURL = {
            toDataURL(...args) {
              try {
                const scratch = clonePerturbedHtmlCanvas(this);
                if (scratch) {
                  return origToDataURL.apply(scratch, args);
                }
              } catch {}
              return origToDataURL.apply(this, args);
            },
          }.toDataURL;
          markAsNative(patchedToDataURL, 'toDataURL', 0);
          HTMLCanvasElement.prototype.toDataURL = patchedToDataURL;
        }
        if (origToBlob) {
          const patchedToBlob = {
            toBlob(...args) {
              try {
                const scratch = clonePerturbedHtmlCanvas(this);
                if (scratch) {
                  return origToBlob.apply(scratch, args);
                }
              } catch {}
              return origToBlob.apply(this, args);
            },
          }.toBlob;
          markAsNative(patchedToBlob, 'toBlob', 1);
          HTMLCanvasElement.prototype.toBlob = patchedToBlob;
        }
      }

      if (
        typeof OffscreenCanvas !== 'undefined' &&
        OffscreenCanvas.prototype &&
        origOffscreenConvertToBlob
      ) {
        const getImgFn = origOffscreenCtx2dGetImageData || origCtx2dGetImageData;
        const putImgFn = origOffscreenCtx2dPutImageData || origCtx2dPutImageData;
        const drawImgFn = origOffscreenCtx2dDrawImage || origCtx2dDrawImage;
        const clonePerturbedOffscreen = (srcOffscreen) => {
          if (
            !srcOffscreen ||
            !OrigOffscreenCanvas ||
            !origOffscreenGetContext ||
            !getImgFn ||
            !putImgFn
          ) {
            return null;
          }
          const w = srcOffscreen.width | 0;
          const h = srcOffscreen.height | 0;
          if (w <= 0 || h <= 0) return null;
          const scratch = new OrigOffscreenCanvas(w, h);
          const scratchCtx = origOffscreenGetContext.call(scratch, '2d');
          if (!scratchCtx) return null;
          const knownSrcCtx = canvas2dContexts.get(srcOffscreen);
          let imgData = null;
          if (knownSrcCtx) {
            imgData = getImgFn.call(knownSrcCtx, 0, 0, w, h);
          } else if (drawImgFn) {
            drawImgFn.call(scratchCtx, srcOffscreen, 0, 0);
            imgData = getImgFn.call(scratchCtx, 0, 0, w, h);
          }
          if (!imgData || !imgData.data) return null;
          perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, !knownSrcCtx);
          putImgFn.call(scratchCtx, imgData, 0, 0);
          return scratch;
        };

        const patchedConvertToBlob = {
          convertToBlob(...args) {
            try {
              const scratch = clonePerturbedOffscreen(this);
              if (scratch) {
                return origOffscreenConvertToBlob.apply(scratch, args);
              }
            } catch {}
            return origOffscreenConvertToBlob.apply(this, args);
          },
        }.convertToBlob;
        markAsNative(patchedConvertToBlob, 'convertToBlob', 0);
        OffscreenCanvas.prototype.convertToBlob = patchedConvertToBlob;
      }
    }

    if (cfg.noiseSeed > 0) {
      const objToString = Function.prototype.call.bind(Object.prototype.toString);
      const isFloat32View = (v) =>
        Boolean(v && ArrayBuffer.isView(v) && objToString(v) === '[object Float32Array]');
      if (
        typeof AudioBuffer !== 'undefined' &&
        AudioBuffer.prototype &&
        typeof AudioBuffer.prototype.getChannelData === 'function'
      ) {
        const origGetChannelData = AudioBuffer.prototype.getChannelData;
        const origCopyFromChannel =
          typeof AudioBuffer.prototype.copyFromChannel === 'function'
            ? AudioBuffer.prototype.copyFromChannel
            : null;
        const perturbedAudioBuffers = new WeakSet();
        const patchedGetChannelData = {
          getChannelData(...args) {
            const channelData = Reflect.apply(origGetChannelData, this, args);
            if (
              channelData &&
              typeof channelData.length === 'number' &&
              channelData.length > 0 &&
              !perturbedAudioBuffers.has(channelData)
            ) {
              const len = channelData.length;
              let hasNonZeroSample = false;
              for (let i = 0; i < len; i += 1) {
                const v = channelData[i];
                if (v !== 0 && Number.isFinite(v)) {
                  hasNonZeroSample = true;
                  break;
                }
              }
              if (hasNonZeroSample) {
                perturbedAudioBuffers.add(channelData);
                const channel = args[0] | 0;
                let s =
                  ((cfg.noiseSeed | 0) ^
                    Math.imul(channel + 1, 2654435761) ^
                    Math.imul(len | 0, 2246822519)) >>>
                  0;
                if (s === 0) {
                  s = 0x9e3779b9;
                }
                const nextRand = () => {
                  s = (s ^ (s << 13)) >>> 0;
                  s = (s ^ (s >>> 17)) >>> 0;
                  s = (s ^ (s << 5)) >>> 0;
                  return s;
                };
                const maxSamples = Math.min(len, 64);
                const stride = Math.max(1, Math.floor(len / maxSamples));
                let idx = 0;
                let count = 0;
                while (idx < len && count < maxSamples) {
                  const sample = channelData[idx];
                  if (sample !== 0 && Number.isFinite(sample)) {
                    const r = nextRand();
                    const sign = (r & 1) === 0 ? 1 : -1;
                    const mag = (2 + ((r >>> 1) % 8)) * 1e-7;
                    const nextSample = sample + sign * mag;
                    channelData[idx] =
                      nextSample > 1
                        ? sample - mag
                        : nextSample < -1
                          ? sample + mag
                          : nextSample;
                  }
                  count += 1;
                  idx += stride;
                }
              }
            }
            return channelData;
          },
        }.getChannelData;
        markAsNative(patchedGetChannelData, 'getChannelData', 1);
        AudioBuffer.prototype.getChannelData = patchedGetChannelData;

        if (origCopyFromChannel) {
          const patchedCopyFromChannel = {
            copyFromChannel(...args) {
              const ret = Reflect.apply(origCopyFromChannel, this, args);
              const destination = args[0];
              const channelNumber = args[1];
              const rawOffset =
                args.length >= 3 && args[2] !== undefined ? Number(args[2]) >>> 0 : 0;
              if (isFloat32View(destination) && destination.length > 0) {
                try {
                  const chData = patchedGetChannelData.call(this, channelNumber);
                  if (chData && rawOffset < chData.length) {
                    const copyCount = Math.min(destination.length, chData.length - rawOffset);
                    if (copyCount > 0) {
                      destination.set(chData.subarray(rawOffset, rawOffset + copyCount), 0);
                    }
                  }
                } catch {}
              }
              return ret;
            },
          }.copyFromChannel;
          markAsNative(patchedCopyFromChannel, 'copyFromChannel', 2);
          AudioBuffer.prototype.copyFromChannel = patchedCopyFromChannel;
        }
      }

      if (typeof AnalyserNode !== 'undefined' && AnalyserNode.prototype) {
        const perturbAnalyserArray = (arr, modeSalt) => {
          if (!isFloat32View(arr) || arr.length === 0) return;
          const len = arr.length;
          let s =
            ((cfg.noiseSeed | 0) ^
              Math.imul(modeSalt | 0, 2654435761) ^
              Math.imul(len | 0, 2246822519)) >>>
            0;
          if (s === 0) {
            s = 0x9e3779b9;
          }
          const nextRand = () => {
            s = (s ^ (s << 13)) >>> 0;
            s = (s ^ (s >>> 17)) >>> 0;
            s = (s ^ (s << 5)) >>> 0;
            return s;
          };
          const maxSamples = Math.min(len, 64);
          const stride = Math.max(1, Math.floor(len / maxSamples));
          let idx = 0;
          let count = 0;
          while (idx < len && count < maxSamples) {
            const sample = arr[idx];
            if (sample !== 0 && sample !== -Infinity && Number.isFinite(sample)) {
              const r = nextRand();
              const sign = (r & 1) === 0 ? 1 : -1;
              const scale = Math.abs(sample) > 1 ? Math.abs(sample) : 1;
              const mag = (2 + ((r >>> 1) % 8)) * 1e-7 * scale;
              arr[idx] = sample + sign * mag;
            }
            count += 1;
            idx += stride;
          }
        };

        if (typeof AnalyserNode.prototype.getFloatFrequencyData === 'function') {
          const origGetFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
          const patchedGetFloatFreq = {
            getFloatFrequencyData(...args) {
              const ret = Reflect.apply(origGetFloatFreq, this, args);
              perturbAnalyserArray(args[0], 11);
              return ret;
            },
          }.getFloatFrequencyData;
          markAsNative(patchedGetFloatFreq, 'getFloatFrequencyData', 1);
          AnalyserNode.prototype.getFloatFrequencyData = patchedGetFloatFreq;
        }

        if (typeof AnalyserNode.prototype.getFloatTimeDomainData === 'function') {
          const origGetFloatTime = AnalyserNode.prototype.getFloatTimeDomainData;
          const patchedGetFloatTime = {
            getFloatTimeDomainData(...args) {
              const ret = Reflect.apply(origGetFloatTime, this, args);
              perturbAnalyserArray(args[0], 23);
              return ret;
            },
          }.getFloatTimeDomainData;
          markAsNative(patchedGetFloatTime, 'getFloatTimeDomainData', 1);
          AnalyserNode.prototype.getFloatTimeDomainData = patchedGetFloatTime;
        }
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
  const hwSummary =
    params.expectedHardwareConcurrency !== undefined && params.expectedDeviceMemory !== undefined
      ? ` · ${params.expectedHardwareConcurrency}c/${params.expectedDeviceMemory}GB`
      : '';
  const safeScreen = escapeHtml(`${params.screenWidth} × ${params.screenHeight}${hwSummary}`);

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
  <title>Claude-VM Isolation Self-Test — ${safeProfileName}</title>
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
    <h1>Claude-VM Isolated Window Self-Test</h1>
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
          <td id="status-tz-offset"><span class="badge badge-info">PENDING</span></td>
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
        <tr>
          <td>WebDriver &amp; UA Cleanliness</td>
          <td><code>navigator.webdriver === false</code> &amp; clean Chromium UA/brands</td>
          <td><code id="obs-webdriver">Running...</code></td>
          <td id="status-webdriver"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>AudioContext Determinism</td>
          <td>Repeatable per-profile <code>AudioBuffer.getChannelData(0)</code></td>
          <td><code id="obs-audio">Running...</code></td>
          <td id="status-audio"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>Desktop Battery Normalization</td>
          <td><code>charging=true, level=1</code> (zero laptop battery leak)</td>
          <td><code id="obs-battery">Running...</code></td>
          <td id="status-battery"><span class="badge badge-info">PENDING</span></td>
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

      const rawTzOffset = new Date().getTimezoneOffset();
      const tzOffset = Object.is(rawTzOffset, -0) ? 0 : rawTzOffset;
      let tzOffsetPass = false;
      let tzOffsetDetail = 'getTimezoneOffset() = ' + tzOffset + ' min';
      try {
        const now = new Date();
        const fmt = Intl.DateTimeFormat('en-US', {
          timeZone: CFG.expectedTz,
          year: 'numeric',
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hourCycle: 'h23',
        });
        if (typeof fmt.formatToParts === 'function') {
          const parts = {};
          for (const part of fmt.formatToParts(now)) {
            if (part.type !== 'literal') {
              parts[part.type] = Number.parseInt(part.value, 10);
            }
          }
          const h = parts.hour === 24 ? 0 : parts.hour;
          const asUtcMs = Date.UTC(
            parts.year,
            parts.month - 1,
            parts.day,
            h,
            parts.minute,
            parts.second,
          );
          const nowSecMs = Math.floor(now.getTime() / 1000) * 1000;
          const expectedOffset = Math.round((nowSecMs - asUtcMs) / 60000);
          tzOffsetPass =
            Number.isFinite(expectedOffset) && Math.abs(tzOffset - expectedOffset) <= 1;
          tzOffsetDetail += ' (expected ' + expectedOffset + ' min for ' + CFG.expectedTz + ')';
        }
      } catch {}
      setRow('tz-offset', tzOffsetDetail, tzOffsetPass ? 'PASS' : 'FAIL');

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
          const gl =
            canvas.getContext('webgl') ||
            canvas.getContext('webgl2') ||
            canvas.getContext('experimental-webgl');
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

        let toDataUrlAllowed = false;
        let toDataUrlLength = 0;
        let toDataUrlErrName = '';
        try {
          const dataUrl = canvas.toDataURL('image/png');
          toDataUrlAllowed =
            typeof dataUrl === 'string' && dataUrl.startsWith('data:image/png;base64,');
          toDataUrlLength = typeof dataUrl === 'string' ? dataUrl.length : 0;
        } catch (err) {
          toDataUrlErrName = err && err.name ? err.name : 'SecurityError';
        }

        let getImageDataAllowed = false;
        let getImageDataErrName = '';
        if (ctx && typeof ctx.getImageData === 'function') {
          try {
            const imgData = ctx.getImageData(0, 0, 1, 1);
            getImageDataAllowed = Boolean(imgData && imgData.data && imgData.data.length >= 4);
          } catch (err) {
            getImageDataErrName = err && err.name ? err.name : 'SecurityError';
          }
        }

        if (CFG.canvasPolicy === 'block-readback') {
          const allBlocked = !toDataUrlAllowed && !getImageDataAllowed;
          setRow(
            'canvas',
            allBlocked
              ? 'Blocked (toDataURL:' +
                (toDataUrlErrName || 'blocked') +
                ', getImageData:' +
                (getImageDataErrName || 'blocked') +
                ')'
              : 'Readback leaked (toDataURL=' +
                toDataUrlAllowed +
                ', getImageData=' +
                getImageDataAllowed +
                ')',
            allBlocked ? 'PASS' : 'FAIL',
          );
        } else {
          setRow(
            'canvas',
            toDataUrlAllowed
              ? 'toDataURL readback allowed (' + toDataUrlLength + ' chars)'
              : 'Blocked (' + (toDataUrlErrName || 'Error') + ')',
            toDataUrlAllowed ? 'PASS' : 'FAIL',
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

      // 8. WebDriver & UA / Client Hints cleanliness check
      (() => {
        const wd = navigator.webdriver;
        const ua = typeof navigator.userAgent === 'string' ? navigator.userAgent : '';
        const uaData = navigator.userAgentData;
        const rawBrands = uaData && Array.isArray(uaData.brands) ? uaData.brands : [];
        const brands = rawBrands
          .map((item) => (item && typeof item.brand === 'string' ? item.brand : ''))
          .filter(Boolean);
        const uaLeaky = /Electron\\//i.test(ua) || /claudedeck/i.test(ua);
        const brandsLeaky = brands.some((b) => /Electron|claudedeck/i.test(b));
        const clean = wd === false && !uaLeaky && !brandsLeaky;
        setRow(
          'webdriver',
          'webdriver=' + String(wd) + (brands.length > 0 ? ' | brands=[' + brands.join(', ') + ']' : ''),
          clean ? 'PASS' : 'FAIL',
        );
      })();

      // 9. AudioContext deterministic buffer readback probe
      (() => {
        try {
          let buf = null;
          if (typeof AudioBuffer === 'function') {
            try {
              buf = new AudioBuffer({ length: 128, numberOfChannels: 1, sampleRate: 44100 });
            } catch {}
          }
          if (!buf && typeof OfflineAudioContext === 'function') {
            buf = new OfflineAudioContext(1, 128, 44100).createBuffer(1, 128, 44100);
          }
          if (!buf || typeof buf.getChannelData !== 'function') {
            setRow('audio', 'Web Audio API unavailable', 'PASS');
            return;
          }
          const seedCh = buf.getChannelData(0);
          let hasNonZero = false;
          for (let i = 0; i < seedCh.length; i += 1) {
            if (seedCh[i] !== 0) {
              hasNonZero = true;
              break;
            }
          }
          if (!hasNonZero) {
            for (let i = 0; i < seedCh.length; i += 1) {
              seedCh[i] = Math.sin((i + 1) * 0.125) * 0.25;
            }
          }
          const readChecksum = () => {
            const ch = buf.getChannelData(0);
            let sum = 0;
            for (let i = 0; i < ch.length; i += 1) {
              sum += ch[i] * (i + 1);
            }
            return { len: ch.length, sum };
          };
          const first = readChecksum();
          const second = readChecksum();
          const deterministic =
            first.len === 128 &&
            Number.isFinite(first.sum) &&
            first.sum !== 0 &&
            first.sum === second.sum;
          setRow(
            'audio',
            deterministic
              ? 'Deterministic checksum=' + first.sum.toExponential(4)
              : 'Non-deterministic checksum (' + first.sum + ' !== ' + second.sum + ')',
            deterministic ? 'PASS' : 'FAIL',
          );
        } catch (err) {
          setRow(
            'audio',
            'Error (' + (err && err.message ? err.message : 'unknown') + ')',
            'FAIL',
          );
        }
      })();

      // 10. Desktop Battery normalization probe
      (() => {
        if (typeof navigator.getBattery !== 'function') {
          setRow('battery', 'Battery API unavailable (0 battery leak)', 'PASS');
          return;
        }
        Promise.resolve(navigator.getBattery())
          .then((bat) => {
            const ok = Boolean(bat && bat.charging === true && bat.level === 1);
            setRow(
              'battery',
              'charging=' + String(bat && bat.charging) + ' | level=' + String(bat && bat.level),
              ok ? 'PASS' : 'FAIL',
            );
          })
          .catch(() => {
            setRow('battery', 'Battery API restricted (0 battery leak)', 'PASS');
          });
      })();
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
  expectedHardwareConcurrency: number;
  expectedDeviceMemory: 4 | 8 | 16;
  notifyClosedOnce: () => void;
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
  private readonly onWindowClosed?: (profileId: string) => void;
  private readonly windows = new Map<string, TrackedIsolatedWindow>();
  private readonly profileLocks = new Map<string, Promise<void>>();
  private closeAllGeneration = 0;

  constructor(options: IsolatedWindowManagerOptions = {}) {
    this.preloadPath =
      options.preloadPath ?? path.resolve(__dirname, '..', 'preload', 'isolated-window.cjs');
    this.customElectron = options.electronModule ?? null;
    this.showWindows = options.show ?? true;
    this.onWindowClosed = options.onWindowClosed;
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
      tracked.notifyClosedOnce();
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
        tracked.notifyClosedOnce();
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
    const hw = deriveProfileHardwareProfile(profile.fingerprint.machineId);
    const webglIdentity = deriveProfileWebglIdentity(
      profile.fingerprint.machineId,
      browserPolicy.graphicsBackend,
    );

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
              expectedHardwareConcurrency: hw.hardwareConcurrency,
              expectedDeviceMemory: hw.deviceMemory,
            }),
          )}`
        : null;
    const loadTargetUrl = selfTestDataUrl ?? resolvedTarget;

    const openGeneration = this.closeAllGeneration;
    const assertGenerationActive = (winToCleanup?: IsolatedBrowserWindowLike): void => {
      if (this.closeAllGeneration === openGeneration) {
        return;
      }
      if (winToCleanup) {
        const current = this.windows.get(profile.id);
        if (current && current.window === winToCleanup) {
          this.windows.delete(profile.id);
        }
        if (!winToCleanup.isDestroyed()) {
          winToCleanup.destroy();
        }
        detachDebuggerSafely(winToCleanup);
      }
      throw new Error(
        `Aborted opening isolated window for "${profile.name}": closeAll() was invoked while opening.`,
      );
    };

    return this.runExclusiveForProfile(profile.id, async () => {
      assertGenerationActive();

      // Close any prior isolated window for this profile so new proxy/CDP/fingerprint settings always apply cleanly.
      if (this.windows.has(profile.id)) {
        await this.closeWindowUnlocked(profile.id);
      }
      assertGenerationActive();

      const electron = await this.getElectron();
      assertGenerationActive();

      const partition = `persist:claudedeck-p-${profile.id}`;
      const ses = electron.session.fromPartition(partition);

      const proxyRules = `http=http://127.0.0.1:${proxyPort};https=http://127.0.0.1:${proxyPort};socks=socks5://127.0.0.1:${proxyPort}`;
      await ses.setProxy({
        mode: 'fixed_servers',
        proxyRules,
        proxyBypassRules: '<-loopback>',
      });
      assertGenerationActive();

      // Block geolocation, camera, mic, notifications, and all permission leaks.
      ses.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
      if (typeof ses.setPermissionCheckHandler === 'function') {
        ses.setPermissionCheckHandler(() => false);
      }
      const rawUa = typeof ses.getUserAgent === 'function' ? ses.getUserAgent() : '';
      const cleanUa = sanitizeIsolatedUserAgent(rawUa, electron.app?.getName?.());
      const userAgentMetadata = buildChromeUserAgentMetadata(cleanUa);
      if (typeof ses.setUserAgent === 'function') {
        ses.setUserAgent(cleanUa, alignedGeo.acceptLanguage);
      }

      // Block loopback, private, and non-HTTPS/non-WSS subresources & iframes at the session level.
      // Only allow the exact generated selfTestDataUrl when target === 'self-test', plus public https:/wss:.
      ses.webRequest?.onBeforeRequest((details, callback) => {
        const allowed = isAllowedIsolatedRequestUrl(details.url, selfTestDataUrl);
        callback({ cancel: !allowed });
      });

      const realmGuardToken = crypto.randomBytes(16).toString('hex');
      const fpPayload = {
        screenWidth: display.screenWidth,
        screenHeight: display.screenHeight,
        pixelRatio: display.pixelRatio,
        webgl: browserPolicy.webgl,
        canvas: browserPolicy.canvas,
        browserLang: alignedGeo.browserLang,
        acceptLanguage: alignedGeo.acceptLanguage,
        hardwareConcurrency: hw.hardwareConcurrency,
        deviceMemory: hw.deviceMemory,
        noiseSeed: hw.noiseSeed,
        webglVendor: webglIdentity.vendor,
        webglRenderer: webglIdentity.renderer,
        realmGuardToken,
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

      const worldScriptParams: IsolatedWorldScriptParams = {
        screenWidth: display.screenWidth,
        screenHeight: display.screenHeight,
        pixelRatio: display.pixelRatio,
        webgl: browserPolicy.webgl,
        canvas: browserPolicy.canvas,
        browserLang: alignedGeo.browserLang,
        acceptLanguage: alignedGeo.acceptLanguage,
        hardwareConcurrency: hw.hardwareConcurrency,
        deviceMemory: hw.deviceMemory,
        noiseSeed: hw.noiseSeed,
        webglVendor: webglIdentity.vendor,
        webglRenderer: webglIdentity.renderer,
        realmGuardToken,
      };
      const pageWorldScript = buildIsolatedPageWorldScript(worldScriptParams);
      const workerWorldScript = buildIsolatedWorkerWorldScript(worldScriptParams);

      let openSucceeded = false;
      let closeNotified = false;
      const notifyClosedOnce = (): void => {
        if (!openSucceeded || closeNotified) {
          return;
        }
        closeNotified = true;
        try {
          this.onWindowClosed?.(profile.id);
        } catch {
          // Never allow listener errors to disrupt window teardown
        }
      };

      let cdpOverridesApplied = false;
      try {
        // Electron 35+ requires an initialized Blink renderer frame before CDP Emulation commands
        // resolve; loading strictly local about:blank commits the renderer with zero network I/O.
        if (typeof win.webContents.loadURL === 'function') {
          await win.webContents.loadURL('about:blank');
        }
        assertGenerationActive(win);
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
          notifyClosedOnce();
        });
        // Propagate TZ, Locale, and clean UA overrides into every Web Worker / SharedWorker / ServiceWorker / OOPIF target.
        const workerChildSessions = new Set<string>();
        win.webContents.debugger.on?.(
          'message',
          (_event, method, params, maybeSessionId) => {
            const rec =
              typeof params === 'object' && params !== null && !Array.isArray(params)
                ? (params as Record<string, unknown>)
                : null;

            if (method === 'Target.detachedFromTarget') {
              const detachedSessionId =
                typeof rec?.sessionId === 'string'
                  ? rec.sessionId
                  : typeof maybeSessionId === 'string'
                    ? maybeSessionId
                    : '';
              if (detachedSessionId) {
                workerChildSessions.delete(detachedSessionId);
              }
              return;
            }

            if (method === 'Runtime.executionContextCreated') {
              const eventSessionId =
                typeof maybeSessionId === 'string' && maybeSessionId.length > 0
                  ? maybeSessionId
                  : typeof rec?.sessionId === 'string'
                    ? rec.sessionId
                    : '';
              if (!eventSessionId || !workerChildSessions.has(eventSessionId)) {
                return;
              }
              const ctx =
                typeof rec?.context === 'object' &&
                rec.context !== null &&
                !Array.isArray(rec.context)
                  ? (rec.context as Record<string, unknown>)
                  : null;
              const contextId = typeof ctx?.id === 'number' ? ctx.id : undefined;
              if (!win.isDestroyed() && win.webContents.debugger.isAttached()) {
                void win.webContents.debugger
                  .sendCommand(
                    'Runtime.evaluate',
                    {
                      expression: workerWorldScript,
                      silent: true,
                      ...(contextId !== undefined ? { contextId } : {}),
                    },
                    eventSessionId,
                  )
                  .catch(() => undefined);
              }
              return;
            }

            if (method !== 'Target.attachedToTarget') {
              return;
            }
            const childSessionId = typeof rec?.sessionId === 'string' ? rec.sessionId : '';
            if (!childSessionId) {
              return;
            }
            const targetInfo =
              typeof rec?.targetInfo === 'object' &&
              rec.targetInfo !== null &&
              !Array.isArray(rec.targetInfo)
                ? (rec.targetInfo as Record<string, unknown>)
                : null;
            const targetType = typeof targetInfo?.type === 'string' ? targetInfo.type : '';
            const isWorkerTarget =
              targetType === 'worker' ||
              targetType === 'shared_worker' ||
              targetType === 'service_worker';
            if (isWorkerTarget) {
              workerChildSessions.add(childSessionId);
            }

            void (async () => {
              try {
                if (
                  !win.isDestroyed() &&
                  win.webContents.debugger.isAttached() &&
                  ISOLATED_CHILD_TARGET_TYPES.has(targetType)
                ) {
                  await win.webContents.debugger
                    .sendCommand(
                      'Emulation.setTimezoneOverride',
                      { timezoneId: alignedGeo.tz },
                      childSessionId,
                    )
                    .catch(() => undefined);
                  await win.webContents.debugger
                    .sendCommand(
                      'Emulation.setLocaleOverride',
                      { locale: alignedGeo.browserLang },
                      childSessionId,
                    )
                    .catch(() => undefined);
                  await win.webContents.debugger
                    .sendCommand(
                      'Emulation.setUserAgentOverride',
                      {
                        userAgent: cleanUa,
                        acceptLanguage: alignedGeo.acceptLanguage,
                        userAgentMetadata,
                      },
                      childSessionId,
                    )
                    .catch(() => undefined);
                  await win.webContents.debugger
                    .sendCommand(
                      'Emulation.setHardwareConcurrencyOverride',
                      { hardwareConcurrency: hw.hardwareConcurrency },
                      childSessionId,
                    )
                    .catch(() => undefined);
                  if (isWorkerTarget) {
                    await win.webContents.debugger
                      .sendCommand(
                        'Target.setAutoAttach',
                        {
                          autoAttach: true,
                          waitForDebuggerOnStart: true,
                          flatten: true,
                        },
                        childSessionId,
                      )
                      .catch(() => undefined);
                    await win.webContents.debugger
                      .sendCommand('Runtime.enable', {}, childSessionId)
                      .catch(() => undefined);
                    await win.webContents.debugger
                      .sendCommand(
                        'Runtime.evaluate',
                        {
                          expression: workerWorldScript,
                          silent: true,
                        },
                        childSessionId,
                      )
                      .catch(() => undefined);
                  } else if (targetType === 'iframe') {
                    await win.webContents.debugger
                      .sendCommand('Network.enable', {}, childSessionId)
                      .catch(() => undefined);
                    await win.webContents.debugger
                      .sendCommand(
                        'Network.setExtraHTTPHeaders',
                        { headers: { 'Accept-Language': alignedGeo.acceptLanguage } },
                        childSessionId,
                      )
                      .catch(() => undefined);
                    await win.webContents.debugger
                      .sendCommand(
                        'Emulation.setDeviceMetricsOverride',
                        {
                          width: 0,
                          height: 0,
                          deviceScaleFactor: display.pixelRatio,
                          mobile: false,
                          screenWidth: display.screenWidth,
                          screenHeight: display.screenHeight,
                        },
                        childSessionId,
                      )
                      .catch(() => undefined);
                    await win.webContents.debugger
                      .sendCommand('Page.enable', {}, childSessionId)
                      .catch(() => undefined);
                    await win.webContents.debugger
                      .sendCommand(
                        'Page.addScriptToEvaluateOnNewDocument',
                        { source: pageWorldScript },
                        childSessionId,
                      )
                      .catch(() => undefined);
                    await win.webContents.debugger
                      .sendCommand(
                        'Target.setAutoAttach',
                        {
                          autoAttach: true,
                          waitForDebuggerOnStart: true,
                          flatten: true,
                        },
                        childSessionId,
                      )
                      .catch(() => undefined);
                  }
                }
              } finally {
                if (!win.isDestroyed() && win.webContents.debugger.isAttached()) {
                  await win.webContents.debugger
                    .sendCommand('Runtime.runIfWaitingForDebugger', {}, childSessionId)
                    .catch(() => undefined);
                }
              }
            })();
          },
        );

        await win.webContents.debugger.sendCommand('Emulation.setTimezoneOverride', {
          timezoneId: alignedGeo.tz,
        });
        await win.webContents.debugger.sendCommand('Emulation.setLocaleOverride', {
          locale: alignedGeo.browserLang,
        });
        await win.webContents.debugger.sendCommand('Emulation.setUserAgentOverride', {
          userAgent: cleanUa,
          acceptLanguage: alignedGeo.acceptLanguage,
          userAgentMetadata,
        });
        await win.webContents.debugger.sendCommand('Emulation.setHardwareConcurrencyOverride', {
          hardwareConcurrency: hw.hardwareConcurrency,
        });
        await win.webContents.debugger.sendCommand('Network.enable');
        await win.webContents.debugger.sendCommand('Network.setExtraHTTPHeaders', {
          headers: { 'Accept-Language': alignedGeo.acceptLanguage },
        });
        await win.webContents.debugger.sendCommand('Emulation.setDeviceMetricsOverride', {
          width: 0,
          height: 0,
          deviceScaleFactor: display.pixelRatio,
          mobile: false,
          screenWidth: display.screenWidth,
          screenHeight: display.screenHeight,
        });
        await win.webContents.debugger.sendCommand('Page.enable');
        await win.webContents.debugger.sendCommand('Page.addScriptToEvaluateOnNewDocument', {
          source: pageWorldScript,
        });
        await win.webContents.debugger.sendCommand('Target.setAutoAttach', {
          autoAttach: true,
          waitForDebuggerOnStart: true,
          flatten: true,
        });
        assertGenerationActive(win);
        cdpOverridesApplied = true;
      } catch (err) {
        if (!win.isDestroyed()) {
          win.destroy();
        }
        detachDebuggerSafely(win);
        if (this.closeAllGeneration !== openGeneration) {
          throw err;
        }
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
        expectedHardwareConcurrency: hw.hardwareConcurrency,
        expectedDeviceMemory: hw.deviceMemory,
        notifyClosedOnce,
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
        notifyClosedOnce();
      });

      try {
        await win.loadURL(loadTargetUrl);
        assertGenerationActive(win);
        openSucceeded = true;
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
      if (typeof ses.clearHostResolverCache === 'function') {
        await ses.clearHostResolverCache();
      }
      if (typeof ses.closeAllConnections === 'function') {
        await ses.closeAllConnections();
      }
      if (typeof ses.clearCodeCaches === 'function') {
        await ses.clearCodeCaches({});
      }
    });
  }

  public async closeAll(): Promise<void> {
    this.closeAllGeneration += 1;
    const openIds = Array.from(
      new Set([...this.windows.keys(), ...this.profileLocks.keys()]),
    );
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
    ): Promise<void> => {
      if (entry.window.isDestroyed() || !entry.window.webContents.debugger.isAttached()) {
        return;
      }
      await entry.window.webContents.debugger.sendCommand('Emulation.setDeviceMetricsOverride', {
        width: 0,
        height: 0,
        deviceScaleFactor: entry.pixelRatio,
        mobile: false,
        screenWidth: entry.info.screenWidth,
        screenHeight: entry.info.screenHeight,
      });
    };

    await Promise.all([
      syncTiledDeviceMetrics(leftEntry),
      syncTiledDeviceMetrics(rightEntry),
    ]);

    if (this.showWindows) {
      if (!leftEntry.window.isDestroyed()) {
        leftEntry.window.show();
      }
      if (!rightEntry.window.isDestroyed()) {
        rightEntry.window.show();
      }
    }

    return [{ ...leftEntry.info }, { ...rightEntry.info }];
  }

  public listOpen(): IsolatedWindowInfo[] {
    const results: IsolatedWindowInfo[] = [];
    for (const [profileId, tracked] of this.windows.entries()) {
      if (tracked.window.isDestroyed()) {
        this.windows.delete(profileId);
        tracked.notifyClosedOnce();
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
    const isBundledBuild =
      Boolean(electron?.app?.isPackaged) ||
      (Boolean(process.versions.electron) && !process.defaultApp);
    if (isBundledBuild) {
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
      const asyncProbeDeadline = Date.now() + 2500;
      while (Date.now() < asyncProbeDeadline) {
        const webrtcEl = document.getElementById('status-webrtc');
        const batteryEl = document.getElementById('status-battery');
        const webrtcReady =
          !webrtcEl || (webrtcEl.textContent && webrtcEl.textContent.trim() !== 'PENDING');
        const batteryReady =
          !batteryEl || (batteryEl.textContent && batteryEl.textContent.trim() !== 'PENDING');
        if (webrtcReady && batteryReady) {
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 40));
      }
      const statusPairs = [
        ['tz', 'status-tz'],
        ['tzOffset', 'status-tz-offset'],
        ['locale', 'status-locale'],
        ['screen', 'status-screen'],
        ['webgl', 'status-webgl'],
        ['canvas', 'status-canvas'],
        ['webrtc', 'status-webrtc'],
        ['ipc', 'status-ipc'],
        ['webdriver', 'status-webdriver'],
        ['audio', 'status-audio'],
        ['battery', 'status-battery'],
      ];
      const selfTestStatuses = {};
      for (const [key, domId] of statusPairs) {
        const el = document.getElementById(domId);
        if (el && typeof el.textContent === 'string') {
          selfTestStatuses[key] = el.textContent.trim();
        }
      }

      const rawTzOffset = new Date().getTimezoneOffset();
      const observedTimezoneOffset = Object.is(rawTzOffset, -0) ? 0 : rawTzOffset;

      let observedAudioDeterministic = false;
      try {
        let buf = null;
        if (typeof AudioBuffer === 'function') {
          try {
            buf = new AudioBuffer({ length: 128, numberOfChannels: 1, sampleRate: 44100 });
          } catch {}
        }
        if (!buf && typeof OfflineAudioContext === 'function') {
          buf = new OfflineAudioContext(1, 128, 44100).createBuffer(1, 128, 44100);
        }
        if (buf && typeof buf.getChannelData === 'function') {
          const seedCh = buf.getChannelData(0);
          let hasNonZero = false;
          for (let i = 0; i < seedCh.length; i += 1) {
            if (seedCh[i] !== 0) {
              hasNonZero = true;
              break;
            }
          }
          if (!hasNonZero) {
            for (let i = 0; i < seedCh.length; i += 1) {
              seedCh[i] = Math.sin((i + 1) * 0.125) * 0.25;
            }
          }
          const calcSum = () => {
            const ch = buf.getChannelData(0);
            let sum = 0;
            for (let i = 0; i < ch.length; i += 1) {
              sum += ch[i] * (i + 1);
            }
            return { len: ch.length, sum };
          };
          const r1 = calcSum();
          const r2 = calcSum();
          observedAudioDeterministic =
            r1.len === 128 && Number.isFinite(r1.sum) && r1.sum !== 0 && r1.sum === r2.sum;
        }
      } catch {}

      let observedBatteryLevel = null;
      let observedBatteryCharging = null;
      if (typeof navigator.getBattery === 'function') {
        try {
          const bat = await navigator.getBattery();
          if (bat && typeof bat === 'object') {
            observedBatteryLevel = typeof bat.level === 'number' ? bat.level : null;
            observedBatteryCharging = typeof bat.charging === 'boolean' ? bat.charging : null;
          }
        } catch {}
      }

      const workerProbe = await new Promise((resolve) => {
        if (typeof Worker !== 'function' || typeof Blob !== 'function' || typeof URL === 'undefined') {
          resolve({ tz: '', language: '', userAgent: '', hardwareConcurrency: 0 });
          return;
        }
        const workerCode =
          "self.postMessage({" +
          "tz: (Intl.DateTimeFormat().resolvedOptions().timeZone || '')," +
          "language: (self.navigator && self.navigator.language ? self.navigator.language : '')," +
          "userAgent: (self.navigator && self.navigator.userAgent ? self.navigator.userAgent : '')," +
          "hardwareConcurrency: (self.navigator && typeof self.navigator.hardwareConcurrency === 'number' ? self.navigator.hardwareConcurrency : 0)" +
          "});";
        let workerUrl = null;
        let worker = null;
        let finished = false;
        const done = (payload) => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          try { if (worker) worker.terminate(); } catch {}
          try { if (workerUrl) URL.revokeObjectURL(workerUrl); } catch {}
          resolve(payload);
        };
        const timer = setTimeout(() => {
          done({ tz: 'TIMEOUT', language: '', userAgent: '', hardwareConcurrency: 0 });
        }, 3000);
        try {
          workerUrl = URL.createObjectURL(new Blob([workerCode], { type: 'application/javascript' }));
          worker = new Worker(workerUrl);
          worker.onmessage = (ev) => {
            done(ev && ev.data && typeof ev.data === 'object' ? ev.data : { tz: '', language: '', userAgent: '', hardwareConcurrency: 0 });
          };
          worker.onerror = (ev) => {
            done({ tz: 'WORKER_ERROR:' + (ev && ev.message ? ev.message : 'unknown'), language: '', userAgent: '', hardwareConcurrency: 0 });
          };
        } catch (err) {
          done({ tz: 'WORKER_EXCEPTION:' + (err && err.message ? err.message : String(err)), language: '', userAgent: '', hardwareConcurrency: 0 });
        }
      });

      const observedUserAgentBrands =
        navigator.userAgentData && Array.isArray(navigator.userAgentData.brands)
          ? navigator.userAgentData.brands
              .map((item) => (item && typeof item.brand === 'string' ? item.brand : ''))
              .filter(Boolean)
          : [];

      return {
        observedTimeZone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
        observedTimezoneOffset,
        observedLanguage: navigator.language || '',
        observedUserAgent: navigator.userAgent || '',
        observedUserAgentBrands,
        observedWebdriver: typeof navigator.webdriver === 'boolean' ? navigator.webdriver : null,
        observedHardwareConcurrency:
          typeof navigator.hardwareConcurrency === 'number' ? navigator.hardwareConcurrency : 0,
        observedDeviceMemory:
          typeof navigator.deviceMemory === 'number' ? navigator.deviceMemory : null,
        observedWorkerTimeZone: typeof workerProbe.tz === 'string' ? workerProbe.tz : '',
        observedWorkerLanguage: typeof workerProbe.language === 'string' ? workerProbe.language : '',
        observedWorkerUserAgent: typeof workerProbe.userAgent === 'string' ? workerProbe.userAgent : '',
        observedWorkerHardwareConcurrency:
          typeof workerProbe.hardwareConcurrency === 'number' ? workerProbe.hardwareConcurrency : 0,
        observedAudioDeterministic,
        observedBatteryLevel,
        observedBatteryCharging,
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
    let observedUserAgentBrands = Array.isArray(record.observedUserAgentBrands)
      ? record.observedUserAgentBrands.filter((item): item is string => typeof item === 'string')
      : [];
    let observedBatteryLevel =
      typeof record.observedBatteryLevel === 'number' ? record.observedBatteryLevel : null;
    let observedBatteryCharging =
      typeof record.observedBatteryCharging === 'boolean' ? record.observedBatteryCharging : null;

    // `navigator.userAgentData` and `navigator.getBattery` are [SecureContext] in Chromium WebIDL,
    // so `data:text/html` (opaque origin) hides them even when CDP/preload hooks are active.
    // When running the non-packaged smoke probe, verify them on a zero-network CDP-fulfilled https:// origin.
    if (
      (observedUserAgentBrands.length === 0 ||
        observedBatteryLevel === null ||
        observedBatteryCharging === null) &&
      wc.debugger.isAttached() &&
      typeof wc.debugger.on === 'function'
    ) {
      const probeUrl = 'https://claudedeck-uadata-probe.invalid/';
      const previousCurrentUrl = entry.info.currentUrl;
      let fetchActive = true;
      const onFetchMessage = (_event: unknown, method: unknown, params: unknown): void => {
        if (!fetchActive || method !== 'Fetch.requestPaused') {
          return;
        }
        const rec =
          typeof params === 'object' && params !== null && !Array.isArray(params)
            ? (params as Record<string, unknown>)
            : null;
        const requestId = typeof rec?.requestId === 'string' ? rec.requestId : '';
        const req =
          typeof rec?.request === 'object' && rec.request !== null && !Array.isArray(rec.request)
            ? (rec.request as Record<string, unknown>)
            : null;
        const reqUrl = typeof req?.url === 'string' ? req.url : '';
        if (!requestId || !reqUrl.startsWith(probeUrl)) {
          return;
        }
        void wc.debugger
          .sendCommand('Fetch.fulfillRequest', {
            requestId,
            responseCode: 200,
            responseHeaders: [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
            body: Buffer.from('<!doctype html><title>UA Probe</title>', 'utf8').toString('base64'),
          })
          .catch(() => undefined);
      };

      wc.debugger.on('message', onFetchMessage);
      try {
        await wc.debugger.sendCommand('Fetch.enable', {
          patterns: [{ urlPattern: `${probeUrl}*` }],
        });
        await entry.window.loadURL(probeUrl);
        const secureContextProbe = await wc.executeJavaScript(
          `(async () => {
            const brands =
              window.isSecureContext && navigator.userAgentData && Array.isArray(navigator.userAgentData.brands)
                ? navigator.userAgentData.brands
                    .map((item) => (item && typeof item.brand === 'string' ? item.brand : ''))
                    .filter(Boolean)
                : [];
            let batteryLevel = null;
            let batteryCharging = null;
            if (typeof navigator.getBattery === 'function') {
              try {
                const bat = await navigator.getBattery();
                if (bat && typeof bat === 'object') {
                  batteryLevel = typeof bat.level === 'number' ? bat.level : null;
                  batteryCharging = typeof bat.charging === 'boolean' ? bat.charging : null;
                }
              } catch {}
            }
            return { brands, batteryLevel, batteryCharging };
          })()`,
          false,
        );
        if (
          typeof secureContextProbe === 'object' &&
          secureContextProbe !== null &&
          !Array.isArray(secureContextProbe)
        ) {
          const probeRec = secureContextProbe as Record<string, unknown>;
          if (observedUserAgentBrands.length === 0 && Array.isArray(probeRec.brands)) {
            observedUserAgentBrands = probeRec.brands.filter(
              (item): item is string => typeof item === 'string',
            );
          }
          if (observedBatteryLevel === null && typeof probeRec.batteryLevel === 'number') {
            observedBatteryLevel = probeRec.batteryLevel;
          }
          if (observedBatteryCharging === null && typeof probeRec.batteryCharging === 'boolean') {
            observedBatteryCharging = probeRec.batteryCharging;
          }
        }
      } finally {
        fetchActive = false;
        wc.debugger.removeListener?.('message', onFetchMessage);
        entry.info = { ...entry.info, currentUrl: previousCurrentUrl };
        await wc.debugger.sendCommand('Fetch.disable').catch(() => undefined);
      }
    }

    return {
      expectedHardwareConcurrency: entry.expectedHardwareConcurrency,
      expectedDeviceMemory: entry.expectedDeviceMemory,
      observedTimeZone: typeof record.observedTimeZone === 'string' ? record.observedTimeZone : '',
      observedTimezoneOffset:
        typeof record.observedTimezoneOffset === 'number'
          ? record.observedTimezoneOffset
          : Number.NaN,
      observedLanguage: typeof record.observedLanguage === 'string' ? record.observedLanguage : '',
      observedUserAgent: typeof record.observedUserAgent === 'string' ? record.observedUserAgent : '',
      observedUserAgentBrands,
      observedWebdriver:
        typeof record.observedWebdriver === 'boolean' ? record.observedWebdriver : null,
      observedHardwareConcurrency:
        typeof record.observedHardwareConcurrency === 'number'
          ? record.observedHardwareConcurrency
          : 0,
      observedDeviceMemory:
        typeof record.observedDeviceMemory === 'number' ? record.observedDeviceMemory : null,
      observedWorkerTimeZone:
        typeof record.observedWorkerTimeZone === 'string' ? record.observedWorkerTimeZone : '',
      observedWorkerLanguage:
        typeof record.observedWorkerLanguage === 'string' ? record.observedWorkerLanguage : '',
      observedWorkerUserAgent:
        typeof record.observedWorkerUserAgent === 'string' ? record.observedWorkerUserAgent : '',
      observedWorkerHardwareConcurrency:
        typeof record.observedWorkerHardwareConcurrency === 'number'
          ? record.observedWorkerHardwareConcurrency
          : 0,
      observedAudioDeterministic: Boolean(record.observedAudioDeterministic),
      observedBatteryLevel,
      observedBatteryCharging,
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
      entry.notifyClosedOnce();
      return null;
    }
    return entry;
  }
}
