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

export function buildIsolatedPageWorldScript(params: {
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
      safeDefine(Navigator.prototype, 'webdriver', () => false);
      safeDefine(Navigator.prototype, 'hardwareConcurrency', () => cfg.hardwareConcurrency);
      safeDefine(Navigator.prototype, 'deviceMemory', () => cfg.deviceMemory);
      if (
        typeof Navigator.prototype.getBattery === 'function' &&
        Navigator.prototype.getBattery.name !== 'patchedGetBattery'
      ) {
        const syntheticBattery = Object.freeze({
          charging: true,
          chargingTime: 0,
          dischargingTime: Infinity,
          level: 1,
          onchargingchange: null,
          onchargingtimechange: null,
          ondischargingtimechange: null,
          onlevelchange: null,
          addEventListener() {},
          removeEventListener() {},
          dispatchEvent() {
            return false;
          },
        });
        Navigator.prototype.getBattery = function patchedGetBattery() {
          return Promise.resolve(syntheticBattery);
        };
      }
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
    } else if (cfg.webglVendor && cfg.webglRenderer) {
      const wrapWebglGetParameter = (ctor) => {
        if (!ctor || !ctor.prototype) return;
        const origGetParameter = ctor.prototype.getParameter;
        if (
          typeof origGetParameter !== 'function' ||
          origGetParameter.name === 'patchedGetParameter'
        ) {
          return;
        }
        ctor.prototype.getParameter = function patchedGetParameter(pname) {
          if (pname === 0x9245) return cfg.webglVendor;
          if (pname === 0x9246) return cfg.webglRenderer;
          return origGetParameter.call(this, pname);
        };
      };
      wrapWebglGetParameter(
        typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : null,
      );
      wrapWebglGetParameter(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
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
    } else if (cfg.noiseSeed > 0) {
      if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
        const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
        if (typeof origGetImageData === 'function') {
          CanvasRenderingContext2D.prototype.getImageData = function patchedGetImageData(
            sx,
            sy,
            sw,
            sh,
            ...rest
          ) {
            const imageData =
              rest.length > 0
                ? origGetImageData.call(this, sx, sy, sw, sh, ...rest)
                : origGetImageData.call(this, sx, sy, sw, sh);
            if (imageData && imageData.data && imageData.data.length >= 4) {
              const data = imageData.data;
              const pixelCount = data.length >>> 2;
              let s =
                ((cfg.noiseSeed | 0) ^
                  Math.imul(sx | 0, 73856093) ^
                  Math.imul(sy | 0, 19349663) ^
                  Math.imul(sw | 0, 83492791) ^
                  Math.imul(sh | 0, 2654435761)) >>>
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
              const maxPerturbations = Math.min(pixelCount, 16);
              const stride = Math.max(1, Math.floor(pixelCount / maxPerturbations));
              let p = 0;
              let perturbed = 0;
              while (p < pixelCount && perturbed < maxPerturbations) {
                const base = p * 4;
                if (data[base + 3] === 0) {
                  p += 1;
                  continue;
                }
                const r = nextRand();
                data[base] = (data[base] & 0xfe) | (r & 1);
                data[base + 1] = (data[base + 1] & 0xfe) | ((r >>> 1) & 1);
                data[base + 2] = (data[base + 2] & 0xfe) | ((r >>> 2) & 1);
                perturbed += 1;
                p += stride;
              }
            }
            return imageData;
          };
        }
      }
    }

    if (cfg.noiseSeed > 0) {
      if (
        typeof AudioBuffer !== 'undefined' &&
        AudioBuffer.prototype &&
        typeof AudioBuffer.prototype.getChannelData === 'function' &&
        AudioBuffer.prototype.getChannelData.name !== 'patchedGetChannelData'
      ) {
        const origGetChannelData = AudioBuffer.prototype.getChannelData;
        const perturbedAudioBuffers = new WeakSet();
        AudioBuffer.prototype.getChannelData = function patchedGetChannelData(channel) {
          const channelData = origGetChannelData.call(this, channel);
          if (
            channelData &&
            typeof channelData.length === 'number' &&
            channelData.length > 0 &&
            !perturbedAudioBuffers.has(channelData)
          ) {
            perturbedAudioBuffers.add(channelData);
            const len = channelData.length;
            let s =
              ((cfg.noiseSeed | 0) ^
                Math.imul((channel | 0) + 1, 2654435761) ^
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
              if (Number.isFinite(sample)) {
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
          return channelData;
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
  private closeAllGeneration = 0;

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
        hardwareConcurrency: hw.hardwareConcurrency,
        deviceMemory: hw.deviceMemory,
        noiseSeed: hw.noiseSeed,
        webglVendor: webglIdentity.vendor,
        webglRenderer: webglIdentity.renderer,
      });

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
        });
        // Propagate TZ, Locale, and clean UA overrides into every Web Worker / SharedWorker / ServiceWorker / OOPIF target.
        win.webContents.debugger.on?.('message', (_event, method, params) => {
          if (method !== 'Target.attachedToTarget') {
            return;
          }
          const rec =
            typeof params === 'object' && params !== null && !Array.isArray(params)
              ? (params as Record<string, unknown>)
              : null;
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
                if (targetType === 'iframe') {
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
        });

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
        assertGenerationActive(win);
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
            r1.len === 128 && Number.isFinite(r1.sum) && r1.sum === r2.sum;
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
      return null;
    }
    return entry;
  }
}
