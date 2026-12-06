import crypto from 'node:crypto';
import fs from 'node:fs';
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
  resolveEffectiveDisplayScale,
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
  /** Host Electron userData directory used to clean up uninstantiated Partitions without materializing empty sessions. */
  userDataDir?: string;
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
  formFactors: string[];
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

const GREASEY_BRAND_CHARS = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'] as const;
const GREASEY_BRAND_VERSIONS = ['8', '99', '24'] as const;
const BRAND_ORDER_PERMUTATIONS: readonly (readonly [number, number, number])[] = [
  [0, 1, 2],
  [0, 2, 1],
  [1, 0, 2],
  [1, 2, 0],
  [2, 0, 1],
  [2, 1, 0],
];

export function resolveIsolatedNavigatorPlatform(
  platform: NodeJS.Platform = process.platform,
): 'MacIntel' | 'Win32' | 'Linux x86_64' {
  if (platform === 'darwin') {
    return 'MacIntel';
  }
  if (platform === 'win32') {
    return 'Win32';
  }
  return 'Linux x86_64';
}

export function buildChromeUserAgentMetadata(
  cleanUa: string,
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
  webglRenderer?: string | null,
): ChromeUserAgentMetadata {
  const versionMatch = /Chrome\/(\d+\.\d+\.\d+\.\d+)/i.exec(cleanUa);
  const fullVersion = versionMatch?.[1] ?? DEFAULT_CHROME_FULL_VERSION;
  const major = fullVersion.split('.')[0] ?? '134';
  const seed = Math.max(0, Number.parseInt(major, 10) || 134);

  const greaseChar1 = GREASEY_BRAND_CHARS[seed % GREASEY_BRAND_CHARS.length]!;
  const greaseChar2 = GREASEY_BRAND_CHARS[(seed + 1) % GREASEY_BRAND_CHARS.length]!;
  const greaseBrand = `Not${greaseChar1}A${greaseChar2}Brand`;
  const greaseMajor = GREASEY_BRAND_VERSIONS[seed % GREASEY_BRAND_VERSIONS.length]!;
  const greaseFullVersion = `${greaseMajor}.0.0.0`;
  const order = BRAND_ORDER_PERMUTATIONS[seed % BRAND_ORDER_PERMUTATIONS.length]!;

  const baseBrands: [
    ChromeUserAgentBrandVersion,
    ChromeUserAgentBrandVersion,
    ChromeUserAgentBrandVersion,
  ] = [
    { brand: greaseBrand, version: greaseMajor },
    { brand: 'Chromium', version: major },
    { brand: 'Google Chrome', version: major },
  ];
  const baseFullVersionList: [
    ChromeUserAgentBrandVersion,
    ChromeUserAgentBrandVersion,
    ChromeUserAgentBrandVersion,
  ] = [
    { brand: greaseBrand, version: greaseFullVersion },
    { brand: 'Chromium', version: fullVersion },
    { brand: 'Google Chrome', version: fullVersion },
  ];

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
  const hasAppleSiliconWebgl =
    platform === 'darwin' &&
    typeof webglRenderer === 'string' &&
    /\bApple M\d/i.test(webglRenderer);
  const architecture: 'arm' | 'x86' =
    hasAppleSiliconWebgl || normalizedArch === 'arm64' || normalizedArch === 'arm'
      ? 'arm'
      : 'x86';

  return {
    brands: order.map((idx) => baseBrands[idx]!),
    fullVersionList: order.map((idx) => baseFullVersionList[idx]!),
    fullVersion,
    platform: metadataPlatform,
    platformVersion,
    architecture,
    model: '',
    mobile: false,
    bitness: '64',
    wow64: false,
    formFactors: ['Desktop'],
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

  cleaned = cleaned
    .replace(/\bChrome\/(\d+)\.\d+\.\d+\.\d+/gi, 'Chrome/$1.0.0.0')
    .replace(/\s{2,}/g, ' ')
    .trim();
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
    ? Math.min(2400, Math.max(600, params.screenHeight))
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

    const tryAcquireSharedWeakMap = (winCandidate) => {
      try {
        if (!winCandidate || (typeof window !== 'undefined' && winCandidate === window)) return null;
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
    const patchedRealms = new WeakSet();

    const frozenLangs = Object.freeze(cfg.languages.slice());
    const primaryLang = frozenLangs[0] || 'en-US';
    const primaryBaseLang = primaryLang.split('-')[0].toLowerCase();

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

    const normalizeCanvasContextType = (rawType) => {
      if (typeof rawType !== 'string') return null;
      const lower = rawType.toLowerCase();
      if (lower === '2d') return '2d';
      if (lower === 'webgl' || lower === 'experimental-webgl') return 'webgl';
      if (lower === 'webgl2' || lower === 'experimental-webgl2') return 'webgl2';
      if (lower === 'bitmaprenderer') return 'bitmaprenderer';
      return null;
    };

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

    const TAINTED_TODATAURL_MSG =
      "Failed to execute 'toDataURL' on 'HTMLCanvasElement': Tainted canvases may not be exported.";
    const TAINTED_TOBLOB_MSG =
      "Failed to execute 'toBlob' on 'HTMLCanvasElement': Tainted canvases may not be exported.";
    const TAINTED_GETIMAGEDATA_2D_MSG =
      "Failed to execute 'getImageData' on 'CanvasRenderingContext2D': The canvas has been tainted by cross-origin data.";
    const TAINTED_GETIMAGEDATA_OFFSCREEN_MSG =
      "Failed to execute 'getImageData' on 'OffscreenCanvasRenderingContext2D': The canvas has been tainted by cross-origin data.";
    const TAINTED_CONVERTTOBLOB_MSG =
      "Failed to execute 'convertToBlob' on 'OffscreenCanvas': Tainted OffscreenCanvases may not be exported.";
    const TAINTED_VIDEOFRAME_MSG =
      "Failed to construct 'VideoFrame': Tainted canvases may not be exported.";

    const layoutSeed =
      (cfg.noiseSeed >>> 0) || ((cfg.screenWidth * 31 + cfg.screenHeight * 17) >>> 0) || 1;
    const macDockOffset = 52 + (((layoutSeed >>> 4) % 5) * 4);
    const chromeToolbarHeight = 82 + (layoutSeed % 7);

    const patchRealm = (G) => {
      if (!G || (typeof G !== 'object' && typeof G !== 'function')) {
        return;
      }
      if (patchedRealms.has(G)) {
        return;
      }

      let RObject;
      let RFunction;
      try {
        RObject = G.Object || Object;
        RFunction = G.Function || Function;
        if (!RFunction || !RFunction.prototype || typeof RFunction.prototype.toString !== 'function') {
          return;
        }
      } catch {
        return;
      }

      let realmAlreadyPatched = false;
      try {
        const probeFn = function () {};
        probeFn[REALM_GUARD_SYM] = true;
        if (RFunction.prototype.toString.call(probeFn) === cfg.realmGuardToken) {
          realmAlreadyPatched = true;
        }
      } catch {}
      patchedRealms.add(G);
      if (realmAlreadyPatched) {
        return;
      }

      const RError = G.Error || Error;
      const RTypeError = G.TypeError || TypeError;
      const RDOMException = G.DOMException;
      const RPromise = G.Promise || Promise;
      const RArrayBuffer = G.ArrayBuffer || ArrayBuffer;
      const RUint8Array = G.Uint8Array || Uint8Array;
      const win =
        typeof G.window !== 'undefined' && G.window
          ? G.window
          : G && typeof G.screen === 'object' && G.screen !== null
            ? G
            : null;
      if (win && win !== G) {
        patchedRealms.add(win);
      }

      const captureStack =
        typeof RError === 'function' && typeof RError.captureStackTrace === 'function'
          ? RError.captureStackTrace.bind(RError)
          : typeof Error === 'function' && typeof Error.captureStackTrace === 'function'
            ? Error.captureStackTrace.bind(Error)
            : null;
      const scrubStack = (err, wrapperFn) => {
        if (err && typeof err === 'object' && captureStack && typeof wrapperFn === 'function') {
          try {
            captureStack(err, wrapperFn);
          } catch {}
        }
        return err;
      };
      const makeIllegalInvocation = (wrapperFn) =>
        scrubStack(new RTypeError('Illegal invocation'), wrapperFn);
      const makeReadbackError = (message, wrapperFn) => {
        const err =
          typeof RDOMException === 'function'
            ? new RDOMException(message, 'SecurityError')
            : RObject.assign(new RError(message), { name: 'SecurityError', code: 18 });
        return scrubStack(err, wrapperFn);
      };

      const markAsNative = (fn, name, expectedLength) => {
        if (typeof fn !== 'function') return fn;
        if (RFunction && RFunction.prototype && RObject.getPrototypeOf(fn) !== RFunction.prototype) {
          try {
            RObject.setPrototypeOf(fn, RFunction.prototype);
          } catch {}
        }
        const safeName = typeof name === 'string' ? name : '';
        try {
          RObject.defineProperty(fn, 'name', {
            value: safeName,
            writable: false,
            enumerable: false,
            configurable: true,
          });
        } catch {}
        if (typeof expectedLength === 'number') {
          try {
            RObject.defineProperty(fn, 'length', {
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

      const origFnToString = RFunction.prototype.toString;
      const patchedFnToString = {
        toString(...args) {
          if (typeof this !== 'function') {
            try {
              return Reflect.apply(origFnToString, this, args);
            } catch (err) {
              throw scrubStack(err, patchedFnToString);
            }
          }
          if (wmHas(maskedNativeFns, this)) {
            return wmGet(maskedNativeFns, this);
          }
          const nativeSource = Reflect.apply(origFnToString, this, args);
          if (nativeSource === 'function () {}' || nativeSource === 'function(){}') {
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
        RObject.defineProperty(RFunction.prototype, 'toString', {
          value: patchedFnToString,
          writable: true,
          enumerable: false,
          configurable: true,
        });
      } catch {}

      const protoIsPrototypeOf = Function.prototype.call.bind(RObject.prototype.isPrototypeOf);
      const safeDefine = (target, prop, getter, brandCheckCtor) => {
        if (!target) return;
        try {
          const enforceReceiverCheck =
            typeof brandCheckCtor === 'function' ||
            (Boolean(brandCheckCtor) && (!win || target !== win) && typeof target === 'object');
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
                  throw makeIllegalInvocation(nativeGetter);
                }
              }
              return getter.call(this);
            },
          }[prop];
          markAsNative(nativeGetter, 'get ' + prop, 0);
          RObject.defineProperty(target, prop, {
            get: nativeGetter,
            set: undefined,
            configurable: true,
            enumerable: true,
          });
        } catch {}
      };

      const patchFrameOwnerProto = (FrameCtor) => {
        if (typeof FrameCtor !== 'function' || !FrameCtor.prototype) return;
        const proto = FrameCtor.prototype;
        const cwDesc = RObject.getOwnPropertyDescriptor(proto, 'contentWindow');
        if (cwDesc && typeof cwDesc.get === 'function') {
          const origCwGet = cwDesc.get;
          safeDefine(
            proto,
            'contentWindow',
            function () {
              const childWin = origCwGet.call(this);
              if (childWin) {
                try {
                  patchRealm(childWin);
                } catch {}
              }
              return childWin;
            },
            FrameCtor,
          );
        }
        const cdDesc = RObject.getOwnPropertyDescriptor(proto, 'contentDocument');
        if (cdDesc && typeof cdDesc.get === 'function') {
          const origCdGet = cdDesc.get;
          safeDefine(
            proto,
            'contentDocument',
            function () {
              const childDoc = origCdGet.call(this);
              if (childDoc) {
                try {
                  const childWin = childDoc.defaultView;
                  if (childWin) {
                    patchRealm(childWin);
                  }
                } catch {}
              }
              return childDoc;
            },
            FrameCtor,
          );
        }
      };
      patchFrameOwnerProto(G.HTMLIFrameElement);
      patchFrameOwnerProto(G.HTMLFrameElement);
      patchFrameOwnerProto(G.HTMLObjectElement);

      const detectOsKind = () => {
        try {
          const nav =
            typeof G.navigator !== 'undefined' && G.navigator
              ? G.navigator
              : win && win.navigator
                ? win.navigator
                : null;
          const ua = nav && typeof nav.userAgent === 'string' ? nav.userAgent : '';
          if (/Macintosh|Mac OS X/i.test(ua)) return 'mac';
          if (/Linux|X11/i.test(ua)) return 'linux';
          if (/Windows/i.test(ua)) return 'win';
          const plat = nav && typeof nav.platform === 'string' ? nav.platform : '';
          if (/Mac/i.test(plat)) return 'mac';
          if (/Linux/i.test(plat)) return 'linux';
        } catch {}
        return 'win';
      };

      if (win && win.screen) {
        const rawScreenProto = RObject.getPrototypeOf(win.screen);
        const hasDedicatedScreenProto = Boolean(
          rawScreenProto &&
            rawScreenProto !== RObject.prototype &&
            RObject.getPrototypeOf(rawScreenProto) !== null,
        );
        const screenTarget = hasDedicatedScreenProto ? rawScreenProto : win.screen;
        const RScreen = G.Screen;
        const screenBrandCheck = hasDedicatedScreenProto
          ? typeof RScreen === 'function' && win.screen instanceof RScreen
            ? RScreen
            : true
          : false;
        const calcAvailTop = () => {
          const os = detectOsKind();
          if (os === 'mac') return 25;
          if (os === 'linux') return 28;
          return 0;
        };
        const calcAvailHeight = () => {
          const os = detectOsKind();
          if (os === 'mac') {
            return Math.max(200, cfg.screenHeight - 25 - macDockOffset);
          }
          if (os === 'linux') {
            return Math.max(200, cfg.screenHeight - 28);
          }
          return Math.max(200, cfg.screenHeight - 48);
        };
        safeDefine(screenTarget, 'width', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'height', () => cfg.screenHeight, screenBrandCheck);
        safeDefine(screenTarget, 'availLeft', () => 0, screenBrandCheck);
        safeDefine(screenTarget, 'availTop', calcAvailTop, screenBrandCheck);
        safeDefine(screenTarget, 'availWidth', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'availHeight', calcAvailHeight, screenBrandCheck);
        safeDefine(screenTarget, 'colorDepth', () => 24, screenBrandCheck);
        safeDefine(screenTarget, 'pixelDepth', () => 24, screenBrandCheck);
        if (hasDedicatedScreenProto) {
          for (const key of [
            'width',
            'height',
            'availLeft',
            'availTop',
            'availWidth',
            'availHeight',
            'colorDepth',
            'pixelDepth',
          ]) {
            try {
              if (RObject.prototype.hasOwnProperty.call(win.screen, key)) {
                delete win.screen[key];
              }
            } catch {}
          }
        }

        const RWindow = G.Window;
        const defineWindowReadonlyProp = (prop, calcVal) => {
          try {
            const existingDesc = RObject.getOwnPropertyDescriptor(win, prop);
            if (existingDesc && existingDesc.configurable === false) return;
            const winGetter = {
              [prop]() {
                if (
                  this == null ||
                  (this !== win &&
                    this !== G &&
                    (typeof RWindow === 'function' ? !(this instanceof RWindow) : true))
                ) {
                  throw makeIllegalInvocation(winGetter);
                }
                return calcVal();
              },
            }[prop];
            markAsNative(winGetter, 'get ' + prop, 0);
            RObject.defineProperty(win, prop, {
              get: winGetter,
              set: undefined,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        };

        const readWinInnerDim = (prop, fallback) => {
          try {
            const v = win[prop];
            if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
              return v | 0;
            }
          } catch {}
          return fallback;
        };

        defineWindowReadonlyProp('devicePixelRatio', () => cfg.pixelRatio);
        defineWindowReadonlyProp('screenX', () => 0);
        defineWindowReadonlyProp('screenLeft', () => 0);
        defineWindowReadonlyProp('screenY', calcAvailTop);
        defineWindowReadonlyProp('screenTop', calcAvailTop);
        defineWindowReadonlyProp('outerWidth', () => {
          const iw = readWinInnerDim('innerWidth', cfg.screenWidth);
          return detectOsKind() === 'win' ? iw + 16 : iw;
        });
        defineWindowReadonlyProp('outerHeight', () => {
          const ih = readWinInnerDim('innerHeight', cfg.screenHeight);
          let toolbarVisible = true;
          try {
            if (win.toolbar && win.toolbar.visible === false) {
              toolbarVisible = false;
            }
          } catch {}
          if (!toolbarVisible) {
            return ih + (detectOsKind() === 'win' ? 39 : 28);
          }
          return ih + chromeToolbarHeight;
        });
      }

      if (typeof G.Intl === 'object' && G.Intl !== null && typeof G.Intl.DateTimeFormat === 'function') {
        const OrigDTF = G.Intl.DateTimeFormat;
        const explicitLocaleInstances = new WeakSet();
        if (OrigDTF.prototype && typeof OrigDTF.prototype.resolvedOptions === 'function') {
          const origResolvedOptions = OrigDTF.prototype.resolvedOptions;
          const patchedResolvedOptions = {
            resolvedOptions(...args) {
              const opts = Reflect.apply(origResolvedOptions, this, args);
              if (opts && typeof opts === 'object' && !explicitLocaleInstances.has(this)) {
                const curLocale = typeof opts.locale === 'string' ? opts.locale : '';
                const curBase = curLocale.split('-')[0].toLowerCase();
                if (!curLocale || curBase !== primaryBaseLang) {
                  opts.locale = primaryLang;
                }
              }
              return opts;
            },
          }.resolvedOptions;
          markAsNative(patchedResolvedOptions, 'resolvedOptions', 0);
          try {
            OrigDTF.prototype.resolvedOptions = patchedResolvedOptions;
          } catch {}
        }
        try {
          const PatchedDTF = function DateTimeFormat(...args) {
            const hasExplicitLocale = args.length > 0 && args[0] !== undefined;
            const effectiveArgs = hasExplicitLocale
              ? args
              : args.length > 1
                ? [primaryLang, ...args.slice(1)]
                : [primaryLang];
            const inst = new.target
              ? Reflect.construct(
                  OrigDTF,
                  effectiveArgs,
                  new.target === PatchedDTF ? OrigDTF : new.target,
                )
              : OrigDTF(...effectiveArgs);
            if (hasExplicitLocale && inst && (typeof inst === 'object' || typeof inst === 'function')) {
              explicitLocaleInstances.add(inst);
            }
            return inst;
          };
          PatchedDTF.prototype = OrigDTF.prototype;
          RObject.setPrototypeOf(PatchedDTF, OrigDTF);
          if (OrigDTF.prototype) {
            RObject.defineProperty(OrigDTF.prototype, 'constructor', {
              value: PatchedDTF,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          }
          markAsNative(PatchedDTF, 'DateTimeFormat', 0);
          RObject.defineProperty(G.Intl, 'DateTimeFormat', {
            value: PatchedDTF,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        } catch {}
      }

      const patchNavigatorLikeProto = (navProto, includeWebdriver, brandCtor) => {
        if (!navProto) return;
        safeDefine(navProto, 'language', () => primaryLang, brandCtor);
        safeDefine(navProto, 'languages', () => frozenLangs, brandCtor);
        if (includeWebdriver) {
          safeDefine(navProto, 'webdriver', () => false, brandCtor);
        } else if (RObject.prototype.hasOwnProperty.call(navProto, 'webdriver')) {
          try {
            delete navProto.webdriver;
          } catch {}
        }
        safeDefine(navProto, 'hardwareConcurrency', () => cfg.hardwareConcurrency, brandCtor);
        safeDefine(navProto, 'deviceMemory', () => cfg.deviceMemory, brandCtor);
      };

      const RNavigator = G.Navigator;
      const RWorkerNavigator = G.WorkerNavigator;
      const RBatteryManager = G.BatteryManager;
      const REventTarget = G.EventTarget;
      const navInstance = G.navigator || (win && win.navigator) || null;

      if (typeof RNavigator !== 'undefined' && RNavigator.prototype) {
        const navBrand = navInstance && navInstance instanceof RNavigator ? RNavigator : true;
        patchNavigatorLikeProto(RNavigator.prototype, true, navBrand);
        if (typeof RNavigator.prototype.getBattery === 'function') {
          const hasBatteryCtor =
            typeof RBatteryManager === 'function' && Boolean(RBatteryManager.prototype);
          const backingEventTarget =
            typeof REventTarget === 'function'
              ? (() => {
                  try {
                    return new REventTarget();
                  } catch {
                    return null;
                  }
                })()
              : null;
          const eventTargetProto =
            typeof REventTarget === 'function' && REventTarget.prototype
              ? REventTarget.prototype
              : RObject.prototype;
          const batteryProto = hasBatteryCtor
            ? RBatteryManager.prototype
            : RObject.create(eventTargetProto);
          const syntheticBattery = RObject.create(batteryProto);
          const batteryBrand = hasBatteryCtor ? RBatteryManager : true;

          safeDefine(batteryProto, 'charging', () => true, batteryBrand);
          safeDefine(batteryProto, 'chargingTime', () => 0, batteryBrand);
          safeDefine(batteryProto, 'dischargingTime', () => Infinity, batteryBrand);
          safeDefine(batteryProto, 'level', () => 1, batteryBrand);

          const handlerStore = new WeakMap();
          const getHandlerMap = (inst) => {
            let map = handlerStore.get(inst);
            if (!map) {
              map = RObject.create(null);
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
                    (hasBatteryCtor && !(this instanceof RBatteryManager))
                  ) {
                    throw makeIllegalInvocation(evGetter);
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
                    (hasBatteryCtor && !(this instanceof RBatteryManager))
                  ) {
                    throw makeIllegalInvocation(evSetter);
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
              RObject.defineProperty(batteryProto, evProp, {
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
                  throw makeIllegalInvocation(addEv);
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
                  throw makeIllegalInvocation(remEv);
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
                  throw makeIllegalInvocation(dispEv);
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
              RObject.defineProperty(batteryProto, fnName, {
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
                this === RNavigator.prototype ||
                !protoIsPrototypeOf(RNavigator.prototype, this)
              ) {
                return RPromise.reject(makeIllegalInvocation(patchedGetBattery));
              }
              return RPromise.resolve(syntheticBattery);
            },
          }.getBattery;
          markAsNative(patchedGetBattery, 'getBattery', 0);
          RNavigator.prototype.getBattery = patchedGetBattery;
        }
      }

      if (typeof RWorkerNavigator !== 'undefined' && RWorkerNavigator.prototype) {
        const workerNavBrand =
          navInstance && navInstance instanceof RWorkerNavigator ? RWorkerNavigator : true;
        patchNavigatorLikeProto(RWorkerNavigator.prototype, false, workerNavBrand);
      } else if (typeof RNavigator === 'undefined' && navInstance) {
        const isWorkerGlobal =
          typeof G.DedicatedWorkerGlobalScope !== 'undefined' ||
          typeof G.SharedWorkerGlobalScope !== 'undefined' ||
          typeof G.ServiceWorkerGlobalScope !== 'undefined' ||
          (!win && typeof G.importScripts === 'function');
        const fallbackNavProto = RObject.getPrototypeOf(navInstance);
        const hasDedicatedNavProto = Boolean(
          fallbackNavProto &&
            fallbackNavProto !== RObject.prototype &&
            RObject.getPrototypeOf(fallbackNavProto) !== null,
        );
        patchNavigatorLikeProto(
          hasDedicatedNavProto ? fallbackNavProto : navInstance,
          !isWorkerGlobal,
          hasDedicatedNavProto,
        );
      }

      const RMediaDevices = G.MediaDevices;
      const RMediaDeviceInfo = G.MediaDeviceInfo;
      const RInputDeviceInfo = G.InputDeviceInfo;
      const mediaDevicesTarget =
        typeof RMediaDevices === 'function' && RMediaDevices.prototype
          ? RMediaDevices.prototype
          : navInstance && navInstance.mediaDevices && typeof navInstance.mediaDevices === 'object'
            ? RObject.getPrototypeOf(navInstance.mediaDevices) !== RObject.prototype
              ? RObject.getPrototypeOf(navInstance.mediaDevices)
              : navInstance.mediaDevices
            : null;
      if (mediaDevicesTarget && typeof mediaDevicesTarget.enumerateDevices === 'function') {
        const makeSyntheticMediaDevice = (kind) => {
          const isInput = kind === 'audioinput' || kind === 'videoinput';
          const baseProto =
            isInput && typeof RInputDeviceInfo === 'function' && RInputDeviceInfo.prototype
              ? RInputDeviceInfo.prototype
              : typeof RMediaDeviceInfo === 'function' && RMediaDeviceInfo.prototype
                ? RMediaDeviceInfo.prototype
                : RObject.prototype;
          const dev = RObject.create(baseProto);
          safeDefine(dev, 'deviceId', () => '', false);
          safeDefine(dev, 'kind', () => kind, false);
          safeDefine(dev, 'label', () => '', false);
          safeDefine(dev, 'groupId', () => '', false);
          const toJsonFn = markAsNative(
            {
              toJSON() {
                return { deviceId: '', kind, label: '', groupId: '' };
              },
            }.toJSON,
            'toJSON',
            0,
          );
          try {
            RObject.defineProperty(dev, 'toJSON', {
              value: toJsonFn,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
          return dev;
        };
        const enforceMediaBrand = typeof RMediaDevices === 'function' && mediaDevicesTarget === RMediaDevices.prototype;
        const patchedEnumerateDevices = {
          enumerateDevices() {
            if (
              typeof this !== 'object' ||
              this === null ||
              (enforceMediaBrand &&
                (this === RMediaDevices.prototype || !protoIsPrototypeOf(RMediaDevices.prototype, this)))
            ) {
              return RPromise.reject(makeIllegalInvocation(patchedEnumerateDevices));
            }
            return RPromise.resolve([
              makeSyntheticMediaDevice('audioinput'),
              makeSyntheticMediaDevice('videoinput'),
              makeSyntheticMediaDevice('audiooutput'),
            ]);
          },
        }.enumerateDevices;
        markAsNative(patchedEnumerateDevices, 'enumerateDevices', 0);
        try {
          mediaDevicesTarget.enumerateDevices = patchedEnumerateDevices;
        } catch {}
      }

      const RGPU = G.GPU;
      const RGPUAdapter = G.GPUAdapter;
      const RGPUAdapterInfo = G.GPUAdapterInfo;
      const RGPUDevice = G.GPUDevice;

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
          typeof RGPUAdapterInfo !== 'undefined' && Boolean(RGPUAdapterInfo.prototype);
        const infoProto = hasGpuInfoProto ? RGPUAdapterInfo.prototype : RObject.prototype;
        const infoObj = RObject.create(infoProto);
        const infoTarget = hasGpuInfoProto ? RGPUAdapterInfo.prototype : infoObj;
        const infoBrand = hasGpuInfoProto ? RGPUAdapterInfo : false;
        safeDefine(infoTarget, 'vendor', () => vendor, infoBrand);
        safeDefine(infoTarget, 'architecture', () => architecture, infoBrand);
        safeDefine(infoTarget, 'device', () => '', infoBrand);
        safeDefine(infoTarget, 'description', () => '', infoBrand);
        safeDefine(infoTarget, 'subgroupMinSize', () => subgroupMinSize, infoBrand);
        safeDefine(infoTarget, 'subgroupMaxSize', () => subgroupMaxSize, infoBrand);
        safeDefine(infoTarget, 'isFallbackAdapter', () => isFallbackAdapter, infoBrand);
        return infoObj;
      };

      const spoofedGpuInfo = cfg.disableWebgl ? null : deriveWebGpuAdapterInfo();
      const sanitizedAdapters = new WeakSet();
      const sanitizeGpuAdapter = (adapter) => {
        if (!adapter || typeof adapter !== 'object' || !spoofedGpuInfo) return adapter;
        if (sanitizedAdapters.has(adapter)) return adapter;
        sanitizedAdapters.add(adapter);
        if (typeof RGPUAdapter !== 'undefined' && RGPUAdapter.prototype && adapter instanceof RGPUAdapter) {
          if (RObject.prototype.hasOwnProperty.call(adapter, 'info')) {
            try {
              delete adapter.info;
            } catch {}
          }
          if (RObject.prototype.hasOwnProperty.call(adapter, 'info')) {
            safeDefine(adapter, 'info', () => spoofedGpuInfo);
          }
        } else {
          safeDefine(adapter, 'info', () => spoofedGpuInfo);
        }
        if (
          typeof adapter.requestAdapterInfo === 'function' &&
          RObject.prototype.hasOwnProperty.call(adapter, 'requestAdapterInfo')
        ) {
          const patchedReqInfo = {
            requestAdapterInfo() {
              return RPromise.resolve(spoofedGpuInfo);
            },
          }.requestAdapterInfo;
          markAsNative(patchedReqInfo, 'requestAdapterInfo', 0);
          try {
            adapter.requestAdapterInfo = patchedReqInfo;
          } catch {}
        }
        return adapter;
      };

      if (!cfg.disableWebgl && spoofedGpuInfo && typeof RGPUAdapter !== 'undefined' && RGPUAdapter.prototype) {
        safeDefine(RGPUAdapter.prototype, 'info', () => spoofedGpuInfo, RGPUAdapter);
        if (typeof RGPUAdapter.prototype.requestAdapterInfo === 'function') {
          const protoReqInfo = {
            requestAdapterInfo() {
              return RPromise.resolve(spoofedGpuInfo);
            },
          }.requestAdapterInfo;
          markAsNative(protoReqInfo, 'requestAdapterInfo', 0);
          try {
            RGPUAdapter.prototype.requestAdapterInfo = protoReqInfo;
          } catch {}
        }
      }

      if (!cfg.disableWebgl && spoofedGpuInfo && typeof RGPUDevice !== 'undefined' && RGPUDevice.prototype) {
        safeDefine(RGPUDevice.prototype, 'adapterInfo', () => spoofedGpuInfo, RGPUDevice);
      }

      let gpuPrototypePatched = false;
      if (typeof RGPU !== 'undefined' && RGPU.prototype && typeof RGPU.prototype.requestAdapter === 'function') {
        const origProtoRequestAdapter = RGPU.prototype.requestAdapter;
        const patchedProtoRequestAdapter = cfg.disableWebgl
          ? {
              requestAdapter() {
                return RPromise.resolve(null);
              },
            }.requestAdapter
          : {
              requestAdapter(...args) {
                return RPromise.resolve(origProtoRequestAdapter.apply(this, args)).then((adapter) =>
                  sanitizeGpuAdapter(adapter),
                );
              },
            }.requestAdapter;
        markAsNative(patchedProtoRequestAdapter, 'requestAdapter', 0);
        try {
          RGPU.prototype.requestAdapter = patchedProtoRequestAdapter;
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
          (!gpuPrototypePatched || RObject.prototype.hasOwnProperty.call(gpuObj, 'requestAdapter'))
        ) {
          const origInstanceReq = gpuObj.requestAdapter;
          const patchedInstanceReq = cfg.disableWebgl
            ? {
                requestAdapter() {
                  return RPromise.resolve(null);
                },
              }.requestAdapter
            : {
                requestAdapter(...args) {
                  return RPromise.resolve(origInstanceReq.apply(this, args)).then((adapter) =>
                    sanitizeGpuAdapter(adapter),
                  );
                },
              }.requestAdapter;
          markAsNative(patchedInstanceReq, 'requestAdapter', 0);
          try {
            RObject.defineProperty(gpuObj, 'requestAdapter', {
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
        const desc = RObject.getOwnPropertyDescriptor(targetObj, 'gpu');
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

      if (typeof RNavigator !== 'undefined' && RNavigator.prototype) {
        wrapNavigatorGpuProperty(RNavigator.prototype, true);
      }
      if (typeof RWorkerNavigator !== 'undefined' && RWorkerNavigator.prototype) {
        wrapNavigatorGpuProperty(RWorkerNavigator.prototype, true);
      }
      if (navInstance) {
        if (RObject.prototype.hasOwnProperty.call(navInstance, 'gpu')) {
          wrapNavigatorGpuProperty(navInstance, false);
        } else {
          const navProto = RObject.getPrototypeOf(navInstance);
          if (
            navProto &&
            navProto !== RObject.prototype &&
            RObject.getPrototypeOf(navProto) !== null &&
            (typeof RNavigator === 'undefined' || navProto !== RNavigator.prototype) &&
            (typeof RWorkerNavigator === 'undefined' || navProto !== RWorkerNavigator.prototype)
          ) {
            wrapNavigatorGpuProperty(navProto, true);
          }
        }
      }

      const RDoc = G.document || (win && win.document) || null;
      const origDocCreateElement =
        RDoc && typeof RDoc.createElement === 'function' ? RDoc.createElement : null;
      const RHTMLCanvasElement = G.HTMLCanvasElement;
      const RCanvasRenderingContext2D = G.CanvasRenderingContext2D;
      const ROffscreenCanvas = G.OffscreenCanvas;
      const ROffscreenCanvasRenderingContext2D = G.OffscreenCanvasRenderingContext2D;
      const RWebGLRenderingContext = G.WebGLRenderingContext;
      const RWebGL2RenderingContext = G.WebGL2RenderingContext;

      const origHtmlGetContext =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.getContext === 'function'
          ? RHTMLCanvasElement.prototype.getContext
          : null;
      const origToDataURL =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.toDataURL === 'function'
          ? RHTMLCanvasElement.prototype.toDataURL
          : null;
      const origToBlob =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.toBlob === 'function'
          ? RHTMLCanvasElement.prototype.toBlob
          : null;
      const origTransferToOffscreen =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.transferControlToOffscreen === 'function'
          ? RHTMLCanvasElement.prototype.transferControlToOffscreen
          : null;
      const origCtx2dGetImageData =
        typeof RCanvasRenderingContext2D !== 'undefined' &&
        RCanvasRenderingContext2D.prototype &&
        typeof RCanvasRenderingContext2D.prototype.getImageData === 'function'
          ? RCanvasRenderingContext2D.prototype.getImageData
          : null;
      const origCtx2dPutImageData =
        typeof RCanvasRenderingContext2D !== 'undefined' &&
        RCanvasRenderingContext2D.prototype &&
        typeof RCanvasRenderingContext2D.prototype.putImageData === 'function'
          ? RCanvasRenderingContext2D.prototype.putImageData
          : null;
      const origCtx2dDrawImage =
        typeof RCanvasRenderingContext2D !== 'undefined' &&
        RCanvasRenderingContext2D.prototype &&
        typeof RCanvasRenderingContext2D.prototype.drawImage === 'function'
          ? RCanvasRenderingContext2D.prototype.drawImage
          : null;

      const OrigOffscreenCanvas = typeof ROffscreenCanvas === 'function' ? ROffscreenCanvas : null;
      const origOffscreenGetContext =
        typeof ROffscreenCanvas !== 'undefined' &&
        ROffscreenCanvas.prototype &&
        typeof ROffscreenCanvas.prototype.getContext === 'function'
          ? ROffscreenCanvas.prototype.getContext
          : null;
      const origOffscreenConvertToBlob =
        typeof ROffscreenCanvas !== 'undefined' &&
        ROffscreenCanvas.prototype &&
        typeof ROffscreenCanvas.prototype.convertToBlob === 'function'
          ? ROffscreenCanvas.prototype.convertToBlob
          : null;
      const origOffscreenCtx2dGetImageData =
        typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
        ROffscreenCanvasRenderingContext2D.prototype &&
        typeof ROffscreenCanvasRenderingContext2D.prototype.getImageData === 'function'
          ? ROffscreenCanvasRenderingContext2D.prototype.getImageData
          : null;
      const origOffscreenCtx2dPutImageData =
        typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
        ROffscreenCanvasRenderingContext2D.prototype &&
        typeof ROffscreenCanvasRenderingContext2D.prototype.putImageData === 'function'
          ? ROffscreenCanvasRenderingContext2D.prototype.putImageData
          : null;
      const origOffscreenCtx2dDrawImage =
        typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
        ROffscreenCanvasRenderingContext2D.prototype &&
        typeof ROffscreenCanvasRenderingContext2D.prototype.drawImage === 'function'
          ? ROffscreenCanvasRenderingContext2D.prototype.drawImage
          : null;

      const canvas2dContexts = new WeakMap();
      const canvasContextTypes = new WeakMap();
      const transferredOffscreenMap = new WeakMap();
      const offscreenToOwnerCanvas = new WeakMap();

      const recordCanvasContext = (canvasObj, rawType, ctx) => {
        if (!canvasObj || !ctx) return;
        const normType = normalizeCanvasContextType(rawType);
        if (!normType) return;
        if (!canvasContextTypes.has(canvasObj)) {
          canvasContextTypes.set(canvasObj, normType);
        }
        const ownerHtmlCanvas = offscreenToOwnerCanvas.get(canvasObj);
        if (ownerHtmlCanvas && !canvasContextTypes.has(ownerHtmlCanvas)) {
          canvasContextTypes.set(ownerHtmlCanvas, normType);
        }
        if (normType === '2d') {
          canvas2dContexts.set(canvasObj, ctx);
        }
      };

      const resolveCanvasContextType = (canvasObj) => {
        if (!canvasObj || typeof canvasObj !== 'object') return null;
        const direct = canvasContextTypes.get(canvasObj);
        if (direct) return direct;
        const linkedOffscreen = transferredOffscreenMap.get(canvasObj);
        if (linkedOffscreen) {
          return canvasContextTypes.get(linkedOffscreen) || null;
        }
        return null;
      };

      const shouldFlipYForCanvas = (canvasObj) => {
        const ctxType = resolveCanvasContextType(canvasObj);
        return ctxType === 'webgl' || ctxType === 'webgl2';
      };

      const shouldTrackCanvasContexts = !cfg.blockCanvasReadback && cfg.noiseSeed > 0;
      if (cfg.disableWebgl || shouldTrackCanvasContexts) {
        if (typeof RHTMLCanvasElement !== 'undefined' && RHTMLCanvasElement.prototype && origHtmlGetContext) {
          const patchedHtmlGetContext = {
            getContext(type, ...rest) {
              if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
                return null;
              }
              const ctx = origHtmlGetContext.call(this, type, ...rest);
              if (shouldTrackCanvasContexts && ctx) {
                recordCanvasContext(this, type, ctx);
              }
              return ctx;
            },
          }.getContext;
          markAsNative(patchedHtmlGetContext, 'getContext', 1);
          RHTMLCanvasElement.prototype.getContext = patchedHtmlGetContext;
        }

        if (typeof ROffscreenCanvas !== 'undefined' && ROffscreenCanvas.prototype && origOffscreenGetContext) {
          const patchedOffscreenGetContext = {
            getContext(type, ...rest) {
              if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
                return null;
              }
              const ctx = origOffscreenGetContext.call(this, type, ...rest);
              if (shouldTrackCanvasContexts && ctx) {
                recordCanvasContext(this, type, ctx);
              }
              return ctx;
            },
          }.getContext;
          markAsNative(patchedOffscreenGetContext, 'getContext', 1);
          ROffscreenCanvas.prototype.getContext = patchedOffscreenGetContext;
        }
      }

      if (
        shouldTrackCanvasContexts &&
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        origTransferToOffscreen
      ) {
        const patchedTransferToOffscreen = {
          transferControlToOffscreen(...args) {
            const offscreen = Reflect.apply(origTransferToOffscreen, this, args);
            if (offscreen && typeof offscreen === 'object') {
              transferredOffscreenMap.set(this, offscreen);
              offscreenToOwnerCanvas.set(offscreen, this);
              const existingType = canvasContextTypes.get(this);
              if (existingType && !canvasContextTypes.has(offscreen)) {
                canvasContextTypes.set(offscreen, existingType);
              }
            }
            return offscreen;
          },
        }.transferControlToOffscreen;
        markAsNative(patchedTransferToOffscreen, 'transferControlToOffscreen', 0);
        RHTMLCanvasElement.prototype.transferControlToOffscreen = patchedTransferToOffscreen;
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
          typeof RWebGLRenderingContext !== 'undefined' ? RWebGLRenderingContext : null,
        );
        wrapWebglGetParameter(
          typeof RWebGL2RenderingContext !== 'undefined' ? RWebGL2RenderingContext : null,
        );
      }

      const lastPboReadParams = new WeakMap();
      const viewTagOf = Function.prototype.call.bind(RObject.prototype.toString);
      const isDataViewObj = (v) =>
        Boolean(v && RArrayBuffer.isView(v) && viewTagOf(v) === '[object DataView]');
      const perturbWebglPixelView = (pixels, dstOffset, ox, oy, w, h, fmt, maxElemCount) => {
        if (
          !pixels ||
          !RArrayBuffer.isView(pixels) ||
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
                if (pixels && RArrayBuffer.isView(pixels) && typeof pixels.fill === 'function') {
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
              if (dstData && RArrayBuffer.isView(dstData)) {
                if (isDataViewObj(dstData)) {
                  new RUint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength).fill(0);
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
            if (!dstData || !RArrayBuffer.isView(dstData)) return ret;
            const dstOffset =
              args.length >= 4 && typeof args[3] === 'number' ? Math.max(0, args[3] >>> 0) : 0;
            const reqLen =
              args.length >= 5 && typeof args[4] === 'number' && args[4] >>> 0 > 0
                ? args[4] >>> 0
                : 0;
            const pboMeta = this && typeof this === 'object' ? lastPboReadParams.get(this) : null;
            if (isDataViewObj(dstData)) {
              const byteView = new RUint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength);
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
          typeof RWebGLRenderingContext !== 'undefined' ? RWebGLRenderingContext : null,
        );
        wrapWebglReadPixels(
          typeof RWebGL2RenderingContext !== 'undefined' ? RWebGL2RenderingContext : null,
        );
        wrapWebgl2GetBufferSubData(
          typeof RWebGL2RenderingContext !== 'undefined' ? RWebGL2RenderingContext : null,
        );
      }

      const clonePerturbedHtmlCanvas = (srcCanvas) => {
        if (
          !srcCanvas ||
          !origDocCreateElement ||
          !origHtmlGetContext ||
          !origCtx2dGetImageData ||
          !origCtx2dPutImageData ||
          !RDoc
        ) {
          return null;
        }
        const w = srcCanvas.width | 0;
        const h = srcCanvas.height | 0;
        if (w <= 0 || h <= 0) return null;
        const scratch = origDocCreateElement.call(RDoc, 'canvas');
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
        perturbImageDataAtOrigin(
          imgData.data,
          w,
          h,
          0,
          0,
          cfg.noiseSeed,
          shouldFlipYForCanvas(srcCanvas),
        );
        origCtx2dPutImageData.call(scratchCtx, imgData, 0, 0);
        return scratch;
      };

      const getOffscreenImgFn = origOffscreenCtx2dGetImageData || origCtx2dGetImageData;
      const putOffscreenImgFn = origOffscreenCtx2dPutImageData || origCtx2dPutImageData;
      const drawOffscreenImgFn = origOffscreenCtx2dDrawImage || origCtx2dDrawImage;
      const clonePerturbedOffscreen = (srcOffscreen) => {
        if (
          !srcOffscreen ||
          !OrigOffscreenCanvas ||
          !origOffscreenGetContext ||
          !getOffscreenImgFn ||
          !putOffscreenImgFn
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
          imgData = getOffscreenImgFn.call(knownSrcCtx, 0, 0, w, h);
        } else if (drawOffscreenImgFn) {
          drawOffscreenImgFn.call(scratchCtx, srcOffscreen, 0, 0);
          imgData = getOffscreenImgFn.call(scratchCtx, 0, 0, w, h);
        }
        if (!imgData || !imgData.data) return null;
        perturbImageDataAtOrigin(
          imgData.data,
          w,
          h,
          0,
          0,
          cfg.noiseSeed,
          shouldFlipYForCanvas(srcOffscreen),
        );
        putOffscreenImgFn.call(scratchCtx, imgData, 0, 0);
        return scratch;
      };

      if (cfg.blockCanvasReadback) {
        if (typeof RHTMLCanvasElement !== 'undefined' && RHTMLCanvasElement.prototype) {
          const blockedToDataURL = {
            toDataURL() {
              throw makeReadbackError(TAINTED_TODATAURL_MSG, blockedToDataURL);
            },
          }.toDataURL;
          const blockedToBlob = {
            toBlob() {
              throw makeReadbackError(TAINTED_TOBLOB_MSG, blockedToBlob);
            },
          }.toBlob;
          markAsNative(blockedToDataURL, 'toDataURL', 0);
          markAsNative(blockedToBlob, 'toBlob', 1);
          RHTMLCanvasElement.prototype.toDataURL = blockedToDataURL;
          RHTMLCanvasElement.prototype.toBlob = blockedToBlob;
        }

        if (typeof RCanvasRenderingContext2D !== 'undefined' && RCanvasRenderingContext2D.prototype) {
          const blockedGetImageData = {
            getImageData() {
              throw makeReadbackError(TAINTED_GETIMAGEDATA_2D_MSG, blockedGetImageData);
            },
          }.getImageData;
          markAsNative(blockedGetImageData, 'getImageData', 4);
          RCanvasRenderingContext2D.prototype.getImageData = blockedGetImageData;
        }

        if (
          typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
          ROffscreenCanvasRenderingContext2D.prototype
        ) {
          const blockedOffscreenGetImageData = {
            getImageData() {
              throw makeReadbackError(
                TAINTED_GETIMAGEDATA_OFFSCREEN_MSG,
                blockedOffscreenGetImageData,
              );
            },
          }.getImageData;
          markAsNative(blockedOffscreenGetImageData, 'getImageData', 4);
          ROffscreenCanvasRenderingContext2D.prototype.getImageData = blockedOffscreenGetImageData;
        }

        if (typeof ROffscreenCanvas !== 'undefined' && ROffscreenCanvas.prototype) {
          const blockedConvertToBlob = {
            convertToBlob() {
              return RPromise.reject(
                makeReadbackError(TAINTED_CONVERTTOBLOB_MSG, blockedConvertToBlob),
              );
            },
          }.convertToBlob;
          markAsNative(blockedConvertToBlob, 'convertToBlob', 0);
          ROffscreenCanvas.prototype.convertToBlob = blockedConvertToBlob;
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
          typeof RCanvasRenderingContext2D !== 'undefined' ? RCanvasRenderingContext2D : null,
          origCtx2dGetImageData,
        );
        wrap2dGetImageData(
          typeof ROffscreenCanvasRenderingContext2D !== 'undefined'
            ? ROffscreenCanvasRenderingContext2D
            : null,
          origOffscreenCtx2dGetImageData,
        );

        if (typeof RHTMLCanvasElement !== 'undefined' && RHTMLCanvasElement.prototype) {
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
            RHTMLCanvasElement.prototype.toDataURL = patchedToDataURL;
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
            RHTMLCanvasElement.prototype.toBlob = patchedToBlob;
          }
        }

        if (
          typeof ROffscreenCanvas !== 'undefined' &&
          ROffscreenCanvas.prototype &&
          origOffscreenConvertToBlob
        ) {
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
          ROffscreenCanvas.prototype.convertToBlob = patchedConvertToBlob;
        }
      }

      const OrigVideoFrame = typeof G.VideoFrame === 'function' ? G.VideoFrame : null;
      if (OrigVideoFrame && (cfg.blockCanvasReadback || cfg.noiseSeed > 0)) {
        const isHtmlCanvasSource = (src) => {
          if (!src || typeof src !== 'object') return false;
          if (typeof RHTMLCanvasElement === 'function' && src instanceof RHTMLCanvasElement) {
            return true;
          }
          const tag = viewTagOf(src);
          if (tag === '[object HTMLCanvasElement]') return true;
          return typeof src.nodeName === 'string' && src.nodeName.toUpperCase() === 'CANVAS';
        };
        const isOffscreenCanvasSource = (src) => {
          if (!src || typeof src !== 'object') return false;
          if (typeof ROffscreenCanvas === 'function' && src instanceof ROffscreenCanvas) {
            return true;
          }
          return viewTagOf(src) === '[object OffscreenCanvas]';
        };
        try {
          const PatchedVideoFrame = function VideoFrame(...args) {
            if (!new.target) {
              throw scrubStack(
                new RTypeError(
                  "Failed to construct 'VideoFrame': Please use the 'new' operator, this DOM object constructor cannot be called as a function.",
                ),
                PatchedVideoFrame,
              );
            }
            const src = args[0];
            const fromHtml = isHtmlCanvasSource(src);
            const fromOffscreen = !fromHtml && isOffscreenCanvasSource(src);
            if (fromHtml || fromOffscreen) {
              if (cfg.blockCanvasReadback) {
                throw makeReadbackError(TAINTED_VIDEOFRAME_MSG, PatchedVideoFrame);
              }
              if (cfg.noiseSeed > 0) {
                try {
                  const cloned = fromHtml
                    ? clonePerturbedHtmlCanvas(src)
                    : clonePerturbedOffscreen(src);
                  if (cloned) {
                    const nextArgs = args.slice();
                    nextArgs[0] = cloned;
                    return Reflect.construct(
                      OrigVideoFrame,
                      nextArgs,
                      new.target === PatchedVideoFrame ? OrigVideoFrame : new.target,
                    );
                  }
                } catch {}
              }
            }
            return Reflect.construct(
              OrigVideoFrame,
              args,
              new.target === PatchedVideoFrame ? OrigVideoFrame : new.target,
            );
          };
          PatchedVideoFrame.prototype = OrigVideoFrame.prototype;
          RObject.setPrototypeOf(PatchedVideoFrame, OrigVideoFrame);
          if (OrigVideoFrame.prototype) {
            RObject.defineProperty(OrigVideoFrame.prototype, 'constructor', {
              value: PatchedVideoFrame,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          }
          markAsNative(
            PatchedVideoFrame,
            'VideoFrame',
            typeof OrigVideoFrame.length === 'number' ? OrigVideoFrame.length : 1,
          );
          RObject.defineProperty(G, 'VideoFrame', {
            value: PatchedVideoFrame,
            writable: true,
            enumerable: false,
            configurable: true,
          });
          if (win && win !== G && 'VideoFrame' in win) {
            RObject.defineProperty(win, 'VideoFrame', {
              value: PatchedVideoFrame,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          }
        } catch {}
      }

      if (cfg.noiseSeed > 0) {
        const isFloat32View = (v) =>
          Boolean(v && RArrayBuffer.isView(v) && viewTagOf(v) === '[object Float32Array]');
        const isUint8View = (v) =>
          Boolean(v && RArrayBuffer.isView(v) && viewTagOf(v) === '[object Uint8Array]');
        const RAudioBuffer = G.AudioBuffer;
        const RAnalyserNode = G.AnalyserNode;

        if (
          typeof RAudioBuffer !== 'undefined' &&
          RAudioBuffer.prototype &&
          typeof RAudioBuffer.prototype.getChannelData === 'function'
        ) {
          const origGetChannelData = RAudioBuffer.prototype.getChannelData;
          const origCopyFromChannel =
            typeof RAudioBuffer.prototype.copyFromChannel === 'function'
              ? RAudioBuffer.prototype.copyFromChannel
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
          RAudioBuffer.prototype.getChannelData = patchedGetChannelData;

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
            RAudioBuffer.prototype.copyFromChannel = patchedCopyFromChannel;
          }
        }

        if (typeof RAnalyserNode !== 'undefined' && RAnalyserNode.prototype) {
          const makeAnalyserPrng = (modeSalt, len) => {
            let s =
              ((cfg.noiseSeed | 0) ^
                Math.imul(modeSalt | 0, 2654435761) ^
                Math.imul(len | 0, 2246822519)) >>>
              0;
            if (s === 0) {
              s = 0x9e3779b9;
            }
            return () => {
              s = (s ^ (s << 13)) >>> 0;
              s = (s ^ (s >>> 17)) >>> 0;
              s = (s ^ (s << 5)) >>> 0;
              return s;
            };
          };

          const perturbAnalyserFloatArray = (arr, modeSalt) => {
            if (!isFloat32View(arr) || arr.length === 0) return;
            const len = arr.length;
            const nextRand = makeAnalyserPrng(modeSalt, len);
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

          const perturbAnalyserByteArray = (arr, modeSalt, silentByte) => {
            if (!isUint8View(arr) || arr.length === 0) return;
            const len = arr.length;
            const nextRand = makeAnalyserPrng(modeSalt, len);
            const maxSamples = Math.min(len, 64);
            const stride = Math.max(1, Math.floor(len / maxSamples));
            let idx = 0;
            let count = 0;
            while (idx < len && count < maxSamples) {
              const sample = arr[idx];
              if (sample !== silentByte && sample !== 0) {
                const r = nextRand();
                const delta = (r & 1) === 0 ? 1 : -1;
                const next = sample + delta;
                arr[idx] = next < 1 ? 1 : next > 255 ? 254 : next;
              }
              count += 1;
              idx += stride;
            }
          };

          if (typeof RAnalyserNode.prototype.getFloatFrequencyData === 'function') {
            const origGetFloatFreq = RAnalyserNode.prototype.getFloatFrequencyData;
            const patchedGetFloatFreq = {
              getFloatFrequencyData(...args) {
                const ret = Reflect.apply(origGetFloatFreq, this, args);
                perturbAnalyserFloatArray(args[0], 11);
                return ret;
              },
            }.getFloatFrequencyData;
            markAsNative(patchedGetFloatFreq, 'getFloatFrequencyData', 1);
            RAnalyserNode.prototype.getFloatFrequencyData = patchedGetFloatFreq;
          }

          if (typeof RAnalyserNode.prototype.getFloatTimeDomainData === 'function') {
            const origGetFloatTime = RAnalyserNode.prototype.getFloatTimeDomainData;
            const patchedGetFloatTime = {
              getFloatTimeDomainData(...args) {
                const ret = Reflect.apply(origGetFloatTime, this, args);
                perturbAnalyserFloatArray(args[0], 23);
                return ret;
              },
            }.getFloatTimeDomainData;
            markAsNative(patchedGetFloatTime, 'getFloatTimeDomainData', 1);
            RAnalyserNode.prototype.getFloatTimeDomainData = patchedGetFloatTime;
          }

          if (typeof RAnalyserNode.prototype.getByteFrequencyData === 'function') {
            const origGetByteFreq = RAnalyserNode.prototype.getByteFrequencyData;
            const patchedGetByteFreq = {
              getByteFrequencyData(...args) {
                const ret = Reflect.apply(origGetByteFreq, this, args);
                perturbAnalyserByteArray(args[0], 37, 0);
                return ret;
              },
            }.getByteFrequencyData;
            markAsNative(patchedGetByteFreq, 'getByteFrequencyData', 1);
            RAnalyserNode.prototype.getByteFrequencyData = patchedGetByteFreq;
          }

          if (typeof RAnalyserNode.prototype.getByteTimeDomainData === 'function') {
            const origGetByteTime = RAnalyserNode.prototype.getByteTimeDomainData;
            const patchedGetByteTime = {
              getByteTimeDomainData(...args) {
                const ret = Reflect.apply(origGetByteTime, this, args);
                perturbAnalyserByteArray(args[0], 53, 128);
                return ret;
              },
            }.getByteTimeDomainData;
            markAsNative(patchedGetByteTime, 'getByteTimeDomainData', 1);
            RAnalyserNode.prototype.getByteTimeDomainData = patchedGetByteTime;
          }
        }
      }
    };

    patchRealm(globalThis);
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
  private readonly userDataDir: string | null;
  private readonly showWindows: boolean;
  private readonly onWindowClosed?: (profileId: string) => void;
  private readonly windows = new Map<string, TrackedIsolatedWindow>();
  private readonly profileLocks = new Map<string, Promise<void>>();
  private readonly instantiatedPartitions = new Set<string>();
  private closeAllGeneration = 0;

  constructor(options: IsolatedWindowManagerOptions = {}) {
    this.preloadPath =
      options.preloadPath ?? path.resolve(__dirname, '..', 'preload', 'isolated-window.cjs');
    this.customElectron = options.electronModule ?? null;
    this.userDataDir =
      typeof options.userDataDir === 'string' && options.userDataDir.trim().length > 0
        ? path.resolve(options.userDataDir)
        : null;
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
    const effectivePixelRatio = resolveEffectiveDisplayScale(display);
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
      this.instantiatedPartitions.add(partition);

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
      const navigatorPlatform = resolveIsolatedNavigatorPlatform();
      const userAgentMetadata = buildChromeUserAgentMetadata(
        rawUa || cleanUa,
        process.platform,
        process.arch,
        browserPolicy.webgl === 'disabled' ? null : webglIdentity.renderer,
      );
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
        pixelRatio: effectivePixelRatio,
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
        pixelRatio: effectivePixelRatio,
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
        const workerBreakpointBySession = new Map<string, string>();
        const workerPausedHandledSessions = new Set<string>();
        const attachedWorkerTargetIds = new Set<string>();
        const sessionIdToTargetId = new Map<string, string>();
        let ownBrowserContextId: string | null = null;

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
                workerBreakpointBySession.delete(detachedSessionId);
                workerPausedHandledSessions.delete(detachedSessionId);
                const mappedTargetId = sessionIdToTargetId.get(detachedSessionId);
                if (mappedTargetId) {
                  sessionIdToTargetId.delete(detachedSessionId);
                  attachedWorkerTargetIds.delete(mappedTargetId);
                }
              }
              return;
            }

            if (method === 'Target.targetDestroyed') {
              const destroyedTargetId =
                typeof rec?.targetId === 'string' ? rec.targetId : '';
              if (destroyedTargetId) {
                attachedWorkerTargetIds.delete(destroyedTargetId);
              }
              return;
            }

            if (method === 'Target.targetCreated') {
              const createdInfo =
                typeof rec?.targetInfo === 'object' &&
                rec.targetInfo !== null &&
                !Array.isArray(rec.targetInfo)
                  ? (rec.targetInfo as Record<string, unknown>)
                  : null;
              const createdType =
                typeof createdInfo?.type === 'string' ? createdInfo.type : '';
              const createdTargetId =
                typeof createdInfo?.targetId === 'string' ? createdInfo.targetId : '';
              if (
                (createdType === 'shared_worker' || createdType === 'service_worker') &&
                createdTargetId &&
                !attachedWorkerTargetIds.has(createdTargetId)
              ) {
                const targetBrowserContextId =
                  typeof createdInfo?.browserContextId === 'string' &&
                  createdInfo.browserContextId.length > 0
                    ? createdInfo.browserContextId
                    : null;
                const sameContext =
                  ownBrowserContextId !== null
                    ? targetBrowserContextId === ownBrowserContextId
                    : targetBrowserContextId === null;
                if (sameContext && !win.isDestroyed() && win.webContents.debugger.isAttached()) {
                  attachedWorkerTargetIds.add(createdTargetId);
                  void win.webContents.debugger
                    .sendCommand('Target.attachToTarget', {
                      targetId: createdTargetId,
                      flatten: true,
                    })
                    .catch(() => {
                      attachedWorkerTargetIds.delete(createdTargetId);
                    });
                }
              }
              return;
            }

            if (method === 'Debugger.paused') {
              const eventSessionId =
                typeof maybeSessionId === 'string' && maybeSessionId.length > 0
                  ? maybeSessionId
                  : typeof rec?.sessionId === 'string'
                    ? rec.sessionId
                    : '';
              if (
                !eventSessionId ||
                !workerChildSessions.has(eventSessionId) ||
                workerPausedHandledSessions.has(eventSessionId)
              ) {
                return;
              }
              workerPausedHandledSessions.add(eventSessionId);
              const breakpointId = workerBreakpointBySession.get(eventSessionId) ?? '';
              workerBreakpointBySession.delete(eventSessionId);
              const callFrames = Array.isArray(rec?.callFrames) ? rec.callFrames : [];
              const firstFrame =
                callFrames.length > 0 &&
                typeof callFrames[0] === 'object' &&
                callFrames[0] !== null &&
                !Array.isArray(callFrames[0])
                  ? (callFrames[0] as Record<string, unknown>)
                  : null;
              const topCallFrameId =
                typeof firstFrame?.callFrameId === 'string' && firstFrame.callFrameId.length > 0
                  ? firstFrame.callFrameId
                  : '';
              if (!win.isDestroyed() && win.webContents.debugger.isAttached()) {
                void (async () => {
                  if (breakpointId) {
                    await win.webContents.debugger
                      .sendCommand('Debugger.removeBreakpoint', { breakpointId }, eventSessionId)
                      .catch(() => undefined);
                  }
                  if (topCallFrameId) {
                    await win.webContents.debugger
                      .sendCommand(
                        'Debugger.evaluateOnCallFrame',
                        {
                          callFrameId: topCallFrameId,
                          expression: workerWorldScript,
                          silent: true,
                        },
                        eventSessionId,
                      )
                      .catch(() => undefined);
                  } else {
                    await win.webContents.debugger
                      .sendCommand(
                        'Runtime.evaluate',
                        {
                          expression: workerWorldScript,
                          silent: true,
                        },
                        eventSessionId,
                      )
                      .catch(() => undefined);
                  }
                  await win.webContents.debugger
                    .sendCommand('Debugger.resume', {}, eventSessionId)
                    .catch(() => undefined);
                  await win.webContents.debugger
                    .sendCommand('Debugger.disable', {}, eventSessionId)
                    .catch(() => undefined);
                })();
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
            const attachedTargetId =
              typeof targetInfo?.targetId === 'string' ? targetInfo.targetId : '';
            if (attachedTargetId) {
              attachedWorkerTargetIds.add(attachedTargetId);
              sessionIdToTargetId.set(childSessionId, attachedTargetId);
            }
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
                        platform: navigatorPlatform,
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
                    if (rec?.waitingForDebugger === false) {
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
                    } else {
                      try {
                        await win.webContents.debugger.sendCommand(
                          'Debugger.enable',
                          {},
                          childSessionId,
                        );
                        const bpResp = await win.webContents.debugger.sendCommand(
                          'Debugger.setInstrumentationBreakpoint',
                          { instrumentation: 'beforeScriptExecution' },
                          childSessionId,
                        );
                        if (
                          bpResp &&
                          typeof bpResp === 'object' &&
                          !Array.isArray(bpResp) &&
                          typeof (bpResp as Record<string, unknown>).breakpointId === 'string' &&
                          ((bpResp as Record<string, unknown>).breakpointId as string).length > 0
                        ) {
                          workerBreakpointBySession.set(
                            childSessionId,
                            (bpResp as Record<string, unknown>).breakpointId as string,
                          );
                        }
                      } catch {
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
                        await win.webContents.debugger
                          .sendCommand('Runtime.disable', {}, childSessionId)
                          .catch(() => undefined);
                      }
                    }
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
                          deviceScaleFactor: effectivePixelRatio,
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
          platform: navigatorPlatform,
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
          deviceScaleFactor: effectivePixelRatio,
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
        const selfTargetResp = await win.webContents.debugger
          .sendCommand('Target.getTargetInfo')
          .catch(() => null);
        if (
          selfTargetResp &&
          typeof selfTargetResp === 'object' &&
          !Array.isArray(selfTargetResp)
        ) {
          const selfInfo = (selfTargetResp as Record<string, unknown>).targetInfo;
          if (
            selfInfo &&
            typeof selfInfo === 'object' &&
            !Array.isArray(selfInfo) &&
            typeof (selfInfo as Record<string, unknown>).browserContextId === 'string' &&
            ((selfInfo as Record<string, unknown>).browserContextId as string).length > 0
          ) {
            ownBrowserContextId = (selfInfo as Record<string, unknown>)
              .browserContextId as string;
          }
        }
        await win.webContents.debugger
          .sendCommand('Target.setDiscoverTargets', { discover: true })
          .catch(() => undefined);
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
        pixelRatio: effectivePixelRatio,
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
      const partition = `persist:claudedeck-p-${profileId}`;
      const safeFolderName = /^[A-Za-z0-9_-]+$/.test(profileId)
        ? `claudedeck-p-${profileId}`
        : null;
      const partitionDiskDir =
        this.userDataDir && safeFolderName
          ? path.join(this.userDataDir, 'Partitions', safeFolderName)
          : null;

      if (this.userDataDir !== null && !this.instantiatedPartitions.has(partition)) {
        if (partitionDiskDir && fs.existsSync(partitionDiskDir)) {
          await fs.promises.rm(partitionDiskDir, { recursive: true, force: true });
        }
        return;
      }

      const electron = await this.getElectron();
      const ses = electron.session.fromPartition(partition);
      this.instantiatedPartitions.add(partition);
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
