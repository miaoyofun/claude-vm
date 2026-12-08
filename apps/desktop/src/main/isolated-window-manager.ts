import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  BrowserWindow as ElectronBrowserWindow,
  BrowserWindowConstructorOptions,
  ProxyConfig,
  Session as ElectronSession,
} from 'electron';
import {
  DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
  EDGE_SAFE_CANVAS_PERTURB_SNIPPET,
  SAFE_DEVICE_MEMORY_BUCKETS,
  buildDeepParityRealmPatchSource,
  clampW3cDeviceMemory,
  resolvePersonaArchitecture,
  resolvePersonaPlatformVersion,
  resolveSafeDeviceMemory,
  selectDeterministicHardwareGpuTuple,
  type HardwareGpuTuple,
  type SafeDesktopDeviceMemoryGb,
} from '@claudedeck/fingerprint';
import {
  IsolatedWindowInfoSchema,
  IsolatedWindowTargetSchema,
  OpenIsolatedWindowInputSchema,
  isPrivateOrLocalHostname,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  resolveEffectiveDisplayScale,
  type AlignedGeoLocale,
  type CanvasPolicy,
  type IsolatedWindowInfo,
  type IsolatedWindowTarget,
  type OpenIsolatedWindowInput,
  type OsPersona,
  type Profile,
  type WebGLPolicy,
} from '@claudedeck/shared';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SIDE_BY_SIDE_GUTTER_PX = 8;
const DEFAULT_COMPANION_WIDTH_PX = 380;
const AUDIO_SINK_NAME_REGEX = /^[a-z0-9_-]{4,64}$/i;

export const PARTITION_DIR_NAME_REGEX = /^claudedeck-p-[a-zA-Z0-9_-]+$/;
export const PENDING_PARTITION_DELETES_FILENAME = 'pending-partition-deletes.json';

function normalizePartitionEpoch(partitionEpoch?: number): number {
  if (
    typeof partitionEpoch !== 'number' ||
    !Number.isInteger(partitionEpoch) ||
    partitionEpoch < 0
  ) {
    return 0;
  }
  return partitionEpoch;
}

export function resolveProfilePartitionDirName(profileId: string, partitionEpoch = 0): string {
  const epoch = normalizePartitionEpoch(partitionEpoch);
  return epoch > 0 ? `claudedeck-p-${profileId}-e${epoch}` : `claudedeck-p-${profileId}`;
}

export function resolveProfilePartition(profileId: string, partitionEpoch = 0): string {
  return `persist:${resolveProfilePartitionDirName(profileId, partitionEpoch)}`;
}

function readPendingPartitionDeletesFileSync(queuePath: string): string[] {
  const queueStat = fs.lstatSync(queuePath, { throwIfNoEntry: false });
  if (!queueStat || queueStat.isSymbolicLink() || !queueStat.isFile()) {
    return [];
  }
  try {
    const realParent = fs.realpathSync(path.dirname(queuePath));
    const realQueue = fs.realpathSync(queuePath);
    if (path.dirname(realQueue) !== realParent || path.basename(realQueue) !== path.basename(queuePath)) {
      return [];
    }
    const raw = fs.readFileSync(realQueue, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((item): item is string => typeof item === 'string');
    }
    if (
      parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed) &&
      Array.isArray((parsed as { pending?: unknown }).pending)
    ) {
      return ((parsed as { pending: unknown[] }).pending).filter(
        (item): item is string => typeof item === 'string',
      );
    }
  } catch {
    // Ignore malformed pending-delete queue file
  }
  return [];
}

function writePendingPartitionDeletesAtomicSync(queuePath: string, entries: readonly string[]): void {
  const dir = path.dirname(queuePath);
  const preDirStat = fs.lstatSync(dir, { throwIfNoEntry: false });
  if (preDirStat) {
    if (preDirStat.isSymbolicLink() || !preDirStat.isDirectory()) {
      throw new Error('Refusing to write pending partition delete queue into a symlinked directory.');
    }
  } else {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const postDirStat = fs.lstatSync(dir, { throwIfNoEntry: false });
  if (!postDirStat || postDirStat.isSymbolicLink() || !postDirStat.isDirectory()) {
    throw new Error('Refusing to write pending partition delete queue into a non-directory path.');
  }
  const existingQueueStat = fs.lstatSync(queuePath, { throwIfNoEntry: false });
  if (existingQueueStat && (existingQueueStat.isSymbolicLink() || !existingQueueStat.isFile())) {
    throw new Error('Refusing to overwrite symlinked or non-file pending partition delete queue.');
  }

  const tmpPath = `${queuePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(entries, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
      flag: 'wx',
    });
    fs.renameSync(tmpPath, queuePath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Ignore temp cleanup failure
    }
    throw err;
  }
}

export function enqueuePendingPartitionDeleteSync(
  userDataDir: string,
  partitionDirName: string,
): boolean {
  const rawUserDataDir = typeof userDataDir === 'string' ? userDataDir.trim() : '';
  const candidate =
    typeof partitionDirName === 'string'
      ? partitionDirName.trim().replace(/^persist:/, '')
      : '';
  if (!rawUserDataDir || !PARTITION_DIR_NAME_REGEX.test(candidate)) {
    return false;
  }
  const resolvedUserDataDir = path.resolve(rawUserDataDir);
  const userDataStat = fs.lstatSync(resolvedUserDataDir, { throwIfNoEntry: false });
  if (userDataStat && (userDataStat.isSymbolicLink() || !userDataStat.isDirectory())) {
    return false;
  }
  const queuePath = path.join(resolvedUserDataDir, PENDING_PARTITION_DELETES_FILENAME);
  const queueStat = fs.lstatSync(queuePath, { throwIfNoEntry: false });
  if (queueStat && (queueStat.isSymbolicLink() || !queueStat.isFile())) {
    return false;
  }
  const existing = readPendingPartitionDeletesFileSync(queuePath).filter((item) =>
    PARTITION_DIR_NAME_REGEX.test(item),
  );
  if (!existing.includes(candidate)) {
    existing.push(candidate);
  }
  writePendingPartitionDeletesAtomicSync(queuePath, existing);
  return true;
}

export function sweepPendingPartitionDeletesSync(
  userDataDir: string,
  livePartitionNames?: Iterable<string>,
): { removed: string[]; remaining: string[] } {
  const resolvedUserDataDir =
    typeof userDataDir === 'string' && userDataDir.trim().length > 0
      ? path.resolve(userDataDir)
      : '';
  if (!resolvedUserDataDir) {
    return { removed: [], remaining: [] };
  }
  const userDataStat = fs.lstatSync(resolvedUserDataDir, { throwIfNoEntry: false });
  if (!userDataStat || userDataStat.isSymbolicLink() || !userDataStat.isDirectory()) {
    return { removed: [], remaining: [] };
  }
  let realUserDataDir: string;
  try {
    realUserDataDir = fs.realpathSync(resolvedUserDataDir);
  } catch {
    return { removed: [], remaining: [] };
  }

  const queuePath = path.join(resolvedUserDataDir, PENDING_PARTITION_DELETES_FILENAME);
  const queueStat = fs.lstatSync(queuePath, { throwIfNoEntry: false });
  if (!queueStat || queueStat.isSymbolicLink() || !queueStat.isFile()) {
    return { removed: [], remaining: [] };
  }
  try {
    const realQueuePath = fs.realpathSync(queuePath);
    if (
      path.dirname(realQueuePath) !== realUserDataDir ||
      path.basename(realQueuePath) !== PENDING_PARTITION_DELETES_FILENAME
    ) {
      return { removed: [], remaining: [] };
    }
  } catch {
    return { removed: [], remaining: [] };
  }

  const liveSet = new Set<string>();
  if (livePartitionNames) {
    for (const rawName of livePartitionNames) {
      if (typeof rawName !== 'string') continue;
      const normalized = rawName.trim().replace(/^persist:/, '');
      if (normalized) {
        liveSet.add(normalized);
      }
    }
  }

  const rawEntries = readPendingPartitionDeletesFileSync(queuePath);
  const seen = new Set<string>();
  const validEntries: string[] = [];
  for (const rawEntry of rawEntries) {
    if (typeof rawEntry !== 'string') {
      continue;
    }
    const name = rawEntry.trim();
    if (!PARTITION_DIR_NAME_REGEX.test(name) || seen.has(name)) {
      continue;
    }
    seen.add(name);
    validEntries.push(name);
  }

  const partitionsDir = path.join(resolvedUserDataDir, 'Partitions');
  const partitionsStat = fs.lstatSync(partitionsDir, { throwIfNoEntry: false });
  let realPartitionsDir: string | null = null;
  if (partitionsStat) {
    if (partitionsStat.isSymbolicLink() || !partitionsStat.isDirectory()) {
      return { removed: [], remaining: validEntries };
    }
    try {
      realPartitionsDir = fs.realpathSync(partitionsDir);
    } catch {
      return { removed: [], remaining: validEntries };
    }
    if (
      path.dirname(realPartitionsDir) !== realUserDataDir ||
      path.basename(realPartitionsDir) !== 'Partitions'
    ) {
      return { removed: [], remaining: validEntries };
    }
  }

  const removed: string[] = [];
  const remaining: string[] = [];

  for (const name of validEntries) {
    if (liveSet.has(name)) {
      remaining.push(name);
      continue;
    }

    if (!partitionsStat || !realPartitionsDir) {
      removed.push(name);
      continue;
    }

    const targetDir = path.resolve(partitionsDir, name);
    if (path.dirname(targetDir) !== partitionsDir || path.basename(targetDir) !== name) {
      continue;
    }

    const leafStat = fs.lstatSync(targetDir, { throwIfNoEntry: false });
    if (!leafStat) {
      removed.push(name);
      continue;
    }
    if (leafStat.isSymbolicLink() || !leafStat.isDirectory()) {
      remaining.push(name);
      continue;
    }

    try {
      const realTargetDir = fs.realpathSync(targetDir);
      if (
        path.dirname(realTargetDir) !== realPartitionsDir ||
        path.basename(realTargetDir) !== name
      ) {
        remaining.push(name);
        continue;
      }
      fs.rmSync(realTargetDir, { recursive: true, force: true });
      removed.push(name);
    } catch {
      remaining.push(name);
    }
  }

  try {
    const liveQueueStat = fs.lstatSync(queuePath, { throwIfNoEntry: false });
    if (liveQueueStat && !liveQueueStat.isSymbolicLink() && liveQueueStat.isFile()) {
      if (remaining.length === 0) {
        fs.rmSync(queuePath, { force: true });
      } else {
        writePendingPartitionDeletesAtomicSync(queuePath, remaining);
      }
    }
  } catch {
    // Non-fatal queue persistence error during early startup sweep
  }

  return { removed, remaining };
}

export const ISOLATED_TRANSLATOR_CHANNELS = {
  GET_CONFIG: 'claudedeck:isolated-i18n:get-config',
  TRANSLATE_INPUT: 'claudedeck:isolated-i18n:translate-input',
  PUSH_OUTPUT: 'claudedeck:isolated-i18n:push-output',
} as const;

export interface CompanionWindowLike {
  isDestroyed(): boolean;
  close(): void;
  setBounds?(bounds: { x: number; y: number; width: number; height: number }): void;
  hide?(): void;
  showInactive?(): void;
}

export interface CompanionWindowFactoryParams {
  profileId: string;
  parentWindow: ElectronBrowserWindow;
  parentBounds: { x: number; y: number; width: number; height: number };
}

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
  expectedDeviceMemory?: SafeDesktopDeviceMemoryGb | 16;
}

export type PartitionDownloadListener = (
  event: Electron.Event,
  item: Electron.DownloadItem,
  webContents: Electron.WebContents,
) => void;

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
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
  removeListener?(event: string, listener: (...args: unknown[]) => void): unknown;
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
  flushStorageData?(): void | Promise<void>;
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
  getURL?(): string;
  readonly mainFrame?: unknown;
}

export interface IsolatedWindowSmokeInspection {
  expectedHardwareConcurrency: number;
  expectedDeviceMemory: SafeDesktopDeviceMemoryGb;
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
  getBounds?(): Bounds;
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

export interface PassiveAccountTelemetrySignal {
  profileId: string;
  email?: string | null;
  plan?: string | null;
  fiveHourUsagePercent?: number;
  sevenDayUsagePercent?: number;
  quotaResetAt?: string | null;
  rateLimitedUntil?: string | null;
  source: 'cdp-headers' | 'web-usage-api';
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
  /** Optional passive telemetry callback receiving sanitized quota/rate-limit signals from claude.ai/api/* responses. */
  onAccountTelemetrySignal?: (signal: PassiveAccountTelemetrySignal) => void;
  /** Optional global download hook notified whenever any managed partition emits `will-download`. */
  onPartitionDownload?: (
    partition: string,
    event: Electron.Event,
    item: Electron.DownloadItem,
    webContents: Electron.WebContents,
  ) => void;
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

export function validateStrictPublicHttpsUrl(rawUrl: string): string {
  return validateStrictHttpsUrl(rawUrl);
}

export function isAllowedIsolatedNavigationUrl(rawUrl: string): boolean {
  return isAllowedIsolatedHttpsUrl(rawUrl);
}

const DEFAULT_CHROME_MAJOR = '156';
const DEFAULT_CHROME_REDUCED_VERSION = `${DEFAULT_CHROME_MAJOR}.0.0.0`;
const DEFAULT_CHROME_FULL_VERSION = `${DEFAULT_CHROME_MAJOR}.0.7200.84`;
const DEFAULT_CLEAN_CHROME_UA = `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${DEFAULT_CHROME_REDUCED_VERSION} Safari/537.36`;

const HARDWARE_CONCURRENCY_BUCKETS = [4, 6, 8, 10, 12, 16] as const;
export const DEVICE_MEMORY_BUCKETS: readonly SafeDesktopDeviceMemoryGb[] = SAFE_DEVICE_MEMORY_BUCKETS;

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

export interface BuildChromeUserAgentMetadataOptions {
  /** Real unreduced Chromium full version (e.g. '156.0.7200.84') extracted BEFORE UA zeroing. */
  fullVersion?: string | null;
  /** Deterministic per-profile seed (e.g. machineId) for 2026 platformVersion selection. */
  seed?: string | null;
  /** Selected HardwareGpuTuple for coherent persona architecture resolution (never host process.arch). */
  hardwareGpuTuple?: HardwareGpuTuple | null;
}

export interface ProfileHardwareProfile {
  hardwareConcurrency: number;
  deviceMemory: SafeDesktopDeviceMemoryGb;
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

export function extractChromeFullVersion(
  rawUa: string,
  fallbackChromeVersion?: string,
): string {
  const versionMatch = /Chrome\/(\d+\.\d+\.\d+\.\d+)/i.exec(rawUa);
  const matchedVersion = versionMatch?.[1] ?? '';
  if (matchedVersion && !matchedVersion.endsWith('.0.0.0')) {
    return matchedVersion;
  }

  const fallback =
    typeof fallbackChromeVersion === 'string' && fallbackChromeVersion.trim().length > 0
      ? fallbackChromeVersion.trim()
      : typeof process !== 'undefined' && typeof process.versions?.chrome === 'string'
        ? process.versions.chrome.trim()
        : '';
  const parsedMajor = matchedVersion ? matchedVersion.split('.')[0] ?? null : null;

  if (/^\d+\.\d+\.\d+\.\d+$/.test(fallback) && !fallback.endsWith('.0.0.0')) {
    if (!parsedMajor || fallback.split('.')[0] === parsedMajor) {
      return fallback;
    }
  }

  if (parsedMajor) {
    return parsedMajor === DEFAULT_CHROME_MAJOR
      ? DEFAULT_CHROME_FULL_VERSION
      : `${parsedMajor}.0.7200.84`;
  }

  return DEFAULT_CHROME_FULL_VERSION;
}

export function formatSecChUaFullVersionList(
  fullVersionList: readonly ChromeUserAgentBrandVersion[],
): string {
  return fullVersionList
    .map((entry) => `"${entry.brand.replace(/"/g, '\\"')}";v="${entry.version.replace(/"/g, '\\"')}"`)
    .join(', ');
}

export function buildChromeUserAgentMetadata(
  rawOrCleanUa: string,
  platformOrPersona: NodeJS.Platform | OsPersona = process.platform,
  archOrOptions?: string | BuildChromeUserAgentMetadataOptions,
  webglRenderer?: string | null,
  explicitOptions?: BuildChromeUserAgentMetadataOptions,
): ChromeUserAgentMetadata {
  const options: BuildChromeUserAgentMetadataOptions | undefined =
    typeof archOrOptions === 'object' && archOrOptions !== null ? archOrOptions : explicitOptions;

  const explicitFullVersion =
    typeof options?.fullVersion === 'string' &&
    /^\d+\.\d+\.\d+\.\d+$/.test(options.fullVersion.trim()) &&
    !options.fullVersion.trim().endsWith('.0.0.0')
      ? options.fullVersion.trim()
      : null;
  const fullVersion = explicitFullVersion ?? extractChromeFullVersion(rawOrCleanUa);
  const major = fullVersion.split('.')[0] ?? DEFAULT_CHROME_MAJOR;
  const brandSeed = Math.max(0, Number.parseInt(major, 10) || Number.parseInt(DEFAULT_CHROME_MAJOR, 10));

  const greaseChar1 = GREASEY_BRAND_CHARS[brandSeed % GREASEY_BRAND_CHARS.length]!;
  const greaseChar2 = GREASEY_BRAND_CHARS[(brandSeed + 1) % GREASEY_BRAND_CHARS.length]!;
  const greaseBrand = `Not${greaseChar1}A${greaseChar2}Brand`;
  const greaseMajor = GREASEY_BRAND_VERSIONS[brandSeed % GREASEY_BRAND_VERSIONS.length]!;
  const greaseFullVersion = `${greaseMajor}.0.0.0`;
  const order = BRAND_ORDER_PERMUTATIONS[brandSeed % BRAND_ORDER_PERMUTATIONS.length]!;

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

  const osPersona: OsPersona =
    platformOrPersona === 'macos' ||
    platformOrPersona === 'windows' ||
    platformOrPersona === 'linux'
      ? platformOrPersona
      : resolveIsolatedOsPersona(undefined, platformOrPersona);

  const metadataPlatform: 'macOS' | 'Windows' | 'Linux' =
    osPersona === 'macos' ? 'macOS' : osPersona === 'windows' ? 'Windows' : 'Linux';

  const platformSeed =
    typeof options?.seed === 'string' && options.seed.trim().length > 0
      ? options.seed.trim()
      : `${osPersona}:${fullVersion}`;
  const platformVersion = resolvePersonaPlatformVersion(osPersona, platformSeed);

  const resolvedTuple: HardwareGpuTuple | undefined = options?.hardwareGpuTuple ?? undefined;
  const archInfo = resolvePersonaArchitecture(osPersona, resolvedTuple);
  let architecture: 'arm' | 'x86' = archInfo.architecture;
  if (!resolvedTuple && osPersona === 'macos' && typeof webglRenderer === 'string') {
    if (/\bApple M\d/i.test(webglRenderer)) {
      architecture = 'arm';
    } else if (/\b(?:Intel|AMD|Radeon|NVIDIA)\b/i.test(webglRenderer)) {
      architecture = 'x86';
    }
  }

  return {
    brands: order.map((idx) => baseBrands[idx]!),
    fullVersionList: order.map((idx) => baseFullVersionList[idx]!),
    fullVersion,
    platform: metadataPlatform,
    platformVersion,
    architecture,
    model: archInfo.model,
    mobile: false,
    bitness: archInfo.bitness,
    wow64: false,
    formFactors: ['Desktop'],
  };
}

export function deriveProfileHardwareProfile(machineId: string): ProfileHardwareProfile {
  const digest = crypto.createHash('sha256').update(machineId, 'utf8').digest();
  const hardwareConcurrency =
    HARDWARE_CONCURRENCY_BUCKETS[digest.readUInt32BE(0) % HARDWARE_CONCURRENCY_BUCKETS.length]!;
  const safeMem = resolveSafeDeviceMemory(machineId);
  const deviceMemory: SafeDesktopDeviceMemoryGb = safeMem === 4 ? 4 : 8;
  const rawSeed = digest.readUInt32BE(8);
  const noiseSeed = rawSeed === 0 ? 1 : rawSeed;

  return {
    hardwareConcurrency,
    deviceMemory,
    noiseSeed,
  };
}

export function resolveIsolatedOsPersona(
  explicitPersona?: OsPersona | null,
  platform: NodeJS.Platform = process.platform,
): OsPersona {
  if (explicitPersona === 'macos' || explicitPersona === 'windows' || explicitPersona === 'linux') {
    return explicitPersona;
  }
  if (platform === 'darwin') {
    return 'macos';
  }
  if (platform === 'win32') {
    return 'windows';
  }
  return 'linux';
}

export function osPersonaToNodePlatform(osPersona: OsPersona): NodeJS.Platform {
  if (osPersona === 'macos') {
    return 'darwin';
  }
  if (osPersona === 'windows') {
    return 'win32';
  }
  return 'linux';
}

export function alignUserAgentForOsPersona(cleanUa: string, osPersona: OsPersona): string {
  const osToken =
    osPersona === 'macos'
      ? 'Macintosh; Intel Mac OS X 10_15_7'
      : osPersona === 'windows'
        ? 'Windows NT 10.0; Win64; x64'
        : 'X11; Linux x86_64';
  if (/^Mozilla\/5\.0\s*\([^)]+\)/i.test(cleanUa)) {
    return cleanUa.replace(/^Mozilla\/5\.0\s*\([^)]+\)/i, `Mozilla/5.0 (${osToken})`);
  }
  return `Mozilla/5.0 (${osToken}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${DEFAULT_CHROME_REDUCED_VERSION} Safari/537.36`;
}

export function deriveProfileWebglIdentity(
  machineId: string,
  graphicsBackend: string,
  platformOrPersona: NodeJS.Platform | OsPersona = process.platform,
): ProfileWebglIdentity {
  const normalizedBackend = graphicsBackend.trim().toLowerCase();
  if (normalizedBackend === 'swiftshader') {
    return { ...SWIFTSHADER_WEBGL_IDENTITY };
  }

  const osPersona: OsPersona =
    platformOrPersona === 'macos' ||
    platformOrPersona === 'windows' ||
    platformOrPersona === 'linux'
      ? platformOrPersona !== 'linux'
        ? platformOrPersona
        : 'linux'
      : resolveIsolatedOsPersona(undefined, platformOrPersona);

  if ((normalizedBackend === '' || normalizedBackend === 'auto') && osPersona !== 'linux') {
    try {
      const tuple = selectDeterministicHardwareGpuTuple(machineId, osPersona);
      return {
        vendor: tuple.webglVendor,
        renderer: tuple.webglRenderer,
      };
    } catch {
      // Fall back to static pool below if machineId is non-standard in unit tests
    }
  }

  let pool: readonly ProfileWebglIdentity[];
  if (osPersona === 'macos') {
    pool =
      normalizedBackend === 'angle-opengl' ? DARWIN_OPENGL_WEBGL_POOL : DARWIN_METAL_WEBGL_POOL;
  } else if (osPersona === 'windows') {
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
  'page',
  'other',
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
  allowedSelfTestDataUrl: string | ReadonlySet<string> | null = null,
): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return false;
  }
  const hasAllowedDataUrls =
    typeof allowedSelfTestDataUrl === 'string'
      ? allowedSelfTestDataUrl.length > 0
      : allowedSelfTestDataUrl !== null && allowedSelfTestDataUrl.size > 0;
  if (typeof allowedSelfTestDataUrl === 'string' && trimmed === allowedSelfTestDataUrl) {
    return true;
  }
  if (
    allowedSelfTestDataUrl !== null &&
    typeof allowedSelfTestDataUrl !== 'string' &&
    allowedSelfTestDataUrl.has(trimmed)
  ) {
    return true;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }

  if (parsed.protocol === 'blob:') {
    if (hasAllowedDataUrls && /^blob:null\/[0-9a-f-]+$/i.test(trimmed)) {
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
  audioSinkName?: string;
  audioMaxChannels?: 2 | 4;
  /** Optional OS persona used when generating unified deep parity inside patchRealm(G). */
  osPersona?: OsPersona;
  /** Optional profile machineId used to seed unified deep parity (blinded via SHA-256, never embedded raw). */
  machineId?: string;
  /** Optional pre-built `(G, markAsNative?, sharedNativeMap?) => void` patcher expression from `buildDeepParityRealmPatchSource`. */
  deepParityRealmPatchSource?: string;
}

export function resolveAudioMaxChannels(sinkName?: string | null): 2 | 4 {
  if (typeof sinkName === 'string' && /(?:4i4|204hd|404hd|ur24c|ur44c)/i.test(sinkName)) {
    return 4;
  }
  return 2;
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
  const deviceMemory: SafeDesktopDeviceMemoryGb =
    typeof params.deviceMemory === 'number' &&
    Number.isFinite(params.deviceMemory) &&
    params.deviceMemory > 0
      ? clampW3cDeviceMemory(params.deviceMemory) === 4
        ? 4
        : 8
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
  const audioSinkName =
    typeof params.audioSinkName === 'string' && AUDIO_SINK_NAME_REGEX.test(params.audioSinkName)
      ? params.audioSinkName
      : null;
  const audioMaxChannels: 2 | 4 =
    params.audioMaxChannels === 4 ||
    (params.audioMaxChannels === undefined && resolveAudioMaxChannels(audioSinkName) === 4)
      ? 4
      : 2;

  const effectiveMachineId =
    typeof params.machineId === 'string' && params.machineId.trim().length > 0
      ? params.machineId.trim()
      : `isolated-fallback-${noiseSeed || 1}-${realmGuardToken}`;
  const effectivePersona: OsPersona = params.osPersona ?? 'macos';
  const fallbackGpuTuple = selectDeterministicHardwareGpuTuple(effectiveMachineId, effectivePersona);

  const webgpuMeta = (() => {
    const v = (webglVendor ?? '').toLowerCase();
    const r = (webglRenderer ?? '').toLowerCase();
    if (v.includes('(google)') || r.includes('swiftshader')) {
      return {
        vendor: 'google',
        architecture: 'swiftshader',
        isFallbackAdapter: true,
        subgroupMinSize: 4,
        subgroupMaxSize: 128,
      };
    }
    if (v.includes('(nvidia)') || r.includes('nvidia')) {
      return {
        vendor: 'nvidia',
        architecture: r.includes('rtx 40') ? 'lovelace' : 'ampere',
        isFallbackAdapter: false,
        subgroupMinSize: 32,
        subgroupMaxSize: 32,
      };
    }
    if (v.includes('(amd)') || r.includes('radeon') || r.includes('amd')) {
      return {
        vendor: 'amd',
        architecture: r.includes('rx 7') ? 'rdna-3' : 'rdna-2',
        isFallbackAdapter: false,
        subgroupMinSize: 32,
        subgroupMaxSize: 64,
      };
    }
    if (v.includes('(intel)') || r.includes('intel')) {
      return {
        vendor: 'intel',
        architecture: 'gen-12lp',
        isFallbackAdapter: false,
        subgroupMinSize: 8,
        subgroupMaxSize: 32,
      };
    }
    if (v.includes('(mesa)') || r.includes('llvmpipe')) {
      return {
        vendor: 'mesa',
        architecture: 'llvmpipe',
        isFallbackAdapter: false,
        subgroupMinSize: 8,
        subgroupMaxSize: 8,
      };
    }
    if (v.includes('(apple)') || r.includes('apple')) {
      return {
        vendor: 'apple',
        architecture: 'metal-3',
        isFallbackAdapter: false,
        subgroupMinSize: 4,
        subgroupMaxSize: 64,
      };
    }
    return {
      vendor: fallbackGpuTuple.webgpuVendor,
      architecture: fallbackGpuTuple.webgpuArchitecture,
      isFallbackAdapter: false,
      subgroupMinSize: fallbackGpuTuple.webgpuSubgroupMinSize,
      subgroupMaxSize: fallbackGpuTuple.webgpuSubgroupMaxSize,
    };
  })();

  const deepParityPatchExpr =
    typeof params.deepParityRealmPatchSource === 'string' &&
    params.deepParityRealmPatchSource.trim().length > 0
      ? params.deepParityRealmPatchSource.trim()
      : buildDeepParityRealmPatchSource({
          machineId: effectiveMachineId,
          osPersona: effectivePersona,
          webglPolicy: params.webgl,
          canvasPolicy: params.canvas,
          webglVendorOverride: webglVendor,
          webglRendererOverride: webglRenderer,
          sharedNativeMapSymbol: DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
          realmGuardToken,
        });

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
    webgpuMeta,
    realmGuardToken,
    audioSinkName,
    audioMaxChannels,
  });

  return `(() => {
    'use strict';
    const cfg = Object.freeze(${safeConfigLiteral});
    const REALM_GUARD_SYM = Symbol.for(cfg.realmGuardToken);
    const SHARED_WM_SYM = Symbol.for('__cd_wm_' + cfg.realmGuardToken);
    const SHARED_NATIVE_MAP_SYM = Symbol.for(${JSON.stringify(DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL)});
    const patchDeepParityForRealm = ${deepParityPatchExpr};

    const isWeakMapLike = (candidate) =>
      Boolean(
        candidate instanceof WeakMap ||
          (candidate &&
            typeof candidate === 'object' &&
            typeof candidate.get === 'function' &&
            typeof candidate.set === 'function' &&
            typeof candidate.has === 'function'),
      );

    const tryAcquireSharedWeakMap = (winCandidate, allowSelf = false) => {
      try {
        if (!winCandidate || (!allowSelf && typeof window !== 'undefined' && winCandidate === window)) {
          return null;
        }
        const candidateToString =
          winCandidate.Function &&
          winCandidate.Function.prototype &&
          winCandidate.Function.prototype.toString;
        if (typeof candidateToString !== 'function') return null;
        const probe = function () {};
        probe[SHARED_WM_SYM] = cfg.realmGuardToken;
        const shared = candidateToString.call(probe);
        if (isWeakMapLike(shared)) {
          return shared;
        }
        const symProbe = function () {};
        symProbe[SHARED_NATIVE_MAP_SYM] = cfg.realmGuardToken;
        const sharedBySym = candidateToString.call(symProbe);
        if (isWeakMapLike(sharedBySym)) {
          return sharedBySym;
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

    ${EDGE_SAFE_CANVAS_PERTURB_SNIPPET}
    const perturbImageDataAtOrigin = perturbEdgeSafeImageData;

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
    const TAINTED_CREATEIMAGEBITMAP_MSG =
      "Failed to execute 'createImageBitmap' on 'Window': The canvas has been tainted by cross-origin data.";
    const TAINTED_WEBGPU_COPY_MSG =
      "Failed to execute 'copyExternalImageToTexture' on 'GPUQueue': Origin-tainted source may not be copied.";

    const fnv1a32 = (str) => {
      let h = 0x811c9dc5;
      for (let i = 0; i < str.length; i += 1) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
      }
      return h >>> 0;
    };

    const audioNoiseSeed =
      cfg.noiseSeed > 0
        ? typeof cfg.audioSinkName === 'string' && cfg.audioSinkName.length > 0
          ? ((cfg.noiseSeed ^ fnv1a32(cfg.audioSinkName)) >>> 0) || 0x9e3779b9
          : cfg.noiseSeed >>> 0
        : 0;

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

      const createMarkAsNativeForMap = (targetMap) => {
        const targetSet =
          targetMap === maskedNativeFns
            ? (fn, str) => wmSet(maskedNativeFns, fn, str)
            : (fn, str) => {
                try {
                  if (targetMap && typeof targetMap.set === 'function') {
                    targetMap.set(fn, str);
                  }
                } catch {}
              };
        return (fn, name, expectedLength) => {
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
          targetSet(fn, 'function ' + safeName + '() { [native code] }');
          return fn;
        };
      };

      const protoIsPrototypeOf = Function.prototype.call.bind(RObject.prototype.isPrototypeOf);
      const createSafeDefineWithMarker = (markerFn) => (target, prop, getter, brandCheckCtor) => {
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
          markerFn(nativeGetter, 'get ' + prop, 0);
          RObject.defineProperty(target, prop, {
            get: nativeGetter,
            set: undefined,
            configurable: true,
            enumerable: true,
          });
        } catch {}
      };

      const attachFrameRealmHooks = (markerFn, defineFn) => {
        const captureFrameGetters = (FrameCtor) => {
          if (typeof FrameCtor !== 'function' || !FrameCtor.prototype) {
            return { cwGet: null, cdGet: null };
          }
          const proto = FrameCtor.prototype;
          const cwDesc = RObject.getOwnPropertyDescriptor(proto, 'contentWindow');
          const cdDesc = RObject.getOwnPropertyDescriptor(proto, 'contentDocument');
          return {
            cwGet: cwDesc && typeof cwDesc.get === 'function' ? cwDesc.get : null,
            cdGet: cdDesc && typeof cdDesc.get === 'function' ? cdDesc.get : null,
          };
        };

        const iframeNativeGetters = captureFrameGetters(G.HTMLIFrameElement);
        const frameNativeGetters = captureFrameGetters(G.HTMLFrameElement);
        const objectNativeGetters = captureFrameGetters(G.HTMLObjectElement);

        const patchFrameOwnerProto = (FrameCtor, nativeGetters) => {
          if (typeof FrameCtor !== 'function' || !FrameCtor.prototype) return;
          const proto = FrameCtor.prototype;
          if (nativeGetters.cwGet) {
            const origCwGet = nativeGetters.cwGet;
            defineFn(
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
          if (nativeGetters.cdGet) {
            const origCdGet = nativeGetters.cdGet;
            defineFn(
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
        patchFrameOwnerProto(G.HTMLIFrameElement, iframeNativeGetters);
        patchFrameOwnerProto(G.HTMLFrameElement, frameNativeGetters);
        patchFrameOwnerProto(G.HTMLObjectElement, objectNativeGetters);

        const isFrameLikeElement = (el) => {
          if (!el || typeof el !== 'object') return false;
          if (typeof G.HTMLIFrameElement === 'function' && el instanceof G.HTMLIFrameElement) {
            return true;
          }
          if (typeof G.HTMLFrameElement === 'function' && el instanceof G.HTMLFrameElement) {
            return true;
          }
          if (typeof G.HTMLObjectElement === 'function' && el instanceof G.HTMLObjectElement) {
            return true;
          }
          try {
            const rawName =
              typeof el.tagName === 'string'
                ? el.tagName
                : typeof el.nodeName === 'string'
                  ? el.nodeName
                  : '';
            const upper = rawName.toUpperCase();
            return upper === 'IFRAME' || upper === 'FRAME' || upper === 'OBJECT';
          } catch {
            return false;
          }
        };

        const patchSingleFrameElement = (el) => {
          if (!isFrameLikeElement(el)) return;
          let childWin = null;
          try {
            if (
              iframeNativeGetters.cwGet &&
              typeof G.HTMLIFrameElement === 'function' &&
              el instanceof G.HTMLIFrameElement
            ) {
              childWin = iframeNativeGetters.cwGet.call(el);
            } else if (
              frameNativeGetters.cwGet &&
              typeof G.HTMLFrameElement === 'function' &&
              el instanceof G.HTMLFrameElement
            ) {
              childWin = frameNativeGetters.cwGet.call(el);
            } else if (
              objectNativeGetters.cwGet &&
              typeof G.HTMLObjectElement === 'function' &&
              el instanceof G.HTMLObjectElement
            ) {
              childWin = objectNativeGetters.cwGet.call(el);
            } else if ('contentWindow' in el) {
              childWin = el.contentWindow;
            }
          } catch {}
          if (childWin) {
            try {
              patchRealm(childWin);
            } catch {}
          }
          try {
            let childDoc = null;
            if (
              iframeNativeGetters.cdGet &&
              typeof G.HTMLIFrameElement === 'function' &&
              el instanceof G.HTMLIFrameElement
            ) {
              childDoc = iframeNativeGetters.cdGet.call(el);
            } else if (
              frameNativeGetters.cdGet &&
              typeof G.HTMLFrameElement === 'function' &&
              el instanceof G.HTMLFrameElement
            ) {
              childDoc = frameNativeGetters.cdGet.call(el);
            } else if (
              objectNativeGetters.cdGet &&
              typeof G.HTMLObjectElement === 'function' &&
              el instanceof G.HTMLObjectElement
            ) {
              childDoc = objectNativeGetters.cdGet.call(el);
            } else if ('contentDocument' in el) {
              childDoc = el.contentDocument;
            }
            if (childDoc && childDoc.defaultView) {
              patchRealm(childDoc.defaultView);
            }
          } catch {}
        };

        const collectFrameElementsFromNode = (root, out) => {
          if (!root || typeof root !== 'object') return;
          const nt = root.nodeType;
          if (typeof nt === 'number' && nt !== 1 && nt !== 9 && nt !== 11) {
            return;
          }
          if (isFrameLikeElement(root)) {
            out.push(root);
          }
          if (typeof root.childElementCount === 'number' && root.childElementCount === 0) {
            return;
          }
          try {
            if (typeof root.querySelectorAll === 'function') {
              const list = root.querySelectorAll('iframe, frame, object');
              if (list && typeof list.length === 'number') {
                for (let i = 0; i < list.length; i += 1) {
                  if (list[i]) out.push(list[i]);
                }
                return;
              }
            }
          } catch {}
          try {
            const children = root.childNodes || root.children;
            if (children && typeof children.length === 'number') {
              for (let i = 0; i < children.length; i += 1) {
                collectFrameElementsFromNode(children[i], out);
              }
            }
          } catch {}
        };

        const wrapDomNodeMutator = (proto, methodName, expectedLength) => {
          if (!proto || typeof proto[methodName] !== 'function') return;
          const origFn = proto[methodName];
          const wrapped = {
            [methodName](...args) {
              const candidates = [];
              for (let i = 0; i < args.length; i += 1) {
                collectFrameElementsFromNode(args[i], candidates);
              }
              let ret;
              try {
                ret = Reflect.apply(origFn, this, args);
              } catch (err) {
                throw scrubStack(err, wrapped);
              }
              for (let i = 0; i < candidates.length; i += 1) {
                patchSingleFrameElement(candidates[i]);
              }
              if (ret && typeof ret === 'object') {
                patchSingleFrameElement(ret);
              }
              return ret;
            },
          }[methodName];
          markerFn(wrapped, methodName, expectedLength);
          try {
            RObject.defineProperty(proto, methodName, {
              value: wrapped,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        };

        const RNode = G.Node;
        const RElement = G.Element;
        if (typeof RNode === 'function' && RNode.prototype) {
          wrapDomNodeMutator(RNode.prototype, 'appendChild', 1);
          wrapDomNodeMutator(RNode.prototype, 'insertBefore', 2);
          wrapDomNodeMutator(RNode.prototype, 'replaceChild', 2);
        }
        if (typeof RElement === 'function' && RElement.prototype) {
          wrapDomNodeMutator(RElement.prototype, 'append', 0);
          wrapDomNodeMutator(RElement.prototype, 'prepend', 0);
          wrapDomNodeMutator(RElement.prototype, 'before', 0);
          wrapDomNodeMutator(RElement.prototype, 'after', 0);
          wrapDomNodeMutator(RElement.prototype, 'replaceWith', 0);
          wrapDomNodeMutator(RElement.prototype, 'insertAdjacentElement', 2);

          if (typeof RElement.prototype.insertAdjacentHTML === 'function') {
            const origInsertAdjHtml = RElement.prototype.insertAdjacentHTML;
            const patchedInsertAdjHtml = {
              insertAdjacentHTML(...args) {
                let parentRef = null;
                try {
                  parentRef = this && typeof this === 'object' ? this.parentNode : null;
                } catch {}
                let ret;
                try {
                  ret = Reflect.apply(origInsertAdjHtml, this, args);
                } catch (err) {
                  throw scrubStack(err, patchedInsertAdjHtml);
                }
                const scanTarget = parentRef || this;
                const found = [];
                collectFrameElementsFromNode(scanTarget, found);
                for (let i = 0; i < found.length; i += 1) {
                  patchSingleFrameElement(found[i]);
                }
                return ret;
              },
            }.insertAdjacentHTML;
            markerFn(patchedInsertAdjHtml, 'insertAdjacentHTML', 2);
            try {
              RObject.defineProperty(RElement.prototype, 'insertAdjacentHTML', {
                value: patchedInsertAdjHtml,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            } catch {}
          }

          const innerHtmlOwner = RObject.getOwnPropertyDescriptor(RElement.prototype, 'innerHTML')
            ? RElement.prototype
            : typeof G.HTMLElement === 'function' &&
                G.HTMLElement.prototype &&
                RObject.getOwnPropertyDescriptor(G.HTMLElement.prototype, 'innerHTML')
              ? G.HTMLElement.prototype
              : null;
          if (innerHtmlOwner) {
            const innerHtmlDesc = RObject.getOwnPropertyDescriptor(innerHtmlOwner, 'innerHTML');
            if (innerHtmlDesc && typeof innerHtmlDesc.set === 'function') {
              const origInnerHtmlSet = innerHtmlDesc.set;
              const patchedInnerHtmlSet = {
                innerHTML(val) {
                  let ret;
                  try {
                    ret = Reflect.apply(origInnerHtmlSet, this, [val]);
                  } catch (err) {
                    throw scrubStack(err, patchedInnerHtmlSet);
                  }
                  const found = [];
                  collectFrameElementsFromNode(this, found);
                  for (let i = 0; i < found.length; i += 1) {
                    patchSingleFrameElement(found[i]);
                  }
                  return ret;
                },
              }.innerHTML;
              markerFn(patchedInnerHtmlSet, 'set innerHTML', 1);
              try {
                RObject.defineProperty(innerHtmlOwner, 'innerHTML', {
                  get: innerHtmlDesc.get,
                  set: patchedInnerHtmlSet,
                  enumerable: innerHtmlDesc.enumerable !== false,
                  configurable: true,
                });
              } catch {}
            }
          }
        }
      };

      if (realmAlreadyPatched) {
        try {
          const activeMap = tryAcquireSharedWeakMap(G, true) || maskedNativeFns;
          const activeMarkAsNative = createMarkAsNativeForMap(activeMap);
          const activeSafeDefine = createSafeDefineWithMarker(activeMarkAsNative);
          if (activeMap && typeof activeMap.has === 'function' && !activeMap.has(RObject.prototype)) {
            activeMap.set(RObject.prototype, 1);
            patchDeepParityForRealm(G, activeMarkAsNative, activeMap);
          }
          // Preload ran before CDP pageWorldScript: still attach CDP iframe hooks so dynamically
          // created child iframes inherit patchDeepParityForRealm with shared [native code] masking!
          attachFrameRealmHooks(activeMarkAsNative, activeSafeDefine);
        } catch {}
        return;
      }

      const markAsNative = createMarkAsNativeForMap(maskedNativeFns);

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
            const symWmDesc = Reflect.getOwnPropertyDescriptor(this, SHARED_NATIVE_MAP_SYM);
            if (symWmDesc && symWmDesc.value === cfg.realmGuardToken) {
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

      const safeDefine = createSafeDefineWithMarker(markAsNative);
      attachFrameRealmHooks(markAsNative, safeDefine);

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
        const origMatchMedia =
          typeof win.matchMedia === 'function' ? win.matchMedia.bind(win) : null;
        const resolveEffectiveColorDepth = () => {
          if (origMatchMedia) {
            try {
              const mql = origMatchMedia('(min-color: 10)');
              if (mql && mql.matches === true) {
                return 30;
              }
            } catch {}
          }
          return 24;
        };
        safeDefine(screenTarget, 'width', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'height', () => cfg.screenHeight, screenBrandCheck);
        safeDefine(screenTarget, 'availLeft', () => 0, screenBrandCheck);
        safeDefine(screenTarget, 'availTop', calcAvailTop, screenBrandCheck);
        safeDefine(screenTarget, 'availWidth', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'availHeight', calcAvailHeight, screenBrandCheck);
        safeDefine(screenTarget, 'colorDepth', resolveEffectiveColorDepth, screenBrandCheck);
        safeDefine(screenTarget, 'pixelDepth', resolveEffectiveColorDepth, screenBrandCheck);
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
          const rawOuterW = detectOsKind() === 'win' ? iw + 16 : iw;
          return Math.min(cfg.screenWidth, rawOuterW);
        });
        defineWindowReadonlyProp('outerHeight', () => {
          const ih = readWinInnerDim('innerHeight', cfg.screenHeight);
          let toolbarVisible = true;
          try {
            if (win.toolbar && win.toolbar.visible === false) {
              toolbarVisible = false;
            }
          } catch {}
          const rawOuterH = !toolbarVisible
            ? ih + (detectOsKind() === 'win' ? 39 : 28)
            : ih + chromeToolbarHeight;
          return Math.min(cfg.screenHeight, rawOuterH);
        });
      }

      const isEmptyLocaleArg = (loc) =>
        loc === undefined || (Array.isArray(loc) && loc.length === 0);

      if (typeof G.Intl === 'object' && G.Intl !== null) {
        const normPrimary = primaryLang.toLowerCase();
        const wrapIntlConstructor = (ctorName, allowCallWithoutNew) => {
          const OrigCtor = G.Intl[ctorName];
          if (typeof OrigCtor !== 'function') return;
          const explicitLocaleInstances = new WeakSet();
          if (OrigCtor.prototype && typeof OrigCtor.prototype.resolvedOptions === 'function') {
            const origResolvedOptions = OrigCtor.prototype.resolvedOptions;
            const patchedResolvedOptions = {
              resolvedOptions(...args) {
                let opts;
                try {
                  opts = Reflect.apply(origResolvedOptions, this, args);
                } catch (err) {
                  throw scrubStack(err, patchedResolvedOptions);
                }
                if (opts && typeof opts === 'object' && !explicitLocaleInstances.has(this)) {
                  const curLocale = typeof opts.locale === 'string' ? opts.locale : '';
                  const normCur = curLocale.toLowerCase();
                  if (!normCur || (normCur !== normPrimary && !normCur.startsWith(normPrimary + '-'))) {
                    opts.locale = primaryLang;
                  }
                }
                return opts;
              },
            }.resolvedOptions;
            markAsNative(patchedResolvedOptions, 'resolvedOptions', 0);
            try {
              RObject.defineProperty(OrigCtor.prototype, 'resolvedOptions', {
                value: patchedResolvedOptions,
                writable: true,
                enumerable: false,
                configurable: true,
              });
            } catch {}
          }
          try {
            const PatchedCtor = function (...args) {
              if (!new.target && !allowCallWithoutNew) {
                try {
                  return OrigCtor(...args);
                } catch (err) {
                  throw scrubStack(err, PatchedCtor);
                }
              }
              const hasExplicitLocale = args.length > 0 && !isEmptyLocaleArg(args[0]);
              const effectiveArgs = hasExplicitLocale
                ? args
                : args.length > 1
                  ? [primaryLang, ...args.slice(1)]
                  : ctorName === 'DisplayNames' && args.length === 0
                    ? []
                    : [primaryLang];
              let inst;
              try {
                inst = new.target
                  ? Reflect.construct(
                      OrigCtor,
                      effectiveArgs,
                      new.target === PatchedCtor ? OrigCtor : new.target,
                    )
                  : OrigCtor(...effectiveArgs);
              } catch (err) {
                throw scrubStack(err, PatchedCtor);
              }
              if (
                hasExplicitLocale &&
                inst &&
                (typeof inst === 'object' || typeof inst === 'function')
              ) {
                explicitLocaleInstances.add(inst);
              }
              return inst;
            };
            PatchedCtor.prototype = OrigCtor.prototype;
            RObject.setPrototypeOf(PatchedCtor, OrigCtor);
            if (OrigCtor.prototype) {
              RObject.defineProperty(OrigCtor.prototype, 'constructor', {
                value: PatchedCtor,
                writable: true,
                enumerable: false,
                configurable: true,
              });
            }
            markAsNative(
              PatchedCtor,
              ctorName,
              typeof OrigCtor.length === 'number' ? OrigCtor.length : 0,
            );
            RObject.defineProperty(G.Intl, ctorName, {
              value: PatchedCtor,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          } catch {}
        };

        wrapIntlConstructor('DateTimeFormat', true);
        wrapIntlConstructor('NumberFormat', true);
        wrapIntlConstructor('Collator', true);
        wrapIntlConstructor('PluralRules', false);
        wrapIntlConstructor('RelativeTimeFormat', false);
        wrapIntlConstructor('ListFormat', false);
        wrapIntlConstructor('Segmenter', false);
        wrapIntlConstructor('DisplayNames', false);
        wrapIntlConstructor('DurationFormat', false);
      }

      const wrapZeroArgLocaleMethod = (proto, methodName) => {
        if (!proto || typeof proto[methodName] !== 'function') return;
        const origMethod = proto[methodName];
        const patchedMethod = {
          [methodName](...args) {
            const hasExplicit = args.length > 0 && !isEmptyLocaleArg(args[0]);
            const effectiveArgs = hasExplicit
              ? args
              : args.length > 1
                ? [primaryLang, ...args.slice(1)]
                : [primaryLang];
            try {
              return Reflect.apply(origMethod, this, effectiveArgs);
            } catch (err) {
              throw scrubStack(err, patchedMethod);
            }
          },
        }[methodName];
        markAsNative(patchedMethod, methodName, 0);
        try {
          RObject.defineProperty(proto, methodName, {
            value: patchedMethod,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        } catch {}
      };

      if (typeof G.Date === 'function' && G.Date.prototype) {
        wrapZeroArgLocaleMethod(G.Date.prototype, 'toLocaleString');
        wrapZeroArgLocaleMethod(G.Date.prototype, 'toLocaleDateString');
        wrapZeroArgLocaleMethod(G.Date.prototype, 'toLocaleTimeString');
      }
      if (typeof G.Number === 'function' && G.Number.prototype) {
        wrapZeroArgLocaleMethod(G.Number.prototype, 'toLocaleString');
      }
      if (typeof G.BigInt === 'function' && G.BigInt.prototype) {
        wrapZeroArgLocaleMethod(G.BigInt.prototype, 'toLocaleString');
      }
      if (
        typeof G.String === 'function' &&
        G.String.prototype &&
        typeof G.String.prototype.localeCompare === 'function'
      ) {
        const origLocaleCompare = G.String.prototype.localeCompare;
        const patchedLocaleCompare = {
          localeCompare(...args) {
            const compareTarget = args.length > 0 ? args[0] : undefined;
            const hasExplicit = args.length > 1 && !isEmptyLocaleArg(args[1]);
            const effectiveArgs = hasExplicit
              ? args
              : args.length > 2
                ? [compareTarget, primaryLang, ...args.slice(2)]
                : [compareTarget, primaryLang];
            try {
              return Reflect.apply(origLocaleCompare, this, effectiveArgs);
            } catch (err) {
              throw scrubStack(err, patchedLocaleCompare);
            }
          },
        }.localeCompare;
        markAsNative(patchedLocaleCompare, 'localeCompare', 1);
        try {
          RObject.defineProperty(G.String.prototype, 'localeCompare', {
            value: patchedLocaleCompare,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        } catch {}
      }

      if (
        win &&
        ((win.speechSynthesis && typeof win.speechSynthesis === 'object') ||
          typeof G.SpeechSynthesis === 'function')
      ) {
        const RSpeechSynthesis = G.SpeechSynthesis;
        const RSpeechSynthesisVoice = G.SpeechSynthesisVoice;
        const hasVoiceCtor =
          typeof RSpeechSynthesisVoice === 'function' && Boolean(RSpeechSynthesisVoice.prototype);
        const voiceProto = hasVoiceCtor
          ? RSpeechSynthesisVoice.prototype
          : RObject.create(RObject.prototype);
        const voiceRecords = new WeakMap();

        const defineVoiceGetter = (prop) => {
          const existingDesc = RObject.getOwnPropertyDescriptor(voiceProto, prop);
          const origGet = existingDesc && typeof existingDesc.get === 'function' ? existingDesc.get : null;
          const vGetter = {
            [prop]() {
              const rec =
                this && (typeof this === 'object' || typeof this === 'function')
                  ? voiceRecords.get(this)
                  : undefined;
              if (rec) {
                return rec[prop];
              }
              if (origGet) {
                try {
                  return origGet.call(this);
                } catch (err) {
                  throw scrubStack(err, vGetter);
                }
              }
              throw makeIllegalInvocation(vGetter);
            },
          }[prop];
          markAsNative(vGetter, 'get ' + prop, 0);
          try {
            RObject.defineProperty(voiceProto, prop, {
              get: vGetter,
              set: undefined,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        };
        defineVoiceGetter('voiceURI');
        defineVoiceGetter('name');
        defineVoiceGetter('lang');
        defineVoiceGetter('localService');
        defineVoiceGetter('default');

        const buildSyntheticVoiceSpecs = () => {
          const osKind = detectOsKind();
          const specs = [];
          if (osKind === 'mac') {
            specs.push(
              { name: 'Samantha', voiceURI: 'Samantha', lang: 'en-US', localService: true },
              { name: 'Alex', voiceURI: 'Alex', lang: 'en-US', localService: true },
              { name: 'Daniel', voiceURI: 'Daniel', lang: 'en-GB', localService: true },
              { name: 'Karen', voiceURI: 'Karen', lang: 'en-AU', localService: true },
            );
            if (primaryBaseLang === 'ja') {
              specs.unshift({ name: 'Kyoko', voiceURI: 'Kyoko', lang: primaryLang, localService: true });
            } else if (primaryBaseLang === 'zh') {
              specs.unshift({ name: 'Tingting', voiceURI: 'Tingting', lang: primaryLang, localService: true });
            } else if (!specs.some((s) => s.lang.toLowerCase() === primaryLang.toLowerCase())) {
              specs.unshift({ name: 'Reed', voiceURI: 'Reed', lang: primaryLang, localService: true });
            }
          } else if (osKind === 'linux') {
            specs.push(
              { name: 'Google US English', voiceURI: 'Google US English', lang: 'en-US', localService: false },
              { name: 'Google UK English Female', voiceURI: 'Google UK English Female', lang: 'en-GB', localService: false },
              { name: 'Google UK English Male', voiceURI: 'Google UK English Male', lang: 'en-GB', localService: false },
            );
            if (!specs.some((s) => s.lang.toLowerCase() === primaryLang.toLowerCase())) {
              specs.unshift({
                name: 'Google ' + primaryLang,
                voiceURI: 'Google ' + primaryLang,
                lang: primaryLang,
                localService: false,
              });
            }
          } else {
            specs.push(
              {
                name: 'Microsoft David - English (United States)',
                voiceURI: 'Microsoft David - English (United States)',
                lang: 'en-US',
                localService: true,
              },
              {
                name: 'Microsoft Zira - English (United States)',
                voiceURI: 'Microsoft Zira - English (United States)',
                lang: 'en-US',
                localService: true,
              },
              {
                name: 'Microsoft Hazel - English (United Kingdom)',
                voiceURI: 'Microsoft Hazel - English (United Kingdom)',
                lang: 'en-GB',
                localService: true,
              },
            );
            if (!specs.some((s) => s.lang.toLowerCase() === primaryLang.toLowerCase())) {
              specs.unshift({
                name: 'Microsoft Desktop - ' + primaryLang,
                voiceURI: 'Microsoft Desktop - ' + primaryLang,
                lang: primaryLang,
                localService: true,
              });
            }
          }
          let defaultAssigned = false;
          return specs.map((spec, idx) => {
            const isDefault =
              !defaultAssigned &&
              (spec.lang.toLowerCase() === primaryLang.toLowerCase() || idx === specs.length - 1);
            if (isDefault) defaultAssigned = true;
            const inst = RObject.create(voiceProto);
            voiceRecords.set(inst, {
              voiceURI: spec.voiceURI,
              name: spec.name,
              lang: spec.lang,
              localService: spec.localService,
              default: isDefault,
            });
            return inst;
          });
        };

        const syntheticVoices = buildSyntheticVoiceSpecs();
        const synthInst = win.speechSynthesis || null;
        const synthTarget =
          typeof RSpeechSynthesis === 'function' && RSpeechSynthesis.prototype
            ? RSpeechSynthesis.prototype
            : synthInst
              ? RObject.getPrototypeOf(synthInst) !== RObject.prototype
                ? RObject.getPrototypeOf(synthInst)
                : synthInst
              : null;
        if (synthTarget) {
          const enforceSynthBrand =
            typeof RSpeechSynthesis === 'function' && synthTarget === RSpeechSynthesis.prototype;
          const patchedGetVoices = {
            getVoices() {
              if (
                typeof this !== 'object' ||
                this === null ||
                (enforceSynthBrand &&
                  (this === RSpeechSynthesis.prototype ||
                    !protoIsPrototypeOf(RSpeechSynthesis.prototype, this)))
              ) {
                throw makeIllegalInvocation(patchedGetVoices);
              }
              return syntheticVoices.slice();
            },
          }.getVoices;
          markAsNative(patchedGetVoices, 'getVoices', 0);

          const patchedSpeak = {
            speak(utterance) {
              if (
                typeof this !== 'object' ||
                this === null ||
                (enforceSynthBrand &&
                  (this === RSpeechSynthesis.prototype ||
                    !protoIsPrototypeOf(RSpeechSynthesis.prototype, this)))
              ) {
                throw makeIllegalInvocation(patchedSpeak);
              }
              if (utterance && typeof utterance === 'object') {
                RPromise.resolve().then(() => {
                  try {
                    if (typeof utterance.onstart === 'function') {
                      utterance.onstart({ type: 'start', utterance });
                    }
                    if (typeof utterance.onend === 'function') {
                      utterance.onend({ type: 'end', utterance });
                    }
                  } catch {}
                });
              }
            },
          }.speak;
          markAsNative(patchedSpeak, 'speak', 1);

          try {
            RObject.defineProperty(synthTarget, 'getVoices', {
              value: patchedGetVoices,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
          try {
            RObject.defineProperty(synthTarget, 'speak', {
              value: patchedSpeak,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
          if (synthInst && synthTarget !== synthInst) {
            for (const fnKey of ['getVoices', 'speak']) {
              if (RObject.prototype.hasOwnProperty.call(synthInst, fnKey)) {
                try {
                  delete synthInst[fnKey];
                } catch {}
              }
            }
          }
        }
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
      const hasMediaInfoCtor =
        typeof RMediaDeviceInfo === 'function' && Boolean(RMediaDeviceInfo.prototype);
      const hasInputInfoCtor =
        typeof RInputDeviceInfo === 'function' && Boolean(RInputDeviceInfo.prototype);
      if (
        hasMediaInfoCtor &&
        hasInputInfoCtor &&
        !(RInputDeviceInfo.prototype instanceof RMediaDeviceInfo)
      ) {
        try {
          RObject.setPrototypeOf(RInputDeviceInfo.prototype, RMediaDeviceInfo.prototype);
        } catch {}
      }
      const mediaInfoProto = hasMediaInfoCtor
        ? RMediaDeviceInfo.prototype
        : RObject.create(RObject.prototype);
      const inputInfoProto = hasInputInfoCtor
        ? RInputDeviceInfo.prototype
        : RObject.create(mediaInfoProto);
      const mediaDeviceRecords = new WeakMap();

      const defineMediaInfoGetter = (prop) => {
        const existingDesc = RObject.getOwnPropertyDescriptor(mediaInfoProto, prop);
        const origGet = existingDesc && typeof existingDesc.get === 'function' ? existingDesc.get : null;
        const mGetter = {
          [prop]() {
            const rec =
              this && (typeof this === 'object' || typeof this === 'function')
                ? mediaDeviceRecords.get(this)
                : undefined;
            if (rec) {
              return rec[prop];
            }
            if (origGet) {
              try {
                return origGet.call(this);
              } catch (err) {
                throw scrubStack(err, mGetter);
              }
            }
            throw makeIllegalInvocation(mGetter);
          },
        }[prop];
        markAsNative(mGetter, 'get ' + prop, 0);
        try {
          RObject.defineProperty(mediaInfoProto, prop, {
            get: mGetter,
            set: undefined,
            enumerable: true,
            configurable: true,
          });
        } catch {}
      };
      defineMediaInfoGetter('deviceId');
      defineMediaInfoGetter('kind');
      defineMediaInfoGetter('label');
      defineMediaInfoGetter('groupId');

      const origMediaToJson =
        typeof mediaInfoProto.toJSON === 'function' ? mediaInfoProto.toJSON : null;
      const patchedMediaToJson = {
        toJSON(...args) {
          const rec =
            this && (typeof this === 'object' || typeof this === 'function')
              ? mediaDeviceRecords.get(this)
              : undefined;
          if (rec) {
            return {
              deviceId: rec.deviceId,
              kind: rec.kind,
              label: rec.label,
              groupId: rec.groupId,
            };
          }
          if (origMediaToJson) {
            try {
              return Reflect.apply(origMediaToJson, this, args);
            } catch (err) {
              throw scrubStack(err, patchedMediaToJson);
            }
          }
          throw makeIllegalInvocation(patchedMediaToJson);
        },
      }.toJSON;
      markAsNative(patchedMediaToJson, 'toJSON', 0);
      try {
        RObject.defineProperty(mediaInfoProto, 'toJSON', {
          value: patchedMediaToJson,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } catch {}

      const origGetCapabilities =
        typeof inputInfoProto.getCapabilities === 'function' ? inputInfoProto.getCapabilities : null;
      const patchedGetCapabilities = {
        getCapabilities(...args) {
          const rec =
            this && (typeof this === 'object' || typeof this === 'function')
              ? mediaDeviceRecords.get(this)
              : undefined;
          if (rec) {
            if (rec.kind === 'audioinput' || rec.kind === 'videoinput') {
              return {};
            }
            throw makeIllegalInvocation(patchedGetCapabilities);
          }
          if (
            typeof this !== 'object' ||
            this === null ||
            this === inputInfoProto ||
            !protoIsPrototypeOf(inputInfoProto, this)
          ) {
            throw makeIllegalInvocation(patchedGetCapabilities);
          }
          if (origGetCapabilities) {
            try {
              return Reflect.apply(origGetCapabilities, this, args);
            } catch {
              return {};
            }
          }
          return {};
        },
      }.getCapabilities;
      markAsNative(patchedGetCapabilities, 'getCapabilities', 0);
      try {
        RObject.defineProperty(inputInfoProto, 'getCapabilities', {
          value: patchedGetCapabilities,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } catch {}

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
          const dev = RObject.create(isInput ? inputInfoProto : mediaInfoProto);
          mediaDeviceRecords.set(dev, { deviceId: '', kind, label: '', groupId: '' });
          return dev;
        };
        const enforceMediaBrand =
          typeof RMediaDevices === 'function' && mediaDevicesTarget === RMediaDevices.prototype;
        const patchedEnumerateDevices = {
          enumerateDevices() {
            if (
              typeof this !== 'object' ||
              this === null ||
              (enforceMediaBrand &&
                (this === RMediaDevices.prototype ||
                  !protoIsPrototypeOf(RMediaDevices.prototype, this)))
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

      // WebGPU: When WebGL/GPU policy is disabled, force navigator.gpu.requestAdapter() to resolve null
      // with strict WebIDL receiver brand check. When enabled, unified WebGPU adapterInfo + requestAdapter
      // parity runs below right after patchDeepParityForRealm(G) so Main Window, iframes, and Workers all
      // share identical 0-own-property GPUAdapterInfo metadata derived from webglVendor/webglRenderer.
      if (cfg.disableWebgl) {
        const RGPU = G.GPU;
        let gpuPrototypePatched = false;
        if (typeof RGPU !== 'undefined' && RGPU.prototype && typeof RGPU.prototype.requestAdapter === 'function') {
          const patchedProtoRequestAdapter = {
            requestAdapter() {
              if (typeof RGPU === 'function' && !(this instanceof RGPU)) {
                return RPromise.reject(makeIllegalInvocation(patchedProtoRequestAdapter));
              }
              return RPromise.resolve(null);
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
            const patchedInstanceReq = {
              requestAdapter() {
                if (typeof RGPU === 'function' && !(this instanceof RGPU) && this !== gpuObj) {
                  return RPromise.reject(makeIllegalInvocation(patchedInstanceReq));
                }
                return RPromise.resolve(null);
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
                if (typeof RHTMLCanvasElement === 'function' && !(this instanceof RHTMLCanvasElement)) {
                  throw makeIllegalInvocation(patchedHtmlGetContext);
                }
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
                if (typeof ROffscreenCanvas === 'function' && !(this instanceof ROffscreenCanvas)) {
                  throw makeIllegalInvocation(patchedOffscreenGetContext);
                }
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
          pixels.length === 0 ||
          !cfg.noiseSeed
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
        const maxRows = w > 0 ? Math.min(h, Math.floor(maxPixels / w)) : 0;
        if (w <= 0 || maxRows <= 0 || maxPixels < 2) return;

        const seedInt = (cfg.noiseSeed >>> 0) || 0x9e3779b9;
        const hashEdgeCoord = (gx, gy) => {
          let hv = (seedInt ^ Math.imul(gx | 0, 0x27d4eb2d) ^ Math.imul(gy | 0, 0x165667b1)) >>> 0;
          hv = Math.imul(hv ^ (hv >>> 15), 0x85ebca6b) >>> 0;
          hv = Math.imul(hv ^ (hv >>> 13), 0xc2b2ae35) >>> 0;
          return (hv ^ (hv >>> 16)) >>> 0;
        };
        const rowStride = w * channels;
        const differsFrom = (baseA, baseB) => {
          for (let c = 0; c < channels; c += 1) {
            if (pixels[baseA + c] !== pixels[baseB + c]) return true;
          }
          return false;
        };
        const isEdgePixel = (x, y, base) => {
          if (x + 1 < w && differsFrom(base, base + channels)) return true;
          if (x > 0 && differsFrom(base, base - channels)) return true;
          if (y + 1 < maxRows && differsFrom(base, base + rowStride)) return true;
          if (y > 0 && differsFrom(base, base - rowStride)) return true;
          return false;
        };

        const step = maxPixels > 262144 ? Math.max(1, Math.floor(maxPixels / 65536)) : 1;
        const targetBases = [];
        const targetHashes = [];
        for (let y = 0; y < maxRows; y += 1) {
          const gy = (oy + y) | 0;
          const rowBase = y * w;
          for (let x = 0; x < w; x += step) {
            const pIdx = rowBase + x;
            if (pIdx >= maxPixels) break;
            const base = safeOffset + pIdx * channels;
            if (channels === 4 && pixels[base + 3] === 0) continue;
            const hv = hashEdgeCoord((ox + x) | 0, gy);
            if ((hv & 7) !== 0) continue;
            if (isEdgePixel(x, y, base)) {
              targetBases.push(base);
              targetHashes.push(hv);
            }
          }
        }

        if (targetBases.length === 0) {
          const fallbackBases = [];
          const fallbackHashes = [];
          for (let y = 0; y < maxRows && fallbackBases.length < 16; y += 1) {
            const gy = (oy + y) | 0;
            const rowBase = y * w;
            for (let x = 0; x < w && fallbackBases.length < 16; x += 1) {
              const pIdx = rowBase + x;
              if (pIdx >= maxPixels) break;
              const base = safeOffset + pIdx * channels;
              if (channels === 4 && pixels[base + 3] === 0) continue;
              if (isEdgePixel(x, y, base)) {
                fallbackBases.push(base);
                fallbackHashes.push(hashEdgeCoord((ox + x) | 0, gy));
              }
            }
          }
          if (fallbackBases.length > 0) {
            const pickCount = Math.min(4, fallbackBases.length);
            const start = hashEdgeCoord(w, maxRows) % fallbackBases.length;
            for (let i = 0; i < pickCount; i += 1) {
              const k = (start + i) % fallbackBases.length;
              targetBases.push(fallbackBases[k]);
              targetHashes.push(fallbackHashes[k]);
            }
          }
        }

        for (let i = 0; i < targetBases.length; i += 1) {
          const base = targetBases[i];
          const hv = targetHashes[i];
          const ch = (hv >>> 3) % 3;
          const sign = ((hv >>> 5) & 1) === 0 ? 1 : -1;
          const idx = base + ch;
          if (isFloat) {
            pixels[idx] = pixels[idx] + sign * 1e-6;
          } else {
            const cur = pixels[idx];
            pixels[idx] = cur >= 255 ? 254 : cur <= 0 ? 1 : cur + sign;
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

      const RImageBitmap = G.ImageBitmap;
      const RGPUQueue = G.GPUQueue;
      const perturbedImageBitmaps = new WeakSet();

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

      const isImageBitmapSource = (src) => {
        if (!src || typeof src !== 'object') return false;
        if (typeof RImageBitmap === 'function' && src instanceof RImageBitmap) {
          return true;
        }
        return viewTagOf(src) === '[object ImageBitmap]';
      };

      const extractCanvasSourceInfo = (src) => {
        if (!src || typeof src !== 'object') return null;
        if (isHtmlCanvasSource(src)) {
          return { kind: 'html', canvas: src };
        }
        if (isOffscreenCanvasSource(src)) {
          return { kind: 'offscreen', canvas: src };
        }
        const isCtx2d =
          (typeof RCanvasRenderingContext2D === 'function' &&
            src instanceof RCanvasRenderingContext2D) ||
          viewTagOf(src) === '[object CanvasRenderingContext2D]';
        const isOffCtx2d =
          !isCtx2d &&
          ((typeof ROffscreenCanvasRenderingContext2D === 'function' &&
            src instanceof ROffscreenCanvasRenderingContext2D) ||
            viewTagOf(src) === '[object OffscreenCanvasRenderingContext2D]');
        if (isCtx2d || isOffCtx2d) {
          try {
            const backing = src.canvas;
            if (isHtmlCanvasSource(backing)) {
              return { kind: 'html', canvas: backing };
            }
            if (isOffscreenCanvasSource(backing)) {
              return { kind: 'offscreen', canvas: backing };
            }
          } catch {}
        }
        return null;
      };

      const clonePerturbedImageBitmap = (bmp) => {
        if (!bmp || perturbedImageBitmaps.has(bmp)) return null;
        const w = bmp.width | 0;
        const h = bmp.height | 0;
        if (w <= 0 || h <= 0) return null;
        if (
          OrigOffscreenCanvas &&
          origOffscreenGetContext &&
          drawOffscreenImgFn &&
          getOffscreenImgFn &&
          putOffscreenImgFn
        ) {
          try {
            const scratch = new OrigOffscreenCanvas(w, h);
            const scratchCtx = origOffscreenGetContext.call(scratch, '2d');
            if (scratchCtx) {
              drawOffscreenImgFn.call(scratchCtx, bmp, 0, 0);
              const imgData = getOffscreenImgFn.call(scratchCtx, 0, 0, w, h);
              if (imgData && imgData.data) {
                perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, false);
                putOffscreenImgFn.call(scratchCtx, imgData, 0, 0);
                return scratch;
              }
            }
          } catch {}
        }
        if (
          origDocCreateElement &&
          origHtmlGetContext &&
          origCtx2dDrawImage &&
          origCtx2dGetImageData &&
          origCtx2dPutImageData &&
          RDoc
        ) {
          try {
            const scratch = origDocCreateElement.call(RDoc, 'canvas');
            if (scratch) {
              scratch.width = w;
              scratch.height = h;
              const scratchCtx = origHtmlGetContext.call(scratch, '2d');
              if (scratchCtx) {
                origCtx2dDrawImage.call(scratchCtx, bmp, 0, 0);
                const imgData = origCtx2dGetImageData.call(scratchCtx, 0, 0, w, h);
                if (imgData && imgData.data) {
                  perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, false);
                  origCtx2dPutImageData.call(scratchCtx, imgData, 0, 0);
                  return scratch;
                }
              }
            }
          } catch {}
        }
        return null;
      };

      const origCreateImageBitmap =
        typeof G.createImageBitmap === 'function'
          ? G.createImageBitmap
          : win && typeof win.createImageBitmap === 'function'
            ? win.createImageBitmap
            : null;
      if (origCreateImageBitmap && (cfg.blockCanvasReadback || cfg.noiseSeed > 0)) {
        const patchedCreateImageBitmap = {
          createImageBitmap(...args) {
            const src = args[0];
            const canvasInfo = extractCanvasSourceInfo(src);
            if (canvasInfo) {
              if (cfg.blockCanvasReadback) {
                return RPromise.reject(
                  makeReadbackError(TAINTED_CREATEIMAGEBITMAP_MSG, patchedCreateImageBitmap),
                );
              }
              if (cfg.noiseSeed > 0) {
                let cloned = null;
                try {
                  cloned =
                    canvasInfo.kind === 'html'
                      ? clonePerturbedHtmlCanvas(canvasInfo.canvas)
                      : clonePerturbedOffscreen(canvasInfo.canvas);
                } catch {}
                const nextArgs = args.slice();
                nextArgs[0] = cloned || canvasInfo.canvas;
                return RPromise.resolve(
                  Reflect.apply(origCreateImageBitmap, this, nextArgs),
                ).then((bmp) => {
                  if (cloned && bmp && (typeof bmp === 'object' || typeof bmp === 'function')) {
                    perturbedImageBitmaps.add(bmp);
                  }
                  return bmp;
                });
              }
            } else if (cfg.noiseSeed > 0 && isImageBitmapSource(src)) {
              if (perturbedImageBitmaps.has(src)) {
                return RPromise.resolve(Reflect.apply(origCreateImageBitmap, this, args)).then(
                  (bmp) => {
                    if (bmp && (typeof bmp === 'object' || typeof bmp === 'function')) {
                      perturbedImageBitmaps.add(bmp);
                    }
                    return bmp;
                  },
                );
              }
              const clonedBmp = clonePerturbedImageBitmap(src);
              if (clonedBmp) {
                const nextArgs = args.slice();
                nextArgs[0] = clonedBmp;
                return RPromise.resolve(
                  Reflect.apply(origCreateImageBitmap, this, nextArgs),
                ).then((bmp) => {
                  if (bmp && (typeof bmp === 'object' || typeof bmp === 'function')) {
                    perturbedImageBitmaps.add(bmp);
                  }
                  return bmp;
                });
              }
            }
            return Reflect.apply(origCreateImageBitmap, this, args);
          },
        }.createImageBitmap;
        markAsNative(patchedCreateImageBitmap, 'createImageBitmap', 1);
        try {
          RObject.defineProperty(G, 'createImageBitmap', {
            value: patchedCreateImageBitmap,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        } catch {}
        if (win && win !== G && 'createImageBitmap' in win) {
          try {
            RObject.defineProperty(win, 'createImageBitmap', {
              value: patchedCreateImageBitmap,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        }
      }

      if (
        typeof RGPUQueue !== 'undefined' &&
        RGPUQueue.prototype &&
        typeof RGPUQueue.prototype.copyExternalImageToTexture === 'function' &&
        (cfg.blockCanvasReadback || cfg.noiseSeed > 0)
      ) {
        const origCopyExternal = RGPUQueue.prototype.copyExternalImageToTexture;
        const patchedCopyExternal = {
          copyExternalImageToTexture(...args) {
            const srcSpec = args[0];
            if (srcSpec && typeof srcSpec === 'object') {
              const rawSrc = srcSpec.source;
              const canvasInfo = extractCanvasSourceInfo(rawSrc);
              if (canvasInfo) {
                if (cfg.blockCanvasReadback) {
                  throw makeReadbackError(TAINTED_WEBGPU_COPY_MSG, patchedCopyExternal);
                }
                if (cfg.noiseSeed > 0) {
                  let cloned = null;
                  try {
                    cloned =
                      canvasInfo.kind === 'html'
                        ? clonePerturbedHtmlCanvas(canvasInfo.canvas)
                        : clonePerturbedOffscreen(canvasInfo.canvas);
                  } catch {}
                  if (cloned) {
                    const nextArgs = args.slice();
                    nextArgs[0] = RObject.assign({}, srcSpec, { source: cloned });
                    try {
                      return Reflect.apply(origCopyExternal, this, nextArgs);
                    } catch (err) {
                      throw scrubStack(err, patchedCopyExternal);
                    }
                  }
                }
              } else if (
                cfg.noiseSeed > 0 &&
                isImageBitmapSource(rawSrc) &&
                !perturbedImageBitmaps.has(rawSrc)
              ) {
                const clonedBmp = clonePerturbedImageBitmap(rawSrc);
                if (clonedBmp) {
                  const nextArgs = args.slice();
                  nextArgs[0] = RObject.assign({}, srcSpec, { source: clonedBmp });
                  try {
                    return Reflect.apply(origCopyExternal, this, nextArgs);
                  } catch (err) {
                    throw scrubStack(err, patchedCopyExternal);
                  }
                }
              }
            }
            try {
              return Reflect.apply(origCopyExternal, this, args);
            } catch (err) {
              throw scrubStack(err, patchedCopyExternal);
            }
          },
        }.copyExternalImageToTexture;
        markAsNative(patchedCopyExternal, 'copyExternalImageToTexture', 3);
        try {
          RGPUQueue.prototype.copyExternalImageToTexture = patchedCopyExternal;
        } catch {}
      }

      const OrigVideoFrame = typeof G.VideoFrame === 'function' ? G.VideoFrame : null;
      if (OrigVideoFrame && (cfg.blockCanvasReadback || cfg.noiseSeed > 0)) {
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
            const canvasInfo = extractCanvasSourceInfo(src);
            if (canvasInfo) {
              if (cfg.blockCanvasReadback) {
                throw makeReadbackError(TAINTED_VIDEOFRAME_MSG, PatchedVideoFrame);
              }
              if (cfg.noiseSeed > 0) {
                try {
                  const cloned =
                    canvasInfo.kind === 'html'
                      ? clonePerturbedHtmlCanvas(canvasInfo.canvas)
                      : clonePerturbedOffscreen(canvasInfo.canvas);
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
            } else if (
              cfg.noiseSeed > 0 &&
              isImageBitmapSource(src) &&
              !perturbedImageBitmaps.has(src)
            ) {
              const clonedBmp = clonePerturbedImageBitmap(src);
              if (clonedBmp) {
                const nextArgs = args.slice();
                nextArgs[0] = clonedBmp;
                return Reflect.construct(
                  OrigVideoFrame,
                  nextArgs,
                  new.target === PatchedVideoFrame ? OrigVideoFrame : new.target,
                );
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

      const RAudioDestinationNode = G.AudioDestinationNode;
      if (typeof RAudioDestinationNode === 'function' && RAudioDestinationNode.prototype) {
        safeDefine(
          RAudioDestinationNode.prototype,
          'maxChannelCount',
          () => cfg.audioMaxChannels || 2,
          RAudioDestinationNode,
        );
      }

      if (audioNoiseSeed > 0) {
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
                    ((audioNoiseSeed | 0) ^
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
              ((audioNoiseSeed | 0) ^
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

      // Unified Deep Hardware Parity (FontFaceSet, TextMetrics/DOMRect, WebGL, WebGPU, WebCodecs/MediaCapabilities)
      // Executed inside patchRealm(G) with shared markAsNative & maskedNativeFns so both top window AND every
      // dynamically created same-origin <iframe> inherit full parity and cross-realm [native code] masking.
      try {
        wmSet(maskedNativeFns, RObject.prototype, 1);
        patchDeepParityForRealm(G, markAsNative, maskedNativeFns);
      } catch {}

      // Unified Main Window & Worker WebGPU requestAdapter() + GPUAdapterInfo parity derived from webglVendor/webglRenderer
      // (guarantees 0 own properties, device: '', description: '', prototype getters + WebIDL brand checks even in Workers
      // where GPUAdapter/GPUAdapterInfo constructors may be absent or webglVendor overrides the base persona tuple).
      if (!cfg.disableWebgl && cfg.webgpuMeta) {
        try {
          const RGPU = G.GPU;
          const RGPUAdapter = G.GPUAdapter;
          const RGPUAdapterInfo = G.GPUAdapterInfo;
          const RGPUDevice = G.GPUDevice;
          const gpuMeta = cfg.webgpuMeta;

          const hasGpuInfoCtor =
            typeof RGPUAdapterInfo === 'function' && Boolean(RGPUAdapterInfo.prototype);
          const infoProto = hasGpuInfoCtor
            ? RGPUAdapterInfo.prototype
            : RObject.create(RObject.prototype);
          const spoofedGpuInfo = RObject.create(infoProto);
          const infoBrand = hasGpuInfoCtor ? RGPUAdapterInfo : true;

          safeDefine(infoProto, 'vendor', () => gpuMeta.vendor, infoBrand);
          safeDefine(infoProto, 'architecture', () => gpuMeta.architecture, infoBrand);
          safeDefine(infoProto, 'device', () => '', infoBrand);
          safeDefine(infoProto, 'description', () => '', infoBrand);
          safeDefine(infoProto, 'subgroupMinSize', () => gpuMeta.subgroupMinSize, infoBrand);
          safeDefine(infoProto, 'subgroupMaxSize', () => gpuMeta.subgroupMaxSize, infoBrand);
          safeDefine(infoProto, 'isFallbackAdapter', () => gpuMeta.isFallbackAdapter, infoBrand);

          const sanitizedAdapters = new WeakSet();
          const sanitizeGpuAdapter = (adapter) => {
            if (!adapter || typeof adapter !== 'object') return adapter;
            if (sanitizedAdapters.has(adapter)) return adapter;
            sanitizedAdapters.add(adapter);
            if (typeof RGPUAdapter === 'function' && RGPUAdapter.prototype && adapter instanceof RGPUAdapter) {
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
              const patchedOwnReqInfo = {
                requestAdapterInfo() {
                  return RPromise.resolve(spoofedGpuInfo);
                },
              }.requestAdapterInfo;
              markAsNative(patchedOwnReqInfo, 'requestAdapterInfo', 0);
              try {
                adapter.requestAdapterInfo = patchedOwnReqInfo;
              } catch {}
            }
            return adapter;
          };

          if (typeof RGPUAdapter === 'function' && RGPUAdapter.prototype) {
            safeDefine(RGPUAdapter.prototype, 'info', () => spoofedGpuInfo, RGPUAdapter);
            if (typeof RGPUAdapter.prototype.requestAdapterInfo === 'function') {
              const protoReqInfo = {
                requestAdapterInfo() {
                  if (!(this instanceof RGPUAdapter)) {
                    return RPromise.reject(makeIllegalInvocation(protoReqInfo));
                  }
                  return RPromise.resolve(spoofedGpuInfo);
                },
              }.requestAdapterInfo;
              markAsNative(protoReqInfo, 'requestAdapterInfo', 0);
              try {
                RGPUAdapter.prototype.requestAdapterInfo = protoReqInfo;
              } catch {}
            }
          }

          if (typeof RGPUDevice === 'function' && RGPUDevice.prototype) {
            safeDefine(RGPUDevice.prototype, 'adapterInfo', () => spoofedGpuInfo, RGPUDevice);
          }

          let gpuProtoPatched = false;
          if (typeof RGPU === 'function' && RGPU.prototype && typeof RGPU.prototype.requestAdapter === 'function') {
            const origProtoReqAdapter = RGPU.prototype.requestAdapter;
            const patchedProtoReqAdapter = {
              requestAdapter(...args) {
                if (!(this instanceof RGPU)) {
                  return RPromise.reject(makeIllegalInvocation(patchedProtoReqAdapter));
                }
                return RPromise.resolve(origProtoReqAdapter.apply(this, args)).then((adapter) =>
                  sanitizeGpuAdapter(adapter),
                );
              },
            }.requestAdapter;
            markAsNative(patchedProtoReqAdapter, 'requestAdapter', 0);
            try {
              RGPU.prototype.requestAdapter = patchedProtoReqAdapter;
              gpuProtoPatched = true;
            } catch {}
          }

          const patchedEnabledGpuObjects = new WeakSet();
          const wrapEnabledGpuInstance = (gpuObj) => {
            if (!gpuObj || typeof gpuObj !== 'object') return gpuObj;
            if (patchedEnabledGpuObjects.has(gpuObj)) return gpuObj;
            patchedEnabledGpuObjects.add(gpuObj);
            if (
              typeof gpuObj.requestAdapter === 'function' &&
              (!gpuProtoPatched || RObject.prototype.hasOwnProperty.call(gpuObj, 'requestAdapter'))
            ) {
              const origInstReq = gpuObj.requestAdapter;
              const patchedInstReq = {
                requestAdapter(...args) {
                  if (typeof RGPU === 'function' && !(this instanceof RGPU) && this !== gpuObj) {
                    return RPromise.reject(makeIllegalInvocation(patchedInstReq));
                  }
                  return RPromise.resolve(origInstReq.apply(this, args)).then((adapter) =>
                    sanitizeGpuAdapter(adapter),
                  );
                },
              }.requestAdapter;
              markAsNative(patchedInstReq, 'requestAdapter', 0);
              try {
                RObject.defineProperty(gpuObj, 'requestAdapter', {
                  value: patchedInstReq,
                  writable: true,
                  enumerable: true,
                  configurable: true,
                });
              } catch {}
            }
            return gpuObj;
          };

          const wrapEnabledNavGpu = (targetObj, isProtoTarget = false) => {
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
                  return wrapEnabledGpuInstance(rawGpu);
                },
                isProtoTarget,
              );
            } else if (desc.value && typeof desc.value === 'object') {
              wrapEnabledGpuInstance(desc.value);
            }
          };

          if (typeof RNavigator !== 'undefined' && RNavigator.prototype) {
            wrapEnabledNavGpu(RNavigator.prototype, true);
          }
          if (typeof RWorkerNavigator !== 'undefined' && RWorkerNavigator.prototype) {
            wrapEnabledNavGpu(RWorkerNavigator.prototype, true);
          }
          if (navInstance) {
            if (RObject.prototype.hasOwnProperty.call(navInstance, 'gpu')) {
              wrapEnabledNavGpu(navInstance, false);
            } else {
              const navProto = RObject.getPrototypeOf(navInstance);
              if (
                navProto &&
                navProto !== RObject.prototype &&
                RObject.getPrototypeOf(navProto) !== null &&
                (typeof RNavigator === 'undefined' || navProto !== RNavigator.prototype) &&
                (typeof RWorkerNavigator === 'undefined' || navProto !== RWorkerNavigator.prototype)
              ) {
                wrapEnabledNavGpu(navProto, true);
              }
            }
          }
        } catch {}
      }

      // Apply SwiftShader-specific texture/viewport caps (8192) & strip WEBGL_provoking_vertex when graphicsBackend=swiftshader.
      if (!cfg.disableWebgl && cfg.webglRenderer && /swiftshader/i.test(cfg.webglRenderer)) {
        const RInt32Array = G.Int32Array || Int32Array;
        const applySwiftShaderCaps = (ctor) => {
          if (!ctor || !ctor.prototype) return;
          if (typeof ctor.prototype.getParameter === 'function') {
            const origGetParam = ctor.prototype.getParameter;
            const cappedGetParam = {
              getParameter(...args) {
                const val = Reflect.apply(origGetParam, this, args);
                const pname = args[0];
                if (val !== null && val !== undefined) {
                  if (
                    (pname === 0x0d33 || pname === 0x851c || pname === 0x84e8 || pname === 0x8073) &&
                    typeof val === 'number'
                  ) {
                    return Math.min(val, 8192);
                  }
                  if (pname === 0x0d3a) {
                    if (RArrayBuffer.isView(val) && typeof val.length === 'number') {
                      const clamped = new RInt32Array(val.length);
                      for (let i = 0; i < val.length; i += 1) {
                        clamped[i] = Math.min(val[i], 8192);
                      }
                      return clamped;
                    }
                    if (Array.isArray(val)) {
                      return val.map((v) => (typeof v === 'number' ? Math.min(v, 8192) : v));
                    }
                    if (typeof val === 'number') {
                      return Math.min(val, 8192);
                    }
                  }
                }
                return val;
              },
            }.getParameter;
            markAsNative(cappedGetParam, 'getParameter', 1);
            ctor.prototype.getParameter = cappedGetParam;
          }
          if (typeof ctor.prototype.getSupportedExtensions === 'function') {
            const origSupported = ctor.prototype.getSupportedExtensions;
            const filteredSupported = {
              getSupportedExtensions(...args) {
                const exts = Reflect.apply(origSupported, this, args);
                return Array.isArray(exts) ? exts.filter((e) => e !== 'WEBGL_provoking_vertex') : exts;
              },
            }.getSupportedExtensions;
            markAsNative(filteredSupported, 'getSupportedExtensions', 0);
            ctor.prototype.getSupportedExtensions = filteredSupported;
          }
          if (typeof ctor.prototype.getExtension === 'function') {
            const origExt = ctor.prototype.getExtension;
            const filteredExt = {
              getExtension(...args) {
                if (typeof args[0] === 'string' && args[0].toLowerCase() === 'webgl_provoking_vertex') {
                  return null;
                }
                return Reflect.apply(origExt, this, args);
              },
            }.getExtension;
            markAsNative(filteredExt, 'getExtension', 1);
            ctor.prototype.getExtension = filteredExt;
          }
        };
        applySwiftShaderCaps(
          typeof RWebGLRenderingContext !== 'undefined' ? RWebGLRenderingContext : null,
        );
        applySwiftShaderCaps(
          typeof RWebGL2RenderingContext !== 'undefined' ? RWebGL2RenderingContext : null,
        );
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
        <tr>
          <td>Device Memory (W3C Cap)</td>
          <td><code>navigator.deviceMemory &lt;= 8</code> (valid W3C bucket)</td>
          <td><code id="obs-device-memory">Running...</code></td>
          <td id="status-device-memory"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>Client-Hints uaFullVersion</td>
          <td>Non-reduced build version (never <code>*.0.0.0</code>)</td>
          <td><code id="obs-ua-full-version">Running...</code></td>
          <td id="status-ua-full-version"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>WebGPU AdapterInfo Parity</td>
          <td>0 own properties &amp; <code>device === ''</code></td>
          <td><code id="obs-webgpu">Running...</code></td>
          <td id="status-webgpu"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>ClientRects Bounding Union</td>
          <td><code>getBoundingClientRect()</code> === union of <code>getClientRects()</code></td>
          <td><code id="obs-client-rects">Running...</code></td>
          <td id="status-client-rects"><span class="badge badge-info">PENDING</span></td>
        </tr>
        <tr>
          <td>Cross-Realm Native toString</td>
          <td><code>iframe</code> <code>Function.prototype.toString</code> returns <code>[native code]</code></td>
          <td><code id="obs-iframe-native-tostring">Running...</code></td>
          <td id="status-iframe-native-tostring"><span class="badge badge-info">PENDING</span></td>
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

      // 11. W3C Device Memory cap (<= 8 GB)
      (() => {
        const dm = navigator.deviceMemory;
        if (typeof dm !== 'number') {
          setRow('device-memory', 'deviceMemory unavailable', 'PASS');
          return;
        }
        const validW3c = dm === 0.25 || dm === 0.5 || dm === 1 || dm === 2 || dm === 4 || dm === 8;
        const ok = dm > 0 && dm <= 8 && validW3c;
        setRow('device-memory', 'navigator.deviceMemory=' + String(dm) + ' GB', ok ? 'PASS' : 'FAIL');
      })();

      // 12. Client-Hints uaFullVersion & fullVersionList non-zeroed check
      (() => {
        const uaData = navigator.userAgentData;
        if (!uaData || typeof uaData.getHighEntropyValues !== 'function') {
          setRow('ua-full-version', 'userAgentData unavailable on opaque origin', 'PASS');
          return;
        }
        Promise.resolve(uaData.getHighEntropyValues(['uaFullVersion', 'fullVersionList']))
          .then((he) => {
            const fv = he && typeof he.uaFullVersion === 'string' ? he.uaFullVersion : '';
            const fvl = he && Array.isArray(he.fullVersionList) ? he.fullVersionList : [];
            const chromeEntries = fvl.filter(
              (b) => b && (b.brand === 'Chromium' || b.brand === 'Google Chrome'),
            );
            const fvValid = fv.length > 0 && !/\\.0\\.0\\.0$/.test(fv);
            const listValid =
              chromeEntries.length === 0 ||
              chromeEntries.every(
                (b) =>
                  typeof b.version === 'string' &&
                  b.version.length > 0 &&
                  !/\\.0\\.0\\.0$/.test(b.version),
              );
            const ok = fvValid && listValid;
            setRow(
              'ua-full-version',
              'uaFullVersion=' +
                (fv || 'empty') +
                (chromeEntries.length > 0
                  ? ' | list=[' +
                    chromeEntries.map((b) => b.brand + '/' + b.version).join(', ') +
                    ']'
                  : ''),
              ok ? 'PASS' : 'FAIL',
            );
          })
          .catch(() => {
            setRow('ua-full-version', 'getHighEntropyValues unavailable', 'PASS');
          });
      })();

      // 13. WebGPU AdapterInfo prototype-only (0 own props) & empty device/description check
      (() => {
        if (!navigator.gpu || typeof navigator.gpu.requestAdapter !== 'function') {
          setRow('webgpu', 'WebGPU unavailable (0 GPU leak)', 'PASS');
          return;
        }
        Promise.resolve(navigator.gpu.requestAdapter())
          .then((adapter) => {
            if (!adapter) {
              setRow(
                'webgpu',
                'WebGPU adapter unavailable (null)',
                CFG.webglPolicy === 'disabled' ? 'PASS' : 'INFO',
              );
              return;
            }
            if (CFG.webglPolicy === 'disabled') {
              setRow('webgpu', 'WebGPU adapter leaked while webgl=disabled', 'FAIL');
              return;
            }
            const info = adapter.info;
            if (!info || typeof info !== 'object') {
              setRow('webgpu', 'adapter.info unavailable', 'FAIL');
              return;
            }
            const ownKeys = Object.getOwnPropertyNames(info);
            const deviceClean = info.device === '';
            const descClean = info.description === '';
            const ok = ownKeys.length === 0 && deviceClean && descClean;
            setRow(
              'webgpu',
              'ownProps=' +
                ownKeys.length +
                ' | vendor=' +
                String(info.vendor) +
                ' | device=' +
                JSON.stringify(info.device),
              ok ? 'PASS' : 'FAIL',
            );
          })
          .catch(() => {
            setRow('webgpu', 'WebGPU adapter restricted (0 GPU leak)', 'PASS');
          });
      })();

      // 14. Element.prototype.getBoundingClientRect === bounding union of getClientRects()
      (() => {
        try {
          const target =
            document && typeof document.querySelector === 'function' && document.querySelector('h1')
              ? document.querySelector('h1')
              : document && document.body
                ? document.body
                : null;
          if (
            !target ||
            typeof target.getBoundingClientRect !== 'function' ||
            typeof target.getClientRects !== 'function'
          ) {
            setRow('client-rects', 'DOMRect APIs unavailable', 'PASS');
            return;
          }
          const br = target.getBoundingClientRect();
          const list = target.getClientRects();
          if (!br || !list || !list.length) {
            setRow('client-rects', 'Empty client rects (invariant)', 'PASS');
            return;
          }
          let minL = Infinity;
          let minT = Infinity;
          let maxR = -Infinity;
          let maxB = -Infinity;
          for (let i = 0; i < list.length; i += 1) {
            const r = typeof list.item === 'function' ? list.item(i) : list[i];
            if (!r) continue;
            if (r.width === 0 && r.height === 0) continue;
            if (r.left < minL) minL = r.left;
            if (r.top < minT) minT = r.top;
            if (r.right > maxR) maxR = r.right;
            if (r.bottom > maxB) maxB = r.bottom;
          }
          if (!Number.isFinite(minL)) {
            setRow('client-rects', 'Zero-area rects (invariant)', 'PASS');
            return;
          }
          const eps = 1e-6;
          const ok =
            Math.abs(br.left - minL) <= eps &&
            Math.abs(br.top - minT) <= eps &&
            Math.abs(br.right - maxR) <= eps &&
            Math.abs(br.bottom - maxB) <= eps;
          setRow(
            'client-rects',
            ok
              ? 'Matches union of ' + list.length + ' client rect(s)'
              : 'Mismatch: br=(' +
                br.left +
                ',' +
                br.top +
                ',' +
                br.right +
                ',' +
                br.bottom +
                ') vs union=(' +
                minL +
                ',' +
                minT +
                ',' +
                maxR +
                ',' +
                maxB +
                ')',
            ok ? 'PASS' : 'FAIL',
          );
        } catch (err) {
          setRow(
            'client-rects',
            'Error (' + (err && err.message ? err.message : 'unknown') + ')',
            'FAIL',
          );
        }
      })();

      // 15. Cross-realm iframe Function.prototype.toString returns [native code] for patched top-window APIs
      (() => {
        let frame = null;
        try {
          if (
            !document ||
            !document.body ||
            typeof document.createElement !== 'function' ||
            typeof document.body.appendChild !== 'function'
          ) {
            setRow('iframe-native-tostring', 'Iframe probe unavailable in minimal DOM', 'PASS');
            return;
          }
          frame = document.createElement('iframe');
          if (frame && frame.style) {
            frame.style.display = 'none';
          }
          document.body.appendChild(frame);
          const childWin = frame ? frame.contentWindow : null;
          const iframeToString =
            childWin &&
            childWin.Function &&
            childWin.Function.prototype &&
            childWin.Function.prototype.toString;
          if (typeof iframeToString !== 'function') {
            setRow('iframe-native-tostring', 'Iframe realm unavailable', 'PASS');
            return;
          }
          const targets = [];
          if (
            typeof Element === 'function' &&
            Element.prototype &&
            typeof Element.prototype.getBoundingClientRect === 'function'
          ) {
            targets.push(['Element.getBoundingClientRect', Element.prototype.getBoundingClientRect]);
          }
          if (
            typeof WebGLRenderingContext === 'function' &&
            WebGLRenderingContext.prototype &&
            typeof WebGLRenderingContext.prototype.getParameter === 'function'
          ) {
            targets.push(['WebGL.getParameter', WebGLRenderingContext.prototype.getParameter]);
          }
          if (
            typeof HTMLCanvasElement === 'function' &&
            HTMLCanvasElement.prototype &&
            typeof HTMLCanvasElement.prototype.toDataURL === 'function'
          ) {
            targets.push(['Canvas.toDataURL', HTMLCanvasElement.prototype.toDataURL]);
          }
          targets.push(['Function.toString', Function.prototype.toString]);
          const leaked = [];
          for (let i = 0; i < targets.length; i += 1) {
            const label = targets[i][0];
            const fn = targets[i][1];
            const str = String(iframeToString.call(fn));
            if (!str.includes('[native code]')) {
              leaked.push(label);
            }
          }
          const ok = leaked.length === 0;
          setRow(
            'iframe-native-tostring',
            ok
              ? 'All ' + targets.length + ' patched API(s) report [native code]'
              : 'Leaked non-native source: ' + leaked.join(', '),
            ok ? 'PASS' : 'FAIL',
          );
        } catch (err) {
          setRow(
            'iframe-native-tostring',
            'Error (' + (err && err.message ? err.message : 'unknown') + ')',
            'FAIL',
          );
        } finally {
          try {
            if (frame && frame.parentNode && typeof frame.parentNode.removeChild === 'function') {
              frame.parentNode.removeChild(frame);
            } else if (frame && typeof frame.remove === 'function') {
              frame.remove();
            }
          } catch {}
        }
      })();
    })();
  </script>
</body>
</html>`;
}

export function buildSelfTestDataUrl(profile: Profile, alignedGeo: AlignedGeoLocale): string {
  const hw = deriveProfileHardwareProfile(profile.fingerprint.machineId);
  const { display, browserPolicy } = profile.fingerprint;
  return `data:text/html;charset=utf-8,${encodeURIComponent(
    buildSelfTestHtml({
      profileName: profile.name,
      hostname: profile.fingerprint.hostname,
      expectedTz: alignedGeo.tz,
      expectedLocale: alignedGeo.browserLang,
      expectedExitIp: profile.geo.resolvedExitIp,
      proxyPort: profile.proxy.dedicatedMixedPort,
      webgl: browserPolicy.webgl,
      canvas: browserPolicy.canvas,
      screenWidth: display.screenWidth,
      screenHeight: display.screenHeight,
      expectedHardwareConcurrency: hw.hardwareConcurrency,
      expectedDeviceMemory: hw.deviceMemory,
    }),
  )}`;
}

export function validateReadyProfileEgress(
  profile: Profile,
  alignedGeoOverride?: AlignedGeoLocale,
  surfaceLabel = 'isolated browser',
): { alignedGeo: AlignedGeoLocale; proxyPort: number } {
  if (!profile.proxy.targetId) {
    throw new Error(
      `Cannot open ${surfaceLabel} for "${profile.name}": no proxy node or chain is bound (fail-closed).`,
    );
  }

  let alignedGeo: AlignedGeoLocale;
  if (alignedGeoOverride !== undefined) {
    if (!alignedGeoOverride.tz || !isValidIanaTimezone(alignedGeoOverride.tz)) {
      throw new Error(
        `Cannot open ${surfaceLabel} for "${profile.name}": missing verified IANA timezone (fail-closed).`,
      );
    }
    alignedGeo = alignedGeoOverride;
  } else {
    if (!profile.geo.resolvedExitIp || !profile.geo.resolvedExitIp.trim()) {
      throw new Error(
        `Cannot open ${surfaceLabel} for "${profile.name}": proxy egress IP is unverified (fail-closed).`,
      );
    }
    if (!profile.geo.resolvedTimezone || !isValidIanaTimezone(profile.geo.resolvedTimezone)) {
      throw new Error(
        `Cannot open ${surfaceLabel} for "${profile.name}": missing verified IANA timezone (fail-closed).`,
      );
    }
    if (
      profile.proxy.expectedCountryCode &&
      profile.geo.resolvedCountryCode !== profile.proxy.expectedCountryCode
    ) {
      throw new Error(
        `Cannot open ${surfaceLabel} for "${profile.name}": verified egress country "${profile.geo.resolvedCountryCode ?? 'unknown'}" does not match expected country "${profile.proxy.expectedCountryCode}" (fail-closed).`,
      );
    }
    alignedGeo = resolveAlignedGeoLocale(
      {
        timezone: profile.geo.resolvedTimezone,
        countryCode: profile.geo.resolvedCountryCode,
      },
      profile.geo.localeMode,
    );
  }

  const proxyPort = profile.proxy.dedicatedMixedPort;
  if (!Number.isInteger(proxyPort) || proxyPort < 1024 || proxyPort > 65535) {
    throw new Error(
      `Cannot open ${surfaceLabel} for "${profile.name}": invalid dedicatedMixedPort ${String(proxyPort)}.`,
    );
  }

  return { alignedGeo, proxyPort };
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
  expectedDeviceMemory: SafeDesktopDeviceMemoryGb;
  lastKnownBounds: Bounds;
  companion: CompanionWindowLike | null;
  companionEpoch: number;
  companionSpawning: Promise<void> | null;
  cleanupCompanionListeners: (() => void) | null;
  syncCompanionBounds: (() => void) | null;
  notifyClosedOnce: () => void;
}

function isClaudeWebHostnameUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') {
      return false;
    }
    const host = parsed.hostname.toLowerCase();
    return host === 'claude.ai' || host.endsWith('.claude.ai');
  } catch {
    return false;
  }
}

function closeTrackedCompanion(tracked: TrackedIsolatedWindow): void {
  tracked.companionEpoch += 1;
  tracked.companionSpawning = null;
  if (tracked.cleanupCompanionListeners) {
    try {
      tracked.cleanupCompanionListeners();
    } catch {
      // Ignore listener removal errors during window teardown
    }
    tracked.cleanupCompanionListeners = null;
  }
  tracked.syncCompanionBounds = null;
  const companion = tracked.companion;
  tracked.companion = null;
  if (companion) {
    try {
      if (!companion.isDestroyed()) {
        companion.close();
      }
    } catch {
      // Ignore companion close errors during window teardown
    }
  }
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

function isClaudeApiUrl(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') {
      return null;
    }
    if (parsed.hostname.toLowerCase() !== 'claude.ai') {
      return null;
    }
    if (!parsed.pathname.startsWith('/api/')) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

const MAX_PASSIVE_TELEMETRY_BODY_BYTES = 256 * 1024;
const MAX_PENDING_TELEMETRY_REQUESTS = 64;
const SAFE_EMAIL_TELEMETRY_REGEX = /^[^\s@]{1,64}@[^\s@]{1,180}\.[^\s@]{2,24}$/;

function parseClaudeUtilizationPercent(raw: unknown): number | undefined {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw < 0) return undefined;
    const scaled = raw <= 1 ? raw * 100 : raw;
    return Math.min(100, Math.max(0, Math.round(scaled * 100) / 100));
  }
  if (typeof raw !== 'string') {
    return undefined;
  }
  const trimmed = raw.split('\n')[0]!.trim();
  if (!trimmed || !/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return undefined;
  }
  const numeric = Number(trimmed);
  if (!Number.isFinite(numeric) || numeric < 0) {
    return undefined;
  }
  const scaled = numeric <= 1 ? numeric * 100 : numeric;
  return Math.min(100, Math.max(0, Math.round(scaled * 100) / 100));
}

function parseClaudeResetTimestampIso(
  raw: unknown,
  options?: { allowDeltaSeconds?: boolean; nowMs?: number },
): string | undefined {
  const nowMs = options?.nowMs ?? Date.now();
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    const epochMs =
      raw >= 100_000_000_000
        ? Math.trunc(raw)
        : raw < 1_000_000_000 && options?.allowDeltaSeconds
          ? Math.trunc(nowMs + raw * 1000)
          : Math.trunc(raw * 1000);
    const dt = new Date(epochMs);
    return Number.isNaN(dt.getTime()) ? undefined : dt.toISOString();
  }
  if (typeof raw !== 'string') {
    return undefined;
  }
  const trimmed = raw.split('\n')[0]!.trim();
  if (!trimmed) {
    return undefined;
  }
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const numeric = Number(trimmed);
    if (!Number.isFinite(numeric) || numeric <= 0) {
      return undefined;
    }
    const epochMs =
      numeric >= 100_000_000_000
        ? Math.trunc(numeric)
        : numeric < 1_000_000_000 && options?.allowDeltaSeconds
          ? Math.trunc(nowMs + numeric * 1000)
          : numeric >= 1_000_000_000
            ? Math.trunc(numeric * 1000)
            : Math.trunc(nowMs + numeric * 1000);
    const dt = new Date(epochMs);
    return Number.isNaN(dt.getTime()) ? undefined : dt.toISOString();
  }
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) {
    return undefined;
  }
  return new Date(parsedMs).toISOString();
}

function normalizeClaudePlanTier(rawTier: unknown): string | undefined {
  if (typeof rawTier !== 'string') {
    return undefined;
  }
  const lower = rawTier.trim().toLowerCase();
  if (!lower) {
    return undefined;
  }
  if (lower.includes('max_20x') || lower.includes('max 20x') || lower.includes('20x')) {
    return 'Max 20x';
  }
  if (lower.includes('max_5x') || lower.includes('max 5x') || lower.includes('5x')) {
    return 'Max 5x';
  }
  if (lower.includes('claude_max') || lower === 'max') {
    return 'Max';
  }
  if (lower.includes('enterprise')) {
    return 'Enterprise';
  }
  if (lower.includes('team')) {
    return 'Team';
  }
  if (lower.includes('claude_pro') || lower === 'pro') {
    return 'Pro';
  }
  if (lower.includes('free')) {
    return 'Free';
  }
  return undefined;
}

function extractSanitizedClaudeApiJsonTelemetry(
  payload: unknown,
  status: number,
): Omit<PassiveAccountTelemetrySignal, 'profileId' | 'source'> | null {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return null;
  }
  const root = payload as Record<string, unknown>;
  let email: string | undefined;
  let plan: string | undefined;
  let fiveHourUsagePercent: number | undefined;
  let sevenDayUsagePercent: number | undefined;
  let quotaResetAt: string | undefined;
  let rateLimitedUntil: string | undefined;

  const accountObj =
    typeof root.account === 'object' && root.account !== null && !Array.isArray(root.account)
      ? (root.account as Record<string, unknown>)
      : root;
  const candidateEmail =
    typeof accountObj.email_address === 'string'
      ? accountObj.email_address.trim()
      : typeof accountObj.email === 'string'
        ? accountObj.email.trim()
        : '';
  if (candidateEmail && SAFE_EMAIL_TELEMETRY_REGEX.test(candidateEmail)) {
    email = candidateEmail;
  }

  const tierCandidates: unknown[] = [
    root.rate_limit_tier,
    root.billing_type,
    root.plan,
    accountObj.rate_limit_tier,
    accountObj.billing_type,
  ];
  const memberships = Array.isArray(accountObj.memberships)
    ? accountObj.memberships
    : Array.isArray(root.organizations)
      ? root.organizations
      : [];
  for (const item of memberships) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const org =
      typeof rec.organization === 'object' && rec.organization !== null && !Array.isArray(rec.organization)
        ? (rec.organization as Record<string, unknown>)
        : rec;
    tierCandidates.push(org.rate_limit_tier, org.billing_type);
    if (Array.isArray(org.capabilities)) {
      for (const cap of org.capabilities) {
        tierCandidates.push(cap);
      }
    }
  }
  for (const candidate of tierCandidates) {
    const normalized = normalizeClaudePlanTier(candidate);
    if (normalized) {
      plan = normalized;
      break;
    }
  }

  const fiveHourObj =
    typeof root.five_hour === 'object' && root.five_hour !== null && !Array.isArray(root.five_hour)
      ? (root.five_hour as Record<string, unknown>)
      : null;
  const sevenDayObj =
    typeof root.seven_day === 'object' && root.seven_day !== null && !Array.isArray(root.seven_day)
      ? (root.seven_day as Record<string, unknown>)
      : null;
  if (fiveHourObj) {
    const util5h = parseClaudeUtilizationPercent(fiveHourObj.utilization);
    if (util5h !== undefined) {
      fiveHourUsagePercent = util5h;
    }
    const reset5h = parseClaudeResetTimestampIso(fiveHourObj.resets_at ?? fiveHourObj.resetsAt);
    if (reset5h) {
      quotaResetAt = reset5h;
    }
  }
  if (sevenDayObj) {
    const util7d = parseClaudeUtilizationPercent(sevenDayObj.utilization);
    if (util7d !== undefined) {
      sevenDayUsagePercent = util7d;
    }
  }

  const errObj =
    typeof root.error === 'object' && root.error !== null && !Array.isArray(root.error)
      ? (root.error as Record<string, unknown>)
      : null;
  const directReset = parseClaudeResetTimestampIso(
    root.resets_at ?? root.resetsAt ?? errObj?.resets_at ?? errObj?.resetsAt,
  );
  if (directReset) {
    quotaResetAt = directReset;
    if (status === 429) {
      rateLimitedUntil = directReset;
    }
  }
  if (status === 429) {
    if (fiveHourUsagePercent === undefined) {
      fiveHourUsagePercent = 100;
    }
    if (!rateLimitedUntil && quotaResetAt) {
      rateLimitedUntil = quotaResetAt;
    }
  }

  if (
    email === undefined &&
    plan === undefined &&
    fiveHourUsagePercent === undefined &&
    sevenDayUsagePercent === undefined &&
    quotaResetAt === undefined &&
    rateLimitedUntil === undefined
  ) {
    return null;
  }

  return {
    ...(email !== undefined ? { email } : {}),
    ...(plan !== undefined ? { plan } : {}),
    ...(fiveHourUsagePercent !== undefined ? { fiveHourUsagePercent } : {}),
    ...(sevenDayUsagePercent !== undefined ? { sevenDayUsagePercent } : {}),
    ...(quotaResetAt !== undefined ? { quotaResetAt } : {}),
    ...(rateLimitedUntil !== undefined ? { rateLimitedUntil } : {}),
  };
}

function shouldInspectClaudeJsonBody(pathname: string, status: number): boolean {
  if (status === 429) {
    return true;
  }
  if (status < 200 || status >= 300) {
    return false;
  }
  if (pathname === '/api/bootstrap' || pathname === '/api/account') {
    return true;
  }
  if (
    pathname === '/api/organizations' ||
    pathname === '/api/organizations/' ||
    /^\/api\/organizations\/[^/]+\/(?:usage|rate_limits|settings|subscription)\/?$/i.test(pathname)
  ) {
    return true;
  }
  return false;
}

const MAX_ALLOWED_GENERATED_DATA_URLS_PER_PARTITION = 64;

export interface PreparedIsolatedProfileSession {
  profileId: string;
  partition: string;
  session: IsolatedWindowSessionLike;
  proxyPort: number;
  alignedGeo: AlignedGeoLocale;
  osPersona: OsPersona;
  personaPlatform: NodeJS.Platform;
  navigatorPlatform: 'MacIntel' | 'Win32' | 'Linux x86_64';
  cleanUa: string;
  userAgentMetadata: ChromeUserAgentMetadata;
  hardware: ProfileHardwareProfile;
  webglIdentity: ProfileWebglIdentity;
  effectivePixelRatio: 1 | 2;
  fpPayloadBase64: string;
  pageWorldScript: string;
  workerWorldScript: string;
  allowGeneratedDataUrl(dataUrl: string, ownerId?: string): void;
  revokeGeneratedDataUrl(dataUrl: string, ownerId?: string): void;
  clearOwnerDataUrls(ownerId?: string): void;
}

export interface AttachIsolatedAntiDetectOptions {
  /** Optional assertion callback checked after async steps (e.g. closeAll cancellation guard). */
  assertActive?: () => void;
  /** Live liveness check for the target container/tab/window. */
  isTargetDestroyed?: () => boolean;
  /** Invoked ONLY when CDP detaches unexpectedly (not via handle.detachCleanly()). */
  onUnexpectedDetach?: () => void;
  /** Returns true when passive JSON body telemetry inspection has a registered subscriber. */
  hasTelemetrySubscriber?: () => boolean;
  /** Receives sanitized passive quota/account signals from claude.ai/api/* responses. */
  onAccountTelemetrySignal?: (signal: PassiveAccountTelemetrySignal) => void;
}

export interface AttachedIsolatedAntiDetectHandle {
  markIntentionalDetach(): void;
  detachCleanly(): void;
}

export async function attachIsolatedAntiDetectToWebContents(
  profile: Profile,
  prepared: PreparedIsolatedProfileSession,
  webContents: IsolatedWindowWebContentsLike,
  options: AttachIsolatedAntiDetectOptions = {},
): Promise<AttachedIsolatedAntiDetectHandle> {
  const { display } = profile.fingerprint;
  const {
    alignedGeo,
    cleanUa,
    navigatorPlatform,
    userAgentMetadata,
    hardware: hw,
    effectivePixelRatio,
    pageWorldScript,
    workerWorldScript,
  } = prepared;

  let intentionalDetach = false;
  const isTargetDestroyed = (): boolean => Boolean(options.isTargetDestroyed?.());

  const detachCleanly = (): void => {
    intentionalDetach = true;
    try {
      if (webContents?.debugger?.isAttached()) {
        webContents.debugger.detach();
      }
    } catch {
      // Ignore detach cleanup errors after close/destroy
    }
  };

  webContents.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');

  // Prevent pages from stalling or cancelling programmatic close() via beforeunload.
  webContents.on('will-prevent-unload', (event) => {
    const unloadEvent = event as { preventDefault?: () => void } | null | undefined;
    unloadEvent?.preventDefault?.();
  });

  // Electron 35+ requires an initialized Blink renderer frame before CDP Emulation commands
  // resolve; loading strictly local about:blank commits the renderer with zero network I/O.
  if (typeof webContents.loadURL === 'function') {
    await webContents.loadURL('about:blank');
  }
  options.assertActive?.();

  if (!webContents.debugger.isAttached()) {
    webContents.debugger.attach('1.3');
  }

  // Fail-closed kill-switch: notify/destroy target immediately if CDP debugger detaches unexpectedly.
  webContents.debugger.on?.('detach', () => {
    if (intentionalDetach) {
      return;
    }
    options.onUnexpectedDetach?.();
  });

  // Propagate TZ, Locale, and clean UA overrides into every Web Worker / SharedWorker / ServiceWorker / Worklet / Prerender / OOPIF target.
  const workerChildSessions = new Set<string>();
  const workerBreakpointBySession = new Map<string, string>();
  const workerPausedHandledSessions = new Set<string>();
  const attachedWorkerTargetIds = new Set<string>();
  const sessionIdToTargetId = new Map<string, string>();
  const pendingClaudeJsonBodyInspects = new Map<
    string,
    { sessionId: string; status: number; pathname: string }
  >();
  let ownBrowserContextId: string | null = null;
  let ownTargetId: string | null = null;

  const emitTelemetry = (signal: PassiveAccountTelemetrySignal): void => {
    try {
      options.onAccountTelemetrySignal?.(signal);
    } catch {
      // Never allow passive telemetry listener errors to disrupt isolated execution
    }
  };

  webContents.debugger.on?.('message', (_event, method, params, maybeSessionId) => {
    const rec =
      typeof params === 'object' && params !== null && !Array.isArray(params)
        ? (params as Record<string, unknown>)
        : null;

    if (method === 'Network.responseReceived') {
      const requestId = typeof rec?.requestId === 'string' ? rec.requestId : '';
      const respObj =
        typeof rec?.response === 'object' &&
        rec.response !== null &&
        !Array.isArray(rec.response)
          ? (rec.response as Record<string, unknown>)
          : null;
      const rawUrl = typeof respObj?.url === 'string' ? respObj.url : '';
      const claudeApiUrl = rawUrl ? isClaudeApiUrl(rawUrl) : null;
      if (claudeApiUrl && respObj) {
        const status =
          typeof respObj.status === 'number' && Number.isFinite(respObj.status)
            ? Math.trunc(respObj.status)
            : 0;
        const mimeType =
          typeof respObj.mimeType === 'string' ? respObj.mimeType.toLowerCase() : '';
        const rawHeaders =
          typeof respObj.headers === 'object' &&
          respObj.headers !== null &&
          !Array.isArray(respObj.headers)
            ? (respObj.headers as Record<string, unknown>)
            : {};

        // Case-insensitive lookup restricted strictly to safe rate-limit/content-length headers
        let util5hRaw: unknown;
        let util7dRaw: unknown;
        let resetRaw: unknown;
        let retryAfterRaw: unknown;
        let contentLengthRaw: unknown;
        for (const [hKey, hVal] of Object.entries(rawHeaders)) {
          const lowerKey = hKey.toLowerCase();
          if (lowerKey === 'anthropic-ratelimit-unified-5h-utilization') {
            util5hRaw = hVal;
          } else if (lowerKey === 'anthropic-ratelimit-unified-7d-utilization') {
            util7dRaw = hVal;
          } else if (lowerKey === 'anthropic-ratelimit-unified-reset') {
            resetRaw = hVal;
          } else if (lowerKey === 'retry-after') {
            retryAfterRaw = hVal;
          } else if (lowerKey === 'content-length') {
            contentLengthRaw = hVal;
          }
        }

        let fiveHourUsagePercent = parseClaudeUtilizationPercent(util5hRaw);
        const sevenDayUsagePercent = parseClaudeUtilizationPercent(util7dRaw);
        const quotaResetAt = parseClaudeResetTimestampIso(resetRaw);
        const retryAfterIso = parseClaudeResetTimestampIso(retryAfterRaw, {
          allowDeltaSeconds: true,
        });
        let rateLimitedUntil: string | undefined;
        if (status === 429) {
          if (fiveHourUsagePercent === undefined) {
            fiveHourUsagePercent = 100;
          }
          rateLimitedUntil = retryAfterIso ?? quotaResetAt;
        }

        if (
          fiveHourUsagePercent !== undefined ||
          sevenDayUsagePercent !== undefined ||
          quotaResetAt !== undefined ||
          rateLimitedUntil !== undefined
        ) {
          emitTelemetry({
            profileId: profile.id,
            ...(fiveHourUsagePercent !== undefined ? { fiveHourUsagePercent } : {}),
            ...(sevenDayUsagePercent !== undefined ? { sevenDayUsagePercent } : {}),
            ...(quotaResetAt !== undefined ? { quotaResetAt } : {}),
            ...(rateLimitedUntil !== undefined ? { rateLimitedUntil } : {}),
            source: 'cdp-headers',
          });
        }

        const hasSub = options.hasTelemetrySubscriber
          ? options.hasTelemetrySubscriber()
          : Boolean(options.onAccountTelemetrySignal);
        if (
          requestId &&
          hasSub &&
          mimeType.includes('json') &&
          shouldInspectClaudeJsonBody(claudeApiUrl.pathname, status)
        ) {
          const declaredBytes =
            typeof contentLengthRaw === 'string'
              ? Number.parseInt(contentLengthRaw.trim(), 10)
              : typeof contentLengthRaw === 'number'
                ? contentLengthRaw
                : Number.NaN;
          if (
            !Number.isFinite(declaredBytes) ||
            (declaredBytes >= 0 && declaredBytes <= MAX_PASSIVE_TELEMETRY_BODY_BYTES)
          ) {
            const eventSessionId = typeof maybeSessionId === 'string' ? maybeSessionId : '';
            if (pendingClaudeJsonBodyInspects.size >= MAX_PENDING_TELEMETRY_REQUESTS) {
              const oldest = pendingClaudeJsonBodyInspects.keys().next().value;
              if (oldest !== undefined) {
                pendingClaudeJsonBodyInspects.delete(oldest);
              }
            }
            pendingClaudeJsonBodyInspects.set(requestId, {
              sessionId: eventSessionId,
              status,
              pathname: claudeApiUrl.pathname,
            });
          }
        }
      }
      return;
    }

    if (method === 'Network.loadingFailed') {
      const requestId = typeof rec?.requestId === 'string' ? rec.requestId : '';
      if (requestId) {
        pendingClaudeJsonBodyInspects.delete(requestId);
      }
      return;
    }

    if (method === 'Network.loadingFinished') {
      const requestId = typeof rec?.requestId === 'string' ? rec.requestId : '';
      const pending = requestId ? pendingClaudeJsonBodyInspects.get(requestId) : undefined;
      if (!pending) {
        return;
      }
      pendingClaudeJsonBodyInspects.delete(requestId);
      const encodedLength =
        typeof rec?.encodedDataLength === 'number' ? rec.encodedDataLength : 0;
      if (encodedLength > MAX_PASSIVE_TELEMETRY_BODY_BYTES) {
        return;
      }
      if (!isTargetDestroyed() && webContents.debugger.isAttached()) {
        void webContents.debugger
          .sendCommand(
            'Network.getResponseBody',
            { requestId },
            pending.sessionId ? pending.sessionId : undefined,
          )
          .then((bodyResp) => {
            if (!bodyResp || typeof bodyResp !== 'object' || Array.isArray(bodyResp)) {
              return;
            }
            const bodyRec = bodyResp as Record<string, unknown>;
            const rawBody = typeof bodyRec.body === 'string' ? bodyRec.body : '';
            if (!rawBody) {
              return;
            }
            const decodedText =
              bodyRec.base64Encoded === true
                ? Buffer.from(rawBody, 'base64').toString('utf8')
                : rawBody;
            if (Buffer.byteLength(decodedText, 'utf8') > MAX_PASSIVE_TELEMETRY_BODY_BYTES) {
              return;
            }
            const parsedJson: unknown = JSON.parse(decodedText);
            const extracted = extractSanitizedClaudeApiJsonTelemetry(
              parsedJson,
              pending.status,
            );
            if (extracted) {
              emitTelemetry({
                profileId: profile.id,
                ...extracted,
                source: 'web-usage-api',
              });
            }
          })
          .catch(() => undefined);
      }
      return;
    }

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
      const destroyedTargetId = typeof rec?.targetId === 'string' ? rec.targetId : '';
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
      const createdType = typeof createdInfo?.type === 'string' ? createdInfo.type : '';
      const createdSubtype =
        typeof createdInfo?.subtype === 'string' ? createdInfo.subtype : '';
      const createdTargetId =
        typeof createdInfo?.targetId === 'string' ? createdInfo.targetId : '';
      const isAttachableCreatedTarget =
        createdType === 'shared_worker' ||
        createdType === 'service_worker' ||
        (createdType === 'page' && createdSubtype === 'prerender');
      if (
        isAttachableCreatedTarget &&
        createdTargetId &&
        createdTargetId !== ownTargetId &&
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
        if (sameContext && !isTargetDestroyed() && webContents.debugger.isAttached()) {
          attachedWorkerTargetIds.add(createdTargetId);
          void webContents.debugger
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
      if (!isTargetDestroyed() && webContents.debugger.isAttached()) {
        void (async () => {
          if (breakpointId) {
            await webContents.debugger
              .sendCommand('Debugger.removeBreakpoint', { breakpointId }, eventSessionId)
              .catch(() => undefined);
          }
          if (topCallFrameId) {
            await webContents.debugger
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
            await webContents.debugger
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
          await webContents.debugger
            .sendCommand('Debugger.resume', {}, eventSessionId)
            .catch(() => undefined);
          await webContents.debugger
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
      if (!isTargetDestroyed() && webContents.debugger.isAttached()) {
        void webContents.debugger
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
      targetType === 'service_worker' ||
      targetType === 'other';
    if (isWorkerTarget) {
      workerChildSessions.add(childSessionId);
    }

    void (async () => {
      try {
        if (
          !isTargetDestroyed() &&
          webContents.debugger.isAttached() &&
          ISOLATED_CHILD_TARGET_TYPES.has(targetType)
        ) {
          await webContents.debugger
            .sendCommand(
              'Emulation.setTimezoneOverride',
              { timezoneId: alignedGeo.tz },
              childSessionId,
            )
            .catch(() => undefined);
          await webContents.debugger
            .sendCommand(
              'Emulation.setLocaleOverride',
              { locale: alignedGeo.browserLang },
              childSessionId,
            )
            .catch(() => undefined);
          await webContents.debugger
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
          await webContents.debugger
            .sendCommand(
              'Emulation.setHardwareConcurrencyOverride',
              { hardwareConcurrency: hw.hardwareConcurrency },
              childSessionId,
            )
            .catch(() => undefined);
          if (isWorkerTarget) {
            await webContents.debugger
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
              await webContents.debugger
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
                await webContents.debugger.sendCommand('Debugger.enable', {}, childSessionId);
                const bpResp = await webContents.debugger.sendCommand(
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
                await webContents.debugger
                  .sendCommand('Runtime.enable', {}, childSessionId)
                  .catch(() => undefined);
                await webContents.debugger
                  .sendCommand(
                    'Runtime.evaluate',
                    {
                      expression: workerWorldScript,
                      silent: true,
                    },
                    childSessionId,
                  )
                  .catch(() => undefined);
                await webContents.debugger
                  .sendCommand('Runtime.disable', {}, childSessionId)
                  .catch(() => undefined);
              }
            }
          } else if (targetType === 'iframe' || targetType === 'page') {
            await webContents.debugger
              .sendCommand('Network.enable', {}, childSessionId)
              .catch(() => undefined);
            await webContents.debugger
              .sendCommand(
                'Network.setExtraHTTPHeaders',
                { headers: { 'Accept-Language': alignedGeo.acceptLanguage } },
                childSessionId,
              )
              .catch(() => undefined);
            await webContents.debugger
              .sendCommand(
                'Emulation.setDeviceMetricsOverride',
                {
                  width: 0,
                  height: 0,
                  deviceScaleFactor: effectivePixelRatio,
                  mobile: false,
                  screenWidth: display.screenWidth,
                  screenHeight: display.screenHeight,
                  dontSetVisibleSize: true,
                  screenOrientation: { type: 'landscapePrimary', angle: 0 },
                },
                childSessionId,
              )
              .catch(() => undefined);
            await webContents.debugger
              .sendCommand('Page.enable', {}, childSessionId)
              .catch(() => undefined);
            await webContents.debugger
              .sendCommand(
                'Page.addScriptToEvaluateOnNewDocument',
                { source: pageWorldScript },
                childSessionId,
              )
              .catch(() => undefined);
            await webContents.debugger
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
        if (!isTargetDestroyed() && webContents.debugger.isAttached()) {
          await webContents.debugger
            .sendCommand('Runtime.runIfWaitingForDebugger', {}, childSessionId)
            .catch(() => undefined);
        }
      }
    })();
  });

  await webContents.debugger.sendCommand('Emulation.setTimezoneOverride', {
    timezoneId: alignedGeo.tz,
  });
  await webContents.debugger.sendCommand('Emulation.setLocaleOverride', {
    locale: alignedGeo.browserLang,
  });
  await webContents.debugger.sendCommand('Emulation.setUserAgentOverride', {
    userAgent: cleanUa,
    acceptLanguage: alignedGeo.acceptLanguage,
    platform: navigatorPlatform,
    userAgentMetadata,
  });
  await webContents.debugger.sendCommand('Emulation.setHardwareConcurrencyOverride', {
    hardwareConcurrency: hw.hardwareConcurrency,
  });
  await webContents.debugger.sendCommand('Network.enable');
  await webContents.debugger.sendCommand('Network.setExtraHTTPHeaders', {
    headers: { 'Accept-Language': alignedGeo.acceptLanguage },
  });
  await webContents.debugger.sendCommand('Emulation.setDeviceMetricsOverride', {
    width: 0,
    height: 0,
    deviceScaleFactor: effectivePixelRatio,
    mobile: false,
    screenWidth: display.screenWidth,
    screenHeight: display.screenHeight,
    dontSetVisibleSize: true,
    screenOrientation: { type: 'landscapePrimary', angle: 0 },
  });
  await webContents.debugger.sendCommand('Page.enable');
  await webContents.debugger.sendCommand('Page.addScriptToEvaluateOnNewDocument', {
    source: pageWorldScript,
  });
  const selfTargetResp = await webContents.debugger
    .sendCommand('Target.getTargetInfo')
    .catch(() => null);
  if (
    selfTargetResp &&
    typeof selfTargetResp === 'object' &&
    !Array.isArray(selfTargetResp)
  ) {
    const selfInfo = (selfTargetResp as Record<string, unknown>).targetInfo;
    if (selfInfo && typeof selfInfo === 'object' && !Array.isArray(selfInfo)) {
      const selfRec = selfInfo as Record<string, unknown>;
      if (typeof selfRec.targetId === 'string' && selfRec.targetId.length > 0) {
        ownTargetId = selfRec.targetId;
      }
      if (
        typeof selfRec.browserContextId === 'string' &&
        selfRec.browserContextId.length > 0
      ) {
        ownBrowserContextId = selfRec.browserContextId;
      }
    }
  }
  await webContents.debugger.sendCommand('Target.setAutoAttach', {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: true,
  });
  await webContents.debugger
    .sendCommand('Target.setDiscoverTargets', { discover: true })
    .catch(() => undefined);
  options.assertActive?.();

  return {
    markIntentionalDetach: () => {
      intentionalDetach = true;
    },
    detachCleanly,
  };
}

export class IsolatedWindowManager {
  private readonly preloadPath: string;
  private readonly customElectron: ElectronRuntimeLike | null;
  private readonly userDataDir: string | null;
  private readonly showWindows: boolean;
  private readonly onWindowClosed?: (profileId: string) => void;
  private onAccountTelemetrySignal?: (signal: PassiveAccountTelemetrySignal) => void;
  private readonly onPartitionDownload?: (
    partition: string,
    event: Electron.Event,
    item: Electron.DownloadItem,
    webContents: Electron.WebContents,
  ) => void;
  private readonly windows = new Map<string, TrackedIsolatedWindow>();
  private readonly profileLocks = new Map<string, Promise<void>>();
  private readonly instantiatedPartitions = new Set<string>();
  private readonly sessionsByPartition = new Map<string, IsolatedWindowSessionLike>();
  private readonly lastPartitionEpochByProfile = new Map<string, number>();
  private readonly allowedDataUrlsByPartition = new Map<string, Map<string, Set<string>>>();
  private readonly downloadListenersByPartition = new Map<string, Set<PartitionDownloadListener>>();
  private readonly attachedDownloadSessionDisposers = new Map<
    string,
    { session: IsolatedWindowSessionLike; handler: (...args: unknown[]) => void }
  >();
  private readonly externalSenderFrameResolvers = new Set<
    (senderFrame: unknown) => { profileId: string; currentUrl: string } | null
  >();
  private readonly externalProfileCleanupHandlers = new Set<
    (profileId: string) => Promise<void> | void
  >();
  private closeAllGeneration = 0;
  private companionWindowFactory:
    | ((
        params: CompanionWindowFactoryParams,
      ) => Promise<CompanionWindowLike | null> | CompanionWindowLike | null)
    | null = null;
  private companionPanelEnabled = true;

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
    this.onAccountTelemetrySignal = options.onAccountTelemetrySignal;
    this.onPartitionDownload = options.onPartitionDownload;
  }

  public setAllowedDataUrls(
    partition: string,
    urls: Iterable<string>,
    ownerId = 'default',
  ): void {
    const normalizedOwner = ownerId.trim() || 'default';
    const nextSet = new Set<string>();
    for (const rawUrl of urls) {
      const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
      if (!trimmed) continue;
      if (!nextSet.has(trimmed) && nextSet.size >= MAX_ALLOWED_GENERATED_DATA_URLS_PER_PARTITION) {
        const oldest = nextSet.keys().next().value;
        if (oldest !== undefined) {
          nextSet.delete(oldest);
        }
      }
      nextSet.add(trimmed);
    }

    if (nextSet.size === 0) {
      this.clearAllowedDataUrls(partition, normalizedOwner);
      return;
    }

    let ownersMap = this.allowedDataUrlsByPartition.get(partition);
    if (!ownersMap) {
      ownersMap = new Map<string, Set<string>>();
      this.allowedDataUrlsByPartition.set(partition, ownersMap);
    }
    ownersMap.set(normalizedOwner, nextSet);
  }

  public addAllowedDataUrl(partition: string, url: string, ownerId = 'default'): void {
    const trimmed = typeof url === 'string' ? url.trim() : '';
    if (!trimmed) {
      return;
    }
    const normalizedOwner = ownerId.trim() || 'default';
    let ownersMap = this.allowedDataUrlsByPartition.get(partition);
    if (!ownersMap) {
      ownersMap = new Map<string, Set<string>>();
      this.allowedDataUrlsByPartition.set(partition, ownersMap);
    }
    let ownerSet = ownersMap.get(normalizedOwner);
    if (!ownerSet) {
      ownerSet = new Set<string>();
      ownersMap.set(normalizedOwner, ownerSet);
    }
    if (
      !ownerSet.has(trimmed) &&
      ownerSet.size >= MAX_ALLOWED_GENERATED_DATA_URLS_PER_PARTITION
    ) {
      const oldest = ownerSet.keys().next().value;
      if (oldest !== undefined) {
        ownerSet.delete(oldest);
      }
    }
    ownerSet.add(trimmed);
  }

  public removeAllowedDataUrl(partition: string, url: string, ownerId = 'default'): void {
    const trimmed = typeof url === 'string' ? url.trim() : '';
    if (!trimmed) {
      return;
    }
    const normalizedOwner = ownerId.trim() || 'default';
    const ownersMap = this.allowedDataUrlsByPartition.get(partition);
    if (!ownersMap) {
      return;
    }
    const ownerSet = ownersMap.get(normalizedOwner);
    if (!ownerSet) {
      return;
    }
    ownerSet.delete(trimmed);
    if (ownerSet.size === 0) {
      ownersMap.delete(normalizedOwner);
      if (ownersMap.size === 0) {
        this.allowedDataUrlsByPartition.delete(partition);
      }
    }
  }

  public clearAllowedDataUrls(partition: string, ownerId?: string): void {
    if (ownerId === undefined) {
      this.allowedDataUrlsByPartition.delete(partition);
      return;
    }
    const normalizedOwner = ownerId.trim() || 'default';
    const ownersMap = this.allowedDataUrlsByPartition.get(partition);
    if (!ownersMap) {
      return;
    }
    ownersMap.delete(normalizedOwner);
    if (ownersMap.size === 0) {
      this.allowedDataUrlsByPartition.delete(partition);
    }
  }

  public isDataUrlAllowed(partition: string, url: string): boolean {
    const trimmed = typeof url === 'string' ? url.trim() : '';
    if (!trimmed) {
      return false;
    }
    const ownersMap = this.allowedDataUrlsByPartition.get(partition);
    if (!ownersMap || ownersMap.size === 0) {
      return false;
    }
    for (const ownerSet of ownersMap.values()) {
      if (ownerSet.has(trimmed)) {
        return true;
      }
    }
    return false;
  }

  private getAllowedDataUrlsSnapshot(partition: string): ReadonlySet<string> | null {
    const ownersMap = this.allowedDataUrlsByPartition.get(partition);
    if (!ownersMap || ownersMap.size === 0) {
      return null;
    }
    if (ownersMap.size === 1) {
      return ownersMap.values().next().value ?? null;
    }
    const union = new Set<string>();
    for (const ownerSet of ownersMap.values()) {
      for (const u of ownerSet) {
        union.add(u);
      }
    }
    return union.size > 0 ? union : null;
  }

  private ensurePartitionDownloadMultiplexer(
    partition: string,
    ses: IsolatedWindowSessionLike,
  ): void {
    const existing = this.attachedDownloadSessionDisposers.get(partition);
    if (existing) {
      if (existing.session === ses) {
        return;
      }
      try {
        existing.session.removeListener?.('will-download', existing.handler);
      } catch {
        // Ignore teardown errors on stale session
      }
      this.attachedDownloadSessionDisposers.delete(partition);
    }

    if (typeof ses.on !== 'function') {
      return;
    }

    const handler = (...args: unknown[]): void => {
      const [event, item, webContents] = args as [
        Electron.Event,
        Electron.DownloadItem,
        Electron.WebContents,
      ];
      if (this.onPartitionDownload) {
        try {
          this.onPartitionDownload(partition, event, item, webContents);
        } catch {
          // Never allow global download hook errors to disrupt per-partition listeners
        }
      }
      const listeners = this.downloadListenersByPartition.get(partition);
      if (!listeners || listeners.size === 0) {
        return;
      }
      for (const fn of Array.from(listeners)) {
        try {
          fn(event, item, webContents);
        } catch {
          // Isolate per-listener failures so sibling subscribers still execute
        }
      }
    };

    ses.on('will-download', handler);
    this.attachedDownloadSessionDisposers.set(partition, { session: ses, handler });
  }

  private detachPartitionDownloadMultiplexer(partition: string): void {
    const existing = this.attachedDownloadSessionDisposers.get(partition);
    if (!existing) {
      return;
    }
    try {
      existing.session.removeListener?.('will-download', existing.handler);
    } catch {
      // Ignore detach errors during teardown
    }
    this.attachedDownloadSessionDisposers.delete(partition);
  }

  public registerPartitionDownloadListener(
    partition: string,
    listener: PartitionDownloadListener,
    sessionOverride?: IsolatedWindowSessionLike,
  ): () => void {
    let listeners = this.downloadListenersByPartition.get(partition);
    if (!listeners) {
      listeners = new Set<PartitionDownloadListener>();
      this.downloadListenersByPartition.set(partition, listeners);
    }
    listeners.add(listener);

    const targetSession = sessionOverride ?? this.sessionsByPartition.get(partition);
    if (targetSession) {
      this.sessionsByPartition.set(partition, targetSession);
      this.ensurePartitionDownloadMultiplexer(partition, targetSession);
    }

    let disposed = false;
    return () => {
      if (disposed) {
        return;
      }
      disposed = true;
      const current = this.downloadListenersByPartition.get(partition);
      if (current) {
        current.delete(listener);
        if (current.size === 0) {
          this.downloadListenersByPartition.delete(partition);
          if (!this.onPartitionDownload) {
            this.detachPartitionDownloadMultiplexer(partition);
          }
        }
      }
    };
  }

  public setOnAccountTelemetrySignal(
    handler: ((signal: PassiveAccountTelemetrySignal) => void) | undefined,
  ): void {
    this.onAccountTelemetrySignal = handler;
  }

  private emitAccountTelemetrySignal(signal: PassiveAccountTelemetrySignal): void {
    try {
      this.onAccountTelemetrySignal?.(signal);
    } catch {
      // Never allow passive telemetry listener errors to disrupt isolated window execution
    }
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

  public getPreloadPath(): string {
    return this.preloadPath;
  }

  public registerExternalSenderFrameResolver(
    resolver: (senderFrame: unknown) => { profileId: string; currentUrl: string } | null,
  ): () => void {
    this.externalSenderFrameResolvers.add(resolver);
    return () => {
      this.externalSenderFrameResolvers.delete(resolver);
    };
  }

  public registerExternalProfileCleanupHandler(
    handler: (profileId: string) => Promise<void> | void,
  ): () => void {
    this.externalProfileCleanupHandlers.add(handler);
    return () => {
      this.externalProfileCleanupHandlers.delete(handler);
    };
  }

  public resolveIsolatedSenderFrame(
    senderFrame: unknown,
  ): { profileId: string; currentUrl: string } | null {
    if (senderFrame === null || senderFrame === undefined) {
      return null;
    }
    for (const [profileId, entry] of this.windows.entries()) {
      if (entry.window.isDestroyed()) {
        continue;
      }
      const mainFrame = (entry.window.webContents as { mainFrame?: unknown }).mainFrame;
      if (mainFrame !== undefined && mainFrame === senderFrame) {
        const rawLiveUrl =
          typeof entry.window.webContents.getURL === 'function'
            ? entry.window.webContents.getURL()
            : '';
        const currentUrl =
          typeof rawLiveUrl === 'string' && rawLiveUrl.trim().length > 0
            ? rawLiveUrl.trim()
            : entry.info.currentUrl;
        return { profileId, currentUrl };
      }
    }
    for (const resolver of this.externalSenderFrameResolvers) {
      try {
        const match = resolver(senderFrame);
        if (match) {
          return match;
        }
      } catch {
        // Ignore auxiliary resolver errors
      }
    }
    return null;
  }

  public async prepareProfileIsolatedSession(
    profile: Profile,
    alignedGeoOverride?: AlignedGeoLocale,
    options?: {
      initialAllowedDataUrl?: string | null;
      ownerId?: string;
      surfaceLabel?: string;
      assertActive?: () => void;
    },
  ): Promise<PreparedIsolatedProfileSession> {
    const surfaceLabel = options?.surfaceLabel ?? 'isolated browser';
    const { alignedGeo, proxyPort } = validateReadyProfileEgress(
      profile,
      alignedGeoOverride,
      surfaceLabel,
    );

    const electron = await this.getElectron();
    options?.assertActive?.();

    const partitionEpoch = normalizePartitionEpoch(profile.partitionEpoch ?? 0);
    const partition = resolveProfilePartition(profile.id, partitionEpoch);
    const ses = electron.session.fromPartition(partition);
    this.instantiatedPartitions.add(partition);
    this.sessionsByPartition.set(partition, ses);
    this.lastPartitionEpochByProfile.set(profile.id, partitionEpoch);

    if (this.onPartitionDownload || (this.downloadListenersByPartition.get(partition)?.size ?? 0) > 0) {
      this.ensurePartitionDownloadMultiplexer(partition, ses);
    }

    const proxyRules = `http=http://127.0.0.1:${proxyPort};https=http://127.0.0.1:${proxyPort};socks=socks5://127.0.0.1:${proxyPort}`;
    await ses.setProxy({
      mode: 'fixed_servers',
      proxyRules,
      proxyBypassRules: '<-loopback>',
    });
    options?.assertActive?.();

    // Block geolocation, camera, mic, notifications, and all permission leaks.
    ses.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
    if (typeof ses.setPermissionCheckHandler === 'function') {
      ses.setPermissionCheckHandler(() => false);
    }

    const { display, browserPolicy } = profile.fingerprint;
    const effectivePixelRatio = resolveEffectiveDisplayScale(display);
    const osPersona = resolveIsolatedOsPersona(profile.fingerprint.osPersona);
    const personaPlatform = osPersonaToNodePlatform(osPersona);
    const hw = deriveProfileHardwareProfile(profile.fingerprint.machineId);
    const webglIdentity = deriveProfileWebglIdentity(
      profile.fingerprint.machineId,
      browserPolicy.graphicsBackend,
      osPersona,
    );
    let hardwareGpuTuple: HardwareGpuTuple | undefined;
    try {
      hardwareGpuTuple = selectDeterministicHardwareGpuTuple(
        profile.fingerprint.machineId,
        osPersona,
      );
    } catch {
      hardwareGpuTuple = undefined;
    }

    // Extract the REAL full Chromium version BEFORE sanitizeIsolatedUserAgent zeroes minor/build/patch!
    const rawUa = typeof ses.getUserAgent === 'function' ? ses.getUserAgent() : '';
    const realFullVersion = extractChromeFullVersion(rawUa);
    const realMajor = realFullVersion.split('.')[0] ?? DEFAULT_CHROME_MAJOR;
    const rawBaseCleanUa = sanitizeIsolatedUserAgent(rawUa, electron.app?.getName?.());
    const baseCleanUa = rawBaseCleanUa.replace(
      /\bChrome\/\d+\.0\.0\.0/i,
      `Chrome/${realMajor}.0.0.0`,
    );
    const cleanUa =
      profile.fingerprint.osPersona !== undefined
        ? alignUserAgentForOsPersona(baseCleanUa, osPersona)
        : baseCleanUa;
    const navigatorPlatform = resolveIsolatedNavigatorPlatform(personaPlatform);
    const userAgentMetadata = buildChromeUserAgentMetadata(
      rawUa || cleanUa,
      osPersona,
      {
        fullVersion: realFullVersion,
        seed: profile.fingerprint.machineId,
        hardwareGpuTuple,
      },
      browserPolicy.webgl === 'disabled' ? null : webglIdentity.renderer,
    );
    if (typeof ses.setUserAgent === 'function') {
      ses.setUserAgent(cleanUa, alignedGeo.acceptLanguage);
    }

    const defaultOwnerId = options?.ownerId?.trim() || 'default';
    const allowGeneratedDataUrl = (dataUrl: string, ownerId = defaultOwnerId): void => {
      this.addAllowedDataUrl(partition, dataUrl, ownerId);
    };
    const revokeGeneratedDataUrl = (dataUrl: string, ownerId = defaultOwnerId): void => {
      this.removeAllowedDataUrl(partition, dataUrl, ownerId);
    };
    const clearOwnerDataUrls = (ownerId = defaultOwnerId): void => {
      this.clearAllowedDataUrls(partition, ownerId);
    };
    if (options?.initialAllowedDataUrl) {
      allowGeneratedDataUrl(options.initialAllowedDataUrl, defaultOwnerId);
    }

    // Block loopback, private, and non-HTTPS/non-WSS subresources & iframes at the session level.
    // Only allow exact generated self-test / OAuth confirmation data URLs registered across any live owner for this partition, plus public https:/wss:.
    ses.webRequest?.onBeforeRequest((details, callback) => {
      const allowed = isAllowedIsolatedRequestUrl(
        details.url,
        this.getAllowedDataUrlsSnapshot(partition),
      );
      callback({ cancel: !allowed });
    });

    const realmGuardToken = crypto.randomBytes(16).toString('hex');
    const audioSinkName = profile.fingerprint.audioDevice.sinkName;
    const audioMaxChannels = resolveAudioMaxChannels(audioSinkName);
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
      audioSinkName,
      audioMaxChannels,
    };
    const fpPayloadBase64 = Buffer.from(JSON.stringify(fpPayload), 'utf8').toString('base64');

    const deepParityRealmPatchSource = buildDeepParityRealmPatchSource({
      machineId: profile.fingerprint.machineId,
      osPersona,
      webglPolicy: browserPolicy.webgl,
      canvasPolicy: browserPolicy.canvas,
      webglVendorOverride: webglIdentity.vendor,
      webglRendererOverride: webglIdentity.renderer,
      sharedNativeMapSymbol: DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
      realmGuardToken,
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
      audioSinkName,
      audioMaxChannels,
      osPersona,
      machineId: profile.fingerprint.machineId,
      deepParityRealmPatchSource,
    };
    const pageWorldScript = buildIsolatedPageWorldScript(worldScriptParams);
    const workerWorldScript = buildIsolatedWorkerWorldScript(worldScriptParams);

    return {
      profileId: profile.id,
      partition,
      session: ses,
      proxyPort,
      alignedGeo,
      osPersona,
      personaPlatform,
      navigatorPlatform,
      cleanUa,
      userAgentMetadata,
      hardware: hw,
      webglIdentity,
      effectivePixelRatio,
      fpPayloadBase64,
      pageWorldScript,
      workerWorldScript,
      allowGeneratedDataUrl,
      revokeGeneratedDataUrl,
      clearOwnerDataUrls,
    };
  }

  public async attachAntiDetectToWebContents(
    profile: Profile,
    prepared: PreparedIsolatedProfileSession,
    webContents: IsolatedWindowWebContentsLike,
    options: Omit<
      AttachIsolatedAntiDetectOptions,
      'hasTelemetrySubscriber' | 'onAccountTelemetrySignal'
    > = {},
  ): Promise<AttachedIsolatedAntiDetectHandle> {
    return attachIsolatedAntiDetectToWebContents(profile, prepared, webContents, {
      ...options,
      hasTelemetrySubscriber: () => Boolean(this.onAccountTelemetrySignal),
      onAccountTelemetrySignal: (signal) => this.emitAccountTelemetrySignal(signal),
    });
  }

  public setCompanionWindowFactory(
    factory:
      | ((
          params: CompanionWindowFactoryParams,
        ) => Promise<CompanionWindowLike | null> | CompanionWindowLike | null)
      | null,
  ): void {
    this.companionWindowFactory = factory;
  }

  public async setCompanionPanelEnabled(enabled: boolean): Promise<void> {
    this.companionPanelEnabled = enabled;
    if (!enabled) {
      for (const tracked of this.windows.values()) {
        closeTrackedCompanion(tracked);
      }
      return;
    }
    if (!this.showWindows || !this.companionWindowFactory) {
      return;
    }
    const spawnTasks: Promise<void>[] = [];
    for (const tracked of this.windows.values()) {
      if (tracked.window.isDestroyed()) {
        continue;
      }
      const liveUrl =
        typeof tracked.window.webContents.getURL === 'function'
          ? tracked.window.webContents.getURL()
          : '';
      const candidateUrl =
        typeof liveUrl === 'string' && liveUrl.trim().length > 0
          ? liveUrl.trim()
          : tracked.info.currentUrl;
      if (isClaudeWebHostnameUrl(candidateUrl)) {
        spawnTasks.push(this.ensureCompanionForEntry(tracked));
      }
    }
    if (spawnTasks.length > 0) {
      await Promise.all(spawnTasks);
    }
  }

  private async ensureCompanionForEntry(tracked: TrackedIsolatedWindow): Promise<void> {
    if (!this.showWindows || !this.companionPanelEnabled || !this.companionWindowFactory) {
      return;
    }
    const win = tracked.window;
    if (win.isDestroyed()) {
      return;
    }
    if (tracked.companion && !tracked.companion.isDestroyed()) {
      return;
    }
    if (tracked.companionSpawning) {
      return tracked.companionSpawning;
    }

    const epoch = ++tracked.companionEpoch;
    const factory = this.companionWindowFactory;
    const spawnPromise = (async () => {
      const parentBounds =
        typeof win.getBounds === 'function' ? win.getBounds() : { ...tracked.lastKnownBounds };
      tracked.lastKnownBounds = parentBounds;

      let created: CompanionWindowLike | null = null;
      try {
        created = await factory({
          profileId: tracked.info.profileId,
          parentWindow: win as unknown as ElectronBrowserWindow,
          parentBounds,
        });
      } catch {
        created = null;
      }

      if (!created) {
        return;
      }

      const stillActive =
        this.showWindows &&
        this.companionPanelEnabled &&
        tracked.companionEpoch === epoch &&
        !win.isDestroyed() &&
        this.windows.get(tracked.info.profileId) === tracked;

      if (!stillActive) {
        try {
          if (!created.isDestroyed()) {
            created.close();
          }
        } catch {
          // Ignore teardown errors
        }
        return;
      }

      tracked.companion = created;
      const syncCompanion = (): void => {
        if (!created || created.isDestroyed() || win.isDestroyed()) {
          return;
        }
        const nextParentBounds =
          typeof win.getBounds === 'function' ? win.getBounds() : tracked.lastKnownBounds;
        tracked.lastKnownBounds = nextParentBounds;
        const maybeGetCompBounds = (created as { getBounds?: () => Bounds }).getBounds;
        let compWidth = DEFAULT_COMPANION_WIDTH_PX;
        if (typeof maybeGetCompBounds === 'function') {
          try {
            const cb = maybeGetCompBounds.call(created);
            if (cb && typeof cb.width === 'number' && cb.width > 0) {
              compWidth = cb.width;
            }
          } catch {
            // Fall back to default width
          }
        }
        try {
          created.setBounds?.({
            x: nextParentBounds.x + nextParentBounds.width + SIDE_BY_SIDE_GUTTER_PX,
            y: nextParentBounds.y,
            width: compWidth,
            height: nextParentBounds.height,
          });
        } catch {
          // Ignore companion bounds sync errors
        }
      };
      const onMinimize = (): void => {
        if (created && !created.isDestroyed()) {
          try {
            created.hide?.();
          } catch {}
        }
      };
      const onRestore = (): void => {
        if (created && !created.isDestroyed()) {
          try {
            created.showInactive?.();
          } catch {}
        }
      };

      win.on?.('move', syncCompanion);
      win.on?.('resize', syncCompanion);
      win.on?.('minimize', onMinimize);
      win.on?.('restore', onRestore);

      tracked.syncCompanionBounds = syncCompanion;
      tracked.cleanupCompanionListeners = () => {
        win.removeListener?.('move', syncCompanion);
        win.removeListener?.('resize', syncCompanion);
        win.removeListener?.('minimize', onMinimize);
        win.removeListener?.('restore', onRestore);
      };
    })().finally(() => {
      if (tracked.companionSpawning === spawnPromise) {
        tracked.companionSpawning = null;
      }
    });

    tracked.companionSpawning = spawnPromise;
    return spawnPromise;
  }

  private async closeWindowUnlocked(profileId: string): Promise<void> {
    const tracked = this.windows.get(profileId);
    if (!tracked) {
      return;
    }
    this.windows.delete(profileId);
    this.clearAllowedDataUrls(tracked.info.partition, `isolated-window:${profileId}`);
    closeTrackedCompanion(tracked);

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
    const { proxyPort } = validateReadyProfileEgress(profile, alignedGeo, 'isolated window');

    const resolvedTarget = resolveIsolatedTargetUrl(parsedInput.target, parsedInput.customUrl);
    const { display } = profile.fingerprint;
    const selfTestDataUrl =
      resolvedTarget === 'self-test' ? buildSelfTestDataUrl(profile, alignedGeo) : null;
    const loadTargetUrl = selfTestDataUrl ?? resolvedTarget;

    const openGeneration = this.closeAllGeneration;
    const assertGenerationActive = (
      winToCleanup?: IsolatedBrowserWindowLike,
      antiDetectHandle?: AttachedIsolatedAntiDetectHandle | null,
    ): void => {
      if (this.closeAllGeneration === openGeneration) {
        return;
      }
      if (winToCleanup) {
        const current = this.windows.get(profile.id);
        if (current && current.window === winToCleanup) {
          this.windows.delete(profile.id);
          closeTrackedCompanion(current);
        }
        antiDetectHandle?.markIntentionalDetach();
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

      const partition = resolveProfilePartition(profile.id, profile.partitionEpoch ?? 0);
      const windowOwnerId = `isolated-window:${profile.id}`;
      // Clear ONLY stale self-test data URLs owned by this isolated window (never touch embedded tabs sharing this partition)
      this.clearAllowedDataUrls(partition, windowOwnerId);
      const prepared = await this.prepareProfileIsolatedSession(profile, alignedGeo, {
        initialAllowedDataUrl: selfTestDataUrl,
        ownerId: windowOwnerId,
        surfaceLabel: 'isolated window',
        assertActive: () => assertGenerationActive(),
      });
      const { session: ses, hardware: hw, effectivePixelRatio } = prepared;

      const win = new electron.BrowserWindow({
        width: display.windowWidth,
        height: display.windowHeight,
        maxWidth: display.screenWidth,
        maxHeight: display.screenHeight,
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
          additionalArguments: [`--claudedeck-fp-b64=${prepared.fpPayloadBase64}`],
        },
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
      let antiDetectHandle: AttachedIsolatedAntiDetectHandle | null = null;
      try {
        antiDetectHandle = await this.attachAntiDetectToWebContents(
          profile,
          prepared,
          win.webContents,
          {
            assertActive: () => assertGenerationActive(win, antiDetectHandle),
            isTargetDestroyed: () => win.isDestroyed(),
            onUnexpectedDetach: () => {
              const current = this.windows.get(profile.id);
              if (current && current.window === win) {
                this.windows.delete(profile.id);
                closeTrackedCompanion(current);
              }
              this.clearAllowedDataUrls(partition, windowOwnerId);
              if (!win.isDestroyed()) {
                win.destroy();
              }
              notifyClosedOnce();
            },
          },
        );
        cdpOverridesApplied = true;
      } catch (err) {
        antiDetectHandle?.markIntentionalDetach();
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

      const initialParentBounds: Bounds =
        typeof win.getBounds === 'function'
          ? win.getBounds()
          : { x: 80, y: 80, width: display.windowWidth, height: display.windowHeight };

      const tracked: TrackedIsolatedWindow = {
        window: win,
        info,
        pixelRatio: effectivePixelRatio,
        expectedHardwareConcurrency: hw.hardwareConcurrency,
        expectedDeviceMemory: hw.deviceMemory,
        lastKnownBounds: initialParentBounds,
        companion: null,
        companionEpoch: 0,
        companionSpawning: null,
        cleanupCompanionListeners: null,
        syncCompanionBounds: null,
        notifyClosedOnce,
      };
      this.windows.set(profile.id, tracked);

      const updateCurrentUrl = (_event: unknown, navUrl: unknown): void => {
        if (typeof navUrl === 'string' && navUrl.length > 0) {
          const nextUrl =
            selfTestDataUrl !== null && navUrl === selfTestDataUrl ? 'self-test' : navUrl;
          tracked.info = {
            ...tracked.info,
            currentUrl: nextUrl,
          };
          if (isClaudeWebHostnameUrl(nextUrl)) {
            void this.ensureCompanionForEntry(tracked);
          } else if (tracked.companion) {
            closeTrackedCompanion(tracked);
          }
        }
      };
      win.webContents.on('did-navigate', updateCurrentUrl);
      win.webContents.on('did-navigate-in-page', updateCurrentUrl);
      win.on('closed', () => {
        const current = this.windows.get(profile.id);
        if (current && current.window === win) {
          this.windows.delete(profile.id);
        }
        this.clearAllowedDataUrls(partition, windowOwnerId);
        closeTrackedCompanion(tracked);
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
        this.clearAllowedDataUrls(partition, windowOwnerId);
        closeTrackedCompanion(tracked);
        if (!win.isDestroyed()) {
          win.destroy();
        }
        detachDebuggerSafely(win);
        throw err;
      }

      if (parsedInput.target === 'claude-web' || isClaudeWebHostnameUrl(resolvedTarget)) {
        await this.ensureCompanionForEntry(tracked);
      }

      return { ...tracked.info };
    });
  }

  public async closeWindow(profileId: string): Promise<void> {
    await this.runExclusiveForProfile(profileId, async () => {
      await this.closeWindowUnlocked(profileId);
    });
  }

  public async closeAllConnectionsForProfile(
    profileId: string,
    partitionEpoch?: number,
  ): Promise<void> {
    const trimmed = typeof profileId === 'string' ? profileId.trim() : '';
    if (!trimmed) {
      return;
    }
    const epoch =
      partitionEpoch !== undefined
        ? normalizePartitionEpoch(partitionEpoch)
        : (this.lastPartitionEpochByProfile.get(trimmed) ?? 0);
    const partition = resolveProfilePartition(trimmed, epoch);
    try {
      const electron = await this.getElectron();
      const ses = electron.session.fromPartition(partition);
      this.instantiatedPartitions.add(partition);
      this.sessionsByPartition.set(partition, ses);
      if (typeof ses.closeAllConnections === 'function') {
        await ses.closeAllConnections();
      }
    } catch {
      // Safe no-op when Electron runtime or partition is unavailable
    }
  }

  public async clearProfilePartition(
    profileId: string,
    optionsOrEpoch?: number | { partitionEpoch?: number; previousPartitionEpoch?: number },
  ): Promise<void> {
    for (const handler of this.externalProfileCleanupHandlers) {
      try {
        await handler(profileId);
      } catch {
        // Ignore auxiliary cleanup errors so partition clear still proceeds
      }
    }
    await this.runExclusiveForProfile(profileId, async () => {
      await this.closeWindowUnlocked(profileId);

      const targetEpochs = new Set<number>();
      if (typeof optionsOrEpoch === 'number') {
        targetEpochs.add(normalizePartitionEpoch(optionsOrEpoch));
      } else if (optionsOrEpoch && typeof optionsOrEpoch === 'object') {
        if (optionsOrEpoch.previousPartitionEpoch !== undefined) {
          targetEpochs.add(normalizePartitionEpoch(optionsOrEpoch.previousPartitionEpoch));
        }
        if (optionsOrEpoch.partitionEpoch !== undefined) {
          targetEpochs.add(normalizePartitionEpoch(optionsOrEpoch.partitionEpoch));
        }
      }

      if (targetEpochs.size === 0) {
        const trackedEpoch = this.lastPartitionEpochByProfile.get(profileId);
        if (trackedEpoch !== undefined) {
          targetEpochs.add(trackedEpoch);
        }
        const prefix = `persist:claudedeck-p-${profileId}`;
        for (const instPartition of this.instantiatedPartitions) {
          if (instPartition === prefix) {
            targetEpochs.add(0);
          } else if (instPartition.startsWith(`${prefix}-e`)) {
            const parsed = Number.parseInt(instPartition.slice(prefix.length + 2), 10);
            if (Number.isInteger(parsed) && parsed > 0) {
              targetEpochs.add(parsed);
            }
          }
        }
        if (targetEpochs.size === 0) {
          targetEpochs.add(0);
        }
      }

      for (const epoch of targetEpochs) {
        const partition = resolveProfilePartition(profileId, epoch);
        const folderName = resolveProfilePartitionDirName(profileId, epoch);
        this.clearAllowedDataUrls(partition);
        this.detachPartitionDownloadMultiplexer(partition);
        this.sessionsByPartition.delete(partition);

        const safeFolderName = PARTITION_DIR_NAME_REGEX.test(folderName) ? folderName : null;

        if (this.userDataDir !== null && !this.instantiatedPartitions.has(partition)) {
          if (safeFolderName) {
            const resolvedUserDataDir = path.resolve(this.userDataDir);
            const userDataStat = fs.lstatSync(resolvedUserDataDir, { throwIfNoEntry: false });
            const partitionsDir = path.join(resolvedUserDataDir, 'Partitions');
            const partitionsStat =
              userDataStat && !userDataStat.isSymbolicLink() && userDataStat.isDirectory()
                ? fs.lstatSync(partitionsDir, { throwIfNoEntry: false })
                : undefined;

            if (
              userDataStat &&
              !userDataStat.isSymbolicLink() &&
              userDataStat.isDirectory() &&
              partitionsStat &&
              !partitionsStat.isSymbolicLink() &&
              partitionsStat.isDirectory()
            ) {
              const partitionDiskDir = path.resolve(partitionsDir, safeFolderName);
              const leafStat =
                path.dirname(partitionDiskDir) === partitionsDir &&
                path.basename(partitionDiskDir) === safeFolderName
                  ? fs.lstatSync(partitionDiskDir, { throwIfNoEntry: false })
                  : undefined;

              if (leafStat && !leafStat.isSymbolicLink() && leafStat.isDirectory()) {
                try {
                  const realUserDataDir = fs.realpathSync(resolvedUserDataDir);
                  const realPartitionsDir = fs.realpathSync(partitionsDir);
                  const realTargetDir = fs.realpathSync(partitionDiskDir);
                  if (
                    path.dirname(realPartitionsDir) === realUserDataDir &&
                    path.basename(realPartitionsDir) === 'Partitions' &&
                    path.dirname(realTargetDir) === realPartitionsDir &&
                    path.basename(realTargetDir) === safeFolderName
                  ) {
                    await fs.promises.rm(realTargetDir, { recursive: true, force: true });
                  }
                } catch {
                  try {
                    enqueuePendingPartitionDeleteSync(this.userDataDir, safeFolderName);
                  } catch {
                    // Best-effort pending delete queue write
                  }
                }
              }
            }
          }
          continue;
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
        if (typeof ses.flushStorageData === 'function') {
          await ses.flushStorageData();
        }
        if (this.userDataDir !== null && safeFolderName) {
          try {
            enqueuePendingPartitionDeleteSync(this.userDataDir, safeFolderName);
          } catch {
            // Best-effort pending delete queue write for next early-startup sweep
          }
        }
      }
    });
  }

  public async purgeProfilePartition(
    profileId: string,
    optionsOrEpoch?: number | { partitionEpoch?: number; previousPartitionEpoch?: number },
  ): Promise<void> {
    return this.clearProfilePartition(profileId, optionsOrEpoch);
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

    leftEntry.lastKnownBounds = leftBounds;
    rightEntry.lastKnownBounds = rightBounds;
    leftEntry.window.setBounds(leftBounds);
    rightEntry.window.setBounds(rightBounds);
    leftEntry.syncCompanionBounds?.();
    rightEntry.syncCompanionBounds?.();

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
        dontSetVisibleSize: true,
        screenOrientation: { type: 'landscapePrimary', angle: 0 },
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
        closeTrackedCompanion(tracked);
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
        const uaFullEl = document.getElementById('status-ua-full-version');
        const webgpuEl = document.getElementById('status-webgpu');
        const webrtcReady =
          !webrtcEl || (webrtcEl.textContent && webrtcEl.textContent.trim() !== 'PENDING');
        const batteryReady =
          !batteryEl || (batteryEl.textContent && batteryEl.textContent.trim() !== 'PENDING');
        const uaFullReady =
          !uaFullEl || (uaFullEl.textContent && uaFullEl.textContent.trim() !== 'PENDING');
        const webgpuReady =
          !webgpuEl || (webgpuEl.textContent && webgpuEl.textContent.trim() !== 'PENDING');
        if (webrtcReady && batteryReady && uaFullReady && webgpuReady) {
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
        ['deviceMemory', 'status-device-memory'],
        ['uaFullVersion', 'status-ua-full-version'],
        ['webgpu', 'status-webgpu'],
        ['clientRects', 'status-client-rects'],
        ['iframeNativeToString', 'status-iframe-native-tostring'],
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
      closeTrackedCompanion(entry);
      entry.notifyClosedOnce();
      return null;
    }
    return entry;
  }
}
