import {
  AudioDeviceIdentitySchema,
  BrowserFingerprintPolicySchema,
  DisplayIdentitySchema,
  FingerprintIdentitySchema,
  GuestUsersSchema,
  HostnameSchema,
  LocallyAdministeredUnicastMacSchema,
  ResetIdentityModeSchema,
  SmbiosIdentitySchema,
  type AudioDeviceIdentity,
  type BrowserFingerprintPolicy,
  type CanvasPolicy,
  type DisplayIdentity,
  type FingerprintIdentity,
  type GraphicsBackend,
  type GuestUsers,
  type ResetIdentityMode,
  type SmbiosIdentity,
  type WebGLPolicy,
} from '@claudedeck/shared';

import {
  AUDIO_MODELS_CATALOG,
  BROWSER_EXTENSION_NAMES,
  DISPLAY_PRESETS,
  GUEST_FIRST_NAMES,
  HARDWARE_CATALOG,
  RESERVED_GUEST_USERS,
  type HardwareCatalogEntry,
} from './catalogs.js';
import {
  CHROMIUM_EXTENSION_ID_ALPHABET,
  LOWER_ALPHANUM,
  UPPER_ALPHANUM,
  pickRandom,
  pickTwoDistinct,
  randomBoolean,
  randomHexLower,
  randomIntUniform,
  randomRawBytes,
  randomStringFromAlphabet,
  randomUuidV4,
} from './random.js';

export interface GenerateFingerprintOptions {
  hostname?: string;
  webgl?: WebGLPolicy;
  canvas?: CanvasPolicy;
  graphicsBackend?: GraphicsBackend;
  screenWidth?: number;
  screenHeight?: number;
  now?: Date;
}

const LAPTOP_HARDWARE = HARDWARE_CATALOG.filter((entry) => entry.category === 'laptop');
const OEM_SYSTEM_HARDWARE = HARDWARE_CATALOG.filter((entry) => entry.category !== 'motherboard');
const DESKTOP_CLASS_HARDWARE = HARDWARE_CATALOG.filter(
  (entry) =>
    entry.category === 'desktop' ||
    entry.category === 'workstation' ||
    entry.category === 'motherboard',
);
const MOTHERBOARD_HARDWARE = HARDWARE_CATALOG.filter((entry) => entry.category === 'motherboard');

interface CoherentHostSample {
  hostname: string;
  hardware: HardwareCatalogEntry;
}

function sampleCoherentHostnameAndHardware(excludeHostname?: string): CoherentHostSample {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const slot = randomIntUniform(0, 5);
    let candidateHostname: string;
    let hardware: HardwareCatalogEntry;

    if (slot === 0) {
      hardware = pickRandom(DESKTOP_CLASS_HARDWARE);
      candidateHostname = `DESKTOP-${randomStringFromAlphabet(7, UPPER_ALPHANUM)}`;
    } else if (slot === 1) {
      hardware = pickRandom(LAPTOP_HARDWARE);
      candidateHostname = `LAPTOP-${randomStringFromAlphabet(7, UPPER_ALPHANUM)}`;
    } else if (slot === 2 || slot === 3) {
      hardware = pickRandom(OEM_SYSTEM_HARDWARE);
      const suffixLength = randomIntUniform(6, 8);
      const suffix = randomStringFromAlphabet(suffixLength, UPPER_ALPHANUM);
      const combined = `${hardware.shortCode}-${suffix}`;
      candidateHostname = randomBoolean() ? combined.toUpperCase() : combined.toLowerCase();
    } else {
      hardware = pickRandom(MOTHERBOARD_HARDWARE);
      const suffixLength = randomIntUniform(6, 8);
      const suffix = randomStringFromAlphabet(suffixLength, UPPER_ALPHANUM);
      const combined = `${hardware.shortCode}-${suffix}`;
      candidateHostname = randomBoolean() ? combined.toUpperCase() : combined.toLowerCase();
    }

    if (excludeHostname !== undefined && candidateHostname === excludeHostname) {
      continue;
    }

    const parsed = HostnameSchema.safeParse(candidateHostname);
    if (parsed.success) {
      return { hostname: parsed.data, hardware };
    }
  }

  throw new Error('Failed to sample valid RFC-1123 non-correlated hostname');
}

/**
 * Generates an anti-correlation hostname using 5 equal-probability slots:
 * - Slot 0: `DESKTOP-` + 7 uppercase `[A-Z0-9]`
 * - Slot 1: `LAPTOP-` + 7 uppercase `[A-Z0-9]`
 * - Slot 2 & 3: laptop/desktop/workstation `shortCode` + `-` + 6 or 7 `[A-Z0-9]` (all-upper or all-lower)
 * - Slot 4: motherboard `shortCode` + `-` + 6 or 7 `[A-Z0-9]` (all-upper or all-lower)
 */
export function generateHostname(): string {
  return sampleCoherentHostnameAndHardware().hostname;
}

/**
 * Generates a locally-administered unicast MAC address:
 * 6 random bytes with `byte0 = (byte0 & 0xfc) | 0x02`, formatted lowercase `xx:xx:xx:xx:xx:xx`.
 */
export function generateLocallyAdministeredMac(excludeMacs?: ReadonlySet<string>): string {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const bytes = randomRawBytes(6);
    const first = bytes[0];
    if (first === undefined) {
      throw new Error('Invariant violation: empty MAC byte buffer');
    }
    bytes[0] = (first & 0xfc) | 0x02;

    const formatted = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(':');
    if (excludeMacs?.has(formatted)) {
      continue;
    }
    return LocallyAdministeredUnicastMacSchema.parse(formatted);
  }
  throw new Error('Failed to sample distinct locally-administered unicast MAC address');
}

export function generateMachineId(excludeMachineId?: string): string {
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const id = randomHexLower(16);
    if (id !== excludeMachineId) {
      return id;
    }
  }
  throw new Error('Failed to sample distinct machine-id');
}

export function generateHardwareUuid(excludeUuid?: string): string {
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const uuid = randomUuidV4();
    if (uuid !== excludeUuid) {
      return uuid;
    }
  }
  throw new Error('Failed to sample distinct hardware UUID');
}

export function generateSmbiosIdentity(
  entry?: HardwareCatalogEntry,
  excludeSerials?: ReadonlySet<string>,
): SmbiosIdentity {
  const hw = entry ?? pickRandom(HARDWARE_CATALOG);
  const serials: string[] = [];
  const used = new Set<string>(excludeSerials);

  while (serials.length < 3) {
    const candidate = randomStringFromAlphabet(12, UPPER_ALPHANUM);
    if (!used.has(candidate)) {
      used.add(candidate);
      serials.push(candidate);
    }
  }

  const [systemSerial, boardSerial, chassisSerial] = serials;
  if (
    systemSerial === undefined ||
    boardSerial === undefined ||
    chassisSerial === undefined
  ) {
    throw new Error('Invariant violation: expected 3 distinct SMBIOS serial numbers');
  }

  return SmbiosIdentitySchema.parse({
    vendor: hw.vendor,
    productModel: hw.model,
    systemSerial,
    boardSerial,
    chassisSerial,
  });
}

export function generateGuestUsers(excludeUsers?: ReadonlySet<string>): GuestUsers {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const [firstA, firstB] = pickTwoDistinct(GUEST_FIRST_NAMES);
    const digitsA = String(randomIntUniform(0, 100)).padStart(2, '0');
    const digitsB = String(randomIntUniform(0, 100)).padStart(2, '0');

    const workspaceUser = `${firstA}${digitsA}`;
    const browserUser = `${firstB}${digitsB}`;

    if (
      workspaceUser === browserUser ||
      RESERVED_GUEST_USERS.has(workspaceUser) ||
      RESERVED_GUEST_USERS.has(browserUser) ||
      excludeUsers?.has(workspaceUser) ||
      excludeUsers?.has(browserUser)
    ) {
      continue;
    }

    return GuestUsersSchema.parse({
      workspaceUser,
      workspaceHome: `/home/${workspaceUser}`,
      browserUser,
      browserHome: `/home/${browserUser}`,
    });
  }

  throw new Error('Failed to sample distinct non-reserved guest user accounts');
}

export function generateAudioDeviceIdentity(
  excludeSinkNames?: ReadonlySet<string>,
): AudioDeviceIdentity {
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const entry = pickRandom(AUDIO_MODELS_CATALOG);
    const suffix = randomStringFromAlphabet(4, LOWER_ALPHANUM);
    const sinkName = `${entry.sinkPrefix}_${suffix}`;
    if (excludeSinkNames?.has(sinkName)) {
      continue;
    }

    return AudioDeviceIdentitySchema.parse({
      vendor: entry.vendor,
      model: entry.model,
      sinkName,
      description: entry.description,
    });
  }

  throw new Error('Failed to sample distinct USB audio device identity');
}

interface GenerateDisplayOptions {
  screenWidth?: number;
  screenHeight?: number;
  pixelRatio?: 1 | 2;
  excludeResolution?: { screenWidth: number; screenHeight: number };
}

function jitterWindowDimension(base: number, minBound: number, maxBound: number): number {
  if (maxBound < minBound) {
    return base;
  }
  const offset = randomIntUniform(-4, 5) * 8;
  return Math.max(minBound, Math.min(maxBound, base + offset));
}

export function generateDisplayIdentity(options?: GenerateDisplayOptions): DisplayIdentity {
  if (options?.screenWidth === undefined && options?.screenHeight === undefined) {
    const candidatePresets =
      options?.excludeResolution !== undefined
        ? DISPLAY_PRESETS.filter(
            (preset) =>
              preset.screenWidth !== options.excludeResolution?.screenWidth ||
              preset.screenHeight !== options.excludeResolution?.screenHeight,
          )
        : DISPLAY_PRESETS;

    const preset = pickRandom(candidatePresets.length > 0 ? candidatePresets : DISPLAY_PRESETS);
    const windowWidth = jitterWindowDimension(preset.windowWidth, 800, preset.screenWidth);
    const windowHeight = jitterWindowDimension(preset.windowHeight, 600, preset.screenHeight);

    return DisplayIdentitySchema.parse({
      screenWidth: preset.screenWidth,
      screenHeight: preset.screenHeight,
      windowWidth,
      windowHeight,
      pixelRatio: options?.pixelRatio ?? preset.pixelRatio,
    });
  }

  const resolvedScreenWidth =
    options.screenWidth ??
    DISPLAY_PRESETS.find((p) => p.screenHeight === options.screenHeight)?.screenWidth ??
    Math.max(800, Math.min(3840, Math.round(((options.screenHeight ?? 1080) * 16) / 9)));

  const resolvedScreenHeight =
    options.screenHeight ??
    DISPLAY_PRESETS.find((p) => p.screenWidth === options.screenWidth)?.screenHeight ??
    Math.max(600, Math.min(2160, Math.round((resolvedScreenWidth * 9) / 16)));

  const matchedPreset = DISPLAY_PRESETS.find(
    (p) => p.screenWidth === resolvedScreenWidth && p.screenHeight === resolvedScreenHeight,
  );

  const baseWindowWidth = matchedPreset
    ? matchedPreset.windowWidth
    : Math.floor(resolvedScreenWidth * 0.85);
  const baseWindowHeight = matchedPreset
    ? matchedPreset.windowHeight
    : Math.floor(resolvedScreenHeight * 0.85);

  const windowWidth = jitterWindowDimension(baseWindowWidth, 800, resolvedScreenWidth);
  const windowHeight = jitterWindowDimension(baseWindowHeight, 600, resolvedScreenHeight);
  const pixelRatio: 1 | 2 =
    options.pixelRatio ??
    matchedPreset?.pixelRatio ??
    (resolvedScreenWidth >= 2880 || resolvedScreenHeight >= 1600 ? 2 : 1);

  return DisplayIdentitySchema.parse({
    screenWidth: resolvedScreenWidth,
    screenHeight: resolvedScreenHeight,
    windowWidth,
    windowHeight,
    pixelRatio,
  });
}

interface GenerateBrowserPolicyOptions {
  webgl?: WebGLPolicy;
  canvas?: CanvasPolicy;
  graphicsBackend?: GraphicsBackend;
  excludeExtensionId?: string;
  excludeExtensionName?: string;
}

export function generateBrowserPolicy(
  options?: GenerateBrowserPolicyOptions,
): BrowserFingerprintPolicy {
  const availableNames =
    options?.excludeExtensionName !== undefined
      ? BROWSER_EXTENSION_NAMES.filter((name) => name !== options.excludeExtensionName)
      : BROWSER_EXTENSION_NAMES;

  const extensionName = pickRandom(
    availableNames.length > 0 ? availableNames : BROWSER_EXTENSION_NAMES,
  );

  let extensionId = randomStringFromAlphabet(32, CHROMIUM_EXTENSION_ID_ALPHABET);
  while (options?.excludeExtensionId !== undefined && extensionId === options.excludeExtensionId) {
    extensionId = randomStringFromAlphabet(32, CHROMIUM_EXTENSION_ID_ALPHABET);
  }

  return BrowserFingerprintPolicySchema.parse({
    webgl: options?.webgl ?? 'native',
    canvas: options?.canvas ?? 'native',
    graphicsBackend: options?.graphicsBackend ?? 'auto',
    extensionName,
    extensionId,
  });
}

export function generateFingerprint(options?: GenerateFingerprintOptions): FingerprintIdentity {
  const timestamp = (options?.now ?? new Date()).toISOString();

  let hostname: string;
  let hardware: HardwareCatalogEntry;

  if (options?.hostname !== undefined) {
    hostname = HostnameSchema.parse(options.hostname);
    hardware = pickRandom(HARDWARE_CATALOG);
  } else {
    const coherent = sampleCoherentHostnameAndHardware();
    hostname = coherent.hostname;
    hardware = coherent.hardware;
  }

  const macAddress = generateLocallyAdministeredMac();
  const gatewayMacAddress = generateLocallyAdministeredMac(new Set([macAddress]));
  const smbios = generateSmbiosIdentity(hardware);
  const guestUsers = generateGuestUsers();
  const audioDevice = generateAudioDeviceIdentity();
  const display = generateDisplayIdentity({
    screenWidth: options?.screenWidth,
    screenHeight: options?.screenHeight,
  });
  const browserPolicy = generateBrowserPolicy({
    webgl: options?.webgl,
    canvas: options?.canvas,
    graphicsBackend: options?.graphicsBackend,
  });

  return FingerprintIdentitySchema.parse({
    hostname,
    machineId: generateMachineId(),
    hardwareUuid: generateHardwareUuid(),
    macAddress,
    gatewayMacAddress,
    smbios,
    guestUsers,
    audioDevice,
    display,
    browserPolicy,
    createdAt: timestamp,
    rotatedAt: timestamp,
  });
}

export function rotateFingerprintIdentity(
  existing: FingerprintIdentity,
  mode: ResetIdentityMode,
  now?: Date,
): FingerprintIdentity {
  const validatedExisting = FingerprintIdentitySchema.parse(existing);
  const validatedMode = ResetIdentityModeSchema.parse(mode);
  const rotatedAt = (now ?? new Date()).toISOString();

  const existingMacs = new Set([
    validatedExisting.macAddress,
    validatedExisting.gatewayMacAddress,
  ]);
  const existingSerials = new Set([
    validatedExisting.smbios.systemSerial,
    validatedExisting.smbios.boardSerial,
    validatedExisting.smbios.chassisSerial,
  ]);

  const { hostname, hardware } = sampleCoherentHostnameAndHardware(validatedExisting.hostname);
  const macAddress = generateLocallyAdministeredMac(existingMacs);
  const gatewayMacAddress = generateLocallyAdministeredMac(new Set([...existingMacs, macAddress]));
  const machineId = generateMachineId(validatedExisting.machineId);
  const hardwareUuid = generateHardwareUuid(validatedExisting.hardwareUuid);
  const smbios = generateSmbiosIdentity(hardware, existingSerials);
  const audioDevice = generateAudioDeviceIdentity(new Set([validatedExisting.audioDevice.sinkName]));
  const display = generateDisplayIdentity({
    excludeResolution: {
      screenWidth: validatedExisting.display.screenWidth,
      screenHeight: validatedExisting.display.screenHeight,
    },
  });
  const browserPolicy = generateBrowserPolicy({
    webgl: validatedExisting.browserPolicy.webgl,
    canvas: validatedExisting.browserPolicy.canvas,
    graphicsBackend: validatedExisting.browserPolicy.graphicsBackend,
    excludeExtensionId: validatedExisting.browserPolicy.extensionId,
    excludeExtensionName: validatedExisting.browserPolicy.extensionName,
  });

  if (validatedMode === 'quick') {
    return FingerprintIdentitySchema.parse({
      hostname,
      machineId,
      hardwareUuid,
      macAddress,
      gatewayMacAddress,
      smbios,
      guestUsers: { ...validatedExisting.guestUsers },
      audioDevice,
      display,
      browserPolicy,
      createdAt: validatedExisting.createdAt,
      rotatedAt,
    });
  }

  const freshGuestUsers = generateGuestUsers(
    new Set([
      validatedExisting.guestUsers.workspaceUser,
      validatedExisting.guestUsers.browserUser,
    ]),
  );

  return FingerprintIdentitySchema.parse({
    hostname,
    machineId,
    hardwareUuid,
    macAddress,
    gatewayMacAddress,
    smbios,
    guestUsers: freshGuestUsers,
    audioDevice,
    display,
    browserPolicy,
    createdAt: rotatedAt,
    rotatedAt,
  });
}

export function cloneFingerprintIdentity(
  source: FingerprintIdentity,
  now?: Date,
): FingerprintIdentity {
  const validatedSource = FingerprintIdentitySchema.parse(source);
  const timestamp = (now ?? new Date()).toISOString();

  const sourceMacs = new Set([validatedSource.macAddress, validatedSource.gatewayMacAddress]);
  const sourceSerials = new Set([
    validatedSource.smbios.systemSerial,
    validatedSource.smbios.boardSerial,
    validatedSource.smbios.chassisSerial,
  ]);

  const { hostname, hardware } = sampleCoherentHostnameAndHardware(validatedSource.hostname);
  const macAddress = generateLocallyAdministeredMac(sourceMacs);
  const gatewayMacAddress = generateLocallyAdministeredMac(new Set([...sourceMacs, macAddress]));
  const machineId = generateMachineId(validatedSource.machineId);
  const hardwareUuid = generateHardwareUuid(validatedSource.hardwareUuid);
  const smbios = generateSmbiosIdentity(hardware, sourceSerials);
  const guestUsers = generateGuestUsers(
    new Set([validatedSource.guestUsers.workspaceUser, validatedSource.guestUsers.browserUser]),
  );
  const audioDevice = generateAudioDeviceIdentity(new Set([validatedSource.audioDevice.sinkName]));
  const display = generateDisplayIdentity({
    screenWidth: validatedSource.display.screenWidth,
    screenHeight: validatedSource.display.screenHeight,
    pixelRatio: validatedSource.display.pixelRatio,
  });
  const browserPolicy = generateBrowserPolicy({
    webgl: validatedSource.browserPolicy.webgl,
    canvas: validatedSource.browserPolicy.canvas,
    graphicsBackend: validatedSource.browserPolicy.graphicsBackend,
    excludeExtensionId: validatedSource.browserPolicy.extensionId,
    excludeExtensionName: validatedSource.browserPolicy.extensionName,
  });

  return FingerprintIdentitySchema.parse({
    hostname,
    machineId,
    hardwareUuid,
    macAddress,
    gatewayMacAddress,
    smbios,
    guestUsers,
    audioDevice,
    display,
    browserPolicy,
    createdAt: timestamp,
    rotatedAt: timestamp,
  });
}

export function buildChromiumFingerprintArgs(
  fp: FingerprintIdentity,
  geo: { tz: string; browserLang: string },
): string[] {
  const validatedFp = FingerprintIdentitySchema.parse(fp);
  const tz = geo.tz.trim();
  const browserLang = geo.browserLang.trim();

  if (!tz) {
    throw new Error('Geo timezone (tz) must be a non-empty IANA timezone identifier');
  }
  if (!browserLang) {
    throw new Error('Geo browserLang must be a non-empty BCP-47 language tag');
  }

  const args: string[] = [
    `--user-data-dir=${validatedFp.guestUsers.browserHome}/.config/chromium`,
    `--lang=${browserLang}`,
    `--window-size=${validatedFp.display.windowWidth},${validatedFp.display.windowHeight}`,
    `--force-device-scale-factor=${validatedFp.display.pixelRatio}`,
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--enforce-webrtc-ip-permission-check',
    '--disable-ipv6',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-sync',
  ];

  if (validatedFp.browserPolicy.webgl === 'disabled') {
    args.push('--disable-3d-apis', '--disable-webgl', '--disable-webgl2');
  }

  if (validatedFp.browserPolicy.canvas === 'block-readback') {
    args.push('--disable-reading-from-canvas');
  }

  switch (validatedFp.browserPolicy.graphicsBackend) {
    case 'angle-opengl':
      args.push('--use-gl=angle', '--use-angle=gl');
      break;
    case 'angle-vulkan':
      args.push('--use-gl=angle', '--use-angle=vulkan');
      break;
    case 'swiftshader':
      args.push('--use-gl=angle', '--use-angle=swiftshader', '--enable-unsafe-swiftshader');
      break;
    case 'auto':
      break;
  }

  return args;
}
