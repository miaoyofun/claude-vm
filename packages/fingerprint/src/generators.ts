import {
  AudioDeviceIdentitySchema,
  BrowserFingerprintPolicySchema,
  DisplayIdentitySchema,
  FingerprintIdentitySchema,
  GuestUsersSchema,
  HostnameSchema,
  LocallyAdministeredUnicastMacSchema,
  OsPersonaSchema,
  ResetIdentityModeSchema,
  SmbiosIdentitySchema,
  type AudioDeviceIdentity,
  type BrowserFingerprintPolicy,
  type CanvasPolicy,
  type DisplayIdentity,
  type FingerprintIdentity,
  type GraphicsBackend,
  type GuestUsers,
  type OsPersona,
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

export type FingerprintConfig = FingerprintIdentity;

export interface GenerateFingerprintOptions {
  hostname?: string;
  osPersona?: OsPersona;
  webgl?: WebGLPolicy;
  canvas?: CanvasPolicy;
  graphicsBackend?: GraphicsBackend;
  screenWidth?: number;
  screenHeight?: number;
  pixelRatio?: 1 | 2;
  customDisplay?: boolean;
  now?: Date;
  existingFingerprints?: ReadonlyArray<FingerprintIdentity>;
}

export type FingerprintOverrides = GenerateFingerprintOptions;

interface FingerprintExclusionSets {
  hostnamesLower: Set<string>;
  macsLower: Set<string>;
  machineIdsLower: Set<string>;
  hardwareUuidsLower: Set<string>;
  smbiosSerialsUpper: Set<string>;
  guestUsersLower: Set<string>;
  audioSinkNamesLower: Set<string>;
  audioSerialSuffixesLower: Set<string>;
  extensionIdsLower: Set<string>;
}

function extractAudioSerialSuffix(sinkName: string): string {
  const idx = sinkName.lastIndexOf('_');
  return (idx >= 0 ? sinkName.slice(idx + 1) : sinkName).trim().toLowerCase();
}

function buildExclusionSets(
  fingerprints: ReadonlyArray<FingerprintIdentity>,
): FingerprintExclusionSets {
  const sets: FingerprintExclusionSets = {
    hostnamesLower: new Set<string>(),
    macsLower: new Set<string>(),
    machineIdsLower: new Set<string>(),
    hardwareUuidsLower: new Set<string>(),
    smbiosSerialsUpper: new Set<string>(),
    guestUsersLower: new Set<string>(),
    audioSinkNamesLower: new Set<string>(),
    audioSerialSuffixesLower: new Set<string>(),
    extensionIdsLower: new Set<string>(),
  };

  for (const fp of fingerprints) {
    sets.hostnamesLower.add(fp.hostname.trim().toLowerCase());
    sets.macsLower.add(fp.macAddress.trim().toLowerCase());
    sets.macsLower.add(fp.gatewayMacAddress.trim().toLowerCase());
    sets.machineIdsLower.add(fp.machineId.trim().toLowerCase());
    sets.hardwareUuidsLower.add(fp.hardwareUuid.trim().toLowerCase());
    sets.smbiosSerialsUpper.add(fp.smbios.systemSerial.trim().toUpperCase());
    sets.smbiosSerialsUpper.add(fp.smbios.boardSerial.trim().toUpperCase());
    sets.smbiosSerialsUpper.add(fp.smbios.chassisSerial.trim().toUpperCase());
    sets.guestUsersLower.add(fp.guestUsers.workspaceUser.trim().toLowerCase());
    sets.guestUsersLower.add(fp.guestUsers.browserUser.trim().toLowerCase());
    sets.audioSinkNamesLower.add(fp.audioDevice.sinkName.trim().toLowerCase());
    const suffix = extractAudioSerialSuffix(fp.audioDevice.sinkName);
    if (suffix) {
      sets.audioSerialSuffixesLower.add(suffix);
    }
    sets.extensionIdsLower.add(fp.browserPolicy.extensionId.trim().toLowerCase());
  }

  return sets;
}

const LAPTOP_HARDWARE = HARDWARE_CATALOG.filter((entry) => entry.category === 'laptop');
const DESKTOP_HARDWARE = HARDWARE_CATALOG.filter((entry) => entry.category === 'desktop');
const OEM_SYSTEM_HARDWARE = HARDWARE_CATALOG.filter((entry) => entry.category !== 'motherboard');
const DESKTOP_CLASS_HARDWARE = HARDWARE_CATALOG.filter(
  (entry) =>
    entry.category === 'desktop' ||
    entry.category === 'workstation' ||
    entry.category === 'motherboard',
);
const MOTHERBOARD_HARDWARE = HARDWARE_CATALOG.filter((entry) => entry.category === 'motherboard');

const HARDWARE_BY_SHORTCODE_UPPER: ReadonlyMap<string, HardwareCatalogEntry> = new Map(
  HARDWARE_CATALOG.map((entry) => [entry.shortCode.toUpperCase(), entry]),
);

const EXPLICIT_HOSTNAME_SHORTCODE_ALIASES: Readonly<Record<string, string>> = {
  X1C11: 'X1CG11',
  X1C12: 'X1CG12',
};

/**
 * Selects a hardware catalog entry coherent with an explicitly supplied hostname:
 * - `LAPTOP-*` selects from laptop catalog entries
 * - `DESKTOP-*` selects from desktop catalog entries
 * - `<SHORTCODE>-*` matching a catalog `shortCode` (or alias such as `X1C11-*`) selects that hardware model
 * - otherwise falls back to `pickRandom(HARDWARE_CATALOG)`
 */
export function selectCoherentHardwareForExplicitHostname(
  hostname: string,
): HardwareCatalogEntry {
  const trimmed = hostname.trim();
  const dashIdx = trimmed.indexOf('-');
  if (dashIdx > 0) {
    const prefixUpper = trimmed.slice(0, dashIdx).toUpperCase();
    if (prefixUpper === 'LAPTOP') {
      return pickRandom(LAPTOP_HARDWARE);
    }
    if (prefixUpper === 'DESKTOP') {
      return pickRandom(DESKTOP_HARDWARE);
    }
    const exactMatch = HARDWARE_BY_SHORTCODE_UPPER.get(prefixUpper);
    if (exactMatch) {
      return exactMatch;
    }
    const aliasCode = EXPLICIT_HOSTNAME_SHORTCODE_ALIASES[prefixUpper];
    if (aliasCode) {
      const aliasMatch = HARDWARE_BY_SHORTCODE_UPPER.get(aliasCode);
      if (aliasMatch) {
        return aliasMatch;
      }
    }
  }
  return pickRandom(HARDWARE_CATALOG);
}

interface CoherentHostSample {
  hostname: string;
  hardware: HardwareCatalogEntry;
}

function sampleCoherentHostnameAndHardware(
  excludeHostname?: string | ReadonlySet<string>,
): CoherentHostSample {
  const excludedLower =
    typeof excludeHostname === 'string'
      ? new Set([excludeHostname.trim().toLowerCase()])
      : excludeHostname;

  for (let attempt = 0; attempt < 512; attempt += 1) {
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

    if (excludedLower?.has(candidateHostname.toLowerCase())) {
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
export function generateHostname(excludeHostnames?: ReadonlySet<string>): string {
  return sampleCoherentHostnameAndHardware(excludeHostnames).hostname;
}

/**
 * Generates a locally-administered unicast MAC address:
 * 6 random bytes with `byte0 = (byte0 & 0xfc) | 0x02`, formatted lowercase `xx:xx:xx:xx:xx:xx`.
 */
export function generateLocallyAdministeredMac(excludeMacs?: ReadonlySet<string>): string {
  for (let attempt = 0; attempt < 512; attempt += 1) {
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

export function generateMachineId(excludeMachineId?: string | ReadonlySet<string>): string {
  for (let attempt = 0; attempt < 256; attempt += 1) {
    const id = randomHexLower(16);
    const collides =
      typeof excludeMachineId === 'string'
        ? id === excludeMachineId.trim().toLowerCase()
        : Boolean(excludeMachineId?.has(id));
    if (!collides) {
      return id;
    }
  }
  throw new Error('Failed to sample distinct machine-id');
}

export function generateHardwareUuid(excludeUuid?: string | ReadonlySet<string>): string {
  for (let attempt = 0; attempt < 256; attempt += 1) {
    const uuid = randomUuidV4();
    const lower = uuid.toLowerCase();
    const collides =
      typeof excludeUuid === 'string'
        ? lower === excludeUuid.trim().toLowerCase()
        : Boolean(excludeUuid?.has(lower));
    if (!collides) {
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
  const used = new Set<string>();
  if (excludeSerials) {
    for (const s of excludeSerials) {
      used.add(s.trim().toUpperCase());
    }
  }

  for (let attempt = 0; attempt < 1024 && serials.length < 3; attempt += 1) {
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
  for (let attempt = 0; attempt < 512; attempt += 1) {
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
  excludeSerialSuffixes?: ReadonlySet<string>,
): AudioDeviceIdentity {
  for (let attempt = 0; attempt < 512; attempt += 1) {
    const entry = pickRandom(AUDIO_MODELS_CATALOG);
    const suffix = randomStringFromAlphabet(4, LOWER_ALPHANUM);
    const sinkName = `${entry.sinkPrefix}_${suffix}`;
    if (
      excludeSinkNames?.has(sinkName) ||
      excludeSinkNames?.has(sinkName.toLowerCase()) ||
      excludeSerialSuffixes?.has(suffix.toLowerCase())
    ) {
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
  customDisplay?: boolean;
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
      ...(options?.customDisplay ? { customConfigured: true } : {}),
    });
  }

  const resolvedScreenWidth =
    options.screenWidth ??
    DISPLAY_PRESETS.find((p) => p.screenHeight === options.screenHeight)?.screenWidth ??
    Math.max(800, Math.min(3840, Math.round(((options.screenHeight ?? 1080) * 16) / 9)));

  const resolvedScreenHeight =
    options.screenHeight ??
    DISPLAY_PRESETS.find((p) => p.screenWidth === options.screenWidth)?.screenHeight ??
    Math.max(600, Math.min(2400, Math.round((resolvedScreenWidth * 9) / 16)));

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
    (resolvedScreenWidth >= 2000 || resolvedScreenHeight >= 1400 ? 2 : 1);

  return DisplayIdentitySchema.parse({
    screenWidth: resolvedScreenWidth,
    screenHeight: resolvedScreenHeight,
    windowWidth,
    windowHeight,
    pixelRatio,
    ...(options.customDisplay ? { customConfigured: true } : {}),
  });
}

interface GenerateBrowserPolicyOptions {
  webgl?: WebGLPolicy;
  canvas?: CanvasPolicy;
  graphicsBackend?: GraphicsBackend;
  excludeExtensionId?: string;
  excludeExtensionIds?: ReadonlySet<string>;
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

  let extensionId: string | undefined;
  for (let attempt = 0; attempt < 256; attempt += 1) {
    const candidate = randomStringFromAlphabet(32, CHROMIUM_EXTENSION_ID_ALPHABET);
    if (
      (options?.excludeExtensionId === undefined || candidate !== options.excludeExtensionId) &&
      !options?.excludeExtensionIds?.has(candidate.toLowerCase())
    ) {
      extensionId = candidate;
      break;
    }
  }
  if (extensionId === undefined) {
    throw new Error('Failed to sample distinct browser policy extensionId');
  }

  return BrowserFingerprintPolicySchema.parse({
    webgl: options?.webgl ?? 'native',
    canvas: options?.canvas ?? 'native',
    graphicsBackend: options?.graphicsBackend ?? 'auto',
    extensionName,
    extensionId,
  });
}

export function generateFingerprint(
  options?: GenerateFingerprintOptions,
  existingFingerprints?: ReadonlyArray<FingerprintIdentity>,
): FingerprintIdentity {
  const timestamp = (options?.now ?? new Date()).toISOString();
  const mergedExisting: FingerprintIdentity[] = [];
  if (options?.existingFingerprints) {
    mergedExisting.push(...options.existingFingerprints);
  }
  if (existingFingerprints) {
    mergedExisting.push(...existingFingerprints);
  }
  const exclusions = buildExclusionSets(mergedExisting);

  let hostname: string;
  let hardware: HardwareCatalogEntry;

  if (options?.hostname !== undefined) {
    hostname = HostnameSchema.parse(options.hostname);
    if (exclusions.hostnamesLower.has(hostname.toLowerCase())) {
      throw new Error(
        `Explicit hostname "${hostname}" collides with an existing profile fingerprint`,
      );
    }
    hardware = selectCoherentHardwareForExplicitHostname(hostname);
  } else {
    const coherent = sampleCoherentHostnameAndHardware(exclusions.hostnamesLower);
    hostname = coherent.hostname;
    hardware = coherent.hardware;
  }

  const macAddress = generateLocallyAdministeredMac(exclusions.macsLower);
  const gatewayMacAddress = generateLocallyAdministeredMac(
    new Set([...exclusions.macsLower, macAddress]),
  );
  const smbios = generateSmbiosIdentity(hardware, exclusions.smbiosSerialsUpper);
  const guestUsers = generateGuestUsers(exclusions.guestUsersLower);
  const audioDevice = generateAudioDeviceIdentity(
    exclusions.audioSinkNamesLower,
    exclusions.audioSerialSuffixesLower,
  );
  const hasExplicitDisplayOverride =
    options?.screenWidth !== undefined ||
    options?.screenHeight !== undefined ||
    options?.pixelRatio !== undefined;
  const display = generateDisplayIdentity({
    screenWidth: options?.screenWidth,
    screenHeight: options?.screenHeight,
    pixelRatio: options?.pixelRatio,
    customDisplay: options?.customDisplay ?? (hasExplicitDisplayOverride ? true : undefined),
  });
  const browserPolicy = generateBrowserPolicy({
    webgl: options?.webgl,
    canvas: options?.canvas,
    graphicsBackend: options?.graphicsBackend,
    excludeExtensionIds: exclusions.extensionIdsLower,
  });
  const resolvedOsPersona =
    options?.osPersona !== undefined ? OsPersonaSchema.parse(options.osPersona) : undefined;

  return FingerprintIdentitySchema.parse({
    hostname,
    ...(resolvedOsPersona !== undefined ? { osPersona: resolvedOsPersona } : {}),
    machineId: generateMachineId(exclusions.machineIdsLower),
    hardwareUuid: generateHardwareUuid(exclusions.hardwareUuidsLower),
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

export const generateFingerprintIdentity = generateFingerprint;

export function rotateFingerprintIdentity(
  existing: FingerprintIdentity,
  mode: ResetIdentityMode,
  now?: Date,
  existingFingerprints?: ReadonlyArray<FingerprintIdentity>,
  overrides?: { osPersona?: OsPersona },
): FingerprintIdentity {
  const validatedExisting = FingerprintIdentitySchema.parse(existing);
  const validatedMode = ResetIdentityModeSchema.parse(mode);
  const rotatedAt = (now ?? new Date()).toISOString();
  const resolvedOsPersona =
    overrides?.osPersona !== undefined
      ? OsPersonaSchema.parse(overrides.osPersona)
      : validatedExisting.osPersona;

  const exclusions = buildExclusionSets([validatedExisting, ...(existingFingerprints ?? [])]);

  const { hostname, hardware } = sampleCoherentHostnameAndHardware(exclusions.hostnamesLower);
  const macAddress = generateLocallyAdministeredMac(exclusions.macsLower);
  const gatewayMacAddress = generateLocallyAdministeredMac(
    new Set([...exclusions.macsLower, macAddress]),
  );
  const machineId = generateMachineId(exclusions.machineIdsLower);
  const hardwareUuid = generateHardwareUuid(exclusions.hardwareUuidsLower);
  const smbios = generateSmbiosIdentity(hardware, exclusions.smbiosSerialsUpper);
  const audioDevice = generateAudioDeviceIdentity(
    exclusions.audioSinkNamesLower,
    exclusions.audioSerialSuffixesLower,
  );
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
    excludeExtensionIds: exclusions.extensionIdsLower,
    excludeExtensionName: validatedExisting.browserPolicy.extensionName,
  });

  if (validatedMode === 'quick') {
    return FingerprintIdentitySchema.parse({
      hostname,
      ...(resolvedOsPersona !== undefined ? { osPersona: resolvedOsPersona } : {}),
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

  const freshGuestUsers = generateGuestUsers(exclusions.guestUsersLower);

  return FingerprintIdentitySchema.parse({
    hostname,
    ...(resolvedOsPersona !== undefined ? { osPersona: resolvedOsPersona } : {}),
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
  existingFingerprints?: ReadonlyArray<FingerprintIdentity>,
  overrides?: { customDisplay?: boolean; osPersona?: OsPersona },
): FingerprintIdentity {
  const validatedSource = FingerprintIdentitySchema.parse(source);
  const timestamp = (now ?? new Date()).toISOString();
  const resolvedOsPersona =
    overrides?.osPersona !== undefined
      ? OsPersonaSchema.parse(overrides.osPersona)
      : validatedSource.osPersona;

  const exclusions = buildExclusionSets([validatedSource, ...(existingFingerprints ?? [])]);

  const { hostname, hardware } = sampleCoherentHostnameAndHardware(exclusions.hostnamesLower);
  const macAddress = generateLocallyAdministeredMac(exclusions.macsLower);
  const gatewayMacAddress = generateLocallyAdministeredMac(
    new Set([...exclusions.macsLower, macAddress]),
  );
  const machineId = generateMachineId(exclusions.machineIdsLower);
  const hardwareUuid = generateHardwareUuid(exclusions.hardwareUuidsLower);
  const smbios = generateSmbiosIdentity(hardware, exclusions.smbiosSerialsUpper);
  const guestUsers = generateGuestUsers(exclusions.guestUsersLower);
  const audioDevice = generateAudioDeviceIdentity(
    exclusions.audioSinkNamesLower,
    exclusions.audioSerialSuffixesLower,
  );
  const display = generateDisplayIdentity({
    screenWidth: validatedSource.display.screenWidth,
    screenHeight: validatedSource.display.screenHeight,
    pixelRatio: validatedSource.display.pixelRatio,
    customDisplay: overrides?.customDisplay ?? validatedSource.display.customConfigured,
  });
  const browserPolicy = generateBrowserPolicy({
    webgl: validatedSource.browserPolicy.webgl,
    canvas: validatedSource.browserPolicy.canvas,
    graphicsBackend: validatedSource.browserPolicy.graphicsBackend,
    excludeExtensionId: validatedSource.browserPolicy.extensionId,
    excludeExtensionIds: exclusions.extensionIdsLower,
    excludeExtensionName: validatedSource.browserPolicy.extensionName,
  });

  return FingerprintIdentitySchema.parse({
    hostname,
    ...(resolvedOsPersona !== undefined ? { osPersona: resolvedOsPersona } : {}),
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
    '--disable-quic',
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

  return Array.from(new Set(args));
}
