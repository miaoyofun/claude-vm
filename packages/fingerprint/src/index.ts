export {
  AUDIO_MODELS_CATALOG,
  BROWSER_EXTENSION_NAMES,
  COMMON_OPTIONAL_FONTS_POOL,
  DISPLAY_PRESETS,
  GUEST_FIRST_NAMES,
  HARDWARE_CATALOG,
  HARDWARE_GPU_TUPLES,
  OS_STANDARD_FONTS_BY_PERSONA,
  RESERVED_GUEST_USERS,
  type AudioCatalogEntry,
  type HardwareCatalogEntry,
  type HardwareGpuMediaCodecs,
  type HardwareGpuTuple,
  type WebglParametersMap,
  type WebgpuLimitsTuple,
} from './catalogs.js';

export {
  buildChromiumFingerprintArgs,
  cloneFingerprintIdentity,
  generateAudioDeviceIdentity,
  generateBrowserPolicy,
  generateDisplayIdentity,
  generateFingerprint,
  generateFingerprintIdentity,
  generateGuestUsers,
  generateHardwareUuid,
  generateHostname,
  generateLocallyAdministeredMac,
  generateMachineId,
  generateSmbiosIdentity,
  rotateFingerprintIdentity,
  selectCoherentHardwareForExplicitHostname,
  type FingerprintConfig,
  type FingerprintOverrides,
  type GenerateFingerprintOptions,
} from './generators.js';

export {
  buildGuestChromiumMv3Bundle,
  type GuestChromiumMv3Bundle,
  type GuestChromiumMv3BundleOptions,
} from './mv3-bundle.js';

export {
  CHROMIUM_EXTENSION_ID_ALPHABET,
  LOWER_ALPHANUM,
  UPPER_ALPHANUM,
  pickRandom,
  pickTwoDistinct,
  randomBoolean,
  randomHexLower,
  randomIntUniform,
  randomStringFromAlphabet,
  randomUuidV4,
} from './random.js';

export {
  buildDeepHardwareParityScript,
  selectDeterministicFontAllowlist,
  selectDeterministicHardwareGpuTuple,
  type DeepHardwareParityScriptOptions,
} from './realm-script.js';
