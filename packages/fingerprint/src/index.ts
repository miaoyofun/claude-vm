export {
  AUDIO_MODELS_CATALOG,
  BROWSER_EXTENSION_NAMES,
  DISPLAY_PRESETS,
  GUEST_FIRST_NAMES,
  HARDWARE_CATALOG,
  RESERVED_GUEST_USERS,
  type AudioCatalogEntry,
  type HardwareCatalogEntry,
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
