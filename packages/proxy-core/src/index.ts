export {
  parseProxyContent,
  createManualProxyNode,
  type ParseProxyResult,
} from './parser.js';

export {
  isSurgeConfig,
  parseSurgeConfig,
  type ParseSurgeConfigInput,
  type ParseSurgeConfigResult,
} from './surge-parser.js';

export {
  discoverLocalProxyClients,
  readDiscoveredProxyClientContent,
  MAX_LOCAL_DISCOVERY_FILE_BYTES,
  type DiscoverLocalProxyClientsOptions,
  type ReadDiscoveredProxyClientResult,
} from './local-discovery.js';

export {
  assertAllowedMihomoDownloadUrl,
  buildVersionedMihomoAssetName,
  extractExecutableFromZipBuffer,
  getMihomoInstallInfo,
  installMihomoBinary,
  isValidNativeExecutableMagic,
  resolveLatestMihomoReleaseTag,
  FALLBACK_MIHOMO_VERSION,
  MIHOMO_RELEASES_URL,
  ALLOWED_MIHOMO_DOWNLOAD_HOSTS,
  MAX_MIHOMO_DOWNLOAD_BYTES,
  MAX_MIHOMO_DECOMPRESSED_BYTES,
  MAX_MIHOMO_REDIRECTS,
  MAX_MIHOMO_ZIP_ENTRIES,
  type GetMihomoInstallInfoOptions,
  type InstallMihomoBinaryOptions,
} from './mihomo-installer.js';

export {
  compileMihomoConfig,
  allocateDedicatedPorts,
  validateProxyChainCompatibility,
  type CompileMihomoParams,
  type CompileMihomoConfigParams,
  type CompileMihomoResult,
  type ProxyChainCompatibilityResult,
} from './compiler.js';

export {
  verifyExitThroughProxy,
  probeNodeTcpLatency,
  extractGeoPayload,
  type VerifyExitOptions,
  type VerifyEgressOptions,
  type ProbeNodeTcpLatencyOptions,
} from './verifier.js';

export {
  MihomoSidecarManager,
  type MihomoSidecarOptions,
  type MihomoUnexpectedExitContext,
  type ApplyMihomoResult,
} from './sidecar.js';

export type {
  LocalProxyClientDiscovery,
  MihomoInstallInfo,
  MihomoInstallResult,
} from '@claudedeck/shared';
