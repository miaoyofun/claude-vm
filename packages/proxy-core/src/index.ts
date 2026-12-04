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
  getMihomoInstallInfo,
  MIHOMO_RELEASES_URL,
  type GetMihomoInstallInfoOptions,
} from './mihomo-installer.js';

export {
  compileMihomoConfig,
  allocateDedicatedPorts,
  type CompileMihomoParams,
} from './compiler.js';

export {
  verifyExitThroughProxy,
  probeNodeTcpLatency,
  type VerifyExitOptions,
} from './verifier.js';

export {
  MihomoSidecarManager,
  type MihomoSidecarOptions,
  type ApplyMihomoResult,
} from './sidecar.js';

export type {
  LocalProxyClientDiscovery,
  MihomoInstallInfo,
} from '@claudedeck/shared';
