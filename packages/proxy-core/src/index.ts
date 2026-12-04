export {
  parseProxyContent,
  createManualProxyNode,
  type ParseProxyResult,
} from './parser.js';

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
