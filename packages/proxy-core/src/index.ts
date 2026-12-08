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
  resolvePinnedMihomoReleaseSpec,
  FALLBACK_MIHOMO_VERSION,
  PINNED_MIHOMO_VERSION,
  MIHOMO_RELEASES_URL,
  ALLOWED_MIHOMO_DOWNLOAD_HOSTS,
  MAX_MIHOMO_DOWNLOAD_BYTES,
  MAX_MIHOMO_DECOMPRESSED_BYTES,
  MAX_MIHOMO_REDIRECTS,
  MAX_MIHOMO_ZIP_ENTRIES,
  type GetMihomoInstallInfoOptions,
  type InstallMihomoBinaryOptions,
  type PinnedMihomoReleaseSpec,
} from './mihomo-installer.js';

export {
  compileMihomoConfig,
  allocateDedicatedPorts,
  validateProxyChainCompatibility,
  selectSafeSameTzStandbyNodes,
  matchesDomainSuffix,
  PRIVATE_IP_REJECT_GUARD_RULES,
  type CompileMihomoParams,
  type CompileMihomoConfigParams,
  type CompileMihomoResult,
  type CompileProfileBindingInput,
  type ProfileProxyAssignment,
  type ProxyChainCompatibilityResult,
  type SelectSafeSameTzStandbyNodesParams,
  type SelectSafeSameTzStandbyNodesResult,
} from './compiler.js';

export {
  parseSubscriptionUserinfoHeader,
  reconcileRefreshedSourceNodes,
  type ReconcileRefreshedSourceNodesParams,
  type ReconcileRefreshedSourceNodesResult,
} from './subscription-helper.js';

export {
  verifyExitThroughProxy,
  verifyProxyEgress,
  probeNodeTcpLatency,
  extractGeoPayload,
  classifyIpReputation,
  probeServiceReachabilityMatrix,
  clearServiceReachabilityCache,
  type VerifyExitOptions,
  type VerifyEgressOptions,
  type ProbeNodeTcpLatencyOptions,
  type ParsedGeoPayload,
  type ClassifyIpReputationInput,
  type ClassifyIpReputationResult,
  type ServiceMatrixKey,
  type ServiceProbeRequest,
  type ServiceProbeRawOutcome,
  type ServiceProbeFunction,
  type ProbeServiceReachabilityMatrixOptions,
} from './verifier.js';

export {
  MihomoSidecarManager,
  withWindowsFileLockRetry,
  type MihomoSidecarOptions,
  type MihomoUnexpectedExitContext,
  type ApplyMihomoResult,
  type CloseActiveConnectionsResult,
} from './sidecar.js';

export {
  TRANSLATOR_PROXY_NOT_READY_MESSAGE,
  redactHomeDirForDisplay,
  verifySafeTranslatorCoreFile,
  resolveTranslatorCoreModule,
  importEsmFile,
  loadTranslatorCoreModule,
  createProfileProxyFetch,
  splitCompletedStreamingParagraphs,
  IncrementalStreamTranslator,
  type GlossaryEntry,
  type CustomChannel,
  type TranslatorCoreConfig,
  type UsageStore,
  type FetchLike,
  type TranslatorCoreOptions,
  type TranslateParams,
  type TranslateResult,
  type BatchWarning,
  type BatchTranslateResult,
  type RichTextParams,
  type RichTextResult,
  type UsageSnapshot,
  type TranslatorCore,
  type ProtectedTextResult,
  type TranslatorCoreModuleExports,
  type TranslatorCoreSource,
  type TranslatorCoreMetadata,
  type VerifySafeTranslatorCoreOptions,
  type VerifySafeTranslatorCoreResult,
  type ResolveTranslatorCoreOptions,
  type ResolvedTranslatorCoreModule,
  type LoadedTranslatorCoreModule,
  type CreateProfileProxyFetchOptions,
  type StreamingParagraphSplitResult,
  type IncrementalStreamTranslatorOptions,
  type IncrementalStreamPushOptions,
  type IncrementalStreamSnapshot,
} from './translator-bridge.js';

export type {
  DomainExitOverride,
  EgressServiceProbeItem,
  EgressServiceProbeStatus,
  EgressServiceReachabilityMatrix,
  IpReputationClass,
  IpReputationRisk,
  LocalProxyClientDiscovery,
  MihomoInstallInfo,
  MihomoInstallResult,
  SubscriptionQuotaInfo,
} from '@claudedeck/shared';
