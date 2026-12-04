export {
  CLI_VERSION,
  formatCliHelp,
  parseCliArgs,
  runCliCommand,
  runFleetAudit,
  type CliCommandResult,
  type CliRunOptions,
  type InspectedMountEntry,
  type ParsedCliArgs,
  type ProfileInspectionReport,
  type ProfileListItem,
} from './commands.js';

export {
  describeBoundProxy,
  readDeckState,
  resolveDataDir,
  resolveProfileByIdOrName,
  type BoundProxySummary,
  type CliDeckState,
  type ReadDeckStateOptions,
  type ResolveDataDirOptions,
  type SanitizedProxyNode,
  type SanitizedProxySource,
} from './state-reader.js';
