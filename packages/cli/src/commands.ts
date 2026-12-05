import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { buildChromiumFingerprintArgs } from '@claudedeck/fingerprint';
import { verifyExitThroughProxy } from '@claudedeck/proxy-core';
import {
  deriveProfileNetworkAllocation,
  materializeProfileBundle,
  renderFailClosedNftables,
  selectNextClaudeAccount,
} from '@claudedeck/runtime-driver';
import {
  AccountDispatchStrategySchema,
  FleetAuditReportSchema,
  assertZeroHostEnvLeak,
  buildIsolatedGuestEnv,
  computeProfileSubnetSlot,
  isValidIanaTimezone,
  resolveAlignedGeoLocale,
  toGuestMountPath,
  validateAuthorizedMount,
  type AccountDispatchStrategy,
  type AlignedGeoLocale,
  type AuthorizedMount,
  type EgressCheckResult,
  type FleetAuditFinding,
  type FleetAuditReport,
  type Profile,
} from '@claudedeck/shared';
import {
  describeBoundProxy,
  readDeckState,
  resolveProfileByIdOrName,
  type BoundProxySummary,
  type CliDeckState,
} from './state-reader.js';

export const CLI_VERSION = '0.1.0';

const EN_UTF8_LOCALE_REGEX = /^en_[A-Z]{2}\.UTF-8$/;
const REDACTED_HOME_PLACEHOLDER = '<redacted-home>';
const MAX_GEO_VERIFICATION_AGE_MS = 30 * 60 * 1000;

function getSafeHostUsername(): string | undefined {
  try {
    return os.userInfo().username;
  } catch {
    return undefined;
  }
}

function getHomePrefixesToRedact(hostHomeDir: string): string[] {
  const prefixes = new Set<string>();
  const addPrefix = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    const cleaned = trimmed.replace(/[\\/]+$/, '');
    if (cleaned.length <= 1 || /^[A-Za-z]:$/.test(cleaned)) return;
    prefixes.add(cleaned);
  };
  const addWithResolvedAndReal = (dir: string) => {
    addPrefix(dir);
    if (path.isAbsolute(dir)) {
      const resolved = path.resolve(dir);
      addPrefix(resolved);
      try {
        addPrefix(fs.realpathSync(resolved));
      } catch {
        // homeDir may be virtual/non-existent in unit tests
      }
    }
  };

  addWithResolvedAndReal(hostHomeDir);
  addWithResolvedAndReal(os.homedir());
  return Array.from(prefixes).sort((a, b) => b.length - a.length);
}

function replaceLiteralAll(haystack: string, needle: string, replacement: string): string {
  if (!needle || needle === '/' || !haystack.includes(needle)) {
    return haystack;
  }
  return haystack.split(needle).join(replacement);
}

function safeGuestMountDisplayPath(guestAlias: string): string {
  try {
    return toGuestMountPath(guestAlias);
  } catch {
    return `/workspace/projects/${guestAlias}`;
  }
}

function redactHostHome(text: string, hostHomeDir: string): string {
  if (!text) return text;
  const prefixes = getHomePrefixesToRedact(hostHomeDir);
  let output = text;
  for (const prefix of prefixes) {
    output = replaceLiteralAll(output, prefix, REDACTED_HOME_PLACEHOLDER);
  }
  return output;
}

function redactHostPaths(
  text: string,
  hostHomeDir: string,
  mounts: readonly Pick<AuthorizedMount, 'hostPath' | 'guestAlias'>[] = [],
): string {
  if (!text) return text;
  const replacements: Array<[string, string]> = [];
  for (const mount of mounts) {
    const guestPath = safeGuestMountDisplayPath(mount.guestAlias);
    const raw = mount.hostPath.trim().replace(/[\\/]+$/, '');
    if (raw && raw.length > 1 && !/^[A-Za-z]:$/.test(raw)) {
      replacements.push([raw, guestPath]);
      if (path.isAbsolute(raw)) {
        const resolved = path.resolve(raw).replace(/[\\/]+$/, '');
        if (resolved.length > 1) {
          replacements.push([resolved, guestPath]);
        }
        try {
          const real = fs.realpathSync(resolved).replace(/[\\/]+$/, '');
          if (real.length > 1) {
            replacements.push([real, guestPath]);
          }
        } catch {
          // ignore non-existent or dangling paths during redaction
        }
      }
    }
  }
  replacements.sort((a, b) => b[0].length - a[0].length);
  let output = text;
  for (const [needle, replacement] of replacements) {
    output = replaceLiteralAll(output, needle, replacement);
  }
  return redactHostHome(output, hostHomeDir);
}

function parseStringRecordEnv(raw: unknown): Record<string, string> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error('Expected a JSON object mapping environment variable names to string values.');
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v !== 'string') {
      throw new Error(`Environment variable "${k}" must have a string value.`);
    }
    out[k] = v;
  }
  return out;
}

export interface ParsedCliArgs {
  command: string;
  positionals: string[];
  json: boolean;
  dataDir?: string;
  endpoint?: string;
  strategy?: AccountDispatchStrategy;
  proxyHost?: string;
  proxyProtocol?: 'http' | 'socks5';
  timeoutMs?: number;
  maxFiveHourPercent?: number;
  maxSevenDayPercent?: number;
  allowUnverifiedEgress: boolean;
  writeBundle: boolean;
  help: boolean;
  version: boolean;
  errors: string[];
}

export interface CliCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface CliRunOptions {
  dataDir?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
  version?: string;
  verifyExitFn?: typeof verifyExitThroughProxy;
}

export interface ProfileListItem {
  id: string;
  idPrefix: string;
  name: string;
  group: string;
  runtimeMode: Profile['runtimeMode'];
  hostname: string;
  boundProxy: string;
  dedicatedMixedPort: number;
  dedicatedDnsPort: number;
  exitIp: string | null;
  countryCode: string | null;
  timezone: string | null;
  locale: string;
  accountEmail: string | null;
  fiveHourUsagePercent: number;
  sevenDayUsagePercent: number;
  autoDispatch: boolean;
  priority: number;
  status: Profile['status'];
}

export interface InspectedMountEntry {
  id: string;
  guestAlias: string;
  guestPath: string;
  hostPath: string;
  readOnly: boolean;
  valid: boolean;
  validationError: string | null;
}

export interface ProfileInspectionReport {
  profile: {
    id: string;
    idPrefix: string;
    name: string;
    group: string;
    runtimeMode: Profile['runtimeMode'];
    status: Profile['status'];
    hostname: string;
    macAddress: string;
    gatewayMacAddress: string;
    machineId: string;
    hardwareUuid: string;
    workspaceUser: string;
    workspaceHome: string;
    browserUser: string;
    browserHome: string;
    display: Profile['fingerprint']['display'];
    geo: Profile['geo'];
    proxy: {
      summary: BoundProxySummary;
      dedicatedMixedPort: number;
      dedicatedDnsPort: number;
      expectedCountryCode: string | null;
    };
    remoteVps: {
      configured: boolean;
      endpointUrl: string | null;
      pinnedCertSha256: string | null;
    };
    claudeAccount: Profile['claudeAccount'];
  };
  network: {
    slot: number;
    proxyGatewayIp: string;
    guestIp: string;
    gatewayCidr: string;
    guestCidr: string;
    workspaceVncPort: number;
    browserVncPort: number;
  };
  authorizedMounts: InspectedMountEntry[];
  bundleDir: string;
  bundleMaterialized: boolean;
  artifacts: {
    'guest-env.json': Record<string, string> | null;
    'nftables.conf': string;
    'lima-base.yaml': string;
    'chromium-flags.json': {
      executable: string;
      user: string;
      home: string;
      browserLang: string;
      acceptLanguage: string;
      args: string[];
    };
  };
  warnings: string[];
}

export function formatCliHelp(version = CLI_VERSION): string {
  return [
    `ClaudeDeck CLI v${version} — Anti-Detect Profile Fleet, Isolation & Dispatch Tool`,
    '',
    'Usage:',
    '  claudedeck <command> [options]',
    '',
    'Commands:',
    '  list [--json]                              List all profiles with proxy, exit IP, TZ, locale, account quota, and status',
    '  audit [--json]                             Run cross-profile collision & Hard Invariant audit (exit 1 on critical findings)',
    '  verify <profileIdOrName> [--endpoint <url>] [--json]',
    '                                             Verify live egress through the profile dedicated mixed port (fail-closed)',
    '  inspect <profileIdOrName> [--write-bundle] [--json]',
    '                                             Inspect isolation config (read-only by default; pass --write-bundle to write files)',
    '  dispatch [--strategy balanced|priority-order] [--json]',
    '                                             Run deterministic account eligibility & quota ranking',
    '  help                                       Show this help message',
    '  --version                                  Print CLI version',
    '',
    'Global Options:',
    '  --data-dir <path>                          Override ClaudeDeck data directory (default: $CLAUDEDECK_DATA_DIR or platform app data dir)',
    '  --json                                     Emit machine-readable JSON to stdout',
    '  -h, --help                                 Show help',
    '  -v, --version                              Show version',
    '',
    'Inspect Options:',
    '  --write-bundle                             Explicitly materialize bundle files to disk (requires valid proxy, matching country, and fresh <=30m geo verification)',
    '',
    'Verify Options:',
    '  --endpoint <url>                           Override GeoIP check endpoint URL',
    '  --proxy-host <host>                        Dedicated proxy listener host (default: 127.0.0.1)',
    '  --proxy-protocol <http|socks5>             Dedicated listener protocol (default: http)',
    '  --timeout-ms <ms>                          Egress probe timeout in milliseconds',
    '',
    'Dispatch Options:',
    '  --strategy <balanced|priority-order>       Ranking strategy (default: balanced)',
    '  --max-5h <percent>                         Max 5-hour quota threshold (default: 90)',
    '  --max-7d <percent>                         Max 7-day quota threshold (default: 95)',
    '  --allow-unverified-egress                  Allow profiles without verified exit IP/TZ (still enforces proxy binding, en_XX.UTF-8 locale, and valid TZ/country when present)',
    '',
    'Environment:',
    '  CLAUDEDECK_DATA_DIR                        Path containing state.json (overrides platform default)',
    '',
  ].join('\n');
}

function parseFiniteNumberFlag(flagName: string, raw: string, errors: string[]): number | undefined {
  const num = Number(raw);
  if (!Number.isFinite(num)) {
    errors.push(`Flag ${flagName} requires a valid number, got "${raw}".`);
    return undefined;
  }
  return num;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    command: '',
    positionals: [],
    json: false,
    allowUnverifiedEgress: false,
    writeBundle: false,
    help: false,
    version: false,
    errors: [],
  };

  let afterDoubleDash = false;

  const readFlagValue = (
    flagName: string,
    inlineValue: string | undefined,
    indexRef: { i: number },
  ): string | undefined => {
    if (inlineValue !== undefined) {
      if (inlineValue.trim() === '') {
        result.errors.push(`Flag ${flagName} requires a non-empty value.`);
        return undefined;
      }
      return inlineValue;
    }
    const next = argv[indexRef.i + 1];
    if (next === undefined || next.startsWith('-')) {
      result.errors.push(`Flag ${flagName} requires a value.`);
      return undefined;
    }
    indexRef.i += 1;
    return next;
  };

  const indexRef = { i: 0 };
  for (; indexRef.i < argv.length; indexRef.i += 1) {
    const token = argv[indexRef.i];
    if (token === undefined) continue;

    if (afterDoubleDash) {
      if (!result.command) {
        result.command = token;
      } else {
        result.positionals.push(token);
      }
      continue;
    }

    if (token === '--') {
      afterDoubleDash = true;
      continue;
    }

    if (!token.startsWith('-') || token === '-') {
      if (!result.command) {
        result.command = token.toLowerCase();
      } else {
        result.positionals.push(token);
      }
      continue;
    }

    const eqIdx = token.indexOf('=');
    const flag = eqIdx === -1 ? token : token.slice(0, eqIdx);
    const inlineValue = eqIdx === -1 ? undefined : token.slice(eqIdx + 1);

    switch (flag) {
      case '-h':
      case '--help':
        result.help = true;
        break;
      case '-v':
      case '-V':
      case '--version':
        result.version = true;
        break;
      case '--json':
        result.json = true;
        break;
      case '--allow-unverified-egress':
        result.allowUnverifiedEgress = true;
        break;
      case '--write-bundle':
        result.writeBundle = true;
        break;
      case '--data-dir': {
        const val = readFlagValue('--data-dir', inlineValue, indexRef);
        if (val !== undefined) result.dataDir = val;
        break;
      }
      case '--endpoint': {
        const val = readFlagValue('--endpoint', inlineValue, indexRef);
        if (val !== undefined) result.endpoint = val;
        break;
      }
      case '--proxy-host': {
        const val = readFlagValue('--proxy-host', inlineValue, indexRef);
        if (val !== undefined) result.proxyHost = val;
        break;
      }
      case '--proxy-protocol': {
        const val = readFlagValue('--proxy-protocol', inlineValue, indexRef);
        if (val !== undefined) {
          const lower = val.trim().toLowerCase();
          if (lower === 'http' || lower === 'socks5') {
            result.proxyProtocol = lower;
          } else {
            result.errors.push(
              `Flag --proxy-protocol must be "http" or "socks5", got "${val}".`,
            );
          }
        }
        break;
      }
      case '--strategy': {
        const val = readFlagValue('--strategy', inlineValue, indexRef);
        if (val !== undefined) {
          const parsedStrategy = AccountDispatchStrategySchema.safeParse(val.trim());
          if (parsedStrategy.success) {
            result.strategy = parsedStrategy.data;
          } else {
            result.errors.push(
              `Flag --strategy must be "balanced" or "priority-order", got "${val}".`,
            );
          }
        }
        break;
      }
      case '--timeout-ms': {
        const val = readFlagValue('--timeout-ms', inlineValue, indexRef);
        if (val !== undefined) {
          const num = parseFiniteNumberFlag('--timeout-ms', val, result.errors);
          if (num !== undefined) {
            if (num <= 0) {
              result.errors.push('--timeout-ms must be greater than 0.');
            } else {
              result.timeoutMs = Math.round(num);
            }
          }
        }
        break;
      }
      case '--max-5h': {
        const val = readFlagValue('--max-5h', inlineValue, indexRef);
        if (val !== undefined) {
          const num = parseFiniteNumberFlag('--max-5h', val, result.errors);
          if (num !== undefined) {
            if (num < 1 || num > 100) {
              result.errors.push('--max-5h must be between 1 and 100.');
            } else {
              result.maxFiveHourPercent = num;
            }
          }
        }
        break;
      }
      case '--max-7d': {
        const val = readFlagValue('--max-7d', inlineValue, indexRef);
        if (val !== undefined) {
          const num = parseFiniteNumberFlag('--max-7d', val, result.errors);
          if (num !== undefined) {
            if (num < 1 || num > 100) {
              result.errors.push('--max-7d must be between 1 and 100.');
            } else {
              result.maxSevenDayPercent = num;
            }
          }
        }
        break;
      }
      default:
        result.errors.push(`Unknown flag "${flag}".`);
        break;
    }
  }

  return result;
}

// ---------------------------------------------------------------------------
// Fleet Anti-Correlation & Hard Invariant Audit
// ---------------------------------------------------------------------------

interface CollisionOccurrence {
  profileId: string;
  profileName: string;
  fieldLabel: string;
}

function addOccurrence(
  index: Map<string, CollisionOccurrence[]>,
  rawKey: string,
  occurrence: CollisionOccurrence,
): void {
  const list = index.get(rawKey);
  if (list) {
    list.push(occurrence);
  } else {
    index.set(rawKey, [occurrence]);
  }
}

function collectCollisionFindings(params: {
  idPrefix: string;
  category: FleetAuditFinding['category'];
  label: string;
  remediation: string;
  occurrencesByKey: Map<string, CollisionOccurrence[]>;
  formatKey?: (key: string) => string;
}): FleetAuditFinding[] {
  const findings: FleetAuditFinding[] = [];
  let collisionCounter = 0;

  for (const [key, occurrences] of params.occurrencesByKey.entries()) {
    if (occurrences.length <= 1) continue;

    collisionCounter += 1;
    const uniqueProfileIds: string[] = [];
    for (const occ of occurrences) {
      if (!uniqueProfileIds.includes(occ.profileId)) {
        uniqueProfileIds.push(occ.profileId);
      }
    }

    const displayKey = params.formatKey ? params.formatKey(key) : key;
    const participants = occurrences
      .map((occ) => `${occ.profileName} (${occ.fieldLabel})`)
      .join(', ');

    findings.push({
      id: `${params.idPrefix}-${collisionCounter}`,
      severity: 'critical',
      category: params.category,
      profileIds: uniqueProfileIds,
      summary: `Duplicate ${params.label} "${displayKey}" detected across: ${participants}.`,
      remediation: params.remediation,
    });
  }

  return findings;
}

export function runFleetAudit(
  profiles: readonly Profile[],
  options: { homeDir?: string } = {},
): FleetAuditReport {
  const auditedAt = new Date().toISOString();
  const effectiveHomeDir = options.homeDir ?? os.homedir();

  if (profiles.length === 0) {
    return FleetAuditReportSchema.parse({
      auditedAt,
      totalProfiles: 0,
      passedChecks: 0,
      totalChecks: 0,
      scorePercent: 100,
      findings: [],
    });
  }

  const findings: FleetAuditFinding[] = [];
  let totalChecks = 0;
  let passedChecks = 0;

  const hostnameMap = new Map<string, CollisionOccurrence[]>();
  const macMap = new Map<string, CollisionOccurrence[]>();
  const machineIdMap = new Map<string, CollisionOccurrence[]>();
  const hardwareUuidMap = new Map<string, CollisionOccurrence[]>();
  const smbiosSerialMap = new Map<string, CollisionOccurrence[]>();
  const guestUserMap = new Map<string, CollisionOccurrence[]>();
  const audioSinkMap = new Map<string, CollisionOccurrence[]>();
  const extensionIdMap = new Map<string, CollisionOccurrence[]>();
  const mixedPortMap = new Map<string, CollisionOccurrence[]>();
  const dnsPortMap = new Map<string, CollisionOccurrence[]>();
  const subnetSlotMap = new Map<string, CollisionOccurrence[]>();

  for (const profile of profiles) {
    const fp = profile.fingerprint;

    addOccurrence(hostnameMap, fp.hostname.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'hostname',
    });

    addOccurrence(macMap, fp.macAddress.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'macAddress',
    });
    addOccurrence(macMap, fp.gatewayMacAddress.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'gatewayMacAddress',
    });

    addOccurrence(machineIdMap, fp.machineId.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'machineId',
    });

    addOccurrence(hardwareUuidMap, fp.hardwareUuid.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'hardwareUuid',
    });

    addOccurrence(smbiosSerialMap, fp.smbios.systemSerial.trim().toUpperCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'smbios.systemSerial',
    });
    addOccurrence(smbiosSerialMap, fp.smbios.boardSerial.trim().toUpperCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'smbios.boardSerial',
    });
    addOccurrence(smbiosSerialMap, fp.smbios.chassisSerial.trim().toUpperCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'smbios.chassisSerial',
    });

    addOccurrence(guestUserMap, fp.guestUsers.workspaceUser.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'guestUsers.workspaceUser',
    });
    addOccurrence(guestUserMap, fp.guestUsers.browserUser.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'guestUsers.browserUser',
    });

    addOccurrence(audioSinkMap, fp.audioDevice.sinkName.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'audioDevice.sinkName',
    });

    addOccurrence(extensionIdMap, fp.browserPolicy.extensionId.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'browserPolicy.extensionId',
    });

    addOccurrence(mixedPortMap, String(profile.proxy.dedicatedMixedPort), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'proxy.dedicatedMixedPort',
    });

    addOccurrence(dnsPortMap, String(profile.proxy.dedicatedDnsPort), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'proxy.dedicatedDnsPort',
    });

    const subnetSlot = computeProfileSubnetSlot(profile.proxy.dedicatedMixedPort);
    addOccurrence(subnetSlotMap, String(subnetSlot), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: `subnet slot /30 (mixed port ${profile.proxy.dedicatedMixedPort})`,
    });
  }

  const collisionSpecs: Array<{
    idPrefix: string;
    category: FleetAuditFinding['category'];
    label: string;
    remediation: string;
    occurrencesByKey: Map<string, CollisionOccurrence[]>;
    formatKey?: (key: string) => string;
  }> = [
    {
      idPrefix: 'collision-hostname',
      category: 'fingerprint-collision',
      label: 'hostname',
      remediation: 'Run identity reset on affected profiles to assign unique RFC-1123 hostnames.',
      occurrencesByKey: hostnameMap,
    },
    {
      idPrefix: 'collision-mac',
      category: 'fingerprint-collision',
      label: 'MAC address',
      remediation:
        'Rotate fingerprint identity so every profile uses unique locally-administered guest and gateway MAC addresses.',
      occurrencesByKey: macMap,
    },
    {
      idPrefix: 'collision-machine-id',
      category: 'fingerprint-collision',
      label: 'machineId',
      remediation: 'Rotate fingerprint identity to regenerate unique /etc/machine-id values.',
      occurrencesByKey: machineIdMap,
    },
    {
      idPrefix: 'collision-hardware-uuid',
      category: 'fingerprint-collision',
      label: 'hardwareUuid',
      remediation: 'Rotate fingerprint identity to regenerate unique DMI hardware UUIDs.',
      occurrencesByKey: hardwareUuidMap,
    },
    {
      idPrefix: 'collision-smbios-serial',
      category: 'fingerprint-collision',
      label: 'SMBIOS serial',
      remediation:
        'Rotate fingerprint identity so systemSerial, boardSerial, and chassisSerial are unique across the fleet.',
      occurrencesByKey: smbiosSerialMap,
    },
    {
      idPrefix: 'collision-guest-user',
      category: 'fingerprint-collision',
      label: 'guest username',
      remediation:
        'Run Full Identity Reset on affected profiles to assign non-overlapping workspaceUser and browserUser names.',
      occurrencesByKey: guestUserMap,
    },
    {
      idPrefix: 'collision-audio-sink',
      category: 'fingerprint-collision',
      label: 'audio device sinkName',
      remediation: 'Rotate fingerprint identity so each profile exposes a distinct audio sinkName.',
      occurrencesByKey: audioSinkMap,
    },
    {
      idPrefix: 'collision-extension-id',
      category: 'fingerprint-collision',
      label: 'browser policy extensionId',
      remediation: 'Rotate fingerprint identity so each profile uses a unique browser extensionId.',
      occurrencesByKey: extensionIdMap,
    },
    {
      idPrefix: 'collision-mixed-port',
      category: 'network-collision',
      label: 'dedicated mixed proxy port',
      remediation:
        'Re-allocate dedicated mixed proxy ports so no two profiles share the same 127.0.0.1 listener port.',
      occurrencesByKey: mixedPortMap,
    },
    {
      idPrefix: 'collision-dns-port',
      category: 'network-collision',
      label: 'dedicated DNS port',
      remediation: 'Re-allocate dedicated DNS ports so each profile isolates its DNS listener.',
      occurrencesByKey: dnsPortMap,
    },
    {
      idPrefix: 'collision-subnet-slot',
      category: 'network-collision',
      label: '/30 virtual subnet slot',
      remediation:
        'Re-assign dedicatedMixedPort values so computeProfileSubnetSlot(dedicatedMixedPort) is unique per profile.',
      occurrencesByKey: subnetSlotMap,
      formatKey: (slot) => `10.200.${slot}.0/30 (slot ${slot})`,
    },
  ];

  for (const spec of collisionSpecs) {
    totalChecks += 1;
    const specFindings = collectCollisionFindings(spec);
    if (specFindings.length === 0) {
      passedChecks += 1;
    } else {
      findings.push(...specFindings);
    }
  }

  for (const profile of profiles) {
    // 1. Proxy binding check
    totalChecks += 1;
    if (!profile.proxy.targetId) {
      findings.push({
        id: `proxy-unbound-${profile.id}`,
        severity: 'warning',
        category: 'proxy-binding',
        profileIds: [profile.id],
        summary: `Profile "${profile.name}" has no bound proxy node or proxy chain.`,
        remediation:
          'Bind a dedicated proxy node or multi-hop chain before launching this profile.',
      });
    } else {
      passedChecks += 1;
    }

    // 2. Verified IANA timezone + en_XX.UTF-8 locale alignment check
    totalChecks += 1;
    const hasValidTz =
      typeof profile.geo.resolvedTimezone === 'string' &&
      isValidIanaTimezone(profile.geo.resolvedTimezone);
    const hasValidEnLocale = EN_UTF8_LOCALE_REGEX.test(profile.geo.resolvedLocale);

    if (!hasValidTz || !hasValidEnLocale) {
      const reasons: string[] = [];
      if (!hasValidTz) {
        reasons.push(
          profile.geo.resolvedTimezone
            ? `invalid IANA timezone "${profile.geo.resolvedTimezone}"`
            : 'missing verified IANA timezone',
        );
      }
      if (!hasValidEnLocale) {
        reasons.push(`non-English/non-UTF-8 locale "${profile.geo.resolvedLocale}"`);
      }

      findings.push({
        id: `geo-alignment-${profile.id}`,
        severity: profile.status === 'running' ? 'critical' : 'warning',
        category: 'geo-alignment',
        profileIds: [profile.id],
        summary: `Profile "${profile.name}" failed geo/locale alignment: ${reasons.join('; ')}.`,
        remediation:
          'Verify profile egress through its bound proxy to align IANA timezone and en_XX.UTF-8 locale.',
      });
    } else {
      passedChecks += 1;
    }

    // 3. Expected country guard check
    if (profile.proxy.expectedCountryCode) {
      totalChecks += 1;
      if (profile.geo.resolvedCountryCode !== profile.proxy.expectedCountryCode) {
        const observedCountry = profile.geo.resolvedCountryCode ?? 'unverified';
        findings.push({
          id: `geo-country-mismatch-${profile.id}`,
          severity: profile.status === 'running' ? 'critical' : 'warning',
          category: 'geo-alignment',
          profileIds: [profile.id],
          summary: `Profile "${profile.name}" expected country "${profile.proxy.expectedCountryCode}" does not match resolved exit country "${observedCountry}".`,
          remediation:
            'Bind a proxy exiting in the expected country or update expectedCountryCode, then re-verify egress.',
        });
      } else {
        passedChecks += 1;
      }
    }

    // 4. Authorized project mounts check
    if (profile.authorizedMounts.length === 0) {
      totalChecks += 1;
      passedChecks += 1;
    } else {
      const validatedMounts: AuthorizedMount[] = [];
      for (const mount of profile.authorizedMounts) {
        totalChecks += 1;
        try {
          const checked = validateAuthorizedMount(
            {
              hostPath: mount.hostPath,
              guestAlias: mount.guestAlias,
              readOnly: mount.readOnly,
            },
            validatedMounts,
            {
              homeDir: options.homeDir,
              id: mount.id,
            },
          );
          validatedMounts.push(checked);
          passedChecks += 1;
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          const guestPath = safeGuestMountDisplayPath(mount.guestAlias);
          findings.push({
            id: `mount-invalid-${profile.id}-${mount.id}`,
            severity: 'critical',
            category: 'mount-isolation',
            profileIds: [profile.id],
            summary: redactHostPaths(
              `Profile "${profile.name}" mount "${mount.guestAlias}" (${guestPath}) failed isolation guard: ${detail}`,
              effectiveHomeDir,
              [mount],
            ),
            remediation:
              'Remove this authorized mount and replace it with an explicit non-sensitive project directory.',
          });
        }
      }
    }
  }

  const scorePercent = totalChecks === 0 ? 100 : Math.round((passedChecks / totalChecks) * 100);

  return FleetAuditReportSchema.parse({
    auditedAt,
    totalProfiles: profiles.length,
    passedChecks,
    totalChecks,
    scorePercent,
    findings,
  });
}

// ---------------------------------------------------------------------------
// Formatting Helpers
// ---------------------------------------------------------------------------

function formatAsciiTable(headers: readonly string[], rows: readonly (readonly string[])[]): string {
  const widths = headers.map((header, colIdx) => {
    let maxLen = header.length;
    for (const row of rows) {
      const cell = row[colIdx] ?? '';
      if (cell.length > maxLen) maxLen = cell.length;
    }
    return maxLen;
  });

  const formatRow = (cells: readonly string[]): string =>
    cells
      .map((cell, idx) => cell.padEnd(widths[idx] ?? cell.length))
      .join('  ')
      .trimEnd();

  const separator = widths.map((w) => '-'.repeat(w)).join('  ');

  return [formatRow(headers), separator, ...rows.map(formatRow)].join('\n');
}

function renderLimaPreviewYaml(params: {
  proxyGatewayIp: string;
  mounts: readonly InspectedMountEntry[];
  platform: NodeJS.Platform;
  arch: string;
}): string {
  const useVz = params.platform === 'darwin' && params.arch === 'arm64';
  const validMounts = params.mounts.filter((m) => m.valid);
  const lines: string[] = [
    `vmType: ${useVz ? 'vz' : 'qemu'}`,
    'os: Linux',
    `arch: ${params.arch === 'arm64' ? 'aarch64' : 'x86_64'}`,
    'cpus: 4',
    'memory: 6GiB',
    'disk: 32GiB',
    `mountType: ${useVz ? 'virtiofs' : '9p'}`,
  ];

  if (validMounts.length === 0) {
    lines.push('mounts: []');
  } else {
    lines.push('mounts:');
    for (const m of validMounts) {
      lines.push(`  - location: ${JSON.stringify(m.hostPath)}`);
      lines.push(`    mountPoint: ${JSON.stringify(m.guestPath)}`);
      lines.push(`    writable: ${m.readOnly ? 'false' : 'true'}`);
    }
  }

  lines.push(
    'ssh:',
    '  loadDotSSHPubKeys: false',
    '  forwardAgent: false',
    'containerd:',
    '  system: false',
    '  user: false',
    'hostResolver:',
    '  enabled: false',
    'dns:',
    `  - ${params.proxyGatewayIp}`,
    'env: {}',
    '',
  );

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Command Implementations
// ---------------------------------------------------------------------------

function handleListCommand(
  state: CliDeckState,
  json: boolean,
  hostHomeDir: string,
): CliCommandResult {
  const items: ProfileListItem[] = state.profiles.map((profile) => {
    const proxySummary = describeBoundProxy(profile, state);
    return {
      id: profile.id,
      idPrefix: profile.id.slice(0, 8),
      name: profile.name,
      group: profile.group,
      runtimeMode: profile.runtimeMode,
      hostname: profile.fingerprint.hostname,
      boundProxy: proxySummary.label,
      dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
      dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
      exitIp: profile.geo.resolvedExitIp,
      countryCode: profile.geo.resolvedCountryCode,
      timezone: profile.geo.resolvedTimezone,
      locale: profile.geo.resolvedLocale,
      accountEmail: profile.claudeAccount.email,
      fiveHourUsagePercent: profile.claudeAccount.fiveHourUsagePercent,
      sevenDayUsagePercent: profile.claudeAccount.sevenDayUsagePercent,
      autoDispatch: profile.claudeAccount.autoDispatch,
      priority: profile.claudeAccount.priority,
      status: profile.status,
    };
  });

  if (json) {
    return {
      exitCode: 0,
      stdout: `${JSON.stringify(
        {
          dataDir: redactHostHome(state.dataDir, hostHomeDir),
          stateExists: state.exists,
          count: items.length,
          profiles: items,
        },
        null,
        2,
      )}\n`,
      stderr: '',
    };
  }

  if (items.length === 0) {
    const suffix = state.exists ? '' : ' (state.json not found)';
    return {
      exitCode: 0,
      stdout: `No profiles found in ${redactHostHome(state.stateFilePath, hostHomeDir)}${suffix}.\n`,
      stderr: '',
    };
  }

  const headers = [
    'ID',
    'NAME',
    'GROUP',
    'MODE',
    'HOSTNAME',
    'PROXY',
    'EXIT IP',
    'TZ',
    'LOCALE',
    'ACCOUNT (5h%)',
    'STATUS',
  ];

  const rows = items.map((item) => {
    const exitIpDisplay = item.exitIp
      ? item.countryCode
        ? `${item.exitIp} (${item.countryCode})`
        : item.exitIp
      : '-';
    const accountDisplay = `${item.accountEmail ?? '-'} (${item.fiveHourUsagePercent}%)`;
    return [
      item.idPrefix,
      item.name,
      item.group,
      item.runtimeMode,
      item.hostname,
      item.boundProxy,
      exitIpDisplay,
      item.timezone ?? 'UNVERIFIED',
      item.locale,
      accountDisplay,
      item.status,
    ];
  });

  return {
    exitCode: 0,
    stdout: `${formatAsciiTable(headers, rows)}\n`,
    stderr: '',
  };
}

function handleAuditCommand(
  state: CliDeckState,
  json: boolean,
  homeDir?: string,
): CliCommandResult {
  const report = runFleetAudit(state.profiles, { homeDir });
  const criticalCount = report.findings.filter((f) => f.severity === 'critical').length;
  const warningCount = report.findings.filter((f) => f.severity === 'warning').length;
  const infoCount = report.findings.filter((f) => f.severity === 'info').length;
  const exitCode = criticalCount > 0 ? 1 : 0;

  if (json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(report, null, 2)}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Fleet Isolation Audit: ${report.scorePercent}% (${report.passedChecks}/${report.totalChecks} checks passed across ${report.totalProfiles} profiles)`,
    `Findings: ${criticalCount} critical, ${warningCount} warning, ${infoCount} info`,
  ];

  if (report.findings.length === 0) {
    lines.push('All anti-correlation and Hard Invariant checks passed.');
  } else {
    lines.push('');
    for (const finding of report.findings) {
      lines.push(`[${finding.severity.toUpperCase()}] (${finding.category}) ${finding.summary}`);
      lines.push(`  Remediation: ${finding.remediation}`);
    }
  }

  return {
    exitCode,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

async function handleVerifyCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const selector = args.positionals[0];
  if (!selector) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: 'Usage: claudedeck verify <profileIdOrName> [--endpoint <url>] [--json]\n',
    };
  }

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${err instanceof Error ? err.message : String(err)}\n`,
    };
  }

  const boundProxy = describeBoundProxy(profile, state);
  const proxyHost = args.proxyHost ?? '127.0.0.1';

  if (!boundProxy.bound || boundProxy.missingTarget) {
    const errorMsg = !boundProxy.bound
      ? `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) has no bound proxy node or chain. Bind a proxy before verifying egress.`
      : `Fail-closed: Profile "${profile.name}" (${profile.id.slice(0, 8)}) references missing proxy ${boundProxy.mode} "${boundProxy.targetId ?? ''}". Re-bind a valid proxy before verifying egress.`;
    if (args.json) {
      return {
        exitCode: 1,
        stdout: `${JSON.stringify(
          {
            ok: false,
            profileId: profile.id,
            profileName: profile.name,
            boundProxy: boundProxy.label,
            dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
            egress: null,
            error: errorMsg,
          },
          null,
          2,
        )}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${errorMsg}\n`,
    };
  }

  const verifyFn = options.verifyExitFn ?? verifyExitThroughProxy;
  const egress: EgressCheckResult = await verifyFn({
    proxyHost,
    mixedPort: profile.proxy.dedicatedMixedPort,
    proxyProtocol: args.proxyProtocol ?? 'http',
    expectedCountryCode: profile.proxy.expectedCountryCode,
    localeMode: profile.geo.localeMode,
    timeoutMs: args.timeoutMs,
    endpointUrls: args.endpoint ? [args.endpoint] : undefined,
  });

  const exitCode = egress.ok ? 0 : 1;

  if (args.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(
        {
          ok: egress.ok,
          profileId: profile.id,
          profileName: profile.name,
          boundProxy: boundProxy.label,
          dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
          egress,
        },
        null,
        2,
      )}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Profile:        ${profile.name} (${profile.id.slice(0, 8)})`,
    `Bound Proxy:    ${boundProxy.label}`,
    `Listener:       ${proxyHost}:${profile.proxy.dedicatedMixedPort}`,
    `Status:         ${egress.ok ? 'VERIFIED' : 'FAILED (fail-closed)'}`,
  ];

  if (egress.ok) {
    const countryLabel = egress.countryCode
      ? egress.countryName
        ? `${egress.countryCode} (${egress.countryName})`
        : egress.countryCode
      : 'unknown';
    lines.push(
      `Exit IP:        ${egress.exitIp ?? '-'}`,
      `Country:        ${countryLabel}`,
      `City / ASN:     ${egress.city ?? '-'} / ${egress.asn ?? '-'}`,
      `IANA TZ:        ${egress.timezone ?? '-'}`,
      `Aligned Locale: ${egress.alignedLocale ?? '-'} (Browser: ${egress.alignedBrowserLang ?? '-'})`,
      `Latency:        ${egress.latencyMs !== null ? `${egress.latencyMs}ms` : '-'}`,
    );
  } else {
    lines.push(`Error:          ${egress.error ?? 'Unknown egress verification failure.'}`);
  }

  return {
    exitCode,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

async function handleInspectCommand(
  state: CliDeckState,
  args: ParsedCliArgs,
  options: CliRunOptions,
): Promise<CliCommandResult> {
  const selector = args.positionals[0];
  if (!selector) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: 'Usage: claudedeck inspect <profileIdOrName> [--write-bundle] [--json]\n',
    };
  }

  let profile: Profile;
  try {
    profile = resolveProfileByIdOrName(state.profiles, selector);
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${err instanceof Error ? err.message : String(err)}\n`,
    };
  }

  const hostHomeDir = options.homeDir ?? os.homedir();
  const hostUsername = getSafeHostUsername();
  const platform = options.platform ?? process.platform;
  const boundProxy = describeBoundProxy(profile, state);
  const netAlloc = deriveProfileNetworkAllocation(profile.proxy.dedicatedMixedPort);
  const bundleDir = path.join(state.dataDir, 'runtimes', profile.id);
  const displayBundleDir = redactHostHome(bundleDir, hostHomeDir);
  const warnings: string[] = [];

  // Validate authorized mounts and map every alias strictly to /workspace/projects/<alias>
  const inspectedMounts: InspectedMountEntry[] = [];
  const validatedMounts: AuthorizedMount[] = [];
  const allMountsForRedaction: Array<Pick<AuthorizedMount, 'hostPath' | 'guestAlias'>> = [];
  let allMountsValid = true;

  for (const mount of profile.authorizedMounts) {
    const guestPath = safeGuestMountDisplayPath(mount.guestAlias);
    allMountsForRedaction.push({ hostPath: mount.hostPath, guestAlias: mount.guestAlias });

    try {
      const checked = validateAuthorizedMount(
        {
          hostPath: mount.hostPath,
          guestAlias: mount.guestAlias,
          readOnly: mount.readOnly,
        },
        validatedMounts,
        {
          id: mount.id,
          homeDir: hostHomeDir,
        },
      );
      validatedMounts.push(checked);
      allMountsForRedaction.push({ hostPath: checked.hostPath, guestAlias: checked.guestAlias });
      inspectedMounts.push({
        id: checked.id,
        guestAlias: checked.guestAlias,
        guestPath,
        // Redact raw host path to guest mount path across all CLI outputs
        hostPath: guestPath,
        readOnly: checked.readOnly,
        valid: true,
        validationError: null,
      });
    } catch (err) {
      allMountsValid = false;
      const detail = redactHostPaths(
        err instanceof Error ? err.message : String(err),
        hostHomeDir,
        [mount],
      );
      warnings.push(`Mount "${mount.guestAlias}" failed validation: ${detail}`);
      inspectedMounts.push({
        id: mount.id,
        guestAlias: mount.guestAlias,
        guestPath,
        // Redact raw host path to guest mount path across all CLI outputs
        hostPath: guestPath,
        readOnly: mount.readOnly,
        valid: false,
        validationError: detail,
      });
    }
  }

  // Resolve aligned geo locale if profile has verified IANA timezone
  let alignedGeo: AlignedGeoLocale | null = null;
  if (profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone)) {
    try {
      alignedGeo = resolveAlignedGeoLocale(
        {
          timezone: profile.geo.resolvedTimezone,
          countryCode: profile.geo.resolvedCountryCode,
        },
        profile.geo.localeMode,
      );
    } catch (err) {
      warnings.push(
        redactHostPaths(
          `Geo alignment failed: ${err instanceof Error ? err.message : String(err)}`,
          hostHomeDir,
          allMountsForRedaction,
        ),
      );
    }
  } else {
    warnings.push(
      'Profile timezone is not yet verified from proxy exit node; guest-env.json requires verified IANA TZ before launch.',
    );
  }

  let guestEnv: Record<string, string> | null = null;
  if (alignedGeo) {
    try {
      const candidateEnv = buildIsolatedGuestEnv({
        tz: alignedGeo.tz,
        posixLocale: alignedGeo.posixLocale,
        workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
        workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
        proxyHost: netAlloc.proxyGatewayIp,
        proxyPort: profile.proxy.dedicatedMixedPort,
        proxyScheme: 'socks5h',
      });
      assertZeroHostEnvLeak(candidateEnv, { hostHomeDir, hostUsername });
      guestEnv = candidateEnv;
    } catch (err) {
      warnings.push(
        redactHostPaths(
          `Guest env isolation check failed: ${err instanceof Error ? err.message : String(err)}`,
          hostHomeDir,
          allMountsForRedaction,
        ),
      );
    }
  }

  const expectedCountry = profile.proxy.expectedCountryCode?.trim().toUpperCase() || null;
  const observedCountry = profile.geo.resolvedCountryCode?.trim().toUpperCase() || null;
  const countryMatches = !expectedCountry || observedCountry === expectedCountry;

  const lastVerifiedMs = profile.geo.lastVerifiedAt
    ? Date.parse(profile.geo.lastVerifiedAt)
    : Number.NaN;
  const nowMs = Date.now();
  const geoVerificationFresh =
    Number.isFinite(lastVerifiedMs) &&
    lastVerifiedMs <= nowMs + 60_000 &&
    nowMs - lastVerifiedMs <= MAX_GEO_VERIFICATION_AGE_MS;

  if (profile.proxy.targetId === null) {
    warnings.push(
      'Profile has no bound proxy (fail-closed); skipping bundle file materialization and showing preview.',
    );
  } else if (boundProxy.missingTarget) {
    warnings.push(
      `Profile references missing proxy ${boundProxy.mode} "${boundProxy.targetId ?? ''}" (fail-closed); skipping bundle file materialization.`,
    );
  }
  if (!countryMatches) {
    warnings.push(
      `Profile resolved country "${observedCountry ?? 'unverified'}" does not match expectedCountryCode "${expectedCountry ?? ''}"; skipping bundle file materialization.`,
    );
  }
  if (args.writeBundle && !geoVerificationFresh) {
    warnings.push(
      'Profile geo.lastVerifiedAt is missing or stale (> 30 minutes old); re-verify proxy egress before materializing bundle files with --write-bundle.',
    );
  }
  if (profile.status === 'running') {
    warnings.push(
      'Profile runtime is currently running; skipping bundle file write to avoid mutating live runtime artifacts.',
    );
  }

  let bundleMaterialized = false;
  let nftablesConf: string | null = null;
  let limaBaseYaml: string | null = null;
  let chromiumFlagsObj: ProfileInspectionReport['artifacts']['chromium-flags.json'] | null = null;
  let diskGuestEnv: Record<string, string> | null = guestEnv;

  // Strictly read-only by default: write bundle files to disk ONLY when --write-bundle is explicitly passed
  // AND every fail-closed preflight invariant holds (bound non-missing proxy, country match, fresh <=30m geo, valid mounts, stopped profile).
  if (
    args.writeBundle &&
    alignedGeo &&
    guestEnv &&
    allMountsValid &&
    profile.proxy.targetId !== null &&
    !boundProxy.missingTarget &&
    countryMatches &&
    geoVerificationFresh &&
    profile.status !== 'running'
  ) {
    try {
      const materialized = await materializeProfileBundle(
        state.dataDir,
        profile,
        alignedGeo,
        guestEnv,
        {
          hostHomeDir,
          buildChromiumArgs: buildChromiumFingerprintArgs,
        },
      );
      bundleMaterialized = true;
      nftablesConf = fs.readFileSync(materialized.nftablesPath, 'utf8');
      limaBaseYaml = fs.readFileSync(materialized.limaYamlPath, 'utf8');
      const rawMaterializedEnv: unknown = JSON.parse(
        fs.readFileSync(materialized.guestEnvPath, 'utf8'),
      );
      const parsedMaterializedEnv = parseStringRecordEnv(rawMaterializedEnv);
      assertZeroHostEnvLeak(parsedMaterializedEnv, { hostHomeDir, hostUsername });
      diskGuestEnv = parsedMaterializedEnv;
      chromiumFlagsObj = JSON.parse(
        fs.readFileSync(materialized.chromiumFlagsPath, 'utf8'),
      ) as ProfileInspectionReport['artifacts']['chromium-flags.json'];
    } catch (err) {
      warnings.push(
        redactHostPaths(
          `Could not write or verify materialized bundle on disk (${err instanceof Error ? err.message : String(err)}); showing computed isolation preview.`,
          hostHomeDir,
          allMountsForRedaction,
        ),
      );
    }
  }

  // Inspect existing on-disk bundle (safely wrapped in try/catch) or compute deterministic preview
  if (!bundleMaterialized) {
    const existingNftPath = path.join(bundleDir, 'nftables.conf');
    const existingLimaPath = path.join(bundleDir, 'lima-base.yaml');
    const existingGuestEnvPath = path.join(bundleDir, 'guest-env.json');
    const existingChromiumPath = path.join(bundleDir, 'chromium-flags.json');

    if (fs.existsSync(existingNftPath)) {
      try {
        nftablesConf = fs.readFileSync(existingNftPath, 'utf8');
      } catch (err) {
        warnings.push(
          redactHostPaths(
            `Could not read on-disk nftables.conf: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
    if (fs.existsSync(existingLimaPath)) {
      try {
        limaBaseYaml = fs.readFileSync(existingLimaPath, 'utf8');
      } catch (err) {
        warnings.push(
          redactHostPaths(
            `Could not read on-disk lima-base.yaml: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
    if (fs.existsSync(existingGuestEnvPath)) {
      try {
        const rawDiskEnv: unknown = JSON.parse(fs.readFileSync(existingGuestEnvPath, 'utf8'));
        const parsedDiskEnv = parseStringRecordEnv(rawDiskEnv);
        assertZeroHostEnvLeak(parsedDiskEnv, { hostHomeDir, hostUsername });
        diskGuestEnv = parsedDiskEnv;
      } catch (err) {
        diskGuestEnv = null;
        warnings.push(
          redactHostPaths(
            `On-disk guest-env.json failed isolation check: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
    if (fs.existsSync(existingChromiumPath)) {
      try {
        chromiumFlagsObj = JSON.parse(
          fs.readFileSync(existingChromiumPath, 'utf8'),
        ) as ProfileInspectionReport['artifacts']['chromium-flags.json'];
      } catch (err) {
        warnings.push(
          redactHostPaths(
            `Could not read on-disk chromium-flags.json: ${err instanceof Error ? err.message : String(err)}`,
            hostHomeDir,
            allMountsForRedaction,
          ),
        );
      }
    }
  }

  if (nftablesConf === null) {
    nftablesConf = renderFailClosedNftables({
      proxyGatewayIp: netAlloc.proxyGatewayIp,
      proxyPort: profile.proxy.dedicatedMixedPort,
      dnsPort: profile.proxy.dedicatedDnsPort,
    });
  }

  if (limaBaseYaml === null) {
    limaBaseYaml = renderLimaPreviewYaml({
      proxyGatewayIp: netAlloc.proxyGatewayIp,
      mounts: inspectedMounts,
      platform,
      arch: process.arch,
    });
  }

  const redactedLimaBaseYaml = redactHostPaths(
    limaBaseYaml,
    hostHomeDir,
    allMountsForRedaction,
  );

  if (chromiumFlagsObj === null) {
    const previewBrowserLang = alignedGeo?.browserLang ?? profile.geo.resolvedBrowserLang;
    const previewAcceptLanguage =
      alignedGeo?.acceptLanguage ??
      (previewBrowserLang === 'en-US'
        ? 'en-US,en;q=0.9'
        : `${previewBrowserLang},en-US;q=0.9,en;q=0.8`);
    const previewTz = alignedGeo?.tz ?? 'UTC';
    const baseArgs = buildChromiumFingerprintArgs(profile.fingerprint, {
      tz: previewTz,
      browserLang: previewBrowserLang,
    });
    const proxyFlag = `--proxy-server=socks5://${netAlloc.proxyGatewayIp}:${profile.proxy.dedicatedMixedPort}`;
    const resolverFlag = '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1';
    chromiumFlagsObj = {
      executable: '/usr/bin/chromium',
      user: profile.fingerprint.guestUsers.browserUser,
      home: profile.fingerprint.guestUsers.browserHome,
      browserLang: previewBrowserLang,
      acceptLanguage: previewAcceptLanguage,
      args: Array.from(new Set([proxyFlag, resolverFlag, ...baseArgs])),
    };
  }

  const report: ProfileInspectionReport = {
    profile: {
      id: profile.id,
      idPrefix: profile.id.slice(0, 8),
      name: profile.name,
      group: profile.group,
      runtimeMode: profile.runtimeMode,
      status: profile.status,
      hostname: profile.fingerprint.hostname,
      macAddress: profile.fingerprint.macAddress,
      gatewayMacAddress: profile.fingerprint.gatewayMacAddress,
      machineId: profile.fingerprint.machineId,
      hardwareUuid: profile.fingerprint.hardwareUuid,
      workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
      workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
      browserUser: profile.fingerprint.guestUsers.browserUser,
      browserHome: profile.fingerprint.guestUsers.browserHome,
      display: profile.fingerprint.display,
      geo: profile.geo,
      proxy: {
        summary: boundProxy,
        dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
        dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
        expectedCountryCode: profile.proxy.expectedCountryCode,
      },
      // Sanitized: NEVER expose credentialSecretId
      remoteVps: {
        configured: profile.remoteVps !== null,
        endpointUrl: profile.remoteVps?.endpointUrl ?? null,
        pinnedCertSha256: profile.remoteVps?.pinnedCertSha256 ?? null,
      },
      claudeAccount: profile.claudeAccount,
    },
    network: {
      slot: netAlloc.slot,
      proxyGatewayIp: netAlloc.proxyGatewayIp,
      guestIp: netAlloc.guestIp,
      gatewayCidr: netAlloc.gatewayCidr,
      guestCidr: netAlloc.guestCidr,
      workspaceVncPort: netAlloc.workspaceVncPort,
      browserVncPort: netAlloc.browserVncPort,
    },
    authorizedMounts: inspectedMounts,
    bundleDir: displayBundleDir,
    bundleMaterialized,
    artifacts: {
      'guest-env.json': diskGuestEnv,
      'nftables.conf': nftablesConf,
      'lima-base.yaml': redactedLimaBaseYaml,
      'chromium-flags.json': chromiumFlagsObj,
    },
    warnings,
  };

  if (args.json) {
    return {
      exitCode: 0,
      stdout: `${JSON.stringify(report, null, 2)}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Profile Inspection: ${profile.name} (${profile.id})`,
    `Mode:         ${profile.runtimeMode} | Status: ${profile.status} | Group: ${profile.group}`,
    `Identity:     hostname=${profile.fingerprint.hostname} mac=${profile.fingerprint.macAddress} user=${profile.fingerprint.guestUsers.workspaceUser}`,
    `Proxy:        ${boundProxy.label} (mixed=127.0.0.1:${profile.proxy.dedicatedMixedPort}, dns=127.0.0.1:${profile.proxy.dedicatedDnsPort})`,
    `Subnet /30:   slot=${netAlloc.slot} gateway=${netAlloc.gatewayCidr} guest=${netAlloc.guestCidr}`,
    `Geo / Locale: ip=${profile.geo.resolvedExitIp ?? 'unverified'} tz=${profile.geo.resolvedTimezone ?? 'UNVERIFIED'} locale=${profile.geo.resolvedLocale}`,
    `Bundle Dir:   ${displayBundleDir} (${bundleMaterialized ? 'materialized' : 'preview'})`,
    '',
    'Authorized Project Mounts:',
  ];

  if (inspectedMounts.length === 0) {
    lines.push('  (none — strict zero-host-mount isolation)');
  } else {
    for (const m of inspectedMounts) {
      const modeLabel = m.readOnly ? 'ro' : 'rw';
      const statusLabel = m.valid ? 'OK' : `INVALID: ${m.validationError}`;
      lines.push(`  - ${m.guestPath} <- ${m.hostPath} [${modeLabel}] (${statusLabel})`);
    }
  }

  if (warnings.length > 0) {
    lines.push('', 'Warnings:');
    for (const w of warnings) {
      lines.push(`  ! ${w}`);
    }
  }

  lines.push(
    '',
    '--- guest-env.json ---',
    diskGuestEnv ? JSON.stringify(diskGuestEnv, null, 2) : '(unavailable until proxy IANA TZ is verified)',
    '',
    '--- nftables.conf ---',
    nftablesConf.trimEnd(),
    '',
    '--- lima-base.yaml ---',
    redactedLimaBaseYaml.trimEnd(),
    '',
    '--- chromium-flags.json ---',
    JSON.stringify(chromiumFlagsObj, null, 2),
  );

  return {
    exitCode: 0,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

function handleDispatchCommand(state: CliDeckState, args: ParsedCliArgs): CliCommandResult {
  const decision = selectNextClaudeAccount(state.profiles, {
    strategy: args.strategy ?? 'balanced',
    requireVerifiedEgress: !args.allowUnverifiedEgress,
    ...(args.maxFiveHourPercent !== undefined
      ? { maxFiveHourPercent: args.maxFiveHourPercent }
      : {}),
    ...(args.maxSevenDayPercent !== undefined
      ? { maxSevenDayPercent: args.maxSevenDayPercent }
      : {}),
  });

  const exitCode = decision.selectedProfileId !== null ? 0 : 1;

  if (args.json) {
    return {
      exitCode,
      stdout: `${JSON.stringify(decision, null, 2)}\n`,
      stderr: '',
    };
  }

  const lines: string[] = [
    `Dispatch Strategy: ${decision.strategy}`,
    `Selected Profile:  ${decision.selectedProfileName ? `${decision.selectedProfileName} (${decision.selectedProfileId?.slice(0, 8)})` : 'NONE'}`,
    `Reason:            ${decision.reason}`,
  ];

  if (decision.rankedCandidates.length > 0) {
    lines.push('', 'Ranked Eligible Candidates:');
    const headers = ['RANK', 'ID', 'NAME', 'SCORE', 'PRIORITY', '5h%', '7d%', 'EXIT IP', 'TZ'];
    const rows = decision.rankedCandidates.map((c, idx) => [
      String(idx + 1),
      c.profileId.slice(0, 8),
      c.profileName,
      String(c.score),
      String(c.priority),
      `${c.fiveHourUsagePercent}%`,
      `${c.sevenDayUsagePercent}%`,
      c.exitIp ?? '-',
      c.timezone ?? '-',
    ]);
    lines.push(formatAsciiTable(headers, rows));
  }

  if (decision.skippedProfiles.length > 0) {
    lines.push('', 'Skipped Profiles:');
    for (const s of decision.skippedProfiles) {
      lines.push(`  - ${s.profileName} (${s.profileId.slice(0, 8)}): ${s.reason}`);
    }
  }

  return {
    exitCode,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

/**
 * Pure, testable CLI command runner that parses arguments, reads state.json without
 * exposing secrets, executes the requested subcommand, and returns `{ exitCode, stdout, stderr }`.
 */
export async function runCliCommand(
  argv: readonly string[],
  options: CliRunOptions = {},
): Promise<CliCommandResult> {
  const version = options.version ?? CLI_VERSION;
  const parsed = parseCliArgs(argv);

  if (parsed.errors.length > 0) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `${parsed.errors.join('\n')}\nRun "claudedeck --help" for usage.\n`,
    };
  }

  if (parsed.version || parsed.command === 'version') {
    if (parsed.json) {
      return {
        exitCode: 0,
        stdout: `${JSON.stringify({ name: 'claudedeck', version })}\n`,
        stderr: '',
      };
    }
    return {
      exitCode: 0,
      stdout: `claudedeck v${version}\n`,
      stderr: '',
    };
  }

  if (parsed.help || !parsed.command || parsed.command === 'help') {
    return {
      exitCode: 0,
      stdout: formatCliHelp(version),
      stderr: '',
    };
  }

  const supportedCommands = new Set(['list', 'audit', 'verify', 'inspect', 'dispatch']);
  if (!supportedCommands.has(parsed.command)) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Unknown command "${parsed.command}". Run "claudedeck --help" for available commands.\n`,
    };
  }

  const effectiveHomeDir = options.homeDir ?? os.homedir();
  let state: CliDeckState;
  try {
    state = readDeckState({
      dataDir: parsed.dataDir ?? options.dataDir,
      env: options.env,
      platform: options.platform,
      homeDir: options.homeDir,
    });
  } catch (err) {
    const errMsg = redactHostHome(
      err instanceof Error ? err.message : String(err),
      effectiveHomeDir,
    );
    return {
      exitCode: 1,
      stdout: '',
      stderr: `${errMsg}\n`,
    };
  }

  switch (parsed.command) {
    case 'list':
      return handleListCommand(state, parsed.json, effectiveHomeDir);
    case 'audit':
      return handleAuditCommand(state, parsed.json, options.homeDir);
    case 'verify':
      return handleVerifyCommand(state, parsed, options);
    case 'inspect':
      return handleInspectCommand(state, parsed, options);
    case 'dispatch':
      return handleDispatchCommand(state, parsed);
    default:
      return {
        exitCode: 2,
        stdout: '',
        stderr: `Unknown command "${parsed.command}".\n`,
      };
  }
}
