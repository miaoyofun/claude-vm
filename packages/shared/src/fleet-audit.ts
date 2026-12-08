import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isAllowedPosixLocaleForMode, isValidIanaTimezone } from './geo-locale.js';
import {
  FleetAuditReportSchema,
  type FleetAuditFinding,
  type FleetAuditReport,
} from './ipc.js';
import { toGuestMountPath, validateAuthorizedMount } from './mount-guard.js';
import {
  canonicalizeEndpointHost,
  computeProfileSubnetSlot,
  normalizeHostnameForGuard,
} from './network-guard.js';
import type {
  AuthorizedMount,
  DomainExitOverride,
  Profile,
  ProxyChain,
  ProxyNode,
} from './schemas.js';

export interface FleetAuditOptions {
  homeDir?: string;
  platform?: NodeJS.Platform;
  proxyNodes?: readonly ProxyNode[];
  proxyChains?: readonly ProxyChain[];
}

interface CollisionOccurrence {
  profileId: string;
  profileName: string;
  fieldLabel: string;
}

export { computeProfileSubnetSlot };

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
  requireDistinctProfiles?: boolean;
  severity?:
    | FleetAuditFinding['severity']
    | ((
        occurrences: readonly CollisionOccurrence[],
        uniqueProfileIds: readonly string[],
      ) => FleetAuditFinding['severity']);
}): FleetAuditFinding[] {
  const findings: FleetAuditFinding[] = [];
  let collisionCounter = 0;

  for (const [key, occurrences] of params.occurrencesByKey.entries()) {
    if (occurrences.length <= 1) {
      continue;
    }

    const uniqueProfileIds: string[] = [];
    for (const occ of occurrences) {
      if (!uniqueProfileIds.includes(occ.profileId)) {
        uniqueProfileIds.push(occ.profileId);
      }
    }

    if (params.requireDistinctProfiles && uniqueProfileIds.length < 2) {
      continue;
    }

    collisionCounter += 1;
    const displayKey = params.formatKey ? params.formatKey(key) : key;
    const participants = occurrences
      .map((occ) => `${occ.profileName} (${occ.fieldLabel})`)
      .join(', ');
    const resolvedSeverity =
      typeof params.severity === 'function'
        ? params.severity(occurrences, uniqueProfileIds)
        : (params.severity ?? 'critical');

    findings.push({
      id: `${params.idPrefix}-${collisionCounter}`,
      severity: resolvedSeverity,
      category: params.category,
      profileIds: uniqueProfileIds,
      summary: `Duplicate ${params.label} "${displayKey}" detected across: ${participants}.`,
      remediation: params.remediation,
    });
  }

  return findings;
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function escapeSegmentForPathRegex(segment: string): string {
  return escapeRegExp(segment).replace(/ /g, '(?: |%20)');
}

function stripWindowsDevicePrefix(rawPath: string): string {
  return rawPath.replace(/^[\\/]{2}[?.][\\/]+/, '');
}

const PATH_SEGMENT_BOUNDARY_LOOKAHEAD = '(?![A-Za-z0-9_-]|\\.[A-Za-z0-9_-])';

function buildHostPathRedactionRegex(needle: string): RegExp | null {
  const withoutDevicePrefix = stripWindowsDevicePrefix(needle.trim());
  const trimmed = withoutDevicePrefix.replace(/[\\/]+$/, '');
  if (!trimmed || trimmed.length <= 1 || /^[A-Za-z]:$/.test(trimmed)) {
    return null;
  }

  // Windows UNC path: \\server\share\... or //server/share/...
  if (/^[\\/]{2}[^\\/?.]/.test(needle.trim())) {
    const segments = trimmed.split(/[\\/]+/).filter(Boolean);
    if (segments.length < 2) {
      return null;
    }
    const pattern = `[\\\\/]{2,}${segments.map(escapeSegmentForPathRegex).join('[\\\\/]+')}${PATH_SEGMENT_BOUNDARY_LOOKAHEAD}`;
    return new RegExp(pattern, 'gi');
  }

  // Windows drive path: C:\Users\... or C:/Users/... (with optional \\?\ or file:/// prefix in haystack)
  if (/^[A-Za-z]:(?:[\\/]|$)/.test(withoutDevicePrefix)) {
    const segments = trimmed.split(/[\\/]+/).filter(Boolean);
    if (segments.length < 2) {
      return null;
    }
    const pattern = `(?:(?:[\\\\/]{2}[?.][\\\\/]+)|(?<=file:\\/\\/)\\/)?${segments.map(escapeSegmentForPathRegex).join('[\\\\/]+')}${PATH_SEGMENT_BOUNDARY_LOOKAHEAD}`;
    return new RegExp(pattern, 'gi');
  }

  // POSIX / root-anchored path (/home/user/... or \home\user\...) matched across mixed slashes
  if (/^[\\/]/.test(trimmed)) {
    const segments = trimmed.split(/[\\/]+/).filter(Boolean);
    if (segments.length === 0) {
      return null;
    }
    const pattern = `[\\\\/]${segments.map(escapeSegmentForPathRegex).join('[\\\\/]+')}${PATH_SEGMENT_BOUNDARY_LOOKAHEAD}`;
    return new RegExp(pattern, 'gi');
  }

  // Relative multi-segment path containing slashes/backslashes
  if (/[\\/]/.test(trimmed)) {
    const segments = trimmed.split(/[\\/]+/).filter(Boolean);
    if (segments.length < 2) {
      return null;
    }
    const pattern = `${segments.map(escapeSegmentForPathRegex).join('[\\\\/]+')}${PATH_SEGMENT_BOUNDARY_LOOKAHEAD}`;
    return new RegExp(pattern, 'gi');
  }

  return new RegExp(escapeRegExp(trimmed), 'gi');
}

export function replaceLiteralAll(haystack: string, needle: string, replacement: string): string {
  if (!haystack || !needle) {
    return haystack;
  }
  const rx = buildHostPathRedactionRegex(needle);
  if (!rx) {
    return haystack;
  }
  return haystack.replace(rx, () => replacement);
}

function resolveDeepestExistingPosixRealpath(resolvedPosix: string): string | null {
  const trailingSegments: string[] = [];
  let cursor = resolvedPosix;
  while (cursor && cursor !== '/') {
    try {
      const realAncestor = fs.realpathSync(cursor);
      return trailingSegments.length > 0
        ? path.posix.join(realAncestor, ...trailingSegments)
        : realAncestor;
    } catch {
      const base = path.posix.basename(cursor);
      const parent = path.posix.dirname(cursor);
      if (!base || parent === cursor) {
        break;
      }
      trailingSegments.unshift(base);
      cursor = parent;
    }
  }
  return null;
}

function collectPathVariants(rawPath: string, homeVariants?: readonly string[]): string[] {
  const variants = new Set<string>();
  const addVariant = (candidate: string): void => {
    const stripped = stripWindowsDevicePrefix(candidate.trim()).replace(/[\\/]+$/, '');
    if (stripped.length <= 1 || /^[A-Za-z]:$/.test(stripped)) {
      return;
    }
    variants.add(stripped);
  };

  const rawTrimmed = rawPath.trim();
  if (!rawTrimmed) {
    return [];
  }

  // Expand ~/ or ~\ against known home variants when present
  if (/^~(?:[\\/]|$)/.test(rawTrimmed) && homeVariants && homeVariants.length > 0) {
    const relAfterTilde = rawTrimmed.slice(1).replace(/^[\\/]+/, '');
    for (const hv of homeVariants) {
      const sep = hv.includes('\\') ? '\\' : '/';
      const joined = relAfterTilde ? `${hv}${sep}${relAfterTilde}` : hv;
      for (const expanded of collectPathVariants(joined)) {
        variants.add(expanded);
      }
    }
    return Array.from(variants);
  }

  addVariant(rawTrimmed);
  const cleaned = stripWindowsDevicePrefix(rawTrimmed);
  addVariant(cleaned);

  const isWinDriveAbs = /^[A-Za-z]:[\\/]/.test(cleaned);
  const isWinUnc = /^[\\/]{2}[^\\/?.]/.test(rawTrimmed);
  if (isWinDriveAbs || isWinUnc) {
    const resolvedWin = path.win32.resolve(isWinUnc ? rawTrimmed : cleaned);
    addVariant(resolvedWin);
    addVariant(resolvedWin.replace(/\\/g, '/'));
    if (process.platform === 'win32') {
      try {
        const realWin = fs.realpathSync(resolvedWin);
        addVariant(realWin);
        addVariant(realWin.replace(/\\/g, '/'));
      } catch {
        // Path may be virtual or non-existent during audit / unit tests
      }
    }
  } else if (/^[A-Za-z]:/.test(cleaned)) {
    const normWin = path.win32.normalize(cleaned);
    addVariant(normWin);
    addVariant(normWin.replace(/\\/g, '/'));
  } else if (cleaned.startsWith('/') || path.isAbsolute(cleaned)) {
    const posixInput = cleaned.replace(/\\/g, '/');
    const resolvedPosix = path.posix.resolve(posixInput);
    addVariant(resolvedPosix);
    const deepestReal = resolveDeepestExistingPosixRealpath(resolvedPosix);
    if (deepestReal) {
      addVariant(deepestReal);
    }
  }
  return Array.from(variants);
}

function safeGuestMountPath(guestAlias: string): string {
  try {
    return toGuestMountPath(guestAlias);
  } catch {
    return `/workspace/projects/${guestAlias}`;
  }
}

function domainSuffixCoversHost(rawSuffix: string, rawHost: string): boolean {
  const suffix = rawSuffix.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  const host = rawHost.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!suffix || !host || !suffix.includes('.')) {
    return false;
  }
  return host === suffix || host.endsWith(`.${suffix}`);
}

function hasEnabledDomainExitOverrideCovering(
  overrides: readonly DomainExitOverride[] | undefined,
  targetHost: string,
): boolean {
  if (!overrides || overrides.length === 0) {
    return false;
  }
  return overrides.some(
    (override) =>
      override.enabled &&
      override.targetId.trim().length > 0 &&
      override.domainSuffixes.some((suffix) => domainSuffixCoversHost(suffix, targetHost)),
  );
}

export function redactMountErrorDetail(
  rawDetail: string,
  mountHostPath: string,
  guestPath: string,
  homeDir?: string,
): string {
  const needles = new Set<string>();
  const homeVariants = new Set<string>();

  const homeCandidates = [homeDir, os.homedir()].filter(
    (dir): dir is string => typeof dir === 'string' && dir.trim().length > 0,
  );
  for (const home of homeCandidates) {
    for (const variant of collectPathVariants(home)) {
      homeVariants.add(variant);
      needles.add(variant);
    }
  }

  const homeVariantList = Array.from(homeVariants);
  const mountVariants = collectPathVariants(mountHostPath, homeVariantList);
  for (const variant of mountVariants) {
    needles.add(variant);
  }

  // Cross-pollinate relative mount subpaths across all case/slash/realpath homeDir variants
  for (const mv of mountVariants) {
    const mvSlashLower = mv.replace(/[\\/]+/g, '/').toLowerCase();
    for (const hv of homeVariantList) {
      const hvSlash = hv.replace(/[\\/]+/g, '/');
      const hvPrefixLower = `${hvSlash.toLowerCase()}/`;
      if (mvSlashLower.startsWith(hvPrefixLower)) {
        const relSuffix = mv.replace(/[\\/]+/g, '/').slice(hvPrefixLower.length);
        if (relSuffix) {
          for (const altHome of homeVariantList) {
            const sep = altHome.includes('\\') ? '\\' : '/';
            needles.add(`${altHome}${sep}${relSuffix.replace(/\//g, sep)}`);
          }
        }
      }
    }
  }

  const normalizedNeedleLength = (s: string): number => s.replace(/[\\/]+/g, '/').length;
  const sortedNeedles = Array.from(needles).sort(
    (a, b) => normalizedNeedleLength(b) - normalizedNeedleLength(a) || b.length - a.length,
  );

  let sentinel = '\u0000__CD_REDACTED__\u0000';
  while (rawDetail.includes(sentinel)) {
    sentinel = `_${sentinel}_`;
  }

  let detail = rawDetail;
  for (const needle of sortedNeedles) {
    detail = replaceLiteralAll(detail, needle, sentinel);
  }
  return detail.split(sentinel).join(guestPath);
}

export function runFleetIsolationAudit(
  profiles: readonly Profile[],
  options: FleetAuditOptions = {},
): FleetAuditReport {
  const auditedAt = new Date().toISOString();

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

  // 1. Pairwise / fleet-wide anti-correlation collision maps
  const hostnameMap = new Map<string, CollisionOccurrence[]>();
  const macMap = new Map<string, CollisionOccurrence[]>();
  const machineIdMap = new Map<string, CollisionOccurrence[]>();
  const hardwareUuidMap = new Map<string, CollisionOccurrence[]>();
  const smbiosSerialMap = new Map<string, CollisionOccurrence[]>();
  const guestUserMap = new Map<string, CollisionOccurrence[]>();
  const audioSinkMap = new Map<string, CollisionOccurrence[]>();
  const audioSerialMap = new Map<string, CollisionOccurrence[]>();
  const extensionIdMap = new Map<string, CollisionOccurrence[]>();
  const mixedPortMap = new Map<string, CollisionOccurrence[]>();
  const dnsPortMap = new Map<string, CollisionOccurrence[]>();
  const listenerPortMap = new Map<string, CollisionOccurrence[]>();
  const subnetSlotMap = new Map<string, CollisionOccurrence[]>();
  const exitIpMap = new Map<string, CollisionOccurrence[]>();
  const proxyTargetMap = new Map<string, CollisionOccurrence[]>();
  const accountEmailMap = new Map<string, CollisionOccurrence[]>();
  const profileById = new Map<string, Profile>();

  const hasProxyNodesCatalog = options.proxyNodes !== undefined;
  const hasProxyChainsCatalog = options.proxyChains !== undefined;
  const proxyNodeById = new Map<string, ProxyNode>();
  if (options.proxyNodes) {
    for (const node of options.proxyNodes) {
      proxyNodeById.set(node.id.trim(), node);
    }
  }
  const proxyChainById = new Map<string, ProxyChain>();
  if (options.proxyChains) {
    for (const chain of options.proxyChains) {
      proxyChainById.set(chain.id.trim(), chain);
    }
  }

  interface UpstreamEndpointOccurrence {
    profileId: string;
    profileName: string;
    bindingKey: string;
    fieldLabel: string;
    displayEndpoint: string;
  }
  const upstreamEndpointMap = new Map<string, UpstreamEndpointOccurrence[]>();

  const recordUpstreamExitNode = (
    profile: Profile,
    bindingKey: string,
    fieldLabel: string,
    exitNode: ProxyNode,
  ): void => {
    const canonicalHost = canonicalizeEndpointHost(exitNode.server);
    if (!canonicalHost) return;
    const normDisplayHost = normalizeHostnameForGuard(exitNode.server);
    const displayHost = normDisplayHost.includes(':') ? `[${normDisplayHost}]` : normDisplayHost;
    const endpointKey = `${canonicalHost}:${exitNode.port}`;
    const displayEndpoint = `${displayHost}:${exitNode.port}`;
    const entry: UpstreamEndpointOccurrence = {
      profileId: profile.id,
      profileName: profile.name,
      bindingKey,
      fieldLabel,
      displayEndpoint,
    };
    const existing = upstreamEndpointMap.get(endpointKey);
    if (existing) {
      existing.push(entry);
    } else {
      upstreamEndpointMap.set(endpointKey, [entry]);
    }
  };

  for (const profile of profiles) {
    profileById.set(profile.id, profile);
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

    const audioSerialMatch = /_([a-z0-9]{4})$/i.exec(fp.audioDevice.sinkName.trim());
    if (audioSerialMatch?.[1]) {
      addOccurrence(audioSerialMap, audioSerialMatch[1].toLowerCase(), {
        profileId: profile.id,
        profileName: profile.name,
        fieldLabel: 'audioDevice.sinkName',
      });
    }

    addOccurrence(extensionIdMap, fp.browserPolicy.extensionId.trim().toLowerCase(), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'browserPolicy.extensionId',
    });

    const mixedOccurrence: CollisionOccurrence = {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'proxy.dedicatedMixedPort',
    };
    addOccurrence(mixedPortMap, String(profile.proxy.dedicatedMixedPort), mixedOccurrence);
    addOccurrence(listenerPortMap, String(profile.proxy.dedicatedMixedPort), mixedOccurrence);

    const dnsOccurrence: CollisionOccurrence = {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: 'proxy.dedicatedDnsPort',
    };
    addOccurrence(dnsPortMap, String(profile.proxy.dedicatedDnsPort), dnsOccurrence);
    addOccurrence(listenerPortMap, String(profile.proxy.dedicatedDnsPort), dnsOccurrence);

    const subnetSlot = computeProfileSubnetSlot(profile.proxy.dedicatedMixedPort);
    addOccurrence(subnetSlotMap, String(subnetSlot), {
      profileId: profile.id,
      profileName: profile.name,
      fieldLabel: `subnet slot /30 (mixed port ${profile.proxy.dedicatedMixedPort})`,
    });

    const resolvedExitIp =
      typeof profile.geo.resolvedExitIp === 'string' ? profile.geo.resolvedExitIp.trim() : '';
    if (resolvedExitIp.length > 0) {
      addOccurrence(exitIpMap, resolvedExitIp.toLowerCase(), {
        profileId: profile.id,
        profileName: profile.name,
        fieldLabel: 'geo.resolvedExitIp',
      });
    }

    const proxyMode = String(profile.proxy.mode ?? '').trim();
    const proxyTargetId =
      typeof profile.proxy.targetId === 'string' ? profile.proxy.targetId.trim() : '';
    if (proxyMode.length > 0 && proxyMode !== 'none' && proxyTargetId.length > 0) {
      const bindingKey = `${proxyMode}:${proxyTargetId}`;
      addOccurrence(proxyTargetMap, bindingKey, {
        profileId: profile.id,
        profileName: profile.name,
        fieldLabel: `proxy.${proxyMode}`,
      });

      if (hasProxyNodesCatalog) {
        if (proxyMode === 'node') {
          const matchedNode = proxyNodeById.get(proxyTargetId);
          if (matchedNode) {
            recordUpstreamExitNode(
              profile,
              bindingKey,
              `proxy.node:${proxyTargetId}`,
              matchedNode,
            );
          }
        } else if (proxyMode === 'chain' && hasProxyChainsCatalog) {
          const matchedChain = proxyChainById.get(proxyTargetId);
          if (matchedChain && matchedChain.hopNodeIds.length > 0) {
            const exitHopId = matchedChain.hopNodeIds[matchedChain.hopNodeIds.length - 1]!.trim();
            const exitNode = proxyNodeById.get(exitHopId);
            if (exitNode) {
              recordUpstreamExitNode(
                profile,
                bindingKey,
                `proxy.chain:${proxyTargetId}`,
                exitNode,
              );
            }
          }
        }
      }
    }

    const accountEmail =
      typeof profile.claudeAccount?.email === 'string'
        ? profile.claudeAccount.email.trim().toLowerCase()
        : '';
    if (accountEmail.length > 0) {
      addOccurrence(accountEmailMap, accountEmail, {
        profileId: profile.id,
        profileName: profile.name,
        fieldLabel: 'claudeAccount.email',
      });
    }
  }

  const crossListenerPortMap = new Map<string, CollisionOccurrence[]>();
  for (const [portKey, occurrences] of listenerPortMap.entries()) {
    const hasMixed = occurrences.some((occ) => occ.fieldLabel === 'proxy.dedicatedMixedPort');
    const hasDns = occurrences.some((occ) => occ.fieldLabel === 'proxy.dedicatedDnsPort');
    if (hasMixed && hasDns) {
      crossListenerPortMap.set(portKey, occurrences);
    }
  }

  const collisionSpecs: Array<{
    idPrefix: string;
    category: FleetAuditFinding['category'];
    label: string;
    remediation: string;
    occurrencesByKey: Map<string, CollisionOccurrence[]>;
    formatKey?: (key: string) => string;
    requireDistinctProfiles?: boolean;
    severity?:
      | FleetAuditFinding['severity']
      | ((
          occurrences: readonly CollisionOccurrence[],
          uniqueProfileIds: readonly string[],
        ) => FleetAuditFinding['severity']);
  }> = [
    {
      idPrefix: 'collision-hostname',
      category: 'fingerprint-collision',
      label: 'hostname',
      remediation: 'Run Quick or Full Identity Reset on affected profiles to assign unique hostnames.',
      occurrencesByKey: hostnameMap,
    },
    {
      idPrefix: 'collision-mac',
      category: 'fingerprint-collision',
      label: 'MAC address',
      remediation:
        'Run Quick or Full Identity Reset so every profile has distinct guest and gateway locally-administered MAC addresses.',
      occurrencesByKey: macMap,
    },
    {
      idPrefix: 'collision-machine-id',
      category: 'fingerprint-collision',
      label: 'machineId',
      remediation: 'Rotate fingerprint identity on affected profiles to regenerate unique /etc/machine-id values.',
      occurrencesByKey: machineIdMap,
    },
    {
      idPrefix: 'collision-hardware-uuid',
      category: 'fingerprint-collision',
      label: 'hardwareUuid',
      remediation: 'Rotate fingerprint identity on affected profiles to regenerate unique DMI hardware UUIDs.',
      occurrencesByKey: hardwareUuidMap,
    },
    {
      idPrefix: 'collision-smbios-serial',
      category: 'fingerprint-collision',
      label: 'SMBIOS serial',
      remediation:
        'Rotate fingerprint identity so systemSerial, boardSerial, and chassisSerial are unique across the entire fleet.',
      occurrencesByKey: smbiosSerialMap,
    },
    {
      idPrefix: 'collision-guest-user',
      category: 'fingerprint-collision',
      label: 'guest username',
      remediation:
        'Run Full Identity Reset on affected profiles to regenerate non-overlapping workspaceUser and browserUser accounts.',
      occurrencesByKey: guestUserMap,
    },
    {
      idPrefix: 'collision-audio-sink',
      category: 'fingerprint-collision',
      label: 'audio device sinkName',
      remediation:
        'Rotate fingerprint identity on affected profiles so each profile exposes a distinct virtual audio sinkName.',
      occurrencesByKey: audioSinkMap,
    },
    {
      idPrefix: 'collision-audio-serial',
      category: 'fingerprint-collision',
      label: 'USB audio serial suffix',
      remediation:
        'Rotate fingerprint identity on affected profiles so each virtual USB audio sink uses a unique 4-character serial suffix.',
      occurrencesByKey: audioSerialMap,
      requireDistinctProfiles: true,
      severity: 'critical',
      formatKey: (serial) => `_${serial}`,
    },
    {
      idPrefix: 'collision-extension-id',
      category: 'fingerprint-collision',
      label: 'browser policy extensionId',
      remediation:
        'Rotate fingerprint identity on affected profiles so each profile uses a unique browser policy extensionId.',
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
      remediation:
        'Re-allocate dedicated DNS ports so each profile isolates its DNS listener cleanly.',
      occurrencesByKey: dnsPortMap,
    },
    {
      idPrefix: 'collision-mixed-dns-port',
      category: 'network-collision',
      label: 'mixed/DNS listener port',
      remediation:
        'Re-allocate dedicatedMixedPort and dedicatedDnsPort so no profile mixed proxy port collides with its own or another profile DNS listener port.',
      occurrencesByKey: crossListenerPortMap,
    },
    {
      idPrefix: 'collision-subnet-slot',
      category: 'network-collision',
      label: '/30 virtual subnet slot',
      remediation:
        'Re-assign dedicatedMixedPort values so ((dedicatedMixedPort - 24100) % 250) + 1 is unique per profile.',
      occurrencesByKey: subnetSlotMap,
      formatKey: (slot) => `10.200.${slot}.0/30 (slot ${slot})`,
    },
    {
      idPrefix: 'collision-exit-ip',
      category: 'network-collision',
      label: 'resolved exit IP',
      remediation:
        'Assign distinct dedicated proxy exits so multiple profiles do not egress from the same public IP address.',
      occurrencesByKey: exitIpMap,
      requireDistinctProfiles: true,
      severity: (_occurrences, uniqueProfileIds) => {
        let activeOrAutoDispatchCount = 0;
        for (const id of uniqueProfileIds) {
          const matched = profileById.get(id);
          if (
            matched &&
            (matched.status === 'running' || matched.claudeAccount?.autoDispatch === true)
          ) {
            activeOrAutoDispatchCount += 1;
          }
        }
        return activeOrAutoDispatchCount >= 2 ? 'critical' : 'warning';
      },
    },
    {
      idPrefix: 'collision-proxy-target',
      category: 'proxy-binding',
      label: 'proxy target binding',
      remediation:
        'Bind each profile to its own dedicated proxy node or proxy chain to prevent shared exit correlation.',
      occurrencesByKey: proxyTargetMap,
      requireDistinctProfiles: true,
      severity: 'warning',
    },
    {
      idPrefix: 'collision-account-email',
      category: 'fingerprint-collision',
      label: 'Claude account email',
      remediation:
        'Ensure each isolated profile is associated with a distinct Claude account email address.',
      occurrencesByKey: accountEmailMap,
      requireDistinctProfiles: true,
      severity: 'critical',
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

  if (hasProxyNodesCatalog) {
    totalChecks += 1;
    let upstreamCollisionCounter = 0;
    for (const occurrences of upstreamEndpointMap.values()) {
      if (occurrences.length <= 1) {
        continue;
      }
      const uniqueProfileIds: string[] = [];
      const uniqueBindingKeys = new Set<string>();
      for (const occ of occurrences) {
        if (!uniqueProfileIds.includes(occ.profileId)) {
          uniqueProfileIds.push(occ.profileId);
        }
        uniqueBindingKeys.add(occ.bindingKey);
      }
      if (uniqueProfileIds.length < 2 || uniqueBindingKeys.size < 2) {
        continue;
      }
      upstreamCollisionCounter += 1;
      const displayEndpoint = occurrences[0]!.displayEndpoint;
      const participants = occurrences
        .map((occ) => `${occ.profileName} (${occ.fieldLabel})`)
        .join(', ');
      findings.push({
        id: `collision-proxy-upstream-${upstreamCollisionCounter}`,
        severity: 'warning',
        category: 'proxy-binding',
        profileIds: uniqueProfileIds,
        summary: `Shared upstream proxy endpoint "${displayEndpoint}" detected across distinct proxy bindings: ${participants}.`,
        remediation:
          'Bind each profile to a proxy node or chain backed by a distinct upstream server:port endpoint to prevent hidden exit IP correlation.',
      });
    }
    if (upstreamCollisionCounter === 0) {
      passedChecks += 1;
    }
  }

  // 2. Per-profile security posture checks
  for (const profile of profiles) {
    // 2a. Proxy binding check
    totalChecks += 1;
    if (!profile.proxy.targetId) {
      findings.push({
        id: `proxy-unbound-${profile.id}`,
        severity: 'warning',
        category: 'proxy-binding',
        profileIds: [profile.id],
        summary: `Profile "${profile.name}" has no bound proxy node or proxy chain.`,
        remediation: 'Bind a dedicated proxy node or multi-hop proxy chain before launching this profile.',
      });
    } else {
      passedChecks += 1;

      // 2a-ii. Verify bound proxyTargetId exists in provided proxyNodes / proxyChains catalog
      const boundTargetId = profile.proxy.targetId.trim();
      if (profile.proxy.mode === 'node' && hasProxyNodesCatalog) {
        totalChecks += 1;
        if (!proxyNodeById.has(boundTargetId)) {
          findings.push({
            id: `proxy-missing-target-${profile.id}`,
            severity: 'warning',
            category: 'proxy-binding',
            profileIds: [profile.id],
            summary: `Profile "${profile.name}" binds proxy node "${boundTargetId}", which is missing or has been deleted.`,
            remediation:
              'Bind an existing proxy node or re-import the missing proxy source before launching this profile.',
          });
        } else {
          passedChecks += 1;
        }
      } else if (profile.proxy.mode === 'chain' && hasProxyChainsCatalog) {
        totalChecks += 1;
        const matchedChain = proxyChainById.get(boundTargetId);
        if (!matchedChain) {
          findings.push({
            id: `proxy-missing-target-${profile.id}`,
            severity: 'warning',
            category: 'proxy-binding',
            profileIds: [profile.id],
            summary: `Profile "${profile.name}" binds proxy chain "${boundTargetId}", which is missing or has been deleted.`,
            remediation:
              'Bind an existing proxy chain or recreate the deleted chain before launching this profile.',
          });
        } else if (hasProxyNodesCatalog) {
          const missingHops = matchedChain.hopNodeIds
            .map((hopId) => hopId.trim())
            .filter((hopId) => !proxyNodeById.has(hopId));
          if (missingHops.length > 0) {
            findings.push({
              id: `proxy-missing-target-${profile.id}`,
              severity: 'warning',
              category: 'proxy-binding',
              profileIds: [profile.id],
              summary: `Profile "${profile.name}" binds proxy chain "${boundTargetId}" referencing missing or deleted hop node(s): ${missingHops.join(', ')}.`,
              remediation:
                'Update the proxy chain to reference existing proxy nodes or bind another proxy target.',
            });
          } else {
            passedChecks += 1;
          }
        } else {
          passedChecks += 1;
        }
      }
    }

    // 2b. Verified IANA timezone + en_XX.UTF-8 locale check
    totalChecks += 1;
    const hasValidTz =
      typeof profile.geo.resolvedTimezone === 'string' &&
      isValidIanaTimezone(profile.geo.resolvedTimezone);
    const hasValidLocale = isAllowedPosixLocaleForMode(
      profile.geo.resolvedLocale,
      profile.geo.localeMode,
    );

    if (!hasValidTz || !hasValidLocale) {
      const reasons: string[] = [];
      if (!hasValidTz) {
        reasons.push(
          profile.geo.resolvedTimezone
            ? `invalid IANA timezone "${profile.geo.resolvedTimezone}"`
            : 'missing verified IANA timezone',
        );
      }
      if (!hasValidLocale) {
        reasons.push(
          profile.geo.localeMode === 'zh_CN'
            ? `invalid zh_CN locale "${profile.geo.resolvedLocale}" (expected zh_CN.UTF-8)`
            : `non-English/non-UTF-8 locale "${profile.geo.resolvedLocale}"`,
        );
      }

      findings.push({
        id: `geo-alignment-${profile.id}`,
        severity: profile.status === 'running' ? 'critical' : 'warning',
        category: 'geo-alignment',
        profileIds: [profile.id],
        summary: `Profile "${profile.name}" failed geo/locale alignment: ${reasons.join('; ')}.`,
        remediation:
          profile.geo.localeMode === 'zh_CN'
            ? 'Verify profile egress through its bound proxy to align IANA timezone and zh_CN.UTF-8 locale.'
            : 'Verify profile egress through its bound proxy to align IANA timezone and en_XX.UTF-8 locale.',
      });
    } else {
      passedChecks += 1;
    }

    // 2b-ii. Expected country guard vs resolved exit country check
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
            'Bind a proxy exiting in the expected country or update expectedCountryCode, then re-verify profile egress.',
        });
      } else {
        passedChecks += 1;
      }
    }

    // 2b-iii. Advisory egress IP reputation check (datacenter hosting ASN friction)
    if (profile.geo.ipClass !== undefined) {
      totalChecks += 1;
      if (profile.geo.ipClass === 'datacenter-hosting') {
        const asnDetails = [profile.geo.resolvedAsn, profile.geo.ispOrg]
          .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
          .join(' / ');
        findings.push({
          id: `datacenter-egress-risk-${profile.id}`,
          severity: 'warning',
          category: 'proxy-binding',
          profileIds: [profile.id],
          summary: `Profile "${profile.name}" egress IP${asnDetails ? ` (${asnDetails})` : ''} is classified as datacenter-hosting; datacenter ASNs face stricter Cloudflare, Stripe, and Anthropic friction.`,
          remediation:
            'Bind a residential ISP, mobile, or clean business proxy exit (or configure domain-scoped secondary exits) to reduce anti-abuse friction.',
        });
      } else {
        passedChecks += 1;
      }
    }

    // 2b-iv. Advisory Stripe checkout TLS-block + domain-scoped secondary exit coverage check
    if (profile.geo.serviceMatrix) {
      totalChecks += 1;
      const stripeBlocked = profile.geo.serviceMatrix.stripeCheckout.status === 'tls-blocked';
      const coveredByDomainExit = hasEnabledDomainExitOverrideCovering(
        profile.proxy.domainExitOverrides,
        'stripe.com',
      );
      if (stripeBlocked && !coveredByDomainExit) {
        findings.push({
          id: `stripe-egress-blocked-${profile.id}`,
          severity: 'warning',
          category: 'proxy-binding',
          profileIds: [profile.id],
          summary: `Profile "${profile.name}" Stripe checkout egress probe reported tls-blocked with no enabled domain exit override covering "stripe.com".`,
          remediation:
            'Add an enabled domainExitOverrides rule covering "stripe.com" (and optionally "js.stripe.com" / "stripe.network") routed via a clean secondary proxy node or chain.',
        });
      } else {
        passedChecks += 1;
      }
    }

    // 2c. Re-validate every authorized mount via validateAuthorizedMount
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
              platform: options.platform,
            },
          );
          validatedMounts.push(checked);
          passedChecks += 1;
        } catch (err) {
          const guestPath = safeGuestMountPath(mount.guestAlias);
          const rawDetail = err instanceof Error ? err.message : String(err);
          const detail = redactMountErrorDetail(
            rawDetail,
            mount.hostPath,
            guestPath,
            options.homeDir,
          );
          findings.push({
            id: `mount-invalid-${profile.id}-${mount.id}`,
            severity: 'critical',
            category: 'mount-isolation',
            profileIds: [profile.id],
            summary: `Profile "${profile.name}" mount "${mount.guestAlias}" (${guestPath}) failed isolation guard: ${detail}`,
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
