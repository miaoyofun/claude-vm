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
import { computeProfileSubnetSlot } from './network-guard.js';
import type { AuthorizedMount, Profile } from './schemas.js';

export interface FleetAuditOptions {
  homeDir?: string;
  platform?: NodeJS.Platform;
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

function buildHostPathRedactionRegex(needle: string): RegExp | null {
  const trimmed = needle.trim().replace(/[\\/]+$/, '');
  if (!trimmed || trimmed.length <= 1 || /^[A-Za-z]:$/.test(trimmed)) {
    return null;
  }

  const isWindowsPath = /^[A-Za-z]:(?:[\\/]|$)/.test(needle.trim()) || trimmed.includes('\\');
  if (isWindowsPath) {
    const segments = trimmed.split(/[\\/]+/).filter(Boolean);
    if (segments.length < 2) {
      return null;
    }
    const pattern = segments.map((seg) => escapeRegExp(seg)).join('[\\\\/]+');
    return new RegExp(pattern, 'gi');
  }

  if (trimmed.startsWith('/')) {
    const segments = trimmed.split(/\/+/).filter(Boolean);
    if (segments.length === 0) {
      return null;
    }
    const pattern = `/${segments.map((seg) => escapeRegExp(seg)).join('/+')}`;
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

function collectPathVariants(rawPath: string): string[] {
  const variants = new Set<string>();
  const addVariant = (candidate: string): void => {
    const trimmed = candidate.trim().replace(/[\\/]+$/, '');
    if (trimmed.length <= 1 || /^[A-Za-z]:$/.test(trimmed)) {
      return;
    }
    variants.add(trimmed);
  };

  addVariant(rawPath);
  const trimmedRaw = rawPath.trim();
  const isWinAbs = /^[A-Za-z]:[\\/]/.test(trimmedRaw);
  if (isWinAbs) {
    const resolvedWin = path.win32.resolve(trimmedRaw);
    addVariant(resolvedWin);
    if (process.platform === 'win32') {
      try {
        addVariant(fs.realpathSync(resolvedWin));
      } catch {
        // Path may be virtual or non-existent during audit / unit tests
      }
    }
  } else if (path.isAbsolute(trimmedRaw)) {
    const resolved = path.resolve(trimmedRaw);
    addVariant(resolved);
    try {
      addVariant(fs.realpathSync(resolved));
    } catch {
      // Path may be virtual or non-existent during audit / unit tests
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

export function redactMountErrorDetail(
  rawDetail: string,
  mountHostPath: string,
  guestPath: string,
  homeDir?: string,
): string {
  const needles = new Set<string>();
  for (const variant of collectPathVariants(mountHostPath)) {
    needles.add(variant);
  }

  const homeCandidates = [homeDir, os.homedir()].filter(
    (dir): dir is string => typeof dir === 'string' && dir.trim().length > 0,
  );
  for (const home of homeCandidates) {
    for (const variant of collectPathVariants(home)) {
      needles.add(variant);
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
      addOccurrence(proxyTargetMap, `${proxyMode}:${proxyTargetId}`, {
        profileId: profile.id,
        profileName: profile.name,
        fieldLabel: `proxy.${proxyMode}`,
      });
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
