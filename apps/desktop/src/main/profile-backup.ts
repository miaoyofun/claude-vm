import crypto from 'node:crypto';
import { cloneFingerprintIdentity } from '@claudedeck/fingerprint';
import { allocateDedicatedPorts } from '@claudedeck/proxy-core';
import {
  ProfileSchema,
  buildAutoProxyDedupKey,
  clearStaleGeoVerification,
  computeProfileSubnetSlot,
  decryptProfileBackupEnvelope,
  decryptProfilesBackupAsync,
  encryptProfileBackupEnvelope,
  encryptProfilesBackupAsync,
  type FingerprintIdentity,
  type Profile,
  type ProxyBinding,
  type ProxyChain,
  type ProxyNode,
} from '@claudedeck/shared';

export type BackupProxyNodeDescriptor = Pick<
  ProxyNode,
  'id' | 'dedupKey' | 'protocol' | 'tls' | 'server' | 'port' | 'sni' | 'outboundConfig'
>;

export interface PrepareImportedProfilesParams {
  existingProfiles: readonly Profile[];
  regenerateFingerprints?: boolean;
  validNodeIds?: ReadonlySet<string>;
  validChainIds?: ReadonlySet<string>;
  proxyNodeIdMap?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  proxyChainIdMap?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  sourceProxyNodes?: readonly BackupProxyNodeDescriptor[];
  targetProxyNodes?: readonly BackupProxyNodeDescriptor[];
  sourceProxyChains?: readonly ProxyChain[];
  targetProxyChains?: readonly ProxyChain[];
}

export interface ImportEncryptedProfilesBackupParams extends PrepareImportedProfilesParams {
  payload: string;
  passphrase: string;
}

interface FingerprintCollisionIndex {
  hostnames: Set<string>;
  macs: Set<string>;
  machineIds: Set<string>;
  hardwareUuids: Set<string>;
  smbiosSerials: Set<string>;
  guestUsers: Set<string>;
  audioSinkNames: Set<string>;
  audioSerialSuffixes: Set<string>;
  extensionIds: Set<string>;
  fingerprints: FingerprintIdentity[];
}

function extractAudioSerialSuffix(sinkName: string): string {
  const idx = sinkName.lastIndexOf('_');
  return (idx >= 0 ? sinkName.slice(idx + 1) : sinkName).trim().toLowerCase();
}

function createFingerprintCollisionIndex(
  profiles: readonly Profile[],
): FingerprintCollisionIndex {
  const index: FingerprintCollisionIndex = {
    hostnames: new Set<string>(),
    macs: new Set<string>(),
    machineIds: new Set<string>(),
    hardwareUuids: new Set<string>(),
    smbiosSerials: new Set<string>(),
    guestUsers: new Set<string>(),
    audioSinkNames: new Set<string>(),
    audioSerialSuffixes: new Set<string>(),
    extensionIds: new Set<string>(),
    fingerprints: [],
  };

  for (const profile of profiles) {
    registerFingerprint(index, profile.fingerprint);
  }

  return index;
}

function hasFingerprintCollision(
  fp: FingerprintIdentity,
  index: FingerprintCollisionIndex,
): boolean {
  if (index.hostnames.has(fp.hostname.toLowerCase())) return true;
  if (index.macs.has(fp.macAddress.toLowerCase())) return true;
  if (index.macs.has(fp.gatewayMacAddress.toLowerCase())) return true;
  if (index.machineIds.has(fp.machineId.toLowerCase())) return true;
  if (index.hardwareUuids.has(fp.hardwareUuid.toLowerCase())) return true;
  if (index.smbiosSerials.has(fp.smbios.systemSerial.toUpperCase())) return true;
  if (index.smbiosSerials.has(fp.smbios.boardSerial.toUpperCase())) return true;
  if (index.smbiosSerials.has(fp.smbios.chassisSerial.toUpperCase())) return true;
  if (index.guestUsers.has(fp.guestUsers.workspaceUser.toLowerCase())) return true;
  if (index.guestUsers.has(fp.guestUsers.browserUser.toLowerCase())) return true;
  if (index.audioSinkNames.has(fp.audioDevice.sinkName.toLowerCase())) return true;
  const audioSuffix = extractAudioSerialSuffix(fp.audioDevice.sinkName);
  if (audioSuffix && index.audioSerialSuffixes.has(audioSuffix)) return true;
  if (index.extensionIds.has(fp.browserPolicy.extensionId.toLowerCase())) return true;
  return false;
}

function registerFingerprint(
  index: FingerprintCollisionIndex,
  fp: FingerprintIdentity,
): void {
  index.hostnames.add(fp.hostname.toLowerCase());
  index.macs.add(fp.macAddress.toLowerCase());
  index.macs.add(fp.gatewayMacAddress.toLowerCase());
  index.machineIds.add(fp.machineId.toLowerCase());
  index.hardwareUuids.add(fp.hardwareUuid.toLowerCase());
  index.smbiosSerials.add(fp.smbios.systemSerial.toUpperCase());
  index.smbiosSerials.add(fp.smbios.boardSerial.toUpperCase());
  index.smbiosSerials.add(fp.smbios.chassisSerial.toUpperCase());
  index.guestUsers.add(fp.guestUsers.workspaceUser.toLowerCase());
  index.guestUsers.add(fp.guestUsers.browserUser.toLowerCase());
  index.audioSinkNames.add(fp.audioDevice.sinkName.toLowerCase());
  const audioSuffix = extractAudioSerialSuffix(fp.audioDevice.sinkName);
  if (audioSuffix) {
    index.audioSerialSuffixes.add(audioSuffix);
  }
  index.extensionIds.add(fp.browserPolicy.extensionId.toLowerCase());
  index.fingerprints.push(fp);
}

function regenerateUniqueFingerprint(
  source: FingerprintIdentity,
  index: FingerprintCollisionIndex,
): FingerprintIdentity {
  let candidate = source;
  for (let attempt = 0; attempt < 32; attempt += 1) {
    candidate = cloneFingerprintIdentity(candidate, undefined, index.fingerprints);
    if (!hasFingerprintCollision(candidate, index)) {
      return candidate;
    }
  }
  throw new Error('Failed to regenerate a collision-free hardware fingerprint for imported profile.');
}

function copyIdMapEntries(
  source: ReadonlyMap<string, string> | Readonly<Record<string, string>> | undefined,
  target: Map<string, string>,
): void {
  if (!source) {
    return;
  }
  if (source instanceof Map) {
    for (const [k, v] of source.entries()) {
      if (typeof k === 'string' && typeof v === 'string' && k && v) {
        target.set(k, v);
      }
    }
    return;
  }
  for (const [k, v] of Object.entries(source)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      continue;
    }
    if (typeof v === 'string' && k && v) {
      target.set(k, v);
    }
  }
}

function resolveDescriptorDedupKey(node: BackupProxyNodeDescriptor): string {
  if (node.dedupKey && node.dedupKey.trim().length > 0) {
    return node.dedupKey;
  }
  return buildAutoProxyDedupKey({
    protocol: node.protocol,
    tls: node.tls,
    server: node.server,
    port: node.port,
    sni: node.sni,
    outboundConfig: node.outboundConfig,
  });
}

function buildProxyTargetRemapTables(params: PrepareImportedProfilesParams): {
  nodeRemap: Map<string, string>;
  chainRemap: Map<string, string>;
} {
  const nodeRemap = new Map<string, string>();
  const chainRemap = new Map<string, string>();

  if (params.sourceProxyNodes && params.targetProxyNodes) {
    const targetNodeIdByDedup = new Map<string, string>();
    for (const targetNode of params.targetProxyNodes) {
      const dedupKey = resolveDescriptorDedupKey(targetNode);
      if (!targetNodeIdByDedup.has(dedupKey)) {
        targetNodeIdByDedup.set(dedupKey, targetNode.id);
      }
    }
    for (const srcNode of params.sourceProxyNodes) {
      const dedupKey = resolveDescriptorDedupKey(srcNode);
      const matchedTargetId = targetNodeIdByDedup.get(dedupKey);
      if (matchedTargetId) {
        nodeRemap.set(srcNode.id, matchedTargetId);
      }
    }
  }

  copyIdMapEntries(params.proxyNodeIdMap, nodeRemap);

  if (params.sourceProxyChains && params.targetProxyChains) {
    for (const srcChain of params.sourceProxyChains) {
      const mappedHops = srcChain.hopNodeIds.map((hopId) => nodeRemap.get(hopId) ?? hopId);
      const hopSignature = mappedHops.join('|');
      const exactNameMatch = params.targetProxyChains.find(
        (c) => c.name === srcChain.name && c.hopNodeIds.join('|') === hopSignature,
      );
      const match =
        exactNameMatch ??
        params.targetProxyChains.find((c) => c.hopNodeIds.join('|') === hopSignature);
      if (match) {
        chainRemap.set(srcChain.id, match.id);
      }
    }
  }

  copyIdMapEntries(params.proxyChainIdMap, chainRemap);

  return { nodeRemap, chainRemap };
}

function allocateSubnetSafePorts(
  usedBindings: Array<Pick<ProxyBinding, 'dedicatedMixedPort' | 'dedicatedDnsPort'>>,
  usedSubnetSlots: Set<number>,
): { dedicatedMixedPort: number; dedicatedDnsPort: number } {
  const syntheticBindings = [...usedBindings];
  for (let guard = 0; guard < 260; guard += 1) {
    const candidate = allocateDedicatedPorts(syntheticBindings);
    const slot = computeProfileSubnetSlot(candidate.dedicatedMixedPort);
    if (!usedSubnetSlots.has(slot)) {
      usedBindings.push(candidate);
      usedSubnetSlots.add(slot);
      return candidate;
    }
    syntheticBindings.push(candidate);
  }
  throw new Error('Exhausted isolated /30 subnet slots (max 250 concurrent profiles)');
}

export function prepareImportedProfiles(
  decryptedProfiles: readonly Profile[],
  params: PrepareImportedProfilesParams,
): Profile[] {
  const usedIds = new Set<string>(params.existingProfiles.map((p) => p.id));
  const usedBindings: Array<Pick<ProxyBinding, 'dedicatedMixedPort' | 'dedicatedDnsPort'>> =
    params.existingProfiles.map((p) => ({
      dedicatedMixedPort: p.proxy.dedicatedMixedPort,
      dedicatedDnsPort: p.proxy.dedicatedDnsPort,
    }));
  const usedSubnetSlots = new Set<number>(
    params.existingProfiles.map((p) => computeProfileSubnetSlot(p.proxy.dedicatedMixedPort)),
  );
  const fpIndex = createFingerprintCollisionIndex(params.existingProfiles);
  const { nodeRemap, chainRemap } = buildProxyTargetRemapTables(params);

  const effectiveValidNodeIds =
    params.validNodeIds ??
    (params.targetProxyNodes ? new Set(params.targetProxyNodes.map((n) => n.id)) : null);
  const effectiveValidChainIds =
    params.validChainIds ??
    (params.targetProxyChains ? new Set(params.targetProxyChains.map((c) => c.id)) : null);

  const nowIso = new Date().toISOString();
  const imported: Profile[] = [];

  for (const rawProfile of decryptedProfiles) {
    const validated = ProfileSchema.parse(rawProfile);
    const nextId = usedIds.has(validated.id) ? crypto.randomUUID() : validated.id;
    usedIds.add(nextId);

    const allocatedPorts = allocateSubnetSafePorts(usedBindings, usedSubnetSlots);

    const mustRegenerateFp =
      Boolean(params.regenerateFingerprints) ||
      hasFingerprintCollision(validated.fingerprint, fpIndex);

    const nextFingerprint = mustRegenerateFp
      ? regenerateUniqueFingerprint(validated.fingerprint, fpIndex)
      : validated.fingerprint;
    registerFingerprint(fpIndex, nextFingerprint);

    let resolvedTargetId: string | null = validated.proxy.targetId;
    if (resolvedTargetId !== null) {
      if (validated.proxy.mode === 'node') {
        const mappedNodeId = nodeRemap.get(resolvedTargetId);
        if (effectiveValidNodeIds === null) {
          resolvedTargetId = mappedNodeId ?? resolvedTargetId;
        } else if (effectiveValidNodeIds.has(resolvedTargetId)) {
          // Existing node ID is directly valid
        } else if (mappedNodeId && effectiveValidNodeIds.has(mappedNodeId)) {
          resolvedTargetId = mappedNodeId;
        } else {
          resolvedTargetId = null;
        }
      } else {
        const mappedChainId = chainRemap.get(resolvedTargetId);
        if (effectiveValidChainIds === null) {
          resolvedTargetId = mappedChainId ?? resolvedTargetId;
        } else if (effectiveValidChainIds.has(resolvedTargetId)) {
          // Existing chain ID is directly valid
        } else if (mappedChainId && effectiveValidChainIds.has(mappedChainId)) {
          resolvedTargetId = mappedChainId;
        } else {
          resolvedTargetId = null;
        }
      }
    }

    const sanitizedImported = ProfileSchema.parse({
      ...validated,
      id: nextId,
      fingerprint: nextFingerprint,
      geo: clearStaleGeoVerification(validated.geo),
      proxy: {
        ...validated.proxy,
        targetId: resolvedTargetId,
        dedicatedMixedPort: allocatedPorts.dedicatedMixedPort,
        dedicatedDnsPort: allocatedPorts.dedicatedDnsPort,
      },
      claudeAccount: {
        ...validated.claudeAccount,
        activeSessionCount: 0,
      },
      authorizedMounts: [],
      remoteVps: null,
      status: 'stopped',
      lastError: null,
      updatedAt: nowIso,
    });

    imported.push(sanitizedImported);
  }

  return imported;
}

export function exportEncryptedProfilesBackup(
  profiles: readonly Profile[],
  passphrase: string,
): { payload: string; count: number } {
  const encrypted = encryptProfileBackupEnvelope(profiles, passphrase);
  return {
    payload: encrypted.payload,
    count: encrypted.count,
  };
}

export async function exportEncryptedProfilesBackupAsync(
  profiles: readonly Profile[],
  passphrase: string,
): Promise<{ payload: string; count: number }> {
  const encrypted = await encryptProfilesBackupAsync(profiles, passphrase);
  return {
    payload: encrypted.payload,
    count: encrypted.count,
  };
}

export function importEncryptedProfilesBackup(
  params: ImportEncryptedProfilesBackupParams,
): Profile[] {
  const decrypted = decryptProfileBackupEnvelope(params.payload, params.passphrase);
  return prepareImportedProfiles(decrypted.profiles, params);
}

export async function decryptProfilesBackupPayloadAsync(
  payload: string,
  passphrase: string,
): Promise<Profile[]> {
  const decrypted = await decryptProfilesBackupAsync(payload, passphrase);
  return decrypted.profiles;
}

export async function importEncryptedProfilesBackupAsync(
  params: ImportEncryptedProfilesBackupParams,
): Promise<Profile[]> {
  const decrypted = await decryptProfilesBackupAsync(params.payload, params.passphrase);
  return prepareImportedProfiles(decrypted.profiles, params);
}
