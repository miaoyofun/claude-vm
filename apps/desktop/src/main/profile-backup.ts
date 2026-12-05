import crypto from 'node:crypto';
import { cloneFingerprintIdentity } from '@claudedeck/fingerprint';
import { allocateDedicatedPorts } from '@claudedeck/proxy-core';
import {
  ProfileSchema,
  clearStaleGeoVerification,
  decryptProfileBackupEnvelope,
  encryptProfileBackupEnvelope,
  type FingerprintIdentity,
  type Profile,
  type ProxyBinding,
} from '@claudedeck/shared';

export interface ImportEncryptedProfilesBackupParams {
  payload: string;
  passphrase: string;
  existingProfiles: readonly Profile[];
  regenerateFingerprints?: boolean;
}

interface FingerprintCollisionIndex {
  hostnames: Set<string>;
  macs: Set<string>;
  machineIds: Set<string>;
  hardwareUuids: Set<string>;
  smbiosSerials: Set<string>;
  guestUsers: Set<string>;
  audioSinkNames: Set<string>;
  extensionIds: Set<string>;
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
    extensionIds: new Set<string>(),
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
  index.extensionIds.add(fp.browserPolicy.extensionId.toLowerCase());
}

function regenerateUniqueFingerprint(
  source: FingerprintIdentity,
  index: FingerprintCollisionIndex,
): FingerprintIdentity {
  let candidate = source;
  for (let attempt = 0; attempt < 32; attempt += 1) {
    candidate = cloneFingerprintIdentity(candidate);
    if (!hasFingerprintCollision(candidate, index)) {
      return candidate;
    }
  }
  throw new Error('Failed to regenerate a collision-free hardware fingerprint for imported profile.');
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

export function importEncryptedProfilesBackup(
  params: ImportEncryptedProfilesBackupParams,
): Profile[] {
  const decrypted = decryptProfileBackupEnvelope(params.payload, params.passphrase);

  const usedIds = new Set<string>(params.existingProfiles.map((p) => p.id));
  const usedBindings: Array<Pick<ProxyBinding, 'dedicatedMixedPort' | 'dedicatedDnsPort'>> =
    params.existingProfiles.map((p) => ({
      dedicatedMixedPort: p.proxy.dedicatedMixedPort,
      dedicatedDnsPort: p.proxy.dedicatedDnsPort,
    }));
  const fpIndex = createFingerprintCollisionIndex(params.existingProfiles);
  const nowIso = new Date().toISOString();

  const imported: Profile[] = [];

  for (const validated of decrypted.profiles) {
    const nextId = usedIds.has(validated.id) ? crypto.randomUUID() : validated.id;
    usedIds.add(nextId);

    const allocatedPorts = allocateDedicatedPorts(usedBindings);
    usedBindings.push(allocatedPorts);

    const mustRegenerateFp =
      Boolean(params.regenerateFingerprints) ||
      hasFingerprintCollision(validated.fingerprint, fpIndex);

    const nextFingerprint = mustRegenerateFp
      ? regenerateUniqueFingerprint(validated.fingerprint, fpIndex)
      : validated.fingerprint;
    registerFingerprint(fpIndex, nextFingerprint);

    const sanitizedImported = ProfileSchema.parse({
      ...validated,
      id: nextId,
      fingerprint: nextFingerprint,
      geo: clearStaleGeoVerification(validated.geo),
      proxy: {
        ...validated.proxy,
        dedicatedMixedPort: allocatedPorts.dedicatedMixedPort,
        dedicatedDnsPort: allocatedPorts.dedicatedDnsPort,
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
