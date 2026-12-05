import crypto from 'node:crypto';
import { cloneFingerprintIdentity } from '@claudedeck/fingerprint';
import { allocateDedicatedPorts } from '@claudedeck/proxy-core';
import {
  ProfileSchema,
  type FingerprintIdentity,
  type Profile,
  type ProxyBinding,
} from '@claudedeck/shared';

const BACKUP_FORMAT = 'claudedeck-backup';
const BACKUP_VERSION_V1 = 1;
const BACKUP_VERSION_V2 = 2;
const BACKUP_VERSION_V3 = 3;
const BACKUP_AAD_V1 = Buffer.from('claudedeck-backup-v1', 'utf8');
const MAX_BACKUP_PAYLOAD_BYTES = 16 * 1024 * 1024;
const SCRYPT_N_LEGACY = 16384;
const SCRYPT_N_V3 = 131072;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM_V3 = 256 * 1024 * 1024;
const SCRYPT_KEY_BYTES = 32;
const SALT_BYTES = 32;
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const MIN_PASSPHRASE_LENGTH = 8;
const MAX_PASSPHRASE_LENGTH = 256;
const MAX_BACKUP_PROFILES = 200;

type SupportedBackupVersion =
  | typeof BACKUP_VERSION_V1
  | typeof BACKUP_VERSION_V2
  | typeof BACKUP_VERSION_V3;

interface EncryptedBackupEnvelope {
  format: typeof BACKUP_FORMAT;
  version: SupportedBackupVersion;
  kdf: 'scrypt';
  kdfParams: {
    N: typeof SCRYPT_N_LEGACY | typeof SCRYPT_N_V3;
    r: typeof SCRYPT_R;
    p: typeof SCRYPT_P;
  };
  cipher: 'aes-256-gcm';
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

interface BackupPlaintextPayload {
  version: SupportedBackupVersion;
  exportedAt: string;
  profiles: Profile[];
}

function buildCanonicalEnvelopeAad(header: {
  format: typeof BACKUP_FORMAT;
  version: typeof BACKUP_VERSION_V2 | typeof BACKUP_VERSION_V3;
  kdf: 'scrypt';
  kdfParams: {
    N: typeof SCRYPT_N_LEGACY | typeof SCRYPT_N_V3;
    r: typeof SCRYPT_R;
    p: typeof SCRYPT_P;
  };
  cipher: 'aes-256-gcm';
  salt: string;
  iv: string;
}): Buffer {
  return Buffer.from(
    JSON.stringify({
      format: header.format,
      version: header.version,
      kdf: header.kdf,
      kdfParams: {
        N: header.kdfParams.N,
        r: header.kdfParams.r,
        p: header.kdfParams.p,
      },
      cipher: header.cipher,
      salt: header.salt,
      iv: header.iv,
    }),
    'utf8',
  );
}

export interface ImportEncryptedProfilesBackupParams {
  payload: string;
  passphrase: string;
  existingProfiles: readonly Profile[];
  regenerateFingerprints?: boolean;
}

function assertValidPassphrase(passphrase: string): void {
  if (
    typeof passphrase !== 'string' ||
    passphrase.length < MIN_PASSPHRASE_LENGTH ||
    passphrase.length > MAX_PASSPHRASE_LENGTH
  ) {
    throw new Error(
      `Backup passphrase must be between ${MIN_PASSPHRASE_LENGTH} and ${MAX_PASSPHRASE_LENGTH} characters.`,
    );
  }
}

function decodeStrictBase64(value: unknown, fieldName: string): Buffer {
  if (typeof value !== 'string' || value.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new Error(`Invalid or tampered backup envelope: malformed "${fieldName}" field.`);
  }
  return Buffer.from(value, 'base64');
}

function clearStaleGeoVerification(geo: Profile['geo']): Profile['geo'] {
  return {
    timezoneMode: 'auto-from-proxy',
    localeMode: geo.localeMode,
    resolvedExitIp: null,
    resolvedCountryCode: null,
    resolvedCity: null,
    resolvedAsn: null,
    resolvedTimezone: null,
    resolvedLocale: 'en_US.UTF-8',
    resolvedBrowserLang: 'en-US',
    lastVerifiedAt: null,
  };
}

function sanitizeProfileForBackup(profile: Profile): Profile {
  const validated = ProfileSchema.parse(profile);
  return ProfileSchema.parse({
    ...validated,
    // Strip stale egress verification metadata so imported profiles must re-verify.
    geo: clearStaleGeoVerification(validated.geo),
    // Host paths must never leave the local machine.
    authorizedMounts: [],
    // Strip transient runtime status/error state.
    status: 'stopped',
    lastError: null,
    // Strip local SecretVault credentialSecretId references cleanly.
    remoteVps: null,
  });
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
  assertValidPassphrase(passphrase);

  if (profiles.length === 0) {
    throw new Error('At least one profile is required to export an encrypted backup.');
  }
  if (profiles.length > MAX_BACKUP_PROFILES) {
    throw new Error(`Cannot export more than ${MAX_BACKUP_PROFILES} profiles in a single backup.`);
  }

  const sanitizedProfiles = profiles.map((profile) => sanitizeProfileForBackup(profile));
  const plaintextDoc: BackupPlaintextPayload = {
    version: BACKUP_VERSION_V3,
    exportedAt: new Date().toISOString(),
    profiles: sanitizedProfiles,
  };
  const plaintextJson = JSON.stringify(plaintextDoc);

  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const saltB64 = salt.toString('base64');
  const ivB64 = iv.toString('base64');
  const kdfParams = {
    N: SCRYPT_N_V3,
    r: SCRYPT_R,
    p: SCRYPT_P,
  } as const;
  const aad = buildCanonicalEnvelopeAad({
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION_V3,
    kdf: 'scrypt',
    kdfParams,
    cipher: 'aes-256-gcm',
    salt: saltB64,
    iv: ivB64,
  });

  const key = crypto.scryptSync(passphrase, salt, SCRYPT_KEY_BYTES, {
    N: SCRYPT_N_V3,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM_V3,
  });

  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintextJson, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    const envelope: EncryptedBackupEnvelope = {
      format: BACKUP_FORMAT,
      version: BACKUP_VERSION_V3,
      kdf: 'scrypt',
      kdfParams: { ...kdfParams },
      cipher: 'aes-256-gcm',
      salt: saltB64,
      iv: ivB64,
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };

    return {
      payload: JSON.stringify(envelope),
      count: sanitizedProfiles.length,
    };
  } finally {
    key.fill(0);
  }
}

export function importEncryptedProfilesBackup(
  params: ImportEncryptedProfilesBackupParams,
): Profile[] {
  assertValidPassphrase(params.passphrase);

  if (typeof params.payload !== 'string') {
    throw new Error('Invalid backup payload: expected non-empty encrypted .cdeck envelope.');
  }
  if (
    params.payload.length > MAX_BACKUP_PAYLOAD_BYTES ||
    Buffer.byteLength(params.payload, 'utf8') > MAX_BACKUP_PAYLOAD_BYTES
  ) {
    throw new Error(
      `Backup payload exceeds maximum allowed size (${MAX_BACKUP_PAYLOAD_BYTES} bytes).`,
    );
  }
  if (params.payload.trim().length < 32) {
    throw new Error('Invalid backup payload: expected non-empty encrypted .cdeck envelope.');
  }

  let rawEnvelope: unknown;
  try {
    rawEnvelope = JSON.parse(params.payload);
  } catch {
    throw new Error('Invalid backup payload: failed to parse JSON envelope.');
  }

  if (!rawEnvelope || typeof rawEnvelope !== 'object' || Array.isArray(rawEnvelope)) {
    throw new Error('Invalid backup payload: envelope must be a JSON object.');
  }

  const env = rawEnvelope as Partial<EncryptedBackupEnvelope>;
  if (
    env.format !== BACKUP_FORMAT ||
    (env.version !== BACKUP_VERSION_V1 &&
      env.version !== BACKUP_VERSION_V2 &&
      env.version !== BACKUP_VERSION_V3)
  ) {
    throw new Error(
      `Unsupported backup format or version (got format="${String(env.format)}", version="${String(env.version)}").`,
    );
  }
  const envelopeVersion = env.version;
  if (env.kdf !== 'scrypt' || env.cipher !== 'aes-256-gcm') {
    throw new Error('Unsupported backup KDF or cipher algorithm.');
  }
  const expectedScryptN: typeof SCRYPT_N_LEGACY | typeof SCRYPT_N_V3 =
    envelopeVersion === BACKUP_VERSION_V3 ? SCRYPT_N_V3 : SCRYPT_N_LEGACY;
  if (
    !env.kdfParams ||
    env.kdfParams.N !== expectedScryptN ||
    env.kdfParams.r !== SCRYPT_R ||
    env.kdfParams.p !== SCRYPT_P
  ) {
    throw new Error('Unsupported or tampered backup KDF parameters.');
  }

  const salt = decodeStrictBase64(env.salt, 'salt');
  const iv = decodeStrictBase64(env.iv, 'iv');
  const tag = decodeStrictBase64(env.tag, 'tag');
  const ciphertext = decodeStrictBase64(env.ciphertext, 'ciphertext');

  if (salt.length < 16 || iv.length !== IV_BYTES || tag.length !== AUTH_TAG_BYTES || ciphertext.length === 0) {
    throw new Error('Invalid or tampered backup envelope: unexpected cryptographic field lengths.');
  }

  const aad =
    envelopeVersion === BACKUP_VERSION_V1
      ? BACKUP_AAD_V1
      : buildCanonicalEnvelopeAad({
          format: BACKUP_FORMAT,
          version: envelopeVersion,
          kdf: 'scrypt',
          kdfParams: {
            N: expectedScryptN,
            r: SCRYPT_R,
            p: SCRYPT_P,
          },
          cipher: 'aes-256-gcm',
          salt: env.salt as string,
          iv: env.iv as string,
        });

  const key = crypto.scryptSync(
    params.passphrase,
    salt,
    SCRYPT_KEY_BYTES,
    envelopeVersion === BACKUP_VERSION_V3
      ? {
          N: SCRYPT_N_V3,
          r: SCRYPT_R,
          p: SCRYPT_P,
          maxmem: SCRYPT_MAXMEM_V3,
        }
      : {
          N: SCRYPT_N_LEGACY,
          r: SCRYPT_R,
          p: SCRYPT_P,
        },
  );

  let decryptedJson: string;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plaintextBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    decryptedJson = plaintextBuf.toString('utf8');
  } catch {
    throw new Error(
      'Failed to decrypt backup: incorrect passphrase or tampered/corrupted backup payload.',
    );
  } finally {
    key.fill(0);
  }

  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(decryptedJson);
  } catch {
    throw new Error('Backup payload decrypted but contained invalid JSON.');
  }

  if (
    !parsedPayload ||
    typeof parsedPayload !== 'object' ||
    Array.isArray(parsedPayload) ||
    (parsedPayload as Partial<BackupPlaintextPayload>).version !== envelopeVersion ||
    !Array.isArray((parsedPayload as Partial<BackupPlaintextPayload>).profiles)
  ) {
    throw new Error('Decrypted backup payload has an invalid structure or unsupported version.');
  }

  const rawProfiles = (parsedPayload as BackupPlaintextPayload).profiles;
  if (rawProfiles.length === 0) {
    throw new Error('Backup payload contains zero profiles.');
  }
  if (rawProfiles.length > MAX_BACKUP_PROFILES) {
    throw new Error(`Backup exceeds maximum allowed profile count (${MAX_BACKUP_PROFILES}).`);
  }

  const usedIds = new Set<string>(params.existingProfiles.map((p) => p.id));
  const usedBindings: Array<Pick<ProxyBinding, 'dedicatedMixedPort' | 'dedicatedDnsPort'>> =
    params.existingProfiles.map((p) => ({
      dedicatedMixedPort: p.proxy.dedicatedMixedPort,
      dedicatedDnsPort: p.proxy.dedicatedDnsPort,
    }));
  const fpIndex = createFingerprintCollisionIndex(params.existingProfiles);
  const nowIso = new Date().toISOString();

  const imported: Profile[] = [];

  for (const rawProfile of rawProfiles) {
    const validated = ProfileSchema.parse(rawProfile);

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
