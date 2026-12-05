import crypto from 'node:crypto';
import { getDefaultLocaleForMode } from './geo-locale.js';
import { ProfileSchema, type Profile } from './schemas.js';

export const BACKUP_FORMAT = 'claudedeck-backup' as const;
export const BACKUP_VERSION_V1 = 1 as const;
export const BACKUP_VERSION_V2 = 2 as const;
export const BACKUP_VERSION_V3 = 3 as const;
export const MAX_BACKUP_PAYLOAD_BYTES = 16 * 1024 * 1024;
export const SCRYPT_N_LEGACY = 16384 as const;
export const SCRYPT_N_V3 = 131072 as const;
export const SCRYPT_R = 8 as const;
export const SCRYPT_P = 1 as const;
export const SCRYPT_MAXMEM_V3 = 256 * 1024 * 1024;
export const MIN_PASSPHRASE_LENGTH = 8;
export const MAX_PASSPHRASE_LENGTH = 256;
export const MAX_BACKUP_PROFILES = 200;

const BACKUP_AAD_V1 = Buffer.from('claudedeck-backup-v1', 'utf8');
const SCRYPT_KEY_BYTES = 32;
const SALT_BYTES = 32;
const MIN_SALT_BYTES = 16;
const MAX_SALT_BYTES = 128;
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;

export type SupportedBackupVersion =
  | typeof BACKUP_VERSION_V1
  | typeof BACKUP_VERSION_V2
  | typeof BACKUP_VERSION_V3;

export interface EncryptedProfileBackupEnvelope {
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

export interface EncryptProfileBackupResult {
  payload: string;
  count: number;
  version: typeof BACKUP_VERSION_V3;
}

export interface DecryptProfileBackupResult {
  version: SupportedBackupVersion;
  exportedAt: string;
  profiles: Profile[];
}

export interface InspectProfileBackupResult {
  format: string;
  version: SupportedBackupVersion;
  kdf: 'scrypt';
  scryptN: number;
  cipher: 'aes-256-gcm';
  byteLength: number;
}

interface BackupPlaintextPayload {
  version: SupportedBackupVersion;
  exportedAt: string;
  profiles: Profile[];
}

interface ValidatedBackupEnvelope {
  format: typeof BACKUP_FORMAT;
  version: SupportedBackupVersion;
  kdf: 'scrypt';
  scryptN: typeof SCRYPT_N_LEGACY | typeof SCRYPT_N_V3;
  cipher: 'aes-256-gcm';
  saltB64: string;
  ivB64: string;
  salt: Buffer;
  iv: Buffer;
  tag: Buffer;
  ciphertext: Buffer;
  byteLength: number;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getOwnField(record: Record<string, unknown>, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(record, key) ? record[key] : undefined;
}

function parseJsonWithoutProto(raw: string): unknown {
  return JSON.parse(raw, (key, value: unknown) => {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return undefined;
    }
    return value;
  });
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
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(value)
  ) {
    throw new Error(`Invalid or tampered backup envelope: malformed "${fieldName}" field.`);
  }
  const decoded = Buffer.from(value, 'base64');
  if (decoded.toString('base64') !== value) {
    throw new Error(`Invalid or tampered backup envelope: malformed "${fieldName}" field.`);
  }
  return decoded;
}

/**
 * Resets stale egress IP, country, city, ASN, IANA timezone, and verification timestamp
 * so backed-up/imported profiles must re-verify live proxy egress before launch.
 */
export function clearStaleGeoVerification(geo: Profile['geo']): Profile['geo'] {
  const defaults = getDefaultLocaleForMode(geo.localeMode);
  return {
    timezoneMode: 'auto-from-proxy',
    localeMode: geo.localeMode,
    resolvedExitIp: null,
    resolvedCountryCode: null,
    resolvedCity: null,
    resolvedAsn: null,
    resolvedTimezone: null,
    resolvedLocale: defaults.posixLocale,
    resolvedBrowserLang: defaults.browserLang,
    lastVerifiedAt: null,
  };
}

/**
 * Strips host-local mounts, stale egress verification metadata, transient runtime status/errors,
 * and local SecretVault remote VPS credential references before encrypting a backup.
 */
export function sanitizeProfileForBackup(profile: Profile): Profile {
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

function parseAndValidateEnvelope(payload: string): ValidatedBackupEnvelope {
  if (typeof payload !== 'string') {
    throw new Error('Invalid backup payload: expected non-empty encrypted .cdeck envelope.');
  }
  const byteLength = Buffer.byteLength(payload, 'utf8');
  if (payload.length > MAX_BACKUP_PAYLOAD_BYTES || byteLength > MAX_BACKUP_PAYLOAD_BYTES) {
    throw new Error(
      `Backup payload exceeds maximum allowed size (${MAX_BACKUP_PAYLOAD_BYTES} bytes).`,
    );
  }
  if (payload.trim().length < 32) {
    throw new Error('Invalid backup payload: expected non-empty encrypted .cdeck envelope.');
  }

  let rawEnvelope: unknown;
  try {
    rawEnvelope = parseJsonWithoutProto(payload);
  } catch {
    throw new Error('Invalid backup payload: failed to parse JSON envelope.');
  }

  if (!isPlainRecord(rawEnvelope)) {
    throw new Error('Invalid backup payload: envelope must be a JSON object.');
  }

  const format = getOwnField(rawEnvelope, 'format');
  const version = getOwnField(rawEnvelope, 'version');
  if (
    format !== BACKUP_FORMAT ||
    (version !== BACKUP_VERSION_V1 &&
      version !== BACKUP_VERSION_V2 &&
      version !== BACKUP_VERSION_V3)
  ) {
    throw new Error(
      `Unsupported backup format or version (got format="${String(format)}", version="${String(version)}").`,
    );
  }

  const envelopeVersion: SupportedBackupVersion = version;
  const kdf = getOwnField(rawEnvelope, 'kdf');
  const cipher = getOwnField(rawEnvelope, 'cipher');
  if (kdf !== 'scrypt' || cipher !== 'aes-256-gcm') {
    throw new Error('Unsupported backup KDF or cipher algorithm.');
  }

  const expectedScryptN: typeof SCRYPT_N_LEGACY | typeof SCRYPT_N_V3 =
    envelopeVersion === BACKUP_VERSION_V3 ? SCRYPT_N_V3 : SCRYPT_N_LEGACY;

  const rawKdfParams = getOwnField(rawEnvelope, 'kdfParams');
  if (
    !isPlainRecord(rawKdfParams) ||
    getOwnField(rawKdfParams, 'N') !== expectedScryptN ||
    getOwnField(rawKdfParams, 'r') !== SCRYPT_R ||
    getOwnField(rawKdfParams, 'p') !== SCRYPT_P
  ) {
    throw new Error('Unsupported or tampered backup KDF parameters.');
  }

  const rawSalt = getOwnField(rawEnvelope, 'salt');
  const rawIv = getOwnField(rawEnvelope, 'iv');
  const rawTag = getOwnField(rawEnvelope, 'tag');
  const rawCiphertext = getOwnField(rawEnvelope, 'ciphertext');

  const salt = decodeStrictBase64(rawSalt, 'salt');
  const iv = decodeStrictBase64(rawIv, 'iv');
  const tag = decodeStrictBase64(rawTag, 'tag');
  const ciphertext = decodeStrictBase64(rawCiphertext, 'ciphertext');

  if (
    salt.length < MIN_SALT_BYTES ||
    salt.length > MAX_SALT_BYTES ||
    iv.length !== IV_BYTES ||
    tag.length !== AUTH_TAG_BYTES ||
    ciphertext.length === 0
  ) {
    throw new Error('Invalid or tampered backup envelope: unexpected cryptographic field lengths.');
  }

  return {
    format: BACKUP_FORMAT,
    version: envelopeVersion,
    kdf: 'scrypt',
    scryptN: expectedScryptN,
    cipher: 'aes-256-gcm',
    saltB64: rawSalt as string,
    ivB64: rawIv as string,
    salt,
    iv,
    tag,
    ciphertext,
    byteLength,
  };
}

function deriveScryptKeyAsync(
  passphrase: string,
  salt: Buffer,
  keylen: number,
  options: crypto.ScryptOptions,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(passphrase, salt, keylen, options, (err, derivedKey) => {
      if (err) {
        reject(err);
      } else {
        resolve(derivedKey);
      }
    });
  });
}

interface PreparedBackupEncryptMaterials {
  sanitizedCount: number;
  plaintextJson: string;
  salt: Buffer;
  saltB64: string;
  iv: Buffer;
  ivB64: string;
  kdfParams: {
    readonly N: typeof SCRYPT_N_V3;
    readonly r: typeof SCRYPT_R;
    readonly p: typeof SCRYPT_P;
  };
  aad: Buffer;
}

function prepareBackupEncryptMaterials(
  profiles: readonly Profile[],
  passphrase: string,
): PreparedBackupEncryptMaterials {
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

  return {
    sanitizedCount: sanitizedProfiles.length,
    plaintextJson,
    salt,
    saltB64,
    iv,
    ivB64,
    kdfParams,
    aad,
  };
}

function finalizeBackupEncryptWithKey(
  materials: PreparedBackupEncryptMaterials,
  key: Buffer,
): EncryptProfileBackupResult {
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, materials.iv);
    cipher.setAAD(materials.aad);
    const ciphertext = Buffer.concat([
      cipher.update(materials.plaintextJson, 'utf8'),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();

    const envelope: EncryptedProfileBackupEnvelope = {
      format: BACKUP_FORMAT,
      version: BACKUP_VERSION_V3,
      kdf: 'scrypt',
      kdfParams: { ...materials.kdfParams },
      cipher: 'aes-256-gcm',
      salt: materials.saltB64,
      iv: materials.ivB64,
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };

    const serialized = JSON.stringify(envelope);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_BACKUP_PAYLOAD_BYTES) {
      throw new Error(
        `Backup payload exceeds maximum allowed size (${MAX_BACKUP_PAYLOAD_BYTES} bytes).`,
      );
    }

    return {
      payload: serialized,
      count: materials.sanitizedCount,
      version: BACKUP_VERSION_V3,
    };
  } finally {
    key.fill(0);
  }
}

function resolveEnvelopeAadAndScryptOptions(env: ValidatedBackupEnvelope): {
  aad: Buffer;
  scryptOptions: crypto.ScryptOptions;
} {
  const aad =
    env.version === BACKUP_VERSION_V1
      ? BACKUP_AAD_V1
      : buildCanonicalEnvelopeAad({
          format: BACKUP_FORMAT,
          version: env.version,
          kdf: 'scrypt',
          kdfParams: {
            N: env.scryptN,
            r: SCRYPT_R,
            p: SCRYPT_P,
          },
          cipher: 'aes-256-gcm',
          salt: env.saltB64,
          iv: env.ivB64,
        });

  const scryptOptions: crypto.ScryptOptions =
    env.version === BACKUP_VERSION_V3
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
        };

  return { aad, scryptOptions };
}

function finalizeBackupDecryptWithKey(
  env: ValidatedBackupEnvelope,
  aad: Buffer,
  key: Buffer,
): DecryptProfileBackupResult {
  let decryptedJson: string;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, env.iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(env.tag);
    const plaintextBuf = Buffer.concat([decipher.update(env.ciphertext), decipher.final()]);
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
    parsedPayload = parseJsonWithoutProto(decryptedJson);
  } catch {
    throw new Error('Backup payload decrypted but contained invalid JSON.');
  }

  if (!isPlainRecord(parsedPayload)) {
    throw new Error('Decrypted backup payload has an invalid structure or unsupported version.');
  }

  const payloadVersion = getOwnField(parsedPayload, 'version');
  const rawExportedAt = getOwnField(parsedPayload, 'exportedAt');
  const rawProfiles = getOwnField(parsedPayload, 'profiles');

  if (
    payloadVersion !== env.version ||
    typeof rawExportedAt !== 'string' ||
    rawExportedAt.trim().length === 0 ||
    !Number.isFinite(Date.parse(rawExportedAt)) ||
    !Array.isArray(rawProfiles)
  ) {
    throw new Error('Decrypted backup payload has an invalid structure or unsupported version.');
  }

  if (rawProfiles.length === 0) {
    throw new Error('Backup payload contains zero profiles.');
  }
  if (rawProfiles.length > MAX_BACKUP_PROFILES) {
    throw new Error(`Backup exceeds maximum allowed profile count (${MAX_BACKUP_PROFILES}).`);
  }

  const profiles: Profile[] = rawProfiles.map((rawProfile) => ProfileSchema.parse(rawProfile));

  return {
    version: env.version,
    exportedAt: rawExportedAt,
    profiles,
  };
}

/**
 * Encrypts profiles into a canonical `.cdeck` v3 envelope (`scrypt N=131072, r=8, p=1`,
 * `aes-256-gcm` with header-bound canonical AAD). Automatically strips stale geo verification,
 * host mount paths, transient status/errors, and remote VPS secret references.
 */
export function encryptProfileBackupEnvelope(
  profiles: readonly Profile[],
  passphrase: string,
): EncryptProfileBackupResult {
  const materials = prepareBackupEncryptMaterials(profiles, passphrase);
  const key = crypto.scryptSync(passphrase, materials.salt, SCRYPT_KEY_BYTES, {
    N: SCRYPT_N_V3,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM_V3,
  });
  return finalizeBackupEncryptWithKey(materials, key);
}

/**
 * Non-blocking async variant of `encryptProfileBackupEnvelope` using `crypto.scrypt` on libuv's
 * threadpool so the Electron main-process event loop never stalls during `N=131072` key derivation.
 */
export async function encryptProfilesBackupAsync(
  profiles: readonly Profile[],
  passphrase: string,
): Promise<EncryptProfileBackupResult> {
  const materials = prepareBackupEncryptMaterials(profiles, passphrase);
  const key = await deriveScryptKeyAsync(passphrase, materials.salt, SCRYPT_KEY_BYTES, {
    N: SCRYPT_N_V3,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM_V3,
  });
  return finalizeBackupEncryptWithKey(materials, key);
}

/**
 * Decrypts and strictly validates a `.cdeck` v1, v2, or v3 backup envelope.
 * Enforces size cap (16 MiB), strict base64/length/KDF/AAD verification, prototype-pollution-free
 * JSON parsing, and strict Zod `ProfileSchema` validation on every decrypted profile.
 */
export function decryptProfileBackupEnvelope(
  payload: string,
  passphrase: string,
): DecryptProfileBackupResult {
  assertValidPassphrase(passphrase);
  const env = parseAndValidateEnvelope(payload);
  const { aad, scryptOptions } = resolveEnvelopeAadAndScryptOptions(env);
  const key = crypto.scryptSync(passphrase, env.salt, SCRYPT_KEY_BYTES, scryptOptions);
  return finalizeBackupDecryptWithKey(env, aad, key);
}

/**
 * Non-blocking async variant of `decryptProfileBackupEnvelope` using `crypto.scrypt` on libuv's
 * threadpool so the Electron main-process event loop stays responsive during decryption.
 */
export async function decryptProfilesBackupAsync(
  payload: string,
  passphrase: string,
): Promise<DecryptProfileBackupResult> {
  assertValidPassphrase(passphrase);
  const env = parseAndValidateEnvelope(payload);
  const { aad, scryptOptions } = resolveEnvelopeAadAndScryptOptions(env);
  const key = await deriveScryptKeyAsync(passphrase, env.salt, SCRYPT_KEY_BYTES, scryptOptions);
  return finalizeBackupDecryptWithKey(env, aad, key);
}

/**
 * Validates and inspects `.cdeck` envelope headers without deriving a key or decrypting ciphertext.
 */
export function inspectProfileBackupEnvelope(payload: string): InspectProfileBackupResult {
  const env = parseAndValidateEnvelope(payload);
  return {
    format: env.format,
    version: env.version,
    kdf: env.kdf,
    scryptN: env.scryptN,
    cipher: env.cipher,
    byteLength: env.byteLength,
  };
}
