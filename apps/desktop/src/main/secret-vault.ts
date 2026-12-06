import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface SafeStorageAdapter {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
}

interface StoredSecretRecordSafeStorage {
  scheme: 'safe-storage';
  payload: string;
  updatedAt: string;
}

interface StoredSecretRecordAesGcm {
  scheme: 'aes-256-gcm';
  v?: 1 | 2;
  aadBound?: boolean;
  iv: string;
  tag: string;
  payload: string;
  updatedAt: string;
}

type StoredSecretRecord = StoredSecretRecordSafeStorage | StoredSecretRecordAesGcm;

interface SecretsEnvelopeFile {
  version: 1;
  records: Record<string, StoredSecretRecord>;
}

export interface SecretVaultOptions {
  dataDir: string;
  safeStorage?: SafeStorageAdapter | null;
}

const STRICT_BASE64_REGEX = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function decodeStrictBase64(value: unknown): Buffer | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length % 4 !== 0 || !STRICT_BASE64_REGEX.test(trimmed)) {
    return null;
  }
  return Buffer.from(trimmed, 'base64');
}

function isValidStoredSecretRecord(value: unknown): value is StoredSecretRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const rec = value as Record<string, unknown>;
  if (rec.scheme === 'safe-storage') {
    const payloadBuf = decodeStrictBase64(rec.payload);
    return (
      payloadBuf !== null &&
      payloadBuf.length > 0 &&
      (rec.updatedAt === undefined || typeof rec.updatedAt === 'string')
    );
  }
  if (rec.scheme === 'aes-256-gcm') {
    const ivBuf = decodeStrictBase64(rec.iv);
    const tagBuf = decodeStrictBase64(rec.tag);
    const payloadBuf = decodeStrictBase64(rec.payload);
    if (!ivBuf || ivBuf.length === 0 || !tagBuf || tagBuf.length === 0 || !payloadBuf) {
      return false;
    }
    if (rec.v !== undefined && rec.v !== 1 && rec.v !== 2) {
      return false;
    }
    if (rec.aadBound !== undefined && typeof rec.aadBound !== 'boolean') {
      return false;
    }
    if (rec.updatedAt !== undefined && typeof rec.updatedAt !== 'string') {
      return false;
    }
    return true;
  }
  return false;
}

function normalizeLoadedSecretRecord(record: StoredSecretRecord): StoredSecretRecord {
  const updatedAt =
    typeof record.updatedAt === 'string' && record.updatedAt.length > 0
      ? record.updatedAt
      : new Date(0).toISOString();
  return {
    ...record,
    updatedAt,
  };
}

/**
 * Filters legacy `secrets.enc.json` envelopes during macOS (`darwin`) migration so records encrypted
 * with legacy `safe-storage` (macOS Keychain) are omitted while valid `aes-256-gcm` records are preserved.
 * Guarantees zero macOS Keychain prompts and prevents startup decryption crashes.
 */
export function filterLegacySecretsEnvelopeForDarwin(rawJson: string): string {
  const parsed = JSON.parse(rawJson) as Partial<SecretsEnvelopeFile>;
  const retained = Object.create(null) as Record<string, StoredSecretRecordAesGcm>;
  if (
    parsed &&
    typeof parsed === 'object' &&
    !Array.isArray(parsed) &&
    parsed.records &&
    typeof parsed.records === 'object' &&
    !Array.isArray(parsed.records)
  ) {
    for (const [key, value] of Object.entries(parsed.records)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        continue;
      }
      if (isValidStoredSecretRecord(value) && value.scheme === 'aes-256-gcm') {
        retained[key] = normalizeLoadedSecretRecord(value) as StoredSecretRecordAesGcm;
      }
    }
  }
  const sanitized: SecretsEnvelopeFile = {
    version: 1,
    records: retained,
  };
  return `${JSON.stringify(sanitized, null, 2)}\n`;
}

/**
 * Encrypts sensitive strings (proxy credentials, subscription URLs, remote VPS tokens)
 * at rest in `<dataDir>/secrets.enc.json` (`0o600`), with automatic `.bak` recovery.
 *
 * Uses Electron `safeStorage` when available, automatically falling back to
 * AES-256-GCM with a local `0o600` random keyfile (`<dataDir>/.vault.key`) when
 * OS keychain encryption is unavailable (e.g. headless Linux CI or unit tests).
 */
export class SecretVault {
  private readonly dataDir: string;
  private readonly vaultFilePath: string;
  private readonly backupFilePath: string;
  private readonly keyFilePath: string;
  private readonly safeStorage: SafeStorageAdapter | null;
  private records: Record<string, StoredSecretRecord> = Object.create(null) as Record<
    string,
    StoredSecretRecord
  >;
  private cachedFallbackKey: Buffer | null = null;

  constructor(options: SecretVaultOptions) {
    this.dataDir = path.resolve(options.dataDir);
    this.vaultFilePath = path.join(this.dataDir, 'secrets.enc.json');
    this.backupFilePath = path.join(this.dataDir, 'secrets.enc.json.bak');
    this.keyFilePath = path.join(this.dataDir, '.vault.key');
    this.safeStorage = options.safeStorage ?? null;

    this.assertSafeDataDirectory();
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    this.assertSafeDataDirectory();
    try {
      fs.chmodSync(this.dataDir, 0o700);
    } catch {
      // Ignore on filesystems that do not support POSIX directory chmod
    }
    this.loadFromDisk();
  }

  public usingSafeStorage(): boolean {
    try {
      return Boolean(this.safeStorage?.isEncryptionAvailable());
    } catch {
      return false;
    }
  }

  public hasSecret(secretId: string): boolean {
    return Object.prototype.hasOwnProperty.call(this.records, secretId);
  }

  public putSecret(plaintext: string, existingId?: string): string {
    const id = existingId && existingId.trim().length > 0 ? existingId : `sec_${crypto.randomUUID()}`;
    const updatedAt = new Date().toISOString();

    let nextRecord: StoredSecretRecord;
    if (this.usingSafeStorage() && this.safeStorage) {
      const encrypted = this.safeStorage.encryptString(plaintext);
      nextRecord = {
        scheme: 'safe-storage',
        payload: encrypted.toString('base64'),
        updatedAt,
      };
    } else {
      const key = this.getOrCreateFallbackKey();
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
      cipher.setAAD(Buffer.from(id, 'utf8'));
      const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();

      nextRecord = {
        scheme: 'aes-256-gcm',
        v: 2,
        aadBound: true,
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        payload: ciphertext.toString('base64'),
        updatedAt,
      };
    }

    const nextRecords = Object.assign(
      Object.create(null) as Record<string, StoredSecretRecord>,
      this.records,
    );
    nextRecords[id] = nextRecord;
    this.persistAtomically(nextRecords);
    this.records = nextRecords;
    return id;
  }

  public getSecret(secretId: string): string | null {
    if (!Object.prototype.hasOwnProperty.call(this.records, secretId)) {
      return null;
    }
    const record = this.records[secretId];
    if (!record) {
      return null;
    }

    if (record.scheme === 'safe-storage') {
      if (!this.safeStorage || !this.usingSafeStorage()) {
        throw new Error(
          `Secret "${secretId}" requires OS safeStorage keychain which is currently unavailable.`,
        );
      }
      const buf = Buffer.from(record.payload, 'base64');
      try {
        return this.safeStorage.decryptString(buf);
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        throw new Error(
          `Failed to decrypt secret "${secretId}" via OS safeStorage keychain (${detail}). If the OS keychain entry changed, re-import or re-save the affected proxy credentials.`,
        );
      }
    }

    const key = this.readExistingFallbackKey();
    const iv = Buffer.from(record.iv, 'base64');
    const tag = Buffer.from(record.tag, 'base64');
    if (iv.length !== 12) {
      throw new Error(
        `Invalid AES-256-GCM IV length for secret "${secretId}": expected 12 bytes, found ${iv.length} bytes.`,
      );
    }
    if (tag.length !== 16) {
      throw new Error(
        `Invalid AES-256-GCM auth tag length for secret "${secretId}": expected 16 bytes, found ${tag.length} bytes.`,
      );
    }
    const ciphertext = Buffer.from(record.payload, 'base64');

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    if (record.v === 2 || record.aadBound === true) {
      decipher.setAAD(Buffer.from(secretId, 'utf8'));
    }
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  }

  public deleteSecret(secretId: string): boolean {
    if (!Object.prototype.hasOwnProperty.call(this.records, secretId)) {
      return false;
    }
    const nextRecords = Object.assign(
      Object.create(null) as Record<string, StoredSecretRecord>,
      this.records,
    );
    delete nextRecords[secretId];
    this.persistAtomically(nextRecords);
    this.records = nextRecords;
    return true;
  }

  private readExistingFallbackKey(): Buffer {
    if (this.cachedFallbackKey) {
      return this.cachedFallbackKey;
    }

    const noFollowFlag = process.platform !== 'win32' ? (fs.constants.O_NOFOLLOW ?? 0) : 0;
    let fd: number;
    try {
      const lstat = fs.lstatSync(this.keyFilePath);
      if (lstat.isSymbolicLink()) {
        throw new Error(
          `Refusing symlink fallback vault key at "${this.keyFilePath}" (O_NOFOLLOW security policy).`,
        );
      }
      fd = fs.openSync(this.keyFilePath, fs.constants.O_RDONLY | noFollowFlag);
    } catch (err) {
      const errno = err as NodeJS.ErrnoException;
      if (errno && errno.code === 'ENOENT') {
        throw new Error(
          `Missing fallback vault key at "${this.keyFilePath}": cannot decrypt AES-256-GCM secret without existing keyfile.`,
        );
      }
      if (errno && errno.code === 'ELOOP') {
        throw new Error(
          `Refusing symlink fallback vault key at "${this.keyFilePath}" (O_NOFOLLOW security policy).`,
        );
      }
      throw err;
    }

    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new Error(
          `Invalid fallback vault key at "${this.keyFilePath}": expected regular file.`,
        );
      }
      if (process.platform !== 'win32' && (fstat.mode & 0o777) !== 0o600) {
        throw new Error(
          `Insecure permissions (${(fstat.mode & 0o777).toString(8).padStart(4, '0')}) on fallback vault key at "${this.keyFilePath}": expected 0600.`,
        );
      }
      const raw = fs.readFileSync(fd);
      if (raw.length !== 32) {
        throw new Error(
          `Corrupted fallback vault key at "${this.keyFilePath}": expected 32 bytes, found ${raw.length} bytes. Refusing to overwrite existing keyfile.`,
        );
      }
      this.cachedFallbackKey = raw;
      return raw;
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }

  private getOrCreateFallbackKey(): Buffer {
    if (this.cachedFallbackKey) {
      return this.cachedFallbackKey;
    }

    let keyExists = false;
    try {
      fs.lstatSync(this.keyFilePath);
      keyExists = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }

    if (keyExists) {
      return this.readExistingFallbackKey();
    }

    const freshKey = crypto.randomBytes(32);
    this.writeAtomicWithFsync(this.keyFilePath, freshKey);
    this.cachedFallbackKey = freshKey;
    return freshKey;
  }

  private assertSafeDataDirectory(): void {
    try {
      const lstat = fs.lstatSync(this.dataDir);
      if (lstat.isSymbolicLink()) {
        throw new Error(
          `Refusing symlink SecretVault dataDir at "${this.dataDir}" (O_NOFOLLOW security policy).`,
        );
      }
      if (!lstat.isDirectory()) {
        throw new Error(`Invalid SecretVault dataDir at "${this.dataDir}": expected directory.`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return;
      }
      throw err;
    }
  }

  private assertRegularFileOrMissing(filePath: string, label: string): boolean {
    try {
      const lstat = fs.lstatSync(filePath);
      if (lstat.isSymbolicLink()) {
        throw new Error(
          `Refusing symlink ${label} at "${filePath}" (O_NOFOLLOW security policy).`,
        );
      }
      if (!lstat.isFile()) {
        throw new Error(`Invalid ${label} at "${filePath}": expected regular file.`);
      }
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  private readEnvelopeUtf8Safe(filePath: string, label: string): string | null {
    if (!this.assertRegularFileOrMissing(filePath, label)) {
      return null;
    }
    const noFollowFlag = process.platform !== 'win32' ? (fs.constants.O_NOFOLLOW ?? 0) : 0;
    let fd: number;
    try {
      fd = fs.openSync(filePath, fs.constants.O_RDONLY | noFollowFlag);
    } catch (err) {
      const errno = err as NodeJS.ErrnoException;
      if (errno?.code === 'ENOENT') {
        return null;
      }
      if (errno?.code === 'ELOOP') {
        throw new Error(
          `Refusing symlink ${label} at "${filePath}" (O_NOFOLLOW security policy).`,
        );
      }
      throw err;
    }

    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new Error(`Invalid ${label} at "${filePath}": expected regular file.`);
      }
      return fs.readFileSync(fd, 'utf8');
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }

  private tryParseEnvelopeFile(
    filePath: string,
    label: string,
  ): Record<string, StoredSecretRecord> | null {
    const raw = this.readEnvelopeUtf8Safe(filePath, label);
    if (raw === null) {
      return null;
    }
    try {
      const parsed = JSON.parse(raw) as Partial<SecretsEnvelopeFile>;
      if (
        !parsed ||
        typeof parsed !== 'object' ||
        Array.isArray(parsed) ||
        (parsed.version !== undefined && parsed.version !== 1) ||
        !parsed.records ||
        typeof parsed.records !== 'object' ||
        Array.isArray(parsed.records)
      ) {
        return null;
      }
      const cleanRecords = Object.create(null) as Record<string, StoredSecretRecord>;
      for (const [key, value] of Object.entries(parsed.records)) {
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
          continue;
        }
        if (!isValidStoredSecretRecord(value)) {
          continue;
        }
        cleanRecords[key] = normalizeLoadedSecretRecord(value);
      }
      return cleanRecords;
    } catch {
      return null;
    }
  }

  private loadFromDisk(): void {
    const primaryExists = this.assertRegularFileOrMissing(this.vaultFilePath, 'secrets.enc.json');
    const backupExists = this.assertRegularFileOrMissing(
      this.backupFilePath,
      'secrets.enc.json.bak',
    );

    if (primaryExists) {
      const primaryRecords = this.tryParseEnvelopeFile(this.vaultFilePath, 'secrets.enc.json');
      if (primaryRecords !== null) {
        this.records = primaryRecords;
        return;
      }
    }

    if (backupExists) {
      const backupRecords = this.tryParseEnvelopeFile(
        this.backupFilePath,
        'secrets.enc.json.bak',
      );
      if (backupRecords !== null) {
        this.records = backupRecords;
        try {
          const envelope: SecretsEnvelopeFile = {
            version: 1,
            records: backupRecords,
          };
          this.writeAtomicWithFsync(
            this.vaultFilePath,
            `${JSON.stringify(envelope, null, 2)}\n`,
            'secrets.enc.json',
          );
        } catch {
          // Best-effort primary vault restoration from .bak
        }
        return;
      }
    }

    if (primaryExists || backupExists) {
      throw new Error(
        'Fail-closed: SecretVault envelope on disk (secrets.enc.json / secrets.enc.json.bak) is corrupted and could not be recovered. Refusing to reset SecretVault.',
      );
    }

    this.records = Object.create(null) as Record<string, StoredSecretRecord>;
  }

  private writeAtomicWithFsync(
    targetPath: string,
    data: string | Buffer,
    label = path.basename(targetPath),
  ): void {
    this.assertSafeDataDirectory();
    this.assertRegularFileOrMissing(targetPath, label);

    const tmpPath = `${targetPath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    const noFollowFlag = process.platform !== 'win32' ? (fs.constants.O_NOFOLLOW ?? 0) : 0;
    let fd: number | null = null;
    try {
      fd = fs.openSync(
        tmpPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollowFlag,
        0o600,
      );
      if (typeof data === 'string') {
        fs.writeFileSync(fd, data, 'utf8');
      } else {
        fs.writeFileSync(fd, data);
      }
      try {
        fs.fchmodSync(fd, 0o600);
      } catch {
        // Ignore on Windows where fchmodSync may be unsupported
      }
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      fs.chmodSync(tmpPath, 0o600);
      this.assertRegularFileOrMissing(targetPath, label);
      fs.renameSync(tmpPath, targetPath);
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close error during cleanup
        }
      }
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore rm error during cleanup
      }
      throw err;
    }
  }

  private persistAtomically(recordsToPersist: Record<string, StoredSecretRecord>): void {
    this.assertSafeDataDirectory();
    this.assertRegularFileOrMissing(this.vaultFilePath, 'secrets.enc.json');
    this.assertRegularFileOrMissing(this.backupFilePath, 'secrets.enc.json.bak');

    const envelope: SecretsEnvelopeFile = {
      version: 1,
      records: recordsToPersist,
    };
    const serialized = `${JSON.stringify(envelope, null, 2)}\n`;
    this.writeAtomicWithFsync(this.vaultFilePath, serialized, 'secrets.enc.json');
    try {
      this.writeAtomicWithFsync(this.backupFilePath, serialized, 'secrets.enc.json.bak');
    } catch (err) {
      if (err instanceof Error && /Refusing symlink|expected regular file/.test(err.message)) {
        throw err;
      }
      // Best-effort .bak sync after primary atomic commit succeeds
    }
  }
}
