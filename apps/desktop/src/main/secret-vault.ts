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
      if (
        value &&
        typeof value === 'object' &&
        !Array.isArray(value) &&
        (value as { scheme?: unknown }).scheme === 'aes-256-gcm'
      ) {
        retained[key] = value as StoredSecretRecordAesGcm;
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
 * at rest in `<dataDir>/secrets.enc.json` (`0o600`).
 *
 * Uses Electron `safeStorage` when available, automatically falling back to
 * AES-256-GCM with a local `0o600` random keyfile (`<dataDir>/.vault.key`) when
 * OS keychain encryption is unavailable (e.g. headless Linux CI or unit tests).
 */
export class SecretVault {
  private readonly dataDir: string;
  private readonly vaultFilePath: string;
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
    this.keyFilePath = path.join(this.dataDir, '.vault.key');
    this.safeStorage = options.safeStorage ?? null;

    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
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

    if (this.usingSafeStorage() && this.safeStorage) {
      const encrypted = this.safeStorage.encryptString(plaintext);
      this.records[id] = {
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

      this.records[id] = {
        scheme: 'aes-256-gcm',
        v: 2,
        aadBound: true,
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        payload: ciphertext.toString('base64'),
        updatedAt,
      };
    }

    this.persistAtomically();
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
    delete this.records[secretId];
    this.persistAtomically();
    return true;
  }

  private readExistingFallbackKey(): Buffer {
    if (this.cachedFallbackKey) {
      return this.cachedFallbackKey;
    }

    if (!fs.existsSync(this.keyFilePath)) {
      throw new Error(
        `Missing fallback vault key at "${this.keyFilePath}": cannot decrypt AES-256-GCM secret without existing keyfile.`,
      );
    }

    const raw = fs.readFileSync(this.keyFilePath);
    if (raw.length !== 32) {
      throw new Error(
        `Corrupted fallback vault key at "${this.keyFilePath}": expected 32 bytes, found ${raw.length} bytes. Refusing to overwrite existing keyfile.`,
      );
    }
    this.cachedFallbackKey = raw;
    return raw;
  }

  private getOrCreateFallbackKey(): Buffer {
    if (this.cachedFallbackKey) {
      return this.cachedFallbackKey;
    }

    if (fs.existsSync(this.keyFilePath)) {
      return this.readExistingFallbackKey();
    }

    const freshKey = crypto.randomBytes(32);
    this.writeAtomicWithFsync(this.keyFilePath, freshKey);
    this.cachedFallbackKey = freshKey;
    return freshKey;
  }

  private loadFromDisk(): void {
    const cleanRecords = Object.create(null) as Record<string, StoredSecretRecord>;
    if (!fs.existsSync(this.vaultFilePath)) {
      this.records = cleanRecords;
      return;
    }
    const raw = fs.readFileSync(this.vaultFilePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<SecretsEnvelopeFile>;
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
        cleanRecords[key] = value;
      }
    }
    this.records = cleanRecords;
  }

  private writeAtomicWithFsync(targetPath: string, data: string | Buffer): void {
    const tmpPath = `${targetPath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    let fd: number | null = null;
    try {
      fd = fs.openSync(tmpPath, 'w', 0o600);
      if (typeof data === 'string') {
        fs.writeFileSync(fd, data, 'utf8');
      } else {
        fs.writeFileSync(fd, data);
      }
      fs.fchmodSync(fd, 0o600);
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      fs.chmodSync(tmpPath, 0o600);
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

  private persistAtomically(): void {
    const envelope: SecretsEnvelopeFile = {
      version: 1,
      records: this.records,
    };
    const serialized = `${JSON.stringify(envelope, null, 2)}\n`;
    this.writeAtomicWithFsync(this.vaultFilePath, serialized);
  }
}
