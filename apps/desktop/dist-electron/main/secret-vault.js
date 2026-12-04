import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
/**
 * Encrypts sensitive strings (proxy credentials, subscription URLs, remote VPS tokens)
 * at rest in `<dataDir>/secrets.enc.json` (`0o600`).
 *
 * Uses Electron `safeStorage` when available, automatically falling back to
 * AES-256-GCM with a local `0o600` random keyfile (`<dataDir>/.vault.key`) when
 * OS keychain encryption is unavailable (e.g. headless Linux CI or unit tests).
 */
export class SecretVault {
    dataDir;
    vaultFilePath;
    keyFilePath;
    safeStorage;
    records = {};
    cachedFallbackKey = null;
    constructor(options) {
        this.dataDir = path.resolve(options.dataDir);
        this.vaultFilePath = path.join(this.dataDir, 'secrets.enc.json');
        this.keyFilePath = path.join(this.dataDir, '.vault.key');
        this.safeStorage = options.safeStorage ?? null;
        fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
        this.loadFromDisk();
    }
    usingSafeStorage() {
        try {
            return Boolean(this.safeStorage?.isEncryptionAvailable());
        }
        catch {
            return false;
        }
    }
    hasSecret(secretId) {
        return Object.prototype.hasOwnProperty.call(this.records, secretId);
    }
    putSecret(plaintext, existingId) {
        const id = existingId && existingId.trim().length > 0 ? existingId : `sec_${crypto.randomUUID()}`;
        const updatedAt = new Date().toISOString();
        if (this.usingSafeStorage() && this.safeStorage) {
            const encrypted = this.safeStorage.encryptString(plaintext);
            this.records[id] = {
                scheme: 'safe-storage',
                payload: encrypted.toString('base64'),
                updatedAt,
            };
        }
        else {
            const key = this.getOrCreateFallbackKey();
            const iv = crypto.randomBytes(12);
            const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
            const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
            const tag = cipher.getAuthTag();
            this.records[id] = {
                scheme: 'aes-256-gcm',
                iv: iv.toString('base64'),
                tag: tag.toString('base64'),
                payload: ciphertext.toString('base64'),
                updatedAt,
            };
        }
        this.persistAtomically();
        return id;
    }
    getSecret(secretId) {
        const record = this.records[secretId];
        if (!record) {
            return null;
        }
        if (record.scheme === 'safe-storage') {
            if (!this.safeStorage || !this.usingSafeStorage()) {
                throw new Error(`Secret "${secretId}" requires OS safeStorage keychain which is currently unavailable.`);
            }
            const buf = Buffer.from(record.payload, 'base64');
            return this.safeStorage.decryptString(buf);
        }
        const key = this.getOrCreateFallbackKey();
        const iv = Buffer.from(record.iv, 'base64');
        const tag = Buffer.from(record.tag, 'base64');
        const ciphertext = Buffer.from(record.payload, 'base64');
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(tag);
        const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        return decrypted.toString('utf8');
    }
    deleteSecret(secretId) {
        if (!this.hasSecret(secretId)) {
            return false;
        }
        delete this.records[secretId];
        this.persistAtomically();
        return true;
    }
    getOrCreateFallbackKey() {
        if (this.cachedFallbackKey) {
            return this.cachedFallbackKey;
        }
        if (fs.existsSync(this.keyFilePath)) {
            const raw = fs.readFileSync(this.keyFilePath);
            if (raw.length === 32) {
                this.cachedFallbackKey = raw;
                return raw;
            }
        }
        const freshKey = crypto.randomBytes(32);
        const tmpKeyPath = `${this.keyFilePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
        fs.writeFileSync(tmpKeyPath, freshKey, { mode: 0o600 });
        fs.chmodSync(tmpKeyPath, 0o600);
        fs.renameSync(tmpKeyPath, this.keyFilePath);
        this.cachedFallbackKey = freshKey;
        return freshKey;
    }
    loadFromDisk() {
        if (!fs.existsSync(this.vaultFilePath)) {
            this.records = {};
            return;
        }
        const raw = fs.readFileSync(this.vaultFilePath, 'utf8');
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && parsed.records && typeof parsed.records === 'object') {
            this.records = { ...parsed.records };
        }
        else {
            this.records = {};
        }
    }
    persistAtomically() {
        const envelope = {
            version: 1,
            records: this.records,
        };
        const serialized = `${JSON.stringify(envelope, null, 2)}\n`;
        const tmpPath = `${this.vaultFilePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
        fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
        fs.chmodSync(tmpPath, 0o600);
        fs.renameSync(tmpPath, this.vaultFilePath);
    }
}
//# sourceMappingURL=secret-vault.js.map