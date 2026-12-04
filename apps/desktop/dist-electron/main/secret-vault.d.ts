export interface SafeStorageAdapter {
    isEncryptionAvailable(): boolean;
    encryptString(plainText: string): Buffer;
    decryptString(encrypted: Buffer): string;
}
export interface SecretVaultOptions {
    dataDir: string;
    safeStorage?: SafeStorageAdapter | null;
}
/**
 * Encrypts sensitive strings (proxy credentials, subscription URLs, remote VPS tokens)
 * at rest in `<dataDir>/secrets.enc.json` (`0o600`).
 *
 * Uses Electron `safeStorage` when available, automatically falling back to
 * AES-256-GCM with a local `0o600` random keyfile (`<dataDir>/.vault.key`) when
 * OS keychain encryption is unavailable (e.g. headless Linux CI or unit tests).
 */
export declare class SecretVault {
    private readonly dataDir;
    private readonly vaultFilePath;
    private readonly keyFilePath;
    private readonly safeStorage;
    private records;
    private cachedFallbackKey;
    constructor(options: SecretVaultOptions);
    usingSafeStorage(): boolean;
    hasSecret(secretId: string): boolean;
    putSecret(plaintext: string, existingId?: string): string;
    getSecret(secretId: string): string | null;
    deleteSecret(secretId: string): boolean;
    private getOrCreateFallbackKey;
    private loadFromDisk;
    private persistAtomically;
}
//# sourceMappingURL=secret-vault.d.ts.map