import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  SecretVault,
  filterLegacySecretsEnvelopeForDarwin,
  type SafeStorageAdapter,
} from './secret-vault.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'claudedeck-vault-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('SecretVault', () => {
  it('encrypts secrets at rest with AES-256-GCM fallback and 0o600 permissions without leaking plaintext', () => {
    const dataDir = makeTempDir();
    const vault = new SecretVault({ dataDir });
    expect(vault.usingSafeStorage()).toBe(false);

    const sensitiveToken = 'super-secret-proxy-password-998877';
    const secretId = vault.putSecret(sensitiveToken);
    expect(secretId).toMatch(/^sec_/);

    const rawDisk = fs.readFileSync(path.join(dataDir, 'secrets.enc.json'), 'utf8');
    expect(rawDisk).not.toContain(sensitiveToken);

    const vaultStat = fs.statSync(path.join(dataDir, 'secrets.enc.json'));
    const keyStat = fs.statSync(path.join(dataDir, '.vault.key'));
    expect(vaultStat.mode & 0o777).toBe(0o600);
    expect(keyStat.mode & 0o777).toBe(0o600);

    // Reload from disk in a fresh SecretVault instance
    const reloaded = new SecretVault({ dataDir });
    expect(reloaded.getSecret(secretId)).toBe(sensitiveToken);

    // Update existing secret ID and delete
    reloaded.putSecret('rotated-token-value', secretId);
    expect(reloaded.getSecret(secretId)).toBe('rotated-token-value');
    expect(reloaded.deleteSecret(secretId)).toBe(true);
    expect(reloaded.getSecret(secretId)).toBeNull();
  });

  it('uses Electron safeStorage adapter when encryption is available', () => {
    const dataDir = makeTempDir();
    const mockSafeStorage: SafeStorageAdapter = {
      isEncryptionAvailable: () => true,
      encryptString: (plainText: string) =>
        Buffer.from(`OS_KEYCHAIN:${Buffer.from(plainText, 'utf8').toString('hex')}`, 'utf8'),
      decryptString: (encrypted: Buffer) => {
        const str = encrypted.toString('utf8');
        if (!str.startsWith('OS_KEYCHAIN:')) {
          throw new Error('Invalid mock keychain payload');
        }
        return Buffer.from(str.slice('OS_KEYCHAIN:'.length), 'hex').toString('utf8');
      },
    };

    const vault = new SecretVault({ dataDir, safeStorage: mockSafeStorage });
    expect(vault.usingSafeStorage()).toBe(true);

    const id = vault.putSecret('wss-pin-token-xyz');
    expect(fs.existsSync(path.join(dataDir, '.vault.key'))).toBe(false);

    const rawDisk = fs.readFileSync(path.join(dataDir, 'secrets.enc.json'), 'utf8');
    expect(rawDisk).toContain('"scheme": "safe-storage"');
    expect(rawDisk).not.toContain('wss-pin-token-xyz');

    expect(vault.getSecret(id)).toBe('wss-pin-token-xyz');
  });

  it('guards Object.prototype property names so getSecret("toString") returns null without throwing TypeError', () => {
    const dataDir = makeTempDir();
    const vault = new SecretVault({ dataDir });
    vault.putSecret('real-secret');

    for (const protoKey of ['toString', 'valueOf', 'constructor', '__proto__', 'hasOwnProperty']) {
      expect(vault.hasSecret(protoKey)).toBe(false);
      expect(vault.getSecret(protoKey)).toBeNull();
      expect(vault.deleteSecret(protoKey)).toBe(false);
    }

    const reloaded = new SecretVault({ dataDir });
    expect(reloaded.getSecret('toString')).toBeNull();
    expect(reloaded.hasSecret('constructor')).toBe(false);
  });

  it('fails closed on corrupted or truncated .vault.key without overwriting the keyfile', () => {
    const dataDir = makeTempDir();
    const keyPath = path.join(dataDir, '.vault.key');
    const truncatedBytes = Buffer.from('corrupt-short-key', 'utf8');
    fs.writeFileSync(keyPath, truncatedBytes, { mode: 0o600 });

    const vault = new SecretVault({ dataDir });
    expect(() => vault.putSecret('should-fail-closed')).toThrow(/Corrupted fallback vault key/i);

    // Keyfile on disk MUST NOT be overwritten
    const afterBytes = fs.readFileSync(keyPath);
    expect(afterBytes.equals(truncatedBytes)).toBe(true);
    expect(fs.existsSync(path.join(dataDir, 'secrets.enc.json'))).toBe(false);

    // Also test oversized (> 32 bytes) corrupted keyfile
    const oversizedBytes = Buffer.alloc(64, 0xaa);
    fs.writeFileSync(keyPath, oversizedBytes, { mode: 0o600 });
    expect(() => vault.putSecret('should-also-fail')).toThrow(/Corrupted fallback vault key/i);
    expect(fs.readFileSync(keyPath).equals(oversizedBytes)).toBe(true);
  });

  it('detects AES-GCM ciphertext tampering, cross-secretId AAD swap tampering, and still decrypts legacy v1 records', () => {
    const dataDir = makeTempDir();
    const vault = new SecretVault({ dataDir });
    const idA = vault.putSecret('secret-alpha-111');
    const idB = vault.putSecret('secret-beta-222');

    const vaultPath = path.join(dataDir, 'secrets.enc.json');
    const originalRaw = fs.readFileSync(vaultPath, 'utf8');
    const parsed = JSON.parse(originalRaw) as {
      version: 1;
      records: Record<
        string,
        {
          scheme: 'aes-256-gcm';
          v?: number;
          aadBound?: boolean;
          iv: string;
          tag: string;
          payload: string;
          updatedAt: string;
        }
      >;
    };

    expect(parsed.records[idA]?.v).toBe(2);
    expect(parsed.records[idA]?.aadBound).toBe(true);

    // 1. Ciphertext byte flip MUST fail GCM authentication
    const tamperedCt = structuredClone(parsed);
    const ctBuf = Buffer.from(tamperedCt.records[idA]!.payload, 'base64');
    ctBuf[0] = ctBuf[0]! ^ 0xff;
    tamperedCt.records[idA]!.payload = ctBuf.toString('base64');
    fs.writeFileSync(vaultPath, JSON.stringify(tamperedCt, null, 2), 'utf8');
    const reloadedCt = new SecretVault({ dataDir });
    expect(() => reloadedCt.getSecret(idA)).toThrow();

    // 2. Cross-secretId record swap (putting idA's ciphertext under idB) MUST fail AAD check
    const swapped = structuredClone(parsed);
    swapped.records[idB] = structuredClone(parsed.records[idA]!);
    fs.writeFileSync(vaultPath, JSON.stringify(swapped, null, 2), 'utf8');
    const reloadedSwapped = new SecretVault({ dataDir });
    expect(() => reloadedSwapped.getSecret(idB)).toThrow();

    // 3. Stripping v/aadBound metadata from a v2 record under idB STILL fails GCM auth
    const downgraded = structuredClone(swapped);
    delete downgraded.records[idB]!.v;
    delete downgraded.records[idB]!.aadBound;
    fs.writeFileSync(vaultPath, JSON.stringify(downgraded, null, 2), 'utf8');
    const reloadedDowngraded = new SecretVault({ dataDir });
    expect(() => reloadedDowngraded.getSecret(idB)).toThrow();

    // 4. Legacy v1 record (encrypted without AAD, no v/aadBound field) still decrypts cleanly
    const key = fs.readFileSync(path.join(dataDir, '.vault.key'));
    const legacyIv = crypto.randomBytes(12);
    const legacyCipher = crypto.createCipheriv('aes-256-gcm', key, legacyIv);
    const legacyCt = Buffer.concat([
      legacyCipher.update('legacy-v1-plaintext', 'utf8'),
      legacyCipher.final(),
    ]);
    const legacyTag = legacyCipher.getAuthTag();

    const withLegacy = structuredClone(parsed);
    withLegacy.records.sec_legacy_v1 = {
      scheme: 'aes-256-gcm',
      iv: legacyIv.toString('base64'),
      tag: legacyTag.toString('base64'),
      payload: legacyCt.toString('base64'),
      updatedAt: new Date().toISOString(),
    };
    fs.writeFileSync(vaultPath, JSON.stringify(withLegacy, null, 2), 'utf8');
    const reloadedLegacy = new SecretVault({ dataDir });
    expect(reloadedLegacy.getSecret('sec_legacy_v1')).toBe('legacy-v1-plaintext');
    expect(reloadedLegacy.getSecret(idA)).toBe('secret-alpha-111');
  });

  it('falls back cleanly when safeStorage is unavailable or throws, and fails closed reading safe-storage records without keychain', () => {
    const dataDir = makeTempDir();

    // 1. Unavailable / throwing safeStorage falls back to AES-256-GCM
    const throwingSafeStorage: SafeStorageAdapter = {
      isEncryptionAvailable: () => {
        throw new Error('Keyring daemon offline');
      },
      encryptString: () => {
        throw new Error('Should not be called');
      },
      decryptString: () => {
        throw new Error('Should not be called');
      },
    };
    const fallbackVault = new SecretVault({ dataDir, safeStorage: throwingSafeStorage });
    expect(fallbackVault.usingSafeStorage()).toBe(false);
    const fallbackId = fallbackVault.putSecret('fallback-secret-token');
    expect(fallbackVault.getSecret(fallbackId)).toBe('fallback-secret-token');

    // 2. Record encrypted with safeStorage fails closed when reloaded without safeStorage
    const keychainDir = makeTempDir();
    const workingSafeStorage: SafeStorageAdapter = {
      isEncryptionAvailable: () => true,
      encryptString: (text: string) => Buffer.from(text, 'utf8'),
      decryptString: (buf: Buffer) => buf.toString('utf8'),
    };
    const kcVault = new SecretVault({ dataDir: keychainDir, safeStorage: workingSafeStorage });
    const kcId = kcVault.putSecret('keychain-only-secret');

    const unavailableSafeStorage: SafeStorageAdapter = {
      isEncryptionAvailable: () => false,
      encryptString: () => Buffer.alloc(0),
      decryptString: () => '',
    };
    const lockedVault = new SecretVault({
      dataDir: keychainDir,
      safeStorage: unavailableSafeStorage,
    });
    expect(() => lockedVault.getSecret(kcId)).toThrow(/safeStorage keychain/i);

    // 3. Record encrypted under a different OS keychain key fails closed with actionable guidance
    const wrongKeySafeStorage: SafeStorageAdapter = {
      isEncryptionAvailable: () => true,
      encryptString: (text: string) => Buffer.from(text, 'utf8'),
      decryptString: () => {
        throw new Error('Error while decrypting the ciphertext provided to safeStorage.decryptString.');
      },
    };
    const mismatchedVault = new SecretVault({
      dataDir: keychainDir,
      safeStorage: wrongKeySafeStorage,
    });
    expect(() => mismatchedVault.getSecret(kcId)).toThrow(
      /Failed to decrypt secret.*safeStorage keychain.*re-import/i,
    );
  });

  it('calls fsyncSync on atomic keyfile and vault envelope writes and leaves zero temp files', () => {
    const dataDir = makeTempDir();
    const fsyncSpy = vi.spyOn(fs, 'fsyncSync');

    const vault = new SecretVault({ dataDir });
    const secretId = vault.putSecret('durable-vault-secret');
    // 1 fsync for .vault.key + 1 fsync for secrets.enc.json
    expect(fsyncSpy.mock.calls.length).toBeGreaterThanOrEqual(2);

    const callsAfterPut = fsyncSpy.mock.calls.length;
    expect(vault.deleteSecret(secretId)).toBe(true);
    expect(fsyncSpy.mock.calls.length).toBeGreaterThan(callsAfterPut);

    const entries = fs.readdirSync(dataDir);
    expect(entries.some((name) => name.endsWith('.tmp'))).toBe(false);
  });

  it('throws on missing .vault.key during getSecret() without creating or overwriting .vault.key, rejects truncated GCM tags/IVs, and filters darwin safe-storage legacy records', () => {
    const dataDir = makeTempDir();
    const vault = new SecretVault({ dataDir });
    const secretId = vault.putSecret('immutable-secret-payload');

    // Remove .vault.key to simulate missing keyfile while secrets.enc.json still exists
    const keyPath = path.join(dataDir, '.vault.key');
    const savedKey = fs.readFileSync(keyPath);
    fs.rmSync(keyPath);
    expect(fs.existsSync(keyPath)).toBe(false);

    const missingKeyVault = new SecretVault({ dataDir });
    expect(() => missingKeyVault.getSecret(secretId)).toThrow(/Missing fallback vault key/i);
    // CRITICAL: getSecret() MUST NOT create a new random .vault.key on read!
    expect(fs.existsSync(keyPath)).toBe(false);

    // Restore original .vault.key and verify secret still decrypts
    fs.writeFileSync(keyPath, savedKey, { mode: 0o600 });
    const restoredVault = new SecretVault({ dataDir });
    expect(restoredVault.getSecret(secretId)).toBe('immutable-secret-payload');

    // Truncated GCM auth tags (e.g. 4-byte / 12-byte) and non-12-byte IVs MUST fail closed
    const vaultPath = path.join(dataDir, 'secrets.enc.json');
    const baseEnvelope = JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as {
      version: 1;
      records: Record<
        string,
        {
          scheme: 'aes-256-gcm';
          v?: number;
          aadBound?: boolean;
          iv: string;
          tag: string;
          payload: string;
          updatedAt: string;
        }
      >;
    };

    const truncatedTagEnvelope = structuredClone(baseEnvelope);
    const fullTag = Buffer.from(truncatedTagEnvelope.records[secretId]!.tag, 'base64');
    truncatedTagEnvelope.records[secretId]!.tag = fullTag.subarray(0, 4).toString('base64');
    fs.writeFileSync(vaultPath, JSON.stringify(truncatedTagEnvelope, null, 2), 'utf8');
    expect(() => new SecretVault({ dataDir }).getSecret(secretId)).toThrow(
      /Invalid AES-256-GCM auth tag length/i,
    );

    const badIvEnvelope = structuredClone(baseEnvelope);
    badIvEnvelope.records[secretId]!.iv = crypto.randomBytes(8).toString('base64');
    fs.writeFileSync(vaultPath, JSON.stringify(badIvEnvelope, null, 2), 'utf8');
    expect(() => new SecretVault({ dataDir }).getSecret(secretId)).toThrow(
      /Invalid AES-256-GCM IV length/i,
    );

    // Zero-Keychain darwin migration filter strips safe-storage records while preserving aes-256-gcm records
    const mixedLegacyJson = JSON.stringify({
      version: 1,
      records: {
        [secretId]: baseEnvelope.records[secretId],
        sec_legacy_keychain: {
          scheme: 'safe-storage',
          payload: Buffer.from('keychain-blob').toString('base64'),
          updatedAt: new Date().toISOString(),
        },
      },
    });
    const filteredDarwinJson = filterLegacySecretsEnvelopeForDarwin(mixedLegacyJson);
    expect(filteredDarwinJson).not.toContain('safe-storage');
    expect(filteredDarwinJson).not.toContain('sec_legacy_keychain');
    expect(filteredDarwinJson).toContain(secretId);

    const migratedDarwinDir = makeTempDir();
    fs.writeFileSync(path.join(migratedDarwinDir, '.vault.key'), savedKey, { mode: 0o600 });
    fs.writeFileSync(path.join(migratedDarwinDir, 'secrets.enc.json'), filteredDarwinJson, {
      mode: 0o600,
    });
    const migratedDarwinVault = new SecretVault({ dataDir: migratedDarwinDir, safeStorage: null });
    expect(migratedDarwinVault.getSecret('sec_legacy_keychain')).toBeNull();
    expect(migratedDarwinVault.getSecret(secretId)).toBe('immutable-secret-payload');
  });

  it('recovers when primary secrets.enc.json is corrupt and .bak is valid, but throws fail-closed when both primary and .bak are corrupt', () => {
    const dataDir = makeTempDir();
    const vault = new SecretVault({ dataDir, safeStorage: null });
    const id = vault.putSecret('critical-api-key');

    const primaryPath = path.join(dataDir, 'secrets.enc.json');
    const bakPath = path.join(dataDir, 'secrets.enc.json.bak');

    // 1. Corrupt primary while .bak remains valid -> recovers cleanly
    fs.writeFileSync(primaryPath, '{corrupted-primary-json', { mode: 0o600 });
    const recovered = new SecretVault({ dataDir, safeStorage: null });
    expect(recovered.getSecret(id)).toBe('critical-api-key');

    // 2. Corrupt BOTH primary and .bak -> MUST throw fail-closed instead of resetting records to {}
    fs.writeFileSync(primaryPath, '{corrupted-primary-json', { mode: 0o600 });
    fs.writeFileSync(bakPath, '{"version":1,"records":"not-an-object"}', { mode: 0o600 });
    expect(() => new SecretVault({ dataDir, safeStorage: null })).toThrow(/Fail-closed/i);

    // 3. Corrupt primary with missing .bak -> ALSO throws fail-closed
    fs.rmSync(bakPath, { force: true });
    expect(() => new SecretVault({ dataDir, safeStorage: null })).toThrow(/Fail-closed/i);
  });

  it('rejects symbolic links on dataDir, secrets.enc.json, and secrets.enc.json.bak via lstatSync + O_NOFOLLOW', () => {
    if (process.platform === 'win32') {
      return;
    }
    const parent = makeTempDir();
    const victimFile = path.join(parent, 'victim.json');
    fs.writeFileSync(victimFile, '{"secret":"do-not-touch"}', { mode: 0o600 });

    // 1. Symlink dataDir
    const realDir = path.join(parent, 'real-vault-dir');
    fs.mkdirSync(realDir, { mode: 0o700 });
    const linkDir = path.join(parent, 'link-vault-dir');
    fs.symlinkSync(realDir, linkDir);
    expect(() => new SecretVault({ dataDir: linkDir })).toThrow(
      /Refusing symlink SecretVault dataDir/i,
    );

    // 2. Symlink secrets.enc.json
    const dirWithLinkPrimary = path.join(parent, 'vault-link-primary');
    fs.mkdirSync(dirWithLinkPrimary, { mode: 0o700 });
    fs.symlinkSync(victimFile, path.join(dirWithLinkPrimary, 'secrets.enc.json'));
    expect(() => new SecretVault({ dataDir: dirWithLinkPrimary })).toThrow(
      /Refusing symlink secrets\.enc\.json/i,
    );
    expect(fs.readFileSync(victimFile, 'utf8')).toBe('{"secret":"do-not-touch"}');

    // 3. Symlink secrets.enc.json.bak (both on startup and on putSecret)
    const dirWithLinkBak = path.join(parent, 'vault-link-bak');
    const liveVault = new SecretVault({ dataDir: dirWithLinkBak });
    liveVault.putSecret('initial');
    fs.rmSync(path.join(dirWithLinkBak, 'secrets.enc.json.bak'));
    fs.symlinkSync(victimFile, path.join(dirWithLinkBak, 'secrets.enc.json.bak'));

    expect(() => liveVault.putSecret('second')).toThrow(
      /Refusing symlink secrets\.enc\.json\.bak/i,
    );
    expect(() => new SecretVault({ dataDir: dirWithLinkBak })).toThrow(
      /Refusing symlink secrets\.enc\.json\.bak/i,
    );
    expect(fs.readFileSync(victimFile, 'utf8')).toBe('{"secret":"do-not-touch"}');
  });
});
