import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SecretVault, type SafeStorageAdapter } from './secret-vault.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'claudedeck-vault-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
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
});
