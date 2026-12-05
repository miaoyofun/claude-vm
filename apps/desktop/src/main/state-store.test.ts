import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import { ProfileSchema, type Profile } from '@claudedeck/shared';
import { DeckStateStore } from './state-store.js';

const tempDirs: string[] = [];

function makeTempParent(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'claudedeck-state-store-test-'));
  tempDirs.push(dir);
  return dir;
}

function makeProfile(overrides: { name?: string; status?: Profile['status']; mixedPort?: number; dnsPort?: number } = {}): Profile {
  const nowIso = new Date().toISOString();
  return ProfileSchema.parse({
    id: crypto.randomUUID(),
    name: overrides.name ?? 'Store-Test-Profile',
    group: 'Default',
    tags: [],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: 'preview-sandbox',
    fingerprint: generateFingerprint(),
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp: '198.51.100.10',
      resolvedCountryCode: 'US',
      resolvedCity: 'San Jose',
      resolvedAsn: 'AS15169',
      resolvedTimezone: 'America/Los_Angeles',
      resolvedLocale: 'en_US.UTF-8',
      resolvedBrowserLang: 'en-US',
      lastVerifiedAt: nowIso,
    },
    proxy: {
      mode: 'node',
      targetId: null,
      expectedCountryCode: 'US',
      dedicatedMixedPort: overrides.mixedPort ?? 24100,
      dedicatedDnsPort: overrides.dnsPort ?? 34100,
    },
    authorizedMounts: [],
    remoteVps: null,
    claudeAccount: {
      email: null,
      plan: null,
      desktopAuthorized: false,
      codeAuthorized: false,
      autoDispatch: false,
    },
    status: overrides.status ?? 'stopped',
    lastError: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('DeckStateStore', () => {
  it('enforces 0o700 directory permissions and 0o600 state.json file permissions', () => {
    const parent = makeTempParent();
    const dataDir = path.join(parent, 'isolated-data');

    const store = new DeckStateStore({ dataDir });
    expect(store.getState().profiles).toEqual([]);

    const dirStat = fs.statSync(dataDir);
    const fileStat = fs.statSync(path.join(dataDir, 'state.json'));
    expect(dirStat.mode & 0o777).toBe(0o700);
    expect(fileStat.mode & 0o777).toBe(0o600);
  });

  it('rolls back cleanly in memory and on disk when mutator throws or produces invalid Zod schema', () => {
    const dataDir = path.join(makeTempParent(), 'rollback-data');
    const store = new DeckStateStore({ dataDir });
    const initialProfile = makeProfile({ name: 'Baseline-Profile' });

    store.mutate((draft) => {
      draft.profiles.push(initialProfile);
    });
    const diskBefore = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');

    // 1. Mutator modifies draft then throws -> neither in-memory state nor disk changes
    expect(() =>
      store.mutate((draft) => {
        draft.profiles[0]!.name = 'Mutated-Before-Throw';
        draft.profiles.push(makeProfile({ name: 'Should-Not-Persist', mixedPort: 24101, dnsPort: 34101 }));
        throw new Error('Simulated mutator failure');
      }),
    ).toThrow(/Simulated mutator failure/i);

    expect(store.getState().profiles).toHaveLength(1);
    expect(store.getState().profiles[0]!.name).toBe('Baseline-Profile');
    expect(fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8')).toBe(diskBefore);

    // 2. Mutator writes schema-invalid field -> Zod rejects and leaves memory & disk intact
    expect(() =>
      store.mutate((draft) => {
        draft.profiles[0]!.accentColor = 'not-a-hex-color';
      }),
    ).toThrow();

    expect(store.getState().profiles).toHaveLength(1);
    expect(store.getState().profiles[0]!.accentColor).toBe('#6366f1');
    expect(fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8')).toBe(diskBefore);
  });

  it('recovers all transient profile statuses to stopped on cold start while preserving stopped and error', () => {
    const dataDir = path.join(makeTempParent(), 'cold-start-data');
    const store1 = new DeckStateStore({ dataDir });

    const transientStatuses: Array<Profile['status']> = [
      'running',
      'provisioning',
      'verifying_egress',
      'stopping',
    ];
    const profiles: Profile[] = [
      ...transientStatuses.map((status, idx) =>
        makeProfile({
          name: `Transient-${status}`,
          status,
          mixedPort: 24100 + idx,
          dnsPort: 34100 + idx,
        }),
      ),
      makeProfile({ name: 'Stable-Stopped', status: 'stopped', mixedPort: 24110, dnsPort: 34110 }),
      makeProfile({ name: 'Stable-Error', status: 'error', mixedPort: 24111, dnsPort: 34111 }),
    ];

    store1.save({
      version: 1,
      profiles,
      proxySources: [],
      proxyNodes: [],
      proxyChains: [],
    });

    // Cold reload must reset all 4 transient statuses to 'stopped' and keep 'error' intact
    const store2 = new DeckStateStore({ dataDir });
    const loaded = store2.getState().profiles;
    expect(loaded).toHaveLength(6);

    for (const status of transientStatuses) {
      const match = loaded.find((p) => p.name === `Transient-${status}`);
      expect(match?.status).toBe('stopped');
    }
    expect(loaded.find((p) => p.name === 'Stable-Stopped')?.status).toBe('stopped');
    expect(loaded.find((p) => p.name === 'Stable-Error')?.status).toBe('error');

    // Disk file itself must also be rewritten with sanitized statuses
    const persistedJson = JSON.parse(fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8')) as {
      profiles: Profile[];
    };
    for (const status of transientStatuses) {
      const match = persistedJson.profiles.find((p) => p.name === `Transient-${status}`);
      expect(match?.status).toBe('stopped');
    }
  });

  it('fails closed on corrupt JSON or invalid persisted schema without silently overwriting state.json', () => {
    const dataDir = path.join(makeTempParent(), 'corrupt-data');
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const statePath = path.join(dataDir, 'state.json');

    // 1. Corrupt JSON syntax
    const corruptContent = '{"version":1,"profiles":[{broken json';
    fs.writeFileSync(statePath, corruptContent, { mode: 0o600 });
    expect(() => new DeckStateStore({ dataDir })).toThrow();
    expect(fs.readFileSync(statePath, 'utf8')).toBe(corruptContent);

    // 2. Valid JSON but invalid Zod profile schema
    const badSchemaContent = JSON.stringify({
      version: 1,
      profiles: [{ id: 'not-a-uuid', name: '' }],
      proxySources: [],
      proxyNodes: [],
      proxyChains: [],
    });
    fs.writeFileSync(statePath, badSchemaContent, { mode: 0o600 });
    expect(() => new DeckStateStore({ dataDir })).toThrow();
    expect(fs.readFileSync(statePath, 'utf8')).toBe(badSchemaContent);
  });
});
