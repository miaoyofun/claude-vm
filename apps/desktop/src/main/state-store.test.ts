import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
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
  vi.restoreAllMocks();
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

  it('uses fsyncSync, writes 0o600 state.json.bak, auto-recovers from state.json.bak on corrupt state.json, and resets activeSessionCount on cold start', () => {
    const dataDir = path.join(makeTempParent(), 'resilient-bak-data');
    const fsyncSpy = vi.spyOn(fs, 'fsyncSync');

    const store1 = new DeckStateStore({ dataDir });
    const pStoppedWithStaleSession = makeProfile({
      name: 'Stopped-Stale-Session',
      status: 'stopped',
      mixedPort: 24100,
      dnsPort: 34100,
    });
    pStoppedWithStaleSession.claudeAccount.activeSessionCount = 2;

    const pErrorWithStaleSession = makeProfile({
      name: 'Error-Stale-Session',
      status: 'error',
      mixedPort: 24101,
      dnsPort: 34101,
    });
    pErrorWithStaleSession.claudeAccount.activeSessionCount = 1;

    store1.mutate((draft) => {
      draft.profiles.push(pStoppedWithStaleSession, pErrorWithStaleSession);
    });

    expect(fsyncSpy).toHaveBeenCalled();
    const statePath = path.join(dataDir, 'state.json');
    const bakPath = path.join(dataDir, 'state.json.bak');
    expect(fs.existsSync(bakPath)).toBe(true);
    expect(fs.statSync(bakPath).mode & 0o777).toBe(0o600);
    expect(fs.readdirSync(dataDir).some((f) => f.endsWith('.tmp'))).toBe(false);

    // 1. Corrupt state.json with truncated JSON -> automatically recovers from state.json.bak AND resets activeSessionCount to 0
    fs.writeFileSync(statePath, '{"version":1,"profiles":[{truncated-crash', { mode: 0o600 });
    const recoveredFromSyntaxCrash = new DeckStateStore({ dataDir });
    const recoveredProfiles1 = recoveredFromSyntaxCrash.getState().profiles;
    expect(recoveredProfiles1).toHaveLength(2);
    expect(recoveredProfiles1.find((p) => p.name === 'Stopped-Stale-Session')?.status).toBe('stopped');
    expect(recoveredProfiles1.find((p) => p.name === 'Error-Stale-Session')?.status).toBe('error');
    expect(recoveredProfiles1.every((p) => p.claudeAccount.activeSessionCount === 0)).toBe(true);

    // Repaired state.json on disk must now be valid 0o600 JSON with activeSessionCount === 0
    expect(fs.statSync(statePath).mode & 0o777).toBe(0o600);
    const repairedDisk = JSON.parse(fs.readFileSync(statePath, 'utf8')) as { profiles: Profile[] };
    expect(repairedDisk.profiles).toHaveLength(2);
    expect(repairedDisk.profiles.every((p) => p.claudeAccount.activeSessionCount === 0)).toBe(true);

    // 2. Corrupt state.json with schema-invalid profile -> also recovers from state.json.bak
    fs.writeFileSync(
      statePath,
      JSON.stringify({ version: 1, profiles: [{ id: 'bad', name: '' }] }),
      { mode: 0o600 },
    );
    const recoveredFromSchemaCorruption = new DeckStateStore({ dataDir });
    expect(recoveredFromSchemaCorruption.getState().profiles).toHaveLength(2);

    // 3. If BOTH state.json and state.json.bak are corrupt -> fails closed without overwriting state.json
    const unrecoverableRaw = '{unrecoverable-primary';
    fs.writeFileSync(statePath, unrecoverableRaw, { mode: 0o600 });
    fs.writeFileSync(bakPath, '{unrecoverable-backup', { mode: 0o600 });
    expect(() => new DeckStateStore({ dataDir })).toThrow();
    expect(fs.readFileSync(statePath, 'utf8')).toBe(unrecoverableRaw);
  });

  it('loads legacy state.json without translationSettings seamlessly with defaults and persists custom translationSettings', () => {
    const dataDir = path.join(makeTempParent(), 'legacy-translation-state');
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const statePath = path.join(dataDir, 'state.json');

    // Legacy state.json on disk lacking translationSettings
    fs.writeFileSync(
      statePath,
      JSON.stringify(
        {
          version: 1,
          profiles: [],
          proxySources: [],
          proxyNodes: [],
          proxyChains: [],
        },
        null,
        2,
      ),
      { mode: 0o600 },
    );

    const store = new DeckStateStore({ dataDir });
    const loaded = store.getState();
    expect(loaded.translationSettings).toBeDefined();
    expect(loaded.translationSettings?.enabled).toBe(true);
    expect(loaded.translationSettings?.engine).toBe('google');
    expect(loaded.translationSettings?.isolatedSidePanelOpen).toBe(true);

    store.mutate((draft) => {
      draft.translationSettings = {
        ...draft.translationSettings!,
        engine: 'deepseek',
        autoSendAfterTranslate: true,
        glossaryText: 'Claude Code => Claude Code',
      };
    });

    const reloaded = new DeckStateStore({ dataDir });
    expect(reloaded.getState().translationSettings?.engine).toBe('deepseek');
    expect(reloaded.getState().translationSettings?.autoSendAfterTranslate).toBe(true);
    expect(reloaded.getState().translationSettings?.glossaryText).toBe('Claude Code => Claude Code');
  });

  it('rejects symbolic links on dataDir, state.json, and state.json.bak fail-closed without touching symlink targets', () => {
    if (process.platform === 'win32') {
      return;
    }
    const parent = makeTempParent();
    const victimFile = path.join(parent, 'victim-outside.json');
    fs.writeFileSync(victimFile, '{"untouched":true}', { mode: 0o600 });

    // 1. Symlink dataDir
    const realTargetDir = path.join(parent, 'real-dir');
    fs.mkdirSync(realTargetDir, { mode: 0o700 });
    const symlinkDataDir = path.join(parent, 'symlink-data-dir');
    fs.symlinkSync(realTargetDir, symlinkDataDir);
    expect(() => new DeckStateStore({ dataDir: symlinkDataDir })).toThrow(
      /Refusing symbolic link dataDir/i,
    );

    // 2. Symlink state.json
    const dirWithSymlinkState = path.join(parent, 'dir-symlink-state');
    fs.mkdirSync(dirWithSymlinkState, { mode: 0o700 });
    fs.symlinkSync(victimFile, path.join(dirWithSymlinkState, 'state.json'));
    expect(() => new DeckStateStore({ dataDir: dirWithSymlinkState })).toThrow(
      /Refusing symbolic link for state\.json/i,
    );
    expect(fs.readFileSync(victimFile, 'utf8')).toBe('{"untouched":true}');

    // 3. Symlink state.json.bak (both on startup and on subsequent mutate)
    const dirWithSymlinkBak = path.join(parent, 'dir-symlink-bak');
    const cleanStore = new DeckStateStore({ dataDir: dirWithSymlinkBak });
    fs.rmSync(path.join(dirWithSymlinkBak, 'state.json.bak'));
    fs.symlinkSync(victimFile, path.join(dirWithSymlinkBak, 'state.json.bak'));

    expect(() =>
      cleanStore.mutate((draft) => {
        draft.profiles.push(makeProfile({ name: 'Should-Reject-Bak-Symlink' }));
      }),
    ).toThrow(/Refusing symbolic link for state\.json\.bak/i);
    expect(() => new DeckStateStore({ dataDir: dirWithSymlinkBak })).toThrow(
      /Refusing symbolic link for state\.json\.bak/i,
    );
    expect(fs.readFileSync(victimFile, 'utf8')).toBe('{"untouched":true}');
  });
});
