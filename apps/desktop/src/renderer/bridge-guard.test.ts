import { describe, expect, it } from 'vitest';
import {
  getBridgeApi,
  resetMockBridgeForTesting,
  validateMountPathClientPreview,
} from './bridge/mock-bridge.js';

describe('validateMountPathClientPreview & getBridgeApi guard', () => {
  it('refuses mock-bridge fallback when preload bridge is missing in production mode', () => {
    expect(() => getBridgeApi({ DEV: false, MODE: 'production' })).toThrow(
      /Preload initialization error/i,
    );
    expect(getBridgeApi({ DEV: false, MODE: 'test' })).toBeTruthy();
    expect(getBridgeApi({ DEV: true, MODE: 'development' })).toBeTruthy();
  });

  it('immediately flags root, $HOME, system directories, and hidden dot-directories', () => {
    expect(validateMountPathClientPreview('/', 'root')).toMatch(/forbidden/i);
    expect(validateMountPathClientPreview('~', 'home')).toMatch(/forbidden/i);
    expect(validateMountPathClientPreview('$HOME', 'home')).toMatch(/forbidden/i);
    expect(validateMountPathClientPreview('/Users/alice', 'alice')).toMatch(/forbidden/i);
    expect(validateMountPathClientPreview('~/.ssh', 'ssh')).toMatch(/dot-directories/i);
    expect(validateMountPathClientPreview('~/.claude', 'claude')).toMatch(/dot-directories/i);
    expect(validateMountPathClientPreview('/Users/alice/.config/nvim', 'nvim')).toMatch(
      /dot-directories/i,
    );
    expect(validateMountPathClientPreview('/Users/alice/Library/Keychains', 'kc')).toMatch(
      /forbidden/i,
    );
    expect(validateMountPathClientPreview('/etc', 'etc')).toMatch(/forbidden/i);
  });

  it('allows clean project paths and detects duplicate aliases or overlapping mounts', () => {
    expect(validateMountPathClientPreview('/Users/alice/work/webapp', 'webapp')).toBeNull();

    const existing = [{ hostPath: '/Users/alice/work/webapp', guestAlias: 'webapp' }];
    expect(
      validateMountPathClientPreview('/Users/alice/work/other', 'webapp', existing),
    ).toMatch(/duplicate/i);
    expect(
      validateMountPathClientPreview('/Users/alice/work/webapp/packages/ui', 'ui', existing),
    ).toMatch(/overlapping/i);
  });

  it('aligns mock-bridge pruneCaches steps[].id with DeckService storage categories', async () => {
    resetMockBridgeForTesting();
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const pruned = await api.pruneCaches({
      electronHttpCache: true,
      mihomoAndScratchCache: true,
      limaDownloadCache: true,
      guestVmCaches: false,
    });
    expect(pruned.steps.map((s) => s.id)).toEqual([
      'electron-cache',
      'mihomo-cache',
      'lima-cache',
      'vm-disk',
    ]);
    expect(pruned.steps.find((s) => s.id === 'vm-disk')?.status).toBe('skipped');
    expect(pruned.steps.find((s) => s.id === 'electron-cache')?.status).toBe('pruned');
  });
});
