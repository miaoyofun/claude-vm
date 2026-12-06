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

  it('preserves fenced code blocks, inline code, /workspace/projects paths, and --flags in translateText and appends stream blocks', async () => {
    resetMockBridgeForTesting();
    const api = getBridgeApi({ DEV: false, MODE: 'test' });
    const profileId = '11111111-2222-4333-8444-555555555555';

    const zhPrompt = [
      '请检查 /workspace/projects/acme-web/src/index.ts 并运行 `pnpm test --filter ui` 以及 --max-warnings=0：',
      '```ts',
      'const endpoint = "/workspace/projects/acme-web/config.json";',
      'export const flag = "--strict";',
      '```',
    ].join('\n');

    const inputRes = await api.translateText({
      profileId,
      text: zhPrompt,
      direction: 'input',
      surface: 'claude-code',
    });

    expect(inputRes.translated).toBe(true);
    expect(inputRes.skipped).toBe(false);
    expect(inputRes.protectedCount).toBeGreaterThanOrEqual(4);
    expect(inputRes.text).toContain('/workspace/projects/acme-web/src/index.ts');
    expect(inputRes.text).toContain('`pnpm test --filter ui`');
    expect(inputRes.text).toContain('--max-warnings=0');
    expect(inputRes.text).toContain(
      '```ts\nconst endpoint = "/workspace/projects/acme-web/config.json";\nexport const flag = "--strict";\n```',
    );
    expect(inputRes.text).not.toContain('请检查');

    // Pure ASCII on 'input' is skipped without corrupting text
    const asciiSkip = await api.translateText({
      profileId,
      text: 'Refactor /workspace/projects/acme-web/src/index.ts with --strict',
      direction: 'input',
      surface: 'claude-code',
    });
    expect(asciiSkip.skipped).toBe(true);
    expect(asciiSkip.translated).toBe(false);
    expect(asciiSkip.text).toBe('Refactor /workspace/projects/acme-web/src/index.ts with --strict');

    // English output -> zh-CN preserves code/paths/flags
    const outputRes = await api.translateText({
      profileId,
      text: 'Analyzed /workspace/projects/acme-web/src/index.ts with --strict and `vitest run`.\n\nAll unit tests passed.',
      direction: 'output',
      surface: 'claude-code',
    });
    expect(outputRes.translated).toBe(true);
    expect(outputRes.skipped).toBe(false);
    expect(outputRes.text).toContain('/workspace/projects/acme-web/src/index.ts');
    expect(outputRes.text).toContain('--strict');
    expect(outputRes.text).toContain('`vitest run`');
    expect(outputRes.text).toMatch(/[\u3400-\u9FFF]/);

    // Pure Chinese on 'output' is skipped
    const zhSkip = await api.translateText({
      profileId,
      text: '构建已完成，文件位于 /workspace/projects/acme-web/dist',
      direction: 'output',
      surface: 'claude-code',
    });
    expect(zhSkip.skipped).toBe(true);
    expect(zhSkip.translated).toBe(false);

    const streamSnap = await api.getProfileTranslationStream(profileId);
    expect(streamSnap.blocks).toHaveLength(4);
    expect(streamSnap.blocks[0]?.status).toBe('done');
    expect(streamSnap.blocks[1]?.status).toBe('skipped');

    await api.clearProfileTranslationStream(profileId, true);
    const clearedSnap = await api.getProfileTranslationStream(profileId);
    expect(clearedSnap.blocks).toHaveLength(0);
  });

  it('tracks secretPresence booleans accurately in updateTranslationSettings', async () => {
    resetMockBridgeForTesting();
    const api = getBridgeApi({ DEV: false, MODE: 'test' });

    const initial = await api.getTranslationState();
    expect(initial.coreInfo.source).toBe('bundled-fallback');
    expect(initial.coreInfo.displayPath).toBe('translator-core/core/index.mjs');
    expect(initial.secretPresence).toEqual({
      hasDeepseekApiKey: false,
      hasDeeplApiKey: false,
      hasAzureApiKey: false,
      hasOllamaApiKey: false,
    });

    const withKeys = await api.updateTranslationSettings({
      engine: 'deepseek',
      deepseekModel: 'deepseek-reasoner',
      deepseekApiKey: 'sk-test-deepseek-secret-key',
      azureApiKey: 'az-test-key',
      customChannels: [
        {
          id: 'corp-gw',
          name: 'Corp Gateway',
          apiHost: 'https://llm.example.com/v1',
          model: 'qwen-plus',
          hasApiKey: false,
        },
      ],
      customChannelApiKeys: { 'corp-gw': 'sk-corp-secret' },
    });

    expect(withKeys.settings.engine).toBe('deepseek');
    expect(withKeys.settings.deepseekModel).toBe('deepseek-reasoner');
    expect(withKeys.secretPresence.hasDeepseekApiKey).toBe(true);
    expect(withKeys.secretPresence.hasAzureApiKey).toBe(true);
    expect(withKeys.secretPresence.hasDeeplApiKey).toBe(false);
    expect(withKeys.settings.customChannels[0]?.hasApiKey).toBe(true);

    // Clearing via empty string or null resets booleans to false
    const cleared = await api.updateTranslationSettings({
      deepseekApiKey: '',
      azureApiKey: null,
      customChannelApiKeys: { 'corp-gw': null },
    });
    expect(cleared.secretPresence.hasDeepseekApiKey).toBe(false);
    expect(cleared.secretPresence.hasAzureApiKey).toBe(false);
    expect(cleared.settings.customChannels[0]?.hasApiKey).toBe(false);
  });

  it('verifies running profile state in openHostTerminal and returns redacted launcher metadata', async () => {
    resetMockBridgeForTesting();
    const api = getBridgeApi({ DEV: false, MODE: 'test' });

    await expect(
      api.openHostTerminal('99999999-9999-4999-8999-999999999999'),
    ).rejects.toThrow(/not found/i);

    const proxies = await api.importProxyContent({
      sourceName: 'Terminal Test Pool',
      kind: 'uri-list',
      contentOrUrl: 'socks5://u:p@us-sjc.isp.example.net:1080#US-Exit',
    });
    const prof = await api.createProfile({
      name: 'CLI-Launch-Profile',
      group: 'Dev',
      tags: [],
      notes: '',
      accentColor: '#0ea5e9',
      runtimeMode: 'local-vm',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: proxies.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [],
    });

    await expect(api.openHostTerminal(prof.id)).rejects.toThrow(/not running/i);

    await api.startProfileRuntime(prof.id);
    const termRes = await api.openHostTerminal(prof.id);
    expect(termRes).toEqual({
      profileId: prof.id,
      launched: true,
      launcherPath: `~/Library/Application Support/Claude-VM/claude-vm-data/runtimes/${prof.id}/launch-claude-code.command`,
      commandPreview: expect.stringContaining('claude'),
    });
  });
});
