import { describe, expect, it } from 'vitest';
import { IPC_CHANNELS, type ClaudeDeckBridgeApi } from '@claudedeck/shared';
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

  it('maintains 73-method lockstep with ClaudeDeckBridgeApi and stateful behavior across all Wave 2, Claude-Cage Workbench & v0.3.0 methods', async () => {
    resetMockBridgeForTesting();
    const api = getBridgeApi({ DEV: false, MODE: 'test' });

    const expectedMethods: ReadonlyArray<keyof ClaudeDeckBridgeApi> = [
      'listProfiles',
      'createProfile',
      'updateProfile',
      'deleteProfile',
      'cloneProfile',
      'resetProfileIdentity',
      'previewFingerprint',
      'addAuthorizedMount',
      'removeAuthorizedMount',
      'pickProjectDirectory',
      'getProxiesState',
      'importProxyContent',
      'addManualProxy',
      'deleteProxySource',
      'saveProxyChain',
      'deleteProxyChain',
      'probeNodesLatency',
      'verifyProfileEgress',
      'refreshProxySource',
      'updateProxySource',
      'verifyAllProfilesEgress',
      'discoverLocalProxyClients',
      'importLocalProxyClient',
      'getMihomoInstallInfo',
      'installMihomoBinary',
      'updateClaudeAccountMeta',
      'dispatchNextClaudeAccount',
      'handoffAccountSession',
      'startProfileRuntime',
      'stopProfileRuntime',
      'openWorkbenchSurface',
      'openVncPopoutWindow',
      'openHostTerminal',
      'dropFilesToVnc',
      'pasteImageToVnc',
      'listGuestFiles',
      'pullGuestFile',
      'getGuestPackageInfo',
      'upgradeGuestPackages',
      'manageProfileSnapshots',
      'provisionRemoteVps',
      'getRuntimeStatus',
      'getProfileDiagnostics',
      'getHostRuntimeCapabilities',
      'getLimaInstallInfo',
      'installLimaRuntime',
      'prepareLimaBaseVm',
      'openIsolatedWindow',
      'closeIsolatedWindow',
      'tileIsolatedWindows',
      'listIsolatedWindows',
      'listJailedMountDir',
      'readJailedMountFile',
      'runFleetIsolationAudit',
      'manageEgressWatchdog',
      'exportProfilesBackup',
      'importProfilesBackup',
      'readClipboardText',
      'writeClipboardText',
      'readHostClipboardImagePng',
      'getStorageDiagnostics',
      'pruneCaches',
      'getTranslationState',
      'updateTranslationSettings',
      'translateText',
      'getProfileTranslationStream',
      'clearProfileTranslationStream',
      'exportTranslationHistory',
      'controlVncDesktop',
      'checkAppUpdates',
      'installAppUpdate',
      'manageEmbeddedBrowser',
      'manageGuestTerminal',
    ];

    expect(expectedMethods).toHaveLength(73);
    expect(Object.keys(IPC_CHANNELS)).toHaveLength(73);
    for (const methodName of expectedMethods) {
      expect(typeof api[methodName]).toBe('function');
    }

    // 1. Subscription proxy source + updateProxySource + refreshProxySource
    const subSnap = await api.importProxyContent({
      sourceName: 'Primary Sub',
      kind: 'subscription-url',
      contentOrUrl: 'https://sub.example.com/api/v1/subscribe',
      autoRefreshMinutes: 60,
    });
    const subSource = subSnap.sources[0]!;
    expect(subSource.autoRefreshMinutes).toBe(60);
    expect(subSource.subscriptionQuota?.totalBytes).toBeGreaterThan(0);

    const updatedSubSnap = await api.updateProxySource({
      sourceId: subSource.id,
      autoRefreshMinutes: 360,
    });
    expect(updatedSubSnap.sources[0]?.autoRefreshMinutes).toBe(360);

    // 2. Create two profiles & exercise handoffAccountSession
    const pSource = await api.createProfile({
      name: 'Source-Saturated-Acct',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#ef4444',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: subSnap.nodes[0]!.id,
      expectedCountryCode: 'US',
      initialMounts: [
        {
          hostPath: '/workspace-host/handoff-repo',
          guestAlias: 'handoff-repo',
          readOnly: false,
        },
      ],
    });
    const pStandby = await api.createProfile({
      name: 'Standby-Clean-Acct',
      group: 'Prod',
      tags: [],
      notes: '',
      accentColor: '#10b981',
      runtimeMode: 'local-container',
      localeMode: 'en_US',
      proxyMode: 'node',
      proxyTargetId: subSnap.nodes[1]!.id,
      expectedCountryCode: 'SG',
      initialMounts: [],
    });
    await api.updateClaudeAccountMeta({
      profileId: pStandby.id,
      desktopAuthorized: true,
      autoDispatch: true,
      priority: 10,
      telemetrySource: 'web-usage-api',
    });

    const handoffRes = await api.handoffAccountSession({
      sourceProfileId: pSource.id,
      strategy: 'balanced',
      contextSummary: 'Implementing clean-room handoff tests in /workspace/projects/handoff-repo',
      copyAuthorizedMounts: true,
      markSourceRateLimited: true,
      launchTargetSurface: 'isolated-web',
    });
    expect(handoffRes.targetProfileId).toBe(pStandby.id);
    expect(handoffRes.copiedMountCount).toBe(1);
    expect(handoffRes.stagedPromptText).toContain('/workspace/projects/handoff-repo');

    // 3. listGuestFiles + pullGuestFile
    await api.dropFilesToVnc({
      profileId: pSource.id,
      dropX: 200,
      dropY: 160,
      files: [{ name: 'spec.pdf' }],
    });
    const guestFiles = await api.listGuestFiles({ profileId: pSource.id, root: 'downloads' });
    expect(guestFiles.entries.some((e) => e.name === 'spec.pdf')).toBe(true);
    const pulled = await api.pullGuestFile({
      profileId: pSource.id,
      root: 'downloads',
      relativePath: 'spec.pdf',
    });
    expect(pulled.ok).toBe(true);
    expect(pulled.savedFileName).toBe('spec.pdf');

    // 4. getGuestPackageInfo + upgradeGuestPackages
    const pkgBefore = await api.getGuestPackageInfo({
      proxyProfileId: pSource.id,
      checkRemoteLatest: true,
    });
    expect(pkgBefore.proxyRouted).toBe(true);
    const pkgUpgraded = await api.upgradeGuestPackages({
      proxyProfileId: pSource.id,
      upgradeClaudeDesktop: true,
      upgradeClaudeCode: true,
    });
    expect(pkgUpgraded.ok).toBe(true);

    // 5. manageProfileSnapshots (create / list / restore / delete)
    const snapCreated = await api.manageProfileSnapshots({
      action: 'create',
      profileId: pSource.id,
      label: 'Before Refactor',
    });
    expect(snapCreated.snapshots).toHaveLength(1);
    const snapId = snapCreated.snapshots[0]!.snapshotId;
    const snapRestored = await api.manageProfileSnapshots({
      action: 'restore',
      profileId: pSource.id,
      snapshotId: snapId,
    });
    expect(snapRestored.activeAction).toBe('restore');
    const snapDeleted = await api.manageProfileSnapshots({
      action: 'delete',
      profileId: pSource.id,
      snapshotId: snapId,
    });
    expect(snapDeleted.snapshots).toHaveLength(0);

    // 6. provisionRemoteVps (probe-host-key + provision)
    const probed = await api.provisionRemoteVps({
      action: 'probe-host-key',
      host: 'vps.example.net',
      sshPort: 22,
    });
    expect(probed.hostKeySha256).toMatch(/^SHA256:/);
    const provisioned = await api.provisionRemoteVps({
      action: 'provision',
      host: 'vps.example.net',
      sshPort: 22,
      sshUsername: 'root',
      expectedHostKeySha256: probed.hostKeySha256,
      tunnelPort: 8443,
    });
    expect(provisioned.endpointUrl).toBe('wss://vps.example.net:8443/claudedeck');

    // 7. exportTranslationHistory
    await api.translateText({
      profileId: pSource.id,
      text: '请检查 /workspace/projects/handoff-repo/README.md',
      direction: 'input',
      surface: 'claude-code',
    });
    const exportedHist = await api.exportTranslationHistory({
      profileId: pSource.id,
      format: 'markdown',
    });
    expect(exportedHist.matchedCount).toBe(1);
    expect(exportedHist.content).toContain('/workspace/projects/handoff-repo/README.md');

    // 8. checkAppUpdates + installAppUpdate
    const updateBefore = await api.checkAppUpdates({ forceRefresh: true });
    expect(updateBefore.updateAvailable).toBe(true);
    const installRes = await api.installAppUpdate({
      expectedVersion: updateBefore.latestVersion ?? undefined,
      relaunchAfterInstall: false,
    });
    expect(installRes.ok).toBe(true);
    const updateAfter = await api.checkAppUpdates();
    expect(updateAfter.updateAvailable).toBe(false);

    // 9. manageEgressWatchdog (status / probe-now / clear-alerts)
    const wdStatus = await api.manageEgressWatchdog({ action: 'status' });
    expect(wdStatus.running).toBe(true);
    expect(wdStatus.monitoredProfileIds).toContain(pStandby.id);
    const wdProbed = await api.manageEgressWatchdog({ action: 'probe-now' });
    expect(wdProbed.totalSweeps).toBe(1);
    const wdCleared = await api.manageEgressWatchdog({ action: 'clear-alerts' });
    expect(wdCleared.alerts).toHaveLength(0);

    // 10. manageEmbeddedBrowser + onEmbeddedBrowserState + onWorkbenchNavigate
    const navEvents: Array<{ reason: string; targetView: string }> = [];
    const unsubNav = api.onWorkbenchNavigate?.((ev) => {
      navEvents.push({ reason: ev.reason, targetView: ev.targetView });
    });
    const guestTabSnap = await api.manageEmbeddedBrowser({
      action: 'open-tab',
      profileId: pSource.id,
      url: 'https://claude.ai/oauth/authorize',
      activate: true,
      fromGuestRedirect: true,
      redirectSource: 'claude-code',
    });
    expect(guestTabSnap.tabs).toHaveLength(1);
    expect(guestTabSnap.unreadRedirectCount).toBe(1);
    expect(navEvents[0]).toEqual({ reason: 'guest-open-url', targetView: 'browser' });

    const oauthCallbackSnap = await api.manageEmbeddedBrowser({
      action: 'navigate',
      profileId: pSource.id,
      tabId: guestTabSnap.tabs[0]!.tabId,
      navAction: 'goto',
      url: 'http://127.0.0.1:54545/callback?code=mock_auth_code',
    });
    expect(oauthCallbackSnap.lastOAuthEvent?.ok).toBe(true);
    expect(oauthCallbackSnap.lastOAuthEvent?.targetView).toBe('claude-code');
    expect(navEvents[1]).toEqual({
      reason: 'oauth-callback-complete',
      targetView: 'claude-code',
    });

    const readSnap = await api.manageEmbeddedBrowser({
      action: 'mark-read',
      profileId: pSource.id,
    });
    expect(readSnap.unreadRedirectCount).toBe(0);
    expect(readSnap.tabs[0]?.loadError).toBeNull();
    expect(readSnap.tabs[0]?.zoomFactor).toBe(1);
    expect(readSnap.downloads).toEqual([]);
    expect(readSnap.findState).toBeNull();

    // 10b. v0.3.0 EmbeddedBrowser power actions: find-in-page, stop-find-in-page, set-zoom, downloads
    const findSnap = await api.manageEmbeddedBrowser({
      action: 'find-in-page',
      profileId: pSource.id,
      tabId: readSnap.tabs[0]!.tabId,
      findQuery: 'Claude',
    });
    expect(findSnap.findState).toEqual({
      active: true,
      query: 'Claude',
      activeMatchOrdinal: 1,
      matches: 3,
    });
    const findNextSnap = await api.manageEmbeddedBrowser({
      action: 'find-in-page',
      profileId: pSource.id,
      tabId: readSnap.tabs[0]!.tabId,
      findQuery: 'Claude',
      findForward: true,
      findNext: true,
    });
    expect(findNextSnap.findState?.activeMatchOrdinal).toBe(2);
    const stopFindSnap = await api.manageEmbeddedBrowser({
      action: 'stop-find-in-page',
      profileId: pSource.id,
      tabId: readSnap.tabs[0]!.tabId,
    });
    expect(stopFindSnap.findState).toBeNull();

    const zoomedInSnap = await api.manageEmbeddedBrowser({
      action: 'set-zoom',
      profileId: pSource.id,
      tabId: readSnap.tabs[0]!.tabId,
      zoomDelta: 'in',
    });
    expect(zoomedInSnap.tabs[0]?.zoomFactor).toBeGreaterThan(1);
    const zoomedResetSnap = await api.manageEmbeddedBrowser({
      action: 'set-zoom',
      profileId: pSource.id,
      tabId: readSnap.tabs[0]!.tabId,
      zoomDelta: 'reset',
    });
    expect(zoomedResetSnap.tabs[0]?.zoomFactor).toBe(1);

    const revealedSnap = await api.manageEmbeddedBrowser({
      action: 'reveal-download',
      profileId: pSource.id,
      downloadId: 'dl_mock_1',
    });
    expect(revealedSnap.downloads).toEqual([]);
    const pushedSnap = await api.manageEmbeddedBrowser({
      action: 'push-download-to-vm',
      profileId: pSource.id,
      downloadId: 'dl_mock_1',
    });
    expect(pushedSnap.downloads).toEqual([]);
    const clearedDownloadsSnap = await api.manageEmbeddedBrowser({
      action: 'clear-downloads',
      profileId: pSource.id,
    });
    expect(clearedDownloadsSnap.downloads).toEqual([]);
    unsubNav?.();

    // 10c. v0.3.0 Host clipboard PNG & VNC image paste + Egress reputation/serviceMatrix + domainExitOverrides
    const clipImg = await api.readHostClipboardImagePng();
    expect(clipImg).toEqual({
      hasImage: false,
      pngBase64: null,
      width: 0,
      height: 0,
      byteLength: 0,
    });
    const pasteRes = await api.pasteImageToVnc({
      profileId: pSource.id,
      pngBase64: 'iVBORw0KGgo=',
      width: 320,
      height: 200,
    });
    expect(pasteRes).toEqual({
      ok: true,
      method: 'xclip-image',
      width: 320,
      height: 200,
      detail: 'Preview sandbox clipboard PNG staged',
    });

    const egressWithMatrix = await api.verifyProfileEgress(pStandby.id);
    expect(egressWithMatrix.ok).toBe(true);
    expect(egressWithMatrix.ispOrg).toBeTruthy();
    expect(egressWithMatrix.ipClass).toBe('residential-isp');
    expect(egressWithMatrix.reputationRisk).toBe('low');
    expect(egressWithMatrix.serviceMatrix?.claudeWeb.status).toBe('ok');
    expect(egressWithMatrix.serviceMatrix?.stripeCheckout.status).toBe('ok');

    const withOverride = await api.updateProfile({
      id: pSource.id,
      domainExitOverrides: [
        {
          id: 'stripe-checkout',
          label: 'Stripe 支付专用出口',
          domainSuffixes: ['stripe.com', 'stripe.network', 'stripecdn.com'],
          targetMode: 'node',
          targetId: subSnap.nodes[1]!.id,
          enabled: true,
        },
      ],
    });
    expect(withOverride.proxy.domainExitOverrides).toHaveLength(1);
    expect(withOverride.proxy.domainExitOverrides[0]?.domainSuffixes).toEqual([
      'stripe.com',
      'stripe.network',
      'stripecdn.com',
    ]);

    // 11. manageGuestTerminal + onGuestTerminalEvent
    await api.startProfileRuntime(pSource.id);
    const termOutputs: string[] = [];
    const unsubTerm = api.onGuestTerminalEvent?.((ev) => {
      if (ev.kind === 'data' && ev.data) {
        termOutputs.push(ev.data);
      }
    });
    const openedTerm = await api.manageGuestTerminal({
      action: 'open',
      profileId: pSource.id,
      cols: 120,
      rows: 32,
    });
    expect(openedTerm.running).toBe(true);
    expect(openedTerm.sessionId).toMatch(/^pty_/);
    await api.manageGuestTerminal({
      action: 'write',
      profileId: pSource.id,
      sessionId: openedTerm.sessionId ?? undefined,
      data: 'claude\r',
    });
    expect(termOutputs.join('')).toContain('Claude Code Clean-Room CLI');
    const closedTerm = await api.manageGuestTerminal({
      action: 'close',
      profileId: pSource.id,
    });
    expect(closedTerm.running).toBe(false);
    unsubTerm?.();
  });
});
