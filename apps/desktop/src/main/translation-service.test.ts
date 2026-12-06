import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { IpcMainInvokeEvent } from 'electron';
import { TRANSLATOR_PROXY_NOT_READY_MESSAGE } from '@claudedeck/proxy-core';
import { SecretVault } from './secret-vault.js';
import { DeckStateStore } from './state-store.js';
import {
  PersistentTranslationUsageStore,
  TRANSLATION_SECRET_IDS,
  TranslationService,
} from './translation-service.js';
import {
  ISOLATED_TRANSLATOR_CHANNELS,
  isAllowedClaudeAiTranslatorOrigin,
  registerIsolatedTranslatorIpcHandlers,
  type IpcMainHandleLike,
  type IsolatedTranslatorWindowResolver,
} from './translator-ipc.js';

const tempDirs: string[] = [];
const openServers: http.Server[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'claudedeck-translation-svc-test-'));
  tempDirs.push(dir);
  return dir;
}

async function listenEphemeral(server: http.Server): Promise<number> {
  openServers.push(server);
  return new Promise<number>((resolve, reject) => {
    server.once('error', reject);
    server.listen({ host: '127.0.0.1', port: 0 }, () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Expected AddressInfo'));
        return;
      }
      resolve(addr.port);
    });
  });
}

afterEach(async () => {
  while (openServers.length > 0) {
    const srv = openServers.pop();
    if (srv) {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('TranslationService & Isolated Translator IPC', () => {
  it('stores translation API keys exclusively in SecretVault, preserves on undefined, deletes on empty/null, and cleans up removed custom channels', async () => {
    const dataDir = makeTempDir();
    const store = new DeckStateStore({ dataDir });
    const vault = new SecretVault({ dataDir, safeStorage: null });
    const reasons: string[] = [];

    const service = new TranslationService({
      dataDir,
      store,
      vault,
      resolveProfileMixedPort: () => null,
      allowHostAutoDiscovery: false,
      onStateChanged: (reason) => reasons.push(reason),
    });

    try {
      const initial = await service.getState();
      expect(initial.coreInfo.source).toBe('bundled-fallback');
      expect(initial.coreInfo.displayPath).not.toContain(os.userInfo().username);
      expect(initial.secretPresence).toEqual({
        hasDeepseekApiKey: false,
        hasDeeplApiKey: false,
        hasAzureApiKey: false,
        hasOllamaApiKey: false,
      });

      const updated = await service.updateSettings({
        engine: 'channel:corp-llm',
        deepseekApiKey: 'sk-deepseek-secret-key-111',
        deeplApiKey: 'deepl-secret-key-222',
        azureApiKey: 'azure-secret-key-333',
        ollamaApiKey: 'ollama-secret-key-444',
        glossaryText: 'Claude-VM => Claude-VM',
        customChannels: [
          {
            id: 'corp-llm',
            name: 'Corp Gateway',
            apiHost: 'https://llm.corp.example/v1',
            model: 'gpt-4o-mini',
            hasApiKey: false,
          },
        ],
        customChannelApiKeys: {
          'corp-llm': 'sk-corp-channel-secret-555',
        },
      });

      expect(updated.secretPresence).toEqual({
        hasDeepseekApiKey: true,
        hasDeeplApiKey: true,
        hasAzureApiKey: true,
        hasOllamaApiKey: true,
      });
      expect(updated.settings.customChannels[0]?.hasApiKey).toBe(true);
      expect(reasons).toContain('translation-settings-updated');

      // Deterministic IDs in SecretVault
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.DEEPSEEK)).toBe('sk-deepseek-secret-key-111');
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.DEEPL)).toBe('deepl-secret-key-222');
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.AZURE)).toBe('azure-secret-key-333');
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.OLLAMA)).toBe('ollama-secret-key-444');
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.channelApiKey('corp-llm'))).toBe(
        'sk-corp-channel-secret-555',
      );

      // ZERO secrets in state.json!
      const rawStateJson = fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8');
      expect(rawStateJson).not.toContain('sk-deepseek-secret-key-111');
      expect(rawStateJson).not.toContain('deepl-secret-key-222');
      expect(rawStateJson).not.toContain('azure-secret-key-333');
      expect(rawStateJson).not.toContain('ollama-secret-key-444');
      expect(rawStateJson).not.toContain('sk-corp-channel-secret-555');

      // Omitting keys preserves them; passing "" or null deletes them
      const afterPartial = await service.updateSettings({
        autoSendAfterTranslate: true,
        deeplApiKey: '',
        azureApiKey: null,
      });
      expect(afterPartial.secretPresence).toEqual({
        hasDeepseekApiKey: true,
        hasDeeplApiKey: false,
        hasAzureApiKey: false,
        hasOllamaApiKey: true,
      });
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.DEEPSEEK)).toBe('sk-deepseek-secret-key-111');
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.DEEPL)).toBeNull();
      expect(vault.getSecret(TRANSLATION_SECRET_IDS.AZURE)).toBeNull();

      // Removing custom channel deletes its orphaned SecretVault secret
      const afterRemoveChannel = await service.updateSettings({
        engine: 'google',
        customChannels: [],
      });
      expect(afterRemoveChannel.settings.customChannels).toEqual([]);
      expect(vault.hasSecret(TRANSLATION_SECRET_IDS.channelApiKey('corp-llm'))).toBe(false);
    } finally {
      service.dispose();
    }
  });

  it('auto-discovers safe host external core when available and falls back to bundled-fallback when disabled', async () => {
    const dataDir = makeTempDir();
    const store = new DeckStateStore({ dataDir });
    const vault = new SecretVault({ dataDir, safeStorage: null });

    const autoService = new TranslationService({
      dataDir,
      store,
      vault,
      resolveProfileMixedPort: () => null,
      allowHostAutoDiscovery: true,
    });
    try {
      const snap = await autoService.getState();
      expect(['external-dynamic', 'bundled-fallback']).toContain(snap.coreInfo.source);
      expect(snap.coreInfo.displayPath.startsWith('~') || !snap.coreInfo.displayPath.includes(os.homedir())).toBe(true);
    } finally {
      autoService.dispose();
    }
  });

  it('fails closed when profile proxy is not ready, routes cloud AI via dedicated proxy port, supports local loopback Ollama, persists 0o600 usage counters, and caps stream buffer at 80 blocks', async () => {
    const dataDir = makeTempDir();
    const store = new DeckStateStore({ dataDir });
    const vault = new SecretVault({ dataDir, safeStorage: null });
    const profileA = crypto.randomUUID();
    const profileUnbound = crypto.randomUUID();

    // 1. Local mock Ollama server on 127.0.0.1:<ollamaPort>
    let ollamaHits = 0;
    const ollamaServer = http.createServer((req, res) => {
      ollamaHits += 1;
      let body = '';
      req.on('data', (chunk: Buffer) => {
        body += chunk.toString('utf8');
      });
      req.on('end', () => {
        const parsed = JSON.parse(body) as { messages?: Array<{ content?: string }> };
        const userMsg = parsed.messages?.[parsed.messages.length - 1]?.content ?? '';
        // Core sends JSON batch [{ id: 0, text: "..." }]
        const idMatches = Array.from(userMsg.matchAll(/"id"\s*:\s*(\d+)/g)).map((m) =>
          Number(m[1]),
        );
        const ids = idMatches.length > 0 ? idMatches : [0];
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify(
                    ids.map((id) => ({
                      id,
                      translation: '本地模型译文 [[T0]]',
                    })),
                  ),
                },
              },
            ],
          }),
        );
      });
    });
    const ollamaPort = await listenEphemeral(ollamaServer);

    // 2. Local HTTP forward proxy simulating profileA's dedicated Mihomo mixedPort
    let proxyHits = 0;
    let observedAuthHeader = '';
    const proxyServer = http.createServer((req, res) => {
      proxyHits += 1;
      observedAuthHeader = String(req.headers.authorization ?? '');
      let body = '';
      req.on('data', (chunk: Buffer) => {
        body += chunk.toString('utf8');
      });
      req.on('end', () => {
        const parsed = JSON.parse(body) as { messages?: Array<{ content?: string }> };
        const userMsg = parsed.messages?.[parsed.messages.length - 1]?.content ?? '';
        const itemsMatch = /\[\s*\{[\s\S]*\}\s*\]/.exec(userMsg);
        const items = itemsMatch
          ? (JSON.parse(itemsMatch[0]) as Array<{ id: number; text: string }>)
          : [{ id: 0, text: '' }];
        const translations = items.map((item) => ({
          id: item.id,
          translation: item.text
            .replace('你好世界', 'Hello World')
            .replace('First paragraph.', '第一段。')
            .replace('Second paragraph.', '第二段。')
            .replace('Active tail text', '活动尾部译文'),
        }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify(translations),
                },
              },
            ],
          }),
        );
      });
    });
    const mixedPort = await listenEphemeral(proxyServer);

    const stateChanges: string[] = [];
    const service = new TranslationService({
      dataDir,
      store,
      vault,
      resolveProfileMixedPort: (id) => (id === profileA ? mixedPort : null),
      allowHostAutoDiscovery: false,
      allowPrivateTestUpstream: true,
      streamDebounceMs: 25,
      onStateChanged: (reason) => stateChanges.push(reason),
    });

    try {
      await service.updateSettings({
        engine: 'deepseek',
        deepseekApiHost: 'http://cloud-ai.example.test/v1',
        deepseekApiKey: 'sk-proxy-routed-secret',
        ollamaApiHost: `http://127.0.0.1:${ollamaPort}/v1`,
        allowLocalOllama: true,
      });

      // Unbound profile MUST fail closed on cloud engine and record error block
      await expect(
        service.translateText({
          profileId: profileUnbound,
          text: '你好世界',
          direction: 'input',
          surface: 'manual',
        }),
      ).rejects.toThrow(TRANSLATOR_PROXY_NOT_READY_MESSAGE);
      const unboundStream = service.getProfileStream(profileUnbound);
      expect(unboundStream.blocks).toHaveLength(1);
      expect(unboundStream.blocks[0]?.status).toBe('error');
      expect(unboundStream.blocks[0]?.error).toContain(TRANSLATOR_PROXY_NOT_READY_MESSAGE);

      // Unbound profile CAN use local loopback Ollama when allowLocalOllama === true
      const ollamaRes = await service.translateText({
        profileId: profileUnbound,
        text: '请检查 `/workspace/projects/app/index.ts` 文件',
        direction: 'input',
        surface: 'claude-code',
        engine: 'ollama',
      });
      expect(ollamaHits).toBe(1);
      expect(ollamaRes.translated).toBe(true);
      expect(ollamaRes.text).toContain('/workspace/projects/app/index.ts');

      // When allowLocalOllama === false, local Ollama is blocked fail-closed when unbound
      await service.updateSettings({ allowLocalOllama: false });
      await expect(
        service.translateText({
          profileId: profileUnbound,
          text: '测试禁用回环',
          direction: 'input',
          surface: 'manual',
          engine: 'ollama',
        }),
      ).rejects.toThrow();

      // Bound profileA routes cloud AI requests through mixedPort with decrypted SecretVault key & code protection
      const cloudRes = await service.translateText({
        profileId: profileA,
        text: '你好世界 `--max-warnings=0`',
        direction: 'input',
        surface: 'isolated-web',
      });
      expect(proxyHits).toBe(1);
      expect(observedAuthHeader).toBe('Bearer sk-proxy-routed-secret');
      expect(cloudRes.translated).toBe(true);
      expect(cloudRes.text).toBe('Hello World `--max-warnings=0`');
      expect(cloudRes.protectedCount).toBeGreaterThanOrEqual(1);

      // Daily usage persisted to 0o600 translation-usage.json and survives fresh service reload
      const usagePath = path.join(dataDir, 'translation-usage.json');
      expect(fs.existsSync(usagePath)).toBe(true);
      if (process.platform !== 'win32') {
        expect(fs.statSync(usagePath).mode & 0o777).toBe(0o600);
      }
      const snapAfterTranslate = await service.getState();
      expect(snapAfterTranslate.usage.dailyAi.characters).toBeGreaterThan(0);

      const reloadedService = new TranslationService({
        dataDir,
        store,
        vault,
        resolveProfileMixedPort: () => mixedPort,
        allowHostAutoDiscovery: false,
      });
      try {
        const reloadedState = await reloadedService.getState();
        expect(reloadedState.usage.dailyAi.characters).toBe(
          snapAfterTranslate.usage.dailyAi.characters,
        );
      } finally {
        reloadedService.dispose();
      }

      // Direction toggles: disabling inputEnabled skips input translation without hitting proxy
      const hitsBeforeSkip = proxyHits;
      await service.updateSettings({ inputEnabled: false });
      const skippedInput = await service.translateText({
        profileId: profileA,
        text: '这段话不会发送',
        direction: 'input',
        surface: 'manual',
      });
      expect(skippedInput.skipped).toBe(true);
      expect(skippedInput.translated).toBe(false);
      expect(proxyHits).toBe(hitsBeforeSkip);
      await service.updateSettings({ inputEnabled: true });

      // Incremental streaming: completed paragraphs translate once, active tail debounces, final chunk resolves 'done'
      const proxyHitsBeforeStream = proxyHits;
      const streamSnap1 = await service.pushIncrementalStream({
        profileId: profileA,
        surface: 'isolated-web',
        streamKey: 'turn-1',
        fullText: 'First paragraph.\n\nActive tail text',
        isStreaming: true,
      });
      const streamBlock1 = streamSnap1.blocks.find(
        (b) => b.id === 'stream:isolated-web:turn-1',
      );
      expect(streamBlock1?.status).toBe('translating');
      expect(streamBlock1?.translatedText).toContain('第一段。');

      // Wait for debounce tail resolution
      await new Promise((r) => setTimeout(r, 70));
      const streamSnapDebounced = service.getProfileStream(profileA);
      const debouncedBlock = streamSnapDebounced.blocks.find(
        (b) => b.id === 'stream:isolated-web:turn-1',
      );
      expect(debouncedBlock?.translatedText).toContain('活动尾部译文');
      expect(stateChanges.some((s) => s.startsWith('translation-stream:'))).toBe(true);

      // Finalize stream -> First paragraph hits cache and is NOT re-translated
      const hitsBeforeFinal = proxyHits;
      const streamSnapFinal = await service.pushIncrementalStream({
        profileId: profileA,
        surface: 'isolated-web',
        streamKey: 'turn-1',
        fullText: 'First paragraph.\n\nSecond paragraph.',
        isStreaming: false,
      });
      const finalBlock = streamSnapFinal.blocks.find(
        (b) => b.id === 'stream:isolated-web:turn-1',
      );
      expect(finalBlock?.status).toBe('done');
      expect(finalBlock?.translatedText).toBe('第一段。\n\n第二段。');
      expect(proxyHits - hitsBeforeFinal).toBe(1);
      expect(proxyHits).toBeGreaterThan(proxyHitsBeforeStream);

      // Cap stream buffer at 80 blocks
      for (let i = 0; i < 90; i += 1) {
        await service.translateText({
          profileId: profileA,
          text: '12345', // pure digits skipped locally, zero network calls, recorded in stream buffer
          direction: 'input',
          surface: 'manual',
        });
      }
      expect(service.getProfileStream(profileA).blocks).toHaveLength(80);

      service.clearProfileStream(profileA, true);
      expect(service.getProfileStream(profileA).blocks).toEqual([]);
    } finally {
      service.dispose();
    }

    // Symlink at translation-usage.json MUST be rejected fail-closed
    if (process.platform !== 'win32') {
      const symlinkTestDir = makeTempDir();
      const outsideTarget = path.join(makeTempDir(), 'outside.json');
      fs.writeFileSync(outsideTarget, '{}', { mode: 0o600 });
      fs.symlinkSync(outsideTarget, path.join(symlinkTestDir, 'translation-usage.json'));
      expect(() => new PersistentTranslationUsageStore(symlinkTestDir)).toThrow(
        /Refusing symbolic link for translation-usage\.json/i,
      );
    }
  });

  it('enforces strict claude.ai sender verification and minimal DTO redaction in registerIsolatedTranslatorIpcHandlers', async () => {
    expect(isAllowedClaudeAiTranslatorOrigin('https://claude.ai/new')).toBe(true);
    expect(isAllowedClaudeAiTranslatorOrigin('https://www.claude.ai/chat/abc')).toBe(true);
    expect(isAllowedClaudeAiTranslatorOrigin('http://claude.ai/new')).toBe(false);
    expect(isAllowedClaudeAiTranslatorOrigin('https://claude.ai:8443/new')).toBe(false);
    expect(isAllowedClaudeAiTranslatorOrigin('https://user:pw@claude.ai/new')).toBe(false);
    expect(isAllowedClaudeAiTranslatorOrigin('https://evilclaude.ai/new')).toBe(false);
    expect(isAllowedClaudeAiTranslatorOrigin('https://claude.ai.evil.example/new')).toBe(false);
    expect(isAllowedClaudeAiTranslatorOrigin('data:text/html,<h1>self-test</h1>')).toBe(false);

    const registeredHandlers = new Map<
      string,
      (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown
    >();
    const mockIpcMain: IpcMainHandleLike = {
      handle(channel, listener) {
        registeredHandlers.set(channel, listener);
      },
    };

    const resolvedProfileId = crypto.randomUUID();
    const spoofedProfileId = crypto.randomUUID();
    const validFrame = { url: 'https://claude.ai/chat/1' };
    const ipCheckFrame = { url: 'https://api.ipify.org/' };
    const thirdPartySubframe = { url: 'https://challenges.cloudflare.com/turnstile' };

    const resolver: IsolatedTranslatorWindowResolver = {
      resolveIsolatedSenderFrame(frame) {
        if (frame === validFrame || frame === thirdPartySubframe) {
          return { profileId: resolvedProfileId, currentUrl: 'https://claude.ai/chat/1' };
        }
        if (frame === ipCheckFrame) {
          return { profileId: resolvedProfileId, currentUrl: 'https://api.ipify.org/' };
        }
        return null;
      },
    };

    let capturedTranslateProfileId = '';
    let capturedStreamProfileId = '';

    registerIsolatedTranslatorIpcHandlers(
      {
        async getTranslationState() {
          return {
            settings: {
              enabled: true,
              inputEnabled: true,
              outputEnabled: false,
              engine: 'deepseek',
              autoSendAfterTranslate: true,
              isolatedSidePanelOpen: true,
              allowLocalOllama: true,
              deepseekApiHost: 'https://api.deepseek.com',
              deepseekModel: 'deepseek-chat',
              deepseekCustomPrompt: 'secret-prompt',
              ollamaApiHost: 'http://127.0.0.1:11434/v1',
              ollamaModel: 'qwen2.5:7b',
              deeplApiHost: '',
              azureRegion: '',
              azureMonthlyCharLimit: 1800000,
              dailyUsageEnabled: true,
              dailyCharLimit: 200000,
              dailyTokenLimit: 100000,
              glossaryText: 'private glossary',
              customChannels: [],
              externalCorePath: '/Users/secret/core.mjs',
            },
            secretPresence: {
              hasDeepseekApiKey: true,
              hasDeeplApiKey: false,
              hasAzureApiKey: false,
              hasOllamaApiKey: false,
            },
            coreInfo: {
              source: 'external-dynamic',
              displayPath: '~/Documents/deepseek-translator/core/index.mjs',
              loadedAt: new Date().toISOString(),
            },
            usage: {
              dailyAi: { date: '2026-12-06', characters: 100, tokens: 50 },
              monthlyAzure: { month: '2026-12', characters: 0 },
            },
          };
        },
        async translateText(input) {
          capturedTranslateProfileId = input.profileId;
          return {
            text: 'Translated English text',
            originalText: input.text,
            translated: true,
            skipped: false,
            protectedCount: 0,
            engine: 'deepseek',
            direction: 'input',
            warnings: [],
          };
        },
        async pushIsolatedOutputStream(params) {
          capturedStreamProfileId = params.profileId;
          return {
            profileId: params.profileId,
            blocks: [],
            updatedAt: new Date().toISOString(),
          };
        },
      },
      resolver,
      mockIpcMain,
    );

    const getConfigHandler = registeredHandlers.get(ISOLATED_TRANSLATOR_CHANNELS.GET_CONFIG)!;
    const translateInputHandler = registeredHandlers.get(
      ISOLATED_TRANSLATOR_CHANNELS.TRANSLATE_INPUT,
    )!;
    const pushOutputHandler = registeredHandlers.get(ISOLATED_TRANSLATOR_CHANNELS.PUSH_OUTPUT)!;

    // 1. Rejects unknown frame, non-claude.ai window (ip-check), and third-party iframe inside claude.ai
    for (const badFrame of [{}, ipCheckFrame, thirdPartySubframe, null]) {
      await expect(
        getConfigHandler({ senderFrame: badFrame } as unknown as IpcMainInvokeEvent),
      ).rejects.toThrow(/Rejected untrusted isolated translator/i);
      await expect(
        translateInputHandler(
          { senderFrame: badFrame } as unknown as IpcMainInvokeEvent,
          { text: '你好' },
        ),
      ).rejects.toThrow(/Rejected untrusted isolated translator/i);
      await expect(
        pushOutputHandler(
          { senderFrame: badFrame } as unknown as IpcMainInvokeEvent,
          { streamKey: 'k1', fullText: 'hi', isStreaming: false },
        ),
      ).rejects.toThrow(/Rejected untrusted isolated translator/i);
    }

    // 2. GET_CONFIG returns ONLY the 4 safe boolean flags (zero paths, zero engine/prompt/glossary)
    const configDto = await getConfigHandler({
      senderFrame: validFrame,
    } as unknown as IpcMainInvokeEvent);
    expect(configDto).toEqual({
      enabled: true,
      inputEnabled: true,
      outputEnabled: false,
      autoSendAfterTranslate: true,
    });

    // 3. TRANSLATE_INPUT ignores renderer-supplied profileId and uses resolved.profileId
    const txDto = await translateInputHandler(
      { senderFrame: validFrame } as unknown as IpcMainInvokeEvent,
      { profileId: spoofedProfileId, text: '你好' },
    );
    expect(capturedTranslateProfileId).toBe(resolvedProfileId);
    expect(txDto).toEqual({
      text: 'Translated English text',
      translated: true,
      skipped: false,
    });

    // 4. PUSH_OUTPUT ignores renderer-supplied profileId and validates bounds
    const pushDto = await pushOutputHandler(
      { senderFrame: validFrame } as unknown as IpcMainInvokeEvent,
      { profileId: spoofedProfileId, streamKey: 'msg-42', fullText: 'Streaming reply', isStreaming: true },
    );
    expect(pushDto).toEqual({ ok: true });
    expect(capturedStreamProfileId).toBe(resolvedProfileId);
  });

  it('respects recordInStream: false for live previews without mutating stream history or firing state broadcasts, while preserving cache and usage accounting', async () => {
    const dataDir = makeTempDir();
    const store = new DeckStateStore({ dataDir });
    const vault = new SecretVault({ dataDir, safeStorage: null });
    const profileId = crypto.randomUUID();
    const unboundProfileId = crypto.randomUUID();

    let proxyHits = 0;
    const proxyServer = http.createServer((req, res) => {
      proxyHits += 1;
      let body = '';
      req.on('data', (chunk: Buffer) => {
        body += chunk.toString('utf8');
      });
      req.on('end', () => {
        const parsed = JSON.parse(body) as { messages?: Array<{ content?: string }> };
        const userMsg = parsed.messages?.[parsed.messages.length - 1]?.content ?? '';
        const itemsMatch = /\[\s*\{[\s\S]*\}\s*\]/.exec(userMsg);
        const items = itemsMatch
          ? (JSON.parse(itemsMatch[0]) as Array<{ id: number; text: string }>)
          : [{ id: 0, text: '' }];
        const translations = items.map((item) => ({
          id: item.id,
          translation: item.text
            .replace('实时草稿预览', 'Live draft preview')
            .replace('正式发送文本', 'Committed sent text'),
        }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [{ message: { content: JSON.stringify(translations) } }],
          }),
        );
      });
    });
    const mixedPort = await listenEphemeral(proxyServer);

    const stateChanges: string[] = [];
    const service = new TranslationService({
      dataDir,
      store,
      vault,
      resolveProfileMixedPort: (id) => (id === profileId ? mixedPort : null),
      allowHostAutoDiscovery: false,
      allowPrivateTestUpstream: true,
      onStateChanged: (reason) => stateChanges.push(reason),
    });

    try {
      await service.updateSettings({
        engine: 'deepseek',
        deepseekApiHost: 'http://cloud-ai.example.test/v1',
        deepseekApiKey: 'sk-preview-test-key',
      });
      stateChanges.length = 0;

      // 1. recordInStream: false translates via proxy, populates LRU cache, and updates daily usage,
      //    WITHOUT appending a stream block or firing onStateChanged.
      const previewRes = await service.translateText({
        profileId,
        text: '实时草稿预览',
        direction: 'input',
        surface: 'vnc',
        recordInStream: false,
      });
      expect(previewRes.translated).toBe(true);
      expect(previewRes.text).toBe('Live draft preview');
      expect(proxyHits).toBe(1);
      expect(service.getProfileStream(profileId).blocks).toEqual([]);
      expect(stateChanges).toEqual([]);
      expect((await service.getState()).usage.dailyAi.characters).toBeGreaterThan(0);

      // 2. Error with recordInStream: false still throws sanitized error without recording error block or broadcasting
      await expect(
        service.translateText({
          profileId: unboundProfileId,
          text: '实时草稿预览',
          direction: 'input',
          surface: 'vnc',
          recordInStream: false,
        }),
      ).rejects.toThrow(TRANSLATOR_PROXY_NOT_READY_MESSAGE);
      expect(service.getProfileStream(unboundProfileId).blocks).toEqual([]);
      expect(stateChanges).toEqual([]);

      // 3. Subsequent default (recordInStream omitted / true) reuses LRU cache (zero new proxy hits)
      //    AND records the block in stream history + broadcasts completion.
      const committedRes = await service.translateText({
        profileId,
        text: '实时草稿预览',
        direction: 'input',
        surface: 'vnc',
      });
      expect(committedRes.text).toBe('Live draft preview');
      expect(proxyHits).toBe(1);
      const streamAfterDefault = service.getProfileStream(profileId);
      expect(streamAfterDefault.blocks).toHaveLength(1);
      expect(streamAfterDefault.blocks[0]?.translatedText).toBe('Live draft preview');
      expect(stateChanges).toContain(`translation-completed:${profileId}`);

      // 4. Explicit recordInStream: true also records in stream history
      const explicitTrueRes = await service.translateText({
        profileId,
        text: '正式发送文本',
        direction: 'input',
        surface: 'vnc',
        recordInStream: true,
      });
      expect(explicitTrueRes.text).toBe('Committed sent text');
      expect(service.getProfileStream(profileId).blocks).toHaveLength(2);
    } finally {
      service.dispose();
    }
  });
});
