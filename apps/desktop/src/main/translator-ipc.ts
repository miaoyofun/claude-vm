import { createRequire } from 'node:module';
import type { IpcMainInvokeEvent } from 'electron';
import { z } from 'zod/v3';
import { redactHomeDirForDisplay } from '@claudedeck/proxy-core';
import type {
  ProfileTranslationStreamSnapshot,
  TranslateTextInput,
  TranslateTextResult,
  TranslationStateSnapshot,
} from '@claudedeck/shared';

export const ISOLATED_TRANSLATOR_CHANNELS = {
  GET_CONFIG: 'claudedeck:isolated-i18n:get-config',
  TRANSLATE_INPUT: 'claudedeck:isolated-i18n:translate-input',
  PUSH_OUTPUT: 'claudedeck:isolated-i18n:push-output',
} as const;

export interface CompanionWindowBounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface CompanionWindowCreateParams {
  profileId: string;
  profileName?: string;
  parentBounds: CompanionWindowBounds;
  bounds?: CompanionWindowBounds;
}

export interface CompanionWindowHandleLike {
  isDestroyed(): boolean;
  close(): void;
  destroy(): void;
  setBounds(bounds: CompanionWindowBounds): void;
  getBounds(): CompanionWindowBounds;
  show(): void;
}

export type CompanionWindowFactory = (
  paramsOrProfileId: CompanionWindowCreateParams | string,
  maybeParentBounds?: CompanionWindowBounds,
) => CompanionWindowHandleLike | Promise<CompanionWindowHandleLike | null> | null;

export interface IsolatedSenderFrameResolution {
  profileId: string;
  currentUrl: string;
}

export interface IsolatedTranslatorWindowResolver {
  resolveIsolatedSenderFrame?(senderFrame: unknown): IsolatedSenderFrameResolution | null;
  setCompanionWindowFactory?(factory: CompanionWindowFactory | null): void;
  setCompanionPanelEnabled?(enabled: boolean): Promise<void> | void;
}

export function toIsolatedTranslatorResolver(target: object): IsolatedTranslatorWindowResolver {
  return target as IsolatedTranslatorWindowResolver;
}

export interface IsolatedTranslatorConfigDto {
  enabled: boolean;
  inputEnabled: boolean;
  outputEnabled: boolean;
  autoSendAfterTranslate: boolean;
}

export interface IsolatedTranslateInputResponseDto {
  text: string;
  translated: boolean;
  skipped: boolean;
}

export interface IsolatedTranslatorServiceTarget {
  getTranslationState(): Promise<TranslationStateSnapshot>;
  translateText(input: TranslateTextInput): Promise<TranslateTextResult>;
  pushIsolatedOutputStream(params: {
    profileId: string;
    streamKey: string;
    fullText: string;
    isStreaming: boolean;
  }): Promise<ProfileTranslationStreamSnapshot>;
}

export interface IpcMainHandleLike {
  handle(
    channel: string,
    listener: (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown,
  ): void;
}

const ProfileIdUuidSchema = z.string().uuid();

const IsolatedTranslateInputPayloadSchema = z.object({
  text: z.string().min(1).max(32768),
});

const IsolatedPushOutputPayloadSchema = z.object({
  streamKey: z.string().min(1).max(128),
  fullText: z.string().max(131072),
  isStreaming: z.boolean(),
});

/**
 * Strictly restricts isolated translator IPC calls to `https://claude.ai` and `https://*.claude.ai`
 * on the standard HTTPS port with zero embedded credentials.
 */
export function isAllowedClaudeAiTranslatorOrigin(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port !== '') {
    return false;
  }

  const host = parsed.hostname.toLowerCase();
  if (host === 'claude.ai') {
    return true;
  }
  return (
    host.endsWith('.claude.ai') &&
    host.length > '.claude.ai'.length &&
    !host.startsWith('.') &&
    !host.includes('..')
  );
}

function verifyIsolatedClaudeSender(
  event: Pick<IpcMainInvokeEvent, 'senderFrame'>,
  isolatedWindowManager: IsolatedTranslatorWindowResolver | undefined,
  channel: string,
): IsolatedSenderFrameResolution {
  if (!event.senderFrame || !isolatedWindowManager?.resolveIsolatedSenderFrame) {
    throw new Error(`Rejected untrusted isolated translator IPC on channel "${channel}".`);
  }

  const frameCandidate = event.senderFrame as { url?: unknown };
  if (
    typeof frameCandidate.url === 'string' &&
    frameCandidate.url.length > 0 &&
    !isAllowedClaudeAiTranslatorOrigin(frameCandidate.url)
  ) {
    throw new Error(`Rejected untrusted isolated translator frame origin on channel "${channel}".`);
  }

  const resolved = isolatedWindowManager.resolveIsolatedSenderFrame(event.senderFrame);
  if (
    !resolved ||
    !ProfileIdUuidSchema.safeParse(resolved.profileId).success ||
    !isAllowedClaudeAiTranslatorOrigin(resolved.currentUrl)
  ) {
    throw new Error(`Rejected untrusted isolated translator IPC on channel "${channel}".`);
  }

  return {
    profileId: resolved.profileId,
    currentUrl: resolved.currentUrl,
  };
}

function resolveDefaultElectronIpcMain(): IpcMainHandleLike {
  const req = createRequire(import.meta.url);
  const electronMod = req('electron') as { ipcMain?: IpcMainHandleLike };
  if (!electronMod?.ipcMain || typeof electronMod.ipcMain.handle !== 'function') {
    throw new Error('Electron ipcMain is unavailable outside the Electron main process.');
  }
  return electronMod.ipcMain;
}

export function registerIsolatedTranslatorIpcHandlers(
  service: IsolatedTranslatorServiceTarget,
  isolatedWindowManager: IsolatedTranslatorWindowResolver | undefined,
  ipcTarget?: IpcMainHandleLike,
): void {
  const effectiveIpc = ipcTarget ?? resolveDefaultElectronIpcMain();
  effectiveIpc.handle(
    ISOLATED_TRANSLATOR_CHANNELS.GET_CONFIG,
    async (event): Promise<IsolatedTranslatorConfigDto> => {
      verifyIsolatedClaudeSender(
        event,
        isolatedWindowManager,
        ISOLATED_TRANSLATOR_CHANNELS.GET_CONFIG,
      );
      const state = await service.getTranslationState();
      return {
        enabled: Boolean(state.settings.enabled),
        inputEnabled: Boolean(state.settings.inputEnabled),
        outputEnabled: Boolean(state.settings.outputEnabled),
        autoSendAfterTranslate: Boolean(state.settings.autoSendAfterTranslate),
      };
    },
  );

  effectiveIpc.handle(
    ISOLATED_TRANSLATOR_CHANNELS.TRANSLATE_INPUT,
    async (event, rawPayload: unknown): Promise<IsolatedTranslateInputResponseDto> => {
      const resolved = verifyIsolatedClaudeSender(
        event,
        isolatedWindowManager,
        ISOLATED_TRANSLATOR_CHANNELS.TRANSLATE_INPUT,
      );
      const parsed = IsolatedTranslateInputPayloadSchema.parse(rawPayload);
      try {
        const result = await service.translateText({
          profileId: resolved.profileId,
          text: parsed.text,
          direction: 'input',
          surface: 'isolated-web',
        });
        return {
          text: result.text,
          translated: result.translated,
          skipped: result.skipped,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(redactHomeDirForDisplay(msg));
      }
    },
  );

  effectiveIpc.handle(
    ISOLATED_TRANSLATOR_CHANNELS.PUSH_OUTPUT,
    async (event, rawPayload: unknown): Promise<{ ok: true }> => {
      const resolved = verifyIsolatedClaudeSender(
        event,
        isolatedWindowManager,
        ISOLATED_TRANSLATOR_CHANNELS.PUSH_OUTPUT,
      );
      const parsed = IsolatedPushOutputPayloadSchema.parse(rawPayload);
      await service.pushIsolatedOutputStream({
        profileId: resolved.profileId,
        streamKey: parsed.streamKey,
        fullText: parsed.fullText,
        isStreaming: parsed.isStreaming,
      });
      return { ok: true };
    },
  );
}
