import type {
  ClaudeDeckBridgeApi,
  VncTranslatorControlCommand,
} from '@claudedeck/shared';

/**
 * Window preload bridge contract exposing all 53 `ClaudeDeckBridgeApi` methods
 * (including v0.1.5 `openHostTerminal` and 6 translation/VNC-control IPC methods)
 * plus `onStateChanged` and `onVncControlCommand`.
 */
export interface RendererWindowBridgeApi extends ClaudeDeckBridgeApi {
  onStateChanged?: (listener: () => void) => () => void;
  onVncControlCommand?: (listener: (command: VncTranslatorControlCommand) => void) => () => void;
}

export type PreloadBridgeApi = RendererWindowBridgeApi;

declare global {
  interface Window {
    claudedeck?: RendererWindowBridgeApi;
  }
}

export {};
