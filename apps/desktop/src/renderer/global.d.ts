import type { ClaudeDeckBridgeApi } from '@claudedeck/shared';

export interface RendererWindowBridgeApi extends ClaudeDeckBridgeApi {
  onStateChanged?: (listener: () => void) => () => void;
}

declare global {
  interface Window {
    claudedeck?: RendererWindowBridgeApi;
  }
}

export {};
