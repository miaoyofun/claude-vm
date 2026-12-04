import type { ClaudeDeckBridgeApi } from '@claudedeck/shared';

declare global {
  interface Window {
    claudedeck?: ClaudeDeckBridgeApi;
  }
}

export {};
