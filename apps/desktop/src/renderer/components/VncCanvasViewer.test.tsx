// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// Ensure classic JSX transform fallback works even if invoked via root vitest config without plugin-react
(globalThis as Record<string, unknown>).React = React;

import type {
  ClaudeDeckBridgeApi,
  ProfileTranslationStreamSnapshot,
  ProxyNode,
  RuntimeInstanceInfo,
  TranslatedStreamBlock,
  TranslationStateSnapshot,
  VncTranslatorControlCommand,
} from '@claudedeck/shared';
import { getBridgeApi, resetMockBridgeForTesting } from '../bridge/mock-bridge.js';
import { LocaleProvider, UI_LANG_STORAGE_KEY } from '../i18n/LocaleContext.js';
import { ProfileFormModal } from './ProfileFormModal.js';
import {
  TranslationDrawer,
  TranslatorCompanionView,
  formatBridgeErrorMessage,
} from './TranslationDrawer.js';
import { GuestFileOutboxDrawer } from './VncPopoutView.js';
import {
  RFB_CLIENT_SET_DESKTOP_SIZE,
  RFB_ENCODING_DESKTOP_SIZE,
  RFB_ENCODING_EXTENDED_DESKTOP_SIZE,
  RFB_EXT_CLIP_ACTION_CAPS,
  RFB_EXT_CLIP_ACTION_NOTIFY,
  RFB_EXT_CLIP_ACTION_PROVIDE,
  RFB_EXT_CLIP_ACTION_REQUEST,
  RFB_EXT_CLIP_FORMAT_UTF8,
  RFB_SECURITY_TYPE_VNC_AUTH,
  RfbClient,
  decodeExtendedClipboardUtf8Provide,
  encodeClientCutText,
  encryptVncAuthChallenge,
  mapDomKeyToX11Keysym,
  zlibWrapStored,
} from '../rfb/rfb-client.js';
import {
  VncCanvasViewer,
  mapCjkPunctuationToAscii,
  mapClientPointToFramebuffer,
} from './VncCanvasViewer.js';

const REAL_SET_TIMEOUT = globalThis.setTimeout.bind(globalThis);

/**
 * Polls an assertion using the real (un-faked) setTimeout while fake timers stay frozen
 * at their simulated timestamp, allowing libuv/Web Streams async work such as
 * `DecompressionStream('deflate-raw')` to settle deterministically on slower CI runners.
 */
async function waitForUnderFakeTimers(
  assertion: () => void,
  timeoutMs = 2000,
  intervalMs = 5,
): Promise<void> {
  const maxAttempts = Math.max(1, Math.ceil(timeoutMs / intervalMs));
  let lastError: unknown;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      assertion();
      return;
    } catch (err) {
      lastError = err;
    }
    await act(async () => {
      await new Promise<void>((resolve) => REAL_SET_TIMEOUT(resolve, intervalMs));
    });
  }
  throw lastError;
}

/**
 * Ensures an in-flight Extended Clipboard `DecompressionStream` decode finishes and flushes
 * React state before asserting negative (suppression) expectations under fake timers.
 */
async function flushAsyncProvideDecode(frame: ArrayBuffer): Promise<void> {
  const bytes = new Uint8Array(frame);
  await decodeExtendedClipboardUtf8Provide(bytes.subarray(12));
  await act(async () => {
    await new Promise<void>((resolve) => REAL_SET_TIMEOUT(resolve, 15));
  });
}

interface MockWsRecord {
  url: string;
  protocols: string | string[] | undefined;
  binaryType: string;
  readyState: number;
  send: ReturnType<typeof vi.fn>;
  close: ReturnType<typeof vi.fn>;
  onopen: (() => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: (() => void) | null;
  onclose: ((ev: { code?: number }) => void) | null;
}

function installMockWebSocket(): {
  instances: MockWsRecord[];
  restore: () => void;
} {
  const instances: MockWsRecord[] = [];
  const originalWebSocket = globalThis.WebSocket;

  class MockRfbWebSocket {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;

    url: string;
    protocols: string | string[] | undefined;
    binaryType = 'blob';
    readyState = MockRfbWebSocket.CONNECTING;
    send = vi.fn();
    close = vi.fn(() => {
      this.readyState = MockRfbWebSocket.CLOSED;
    });
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: unknown }) => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: ((ev: { code?: number }) => void) | null = null;

    constructor(url: string, protocols?: string | string[]) {
      this.url = url;
      this.protocols = protocols;
      instances.push(this);
    }
  }

  (globalThis as unknown as { WebSocket: unknown }).WebSocket = MockRfbWebSocket;
  return {
    instances,
    restore: () => {
      (globalThis as unknown as { WebSocket: unknown }).WebSocket = originalWebSocket;
    },
  };
}

function buildServerInit(width: number, height: number, desktopName: string): Uint8Array {
  const nameBytes = new TextEncoder().encode(desktopName);
  const out = new Uint8Array(24 + nameBytes.byteLength);
  const view = new DataView(out.buffer);
  view.setUint16(0, width, false);
  view.setUint16(2, height, false);
  out[4] = 32; // bpp
  out[5] = 24; // depth
  out[6] = 0; // little-endian
  out[7] = 1; // true-color
  view.setUint16(8, 255, false);
  view.setUint16(10, 255, false);
  view.setUint16(12, 255, false);
  out[14] = 0;
  out[15] = 8;
  out[16] = 16;
  view.setUint32(20, nameBytes.byteLength, false);
  out.set(nameBytes, 24);
  return out;
}

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, part) => acc + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function completeRfbHandshake(
  ws: MockWsRecord,
  width = 1920,
  height = 1080,
  name = 'Guest-Xvnc',
): void {
  ws.readyState = 1; // OPEN
  act(() => {
    ws.onopen?.();
  });
  const payload = concatBytes(
    new TextEncoder().encode('RFB 003.008\n'),
    new Uint8Array([1, 1]),
    new Uint8Array([0, 0, 0, 0]),
    buildServerInit(width, height, name),
  );
  const ab = payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength);
  act(() => {
    ws.onmessage?.({ data: ab });
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('VncCanvasViewer & RFB Client Hardening', () => {
  it('enforces fail-closed auto-token origin/path binding, rejects malformed wsEndpoint & ws://[::1], and preserves active socket on profileName rename', () => {
    const mockWs = installMockWebSocket();
    try {
      const secret = 'auto-bridge-secret-token-fail-closed';
      const { rerender } = render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5901"
          wsEndpoint="ws://127.0.0.1:41234/vnc"
          wsToken={secret}
          hostname="T14G4-SEC"
          profileName="Original-Name"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      const endpointInput = screen.getByLabelText(/RFB \/ WebSocket 端点/i) as HTMLInputElement;
      const connectBtn = () => screen.getByRole('button', { name: /连接 VNC \(Connect\)/i });

      // 1. Different loopback port (origin mismatch) MUST NOT send autoAuthToken
      fireEvent.change(endpointInput, { target: { value: 'ws://127.0.0.1:9999/vnc' } });
      fireEvent.click(connectBtn());
      expect(mockWs.instances).toHaveLength(1);
      expect(mockWs.instances[0]!.url).toBe('ws://127.0.0.1:9999/vnc');
      expect(mockWs.instances[0]!.url).not.toContain(secret);

      // Renaming profileName MUST NOT close the active WebSocket session
      rerender(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5901"
          wsEndpoint="ws://127.0.0.1:41234/vnc"
          wsToken={secret}
          hostname="T14G4-SEC"
          profileName="Renamed-Profile"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );
      expect(mockWs.instances[0]!.close).not.toHaveBeenCalled();

      fireEvent.click(screen.getByRole('button', { name: /断开 \(Disconnect\)/i }));

      // 2. Different path on same loopback origin MUST NOT send autoAuthToken
      fireEvent.change(endpointInput, { target: { value: 'ws://127.0.0.1:41234/other-bridge' } });
      fireEvent.click(connectBtn());
      expect(mockWs.instances).toHaveLength(2);
      expect(mockWs.instances[1]!.url).toBe('ws://127.0.0.1:41234/other-bridge');
      expect(mockWs.instances[1]!.url).not.toContain(secret);

      fireEvent.click(screen.getByRole('button', { name: /断开 \(Disconnect\)/i }));

      // 3. IPv6 cleartext ws://[::1] MUST be rejected (aligned with CSP3 connect-src)
      fireEvent.change(endpointInput, { target: { value: 'ws://[::1]:41234/vnc' } });
      fireEvent.click(connectBtn());
      expect(mockWs.instances).toHaveLength(2);
      expect(screen.getByText(/Security policy blocked cleartext ws:\/\//i)).toBeTruthy();

      // 4. Malformed wsEndpoint prop MUST fail closed and NEVER attach autoAuthToken
      rerender(
        <VncCanvasViewer
          endpoint={null}
          wsEndpoint="not a valid ::: url"
          wsToken={secret}
          hostname="T14G4-SEC"
          profileName="Renamed-Profile"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );
      fireEvent.change(endpointInput, { target: { value: 'ws://127.0.0.1:41234/vnc' } });
      fireEvent.click(connectBtn());
      expect(mockWs.instances).toHaveLength(3);
      expect(mockWs.instances[2]!.url).toBe('ws://127.0.0.1:41234/vnc');
      expect(mockWs.instances[2]!.url).not.toContain(secret);
    } finally {
      mockWs.restore();
    }
  });

  it('preserves strict FIFO ordering across mixed async Blob and synchronous ArrayBuffer WebSocket frames', async () => {
    const mockWs = installMockWebSocket();
    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="LAT7440-FIFO"
          runtimeMode="local-container"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      ws.readyState = 1;
      act(() => {
        ws.onopen?.();
      });

      // Frame 1 arrives as async Blob (RFB 3.8 server version greeting)
      let resolveVersionBlob!: (ab: ArrayBuffer) => void;
      const versionBlob = new Blob([]);
      Object.defineProperty(versionBlob, 'arrayBuffer', {
        configurable: true,
        value: () =>
          new Promise<ArrayBuffer>((resolve) => {
            resolveVersionBlob = resolve;
          }),
      });

      // Frame 2 arrives synchronously as ArrayBuffer BEFORE Frame 1 Blob resolves!
      const handshakeTail = concatBytes(
        new Uint8Array([1, 1]), // SecurityTypes: [None]
        new Uint8Array([0, 0, 0, 0]), // SecurityResult: OK
        buildServerInit(800, 600, 'Mixed-FIFO-Desktop'),
      );
      const tailAb = handshakeTail.buffer.slice(
        handshakeTail.byteOffset,
        handshakeTail.byteOffset + handshakeTail.byteLength,
      );

      act(() => {
        ws.onmessage?.({ data: versionBlob });
        ws.onmessage?.({ data: tailAb });
      });

      // Must NOT have errored or completed handshake before Blob #1 resolves
      expect(screen.queryByTestId('vnc-rfb-telemetry')).toBeNull();
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Connected/);

      const versionBytes = new TextEncoder().encode('RFB 003.008\n');
      await act(async () => {
        resolveVersionBlob(
          versionBytes.buffer.slice(
            versionBytes.byteOffset,
            versionBytes.byteOffset + versionBytes.byteLength,
          ),
        );
        await Promise.resolve();
      });

      await waitFor(() => {
        expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
          'RFB 3.8 · 800x600 · 0 rects',
        );
      });
    } finally {
      mockWs.restore();
    }
  });

  it('maps Fit-mode pillarboxed 1920x1080 canvas coordinates inside a 900x320 box with zero horizontal offset', () => {
    const rect = { left: 100, top: 50, width: 900, height: 320 };
    const fbWidth = 1920;
    const fbHeight = 1080;

    // Rendered sub-rect under object-fit: contain:
    // scale = 320 / 1080 = 8/27
    // renderedWidth = 1920 * (320 / 1080) = 568.8888...
    // offsetX = (900 - 568.8888...) / 2 = 165.5555...
    const renderedWidth = (fbWidth * rect.height) / fbHeight;
    const offsetX = (rect.width - renderedWidth) / 2;

    // Left pillarbox bar clamps cleanly to x = 0
    expect(mapClientPointToFramebuffer(rect.left + 10, rect.top + 160, rect, fbWidth, fbHeight)).toEqual({
      x: 0,
      y: 540,
    });
    // Exact left edge of rendered image -> x = 0, y = 0
    expect(
      mapClientPointToFramebuffer(rect.left + offsetX, rect.top, rect, fbWidth, fbHeight),
    ).toEqual({ x: 0, y: 0 });
    // Exact 25% across rendered image -> x = 480 (old buggy math returned ~657!)
    expect(
      mapClientPointToFramebuffer(
        rect.left + offsetX + renderedWidth * 0.25,
        rect.top + 80,
        rect,
        fbWidth,
        fbHeight,
      ),
    ).toEqual({ x: 480, y: 270 });
    // Center -> (960, 540)
    expect(
      mapClientPointToFramebuffer(rect.left + 450, rect.top + 160, rect, fbWidth, fbHeight),
    ).toEqual({ x: 960, y: 540 });
    // Right edge & right pillarbox bar clamp cleanly to (1919, 1079)
    expect(
      mapClientPointToFramebuffer(rect.left + 890, rect.top + 320, rect, fbWidth, fbHeight),
    ).toEqual({ x: 1919, y: 1079 });

    // Also verify end-to-end mouseDown on a live Fit-mode pillarboxed <canvas>
    const mockWs = installMockWebSocket();
    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-FIT"
          runtimeMode="local-container"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080);

      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-FIT',
      ) as HTMLCanvasElement;
      vi.spyOn(canvas, 'getBoundingClientRect').mockReturnValue({
        ...rect,
        right: rect.left + rect.width,
        bottom: rect.top + rect.height,
        x: rect.left,
        y: rect.top,
        toJSON: () => rect,
      });

      ws.send.mockClear();
      fireEvent.mouseDown(canvas, {
        button: 0,
        buttons: 1,
        clientX: rect.left + offsetX + renderedWidth * 0.25,
        clientY: rect.top + 160,
      });

      expect(ws.send).toHaveBeenCalledTimes(1);
      const frame = ws.send.mock.calls[0]![0] as Uint8Array;
      const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
      expect(frame[0]).toBe(5); // PointerEvent
      expect(frame[1]).toBe(1); // Left button
      expect(view.getUint16(2, false)).toBe(480);
      expect(view.getUint16(4, false)).toBe(540);
    } finally {
      mockWs.restore();
    }
  });

  it('tracks pressed keys by physical e.code across modifier reordering and flushes held keys on blur and disconnect', () => {
    const mockWs = installMockWebSocket();
    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-KEYS"
          runtimeMode="local-container"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1280, 720);

      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-KEYS',
      ) as HTMLCanvasElement;
      ws.send.mockClear();

      // 1. Shift+A -> release Shift -> release 'a' (same physical KeyA) MUST release 0x0041 ('A')!
      fireEvent.keyDown(canvas, { key: 'Shift', code: 'ShiftLeft' });
      fireEvent.keyDown(canvas, { key: 'A', code: 'KeyA' });
      fireEvent.keyUp(canvas, { key: 'Shift', code: 'ShiftLeft' });
      fireEvent.keyUp(canvas, { key: 'a', code: 'KeyA' });

      expect(ws.send).toHaveBeenCalledTimes(4);
      const decodeKeyFrame = (callIdx: number) => {
        const frame = ws.send.mock.calls[callIdx]![0] as Uint8Array;
        const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
        return { type: frame[0], down: frame[1] === 1, keysym: view.getUint32(4, false) };
      };
      expect(decodeKeyFrame(0)).toEqual({ type: 4, down: true, keysym: 0xffe1 }); // Shift down
      expect(decodeKeyFrame(1)).toEqual({ type: 4, down: true, keysym: 0x0041 }); // 'A' down
      expect(decodeKeyFrame(2)).toEqual({ type: 4, down: false, keysym: 0xffe1 }); // Shift up
      expect(decodeKeyFrame(3)).toEqual({ type: 4, down: false, keysym: 0x0041 }); // 'A' up (NOT 0x0061!)

      // 2. Blur flushes all currently held keys
      ws.send.mockClear();
      fireEvent.keyDown(canvas, { key: 'Control', code: 'ControlLeft' });
      fireEvent.keyDown(canvas, { key: 's', code: 'KeyS' });
      fireEvent.blur(canvas);

      expect(ws.send).toHaveBeenCalledTimes(4);
      expect(decodeKeyFrame(2)).toEqual({ type: 4, down: false, keysym: 0xffe3 });
      expect(decodeKeyFrame(3)).toEqual({ type: 4, down: false, keysym: 0x0073 });

      // 3. Manual Disconnect also flushes any held keys before closing WebSocket
      ws.send.mockClear();
      fireEvent.keyDown(canvas, { key: 'k', code: 'KeyK' });
      fireEvent.click(screen.getByRole('button', { name: /断开 \(Disconnect\)/i }));

      expect(ws.send).toHaveBeenCalledTimes(2);
      expect(decodeKeyFrame(0)).toEqual({ type: 4, down: true, keysym: 0x006b });
      expect(decodeKeyFrame(1)).toEqual({ type: 4, down: false, keysym: 0x006b });
      expect(ws.close).toHaveBeenCalledTimes(1);
    } finally {
      mockWs.restore();
    }
  });

  it('registers a non-passive wheel listener that calls preventDefault() and forwards RFB scroll button masks', () => {
    const mockWs = installMockWebSocket();
    const addListenerSpy = vi.spyOn(HTMLCanvasElement.prototype, 'addEventListener');
    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-WHEEL"
          runtimeMode="local-container"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
        />,
      );

      // Confirm native wheel listener was explicitly registered with { passive: false }
      const wheelRegistration = addListenerSpy.mock.calls.find(([type]) => type === 'wheel');
      expect(wheelRegistration).toBeTruthy();
      expect(wheelRegistration?.[2]).toEqual({ passive: false });

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1280, 720);

      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-WHEEL',
      ) as HTMLCanvasElement;
      ws.send.mockClear();

      // Scroll up (deltaY < 0 -> RFB button 4 mask = 8)
      const wheelUp = new WheelEvent('wheel', {
        deltaY: -120,
        clientX: 200,
        clientY: 150,
        bubbles: true,
        cancelable: true,
      });
      act(() => {
        canvas.dispatchEvent(wheelUp);
      });
      expect(wheelUp.defaultPrevented).toBe(true);
      expect(ws.send).toHaveBeenCalledTimes(2);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[0]).toBe(5);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[1]).toBe(8);
      expect((ws.send.mock.calls[1]![0] as Uint8Array)[1]).toBe(0);

      // Scroll down (deltaY > 0 -> RFB button 5 mask = 16) while holding left button (1)
      ws.send.mockClear();
      const wheelDown = new WheelEvent('wheel', {
        deltaY: 120,
        buttons: 1,
        clientX: 220,
        clientY: 160,
        bubbles: true,
        cancelable: true,
      });
      act(() => {
        canvas.dispatchEvent(wheelDown);
      });
      expect(wheelDown.defaultPrevented).toBe(true);
      expect(ws.send).toHaveBeenCalledTimes(2);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[1]).toBe(1 | 16);
      expect((ws.send.mock.calls[1]![0] as Uint8Array)[1]).toBe(1);
    } finally {
      mockWs.restore();
    }
  });

  it('guards Object.prototype keys and encodes Unicode > 0xff per RFC 6143 in mapDomKeyToX11Keysym', () => {
    // Prototype property names MUST NOT match Object.prototype methods
    expect(mapDomKeyToX11Keysym('toString')).toBeNull();
    expect(mapDomKeyToX11Keysym('constructor')).toBeNull();
    expect(mapDomKeyToX11Keysym('valueOf')).toBeNull();
    expect(mapDomKeyToX11Keysym('hasOwnProperty')).toBeNull();
    expect(mapDomKeyToX11Keysym('__proto__')).toBeNull();

    // Unicode code points > 0xff encoded as 0x01000000 | codePoint
    expect(mapDomKeyToX11Keysym('中')).toBe(0x01004e2d);
    expect(mapDomKeyToX11Keysym('€')).toBe(0x010020ac);
    expect(mapDomKeyToX11Keysym('😀')).toBe(0x0101f600);

    // Lone UTF-16 surrogates and multi-character unknown keys return null
    expect(mapDomKeyToX11Keysym('\ud800')).toBeNull();
    expect(mapDomKeyToX11Keysym('ab')).toBeNull();
  });

  it('wires VncAuth password input to SecurityType 2 DES handshake without echoing secrets', () => {
    const mockWs = installMockWebSocket();
    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-VNCAUTH"
          runtimeMode="local-container"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
        />,
      );

      const passwordInput = screen.getByLabelText(/VNC 密码 \(VncAuth/i) as HTMLInputElement;
      expect(passwordInput.type).toBe('password');
      expect(passwordInput.autocomplete).toBe('off');

      // 1. Connecting without password to a VncAuth-only server shows clear password guidance
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const wsNoPw = mockWs.instances[0]!;
      wsNoPw.readyState = 1;
      act(() => {
        wsNoPw.onopen?.();
        const offerVncAuthOnly = concatBytes(
          new TextEncoder().encode('RFB 003.008\n'),
          new Uint8Array([1, RFB_SECURITY_TYPE_VNC_AUTH]),
        );
        wsNoPw.onmessage?.({
          data: offerVncAuthOnly.buffer.slice(
            offerVncAuthOnly.byteOffset,
            offerVncAuthOnly.byteOffset + offerVncAuthOnly.byteLength,
          ),
        });
      });

      expect(screen.getByText(/VNC server requires VncAuth password \(SecurityType 2\)/i)).toBeTruthy();
      expect(passwordInput.disabled).toBe(false);

      // 2. Enter VNC password (kept strictly in ephemeral React state, zero DOM echo) and connect
      const secretPw = 'DeckPass99';
      fireEvent.change(passwordInput, { target: { value: secretPw } });
      expect(document.body.textContent).not.toContain(secretPw);

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const wsAuth = mockWs.instances[1]!;
      wsAuth.readyState = 1;
      const challenge = Uint8Array.from([
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
      ]);

      act(() => {
        wsAuth.onopen?.();
        const greetingAndChallenge = concatBytes(
          new TextEncoder().encode('RFB 003.008\n'),
          new Uint8Array([1, RFB_SECURITY_TYPE_VNC_AUTH]),
          challenge,
        );
        wsAuth.onmessage?.({
          data: greetingAndChallenge.buffer.slice(
            greetingAndChallenge.byteOffset,
            greetingAndChallenge.byteOffset + greetingAndChallenge.byteLength,
          ),
        });
      });

      // Sent: [0] "RFB 003.008\n", [1] SecurityType [2], [2] 16-byte DES challenge response
      expect(wsAuth.send).toHaveBeenCalledTimes(3);
      expect(Array.from(wsAuth.send.mock.calls[1]![0] as Uint8Array)).toEqual([
        RFB_SECURITY_TYPE_VNC_AUTH,
      ]);
      const sentResponse = wsAuth.send.mock.calls[2]![0] as Uint8Array;
      const expectedResponse = encryptVncAuthChallenge(secretPw, challenge);
      expect(Array.from(sentResponse)).toEqual(Array.from(expectedResponse));

      // Complete SecurityResult=0 and ServerInit
      act(() => {
        const initTail = concatBytes(
          new Uint8Array([0, 0, 0, 0]),
          buildServerInit(1440, 900, 'VncAuth-Session'),
        );
        wsAuth.onmessage?.({
          data: initTail.buffer.slice(initTail.byteOffset, initTail.byteOffset + initTail.byteLength),
        });
      });

      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 1440x900 · 0 rects',
      );
      expect(document.body.textContent).not.toContain(secretPw);
    } finally {
      mockWs.restore();
    }
  });

  it('dynamically resizes <canvas> on DesktopSize (-223) without dropping WebSocket, syncs clipboard, and sends Ctrl+Alt+Del', async () => {
    const mockWs = installMockWebSocket();
    const originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextMock },
    });

    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-M6"
          runtimeMode="local-container"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
        />,
      );

      // Clipboard toolbar strip is hidden until connected
      expect(screen.queryByTestId('vnc-clipboard-strip')).toBeNull();

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1280, 720, 'Desktop-M6');

      const canvas = screen.getByLabelText('Isolated desktop canvas for T14G4-M6') as HTMLCanvasElement;
      expect(canvas.width).toBe(1280);
      expect(canvas.height).toBe(720);
      expect(screen.getByTestId('vnc-clipboard-strip')).toBeTruthy();

      // 1. Dynamic DesktopSize (-223) resizes <canvas> to 1600x900 without closing WS
      ws.send.mockClear();
      const resizeUpdate = new Uint8Array(16);
      const resizeView = new DataView(resizeUpdate.buffer);
      resizeUpdate[0] = 0; // FramebufferUpdate
      resizeView.setUint16(2, 1, false); // numRects = 1
      resizeView.setUint16(4, 0, false); // x
      resizeView.setUint16(6, 0, false); // y
      resizeView.setUint16(8, 1600, false); // new width
      resizeView.setUint16(10, 900, false); // new height
      resizeView.setInt32(12, RFB_ENCODING_DESKTOP_SIZE, false);
      act(() => {
        ws.onmessage?.({
          data: resizeUpdate.buffer.slice(
            resizeUpdate.byteOffset,
            resizeUpdate.byteOffset + resizeUpdate.byteLength,
          ),
        });
      });

      expect(ws.close).not.toHaveBeenCalled();
      expect(canvas.width).toBe(1600);
      expect(canvas.height).toBe(900);
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 1600x900 · 0 rects',
      );
      expect(ws.send).toHaveBeenCalledTimes(1);
      const refreshReq = ws.send.mock.calls[0]![0] as Uint8Array;
      expect(refreshReq[0]).toBe(3); // FramebufferUpdateRequest
      expect(refreshReq[1]).toBe(0); // non-incremental full refresh

      // 2. ServerCutText displays preview and one-click copy writes to host clipboard with aria-live feedback
      const guestClip = 'guest-secret-less-snippet';
      const serverCut = new Uint8Array(8 + guestClip.length);
      serverCut[0] = 3; // ServerCutText
      new DataView(serverCut.buffer).setUint32(4, guestClip.length, false);
      for (let i = 0; i < guestClip.length; i += 1) {
        serverCut[8 + i] = guestClip.charCodeAt(i);
      }
      act(() => {
        ws.onmessage?.({
          data: serverCut.buffer.slice(
            serverCut.byteOffset,
            serverCut.byteOffset + serverCut.byteLength,
          ),
        });
      });

      expect(screen.getByTestId('vnc-guest-clipboard-preview').textContent).toBe(guestClip);
      fireEvent.click(screen.getByRole('button', { name: /复制 Guest 剪贴板/i }));
      await waitFor(() => {
        expect(writeTextMock).toHaveBeenCalledWith(guestClip);
        expect(screen.getByTestId('vnc-clipboard-feedback').textContent).toMatch(
          /已复制 Guest 剪贴板/,
        );
      });
      expect(screen.getByTestId('vnc-clipboard-feedback').getAttribute('aria-live')).toBe('polite');

      // 3. ClientCutText send button transmits RFC 6143 ClientCutText and clears input
      ws.send.mockClear();
      const clipInput = screen.getByLabelText(/发送到 Guest 剪贴板文本/i) as HTMLInputElement;
      fireEvent.change(clipInput, { target: { value: 'hello-from-host' } });
      fireEvent.click(screen.getByRole('button', { name: /发送到 Guest/i }));

      expect(ws.send).toHaveBeenCalledTimes(1);
      expect(Array.from(ws.send.mock.calls[0]![0] as Uint8Array)).toEqual(
        Array.from(encodeClientCutText('hello-from-host')),
      );
      expect(clipInput.value).toBe('');
      expect(screen.getByTestId('vnc-clipboard-feedback').textContent).toMatch(/已发送 15 字符/);

      // 4. Ctrl+Alt+Del quick combo sends Control_L + Alt_L + Delete down then up in reverse order
      ws.send.mockClear();
      fireEvent.click(screen.getByRole('button', { name: /发送 Ctrl\+Alt\+Del/i }));

      expect(ws.send).toHaveBeenCalledTimes(6);
      const decodedKeys = ws.send.mock.calls.map(([buf]) => {
        const frame = buf as Uint8Array;
        const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
        return { type: frame[0], down: frame[1] === 1, keysym: view.getUint32(4, false) };
      });
      expect(decodedKeys).toEqual([
        { type: 4, down: true, keysym: 0xffe3 }, // Control_L down
        { type: 4, down: true, keysym: 0xffe9 }, // Alt_L down
        { type: 4, down: true, keysym: 0xffff }, // Delete down
        { type: 4, down: false, keysym: 0xffff }, // Delete up
        { type: 4, down: false, keysym: 0xffe9 }, // Alt_L up
        { type: 4, down: false, keysym: 0xffe3 }, // Control_L up
      ]);
    } finally {
      mockWs.restore();
      if (originalClipboard) {
        Object.defineProperty(navigator, 'clipboard', originalClipboard);
      } else {
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
      }
    }
  });

  it('auto-authenticates RFC 6143 VncAuth strictly on matching loopback endpoint via autoVncPassword without exposing it in DOM', async () => {
    const mockWs = installMockWebSocket();
    try {
      const secretAutoPass = 'vN9xQ2mK';
      render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5902"
          wsEndpoint="ws://127.0.0.1:50555/vnc"
          wsToken="loopback-session-token"
          autoVncPassword={secretAutoPass}
          hostname="X670ESL-JUVH1G"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={800}
          isRunning={true}
        />,
      );

      // Must NEVER render autoVncPassword into DOM input value or textContent
      const pwInput = screen.getByLabelText(/VNC 密码/i) as HTMLInputElement;
      expect(pwInput.value).toBe('');
      expect(document.body.textContent ?? '').not.toContain(secretAutoPass);

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      expect(mockWs.instances).toHaveLength(1);
      const ws = mockWs.instances[0]!;
      expect(ws.url).toBe('ws://127.0.0.1:50555/vnc?token=loopback-session-token');

      act(() => {
        ws.readyState = 1;
        ws.onopen?.();
        const challenge = new Uint8Array(16).fill(0x42);
        const serverMsg = concatBytes(
          new TextEncoder().encode('RFB 003.008\n'),
          new Uint8Array([1, 2]), // VncAuth ONLY
          challenge,
        );
        ws.onmessage?.({
          data: serverMsg.buffer.slice(
            serverMsg.byteOffset,
            serverMsg.byteOffset + serverMsg.byteLength,
          ),
        });
      });

      // RfbClient should have answered with RFB version + securityType=2 + 16-byte DES challenge response
      const sentBytes = ws.send.mock.calls.map(([chunk]) => new Uint8Array(chunk as Uint8Array));
      expect(sentBytes.some((frame) => frame.length === 16)).toBe(true);
    } finally {
      mockWs.restore();
    }
  });

  it('supports dedicated pop-out button in inline mode and auto-connects cleanly in full-bleed popoutMode', () => {
    const mockWs = installMockWebSocket();
    try {
      const onOpenPopout = vi.fn();
      const { unmount } = render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5902"
          wsEndpoint="ws://127.0.0.1:50555/vnc"
          wsToken="loopback-session-token"
          autoVncPassword="vN9xQ2mK"
          hostname="X670ESL-JUVH1G"
          profileName="Q"
          runtimeMode="local-vm"
          screenWidth={2560}
          screenHeight={1600}
          isRunning={true}
          onOpenPopout={onOpenPopout}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /独立窗口放大/i }));
      expect(onOpenPopout).toHaveBeenCalledTimes(1);
      unmount();

      render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5902"
          wsEndpoint="ws://127.0.0.1:50555/vnc"
          wsToken="loopback-session-token"
          autoVncPassword="vN9xQ2mK"
          hostname="X670ESL-JUVH1G"
          profileName="Q"
          runtimeMode="local-vm"
          screenWidth={2560}
          screenHeight={1600}
          isRunning={true}
          autoConnect={true}
          popoutMode={true}
        />,
      );

      // Pop-out mode hides manual endpoint/password inputs and auto-connects immediately
      expect(screen.queryByLabelText(/VNC 密码/i)).toBeNull();
      expect(mockWs.instances).toHaveLength(1);
      expect(mockWs.instances[0]!.url).toBe('ws://127.0.0.1:50555/vnc?token=loopback-session-token');
    } finally {
      mockWs.restore();
    }
  });

  it('supports bidirectional UTF-8 Extended Clipboard auto-sync, macOS Cmd+V paste, macOS Chinese IME compositionend delivery, and Ctrl+Space guest IME toggle', async () => {
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;
    let hostClipboardValue = '外部macOS中文剪贴板🚀';
    const readClipboardText = vi.fn(async () => hostClipboardValue);
    const writeClipboardText = vi.fn(async (text: string) => {
      hostClipboardValue = text;
    });
    (window as unknown as { claudedeck: unknown }).claudedeck = {
      readClipboardText,
      writeClipboardText,
    };

    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3; // ServerCutText
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-IME"
          runtimeMode="local-vm"
          screenWidth={2560}
          screenHeight={1600}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 2560, 1600, 'IME-Desktop');

      // Negotiate Extended Clipboard UTF-8 CAPS (TigerVNC maxUnsolicited=0)
      ws.send.mockClear();
      const capsBody = new Uint8Array(4);
      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            capsBody,
          ),
        });
      });

      await waitFor(() => {
        expect(screen.getByText(/UTF-8/)).toBeTruthy();
        expect(readClipboardText).toHaveBeenCalled();
      });

      // 1. Verify macOS IME Direct badge is shown and clicking canvas prevents default focus steal so IME <textarea> stays focused
      expect(screen.getByText(/macOS 输入法直通/)).toBeTruthy();
      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-IME',
      ) as HTMLCanvasElement;
      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      const mouseDownEv = new MouseEvent('mousedown', {
        bubbles: true,
        cancelable: true,
        button: 0,
        buttons: 1,
        clientX: 300,
        clientY: 220,
      });
      act(() => {
        canvas.dispatchEvent(mouseDownEv);
      });
      expect(mouseDownEv.defaultPrevented).toBe(true);
      expect(document.activeElement).toBe(imeProxy);

      // 2. Clicking "切换 Guest IME" sends Ctrl+Space (0xffe3 + 0x0020)
      ws.send.mockClear();
      fireEvent.click(screen.getByRole('button', { name: /切换 Guest IME/i }));
      expect(ws.send).toHaveBeenCalledTimes(4);
      const imeKeys = ws.send.mock.calls.map(([buf]) => {
        const frame = buf as Uint8Array;
        const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
        return { type: frame[0], down: frame[1] === 1, keysym: view.getUint32(4, false) };
      });
      expect(imeKeys).toEqual([
        { type: 4, down: true, keysym: 0xffe3 },
        { type: 4, down: true, keysym: 0x0020 },
        { type: 4, down: false, keysym: 0x0020 },
        { type: 4, down: false, keysym: 0xffe3 },
      ]);

      // 3. macOS IME composition suppresses raw Latin keys during composing, suppresses stray Space keyUp on commit,
      //    and drains rapid back-to-back Chinese commits + Chinese punctuation strictly in FIFO order!
      ws.send.mockClear();
      fireEvent.compositionStart(imeProxy);
      fireEvent.keyDown(imeProxy, { key: 'n', code: 'KeyN' });
      fireEvent.keyDown(imeProxy, { key: 'i', code: 'KeyI' });
      expect(ws.send).toHaveBeenCalledTimes(0);

      fireEvent.compositionEnd(imeProxy, { data: '你好' });
      // Stray Space keyUp immediately after compositionEnd MUST NOT leak to X11
      fireEvent.keyUp(imeProxy, { key: ' ', code: 'Space' });
      // Rapid second commit + direct Chinese punctuation '，' queued before first paste settles!
      fireEvent.compositionEnd(imeProxy, { data: '世界' });
      fireEvent.keyDown(imeProxy, { key: '，', code: 'Comma' });
      fireEvent.keyUp(imeProxy, { key: '，', code: 'Comma' });

      // Only the FIRST queued item ('你好') sends NOTIFY immediately; '世界' and '，' wait serially in FIFO queue!
      expect(ws.send).toHaveBeenCalledTimes(1);
      const notifyFrame = ws.send.mock.calls[0]![0] as Uint8Array;
      expect(notifyFrame[0]).toBe(6);
      expect(new DataView(notifyFrame.buffer).getUint32(8, false)).toBe(
        (RFB_EXT_CLIP_ACTION_NOTIFY | RFB_EXT_CLIP_FORMAT_UTF8) >>> 0,
      );

      // Server requests UTF-8 data -> Client responds with UTF-8 PROVIDE for '你好'
      ws.send.mockClear();
      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
      });
      expect(ws.send).toHaveBeenCalledTimes(1);
      const provideFrame = ws.send.mock.calls[0]![0] as Uint8Array;
      expect(new DataView(provideFrame.buffer).getUint32(8, false)).toBe(
        (RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8) >>> 0,
      );

      // Wait for all 3 FIFO items ('你好', '世界', '，') to each send Ctrl+V AND restore the prior host clipboard!
      await waitFor(
        () => {
          const sentFrames = ws.send.mock.calls.map(([buf]) => buf as Uint8Array);
          const vKeyDownCount = sentFrames.filter(
            (f) =>
              f[0] === 4 &&
              f[1] === 1 &&
              new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false) === 0x0076,
          ).length;
          // Notify frames after ws.send.mockClear(): '世界' + '，' + restored host clipboard = 3 NOTIFY frames
          const notifyCount = sentFrames.filter(
            (f) =>
              f[0] === 6 &&
              new DataView(f.buffer, f.byteOffset, f.byteLength).getInt32(4, false) === -4 &&
              new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(8, false) ===
                (RFB_EXT_CLIP_ACTION_NOTIFY | RFB_EXT_CLIP_FORMAT_UTF8) >>> 0,
          ).length;
          expect(vKeyDownCount).toBe(3);
          expect(notifyCount).toBe(3);
        },
        { timeout: 1500 },
      );

      // 4. Guest copies UTF-8 Chinese text -> auto-sync writes directly to macOS host clipboard!
      const guestUtf8 = new TextEncoder().encode('虚拟机复制中文OK\0');
      const rawGuest = new Uint8Array(4 + guestUtf8.byteLength);
      new DataView(rawGuest.buffer).setUint32(0, guestUtf8.byteLength, false);
      rawGuest.set(guestUtf8, 4);
      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
            zlibWrapStored(rawGuest),
          ),
        });
      });

      await waitFor(() => {
        expect(writeClipboardText).toHaveBeenCalledWith('虚拟机复制中文OK');
        expect(screen.getByTestId('vnc-guest-clipboard-preview').textContent).toBe(
          '虚拟机复制中文OK',
        );
      });
    } finally {
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('serializes Cmd+V and IME commits ahead of immediate Enter/ASCII keystrokes via unified FIFO queue and onClipboardProvided', async () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;
    let hostClipboardValue = 'claude --dangerously-skip-permissions';
    const readClipboardText = vi.fn(async () => hostClipboardValue);
    const writeClipboardText = vi.fn(async (text: string) => {
      hostClipboardValue = text;
    });
    (window as unknown as { claudedeck: unknown }).claudedeck = {
      readClipboardText,
      writeClipboardText,
    };

    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-FIFO-INPUT"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'FIFO-Queue-Desktop');

      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            new Uint8Array(4),
          ),
        });
      });
      await act(async () => {
        await Promise.resolve();
      });

      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      ws.send.mockClear();

      // 1. User presses Cmd+V and IMMEDIATELY (0ms) presses Enter!
      fireEvent.keyDown(imeProxy, { key: 'v', code: 'KeyV', metaKey: true });
      fireEvent.keyDown(imeProxy, { key: 'Enter', code: 'Enter' });
      fireEvent.keyUp(imeProxy, { key: 'Enter', code: 'Enter' });

      // At 0ms (even before readClipboardText resolves!), Enter MUST NOT have fired!
      expect(ws.send).toHaveBeenCalledTimes(0);

      // Flush async readClipboardText -> sends NOTIFY for host clipboard
      await act(async () => {
        await Promise.resolve();
      });
      expect(ws.send).toHaveBeenCalledTimes(1);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[0]).toBe(6); // Extended Clipboard NOTIFY

      // Advance 40ms lead delay -> sends Ctrl+V (4 KeyEvents), Enter STILL queued behind paste!
      act(() => {
        vi.advanceTimersByTime(40);
      });
      expect(ws.send).toHaveBeenCalledTimes(5); // 1 NOTIFY + 4 Ctrl+V KeyEvents

      // Suppose guest X11 takes 90ms (> old 55ms bug!) before sending ACTION_REQUEST:
      // Enter MUST STILL NOT fire at +60ms!
      act(() => {
        vi.advanceTimersByTime(60);
      });
      expect(ws.send).toHaveBeenCalledTimes(5);

      // Guest X11 sends ACTION_REQUEST at +60ms -> client sends PROVIDE + triggers 25ms settle
      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
      });
      expect(ws.send).toHaveBeenCalledTimes(6); // +1 PROVIDE frame

      // Advance 25ms post-provide settle -> queued Enter down & Enter up now flush in exact FIFO order!
      act(() => {
        vi.advanceTimersByTime(25);
      });
      expect(ws.send).toHaveBeenCalledTimes(8);
      const enterDown = ws.send.mock.calls[6]![0] as Uint8Array;
      const enterUp = ws.send.mock.calls[7]![0] as Uint8Array;
      expect(enterDown[0]).toBe(4);
      expect(enterDown[1]).toBe(1);
      expect(new DataView(enterDown.buffer).getUint32(4, false)).toBe(0xff0d);
      expect(enterUp[0]).toBe(4);
      expect(enterUp[1]).toBe(0);
      expect(new DataView(enterUp.buffer).getUint32(4, false)).toBe(0xff0d);

      // 2. Rapid multi-phrase IME commits ("你好" -> "Claude") + 1-char ASCII commit ("!") + Enter
      //    never overwrite localClipboardText before ACTION_REQUEST arrives!
      ws.send.mockClear();
      fireEvent.compositionEnd(imeProxy, { data: '你好' });
      fireEvent.compositionEnd(imeProxy, { data: 'Claude' });
      fireEvent.compositionEnd(imeProxy, { data: '!' });
      fireEvent.keyDown(imeProxy, { key: 'Enter', code: 'Enter' });
      fireEvent.keyUp(imeProxy, { key: 'Enter', code: 'Enter' });

      // Wait 40ms (Ctrl+V #1) + 80ms (still waiting for ACTION_REQUEST #1!)
      act(() => {
        vi.advanceTimersByTime(120);
      });
      // Request #1 MUST still receive '你好' (NOT overwritten by 'Claude' at 55ms!)
      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
      });
      const firstProvide = ws.send.mock.calls.at(-1)![0] as Uint8Array;
      await expect(decodeExtendedClipboardUtf8Provide(firstProvide.subarray(12))).resolves.toBe(
        '你好',
      );

      // Settle 25ms -> 'Claude' NOTIFY sent -> 40ms Ctrl+V #2 -> ACTION_REQUEST #2 receives 'Claude'
      act(() => {
        vi.advanceTimersByTime(65);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
      });
      const secondProvide = ws.send.mock.calls.at(-1)![0] as Uint8Array;
      await expect(decodeExtendedClipboardUtf8Provide(secondProvide.subarray(12))).resolves.toBe(
        'Claude',
      );

      // Settle 25ms -> '!' (0x21 down/up) and Enter (0xff0d down/up) flush immediately in order!
      ws.send.mockClear();
      act(() => {
        vi.advanceTimersByTime(25);
      });
      const flushedKeysyms = ws.send.mock.calls.map(([buf]) => {
        const f = buf as Uint8Array;
        return {
          down: f[1] === 1,
          keysym: new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false),
        };
      });
      expect(flushedKeysyms).toEqual([
        { down: true, keysym: 0x0021 },
        { down: false, keysym: 0x0021 },
        { down: true, keysym: 0xff0d },
        { down: false, keysym: 0xff0d },
      ]);

      // When queue is idle again, direct keyDown sends immediately at 0ms latency!
      ws.send.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'a', code: 'KeyA' });
      expect(ws.send).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('suppresses -AlwaysShared transient IME clipboard echoes, skips empty "" sendCutText to preserve non-text clipboards, auto-disconnects inline viewer on pop-out, and fixes autoConnect stale URL race', async () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;
    let hostClipboardValue = ''; // Empty host clipboard!
    const readClipboardText = vi.fn(async () => hostClipboardValue);
    const writeClipboardText = vi.fn(async (text: string) => {
      hostClipboardValue = text;
    });
    (window as unknown as { claudedeck: unknown }).claudedeck = {
      readClipboardText,
      writeClipboardText,
    };

    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    const buildServerProvideUtf8 = (text: string): ArrayBuffer => {
      const utf8 = new TextEncoder().encode(`${text}\0`);
      const raw = new Uint8Array(4 + utf8.byteLength);
      new DataView(raw.buffer).setUint32(0, utf8.byteLength, false);
      raw.set(utf8, 4);
      return buildServerExtClip(
        RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
        zlibWrapStored(raw),
      );
    };

    try {
      const onOpenPopout = vi.fn();
      const { unmount, rerender } = render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5905"
          wsEndpoint="ws://127.0.0.1:51111/vnc"
          wsToken="tok-inline"
          hostname="T14G4-ECHO"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
          onOpenPopout={onOpenPopout}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Echo-Guard-Desktop');

      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            new Uint8Array(4),
          ),
        });
      });
      await act(async () => {
        await Promise.resolve();
      });

      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      fireEvent.compositionEnd(imeProxy, { data: '临时输入不回写剪贴板' });

      // Echo #1 arrives while pasteDrainingRef === true -> MUST be ignored!
      const echo1 = buildServerProvideUtf8('临时输入不回写剪贴板');
      act(() => {
        ws.onmessage?.({ data: echo1 });
      });
      await flushAsyncProvideDecode(echo1);
      expect(writeClipboardText).not.toHaveBeenCalled();

      // Complete paste (40ms Ctrl+V + ACTION_REQUEST + 25ms settle) -> enters 160ms restoreClipboardTimerRef
      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
        vi.advanceTimersByTime(25);
      });

      // Echo #2 arrives while restoreClipboardTimerRef !== null -> MUST be ignored!
      const echo2 = buildServerProvideUtf8('临时输入不回写剪贴板');
      act(() => {
        ws.onmessage?.({ data: echo2 });
      });
      await flushAsyncProvideDecode(echo2);
      expect(writeClipboardText).not.toHaveBeenCalled();

      // Advance 160ms -> empty "" clipboard MUST NOT send rfb.sendCutText('') so non-text/image guest clipboards are preserved!
      ws.send.mockClear();
      act(() => {
        vi.advanceTimersByTime(160);
      });
      expect(ws.send).not.toHaveBeenCalled();

      // Echo #3 arrives 800ms later (from second -AlwaysShared viewer within 2500ms TTL) -> STILL ignored!
      const echo3 = buildServerProvideUtf8('临时输入不回写剪贴板');
      act(() => {
        vi.advanceTimersByTime(800);
        ws.onmessage?.({ data: echo3 });
      });
      await flushAsyncProvideDecode(echo3);
      expect(writeClipboardText).not.toHaveBeenCalled();
      expect(screen.getByTestId('vnc-guest-clipboard-preview').textContent).not.toContain(
        '临时输入不回写剪贴板',
      );

      // Clicking "Pop-out Window" while Connected MUST disconnect inline WebSocket first!
      expect(ws.close).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole('button', { name: /独立窗口放大/i }));
      expect(ws.close).toHaveBeenCalledTimes(1);
      expect(onOpenPopout).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Disconnected/);
      unmount();

      // Verify autoConnect stale targetUrl race fix: mount with wsEndpoint=null, then supply wsEndpoint
      mockWs.instances.length = 0;
      const { rerender: rerenderPopout } = render(
        <VncCanvasViewer
          endpoint={null}
          wsEndpoint={null}
          wsToken={null}
          hostname="T14G4-POPOUT-RACE"
          runtimeMode="local-vm"
          screenWidth={2560}
          screenHeight={1600}
          isRunning={true}
          autoConnect={true}
          popoutMode={true}
        />,
      );
      expect(mockWs.instances).toHaveLength(0);

      rerenderPopout(
        <VncCanvasViewer
          endpoint={null}
          wsEndpoint="ws://127.0.0.1:58888/live-bridge"
          wsToken="fresh-popout-token"
          hostname="T14G4-POPOUT-RACE"
          runtimeMode="local-vm"
          screenWidth={2560}
          screenHeight={1600}
          isRunning={true}
          autoConnect={true}
          popoutMode={true}
        />,
      );
      expect(mockWs.instances).toHaveLength(1);
      expect(mockWs.instances[0]!.url).toBe(
        'ws://127.0.0.1:58888/live-bridge?token=fresh-popout-token',
      );
      void rerender;
    } finally {
      vi.useRealTimers();
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('releases macOS Meta-held keys, suppresses IME cancel orphan KeyRelease, releases off-canvas drag mouseup, anchors 1:1 scrollport IME, maps horizontal wheel, optimizes canvas blit, and supports zh/en i18n', () => {
    const mockWs = installMockWebSocket();
    const putImageDataMock = vi.fn();
    const getContextCalls: Array<[string, unknown]> = [];
    const getContextSpy = vi
      .spyOn(HTMLCanvasElement.prototype, 'getContext')
      .mockImplementation(((contextId: string, options?: unknown) => {
        getContextCalls.push([contextId, options]);
        return {
          putImageData: putImageDataMock,
          drawImage: vi.fn(),
          fillRect: vi.fn(),
          beginPath: vi.fn(),
          moveTo: vi.fn(),
          lineTo: vi.fn(),
          stroke: vi.fn(),
          createImageData: (w: number, h: number) => ({
            width: w,
            height: h,
            data: new Uint8ClampedArray(w * h * 4),
          }),
        } as unknown as CanvasRenderingContext2D;
      }) as unknown as typeof HTMLCanvasElement.prototype.getContext);

    try {
      window.localStorage.setItem(UI_LANG_STORAGE_KEY, 'en');
      const { unmount } = render(
        <LocaleProvider>
          <VncCanvasViewer
            endpoint="ws://127.0.0.1:6080/vnc"
            hostname="T14G4-MAC-HARDEN"
            runtimeMode="local-vm"
            screenWidth={2560}
            screenHeight={1600}
            isRunning={true}
          />
        </LocaleProvider>,
      );

      // Verify English localization via LocaleProvider
      expect(screen.getByText('Linux Guest RFB / VNC Viewport')).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Connect VNC' })).toBeTruthy();
      expect(screen.getByText('Zero Secret Echo')).toBeTruthy();

      fireEvent.click(screen.getByRole('button', { name: 'Connect VNC' }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 2560, 1600, 'Mac-Hardened');

      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-MAC-HARDEN',
      ) as HTMLCanvasElement;
      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;

      // 1. Verify { alpha: false } requested on 2D canvas + fast Uint32Array opaque alpha fill
      const fbuRaw = new Uint8Array(4 + 12 + 8);
      const fbuView = new DataView(fbuRaw.buffer);
      fbuRaw[0] = 0;
      fbuView.setUint16(2, 1, false);
      fbuView.setUint16(8, 2, false);
      fbuView.setUint16(10, 1, false);
      fbuView.setInt32(12, 0, false);
      fbuRaw.set([11, 22, 33, 0, 44, 55, 66, 0], 16);
      act(() => {
        ws.onmessage?.({ data: fbuRaw.buffer });
      });
      expect(
        getContextCalls.some(
          ([id, opts]) =>
            id === '2d' &&
            typeof opts === 'object' &&
            opts !== null &&
            (opts as { alpha?: boolean }).alpha === false,
        ),
      ).toBe(true);
      expect(putImageDataMock).toHaveBeenCalledTimes(1);
      const blittedImg = putImageDataMock.mock.calls[0]![0] as { data: Uint8ClampedArray };
      expect(Array.from(blittedImg.data)).toEqual([11, 22, 33, 255, 44, 55, 66, 255]);

      // Verify unchanged DesktopSize (2560x1600 -> 2560x1600) does NOT reassign canvas.width/height
      const widthSetterSpy = vi.spyOn(canvas, 'width', 'set');
      const heightSetterSpy = vi.spyOn(canvas, 'height', 'set');
      const sameResize = new Uint8Array(16);
      const srView = new DataView(sameResize.buffer);
      sameResize[0] = 0;
      srView.setUint16(2, 1, false);
      srView.setUint16(8, 2560, false);
      srView.setUint16(10, 1600, false);
      srView.setInt32(12, RFB_ENCODING_DESKTOP_SIZE, false);
      act(() => {
        ws.onmessage?.({ data: sameResize.buffer });
      });
      expect(widthSetterSpy).not.toHaveBeenCalled();
      expect(heightSetterSpy).not.toHaveBeenCalled();
      widthSetterSpy.mockRestore();
      heightSetterSpy.mockRestore();

      // 2. macOS Command (Meta) stuck-key release: Cmd+Enter & Cmd+Backspace without keyup for Enter/Backspace
      ws.send.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'Shift', code: 'ShiftLeft' });
      fireEvent.keyDown(imeProxy, { key: 'Meta', code: 'MetaLeft', metaKey: true });
      fireEvent.keyDown(imeProxy, { key: 'Enter', code: 'Enter', metaKey: true });
      fireEvent.keyDown(imeProxy, { key: 'Backspace', code: 'Backspace', metaKey: true });
      ws.send.mockClear();

      // Releasing MetaLeft MUST release Meta (0xffe7) + non-modifiers Enter (0xff0d) & Backspace (0xff08),
      // while keeping held modifier ShiftLeft (0xffe1) pressed!
      fireEvent.keyUp(imeProxy, { key: 'Meta', code: 'MetaLeft' });
      const metaReleaseFrames = ws.send.mock.calls.map(([buf]) => {
        const f = buf as Uint8Array;
        return {
          down: f[1] === 1,
          keysym: new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false),
        };
      });
      expect(metaReleaseFrames).toEqual([
        { down: false, keysym: 0xffe7 },
        { down: false, keysym: 0xff0d },
        { down: false, keysym: 0xff08 },
      ]);
      // Releasing ShiftLeft afterwards sends Shift up cleanly
      ws.send.mockClear();
      fireEvent.keyUp(imeProxy, { key: 'Shift', code: 'ShiftLeft' });
      expect(ws.send).toHaveBeenCalledTimes(1);

      // 3. IME cancel orphan KeyRelease fix: Escape / Backspace canceling preedit (empty compositionEnd)
      //    MUST NOT leak unpaired KeyRelease to X11!
      ws.send.mockClear();
      fireEvent.compositionStart(imeProxy);
      fireEvent.compositionEnd(imeProxy, { data: '' });
      fireEvent.keyUp(imeProxy, { key: 'Escape', code: 'Escape' });
      fireEvent.keyUp(imeProxy, { key: 'Backspace', code: 'Backspace' });
      expect(ws.send).toHaveBeenCalledTimes(0);

      // 4. Off-canvas pointer drag release: mousedown inside canvas -> mousemove & mouseup on window outside canvas
      vi.spyOn(canvas, 'getBoundingClientRect').mockReturnValue({
        left: 0,
        top: 0,
        width: 1280,
        height: 800,
        right: 1280,
        bottom: 800,
        x: 0,
        y: 0,
        toJSON: () => ({}),
      });
      ws.send.mockClear();
      fireEvent.mouseDown(canvas, { button: 0, buttons: 1, clientX: 100, clientY: 100 });
      expect(ws.send).toHaveBeenCalledTimes(1);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[1]).toBe(1);

      act(() => {
        window.dispatchEvent(
          new MouseEvent('mousemove', { buttons: 1, clientX: 2000, clientY: 1500, bubbles: true }),
        );
        window.dispatchEvent(
          new MouseEvent('mouseup', {
            button: 0,
            buttons: 0,
            clientX: 5000,
            clientY: 5000,
            bubbles: true,
          }),
        );
      });
      expect(ws.send).toHaveBeenCalledTimes(3);
      const offCanvasUp = ws.send.mock.calls[2]![0] as Uint8Array;
      const upView = new DataView(offCanvasUp.buffer, offCanvasUp.byteOffset, offCanvasUp.byteLength);
      expect(offCanvasUp[0]).toBe(5);
      expect(offCanvasUp[1]).toBe(0); // button released!
      expect(upView.getUint16(2, false)).toBe(2559); // clamped to fbWidth - 1
      expect(upView.getUint16(4, false)).toBe(1599); // clamped to fbHeight - 1

      // 5. 1:1 scrollport imeAnchor fix: includes scrollLeft/scrollTop so scrolled 1:1 mode never jumps to (0,0)
      fireEvent.click(screen.getByRole('button', { name: /1:1/i }));
      const stageEl = imeProxy.parentElement as HTMLDivElement;
      Object.defineProperty(stageEl, 'scrollLeft', { configurable: true, value: 900 });
      Object.defineProperty(stageEl, 'scrollTop', { configurable: true, value: 500 });
      Object.defineProperty(stageEl, 'clientWidth', { configurable: true, value: 800 });
      Object.defineProperty(stageEl, 'clientHeight', { configurable: true, value: 600 });
      vi.spyOn(stageEl, 'getBoundingClientRect').mockReturnValue({
        left: 100,
        top: 60,
        width: 800,
        height: 600,
        right: 900,
        bottom: 660,
        x: 100,
        y: 60,
        toJSON: () => ({}),
      });
      fireEvent.mouseDown(canvas, { button: 0, buttons: 1, clientX: 350, clientY: 260 });
      fireEvent.mouseUp(canvas, { button: 0, buttons: 0, clientX: 350, clientY: 260 });
      expect(imeProxy.style.left).toBe('1150px'); // 350 - 100 + 900
      expect(imeProxy.style.top).toBe('700px'); // 260 - 60 + 500

      // 6. Horizontal trackpad scroll -> X11 button 6 (mask 32, left) & button 7 (mask 64, right)
      ws.send.mockClear();
      const wheelLeft = new WheelEvent('wheel', {
        deltaX: -90,
        deltaY: 0,
        clientX: 300,
        clientY: 200,
        bubbles: true,
        cancelable: true,
      });
      const wheelRight = new WheelEvent('wheel', {
        deltaX: 110,
        deltaY: 15,
        clientX: 300,
        clientY: 200,
        bubbles: true,
        cancelable: true,
      });
      act(() => {
        canvas.dispatchEvent(wheelLeft);
        canvas.dispatchEvent(wheelRight);
      });
      expect(wheelLeft.defaultPrevented).toBe(true);
      expect(wheelRight.defaultPrevented).toBe(true);
      expect(ws.send).toHaveBeenCalledTimes(4);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[1]).toBe(32); // button 6 left press
      expect((ws.send.mock.calls[1]![0] as Uint8Array)[1]).toBe(0); // release
      expect((ws.send.mock.calls[2]![0] as Uint8Array)[1]).toBe(64); // button 7 right press
      expect((ws.send.mock.calls[3]![0] as Uint8Array)[1]).toBe(0); // release

      unmount();
    } finally {
      window.localStorage.removeItem(UI_LANG_STORAGE_KEY);
      getContextSpy.mockRestore();
      mockWs.restore();
    }
  });

  it('threads profileId and explicit { userInitiated: true } paste options through readClipboardText and writeClipboardText', async () => {
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;
    const readClipboardText = vi.fn(async () => 'explicit-paste-payload');
    const writeClipboardText = vi.fn(async () => undefined);
    (window as unknown as { claudedeck: unknown }).claudedeck = {
      readClipboardText,
      writeClipboardText,
    };

    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-CLIP-GUARD"
          runtimeMode="local-vm"
          profileId="prof-clip-1"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Clip-Guard-Desktop');

      // 1. Extended clipboard CAPS negotiation triggers passive auto-sync ({ userInitiated: false, profileId })
      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            new Uint8Array(4),
          ),
        });
      });
      await waitFor(() => {
        expect(readClipboardText).toHaveBeenCalledWith({
          userInitiated: false,
          profileId: 'prof-clip-1',
        });
      });

      // 2. Guest ServerCutText passes { profileId: 'prof-clip-1' } as 2nd argument to writeClipboardText
      const cutLatin1 = new TextEncoder().encode('guest-secret-clip');
      const serverCutFrame = new Uint8Array(8 + cutLatin1.byteLength);
      serverCutFrame[0] = 3;
      new DataView(serverCutFrame.buffer).setUint32(4, cutLatin1.byteLength, false);
      serverCutFrame.set(cutLatin1, 8);
      act(() => {
        ws.onmessage?.({ data: serverCutFrame.buffer });
      });
      await waitFor(() => {
        expect(writeClipboardText).toHaveBeenCalledWith('guest-secret-clip', {
          profileId: 'prof-clip-1',
        });
      });

      // 3. Explicit Cmd+V invokes readClipboardText with { userInitiated: true, profileId: 'prof-clip-1' }
      readClipboardText.mockClear();
      const imeProxy = screen.getByTestId('vnc-ime-proxy');
      fireEvent.keyDown(imeProxy, { key: 'v', code: 'KeyV', metaKey: true });
      await waitFor(() => {
        expect(readClipboardText).toHaveBeenCalledWith({
          userInitiated: true,
          profileId: 'prof-clip-1',
        });
      });
    } finally {
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('releases ShiftLeft before pasting shifted Chinese punctuation (？ ：) so guest receives Ctrl+V instead of Ctrl+Shift+V', () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-SHIFT-PUNCT"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Shift-Punct-Desktop');

      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            new Uint8Array(4),
          ),
        });
      });

      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      ws.send.mockClear();

      // User holds ShiftLeft then presses '/' -> macOS Chinese IME produces '？' with shiftKey: true
      fireEvent.keyDown(imeProxy, { key: 'Shift', code: 'ShiftLeft', shiftKey: true });
      fireEvent.keyDown(imeProxy, { key: '？', code: 'Slash', shiftKey: true });

      // Advance 40ms lead delay so Ctrl+V is transmitted
      act(() => {
        vi.advanceTimersByTime(40);
      });

      const keyEvents = ws.send.mock.calls
        .map(([buf]) => buf as Uint8Array)
        .filter((f) => f[0] === 4)
        .map((f) => ({
          down: f[1] === 1,
          keysym: new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false),
        }));

      // ShiftLeft (0xffe1) MUST be released BEFORE Control_L (0xffe3) + 'v' (0x0076) is sent!
      expect(keyEvents).toEqual([
        { down: true, keysym: 0xffe1 }, // Shift_L down
        { down: false, keysym: 0xffe1 }, // Shift_L up BEFORE paste!
        { down: true, keysym: 0xffe3 }, // Control_L down
        { down: true, keysym: 0x0076 }, // 'v' down (pure Ctrl+V, NOT Ctrl+Shift+V!)
        { down: false, keysym: 0x0076 }, // 'v' up
        { down: false, keysym: 0xffe3 }, // Control_L up
      ]);

      // Subsequent physical ShiftLeft release does not emit a duplicate KeyRelease
      ws.send.mockClear();
      fireEvent.keyUp(imeProxy, { key: 'Shift', code: 'ShiftLeft' });
      expect(ws.send).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
      mockWs.restore();
    }
  });

  it('resets isComposing and clears uncommitted hidden IME textarea on window blur and surface blur so subsequent ASCII typing works', () => {
    const mockWs = installMockWebSocket();
    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-BLUR-IME"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC \(Connect\)/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Blur-IME-Desktop');

      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      ws.send.mockClear();

      // 1. Start Pinyin composition, populate uncommitted preedit in <textarea>, then Cmd+Tab (window blur) without compositionEnd
      fireEvent.compositionStart(imeProxy);
      imeProxy.value = 'nihao';
      fireEvent.keyDown(imeProxy, { key: 'n', code: 'KeyN' });
      expect(ws.send).not.toHaveBeenCalled();

      act(() => {
        window.dispatchEvent(new Event('blur'));
      });
      expect(imeProxy.value).toBe('');

      // User returns and types ASCII 'a' -> MUST NOT be locked out by stuck isComposingRef or prepend 'nihao'!
      fireEvent.keyDown(imeProxy, { key: 'a', code: 'KeyA' });
      fireEvent.keyUp(imeProxy, { key: 'a', code: 'KeyA' });
      expect(ws.send).toHaveBeenCalledTimes(2);
      const firstKey = ws.send.mock.calls[0]![0] as Uint8Array;
      expect(firstKey[0]).toBe(4);
      expect(firstKey[1]).toBe(1);
      expect(new DataView(firstKey.buffer).getUint32(4, false)).toBe(0x0061);

      // 2. Surface blur mid-composition also clears uncommitted <textarea> value and resets isComposingRef
      ws.send.mockClear();
      fireEvent.compositionStart(imeProxy);
      imeProxy.value = 'zhong';
      fireEvent.blur(imeProxy);
      expect(imeProxy.value).toBe('');

      fireEvent.keyDown(imeProxy, { key: 'b', code: 'KeyB' });
      expect(ws.send).toHaveBeenCalledTimes(1);
      const secondKey = ws.send.mock.calls[0]![0] as Uint8Array;
      expect(new DataView(secondKey.buffer).getUint32(4, false)).toBe(0x0062);
    } finally {
      mockWs.restore();
    }
  });

  it('reconnects autoConnect cleanly across React StrictMode simulated remount and transient isRunning true -> false -> true flicker', () => {
    const mockWs = installMockWebSocket();
    try {
      const { rerender, unmount } = render(
        <React.StrictMode>
          <VncCanvasViewer
            endpoint="vnc://127.0.0.1:5909"
            wsEndpoint="ws://127.0.0.1:59080/vnc"
            wsToken="strict-mode-token"
            autoVncPassword="strict-pass-v1"
            hostname="T14G4-STRICT"
            profileName="Strict-Popout"
            runtimeMode="local-vm"
            screenWidth={2560}
            screenHeight={1600}
            isRunning={true}
            autoConnect={true}
            popoutMode={true}
          />
        </React.StrictMode>,
      );

      // StrictMode mounts -> cleans up (closes WS #0) -> remounts -> MUST open WS #1 and NOT stall on Preview Ready!
      expect(mockWs.instances.length).toBeGreaterThanOrEqual(2);
      const activeAfterStrict = mockWs.instances.at(-1)!;
      expect(activeAfterStrict.url).toBe('ws://127.0.0.1:59080/vnc?token=strict-mode-token');
      expect(activeAfterStrict.readyState).not.toBe(3); // NOT closed!
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Connecting|连接中/);

      completeRfbHandshake(activeAfterStrict, 2560, 1600, 'Strict-Desktop');
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Connected|已连接/);

      // Transient isRunning true -> false -> true flicker with identical wsEndpoint & wsToken MUST reconnect!
      const countBeforeFlicker = mockWs.instances.length;
      rerender(
        <React.StrictMode>
          <VncCanvasViewer
            endpoint="vnc://127.0.0.1:5909"
            wsEndpoint="ws://127.0.0.1:59080/vnc"
            wsToken="strict-mode-token"
            autoVncPassword="strict-pass-v1"
            hostname="T14G4-STRICT"
            profileName="Strict-Popout"
            runtimeMode="local-vm"
            screenWidth={2560}
            screenHeight={1600}
            isRunning={false}
            autoConnect={true}
            popoutMode={true}
          />
        </React.StrictMode>,
      );
      expect(activeAfterStrict.close).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Disconnected|未连接/);

      rerender(
        <React.StrictMode>
          <VncCanvasViewer
            endpoint="vnc://127.0.0.1:5909"
            wsEndpoint="ws://127.0.0.1:59080/vnc"
            wsToken="strict-mode-token"
            autoVncPassword="strict-pass-v1"
            hostname="T14G4-STRICT"
            profileName="Strict-Popout"
            runtimeMode="local-vm"
            screenWidth={2560}
            screenHeight={1600}
            isRunning={true}
            autoConnect={true}
            popoutMode={true}
          />
        </React.StrictMode>,
      );
      expect(mockWs.instances.length).toBeGreaterThan(countBeforeFlicker);
      const reconnectedWs = mockWs.instances.at(-1)!;
      expect(reconnectedWs.url).toBe('ws://127.0.0.1:59080/vnc?token=strict-mode-token');
      expect(reconnectedWs.readyState).not.toBe(3);
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Connecting|连接中/);

      unmount();
    } finally {
      mockWs.restore();
    }
  });

  it('preserves guest Cmd+C & ServerCutText during 160ms post-IME window, cancels stale clipboard restore, respects Manual Sync, awaits async onOpenPopout, and caches 2D context', async () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;
    let hostClipboardValue = 'initial-host-clipboard';
    const readClipboardText = vi.fn(async () => hostClipboardValue);
    const writeClipboardText = vi.fn(async (text: string) => {
      hostClipboardValue = text;
    });
    (window as unknown as { claudedeck: unknown }).claudedeck = {
      readClipboardText,
      writeClipboardText,
    };

    const putImageDataMock = vi.fn();
    const drawImageMock = vi.fn();
    let getContextCount = 0;
    const getContextSpy = vi
      .spyOn(HTMLCanvasElement.prototype, 'getContext')
      .mockImplementation((() => {
        getContextCount += 1;
        return {
          putImageData: putImageDataMock,
          drawImage: drawImageMock,
          createImageData: (w: number, h: number) => ({
            width: w,
            height: h,
            data: new Uint8ClampedArray(w * h * 4),
          }),
        } as unknown as CanvasRenderingContext2D;
      }) as unknown as typeof HTMLCanvasElement.prototype.getContext);

    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    const buildServerProvideUtf8 = (text: string): ArrayBuffer => {
      const utf8 = new TextEncoder().encode(`${text}\0`);
      const raw = new Uint8Array(4 + utf8.byteLength);
      new DataView(raw.buffer).setUint32(0, utf8.byteLength, false);
      raw.set(utf8, 4);
      return buildServerExtClip(
        RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
        zlibWrapStored(raw),
      );
    };

    try {
      let popoutShouldFail = true;
      let resolvePopoutOpen!: () => void;
      const onOpenPopout = vi.fn(() => {
        if (popoutShouldFail) {
          return Promise.reject(new Error('Window quota exceeded'));
        }
        return new Promise<void>((resolve) => {
          resolvePopoutOpen = resolve;
        });
      });

      render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5910"
          wsEndpoint="ws://127.0.0.1:59100/vnc"
          wsToken="tok-post-ime"
          hostname="T14G4-CLIP-RACE"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
          onOpenPopout={onOpenPopout}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Clip-Race-Desktop');

      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            new Uint8Array(4),
          ),
        });
      });
      await act(async () => {
        await Promise.resolve();
      });

      // 1. IME commit ('中文输入') -> completes paste -> enters 160ms restoreClipboardTimerRef window
      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      fireEvent.compositionEnd(imeProxy, { data: '中文输入' });
      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
        vi.advanceTimersByTime(25);
      });

      // At +30ms into the 160ms restore window, user presses Cmd+C and guest emits new ServerCutText!
      act(() => {
        vi.advanceTimersByTime(30);
      });
      ws.send.mockClear();
      writeClipboardText.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'c', code: 'KeyC', metaKey: true });
      act(() => {
        ws.onmessage?.({ data: buildServerProvideUtf8('fresh-guest-copy-after-ime') });
      });

      // Genuine guest copy MUST NOT be dropped and MUST sync to host clipboard!
      await waitForUnderFakeTimers(() => {
        expect(screen.getByTestId('vnc-guest-clipboard-preview').textContent).toBe(
          'fresh-guest-copy-after-ime',
        );
        expect(writeClipboardText).toHaveBeenCalledWith('fresh-guest-copy-after-ime');
      });

      // Advance past 160ms -> cancelled restore timer MUST NOT overwrite guest clipboard with 'initial-host-clipboard'!
      ws.send.mockClear();
      act(() => {
        vi.advanceTimersByTime(200);
      });
      expect(ws.send).not.toHaveBeenCalled();

      // 2. Also verify genuine ServerCutText WITHOUT prior Cmd+C (e.g. clicking "Copy" button in guest UI) during 160ms window cancels restore timer!
      fireEvent.compositionEnd(imeProxy, { data: '第二段中文' });
      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
        vi.advanceTimersByTime(25);
      });
      writeClipboardText.mockClear();
      act(() => {
        ws.onmessage?.({ data: buildServerProvideUtf8('ui-button-guest-copy') });
      });
      await waitForUnderFakeTimers(() => {
        expect(writeClipboardText).toHaveBeenCalledWith('ui-button-guest-copy');
      });
      ws.send.mockClear();
      act(() => {
        vi.advanceTimersByTime(200);
      });
      expect(ws.send).not.toHaveBeenCalled();

      // 3. Switch to Manual Sync (autoClipboardSync = false): guestClipboard ('ui-button-guest-copy') is restored,
      //    and if guestClipboard is empty (""), stale lastHostClipboardRef MUST NEVER leak into guest!
      fireEvent.click(screen.getByRole('button', { name: /双向自动同步/i }));
      expect(screen.getByRole('button', { name: /手动同步/i }).getAttribute('aria-pressed')).toBe(
        'false',
      );
      // Clear guestClipboard via empty Latin-1 ServerCutText while lastHostClipboardRef still holds 'ui-button-guest-copy'
      const emptyServerCut = new Uint8Array(8);
      emptyServerCut[0] = 3;
      act(() => {
        ws.onmessage?.({ data: emptyServerCut.buffer });
      });
      fireEvent.compositionEnd(imeProxy, { data: '手动模式不回写宿主剪贴板' });
      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
        vi.advanceTimersByTime(25);
      });
      ws.send.mockClear();
      act(() => {
        vi.advanceTimersByTime(200);
      });
      expect(ws.send).not.toHaveBeenCalled(); // Stale lastHostClipboardRef NOT sent when autoClipboardSync=false!

      // 4. Verify 2D canvas context is cached across multiple Raw + CopyRect rects (getContext called once!)
      getContextCount = 0;
      const fbuMulti = new Uint8Array(4 + 12 + 8 + 12 + 8 + 16);
      const fbuView = new DataView(fbuMulti.buffer);
      fbuMulti[0] = 0;
      fbuView.setUint16(2, 3, false); // 3 rects
      // Rect 1: Raw 2x1 at (0,0)
      fbuView.setUint16(8, 2, false);
      fbuView.setUint16(10, 1, false);
      fbuMulti.set([1, 2, 3, 255, 4, 5, 6, 255], 16);
      // Rect 2: Raw 2x1 at (2,0)
      fbuView.setUint16(24, 2, false);
      fbuView.setUint16(28, 2, false);
      fbuView.setUint16(30, 1, false);
      fbuMulti.set([7, 8, 9, 255, 10, 11, 12, 255], 36);
      // Rect 3: CopyRect 2x1 from (0,0) to (4,0)
      fbuView.setUint16(44, 4, false);
      fbuView.setUint16(48, 2, false);
      fbuView.setUint16(50, 1, false);
      fbuView.setInt32(52, 1, false);
      act(() => {
        ws.onmessage?.({ data: fbuMulti.buffer });
      });
      expect(putImageDataMock).toHaveBeenCalledTimes(2);
      expect(drawImageMock).toHaveBeenCalledTimes(1);
      expect(getContextCount).toBe(1);

      // 5. Async onOpenPopout rejection keeps embedded VNC session alive & shows error feedback; resolution disconnects cleanly!
      fireEvent.click(screen.getByRole('button', { name: /独立窗口放大/i }));
      await act(async () => {
        await Promise.resolve();
      });
      expect(ws.close).not.toHaveBeenCalled();
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Connected|已连接/);
      expect(screen.getByTestId('vnc-clipboard-feedback').textContent).toContain(
        'Window quota exceeded',
      );

      // Now allow onOpenPopout to succeed asynchronously -> disconnects ONLY after Promise resolves!
      popoutShouldFail = false;
      fireEvent.click(screen.getByRole('button', { name: /独立窗口放大/i }));
      expect(ws.close).not.toHaveBeenCalled(); // Still awaiting openVncPopoutWindow!
      await act(async () => {
        resolvePopoutOpen();
        await Promise.resolve();
      });
      expect(ws.close).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Disconnected|未连接/);
    } finally {
      vi.useRealTimers();
      getContextSpy.mockRestore();
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('performs bounded exponential-backoff auto-reconnect ([600, 1200, 2500, 5000]ms, max 4) with Cancel Retry and Reconnect Now overlay controls', () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    try {
      const { unmount } = render(
        <VncCanvasViewer
          endpoint="vnc://127.0.0.1:5901"
          wsEndpoint="ws://127.0.0.1:59200/vnc"
          wsToken="auto-retry-secret"
          hostname="T14G4-RETRY"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      expect(mockWs.instances).toHaveLength(1);
      expect(mockWs.instances[0]!.url).toBe('ws://127.0.0.1:59200/vnc?token=auto-retry-secret');
      completeRfbHandshake(mockWs.instances[0]!, 1920, 1080, 'Retry-Desktop');

      // Abnormal close (code 1006) after handshake schedules 4 bounded backoff attempts: 600, 1200, 2500, 5000ms
      const expectedBackoffs = [600, 1200, 2500, 5000] as const;
      for (let i = 0; i < expectedBackoffs.length; i += 1) {
        const currentWs = mockWs.instances[i]!;
        act(() => {
          currentWs.onclose?.({ code: 1006 });
        });
        expect(screen.getByTestId('vnc-overlay-reconnect-btn')).toBeTruthy();
        expect(screen.getByTestId('vnc-overlay-cancel-retry-btn')).toBeTruthy();

        // Does NOT reconnect before backoff expires
        act(() => {
          vi.advanceTimersByTime(expectedBackoffs[i]! - 10);
        });
        expect(mockWs.instances).toHaveLength(i + 1);

        // Reconnects on exact backoff boundary with token intact
        act(() => {
          vi.advanceTimersByTime(10);
        });
        expect(mockWs.instances).toHaveLength(i + 2);
        expect(mockWs.instances[i + 1]!.url).toBe(
          'ws://127.0.0.1:59200/vnc?token=auto-retry-secret',
        );
      }

      // After 4 failed retry attempts, 5th abnormal close stops auto-reconnecting
      const fifthWs = mockWs.instances[4]!;
      act(() => {
        fifthWs.onclose?.({ code: 1006 });
        vi.advanceTimersByTime(20000);
      });
      expect(mockWs.instances).toHaveLength(5);
      expect(screen.queryByTestId('vnc-overlay-cancel-retry-btn')).toBeNull();
      expect(screen.getByTestId('vnc-overlay-reconnect-btn')).toBeTruthy();

      // Clicking "立即重连 / Reconnect Now" resets retry counter and connects immediately
      fireEvent.click(screen.getByTestId('vnc-overlay-reconnect-btn'));
      expect(mockWs.instances).toHaveLength(6);
      completeRfbHandshake(mockWs.instances[5]!, 1920, 1080, 'Recovered-Desktop');
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Connected|已连接/);

      // Drop again, then click "取消自动重连 / Cancel Retry" -> stops timer cleanly
      act(() => {
        mockWs.instances[5]!.onclose?.({ code: 1006 });
      });
      fireEvent.click(screen.getByTestId('vnc-overlay-cancel-retry-btn'));
      act(() => {
        vi.advanceTimersByTime(10000);
      });
      expect(mockWs.instances).toHaveLength(6);

      unmount();
    } finally {
      vi.useRealTimers();
      mockWs.restore();
    }
  });

  it('truncates 4 MiB ServerCutText DOM preview to <=240 chars (title <=512) while keeping full payload in ref, deduplicates mousemove, accumulates 24px wheel glides, and maps Mac shortcuts & cursor styles', async () => {
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;
    const writeClipboardText = vi.fn(async () => undefined);
    (window as unknown as { claudedeck: unknown }).claudedeck = {
      writeClipboardText,
    };

    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-UX"
          runtimeMode="local-vm"
          profileId="prof-ux-1"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'UX-Desktop');

      // 1. 4 MiB ServerCutText: DOM preview capped to <=240 chars & title <=512 chars, while full 4 MiB copies intact!
      const fourMibLen = 4 * 1024 * 1024;
      const fourMibFrame = new Uint8Array(8 + fourMibLen);
      fourMibFrame[0] = 3; // ServerCutText
      new DataView(fourMibFrame.buffer).setUint32(4, fourMibLen, false);
      fourMibFrame.fill(0x41, 8); // 'A' * 4 MiB
      fourMibFrame[8 + fourMibLen - 1] = 0x5a; // trailing 'Z'

      // Turn off auto-sync first so we specifically test manual Copy Guest Clipboard button too
      fireEvent.click(screen.getByRole('button', { name: /双向自动同步/i }));

      act(() => {
        ws.onmessage?.({ data: fourMibFrame.buffer });
      });

      const previewEl = screen.getByTestId('vnc-guest-clipboard-preview');
      expect((previewEl.textContent ?? '').length).toBeLessThanOrEqual(240);
      expect((previewEl.getAttribute('title') ?? '').length).toBeLessThanOrEqual(512);

      fireEvent.click(screen.getByRole('button', { name: /复制 Guest 剪贴板/i }));
      await waitFor(() => {
        expect(writeClipboardText).toHaveBeenCalledTimes(1);
      });
      const copiedArg = (writeClipboardText.mock.calls[0] as unknown[] | undefined)?.[0] as string;
      expect(copiedArg.length).toBe(fourMibLen);
      expect(copiedArg.endsWith('Z')).toBe(true);

      // 2. Pointer move deduplication: consecutive moves mapping to identical (x, y) & mask emit 1 frame while calling getBoundingClientRect
      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-UX',
      ) as HTMLCanvasElement;
      const rectSpy = vi.spyOn(canvas, 'getBoundingClientRect').mockReturnValue({
        left: 0,
        top: 0,
        width: 960,
        height: 540,
        right: 960,
        bottom: 540,
        x: 0,
        y: 0,
        toJSON: () => ({}),
      });

      ws.send.mockClear();
      fireEvent.mouseMove(canvas, { clientX: 100.1, clientY: 50.1, buttons: 0 });
      fireEvent.mouseMove(canvas, { clientX: 100.2, clientY: 50.2, buttons: 0 }); // maps to identical (200, 100)
      expect(rectSpy).toHaveBeenCalledTimes(2);
      expect(ws.send).toHaveBeenCalledTimes(1);

      fireEvent.mouseMove(canvas, { clientX: 105, clientY: 55, buttons: 0 }); // maps to (210, 110)
      expect(ws.send).toHaveBeenCalledTimes(2);

      // 3. Smooth 24px pixel-mode trackpad wheel accumulator: 2px / 8px glides accumulate to 24px before emitting 1 X11 click (2 frames)
      ws.send.mockClear();
      for (let i = 0; i < 2; i += 1) {
        const tinyWheel = new WheelEvent('wheel', {
          deltaY: 8,
          deltaMode: 0,
          clientX: 120,
          clientY: 80,
          bubbles: true,
          cancelable: true,
        });
        act(() => {
          canvas.dispatchEvent(tinyWheel);
        });
        expect(tinyWheel.defaultPrevented).toBe(true);
      }
      expect(ws.send).toHaveBeenCalledTimes(0);

      act(() => {
        canvas.dispatchEvent(
          new WheelEvent('wheel', {
            deltaY: 8,
            deltaMode: 0,
            clientX: 120,
            clientY: 80,
            bubbles: true,
            cancelable: true,
          }),
        );
      });
      expect(ws.send).toHaveBeenCalledTimes(2); // 8 + 8 + 8 = 24px -> 1 X11 scroll click (press + release)

      // 4. Mac shortcuts Cmd+S, Cmd+N, Cmd+/, Cmd+[, Cmd+] map to guest Ctrl+*, while Cmd+Enter is NOT mapped to Ctrl+Enter
      const imeProxy = screen.getByTestId('vnc-ime-proxy');
      for (const ch of ['s', 'n', '/', '[', ']']) {
        ws.send.mockClear();
        fireEvent.keyDown(imeProxy, { key: ch, metaKey: true });
        expect(ws.send).toHaveBeenCalledTimes(4); // Ctrl down, key down, key up, Ctrl up
      }
      ws.send.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'Enter', code: 'Enter', metaKey: true });
      expect(ws.send).toHaveBeenCalledTimes(1); // Plain Enter KeyPress (0xff0d), NOT Ctrl+Enter!
      expect(
        new DataView((ws.send.mock.calls[0]![0] as Uint8Array).buffer).getUint32(4, false),
      ).toBe(0xff0d);

      // 5. 3-way cursor style toggle (dot / pointer / crosshair)
      expect(canvas.className).toContain('vnc-viewer__canvas--cursor-dot');
      fireEvent.click(screen.getByTestId('vnc-cursor-pointer'));
      expect(canvas.className).toContain('vnc-viewer__canvas--cursor-pointer');
      fireEvent.click(screen.getByTestId('vnc-cursor-crosshair'));
      expect(canvas.className).toContain('vnc-viewer__canvas--cursor-crosshair');
    } finally {
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('coalesces multi-rect ImageData dirty-box blits into a single putImageData call, forwards Right modifiers & macOS Option+F/Dead chords, and releases stuck modifiers on visibilitychange(hidden)', () => {
    const mockWs = installMockWebSocket();
    const originalImageData = (globalThis as Record<string, unknown>).ImageData;
    let imageDataAllocCount = 0;

    class MockImageData {
      readonly width: number;
      readonly height: number;
      readonly data: Uint8ClampedArray;
      constructor(widthOrData: number | Uint8ClampedArray, widthOrHeight: number, maybeHeight?: number) {
        imageDataAllocCount += 1;
        if (typeof widthOrData === 'number') {
          this.width = widthOrData;
          this.height = widthOrHeight;
          this.data = new Uint8ClampedArray(this.width * this.height * 4);
        } else {
          this.width = widthOrHeight;
          this.height = maybeHeight ?? 1;
          this.data = widthOrData;
        }
      }
    }
    (globalThis as Record<string, unknown>).ImageData = MockImageData;

    const putImageDataMock = vi.fn();
    const getContextSpy = vi
      .spyOn(HTMLCanvasElement.prototype, 'getContext')
      .mockImplementation((() =>
        ({
          putImageData: putImageDataMock,
          drawImage: vi.fn(),
        }) as unknown as CanvasRenderingContext2D) as unknown as typeof HTMLCanvasElement.prototype.getContext);

    try {
      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-DIRTY-BLIT"
          runtimeMode="local-vm"
          screenWidth={100}
          screenHeight={80}
          pixelRatio={2}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 100, 80, 'DirtyBox-Desktop');

      // Persistent fbImageData allocated once on ServerInit (100x80)
      expect(imageDataAllocCount).toBe(1);

      // Feed 2 disjoint Raw rects in a single FramebufferUpdate:
      // Rect 1: (10, 12) 2x1, Rect 2: (30, 40) 2x2 -> coalesced dirty box (10, 12) -> (32, 42) => 22x30!
      const rect1 = new Uint8Array(12 + 8);
      const r1v = new DataView(rect1.buffer);
      r1v.setUint16(0, 10, false);
      r1v.setUint16(2, 12, false);
      r1v.setUint16(4, 2, false);
      r1v.setUint16(6, 1, false);
      rect1.set([10, 20, 30, 0, 40, 50, 60, 0], 12);

      const rect2 = new Uint8Array(12 + 16);
      const r2v = new DataView(rect2.buffer);
      r2v.setUint16(0, 30, false);
      r2v.setUint16(2, 40, false);
      r2v.setUint16(4, 2, false);
      r2v.setUint16(6, 2, false);
      rect2.set(new Array(16).fill(99), 12);

      const fbuHeader = new Uint8Array([0, 0, 0, 2]);
      const coalescedMsg = concatBytes(fbuHeader, rect1, rect2);
      act(() => {
        ws.onmessage?.({
          data: coalescedMsg.buffer.slice(
            coalescedMsg.byteOffset,
            coalescedMsg.byteOffset + coalescedMsg.byteLength,
          ),
        });
      });

      // Zero extra ImageData allocations; single coalesced dirty-box putImageData call!
      expect(imageDataAllocCount).toBe(1);
      expect(putImageDataMock).toHaveBeenCalledTimes(1);
      expect(putImageDataMock.mock.calls[0]!.slice(1)).toEqual([0, 0, 10, 12, 22, 30]);
      const fbImg = putImageDataMock.mock.calls[0]![0] as MockImageData;
      const pxOffset = (12 * 100 + 10) * 4;
      expect(Array.from(fbImg.data.slice(pxOffset, pxOffset + 8))).toEqual([
        10, 20, 30, 255, 40, 50, 60, 255,
      ]);

      // Verify Retina 1:1 logical scaling (pixelRatio=2 -> 50px x 40px logical CSS box)
      fireEvent.click(screen.getByRole('button', { name: /1:1/i }));
      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-DIRTY-BLIT',
      ) as HTMLCanvasElement;
      expect(canvas.style.width).toBe('50px');
      expect(canvas.style.height).toBe('40px');

      // Right-hand modifiers & macOS Option+F ('ƒ') / Option+N ('Dead') forwarding
      const imeProxy = screen.getByTestId('vnc-ime-proxy');
      ws.send.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'Alt', code: 'AltRight', altKey: true });
      fireEvent.keyDown(imeProxy, { key: 'ƒ', code: 'KeyF', altKey: true });
      fireEvent.keyUp(imeProxy, { key: 'ƒ', code: 'KeyF', altKey: true });
      fireEvent.keyDown(imeProxy, { key: 'Dead', code: 'KeyN', altKey: true });
      fireEvent.keyUp(imeProxy, { key: 'Dead', code: 'KeyN', altKey: true });
      fireEvent.keyDown(imeProxy, { key: 'Shift', code: 'ShiftRight', shiftKey: true });
      fireEvent.keyDown(imeProxy, { key: 'Control', code: 'ControlRight', ctrlKey: true });

      const decodeKeyFrames = () =>
        ws.send.mock.calls
          .map(([buf]) => buf as Uint8Array)
          .filter((f) => f[0] === 4)
          .map((f) => ({
            down: f[1] === 1,
            keysym: new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false),
          }));

      expect(decodeKeyFrames()).toEqual([
        { down: true, keysym: 0xffea }, // Alt_R down
        { down: true, keysym: 0x0066 }, // 'f' down (NOT 0x01000192!)
        { down: false, keysym: 0x0066 }, // 'f' up
        { down: true, keysym: 0x006e }, // 'n' down from Option+N Dead key!
        { down: false, keysym: 0x006e }, // 'n' up
        { down: true, keysym: 0xffe2 }, // Shift_R down
        { down: true, keysym: 0xffe4 }, // Control_R down
      ]);

      // Document visibilitychange -> hidden self-heals all held modifiers (Alt_R, Shift_R, Control_R)
      ws.send.mockClear();
      const visDescriptor = Object.getOwnPropertyDescriptor(document, 'visibilityState');
      Object.defineProperty(document, 'visibilityState', {
        configurable: true,
        value: 'hidden',
      });
      try {
        act(() => {
          document.dispatchEvent(new Event('visibilitychange'));
        });
      } finally {
        if (visDescriptor) {
          Object.defineProperty(document, 'visibilityState', visDescriptor);
        } else {
          Reflect.deleteProperty(document, 'visibilityState');
        }
      }

      expect(decodeKeyFrames()).toEqual([
        { down: false, keysym: 0xffea },
        { down: false, keysym: 0xffe2 },
        { down: false, keysym: 0xffe4 },
      ]);
    } finally {
      (globalThis as Record<string, unknown>).ImageData = originalImageData;
      getContextSpy.mockRestore();
      mockWs.restore();
    }
  });

  it('handles VNC Two-Enter zh->en preview, IME 40ms race guard, Shift+Enter newline pass-through, ServerCutText echo suppression, and guest output translation drawer', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-06T12:00:00.000Z'));
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;

    const profileId = '11111111-1111-4111-8111-111111111111';
    const streamBlocks: TranslatedStreamBlock[] = [];
    const listeners = new Set<() => void>();
    const notifyStateChanged = () => {
      for (const cb of listeners) {
        cb();
      }
    };

    const mockTranslationState: TranslationStateSnapshot = {
      settings: {
        enabled: true,
        inputEnabled: true,
        outputEnabled: true,
        engine: 'google',
        autoSendAfterTranslate: false,
        isolatedSidePanelOpen: true,
        allowLocalOllama: true,
        deepseekApiHost: 'https://api.deepseek.com',
        deepseekModel: 'deepseek-chat',
        deepseekCustomPrompt: '',
        ollamaApiHost: 'http://127.0.0.1:11434/v1',
        ollamaModel: 'qwen2.5:7b',
        deeplApiHost: '',
        azureRegion: '',
        azureMonthlyCharLimit: 1_800_000,
        dailyUsageEnabled: true,
        dailyCharLimit: 200_000,
        dailyTokenLimit: 100_000,
        glossaryText: '',
        customChannels: [],
        externalCorePath: null,
      },
      secretPresence: {
        hasDeepseekApiKey: true,
        hasDeeplApiKey: false,
        hasAzureApiKey: false,
        hasOllamaApiKey: false,
      },
      coreInfo: {
        source: 'external-dynamic',
        displayPath: '~/claude-translate-core',
        loadedAt: '2026-12-06T12:00:00.000Z',
      },
      usage: {
        dailyAi: { date: '2026-12-06', characters: 1200, tokens: 450 },
        monthlyAzure: { month: '2026-12', characters: 0 },
      },
    };

    const translateTextMock = vi.fn(
      async (input: {
        profileId: string;
        text: string;
        direction: 'input' | 'output';
        surface: 'vnc' | 'isolated-web' | 'claude-code' | 'manual';
      }) => {
        const translated =
          input.direction === 'input'
            ? input.text.includes('测试')
              ? 'Please refactor this module and add unit tests'
              : 'Please refactor this module'
            : `【译文】${input.text}`;
        streamBlocks.push({
          id: `blk-${streamBlocks.length + 1}`,
          profileId: input.profileId,
          surface: input.surface,
          direction: input.direction,
          originalText: input.text,
          translatedText: translated,
          engine: 'google',
          status: 'done',
          error: null,
          updatedAt: new Date().toISOString(),
        });
        notifyStateChanged();
        return {
          text: translated,
          originalText: input.text,
          translated: true,
          skipped: false,
          protectedCount: 0,
          engine: 'google',
          direction: input.direction,
          warnings: [],
        };
      },
    );

    const getProfileTranslationStreamMock = vi.fn(
      async (pid: string): Promise<ProfileTranslationStreamSnapshot> => ({
        profileId: pid,
        blocks: [...streamBlocks],
        updatedAt: new Date().toISOString(),
      }),
    );

    (window as unknown as { claudedeck: unknown }).claudedeck = {
      readClipboardText: vi.fn(async () => ''),
      writeClipboardText: vi.fn(async () => undefined),
      getTranslationState: vi.fn(async () => mockTranslationState),
      translateText: translateTextMock,
      getProfileTranslationStream: getProfileTranslationStreamMock,
      clearProfileTranslationStream: vi.fn(async () => {
        streamBlocks.length = 0;
        notifyStateChanged();
      }),
      onStateChanged: (cb: () => void) => {
        listeners.add(cb);
        return () => listeners.delete(cb);
      },
    };

    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    const buildServerProvideUtf8 = (text: string): ArrayBuffer => {
      const utf8 = new TextEncoder().encode(`${text}\0`);
      const raw = new Uint8Array(4 + utf8.byteLength);
      new DataView(raw.buffer).setUint32(0, utf8.byteLength, false);
      raw.set(utf8, 4);
      return buildServerExtClip(
        RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
        zlibWrapStored(raw),
      );
    };

    try {
      render(
        <VncCanvasViewer
          profileId={profileId}
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-TRANS"
          profileName="US-Work"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Translate-VNC');

      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            new Uint8Array(4),
          ),
        });
      });
      await act(async () => {
        await Promise.resolve();
      });

      const vncInput = screen.getByLabelText(/发送到 Guest 剪贴板文本/i) as HTMLTextAreaElement;
      expect(vncInput.tagName).toBe('TEXTAREA');
      expect(screen.getByTestId('vnc-zh-en-toggle').getAttribute('aria-pressed')).toBe('true');

      // 1. IME race protection: keyCode=229 and <=40ms post-compositionEnd Enter MUST NOT submit!
      fireEvent.compositionStart(vncInput);
      fireEvent.change(vncInput, { target: { value: '请重构这个模块' } });
      fireEvent.keyDown(vncInput, { key: 'Enter', keyCode: 229 });
      expect(translateTextMock).not.toHaveBeenCalled();

      fireEvent.compositionEnd(vncInput);
      act(() => {
        vi.advanceTimersByTime(25); // 25ms <= 40ms guard window
      });
      fireEvent.keyDown(vncInput, { key: 'Enter', keyCode: 13 });
      expect(translateTextMock).not.toHaveBeenCalled();

      // 2. Shift+Enter passes through without submitting or preventing default
      act(() => {
        vi.advanceTimersByTime(30); // now 55ms > 40ms
      });
      const shiftEnterEv = new KeyboardEvent('keydown', {
        key: 'Enter',
        shiftKey: true,
        bubbles: true,
        cancelable: true,
      });
      act(() => {
        vncInput.dispatchEvent(shiftEnterEv);
      });
      expect(shiftEnterEv.defaultPrevented).toBe(false);
      expect(translateTextMock).not.toHaveBeenCalled();

      // 3. First Enter translates zh -> en into staged preview without pasting to guest yet!
      ws.send.mockClear();
      await act(async () => {
        fireEvent.keyDown(vncInput, { key: 'Enter', keyCode: 13 });
        await Promise.resolve();
      });
      expect(translateTextMock).toHaveBeenCalledTimes(1);
      expect(translateTextMock).toHaveBeenLastCalledWith({
        profileId,
        text: '请重构这个模块',
        direction: 'input',
        surface: 'vnc',
      });
      expect(vncInput.value).toBe('Please refactor this module');
      expect(screen.getByTestId('vnc-english-preview-hint').textContent).toContain(
        '英文预览就绪，再按 Enter 发送',
      );
      expect(ws.send).not.toHaveBeenCalled();

      // Manual edit invalidates stagedVncEnglishPreview and re-translates on Enter
      fireEvent.change(vncInput, { target: { value: '请重构这个模块并加测试' } });
      expect(screen.queryByTestId('vnc-english-preview-hint')).toBeNull();

      await act(async () => {
        fireEvent.keyDown(vncInput, { key: 'Enter', keyCode: 13 });
        await Promise.resolve();
      });
      expect(translateTextMock).toHaveBeenCalledTimes(2);
      expect(vncInput.value).toBe('Please refactor this module and add unit tests');

      // 4. Second Enter sends preview into guest via pasteTextIntoGuest AND records echo guard!
      act(() => {
        fireEvent.keyDown(vncInput, { key: 'Enter', keyCode: 13 });
      });
      expect(vncInput.value).toBe('');
      expect(ws.send).toHaveBeenCalledTimes(1); // Extended Clipboard NOTIFY

      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
        vi.advanceTimersByTime(25);
      });

      // Xvnc echoes user's own pasted English prompt via ServerCutText -> MUST NOT re-translate back to Chinese!
      translateTextMock.mockClear();
      const selfEcho = buildServerProvideUtf8('Please refactor this module and add unit tests');
      act(() => {
        ws.onmessage?.({ data: selfEcho });
      });
      await flushAsyncProvideDecode(selfEcho);
      expect(translateTextMock).not.toHaveBeenCalled();

      // 5. Open VNC Translation Drawer & verify genuine guest ServerCutText translates output -> Chinese!
      fireEvent.click(screen.getByTestId('vnc-translation-drawer-toggle'));
      expect(screen.getByTestId('vnc-translation-drawer-panel')).toBeTruthy();

      const genuineGuestOutput = buildServerProvideUtf8(
        'Module refactored cleanly with 100% test coverage.',
      );
      act(() => {
        ws.onmessage?.({ data: genuineGuestOutput });
      });
      await waitForUnderFakeTimers(() => {
        expect(translateTextMock).toHaveBeenCalledWith({
          profileId,
          text: 'Module refactored cleanly with 100% test coverage.',
          direction: 'output',
          surface: 'vnc',
        });
        expect(screen.getByText(/【译文】Module refactored cleanly/)).toBeTruthy();
      });
    } finally {
      vi.useRealTimers();
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('renders TranslationDrawer (Two-Enter copy, clipboard output translate, code block formatting, SecretVault settings modal) and TranslatorCompanionView', async () => {
    const originalClaudeDeck = window.claudedeck;
    const profileId = '22222222-2222-4222-8222-222222222222';
    const blocks: TranslatedStreamBlock[] = [
      {
        id: 'b-code-1',
        profileId,
        surface: 'claude-code',
        direction: 'output',
        originalText: 'Run:\n```bash\npnpm test\n```',
        translatedText: '请执行命令：\n```bash\npnpm test\n```\n并检查 `exit 0` 状态。',
        engine: 'deepseek',
        status: 'done',
        error: null,
        updatedAt: '2026-12-06T12:00:00.000Z',
      },
    ];

    const writeClipboardText = vi.fn(async () => undefined);
    const readClipboardText = vi.fn(async () => 'Claude Code finished all 12 tasks.');
    const updateTranslationSettings = vi.fn(async (patch: Record<string, unknown>) => ({
      ...baseState,
      settings: {
        ...baseState.settings,
        ...patch,
      },
    }));

    const baseState: TranslationStateSnapshot = {
      settings: {
        enabled: true,
        inputEnabled: true,
        outputEnabled: true,
        engine: 'deepseek',
        autoSendAfterTranslate: false,
        isolatedSidePanelOpen: true,
        allowLocalOllama: true,
        deepseekApiHost: 'https://api.deepseek.com',
        deepseekModel: 'deepseek-chat',
        deepseekCustomPrompt: '',
        ollamaApiHost: 'http://127.0.0.1:11434/v1',
        ollamaModel: 'qwen2.5:7b',
        deeplApiHost: '',
        azureRegion: '',
        azureMonthlyCharLimit: 1_800_000,
        dailyUsageEnabled: true,
        dailyCharLimit: 200_000,
        dailyTokenLimit: 100_000,
        glossaryText: 'Artifacts = Artifacts',
        customChannels: [],
        externalCorePath: null,
      },
      secretPresence: {
        hasDeepseekApiKey: true,
        hasDeeplApiKey: false,
        hasAzureApiKey: false,
        hasOllamaApiKey: false,
      },
      coreInfo: {
        source: 'external-dynamic',
        displayPath: '~/claude-translate-core',
        loadedAt: '2026-12-06T12:00:00.000Z',
      },
      usage: {
        dailyAi: { date: '2026-12-06', characters: 5000, tokens: 1800 },
        monthlyAzure: { month: '2026-12', characters: 0 },
      },
    };

    const translateText = vi.fn(async (input: { text: string; direction: 'input' | 'output' }) => ({
      text: input.direction === 'input' ? 'Explain the build pipeline' : `中文：${input.text}`,
      originalText: input.text,
      translated: true,
      skipped: false,
      protectedCount: 1,
      engine: 'deepseek',
      direction: input.direction,
      warnings: [],
    }));

    const mockApi = {
      listProfiles: vi.fn(async () => []),
      readClipboardText,
      writeClipboardText,
      getTranslationState: vi.fn(async () => baseState),
      updateTranslationSettings,
      translateText,
      getProfileTranslationStream: vi.fn(async () => ({
        profileId,
        blocks: [...blocks],
        updatedAt: '2026-12-06T12:00:00.000Z',
      })),
      clearProfileTranslationStream: vi.fn(async () => {
        blocks.length = 0;
      }),
    } as unknown as ClaudeDeckBridgeApi;

    (window as unknown as { claudedeck: unknown }).claudedeck = mockApi;

    // Polyfill HTMLDialogElement showModal/close in jsdom if absent
    const origShowModal = HTMLDialogElement.prototype.showModal;
    const origClose = HTMLDialogElement.prototype.close;
    if (typeof origShowModal !== 'function') {
      HTMLDialogElement.prototype.showModal = function showModalPolyfill(this: HTMLDialogElement) {
        this.setAttribute('open', '');
      };
    }
    if (typeof origClose !== 'function') {
      HTMLDialogElement.prototype.close = function closePolyfill(this: HTMLDialogElement) {
        this.removeAttribute('open');
        this.dispatchEvent(new Event('close'));
      };
    }

    try {
      const { unmount } = render(
        <TranslationDrawer
          profileId={profileId}
          profileName="CLI-Profile"
          surface="claude-code"
          api={mockApi}
          allowSettingsModal={true}
        />,
      );

      await waitFor(() => {
        expect(screen.getByTestId('translation-core-badge').textContent).toBe('本机核心已挂载');
        expect(screen.getByTestId('translation-engine-pill').textContent).toContain('DeepSeek AI');
        expect(screen.getByText('pnpm test')).toBeTruthy();
      });

      // 1. Two-Enter composer without onSendTranslatedInput copies English prompt to clipboard on 2nd Enter
      const composer = screen.getByTestId('translation-composer-input') as HTMLTextAreaElement;
      fireEvent.change(composer, { target: { value: '请解释构建流水线' } });
      fireEvent.keyDown(composer, { key: 'Enter', keyCode: 13 });

      await waitFor(() => {
        expect(composer.value).toBe('Explain the build pipeline');
        expect(screen.getByTestId('translation-staged-preview-banner')).toBeTruthy();
      });

      fireEvent.keyDown(composer, { key: 'Enter', keyCode: 13 });
      await waitFor(() => {
        expect(writeClipboardText).toHaveBeenCalledWith('Explain the build pipeline');
        expect(screen.getByTestId('translation-feedback').textContent).toContain('已复制英文提示词');
      });

      // 2. Paste & Translate Output -> 中文 reads clipboard with { userInitiated: true, profileId }
      fireEvent.click(screen.getByTestId('translation-paste-output-btn'));
      await waitFor(() => {
        expect(readClipboardText).toHaveBeenCalledWith({ userInitiated: true, profileId });
        expect(translateText).toHaveBeenCalledWith({
          profileId,
          text: 'Claude Code finished all 12 tasks.',
          direction: 'output',
          surface: 'claude-code',
        });
      });

      // 3. Open Engine & Quota Settings Modal -> verify SecretVault placeholder & save omits blank API keys
      fireEvent.click(screen.getByTestId('translation-open-settings-btn'));
      const deepseekKeyInput = screen.getByLabelText('DeepSeek API Key') as HTMLInputElement;
      expect(deepseekKeyInput.placeholder).toContain('已加密存入 SecretVault');

      fireEvent.click(screen.getByRole('button', { name: '保存设置' }));
      await waitFor(() => {
        expect(updateTranslationSettings).toHaveBeenCalledTimes(1);
      });
      const savedPatch = updateTranslationSettings.mock.calls[0]![0] as Record<string, unknown>;
      expect('deepseekApiKey' in savedPatch).toBe(false);

      unmount();

      // 4. Verify TranslatorCompanionView renders 100dvh zero-DOM-injection companion shell without settings modal button
      render(<TranslatorCompanionView profileId={profileId} />);
      expect(screen.getByTestId('translator-companion-shell')).toBeTruthy();
      expect(screen.getByText(/目标网页 0 DOM 注入/)).toBeTruthy();
      expect(screen.queryByTestId('translation-open-settings-btn')).toBeNull();
    } finally {
      HTMLDialogElement.prototype.showModal = origShowModal;
      HTMLDialogElement.prototype.close = origClose;
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('auto-translates direct macOS IME Chinese input & standalone CJK punctuation on VNC canvas and drives VNC via split-screen TranslatorCompanionView', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-06T15:00:00.000Z'));
    const mockWs = installMockWebSocket();
    const originalClaudeDeck = window.claudedeck;

    expect(mapCjkPunctuationToAscii('。')).toBe('. ');
    expect(mapCjkPunctuationToAscii('，')).toBe(', ');
    expect(mapCjkPunctuationToAscii('……')).toBe('...');
    expect(mapCjkPunctuationToAscii('你好。')).toBeNull();

    const profileId = '33333333-3333-4333-8333-333333333333';
    const streamBlocks: TranslatedStreamBlock[] = [];
    const stateListeners = new Set<() => void>();
    const vncControlListeners = new Set<(cmd: VncTranslatorControlCommand) => void>();

    const notifyStateChanged = () => {
      for (const cb of stateListeners) {
        cb();
      }
    };

    const mockTranslationState: TranslationStateSnapshot = {
      settings: {
        enabled: true,
        inputEnabled: true,
        outputEnabled: true,
        engine: 'google',
        autoSendAfterTranslate: false,
        isolatedSidePanelOpen: true,
        allowLocalOllama: true,
        deepseekApiHost: 'https://api.deepseek.com',
        deepseekModel: 'deepseek-chat',
        deepseekCustomPrompt: '',
        ollamaApiHost: 'http://127.0.0.1:11434/v1',
        ollamaModel: 'qwen2.5:7b',
        deeplApiHost: '',
        azureRegion: '',
        azureMonthlyCharLimit: 1_800_000,
        dailyUsageEnabled: true,
        dailyCharLimit: 200_000,
        dailyTokenLimit: 100_000,
        glossaryText: '',
        customChannels: [],
        externalCorePath: null,
      },
      secretPresence: {
        hasDeepseekApiKey: false,
        hasDeeplApiKey: false,
        hasAzureApiKey: false,
        hasOllamaApiKey: false,
      },
      coreInfo: {
        source: 'bundled-fallback',
        displayPath: 'translator-core/core/index.mjs',
        loadedAt: '2026-12-06T15:00:00.000Z',
      },
      usage: {
        dailyAi: { date: '2026-12-06', characters: 0, tokens: 0 },
        monthlyAzure: { month: '2026-12', characters: 0 },
      },
    };

    const runtimeStatus: RuntimeInstanceInfo = {
      profileId,
      status: 'running',
      runtimeMode: 'local-vm',
      activeSurfaces: ['claude-desktop', 'claude-code'],
      vncEndpoint: 'vnc://127.0.0.1:5901',
      vncWsEndpoint: 'ws://127.0.0.1:6080/vnc',
      vncWsToken: 'tok-vnc-ctrl',
      vncAuthPassword: null,
      limaVmName: 'claude-vm',
      claudeCodeLaunchCmd: 'limactl shell claude-vm -- sudo -iu alex73 claude',
      codeSessionId: 'pty_33333333',
      tunnelConnected: false,
      appliedEnv: {
        HOME: '/home/alex73',
        USER: 'alex73',
        TZ: 'America/Los_Angeles',
        LANG: 'en_US.UTF-8',
      },
      mountedPaths: [],
      bundleDir: '/var/lib/claudedeck/runtimes/33333333',
      startedAt: '2026-12-06T14:55:00.000Z',
    };

    const translateTextMock = vi.fn(
      async (input: {
        profileId: string;
        text: string;
        direction: 'input' | 'output';
        surface: 'vnc' | 'isolated-web' | 'claude-code' | 'manual';
        recordInStream?: boolean;
      }) => {
        const translated =
          input.direction === 'input'
            ? input.text.includes('检查这段代码')
              ? 'Please inspect this code'
              : 'Please optimize this function'
            : `【中文译文】${input.text}`;
        if (input.recordInStream !== false) {
          streamBlocks.push({
            id: `ctrl-blk-${streamBlocks.length + 1}`,
            profileId: input.profileId,
            surface: input.surface,
            direction: input.direction,
            originalText: input.text,
            translatedText: translated,
            engine: 'google',
            status: 'done',
            error: null,
            updatedAt: new Date().toISOString(),
          });
          notifyStateChanged();
        }
        return {
          text: translated,
          originalText: input.text,
          translated: true,
          skipped: false,
          protectedCount: 0,
          engine: 'google',
          direction: input.direction,
          warnings: [],
        };
      },
    );

    const controlVncDesktopMock = vi.fn(async (cmd: VncTranslatorControlCommand) => {
      for (const listener of vncControlListeners) {
        listener(cmd);
      }
      return {
        ok: true,
        deliveredToPopout: true,
        companionOpened: true,
      };
    });

    const mockApi = {
      listProfiles: vi.fn(async () => []),
      getRuntimeStatus: vi.fn(async () => runtimeStatus),
      readClipboardText: vi.fn(async () => ''),
      writeClipboardText: vi.fn(async () => undefined),
      getTranslationState: vi.fn(async () => mockTranslationState),
      translateText: translateTextMock,
      getProfileTranslationStream: vi.fn(
        async (pid: string): Promise<ProfileTranslationStreamSnapshot> => ({
          profileId: pid,
          blocks: [...streamBlocks],
          updatedAt: new Date().toISOString(),
        }),
      ),
      clearProfileTranslationStream: vi.fn(async () => {
        streamBlocks.length = 0;
        notifyStateChanged();
      }),
      controlVncDesktop: controlVncDesktopMock,
      onVncControlCommand: (cb: (cmd: VncTranslatorControlCommand) => void) => {
        vncControlListeners.add(cb);
        return () => vncControlListeners.delete(cb);
      },
      onStateChanged: (cb: () => void) => {
        stateListeners.add(cb);
        return () => stateListeners.delete(cb);
      },
      dropFilesToVnc: vi.fn(async (input) => ({
        ok: true,
        deliveredCount: input.files.length,
        guestPaths: input.files.map((f: { name: string }) => `/home/carter00/Downloads/${f.name}`),
        method: 'xdnd' as const,
      })),
    } as unknown as ClaudeDeckBridgeApi;

    (window as unknown as { claudedeck: unknown }).claudedeck = mockApi;

    const buildServerExtClip = (flags: number, body?: Uint8Array): ArrayBuffer => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    const buildServerProvideUtf8 = (text: string): ArrayBuffer => {
      const utf8 = new TextEncoder().encode(`${text}\0`);
      const raw = new Uint8Array(4 + utf8.byteLength);
      new DataView(raw.buffer).setUint32(0, utf8.byteLength, false);
      raw.set(utf8, 4);
      return buildServerExtClip(
        RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
        zlibWrapStored(raw),
      );
    };

    try {
      render(
        <div>
          <VncCanvasViewer
            profileId={profileId}
            endpoint="vnc://127.0.0.1:5901"
            wsEndpoint="ws://127.0.0.1:6080/vnc"
            wsToken="tok-vnc-ctrl"
            hostname="T14G4-VNC-CTRL"
            profileName="VNC-Control"
            runtimeMode="local-vm"
            screenWidth={1920}
            screenHeight={1080}
            api={mockApi}
            isRunning={true}
            autoConnect={true}
            popoutMode={true}
          />
          <TranslatorCompanionView profileId={profileId} />
        </div>,
      );

      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Claude-Desktop-VNC');
      act(() => {
        ws.onmessage?.({
          data: buildServerExtClip(
            RFB_EXT_CLIP_ACTION_CAPS |
              RFB_EXT_CLIP_ACTION_REQUEST |
              RFB_EXT_CLIP_ACTION_NOTIFY |
              RFB_EXT_CLIP_ACTION_PROVIDE |
              RFB_EXT_CLIP_FORMAT_UTF8,
            new Uint8Array(4),
          ),
        });
      });
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      // Pop-out toolbar Split Translator button triggers dock-companion with maximizeWorkArea: true
      fireEvent.click(screen.getByTestId('vnc-dock-companion-btn'));
      expect(controlVncDesktopMock).toHaveBeenCalledWith({
        profileId,
        action: 'dock-companion',
        maximizeWorkArea: true,
      });

      // 1. Direct macOS IME Chinese composition on vnc-ime-proxy auto-translates zh -> en and pastes English!
      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      ws.send.mockClear();
      translateTextMock.mockClear();

      fireEvent.compositionStart(imeProxy);
      fireEvent.compositionEnd(imeProxy, { data: '请帮我检查这段代码' });

      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(translateTextMock).toHaveBeenCalledTimes(1);
      expect(translateTextMock).toHaveBeenLastCalledWith({
        profileId,
        text: '请帮我检查这段代码',
        direction: 'input',
        surface: 'vnc',
      });
      expect(ws.send).toHaveBeenCalledTimes(1); // Extended Clipboard NOTIFY

      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
      });
      const imeProvide = ws.send.mock.calls.at(-1)![0] as Uint8Array;
      await expect(decodeExtendedClipboardUtf8Provide(imeProvide.subarray(12))).resolves.toBe(
        'Please inspect this code',
      );
      act(() => {
        vi.advanceTimersByTime(25);
      });

      // Standalone CJK punctuation '。' maps directly to '. ' with zero network calls!
      ws.send.mockClear();
      translateTextMock.mockClear();
      fireEvent.keyDown(imeProxy, { key: '。', code: 'Period' });
      expect(translateTextMock).not.toHaveBeenCalled();
      expect(ws.send).toHaveBeenCalledTimes(1); // Immediate Extended Clipboard NOTIFY

      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
      });
      const punctProvide = ws.send.mock.calls.at(-1)![0] as Uint8Array;
      await expect(decodeExtendedClipboardUtf8Provide(punctProvide.subarray(12))).resolves.toBe(
        '. ',
      );
      act(() => {
        vi.advanceTimersByTime(25);
      });

      // 2. TranslatorCompanionView detects active VNC desktop & renders minimalist output-only mode (no input composer!)
      expect(screen.getByTestId('translator-companion-vnc-banner').textContent).toContain(
        '对话译文',
      );
      expect(screen.queryByTestId('translation-composer-input')).toBeNull();
      // Input block from IME step above is hidden in output-only mode so only model replies appear!
      expect(screen.queryAllByTestId('translation-stream-card')).toHaveLength(0);

      fireEvent.click(screen.getByTestId('translator-companion-retile-btn'));
      expect(controlVncDesktopMock).toHaveBeenLastCalledWith({
        profileId,
        action: 'dock-companion',
        maximizeWorkArea: false,
      });

      // VncCanvasViewer still handles programmatic send-input(submit: true) IPC cleanly: pastes FIRST, then emits 0xff0d Return!
      ws.send.mockClear();
      await act(async () => {
        await controlVncDesktopMock({
          profileId,
          action: 'send-input',
          text: 'Please optimize this function',
          submit: true,
        });
      });
      expect(ws.send).toHaveBeenCalledTimes(1); // Extended Clipboard NOTIFY (Return NOT sent prematurely!)
      act(() => {
        vi.advanceTimersByTime(40);
        ws.onmessage?.({
          data: buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8),
        });
      });
      const companionProvide = ws.send.mock.calls.at(-1)![0] as Uint8Array;
      await expect(
        decodeExtendedClipboardUtf8Provide(companionProvide.subarray(12)),
      ).resolves.toBe('Please optimize this function');

      ws.send.mockClear();
      act(() => {
        vi.advanceTimersByTime(25);
      });
      const postPasteKeyEvents = ws.send.mock.calls
        .map(([buf]) => buf as Uint8Array)
        .filter((f) => f[0] === 4)
        .map((f) => ({
          down: f[1] === 1,
          keysym: new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false),
        }));
      expect(postPasteKeyEvents).toEqual([
        { down: true, keysym: 0xff0d },
        { down: false, keysym: 0xff0d },
      ]);

      // 3. Clicking Capture Desktop Selection dispatches capture-selection -> VncCanvasViewer sends Ctrl+C -> guest output translates to zh!
      ws.send.mockClear();
      controlVncDesktopMock.mockClear();
      await act(async () => {
        fireEvent.click(screen.getByTestId('translation-capture-vnc-btn'));
        await Promise.resolve();
      });
      expect(controlVncDesktopMock).toHaveBeenCalledWith({
        profileId,
        action: 'capture-selection',
      });
      const ctrlCEvents = ws.send.mock.calls
        .map(([buf]) => buf as Uint8Array)
        .filter((f) => f[0] === 4)
        .map((f) => ({
          down: f[1] === 1,
          keysym: new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false),
        }));
      expect(ctrlCEvents).toEqual([
        { down: true, keysym: 0xffe3 },
        { down: true, keysym: 0x0063 },
        { down: false, keysym: 0x0063 },
        { down: false, keysym: 0xffe3 },
      ]);

      const guestSelectedReply = buildServerProvideUtf8(
        'Refactored the hot loop with zero allocations.',
      );
      act(() => {
        ws.onmessage?.({ data: guestSelectedReply });
      });
      await waitForUnderFakeTimers(() => {
        expect(translateTextMock).toHaveBeenCalledWith({
          profileId,
          text: 'Refactored the hot loop with zero allocations.',
          direction: 'output',
          surface: 'vnc',
        });
        expect(
          screen.getByText(/【中文译文】Refactored the hot loop with zero allocations\./),
        ).toBeTruthy();
      });

      // 4. Dragging external file over VNC stage shows dropzone overlay & dropping invokes dropFilesToVnc + toast!
      const canvasEl = screen.getByLabelText('Isolated desktop canvas for T14G4-VNC-CTRL');
      const stageEl = canvasEl.parentElement!;
      const droppedFile = new File(['# Gemini Code Spec\n'], 'gemini-code-179654.md', {
        type: 'text/markdown',
      });
      Object.defineProperty(droppedFile, 'path', {
        value: '/tmp/mock-finder/gemini-code-179654.md',
      });

      fireEvent.dragEnter(stageEl, {
        dataTransfer: {
          types: ['Files'],
          files: [droppedFile],
        },
      });
      expect(screen.getByTestId('vnc-file-drop-overlay').textContent).toContain(
        '释放鼠标以拖入虚拟机桌面',
      );

      await act(async () => {
        fireEvent.drop(stageEl, {
          clientX: 0,
          clientY: 0,
          dataTransfer: {
            types: ['Files'],
            files: [droppedFile],
          },
        });
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(screen.queryByTestId('vnc-file-drop-overlay')).toBeNull();
      expect(mockApi.dropFilesToVnc).toHaveBeenCalledWith(
        {
          profileId,
          dropX: 960,
          dropY: 918,
          files: [
            {
              name: 'gemini-code-179654.md',
              hostPath: '/tmp/mock-finder/gemini-code-179654.md',
            },
          ],
        },
        [droppedFile],
      );
      expect(screen.getByTestId('vnc-file-drop-toast').textContent).toContain(
        '已拖入 gemini-code-179654.md',
      );
    } finally {
      vi.useRealTimers();
      mockWs.restore();
      (window as unknown as { claudedeck: unknown }).claudedeck = originalClaudeDeck;
    }
  });

  it('auto-resizes guest Xvnc via ExtendedDesktopSize (-308) on initial connect (~250ms), debounces ResizeObserver events (180ms) with Retina scaling & 3840x2400 cap, and honors the 自适应 / 固定分辨率 toggle', () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const originalResizeObserver = (globalThis as Record<string, unknown>).ResizeObserver;
    const resizeCallbacks: Array<() => void> = [];
    const disconnectSpy = vi.fn();

    class MockResizeObserver {
      constructor(cb: () => void) {
        resizeCallbacks.push(cb);
      }
      observe = vi.fn();
      unobserve = vi.fn();
      disconnect = disconnectSpy;
    }
    (globalThis as Record<string, unknown>).ResizeObserver = MockResizeObserver;

    const buildExtendedDesktopSizeFrame = (
      width: number,
      height: number,
      reason = 0,
      statusCode = 0,
      screenId = 7,
    ): ArrayBuffer => {
      // FramebufferUpdate header (4B) + rect header (12B) + numScreens(1) + pad(3) + 1 screen(16B) = 36B
      const out = new Uint8Array(36);
      const view = new DataView(out.buffer);
      out[0] = 0; // FramebufferUpdate
      view.setUint16(2, 1, false); // 1 rect
      view.setUint16(4, reason, false); // x = reason
      view.setUint16(6, statusCode, false); // y = statusCode
      view.setUint16(8, width, false);
      view.setUint16(10, height, false);
      view.setInt32(12, RFB_ENCODING_EXTENDED_DESKTOP_SIZE, false);
      out[16] = 1; // 1 screen
      view.setUint32(20, screenId, false);
      view.setUint16(24, 0, false);
      view.setUint16(26, 0, false);
      view.setUint16(28, width, false);
      view.setUint16(30, height, false);
      view.setUint32(32, 0, false);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    const requestDesktopSizeSpy = vi.spyOn(RfbClient.prototype, 'requestDesktopSize');

    try {
      // 1. Verify initialAutoResize={false} renders 固定分辨率 (aria-pressed="false")
      const { unmount: unmountFixed } = render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-FIXED-RES"
          runtimeMode="local-vm"
          screenWidth={2560}
          screenHeight={1600}
          pixelRatio={2}
          initialAutoResize={false}
          isRunning={true}
        />,
      );
      const fixedBtn = screen.getByTestId('vnc-auto-resize-toggle');
      expect(fixedBtn.getAttribute('aria-pressed')).toBe('false');
      expect(fixedBtn.textContent).toContain('固定分辨率');
      unmountFixed();

      // 2. Default initialAutoResize=true renders 自适应 (aria-pressed="true") and syncs on connect + ResizeObserver
      let mockStageW = 880;
      let mockStageH = 760;

      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-AUTORESIZE"
          runtimeMode="local-vm"
          screenWidth={2560}
          screenHeight={1600}
          pixelRatio={2}
          isRunning={true}
        />,
      );

      const toggleBtn = screen.getByRole('button', { name: '自适应' });
      expect(toggleBtn.getAttribute('aria-pressed')).toBe('true');

      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-AUTORESIZE',
      ) as HTMLCanvasElement;
      const stageEl = canvas.parentElement as HTMLDivElement;
      Object.defineProperty(stageEl, 'clientWidth', {
        configurable: true,
        get: () => mockStageW,
      });
      Object.defineProperty(stageEl, 'clientHeight', {
        configurable: true,
        get: () => mockStageH,
      });

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 2560, 1600, 'Split-AutoResize');

      // Server announces ExtendedDesktopSize capability (-308)
      act(() => {
        ws.onmessage?.({ data: buildExtendedDesktopSizeFrame(2560, 1600, 0, 0, 7) });
      });

      ws.send.mockClear();
      requestDesktopSizeSpy.mockClear();

      // Initial ~250ms sync fills 880x760 @ 2x Retina -> 1760x1520 with zero black bars!
      act(() => {
        vi.advanceTimersByTime(240);
      });
      expect(requestDesktopSizeSpy).not.toHaveBeenCalled();

      act(() => {
        vi.advanceTimersByTime(20);
      });
      expect(requestDesktopSizeSpy).toHaveBeenCalledTimes(1);
      expect(requestDesktopSizeSpy).toHaveBeenLastCalledWith(1760, 1520);

      const sentSetSize = ws.send.mock.calls
        .map(([b]) => b as Uint8Array)
        .find((f) => f[0] === RFB_CLIENT_SET_DESKTOP_SIZE);
      expect(sentSetSize).toBeTruthy();
      const setSizeView = new DataView(
        sentSetSize!.buffer,
        sentSetSize!.byteOffset,
        sentSetSize!.byteLength,
      );
      expect(setSizeView.getUint16(2, false)).toBe(1760);
      expect(setSizeView.getUint16(4, false)).toBe(1520);

      // Server confirms 1760x1520 resize
      act(() => {
        ws.onmessage?.({ data: buildExtendedDesktopSizeFrame(1760, 1520, 1, 0, 7) });
      });
      expect(canvas.width).toBe(1760);
      expect(canvas.height).toBe(1520);

      // 3. Rapid ResizeObserver fires within 180ms debounce into a single requestDesktopSize call
      requestDesktopSizeSpy.mockClear();
      ws.send.mockClear();
      const triggerResize = resizeCallbacks.at(-1)!;
      expect(typeof triggerResize).toBe('function');

      mockStageW = 700;
      mockStageH = 650;
      act(() => {
        triggerResize();
        vi.advanceTimersByTime(100);
      });
      expect(requestDesktopSizeSpy).not.toHaveBeenCalled();

      mockStageW = 740;
      mockStageH = 700;
      act(() => {
        triggerResize();
        vi.advanceTimersByTime(179);
      });
      expect(requestDesktopSizeSpy).not.toHaveBeenCalled();

      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(requestDesktopSizeSpy).toHaveBeenCalledTimes(1);
      expect(requestDesktopSizeSpy).toHaveBeenLastCalledWith(1480, 1400);

      // 4. Ultra-large stage (2560x1440 @ 2x) scales proportionally into <=3840x2400 ceiling (3840x2160)
      requestDesktopSizeSpy.mockClear();
      mockStageW = 2560;
      mockStageH = 1440;
      act(() => {
        triggerResize();
        vi.advanceTimersByTime(180);
      });
      expect(requestDesktopSizeSpy).toHaveBeenCalledTimes(1);
      expect(requestDesktopSizeSpy).toHaveBeenLastCalledWith(3840, 2160);

      // 5. Clicking 自适应 toggles to 固定分辨率 (aria-pressed="false") and suppresses ResizeObserver resizes
      requestDesktopSizeSpy.mockClear();
      fireEvent.click(toggleBtn);
      expect(toggleBtn.getAttribute('aria-pressed')).toBe('false');
      expect(toggleBtn.textContent).toContain('固定分辨率');

      mockStageW = 620;
      mockStageH = 580;
      act(() => {
        triggerResize();
        vi.advanceTimersByTime(300);
      });
      expect(requestDesktopSizeSpy).not.toHaveBeenCalled();

      // Re-enabling 自适应 immediately schedules a debounced sync to current stage (620x580 @ 2x -> 1240x1160)
      fireEvent.click(toggleBtn);
      expect(toggleBtn.getAttribute('aria-pressed')).toBe('true');
      expect(toggleBtn.textContent).toContain('自适应');
      act(() => {
        vi.advanceTimersByTime(180);
      });
      expect(requestDesktopSizeSpy).toHaveBeenCalledTimes(1);
      expect(requestDesktopSizeSpy).toHaveBeenLastCalledWith(1240, 1160);
    } finally {
      requestDesktopSizeSpy.mockRestore();
      (globalThis as Record<string, unknown>).ResizeObserver = originalResizeObserver;
      vi.useRealTimers();
      mockWs.restore();
    }
  });

  it('supports GuestFileOutboxDrawer root switching, subdir navigation, pull/save-as SHA-256 confirmation, and TranslationDrawer history search & Markdown export', async () => {
    const profileId = '44444444-4444-4444-8444-444444444444';
    const listGuestFilesMock = vi.fn(
      async (input: { profileId: string; root?: 'downloads' | 'workspace'; subpath?: string }) => {
        if (input.root === 'workspace' && input.subpath === 'reports') {
          return {
            profileId: input.profileId,
            root: 'workspace' as const,
            subpath: 'reports',
            listedAt: '2026-12-07T03:00:00.000Z',
            entries: [
              {
                name: 'audit.pdf',
                relativePath: 'reports/audit.pdf',
                root: 'workspace' as const,
                kind: 'file' as const,
                sizeBytes: 204800,
                modifiedAt: '2026-12-07T02:58:00.000Z',
              },
            ],
          };
        }
        if (input.root === 'workspace') {
          return {
            profileId: input.profileId,
            root: 'workspace' as const,
            subpath: '',
            listedAt: '2026-12-07T03:00:00.000Z',
            entries: [
              {
                name: 'reports',
                relativePath: 'reports',
                root: 'workspace' as const,
                kind: 'dir' as const,
                sizeBytes: 0,
                modifiedAt: '2026-12-07T02:55:00.000Z',
              },
            ],
          };
        }
        return {
          profileId: input.profileId,
          root: 'downloads' as const,
          subpath: '',
          listedAt: '2026-12-07T03:00:00.000Z',
          entries: [
            {
              name: 'artifact.zip',
              relativePath: 'artifact.zip',
              root: 'downloads' as const,
              kind: 'file' as const,
              sizeBytes: 1048576,
              modifiedAt: '2026-12-07T02:50:00.000Z',
            },
          ],
        };
      },
    );
    const pullGuestFileMock = vi.fn(async (input: { relativePath: string }) => ({
      ok: true,
      savedFileName: input.relativePath.split('/').pop() ?? 'file',
      bytesWritten: 204800,
      sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
      revealedInFolder: true,
      pulledAt: '2026-12-07T03:01:00.000Z',
    }));
    const exportHistoryMock = vi.fn(async () => ({
      profileId,
      matchedCount: 1,
      format: 'markdown' as const,
      content: '# History\n',
      saved: true,
      exportedAt: '2026-12-07T03:02:00.000Z',
    }));

    const onCloseOutbox = vi.fn();
    const { unmount } = render(
      <GuestFileOutboxDrawer
        open={true}
        profileId={profileId}
        profileName="US-Dev"
        api={{
          listGuestFiles: listGuestFilesMock,
          pullGuestFile: pullGuestFileMock,
        }}
        onClose={onCloseOutbox}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('artifact.zip')).toBeTruthy();
    });

    // Switch to workspace -> open subdir 'reports' -> pull file -> navigate back up
    fireEvent.click(screen.getByTestId('guest-outbox-root-workspace'));
    await waitFor(() => {
      expect(screen.getByText('reports/')).toBeTruthy();
    });
    fireEvent.click(screen.getByText('reports/'));
    await waitFor(() => {
      expect(screen.getByText('audit.pdf')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /取回宿主机/i }));
    await waitFor(() => {
      expect(pullGuestFileMock).toHaveBeenCalledWith({
        profileId,
        root: 'workspace',
        relativePath: 'reports/audit.pdf',
        revealInFolder: true,
        askDestination: false,
      });
      expect(screen.getByTestId('guest-outbox-pull-toast').textContent).toContain(
        '已保存 audit.pdf (a1b2c3d4)',
      );
    });

    fireEvent.click(screen.getByRole('button', { name: /另存为/i }));
    await waitFor(() => {
      expect(pullGuestFileMock).toHaveBeenLastCalledWith({
        profileId,
        root: 'workspace',
        relativePath: 'reports/audit.pdf',
        revealInFolder: true,
        askDestination: true,
      });
    });

    fireEvent.click(screen.getByTestId('guest-outbox-up-btn'));
    await waitFor(() => {
      expect(screen.getByText('reports/')).toBeTruthy();
    });
    unmount();

    // Test TranslationDrawer outputOnlyMode (companionMode) search & Markdown export without composer bloat
    const mockApi = {
      getTranslationState: vi.fn(async () => ({
        settings: {
          enabled: true,
          inputEnabled: true,
          outputEnabled: true,
          engine: 'google',
          autoSendAfterTranslate: false,
          isolatedSidePanelOpen: true,
          allowLocalOllama: true,
          deepseekApiHost: 'https://api.deepseek.com',
          deepseekModel: 'deepseek-chat',
          deepseekCustomPrompt: '',
          ollamaApiHost: 'http://127.0.0.1:11434/v1',
          ollamaModel: 'qwen2.5:7b',
          deeplApiHost: '',
          azureRegion: '',
          azureMonthlyCharLimit: 1_800_000,
          dailyUsageEnabled: true,
          dailyCharLimit: 200_000,
          dailyTokenLimit: 100_000,
          glossaryText: '',
          customChannels: [],
          externalCorePath: null,
        },
        secretPresence: {
          hasDeepseekApiKey: false,
          hasDeeplApiKey: false,
          hasAzureApiKey: false,
          hasOllamaApiKey: false,
        },
        coreInfo: {
          source: 'bundled-fallback' as const,
          displayPath: 'builtin://translation-core',
          loadedAt: '2026-12-07T03:00:00.000Z',
        },
        usage: {
          dailyAi: { date: '2026-12-07', characters: 0, tokens: 0 },
          monthlyAzure: { month: '2026-12', characters: 0 },
        },
      })),
      getProfileTranslationStream: vi.fn(async () => ({
        profileId,
        updatedAt: '2026-12-07T03:00:00.000Z',
        blocks: [
          {
            id: 'b-1',
            profileId,
            surface: 'vnc' as const,
            direction: 'output' as const,
            originalText: 'Memory leak fixed in parser',
            translatedText: '解析器中的内存泄漏已修复',
            engine: 'google',
            status: 'done' as const,
            error: null,
            updatedAt: '2026-12-07T02:59:00.000Z',
          },
          {
            id: 'b-2',
            profileId,
            surface: 'vnc' as const,
            direction: 'output' as const,
            originalText: 'Added WebSocket reconnection logic',
            translatedText: '已补充 WebSocket 自动重连逻辑',
            engine: 'google',
            status: 'done' as const,
            error: null,
            updatedAt: '2026-12-07T03:00:00.000Z',
          },
        ],
      })),
      exportTranslationHistory: exportHistoryMock,
    } as unknown as ClaudeDeckBridgeApi;

    render(
      <TranslationDrawer
        profileId={profileId}
        profileName="US-Dev"
        surface="vnc"
        api={mockApi}
        outputOnlyMode={true}
        compact={true}
        allowSettingsModal={false}
      />,
    );

    // Strictly preserves companion minimalist output-only mode (no input composer!)
    expect(screen.queryByTestId('translation-composer-input')).toBeNull();
    await waitFor(() => {
      expect(screen.getAllByTestId('translation-stream-card')).toHaveLength(2);
    });

    const searchInput = screen.getByTestId('translation-history-search-input');
    fireEvent.change(searchInput, { target: { value: '内存泄漏' } });
    expect(screen.getAllByTestId('translation-stream-card')).toHaveLength(1);
    expect(screen.getByText(/解析器中的内存泄漏已修复/)).toBeTruthy();

    fireEvent.click(screen.getByTestId('translation-export-history-btn'));
    await waitFor(() => {
      expect(exportHistoryMock).toHaveBeenCalledWith({
        profileId,
        query: '内存泄漏',
        format: 'markdown',
        saveToDisk: true,
      });
    });
  });

  it('wires egressLockMode, osPersona, same-TZ standby failover (<=4), and 2-step TOFU Remote VPS SSH provisioning with immediate secret wipe in ProfileFormModal', async () => {
    const origShowModal = HTMLDialogElement.prototype.showModal;
    const origDialogClose = HTMLDialogElement.prototype.close;
    HTMLDialogElement.prototype.showModal = function showModalPolyfill() {
      this.setAttribute('open', '');
    };
    HTMLDialogElement.prototype.close = function closePolyfill() {
      this.removeAttribute('open');
    };
    try {
    const nodes: ProxyNode[] = [
      {
        id: 'node-us-1',
        name: 'US-LA-Primary',
        sourceId: 'src-1',
        protocol: 'socks5',
        server: '198.51.100.10',
        port: 1080,
        tls: false,
        skipCertVerify: false,
        transport: 'tcp',
        outboundConfig: {},
        secretRefId: null,
        latencyMs: 42,
        lastError: null,
        verifiedExitIp: '198.51.100.10',
        verifiedCountryCode: 'US',
        verifiedTimezone: 'America/Los_Angeles',
      },
      {
        id: 'node-us-2',
        name: 'US-LA-Standby-OK',
        sourceId: 'src-1',
        protocol: 'socks5',
        server: '198.51.100.11',
        port: 1080,
        tls: false,
        skipCertVerify: false,
        transport: 'tcp',
        outboundConfig: {},
        secretRefId: null,
        latencyMs: 49,
        lastError: null,
        verifiedExitIp: '198.51.100.11',
        verifiedCountryCode: 'US',
        verifiedTimezone: 'America/Los_Angeles',
      },
      {
        id: 'node-jp-1',
        name: 'JP-Tokyo-Mismatch',
        sourceId: 'src-1',
        protocol: 'socks5',
        server: '203.0.113.20',
        port: 1080,
        tls: false,
        skipCertVerify: false,
        transport: 'tcp',
        outboundConfig: {},
        secretRefId: null,
        latencyMs: 65,
        lastError: null,
        verifiedExitIp: '203.0.113.20',
        verifiedCountryCode: 'JP',
        verifiedTimezone: 'Asia/Tokyo',
      },
    ];

    const provisionRemoteVpsMock = vi.fn(async (input: { action: string; host: string; sshPort?: number }) => {
      if (input.action === 'probe-host-key') {
        return {
          action: 'probe-host-key' as const,
          host: input.host,
          sshPort: input.sshPort ?? 22,
          hostKeyType: 'ssh-ed25519',
          hostKeySha256: 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg',
          endpointUrl: null,
          pinnedCertSha256: null,
          credentialToken: null,
          detail: 'Host key retrieved',
        };
      }
      return {
        action: 'provision' as const,
        host: input.host,
        sshPort: input.sshPort ?? 22,
        hostKeyType: 'ssh-ed25519',
        hostKeySha256: 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg',
        endpointUrl: 'wss://198.51.100.88:8443',
        pinnedCertSha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        credentialToken: 'provisioned-bearer-token-9999',
        detail: 'Provisioned successfully',
      };
    });

    const createProfileMock = vi.fn(async (payload) => ({
      id: '55555555-5555-4555-8555-555555555555',
      ...payload,
    }));

    const mockApi = {
      previewFingerprint: vi.fn(async () => null),
      provisionRemoteVps: provisionRemoteVpsMock,
      createProfile: createProfileMock,
    } as unknown as ClaudeDeckBridgeApi;

    render(
      <ProfileFormModal
        open={true}
        editingProfile={null}
        proxyNodes={nodes}
        proxyChains={[]}
        api={mockApi}
        onClose={vi.fn()}
        onSaved={vi.fn()}
      />,
    );

    fireEvent.change(screen.getByLabelText(/环境名称/i), {
      target: { value: 'Remote-VPS-Failover-Test' },
    });
    fireEvent.change(screen.getByLabelText(/系统指纹画像/i), {
      target: { value: 'macos' },
    });
    fireEvent.change(screen.getByLabelText(/出口漂移锁策略/i), {
      target: { value: 'strict-ip' },
    });

    // Enable same-TZ standby failover and verify Geo/TZ badges
    const failoverCheckbox = screen.getByLabelText(/同国家\/同时区备用节点自动容灾/i);
    fireEvent.click(failoverCheckbox);
    expect(screen.getByText(/✓ 同国家\/同时区 \(US · America\/Los_Angeles\)/)).toBeTruthy();
    expect(screen.getByText(/⚠ 不一致 \(JP · Asia\/Tokyo\)/)).toBeTruthy();

    fireEvent.click(screen.getByLabelText(/\[SOCKS5\] US-LA-Standby-OK/i));

    // Switch to remote-vps mode and test 2-step TOFU SSH Wizard + secret wiping
    fireEvent.change(screen.getByLabelText(/隔离运行模式/i), {
      target: { value: 'remote-vps' },
    });

    const step2Btn = screen.getByTestId('vps-step2-provision-btn') as HTMLButtonElement;
    expect(step2Btn.disabled).toBe(true);

    fireEvent.change(screen.getByLabelText(/VPS 公网 IP \/ 域名/i), {
      target: { value: '198.51.100.88' },
    });
    const sshPwInput = screen.getByLabelText(/SSH 密码/i) as HTMLInputElement;
    fireEvent.change(sshPwInput, { target: { value: 'EphemeralRootSecret!42' } });
    expect(sshPwInput.value).toBe('EphemeralRootSecret!42');

    // Step 1: Probe host key
    fireEvent.click(screen.getByTestId('vps-step1-probe-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('remote-vps-host-key-box').textContent).toContain(
        'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg',
      );
    });
    expect(step2Btn.disabled).toBe(false);

    // Step 2: Confirm fingerprint & provision -> auto-fills WSS fields & wipes SSH password immediately!
    fireEvent.click(step2Btn);
    await waitFor(() => {
      expect(provisionRemoteVpsMock).toHaveBeenLastCalledWith({
        action: 'provision',
        host: '198.51.100.88',
        sshPort: 22,
        sshUsername: 'root',
        sshPassword: 'EphemeralRootSecret!42',
        expectedHostKeySha256: 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg',
        tunnelPort: 8443,
      });
      expect(sshPwInput.value).toBe('');
      expect((screen.getByLabelText(/WSS 隧道地址/i) as HTMLInputElement).value).toBe(
        'wss://198.51.100.88:8443',
      );
    });

    // Save profile and verify egressLockMode, osPersona, failover, and provisioned remoteVps payload
    fireEvent.click(screen.getByRole('button', { name: /创建隔离环境/i }));
    await waitFor(() => {
      expect(createProfileMock).toHaveBeenCalledTimes(1);
    });
    const submitted = createProfileMock.mock.calls[0]![0];
    expect(submitted.egressLockMode).toBe('strict-ip');
    expect(submitted.enableSameTzFailover).toBe(true);
    expect(submitted.standbyNodeIds).toEqual(['node-us-2']);
    expect(submitted.fingerprintOverrides.osPersona).toBe('macos');
    expect(submitted.remoteVps).toEqual({
      endpointUrl: 'wss://198.51.100.88:8443',
      pinnedCertSha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      credentialToken: 'provisioned-bearer-token-9999',
    });
    } finally {
      HTMLDialogElement.prototype.showModal = origShowModal;
      HTMLDialogElement.prototype.close = origDialogClose;
    }
  });

  it('keeps 1x effectiveDisplayScale stable when a 1920x1080 desktop resizes onto a >=2560px stage', () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const originalResizeObserver = (globalThis as Record<string, unknown>).ResizeObserver;
    const resizeCallbacks: Array<() => void> = [];

    class MockResizeObserver {
      constructor(cb: () => void) {
        resizeCallbacks.push(cb);
      }
      observe = vi.fn();
      unobserve = vi.fn();
      disconnect = vi.fn();
    }
    (globalThis as Record<string, unknown>).ResizeObserver = MockResizeObserver;

    const buildExtendedDesktopSizeFrame = (width: number, height: number, reason = 0): ArrayBuffer => {
      const out = new Uint8Array(36);
      const view = new DataView(out.buffer);
      out[0] = 0;
      view.setUint16(2, 1, false);
      view.setUint16(4, reason, false);
      view.setUint16(6, 0, false);
      view.setUint16(8, width, false);
      view.setUint16(10, height, false);
      view.setInt32(12, RFB_ENCODING_EXTENDED_DESKTOP_SIZE, false);
      out[16] = 1;
      view.setUint32(20, 7, false);
      view.setUint16(28, width, false);
      view.setUint16(30, height, false);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    const requestDesktopSizeSpy = vi.spyOn(RfbClient.prototype, 'requestDesktopSize');
    try {
      let mockStageW = 2600;
      let mockStageH = 1200;

      render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-1X-STABLE"
          runtimeMode="local-vm"
          screenWidth={1920}
          screenHeight={1080}
          isRunning={true}
        />,
      );

      const canvas = screen.getByLabelText(
        'Isolated desktop canvas for T14G4-1X-STABLE',
      ) as HTMLCanvasElement;
      const stageEl = canvas.parentElement as HTMLDivElement;
      Object.defineProperty(stageEl, 'clientWidth', {
        configurable: true,
        get: () => mockStageW,
      });
      Object.defineProperty(stageEl, 'clientHeight', {
        configurable: true,
        get: () => mockStageH,
      });

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1920, 1080, 'Desktop-1x');

      act(() => {
        ws.onmessage?.({ data: buildExtendedDesktopSizeFrame(1920, 1080, 0) });
      });

      requestDesktopSizeSpy.mockClear();

      // Initial sync onto 2600x1200 stage uses 1x scale -> 2600x1200
      act(() => {
        vi.advanceTimersByTime(260);
      });
      expect(requestDesktopSizeSpy).toHaveBeenCalledTimes(1);
      expect(requestDesktopSizeSpy).toHaveBeenLastCalledWith(2600, 1200);

      // Server confirms 2600x1200 framebuffer (activeWidth = 2600 >= 2000)
      act(() => {
        ws.onmessage?.({ data: buildExtendedDesktopSizeFrame(2600, 1200, 1) });
      });
      expect(canvas.width).toBe(2600);

      // Subsequent stage resize MUST keep 1x scale (2640x1240), NOT flip to 2x!
      requestDesktopSizeSpy.mockClear();
      mockStageW = 2640;
      mockStageH = 1240;
      const triggerResize = resizeCallbacks.at(-1)!;
      act(() => {
        triggerResize();
        vi.advanceTimersByTime(185);
      });
      expect(requestDesktopSizeSpy).toHaveBeenCalledTimes(1);
      expect(requestDesktopSizeSpy).toHaveBeenLastCalledWith(2640, 1240);
    } finally {
      requestDesktopSizeSpy.mockRestore();
      (globalThis as Record<string, unknown>).ResizeObserver = originalResizeObserver;
      vi.useRealTimers();
      mockWs.restore();
    }
  });

  it('filters deleted standbyNodeIds, sends osPersona: null when reset to default on Edit, strips raw IPC error prefixes, and keeps mock-bridge state consistent', async () => {
    const origShowModal = HTMLDialogElement.prototype.showModal;
    const origDialogClose = HTMLDialogElement.prototype.close;
    HTMLDialogElement.prototype.showModal = function showModalPolyfill() {
      this.setAttribute('open', '');
    };
    HTMLDialogElement.prototype.close = function closePolyfill() {
      this.removeAttribute('open');
    };
    const origWindowDeck = (window as unknown as { claudedeck?: unknown }).claudedeck;
    delete (window as unknown as { claudedeck?: unknown }).claudedeck;
    resetMockBridgeForTesting();

    try {
      // 1. Verify formatBridgeErrorMessage strips Electron IPC wrapper cleanly
      expect(
        formatBridgeErrorMessage(
          new Error(
            "Error invoking remote method 'claudedeck:profiles:update': Error: Proxy target missing.",
          ),
        ),
      ).toBe('Proxy target missing.');
      expect(
        formatBridgeErrorMessage(
          new Error("Error invoking remote method 'claudedeck:profiles:update': Error: "),
          'Fallback message',
        ),
      ).toBe('Fallback message');

      // 2. Verify mock-bridge osPersona null clearing, deleteProxySource standby cleanup, and handoffAccountSession session count
      const bridge = getBridgeApi({ DEV: true, MODE: 'test' });
      const snapA = await bridge.importProxyContent({
        sourceName: 'Primary-Pool',
        kind: 'uri-list',
        contentOrUrl: 'socks5://u1:p1@us-sjc.isp.example.net:1080#Primary-US',
      });
      const primarySrc = snapA.sources[0]!;
      const primaryNode = snapA.nodes[0]!;

      const snapB = await bridge.importProxyContent({
        sourceName: 'Standby-Pool',
        kind: 'uri-list',
        contentOrUrl: 'socks5://u2:p2@us-lax.isp.example.net:1080#Standby-US',
      });
      const standbySrc = snapB.sources.find((s) => s.id !== primarySrc.id)!;
      const standbyNode = snapB.nodes.find((n) => n.sourceId === standbySrc.id)!;

      const createdA = await bridge.createProfile({
        name: 'Source-Acct',
        group: 'Prod',
        tags: [],
        notes: '',
        accentColor: '#0ea5e9',
        runtimeMode: 'local-container',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: primaryNode.id,
        expectedCountryCode: null,
        enableSameTzFailover: true,
        standbyNodeIds: [standbyNode.id],
        fingerprintOverrides: { osPersona: 'macos' },
        initialMounts: [],
      });
      expect(createdA.fingerprint.osPersona).toBe('macos');
      expect(createdA.proxy.standbyNodeIds).toEqual([standbyNode.id]);

      const createdB = await bridge.createProfile({
        name: 'Target-Standby-Acct',
        group: 'Prod',
        tags: [],
        notes: '',
        accentColor: '#10b981',
        runtimeMode: 'local-container',
        localeMode: 'en_US',
        proxyMode: 'node',
        proxyTargetId: primaryNode.id,
        expectedCountryCode: null,
        initialMounts: [],
      });

      // Reset osPersona to null via updateProfile -> clears fingerprint.osPersona to undefined
      const clearedPersona = await bridge.updateProfile({
        id: createdA.id,
        osPersona: null,
      });
      expect(clearedPersona.fingerprint.osPersona).toBeUndefined();

      // Deleting Standby-Pool strips standbyNode.id from createdA.proxy.standbyNodeIds while keeping primaryNode.id
      await bridge.deleteProxySource(standbySrc.id);
      const afterSourceDelete = (await bridge.listProfiles()).find((p) => p.id === createdA.id)!;
      expect(afterSourceDelete.proxy.targetId).toBe(primaryNode.id);
      expect(afterSourceDelete.proxy.standbyNodeIds).toEqual([]);

      // handoffAccountSession increments activeSessionCount once (to 1), NOT twice (to 2)
      await bridge.handoffAccountSession!({
        sourceProfileId: createdA.id,
        targetProfileId: createdB.id,
        strategy: 'balanced',
        contextSummary: 'Verify clean session count',
        copyAuthorizedMounts: false,
        markSourceRateLimited: true,
        launchTargetSurface: 'isolated-web',
      });
      const targetAfterHandoff = (await bridge.listProfiles()).find((p) => p.id === createdB.id)!;
      expect(targetAfterHandoff.claudeAccount.activeSessionCount).toBe(1);

      await bridge.closeIsolatedWindow!(createdB.id);
      const targetAfterClose = (await bridge.listProfiles()).find((p) => p.id === createdB.id)!;
      expect(targetAfterClose.claudeAccount.activeSessionCount).toBe(0);

      // 3. Verify ProfileFormModal Edit mode filters deleted standbyNodeIds, sends osPersona: null, and strips IPC error prefix
      const editTarget = {
        ...createdA,
        proxy: {
          ...createdA.proxy,
          enableSameTzFailover: true,
          standbyNodeIds: ['deleted-node-ghost-id', primaryNode.id, standbyNode.id],
        },
      };
      const updateProfileSpy = vi
        .fn()
        .mockRejectedValueOnce(
          new Error(
            "Error invoking remote method 'claudedeck:profiles:update': Error: Simulated validation rejection",
          ),
        )
        .mockImplementationOnce(async (input) => ({
          ...editTarget,
          ...input,
          fingerprint: {
            ...editTarget.fingerprint,
            osPersona: input.osPersona ?? undefined,
          },
        }));

      render(
        <ProfileFormModal
          open={true}
          editingProfile={editTarget}
          proxyNodes={[primaryNode, standbyNode]}
          proxyChains={[]}
          api={{ updateProfile: updateProfileSpy } as unknown as ClaudeDeckBridgeApi}
          onClose={vi.fn()}
          onSaved={vi.fn()}
        />,
      );

      // Badge must reflect only valid non-primary standbyNode.id (1 / 4), excluding deleted-node-ghost-id & primaryNode.id
      expect(screen.getByText(/已选 1 \/ 4 个备用节点/)).toBeTruthy();

      // Switch OS Persona back to default "" ("跟随宿主/默认")
      const personaSelect = screen.getByLabelText(/系统指纹画像/i) as HTMLSelectElement;
      expect(personaSelect.value).toBe('macos');
      fireEvent.change(personaSelect, { target: { value: '' } });

      // First save triggers simulated IPC error -> banner shows stripped message without raw IPC prefix
      fireEvent.click(screen.getByRole('button', { name: /保存修改/i }));
      await waitFor(() => {
        const alertEl = screen.getByRole('alert');
        expect(alertEl.textContent).toContain('Simulated validation rejection');
        expect(alertEl.textContent).not.toContain('Error invoking remote method');
      });

      // Second save succeeds and sends osPersona: null + filtered standbyNodeIds: [standbyNode.id]
      fireEvent.click(screen.getByRole('button', { name: /保存修改/i }));
      await waitFor(() => {
        expect(updateProfileSpy).toHaveBeenCalledTimes(2);
      });
      const editPayload = updateProfileSpy.mock.calls[1]![0];
      expect(editPayload.osPersona).toBeNull();
      expect(editPayload.standbyNodeIds).toEqual([standbyNode.id]);
    } finally {
      resetMockBridgeForTesting();
      if (origWindowDeck !== undefined) {
        (window as unknown as { claudedeck?: unknown }).claudedeck = origWindowDeck;
      }
      HTMLDialogElement.prototype.showModal = origShowModal;
      HTMLDialogElement.prototype.close = origDialogClose;
    }
  });

  it('auto-reconnects after transport ws.onerror + ws.onclose & 10s stalled RFB handshake watchdog, stops on RFB protocol errors, and routes clipboard via api prop', async () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const origDeck = (window as unknown as { claudedeck?: unknown }).claudedeck;
    delete (window as unknown as { claudedeck?: unknown }).claudedeck;

    const apiReadClip = vi.fn(async () => 'api-prop-host-clip');
    const apiWriteClip = vi.fn(async () => undefined);

    try {
      const { unmount } = render(
        <VncCanvasViewer
          profileId="prof-h6-test"
          endpoint="vnc://127.0.0.1:5901"
          wsEndpoint="ws://127.0.0.1:59333/vnc"
          wsToken="h6-secret-tok"
          hostname="T14G4-H6"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={720}
          api={{
            readClipboardText: apiReadClip,
            writeClipboardText: apiWriteClip,
          }}
          isRunning={true}
          autoConnect={true}
        />,
      );

      // 1. Auto-connected WS #0 stalls after ws.onopen without sending ServerInit -> 10_000ms watchdog closes & schedules 600ms retry!
      expect(mockWs.instances).toHaveLength(1);
      const stalledWs = mockWs.instances[0]!;
      stalledWs.readyState = 1;
      act(() => {
        stalledWs.onopen?.();
      });
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Connected|已连接/);

      act(() => {
        vi.advanceTimersByTime(9999);
      });
      expect(stalledWs.close).not.toHaveBeenCalled();

      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(stalledWs.close).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('vnc-status-badge').textContent).toMatch(/Disconnected|未连接/);
      expect(screen.getByTestId('vnc-overlay-cancel-retry-btn')).toBeTruthy();

      act(() => {
        vi.advanceTimersByTime(600);
      });
      expect(mockWs.instances).toHaveLength(2);
      const ws2 = mockWs.instances[1]!;
      completeRfbHandshake(ws2, 1280, 720, 'Recovered-From-Watchdog');

      // Advancing well past 10s after successful handshake MUST NOT trigger watchdog!
      act(() => {
        vi.advanceTimersByTime(15000);
      });
      expect(ws2.close).not.toHaveBeenCalled();

      // 2. Verify api prop fallback is used for writeHostClipboardText when window.claudedeck is absent
      const clipText = 'guest-via-api-prop';
      const serverCut = new Uint8Array(8 + clipText.length);
      serverCut[0] = 3;
      new DataView(serverCut.buffer).setUint32(4, clipText.length, false);
      for (let i = 0; i < clipText.length; i += 1) {
        serverCut[8 + i] = clipText.charCodeAt(i);
      }
      act(() => {
        ws2.onmessage?.({ data: serverCut.buffer });
      });
      await act(async () => {
        await Promise.resolve();
      });
      expect(apiWriteClip).toHaveBeenCalledWith(clipText, { profileId: 'prof-h6-test' });

      // 3. Chromium transport drop fires ws.onerror() -> ws.onclose({ code: 1006 }) -> MUST still trigger auto-reconnect!
      act(() => {
        ws2.onerror?.();
        ws2.onclose?.({ code: 1006 });
      });
      expect(screen.getByTestId('vnc-overlay-cancel-retry-btn')).toBeTruthy();
      act(() => {
        vi.advanceTimersByTime(600);
      });
      expect(mockWs.instances).toHaveLength(3);

      // 4. Genuine RFB protocol error (invalid version greeting) sets hadProtocolError and MUST NOT auto-reconnect!
      const ws3 = mockWs.instances[2]!;
      ws3.readyState = 1;
      act(() => {
        ws3.onopen?.();
        const bogusGreeting = new TextEncoder().encode('HTTP/1.1 400\n');
        ws3.onmessage?.({
          data: bogusGreeting.buffer.slice(
            bogusGreeting.byteOffset,
            bogusGreeting.byteOffset + bogusGreeting.byteLength,
          ),
        });
      });
      expect(ws3.close).toHaveBeenCalledTimes(1);
      act(() => {
        vi.advanceTimersByTime(10000);
      });
      expect(mockWs.instances).toHaveLength(3);

      unmount();
    } finally {
      if (origDeck !== undefined) {
        (window as unknown as { claudedeck?: unknown }).claudedeck = origDeck;
      }
      vi.useRealTimers();
      mockWs.restore();
    }
  });

  it('pauses RfbClient when isVisible={false} or document is hidden, isolates telemetry updates, and resumes with incremental FramebufferUpdateRequest on isVisible={true}', () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const setPausedSpy = vi.spyOn(RfbClient.prototype, 'setPaused');
    const getContextSpy = vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      putImageData: vi.fn(),
      drawImage: vi.fn(),
      createImageData: vi.fn((w: number, h: number) => ({
        width: w,
        height: h,
        data: new Uint8ClampedArray(w * h * 4),
      })),
    } as unknown as CanvasRenderingContext2D);
    const origHiddenDesc = Object.getOwnPropertyDescriptor(document, 'hidden');
    const origVisStateDesc = Object.getOwnPropertyDescriptor(document, 'visibilityState');

    const buildSingleRawRectUpdate = (): ArrayBuffer => {
      const out = new Uint8Array(4 + 12 + 4);
      const view = new DataView(out.buffer);
      out[0] = 0; // FramebufferUpdate
      view.setUint16(2, 1, false); // numRects = 1
      view.setUint16(4, 0, false); // x
      view.setUint16(6, 0, false); // y
      view.setUint16(8, 1, false); // width
      view.setUint16(10, 1, false); // height
      view.setInt32(12, 0, false); // Raw encoding
      out[16] = 0x10;
      out[17] = 0x20;
      out[18] = 0x30;
      out[19] = 0xff;
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
    };

    let toolbarRenders = 0;
    const ToolbarRenderProbe = () => {
      toolbarRenders += 1;
      return null;
    };

    try {
      const { rerender } = render(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-PAUSE"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
          isVisible={true}
          extraToolbarActions={<ToolbarRenderProbe />}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1280, 720, 'KeepAlive-Pause-Desktop');
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 1280x720 · 0 rects',
      );

      // Verify isolated VncTelemetryBadge updates on active 5Hz ticks WITHOUT re-rendering main VncCanvasViewer tree
      const rendersAfterConnect = toolbarRenders;
      act(() => {
        ws.onmessage?.({ data: buildSingleRawRectUpdate() });
      });
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 1280x720 · 1 rects',
      );
      expect(toolbarRenders).toBe(rendersAfterConnect);

      // 1. Switch isVisible to false -> pauses RfbClient WITHOUT closing WebSocket
      ws.send.mockClear();
      setPausedSpy.mockClear();
      rerender(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-PAUSE"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
          isVisible={false}
          extraToolbarActions={<ToolbarRenderProbe />}
        />,
      );
      expect(ws.close).not.toHaveBeenCalled();
      expect(setPausedSpy).toHaveBeenCalledWith(true);

      // An in-flight FramebufferUpdate while hidden MUST NOT emit FramebufferUpdateRequest or update telemetry DOM
      act(() => {
        ws.onmessage?.({ data: buildSingleRawRectUpdate() });
      });
      expect(ws.send).not.toHaveBeenCalled();
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 1280x720 · 1 rects',
      );

      // 2. Switch back to isVisible={true} -> resumes RfbClient, emits incremental FramebufferUpdateRequest & catches up telemetry
      setPausedSpy.mockClear();
      rerender(
        <VncCanvasViewer
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-PAUSE"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={720}
          isRunning={true}
          isVisible={true}
          extraToolbarActions={<ToolbarRenderProbe />}
        />,
      );
      expect(setPausedSpy).toHaveBeenCalledWith(false);
      expect(ws.send).toHaveBeenCalledTimes(1);
      const resumeFrame = ws.send.mock.calls[0]![0] as Uint8Array;
      const resumeView = new DataView(
        resumeFrame.buffer,
        resumeFrame.byteOffset,
        resumeFrame.byteLength,
      );
      expect(resumeFrame[0]).toBe(3); // FramebufferUpdateRequest
      expect(resumeFrame[1]).toBe(1); // incremental = 1
      expect(resumeView.getUint16(6, false)).toBe(1280);
      expect(resumeView.getUint16(8, false)).toBe(720);
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 1280x720 · 2 rects',
      );

      // 3. Document visibilitychange ('hidden' -> 'visible') also pauses and resumes cleanly
      ws.send.mockClear();
      setPausedSpy.mockClear();
      Object.defineProperty(document, 'hidden', { configurable: true, value: true });
      Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
      act(() => {
        document.dispatchEvent(new Event('visibilitychange'));
      });
      expect(setPausedSpy).toHaveBeenCalledWith(true);

      act(() => {
        ws.onmessage?.({ data: buildSingleRawRectUpdate() });
      });
      expect(ws.send).not.toHaveBeenCalled();

      Object.defineProperty(document, 'hidden', { configurable: true, value: false });
      Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
      act(() => {
        document.dispatchEvent(new Event('visibilitychange'));
      });
      expect(setPausedSpy).toHaveBeenCalledWith(false);
      expect(ws.send).toHaveBeenCalledTimes(1);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[0]).toBe(3);
      expect((ws.send.mock.calls[0]![0] as Uint8Array)[1]).toBe(1);
      expect(screen.getByTestId('vnc-rfb-telemetry').textContent).toBe(
        'RFB 3.8 · 1280x720 · 3 rects',
      );
    } finally {
      if (origHiddenDesc) {
        Object.defineProperty(document, 'hidden', origHiddenDesc);
      } else {
        delete (document as unknown as Record<string, unknown>).hidden;
      }
      if (origVisStateDesc) {
        Object.defineProperty(document, 'visibilityState', origVisStateDesc);
      } else {
        delete (document as unknown as Record<string, unknown>).visibilityState;
      }
      getContextSpy.mockRestore();
      setPausedSpy.mockRestore();
      vi.useRealTimers();
      mockWs.restore();
    }
  });

  it('pastes host clipboard PNG screenshot via Cmd+V / Ctrl+V without falling through to text paste, and falls back to plain text when no image exists', async () => {
    vi.useFakeTimers();
    const mockWs = installMockWebSocket();
    const origDeck = (window as unknown as { claudedeck?: unknown }).claudedeck;
    delete (window as unknown as { claudedeck?: unknown }).claudedeck;

    const readHostClipboardImagePng = vi.fn();
    const pasteImageToVnc = vi.fn();
    const readClipboardText = vi.fn(async () => 'fallback-plain-text');
    const writeClipboardText = vi.fn(async () => undefined);

    const decodeKeyFrame = (frame: Uint8Array) => {
      const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
      return {
        type: frame[0],
        down: frame[1] === 1,
        keysym: view.getUint32(4, false),
      };
    };

    try {
      render(
        <VncCanvasViewer
          profileId="prof-img-paste"
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-IMG-PASTE"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={720}
          api={{
            readHostClipboardImagePng,
            pasteImageToVnc,
            readClipboardText,
            writeClipboardText,
          }}
          isRunning={true}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1280, 720, 'Screenshot-Paste-Desktop');

      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;

      // 1. Cmd+V with host screenshot PNG -> calls pasteImageToVnc, emits guest Ctrl+V, shows 1.5s toast, NEVER calls readClipboardText
      readHostClipboardImagePng.mockResolvedValueOnce({
        hasImage: true,
        pngBase64: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB',
        width: 640,
        height: 480,
        byteLength: 1024,
      });
      pasteImageToVnc.mockResolvedValueOnce({
        ok: true,
        method: 'xclip-image',
        width: 640,
        height: 480,
        detail: 'Loaded PNG into guest X11 clipboard',
      });

      ws.send.mockClear();
      readClipboardText.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'v', code: 'KeyV', metaKey: true });

      await waitForUnderFakeTimers(() => {
        expect(pasteImageToVnc).toHaveBeenCalledTimes(1);
        expect(ws.send).toHaveBeenCalledTimes(4);
      });

      expect(pasteImageToVnc).toHaveBeenLastCalledWith({
        profileId: 'prof-img-paste',
        pngBase64: 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB',
        width: 640,
        height: 480,
      });
      expect(readClipboardText).not.toHaveBeenCalled();

      expect(decodeKeyFrame(ws.send.mock.calls[0]![0] as Uint8Array)).toEqual({
        type: 4,
        down: true,
        keysym: 0xffe3, // Control_L down
      });
      expect(decodeKeyFrame(ws.send.mock.calls[1]![0] as Uint8Array)).toEqual({
        type: 4,
        down: true,
        keysym: 0x0076, // 'v' down
      });
      expect(decodeKeyFrame(ws.send.mock.calls[2]![0] as Uint8Array)).toEqual({
        type: 4,
        down: false,
        keysym: 0x0076, // 'v' up
      });
      expect(decodeKeyFrame(ws.send.mock.calls[3]![0] as Uint8Array)).toEqual({
        type: 4,
        down: false,
        keysym: 0xffe3, // Control_L up
      });

      expect(screen.getByTestId('vnc-file-drop-toast').textContent).toContain(
        '已粘贴截图 640×480',
      );
      act(() => {
        vi.advanceTimersByTime(1500);
      });
      expect(screen.queryByTestId('vnc-file-drop-toast')).toBeNull();

      // 2. Ctrl+V with staged-fallback shows Downloads toast without sending Ctrl+V or reading plain text
      readHostClipboardImagePng.mockResolvedValueOnce({
        hasImage: true,
        pngBase64: 'iVBORw0KGgoAAAANSUhEUgAAAAIAAAAC',
        width: 800,
        height: 600,
        byteLength: 2048,
      });
      pasteImageToVnc.mockResolvedValueOnce({
        ok: true,
        method: 'staged-fallback',
        width: 800,
        height: 600,
        detail: 'Saved to ~/Downloads/clipboard.png',
      });

      ws.send.mockClear();
      readClipboardText.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'v', code: 'KeyV', ctrlKey: true });

      await waitForUnderFakeTimers(() => {
        expect(pasteImageToVnc).toHaveBeenCalledTimes(2);
        expect(screen.getByTestId('vnc-file-drop-toast').textContent).toContain(
          '截图已存入虚拟机 Downloads',
        );
      });
      expect(ws.send).not.toHaveBeenCalled();
      expect(readClipboardText).not.toHaveBeenCalled();

      // 3. Cmd+V when host clipboard has NO image falls back cleanly to plain-text paste
      readHostClipboardImagePng.mockResolvedValueOnce({
        hasImage: false,
        pngBase64: null,
        width: 0,
        height: 0,
        byteLength: 0,
      });

      ws.send.mockClear();
      readClipboardText.mockClear();
      fireEvent.keyDown(imeProxy, { key: 'v', code: 'KeyV', metaKey: true });

      await waitForUnderFakeTimers(() => {
        expect(readClipboardText).toHaveBeenCalledWith({
          userInitiated: true,
          profileId: 'prof-img-paste',
        });
        expect(ws.send).toHaveBeenCalledTimes(1); // ClientCutText
      });
      expect(pasteImageToVnc).toHaveBeenCalledTimes(2); // NOT called again
      expect(Array.from(ws.send.mock.calls[0]![0] as Uint8Array)).toEqual(
        Array.from(encodeClientCutText('fallback-plain-text')),
      );

      act(() => {
        vi.advanceTimersByTime(40);
      });
      expect(ws.send).toHaveBeenCalledTimes(5); // ClientCutText + 4 Ctrl+V KeyEvents
    } finally {
      if (origDeck !== undefined) {
        (window as unknown as { claudedeck?: unknown }).claudedeck = origDeck;
      }
      vi.useRealTimers();
      mockWs.restore();
    }
  });

  it('renders subtle inline 中→英 IME status pill ONLY when global translation is enabled, shows 译中... while translating, and toggles pause state on click', async () => {
    const mockWs = installMockWebSocket();
    const origDeck = (window as unknown as { claudedeck?: unknown }).claudedeck;
    delete (window as unknown as { claudedeck?: unknown }).claudedeck;

    const makeTranslationState = (enabled: boolean): TranslationStateSnapshot => ({
      settings: {
        enabled,
        inputEnabled: true,
        outputEnabled: true,
        engine: 'deepseek',
        autoSendAfterTranslate: false,
        isolatedSidePanelOpen: true,
        allowLocalOllama: true,
        deepseekApiHost: 'https://api.deepseek.com',
        deepseekModel: 'deepseek-chat',
        deepseekCustomPrompt: '',
        ollamaApiHost: 'http://127.0.0.1:11434/v1',
        ollamaModel: 'qwen2.5:7b',
        deeplApiHost: '',
        azureRegion: '',
        azureMonthlyCharLimit: 1_800_000,
        dailyUsageEnabled: true,
        dailyCharLimit: 200_000,
        dailyTokenLimit: 100_000,
        glossaryText: '',
        customChannels: [],
        externalCorePath: null,
      },
      secretPresence: {
        hasDeepseekApiKey: true,
        hasDeeplApiKey: false,
        hasAzureApiKey: false,
        hasOllamaApiKey: false,
      },
      coreInfo: {
        source: 'bundled-fallback',
        displayPath: 'translator-core/core/index.mjs',
        loadedAt: '2026-12-08T00:00:00.000Z',
      },
      usage: {
        dailyAi: { date: '2026-12-08', characters: 0, tokens: 0 },
        monthlyAzure: { month: '2026-12', characters: 0 },
      },
    });

    try {
      // 1. Global translation disabled -> pill MUST NOT render at all
      const disabledApi = {
        getTranslationState: vi.fn(async () => makeTranslationState(false)),
        translateText: vi.fn(),
      } as unknown as Partial<ClaudeDeckBridgeApi>;

      const { unmount } = render(
        <VncCanvasViewer
          profileId="prof-pill-disabled"
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-PILL-OFF"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={720}
          api={disabledApi}
          isRunning={true}
          streamlinedWorkbenchMode={true}
        />,
      );

      await waitFor(() => {
        expect(disabledApi.getTranslationState).toHaveBeenCalledTimes(1);
      });
      expect(screen.queryByTestId('vnc-ime-translate-pill')).toBeNull();
      unmount();

      // 2. Global translation enabled -> renders subtle 中→英 pill, shows 译中... during IME translation, toggles on click
      let resolveTranslate!: (res: {
        text: string;
        originalText: string;
        translated: boolean;
        skipped: boolean;
        protectedCount: number;
        engine: string;
        direction: 'input' | 'output';
        warnings: string[];
      }) => void;
      const translateText = vi.fn(
        () =>
          new Promise<{
            text: string;
            originalText: string;
            translated: boolean;
            skipped: boolean;
            protectedCount: number;
            engine: string;
            direction: 'input' | 'output';
            warnings: string[];
          }>((resolve) => {
            resolveTranslate = resolve;
          }),
      );
      const enabledApi = {
        getTranslationState: vi.fn(async () => makeTranslationState(true)),
        translateText,
      } as unknown as Partial<ClaudeDeckBridgeApi>;

      render(
        <VncCanvasViewer
          profileId="prof-pill-enabled"
          endpoint="ws://127.0.0.1:6080/vnc"
          hostname="T14G4-PILL-ON"
          runtimeMode="local-vm"
          screenWidth={1280}
          screenHeight={720}
          api={enabledApi}
          isRunning={true}
          streamlinedWorkbenchMode={true}
        />,
      );

      await waitFor(() => {
        expect(screen.getByTestId('vnc-ime-translate-pill').textContent).toBe('中→英');
      });
      const pill = screen.getByTestId('vnc-ime-translate-pill');
      expect(pill.getAttribute('aria-pressed')).toBe('true');

      // Connect VNC and trigger direct Chinese IME input -> pill switches to 译中... while in-flight
      fireEvent.click(screen.getByRole('button', { name: /连接 VNC/i }));
      const ws = mockWs.instances[0]!;
      completeRfbHandshake(ws, 1280, 720, 'Pill-IME-Desktop');

      const imeProxy = screen.getByTestId('vnc-ime-proxy') as HTMLTextAreaElement;
      fireEvent.compositionEnd(imeProxy, { data: '你好世界' });

      await waitFor(() => {
        expect(screen.getByTestId('vnc-ime-translate-pill').textContent).toBe('译中...');
      });

      await act(async () => {
        resolveTranslate({
          text: 'Hello world',
          originalText: '你好世界',
          translated: true,
          skipped: false,
          protectedCount: 0,
          engine: 'deepseek',
          direction: 'input',
          warnings: [],
        });
        await Promise.resolve();
      });

      await waitFor(() => {
        expect(screen.getByTestId('vnc-ime-translate-pill').textContent).toBe('中→英');
      });

      // Clicking the pill toggles input translation off -> shows 中→英 关 and suppresses next translation
      fireEvent.click(screen.getByTestId('vnc-ime-translate-pill'));
      expect(screen.getByTestId('vnc-ime-translate-pill').textContent).toBe('中→英 关');
      expect(screen.getByTestId('vnc-ime-translate-pill').getAttribute('aria-pressed')).toBe(
        'false',
      );

      translateText.mockClear();
      fireEvent.compositionEnd(imeProxy, { data: '不要翻译' });
      expect(translateText).not.toHaveBeenCalled();

      // Clicking again restores 中→英
      fireEvent.click(screen.getByTestId('vnc-ime-translate-pill'));
      expect(screen.getByTestId('vnc-ime-translate-pill').textContent).toBe('中→英');
      expect(screen.getByTestId('vnc-ime-translate-pill').getAttribute('aria-pressed')).toBe(
        'true',
      );
    } finally {
      if (origDeck !== undefined) {
        (window as unknown as { claudedeck?: unknown }).claudedeck = origDeck;
      }
      mockWs.restore();
    }
  });
});
