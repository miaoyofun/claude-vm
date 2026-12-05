// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// Ensure classic JSX transform fallback works even if invoked via root vitest config without plugin-react
(globalThis as Record<string, unknown>).React = React;

import {
  RFB_ENCODING_DESKTOP_SIZE,
  RFB_EXT_CLIP_ACTION_CAPS,
  RFB_EXT_CLIP_ACTION_NOTIFY,
  RFB_EXT_CLIP_ACTION_PROVIDE,
  RFB_EXT_CLIP_ACTION_REQUEST,
  RFB_EXT_CLIP_FORMAT_UTF8,
  RFB_SECURITY_TYPE_VNC_AUTH,
  encodeClientCutText,
  encryptVncAuthChallenge,
  mapDomKeyToX11Keysym,
  zlibWrapStored,
} from '../rfb/rfb-client.js';
import { VncCanvasViewer, mapClientPointToFramebuffer } from './VncCanvasViewer.js';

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

      // Wait for all 3 FIFO items ('你好', '世界', '，') to each send Ctrl+V (3 * 4 = 12 key frames) cleanly!
      await waitFor(
        () => {
          const vKeyDownCount = ws.send.mock.calls
            .map(([buf]) => buf as Uint8Array)
            .filter(
              (f) =>
                f[0] === 4 &&
                f[1] === 1 &&
                new DataView(f.buffer, f.byteOffset, f.byteLength).getUint32(4, false) === 0x0076,
            ).length;
          expect(vKeyDownCount).toBe(3);
        },
        { timeout: 1000 },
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
});
