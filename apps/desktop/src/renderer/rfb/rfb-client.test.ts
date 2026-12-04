import net from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WsVncBridge } from '@claudedeck/tunnel';
import {
  MAX_FRAMEBUFFER_PIXELS,
  RFB_ENCODING_COPY_RECT,
  RFB_ENCODING_RAW,
  RfbClient,
  encodeKeyEvent,
  encodePointerEvent,
  mapDomKeyToX11Keysym,
  type RfbCopyRect,
  type RfbFramebufferInit,
  type RfbRawRect,
} from './rfb-client.js';

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    total += p.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

function asciiBytes(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i += 1) {
    out[i] = text.charCodeAt(i) & 0xff;
  }
  return out;
}

function buildServerInit(width: number, height: number, desktopName: string): Uint8Array {
  const nameBytes = new TextEncoder().encode(desktopName);
  const out = new Uint8Array(24 + nameBytes.byteLength);
  const view = new DataView(out.buffer);
  view.setUint16(0, width, false);
  view.setUint16(2, height, false);
  // 16-byte PixelFormat (standard 32bpp true-color)
  out[4] = 32; // bpp
  out[5] = 24; // depth
  out[6] = 0; // little-endian
  out[7] = 1; // true-color
  view.setUint16(8, 255, false);
  view.setUint16(10, 255, false);
  view.setUint16(12, 255, false);
  out[14] = 16; // rShift
  out[15] = 8; // gShift
  out[16] = 0; // bShift
  view.setUint32(20, nameBytes.byteLength, false);
  out.set(nameBytes, 24);
  return out;
}

function buildRawRect(
  x: number,
  y: number,
  width: number,
  height: number,
  pixels: Uint8Array,
): Uint8Array {
  const header = new Uint8Array(12);
  const view = new DataView(header.buffer);
  view.setUint16(0, x, false);
  view.setUint16(2, y, false);
  view.setUint16(4, width, false);
  view.setUint16(6, height, false);
  view.setInt32(8, RFB_ENCODING_RAW, false);
  return concatBytes(header, pixels);
}

function buildCopyRect(
  dstX: number,
  dstY: number,
  width: number,
  height: number,
  srcX: number,
  srcY: number,
): Uint8Array {
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer);
  view.setUint16(0, dstX, false);
  view.setUint16(2, dstY, false);
  view.setUint16(4, width, false);
  view.setUint16(6, height, false);
  view.setInt32(8, RFB_ENCODING_COPY_RECT, false);
  view.setUint16(12, srcX, false);
  view.setUint16(14, srcY, false);
  return out;
}

function buildFramebufferUpdate(...rects: readonly Uint8Array[]): Uint8Array {
  const header = new Uint8Array(4);
  const view = new DataView(header.buffer);
  header[0] = 0; // FramebufferUpdate
  header[1] = 0; // padding
  view.setUint16(2, rects.length, false);
  return concatBytes(header, ...rects);
}

function buildServerCutText(latin1Bytes: Uint8Array): Uint8Array {
  const header = new Uint8Array(8);
  const view = new DataView(header.buffer);
  header[0] = 3; // ServerCutText
  // bytes 1..3 = padding
  view.setUint32(4, latin1Bytes.byteLength, false);
  return concatBytes(header, latin1Bytes);
}

function buildSecurityResultFail(code: number, reason: string): Uint8Array {
  const reasonBytes = new TextEncoder().encode(reason);
  const out = new Uint8Array(8 + reasonBytes.byteLength);
  const view = new DataView(out.buffer);
  view.setUint32(0, code, false);
  view.setUint32(4, reasonBytes.byteLength, false);
  out.set(reasonBytes, 8);
  return out;
}

function feedFragmented(client: RfbClient, payload: Uint8Array, chunkSizes: readonly number[]): void {
  let offset = 0;
  let idx = 0;
  while (offset < payload.byteLength) {
    const size = chunkSizes[idx % chunkSizes.length]!;
    const end = Math.min(offset + size, payload.byteLength);
    client.feed(payload.subarray(offset, end));
    offset = end;
    idx += 1;
  }
}

describe('RFC 6143 RFB 3.8 Binary Protocol Client', () => {
  it('completes 1-byte fragmented RFB 3.8 handshake and sends SetPixelFormat(32bpp RGBA), SetEncodings, and full FramebufferUpdateRequest', () => {
    const sent: Uint8Array[] = [];
    const states: string[] = [];
    let initEvent: RfbFramebufferInit | null = null;
    const errors: Error[] = [];

    const client = new RfbClient({
      send: (data) => sent.push(new Uint8Array(data)),
      onFramebufferInit: (init) => {
        initEvent = init;
      },
      onStateChange: (s) => states.push(s),
      onError: (err) => errors.push(err),
    });

    // 1. Version greeting fragmented 1 byte at a time
    feedFragmented(client, asciiBytes('RFB 003.008\n'), [1]);
    expect(sent).toHaveLength(1);
    expect(new TextDecoder('ascii').decode(sent[0])).toBe('RFB 003.008\n');
    expect(client.getState()).toBe('awaiting_security_types');

    // 2. Security types [2 (VNC Auth), 1 (None)] fragmented 1 byte at a time
    feedFragmented(client, new Uint8Array([2, 2, 1]), [1]);
    expect(sent).toHaveLength(2);
    expect(Array.from(sent[1]!)).toEqual([1]);
    expect(client.getState()).toBe('awaiting_security_result');

    // 3. SecurityResult = 0 (OK) fragmented across 2+2 bytes
    feedFragmented(client, new Uint8Array([0, 0, 0, 0]), [2]);
    expect(sent).toHaveLength(3);
    expect(Array.from(sent[2]!)).toEqual([1]); // ClientInit shared=1
    expect(client.getState()).toBe('awaiting_server_init');

    // 4. ServerInit (1280x720, "Isolated-Guest-Xvnc") fragmented 3 bytes at a time
    feedFragmented(client, buildServerInit(1280, 720, 'Isolated-Guest-Xvnc'), [3]);
    expect(errors).toHaveLength(0);
    expect(client.getState()).toBe('connected');
    expect(initEvent).not.toBeNull();
    expect(initEvent!.width).toBe(1280);
    expect(initEvent!.height).toBe(720);
    expect(initEvent!.desktopName).toBe('Isolated-Guest-Xvnc');

    // Immediately sends SetPixelFormat (20B), SetEncodings (12B), FramebufferUpdateRequest (10B)
    expect(sent).toHaveLength(6);

    const setPixelFormat = sent[3]!;
    expect(setPixelFormat.byteLength).toBe(20);
    const spfView = new DataView(setPixelFormat.buffer);
    expect(setPixelFormat[0]).toBe(0); // SetPixelFormat
    expect(setPixelFormat[4]).toBe(32); // bitsPerPixel
    expect(setPixelFormat[5]).toBe(24); // depth
    expect(setPixelFormat[6]).toBe(0); // bigEndian=0 (LE)
    expect(setPixelFormat[7]).toBe(1); // trueColor=1
    expect(spfView.getUint16(8, false)).toBe(255); // rMax
    expect(spfView.getUint16(10, false)).toBe(255); // gMax
    expect(spfView.getUint16(12, false)).toBe(255); // bMax
    expect(setPixelFormat[14]).toBe(0); // rShift
    expect(setPixelFormat[15]).toBe(8); // gShift
    expect(setPixelFormat[16]).toBe(16); // bShift

    const setEncodings = sent[4]!;
    expect(setEncodings.byteLength).toBe(12);
    const encView = new DataView(setEncodings.buffer);
    expect(setEncodings[0]).toBe(2); // SetEncodings
    expect(encView.getUint16(2, false)).toBe(2);
    expect(encView.getInt32(4, false)).toBe(RFB_ENCODING_RAW);
    expect(encView.getInt32(8, false)).toBe(RFB_ENCODING_COPY_RECT);

    const fbReq = sent[5]!;
    expect(fbReq.byteLength).toBe(10);
    const reqView = new DataView(fbReq.buffer);
    expect(fbReq[0]).toBe(3); // FramebufferUpdateRequest
    expect(fbReq[1]).toBe(0); // incremental = 0 (full)
    expect(reqView.getUint16(2, false)).toBe(0);
    expect(reqView.getUint16(4, false)).toBe(0);
    expect(reqView.getUint16(6, false)).toBe(1280);
    expect(reqView.getUint16(8, false)).toBe(720);

    expect(states).toEqual([
      'awaiting_security_types',
      'awaiting_security_result',
      'awaiting_server_init',
      'connected',
    ]);
  });

  it('decodes fragmented Raw RGBA rects (forcing alpha=255), CopyRect, Bell, and ServerCutText without stream desync', () => {
    const sent: Uint8Array[] = [];
    const rawRects: RfbRawRect[] = [];
    const copyRects: RfbCopyRect[] = [];
    const cutTexts: string[] = [];
    let bellCount = 0;
    const errors: Error[] = [];

    const client = new RfbClient({
      send: (data) => sent.push(new Uint8Array(data)),
      onRawRect: (r) => rawRects.push(r),
      onCopyRect: (r) => copyRects.push(r),
      onBell: () => {
        bellCount += 1;
      },
      onServerCutText: (t) => cutTexts.push(t),
      onError: (err) => errors.push(err),
    });

    // Fast-forward handshake in one coalesced buffer
    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(640, 480, 'Deck-Stream'),
      ),
    );
    expect(client.getState()).toBe('connected');
    sent.length = 0;

    // Interleave Bell + ServerCutText (with Latin-1 é = 0xe9) + SetColourMapEntries + multi-rect FramebufferUpdate
    const rawPixels = new Uint8Array([
      // 2x1 pixels with wire alpha bytes 0x00 and 0x42 -> decoder MUST force alpha=255
      0x10, 0x20, 0x30, 0x00,
      0xfe, 0xaa, 0x55, 0x42,
    ]);
    const cutTextBytes = new Uint8Array([0x63, 0x61, 0x66, 0xe9]); // "café" in ISO-8859-1
    const colourMapMsg = new Uint8Array([
      1, 0, 0, 0, 0, 1, // msg=1, pad, first=0, count=1
      0xff, 0xff, 0x00, 0x00, 0x11, 0x22, // 1 RGB entry (6 bytes)
    ]);

    const stream = concatBytes(
      new Uint8Array([2]), // Bell
      buildServerCutText(cutTextBytes),
      colourMapMsg,
      buildFramebufferUpdate(
        buildRawRect(10, 20, 2, 1, rawPixels),
        buildCopyRect(100, 120, 40, 30, 10, 20),
      ),
      new Uint8Array([2]), // Trailing Bell to prove stream remained perfectly synchronized
    );

    feedFragmented(client, stream, [1, 2, 5, 3, 7]);

    expect(errors).toHaveLength(0);
    expect(bellCount).toBe(2);
    expect(cutTexts).toEqual(['café']);

    expect(rawRects).toHaveLength(1);
    expect(rawRects[0]!.x).toBe(10);
    expect(rawRects[0]!.y).toBe(20);
    expect(rawRects[0]!.width).toBe(2);
    expect(rawRects[0]!.height).toBe(1);
    expect(Array.from(rawRects[0]!.rgba)).toEqual([
      0x10, 0x20, 0x30, 0xff,
      0xfe, 0xaa, 0x55, 0xff,
    ]);

    expect(copyRects).toEqual([
      { srcX: 10, srcY: 20, dstX: 100, dstY: 120, width: 40, height: 30 },
    ]);

    // After completing the FramebufferUpdate, client automatically sends incremental FramebufferUpdateRequest
    expect(sent).toHaveLength(1);
    const incReq = sent[0]!;
    const incView = new DataView(incReq.buffer);
    expect(incReq.byteLength).toBe(10);
    expect(incReq[0]).toBe(3);
    expect(incReq[1]).toBe(1); // incremental = 1
    expect(incView.getUint16(6, false)).toBe(640);
    expect(incView.getUint16(8, false)).toBe(480);
  });

  it('reports clean errors for unsupported SecurityType, SecurityResult failure reason, and handshake rejection', () => {
    // 1. SecurityType 1 (None) not offered
    const unsupportedErrors: Error[] = [];
    const c1 = new RfbClient({
      send: () => {},
      onError: (e) => unsupportedErrors.push(e),
    });
    c1.feed(concatBytes(asciiBytes('RFB 003.008\n'), new Uint8Array([2, 2, 16])));
    expect(c1.getState()).toBe('error');
    expect(unsupportedErrors[0]?.message).toMatch(/SecurityType 1 \(None\)/i);

    // 2. SecurityResult non-zero with fragmented reason string
    const authErrors: Error[] = [];
    const c2 = new RfbClient({
      send: () => {},
      onError: (e) => authErrors.push(e),
    });
    c2.feed(concatBytes(asciiBytes('RFB 003.008\n'), new Uint8Array([1, 1])));
    feedFragmented(c2, buildSecurityResultFail(1, 'Xauthority session rejected'), [2]);
    expect(c2.getState()).toBe('error');
    expect(authErrors[0]?.message).toMatch(/Xauthority session rejected/);

    // 3. Server sends count=0 security types with reason
    const rejectErrors: Error[] = [];
    const c3 = new RfbClient({
      send: () => {},
      onError: (e) => rejectErrors.push(e),
    });
    const reasonText = new TextEncoder().encode('Too many clients');
    const zeroCount = new Uint8Array(5 + reasonText.byteLength);
    zeroCount[0] = 0;
    new DataView(zeroCount.buffer).setUint32(1, reasonText.byteLength, false);
    zeroCount.set(reasonText, 5);
    c3.feed(concatBytes(asciiBytes('RFB 003.008\n'), zeroCount));
    expect(c3.getState()).toBe('error');
    expect(rejectErrors[0]?.message).toMatch(/Too many clients/);
  });

  it('encodes RFC 6143 PointerEvent, KeyEvent, and maps DOM keys to X11 KeySyms accurately', () => {
    const ptr = encodePointerEvent(0b00101, 1440, 900);
    expect(ptr.byteLength).toBe(6);
    const ptrView = new DataView(ptr.buffer);
    expect(ptr[0]).toBe(5);
    expect(ptr[1]).toBe(5);
    expect(ptrView.getUint16(2, false)).toBe(1440);
    expect(ptrView.getUint16(4, false)).toBe(900);

    // Clamping negative & overflow coordinates
    const ptrClamped = encodePointerEvent(1, -50, 99999);
    const clampView = new DataView(ptrClamped.buffer);
    expect(clampView.getUint16(2, false)).toBe(0);
    expect(clampView.getUint16(4, false)).toBe(0xffff);

    const keyDown = encodeKeyEvent(true, 0xff0d);
    expect(keyDown.byteLength).toBe(8);
    const kdView = new DataView(keyDown.buffer);
    expect(keyDown[0]).toBe(4);
    expect(keyDown[1]).toBe(1);
    expect(keyDown[2]).toBe(0);
    expect(keyDown[3]).toBe(0);
    expect(kdView.getUint32(4, false)).toBe(0xff0d);

    const keyUp = encodeKeyEvent(false, 0x0061);
    expect(keyUp[1]).toBe(0);
    expect(new DataView(keyUp.buffer).getUint32(4, false)).toBe(0x0061);

    // ASCII printable & special keys
    expect(mapDomKeyToX11Keysym('a')).toBe(0x61);
    expect(mapDomKeyToX11Keysym('Z')).toBe(0x5a);
    expect(mapDomKeyToX11Keysym(' ')).toBe(0x20);
    expect(mapDomKeyToX11Keysym('~')).toBe(0x7e);
    expect(mapDomKeyToX11Keysym('Enter')).toBe(0xff0d);
    expect(mapDomKeyToX11Keysym('Backspace')).toBe(0xff08);
    expect(mapDomKeyToX11Keysym('Tab')).toBe(0xff09);
    expect(mapDomKeyToX11Keysym('Escape')).toBe(0xff1b);
    expect(mapDomKeyToX11Keysym('ArrowLeft')).toBe(0xff51);
    expect(mapDomKeyToX11Keysym('ArrowUp')).toBe(0xff52);
    expect(mapDomKeyToX11Keysym('ArrowRight')).toBe(0xff53);
    expect(mapDomKeyToX11Keysym('ArrowDown')).toBe(0xff54);
    expect(mapDomKeyToX11Keysym('Shift')).toBe(0xffe1);
    expect(mapDomKeyToX11Keysym('Control')).toBe(0xffe3);
    expect(mapDomKeyToX11Keysym('Meta')).toBe(0xffe7);
    expect(mapDomKeyToX11Keysym('Alt')).toBe(0xffe9);
    expect(mapDomKeyToX11Keysym('F12')).toBe(0xffc9);
    expect(mapDomKeyToX11Keysym('Dead')).toBeNull();
    expect(mapDomKeyToX11Keysym('Unidentified')).toBeNull();
  });

  it('rejects framebuffers exceeding MAX_FRAMEBUFFER_PIXELS (16 MP cap) to prevent OOM while allowing 4096x4096', () => {
    expect(MAX_FRAMEBUFFER_PIXELS).toBe(16 * 1024 * 1024);

    // 16384x16384 (256 MP) must fail cleanly before entering connected state
    const oomErrors: Error[] = [];
    const oomSent: Uint8Array[] = [];
    let oomInitCalled = false;
    const oomClient = new RfbClient({
      send: (d) => oomSent.push(new Uint8Array(d)),
      onFramebufferInit: () => {
        oomInitCalled = true;
      },
      onError: (e) => oomErrors.push(e),
    });
    oomClient.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(16384, 16384, 'OOM-Display'),
      ),
    );
    expect(oomClient.getState()).toBe('error');
    expect(oomInitCalled).toBe(false);
    expect(oomErrors).toHaveLength(1);
    expect(oomErrors[0]!.message).toMatch(/pixel count exceeds safety cap/i);
    // Handshake sent version + secType + ClientInit (3 messages), never SetPixelFormat/UpdateRequest
    expect(oomSent).toHaveLength(3);

    // 8192x4096 (32 MP) also exceeds 16 MP cap
    const largeErrors: Error[] = [];
    const largeClient = new RfbClient({
      send: () => {},
      onError: (e) => largeErrors.push(e),
    });
    largeClient.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(8192, 4096, 'Too-Large'),
      ),
    );
    expect(largeClient.getState()).toBe('error');
    expect(largeErrors[0]?.message).toMatch(/pixel count exceeds safety cap/i);

    // 4096x4096 (exact 16 MP boundary) is permitted
    const okErrors: Error[] = [];
    const okInits: RfbFramebufferInit[] = [];
    const okClient = new RfbClient({
      send: () => {},
      onFramebufferInit: (init) => {
        okInits.push(init);
      },
      onError: (e) => okErrors.push(e),
    });
    okClient.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(4096, 4096, 'Exact-16MP'),
      ),
    );
    expect(okErrors).toHaveLength(0);
    expect(okClient.getState()).toBe('connected');
    expect(okInits).toHaveLength(1);
    expect(okInits[0]!.width).toBe(4096);
    expect(okInits[0]!.height).toBe(4096);
  });

  it('rejects RFB servers older than 3.8 (e.g. 3.3 and 3.7) per RFC 6143 §7.1.1 while negotiating 3.8 with newer servers', () => {
    const err33: Error[] = [];
    const sent33: Uint8Array[] = [];
    const c33 = new RfbClient({
      send: (d) => sent33.push(new Uint8Array(d)),
      onError: (e) => err33.push(e),
    });
    c33.feed(asciiBytes('RFB 003.003\n'));
    expect(c33.getState()).toBe('error');
    expect(sent33).toHaveLength(0);
    expect(err33[0]?.message).toMatch(/3\.3.*3\.8|Unsupported RFB protocol version/i);

    const err37: Error[] = [];
    const sent37: Uint8Array[] = [];
    const c37 = new RfbClient({
      send: (d) => sent37.push(new Uint8Array(d)),
      onError: (e) => err37.push(e),
    });
    c37.feed(asciiBytes('RFB 003.007\n'));
    expect(c37.getState()).toBe('error');
    expect(sent37).toHaveLength(0);
    expect(err37[0]?.message).toMatch(/3\.7.*3\.8|Unsupported RFB protocol version/i);

    // Newer server version (e.g. Apple ARD 003.889) negotiates down cleanly to 3.8
    const sent389: Uint8Array[] = [];
    const err389: Error[] = [];
    const c389 = new RfbClient({
      send: (d) => sent389.push(new Uint8Array(d)),
      onError: (e) => err389.push(e),
    });
    c389.feed(asciiBytes('RFB 003.889\n'));
    expect(err389).toHaveLength(0);
    expect(c389.getState()).toBe('awaiting_security_types');
    expect(new TextDecoder('ascii').decode(sent389[0])).toBe('RFB 003.008\n');
  });

  it('rejects out-of-bounds Raw rectangles and CopyRect destinations/sources cleanly', () => {
    const connectClient = (
      onRawRect: (r: RfbRawRect) => void,
      onCopyRect: (r: RfbCopyRect) => void,
      onError: (e: Error) => void,
    ): RfbClient => {
      const c = new RfbClient({
        send: () => {},
        onRawRect,
        onCopyRect,
        onError,
      });
      c.feed(
        concatBytes(
          asciiBytes('RFB 003.008\n'),
          new Uint8Array([1, 1]),
          new Uint8Array([0, 0, 0, 0]),
          buildServerInit(100, 80, 'Bounds-Test'),
        ),
      );
      expect(c.getState()).toBe('connected');
      return c;
    };

    // 1. Out-of-bounds Raw rect (x + width = 105 > 100)
    const rawRects: RfbRawRect[] = [];
    const rawErrors: Error[] = [];
    const cRaw = connectClient(
      (r) => rawRects.push(r),
      () => {},
      (e) => rawErrors.push(e),
    );
    cRaw.feed(buildFramebufferUpdate(buildRawRect(95, 0, 10, 1, new Uint8Array(10 * 4))));
    expect(cRaw.getState()).toBe('error');
    expect(rawRects).toHaveLength(0);
    expect(rawErrors[0]?.message).toMatch(/Raw rectangle out of bounds/i);

    // 2. Out-of-bounds CopyRect destination (y + height = 85 > 80)
    const copyDstRects: RfbCopyRect[] = [];
    const copyDstErrors: Error[] = [];
    const cCopyDst = connectClient(
      () => {},
      (r) => copyDstRects.push(r),
      (e) => copyDstErrors.push(e),
    );
    cCopyDst.feed(buildFramebufferUpdate(buildCopyRect(0, 75, 10, 10, 0, 0)));
    expect(cCopyDst.getState()).toBe('error');
    expect(copyDstRects).toHaveLength(0);
    expect(copyDstErrors[0]?.message).toMatch(/CopyRect destination out of bounds/i);

    // 3. Out-of-bounds CopyRect source (srcX + width = 105 > 100)
    const copySrcRects: RfbCopyRect[] = [];
    const copySrcErrors: Error[] = [];
    const cCopySrc = connectClient(
      () => {},
      (r) => copySrcRects.push(r),
      (e) => copySrcErrors.push(e),
    );
    cCopySrc.feed(buildFramebufferUpdate(buildCopyRect(0, 0, 10, 10, 95, 0)));
    expect(cCopySrc.getState()).toBe('error');
    expect(copySrcRects).toHaveLength(0);
    expect(copySrcErrors[0]?.message).toMatch(/CopyRect source out of bounds/i);
  });

  it('isolates callback exceptions, avoids tight spin on numRects === 0, and shrinks oversized buffers with trailing unread bytes', () => {
    // 1. Callback exception isolation
    const cbErrors: Error[] = [];
    const cbClient = new RfbClient({
      send: () => {},
      onBell: () => {
        throw new Error('consumer bell crash');
      },
      onError: (e) => cbErrors.push(e),
    });
    cbClient.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(64, 64, 'Callback-Test'),
      ),
    );
    expect(() => cbClient.feed(new Uint8Array([2]))).not.toThrow();
    expect(cbClient.getState()).toBe('error');
    expect(cbErrors[0]?.message).toBe('consumer bell crash');

    // 2. Empty FramebufferUpdate (numRects === 0) defers & coalesces update requests without tight spin
    vi.useFakeTimers();
    try {
      const spinSent: Uint8Array[] = [];
      const spinClient = new RfbClient({
        send: (d) => spinSent.push(new Uint8Array(d)),
      });
      spinClient.feed(
        concatBytes(
          asciiBytes('RFB 003.008\n'),
          new Uint8Array([1, 1]),
          new Uint8Array([0, 0, 0, 0]),
          buildServerInit(64, 64, 'Spin-Test'),
        ),
      );
      spinSent.length = 0;

      // Feed 5 consecutive empty FramebufferUpdate messages
      const fiveEmptyUpdates = concatBytes(
        buildFramebufferUpdate(),
        buildFramebufferUpdate(),
        buildFramebufferUpdate(),
        buildFramebufferUpdate(),
        buildFramebufferUpdate(),
      );
      spinClient.feed(fiveEmptyUpdates);
      expect(spinSent).toHaveLength(0);

      vi.advanceTimersByTime(60);
      expect(spinSent).toHaveLength(1);
      expect(spinSent[0]![0]).toBe(3); // FramebufferUpdateRequest
      expect(spinSent[0]![1]).toBe(1); // incremental

      // Closing cancels pending deferred timer
      spinSent.length = 0;
      spinClient.feed(buildFramebufferUpdate());
      spinClient.close();
      vi.advanceTimersByTime(100);
      expect(spinSent).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }

    // 3. Oversized buffer (>512 KiB) followed immediately by trailing bytes stays synchronized while shrinking
    let bells = 0;
    const rawRects: RfbRawRect[] = [];
    const shrinkClient = new RfbClient({
      send: () => {},
      onRawRect: (r) => rawRects.push(r),
      onBell: () => {
        bells += 1;
      },
    });
    shrinkClient.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(400, 400, 'Shrink-Test'),
      ),
    );
    // 400x400x4 = 640,000 bytes (> 512 KiB SHRINK_BUFFER_THRESHOLD) + trailing Bell in same chunk
    const largePixels = new Uint8Array(400 * 400 * 4);
    largePixels[0] = 0xab;
    shrinkClient.feed(
      concatBytes(
        buildFramebufferUpdate(buildRawRect(0, 0, 400, 400, largePixels)),
        new Uint8Array([2]),
      ),
    );
    expect(rawRects).toHaveLength(1);
    expect(rawRects[0]!.rgba[0]).toBe(0xab);
    expect(rawRects[0]!.rgba[3]).toBe(255);
    expect(bells).toBe(1);
  });

  describe('Live End-to-End RFB 3.8 TCP Server <-> WsVncBridge <-> RfbClient', () => {
    const bridges: WsVncBridge[] = [];
    const servers: net.Server[] = [];
    const sockets: WebSocket[] = [];

    afterEach(async () => {
      while (sockets.length > 0) {
        const ws = sockets.pop()!;
        try {
          ws.close();
        } catch {
          // ignore
        }
      }
      while (bridges.length > 0) {
        const b = bridges.pop()!;
        await b.stop();
      }
      while (servers.length > 0) {
        const srv = servers.pop()!;
        await new Promise<void>((resolve) => srv.close(() => resolve()));
      }
    });

    it('completes full binary RFB 3.8 handshake, decodes Raw + CopyRect frames, and delivers pointer/key events through WsVncBridge', async () => {
      const receivedPointerEvents: Array<{ mask: number; x: number; y: number }> = [];
      const receivedKeyEvents: Array<{ down: boolean; keysym: number }> = [];
      let receivedFullUpdateReq = false;
      let receivedIncrementalUpdateReq = false;

      let resolveInputDone!: () => void;
      const inputDonePromise = new Promise<void>((resolve) => {
        resolveInputDone = resolve;
      });

      const tcpServer = net.createServer((socket) => {
        socket.setNoDelay(true);
        let stage: 'version' | 'sec_choice' | 'client_init' | 'connected' = 'version';
        let buf = Buffer.alloc(0);

        // Immediately send server RFB 3.8 greeting
        socket.write(Buffer.from('RFB 003.008\n', 'ascii'));

        socket.on('data', (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk]);

          while (buf.length > 0) {
            if (stage === 'version') {
              if (buf.length < 12) return;
              const clientVer = buf.subarray(0, 12).toString('ascii');
              buf = buf.subarray(12);
              if (clientVer !== 'RFB 003.008\n') {
                socket.destroy();
                return;
              }
              stage = 'sec_choice';
              // Offer SecurityType 1 (None)
              socket.write(Buffer.from([1, 1]));
            } else if (stage === 'sec_choice') {
              if (buf.length < 1) return;
              const chosen = buf[0]!;
              buf = buf.subarray(1);
              if (chosen !== 1) {
                socket.destroy();
                return;
              }
              stage = 'client_init';
              // SecurityResult = OK (0)
              socket.write(Buffer.from([0, 0, 0, 0]));
            } else if (stage === 'client_init') {
              if (buf.length < 1) return;
              buf = buf.subarray(1); // shared flag
              stage = 'connected';
              socket.write(Buffer.from(buildServerInit(320, 240, 'ClaudeDeck-E2E-Xvnc')));
            } else {
              const msgType = buf[0]!;
              if (msgType === 0) {
                // SetPixelFormat (20 bytes)
                if (buf.length < 20) return;
                buf = buf.subarray(20);
              } else if (msgType === 2) {
                // SetEncodings (4 + 4*n bytes)
                if (buf.length < 4) return;
                const count = buf.readUInt16BE(2);
                const total = 4 + count * 4;
                if (buf.length < total) return;
                buf = buf.subarray(total);
              } else if (msgType === 3) {
                // FramebufferUpdateRequest (10 bytes)
                if (buf.length < 10) return;
                const incremental = buf[1]! === 1;
                buf = buf.subarray(10);
                if (!incremental) {
                  receivedFullUpdateReq = true;
                  // Send ServerCutText + FramebufferUpdate (1 Raw 2x2 rect + 1 CopyRect)
                  const pixels = new Uint8Array([
                    255, 0, 0, 0,
                    0, 255, 0, 0,
                    0, 0, 255, 0,
                    255, 255, 0, 0,
                  ]);
                  const payload = concatBytes(
                    buildServerCutText(asciiBytes('e2e-clipboard')),
                    buildFramebufferUpdate(
                      buildRawRect(4, 8, 2, 2, pixels),
                      buildCopyRect(64, 48, 2, 2, 4, 8),
                    ),
                  );
                  socket.write(Buffer.from(payload));
                } else {
                  receivedIncrementalUpdateReq = true;
                }
              } else if (msgType === 4) {
                // KeyEvent (8 bytes)
                if (buf.length < 8) return;
                receivedKeyEvents.push({
                  down: buf[1]! === 1,
                  keysym: buf.readUInt32BE(4),
                });
                buf = buf.subarray(8);
              } else if (msgType === 5) {
                // PointerEvent (6 bytes)
                if (buf.length < 6) return;
                receivedPointerEvents.push({
                  mask: buf[1]!,
                  x: buf.readUInt16BE(2),
                  y: buf.readUInt16BE(4),
                });
                buf = buf.subarray(6);
              } else {
                socket.destroy();
                return;
              }

              if (
                receivedIncrementalUpdateReq &&
                receivedPointerEvents.length >= 1 &&
                receivedKeyEvents.length >= 2
              ) {
                resolveInputDone();
              }
            }
          }
        });
      });
      servers.push(tcpServer);

      await new Promise<void>((resolve, reject) => {
        tcpServer.once('error', reject);
        tcpServer.listen(0, '127.0.0.1', () => {
          tcpServer.removeListener('error', reject);
          resolve();
        });
      });

      const tcpAddr = tcpServer.address();
      if (!tcpAddr || typeof tcpAddr === 'string') {
        throw new Error('Failed to bind mock RFB TCP server');
      }

      const bridge = new WsVncBridge({ targetPort: tcpAddr.port });
      bridges.push(bridge);
      const endpoint = await bridge.start();

      const rawRects: RfbRawRect[] = [];
      const copyRects: RfbCopyRect[] = [];
      const cutTexts: string[] = [];
      let fbInit: RfbFramebufferInit | null = null;
      const errors: Error[] = [];

      let resolveFramesDone!: () => void;
      const framesDonePromise = new Promise<void>((resolve) => {
        resolveFramesDone = resolve;
      });

      const ws = new WebSocket(
        `${endpoint.wsUrl}?token=${encodeURIComponent(endpoint.token)}`,
        ['binary'],
      );
      ws.binaryType = 'arraybuffer';
      sockets.push(ws);

      const client = new RfbClient({
        send: (data) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(data);
          }
        },
        onFramebufferInit: (init) => {
          fbInit = init;
        },
        onRawRect: (rect) => {
          rawRects.push(rect);
        },
        onCopyRect: (rect) => {
          copyRects.push(rect);
          if (rawRects.length >= 1 && copyRects.length >= 1) {
            resolveFramesDone();
          }
        },
        onServerCutText: (text) => {
          cutTexts.push(text);
        },
        onError: (err) => {
          errors.push(err);
        },
      });

      ws.onmessage = (ev: MessageEvent) => {
        if (ev.data instanceof ArrayBuffer) {
          client.feed(new Uint8Array(ev.data));
        } else if (ArrayBuffer.isView(ev.data)) {
          client.feed(new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength));
        }
      };

      await framesDonePromise;

      expect(errors).toHaveLength(0);
      expect(fbInit).not.toBeNull();
      expect(fbInit!.width).toBe(320);
      expect(fbInit!.height).toBe(240);
      expect(fbInit!.desktopName).toBe('ClaudeDeck-E2E-Xvnc');
      expect(cutTexts).toEqual(['e2e-clipboard']);
      expect(rawRects).toHaveLength(1);
      expect(Array.from(rawRects[0]!.rgba)).toEqual([
        255, 0, 0, 255,
        0, 255, 0, 255,
        0, 0, 255, 255,
        255, 255, 0, 255,
      ]);
      expect(copyRects).toEqual([
        { srcX: 4, srcY: 8, dstX: 64, dstY: 48, width: 2, height: 2 },
      ]);

      // Send live PointerEvent + KeyEvent down/up back through WsVncBridge to TCP server
      client.sendPointerEvent(1, 120, 80);
      const enterSym = mapDomKeyToX11Keysym('Enter')!;
      client.sendKeyEvent(true, enterSym);
      client.sendKeyEvent(false, enterSym);

      await inputDonePromise;

      expect(receivedFullUpdateReq).toBe(true);
      expect(receivedIncrementalUpdateReq).toBe(true);
      expect(receivedPointerEvents).toEqual([{ mask: 1, x: 120, y: 80 }]);
      expect(receivedKeyEvents).toEqual([
        { down: true, keysym: 0xff0d },
        { down: false, keysym: 0xff0d },
      ]);

      client.close();
    });
  });
});
