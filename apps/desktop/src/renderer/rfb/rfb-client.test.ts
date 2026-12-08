import crypto from 'node:crypto';
import net from 'node:net';
import zlib from 'node:zlib';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WsVncBridge } from '@claudedeck/tunnel';
import {
  MAX_CUT_TEXT_BYTES,
  MAX_FRAMEBUFFER_PIXELS,
  RETAINED_HIGH_WATER_BYTES,
  RFB_CLIENT_SET_DESKTOP_SIZE,
  RFB_ENCODING_COPY_RECT,
  RFB_ENCODING_DESKTOP_SIZE,
  RFB_ENCODING_EXTENDED_CLIPBOARD,
  RFB_ENCODING_EXTENDED_DESKTOP_SIZE,
  RFB_ENCODING_HEXTILE,
  RFB_ENCODING_RAW,
  RFB_EXT_CLIP_ACTION_CAPS,
  RFB_EXT_CLIP_ACTION_NOTIFY,
  RFB_EXT_CLIP_ACTION_PEEK,
  RFB_EXT_CLIP_ACTION_PROVIDE,
  RFB_EXT_CLIP_ACTION_REQUEST,
  RFB_EXT_CLIP_FORMAT_UTF8,
  RFB_HEXTILE_ANY_SUBRECTS,
  RFB_HEXTILE_BACKGROUND_SPECIFIED,
  RFB_HEXTILE_FOREGROUND_SPECIFIED,
  RFB_HEXTILE_RAW,
  RFB_HEXTILE_SUBRECTS_COLORED,
  RFB_SECURITY_TYPE_VNC_AUTH,
  RfbClient,
  decodeExtendedClipboardUtf8Provide,
  encodeClientCutText,
  encodeExtendedClipboardCaps,
  encodeKeyEvent,
  encodePointerEvent,
  encodeSetDesktopSize,
  encodeSetEncodings,
  encryptVncAuthChallenge,
  fillOpaqueRgbaAlpha,
  mapDomKeyToX11Keysym,
  normalizeClipboardLineEndings,
  zlibWrapStored,
  type RfbCopyRect,
  type RfbDesktopResizeInfo,
  type RfbFramebufferInit,
  type RfbRawRect,
} from './rfb-client.js';
import { deriveVncAuthKey, desEncryptBlock } from './vnc-des.js';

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

function buildDesktopSizeRect(width: number, height: number): Uint8Array {
  const out = new Uint8Array(12);
  const view = new DataView(out.buffer);
  view.setUint16(0, 0, false);
  view.setUint16(2, 0, false);
  view.setUint16(4, width, false);
  view.setUint16(6, height, false);
  view.setInt32(8, RFB_ENCODING_DESKTOP_SIZE, false);
  return out;
}

/**
 * Node OpenSSL DES-ECB oracle: uses `des-ecb` directly when available, or
 * mathematically identical 3DES-ECB with K||K||K (`E_K(D_K(E_K(P))) === E_K(P)`)
 * on OpenSSL 3 builds where single-DES requires legacy provider.
 */
function nodeOpenSslDesEcbEncrypt(key8: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const hasSingleDes = crypto.getCiphers().includes('des-ecb');
  const cipher = hasSingleDes
    ? crypto.createCipheriv('des-ecb', key8, null)
    : crypto.createCipheriv('des-ede3-ecb', Buffer.concat([key8, key8, key8]), null);
  cipher.setAutoPadding(false);
  return new Uint8Array(Buffer.concat([cipher.update(plaintext), cipher.final()]));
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
    expect(setEncodings.byteLength).toBe(28);
    const encView = new DataView(setEncodings.buffer);
    expect(setEncodings[0]).toBe(2); // SetEncodings
    expect(encView.getUint16(2, false)).toBe(6);
    expect(encView.getInt32(4, false)).toBe(RFB_ENCODING_COPY_RECT);
    expect(encView.getInt32(8, false)).toBe(RFB_ENCODING_HEXTILE);
    expect(encView.getInt32(12, false)).toBe(RFB_ENCODING_RAW);
    expect(encView.getInt32(16, false)).toBe(RFB_ENCODING_DESKTOP_SIZE);
    expect(encView.getInt32(20, false)).toBe(RFB_ENCODING_EXTENDED_DESKTOP_SIZE);
    expect(encView.getInt32(24, false)).toBe(RFB_ENCODING_EXTENDED_CLIPBOARD);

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
    // 1. Unsupported security types (neither None nor VncAuth offered)
    const unsupportedErrors: Error[] = [];
    const c1 = new RfbClient({
      send: () => {},
      onError: (e) => unsupportedErrors.push(e),
    });
    c1.feed(concatBytes(asciiBytes('RFB 003.008\n'), new Uint8Array([2, 16, 18])));
    expect(c1.getState()).toBe('error');
    expect(unsupportedErrors[0]?.message).toMatch(/Unsupported RFB security types/i);

    // 1b. SecurityType 2 (VncAuth) offered without password reports explicit VncAuth guidance
    const missingPwErrors: Error[] = [];
    const cMissingPw = new RfbClient({
      send: () => {},
      onError: (e) => missingPwErrors.push(e),
    });
    cMissingPw.feed(concatBytes(asciiBytes('RFB 003.008\n'), new Uint8Array([2, 2, 16])));
    expect(cMissingPw.getState()).toBe('error');
    expect(missingPwErrors[0]?.message).toBe(
      'VNC server requires VncAuth password (SecurityType 2); enter the session VNC password to connect.',
    );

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

  it('cross-verifies pure-TS FIPS 46-3 DES-ECB and RFC 6143 §7.2.2 encryptVncAuthChallenge bit-for-bit against Node OpenSSL', () => {
    // 1. Standard NIST FIPS 46-3 / SP 500-20 DES block test vectors
    const fipsKey = Buffer.from('133457799bbcdff1', 'hex');
    const fipsPlain = Buffer.from('0123456789abcdef', 'hex');
    expect(Buffer.from(desEncryptBlock(fipsPlain, fipsKey)).toString('hex')).toBe(
      '85e813540f0ab405',
    );

    const nistKey = Buffer.from('0101010101010101', 'hex');
    const nistPlain = Buffer.from('95f8a5e5dd31d900', 'hex');
    expect(Buffer.from(desEncryptBlock(nistPlain, nistKey)).toString('hex')).toBe(
      '8000000000000000',
    );

    // 2. Cross-verify encryptVncAuthChallenge across empty, short (<8), exact (8), long (>8 truncated), and Latin-1 passwords
    const passwords = ['', 'a', 'vnc12', 'Secret08', 'Secret08TRUNCATED_TAIL', 'café\x01\xff'];
    const challenges = [
      Buffer.from('00112233445566778899aabbccddeeff', 'hex'),
      Buffer.from('fedcba98765432100123456789abcdef', 'hex'),
      crypto.randomBytes(16),
    ];

    for (const password of passwords) {
      const bitReversedKey = deriveVncAuthKey(password);
      for (const challenge of challenges) {
        const expected = nodeOpenSslDesEcbEncrypt(bitReversedKey, challenge);
        const actual = encryptVncAuthChallenge(password, challenge);
        expect(actual.byteLength).toBe(16);
        expect(Buffer.from(actual).toString('hex')).toBe(Buffer.from(expected).toString('hex'));
      }
    }

    // Password > 8 bytes MUST truncate to first 8 bytes per RFC 6143 §7.2.2
    const sampleChallenge = challenges[0]!;
    expect(
      Buffer.from(encryptVncAuthChallenge('Secret08', sampleChallenge)).toString('hex'),
    ).toBe(
      Buffer.from(
        encryptVncAuthChallenge('Secret08TRUNCATED_TAIL', sampleChallenge),
      ).toString('hex'),
    );

    // Invalid challenge lengths MUST fail loudly
    expect(() => encryptVncAuthChallenge('pass', new Uint8Array(0))).toThrow(/16 bytes/);
    expect(() => encryptVncAuthChallenge('pass', new Uint8Array(8))).toThrow(/16 bytes/);
    expect(() => encryptVncAuthChallenge('pass', new Uint8Array(15))).toThrow(/16 bytes/);
    expect(() => encryptVncAuthChallenge('pass', new Uint8Array(17))).toThrow(/16 bytes/);
  });

  it('completes fragmented RFC 6143 SecurityType 2 (VncAuth) handshake and handles missing password and auth rejection', () => {
    // 1. Happy path with 1-byte fragmented challenge
    const sent: Uint8Array[] = [];
    const states: string[] = [];
    const errors: Error[] = [];
    const initEvents: RfbFramebufferInit[] = [];
    const password = 'DeckVnc!99_ignored';
    const challenge = Uint8Array.from([
      0x10, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
      0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    ]);

    const client = new RfbClient({
      vncPassword: password,
      send: (d) => sent.push(new Uint8Array(d)),
      onFramebufferInit: (init) => {
        initEvents.push(init);
      },
      onStateChange: (s) => states.push(s),
      onError: (e) => errors.push(e),
    });

    // Stored callbacks object must never retain vncPassword
    const storedCallbacks = Reflect.get(client, 'callbacks') as Record<string, unknown>;
    expect('vncPassword' in storedCallbacks).toBe(false);
    expect(storedCallbacks.vncPassword).toBeUndefined();

    client.feed(asciiBytes('RFB 003.008\n'));
    // Offer both None (1) and VncAuth (2): when vncPassword is supplied, client chooses VncAuth (2)
    client.feed(new Uint8Array([2, 1, RFB_SECURITY_TYPE_VNC_AUTH]));
    expect(Array.from(sent[1]!)).toEqual([RFB_SECURITY_TYPE_VNC_AUTH]);
    expect(client.getState()).toBe('awaiting_vnc_challenge');

    // Feed 16-byte challenge fragmented 1 byte at a time
    feedFragmented(client, challenge, [1]);
    expect(client.getState()).toBe('awaiting_security_result');
    expect(Reflect.get(client, 'vncPassword')).toBeUndefined();
    expect(Object.values(storedCallbacks)).not.toContain(password);
    expect(sent).toHaveLength(3);
    const expectedDesResponse = encryptVncAuthChallenge(password, challenge);
    expect(Buffer.from(sent[2]!).toString('hex')).toBe(
      Buffer.from(expectedDesResponse).toString('hex'),
    );

    // Complete handshake with SecurityResult=0 and ServerInit
    client.feed(concatBytes(new Uint8Array([0, 0, 0, 0]), buildServerInit(1024, 768, 'VncAuth-OK')));
    expect(errors).toHaveLength(0);
    expect(client.getState()).toBe('connected');
    expect(initEvents).toHaveLength(1);
    expect(initEvents[0]!.desktopName).toBe('VncAuth-OK');
    expect(states).toEqual([
      'awaiting_security_types',
      'awaiting_vnc_challenge',
      'awaiting_security_result',
      'awaiting_server_init',
      'connected',
    ]);

    // 2. Empty string password when only VncAuth (2) is offered -> clean error
    const emptyPwErrors: Error[] = [];
    const cNoPw = new RfbClient({
      vncPassword: '',
      send: () => {},
      onError: (e) => emptyPwErrors.push(e),
    });
    cNoPw.feed(concatBytes(asciiBytes('RFB 003.008\n'), new Uint8Array([1, RFB_SECURITY_TYPE_VNC_AUTH])));
    expect(cNoPw.getState()).toBe('error');
    expect(emptyPwErrors[0]?.message).toBe(
      'VNC server requires VncAuth password (SecurityType 2); enter the session VNC password to connect.',
    );

    // 3. Server rejects DES response with SecurityResult=1 + reason
    const rejectErrors: Error[] = [];
    const cReject = new RfbClient({
      vncPassword: 'wrong-pw',
      send: () => {},
      onError: (e) => rejectErrors.push(e),
    });
    cReject.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, RFB_SECURITY_TYPE_VNC_AUTH]),
        challenge,
        buildSecurityResultFail(1, 'Authentication failed'),
      ),
    );
    expect(cReject.getState()).toBe('error');
    expect(rejectErrors[0]?.message).toMatch(/Authentication failed/);
  });

  it('handles DesktopSize (-223) dynamic resize, requests full non-incremental refresh, and rejects invalid/OOM resize dimensions', () => {
    const sent: Uint8Array[] = [];
    const resizes: Array<{ width: number; height: number }> = [];
    const rawRects: RfbRawRect[] = [];
    const errors: Error[] = [];

    const client = new RfbClient({
      send: (d) => sent.push(new Uint8Array(d)),
      onDesktopResize: (width, height) => resizes.push({ width, height }),
      onRawRect: (r) => rawRects.push(r),
      onError: (e) => errors.push(e),
    });

    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(640, 480, 'Dynamic-Resize'),
      ),
    );
    expect(client.getFramebufferSize()).toEqual({ width: 640, height: 480 });
    sent.length = 0;

    // 1. Dynamic DesktopSize (-223) to 1440x900 fragmented across chunks
    feedFragmented(client, buildFramebufferUpdate(buildDesktopSizeRect(1440, 900)), [3, 4]);
    expect(errors).toHaveLength(0);
    expect(client.getState()).toBe('connected');
    expect(client.getFramebufferSize()).toEqual({ width: 1440, height: 900 });
    expect(resizes).toEqual([{ width: 1440, height: 900 }]);

    // Must immediately request a fresh non-incremental (incremental=0) full FramebufferUpdateRequest
    expect(sent).toHaveLength(1);
    const fullReq = sent[0]!;
    const reqView = new DataView(fullReq.buffer);
    expect(fullReq[0]).toBe(3); // FramebufferUpdateRequest
    expect(fullReq[1]).toBe(0); // incremental = 0 (full)
    expect(reqView.getUint16(2, false)).toBe(0);
    expect(reqView.getUint16(4, false)).toBe(0);
    expect(reqView.getUint16(6, false)).toBe(1440);
    expect(reqView.getUint16(8, false)).toBe(900);

    // Subsequent Raw rect in newly expanded region (1438, 898, 2x2) succeeds
    client.feed(buildFramebufferUpdate(buildRawRect(1438, 898, 2, 2, new Uint8Array(2 * 2 * 4))));
    expect(errors).toHaveLength(0);
    expect(rawRects).toHaveLength(1);

    // 2. Reject invalid 0-width DesktopSize
    const zeroErrors: Error[] = [];
    const zeroResizes: number[] = [];
    const cZero = new RfbClient({
      send: () => {},
      onDesktopResize: (w) => zeroResizes.push(w),
      onError: (e) => zeroErrors.push(e),
    });
    cZero.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(640, 480, 'Zero-Dim'),
      ),
    );
    cZero.feed(buildFramebufferUpdate(buildDesktopSizeRect(0, 720)));
    expect(cZero.getState()).toBe('error');
    expect(zeroResizes).toHaveLength(0);
    expect(zeroErrors[0]?.message).toMatch(/Invalid RFB DesktopSize dimensions/i);

    // 3. Reject OOM DesktopSize exceeding MAX_FRAMEBUFFER_PIXELS (8192x4096 = 32 MP)
    const oomErrors: Error[] = [];
    const oomResizes: number[] = [];
    const cOom = new RfbClient({
      send: () => {},
      onDesktopResize: (w) => oomResizes.push(w),
      onError: (e) => oomErrors.push(e),
    });
    cOom.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(640, 480, 'OOM-Resize'),
      ),
    );
    cOom.feed(buildFramebufferUpdate(buildDesktopSizeRect(8192, 4096)));
    expect(cOom.getState()).toBe('error');
    expect(oomResizes).toHaveLength(0);
    expect(oomErrors[0]?.message).toMatch(/pixel count exceeds safety cap/i);
  });

  it('encodes RFC 6143 §7.5.6 ClientCutText and gates sendCutText on connected state', () => {
    const encoded = encodeClientCutText('café 中');
    expect(encoded.byteLength).toBe(8 + 6);
    const view = new DataView(encoded.buffer);
    expect(encoded[0]).toBe(6); // ClientCutText
    expect(encoded[1]).toBe(0);
    expect(encoded[2]).toBe(0);
    expect(encoded[3]).toBe(0);
    expect(view.getUint32(4, false)).toBe(6);
    expect(Array.from(encoded.subarray(8))).toEqual([0x63, 0x61, 0x66, 0xe9, 0x20, 0x3f]);

    const sent: Uint8Array[] = [];
    const client = new RfbClient({
      send: (d) => sent.push(new Uint8Array(d)),
    });

    // Must be a no-op before connected
    client.sendCutText('ignored-before-connect');
    expect(sent).toHaveLength(0);

    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(320, 240, 'CutText-Test'),
      ),
    );
    sent.length = 0;

    client.sendCutText('hello guest');
    expect(sent).toHaveLength(1);
    expect(Array.from(sent[0]!)).toEqual(Array.from(encodeClientCutText('hello guest')));

    // Must be a no-op after close
    client.close();
    sent.length = 0;
    client.sendCutText('ignored-after-close');
    expect(sent).toHaveLength(0);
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

  it('negotiates TigerVNC RFB Extended Clipboard (-1063131698) for full bidirectional UTF-8 Chinese/Emoji sync with CRLF->LF normalization', async () => {
    const sent: Uint8Array[] = [];
    const receivedCutTexts: string[] = [];
    const extStates: boolean[] = [];

    const client = new RfbClient({
      send: (data) => sent.push(new Uint8Array(data)),
      onServerCutText: (t) => receivedCutTexts.push(t),
      onExtendedClipboardReady: (supported) => extStates.push(supported),
    });

    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(1280, 800, 'TigerVNC-UTF8'),
      ),
    );
    expect(client.getState()).toBe('connected');
    expect(client.supportsExtendedClipboard()).toBe(false);
    sent.length = 0;

    const buildServerExtClip = (flags: number, body?: Uint8Array): Uint8Array => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3; // ServerCutText
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out;
    };

    // 1. Server sends TigerVNC 1.15 CAPS (UTF8 with maxUnsolicitedSize = 0)
    const serverCapsBody = new Uint8Array(4);
    new DataView(serverCapsBody.buffer).setUint32(0, 0, false);
    const serverCapsFlags =
      RFB_EXT_CLIP_ACTION_CAPS |
      RFB_EXT_CLIP_ACTION_REQUEST |
      RFB_EXT_CLIP_ACTION_PEEK |
      RFB_EXT_CLIP_ACTION_NOTIFY |
      RFB_EXT_CLIP_ACTION_PROVIDE |
      RFB_EXT_CLIP_FORMAT_UTF8;
    feedFragmented(client, buildServerExtClip(serverCapsFlags, serverCapsBody), [2]);

    expect(client.supportsExtendedClipboard()).toBe(true);
    expect(extStates).toEqual([true]);
    expect(sent).toHaveLength(1);
    const clientCapsView = new DataView(sent[0]!.buffer);
    expect(sent[0]![0]).toBe(6);
    expect(clientCapsView.getInt32(4, false)).toBe(-8);
    expect((clientCapsView.getUint32(8, false) & RFB_EXT_CLIP_ACTION_CAPS) !== 0).toBe(true);
    expect((clientCapsView.getUint32(8, false) & RFB_EXT_CLIP_FORMAT_UTF8) !== 0).toBe(true);

    // 2. Client sends Chinese + Emoji + CRLF -> TigerVNC maxUnsolicited=0 means client sends NOTIFY first
    sent.length = 0;
    client.sendCutText('你好Claude测试🚀\r\n第二行');
    expect(sent).toHaveLength(1);
    const notifyView = new DataView(sent[0]!.buffer);
    expect(notifyView.getInt32(4, false)).toBe(-4);
    expect(notifyView.getUint32(8, false)).toBe(
      (RFB_EXT_CLIP_ACTION_NOTIFY | RFB_EXT_CLIP_FORMAT_UTF8) >>> 0,
    );

    // 3. Server sends REQUEST -> Client replies with zlib-wrapped UTF-8 PROVIDE (LF-only, NUL-terminated)
    sent.length = 0;
    client.feed(buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8));
    expect(sent).toHaveLength(1);
    const provideMsg = sent[0]!;
    const provideView = new DataView(provideMsg.buffer);
    expect(provideMsg[0]).toBe(6);
    expect(provideView.getUint32(8, false)).toBe(
      (RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8) >>> 0,
    );
    const inflatedByNodeZlib = zlib.inflateSync(Buffer.from(provideMsg.subarray(12)));
    const strLen = inflatedByNodeZlib.readUInt32BE(0);
    expect(inflatedByNodeZlib[4 + strLen - 1]).toBe(0);
    expect(inflatedByNodeZlib.subarray(4, 4 + strLen - 1).toString('utf8')).toBe(
      '你好Claude测试🚀\n第二行',
    );
    expect(normalizeClipboardLineEndings('a\r\nb\rc')).toBe('a\nb\nc');

    // 4. Server notifies guest copied Chinese text -> Client requests -> Server provides real Huffman zlib
    sent.length = 0;
    client.feed(buildServerExtClip(RFB_EXT_CLIP_ACTION_NOTIFY | RFB_EXT_CLIP_FORMAT_UTF8));
    expect(sent).toHaveLength(1);
    expect(new DataView(sent[0]!.buffer).getUint32(8, false)).toBe(
      (RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8) >>> 0,
    );

    const guestUtf8 = Buffer.from('来自Linux虚拟机中文复制✨\0', 'utf8');
    const rawGuestBlock = Buffer.alloc(4 + guestUtf8.length);
    rawGuestBlock.writeUInt32BE(guestUtf8.length, 0);
    guestUtf8.copy(rawGuestBlock, 4);
    const deflatedGuest = new Uint8Array(zlib.deflateSync(rawGuestBlock));
    client.feed(
      buildServerExtClip(RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8, deflatedGuest),
    );

    await vi.waitFor(() => {
      expect(receivedCutTexts).toEqual(['来自Linux虚拟机中文复制✨']);
    });

    // 5. Also verify real TigerVNC 1.15 Z_SYNC_FLUSH (00 00 ff ff without BFINAL/Adler-32) PROVIDE frame!
    const tigerVncSyncFlushHex =
      '789c002c00d3ff00000028e4bb8e4c696e7578e8999ae68b9fe69cbae5a48de588b6e4b8ade69687e68890e58a9ff09f8e8900000000ffff';
    const tigerVncSyncFlushBytes = Uint8Array.from(Buffer.from(tigerVncSyncFlushHex, 'hex'));
    client.feed(
      buildServerExtClip(
        RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
        tigerVncSyncFlushBytes,
      ),
    );
    await vi.waitFor(() => {
      expect(receivedCutTexts).toEqual([
        '来自Linux虚拟机中文复制✨',
        '从Linux虚拟机复制中文成功🎉',
      ]);
    });

    // 6. Verify decodeExtendedClipboardUtf8Provide enforces bounded maxBytes ceiling
    const bigRaw = new Uint8Array(4 + 256);
    new DataView(bigRaw.buffer).setUint32(0, 256, false);
    const bigZlib = zlibWrapStored(bigRaw);
    await expect(decodeExtendedClipboardUtf8Provide(bigZlib, 32)).rejects.toThrow(/exceeded/i);

    client.close();
  });

  it('streams & discards oversized Latin-1 and Extended Clipboard ServerCutText frames without disconnecting and advertises 0 unsolicited threshold', () => {
    // 1. Default Extended Clipboard CAPS advertises 0 unsolicited threshold (pure solicited mode)
    const defaultCaps = encodeExtendedClipboardCaps();
    expect(new DataView(defaultCaps.buffer).getUint32(12, false)).toBe(0);

    const sent: Uint8Array[] = [];
    const cutTexts: string[] = [];
    const rawRects: RfbRawRect[] = [];
    let bells = 0;
    const errors: Error[] = [];

    const client = new RfbClient({
      send: (d) => sent.push(new Uint8Array(d)),
      onServerCutText: (t) => cutTexts.push(t),
      onRawRect: (r) => rawRects.push(r),
      onBell: () => {
        bells += 1;
      },
      onError: (e) => errors.push(e),
    });

    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(64, 64, 'Oversized-Skip-Test'),
      ),
    );
    expect(client.getState()).toBe('connected');
    sent.length = 0;

    // Server CAPS -> client responds with maxUtf8UnsolicitedBytes = 0
    const capsHeader = new Uint8Array(16);
    capsHeader[0] = 3;
    new DataView(capsHeader.buffer).setInt32(4, -8, false);
    new DataView(capsHeader.buffer).setUint32(
      8,
      (RFB_EXT_CLIP_ACTION_CAPS | RFB_EXT_CLIP_FORMAT_UTF8) >>> 0,
      false,
    );
    client.feed(capsHeader);
    expect(sent).toHaveLength(1);
    expect(new DataView(sent[0]!.buffer).getUint32(12, false)).toBe(0);

    // 2. Oversized standard Latin-1 ServerCutText (> 4 MiB) fragmented across chunks + trailing Bell + valid ServerCutText
    const oversizedLatinLen = MAX_CUT_TEXT_BYTES + 137;
    const latinHdr = new Uint8Array(8);
    latinHdr[0] = 3;
    new DataView(latinHdr.buffer).setUint32(4, oversizedLatinLen, false);
    const latinBody = new Uint8Array(oversizedLatinLen).fill(0x41);

    client.feed(concatBytes(latinHdr.subarray(0, 5)));
    client.feed(concatBytes(latinHdr.subarray(5), latinBody.subarray(0, 1000)));
    client.feed(latinBody.subarray(1000, 2_500_000));
    client.feed(
      concatBytes(
        latinBody.subarray(2_500_000),
        new Uint8Array([2]), // Bell
        buildServerCutText(asciiBytes('survived-oversized-latin1')),
      ),
    );

    expect(errors).toHaveLength(0);
    expect(client.getState()).toBe('connected');
    expect(bells).toBe(1);
    expect(cutTexts).toEqual(['survived-oversized-latin1']);

    // 3. Oversized Extended Clipboard ServerCutText (> MAX_CUT_TEXT_BYTES + 65536) fragmented + trailing Raw rect + Bell
    const oversizedExtLen = MAX_CUT_TEXT_BYTES + 65536 + 512;
    const extHdr = new Uint8Array(8);
    extHdr[0] = 3;
    new DataView(extHdr.buffer).setInt32(4, -oversizedExtLen, false);
    const extBody = new Uint8Array(oversizedExtLen).fill(0x7a);

    client.feed(concatBytes(extHdr, extBody.subarray(0, 4096)));
    client.feed(extBody.subarray(4096, 3_000_000));
    client.feed(
      concatBytes(
        extBody.subarray(3_000_000),
        buildFramebufferUpdate(buildRawRect(0, 0, 1, 1, new Uint8Array([10, 20, 30, 0]))),
        new Uint8Array([2]),
      ),
    );

    expect(errors).toHaveLength(0);
    expect(client.getState()).toBe('connected');
    expect(rawRects).toHaveLength(1);
    expect(Array.from(rawRects[0]!.rgba)).toEqual([10, 20, 30, 255]);
    expect(bells).toBe(2);

    // 4. Genuine protocol corruption (signedLength === -0x80000000 or extLen < 4) MUST still fail closed
    const corruptErrors: Error[] = [];
    const cCorrupt = new RfbClient({
      send: () => {},
      onError: (e) => corruptErrors.push(e),
    });
    cCorrupt.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(32, 32, 'Corrupt-Ext'),
      ),
    );
    const badExt = new Uint8Array(8);
    badExt[0] = 3;
    new DataView(badExt.buffer).setInt32(4, -3, false); // extLen = 3 < 4
    cCorrupt.feed(badExt);
    expect(cCorrupt.getState()).toBe('error');
    expect(corruptErrors[0]?.message).toMatch(/out of bounds/i);
  });

  it('extracts UTF-8 prefix from multi-format PROVIDE (UTF8 | RTF | HTML | DIB > 8 MiB) via early stream cancel, enforces serverCutTextSeq, and fires onClipboardProvided', async () => {
    // 1. Multi-format PROVIDE with small UTF-8 at offset 0 + 8 MiB trailing HTML/DIB (> 4 MiB MAX_CUT_TEXT_BYTES!)
    const utf8Bytes = Buffer.from('多格式UTF8极速提取🎯\0', 'utf8');
    const hugeTrailingDib = Buffer.alloc(8 * 1024 * 1024, 0x5a); // 8 MiB uncompressed DIB
    const multiFormatRaw = Buffer.alloc(4 + utf8Bytes.length + 4 + hugeTrailingDib.length);
    multiFormatRaw.writeUInt32BE(utf8Bytes.length, 0);
    utf8Bytes.copy(multiFormatRaw, 4);
    multiFormatRaw.writeUInt32BE(hugeTrailingDib.length, 4 + utf8Bytes.length);
    hugeTrailingDib.copy(multiFormatRaw, 8 + utf8Bytes.length);

    const compressedMulti = new Uint8Array(zlib.deflateSync(multiFormatRaw));
    expect(compressedMulti.byteLength).toBeLessThan(MAX_CUT_TEXT_BYTES);

    const extracted = await decodeExtendedClipboardUtf8Provide(compressedMulti, MAX_CUT_TEXT_BYTES);
    expect(extracted).toBe('多格式UTF8极速提取🎯');

    // 2. End-to-end RfbClient multi-format PROVIDE + serverCutTextSeq ordering + onClipboardProvided
    const sent: Uint8Array[] = [];
    const cutTexts: string[] = [];
    let providedCount = 0;

    const client = new RfbClient({
      send: (d) => sent.push(new Uint8Array(d)),
      onServerCutText: (t) => cutTexts.push(t),
      onClipboardProvided: () => {
        providedCount += 1;
      },
    });

    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(128, 128, 'MultiFormat-Seq'),
      ),
    );

    // Before Extended Clipboard CAPS, legacy sendCutText immediately fires onClipboardProvided
    client.sendCutText('legacy-cut');
    expect(providedCount).toBe(1);

    const buildServerExtClip = (flags: number, body?: Uint8Array): Uint8Array => {
      const payloadLen = 4 + (body ? body.byteLength : 0);
      const out = new Uint8Array(8 + payloadLen);
      const view = new DataView(out.buffer);
      out[0] = 3;
      view.setInt32(4, -payloadLen, false);
      view.setUint32(8, flags >>> 0, false);
      if (body) out.set(body, 12);
      return out;
    };

    // Negotiate Extended Clipboard with maxUnsolicited = 0
    const capsBody = new Uint8Array(4);
    client.feed(
      buildServerExtClip(
        RFB_EXT_CLIP_ACTION_CAPS |
          RFB_EXT_CLIP_ACTION_REQUEST |
          RFB_EXT_CLIP_ACTION_NOTIFY |
          RFB_EXT_CLIP_ACTION_PROVIDE |
          RFB_EXT_CLIP_FORMAT_UTF8,
        capsBody,
      ),
    );
    // Re-sent queued localClipboardText via NOTIFY (maxUnsolicited=0), so providedCount stays 1 until REQUEST
    expect(providedCount).toBe(1);
    client.feed(buildServerExtClip(RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8));
    expect(providedCount).toBe(2);

    // Feed multi-format PROVIDE (UTF8 | RTF | HTML | DIB) into RfbClient
    const FORMAT_RTF = 1 << 1;
    const FORMAT_HTML = 1 << 2;
    const FORMAT_DIB = 1 << 3;
    client.feed(
      buildServerExtClip(
        RFB_EXT_CLIP_ACTION_PROVIDE |
          RFB_EXT_CLIP_FORMAT_UTF8 |
          FORMAT_RTF |
          FORMAT_HTML |
          FORMAT_DIB,
        compressedMulti,
      ),
    );
    await vi.waitFor(() => {
      expect(cutTexts).toEqual(['多格式UTF8极速提取🎯']);
    });

    // 3. Sequence ordering: async ACTION_PROVIDE followed immediately by synchronous Latin-1 ServerCutText
    //    MUST NOT overwrite the newer Latin-1 clipboard when the async inflate resolves!
    cutTexts.length = 0;
    const staleUtf8 = Buffer.from('stale-async-provide\0', 'utf8');
    const staleRaw = Buffer.alloc(4 + staleUtf8.length);
    staleRaw.writeUInt32BE(staleUtf8.length, 0);
    staleUtf8.copy(staleRaw, 4);
    const staleProvideMsg = buildServerExtClip(
      RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
      new Uint8Array(zlib.deflateSync(staleRaw)),
    );
    const newerLatinMsg = buildServerCutText(asciiBytes('newer-sync-latin1'));

    client.feed(concatBytes(staleProvideMsg, newerLatinMsg));
    // Wait several microtasks/ticks so staleProvideMsg's DecompressionStream finishes
    await new Promise((r) => setTimeout(r, 40));
    expect(cutTexts).toEqual(['newer-sync-latin1']);

    client.close();
  });

  it('retains CompactingByteBuffer up to 40 MiB across 4K UHD frames, shrinks > 40 MiB down to 1 MiB, and fills alpha via 32-bit view', () => {
    expect(RETAINED_HIGH_WATER_BYTES).toBe(40 * 1024 * 1024);

    const rawRects: RfbRawRect[] = [];
    const client = new RfbClient({
      send: () => {},
      onRawRect: (r) => rawRects.push(r),
    });

    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(4096, 2800, '4K-UHD-Buffer-Test'),
      ),
    );

    const internalBuffer = Reflect.get(client, 'buffer') as { buf: Uint8Array };

    // 1. Full 4K UHD 3840x2160 frame (33,177,600 bytes ≈ 31.64 MiB <= 40 MiB) is retained across frames without thrashing
    const fourKFrame = buildFramebufferUpdate(
      buildRawRect(0, 0, 3840, 2160, new Uint8Array(3840 * 2160 * 4)),
    );
    // Feed first 4K frame fragmented across two chunks (22 MiB + ~11.18 MiB) to verify doubling cap clamps at 40 MiB
    const splitPoint = 22 * 1024 * 1024;
    client.feed(fourKFrame.subarray(0, splitPoint));
    client.feed(fourKFrame.subarray(splitPoint));
    const retainedBacking = internalBuffer.buf.buffer;
    expect(internalBuffer.buf.byteLength).toBeGreaterThanOrEqual(fourKFrame.byteLength);
    expect(internalBuffer.buf.byteLength).toBeLessThanOrEqual(RETAINED_HIGH_WATER_BYTES);

    // Second 4K UHD frame reuses the exact same ArrayBuffer with zero reallocation!
    client.feed(fourKFrame);
    expect(internalBuffer.buf.buffer).toBe(retainedBacking);
    expect(rawRects).toHaveLength(2);

    // 2. > 40 MiB frame (4096x2800x4 = 45,875,200 bytes ≈ 43.75 MiB) shrinks down to 1 MiB once consumed
    const overFortyMbFrame = buildFramebufferUpdate(
      buildRawRect(0, 0, 4096, 2800, new Uint8Array(4096 * 2800 * 4)),
    );
    client.feed(overFortyMbFrame);
    expect(rawRects).toHaveLength(3);
    expect(internalBuffer.buf.byteLength).toBe(1024 * 1024);

    // 3. Verify fillOpaqueRgbaAlpha on both aligned and unaligned Uint8ClampedArray views
    const aligned = new Uint8ClampedArray([1, 2, 3, 0, 4, 5, 6, 128]);
    fillOpaqueRgbaAlpha(aligned);
    expect(Array.from(aligned)).toEqual([1, 2, 3, 255, 4, 5, 6, 255]);

    const backing = new ArrayBuffer(12);
    const unaligned = new Uint8ClampedArray(backing, 1, 8);
    unaligned.set([9, 8, 7, 0, 6, 5, 4, 0]);
    fillOpaqueRgbaAlpha(unaligned);
    expect(Array.from(unaligned)).toEqual([9, 8, 7, 255, 6, 5, 4, 255]);

    client.close();
    expect(internalBuffer.buf.byteLength).toBe(8192);
  });

  it('maps distinct Right-hand modifiers and macOS Option (Alt) symbol/dead-key chords while preserving 1-arg compatibility', () => {
    // 1-arg backward compatibility
    expect(mapDomKeyToX11Keysym('Shift')).toBe(0xffe1);
    expect(mapDomKeyToX11Keysym('Control')).toBe(0xffe3);
    expect(mapDomKeyToX11Keysym('Meta')).toBe(0xffe7);
    expect(mapDomKeyToX11Keysym('Alt')).toBe(0xffe9);
    expect(mapDomKeyToX11Keysym('Dead')).toBeNull();

    // Left vs Right physical modifier codes
    expect(mapDomKeyToX11Keysym('Shift', 'ShiftLeft')).toBe(0xffe1);
    expect(mapDomKeyToX11Keysym('Shift', 'ShiftRight')).toBe(0xffe2);
    expect(mapDomKeyToX11Keysym('Control', 'ControlLeft')).toBe(0xffe3);
    expect(mapDomKeyToX11Keysym('Control', 'ControlRight')).toBe(0xffe4);
    expect(mapDomKeyToX11Keysym('Meta', 'MetaLeft')).toBe(0xffe7);
    expect(mapDomKeyToX11Keysym('Meta', 'MetaRight')).toBe(0xffe8);
    expect(mapDomKeyToX11Keysym('Alt', 'AltLeft')).toBe(0xffe9);
    expect(mapDomKeyToX11Keysym('Alt', 'AltRight')).toBe(0xffea);
    expect(mapDomKeyToX11Keysym('AltGraph', 'AltRight')).toBe(0xffea);

    // macOS Option (Alt) terminal chords: Alt+F ('ƒ'), Alt+B ('∫'), Alt+D ('∂'), Alt+. ('≥'), Alt+Dead ('KeyN'/'KeyE')
    expect(mapDomKeyToX11Keysym('ƒ', 'KeyF', { altKey: true })).toBe(0x66);
    expect(mapDomKeyToX11Keysym('Ï', 'KeyF', { altKey: true, shiftKey: true })).toBe(0x46);
    expect(mapDomKeyToX11Keysym('∫', 'KeyB', { altKey: true })).toBe(0x62);
    expect(mapDomKeyToX11Keysym('∂', 'KeyD', { altKey: true })).toBe(0x64);
    expect(mapDomKeyToX11Keysym('≥', 'Period', { altKey: true })).toBe(0x2e);
    expect(mapDomKeyToX11Keysym('™', 'Digit2', { altKey: true })).toBe(0x32);
    expect(mapDomKeyToX11Keysym('Dead', 'KeyN', { altKey: true })).toBe(0x6e);
    expect(mapDomKeyToX11Keysym('Dead', 'KeyE', { altKey: true })).toBe(0x65);

    // Non-Alt international characters remain intact when altKey is false
    expect(mapDomKeyToX11Keysym('ö', 'Semicolon', { altKey: false })).toBe(0xf6);
    expect(mapDomKeyToX11Keysym('中', 'KeyZ', { altKey: false })).toBe(0x01004e2d);
  });

  it('decodes 1-byte fragmented RFC 6143 §7.7.4 Hextile multi-tile rectangles (Raw, Background, Foreground, Monochrome & Colored Subrects, edge tiles) and rejects out-of-bounds subrects', async () => {
    const rawRects: RfbRawRect[] = [];
    const sent: Uint8Array[] = [];
    const errors: Error[] = [];
    let bells = 0;

    const client = new RfbClient({
      send: (d) => sent.push(new Uint8Array(d)),
      onRawRect: (r) => rawRects.push(r),
      onBell: () => {
        bells += 1;
      },
      onError: (e) => errors.push(e),
    });

    client.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(64, 48, 'Hextile-Desktop'),
      ),
    );
    expect(client.getState()).toBe('connected');
    sent.length = 0;

    // Build a 20x18 Hextile rect at (4, 6) -> 4 tiles in row-major order:
    // Tile (0,0) = 16x16: BackgroundSpecified [10,20,30] + ForegroundSpecified [200,210,220] + 1 monochrome subrect at (2,3) 4x5
    const tile00 = new Uint8Array([
      RFB_HEXTILE_BACKGROUND_SPECIFIED |
        RFB_HEXTILE_FOREGROUND_SPECIFIED |
        RFB_HEXTILE_ANY_SUBRECTS,
      10, 20, 30, 0, // bg (alpha 0 on wire -> forced 255)
      200, 210, 220, 0, // fg
      1, // 1 subrect
      (2 << 4) | 3, // x=2, y=3
      ((4 - 1) << 4) | (5 - 1), // w=4, h=5
    ]);

    // Tile (16,0) = 4x16: Inherits bg [10,20,30] & fg [200,210,220] + AnySubrects (1 subrect at (1,0) 3x2)
    const tile10 = new Uint8Array([
      RFB_HEXTILE_ANY_SUBRECTS,
      1,
      (1 << 4) | 0, // x=1, y=0
      ((3 - 1) << 4) | (2 - 1), // w=3, h=2
    ]);

    // Tile (0,16) = 16x2: BackgroundSpecified [40,50,60] + AnySubrects + SubrectsColored (2 colored subrects)
    const tile01 = new Uint8Array([
      RFB_HEXTILE_BACKGROUND_SPECIFIED |
        RFB_HEXTILE_ANY_SUBRECTS |
        RFB_HEXTILE_SUBRECTS_COLORED,
      40, 50, 60, 0, // new bg
      2, // 2 colored subrects
      111, 122, 133, 0, // color #1
      (0 << 4) | 0, // x=0, y=0
      ((5 - 1) << 4) | (2 - 1), // w=5, h=2
      240, 100, 50, 0, // color #2
      (10 << 4) | 1, // x=10, y=1
      ((6 - 1) << 4) | (1 - 1), // w=6, h=1
    ]);

    // Tile (16,16) = 4x2: Raw tile (4 * 2 * 4 = 32 pixel bytes with wire alpha=0)
    const rawTilePixels = new Uint8Array(4 * 2 * 4);
    for (let i = 0; i < 8; i += 1) {
      rawTilePixels[i * 4] = 70 + i;
      rawTilePixels[i * 4 + 1] = 80 + i;
      rawTilePixels[i * 4 + 2] = 90 + i;
      rawTilePixels[i * 4 + 3] = 0; // wire pad -> forced 255
    }
    const tile11 = concatBytes(new Uint8Array([RFB_HEXTILE_RAW]), rawTilePixels);

    const hextileHeader = new Uint8Array(12);
    const hv = new DataView(hextileHeader.buffer);
    hv.setUint16(0, 4, false); // x = 4
    hv.setUint16(2, 6, false); // y = 6
    hv.setUint16(4, 20, false); // width = 20
    hv.setUint16(6, 18, false); // height = 18
    hv.setInt32(8, RFB_ENCODING_HEXTILE, false);

    const hextileUpdate = concatBytes(
      buildFramebufferUpdate(concatBytes(hextileHeader, tile00, tile10, tile01, tile11)),
      new Uint8Array([2]), // trailing Bell to prove exact byte alignment
    );

    // Feed 1 byte at a time across every tile and subrect boundary!
    feedFragmented(client, hextileUpdate, [1]);

    expect(errors).toHaveLength(0);
    expect(bells).toBe(1);
    expect(rawRects).toHaveLength(1);
    const decoded = rawRects[0]!;
    expect(decoded.x).toBe(4);
    expect(decoded.y).toBe(6);
    expect(decoded.width).toBe(20);
    expect(decoded.height).toBe(18);

    const pixelAt = (px: number, py: number): number[] => {
      const off = (py * 20 + px) * 4;
      return [
        decoded.rgba[off]!,
        decoded.rgba[off + 1]!,
        decoded.rgba[off + 2]!,
        decoded.rgba[off + 3]!,
      ];
    };

    // Tile (0,0): background at (0,0), monochrome fg subrect at (2..5, 3..7)
    expect(pixelAt(0, 0)).toEqual([10, 20, 30, 255]);
    expect(pixelAt(2, 3)).toEqual([200, 210, 220, 255]);
    expect(pixelAt(5, 7)).toEqual([200, 210, 220, 255]);
    expect(pixelAt(6, 7)).toEqual([10, 20, 30, 255]);

    // Tile (16,0): inherited bg at (16,0), inherited fg subrect at (17..19, 0..1)
    expect(pixelAt(16, 0)).toEqual([10, 20, 30, 255]);
    expect(pixelAt(17, 0)).toEqual([200, 210, 220, 255]);
    expect(pixelAt(19, 1)).toEqual([200, 210, 220, 255]);
    expect(pixelAt(17, 2)).toEqual([10, 20, 30, 255]);

    // Tile (0,16): new bg [40,50,60] at (6,16), colored subrect #1 at (0..4, 16..17), colored subrect #2 at (10..15, 17)
    expect(pixelAt(6, 16)).toEqual([40, 50, 60, 255]);
    expect(pixelAt(4, 17)).toEqual([111, 122, 133, 255]);
    expect(pixelAt(12, 17)).toEqual([240, 100, 50, 255]);
    expect(pixelAt(12, 16)).toEqual([40, 50, 60, 255]);

    // Tile (16,16): Raw 4x2 edge tile with alpha forced to 255
    expect(pixelAt(16, 16)).toEqual([70, 80, 90, 255]);
    expect(pixelAt(19, 17)).toEqual([77, 87, 97, 255]);

    // Incremental FramebufferUpdateRequest sent automatically after completing Hextile rect
    expect(sent).toHaveLength(1);
    expect(sent[0]![0]).toBe(3);
    expect(sent[0]![1]).toBe(1);

    // Rejects out-of-tile-bounds Hextile subrect cleanly
    const badErrors: Error[] = [];
    const badClient = new RfbClient({
      send: () => {},
      onError: (e) => badErrors.push(e),
    });
    badClient.feed(
      concatBytes(
        asciiBytes('RFB 003.008\n'),
        new Uint8Array([1, 1]),
        new Uint8Array([0, 0, 0, 0]),
        buildServerInit(32, 32, 'Bad-Hextile'),
      ),
    );
    const badHeader = new Uint8Array(12);
    const bhv = new DataView(badHeader.buffer);
    bhv.setUint16(4, 4, false); // 4x4 tile
    bhv.setUint16(6, 4, false);
    bhv.setInt32(8, RFB_ENCODING_HEXTILE, false);
    const badTile = new Uint8Array([
      RFB_HEXTILE_ANY_SUBRECTS,
      1,
      (3 << 4) | 0, // sx = 3
      ((4 - 1) << 4) | 0, // sw = 4 -> sx + sw = 7 > tileW(4)!
    ]);
    badClient.feed(buildFramebufferUpdate(concatBytes(badHeader, badTile)));
    expect(badClient.getState()).toBe('error');
    expect(badErrors[0]?.message).toMatch(/Hextile subrectangle out of tile bounds/i);

    await client.waitForIdleForTests();
    client.close();
  });

  it('encodes 24-byte RFC 6143 SetDesktopSize (251) with even-integer clamping in [640..3840]x[480..2400]', () => {
    expect(RFB_ENCODING_EXTENDED_DESKTOP_SIZE).toBe(-308);
    expect(RFB_ENCODING_EXTENDED_DESKTOP_SIZE >>> 0).toBe(0xfffffecc);
    expect(RFB_CLIENT_SET_DESKTOP_SIZE).toBe(251);

    // Default SetEncodings helper advertises both DesktopSize (-223) and ExtendedDesktopSize (-308)
    const defaultEnc = encodeSetEncodings();
    const defaultEncView = new DataView(defaultEnc.buffer);
    const advertised: number[] = [];
    for (let i = 0; i < defaultEncView.getUint16(2, false); i += 1) {
      advertised.push(defaultEncView.getInt32(4 + i * 4, false));
    }
    expect(advertised).toContain(RFB_ENCODING_DESKTOP_SIZE);
    expect(advertised).toContain(RFB_ENCODING_EXTENDED_DESKTOP_SIZE);

    // Exact 24-byte layout check
    const msg = encodeSetDesktopSize(1921, 1081, 0x12345678, 0x00000004);
    expect(msg.byteLength).toBe(24);
    expect(Array.from(msg)).toEqual([
      251, // message-type
      0, // padding
      1920 >> 8,
      1920 & 0xff, // clamped even width = 1920
      1080 >> 8,
      1080 & 0xff, // clamped even height = 1080
      1, // numScreens = 1
      0, // padding
      0x12,
      0x34,
      0x56,
      0x78, // screenId (u32be)
      0,
      0, // x = 0 (u16be)
      0,
      0, // y = 0 (u16be)
      1920 >> 8,
      1920 & 0xff, // screen width (u16be)
      1080 >> 8,
      1080 & 0xff, // screen height (u16be)
      0x00,
      0x00,
      0x00,
      0x04, // flags (u32be)
    ]);

    // Lower bound clamping (< 640x480 and odd near minimum)
    const minMsg = encodeSetDesktopSize(320, 200);
    const minView = new DataView(minMsg.buffer);
    expect(minView.getUint16(2, false)).toBe(640);
    expect(minView.getUint16(4, false)).toBe(480);
    expect(minView.getUint16(16, false)).toBe(640);
    expect(minView.getUint16(18, false)).toBe(480);

    const nearMinOdd = encodeSetDesktopSize(641, 481);
    const nearMinView = new DataView(nearMinOdd.buffer);
    expect(nearMinView.getUint16(2, false)).toBe(640);
    expect(nearMinView.getUint16(4, false)).toBe(480);

    // Upper bound clamping (> 3840x2400)
    const maxMsg = encodeSetDesktopSize(7680, 4320);
    const maxView = new DataView(maxMsg.buffer);
    expect(maxView.getUint16(2, false)).toBe(3840);
    expect(maxView.getUint16(4, false)).toBe(2400);
    expect(maxView.getUint16(16, false)).toBe(3840);
    expect(maxView.getUint16(18, false)).toBe(2400);
  });

  it('parses chunked ExtendedDesktopSize (-308) rectangles, preserves dimensions on statusCode !== 0, and gates requestDesktopSize with 150ms deduplication', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-06-01T00:00:00.000Z'));
    try {
      const sent: Uint8Array[] = [];
      const resizes: Array<{ width: number; height: number; info?: RfbDesktopResizeInfo }> = [];
      const extEvents: RfbDesktopResizeInfo[] = [];
      let bells = 0;
      const errors: Error[] = [];

      const buildExtendedDesktopSizeRect = (opts: {
        reason: number;
        statusCode: number;
        width: number;
        height: number;
        screens: ReadonlyArray<{
          id: number;
          x?: number;
          y?: number;
          width: number;
          height: number;
          flags: number;
        }>;
      }): Uint8Array => {
        const out = new Uint8Array(12 + 4 + opts.screens.length * 16);
        const view = new DataView(out.buffer);
        view.setUint16(0, opts.reason, false); // x = reason
        view.setUint16(2, opts.statusCode, false); // y = statusCode
        view.setUint16(4, opts.width, false);
        view.setUint16(6, opts.height, false);
        view.setInt32(8, RFB_ENCODING_EXTENDED_DESKTOP_SIZE, false);
        out[12] = opts.screens.length;
        // bytes 13..15 = padding 0
        opts.screens.forEach((scr, idx) => {
          const base = 16 + idx * 16;
          view.setUint32(base, scr.id >>> 0, false);
          view.setUint16(base + 4, scr.x ?? 0, false);
          view.setUint16(base + 6, scr.y ?? 0, false);
          view.setUint16(base + 8, scr.width, false);
          view.setUint16(base + 10, scr.height, false);
          view.setUint32(base + 12, scr.flags >>> 0, false);
        });
        return out;
      };

      const client = new RfbClient({
        send: (d) => sent.push(new Uint8Array(d)),
        onDesktopResize: (width, height, info) => resizes.push({ width, height, info }),
        onExtendedDesktopSize: (info) => extEvents.push(info),
        onBell: () => {
          bells += 1;
        },
        onError: (e) => errors.push(e),
      });

      // Before connected -> requestDesktopSize returns false
      expect(client.supportsExtendedDesktopSize).toBe(false);
      expect(client.requestDesktopSize(1440, 900)).toBe(false);
      expect(sent).toHaveLength(0);

      client.feed(
        concatBytes(
          asciiBytes('RFB 003.008\n'),
          new Uint8Array([1, 1]),
          new Uint8Array([0, 0, 0, 0]),
          buildServerInit(1280, 720, 'ExtDesktopSize-Xvnc'),
        ),
      );
      expect(client.getState()).toBe('connected');
      sent.length = 0;

      // Connected, but server has NOT yet sent ExtendedDesktopSize (-308) -> returns false
      expect(client.supportsExtendedDesktopSize).toBe(false);
      expect(client.requestDesktopSize(1440, 900)).toBe(false);
      expect(sent).toHaveLength(0);

      // 1. Feed initial ExtendedDesktopSize (2 screens = 48 bytes) fragmented 1 byte at a time + trailing Bell!
      const initExtRect = buildExtendedDesktopSizeRect({
        reason: 0,
        statusCode: 0,
        width: 1280,
        height: 720,
        screens: [
          { id: 0x00000042, width: 1280, height: 720, flags: 0x00000002 },
          { id: 0x00000043, x: 1280, y: 0, width: 0, height: 0, flags: 0 },
        ],
      });
      const chunkedAnnouncement = concatBytes(
        buildFramebufferUpdate(initExtRect),
        new Uint8Array([2]), // Bell right after to verify exact 12+4+2*16 consumption
      );

      // Feed only partial header + 1 screen (28 bytes of 52-byte FramebufferUpdate) -> must wait without consuming rect!
      client.feed(chunkedAnnouncement.subarray(0, 28));
      expect(client.supportsExtendedDesktopSize).toBe(false);
      expect(resizes).toHaveLength(0);
      expect(bells).toBe(0);

      // Feed remainder 1 byte at a time
      feedFragmented(client, chunkedAnnouncement.subarray(28), [1]);
      expect(errors).toHaveLength(0);
      expect(client.supportsExtendedDesktopSize).toBe(true);
      expect(bells).toBe(1);
      expect(resizes).toHaveLength(1);
      expect(resizes[0]).toEqual({
        width: 1280,
        height: 720,
        info: {
          width: 1280,
          height: 720,
          screenId: 0x42,
          flags: 0x02,
          reason: 0,
          statusCode: 0,
        },
      });
      sent.length = 0;

      // 2. Requesting current framebuffer dimensions (or odd dims clamping to 1280x720) returns false
      expect(client.requestDesktopSize(1280, 720)).toBe(false);
      expect(client.requestDesktopSize(1281, 721)).toBe(false);
      expect(sent).toHaveLength(0);

      // 3. Valid resize request -> sends 24-byte SetDesktopSize echoing screenId=0x42, flags=0x02
      expect(client.requestDesktopSize(1601, 901)).toBe(true);
      expect(sent).toHaveLength(1);
      expect(Array.from(sent[0]!)).toEqual(
        Array.from(encodeSetDesktopSize(1600, 900, 0x42, 0x02)),
      );

      // Duplicate in-flight request within 150ms (at +80ms) is suppressed
      vi.advanceTimersByTime(80);
      expect(client.requestDesktopSize(1600, 900)).toBe(false);
      expect(sent).toHaveLength(1);

      // Different target size within 150ms IS sent immediately
      expect(client.requestDesktopSize(1720, 960)).toBe(true);
      expect(sent).toHaveLength(2);

      // Same size after >= 150ms window can retry if server hasn't acknowledged yet
      vi.advanceTimersByTime(160);
      expect(client.requestDesktopSize(1720, 960)).toBe(true);
      expect(sent).toHaveLength(3);

      // 4. Server responds with error statusCode = 3 (Invalid screen layout) and bogus 0x0 or 999x999 dims:
      //    MUST NOT corrupt framebuffer dimensions or fire onDesktopResize, and session MUST stay connected!
      sent.length = 0;
      const errRect = buildExtendedDesktopSizeRect({
        reason: 1,
        statusCode: 3,
        width: 0,
        height: 0,
        screens: [{ id: 0x42, width: 1280, height: 720, flags: 0x02 }],
      });
      const errRectNonZero = buildExtendedDesktopSizeRect({
        reason: 1,
        statusCode: 1, // Administratively prohibited
        width: 999,
        height: 777,
        screens: [{ id: 0x42, width: 1280, height: 720, flags: 0x02 }],
      });
      feedFragmented(client, buildFramebufferUpdate(errRect, errRectNonZero), [5, 7]);
      expect(errors).toHaveLength(0);
      expect(client.getState()).toBe('connected');
      expect(client.getFramebufferSize()).toEqual({ width: 1280, height: 720 });
      expect(resizes).toHaveLength(1); // unchanged!
      expect(extEvents.at(-1)?.statusCode).toBe(1);

      // 5. Server acknowledges resize to 1720x960 with statusCode = 0 -> updates fbWidth/fbHeight & requests full refresh
      sent.length = 0;
      const okResizeRect = buildExtendedDesktopSizeRect({
        reason: 1,
        statusCode: 0,
        width: 1720,
        height: 960,
        screens: [{ id: 0x42, width: 1720, height: 960, flags: 0x02 }],
      });
      feedFragmented(client, buildFramebufferUpdate(okResizeRect), [3, 9]);
      expect(client.getFramebufferSize()).toEqual({ width: 1720, height: 960 });
      expect(resizes).toHaveLength(2);
      expect(resizes[1]).toEqual({
        width: 1720,
        height: 960,
        info: {
          width: 1720,
          height: 960,
          screenId: 0x42,
          flags: 0x02,
          reason: 1,
          statusCode: 0,
        },
      });
      // Non-incremental full FramebufferUpdateRequest sent for 1720x960
      expect(sent).toHaveLength(1);
      expect(sent[0]![0]).toBe(3);
      expect(sent[0]![1]).toBe(0); // incremental = 0
      expect(new DataView(sent[0]!.buffer).getUint16(6, false)).toBe(1720);
      expect(new DataView(sent[0]!.buffer).getUint16(8, false)).toBe(960);

      // Now requesting 1720x960 returns false because framebuffer is already 1720x960
      expect(client.requestDesktopSize(1720, 960)).toBe(false);

      // After close(), supportsExtendedDesktopSize resets and requestDesktopSize returns false
      client.close();
      expect(client.supportsExtendedDesktopSize).toBe(false);
      expect(client.requestDesktopSize(1920, 1080)).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it('pauses FramebufferUpdateRequest polling via setPaused(true) while keeping session & ExtendedClipboard alive, and resumes immediately with incremental request on setPaused(false)', () => {
    vi.useFakeTimers();
    try {
      const sent: Uint8Array[] = [];
      const rawRects: RfbRawRect[] = [];
      const cutTexts: string[] = [];
      let extClipReady = false;
      const errors: Error[] = [];

      const buildServerExtClipFrame = (flags: number, body?: Uint8Array): Uint8Array => {
        const payloadLen = 4 + (body ? body.byteLength : 0);
        const out = new Uint8Array(8 + payloadLen);
        const view = new DataView(out.buffer);
        out[0] = 3; // ServerCutText
        view.setInt32(4, -payloadLen, false);
        view.setUint32(8, flags >>> 0, false);
        if (body) out.set(body, 12);
        return out;
      };

      const client = new RfbClient({
        send: (d) => sent.push(new Uint8Array(d)),
        onRawRect: (r) => rawRects.push(r),
        onServerCutText: (t) => cutTexts.push(t),
        onExtendedClipboardReady: (supported) => {
          extClipReady = supported;
        },
        onError: (e) => errors.push(e),
      });

      expect(client.isPaused()).toBe(false);

      // Complete handshake (1280x720) -> initial full FramebufferUpdateRequest sent
      client.feed(
        concatBytes(
          asciiBytes('RFB 003.008\n'),
          new Uint8Array([1, 1]),
          new Uint8Array([0, 0, 0, 0]),
          buildServerInit(1280, 720, 'Pause-Test-Xvnc'),
        ),
      );
      expect(client.getState()).toBe('connected');
      sent.length = 0;

      // Schedule a deferred empty-update timer, then pause BEFORE it fires
      client.feed(buildFramebufferUpdate());
      client.setPaused(true);
      expect(client.isPaused()).toBe(true);

      // Advancing past 50ms deferred retry MUST NOT emit FramebufferUpdateRequest
      vi.advanceTimersByTime(200);
      expect(sent).toHaveLength(0);

      // In-flight FramebufferUpdate arriving while paused decodes cleanly without requesting next frame
      const pixel = new Uint8Array([0x11, 0x22, 0x33, 0x00]);
      client.feed(buildFramebufferUpdate(buildRawRect(4, 8, 1, 1, pixel)));
      expect(rawRects).toHaveLength(1);
      expect(rawRects[0]!.x).toBe(4);
      expect(sent).toHaveLength(0);

      // Direct requestFramebufferUpdate() call while paused is also suppressed
      client.requestFramebufferUpdate(true);
      expect(sent).toHaveLength(0);

      // Session stays connected and Extended Clipboard / ServerCutText continue working while paused
      expect(client.getState()).toBe('connected');
      client.feed(
        buildServerExtClipFrame(
          RFB_EXT_CLIP_ACTION_CAPS |
            RFB_EXT_CLIP_ACTION_REQUEST |
            RFB_EXT_CLIP_ACTION_NOTIFY |
            RFB_EXT_CLIP_ACTION_PROVIDE |
            RFB_EXT_CLIP_FORMAT_UTF8,
          new Uint8Array(4),
        ),
      );
      expect(extClipReady).toBe(true);
      expect(sent).toHaveLength(1);
      expect(sent[0]![0]).toBe(6); // Extended Clipboard CAPS response

      sent.length = 0;
      client.sendCutText('clipboard-alive-while-paused');
      expect(sent).toHaveLength(1);
      expect(sent[0]![0]).toBe(6); // Extended Clipboard NOTIFY

      client.feed(buildServerCutText(asciiBytes('guest-cut-while-paused')));
      expect(cutTexts).toEqual(['guest-cut-while-paused']);

      // Unpausing immediately emits a fresh incremental FramebufferUpdateRequest (0,0,1280,720)
      sent.length = 0;
      client.setPaused(false);
      expect(client.isPaused()).toBe(false);
      expect(sent).toHaveLength(1);
      const resumeReq = sent[0]!;
      const reqView = new DataView(resumeReq.buffer);
      expect(resumeReq.byteLength).toBe(10);
      expect(resumeReq[0]).toBe(3); // FramebufferUpdateRequest
      expect(resumeReq[1]).toBe(1); // incremental = 1
      expect(reqView.getUint16(2, false)).toBe(0);
      expect(reqView.getUint16(4, false)).toBe(0);
      expect(reqView.getUint16(6, false)).toBe(1280);
      expect(reqView.getUint16(8, false)).toBe(720);

      // Calling setPaused(false) redundantly does not emit duplicate requests
      client.setPaused(false);
      expect(sent).toHaveLength(1);

      // DesktopSize resize arriving while paused defers full refresh (incremental=0) until resume
      sent.length = 0;
      client.setPaused(true);
      client.feed(buildFramebufferUpdate(buildDesktopSizeRect(1440, 900)));
      expect(sent).toHaveLength(0);
      expect(client.getFramebufferSize()).toEqual({ width: 1440, height: 900 });

      client.setPaused(false);
      expect(sent).toHaveLength(1);
      const fullReq = sent[0]!;
      const fullView = new DataView(fullReq.buffer);
      expect(fullReq[0]).toBe(3);
      expect(fullReq[1]).toBe(0); // non-incremental full refresh after resize while paused
      expect(fullView.getUint16(6, false)).toBe(1440);
      expect(fullView.getUint16(8, false)).toBe(900);
      expect(errors).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });
});
