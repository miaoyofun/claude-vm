/**
 * Pure TypeScript RFC 6143 RFB 3.8 binary protocol client (zero external dependencies).
 *
 * Implements:
 * - Version negotiation (RFB 003.008)
 * - SecurityType 2 (VncAuth DES-ECB challenge-response) & SecurityType 1 (None) handshake
 * - ClientInit (shared=1) & ServerInit framebuffer dimensions/name parsing
 * - SetPixelFormat (32bpp RGBA little-endian), SetEncodings (Raw=0, CopyRect=1, DesktopSize=-223)
 * - Fragmentation-safe Server->Client message loop:
 *   - FramebufferUpdate (Raw + CopyRect + DesktopSize dynamic resize) with automatic update requests
 *   - SetColourMapEntries, Bell, ServerCutText (Latin-1)
 * - Client->Server PointerEvent, KeyEvent, ClientCutText (Latin-1), and DOM-key-to-X11-keysym mapping
 */

import { encryptVncAuthChallenge } from './vnc-des.js';

export { encryptVncAuthChallenge } from './vnc-des.js';

export type RfbClientState =
  | 'awaiting_version'
  | 'awaiting_security_types'
  | 'awaiting_vnc_challenge'
  | 'awaiting_security_result'
  | 'awaiting_server_init'
  | 'connected'
  | 'error'
  | 'closed';

export interface RfbPixelFormat {
  bitsPerPixel: number;
  depth: number;
  bigEndianFlag: number;
  trueColorFlag: number;
  redMax: number;
  greenMax: number;
  blueMax: number;
  redShift: number;
  greenShift: number;
  blueShift: number;
}

export interface RfbFramebufferInit {
  width: number;
  height: number;
  desktopName: string;
  serverPixelFormat: RfbPixelFormat;
}

export interface RfbRawRect {
  x: number;
  y: number;
  width: number;
  height: number;
  rgba: Uint8ClampedArray<ArrayBuffer>;
}

export interface RfbCopyRect {
  srcX: number;
  srcY: number;
  dstX: number;
  dstY: number;
  width: number;
  height: number;
}

export interface RfbClientCallbacks {
  send: (data: Uint8Array) => void;
  vncPassword?: string;
  onFramebufferInit?: (init: RfbFramebufferInit) => void;
  onDesktopResize?: (width: number, height: number) => void;
  onRawRect?: (rect: RfbRawRect) => void;
  onCopyRect?: (rect: RfbCopyRect) => void;
  onBell?: () => void;
  onServerCutText?: (text: string) => void;
  onError?: (error: Error) => void;
  onStateChange?: (state: RfbClientState) => void;
}

export const RFB_ENCODING_RAW = 0;
export const RFB_ENCODING_COPY_RECT = 1;
export const RFB_ENCODING_DESKTOP_SIZE = -223;
export const RFB_SECURITY_TYPE_NONE = 1;
export const RFB_SECURITY_TYPE_VNC_AUTH = 2;
export const MAX_FRAMEBUFFER_PIXELS = 16 * 1024 * 1024; // 16 MP = 64 MiB RGBA
export const MAX_CUT_TEXT_BYTES = 4 * 1024 * 1024;

const RFB_CLIENT_VERSION_BYTES = new Uint8Array([
  0x52, 0x46, 0x42, 0x20, 0x30, 0x30, 0x33, 0x2e, 0x30, 0x30, 0x38, 0x0a,
]); // "RFB 003.008\n"

const MAX_BUFFER_BYTES = MAX_FRAMEBUFFER_PIXELS * 4 + 64 * 1024;
const MAX_REASON_BYTES = 64 * 1024;
const MAX_DESKTOP_NAME_BYTES = 64 * 1024;
const MAX_FRAMEBUFFER_DIM = 16384;
const INITIAL_BUFFER_CAPACITY = 8192;
const SHRINK_BUFFER_THRESHOLD = 512 * 1024;
const SHRINK_REMAINING_MAX = 128 * 1024;
const EMPTY_UPDATE_RETRY_DELAY_MS = 50;

const utf8Decoder = new TextDecoder('utf-8');

function clampUint16(value: number): number {
  if (!Number.isFinite(value)) return 0;
  const rounded = Math.round(value);
  if (rounded < 0) return 0;
  if (rounded > 0xffff) return 0xffff;
  return rounded;
}

function decodeAscii(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += String.fromCharCode(bytes[i]!);
  }
  return out;
}

function decodeLatin1(bytes: Uint8Array): string {
  const CHUNK_SIZE = 4096;
  let out = '';
  for (let offset = 0; offset < bytes.length; offset += CHUNK_SIZE) {
    const end = Math.min(offset + CHUNK_SIZE, bytes.length);
    const codes: number[] = [];
    for (let i = offset; i < end; i += 1) {
      codes.push(bytes[i]!);
    }
    out += String.fromCharCode(...codes);
  }
  return out;
}

/**
 * RFC 6143 §7.5.1 SetPixelFormat requesting 32bpp RGBA little-endian:
 * byte0=R (rShift=0), byte1=G (gShift=8), byte2=B (bShift=16), byte3=pad (forced 255 alpha).
 */
export function encodeSetPixelFormat32Rgba(): Uint8Array {
  const out = new Uint8Array(20);
  const view = new DataView(out.buffer);
  out[0] = 0; // message-type = SetPixelFormat
  // bytes 1..3 = padding (0)
  out[4] = 32; // bits-per-pixel
  out[5] = 24; // depth
  out[6] = 0; // big-endian-flag = 0 (little-endian)
  out[7] = 1; // true-colour-flag = 1
  view.setUint16(8, 255, false); // red-max
  view.setUint16(10, 255, false); // green-max
  view.setUint16(12, 255, false); // blue-max
  out[14] = 0; // red-shift
  out[15] = 8; // green-shift
  out[16] = 16; // blue-shift
  // bytes 17..19 = padding (0)
  return out;
}

/**
 * RFC 6143 §7.5.2 SetEncodings.
 */
export function encodeSetEncodings(encodings: readonly number[]): Uint8Array {
  const count = Math.min(encodings.length, 0xffff);
  const out = new Uint8Array(4 + count * 4);
  const view = new DataView(out.buffer);
  out[0] = 2; // message-type = SetEncodings
  out[1] = 0; // padding
  view.setUint16(2, count, false);
  for (let i = 0; i < count; i += 1) {
    view.setInt32(4 + i * 4, encodings[i]!, false);
  }
  return out;
}

/**
 * RFC 6143 §7.5.3 FramebufferUpdateRequest.
 */
export function encodeFramebufferUpdateRequest(
  incremental: boolean,
  x: number,
  y: number,
  width: number,
  height: number,
): Uint8Array {
  const out = new Uint8Array(10);
  const view = new DataView(out.buffer);
  out[0] = 3; // message-type = FramebufferUpdateRequest
  out[1] = incremental ? 1 : 0;
  view.setUint16(2, clampUint16(x), false);
  view.setUint16(4, clampUint16(y), false);
  view.setUint16(6, clampUint16(width), false);
  view.setUint16(8, clampUint16(height), false);
  return out;
}

/**
 * RFC 6143 §7.5.5 PointerEvent (6 bytes).
 */
export function encodePointerEvent(buttonMask: number, x: number, y: number): Uint8Array {
  const out = new Uint8Array(6);
  const view = new DataView(out.buffer);
  out[0] = 5; // message-type = PointerEvent
  out[1] = buttonMask & 0xff;
  view.setUint16(2, clampUint16(x), false);
  view.setUint16(4, clampUint16(y), false);
  return out;
}

/**
 * RFC 6143 §7.5.4 KeyEvent (8 bytes).
 */
export function encodeKeyEvent(down: boolean, keysym: number): Uint8Array {
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  out[0] = 4; // message-type = KeyEvent
  out[1] = down ? 1 : 0;
  // bytes 2..3 = padding (0)
  view.setUint32(4, keysym >>> 0, false);
  return out;
}

/**
 * RFC 6143 §7.5.6 ClientCutText:
 * byte 0 = 6, bytes 1..3 = 0 padding, bytes 4..7 = uint32be length,
 * bytes 8.. = ISO-8859-1 (Latin-1) bytes capped at MAX_CUT_TEXT_BYTES.
 */
export function encodeClientCutText(text: string): Uint8Array {
  const byteLength = Math.min(text.length, MAX_CUT_TEXT_BYTES);
  const out = new Uint8Array(8 + byteLength);
  const view = new DataView(out.buffer);
  out[0] = 6; // message-type = ClientCutText
  // bytes 1..3 = padding (0)
  view.setUint32(4, byteLength, false);
  for (let i = 0; i < byteLength; i += 1) {
    const code = text.charCodeAt(i);
    out[8 + i] = code <= 0xff ? code : 0x3f;
  }
  return out;
}

const DOM_KEY_TO_X11_KEYSYM: Readonly<Record<string, number>> = {
  Backspace: 0xff08,
  Tab: 0xff09,
  Enter: 0xff0d,
  Return: 0xff0d,
  Pause: 0xff13,
  ScrollLock: 0xff14,
  Escape: 0xff1b,
  Esc: 0xff1b,
  Delete: 0xffff,
  Del: 0xffff,
  Home: 0xff50,
  ArrowLeft: 0xff51,
  Left: 0xff51,
  ArrowUp: 0xff52,
  Up: 0xff52,
  ArrowRight: 0xff53,
  Right: 0xff53,
  ArrowDown: 0xff54,
  Down: 0xff54,
  PageUp: 0xff55,
  PageDown: 0xff56,
  End: 0xff57,
  PrintScreen: 0xff61,
  Insert: 0xff63,
  F1: 0xffbe,
  F2: 0xffbf,
  F3: 0xffc0,
  F4: 0xffc1,
  F5: 0xffc2,
  F6: 0xffc3,
  F7: 0xffc4,
  F8: 0xffc5,
  F9: 0xffc6,
  F10: 0xffc7,
  F11: 0xffc8,
  F12: 0xffc9,
  Shift: 0xffe1,
  Control: 0xffe3,
  CapsLock: 0xffe5,
  Meta: 0xffe7,
  Alt: 0xffe9,
  Spacebar: 0x0020,
};

/**
 * Maps a DOM `KeyboardEvent.key` string to an X11 KeySym per RFC 6143 §7.5.4.
 * Supports printable ASCII (0x20..0x7e), Latin-1 (0xa0..0xff), Unicode code points
 * > 0xff (0x01000000 | codePoint), and standard control/navigation/modifier/function keys.
 */
export function mapDomKeyToX11Keysym(key: string): number | null {
  if (!key) return null;
  if (Object.hasOwn(DOM_KEY_TO_X11_KEYSYM, key)) {
    return DOM_KEY_TO_X11_KEYSYM[key]!;
  }
  const codePoint = key.codePointAt(0);
  if (codePoint === undefined) {
    return null;
  }
  // Accept only a single Unicode scalar value (1 UTF-16 unit for BMP, or 1 surrogate pair > 0xffff)
  const expectedLength = codePoint > 0xffff ? 2 : 1;
  if (key.length !== expectedLength) {
    return null;
  }
  if ((codePoint >= 0x20 && codePoint <= 0x7e) || (codePoint >= 0xa0 && codePoint <= 0xff)) {
    return codePoint;
  }
  // RFC 6143 / X11 Unicode keysym encoding for code points 0x0100..0x10ffff (excluding lone surrogates)
  if (
    codePoint > 0xff &&
    codePoint <= 0x10ffff &&
    (codePoint < 0xd800 || codePoint > 0xdfff)
  ) {
    return 0x01000000 | codePoint;
  }
  return null;
}

class CompactingByteBuffer {
  private buf = new Uint8Array(INITIAL_BUFFER_CAPACITY);
  private readOffset = 0;
  private writeOffset = 0;

  public get length(): number {
    return this.writeOffset - this.readOffset;
  }

  public append(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    const avail = this.length;
    const required = avail + chunk.byteLength;
    if (required > MAX_BUFFER_BYTES) {
      throw new Error(
        `RFB incoming buffer exceeded safety cap (${MAX_BUFFER_BYTES} bytes).`,
      );
    }

    if (this.buf.byteLength - this.writeOffset >= chunk.byteLength) {
      this.buf.set(chunk, this.writeOffset);
      this.writeOffset += chunk.byteLength;
      return;
    }

    if (this.readOffset > 0 && this.buf.byteLength - avail >= chunk.byteLength) {
      this.buf.copyWithin(0, this.readOffset, this.writeOffset);
      this.readOffset = 0;
      this.writeOffset = avail;
      this.buf.set(chunk, this.writeOffset);
      this.writeOffset += chunk.byteLength;
      return;
    }

    let nextCap = Math.max(this.buf.byteLength * 2, required, INITIAL_BUFFER_CAPACITY);
    if (nextCap > MAX_BUFFER_BYTES) {
      nextCap = MAX_BUFFER_BYTES;
    }
    const nextBuf = new Uint8Array(nextCap);
    if (avail > 0) {
      nextBuf.set(this.buf.subarray(this.readOffset, this.writeOffset), 0);
    }
    nextBuf.set(chunk, avail);
    this.buf = nextBuf;
    this.readOffset = 0;
    this.writeOffset = required;
  }

  public peekUint8(offset: number): number {
    return this.buf[this.readOffset + offset]!;
  }

  public peekUint16BE(offset: number): number {
    const idx = this.readOffset + offset;
    return (this.buf[idx]! << 8) | this.buf[idx + 1]!;
  }

  public peekUint32BE(offset: number): number {
    const idx = this.readOffset + offset;
    return (
      ((this.buf[idx]! << 24) |
        (this.buf[idx + 1]! << 16) |
        (this.buf[idx + 2]! << 8) |
        this.buf[idx + 3]!) >>>
      0
    );
  }

  public peekInt32BE(offset: number): number {
    const idx = this.readOffset + offset;
    return (
      (this.buf[idx]! << 24) |
      (this.buf[idx + 1]! << 16) |
      (this.buf[idx + 2]! << 8) |
      this.buf[idx + 3]!
    );
  }

  public peekSlice(offset: number, length: number): Uint8Array {
    const start = this.readOffset + offset;
    return this.buf.subarray(start, start + length);
  }

  public consume(length: number): void {
    this.readOffset += length;
    if (this.readOffset >= this.writeOffset) {
      this.readOffset = 0;
      this.writeOffset = 0;
      if (this.buf.byteLength > SHRINK_BUFFER_THRESHOLD) {
        this.buf = new Uint8Array(INITIAL_BUFFER_CAPACITY);
      }
      return;
    }

    const remaining = this.writeOffset - this.readOffset;
    if (this.buf.byteLength > SHRINK_BUFFER_THRESHOLD && remaining <= SHRINK_REMAINING_MAX) {
      const nextCap = Math.max(INITIAL_BUFFER_CAPACITY, remaining * 2);
      const nextBuf = new Uint8Array(nextCap);
      nextBuf.set(this.buf.subarray(this.readOffset, this.writeOffset), 0);
      this.buf = nextBuf;
      this.readOffset = 0;
      this.writeOffset = remaining;
    }
  }

  public clear(): void {
    this.readOffset = 0;
    this.writeOffset = 0;
    if (this.buf.byteLength > INITIAL_BUFFER_CAPACITY) {
      this.buf = new Uint8Array(INITIAL_BUFFER_CAPACITY);
    }
  }
}

export class RfbClient {
  private readonly callbacks: Omit<RfbClientCallbacks, 'vncPassword'>;
  private readonly buffer = new CompactingByteBuffer();
  private vncPassword: string | undefined;
  private state: RfbClientState = 'awaiting_version';
  private framebufferWidth = 0;
  private framebufferHeight = 0;
  private desktopName = '';
  private pendingUpdateRects = 0;
  private needsFullUpdateAfterRects = false;
  private emptyUpdateTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(callbacks: RfbClientCallbacks) {
    const { vncPassword, ...safeCallbacks } = callbacks;
    this.callbacks = safeCallbacks;
    this.vncPassword = vncPassword;
  }

  public getState(): RfbClientState {
    return this.state;
  }

  public getFramebufferSize(): { width: number; height: number } {
    return {
      width: this.framebufferWidth,
      height: this.framebufferHeight,
    };
  }

  public getDesktopName(): string {
    return this.desktopName;
  }

  private isTerminal(): boolean {
    return this.state === 'error' || this.state === 'closed';
  }

  public feed(chunk: Uint8Array): void {
    if (this.isTerminal()) {
      return;
    }

    try {
      this.buffer.append(chunk);
    } catch (err) {
      this.fail(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    while (!this.isTerminal()) {
      const progressed = this.step();
      if (!progressed) {
        break;
      }
    }
  }

  public requestFramebufferUpdate(incremental = true): void {
    if (this.state !== 'connected') return;
    this.clearEmptyUpdateTimer();
    this.invokeCallback(() => {
      this.callbacks.send(
        encodeFramebufferUpdateRequest(
          incremental,
          0,
          0,
          this.framebufferWidth,
          this.framebufferHeight,
        ),
      );
    });
  }

  public sendPointerEvent(buttonMask: number, x: number, y: number): void {
    if (this.state !== 'connected') return;
    this.invokeCallback(() => {
      this.callbacks.send(encodePointerEvent(buttonMask, x, y));
    });
  }

  public sendKeyEvent(down: boolean, keysym: number): void {
    if (this.state !== 'connected') return;
    this.invokeCallback(() => {
      this.callbacks.send(encodeKeyEvent(down, keysym));
    });
  }

  public sendCutText(text: string): void {
    if (this.state !== 'connected') return;
    this.invokeCallback(() => {
      this.callbacks.send(encodeClientCutText(text));
    });
  }

  public close(): void {
    if (this.state === 'closed') return;
    this.clearEmptyUpdateTimer();
    this.vncPassword = undefined;
    this.pendingUpdateRects = 0;
    this.needsFullUpdateAfterRects = false;
    this.buffer.clear();
    this.setState('closed');
  }

  private clearEmptyUpdateTimer(): void {
    if (this.emptyUpdateTimer !== null) {
      globalThis.clearTimeout(this.emptyUpdateTimer);
      this.emptyUpdateTimer = null;
    }
  }

  private scheduleDeferredFramebufferUpdate(): void {
    if (this.state !== 'connected' || this.emptyUpdateTimer !== null) {
      return;
    }
    this.emptyUpdateTimer = globalThis.setTimeout(() => {
      this.emptyUpdateTimer = null;
      if (this.state === 'connected' && this.pendingUpdateRects === 0) {
        this.requestFramebufferUpdate(true);
      }
    }, EMPTY_UPDATE_RETRY_DELAY_MS);
  }

  private invokeCallback(fn: () => void): void {
    try {
      fn();
    } catch (err) {
      this.fail(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private setState(next: RfbClientState): void {
    if (this.state === next) return;
    this.state = next;
    try {
      this.callbacks.onStateChange?.(next);
    } catch {
      // Isolate state listener exceptions from protocol state transitions
    }
  }

  private fail(error: Error): void {
    if (this.state === 'error' || this.state === 'closed') {
      return;
    }
    this.clearEmptyUpdateTimer();
    this.vncPassword = undefined;
    this.pendingUpdateRects = 0;
    this.needsFullUpdateAfterRects = false;
    this.buffer.clear();
    this.setState('error');
    try {
      this.callbacks.onError?.(error);
    } catch {
      // Isolate error listener exceptions
    }
  }

  private step(): boolean {
    switch (this.state) {
      case 'awaiting_version':
        return this.stepVersion();
      case 'awaiting_security_types':
        return this.stepSecurityTypes();
      case 'awaiting_vnc_challenge':
        return this.stepVncChallenge();
      case 'awaiting_security_result':
        return this.stepSecurityResult();
      case 'awaiting_server_init':
        return this.stepServerInit();
      case 'connected':
        return this.stepConnected();
      default:
        return false;
    }
  }

  private stepVersion(): boolean {
    if (this.buffer.length < 12) {
      return false;
    }
    const greeting = decodeAscii(this.buffer.peekSlice(0, 12));
    const versionMatch = /^RFB (\d{3})\.(\d{3})\n$/.exec(greeting);
    if (!versionMatch) {
      this.fail(new Error(`Invalid RFB protocol version greeting: ${JSON.stringify(greeting)}`));
      return false;
    }
    const major = Number.parseInt(versionMatch[1]!, 10);
    const minor = Number.parseInt(versionMatch[2]!, 10);
    if (major < 3 || (major === 3 && minor < 8)) {
      this.fail(
        new Error(
          `Unsupported RFB protocol version ${major}.${minor}: RFB 3.8 or newer is required per RFC 6143 §7.1.1.`,
        ),
      );
      return false;
    }
    this.buffer.consume(12);
    this.setState('awaiting_security_types');
    this.invokeCallback(() => {
      this.callbacks.send(new Uint8Array(RFB_CLIENT_VERSION_BYTES));
    });
    return true;
  }

  private stepSecurityTypes(): boolean {
    if (this.buffer.length < 1) {
      return false;
    }
    const count = this.buffer.peekUint8(0);
    if (count === 0) {
      if (this.buffer.length < 5) {
        return false;
      }
      const reasonLen = this.buffer.peekUint32BE(1);
      if (reasonLen > MAX_REASON_BYTES) {
        this.fail(new Error(`RFB handshake rejection reason too large (${reasonLen} bytes).`));
        return false;
      }
      if (this.buffer.length < 5 + reasonLen) {
        return false;
      }
      const reason = utf8Decoder.decode(this.buffer.peekSlice(5, reasonLen));
      this.buffer.consume(5 + reasonLen);
      this.fail(new Error(`RFB server rejected handshake: ${reason || 'no reason given'}`));
      return false;
    }

    if (this.buffer.length < 1 + count) {
      return false;
    }

    const offered: number[] = [];
    for (let i = 0; i < count; i += 1) {
      offered.push(this.buffer.peekUint8(1 + i));
    }
    this.buffer.consume(1 + count);

    const offersVncAuth = offered.includes(RFB_SECURITY_TYPE_VNC_AUTH);
    const offersNone = offered.includes(RFB_SECURITY_TYPE_NONE);
    const hasVncPassword = typeof this.vncPassword === 'string' && this.vncPassword.length > 0;

    if (offersVncAuth && hasVncPassword) {
      this.setState('awaiting_vnc_challenge');
      this.invokeCallback(() => {
        this.callbacks.send(new Uint8Array([RFB_SECURITY_TYPE_VNC_AUTH]));
      });
      return true;
    }

    if (offersNone) {
      this.vncPassword = undefined;
      this.setState('awaiting_security_result');
      this.invokeCallback(() => {
        this.callbacks.send(new Uint8Array([RFB_SECURITY_TYPE_NONE]));
      });
      return true;
    }

    if (offersVncAuth) {
      this.fail(
        new Error(
          'VNC server requires VncAuth password (SecurityType 2); enter the session VNC password to connect.',
        ),
      );
      return false;
    }

    this.fail(
      new Error(
        `Unsupported RFB security types [${offered.join(', ')}]: SecurityType 1 (None) or SecurityType 2 (VncAuth) is required.`,
      ),
    );
    return false;
  }

  private stepVncChallenge(): boolean {
    if (this.buffer.length < 16) {
      return false;
    }
    const challenge = new Uint8Array(this.buffer.peekSlice(0, 16));
    this.buffer.consume(16);
    const password = this.vncPassword ?? '';
    this.vncPassword = undefined;

    let response: Uint8Array;
    try {
      response = encryptVncAuthChallenge(password, challenge);
    } catch (err) {
      this.fail(err instanceof Error ? err : new Error(String(err)));
      return false;
    }

    this.setState('awaiting_security_result');
    this.invokeCallback(() => {
      this.callbacks.send(response);
    });
    return true;
  }

  private stepSecurityResult(): boolean {
    if (this.buffer.length < 4) {
      return false;
    }
    const status = this.buffer.peekUint32BE(0);
    if (status === 0) {
      this.buffer.consume(4);
      this.setState('awaiting_server_init');
      // ClientInit: shared-flag = 1 (RFC 6143 §7.3.1)
      this.invokeCallback(() => {
        this.callbacks.send(new Uint8Array([1]));
      });
      return true;
    }

    if (this.buffer.length < 8) {
      return false;
    }
    const reasonLen = this.buffer.peekUint32BE(4);
    if (reasonLen > MAX_REASON_BYTES) {
      this.fail(new Error(`RFB security failure reason too large (${reasonLen} bytes).`));
      return false;
    }
    if (this.buffer.length < 8 + reasonLen) {
      return false;
    }
    const reason = utf8Decoder.decode(this.buffer.peekSlice(8, reasonLen));
    this.buffer.consume(8 + reasonLen);
    this.fail(
      new Error(`RFB security handshake failed (code ${status}): ${reason || 'unspecified error'}`),
    );
    return false;
  }

  private stepServerInit(): boolean {
    if (this.buffer.length < 24) {
      return false;
    }

    const width = this.buffer.peekUint16BE(0);
    const height = this.buffer.peekUint16BE(2);
    if (
      width === 0 ||
      height === 0 ||
      width > MAX_FRAMEBUFFER_DIM ||
      height > MAX_FRAMEBUFFER_DIM
    ) {
      this.fail(new Error(`Invalid RFB framebuffer dimensions: ${width}x${height}`));
      return false;
    }
    if (width * height > MAX_FRAMEBUFFER_PIXELS) {
      this.fail(
        new Error(
          `RFB framebuffer pixel count exceeds safety cap (${width}x${height} = ${width * height} > ${MAX_FRAMEBUFFER_PIXELS} pixels).`,
        ),
      );
      return false;
    }

    const nameLen = this.buffer.peekUint32BE(20);
    if (nameLen > MAX_DESKTOP_NAME_BYTES) {
      this.fail(new Error(`RFB desktop name length exceeds limit (${nameLen} bytes).`));
      return false;
    }
    if (this.buffer.length < 24 + nameLen) {
      return false;
    }

    const serverPixelFormat: RfbPixelFormat = {
      bitsPerPixel: this.buffer.peekUint8(4),
      depth: this.buffer.peekUint8(5),
      bigEndianFlag: this.buffer.peekUint8(6),
      trueColorFlag: this.buffer.peekUint8(7),
      redMax: this.buffer.peekUint16BE(8),
      greenMax: this.buffer.peekUint16BE(10),
      blueMax: this.buffer.peekUint16BE(12),
      redShift: this.buffer.peekUint8(14),
      greenShift: this.buffer.peekUint8(15),
      blueShift: this.buffer.peekUint8(16),
    };
    const desktopName = utf8Decoder.decode(this.buffer.peekSlice(24, nameLen));
    this.buffer.consume(24 + nameLen);

    this.framebufferWidth = width;
    this.framebufferHeight = height;
    this.desktopName = desktopName;
    this.pendingUpdateRects = 0;
    this.needsFullUpdateAfterRects = false;

    this.setState('connected');
    this.invokeCallback(() => {
      this.callbacks.onFramebufferInit?.({
        width,
        height,
        desktopName,
        serverPixelFormat,
      });
    });

    if (this.getState() === 'connected') {
      this.invokeCallback(() => {
        this.callbacks.send(encodeSetPixelFormat32Rgba());
        if (this.getState() === 'connected') {
          this.callbacks.send(
            encodeSetEncodings([
              RFB_ENCODING_RAW,
              RFB_ENCODING_COPY_RECT,
              RFB_ENCODING_DESKTOP_SIZE,
            ]),
          );
        }
        if (this.getState() === 'connected') {
          this.callbacks.send(
            encodeFramebufferUpdateRequest(
              false,
              0,
              0,
              this.framebufferWidth,
              this.framebufferHeight,
            ),
          );
        }
      });
    }
    return true;
  }

  private stepConnected(): boolean {
    if (this.pendingUpdateRects > 0) {
      return this.stepUpdateRect();
    }

    if (this.buffer.length < 1) {
      return false;
    }

    const msgType = this.buffer.peekUint8(0);
    switch (msgType) {
      case 0: {
        // FramebufferUpdate (RFC 6143 §7.6.1): [0, pad, numRects: u16]
        if (this.buffer.length < 4) {
          return false;
        }
        const numRects = this.buffer.peekUint16BE(2);
        this.buffer.consume(4);
        if (numRects === 0) {
          this.scheduleDeferredFramebufferUpdate();
        } else {
          this.clearEmptyUpdateTimer();
          this.pendingUpdateRects = numRects;
        }
        return true;
      }

      case 1: {
        // SetColourMapEntries (RFC 6143 §7.6.2): [1, pad, first: u16, count: u16, colors: count * 6]
        if (this.buffer.length < 6) {
          return false;
        }
        const numColors = this.buffer.peekUint16BE(4);
        const totalBytes = 6 + numColors * 6;
        if (this.buffer.length < totalBytes) {
          return false;
        }
        this.buffer.consume(totalBytes);
        return true;
      }

      case 2: {
        // Bell (RFC 6143 §7.6.3): [2]
        this.buffer.consume(1);
        this.invokeCallback(() => {
          this.callbacks.onBell?.();
        });
        return true;
      }

      case 3: {
        // ServerCutText (RFC 6143 §7.6.4): [3, pad, pad, pad, len: u32, latin1[len]]
        if (this.buffer.length < 8) {
          return false;
        }
        const length = this.buffer.peekUint32BE(4);
        if (length > MAX_CUT_TEXT_BYTES) {
          this.fail(new Error(`RFB ServerCutText payload exceeds safety cap (${length} bytes).`));
          return false;
        }
        if (this.buffer.length < 8 + length) {
          return false;
        }
        const text = decodeLatin1(this.buffer.peekSlice(8, length));
        this.buffer.consume(8 + length);
        this.invokeCallback(() => {
          this.callbacks.onServerCutText?.(text);
        });
        return true;
      }

      default:
        this.fail(new Error(`Unsupported RFB server message type: ${msgType}`));
        return false;
    }
  }

  private stepUpdateRect(): boolean {
    if (this.buffer.length < 12) {
      return false;
    }

    const x = this.buffer.peekUint16BE(0);
    const y = this.buffer.peekUint16BE(2);
    const width = this.buffer.peekUint16BE(4);
    const height = this.buffer.peekUint16BE(6);
    const encoding = this.buffer.peekInt32BE(8);

    if (encoding === RFB_ENCODING_RAW) {
      if (x + width > this.framebufferWidth || y + height > this.framebufferHeight) {
        this.fail(
          new Error(
            `RFB Raw rectangle out of bounds (${x},${y} ${width}x${height} exceeds ${this.framebufferWidth}x${this.framebufferHeight}).`,
          ),
        );
        return false;
      }
      const pixelBytes = width * height * 4;
      if (pixelBytes > MAX_BUFFER_BYTES - 12) {
        this.fail(new Error(`RFB Raw rectangle exceeds buffer limit (${width}x${height}).`));
        return false;
      }
      if (this.buffer.length < 12 + pixelBytes) {
        return false;
      }

      const rgba = new Uint8ClampedArray(pixelBytes);
      if (pixelBytes > 0) {
        rgba.set(this.buffer.peekSlice(12, pixelBytes));
        // Force opaque alpha channel (byte 3 of each 32bpp RGBA pixel)
        for (let i = 3; i < pixelBytes; i += 4) {
          rgba[i] = 255;
        }
      }
      this.buffer.consume(12 + pixelBytes);
      this.pendingUpdateRects -= 1;

      if (width > 0 && height > 0) {
        this.invokeCallback(() => {
          this.callbacks.onRawRect?.({ x, y, width, height, rgba });
        });
      }
      if (this.pendingUpdateRects === 0 && this.getState() === 'connected') {
        const incremental = !this.needsFullUpdateAfterRects;
        this.needsFullUpdateAfterRects = false;
        this.requestFramebufferUpdate(incremental);
      }
      return true;
    }

    if (encoding === RFB_ENCODING_COPY_RECT) {
      if (x + width > this.framebufferWidth || y + height > this.framebufferHeight) {
        this.fail(
          new Error(
            `RFB CopyRect destination out of bounds (${x},${y} ${width}x${height} exceeds ${this.framebufferWidth}x${this.framebufferHeight}).`,
          ),
        );
        return false;
      }
      if (this.buffer.length < 16) {
        return false;
      }
      const srcX = this.buffer.peekUint16BE(12);
      const srcY = this.buffer.peekUint16BE(14);
      if (srcX + width > this.framebufferWidth || srcY + height > this.framebufferHeight) {
        this.fail(
          new Error(
            `RFB CopyRect source out of bounds (${srcX},${srcY} ${width}x${height} exceeds ${this.framebufferWidth}x${this.framebufferHeight}).`,
          ),
        );
        return false;
      }
      this.buffer.consume(16);
      this.pendingUpdateRects -= 1;

      if (width > 0 && height > 0) {
        this.invokeCallback(() => {
          this.callbacks.onCopyRect?.({
            srcX,
            srcY,
            dstX: x,
            dstY: y,
            width,
            height,
          });
        });
      }
      if (this.pendingUpdateRects === 0 && this.getState() === 'connected') {
        const incremental = !this.needsFullUpdateAfterRects;
        this.needsFullUpdateAfterRects = false;
        this.requestFramebufferUpdate(incremental);
      }
      return true;
    }

    if (encoding === RFB_ENCODING_DESKTOP_SIZE) {
      if (
        width <= 0 ||
        height <= 0 ||
        width > MAX_FRAMEBUFFER_DIM ||
        height > MAX_FRAMEBUFFER_DIM
      ) {
        this.fail(new Error(`Invalid RFB DesktopSize dimensions: ${width}x${height}`));
        return false;
      }
      if (width * height > MAX_FRAMEBUFFER_PIXELS) {
        this.fail(
          new Error(
            `RFB DesktopSize pixel count exceeds safety cap (${width}x${height} = ${width * height} > ${MAX_FRAMEBUFFER_PIXELS} pixels).`,
          ),
        );
        return false;
      }

      this.buffer.consume(12);
      this.pendingUpdateRects -= 1;
      this.framebufferWidth = width;
      this.framebufferHeight = height;

      this.invokeCallback(() => {
        this.callbacks.onDesktopResize?.(width, height);
      });
      if (this.getState() === 'connected') {
        if (this.pendingUpdateRects === 0) {
          this.needsFullUpdateAfterRects = false;
          this.requestFramebufferUpdate(false);
        } else {
          this.needsFullUpdateAfterRects = true;
        }
      }
      return true;
    }

    this.fail(new Error(`Unsupported RFB rectangle encoding: ${encoding}`));
    return false;
  }
}

export { RfbClient as Rfb38Client };
