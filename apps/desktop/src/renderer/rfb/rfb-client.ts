/**
 * Pure TypeScript RFC 6143 RFB 3.8 binary protocol client (zero external dependencies).
 *
 * Implements:
 * - Version negotiation (RFB 003.008)
 * - SecurityType 2 (VncAuth DES-ECB challenge-response) & SecurityType 1 (None) handshake
 * - ClientInit (shared=1) & ServerInit framebuffer dimensions/name parsing
 * - SetPixelFormat (32bpp RGBA little-endian), SetEncodings (Raw=0, CopyRect=1, DesktopSize=-223, ExtendedClipboard=-1063131698)
 * - Fragmentation-safe Server->Client message loop:
 *   - FramebufferUpdate (Raw + CopyRect + DesktopSize dynamic resize) with automatic update requests
 *   - SetColourMapEntries, Bell, ServerCutText (Latin-1 & RFB Extended Clipboard UTF-8)
 * - Client->Server PointerEvent, KeyEvent, ClientCutText (Latin-1 & Extended Clipboard UTF-8), and DOM-key-to-X11-keysym mapping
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

export interface RfbDesktopResizeInfo {
  width: number;
  height: number;
  screenId: number;
  flags: number;
  reason: number;
  statusCode: number;
}

export interface RfbClientCallbacks {
  send: (data: Uint8Array) => void;
  vncPassword?: string;
  onFramebufferInit?: (init: RfbFramebufferInit) => void;
  onDesktopResize?: (width: number, height: number, info?: RfbDesktopResizeInfo) => void;
  onExtendedDesktopSize?: (info: RfbDesktopResizeInfo) => void;
  onRawRect?: (rect: RfbRawRect) => void;
  onCopyRect?: (rect: RfbCopyRect) => void;
  onBell?: () => void;
  onServerCutText?: (text: string) => void;
  onClipboardProvided?: () => void;
  onExtendedClipboardReady?: (supported: boolean) => void;
  onError?: (error: Error) => void;
  onStateChange?: (state: RfbClientState) => void;
}

export const RFB_ENCODING_RAW = 0;
export const RFB_ENCODING_COPY_RECT = 1;
export const RFB_ENCODING_HEXTILE = 5;
export const RFB_ENCODING_DESKTOP_SIZE = -223;
export const RFB_ENCODING_EXTENDED_DESKTOP_SIZE = -308; // 0xFFFFFECC
export const RFB_ENCODING_EXTENDED_CLIPBOARD = -1063131698; // 0xC0A1E5CE
export const RFB_CLIENT_SET_DESKTOP_SIZE = 251;
export const MIN_SET_DESKTOP_WIDTH = 640;
export const MAX_SET_DESKTOP_WIDTH = 3840;
export const MIN_SET_DESKTOP_HEIGHT = 480;
export const MAX_SET_DESKTOP_HEIGHT = 2400;
export const RFB_HEXTILE_RAW = 1;
export const RFB_HEXTILE_BACKGROUND_SPECIFIED = 2;
export const RFB_HEXTILE_FOREGROUND_SPECIFIED = 4;
export const RFB_HEXTILE_ANY_SUBRECTS = 8;
export const RFB_HEXTILE_SUBRECTS_COLORED = 16;
export const RFB_EXT_CLIP_FORMAT_UTF8 = 1 << 0;
export const RFB_EXT_CLIP_ACTION_CAPS = 1 << 24;
export const RFB_EXT_CLIP_ACTION_REQUEST = 1 << 25;
export const RFB_EXT_CLIP_ACTION_PEEK = 1 << 26;
export const RFB_EXT_CLIP_ACTION_NOTIFY = 1 << 27;
export const RFB_EXT_CLIP_ACTION_PROVIDE = 1 << 28;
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
export const INITIAL_BUFFER_CAPACITY = 8192;
export const RETAINED_HIGH_WATER_BYTES = 40 * 1024 * 1024; // 40 MiB (retains full 4K UHD 3840x2160x4 = 33.18 MiB frames without thrashing)
const SHRINK_TARGET_CAPACITY = 1024 * 1024; // 1 MiB
const SHRINK_REMAINING_MAX = 128 * 1024;
const EMPTY_UPDATE_RETRY_DELAY_MS = 50;
const DESKTOP_SIZE_REQUEST_DEDUPE_MS = 150;
const ZLIB_STREAM_PUMP_CHUNK_BYTES = 8192;

const IS_LITTLE_ENDIAN = (() => {
  const probe = new Uint16Array([0x00ff]);
  return new Uint8Array(probe.buffer)[0] === 0xff;
})();

export function fillOpaqueRgbaAlpha(rgba: Uint8ClampedArray): void {
  const byteLen = rgba.byteLength;
  if (byteLen === 0) return;
  if ((rgba.byteOffset & 3) === 0 && (byteLen & 3) === 0) {
    const u32 = new Uint32Array(rgba.buffer, rgba.byteOffset, byteLen >>> 2);
    const alphaMask = IS_LITTLE_ENDIAN ? 0xff000000 : 0x000000ff;
    for (let i = 0; i < u32.length; i += 1) {
      u32[i] = u32[i]! | alphaMask;
    }
    return;
  }
  for (let i = 3; i < byteLen; i += 4) {
    rgba[i] = 255;
  }
}

function packOpaqueRgba32(r: number, g: number, b: number): number {
  return IS_LITTLE_ENDIAN
    ? ((0xff000000 | ((b & 0xff) << 16) | ((g & 0xff) << 8) | (r & 0xff)) >>> 0)
    : ((((r & 0xff) << 24) | ((g & 0xff) << 16) | ((b & 0xff) << 8) | 0xff) >>> 0);
}

function fillTileRect32(
  u32: Uint32Array,
  rectWidth: number,
  x0: number,
  y0: number,
  w: number,
  h: number,
  color32: number,
): void {
  for (let row = 0; row < h; row += 1) {
    const rowStart = (y0 + row) * rectWidth + x0;
    u32.fill(color32, rowStart, rowStart + w);
  }
}

interface ActiveHextileDecode {
  x: number;
  y: number;
  width: number;
  height: number;
  rgba: Uint8ClampedArray<ArrayBuffer>;
  u32: Uint32Array;
  tx: number;
  ty: number;
  bgColor32: number;
  fgColor32: number;
}

const utf8Decoder = new TextDecoder('utf-8');
const utf8Encoder = new TextEncoder();

/**
 * RFB Extended Clipboard (TigerVNC/rfbproto) mandates LF (`\n`) line endings and
 * rejects CR (`\r`) bytes inside UTF-8 clipboard payloads.
 */
export function normalizeClipboardLineEndings(text: string): string {
  return text.replace(/\r\n?/g, '\n');
}

/**
 * Zero-dependency synchronous RFC 1950 zlib wrapper using stored (BTYPE=00)
 * DEFLATE blocks + Adler-32 checksum. Decoded natively by TigerVNC / standard zlib.
 */
export function zlibWrapStored(input: Uint8Array): Uint8Array {
  const MAX_BLOCK = 65535;
  const numBlocks = Math.max(1, Math.ceil(input.byteLength / MAX_BLOCK));
  const out = new Uint8Array(2 + input.byteLength + numBlocks * 5 + 4);
  out[0] = 0x78; // CMF: deflate + 32KiB window
  out[1] = 0x01; // FLG: fastest, valid FCHECK ((0x78*256 + 0x01) % 31 === 0)
  let pos = 2;
  let offset = 0;
  for (let blockIdx = 0; blockIdx < numBlocks; blockIdx += 1) {
    const remaining = input.byteLength - offset;
    const len = Math.min(remaining, MAX_BLOCK);
    out[pos++] = blockIdx === numBlocks - 1 ? 0x01 : 0x00; // BFINAL | BTYPE=00
    out[pos++] = len & 0xff;
    out[pos++] = (len >>> 8) & 0xff;
    const nlen = ~len & 0xffff;
    out[pos++] = nlen & 0xff;
    out[pos++] = (nlen >>> 8) & 0xff;
    if (len > 0) {
      out.set(input.subarray(offset, offset + len), pos);
      pos += len;
      offset += len;
    }
  }
  let s1 = 1;
  let s2 = 0;
  for (let i = 0; i < input.byteLength; i += 1) {
    s1 = (s1 + input[i]!) % 65521;
    s2 = (s2 + s1) % 65521;
  }
  const adler = ((s2 << 16) | s1) >>> 0;
  out[pos++] = (adler >>> 24) & 0xff;
  out[pos++] = (adler >>> 16) & 0xff;
  out[pos++] = (adler >>> 8) & 0xff;
  out[pos++] = adler & 0xff;
  return out;
}

function hasValidZlibHeaderNoDict(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 2) return false;
  const cmf = bytes[0]!;
  const flg = bytes[1]!;
  return (cmf & 0x0f) === 8 && (flg & 0x20) === 0 && ((cmf << 8) | flg) % 31 === 0;
}

function endsWithZSyncFlushMarker(bytes: Uint8Array): boolean {
  const len = bytes.byteLength;
  return (
    len >= 6 &&
    bytes[len - 4] === 0x00 &&
    bytes[len - 3] === 0x00 &&
    bytes[len - 2] === 0xff &&
    bytes[len - 1] === 0xff
  );
}

function extractRawDeflateSlice(
  compressed: Uint8Array,
  forceZSyncFlush: boolean,
): { rawBody: Uint8Array; appendFinalEmptyBlock: boolean } {
  if (forceZSyncFlush || endsWithZSyncFlushMarker(compressed)) {
    return {
      rawBody: compressed.subarray(2),
      appendFinalEmptyBlock: true,
    };
  }
  if (compressed.byteLength >= 6) {
    return {
      rawBody: compressed.subarray(2, compressed.byteLength - 4),
      appendFinalEmptyBlock: false,
    };
  }
  return {
    rawBody: compressed.subarray(2),
    appendFinalEmptyBlock: true,
  };
}

async function inflateRawDeflatePrefix(
  rawBody: Uint8Array,
  appendFinalEmptyBlock: boolean,
  maxOutputBytes: number,
  readLengthPrefixedFirstChunkOnly: boolean,
): Promise<Uint8Array> {
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();
  let cancelled = false;

  const writePromise = (async () => {
    for (
      let offset = 0;
      offset < rawBody.byteLength && !cancelled;
      offset += ZLIB_STREAM_PUMP_CHUNK_BYTES
    ) {
      const end = Math.min(offset + ZLIB_STREAM_PUMP_CHUNK_BYTES, rawBody.byteLength);
      const sliceCopy = new Uint8Array(end - offset);
      sliceCopy.set(rawBody.subarray(offset, end));
      await writer.write(sliceCopy);
    }
    if (appendFinalEmptyBlock && !cancelled) {
      await writer.write(new Uint8Array([0x01, 0x00, 0x00, 0xff, 0xff]));
    }
    if (!cancelled) {
      await writer.close();
    }
  })().catch(() => {
    // Errors surface on reader or are expected upon early reader.cancel()
  });

  const chunks: Uint8Array[] = [];
  let total = 0;
  let targetTotalBytes: number | null = null;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;

        if (readLengthPrefixedFirstChunkOnly) {
          if (targetTotalBytes === null && total >= 4) {
            const headerBytes = new Uint8Array(4);
            let copied = 0;
            for (const chunk of chunks) {
              const take = Math.min(4 - copied, chunk.byteLength);
              headerBytes.set(chunk.subarray(0, take), copied);
              copied += take;
              if (copied === 4) break;
            }
            const utf8ByteLen = new DataView(headerBytes.buffer).getUint32(0, false);
            if (utf8ByteLen > maxOutputBytes) {
              cancelled = true;
              await reader.cancel().catch(() => undefined);
              await writer.abort().catch(() => undefined);
              throw new Error(
                `Inflated clipboard UTF-8 data (${utf8ByteLen} bytes) exceeded ${maxOutputBytes} bytes.`,
              );
            }
            targetTotalBytes = 4 + utf8ByteLen;
          }
          if (targetTotalBytes !== null && total >= targetTotalBytes) {
            cancelled = true;
            await reader.cancel().catch(() => undefined);
            await writer.abort().catch(() => undefined);
            break;
          }
        } else if (total > maxOutputBytes) {
          cancelled = true;
          await reader.cancel().catch(() => undefined);
          await writer.abort().catch(() => undefined);
          throw new Error(`Inflated clipboard data exceeded ${maxOutputBytes} bytes.`);
        }
      }
    }
  } finally {
    await writePromise;
  }

  const outputLength =
    targetTotalBytes !== null ? Math.min(total, targetTotalBytes) : total;
  const out = new Uint8Array(outputLength);
  let offset = 0;
  for (const chunk of chunks) {
    const remaining = outputLength - offset;
    if (remaining <= 0) break;
    const slice = chunk.byteLength <= remaining ? chunk : chunk.subarray(0, remaining);
    out.set(slice, offset);
    offset += slice.byteLength;
  }
  return out;
}

/**
 * Inflates an RFC 1950 zlib stream (including TigerVNC's `Z_SYNC_FLUSH` Extended
 * Clipboard streams that end in `00 00 ff ff` without `BFINAL=1` or Adler-32)
 * using incremental `DecompressionStream('deflate-raw')` chunks with a strict output ceiling.
 */
export async function inflateZlibBounded(
  compressed: Uint8Array,
  maxOutputBytes: number,
): Promise<Uint8Array> {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream is unavailable in this runtime.');
  }
  if (!hasValidZlibHeaderNoDict(compressed)) {
    throw new Error('Invalid RFC 1950 zlib header in compressed clipboard stream.');
  }

  const primary = extractRawDeflateSlice(compressed, false);
  try {
    return await inflateRawDeflatePrefix(
      primary.rawBody,
      primary.appendFinalEmptyBlock,
      maxOutputBytes,
      false,
    );
  } catch (err) {
    if (err instanceof Error && /exceeded \d+ bytes/i.test(err.message)) {
      throw err;
    }
    if (!primary.appendFinalEmptyBlock) {
      const fallback = extractRawDeflateSlice(compressed, true);
      return inflateRawDeflatePrefix(
        fallback.rawBody,
        fallback.appendFinalEmptyBlock,
        maxOutputBytes,
        false,
      );
    }
    throw err;
  }
}

/**
 * Encodes an RFB Extended Clipboard ClientCutText frame (type 6, negative int32 length).
 */
export function encodeExtendedClipboardMessage(flags: number, body?: Uint8Array): Uint8Array {
  const payloadLen = 4 + (body ? body.byteLength : 0);
  const out = new Uint8Array(8 + payloadLen);
  const view = new DataView(out.buffer);
  out[0] = 6; // ClientCutText
  view.setInt32(4, -payloadLen, false);
  view.setUint32(8, flags >>> 0, false);
  if (body && body.byteLength > 0) {
    out.set(body, 12);
  }
  return out;
}

export function encodeExtendedClipboardCaps(maxUtf8UnsolicitedBytes = 0): Uint8Array {
  const body = new Uint8Array(4);
  new DataView(body.buffer).setUint32(0, maxUtf8UnsolicitedBytes >>> 0, false);
  const flags =
    RFB_EXT_CLIP_ACTION_CAPS |
    RFB_EXT_CLIP_ACTION_REQUEST |
    RFB_EXT_CLIP_ACTION_PEEK |
    RFB_EXT_CLIP_ACTION_NOTIFY |
    RFB_EXT_CLIP_ACTION_PROVIDE |
    RFB_EXT_CLIP_FORMAT_UTF8;
  return encodeExtendedClipboardMessage(flags, body);
}

/**
 * Encodes a UTF-8 string into an RFB Extended Clipboard PROVIDE frame:
 * flags = PROVIDE | UTF8, body = zlib([uint32be(utf8Len + 1), ...utf8Bytes, 0x00]).
 */
export function encodeExtendedClipboardUtf8Provide(text: string): Uint8Array {
  const normalized = normalizeClipboardLineEndings(text);
  let utf8 = utf8Encoder.encode(normalized);
  const maxTextBytes = MAX_CUT_TEXT_BYTES - 1;
  if (utf8.byteLength > maxTextBytes) {
    let end = maxTextBytes;
    // Avoid splitting a multi-byte UTF-8 sequence (continuation bytes match 10xxxxxx)
    while (end > 0 && (utf8[end]! & 0xc0) === 0x80) {
      end -= 1;
    }
    utf8 = utf8.subarray(0, end);
  }
  const nulLen = utf8.byteLength + 1;
  const raw = new Uint8Array(4 + nulLen);
  new DataView(raw.buffer).setUint32(0, nulLen, false);
  raw.set(utf8, 4);
  raw[4 + utf8.byteLength] = 0;
  const compressed = zlibWrapStored(raw);
  return encodeExtendedClipboardMessage(
    RFB_EXT_CLIP_ACTION_PROVIDE | RFB_EXT_CLIP_FORMAT_UTF8,
    compressed,
  );
}

/**
 * Decodes the UTF-8 chunk at offset 0 of an RFB Extended Clipboard PROVIDE payload.
 * Per rfbproto, multi-format PROVIDE streams concatenate `[uint32be len, bytes]` in ascending
 * bit order (`FORMAT_UTF8` = bit 0 is always first), so we stop reading and cancel
 * `DecompressionStream('deflate-raw')` as soon as `4 + utf8ByteLen` bytes are inflated —
 * never inflating trailing RTF/HTML/DIB megabytes.
 */
export async function decodeExtendedClipboardUtf8Provide(
  compressedPayload: Uint8Array,
  maxBytes = MAX_CUT_TEXT_BYTES,
): Promise<string | null> {
  if (compressedPayload.byteLength === 0) {
    return null;
  }
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream is unavailable in this runtime.');
  }
  if (!hasValidZlibHeaderNoDict(compressedPayload)) {
    return null;
  }

  const decodePrefix = async (forceZSyncFlush: boolean): Promise<Uint8Array> => {
    const { rawBody, appendFinalEmptyBlock } = extractRawDeflateSlice(
      compressedPayload,
      forceZSyncFlush,
    );
    return inflateRawDeflatePrefix(rawBody, appendFinalEmptyBlock, maxBytes, true);
  };

  let prefix: Uint8Array;
  const initialFlush = endsWithZSyncFlushMarker(compressedPayload);
  try {
    prefix = await decodePrefix(initialFlush);
  } catch (err) {
    if (err instanceof Error && /exceeded \d+ bytes/i.test(err.message)) {
      throw err;
    }
    if (!initialFlush) {
      prefix = await decodePrefix(true);
    } else {
      throw err;
    }
  }

  if (prefix.byteLength < 4) {
    return null;
  }
  const view = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);
  const strLen = view.getUint32(0, false);
  if (strLen > maxBytes || 4 + strLen > prefix.byteLength) {
    return null;
  }
  let utf8Bytes = prefix.subarray(4, 4 + strLen);
  if (utf8Bytes.byteLength > 0 && utf8Bytes[utf8Bytes.byteLength - 1] === 0) {
    utf8Bytes = utf8Bytes.subarray(0, utf8Bytes.byteLength - 1);
  }
  return utf8Decoder.decode(utf8Bytes);
}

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

export const DEFAULT_RFB_ENCODINGS: readonly number[] = [
  RFB_ENCODING_COPY_RECT,
  RFB_ENCODING_HEXTILE,
  RFB_ENCODING_RAW,
  RFB_ENCODING_DESKTOP_SIZE,
  RFB_ENCODING_EXTENDED_DESKTOP_SIZE,
  RFB_ENCODING_EXTENDED_CLIPBOARD,
];

/**
 * RFC 6143 §7.5.2 SetEncodings.
 */
export function encodeSetEncodings(
  encodings: readonly number[] = DEFAULT_RFB_ENCODINGS,
): Uint8Array {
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

function clampEvenDimension(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) {
    return value === Infinity ? max : min;
  }
  const bounded = Math.min(max, Math.max(min, Math.round(value)));
  return Math.max(min, bounded & ~1);
}

export function clampDesktopSize(
  width: number,
  height: number,
): { width: number; height: number } {
  return {
    width: clampEvenDimension(width, MIN_SET_DESKTOP_WIDTH, MAX_SET_DESKTOP_WIDTH),
    height: clampEvenDimension(height, MIN_SET_DESKTOP_HEIGHT, MAX_SET_DESKTOP_HEIGHT),
  };
}

/**
 * RFC 6143 / ExtendedDesktopSize Client->Server SetDesktopSize (type 251, 24 bytes for 1 screen).
 */
export function encodeSetDesktopSize(
  width: number,
  height: number,
  screenId = 0,
  flags = 0,
): Uint8Array {
  const clamped = clampDesktopSize(width, height);
  const out = new Uint8Array(24);
  const view = new DataView(out.buffer);
  out[0] = RFB_CLIENT_SET_DESKTOP_SIZE; // 251
  out[1] = 0; // padding
  view.setUint16(2, clamped.width, false);
  view.setUint16(4, clamped.height, false);
  out[6] = 1; // number-of-screens = 1
  out[7] = 0; // padding
  view.setUint32(8, screenId >>> 0, false);
  view.setUint16(12, 0, false); // x-position = 0
  view.setUint16(14, 0, false); // y-position = 0
  view.setUint16(16, clamped.width, false);
  view.setUint16(18, clamped.height, false);
  view.setUint32(20, flags >>> 0, false);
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
  AltGraph: 0xffea,
  Spacebar: 0x0020,
};

const RIGHT_MODIFIER_CODE_TO_X11_KEYSYM: Readonly<Record<string, number>> = {
  ShiftRight: 0xffe2,
  ControlRight: 0xffe4,
  MetaRight: 0xffe8,
  AltRight: 0xffea,
};

const DOM_PUNCT_CODE_TO_ASCII: Readonly<Record<string, readonly [number, number]>> = {
  Digit0: [0x30, 0x29], // 0 )
  Digit1: [0x31, 0x21], // 1 !
  Digit2: [0x32, 0x40], // 2 @
  Digit3: [0x33, 0x23], // 3 #
  Digit4: [0x34, 0x24], // 4 $
  Digit5: [0x35, 0x25], // 5 %
  Digit6: [0x36, 0x5e], // 6 ^
  Digit7: [0x37, 0x26], // 7 &
  Digit8: [0x38, 0x2a], // 8 *
  Digit9: [0x39, 0x28], // 9 (
  Minus: [0x2d, 0x5f], // - _
  Equal: [0x3d, 0x2b], // = +
  BracketLeft: [0x5b, 0x7b], // [ {
  BracketRight: [0x5d, 0x7d], // ] }
  Backslash: [0x5c, 0x7c], // \ |
  Semicolon: [0x3b, 0x3a], // ; :
  Quote: [0x27, 0x22], // ' "
  Backquote: [0x60, 0x7e], // ` ~
  Comma: [0x2c, 0x3c], // , <
  Period: [0x2e, 0x3e], // . >
  Slash: [0x2f, 0x3f], // / ?
  Space: [0x20, 0x20],
};

function mapDomCodeToAsciiKeysym(code: string, shiftKey = false): number | null {
  if (/^Key[A-Z]$/.test(code)) {
    const upperCode = code.charCodeAt(3);
    return shiftKey ? upperCode : upperCode + 32;
  }
  if (Object.hasOwn(DOM_PUNCT_CODE_TO_ASCII, code)) {
    const pair = DOM_PUNCT_CODE_TO_ASCII[code]!;
    return shiftKey ? pair[1] : pair[0];
  }
  return null;
}

export interface MapDomKeyOptions {
  altKey?: boolean;
  shiftKey?: boolean;
}

/**
 * Maps a DOM `KeyboardEvent.key` string (and optional physical `KeyboardEvent.code`)
 * to an X11 KeySym per RFC 6143 §7.5.4.
 * Supports distinct Right-hand modifiers (`ShiftRight`, `ControlRight`, `AltRight`, `MetaRight`),
 * macOS `Option` (`Alt`) symbol/dead-key chords (`Alt+F`, `Alt+B`, `Alt+D`, etc.),
 * printable ASCII (0x20..0x7e), Latin-1 (0xa0..0xff), and Unicode code points > 0xff.
 */
export function mapDomKeyToX11Keysym(
  key: string,
  code?: string,
  altKeyOrOptions?: boolean | MapDomKeyOptions,
): number | null {
  if (!key) return null;

  const altKeyExplicit =
    typeof altKeyOrOptions === 'boolean' ? altKeyOrOptions : altKeyOrOptions?.altKey;
  const shiftKey =
    typeof altKeyOrOptions === 'object' && altKeyOrOptions !== null
      ? Boolean(altKeyOrOptions.shiftKey)
      : false;

  if (
    code &&
    Object.hasOwn(RIGHT_MODIFIER_CODE_TO_X11_KEYSYM, code) &&
    (key === 'Shift' || key === 'Control' || key === 'Alt' || key === 'AltGraph' || key === 'Meta')
  ) {
    return RIGHT_MODIFIER_CODE_TO_X11_KEYSYM[code]!;
  }

  if (Object.hasOwn(DOM_KEY_TO_X11_KEYSYM, key)) {
    return DOM_KEY_TO_X11_KEYSYM[key]!;
  }

  // macOS Option (Alt) chord fallback: e.g. Option+F -> key='ƒ' / Option+N -> key='Dead' with code='KeyF'/'KeyN'
  if (code) {
    if (altKeyExplicit === true) {
      const asciiFromCode = mapDomCodeToAsciiKeysym(code, shiftKey);
      if (asciiFromCode !== null) {
        return asciiFromCode;
      }
    } else if (altKeyExplicit === undefined) {
      if (key === 'Dead') {
        return mapDomCodeToAsciiKeysym(code, shiftKey);
      }
      const cp = key.codePointAt(0);
      if (cp !== undefined && cp > 0xff) {
        const asciiFromCode = mapDomCodeToAsciiKeysym(code, shiftKey);
        if (asciiFromCode !== null) {
          return asciiFromCode;
        }
      }
    }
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

  public get available(): number {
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
    if (required <= RETAINED_HIGH_WATER_BYTES && nextCap > RETAINED_HIGH_WATER_BYTES) {
      nextCap = RETAINED_HIGH_WATER_BYTES;
    }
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
      if (this.buf.byteLength > RETAINED_HIGH_WATER_BYTES) {
        this.buf = new Uint8Array(SHRINK_TARGET_CAPACITY);
      }
      return;
    }

    const remaining = this.writeOffset - this.readOffset;
    if (this.buf.byteLength > RETAINED_HIGH_WATER_BYTES && remaining <= SHRINK_REMAINING_MAX) {
      const nextCap = Math.max(SHRINK_TARGET_CAPACITY, remaining * 2);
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
  private serverExtClipboardSupported = false;
  private serverExtClipboardFlags = 0;
  private serverExtClipboardMaxUtf8 = 0;
  private serverExtDesktopSizeSupported = false;
  private primaryScreenId = 0;
  private primaryScreenFlags = 0;
  private lastDesktopSizeRequest: { width: number; height: number; sentAtMs: number } | null = null;
  private localClipboardText: string | null = null;
  private skipIncomingBytes = 0;
  private serverCutTextSeq = 0;
  private sessionGeneration = 0;
  private activeHextile: ActiveHextileDecode | null = null;
  private pendingProvidePromise: Promise<void> | null = null;

  constructor(callbacks: RfbClientCallbacks) {
    const { vncPassword, ...safeCallbacks } = callbacks;
    this.callbacks = safeCallbacks;
    this.vncPassword = vncPassword;
  }

  public getState(): RfbClientState {
    return this.state;
  }

  public supportsExtendedClipboard(): boolean {
    return this.serverExtClipboardSupported;
  }

  public get supportsExtendedDesktopSize(): boolean {
    return this.serverExtDesktopSizeSupported;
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

  public async waitForIdleForTests(): Promise<void> {
    if (this.pendingProvidePromise) {
      await this.pendingProvidePromise;
    }
  }

  private isTerminal(): boolean {
    return this.state === 'error' || this.state === 'closed';
  }

  public feed(chunk: Uint8Array): void {
    if (this.isTerminal() || chunk.byteLength === 0) {
      return;
    }

    for (
      let offset = 0;
      offset < chunk.byteLength && !this.isTerminal();
      offset += RETAINED_HIGH_WATER_BYTES
    ) {
      const end = Math.min(offset + RETAINED_HIGH_WATER_BYTES, chunk.byteLength);
      const slice =
        offset === 0 && end === chunk.byteLength ? chunk : chunk.subarray(offset, end);
      try {
        this.buffer.append(slice);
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

  public requestDesktopSize(width: number, height: number): boolean {
    if (this.state !== 'connected' || !this.serverExtDesktopSizeSupported) {
      return false;
    }
    const clamped = clampDesktopSize(width, height);
    if (clamped.width === this.framebufferWidth && clamped.height === this.framebufferHeight) {
      return false;
    }
    const now = Date.now();
    if (
      this.lastDesktopSizeRequest !== null &&
      this.lastDesktopSizeRequest.width === clamped.width &&
      this.lastDesktopSizeRequest.height === clamped.height &&
      now - this.lastDesktopSizeRequest.sentAtMs < DESKTOP_SIZE_REQUEST_DEDUPE_MS
    ) {
      return false;
    }
    this.lastDesktopSizeRequest = {
      width: clamped.width,
      height: clamped.height,
      sentAtMs: now,
    };
    this.invokeCallback(() => {
      this.callbacks.send(
        encodeSetDesktopSize(
          clamped.width,
          clamped.height,
          this.primaryScreenId,
          this.primaryScreenFlags,
        ),
      );
    });
    return this.state === 'connected';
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
    const normalized = normalizeClipboardLineEndings(text);
    this.localClipboardText = normalized;
    if (this.serverExtClipboardSupported) {
      const utf8WithNulLen = utf8Encoder.encode(normalized).byteLength + 1;
      const canProvideUnsolicited =
        this.serverExtClipboardMaxUtf8 > 0 &&
        utf8WithNulLen + 4 <= this.serverExtClipboardMaxUtf8 &&
        (this.serverExtClipboardFlags & RFB_EXT_CLIP_ACTION_PROVIDE) !== 0;
      this.invokeCallback(() => {
        if (canProvideUnsolicited) {
          this.callbacks.send(encodeExtendedClipboardUtf8Provide(normalized));
        } else {
          this.callbacks.send(
            encodeExtendedClipboardMessage(
              RFB_EXT_CLIP_ACTION_NOTIFY | RFB_EXT_CLIP_FORMAT_UTF8,
            ),
          );
        }
      });
      if (canProvideUnsolicited && this.state === 'connected') {
        this.invokeCallback(() => {
          this.callbacks.onClipboardProvided?.();
        });
      }
      return;
    }
    this.invokeCallback(() => {
      this.callbacks.send(encodeClientCutText(normalized));
    });
    if (this.state === 'connected') {
      this.invokeCallback(() => {
        this.callbacks.onClipboardProvided?.();
      });
    }
  }

  public close(): void {
    if (this.state === 'closed') return;
    this.sessionGeneration += 1;
    this.clearEmptyUpdateTimer();
    this.vncPassword = undefined;
    this.pendingUpdateRects = 0;
    this.needsFullUpdateAfterRects = false;
    this.serverExtClipboardSupported = false;
    this.serverExtClipboardFlags = 0;
    this.serverExtClipboardMaxUtf8 = 0;
    this.serverExtDesktopSizeSupported = false;
    this.primaryScreenId = 0;
    this.primaryScreenFlags = 0;
    this.lastDesktopSizeRequest = null;
    this.localClipboardText = null;
    this.skipIncomingBytes = 0;
    this.serverCutTextSeq = 0;
    this.activeHextile = null;
    this.pendingProvidePromise = null;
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
    this.sessionGeneration += 1;
    this.clearEmptyUpdateTimer();
    this.vncPassword = undefined;
    this.pendingUpdateRects = 0;
    this.needsFullUpdateAfterRects = false;
    this.serverExtClipboardSupported = false;
    this.serverExtClipboardFlags = 0;
    this.serverExtClipboardMaxUtf8 = 0;
    this.serverExtDesktopSizeSupported = false;
    this.primaryScreenId = 0;
    this.primaryScreenFlags = 0;
    this.lastDesktopSizeRequest = null;
    this.localClipboardText = null;
    this.skipIncomingBytes = 0;
    this.serverCutTextSeq = 0;
    this.activeHextile = null;
    this.pendingProvidePromise = null;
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
    this.activeHextile = null;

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
          this.callbacks.send(encodeSetEncodings());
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
    while (this.skipIncomingBytes > 0) {
      if (this.buffer.available === 0) {
        return false;
      }
      const n = Math.min(this.buffer.available, this.skipIncomingBytes);
      this.buffer.consume(n);
      this.skipIncomingBytes -= n;
      if (this.skipIncomingBytes === 0) {
        return true;
      }
    }

    if (this.activeHextile !== null) {
      return this.stepHextileTiles(false);
    }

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
        // ServerCutText (RFC 6143 §7.6.4 + TigerVNC Extended Clipboard negative int32 length)
        if (this.buffer.length < 8) {
          return false;
        }
        const signedLength = this.buffer.peekInt32BE(4);
        if (signedLength < 0) {
          if (signedLength === -0x80000000) {
            this.fail(new Error('RFB Extended Clipboard payload length overflow.'));
            return false;
          }
          const extLen = -signedLength;
          if (extLen < 4) {
            this.fail(
              new Error(`RFB Extended Clipboard payload length out of bounds (${extLen} bytes).`),
            );
            return false;
          }
          if (extLen > MAX_CUT_TEXT_BYTES + 65536) {
            this.serverCutTextSeq += 1;
            this.buffer.consume(8);
            this.skipIncomingBytes = extLen;
            return true;
          }
          if (this.buffer.length < 8 + extLen) {
            return false;
          }
          const extPayload = new Uint8Array(this.buffer.peekSlice(8, extLen));
          this.buffer.consume(8 + extLen);
          this.handleExtendedClipboard(extPayload);
          return true;
        }
        const length = signedLength;
        if (length > MAX_CUT_TEXT_BYTES) {
          this.serverCutTextSeq += 1;
          this.buffer.consume(8);
          this.skipIncomingBytes = length;
          return true;
        }
        if (this.buffer.length < 8 + length) {
          return false;
        }
        const text = decodeLatin1(this.buffer.peekSlice(8, length));
        this.buffer.consume(8 + length);
        this.serverCutTextSeq += 1;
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

  private handleExtendedClipboard(payload: Uint8Array): void {
    if (payload.byteLength < 4 || this.state !== 'connected') {
      return;
    }
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const flags = view.getUint32(0, false);

    if ((flags & RFB_EXT_CLIP_ACTION_CAPS) !== 0) {
      const supportsUtf8 = (flags & RFB_EXT_CLIP_FORMAT_UTF8) !== 0;
      this.serverExtClipboardSupported = supportsUtf8;
      this.serverExtClipboardFlags = flags;
      this.serverExtClipboardMaxUtf8 =
        supportsUtf8 && payload.byteLength >= 8 ? view.getUint32(4, false) : 0;

      this.invokeCallback(() => {
        this.callbacks.send(encodeExtendedClipboardCaps(0));
      });
      this.invokeCallback(() => {
        this.callbacks.onExtendedClipboardReady?.(supportsUtf8);
      });
      if (supportsUtf8 && this.localClipboardText !== null && this.state === 'connected') {
        const queued = this.localClipboardText;
        this.sendCutText(queued);
      }
      return;
    }

    if ((flags & RFB_EXT_CLIP_ACTION_NOTIFY) !== 0) {
      if ((flags & RFB_EXT_CLIP_FORMAT_UTF8) !== 0) {
        this.invokeCallback(() => {
          this.callbacks.send(
            encodeExtendedClipboardMessage(
              RFB_EXT_CLIP_ACTION_REQUEST | RFB_EXT_CLIP_FORMAT_UTF8,
            ),
          );
        });
      }
      return;
    }

    if ((flags & RFB_EXT_CLIP_ACTION_REQUEST) !== 0) {
      if ((flags & RFB_EXT_CLIP_FORMAT_UTF8) !== 0 && this.localClipboardText !== null) {
        const text = this.localClipboardText;
        this.invokeCallback(() => {
          this.callbacks.send(encodeExtendedClipboardUtf8Provide(text));
        });
        if (this.state === 'connected') {
          this.invokeCallback(() => {
            this.callbacks.onClipboardProvided?.();
          });
        }
      }
      return;
    }

    if ((flags & RFB_EXT_CLIP_ACTION_PEEK) !== 0) {
      const hasLocal = this.localClipboardText !== null && this.localClipboardText.length > 0;
      const notifyFlags = hasLocal
        ? RFB_EXT_CLIP_ACTION_NOTIFY | RFB_EXT_CLIP_FORMAT_UTF8
        : RFB_EXT_CLIP_ACTION_NOTIFY;
      this.invokeCallback(() => {
        this.callbacks.send(encodeExtendedClipboardMessage(notifyFlags));
      });
      return;
    }

    if ((flags & RFB_EXT_CLIP_ACTION_PROVIDE) !== 0) {
      if ((flags & RFB_EXT_CLIP_FORMAT_UTF8) === 0 || payload.byteLength <= 4) {
        return;
      }
      const compressed = payload.subarray(4);
      const gen = this.sessionGeneration;
      const seq = ++this.serverCutTextSeq;
      const provideTask = decodeExtendedClipboardUtf8Provide(compressed, MAX_CUT_TEXT_BYTES)
        .then((decoded) => {
          if (
            decoded === null ||
            this.sessionGeneration !== gen ||
            this.serverCutTextSeq !== seq ||
            this.state !== 'connected'
          ) {
            return;
          }
          this.invokeCallback(() => {
            this.callbacks.onServerCutText?.(decoded);
          });
        })
        .catch(() => {
          // Ignore malformed/oversized clipboard payload without killing the desktop session
        })
        .finally(() => {
          if (this.pendingProvidePromise === provideTask) {
            this.pendingProvidePromise = null;
          }
        });
      this.pendingProvidePromise = provideTask;
    }
  }

  private stepHextileTiles(initialProgress: boolean): boolean {
    let progressed = initialProgress;
    const alphaMask = IS_LITTLE_ENDIAN ? 0xff000000 : 0x000000ff;

    while (this.activeHextile !== null && !this.isTerminal()) {
      const ctx = this.activeHextile;
      const tileW = Math.min(16, ctx.width - ctx.tx);
      const tileH = Math.min(16, ctx.height - ctx.ty);

      if (this.buffer.length < 1) {
        return progressed;
      }

      const subencoding = this.buffer.peekUint8(0);
      if ((subencoding & RFB_HEXTILE_RAW) !== 0) {
        const rawBytes = tileW * tileH * 4;
        if (this.buffer.length < 1 + rawBytes) {
          return progressed;
        }
        const rowBytes = tileW * 4;
        for (let row = 0; row < tileH; row += 1) {
          const srcRow = this.buffer.peekSlice(1 + row * rowBytes, rowBytes);
          const dstPixelOffset = (ctx.ty + row) * ctx.width + ctx.tx;
          ctx.rgba.set(srcRow, dstPixelOffset * 4);
          for (let col = 0; col < tileW; col += 1) {
            ctx.u32[dstPixelOffset + col] = (ctx.u32[dstPixelOffset + col]! | alphaMask) >>> 0;
          }
        }
        this.buffer.consume(1 + rawBytes);
        progressed = true;
      } else {
        let requiredBytes = 1;
        if ((subencoding & RFB_HEXTILE_BACKGROUND_SPECIFIED) !== 0) {
          requiredBytes += 4;
        }
        if ((subencoding & RFB_HEXTILE_FOREGROUND_SPECIFIED) !== 0) {
          requiredBytes += 4;
        }
        const anySubrects = (subencoding & RFB_HEXTILE_ANY_SUBRECTS) !== 0;
        const subrectsColored = (subencoding & RFB_HEXTILE_SUBRECTS_COLORED) !== 0;
        let numSubrects = 0;
        if (anySubrects) {
          if (this.buffer.length < requiredBytes + 1) {
            return progressed;
          }
          numSubrects = this.buffer.peekUint8(requiredBytes);
          requiredBytes += 1 + numSubrects * (subrectsColored ? 6 : 2);
        }
        if (this.buffer.length < requiredBytes) {
          return progressed;
        }

        let cursor = 1;
        if ((subencoding & RFB_HEXTILE_BACKGROUND_SPECIFIED) !== 0) {
          const r = this.buffer.peekUint8(cursor);
          const g = this.buffer.peekUint8(cursor + 1);
          const b = this.buffer.peekUint8(cursor + 2);
          ctx.bgColor32 = packOpaqueRgba32(r, g, b);
          cursor += 4;
        }

        fillTileRect32(ctx.u32, ctx.width, ctx.tx, ctx.ty, tileW, tileH, ctx.bgColor32);

        if ((subencoding & RFB_HEXTILE_FOREGROUND_SPECIFIED) !== 0) {
          const r = this.buffer.peekUint8(cursor);
          const g = this.buffer.peekUint8(cursor + 1);
          const b = this.buffer.peekUint8(cursor + 2);
          ctx.fgColor32 = packOpaqueRgba32(r, g, b);
          cursor += 4;
        }

        if (anySubrects) {
          const count = this.buffer.peekUint8(cursor);
          cursor += 1;
          for (let s = 0; s < count; s += 1) {
            let subColor32 = ctx.fgColor32;
            if (subrectsColored) {
              const sr = this.buffer.peekUint8(cursor);
              const sg = this.buffer.peekUint8(cursor + 1);
              const sb = this.buffer.peekUint8(cursor + 2);
              subColor32 = packOpaqueRgba32(sr, sg, sb);
              cursor += 4;
            }
            const xy = this.buffer.peekUint8(cursor);
            const wh = this.buffer.peekUint8(cursor + 1);
            cursor += 2;
            const sx = (xy >>> 4) & 0x0f;
            const sy = xy & 0x0f;
            const sw = ((wh >>> 4) & 0x0f) + 1;
            const sh = (wh & 0x0f) + 1;
            if (sx + sw > tileW || sy + sh > tileH) {
              this.activeHextile = null;
              this.fail(
                new Error(
                  `RFB Hextile subrectangle out of tile bounds (${sx},${sy} ${sw}x${sh} exceeds ${tileW}x${tileH} tile).`,
                ),
              );
              return false;
            }
            fillTileRect32(ctx.u32, ctx.width, ctx.tx + sx, ctx.ty + sy, sw, sh, subColor32);
          }
        }

        this.buffer.consume(cursor);
        progressed = true;
      }

      ctx.tx += 16;
      if (ctx.tx >= ctx.width) {
        ctx.tx = 0;
        ctx.ty += 16;
      }
      if (ctx.ty >= ctx.height) {
        this.activeHextile = null;
        this.pendingUpdateRects -= 1;
        this.invokeCallback(() => {
          this.callbacks.onRawRect?.({
            x: ctx.x,
            y: ctx.y,
            width: ctx.width,
            height: ctx.height,
            rgba: ctx.rgba,
          });
        });
        if (this.pendingUpdateRects === 0 && this.getState() === 'connected') {
          const incremental = !this.needsFullUpdateAfterRects;
          this.needsFullUpdateAfterRects = false;
          this.requestFramebufferUpdate(incremental);
        }
        return true;
      }
    }

    return progressed;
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
        fillOpaqueRgbaAlpha(rgba);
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

    if (encoding === RFB_ENCODING_HEXTILE) {
      if (x + width > this.framebufferWidth || y + height > this.framebufferHeight) {
        this.fail(
          new Error(
            `RFB Hextile rectangle out of bounds (${x},${y} ${width}x${height} exceeds ${this.framebufferWidth}x${this.framebufferHeight}).`,
          ),
        );
        return false;
      }
      if (width * height > MAX_FRAMEBUFFER_PIXELS) {
        this.fail(new Error(`RFB Hextile rectangle exceeds buffer limit (${width}x${height}).`));
        return false;
      }
      this.buffer.consume(12);
      if (width === 0 || height === 0) {
        this.pendingUpdateRects -= 1;
        if (this.pendingUpdateRects === 0 && this.getState() === 'connected') {
          const incremental = !this.needsFullUpdateAfterRects;
          this.needsFullUpdateAfterRects = false;
          this.requestFramebufferUpdate(incremental);
        }
        return true;
      }
      const rgba = new Uint8ClampedArray(width * height * 4);
      const u32 = new Uint32Array(rgba.buffer);
      const black32 = packOpaqueRgba32(0, 0, 0);
      this.activeHextile = {
        x,
        y,
        width,
        height,
        rgba,
        u32,
        tx: 0,
        ty: 0,
        bgColor32: black32,
        fgColor32: black32,
      };
      return this.stepHextileTiles(true);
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

    if (encoding === RFB_ENCODING_EXTENDED_DESKTOP_SIZE) {
      if (this.buffer.length < 16) {
        return false;
      }
      const numScreens = this.buffer.peekUint8(12);
      const totalBytes = 12 + 4 + numScreens * 16;
      if (this.buffer.length < totalBytes) {
        return false;
      }

      const reason = x;
      const statusCode = y;
      const screenId = numScreens > 0 ? this.buffer.peekUint32BE(16) : this.primaryScreenId;
      const flags = numScreens > 0 ? this.buffer.peekUint32BE(28) : this.primaryScreenFlags;

      if (statusCode === 0 && width > 0 && height > 0) {
        if (width > MAX_FRAMEBUFFER_DIM || height > MAX_FRAMEBUFFER_DIM) {
          this.fail(new Error(`Invalid RFB ExtendedDesktopSize dimensions: ${width}x${height}`));
          return false;
        }
        if (width * height > MAX_FRAMEBUFFER_PIXELS) {
          this.fail(
            new Error(
              `RFB ExtendedDesktopSize pixel count exceeds safety cap (${width}x${height} = ${width * height} > ${MAX_FRAMEBUFFER_PIXELS} pixels).`,
            ),
          );
          return false;
        }
      }

      this.buffer.consume(totalBytes);
      this.pendingUpdateRects -= 1;
      this.serverExtDesktopSizeSupported = true;
      if (numScreens > 0) {
        this.primaryScreenId = screenId;
        this.primaryScreenFlags = flags;
      }

      const resizeInfo: RfbDesktopResizeInfo = {
        width,
        height,
        screenId,
        flags,
        reason,
        statusCode,
      };

      let sizeChanged = false;
      if (statusCode === 0 && width > 0 && height > 0) {
        sizeChanged = width !== this.framebufferWidth || height !== this.framebufferHeight;
        this.framebufferWidth = width;
        this.framebufferHeight = height;
        if (
          this.lastDesktopSizeRequest !== null &&
          this.lastDesktopSizeRequest.width === width &&
          this.lastDesktopSizeRequest.height === height
        ) {
          this.lastDesktopSizeRequest = null;
        }
        this.invokeCallback(() => {
          this.callbacks.onDesktopResize?.(width, height, resizeInfo);
        });
      }

      if (this.getState() === 'connected') {
        this.invokeCallback(() => {
          this.callbacks.onExtendedDesktopSize?.(resizeInfo);
        });
      }

      if (this.getState() === 'connected') {
        if (sizeChanged) {
          this.needsFullUpdateAfterRects = true;
        }
        if (this.pendingUpdateRects === 0) {
          const incremental = !this.needsFullUpdateAfterRects;
          this.needsFullUpdateAfterRects = false;
          this.requestFramebufferUpdate(incremental);
        }
      }
      return true;
    }

    this.fail(new Error(`Unsupported RFB rectangle encoding: ${encoding}`));
    return false;
  }
}

export { RfbClient as Rfb38Client };
