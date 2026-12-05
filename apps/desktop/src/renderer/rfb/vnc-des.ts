/**
 * Pure TypeScript, zero-dependency FIPS 46-3 DES-ECB cipher for RFC 6143 §7.2.2 VncAuth.
 *
 * Implements standard 64-bit DES block encryption (IP, 16 Feistel rounds with PC1/PC2,
 * left-rotation key schedule, E expansion, S1..S8 substitution boxes, P permutation, FP)
 * and the RealVNC / TigerVNC / RFC 6143 bit-reversed 8-byte key derivation.
 */

const IP: readonly number[] = [
  58, 50, 42, 34, 26, 18, 10, 2,
  60, 52, 44, 36, 28, 20, 12, 4,
  62, 54, 46, 38, 30, 22, 14, 6,
  64, 56, 48, 40, 32, 24, 16, 8,
  57, 49, 41, 33, 25, 17, 9, 1,
  59, 51, 43, 35, 27, 19, 11, 3,
  61, 53, 45, 37, 29, 21, 13, 5,
  63, 55, 47, 39, 31, 23, 15, 7,
];

const FP: readonly number[] = [
  40, 8, 48, 16, 56, 24, 64, 32,
  39, 7, 47, 15, 55, 23, 63, 31,
  38, 6, 46, 14, 54, 22, 62, 30,
  37, 5, 45, 13, 53, 21, 61, 29,
  36, 4, 44, 12, 52, 20, 60, 28,
  35, 3, 43, 11, 51, 19, 59, 27,
  34, 2, 42, 10, 50, 18, 58, 26,
  33, 1, 41, 9, 49, 17, 57, 25,
];

const PC1: readonly number[] = [
  57, 49, 41, 33, 25, 17, 9,
  1, 58, 50, 42, 34, 26, 18,
  10, 2, 59, 51, 43, 35, 27,
  19, 11, 3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15,
  7, 62, 54, 46, 38, 30, 22,
  14, 6, 61, 53, 45, 37, 29,
  21, 13, 5, 28, 20, 12, 4,
];

const PC2: readonly number[] = [
  14, 17, 11, 24, 1, 5, 3, 28,
  15, 6, 21, 10, 23, 19, 12, 4,
  26, 8, 16, 7, 27, 20, 13, 2,
  41, 52, 31, 37, 47, 55, 30, 40,
  51, 45, 33, 48, 44, 49, 39, 56,
  34, 53, 46, 42, 50, 36, 29, 32,
];

const KEY_SHIFTS: readonly number[] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const E_TABLE: readonly number[] = [
  32, 1, 2, 3, 4, 5,
  4, 5, 6, 7, 8, 9,
  8, 9, 10, 11, 12, 13,
  12, 13, 14, 15, 16, 17,
  16, 17, 18, 19, 20, 21,
  20, 21, 22, 23, 24, 25,
  24, 25, 26, 27, 28, 29,
  28, 29, 30, 31, 32, 1,
];

const P_TABLE: readonly number[] = [
  16, 7, 20, 21, 29, 12, 28, 17,
  1, 15, 23, 26, 5, 18, 31, 10,
  2, 8, 24, 14, 32, 27, 3, 9,
  19, 13, 30, 6, 22, 11, 4, 25,
];

const S_BOXES: readonly (readonly number[])[] = [
  // S1
  [
    14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
    0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
    4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
    15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
  ],
  // S2
  [
    15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
    3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
    0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
    13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
  ],
  // S3
  [
    10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
    13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
    13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
    1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
  ],
  // S4
  [
    7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
    13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
    10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
    3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
  ],
  // S5
  [
    2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
    14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
    4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
    11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
  ],
  // S6
  [
    12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
    10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
    9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
    4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
  ],
  // S7
  [
    4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
    13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
    1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
    6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
  ],
  // S8
  [
    13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
    1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
    7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
    2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
  ],
];

interface DesRoundSubkeys {
  hi: Uint32Array;
  lo: Uint32Array;
}

function getBit1Based(bytes: Uint8Array, pos1Based: number): number {
  const zeroIdx = pos1Based - 1;
  return (bytes[zeroIdx >>> 3]! >>> (7 - (zeroIdx & 7))) & 1;
}

function reverseByteBits(byte: number): number {
  return (
    ((byte & 0x01) << 7) |
    ((byte & 0x02) << 5) |
    ((byte & 0x04) << 3) |
    ((byte & 0x08) << 1) |
    ((byte & 0x10) >>> 1) |
    ((byte & 0x20) >>> 3) |
    ((byte & 0x40) >>> 5) |
    ((byte & 0x80) >>> 7)
  );
}

function buildDesSubkeys(key8: Uint8Array): DesRoundSubkeys {
  let c = 0;
  let d = 0;
  for (let i = 0; i < 28; i += 1) {
    c = (c << 1) | getBit1Based(key8, PC1[i]!);
    d = (d << 1) | getBit1Based(key8, PC1[28 + i]!);
  }

  const hi = new Uint32Array(16);
  const lo = new Uint32Array(16);

  for (let round = 0; round < 16; round += 1) {
    const shift = KEY_SHIFTS[round]!;
    c = ((c << shift) | (c >>> (28 - shift))) & 0x0fffffff;
    d = ((d << shift) | (d >>> (28 - shift))) & 0x0fffffff;

    let kHi = 0;
    let kLo = 0;
    for (let i = 0; i < 24; i += 1) {
      const pHi = PC2[i]!;
      const bitHi = pHi <= 28 ? (c >>> (28 - pHi)) & 1 : (d >>> (56 - pHi)) & 1;
      kHi = (kHi << 1) | bitHi;

      const pLo = PC2[24 + i]!;
      const bitLo = pLo <= 28 ? (c >>> (28 - pLo)) & 1 : (d >>> (56 - pLo)) & 1;
      kLo = (kLo << 1) | bitLo;
    }
    hi[round] = kHi;
    lo[round] = kLo;
  }

  return { hi, lo };
}

function feistelRound(r: number, subkeyHi: number, subkeyLo: number): number {
  let expHi = 0;
  let expLo = 0;
  for (let i = 0; i < 24; i += 1) {
    expHi = (expHi << 1) | ((r >>> (32 - E_TABLE[i]!)) & 1);
    expLo = (expLo << 1) | ((r >>> (32 - E_TABLE[24 + i]!)) & 1);
  }

  const xorHi = expHi ^ subkeyHi;
  const xorLo = expLo ^ subkeyLo;

  let sOut = 0;
  for (let box = 0; box < 8; box += 1) {
    const sixBits =
      box < 4
        ? (xorHi >>> (18 - box * 6)) & 0x3f
        : (xorLo >>> (18 - (box - 4) * 6)) & 0x3f;
    const row = ((sixBits & 0x20) >>> 4) | (sixBits & 0x01);
    const col = (sixBits >>> 1) & 0x0f;
    sOut = ((sOut << 4) | S_BOXES[box]![row * 16 + col]!) >>> 0;
  }

  let pOut = 0;
  for (let i = 0; i < 32; i += 1) {
    pOut = ((pOut << 1) | ((sOut >>> (32 - P_TABLE[i]!)) & 1)) >>> 0;
  }
  return pOut;
}

function encryptDesBlockWithSubkeys(block8: Uint8Array, subkeys: DesRoundSubkeys): Uint8Array {
  let l = 0;
  let r = 0;
  for (let i = 0; i < 32; i += 1) {
    l = ((l << 1) | getBit1Based(block8, IP[i]!)) >>> 0;
    r = ((r << 1) | getBit1Based(block8, IP[32 + i]!)) >>> 0;
  }

  for (let round = 0; round < 16; round += 1) {
    const nextR = (l ^ feistelRound(r, subkeys.hi[round]!, subkeys.lo[round]!)) >>> 0;
    l = r;
    r = nextR;
  }

  // Final preoutput is R16 || L16, permuted through FP
  const out = new Uint8Array(8);
  for (let i = 0; i < 64; i += 1) {
    const p = FP[i]!;
    const bit = p <= 32 ? (r >>> (32 - p)) & 1 : (l >>> (64 - p)) & 1;
    if (bit) {
      out[i >>> 3] = out[i >>> 3]! | (1 << (7 - (i & 7)));
    }
  }
  return out;
}

/**
 * Encrypts a single 8-byte block under an 8-byte key using standard FIPS 46-3 DES-ECB.
 */
export function desEncryptBlock(block8: Uint8Array, key8: Uint8Array): Uint8Array {
  if (block8.byteLength !== 8) {
    throw new Error(`DES block must be exactly 8 bytes (got ${block8.byteLength}).`);
  }
  if (key8.byteLength !== 8) {
    throw new Error(`DES key must be exactly 8 bytes (got ${key8.byteLength}).`);
  }
  const subkeys = buildDesSubkeys(key8);
  try {
    return encryptDesBlockWithSubkeys(block8, subkeys);
  } finally {
    subkeys.hi.fill(0);
    subkeys.lo.fill(0);
  }
}

/**
 * Derives the bit-reversed 8-byte VncAuth DES key from a password per RFC 6143 §7.2.2
 * (Latin-1 bytes, truncated to 8 bytes or NUL-padded to 8 bytes, each byte bit-reversed).
 */
export function deriveVncAuthKey(password: string): Uint8Array {
  const key = new Uint8Array(8);
  const len = Math.min(password.length, 8);
  for (let i = 0; i < len; i += 1) {
    key[i] = reverseByteBits(password.charCodeAt(i) & 0xff);
  }
  return key;
}

/**
 * RFC 6143 §7.2.2 VncAuth challenge-response:
 * Encrypts both 8-byte halves of the 16-byte server challenge independently via DES-ECB
 * using the bit-reversed, 8-byte truncated/NUL-padded password key.
 */
export function encryptVncAuthChallenge(password: string, challenge: Uint8Array): Uint8Array {
  if (challenge.byteLength !== 16) {
    throw new Error(
      `RFB VncAuth challenge must be exactly 16 bytes (got ${challenge.byteLength}).`,
    );
  }

  const key = deriveVncAuthKey(password);
  const subkeys = buildDesSubkeys(key);
  try {
    const out = new Uint8Array(16);
    out.set(encryptDesBlockWithSubkeys(challenge.subarray(0, 8), subkeys), 0);
    out.set(encryptDesBlockWithSubkeys(challenge.subarray(8, 16), subkeys), 8);
    return out;
  } finally {
    key.fill(0);
    subkeys.hi.fill(0);
    subkeys.lo.fill(0);
  }
}
