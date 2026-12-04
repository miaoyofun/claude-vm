import { randomBytes, randomInt, randomUUID } from 'node:crypto';

export const UPPER_ALPHANUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
export const LOWER_ALPHANUM = 'abcdefghijklmnopqrstuvwxyz0123456789';
export const CHROMIUM_EXTENSION_ID_ALPHABET = 'abcdefghijklmnop';

/**
 * Uniformly samples an integer in [minInclusive, maxExclusive) using Node's
 * rejection-sampled CSPRNG (`crypto.randomInt`), with zero modulo bias.
 */
export function randomIntUniform(minInclusive: number, maxExclusive: number): number {
  if (!Number.isInteger(minInclusive) || !Number.isInteger(maxExclusive)) {
    throw new RangeError('Bounds must be safe integers');
  }
  if (maxExclusive <= minInclusive) {
    throw new RangeError(
      `maxExclusive (${maxExclusive}) must be greater than minInclusive (${minInclusive})`,
    );
  }
  return randomInt(minInclusive, maxExclusive);
}

/**
 * Uniformly samples a boolean using `crypto.randomInt(0, 2)`.
 */
export function randomBoolean(): boolean {
  return randomInt(0, 2) === 1;
}

/**
 * Uniformly picks a single element from a non-empty readonly array.
 */
export function pickRandom<T>(items: readonly T[]): T {
  if (items.length === 0) {
    throw new RangeError('Cannot pick from an empty collection');
  }
  const index = randomInt(0, items.length);
  const picked = items[index];
  if (picked === undefined) {
    throw new Error('Invariant violation: sampled out-of-bounds index');
  }
  return picked;
}

/**
 * Uniformly picks two distinct indices' elements from an array of length >= 2.
 */
export function pickTwoDistinct<T>(items: readonly T[]): [T, T] {
  if (items.length < 2) {
    throw new RangeError('Need at least 2 items to pick two distinct values');
  }
  const firstIndex = randomInt(0, items.length);
  let secondIndex = randomInt(0, items.length - 1);
  if (secondIndex >= firstIndex) {
    secondIndex += 1;
  }
  const first = items[firstIndex];
  const second = items[secondIndex];
  if (first === undefined || second === undefined) {
    throw new Error('Invariant violation: sampled out-of-bounds index');
  }
  return [first, second];
}

/**
 * Generates a random string of `length` characters drawn uniformly from `alphabet`
 * using `crypto.randomBytes` with strict rejection sampling (zero modulo bias).
 */
export function randomStringFromAlphabet(length: number, alphabet: string): string {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError(`Invalid random string length: ${length}`);
  }
  if (alphabet.length === 0 || alphabet.length > 256) {
    throw new RangeError(`Alphabet length must be within 1..256 (received ${alphabet.length})`);
  }
  if (length === 0) {
    return '';
  }
  if (alphabet.length === 1) {
    return alphabet.repeat(length);
  }

  const radix = alphabet.length;
  // Largest multiple of `radix` in [1, 256]; bytes >= rejectionCeiling are discarded.
  const rejectionCeiling = 256 - (256 % radix);
  const chars: string[] = [];
  const batchSize = Math.max(32, length * 2);

  while (chars.length < length) {
    const buf = randomBytes(batchSize);
    for (let i = 0; i < buf.length && chars.length < length; i += 1) {
      const byte = buf[i];
      if (byte !== undefined && byte < rejectionCeiling) {
        const ch = alphabet[byte % radix];
        if (ch !== undefined) {
          chars.push(ch);
        }
      }
    }
  }

  return chars.join('');
}

/**
 * Generates `byteCount` cryptographically random bytes encoded as lowercase hex.
 */
export function randomHexLower(byteCount: number): string {
  if (!Number.isInteger(byteCount) || byteCount <= 0) {
    throw new RangeError(`byteCount must be a positive integer (received ${byteCount})`);
  }
  return randomBytes(byteCount).toString('hex');
}

/**
 * Generates an RFC 4122 v4 UUID using `crypto.randomUUID()`.
 */
export function randomUuidV4(): string {
  return randomUUID();
}

/**
 * Exposes raw CSPRNG bytes for byte-level constructions (e.g. locally-administered MACs).
 */
export function randomRawBytes(byteCount: number): Buffer {
  if (!Number.isInteger(byteCount) || byteCount <= 0) {
    throw new RangeError(`byteCount must be a positive integer (received ${byteCount})`);
  }
  return randomBytes(byteCount);
}
