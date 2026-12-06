import crypto from 'node:crypto';
import net from 'node:net';

export class TunnelTlsPinError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TunnelTlsPinError';
  }
}

/**
 * Normalizes a SHA-256 certificate fingerprint string into canonical uppercase
 * colon-separated hex (`AA:BB:...:FF`, 32 bytes / 64 hex digits).
 */
export function normalizeCertFingerprintSha256(fp: string): string {
  const stripped = fp.trim().replace(/^sha-?256[:=]\s*/i, '').replace(/:/g, '');
  if (!/^[0-9a-fA-F]{64}$/.test(stripped)) {
    throw new TunnelTlsPinError(
      'Invalid SHA-256 certificate fingerprint: expected 64 hex characters (optionally colon-separated).',
    );
  }
  const upper = stripped.toUpperCase();
  const octets: string[] = [];
  for (let i = 0; i < 64; i += 2) {
    octets.push(upper.slice(i, i + 2));
  }
  return octets.join(':');
}

/**
 * Computes the canonical SHA-256 fingerprint (`AA:BB:...:FF`) of a raw DER X.509 certificate.
 */
export function computeCertSha256(rawDer: Buffer): string {
  if (!Buffer.isBuffer(rawDer) || rawDer.byteLength === 0) {
    throw new TunnelTlsPinError('Cannot compute SHA-256 of empty DER certificate buffer.');
  }
  const hex = crypto.createHash('sha256').update(rawDer).digest('hex');
  return normalizeCertFingerprintSha256(hex);
}

/**
 * Verifies a peer X.509 certificate raw DER buffer against an expected SHA-256 pin
 * using constant-time `crypto.timingSafeEqual`.
 */
export function verifyPinnedCertSha256(rawDer: Buffer, expectedPin: string): boolean {
  if (!Buffer.isBuffer(rawDer) || rawDer.byteLength === 0) {
    return false;
  }
  let normalizedExpectedHex: string;
  try {
    normalizedExpectedHex = normalizeCertFingerprintSha256(expectedPin).replace(/:/g, '');
  } catch {
    return false;
  }

  const expectedDigest = Buffer.from(normalizedExpectedHex, 'hex');
  const actualDigest = crypto.createHash('sha256').update(rawDer).digest();
  if (expectedDigest.byteLength !== 32 || actualDigest.byteLength !== 32) {
    return false;
  }
  return crypto.timingSafeEqual(actualDigest, expectedDigest);
}

/**
 * Constant-time token comparison using domain-separated SHA-256 digests + length guard.
 */
export function verifyBearerTokenConstantTime(provided: string, expected: string): boolean {
  if (!expected || expected.length === 0) {
    return false;
  }
  const digestProvided = crypto
    .createHash('sha256')
    .update('claudedeck-tunnel-token-v1:')
    .update(provided, 'utf8')
    .digest();
  const digestExpected = crypto
    .createHash('sha256')
    .update('claudedeck-tunnel-token-v1:')
    .update(expected, 'utf8')
    .digest();
  const hashesMatch = crypto.timingSafeEqual(digestProvided, digestExpected);
  return hashesMatch && provided.length === expected.length;
}

export interface SelfSignedCertOptions {
  commonName?: string;
  days?: number;
  sanDns?: readonly string[];
  sanIps?: readonly string[];
}

export interface GeneratedTlsCert {
  certPem: string;
  keyPem: string;
  fingerprintSha256: string;
}

function encodeDerLength(len: number): Buffer {
  if (len < 0 || !Number.isInteger(len)) {
    throw new Error(`Invalid DER length: ${len}`);
  }
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const octets: number[] = [];
  let remaining = len;
  while (remaining > 0) {
    octets.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return Buffer.from([0x80 | octets.length, ...octets]);
}

function derElement(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(content.byteLength), content]);
}

function derSequence(items: readonly Buffer[]): Buffer {
  return derElement(0x30, Buffer.concat(items));
}

function derSet(items: readonly Buffer[]): Buffer {
  return derElement(0x31, Buffer.concat(items));
}

function derExplicitContext(tagNumber: number, inner: Buffer): Buffer {
  return derElement(0xa0 | (tagNumber & 0x1f), inner);
}

function derImplicitPrimitiveContext(tagNumber: number, content: Buffer): Buffer {
  return derElement(0x80 | (tagNumber & 0x1f), content);
}

function derBoolean(value: boolean): Buffer {
  return derElement(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function derSmallNonNegativeInt(value: number): Buffer {
  if (!Number.isInteger(value) || value < 0 || value > 127) {
    throw new Error(`Invalid small DER integer: ${value}`);
  }
  return derElement(0x02, Buffer.from([value]));
}

function derPositiveInteger(unsignedBigEndian: Buffer): Buffer {
  let start = 0;
  while (start < unsignedBigEndian.byteLength - 1 && unsignedBigEndian[start] === 0) {
    start += 1;
  }
  const trimmed = unsignedBigEndian.subarray(start);
  const content =
    (trimmed[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0x00]), trimmed]) : trimmed;
  return derElement(0x02, content);
}

function derBitString(bytes: Buffer, unusedBits = 0): Buffer {
  return derElement(0x03, Buffer.concat([Buffer.from([unusedBits & 0xff]), bytes]));
}

function derOctetString(bytes: Buffer): Buffer {
  return derElement(0x04, bytes);
}

function derUtf8String(text: string): Buffer {
  return derElement(0x0c, Buffer.from(text, 'utf8'));
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number.parseInt(p, 10));
  if (
    parts.length < 2 ||
    parts.some((n) => !Number.isInteger(n) || n < 0) ||
    parts[0]! > 2 ||
    (parts[0]! < 2 && parts[1]! >= 40)
  ) {
    throw new Error(`Invalid ASN.1 OID: "${oid}"`);
  }
  const encoded: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i]!;
    if (val === 0) {
      encoded.push(0);
      continue;
    }
    const base128: number[] = [];
    while (val > 0) {
      base128.unshift(val & 0x7f);
      val = Math.floor(val / 128);
    }
    for (let j = 0; j < base128.length - 1; j += 1) {
      encoded.push(base128[j]! | 0x80);
    }
    encoded.push(base128[base128.length - 1]!);
  }
  return derElement(0x06, Buffer.from(encoded));
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/**
 * RFC 5280 §4.1.2.5: dates in 1950..2049 MUST use UTCTime (YYMMDDHHMMSSZ);
 * dates >= 2050 MUST use GeneralizedTime (YYYYMMDDHHMMSSZ).
 */
function derX509Time(date: Date): Buffer {
  const year = date.getUTCFullYear();
  const month = pad2(date.getUTCMonth() + 1);
  const day = pad2(date.getUTCDate());
  const hours = pad2(date.getUTCHours());
  const minutes = pad2(date.getUTCMinutes());
  const seconds = pad2(date.getUTCSeconds());
  if (year >= 1950 && year <= 2049) {
    const yy = pad2(year % 100);
    return derElement(0x17, Buffer.from(`${yy}${month}${day}${hours}${minutes}${seconds}Z`, 'ascii'));
  }
  const yyyy = String(year).padStart(4, '0');
  return derElement(0x18, Buffer.from(`${yyyy}${month}${day}${hours}${minutes}${seconds}Z`, 'ascii'));
}

function ipAddressToOctets(rawIp: string): Buffer | null {
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0]?.trim() ?? '';
  if (!cleaned) {
    return null;
  }
  if (net.isIPv4(cleaned)) {
    const octets = cleaned.split('.').map((part) => Number.parseInt(part, 10));
    return Buffer.from(octets);
  }
  if (net.isIPv6(cleaned)) {
    let working = cleaned.toLowerCase();
    const lastColon = working.lastIndexOf(':');
    if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
      const v4Tail = working.slice(lastColon + 1);
      if (net.isIPv4(v4Tail)) {
        const octets = v4Tail.split('.').map((part) => Number.parseInt(part, 10));
        const hi = (((octets[0]! << 8) | octets[1]!) >>> 0).toString(16);
        const lo = (((octets[2]! << 8) | octets[3]!) >>> 0).toString(16);
        working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
      }
    }
    let groups: string[];
    if (working.includes('::')) {
      const [leftRaw = '', rightRaw = ''] = working.split('::');
      const left = leftRaw ? leftRaw.split(':') : [];
      const right = rightRaw ? rightRaw.split(':') : [];
      const missing = Math.max(0, 8 - left.length - right.length);
      groups = [...left, ...Array<string>(missing).fill('0'), ...right];
    } else {
      groups = working.split(':');
    }
    if (groups.length !== 8) {
      return null;
    }
    const out = Buffer.alloc(16);
    for (let i = 0; i < 8; i += 1) {
      const word = Number.parseInt(groups[i] || '0', 16);
      out.writeUInt16BE(word & 0xffff, i * 2);
    }
    return out;
  }
  return null;
}

function derX509Extension(oid: string, critical: boolean, extnValueDer: Buffer): Buffer {
  const fields: Buffer[] = [derOid(oid)];
  // DER X.690 §11.5: critical defaults to FALSE, so only encode BOOLEAN when TRUE.
  if (critical) {
    fields.push(derBoolean(true));
  }
  fields.push(derOctetString(extnValueDer));
  return derSequence(fields);
}

function buildDistinguishedNameCn(commonName: string): Buffer {
  return derSequence([
    derSet([
      derSequence([
        derOid('2.5.4.3'), // id-at-commonName
        derUtf8String(commonName),
      ]),
    ]),
  ]);
}

function encodePemCertificate(certDer: Buffer): string {
  const base64 = certDer.toString('base64');
  const lines: string[] = [];
  for (let i = 0; i < base64.length; i += 64) {
    lines.push(base64.slice(i, i + 64));
  }
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
}

/**
 * Generates an ephemeral ECDSA P-256 self-signed X.509 v3 TLS certificate using
 * 100% pure-Node `node:crypto` + DER ASN.1 encoding (zero external `openssl` CLI dependency).
 */
export async function generateSelfSignedTlsCert(
  options: SelfSignedCertOptions | string = {},
): Promise<GeneratedTlsCert> {
  const normalizedOptions: SelfSignedCertOptions =
    typeof options === 'string' ? { commonName: options } : options;

  const rawCn = normalizedOptions.commonName ?? 'claudedeck-tunnel.local';
  const cn = rawCn.replace(/[^a-zA-Z0-9._:-]/g, '') || 'localhost';
  const days = normalizedOptions.days ?? 365;
  if (!Number.isInteger(days) || days < 1 || days > 3650) {
    throw new Error(`Invalid certificate validity days: ${days}`);
  }

  const rawDnsList = normalizedOptions.sanDns ?? ['localhost'];
  const rawIpList = normalizedOptions.sanIps
    ? [...normalizedOptions.sanIps]
    : ['127.0.0.1'];

  if (typeof options === 'string' && net.isIP(options.trim()) !== 0) {
    const trimmedIp = options.trim();
    if (!rawIpList.includes(trimmedIp)) {
      rawIpList.push(trimmedIp);
    }
  }

  const seenDns = new Set<string>();
  const generalNames: Buffer[] = [];
  for (const rawDns of rawDnsList) {
    const sanitizedDns = rawDns.trim().replace(/[^a-zA-Z0-9.*-]/g, '');
    if (!sanitizedDns) continue;
    const lower = sanitizedDns.toLowerCase();
    if (seenDns.has(lower)) continue;
    seenDns.add(lower);
    // GeneralName dNSName [2] IMPLICIT IA5String
    generalNames.push(derImplicitPrimitiveContext(2, Buffer.from(sanitizedDns, 'ascii')));
  }

  const seenIpHex = new Set<string>();
  for (const rawIp of rawIpList) {
    const octets = ipAddressToOctets(rawIp);
    if (!octets) continue;
    const hexKey = octets.toString('hex');
    if (seenIpHex.has(hexKey)) continue;
    seenIpHex.add(hexKey);
    // GeneralName iPAddress [7] IMPLICIT OCTET STRING
    generalNames.push(derImplicitPrimitiveContext(7, octets));
  }

  if (generalNames.length === 0) {
    generalNames.push(derImplicitPrimitiveContext(2, Buffer.from('localhost', 'ascii')));
    generalNames.push(derImplicitPrimitiveContext(7, Buffer.from([127, 0, 0, 1])));
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;

  // Random 16-byte positive non-zero serial number (MSB cleared, bit 6 set for fixed 16-octet width)
  const serialBytes = crypto.randomBytes(16);
  serialBytes[0] = (serialBytes[0]! & 0x7f) | 0x40;

  // RFC 5758 §3.2: ecdsa-with-SHA256 (1.2.840.10045.4.3.2) AlgorithmIdentifier omits parameters
  const signatureAlgorithmId = derSequence([derOid('1.2.840.10045.4.3.2')]);

  const nowMs = Date.now();
  const notBefore = new Date(nowMs - 5 * 60_000);
  const notAfter = new Date(nowMs + days * 86_400_000);
  const validityDer = derSequence([derX509Time(notBefore), derX509Time(notAfter)]);

  const nameDer = buildDistinguishedNameCn(cn);

  // X.509 v3 Extensions:
  // 1. basicConstraints = critical, CA:FALSE (DEFAULT FALSE -> empty SEQUENCE)
  const basicConstraintsExt = derX509Extension('2.5.29.19', true, derSequence([]));
  // 2. keyUsage = critical, digitalSignature (bit 0 = 0x80) | keyEncipherment (bit 2 = 0x20) -> 0xA0 with 5 unused trailing bits
  const keyUsageExt = derX509Extension('2.5.29.15', true, derBitString(Buffer.from([0xa0]), 5));
  // 3. extKeyUsage = serverAuth (1.3.6.1.5.5.7.3.1)
  const extKeyUsageExt = derX509Extension(
    '2.5.29.37',
    false,
    derSequence([derOid('1.3.6.1.5.5.7.3.1')]),
  );
  // 4. subjectAltName = DNS + IP GeneralNames
  const sanExt = derX509Extension('2.5.29.17', false, derSequence(generalNames));

  const extensionsWrapper = derExplicitContext(
    3,
    derSequence([basicConstraintsExt, keyUsageExt, extKeyUsageExt, sanExt]),
  );

  const tbsCertificateDer = derSequence([
    derExplicitContext(0, derSmallNonNegativeInt(2)), // version v3 = 2
    derPositiveInteger(serialBytes),
    signatureAlgorithmId,
    nameDer, // issuer
    validityDer,
    nameDer, // subject (self-signed)
    spkiDer,
    extensionsWrapper,
  ]);

  // Node's default ECDSA signature format for crypto.sign is ASN.1 DER ECDSA-Sig-Value
  const signatureDer = crypto.sign('sha256', tbsCertificateDer, privateKey);

  const certificateDer = derSequence([
    tbsCertificateDer,
    signatureAlgorithmId,
    derBitString(signatureDer, 0),
  ]);

  const certPem = encodePemCertificate(certificateDer);
  const x509 = new crypto.X509Certificate(certPem);
  if (!x509.verify(publicKey)) {
    throw new TunnelTlsPinError('Self-signed X.509 v3 certificate failed cryptographic self-verification.');
  }

  const fingerprintSha256 = computeCertSha256(x509.raw);
  return {
    certPem,
    keyPem,
    fingerprintSha256,
  };
}

export const generateSelfSignedPinnedCert = generateSelfSignedTlsCert;
