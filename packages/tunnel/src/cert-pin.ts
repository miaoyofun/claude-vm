import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { buildIsolatedHostToolEnv } from '@claudedeck/shared';

const execFileAsync = promisify(execFile);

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

/**
 * Generates an ephemeral ECDSA P-256 self-signed X.509 TLS certificate via `openssl`
 * invoked with `shell: false` and a sanitized scratch environment (`buildIsolatedHostToolEnv`).
 */
export async function generateSelfSignedTlsCert(
  options: SelfSignedCertOptions = {},
): Promise<GeneratedTlsCert> {
  const cn = (options.commonName ?? 'claudedeck-tunnel.local').replace(/[^a-zA-Z0-9._-]/g, '');
  const days = options.days ?? 365;
  if (!Number.isInteger(days) || days < 1 || days > 3650) {
    throw new Error(`Invalid certificate validity days: ${days}`);
  }

  const scratchBase = path.join(os.tmpdir(), 'claudedeck-scratch');
  await fs.promises.mkdir(scratchBase, { recursive: true, mode: 0o700 });
  const tempRoot = await fs.promises.mkdtemp(path.join(scratchBase, 'tls-'));
  const scratchTmp = path.join(tempRoot, 'tmp');
  await fs.promises.mkdir(scratchTmp, { recursive: true, mode: 0o700 });

  const keyPath = path.join(tempRoot, 'server.key.pem');
  const certPath = path.join(tempRoot, 'server.cert.pem');
  const cnfPath = path.join(tempRoot, 'openssl.cnf');

  const dnsEntries = options.sanDns ?? ['localhost'];
  const ipEntries = options.sanIps ?? ['127.0.0.1'];
  const altNames = [
    ...dnsEntries.map((d, idx) => `DNS.${idx + 1} = ${d.replace(/[^a-zA-Z0-9.*-]/g, '')}`),
    ...ipEntries.map((ip, idx) => `IP.${idx + 1} = ${ip.replace(/[^0-9a-fA-F:.]/g, '')}`),
  ].join('\n');

  const opensslConfig = [
    '[req]',
    'distinguished_name = req_distinguished_name',
    'x509_extensions = v3_self_signed',
    'prompt = no',
    '',
    '[req_distinguished_name]',
    `CN = ${cn || 'localhost'}`,
    '',
    '[v3_self_signed]',
    'basicConstraints = critical,CA:FALSE',
    'keyUsage = critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage = serverAuth',
    'subjectAltName = @alt_names',
    '',
    '[alt_names]',
    altNames,
    '',
  ].join('\n');

  try {
    await fs.promises.writeFile(cnfPath, opensslConfig, { mode: 0o600 });

    const isolatedEnv = buildIsolatedHostToolEnv({
      scratchHomeDir: tempRoot,
      tz: 'UTC',
      posixLocale: 'en_US.UTF-8',
    });

    await execFileAsync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-days',
        String(days),
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-config',
        cnfPath,
        '-extensions',
        'v3_self_signed',
      ],
      {
        cwd: tempRoot,
        env: isolatedEnv,
        shell: false,
        timeout: 15_000,
        windowsHide: true,
      },
    );

    const [certPem, keyPem] = await Promise.all([
      fs.promises.readFile(certPath, 'utf8'),
      fs.promises.readFile(keyPath, 'utf8'),
    ]);

    const x509 = new crypto.X509Certificate(certPem);
    const fingerprintSha256 = computeCertSha256(x509.raw);

    return {
      certPem,
      keyPem,
      fingerprintSha256,
    };
  } finally {
    await fs.promises.rm(tempRoot, { recursive: true, force: true });
  }
}
