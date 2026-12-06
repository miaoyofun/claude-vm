/**
 * Canonical network / SSRF / loopback / subnet-allocation guards shared across
 * @claudedeck/proxy-core, @claudedeck/runtime-driver, and @claudedeck/desktop.
 * Pure TypeScript (zero Node built-ins) so @claudedeck/shared stays 100% browser/Vite-safe.
 */

export function normalizeHostnameForGuard(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

/**
 * Normalizes a hostname or IP literal into a canonical host token for endpoint deduplication/correlation.
 * Expands IPv6 literals to canonical 8-hextet lowercase form so `[2001:0db8::1]` matches `2001:db8:0:0:0:0:0:1`.
 */
export function canonicalizeEndpointHost(hostname: string): string {
  const norm = normalizeHostnameForGuard(hostname).split('%')[0] ?? '';
  if (!norm) return '';
  const v6 = expandIpv6Groups(norm);
  if (v6 !== null) {
    return `[${v6.map((g) => g.toString(16)).join(':')}]`;
  }
  return norm;
}

/**
 * Parses standard dotted-quad IPv4 addresses into 4 octets, or returns null.
 */
function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isForbiddenIpv4Octets(a: number, b: number, c: number): boolean {
  if (a === 0) return true; // 0.0.0.0/8 (unspecified / current network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Tailscale)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24, TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (RFC 2544 benchmark / Mihomo FakeIP)
  if (a >= 224) return true; // multicast / reserved / broadcast
  return false;
}

/**
 * Expands a valid IPv6 literal (including `::` compression and trailing IPv4 dotted-quad)
 * into 8 16-bit numeric groups, or returns null.
 */
function expandIpv6Groups(rawIp: string): number[] | null {
  const withoutZone = rawIp.split('%')[0] ?? rawIp;
  const lower = withoutZone.toLowerCase();
  if (!lower.includes(':')) return null;

  let normalized = lower;
  const lastColon = normalized.lastIndexOf(':');
  const tail = normalized.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = parseIpv4Octets(tail);
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = normalized.split('::');
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const segs = part.split(':');
    const out: number[] = [];
    for (const s of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(s)) return null;
      out.push(Number.parseInt(s, 16));
    }
    return out;
  };

  const left = parsePart(halves[0] ?? '');
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parsePart(halves[1] ?? '');
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Validates a strict RFC 4291 IPv6 literal (without brackets or `%zone` suffix).
 * Pure TypeScript (zero Node built-ins) so `@claudedeck/shared` stays 100% browser-safe.
 */
export function isValidIpv6Address(rawIp: string): boolean {
  if (!rawIp || rawIp.includes('%') || rawIp.includes(':::') || /\s/.test(rawIp)) {
    return false;
  }
  return expandIpv6Groups(rawIp) !== null;
}

function detectIpVersion(cleaned: string): 0 | 4 | 6 {
  if (parseIpv4Octets(cleaned) !== null) return 4;
  if (expandIpv6Groups(cleaned) !== null) return 6;
  return 0;
}

/**
 * Returns true if `ip` is a loopback, private, link-local, CGNAT, FakeIP, ULA,
 * multicast, unspecified, or IPv4-mapped private IPv6 address.
 */
export function isForbiddenPrivateIp(rawIp: string): boolean {
  const cleaned = normalizeHostnameForGuard(rawIp).split('%')[0] ?? '';
  if (!cleaned) return true;

  const version = detectIpVersion(cleaned);
  if (version === 4) {
    const octets = parseIpv4Octets(cleaned);
    if (!octets) return true;
    return isForbiddenIpv4Octets(octets[0], octets[1], octets[2]);
  }

  if (version === 6) {
    const g = expandIpv6Groups(cleaned);
    if (!g) return true;

    const allZero = g.every((x) => x === 0);
    if (allZero) return true; // ::

    const isLoopback = g.slice(0, 7).every((x) => x === 0) && g[7] === 1;
    if (isLoopback) return true; // ::1

    const first = g[0]!;
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
    if ((first & 0xffc0) === 0xfec0) return true; // fec0::/10 (deprecated site-local)
    if ((first & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)

    // RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48 is non-global / private
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) {
      return true;
    }

    // 6to4 (2002::/16) embeds an IPv4 address in g[1] and g[2]
    if (g[0] === 0x2002) {
      const a = (g[1]! >> 8) & 0xff;
      const b = g[1]! & 0xff;
      const c = (g[2]! >> 8) & 0xff;
      if (isForbiddenIpv4Octets(a, b, c)) {
        return true;
      }
    }

    // IPv4-mapped (::ffff:a.b.c.d), IPv4-translated (::ffff:0:a.b.c.d),
    // IPv4-compatible (::a.b.c.d), or RFC 6052 well-known NAT64 (64:ff9b::a.b.c.d)
    const isMappedV4 =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff;
    const isTranslatedV4 =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0;
    const isCompatV4 =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
    const isNat64 =
      g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
    if (isMappedV4 || isTranslatedV4 || isCompatV4 || isNat64) {
      const a = (g[6]! >> 8) & 0xff;
      const b = g[6]! & 0xff;
      const c = (g[7]! >> 8) & 0xff;
      return isForbiddenIpv4Octets(a, b, c);
    }

    return false;
  }

  const obfuscatedIpv4 = parseObfuscatedIpv4ToUint32(cleaned);
  if (obfuscatedIpv4 !== null) {
    const a = (obfuscatedIpv4 >>> 24) & 0xff;
    const b = (obfuscatedIpv4 >>> 16) & 0xff;
    const c = (obfuscatedIpv4 >>> 8) & 0xff;
    return isForbiddenIpv4Octets(a, b, c);
  }

  return false;
}

/**
 * Returns true if `hostname` is localhost, a local/internal TLD, or a private/non-public IP literal.
 * Handles trailing FQDN dots (`localhost.`, `foo.local.`, `metadata.google.internal.`) and bracketed IPv6.
 */
export function isPrivateOrLocalHostname(hostname: string): boolean {
  const lower = normalizeHostnameForGuard(hostname);
  if (!lower) return true;

  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.home.arpa') ||
    lower === 'metadata' ||
    lower === 'metadata.google.internal'
  ) {
    return true;
  }

  // Catch numeric/hex/octal obfuscated IPv4 literals (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 0x7f.0.0.1, 0xa9.0xfe.0xa9.0xfe)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(lower)) {
    return true;
  }
  if (
    /^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(lower) &&
    detectIpVersion(lower) === 0
  ) {
    return true;
  }
  if (/^[0-9.x]+$/i.test(lower) && detectIpVersion(lower) === 0) {
    return true;
  }

  const strippedZone = lower.split('%')[0] ?? lower;
  if (detectIpVersion(strippedZone) !== 0) {
    return isForbiddenPrivateIp(strippedZone);
  }

  return false;
}

/**
 * Parses standard or BSD inet_aton obfuscated IPv4 literals (1..4 parts in decimal, octal, or hex)
 * into an unsigned 32-bit integer, or returns null.
 */
function parseObfuscatedIpv4ToUint32(host: string): number | null {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const values: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    let parsed: number;
    if (/^0x[0-9a-f]+$/i.test(part)) {
      parsed = Number.parseInt(part.slice(2), 16);
    } else if (/^0[0-7]+$/.test(part)) {
      parsed = Number.parseInt(part, 8);
    } else if (/^(?:0|[1-9]\d*)$/.test(part)) {
      parsed = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 0xffffffff) {
      return null;
    }
    values.push(parsed);
  }

  if (values.length === 1) {
    return values[0]! >>> 0;
  }
  if (values.length === 2) {
    const [a, b] = values as [number, number];
    if (a > 0xff || b > 0xffffff) return null;
    return (((a << 24) >>> 0) | b) >>> 0;
  }
  if (values.length === 3) {
    const [a, b, c] = values as [number, number, number];
    if (a > 0xff || b > 0xff || c > 0xffff) return null;
    return (((a << 24) >>> 0) | (b << 16) | c) >>> 0;
  }
  const [a, b, c, d] = values as [number, number, number, number];
  if (a > 0xff || b > 0xff || c > 0xff || d > 0xff) return null;
  return (((a << 24) >>> 0) | (b << 16) | (c << 8) | d) >>> 0;
}

function isLoopbackOrUnspecifiedHost(host: string): boolean {
  if (!host) return false;
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return true;
  }

  const ipv4Num = parseObfuscatedIpv4ToUint32(host);
  if (ipv4Num !== null) {
    const firstOctet = (ipv4Num >>> 24) & 0xff;
    return firstOctet === 127 || firstOctet === 0;
  }

  const g = expandIpv6Groups(host);
  if (g !== null) {
    if (g.every((x) => x === 0)) return true; // :: / 0:0:0:0:0:0:0:0
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1 / 0:0:0:0:0:0:0:1

    const isMappedV4 =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff;
    const isTranslatedV4 =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0;
    const isCompatV4 =
      g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
    if (isMappedV4 || isTranslatedV4 || isCompatV4) {
      const firstOctet = (g[6]! >> 8) & 0xff;
      return firstOctet === 127 || firstOctet === 0;
    }
  }

  return false;
}

/**
 * Returns true if `(server, port)` points back to local VNC/Clash/Mihomo/ClaudeDeck listener ports
 * on host loopback, preventing proxy self-loops and local VNC socket capture.
 */
export function isSelfReferentialProxyLoopback(server: string, port: number): boolean {
  const host = normalizeHostnameForGuard(server).split('%')[0] ?? '';
  if (!isLoopbackOrUnspecifiedHost(host)) return false;

  if (port >= 5900 && port <= 6500) return true;
  if (port >= 7890 && port <= 7899) return true;
  if (port === 9090 || port === 9097) return true;
  if (port >= 24100 && port <= 28999) return true;
  if (port >= 34100 && port <= 38999) return true;
  return false;
}

/**
 * Deterministically maps a profile's `dedicatedMixedPort` (24100..28999) to a collision-free
 * `/30` subnet slot in `1..250` for `10.200.<slot>.1/30` <-> `10.200.<slot>.2/30`.
 */
export function computeProfileSubnetSlot(dedicatedMixedPort: number): number {
  return ((((Math.trunc(dedicatedMixedPort) - 24100) % 250) + 250) % 250) + 1;
}
