import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import { ProfileSchema, type Profile } from '@claudedeck/shared';
import { buildMainConsoleCsp, isAllowedMainConsoleRequestUrl } from './csp.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function makeRemoteVpsProfile(endpointUrl: string | null): Profile {
  const nowIso = new Date().toISOString();
  const base = ProfileSchema.parse({
    id: crypto.randomUUID(),
    name: 'Remote-VPS-Test',
    group: 'VPS',
    tags: [],
    notes: '',
    accentColor: '#6366f1',
    runtimeMode: 'remote-vps',
    fingerprint: generateFingerprint(),
    geo: {
      timezoneMode: 'auto-from-proxy',
      localeMode: 'en_US',
      resolvedExitIp: '198.51.100.10',
      resolvedCountryCode: 'US',
      resolvedCity: 'New York',
      resolvedAsn: 'AS64500',
      resolvedTimezone: 'America/New_York',
      resolvedLocale: 'en_US.UTF-8',
      resolvedBrowserLang: 'en-US',
      lastVerifiedAt: nowIso,
    },
    proxy: {
      mode: 'node',
      targetId: 'node-1',
      expectedCountryCode: 'US',
      dedicatedMixedPort: 24100,
      dedicatedDnsPort: 34100,
    },
    authorizedMounts: [],
    remoteVps: null,
    claudeAccount: {
      email: null,
      plan: null,
      desktopAuthorized: false,
      codeAuthorized: false,
      autoDispatch: false,
    },
    status: 'stopped',
    lastError: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  });

  if (endpointUrl === null) {
    return base;
  }

  // Construct directly without schema rejection so we can also test malformed/non-wss URLs defensively.
  return {
    ...base,
    remoteVps: {
      endpointUrl,
      pinnedCertSha256: 'a'.repeat(64),
      credentialSecretId: 'sec_test_1',
    },
  };
}

function extractConnectSrcDirective(csp: string): string {
  const directive = csp
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith('connect-src '));
  return directive ?? '';
}

describe('Dynamic Main-Console CSP Builder (buildMainConsoleCsp)', () => {
  it('never emits blanket wildcard wss: or ws://[::1]:* and preserves strict framing/form directives', () => {
    const csp = buildMainConsoleCsp([]);
    const connectSrc = extractConnectSrcDirective(csp);

    expect(connectSrc).toBe(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:*",
    );
    expect(csp).not.toMatch(/(?:^|\s)wss:(?:\s|;|$)/);
    expect(csp).not.toContain('[::1]');
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("form-action 'self'");
    expect(csp).toContain("object-src 'none'");
  });

  it('dynamically authorizes exact deduplicated public wss:// remote VPS origins', () => {
    const profiles: Profile[] = [
      makeRemoteVpsProfile('wss://vps-us.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://vps-eu.example.com:443/ws'),
      makeRemoteVpsProfile('wss://VPS-US.EXAMPLE.COM:8443/secondary-path?token=ignored'),
      makeRemoteVpsProfile(null),
    ];

    const csp = buildMainConsoleCsp(profiles);
    const connectSrc = extractConnectSrcDirective(csp);

    expect(connectSrc).toBe(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:* wss://vps-us.example.com:8443 wss://vps-eu.example.com",
    );
    expect(csp).not.toContain('/tunnel');
    expect(csp).not.toContain('/secondary-path');
    expect(csp).not.toMatch(/(?:^|\s)wss:(?:\s|;|$)/);
  });

  it('ignores malformed URLs, non-wss schemes, embedded credentials, and private/local/metadata hosts', () => {
    const hostileProfiles: Profile[] = [
      makeRemoteVpsProfile('not a valid url'),
      makeRemoteVpsProfile('ws://insecure.example.com:8080/ws'),
      makeRemoteVpsProfile('https://web.example.com/api'),
      makeRemoteVpsProfile('javascript:alert(1)'),
      makeRemoteVpsProfile('wss://user:secret@vps.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://127.0.0.1:8443/tunnel'),
      makeRemoteVpsProfile('wss://localhost:8443/tunnel'),
      makeRemoteVpsProfile('wss://[::1]:8443/tunnel'),
      makeRemoteVpsProfile('wss://192.168.1.42:8443/tunnel'),
      makeRemoteVpsProfile('wss://10.0.0.5:8443/tunnel'),
      makeRemoteVpsProfile('wss://169.254.169.254/latest'),
      makeRemoteVpsProfile('wss://printer.local:8443/tunnel'),
      makeRemoteVpsProfile('wss://metadata.google.internal/computeMetadata'),
      makeRemoteVpsProfile('wss://*.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://legit-vps.example.org:9443/v1'),
    ];

    const csp = buildMainConsoleCsp(hostileProfiles);
    const connectSrc = extractConnectSrcDirective(csp);

    expect(connectSrc).toBe(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:* wss://legit-vps.example.org:9443",
    );
  });

  it('wires buildMainConsoleCsp, case-variant CSP stripping, and live onBeforeRequest filtering in main/index.ts with no wildcard wss: in index.html', () => {
    const indexSource = fs.readFileSync(path.resolve(__dirname, 'index.ts'), 'utf8');
    expect(indexSource).toContain('buildMainConsoleCsp');
    expect(indexSource).toContain('isAllowedMainConsoleRequestUrl');
    expect(indexSource).toContain('onBeforeRequest');
    expect(indexSource).toContain("key.toLowerCase() !== 'content-security-policy'");
    expect(indexSource).not.toContain("connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss:;");

    const htmlSource = fs.readFileSync(path.resolve(__dirname, '../../index.html'), 'utf8');
    expect(htmlSource).toContain(
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss://127.0.0.1:* wss://localhost:*;",
    );
    expect(htmlSource).not.toMatch(/(?:^|\s)wss:(?:\s|;|$)/);
    expect(htmlSource).not.toContain('[::1]');
  });

  it('enforces fail-closed live main-console request filtering via isAllowedMainConsoleRequestUrl', () => {
    const configuredProfiles: Profile[] = [
      makeRemoteVpsProfile('wss://vps-us.example.com:8443/tunnel'),
      makeRemoteVpsProfile('wss://vps-eu.example.com:443/ws'),
      makeRemoteVpsProfile('wss://169.254.169.254/latest'),
      makeRemoteVpsProfile('wss://10.0.0.5:8443/ws'),
    ];

    // Local renderer file:// assets always allowed; devtools:// only when trustedDevOrigin is set
    expect(isAllowedMainConsoleRequestUrl('file:///app/dist-renderer/index.html', [])).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl('devtools://devtools/bundled/inspector.html', []),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'devtools://devtools/bundled/inspector.html',
        [],
        'http://127.0.0.1:5179',
      ),
    ).toBe(true);

    // Loopback ws:/wss: on 127.0.0.1 & localhost allowed on any port; IPv6 [::1] and trailing dot rejected
    expect(isAllowedMainConsoleRequestUrl('ws://127.0.0.1:6080/vnc?token=abc', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('ws://localhost:6080/vnc', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('wss://127.0.0.1:8443/ws', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('wss://localhost:8443/ws', [])).toBe(true);
    expect(isAllowedMainConsoleRequestUrl('ws://[::1]:6080/vnc', [])).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('wss://[::1]:8443/ws', [])).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('ws://localhost.:6080/vnc', [])).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('ws://127.0.0.2:6080/vnc', [])).toBe(false);

    // Configured public wss:// origins allowed; cleartext ws:, wrong port, unconfigured, private, and credentials rejected
    expect(
      isAllowedMainConsoleRequestUrl('wss://vps-us.example.com:8443/stream', configuredProfiles),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl('wss://VPS-EU.EXAMPLE.COM/live', configuredProfiles),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl('ws://vps-us.example.com:8443/stream', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://vps-us.example.com:9443/stream', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://evil.example/exfil', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://169.254.169.254/latest', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('wss://10.0.0.5:8443/ws', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'wss://user:pass@vps-us.example.com:8443/stream',
        configuredProfiles,
      ),
    ).toBe(false);

    // HTTP/HTTPS: external origins always blocked; trustedDevOrigin allowed only in dev
    expect(isAllowedMainConsoleRequestUrl('https://example.com/api', configuredProfiles)).toBe(
      false,
    );
    expect(
      isAllowedMainConsoleRequestUrl(
        'https://example.com/api',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl('http://127.0.0.1:5179/src/main.tsx', configuredProfiles),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'http://127.0.0.1:5179/src/main.tsx',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl(
        'http://localhost:5179/src/main.tsx',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);
    expect(
      isAllowedMainConsoleRequestUrl(
        'http://user:pass@127.0.0.1:5179/src/main.tsx',
        configuredProfiles,
        'http://127.0.0.1:5179',
      ),
    ).toBe(false);

    // Vite HMR WebSocket on trustedDevOrigin host allowed in dev
    expect(
      isAllowedMainConsoleRequestUrl(
        'ws://dev-vite.example.test:5179/?token=hmr',
        configuredProfiles,
        'http://dev-vite.example.test:5179',
      ),
    ).toBe(true);
    expect(
      isAllowedMainConsoleRequestUrl(
        'ws://dev-vite.example.test:5179/?token=hmr',
        configuredProfiles,
        null,
      ),
    ).toBe(false);

    // Malformed and non-allowlisted protocols fail closed
    expect(isAllowedMainConsoleRequestUrl('', configuredProfiles)).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('not-a-url', configuredProfiles)).toBe(false);
    expect(isAllowedMainConsoleRequestUrl('javascript:alert(1)', configuredProfiles)).toBe(false);
  });
});
