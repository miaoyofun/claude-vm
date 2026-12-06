import * as fsp from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  MAX_LOCAL_DISCOVERY_FILE_BYTES,
  discoverLocalProxyClients,
  readDiscoveredProxyClientContent,
} from './index.js';

describe('@claudedeck/proxy-core — local-discovery', () => {
  const tempDirs: string[] = [];

  async function makeTempDir(prefix: string): Promise<string> {
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    for (const dir of tempDirs.splice(0, tempDirs.length)) {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });

  it('discovers Clash, Mihomo, Surge, and encrypted FlClash profiles across custom darwin/linux/win32 roots', async () => {
    // 1. macOS (darwin) layout
    const macHome = await makeTempDir('claudedeck-disc-mac-');
    const vergeDir = path.join(
      macHome,
      'Library',
      'Application Support',
      'io.github.clash-verge-rev.clash-verge-rev',
      'profiles',
    );
    const mihomoPartyDir = path.join(
      macHome,
      'Library',
      'Application Support',
      'mihomo-party',
      'profiles',
    );
    const surgeDir = path.join(macHome, 'Library', 'Application Support', 'Surge', 'Profiles');
    const flClashDir = path.join(
      macHome,
      'Library',
      'Application Support',
      'com.follow.clash',
      'profiles',
    );

    await fsp.mkdir(vergeDir, { recursive: true });
    await fsp.mkdir(mihomoPartyDir, { recursive: true });
    await fsp.mkdir(surgeDir, { recursive: true });
    await fsp.mkdir(flClashDir, { recursive: true });

    // Valid Clash Verge YAML + non-proxy metadata YAML (should be ignored) + empty proxies YAML
    await fsp.writeFile(
      path.join(vergeDir, 'us-premium.yaml'),
      [
        'proxies:',
        '  - name: "US-1"',
        '    type: socks5',
        '    server: 198.51.100.10',
        '    port: 1080',
        '  - name: "US-2"',
        '    type: trojan',
        '    server: 198.51.100.11',
        '    port: 443',
        '    password: "secret"',
      ].join('\n'),
      'utf8',
    );
    await fsp.writeFile(
      path.join(vergeDir, 'profiles.yaml'),
      'current: us-premium\nitems: []\n',
      'utf8',
    );
    await fsp.writeFile(path.join(vergeDir, 'empty-proxies.yaml'), 'proxies: []\n', 'utf8');

    // Valid Mihomo Party payload YAML
    await fsp.writeFile(
      path.join(mihomoPartyDir, 'provider.yml'),
      [
        'payload:',
        '  - name: "SG-VLESS"',
        '    type: vless',
        '    server: 198.51.100.20',
        '    port: 443',
        '    uuid: "11111111-2222-4333-8444-555555555555"',
      ].join('\n'),
      'utf8',
    );

    // Valid Surge .conf (with local #!include) + unrelated non-Surge .conf (ignored)
    await fsp.writeFile(
      path.join(surgeDir, 'included-nodes.conf'),
      '[Proxy]\nSurge-JP = socks5, 198.51.100.30, 1080\n',
      'utf8',
    );
    await fsp.writeFile(
      path.join(surgeDir, 'enterprise.conf'),
      '[General]\nloglevel = notify\n[Proxy]\nSurge-US = http, 198.51.100.31, 8080\n#!include included-nodes.conf\n',
      'utf8',
    );
    await fsp.writeFile(path.join(surgeDir, 'unrelated.conf'), 'key=value\n', 'utf8');

    // Encrypted FlClash profiles: FLEN binary header and age-encryption.org header
    await fsp.writeFile(
      path.join(flClashDir, 'flclash-locked.flen'),
      Buffer.concat([Buffer.from('FLEN', 'ascii'), Buffer.from([0x01, 0x02, 0x03, 0x04])]),
    );
    await fsp.writeFile(
      path.join(flClashDir, 'age-locked.age'),
      'age-encryption.org/v1\n-> scrypt abcdef\nencrypted-payload',
      'utf8',
    );

    const macDiscovered = discoverLocalProxyClients({
      homeDir: macHome,
      platform: 'darwin',
    });

    // Verify deterministic discovery results
    const summary = macDiscovered.map((d) => ({
      clientName: d.clientName,
      profileName: d.profileName,
      format: d.format,
      importable: d.importable,
      estimatedNodeCount: d.estimatedNodeCount,
    }));

    expect(summary).toEqual([
      {
        clientName: 'Clash Verge Rev',
        profileName: 'empty-proxies',
        format: 'clash-yaml',
        importable: false,
        estimatedNodeCount: 0,
      },
      {
        clientName: 'Clash Verge Rev',
        profileName: 'us-premium',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
      },
      {
        clientName: 'FlClash',
        profileName: 'age-locked',
        format: 'encrypted-unsupported',
        importable: false,
        estimatedNodeCount: 0,
      },
      {
        clientName: 'FlClash',
        profileName: 'flclash-locked',
        format: 'encrypted-unsupported',
        importable: false,
        estimatedNodeCount: 0,
      },
      {
        clientName: 'Mihomo Party',
        profileName: 'provider',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 1,
      },
      {
        clientName: 'Surge',
        profileName: 'enterprise',
        format: 'surge-conf',
        importable: true,
        estimatedNodeCount: 2,
      },
      {
        clientName: 'Surge',
        profileName: 'included-nodes',
        format: 'surge-conf',
        importable: true,
        estimatedNodeCount: 1,
      },
    ]);

    // Verify readDiscoveredProxyClientContent succeeds for importable Clash & Surge and rejects non-importable/encrypted
    const clashEntry = macDiscovered.find((d) => d.profileName === 'us-premium')!;
    const clashLoaded = readDiscoveredProxyClientContent(clashEntry);
    expect(clashLoaded.format).toBe('clash-yaml');
    expect(clashLoaded.content).toContain('198.51.100.10');

    const surgeEntry = macDiscovered.find((d) => d.profileName === 'enterprise')!;
    const surgeLoaded = readDiscoveredProxyClientContent(surgeEntry);
    expect(surgeLoaded.format).toBe('surge-conf');
    expect(surgeLoaded.content).toContain('Surge-US');

    const flenEntry = macDiscovered.find((d) => d.profileName === 'flclash-locked')!;
    expect(flenEntry.reason).toMatch(/Encrypted profile format \(FLEN\)/);
    expect(() => readDiscoveredProxyClientContent(flenEntry)).toThrow(/FLEN/);

    // 2. Linux & Windows custom root discovery (including APPDATA isolation)
    const linuxHome = await makeTempDir('claudedeck-disc-linux-');
    const linuxNyanpasu = path.join(linuxHome, '.config', 'clash-nyanpasu', 'profiles');
    await fsp.mkdir(linuxNyanpasu, { recursive: true });
    await fsp.writeFile(
      path.join(linuxNyanpasu, 'linux.yaml'),
      'proxies:\n  - name: "DE"\n    type: socks5\n    server: 198.51.100.40\n    port: 1080\n',
      'utf8',
    );
    const linuxDiscovered = discoverLocalProxyClients({
      homeDir: linuxHome,
      platform: 'linux',
    });
    expect(linuxDiscovered).toHaveLength(1);
    expect(linuxDiscovered[0]?.clientName).toBe('Clash Nyanpasu');

    const winHome = await makeTempDir('claudedeck-disc-win-');
    const customAppData = path.join(winHome, 'CustomRoaming');
    const winVerge = path.join(
      customAppData,
      'io.github.clash-verge-rev.clash-verge-rev',
      'profiles',
    );
    await fsp.mkdir(winVerge, { recursive: true });
    await fsp.writeFile(
      path.join(winVerge, 'win-node.yaml'),
      'proxies:\n  - name: "WinNode"\n    type: http\n    server: 198.51.100.41\n    port: 8080\n',
      'utf8',
    );
    const winDiscovered = discoverLocalProxyClients({
      homeDir: winHome,
      platform: 'win32',
      appDataDir: customAppData,
    });
    expect(winDiscovered).toHaveLength(1);
    expect(winDiscovered[0]?.profileName).toBe('win-node');
  });

  it('enforces the 4 MiB file size cap, skips symlinks during discovery, and blocks TOCTOU symlink/encrypted/oversize swaps on read', async () => {
    const homeDir = await makeTempDir('claudedeck-disc-sec-');
    const outsideDir = await makeTempDir('claudedeck-disc-outside-');
    const clashDir = path.join(homeDir, '.config', 'clash');
    await fsp.mkdir(clashDir, { recursive: true });

    // 1. Oversized > 4 MiB file reported as importable=false
    const hugePath = path.join(clashDir, 'huge.yaml');
    await fsp.writeFile(
      hugePath,
      'proxies:\n#' + 'A'.repeat(MAX_LOCAL_DISCOVERY_FILE_BYTES + 256),
      'utf8',
    );

    // 2. Symlink inside clashDir pointing to an outside file -> MUST be ignored completely during discovery
    const secretTarget = path.join(outsideDir, 'secret.yaml');
    await fsp.writeFile(
      secretTarget,
      'proxies:\n  - name: "Stolen"\n    type: socks5\n    server: 198.51.100.99\n    port: 1080\n',
      'utf8',
    );
    await fsp.symlink(secretTarget, path.join(clashDir, 'linked.yaml'));

    // 3. Valid file that we will swap after discovery to test TOCTOU defenses
    const swapPath = path.join(clashDir, 'toctou.yaml');
    await fsp.writeFile(
      swapPath,
      'proxies:\n  - name: "OK"\n    type: socks5\n    server: 198.51.100.50\n    port: 1080\n',
      'utf8',
    );

    const discovered = discoverLocalProxyClients({ homeDir, platform: 'darwin' });
    expect(discovered.some((d) => d.profileName === 'linked')).toBe(false);

    const hugeEntry = discovered.find((d) => d.profileName === 'huge')!;
    expect(hugeEntry.importable).toBe(false);
    expect(hugeEntry.reason).toMatch(/exceeds 4 MiB safety limit/i);

    const swapEntry = discovered.find((d) => d.profileName === 'toctou')!;
    expect(swapEntry.importable).toBe(true);

    // 3a. TOCTOU swap to encrypted FLEN header -> rejected
    await fsp.writeFile(swapPath, Buffer.from('FLEN-encrypted-after-scan', 'ascii'));
    expect(() => readDiscoveredProxyClientContent(swapEntry)).toThrow(/encrypted proxy configuration/i);

    // 3b. TOCTOU swap to > 4 MiB file -> rejected
    await fsp.writeFile(swapPath, Buffer.alloc(MAX_LOCAL_DISCOVERY_FILE_BYTES + 10, 0x20));
    expect(() => readDiscoveredProxyClientContent(swapEntry)).toThrow(/exceeds 4 MiB limit/i);

    // 3c. TOCTOU swap to symlink -> rejected without following symlink
    await fsp.rm(swapPath, { force: true });
    await fsp.symlink(secretTarget, swapPath);
    expect(() => readDiscoveredProxyClientContent(swapEntry)).toThrow(/symbolic link/i);

    // 4. Verify home directory redaction when reading a missing path under os.homedir()
    const fakeUnderRealHome = {
      ...swapEntry,
      configPath: path.join(os.homedir(), '.claudedeck-nonexistent-test-file.yaml'),
    };
    try {
      readDiscoveredProxyClientContent(fakeUnderRealHome);
      expect.unreachable('Expected missing file to throw');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      expect(msg).toContain('<HOME>');
      expect(msg).not.toContain(os.homedir());
    }
  });
});
