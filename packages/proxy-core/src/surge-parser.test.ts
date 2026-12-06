import * as fsp from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { isSurgeConfig, parseProxyContent, parseSurgeConfig } from './index.js';

describe('@claudedeck/proxy-core — surge-parser', () => {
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

  describe('isSurgeConfig detection', () => {
    it('detects [Proxy], #!MANAGED-CONFIG, and [General]+#!include/[Rule] while rejecting Clash YAML and plain URIs', () => {
      expect(isSurgeConfig('[Proxy]\nUS = socks5, 198.51.100.1, 1080')).toBe(true);
      expect(isSurgeConfig('#!MANAGED-CONFIG https://example.com/surge.conf interval=86400')).toBe(
        true,
      );
      expect(isSurgeConfig('[General]\nloglevel = notify\n#!include proxies.conf')).toBe(true);
      expect(isSurgeConfig('[General]\n[Rule]\nFINAL,REJECT')).toBe(true);

      expect(isSurgeConfig('')).toBe(false);
      expect(isSurgeConfig('proxies:\n  - name: US\n    type: socks5')).toBe(false);
      expect(isSurgeConfig('payload:\n  - name: US\n    type: socks5')).toBe(false);
      expect(isSurgeConfig('vless://11111111-2222-4333-8444-555555555555@198.51.100.1:443')).toBe(
        false,
      );
    });
  });

  describe('Surge protocol parsing & security guards', () => {
    it('parses HTTP/HTTPS, SOCKS5/SOCKS5-TLS, SS, Trojan, VMess, VLESS Reality, Hysteria2, TUIC, and SSH accurately', () => {
      const validPemKey =
        '-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjEAAAAABG5vbmU= -----END OPENSSH PRIVATE KEY-----';

      const conf = `
#!MANAGED-CONFIG https://provider.example.com/surge.conf interval=43200
[General]
loglevel = warning

[Proxy]
HTTP-Plain = http, 198.51.100.10, 8080, user1, My_Pass=123
HTTPS-Proxy = https, 198.51.100.11, 8443, username=u2, password=p2, sni=https.example.com, skip-cert-verify=true
SOCKS5-Plain = socks5, 198.51.100.12, 1080, suser, spass, udp-relay=false
SOCKS5-TLS = socks5-tls, [2001:db8::10], 1081, sni=socks.example.com, alpn=h2|http/1.1
SS-Obfs = ss, 198.51.100.13, 8388, encrypt-method=2022-blake3-aes-128-gcm, password="keyA:keyB==", obfs=tls, obfs-host=cdn.example.com, obfs-uri=/obfs
Trojan-WS = trojan, 198.51.100.14, 443, password=trpass, sni=tr.example.com, ws=true, ws-path=/trws, ws-headers="Host:ws.example.com|X-Tag:alpha", client-fingerprint=chrome
VMess-gRPC = vmess, 198.51.100.15, 443, username=11111111-2222-4333-8444-555555555555, tls=true, sni=vmess.example.com, grpc=true, grpc-service-name=gun-svc, alterId=0
VLESS-Reality-H2 = vless, 198.51.100.16, 443, uuid=22222222-3333-4444-8555-666666666666, flow=xtls-rprx-vision, reality-public-key=PubKeyXYZ, reality-short-id=01ab, network=h2, path=/h2path, host=h2a.example.com|h2b.example.com
Hy2-Hop = hy2, 198.51.100.17, 443, password=hy2pw, obfs=salamander, obfs-password=obfspw, port-hopping=20000-30000, port-hopping-interval=30, download-bandwidth=300, upload-bandwidth=80, server-cert-fingerprint-sha256=AA:BB:CC
TUIC-V5 = tuic-v5, 198.51.100.18, 443, uuid=33333333-4444-4555-8666-777777777777, password=tuicpw, congestion-controller=bbr, udp-relay-mode=quic, reduce-rtt=true, disable-sni=true
SSH-SafeKey = ssh, 198.51.100.19, 22, username=ops, private-key=${JSON.stringify(validPemKey)}, private-key-passphrase=passp, server-fingerprint=SHA256:abc|SHA256:def
SSH-BadPathKey = ssh, 198.51.100.20, 22, username=ops, private-key=/Users/victim/.ssh/id_ed25519
Loopback-Skip = socks5, 127.0.0.1, 7890
Unsupported-Snell = snell, 198.51.100.21, 443, psk=secret

[Proxy Group]
Auto = select, HTTP-Plain, HTTPS-Proxy
`;

      const res = parseProxyContent({
        sourceId: 'surge-proto-suite',
        sourceName: 'SurgeSuite',
        content: conf,
      });

      expect(res.nodes).toHaveLength(12);
      expect(res.warnings.some((w) => w.includes('private-key'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('127.0.0.1:7890'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('snell'))).toBe(true);

      const byName = new Map(res.nodes.map((n) => [n.name, n]));

      expect(byName.get('HTTP-Plain')).toMatchObject({
        protocol: 'http',
        tls: false,
        server: '198.51.100.10',
        port: 8080,
        outboundConfig: { username: 'user1', password: 'My_Pass=123' },
      });

      expect(byName.get('HTTPS-Proxy')).toMatchObject({
        protocol: 'http',
        tls: true,
        sni: 'https.example.com',
        skipCertVerify: true,
        outboundConfig: { username: 'u2', password: 'p2' },
      });

      expect(byName.get('SOCKS5-Plain')?.outboundConfig).toEqual({
        username: 'suser',
        password: 'spass',
        udp: false,
      });

      expect(byName.get('SOCKS5-TLS')).toMatchObject({
        protocol: 'socks5',
        tls: true,
        server: '2001:db8::10',
        port: 1081,
        outboundConfig: { udp: true, alpn: ['h2', 'http/1.1'] },
      });

      expect(byName.get('SS-Obfs')?.outboundConfig).toEqual({
        cipher: '2022-blake3-aes-128-gcm',
        password: 'keyA:keyB==',
        udp: true,
        plugin: 'obfs',
        'plugin-opts': {
          mode: 'tls',
          host: 'cdn.example.com',
          path: '/obfs',
        },
      });

      expect(byName.get('Trojan-WS')).toMatchObject({
        protocol: 'trojan',
        transport: 'ws',
        outboundConfig: {
          password: 'trpass',
          udp: true,
          network: 'ws',
          'client-fingerprint': 'chrome',
          'ws-opts': {
            path: '/trws',
            headers: { Host: 'ws.example.com', 'X-Tag': 'alpha' },
          },
        },
      });

      expect(byName.get('VMess-gRPC')).toMatchObject({
        protocol: 'vmess',
        tls: true,
        transport: 'grpc',
        outboundConfig: {
          uuid: '11111111-2222-4333-8444-555555555555',
          alterId: 0,
          cipher: 'auto',
          network: 'grpc',
          'grpc-opts': { 'grpc-service-name': 'gun-svc' },
        },
      });

      expect(byName.get('VLESS-Reality-H2')).toMatchObject({
        protocol: 'vless',
        tls: true,
        transport: 'h2',
        outboundConfig: {
          uuid: '22222222-3333-4444-8555-666666666666',
          flow: 'xtls-rprx-vision',
          'reality-opts': { 'public-key': 'PubKeyXYZ', 'short-id': '01ab' },
          network: 'h2',
          'h2-opts': { path: '/h2path', host: ['h2a.example.com', 'h2b.example.com'] },
        },
      });

      expect(byName.get('Hy2-Hop')?.outboundConfig).toEqual({
        password: 'hy2pw',
        obfs: 'salamander',
        'obfs-password': 'obfspw',
        ports: '20000-30000',
        'hop-interval': 30,
        down: '300',
        up: '80',
        fingerprint: 'AA:BB:CC',
      });

      expect(byName.get('TUIC-V5')?.outboundConfig).toEqual({
        uuid: '33333333-4444-4555-8666-777777777777',
        password: 'tuicpw',
        'congestion-controller': 'bbr',
        'udp-relay-mode': 'quic',
        'reduce-rtt': true,
        'disable-sni': true,
      });

      expect(byName.get('SSH-SafeKey')?.outboundConfig).toEqual({
        username: 'ops',
        'private-key': validPemKey,
        'private-key-passphrase': 'passp',
        'host-key': ['SHA256:abc', 'SHA256:def'],
      });
      expect(byName.get('SSH-BadPathKey')?.outboundConfig['private-key']).toBeUndefined();
    });
  });

  describe('#!include cycle, depth, byte caps, and path/symlink escape containment', () => {
    it('resolves valid relative #!include files and blocks missing baseDir, cycles, >5 depth, path traversal, remote URLs, and symlink escapes', async () => {
      const baseDir = await makeTempDir('claudedeck-surge-inc-');
      const outsideDir = await makeTempDir('claudedeck-surge-outside-');

      await fsp.mkdir(path.join(baseDir, 'sub'), { recursive: true });
      await fsp.writeFile(
        path.join(baseDir, 'sub', 'part1.conf'),
        'Inc-Node-1 = socks5, 198.51.100.30, 1080\n#!include part2.conf\n',
        'utf8',
      );
      await fsp.writeFile(
        path.join(baseDir, 'sub', 'part2.conf'),
        '[Proxy]\nInc-Node-2 = http, 198.51.100.31, 8080\n#!include part1.conf\n',
        'utf8',
      );

      // Outside secret file + symlink inside baseDir pointing outside
      const secretFile = path.join(outsideDir, 'escaped.conf');
      await fsp.writeFile(
        secretFile,
        '[Proxy]\nEscaped-Node = socks5, 198.51.100.99, 1080\n',
        'utf8',
      );
      await fsp.symlink(secretFile, path.join(baseDir, 'escape-link.conf'));

      // 1. Without baseDir -> #!include skipped cleanly with warning
      const noBaseRes = parseSurgeConfig({
        sourceId: 'no-base',
        content: '[Proxy]\n#!include sub/part1.conf\n',
      });
      expect(noBaseRes.nodes).toEqual([]);
      expect(noBaseRes.warnings.some((w) => /baseDir is required/i.test(w))).toBe(true);

      // 2. With baseDir -> valid nested includes succeed while cycle, traversal, absolute, remote URL, and symlink escape are blocked
      const entryPath = path.join(baseDir, 'main.conf');
      const mainContent = [
        '[Proxy]',
        '#!include sub/part1.conf # inline comment',
        '#!include ../escaped.conf',
        `#!include ${secretFile}`,
        '#!include https://evil.example.com/remote.conf',
        '#!include escape-link.conf',
        '#!include main.conf',
      ].join('\n');
      await fsp.writeFile(entryPath, mainContent, 'utf8');

      const res = parseSurgeConfig({
        sourceId: 'inc-sec',
        content: mainContent,
        baseDir,
        entryFilePath: entryPath,
      });

      expect(res.nodes.map((n) => n.name)).toEqual(['Inc-Node-1', 'Inc-Node-2']);
      expect(res.warnings.some((w) => /recursive #!include cycle/i.test(w))).toBe(true);
      expect(res.warnings.some((w) => /parent directory traversal/i.test(w))).toBe(true);
      expect(res.warnings.some((w) => /absolute paths are blocked/i.test(w))).toBe(true);
      expect(res.warnings.some((w) => /remote URLs are blocked/i.test(w))).toBe(true);
      expect(res.warnings.some((w) => /escapes baseDir/i.test(w))).toBe(true);

      // 3. Depth limit (MAX_INCLUDE_DEPTH = 5): 6-level include chain stops at depth 5
      const depthDir = await makeTempDir('claudedeck-surge-depth-');
      for (let d = 1; d <= 6; d++) {
        const nextInclude = d < 6 ? `\n#!include level${d + 1}.conf` : '';
        await fsp.writeFile(
          path.join(depthDir, `level${d}.conf`),
          `[Proxy]\nDepth-${d} = socks5, 198.51.100.${40 + d}, 1080${nextInclude}\n`,
          'utf8',
        );
      }
      const depthRes = parseSurgeConfig({
        sourceId: 'inc-depth',
        content: '[Proxy]\n#!include level1.conf\n',
        baseDir: depthDir,
      });
      expect(depthRes.nodes.map((n) => n.name)).toEqual([
        'Depth-1',
        'Depth-2',
        'Depth-3',
        'Depth-4',
        'Depth-5',
      ]);
      expect(
        depthRes.warnings.some((w) => /exceeded maximum include depth \(5\)/i.test(w)),
      ).toBe(true);
    });

    it('enforces the 4 MiB single-include cap and 8 MiB cumulative-include cap', async () => {
      const capDir = await makeTempDir('claudedeck-surge-bytes-');

      // 1. Single file > 4 MiB
      const over4MiB = path.join(capDir, 'over4m.conf');
      const header = '[Proxy]\nBigNode = socks5, 198.51.100.50, 1080\n';
      const pad4m = '# ' + 'x'.repeat(4 * 1024 * 1024 + 128) + '\n';
      await fsp.writeFile(over4MiB, header + pad4m, 'utf8');

      const singleCapRes = parseSurgeConfig({
        sourceId: 'single-cap',
        content: '[Proxy]\n#!include over4m.conf\n',
        baseDir: capDir,
      });
      expect(singleCapRes.nodes).toEqual([]);
      expect(singleCapRes.warnings.some((w) => /exceeds 4 MiB limit/i.test(w))).toBe(true);

      // 2. Three ~3 MiB files -> first two (~6 MiB) succeed, third pushes total > 8 MiB and is skipped
      const pad3m = '# ' + 'y'.repeat(3 * 1024 * 1024) + '\n';
      for (let k = 1; k <= 3; k++) {
        await fsp.writeFile(
          path.join(capDir, `chunk${k}.conf`),
          `[Proxy]\nChunkNode-${k} = socks5, 198.51.100.${60 + k}, 1080\n${pad3m}`,
          'utf8',
        );
      }

      const cumulativeRes = parseSurgeConfig({
        sourceId: 'cum-cap',
        content: '[Proxy]\n#!include chunk1.conf, chunk2.conf, chunk3.conf\n',
        baseDir: capDir,
      });
      expect(cumulativeRes.nodes.map((n) => n.name)).toEqual(['ChunkNode-1', 'ChunkNode-2']);
      expect(
        cumulativeRes.warnings.some((w) => /cumulative include size exceeds 8 MiB limit/i.test(w)),
      ).toBe(true);
    });
  });

  describe('underlying-proxy multi-hop chain synthesis & cycle/hop-cap rejection', () => {
    it('synthesizes entry-to-exit chains up to 5 hops and rejects unknown targets, cycles, and >5-hop chains', () => {
      const conf = `
[Proxy]
Entry-Socks = socks5, 198.51.100.1, 1080
Mid-HTTP = http, 198.51.100.2, 8080, underlying-proxy=Entry-Socks
Exit-Trojan = trojan, 198.51.100.3, 443, password=secret, underlying-proxy=Mid-HTTP

Orphan-Exit = socks5, 198.51.100.4, 1080, underlying-proxy=Missing-Relay

Cycle-A = socks5, 198.51.100.5, 1080, underlying-proxy=Cycle-B
Cycle-B = socks5, 198.51.100.6, 1080, underlying-proxy=Cycle-A

Hop-1 = socks5, 198.51.100.11, 1080
Hop-2 = socks5, 198.51.100.12, 1080, underlying-proxy=Hop-1
Hop-3 = socks5, 198.51.100.13, 1080, underlying-proxy=Hop-2
Hop-4 = socks5, 198.51.100.14, 1080, underlying-proxy=Hop-3
Hop-5 = socks5, 198.51.100.15, 1080, underlying-proxy=Hop-4
Hop-6 = socks5, 198.51.100.16, 1080, underlying-proxy=Hop-5
`;

      const res = parseSurgeConfig({
        sourceId: 'surge-chains',
        content: conf,
      });

      const nodeByName = new Map(res.nodes.map((n) => [n.name, n]));
      expect(res.nodes).toHaveLength(12);

      // Valid synthesized chains: Mid-HTTP (2 hops), Exit-Trojan (3 hops), and Hop-2..Hop-5 (4 chains)
      expect(res.chains).toHaveLength(6);

      const threeHop = res.chains.find((c) => c.name === 'Exit-Trojan (via Mid-HTTP)')!;
      expect(threeHop.hopNodeIds).toEqual([
        nodeByName.get('Entry-Socks')!.id,
        nodeByName.get('Mid-HTTP')!.id,
        nodeByName.get('Exit-Trojan')!.id,
      ]);

      // Verify warnings for unknown underlying-proxy, cycle, and 6-hop overflow
      expect(
        res.warnings.some((w) => /unknown underlying-proxy "Missing-Relay"/i.test(w)),
      ).toBe(true);
      expect(res.warnings.some((w) => /underlying-proxy cycle/i.test(w))).toBe(true);
      expect(res.warnings.some((w) => /maximum supported is 5/i.test(w))).toBe(true);
    });
  });
});
