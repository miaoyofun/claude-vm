import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import YAML from 'yaml';
import {
  MAX_LOCAL_DISCOVERY_FILE_BYTES,
  MIHOMO_RELEASES_URL,
  compileMihomoConfig,
  discoverLocalProxyClients,
  getMihomoInstallInfo,
  isSurgeConfig,
  parseProxyContent,
  parseSurgeConfig,
  readDiscoveredProxyClientContent,
  type LocalProxyClientDiscovery,
} from './index.js';

describe('@claudedeck/proxy-core — Surge parser, local discovery & Mihomo installer', () => {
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

  describe('isSurgeConfig & parseSurgeConfig', () => {
    it('accurately distinguishes Surge configs from Clash YAML, URI lists, and generic INI', () => {
      expect(
        isSurgeConfig(`
[General]
loglevel = notify

[Proxy]
US = http, 203.0.113.1, 8080
`),
      ).toBe(true);

      expect(
        isSurgeConfig(`#!MANAGED-CONFIG https://example.com/surge.conf interval=86400\n[General]\n`),
      ).toBe(true);

      expect(
        isSurgeConfig(`
[General]
loglevel = notify
#!include nodes.conf
`),
      ).toBe(true);

      expect(
        isSurgeConfig(`
proxies:
  - name: US
    type: socks5
    server: 203.0.113.1
    port: 1080
`),
      ).toBe(false);

      expect(isSurgeConfig('vless://uuid@203.0.113.1:443?security=tls#US')).toBe(false);
      expect(isSurgeConfig('[settings]\ntheme = dark\n')).toBe(false);
      expect(isSurgeConfig('   ')).toBe(false);
    });

    it('parses all supported Surge protocols (http, https, socks5, socks5-tls, ss, trojan, vmess, vless reality, hysteria2/hy2, tuic, ssh)', () => {
      const surgeConf = `
[General]
loglevel = notify

[Proxy]
# Standard proxies
HTTP-Pos = http, 203.0.113.10, 8080, alice, secret==
HTTPS-KV = https, 203.0.113.11, 443, username=bob, password=pw1, sni=proxy.example.com, skip-cert-verify=true
SOCKS5-Plain = socks5, 203.0.113.12, 1080, suser, spass, udp-relay=true
SOCKS5-TLS = socks5-tls, 203.0.113.13, 1081, username=tuser, password=tpass, sni=socks.example.com
SS-Node = ss, 203.0.113.14, 8388, encrypt-method=aes-256-gcm, password=sspass, udp-relay=true, obfs=tls, obfs-host=cdn.example.com, obfs-uri=/test
Trojan-WS = trojan, 203.0.113.15, 443, password=trpass, sni=tr.example.com, ws=true, ws-path=/trojan, ws-headers=Host:tr.example.com|X-Edge:1
VMess-WS = vmess, 203.0.113.16, 443, username=11111111-2222-4333-8444-555555555555, tls=true, sni=vm.example.com, ws=true, ws-path=/vm, ws-headers="Host:vm.example.com|X-Tag:alpha", encrypt-method=auto
VLESS-Reality = vless, 203.0.113.17, 443, username=22222222-3333-4444-8555-666666666666, tls=true, sni=www.microsoft.com, flow=xtls-rprx-vision, reality-public-key=PubKeyXYZ123, reality-short-id=01ab, client-fingerprint=chrome
Hy2-Full = hysteria2, 203.0.113.18, 8443, password=hy2pass, sni=hy2.example.com, skip-cert-verify=true, obfs=salamander, obfs-password=salpass, port-hopping=20000-20100, download-bandwidth=200
Hy2-Alias = hy2, 203.0.113.19, 8444, password=hy2aliaspass, sni=hy2b.example.com
TUIC-Node = tuic, 203.0.113.20, 443, uuid=33333333-4444-4555-8666-777777777777, password=tuicpass, sni=tuic.example.com, alpn=h3, congestion-controller=bbr, udp-relay-mode=native
SSH-Node = ssh, 203.0.113.21, 22, username=ops, password=sshpass, server-fingerprint=SHA256:abc123

[Proxy Group]
Auto = url-test, HTTP-Pos, HTTPS-KV

[Rule]
FINAL,Auto
`;

      const res = parseSurgeConfig({ sourceId: 'surge-all', content: surgeConf });
      expect(res.warnings).toEqual([]);
      expect(res.chains).toEqual([]);
      expect(res.nodes).toHaveLength(12);

      const byName = new Map(res.nodes.map((n) => [n.name, n]));

      expect(byName.get('HTTP-Pos')).toMatchObject({
        protocol: 'http',
        server: '203.0.113.10',
        port: 8080,
        tls: false,
        outboundConfig: { username: 'alice', password: 'secret==' },
      });

      expect(byName.get('HTTPS-KV')).toMatchObject({
        protocol: 'http',
        server: '203.0.113.11',
        port: 443,
        tls: true,
        sni: 'proxy.example.com',
        skipCertVerify: true,
        outboundConfig: { username: 'bob', password: 'pw1' },
      });

      expect(byName.get('SOCKS5-Plain')).toMatchObject({
        protocol: 'socks5',
        tls: false,
        outboundConfig: { username: 'suser', password: 'spass', udp: true },
      });

      expect(byName.get('SOCKS5-TLS')).toMatchObject({
        protocol: 'socks5',
        tls: true,
        sni: 'socks.example.com',
        outboundConfig: { username: 'tuser', password: 'tpass', udp: true },
      });

      expect(byName.get('SS-Node')).toMatchObject({
        protocol: 'ss',
        tls: false,
        outboundConfig: {
          cipher: 'aes-256-gcm',
          password: 'sspass',
          udp: true,
          plugin: 'obfs',
          'plugin-opts': { mode: 'tls', host: 'cdn.example.com', path: '/test' },
        },
      });

      expect(byName.get('Trojan-WS')).toMatchObject({
        protocol: 'trojan',
        tls: true,
        sni: 'tr.example.com',
        transport: 'ws',
        outboundConfig: {
          password: 'trpass',
          udp: true,
          network: 'ws',
          'ws-opts': {
            path: '/trojan',
            headers: { Host: 'tr.example.com', 'X-Edge': '1' },
          },
        },
      });

      expect(byName.get('VMess-WS')).toMatchObject({
        protocol: 'vmess',
        tls: true,
        sni: 'vm.example.com',
        transport: 'ws',
        outboundConfig: {
          uuid: '11111111-2222-4333-8444-555555555555',
          cipher: 'auto',
          alterId: 0,
          network: 'ws',
          'ws-opts': {
            path: '/vm',
            headers: { Host: 'vm.example.com', 'X-Tag': 'alpha' },
          },
        },
      });

      expect(byName.get('VLESS-Reality')).toMatchObject({
        protocol: 'vless',
        tls: true,
        sni: 'www.microsoft.com',
        transport: 'tcp',
        outboundConfig: {
          uuid: '22222222-3333-4444-8555-666666666666',
          flow: 'xtls-rprx-vision',
          'client-fingerprint': 'chrome',
          'reality-opts': {
            'public-key': 'PubKeyXYZ123',
            'short-id': '01ab',
          },
        },
      });

      expect(byName.get('Hy2-Full')).toMatchObject({
        protocol: 'hysteria2',
        tls: true,
        transport: 'udp',
        sni: 'hy2.example.com',
        skipCertVerify: true,
        outboundConfig: {
          password: 'hy2pass',
          obfs: 'salamander',
          'obfs-password': 'salpass',
          ports: '20000-20100',
          down: '200',
        },
      });

      expect(byName.get('Hy2-Alias')).toMatchObject({
        protocol: 'hysteria2',
        port: 8444,
        tls: true,
        transport: 'udp',
      });

      expect(byName.get('TUIC-Node')).toMatchObject({
        protocol: 'tuic',
        tls: true,
        transport: 'udp',
        sni: 'tuic.example.com',
        outboundConfig: {
          uuid: '33333333-4444-4555-8666-777777777777',
          password: 'tuicpass',
          alpn: ['h3'],
          'congestion-controller': 'bbr',
          'udp-relay-mode': 'native',
        },
      });

      expect(byName.get('SSH-Node')).toMatchObject({
        protocol: 'ssh',
        tls: false,
        transport: 'tcp',
        outboundConfig: {
          username: 'ops',
          password: 'sshpass',
          'host-key': ['SHA256:abc123'],
        },
      });
    });

    it('synthesizes ProxyChain entries from underlying-proxy (including multi-hop and forward references) and rejects missing/cyclic references', () => {
      const surgeConf = `
[Proxy]
# Forward reference: ExitUS appears before RelayJP
ExitUS = socks5, 198.51.100.30, 1080, username=u, password=p, underlying-proxy=MidSG
MidSG = trojan, 198.51.100.20, 443, password=midpass, underlying-proxy=RelayJP
RelayJP = ss, 198.51.100.10, 8388, encrypt-method=chacha20-ietf-poly1305, password=relaypass
OrphanExit = http, 198.51.100.40, 8080, underlying-proxy=MissingRelay
CycleA = http, 198.51.100.50, 8080, underlying-proxy=CycleB
CycleB = http, 198.51.100.51, 8080, underlying-proxy=CycleA
SelfCycle = http, 198.51.100.52, 8080, underlying-proxy=SelfCycle
`;

      const res = parseSurgeConfig({ sourceId: 'surge-chain', content: surgeConf });
      expect(res.nodes).toHaveLength(7);
      expect(res.chains).toHaveLength(2);

      const nodeByName = new Map(res.nodes.map((n) => [n.name, n]));
      const relayId = nodeByName.get('RelayJP')!.id;
      const midId = nodeByName.get('MidSG')!.id;
      const exitId = nodeByName.get('ExitUS')!.id;

      const twoHopChain = res.chains.find((c) => c.hopNodeIds.length === 2);
      const threeHopChain = res.chains.find((c) => c.hopNodeIds.length === 3);

      expect(twoHopChain).toBeDefined();
      expect(twoHopChain!.hopNodeIds).toEqual([relayId, midId]);

      expect(threeHopChain).toBeDefined();
      expect(threeHopChain!.hopNodeIds).toEqual([relayId, midId, exitId]);

      // Verify warnings for missing & cyclic chains
      expect(res.warnings.some((w) => w.includes('MissingRelay'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('cycle') && w.includes('CycleA'))).toBe(true);
      expect(res.warnings.some((w) => w.includes('cycle') && w.includes('SelfCycle'))).toBe(true);

      // Verify end-to-end compilation into Mihomo dialer-proxy YAML
      const compiled = compileMihomoConfig({
        nodes: res.nodes,
        chains: res.chains,
        profileBindings: [
          {
            profileId: 'prof-surge-1',
            binding: {
              mode: 'chain',
              targetId: threeHopChain!.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24100,
              dedicatedDnsPort: 34100,
            },
          },
        ],
      });

      const doc = YAML.parse(compiled.yaml) as {
        proxies: Array<Record<string, unknown>>;
        listeners: Array<Record<string, unknown>>;
      };
      const exitProxy = doc.proxies.find((p) => p.name === `chain-${threeHopChain!.id}-exit`);
      expect(exitProxy).toBeDefined();
      expect(exitProxy!['dialer-proxy']).toBe(`chain-${threeHopChain!.id}-hop-1`);
      expect(doc.listeners[0]!.proxy).toBe(`chain-${threeHopChain!.id}-exit`);
    });

    it('skips unsupported protocols (wireguard, snell, shadow-tls, direct, reject) and blocks self-referential loopback ports', () => {
      const surgeConf = `
[Proxy]
Valid = socks5, 198.51.100.7, 1080, username=ok, password=pw
AllowedLoop = socks5, 127.0.0.1, 10808
DirectPolicy = direct
RejectPolicy = reject
WG = wireguard, section-name=MyWG
SnellNode = snell, 198.51.100.8, 6160, psk=abc, version=4
ShadowTLSNode = shadow-tls, 198.51.100.9, 443, password=xyz
LoopClashStart = http, 127.0.0.1, 7890
LoopClashEnd = socks5, localhost, 7899
LoopControl = http, [::1], 9090
LoopMixedLow = socks5, 127.0.0.1, 24100
LoopMixedHigh = socks5, localhost, 28999
LoopDnsLow = http, 127.0.0.1, 34100
LoopDnsHigh = http, ::1, 38999
`;

      const res = parseSurgeConfig({ sourceId: 'surge-guards', content: surgeConf });
      expect(res.nodes.map((n) => n.name)).toEqual(['Valid', 'AllowedLoop']);

      for (const proto of ['direct', 'reject', 'wireguard', 'snell', 'shadow-tls']) {
        expect(res.warnings.some((w) => w.toLowerCase().includes(proto))).toBe(true);
      }
      for (const port of ['7890', '7899', '9090', '24100', '28999', '34100', '38999']) {
        expect(res.warnings.some((w) => w.includes(port))).toBe(true);
      }
    });

    it('supports local relative #!include strictly inside baseDir and blocks traversal, absolute paths, remote URLs, symlink escapes, and cycles', async () => {
      const rootDir = await makeTempDir('claudedeck-surge-root-');
      const baseDir = path.join(rootDir, 'profiles');
      const subDir = path.join(baseDir, 'sub');
      await fsp.mkdir(subDir, { recursive: true });

      // Outside file that MUST never be read
      const outsideFile = path.join(rootDir, 'secret-outside.conf');
      await fsp.writeFile(
        outsideFile,
        `[Proxy]\nLeakedNode = http, 198.51.100.99, 8080\n`,
        'utf8',
      );

      // Valid relative include files
      await fsp.writeFile(
        path.join(baseDir, 'extra.conf'),
        `[Proxy]\nExtraNode = ss, 203.0.113.50, 8388, encrypt-method=aes-256-gcm, password=extrapw\n`,
        'utf8',
      );
      await fsp.writeFile(
        path.join(subDir, 'nested.conf'),
        `NestedNode = socks5, 203.0.113.51, 1080, username=n, password=p, underlying-proxy=ExtraNode\n`,
        'utf8',
      );

      // Symlink inside baseDir pointing outside baseDir
      const symlinkPath = path.join(baseDir, 'escape-link.conf');
      await fsp.symlink(outsideFile, symlinkPath);

      // Cycle files: cycle-a.conf -> cycle-b.conf -> cycle-a.conf
      await fsp.writeFile(
        path.join(baseDir, 'cycle-a.conf'),
        `[Proxy]\nCycleA = http, 203.0.113.60, 8080\n#!include cycle-b.conf\n`,
        'utf8',
      );
      await fsp.writeFile(
        path.join(baseDir, 'cycle-b.conf'),
        `[Proxy]\nCycleB = http, 203.0.113.61, 8080\n#!include cycle-a.conf\n`,
        'utf8',
      );

      const mainConf = `
[General]
loglevel = notify

#!include extra.conf
#!include ../secret-outside.conf
#!include ${outsideFile}
#!include https://evil.example.com/remote.conf
#!include escape-link.conf
#!include cycle-a.conf

[Proxy]
MainNode = http, 203.0.113.1, 8080
#!include sub/nested.conf
`;

      // 1. Without baseDir: ALL includes are skipped safely
      const withoutBase = parseSurgeConfig({ sourceId: 'surge-no-base', content: mainConf });
      expect(withoutBase.nodes.map((n) => n.name)).toEqual(['MainNode']);
      expect(withoutBase.warnings.some((w) => w.includes('baseDir'))).toBe(true);

      // 2. With baseDir: ONLY safe in-directory relative includes load
      const withBase = parseSurgeConfig({
        sourceId: 'surge-with-base',
        content: mainConf,
        baseDir,
      });

      const names = withBase.nodes.map((n) => n.name);
      expect(names).toContain('MainNode');
      expect(names).toContain('ExtraNode');
      expect(names).toContain('NestedNode');
      expect(names).toContain('CycleA');
      expect(names).toContain('CycleB');
      expect(names).not.toContain('LeakedNode');

      // Underlying-proxy across included files synthesizes a chain too!
      expect(withBase.chains).toHaveLength(1);
      const extraId = withBase.nodes.find((n) => n.name === 'ExtraNode')!.id;
      const nestedId = withBase.nodes.find((n) => n.name === 'NestedNode')!.id;
      expect(withBase.chains[0]!.hopNodeIds).toEqual([extraId, nestedId]);

      // Security warnings logged for every blocked vector
      expect(withBase.warnings.some((w) => w.includes('..') || w.includes('traversal'))).toBe(true);
      expect(withBase.warnings.some((w) => w.includes('absolute'))).toBe(true);
      expect(withBase.warnings.some((w) => w.includes('remote URL'))).toBe(true);
      expect(withBase.warnings.some((w) => w.includes('escapes baseDir'))).toBe(true);
      expect(withBase.warnings.some((w) => w.includes('cycle'))).toBe(true);
    });

    it('integrates seamlessly into parseProxyContent (both raw Surge text and Base64-encoded Surge text)', () => {
      const surgeConf = `
[Proxy]
Relay = ss, 203.0.113.1, 443, encrypt-method=aes-256-gcm, password=secret
Exit = socks5, 203.0.113.2, 1080, username=u, password=p, underlying-proxy=Relay
`;

      const directRes = parseProxyContent({
        sourceId: 'src-surge-direct',
        sourceName: 'SurgeDirect',
        content: surgeConf,
      });
      expect(directRes.nodes).toHaveLength(2);
      expect(directRes.chains).toHaveLength(1);
      expect(directRes.warnings).toEqual([]);

      const b64Res = parseProxyContent({
        sourceId: 'src-surge-b64',
        sourceName: 'SurgeB64',
        content: Buffer.from(surgeConf, 'utf8').toString('base64'),
      });
      expect(b64Res.nodes).toHaveLength(2);
      expect(b64Res.chains).toHaveLength(1);
    });

    it('strips outside-quote inline comments (# / ;), resolves nested #!include relative to currentDir with entryFilePath cycle guard, and never leaks credentials in malformed-line warnings', async () => {
      const rootDir = await makeTempDir('claudedeck-surge-nested-');
      const baseDir = path.join(rootDir, 'profiles');
      const subDir = path.join(baseDir, 'sub');
      const deepDir = path.join(subDir, 'deep');
      await fsp.mkdir(deepDir, { recursive: true });

      const entryPath = path.join(baseDir, 'main.conf');
      await fsp.writeFile(
        path.join(subDir, 'level1.conf'),
        [
          '[Proxy]',
          'Level1Node = http, 203.0.113.71, 8080, username=l1, password="p#w ; inside" # trailing hash comment',
          'Level1Semi = socks5, 203.0.113.72, 1080, username=u2, password=raw#pass ; trailing semicolon comment',
          '#!include sibling.conf # comment on include',
          '#!include deep/level2.conf',
          '#!include ../outside-blocked.conf',
        ].join('\n'),
        'utf8',
      );
      await fsp.writeFile(
        path.join(subDir, 'sibling.conf'),
        `SiblingNode = trojan, 203.0.113.73, 443, password=sibpass ; inline note\n`,
        'utf8',
      );
      await fsp.writeFile(
        path.join(deepDir, 'level2.conf'),
        `DeepNode = ss, 203.0.113.74, 8388, encrypt-method=aes-256-gcm, password=deeppass # deep comment\n`,
        'utf8',
      );
      // Included file attempting to include back to main.conf (entryFilePath cycle!)
      await fsp.writeFile(
        path.join(baseDir, 'back-to-main.conf'),
        `[Proxy]\nBackNode = http, 203.0.113.75, 8080\n#!include main.conf\n`,
        'utf8',
      );

      const mainContent = [
        '[Proxy]',
        'MainInline = http, 203.0.113.70, 8080, username=alice, password="sec#ret;1" # comment here',
        'NoEqualsLine password=SUPER_SECRET_LEAK_1',
        'MissingHost = http, username=bob, password=SUPER_SECRET_LEAK_2',
        '#!include sub/level1.conf',
        '#!include back-to-main.conf',
      ].join('\n');
      await fsp.writeFile(entryPath, mainContent, 'utf8');

      const res = parseSurgeConfig({
        sourceId: 'surge-nested',
        content: mainContent,
        baseDir,
        entryFilePath: entryPath,
      });

      const byName = new Map(res.nodes.map((n) => [n.name, n]));
      expect(byName.get('MainInline')?.outboundConfig).toEqual({
        username: 'alice',
        password: 'sec#ret;1',
      });
      expect(byName.get('Level1Node')?.outboundConfig).toEqual({
        username: 'l1',
        password: 'p#w ; inside',
      });
      expect(byName.get('Level1Semi')?.outboundConfig).toEqual({
        username: 'u2',
        password: 'raw#pass',
        udp: true,
      });
      expect(byName.has('SiblingNode')).toBe(true);
      expect(byName.has('DeepNode')).toBe(true);
      expect(byName.has('BackNode')).toBe(true);

      // Cycle back to entryFilePath MUST be caught and warned
      expect(res.warnings.some((w) => w.includes('cycle') && w.includes('main.conf'))).toBe(true);
      // Traversal inside nested include MUST remain blocked
      expect(res.warnings.some((w) => w.includes('traversal') || w.includes('..'))).toBe(true);
      // Malformed-line warnings MUST NEVER leak secrets
      const allWarnings = res.warnings.join('\n');
      expect(allWarnings).not.toContain('SUPER_SECRET_LEAK_1');
      expect(allWarnings).not.toContain('SUPER_SECRET_LEAK_2');

      // URI parser malformed-line warnings MUST ALSO NEVER leak credentials
      const badUris = [
        'trojan://TOP_SECRET_TROJAN_PW@broken-host-without-port',
        'socks5://admin:TOP_SECRET_SOCKS_PW@badhost:notaport#node',
        'not-a-uri-with-secret-UUID-11111111-2222-3333-4444-555555555555',
      ].join('\n');
      const uriRes = parseProxyContent({
        sourceId: 'bad-uris',
        sourceName: 'BadURIs',
        content: badUris,
      });
      expect(uriRes.nodes).toHaveLength(0);
      expect(uriRes.warnings.length).toBeGreaterThanOrEqual(3);
      const uriWarnings = uriRes.warnings.join('\n');
      expect(uriWarnings).not.toContain('TOP_SECRET_TROJAN_PW');
      expect(uriWarnings).not.toContain('TOP_SECRET_SOCKS_PW');
      expect(uriWarnings).not.toContain('11111111-2222-3333-4444-555555555555');
    });

    it('preserves positional credentials/SS-2022 keys ending in single =, validates SSH inline PEM private-key, and allows ..prefixed include filenames', async () => {
      const rootDir = await makeTempDir('claudedeck-surge-hardening-');
      const baseDir = path.join(rootDir, 'profiles');
      await fsp.mkdir(baseDir, { recursive: true });

      // Valid filename starting with ".." inside baseDir must NOT be falsely rejected
      await fsp.writeFile(
        path.join(baseDir, '..extra.conf'),
        `[Proxy]\nDotDotFileNode = http, 203.0.113.88, 8080\n`,
        'utf8',
      );

      const inlinePem =
        '-----BEGIN OPENSSH PRIVATE KEY-----\nMIIEowIBAAKCAQEAtEst\n-----END OPENSSH PRIVATE KEY-----';

      const surgeConf = [
        '[Proxy]',
        'HTTP-SingleEq = http, 203.0.113.80, 8080, my-user, my-secret-key=',
        'SS2022-Pos = ss, 203.0.113.81, 8388, 2022-blake3-aes-128-gcm, aB3_dE5-fG7=',
        'SS-UnderscoreEq = ss, 203.0.113.84, 8388, chacha20-ietf-poly1305, My_Pass=123',
        'SS-LowerSnakeEq = ss, 203.0.113.85, 8388, aes-256-gcm, my_pass-word=456, udp-relay=true',
        'SOCKS-EqPass = socks5, 203.0.113.86, 1080, user_1, my_secret=abc=def, tls=true',
        'HTTP-QuotedEq = http, 203.0.113.87, 8080, alice, "password=literal=val"',
        'SSH-BadPath = ssh, 203.0.113.82, 22, username=ops, private-key=/Users/victim/.ssh/id_ed25519',
        `SSH-InlinePem = ssh, 203.0.113.83, 22, username=ops, private-key="${inlinePem.replace(/\n/g, ' ')}"`,
        '#!include ..extra.conf',
      ].join('\n');

      const res = parseSurgeConfig({
        sourceId: 'surge-hardening',
        content: surgeConf,
        baseDir,
      });

      const byName = new Map(res.nodes.map((n) => [n.name, n]));
      expect(byName.get('HTTP-SingleEq')?.outboundConfig).toEqual({
        username: 'my-user',
        password: 'my-secret-key=',
      });
      expect(byName.get('SS2022-Pos')?.outboundConfig).toMatchObject({
        cipher: '2022-blake3-aes-128-gcm',
        password: 'aB3_dE5-fG7=',
      });
      expect(byName.get('SS-UnderscoreEq')?.outboundConfig).toMatchObject({
        cipher: 'chacha20-ietf-poly1305',
        password: 'My_Pass=123',
      });
      expect(byName.get('SS-LowerSnakeEq')?.outboundConfig).toMatchObject({
        cipher: 'aes-256-gcm',
        password: 'my_pass-word=456',
        udp: true,
      });
      expect(byName.get('SOCKS-EqPass')).toMatchObject({
        protocol: 'socks5',
        tls: true,
        outboundConfig: {
          username: 'user_1',
          password: 'my_secret=abc=def',
          udp: true,
        },
      });
      expect(byName.get('HTTP-QuotedEq')?.outboundConfig).toEqual({
        username: 'alice',
        password: 'password=literal=val',
      });
      expect(byName.get('SSH-BadPath')?.outboundConfig['private-key']).toBeUndefined();
      expect(res.warnings.some((w) => w.includes('private-key'))).toBe(true);
      expect(byName.get('SSH-InlinePem')?.outboundConfig['private-key']).toBe(
        inlinePem.replace(/\n/g, ' '),
      );
      expect(byName.has('DotDotFileNode')).toBe(true);
    });
  });

  describe('discoverLocalProxyClients & readDiscoveredProxyClientContent', () => {
    const sampleClashYaml = `
proxies:
  - name: "JP-Trojan"
    type: trojan
    server: 203.0.113.80
    port: 443
    password: "secret"
  - name: "US-SOCKS5"
    type: socks5
    server: 203.0.113.81
    port: 1080
`;

    const sampleSurgeConf = `
[General]
loglevel = notify

[Proxy]
Tokyo = ss, 203.0.113.90, 8388, encrypt-method=aes-256-gcm, password=tokyopass
`;

    it('discovers Clash Verge Rev, Mihomo Party, Clash Nyanpasu, ClashX/Meta, Surge, and FlClash (including encrypted age/FLEN) on macOS read-only', async () => {
      const fakeHome = await makeTempDir('claudedeck-home-darwin-');
      const appSupport = path.join(fakeHome, 'Library', 'Application Support');

      const filesToCreate: Array<{ rel: string; content: string | Buffer }> = [
        {
          rel: 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles/work.yaml',
          content: sampleClashYaml,
        },
        {
          // Non-proxy metadata YAML should be ignored cleanly
          rel: 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles/merge.yaml',
          content: 'prepend-rules:\n  - DOMAIN,example.com,DIRECT\n',
        },
        {
          rel: 'Library/Application Support/mihomo-party/profiles/party-main.yml',
          content: sampleClashYaml,
        },
        {
          rel: 'Library/Application Support/clash-nyanpasu/profiles/nyan.yaml',
          content: sampleClashYaml,
        },
        {
          rel: '.config/clash/clashx-default.yaml',
          content: sampleClashYaml,
        },
        {
          rel: '.config/clash/Country.mmdb',
          content: Buffer.from([0x00, 0x01, 0x02]),
        },
        {
          rel: '.config/clash.meta/meta-profile.yaml',
          content: sampleClashYaml,
        },
        {
          rel: 'Library/Application Support/Surge/Profiles/Office.conf',
          content: sampleSurgeConf,
        },
        {
          rel: 'Documents/Surge/Personal.conf',
          content: sampleSurgeConf,
        },
        {
          rel: 'Library/Application Support/com.follow.clash/profiles/plain-fl.yaml',
          content: sampleClashYaml,
        },
        {
          rel: 'Library/Application Support/com.follow.clash/profiles/encrypted-age.yaml',
          content: 'age-encryption.org/v1\n-> scrypt abcdef 18\nciphertextpayload\n',
        },
        {
          rel: 'Library/Application Support/com.follow.clash/profiles/encrypted-flen.yaml',
          content: Buffer.concat([Buffer.from('FLEN', 'ascii'), Buffer.from([0x01, 0x02, 0x03])]),
        },
      ];

      for (const item of filesToCreate) {
        const full = path.join(fakeHome, item.rel);
        await fsp.mkdir(path.dirname(full), { recursive: true });
        await fsp.writeFile(full, item.content);
      }

      const surgeFile = path.join(appSupport, 'Surge', 'Profiles', 'Office.conf');
      const mtimeBefore = fs.statSync(surgeFile).mtimeMs;

      const discovered = discoverLocalProxyClients({
        homeDir: fakeHome,
        platform: 'darwin',
      });

      // Second run must yield identical deterministic IDs
      const discoveredAgain = discoverLocalProxyClients({
        homeDir: fakeHome,
        platform: 'darwin',
      });
      expect(discoveredAgain).toEqual(discovered);

      // Original file untouched
      expect(fs.statSync(surgeFile).mtimeMs).toBe(mtimeBefore);

      // 10 valid/encrypted entries (merge.yaml and Country.mmdb ignored)
      expect(discovered).toHaveLength(10);

      const findByProfile = (name: string) => discovered.find((d) => d.profileName === name);

      expect(findByProfile('work')).toMatchObject({
        clientName: 'Clash Verge Rev',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
        reason: null,
      });
      expect(findByProfile('party-main')).toMatchObject({
        clientName: 'Mihomo Party',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
      });
      expect(findByProfile('nyan')).toMatchObject({
        clientName: 'Clash Nyanpasu',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
      });
      expect(findByProfile('clashx-default')).toMatchObject({
        clientName: 'ClashX',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
      });
      expect(findByProfile('meta-profile')).toMatchObject({
        clientName: 'ClashX Meta',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
      });
      expect(findByProfile('Office')).toMatchObject({
        clientName: 'Surge',
        format: 'surge-conf',
        importable: true,
        estimatedNodeCount: 1,
      });
      expect(findByProfile('Personal')).toMatchObject({
        clientName: 'Surge',
        format: 'surge-conf',
        importable: true,
        estimatedNodeCount: 1,
      });
      expect(findByProfile('plain-fl')).toMatchObject({
        clientName: 'FlClash',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
      });

      // Encrypted FlClash profiles MUST be marked encrypted-unsupported & importable: false
      const ageProfile = findByProfile('encrypted-age')!;
      expect(ageProfile).toMatchObject({
        clientName: 'FlClash',
        format: 'encrypted-unsupported',
        importable: false,
        estimatedNodeCount: 0,
      });
      expect(ageProfile.reason).toContain('age-encryption.org');

      const flenProfile = findByProfile('encrypted-flen')!;
      expect(flenProfile).toMatchObject({
        clientName: 'FlClash',
        format: 'encrypted-unsupported',
        importable: false,
        estimatedNodeCount: 0,
      });
      expect(flenProfile.reason).toContain('FLEN');

      // Reading valid discoveries succeeds; reading encrypted fails closed
      const readClash = readDiscoveredProxyClientContent(findByProfile('work')!);
      expect(readClash.format).toBe('clash-yaml');
      expect(readClash.content).toContain('JP-Trojan');

      const readSurge = readDiscoveredProxyClientContent(findByProfile('Office')!);
      expect(readSurge.format).toBe('surge-conf');
      expect(readSurge.content).toContain('Tokyo');

      expect(() => readDiscoveredProxyClientContent(ageProfile)).toThrow(/encrypted|not importable/i);
      expect(() => readDiscoveredProxyClientContent(flenProfile)).toThrow(/encrypted|not importable/i);

      // Even if caller forges importable=true on an encrypted file, readDiscoveredProxyClientContent refuses it
      const forgedAge: LocalProxyClientDiscovery = {
        ...ageProfile,
        format: 'clash-yaml',
        importable: true,
      };
      expect(() => readDiscoveredProxyClientContent(forgedAge)).toThrow(/encrypted/i);
    });

    it('discovers Linux and Windows local client paths cleanly', async () => {
      const linuxHome = await makeTempDir('claudedeck-home-linux-');
      const linuxVerge = path.join(
        linuxHome,
        '.local/share/io.github.clash-verge-rev.clash-verge-rev/profiles/linux-verge.yaml',
      );
      const linuxParty = path.join(linuxHome, '.config/mihomo-party/profiles/linux-party.yaml');
      const linuxNyan = path.join(linuxHome, '.config/clash-nyanpasu/profiles/linux-nyan.yaml');
      const linuxFlClash = path.join(
        linuxHome,
        '.local/share/com.follow.clash/profiles/linux-fl.yaml',
      );

      for (const p of [linuxVerge, linuxParty, linuxNyan]) {
        await fsp.mkdir(path.dirname(p), { recursive: true });
        await fsp.writeFile(p, sampleClashYaml, 'utf8');
      }
      await fsp.mkdir(path.dirname(linuxFlClash), { recursive: true });
      await fsp.writeFile(linuxFlClash, 'FLENencrypteddata', 'utf8');

      const linuxResults = discoverLocalProxyClients({ homeDir: linuxHome, platform: 'linux' });
      expect(linuxResults).toHaveLength(4);
      expect(linuxResults.find((r) => r.profileName === 'linux-verge')?.importable).toBe(true);
      expect(linuxResults.find((r) => r.profileName === 'linux-party')?.importable).toBe(true);
      expect(linuxResults.find((r) => r.profileName === 'linux-nyan')?.importable).toBe(true);
      expect(linuxResults.find((r) => r.profileName === 'linux-fl')).toMatchObject({
        format: 'encrypted-unsupported',
        importable: false,
      });

      const winHome = await makeTempDir('claudedeck-home-win32-');
      const winVerge = path.join(
        winHome,
        'AppData/Roaming/io.github.clash-verge-rev.clash-verge-rev/profiles/win-verge.yaml',
      );
      await fsp.mkdir(path.dirname(winVerge), { recursive: true });
      await fsp.writeFile(winVerge, sampleClashYaml, 'utf8');

      const winResults = discoverLocalProxyClients({ homeDir: winHome, platform: 'win32' });
      expect(winResults).toHaveLength(1);
      expect(winResults[0]).toMatchObject({
        clientName: 'Clash Verge Rev',
        profileName: 'win-verge',
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 2,
      });
    });

    it('enforces the 4 MiB file read cap in both discovery and readDiscoveredProxyClientContent', async () => {
      const fakeHome = await makeTempDir('claudedeck-home-cap-');
      const oversizedPath = path.join(
        fakeHome,
        '.config/clash/oversized.yaml',
      );
      await fsp.mkdir(path.dirname(oversizedPath), { recursive: true });
      const oversizedBuf = Buffer.alloc(MAX_LOCAL_DISCOVERY_FILE_BYTES + 1024, 'a');
      await fsp.writeFile(oversizedPath, oversizedBuf);

      const discovered = discoverLocalProxyClients({
        homeDir: fakeHome,
        platform: 'darwin',
      });
      expect(discovered).toHaveLength(1);
      expect(discovered[0]).toMatchObject({
        profileName: 'oversized',
        format: 'clash-yaml',
        importable: false,
        estimatedNodeCount: 0,
      });
      expect(discovered[0]!.reason).toMatch(/4 MiB/i);

      // Even if forged as importable, readDiscoveredProxyClientContent enforces the 4 MiB stat check
      expect(() =>
        readDiscoveredProxyClientContent({
          ...discovered[0]!,
          importable: true,
        }),
      ).toThrow(/4 MiB/i);
    });

    it('skips symlinks during local discovery and rejects symlinks via O_NOFOLLOW in readDiscoveredProxyClientContent', async () => {
      const fakeHome = await makeTempDir('claudedeck-home-symlink-');
      const outsideSecret = path.join(fakeHome, 'outside-secret.yaml');
      await fsp.writeFile(outsideSecret, sampleClashYaml, 'utf8');

      const clashDir = path.join(fakeHome, '.config', 'clash');
      await fsp.mkdir(clashDir, { recursive: true });
      const legitFile = path.join(clashDir, 'legit.yaml');
      await fsp.writeFile(legitFile, sampleClashYaml, 'utf8');

      // Symlink pointing outside AND symlink pointing inside the same directory
      const escapeLink = path.join(clashDir, 'escape-link.yaml');
      const internalLink = path.join(clashDir, 'internal-link.yaml');
      await fsp.symlink(outsideSecret, escapeLink);
      await fsp.symlink(legitFile, internalLink);

      const discovered = discoverLocalProxyClients({
        homeDir: fakeHome,
        platform: 'darwin',
      });
      expect(discovered).toHaveLength(1);
      expect(discovered[0]!.profileName).toBe('legit');

      // Simulate TOCTOU symlink swap after discovery: replace legit.yaml with symlink -> O_NOFOLLOW refuses!
      await fsp.unlink(legitFile);
      await fsp.symlink(outsideSecret, legitFile);
      expect(() => readDiscoveredProxyClientContent(discovered[0]!)).toThrow(/symbolic link/i);
    });

    it('redacts os.homedir() from error messages in readDiscoveredProxyClientContent', () => {
      const realHome = os.homedir();
      const missingInHome = path.join(realHome, '.config', 'clash', 'nonexistent-secret-12345.yaml');
      const fakeDiscovery: LocalProxyClientDiscovery = {
        id: 'local-redact-test',
        clientName: 'ClashX',
        profileName: 'nonexistent-secret-12345',
        configPath: missingInHome,
        format: 'clash-yaml',
        importable: true,
        estimatedNodeCount: 1,
        reason: null,
      };

      try {
        readDiscoveredProxyClientContent(fakeDiscovery);
        throw new Error('Expected readDiscoveredProxyClientContent to throw');
      } catch (err) {
        const msg = (err as Error).message;
        expect(msg).not.toContain(realHome);
        expect(msg).toContain('<HOME>');
      }
    });
  });

  describe('getMihomoInstallInfo', () => {
    it('maps all target platforms and architectures to exact Mihomo release assets, paths, and brew commands', () => {
      const workDir = '/tmp/claudedeck-mihomo-work';

      expect(
        getMihomoInstallInfo({
          workDir,
          binaryPath: null,
          platform: 'darwin',
          arch: 'arm64',
        }),
      ).toEqual({
        installed: false,
        binaryPath: null,
        platform: 'darwin',
        arch: 'arm64',
        recommendedAssetName: 'mihomo-darwin-arm64.gz',
        recommendedReleaseUrl: MIHOMO_RELEASES_URL,
        targetInstallPath: path.join(workDir, 'bin', 'mihomo'),
        brewCommand: 'brew install mihomo',
      });

      expect(
        getMihomoInstallInfo({
          workDir,
          binaryPath: '/opt/homebrew/bin/mihomo',
          platform: 'darwin',
          arch: 'x64',
        }),
      ).toEqual({
        installed: true,
        binaryPath: '/opt/homebrew/bin/mihomo',
        platform: 'darwin',
        arch: 'x64',
        recommendedAssetName: 'mihomo-darwin-amd64-compatible.gz',
        recommendedReleaseUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest',
        targetInstallPath: path.join(workDir, 'bin', 'mihomo'),
        brewCommand: 'brew install mihomo',
      });

      expect(
        getMihomoInstallInfo({
          workDir,
          binaryPath: null,
          platform: 'linux',
          arch: 'x64',
        }),
      ).toEqual({
        installed: false,
        binaryPath: null,
        platform: 'linux',
        arch: 'x64',
        recommendedAssetName: 'mihomo-linux-amd64-compatible.gz',
        recommendedReleaseUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest',
        targetInstallPath: path.join(workDir, 'bin', 'mihomo'),
        brewCommand: null,
      });

      expect(
        getMihomoInstallInfo({
          workDir,
          binaryPath: null,
          platform: 'linux',
          arch: 'arm64',
        }),
      ).toEqual({
        installed: false,
        binaryPath: null,
        platform: 'linux',
        arch: 'arm64',
        recommendedAssetName: 'mihomo-linux-arm64.gz',
        recommendedReleaseUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest',
        targetInstallPath: path.join(workDir, 'bin', 'mihomo'),
        brewCommand: null,
      });

      expect(
        getMihomoInstallInfo({
          workDir,
          binaryPath: null,
          platform: 'win32',
          arch: 'x64',
        }),
      ).toEqual({
        installed: false,
        binaryPath: null,
        platform: 'win32',
        arch: 'x64',
        recommendedAssetName: 'mihomo-windows-amd64-compatible.zip',
        recommendedReleaseUrl: 'https://github.com/MetaCubeX/mihomo/releases/latest',
        targetInstallPath: path.join(workDir, 'bin', 'mihomo.exe'),
        brewCommand: null,
      });
    });

    it('auto-detects an executable installed at targetInstallPath when binaryPath is omitted', async () => {
      const workDir = await makeTempDir('claudedeck-mihomo-bin-');
      const binDir = path.join(workDir, 'bin');
      const binPath = path.join(binDir, 'mihomo');
      await fsp.mkdir(binDir, { recursive: true });
      await fsp.writeFile(binPath, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

      const detected = getMihomoInstallInfo({
        workDir,
        platform: 'darwin',
        arch: 'arm64',
      });
      expect(detected.installed).toBe(true);
      expect(detected.binaryPath).toBe(binPath);
    });
  });
});
