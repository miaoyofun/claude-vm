import { execFileSync } from 'node:child_process';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import YAML from 'yaml';
import {
  ProxyNodeSchema,
  isSelfReferentialProxyLoopback,
  type ProxyNode,
} from '@claudedeck/shared';
import { afterEach, describe, expect, it } from 'vitest';
import {
  MihomoSidecarManager,
  PRIVATE_IP_REJECT_GUARD_RULES,
  classifyIpReputation,
  clearServiceReachabilityCache,
  compileMihomoConfig,
  createManualProxyNode,
  extractGeoPayload,
  matchesDomainSuffix,
  parseProxyContent,
  parseSubscriptionUserinfoHeader,
  probeServiceReachabilityMatrix,
  reconcileRefreshedSourceNodes,
  selectSafeSameTzStandbyNodes,
  verifyExitThroughProxy,
  verifyProxyEgress,
} from './index.js';

async function getFreeLocalPort(): Promise<number> {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const candidateHint = attempt === 0 ? 0 : 40000 + Math.floor(Math.random() * 20000);
    const port = await new Promise<number>((resolve) => {
      const srv = net.createServer();
      srv.once('error', () => resolve(0));
      srv.listen(candidateHint, '127.0.0.1', () => {
        const addr = srv.address();
        const bound = typeof addr === 'object' && addr !== null ? addr.port : 0;
        srv.close(() => {
          if (bound <= 0) {
            resolve(0);
            return;
          }
          // Also verify UDP exclusive bind availability (Windows Hyper-V/WinNAT excludes separate UDP port ranges).
          const udpProbe = dgram.createSocket('udp4');
          udpProbe.once('error', () => {
            try {
              udpProbe.close();
            } catch {
              // ignore
            }
            resolve(0);
          });
          udpProbe.bind({ port: bound, address: '127.0.0.1', exclusive: true }, () => {
            udpProbe.close(() => resolve(bound));
          });
        });
      });
    });
    if (port > 0 && !isSelfReferentialProxyLoopback('127.0.0.1', port)) {
      return port;
    }
  }
  throw new Error('Failed to allocate non-reserved loopback port for test');
}

function makeVerifiedNode(
  overrides: Partial<ProxyNode> & Pick<ProxyNode, 'id' | 'name' | 'protocol' | 'server' | 'port'>,
): ProxyNode {
  const base = createManualProxyNode(overrides.sourceId ?? 'src-1', {
    name: overrides.name,
    protocol:
      overrides.protocol === 'socks5' ||
      overrides.protocol === 'http' ||
      overrides.protocol === 'trojan' ||
      overrides.protocol === 'vless' ||
      overrides.protocol === 'vmess' ||
      overrides.protocol === 'ss' ||
      overrides.protocol === 'hysteria2' ||
      overrides.protocol === 'tuic'
        ? overrides.protocol
        : 'socks5',
    server: overrides.server,
    port: overrides.port,
    tls: overrides.tls ?? false,
    ...(overrides.protocol === 'trojan' ||
    overrides.protocol === 'ss' ||
    overrides.protocol === 'hysteria2'
      ? { password: 'secret-password' }
      : {}),
    ...(overrides.protocol === 'ss' ? { cipher: 'aes-256-gcm' } : {}),
    ...(overrides.protocol === 'vless' ||
    overrides.protocol === 'vmess' ||
    overrides.protocol === 'tuic'
      ? { username: '11111111-2222-4333-8444-555555555555', password: 'pw' }
      : {}),
  });
  return ProxyNodeSchema.parse({
    ...base,
    ...overrides,
  });
}

describe('Wave 1B: DoH Hijack, Safe SOCKS5 UDP, Same-TZ Failover, Circuit-Breaker & Subscription Helper', () => {
  const tempDirs: string[] = [];
  const sidecars: MihomoSidecarManager[] = [];
  const servers: Array<net.Server | http.Server> = [];

  afterEach(async () => {
    clearServiceReachabilityCache();
    while (sidecars.length > 0) {
      const sc = sidecars.pop()!;
      await sc.stop().catch(() => {});
    }
    while (servers.length > 0) {
      const srv = servers.pop()!;
      await new Promise<void>((resolve) => {
        if ('closeAllConnections' in srv && typeof srv.closeAllConnections === 'function') {
          srv.closeAllConnections();
        }
        srv.close(() => resolve());
      });
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  });

  describe('SOCKS5 opt-in UDP & Encrypted DoH DNS hijack', () => {
    it('sets udp=false on socks5 unless outboundConfig.udp === true while keeping native UDP protocols udp=true', () => {
      const socksDefault = makeVerifiedNode({
        id: 'n-socks-default',
        name: 'Resi-SOCKS5-Default',
        protocol: 'socks5',
        server: '198.51.100.10',
        port: 1080,
        outboundConfig: {},
      });
      const socksExplicitFalse = makeVerifiedNode({
        id: 'n-socks-false',
        name: 'Resi-SOCKS5-False',
        protocol: 'socks5',
        server: '198.51.100.14',
        port: 1080,
        outboundConfig: { udp: false },
      });
      const socksOptIn = makeVerifiedNode({
        id: 'n-socks-udp',
        name: 'Resi-SOCKS5-OptInUDP',
        protocol: 'socks5',
        server: '198.51.100.11',
        port: 1080,
        outboundConfig: { udp: true },
      });
      const vlessNode = makeVerifiedNode({
        id: 'n-vless',
        name: 'VLESS-Native-UDP',
        protocol: 'vless',
        server: '198.51.100.12',
        port: 443,
        tls: true,
      });
      const hy2Node = makeVerifiedNode({
        id: 'n-hy2',
        name: 'Hy2-Native-UDP',
        protocol: 'hysteria2',
        server: '198.51.100.13',
        port: 443,
        tls: true,
      });

      const compiled = compileMihomoConfig({
        nodes: [socksDefault, socksExplicitFalse, socksOptIn, vlessNode, hy2Node],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-vless',
            binding: {
              mode: 'node',
              targetId: vlessNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24200,
              dedicatedDnsPort: 34200,
            },
          },
        ],
      });

      const doc = YAML.parse(compiled.yaml) as Record<string, unknown>;
      const proxies = doc.proxies as Array<Record<string, unknown>>;
      expect(proxies.find((p) => p.name === 'Resi-SOCKS5-Default')?.udp).toBe(false);
      expect(proxies.find((p) => p.name === 'Resi-SOCKS5-False')?.udp).toBe(false);
      expect(proxies.find((p) => p.name === 'Resi-SOCKS5-OptInUDP')?.udp).toBe(true);
      expect(proxies.find((p) => p.name === 'VLESS-Native-UDP')?.udp).toBe(true);
      expect(proxies.find((p) => p.name === 'Hy2-Native-UDP')?.udp).toBe(true);
      expect(proxies).toContainEqual({ name: '__dns-hijack__', type: 'dns' });

      const dns = doc.dns as Record<string, unknown>;
      expect(dns.ipv6).toBe(false);
      expect(dns['respect-rules']).toBe(true);
      expect(dns['fallback-filter']).toEqual({ geoip: false });
      expect(dns.nameserver).toEqual([
        'https://1.1.1.1/dns-query#VLESS-Native-UDP',
        'https://8.8.8.8/dns-query#VLESS-Native-UDP',
      ]);

      const listeners = doc.listeners as Array<Record<string, unknown>>;
      const dnsListener = listeners.find((l) => l.name === 'dns-prof-vle');
      expect(dnsListener).toMatchObject({
        type: 'tunnel',
        port: 34200,
        proxy: '__dns-hijack__',
      });
    });
  });

  describe('selectSafeSameTzStandbyNodes & fg-<profileId> failover compilation', () => {
    const primaryLa = makeVerifiedNode({
      id: 'node-la-primary',
      name: 'US-LA-Primary',
      protocol: 'vless',
      server: '198.51.100.1',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.1',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyLaValid1 = makeVerifiedNode({
      id: 'node-la-standby-1',
      name: 'US-LA-Standby-1',
      protocol: 'trojan',
      server: '198.51.100.2',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.2',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyLaValid2 = makeVerifiedNode({
      id: 'node-la-standby-2',
      name: 'US-LA-Standby-2',
      protocol: 'socks5',
      server: '198.51.100.3',
      port: 1080,
      verifiedExitIp: '198.51.100.3',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbySameEndpointAsPrimary = makeVerifiedNode({
      id: 'node-la-dup-endpoint',
      name: 'US-LA-SameHostPort',
      protocol: 'trojan',
      server: '198.51.100.1',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.1',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyCrossTzNy = makeVerifiedNode({
      id: 'node-ny-cross-tz',
      name: 'US-NY-CrossTZ',
      protocol: 'vless',
      server: '198.51.100.4',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.4',
      verifiedCountryCode: 'US',
      verifiedTimezone: 'America/New_York',
    });
    const standbyCrossCountryVancouver = makeVerifiedNode({
      id: 'node-ca-vancouver',
      name: 'CA-Vancouver',
      protocol: 'vless',
      server: '198.51.100.5',
      port: 443,
      tls: true,
      verifiedExitIp: '198.51.100.5',
      verifiedCountryCode: 'CA',
      verifiedTimezone: 'America/Los_Angeles',
    });
    const standbyUnverified = makeVerifiedNode({
      id: 'node-unverified',
      name: 'US-LA-Unverified',
      protocol: 'vless',
      server: '198.51.100.6',
      port: 443,
      tls: true,
      verifiedExitIp: null,
      verifiedCountryCode: null,
      verifiedTimezone: null,
    });

    const allNodes = [
      primaryLa,
      standbyLaValid1,
      standbyLaValid2,
      standbySameEndpointAsPrimary,
      standbyCrossTzNy,
      standbyCrossCountryVancouver,
      standbyUnverified,
    ];
    const nodesById = new Map(allNodes.map((n) => [n.id, n]));

    it('fails closed and rejects all standbys when primaryCountryCode or primaryTimezone is missing', () => {
      const missingCountry = selectSafeSameTzStandbyNodes({
        primaryNodeId: primaryLa.id,
        primaryCountryCode: null,
        primaryTimezone: 'America/Los_Angeles',
        candidateNodeIds: [standbyLaValid1.id, standbyLaValid2.id],
        nodesById,
      });
      expect(missingCountry.acceptedNodes).toEqual([]);
      expect(missingCountry.rejected).toHaveLength(2);

      const missingTz = selectSafeSameTzStandbyNodes({
        primaryNodeId: primaryLa.id,
        primaryCountryCode: 'US',
        primaryTimezone: null,
        candidateNodeIds: [standbyLaValid1.id],
        nodesById,
      });
      expect(missingTz.acceptedNodes).toEqual([]);
      expect(missingTz.rejected).toHaveLength(1);
    });

    it('rejects cross-TZ, cross-country, unverified, missing, primary-self, and duplicate server:port standbys', () => {
      const res = selectSafeSameTzStandbyNodes({
        primaryNodeId: primaryLa.id,
        primaryCountryCode: 'US',
        primaryTimezone: 'America/Los_Angeles',
        candidateNodeIds: [
          primaryLa.id,
          'missing-id',
          standbySameEndpointAsPrimary.id,
          standbyCrossTzNy.id,
          standbyCrossCountryVancouver.id,
          standbyUnverified.id,
          standbyLaValid1.id,
          standbyLaValid1.id, // duplicate ID
          standbyLaValid2.id,
        ],
        nodesById,
      });

      expect(res.acceptedNodes.map((n) => n.id)).toEqual([
        standbyLaValid1.id,
        standbyLaValid2.id,
      ]);
      const rejectedIds = res.rejected.map((r) => r.nodeId);
      expect(rejectedIds).toEqual([
        primaryLa.id,
        'missing-id',
        standbySameEndpointAsPrimary.id,
        standbyCrossTzNy.id,
        standbyCrossCountryVancouver.id,
        standbyUnverified.id,
        standbyLaValid1.id,
      ]);
    });

    it('emits fg-<profileId> fallback group and wires mixed listener + DoH #<target> only when >=1 safe standby passes', () => {
      const adversarialNode = makeVerifiedNode({
        id: 'node-squatter',
        name: 'fg-prof-la-01', // attempts to squat on failover group name
        protocol: 'socks5',
        server: '198.51.100.99',
        port: 1080,
      });

      const compiled = compileMihomoConfig({
        nodes: [...allNodes, adversarialNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-la-01',
            enableSameTzFailover: true,
            standbyNodeIds: [
              standbyCrossTzNy.id,
              standbyUnverified.id,
              standbyLaValid1.id,
              standbyLaValid2.id,
            ],
            primaryVerifiedCountryCode: 'US',
            primaryVerifiedTimezone: 'America/Los_Angeles',
            binding: {
              mode: 'node',
              targetId: primaryLa.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24210,
              dedicatedDnsPort: 34210,
            },
          },
        ],
      });

      expect(compiled.warnings).toHaveLength(2);
      const doc = YAML.parse(compiled.yaml) as Record<string, unknown>;
      expect(doc['proxy-groups']).toEqual([
        {
          name: 'fg-prof-la-01',
          type: 'fallback',
          proxies: ['US-LA-Primary', 'US-LA-Standby-1', 'US-LA-Standby-2'],
          url: 'https://cp.cloudflare.com/generate_204',
          interval: 60,
          lazy: false,
        },
      ]);

      const listeners = doc.listeners as Array<Record<string, unknown>>;
      expect(listeners.find((l) => l.type === 'mixed')?.proxy).toBe('fg-prof-la-01');
      expect(listeners.find((l) => l.type === 'tunnel')?.proxy).toBe('__dns-hijack__');
      expect((doc.dns as Record<string, unknown>).nameserver).toEqual([
        'https://1.1.1.1/dns-query#fg-prof-la-01',
        'https://8.8.8.8/dns-query#fg-prof-la-01',
      ]);

      // When all standbys are rejected (e.g. cross-TZ / unverified), do NOT emit fg-<profileId>
      const noSafeStandby = compileMihomoConfig({
        nodes: allNodes,
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-la-02',
            binding: {
              mode: 'node',
              targetId: primaryLa.id,
              expectedCountryCode: 'US',
              enableSameTzFailover: true,
              standbyNodeIds: [standbyCrossTzNy.id, standbyUnverified.id],
              dedicatedMixedPort: 24211,
              dedicatedDnsPort: 34211,
            },
          },
        ],
      });
      const noSafeDoc = YAML.parse(noSafeStandby.yaml) as Record<string, unknown>;
      expect(noSafeDoc['proxy-groups']).toBeUndefined();
      expect(
        (noSafeDoc.listeners as Array<Record<string, unknown>>).find((l) => l.type === 'mixed')
          ?.proxy,
      ).toBe('US-LA-Primary');
    });
  });

  describe('MihomoSidecarManager.closeActiveConnections circuit-breaker', () => {
    it('returns { closedCount: 0 } safely without throwing when sidecar is stopped', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-cb-stopped-'));
      tempDirs.push(workDir);
      const sidecar = new MihomoSidecarManager({ workDir, binaryPath: '' });
      sidecars.push(sidecar);

      await expect(sidecar.closeActiveConnections()).resolves.toEqual({ closedCount: 0 });
      await expect(sidecar.closeActiveConnections('prof-missing')).resolves.toEqual({
        closedCount: 0,
      });
    });

    it.skipIf(process.platform === 'win32')(
      'severs connections via DELETE /connections with Bearer secret on dedicated Mihomo controller and enforces 1500ms timeout',
      async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-cb-mihomo-'));
      tempDirs.push(workDir);
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeBin = path.join(binDir, 'mihomo');

      const mixedA = await getFreeLocalPort();
      const dnsA = await getFreeLocalPort();
      const mixedB = await getFreeLocalPort();
      const dnsB = await getFreeLocalPort();
      const mixedSlow = await getFreeLocalPort();
      const dnsSlow = await getFreeLocalPort();

      const fakeMihomoScript = `#!${process.execPath}
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');

const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath ? fs.readFileSync(cfgPath, 'utf8') : '';

const ports = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)]
  .map((m) => Number(m[1]))
  .filter((p) => p >= 1024);
const startProxyListeners = () => {
  for (const p of ports) {
    const srv = net.createServer((s) => s.end());
    srv.listen(p, '127.0.0.1');
  }
};

const ctrlMatch = /^external-controller:\\s*['"]?127\\.0\\.0\\.1:(\\d+)['"]?\\s*$/m.exec(content);
const secretMatch = /^secret:\\s*(.+)\\s*$/m.exec(content);
const isSlowProfile = ports.includes(${mixedSlow});

if (ctrlMatch) {
  const ctrlPort = Number(ctrlMatch[1]);
  const expectedSecret = secretMatch ? secretMatch[1].trim().replace(/^['"]|['"]$/g, '') : '';
  let activeConns = ports.includes(${mixedA})
    ? [{ id: 'c1' }, { id: 'c2' }, { id: 'c3' }]
    : [{ id: 'b1' }, { id: 'b2' }];

  const ctrlSrv = http.createServer((req, res) => {
    if (expectedSecret && req.headers.authorization !== 'Bearer ' + expectedSecret) {
      res.writeHead(401);
      res.end('Unauthorized');
      return;
    }
    if (isSlowProfile) {
      setTimeout(() => {
        res.writeHead(204);
        res.end();
      }, 4000);
      return;
    }
    if (req.url === '/connections' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ connections: activeConns }));
      return;
    }
    if (req.url === '/connections' && req.method === 'DELETE') {
      activeConns = [];
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(404);
    res.end();
  });
  ctrlSrv.listen(ctrlPort, '127.0.0.1', () => {
    startProxyListeners();
  });
} else {
  startProxyListeners();
}

setInterval(() => {}, 10000);
`;
      await fsp.writeFile(fakeBin, fakeMihomoScript, { mode: 0o755 });
      await fsp.chmod(fakeBin, 0o755);

      const node = makeVerifiedNode({
        id: 'node-cb-1',
        name: 'CB-Node',
        protocol: 'trojan',
        server: '198.51.100.55',
        port: 443,
        tls: true,
      });

      const sidecar = new MihomoSidecarManager({ workDir });
      sidecars.push(sidecar);

      const applied = await sidecar.applyConfig({
        nodes: [node],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-alpha',
            binding: {
              mode: 'node',
              targetId: node.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedA,
              dedicatedDnsPort: dnsA,
            },
          },
          {
            profileId: 'prof-beta',
            binding: {
              mode: 'node',
              targetId: node.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedB,
              dedicatedDnsPort: dnsB,
            },
          },
          {
            profileId: 'prof-slow',
            binding: {
              mode: 'node',
              targetId: node.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: mixedSlow,
              dedicatedDnsPort: dnsSlow,
            },
          },
        ],
      });
      expect(applied.running).toBe(true);

      // Scoped to prof-alpha: closes only prof-alpha's 3 active connections
      const alphaRes = await sidecar.closeActiveConnections('prof-alpha');
      expect(alphaRes).toEqual({ closedCount: 3 });

      // Calling again on prof-alpha now sees 0 connections
      const alphaSecond = await sidecar.closeActiveConnections('prof-alpha');
      expect(alphaSecond).toEqual({ closedCount: 0 });

      // prof-beta still had its 2 connections untouched
      const betaRes = await sidecar.closeActiveConnections('prof-beta');
      expect(betaRes).toEqual({ closedCount: 2 });

      // prof-slow times out via AbortSignal.timeout(1500) cleanly without throwing
      const startMs = Date.now();
      const slowRes = await sidecar.closeActiveConnections('prof-slow');
      const elapsedMs = Date.now() - startMs;
      expect(slowRes).toEqual({ closedCount: 0 });
      expect(elapsedMs).toBeLessThan(2600);
    });

    it('severs open sockets immediately on JS fallback bridge without stopping the listener', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-cb-fallback-'));
      tempDirs.push(workDir);

      // Upstream HTTP CONNECT proxy + long-lived SSE-style target server
      const targetServer = net.createServer((sock) => {
        sock.write('HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: ping\n\n');
      });
      servers.push(targetServer);
      const targetPort = await new Promise<number>((resolve) => {
        targetServer.listen(0, '127.0.0.1', () => {
          resolve((targetServer.address() as net.AddressInfo).port);
        });
      });

      const upstreamProxy = http.createServer();
      upstreamProxy.on('connect', (req, clientSock) => {
        const [, portStr] = (req.url ?? '').split(':');
        const upstream = net.connect(Number(portStr), '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          upstream.pipe(clientSock);
          clientSock.pipe(upstream);
        });
        upstream.on('error', () => clientSock.destroy());
        clientSock.on('error', () => upstream.destroy());
      });
      servers.push(upstreamProxy);
      const freeUpstreamPort = await getFreeLocalPort();
      const upstreamPort = await new Promise<number>((resolve, reject) => {
        upstreamProxy.once('error', reject);
        upstreamProxy.listen(freeUpstreamPort, '127.0.0.1', () => {
          resolve((upstreamProxy.address() as net.AddressInfo).port);
        });
      });

      const mixedPort = await getFreeLocalPort();
      const dnsPort = await getFreeLocalPort();
      const proxyNode = makeVerifiedNode({
        id: 'node-fb-http',
        name: 'Fallback-HTTP',
        protocol: 'http',
        server: '127.0.0.1',
        port: upstreamPort,
      });

      const sidecar = new MihomoSidecarManager({ workDir, binaryPath: '' });
      sidecars.push(sidecar);

      await sidecar.applyConfig({
        nodes: [proxyNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-fb-1',
            binding: {
              mode: 'node',
              targetId: proxyNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedPort,
              dedicatedDnsPort: dnsPort,
            },
          },
        ],
      });

      const clientSocket = net.connect(mixedPort, '127.0.0.1');
      const closedPromise = new Promise<void>((resolve) => {
        clientSocket.once('close', () => resolve());
      });

      await new Promise<void>((resolve, reject) => {
        let buf = '';
        clientSocket.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('data: ping')) {
            resolve();
          }
        });
        clientSocket.once('error', reject);
        clientSocket.write(
          `CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n\r\n`,
        );
      });

      const result = await sidecar.closeActiveConnections('prof-fb-1');
      expect(result.closedCount).toBe(1);
      await closedPromise;
      expect(sidecar.isRunning()).toBe(true);
    });
  });

  describe('parseSubscriptionUserinfoHeader & reconcileRefreshedSourceNodes', () => {
    it('parses standard Clash/SIP008 Subscription-Userinfo headers safely across edge cases', () => {
      expect(parseSubscriptionUserinfoHeader(null)).toBeNull();
      expect(parseSubscriptionUserinfoHeader(undefined)).toBeNull();
      expect(parseSubscriptionUserinfoHeader('   ')).toBeNull();
      expect(parseSubscriptionUserinfoHeader('foo=bar; upload=-5; total=abc')).toBeNull();
      expect(parseSubscriptionUserinfoHeader('expire=0')).toBeNull();

      const standard = parseSubscriptionUserinfoHeader(
        'upload=1234; download=5678; total=107374182400; expire=1798761600',
      );
      expect(standard).toEqual({
        uploadBytes: 1234,
        downloadBytes: 5678,
        totalBytes: 107374182400,
        expireAt: new Date(1798761600 * 1000).toISOString(),
      });

      const mixedCaseAndMs = parseSubscriptionUserinfoHeader(
        'Subscription-Userinfo: UPLOAD=10.9; Download=20; extra=ignored; EXPIRE=1798761600000',
      );
      expect(mixedCaseAndMs).toEqual({
        uploadBytes: 10,
        downloadBytes: 20,
        totalBytes: null,
        expireAt: new Date(1798761600000).toISOString(),
      });

      const lifetimePlan = parseSubscriptionUserinfoHeader(
        'upload=0; download=4096; total=53687091200; expire=0',
      );
      expect(lifetimePlan).toEqual({
        uploadBytes: 0,
        downloadBytes: 4096,
        totalBytes: 53687091200,
        expireAt: null,
      });
    });

    it('preserves IDs + verified geo in Pass 1 and remaps rotated hostname/port slots in Pass 2 while clearing stale verified geo', () => {
      const sourceId = 'sub-airport-1';
      const initialParsed = parseProxyContent({
        sourceId,
        sourceName: 'Airport 1',
        content: [
          'trojan://pw1@la-01.airport.example:443?sni=la-01.airport.example#US-LosAngeles-01',
          'trojan://pw2@ny-01.airport.example:443?sni=ny-01.airport.example#US-NewYork-01',
          'trojan://pw3@de-01.airport.example:443?sni=de-01.airport.example#DE-Frankfurt-01',
        ].join('\n'),
      }).nodes;

      // Simulate stored existing nodes with stable IDs, secretRefIds, latencies, and verified geo
      const existingNodes: ProxyNode[] = [
        {
          ...initialParsed[0]!,
          id: 'stable-slot-la-01',
          outboundConfig: {}, // credentials stripped into keychain
          secretRefId: 'sec-la-01',
          latencyMs: 42,
          verifiedExitIp: '198.51.100.101',
          verifiedCountryCode: 'US',
          verifiedTimezone: 'America/Los_Angeles',
        },
        {
          ...initialParsed[1]!,
          id: 'stable-slot-ny-01',
          outboundConfig: {},
          secretRefId: 'sec-ny-01',
          latencyMs: 68,
          verifiedExitIp: '198.51.100.102',
          verifiedCountryCode: 'US',
          verifiedTimezone: 'America/New_York',
        },
        {
          ...initialParsed[2]!,
          id: 'stable-slot-de-01',
          outboundConfig: {},
          secretRefId: 'sec-de-01',
          latencyMs: 120,
          verifiedExitIp: '198.51.100.103',
          verifiedCountryCode: 'DE',
          verifiedTimezone: 'Europe/Berlin',
        },
      ];

      // Refresh payload:
      // - US-NewYork-01 keeps same server:port (Pass 1 match -> keeps id + latencyMs + verified*)
      // - US-LosAngeles-01 rotates server & port to la-02.airport.example:8443 (Pass 2 match -> keeps id, resets latencyMs + verified*)
      // - DE-Frankfurt-01 removed
      // - JP-Tokyo-01 newly added
      const refreshedIncoming = parseProxyContent({
        sourceId,
        sourceName: 'Airport 1',
        content: [
          'trojan://pw1-rotated@la-02.airport.example:8443?sni=la-02.airport.example#  US-LosAngeles-01  ',
          'trojan://pw2@ny-01.airport.example:443?sni=ny-01.airport.example#US-NewYork-01',
          'trojan://pw4@jp-01.airport.example:443?sni=jp-01.airport.example#JP-Tokyo-01',
        ].join('\n'),
      }).nodes;

      const reconciled = reconcileRefreshedSourceNodes({
        sourceId,
        existingSourceNodes: existingNodes,
        incomingParsedNodes: refreshedIncoming,
      });

      expect(reconciled.updatedCount).toBe(1);
      expect(reconciled.remappedSlotCount).toBe(1);
      expect(reconciled.addedCount).toBe(1);
      expect(reconciled.removedCount).toBe(1);
      expect(reconciled.mergedNodes).toHaveLength(3);

      const mergedLa = reconciled.mergedNodes[0]!;
      expect(mergedLa.id).toBe('stable-slot-la-01');
      expect(mergedLa.server).toBe('la-02.airport.example');
      expect(mergedLa.port).toBe(8443);
      expect(mergedLa.secretRefId).toBe('sec-la-01');
      expect(mergedLa.outboundConfig.password).toBe('pw1-rotated');
      expect(mergedLa.latencyMs).toBeNull();
      expect(mergedLa.verifiedExitIp).toBeNull();
      expect(mergedLa.verifiedCountryCode).toBeNull();
      expect(mergedLa.verifiedTimezone).toBeNull();

      const mergedNy = reconciled.mergedNodes[1]!;
      expect(mergedNy.id).toBe('stable-slot-ny-01');
      expect(mergedNy.secretRefId).toBe('sec-ny-01');
      expect(mergedNy.latencyMs).toBe(68);
      expect(mergedNy.verifiedExitIp).toBe('198.51.100.102');
      expect(mergedNy.verifiedCountryCode).toBe('US');
      expect(mergedNy.verifiedTimezone).toBe('America/New_York');

      const mergedJp = reconciled.mergedNodes[2]!;
      expect(mergedJp.server).toBe('jp-01.airport.example');
      expect(mergedJp.verifiedExitIp).toBeNull();
    });

    it('refuses ambiguous Pass 2 slot remapping when multiple rotated nodes share the same name', () => {
      const sourceId = 'sub-dup-names';
      const existingNodes: ProxyNode[] = [
        makeVerifiedNode({
          id: 'dup-old-1',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.1',
          port: 1080,
        }),
        makeVerifiedNode({
          id: 'dup-old-2',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.2',
          port: 1080,
        }),
      ];
      const incomingNodes: ProxyNode[] = [
        makeVerifiedNode({
          id: 'dup-new-1',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.10',
          port: 1080,
        }),
        makeVerifiedNode({
          id: 'dup-new-2',
          sourceId,
          name: 'Auto-US',
          protocol: 'socks5',
          server: '198.51.100.11',
          port: 1080,
        }),
      ];

      const res = reconcileRefreshedSourceNodes({
        sourceId,
        existingSourceNodes: existingNodes,
        incomingParsedNodes: incomingNodes,
      });

      expect(res.remappedSlotCount).toBe(0);
      expect(res.updatedCount).toBe(0);
      expect(res.addedCount).toBe(2);
      expect(res.removedCount).toBe(2);
      expect(res.mergedNodes.map((n) => n.id)).toEqual(['dup-new-1', 'dup-new-2']);
    });
  });

  describe('Cold-start orphaned Mihomo process reaping', () => {
    it('reaps orphaned Mihomo processes from previous crashed/killed app sessions (with or without mihomo.pid) while still rejecting genuine foreign listeners', async () => {
      if (process.platform === 'win32') {
        return;
      }

      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-orphan-reap-'));
      const binDir = path.join(workDir, 'bin');
      await fsp.mkdir(binDir, { recursive: true });
      const fakeBin = path.join(binDir, 'mihomo');

      const fakeMihomoScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath && fs.existsSync(cfgPath) ? fs.readFileSync(cfgPath, 'utf8') : '';
const ports = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)]
  .map((m) => Number(m[1]))
  .filter((p) => p >= 1024);
for (const p of ports) {
  const srv = net.createServer((s) => s.end());
  srv.listen(p, '127.0.0.1');
}
setInterval(() => {}, 10000);
`;
      await fsp.writeFile(fakeBin, fakeMihomoScript, { mode: 0o755 });
      await fsp.chmod(fakeBin, 0o755);

      const mixedPort = await getFreeLocalPort();
      const dnsPort = await getFreeLocalPort();
      const node = makeVerifiedNode({
        id: 'node-orphan-1',
        name: 'Orphan-Node',
        protocol: 'trojan',
        server: '198.51.100.88',
        port: 443,
        tls: true,
      });

      let orphanPid: number | null = null;
      let session2: MihomoSidecarManager | null = null;

      try {
        const session1 = new MihomoSidecarManager({ workDir });
        await session1.applyConfig({
          nodes: [node],
          chains: [],
          profileBindings: [
            {
              profileId: '22ac045e-84b0-4000-8000-000000024100',
              binding: {
                mode: 'node',
                targetId: node.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: mixedPort,
                dedicatedDnsPort: dnsPort,
              },
            },
          ],
        });
        orphanPid = session1.getPid();
        expect(orphanPid).toBeTypeOf('number');
        await fsp.rm(path.join(workDir, 'mihomo.pid'), { force: true });

        session2 = new MihomoSidecarManager({ workDir });
        const applied2 = await session2.applyConfig({
          nodes: [node],
          chains: [],
          profileBindings: [
            {
              profileId: '22ac045e-84b0-4000-8000-000000024100',
              binding: {
                mode: 'node',
                targetId: node.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: mixedPort,
                dedicatedDnsPort: dnsPort,
              },
            },
          ],
        });
        expect(applied2.running).toBe(true);
        expect(session2.getPid()).not.toBe(orphanPid);
        expect(() => process.kill(orphanPid!, 0)).toThrow();
      } finally {
        await session2?.stop().catch(() => {});
        try {
          if (orphanPid) process.kill(orphanPid, 'SIGKILL');
        } catch {
          // already reaped
        }
        await fsp.rm(workDir, { recursive: true, force: true }).catch(() => {});
      }
    });
  });

  describe('IP Reputation Classification & GeoIP ISP/Org Extraction', () => {
    it('extracts ispOrg and hostname from all supported GeoIP provider formats without extra calls', () => {
      const ipwho = extractGeoPayload(
        JSON.stringify({
          ip: '198.51.100.10',
          success: true,
          country: 'United States',
          country_code: 'US',
          city: 'San Jose',
          connection: {
            asn: 7922,
            org: 'Comcast Cable Communications',
            isp: 'Comcast Cable Communications, LLC',
            domain: 'comcast.com',
          },
          timezone: { id: 'America/Los_Angeles' },
        }),
      );
      expect(ipwho.asn).toBe('AS7922');
      expect(ipwho.ispOrg).toBe('Comcast Cable Communications, LLC');
      expect(ipwho.hostname).toBe('comcast.com');

      const ipinfo = extractGeoPayload(
        JSON.stringify({
          ip: '198.51.100.11',
          hostname: 'ec2-198-51-100-11.compute-1.amazonaws.com',
          city: 'Ashburn',
          country: 'US',
          org: 'AS16509 Amazon.com, Inc.',
          timezone: 'America/New_York',
        }),
      );
      expect(ipinfo.ispOrg).toBe('Amazon.com, Inc.');
      expect(ipinfo.hostname).toBe('ec2-198-51-100-11.compute-1.amazonaws.com');

      const geojs = extractGeoPayload(
        JSON.stringify({
          ip: '198.51.100.12',
          country_code: 'DE',
          country: 'Germany',
          city: 'Falkenstein',
          asn: 24940,
          organization: 'AS24940 Hetzner Online GmbH',
          organization_name: 'Hetzner Online GmbH',
          timezone: 'Europe/Berlin',
        }),
      );
      expect(geojs.asn).toBe('AS24940');
      expect(geojs.ispOrg).toBe('Hetzner Online GmbH');

      const ipapi = extractGeoPayload(
        JSON.stringify({
          ip: '198.51.100.13',
          country_code: 'US',
          country_name: 'United States',
          timezone: 'America/Los_Angeles',
          asn: 'AS13335',
          org: 'Cloudflare, Inc.',
        }),
      );
      expect(ipapi.asn).toBe('AS13335');
      expect(ipapi.ispOrg).toBe('Cloudflare, Inc.');

      const customOrg = extractGeoPayload(
        JSON.stringify({
          ip: '198.51.100.14',
          country_code: 'JP',
          timezone: 'Asia/Tokyo',
          as_name: 'NTT Communications Corporation',
          reverse: 'softbank198051100014.bbtec.net',
        }),
      );
      expect(customOrg.ispOrg).toBe('NTT Communications Corporation');
      expect(customOrg.hostname).toBe('softbank198051100014.bbtec.net');
    });

    it('classifies proxy-vpn, datacenter-hosting, mobile, residential-isp, business, and unknown accurately', () => {
      // proxy-vpn (high risk) — takes precedence even over datacenter ASN
      for (const sample of [
        { asn: 'AS212238', ispOrg: 'NordVPN' },
        { ispOrg: 'Mullvad VPN AB' },
        { ispOrg: 'ExpressVPN' },
        { ispOrg: 'Surfshark Ltd.' },
        { ispOrg: 'ProtonVPN AG' },
        { ispOrg: 'Bright Data Ltd.' },
        { ispOrg: 'Oxylabs' },
        { ispOrg: 'Smartproxy' },
        { ispOrg: 'IPRoyal' },
        { ispOrg: 'PacketStream' },
        { ispOrg: 'SOAX' },
        { ispOrg: 'Webshare Software' },
        { hostname: 'tor-exit-01.example.org' },
        { hostname: 'us-east.vpn.example.net' },
      ]) {
        expect(classifyIpReputation(sample)).toEqual({
          ipClass: 'proxy-vpn',
          reputationRisk: 'high',
        });
      }

      // datacenter-hosting (high risk) — both ASN and org/hostname keywords
      for (const sample of [
        { asn: 'AS16509', ispOrg: 'Amazon.com, Inc.' },
        { asn: 'AS14618' },
        { asn: 'AS15169', ispOrg: 'Google LLC' },
        { asn: 'AS396982', ispOrg: 'Google Cloud' },
        { asn: 'AS8075', ispOrg: 'Microsoft Corporation' },
        { asn: 'AS14061', ispOrg: 'DigitalOcean, LLC' },
        { asn: 'AS63949', ispOrg: 'Akamai Connected Cloud' },
        { asn: 'AS20473', ispOrg: 'The Constant Company, LLC' },
        { asn: 'AS24940', ispOrg: 'Hetzner Online GmbH' },
        { asn: 'AS16276', ispOrg: 'OVH SAS' },
        { asn: 'AS31898', ispOrg: 'Oracle Corporation' },
        { asn: 'AS12876', ispOrg: 'Scaleway S.A.S.' },
        { asn: 'AS9009', ispOrg: 'M247 Europe SRL' },
        { asn: 'AS212238', ispOrg: 'DataCamp Limited' },
        { asn: 'AS60068' },
        { asn: 'AS51167', ispOrg: 'Contabo GmbH' },
        { asn: 'AS13335', ispOrg: 'Cloudflare, Inc.' },
        { asn: 'AS40676', ispOrg: 'Psychz Networks' },
        { asn: 'AS36352' },
        { asn: 'AS46562' },
        { ispOrg: 'Leaseweb USA, Inc.' },
        { ispOrg: 'Cogent Communications' },
        { ispOrg: 'Clouvider Limited' },
        { ispOrg: 'PacketHub S.A.' },
        { ispOrg: 'Sharktech' },
        { ispOrg: 'Acme VPS Hosting Solutions' },
        { ispOrg: 'Downtown Colocation Datacenter' },
      ]) {
        expect(classifyIpReputation(sample)).toEqual({
          ipClass: 'datacenter-hosting',
          reputationRisk: 'high',
        });
      }

      // mobile (low risk)
      for (const sample of [
        { asn: 'AS21928', ispOrg: 'T-Mobile USA, Inc.' },
        { asn: 'AS22394', ispOrg: 'Verizon Wireless' },
        { asn: 'AS20057', ispOrg: 'AT&T Mobility LLC' },
        { ispOrg: 'Vodafone GmbH' },
        { ispOrg: 'Orange Mobile' },
        { ispOrg: 'NTT DOCOMO, INC.' },
        { ispOrg: 'SoftBank Mobile Corp.' },
        { ispOrg: 'KDDI Mobile' },
        { ispOrg: 'Regional Cellular Carrier' },
      ]) {
        expect(classifyIpReputation(sample)).toEqual({
          ipClass: 'mobile',
          reputationRisk: 'low',
        });
      }

      // residential-isp (low risk)
      for (const sample of [
        { asn: 'AS7922', ispOrg: 'Comcast Cable Communications, LLC' },
        { ispOrg: 'Xfinity Broadband' },
        { asn: 'AS20115', ispOrg: 'Charter Communications Inc' },
        { ispOrg: 'Spectrum' },
        { ispOrg: 'Cox Communications Inc.' },
        { ispOrg: 'AT&T Internet Services' },
        { ispOrg: 'Verizon Fios' },
        { ispOrg: 'Frontier Communications' },
        { ispOrg: 'CenturyLink' },
        { asn: 'AS2856', ispOrg: 'British Telecommunications PLC' },
        { ispOrg: 'Virgin Media Limited' },
        { ispOrg: 'Deutsche Telekom AG' },
        { ispOrg: 'Free SAS' },
        { ispOrg: 'Rogers Communications Canada Inc.' },
        { ispOrg: 'Bell Canada' },
        { ispOrg: 'TELUS Communications Inc.' },
        { ispOrg: 'Telstra Limited' },
        { ispOrg: 'NTT Communications / OCN' },
        { ispOrg: 'KT Corporation' },
        { ispOrg: 'SK Broadband Co Ltd' },
        { ispOrg: 'Google Fiber Inc.' },
      ]) {
        expect(classifyIpReputation(sample)).toEqual({
          ipClass: 'residential-isp',
          reputationRisk: 'low',
        });
      }

      // business (medium risk) — takes precedence over residential carrier prefix
      for (const sample of [
        { asn: 'AS7922', ispOrg: 'Comcast Business' },
        { ispOrg: 'Acme Enterprise Networks' },
        { ispOrg: 'Stanford University' },
        { ispOrg: 'Boston College' },
        { ispOrg: 'State Education Network' },
      ]) {
        expect(classifyIpReputation(sample)).toEqual({
          ipClass: 'business',
          reputationRisk: 'medium',
        });
      }

      // unknown (medium risk)
      expect(classifyIpReputation({})).toEqual({
        ipClass: 'unknown',
        reputationRisk: 'medium',
      });
      expect(classifyIpReputation({ asn: 'AS64512', ispOrg: 'Generic Local Exchange' })).toEqual({
        ipClass: 'unknown',
        reputationRisk: 'medium',
      });
    });
  });

  describe('Parallel Service-Reachability Matrix & verifyProxyEgress integration', () => {
    it('classifies ok, challenged, tls-blocked (Stripe dual-host), http-blocked, timeout, and invalid port via customProbeFn', async () => {
      const seenUrls: string[] = [];
      const matrix = await probeServiceReachabilityMatrix(24500, {
        customProbeFn: async (req) => {
          seenUrls.push(req.url);
          if (req.url === 'https://claude.ai/robots.txt') {
            return {
              kind: 'http',
              httpStatus: 403,
              headers: { 'cf-mitigated': 'challenge' },
              bodySnippet: '<html><title>Just a moment...</title></html>',
              latencyMs: 95,
            };
          }
          if (req.url === 'https://api.anthropic.com/') {
            return {
              kind: 'http',
              httpStatus: 401,
              headers: { 'content-type': 'application/json' },
              bodySnippet: '{"type":"error","error":{"type":"authentication_error"}}',
              latencyMs: 62,
            };
          }
          if (req.url === 'https://accounts.google.com/generate_204') {
            return {
              kind: 'http',
              httpStatus: 204,
              headers: {},
              bodySnippet: '',
              latencyMs: 41,
            };
          }
          if (req.url === 'https://js.stripe.com/v3/') {
            return {
              kind: 'tls-error',
              detail: 'ECONNRESET during TLS handshake',
              latencyMs: 120,
            };
          }
          if (req.url === 'https://api.stripe.com/') {
            return {
              kind: 'http',
              httpStatus: 401,
              headers: { 'content-type': 'application/json' },
              bodySnippet: '{"error":{"type":"invalid_request_error"}}',
              latencyMs: 88,
            };
          }
          if (req.url === 'https://challenges.cloudflare.com/turnstile/v0/api.js') {
            return {
              kind: 'http',
              httpStatus: 451,
              headers: {},
              bodySnippet: 'Unavailable For Legal Reasons',
              latencyMs: 70,
            };
          }
          return { kind: 'timeout', detail: 'unexpected url', latencyMs: 100 };
        },
      });

      expect(seenUrls.sort()).toEqual([
        'https://accounts.google.com/generate_204',
        'https://api.anthropic.com/',
        'https://api.stripe.com/',
        'https://challenges.cloudflare.com/turnstile/v0/api.js',
        'https://claude.ai/robots.txt',
        'https://js.stripe.com/v3/',
      ]);
      expect(matrix.claudeWeb.status).toBe('challenged');
      expect(matrix.claudeWeb.httpStatus).toBe(403);
      expect(matrix.anthropicApi.status).toBe('ok');
      expect(matrix.anthropicApi.httpStatus).toBe(401);
      expect(matrix.googleOauth.status).toBe('ok');
      expect(matrix.googleOauth.httpStatus).toBe(204);
      expect(matrix.stripeCheckout.status).toBe('tls-blocked');
      expect(matrix.stripeCheckout.detail).toContain('js.stripe.com');
      expect(matrix.cloudflareTurnstile.status).toBe('http-blocked');
      expect(matrix.cloudflareTurnstile.httpStatus).toBe(451);

      // Verify Stripe succeeds only when BOTH js.stripe.com and api.stripe.com succeed,
      // and flags api.stripe.com when api.stripe.com hits CONNECT 502 or timeout
      const apiFailedMatrix = await probeServiceReachabilityMatrix(24500, {
        customProbeFn: async (req) => {
          if (req.url === 'https://api.stripe.com/') {
            return {
              kind: 'connect-error',
              httpStatus: 502,
              detail: 'Proxy CONNECT rejected (HTTP 502)',
              latencyMs: 55,
            };
          }
          if (req.url === 'https://challenges.cloudflare.com/turnstile/v0/api.js') {
            return { kind: 'timeout', detail: 'Timed out after 100ms', latencyMs: 100 };
          }
          return {
            kind: 'http',
            httpStatus: 200,
            headers: {},
            bodySnippet: 'ok',
            latencyMs: 25,
          };
        },
      });
      expect(apiFailedMatrix.stripeCheckout.status).toBe('tls-blocked');
      expect(apiFailedMatrix.stripeCheckout.httpStatus).toBe(502);
      expect(apiFailedMatrix.stripeCheckout.detail).toContain('api.stripe.com');
      expect(apiFailedMatrix.cloudflareTurnstile.status).toBe('timeout');

      // Invalid port fails gracefully with skipped status
      const skipped = await probeServiceReachabilityMatrix(0);
      expect(skipped.claudeWeb.status).toBe('skipped');
      expect(skipped.stripeCheckout.status).toBe('skipped');
    });

    it('tunnels real CONNECT+TLS+HTTP/1.1 probes strictly through loopback proxy, caches for 5m, respects forceRefresh, and enforces hard timeouts', async () => {
      const certDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-matrix-tls-'));
      tempDirs.push(certDir);
      const keyPath = path.join(certDir, 'key.pem');
      const certPath = path.join(certDir, 'cert.pem');
      execFileSync('openssl', [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-subj',
        '/CN=matrix-probe.test',
      ]);

      const keyPem = await fsp.readFile(keyPath);
      const certPem = await fsp.readFile(certPath);

      let hangStripeApi = false;
      let connectCount = 0;
      const connectedHosts: string[] = [];

      // Local mock TLS origin server speaking HTTP/1.1 keyed on Host header
      const tlsOrigin = tls.createServer({ key: keyPem, cert: certPem }, (tlsSock) => {
        let reqBuf = '';
        tlsSock.on('data', (chunk) => {
          reqBuf += chunk.toString('latin1');
          if (!reqBuf.includes('\r\n\r\n')) return;
          const hostMatch = /^Host:\s*([^\r\n]+)/im.exec(reqBuf);
          const host = (hostMatch?.[1] ?? '').trim().toLowerCase();

          if (host === 'claude.ai') {
            tlsSock.end('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nUser-agent: *');
          } else if (host === 'api.anthropic.com') {
            const body = '{"error":"auth"}';
            tlsSock.end(`HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
          } else if (host === 'accounts.google.com') {
            tlsSock.end('HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n');
          } else if (host === 'api.stripe.com') {
            if (hangStripeApi) {
              // Hold open indefinitely to exercise hard timeout + socket destruction
              return;
            }
            const body = '{"error":"unauthorized"}';
            tlsSock.end(`HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
          } else if (host === 'challenges.cloudflare.com') {
            const body = '<html><head><title>Just a moment...</title></head><body>_cf_chl_opt</body></html>';
            tlsSock.end(`HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
          } else {
            tlsSock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
          }
        });
        tlsSock.on('error', () => {});
      });
      servers.push(tlsOrigin);
      const freeTlsPort = await getFreeLocalPort();
      const tlsOriginPort = await new Promise<number>((resolve, reject) => {
        tlsOrigin.once('error', reject);
        tlsOrigin.listen(freeTlsPort, '127.0.0.1', () => {
          resolve((tlsOrigin.address() as net.AddressInfo).port);
        });
      });

      // Local mock HTTP CONNECT proxy forwarding to tlsOrigin (and resetting js.stripe.com mid-TLS)
      const mockProxy = http.createServer();
      mockProxy.on('connect', (req, clientSock) => {
        connectCount += 1;
        const host = (req.url ?? '').split(':')[0]!.toLowerCase();
        connectedHosts.push(host);

        if (host === 'js.stripe.com') {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          // Abruptly reset socket as soon as TLS ClientHello arrives (simulates Stripe TLS reset)
          clientSock.once('data', () => {
            clientSock.destroy();
          });
          return;
        }

        const upstream = net.connect(tlsOriginPort, '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          upstream.pipe(clientSock);
          clientSock.pipe(upstream);
        });
        upstream.on('error', () => clientSock.destroy());
        clientSock.on('error', () => upstream.destroy());
      });
      servers.push(mockProxy);
      const freeProxyPort = await getFreeLocalPort();
      const proxyPort = await new Promise<number>((resolve, reject) => {
        mockProxy.once('error', reject);
        mockProxy.listen(freeProxyPort, '127.0.0.1', () => {
          resolve((mockProxy.address() as net.AddressInfo).port);
        });
      });

      let fakeNow = 1_700_000_000_000;
      const first = await probeServiceReachabilityMatrix(proxyPort, {
        exitIpCacheKey: '198.51.100.77',
        insecureTestTls: true,
        timeoutMs: 2500,
        now: () => fakeNow,
      });

      expect(connectCount).toBe(6); // 5 services with 2 Stripe hosts
      expect(first.claudeWeb.status).toBe('ok');
      expect(first.claudeWeb.httpStatus).toBe(200);
      expect(first.anthropicApi.status).toBe('ok');
      expect(first.anthropicApi.httpStatus).toBe(401);
      expect(first.googleOauth.status).toBe('ok');
      expect(first.googleOauth.httpStatus).toBe(204);
      expect(first.stripeCheckout.status).toBe('tls-blocked');
      expect(first.stripeCheckout.detail).toContain('js.stripe.com');
      expect(first.cloudflareTurnstile.status).toBe('challenged');
      expect(first.cloudflareTurnstile.httpStatus).toBe(403);

      // Cached within 5 minutes -> ZERO new proxy connections
      fakeNow += 60_000;
      const second = await probeServiceReachabilityMatrix(proxyPort, {
        exitIpCacheKey: '198.51.100.77',
        insecureTestTls: true,
        timeoutMs: 2500,
        now: () => fakeNow,
      });
      expect(connectCount).toBe(6);
      expect(second).toEqual(first);

      // forceRefresh: true -> bypasses cache and runs fresh probes
      const third = await probeServiceReachabilityMatrix(proxyPort, {
        exitIpCacheKey: '198.51.100.77',
        forceRefresh: true,
        insecureTestTls: true,
        timeoutMs: 2500,
        now: () => fakeNow,
      });
      expect(connectCount).toBe(12);
      expect(third.claudeWeb.status).toBe('ok');

      // TTL expiry (> 300_000ms) + hard timeout test when api.stripe.com hangs
      fakeNow += 300_001;
      hangStripeApi = true;
      const startTimeoutMs = Date.now();
      const fourth = await probeServiceReachabilityMatrix(proxyPort, {
        exitIpCacheKey: '198.51.100.77',
        insecureTestTls: true,
        timeoutMs: 180,
        now: () => fakeNow,
      });
      const elapsedTimeoutMs = Date.now() - startTimeoutMs;
      expect(connectCount).toBe(18);
      expect(elapsedTimeoutMs).toBeLessThan(1500);
      expect(fourth.stripeCheckout.status).toBe('tls-blocked'); // js.stripe.com reset + api.stripe.com timeout
      expect(fourth.stripeCheckout.detail).toContain('js.stripe.com');
      expect(fourth.stripeCheckout.detail).toContain('api.stripe.com');
    });

    it('populates ispOrg, ipClass, reputationRisk, providerOffset rotation, and optional serviceMatrix in verifyExitThroughProxy / verifyProxyEgress', async () => {
      const hitOrder: string[] = [];

      const geoServer = http.createServer((req, res) => {
        hitOrder.push(req.url ?? '/');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (req.url === '/p0') {
          res.end(
            JSON.stringify({
              ip: '198.51.100.10',
              country_code: 'US',
              timezone: 'America/Los_Angeles',
              connection: { asn: 7922, isp: 'Comcast Cable Communications, LLC' },
            }),
          );
          return;
        }
        if (req.url === '/p1') {
          res.end(
            JSON.stringify({
              ip: '198.51.100.11',
              country_code: 'US',
              timezone: 'America/New_York',
              org: 'AS16509 Amazon.com, Inc.',
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            ip: '198.51.100.12',
            country_code: 'DE',
            timezone: 'Europe/Berlin',
            asn: 'AS212238',
            isp: 'NordVPN',
          }),
        );
      });
      servers.push(geoServer);
      const freeGeoPort = await getFreeLocalPort();
      const geoPort = await new Promise<number>((resolve, reject) => {
        geoServer.once('error', reject);
        geoServer.listen(freeGeoPort, '127.0.0.1', () => {
          resolve((geoServer.address() as net.AddressInfo).port);
        });
      });

      const localProxy = http.createServer((req, res) => {
        const target = new URL(req.url!);
        const pReq = http.request(target, { method: req.method, headers: req.headers }, (pRes) => {
          res.writeHead(pRes.statusCode ?? 200, pRes.headers);
          pRes.pipe(res);
        });
        req.pipe(pReq);
      });
      localProxy.on('connect', (req, clientSock) => {
        const [host, portStr] = (req.url ?? '').split(':');
        const up = net.connect(Number(portStr), host || '127.0.0.1', () => {
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          up.pipe(clientSock);
          clientSock.pipe(up);
        });
        up.on('error', () => clientSock.destroy());
        clientSock.on('error', () => up.destroy());
      });
      servers.push(localProxy);
      const freeProxyPort = await getFreeLocalPort();
      const proxyPort = await new Promise<number>((resolve, reject) => {
        localProxy.once('error', reject);
        localProxy.listen(freeProxyPort, '127.0.0.1', () => {
          resolve((localProxy.address() as net.AddressInfo).port);
        });
      });

      const endpoints = [
        `http://127.0.0.1:${geoPort}/p0`,
        `http://127.0.0.1:${geoPort}/p1`,
        `http://127.0.0.1:${geoPort}/p2`,
      ];

      // Offset 0 -> residential ISP, default probeServiceMatrix=false leaves serviceMatrix undefined
      const r0 = await verifyExitThroughProxy({
        mixedPort: proxyPort,
        endpointUrls: endpoints,
        providerOffset: 0,
      });
      expect(r0.ok).toBe(true);
      expect(r0.exitIp).toBe('198.51.100.10');
      expect(r0.ispOrg).toBe('Comcast Cable Communications, LLC');
      expect(r0.ipClass).toBe('residential-isp');
      expect(r0.reputationRisk).toBe('low');
      expect(r0.serviceMatrix).toBeUndefined();

      // Offset 1 -> datacenter AWS + probeServiceMatrix: true populates serviceMatrix
      const r1 = await verifyProxyEgress({
        mixedPort: proxyPort,
        endpointUrls: endpoints,
        providerOffset: 1,
        probeServiceMatrix: true,
        customServiceProbeFn: async () => ({
          kind: 'http',
          httpStatus: 200,
          headers: {},
          bodySnippet: 'ok',
          latencyMs: 18,
        }),
      });
      expect(r1.ok).toBe(true);
      expect(r1.exitIp).toBe('198.51.100.11');
      expect(r1.ispOrg).toBe('Amazon.com, Inc.');
      expect(r1.ipClass).toBe('datacenter-hosting');
      expect(r1.reputationRisk).toBe('high');
      expect(r1.serviceMatrix?.claudeWeb.status).toBe('ok');
      expect(r1.serviceMatrix?.stripeCheckout.status).toBe('ok');

      // Offset 2 -> proxy-vpn NordVPN; offset 3 wraps back to /p0
      const r2 = await verifyExitThroughProxy({
        mixedPort: proxyPort,
        endpointUrls: endpoints,
        rotateProviderOffset: 2,
      });
      expect(r2.ok).toBe(true);
      expect(r2.exitIp).toBe('198.51.100.12');
      expect(r2.ipClass).toBe('proxy-vpn');
      expect(r2.reputationRisk).toBe('high');

      const r3 = await verifyExitThroughProxy({
        mixedPort: proxyPort,
        endpointUrls: endpoints,
        providerOffset: 3,
      });
      expect(r3.exitIp).toBe('198.51.100.10');
      expect(hitOrder).toEqual(['/p0', '/p1', '/p2', '/p0']);
    });
  });

  describe('Fail-Closed Domain-Scoped Secondary Exit (Mihomo Compiler & JS Fallback Bridge)', () => {
    it('compiles Stripe domainExitOverrides with private-IP guard rules first, AND(IN-NAME,DOMAIN-SUFFIX), IN-NAME primary fallback, MATCH,REJECT last, and zero DIRECT', () => {
      const primaryNode = makeVerifiedNode({
        id: 'node-primary-us',
        name: 'Resi-US-Primary',
        protocol: 'vless',
        server: '198.51.100.1',
        port: 443,
        tls: true,
        verifiedExitIp: '198.51.100.1',
        verifiedCountryCode: 'US',
        verifiedTimezone: 'America/Los_Angeles',
      });
      const cleanStripeNode = makeVerifiedNode({
        id: 'node-clean-stripe',
        name: 'Clean,Stripe-Exit', // comma must be sanitized so Mihomo rule parsing cannot be injected
        protocol: 'trojan',
        server: '198.51.100.2',
        port: 443,
        tls: true,
      });
      const chainHop1 = makeVerifiedNode({
        id: 'node-chain-hop1',
        name: 'Relay-JP',
        protocol: 'trojan',
        server: '198.51.100.3',
        port: 443,
        tls: true,
      });
      const chainHop2 = makeVerifiedNode({
        id: 'node-chain-hop2',
        name: 'Clean-Exit-US',
        protocol: 'trojan',
        server: '198.51.100.4',
        port: 443,
        tls: true,
      });
      const secondaryChain = {
        id: 'chain-stripe',
        name: 'Clean Stripe Chain',
        hopNodeIds: [chainHop1.id, chainHop2.id],
      };

      const compiled = compileMihomoConfig({
        nodes: [primaryNode, cleanStripeNode, chainHop1, chainHop2],
        chains: [secondaryChain],
        profileBindings: [
          {
            profileId: 'prof-stripe-1',
            binding: {
              mode: 'node',
              targetId: primaryNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24300,
              dedicatedDnsPort: 34300,
              domainExitOverrides: [
                {
                  id: 'ov-stripe',
                  label: 'Stripe Checkout Clean Exit',
                  domainSuffixes: ['Stripe.COM', 'stripe.network', 'stripecdn.com'],
                  targetMode: 'node',
                  targetId: cleanStripeNode.id,
                  enabled: true,
                },
                {
                  id: 'ov-oauth',
                  label: 'Google OAuth Chain',
                  domainSuffixes: ['accounts.google.com'],
                  targetMode: 'chain',
                  targetId: secondaryChain.id,
                  enabled: true,
                },
                {
                  id: 'ov-disabled',
                  label: 'Disabled Rule',
                  domainSuffixes: ['example.org'],
                  targetMode: 'node',
                  targetId: 'nonexistent-ignored-when-disabled',
                  enabled: false,
                },
              ],
            },
          },
          {
            profileId: 'prof-plain-2',
            binding: {
              mode: 'node',
              targetId: primaryNode.id,
              expectedCountryCode: 'US',
              dedicatedMixedPort: 24301,
              dedicatedDnsPort: 34301,
              domainExitOverrides: [],
            },
          },
        ],
      });

      const doc = YAML.parse(compiled.yaml) as Record<string, unknown>;
      const listeners = doc.listeners as Array<Record<string, unknown>>;
      const rules = doc.rules as string[];

      // Profile 1 has enabled overrides -> omits listener `proxy` so top-level rules evaluate
      const listener1 = listeners.find((l) => l.name === 'listener-prof-str');
      expect(listener1).toBeDefined();
      expect(listener1?.proxy).toBeUndefined();

      // Profile 2 has NO enabled overrides -> keeps listener `proxy` unchanged
      const listener2 = listeners.find((l) => l.name === 'listener-prof-pla');
      expect(listener2?.proxy).toBe('Resi-US-Primary');

      // Private IP & local domain guard rules MUST come first
      expect(rules.slice(0, PRIVATE_IP_REJECT_GUARD_RULES.length)).toEqual([
        ...PRIVATE_IP_REJECT_GUARD_RULES,
      ]);

      // Sanitized secondary node name (comma replaced with '-')
      expect(rules).toContain(
        'AND,((IN-NAME,listener-prof-str),(DOMAIN-SUFFIX,stripe.com)),Clean-Stripe-Exit',
      );
      expect(rules).toContain(
        'AND,((IN-NAME,listener-prof-str),(DOMAIN-SUFFIX,stripe.network)),Clean-Stripe-Exit',
      );
      expect(rules).toContain(
        'AND,((IN-NAME,listener-prof-str),(DOMAIN-SUFFIX,stripecdn.com)),Clean-Stripe-Exit',
      );
      expect(rules).toContain(
        'AND,((IN-NAME,listener-prof-str),(DOMAIN-SUFFIX,accounts.google.com)),chain-chain-stripe-exit',
      );

      // Primary fallback rule scoped to listener1 appears AFTER override rules and BEFORE MATCH,REJECT
      const stripeIdx = rules.indexOf(
        'AND,((IN-NAME,listener-prof-str),(DOMAIN-SUFFIX,stripe.com)),Clean-Stripe-Exit',
      );
      const primaryIdx = rules.indexOf('IN-NAME,listener-prof-str,Resi-US-Primary');
      const matchRejectIdx = rules.indexOf('MATCH,REJECT');
      expect(stripeIdx).toBeGreaterThanOrEqual(PRIVATE_IP_REJECT_GUARD_RULES.length);
      expect(primaryIdx).toBeGreaterThan(stripeIdx);
      expect(matchRejectIdx).toBe(rules.length - 1);
      expect(primaryIdx).toBeLessThan(matchRejectIdx);

      // ZERO DIRECT anywhere in listeners or rules
      expect(JSON.stringify(rules)).not.toContain('DIRECT');
      expect(JSON.stringify(listeners)).not.toContain('DIRECT');

      // Validate generated YAML with real local mihomo binary (-t) when installed on this host
      const localMihomoCandidates = [
        path.join(
          os.homedir(),
          'Library',
          'Application Support',
          'Claude-VM',
          'claude-vm-data',
          'mihomo',
          'bin',
          'mihomo',
        ),
        '/opt/homebrew/bin/mihomo',
        '/usr/local/bin/mihomo',
      ];
      const realMihomoBin = localMihomoCandidates.find((p) => {
        try {
          fs.accessSync(p, fs.constants.X_OK);
          return true;
        } catch {
          return false;
        }
      });
      if (realMihomoBin && process.platform !== 'win32') {
        const tmpYamlPath = path.join(
          os.tmpdir(),
          `claudedeck-mihomo-validate-${process.pid}-${Date.now()}.yaml`,
        );
        try {
          fs.writeFileSync(tmpYamlPath, compiled.yaml, { mode: 0o600 });
          const out = execFileSync(realMihomoBin, ['-t', '-f', tmpYamlPath], {
            encoding: 'utf8',
          });
          expect(out).toContain('test is successful');
        } finally {
          fs.rmSync(tmpYamlPath, { force: true });
        }
      }
    });

    it('fails closed on invalid domain suffixes, DIRECT targets, missing targets, and self-referential loopback overrides', () => {
      const primaryNode = makeVerifiedNode({
        id: 'node-p1',
        name: 'Primary-US',
        protocol: 'socks5',
        server: '198.51.100.1',
        port: 1080,
      });
      const secondaryNode = makeVerifiedNode({
        id: 'node-s1',
        name: 'Secondary-US',
        protocol: 'socks5',
        server: '198.51.100.2',
        port: 1080,
      });
      const loopbackNode: ProxyNode = {
        ...secondaryNode,
        id: 'node-loopback',
        name: 'Loopback-Self',
        server: '127.0.0.1',
        port: 24100,
      };

      const compileWithOverride = (
        override: {
          id: string;
          label: string;
          domainSuffixes: string[];
          targetMode: 'node' | 'chain';
          targetId: string;
          enabled: boolean;
        },
        extraNodes: ProxyNode[] = [],
      ) =>
        compileMihomoConfig({
          nodes: [primaryNode, secondaryNode, ...extraNodes],
          chains: [],
          profileBindings: [
            {
              profileId: 'prof-invalid',
              binding: {
                mode: 'node',
                targetId: primaryNode.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: 24310,
                dedicatedDnsPort: 34310,
                domainExitOverrides: [override],
              },
            },
          ],
        });

      // Invalid suffixes (wildcard, scheme, IP, internal TLD, comma injection, whitespace, empty)
      for (const badSuffix of [
        '*.stripe.com',
        'https://stripe.com',
        '127.0.0.1',
        'metadata.internal',
        'printer.local',
        'stripe.com,DIRECT',
        'stripe.com\nMATCH,DIRECT',
        'bad host.com',
      ]) {
        expect(() =>
          compileWithOverride({
            id: 'ov-bad-suffix',
            label: 'Bad Suffix',
            domainSuffixes: [badSuffix],
            targetMode: 'node',
            targetId: secondaryNode.id,
            enabled: true,
          }),
        ).toThrow(/invalid domain suffix/i);
      }

      // DIRECT target
      expect(() =>
        compileWithOverride({
          id: 'ov-direct',
          label: 'Direct Escape',
          domainSuffixes: ['stripe.com'],
          targetMode: 'node',
          targetId: 'DIRECT',
          enabled: true,
        }),
      ).toThrow(/forbidden/i);

      // Missing node target
      expect(() =>
        compileWithOverride({
          id: 'ov-missing',
          label: 'Missing Node',
          domainSuffixes: ['stripe.com'],
          targetMode: 'node',
          targetId: 'node-does-not-exist',
          enabled: true,
        }),
      ).toThrow(/unknown proxy node/i);

      // Missing chain target
      expect(() =>
        compileWithOverride({
          id: 'ov-missing-chain',
          label: 'Missing Chain',
          domainSuffixes: ['stripe.com'],
          targetMode: 'chain',
          targetId: 'chain-does-not-exist',
          enabled: true,
        }),
      ).toThrow(/unknown or incompatible proxy chain/i);

      // Self-referential loopback target
      expect(() =>
        compileWithOverride(
          {
            id: 'ov-loopback',
            label: 'Loopback Target',
            domainSuffixes: ['stripe.com'],
            targetMode: 'node',
            targetId: loopbackNode.id,
            enabled: true,
          },
          [loopbackNode],
        ),
      ).toThrow(/self-referential loopback/i);

      // Domain suffix matcher sanity checks
      expect(matchesDomainSuffix('stripe.com', 'stripe.com')).toBe(true);
      expect(matchesDomainSuffix('JS.STRIPE.COM.', 'stripe.com')).toBe(true);
      expect(matchesDomainSuffix('evilstripe.com', 'stripe.com')).toBe(false);
      expect(matchesDomainSuffix('stripe.com.evil.org', 'stripe.com')).toBe(false);
    });

    it('routes js.stripe.com to secondary mock upstream and claude.ai to primary mock upstream in JS fallback bridge while blocking private targets', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-domexit-fb-'));
      tempDirs.push(workDir);

      const primarySeen: string[] = [];
      const secondarySeen: string[] = [];

      const createMockUpstreamProxy = (label: string, log: string[]) => {
        const srv = http.createServer((req, res) => {
          const parsed = new URL(req.url!);
          log.push(`HTTP:${parsed.hostname}`);
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end(`${label}:${parsed.hostname}`);
        });
        srv.on('connect', (req, clientSock) => {
          const targetHost = (req.url ?? '').split(':')[0]!;
          log.push(`CONNECT:${targetHost}`);
          clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          clientSock.once('data', () => {
            clientSock.end(`HTTP/1.1 200 OK\r\nContent-Length: ${label.length + 1 + targetHost.length}\r\nConnection: close\r\n\r\n${label}:${targetHost}`);
          });
        });
        return srv;
      };

      const primarySrv = createMockUpstreamProxy('primary', primarySeen);
      const secondarySrv = createMockUpstreamProxy('secondary', secondarySeen);
      servers.push(primarySrv, secondarySrv);

      const freePrimaryPort = await getFreeLocalPort();
      const primaryPort = await new Promise<number>((resolve, reject) => {
        primarySrv.once('error', reject);
        primarySrv.listen(freePrimaryPort, '127.0.0.1', () => {
          resolve((primarySrv.address() as net.AddressInfo).port);
        });
      });

      const freeSecondaryPort = await getFreeLocalPort();
      const secondaryPort = await new Promise<number>((resolve, reject) => {
        secondarySrv.once('error', reject);
        secondarySrv.listen(freeSecondaryPort, '127.0.0.1', () => {
          resolve((secondarySrv.address() as net.AddressInfo).port);
        });
      });

      const primaryNode = makeVerifiedNode({
        id: 'node-fb-primary',
        name: 'Primary-HTTP',
        protocol: 'http',
        server: '127.0.0.1',
        port: primaryPort,
      });
      const secondaryNode = makeVerifiedNode({
        id: 'node-fb-secondary',
        name: 'Secondary-HTTP',
        protocol: 'http',
        server: '127.0.0.1',
        port: secondaryPort,
      });
      const vlessOnlyNode = makeVerifiedNode({
        id: 'node-fb-vless',
        name: 'Unbridgeable-VLESS',
        protocol: 'vless',
        server: '198.51.100.50',
        port: 443,
        tls: true,
      });

      const mixedPort = await getFreeLocalPort();
      const dnsPort = await getFreeLocalPort();

      const sidecar = new MihomoSidecarManager({ workDir, binaryPath: '' });
      sidecars.push(sidecar);

      await sidecar.applyConfig({
        nodes: [primaryNode, secondaryNode, vlessOnlyNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-fb-domexit',
            binding: {
              mode: 'node',
              targetId: primaryNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedPort,
              dedicatedDnsPort: dnsPort,
              domainExitOverrides: [
                {
                  id: 'ov-stripe',
                  label: 'Stripe Checkout',
                  domainSuffixes: ['stripe.com', 'stripe.network', 'stripecdn.com'],
                  targetMode: 'node',
                  targetId: secondaryNode.id,
                  enabled: true,
                },
                {
                  id: 'ov-vless-failclosed',
                  label: 'Encrypted Only Domain',
                  domainSuffixes: ['vless-only.example'],
                  targetMode: 'node',
                  targetId: vlessOnlyNode.id,
                  enabled: true,
                },
              ],
            },
          },
        ],
      });

      const fetchViaForwardProxy = (urlStr: string) =>
        new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
          const parsed = new URL(urlStr);
          const req = http.request(
            {
              host: '127.0.0.1',
              port: mixedPort,
              method: 'GET',
              path: urlStr,
              headers: { Host: parsed.host, Connection: 'close' },
            },
            (res) => {
              let body = '';
              res.on('data', (c) => {
                body += c.toString('utf8');
              });
              res.on('end', () => resolve({ statusCode: res.statusCode ?? 0, body }));
            },
          );
          req.once('error', reject);
          req.end();
        });

      const connectViaProxy = (authority: string) =>
        new Promise<string>((resolve, reject) => {
          const sock = net.connect(mixedPort, '127.0.0.1', () => {
            sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
          });
          let buf = '';
          let sentInner = false;
          sock.on('data', (c) => {
            buf += c.toString('utf8');
            if (!sentInner && buf.includes('200 Connection Established\r\n\r\n')) {
              sentInner = true;
              sock.write('PING\r\n');
            }
          });
          sock.once('end', () => resolve(buf));
          sock.once('close', () => resolve(buf));
          sock.once('error', reject);
        });

      // 1. Plain HTTP forward proxy: js.stripe.com -> secondary; claude.ai -> primary
      const stripeHttp = await fetchViaForwardProxy('http://js.stripe.com/v3/');
      expect(stripeHttp).toEqual({ statusCode: 200, body: 'secondary:js.stripe.com' });

      const claudeHttp = await fetchViaForwardProxy('http://claude.ai/robots.txt');
      expect(claudeHttp).toEqual({ statusCode: 200, body: 'primary:claude.ai' });

      // 2. HTTP CONNECT: js.stripe.com -> secondary; claude.ai -> primary
      const stripeConnect = await connectViaProxy('js.stripe.com:443');
      expect(stripeConnect).toContain('secondary:js.stripe.com');

      const claudeConnect = await connectViaProxy('claude.ai:443');
      expect(claudeConnect).toContain('primary:claude.ai');

      // 3. Unbridgeable VLESS override target fails closed with 502 (NEVER leaks to primary!)
      const vlessFailClosed = await fetchViaForwardProxy('http://api.vless-only.example/');
      expect(vlessFailClosed.statusCode).toBe(502);

      // 4. Loopback & metadata private destinations are strictly blocked (403) BEFORE dialing upstreams
      const blockedLoopback = await fetchViaForwardProxy('http://127.0.0.1:8080/secret');
      expect(blockedLoopback.statusCode).toBe(403);
      const blockedMeta = await connectViaProxy('169.254.169.254:80');
      expect(blockedMeta).toContain('403 Forbidden');

      // 5. Inbound SOCKS5: js.stripe.com -> secondary; 127.0.0.1 -> rejected with 0x02
      const socks5ConnectHost = (targetHost: string, targetPort: number) =>
        new Promise<{ replyCode: number; payload: string }>((resolve, reject) => {
          const sock = net.connect(mixedPort, '127.0.0.1', () => {
            sock.write(Buffer.from([0x05, 0x01, 0x00]));
          });
          let stage: 'greet' | 'cmd' | 'data' = 'greet';
          let replyCode = -1;
          let payload = '';
          sock.on('data', (chunk: Buffer) => {
            if (stage === 'greet') {
              stage = 'cmd';
              const hostBuf = Buffer.from(targetHost, 'utf8');
              const portBuf = Buffer.alloc(2);
              portBuf.writeUInt16BE(targetPort, 0);
              sock.write(
                Buffer.concat([
                  Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
                  hostBuf,
                  portBuf,
                ]),
              );
            } else if (stage === 'cmd') {
              replyCode = chunk[1] ?? -1;
              if (replyCode === 0x00) {
                stage = 'data';
                sock.write('PING\r\n');
              } else {
                sock.end();
              }
            } else {
              payload += chunk.toString('utf8');
            }
          });
          sock.once('close', () => resolve({ replyCode, payload }));
          sock.once('error', reject);
        });

      const socksStripe = await socks5ConnectHost('api.stripe.network', 443);
      expect(socksStripe.replyCode).toBe(0x00);
      expect(socksStripe.payload).toContain('secondary:api.stripe.network');

      const socksBlocked = await socks5ConnectHost('127.0.0.1', 80);
      expect(socksBlocked.replyCode).toBe(0x02);

      // Verify exact isolation of upstream traffic logs
      expect(primarySeen).toEqual(['HTTP:claude.ai', 'CONNECT:claude.ai']);
      expect(secondarySeen).toEqual([
        'HTTP:js.stripe.com',
        'CONNECT:js.stripe.com',
        'CONNECT:api.stripe.network',
      ]);
    });

    it.skipIf(process.platform === 'win32')(
      'includes domainExitOverrides nodes and chains when spawning isolated per-profile Mihomo instances',
      async () => {
        const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-mihomo-domexit-'));
        tempDirs.push(workDir);
        const binDir = path.join(workDir, 'bin');
        await fsp.mkdir(binDir, { recursive: true });
        const fakeBin = path.join(binDir, 'mihomo');
        const dumpedYamlPath = path.join(workDir, 'dumped-per-profile.yaml');

        const fakeScript = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const fIdx = process.argv.indexOf('-f');
const cfgPath = fIdx !== -1 ? process.argv[fIdx + 1] : '';
const content = cfgPath ? fs.readFileSync(cfgPath, 'utf8') : '';
fs.writeFileSync(${JSON.stringify(dumpedYamlPath)}, content, 'utf8');
const ports = [...content.matchAll(/^\\s*port:\\s*(\\d+)\\s*$/gm)]
  .map((m) => Number(m[1]))
  .filter((p) => p >= 1024);
for (const p of ports) {
  const srv = net.createServer((s) => s.end());
  srv.listen(p, '127.0.0.1');
}
setInterval(() => {}, 10000);
`;
        await fsp.writeFile(fakeBin, fakeScript, { mode: 0o755 });
        await fsp.chmod(fakeBin, 0o755);

        const primaryNode = makeVerifiedNode({
          id: 'node-m-primary',
          name: 'Primary-VLESS',
          protocol: 'vless',
          server: '198.51.100.10',
          port: 443,
          tls: true,
        });
        const stripeNode = makeVerifiedNode({
          id: 'node-m-stripe',
          name: 'Stripe-Trojan',
          protocol: 'trojan',
          server: '198.51.100.20',
          port: 443,
          tls: true,
        });
        const unrelatedNode = makeVerifiedNode({
          id: 'node-m-unrelated',
          name: 'Unrelated-Other-Profile',
          protocol: 'trojan',
          server: '198.51.100.99',
          port: 443,
          tls: true,
        });

        const mixedPort = await getFreeLocalPort();
        const dnsPort = await getFreeLocalPort();

        const sidecar = new MihomoSidecarManager({ workDir });
        sidecars.push(sidecar);

        const applied = await sidecar.applyConfig({
          nodes: [primaryNode, stripeNode, unrelatedNode],
          chains: [],
          profileBindings: [
            {
              profileId: 'prof-mihomo-ov',
              binding: {
                mode: 'node',
                targetId: primaryNode.id,
                expectedCountryCode: 'US',
                dedicatedMixedPort: mixedPort,
                dedicatedDnsPort: dnsPort,
                domainExitOverrides: [
                  {
                    id: 'ov-stripe',
                    label: 'Stripe Checkout',
                    domainSuffixes: ['stripe.com', 'stripe.network', 'stripecdn.com'],
                    targetMode: 'node',
                    targetId: stripeNode.id,
                    enabled: true,
                  },
                ],
              },
            },
          ],
        });
        expect(applied.running).toBe(true);

        const dumpedYaml = await fsp.readFile(dumpedYamlPath, 'utf8');
        const doc = YAML.parse(dumpedYaml) as Record<string, unknown>;
        const proxyNames = (doc.proxies as Array<Record<string, unknown>>).map((p) => p.name);
        expect(proxyNames).toContain('Primary-VLESS');
        expect(proxyNames).toContain('Stripe-Trojan');
        expect(proxyNames).not.toContain('Unrelated-Other-Profile');

        const rules = doc.rules as string[];
        expect(rules).toContain(
          'AND,((IN-NAME,listener-prof-mih),(DOMAIN-SUFFIX,stripe.com)),Stripe-Trojan',
        );
        expect(rules).toContain('IN-NAME,listener-prof-mih,Primary-VLESS');
        expect(rules[rules.length - 1]).toBe('MATCH,REJECT');
      },
    );

    it('includes extended private/multicast/IPv6/local-domain guard rules in PRIVATE_IP_REJECT_GUARD_RULES and rejects non-loopback proxyHost in probeServiceReachabilityMatrix', async () => {
      const expectedExtendedRules = [
        'IP-CIDR,198.18.0.0/15,REJECT,no-resolve',
        'IP-CIDR,224.0.0.0/4,REJECT,no-resolve',
        'IP-CIDR,240.0.0.0/4,REJECT,no-resolve',
        'IP-CIDR6,::/128,REJECT,no-resolve',
        'IP-CIDR6,::ffff:0:0/96,REJECT,no-resolve',
        'IP-CIDR6,ff00::/8,REJECT,no-resolve',
        'DOMAIN-SUFFIX,lan,REJECT',
        'DOMAIN-SUFFIX,home,REJECT',
        'DOMAIN-SUFFIX,intranet,REJECT',
        'DOMAIN-SUFFIX,private,REJECT',
        'DOMAIN-SUFFIX,invalid,REJECT',
      ];
      for (const rule of expectedExtendedRules) {
        expect(PRIVATE_IP_REJECT_GUARD_RULES).toContain(rule);
      }

      // probeServiceReachabilityMatrix MUST fail closed before probing if proxyHost is non-loopback
      let invokedCustomProbe = false;
      const badProxyHosts = [
        '10.0.0.1',
        '169.254.169.254',
        '192.168.1.1',
        '198.51.100.1',
        '0.0.0.0',
        '127.0.0.2',
        'localhost',
        'proxy.example.com',
      ];
      for (const badHost of badProxyHosts) {
        await expect(
          probeServiceReachabilityMatrix(24500, {
            proxyHost: badHost,
            customProbeFn: async () => {
              invokedCustomProbe = true;
              return { kind: 'http', httpStatus: 200, headers: {}, bodySnippet: 'ok', latencyMs: 1 };
            },
          }),
        ).rejects.toThrow(/non-loopback proxyHost/i);
      }
      expect(invokedCustomProbe).toBe(false);

      // Loopback 127.0.0.1, ::1, and [::1] are permitted
      for (const okHost of ['127.0.0.1', '::1', '[::1]']) {
        const okMatrix = await probeServiceReachabilityMatrix(24500, {
          proxyHost: okHost,
          customProbeFn: async () => ({
            kind: 'http',
            httpStatus: 200,
            headers: {},
            bodySnippet: 'ok',
            latencyMs: 12,
          }),
        });
        expect(okMatrix.claudeWeb.status).toBe('ok');
      }
    });

    it('blocks link-local, metadata, private, and local-domain targets unconditionally in JS fallback bridge even when domainExitOverrides is empty', async () => {
      const workDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'claudedeck-fb-uncond-priv-'));
      tempDirs.push(workDir);

      const upstreamSeen: string[] = [];
      const mockUpstream = http.createServer((req, res) => {
        upstreamSeen.push(`HTTP:${req.url}`);
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ok');
      });
      mockUpstream.on('connect', (req, clientSock) => {
        upstreamSeen.push(`CONNECT:${req.url}`);
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        clientSock.end();
      });
      servers.push(mockUpstream);
      const freeUpPort = await getFreeLocalPort();
      const upPort = await new Promise<number>((resolve, reject) => {
        mockUpstream.once('error', reject);
        mockUpstream.listen(freeUpPort, '127.0.0.1', () => {
          resolve((mockUpstream.address() as net.AddressInfo).port);
        });
      });

      const localUpNode = makeVerifiedNode({
        id: 'node-fb-local-up',
        name: 'Local-Mock-Up',
        protocol: 'http',
        server: '127.0.0.1',
        port: upPort,
      });
      const remoteUpNode = makeVerifiedNode({
        id: 'node-fb-remote-up',
        name: 'Remote-Up',
        protocol: 'http',
        server: '198.51.100.77',
        port: 8080,
      });

      const mixedLocalPort = await getFreeLocalPort();
      const dnsLocalPort = await getFreeLocalPort();
      const mixedRemotePort = await getFreeLocalPort();
      const dnsRemotePort = await getFreeLocalPort();

      const sidecar = new MihomoSidecarManager({ workDir, binaryPath: '' });
      sidecars.push(sidecar);

      await sidecar.applyConfig({
        nodes: [localUpNode, remoteUpNode],
        chains: [],
        profileBindings: [
          {
            profileId: 'prof-fb-no-ov-local',
            binding: {
              mode: 'node',
              targetId: localUpNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedLocalPort,
              dedicatedDnsPort: dnsLocalPort,
              domainExitOverrides: [],
            },
          },
          {
            profileId: 'prof-fb-no-ov-remote',
            binding: {
              mode: 'node',
              targetId: remoteUpNode.id,
              expectedCountryCode: null,
              dedicatedMixedPort: mixedRemotePort,
              dedicatedDnsPort: dnsRemotePort,
              domainExitOverrides: [],
            },
          },
        ],
      });

      const sendConnect = (port: number, authority: string) =>
        new Promise<string>((resolve, reject) => {
          const sock = net.connect(port, '127.0.0.1', () => {
            sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
          });
          let buf = '';
          sock.on('data', (c) => {
            buf += c.toString('utf8');
          });
          sock.once('close', () => resolve(buf));
          sock.once('error', reject);
        });

      // Even with empty domainExitOverrides & local mock upstream, metadata/link-local/private/local-TLD are blocked with 403
      for (const forbiddenAuthority of [
        '169.254.169.254:80',
        '[fe80::1]:80',
        '10.0.0.1:443',
        '192.168.1.1:80',
        '198.18.0.5:443',
        'printer.lan:80',
        'router.home:80',
        'corp.intranet:443',
        'metadata.google.internal:80',
      ]) {
        const resp = await sendConnect(mixedLocalPort, forbiddenAuthority);
        expect(resp).toContain('403 Forbidden');
      }

      // With empty domainExitOverrides & a real remote upstream, loopback 127.0.0.1 and [::1] are ALSO blocked with 403
      for (const loopbackAuthority of ['127.0.0.1:8080', '[::1]:8080']) {
        const resp = await sendConnect(mixedRemotePort, loopbackAuthority);
        expect(resp).toContain('403 Forbidden');
      }

      expect(upstreamSeen).toEqual([]);
    });
  });
});
