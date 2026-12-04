import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { buildChromiumFingerprintArgs, cloneFingerprintIdentity, generateFingerprint, rotateFingerprintIdentity, } from '@claudedeck/fingerprint';
import { MihomoSidecarManager, allocateDedicatedPorts, createManualProxyNode, parseProxyContent, probeNodeTcpLatency, verifyExitThroughProxy, } from '@claudedeck/proxy-core';
import { ProfileRuntimeManager } from '@claudedeck/runtime-driver';
import { AddManualProxyInputSchema, CreateProfileInputSchema, ImportProxyContentInputSchema, ProfileSchema, ProxyChainSchema, ProxySourceSchema, RemoteVpsConfigSchema, ResetIdentityModeSchema, SaveProxyChainInputSchema, UpdateProfileInputSchema, WorkbenchSurfaceSchema, assertZeroHostEnvLeak, buildIsolatedGuestEnv, isValidIanaTimezone, toGuestMountPath, validateAuthorizedMount, } from '@claudedeck/shared';
import { SecretVault } from './secret-vault.js';
import { DeckStateStore } from './state-store.js';
const MAX_SUBSCRIPTION_BYTES = 8 * 1024 * 1024;
const SUBSCRIPTION_TIMEOUT_MS = 15_000;
export const SENSITIVE_OUTBOUND_KEYS = [
    'password',
    'uuid',
    'private-key',
    'privateKeyPem',
    'obfs-password',
    'auth',
    'auth-str',
    'token',
];
const SENSITIVE_OUTBOUND_KEY_SET = new Set(SENSITIVE_OUTBOUND_KEYS);
export function extractAndStripNodeSecrets(outboundConfig) {
    const sanitizedOutbound = {};
    const secretPayload = {};
    for (const [key, value] of Object.entries(outboundConfig)) {
        if (SENSITIVE_OUTBOUND_KEY_SET.has(key)) {
            if (value !== undefined && value !== null && value !== '') {
                secretPayload[key] = value;
            }
        }
        else {
            sanitizedOutbound[key] = value;
        }
    }
    return { sanitizedOutbound, secretPayload };
}
function parseIpv6Words(ipv6) {
    let normalized = ipv6.toLowerCase();
    const lastColon = normalized.lastIndexOf(':');
    if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
        const ipv4Part = normalized.slice(lastColon + 1);
        if (!net.isIPv4(ipv4Part)) {
            return null;
        }
        const octets = ipv4Part.split('.').map((part) => Number.parseInt(part, 10));
        const hi = ((octets[0] << 8) | octets[1]).toString(16);
        const lo = ((octets[2] << 8) | octets[3]).toString(16);
        normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
    }
    const doubleColonParts = normalized.split('::');
    if (doubleColonParts.length > 2) {
        return null;
    }
    let hexGroups;
    if (doubleColonParts.length === 2) {
        const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
        const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
        const missing = 8 - left.length - right.length;
        if (missing < 1) {
            return null;
        }
        hexGroups = [...left, ...Array(missing).fill('0'), ...right];
    }
    else {
        hexGroups = normalized.split(':');
    }
    if (hexGroups.length !== 8) {
        return null;
    }
    const words = [];
    for (const group of hexGroups) {
        if (!/^[0-9a-f]{1,4}$/.test(group)) {
            return null;
        }
        words.push(Number.parseInt(group, 16));
    }
    return words;
}
export function isForbiddenSubscriptionIp(rawIp) {
    const cleaned = (rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '').trim();
    if (!cleaned) {
        return true;
    }
    if (net.isIPv4(cleaned)) {
        const parts = cleaned.split('.').map((p) => Number.parseInt(p, 10));
        const a = parts[0];
        const b = parts[1];
        if (a === 0)
            return true; // 0.0.0.0/8
        if (a === 10)
            return true; // 10.0.0.0/8
        if (a === 127)
            return true; // 127.0.0.0/8
        if (a === 169 && b === 254)
            return true; // 169.254.0.0/16
        if (a === 172 && b >= 16 && b <= 31)
            return true; // 172.16.0.0/12
        if (a === 192 && b === 168)
            return true; // 192.168.0.0/16
        if (a === 100 && b >= 64 && b <= 127)
            return true; // 100.64.0.0/10 (CGNAT)
        if (a >= 224)
            return true; // Multicast & reserved
        return false;
    }
    if (net.isIPv6(cleaned)) {
        const words = parseIpv6Words(cleaned);
        if (!words) {
            return true;
        }
        const allZeroPrefix5 = words[0] === 0 &&
            words[1] === 0 &&
            words[2] === 0 &&
            words[3] === 0 &&
            words[4] === 0;
        if (allZeroPrefix5 && words[5] === 0) {
            // :: (unspecified) and ::1 (loopback)
            if (words[6] === 0 && (words[7] === 0 || words[7] === 1)) {
                return true;
            }
            // IPv4-compatible ::w.x.y.z
            const a = (words[6] >> 8) & 0xff;
            const b = words[6] & 0xff;
            const c = (words[7] >> 8) & 0xff;
            const d = words[7] & 0xff;
            return isForbiddenSubscriptionIp(`${a}.${b}.${c}.${d}`);
        }
        // IPv4-mapped IPv6 ::ffff:0:0/96
        if (allZeroPrefix5 && words[5] === 0xffff) {
            const a = (words[6] >> 8) & 0xff;
            const b = words[6] & 0xff;
            const c = (words[7] >> 8) & 0xff;
            const d = words[7] & 0xff;
            return isForbiddenSubscriptionIp(`${a}.${b}.${c}.${d}`);
        }
        // fc00::/7 (Unique Local)
        if ((words[0] & 0xfe00) === 0xfc00) {
            return true;
        }
        // fe80::/10 (Link-Local)
        if ((words[0] & 0xffc0) === 0xfe80) {
            return true;
        }
        // ff00::/8 (Multicast)
        if ((words[0] & 0xff00) === 0xff00) {
            return true;
        }
        return false;
    }
    return false;
}
export function isPrivateOrLoopbackHost(hostname) {
    const lower = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (!lower ||
        lower === 'localhost' ||
        lower.endsWith('.localhost') ||
        lower.endsWith('.local')) {
        return true;
    }
    const withoutZone = (lower.split('%')[0] ?? '').trim();
    if (net.isIP(withoutZone) !== 0) {
        return isForbiddenSubscriptionIp(withoutZone);
    }
    return false;
}
async function defaultFetchHttpsText(urlString, redirectsLeft = 3) {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'https:') {
        throw new Error('Subscription URLs must strictly use https:// transport.');
    }
    const rawHostname = parsed.hostname.replace(/^\[|\]$/g, '');
    if (isPrivateOrLoopbackHost(rawHostname)) {
        throw new Error(`Refusing subscription fetch to private or loopback host "${parsed.hostname}".`);
    }
    const resolvedRecords = await dns.promises.lookup(rawHostname, { all: true, verbatim: true });
    if (resolvedRecords.length === 0) {
        throw new Error(`Unable to resolve subscription host "${rawHostname}".`);
    }
    for (const rec of resolvedRecords) {
        if (isForbiddenSubscriptionIp(rec.address)) {
            throw new Error(`Refusing subscription fetch to "${rawHostname}": resolved to forbidden private or local IP "${rec.address}".`);
        }
    }
    const pinnedLookup = (_hostname, opts, cb) => {
        const wantAll = typeof opts === 'object' && opts !== null && Boolean(opts.all);
        if (wantAll) {
            cb(null, resolvedRecords);
            return;
        }
        const chosen = resolvedRecords[0];
        cb(null, chosen.address, chosen.family);
    };
    return new Promise((resolve, reject) => {
        const req = https.get(parsed, {
            timeout: SUBSCRIPTION_TIMEOUT_MS,
            lookup: pinnedLookup,
            headers: {
                'User-Agent': 'ClashMetaForClaudeDeck/1.0',
                Accept: 'text/plain, application/yaml, */*',
            },
        }, (res) => {
            const status = res.statusCode ?? 0;
            if (status >= 300 && status < 400 && res.headers.location) {
                res.resume();
                if (redirectsLeft <= 0) {
                    reject(new Error('Subscription URL exceeded maximum redirect depth.'));
                    return;
                }
                const nextUrl = new URL(res.headers.location, parsed).toString();
                defaultFetchHttpsText(nextUrl, redirectsLeft - 1).then(resolve, reject);
                return;
            }
            if (status < 200 || status >= 300) {
                res.resume();
                reject(new Error(`Subscription fetch failed with HTTP ${status}.`));
                return;
            }
            const chunks = [];
            let totalBytes = 0;
            res.on('data', (chunk) => {
                totalBytes += chunk.length;
                if (totalBytes > MAX_SUBSCRIPTION_BYTES) {
                    req.destroy(new Error('Subscription payload exceeds 8 MiB safety limit.'));
                    return;
                }
                chunks.push(chunk);
            });
            res.on('end', () => {
                resolve(Buffer.concat(chunks).toString('utf8'));
            });
            res.on('error', reject);
        });
        req.on('timeout', () => {
            req.destroy(new Error('Subscription HTTPS fetch timed out.'));
        });
        req.on('error', reject);
    });
}
export class DeckService {
    dataDir;
    vault;
    store;
    directoryPicker;
    httpsFetch;
    mihomo;
    runtimeManager;
    verifyExitFn;
    probeLatencyFn;
    lastEgressByProfile = new Map();
    constructor(options) {
        this.dataDir = path.resolve(options.dataDir);
        this.vault = new SecretVault({
            dataDir: this.dataDir,
            safeStorage: options.safeStorage ?? null,
        });
        this.store = new DeckStateStore({ dataDir: this.dataDir });
        this.directoryPicker = options.directoryPicker;
        this.httpsFetch = options.httpsFetch ?? ((url) => defaultFetchHttpsText(url));
        this.verifyExitFn = options.verifyExitFn ?? verifyExitThroughProxy;
        this.probeLatencyFn = options.probeLatencyFn ?? probeNodeTcpLatency;
        this.mihomo =
            options.mihomoManager ??
                new MihomoSidecarManager({
                    workDir: path.join(this.dataDir, 'mihomo'),
                });
        this.runtimeManager =
            options.runtimeManager ??
                new ProfileRuntimeManager({
                    workRootDir: this.dataDir,
                    verifyEgress: (profile) => this.verifyProfileEgress(profile.id),
                    buildChromiumArgs: (fp, geo) => buildChromiumFingerprintArgs(fp, geo),
                    resolveSecret: (secretId) => this.vault.getSecret(secretId),
                });
        this.migratePlaintextNodeSecretsIfNeeded();
    }
    async listProfiles() {
        const { profiles } = this.store.getState();
        return profiles.map((p) => {
            const live = this.runtimeManager.getStatus(p.id);
            if (live && live.status !== p.status) {
                return { ...p, status: live.status };
            }
            return p;
        });
    }
    async previewFingerprint() {
        return generateFingerprint();
    }
    async createProfile(rawInput) {
        const input = CreateProfileInputSchema.parse(rawInput);
        const current = this.store.getState();
        // Validate all authorized mounts upfront (blocks /, $HOME, ~/.ssh, ~/.claude, symlinks, overlaps)
        const validatedMounts = [];
        for (const m of input.initialMounts) {
            const checked = validateAuthorizedMount(m, validatedMounts);
            validatedMounts.push(checked);
        }
        // Validate proxy target exists if specified
        if (input.proxyTargetId !== null) {
            this.assertValidProxyTarget(current, input.proxyMode, input.proxyTargetId);
        }
        // Encrypt remote VPS credential token at rest if configured
        let remoteVps = null;
        if (input.remoteVps) {
            const secretId = this.vault.putSecret(input.remoteVps.credentialToken);
            remoteVps = RemoteVpsConfigSchema.parse({
                endpointUrl: input.remoteVps.endpointUrl,
                pinnedCertSha256: input.remoteVps.pinnedCertSha256,
                credentialSecretId: secretId,
            });
        }
        const ports = allocateDedicatedPorts(current.profiles.map((p) => p.proxy));
        const fingerprint = generateFingerprint(input.fingerprintOverrides);
        const nowIso = new Date().toISOString();
        const profile = ProfileSchema.parse({
            id: crypto.randomUUID(),
            name: input.name.trim(),
            group: input.group.trim() || 'Default',
            tags: input.tags.map((t) => t.trim()).filter(Boolean),
            notes: input.notes,
            accentColor: input.accentColor,
            runtimeMode: input.runtimeMode,
            fingerprint,
            geo: {
                timezoneMode: 'auto-from-proxy',
                localeMode: input.localeMode,
                resolvedExitIp: null,
                resolvedCountryCode: null,
                resolvedCity: null,
                resolvedAsn: null,
                resolvedTimezone: null,
                resolvedLocale: 'en_US.UTF-8',
                resolvedBrowserLang: 'en-US',
                lastVerifiedAt: null,
            },
            proxy: {
                mode: input.proxyMode,
                targetId: input.proxyTargetId,
                expectedCountryCode: input.expectedCountryCode,
                dedicatedMixedPort: ports.dedicatedMixedPort,
                dedicatedDnsPort: ports.dedicatedDnsPort,
            },
            authorizedMounts: validatedMounts,
            remoteVps,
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
        this.store.mutate((draft) => {
            draft.profiles.push(profile);
        });
        if (profile.proxy.targetId) {
            await this.syncMihomoSidecarSafe();
        }
        return profile;
    }
    async updateProfile(rawInput) {
        const input = UpdateProfileInputSchema.parse(rawInput);
        const updated = this.store.mutate((draft) => {
            const idx = draft.profiles.findIndex((p) => p.id === input.id);
            if (idx === -1) {
                throw new Error(`Profile "${input.id}" not found.`);
            }
            const existing = draft.profiles[idx];
            const nextProxyMode = input.proxyMode ?? existing.proxy.mode;
            const nextProxyTargetId = input.proxyTargetId !== undefined ? input.proxyTargetId : existing.proxy.targetId;
            const nextExpectedCountryCode = input.expectedCountryCode !== undefined
                ? input.expectedCountryCode
                : existing.proxy.expectedCountryCode;
            const nextLocaleMode = input.localeMode ?? existing.geo.localeMode;
            const nextRuntimeMode = input.runtimeMode ?? existing.runtimeMode;
            const remoteVpsChanging = (() => {
                if (input.remoteVps === undefined) {
                    return false;
                }
                if (input.remoteVps === null) {
                    return existing.remoteVps !== null;
                }
                if (existing.remoteVps === null) {
                    return true;
                }
                if (input.remoteVps.endpointUrl !== existing.remoteVps.endpointUrl ||
                    input.remoteVps.pinnedCertSha256 !== existing.remoteVps.pinnedCertSha256) {
                    return true;
                }
                if (input.remoteVps.credentialToken !== undefined) {
                    const currentToken = this.vault.getSecret(existing.remoteVps.credentialSecretId);
                    return input.remoteVps.credentialToken !== currentToken;
                }
                return false;
            })();
            const securityFieldChanging = nextProxyMode !== existing.proxy.mode ||
                nextProxyTargetId !== existing.proxy.targetId ||
                nextExpectedCountryCode !== existing.proxy.expectedCountryCode ||
                nextLocaleMode !== existing.geo.localeMode ||
                nextRuntimeMode !== existing.runtimeMode ||
                remoteVpsChanging;
            if (this.runtimeManager.getStatus(existing.id)?.status === 'running' &&
                securityFieldChanging) {
                throw new Error('Cannot modify proxy, locale, or runtime target while profile is running. Stop the profile first.');
            }
            if (nextProxyTargetId !== null) {
                this.assertValidProxyTarget(draft, nextProxyMode, nextProxyTargetId);
            }
            const proxyChanged = nextProxyMode !== existing.proxy.mode || nextProxyTargetId !== existing.proxy.targetId;
            let nextRemoteVps = existing.remoteVps;
            if (input.remoteVps === null) {
                if (existing.remoteVps?.credentialSecretId) {
                    this.vault.deleteSecret(existing.remoteVps.credentialSecretId);
                }
                nextRemoteVps = null;
            }
            else if (input.remoteVps !== undefined) {
                let credentialSecretId = existing.remoteVps?.credentialSecretId ?? '';
                if (input.remoteVps.credentialToken) {
                    credentialSecretId = this.vault.putSecret(input.remoteVps.credentialToken, credentialSecretId || undefined);
                }
                else if (!credentialSecretId) {
                    throw new Error('Remote VPS configuration requires a credential token.');
                }
                nextRemoteVps = RemoteVpsConfigSchema.parse({
                    endpointUrl: input.remoteVps.endpointUrl,
                    pinnedCertSha256: input.remoteVps.pinnedCertSha256,
                    credentialSecretId,
                });
            }
            const nextGeo = proxyChanged
                ? {
                    ...existing.geo,
                    localeMode: nextLocaleMode,
                    resolvedExitIp: null,
                    resolvedCountryCode: null,
                    resolvedCity: null,
                    resolvedAsn: null,
                    resolvedTimezone: null,
                    lastVerifiedAt: null,
                }
                : {
                    ...existing.geo,
                    localeMode: nextLocaleMode,
                };
            const candidate = ProfileSchema.parse({
                ...existing,
                name: input.name !== undefined ? input.name.trim() : existing.name,
                group: input.group !== undefined ? input.group.trim() : existing.group,
                tags: input.tags !== undefined ? input.tags : existing.tags,
                notes: input.notes !== undefined ? input.notes : existing.notes,
                accentColor: input.accentColor ?? existing.accentColor,
                runtimeMode: nextRuntimeMode,
                geo: nextGeo,
                proxy: {
                    ...existing.proxy,
                    mode: nextProxyMode,
                    targetId: nextProxyTargetId,
                    expectedCountryCode: nextExpectedCountryCode,
                },
                remoteVps: nextRemoteVps,
                updatedAt: new Date().toISOString(),
            });
            draft.profiles[idx] = candidate;
            return candidate;
        });
        await this.syncMihomoSidecarSafe();
        return updated;
    }
    async deleteProfile(profileId) {
        const existing = this.store.getState().profiles.find((p) => p.id === profileId);
        if (!existing) {
            throw new Error(`Profile "${profileId}" not found.`);
        }
        const live = this.runtimeManager.getStatus(profileId);
        if (live && live.status === 'running') {
            await this.runtimeManager.stop(profileId).catch(() => undefined);
        }
        const secretIdsToRemove = [];
        this.store.mutate((draft) => {
            const target = draft.profiles.find((p) => p.id === profileId);
            if (!target) {
                throw new Error(`Profile "${profileId}" not found.`);
            }
            if (target.remoteVps?.credentialSecretId) {
                secretIdsToRemove.push(target.remoteVps.credentialSecretId);
            }
            draft.profiles = draft.profiles.filter((p) => p.id !== profileId);
        });
        for (const secretId of secretIdsToRemove) {
            this.vault.deleteSecret(secretId);
        }
        this.cleanupProfileRuntimeArtifacts(profileId);
        this.lastEgressByProfile.delete(profileId);
        await this.syncMihomoSidecarSafe();
    }
    async cloneProfile(profileId, newName) {
        const cloned = this.store.mutate((draft) => {
            const source = draft.profiles.find((p) => p.id === profileId);
            if (!source) {
                throw new Error(`Profile "${profileId}" not found.`);
            }
            const ports = allocateDedicatedPorts(draft.profiles.map((p) => p.proxy));
            const freshFp = cloneFingerprintIdentity(source.fingerprint);
            const nowIso = new Date().toISOString();
            const clonedMounts = source.authorizedMounts.map((m) => ({
                ...m,
                id: crypto.randomUUID(),
            }));
            let clonedRemoteVps = null;
            if (source.remoteVps) {
                const existingToken = this.vault.getSecret(source.remoteVps.credentialSecretId);
                if (existingToken) {
                    const newSecretId = this.vault.putSecret(existingToken);
                    clonedRemoteVps = {
                        ...source.remoteVps,
                        credentialSecretId: newSecretId,
                    };
                }
            }
            const candidate = ProfileSchema.parse({
                ...source,
                id: crypto.randomUUID(),
                name: (newName?.trim() || `${source.name} (Clone)`).slice(0, 80),
                fingerprint: freshFp,
                geo: {
                    timezoneMode: 'auto-from-proxy',
                    localeMode: source.geo.localeMode,
                    resolvedExitIp: null,
                    resolvedCountryCode: null,
                    resolvedCity: null,
                    resolvedAsn: null,
                    resolvedTimezone: null,
                    resolvedLocale: 'en_US.UTF-8',
                    resolvedBrowserLang: 'en-US',
                    lastVerifiedAt: null,
                },
                proxy: {
                    ...source.proxy,
                    dedicatedMixedPort: ports.dedicatedMixedPort,
                    dedicatedDnsPort: ports.dedicatedDnsPort,
                },
                authorizedMounts: clonedMounts,
                remoteVps: clonedRemoteVps,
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
            draft.profiles.push(candidate);
            return candidate;
        });
        if (cloned.proxy.targetId) {
            await this.syncMihomoSidecarSafe();
        }
        return cloned;
    }
    async resetProfileIdentity(profileId, rawMode) {
        const mode = ResetIdentityModeSchema.parse(rawMode);
        const live = this.runtimeManager.getStatus(profileId);
        if (live && live.status === 'running') {
            await this.runtimeManager.stop(profileId);
        }
        const updatedProfile = this.store.mutate((draft) => {
            const idx = draft.profiles.findIndex((p) => p.id === profileId);
            if (idx === -1) {
                throw new Error(`Profile "${profileId}" not found.`);
            }
            const existing = draft.profiles[idx];
            const rotated = rotateFingerprintIdentity(existing.fingerprint, mode);
            const updated = ProfileSchema.parse({
                ...existing,
                fingerprint: rotated,
                claudeAccount: mode === 'full'
                    ? {
                        email: null,
                        plan: null,
                        desktopAuthorized: false,
                        codeAuthorized: false,
                        autoDispatch: false,
                    }
                    : existing.claudeAccount,
                status: 'stopped',
                lastError: null,
                updatedAt: new Date().toISOString(),
            });
            draft.profiles[idx] = updated;
            return updated;
        });
        if (mode === 'full') {
            this.cleanupProfileRuntimeArtifacts(profileId);
        }
        return updatedProfile;
    }
    async addAuthorizedMount(profileId, mount) {
        return this.store.mutate((draft) => {
            const idx = draft.profiles.findIndex((p) => p.id === profileId);
            if (idx === -1) {
                throw new Error(`Profile "${profileId}" not found.`);
            }
            const existing = draft.profiles[idx];
            if (existing.authorizedMounts.length >= 16) {
                throw new Error('Maximum of 16 authorized project mounts reached for this profile.');
            }
            const checked = validateAuthorizedMount(mount, existing.authorizedMounts);
            const updated = ProfileSchema.parse({
                ...existing,
                authorizedMounts: [...existing.authorizedMounts, checked],
                updatedAt: new Date().toISOString(),
            });
            draft.profiles[idx] = updated;
            return updated;
        });
    }
    async removeAuthorizedMount(profileId, mountId) {
        return this.store.mutate((draft) => {
            const idx = draft.profiles.findIndex((p) => p.id === profileId);
            if (idx === -1) {
                throw new Error(`Profile "${profileId}" not found.`);
            }
            const existing = draft.profiles[idx];
            const nextMounts = existing.authorizedMounts.filter((m) => m.id !== mountId);
            const updated = ProfileSchema.parse({
                ...existing,
                authorizedMounts: nextMounts,
                updatedAt: new Date().toISOString(),
            });
            draft.profiles[idx] = updated;
            return updated;
        });
    }
    async pickProjectDirectory() {
        if (!this.directoryPicker) {
            return null;
        }
        return this.directoryPicker();
    }
    async getProxiesState() {
        const state = this.store.getState();
        return {
            sources: state.proxySources,
            nodes: state.proxyNodes.map((n) => ({
                ...n,
                outboundConfig: extractAndStripNodeSecrets(n.outboundConfig).sanitizedOutbound,
            })),
            chains: state.proxyChains,
            mihomoRunning: this.mihomo.isRunning(),
            mihomoBinaryPath: this.mihomo.findBinaryPath(),
        };
    }
    async importProxyContent(rawInput) {
        const input = ImportProxyContentInputSchema.parse(rawInput);
        const sourceId = `src_${crypto.randomUUID()}`;
        let rawContent = input.contentOrUrl;
        let sourceSecretId = null;
        if (input.kind === 'subscription-url') {
            const urlTrimmed = input.contentOrUrl.trim();
            rawContent = await this.httpsFetch(urlTrimmed);
            sourceSecretId = this.vault.putSecret(urlTrimmed);
        }
        const parsed = parseProxyContent({
            sourceId,
            sourceName: input.sourceName.trim(),
            content: rawContent,
        });
        if (parsed.nodes.length === 0) {
            if (sourceSecretId) {
                this.vault.deleteSecret(sourceSecretId);
            }
            const warningSuffix = parsed.warnings.length > 0 ? ` (${parsed.warnings.join('; ')})` : '';
            throw new Error(`No supported proxy nodes found in imported content.${warningSuffix}`);
        }
        const nowIso = new Date().toISOString();
        const sourceRecord = ProxySourceSchema.parse({
            id: sourceId,
            name: input.sourceName.trim(),
            kind: input.kind,
            nodeCount: parsed.nodes.length,
            secretRefId: sourceSecretId,
            updatedAt: nowIso,
        });
        const sanitizedNodes = parsed.nodes.map((node) => {
            const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(node.outboundConfig);
            const secretRefId = Object.keys(secretPayload).length > 0
                ? this.vault.putSecret(JSON.stringify(secretPayload), node.secretRefId ?? undefined)
                : null;
            return {
                ...node,
                outboundConfig: sanitizedOutbound,
                secretRefId,
            };
        });
        this.store.mutate((draft) => {
            draft.proxySources.push(sourceRecord);
            draft.proxyNodes.push(...sanitizedNodes);
        });
        await this.syncMihomoSidecarSafe();
        return this.getProxiesState();
    }
    async addManualProxy(rawInput) {
        const input = AddManualProxyInputSchema.parse(rawInput);
        this.store.mutate((draft) => {
            let manualSource = draft.proxySources.find((s) => s.kind === 'manual');
            const nowIso = new Date().toISOString();
            if (!manualSource) {
                manualSource = ProxySourceSchema.parse({
                    id: 'src_manual_default',
                    name: 'Manual Nodes',
                    kind: 'manual',
                    nodeCount: 0,
                    secretRefId: null,
                    updatedAt: nowIso,
                });
                draft.proxySources.push(manualSource);
            }
            const createdNode = createManualProxyNode(manualSource.id, input);
            const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(createdNode.outboundConfig);
            if (input.privateKeyPem && secretPayload['private-key'] === undefined) {
                secretPayload['private-key'] = input.privateKeyPem;
            }
            if (input.password &&
                secretPayload.password === undefined &&
                secretPayload.uuid === undefined) {
                secretPayload.password = input.password;
            }
            const secretRefId = Object.keys(secretPayload).length > 0
                ? this.vault.putSecret(JSON.stringify(secretPayload), createdNode.secretRefId ?? undefined)
                : null;
            draft.proxyNodes.push({
                ...createdNode,
                outboundConfig: sanitizedOutbound,
                secretRefId,
            });
            manualSource.nodeCount = draft.proxyNodes.filter((n) => n.sourceId === manualSource.id).length;
            manualSource.updatedAt = nowIso;
        });
        await this.syncMihomoSidecarSafe();
        return this.getProxiesState();
    }
    async deleteProxySource(sourceId) {
        const initialState = this.store.getState();
        const initialSource = initialState.proxySources.find((s) => s.id === sourceId);
        if (!initialSource) {
            throw new Error(`Proxy source "${sourceId}" not found.`);
        }
        const previewRemovedNodeIds = new Set(initialState.proxyNodes.filter((n) => n.sourceId === sourceId).map((n) => n.id));
        const previewRemovedChainIds = new Set(initialState.proxyChains
            .filter((chain) => chain.hopNodeIds.some((hopId) => previewRemovedNodeIds.has(hopId)))
            .map((chain) => chain.id));
        for (const p of initialState.profiles) {
            const boundToAffected = (p.proxy.mode === 'node' &&
                p.proxy.targetId !== null &&
                previewRemovedNodeIds.has(p.proxy.targetId)) ||
                (p.proxy.mode === 'chain' &&
                    p.proxy.targetId !== null &&
                    previewRemovedChainIds.has(p.proxy.targetId));
            if (boundToAffected && this.runtimeManager.getStatus(p.id)?.status === 'running') {
                await this.stopProfileRuntime(p.id);
            }
        }
        const secretIdsToRemove = [];
        this.store.mutate((draft) => {
            const source = draft.proxySources.find((s) => s.id === sourceId);
            if (!source) {
                throw new Error(`Proxy source "${sourceId}" not found.`);
            }
            if (source.secretRefId) {
                secretIdsToRemove.push(source.secretRefId);
            }
            const removedNodeIds = new Set();
            for (const node of draft.proxyNodes) {
                if (node.sourceId === sourceId) {
                    removedNodeIds.add(node.id);
                    if (node.secretRefId) {
                        secretIdsToRemove.push(node.secretRefId);
                    }
                }
            }
            draft.proxySources = draft.proxySources.filter((s) => s.id !== sourceId);
            draft.proxyNodes = draft.proxyNodes.filter((n) => n.sourceId !== sourceId);
            const removedChainIds = new Set();
            draft.proxyChains = draft.proxyChains.filter((chain) => {
                const broken = chain.hopNodeIds.some((hopId) => removedNodeIds.has(hopId));
                if (broken) {
                    removedChainIds.add(chain.id);
                }
                return !broken;
            });
            for (const profile of draft.profiles) {
                if ((profile.proxy.mode === 'node' &&
                    profile.proxy.targetId &&
                    removedNodeIds.has(profile.proxy.targetId)) ||
                    (profile.proxy.mode === 'chain' &&
                        profile.proxy.targetId &&
                        removedChainIds.has(profile.proxy.targetId))) {
                    profile.proxy.targetId = null;
                    profile.updatedAt = new Date().toISOString();
                }
            }
        });
        for (const secretId of secretIdsToRemove) {
            this.vault.deleteSecret(secretId);
        }
        await this.syncMihomoSidecarSafe();
        return this.getProxiesState();
    }
    async saveProxyChain(rawInput) {
        const input = SaveProxyChainInputSchema.parse(rawInput);
        const uniqueHops = new Set(input.hopNodeIds);
        if (uniqueHops.size !== input.hopNodeIds.length) {
            throw new Error('Proxy chain cannot contain duplicate hop nodes (self-loop forbidden).');
        }
        this.store.mutate((draft) => {
            const nodeIdSet = new Set(draft.proxyNodes.map((n) => n.id));
            for (const hopId of input.hopNodeIds) {
                if (!nodeIdSet.has(hopId)) {
                    throw new Error(`Proxy node "${hopId}" in chain does not exist.`);
                }
            }
            const chainRecord = ProxyChainSchema.parse({
                id: input.id?.trim() || `chain_${crypto.randomUUID()}`,
                name: input.name.trim(),
                hopNodeIds: input.hopNodeIds,
            });
            const existingIdx = draft.proxyChains.findIndex((c) => c.id === chainRecord.id);
            if (existingIdx >= 0) {
                draft.proxyChains[existingIdx] = chainRecord;
            }
            else {
                draft.proxyChains.push(chainRecord);
            }
        });
        await this.syncMihomoSidecarSafe();
        return this.getProxiesState();
    }
    async deleteProxyChain(chainId) {
        const initialState = this.store.getState();
        for (const p of initialState.profiles) {
            if (p.proxy.mode === 'chain' &&
                p.proxy.targetId === chainId &&
                this.runtimeManager.getStatus(p.id)?.status === 'running') {
                await this.stopProfileRuntime(p.id);
            }
        }
        this.store.mutate((draft) => {
            draft.proxyChains = draft.proxyChains.filter((c) => c.id !== chainId);
            for (const profile of draft.profiles) {
                if (profile.proxy.mode === 'chain' && profile.proxy.targetId === chainId) {
                    profile.proxy.targetId = null;
                    profile.updatedAt = new Date().toISOString();
                }
            }
        });
        await this.syncMihomoSidecarSafe();
        return this.getProxiesState();
    }
    async probeNodesLatency(nodeIds) {
        const state = this.store.getState();
        const targetSet = nodeIds && nodeIds.length > 0 ? new Set(nodeIds) : null;
        const targets = state.proxyNodes.filter((n) => (targetSet ? targetSet.has(n.id) : true));
        const results = new Map();
        const concurrency = 6;
        for (let i = 0; i < targets.length; i += concurrency) {
            const batch = targets.slice(i, i + concurrency);
            await Promise.all(batch.map(async (node) => {
                try {
                    const latency = await this.probeLatencyFn({ server: node.server, port: node.port }, 4000);
                    results.set(node.id, {
                        latencyMs: latency,
                        lastError: latency === null ? 'TCP handshake timeout / unreachable' : null,
                    });
                }
                catch (err) {
                    results.set(node.id, {
                        latencyMs: null,
                        lastError: err instanceof Error ? err.message : String(err),
                    });
                }
            }));
        }
        this.store.mutate((draft) => {
            for (const node of draft.proxyNodes) {
                const res = results.get(node.id);
                if (res) {
                    node.latencyMs = res.latencyMs;
                    node.lastError = res.lastError;
                }
            }
        });
        return this.getProxiesState();
    }
    async verifyProfileEgress(profileId) {
        const state = this.store.getState();
        const profile = state.profiles.find((p) => p.id === profileId);
        if (!profile) {
            throw new Error(`Profile "${profileId}" not found.`);
        }
        if (!profile.proxy.targetId) {
            const failResult = {
                ok: false,
                exitIp: null,
                countryCode: null,
                countryName: null,
                city: null,
                asn: null,
                timezone: null,
                alignedLocale: null,
                alignedBrowserLang: null,
                latencyMs: null,
                checkedAt: new Date().toISOString(),
                error: 'Fail-Closed Gate: No proxy node or chain is bound to this profile.',
            };
            this.lastEgressByProfile.set(profileId, failResult);
            this.store.mutate((draft) => {
                const target = draft.profiles.find((p) => p.id === profileId);
                if (target) {
                    target.lastError = failResult.error;
                    target.updatedAt = new Date().toISOString();
                }
            });
            return failResult;
        }
        await this.syncMihomoSidecar();
        const checkResult = await this.verifyExitFn({
            mixedPort: profile.proxy.dedicatedMixedPort,
            expectedCountryCode: profile.proxy.expectedCountryCode,
            localeMode: profile.geo.localeMode,
        });
        this.lastEgressByProfile.set(profileId, checkResult);
        const liveRuntime = this.runtimeManager.getStatus(profileId);
        this.store.mutate((draft) => {
            const target = draft.profiles.find((p) => p.id === profileId);
            if (!target)
                return;
            if (checkResult.ok && checkResult.timezone) {
                target.geo = {
                    timezoneMode: 'auto-from-proxy',
                    localeMode: target.geo.localeMode,
                    resolvedExitIp: checkResult.exitIp,
                    resolvedCountryCode: checkResult.countryCode,
                    resolvedCity: checkResult.city,
                    resolvedAsn: checkResult.asn,
                    resolvedTimezone: checkResult.timezone,
                    resolvedLocale: checkResult.alignedLocale ?? 'en_US.UTF-8',
                    resolvedBrowserLang: checkResult.alignedBrowserLang ?? 'en-US',
                    lastVerifiedAt: checkResult.checkedAt,
                };
                target.lastError = null;
            }
            else {
                target.lastError = checkResult.error ?? 'Proxy egress verification failed.';
            }
            if (liveRuntime) {
                target.status = liveRuntime.status;
            }
            target.updatedAt = new Date().toISOString();
        });
        return checkResult;
    }
    async startProfileRuntime(profileId) {
        const state = this.store.getState();
        const profile = state.profiles.find((p) => p.id === profileId);
        if (!profile) {
            throw new Error(`Profile "${profileId}" not found.`);
        }
        try {
            // runtimeManager.start runs verifyProfileEgress preflight, which syncs Mihomo once
            const instance = await this.runtimeManager.start(profile, (secretId) => this.vault.getSecret(secretId));
            this.store.mutate((draft) => {
                const target = draft.profiles.find((p) => p.id === profileId);
                if (target) {
                    target.status = instance.status;
                    target.lastError = null;
                    if (instance.appliedEnv.TZ && isValidIanaTimezone(instance.appliedEnv.TZ)) {
                        target.geo.resolvedTimezone = instance.appliedEnv.TZ;
                    }
                    if (instance.appliedEnv.LANG && /^en_[A-Z]{2}\.UTF-8$/.test(instance.appliedEnv.LANG)) {
                        target.geo.resolvedLocale = instance.appliedEnv.LANG;
                    }
                    target.updatedAt = new Date().toISOString();
                }
            });
            return instance;
        }
        catch (err) {
            const message = err instanceof Error ? err.message : String(err);
            this.store.mutate((draft) => {
                const target = draft.profiles.find((p) => p.id === profileId);
                if (target) {
                    target.status = 'error';
                    target.lastError = message;
                    target.updatedAt = new Date().toISOString();
                }
            });
            throw err;
        }
    }
    async stopProfileRuntime(profileId) {
        const instance = await this.runtimeManager.stop(profileId);
        this.store.mutate((draft) => {
            const target = draft.profiles.find((p) => p.id === profileId);
            if (target) {
                target.status = 'stopped';
                target.updatedAt = new Date().toISOString();
            }
        });
        return instance;
    }
    async openWorkbenchSurface(profileId, rawSurface) {
        const surface = WorkbenchSurfaceSchema.parse(rawSurface);
        return this.runtimeManager.openSurface(profileId, surface);
    }
    async getRuntimeStatus(profileId) {
        return this.runtimeManager.getStatus(profileId);
    }
    async getProfileDiagnostics(profileId) {
        const state = this.store.getState();
        const profile = state.profiles.find((p) => p.id === profileId);
        if (!profile) {
            throw new Error(`Profile "${profileId}" not found.`);
        }
        const runtime = this.runtimeManager.getStatus(profileId);
        const lastEgress = this.lastEgressByProfile.get(profileId) ?? null;
        // 1. proxy-bound
        let boundTargetLabel = null;
        if (profile.proxy.targetId) {
            if (profile.proxy.mode === 'node') {
                const node = state.proxyNodes.find((n) => n.id === profile.proxy.targetId);
                if (node) {
                    boundTargetLabel = `${node.name} (${node.protocol.toUpperCase()} ${node.server}:${node.port})`;
                }
            }
            else {
                const chain = state.proxyChains.find((c) => c.id === profile.proxy.targetId);
                if (chain) {
                    boundTargetLabel = `${chain.name} (${chain.hopNodeIds.length}-hop chain)`;
                }
            }
        }
        const proxyBoundPassed = Boolean(boundTargetLabel);
        // 2. egress-verified
        const countryGuardOk = !profile.proxy.expectedCountryCode ||
            profile.geo.resolvedCountryCode === profile.proxy.expectedCountryCode;
        const egressVerifiedPassed = Boolean(profile.geo.resolvedExitIp && profile.geo.lastVerifiedAt && countryGuardOk);
        // 3. tz-locale-aligned
        const hasValidTz = Boolean(profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone));
        const hasValidEnglishLocale = /^en_[A-Z]{2}\.UTF-8$/.test(profile.geo.resolvedLocale);
        const runtimeTzMatches = !runtime ||
            (runtime.appliedEnv.TZ === profile.geo.resolvedTimezone &&
                runtime.appliedEnv.LANG === profile.geo.resolvedLocale);
        const tzLocalePassed = hasValidTz && hasValidEnglishLocale && runtimeTzMatches;
        // 4. mounts-jailed
        let mountsPassed = true;
        let mountsDetail = '';
        if (profile.authorizedMounts.length === 0) {
            mountsDetail =
                '0 host mounts exposed (strict zero-mount isolation; $HOME and dotfiles unmounted).';
        }
        else {
            try {
                const checkedSoFar = [];
                for (const m of profile.authorizedMounts) {
                    const revalidated = validateAuthorizedMount({ hostPath: m.hostPath, guestAlias: m.guestAlias, readOnly: m.readOnly }, checkedSoFar, { id: m.id });
                    checkedSoFar.push(revalidated);
                }
                const guestAliases = profile.authorizedMounts
                    .map((m) => `${toGuestMountPath(m.guestAlias)}${m.readOnly ? ':ro' : ':rw'}`)
                    .join(', ');
                mountsDetail = `All ${profile.authorizedMounts.length} project mounts canonicalized & jailed (${guestAliases}); zero $HOME / dotfile mount.`;
            }
            catch (err) {
                mountsPassed = false;
                mountsDetail = err instanceof Error ? err.message : String(err);
            }
        }
        // 5. env-sanitized
        let envPassed = true;
        let envDetail = '';
        try {
            const candidateTz = profile.geo.resolvedTimezone && isValidIanaTimezone(profile.geo.resolvedTimezone)
                ? profile.geo.resolvedTimezone
                : 'UTC';
            const envToCheck = runtime?.appliedEnv ??
                buildIsolatedGuestEnv({
                    tz: candidateTz,
                    posixLocale: profile.geo.resolvedLocale,
                    workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
                    workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
                    proxyHost: '127.0.0.1',
                    proxyPort: profile.proxy.dedicatedMixedPort,
                });
            let hostUsername;
            try {
                hostUsername = os.userInfo().username;
            }
            catch {
                hostUsername = undefined;
            }
            assertZeroHostEnvLeak(envToCheck, {
                hostHomeDir: os.homedir(),
                hostUsername,
            });
            envDetail = `Zero host process.env inheritance — ANTHROPIC_*, CLAUDE_*, SSH_*, $HOME, and $USER stripped (guest HOME=${profile.fingerprint.guestUsers.workspaceHome}).`;
        }
        catch (err) {
            envPassed = false;
            envDetail = err instanceof Error ? err.message : String(err);
        }
        return {
            profile: runtime ? { ...profile, status: runtime.status } : profile,
            runtime,
            lastEgress,
            securityChecks: [
                {
                    id: 'proxy-bound',
                    label: 'Dedicated Fail-Closed Proxy Bound (MATCH,REJECT)',
                    passed: proxyBoundPassed,
                    detail: proxyBoundPassed
                        ? `Bound to ${boundTargetLabel} on 127.0.0.1:${profile.proxy.dedicatedMixedPort} (MATCH,REJECT — zero DIRECT fallback).`
                        : 'No valid proxy node or chain bound; profile launch is blocked until bound.',
                },
                {
                    id: 'egress-verified',
                    label: 'Public Exit IP Verified via Dedicated Listener',
                    passed: egressVerifiedPassed,
                    detail: egressVerifiedPassed
                        ? `Verified exit IP ${profile.geo.resolvedExitIp} (${profile.geo.resolvedCountryCode ?? '??'}${profile.geo.resolvedCity ? ` · ${profile.geo.resolvedCity}` : ''}) via :${profile.proxy.dedicatedMixedPort}.`
                        : 'Exit IP not yet verified (or country guard mismatch); preflight gate will verify before launch.',
                },
                {
                    id: 'tz-locale-aligned',
                    label: 'Proxy Timezone & en_US.UTF-8 Locale Lock',
                    passed: tzLocalePassed,
                    detail: tzLocalePassed
                        ? `TZ locked to ${profile.geo.resolvedTimezone} · LANG=${profile.geo.resolvedLocale} · Browser=${profile.geo.resolvedBrowserLang} (zero host TZ/Locale leak).`
                        : 'Awaiting verified proxy exit IANA timezone to lock guest TZ alongside en_US.UTF-8.',
                },
                {
                    id: 'mounts-jailed',
                    label: 'Project-Only Jailed Mounts (/workspace/projects/<alias>)',
                    passed: mountsPassed,
                    detail: mountsDetail,
                },
                {
                    id: 'env-sanitized',
                    label: 'Clean-Room Environment Sanitization',
                    passed: envPassed,
                    detail: envDetail,
                },
            ],
        };
    }
    async shutdown() {
        const state = this.store.getState();
        for (const profile of state.profiles) {
            const live = this.runtimeManager.getStatus(profile.id);
            if (live && live.status === 'running') {
                await this.runtimeManager.stop(profile.id).catch(() => undefined);
            }
        }
        await this.mihomo.stop().catch(() => undefined);
    }
    assertValidProxyTarget(state, mode, targetId) {
        if (mode === 'node') {
            if (!state.proxyNodes.some((n) => n.id === targetId)) {
                throw new Error(`Proxy node "${targetId}" does not exist.`);
            }
        }
        else if (!state.proxyChains.some((c) => c.id === targetId)) {
            throw new Error(`Proxy chain "${targetId}" does not exist.`);
        }
    }
    cleanupProfileRuntimeArtifacts(profileId) {
        if (typeof this.runtimeManager.removeProfileArtifacts === 'function') {
            this.runtimeManager.removeProfileArtifacts(profileId);
        }
        const runtimesRoot = path.resolve(this.dataDir, 'runtimes');
        const runtimeDir = path.resolve(runtimesRoot, profileId);
        if (runtimeDir.startsWith(`${runtimesRoot}${path.sep}`)) {
            fs.rmSync(runtimeDir, { recursive: true, force: true });
        }
    }
    migratePlaintextNodeSecretsIfNeeded() {
        const current = this.store.getState();
        const hasPlaintextSecrets = current.proxyNodes.some((n) => Object.keys(n.outboundConfig).some((k) => SENSITIVE_OUTBOUND_KEY_SET.has(k)));
        if (!hasPlaintextSecrets) {
            return;
        }
        this.store.mutate((draft) => {
            draft.proxyNodes = draft.proxyNodes.map((node) => {
                const { sanitizedOutbound, secretPayload } = extractAndStripNodeSecrets(node.outboundConfig);
                if (Object.keys(secretPayload).length === 0) {
                    return {
                        ...node,
                        outboundConfig: sanitizedOutbound,
                    };
                }
                let mergedSecret = secretPayload;
                if (node.secretRefId) {
                    const existingRaw = this.vault.getSecret(node.secretRefId);
                    if (existingRaw) {
                        try {
                            const parsed = JSON.parse(existingRaw);
                            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                                mergedSecret = { ...parsed, ...secretPayload };
                            }
                        }
                        catch {
                            // Replace malformed secret payload
                        }
                    }
                }
                const secretRefId = this.vault.putSecret(JSON.stringify(mergedSecret), node.secretRefId ?? undefined);
                return {
                    ...node,
                    outboundConfig: sanitizedOutbound,
                    secretRefId,
                };
            });
        });
    }
    rehydrateProxyNode(node) {
        if (!node.secretRefId) {
            return node;
        }
        const rawSecret = this.vault.getSecret(node.secretRefId);
        if (!rawSecret) {
            return node;
        }
        try {
            const parsed = JSON.parse(rawSecret);
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                const mergedOutbound = {
                    ...node.outboundConfig,
                };
                for (const [key, value] of Object.entries(parsed)) {
                    if (value !== undefined && value !== null) {
                        mergedOutbound[key] = value;
                    }
                }
                return {
                    ...node,
                    outboundConfig: mergedOutbound,
                };
            }
        }
        catch {
            // Ignore malformed secret payload
        }
        return node;
    }
    async syncMihomoSidecar() {
        const state = this.store.getState();
        const rehydratedNodes = state.proxyNodes.map((node) => this.rehydrateProxyNode(node));
        await this.mihomo.applyConfig({
            nodes: rehydratedNodes,
            chains: state.proxyChains,
            profileBindings: state.profiles.map((p) => ({
                profileId: p.id,
                binding: p.proxy,
            })),
        });
    }
    async syncMihomoSidecarSafe() {
        try {
            await this.syncMihomoSidecar();
        }
        catch {
            // Non-fatal during CRUD config edits; preflight & verifyProfileEgress enforce hard errors.
        }
    }
}
//# sourceMappingURL=deck-service.js.map