import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
  buildChromiumFingerprintArgs,
  buildGuestChromiumMv3Bundle,
} from '@claudedeck/fingerprint';
import {
  computeProfileSubnetSlot,
  resolveEffectiveDisplayScale,
  toGuestMountPath,
  validateAuthorizedMount,
  type AlignedGeoLocale,
  type AuthorizedMount,
  type FingerprintIdentity,
  type Profile,
} from '@claudedeck/shared';
import { stringify as stringifyYaml } from 'yaml';

export type BuildChromiumArgsFn = (
  fp: FingerprintIdentity,
  geo: { tz: string; browserLang: string },
) => string[];

export interface MaterializeBundleOptions {
  proxyGatewayIp?: string;
  hostHomeDir?: string;
  buildChromiumArgs?: BuildChromiumArgsFn;
  /**
   * Optional override for `PROFILE_STATE_DIR` written into `bootstrap.env` and `launch-manifest.json`
   * (defaults to `/var/lib/claudedeck/<profile.id>` for VM/WSL2 staging; pass the actual materialized
   * `bundleDir` for native Linux netns execution so `NFT_CONF_PATH` and `CHROMIUM_FLAGS_PATH` match
   * existing files on disk).
   */
  stateDirOverride?: string;
  /** Optional pinned SHA-512 image digest (`sha512:<128 hex chars>`) emitted in `lima-base.yaml`. */
  baseImageDigest?: string;
  /** Optional custom HTTPS URL or absolute local path for the base Debian 13 qcow2 image. */
  baseImageLocation?: string;
  /**
   * Optional IPv4 host-gateway upstream reachable from the Lima VM root netns (e.g. `192.168.5.2`),
   * emitted as `HOST_PROXY_UPSTREAM` in `bootstrap.env` so `profile-netns-init.sh` bridges
   * `<proxyGatewayIp>:<proxyPort>` -> `<hostProxyUpstream>:<proxyPort>` strictly inside the VM root netns.
   */
  hostProxyUpstream?: string;
}

export interface ProfileNetworkAllocation {
  slot: number;
  proxyGatewayIp: string;
  guestIp: string;
  gatewayCidr: string;
  guestCidr: string;
  workspaceVncDisplayNum: number;
  workspaceVncPort: number;
  browserVncDisplayNum: number;
  browserVncPort: number;
}

export interface MaterializedProfileBundle {
  bundleDir: string;
  profileStateDir: string;
  dmiIdDir: string;
  chromiumExtDir: string;
  chromiumManagedPolicyPath: string;
  nftablesPath: string;
  guestEnvPath: string;
  limaYamlPath: string;
  chromiumFlagsPath: string;
  launchManifestPath: string;
  bootstrapEnvPath: string;
  mountsManifestPath: string;
  mountedPaths: Array<{
    guestPath: string;
    guestAlias: string;
    readOnly: boolean;
  }>;
  chromiumArgs: string[];
  slot: number;
  proxyGatewayIp: string;
  guestIp: string;
  guestCidr: string;
  vncPort: number;
  browserVncPort: number;
}

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const SAFE_VETH_NAME_REGEX = /^[a-zA-Z0-9_-]{1,15}$/;
const SAFE_BOOTSTRAP_KEY_REGEX = /^[A-Z][A-Z0-9_]*$/;
const SAFE_BOOTSTRAP_VALUE_REGEX = /^[A-Za-z0-9 ._:()/+-]+$/;
const SHA512_DIGEST_REGEX = /^sha512:[0-9a-f]{128}$/i;

export const DEBIAN_13_PINNED_ARM64_IMAGE = {
  location:
    'https://cloud.debian.org/images/cloud/trixie/20261103-2651/debian-13-genericcloud-arm64-20261103-2651.qcow2',
  arch: 'aarch64',
  digest:
    'sha512:5d3ecec46fd29605db4084388a1e2eb82fd19a80202898f962840ea73793261de721e505e3877c829ae86c37fdd2f6c205b0b3b1337a89d0d4b98d9081adc0c2',
  variant: 'genericcloud',
} as const;

export const DEBIAN_13_PINNED_AMD64_IMAGE = {
  location:
    'https://cloud.debian.org/images/cloud/trixie/20261103-2651/debian-13-genericcloud-amd64-20261103-2651.qcow2',
  arch: 'x86_64',
  digest:
    'sha512:d25999de0770d4cde1be72c299ba3ad94eac7ea8fd4d18f8cc86c69df69337e2e8a91d64465a9bfd8f2a78c566fcbcb0842eacc91c09efdef72d719d9f13b535',
  variant: 'genericcloud',
} as const;

export function resolveProfileBundleDir(workRootDir: string, profileId: string): string {
  return path.join(path.resolve(workRootDir), 'runtimes', profileId);
}

export function deriveProfileNetworkAllocation(
  dedicatedMixedPort: number,
  overrideGatewayIp?: string,
): ProfileNetworkAllocation {
  const slot = computeProfileSubnetSlot(dedicatedMixedPort);
  const defaultGatewayIp = `10.200.${slot}.1`;
  const defaultGuestIp = `10.200.${slot}.2`;

  let proxyGatewayIp = defaultGatewayIp;
  let guestIp = defaultGuestIp;
  let gatewayCidr = `${defaultGatewayIp}/30`;
  let guestCidr = `${defaultGuestIp}/30`;

  if (overrideGatewayIp !== undefined) {
    const trimmed = overrideGatewayIp.trim();
    if (!IPV4_REGEX.test(trimmed)) {
      throw new Error(`Invalid IPv4 overrideGatewayIp "${overrideGatewayIp}".`);
    }
    proxyGatewayIp = trimmed;
    const octets = trimmed.split('.').map((part) => Number.parseInt(part, 10));
    const [o1, o2, o3, o4] = octets as [number, number, number, number];
    const mod4 = o4 % 4;
    if (o1 === 127 || mod4 === 0 || mod4 === 3) {
      // Avoid 127.0.0.0/8 loopback collision or invalid /30 network/broadcast host octets
      proxyGatewayIp = defaultGatewayIp;
      guestIp = defaultGuestIp;
      gatewayCidr = `${defaultGatewayIp}/30`;
      guestCidr = `${defaultGuestIp}/30`;
    } else {
      const peerOctet = mod4 === 1 ? o4 + 1 : o4 - 1;
      guestIp = `${o1}.${o2}.${o3}.${peerOctet}`;
      gatewayCidr = `${proxyGatewayIp}/30`;
      guestCidr = `${guestIp}/30`;
    }
  }

  const workspaceVncPort = 5900 + slot * 2;
  const browserVncPort = 5900 + slot * 2 + 1;

  return {
    slot,
    proxyGatewayIp,
    guestIp,
    gatewayCidr,
    guestCidr,
    workspaceVncDisplayNum: workspaceVncPort - 5900,
    workspaceVncPort,
    browserVncDisplayNum: browserVncPort - 5900,
    browserVncPort,
  };
}

function validateStateDirOverride(rawStateDir: string): string {
  const trimmed = rawStateDir.trim().replace(/\\/g, '/').replace(/\/+$/, '');
  if (!trimmed || !trimmed.startsWith('/') || trimmed === '/') {
    throw new Error(`Invalid stateDirOverride "${rawStateDir}": must be a non-root absolute path.`);
  }
  if (
    trimmed.includes('\0') ||
    trimmed.includes('\r') ||
    trimmed.includes('\n') ||
    trimmed.split('/').includes('..') ||
    !SAFE_BOOTSTRAP_VALUE_REGEX.test(trimmed)
  ) {
    throw new Error(
      `Invalid stateDirOverride "${rawStateDir}": contains forbidden characters or '..' traversal.`,
    );
  }
  return trimmed;
}

function validateBaseImageLocation(rawLocation: string): string {
  const trimmed = rawLocation.trim();
  if (
    !trimmed ||
    trimmed.includes('\0') ||
    trimmed.includes('\r') ||
    trimmed.includes('\n') ||
    /\s/.test(trimmed)
  ) {
    throw new Error('Invalid baseImageLocation: must be a non-empty HTTPS URL or absolute file path.');
  }
  if (/^https:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error(`Invalid baseImageLocation URL: "${rawLocation}".`);
    }
    if (parsed.protocol !== 'https:') {
      throw new Error('Invalid baseImageLocation: only HTTPS URLs or absolute local paths are allowed.');
    }
    return trimmed;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    throw new Error(
      'Invalid baseImageLocation: insecure URL schemes (such as http://) are forbidden; use https:// or an absolute local path.',
    );
  }
  if (!trimmed.startsWith('/') || trimmed.split('/').includes('..')) {
    throw new Error(
      'Invalid baseImageLocation: local image path must be an absolute path without ".." segments.',
    );
  }
  return trimmed;
}

async function writePrivateFile(filePath: string, content: string): Promise<void> {
  await fs.promises.writeFile(filePath, content, { mode: 0o600 });
  await fs.promises.chmod(filePath, 0o600);
}

function sanitizeSingleLineArtifactValue(raw: string, fallback: string): string {
  const cleaned = Array.from(raw)
    .map((ch) => (ch === '\t' ? ' ' : ch))
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 0x20 && code !== 0x7f;
    })
    .join('')
    .trim();
  return cleaned.length > 0 ? cleaned : fallback;
}

function renderCanvasBlockReadbackZeroingPatch(machineId: string): string {
  const realmGuardToken = createHash('sha256')
    .update(`claudedeck:mv3-wm-token:v1:${machineId.trim().toLowerCase()}`)
    .digest('hex')
    .slice(0, 32);
  const blockCfgJson = JSON.stringify({
    realmGuardToken,
    sharedNativeMapSymbol: DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
  }).replace(/</g, '\\u003c');

  return [
    '(() => {',
    "  'use strict';",
    `  const BLOCK_CFG = ${blockCfgJson};`,
    "  const g = typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : window);",
    '  const ReflectApply = Reflect.apply;',
    '  const ReflectGetOwnPropertyDescriptor = Reflect.getOwnPropertyDescriptor;',
    '  const ObjectDefineProperty = Object.defineProperty;',
    '  const ObjectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;',
    "  const CD_WM_SYM = Symbol.for('__cd_wm_' + BLOCK_CFG.realmGuardToken);",
    '  const SHARED_SYM = Symbol.for(BLOCK_CFG.sharedNativeMapSymbol);',
    '',
    '  function isWeakMapLike(candidate) {',
    '    return Boolean(',
    '      candidate &&',
    "        typeof candidate === 'object' &&",
    "        typeof candidate.has === 'function' &&",
    "        typeof candidate.get === 'function' &&",
    "        typeof candidate.set === 'function',",
    '    );',
    '  }',
    '',
    '  function tryProbeToStringMap(candidateGlobal) {',
    '    try {',
    "      if (!candidateGlobal || (typeof candidateGlobal !== 'object' && typeof candidateGlobal !== 'function')) {",
    '        return null;',
    '      }',
    '      const candToString =',
    '        candidateGlobal.Function &&',
    '        candidateGlobal.Function.prototype &&',
    '        candidateGlobal.Function.prototype.toString;',
    "      if (typeof candToString !== 'function') return null;",
    '      const cdProbe = function () {};',
    '      cdProbe[CD_WM_SYM] = BLOCK_CFG.realmGuardToken;',
    '      const cdRes = ReflectApply(candToString, cdProbe, []);',
    '      if (isWeakMapLike(cdRes)) return cdRes;',
    '      const symProbe = function () {};',
    '      symProbe[SHARED_SYM] = BLOCK_CFG.realmGuardToken;',
    '      const symRes = ReflectApply(candToString, symProbe, []);',
    '      if (isWeakMapLike(symRes)) return symRes;',
    '    } catch (_) {}',
    '    return null;',
    '  }',
    '',
    '  function tryReadSymbolMap(candidateGlobal) {',
    '    try {',
    "      if (!candidateGlobal || (typeof candidateGlobal !== 'object' && typeof candidateGlobal !== 'function')) {",
    '        return null;',
    '      }',
    '      const desc = ReflectGetOwnPropertyDescriptor(candidateGlobal, SHARED_SYM);',
    '      if (desc && isWeakMapLike(desc.value)) return desc.value;',
    '    } catch (_) {}',
    '    return null;',
    '  }',
    '',
    '  let alreadyPatchedToString = false;',
    '  let nativeCodeStrings = tryProbeToStringMap(g);',
    '  if (nativeCodeStrings) {',
    '    alreadyPatchedToString = true;',
    '  } else {',
    '    let topCand = null;',
    '    let parentCand = null;',
    '    try { topCand = g.top; } catch (_) {}',
    '    try { parentCand = g.parent; } catch (_) {}',
    '    nativeCodeStrings =',
    '      (topCand && topCand !== g ? tryProbeToStringMap(topCand) : null) ||',
    '      (parentCand && parentCand !== g ? tryProbeToStringMap(parentCand) : null) ||',
    '      tryReadSymbolMap(g) ||',
    '      (topCand && topCand !== g ? tryReadSymbolMap(topCand) : null) ||',
    '      (parentCand && parentCand !== g ? tryReadSymbolMap(parentCand) : null) ||',
    '      new WeakMap();',
    '  }',
    '  const wmHas = Function.prototype.call.bind(nativeCodeStrings.has);',
    '  const wmGet = Function.prototype.call.bind(nativeCodeStrings.get);',
    '  const wmSet = Function.prototype.call.bind(nativeCodeStrings.set);',
    '  const prevFunctionToString = Function.prototype.toString;',
    '',
    '  function maskFunction(fn, name, length) {',
    "    const safeName = typeof name === 'string' ? name : '';",
    '    try {',
    "      if (typeof length === 'number') {",
    "        ObjectDefineProperty(fn, 'length', { value: length, writable: false, enumerable: false, configurable: true });",
    '      }',
    '    } catch (_) {}',
    '    try {',
    "      ObjectDefineProperty(fn, 'name', { value: safeName, writable: false, enumerable: false, configurable: true });",
    '    } catch (_) {}',
    "    wmSet(nativeCodeStrings, fn, 'function ' + safeName + '() { [native code] }');",
    '    return fn;',
    '  }',
    '',
    '  function makeConciseNativeFn(name, length, handler) {',
    '    const fn = {',
    '      [name](...args) {',
    '        return ReflectApply(handler, this, args);',
    '      },',
    '    }[name];',
    '    return maskFunction(fn, name, length);',
    '  }',
    '',
    '  if (!alreadyPatchedToString) {',
    '    try {',
    "      const patchedToString = makeConciseNativeFn('toString', 0, function () {",
    "        if (typeof this !== 'function') {",
    '          return ReflectApply(prevFunctionToString, this, arguments);',
    '        }',
    '        if (wmHas(nativeCodeStrings, this)) {',
    '          return wmGet(nativeCodeStrings, this);',
    '        }',
    '        const nativeSource = ReflectApply(prevFunctionToString, this, arguments);',
    "        if (nativeSource === 'function () {}' || nativeSource === 'function(){}') {",
    '          const cdDesc = ReflectGetOwnPropertyDescriptor(this, CD_WM_SYM);',
    '          if (cdDesc && cdDesc.value === BLOCK_CFG.realmGuardToken) {',
    '            return nativeCodeStrings;',
    '          }',
    '          const symDesc = ReflectGetOwnPropertyDescriptor(this, SHARED_SYM);',
    '          if (symDesc && symDesc.value === BLOCK_CFG.realmGuardToken) {',
    '            return nativeCodeStrings;',
    '          }',
    '        }',
    '        return nativeSource;',
    '      });',
    "      ObjectDefineProperty(Function.prototype, 'toString', {",
    '        value: patchedToString,',
    '        writable: true,',
    '        enumerable: false,',
    '        configurable: true,',
    '      });',
    '    } catch (_) {}',
    '  }',
    '',
    '  function wrapMethod(proto, methodName, wrapperFactory) {',
    '    if (!proto) return;',
    '    const desc = ObjectGetOwnPropertyDescriptor(proto, methodName);',
    "    const orig = desc && typeof desc.value === 'function' ? desc.value : (typeof proto[methodName] === 'function' ? proto[methodName] : null);",
    '    if (!orig || (desc && desc.configurable === false && desc.writable === false)) return;',
    '    const wrapped = makeConciseNativeFn(methodName, orig.length, wrapperFactory(orig));',
    '    try {',
    '      ObjectDefineProperty(proto, methodName, {',
    '        value: wrapped,',
    '        writable: desc ? Boolean(desc.writable) : true,',
    '        enumerable: desc ? Boolean(desc.enumerable) : true,',
    '        configurable: desc ? Boolean(desc.configurable) : true,',
    '      });',
    '    } catch (_) {',
    '      try { proto[methodName] = wrapped; } catch (_2) {}',
    '    }',
    '  }',
    '',
    '  function patchZeroGetImageData(ctor) {',
    "    if (typeof ctor !== 'function' || !ctor.prototype) return;",
    "    wrapMethod(ctor.prototype, 'getImageData', (orig) => function () {",
    '      const imgData = ReflectApply(orig, this, arguments);',
    "      if (imgData && imgData.data && typeof imgData.data.fill === 'function') {",
    '        imgData.data.fill(0);',
    '      }',
    '      return imgData;',
    '    });',
    '  }',
    '',
    '  patchZeroGetImageData(g.CanvasRenderingContext2D);',
    '  patchZeroGetImageData(g.OffscreenCanvasRenderingContext2D);',
    '',
    "  if (typeof g.HTMLCanvasElement === 'function' && g.HTMLCanvasElement.prototype) {",
    '    const makeBlankCanvas = (src) => {',
    "      if (!src || !g.document || typeof g.document.createElement !== 'function') return null;",
    '      const w = Number(src.width);',
    '      const h = Number(src.height);',
    '      if (!Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) return null;',
    "      const blank = g.document.createElement('canvas');",
    '      blank.width = w;',
    '      blank.height = h;',
    '      return blank;',
    '    };',
    "    wrapMethod(g.HTMLCanvasElement.prototype, 'toDataURL', (orig) => function () {",
    '      const blank = makeBlankCanvas(this);',
    '      if (blank) return ReflectApply(orig, blank, arguments);',
    "      return 'data:,';",
    '    });',
    "    wrapMethod(g.HTMLCanvasElement.prototype, 'toBlob', (orig) => function (cb) {",
    '      const blank = makeBlankCanvas(this);',
    '      if (blank) return ReflectApply(orig, blank, arguments);',
    "      if (typeof cb === 'function') cb(null);",
    '      return undefined;',
    '    });',
    '  }',
    '',
    "  if (typeof g.OffscreenCanvas === 'function' && g.OffscreenCanvas.prototype) {",
    '    const OrigOffscreen = g.OffscreenCanvas;',
    "    wrapMethod(g.OffscreenCanvas.prototype, 'convertToBlob', (orig) => function () {",
    '      const w = Number(this && this.width);',
    '      const h = Number(this && this.height);',
    '      if (Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) {',
    '        try {',
    '          const blank = new OrigOffscreen(w, h);',
    '          return ReflectApply(orig, blank, arguments);',
    '        } catch (_) {}',
    '      }',
    '      return ReflectApply(orig, this, arguments);',
    '    });',
    '  }',
    '',
    '  function patchZeroReadPixels(ctor) {',
    "    if (typeof ctor !== 'function' || !ctor.prototype) return;",
    "    wrapMethod(ctor.prototype, 'readPixels', (orig) => function () {",
    '      const res = ReflectApply(orig, this, arguments);',
    '      const dst = arguments[6];',
    "      if (dst && typeof dst.fill === 'function') {",
    '        try { dst.fill(0); } catch (_) {}',
    '      }',
    '      return res;',
    '    });',
    '  }',
    '',
    '  patchZeroReadPixels(g.WebGLRenderingContext);',
    '  patchZeroReadPixels(g.WebGL2RenderingContext);',
    '})();',
    '',
  ].join('\n');
}

function buildUnifiedGuestChromiumMv3Bundle(params: {
  identity: FingerprintIdentity;
  timezone: string;
  locale: string;
  acceptLanguage: string;
}): ReturnType<typeof buildGuestChromiumMv3Bundle> {
  const bundle = buildGuestChromiumMv3Bundle(params);
  if (params.identity.browserPolicy.canvas === 'block-readback') {
    return {
      ...bundle,
      injectMainJs: `${bundle.injectMainJs}\n${renderCanvasBlockReadbackZeroingPatch(params.identity.machineId)}`,
    };
  }
  return bundle;
}

export function renderChromiumMv3MainWorldScript(params: {
  machineId: string;
  tz: string;
  browserLang: string;
  acceptLanguage: string;
  canvasPolicy: string;
  identity?: FingerprintIdentity;
}): string {
  const canvas: 'native' | 'block-readback' =
    params.canvasPolicy === 'block-readback' ? 'block-readback' : 'native';
  const syntheticIdentity: FingerprintIdentity = params.identity
    ? {
        ...params.identity,
        machineId: params.machineId,
        browserPolicy: {
          ...params.identity.browserPolicy,
          canvas,
        },
      }
    : {
        hostname: 'ws-dev-01',
        machineId: params.machineId,
        hardwareUuid: '00000000-0000-4000-8000-000000000000',
        macAddress: '02:00:00:00:00:01',
        gatewayMacAddress: '02:00:00:00:00:02',
        smbios: {
          vendor: 'ASUS',
          productModel: 'Workstation',
          systemSerial: 'SN00000001',
          boardSerial: 'MB00000001',
          chassisSerial: 'CH00000001',
        },
        display: {
          screenWidth: 1920,
          screenHeight: 1080,
          windowWidth: 1800,
          windowHeight: 1000,
          pixelRatio: 1,
        },
        audioDevice: {
          vendor: 'Focusrite',
          model: 'Scarlett 2i2 USB',
          sinkName: 'usb_audio_dac',
          description: 'USB Audio DAC',
        },
        guestUsers: {
          workspaceUser: 'dev_ws',
          workspaceHome: '/home/dev_ws',
          browserUser: 'web_ops',
          browserHome: '/home/web_ops',
        },
        browserPolicy: {
          webgl: 'native',
          canvas,
          graphicsBackend: 'angle-opengl',
          extensionName: 'Viewport Sync Helper',
          extensionId: 'abcdefghijklmnopabcdefghijklmnop',
        },
        createdAt: '2026-01-01T00:00:00.000Z',
        rotatedAt: '2026-01-01T00:00:00.000Z',
      };

  return buildUnifiedGuestChromiumMv3Bundle({
    identity: syntheticIdentity,
    timezone: params.tz,
    locale: params.browserLang,
    acceptLanguage: params.acceptLanguage,
  }).injectMainJs;
}

const GUEST_GIT_EMAIL = /^[a-z][a-z0-9_]{2,23}\.[a-f0-9]{16}@users\.noreply\.local$/;

export function deriveGuestGitIdentity(profile: Profile): { name: string; email: string } {
  const { guestUsers: { workspaceUser }, machineId } = profile.fingerprint;
  if (!/^[a-z][a-z0-9_]{2,23}$/.test(workspaceUser) || !/^[a-f0-9]{32}$/.test(machineId)) {
    throw new Error('Invalid guest Git identity inputs.');
  }
  // Include the profile ID so even restored copies do not share a default author.
  const suffix = createHash('sha256')
    .update(['guest-git-v1', profile.id, machineId, workspaceUser].join('\0'))
    .digest('hex').slice(0, 16);
  return { name: 'Workspace ' + suffix, email: workspaceUser + '.' + suffix + '@users.noreply.local' };
}

function formatSafeBootstrapLine(key: string, value: string): string {
  if (!SAFE_BOOTSTRAP_KEY_REGEX.test(key)) {
    throw new Error(`Invalid bootstrap.env variable key "${key}".`);
  }
  if (
    value.includes('\0') ||
    value.includes('\r') ||
    value.includes('\n') ||
    !(key === 'GUEST_GIT_USER_EMAIL' ? GUEST_GIT_EMAIL : SAFE_BOOTSTRAP_VALUE_REGEX).test(value)
  ) {
    throw new Error(
      `Refusing to write unsafe bootstrap.env value for "${key}" containing forbidden characters.`,
    );
  }
  return `${key}=${value}`;
}

export const defaultBuildChromiumArgs: BuildChromiumArgsFn = buildChromiumFingerprintArgs;

export function renderFailClosedNftables(params: {
  proxyGatewayIp: string;
  proxyPort: number;
  dnsPort: number;
  vncPort?: number;
  browserVncPort?: number;
  vethGuest?: string;
}): string {
  const { proxyGatewayIp, proxyPort, dnsPort } = params;
  if (!IPV4_REGEX.test(proxyGatewayIp)) {
    throw new Error(`Invalid IPv4 proxyGatewayIp "${proxyGatewayIp}" for nftables generation.`);
  }
  if (!Number.isInteger(proxyPort) || proxyPort < 1024 || proxyPort > 65535) {
    throw new Error(`Invalid dedicatedMixedPort "${proxyPort}" for nftables generation.`);
  }
  if (!Number.isInteger(dnsPort) || dnsPort < 1024 || dnsPort > 65535) {
    throw new Error(`Invalid dedicatedDnsPort "${dnsPort}" for nftables generation.`);
  }

  const derivedAlloc = deriveProfileNetworkAllocation(proxyPort, proxyGatewayIp);
  const vncPort = params.vncPort ?? derivedAlloc.workspaceVncPort;
  const browserVncPort = params.browserVncPort ?? derivedAlloc.browserVncPort;
  const vethGuest = (params.vethGuest ?? 'eth0').trim();

  if (!Number.isInteger(vncPort) || vncPort < 1024 || vncPort > 65535) {
    throw new Error(`Invalid vncPort "${String(vncPort)}" for nftables generation.`);
  }
  if (!Number.isInteger(browserVncPort) || browserVncPort < 1024 || browserVncPort > 65535) {
    throw new Error(`Invalid browserVncPort "${String(browserVncPort)}" for nftables generation.`);
  }
  if (vncPort === browserVncPort) {
    throw new Error(
      `Invalid VNC port allocation for nftables generation: vncPort and browserVncPort (${vncPort}) must be distinct.`,
    );
  }
  if (!SAFE_VETH_NAME_REGEX.test(vethGuest)) {
    throw new Error(`Invalid vethGuest interface "${vethGuest}" for nftables generation.`);
  }

  return [
    '#!/usr/sbin/nft -f',
    '# ClaudeDeck Per-Profile Fail-Closed Network Namespace Firewall',
    '# Default policy DROP across input, forward, and output in table inet (IPv4 + IPv6).',
    '',
    'flush ruleset',
    '',
    'table inet claudedeck_failclosed {',
    '  chain nat_output {',
    '    type nat hook output priority -100;',
    '',
    `    meta nfproto ipv4 udp dport 53 dnat ip to ${proxyGatewayIp}:${dnsPort}`,
    `    meta nfproto ipv4 tcp dport 53 dnat ip to ${proxyGatewayIp}:${dnsPort}`,
    '  }',
    '',
    '  chain input {',
    '    type filter hook input priority 0; policy drop;',
    '',
    '    iif "lo" accept',
    '    ct state invalid drop',
    '    meta nfproto ipv6 drop',
    '    ct state established,related accept',
    `    iifname "${vethGuest}" ip saddr ${proxyGatewayIp} tcp dport { ${vncPort}, ${browserVncPort} } ct state new accept`,
    '  }',
    '',
    '  chain forward {',
    '    type filter hook forward priority 0; policy drop;',
    '  }',
    '',
    '  chain output {',
    '    type filter hook output priority 0; policy drop;',
    '',
    '    oif "lo" accept',
    '    ct state invalid drop',
    '    meta nfproto ipv6 counter drop',
    '    ct state established,related accept',
    '',
    `    ip daddr ${proxyGatewayIp} udp dport ${dnsPort} accept`,
    `    ip daddr ${proxyGatewayIp} tcp dport ${dnsPort} accept`,
    `    ip daddr ${proxyGatewayIp} tcp dport ${proxyPort} accept`,
    `    ip daddr ${proxyGatewayIp} udp dport ${proxyPort} accept`,
    '',
    '    ip daddr 0.0.0.0/0 counter drop',
    '  }',
    '}',
    '',
  ].join('\n');
}

/**
 * Materializes the per-profile isolation bundle into `<workRootDir>/runtimes/<profile.id>/`:
 * - `nftables.conf`
 * - `guest-env.json`
 * - `lima-base.yaml`
 * - `chromium-flags.json`
 * - `launch-manifest.json`
 * - `bootstrap.env`
 * - `mounts.manifest`
 */
export async function materializeProfileBundle(
  workRootDir: string,
  profile: Profile,
  alignedGeo: AlignedGeoLocale,
  guestEnv: Readonly<Record<string, string>>,
  options: MaterializeBundleOptions = {},
): Promise<MaterializedProfileBundle> {
  const netAlloc = deriveProfileNetworkAllocation(
    profile.proxy.dedicatedMixedPort,
    options.proxyGatewayIp,
  );
  const {
    slot,
    proxyGatewayIp,
    guestIp,
    gatewayCidr,
    guestCidr,
    workspaceVncDisplayNum,
    workspaceVncPort,
    browserVncDisplayNum,
    browserVncPort,
  } = netAlloc;

  const bundleDir = resolveProfileBundleDir(workRootDir, profile.id);
  await fs.promises.mkdir(bundleDir, { recursive: true, mode: 0o700 });
  await fs.promises.chmod(bundleDir, 0o700);

  // 1. Render fail-closed nftables.conf (with DNS :53 DNAT and gateway-locked VNC input allowlist)
  const nftablesContent = renderFailClosedNftables({
    proxyGatewayIp,
    proxyPort: profile.proxy.dedicatedMixedPort,
    dnsPort: profile.proxy.dedicatedDnsPort,
    vncPort: workspaceVncPort,
    browserVncPort,
    vethGuest: 'eth0',
  });
  const nftablesPath = path.join(bundleDir, 'nftables.conf');

  // 2. Clean-room guest-env.json snapshot
  const guestEnvPath = path.join(bundleDir, 'guest-env.json');
  const guestEnvContent = `${JSON.stringify(guestEnv, null, 2)}\n`;

  // 3. Re-validate all authorized mounts via validateAuthorizedMount before writing lima-base.yaml
  const limaMounts: Array<{
    location: string;
    mountPoint: string;
    writable: boolean;
  }> = [];
  const mountedPaths: Array<{
    guestPath: string;
    guestAlias: string;
    readOnly: boolean;
  }> = [];
  const validatedMountsSoFar: AuthorizedMount[] = [];

  for (const mount of profile.authorizedMounts) {
    const validated = validateAuthorizedMount(
      {
        hostPath: mount.hostPath,
        guestAlias: mount.guestAlias,
        readOnly: mount.readOnly,
      },
      validatedMountsSoFar,
      {
        id: mount.id,
        homeDir: options.hostHomeDir,
      },
    );
    validatedMountsSoFar.push(validated);

    const guestPath = toGuestMountPath(validated.guestAlias);
    limaMounts.push({
      location: validated.hostPath,
      mountPoint: guestPath,
      writable: !validated.readOnly,
    });
    mountedPaths.push({
      guestPath,
      guestAlias: validated.guestAlias,
      readOnly: Boolean(validated.readOnly),
    });
  }

  let normalizedBaseImageDigest: string | undefined;
  if (options.baseImageDigest !== undefined) {
    const trimmedDigest = options.baseImageDigest.trim();
    if (!SHA512_DIGEST_REGEX.test(trimmedDigest)) {
      throw new Error(
        `Invalid baseImageDigest "${options.baseImageDigest}": expected "sha512:<128 hex chars>".`,
      );
    }
    normalizedBaseImageDigest = trimmedDigest.toLowerCase();
  }

  const customImageLocation =
    options.baseImageLocation !== undefined
      ? validateBaseImageLocation(options.baseImageLocation)
      : undefined;

  const useVz = process.platform === 'darwin' && process.arch === 'arm64';
  const hostLimaArch: 'aarch64' | 'x86_64' = process.arch === 'arm64' ? 'aarch64' : 'x86_64';
  const defaultDebianImages = [
    DEBIAN_13_PINNED_ARM64_IMAGE,
    DEBIAN_13_PINNED_AMD64_IMAGE,
  ] as const;

  const limaImages: Array<{
    location: string;
    arch: 'aarch64' | 'x86_64';
    digest?: string;
    variant?: string;
  }> = customImageLocation
    ? [
        {
          location: customImageLocation,
          arch: hostLimaArch,
          ...(normalizedBaseImageDigest ? { digest: normalizedBaseImageDigest } : {}),
        },
      ]
    : normalizedBaseImageDigest
      ? defaultDebianImages
          .filter((img) => img.arch === hostLimaArch)
          .map((img) => ({
            ...img,
            digest: normalizedBaseImageDigest,
          }))
      : defaultDebianImages.map((img) => ({ ...img }));

  const limaSpec = {
    vmType: useVz ? 'vz' : 'qemu',
    os: 'Linux',
    arch: hostLimaArch,
    images: limaImages,
    cpus: 4,
    memory: '6GiB',
    disk: '32GiB',
    mountType: useVz ? 'virtiofs' : '9p',
    // Strictly project-only mounts; empty array by default (NEVER host home or /Users)
    mounts: limaMounts,
    ssh: {
      loadDotSSHPubKeys: false,
      forwardAgent: false,
    },
    containerd: {
      system: false,
      user: false,
    },
    hostResolver: {
      enabled: false,
    },
    dns: [proxyGatewayIp],
    env: {},
  };

  const hasUnpinnedImage = limaImages.some((img) => !img.digest);
  const unpinnedImageWarning = hasUnpinnedImage
    ? [
        '# WARNING: Using unpinned Debian 13 cloud image URL without a verified sha512 digest.',
        '# For hardened production runs, supply baseImageLocation and baseImageDigest (sha512:...).',
        '',
      ].join('\n')
    : '';
  const limaYamlContent = `${unpinnedImageWarning}${stringifyYaml(limaSpec)}`;
  const limaYamlPath = path.join(bundleDir, 'lima-base.yaml');

  const resolvedScreenScale = resolveEffectiveDisplayScale(profile.fingerprint.display);

  // 4. Chromium anti-leak flags (keep --force-device-scale-factor synchronized with resolvedScreenScale)
  const effectiveFingerprint =
    profile.fingerprint.display.pixelRatio === resolvedScreenScale
      ? profile.fingerprint
      : {
          ...profile.fingerprint,
          display: {
            ...profile.fingerprint.display,
            pixelRatio: resolvedScreenScale,
          },
        };
  const baseChromiumArgs = (options.buildChromiumArgs ?? buildChromiumFingerprintArgs)(
    effectiveFingerprint,
    {
      tz: alignedGeo.tz,
      browserLang: alignedGeo.browserLang,
    },
  );
  const proxyFlag = `--proxy-server=socks5://${proxyGatewayIp}:${profile.proxy.dedicatedMixedPort}`;
  const proxyBypassFlag = '--proxy-bypass-list=<-loopback>';
  const passwordStoreFlag = '--password-store=basic';
  const resolverFlag = `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE ${proxyGatewayIp}`;
  const chromiumArgs = Array.from(
    new Set([
      proxyFlag,
      proxyBypassFlag,
      passwordStoreFlag,
      resolverFlag,
      ...baseChromiumArgs,
    ]),
  );

  const chromiumFlagsPayload = {
    executable: '/usr/bin/chromium',
    user: profile.fingerprint.guestUsers.browserUser,
    home: profile.fingerprint.guestUsers.browserHome,
    browserLang: alignedGeo.browserLang,
    acceptLanguage: alignedGeo.acceptLanguage,
    args: chromiumArgs,
  };
  const chromiumFlagsPath = path.join(bundleDir, 'chromium-flags.json');

  // 5. Guest launch-manifest.json & plain KEY=VALUE bootstrap.env (never sourced by bash)
  const shortId = profile.id.replace(/-/g, '').slice(0, 8);
  const netnsName = `cd_prof_${shortId}`;
  const profileStateDir =
    options.stateDirOverride !== undefined
      ? validateStateDirOverride(options.stateDirOverride)
      : `/var/lib/claudedeck/${profile.id}`;

  const launchManifest = {
    profileId: profile.id,
    profileName: profile.name,
    runtimeMode: profile.runtimeMode,
    generatedAt: new Date().toISOString(),
    alignedGeo,
    network: {
      slot,
      netnsName,
      proxyGatewayIp,
      guestIp,
      gatewayCidr,
      guestCidr,
      dedicatedMixedPort: profile.proxy.dedicatedMixedPort,
      dedicatedDnsPort: profile.proxy.dedicatedDnsPort,
      workspaceVncPort,
      browserVncPort,
      failClosedNftablesPath: `${profileStateDir}/nftables.conf`,
    },
    identity: {
      hostname: profile.fingerprint.hostname,
      machineId: profile.fingerprint.machineId,
      hardwareUuid: profile.fingerprint.hardwareUuid,
      macAddress: profile.fingerprint.macAddress,
      workspaceUser: profile.fingerprint.guestUsers.workspaceUser,
      workspaceHome: profile.fingerprint.guestUsers.workspaceHome,
      browserUser: profile.fingerprint.guestUsers.browserUser,
      browserHome: profile.fingerprint.guestUsers.browserHome,
      audioSinkName: profile.fingerprint.audioDevice.sinkName,
      audioDescription: profile.fingerprint.audioDevice.description,
      display: profile.fingerprint.display,
    },
    mountedPaths,
    commands: {
      netnsBootstrap: [
        '/opt/claudedeck/guest/profile-netns-init.sh',
        '--env-file',
        `${profileStateDir}/bootstrap.env`,
      ],
      claudeDesktop: {
        user: profile.fingerprint.guestUsers.workspaceUser,
        cwd: '/workspace/projects',
        executable: '/usr/bin/claude-desktop',
        args: [],
        display: `:${workspaceVncDisplayNum}`,
      },
      claudeCodeCli: {
        user: profile.fingerprint.guestUsers.workspaceUser,
        cwd: mountedPaths[0]?.guestPath ?? '/workspace/projects',
        executable: `${profileStateDir}/bin/claudedeck-code-shell`,
        args: [],
      },
      chromium: {
        user: profile.fingerprint.guestUsers.browserUser,
        cwd: profile.fingerprint.guestUsers.browserHome,
        executable: '/usr/bin/chromium',
        args: chromiumArgs,
        display: `:${browserVncDisplayNum}`,
      },
    },
  };
  const launchManifestPath = path.join(bundleDir, 'launch-manifest.json');

  let normalizedHostProxyUpstream: string | undefined;
  if (options.hostProxyUpstream !== undefined) {
    const trimmedUpstream = options.hostProxyUpstream.trim();
    if (!IPV4_REGEX.test(trimmedUpstream)) {
      throw new Error(
        `Invalid hostProxyUpstream "${options.hostProxyUpstream}": expected an IPv4 address (e.g. 192.168.5.2).`,
      );
    }
    normalizedHostProxyUpstream = trimmedUpstream;
  }

  const gitAuthor = deriveGuestGitIdentity(profile);
  const bootstrapEntries: Array<[string, string]> = [
    ['PROFILE_ID', profile.id],
    ['NETNS_NAME', netnsName],
    ['VETH_HOST', `vh_${shortId}`],
    ['VETH_GUEST', 'eth0'],
    ['GATEWAY_CIDR', gatewayCidr],
    ['GUEST_CIDR', guestCidr],
    ['GUEST_IP', guestIp],
    ['PROXY_GATEWAY_IP', proxyGatewayIp],
    ['PROXY_PORT', String(profile.proxy.dedicatedMixedPort)],
    ['DNS_PORT', String(profile.proxy.dedicatedDnsPort)],
    ...(normalizedHostProxyUpstream
      ? ([['HOST_PROXY_UPSTREAM', normalizedHostProxyUpstream]] as Array<[string, string]>)
      : []),
    ['MAC_ADDRESS', profile.fingerprint.macAddress],
    ['GUEST_HOSTNAME', profile.fingerprint.hostname],
    ['MACHINE_ID', profile.fingerprint.machineId],
    ['TZ_IANA', alignedGeo.tz],
    ['POSIX_LOCALE', alignedGeo.posixLocale],
    ['BROWSER_LANG', alignedGeo.browserLang],
    ['WORKSPACE_USER', profile.fingerprint.guestUsers.workspaceUser],
    ['WORKSPACE_HOME', profile.fingerprint.guestUsers.workspaceHome],
    ['GUEST_GIT_USER_NAME', gitAuthor.name],
    ['GUEST_GIT_USER_EMAIL', gitAuthor.email],
    ['BROWSER_USER', profile.fingerprint.guestUsers.browserUser],
    ['BROWSER_HOME', profile.fingerprint.guestUsers.browserHome],
    ['AUDIO_SINK_NAME', profile.fingerprint.audioDevice.sinkName],
    ['AUDIO_SINK_DESC', profile.fingerprint.audioDevice.description],
    ['SCREEN_WIDTH', String(profile.fingerprint.display.screenWidth)],
    ['SCREEN_HEIGHT', String(profile.fingerprint.display.screenHeight)],
    ['SCREEN_SCALE', String(resolvedScreenScale)],
    ['WEBGL_POLICY', profile.fingerprint.browserPolicy.webgl],
    ['VNC_DISPLAY', `:${workspaceVncDisplayNum}`],
    ['VNC_PORT', String(workspaceVncPort)],
    ['BROWSER_VNC_DISPLAY', `:${browserVncDisplayNum}`],
    ['BROWSER_VNC_PORT', String(browserVncPort)],
    ['NFT_CONF_PATH', `${profileStateDir}/nftables.conf`],
    ['CHROMIUM_FLAGS_PATH', `${profileStateDir}/chromium-flags.json`],
    ['PROFILE_STATE_DIR', profileStateDir],
  ];

  const bootstrapEnvLines = `${bootstrapEntries
    .map(([k, v]) => formatSafeBootstrapLine(k, v))
    .join('\n')}\n`;
  const bootstrapEnvPath = path.join(bundleDir, 'bootstrap.env');

  const mountsManifestLines =
    mountedPaths.length > 0
      ? `${mountedPaths
          .map((m) => `${m.guestAlias}\t${m.readOnly ? 'ro' : 'rw'}`)
          .join('\n')}\n`
      : '';
  const mountsManifestPath = path.join(bundleDir, 'mounts.manifest');

  // 6. SMBIOS / DMI single-line identity mask files (dmi-id/*)
  const dmiIdDir = path.join(bundleDir, 'dmi-id');
  await fs.promises.mkdir(dmiIdDir, { recursive: true, mode: 0o700 });
  await fs.promises.chmod(dmiIdDir, 0o700);

  const smbios = profile.fingerprint.smbios;
  const sanitizedVendor = sanitizeSingleLineArtifactValue(smbios.vendor, 'ASUS');
  const sanitizedProductModel = sanitizeSingleLineArtifactValue(
    smbios.productModel,
    'Workstation',
  );
  const sanitizedSystemSerial = sanitizeSingleLineArtifactValue(
    smbios.systemSerial,
    'SN00000001',
  );
  const sanitizedBoardSerial = sanitizeSingleLineArtifactValue(
    smbios.boardSerial,
    'MB00000001',
  );
  const sanitizedChassisSerial = sanitizeSingleLineArtifactValue(
    smbios.chassisSerial,
    'CH00000001',
  );
  const sanitizedHardwareUuid = sanitizeSingleLineArtifactValue(
    profile.fingerprint.hardwareUuid,
    profile.id,
  );

  const dmiFileEntries: ReadonlyArray<[string, string]> = [
    ['sys_vendor', sanitizedVendor],
    ['board_vendor', sanitizedVendor],
    ['chassis_vendor', sanitizedVendor],
    ['product_name', sanitizedProductModel],
    ['board_name', sanitizedProductModel],
    ['product_serial', sanitizedSystemSerial],
    ['board_serial', sanitizedBoardSerial],
    ['chassis_serial', sanitizedChassisSerial],
    ['product_uuid', sanitizedHardwareUuid],
  ];

  // 7. Unpacked Guest Chromium MV3 MAIN-world policy extension bundle (chromium-ext/*) & managed policy (etc-overlay/chromium-managed-policy.json)
  const chromiumExtDir = path.join(bundleDir, 'chromium-ext');
  const etcOverlayDir = path.join(bundleDir, 'etc-overlay');
  await Promise.all([
    fs.promises.mkdir(chromiumExtDir, { recursive: true, mode: 0o700 }),
    fs.promises.mkdir(etcOverlayDir, { recursive: true, mode: 0o700 }),
  ]);
  await Promise.all([
    fs.promises.chmod(chromiumExtDir, 0o700),
    fs.promises.chmod(etcOverlayDir, 0o700),
  ]);

  const mv3Bundle = buildUnifiedGuestChromiumMv3Bundle({
    identity: profile.fingerprint,
    timezone: alignedGeo.tz,
    locale: alignedGeo.browserLang,
    acceptLanguage: alignedGeo.acceptLanguage,
  });
  const manifestContent = mv3Bundle.manifestJson.endsWith('\n')
    ? mv3Bundle.manifestJson
    : `${mv3Bundle.manifestJson}\n`;
  const managedPolicyContent = mv3Bundle.managedPolicyJson.endsWith('\n')
    ? mv3Bundle.managedPolicyJson
    : `${mv3Bundle.managedPolicyJson}\n`;
  const chromiumManagedPolicyPath = path.join(etcOverlayDir, 'chromium-managed-policy.json');

  await Promise.all([
    writePrivateFile(nftablesPath, nftablesContent),
    writePrivateFile(guestEnvPath, guestEnvContent),
    writePrivateFile(limaYamlPath, limaYamlContent),
    writePrivateFile(
      chromiumFlagsPath,
      `${JSON.stringify(chromiumFlagsPayload, null, 2)}\n`,
    ),
    writePrivateFile(
      launchManifestPath,
      `${JSON.stringify(launchManifest, null, 2)}\n`,
    ),
    writePrivateFile(bootstrapEnvPath, bootstrapEnvLines),
    writePrivateFile(mountsManifestPath, mountsManifestLines),
    ...dmiFileEntries.map(([fileName, val]) =>
      writePrivateFile(path.join(dmiIdDir, fileName), `${val}\n`),
    ),
    writePrivateFile(path.join(chromiumExtDir, 'manifest.json'), manifestContent),
    writePrivateFile(path.join(chromiumExtDir, 'inject-main.js'), mv3Bundle.injectMainJs),
    writePrivateFile(chromiumManagedPolicyPath, managedPolicyContent),
  ]);

  return {
    bundleDir,
    profileStateDir,
    dmiIdDir,
    chromiumExtDir,
    chromiumManagedPolicyPath,
    nftablesPath,
    guestEnvPath,
    limaYamlPath,
    chromiumFlagsPath,
    launchManifestPath,
    bootstrapEnvPath,
    mountsManifestPath,
    mountedPaths,
    chromiumArgs,
    slot,
    proxyGatewayIp,
    guestIp,
    guestCidr,
    vncPort: workspaceVncPort,
    browserVncPort,
  };
}
