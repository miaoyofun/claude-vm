import { createHash } from 'node:crypto';
import {
  CanvasPolicySchema,
  OsPersonaSchema,
  WebGLPolicySchema,
  type CanvasPolicy,
  type OsPersona,
  type WebGLPolicy,
} from '@claudedeck/shared';

import {
  COMMON_OPTIONAL_FONTS_POOL,
  HARDWARE_GPU_TUPLES,
  OS_STANDARD_FONTS_BY_PERSONA,
  type HardwareGpuTuple,
} from './catalogs.js';

export const DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL = '__claudedeck_native_fn_map__';

/**
 * Self-contained JS function snippet defining `perturbEdgeSafeImageData(data, width, height, originX, originY, seed, flipY)`.
 *
 * Only perturbs non-transparent pixels lying on a 4-connected RGBA color/alpha
 * transition edge using a two-pass read-then-mutate algorithm (zero neighbor
 * cascade). Blank canvases and solid-fill rectangles are left 100% untouched,
 * defeating 2026 solid-fill canvas lie detectors.
 */
export const EDGE_SAFE_CANVAS_PERTURB_SNIPPET = `function perturbEdgeSafeImageData(data, width, height, originX, originY, seed, flipY) {
  if (!data || typeof data.length !== 'number' || data.length < 4 || !seed) {
    return 0;
  }
  const pixelCount = data.length >>> 2;
  const w = (width | 0) > 0 ? (width | 0) : pixelCount;
  const h = (height | 0) > 0 ? (height | 0) : Math.max(1, Math.floor(pixelCount / w));
  if (w <= 0 || h <= 0 || pixelCount < 2) {
    return 0;
  }

  let seedInt;
  if (typeof seed === 'number') {
    seedInt = (seed >>> 0) || 0x9e3779b9;
  } else {
    const s = String(seed);
    let sh = 0x811c9dc5;
    for (let i = 0; i < s.length; i += 1) {
      sh ^= s.charCodeAt(i);
      sh = Math.imul(sh, 0x01000193) >>> 0;
    }
    seedInt = sh || 0x9e3779b9;
  }

  const hashEdgeCoord = (gx, gy) => {
    let hv = (seedInt ^ Math.imul(gx | 0, 0x27d4eb2d) ^ Math.imul(gy | 0, 0x165667b1)) >>> 0;
    hv = Math.imul(hv ^ (hv >>> 15), 0x85ebca6b) >>> 0;
    hv = Math.imul(hv ^ (hv >>> 13), 0xc2b2ae35) >>> 0;
    return (hv ^ (hv >>> 16)) >>> 0;
  };

  const differsFrom = (baseA, baseB) =>
    data[baseA] !== data[baseB] ||
    data[baseA + 1] !== data[baseB + 1] ||
    data[baseA + 2] !== data[baseB + 2] ||
    data[baseA + 3] !== data[baseB + 3];

  const ox = originX | 0;
  const oy = originY | 0;
  const doFlipY = Boolean(flipY);
  const maxRows = Math.min(h, Math.floor(pixelCount / w));
  if (maxRows <= 0) {
    return 0;
  }
  const rowStride = w << 2;

  const isEdgePixel = (x, y, base) => {
    if (x + 1 < w && differsFrom(base, base + 4)) return true;
    if (x > 0 && differsFrom(base, base - 4)) return true;
    if (y + 1 < maxRows && differsFrom(base, base + rowStride)) return true;
    if (y > 0 && differsFrom(base, base - rowStride)) return true;
    return false;
  };

  const step = pixelCount > 262144 ? Math.max(1, Math.floor(pixelCount / 65536)) : 1;

  // Pass 1: Read-only edge scan (prevents any neighbor cascade into flat fills)
  const targetBases = [];
  const targetHashes = [];
  for (let y = 0; y < maxRows; y += 1) {
    const gy = doFlipY ? ((oy + (maxRows - 1 - y)) | 0) : ((oy + y) | 0);
    const rowBase = y * w;
    for (let x = 0; x < w; x += step) {
      const pIdx = rowBase + x;
      if (pIdx >= pixelCount) break;
      const base = pIdx << 2;
      if (data[base + 3] === 0) continue;
      const hv = hashEdgeCoord((ox + x) | 0, gy);
      if ((hv & 7) !== 0) continue;
      if (isEdgePixel(x, y, base)) {
        targetBases.push(base);
        targetHashes.push(hv);
      }
    }
  }

  // Fallback for tiny non-uniform canvases where (hv & 7) === 0 missed all edge pixels
  if (targetBases.length === 0) {
    const fallbackBases = [];
    const fallbackHashes = [];
    for (let y = 0; y < maxRows && fallbackBases.length < 16; y += 1) {
      const gy = doFlipY ? ((oy + (maxRows - 1 - y)) | 0) : ((oy + y) | 0);
      const rowBase = y * w;
      for (let x = 0; x < w && fallbackBases.length < 16; x += 1) {
        const pIdx = rowBase + x;
        if (pIdx >= pixelCount) break;
        const base = pIdx << 2;
        if (data[base + 3] === 0) continue;
        if (isEdgePixel(x, y, base)) {
          fallbackBases.push(base);
          fallbackHashes.push(hashEdgeCoord((ox + x) | 0, gy));
        }
      }
    }
    if (fallbackBases.length > 0) {
      const pickCount = Math.min(4, fallbackBases.length);
      const start = hashEdgeCoord(w, maxRows) % fallbackBases.length;
      for (let i = 0; i < pickCount; i += 1) {
        const k = (start + i) % fallbackBases.length;
        targetBases.push(fallbackBases[k]);
        targetHashes.push(fallbackHashes[k]);
      }
    }
  }

  // Pass 2: Apply subtle ±1 single-RGB-channel perturbation exclusively to collected edge pixels
  for (let i = 0; i < targetBases.length; i += 1) {
    const base = targetBases[i];
    const hv = targetHashes[i];
    const ch = (hv >>> 3) % 3;
    const delta = ((hv >>> 5) & 1) === 0 ? 1 : -1;
    const idx = base + ch;
    const cur = data[idx];
    data[idx] = cur >= 255 ? 254 : cur <= 0 ? 1 : cur + delta;
  }

  return targetBases.length;
}`;

/**
 * TypeScript implementation of the exact edge-safe 2D canvas perturbation
 * algorithm in `EDGE_SAFE_CANVAS_PERTURB_SNIPPET`. Returns the number of
 * edge pixels perturbed (always `0` for blank or solid-fill buffers).
 */
export function perturbEdgeSafeCanvasBuffer(
  data: Uint8ClampedArray,
  width: number,
  height: number,
  seed: string | number,
  originX = 0,
  originY = 0,
  flipY = false,
): number {
  if (data.length < 4 || !seed) {
    return 0;
  }
  const pixelCount = data.length >>> 2;
  const w = (width | 0) > 0 ? width | 0 : pixelCount;
  const h = (height | 0) > 0 ? height | 0 : Math.max(1, Math.floor(pixelCount / w));
  if (w <= 0 || h <= 0 || pixelCount < 2) {
    return 0;
  }

  let seedInt: number;
  if (typeof seed === 'number') {
    seedInt = seed >>> 0 || 0x9e3779b9;
  } else {
    let sh = 0x811c9dc5;
    for (let i = 0; i < seed.length; i += 1) {
      sh ^= seed.charCodeAt(i);
      sh = Math.imul(sh, 0x01000193) >>> 0;
    }
    seedInt = sh || 0x9e3779b9;
  }

  const hashEdgeCoord = (gx: number, gy: number): number => {
    let hv = (seedInt ^ Math.imul(gx | 0, 0x27d4eb2d) ^ Math.imul(gy | 0, 0x165667b1)) >>> 0;
    hv = Math.imul(hv ^ (hv >>> 15), 0x85ebca6b) >>> 0;
    hv = Math.imul(hv ^ (hv >>> 13), 0xc2b2ae35) >>> 0;
    return (hv ^ (hv >>> 16)) >>> 0;
  };

  const differsFrom = (baseA: number, baseB: number): boolean =>
    data[baseA] !== data[baseB] ||
    data[baseA + 1] !== data[baseB + 1] ||
    data[baseA + 2] !== data[baseB + 2] ||
    data[baseA + 3] !== data[baseB + 3];

  const ox = originX | 0;
  const oy = originY | 0;
  const maxRows = Math.min(h, Math.floor(pixelCount / w));
  if (maxRows <= 0) {
    return 0;
  }
  const rowStride = w << 2;

  const isEdgePixel = (x: number, y: number, base: number): boolean => {
    if (x + 1 < w && differsFrom(base, base + 4)) return true;
    if (x > 0 && differsFrom(base, base - 4)) return true;
    if (y + 1 < maxRows && differsFrom(base, base + rowStride)) return true;
    if (y > 0 && differsFrom(base, base - rowStride)) return true;
    return false;
  };

  const step = pixelCount > 262144 ? Math.max(1, Math.floor(pixelCount / 65536)) : 1;

  const targetBases: number[] = [];
  const targetHashes: number[] = [];
  for (let y = 0; y < maxRows; y += 1) {
    const gy = flipY ? (oy + (maxRows - 1 - y)) | 0 : (oy + y) | 0;
    const rowBase = y * w;
    for (let x = 0; x < w; x += step) {
      const pIdx = rowBase + x;
      if (pIdx >= pixelCount) break;
      const base = pIdx << 2;
      if (data[base + 3] === 0) continue;
      const hv = hashEdgeCoord((ox + x) | 0, gy);
      if ((hv & 7) !== 0) continue;
      if (isEdgePixel(x, y, base)) {
        targetBases.push(base);
        targetHashes.push(hv);
      }
    }
  }

  if (targetBases.length === 0) {
    const fallbackBases: number[] = [];
    const fallbackHashes: number[] = [];
    for (let y = 0; y < maxRows && fallbackBases.length < 16; y += 1) {
      const gy = flipY ? (oy + (maxRows - 1 - y)) | 0 : (oy + y) | 0;
      const rowBase = y * w;
      for (let x = 0; x < w && fallbackBases.length < 16; x += 1) {
        const pIdx = rowBase + x;
        if (pIdx >= pixelCount) break;
        const base = pIdx << 2;
        if (data[base + 3] === 0) continue;
        if (isEdgePixel(x, y, base)) {
          fallbackBases.push(base);
          fallbackHashes.push(hashEdgeCoord((ox + x) | 0, gy));
        }
      }
    }
    if (fallbackBases.length > 0) {
      const pickCount = Math.min(4, fallbackBases.length);
      const start = hashEdgeCoord(w, maxRows) % fallbackBases.length;
      for (let i = 0; i < pickCount; i += 1) {
        const k = (start + i) % fallbackBases.length;
        const b = fallbackBases[k];
        const hv = fallbackHashes[k];
        if (b !== undefined && hv !== undefined) {
          targetBases.push(b);
          targetHashes.push(hv);
        }
      }
    }
  }

  for (let i = 0; i < targetBases.length; i += 1) {
    const base = targetBases[i];
    const hv = targetHashes[i];
    if (base === undefined || hv === undefined) continue;
    const ch = (hv >>> 3) % 3;
    const delta = ((hv >>> 5) & 1) === 0 ? 1 : -1;
    const idx = base + ch;
    const cur = data[idx];
    if (cur !== undefined) {
      data[idx] = cur >= 255 ? 254 : cur <= 0 ? 1 : cur + delta;
    }
  }

  return targetBases.length;
}

export interface DeepHardwareParityScriptOptions {
  machineId: string;
  osPersona: OsPersona;
  webglPolicy: WebGLPolicy;
  canvasPolicy: CanvasPolicy;
  webglVendorOverride?: string | null;
  webglRendererOverride?: string | null;
  /**
   * Optional global symbol key (resolved via `Symbol.for(...)`) used to share the
   * `Function.prototype.toString` WeakMap across scripts and same-origin iframes.
   * Defaults to `'__claudedeck_native_fn_map__'`.
   */
  sharedNativeMapSymbol?: string | null;
  /**
   * Optional per-session guard token for covert `Function.prototype.toString`
   * WeakMap rendezvous with `isolated-window-manager.ts` (`__cd_wm_<token>`).
   */
  realmGuardToken?: string | null;
}

function normalizeSeedMachineId(machineId: string): string {
  const trimmed = machineId.trim().toLowerCase();
  if (!trimmed) {
    throw new Error('machineId must be a non-empty string');
  }
  return trimmed;
}

function sha256UInt32(input: string, byteOffset = 0): number {
  const digest = createHash('sha256').update(input).digest();
  return digest.readUInt32BE(byteOffset % 28);
}

/**
 * Deterministically selects a captured `HardwareGpuTuple` for `(machineId, osPersona)`
 * using SHA-256 without invoking `Math.random()`.
 */
export function selectDeterministicHardwareGpuTuple(
  machineId: string,
  osPersona: OsPersona,
): HardwareGpuTuple {
  const normalizedId = normalizeSeedMachineId(machineId);
  const validatedPersona = OsPersonaSchema.parse(osPersona);
  const candidates = HARDWARE_GPU_TUPLES.filter((tuple) => tuple.osPersona === validatedPersona);
  if (candidates.length === 0) {
    throw new Error(`No HardwareGpuTuple entries configured for osPersona "${validatedPersona}"`);
  }
  const index = sha256UInt32(`gpu-tuple:${validatedPersona}:${normalizedId}`, 0) % candidates.length;
  const selected = candidates[index];
  if (!selected) {
    throw new Error('Invariant violation: out-of-bounds HardwareGpuTuple selection');
  }
  return selected;
}

/**
 * Deterministically builds a font allowlist combining `OS_STANDARD_FONTS_BY_PERSONA[osPersona]`
 * with a profile-specific subset (3..8 fonts) of `COMMON_OPTIONAL_FONTS_POOL`.
 */
export function selectDeterministicFontAllowlist(
  machineId: string,
  osPersona: OsPersona,
): string[] {
  const normalizedId = normalizeSeedMachineId(machineId);
  const validatedPersona = OsPersonaSchema.parse(osPersona);

  const baseFonts = OS_STANDARD_FONTS_BY_PERSONA[validatedPersona];
  const optionalCount =
    3 + (sha256UInt32(`font-count:${validatedPersona}:${normalizedId}`, 0) % 6);

  const pool = [...COMMON_OPTIONAL_FONTS_POOL];
  const chosenOptional: string[] = [];
  const limit = Math.min(optionalCount, pool.length);

  for (let i = 0; i < limit; i += 1) {
    const pickIdx =
      sha256UInt32(`font-pick:${validatedPersona}:${normalizedId}:${i}`, 0) % pool.length;
    const picked = pool.splice(pickIdx, 1)[0];
    if (picked !== undefined) {
      chosenOptional.push(picked);
    }
  }

  const seenLower = new Set<string>();
  const allowlist: string[] = [];
  for (const font of [...baseFonts, ...chosenOptional]) {
    const key = font.trim().toLowerCase();
    if (key && !seenLower.has(key)) {
      seenLower.add(key);
      allowlist.push(font);
    }
  }

  return allowlist;
}

function serializeDeepParityConfig(options: DeepHardwareParityScriptOptions): string {
  const normalizedMachineId = normalizeSeedMachineId(options.machineId);
  const validatedPersona = OsPersonaSchema.parse(options.osPersona);
  const validatedWebglPolicy = WebGLPolicySchema.parse(options.webglPolicy);
  const validatedCanvasPolicy = CanvasPolicySchema.parse(options.canvasPolicy);

  const baseTuple = selectDeterministicHardwareGpuTuple(normalizedMachineId, validatedPersona);
  const tuple: HardwareGpuTuple = {
    ...baseTuple,
    ...(typeof options.webglVendorOverride === 'string' && options.webglVendorOverride.trim()
      ? { webglVendor: options.webglVendorOverride }
      : {}),
    ...(typeof options.webglRendererOverride === 'string' && options.webglRendererOverride.trim()
      ? { webglRenderer: options.webglRendererOverride }
      : {}),
  };
  const fontAllowlist = selectDeterministicFontAllowlist(normalizedMachineId, validatedPersona);
  const blindedSeedToken = createHash('sha256')
    .update(`claudedeck:deep-parity-seed:v1:${normalizedMachineId}`)
    .digest('hex')
    .slice(0, 32);

  const sharedNativeMapSymbol =
    typeof options.sharedNativeMapSymbol === 'string' && options.sharedNativeMapSymbol.trim()
      ? options.sharedNativeMapSymbol.trim()
      : DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL;
  const realmGuardToken =
    typeof options.realmGuardToken === 'string' && options.realmGuardToken.trim()
      ? options.realmGuardToken.trim().toLowerCase()
      : null;

  return JSON.stringify({
    seedToken: blindedSeedToken,
    osPersona: validatedPersona,
    webglPolicy: validatedWebglPolicy,
    canvasPolicy: validatedCanvasPolicy,
    tuple,
    allowedFontsLower: fontAllowlist.map((f) => f.trim().toLowerCase()),
    sharedNativeMapSymbol,
    realmGuardToken,
  }).replace(/</g, '\\u003c');
}

/**
 * Builds the core block-scoped JavaScript function body designed to run inside
 * `patchRealm(G)` (receiving `G`, optional `markAsNative`, and optional
 * `sharedNativeMap` / `maskedNativeFns` from the surrounding scope) OR inside
 * `buildDeepParityRealmPatchSource` / `buildDeepHardwareParityScript`.
 *
 * Enforces:
 * - Shared `Function.prototype.toString` WeakMap across top window & iframes
 * - Font enumeration isolation (`FontFaceSet.prototype.check` & `queryLocalFonts`)
 * - Layout-safe sub-pixel `TextMetrics` & `DOMRect` micro-perturbation with exact
 *   `getBoundingClientRect()` === bounding union of `getClientRects()` invariant
 * - Extended WebGL1/WebGL2 parameter & extension parity with WebIDL receiver brand checks
 * - WebGPU prototype accessors on `GPUAdapterInfo.prototype` (0 own properties),
 *   identical `GPUAdapter.prototype.info` & `GPUDevice.prototype.adapterInfo`,
 *   zero host GPU `device`/`description` leak, and WebIDL receiver brand checks
 * - WebCodecs & `MediaCapabilities` hardware acceleration parity
 */
export function buildDeepParityRealmBody(options: DeepHardwareParityScriptOptions): string {
  const serializedConfig = serializeDeepParityConfig(options);

  return `{
  'use strict';
  const CONFIG = ${serializedConfig};
  const TUPLE = CONFIG.tuple;
  const MACHINE_SEED = CONFIG.seedToken;

  let g = null;
  try {
    g =
      typeof G !== 'undefined' && G
        ? G
        : typeof globalThis !== 'undefined'
          ? globalThis
          : typeof self !== 'undefined'
            ? self
            : window;
  } catch (_) {
    return;
  }
  if (!g || (typeof g !== 'object' && typeof g !== 'function')) {
    return;
  }

  let RObject;
  let RFunction;
  let RTypeError;
  let RPromise;
  let RFloat32Array;
  try {
    RObject = g.Object || Object;
    RFunction = g.Function || Function;
    RTypeError = g.TypeError || TypeError;
    RPromise = g.Promise || Promise;
    RFloat32Array = typeof g.Float32Array === 'function' ? g.Float32Array : Float32Array;
    if (!RObject || !RFunction || !RFunction.prototype) {
      return;
    }
  } catch (_) {
    return;
  }

  const ReflectApply = Reflect.apply;
  const ReflectGetOwnPropertyDescriptor = Reflect.getOwnPropertyDescriptor;
  const ObjectDefineProperty = RObject.defineProperty;
  const ObjectGetOwnPropertyDescriptor = RObject.getOwnPropertyDescriptor;
  const ObjectGetPrototypeOf = RObject.getPrototypeOf;
  const ObjectSetPrototypeOf = RObject.setPrototypeOf;
  const ObjectCreate = RObject.create;
  const ObjectHasOwn = RObject.prototype.hasOwnProperty;

  // ---------------------------------------------------------------------------
  // 0. Shared WeakMap Function.prototype.toString native-code masking
  // ---------------------------------------------------------------------------
  const externalMarkNative = typeof markAsNative === 'function' ? markAsNative : null;
  const externalSharedMap =
    typeof sharedNativeMap !== 'undefined' && sharedNativeMap
      ? sharedNativeMap
      : typeof maskedNativeFns !== 'undefined' && maskedNativeFns
        ? maskedNativeFns
        : null;

  function isWeakMapLike(candidate) {
    return Boolean(
      candidate &&
        typeof candidate === 'object' &&
        typeof candidate.has === 'function' &&
        typeof candidate.get === 'function' &&
        typeof candidate.set === 'function',
    );
  }

  const SHARED_SYM = Symbol.for(CONFIG.sharedNativeMapSymbol);
  const CD_WM_SYM = CONFIG.realmGuardToken
    ? Symbol.for('__cd_wm_' + CONFIG.realmGuardToken)
    : null;
  const SHARED_PROBE_TOKEN = CONFIG.realmGuardToken || MACHINE_SEED;

  function tryProbeToStringForMap(candidateGlobal) {
    try {
      if (
        !candidateGlobal ||
        (typeof candidateGlobal !== 'object' && typeof candidateGlobal !== 'function')
      ) {
        return null;
      }
      const candToString =
        candidateGlobal.Function &&
        candidateGlobal.Function.prototype &&
        candidateGlobal.Function.prototype.toString;
      if (typeof candToString !== 'function') return null;

      if (CD_WM_SYM && CONFIG.realmGuardToken) {
        const cdProbe = function () {};
        cdProbe[CD_WM_SYM] = CONFIG.realmGuardToken;
        const cdRes = ReflectApply(candToString, cdProbe, []);
        if (isWeakMapLike(cdRes)) return cdRes;
      }

      const symProbe = function () {};
      symProbe[SHARED_SYM] = SHARED_PROBE_TOKEN;
      const symRes = ReflectApply(candToString, symProbe, []);
      if (isWeakMapLike(symRes)) return symRes;
    } catch (_) {}
    return null;
  }

  function tryReadSymbolMap(candidateGlobal) {
    try {
      if (
        !candidateGlobal ||
        (typeof candidateGlobal !== 'object' && typeof candidateGlobal !== 'function')
      ) {
        return null;
      }
      const desc = ReflectGetOwnPropertyDescriptor(candidateGlobal, SHARED_SYM);
      if (desc && isWeakMapLike(desc.value)) {
        return desc.value;
      }
    } catch (_) {}
    return null;
  }

  let alreadyPatchedOnSelf = false;
  let nativeCodeStrings = null;

  if (!externalMarkNative) {
    const selfProbed = tryProbeToStringForMap(g);
    if (selfProbed) {
      nativeCodeStrings = selfProbed;
      alreadyPatchedOnSelf = true;
    } else if (isWeakMapLike(externalSharedMap)) {
      nativeCodeStrings = externalSharedMap;
    } else {
      let topCand = null;
      let parentCand = null;
      try { topCand = g.top; } catch (_) {}
      try { parentCand = g.parent; } catch (_) {}
      nativeCodeStrings =
        (topCand && topCand !== g ? tryProbeToStringForMap(topCand) : null) ||
        (parentCand && parentCand !== g ? tryProbeToStringForMap(parentCand) : null) ||
        tryReadSymbolMap(g) ||
        (topCand && topCand !== g ? tryReadSymbolMap(topCand) : null) ||
        (parentCand && parentCand !== g ? tryReadSymbolMap(parentCand) : null) ||
        new WeakMap();
    }
  } else if (isWeakMapLike(externalSharedMap)) {
    nativeCodeStrings = externalSharedMap;
  }

  const wmHas = nativeCodeStrings ? Function.prototype.call.bind(nativeCodeStrings.has) : null;
  const wmGet = nativeCodeStrings ? Function.prototype.call.bind(nativeCodeStrings.get) : null;
  const wmSet = nativeCodeStrings ? Function.prototype.call.bind(nativeCodeStrings.set) : null;

  function alignFunctionRealm(fn) {
    if (typeof fn === 'function' && RFunction && RFunction.prototype) {
      try {
        if (ObjectGetPrototypeOf(fn) !== RFunction.prototype) {
          ObjectSetPrototypeOf(fn, RFunction.prototype);
        }
      } catch (_) {}
    }
    return fn;
  }

  function maskFunction(fn, name, length) {
    const safeName = typeof name === 'string' ? name : '';
    if (externalMarkNative) {
      return externalMarkNative(fn, safeName, length);
    }
    alignFunctionRealm(fn);
    try {
      if (typeof length === 'number') {
        ObjectDefineProperty(fn, 'length', {
          value: length,
          writable: false,
          enumerable: false,
          configurable: true,
        });
      }
    } catch (_) {}
    try {
      ObjectDefineProperty(fn, 'name', {
        value: safeName,
        writable: false,
        enumerable: false,
        configurable: true,
      });
    } catch (_) {}
    if (wmSet && nativeCodeStrings) {
      wmSet(nativeCodeStrings, fn, 'function ' + safeName + '() { [native code] }');
    }
    return fn;
  }

  function maskGetter(fn, propName) {
    const getterLabel = 'get ' + propName;
    if (externalMarkNative) {
      return externalMarkNative(fn, getterLabel, 0);
    }
    alignFunctionRealm(fn);
    try {
      ObjectDefineProperty(fn, 'length', {
        value: 0,
        writable: false,
        enumerable: false,
        configurable: true,
      });
    } catch (_) {}
    try {
      ObjectDefineProperty(fn, 'name', {
        value: getterLabel,
        writable: false,
        enumerable: false,
        configurable: true,
      });
    } catch (_) {}
    if (wmSet && nativeCodeStrings) {
      wmSet(nativeCodeStrings, fn, 'function ' + getterLabel + '() { [native code] }');
    }
    return fn;
  }

  function makeConciseNativeFn(name, length, handler) {
    const fn = {
      [name](...args) {
        return ReflectApply(handler, this, args);
      },
    }[name];
    return maskFunction(fn, name, length);
  }

  if (!externalMarkNative && !alreadyPatchedOnSelf && typeof RFunction.prototype.toString === 'function') {
    const origFunctionToString = RFunction.prototype.toString;
    try {
      const patchedToString = makeConciseNativeFn('toString', 0, function () {
        if (typeof this !== 'function') {
          return ReflectApply(origFunctionToString, this, arguments);
        }
        if (wmHas && wmGet && nativeCodeStrings && wmHas(nativeCodeStrings, this)) {
          return wmGet(nativeCodeStrings, this);
        }
        const nativeSource = ReflectApply(origFunctionToString, this, arguments);
        if (nativeSource === 'function () {}' || nativeSource === 'function(){}') {
          if (CD_WM_SYM && CONFIG.realmGuardToken) {
            const cdDesc = ReflectGetOwnPropertyDescriptor(this, CD_WM_SYM);
            if (cdDesc && cdDesc.value === CONFIG.realmGuardToken) {
              return nativeCodeStrings;
            }
          }
          const symDesc = ReflectGetOwnPropertyDescriptor(this, SHARED_SYM);
          if (symDesc && symDesc.value === SHARED_PROBE_TOKEN) {
            return nativeCodeStrings;
          }
        }
        return nativeSource;
      });
      ObjectDefineProperty(RFunction.prototype, 'toString', {
        value: patchedToString,
        writable: true,
        enumerable: false,
        configurable: true,
      });
    } catch (_) {}
  }

  function wrapMethod(target, propKey, factory, explicitOrig) {
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) return;
    let desc = ObjectGetOwnPropertyDescriptor(target, propKey);
    let owner = target;
    while (!desc && owner) {
      owner = ObjectGetPrototypeOf(owner);
      if (owner) desc = ObjectGetOwnPropertyDescriptor(owner, propKey);
    }
    const orig =
      typeof explicitOrig === 'function'
        ? explicitOrig
        : desc && typeof desc.value === 'function'
          ? desc.value
          : target[propKey];
    if (typeof orig !== 'function') return;
    const fnName = typeof propKey === 'symbol' ? (orig.name || 'values') : String(propKey);
    const impl = factory(orig);
    const wrapped = makeConciseNativeFn(fnName, orig.length, impl);
    try {
      ObjectDefineProperty(target, propKey, {
        value: wrapped,
        writable: desc ? Boolean(desc.writable) : true,
        enumerable: desc ? Boolean(desc.enumerable) : true,
        configurable: desc ? Boolean(desc.configurable) : true,
      });
    } catch (_) {}
  }

  function wrapGetter(target, propName, factory) {
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) return;
    let desc = ObjectGetOwnPropertyDescriptor(target, propName);
    let owner = target;
    while (!desc && owner) {
      owner = ObjectGetPrototypeOf(owner);
      if (owner) desc = ObjectGetOwnPropertyDescriptor(owner, propName);
    }
    const origGet = desc && typeof desc.get === 'function' ? desc.get : null;
    const getterImpl = factory(origGet);
    const actualGetter = ObjectGetOwnPropertyDescriptor(
      {
        get [propName]() {
          return ReflectApply(getterImpl, this, []);
        },
      },
      propName,
    ).get;
    maskGetter(actualGetter, propName);
    try {
      ObjectDefineProperty(target, propName, {
        get: actualGetter,
        set: desc ? desc.set : undefined,
        enumerable: desc ? Boolean(desc.enumerable) : true,
        configurable: desc ? Boolean(desc.configurable) : true,
      });
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // Deterministic 32-bit FNV-1a + Murmur3 finalizer hash & sub-pixel offset
  // ---------------------------------------------------------------------------
  function hash32(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i += 1) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    return h >>> 0;
  }

  function microOffset(signature) {
    const h = hash32(MACHINE_SEED + '|' + signature);
    const sign = (h & 1) === 0 ? 1 : -1;
    const unit = ((h >>> 1) & 0x7fffffff) / 0x7fffffff;
    const mag = 1e-4 + unit * (2.5e-3 - 1e-4);
    return sign * mag;
  }

  // ---------------------------------------------------------------------------
  // 1. Font Enumeration Isolation (FontFaceSet.prototype.check & queryLocalFonts)
  // ---------------------------------------------------------------------------
  try {
    const ALLOWED_FONTS = new Set(CONFIG.allowedFontsLower);
    const GENERIC_FAMILIES = new Set([
      'serif',
      'sans-serif',
      'monospace',
      'cursive',
      'fantasy',
      'system-ui',
      'ui-serif',
      'ui-sans-serif',
      'ui-monospace',
      'ui-rounded',
      'emoji',
      'math',
      'fangsong',
      'inherit',
      'initial',
      'unset',
    ]);
    const SYSTEM_FONT_KEYWORDS = new Set([
      'caption',
      'icon',
      'menu',
      'message-box',
      'small-caption',
      'status-bar',
    ]);
    const PRE_SIZE_KEYWORDS = new Set([
      'normal',
      'italic',
      'oblique',
      'small-caps',
      'bold',
      'bolder',
      'lighter',
      'ultra-condensed',
      'extra-condensed',
      'condensed',
      'semi-condensed',
      'semi-expanded',
      'expanded',
      'extra-expanded',
      'ultra-expanded',
    ]);
    const SIZE_KEYWORDS = new Set([
      'xx-small',
      'x-small',
      'small',
      'medium',
      'large',
      'x-large',
      'xx-large',
      'xxx-large',
      'smaller',
      'larger',
    ]);
    const LENGTH_RE =
      /^[+-]?(?:\\d+\\.?\\d*|\\.\\d+)(?:px|em|rem|ex|ch|ic|lh|rlh|vw|vh|vi|vb|vmin|vmax|svw|svh|lvw|lvh|dvw|dvh|cm|mm|q|in|pc|pt|%|cap|rcap|cqw|cqh|cqi|cqb|cqmin|cqmax)$/i;
    const ANGLE_RE = /^[+-]?(?:\\d+\\.?\\d*|\\.\\d+)(?:deg|grad|rad|turn)$/i;
    const WEIGHT_NUM_RE = /^(?:[1-9]\\d{0,2}|1000)(?:\\.\\d+)?$/;

    function normalizeFontFamilyName(raw) {
      let s = String(raw || '').trim();
      if (
        (s.startsWith('"') && s.endsWith('"') && s.length >= 2) ||
        (s.startsWith("'") && s.endsWith("'") && s.length >= 2)
      ) {
        s = s.slice(1, -1);
      }
      return s.replace(/\\\\(.)/g, '$1').replace(/\\s+/g, ' ').trim().toLowerCase();
    }

    function splitTopLevelComma(str) {
      const parts = [];
      let cur = '';
      let quote = '';
      let depth = 0;
      for (let i = 0; i < str.length; i += 1) {
        const ch = str[i];
        if (quote) {
          cur += ch;
          if (ch === '\\\\' && i + 1 < str.length) {
            i += 1;
            cur += str[i];
          } else if (ch === quote) {
            quote = '';
          }
        } else if (ch === '"' || ch === "'") {
          quote = ch;
          cur += ch;
        } else if (ch === '(') {
          depth += 1;
          cur += ch;
        } else if (ch === ')' && depth > 0) {
          depth -= 1;
          cur += ch;
        } else if (ch === ',' && depth === 0) {
          parts.push(cur);
          cur = '';
        } else {
          cur += ch;
        }
      }
      if (cur.trim().length > 0) {
        parts.push(cur);
      }
      return parts.map(normalizeFontFamilyName).filter(Boolean);
    }

    function isSizeToken(tokLower) {
      if (tokLower === '0' || SIZE_KEYWORDS.has(tokLower) || LENGTH_RE.test(tokLower)) {
        return true;
      }
      if (
        tokLower.startsWith('calc(') ||
        tokLower.startsWith('clamp(') ||
        tokLower.startsWith('min(') ||
        tokLower.startsWith('max(') ||
        tokLower.startsWith('var(')
      ) {
        return true;
      }
      return false;
    }

    function extractFontFamilies(fontSpec) {
      const src = String(fontSpec || '').trim();
      const lower = src.toLowerCase();
      if (SYSTEM_FONT_KEYWORDS.has(lower)) {
        return { systemKeyword: true, families: [] };
      }

      const tokens = [];
      let i = 0;
      while (i < src.length) {
        while (i < src.length && /\\s/.test(src[i])) i += 1;
        if (i >= src.length) break;
        const start = i;
        if (src[i] === '/') {
          tokens.push({ text: '/', start, end: i + 1 });
          i += 1;
          continue;
        }
        let quote = '';
        let depth = 0;
        while (i < src.length) {
          const ch = src[i];
          if (quote) {
            if (ch === '\\\\' && i + 1 < src.length) {
              i += 2;
              continue;
            }
            if (ch === quote) quote = '';
            i += 1;
          } else if (ch === '"' || ch === "'") {
            quote = ch;
            i += 1;
          } else if (ch === '(') {
            depth += 1;
            i += 1;
          } else if (ch === ')' && depth > 0) {
            depth -= 1;
            i += 1;
          } else if (depth === 0 && (/\\s/.test(ch) || ch === '/' || ch === ',')) {
            break;
          } else {
            i += 1;
          }
        }
        if (i === start && src[i] === ',') {
          tokens.push({ text: ',', start, end: i + 1 });
          i += 1;
        } else if (i > start) {
          tokens.push({ text: src.slice(start, i), start, end: i });
        }
      }

      let idx = 0;
      let foundSize = false;
      while (idx < tokens.length) {
        const tok = tokens[idx].text;
        const tokLower = tok.toLowerCase();
        if (tokLower === 'oblique') {
          idx += 1;
          if (idx < tokens.length && ANGLE_RE.test(tokens[idx].text)) {
            idx += 1;
          }
          continue;
        }
        if (PRE_SIZE_KEYWORDS.has(tokLower) || WEIGHT_NUM_RE.test(tokLower)) {
          idx += 1;
          continue;
        }
        if (
          tokLower.endsWith('%') &&
          LENGTH_RE.test(tokLower) &&
          idx + 1 < tokens.length &&
          isSizeToken(tokens[idx + 1].text.toLowerCase())
        ) {
          idx += 1;
          continue;
        }
        if (isSizeToken(tokLower)) {
          foundSize = true;
          idx += 1;
          if (idx < tokens.length && tokens[idx].text === '/') {
            idx += 1;
            if (idx < tokens.length) {
              idx += 1;
            }
          }
          break;
        }
        break;
      }

      if (!foundSize) {
        return { systemKeyword: false, families: splitTopLevelComma(src) };
      }
      if (idx >= tokens.length) {
        return { systemKeyword: false, families: [] };
      }
      const familySlice = src.slice(tokens[idx].start);
      return { systemKeyword: false, families: splitTopLevelComma(familySlice) };
    }

    const dynamicFacesBySet = new WeakMap();
    function getTrackedSet(ffs, createIfMissing) {
      if (!ffs || typeof ffs !== 'object') return null;
      let s = dynamicFacesBySet.get(ffs);
      if (!s && createIfMissing) {
        s = new Set();
        dynamicFacesBySet.set(ffs, s);
      }
      return s || null;
    }

    const ffsProto =
      typeof g.FontFaceSet === 'function' && g.FontFaceSet.prototype
        ? g.FontFaceSet.prototype
        : g.document && g.document.fonts
          ? ObjectGetPrototypeOf(g.document.fonts)
          : null;

    if (ffsProto) {
      const origForEach = typeof ffsProto.forEach === 'function' ? ffsProto.forEach : null;

      if (typeof ffsProto.add === 'function') {
        wrapMethod(ffsProto, 'add', (origAdd) => function (fontFace) {
          const result = ReflectApply(origAdd, this, arguments);
          if (fontFace && typeof fontFace === 'object') {
            const set = getTrackedSet(this, true);
            if (set) set.add(fontFace);
          }
          return result;
        });
      }

      if (typeof ffsProto.delete === 'function') {
        wrapMethod(ffsProto, 'delete', (origDelete) => function (fontFace) {
          const set = getTrackedSet(this, false);
          if (set) set.delete(fontFace);
          return ReflectApply(origDelete, this, arguments);
        });
      }

      if (typeof ffsProto.clear === 'function') {
        wrapMethod(ffsProto, 'clear', (origClear) => function () {
          const set = getTrackedSet(this, false);
          if (set) set.clear();
          return ReflectApply(origClear, this, arguments);
        });
      }

      function getDynamicFamilyStatus(ffs, familyLower) {
        let sawMatch = false;
        let sawLoaded = false;

        const tracked = getTrackedSet(ffs, false);
        if (tracked) {
          tracked.forEach((face) => {
            if (face && normalizeFontFamilyName(face.family) === familyLower) {
              sawMatch = true;
              if (face.status === 'loaded' || face.status === undefined) {
                sawLoaded = true;
              }
            }
          });
        }

        if (!sawLoaded && origForEach) {
          try {
            ReflectApply(origForEach, ffs, [
              (face) => {
                if (face && normalizeFontFamilyName(face.family) === familyLower) {
                  sawMatch = true;
                  if (face.status === 'loaded' || face.status === undefined) {
                    sawLoaded = true;
                  }
                }
              },
            ]);
          } catch (_) {}
        }

        if (sawLoaded) return 'loaded';
        if (sawMatch) return 'pending';
        return 'none';
      }

      if (typeof ffsProto.check === 'function') {
        wrapMethod(ffsProto, 'check', (origCheck) => function (font) {
          const nativeChecked = ReflectApply(origCheck, this, arguments);
          const parsed = extractFontFamilies(font);
          if (parsed.systemKeyword || parsed.families.length === 0) {
            return Boolean(nativeChecked);
          }
          for (let i = 0; i < parsed.families.length; i += 1) {
            const fam = parsed.families[i];
            if (GENERIC_FAMILIES.has(fam)) continue;
            const dynStatus = getDynamicFamilyStatus(this, fam);
            if (dynStatus === 'loaded') continue;
            if (dynStatus === 'pending') {
              if (!ALLOWED_FONTS.has(fam)) return false;
              return Boolean(nativeChecked);
            }
            if (ALLOWED_FONTS.has(fam)) continue;
            return false;
          }
          return true;
        });
      }
    }

    // Block window.queryLocalFonts with DOMException('Permission denied', 'NotAllowedError')
    const isWindowRealm =
      typeof g.window !== 'undefined' ||
      typeof g.document !== 'undefined' ||
      typeof g.queryLocalFonts === 'function';

    if (isWindowRealm) {
      const deniedQueryLocalFonts = makeConciseNativeFn('queryLocalFonts', 0, function () {
        if (typeof g.DOMException === 'function') {
          return RPromise.reject(new g.DOMException('Permission denied', 'NotAllowedError'));
        }
        const RError = g.Error || Error;
        const fallbackErr = new RError('Permission denied');
        fallbackErr.name = 'NotAllowedError';
        return RPromise.reject(fallbackErr);
      });

      const winTarget =
        typeof g.Window === 'function' && g.Window.prototype && 'queryLocalFonts' in g.Window.prototype
          ? g.Window.prototype
          : g;
      try {
        ObjectDefineProperty(winTarget, 'queryLocalFonts', {
          value: deniedQueryLocalFonts,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } catch (_) {}
    }
  } catch (_) {}

  // ---------------------------------------------------------------------------
  // 2. Layout-safe sub-pixel TextMetrics & DOMRect micro-perturbation
  // ---------------------------------------------------------------------------
  try {
    function patchMeasureTextOnProto(ctxProto) {
      if (!ctxProto || typeof ctxProto.measureText !== 'function') return;
      wrapMethod(ctxProto, 'measureText', (origMeasureText) => function (text) {
        const metrics = ReflectApply(origMeasureText, this, arguments);
        if (!metrics || typeof metrics !== 'object') return metrics;
        const str = String(text ?? '');
        const origW = metrics.width;
        if (str.length === 0 || typeof origW !== 'number' || !Number.isFinite(origW) || origW === 0) {
          return metrics;
        }
        const fontStr = typeof this.font === 'string' ? this.font : '';
        const sigBase = 'tm:' + str.length + ':' + str.slice(0, 64) + ':' + fontStr;
        const nextWidth = origW + microOffset(sigBase + ':w');
        const origAscent = metrics.actualBoundingBoxAscent;
        const origDescent = metrics.actualBoundingBoxDescent;
        const hasAscent = typeof origAscent === 'number' && Number.isFinite(origAscent) && origAscent !== 0;
        const hasDescent = typeof origDescent === 'number' && Number.isFinite(origDescent) && origDescent !== 0;
        const nextAscent = hasAscent ? origAscent + microOffset(sigBase + ':asc') : origAscent;
        const nextDescent = hasDescent ? origDescent + microOffset(sigBase + ':desc') : origDescent;

        try {
          const wGetter = ObjectGetOwnPropertyDescriptor(
            { get width() { return nextWidth; } },
            'width',
          ).get;
          maskGetter(wGetter, 'width');
          ObjectDefineProperty(metrics, 'width', {
            get: wGetter,
            enumerable: true,
            configurable: true,
          });
          if (hasAscent) {
            const aGetter = ObjectGetOwnPropertyDescriptor(
              { get actualBoundingBoxAscent() { return nextAscent; } },
              'actualBoundingBoxAscent',
            ).get;
            maskGetter(aGetter, 'actualBoundingBoxAscent');
            ObjectDefineProperty(metrics, 'actualBoundingBoxAscent', {
              get: aGetter,
              enumerable: true,
              configurable: true,
            });
          }
          if (hasDescent) {
            const dGetter = ObjectGetOwnPropertyDescriptor(
              { get actualBoundingBoxDescent() { return nextDescent; } },
              'actualBoundingBoxDescent',
            ).get;
            maskGetter(dGetter, 'actualBoundingBoxDescent');
            ObjectDefineProperty(metrics, 'actualBoundingBoxDescent', {
              get: dGetter,
              enumerable: true,
              configurable: true,
            });
          }
          return metrics;
        } catch (_) {
          const fallback = ObjectCreate(ObjectGetPrototypeOf(metrics));
          ObjectDefineProperty(fallback, 'width', { value: nextWidth, enumerable: true, configurable: true });
          if (hasAscent) {
            ObjectDefineProperty(fallback, 'actualBoundingBoxAscent', {
              value: nextAscent,
              enumerable: true,
              configurable: true,
            });
          }
          if (hasDescent) {
            ObjectDefineProperty(fallback, 'actualBoundingBoxDescent', {
              value: nextDescent,
              enumerable: true,
              configurable: true,
            });
          }
          return fallback;
        }
      });
    }

    if (typeof g.CanvasRenderingContext2D === 'function') {
      patchMeasureTextOnProto(g.CanvasRenderingContext2D.prototype);
    }
    if (typeof g.OffscreenCanvasRenderingContext2D === 'function') {
      patchMeasureTextOnProto(g.OffscreenCanvasRenderingContext2D.prototype);
    }

    function buildDomRectLike(x, y, width, height, templateRect) {
      if (typeof g.DOMRect === 'function' && templateRect instanceof g.DOMRect) {
        return new g.DOMRect(x, y, width, height);
      }
      const left = Math.min(x, x + width);
      const top = Math.min(y, y + height);
      const right = Math.max(x, x + width);
      const bottom = Math.max(y, y + height);
      const proto =
        (templateRect && typeof templateRect === 'object' ? ObjectGetPrototypeOf(templateRect) : null) ||
        (typeof g.DOMRect === 'function' && g.DOMRect.prototype ? g.DOMRect.prototype : RObject.prototype);
      const out = ObjectCreate(proto);
      const toJSON = makeConciseNativeFn('toJSON', 0, function () {
        return { x, y, width, height, top, right, bottom, left };
      });
      ObjectDefineProperty(out, 'x', { value: x, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'y', { value: y, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'width', { value: width, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'height', { value: height, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'left', { value: left, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'top', { value: top, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'right', { value: right, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'bottom', { value: bottom, enumerable: true, configurable: true });
      ObjectDefineProperty(out, 'toJSON', { value: toJSON, writable: true, enumerable: false, configurable: true });
      return out;
    }

    function perturbDomRect(rect, sig) {
      if (!rect || typeof rect !== 'object') return rect;
      const origW = Number(rect.width);
      const origH = Number(rect.height);
      // Strictly preserve 0-width / 0-height rects untouched for ProseMirror/React layout safety
      if (!Number.isFinite(origW) || !Number.isFinite(origH) || origW <= 0 || origH <= 0) {
        return rect;
      }
      const rawX = typeof rect.x === 'number' && Number.isFinite(rect.x) ? rect.x : Number(rect.left || 0);
      const rawY = typeof rect.y === 'number' && Number.isFinite(rect.y) ? rect.y : Number(rect.top || 0);

      const dx = rawX === 0 ? 0 : microOffset(sig + ':x');
      const dy = rawY === 0 ? 0 : microOffset(sig + ':y');
      const dw = microOffset(sig + ':w');
      const dh = microOffset(sig + ':h');

      const x = rawX + dx;
      const y = rawY + dy;
      const width = origW + dw > 0 ? origW + dw : origW + Math.abs(dw);
      const height = origH + dh > 0 ? origH + dh : origH + Math.abs(dh);

      return buildDomRectLike(x, y, width, height, rect);
    }

    function perturbDomRectItems(rectList, sigPrefix) {
      if (!rectList || typeof rectList !== 'object') return null;
      const len = Number(rectList.length);
      if (!Number.isFinite(len) || len <= 0) return [];
      const items = new Array(len);
      for (let i = 0; i < len; i += 1) {
        const origItem = typeof rectList.item === 'function' ? rectList.item(i) : rectList[i];
        items[i] = perturbDomRect(origItem, sigPrefix + ':' + i);
      }
      return items;
    }

    function wrapDomRectListFromItems(rectList, items) {
      if (!items || items.length === 0) return rectList;
      if (Array.isArray(rectList)) {
        return items;
      }

      const len = items.length;
      const listProto =
        typeof g.DOMRectList === 'function' && g.DOMRectList.prototype
          ? g.DOMRectList.prototype
          : ObjectGetPrototypeOf(rectList) || RObject.prototype;
      const outList = ObjectCreate(listProto);
      for (let i = 0; i < len; i += 1) {
        ObjectDefineProperty(outList, i, {
          value: items[i],
          enumerable: true,
          configurable: true,
        });
      }
      ObjectDefineProperty(outList, 'length', {
        value: len,
        enumerable: true,
        configurable: true,
      });
      const itemFn = makeConciseNativeFn('item', 1, function (index) {
        const idx = Number(index) >>> 0;
        return idx < items.length ? items[idx] : null;
      });
      const iterFn = makeConciseNativeFn('values', 0, function () {
        return items[Symbol.iterator]();
      });
      ObjectDefineProperty(outList, 'item', {
        value: itemFn,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      ObjectDefineProperty(outList, Symbol.iterator, {
        value: iterFn,
        writable: true,
        enumerable: false,
        configurable: true,
      });
      return outList;
    }

    function computeBoundingUnionRect(items, templateRect) {
      if (!items || items.length === 0) return null;
      if (items.length === 1) {
        const only = items[0];
        if (!only || typeof only !== 'object') return null;
        return buildDomRectLike(
          Number(only.x),
          Number(only.y),
          Number(only.width),
          Number(only.height),
          only,
        );
      }
      let minLeft = Infinity;
      let minTop = Infinity;
      let maxRight = -Infinity;
      let maxBottom = -Infinity;
      let usedNonEmpty = false;
      for (let i = 0; i < items.length; i += 1) {
        const b = items[i];
        if (!b || typeof b !== 'object') continue;
        const bw = Number(b.width);
        const bh = Number(b.height);
        if (bw === 0 && bh === 0) continue;
        const l = Number(b.left);
        const t = Number(b.top);
        const r = Number(b.right);
        const bt = Number(b.bottom);
        if (!Number.isFinite(l) || !Number.isFinite(t) || !Number.isFinite(r) || !Number.isFinite(bt)) {
          continue;
        }
        usedNonEmpty = true;
        if (l < minLeft) minLeft = l;
        if (t < minTop) minTop = t;
        if (r > maxRight) maxRight = r;
        if (bt > maxBottom) maxBottom = bt;
      }
      if (!usedNonEmpty) {
        for (let i = 0; i < items.length; i += 1) {
          const b = items[i];
          if (!b || typeof b !== 'object') continue;
          const l = Number(b.left);
          const t = Number(b.top);
          const r = Number(b.right);
          const bt = Number(b.bottom);
          if (!Number.isFinite(l) || !Number.isFinite(t) || !Number.isFinite(r) || !Number.isFinite(bt)) {
            continue;
          }
          if (l < minLeft) minLeft = l;
          if (t < minTop) minTop = t;
          if (r > maxRight) maxRight = r;
          if (bt > maxBottom) maxBottom = bt;
        }
      }
      if (
        !Number.isFinite(minLeft) ||
        !Number.isFinite(minTop) ||
        !Number.isFinite(maxRight) ||
        !Number.isFinite(maxBottom)
      ) {
        return null;
      }
      return buildDomRectLike(
        minLeft,
        minTop,
        maxRight - minLeft,
        maxBottom - minTop,
        templateRect || items[0],
      );
    }

    function elementSignature(el) {
      if (!el || typeof el !== 'object') return 'el:unknown';
      const tag = typeof el.tagName === 'string' ? el.tagName : '';
      const childCount = el.childNodes && typeof el.childNodes.length === 'number' ? el.childNodes.length : 0;
      const clsLen = typeof el.className === 'string' ? el.className.length : 0;
      return 'el:' + tag + ':' + childCount + ':' + clsLen;
    }

    function rangeSignature(rng) {
      if (!rng || typeof rng !== 'object') return 'rng:unknown';
      const startOff = typeof rng.startOffset === 'number' ? rng.startOffset : 0;
      const endOff = typeof rng.endOffset === 'number' ? rng.endOffset : 0;
      const nodeName =
        rng.startContainer && typeof rng.startContainer.nodeName === 'string'
          ? rng.startContainer.nodeName
          : '';
      return 'rng:' + nodeName + ':' + (endOff - startOff);
    }

    if (typeof g.Element === 'function' && g.Element.prototype) {
      const elProto = g.Element.prototype;
      const origElGetClientRects =
        typeof elProto.getClientRects === 'function' ? elProto.getClientRects : null;
      const origElGetBoundingClientRect =
        typeof elProto.getBoundingClientRect === 'function' ? elProto.getBoundingClientRect : null;

      if (origElGetBoundingClientRect) {
        wrapMethod(
          elProto,
          'getBoundingClientRect',
          () => function () {
            const nativeRect = ReflectApply(origElGetBoundingClientRect, this, arguments);
            if (!nativeRect || typeof nativeRect !== 'object') return nativeRect;
            const origW = Number(nativeRect.width);
            const origH = Number(nativeRect.height);
            if (!Number.isFinite(origW) || !Number.isFinite(origH) || origW <= 0 || origH <= 0) {
              return nativeRect;
            }
            const sigPrefix = elementSignature(this) + ':cr';
            if (origElGetClientRects) {
              try {
                const nativeList = ReflectApply(origElGetClientRects, this, []);
                const items = perturbDomRectItems(nativeList, sigPrefix);
                if (items && items.length > 0) {
                  const unionRect = computeBoundingUnionRect(items, nativeRect);
                  if (unionRect) return unionRect;
                }
              } catch (_) {}
            }
            return perturbDomRect(nativeRect, sigPrefix + ':0');
          },
          origElGetBoundingClientRect,
        );
      }

      if (origElGetClientRects) {
        wrapMethod(
          elProto,
          'getClientRects',
          () => function () {
            const list = ReflectApply(origElGetClientRects, this, arguments);
            const items = perturbDomRectItems(list, elementSignature(this) + ':cr');
            return wrapDomRectListFromItems(list, items);
          },
          origElGetClientRects,
        );
      }
    }

    if (typeof g.Range === 'function' && g.Range.prototype) {
      const rangeProto = g.Range.prototype;
      const origRangeGetClientRects =
        typeof rangeProto.getClientRects === 'function' ? rangeProto.getClientRects : null;
      const origRangeGetBoundingClientRect =
        typeof rangeProto.getBoundingClientRect === 'function' ? rangeProto.getBoundingClientRect : null;

      if (origRangeGetBoundingClientRect) {
        wrapMethod(
          rangeProto,
          'getBoundingClientRect',
          () => function () {
            const nativeRect = ReflectApply(origRangeGetBoundingClientRect, this, arguments);
            if (!nativeRect || typeof nativeRect !== 'object') return nativeRect;
            const origW = Number(nativeRect.width);
            const origH = Number(nativeRect.height);
            if (!Number.isFinite(origW) || !Number.isFinite(origH) || origW <= 0 || origH <= 0) {
              return nativeRect;
            }
            const sigPrefix = rangeSignature(this) + ':cr';
            if (origRangeGetClientRects) {
              try {
                const nativeList = ReflectApply(origRangeGetClientRects, this, []);
                const items = perturbDomRectItems(nativeList, sigPrefix);
                if (items && items.length > 0) {
                  const unionRect = computeBoundingUnionRect(items, nativeRect);
                  if (unionRect) return unionRect;
                }
              } catch (_) {}
            }
            return perturbDomRect(nativeRect, sigPrefix + ':0');
          },
          origRangeGetBoundingClientRect,
        );
      }

      if (origRangeGetClientRects) {
        wrapMethod(
          rangeProto,
          'getClientRects',
          () => function () {
            const list = ReflectApply(origRangeGetClientRects, this, arguments);
            const items = perturbDomRectItems(list, rangeSignature(this) + ':cr');
            return wrapDomRectListFromItems(list, items);
          },
          origRangeGetClientRects,
        );
      }
    }
  } catch (_) {}

  // ---------------------------------------------------------------------------
  // 3. Extended WebGL1 / WebGL2 Parameter & Extension Parity (WebIDL Brand Checks)
  // ---------------------------------------------------------------------------
  if (CONFIG.webglPolicy !== 'disabled') {
    try {
      const WEBGL_PARAMS = TUPLE.webglParameters;
      const ALLOWED_EXT_SET = new Set(TUPLE.webglExtensions);
      const ALLOWED_EXT_LOWER = new Set(TUPLE.webglExtensions.map((e) => e.toLowerCase()));

      const gl1Ctor = typeof g.WebGLRenderingContext === 'function' ? g.WebGLRenderingContext : null;
      const gl2Ctor = typeof g.WebGL2RenderingContext === 'function' ? g.WebGL2RenderingContext : null;

      // Capture raw native originals before mutating either prototype (safe if gl2 inherits gl1 in mocks)
      const gl1OrigParam = gl1Ctor && gl1Ctor.prototype ? gl1Ctor.prototype.getParameter : null;
      const gl1OrigSupp = gl1Ctor && gl1Ctor.prototype ? gl1Ctor.prototype.getSupportedExtensions : null;
      const gl1OrigExt = gl1Ctor && gl1Ctor.prototype ? gl1Ctor.prototype.getExtension : null;

      const gl2OrigParam = gl2Ctor && gl2Ctor.prototype ? gl2Ctor.prototype.getParameter : null;
      const gl2OrigSupp = gl2Ctor && gl2Ctor.prototype ? gl2Ctor.prototype.getSupportedExtensions : null;
      const gl2OrigExt = gl2Ctor && gl2Ctor.prototype ? gl2Ctor.prototype.getExtension : null;

      function patchWebglPrototype(glCtor, origGetParam, origGetSupp, origGetExt) {
        if (!glCtor || !glCtor.prototype) return;
        const glProto = glCtor.prototype;

        if (typeof origGetParam === 'function') {
          wrapMethod(
            glProto,
            'getParameter',
            () => function (pname) {
              if (!(this instanceof glCtor)) {
                ReflectApply(origGetParam, this, arguments);
                throw new RTypeError('Illegal invocation');
              }
              if (arguments.length < 1) {
                return ReflectApply(origGetParam, this, arguments);
              }
              const code = Number(pname);
              if (code === 0x9245) {
                ReflectApply(origGetParam, this, [0x1f02]);
                return TUPLE.webglVendor;
              }
              if (code === 0x9246) {
                ReflectApply(origGetParam, this, [0x1f02]);
                return TUPLE.webglRenderer;
              }
              if (ObjectHasOwn.call(WEBGL_PARAMS, code)) {
                ReflectApply(origGetParam, this, [0x1f02]);
                const val = WEBGL_PARAMS[code];
                if (Array.isArray(val)) {
                  return new RFloat32Array(val);
                }
                return val;
              }
              return ReflectApply(origGetParam, this, arguments);
            },
            origGetParam,
          );
        }

        if (typeof origGetSupp === 'function') {
          wrapMethod(
            glProto,
            'getSupportedExtensions',
            () => function () {
              if (!(this instanceof glCtor)) {
                ReflectApply(origGetSupp, this, arguments);
                throw new RTypeError('Illegal invocation');
              }
              const exts = ReflectApply(origGetSupp, this, arguments);
              if (!Array.isArray(exts)) return exts;
              return exts.filter((name) => ALLOWED_EXT_SET.has(name));
            },
            origGetSupp,
          );
        }

        if (typeof origGetExt === 'function') {
          wrapMethod(
            glProto,
            'getExtension',
            () => function (name) {
              if (!(this instanceof glCtor)) {
                ReflectApply(origGetExt, this, arguments);
                throw new RTypeError('Illegal invocation');
              }
              if (arguments.length < 1) {
                return ReflectApply(origGetExt, this, arguments);
              }
              if (typeof name === 'string' && !ALLOWED_EXT_LOWER.has(name.toLowerCase())) {
                ReflectApply(origGetExt, this, ['']);
                return null;
              }
              const extObj = ReflectApply(origGetExt, this, arguments);
              if (
                extObj === null &&
                typeof name === 'string' &&
                name.toLowerCase() === 'webgl_debug_renderer_info' &&
                ALLOWED_EXT_LOWER.has('webgl_debug_renderer_info')
              ) {
                return {
                  UNMASKED_VENDOR_WEBGL: 0x9245,
                  UNMASKED_RENDERER_WEBGL: 0x9246,
                };
              }
              return extObj;
            },
            origGetExt,
          );
        }
      }

      if (gl1Ctor) {
        patchWebglPrototype(gl1Ctor, gl1OrigParam, gl1OrigSupp, gl1OrigExt);
      }
      if (gl2Ctor) {
        patchWebglPrototype(gl2Ctor, gl2OrigParam, gl2OrigSupp, gl2OrigExt);
      }
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // 4. WebGPU Prototype Accessors, GPUAdapter.info / GPUDevice.adapterInfo Parity
  //    & WebIDL Receiver Brand Checks (Zero Own Properties, Zero Host GPU Leak)
  // ---------------------------------------------------------------------------
  try {
    const FEATURE_LIST = RObject.freeze([...TUPLE.webgpuFeatures]);
    const FEATURE_SET = new Set(FEATURE_LIST);
    const LIMITS_OVERRIDES = TUPLE.webgpuLimits;

    const featuresMemo = new WeakMap();
    const limitsMemo = new WeakMap();

    // Genuine WebIDL instance tracking (prevents Object.create(Proto) instanceof forgery)
    const validAdapterInfos = new WeakSet();
    const validAdapterFeatures = new WeakMap();
    const validAdapterLimits = new WeakMap();
    const validAdapters = new WeakSet();
    const validDevices = new WeakSet();
    let hasTrackedFactoryAdapter = false;
    let hasTrackedFactoryDevice = false;

    const hasGpuAdapterInfoCtor =
      typeof g.GPUAdapterInfo === 'function' && Boolean(g.GPUAdapterInfo.prototype);
    const infoProto = hasGpuAdapterInfoCtor
      ? g.GPUAdapterInfo.prototype
      : ObjectCreate(RObject.prototype);

    const infoFields = {
      vendor: TUPLE.webgpuVendor,
      architecture: TUPLE.webgpuArchitecture,
      device: '',
      description: '',
      subgroupMinSize: TUPLE.webgpuSubgroupMinSize,
      subgroupMaxSize: TUPLE.webgpuSubgroupMaxSize,
      isFallbackAdapter: false,
    };

    // Single shared GPUAdapterInfo instance with 0 own properties
    const sharedInfoObj = ObjectCreate(infoProto);
    validAdapterInfos.add(sharedInfoObj);

    const infoFieldKeys = RObject.keys(infoFields);
    for (let i = 0; i < infoFieldKeys.length; i += 1) {
      const key = infoFieldKeys[i];
      const val = infoFields[key];
      wrapGetter(infoProto, key, () => function () {
        if (
          !this ||
          (typeof this !== 'object' && typeof this !== 'function') ||
          !validAdapterInfos.has(this)
        ) {
          throw new RTypeError('Illegal invocation');
        }
        return val;
      });
    }

    // GPUSupportedFeatures.prototype methods & size getter backed by validAdapterFeatures WeakMap
    const hasGpuFeaturesCtor =
      typeof g.GPUSupportedFeatures === 'function' && Boolean(g.GPUSupportedFeatures.prototype);
    const featuresProto = hasGpuFeaturesCtor ? g.GPUSupportedFeatures.prototype : null;

    function requireValidFeatureSet(receiver) {
      if (!receiver || (typeof receiver !== 'object' && typeof receiver !== 'function')) {
        throw new RTypeError('Illegal invocation');
      }
      const featureSet = validAdapterFeatures.get(receiver);
      if (!featureSet) {
        throw new RTypeError('Illegal invocation');
      }
      return featureSet;
    }

    function installFeatureSetMembers(targetProtoOrObj) {
      const hasFn = makeConciseNativeFn('has', 1, function (feature) {
        return requireValidFeatureSet(this).has(String(feature));
      });
      const valuesFn = makeConciseNativeFn('values', 0, function () {
        return requireValidFeatureSet(this).values();
      });
      const keysFn = makeConciseNativeFn('keys', 0, function () {
        return requireValidFeatureSet(this).keys();
      });
      const entriesFn = makeConciseNativeFn('entries', 0, function () {
        return requireValidFeatureSet(this).entries();
      });
      const forEachFn = makeConciseNativeFn('forEach', 1, function (callbackFn, thisArg) {
        const featureSet = requireValidFeatureSet(this);
        if (typeof callbackFn !== 'function') {
          throw new RTypeError(String(callbackFn) + ' is not a function');
        }
        featureSet.forEach((item) => {
          ReflectApply(callbackFn, thisArg, [item, item, this]);
        });
      });

      wrapGetter(targetProtoOrObj, 'size', () => function () {
        return requireValidFeatureSet(this).size;
      });
      try {
        ObjectDefineProperty(targetProtoOrObj, 'has', {
          value: hasFn,
          writable: true,
          enumerable: true,
          configurable: true,
        });
        ObjectDefineProperty(targetProtoOrObj, 'values', {
          value: valuesFn,
          writable: true,
          enumerable: true,
          configurable: true,
        });
        ObjectDefineProperty(targetProtoOrObj, 'keys', {
          value: keysFn,
          writable: true,
          enumerable: true,
          configurable: true,
        });
        ObjectDefineProperty(targetProtoOrObj, 'entries', {
          value: entriesFn,
          writable: true,
          enumerable: true,
          configurable: true,
        });
        ObjectDefineProperty(targetProtoOrObj, 'forEach', {
          value: forEachFn,
          writable: true,
          enumerable: true,
          configurable: true,
        });
        ObjectDefineProperty(targetProtoOrObj, Symbol.iterator, {
          value: valuesFn,
          writable: true,
          enumerable: false,
          configurable: true,
        });
      } catch (_) {}
    }

    if (featuresProto) {
      installFeatureSetMembers(featuresProto);
    }

    function buildGpuFeaturesObject() {
      const obj = ObjectCreate(featuresProto || RObject.prototype);
      validAdapterFeatures.set(obj, FEATURE_SET);
      if (!featuresProto) {
        installFeatureSetMembers(obj);
      }
      return obj;
    }

    // GPUSupportedLimits.prototype getters backed by validAdapterLimits WeakMap
    const hasGpuLimitsCtor =
      typeof g.GPUSupportedLimits === 'function' && Boolean(g.GPUSupportedLimits.prototype);
    const limitsProto = hasGpuLimitsCtor ? g.GPUSupportedLimits.prototype : null;
    const origLimitProtoGetters = new Map();
    const installedLimitProtoKeys = new Set();

    function ensureLimitGetterOnProto(key) {
      if (!limitsProto || installedLimitProtoKeys.has(key)) return;
      installedLimitProtoKeys.add(key);
      wrapGetter(limitsProto, key, () => function () {
        if (!this || (typeof this !== 'object' && typeof this !== 'function')) {
          throw new RTypeError('Illegal invocation');
        }
        const limitsMap = validAdapterLimits.get(this);
        if (!limitsMap) {
          throw new RTypeError('Illegal invocation');
        }
        return ObjectHasOwn.call(limitsMap, key) ? limitsMap[key] : undefined;
      });
    }

    if (limitsProto) {
      const existingProtoKeys = RObject.getOwnPropertyNames(limitsProto);
      for (let i = 0; i < existingProtoKeys.length; i += 1) {
        const k = existingProtoKeys[i];
        if (k === 'constructor') continue;
        const d = ObjectGetOwnPropertyDescriptor(limitsProto, k);
        if (d && typeof d.get === 'function') {
          origLimitProtoGetters.set(k, d.get);
        }
      }
      origLimitProtoGetters.forEach((_origGetter, k) => {
        ensureLimitGetterOnProto(k);
      });
      const initialLimitKeys = RObject.keys(LIMITS_OVERRIDES);
      for (let i = 0; i < initialLimitKeys.length; i += 1) {
        ensureLimitGetterOnProto(initialLimitKeys[i]);
      }
      ensureLimitGetterOnProto('subgroupMinSize');
      ensureLimitGetterOnProto('subgroupMaxSize');
    }

    function buildGpuLimitsObject(origLimits) {
      const merged = ObjectCreate(null);
      if (origLimits && typeof origLimits === 'object') {
        origLimitProtoGetters.forEach((origGetter, k) => {
          try {
            const v = ReflectApply(origGetter, origLimits, []);
            if (typeof v === 'number') {
              merged[k] = v;
            }
          } catch (_) {}
        });

        const seen = new Set();
        let cur = origLimits;
        while (cur && cur !== limitsProto && cur !== RObject.prototype && cur !== Object.prototype) {
          const keys = RObject.getOwnPropertyNames(cur);
          for (let i = 0; i < keys.length; i += 1) {
            const k = keys[i];
            if (k === 'constructor' || seen.has(k)) continue;
            seen.add(k);
            try {
              const v = origLimits[k];
              if (typeof v === 'number') {
                merged[k] = v;
              }
            } catch (_) {}
          }
          cur = ObjectGetPrototypeOf(cur);
        }
      }

      const overrideKeys = RObject.keys(LIMITS_OVERRIDES);
      for (let i = 0; i < overrideKeys.length; i += 1) {
        const k = overrideKeys[i];
        merged[k] = LIMITS_OVERRIDES[k];
      }
      merged.subgroupMinSize = TUPLE.webgpuSubgroupMinSize;
      merged.subgroupMaxSize = TUPLE.webgpuSubgroupMaxSize;

      if (limitsProto) {
        const mergedKeys = RObject.keys(merged);
        for (let i = 0; i < mergedKeys.length; i += 1) {
          ensureLimitGetterOnProto(mergedKeys[i]);
        }
        const obj = ObjectCreate(limitsProto);
        validAdapterLimits.set(obj, merged);
        return obj;
      }

      const fallbackProto =
        origLimits && typeof origLimits === 'object'
          ? ObjectGetPrototypeOf(origLimits)
          : RObject.prototype;
      const obj = ObjectCreate(fallbackProto || RObject.prototype);
      validAdapterLimits.set(obj, merged);

      const allKeys = RObject.keys(merged);
      for (let i = 0; i < allKeys.length; i += 1) {
        const key = allKeys[i];
        const val = merged[key];
        const propGetter = ObjectGetOwnPropertyDescriptor(
          {
            get [key]() {
              if (
                !this ||
                (typeof this !== 'object' && typeof this !== 'function') ||
                !validAdapterLimits.has(this)
              ) {
                throw new RTypeError('Illegal invocation');
              }
              return val;
            },
          },
          key,
        ).get;
        maskGetter(propGetter, key);
        ObjectDefineProperty(obj, key, {
          get: propGetter,
          enumerable: true,
          configurable: true,
        });
      }

      return obj;
    }

    function patchGpuOwnerPrototype(gpuCtor, infoPropName, validOwnerSet, getHasTracked) {
      if (typeof gpuCtor !== 'function' || !gpuCtor.prototype) return null;
      const gpuProto = gpuCtor.prototype;

      const origFeaturesDesc = ObjectGetOwnPropertyDescriptor(gpuProto, 'features');
      const origLimitsDesc = ObjectGetOwnPropertyDescriptor(gpuProto, 'limits');
      const origNativeFeaturesGet =
        origFeaturesDesc && typeof origFeaturesDesc.get === 'function' ? origFeaturesDesc.get : null;
      const origNativeLimitsGet =
        origLimitsDesc && typeof origLimitsDesc.get === 'function' ? origLimitsDesc.get : null;

      function assertValidOwner(receiver, origGet) {
        if (!receiver || (typeof receiver !== 'object' && typeof receiver !== 'function')) {
          if (origGet) ReflectApply(origGet, receiver, []);
          throw new RTypeError('Illegal invocation');
        }
        if (!(receiver instanceof gpuCtor)) {
          if (origGet) ReflectApply(origGet, receiver, []);
          throw new RTypeError('Illegal invocation');
        }
        if (getHasTracked() && !validOwnerSet.has(receiver)) {
          throw new RTypeError('Illegal invocation');
        }
        if (origGet) {
          return ReflectApply(origGet, receiver, []);
        }
        const fallbackBrandGet = origNativeLimitsGet || origNativeFeaturesGet;
        if (fallbackBrandGet) {
          ReflectApply(fallbackBrandGet, receiver, []);
        }
        return undefined;
      }

      wrapGetter(gpuProto, 'features', (origGet) => function () {
        assertValidOwner(this, origGet);
        let cached = featuresMemo.get(this);
        if (!cached) {
          cached = buildGpuFeaturesObject();
          featuresMemo.set(this, cached);
        }
        return cached;
      });

      wrapGetter(gpuProto, 'limits', (origGet) => function () {
        const origLimits = assertValidOwner(this, origGet);
        let cached = limitsMemo.get(this);
        if (!cached) {
          cached = buildGpuLimitsObject(origLimits);
          limitsMemo.set(this, cached);
        }
        return cached;
      });

      if (infoPropName) {
        wrapGetter(gpuProto, infoPropName, (origGet) => function () {
          // Invoke native brand check only; never inspect or copy origInfo.device/description
          assertValidOwner(this, origGet);
          const nativeBrandGet = origNativeLimitsGet || origNativeFeaturesGet;
          if (nativeBrandGet && nativeBrandGet !== origGet) {
            ReflectApply(nativeBrandGet, this, []);
          }
          return sharedInfoObj;
        });
      }

      return { assertValidOwner, origNativeLimitsGet, origNativeFeaturesGet };
    }

    const gpuRequestAdapterTarget =
      typeof g.GPU === 'function' &&
      g.GPU.prototype &&
      typeof g.GPU.prototype.requestAdapter === 'function'
        ? g.GPU.prototype
        : g.navigator &&
            g.navigator.gpu &&
            typeof g.navigator.gpu.requestAdapter === 'function'
          ? ObjectGetPrototypeOf(g.navigator.gpu) &&
            typeof ObjectGetPrototypeOf(g.navigator.gpu).requestAdapter === 'function'
            ? ObjectGetPrototypeOf(g.navigator.gpu)
            : g.navigator.gpu
          : null;

    if (gpuRequestAdapterTarget) {
      wrapMethod(gpuRequestAdapterTarget, 'requestAdapter', (origRequestAdapter) => function () {
        const res = ReflectApply(origRequestAdapter, this, arguments);
        return RPromise.resolve(res).then((adapter) => {
          if (adapter && typeof adapter === 'object') {
            hasTrackedFactoryAdapter = true;
            validAdapters.add(adapter);
          }
          return adapter;
        });
      });
    }

    if (typeof g.GPUAdapter === 'function' && g.GPUAdapter.prototype) {
      const adapterPatch = patchGpuOwnerPrototype(
        g.GPUAdapter,
        'info',
        validAdapters,
        () => hasTrackedFactoryAdapter,
      );
      if (typeof g.GPUAdapter.prototype.requestDevice === 'function') {
        wrapMethod(g.GPUAdapter.prototype, 'requestDevice', (origRequestDevice) => function () {
          try {
            if (adapterPatch) {
              adapterPatch.assertValidOwner(
                this,
                adapterPatch.origNativeLimitsGet || adapterPatch.origNativeFeaturesGet,
              );
            } else if (!(this instanceof g.GPUAdapter)) {
              throw new RTypeError('Illegal invocation');
            }
          } catch (err) {
            return RPromise.reject(err);
          }
          const res = ReflectApply(origRequestDevice, this, arguments);
          return RPromise.resolve(res).then((device) => {
            if (device && typeof device === 'object') {
              hasTrackedFactoryDevice = true;
              validDevices.add(device);
            }
            return device;
          });
        });
      }
      if (typeof g.GPUAdapter.prototype.requestAdapterInfo === 'function') {
        wrapMethod(g.GPUAdapter.prototype, 'requestAdapterInfo', (origReqInfo) => function () {
          try {
            if (adapterPatch) {
              adapterPatch.assertValidOwner(
                this,
                adapterPatch.origNativeLimitsGet || adapterPatch.origNativeFeaturesGet,
              );
            } else if (!(this instanceof g.GPUAdapter)) {
              throw new RTypeError('Illegal invocation');
            }
          } catch (err) {
            return RPromise.reject(err);
          }
          if (typeof origReqInfo === 'function') {
            try {
              const maybePromise = ReflectApply(origReqInfo, this, arguments);
              if (maybePromise && typeof maybePromise.then === 'function') {
                return maybePromise.then(() => sharedInfoObj);
              }
            } catch (err) {
              return RPromise.reject(err);
            }
          }
          return RPromise.resolve(sharedInfoObj);
        });
      }
    }
    if (typeof g.GPUDevice === 'function' && g.GPUDevice.prototype) {
      patchGpuOwnerPrototype(
        g.GPUDevice,
        'adapterInfo',
        validDevices,
        () => hasTrackedFactoryDevice,
      );
    }
  } catch (_) {}

  // ---------------------------------------------------------------------------
  // 5. WebCodecs & MediaCapabilities Hardware Acceleration Parity
  // ---------------------------------------------------------------------------
  try {
    const CODECS = TUPLE.mediaCodecs;
    const AV1_RE = /(?:^|[^a-z0-9])av01(?:\\.|$|[^a-z0-9])/i;
    const HEVC_RE = /(?:^|[^a-z0-9])(?:hev1|hvc1)(?:\\.|$|[^a-z0-9])/i;
    const VP9_RE = /(?:^|[^a-z0-9])(?:vp09|vp9)(?:\\.|$|[^a-z0-9])/i;
    const H264_RE = /(?:^|[^a-z0-9])(?:avc1|avc3)(?:\\.|$|[^a-z0-9])/i;

    function lacksHardwareDecode(codecOrContentType) {
      const s = String(codecOrContentType || '');
      if (AV1_RE.test(s) && !CODECS.hardwareAv1Decode) return true;
      if (HEVC_RE.test(s) && !CODECS.hardwareHevcDecode) return true;
      if (VP9_RE.test(s) && !CODECS.hardwareVp9Decode) return true;
      return false;
    }

    function lacksHardwareEncode(codecOrContentType) {
      const s = String(codecOrContentType || '');
      if (H264_RE.test(s) && !CODECS.hardwareH264Encode) return true;
      return false;
    }

    function stripPowerEfficient(res) {
      if (!res || typeof res !== 'object' || res.powerEfficient !== true) {
        return res;
      }
      try {
        const patched = ObjectCreate(ObjectGetPrototypeOf(res) || RObject.prototype);
        const copyKeys = ['supported', 'smooth', 'keySystemAccess', 'configuration'];
        for (let i = 0; i < copyKeys.length; i += 1) {
          const k = copyKeys[i];
          if (k in res) {
            ObjectDefineProperty(patched, k, {
              value: res[k],
              enumerable: true,
              configurable: true,
            });
          }
        }
        ObjectDefineProperty(patched, 'powerEfficient', {
          value: false,
          enumerable: true,
          configurable: true,
        });
        return patched;
      } catch (_) {
        return {
          supported: Boolean(res.supported),
          smooth: Boolean(res.smooth),
          powerEfficient: false,
        };
      }
    }

    if (typeof g.VideoDecoder === 'function' && typeof g.VideoDecoder.isConfigSupported === 'function') {
      wrapMethod(g.VideoDecoder, 'isConfigSupported', (origIsSupported) => function (config) {
        return RPromise.resolve(ReflectApply(origIsSupported, this, arguments)).then((res) => {
          if (
            config &&
            typeof config === 'object' &&
            typeof config.codec === 'string' &&
            lacksHardwareDecode(config.codec) &&
            config.hardwareAcceleration === 'prefer-hardware'
          ) {
            const outConfig =
              res && res.config && typeof res.config === 'object' ? res.config : { ...config };
            return { supported: false, config: outConfig };
          }
          return res;
        });
      });
    }

    if (typeof g.VideoEncoder === 'function' && typeof g.VideoEncoder.isConfigSupported === 'function') {
      wrapMethod(g.VideoEncoder, 'isConfigSupported', (origIsSupported) => function (config) {
        return RPromise.resolve(ReflectApply(origIsSupported, this, arguments)).then((res) => {
          if (
            config &&
            typeof config === 'object' &&
            typeof config.codec === 'string' &&
            lacksHardwareEncode(config.codec) &&
            config.hardwareAcceleration === 'prefer-hardware'
          ) {
            const outConfig =
              res && res.config && typeof res.config === 'object' ? res.config : { ...config };
            return { supported: false, config: outConfig };
          }
          return res;
        });
      });
    }

    const mcTarget =
      typeof g.MediaCapabilities === 'function' &&
      g.MediaCapabilities.prototype &&
      typeof g.MediaCapabilities.prototype.decodingInfo === 'function'
        ? g.MediaCapabilities.prototype
        : g.navigator &&
            g.navigator.mediaCapabilities &&
            typeof g.navigator.mediaCapabilities.decodingInfo === 'function'
          ? g.navigator.mediaCapabilities
          : null;

    if (mcTarget) {
      wrapMethod(mcTarget, 'decodingInfo', (origDecodingInfo) => function (configuration) {
        return RPromise.resolve(ReflectApply(origDecodingInfo, this, arguments)).then((res) => {
          const contentType =
            configuration &&
            configuration.video &&
            typeof configuration.video.contentType === 'string'
              ? configuration.video.contentType
              : '';
          if (contentType && lacksHardwareDecode(contentType)) {
            return stripPowerEfficient(res);
          }
          return res;
        });
      });

      if (typeof mcTarget.encodingInfo === 'function') {
        wrapMethod(mcTarget, 'encodingInfo', (origEncodingInfo) => function (configuration) {
          return RPromise.resolve(ReflectApply(origEncodingInfo, this, arguments)).then((res) => {
            const contentType =
              configuration &&
              configuration.video &&
              typeof configuration.video.contentType === 'string'
                ? configuration.video.contentType
                : '';
            if (contentType && lacksHardwareEncode(contentType)) {
              return stripPowerEfficient(res);
            }
            return res;
          });
        });
      }
    }
  } catch (_) {}
}`;
}

/**
 * Builds an idempotent JS function expression string:
 * `(G, markAsNative?, sharedNativeMap?) => void`
 *
 * Intended to be evaluated once and invoked inside `isolated-window-manager.ts`'s
 * `patchRealm(childWin)` so every dynamically created `<iframe>` inherits full
 * deep hardware parity and shares the exact same `Function.prototype.toString` WeakMap.
 */
export function buildDeepParityRealmPatchSource(
  options: DeepHardwareParityScriptOptions,
): string {
  const body = buildDeepParityRealmBody(options);
  return `(() => {
  'use strict';
  const __cdDeepPatchedRealms = new WeakSet();
  return function patchDeepParityForRealm(G, markAsNative, sharedNativeMap) {
    const target =
      typeof G !== 'undefined' && G
        ? G
        : typeof globalThis !== 'undefined'
          ? globalThis
          : typeof self !== 'undefined'
            ? self
            : window;
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) {
      return;
    }
    if (__cdDeepPatchedRealms.has(target)) {
      return;
    }
    __cdDeepPatchedRealms.add(target);
${body}
  };
})()`;
}

/**
 * Builds a self-contained IIFE JavaScript payload safe to execute standalone in both
 * `Window` and `Worker` realms, wrapping `buildDeepParityRealmPatchSource`.
 */
export function buildDeepHardwareParityScript(options: DeepHardwareParityScriptOptions): string {
  const patchSource = buildDeepParityRealmPatchSource(options);
  return `(${patchSource})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : window));\n`;
}
