import { ipcRenderer, webFrame } from 'electron';

const FP_ARG_PREFIX = '--claudedeck-fp-b64=';
const LANG_TAG_REGEX = /^[a-z]{2}(?:-[A-Z]{2})?$/;
const WEBGL_TEXT_REGEX = /^[A-Za-z0-9 ._,():/-]{2,128}$/;
const REALM_GUARD_TOKEN_REGEX = /^[0-9a-f]{32}$/i;
const AUDIO_SINK_NAME_REGEX = /^[a-z0-9_-]{4,64}$/i;

const DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL = '__claudedeck_native_fn_map__';

export const ISOLATED_TRANSLATOR_IPC_CHANNELS = {
  GET_CONFIG: 'claudedeck:isolated-i18n:get-config',
  TRANSLATE_INPUT: 'claudedeck:isolated-i18n:translate-input',
  PUSH_OUTPUT: 'claudedeck:isolated-i18n:push-output',
} as const;

export type AllowedDeviceMemoryGb = 4 | 8;
export type AllowedAudioMaxChannels = 2 | 4;

export interface SanitizedIsolatedFingerprint {
  screenWidth: number;
  screenHeight: number;
  pixelRatio: 1 | 2;
  disableWebgl: boolean;
  blockCanvasReadback: boolean;
  languages: readonly string[];
  hardwareConcurrency: number;
  deviceMemory: AllowedDeviceMemoryGb;
  noiseSeed: number;
  webglVendor: string | null;
  webglRenderer: string | null;
  realmGuardToken?: string;
  audioSinkName?: string;
  audioMaxChannels?: AllowedAudioMaxChannels;
}

function generateRandomRealmGuardToken(): string {
  const bytes = new Uint8Array(16);
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function decodeBase64Utf8(b64: string): string | null {
  if (!b64 || b64.length > 4096 || !/^[A-Za-z0-9+/=]+$/.test(b64)) {
    return null;
  }
  try {
    const binary = globalThis.atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function parseLanguages(browserLangRaw: unknown, acceptLanguageRaw: unknown): string[] {
  const result: string[] = [];
  const pushValid = (candidate: string): void => {
    const trimmed = candidate.trim();
    if (!LANG_TAG_REGEX.test(trimmed)) {
      return;
    }
    if (!result.includes(trimmed)) {
      result.push(trimmed);
    }
  };

  if (typeof browserLangRaw === 'string') {
    pushValid(browserLangRaw);
  }

  if (typeof acceptLanguageRaw === 'string' && acceptLanguageRaw.length <= 128) {
    for (const part of acceptLanguageRaw.split(',')) {
      const tag = part.split(';')[0] ?? '';
      pushValid(tag);
    }
  }

  if (result.length === 0) {
    result.push('en-US', 'en');
  } else {
    const primary = result[0]!;
    const baseLang = primary.split('-')[0];
    if (baseLang && LANG_TAG_REGEX.test(baseLang) && !result.includes(baseLang)) {
      result.push(baseLang);
    }
  }

  return result;
}

export function parseSanitizedFingerprintArg(
  argv: readonly string[],
): SanitizedIsolatedFingerprint | null {
  const rawArg = argv.find((arg) => arg.startsWith(FP_ARG_PREFIX));
  if (!rawArg) {
    return null;
  }

  const decoded = decodeBase64Utf8(rawArg.slice(FP_ARG_PREFIX.length));
  if (!decoded) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    return null;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }

  const record = parsed as Record<string, unknown>;
  const rawWidth = record.screenWidth;
  const rawHeight = record.screenHeight;
  const rawRatio = record.pixelRatio;

  if (
    typeof rawWidth !== 'number' ||
    !Number.isInteger(rawWidth) ||
    rawWidth < 800 ||
    rawWidth > 3840
  ) {
    return null;
  }
  if (
    typeof rawHeight !== 'number' ||
    !Number.isInteger(rawHeight) ||
    rawHeight < 600 ||
    rawHeight > 2400
  ) {
    return null;
  }

  let hardwareConcurrency = 8;
  if (record.hardwareConcurrency !== undefined) {
    const rawHw = record.hardwareConcurrency;
    if (typeof rawHw !== 'number' || !Number.isInteger(rawHw) || rawHw < 2 || rawHw > 32) {
      return null;
    }
    hardwareConcurrency = rawHw;
  }

  let deviceMemory: AllowedDeviceMemoryGb = 8;
  if (record.deviceMemory !== undefined) {
    const rawMem = record.deviceMemory;
    if (rawMem !== 4 && rawMem !== 8 && rawMem !== 16 && rawMem !== 32) {
      return null;
    }
    // W3C Device Memory spec caps reported desktop values at <= 8 GB.
    deviceMemory = rawMem === 4 ? 4 : 8;
  }

  let noiseSeed = 0;
  if (record.noiseSeed !== undefined) {
    const rawSeed = record.noiseSeed;
    if (
      typeof rawSeed !== 'number' ||
      !Number.isInteger(rawSeed) ||
      rawSeed < 0 ||
      rawSeed > 0xffffffff
    ) {
      return null;
    }
    noiseSeed = rawSeed;
  }

  let webglVendor: string | null = null;
  if (record.webglVendor !== undefined && record.webglVendor !== null) {
    if (typeof record.webglVendor !== 'string' || !WEBGL_TEXT_REGEX.test(record.webglVendor)) {
      return null;
    }
    webglVendor = record.webglVendor;
  }

  let webglRenderer: string | null = null;
  if (record.webglRenderer !== undefined && record.webglRenderer !== null) {
    if (typeof record.webglRenderer !== 'string' || !WEBGL_TEXT_REGEX.test(record.webglRenderer)) {
      return null;
    }
    webglRenderer = record.webglRenderer;
  }

  let realmGuardToken: string | undefined;
  if (record.realmGuardToken !== undefined && record.realmGuardToken !== null) {
    if (
      typeof record.realmGuardToken !== 'string' ||
      !REALM_GUARD_TOKEN_REGEX.test(record.realmGuardToken)
    ) {
      return null;
    }
    realmGuardToken = record.realmGuardToken.toLowerCase();
  }

  let audioSinkName: string | undefined;
  if (record.audioSinkName !== undefined && record.audioSinkName !== null) {
    if (
      typeof record.audioSinkName !== 'string' ||
      !AUDIO_SINK_NAME_REGEX.test(record.audioSinkName)
    ) {
      return null;
    }
    audioSinkName = record.audioSinkName;
  }

  let audioMaxChannels: AllowedAudioMaxChannels | undefined;
  if (record.audioMaxChannels !== undefined && record.audioMaxChannels !== null) {
    if (record.audioMaxChannels !== 2 && record.audioMaxChannels !== 4) {
      return null;
    }
    audioMaxChannels = record.audioMaxChannels;
  } else if (audioSinkName !== undefined) {
    audioMaxChannels = /(?:4i4|204hd|404hd|ur24c|ur44c)/i.test(audioSinkName) ? 4 : 2;
  }

  const pixelRatio: 1 | 2 = rawRatio === 2 ? 2 : 1;
  const disableWebgl = record.webgl === 'disabled';
  const blockCanvasReadback = record.canvas === 'block-readback';
  const languages = parseLanguages(record.browserLang, record.acceptLanguage);

  return {
    screenWidth: rawWidth,
    screenHeight: rawHeight,
    pixelRatio,
    disableWebgl,
    blockCanvasReadback,
    languages,
    hardwareConcurrency,
    deviceMemory,
    noiseSeed,
    webglVendor,
    webglRenderer,
    ...(realmGuardToken ? { realmGuardToken } : {}),
    ...(audioSinkName ? { audioSinkName } : {}),
    ...(audioMaxChannels ? { audioMaxChannels } : {}),
  };
}

export function buildPageWorldPolicyScript(fp: SanitizedIsolatedFingerprint): string {
  const safeWebglVendor =
    typeof fp.webglVendor === 'string' && WEBGL_TEXT_REGEX.test(fp.webglVendor)
      ? fp.webglVendor
      : null;
  const safeWebglRenderer =
    typeof fp.webglRenderer === 'string' && WEBGL_TEXT_REGEX.test(fp.webglRenderer)
      ? fp.webglRenderer
      : null;
  const safeRealmGuardToken =
    typeof fp.realmGuardToken === 'string' && REALM_GUARD_TOKEN_REGEX.test(fp.realmGuardToken)
      ? fp.realmGuardToken.toLowerCase()
      : generateRandomRealmGuardToken();
  const safeAudioSinkName =
    typeof fp.audioSinkName === 'string' && AUDIO_SINK_NAME_REGEX.test(fp.audioSinkName)
      ? fp.audioSinkName
      : null;
  const safeAudioMaxChannels: AllowedAudioMaxChannels =
    fp.audioMaxChannels === 4 ||
    (fp.audioMaxChannels === undefined &&
      safeAudioSinkName !== null &&
      /(?:4i4|204hd|404hd|ur24c|ur44c)/i.test(safeAudioSinkName))
      ? 4
      : 2;

  const safeDeviceMemory: AllowedDeviceMemoryGb = fp.deviceMemory === 4 ? 4 : 8;

  // Serialize strictly validated numeric/boolean/BCP-47/GPU-ASCII primitives only — zero untrusted text interpolation.
  const safeConfigLiteral = JSON.stringify({
    screenWidth: fp.screenWidth,
    screenHeight: fp.screenHeight,
    pixelRatio: fp.pixelRatio,
    disableWebgl: fp.disableWebgl,
    blockCanvasReadback: fp.blockCanvasReadback,
    languages: fp.languages,
    hardwareConcurrency: fp.hardwareConcurrency,
    deviceMemory: safeDeviceMemory,
    noiseSeed: fp.noiseSeed,
    webglVendor: safeWebglVendor,
    webglRenderer: safeWebglRenderer,
    realmGuardToken: safeRealmGuardToken,
    audioSinkName: safeAudioSinkName,
    audioMaxChannels: safeAudioMaxChannels,
  });

  return `(() => {
    'use strict';
    const cfg = Object.freeze(${safeConfigLiteral});
    const REALM_GUARD_SYM = Symbol.for(cfg.realmGuardToken);
    const SHARED_WM_SYM = Symbol.for('__cd_wm_' + cfg.realmGuardToken);
    const SHARED_NATIVE_MAP_SYM = Symbol.for(${JSON.stringify(DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL)});

    const isWeakMapLike = (candidate) =>
      Boolean(
        candidate instanceof WeakMap ||
          (candidate &&
            typeof candidate === 'object' &&
            typeof candidate.get === 'function' &&
            typeof candidate.set === 'function' &&
            typeof candidate.has === 'function'),
      );

    const tryAcquireSharedWeakMap = (winCandidate) => {
      try {
        if (!winCandidate || (typeof window !== 'undefined' && winCandidate === window)) return null;
        const candidateToString =
          winCandidate.Function &&
          winCandidate.Function.prototype &&
          winCandidate.Function.prototype.toString;
        if (typeof candidateToString !== 'function') return null;
        const probe = function () {};
        probe[SHARED_WM_SYM] = cfg.realmGuardToken;
        const shared = candidateToString.call(probe);
        if (isWeakMapLike(shared)) {
          return shared;
        }
        const symProbe = function () {};
        symProbe[SHARED_NATIVE_MAP_SYM] = cfg.realmGuardToken;
        const sharedBySym = candidateToString.call(symProbe);
        if (isWeakMapLike(sharedBySym)) {
          return sharedBySym;
        }
      } catch {}
      return null;
    };

    let sharedMaskedNativeFns = null;
    if (typeof window !== 'undefined' && window) {
      sharedMaskedNativeFns =
        tryAcquireSharedWeakMap(window.top) || tryAcquireSharedWeakMap(window.parent);
    }
    const maskedNativeFns = sharedMaskedNativeFns || new WeakMap();
    const wmHas = Function.prototype.call.bind(maskedNativeFns.has);
    const wmGet = Function.prototype.call.bind(maskedNativeFns.get);
    const wmSet = Function.prototype.call.bind(maskedNativeFns.set);
    const patchedRealms = new WeakSet();

    const frozenLangs = Object.freeze(cfg.languages.slice());
    const primaryLang = frozenLangs[0] || 'en-US';
    const primaryBaseLang = primaryLang.split('-')[0].toLowerCase();

    const hashEdgeCoordWithSeed = (gx, gy, seedInt) => {
      let hv = (seedInt ^ Math.imul(gx | 0, 0x27d4eb2d) ^ Math.imul(gy | 0, 0x165667b1)) >>> 0;
      hv = Math.imul(hv ^ (hv >>> 15), 0x85ebca6b) >>> 0;
      hv = Math.imul(hv ^ (hv >>> 13), 0xc2b2ae35) >>> 0;
      return (hv ^ (hv >>> 16)) >>> 0;
    };

    const perturbImageDataAtOrigin = (data, width, height, originX, originY, seed, flipY = false) => {
      if (!data || typeof data.length !== 'number' || data.length < 4 || !seed) {
        return;
      }
      const pixelCount = data.length >>> 2;
      const w = (width | 0) > 0 ? (width | 0) : pixelCount;
      const h = (height | 0) > 0 ? (height | 0) : Math.max(1, Math.floor(pixelCount / w));
      if (w <= 0 || h <= 0 || pixelCount < 2) {
        return;
      }
      const seedInt = (seed >>> 0) || 0x9e3779b9;
      const ox = originX | 0;
      const oy = originY | 0;
      const doFlipY = Boolean(flipY);
      const maxRows = Math.min(h, Math.floor(pixelCount / w));
      if (maxRows <= 0) {
        return;
      }
      const rowStride = w << 2;
      const differsFrom = (baseA, baseB) =>
        data[baseA] !== data[baseB] ||
        data[baseA + 1] !== data[baseB + 1] ||
        data[baseA + 2] !== data[baseB + 2] ||
        data[baseA + 3] !== data[baseB + 3];
      const isEdgePixel = (x, y, base) => {
        if (x + 1 < w && differsFrom(base, base + 4)) return true;
        if (x > 0 && differsFrom(base, base - 4)) return true;
        if (y + 1 < maxRows && differsFrom(base, base + rowStride)) return true;
        if (y > 0 && differsFrom(base, base - rowStride)) return true;
        return false;
      };
      const step = pixelCount > 262144 ? Math.max(1, Math.floor(pixelCount / 65536)) : 1;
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
          const hv = hashEdgeCoordWithSeed((ox + x) | 0, gy, seedInt);
          if ((hv & 7) !== 0) continue;
          if (isEdgePixel(x, y, base)) {
            targetBases.push(base);
            targetHashes.push(hv);
          }
        }
      }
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
              fallbackHashes.push(hashEdgeCoordWithSeed((ox + x) | 0, gy, seedInt));
            }
          }
        }
        if (fallbackBases.length > 0) {
          const pickCount = Math.min(4, fallbackBases.length);
          const start = hashEdgeCoordWithSeed(w, maxRows, seedInt) % fallbackBases.length;
          for (let i = 0; i < pickCount; i += 1) {
            const k = (start + i) % fallbackBases.length;
            targetBases.push(fallbackBases[k]);
            targetHashes.push(fallbackHashes[k]);
          }
        }
      }
      for (let i = 0; i < targetBases.length; i += 1) {
        const base = targetBases[i];
        const hv = targetHashes[i];
        const ch = (hv >>> 3) % 3;
        const delta = ((hv >>> 5) & 1) === 0 ? 1 : -1;
        const idx = base + ch;
        const cur = data[idx];
        data[idx] = cur >= 255 ? 254 : cur <= 0 ? 1 : cur + delta;
      }
    };

    const normalizeCanvasContextType = (rawType) => {
      if (typeof rawType !== 'string') return null;
      const lower = rawType.toLowerCase();
      if (lower === '2d') return '2d';
      if (lower === 'webgl' || lower === 'experimental-webgl') return 'webgl';
      if (lower === 'webgl2' || lower === 'experimental-webgl2') return 'webgl2';
      if (lower === 'bitmaprenderer') return 'bitmaprenderer';
      return null;
    };

    const isBlockedGpuContextType = (contextType) => {
      if (typeof contextType !== 'string') return false;
      const lower = contextType.toLowerCase();
      return (
        lower === 'webgl' ||
        lower === 'experimental-webgl' ||
        lower === 'webgl2' ||
        lower === 'experimental-webgl2' ||
        lower === 'webgpu'
      );
    };

    const TAINTED_TODATAURL_MSG =
      "Failed to execute 'toDataURL' on 'HTMLCanvasElement': Tainted canvases may not be exported.";
    const TAINTED_TOBLOB_MSG =
      "Failed to execute 'toBlob' on 'HTMLCanvasElement': Tainted canvases may not be exported.";
    const TAINTED_GETIMAGEDATA_2D_MSG =
      "Failed to execute 'getImageData' on 'CanvasRenderingContext2D': The canvas has been tainted by cross-origin data.";
    const TAINTED_GETIMAGEDATA_OFFSCREEN_MSG =
      "Failed to execute 'getImageData' on 'OffscreenCanvasRenderingContext2D': The canvas has been tainted by cross-origin data.";
    const TAINTED_CONVERTTOBLOB_MSG =
      "Failed to execute 'convertToBlob' on 'OffscreenCanvas': Tainted OffscreenCanvases may not be exported.";
    const TAINTED_VIDEOFRAME_MSG =
      "Failed to construct 'VideoFrame': Tainted canvases may not be exported.";
    const TAINTED_CREATEIMAGEBITMAP_MSG =
      "Failed to execute 'createImageBitmap' on 'Window': The canvas has been tainted by cross-origin data.";
    const TAINTED_WEBGPU_COPY_MSG =
      "Failed to execute 'copyExternalImageToTexture' on 'GPUQueue': Origin-tainted source may not be copied.";

    const fnv1a32 = (str) => {
      let h = 0x811c9dc5;
      for (let i = 0; i < str.length; i += 1) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
      }
      return h >>> 0;
    };

    const audioNoiseSeed =
      cfg.noiseSeed > 0
        ? typeof cfg.audioSinkName === 'string' && cfg.audioSinkName.length > 0
          ? ((cfg.noiseSeed ^ fnv1a32(cfg.audioSinkName)) >>> 0) || 0x9e3779b9
          : cfg.noiseSeed >>> 0
        : 0;

    const layoutSeed =
      (cfg.noiseSeed >>> 0) || ((cfg.screenWidth * 31 + cfg.screenHeight * 17) >>> 0) || 1;
    const macDockOffset = 52 + (((layoutSeed >>> 4) % 5) * 4);
    const chromeToolbarHeight = 82 + (layoutSeed % 7);

    const patchRealm = (G) => {
      if (!G || (typeof G !== 'object' && typeof G !== 'function')) {
        return;
      }
      if (patchedRealms.has(G)) {
        return;
      }

      let RObject;
      let RFunction;
      try {
        RObject = G.Object || Object;
        RFunction = G.Function || Function;
        if (!RFunction || !RFunction.prototype || typeof RFunction.prototype.toString !== 'function') {
          return;
        }
      } catch {
        return;
      }

      let realmAlreadyPatched = false;
      try {
        const probeFn = function () {};
        probeFn[REALM_GUARD_SYM] = true;
        if (RFunction.prototype.toString.call(probeFn) === cfg.realmGuardToken) {
          realmAlreadyPatched = true;
        }
      } catch {}
      patchedRealms.add(G);
      if (realmAlreadyPatched) {
        return;
      }

      const RError = G.Error || Error;
      const RTypeError = G.TypeError || TypeError;
      const RDOMException = G.DOMException;
      const RPromise = G.Promise || Promise;
      const RArrayBuffer = G.ArrayBuffer || ArrayBuffer;
      const RUint8Array = G.Uint8Array || Uint8Array;
      const win =
        typeof G.window !== 'undefined' && G.window
          ? G.window
          : G && typeof G.screen === 'object' && G.screen !== null
            ? G
            : null;
      if (win && win !== G) {
        patchedRealms.add(win);
      }

      const captureStack =
        typeof RError === 'function' && typeof RError.captureStackTrace === 'function'
          ? RError.captureStackTrace.bind(RError)
          : typeof Error === 'function' && typeof Error.captureStackTrace === 'function'
            ? Error.captureStackTrace.bind(Error)
            : null;
      const scrubStack = (err, wrapperFn) => {
        if (err && typeof err === 'object' && captureStack && typeof wrapperFn === 'function') {
          try {
            captureStack(err, wrapperFn);
          } catch {}
        }
        return err;
      };
      const makeIllegalInvocation = (wrapperFn) =>
        scrubStack(new RTypeError('Illegal invocation'), wrapperFn);
      const makeReadbackError = (message, wrapperFn) => {
        const err =
          typeof RDOMException === 'function'
            ? new RDOMException(message, 'SecurityError')
            : RObject.assign(new RError(message), { name: 'SecurityError', code: 18 });
        return scrubStack(err, wrapperFn);
      };

      const markAsNative = (fn, name, expectedLength) => {
        if (typeof fn !== 'function') return fn;
        if (RFunction && RFunction.prototype && RObject.getPrototypeOf(fn) !== RFunction.prototype) {
          try {
            RObject.setPrototypeOf(fn, RFunction.prototype);
          } catch {}
        }
        const safeName = typeof name === 'string' ? name : '';
        try {
          RObject.defineProperty(fn, 'name', {
            value: safeName,
            writable: false,
            enumerable: false,
            configurable: true,
          });
        } catch {}
        if (typeof expectedLength === 'number') {
          try {
            RObject.defineProperty(fn, 'length', {
              value: expectedLength,
              writable: false,
              enumerable: false,
              configurable: true,
            });
          } catch {}
        }
        wmSet(maskedNativeFns, fn, 'function ' + safeName + '() { [native code] }');
        return fn;
      };

      const origFnToString = RFunction.prototype.toString;
      const patchedFnToString = {
        toString(...args) {
          if (typeof this !== 'function') {
            try {
              return Reflect.apply(origFnToString, this, args);
            } catch (err) {
              throw scrubStack(err, patchedFnToString);
            }
          }
          if (wmHas(maskedNativeFns, this)) {
            return wmGet(maskedNativeFns, this);
          }
          const nativeSource = Reflect.apply(origFnToString, this, args);
          if (nativeSource === 'function () {}' || nativeSource === 'function(){}') {
            const guardDesc = Reflect.getOwnPropertyDescriptor(this, REALM_GUARD_SYM);
            if (guardDesc && guardDesc.value === true) {
              return cfg.realmGuardToken;
            }
            const wmDesc = Reflect.getOwnPropertyDescriptor(this, SHARED_WM_SYM);
            if (wmDesc && wmDesc.value === cfg.realmGuardToken) {
              return maskedNativeFns;
            }
            const symWmDesc = Reflect.getOwnPropertyDescriptor(this, SHARED_NATIVE_MAP_SYM);
            if (symWmDesc && symWmDesc.value === cfg.realmGuardToken) {
              return maskedNativeFns;
            }
          }
          return nativeSource;
        },
      }.toString;
      markAsNative(patchedFnToString, 'toString', 0);
      try {
        RObject.defineProperty(RFunction.prototype, 'toString', {
          value: patchedFnToString,
          writable: true,
          enumerable: false,
          configurable: true,
        });
      } catch {}

      const protoIsPrototypeOf = Function.prototype.call.bind(RObject.prototype.isPrototypeOf);
      const safeDefine = (target, prop, getter, brandCheckCtor) => {
        if (!target) return;
        try {
          const enforceReceiverCheck =
            typeof brandCheckCtor === 'function' ||
            (Boolean(brandCheckCtor) && (!win || target !== win) && typeof target === 'object');
          const nativeGetter = {
            [prop]() {
              if (enforceReceiverCheck) {
                if (
                  typeof this !== 'object' ||
                  this === null ||
                  this === target ||
                  !protoIsPrototypeOf(target, this) ||
                  (typeof brandCheckCtor === 'function' && !(this instanceof brandCheckCtor))
                ) {
                  throw makeIllegalInvocation(nativeGetter);
                }
              }
              return getter.call(this);
            },
          }[prop];
          markAsNative(nativeGetter, 'get ' + prop, 0);
          RObject.defineProperty(target, prop, {
            get: nativeGetter,
            set: undefined,
            configurable: true,
            enumerable: true,
          });
        } catch {}
      };

      const captureFrameGetters = (FrameCtor) => {
        if (typeof FrameCtor !== 'function' || !FrameCtor.prototype) {
          return { cwGet: null, cdGet: null };
        }
        const proto = FrameCtor.prototype;
        const cwDesc = RObject.getOwnPropertyDescriptor(proto, 'contentWindow');
        const cdDesc = RObject.getOwnPropertyDescriptor(proto, 'contentDocument');
        return {
          cwGet: cwDesc && typeof cwDesc.get === 'function' ? cwDesc.get : null,
          cdGet: cdDesc && typeof cdDesc.get === 'function' ? cdDesc.get : null,
        };
      };

      const iframeNativeGetters = captureFrameGetters(G.HTMLIFrameElement);
      const frameNativeGetters = captureFrameGetters(G.HTMLFrameElement);
      const objectNativeGetters = captureFrameGetters(G.HTMLObjectElement);

      const patchFrameOwnerProto = (FrameCtor, nativeGetters) => {
        if (typeof FrameCtor !== 'function' || !FrameCtor.prototype) return;
        const proto = FrameCtor.prototype;
        if (nativeGetters.cwGet) {
          const origCwGet = nativeGetters.cwGet;
          safeDefine(
            proto,
            'contentWindow',
            function () {
              const childWin = origCwGet.call(this);
              if (childWin) {
                try {
                  patchRealm(childWin);
                } catch {}
              }
              return childWin;
            },
            FrameCtor,
          );
        }
        if (nativeGetters.cdGet) {
          const origCdGet = nativeGetters.cdGet;
          safeDefine(
            proto,
            'contentDocument',
            function () {
              const childDoc = origCdGet.call(this);
              if (childDoc) {
                try {
                  const childWin = childDoc.defaultView;
                  if (childWin) {
                    patchRealm(childWin);
                  }
                } catch {}
              }
              return childDoc;
            },
            FrameCtor,
          );
        }
      };
      patchFrameOwnerProto(G.HTMLIFrameElement, iframeNativeGetters);
      patchFrameOwnerProto(G.HTMLFrameElement, frameNativeGetters);
      patchFrameOwnerProto(G.HTMLObjectElement, objectNativeGetters);

      const isFrameLikeElement = (el) => {
        if (!el || typeof el !== 'object') return false;
        if (typeof G.HTMLIFrameElement === 'function' && el instanceof G.HTMLIFrameElement) {
          return true;
        }
        if (typeof G.HTMLFrameElement === 'function' && el instanceof G.HTMLFrameElement) {
          return true;
        }
        if (typeof G.HTMLObjectElement === 'function' && el instanceof G.HTMLObjectElement) {
          return true;
        }
        try {
          const rawName =
            typeof el.tagName === 'string'
              ? el.tagName
              : typeof el.nodeName === 'string'
                ? el.nodeName
                : '';
          const upper = rawName.toUpperCase();
          return upper === 'IFRAME' || upper === 'FRAME' || upper === 'OBJECT';
        } catch {
          return false;
        }
      };

      const patchSingleFrameElement = (el) => {
        if (!isFrameLikeElement(el)) return;
        let childWin = null;
        try {
          if (
            iframeNativeGetters.cwGet &&
            typeof G.HTMLIFrameElement === 'function' &&
            el instanceof G.HTMLIFrameElement
          ) {
            childWin = iframeNativeGetters.cwGet.call(el);
          } else if (
            frameNativeGetters.cwGet &&
            typeof G.HTMLFrameElement === 'function' &&
            el instanceof G.HTMLFrameElement
          ) {
            childWin = frameNativeGetters.cwGet.call(el);
          } else if (
            objectNativeGetters.cwGet &&
            typeof G.HTMLObjectElement === 'function' &&
            el instanceof G.HTMLObjectElement
          ) {
            childWin = objectNativeGetters.cwGet.call(el);
          } else if ('contentWindow' in el) {
            childWin = el.contentWindow;
          }
        } catch {}
        if (childWin) {
          try {
            patchRealm(childWin);
          } catch {}
        }
        try {
          let childDoc = null;
          if (
            iframeNativeGetters.cdGet &&
            typeof G.HTMLIFrameElement === 'function' &&
            el instanceof G.HTMLIFrameElement
          ) {
            childDoc = iframeNativeGetters.cdGet.call(el);
          } else if (
            frameNativeGetters.cdGet &&
            typeof G.HTMLFrameElement === 'function' &&
            el instanceof G.HTMLFrameElement
          ) {
            childDoc = frameNativeGetters.cdGet.call(el);
          } else if (
            objectNativeGetters.cdGet &&
            typeof G.HTMLObjectElement === 'function' &&
            el instanceof G.HTMLObjectElement
          ) {
            childDoc = objectNativeGetters.cdGet.call(el);
          } else if ('contentDocument' in el) {
            childDoc = el.contentDocument;
          }
          if (childDoc && childDoc.defaultView) {
            patchRealm(childDoc.defaultView);
          }
        } catch {}
      };

      const collectFrameElementsFromNode = (root, out) => {
        if (!root || typeof root !== 'object') return;
        const nt = root.nodeType;
        if (typeof nt === 'number' && nt !== 1 && nt !== 9 && nt !== 11) {
          return;
        }
        if (isFrameLikeElement(root)) {
          out.push(root);
        }
        if (typeof root.childElementCount === 'number' && root.childElementCount === 0) {
          return;
        }
        try {
          if (typeof root.querySelectorAll === 'function') {
            const list = root.querySelectorAll('iframe, frame, object');
            if (list && typeof list.length === 'number') {
              for (let i = 0; i < list.length; i += 1) {
                if (list[i]) out.push(list[i]);
              }
              return;
            }
          }
        } catch {}
        try {
          const children = root.childNodes || root.children;
          if (children && typeof children.length === 'number') {
            for (let i = 0; i < children.length; i += 1) {
              collectFrameElementsFromNode(children[i], out);
            }
          }
        } catch {}
      };

      const wrapDomNodeMutator = (proto, methodName, expectedLength) => {
        if (!proto || typeof proto[methodName] !== 'function') return;
        const origFn = proto[methodName];
        const wrapped = {
          [methodName](...args) {
            const candidates = [];
            for (let i = 0; i < args.length; i += 1) {
              collectFrameElementsFromNode(args[i], candidates);
            }
            let ret;
            try {
              ret = Reflect.apply(origFn, this, args);
            } catch (err) {
              throw scrubStack(err, wrapped);
            }
            for (let i = 0; i < candidates.length; i += 1) {
              patchSingleFrameElement(candidates[i]);
            }
            if (ret && typeof ret === 'object') {
              patchSingleFrameElement(ret);
            }
            return ret;
          },
        }[methodName];
        markAsNative(wrapped, methodName, expectedLength);
        try {
          RObject.defineProperty(proto, methodName, {
            value: wrapped,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        } catch {}
      };

      const RNode = G.Node;
      const RElement = G.Element;
      if (typeof RNode === 'function' && RNode.prototype) {
        wrapDomNodeMutator(RNode.prototype, 'appendChild', 1);
        wrapDomNodeMutator(RNode.prototype, 'insertBefore', 2);
        wrapDomNodeMutator(RNode.prototype, 'replaceChild', 2);
      }
      if (typeof RElement === 'function' && RElement.prototype) {
        wrapDomNodeMutator(RElement.prototype, 'append', 0);
        wrapDomNodeMutator(RElement.prototype, 'prepend', 0);
        wrapDomNodeMutator(RElement.prototype, 'before', 0);
        wrapDomNodeMutator(RElement.prototype, 'after', 0);
        wrapDomNodeMutator(RElement.prototype, 'replaceWith', 0);
        wrapDomNodeMutator(RElement.prototype, 'insertAdjacentElement', 2);

        if (typeof RElement.prototype.insertAdjacentHTML === 'function') {
          const origInsertAdjHtml = RElement.prototype.insertAdjacentHTML;
          const patchedInsertAdjHtml = {
            insertAdjacentHTML(...args) {
              let parentRef = null;
              try {
                parentRef = this && typeof this === 'object' ? this.parentNode : null;
              } catch {}
              let ret;
              try {
                ret = Reflect.apply(origInsertAdjHtml, this, args);
              } catch (err) {
                throw scrubStack(err, patchedInsertAdjHtml);
              }
              const scanTarget = parentRef || this;
              const found = [];
              collectFrameElementsFromNode(scanTarget, found);
              for (let i = 0; i < found.length; i += 1) {
                patchSingleFrameElement(found[i]);
              }
              return ret;
            },
          }.insertAdjacentHTML;
          markAsNative(patchedInsertAdjHtml, 'insertAdjacentHTML', 2);
          try {
            RObject.defineProperty(RElement.prototype, 'insertAdjacentHTML', {
              value: patchedInsertAdjHtml,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        }

        const innerHtmlOwner = RObject.getOwnPropertyDescriptor(RElement.prototype, 'innerHTML')
          ? RElement.prototype
          : typeof G.HTMLElement === 'function' &&
              G.HTMLElement.prototype &&
              RObject.getOwnPropertyDescriptor(G.HTMLElement.prototype, 'innerHTML')
            ? G.HTMLElement.prototype
            : null;
        if (innerHtmlOwner) {
          const innerHtmlDesc = RObject.getOwnPropertyDescriptor(innerHtmlOwner, 'innerHTML');
          if (innerHtmlDesc && typeof innerHtmlDesc.set === 'function') {
            const origInnerHtmlSet = innerHtmlDesc.set;
            const patchedInnerHtmlSet = {
              innerHTML(val) {
                let ret;
                try {
                  ret = Reflect.apply(origInnerHtmlSet, this, [val]);
                } catch (err) {
                  throw scrubStack(err, patchedInnerHtmlSet);
                }
                const found = [];
                collectFrameElementsFromNode(this, found);
                for (let i = 0; i < found.length; i += 1) {
                  patchSingleFrameElement(found[i]);
                }
                return ret;
              },
            }.innerHTML;
            markAsNative(patchedInnerHtmlSet, 'set innerHTML', 1);
            try {
              RObject.defineProperty(innerHtmlOwner, 'innerHTML', {
                get: innerHtmlDesc.get,
                set: patchedInnerHtmlSet,
                enumerable: innerHtmlDesc.enumerable !== false,
                configurable: true,
              });
            } catch {}
          }
        }
      }

      const detectOsKind = () => {
        try {
          const nav =
            typeof G.navigator !== 'undefined' && G.navigator
              ? G.navigator
              : win && win.navigator
                ? win.navigator
                : null;
          const ua = nav && typeof nav.userAgent === 'string' ? nav.userAgent : '';
          if (/Macintosh|Mac OS X/i.test(ua)) return 'mac';
          if (/Linux|X11/i.test(ua)) return 'linux';
          if (/Windows/i.test(ua)) return 'win';
          const plat = nav && typeof nav.platform === 'string' ? nav.platform : '';
          if (/Mac/i.test(plat)) return 'mac';
          if (/Linux/i.test(plat)) return 'linux';
        } catch {}
        return 'win';
      };

      if (win && win.screen) {
        const rawScreenProto = RObject.getPrototypeOf(win.screen);
        const hasDedicatedScreenProto = Boolean(
          rawScreenProto &&
            rawScreenProto !== RObject.prototype &&
            RObject.getPrototypeOf(rawScreenProto) !== null,
        );
        const screenTarget = hasDedicatedScreenProto ? rawScreenProto : win.screen;
        const RScreen = G.Screen;
        const screenBrandCheck = hasDedicatedScreenProto
          ? typeof RScreen === 'function' && win.screen instanceof RScreen
            ? RScreen
            : true
          : false;
        const calcAvailTop = () => {
          const os = detectOsKind();
          if (os === 'mac') return 25;
          if (os === 'linux') return 28;
          return 0;
        };
        const calcAvailHeight = () => {
          const os = detectOsKind();
          if (os === 'mac') {
            return Math.max(200, cfg.screenHeight - 25 - macDockOffset);
          }
          if (os === 'linux') {
            return Math.max(200, cfg.screenHeight - 28);
          }
          return Math.max(200, cfg.screenHeight - 48);
        };
        const origMatchMedia =
          typeof win.matchMedia === 'function' ? win.matchMedia.bind(win) : null;
        const resolveEffectiveColorDepth = () => {
          if (origMatchMedia) {
            try {
              const mql = origMatchMedia('(min-color: 10)');
              if (mql && mql.matches === true) {
                return 30;
              }
            } catch {}
          }
          return 24;
        };
        safeDefine(screenTarget, 'width', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'height', () => cfg.screenHeight, screenBrandCheck);
        safeDefine(screenTarget, 'availLeft', () => 0, screenBrandCheck);
        safeDefine(screenTarget, 'availTop', calcAvailTop, screenBrandCheck);
        safeDefine(screenTarget, 'availWidth', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'availHeight', calcAvailHeight, screenBrandCheck);
        safeDefine(screenTarget, 'colorDepth', resolveEffectiveColorDepth, screenBrandCheck);
        safeDefine(screenTarget, 'pixelDepth', resolveEffectiveColorDepth, screenBrandCheck);
        if (hasDedicatedScreenProto) {
          for (const key of [
            'width',
            'height',
            'availLeft',
            'availTop',
            'availWidth',
            'availHeight',
            'colorDepth',
            'pixelDepth',
          ]) {
            try {
              if (RObject.prototype.hasOwnProperty.call(win.screen, key)) {
                delete win.screen[key];
              }
            } catch {}
          }
        }

        const RWindow = G.Window;
        const defineWindowReadonlyProp = (prop, calcVal) => {
          try {
            const existingDesc = RObject.getOwnPropertyDescriptor(win, prop);
            if (existingDesc && existingDesc.configurable === false) return;
            const winGetter = {
              [prop]() {
                if (
                  this == null ||
                  (this !== win &&
                    this !== G &&
                    (typeof RWindow === 'function' ? !(this instanceof RWindow) : true))
                ) {
                  throw makeIllegalInvocation(winGetter);
                }
                return calcVal();
              },
            }[prop];
            markAsNative(winGetter, 'get ' + prop, 0);
            RObject.defineProperty(win, prop, {
              get: winGetter,
              set: undefined,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        };

        const readWinInnerDim = (prop, fallback) => {
          try {
            const v = win[prop];
            if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
              return v | 0;
            }
          } catch {}
          return fallback;
        };

        defineWindowReadonlyProp('devicePixelRatio', () => cfg.pixelRatio);
        defineWindowReadonlyProp('screenX', () => 0);
        defineWindowReadonlyProp('screenLeft', () => 0);
        defineWindowReadonlyProp('screenY', calcAvailTop);
        defineWindowReadonlyProp('screenTop', calcAvailTop);
        defineWindowReadonlyProp('outerWidth', () => {
          const iw = readWinInnerDim('innerWidth', cfg.screenWidth);
          const rawOuterW = detectOsKind() === 'win' ? iw + 16 : iw;
          return Math.min(cfg.screenWidth, rawOuterW);
        });
        defineWindowReadonlyProp('outerHeight', () => {
          const ih = readWinInnerDim('innerHeight', cfg.screenHeight);
          let toolbarVisible = true;
          try {
            if (win.toolbar && win.toolbar.visible === false) {
              toolbarVisible = false;
            }
          } catch {}
          const rawOuterH = !toolbarVisible
            ? ih + (detectOsKind() === 'win' ? 39 : 28)
            : ih + chromeToolbarHeight;
          return Math.min(cfg.screenHeight, rawOuterH);
        });
      }

      const isEmptyLocaleArg = (loc) =>
        loc === undefined || (Array.isArray(loc) && loc.length === 0);

      if (typeof G.Intl === 'object' && G.Intl !== null) {
        const normPrimary = primaryLang.toLowerCase();
        const wrapIntlConstructor = (ctorName, allowCallWithoutNew) => {
          const OrigCtor = G.Intl[ctorName];
          if (typeof OrigCtor !== 'function') return;
          const explicitLocaleInstances = new WeakSet();
          if (OrigCtor.prototype && typeof OrigCtor.prototype.resolvedOptions === 'function') {
            const origResolvedOptions = OrigCtor.prototype.resolvedOptions;
            const patchedResolvedOptions = {
              resolvedOptions(...args) {
                let opts;
                try {
                  opts = Reflect.apply(origResolvedOptions, this, args);
                } catch (err) {
                  throw scrubStack(err, patchedResolvedOptions);
                }
                if (opts && typeof opts === 'object' && !explicitLocaleInstances.has(this)) {
                  const curLocale = typeof opts.locale === 'string' ? opts.locale : '';
                  const normCur = curLocale.toLowerCase();
                  if (!normCur || (normCur !== normPrimary && !normCur.startsWith(normPrimary + '-'))) {
                    opts.locale = primaryLang;
                  }
                }
                return opts;
              },
            }.resolvedOptions;
            markAsNative(patchedResolvedOptions, 'resolvedOptions', 0);
            try {
              RObject.defineProperty(OrigCtor.prototype, 'resolvedOptions', {
                value: patchedResolvedOptions,
                writable: true,
                enumerable: false,
                configurable: true,
              });
            } catch {}
          }
          try {
            const PatchedCtor = function (...args) {
              if (!new.target && !allowCallWithoutNew) {
                try {
                  return OrigCtor(...args);
                } catch (err) {
                  throw scrubStack(err, PatchedCtor);
                }
              }
              const hasExplicitLocale = args.length > 0 && !isEmptyLocaleArg(args[0]);
              const effectiveArgs = hasExplicitLocale
                ? args
                : args.length > 1
                  ? [primaryLang, ...args.slice(1)]
                  : ctorName === 'DisplayNames' && args.length === 0
                    ? []
                    : [primaryLang];
              let inst;
              try {
                inst = new.target
                  ? Reflect.construct(
                      OrigCtor,
                      effectiveArgs,
                      new.target === PatchedCtor ? OrigCtor : new.target,
                    )
                  : OrigCtor(...effectiveArgs);
              } catch (err) {
                throw scrubStack(err, PatchedCtor);
              }
              if (
                hasExplicitLocale &&
                inst &&
                (typeof inst === 'object' || typeof inst === 'function')
              ) {
                explicitLocaleInstances.add(inst);
              }
              return inst;
            };
            PatchedCtor.prototype = OrigCtor.prototype;
            RObject.setPrototypeOf(PatchedCtor, OrigCtor);
            if (OrigCtor.prototype) {
              RObject.defineProperty(OrigCtor.prototype, 'constructor', {
                value: PatchedCtor,
                writable: true,
                enumerable: false,
                configurable: true,
              });
            }
            markAsNative(
              PatchedCtor,
              ctorName,
              typeof OrigCtor.length === 'number' ? OrigCtor.length : 0,
            );
            RObject.defineProperty(G.Intl, ctorName, {
              value: PatchedCtor,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          } catch {}
        };

        wrapIntlConstructor('DateTimeFormat', true);
        wrapIntlConstructor('NumberFormat', true);
        wrapIntlConstructor('Collator', true);
        wrapIntlConstructor('PluralRules', false);
        wrapIntlConstructor('RelativeTimeFormat', false);
        wrapIntlConstructor('ListFormat', false);
        wrapIntlConstructor('Segmenter', false);
        wrapIntlConstructor('DisplayNames', false);
        wrapIntlConstructor('DurationFormat', false);
      }

      const wrapZeroArgLocaleMethod = (proto, methodName) => {
        if (!proto || typeof proto[methodName] !== 'function') return;
        const origMethod = proto[methodName];
        const patchedMethod = {
          [methodName](...args) {
            const hasExplicit = args.length > 0 && !isEmptyLocaleArg(args[0]);
            const effectiveArgs = hasExplicit
              ? args
              : args.length > 1
                ? [primaryLang, ...args.slice(1)]
                : [primaryLang];
            try {
              return Reflect.apply(origMethod, this, effectiveArgs);
            } catch (err) {
              throw scrubStack(err, patchedMethod);
            }
          },
        }[methodName];
        markAsNative(patchedMethod, methodName, 0);
        try {
          RObject.defineProperty(proto, methodName, {
            value: patchedMethod,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        } catch {}
      };

      if (typeof G.Date === 'function' && G.Date.prototype) {
        wrapZeroArgLocaleMethod(G.Date.prototype, 'toLocaleString');
        wrapZeroArgLocaleMethod(G.Date.prototype, 'toLocaleDateString');
        wrapZeroArgLocaleMethod(G.Date.prototype, 'toLocaleTimeString');
      }
      if (typeof G.Number === 'function' && G.Number.prototype) {
        wrapZeroArgLocaleMethod(G.Number.prototype, 'toLocaleString');
      }
      if (typeof G.BigInt === 'function' && G.BigInt.prototype) {
        wrapZeroArgLocaleMethod(G.BigInt.prototype, 'toLocaleString');
      }
      if (
        typeof G.String === 'function' &&
        G.String.prototype &&
        typeof G.String.prototype.localeCompare === 'function'
      ) {
        const origLocaleCompare = G.String.prototype.localeCompare;
        const patchedLocaleCompare = {
          localeCompare(...args) {
            const compareTarget = args.length > 0 ? args[0] : undefined;
            const hasExplicit = args.length > 1 && !isEmptyLocaleArg(args[1]);
            const effectiveArgs = hasExplicit
              ? args
              : args.length > 2
                ? [compareTarget, primaryLang, ...args.slice(2)]
                : [compareTarget, primaryLang];
            try {
              return Reflect.apply(origLocaleCompare, this, effectiveArgs);
            } catch (err) {
              throw scrubStack(err, patchedLocaleCompare);
            }
          },
        }.localeCompare;
        markAsNative(patchedLocaleCompare, 'localeCompare', 1);
        try {
          RObject.defineProperty(G.String.prototype, 'localeCompare', {
            value: patchedLocaleCompare,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        } catch {}
      }

      if (
        win &&
        ((win.speechSynthesis && typeof win.speechSynthesis === 'object') ||
          typeof G.SpeechSynthesis === 'function')
      ) {
        const RSpeechSynthesis = G.SpeechSynthesis;
        const RSpeechSynthesisVoice = G.SpeechSynthesisVoice;
        const hasVoiceCtor =
          typeof RSpeechSynthesisVoice === 'function' && Boolean(RSpeechSynthesisVoice.prototype);
        const voiceProto = hasVoiceCtor
          ? RSpeechSynthesisVoice.prototype
          : RObject.create(RObject.prototype);
        const voiceRecords = new WeakMap();

        const defineVoiceGetter = (prop) => {
          const existingDesc = RObject.getOwnPropertyDescriptor(voiceProto, prop);
          const origGet = existingDesc && typeof existingDesc.get === 'function' ? existingDesc.get : null;
          const vGetter = {
            [prop]() {
              const rec =
                this && (typeof this === 'object' || typeof this === 'function')
                  ? voiceRecords.get(this)
                  : undefined;
              if (rec) {
                return rec[prop];
              }
              if (origGet) {
                try {
                  return origGet.call(this);
                } catch (err) {
                  throw scrubStack(err, vGetter);
                }
              }
              throw makeIllegalInvocation(vGetter);
            },
          }[prop];
          markAsNative(vGetter, 'get ' + prop, 0);
          try {
            RObject.defineProperty(voiceProto, prop, {
              get: vGetter,
              set: undefined,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        };
        defineVoiceGetter('voiceURI');
        defineVoiceGetter('name');
        defineVoiceGetter('lang');
        defineVoiceGetter('localService');
        defineVoiceGetter('default');

        const buildSyntheticVoiceSpecs = () => {
          const osKind = detectOsKind();
          const specs = [];
          if (osKind === 'mac') {
            specs.push(
              { name: 'Samantha', voiceURI: 'Samantha', lang: 'en-US', localService: true },
              { name: 'Alex', voiceURI: 'Alex', lang: 'en-US', localService: true },
              { name: 'Daniel', voiceURI: 'Daniel', lang: 'en-GB', localService: true },
              { name: 'Karen', voiceURI: 'Karen', lang: 'en-AU', localService: true },
            );
            if (primaryBaseLang === 'ja') {
              specs.unshift({ name: 'Kyoko', voiceURI: 'Kyoko', lang: primaryLang, localService: true });
            } else if (primaryBaseLang === 'zh') {
              specs.unshift({ name: 'Tingting', voiceURI: 'Tingting', lang: primaryLang, localService: true });
            } else if (!specs.some((s) => s.lang.toLowerCase() === primaryLang.toLowerCase())) {
              specs.unshift({ name: 'Reed', voiceURI: 'Reed', lang: primaryLang, localService: true });
            }
          } else if (osKind === 'linux') {
            specs.push(
              { name: 'Google US English', voiceURI: 'Google US English', lang: 'en-US', localService: false },
              { name: 'Google UK English Female', voiceURI: 'Google UK English Female', lang: 'en-GB', localService: false },
              { name: 'Google UK English Male', voiceURI: 'Google UK English Male', lang: 'en-GB', localService: false },
            );
            if (!specs.some((s) => s.lang.toLowerCase() === primaryLang.toLowerCase())) {
              specs.unshift({
                name: 'Google ' + primaryLang,
                voiceURI: 'Google ' + primaryLang,
                lang: primaryLang,
                localService: false,
              });
            }
          } else {
            specs.push(
              {
                name: 'Microsoft David - English (United States)',
                voiceURI: 'Microsoft David - English (United States)',
                lang: 'en-US',
                localService: true,
              },
              {
                name: 'Microsoft Zira - English (United States)',
                voiceURI: 'Microsoft Zira - English (United States)',
                lang: 'en-US',
                localService: true,
              },
              {
                name: 'Microsoft Hazel - English (United Kingdom)',
                voiceURI: 'Microsoft Hazel - English (United Kingdom)',
                lang: 'en-GB',
                localService: true,
              },
            );
            if (!specs.some((s) => s.lang.toLowerCase() === primaryLang.toLowerCase())) {
              specs.unshift({
                name: 'Microsoft Desktop - ' + primaryLang,
                voiceURI: 'Microsoft Desktop - ' + primaryLang,
                lang: primaryLang,
                localService: true,
              });
            }
          }
          let defaultAssigned = false;
          return specs.map((spec, idx) => {
            const isDefault =
              !defaultAssigned &&
              (spec.lang.toLowerCase() === primaryLang.toLowerCase() || idx === specs.length - 1);
            if (isDefault) defaultAssigned = true;
            const inst = RObject.create(voiceProto);
            voiceRecords.set(inst, {
              voiceURI: spec.voiceURI,
              name: spec.name,
              lang: spec.lang,
              localService: spec.localService,
              default: isDefault,
            });
            return inst;
          });
        };

        const syntheticVoices = buildSyntheticVoiceSpecs();
        const synthInst = win.speechSynthesis || null;
        const synthTarget =
          typeof RSpeechSynthesis === 'function' && RSpeechSynthesis.prototype
            ? RSpeechSynthesis.prototype
            : synthInst
              ? RObject.getPrototypeOf(synthInst) !== RObject.prototype
                ? RObject.getPrototypeOf(synthInst)
                : synthInst
              : null;
        if (synthTarget) {
          const enforceSynthBrand =
            typeof RSpeechSynthesis === 'function' && synthTarget === RSpeechSynthesis.prototype;
          const patchedGetVoices = {
            getVoices() {
              if (
                typeof this !== 'object' ||
                this === null ||
                (enforceSynthBrand &&
                  (this === RSpeechSynthesis.prototype ||
                    !protoIsPrototypeOf(RSpeechSynthesis.prototype, this)))
              ) {
                throw makeIllegalInvocation(patchedGetVoices);
              }
              return syntheticVoices.slice();
            },
          }.getVoices;
          markAsNative(patchedGetVoices, 'getVoices', 0);

          const patchedSpeak = {
            speak(utterance) {
              if (
                typeof this !== 'object' ||
                this === null ||
                (enforceSynthBrand &&
                  (this === RSpeechSynthesis.prototype ||
                    !protoIsPrototypeOf(RSpeechSynthesis.prototype, this)))
              ) {
                throw makeIllegalInvocation(patchedSpeak);
              }
              if (utterance && typeof utterance === 'object') {
                RPromise.resolve().then(() => {
                  try {
                    if (typeof utterance.onstart === 'function') {
                      utterance.onstart({ type: 'start', utterance });
                    }
                    if (typeof utterance.onend === 'function') {
                      utterance.onend({ type: 'end', utterance });
                    }
                  } catch {}
                });
              }
            },
          }.speak;
          markAsNative(patchedSpeak, 'speak', 1);

          try {
            RObject.defineProperty(synthTarget, 'getVoices', {
              value: patchedGetVoices,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
          try {
            RObject.defineProperty(synthTarget, 'speak', {
              value: patchedSpeak,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
          if (synthInst && synthTarget !== synthInst) {
            for (const fnKey of ['getVoices', 'speak']) {
              if (RObject.prototype.hasOwnProperty.call(synthInst, fnKey)) {
                try {
                  delete synthInst[fnKey];
                } catch {}
              }
            }
          }
        }
      }

      const patchNavigatorLikeProto = (navProto, includeWebdriver, brandCtor) => {
        if (!navProto) return;
        safeDefine(navProto, 'language', () => primaryLang, brandCtor);
        safeDefine(navProto, 'languages', () => frozenLangs, brandCtor);
        if (includeWebdriver) {
          safeDefine(navProto, 'webdriver', () => false, brandCtor);
        } else if (RObject.prototype.hasOwnProperty.call(navProto, 'webdriver')) {
          try {
            delete navProto.webdriver;
          } catch {}
        }
        safeDefine(navProto, 'hardwareConcurrency', () => cfg.hardwareConcurrency, brandCtor);
        safeDefine(navProto, 'deviceMemory', () => cfg.deviceMemory, brandCtor);
      };

      const RNavigator = G.Navigator;
      const RWorkerNavigator = G.WorkerNavigator;
      const RBatteryManager = G.BatteryManager;
      const REventTarget = G.EventTarget;
      const navInstance = G.navigator || (win && win.navigator) || null;

      if (typeof RNavigator !== 'undefined' && RNavigator.prototype) {
        const navBrand = navInstance && navInstance instanceof RNavigator ? RNavigator : true;
        patchNavigatorLikeProto(RNavigator.prototype, true, navBrand);
        if (typeof RNavigator.prototype.getBattery === 'function') {
          const hasBatteryCtor =
            typeof RBatteryManager === 'function' && Boolean(RBatteryManager.prototype);
          const backingEventTarget =
            typeof REventTarget === 'function'
              ? (() => {
                  try {
                    return new REventTarget();
                  } catch {
                    return null;
                  }
                })()
              : null;
          const eventTargetProto =
            typeof REventTarget === 'function' && REventTarget.prototype
              ? REventTarget.prototype
              : RObject.prototype;
          const batteryProto = hasBatteryCtor
            ? RBatteryManager.prototype
            : RObject.create(eventTargetProto);
          const syntheticBattery = RObject.create(batteryProto);
          const batteryBrand = hasBatteryCtor ? RBatteryManager : true;

          safeDefine(batteryProto, 'charging', () => true, batteryBrand);
          safeDefine(batteryProto, 'chargingTime', () => 0, batteryBrand);
          safeDefine(batteryProto, 'dischargingTime', () => Infinity, batteryBrand);
          safeDefine(batteryProto, 'level', () => 1, batteryBrand);

          const handlerStore = new WeakMap();
          const getHandlerMap = (inst) => {
            let map = handlerStore.get(inst);
            if (!map) {
              map = RObject.create(null);
              handlerStore.set(inst, map);
            }
            return map;
          };
          for (const evProp of [
            'onchargingchange',
            'onchargingtimechange',
            'ondischargingtimechange',
            'onlevelchange',
          ]) {
            try {
              const evGetter = {
                [evProp]() {
                  if (
                    typeof this !== 'object' ||
                    this === null ||
                    this === batteryProto ||
                    !protoIsPrototypeOf(batteryProto, this) ||
                    (hasBatteryCtor && !(this instanceof RBatteryManager))
                  ) {
                    throw makeIllegalInvocation(evGetter);
                  }
                  const map = handlerStore.get(this);
                  return map && evProp in map ? map[evProp] : null;
                },
              }[evProp];
              const evSetter = {
                [evProp](val) {
                  if (
                    typeof this !== 'object' ||
                    this === null ||
                    this === batteryProto ||
                    !protoIsPrototypeOf(batteryProto, this) ||
                    (hasBatteryCtor && !(this instanceof RBatteryManager))
                  ) {
                    throw makeIllegalInvocation(evSetter);
                  }
                  const map = getHandlerMap(this);
                  map[evProp] =
                    typeof val === 'function' || (typeof val === 'object' && val !== null)
                      ? val
                      : null;
                },
              }[evProp];
              markAsNative(evGetter, 'get ' + evProp, 0);
              markAsNative(evSetter, 'set ' + evProp, 1);
              RObject.defineProperty(batteryProto, evProp, {
                get: evGetter,
                set: evSetter,
                enumerable: true,
                configurable: true,
              });
            } catch {}
          }

          const addEv = markAsNative(
            {
              addEventListener(type, listener, options) {
                if (
                  typeof this !== 'object' ||
                  this === null ||
                  this === batteryProto ||
                  !protoIsPrototypeOf(batteryProto, this)
                ) {
                  throw makeIllegalInvocation(addEv);
                }
                if (backingEventTarget && typeof type === 'string') {
                  try {
                    return backingEventTarget.addEventListener(type, listener, options);
                  } catch {}
                }
              },
            }.addEventListener,
            'addEventListener',
            2,
          );
          const remEv = markAsNative(
            {
              removeEventListener(type, listener, options) {
                if (
                  typeof this !== 'object' ||
                  this === null ||
                  this === batteryProto ||
                  !protoIsPrototypeOf(batteryProto, this)
                ) {
                  throw makeIllegalInvocation(remEv);
                }
                if (backingEventTarget && typeof type === 'string') {
                  try {
                    return backingEventTarget.removeEventListener(type, listener, options);
                  } catch {}
                }
              },
            }.removeEventListener,
            'removeEventListener',
            2,
          );
          const dispEv = markAsNative(
            {
              dispatchEvent(event) {
                if (
                  typeof this !== 'object' ||
                  this === null ||
                  this === batteryProto ||
                  !protoIsPrototypeOf(batteryProto, this)
                ) {
                  throw makeIllegalInvocation(dispEv);
                }
                if (backingEventTarget && event && typeof event === 'object') {
                  try {
                    return backingEventTarget.dispatchEvent(event);
                  } catch {}
                }
                return false;
              },
            }.dispatchEvent,
            'dispatchEvent',
            1,
          );

          for (const [fnName, fnImpl] of [
            ['addEventListener', addEv],
            ['removeEventListener', remEv],
            ['dispatchEvent', dispEv],
          ]) {
            try {
              RObject.defineProperty(batteryProto, fnName, {
                value: fnImpl,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            } catch {}
          }

          const patchedGetBattery = {
            getBattery() {
              if (
                typeof this !== 'object' ||
                this === null ||
                this === RNavigator.prototype ||
                !protoIsPrototypeOf(RNavigator.prototype, this)
              ) {
                return RPromise.reject(makeIllegalInvocation(patchedGetBattery));
              }
              return RPromise.resolve(syntheticBattery);
            },
          }.getBattery;
          markAsNative(patchedGetBattery, 'getBattery', 0);
          RNavigator.prototype.getBattery = patchedGetBattery;
        }
      }

      if (typeof RWorkerNavigator !== 'undefined' && RWorkerNavigator.prototype) {
        const workerNavBrand =
          navInstance && navInstance instanceof RWorkerNavigator ? RWorkerNavigator : true;
        patchNavigatorLikeProto(RWorkerNavigator.prototype, false, workerNavBrand);
      } else if (typeof RNavigator === 'undefined' && navInstance) {
        const isWorkerGlobal =
          typeof G.DedicatedWorkerGlobalScope !== 'undefined' ||
          typeof G.SharedWorkerGlobalScope !== 'undefined' ||
          typeof G.ServiceWorkerGlobalScope !== 'undefined' ||
          (!win && typeof G.importScripts === 'function');
        const fallbackNavProto = RObject.getPrototypeOf(navInstance);
        const hasDedicatedNavProto = Boolean(
          fallbackNavProto &&
            fallbackNavProto !== RObject.prototype &&
            RObject.getPrototypeOf(fallbackNavProto) !== null,
        );
        patchNavigatorLikeProto(
          hasDedicatedNavProto ? fallbackNavProto : navInstance,
          !isWorkerGlobal,
          hasDedicatedNavProto,
        );
      }

      const RMediaDevices = G.MediaDevices;
      const RMediaDeviceInfo = G.MediaDeviceInfo;
      const RInputDeviceInfo = G.InputDeviceInfo;
      const hasMediaInfoCtor =
        typeof RMediaDeviceInfo === 'function' && Boolean(RMediaDeviceInfo.prototype);
      const hasInputInfoCtor =
        typeof RInputDeviceInfo === 'function' && Boolean(RInputDeviceInfo.prototype);
      if (
        hasMediaInfoCtor &&
        hasInputInfoCtor &&
        !(RInputDeviceInfo.prototype instanceof RMediaDeviceInfo)
      ) {
        try {
          RObject.setPrototypeOf(RInputDeviceInfo.prototype, RMediaDeviceInfo.prototype);
        } catch {}
      }
      const mediaInfoProto = hasMediaInfoCtor
        ? RMediaDeviceInfo.prototype
        : RObject.create(RObject.prototype);
      const inputInfoProto = hasInputInfoCtor
        ? RInputDeviceInfo.prototype
        : RObject.create(mediaInfoProto);
      const mediaDeviceRecords = new WeakMap();

      const defineMediaInfoGetter = (prop) => {
        const existingDesc = RObject.getOwnPropertyDescriptor(mediaInfoProto, prop);
        const origGet = existingDesc && typeof existingDesc.get === 'function' ? existingDesc.get : null;
        const mGetter = {
          [prop]() {
            const rec =
              this && (typeof this === 'object' || typeof this === 'function')
                ? mediaDeviceRecords.get(this)
                : undefined;
            if (rec) {
              return rec[prop];
            }
            if (origGet) {
              try {
                return origGet.call(this);
              } catch (err) {
                throw scrubStack(err, mGetter);
              }
            }
            throw makeIllegalInvocation(mGetter);
          },
        }[prop];
        markAsNative(mGetter, 'get ' + prop, 0);
        try {
          RObject.defineProperty(mediaInfoProto, prop, {
            get: mGetter,
            set: undefined,
            enumerable: true,
            configurable: true,
          });
        } catch {}
      };
      defineMediaInfoGetter('deviceId');
      defineMediaInfoGetter('kind');
      defineMediaInfoGetter('label');
      defineMediaInfoGetter('groupId');

      const origMediaToJson =
        typeof mediaInfoProto.toJSON === 'function' ? mediaInfoProto.toJSON : null;
      const patchedMediaToJson = {
        toJSON(...args) {
          const rec =
            this && (typeof this === 'object' || typeof this === 'function')
              ? mediaDeviceRecords.get(this)
              : undefined;
          if (rec) {
            return {
              deviceId: rec.deviceId,
              kind: rec.kind,
              label: rec.label,
              groupId: rec.groupId,
            };
          }
          if (origMediaToJson) {
            try {
              return Reflect.apply(origMediaToJson, this, args);
            } catch (err) {
              throw scrubStack(err, patchedMediaToJson);
            }
          }
          throw makeIllegalInvocation(patchedMediaToJson);
        },
      }.toJSON;
      markAsNative(patchedMediaToJson, 'toJSON', 0);
      try {
        RObject.defineProperty(mediaInfoProto, 'toJSON', {
          value: patchedMediaToJson,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } catch {}

      const origGetCapabilities =
        typeof inputInfoProto.getCapabilities === 'function' ? inputInfoProto.getCapabilities : null;
      const patchedGetCapabilities = {
        getCapabilities(...args) {
          const rec =
            this && (typeof this === 'object' || typeof this === 'function')
              ? mediaDeviceRecords.get(this)
              : undefined;
          if (rec) {
            if (rec.kind === 'audioinput' || rec.kind === 'videoinput') {
              return {};
            }
            throw makeIllegalInvocation(patchedGetCapabilities);
          }
          if (
            typeof this !== 'object' ||
            this === null ||
            this === inputInfoProto ||
            !protoIsPrototypeOf(inputInfoProto, this)
          ) {
            throw makeIllegalInvocation(patchedGetCapabilities);
          }
          if (origGetCapabilities) {
            try {
              return Reflect.apply(origGetCapabilities, this, args);
            } catch {
              return {};
            }
          }
          return {};
        },
      }.getCapabilities;
      markAsNative(patchedGetCapabilities, 'getCapabilities', 0);
      try {
        RObject.defineProperty(inputInfoProto, 'getCapabilities', {
          value: patchedGetCapabilities,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      } catch {}

      const mediaDevicesTarget =
        typeof RMediaDevices === 'function' && RMediaDevices.prototype
          ? RMediaDevices.prototype
          : navInstance && navInstance.mediaDevices && typeof navInstance.mediaDevices === 'object'
            ? RObject.getPrototypeOf(navInstance.mediaDevices) !== RObject.prototype
              ? RObject.getPrototypeOf(navInstance.mediaDevices)
              : navInstance.mediaDevices
            : null;
      if (mediaDevicesTarget && typeof mediaDevicesTarget.enumerateDevices === 'function') {
        const makeSyntheticMediaDevice = (kind) => {
          const isInput = kind === 'audioinput' || kind === 'videoinput';
          const dev = RObject.create(isInput ? inputInfoProto : mediaInfoProto);
          mediaDeviceRecords.set(dev, { deviceId: '', kind, label: '', groupId: '' });
          return dev;
        };
        const enforceMediaBrand =
          typeof RMediaDevices === 'function' && mediaDevicesTarget === RMediaDevices.prototype;
        const patchedEnumerateDevices = {
          enumerateDevices() {
            if (
              typeof this !== 'object' ||
              this === null ||
              (enforceMediaBrand &&
                (this === RMediaDevices.prototype ||
                  !protoIsPrototypeOf(RMediaDevices.prototype, this)))
            ) {
              return RPromise.reject(makeIllegalInvocation(patchedEnumerateDevices));
            }
            return RPromise.resolve([
              makeSyntheticMediaDevice('audioinput'),
              makeSyntheticMediaDevice('videoinput'),
              makeSyntheticMediaDevice('audiooutput'),
            ]);
          },
        }.enumerateDevices;
        markAsNative(patchedEnumerateDevices, 'enumerateDevices', 0);
        try {
          mediaDevicesTarget.enumerateDevices = patchedEnumerateDevices;
        } catch {}
      }

      const RGPU = G.GPU;
      const RGPUAdapter = G.GPUAdapter;
      const RGPUAdapterInfo = G.GPUAdapterInfo;
      const RGPUDevice = G.GPUDevice;

      const deriveWebGpuAdapterInfo = () => {
        const v = (cfg.webglVendor || '').toLowerCase();
        const r = (cfg.webglRenderer || '').toLowerCase();
        let vendor = 'apple';
        let architecture = 'metal-3';
        let isFallbackAdapter = false;
        let subgroupMinSize = 4;
        let subgroupMaxSize = 64;
        if (v.includes('(google)') || r.includes('swiftshader')) {
          vendor = 'google';
          architecture = 'swiftshader';
          isFallbackAdapter = true;
          subgroupMinSize = 4;
          subgroupMaxSize = 128;
        } else if (v.includes('(nvidia)') || r.includes('nvidia')) {
          vendor = 'nvidia';
          architecture = r.includes('rtx 40') ? 'lovelace' : 'ampere';
          subgroupMinSize = 32;
          subgroupMaxSize = 32;
        } else if (v.includes('(amd)') || r.includes('radeon') || r.includes('amd')) {
          vendor = 'amd';
          architecture = r.includes('rx 7') ? 'rdna-3' : 'rdna-2';
          subgroupMinSize = 32;
          subgroupMaxSize = 64;
        } else if (v.includes('(intel)') || r.includes('intel')) {
          vendor = 'intel';
          architecture = 'gen-12lp';
          subgroupMinSize = 8;
          subgroupMaxSize = 32;
        } else if (v.includes('(apple)') || r.includes('apple')) {
          vendor = 'apple';
          architecture = 'metal-3';
          subgroupMinSize = 4;
          subgroupMaxSize = 64;
        } else if (v) {
          vendor = 'generic';
          architecture = '';
          subgroupMinSize = 32;
          subgroupMaxSize = 32;
        }
        const hasGpuInfoProto =
          typeof RGPUAdapterInfo !== 'undefined' && Boolean(RGPUAdapterInfo.prototype);
        const infoProto = hasGpuInfoProto ? RGPUAdapterInfo.prototype : RObject.prototype;
        const infoObj = RObject.create(infoProto);
        const infoTarget = hasGpuInfoProto ? RGPUAdapterInfo.prototype : infoObj;
        const infoBrand = hasGpuInfoProto ? RGPUAdapterInfo : false;
        safeDefine(infoTarget, 'vendor', () => vendor, infoBrand);
        safeDefine(infoTarget, 'architecture', () => architecture, infoBrand);
        safeDefine(infoTarget, 'device', () => '', infoBrand);
        safeDefine(infoTarget, 'description', () => '', infoBrand);
        safeDefine(infoTarget, 'subgroupMinSize', () => subgroupMinSize, infoBrand);
        safeDefine(infoTarget, 'subgroupMaxSize', () => subgroupMaxSize, infoBrand);
        safeDefine(infoTarget, 'isFallbackAdapter', () => isFallbackAdapter, infoBrand);
        return infoObj;
      };

      const spoofedGpuInfo = cfg.disableWebgl ? null : deriveWebGpuAdapterInfo();
      const sanitizedAdapters = new WeakSet();
      const sanitizeGpuAdapter = (adapter) => {
        if (!adapter || typeof adapter !== 'object' || !spoofedGpuInfo) return adapter;
        if (sanitizedAdapters.has(adapter)) return adapter;
        sanitizedAdapters.add(adapter);
        if (typeof RGPUAdapter !== 'undefined' && RGPUAdapter.prototype && adapter instanceof RGPUAdapter) {
          if (RObject.prototype.hasOwnProperty.call(adapter, 'info')) {
            try {
              delete adapter.info;
            } catch {}
          }
          if (RObject.prototype.hasOwnProperty.call(adapter, 'info')) {
            safeDefine(adapter, 'info', () => spoofedGpuInfo);
          }
        } else {
          safeDefine(adapter, 'info', () => spoofedGpuInfo);
        }
        if (
          typeof adapter.requestAdapterInfo === 'function' &&
          RObject.prototype.hasOwnProperty.call(adapter, 'requestAdapterInfo')
        ) {
          const patchedReqInfo = {
            requestAdapterInfo() {
              return RPromise.resolve(spoofedGpuInfo);
            },
          }.requestAdapterInfo;
          markAsNative(patchedReqInfo, 'requestAdapterInfo', 0);
          try {
            adapter.requestAdapterInfo = patchedReqInfo;
          } catch {}
        }
        return adapter;
      };

      if (!cfg.disableWebgl && spoofedGpuInfo && typeof RGPUAdapter !== 'undefined' && RGPUAdapter.prototype) {
        safeDefine(RGPUAdapter.prototype, 'info', () => spoofedGpuInfo, RGPUAdapter);
        if (typeof RGPUAdapter.prototype.requestAdapterInfo === 'function') {
          const protoReqInfo = {
            requestAdapterInfo() {
              if (typeof RGPUAdapter === 'function' && !(this instanceof RGPUAdapter)) {
                return RPromise.reject(makeIllegalInvocation(protoReqInfo));
              }
              return RPromise.resolve(spoofedGpuInfo);
            },
          }.requestAdapterInfo;
          markAsNative(protoReqInfo, 'requestAdapterInfo', 0);
          try {
            RGPUAdapter.prototype.requestAdapterInfo = protoReqInfo;
          } catch {}
        }
      }

      if (!cfg.disableWebgl && spoofedGpuInfo && typeof RGPUDevice !== 'undefined' && RGPUDevice.prototype) {
        safeDefine(RGPUDevice.prototype, 'adapterInfo', () => spoofedGpuInfo, RGPUDevice);
      }

      let gpuPrototypePatched = false;
      if (typeof RGPU !== 'undefined' && RGPU.prototype && typeof RGPU.prototype.requestAdapter === 'function') {
        const origProtoRequestAdapter = RGPU.prototype.requestAdapter;
        const patchedProtoRequestAdapter = cfg.disableWebgl
          ? {
              requestAdapter() {
                if (typeof RGPU === 'function' && !(this instanceof RGPU)) {
                  return RPromise.reject(makeIllegalInvocation(patchedProtoRequestAdapter));
                }
                return RPromise.resolve(null);
              },
            }.requestAdapter
          : {
              requestAdapter(...args) {
                if (typeof RGPU === 'function' && !(this instanceof RGPU)) {
                  return RPromise.reject(makeIllegalInvocation(patchedProtoRequestAdapter));
                }
                return RPromise.resolve(origProtoRequestAdapter.apply(this, args)).then((adapter) =>
                  sanitizeGpuAdapter(adapter),
                );
              },
            }.requestAdapter;
        markAsNative(patchedProtoRequestAdapter, 'requestAdapter', 0);
        try {
          RGPU.prototype.requestAdapter = patchedProtoRequestAdapter;
          gpuPrototypePatched = true;
        } catch {}
      }

      const patchedGpuObjects = new WeakSet();
      const wrapGpuInstance = (gpuObj) => {
        if (!gpuObj || typeof gpuObj !== 'object') return gpuObj;
        if (patchedGpuObjects.has(gpuObj)) return gpuObj;
        patchedGpuObjects.add(gpuObj);
        if (
          typeof gpuObj.requestAdapter === 'function' &&
          (!gpuPrototypePatched || RObject.prototype.hasOwnProperty.call(gpuObj, 'requestAdapter'))
        ) {
          const origInstanceReq = gpuObj.requestAdapter;
          const patchedInstanceReq = cfg.disableWebgl
            ? {
                requestAdapter() {
                  return RPromise.resolve(null);
                },
              }.requestAdapter
            : {
                requestAdapter(...args) {
                  return RPromise.resolve(origInstanceReq.apply(this, args)).then((adapter) =>
                    sanitizeGpuAdapter(adapter),
                  );
                },
              }.requestAdapter;
          markAsNative(patchedInstanceReq, 'requestAdapter', 0);
          try {
            RObject.defineProperty(gpuObj, 'requestAdapter', {
              value: patchedInstanceReq,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        }
        return gpuObj;
      };

      const wrapNavigatorGpuProperty = (targetObj, isProtoTarget = false) => {
        if (!targetObj || !('gpu' in targetObj)) return;
        const desc = RObject.getOwnPropertyDescriptor(targetObj, 'gpu');
        if (!desc) return;
        if (typeof desc.get === 'function') {
          const origGpuGetter = desc.get;
          safeDefine(
            targetObj,
            'gpu',
            function () {
              const rawGpu = origGpuGetter.call(this);
              return wrapGpuInstance(rawGpu);
            },
            isProtoTarget,
          );
        } else if (desc.value && typeof desc.value === 'object') {
          wrapGpuInstance(desc.value);
        }
      };

      if (typeof RNavigator !== 'undefined' && RNavigator.prototype) {
        wrapNavigatorGpuProperty(RNavigator.prototype, true);
      }
      if (typeof RWorkerNavigator !== 'undefined' && RWorkerNavigator.prototype) {
        wrapNavigatorGpuProperty(RWorkerNavigator.prototype, true);
      }
      if (navInstance) {
        if (RObject.prototype.hasOwnProperty.call(navInstance, 'gpu')) {
          wrapNavigatorGpuProperty(navInstance, false);
        } else {
          const navProto = RObject.getPrototypeOf(navInstance);
          if (
            navProto &&
            navProto !== RObject.prototype &&
            RObject.getPrototypeOf(navProto) !== null &&
            (typeof RNavigator === 'undefined' || navProto !== RNavigator.prototype) &&
            (typeof RWorkerNavigator === 'undefined' || navProto !== RWorkerNavigator.prototype)
          ) {
            wrapNavigatorGpuProperty(navProto, true);
          }
        }
      }

      const RDoc = G.document || (win && win.document) || null;
      const origDocCreateElement =
        RDoc && typeof RDoc.createElement === 'function' ? RDoc.createElement : null;
      const RHTMLCanvasElement = G.HTMLCanvasElement;
      const RCanvasRenderingContext2D = G.CanvasRenderingContext2D;
      const ROffscreenCanvas = G.OffscreenCanvas;
      const ROffscreenCanvasRenderingContext2D = G.OffscreenCanvasRenderingContext2D;
      const RWebGLRenderingContext = G.WebGLRenderingContext;
      const RWebGL2RenderingContext = G.WebGL2RenderingContext;

      const origHtmlGetContext =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.getContext === 'function'
          ? RHTMLCanvasElement.prototype.getContext
          : null;
      const origToDataURL =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.toDataURL === 'function'
          ? RHTMLCanvasElement.prototype.toDataURL
          : null;
      const origToBlob =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.toBlob === 'function'
          ? RHTMLCanvasElement.prototype.toBlob
          : null;
      const origTransferToOffscreen =
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        typeof RHTMLCanvasElement.prototype.transferControlToOffscreen === 'function'
          ? RHTMLCanvasElement.prototype.transferControlToOffscreen
          : null;
      const origCtx2dGetImageData =
        typeof RCanvasRenderingContext2D !== 'undefined' &&
        RCanvasRenderingContext2D.prototype &&
        typeof RCanvasRenderingContext2D.prototype.getImageData === 'function'
          ? RCanvasRenderingContext2D.prototype.getImageData
          : null;
      const origCtx2dPutImageData =
        typeof RCanvasRenderingContext2D !== 'undefined' &&
        RCanvasRenderingContext2D.prototype &&
        typeof RCanvasRenderingContext2D.prototype.putImageData === 'function'
          ? RCanvasRenderingContext2D.prototype.putImageData
          : null;
      const origCtx2dDrawImage =
        typeof RCanvasRenderingContext2D !== 'undefined' &&
        RCanvasRenderingContext2D.prototype &&
        typeof RCanvasRenderingContext2D.prototype.drawImage === 'function'
          ? RCanvasRenderingContext2D.prototype.drawImage
          : null;

      const OrigOffscreenCanvas = typeof ROffscreenCanvas === 'function' ? ROffscreenCanvas : null;
      const origOffscreenGetContext =
        typeof ROffscreenCanvas !== 'undefined' &&
        ROffscreenCanvas.prototype &&
        typeof ROffscreenCanvas.prototype.getContext === 'function'
          ? ROffscreenCanvas.prototype.getContext
          : null;
      const origOffscreenConvertToBlob =
        typeof ROffscreenCanvas !== 'undefined' &&
        ROffscreenCanvas.prototype &&
        typeof ROffscreenCanvas.prototype.convertToBlob === 'function'
          ? ROffscreenCanvas.prototype.convertToBlob
          : null;
      const origOffscreenCtx2dGetImageData =
        typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
        ROffscreenCanvasRenderingContext2D.prototype &&
        typeof ROffscreenCanvasRenderingContext2D.prototype.getImageData === 'function'
          ? ROffscreenCanvasRenderingContext2D.prototype.getImageData
          : null;
      const origOffscreenCtx2dPutImageData =
        typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
        ROffscreenCanvasRenderingContext2D.prototype &&
        typeof ROffscreenCanvasRenderingContext2D.prototype.putImageData === 'function'
          ? ROffscreenCanvasRenderingContext2D.prototype.putImageData
          : null;
      const origOffscreenCtx2dDrawImage =
        typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
        ROffscreenCanvasRenderingContext2D.prototype &&
        typeof ROffscreenCanvasRenderingContext2D.prototype.drawImage === 'function'
          ? ROffscreenCanvasRenderingContext2D.prototype.drawImage
          : null;

      const canvas2dContexts = new WeakMap();
      const canvasContextTypes = new WeakMap();
      const transferredOffscreenMap = new WeakMap();
      const offscreenToOwnerCanvas = new WeakMap();

      const recordCanvasContext = (canvasObj, rawType, ctx) => {
        if (!canvasObj || !ctx) return;
        const normType = normalizeCanvasContextType(rawType);
        if (!normType) return;
        if (!canvasContextTypes.has(canvasObj)) {
          canvasContextTypes.set(canvasObj, normType);
        }
        const ownerHtmlCanvas = offscreenToOwnerCanvas.get(canvasObj);
        if (ownerHtmlCanvas && !canvasContextTypes.has(ownerHtmlCanvas)) {
          canvasContextTypes.set(ownerHtmlCanvas, normType);
        }
        if (normType === '2d') {
          canvas2dContexts.set(canvasObj, ctx);
        }
      };

      const resolveCanvasContextType = (canvasObj) => {
        if (!canvasObj || typeof canvasObj !== 'object') return null;
        const direct = canvasContextTypes.get(canvasObj);
        if (direct) return direct;
        const linkedOffscreen = transferredOffscreenMap.get(canvasObj);
        if (linkedOffscreen) {
          return canvasContextTypes.get(linkedOffscreen) || null;
        }
        return null;
      };

      const shouldFlipYForCanvas = (canvasObj) => {
        const ctxType = resolveCanvasContextType(canvasObj);
        return ctxType === 'webgl' || ctxType === 'webgl2';
      };

      const shouldTrackCanvasContexts = !cfg.blockCanvasReadback && cfg.noiseSeed > 0;
      if (cfg.disableWebgl || shouldTrackCanvasContexts) {
        if (typeof RHTMLCanvasElement !== 'undefined' && RHTMLCanvasElement.prototype && origHtmlGetContext) {
          const patchedHtmlGetContext = {
            getContext(type, ...rest) {
              if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
                if (typeof RHTMLCanvasElement === 'function' && !(this instanceof RHTMLCanvasElement)) {
                  throw makeIllegalInvocation(patchedHtmlGetContext);
                }
                return null;
              }
              const ctx = origHtmlGetContext.call(this, type, ...rest);
              if (shouldTrackCanvasContexts && ctx) {
                recordCanvasContext(this, type, ctx);
              }
              return ctx;
            },
          }.getContext;
          markAsNative(patchedHtmlGetContext, 'getContext', 1);
          RHTMLCanvasElement.prototype.getContext = patchedHtmlGetContext;
        }

        if (typeof ROffscreenCanvas !== 'undefined' && ROffscreenCanvas.prototype && origOffscreenGetContext) {
          const patchedOffscreenGetContext = {
            getContext(type, ...rest) {
              if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
                if (typeof ROffscreenCanvas === 'function' && !(this instanceof ROffscreenCanvas)) {
                  throw makeIllegalInvocation(patchedOffscreenGetContext);
                }
                return null;
              }
              const ctx = origOffscreenGetContext.call(this, type, ...rest);
              if (shouldTrackCanvasContexts && ctx) {
                recordCanvasContext(this, type, ctx);
              }
              return ctx;
            },
          }.getContext;
          markAsNative(patchedOffscreenGetContext, 'getContext', 1);
          ROffscreenCanvas.prototype.getContext = patchedOffscreenGetContext;
        }
      }

      if (
        shouldTrackCanvasContexts &&
        typeof RHTMLCanvasElement !== 'undefined' &&
        RHTMLCanvasElement.prototype &&
        origTransferToOffscreen
      ) {
        const patchedTransferToOffscreen = {
          transferControlToOffscreen(...args) {
            const offscreen = Reflect.apply(origTransferToOffscreen, this, args);
            if (offscreen && typeof offscreen === 'object') {
              transferredOffscreenMap.set(this, offscreen);
              offscreenToOwnerCanvas.set(offscreen, this);
              const existingType = canvasContextTypes.get(this);
              if (existingType && !canvasContextTypes.has(offscreen)) {
                canvasContextTypes.set(offscreen, existingType);
              }
            }
            return offscreen;
          },
        }.transferControlToOffscreen;
        markAsNative(patchedTransferToOffscreen, 'transferControlToOffscreen', 0);
        RHTMLCanvasElement.prototype.transferControlToOffscreen = patchedTransferToOffscreen;
      }

      if (!cfg.disableWebgl && cfg.webglVendor && cfg.webglRenderer) {
        const isSwiftShaderWebgl = /swiftshader/i.test(cfg.webglRenderer);
        const RInt32Array = G.Int32Array || Int32Array;
        const wrapWebglGetParameter = (ctor) => {
          if (!ctor || !ctor.prototype || typeof ctor.prototype.getParameter !== 'function') return;
          const origGetParameter = ctor.prototype.getParameter;
          const patchedGetParameter = {
            getParameter(...args) {
              const nativeVal = Reflect.apply(origGetParameter, this, args);
              const pname = args[0];
              if (pname === 0x9245 && nativeVal !== null && nativeVal !== undefined) {
                return cfg.webglVendor;
              }
              if (pname === 0x9246 && nativeVal !== null && nativeVal !== undefined) {
                return cfg.webglRenderer;
              }
              if (isSwiftShaderWebgl && nativeVal !== null && nativeVal !== undefined) {
                if (
                  (pname === 0x0d33 ||
                    pname === 0x851c ||
                    pname === 0x84e8 ||
                    pname === 0x8073) &&
                  typeof nativeVal === 'number'
                ) {
                  return Math.min(nativeVal, 8192);
                }
                if (pname === 0x0d3a) {
                  if (RArrayBuffer.isView(nativeVal) && typeof nativeVal.length === 'number') {
                    const clamped = new RInt32Array(nativeVal.length);
                    for (let i = 0; i < nativeVal.length; i += 1) {
                      clamped[i] = Math.min(nativeVal[i], 8192);
                    }
                    return clamped;
                  }
                  if (Array.isArray(nativeVal)) {
                    return nativeVal.map((v) => (typeof v === 'number' ? Math.min(v, 8192) : v));
                  }
                  if (typeof nativeVal === 'number') {
                    return Math.min(nativeVal, 8192);
                  }
                }
              }
              return nativeVal;
            },
          }.getParameter;
          markAsNative(patchedGetParameter, 'getParameter', 1);
          ctor.prototype.getParameter = patchedGetParameter;

          if (isSwiftShaderWebgl) {
            if (typeof ctor.prototype.getSupportedExtensions === 'function') {
              const origGetSupportedExts = ctor.prototype.getSupportedExtensions;
              const patchedGetSupportedExts = {
                getSupportedExtensions(...args) {
                  const exts = Reflect.apply(origGetSupportedExts, this, args);
                  if (Array.isArray(exts)) {
                    return exts.filter((ext) => ext !== 'WEBGL_provoking_vertex');
                  }
                  return exts;
                },
              }.getSupportedExtensions;
              markAsNative(patchedGetSupportedExts, 'getSupportedExtensions', 0);
              ctor.prototype.getSupportedExtensions = patchedGetSupportedExts;
            }
            if (typeof ctor.prototype.getExtension === 'function') {
              const origGetExt = ctor.prototype.getExtension;
              const patchedGetExt = {
                getExtension(...args) {
                  if (
                    typeof args[0] === 'string' &&
                    args[0].toLowerCase() === 'webgl_provoking_vertex'
                  ) {
                    return null;
                  }
                  return Reflect.apply(origGetExt, this, args);
                },
              }.getExtension;
              markAsNative(patchedGetExt, 'getExtension', 1);
              ctor.prototype.getExtension = patchedGetExt;
            }
          }
        };
        wrapWebglGetParameter(
          typeof RWebGLRenderingContext !== 'undefined' ? RWebGLRenderingContext : null,
        );
        wrapWebglGetParameter(
          typeof RWebGL2RenderingContext !== 'undefined' ? RWebGL2RenderingContext : null,
        );
      }

      const lastPboReadParams = new WeakMap();
      const viewTagOf = Function.prototype.call.bind(RObject.prototype.toString);
      const isDataViewObj = (v) =>
        Boolean(v && RArrayBuffer.isView(v) && viewTagOf(v) === '[object DataView]');
      const perturbWebglPixelView = (pixels, dstOffset, ox, oy, w, h, fmt, maxElemCount) => {
        if (
          !pixels ||
          !RArrayBuffer.isView(pixels) ||
          isDataViewObj(pixels) ||
          typeof pixels.length !== 'number' ||
          pixels.length === 0 ||
          !cfg.noiseSeed
        ) {
          return;
        }
        const safeOffset = Math.max(0, dstOffset | 0);
        const totalAvail = pixels.length - safeOffset;
        const avail =
          typeof maxElemCount === 'number' && maxElemCount > 0
            ? Math.min(totalAvail, maxElemCount | 0)
            : totalAvail;
        if (avail <= 0 || fmt === 0x1906) return;
        const channels =
          fmt === 0x1908
            ? 4
            : fmt === 0x1907
              ? 3
              : avail >= w * h * 4
                ? 4
                : avail >= w * h * 3
                  ? 3
                  : avail % 4 === 0 && avail >= 4
                    ? 4
                    : avail >= 3
                      ? 3
                      : 0;
        if (channels < 3) return;
        const pTag = viewTagOf(pixels);
        const isFloat = pTag === '[object Float32Array]' || pTag === '[object Float64Array]';
        const maxPixels = Math.min(w * h, Math.floor(avail / channels));
        const maxRows = w > 0 ? Math.min(h, Math.floor(maxPixels / w)) : 0;
        if (w <= 0 || maxRows <= 0 || maxPixels < 2) return;

        const seedInt = (cfg.noiseSeed >>> 0) || 0x9e3779b9;
        const rowStride = w * channels;
        const differsFrom = (baseA, baseB) => {
          for (let c = 0; c < channels; c += 1) {
            if (pixels[baseA + c] !== pixels[baseB + c]) return true;
          }
          return false;
        };
        const isEdgePixel = (x, y, base) => {
          if (x + 1 < w && differsFrom(base, base + channels)) return true;
          if (x > 0 && differsFrom(base, base - channels)) return true;
          if (y + 1 < maxRows && differsFrom(base, base + rowStride)) return true;
          if (y > 0 && differsFrom(base, base - rowStride)) return true;
          return false;
        };

        const step = maxPixels > 262144 ? Math.max(1, Math.floor(maxPixels / 65536)) : 1;
        const targetBases = [];
        const targetHashes = [];
        for (let y = 0; y < maxRows; y += 1) {
          const gy = (oy + y) | 0;
          const rowBase = y * w;
          for (let x = 0; x < w; x += step) {
            const pIdx = rowBase + x;
            if (pIdx >= maxPixels) break;
            const base = safeOffset + pIdx * channels;
            if (channels === 4 && pixels[base + 3] === 0) continue;
            const hv = hashEdgeCoordWithSeed((ox + x) | 0, gy, seedInt);
            if ((hv & 7) !== 0) continue;
            if (isEdgePixel(x, y, base)) {
              targetBases.push(base);
              targetHashes.push(hv);
            }
          }
        }

        if (targetBases.length === 0) {
          const fallbackBases = [];
          const fallbackHashes = [];
          for (let y = 0; y < maxRows && fallbackBases.length < 16; y += 1) {
            const gy = (oy + y) | 0;
            const rowBase = y * w;
            for (let x = 0; x < w && fallbackBases.length < 16; x += 1) {
              const pIdx = rowBase + x;
              if (pIdx >= maxPixels) break;
              const base = safeOffset + pIdx * channels;
              if (channels === 4 && pixels[base + 3] === 0) continue;
              if (isEdgePixel(x, y, base)) {
                fallbackBases.push(base);
                fallbackHashes.push(hashEdgeCoordWithSeed((ox + x) | 0, gy, seedInt));
              }
            }
          }
          if (fallbackBases.length > 0) {
            const pickCount = Math.min(4, fallbackBases.length);
            const start = hashEdgeCoordWithSeed(w, maxRows, seedInt) % fallbackBases.length;
            for (let i = 0; i < pickCount; i += 1) {
              const k = (start + i) % fallbackBases.length;
              targetBases.push(fallbackBases[k]);
              targetHashes.push(fallbackHashes[k]);
            }
          }
        }

        for (let i = 0; i < targetBases.length; i += 1) {
          const base = targetBases[i];
          const hv = targetHashes[i];
          const ch = (hv >>> 3) % 3;
          const sign = ((hv >>> 5) & 1) === 0 ? 1 : -1;
          const idx = base + ch;
          if (isFloat) {
            pixels[idx] = pixels[idx] + sign * 1e-6;
          } else {
            const cur = pixels[idx];
            pixels[idx] = cur >= 255 ? 254 : cur <= 0 ? 1 : cur + sign;
          }
        }
      };

      const wrapWebglReadPixels = (ctor) => {
        if (!ctor || !ctor.prototype || typeof ctor.prototype.readPixels !== 'function') return;
        const origReadPixels = ctor.prototype.readPixels;
        const patchedReadPixels = cfg.blockCanvasReadback
          ? {
              readPixels(...args) {
                const pixels = args[6];
                if (pixels && RArrayBuffer.isView(pixels) && typeof pixels.fill === 'function') {
                  const dstOffset =
                    args.length >= 8 && typeof args[7] === 'number' ? Math.max(0, args[7] | 0) : 0;
                  pixels.fill(0, dstOffset);
                }
              },
            }.readPixels
          : {
              readPixels(...args) {
                const ret = Reflect.apply(origReadPixels, this, args);
                if (cfg.noiseSeed <= 0) return ret;
                const ox = args[0] | 0;
                const oy = args[1] | 0;
                const w = Math.max(1, args[2] | 0);
                const h = Math.max(1, args[3] | 0);
                const fmt = args[4] | 0;
                const pixels = args[6];
                if (typeof pixels === 'number') {
                  if (this && typeof this === 'object') {
                    lastPboReadParams.set(this, { ox, oy, w, h, fmt });
                  }
                  return ret;
                }
                const dstOffset =
                  args.length >= 8 && typeof args[7] === 'number' ? Math.max(0, args[7] | 0) : 0;
                perturbWebglPixelView(pixels, dstOffset, ox, oy, w, h, fmt, 0);
                return ret;
              },
            }.readPixels;
        markAsNative(patchedReadPixels, 'readPixels', 7);
        ctor.prototype.readPixels = patchedReadPixels;
      };

      const wrapWebgl2GetBufferSubData = (ctor) => {
        if (!ctor || !ctor.prototype || typeof ctor.prototype.getBufferSubData !== 'function') return;
        const origGetBufferSubData = ctor.prototype.getBufferSubData;
        const patchedGetBufferSubData = {
          getBufferSubData(...args) {
            const target = args[0] | 0;
            if (target !== 0x88eb) {
              return Reflect.apply(origGetBufferSubData, this, args);
            }
            if (cfg.blockCanvasReadback) {
              const dstData = args[2];
              if (dstData && RArrayBuffer.isView(dstData)) {
                if (isDataViewObj(dstData)) {
                  new RUint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength).fill(0);
                } else if (typeof dstData.fill === 'function') {
                  const dstOffset =
                    args.length >= 4 && typeof args[3] === 'number' ? Math.max(0, args[3] >>> 0) : 0;
                  const reqLen =
                    args.length >= 5 && typeof args[4] === 'number' && args[4] >>> 0 > 0
                      ? args[4] >>> 0
                      : dstData.length - dstOffset;
                  const end = Math.min(dstData.length, dstOffset + Math.max(0, reqLen));
                  if (dstOffset < end) {
                    dstData.fill(0, dstOffset, end);
                  }
                }
              }
              return;
            }
            const ret = Reflect.apply(origGetBufferSubData, this, args);
            if (cfg.noiseSeed <= 0) return ret;
            const dstData = args[2];
            if (!dstData || !RArrayBuffer.isView(dstData)) return ret;
            const dstOffset =
              args.length >= 4 && typeof args[3] === 'number' ? Math.max(0, args[3] >>> 0) : 0;
            const reqLen =
              args.length >= 5 && typeof args[4] === 'number' && args[4] >>> 0 > 0
                ? args[4] >>> 0
                : 0;
            const pboMeta = this && typeof this === 'object' ? lastPboReadParams.get(this) : null;
            if (isDataViewObj(dstData)) {
              const byteView = new RUint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength);
              const fallbackPixels = Math.max(1, byteView.length >>> 2);
              perturbWebglPixelView(
                byteView,
                0,
                pboMeta ? pboMeta.ox : 0,
                pboMeta ? pboMeta.oy : 0,
                pboMeta ? pboMeta.w : fallbackPixels,
                pboMeta ? pboMeta.h : 1,
                pboMeta ? pboMeta.fmt : 0x1908,
                0,
              );
            } else {
              const availElems =
                reqLen > 0
                  ? Math.min(dstData.length - dstOffset, reqLen)
                  : dstData.length - dstOffset;
              const fallbackPixels = Math.max(1, Math.floor(Math.max(0, availElems) / 4));
              perturbWebglPixelView(
                dstData,
                dstOffset,
                pboMeta ? pboMeta.ox : 0,
                pboMeta ? pboMeta.oy : 0,
                pboMeta ? pboMeta.w : fallbackPixels,
                pboMeta ? pboMeta.h : 1,
                pboMeta ? pboMeta.fmt : 0x1908,
                reqLen,
              );
            }
            return ret;
          },
        }.getBufferSubData;
        markAsNative(patchedGetBufferSubData, 'getBufferSubData', 3);
        ctor.prototype.getBufferSubData = patchedGetBufferSubData;
      };

      if (cfg.blockCanvasReadback || cfg.noiseSeed > 0) {
        wrapWebglReadPixels(
          typeof RWebGLRenderingContext !== 'undefined' ? RWebGLRenderingContext : null,
        );
        wrapWebglReadPixels(
          typeof RWebGL2RenderingContext !== 'undefined' ? RWebGL2RenderingContext : null,
        );
        wrapWebgl2GetBufferSubData(
          typeof RWebGL2RenderingContext !== 'undefined' ? RWebGL2RenderingContext : null,
        );
      }

      const clonePerturbedHtmlCanvas = (srcCanvas) => {
        if (
          !srcCanvas ||
          !origDocCreateElement ||
          !origHtmlGetContext ||
          !origCtx2dGetImageData ||
          !origCtx2dPutImageData ||
          !RDoc
        ) {
          return null;
        }
        const w = srcCanvas.width | 0;
        const h = srcCanvas.height | 0;
        if (w <= 0 || h <= 0) return null;
        const scratch = origDocCreateElement.call(RDoc, 'canvas');
        if (!scratch) return null;
        scratch.width = w;
        scratch.height = h;
        const scratchCtx = origHtmlGetContext.call(scratch, '2d');
        if (!scratchCtx) return null;
        const knownSrcCtx = canvas2dContexts.get(srcCanvas);
        let imgData = null;
        if (knownSrcCtx) {
          imgData = origCtx2dGetImageData.call(knownSrcCtx, 0, 0, w, h);
        } else if (origCtx2dDrawImage) {
          origCtx2dDrawImage.call(scratchCtx, srcCanvas, 0, 0);
          imgData = origCtx2dGetImageData.call(scratchCtx, 0, 0, w, h);
        }
        if (!imgData || !imgData.data) return null;
        perturbImageDataAtOrigin(
          imgData.data,
          w,
          h,
          0,
          0,
          cfg.noiseSeed,
          shouldFlipYForCanvas(srcCanvas),
        );
        origCtx2dPutImageData.call(scratchCtx, imgData, 0, 0);
        return scratch;
      };

      const getOffscreenImgFn = origOffscreenCtx2dGetImageData || origCtx2dGetImageData;
      const putOffscreenImgFn = origOffscreenCtx2dPutImageData || origCtx2dPutImageData;
      const drawOffscreenImgFn = origOffscreenCtx2dDrawImage || origCtx2dDrawImage;
      const clonePerturbedOffscreen = (srcOffscreen) => {
        if (
          !srcOffscreen ||
          !OrigOffscreenCanvas ||
          !origOffscreenGetContext ||
          !getOffscreenImgFn ||
          !putOffscreenImgFn
        ) {
          return null;
        }
        const w = srcOffscreen.width | 0;
        const h = srcOffscreen.height | 0;
        if (w <= 0 || h <= 0) return null;
        const scratch = new OrigOffscreenCanvas(w, h);
        const scratchCtx = origOffscreenGetContext.call(scratch, '2d');
        if (!scratchCtx) return null;
        const knownSrcCtx = canvas2dContexts.get(srcOffscreen);
        let imgData = null;
        if (knownSrcCtx) {
          imgData = getOffscreenImgFn.call(knownSrcCtx, 0, 0, w, h);
        } else if (drawOffscreenImgFn) {
          drawOffscreenImgFn.call(scratchCtx, srcOffscreen, 0, 0);
          imgData = getOffscreenImgFn.call(scratchCtx, 0, 0, w, h);
        }
        if (!imgData || !imgData.data) return null;
        perturbImageDataAtOrigin(
          imgData.data,
          w,
          h,
          0,
          0,
          cfg.noiseSeed,
          shouldFlipYForCanvas(srcOffscreen),
        );
        putOffscreenImgFn.call(scratchCtx, imgData, 0, 0);
        return scratch;
      };

      if (cfg.blockCanvasReadback) {
        if (typeof RHTMLCanvasElement !== 'undefined' && RHTMLCanvasElement.prototype) {
          const blockedToDataURL = {
            toDataURL() {
              throw makeReadbackError(TAINTED_TODATAURL_MSG, blockedToDataURL);
            },
          }.toDataURL;
          const blockedToBlob = {
            toBlob() {
              throw makeReadbackError(TAINTED_TOBLOB_MSG, blockedToBlob);
            },
          }.toBlob;
          markAsNative(blockedToDataURL, 'toDataURL', 0);
          markAsNative(blockedToBlob, 'toBlob', 1);
          RHTMLCanvasElement.prototype.toDataURL = blockedToDataURL;
          RHTMLCanvasElement.prototype.toBlob = blockedToBlob;
        }

        if (typeof RCanvasRenderingContext2D !== 'undefined' && RCanvasRenderingContext2D.prototype) {
          const blockedGetImageData = {
            getImageData() {
              throw makeReadbackError(TAINTED_GETIMAGEDATA_2D_MSG, blockedGetImageData);
            },
          }.getImageData;
          markAsNative(blockedGetImageData, 'getImageData', 4);
          RCanvasRenderingContext2D.prototype.getImageData = blockedGetImageData;
        }

        if (
          typeof ROffscreenCanvasRenderingContext2D !== 'undefined' &&
          ROffscreenCanvasRenderingContext2D.prototype
        ) {
          const blockedOffscreenGetImageData = {
            getImageData() {
              throw makeReadbackError(
                TAINTED_GETIMAGEDATA_OFFSCREEN_MSG,
                blockedOffscreenGetImageData,
              );
            },
          }.getImageData;
          markAsNative(blockedOffscreenGetImageData, 'getImageData', 4);
          ROffscreenCanvasRenderingContext2D.prototype.getImageData = blockedOffscreenGetImageData;
        }

        if (typeof ROffscreenCanvas !== 'undefined' && ROffscreenCanvas.prototype) {
          const blockedConvertToBlob = {
            convertToBlob() {
              return RPromise.reject(
                makeReadbackError(TAINTED_CONVERTTOBLOB_MSG, blockedConvertToBlob),
              );
            },
          }.convertToBlob;
          markAsNative(blockedConvertToBlob, 'convertToBlob', 0);
          ROffscreenCanvas.prototype.convertToBlob = blockedConvertToBlob;
        }
      } else if (cfg.noiseSeed > 0) {
        const wrap2dGetImageData = (ctor, origGetImg) => {
          if (!ctor || !ctor.prototype || typeof origGetImg !== 'function') return;
          const patchedGetImageData = {
            getImageData(sx, sy, sw, sh, ...rest) {
              const imageData =
                rest.length > 0
                  ? origGetImg.call(this, sx, sy, sw, sh, ...rest)
                  : origGetImg.call(this, sx, sy, sw, sh);
              if (imageData && imageData.data && imageData.data.length >= 4) {
                const w =
                  (imageData.width | 0) > 0 ? (imageData.width | 0) : Math.abs(sw | 0);
                const h =
                  (imageData.height | 0) > 0 ? (imageData.height | 0) : Math.abs(sh | 0);
                const ox = (sw | 0) < 0 ? ((sx | 0) + (sw | 0)) : (sx | 0);
                const oy = (sh | 0) < 0 ? ((sy | 0) + (sh | 0)) : (sy | 0);
                perturbImageDataAtOrigin(imageData.data, w, h, ox, oy, cfg.noiseSeed, false);
              }
              return imageData;
            },
          }.getImageData;
          markAsNative(patchedGetImageData, 'getImageData', 4);
          ctor.prototype.getImageData = patchedGetImageData;
        };

        wrap2dGetImageData(
          typeof RCanvasRenderingContext2D !== 'undefined' ? RCanvasRenderingContext2D : null,
          origCtx2dGetImageData,
        );
        wrap2dGetImageData(
          typeof ROffscreenCanvasRenderingContext2D !== 'undefined'
            ? ROffscreenCanvasRenderingContext2D
            : null,
          origOffscreenCtx2dGetImageData,
        );

        if (typeof RHTMLCanvasElement !== 'undefined' && RHTMLCanvasElement.prototype) {
          if (origToDataURL) {
            const patchedToDataURL = {
              toDataURL(...args) {
                try {
                  const scratch = clonePerturbedHtmlCanvas(this);
                  if (scratch) {
                    return origToDataURL.apply(scratch, args);
                  }
                } catch {}
                return origToDataURL.apply(this, args);
              },
            }.toDataURL;
            markAsNative(patchedToDataURL, 'toDataURL', 0);
            RHTMLCanvasElement.prototype.toDataURL = patchedToDataURL;
          }
          if (origToBlob) {
            const patchedToBlob = {
              toBlob(...args) {
                try {
                  const scratch = clonePerturbedHtmlCanvas(this);
                  if (scratch) {
                    return origToBlob.apply(scratch, args);
                  }
                } catch {}
                return origToBlob.apply(this, args);
              },
            }.toBlob;
            markAsNative(patchedToBlob, 'toBlob', 1);
            RHTMLCanvasElement.prototype.toBlob = patchedToBlob;
          }
        }

        if (
          typeof ROffscreenCanvas !== 'undefined' &&
          ROffscreenCanvas.prototype &&
          origOffscreenConvertToBlob
        ) {
          const patchedConvertToBlob = {
            convertToBlob(...args) {
              try {
                const scratch = clonePerturbedOffscreen(this);
                if (scratch) {
                  return origOffscreenConvertToBlob.apply(scratch, args);
                }
              } catch {}
              return origOffscreenConvertToBlob.apply(this, args);
            },
          }.convertToBlob;
          markAsNative(patchedConvertToBlob, 'convertToBlob', 0);
          ROffscreenCanvas.prototype.convertToBlob = patchedConvertToBlob;
        }
      }

      const RImageBitmap = G.ImageBitmap;
      const RGPUQueue = G.GPUQueue;
      const perturbedImageBitmaps = new WeakSet();

      const isHtmlCanvasSource = (src) => {
        if (!src || typeof src !== 'object') return false;
        if (typeof RHTMLCanvasElement === 'function' && src instanceof RHTMLCanvasElement) {
          return true;
        }
        const tag = viewTagOf(src);
        if (tag === '[object HTMLCanvasElement]') return true;
        return typeof src.nodeName === 'string' && src.nodeName.toUpperCase() === 'CANVAS';
      };

      const isOffscreenCanvasSource = (src) => {
        if (!src || typeof src !== 'object') return false;
        if (typeof ROffscreenCanvas === 'function' && src instanceof ROffscreenCanvas) {
          return true;
        }
        return viewTagOf(src) === '[object OffscreenCanvas]';
      };

      const isImageBitmapSource = (src) => {
        if (!src || typeof src !== 'object') return false;
        if (typeof RImageBitmap === 'function' && src instanceof RImageBitmap) {
          return true;
        }
        return viewTagOf(src) === '[object ImageBitmap]';
      };

      const extractCanvasSourceInfo = (src) => {
        if (!src || typeof src !== 'object') return null;
        if (isHtmlCanvasSource(src)) {
          return { kind: 'html', canvas: src };
        }
        if (isOffscreenCanvasSource(src)) {
          return { kind: 'offscreen', canvas: src };
        }
        const isCtx2d =
          (typeof RCanvasRenderingContext2D === 'function' &&
            src instanceof RCanvasRenderingContext2D) ||
          viewTagOf(src) === '[object CanvasRenderingContext2D]';
        const isOffCtx2d =
          !isCtx2d &&
          ((typeof ROffscreenCanvasRenderingContext2D === 'function' &&
            src instanceof ROffscreenCanvasRenderingContext2D) ||
            viewTagOf(src) === '[object OffscreenCanvasRenderingContext2D]');
        if (isCtx2d || isOffCtx2d) {
          try {
            const backing = src.canvas;
            if (isHtmlCanvasSource(backing)) {
              return { kind: 'html', canvas: backing };
            }
            if (isOffscreenCanvasSource(backing)) {
              return { kind: 'offscreen', canvas: backing };
            }
          } catch {}
        }
        return null;
      };

      const clonePerturbedImageBitmap = (bmp) => {
        if (!bmp || perturbedImageBitmaps.has(bmp)) return null;
        const w = bmp.width | 0;
        const h = bmp.height | 0;
        if (w <= 0 || h <= 0) return null;
        if (
          OrigOffscreenCanvas &&
          origOffscreenGetContext &&
          drawOffscreenImgFn &&
          getOffscreenImgFn &&
          putOffscreenImgFn
        ) {
          try {
            const scratch = new OrigOffscreenCanvas(w, h);
            const scratchCtx = origOffscreenGetContext.call(scratch, '2d');
            if (scratchCtx) {
              drawOffscreenImgFn.call(scratchCtx, bmp, 0, 0);
              const imgData = getOffscreenImgFn.call(scratchCtx, 0, 0, w, h);
              if (imgData && imgData.data) {
                perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, false);
                putOffscreenImgFn.call(scratchCtx, imgData, 0, 0);
                return scratch;
              }
            }
          } catch {}
        }
        if (
          origDocCreateElement &&
          origHtmlGetContext &&
          origCtx2dDrawImage &&
          origCtx2dGetImageData &&
          origCtx2dPutImageData &&
          RDoc
        ) {
          try {
            const scratch = origDocCreateElement.call(RDoc, 'canvas');
            if (scratch) {
              scratch.width = w;
              scratch.height = h;
              const scratchCtx = origHtmlGetContext.call(scratch, '2d');
              if (scratchCtx) {
                origCtx2dDrawImage.call(scratchCtx, bmp, 0, 0);
                const imgData = origCtx2dGetImageData.call(scratchCtx, 0, 0, w, h);
                if (imgData && imgData.data) {
                  perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, false);
                  origCtx2dPutImageData.call(scratchCtx, imgData, 0, 0);
                  return scratch;
                }
              }
            }
          } catch {}
        }
        return null;
      };

      const origCreateImageBitmap =
        typeof G.createImageBitmap === 'function'
          ? G.createImageBitmap
          : win && typeof win.createImageBitmap === 'function'
            ? win.createImageBitmap
            : null;
      if (origCreateImageBitmap && (cfg.blockCanvasReadback || cfg.noiseSeed > 0)) {
        const patchedCreateImageBitmap = {
          createImageBitmap(...args) {
            const src = args[0];
            const canvasInfo = extractCanvasSourceInfo(src);
            if (canvasInfo) {
              if (cfg.blockCanvasReadback) {
                return RPromise.reject(
                  makeReadbackError(TAINTED_CREATEIMAGEBITMAP_MSG, patchedCreateImageBitmap),
                );
              }
              if (cfg.noiseSeed > 0) {
                let cloned = null;
                try {
                  cloned =
                    canvasInfo.kind === 'html'
                      ? clonePerturbedHtmlCanvas(canvasInfo.canvas)
                      : clonePerturbedOffscreen(canvasInfo.canvas);
                } catch {}
                const nextArgs = args.slice();
                nextArgs[0] = cloned || canvasInfo.canvas;
                return RPromise.resolve(
                  Reflect.apply(origCreateImageBitmap, this, nextArgs),
                ).then((bmp) => {
                  if (cloned && bmp && (typeof bmp === 'object' || typeof bmp === 'function')) {
                    perturbedImageBitmaps.add(bmp);
                  }
                  return bmp;
                });
              }
            } else if (cfg.noiseSeed > 0 && isImageBitmapSource(src)) {
              if (perturbedImageBitmaps.has(src)) {
                return RPromise.resolve(Reflect.apply(origCreateImageBitmap, this, args)).then(
                  (bmp) => {
                    if (bmp && (typeof bmp === 'object' || typeof bmp === 'function')) {
                      perturbedImageBitmaps.add(bmp);
                    }
                    return bmp;
                  },
                );
              }
              const clonedBmp = clonePerturbedImageBitmap(src);
              if (clonedBmp) {
                const nextArgs = args.slice();
                nextArgs[0] = clonedBmp;
                return RPromise.resolve(
                  Reflect.apply(origCreateImageBitmap, this, nextArgs),
                ).then((bmp) => {
                  if (bmp && (typeof bmp === 'object' || typeof bmp === 'function')) {
                    perturbedImageBitmaps.add(bmp);
                  }
                  return bmp;
                });
              }
            }
            return Reflect.apply(origCreateImageBitmap, this, args);
          },
        }.createImageBitmap;
        markAsNative(patchedCreateImageBitmap, 'createImageBitmap', 1);
        try {
          RObject.defineProperty(G, 'createImageBitmap', {
            value: patchedCreateImageBitmap,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        } catch {}
        if (win && win !== G && 'createImageBitmap' in win) {
          try {
            RObject.defineProperty(win, 'createImageBitmap', {
              value: patchedCreateImageBitmap,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
        }
      }

      if (
        typeof RGPUQueue !== 'undefined' &&
        RGPUQueue.prototype &&
        typeof RGPUQueue.prototype.copyExternalImageToTexture === 'function' &&
        (cfg.blockCanvasReadback || cfg.noiseSeed > 0)
      ) {
        const origCopyExternal = RGPUQueue.prototype.copyExternalImageToTexture;
        const patchedCopyExternal = {
          copyExternalImageToTexture(...args) {
            const srcSpec = args[0];
            if (srcSpec && typeof srcSpec === 'object') {
              const rawSrc = srcSpec.source;
              const canvasInfo = extractCanvasSourceInfo(rawSrc);
              if (canvasInfo) {
                if (cfg.blockCanvasReadback) {
                  throw makeReadbackError(TAINTED_WEBGPU_COPY_MSG, patchedCopyExternal);
                }
                if (cfg.noiseSeed > 0) {
                  let cloned = null;
                  try {
                    cloned =
                      canvasInfo.kind === 'html'
                        ? clonePerturbedHtmlCanvas(canvasInfo.canvas)
                        : clonePerturbedOffscreen(canvasInfo.canvas);
                  } catch {}
                  if (cloned) {
                    const nextArgs = args.slice();
                    nextArgs[0] = RObject.assign({}, srcSpec, { source: cloned });
                    try {
                      return Reflect.apply(origCopyExternal, this, nextArgs);
                    } catch (err) {
                      throw scrubStack(err, patchedCopyExternal);
                    }
                  }
                }
              } else if (
                cfg.noiseSeed > 0 &&
                isImageBitmapSource(rawSrc) &&
                !perturbedImageBitmaps.has(rawSrc)
              ) {
                const clonedBmp = clonePerturbedImageBitmap(rawSrc);
                if (clonedBmp) {
                  const nextArgs = args.slice();
                  nextArgs[0] = RObject.assign({}, srcSpec, { source: clonedBmp });
                  try {
                    return Reflect.apply(origCopyExternal, this, nextArgs);
                  } catch (err) {
                    throw scrubStack(err, patchedCopyExternal);
                  }
                }
              }
            }
            try {
              return Reflect.apply(origCopyExternal, this, args);
            } catch (err) {
              throw scrubStack(err, patchedCopyExternal);
            }
          },
        }.copyExternalImageToTexture;
        markAsNative(patchedCopyExternal, 'copyExternalImageToTexture', 3);
        try {
          RGPUQueue.prototype.copyExternalImageToTexture = patchedCopyExternal;
        } catch {}
      }

      const OrigVideoFrame = typeof G.VideoFrame === 'function' ? G.VideoFrame : null;
      if (OrigVideoFrame && (cfg.blockCanvasReadback || cfg.noiseSeed > 0)) {
        try {
          const PatchedVideoFrame = function VideoFrame(...args) {
            if (!new.target) {
              throw scrubStack(
                new RTypeError(
                  "Failed to construct 'VideoFrame': Please use the 'new' operator, this DOM object constructor cannot be called as a function.",
                ),
                PatchedVideoFrame,
              );
            }
            const src = args[0];
            const canvasInfo = extractCanvasSourceInfo(src);
            if (canvasInfo) {
              if (cfg.blockCanvasReadback) {
                throw makeReadbackError(TAINTED_VIDEOFRAME_MSG, PatchedVideoFrame);
              }
              if (cfg.noiseSeed > 0) {
                try {
                  const cloned =
                    canvasInfo.kind === 'html'
                      ? clonePerturbedHtmlCanvas(canvasInfo.canvas)
                      : clonePerturbedOffscreen(canvasInfo.canvas);
                  if (cloned) {
                    const nextArgs = args.slice();
                    nextArgs[0] = cloned;
                    return Reflect.construct(
                      OrigVideoFrame,
                      nextArgs,
                      new.target === PatchedVideoFrame ? OrigVideoFrame : new.target,
                    );
                  }
                } catch {}
              }
            } else if (
              cfg.noiseSeed > 0 &&
              isImageBitmapSource(src) &&
              !perturbedImageBitmaps.has(src)
            ) {
              const clonedBmp = clonePerturbedImageBitmap(src);
              if (clonedBmp) {
                const nextArgs = args.slice();
                nextArgs[0] = clonedBmp;
                return Reflect.construct(
                  OrigVideoFrame,
                  nextArgs,
                  new.target === PatchedVideoFrame ? OrigVideoFrame : new.target,
                );
              }
            }
            return Reflect.construct(
              OrigVideoFrame,
              args,
              new.target === PatchedVideoFrame ? OrigVideoFrame : new.target,
            );
          };
          PatchedVideoFrame.prototype = OrigVideoFrame.prototype;
          RObject.setPrototypeOf(PatchedVideoFrame, OrigVideoFrame);
          if (OrigVideoFrame.prototype) {
            RObject.defineProperty(OrigVideoFrame.prototype, 'constructor', {
              value: PatchedVideoFrame,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          }
          markAsNative(
            PatchedVideoFrame,
            'VideoFrame',
            typeof OrigVideoFrame.length === 'number' ? OrigVideoFrame.length : 1,
          );
          RObject.defineProperty(G, 'VideoFrame', {
            value: PatchedVideoFrame,
            writable: true,
            enumerable: false,
            configurable: true,
          });
          if (win && win !== G && 'VideoFrame' in win) {
            RObject.defineProperty(win, 'VideoFrame', {
              value: PatchedVideoFrame,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          }
        } catch {}
      }

      const RAudioDestinationNode = G.AudioDestinationNode;
      if (typeof RAudioDestinationNode === 'function' && RAudioDestinationNode.prototype) {
        safeDefine(
          RAudioDestinationNode.prototype,
          'maxChannelCount',
          () => cfg.audioMaxChannels || 2,
          RAudioDestinationNode,
        );
      }

      if (audioNoiseSeed > 0) {
        const isFloat32View = (v) =>
          Boolean(v && RArrayBuffer.isView(v) && viewTagOf(v) === '[object Float32Array]');
        const isUint8View = (v) =>
          Boolean(v && RArrayBuffer.isView(v) && viewTagOf(v) === '[object Uint8Array]');
        const RAudioBuffer = G.AudioBuffer;
        const RAnalyserNode = G.AnalyserNode;

        if (
          typeof RAudioBuffer !== 'undefined' &&
          RAudioBuffer.prototype &&
          typeof RAudioBuffer.prototype.getChannelData === 'function'
        ) {
          const origGetChannelData = RAudioBuffer.prototype.getChannelData;
          const origCopyFromChannel =
            typeof RAudioBuffer.prototype.copyFromChannel === 'function'
              ? RAudioBuffer.prototype.copyFromChannel
              : null;
          const perturbedAudioBuffers = new WeakSet();
          const patchedGetChannelData = {
            getChannelData(...args) {
              const channelData = Reflect.apply(origGetChannelData, this, args);
              if (
                channelData &&
                typeof channelData.length === 'number' &&
                channelData.length > 0 &&
                !perturbedAudioBuffers.has(channelData)
              ) {
                const len = channelData.length;
                let hasNonZeroSample = false;
                for (let i = 0; i < len; i += 1) {
                  const v = channelData[i];
                  if (v !== 0 && Number.isFinite(v)) {
                    hasNonZeroSample = true;
                    break;
                  }
                }
                if (hasNonZeroSample) {
                  perturbedAudioBuffers.add(channelData);
                  const channel = args[0] | 0;
                  let s =
                    ((audioNoiseSeed | 0) ^
                      Math.imul(channel + 1, 2654435761) ^
                      Math.imul(len | 0, 2246822519)) >>>
                    0;
                  if (s === 0) {
                    s = 0x9e3779b9;
                  }
                  const nextRand = () => {
                    s = (s ^ (s << 13)) >>> 0;
                    s = (s ^ (s >>> 17)) >>> 0;
                    s = (s ^ (s << 5)) >>> 0;
                    return s;
                  };
                  const maxSamples = Math.min(len, 64);
                  const stride = Math.max(1, Math.floor(len / maxSamples));
                  let idx = 0;
                  let count = 0;
                  while (idx < len && count < maxSamples) {
                    const sample = channelData[idx];
                    if (sample !== 0 && Number.isFinite(sample)) {
                      const r = nextRand();
                      const sign = (r & 1) === 0 ? 1 : -1;
                      const mag = (2 + ((r >>> 1) % 8)) * 1e-7;
                      const nextSample = sample + sign * mag;
                      channelData[idx] =
                        nextSample > 1
                          ? sample - mag
                          : nextSample < -1
                            ? sample + mag
                            : nextSample;
                    }
                    count += 1;
                    idx += stride;
                  }
                }
              }
              return channelData;
            },
          }.getChannelData;
          markAsNative(patchedGetChannelData, 'getChannelData', 1);
          RAudioBuffer.prototype.getChannelData = patchedGetChannelData;

          if (origCopyFromChannel) {
            const patchedCopyFromChannel = {
              copyFromChannel(...args) {
                const ret = Reflect.apply(origCopyFromChannel, this, args);
                const destination = args[0];
                const channelNumber = args[1];
                const rawOffset =
                  args.length >= 3 && args[2] !== undefined ? Number(args[2]) >>> 0 : 0;
                if (isFloat32View(destination) && destination.length > 0) {
                  try {
                    const chData = patchedGetChannelData.call(this, channelNumber);
                    if (chData && rawOffset < chData.length) {
                      const copyCount = Math.min(destination.length, chData.length - rawOffset);
                      if (copyCount > 0) {
                        destination.set(chData.subarray(rawOffset, rawOffset + copyCount), 0);
                      }
                    }
                  } catch {}
                }
                return ret;
              },
            }.copyFromChannel;
            markAsNative(patchedCopyFromChannel, 'copyFromChannel', 2);
            RAudioBuffer.prototype.copyFromChannel = patchedCopyFromChannel;
          }
        }

        if (typeof RAnalyserNode !== 'undefined' && RAnalyserNode.prototype) {
          const makeAnalyserPrng = (modeSalt, len) => {
            let s =
              ((audioNoiseSeed | 0) ^
                Math.imul(modeSalt | 0, 2654435761) ^
                Math.imul(len | 0, 2246822519)) >>>
              0;
            if (s === 0) {
              s = 0x9e3779b9;
            }
            return () => {
              s = (s ^ (s << 13)) >>> 0;
              s = (s ^ (s >>> 17)) >>> 0;
              s = (s ^ (s << 5)) >>> 0;
              return s;
            };
          };

          const perturbAnalyserFloatArray = (arr, modeSalt) => {
            if (!isFloat32View(arr) || arr.length === 0) return;
            const len = arr.length;
            const nextRand = makeAnalyserPrng(modeSalt, len);
            const maxSamples = Math.min(len, 64);
            const stride = Math.max(1, Math.floor(len / maxSamples));
            let idx = 0;
            let count = 0;
            while (idx < len && count < maxSamples) {
              const sample = arr[idx];
              if (sample !== 0 && sample !== -Infinity && Number.isFinite(sample)) {
                const r = nextRand();
                const sign = (r & 1) === 0 ? 1 : -1;
                const scale = Math.abs(sample) > 1 ? Math.abs(sample) : 1;
                const mag = (2 + ((r >>> 1) % 8)) * 1e-7 * scale;
                arr[idx] = sample + sign * mag;
              }
              count += 1;
              idx += stride;
            }
          };

          const perturbAnalyserByteArray = (arr, modeSalt, silentByte) => {
            if (!isUint8View(arr) || arr.length === 0) return;
            const len = arr.length;
            const nextRand = makeAnalyserPrng(modeSalt, len);
            const maxSamples = Math.min(len, 64);
            const stride = Math.max(1, Math.floor(len / maxSamples));
            let idx = 0;
            let count = 0;
            while (idx < len && count < maxSamples) {
              const sample = arr[idx];
              if (sample !== silentByte && sample !== 0) {
                const r = nextRand();
                const delta = (r & 1) === 0 ? 1 : -1;
                const next = sample + delta;
                arr[idx] = next < 1 ? 1 : next > 255 ? 254 : next;
              }
              count += 1;
              idx += stride;
            }
          };

          if (typeof RAnalyserNode.prototype.getFloatFrequencyData === 'function') {
            const origGetFloatFreq = RAnalyserNode.prototype.getFloatFrequencyData;
            const patchedGetFloatFreq = {
              getFloatFrequencyData(...args) {
                const ret = Reflect.apply(origGetFloatFreq, this, args);
                perturbAnalyserFloatArray(args[0], 11);
                return ret;
              },
            }.getFloatFrequencyData;
            markAsNative(patchedGetFloatFreq, 'getFloatFrequencyData', 1);
            RAnalyserNode.prototype.getFloatFrequencyData = patchedGetFloatFreq;
          }

          if (typeof RAnalyserNode.prototype.getFloatTimeDomainData === 'function') {
            const origGetFloatTime = RAnalyserNode.prototype.getFloatTimeDomainData;
            const patchedGetFloatTime = {
              getFloatTimeDomainData(...args) {
                const ret = Reflect.apply(origGetFloatTime, this, args);
                perturbAnalyserFloatArray(args[0], 23);
                return ret;
              },
            }.getFloatTimeDomainData;
            markAsNative(patchedGetFloatTime, 'getFloatTimeDomainData', 1);
            RAnalyserNode.prototype.getFloatTimeDomainData = patchedGetFloatTime;
          }

          if (typeof RAnalyserNode.prototype.getByteFrequencyData === 'function') {
            const origGetByteFreq = RAnalyserNode.prototype.getByteFrequencyData;
            const patchedGetByteFreq = {
              getByteFrequencyData(...args) {
                const ret = Reflect.apply(origGetByteFreq, this, args);
                perturbAnalyserByteArray(args[0], 37, 0);
                return ret;
              },
            }.getByteFrequencyData;
            markAsNative(patchedGetByteFreq, 'getByteFrequencyData', 1);
            RAnalyserNode.prototype.getByteFrequencyData = patchedGetByteFreq;
          }

          if (typeof RAnalyserNode.prototype.getByteTimeDomainData === 'function') {
            const origGetByteTime = RAnalyserNode.prototype.getByteTimeDomainData;
            const patchedGetByteTime = {
              getByteTimeDomainData(...args) {
                const ret = Reflect.apply(origGetByteTime, this, args);
                perturbAnalyserByteArray(args[0], 53, 128);
                return ret;
              },
            }.getByteTimeDomainData;
            markAsNative(patchedGetByteTime, 'getByteTimeDomainData', 1);
            RAnalyserNode.prototype.getByteTimeDomainData = patchedGetByteTime;
          }
        }
      }
    };

    patchRealm(globalThis);
  })();`;
}

const TRANSLATABLE_CJK_REGEX = /[\u3400-\u9fff]/u;
const ASSISTANT_TURN_SELECTOR = [
  '[data-is-streaming]',
  '.font-claude-message',
  '.font-claude-response',
  '[data-testid*="assistant" i]',
  '[data-testid*="claude-message" i]',
  '[data-message-author-role="assistant"]',
  '[data-role="assistant"]',
].join(', ');
const USER_TURN_SELECTOR = [
  '[data-testid*="user" i]',
  '[data-is-user-message="true"]',
  '[data-message-author-role="user"]',
  '[data-role="user"]',
  '.font-user-message',
].join(', ');
const CLAUDE_SEND_BUTTON_SELECTOR =
  'button[aria-label*="Send" i]:not(:disabled), button[data-testid*="send" i]:not(:disabled)';
const CLAUDE_STOP_BUTTON_SELECTOR =
  'button[aria-label*="Stop" i]:not(:disabled), button[data-testid*="stop" i]:not(:disabled)';

export interface IsolatedDomNodeLike {
  readonly nodeType?: number;
  readonly nodeName?: string;
  readonly tagName?: string;
  textContent: string | null;
  readonly childNodes?: ArrayLike<IsolatedDomNodeLike>;
  readonly children?: ArrayLike<IsolatedDomElementLike>;
  readonly parentElement?: IsolatedDomElementLike | null;
  readonly isConnected?: boolean;
}

export interface IsolatedDomElementLike extends IsolatedDomNodeLike {
  value?: string;
  disabled?: boolean;
  readOnly?: boolean;
  isContentEditable?: boolean;
  readonly className?: string;
  readonly classList?: {
    contains(token: string): boolean;
  };
  getAttribute?(name: string): string | null;
  matches?(selector: string): boolean;
  closest?(selector: string): IsolatedDomElementLike | null;
  contains?(other: IsolatedDomNodeLike | null): boolean;
  querySelector?(selector: string): IsolatedDomElementLike | null;
  querySelectorAll?(selector: string): ArrayLike<IsolatedDomElementLike>;
  focus?(): void;
  click?(): void;
  setSelectionRange?(start: number, end: number): void;
  dispatchEvent?(event: unknown): boolean;
}

export interface IsolatedDomDocumentLike {
  readonly activeElement?: IsolatedDomElementLike | null;
  readonly body?: IsolatedDomElementLike | null;
  readonly documentElement?: IsolatedDomElementLike | null;
  readonly defaultView?: { readonly location?: { readonly pathname?: string } } | null;
  readonly location?: { readonly pathname?: string };
  querySelector?(selector: string): IsolatedDomElementLike | null;
  querySelectorAll?(selector: string): ArrayLike<IsolatedDomElementLike>;
  execCommand?(commandId: string, showUI?: boolean, value?: string): boolean;
}

export interface IsolatedKeyboardEventLike {
  readonly isTrusted?: boolean;
  readonly key?: string;
  readonly isComposing?: boolean;
  readonly keyCode?: number;
  readonly shiftKey?: boolean;
  readonly altKey?: boolean;
  readonly ctrlKey?: boolean;
  readonly metaKey?: boolean;
  readonly target?: unknown;
  preventDefault(): void;
  stopImmediatePropagation(): void;
}

export interface IsolatedMutationObserverLike {
  observe(
    target: IsolatedDomNodeLike,
    options?: {
      childList?: boolean;
      subtree?: boolean;
      characterData?: boolean;
      attributes?: boolean;
      attributeFilter?: string[];
    },
  ): void;
  disconnect(): void;
}

export interface IsolatedTranslatorWindowLike {
  readonly top?: unknown;
  readonly location?: {
    readonly protocol?: string;
    readonly hostname?: string;
    readonly pathname?: string;
  };
  readonly document?: IsolatedDomDocumentLike;
  readonly HTMLTextAreaElement?: { prototype?: object };
  readonly InputEvent?: new (type: string, init?: Record<string, unknown>) => unknown;
  readonly Event?: new (type: string, init?: Record<string, unknown>) => unknown;
  readonly MutationObserver?: new (
    callback: () => void,
  ) => IsolatedMutationObserverLike;
  getSelection?(): {
    selectAllChildren?(node: IsolatedDomNodeLike): void;
  } | null;
  requestAnimationFrame?(callback: () => void): number;
  addEventListener(
    type: string,
    listener: (event: unknown) => void,
    options?: boolean | { capture?: boolean; once?: boolean },
  ): void;
  removeEventListener?(
    type: string,
    listener: (event: unknown) => void,
    options?: boolean | { capture?: boolean; once?: boolean },
  ): void;
}

export interface ClaudeAssistantMarkdownSnapshot {
  streamKey: string;
  fullText: string;
  isStreaming: boolean;
  explicitStreamingState: boolean | null;
}

export interface IsolatedTranslatorBridgeConfig {
  enabled: boolean;
  inputEnabled: boolean;
  outputEnabled: boolean;
  autoSendAfterTranslate: boolean;
}

export interface IsolatedTranslatorBridgeOptions {
  win?: IsolatedTranslatorWindowLike | null;
  ipcInvoke?: ((channel: string, ...args: unknown[]) => Promise<unknown>) | null;
  now?: () => number;
  isTrustedEvent?: (event: IsolatedKeyboardEventLike) => boolean;
  configTtlMs?: number;
  streamThrottleMs?: number;
  streamSettleMs?: number;
}

export interface InstalledIsolatedTranslatorBridge {
  readonly active: boolean;
  dispose(): void;
}

export function hasTranslatableCjkInput(text: string): boolean {
  if (typeof text !== 'string') {
    return false;
  }
  const trimmed = text.trim();
  if (!trimmed) {
    return false;
  }
  return TRANSLATABLE_CJK_REGEX.test(trimmed);
}

function getTagUpper(node: IsolatedDomNodeLike | null | undefined): string {
  if (!node) return '';
  const raw = typeof node.tagName === 'string' ? node.tagName : node.nodeName;
  return typeof raw === 'string' ? raw.toUpperCase() : '';
}

function isIgnoredChromeElement(el: IsolatedDomElementLike): boolean {
  const tag = getTagUpper(el);
  if (
    tag === 'BUTTON' ||
    tag === 'SVG' ||
    tag === 'SCRIPT' ||
    tag === 'STYLE' ||
    tag === 'NOSCRIPT'
  ) {
    return true;
  }
  if (typeof el.getAttribute === 'function' && el.getAttribute('aria-hidden') === 'true') {
    return true;
  }
  return false;
}

function extractInlineMarkdown(node: IsolatedDomNodeLike): string {
  if (!node) return '';
  if (node.nodeType === 3) {
    return node.textContent ?? '';
  }
  if (node.nodeType !== 1 && node.nodeType !== undefined) {
    return '';
  }
  const el = node as IsolatedDomElementLike;
  if (isIgnoredChromeElement(el)) {
    return '';
  }
  const tag = getTagUpper(el);
  if (tag === 'BR') {
    return '\n';
  }
  if (tag === 'CODE') {
    const codeText = el.textContent ?? '';
    return codeText.includes('`') ? `\`\` ${codeText} \`\`` : `\`${codeText}\``;
  }
  const children = el.childNodes;
  if (!children || typeof children.length !== 'number') {
    return el.textContent ?? '';
  }
  let out = '';
  for (let i = 0; i < children.length; i += 1) {
    const child = children[i];
    if (child) {
      out += extractInlineMarkdown(child);
    }
  }
  return out;
}

function extractCodeFenceBlock(preEl: IsolatedDomElementLike): string {
  const codeEl =
    typeof preEl.querySelector === 'function' ? preEl.querySelector('code') : null;
  const target = codeEl ?? preEl;
  const rawClass =
    (typeof target.getAttribute === 'function' ? target.getAttribute('class') : null) ??
    (typeof target.className === 'string' ? target.className : '');
  const langMatch = /(?:^|\s)language-([A-Za-z0-9_+#.-]+)/.exec(rawClass);
  const lang = langMatch?.[1] ?? '';
  const rawCode = (target.textContent ?? '').replace(/\r\n/g, '\n').replace(/\n$/, '');
  return `\`\`\`${lang}\n${rawCode}\n\`\`\``;
}

function collectMarkdownBlocks(node: IsolatedDomNodeLike, blocks: string[]): void {
  if (!node) return;
  if (node.nodeType === 3) {
    const txt = (node.textContent ?? '').trim();
    if (txt) {
      blocks.push(txt);
    }
    return;
  }
  if (node.nodeType !== 1 && node.nodeType !== undefined) {
    return;
  }
  const el = node as IsolatedDomElementLike;
  if (isIgnoredChromeElement(el)) {
    return;
  }
  const tag = getTagUpper(el);
  if (tag === 'PRE') {
    blocks.push(extractCodeFenceBlock(el));
    return;
  }
  if (/^H[1-6]$/.test(tag)) {
    const level = Number.parseInt(tag.slice(1), 10);
    const headingText = extractInlineMarkdown(el).replace(/\s+/g, ' ').trim();
    if (headingText) {
      blocks.push(`${'#'.repeat(level)} ${headingText}`);
    }
    return;
  }
  if (tag === 'P') {
    const pText = extractInlineMarkdown(el).trim();
    if (pText) {
      blocks.push(pText);
    }
    return;
  }
  if (tag === 'UL' || tag === 'OL') {
    const items: string[] = [];
    const childEls = el.children;
    if (childEls && typeof childEls.length === 'number') {
      let itemIdx = 0;
      for (let i = 0; i < childEls.length; i += 1) {
        const child = childEls[i];
        if (child && getTagUpper(child) === 'LI') {
          const itemText = extractInlineMarkdown(child).trim();
          if (itemText) {
            itemIdx += 1;
            items.push(tag === 'OL' ? `${itemIdx}. ${itemText}` : `- ${itemText}`);
          }
        }
      }
    }
    if (items.length > 0) {
      blocks.push(items.join('\n'));
    }
    return;
  }
  if (tag === 'LI') {
    const liText = extractInlineMarkdown(el).trim();
    if (liText) {
      blocks.push(`- ${liText}`);
    }
    return;
  }
  if (tag === 'BLOCKQUOTE') {
    const inner: string[] = [];
    const children = el.childNodes;
    if (children && typeof children.length === 'number') {
      for (let i = 0; i < children.length; i += 1) {
        const child = children[i];
        if (child) collectMarkdownBlocks(child, inner);
      }
    }
    const joined = inner.length > 0 ? inner.join('\n\n') : extractInlineMarkdown(el).trim();
    if (joined) {
      blocks.push(
        joined
          .split('\n')
          .map((line) => `> ${line}`)
          .join('\n'),
      );
    }
    return;
  }

  const children = el.childNodes;
  if (!children || typeof children.length !== 'number' || children.length === 0) {
    const fallback = (el.textContent ?? '').trim();
    if (fallback) {
      blocks.push(fallback);
    }
    return;
  }

  let inlineBuffer = '';
  const flushInlineBuffer = (): void => {
    const trimmed = inlineBuffer.trim();
    if (trimmed) {
      blocks.push(trimmed);
    }
    inlineBuffer = '';
  };

  for (let i = 0; i < children.length; i += 1) {
    const child = children[i];
    if (!child) continue;
    const cTag = getTagUpper(child);
    const isBlockChild =
      cTag === 'P' ||
      cTag === 'PRE' ||
      cTag === 'UL' ||
      cTag === 'OL' ||
      cTag === 'LI' ||
      cTag === 'DIV' ||
      cTag === 'SECTION' ||
      cTag === 'ARTICLE' ||
      cTag === 'BLOCKQUOTE' ||
      cTag === 'TABLE' ||
      /^H[1-6]$/.test(cTag);
    if (isBlockChild) {
      flushInlineBuffer();
      collectMarkdownBlocks(child, blocks);
    } else {
      inlineBuffer += extractInlineMarkdown(child);
    }
  }
  flushInlineBuffer();
}

function isInsideUserBubble(el: IsolatedDomElementLike): boolean {
  let cur: IsolatedDomElementLike | null | undefined = el;
  while (cur) {
    try {
      if (typeof cur.matches === 'function' && cur.matches(USER_TURN_SELECTOR)) {
        return true;
      }
    } catch {}
    cur = cur.parentElement;
  }
  return false;
}

export function extractClaudeAssistantMarkdownSnapshot(
  root:
    | (IsolatedDomDocumentLike & { querySelectorAll?(selector: string): ArrayLike<IsolatedDomElementLike> })
    | IsolatedDomElementLike
    | null
    | undefined,
  pathnameOverride?: string,
): ClaudeAssistantMarkdownSnapshot | null {
  if (!root || typeof root.querySelectorAll !== 'function') {
    return null;
  }

  let rawMatches: ArrayLike<IsolatedDomElementLike>;
  try {
    rawMatches = root.querySelectorAll(ASSISTANT_TURN_SELECTOR);
  } catch {
    return null;
  }

  const nonUserCandidates: IsolatedDomElementLike[] = [];
  for (let i = 0; i < rawMatches.length; i += 1) {
    const candidate = rawMatches[i];
    if (candidate && !isInsideUserBubble(candidate)) {
      nonUserCandidates.push(candidate);
    }
  }
  if (nonUserCandidates.length === 0) {
    return null;
  }

  const topLevelTurns = nonUserCandidates.filter(
    (el, idx) =>
      !nonUserCandidates.some(
        (other, otherIdx) =>
          otherIdx !== idx && typeof other.contains === 'function' && other.contains(el),
      ),
  );
  if (topLevelTurns.length === 0) {
    return null;
  }

  const docLike = root as IsolatedDomDocumentLike;
  const resolvedPath =
    typeof pathnameOverride === 'string' && pathnameOverride.length > 0
      ? pathnameOverride
      : docLike.location?.pathname || docLike.defaultView?.location?.pathname || '/';

  let chosenTurn: IsolatedDomElementLike | null = null;
  let chosenIdx = -1;
  let chosenMarkdown = '';

  for (let i = topLevelTurns.length - 1; i >= 0; i -= 1) {
    const turn = topLevelTurns[i]!;
    const blocks: string[] = [];
    collectMarkdownBlocks(turn, blocks);
    const md = blocks.join('\n\n').trim();
    if (md.length > 0) {
      chosenTurn = turn;
      chosenIdx = i;
      chosenMarkdown = md;
      break;
    }
  }

  if (!chosenTurn || chosenIdx < 0 || !chosenMarkdown) {
    return null;
  }

  let explicitStreamingState: boolean | null = null;
  const directStreamingAttr =
    typeof chosenTurn.getAttribute === 'function'
      ? chosenTurn.getAttribute('data-is-streaming')
      : null;
  const nestedStreamingTrue =
    typeof chosenTurn.querySelector === 'function'
      ? chosenTurn.querySelector('[data-is-streaming="true"]')
      : null;
  const nestedStreamingFalse =
    typeof chosenTurn.querySelector === 'function'
      ? chosenTurn.querySelector('[data-is-streaming="false"]')
      : null;

  if (directStreamingAttr === 'true' || nestedStreamingTrue !== null) {
    explicitStreamingState = true;
  } else if (directStreamingAttr === 'false' || nestedStreamingFalse !== null) {
    explicitStreamingState = false;
  }

  let hasStopButton = false;
  if (typeof root.querySelector === 'function') {
    try {
      hasStopButton = root.querySelector(CLAUDE_STOP_BUTTON_SELECTOR) !== null;
    } catch {}
  }

  const isStreaming =
    explicitStreamingState === true || (explicitStreamingState === null && hasStopButton);

  return {
    streamKey: `${resolvedPath}::turn-${chosenIdx + 1}`,
    fullText: chosenMarkdown,
    isStreaming,
    explicitStreamingState,
  };
}

const DISABLED_TRANSLATOR_CONFIG: IsolatedTranslatorBridgeConfig = Object.freeze({
  enabled: false,
  inputEnabled: false,
  outputEnabled: false,
  autoSendAfterTranslate: false,
});

function parseTranslatorConfigPayload(raw: unknown): IsolatedTranslatorBridgeConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return DISABLED_TRANSLATOR_CONFIG;
  }
  const rec = raw as Record<string, unknown>;
  const settingsObj =
    typeof rec.settings === 'object' && rec.settings !== null && !Array.isArray(rec.settings)
      ? (rec.settings as Record<string, unknown>)
      : rec;
  const enabled = Boolean(settingsObj.enabled);
  const inputEnabled =
    settingsObj.inputEnabled !== undefined ? Boolean(settingsObj.inputEnabled) : enabled;
  const outputEnabled =
    settingsObj.outputEnabled !== undefined ? Boolean(settingsObj.outputEnabled) : enabled;
  const autoSendAfterTranslate = Boolean(settingsObj.autoSendAfterTranslate);
  return {
    enabled,
    inputEnabled,
    outputEnabled,
    autoSendAfterTranslate,
  };
}

interface ResolvedEditableTarget {
  kind: 'textarea' | 'contenteditable';
  element: IsolatedDomElementLike;
}

function isContentEditableCandidate(el: IsolatedDomElementLike): boolean {
  if (el.isContentEditable === true) {
    return true;
  }
  if (typeof el.getAttribute === 'function') {
    const attr = el.getAttribute('contenteditable');
    if (attr === '' || attr === 'true' || attr === 'plaintext-only') {
      return true;
    }
  }
  if (el.classList && typeof el.classList.contains === 'function') {
    if (el.classList.contains('ProseMirror')) {
      return true;
    }
  }
  return false;
}

function resolveActiveEditable(
  doc: IsolatedDomDocumentLike | undefined,
  eventTarget: unknown,
): ResolvedEditableTarget | null {
  const startNode =
    eventTarget && typeof eventTarget === 'object'
      ? (eventTarget as IsolatedDomElementLike)
      : doc?.activeElement ?? null;
  if (!startNode) {
    return null;
  }

  let cur: IsolatedDomElementLike | null | undefined = startNode;
  let outermostEditable: IsolatedDomElementLike | null = null;
  while (cur) {
    const tag = getTagUpper(cur);
    if (tag === 'TEXTAREA') {
      if (cur.disabled || cur.readOnly) {
        return null;
      }
      return { kind: 'textarea', element: cur };
    }
    if (isContentEditableCandidate(cur)) {
      outermostEditable = cur;
    }
    cur = cur.parentElement;
  }

  if (outermostEditable) {
    return { kind: 'contenteditable', element: outermostEditable };
  }
  return null;
}

function readContentEditablePlainText(root: IsolatedDomElementLike): string {
  const children = root.childNodes;
  if (!children || typeof children.length !== 'number' || children.length === 0) {
    return root.textContent ?? '';
  }
  const paragraphs: string[] = [];
  let inlineAcc = '';
  const flushInline = (): void => {
    if (inlineAcc.length > 0) {
      paragraphs.push(inlineAcc);
      inlineAcc = '';
    }
  };
  for (let i = 0; i < children.length; i += 1) {
    const child = children[i];
    if (!child) continue;
    const tag = getTagUpper(child);
    if (tag === 'P' || tag === 'DIV') {
      flushInline();
      paragraphs.push(readContentEditablePlainText(child as IsolatedDomElementLike));
    } else if (tag === 'BR') {
      inlineAcc += '\n';
    } else {
      inlineAcc += child.textContent ?? '';
    }
  }
  flushInline();
  return paragraphs.join('\n');
}

function readEditableText(target: ResolvedEditableTarget): string {
  if (target.kind === 'textarea') {
    return typeof target.element.value === 'string' ? target.element.value : '';
  }
  return readContentEditablePlainText(target.element);
}

function dispatchInputEventOnElement(
  win: IsolatedTranslatorWindowLike,
  element: IsolatedDomElementLike,
  nextText: string,
): void {
  if (typeof element.dispatchEvent !== 'function') {
    return;
  }
  try {
    if (typeof win.InputEvent === 'function') {
      element.dispatchEvent(
        new win.InputEvent('input', {
          bubbles: true,
          cancelable: false,
          inputType: 'insertText',
          data: nextText,
        }),
      );
      return;
    }
  } catch {}
  try {
    if (typeof win.Event === 'function') {
      element.dispatchEvent(new win.Event('input', { bubbles: true }));
    }
  } catch {}
}

function replaceEditableText(
  win: IsolatedTranslatorWindowLike,
  doc: IsolatedDomDocumentLike | undefined,
  target: ResolvedEditableTarget,
  nextText: string,
): void {
  const el = target.element;
  try {
    el.focus?.();
  } catch {}

  if (target.kind === 'textarea') {
    const existingLen = typeof el.value === 'string' ? el.value.length : 0;
    try {
      el.setSelectionRange?.(0, existingLen);
    } catch {}
    let execInserted = false;
    if (doc && typeof doc.execCommand === 'function') {
      try {
        execInserted = doc.execCommand('insertText', false, nextText) === true && el.value === nextText;
      } catch {
        execInserted = false;
      }
    }
    if (!execInserted) {
      const proto = win.HTMLTextAreaElement?.prototype;
      const valueDesc = proto ? Object.getOwnPropertyDescriptor(proto, 'value') : undefined;
      if (valueDesc && typeof valueDesc.set === 'function') {
        valueDesc.set.call(el, nextText);
      } else {
        el.value = nextText;
      }
      try {
        el.setSelectionRange?.(nextText.length, nextText.length);
      } catch {}
      dispatchInputEventOnElement(win, el, nextText);
    }
    return;
  }

  try {
    const sel = win.getSelection?.();
    sel?.selectAllChildren?.(el);
  } catch {}

  let execInserted = false;
  if (doc && typeof doc.execCommand === 'function') {
    try {
      execInserted = doc.execCommand('insertText', false, nextText) === true;
    } catch {
      execInserted = false;
    }
  }
  if (!execInserted && readContentEditablePlainText(el) !== nextText) {
    el.textContent = nextText;
    dispatchInputEventOnElement(win, el, nextText);
  }
}

function clickClaudeSendButton(doc: IsolatedDomDocumentLike | undefined): void {
  if (!doc || typeof doc.querySelector !== 'function') {
    return;
  }
  try {
    const sendBtn = doc.querySelector(CLAUDE_SEND_BUTTON_SELECTOR);
    sendBtn?.click?.();
  } catch {}
}

function isEligibleClaudeTopWindow(win: IsolatedTranslatorWindowLike | null | undefined): boolean {
  if (!win || win.top !== win) {
    return false;
  }
  const loc = win.location;
  if (!loc || typeof loc.hostname !== 'string') {
    return false;
  }
  if (typeof loc.protocol === 'string' && loc.protocol.length > 0 && loc.protocol !== 'https:') {
    return false;
  }
  const host = loc.hostname.trim().toLowerCase();
  return host === 'claude.ai' || host.endsWith('.claude.ai');
}

function resolveDefaultIpcInvoke():
  | ((channel: string, ...args: unknown[]) => Promise<unknown>)
  | null {
  try {
    return typeof ipcRenderer?.invoke === 'function' ? ipcRenderer.invoke.bind(ipcRenderer) : null;
  } catch {
    return null;
  }
}

export function installClaudeWebIsolatedTranslatorBridge(
  options: IsolatedTranslatorBridgeOptions = {},
): InstalledIsolatedTranslatorBridge {
  const defaultWin = (globalThis as { window?: IsolatedTranslatorWindowLike }).window ?? null;
  const win = options.win !== undefined ? options.win : defaultWin;

  if (!win || !isEligibleClaudeTopWindow(win)) {
    return {
      active: false,
      dispose() {},
    };
  }

  const invokeFn =
    options.ipcInvoke !== undefined ? options.ipcInvoke : resolveDefaultIpcInvoke();

  if (!invokeFn) {
    return {
      active: false,
      dispose() {},
    };
  }

  const now = options.now ?? (() => Date.now());
  const checkTrusted = options.isTrustedEvent ?? ((ev: IsolatedKeyboardEventLike) => ev.isTrusted === true);
  const configTtlMs = options.configTtlMs ?? 1500;
  const streamThrottleMs = options.streamThrottleMs ?? 350;
  const streamSettleMs = options.streamSettleMs ?? 700;

  let disposed = false;
  let lastCompositionEndAt = -10_000;
  let lastPreviewedText: string | null = null;
  let isApplyingTranslation = false;
  let translationInFlight = false;

  let cachedConfig: IsolatedTranslatorBridgeConfig | null = null;
  let configFetchedAt = -10_000;
  let pendingConfigRefresh: Promise<IsolatedTranslatorBridgeConfig> | null = null;

  const isConfigFresh = (): boolean =>
    cachedConfig !== null && now() - configFetchedAt <= configTtlMs;

  const refreshConfig = (): Promise<IsolatedTranslatorBridgeConfig> => {
    if (pendingConfigRefresh) {
      return pendingConfigRefresh;
    }
    const req = (async () => {
      try {
        const raw = await invokeFn(ISOLATED_TRANSLATOR_IPC_CHANNELS.GET_CONFIG);
        const parsed = parseTranslatorConfigPayload(raw);
        cachedConfig = parsed;
        configFetchedAt = now();
        return parsed;
      } catch {
        cachedConfig = DISABLED_TRANSLATOR_CONFIG;
        configFetchedAt = now();
        return DISABLED_TRANSLATOR_CONFIG;
      }
    })().finally(() => {
      if (pendingConfigRefresh === req) {
        pendingConfigRefresh = null;
      }
    });
    pendingConfigRefresh = req;
    return req;
  };

  const maybeWarmConfig = (): void => {
    if (!disposed && !isConfigFresh()) {
      void refreshConfig();
    }
  };

  // Initial background warm-up so first Enter has warm cached config without blocking typing
  void refreshConfig();

  const onCompositionEnd = (): void => {
    lastCompositionEndAt = now();
    maybeWarmConfig();
  };

  const onFocusIn = (): void => {
    maybeWarmConfig();
  };

  const onInput = (rawEvent: unknown): void => {
    if (isApplyingTranslation) {
      return;
    }
    maybeWarmConfig();
    if (lastPreviewedText === null) {
      return;
    }
    const evTarget =
      rawEvent && typeof rawEvent === 'object'
        ? (rawEvent as { target?: unknown }).target
        : undefined;
    const editable = resolveActiveEditable(win.document, evTarget);
    if (!editable) {
      lastPreviewedText = null;
      return;
    }
    if (readEditableText(editable).trim() !== lastPreviewedText) {
      lastPreviewedText = null;
    }
  };

  const scheduleNextFrame = (cb: () => void): void => {
    if (typeof win.requestAnimationFrame === 'function') {
      win.requestAnimationFrame(cb);
      return;
    }
    setTimeout(cb, 0);
  };

  const onKeyDown = (rawEvent: unknown): void => {
    if (disposed || !rawEvent || typeof rawEvent !== 'object') {
      return;
    }
    const e = rawEvent as IsolatedKeyboardEventLike;
    if (e.key !== 'Enter') {
      maybeWarmConfig();
      return;
    }
    if (
      !checkTrusted(e) ||
      Boolean(e.isComposing) ||
      e.keyCode === 229 ||
      now() - lastCompositionEndAt <= 40 ||
      Boolean(e.shiftKey) ||
      Boolean(e.altKey) ||
      Boolean(e.ctrlKey) ||
      Boolean(e.metaKey)
    ) {
      return;
    }

    const editable = resolveActiveEditable(win.document, e.target);
    if (!editable) {
      return;
    }

    const rawText = readEditableText(editable);
    const trimmedText = rawText.trim();
    if (!hasTranslatableCjkInput(rawText)) {
      return;
    }
    if (lastPreviewedText !== null && trimmedText === lastPreviewedText) {
      lastPreviewedText = null;
      return;
    }

    if (translationInFlight) {
      e.preventDefault();
      e.stopImmediatePropagation();
      return;
    }

    if (cachedConfig !== null && (!cachedConfig.enabled || !cachedConfig.inputEnabled)) {
      if (!isConfigFresh()) {
        void refreshConfig();
      }
      return;
    }

    e.preventDefault();
    e.stopImmediatePropagation();
    translationInFlight = true;

    void (async () => {
      try {
        const cfg = isConfigFresh() && cachedConfig ? cachedConfig : await refreshConfig();
        if (disposed) {
          return;
        }
        if (!cfg.enabled || !cfg.inputEnabled) {
          clickClaudeSendButton(win.document);
          return;
        }
        const rawResp = await invokeFn(ISOLATED_TRANSLATOR_IPC_CHANNELS.TRANSLATE_INPUT, {
          text: rawText,
        });
        if (disposed || !rawResp || typeof rawResp !== 'object') {
          return;
        }
        const resp = rawResp as { translated?: unknown; text?: unknown };
        if (
          resp.translated === true &&
          typeof resp.text === 'string' &&
          resp.text.trim().length > 0
        ) {
          if (editable.element.isConnected === false) {
            return;
          }
          if (readEditableText(editable).trim() !== trimmedText) {
            return;
          }
          const translatedTrimmed = resp.text.trim();
          isApplyingTranslation = true;
          try {
            replaceEditableText(win, win.document, editable, resp.text);
          } finally {
            isApplyingTranslation = false;
          }
          lastPreviewedText = translatedTrimmed;
          if (cfg.autoSendAfterTranslate) {
            scheduleNextFrame(() => {
              if (!disposed) {
                lastPreviewedText = null;
                clickClaudeSendButton(win.document);
              }
            });
          }
        }
      } catch {
        // Fail-open on IPC errors: leave user's typed text intact in editor
      } finally {
        translationInFlight = false;
      }
    })();
  };

  win.addEventListener('compositionend', onCompositionEnd, true);
  win.addEventListener('focusin', onFocusIn, true);
  win.addEventListener('input', onInput, true);
  win.addEventListener('keydown', onKeyDown, true);

  let observer: IsolatedMutationObserverLike | null = null;
  let throttleTimer: ReturnType<typeof setTimeout> | null = null;
  let settleTimer: ReturnType<typeof setTimeout> | null = null;
  let lastStreamFlushAt = -10_000;
  let hasActiveMutations = false;
  let lastPushedStreamKey = '';
  let lastPushedText = '';
  let lastPushedStreaming: boolean | null = null;

  const pushSnapshotIfChanged = async (fromSettle: boolean): Promise<void> => {
    if (disposed || !win.document) {
      return;
    }
    const cfg = isConfigFresh() && cachedConfig ? cachedConfig : await refreshConfig();
    if (disposed || !cfg.enabled || !cfg.outputEnabled) {
      return;
    }
    const pathname = win.location?.pathname || '/';
    const snapshot = extractClaudeAssistantMarkdownSnapshot(win.document, pathname);
    if (!snapshot || !snapshot.fullText.trim()) {
      return;
    }
    const effectiveStreaming =
      snapshot.explicitStreamingState !== null
        ? snapshot.explicitStreamingState
        : snapshot.isStreaming || (!fromSettle && hasActiveMutations);

    const textChanged =
      snapshot.streamKey !== lastPushedStreamKey || snapshot.fullText !== lastPushedText;
    const streamingEnded =
      snapshot.streamKey === lastPushedStreamKey &&
      lastPushedStreaming === true &&
      effectiveStreaming === false;

    if (!textChanged && !streamingEnded) {
      return;
    }

    lastPushedStreamKey = snapshot.streamKey;
    lastPushedText = snapshot.fullText;
    lastPushedStreaming = effectiveStreaming;

    try {
      await invokeFn(ISOLATED_TRANSLATOR_IPC_CHANNELS.PUSH_OUTPUT, {
        streamKey: snapshot.streamKey,
        fullText: snapshot.fullText,
        isStreaming: effectiveStreaming,
      });
    } catch {
      // Never propagate IPC rejections into claude.ai page lifecycle
    }
  };

  const onBodyMutated = (): void => {
    if (disposed) {
      return;
    }
    hasActiveMutations = true;
    if (settleTimer !== null) {
      clearTimeout(settleTimer);
    }
    settleTimer = setTimeout(() => {
      settleTimer = null;
      hasActiveMutations = false;
      void pushSnapshotIfChanged(true);
    }, streamSettleMs);

    const elapsed = now() - lastStreamFlushAt;
    if (elapsed >= streamThrottleMs) {
      if (throttleTimer !== null) {
        clearTimeout(throttleTimer);
        throttleTimer = null;
      }
      lastStreamFlushAt = now();
      void pushSnapshotIfChanged(false);
    } else if (throttleTimer === null) {
      throttleTimer = setTimeout(() => {
        throttleTimer = null;
        lastStreamFlushAt = now();
        void pushSnapshotIfChanged(false);
      }, Math.max(1, streamThrottleMs - elapsed));
    }
  };

  const attachObserverToBody = (): void => {
    if (disposed || observer !== null || typeof win.MutationObserver !== 'function') {
      return;
    }
    const body = win.document?.body;
    if (!body) {
      return;
    }
    try {
      observer = new win.MutationObserver(onBodyMutated);
      observer.observe(body, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: ['data-is-streaming', 'disabled', 'aria-label'],
      });
    } catch {
      observer = null;
    }
  };

  if (win.document?.body) {
    attachObserverToBody();
  } else {
    win.addEventListener('DOMContentLoaded', attachObserverToBody, { once: true });
  }

  return {
    active: true,
    dispose(): void {
      if (disposed) return;
      disposed = true;
      if (throttleTimer !== null) {
        clearTimeout(throttleTimer);
        throttleTimer = null;
      }
      if (settleTimer !== null) {
        clearTimeout(settleTimer);
        settleTimer = null;
      }
      observer?.disconnect();
      observer = null;
      win.removeEventListener?.('compositionend', onCompositionEnd, true);
      win.removeEventListener?.('focusin', onFocusIn, true);
      win.removeEventListener?.('input', onInput, true);
      win.removeEventListener?.('keydown', onKeyDown, true);
      win.removeEventListener?.('DOMContentLoaded', attachObserverToBody);
    },
  };
}

// CRITICAL: Isolated anti-detect windows must NEVER receive window.claudedeck or any Main-World Electron IPC APIs.
const preloadArgv = typeof process !== 'undefined' && Array.isArray(process.argv) ? process.argv : [];
const sanitizedFingerprint = parseSanitizedFingerprintArg(preloadArgv);
if (sanitizedFingerprint) {
  void webFrame.executeJavaScript(buildPageWorldPolicyScript(sanitizedFingerprint), false).catch(
    () => undefined,
  );
}
installClaudeWebIsolatedTranslatorBridge();
