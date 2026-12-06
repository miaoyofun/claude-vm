import { webFrame } from 'electron';

const FP_ARG_PREFIX = '--claudedeck-fp-b64=';
const LANG_TAG_REGEX = /^[a-z]{2}(?:-[A-Z]{2})?$/;
const WEBGL_TEXT_REGEX = /^[A-Za-z0-9 ._,():/-]{2,128}$/;
const REALM_GUARD_TOKEN_REGEX = /^[0-9a-f]{32}$/i;

export type AllowedDeviceMemoryGb = 4 | 8 | 16 | 32;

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
    deviceMemory = rawMem;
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

  // Serialize strictly validated numeric/boolean/BCP-47/GPU-ASCII primitives only — zero untrusted text interpolation.
  const safeConfigLiteral = JSON.stringify({
    screenWidth: fp.screenWidth,
    screenHeight: fp.screenHeight,
    pixelRatio: fp.pixelRatio,
    disableWebgl: fp.disableWebgl,
    blockCanvasReadback: fp.blockCanvasReadback,
    languages: fp.languages,
    hardwareConcurrency: fp.hardwareConcurrency,
    deviceMemory: fp.deviceMemory,
    noiseSeed: fp.noiseSeed,
    webglVendor: safeWebglVendor,
    webglRenderer: safeWebglRenderer,
    realmGuardToken: safeRealmGuardToken,
  });

  return `(() => {
    'use strict';
    const cfg = Object.freeze(${safeConfigLiteral});
    const REALM_GUARD_SYM = Symbol.for(cfg.realmGuardToken);
    const SHARED_WM_SYM = Symbol.for('__cd_wm_' + cfg.realmGuardToken);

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
        if (
          shared instanceof WeakMap ||
          (shared &&
            typeof shared === 'object' &&
            typeof shared.get === 'function' &&
            typeof shared.set === 'function' &&
            typeof shared.has === 'function')
        ) {
          return shared;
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

    const hashPixelCoord = (gx, gy, seed) => {
      let h = ((seed >>> 0) ^ Math.imul(gx | 0, 0x27d4eb2d) ^ Math.imul(gy | 0, 0x165667b1)) >>> 0;
      h = Math.imul(h ^ (h >>> 15), 0x85ebca6b) >>> 0;
      h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35) >>> 0;
      return (h ^ (h >>> 16)) >>> 0;
    };

    const perturbImageDataAtOrigin = (data, width, height, originX, originY, seed, flipY = false) => {
      if (!data || typeof data.length !== 'number' || data.length < 4 || !seed) {
        return;
      }
      const pixelCount = data.length >>> 2;
      const w = (width | 0) > 0 ? (width | 0) : pixelCount;
      const h = (height | 0) > 0 ? (height | 0) : Math.max(1, Math.floor(pixelCount / w));
      const ox = originX | 0;
      const oy = originY | 0;
      let idx = 0;
      for (let y = 0; y < h && idx < pixelCount; y += 1) {
        const gy = flipY ? ((oy + (h - 1 - y)) | 0) : ((oy + y) | 0);
        for (let x = 0; x < w && idx < pixelCount; x += 1, idx += 1) {
          const base = idx << 2;
          if (data[base + 3] === 0) {
            continue;
          }
          const hv = hashPixelCoord((ox + x) | 0, gy, seed);
          if ((hv & 3) !== 0) {
            continue;
          }
          const mask = ((hv >>> 2) % 7) + 1;
          if (mask & 1) data[base] = data[base] ^ 1;
          if (mask & 2) data[base + 1] = data[base + 1] ^ 1;
          if (mask & 4) data[base + 2] = data[base + 2] ^ 1;
        }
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

      const patchFrameOwnerProto = (FrameCtor) => {
        if (typeof FrameCtor !== 'function' || !FrameCtor.prototype) return;
        const proto = FrameCtor.prototype;
        const cwDesc = RObject.getOwnPropertyDescriptor(proto, 'contentWindow');
        if (cwDesc && typeof cwDesc.get === 'function') {
          const origCwGet = cwDesc.get;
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
        const cdDesc = RObject.getOwnPropertyDescriptor(proto, 'contentDocument');
        if (cdDesc && typeof cdDesc.get === 'function') {
          const origCdGet = cdDesc.get;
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
      patchFrameOwnerProto(G.HTMLIFrameElement);
      patchFrameOwnerProto(G.HTMLFrameElement);
      patchFrameOwnerProto(G.HTMLObjectElement);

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
        safeDefine(screenTarget, 'width', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'height', () => cfg.screenHeight, screenBrandCheck);
        safeDefine(screenTarget, 'availLeft', () => 0, screenBrandCheck);
        safeDefine(screenTarget, 'availTop', calcAvailTop, screenBrandCheck);
        safeDefine(screenTarget, 'availWidth', () => cfg.screenWidth, screenBrandCheck);
        safeDefine(screenTarget, 'availHeight', calcAvailHeight, screenBrandCheck);
        safeDefine(screenTarget, 'colorDepth', () => 24, screenBrandCheck);
        safeDefine(screenTarget, 'pixelDepth', () => 24, screenBrandCheck);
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
          return detectOsKind() === 'win' ? iw + 16 : iw;
        });
        defineWindowReadonlyProp('outerHeight', () => {
          const ih = readWinInnerDim('innerHeight', cfg.screenHeight);
          let toolbarVisible = true;
          try {
            if (win.toolbar && win.toolbar.visible === false) {
              toolbarVisible = false;
            }
          } catch {}
          if (!toolbarVisible) {
            return ih + (detectOsKind() === 'win' ? 39 : 28);
          }
          return ih + chromeToolbarHeight;
        });
      }

      if (typeof G.Intl === 'object' && G.Intl !== null && typeof G.Intl.DateTimeFormat === 'function') {
        const OrigDTF = G.Intl.DateTimeFormat;
        const explicitLocaleInstances = new WeakSet();
        if (OrigDTF.prototype && typeof OrigDTF.prototype.resolvedOptions === 'function') {
          const origResolvedOptions = OrigDTF.prototype.resolvedOptions;
          const patchedResolvedOptions = {
            resolvedOptions(...args) {
              const opts = Reflect.apply(origResolvedOptions, this, args);
              if (opts && typeof opts === 'object' && !explicitLocaleInstances.has(this)) {
                const curLocale = typeof opts.locale === 'string' ? opts.locale : '';
                const curBase = curLocale.split('-')[0].toLowerCase();
                if (!curLocale || curBase !== primaryBaseLang) {
                  opts.locale = primaryLang;
                }
              }
              return opts;
            },
          }.resolvedOptions;
          markAsNative(patchedResolvedOptions, 'resolvedOptions', 0);
          try {
            OrigDTF.prototype.resolvedOptions = patchedResolvedOptions;
          } catch {}
        }
        try {
          const PatchedDTF = function DateTimeFormat(...args) {
            const hasExplicitLocale = args.length > 0 && args[0] !== undefined;
            const effectiveArgs = hasExplicitLocale
              ? args
              : args.length > 1
                ? [primaryLang, ...args.slice(1)]
                : [primaryLang];
            const inst = new.target
              ? Reflect.construct(
                  OrigDTF,
                  effectiveArgs,
                  new.target === PatchedDTF ? OrigDTF : new.target,
                )
              : OrigDTF(...effectiveArgs);
            if (hasExplicitLocale && inst && (typeof inst === 'object' || typeof inst === 'function')) {
              explicitLocaleInstances.add(inst);
            }
            return inst;
          };
          PatchedDTF.prototype = OrigDTF.prototype;
          RObject.setPrototypeOf(PatchedDTF, OrigDTF);
          if (OrigDTF.prototype) {
            RObject.defineProperty(OrigDTF.prototype, 'constructor', {
              value: PatchedDTF,
              writable: true,
              enumerable: false,
              configurable: true,
            });
          }
          markAsNative(PatchedDTF, 'DateTimeFormat', 0);
          RObject.defineProperty(G.Intl, 'DateTimeFormat', {
            value: PatchedDTF,
            writable: true,
            enumerable: false,
            configurable: true,
          });
        } catch {}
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
          const baseProto =
            isInput && typeof RInputDeviceInfo === 'function' && RInputDeviceInfo.prototype
              ? RInputDeviceInfo.prototype
              : typeof RMediaDeviceInfo === 'function' && RMediaDeviceInfo.prototype
                ? RMediaDeviceInfo.prototype
                : RObject.prototype;
          const dev = RObject.create(baseProto);
          safeDefine(dev, 'deviceId', () => '', false);
          safeDefine(dev, 'kind', () => kind, false);
          safeDefine(dev, 'label', () => '', false);
          safeDefine(dev, 'groupId', () => '', false);
          const toJsonFn = markAsNative(
            {
              toJSON() {
                return { deviceId: '', kind, label: '', groupId: '' };
              },
            }.toJSON,
            'toJSON',
            0,
          );
          try {
            RObject.defineProperty(dev, 'toJSON', {
              value: toJsonFn,
              writable: true,
              enumerable: true,
              configurable: true,
            });
          } catch {}
          return dev;
        };
        const enforceMediaBrand = typeof RMediaDevices === 'function' && mediaDevicesTarget === RMediaDevices.prototype;
        const patchedEnumerateDevices = {
          enumerateDevices() {
            if (
              typeof this !== 'object' ||
              this === null ||
              (enforceMediaBrand &&
                (this === RMediaDevices.prototype || !protoIsPrototypeOf(RMediaDevices.prototype, this)))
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
          architecture = r.includes('rtx 40') ? 'ada-lovelace' : 'ampere';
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
                return RPromise.resolve(null);
              },
            }.requestAdapter
          : {
              requestAdapter(...args) {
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
              return nativeVal;
            },
          }.getParameter;
          markAsNative(patchedGetParameter, 'getParameter', 1);
          ctor.prototype.getParameter = patchedGetParameter;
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
          pixels.length === 0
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
        let pIdx = 0;
        for (let y = 0; y < h && pIdx < maxPixels; y += 1) {
          const gy = (oy + y) | 0;
          for (let x = 0; x < w && pIdx < maxPixels; x += 1, pIdx += 1) {
            const base = safeOffset + pIdx * channels;
            if (channels === 4 && pixels[base + 3] === 0) {
              continue;
            }
            const hv = hashPixelCoord((ox + x) | 0, gy, cfg.noiseSeed);
            if ((hv & 3) !== 0) {
              continue;
            }
            const mask = ((hv >>> 2) % 7) + 1;
            if (isFloat) {
              const delta = ((hv & 4) === 0 ? 1 : -1) * 1e-6;
              if (mask & 1) pixels[base] = pixels[base] + delta;
              if (mask & 2) pixels[base + 1] = pixels[base + 1] + delta;
              if (mask & 4) pixels[base + 2] = pixels[base + 2] + delta;
            } else {
              if (mask & 1) pixels[base] = pixels[base] ^ 1;
              if (mask & 2) pixels[base + 1] = pixels[base + 1] ^ 1;
              if (mask & 4) pixels[base + 2] = pixels[base + 2] ^ 1;
            }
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

      const OrigVideoFrame = typeof G.VideoFrame === 'function' ? G.VideoFrame : null;
      if (OrigVideoFrame && (cfg.blockCanvasReadback || cfg.noiseSeed > 0)) {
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
            const fromHtml = isHtmlCanvasSource(src);
            const fromOffscreen = !fromHtml && isOffscreenCanvasSource(src);
            if (fromHtml || fromOffscreen) {
              if (cfg.blockCanvasReadback) {
                throw makeReadbackError(TAINTED_VIDEOFRAME_MSG, PatchedVideoFrame);
              }
              if (cfg.noiseSeed > 0) {
                try {
                  const cloned = fromHtml
                    ? clonePerturbedHtmlCanvas(src)
                    : clonePerturbedOffscreen(src);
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

      if (cfg.noiseSeed > 0) {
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
                    ((cfg.noiseSeed | 0) ^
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
              ((cfg.noiseSeed | 0) ^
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

// CRITICAL: Isolated anti-detect windows must NEVER receive window.claudedeck or any Electron IPC APIs.
const preloadArgv = typeof process !== 'undefined' && Array.isArray(process.argv) ? process.argv : [];
const sanitizedFingerprint = parseSanitizedFingerprintArg(preloadArgv);
if (sanitizedFingerprint) {
  void webFrame.executeJavaScript(buildPageWorldPolicyScript(sanitizedFingerprint), false).catch(
    () => undefined,
  );
}
