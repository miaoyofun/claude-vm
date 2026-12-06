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
    rawHeight > 2160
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
    let realmAlreadyPatched = false;
    try {
      const probeFn = function () {};
      probeFn[REALM_GUARD_SYM] = true;
      if (Function.prototype.toString.call(probeFn) === cfg.realmGuardToken) {
        realmAlreadyPatched = true;
      }
    } catch {}
    if (realmAlreadyPatched) {
      return;
    }

    const tryAcquireSharedWeakMap = (winCandidate) => {
      try {
        if (!winCandidate || winCandidate === window) return null;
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
    const markAsNative = (fn, name, expectedLength) => {
      if (typeof fn !== 'function') return fn;
      const safeName = typeof name === 'string' ? name : '';
      try {
        Object.defineProperty(fn, 'name', {
          value: safeName,
          writable: false,
          enumerable: false,
          configurable: true,
        });
      } catch {}
      if (typeof expectedLength === 'number') {
        try {
          Object.defineProperty(fn, 'length', {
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

    const origFnToString = Function.prototype.toString;
    const patchedFnToString = {
      toString(...args) {
        if (typeof this !== 'function') {
          return Reflect.apply(origFnToString, this, args);
        }
        if (wmHas(maskedNativeFns, this)) {
          return wmGet(maskedNativeFns, this);
        }
        const nativeSource = Reflect.apply(origFnToString, this, args);
        if (nativeSource === 'function () {}') {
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
      Object.defineProperty(Function.prototype, 'toString', {
        value: patchedFnToString,
        writable: true,
        enumerable: false,
        configurable: true,
      });
    } catch {}

    const protoIsPrototypeOf = Function.prototype.call.bind(Object.prototype.isPrototypeOf);
    const safeDefine = (target, prop, getter, brandCheckCtor) => {
      if (!target) return;
      try {
        const enforceReceiverCheck =
          typeof brandCheckCtor === 'function' ||
          (Boolean(brandCheckCtor) &&
            (typeof window === 'undefined' || target !== window) &&
            typeof target === 'object');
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
                throw new TypeError('Illegal invocation');
              }
            }
            return getter.call(this);
          },
        }[prop];
        markAsNative(nativeGetter, 'get ' + prop, 0);
        Object.defineProperty(target, prop, {
          get: nativeGetter,
          configurable: true,
          enumerable: true,
        });
      } catch {}
    };

    if (typeof window !== 'undefined' && window && window.screen) {
      const rawScreenProto = Object.getPrototypeOf(window.screen);
      const hasDedicatedScreenProto = Boolean(
        rawScreenProto &&
          rawScreenProto !== Object.prototype &&
          Object.getPrototypeOf(rawScreenProto) !== null,
      );
      const screenTarget = hasDedicatedScreenProto ? rawScreenProto : window.screen;
      const screenBrandCheck = hasDedicatedScreenProto
        ? typeof Screen === 'function' && window.screen instanceof Screen
          ? Screen
          : true
        : false;
      const isMacUserAgent = () => {
        try {
          const nav =
            typeof navigator !== 'undefined' && navigator ? navigator : window.navigator;
          const ua = nav && typeof nav.userAgent === 'string' ? nav.userAgent : '';
          return /Macintosh|Mac OS X/i.test(ua);
        } catch {
          return false;
        }
      };
      safeDefine(screenTarget, 'width', () => cfg.screenWidth, screenBrandCheck);
      safeDefine(screenTarget, 'height', () => cfg.screenHeight, screenBrandCheck);
      safeDefine(screenTarget, 'availLeft', () => 0, screenBrandCheck);
      safeDefine(screenTarget, 'availTop', () => (isMacUserAgent() ? 25 : 0), screenBrandCheck);
      safeDefine(screenTarget, 'availWidth', () => cfg.screenWidth, screenBrandCheck);
      safeDefine(
        screenTarget,
        'availHeight',
        () => (isMacUserAgent() ? Math.max(200, cfg.screenHeight - 25) : cfg.screenHeight),
        screenBrandCheck,
      );
      if (hasDedicatedScreenProto) {
        for (const key of ['width', 'height', 'availLeft', 'availTop', 'availWidth', 'availHeight']) {
          try {
            if (Object.prototype.hasOwnProperty.call(window.screen, key)) {
              delete window.screen[key];
            }
          } catch {}
        }
      }
      try {
        const dprDesc = Object.getOwnPropertyDescriptor(window, 'devicePixelRatio');
        if (!dprDesc || dprDesc.configurable !== false) {
          Object.defineProperty(window, 'devicePixelRatio', {
            value: cfg.pixelRatio,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        }
      } catch {}
      const defineWindowCoord = (prop, calcVal) => {
        try {
          const existingDesc = Object.getOwnPropertyDescriptor(window, prop);
          if (existingDesc && existingDesc.configurable === false) return;
          const coordGetter = {
            [prop]() {
              if (
                this == null ||
                (this !== window &&
                  (typeof Window === 'function' ? !(this instanceof Window) : true))
              ) {
                throw new TypeError('Illegal invocation');
              }
              return calcVal();
            },
          }[prop];
          const coordSetter = {
            [prop](val) {
              if (
                this == null ||
                (this !== window &&
                  (typeof Window === 'function' ? !(this instanceof Window) : true))
              ) {
                throw new TypeError('Illegal invocation');
              }
              Object.defineProperty(this, prop, {
                value: val,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            },
          }[prop];
          markAsNative(coordGetter, 'get ' + prop, 0);
          markAsNative(coordSetter, 'set ' + prop, 1);
          Object.defineProperty(window, prop, {
            get: coordGetter,
            set: coordSetter,
            enumerable: true,
            configurable: true,
          });
        } catch {}
      };
      defineWindowCoord('screenX', () => 0);
      defineWindowCoord('screenLeft', () => 0);
      defineWindowCoord('screenY', () => (isMacUserAgent() ? 25 : 0));
      defineWindowCoord('screenTop', () => (isMacUserAgent() ? 25 : 0));
    }

    const frozenLangs = Object.freeze(cfg.languages.slice());
    const primaryLang = frozenLangs[0] || 'en-US';
    const patchNavigatorLikeProto = (navProto, includeWebdriver, brandCtor) => {
      if (!navProto) return;
      safeDefine(navProto, 'language', () => primaryLang, brandCtor);
      safeDefine(navProto, 'languages', () => frozenLangs, brandCtor);
      if (includeWebdriver) {
        safeDefine(navProto, 'webdriver', () => false, brandCtor);
      } else if (Object.prototype.hasOwnProperty.call(navProto, 'webdriver')) {
        try {
          delete navProto.webdriver;
        } catch {}
      }
      safeDefine(navProto, 'hardwareConcurrency', () => cfg.hardwareConcurrency, brandCtor);
      safeDefine(navProto, 'deviceMemory', () => cfg.deviceMemory, brandCtor);
    };

    if (typeof Navigator !== 'undefined' && Navigator.prototype) {
      const navBrand =
        typeof navigator !== 'undefined' && navigator instanceof Navigator ? Navigator : true;
      patchNavigatorLikeProto(Navigator.prototype, true, navBrand);
      if (typeof Navigator.prototype.getBattery === 'function') {
        const hasBatteryCtor =
          typeof BatteryManager === 'function' && Boolean(BatteryManager.prototype);
        const backingEventTarget =
          typeof EventTarget === 'function'
            ? (() => {
                try {
                  return new EventTarget();
                } catch {
                  return null;
                }
              })()
            : null;
        const eventTargetProto =
          typeof EventTarget === 'function' && EventTarget.prototype
            ? EventTarget.prototype
            : Object.prototype;
        const batteryProto = hasBatteryCtor
          ? BatteryManager.prototype
          : Object.create(eventTargetProto);
        const syntheticBattery = Object.create(batteryProto);
        const batteryBrand = hasBatteryCtor ? BatteryManager : true;

        safeDefine(batteryProto, 'charging', () => true, batteryBrand);
        safeDefine(batteryProto, 'chargingTime', () => 0, batteryBrand);
        safeDefine(batteryProto, 'dischargingTime', () => Infinity, batteryBrand);
        safeDefine(batteryProto, 'level', () => 1, batteryBrand);

        const handlerStore = new WeakMap();
        const getHandlerMap = (inst) => {
          let map = handlerStore.get(inst);
          if (!map) {
            map = Object.create(null);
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
                  (hasBatteryCtor && !(this instanceof BatteryManager))
                ) {
                  throw new TypeError('Illegal invocation');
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
                  (hasBatteryCtor && !(this instanceof BatteryManager))
                ) {
                  throw new TypeError('Illegal invocation');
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
            Object.defineProperty(batteryProto, evProp, {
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
                throw new TypeError('Illegal invocation');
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
                throw new TypeError('Illegal invocation');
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
                throw new TypeError('Illegal invocation');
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
            Object.defineProperty(batteryProto, fnName, {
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
              this === Navigator.prototype ||
              !protoIsPrototypeOf(Navigator.prototype, this)
            ) {
              return Promise.reject(new TypeError('Illegal invocation'));
            }
            return Promise.resolve(syntheticBattery);
          },
        }.getBattery;
        markAsNative(patchedGetBattery, 'getBattery', 0);
        Navigator.prototype.getBattery = patchedGetBattery;
      }
    }

    if (typeof WorkerNavigator !== 'undefined' && WorkerNavigator.prototype) {
      const workerNavBrand =
        typeof navigator !== 'undefined' && navigator instanceof WorkerNavigator
          ? WorkerNavigator
          : true;
      patchNavigatorLikeProto(WorkerNavigator.prototype, false, workerNavBrand);
    } else if (
      typeof Navigator === 'undefined' &&
      typeof navigator !== 'undefined' &&
      navigator
    ) {
      const isWorkerGlobal =
        typeof DedicatedWorkerGlobalScope !== 'undefined' ||
        typeof SharedWorkerGlobalScope !== 'undefined' ||
        typeof ServiceWorkerGlobalScope !== 'undefined' ||
        (typeof window === 'undefined' && typeof importScripts === 'function');
      const fallbackNavProto = Object.getPrototypeOf(navigator);
      const hasDedicatedNavProto = Boolean(
        fallbackNavProto &&
          fallbackNavProto !== Object.prototype &&
          Object.getPrototypeOf(fallbackNavProto) !== null,
      );
      patchNavigatorLikeProto(
        hasDedicatedNavProto ? fallbackNavProto : navigator,
        !isWorkerGlobal,
        hasDedicatedNavProto,
      );
    }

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
        typeof GPUAdapterInfo !== 'undefined' && Boolean(GPUAdapterInfo.prototype);
      const infoProto = hasGpuInfoProto ? GPUAdapterInfo.prototype : Object.prototype;
      const infoObj = Object.create(infoProto);
      const infoTarget = hasGpuInfoProto ? GPUAdapterInfo.prototype : infoObj;
      const infoBrand = hasGpuInfoProto ? GPUAdapterInfo : false;
      safeDefine(infoTarget, 'vendor', () => vendor, infoBrand);
      safeDefine(infoTarget, 'architecture', () => architecture, infoBrand);
      safeDefine(infoTarget, 'device', () => '', infoBrand);
      safeDefine(infoTarget, 'description', () => '', infoBrand);
      safeDefine(infoTarget, 'subgroupMinSize', () => subgroupMinSize, infoBrand);
      safeDefine(infoTarget, 'subgroupMaxSize', () => subgroupMaxSize, infoBrand);
      safeDefine(infoTarget, 'isFallbackAdapter', () => isFallbackAdapter, infoBrand);
      return Object.freeze(infoObj);
    };

    const spoofedGpuInfo = cfg.disableWebgl ? null : deriveWebGpuAdapterInfo();
    const sanitizedAdapters = new WeakSet();
    const sanitizeGpuAdapter = (adapter) => {
      if (!adapter || typeof adapter !== 'object' || !spoofedGpuInfo) return adapter;
      if (sanitizedAdapters.has(adapter)) return adapter;
      sanitizedAdapters.add(adapter);
      if (typeof GPUAdapter !== 'undefined' && GPUAdapter.prototype && adapter instanceof GPUAdapter) {
        if (Object.prototype.hasOwnProperty.call(adapter, 'info')) {
          try {
            delete adapter.info;
          } catch {}
        }
        if (Object.prototype.hasOwnProperty.call(adapter, 'info')) {
          safeDefine(adapter, 'info', () => spoofedGpuInfo);
        }
      } else {
        safeDefine(adapter, 'info', () => spoofedGpuInfo);
      }
      if (
        typeof adapter.requestAdapterInfo === 'function' &&
        Object.prototype.hasOwnProperty.call(adapter, 'requestAdapterInfo')
      ) {
        const patchedReqInfo = {
          requestAdapterInfo() {
            return Promise.resolve(spoofedGpuInfo);
          },
        }.requestAdapterInfo;
        markAsNative(patchedReqInfo, 'requestAdapterInfo', 0);
        try {
          adapter.requestAdapterInfo = patchedReqInfo;
        } catch {}
      }
      return adapter;
    };

    if (!cfg.disableWebgl && spoofedGpuInfo && typeof GPUAdapter !== 'undefined' && GPUAdapter.prototype) {
      safeDefine(GPUAdapter.prototype, 'info', () => spoofedGpuInfo, GPUAdapter);
      if (typeof GPUAdapter.prototype.requestAdapterInfo === 'function') {
        const protoReqInfo = {
          requestAdapterInfo() {
            return Promise.resolve(spoofedGpuInfo);
          },
        }.requestAdapterInfo;
        markAsNative(protoReqInfo, 'requestAdapterInfo', 0);
        try {
          GPUAdapter.prototype.requestAdapterInfo = protoReqInfo;
        } catch {}
      }
    }

    if (!cfg.disableWebgl && spoofedGpuInfo && typeof GPUDevice !== 'undefined' && GPUDevice.prototype) {
      safeDefine(GPUDevice.prototype, 'adapterInfo', () => spoofedGpuInfo, GPUDevice);
    }

    let gpuPrototypePatched = false;
    if (typeof GPU !== 'undefined' && GPU.prototype && typeof GPU.prototype.requestAdapter === 'function') {
      const origProtoRequestAdapter = GPU.prototype.requestAdapter;
      const patchedProtoRequestAdapter = cfg.disableWebgl
        ? {
            requestAdapter() {
              return Promise.resolve(null);
            },
          }.requestAdapter
        : {
            requestAdapter(...args) {
              return Promise.resolve(origProtoRequestAdapter.apply(this, args)).then((adapter) =>
                sanitizeGpuAdapter(adapter),
              );
            },
          }.requestAdapter;
      markAsNative(patchedProtoRequestAdapter, 'requestAdapter', 0);
      try {
        GPU.prototype.requestAdapter = patchedProtoRequestAdapter;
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
        (!gpuPrototypePatched || Object.prototype.hasOwnProperty.call(gpuObj, 'requestAdapter'))
      ) {
        const origInstanceReq = gpuObj.requestAdapter;
        const patchedInstanceReq = cfg.disableWebgl
          ? {
              requestAdapter() {
                return Promise.resolve(null);
              },
            }.requestAdapter
          : {
              requestAdapter(...args) {
                return Promise.resolve(origInstanceReq.apply(this, args)).then((adapter) =>
                  sanitizeGpuAdapter(adapter),
                );
              },
            }.requestAdapter;
        markAsNative(patchedInstanceReq, 'requestAdapter', 0);
        try {
          Object.defineProperty(gpuObj, 'requestAdapter', {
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
      const desc = Object.getOwnPropertyDescriptor(targetObj, 'gpu');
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

    if (typeof Navigator !== 'undefined' && Navigator.prototype) {
      wrapNavigatorGpuProperty(Navigator.prototype, true);
    }
    if (typeof WorkerNavigator !== 'undefined' && WorkerNavigator.prototype) {
      wrapNavigatorGpuProperty(WorkerNavigator.prototype, true);
    }
    if (typeof navigator !== 'undefined' && navigator) {
      if (Object.prototype.hasOwnProperty.call(navigator, 'gpu')) {
        wrapNavigatorGpuProperty(navigator, false);
      } else {
        const navProto = Object.getPrototypeOf(navigator);
        if (
          navProto &&
          navProto !== Object.prototype &&
          Object.getPrototypeOf(navProto) !== null &&
          (typeof Navigator === 'undefined' || navProto !== Navigator.prototype) &&
          (typeof WorkerNavigator === 'undefined' || navProto !== WorkerNavigator.prototype)
        ) {
          wrapNavigatorGpuProperty(navProto, true);
        }
      }
    }

    const origDocCreateElement =
      typeof document !== 'undefined' && document && typeof document.createElement === 'function'
        ? document.createElement
        : null;
    const origHtmlGetContext =
      typeof HTMLCanvasElement !== 'undefined' &&
      HTMLCanvasElement.prototype &&
      typeof HTMLCanvasElement.prototype.getContext === 'function'
        ? HTMLCanvasElement.prototype.getContext
        : null;
    const origToDataURL =
      typeof HTMLCanvasElement !== 'undefined' &&
      HTMLCanvasElement.prototype &&
      typeof HTMLCanvasElement.prototype.toDataURL === 'function'
        ? HTMLCanvasElement.prototype.toDataURL
        : null;
    const origToBlob =
      typeof HTMLCanvasElement !== 'undefined' &&
      HTMLCanvasElement.prototype &&
      typeof HTMLCanvasElement.prototype.toBlob === 'function'
        ? HTMLCanvasElement.prototype.toBlob
        : null;
    const origCtx2dGetImageData =
      typeof CanvasRenderingContext2D !== 'undefined' &&
      CanvasRenderingContext2D.prototype &&
      typeof CanvasRenderingContext2D.prototype.getImageData === 'function'
        ? CanvasRenderingContext2D.prototype.getImageData
        : null;
    const origCtx2dPutImageData =
      typeof CanvasRenderingContext2D !== 'undefined' &&
      CanvasRenderingContext2D.prototype &&
      typeof CanvasRenderingContext2D.prototype.putImageData === 'function'
        ? CanvasRenderingContext2D.prototype.putImageData
        : null;
    const origCtx2dDrawImage =
      typeof CanvasRenderingContext2D !== 'undefined' &&
      CanvasRenderingContext2D.prototype &&
      typeof CanvasRenderingContext2D.prototype.drawImage === 'function'
        ? CanvasRenderingContext2D.prototype.drawImage
        : null;

    const OrigOffscreenCanvas = typeof OffscreenCanvas === 'function' ? OffscreenCanvas : null;
    const origOffscreenGetContext =
      typeof OffscreenCanvas !== 'undefined' &&
      OffscreenCanvas.prototype &&
      typeof OffscreenCanvas.prototype.getContext === 'function'
        ? OffscreenCanvas.prototype.getContext
        : null;
    const origOffscreenConvertToBlob =
      typeof OffscreenCanvas !== 'undefined' &&
      OffscreenCanvas.prototype &&
      typeof OffscreenCanvas.prototype.convertToBlob === 'function'
        ? OffscreenCanvas.prototype.convertToBlob
        : null;
    const origOffscreenCtx2dGetImageData =
      typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
      OffscreenCanvasRenderingContext2D.prototype &&
      typeof OffscreenCanvasRenderingContext2D.prototype.getImageData === 'function'
        ? OffscreenCanvasRenderingContext2D.prototype.getImageData
        : null;
    const origOffscreenCtx2dPutImageData =
      typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
      OffscreenCanvasRenderingContext2D.prototype &&
      typeof OffscreenCanvasRenderingContext2D.prototype.putImageData === 'function'
        ? OffscreenCanvasRenderingContext2D.prototype.putImageData
        : null;
    const origOffscreenCtx2dDrawImage =
      typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
      OffscreenCanvasRenderingContext2D.prototype &&
      typeof OffscreenCanvasRenderingContext2D.prototype.drawImage === 'function'
        ? OffscreenCanvasRenderingContext2D.prototype.drawImage
        : null;

    const canvas2dContexts = new WeakMap();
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

    const shouldTrack2d = !cfg.blockCanvasReadback && cfg.noiseSeed > 0;
    if (cfg.disableWebgl || shouldTrack2d) {
      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype && origHtmlGetContext) {
        const patchedHtmlGetContext = {
          getContext(type, ...rest) {
            if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
              return null;
            }
            const ctx = origHtmlGetContext.call(this, type, ...rest);
            if (shouldTrack2d && ctx && typeof type === 'string' && type.toLowerCase() === '2d') {
              canvas2dContexts.set(this, ctx);
            }
            return ctx;
          },
        }.getContext;
        markAsNative(patchedHtmlGetContext, 'getContext', 1);
        HTMLCanvasElement.prototype.getContext = patchedHtmlGetContext;
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype && origOffscreenGetContext) {
        const patchedOffscreenGetContext = {
          getContext(type, ...rest) {
            if (cfg.disableWebgl && isBlockedGpuContextType(type)) {
              return null;
            }
            const ctx = origOffscreenGetContext.call(this, type, ...rest);
            if (shouldTrack2d && ctx && typeof type === 'string' && type.toLowerCase() === '2d') {
              canvas2dContexts.set(this, ctx);
            }
            return ctx;
          },
        }.getContext;
        markAsNative(patchedOffscreenGetContext, 'getContext', 1);
        OffscreenCanvas.prototype.getContext = patchedOffscreenGetContext;
      }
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
        typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : null,
      );
      wrapWebglGetParameter(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
    }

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

    const lastPboReadParams = new WeakMap();
    const viewTagOf = Function.prototype.call.bind(Object.prototype.toString);
    const isDataViewObj = (v) => Boolean(v && ArrayBuffer.isView(v) && viewTagOf(v) === '[object DataView]');
    const perturbWebglPixelView = (pixels, dstOffset, ox, oy, w, h, fmt, maxElemCount) => {
      if (
        !pixels ||
        !ArrayBuffer.isView(pixels) ||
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
              if (pixels && ArrayBuffer.isView(pixels) && typeof pixels.fill === 'function') {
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
            if (dstData && ArrayBuffer.isView(dstData)) {
              if (isDataViewObj(dstData)) {
                new Uint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength).fill(0);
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
          if (!dstData || !ArrayBuffer.isView(dstData)) return ret;
          const dstOffset =
            args.length >= 4 && typeof args[3] === 'number' ? Math.max(0, args[3] >>> 0) : 0;
          const reqLen =
            args.length >= 5 && typeof args[4] === 'number' && args[4] >>> 0 > 0
              ? args[4] >>> 0
              : 0;
          const pboMeta = this && typeof this === 'object' ? lastPboReadParams.get(this) : null;
          if (isDataViewObj(dstData)) {
            const byteView = new Uint8Array(dstData.buffer, dstData.byteOffset, dstData.byteLength);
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
        typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : null,
      );
      wrapWebglReadPixels(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
      wrapWebgl2GetBufferSubData(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
    }

    if (cfg.blockCanvasReadback) {
      const makeReadbackError = () =>
        typeof DOMException === 'function'
          ? new DOMException('Canvas readback is blocked by isolation policy.', 'SecurityError')
          : Object.assign(new Error('Canvas readback is blocked by isolation policy.'), {
              name: 'SecurityError',
            });

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        const blockedToDataURL = {
          toDataURL() {
            throw makeReadbackError();
          },
        }.toDataURL;
        const blockedToBlob = {
          toBlob() {
            throw makeReadbackError();
          },
        }.toBlob;
        markAsNative(blockedToDataURL, 'toDataURL', 0);
        markAsNative(blockedToBlob, 'toBlob', 1);
        HTMLCanvasElement.prototype.toDataURL = blockedToDataURL;
        HTMLCanvasElement.prototype.toBlob = blockedToBlob;
      }

      if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
        const blockedGetImageData = {
          getImageData() {
            throw makeReadbackError();
          },
        }.getImageData;
        markAsNative(blockedGetImageData, 'getImageData', 4);
        CanvasRenderingContext2D.prototype.getImageData = blockedGetImageData;
      }

      if (
        typeof OffscreenCanvasRenderingContext2D !== 'undefined' &&
        OffscreenCanvasRenderingContext2D.prototype
      ) {
        const blockedOffscreenGetImageData = {
          getImageData() {
            throw makeReadbackError();
          },
        }.getImageData;
        markAsNative(blockedOffscreenGetImageData, 'getImageData', 4);
        OffscreenCanvasRenderingContext2D.prototype.getImageData = blockedOffscreenGetImageData;
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype) {
        const blockedConvertToBlob = {
          convertToBlob() {
            return Promise.reject(makeReadbackError());
          },
        }.convertToBlob;
        markAsNative(blockedConvertToBlob, 'convertToBlob', 0);
        OffscreenCanvas.prototype.convertToBlob = blockedConvertToBlob;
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
        typeof CanvasRenderingContext2D !== 'undefined' ? CanvasRenderingContext2D : null,
        origCtx2dGetImageData,
      );
      wrap2dGetImageData(
        typeof OffscreenCanvasRenderingContext2D !== 'undefined'
          ? OffscreenCanvasRenderingContext2D
          : null,
        origOffscreenCtx2dGetImageData,
      );

      const clonePerturbedHtmlCanvas = (srcCanvas) => {
        if (
          !srcCanvas ||
          !origDocCreateElement ||
          !origHtmlGetContext ||
          !origCtx2dGetImageData ||
          !origCtx2dPutImageData ||
          typeof document === 'undefined' ||
          !document
        ) {
          return null;
        }
        const w = srcCanvas.width | 0;
        const h = srcCanvas.height | 0;
        if (w <= 0 || h <= 0) return null;
        const scratch = origDocCreateElement.call(document, 'canvas');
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
        perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, !knownSrcCtx);
        origCtx2dPutImageData.call(scratchCtx, imgData, 0, 0);
        return scratch;
      };

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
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
          HTMLCanvasElement.prototype.toDataURL = patchedToDataURL;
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
          HTMLCanvasElement.prototype.toBlob = patchedToBlob;
        }
      }

      if (
        typeof OffscreenCanvas !== 'undefined' &&
        OffscreenCanvas.prototype &&
        origOffscreenConvertToBlob
      ) {
        const getImgFn = origOffscreenCtx2dGetImageData || origCtx2dGetImageData;
        const putImgFn = origOffscreenCtx2dPutImageData || origCtx2dPutImageData;
        const drawImgFn = origOffscreenCtx2dDrawImage || origCtx2dDrawImage;
        const clonePerturbedOffscreen = (srcOffscreen) => {
          if (
            !srcOffscreen ||
            !OrigOffscreenCanvas ||
            !origOffscreenGetContext ||
            !getImgFn ||
            !putImgFn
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
            imgData = getImgFn.call(knownSrcCtx, 0, 0, w, h);
          } else if (drawImgFn) {
            drawImgFn.call(scratchCtx, srcOffscreen, 0, 0);
            imgData = getImgFn.call(scratchCtx, 0, 0, w, h);
          }
          if (!imgData || !imgData.data) return null;
          perturbImageDataAtOrigin(imgData.data, w, h, 0, 0, cfg.noiseSeed, !knownSrcCtx);
          putImgFn.call(scratchCtx, imgData, 0, 0);
          return scratch;
        };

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
        OffscreenCanvas.prototype.convertToBlob = patchedConvertToBlob;
      }
    }

    if (cfg.noiseSeed > 0) {
      const objToString = Function.prototype.call.bind(Object.prototype.toString);
      const isFloat32View = (v) =>
        Boolean(v && ArrayBuffer.isView(v) && objToString(v) === '[object Float32Array]');
      if (
        typeof AudioBuffer !== 'undefined' &&
        AudioBuffer.prototype &&
        typeof AudioBuffer.prototype.getChannelData === 'function'
      ) {
        const origGetChannelData = AudioBuffer.prototype.getChannelData;
        const origCopyFromChannel =
          typeof AudioBuffer.prototype.copyFromChannel === 'function'
            ? AudioBuffer.prototype.copyFromChannel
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
        AudioBuffer.prototype.getChannelData = patchedGetChannelData;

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
          AudioBuffer.prototype.copyFromChannel = patchedCopyFromChannel;
        }
      }

      if (typeof AnalyserNode !== 'undefined' && AnalyserNode.prototype) {
        const perturbAnalyserArray = (arr, modeSalt) => {
          if (!isFloat32View(arr) || arr.length === 0) return;
          const len = arr.length;
          let s =
            ((cfg.noiseSeed | 0) ^
              Math.imul(modeSalt | 0, 2654435761) ^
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

        if (typeof AnalyserNode.prototype.getFloatFrequencyData === 'function') {
          const origGetFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
          const patchedGetFloatFreq = {
            getFloatFrequencyData(...args) {
              const ret = Reflect.apply(origGetFloatFreq, this, args);
              perturbAnalyserArray(args[0], 11);
              return ret;
            },
          }.getFloatFrequencyData;
          markAsNative(patchedGetFloatFreq, 'getFloatFrequencyData', 1);
          AnalyserNode.prototype.getFloatFrequencyData = patchedGetFloatFreq;
        }

        if (typeof AnalyserNode.prototype.getFloatTimeDomainData === 'function') {
          const origGetFloatTime = AnalyserNode.prototype.getFloatTimeDomainData;
          const patchedGetFloatTime = {
            getFloatTimeDomainData(...args) {
              const ret = Reflect.apply(origGetFloatTime, this, args);
              perturbAnalyserArray(args[0], 23);
              return ret;
            },
          }.getFloatTimeDomainData;
          markAsNative(patchedGetFloatTime, 'getFloatTimeDomainData', 1);
          AnalyserNode.prototype.getFloatTimeDomainData = patchedGetFloatTime;
        }
      }
    }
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
