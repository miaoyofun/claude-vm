import { createHash } from 'node:crypto';
import { FingerprintIdentitySchema, type FingerprintIdentity } from '@claudedeck/shared';

import { SAFE_DEVICE_MEMORY_BUCKETS, clampW3cDeviceMemory } from './catalogs.js';
import {
  DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
  EDGE_SAFE_CANVAS_PERTURB_SNIPPET,
  buildDeepHardwareParityScript,
} from './realm-script.js';

export interface GuestChromiumMv3BundleOptions {
  identity: FingerprintIdentity;
  timezone: string;
  locale: string;
  acceptLanguage: string;
  cpuCores?: number;
  memoryGb?: number;
}

export interface GuestChromiumMv3Bundle {
  manifestJson: string;
  injectMainJs: string;
  managedPolicyJson: string;
  extensionDirName: string;
}

const DEFAULT_CPU_BUCKETS = [4, 8, 12, 16] as const;

function sha256UInt32(input: string): number {
  return createHash('sha256').update(input).digest().readUInt32BE(0);
}

function validateIanaTimezone(timezone: string): string {
  const trimmed = timezone.trim();
  if (!trimmed) {
    throw new Error('timezone must be a non-empty IANA timezone identifier');
  }
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: trimmed });
  } catch {
    throw new Error(`Invalid IANA timezone identifier: "${trimmed}"`);
  }
  return trimmed;
}

function validateLocaleTag(locale: string): string {
  const trimmed = locale.trim();
  if (!trimmed) {
    throw new Error('locale must be a non-empty BCP-47 language tag');
  }
  const canonical = Intl.getCanonicalLocales(trimmed);
  if (canonical.length === 0 || !canonical[0]) {
    throw new Error(`Invalid BCP-47 locale tag: "${trimmed}"`);
  }
  return canonical[0];
}

function parseAcceptLanguageList(acceptLanguage: string, primaryLocale: string): string[] {
  const trimmed = acceptLanguage.trim();
  if (!trimmed) {
    throw new Error('acceptLanguage must be a non-empty Accept-Language header value');
  }

  const seenLower = new Set<string>();
  const result: string[] = [];

  const pushTag = (rawTag: string): void => {
    const cleaned = rawTag.trim();
    if (!cleaned || cleaned === '*') return;
    const canonical = Intl.getCanonicalLocales(cleaned)[0];
    if (!canonical) return;
    const key = canonical.toLowerCase();
    if (!seenLower.has(key)) {
      seenLower.add(key);
      result.push(canonical);
    }
  };

  pushTag(primaryLocale);

  for (const entry of trimmed.split(',')) {
    const tagPart = entry.split(';')[0] ?? '';
    if (tagPart.trim()) {
      pushTag(tagPart);
    }
  }

  return result;
}

function resolveCpuCores(machineId: string, explicitCores?: number): number {
  if (explicitCores !== undefined) {
    if (!Number.isInteger(explicitCores) || explicitCores < 1 || explicitCores > 128) {
      throw new RangeError(
        `cpuCores must be an integer between 1 and 128 (received ${explicitCores})`,
      );
    }
    return explicitCores;
  }
  const idx = sha256UInt32(`mv3-cpu:${machineId}`) % DEFAULT_CPU_BUCKETS.length;
  return DEFAULT_CPU_BUCKETS[idx] ?? 8;
}

function resolveDeviceMemoryGb(machineId: string, explicitMemoryGb?: number): number {
  if (explicitMemoryGb !== undefined) {
    return clampW3cDeviceMemory(explicitMemoryGb);
  }
  const idx = sha256UInt32(`mv3-mem:${machineId}`) % SAFE_DEVICE_MEMORY_BUCKETS.length;
  return SAFE_DEVICE_MEMORY_BUCKETS[idx] ?? 8;
}

/**
 * Generates an unpacked Manifest V3 MAIN-world extension bundle + Linux Chromium
 * managed enterprise policy (`/etc/chromium/policies/managed/claudedeck.json`)
 * for Guest VM Chromium instances.
 */
export function buildGuestChromiumMv3Bundle(
  options: GuestChromiumMv3BundleOptions,
): GuestChromiumMv3Bundle {
  const validatedIdentity = FingerprintIdentitySchema.parse(options.identity);
  const timezone = validateIanaTimezone(options.timezone);
  const locale = validateLocaleTag(options.locale);
  const languages = parseAcceptLanguageList(options.acceptLanguage, locale);
  const hardwareConcurrency = resolveCpuCores(validatedIdentity.machineId, options.cpuCores);
  const deviceMemory = resolveDeviceMemoryGb(validatedIdentity.machineId, options.memoryGb);

  const extensionDirName = validatedIdentity.browserPolicy.extensionId;

  const manifest = {
    manifest_version: 3,
    name: validatedIdentity.browserPolicy.extensionName,
    version: '1.0.0',
    description: validatedIdentity.browserPolicy.extensionName,
    content_scripts: [
      {
        matches: ['<all_urls>'],
        js: ['inject-main.js'],
        run_at: 'document_start',
        all_frames: true,
        match_about_blank: true,
        world: 'MAIN',
      },
    ],
  };

  const managedPolicy = {
    ExtensionSettings: {
      '*': {
        installation_mode: 'allowed',
      },
    },
    QuicAllowed: false,
    WebRtcIPHandling: 'disable_non_proxied_udp',
    ForcedLanguages: languages,
    DefaultBrowserSettingEnabled: false,
    BackgroundModeEnabled: false,
    SyncDisabled: true,
    DnsOverHttpsMode: 'off',
    TranslateEnabled: false,
  };

  const mv3RealmGuardToken = createHash('sha256')
    .update(`claudedeck:mv3-wm-token:v1:${validatedIdentity.machineId.trim().toLowerCase()}`)
    .digest('hex')
    .slice(0, 32);

  const deepHardwareScript = buildDeepHardwareParityScript({
    machineId: validatedIdentity.machineId,
    osPersona: 'linux',
    webglPolicy: validatedIdentity.browserPolicy.webgl,
    canvasPolicy: validatedIdentity.browserPolicy.canvas,
    realmGuardToken: mv3RealmGuardToken,
  });

  const blindedMv3Seed = createHash('sha256')
    .update(`claudedeck:mv3-companion-seed:v1:${validatedIdentity.machineId.trim().toLowerCase()}`)
    .digest('hex')
    .slice(0, 32);

  const guestCompanionConfig = JSON.stringify({
    machineId: blindedMv3Seed,
    canvasPolicy: validatedIdentity.browserPolicy.canvas,
    timezone,
    locale,
    languages,
    hardwareConcurrency,
    deviceMemory,
    realmGuardToken: mv3RealmGuardToken,
    sharedNativeMapSymbol: DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
  }).replace(/</g, '\\u003c');

  const guestCompanionScript = `(() => {
  'use strict';
  const GUEST_CFG = ${guestCompanionConfig};
  const g = typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : window);

  const ReflectApply = Reflect.apply;
  const ReflectConstruct = Reflect.construct;
  const ReflectGetOwnPropertyDescriptor = Reflect.getOwnPropertyDescriptor;
  const ObjectDefineProperty = Object.defineProperty;
  const ObjectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const ObjectGetPrototypeOf = Object.getPrototypeOf;
  const ObjectFreeze = Object.freeze;

  const CD_WM_SYM = Symbol.for('__cd_wm_' + GUEST_CFG.realmGuardToken);
  const SHARED_SYM = Symbol.for(GUEST_CFG.sharedNativeMapSymbol);

  function isWeakMapLike(candidate) {
    return Boolean(
      candidate &&
        typeof candidate === 'object' &&
        typeof candidate.has === 'function' &&
        typeof candidate.get === 'function' &&
        typeof candidate.set === 'function',
    );
  }

  function tryProbeToStringMap(candidateGlobal) {
    try {
      if (!candidateGlobal || (typeof candidateGlobal !== 'object' && typeof candidateGlobal !== 'function')) {
        return null;
      }
      const candToString =
        candidateGlobal.Function &&
        candidateGlobal.Function.prototype &&
        candidateGlobal.Function.prototype.toString;
      if (typeof candToString !== 'function') return null;
      const probe = function () {};
      probe[CD_WM_SYM] = GUEST_CFG.realmGuardToken;
      const res = ReflectApply(candToString, probe, []);
      if (isWeakMapLike(res)) return res;
    } catch (_) {}
    return null;
  }

  let alreadyPatchedToString = false;
  let nativeCodeStrings = tryProbeToStringMap(g);
  if (nativeCodeStrings) {
    alreadyPatchedToString = true;
  } else {
    let topCand = null;
    let parentCand = null;
    try { topCand = g.top; } catch (_) {}
    try { parentCand = g.parent; } catch (_) {}
    nativeCodeStrings =
      (topCand && topCand !== g ? tryProbeToStringMap(topCand) : null) ||
      (parentCand && parentCand !== g ? tryProbeToStringMap(parentCand) : null) ||
      new WeakMap();
  }
  const wmHas = Function.prototype.call.bind(nativeCodeStrings.has);
  const wmGet = Function.prototype.call.bind(nativeCodeStrings.get);
  const wmSet = Function.prototype.call.bind(nativeCodeStrings.set);
  const origFunctionToString = Function.prototype.toString;

  function maskFunction(fn, name, length) {
    const safeName = typeof name === 'string' ? name : '';
    try {
      if (typeof length === 'number') {
        ObjectDefineProperty(fn, 'length', { value: length, writable: false, enumerable: false, configurable: true });
      }
    } catch (_) {}
    try {
      ObjectDefineProperty(fn, 'name', { value: safeName, writable: false, enumerable: false, configurable: true });
    } catch (_) {}
    wmSet(nativeCodeStrings, fn, 'function ' + safeName + '() { [native code] }');
    return fn;
  }

  function maskGetter(fn, propName) {
    const label = 'get ' + propName;
    try {
      ObjectDefineProperty(fn, 'length', { value: 0, writable: false, enumerable: false, configurable: true });
    } catch (_) {}
    try {
      ObjectDefineProperty(fn, 'name', { value: label, writable: false, enumerable: false, configurable: true });
    } catch (_) {}
    wmSet(nativeCodeStrings, fn, 'function ' + label + '() { [native code] }');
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

  if (!alreadyPatchedToString) {
    try {
      const patchedToString = makeConciseNativeFn('toString', 0, function () {
        if (typeof this !== 'function') {
          return ReflectApply(origFunctionToString, this, arguments);
        }
        if (wmHas(nativeCodeStrings, this)) {
          return wmGet(nativeCodeStrings, this);
        }
        const nativeSource = ReflectApply(origFunctionToString, this, arguments);
        if (nativeSource === 'function () {}' || nativeSource === 'function(){}') {
          const cdDesc = ReflectGetOwnPropertyDescriptor(this, CD_WM_SYM);
          if (cdDesc && cdDesc.value === GUEST_CFG.realmGuardToken) {
            return nativeCodeStrings;
          }
          const symDesc = ReflectGetOwnPropertyDescriptor(this, SHARED_SYM);
          if (symDesc && symDesc.value === GUEST_CFG.realmGuardToken) {
            return nativeCodeStrings;
          }
        }
        return nativeSource;
      });
      ObjectDefineProperty(Function.prototype, 'toString', {
        value: patchedToString,
        writable: true,
        enumerable: false,
        configurable: true,
      });
    } catch (_) {}
  }

  function wrapMethod(target, propKey, factory) {
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) return;
    let desc = ObjectGetOwnPropertyDescriptor(target, propKey);
    let owner = target;
    while (!desc && owner) {
      owner = ObjectGetPrototypeOf(owner);
      if (owner) desc = ObjectGetOwnPropertyDescriptor(owner, propKey);
    }
    const orig = desc && typeof desc.value === 'function' ? desc.value : target[propKey];
    if (typeof orig !== 'function') return;
    const fnName = String(propKey);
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

  const RTypeError = g.TypeError || TypeError;
  const protoIsPrototypeOf = Function.prototype.call.bind(Object.prototype.isPrototypeOf);
  const objectToString = Function.prototype.call.bind(Object.prototype.toString);

  function defineMaskedGetter(target, propName, getterBody) {
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) return;
    let existing = ObjectGetOwnPropertyDescriptor(target, propName);
    let owner = target;
    while (!existing && owner) {
      owner = ObjectGetPrototypeOf(owner);
      if (owner) existing = ObjectGetOwnPropertyDescriptor(owner, propName);
    }
    const origGet = existing && typeof existing.get === 'function' ? existing.get : null;
    const isNavProto =
      (typeof g.Navigator === 'function' && target === g.Navigator.prototype) ||
      (typeof g.WorkerNavigator === 'function' && target === g.WorkerNavigator.prototype);
    const actualGetter = ObjectGetOwnPropertyDescriptor(
      {
        get [propName]() {
          if (origGet) {
            ReflectApply(origGet, this, []);
            if (isNavProto) {
              const tag = this && typeof this === 'object' ? objectToString(this) : '';
              if (
                !this ||
                typeof this !== 'object' ||
                this === target ||
                (!protoIsPrototypeOf(target, this) &&
                  tag !== '[object Navigator]' &&
                  tag !== '[object WorkerNavigator]')
              ) {
                throw new RTypeError('Illegal invocation');
              }
            }
          } else if (isNavProto) {
            if (g.navigator && typeof g.navigator === 'object') {
              if (this !== g.navigator) {
                throw new RTypeError('Illegal invocation');
              }
            } else if (
              !this ||
              typeof this !== 'object' ||
              this === target ||
              !protoIsPrototypeOf(target, this)
            ) {
              throw new RTypeError('Illegal invocation');
            }
          } else if (target !== g && this !== target) {
            if (!this || typeof this !== 'object' || !protoIsPrototypeOf(target, this)) {
              throw new RTypeError('Illegal invocation');
            }
          }
          return ReflectApply(getterBody, this, []);
        },
      },
      propName,
    ).get;
    maskGetter(actualGetter, propName);
    try {
      ObjectDefineProperty(target, propName, {
        get: actualGetter,
        set: existing ? existing.set : undefined,
        enumerable: existing ? Boolean(existing.enumerable) : true,
        configurable: true,
      });
    } catch (_) {}
  }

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

  // ---------------------------------------------------------------------------
  // 1. Navigator webdriver, hardwareConcurrency, deviceMemory, language, and languages
  // ---------------------------------------------------------------------------
  try {
    const frozenLanguages = ObjectFreeze([...GUEST_CFG.languages]);
    const patchNavTarget = (navProto, includeWebdriver) => {
      if (!navProto) return;
      if (includeWebdriver) {
        defineMaskedGetter(navProto, 'webdriver', () => false);
      }
      defineMaskedGetter(navProto, 'hardwareConcurrency', () => GUEST_CFG.hardwareConcurrency);
      defineMaskedGetter(navProto, 'deviceMemory', () => GUEST_CFG.deviceMemory);
      defineMaskedGetter(navProto, 'language', () => GUEST_CFG.locale);
      defineMaskedGetter(navProto, 'languages', () => frozenLanguages);
    };

    if (typeof g.Navigator === 'function' && g.Navigator.prototype) {
      patchNavTarget(g.Navigator.prototype, true);
    }
    if (typeof g.WorkerNavigator === 'function' && g.WorkerNavigator.prototype) {
      patchNavTarget(g.WorkerNavigator.prototype, false);
    }
    if (
      g.navigator &&
      typeof g.navigator === 'object' &&
      (typeof g.Navigator !== 'function' || !(g.navigator instanceof g.Navigator)) &&
      (typeof g.WorkerNavigator !== 'function' || !(g.navigator instanceof g.WorkerNavigator))
    ) {
      const navProto = ObjectGetPrototypeOf(g.navigator);
      patchNavTarget(navProto && navProto !== Object.prototype ? navProto : g.navigator, true);
    }
  } catch (_) {}

  // ---------------------------------------------------------------------------
  // 2. Intl.DateTimeFormat default timezone & Date.prototype.getTimezoneOffset
  // ---------------------------------------------------------------------------
  try {
    if (g.Intl && typeof g.Intl.DateTimeFormat === 'function') {
      const OrigDateTimeFormat = g.Intl.DateTimeFormat;

      const PatchedDateTimeFormat = function DateTimeFormat(locales, options) {
        const resolvedLocales = locales === undefined ? GUEST_CFG.locale : locales;
        let resolvedOptions = options;
        if (options === undefined) {
          resolvedOptions = { timeZone: GUEST_CFG.timezone };
        } else if (options !== null && typeof options === 'object' && options.timeZone === undefined) {
          resolvedOptions = Object.assign({}, options, { timeZone: GUEST_CFG.timezone });
        }
        if (new.target) {
          return ReflectConstruct(OrigDateTimeFormat, [resolvedLocales, resolvedOptions]);
        }
        return OrigDateTimeFormat(resolvedLocales, resolvedOptions);
      };

      ObjectDefineProperty(PatchedDateTimeFormat, 'prototype', {
        value: OrigDateTimeFormat.prototype,
        writable: false,
        enumerable: false,
        configurable: false,
      });
      try {
        ObjectDefineProperty(OrigDateTimeFormat.prototype, 'constructor', {
          value: PatchedDateTimeFormat,
          writable: true,
          enumerable: false,
          configurable: true,
        });
      } catch (_) {}

      if (typeof OrigDateTimeFormat.supportedLocalesOf === 'function') {
        const supportedFn = makeConciseNativeFn(
          'supportedLocalesOf',
          OrigDateTimeFormat.supportedLocalesOf.length,
          function (locales, options) {
            return ReflectApply(OrigDateTimeFormat.supportedLocalesOf, OrigDateTimeFormat, [
              locales,
              options,
            ]);
          },
        );
        ObjectDefineProperty(PatchedDateTimeFormat, 'supportedLocalesOf', {
          value: supportedFn,
          writable: true,
          enumerable: false,
          configurable: true,
        });
      }

      maskFunction(PatchedDateTimeFormat, 'DateTimeFormat', 0);
      ObjectDefineProperty(g.Intl, 'DateTimeFormat', {
        value: PatchedDateTimeFormat,
        writable: true,
        enumerable: false,
        configurable: true,
      });

      if (typeof g.Date === 'function' && g.Date.prototype) {
        const offsetFormatter = new OrigDateTimeFormat('en-US', {
          timeZone: GUEST_CFG.timezone,
          year: 'numeric',
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hourCycle: 'h23',
        });

        wrapMethod(g.Date.prototype, 'getTimezoneOffset', (origGetOffset) => function () {
          if (!(this instanceof g.Date)) {
            return ReflectApply(origGetOffset, this, arguments);
          }
          const ms = this.getTime();
          if (!Number.isFinite(ms)) return NaN;
          try {
            const parts = offsetFormatter.formatToParts(this);
            let year = 0;
            let month = 1;
            let day = 1;
            let hour = 0;
            let minute = 0;
            let second = 0;
            for (let i = 0; i < parts.length; i += 1) {
              const p = parts[i];
              if (p.type === 'year') year = Number(p.value);
              else if (p.type === 'month') month = Number(p.value);
              else if (p.type === 'day') day = Number(p.value);
              else if (p.type === 'hour') hour = Number(p.value) % 24;
              else if (p.type === 'minute') minute = Number(p.value);
              else if (p.type === 'second') second = Number(p.value);
            }
            const localAsUtc = g.Date.UTC(year, month - 1, day, hour, minute, second);
            const utcSec = Math.floor(ms / 1000) * 1000;
            const diffMin = Math.round((utcSec - localAsUtc) / 60000);
            return diffMin === 0 ? 0 : diffMin;
          } catch (_) {
            return ReflectApply(origGetOffset, this, arguments);
          }
        });
      }
    }
  } catch (_) {}

  // ---------------------------------------------------------------------------
  // 3. Edge-Safe Deterministic 2D Canvas Noise (when canvasPolicy !== 'block-readback')
  // ---------------------------------------------------------------------------
  if (GUEST_CFG.canvasPolicy !== 'block-readback') {
    try {
      const SEED = GUEST_CFG.machineId;

      ${EDGE_SAFE_CANVAS_PERTURB_SNIPPET}

      function applyCanvasNoiseToBuffer(data, width, height, originX, originY) {
        perturbEdgeSafeImageData(data, width, height, originX | 0, originY | 0, SEED, false);
      }

      const origGetImageData2D =
        typeof g.CanvasRenderingContext2D === 'function' &&
        g.CanvasRenderingContext2D.prototype &&
        typeof g.CanvasRenderingContext2D.prototype.getImageData === 'function'
          ? g.CanvasRenderingContext2D.prototype.getImageData
          : null;
      const origPutImageData2D =
        typeof g.CanvasRenderingContext2D === 'function' &&
        g.CanvasRenderingContext2D.prototype &&
        typeof g.CanvasRenderingContext2D.prototype.putImageData === 'function'
          ? g.CanvasRenderingContext2D.prototype.putImageData
          : null;
      const origDrawImage2D =
        typeof g.CanvasRenderingContext2D === 'function' &&
        g.CanvasRenderingContext2D.prototype &&
        typeof g.CanvasRenderingContext2D.prototype.drawImage === 'function'
          ? g.CanvasRenderingContext2D.prototype.drawImage
          : null;

      if (typeof g.CanvasRenderingContext2D === 'function' && g.CanvasRenderingContext2D.prototype) {
        wrapMethod(g.CanvasRenderingContext2D.prototype, 'getImageData', (orig) => function (sx, sy) {
          const imgData = ReflectApply(orig, this, arguments);
          if (imgData && imgData.data) {
            applyCanvasNoiseToBuffer(imgData.data, imgData.width, imgData.height, sx | 0, sy | 0);
          }
          return imgData;
        });
      }

      if (
        typeof g.OffscreenCanvasRenderingContext2D === 'function' &&
        g.OffscreenCanvasRenderingContext2D.prototype
      ) {
        wrapMethod(
          g.OffscreenCanvasRenderingContext2D.prototype,
          'getImageData',
          (orig) => function (sx, sy) {
            const imgData = ReflectApply(orig, this, arguments);
            if (imgData && imgData.data) {
              applyCanvasNoiseToBuffer(imgData.data, imgData.width, imgData.height, sx | 0, sy | 0);
            }
            return imgData;
          },
        );
      }

      function cloneNoisyHtmlCanvas(sourceCanvas) {
        if (
          !sourceCanvas ||
          !g.document ||
          typeof g.document.createElement !== 'function' ||
          !origGetImageData2D ||
          !origPutImageData2D ||
          !origDrawImage2D
        ) {
          return null;
        }
        const w = Number(sourceCanvas.width);
        const h = Number(sourceCanvas.height);
        if (!Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) {
          return null;
        }
        try {
          const clone = g.document.createElement('canvas');
          clone.width = w;
          clone.height = h;
          const ctx = clone.getContext('2d');
          if (!ctx) return null;
          ReflectApply(origDrawImage2D, ctx, [sourceCanvas, 0, 0]);
          const imgData = ReflectApply(origGetImageData2D, ctx, [0, 0, w, h]);
          if (imgData && imgData.data) {
            applyCanvasNoiseToBuffer(imgData.data, w, h);
            ReflectApply(origPutImageData2D, ctx, [imgData, 0, 0]);
          }
          return clone;
        } catch (_) {
          return null;
        }
      }

      if (typeof g.HTMLCanvasElement === 'function' && g.HTMLCanvasElement.prototype) {
        if (typeof g.HTMLCanvasElement.prototype.toDataURL === 'function') {
          wrapMethod(g.HTMLCanvasElement.prototype, 'toDataURL', (origToDataURL) => function () {
            const noisyClone = cloneNoisyHtmlCanvas(this);
            if (noisyClone) {
              return ReflectApply(origToDataURL, noisyClone, arguments);
            }
            return ReflectApply(origToDataURL, this, arguments);
          });
        }
        if (typeof g.HTMLCanvasElement.prototype.toBlob === 'function') {
          wrapMethod(g.HTMLCanvasElement.prototype, 'toBlob', (origToBlob) => function () {
            const noisyClone = cloneNoisyHtmlCanvas(this);
            if (noisyClone) {
              return ReflectApply(origToBlob, noisyClone, arguments);
            }
            return ReflectApply(origToBlob, this, arguments);
          });
        }
      }

      const origGetImageDataOffscreen =
        typeof g.OffscreenCanvasRenderingContext2D === 'function' &&
        g.OffscreenCanvasRenderingContext2D.prototype &&
        typeof g.OffscreenCanvasRenderingContext2D.prototype.getImageData === 'function'
          ? g.OffscreenCanvasRenderingContext2D.prototype.getImageData
          : null;
      const origPutImageDataOffscreen =
        typeof g.OffscreenCanvasRenderingContext2D === 'function' &&
        g.OffscreenCanvasRenderingContext2D.prototype &&
        typeof g.OffscreenCanvasRenderingContext2D.prototype.putImageData === 'function'
          ? g.OffscreenCanvasRenderingContext2D.prototype.putImageData
          : null;
      const origDrawImageOffscreen =
        typeof g.OffscreenCanvasRenderingContext2D === 'function' &&
        g.OffscreenCanvasRenderingContext2D.prototype &&
        typeof g.OffscreenCanvasRenderingContext2D.prototype.drawImage === 'function'
          ? g.OffscreenCanvasRenderingContext2D.prototype.drawImage
          : null;

      if (
        typeof g.OffscreenCanvas === 'function' &&
        g.OffscreenCanvas.prototype &&
        typeof g.OffscreenCanvas.prototype.convertToBlob === 'function'
      ) {
        const OrigOffscreenCanvas = g.OffscreenCanvas;
        wrapMethod(
          g.OffscreenCanvas.prototype,
          'convertToBlob',
          (origConvertToBlob) => function () {
            const w = Number(this && this.width);
            const h = Number(this && this.height);
            if (
              Number.isFinite(w) &&
              Number.isFinite(h) &&
              w > 0 &&
              h > 0 &&
              origGetImageDataOffscreen &&
              origPutImageDataOffscreen &&
              origDrawImageOffscreen
            ) {
              try {
                const clone = new OrigOffscreenCanvas(w, h);
                const ctx = clone.getContext('2d');
                if (ctx) {
                  ReflectApply(origDrawImageOffscreen, ctx, [this, 0, 0]);
                  const imgData = ReflectApply(origGetImageDataOffscreen, ctx, [0, 0, w, h]);
                  if (imgData && imgData.data) {
                    applyCanvasNoiseToBuffer(imgData.data, w, h);
                    ReflectApply(origPutImageDataOffscreen, ctx, [imgData, 0, 0]);
                  }
                  return ReflectApply(origConvertToBlob, clone, arguments);
                }
              } catch (_) {}
            }
            return ReflectApply(origConvertToBlob, this, arguments);
          },
        );
      }
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // 4. Deterministic AudioBuffer & AnalyserNode micro-perturbation
  // ---------------------------------------------------------------------------
  try {
    const AUDIO_SEED = GUEST_CFG.machineId;
    const perturbedChannelsByBuffer = new WeakMap();

    function ensureAudioChannelPerturbed(audioBuf, channelIndex, samples) {
      if (!audioBuf || !samples || typeof samples.length !== 'number' || samples.length === 0) {
        return samples;
      }
      let chSet = perturbedChannelsByBuffer.get(audioBuf);
      if (!chSet) {
        chSet = new Set();
        perturbedChannelsByBuffer.set(audioBuf, chSet);
      }
      const chKey = Number(channelIndex) | 0;
      if (chSet.has(chKey)) {
        return samples;
      }
      chSet.add(chKey);

      const stride = Math.max(1, Math.floor(samples.length / 256));
      for (let i = 0; i < samples.length; i += stride) {
        const s = samples[i];
        if (s !== 0 && Number.isFinite(s)) {
          const h = hash32(AUDIO_SEED + ':aud:' + chKey + ':' + i);
          const delta = (((h & 0xffff) / 0xffff) - 0.5) * 2e-7;
          samples[i] = s + delta;
        }
      }
      return samples;
    }

    if (typeof g.AudioBuffer === 'function' && g.AudioBuffer.prototype) {
      const origGetChannelData =
        typeof g.AudioBuffer.prototype.getChannelData === 'function'
          ? g.AudioBuffer.prototype.getChannelData
          : null;

      if (origGetChannelData) {
        wrapMethod(g.AudioBuffer.prototype, 'getChannelData', (orig) => function (channel) {
          const samples = ReflectApply(orig, this, arguments);
          return ensureAudioChannelPerturbed(this, channel, samples);
        });
      }

      if (typeof g.AudioBuffer.prototype.copyFromChannel === 'function') {
        wrapMethod(
          g.AudioBuffer.prototype,
          'copyFromChannel',
          (origCopy) => function (destination, channelNumber) {
            if (origGetChannelData) {
              try {
                const samples = ReflectApply(origGetChannelData, this, [channelNumber]);
                ensureAudioChannelPerturbed(this, channelNumber, samples);
              } catch (_) {}
            }
            return ReflectApply(origCopy, this, arguments);
          },
        );
      }
    }

    if (typeof g.AnalyserNode === 'function' && g.AnalyserNode.prototype) {
      const analyserProto = g.AnalyserNode.prototype;
      const RAnalyserNode = g.AnalyserNode;
      const RTypeError = g.TypeError || TypeError;

      if (typeof analyserProto.getFloatFrequencyData === 'function') {
        wrapMethod(
          analyserProto,
          'getFloatFrequencyData',
          (origGetFreq) => function (array) {
            if (!(this instanceof RAnalyserNode)) {
              ReflectApply(origGetFreq, this, arguments);
              throw new RTypeError('Illegal invocation');
            }
            const res = ReflectApply(origGetFreq, this, arguments);
            if (array && typeof array.length === 'number' && array.length > 0) {
              const stride = Math.max(1, Math.min(4, Math.floor(array.length / 16) || 1));
              for (let i = 0; i < array.length; i += stride) {
                const v = array[i];
                if (Number.isFinite(v) && v !== 0) {
                  const h = hash32(AUDIO_SEED + ':freq:' + i);
                  array[i] = v + ((((h & 0xffff) / 0xffff) - 0.5) * 2e-4);
                }
              }
            }
            return res;
          },
        );
      }

      if (typeof analyserProto.getFloatTimeDomainData === 'function') {
        wrapMethod(
          analyserProto,
          'getFloatTimeDomainData',
          (origGetFloatTime) => function (array) {
            if (!(this instanceof RAnalyserNode)) {
              ReflectApply(origGetFloatTime, this, arguments);
              throw new RTypeError('Illegal invocation');
            }
            const res = ReflectApply(origGetFloatTime, this, arguments);
            if (array && typeof array.length === 'number' && array.length > 0) {
              const stride = Math.max(1, Math.min(4, Math.floor(array.length / 16) || 1));
              for (let i = 0; i < array.length; i += stride) {
                const v = array[i];
                if (Number.isFinite(v) && v !== 0) {
                  const h = hash32(AUDIO_SEED + ':ftime:' + i);
                  const mag = (1 + ((h >>> 1) & 0x07)) * 1e-6;
                  const sign = (h & 1) === 0 ? 1 : -1;
                  const next = v + sign * mag;
                  array[i] = next > 1 ? v - mag : next < -1 ? v + mag : next;
                }
              }
            }
            return res;
          },
        );
      }

      if (typeof analyserProto.getByteFrequencyData === 'function') {
        wrapMethod(
          analyserProto,
          'getByteFrequencyData',
          (origGetByteFreq) => function (array) {
            if (!(this instanceof RAnalyserNode)) {
              ReflectApply(origGetByteFreq, this, arguments);
              throw new RTypeError('Illegal invocation');
            }
            const res = ReflectApply(origGetByteFreq, this, arguments);
            if (array && typeof array.length === 'number' && array.length > 0) {
              const stride = Math.max(1, Math.min(4, Math.floor(array.length / 16) || 1));
              for (let i = 0; i < array.length; i += stride) {
                const v = array[i];
                if (typeof v === 'number' && v > 0 && v <= 255) {
                  const h = hash32(AUDIO_SEED + ':bfreq:' + i);
                  const delta = (h & 1) === 0 ? 1 : -1;
                  array[i] = v >= 255 ? 254 : v <= 1 ? 2 : v + delta;
                }
              }
            }
            return res;
          },
        );
      }

      if (typeof analyserProto.getByteTimeDomainData === 'function') {
        wrapMethod(
          analyserProto,
          'getByteTimeDomainData',
          (origGetByteTime) => function (array) {
            if (!(this instanceof RAnalyserNode)) {
              ReflectApply(origGetByteTime, this, arguments);
              throw new RTypeError('Illegal invocation');
            }
            const res = ReflectApply(origGetByteTime, this, arguments);
            if (array && typeof array.length === 'number' && array.length > 0) {
              const stride = Math.max(1, Math.min(4, Math.floor(array.length / 16) || 1));
              for (let i = 0; i < array.length; i += stride) {
                const v = array[i];
                if (typeof v === 'number' && v >= 0 && v <= 255 && v !== 128) {
                  const h = hash32(AUDIO_SEED + ':btime:' + i);
                  const delta = (h & 1) === 0 ? 1 : -1;
                  let next = v >= 255 ? 254 : v <= 0 ? 1 : v + delta;
                  if (next === 128) {
                    next = v === 127 ? 126 : 130;
                  }
                  array[i] = next;
                }
              }
            }
            return res;
          },
        );
      }
    }
  } catch (_) {}
})();
`;

  const injectMainJs = `${deepHardwareScript}\n${guestCompanionScript}`;

  return {
    manifestJson: `${JSON.stringify(manifest, null, 2)}\n`,
    injectMainJs,
    managedPolicyJson: `${JSON.stringify(managedPolicy, null, 2)}\n`,
    extensionDirName,
  };
}
