import { createHash } from 'node:crypto';
import { FingerprintIdentitySchema, type FingerprintIdentity } from '@claudedeck/shared';

import { buildDeepHardwareParityScript } from './realm-script.js';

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
const DEFAULT_MEMORY_BUCKETS = [4, 8] as const;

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
    if (!Number.isFinite(explicitMemoryGb) || explicitMemoryGb <= 0) {
      throw new RangeError(`memoryGb must be a positive number (received ${explicitMemoryGb})`);
    }
    // W3C Device Memory spec clamps navigator.deviceMemory to {0.25, 0.5, 1, 2, 4, 8}
    if (explicitMemoryGb <= 0.25) return 0.25;
    if (explicitMemoryGb <= 0.5) return 0.5;
    if (explicitMemoryGb <= 1) return 1;
    if (explicitMemoryGb <= 2) return 2;
    if (explicitMemoryGb <= 4) return 4;
    return 8;
  }
  const idx = sha256UInt32(`mv3-mem:${machineId}`) % DEFAULT_MEMORY_BUCKETS.length;
  return DEFAULT_MEMORY_BUCKETS[idx] ?? 8;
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

  const deepHardwareScript = buildDeepHardwareParityScript({
    machineId: validatedIdentity.machineId,
    osPersona: 'linux',
    webglPolicy: validatedIdentity.browserPolicy.webgl,
    canvasPolicy: validatedIdentity.browserPolicy.canvas,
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
  }).replace(/</g, '\\u003c');

  const guestCompanionScript = `(() => {
  'use strict';
  const GUEST_CFG = ${guestCompanionConfig};
  const g = typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : window);

  const ReflectApply = Reflect.apply;
  const ReflectConstruct = Reflect.construct;
  const ObjectDefineProperty = Object.defineProperty;
  const ObjectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const ObjectGetPrototypeOf = Object.getPrototypeOf;
  const ObjectFreeze = Object.freeze;

  const nativeCodeStrings = new WeakMap();
  const origFunctionToString = Function.prototype.toString;

  function maskFunction(fn, name, length) {
    const safeName = typeof name === 'string' ? name : '';
    try {
      if (typeof length === 'number') {
        ObjectDefineProperty(fn, 'length', { value: length, configurable: true });
      }
    } catch (_) {}
    try {
      ObjectDefineProperty(fn, 'name', { value: safeName, configurable: true });
    } catch (_) {}
    nativeCodeStrings.set(fn, 'function ' + safeName + '() { [native code] }');
    return fn;
  }

  function maskGetter(fn, propName) {
    const label = 'get ' + propName;
    try {
      ObjectDefineProperty(fn, 'length', { value: 0, configurable: true });
    } catch (_) {}
    try {
      ObjectDefineProperty(fn, 'name', { value: label, configurable: true });
    } catch (_) {}
    nativeCodeStrings.set(fn, 'function ' + label + '() { [native code] }');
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

  try {
    const patchedToString = makeConciseNativeFn('toString', 0, function () {
      if (typeof this === 'function' && nativeCodeStrings.has(this)) {
        return nativeCodeStrings.get(this);
      }
      return ReflectApply(origFunctionToString, this, arguments);
    });
    ObjectDefineProperty(Function.prototype, 'toString', {
      value: patchedToString,
      writable: true,
      enumerable: false,
      configurable: true,
    });
  } catch (_) {}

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

  function defineMaskedGetter(target, propName, getterBody) {
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) return;
    const existing = ObjectGetOwnPropertyDescriptor(target, propName);
    const actualGetter = ObjectGetOwnPropertyDescriptor(
      {
        get [propName]() {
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
  // 1. Navigator hardwareConcurrency, deviceMemory, language, and languages
  // ---------------------------------------------------------------------------
  try {
    const frozenLanguages = ObjectFreeze([...GUEST_CFG.languages]);
    const patchNavTarget = (navProto) => {
      if (!navProto) return;
      defineMaskedGetter(navProto, 'hardwareConcurrency', () => GUEST_CFG.hardwareConcurrency);
      defineMaskedGetter(navProto, 'deviceMemory', () => GUEST_CFG.deviceMemory);
      defineMaskedGetter(navProto, 'language', () => GUEST_CFG.locale);
      defineMaskedGetter(navProto, 'languages', () => frozenLanguages);
    };

    if (typeof g.Navigator === 'function' && g.Navigator.prototype) {
      patchNavTarget(g.Navigator.prototype);
    }
    if (typeof g.WorkerNavigator === 'function' && g.WorkerNavigator.prototype) {
      patchNavTarget(g.WorkerNavigator.prototype);
    }
    if (
      g.navigator &&
      typeof g.navigator === 'object' &&
      (typeof g.Navigator !== 'function' || !(g.navigator instanceof g.Navigator)) &&
      (typeof g.WorkerNavigator !== 'function' || !(g.navigator instanceof g.WorkerNavigator))
    ) {
      const navProto = ObjectGetPrototypeOf(g.navigator);
      patchNavTarget(navProto && navProto !== Object.prototype ? navProto : g.navigator);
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
  // 3. Deterministic 2D Canvas Noise (when canvasPolicy !== 'block-readback')
  // ---------------------------------------------------------------------------
  if (GUEST_CFG.canvasPolicy !== 'block-readback') {
    try {
      const SEED = GUEST_CFG.machineId;

      function applyCanvasNoiseToBuffer(data, width, height) {
        if (!data || typeof data.length !== 'number' || data.length < 16 || width <= 0 || height <= 0) {
          return;
        }
        const pixelCount = Math.min(Math.floor(data.length / 4), width * height);
        if (pixelCount < 4) return;

        // Collect up to 8 deterministic non-transparent pixels (preferring edge transitions)
        const targets = [];
        const step = Math.max(1, Math.floor(pixelCount / 64));
        const startOffset = hash32(SEED + ':cstart:' + pixelCount) % step;

        for (let p = startOffset; p < pixelCount && targets.length < 8; p += step) {
          const base = p * 4;
          const alpha = data[base + 3];
          if (alpha === 0) continue;
          if (p + 1 < pixelCount) {
            const nextBase = (p + 1) * 4;
            const isEdge =
              data[base] !== data[nextBase] ||
              data[base + 1] !== data[nextBase + 1] ||
              data[base + 2] !== data[nextBase + 2];
            if (isEdge) {
              targets.push(p);
            }
          }
        }

        if (targets.length === 0) {
          for (let p = startOffset; p < pixelCount && targets.length < 4; p += step) {
            if (data[p * 4 + 3] > 0) {
              targets.push(p);
            }
          }
        }

        for (let i = 0; i < targets.length; i += 1) {
          const px = targets[i];
          const ch = hash32(SEED + ':cch:' + px) % 3;
          const delta = (hash32(SEED + ':cdl:' + px) & 1) === 0 ? 1 : -1;
          const idx = px * 4 + ch;
          const cur = data[idx];
          data[idx] = cur >= 255 ? 254 : cur <= 0 ? 1 : cur + delta;
        }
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
        wrapMethod(g.CanvasRenderingContext2D.prototype, 'getImageData', (orig) => function () {
          const imgData = ReflectApply(orig, this, arguments);
          if (imgData && imgData.data) {
            applyCanvasNoiseToBuffer(imgData.data, imgData.width, imgData.height);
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
          (orig) => function () {
            const imgData = ReflectApply(orig, this, arguments);
            if (imgData && imgData.data) {
              applyCanvasNoiseToBuffer(imgData.data, imgData.width, imgData.height);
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

    if (
      typeof g.AnalyserNode === 'function' &&
      g.AnalyserNode.prototype &&
      typeof g.AnalyserNode.prototype.getFloatFrequencyData === 'function'
    ) {
      wrapMethod(
        g.AnalyserNode.prototype,
        'getFloatFrequencyData',
        (origGetFreq) => function (array) {
          const res = ReflectApply(origGetFreq, this, arguments);
          if (array && typeof array.length === 'number') {
            for (let i = 0; i < array.length; i += 4) {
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
