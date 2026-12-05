import { webFrame } from 'electron';

const FP_ARG_PREFIX = '--claudedeck-fp-b64=';
const LANG_TAG_REGEX = /^[a-z]{2}(?:-[A-Z]{2})?$/;
const WEBGL_TEXT_REGEX = /^[A-Za-z0-9 ._,():/-]{2,128}$/;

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
  });

  return `(() => {
    'use strict';
    const cfg = Object.freeze(${safeConfigLiteral});
    const safeDefine = (target, prop, getter) => {
      if (!target) return;
      try {
        Object.defineProperty(target, prop, {
          get: getter,
          configurable: true,
          enumerable: true,
        });
      } catch {}
    };

    if (typeof window !== 'undefined' && window.screen) {
      safeDefine(window.screen, 'width', () => cfg.screenWidth);
      safeDefine(window.screen, 'height', () => cfg.screenHeight);
      safeDefine(window.screen, 'availWidth', () => cfg.screenWidth);
      safeDefine(window.screen, 'availHeight', () => cfg.screenHeight);
      safeDefine(window, 'devicePixelRatio', () => cfg.pixelRatio);
    }

    if (typeof Navigator !== 'undefined' && Navigator.prototype) {
      const frozenLangs = Object.freeze(cfg.languages.slice());
      const primaryLang = frozenLangs[0] || 'en-US';
      safeDefine(Navigator.prototype, 'language', () => primaryLang);
      safeDefine(Navigator.prototype, 'languages', () => frozenLangs);
      safeDefine(Navigator.prototype, 'webdriver', () => false);
      safeDefine(Navigator.prototype, 'hardwareConcurrency', () => cfg.hardwareConcurrency);
      safeDefine(Navigator.prototype, 'deviceMemory', () => cfg.deviceMemory);
      if (
        typeof Navigator.prototype.getBattery === 'function' &&
        Navigator.prototype.getBattery.name !== 'patchedGetBattery'
      ) {
        const syntheticBattery = Object.freeze({
          charging: true,
          chargingTime: 0,
          dischargingTime: Infinity,
          level: 1,
          onchargingchange: null,
          onchargingtimechange: null,
          ondischargingtimechange: null,
          onlevelchange: null,
          addEventListener() {},
          removeEventListener() {},
          dispatchEvent() {
            return false;
          },
        });
        Navigator.prototype.getBattery = function patchedGetBattery() {
          return Promise.resolve(syntheticBattery);
        };
      }
    }

    if (cfg.disableWebgl) {
      const isWebglType = (contextType) => {
        if (typeof contextType !== 'string') return false;
        const lower = contextType.toLowerCase();
        return (
          lower === 'webgl' ||
          lower === 'experimental-webgl' ||
          lower === 'webgl2' ||
          lower === 'experimental-webgl2'
        );
      };

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        const origGetContext = HTMLCanvasElement.prototype.getContext;
        if (typeof origGetContext === 'function') {
          HTMLCanvasElement.prototype.getContext = function patchedGetContext(type, ...rest) {
            if (isWebglType(type)) {
              return null;
            }
            return origGetContext.call(this, type, ...rest);
          };
        }
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype) {
        const origOffscreenGetContext = OffscreenCanvas.prototype.getContext;
        if (typeof origOffscreenGetContext === 'function') {
          OffscreenCanvas.prototype.getContext = function patchedOffscreenGetContext(type, ...rest) {
            if (isWebglType(type)) {
              return null;
            }
            return origOffscreenGetContext.call(this, type, ...rest);
          };
        }
      }
    } else if (cfg.webglVendor && cfg.webglRenderer) {
      const wrapWebglGetParameter = (ctor) => {
        if (!ctor || !ctor.prototype) return;
        const origGetParameter = ctor.prototype.getParameter;
        if (
          typeof origGetParameter !== 'function' ||
          origGetParameter.name === 'patchedGetParameter'
        ) {
          return;
        }
        ctor.prototype.getParameter = function patchedGetParameter(pname) {
          if (pname === 0x9245) return cfg.webglVendor;
          if (pname === 0x9246) return cfg.webglRenderer;
          return origGetParameter.call(this, pname);
        };
      };
      wrapWebglGetParameter(
        typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : null,
      );
      wrapWebglGetParameter(
        typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null,
      );
    }

    if (cfg.blockCanvasReadback) {
      const makeReadbackError = () =>
        new DOMException('Canvas readback is blocked by isolation policy.', 'SecurityError');

      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        HTMLCanvasElement.prototype.toDataURL = function blockedToDataURL() {
          throw makeReadbackError();
        };
        HTMLCanvasElement.prototype.toBlob = function blockedToBlob() {
          throw makeReadbackError();
        };
      }

      if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
        CanvasRenderingContext2D.prototype.getImageData = function blockedGetImageData() {
          throw makeReadbackError();
        };
      }

      if (typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas.prototype) {
        OffscreenCanvas.prototype.convertToBlob = function blockedConvertToBlob() {
          return Promise.reject(makeReadbackError());
        };
      }
    } else if (cfg.noiseSeed > 0) {
      if (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype) {
        const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
        if (typeof origGetImageData === 'function') {
          CanvasRenderingContext2D.prototype.getImageData = function patchedGetImageData(
            sx,
            sy,
            sw,
            sh,
            ...rest
          ) {
            const imageData =
              rest.length > 0
                ? origGetImageData.call(this, sx, sy, sw, sh, ...rest)
                : origGetImageData.call(this, sx, sy, sw, sh);
            if (imageData && imageData.data && imageData.data.length >= 4) {
              const data = imageData.data;
              const pixelCount = data.length >>> 2;
              let s =
                ((cfg.noiseSeed | 0) ^
                  Math.imul(sx | 0, 73856093) ^
                  Math.imul(sy | 0, 19349663) ^
                  Math.imul(sw | 0, 83492791) ^
                  Math.imul(sh | 0, 2654435761)) >>>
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
              const maxPerturbations = Math.min(pixelCount, 16);
              const stride = Math.max(1, Math.floor(pixelCount / maxPerturbations));
              let p = 0;
              let perturbed = 0;
              while (p < pixelCount && perturbed < maxPerturbations) {
                const base = p * 4;
                if (data[base + 3] === 0) {
                  p += 1;
                  continue;
                }
                const r = nextRand();
                data[base] = (data[base] & 0xfe) | (r & 1);
                data[base + 1] = (data[base + 1] & 0xfe) | ((r >>> 1) & 1);
                data[base + 2] = (data[base + 2] & 0xfe) | ((r >>> 2) & 1);
                perturbed += 1;
                p += stride;
              }
            }
            return imageData;
          };
        }
      }
    }

    if (cfg.noiseSeed > 0) {
      if (
        typeof AudioBuffer !== 'undefined' &&
        AudioBuffer.prototype &&
        typeof AudioBuffer.prototype.getChannelData === 'function' &&
        AudioBuffer.prototype.getChannelData.name !== 'patchedGetChannelData'
      ) {
        const origGetChannelData = AudioBuffer.prototype.getChannelData;
        const perturbedAudioBuffers = new WeakSet();
        AudioBuffer.prototype.getChannelData = function patchedGetChannelData(channel) {
          const channelData = origGetChannelData.call(this, channel);
          if (
            channelData &&
            typeof channelData.length === 'number' &&
            channelData.length > 0 &&
            !perturbedAudioBuffers.has(channelData)
          ) {
            perturbedAudioBuffers.add(channelData);
            const len = channelData.length;
            let s =
              ((cfg.noiseSeed | 0) ^
                Math.imul((channel | 0) + 1, 2654435761) ^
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
              if (Number.isFinite(sample)) {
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
          return channelData;
        };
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
