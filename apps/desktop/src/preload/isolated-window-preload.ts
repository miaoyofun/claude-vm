import { webFrame } from 'electron';

const FP_ARG_PREFIX = '--claudedeck-fp-b64=';
const LANG_TAG_REGEX = /^[a-z]{2}(?:-[A-Z]{2})?$/;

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
  };
}

export function buildPageWorldPolicyScript(fp: SanitizedIsolatedFingerprint): string {
  // Serialize strictly validated numeric/boolean/BCP-47 primitives only — zero untrusted text interpolation.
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
