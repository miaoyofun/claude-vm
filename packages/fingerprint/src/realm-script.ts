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

export interface DeepHardwareParityScriptOptions {
  machineId: string;
  osPersona: OsPersona;
  webglPolicy: WebGLPolicy;
  canvasPolicy: CanvasPolicy;
  webglVendorOverride?: string | null;
  webglRendererOverride?: string | null;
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

/**
 * Builds a self-contained IIFE JavaScript payload safe to execute in both `Window`
 * and `Worker` realms, enforcing:
 * - WeakMap `Function.prototype.toString` native-code masking
 * - Font enumeration isolation (`FontFaceSet.prototype.check` & `queryLocalFonts`)
 * - Layout-safe sub-pixel `TextMetrics` & `DOMRect` micro-perturbation (`±1e-4..±2.5e-3` px)
 * - Extended WebGL1/WebGL2 parameter & extension allowlist parity
 * - WebGPU `features`, `limits`, and `info` parity
 * - WebCodecs & `MediaCapabilities` hardware acceleration parity
 */
export function buildDeepHardwareParityScript(options: DeepHardwareParityScriptOptions): string {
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

  const serializedConfig = JSON.stringify({
    seedToken: blindedSeedToken,
    osPersona: validatedPersona,
    webglPolicy: validatedWebglPolicy,
    canvasPolicy: validatedCanvasPolicy,
    tuple,
    allowedFontsLower: fontAllowlist.map((f) => f.trim().toLowerCase()),
  }).replace(/</g, '\\u003c');

  return `(() => {
  'use strict';
  const CONFIG = ${serializedConfig};
  const TUPLE = CONFIG.tuple;
  const MACHINE_SEED = CONFIG.seedToken;
  const g = typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : window);

  const ReflectApply = Reflect.apply;
  const ObjectDefineProperty = Object.defineProperty;
  const ObjectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const ObjectGetPrototypeOf = Object.getPrototypeOf;
  const ObjectCreate = Object.create;
  const ObjectHasOwn = Object.prototype.hasOwnProperty;

  // ---------------------------------------------------------------------------
  // 0. WeakMap Function.prototype.toString native-code masking
  // ---------------------------------------------------------------------------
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
    const getterLabel = 'get ' + propName;
    try {
      ObjectDefineProperty(fn, 'length', { value: 0, configurable: true });
    } catch (_) {}
    try {
      ObjectDefineProperty(fn, 'name', { value: getterLabel, configurable: true });
    } catch (_) {}
    nativeCodeStrings.set(fn, 'function ' + getterLabel + '() { [native code] }');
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

      // Scan tokens with start/end indices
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
        // A percentage immediately followed by a size token is font-stretch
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
          return Promise.reject(new g.DOMException('Permission denied', 'NotAllowedError'));
        }
        const fallbackErr = new Error('Permission denied');
        fallbackErr.name = 'NotAllowedError';
        return Promise.reject(fallbackErr);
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
      const left = x;
      const top = y;
      const right = x + width;
      const bottom = y + height;

      if (typeof g.DOMRect === 'function' && rect instanceof g.DOMRect) {
        return new g.DOMRect(x, y, width, height);
      }

      const proto = ObjectGetPrototypeOf(rect) || Object.prototype;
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

    function perturbDomRectList(rectList, sigPrefix) {
      if (!rectList || typeof rectList !== 'object') return rectList;
      const len = Number(rectList.length);
      if (!Number.isFinite(len) || len === 0) return rectList;

      const items = new Array(len);
      for (let i = 0; i < len; i += 1) {
        const origItem = typeof rectList.item === 'function' ? rectList.item(i) : rectList[i];
        items[i] = perturbDomRect(origItem, sigPrefix + ':' + i);
      }

      if (Array.isArray(rectList)) {
        return items;
      }

      const listProto =
        typeof g.DOMRectList === 'function' && g.DOMRectList.prototype
          ? g.DOMRectList.prototype
          : ObjectGetPrototypeOf(rectList) || Object.prototype;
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
      wrapMethod(g.Element.prototype, 'getBoundingClientRect', (orig) => function () {
        const rect = ReflectApply(orig, this, arguments);
        return perturbDomRect(rect, elementSignature(this));
      });
      wrapMethod(g.Element.prototype, 'getClientRects', (orig) => function () {
        const list = ReflectApply(orig, this, arguments);
        return perturbDomRectList(list, elementSignature(this) + ':cr');
      });
    }

    if (typeof g.Range === 'function' && g.Range.prototype) {
      wrapMethod(g.Range.prototype, 'getBoundingClientRect', (orig) => function () {
        const rect = ReflectApply(orig, this, arguments);
        return perturbDomRect(rect, rangeSignature(this));
      });
      wrapMethod(g.Range.prototype, 'getClientRects', (orig) => function () {
        const list = ReflectApply(orig, this, arguments);
        return perturbDomRectList(list, rangeSignature(this) + ':cr');
      });
    }
  } catch (_) {}

  // ---------------------------------------------------------------------------
  // 3. Extended WebGL1 / WebGL2 Parameter & Extension Parity
  // ---------------------------------------------------------------------------
  if (CONFIG.webglPolicy !== 'disabled') {
    try {
      const WEBGL_PARAMS = TUPLE.webglParameters;
      const ALLOWED_EXT_SET = new Set(TUPLE.webglExtensions);
      const ALLOWED_EXT_LOWER = new Set(TUPLE.webglExtensions.map((e) => e.toLowerCase()));

      function patchWebglPrototype(glProto) {
        if (!glProto) return;

        if (typeof glProto.getParameter === 'function') {
          wrapMethod(glProto, 'getParameter', (origGetParameter) => function (pname) {
            if (this == null || typeof this !== 'object') {
              return ReflectApply(origGetParameter, this, arguments);
            }
            const code = Number(pname);
            if (code === 0x9245) {
              return TUPLE.webglVendor;
            }
            if (code === 0x9246) {
              return TUPLE.webglRenderer;
            }
            if (ObjectHasOwn.call(WEBGL_PARAMS, code)) {
              const val = WEBGL_PARAMS[code];
              if (Array.isArray(val)) {
                return new Float32Array(val);
              }
              return val;
            }
            return ReflectApply(origGetParameter, this, arguments);
          });
        }

        if (typeof glProto.getSupportedExtensions === 'function') {
          wrapMethod(glProto, 'getSupportedExtensions', (origGetSupported) => function () {
            const exts = ReflectApply(origGetSupported, this, arguments);
            if (!Array.isArray(exts)) return exts;
            return exts.filter((name) => ALLOWED_EXT_SET.has(name));
          });
        }

        if (typeof glProto.getExtension === 'function') {
          wrapMethod(glProto, 'getExtension', (origGetExtension) => function (name) {
            if (typeof name === 'string' && !ALLOWED_EXT_LOWER.has(name.toLowerCase())) {
              return null;
            }
            const extObj = ReflectApply(origGetExtension, this, arguments);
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
          });
        }
      }

      if (typeof g.WebGLRenderingContext === 'function') {
        patchWebglPrototype(g.WebGLRenderingContext.prototype);
      }
      if (typeof g.WebGL2RenderingContext === 'function') {
        patchWebglPrototype(g.WebGL2RenderingContext.prototype);
      }
    } catch (_) {}
  }

  // ---------------------------------------------------------------------------
  // 4. WebGPU features, limits, and adapter info parity
  // ---------------------------------------------------------------------------
  try {
    const FEATURE_LIST = Object.freeze([...TUPLE.webgpuFeatures]);
    const FEATURE_SET = new Set(FEATURE_LIST);
    const LIMITS_OVERRIDES = TUPLE.webgpuLimits;

    const featuresMemo = new WeakMap();
    const limitsMemo = new WeakMap();
    const infoMemo = new WeakMap();

    function buildGpuFeaturesObject() {
      const baseProto =
        typeof g.GPUSupportedFeatures === 'function' && g.GPUSupportedFeatures.prototype
          ? g.GPUSupportedFeatures.prototype
          : Object.prototype;
      const obj = ObjectCreate(baseProto);

      const hasFn = makeConciseNativeFn('has', 1, function (feature) {
        return FEATURE_SET.has(String(feature));
      });
      const valuesFn = makeConciseNativeFn('values', 0, function () {
        return FEATURE_SET.values();
      });
      const keysFn = makeConciseNativeFn('keys', 0, function () {
        return FEATURE_SET.keys();
      });
      const entriesFn = makeConciseNativeFn('entries', 0, function () {
        return FEATURE_SET.entries();
      });
      const forEachFn = makeConciseNativeFn('forEach', 1, function (callbackFn, thisArg) {
        if (typeof callbackFn !== 'function') {
          throw new TypeError(String(callbackFn) + ' is not a function');
        }
        for (let i = 0; i < FEATURE_LIST.length; i += 1) {
          const item = FEATURE_LIST[i];
          ReflectApply(callbackFn, thisArg, [item, item, obj]);
        }
      });
      const sizeGetter = ObjectGetOwnPropertyDescriptor(
        { get size() { return FEATURE_LIST.length; } },
        'size',
      ).get;
      maskGetter(sizeGetter, 'size');

      ObjectDefineProperty(obj, 'size', { get: sizeGetter, enumerable: true, configurable: true });
      ObjectDefineProperty(obj, 'has', { value: hasFn, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(obj, 'values', { value: valuesFn, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(obj, 'keys', { value: keysFn, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(obj, 'entries', { value: entriesFn, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(obj, 'forEach', { value: forEachFn, writable: true, enumerable: true, configurable: true });
      ObjectDefineProperty(obj, Symbol.iterator, {
        value: valuesFn,
        writable: true,
        enumerable: false,
        configurable: true,
      });

      return obj;
    }

    function buildGpuLimitsObject(origLimits) {
      const baseProto =
        typeof g.GPUSupportedLimits === 'function' && g.GPUSupportedLimits.prototype
          ? g.GPUSupportedLimits.prototype
          : origLimits && typeof origLimits === 'object'
            ? ObjectGetPrototypeOf(origLimits)
            : Object.prototype;
      const obj = ObjectCreate(baseProto || Object.prototype);

      const merged = {};
      if (origLimits && typeof origLimits === 'object') {
        const seen = new Set();
        let cur = origLimits;
        while (cur && cur !== Object.prototype) {
          const keys = Object.getOwnPropertyNames(cur);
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

      const overrideKeys = Object.keys(LIMITS_OVERRIDES);
      for (let i = 0; i < overrideKeys.length; i += 1) {
        const k = overrideKeys[i];
        merged[k] = LIMITS_OVERRIDES[k];
      }
      merged.subgroupMinSize = TUPLE.webgpuSubgroupMinSize;
      merged.subgroupMaxSize = TUPLE.webgpuSubgroupMaxSize;

      const allKeys = Object.keys(merged);
      for (let i = 0; i < allKeys.length; i += 1) {
        const key = allKeys[i];
        const val = merged[key];
        const propGetter = ObjectGetOwnPropertyDescriptor(
          { get [key]() { return val; } },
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

    function patchGpuOwnerPrototype(gpuProto, includeInfo) {
      if (!gpuProto) return;

      wrapGetter(gpuProto, 'features', () => function () {
        if (this && typeof this === 'object') {
          let cached = featuresMemo.get(this);
          if (!cached) {
            cached = buildGpuFeaturesObject();
            featuresMemo.set(this, cached);
          }
          return cached;
        }
        return buildGpuFeaturesObject();
      });

      wrapGetter(gpuProto, 'limits', (origGet) => function () {
        if (this && typeof this === 'object') {
          let cached = limitsMemo.get(this);
          if (!cached) {
            let origLimits = null;
            if (origGet) {
              try {
                origLimits = ReflectApply(origGet, this, []);
              } catch (_) {}
            }
            cached = buildGpuLimitsObject(origLimits);
            limitsMemo.set(this, cached);
          }
          return cached;
        }
        return buildGpuLimitsObject(null);
      });

      if (includeInfo && 'info' in gpuProto) {
        wrapGetter(gpuProto, 'info', (origGet) => function () {
          if (this && typeof this === 'object') {
            let cached = infoMemo.get(this);
            if (!cached) {
              let origInfo = null;
              if (origGet) {
                try {
                  origInfo = ReflectApply(origGet, this, []);
                } catch (_) {}
              }
              const infoProto =
                typeof g.GPUAdapterInfo === 'function' && g.GPUAdapterInfo.prototype
                  ? g.GPUAdapterInfo.prototype
                  : origInfo && typeof origInfo === 'object'
                    ? ObjectGetPrototypeOf(origInfo)
                    : Object.prototype;
              const infoObj = ObjectCreate(infoProto || Object.prototype);
              const fields = {
                vendor: TUPLE.webgpuVendor,
                architecture: TUPLE.webgpuArchitecture,
                device: origInfo && typeof origInfo.device === 'string' ? origInfo.device : '',
                description: origInfo && typeof origInfo.description === 'string' ? origInfo.description : '',
                subgroupMinSize: TUPLE.webgpuSubgroupMinSize,
                subgroupMaxSize: TUPLE.webgpuSubgroupMaxSize,
              };
              for (const [k, v] of Object.entries(fields)) {
                const getter = ObjectGetOwnPropertyDescriptor({ get [k]() { return v; } }, k).get;
                maskGetter(getter, k);
                ObjectDefineProperty(infoObj, k, { get: getter, enumerable: true, configurable: true });
              }
              cached = infoObj;
              infoMemo.set(this, cached);
            }
            return cached;
          }
          return undefined;
        });
      }
    }

    if (typeof g.GPUAdapter === 'function' && g.GPUAdapter.prototype) {
      patchGpuOwnerPrototype(g.GPUAdapter.prototype, true);
    }
    if (typeof g.GPUDevice === 'function' && g.GPUDevice.prototype) {
      patchGpuOwnerPrototype(g.GPUDevice.prototype, false);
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
        const patched = ObjectCreate(ObjectGetPrototypeOf(res) || Object.prototype);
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
        return Promise.resolve(ReflectApply(origIsSupported, this, arguments)).then((res) => {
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
        return Promise.resolve(ReflectApply(origIsSupported, this, arguments)).then((res) => {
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
        return Promise.resolve(ReflectApply(origDecodingInfo, this, arguments)).then((res) => {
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
          return Promise.resolve(ReflectApply(origEncodingInfo, this, arguments)).then((res) => {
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
})();
`;
}
