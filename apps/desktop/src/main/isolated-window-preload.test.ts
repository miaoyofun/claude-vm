import crypto from 'node:crypto';
import vm from 'node:vm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateFingerprint } from '@claudedeck/fingerprint';
import { ProfileSchema, type AlignedGeoLocale, type Profile } from '@claudedeck/shared';
import {
  IsolatedWindowManager,
  buildSelfTestHtml,
  type ElectronRuntimeLike,
  type IsolatedBrowserWindowLike,
} from './isolated-window-manager.js';

const mockExecuteJavaScript = vi.fn<(code: string, userGesture?: boolean) => Promise<void>>(
  async () => undefined,
);
const mockExposeInMainWorld = vi.fn();

vi.mock('electron', () => ({
  webFrame: {
    executeJavaScript: mockExecuteJavaScript,
  },
  contextBridge: {
    exposeInMainWorld: mockExposeInMainWorld,
  },
}));

const originalArgv = [...process.argv];

function createDomSandbox() {
  const origCanvasGetContext = vi.fn((type: string) => ({ kind: `context-${type}` }));
  const origOffscreenGetContext = vi.fn((type: string) => ({ kind: `offscreen-${type}` }));
  const origToDataURL = vi.fn(() => 'data:image/png;base64,AAAA');
  const origToBlob = vi.fn((cb?: (blob: unknown) => void) => cb?.({ size: 4 }));
  const origGetImageData = vi.fn(() => ({ data: new Uint8ClampedArray([1, 2, 3, 4]) }));
  const origConvertToBlob = vi.fn(async () => ({ size: 4 }));
  const origGetBattery = vi.fn(async () => ({
    charging: false,
    chargingTime: Infinity,
    dischargingTime: 1800,
    level: 0.37,
  }));
  const origWebglGetParameter = vi.fn((pname: number) => {
    if (pname === 0x9245) return 'Host GPU Vendor';
    if (pname === 0x9246) return 'Host GPU Renderer';
    if (pname === 0x1f02) return 'WebGL 1.0';
    return null;
  });
  const origWebgl2GetParameter = vi.fn((pname: number) => {
    if (pname === 0x9245) return 'Host GPU2 Vendor';
    if (pname === 0x9246) return 'Host GPU2 Renderer';
    if (pname === 0x1f02) return 'WebGL 2.0';
    return null;
  });

  class MockNavigator {}
  class MockHTMLCanvasElement {}
  class MockCanvasRenderingContext2D {}
  class MockOffscreenCanvas {}
  class MockWebGLRenderingContext {}
  class MockWebGL2RenderingContext {}
  class MockAudioBuffer {
    private readonly channels: Float32Array[];
    constructor(length = 128, numberOfChannels = 1, fillValue = 0.25) {
      this.channels = Array.from({ length: numberOfChannels }, () =>
        new Float32Array(length).fill(fillValue),
      );
    }
    getChannelData(channel: number): Float32Array {
      return this.channels[channel]!;
    }
  }

  Object.assign(MockNavigator.prototype, {
    getBattery: origGetBattery,
  });
  Object.assign(MockHTMLCanvasElement.prototype, {
    getContext: origCanvasGetContext,
    toDataURL: origToDataURL,
    toBlob: origToBlob,
  });
  Object.assign(MockCanvasRenderingContext2D.prototype, {
    getImageData: origGetImageData,
  });
  Object.assign(MockOffscreenCanvas.prototype, {
    getContext: origOffscreenGetContext,
    convertToBlob: origConvertToBlob,
  });
  Object.assign(MockWebGLRenderingContext.prototype, {
    getParameter: origWebglGetParameter,
  });
  Object.assign(MockWebGL2RenderingContext.prototype, {
    getParameter: origWebgl2GetParameter,
  });

  const screenObj: Record<string, unknown> = {
    width: 2560,
    height: 1440,
    availWidth: 2560,
    availHeight: 1400,
  };
  const windowObj: Record<string, unknown> = {
    screen: screenObj,
    devicePixelRatio: 1,
  };

  class MockDOMException extends Error {
    public readonly name: string;
    constructor(message: string, name = 'Error') {
      super(message);
      this.name = name;
    }
  }

  const sandbox = {
    window: windowObj,
    Navigator: MockNavigator,
    navigator: new MockNavigator(),
    HTMLCanvasElement: MockHTMLCanvasElement,
    CanvasRenderingContext2D: MockCanvasRenderingContext2D,
    OffscreenCanvas: MockOffscreenCanvas,
    WebGLRenderingContext: MockWebGLRenderingContext,
    WebGL2RenderingContext: MockWebGL2RenderingContext,
    AudioBuffer: MockAudioBuffer,
    DOMException: MockDOMException,
    WeakSet,
    Float32Array,
    Number,
    Math,
    Object,
    Promise,
  };

  return {
    sandbox,
    origCanvasGetContext,
    origOffscreenGetContext,
    origToDataURL,
    origToBlob,
    origGetImageData,
    origConvertToBlob,
    origGetBattery,
    origWebglGetParameter,
    origWebgl2GetParameter,
  };
}

async function runIsolatedPreloadWithPayload(payload: unknown): Promise<string | null> {
  mockExecuteJavaScript.mockClear();
  mockExposeInMainWorld.mockClear();
  vi.resetModules();

  const b64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
  process.argv = ['electron', `--claudedeck-fp-b64=${b64}`];

  await import('../preload/isolated-window-preload.js');

  if (mockExecuteJavaScript.mock.calls.length === 0) {
    return null;
  }
  return mockExecuteJavaScript.mock.calls[0]![0];
}

afterEach(() => {
  process.argv = [...originalArgv];
  mockExecuteJavaScript.mockClear();
  mockExposeInMainWorld.mockClear();
});

describe('isolated-window-preload runtime execution & anti-leak enforcement', () => {
  it('never exposes window.claudedeck and enforces screen, language, WebGL disabled, and canvas readback blocking in page world', async () => {
    const script = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'disabled',
      canvas: 'block-readback',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    });

    expect(script).toBeTruthy();
    expect(mockExposeInMainWorld).not.toHaveBeenCalled();

    const { sandbox, origCanvasGetContext, origOffscreenGetContext } = createDomSandbox();
    vm.runInNewContext(script!, sandbox);

    // 1. Zero Electron IPC exposure
    expect(sandbox.window.claudedeck).toBeUndefined();

    // 2. Screen & DPR overrides
    const screenRec = sandbox.window.screen as Record<string, unknown>;
    expect(screenRec.width).toBe(1920);
    expect(screenRec.height).toBe(1080);
    expect(screenRec.availWidth).toBe(1920);
    expect(screenRec.availHeight).toBe(1080);
    expect(sandbox.window.devicePixelRatio).toBe(2);

    // 3. Navigator language, frozen languages, webdriver, hardwareConcurrency, and deviceMemory
    const nav = sandbox.navigator as unknown as {
      language: string;
      languages: readonly string[];
      webdriver: boolean;
      hardwareConcurrency: number;
      deviceMemory: number;
    };
    expect(nav.language).toBe('en-US');
    expect(nav.languages).toEqual(['en-US', 'en']);
    expect(Object.isFrozen(nav.languages)).toBe(true);
    expect(nav.webdriver).toBe(false);
    expect(nav.hardwareConcurrency).toBe(8);
    expect(nav.deviceMemory).toBe(8);

    // 4. WebGL disabled on both HTMLCanvasElement and OffscreenCanvas, while 2d remains allowed
    const canvas = new sandbox.HTMLCanvasElement() as unknown as {
      getContext(type: string): unknown;
      toDataURL(): string;
      toBlob(): void;
    };
    expect(canvas.getContext('webgl')).toBeNull();
    expect(canvas.getContext('webgl2')).toBeNull();
    expect(canvas.getContext('experimental-webgl')).toBeNull();
    expect(canvas.getContext('experimental-webgl2')).toBeNull();
    expect(canvas.getContext('2d')).toEqual({ kind: 'context-2d' });
    expect(origCanvasGetContext).toHaveBeenCalledTimes(1);

    const offscreen = new sandbox.OffscreenCanvas() as unknown as {
      getContext(type: string): unknown;
      convertToBlob(): Promise<unknown>;
    };
    expect(offscreen.getContext('webgl')).toBeNull();
    expect(offscreen.getContext('webgl2')).toBeNull();
    expect(offscreen.getContext('2d')).toEqual({ kind: 'offscreen-2d' });
    expect(origOffscreenGetContext).toHaveBeenCalledTimes(1);

    // 5. Canvas readback methods throw/reject SecurityError
    expect(() => canvas.toDataURL()).toThrow(/Canvas readback is blocked/i);
    expect(() => canvas.toBlob()).toThrow(/Canvas readback is blocked/i);

    const ctx2d = new sandbox.CanvasRenderingContext2D() as unknown as {
      getImageData(): unknown;
    };
    expect(() => ctx2d.getImageData()).toThrow(/Canvas readback is blocked/i);

    await expect(offscreen.convertToBlob()).rejects.toThrow(/Canvas readback is blocked/i);
  });

  it('preserves native WebGL and canvas readback when policies are native and sanitizes hostile language tags', async () => {
    const script = await runIsolatedPreloadWithPayload({
      screenWidth: 1440,
      screenHeight: 900,
      pixelRatio: 1,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-GB";alert(1);//',
      acceptLanguage: 'en-GB,en;q=0.9',
    });

    expect(script).toBeTruthy();
    expect(script).not.toContain('alert(1)');

    const { sandbox } = createDomSandbox();
    vm.runInNewContext(script!, sandbox);

    const nav = sandbox.navigator as unknown as { language: string; languages: readonly string[] };
    expect(nav.language).toBe('en-GB');
    expect(nav.languages).toEqual(['en-GB', 'en']);

    const canvas = new sandbox.HTMLCanvasElement() as unknown as {
      getContext(type: string): unknown;
      toDataURL(): string;
    };
    expect(canvas.getContext('webgl2')).toEqual({ kind: 'context-webgl2' });
    expect(canvas.toDataURL()).toBe('data:image/png;base64,AAAA');
  });

  it('ignores missing, malformed, or out-of-range fingerprint arguments without executing scripts', async () => {
    // Missing arg
    mockExecuteJavaScript.mockClear();
    vi.resetModules();
    process.argv = ['electron'];
    await import('../preload/isolated-window-preload.js');
    expect(mockExecuteJavaScript).not.toHaveBeenCalled();

    // Out-of-range screenWidth
    const outOfRange = await runIsolatedPreloadWithPayload({
      screenWidth: 99999,
      screenHeight: 1080,
      pixelRatio: 1,
      webgl: 'disabled',
      canvas: 'block-readback',
    });
    expect(outOfRange).toBeNull();

    // Malformed base64
    mockExecuteJavaScript.mockClear();
    vi.resetModules();
    process.argv = ['electron', '--claudedeck-fp-b64=!!!not-base64!!!'];
    await import('../preload/isolated-window-preload.js');
    expect(mockExecuteJavaScript).not.toHaveBeenCalled();

    // Out-of-range hardwareConcurrency, invalid deviceMemory, invalid noiseSeed
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 1,
        webgl: 'native',
        canvas: 'native',
        hardwareConcurrency: 1,
      }),
    ).toBeNull();
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 1,
        webgl: 'native',
        canvas: 'native',
        hardwareConcurrency: 64,
      }),
    ).toBeNull();
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 1,
        webgl: 'native',
        canvas: 'native',
        deviceMemory: 6,
      }),
    ).toBeNull();
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 1,
        webgl: 'native',
        canvas: 'native',
        noiseSeed: -1,
      }),
    ).toBeNull();
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 1,
        webgl: 'native',
        canvas: 'native',
        noiseSeed: 0x1_0000_0000,
      }),
    ).toBeNull();
  });

  it('enforces webdriver=false, per-profile hardwareConcurrency/deviceMemory, and deterministic per-profile getImageData LSB canvas noise', async () => {
    const buildPixels = () => {
      // 32 pixels: first 4 fully transparent (alpha=0), next 28 opaque (alpha=255)
      const buf = new Uint8ClampedArray(32 * 4);
      for (let p = 0; p < 32; p += 1) {
        const base = p * 4;
        buf[base] = 100 + p;
        buf[base + 1] = 140 + p;
        buf[base + 2] = 180 + p;
        buf[base + 3] = p < 4 ? 0 : 255;
      }
      return buf;
    };

    const runWithSeed = async (
      noiseSeed: number,
      canvasPolicy: 'native' | 'block-readback' = 'native',
      applyTwice = false,
    ) => {
      const script = await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 2,
        webgl: 'native',
        canvas: canvasPolicy,
        browserLang: 'en-US',
        acceptLanguage: 'en-US,en;q=0.9',
        hardwareConcurrency: 12,
        deviceMemory: 16,
        noiseSeed,
      });
      expect(script).toBeTruthy();

      const { sandbox } = createDomSandbox();
      // Start with webdriver=true on prototype to prove the policy overrides it to false
      Object.defineProperty(sandbox.Navigator.prototype, 'webdriver', {
        get: () => true,
        configurable: true,
      });
      sandbox.CanvasRenderingContext2D.prototype.getImageData = vi.fn(() => ({
        data: buildPixels(),
      }));

      vm.runInNewContext(script!, sandbox);
      if (applyTwice) {
        vm.runInNewContext(script!, sandbox);
      }

      const nav = sandbox.navigator as unknown as {
        webdriver: boolean;
        hardwareConcurrency: number;
        deviceMemory: number;
      };
      const ctx2d = new sandbox.CanvasRenderingContext2D() as unknown as {
        getImageData(sx: number, sy: number, sw: number, sh: number): { data: Uint8ClampedArray };
      };
      return { nav, ctx2d };
    };

    // Profile A: verify navigator overrides + deterministic repeatability
    const runA1 = await runWithSeed(0x12345678, 'native');
    expect(runA1.nav.webdriver).toBe(false);
    expect(runA1.nav.hardwareConcurrency).toBe(12);
    expect(runA1.nav.deviceMemory).toBe(16);

    const bytesA1 = Array.from(runA1.ctx2d.getImageData(0, 0, 8, 4).data);
    const bytesA2 = Array.from(runA1.ctx2d.getImageData(0, 0, 8, 4).data);
    expect(bytesA1).toEqual(bytesA2);

    // Double application (e.g., CDP Page.addScriptToEvaluateOnNewDocument + preload) stays idempotent
    const runATwice = await runWithSeed(0x12345678, 'native', true);
    const bytesATwice = Array.from(runATwice.ctx2d.getImageData(0, 0, 8, 4).data);
    expect(bytesATwice).toEqual(bytesA1);

    // Verify 1-bit LSB-only perturbation, alpha channel intact, transparent pixels untouched
    const baseline = Array.from(buildPixels());
    let changedChannels = 0;
    for (let p = 0; p < 32; p += 1) {
      const base = p * 4;
      expect(bytesA1[base + 3]).toBe(baseline[base + 3]);
      if (p < 4) {
        // Transparent pixels must remain completely untouched
        expect(bytesA1.slice(base, base + 4)).toEqual(baseline.slice(base, base + 4));
      } else {
        for (let c = 0; c < 3; c += 1) {
          const diff = Math.abs(bytesA1[base + c]! - baseline[base + c]!);
          expect(diff).toBeLessThanOrEqual(1);
          if (diff === 1) {
            changedChannels += 1;
          }
        }
      }
    }
    expect(changedChannels).toBeGreaterThan(0);

    // Profile B (different seed): distinct bytes from Profile A
    const runB = await runWithSeed(0x87654321, 'native');
    const bytesB = Array.from(runB.ctx2d.getImageData(0, 0, 8, 4).data);
    expect(bytesB).not.toEqual(bytesA1);

    // noiseSeed === 0 disables noise -> bytes strictly equal baseline
    const runNoNoise = await runWithSeed(0, 'native');
    const bytesNoNoise = Array.from(runNoNoise.ctx2d.getImageData(0, 0, 8, 4).data);
    expect(bytesNoNoise).toEqual(baseline);

    // canvas === 'block-readback' with non-zero noiseSeed STILL throws SecurityError
    const runBlocked = await runWithSeed(0x12345678, 'block-readback');
    expect(() => runBlocked.ctx2d.getImageData(0, 0, 8, 4)).toThrow(/Canvas readback is blocked/i);
  });

  it('spoofs WebGL UNMASKED_VENDOR/RENDERER when native, keeps null when disabled, perturbs AudioBuffer deterministically, and normalizes navigator.getBattery()', async () => {
    const spoofedVendor = 'Google Inc. (Apple)';
    const spoofedRenderer = 'ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)';

    // 1. Rejects unsafe / oversized webglVendor or webglRenderer values
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 2,
        webgl: 'native',
        canvas: 'native',
        webglVendor: 'Evil";alert(1);//',
        webglRenderer: spoofedRenderer,
      }),
    ).toBeNull();
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 2,
        webgl: 'native',
        canvas: 'native',
        webglVendor: spoofedVendor,
        webglRenderer: 'A'.repeat(129),
      }),
    ).toBeNull();

    // 2. WebGL native spoofing + AudioBuffer deterministic noise + synthetic desktop BatteryManager
    const runProfile = async (
      noiseSeed: number,
      webgl: 'native' | 'disabled',
      canvasPolicy: 'native' | 'block-readback' = 'native',
      applyTwice = false,
    ) => {
      const script = await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 2,
        webgl,
        canvas: canvasPolicy,
        browserLang: 'en-US',
        acceptLanguage: 'en-US,en;q=0.9',
        hardwareConcurrency: 8,
        deviceMemory: 16,
        noiseSeed,
        webglVendor: spoofedVendor,
        webglRenderer: spoofedRenderer,
      });
      expect(script).toBeTruthy();

      const { sandbox, origWebglGetParameter, origWebgl2GetParameter } = createDomSandbox();
      vm.runInNewContext(script!, sandbox);
      if (applyTwice) {
        vm.runInNewContext(script!, sandbox);
      }
      return { sandbox, origWebglGetParameter, origWebgl2GetParameter };
    };

    const nativeA = await runProfile(0x11223344, 'native', 'block-readback');
    const gl1 = new nativeA.sandbox.WebGLRenderingContext() as unknown as {
      getParameter(pname: number): unknown;
    };
    const gl2 = new nativeA.sandbox.WebGL2RenderingContext() as unknown as {
      getParameter(pname: number): unknown;
    };
    expect(gl1.getParameter(0x9245)).toBe(spoofedVendor);
    expect(gl1.getParameter(0x9246)).toBe(spoofedRenderer);
    expect(gl1.getParameter(0x1f02)).toBe('WebGL 1.0');
    expect(gl2.getParameter(0x9245)).toBe(spoofedVendor);
    expect(gl2.getParameter(0x9246)).toBe(spoofedRenderer);
    expect(gl2.getParameter(0x1f02)).toBe('WebGL 2.0');
    expect(nativeA.origWebglGetParameter).toHaveBeenCalledTimes(1);
    expect(nativeA.origWebgl2GetParameter).toHaveBeenCalledTimes(1);

    // WebGL disabled continues returning null from getContext
    const disabledProfile = await runProfile(0x11223344, 'disabled', 'block-readback');
    const disabledCanvas = new disabledProfile.sandbox.HTMLCanvasElement() as unknown as {
      getContext(type: string): unknown;
    };
    expect(disabledCanvas.getContext('webgl')).toBeNull();
    expect(disabledCanvas.getContext('webgl2')).toBeNull();

    // AudioBuffer.getChannelData(0): idempotent across repeated reads & double-injection, even when canvas is block-readback
    const bufA = new nativeA.sandbox.AudioBuffer(128, 1, 0.25);
    const read1 = Array.from(bufA.getChannelData(0));
    const read2 = Array.from(bufA.getChannelData(0));
    expect(read1).toEqual(read2);

    const nativeATwice = await runProfile(0x11223344, 'native', 'block-readback', true);
    const bufATwice = new nativeATwice.sandbox.AudioBuffer(128, 1, 0.25);
    const readTwice = Array.from(bufATwice.getChannelData(0));
    expect(readTwice).toEqual(read1);

    // Verify micro-perturbation (~1e-7 scale, within [-1, 1], non-zero deltas)
    const baseline = Array.from(new Float32Array(128).fill(0.25));
    let perturbedCount = 0;
    for (let i = 0; i < read1.length; i += 1) {
      const diff = Math.abs(read1[i]! - baseline[i]!);
      expect(read1[i]!).toBeGreaterThanOrEqual(-1);
      expect(read1[i]!).toBeLessThanOrEqual(1);
      expect(diff).toBeLessThan(1e-5);
      if (diff > 0) {
        perturbedCount += 1;
      }
    }
    expect(perturbedCount).toBeGreaterThan(0);

    // Different seed -> distinct AudioBuffer fingerprint
    const nativeB = await runProfile(0x99887766, 'native', 'native');
    const bufB = new nativeB.sandbox.AudioBuffer(128, 1, 0.25);
    const readB = Array.from(bufB.getChannelData(0));
    expect(readB).not.toEqual(read1);

    // noiseSeed === 0 -> audio buffer untouched
    const noNoise = await runProfile(0, 'native', 'native');
    const bufZero = new noNoise.sandbox.AudioBuffer(128, 1, 0.25);
    expect(Array.from(bufZero.getChannelData(0))).toEqual(baseline);

    // Synthetic desktop BatteryManager overrides real laptop battery values
    const nav = nativeA.sandbox.navigator as unknown as {
      getBattery(): Promise<{
        charging: boolean;
        chargingTime: number;
        dischargingTime: number;
        level: number;
        addEventListener(): void;
        removeEventListener(): void;
        dispatchEvent(): boolean;
      }>;
    };
    const battery = await nav.getBattery();
    expect(battery.charging).toBe(true);
    expect(battery.chargingTime).toBe(0);
    expect(battery.dischargingTime).toBe(Infinity);
    expect(battery.level).toBe(1);
    expect(typeof battery.addEventListener).toBe('function');
    expect(typeof battery.removeEventListener).toBe('function');
    expect(battery.dispatchEvent()).toBe(false);
  });

  it('enforces WebRTC disable_non_proxied_udp protection and detects local LAN ICE leaks in self-test probe', async () => {
    let observedWebRtcPolicy: string | null = null;

    const mockElectron: ElectronRuntimeLike = {
      BrowserWindow: class WebRtcCheckWindow implements IsolatedBrowserWindowLike {
        public readonly id = 1;
        private destroyed = false;
        public readonly webContents = {
          debugger: {
            attached: false,
            isAttached() {
              return this.attached;
            },
            attach() {
              this.attached = true;
            },
            detach() {
              this.attached = false;
            },
            async sendCommand() {
              return {};
            },
            on() {},
          },
          setWebRTCIPHandlingPolicy(policy: string) {
            observedWebRtcPolicy = policy;
          },
          setWindowOpenHandler() {},
          on() {},
        };
        isDestroyed() {
          return this.destroyed;
        }
        async loadURL() {}
        setBounds() {}
        show() {}
        close() {
          this.destroyed = true;
        }
        destroy() {
          this.destroyed = true;
        }
        on() {}
      },
      session: {
        fromPartition() {
          return {
            async setProxy() {},
            setPermissionRequestHandler() {},
            setPermissionCheckHandler() {},
          };
        },
      },
      screen: {
        getPrimaryDisplay() {
          return { workArea: { x: 0, y: 0, width: 1920, height: 1080 } };
        },
      },
    };

    const manager = new IsolatedWindowManager({ electronModule: mockElectron });
    const nowIso = new Date().toISOString();
    const profile: Profile = ProfileSchema.parse({
      id: crypto.randomUUID(),
      name: 'WebRTC-Check',
      group: 'Security',
      tags: [],
      notes: '',
      accentColor: '#6366f1',
      runtimeMode: 'preview-sandbox',
      fingerprint: generateFingerprint({ webgl: 'disabled', canvas: 'block-readback' }),
      geo: {
        timezoneMode: 'auto-from-proxy',
        localeMode: 'en_US',
        resolvedExitIp: '198.51.100.77',
        resolvedCountryCode: 'US',
        resolvedCity: 'Los Angeles',
        resolvedAsn: 'AS15169',
        resolvedTimezone: 'America/Los_Angeles',
        resolvedLocale: 'en_US.UTF-8',
        resolvedBrowserLang: 'en-US',
        lastVerifiedAt: nowIso,
      },
      proxy: {
        mode: 'node',
        targetId: 'node-1',
        expectedCountryCode: 'US',
        dedicatedMixedPort: 24100,
        dedicatedDnsPort: 34100,
      },
      authorizedMounts: [],
      remoteVps: null,
      claudeAccount: {
        email: null,
        plan: null,
        desktopAuthorized: false,
        codeAuthorized: false,
        autoDispatch: false,
      },
      status: 'stopped',
      lastError: null,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
    const geo: AlignedGeoLocale = {
      tz: 'America/Los_Angeles',
      posixLocale: 'en_US.UTF-8',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    };

    await manager.openWindow(profile, geo, { profileId: profile.id, target: 'self-test' });
    expect(observedWebRtcPolicy).toBe('disable_non_proxied_udp');
    await manager.closeAll();

    // Execute the inline self-test script against a mock DOM/RTCPeerConnection to prove WebRTC leak detection
    const html = buildSelfTestHtml({
      profileName: 'WebRTC-Check',
      hostname: profile.fingerprint.hostname,
      expectedTz: 'America/Los_Angeles',
      expectedLocale: 'en-US',
      expectedExitIp: '198.51.100.77',
      proxyPort: 24100,
      webgl: 'disabled',
      canvas: 'block-readback',
      screenWidth: 1920,
      screenHeight: 1080,
    });
    const match = /<script>([\s\S]*?)<\/script>/i.exec(html);
    expect(match).toBeTruthy();

    const runSelfTestWithCandidates = async (
      candidates: string[],
      mockTzOffsetMinutes = 480,
    ): Promise<Record<string, string>> => {
      const elements = new Map<string, { textContent: string; replaceChildren: (el: { textContent: string }) => void }>();
      const getEl = (id: string) => {
        let el = elements.get(id);
        if (!el) {
          el = {
            textContent: '',
            replaceChildren(child: { textContent: string }) {
              el!.textContent = child.textContent;
            },
          };
          elements.set(id, el);
        }
        return el;
      };

      class MockRTCPeerConnection {
        public onicecandidate: ((ev: { candidate: { candidate: string } | null }) => void) | null = null;
        createDataChannel() {}
        async createOffer() {
          return { type: 'offer', sdp: '' };
        }
        async setLocalDescription() {
          queueMicrotask(() => {
            for (const cand of candidates) {
              this.onicecandidate?.({ candidate: { candidate: cand } });
            }
            this.onicecandidate?.({ candidate: null });
          });
        }
        close() {}
      }

      // Fixed UTC instant 2026-12-05T02:00:00Z -> America/Los_Angeles (PST, UTC-8) is 2026-12-04 18:00:00 (offset +480)
      const fixedNowMs = Date.UTC(2026, 11, 5, 2, 0, 0);
      class MockDate {
        getTime() {
          return fixedNowMs;
        }
        getTimezoneOffset() {
          return mockTzOffsetMinutes;
        }
        static UTC = Date.UTC;
      }

      class MockAudioBuffer {
        private readonly data = new Float32Array(128).fill(0.125);
        getChannelData() {
          return this.data;
        }
      }

      const domCtx = {
        window: {
          screen: { width: 1920, height: 1080 },
          devicePixelRatio: 1,
          RTCPeerConnection: MockRTCPeerConnection,
        },
        navigator: {
          language: 'en-US',
          languages: ['en-US', 'en'],
          webdriver: false,
          userAgent:
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.129 Safari/537.36',
          userAgentData: {
            brands: [
              { brand: 'Not/A)Brand', version: '99' },
              { brand: 'Chromium', version: '156' },
              { brand: 'Google Chrome', version: '156' },
            ],
          },
          getBattery: async () => ({
            charging: true,
            chargingTime: 0,
            dischargingTime: Infinity,
            level: 1,
          }),
        },
        document: {
          getElementById: (id: string) => getEl(id),
          createElement: (tag: string) => {
            if (tag === 'canvas') {
              return {
                width: 0,
                height: 0,
                getContext: (type: string) =>
                  type === '2d'
                    ? {
                        fillStyle: '',
                        fillRect() {},
                        fillText() {},
                        getImageData() {
                          throw new Error('blocked');
                        },
                      }
                    : null,
                toDataURL() {
                  throw new Error('blocked');
                },
              };
            }
            return { className: '', textContent: '' };
          },
        },
        Intl: {
          DateTimeFormat: function MockDateTimeFormat() {
            return {
              resolvedOptions: () => ({ timeZone: 'America/Los_Angeles' }),
              formatToParts: () => [
                { type: 'year', value: '2026' },
                { type: 'month', value: '12' },
                { type: 'day', value: '04' },
                { type: 'hour', value: '18' },
                { type: 'minute', value: '00' },
                { type: 'second', value: '00' },
              ],
            };
          },
        },
        AudioBuffer: MockAudioBuffer,
        Date: MockDate,
        Object,
        Math,
        Promise,
        Set,
        Array,
        String,
        Number,
        setTimeout,
      };

      vm.runInNewContext(match![1]!, domCtx);
      await new Promise((r) => setTimeout(r, 15));

      const out: Record<string, string> = {};
      const pairs: Array<[string, string]> = [
        ['tz', 'status-tz'],
        ['tzOffset', 'status-tz-offset'],
        ['locale', 'status-locale'],
        ['screen', 'status-screen'],
        ['webgl', 'status-webgl'],
        ['canvas', 'status-canvas'],
        ['webrtc', 'status-webrtc'],
        ['ipc', 'status-ipc'],
        ['webdriver', 'status-webdriver'],
        ['audio', 'status-audio'],
        ['battery', 'status-battery'],
      ];
      for (const [key, domId] of pairs) {
        out[key] = elements.get(domId)?.textContent ?? '';
      }
      return out;
    };

    // Clean (no LAN candidates, aligned PST +480 offset) -> PASS across all 11 probes
    const cleanStatuses = await runSelfTestWithCandidates([], 480);
    expect(cleanStatuses).toEqual({
      tz: 'PASS',
      tzOffset: 'PASS',
      locale: 'PASS',
      screen: 'PASS',
      webgl: 'PASS',
      canvas: 'PASS',
      webrtc: 'PASS',
      ipc: 'PASS',
      webdriver: 'PASS',
      audio: 'PASS',
      battery: 'PASS',
    });

    // Leaked host Asia/Shanghai offset (-480) -> tzOffset MUST report FAIL
    const leakedOffsetStatuses = await runSelfTestWithCandidates([], -480);
    expect(leakedOffsetStatuses.tzOffset).toBe('FAIL');

    // Private LAN IP leaked in ICE candidate -> webrtc MUST report FAIL
    const leakedStatuses = await runSelfTestWithCandidates([
      'candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host',
    ]);
    expect(leakedStatuses.webrtc).toBe('FAIL');
  });
});
