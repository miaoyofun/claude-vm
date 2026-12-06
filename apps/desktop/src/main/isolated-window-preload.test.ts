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
    readPixels: vi.fn(),
  });
  Object.assign(MockWebGL2RenderingContext.prototype, {
    getParameter: origWebgl2GetParameter,
    readPixels: vi.fn(),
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
    expect(screenRec.availHeight).toBe(1032);
    expect(screenRec.colorDepth).toBe(24);
    expect(screenRec.pixelDepth).toBe(24);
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

    // 5. Canvas readback methods throw/reject authentic Chromium tainted-canvas SecurityError
    let toDataUrlErr: Error | null = null;
    try {
      canvas.toDataURL();
    } catch (err) {
      toDataUrlErr = err as Error;
    }
    expect(toDataUrlErr).toBeTruthy();
    expect(toDataUrlErr?.name).toBe('SecurityError');
    expect(toDataUrlErr?.message).toMatch(/Tainted canvases may not be exported/i);

    expect(() => canvas.toBlob()).toThrow(/Tainted canvases may not be exported/i);

    const ctx2d = new sandbox.CanvasRenderingContext2D() as unknown as {
      getImageData(): unknown;
    };
    expect(() => ctx2d.getImageData()).toThrow(/tainted by cross-origin data/i);

    await expect(offscreen.convertToBlob()).rejects.toThrow(
      /Tainted OffscreenCanvases may not be exported/i,
    );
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

    // Valid 16:10 4K+ height up to 2400 (2161..2400) executes cleanly, while 2401 is rejected
    const wquxgaScript = await runIsolatedPreloadWithPayload({
      screenWidth: 3840,
      screenHeight: 2400,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
    });
    expect(wquxgaScript).toBeTruthy();
    const { sandbox: wquxgaSandbox } = createDomSandbox();
    vm.runInNewContext(wquxgaScript!, wquxgaSandbox);
    expect((wquxgaSandbox.window.screen as Record<string, unknown>).width).toBe(3840);
    expect((wquxgaSandbox.window.screen as Record<string, unknown>).height).toBe(2400);
    expect((wquxgaSandbox.window.screen as Record<string, unknown>).availHeight).toBe(2352);

    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 3840,
        screenHeight: 2401,
        pixelRatio: 2,
        webgl: 'native',
        canvas: 'native',
      }),
    ).toBeNull();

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
    expect(() => runBlocked.ctx2d.getImageData(0, 0, 8, 4)).toThrow(
      /tainted by cross-origin data/i,
    );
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
    expect(nativeA.origWebglGetParameter).toHaveBeenCalledTimes(3);
    expect(nativeA.origWebgl2GetParameter).toHaveBeenCalledTimes(3);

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
      await vi.waitFor(() => {
        expect(elements.get('status-webrtc')?.textContent).toMatch(/^(PASS|FAIL)$/);
        expect(elements.get('status-battery')?.textContent).toMatch(/^(PASS|FAIL)$/);
      });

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

  it('enforces unified coordinate-invariant noise across toDataURL, toBlob, getImageData, OffscreenCanvas, and WebGL readPixels without mutating visible canvas', async () => {
    const createCanvasConsistencySandbox = () => {
      const W = 8;
      const H = 6;
      const makeRawBacking = () => {
        const buf = new Uint8ClampedArray(W * H * 4);
        for (let i = 0; i < W * H; i += 1) {
          const base = i * 4;
          buf[base] = (40 + i * 3) & 0xff;
          buf[base + 1] = (90 + i * 5) & 0xff;
          buf[base + 2] = (150 + i * 2) & 0xff;
          buf[base + 3] = i === 0 ? 0 : 255;
        }
        return buf;
      };

      class RealisticCtx2D {
        public readonly canvas: RealisticHtmlCanvas;
        constructor(canvas: RealisticHtmlCanvas) {
          this.canvas = canvas;
        }
        getImageData(sx: number, sy: number, sw: number, sh: number) {
          const out = new Uint8ClampedArray(sw * sh * 4);
          for (let y = 0; y < sh; y += 1) {
            for (let x = 0; x < sw; x += 1) {
              const srcIdx = ((sy + y) * this.canvas.width + (sx + x)) * 4;
              const dstIdx = (y * sw + x) * 4;
              out[dstIdx] = this.canvas.backing[srcIdx]!;
              out[dstIdx + 1] = this.canvas.backing[srcIdx + 1]!;
              out[dstIdx + 2] = this.canvas.backing[srcIdx + 2]!;
              out[dstIdx + 3] = this.canvas.backing[srcIdx + 3]!;
            }
          }
          return { data: out, width: sw, height: sh };
        }
        putImageData(img: { data: Uint8ClampedArray }, dx: number, dy: number) {
          if (dx === 0 && dy === 0 && img.data.length === this.canvas.backing.length) {
            this.canvas.backing.set(img.data);
          }
        }
        drawImage(src: RealisticHtmlCanvas) {
          this.canvas.backing.set(src.backing);
        }
      }

      class RealisticHtmlCanvas {
        public width = W;
        public height = H;
        public tainted = false;
        public backing = makeRawBacking();
        private ctx: RealisticCtx2D | null = null;
        getContext(type: string) {
          if (type === '2d') {
            if (!this.ctx) {
              this.ctx = new RealisticCtx2D(this);
            }
            return this.ctx;
          }
          if (type === 'webgl' || type === 'experimental-webgl') {
            return new MockWebGL();
          }
          if (type === 'webgl2' || type === 'experimental-webgl2') {
            return new MockWebGL2();
          }
          return null;
        }
        toDataURL() {
          if (this.tainted) {
            throw new Error('Tainted canvas may not be exported.');
          }
          return 'data:image/raw;hex,' + Buffer.from(this.backing).toString('hex');
        }
        toBlob(cb: (blob: { bytes: number[] }) => void) {
          if (this.tainted) {
            throw new Error('Tainted canvas may not be exported.');
          }
          cb({ bytes: Array.from(this.backing) });
        }
      }

      // Apply prototype methods on RealisticCtx2D.prototype so prototype hooks wrap them properly
      class RealisticOffscreenCtx2D {
        public readonly canvas: RealisticOffscreenCanvas;
        constructor(canvas: RealisticOffscreenCanvas) {
          this.canvas = canvas;
        }
        getImageData(sx: number, sy: number, sw: number, sh: number) {
          const out = new Uint8ClampedArray(sw * sh * 4);
          for (let y = 0; y < sh; y += 1) {
            for (let x = 0; x < sw; x += 1) {
              const srcIdx = ((sy + y) * this.canvas.width + (sx + x)) * 4;
              const dstIdx = (y * sw + x) * 4;
              out[dstIdx] = this.canvas.backing[srcIdx]!;
              out[dstIdx + 1] = this.canvas.backing[srcIdx + 1]!;
              out[dstIdx + 2] = this.canvas.backing[srcIdx + 2]!;
              out[dstIdx + 3] = this.canvas.backing[srcIdx + 3]!;
            }
          }
          return { data: out, width: sw, height: sh };
        }
        putImageData(img: { data: Uint8ClampedArray }, dx: number, dy: number) {
          if (dx === 0 && dy === 0 && img.data.length === this.canvas.backing.length) {
            this.canvas.backing.set(img.data);
          }
        }
        drawImage(src: RealisticOffscreenCanvas) {
          this.canvas.backing.set(src.backing);
        }
      }

      class RealisticOffscreenCanvas {
        public width: number;
        public height: number;
        public backing: Uint8ClampedArray;
        private ctx: RealisticOffscreenCtx2D | null = null;
        constructor(width = W, height = H) {
          this.width = width;
          this.height = height;
          this.backing = width === W && height === H ? makeRawBacking() : new Uint8ClampedArray(width * height * 4);
        }
        getContext(type: string) {
          if (type === '2d') {
            if (!this.ctx) {
              this.ctx = new RealisticOffscreenCtx2D(this);
            }
            return this.ctx;
          }
          return null;
        }
        async convertToBlob() {
          return { bytes: Array.from(this.backing) };
        }
      }

      class MockWebGL {
        readPixels(
          _x: number,
          _y: number,
          w: number,
          h: number,
          _fmt: number,
          _type: number,
          dst: Uint8Array,
        ) {
          for (let i = 0; i < w * h; i += 1) {
            const b = i * 4;
            dst[b] = 50 + i;
            dst[b + 1] = 100 + i;
            dst[b + 2] = 150 + i;
            dst[b + 3] = 255;
          }
        }
        getParameter(p: number) {
          return p;
        }
      }
      class MockWebGL2 extends MockWebGL {}

      const origGetImg = RealisticCtx2D.prototype.getImageData;
      RealisticCtx2D.prototype.getImageData = function (
        this: RealisticCtx2D,
        sx: number,
        sy: number,
        sw: number,
        sh: number,
      ) {
        if (this.canvas.tainted) {
          throw new Error('SecurityError: tainted canvas');
        }
        return origGetImg.call(this, sx, sy, sw, sh);
      };

      const sb = {
        window: { screen: { width: 1920, height: 1080 }, devicePixelRatio: 2 },
        document: {
          createElement(tag: string) {
            if (tag === 'canvas') return new RealisticHtmlCanvas();
            return {};
          },
        },
        HTMLCanvasElement: RealisticHtmlCanvas,
        CanvasRenderingContext2D: RealisticCtx2D,
        OffscreenCanvas: RealisticOffscreenCanvas,
        OffscreenCanvasRenderingContext2D: RealisticOffscreenCtx2D,
        WebGLRenderingContext: MockWebGL,
        WebGL2RenderingContext: MockWebGL2,
      };
      return { sb, makeRawBacking, W, H, RealisticHtmlCanvas, RealisticOffscreenCanvas, MockWebGL, MockWebGL2 };
    };

    const scriptA = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      noiseSeed: 0x31415926,
    });
    const scriptB = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      noiseSeed: 0x27182818,
    });
    const scriptBlocked = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'block-readback',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      noiseSeed: 0x31415926,
    });

    const envA = createCanvasConsistencySandbox();
    vm.runInNewContext(scriptA!, envA.sb);

    const canvasA = new envA.RealisticHtmlCanvas();
    const rawBaseline = Array.from(envA.makeRawBacking());
    const ctxA = canvasA.getContext('2d')!;
    const fullImgA = Array.from(ctxA.getImageData(0, 0, envA.W, envA.H).data);
    const dataUrlA = canvasA.toDataURL();
    const dataUrlBytesA = Array.from(
      Buffer.from(dataUrlA.slice('data:image/raw;hex,'.length), 'hex'),
    );

    let blobBytesA: number[] = [];
    canvasA.toBlob((b) => {
      blobBytesA = b.bytes;
    });

    // Visible source canvas backing was NOT mutated, yet toDataURL / toBlob / getImageData match 100% pixel-for-pixel!
    expect(Array.from(canvasA.backing)).toEqual(rawBaseline);
    expect(fullImgA).not.toEqual(rawBaseline);
    expect(dataUrlBytesA).toEqual(fullImgA);
    expect(blobBytesA).toEqual(fullImgA);

    // Coordinate invariance: sub-region getImageData(2, 1, 4, 3) matches corresponding coordinates in full getImageData(0, 0, W, H)!
    const subImgA = ctxA.getImageData(2, 1, 4, 3).data;
    for (let y = 0; y < 3; y += 1) {
      for (let x = 0; x < 4; x += 1) {
        const subOff = (y * 4 + x) * 4;
        const fullOff = ((1 + y) * envA.W + (2 + x)) * 4;
        expect(Array.from(subImgA.slice(subOff, subOff + 4))).toEqual(
          fullImgA.slice(fullOff, fullOff + 4),
        );
      }
    }

    // OffscreenCanvas convertToBlob & OffscreenCanvasRenderingContext2D.getImageData match HTMLCanvasElement pixel-for-pixel!
    const offA = new envA.RealisticOffscreenCanvas(envA.W, envA.H);
    const offCtxA = offA.getContext('2d')!;
    const offImgA = Array.from(offCtxA.getImageData(0, 0, envA.W, envA.H).data);
    const offBlobA = await offA.convertToBlob();
    expect(offImgA).toEqual(fullImgA);
    expect(offBlobA.bytes).toEqual(fullImgA);

    // Profile B produces a distinct toDataURL hash from Profile A
    const envB = createCanvasConsistencySandbox();
    vm.runInNewContext(scriptB!, envB.sb);
    const canvasB = new envB.RealisticHtmlCanvas();
    canvasB.getContext('2d');
    expect(canvasB.toDataURL()).not.toBe(dataUrlA);

    // Tainted cross-origin canvas falls back cleanly to original toDataURL error
    canvasA.tainted = true;
    expect(() => canvasA.toDataURL()).toThrow(/Tainted canvas/i);

    // WebGL & WebGL2 readPixels: deterministic coordinate-consistent LSB noise when native, zero-fill when block-readback
    const glA = new envA.MockWebGL();
    const glBufA1 = new Uint8Array(4 * 4 * 4);
    const glBufA2 = new Uint8Array(4 * 4 * 4);
    glA.readPixels(0, 0, 4, 4, 0x1908, 0x1401, glBufA1);
    glA.readPixels(0, 0, 4, 4, 0x1908, 0x1401, glBufA2);
    expect(Array.from(glBufA1)).toEqual(Array.from(glBufA2));

    // WebGL canvas.toDataURL() Y-flip consistency: top-down toDataURL row y matches bottom-up gl.readPixels row (H - 1 - y)
    const glCanvas = new envA.RealisticHtmlCanvas();
    // Simulate a WebGL canvas (never requested '2d', so !knownSrcCtx -> flipY = true)
    // Populate glCanvas.backing top-down and matching bottom-up buffer for MockWebGL.readPixels
    const glFullReadBuf = new Uint8Array(envA.W * envA.H * 4);
    for (let yTop = 0; yTop < envA.H; yTop += 1) {
      const yBottom = envA.H - 1 - yTop;
      for (let x = 0; x < envA.W; x += 1) {
        const topOff = (yTop * envA.W + x) * 4;
        const botOff = (yBottom * envA.W + x) * 4;
        const r = (30 + x * 7 + yTop * 11) & 0xff;
        const g = (80 + x * 5 + yTop * 3) & 0xff;
        const b = (140 + x * 2 + yTop * 9) & 0xff;
        glCanvas.backing[topOff] = r;
        glCanvas.backing[topOff + 1] = g;
        glCanvas.backing[topOff + 2] = b;
        glCanvas.backing[topOff + 3] = 255;
        glFullReadBuf[botOff] = r;
        glFullReadBuf[botOff + 1] = g;
        glFullReadBuf[botOff + 2] = b;
        glFullReadBuf[botOff + 3] = 255;
      }
    }
    const glForFlip = Object.create(envA.MockWebGL.prototype) as InstanceType<typeof envA.MockWebGL>;
    const origMockRead = envA.MockWebGL.prototype.readPixels;
    // Let readPixels invoke the patched wrapper over pre-filled bottom-up pixels
    const customGlSandbox = createCanvasConsistencySandbox();
    customGlSandbox.MockWebGL.prototype.readPixels = function (
      _x: number,
      _y: number,
      w: number,
      h: number,
      _fmt: number,
      _type: number,
      dst: Uint8Array,
    ) {
      dst.set(glFullReadBuf.subarray(0, w * h * 4));
    };
    vm.runInNewContext(scriptA!, customGlSandbox.sb);
    const glWebglCanvas = new customGlSandbox.RealisticHtmlCanvas();
    glWebglCanvas.getContext('webgl');
    glWebglCanvas.backing.set(glCanvas.backing);
    const webglDataUrlBytes = Array.from(
      Buffer.from(glWebglCanvas.toDataURL().slice('data:image/raw;hex,'.length), 'hex'),
    );
    const webglReadOut = new Uint8Array(envA.W * envA.H * 4);
    new customGlSandbox.MockWebGL().readPixels(0, 0, envA.W, envA.H, 0x1908, 0x1401, webglReadOut);
    for (let yTop = 0; yTop < envA.H; yTop += 1) {
      const yBottom = envA.H - 1 - yTop;
      const topRow = webglDataUrlBytes.slice(yTop * envA.W * 4, (yTop + 1) * envA.W * 4);
      const botRow = Array.from(
        webglReadOut.slice(yBottom * envA.W * 4, (yBottom + 1) * envA.W * 4),
      );
      expect(topRow).toEqual(botRow);
    }
    void glForFlip;
    void origMockRead;

    const glB = new envB.MockWebGL();
    const glBufB = new Uint8Array(4 * 4 * 4);
    glB.readPixels(0, 0, 4, 4, 0x1908, 0x1401, glBufB);
    expect(Array.from(glBufB)).not.toEqual(Array.from(glBufA1));

    const envBlocked = createCanvasConsistencySandbox();
    vm.runInNewContext(scriptBlocked!, envBlocked.sb);
    const glBlocked = new envBlocked.MockWebGL2();
    const blockedBuf = new Uint8Array(16).fill(0xaa);
    glBlocked.readPixels(0, 0, 2, 2, 0x1908, 0x1401, blockedBuf);
    expect(Array.from(blockedBuf)).toEqual(new Array(16).fill(0));
  });

  it('protects WebGPU navigator.gpu, masks Function.prototype.toString & .name as native code, and patches Screen.prototype with realistic macOS availHeight', async () => {
    const createAdvancedAntiDetectSandbox = (userAgent: string) => {
      class MockScreen {}
      Object.assign(MockScreen.prototype, {
        width: 2560,
        height: 1600,
        availWidth: 2560,
        availHeight: 1575,
        availTop: 25,
        availLeft: 0,
      });
      const screenInstance = new MockScreen() as Record<string, unknown>;

      class MockGPUAdapterInfo {}
      class MockGPUDevice {
        get adapterInfo() {
          return {
            vendor: 'apple',
            architecture: 'metal-3',
            device: 'Apple M4 Max Device Leak',
            description: 'Host Device Leak',
          };
        }
      }
      class MockGPUAdapter {
        get info() {
          return {
            vendor: 'apple',
            architecture: 'metal-3',
            device: 'Apple M4 Max Host Leak',
            description: 'Host GPU Leak',
          };
        }
        async requestDevice() {
          return new MockGPUDevice();
        }
      }
      class MockGPU {
        async requestAdapter() {
          return new MockGPUAdapter();
        }
      }
      const gpuInstance = new MockGPU();

      class MockNavigator {
        get userAgent() {
          return userAgent;
        }
        get gpu() {
          return gpuInstance;
        }
        async getBattery() {
          return { charging: false, level: 0.42 };
        }
      }
      const navInstance = new MockNavigator();

      const { sandbox } = createDomSandbox();
      return {
        ...sandbox,
        Screen: MockScreen,
        GPU: MockGPU,
        GPUAdapter: MockGPUAdapter,
        GPUAdapterInfo: MockGPUAdapterInfo,
        GPUDevice: MockGPUDevice,
        Navigator: MockNavigator,
        navigator: navInstance,
        window: {
          screen: screenInstance,
          navigator: navInstance,
          devicePixelRatio: 1,
        },
      };
    };

    // 1. WebGL disabled -> navigator.gpu.requestAdapter() resolves to null & canvas.getContext('webgpu') returns null
    const disabledScript = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'disabled',
      canvas: 'block-readback',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    });
    const macDisabledSb = createAdvancedAntiDetectSandbox(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36',
    );
    vm.runInNewContext(disabledScript!, macDisabledSb);

    const disabledAdapter = await (
      macDisabledSb.navigator as unknown as { gpu: { requestAdapter(): Promise<unknown> } }
    ).gpu.requestAdapter();
    expect(disabledAdapter).toBeNull();
    const disabledCanvas = new macDisabledSb.HTMLCanvasElement() as unknown as {
      getContext(type: string): unknown;
    };
    expect(disabledCanvas.getContext('webgpu')).toBeNull();

    // Screen.prototype patching: Object.hasOwn(window.screen, 'width') === false & macOS availTop=25, availHeight = 1080 - 25 - Dock(52..68)
    const macScreen = macDisabledSb.window.screen as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(macScreen, 'width')).toBe(false);
    expect(macScreen.width).toBe(1920);
    expect(macScreen.height).toBe(1080);
    expect(macScreen.availTop).toBe(25);
    expect(macScreen.availHeight).toBeGreaterThanOrEqual(1080 - 25 - 68);
    expect(macScreen.availHeight).toBeLessThanOrEqual(1080 - 25 - 52);

    // 2. WebGL enabled -> WebGPU adapter.info spoofs vendor/architecture matching webglVendor & hides host device strings
    const enabledScript = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 1,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      noiseSeed: 0xabcdef01,
      webglVendor: 'Google Inc. (NVIDIA)',
      webglRenderer:
        'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)',
    });
    const winEnabledSb = createAdvancedAntiDetectSandbox(
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36',
    );
    vm.runInNewContext(enabledScript!, winEnabledSb);

    const spoofedAdapter = (await (
      winEnabledSb.navigator as unknown as {
        gpu: {
          requestAdapter(): Promise<{
            info: {
              vendor: string;
              architecture: string;
              device: string;
              description: string;
              isFallbackAdapter: boolean;
              subgroupMinSize: number;
              subgroupMaxSize: number;
            };
            requestDevice(): Promise<{
              adapterInfo: {
                vendor: string;
                architecture: string;
                device: string;
                description: string;
                isFallbackAdapter: boolean;
                subgroupMinSize: number;
                subgroupMaxSize: number;
              };
            }>;
          }>;
        };
      }
    ).gpu.requestAdapter())!;
    expect(spoofedAdapter.info.vendor).toBe('nvidia');
    expect(spoofedAdapter.info.architecture).toBe('ada-lovelace');
    expect(spoofedAdapter.info.device).toBe('');
    expect(spoofedAdapter.info.description).toBe('');
    expect(spoofedAdapter.info.isFallbackAdapter).toBe(false);
    expect(spoofedAdapter.info.subgroupMinSize).toBe(32);
    expect(spoofedAdapter.info.subgroupMaxSize).toBe(32);
    expect(spoofedAdapter.info instanceof winEnabledSb.GPUAdapterInfo).toBe(true);
    expect(Object.isFrozen(spoofedAdapter.info)).toBe(false);

    const spoofedDevice = await spoofedAdapter.requestDevice();
    expect(spoofedDevice.adapterInfo.vendor).toBe('nvidia');
    expect(spoofedDevice.adapterInfo.architecture).toBe('ada-lovelace');
    expect(spoofedDevice.adapterInfo.device).toBe('');
    expect(spoofedDevice.adapterInfo.isFallbackAdapter).toBe(false);
    expect(spoofedDevice.adapterInfo.subgroupMinSize).toBe(32);
    expect(spoofedDevice.adapterInfo.subgroupMaxSize).toBe(32);
    expect(Object.isFrozen(spoofedDevice.adapterInfo)).toBe(false);

    // Windows UA sets availTop=0 and subtracts 48px taskbar from availHeight
    const winScreen = winEnabledSb.window.screen as Record<string, unknown>;
    expect(winScreen.availTop).toBe(0);
    expect(winScreen.availHeight).toBe(1032);

    // 3. Native Function.prototype.toString & .name preservation across methods and getters
    const nativeStringChecks = vm.runInNewContext(
      `({
        fnToStringName: Function.prototype.toString.name,
        fnToStringStr: Function.prototype.toString.call(Function.prototype.toString),
        toDataUrlName: HTMLCanvasElement.prototype.toDataURL.name,
        toDataUrlStr: Function.prototype.toString.call(HTMLCanvasElement.prototype.toDataURL),
        toDataUrlHasProto: Object.prototype.hasOwnProperty.call(HTMLCanvasElement.prototype.toDataURL, 'prototype'),
        getImgName: CanvasRenderingContext2D.prototype.getImageData.name,
        getImgStr: Function.prototype.toString.call(CanvasRenderingContext2D.prototype.getImageData),
        glGetParamName: WebGLRenderingContext.prototype.getParameter.name,
        glGetParamStr: Function.prototype.toString.call(WebGLRenderingContext.prototype.getParameter),
        reqAdapterName: GPU.prototype.requestAdapter.name,
        reqAdapterStr: Function.prototype.toString.call(GPU.prototype.requestAdapter),
        screenWidthGetterStr: Function.prototype.toString.call(Object.getOwnPropertyDescriptor(Screen.prototype, 'width').get),
        navLangGetterStr: Function.prototype.toString.call(Object.getOwnPropertyDescriptor(Navigator.prototype, 'language').get),
      })`,
      winEnabledSb,
    ) as Record<string, unknown>;

    expect(nativeStringChecks).toEqual({
      fnToStringName: 'toString',
      fnToStringStr: 'function toString() { [native code] }',
      toDataUrlName: 'toDataURL',
      toDataUrlStr: 'function toDataURL() { [native code] }',
      toDataUrlHasProto: false,
      getImgName: 'getImageData',
      getImgStr: 'function getImageData() { [native code] }',
      glGetParamName: 'getParameter',
      glGetParamStr: 'function getParameter() { [native code] }',
      reqAdapterName: 'requestAdapter',
      reqAdapterStr: 'function requestAdapter() { [native code] }',
      screenWidthGetterStr: 'function get width() { [native code] }',
      navLangGetterStr: 'function get language() { [native code] }',
    });

    // 4. Function .length preservation & non-function/Symbol TypeError parity (no static Symbol.for leak!)
    const antiDetectChecks = vm.runInNewContext(
      `({
        toDataUrlLen: HTMLCanvasElement.prototype.toDataURL.length,
        toBlobLen: HTMLCanvasElement.prototype.toBlob.length,
        getImgLen: CanvasRenderingContext2D.prototype.getImageData.length,
        readPixelsLen: WebGLRenderingContext.prototype.readPixels.length,
        staticRealmSymOnToString: Symbol.for('claudedeck.isolated.realm.v2') in Function.prototype.toString,
        symbolCallThrewTypeError: (() => {
          try {
            Function.prototype.toString.call(Symbol('probe'));
            return false;
          } catch (err) {
            return err instanceof TypeError;
          }
        })(),
        staticRealmSymbolCallThrewTypeError: (() => {
          try {
            Function.prototype.toString.call(Symbol.for('claudedeck.isolated.realm.v2'));
            return false;
          } catch (err) {
            return err instanceof TypeError;
          }
        })(),
      })`,
      winEnabledSb,
    ) as Record<string, unknown>;

    expect(antiDetectChecks).toEqual({
      toDataUrlLen: 0,
      toBlobLen: 1,
      getImgLen: 4,
      readPixelsLen: 7,
      staticRealmSymOnToString: false,
      symbolCallThrewTypeError: true,
      staticRealmSymbolCallThrewTypeError: true,
    });
  });

  it('shares maskedNativeFns across same-origin iframes via secret realmGuardToken, preserves silent AudioBuffer zeros + copyFromChannel parity, and enforces WebIDL/WebGL2/Battery/screenX invariants', async () => {
    const sharedToken = '0123456789abcdef0123456789abcdef';
    const script = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      hardwareConcurrency: 8,
      deviceMemory: 16,
      noiseSeed: 0x13579bdf,
      webglVendor: 'Google Inc. (Apple)',
      webglRenderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)',
      realmGuardToken: sharedToken,
    });
    expect(script).toBeTruthy();

    // 1. Cross-realm Function.prototype.toString sharing between top window and same-origin child iframe
    const makeRealmSandbox = (topWin?: Record<string, unknown>) => {
      class RealmScreen {}
      const screenInst = new RealmScreen();
      class RealmBatteryManager {}
      class RealmNavigator {
        get userAgent() {
          return 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36';
        }
        async getBattery() {
          return { charging: false, level: 0.22 };
        }
      }
      const navInst = new RealmNavigator();
      class RealmCanvas {
        public width = 4;
        public height = 4;
        getContext() {
          return null;
        }
        toDataURL() {
          return 'data:image/png;base64,AAAA';
        }
        toBlob(cb?: (b: unknown) => void) {
          cb?.(null);
        }
      }
      class RealmAudioBuffer {
        private readonly channels: Float32Array[];
        constructor(opts: { length: number; numberOfChannels?: number; sampleRate?: number }) {
          const count = opts.numberOfChannels ?? 1;
          this.channels = Array.from({ length: count }, () => new Float32Array(opts.length));
        }
        getChannelData(ch: number) {
          return this.channels[ch]!;
        }
        copyFromChannel(dst: Float32Array, ch: number, offset = 0) {
          const src = this.channels[ch]!;
          const n = Math.min(dst.length, Math.max(0, src.length - offset));
          if (n > 0) {
            dst.set(src.subarray(offset, offset + n), 0);
          }
        }
      }
      class RealmAnalyserNode {
        getFloatFrequencyData(arr: Float32Array) {
          if (arr.length >= 4) {
            arr[0] = -Infinity;
            arr[1] = 0;
            arr[2] = -52.5;
            arr[3] = -68.25;
          }
        }
        getFloatTimeDomainData(arr: Float32Array) {
          if (arr.length >= 4) {
            arr[0] = 0;
            arr[1] = 0.5;
            arr[2] = -0.25;
            arr[3] = 0;
          }
        }
      }
      let debugExtEnabled = false;
      class RealmWebGL2 {
        getExtension(name: string) {
          if (name === 'WEBGL_debug_renderer_info') {
            debugExtEnabled = true;
            return { UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246 };
          }
          return null;
        }
        getParameter(pname: number) {
          if ((pname === 0x9245 || pname === 0x9246) && !debugExtEnabled) {
            return null;
          }
          if (pname === 0x9245) return 'Raw Host Vendor';
          if (pname === 0x9246) return 'Raw Host Renderer';
          return 'ok';
        }
        readPixels(
          _x: number,
          _y: number,
          w: number,
          h: number,
          _fmt: number,
          _type: number,
          dstOrOffset: Uint8Array | number,
        ) {
          if (typeof dstOrOffset !== 'number') {
            for (let i = 0; i < w * h * 4; i += 4) {
              dstOrOffset[i] = 80 + (i >> 2);
              dstOrOffset[i + 1] = 120 + (i >> 2);
              dstOrOffset[i + 2] = 160 + (i >> 2);
              dstOrOffset[i + 3] = 255;
            }
          }
        }
        getBufferSubData(target: number, _srcByteOffset: number, dst: Uint8Array) {
          for (let i = 0; i < dst.length; i += 4) {
            dst[i] = target === 0x88eb ? 80 + (i >> 2) : 77;
            dst[i + 1] = target === 0x88eb ? 120 + (i >> 2) : 77;
            dst[i + 2] = target === 0x88eb ? 160 + (i >> 2) : 77;
            dst[i + 3] = 255;
          }
        }
      }

      const win: Record<string, unknown> = {
        screen: screenInst,
        navigator: navInst,
        devicePixelRatio: 1,
        screenX: 1480,
        screenY: -320,
        screenLeft: 1480,
        screenTop: -320,
      };
      win.window = win;
      win.top = topWin ?? win;
      win.parent = topWin ?? win;

      const ctxObj: Record<string, unknown> = {
        window: win,
        Screen: RealmScreen,
        Navigator: RealmNavigator,
        navigator: navInst,
        BatteryManager: RealmBatteryManager,
        EventTarget,
        HTMLCanvasElement: RealmCanvas,
        AudioBuffer: RealmAudioBuffer,
        AnalyserNode: RealmAnalyserNode,
        WebGL2RenderingContext: RealmWebGL2,
      };
      const vmCtx = vm.createContext(ctxObj);
      win.Function = vm.runInContext('Function', vmCtx);
      return { vmCtx, win, RealmCanvas, RealmAudioBuffer, RealmAnalyserNode, RealmWebGL2, RealmBatteryManager };
    };

    const topRealm = makeRealmSandbox();
    vm.runInContext(script!, topRealm.vmCtx);

    const iframeRealm = makeRealmSandbox(topRealm.win);
    vm.runInContext(script!, iframeRealm.vmCtx);

    const iframeFnToString = iframeRealm.win.Function as { prototype: { toString: (this: unknown) => string } };
    const topFnToString = topRealm.win.Function as { prototype: { toString: (this: unknown) => string } };
    expect(
      iframeFnToString.prototype.toString.call(topRealm.RealmCanvas.prototype.toDataURL),
    ).toBe('function toDataURL() { [native code] }');
    expect(
      topFnToString.prototype.toString.call(iframeRealm.RealmCanvas.prototype.toDataURL),
    ).toBe('function toDataURL() { [native code] }');
    expect(
      iframeFnToString.prototype.toString.call(topFnToString.prototype.toString),
    ).toBe('function toString() { [native code] }');

    // Proxy trap probe MUST match ES2019 callable-Proxy native output without leaking REALM_GUARD_SYM / SHARED_WM_SYM
    const proxyTrapKeys: PropertyKey[] = [];
    const proxyProbe = new Proxy(function () {}, {
      getOwnPropertyDescriptor(target, key) {
        proxyTrapKeys.push(key);
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
      get(target, key, receiver) {
        proxyTrapKeys.push(key);
        return Reflect.get(target, key, receiver);
      },
    });
    expect(topFnToString.prototype.toString.call(proxyProbe)).toBe('function () { [native code] }');
    expect(proxyTrapKeys).toEqual([]);
    const TopTypeError = vm.runInContext('TypeError', topRealm.vmCtx) as ErrorConstructor;
    expect(() => topFnToString.prototype.toString.call(new Proxy({}, {}))).toThrow(TopTypeError);

    // 2. Silent AudioBuffer remains 100% zeros, while non-zero signal has exact getChannelData === copyFromChannel parity
    const silentBuf = new topRealm.RealmAudioBuffer({ length: 64, sampleRate: 44100 });
    expect(Array.from(silentBuf.getChannelData(0))).toEqual(new Array(64).fill(0));
    const silentCopy = new Float32Array(64).fill(1);
    silentBuf.copyFromChannel(silentCopy, 0, 0);
    expect(Array.from(silentCopy)).toEqual(new Array(64).fill(0));

    const signalBuf = new topRealm.RealmAudioBuffer({ length: 64, sampleRate: 44100 });
    const rawCh = signalBuf.getChannelData(0);
    for (let i = 0; i < rawCh.length; i += 1) {
      rawCh[i] = i < 8 ? 0 : Math.sin(i * 0.2) * 0.5;
    }
    const copySlice = new Float32Array(32);
    signalBuf.copyFromChannel(copySlice, 0, 16);
    const channelAfter = signalBuf.getChannelData(0);
    // Leading silent samples stay strictly 0
    expect(Array.from(channelAfter.subarray(0, 8))).toEqual(new Array(8).fill(0));
    // copyFromChannel subarray matches getChannelData subarray 100%
    expect(Array.from(copySlice)).toEqual(Array.from(channelAfter.subarray(16, 48)));

    // AnalyserNode perturbs finite non-zero values deterministically while preserving 0 and -Infinity
    const analyser = new topRealm.RealmAnalyserNode();
    const freqArr = new Float32Array(4);
    analyser.getFloatFrequencyData(freqArr);
    expect(freqArr[0]).toBe(-Infinity);
    expect(freqArr[1]).toBe(0);
    expect(freqArr[2]).not.toBe(-52.5);
    expect(Math.abs(freqArr[2]! - -52.5)).toBeLessThan(1e-4);

    const timeArr = new Float32Array(4);
    analyser.getFloatTimeDomainData(timeArr);
    expect(timeArr[0]).toBe(0);
    expect(timeArr[3]).toBe(0);
    expect(timeArr[1]).not.toBe(0.5);

    // 3. WebGL getParameter(0x9245) returns null BEFORE getExtension('WEBGL_debug_renderer_info') and spoofed string AFTER
    const gl2 = new topRealm.RealmWebGL2();
    expect(gl2.getParameter(0x9245)).toBeNull();
    expect(gl2.getParameter(0x9246)).toBeNull();
    expect(gl2.getExtension('WEBGL_debug_renderer_info')).toBeTruthy();
    expect(gl2.getParameter(0x9245)).toBe('Google Inc. (Apple)');
    expect(gl2.getParameter(0x9246)).toBe(
      'ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)',
    );

    // WebGL2 PIXEL_PACK_BUFFER (0x88EB) matches readPixels 1-LSB noise, leaves ARRAY_BUFFER (0x8892) untouched, and zeroes under block-readback
    const directPixels = new Uint8Array(16);
    gl2.readPixels(0, 0, 2, 2, 0x1908, 0x1401, directPixels);
    gl2.readPixels(0, 0, 2, 2, 0x1908, 0x1401, 0);
    const pboPixels = new Uint8Array(16);
    gl2.getBufferSubData(0x88eb, 0, pboPixels);
    expect(Array.from(pboPixels)).toEqual(Array.from(directPixels));

    const arrayBufData = new Uint8Array(8);
    gl2.getBufferSubData(0x8892, 0, arrayBufData);
    expect(Array.from(arrayBufData)).toEqual([77, 77, 77, 255, 77, 77, 77, 255]);

    const blockedScript = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'block-readback',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      noiseSeed: 0x13579bdf,
    });
    const blockedRealm = makeRealmSandbox();
    vm.runInContext(blockedScript!, blockedRealm.vmCtx);
    const blockedGl2 = new blockedRealm.RealmWebGL2();
    const blockedPbo = new Uint8Array(16).fill(0xee);
    blockedGl2.getBufferSubData(0x88eb, 0, blockedPbo);
    expect(Array.from(blockedPbo)).toEqual(new Array(16).fill(0));

    // 4. BatteryManager inheritance, non-frozen instance, writable on* handlers, WebIDL Illegal invocation, devicePixelRatio data property, & screenX/Y
    const battery = (await vm.runInContext('navigator.getBattery()', topRealm.vmCtx)) as {
      charging: boolean;
      level: number;
      onlevelchange: unknown;
      onchargingchange: unknown;
    };
    expect(battery instanceof topRealm.RealmBatteryManager).toBe(true);
    expect(Object.isFrozen(battery)).toBe(false);
    expect(Object.getOwnPropertyNames(battery)).toEqual([]);
    expect(battery.onlevelchange).toBeNull();
    const onLevelFn = () => {};
    expect(
      await vm.runInContext(
        `(() => { 'use strict'; return navigator.getBattery().then((b) => { b.onlevelchange = fn; return b.onlevelchange === fn; }); })()`,
        Object.assign(topRealm.vmCtx, { fn: onLevelFn }),
      ),
    ).toBe(true);
    battery.onlevelchange = 42;
    expect(battery.onlevelchange).toBeNull();

    // WebIDL Illegal invocation on prototype / plain object receivers
    expect(
      vm.runInContext(
        `(() => {
          const results = [];
          for (const fn of [
            () => Navigator.prototype.webdriver,
            () => Object.getOwnPropertyDescriptor(Navigator.prototype, 'language').get.call({}),
            () => Screen.prototype.width,
            () => Object.getOwnPropertyDescriptor(Screen.prototype, 'height').get.call({}),
            () => Object.getOwnPropertyDescriptor(window, 'screenX').get.call({}),
          ]) {
            try {
              fn();
              results.push(false);
            } catch (e) {
              results.push(e instanceof TypeError);
            }
          }
          return results;
        })()`,
        topRealm.vmCtx,
      ),
    ).toEqual([true, true, true, true, true]);

    // window.devicePixelRatio native getter descriptor (set: undefined) & readonly spoofed window.screenX/Y/Left/Top
    const winProps = vm.runInContext(
      `({
        dprVal: window.devicePixelRatio,
        dprDesc: Object.getOwnPropertyDescriptor(window, 'devicePixelRatio'),
        dprGetterStr: Function.prototype.toString.call(Object.getOwnPropertyDescriptor(window, 'devicePixelRatio').get),
        screenXDescSet: Object.getOwnPropertyDescriptor(window, 'screenX').set,
        screenLeftDescSet: Object.getOwnPropertyDescriptor(window, 'screenLeft').set,
        screenYDescSet: Object.getOwnPropertyDescriptor(window, 'screenY').set,
        screenTopDescSet: Object.getOwnPropertyDescriptor(window, 'screenTop').set,
        screenX: window.screenX,
        screenLeft: window.screenLeft,
        screenY: window.screenY,
        screenTop: window.screenTop,
      })`,
      topRealm.vmCtx,
    ) as Record<string, unknown>;
    expect(winProps).toEqual({
      dprVal: 2,
      dprDesc: {
        get: expect.any(Function),
        set: undefined,
        enumerable: true,
        configurable: true,
      },
      dprGetterStr: 'function get devicePixelRatio() { [native code] }',
      screenXDescSet: undefined,
      screenLeftDescSet: undefined,
      screenYDescSet: undefined,
      screenTopDescSet: undefined,
      screenX: 0,
      screenLeft: 0,
      screenY: 25,
      screenTop: 25,
    });
  });

  it('patches same-origin sandboxed iframe contentWindow/contentDocument realms without allow-scripts, guards VideoFrame & transferControlToOffscreen flipY, scrubs error stacks, and aligns outerHeight/Intl/AnalyserByte/MediaDevices', async () => {
    const script = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'ja-JP',
      acceptLanguage: 'ja-JP,ja;q=0.9,en-US;q=0.8',
      hardwareConcurrency: 8,
      deviceMemory: 16,
      noiseSeed: 0x2468ace1,
      realmGuardToken: 'fedcba9876543210fedcba9876543210',
    });
    expect(script).toBeTruthy();

    // 1. Same-origin <iframe sandbox="allow-same-origin"> (no scripts executed in child!) patched via contentWindow / contentDocument
    const buildChildUnpatchedRealm = (topWin: Record<string, unknown>) => {
      class ChildScreen {}
      class ChildNavigator {
        get userAgent() {
          return 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36';
        }
        get webdriver() {
          return true;
        }
      }
      const childNav = new ChildNavigator();
      const childScreen = new ChildScreen();
      class ChildCanvas {
        public width = 4;
        public height = 4;
        getContext() {
          return null;
        }
        toDataURL() {
          return 'data:image/png;base64,BBBB';
        }
      }
      const childWin: Record<string, unknown> = {
        screen: childScreen,
        navigator: childNav,
        devicePixelRatio: 1,
        innerWidth: 800,
        innerHeight: 600,
      };
      const childDoc = { defaultView: childWin };
      const childCtxObj: Record<string, unknown> = {
        window: childWin,
        document: childDoc,
        Screen: ChildScreen,
        Navigator: ChildNavigator,
        navigator: childNav,
        HTMLCanvasElement: ChildCanvas,
      };
      const childVm = vm.createContext(childCtxObj);
      childWin.window = childWin;
      childWin.top = topWin;
      childWin.parent = topWin;
      for (const ctor of [
        'Object',
        'Function',
        'TypeError',
        'WeakMap',
        'WeakSet',
        'Symbol',
        'Reflect',
        'Math',
        'Number',
        'String',
        'Array',
        'Uint8Array',
        'Uint8ClampedArray',
        'Float32Array',
        'Promise',
      ]) {
        childWin[ctor] = vm.runInContext(ctor, childVm);
      }
      childWin.Screen = ChildScreen;
      childWin.Navigator = ChildNavigator;
      childWin.HTMLCanvasElement = ChildCanvas;
      return { childWin, childDoc, ChildNavigator, ChildScreen, ChildCanvas };
    };

    class HostScreen {}
    class HostMediaDevices {
      async enumerateDevices() {
        return [
          { deviceId: 'raw-mic-1', kind: 'audioinput', label: 'MacBook Pro Microphone', groupId: 'g1' },
          { deviceId: 'raw-cam-1', kind: 'videoinput', label: 'FaceTime HD Camera', groupId: 'g2' },
        ];
      }
    }
    const hostMediaDevices = new HostMediaDevices();
    class HostNavigator {
      get userAgent() {
        return 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36';
      }
      get mediaDevices() {
        return hostMediaDevices;
      }
    }
    const hostNav = new HostNavigator();
    const hostScreen = new HostScreen();

    let iframeChildWin: Record<string, unknown> | null = null;
    let iframeChildDoc: Record<string, unknown> | null = null;
    class HostIFrameElement {
      get contentWindow() {
        return iframeChildWin;
      }
      get contentDocument() {
        return iframeChildDoc;
      }
    }

    class HostAnalyserNode {
      getByteFrequencyData(arr: Uint8Array) {
        if (arr.length >= 4) {
          arr[0] = 0;
          arr[1] = 100;
          arr[2] = 200;
          arr[3] = 255;
        }
      }
      getByteTimeDomainData(arr: Uint8Array) {
        if (arr.length >= 4) {
          arr[0] = 128;
          arr[1] = 90;
          arr[2] = 180;
          arr[3] = 128;
        }
      }
    }

    const capturedVideoFrameSources: unknown[] = [];
    class HostVideoFrame {
      public readonly source: unknown;
      constructor(source: unknown) {
        capturedVideoFrameSources.push(source);
        this.source = source;
      }
    }

    const env = (() => {
      const W = 4;
      const H = 2;
      const backingTemplate = new Uint8ClampedArray(W * H * 4);
      for (let y = 0; y < H; y += 1) {
        for (let x = 0; x < W; x += 1) {
          const idx = (y * W + x) * 4;
          backingTemplate[idx] = 40 + y * 50 + x * 5;
          backingTemplate[idx + 1] = 80 + y * 30 + x * 3;
          backingTemplate[idx + 2] = 120 + y * 20 + x * 7;
          backingTemplate[idx + 3] = 255;
        }
      }
      class HostOffscreenCtx2D {
        constructor(public readonly canvas: HostOffscreenCanvas) {}
        getImageData(sx: number, sy: number, sw: number, sh: number) {
          const out = new Uint8ClampedArray(sw * sh * 4);
          out.set(this.canvas.backing.subarray(0, sw * sh * 4));
          return { data: out, width: sw, height: sh };
        }
        putImageData(img: { data: Uint8ClampedArray }) {
          this.canvas.backing.set(img.data);
        }
        drawImage(src: { backing: Uint8ClampedArray }) {
          this.canvas.backing.set(src.backing);
        }
      }
      class HostOffscreenCanvas {
        public backing: Uint8ClampedArray;
        constructor(public width = W, public height = H) {
          this.backing = new Uint8ClampedArray(width * height * 4);
          if (width === W && height === H) this.backing.set(backingTemplate);
        }
        getContext(type: string) {
          if (type === '2d') return new HostOffscreenCtx2D(this);
          if (type === 'webgl') return { kind: 'offscreen-gl' };
          if (type === 'bitmaprenderer') return { kind: 'offscreen-bmp' };
          return null;
        }
        async convertToBlob() {
          return { bytes: Array.from(this.backing) };
        }
      }
      class HostCtx2D {
        constructor(public readonly canvas: HostCanvas) {}
        getImageData(sx: number, sy: number, sw: number, sh: number) {
          const out = new Uint8ClampedArray(sw * sh * 4);
          for (let y = 0; y < sh; y += 1) {
            for (let x = 0; x < sw; x += 1) {
              const srcIdx = ((sy + y) * this.canvas.width + (sx + x)) * 4;
              const dstIdx = (y * sw + x) * 4;
              out.set(this.canvas.backing.subarray(srcIdx, srcIdx + 4), dstIdx);
            }
          }
          return { data: out, width: sw, height: sh };
        }
        putImageData(img: { data: Uint8ClampedArray }) {
          this.canvas.backing.set(img.data);
        }
        drawImage(src: { backing: Uint8ClampedArray }, ...rest: number[]) {
          if (rest.length === 8 && rest[3] === 1 && rest[7] === 1) {
            // Row-by-row copy (used when flipY === true)
            const sy = rest[1]!;
            const dy = rest[5]!;
            const rowBytes = this.canvas.width * 4;
            this.canvas.backing.set(
              src.backing.subarray(sy * rowBytes, (sy + 1) * rowBytes),
              dy * rowBytes,
            );
          } else {
            this.canvas.backing.set(src.backing);
          }
        }
      }
      class HostCanvas {
        public width = W;
        public height = H;
        public backing = new Uint8ClampedArray(backingTemplate);
        getContext(type: string) {
          if (type === '2d') return new HostCtx2D(this);
          if (type === 'webgl') return { kind: 'gl' };
          if (type === 'bitmaprenderer') return { kind: 'bmp' };
          return null;
        }
        transferControlToOffscreen() {
          const off = new HostOffscreenCanvas(this.width, this.height);
          off.backing.set(this.backing);
          return off;
        }
        toDataURL() {
          return 'data:image/raw;hex,' + Buffer.from(this.backing).toString('hex');
        }
      }
      return { W, H, backingTemplate, HostCanvas, HostCtx2D, HostOffscreenCanvas, HostOffscreenCtx2D };
    })();

    let toolbarVisible = true;
    const hostWin: Record<string, unknown> = {
      screen: hostScreen,
      navigator: hostNav,
      devicePixelRatio: 1,
      innerWidth: 1280,
      innerHeight: 720,
      outerWidth: 2560,
      outerHeight: 1440,
      toolbar: {
        get visible() {
          return toolbarVisible;
        },
      },
    };
    hostWin.window = hostWin;
    hostWin.top = hostWin;
    hostWin.parent = hostWin;

    const hostCtxObj: Record<string, unknown> = {
      window: hostWin,
      document: {
        createElement(tag: string) {
          if (tag === 'canvas') return new env.HostCanvas();
          return {};
        },
      },
      Screen: HostScreen,
      Navigator: HostNavigator,
      MediaDevices: HostMediaDevices,
      navigator: hostNav,
      HTMLIFrameElement: HostIFrameElement,
      HTMLCanvasElement: env.HostCanvas,
      CanvasRenderingContext2D: env.HostCtx2D,
      OffscreenCanvas: env.HostOffscreenCanvas,
      OffscreenCanvasRenderingContext2D: env.HostOffscreenCtx2D,
      AnalyserNode: HostAnalyserNode,
      VideoFrame: HostVideoFrame,
      DOMException,
      Intl,
    };
    const hostVm = vm.createContext(hostCtxObj);
    for (const ctor of [
      'Object',
      'Function',
      'TypeError',
      'Error',
      'WeakMap',
      'WeakSet',
      'Symbol',
      'Reflect',
      'Math',
      'Number',
      'String',
      'Array',
      'Uint8Array',
      'Uint8ClampedArray',
      'Float32Array',
      'Promise',
    ]) {
      hostWin[ctor] = vm.runInContext(ctor, hostVm);
    }
    hostWin.Intl = Intl;
    hostWin.DOMException = DOMException;
    hostWin.VideoFrame = HostVideoFrame;

    vm.runInContext(script!, hostVm);

    // Mount two fresh unpatched child realms and access via contentWindow & contentDocument
    const child1 = buildChildUnpatchedRealm(hostWin);
    iframeChildWin = child1.childWin;
    iframeChildDoc = child1.childDoc;
    const iframeEl = new HostIFrameElement();
    const cw = iframeEl.contentWindow as {
      navigator: { webdriver: boolean; language: string };
      screen: { width: number; availTop: number; availHeight: number };
      devicePixelRatio: number;
      Function: { prototype: { toString: (this: unknown) => string } };
    };
    expect(cw.navigator.webdriver).toBe(false);
    expect(cw.navigator.language).toBe('ja-JP');
    expect(cw.screen.width).toBe(1920);
    expect(cw.screen.availTop).toBe(28);
    expect(cw.screen.availHeight).toBe(1052);
    expect(cw.devicePixelRatio).toBe(2);
    expect(cw.Function.prototype.toString.call(env.HostCanvas.prototype.toDataURL)).toBe(
      'function toDataURL() { [native code] }',
    );

    const child2 = buildChildUnpatchedRealm(hostWin);
    iframeChildWin = null;
    iframeChildDoc = child2.childDoc;
    const cd = iframeEl.contentDocument as { defaultView: { navigator: { webdriver: boolean } } };
    expect(cd.defaultView.navigator.webdriver).toBe(false);

    // 2. outerWidth / outerHeight readonly getters + Linux availTop=28 / availHeight=1052
    const outerDesc = Object.getOwnPropertyDescriptor(hostWin, 'outerHeight')!;
    expect(outerDesc.set).toBeUndefined();
    const outerWithToolbar = hostWin.outerHeight as number;
    expect(outerWithToolbar).toBeGreaterThanOrEqual(720 + 82);
    expect(outerWithToolbar).toBeLessThanOrEqual(720 + 88);
    toolbarVisible = false;
    expect(hostWin.outerHeight).toBe(720 + 28);
    expect(hostWin.outerWidth).toBe(1280);

    // 3. bitmaprenderer & transferControlToOffscreen('2d') do NOT flip Y; WebGL transferControlToOffscreen('webgl') DOES
    const bmpCanvas = new env.HostCanvas();
    bmpCanvas.getContext('bitmaprenderer');
    const bmpBytes = Array.from(
      Buffer.from(bmpCanvas.toDataURL().slice('data:image/raw;hex,'.length), 'hex'),
    );
    const twoDCanvas = new env.HostCanvas();
    twoDCanvas.getContext('2d');
    const twoDBytes = Array.from(
      Buffer.from(twoDCanvas.toDataURL().slice('data:image/raw;hex,'.length), 'hex'),
    );
    expect(bmpBytes).toEqual(twoDBytes);

    const offscreen2dCanvas = new env.HostCanvas();
    const transferred2d = offscreen2dCanvas.transferControlToOffscreen();
    transferred2d.getContext('2d');
    const transferred2dBytes = Array.from(
      Buffer.from(offscreen2dCanvas.toDataURL().slice('data:image/raw;hex,'.length), 'hex'),
    );
    expect(transferred2dBytes).toEqual(twoDBytes);

    const offscreenGlCanvas = new env.HostCanvas();
    const transferredGl = offscreenGlCanvas.transferControlToOffscreen();
    transferredGl.getContext('webgl');
    const transferredGlBytes = Array.from(
      Buffer.from(offscreenGlCanvas.toDataURL().slice('data:image/raw;hex,'.length), 'hex'),
    );
    expect(transferredGlBytes.slice(0, env.W * 4)).not.toEqual(twoDBytes.slice(0, env.W * 4));

    // 4. VideoFrame clones & perturbs canvas when noiseSeed > 0, and throws SecurityError under block-readback with scrubbed stack
    capturedVideoFrameSources.length = 0;
    const vfInstance = vm.runInContext(
      'new VideoFrame(new HTMLCanvasElement())',
      hostVm,
    ) as HostVideoFrame;
    expect(vfInstance).toBeInstanceOf(HostVideoFrame);
    expect(capturedVideoFrameSources).toHaveLength(1);
    const clonedSource = capturedVideoFrameSources[0] as InstanceType<typeof env.HostCanvas>;
    expect(Array.from(clonedSource.backing)).toEqual(twoDBytes);

    const blockedScript = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'block-readback',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    });
    const blockedSb = createDomSandbox().sandbox;
    (blockedSb as Record<string, unknown>).VideoFrame = HostVideoFrame;
    (blockedSb as Record<string, unknown>).DOMException = DOMException;
    vm.runInNewContext(blockedScript!, blockedSb);
    const vfErr = vm.runInNewContext(
      `(() => {
        try {
          new VideoFrame(new HTMLCanvasElement());
          return null;
        } catch (err) {
          return { name: err.name, message: err.message, stack: String(err.stack || '') };
        }
      })()`,
      blockedSb,
    ) as { name: string; message: string; stack: string };
    expect(vfErr.name).toBe('SecurityError');
    expect(vfErr.message).toMatch(
      /Failed to construct 'VideoFrame': Tainted canvases may not be exported/i,
    );
    expect(vfErr.stack).not.toMatch(/makeReadbackError|PatchedVideoFrame|blockedToDataURL/);

    // 5. Intl.DateTimeFormat default locale aligns with primaryLang ('ja-JP') while preserving explicit caller locale
    const defaultDtfLocale = vm.runInContext(
      'new Intl.DateTimeFormat().resolvedOptions().locale',
      hostVm,
    ) as string;
    expect(defaultDtfLocale.toLowerCase().startsWith('ja')).toBe(true);
    const explicitDtfLocale = vm.runInContext(
      'new Intl.DateTimeFormat("fr-FR").resolvedOptions().locale',
      hostVm,
    ) as string;
    expect(explicitDtfLocale.toLowerCase().startsWith('fr')).toBe(true);

    // 6. AnalyserNode byte methods perturb non-silent bins deterministically while preserving 0 / 128 silence
    const byteAnalyser = new HostAnalyserNode();
    const byteFreq1 = new Uint8Array(4);
    const byteFreq2 = new Uint8Array(4);
    byteAnalyser.getByteFrequencyData(byteFreq1);
    byteAnalyser.getByteFrequencyData(byteFreq2);
    expect(Array.from(byteFreq1)).toEqual(Array.from(byteFreq2));
    expect(byteFreq1[0]).toBe(0);

    const byteTime1 = new Uint8Array(4);
    byteAnalyser.getByteTimeDomainData(byteTime1);
    expect(byteTime1[0]).toBe(128);
    expect(byteTime1[3]).toBe(128);

    // 7. MediaDevices.prototype.enumerateDevices returns deterministic 3-device permission-redacted desktop set with WebIDL toJSON()
    const devices = (await vm.runInContext(
      'navigator.mediaDevices.enumerateDevices()',
      hostVm,
    )) as Array<{ deviceId: string; kind: string; label: string; groupId: string; toJSON: () => unknown }>;
    expect(typeof devices[0]?.toJSON).toBe('function');
    expect(devices.map((d) => d.toJSON())).toEqual([
      { deviceId: '', kind: 'audioinput', label: '', groupId: '' },
      { deviceId: '', kind: 'videoinput', label: '', groupId: '' },
      { deviceId: '', kind: 'audiooutput', label: '', groupId: '' },
    ]);
  });
});
