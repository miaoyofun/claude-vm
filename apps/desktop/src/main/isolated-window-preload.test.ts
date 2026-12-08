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
const mockIpcInvoke = vi.fn<(channel: string, ...args: unknown[]) => Promise<unknown>>(
  async () => null,
);

vi.mock('electron', () => ({
  webFrame: {
    executeJavaScript: mockExecuteJavaScript,
  },
  contextBridge: {
    exposeInMainWorld: mockExposeInMainWorld,
  },
  ipcRenderer: {
    invoke: mockIpcInvoke,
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

    // Profile A: verify navigator overrides (including W3C deviceMemory <= 8 clamping) + deterministic repeatability
    const runA1 = await runWithSeed(0x12345678, 'native');
    expect(runA1.nav.webdriver).toBe(false);
    expect(runA1.nav.hardwareConcurrency).toBe(12);
    expect(runA1.nav.deviceMemory).toBe(8);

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
    expect(spoofedAdapter.info.architecture).toBe('lovelace');
    expect(spoofedAdapter.info.device).toBe('');
    expect(spoofedAdapter.info.description).toBe('');
    expect(spoofedAdapter.info.isFallbackAdapter).toBe(false);
    expect(spoofedAdapter.info.subgroupMinSize).toBe(32);
    expect(spoofedAdapter.info.subgroupMaxSize).toBe(32);
    expect(spoofedAdapter.info instanceof winEnabledSb.GPUAdapterInfo).toBe(true);
    expect(Object.isFrozen(spoofedAdapter.info)).toBe(false);

    const spoofedDevice = await spoofedAdapter.requestDevice();
    expect(spoofedDevice.adapterInfo.vendor).toBe('nvidia');
    expect(spoofedDevice.adapterInfo.architecture).toBe('lovelace');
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

  it('guards createImageBitmap, GPUQueue.prototype.copyExternalImageToTexture, and VideoFrame(ImageBitmap|ctx2d) without XOR double-perturbation', async () => {
    const W = 4;
    const H = 2;
    const basePixels = new Uint8ClampedArray(W * H * 4);
    for (let i = 0; i < W * H; i += 1) {
      basePixels[i * 4] = 60 + i * 7;
      basePixels[i * 4 + 1] = 110 + i * 5;
      basePixels[i * 4 + 2] = 170 + i * 3;
      basePixels[i * 4 + 3] = 255;
    }

    const buildGraphicsSandbox = () => {
      class MockImageBitmap {
        constructor(
          public readonly width: number,
          public readonly height: number,
          public readonly pixels: Uint8ClampedArray,
        ) {}
      }
      class MockCtx2D {
        constructor(public readonly canvas: MockCanvas) {}
        getImageData(_sx: number, _sy: number, sw: number, sh: number) {
          const out = new Uint8ClampedArray(sw * sh * 4);
          out.set(this.canvas.pixels.subarray(0, sw * sh * 4));
          return { data: out, width: sw, height: sh };
        }
        putImageData(img: { data: Uint8ClampedArray }) {
          this.canvas.pixels.set(img.data);
        }
        drawImage(src: { pixels: Uint8ClampedArray }) {
          this.canvas.pixels.set(src.pixels);
        }
      }
      class MockCanvas {
        public width = W;
        public height = H;
        public pixels = new Uint8ClampedArray(basePixels);
        getContext(type: string) {
          if (type === '2d') return new MockCtx2D(this);
          return null;
        }
        toDataURL() {
          return 'data:image/raw,' + Buffer.from(this.pixels).toString('hex');
        }
      }
      class MockOffCtx2D {
        constructor(public readonly canvas: MockOffscreen) {}
        getImageData(_sx: number, _sy: number, sw: number, sh: number) {
          const out = new Uint8ClampedArray(sw * sh * 4);
          out.set(this.canvas.pixels.subarray(0, sw * sh * 4));
          return { data: out, width: sw, height: sh };
        }
        putImageData(img: { data: Uint8ClampedArray }) {
          this.canvas.pixels.set(img.data);
        }
        drawImage(src: { pixels: Uint8ClampedArray }) {
          this.canvas.pixels.set(src.pixels);
        }
      }
      class MockOffscreen {
        public pixels: Uint8ClampedArray;
        constructor(public width = W, public height = H) {
          this.pixels = new Uint8ClampedArray(width * height * 4);
          if (width === W && height === H) this.pixels.set(basePixels);
        }
        getContext(type: string) {
          if (type === '2d') return new MockOffCtx2D(this);
          return null;
        }
      }
      const gpuCopiedSources: Array<{ pixels: number[] }> = [];
      class MockGPUQueue {
        copyExternalImageToTexture(srcSpec: { source: { pixels: Uint8ClampedArray } }) {
          gpuCopiedSources.push({ pixels: Array.from(srcSpec.source.pixels) });
        }
      }
      const videoFrameSources: Array<{ pixels: number[] }> = [];
      class MockVideoFrame {
        constructor(src: { pixels: Uint8ClampedArray }) {
          videoFrameSources.push({ pixels: Array.from(src.pixels) });
        }
      }
      const rawCreateImageBitmap = vi.fn(
        async (src: { width: number; height: number; pixels: Uint8ClampedArray }) =>
          new MockImageBitmap(src.width, src.height, new Uint8ClampedArray(src.pixels)),
      );

      const win: Record<string, unknown> = {
        screen: { width: 1920, height: 1080 },
        devicePixelRatio: 1,
        createImageBitmap: rawCreateImageBitmap,
        VideoFrame: MockVideoFrame,
      };
      win.window = win;
      win.top = win;
      win.parent = win;

      const ctxObj: Record<string, unknown> = {
        window: win,
        document: {
          createElement(tag: string) {
            if (tag === 'canvas') return new MockCanvas();
            return {};
          },
        },
        HTMLCanvasElement: MockCanvas,
        CanvasRenderingContext2D: MockCtx2D,
        OffscreenCanvas: MockOffscreen,
        OffscreenCanvasRenderingContext2D: MockOffCtx2D,
        ImageBitmap: MockImageBitmap,
        GPUQueue: MockGPUQueue,
        VideoFrame: MockVideoFrame,
        createImageBitmap: rawCreateImageBitmap,
        DOMException,
      };
      const vmCtx = vm.createContext(ctxObj);
      win.Function = vm.runInContext('Function', vmCtx);
      return {
        vmCtx,
        MockCanvas,
        MockCtx2D,
        MockOffscreen,
        MockOffCtx2D,
        MockImageBitmap,
        MockGPUQueue,
        gpuCopiedSources,
        videoFrameSources,
      };
    };

    // 1. block-readback mode rejects createImageBitmap & throws SecurityError on copyExternalImageToTexture / VideoFrame
    const blockedScript = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'block-readback',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
    });
    const blockedEnv = buildGraphicsSandbox();
    vm.runInContext(blockedScript!, blockedEnv.vmCtx);

    await expect(
      vm.runInContext('createImageBitmap(new HTMLCanvasElement())', blockedEnv.vmCtx),
    ).rejects.toMatchObject({ name: 'SecurityError' });
    await expect(
      vm.runInContext(
        'createImageBitmap(new HTMLCanvasElement().getContext("2d"))',
        blockedEnv.vmCtx,
      ),
    ).rejects.toMatchObject({ name: 'SecurityError' });
    await expect(
      vm.runInContext('createImageBitmap(new OffscreenCanvas())', blockedEnv.vmCtx),
    ).rejects.toMatchObject({ name: 'SecurityError' });

    const gpuBlockedErr = vm.runInContext(
      `(() => {
        try {
          new GPUQueue().copyExternalImageToTexture({ source: new HTMLCanvasElement().getContext('2d') }, {}, [4, 2]);
          return null;
        } catch (err) {
          return { name: err.name, stack: String(err.stack || '') };
        }
      })()`,
      blockedEnv.vmCtx,
    ) as { name: string; stack: string };
    expect(gpuBlockedErr.name).toBe('SecurityError');
    expect(gpuBlockedErr.stack).not.toMatch(/patchedCopyExternal|makeReadbackError/);

    expect(() =>
      vm.runInContext('new VideoFrame(new HTMLCanvasElement().getContext("2d"))', blockedEnv.vmCtx),
    ).toThrow(/Tainted canvases may not be exported/i);

    // 2. noiseSeed > 0 mode perturbs once and tracks ImageBitmap in WeakSet so downstream VideoFrame/WebGPU never XOR-cancels
    const noiseScript = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      noiseSeed: 0x55aa33cc,
    });
    const noiseEnv = buildGraphicsSandbox();
    vm.runInContext(noiseScript!, noiseEnv.vmCtx);

    const expectedPerturbed = Array.from(
      Buffer.from(
        (vm.runInContext('new HTMLCanvasElement().toDataURL()', noiseEnv.vmCtx) as string).slice(
          'data:image/raw,'.length,
        ),
        'hex',
      ),
    );
    expect(expectedPerturbed).not.toEqual(Array.from(basePixels));

    const bmpFromCanvas = (await vm.runInContext(
      'createImageBitmap(new HTMLCanvasElement().getContext("2d"))',
      noiseEnv.vmCtx,
    )) as { pixels: Uint8ClampedArray };
    expect(Array.from(bmpFromCanvas.pixels)).toEqual(expectedPerturbed);

    // Passing already-perturbed ImageBitmap into VideoFrame & GPUQueue preserves exact perturbed bytes (no double-XOR!)
    noiseEnv.vmCtx.bmpFromCanvas = bmpFromCanvas;
    vm.runInContext('new VideoFrame(bmpFromCanvas)', noiseEnv.vmCtx);
    vm.runInContext(
      'new GPUQueue().copyExternalImageToTexture({ source: bmpFromCanvas }, {}, [4, 2])',
      noiseEnv.vmCtx,
    );
    expect(noiseEnv.videoFrameSources[0]!.pixels).toEqual(expectedPerturbed);
    expect(noiseEnv.gpuCopiedSources[0]!.pixels).toEqual(expectedPerturbed);

    // Passing an unperturbed raw ImageBitmap into VideoFrame & GPUQueue perturbs it cleanly
    const rawBmp = new noiseEnv.MockImageBitmap(W, H, new Uint8ClampedArray(basePixels));
    noiseEnv.vmCtx.rawBmp = rawBmp;
    vm.runInContext('new VideoFrame(rawBmp)', noiseEnv.vmCtx);
    vm.runInContext(
      'new GPUQueue().copyExternalImageToTexture({ source: rawBmp }, {}, [4, 2])',
      noiseEnv.vmCtx,
    );
    expect(noiseEnv.videoFrameSources[1]!.pixels).toEqual(expectedPerturbed);
    expect(noiseEnv.gpuCopiedSources[1]!.pixels).toEqual(expectedPerturbed);

    // Native masking check
    expect(vm.runInContext('Function.prototype.toString.call(createImageBitmap)', noiseEnv.vmCtx)).toBe(
      'function createImageBitmap() { [native code] }',
    );
    expect(
      vm.runInContext(
        'Function.prototype.toString.call(GPUQueue.prototype.copyExternalImageToTexture)',
        noiseEnv.vmCtx,
      ),
    ).toBe('function copyExternalImageToTexture() { [native code] }');
  });

  it('synchronously patches newly inserted same-origin iframes across DOM mutators before window.frames[i] reads, aligns Worker Intl.* & speechSynthesis, and enforces prototype-backed MediaDeviceInfo, audioSinkName, P3 colorDepth, and SwiftShader caps', async () => {
    // 1. Synchronous DOM mutator iframe realm patching via window.frames[i] (never touching iframe.contentWindow!)
    const domScript = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-GB',
      acceptLanguage: 'en-GB,en;q=0.9',
      hardwareConcurrency: 10,
      deviceMemory: 16,
      noiseSeed: 0x31415926,
      webglVendor: 'Google Inc. (Google)',
      webglRenderer:
        'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)',
      audioSinkName: 'usb_focusrite_scarlett_4i4_4g',
      realmGuardToken: '0123456789abcdef0123456789abcdef',
    });
    expect(domScript).toBeTruthy();

    const framesArray: Array<Record<string, unknown>> = [];
    const makeFreshChildFrameWindow = (topWin: Record<string, unknown>) => {
      class FrameNavigator {
        get webdriver() {
          return true;
        }
        get language() {
          return 'zh-CN';
        }
      }
      class FrameScreen {}
      const childWin: Record<string, unknown> = {
        navigator: new FrameNavigator(),
        screen: new FrameScreen(),
        devicePixelRatio: 1,
      };
      const childVm = vm.createContext({
        window: childWin,
        Navigator: FrameNavigator,
        Screen: FrameScreen,
        navigator: childWin.navigator,
      });
      childWin.window = childWin;
      childWin.top = topWin;
      childWin.parent = topWin;
      for (const k of ['Object', 'Function', 'TypeError', 'Error', 'WeakMap', 'WeakSet', 'Symbol', 'Reflect', 'Math', 'Number', 'String', 'Array', 'Promise']) {
        childWin[k] = vm.runInContext(k, childVm);
      }
      childWin.Navigator = FrameNavigator;
      childWin.Screen = FrameScreen;
      return childWin;
    };

    const cwBackingMap = new WeakMap<object, Record<string, unknown> | null>();

    class MockNode {
      public childNodes: MockNode[] = [];
      public parentNode: MockNode | null = null;
      public nodeName = '#node';
      appendChild(child: MockNode) {
        if (child.nodeName === '#document-fragment') {
          for (const c of [...child.childNodes]) {
            this.appendChild(c);
          }
          child.childNodes.length = 0;
          return child;
        }
        child.parentNode = this;
        this.childNodes.push(child);
        onNodeConnected(child);
        return child;
      }
      insertBefore(child: MockNode, _ref: MockNode | null) {
        return this.appendChild(child);
      }
      replaceChild(newChild: MockNode, _oldChild: MockNode) {
        return this.appendChild(newChild);
      }
    }

    class MockElement extends MockNode {
      public tagName: string;
      public override nodeName: string;
      public override childNodes: MockNode[] = [];
      private rawHtml = '';
      constructor(tag = 'DIV') {
        super();
        this.tagName = tag.toUpperCase();
        this.nodeName = this.tagName;
      }
      append(...nodes: MockNode[]) {
        for (const n of nodes) this.appendChild(n);
      }
      prepend(...nodes: MockNode[]) {
        for (const n of nodes) this.appendChild(n);
      }
      before(...nodes: MockNode[]) {
        for (const n of nodes) (this.parentNode ?? this).appendChild(n);
      }
      after(...nodes: MockNode[]) {
        for (const n of nodes) (this.parentNode ?? this).appendChild(n);
      }
      replaceWith(...nodes: MockNode[]) {
        for (const n of nodes) (this.parentNode ?? this).appendChild(n);
      }
      insertAdjacentElement(_pos: string, el: MockElement) {
        this.appendChild(el);
        return el;
      }
      insertAdjacentHTML(_pos: string, html: string) {
        if (/<iframe/i.test(html)) {
          this.appendChild(new MockIFrameElement());
        }
      }
      get innerHTML() {
        return this.rawHtml;
      }
      set innerHTML(val: string) {
        this.rawHtml = val;
        this.childNodes = [];
        if (/<iframe/i.test(val)) {
          this.appendChild(new MockIFrameElement());
        }
      }
    }

    class MockIFrameElement extends MockElement {
      constructor() {
        super('IFRAME');
        cwBackingMap.set(this, null);
      }
      get contentWindow() {
        return cwBackingMap.get(this) ?? null;
      }
      get contentDocument() {
        return null;
      }
    }

    let hostWinRef: Record<string, unknown> = {};
    const onNodeConnected = (node: MockNode): void => {
      if (node instanceof MockIFrameElement && !cwBackingMap.get(node)) {
        const cw = makeFreshChildFrameWindow(hostWinRef);
        cwBackingMap.set(node, cw);
        framesArray.push(cw);
      }
    };

    class MockMediaDeviceInfo {}
    class MockInputDeviceInfo {}
    class MockMediaDevices {
      async enumerateDevices() {
        return [];
      }
    }
    class MockSpeechSynthesisVoice {}
    class MockSpeechSynthesis {
      getVoices() {
        return [
          { name: 'Tingting', voiceURI: 'com.apple.voice.compact.zh-CN.Tingting', lang: 'zh-CN', localService: true, default: true },
          { name: 'Siri Personal Voice', voiceURI: 'com.apple.siri', lang: 'zh-CN', localService: true, default: false },
        ];
      }
      speak() {
        throw new Error('Host macOS TTS must never be invoked!');
      }
    }
    class MockAudioDestinationNode {
      get maxChannelCount() {
        return 2;
      }
    }
    class MockSwiftWebGL2 {
      getParameter(pname: number) {
        if (pname === 0x9245) return 'Host Apple';
        if (pname === 0x9246) return 'Host Apple M4 Max';
        if (pname === 0x0d33) return 16384;
        if (pname === 0x851c) return 16384;
        if (pname === 0x84e8) return 16384;
        if (pname === 0x8073) return 16384;
        if (pname === 0x0d3a) return new Int32Array([16384, 16384]);
        return 1;
      }
      getSupportedExtensions() {
        return ['EXT_color_buffer_float', 'WEBGL_provoking_vertex', 'OES_texture_float_linear'];
      }
      getExtension(name: string) {
        if (name === 'WEBGL_provoking_vertex') return { FIRST_VERTEX_CONVENTION_WEBGL: 0x8e4d };
        return { ok: name };
      }
    }

    let p3WideGamut = true;
    class MockNavigator {
      get userAgent() {
        return 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36';
      }
      get mediaDevices() {
        return new MockMediaDevices();
      }
    }

    const bodyEl = new MockElement('BODY');
    hostWinRef = {
      screen: { width: 2560, height: 1600 },
      navigator: new MockNavigator(),
      speechSynthesis: new MockSpeechSynthesis(),
      frames: framesArray,
      devicePixelRatio: 1,
      innerWidth: 1920,
      innerHeight: 1080,
      matchMedia: (query: string) => ({
        matches: query === '(min-color: 10)' ? p3WideGamut : false,
      }),
    };
    hostWinRef.window = hostWinRef;
    hostWinRef.top = hostWinRef;
    hostWinRef.parent = hostWinRef;

    const clonedIntl = Object.create(
      Object.getPrototypeOf(Intl),
      Object.getOwnPropertyDescriptors(Intl),
    ) as typeof Intl;

    const vmCtx = vm.createContext({
      window: hostWinRef,
      document: { body: bodyEl },
      Node: MockNode,
      Element: MockElement,
      HTMLIFrameElement: MockIFrameElement,
      Navigator: MockNavigator,
      navigator: hostWinRef.navigator,
      MediaDevices: MockMediaDevices,
      MediaDeviceInfo: MockMediaDeviceInfo,
      InputDeviceInfo: MockInputDeviceInfo,
      SpeechSynthesis: MockSpeechSynthesis,
      SpeechSynthesisVoice: MockSpeechSynthesisVoice,
      AudioDestinationNode: MockAudioDestinationNode,
      WebGL2RenderingContext: MockSwiftWebGL2,
      Int32Array,
      BigInt,
      Date,
      Intl: clonedIntl,
    });
    for (const k of ['Object', 'Function', 'TypeError', 'Error', 'WeakMap', 'WeakSet', 'Symbol', 'Reflect', 'Math', 'Number', 'String', 'Array', 'Promise']) {
      hostWinRef[k] = vm.runInContext(k, vmCtx);
    }

    vm.runInContext(domScript!, vmCtx);

    // Insert iframes via appendChild(DocumentFragment), Element.append, insertAdjacentHTML, and innerHTML setter — read ONLY via window.frames[i]
    const frag = Object.assign(new MockNode(), { nodeName: '#document-fragment' });
    frag.childNodes.push(new MockIFrameElement());
    bodyEl.appendChild(frag);
    bodyEl.append(new MockIFrameElement());
    bodyEl.insertAdjacentHTML('beforeend', '<iframe sandbox="allow-same-origin"></iframe>');
    const containerDiv = new MockElement('DIV');
    bodyEl.appendChild(containerDiv);
    containerDiv.innerHTML = '<iframe sandbox="allow-same-origin"></iframe>';

    expect(framesArray).toHaveLength(4);
    for (const frameWin of framesArray) {
      const fNav = frameWin.navigator as { webdriver: boolean; language: string; hardwareConcurrency: number };
      const fScreen = frameWin.screen as { width: number; height: number };
      expect(fNav.webdriver).toBe(false);
      expect(fNav.language).toBe('en-GB');
      expect(fNav.hardwareConcurrency).toBe(10);
      expect(fScreen.width).toBe(1920);
      expect(fScreen.height).toBe(1080);
    }

    // 2. Intl.* default locale alignment ('en-GB' stays 'en-GB', never 'en-US' or 'zh-CN') + Date/Number/BigInt/String locale methods
    const intlLocales = vm.runInContext(
      `({
        dtf: new Intl.DateTimeFormat().resolvedOptions().locale,
        dtfEmptyArr: new Intl.DateTimeFormat([]).resolvedOptions().locale,
        dtfExplicit: new Intl.DateTimeFormat('en-US').resolvedOptions().locale,
        nf: new Intl.NumberFormat().resolvedOptions().locale,
        collator: new Intl.Collator().resolvedOptions().locale,
        pr: new Intl.PluralRules().resolvedOptions().locale,
        rtf: new Intl.RelativeTimeFormat().resolvedOptions().locale,
        lf: new Intl.ListFormat().resolvedOptions().locale,
        seg: new Intl.Segmenter().resolvedOptions().locale,
        dn: new Intl.DisplayNames(undefined, { type: 'region' }).resolvedOptions().locale,
        dateStr: new Date(Date.UTC(2026, 0, 20)).toLocaleDateString(undefined, { timeZone: 'UTC' }),
        numStr: (1234.5).toLocaleString(),
        bigStr: (12345n).toLocaleString(),
        cmp: 'a'.localeCompare('b'),
      })`,
      vmCtx,
    ) as Record<string, unknown>;
    expect(intlLocales.dtf).toBe('en-GB');
    expect(intlLocales.dtfEmptyArr).toBe('en-GB');
    expect(intlLocales.dtfExplicit).toBe('en-US');
    expect(intlLocales.nf).toBe('en-GB');
    expect(intlLocales.collator).toBe('en-GB');
    expect(intlLocales.pr).toBe('en-GB');
    expect(intlLocales.rtf).toBe('en-GB');
    expect(intlLocales.lf).toBe('en-GB');
    expect(intlLocales.seg).toBe('en-GB');
    expect(intlLocales.dn).toBe('en-GB');
    expect(intlLocales.dateStr).toBe('20/01/2026');
    expect(typeof intlLocales.numStr).toBe('string');
    expect(typeof intlLocales.bigStr).toBe('string');
    expect(intlLocales.cmp).toBe(-1);

    // PluralRules without 'new' and DisplayNames with 0 args still throw TypeError natively
    expect(() => vm.runInContext('Intl.PluralRules()', vmCtx)).toThrow();
    expect(() => vm.runInContext('new Intl.DisplayNames()', vmCtx)).toThrow();

    // 3. speechSynthesis.getVoices() & speak() prototype-backed virtualization (zero host Tingting / Siri leak)
    const voicesInfo = await vm.runInContext(
      `(async () => {
        const voices = window.speechSynthesis.getVoices();
        let started = false;
        let ended = false;
        window.speechSynthesis.speak({
          text: 'probe',
          onstart: () => { started = true; },
          onend: () => { ended = true; },
        });
        await Promise.resolve();
        await Promise.resolve();
        return {
          names: voices.map((v) => v.name),
          langs: voices.map((v) => v.lang),
          defaults: voices.filter((v) => v.default).map((v) => v.lang),
          ownProps: voices.map((v) => Object.getOwnPropertyNames(v)),
          allInstances: voices.every((v) => v instanceof SpeechSynthesisVoice),
          started,
          ended,
        };
      })()`,
      vmCtx,
    ) as {
      names: string[];
      langs: string[];
      defaults: string[];
      ownProps: string[][];
      allInstances: boolean;
      started: boolean;
      ended: boolean;
    };
    expect(voicesInfo.names).not.toContain('Tingting');
    expect(voicesInfo.names.some((n) => /siri/i.test(n))).toBe(false);
    expect(voicesInfo.langs.some((l) => l.startsWith('zh'))).toBe(false);
    expect(voicesInfo.defaults).toEqual(['en-GB']);
    expect(voicesInfo.ownProps.every((props) => props.length === 0)).toBe(true);
    expect(voicesInfo.allInstances).toBe(true);
    expect(voicesInfo.started).toBe(true);
    expect(voicesInfo.ended).toBe(true);

    // 4. Prototype-backed MediaDeviceInfo + InputDeviceInfo.prototype.getCapabilities() + AudioDestinationNode.maxChannelCount=4 + audioSinkName seed mixing
    const mediaCheck = (await vm.runInContext(
      `(async () => {
        const devs = await navigator.mediaDevices.enumerateDevices();
        let protoIllegal = false;
        try {
          InputDeviceInfo.prototype.getCapabilities();
        } catch (e) {
          protoIllegal = e instanceof TypeError;
        }
        return {
          ownProps: devs.map((d) => Object.getOwnPropertyNames(d)),
          isMediaInfo: devs.every((d) => d instanceof MediaDeviceInfo),
          inputCaps: [devs[0].getCapabilities(), devs[1].getCapabilities()],
          outputHasGetCaps: 'getCapabilities' in devs[2],
          protoIllegal,
          maxChannels: new AudioDestinationNode().maxChannelCount,
        };
      })()`,
      vmCtx,
    )) as {
      ownProps: string[][];
      isMediaInfo: boolean;
      inputCaps: unknown[];
      outputHasGetCaps: boolean;
      protoIllegal: boolean;
      maxChannels: number;
    };
    expect(mediaCheck.ownProps).toEqual([[], [], []]);
    expect(mediaCheck.isMediaInfo).toBe(true);
    expect(mediaCheck.inputCaps).toEqual([{}, {}]);
    expect(mediaCheck.outputHasGetCaps).toBe(false);
    expect(mediaCheck.protoIllegal).toBe(true);
    expect(mediaCheck.maxChannels).toBe(4);

    // Distinct audioSinkName produces distinct deterministic AudioBuffer perturbation under same noiseSeed
    const scriptSinkA = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      noiseSeed: 0x1234abcd,
      audioSinkName: 'usb_focusrite_scarlett_solo_4g',
    });
    const scriptSinkB = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      noiseSeed: 0x1234abcd,
      audioSinkName: 'usb_steinberg_ur24c',
    });
    const sbSinkA = createDomSandbox().sandbox;
    const sbSinkB = createDomSandbox().sandbox;
    vm.runInNewContext(scriptSinkA!, sbSinkA);
    vm.runInNewContext(scriptSinkB!, sbSinkB);
    expect(Array.from(new sbSinkA.AudioBuffer(64, 1, 0.3).getChannelData(0))).not.toEqual(
      Array.from(new sbSinkB.AudioBuffer(64, 1, 0.3).getChannelData(0)),
    );
    expect(
      await runIsolatedPreloadWithPayload({
        screenWidth: 1920,
        screenHeight: 1080,
        pixelRatio: 2,
        webgl: 'native',
        canvas: 'native',
        audioSinkName: 'evil";alert(1);//',
      }),
    ).toBeNull();

    // 5. Screen colorDepth P3 coherence (30 when min-color:10 matches, 24 otherwise), clamped outerWidth/outerHeight, and SwiftShader WebGL caps
    const screenTarget = hostWinRef.screen as { colorDepth: number; pixelDepth: number };
    expect(screenTarget.colorDepth).toBe(30);
    expect(screenTarget.pixelDepth).toBe(30);
    p3WideGamut = false;
    expect(screenTarget.colorDepth).toBe(24);
    expect(screenTarget.pixelDepth).toBe(24);
    expect(hostWinRef.outerWidth).toBe(1920);
    expect(hostWinRef.outerHeight).toBe(1080);

    const swiftCaps = vm.runInContext(
      `(() => {
        const gl = new WebGL2RenderingContext();
        return {
          vendor: gl.getParameter(0x9245),
          maxTex: gl.getParameter(0x0d33),
          maxCube: gl.getParameter(0x851c),
          maxRbo: gl.getParameter(0x84e8),
          max3d: gl.getParameter(0x8073),
          viewport: Array.from(gl.getParameter(0x0d3a)),
          exts: gl.getSupportedExtensions(),
          provokingExt: gl.getExtension('WEBGL_provoking_vertex'),
          floatExt: gl.getExtension('EXT_color_buffer_float'),
        };
      })()`,
      vmCtx,
    ) as {
      vendor: string;
      maxTex: number;
      maxCube: number;
      maxRbo: number;
      max3d: number;
      viewport: number[];
      exts: string[];
      provokingExt: unknown;
      floatExt: unknown;
    };
    expect(swiftCaps.vendor).toBe('Google Inc. (Google)');
    expect(swiftCaps.maxTex).toBe(8192);
    expect(swiftCaps.maxCube).toBe(8192);
    expect(swiftCaps.maxRbo).toBe(8192);
    expect(swiftCaps.max3d).toBe(8192);
    expect(swiftCaps.viewport).toEqual([8192, 8192]);
    expect(swiftCaps.exts).toEqual(['EXT_color_buffer_float', 'OES_texture_float_linear']);
    expect(swiftCaps.provokingExt).toBeNull();
    expect(swiftCaps.floatExt).toEqual({ ok: 'EXT_color_buffer_float' });
  });

  it('keeps solid-fill and blank canvases 100% invariant (edge-only perturbation) and applies O(1) leaf/text fast path in collectFrameElementsFromNode', async () => {
    const script = await runIsolatedPreloadWithPayload({
      screenWidth: 1920,
      screenHeight: 1080,
      pixelRatio: 2,
      webgl: 'native',
      canvas: 'native',
      browserLang: 'en-US',
      acceptLanguage: 'en-US,en;q=0.9',
      hardwareConcurrency: 8,
      deviceMemory: 4,
      noiseSeed: 0x31415926,
    });
    expect(script).toBeTruthy();

    const makeSolidBuffer = (r: number, g: number, b: number, a: number) => {
      const buf = new Uint8ClampedArray(8 * 8 * 4);
      for (let i = 0; i < 64; i += 1) {
        buf[i * 4] = r;
        buf[i * 4 + 1] = g;
        buf[i * 4 + 2] = b;
        buf[i * 4 + 3] = a;
      }
      return buf;
    };

    const querySelectorAllSpy = vi.fn((_sel: string) => []);
    class FastPathNode {
      public childNodes: FastPathNode[] = [];
      public nodeType = 1;
      public childElementCount = 0;
      public tagName = 'DIV';
      public nodeName = 'DIV';
      appendChild(child: FastPathNode) {
        this.childNodes.push(child);
        return child;
      }
      querySelectorAll(sel: string) {
        return querySelectorAllSpy(sel);
      }
    }

    const { sandbox } = createDomSandbox();
    let currentBuf = makeSolidBuffer(120, 180, 210, 255);
    (
      sandbox.CanvasRenderingContext2D.prototype as unknown as {
        getImageData: () => { data: Uint8ClampedArray; width: number; height: number };
      }
    ).getImageData = vi.fn(() => ({
      data: new Uint8ClampedArray(currentBuf),
      width: 8,
      height: 8,
    }));
    (sandbox as Record<string, unknown>).Node = FastPathNode;
    (sandbox as Record<string, unknown>).Element = FastPathNode;

    vm.runInNewContext(script!, sandbox);

    const nav = sandbox.navigator as unknown as { deviceMemory: number };
    expect(nav.deviceMemory).toBe(4);

    const ctx2d = new sandbox.CanvasRenderingContext2D() as unknown as {
      getImageData(sx: number, sy: number, sw: number, sh: number): { data: Uint8ClampedArray };
    };

    // Solid-color canvas -> 100% invariant (0 bytes modified)
    const solidOut = Array.from(ctx2d.getImageData(0, 0, 8, 8).data);
    expect(solidOut).toEqual(Array.from(currentBuf));

    // Blank transparent canvas -> 100% invariant (0 bytes modified)
    currentBuf = makeSolidBuffer(0, 0, 0, 0);
    const blankOut = Array.from(ctx2d.getImageData(0, 0, 8, 8).data);
    expect(blankOut).toEqual(Array.from(currentBuf));

    // O(1) fast path in collectFrameElementsFromNode: text (3), comment (8), and leaf element (childElementCount=0) never invoke querySelectorAll
    const container = new FastPathNode();
    const textNode = Object.assign(new FastPathNode(), { nodeType: 3, nodeName: '#text', tagName: '' });
    const commentNode = Object.assign(new FastPathNode(), { nodeType: 8, nodeName: '#comment', tagName: '' });
    const leafSpan = Object.assign(new FastPathNode(), { nodeType: 1, tagName: 'SPAN', nodeName: 'SPAN', childElementCount: 0 });
    const nonLeafDiv = Object.assign(new FastPathNode(), { nodeType: 1, tagName: 'DIV', nodeName: 'DIV', childElementCount: 2 });

    container.appendChild(textNode);
    container.appendChild(commentNode);
    container.appendChild(leafSpan);
    expect(querySelectorAllSpy).toHaveBeenCalledTimes(0);

    container.appendChild(nonLeafDiv);
    expect(querySelectorAllSpy).toHaveBeenCalledTimes(1);
  });
});

describe('Zero-DOM-Injection claude.ai Isolated-World I/O Translator Bridge', () => {
  interface JsdomWindowInstance {
    top: unknown;
    location: { protocol: string; hostname: string; pathname: string };
    document: {
      documentElement: { children: { length: number }; attributes: { length: number } };
      body: {
        innerHTML: string;
        children: { length: number };
        attributes: { length: number };
        appendChild(node: unknown): unknown;
      };
      querySelector(sel: string): unknown;
      querySelectorAll(sel: string): ArrayLike<unknown>;
      createElement(tag: string): {
        className: string;
        textContent: string | null;
        innerHTML: string;
        setAttribute(k: string, v: string): void;
      };
    };
    KeyboardEvent: new (type: string, init?: Record<string, unknown>) => {
      readonly defaultPrevented: boolean;
      readonly isTrusted: boolean;
    };
    CompositionEvent: new (type: string, init?: Record<string, unknown>) => unknown;
    InputEvent: new (type: string, init?: Record<string, unknown>) => unknown;
    Event: new (type: string, init?: Record<string, unknown>) => unknown;
    MutationObserver: new (cb: () => void) => {
      observe(target: unknown, opts?: Record<string, unknown>): void;
      disconnect(): void;
    };
    HTMLTextAreaElement: { prototype: object };
    getSelection(): { selectAllChildren(node: unknown): void } | null;
    addEventListener(type: string, fn: (e: unknown) => void, opts?: unknown): void;
    removeEventListener(type: string, fn: (e: unknown) => void, opts?: unknown): void;
    dispatchEvent(ev: unknown): boolean;
    claudedeck?: unknown;
  }

  interface JsdomConstructor {
    new (html?: string, options?: { url?: string }): {
      window: JsdomWindowInstance;
    };
  }

  async function loadJsdom(): Promise<JsdomConstructor> {
    const mod = (await import('jsdom' as string)) as { JSDOM: JsdomConstructor };
    return mod.JSDOM;
  }

  it('strictly activates only for top-level claude.ai / *.claude.ai origins and never mutates DOM or exposes window.claudedeck', async () => {
    const JSDOM = await loadJsdom();
    const preloadMod = await import('../preload/isolated-window-preload.js');

    expect(preloadMod.hasTranslatableCjkInput('Hello Claude 123!')).toBe(false);
    expect(preloadMod.hasTranslatableCjkInput('   ')).toBe(false);
    expect(preloadMod.hasTranslatableCjkInput('请帮我重构这个函数')).toBe(true);

    const ipcSpy = vi.fn(async () => ({ enabled: true, inputEnabled: true, outputEnabled: true }));

    // Non-claude.ai origins MUST stay inactive
    for (const disallowedUrl of [
      'https://ip.sb/',
      'https://claude.ai.evil.example/',
      'http://claude.ai/new',
    ]) {
      const dom = new JSDOM('<!doctype html><body><textarea></textarea></body>', {
        url: disallowedUrl,
      });
      const handle = preloadMod.installClaudeWebIsolatedTranslatorBridge({
        win: dom.window as unknown as Parameters<
          typeof preloadMod.installClaudeWebIsolatedTranslatorBridge
        >[0] extends infer O
          ? O extends { win?: infer W }
            ? W
            : never
          : never,
        ipcInvoke: ipcSpy,
      });
      expect(handle.active).toBe(false);
    }

    // Subframe (window.top !== window) MUST stay inactive even on https://claude.ai
    const iframeDom = new JSDOM('<!doctype html><body></body>', { url: 'https://claude.ai/embed' });
    const fakeSubframeWin = Object.create(iframeDom.window) as JsdomWindowInstance;
    Object.defineProperty(fakeSubframeWin, 'top', { value: {} });
    const subframeHandle = preloadMod.installClaudeWebIsolatedTranslatorBridge({
      win: fakeSubframeWin as unknown as never,
      ipcInvoke: ipcSpy,
    });
    expect(subframeHandle.active).toBe(false);
    expect(ipcSpy).not.toHaveBeenCalled();

    // Top-level https://claude.ai and https://beta.claude.ai activate with zero DOM/Main-World mutation
    const claudeDom = new JSDOM(
      '<!doctype html><html><head></head><body><div id="app"></div></body></html>',
      { url: 'https://beta.claude.ai/new' },
    );
    const htmlChildCountBefore = claudeDom.window.document.documentElement.children.length;
    const bodyChildCountBefore = claudeDom.window.document.body.children.length;
    const activeHandle = preloadMod.installClaudeWebIsolatedTranslatorBridge({
      win: claudeDom.window as unknown as never,
      ipcInvoke: ipcSpy,
    });
    expect(activeHandle.active).toBe(true);
    expect(claudeDom.window.claudedeck).toBeUndefined();
    expect(mockExposeInMainWorld).not.toHaveBeenCalled();
    expect(claudeDom.window.document.documentElement.children.length).toBe(htmlChildCountBefore);
    expect(claudeDom.window.document.body.children.length).toBe(bodyChildCountBefore);
    activeHandle.dispose();
  });

  it('enforces IME composition guards, untrusted event rejection, Two-Enter Preview default, manual edit invalidation, autoSendAfterTranslate, and fail-open config cache', async () => {
    const JSDOM = await loadJsdom();
    const preloadMod = await import('../preload/isolated-window-preload.js');

    const dom = new JSDOM(
      `<!doctype html><html><body>
        <div contenteditable="true" class="ProseMirror"><p>请把这段话翻译成地道英文</p></div>
        <textarea id="fallback-box"></textarea>
        <button aria-label="Send message">Send</button>
      </body></html>`,
      { url: 'https://claude.ai/new' },
    );

    let fakeNow = 10_000;
    let currentConfig = {
      enabled: true,
      inputEnabled: true,
      outputEnabled: true,
      autoSendAfterTranslate: false,
    };
    let rejectConfigNext = false;

    const ipcCalls: Array<{ channel: string; payload: unknown }> = [];
    const ipcInvoke = vi.fn(async (channel: string, payload?: unknown) => {
      ipcCalls.push({ channel, payload });
      if (channel === preloadMod.ISOLATED_TRANSLATOR_IPC_CHANNELS.GET_CONFIG) {
        if (rejectConfigNext) {
          rejectConfigNext = false;
          throw new Error('IPC channel offline');
        }
        return { ...currentConfig };
      }
      if (channel === preloadMod.ISOLATED_TRANSLATOR_IPC_CHANNELS.TRANSLATE_INPUT) {
        const text = String((payload as { text?: string })?.text ?? '').trim();
        return {
          translated: true,
          text: `Translated: ${text}`,
        };
      }
      return null;
    });

    // 1. Default checkTrusted rejects synthetic untrusted KeyboardEvent from Main-World scripts
    const defaultBridge = preloadMod.installClaudeWebIsolatedTranslatorBridge({
      win: dom.window as unknown as never,
      ipcInvoke,
      now: () => fakeNow,
    });
    await Promise.resolve();
    await Promise.resolve();

    const proseEditor = dom.window.document.querySelector('.ProseMirror') as {
      textContent: string | null;
      dispatchEvent(ev: unknown): boolean;
    };
    const sendBtn = dom.window.document.querySelector('button[aria-label="Send message"]') as {
      addEventListener(t: string, cb: () => void): void;
    };
    let sendClicks = 0;
    sendBtn.addEventListener('click', () => {
      sendClicks += 1;
    });

    const untrustedEnter = new dom.window.KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    proseEditor.dispatchEvent(untrustedEnter);
    expect(untrustedEnter.isTrusted).toBe(false);
    expect(untrustedEnter.defaultPrevented).toBe(false);
    defaultBridge.dispose();

    // 2. Trusted physical Enter lifecycle with IME, modifiers, Two-Enter Preview, manual edit, and Auto-Send
    const trustedEvents = new WeakSet<object>();
    const makeTrustedEnter = (init: Record<string, unknown> = {}) => {
      const ev = new dom.window.KeyboardEvent('keydown', {
        key: 'Enter',
        bubbles: true,
        cancelable: true,
        ...init,
      });
      trustedEvents.add(ev);
      return ev;
    };

    const rafCallbacks: Array<() => void> = [];
    (dom.window as unknown as { requestAnimationFrame: (cb: () => void) => number }).requestAnimationFrame =
      (cb) => {
        rafCallbacks.push(cb);
        return rafCallbacks.length;
      };

    ipcCalls.length = 0;
    const bridge = preloadMod.installClaudeWebIsolatedTranslatorBridge({
      win: dom.window as unknown as never,
      ipcInvoke,
      now: () => fakeNow,
      isTrustedEvent: (ev) => trustedEvents.has(ev),
    });
    await Promise.resolve();
    await Promise.resolve();

    // Shift+Enter, isComposing=true, keyCode=229, and <=40ms post-compositionend MUST NOT preventDefault
    const shiftEnter = makeTrustedEnter({ shiftKey: true });
    proseEditor.dispatchEvent(shiftEnter);
    expect(shiftEnter.defaultPrevented).toBe(false);

    const composingEnter = makeTrustedEnter({ isComposing: true });
    proseEditor.dispatchEvent(composingEnter);
    expect(composingEnter.defaultPrevented).toBe(false);

    const ime229Enter = makeTrustedEnter({ keyCode: 229 });
    proseEditor.dispatchEvent(ime229Enter);
    expect(ime229Enter.defaultPrevented).toBe(false);

    proseEditor.dispatchEvent(new dom.window.Event('compositionend', { bubbles: true }));
    fakeNow += 25; // <= 40ms cooldown window!
    const postImeEnter = makeTrustedEnter();
    proseEditor.dispatchEvent(postImeEnter);
    expect(postImeEnter.defaultPrevented).toBe(false);

    // Advance past 40ms IME cooldown -> 1st Enter intercepts CJK text and previews English WITHOUT clicking Send
    fakeNow += 50;
    const firstEnter = makeTrustedEnter();
    proseEditor.dispatchEvent(firstEnter);
    expect(firstEnter.defaultPrevented).toBe(true);

    // Rapid duplicate Enter while translation is in-flight is also prevented without duplicate IPC
    const duplicateInFlightEnter = makeTrustedEnter();
    proseEditor.dispatchEvent(duplicateInFlightEnter);
    expect(duplicateInFlightEnter.defaultPrevented).toBe(true);

    await vi.waitFor(() => {
      expect(proseEditor.textContent).toBe('Translated: 请把这段话翻译成地道英文');
    });
    expect(
      ipcCalls.filter((c) => c.channel === preloadMod.ISOLATED_TRANSLATOR_IPC_CHANNELS.TRANSLATE_INPUT),
    ).toHaveLength(1);
    expect(sendClicks).toBe(0);

    // 2nd Enter on previewed English text submits natively (defaultPrevented === false)!
    const secondEnter = makeTrustedEnter();
    proseEditor.dispatchEvent(secondEnter);
    expect(secondEnter.defaultPrevented).toBe(false);

    // <textarea> path + manual edit invalidation + autoSendAfterTranslate=true
    fakeNow += 2000; // expire 1.5s config TTL
    currentConfig = {
      enabled: true,
      inputEnabled: true,
      outputEnabled: true,
      autoSendAfterTranslate: false,
    };
    const textarea = dom.window.document.querySelector('#fallback-box') as {
      value: string;
      dispatchEvent(ev: unknown): boolean;
    };
    textarea.value = '检查内存泄漏';
    textarea.dispatchEvent(new dom.window.InputEvent('input', { bubbles: true }));
    await Promise.resolve();
    await Promise.resolve();

    const taEnter1 = makeTrustedEnter();
    textarea.dispatchEvent(taEnter1);
    expect(taEnter1.defaultPrevented).toBe(true);
    await vi.waitFor(() => {
      expect(textarea.value).toBe('Translated: 检查内存泄漏');
    });

    // User manually appends new Chinese text -> invalidates lastPreviewedText so next Enter translates again!
    textarea.value = 'Translated: 检查内存泄漏，并生成报告';
    textarea.dispatchEvent(new dom.window.InputEvent('input', { bubbles: true }));
    fakeNow += 2000;
    currentConfig = {
      enabled: true,
      inputEnabled: true,
      outputEnabled: true,
      autoSendAfterTranslate: true,
    };
    textarea.dispatchEvent(new dom.window.Event('focusin', { bubbles: true }));
    await Promise.resolve();
    await Promise.resolve();

    const taAutoSendEnter = makeTrustedEnter();
    textarea.dispatchEvent(taAutoSendEnter);
    expect(taAutoSendEnter.defaultPrevented).toBe(true);
    await vi.waitFor(() => {
      expect(textarea.value).toBe('Translated: Translated: 检查内存泄漏，并生成报告');
      expect(rafCallbacks.length).toBeGreaterThan(0);
    });
    while (rafCallbacks.length > 0) {
      rafCallbacks.shift()?.();
    }
    expect(sendClicks).toBe(1);

    // Fail-open when GET_CONFIG rejects after TTL expiry: typing/Enter never breaks!
    fakeNow += 2000;
    rejectConfigNext = true;
    textarea.value = '离线回退测试';
    textarea.dispatchEvent(new dom.window.Event('focusin', { bubbles: true }));
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    const failOpenEnter = makeTrustedEnter();
    textarea.dispatchEvent(failOpenEnter);
    expect(failOpenEnter.defaultPrevented).toBe(false);

    bridge.dispose();
  });

  it('extracts assistant Markdown (fenced code + paragraphs, ignoring user bubbles) and streams throttled 350ms + 700ms settled updates with zero DOM injection', async () => {
    vi.useFakeTimers();
    try {
      const JSDOM = await loadJsdom();
      const preloadMod = await import('../preload/isolated-window-preload.js');

      const dom = new JSDOM(
        `<!doctype html><html><body>
          <main id="chat">
            <div data-testid="user-message"><p>请用 TypeScript 写一个二分查找</p></div>
          </main>
        </body></html>`,
        { url: 'https://claude.ai/chat/session-42' },
      );

      let fakeNow = 50_000;
      const pushedOutputs: Array<{ streamKey: string; fullText: string; isStreaming: boolean }> = [];
      const ipcInvoke = vi.fn(async (channel: string, payload?: unknown) => {
        if (channel === preloadMod.ISOLATED_TRANSLATOR_IPC_CHANNELS.GET_CONFIG) {
          return {
            enabled: true,
            inputEnabled: true,
            outputEnabled: true,
            autoSendAfterTranslate: false,
          };
        }
        if (channel === preloadMod.ISOLATED_TRANSLATOR_IPC_CHANNELS.PUSH_OUTPUT) {
          pushedOutputs.push(
            payload as { streamKey: string; fullText: string; isStreaming: boolean },
          );
        }
        return null;
      });

      const bridge = preloadMod.installClaudeWebIsolatedTranslatorBridge({
        win: dom.window as unknown as never,
        ipcInvoke,
        now: () => fakeNow,
      });
      await vi.advanceTimersByTimeAsync(0);

      // User prompt bubble alone produces null snapshot (never translated as assistant output!)
      expect(
        preloadMod.extractClaudeAssistantMarkdownSnapshot(
          dom.window.document as unknown as never,
          '/chat/session-42',
        ),
      ).toBeNull();

      // Append streaming assistant turn with heading, paragraph, list, Copy button chrome, and fenced code block
      const chatMain = dom.window.document.querySelector('#chat') as {
        appendChild(node: unknown): void;
      };
      const turnEl = dom.window.document.createElement('div');
      turnEl.setAttribute('data-is-streaming', 'true');
      turnEl.className = 'font-claude-message';
      turnEl.innerHTML =
        '<h2>Binary Search</h2><p>Here is the helper:</p><button>Copy</button><pre><code class="language-ts">export function bsearch(arr: number[]) {\n  return arr.length;\n}</code></pre>';
      chatMain.appendChild(turnEl);

      await vi.advanceTimersByTimeAsync(10);
      expect(pushedOutputs).toHaveLength(1);
      expect(pushedOutputs[0]).toEqual({
        streamKey: '/chat/session-42::turn-1',
        fullText:
          '## Binary Search\n\nHere is the helper:\n\n```ts\nexport function bsearch(arr: number[]) {\n  return arr.length;\n}\n```',
        isStreaming: true,
      });

      // Stream second chunk within 350ms throttle window -> held until 350ms elapses
      fakeNow += 100;
      turnEl.innerHTML += '<ul><li>O(log n) time</li><li>O(1) space</li></ul>';
      await vi.advanceTimersByTimeAsync(100);
      expect(pushedOutputs).toHaveLength(1);

      fakeNow += 300;
      await vi.advanceTimersByTimeAsync(300);
      expect(pushedOutputs).toHaveLength(2);
      expect(pushedOutputs[1]!.isStreaming).toBe(true);
      expect(pushedOutputs[1]!.fullText).toContain('- O(log n) time\n- O(1) space');

      // Flip data-is-streaming="false" and advance 700ms idle settle -> final push transitions isStreaming: true -> false
      fakeNow += 400;
      turnEl.setAttribute('data-is-streaming', 'false');
      await vi.advanceTimersByTimeAsync(750);
      expect(pushedOutputs.at(-1)).toEqual({
        streamKey: '/chat/session-42::turn-1',
        fullText: pushedOutputs[1]!.fullText,
        isStreaming: false,
      });

      // Verify zero foreign DOM nodes or attributes were added to documentElement or body
      expect(dom.window.document.documentElement.attributes.length).toBe(0);
      expect(dom.window.document.body.attributes.length).toBe(0);
      expect(dom.window.document.body.children.length).toBe(1);

      bridge.dispose();
    } finally {
      vi.useRealTimers();
    }
  });
});
