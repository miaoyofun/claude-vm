import vm from 'node:vm';
import { describe, expect, it, vi } from 'vitest';
import {
  AudioDeviceIdentitySchema,
  DisplayIdentitySchema,
  FingerprintIdentitySchema,
  HostnameSchema,
  LocallyAdministeredUnicastMacSchema,
  type FingerprintIdentity,
  type OsPersona,
} from '@claudedeck/shared';

import * as randomMod from './random.js';

import {
  AUDIO_MODELS_CATALOG,
  COMMON_OPTIONAL_FONTS_POOL,
  DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL,
  DISPLAY_PRESETS,
  EDGE_SAFE_CANVAS_PERTURB_SNIPPET,
  HARDWARE_CATALOG,
  HARDWARE_GPU_TUPLES,
  OS_PLATFORM_VERSIONS_BY_PERSONA,
  OS_STANDARD_FONTS_BY_PERSONA,
  RESERVED_GUEST_USERS,
  SAFE_DEVICE_MEMORY_BUCKETS,
  UPPER_ALPHANUM,
  buildChromiumFingerprintArgs,
  buildDeepHardwareParityScript,
  buildDeepParityRealmBody,
  buildDeepParityRealmPatchSource,
  buildGuestChromiumMv3Bundle,
  clampW3cDeviceMemory,
  cloneFingerprintIdentity,
  generateFingerprint,
  generateFingerprintIdentity,
  generateHostname,
  generateLocallyAdministeredMac,
  perturbEdgeSafeCanvasBuffer,
  randomIntUniform,
  randomStringFromAlphabet,
  resolvePersonaArchitecture,
  resolvePersonaPlatformVersion,
  resolveSafeDeviceMemory,
  rotateFingerprintIdentity,
  selectCoherentHardwareForExplicitHostname,
  selectDeterministicFontAllowlist,
  selectDeterministicHardwareGpuTuple,
} from './index.js';

describe('@claudedeck/fingerprint', () => {
  describe('catalog integrity', () => {
    it('contains >= 60 authentic hardware entries across Lenovo, Dell, HP, and ASRock', () => {
      expect(HARDWARE_CATALOG.length).toBeGreaterThanOrEqual(60);

      const vendors = new Set(HARDWARE_CATALOG.map((e) => e.vendor));
      expect(vendors).toEqual(new Set(['Lenovo', 'Dell', 'HP', 'ASRock']));

      const categories = new Set(HARDWARE_CATALOG.map((e) => e.category));
      expect(categories).toEqual(new Set(['laptop', 'desktop', 'workstation', 'motherboard']));

      const shortCodes = new Set<string>();
      const vendorModels = new Set<string>();

      for (const entry of HARDWARE_CATALOG) {
        expect(entry.model.length).toBeGreaterThanOrEqual(1);
        expect(entry.model.length).toBeLessThanOrEqual(64);
        expect(entry.shortCode).toMatch(/^[A-Za-z0-9]{3,7}$/);

        expect(shortCodes.has(entry.shortCode)).toBe(false);
        shortCodes.add(entry.shortCode);

        const pairKey = `${entry.vendor}::${entry.model}`;
        expect(vendorModels.has(pairKey)).toBe(false);
        vendorModels.add(pairKey);

        // Every shortCode with 6-char and 7-char suffixes (upper & lower) must pass HostnameSchema
        for (const suffix of ['A1B2C3', 'A1B2C3D']) {
          const upperHost = `${entry.shortCode}-${suffix}`.toUpperCase();
          const lowerHost = `${entry.shortCode}-${suffix}`.toLowerCase();
          expect(upperHost.length).toBeLessThanOrEqual(15);
          expect(HostnameSchema.safeParse(upperHost).success).toBe(true);
          expect(HostnameSchema.safeParse(lowerHost).success).toBe(true);
        }
      }
    });

    it('contains 12 real USB audio interfaces across Focusrite, Behringer, Steinberg, and Yamaha', () => {
      expect(AUDIO_MODELS_CATALOG).toHaveLength(12);

      const vendors = new Set(AUDIO_MODELS_CATALOG.map((a) => a.vendor));
      expect(vendors).toEqual(new Set(['Focusrite', 'Behringer', 'Steinberg', 'Yamaha']));

      const prefixes = new Set<string>();
      for (const entry of AUDIO_MODELS_CATALOG) {
        expect(prefixes.has(entry.sinkPrefix)).toBe(false);
        prefixes.add(entry.sinkPrefix);

        const sample = {
          vendor: entry.vendor,
          model: entry.model,
          sinkName: `${entry.sinkPrefix}_a1b2`,
          description: entry.description,
        };
        expect(AudioDeviceIdentitySchema.safeParse(sample).success).toBe(true);
      }
    });

    it('contains all 6 standard desktop display presets with valid window bounds', () => {
      const resolutions = DISPLAY_PRESETS.map((d) => `${d.screenWidth}x${d.screenHeight}`);
      expect(resolutions).toEqual([
        '1920x1080',
        '1920x1200',
        '2560x1440',
        '2560x1600',
        '2880x1800',
        '3840x2160',
      ]);

      for (const preset of DISPLAY_PRESETS) {
        expect(DisplayIdentitySchema.safeParse(preset).success).toBe(true);
        expect(preset.windowWidth).toBeLessThanOrEqual(preset.screenWidth);
        expect(preset.windowHeight).toBeLessThanOrEqual(preset.screenHeight);
      }

      const preset4k = DISPLAY_PRESETS.find(
        (d) => d.screenWidth === 3840 && d.screenHeight === 2160,
      );
      expect(preset4k?.pixelRatio).toBe(1);

      const presetQhd = DISPLAY_PRESETS.find(
        (d) => d.screenWidth === 2560 && d.screenHeight === 1440,
      );
      expect(presetQhd?.pixelRatio).toBe(2);
    });
  });

  describe('crypto-random primitives & zero Math.random usage', () => {
    it('never calls Math.random during fingerprint generation, rotation, or cloning', () => {
      const mathRandomSpy = vi.spyOn(Math, 'random');
      try {
        for (let i = 0; i < 50; i += 1) {
          const fp = generateFingerprint();
          rotateFingerprintIdentity(fp, 'quick');
          rotateFingerprintIdentity(fp, 'full');
          cloneFingerprintIdentity(fp);
        }
        expect(mathRandomSpy).not.toHaveBeenCalled();
      } finally {
        mathRandomSpy.mockRestore();
      }
    });

    it('validates rejection-sampled random helper bounds and edge cases', () => {
      expect(randomStringFromAlphabet(0, UPPER_ALPHANUM)).toBe('');
      expect(randomStringFromAlphabet(5, 'X')).toBe('XXXXX');
      expect(() => randomStringFromAlphabet(-1, UPPER_ALPHANUM)).toThrow(RangeError);
      expect(() => randomStringFromAlphabet(4, '')).toThrow(RangeError);
      expect(() => randomIntUniform(5, 5)).toThrow(RangeError);
    });
  });

  describe('hostname & MAC generators', () => {
    it('samples all 5 hostname slot families within <= 15 chars and passes HostnameSchema', () => {
      const oemCodes = new Set(
        HARDWARE_CATALOG.filter((e) => e.category !== 'motherboard').map((e) =>
          e.shortCode.toUpperCase(),
        ),
      );
      const moboCodes = new Set(
        HARDWARE_CATALOG.filter((e) => e.category === 'motherboard').map((e) =>
          e.shortCode.toUpperCase(),
        ),
      );

      let desktopCount = 0;
      let laptopCount = 0;
      let oemCount = 0;
      let moboCount = 0;
      let sawUppercaseCodeHost = false;
      let sawLowercaseCodeHost = false;

      for (let i = 0; i < 500; i += 1) {
        const host = generateHostname();
        expect(host.length).toBeLessThanOrEqual(15);
        expect(HostnameSchema.safeParse(host).success).toBe(true);

        if (host.startsWith('DESKTOP-')) {
          expect(host).toMatch(/^DESKTOP-[A-Z0-9]{7}$/);
          desktopCount += 1;
        } else if (host.startsWith('LAPTOP-')) {
          expect(host).toMatch(/^LAPTOP-[A-Z0-9]{7}$/);
          laptopCount += 1;
        } else {
          const [prefix, suffix] = host.split('-');
          expect(prefix).toBeDefined();
          expect(suffix).toBeDefined();
          expect(suffix?.length === 6 || suffix?.length === 7).toBe(true);

          if (host === host.toUpperCase()) {
            sawUppercaseCodeHost = true;
          }
          if (host === host.toLowerCase()) {
            sawLowercaseCodeHost = true;
          }

          const upperPrefix = (prefix ?? '').toUpperCase();
          if (oemCodes.has(upperPrefix)) {
            oemCount += 1;
          } else if (moboCodes.has(upperPrefix)) {
            moboCount += 1;
          } else {
            throw new Error(`Unexpected hostname prefix: ${host}`);
          }
        }
      }

      expect(desktopCount).toBeGreaterThan(30);
      expect(laptopCount).toBeGreaterThan(30);
      expect(oemCount).toBeGreaterThan(80);
      expect(moboCount).toBeGreaterThan(30);
      expect(sawUppercaseCodeHost).toBe(true);
      expect(sawLowercaseCodeHost).toBe(true);
    });

    it('generates locally-administered unicast MAC addresses', () => {
      const macs = new Set<string>();
      for (let i = 0; i < 300; i += 1) {
        const mac = generateLocallyAdministeredMac();
        expect(LocallyAdministeredUnicastMacSchema.safeParse(mac).success).toBe(true);
        const firstByte = Number.parseInt(mac.slice(0, 2), 16);
        expect(firstByte & 0x03).toBe(0x02);
        macs.add(mac);
      }
      expect(macs.size).toBe(300);
    });
  });

  describe('200-sample statistical uniqueness & schema compliance', () => {
    it('generates 200 schema-valid profiles with non-colliding hardware identifiers', () => {
      const count = 200;
      const machineIds = new Set<string>();
      const hardwareUuids = new Set<string>();
      const allMacs = new Set<string>();
      const allSerials = new Set<string>();
      const extensionIds = new Set<string>();

      const catalogMap = new Map(HARDWARE_CATALOG.map((e) => [`${e.vendor}::${e.model}`, e]));
      const audioMap = new Map(AUDIO_MODELS_CATALOG.map((a) => [`${a.vendor}::${a.model}`, a]));

      for (let i = 0; i < count; i += 1) {
        const fp = generateFingerprint();
        expect(() => FingerprintIdentitySchema.parse(fp)).not.toThrow();

        machineIds.add(fp.machineId);
        hardwareUuids.add(fp.hardwareUuid);

        expect(fp.macAddress).not.toBe(fp.gatewayMacAddress);
        allMacs.add(fp.macAddress);
        allMacs.add(fp.gatewayMacAddress);

        const matchedHw = catalogMap.get(`${fp.smbios.vendor}::${fp.smbios.productModel}`);
        expect(matchedHw).toBeDefined();
        expect(fp.smbios.systemSerial).toMatch(/^[A-Z0-9]{12}$/);
        expect(fp.smbios.boardSerial).toMatch(/^[A-Z0-9]{12}$/);
        expect(fp.smbios.chassisSerial).toMatch(/^[A-Z0-9]{12}$/);
        allSerials.add(fp.smbios.systemSerial);
        allSerials.add(fp.smbios.boardSerial);
        allSerials.add(fp.smbios.chassisSerial);

        expect(fp.guestUsers.workspaceUser).toMatch(/^[a-z]+\d{2}$/);
        expect(fp.guestUsers.browserUser).toMatch(/^[a-z]+\d{2}$/);
        expect(fp.guestUsers.workspaceUser).not.toBe(fp.guestUsers.browserUser);
        expect(RESERVED_GUEST_USERS.has(fp.guestUsers.workspaceUser)).toBe(false);
        expect(RESERVED_GUEST_USERS.has(fp.guestUsers.browserUser)).toBe(false);
        expect(fp.guestUsers.workspaceHome).toBe(`/home/${fp.guestUsers.workspaceUser}`);
        expect(fp.guestUsers.browserHome).toBe(`/home/${fp.guestUsers.browserUser}`);

        const matchedAudio = audioMap.get(`${fp.audioDevice.vendor}::${fp.audioDevice.model}`);
        expect(matchedAudio).toBeDefined();
        expect(fp.audioDevice.sinkName).toMatch(
          new RegExp(`^${matchedAudio?.sinkPrefix}_[a-z0-9]{4}$`),
        );

        expect(fp.browserPolicy.extensionId).toMatch(/^[a-p]{32}$/);
        extensionIds.add(fp.browserPolicy.extensionId);
      }

      expect(machineIds.size).toBe(count);
      expect(hardwareUuids.size).toBe(count);
      expect(allMacs.size).toBe(count * 2);
      expect(allSerials.size).toBe(count * 3);
      expect(extensionIds.size).toBe(count);
    });

    it('respects explicit GenerateFingerprintOptions overrides and rejects invalid inputs', () => {
      const fixedNow = new Date('2026-05-01T12:30:00.000Z');
      const fp = generateFingerprint({
        hostname: 'T14G4-CUSTOM1',
        webgl: 'disabled',
        canvas: 'block-readback',
        graphicsBackend: 'angle-vulkan',
        screenWidth: 800,
        screenHeight: 600,
        now: fixedNow,
      });

      expect(fp.hostname).toBe('T14G4-CUSTOM1');
      expect(fp.browserPolicy.webgl).toBe('disabled');
      expect(fp.browserPolicy.canvas).toBe('block-readback');
      expect(fp.browserPolicy.graphicsBackend).toBe('angle-vulkan');
      expect(fp.display.screenWidth).toBe(800);
      expect(fp.display.screenHeight).toBe(600);
      expect(fp.display.windowWidth).toBe(800);
      expect(fp.display.windowHeight).toBe(600);
      expect(fp.createdAt).toBe('2026-05-01T12:30:00.000Z');
      expect(fp.rotatedAt).toBe('2026-05-01T12:30:00.000Z');

      const fp2400 = generateFingerprint({
        screenWidth: 3840,
        screenHeight: 2400,
      });
      expect(fp2400.display.screenWidth).toBe(3840);
      expect(fp2400.display.screenHeight).toBe(2400);
      expect(fp2400.display.windowHeight).toBeLessThanOrEqual(2400);

      const fpHeightOnly2400 = generateFingerprint({
        screenHeight: 2400,
      });
      expect(fpHeightOnly2400.display.screenHeight).toBe(2400);
      expect(fpHeightOnly2400.display.screenWidth).toBe(3840);

      expect(() => generateFingerprint({ hostname: 'claude-host' })).toThrow();
      expect(() => generateFingerprint({ hostname: 'docker-worker1' })).toThrow();
      expect(() => generateFingerprint({ hostname: 'THIS-HOSTNAME-IS-TOO-LONG' })).toThrow();
      expect(() => generateFingerprint({ screenWidth: 640, screenHeight: 480 })).toThrow();
      expect(() => generateFingerprint({ screenWidth: 3840, screenHeight: 2401 })).toThrow();
    });

    it('aligns SMBIOS hardware category and exact model when explicit hostname is provided', () => {
      const catalogByVendorModel = new Map(
        HARDWARE_CATALOG.map((entry) => [`${entry.vendor}::${entry.model}`, entry]),
      );

      // 1. LAPTOP-* (uppercase & lowercase) strictly selects laptop catalog entries
      for (let i = 0; i < 60; i += 1) {
        const host = i % 2 === 0 ? 'LAPTOP-ABC1234' : 'laptop-7q9m2k1';
        const hw = selectCoherentHardwareForExplicitHostname(host);
        expect(hw.category).toBe('laptop');

        const fp = generateFingerprint({ hostname: host });
        const matched = catalogByVendorModel.get(`${fp.smbios.vendor}::${fp.smbios.productModel}`);
        expect(matched?.category).toBe('laptop');
      }

      // 2. DESKTOP-* (uppercase & lowercase) strictly selects desktop catalog entries
      for (let i = 0; i < 60; i += 1) {
        const host = i % 2 === 0 ? 'DESKTOP-XYZ9876' : 'desktop-4n8k2p9';
        const hw = selectCoherentHardwareForExplicitHostname(host);
        expect(hw.category).toBe('desktop');

        const fp = generateFingerprint({ hostname: host });
        const matched = catalogByVendorModel.get(`${fp.smbios.vendor}::${fp.smbios.productModel}`);
        expect(matched?.category).toBe('desktop');
      }

      // 3. Every catalog <SHORTCODE>-* (upper & lower) selects its exact vendor + model
      for (const entry of HARDWARE_CATALOG) {
        const upperHost = `${entry.shortCode}-A1B2C3`.toUpperCase();
        const lowerHost = `${entry.shortCode}-a1b2c3`.toLowerCase();

        expect(selectCoherentHardwareForExplicitHostname(upperHost)).toEqual(entry);
        expect(selectCoherentHardwareForExplicitHostname(lowerHost)).toEqual(entry);

        const fp = generateFingerprint({ hostname: upperHost });
        expect(fp.smbios.vendor).toBe(entry.vendor);
        expect(fp.smbios.productModel).toBe(entry.model);
      }

      // 4. Shortcode aliases X1C11-* and X1C12-* align with ThinkPad X1 Carbon Gen 11 / Gen 12
      const x1c11Fp = generateFingerprint({ hostname: 'X1C11-CUSTOM1' });
      expect(x1c11Fp.smbios.vendor).toBe('Lenovo');
      expect(x1c11Fp.smbios.productModel).toBe('ThinkPad X1 Carbon Gen 11');

      const x1c12Fp = generateFingerprint({ hostname: 'x1c12-custom2' });
      expect(x1c12Fp.smbios.vendor).toBe('Lenovo');
      expect(x1c12Fp.smbios.productModel).toBe('ThinkPad X1 Carbon Gen 12');

      // 5. Arbitrary non-matching custom hostnames fall back cleanly to HARDWARE_CATALOG
      for (const customHost of ['DEVBOX-ALPHA01', 'WORKNODE99']) {
        const hw = selectCoherentHardwareForExplicitHostname(customHost);
        expect(HARDWARE_CATALOG).toContainEqual(hw);
        const fp = generateFingerprint({ hostname: customHost });
        expect(
          catalogByVendorModel.has(`${fp.smbios.vendor}::${fp.smbios.productModel}`),
        ).toBe(true);
      }
    });

    it('guarantees fleet-wide zero collision when passing existingFingerprints via 2nd argument or options', () => {
      const fleet: FingerprintIdentity[] = [];
      for (let i = 0; i < 120; i += 1) {
        const next =
          i % 2 === 0
            ? generateFingerprint(undefined, fleet)
            : generateFingerprint({ existingFingerprints: fleet });
        fleet.push(next);
      }

      expect(new Set(fleet.map((f) => f.hostname.toLowerCase())).size).toBe(fleet.length);
      expect(new Set(fleet.map((f) => f.machineId)).size).toBe(fleet.length);
      expect(new Set(fleet.map((f) => f.hardwareUuid.toLowerCase())).size).toBe(fleet.length);
      expect(new Set(fleet.flatMap((f) => [f.macAddress, f.gatewayMacAddress])).size).toBe(
        fleet.length * 2,
      );
      expect(
        new Set(
          fleet.flatMap((f) => [
            f.smbios.systemSerial,
            f.smbios.boardSerial,
            f.smbios.chassisSerial,
          ]),
        ).size,
      ).toBe(fleet.length * 3);
      expect(
        new Set(fleet.flatMap((f) => [f.guestUsers.workspaceUser, f.guestUsers.browserUser])).size,
      ).toBe(fleet.length * 2);
      expect(new Set(fleet.map((f) => f.audioDevice.sinkName)).size).toBe(fleet.length);
      expect(
        new Set(
          fleet.map((f) => f.audioDevice.sinkName.slice(f.audioDevice.sinkName.lastIndexOf('_') + 1)),
        ).size,
      ).toBe(fleet.length);
      expect(new Set(fleet.map((f) => f.browserPolicy.extensionId)).size).toBe(fleet.length);

      // Explicit colliding hostname override must fail closed
      expect(() =>
        generateFingerprint({ hostname: fleet[0]!.hostname.toLowerCase() }, fleet),
      ).toThrow(/collides/i);

      // Deterministically force first-choice RNG collisions on machineId, hardwareUuid, MAC, SMBIOS serial, audio suffix, and guestUsers
      const seedFp = fleet[0]!;
      const seedSuffix = seedFp.audioDevice.sinkName.slice(
        seedFp.audioDevice.sinkName.lastIndexOf('_') + 1,
      );
      const macBytes = Buffer.from(
        seedFp.macAddress.split(':').map((h) => Number.parseInt(h, 16)),
      );

      let hexCall = 0;
      const realHex = randomMod.randomHexLower;
      const hexSpy = vi.spyOn(randomMod, 'randomHexLower').mockImplementation((len) => {
        hexCall += 1;
        if (hexCall === 1) return seedFp.machineId;
        return realHex(len);
      });

      let uuidCall = 0;
      const realUuid = randomMod.randomUuidV4;
      const uuidSpy = vi.spyOn(randomMod, 'randomUuidV4').mockImplementation(() => {
        uuidCall += 1;
        if (uuidCall === 1) return seedFp.hardwareUuid;
        return realUuid();
      });

      let rawBytesCall = 0;
      const realRawBytes = randomMod.randomRawBytes;
      const rawBytesSpy = vi.spyOn(randomMod, 'randomRawBytes').mockImplementation((n) => {
        rawBytesCall += 1;
        if (rawBytesCall === 1 && n === 6) return Buffer.from(macBytes);
        return realRawBytes(n);
      });

      let sawSerialCollision = false;
      let sawAudioSuffixCollision = false;
      const realStr = randomMod.randomStringFromAlphabet;
      const strSpy = vi
        .spyOn(randomMod, 'randomStringFromAlphabet')
        .mockImplementation((length, alphabet) => {
          if (length === 12 && !sawSerialCollision) {
            sawSerialCollision = true;
            return seedFp.smbios.systemSerial;
          }
          if (length === 4 && alphabet === randomMod.LOWER_ALPHANUM && !sawAudioSuffixCollision) {
            sawAudioSuffixCollision = true;
            return seedSuffix;
          }
          return realStr(length, alphabet);
        });

      try {
        const collisionResolved = generateFingerprint(undefined, [seedFp]);
        expect(collisionResolved.machineId).not.toBe(seedFp.machineId);
        expect(collisionResolved.hardwareUuid).not.toBe(seedFp.hardwareUuid);
        expect(collisionResolved.macAddress).not.toBe(seedFp.macAddress);
        expect(collisionResolved.gatewayMacAddress).not.toBe(seedFp.macAddress);
        expect(collisionResolved.smbios.systemSerial).not.toBe(seedFp.smbios.systemSerial);
        const resolvedSuffix = collisionResolved.audioDevice.sinkName.slice(
          collisionResolved.audioDevice.sinkName.lastIndexOf('_') + 1,
        );
        expect(resolvedSuffix).not.toBe(seedSuffix);
      } finally {
        hexSpy.mockRestore();
        uuidSpy.mockRestore();
        rawBytesSpy.mockRestore();
        strSpy.mockRestore();
      }
    });
  });

  describe('identity rotation (quick vs full)', () => {
    it('quick rotation preserves guestUsers, createdAt, and graphics policies while rotating hardware IDs', () => {
      const createdTime = new Date('2026-01-10T08:00:00.000Z');
      const rotatedTime = new Date('2026-02-15T16:45:00.000Z');

      const original = generateFingerprint({
        webgl: 'disabled',
        canvas: 'block-readback',
        graphicsBackend: 'swiftshader',
        now: createdTime,
      });

      const rotated = rotateFingerprintIdentity(original, 'quick', rotatedTime);
      expect(() => FingerprintIdentitySchema.parse(rotated)).not.toThrow();

      // Preserved invariants
      expect(rotated.guestUsers).toEqual(original.guestUsers);
      expect(rotated.createdAt).toBe(original.createdAt);
      expect(rotated.rotatedAt).toBe(rotatedTime.toISOString());
      expect(rotated.browserPolicy.webgl).toBe('disabled');
      expect(rotated.browserPolicy.canvas).toBe('block-readback');
      expect(rotated.browserPolicy.graphicsBackend).toBe('swiftshader');

      // Rotated fields
      expect(rotated.hostname).not.toBe(original.hostname);
      expect(rotated.machineId).not.toBe(original.machineId);
      expect(rotated.hardwareUuid).not.toBe(original.hardwareUuid);
      expect(rotated.macAddress).not.toBe(original.macAddress);
      expect(rotated.gatewayMacAddress).not.toBe(original.gatewayMacAddress);
      expect(rotated.smbios.systemSerial).not.toBe(original.smbios.systemSerial);
      expect(rotated.smbios.boardSerial).not.toBe(original.smbios.boardSerial);
      expect(rotated.smbios.chassisSerial).not.toBe(original.smbios.chassisSerial);
      expect(rotated.audioDevice.sinkName).not.toBe(original.audioDevice.sinkName);
      expect(
        rotated.display.screenWidth !== original.display.screenWidth ||
          rotated.display.screenHeight !== original.display.screenHeight,
      ).toBe(true);
      expect(rotated.browserPolicy.extensionName).not.toBe(original.browserPolicy.extensionName);
      expect(rotated.browserPolicy.extensionId).not.toBe(original.browserPolicy.extensionId);
    });

    it('full rotation generates brand new guestUsers while preserving graphics policies', () => {
      const createdTime = new Date('2026-01-10T08:00:00.000Z');
      const rotatedTime = new Date('2026-03-20T09:15:00.000Z');

      const original = generateFingerprint({
        webgl: 'disabled',
        canvas: 'block-readback',
        graphicsBackend: 'angle-opengl',
        now: createdTime,
      });

      const rotated = rotateFingerprintIdentity(original, 'full', rotatedTime);
      expect(() => FingerprintIdentitySchema.parse(rotated)).not.toThrow();

      expect(rotated.browserPolicy.webgl).toBe('disabled');
      expect(rotated.browserPolicy.canvas).toBe('block-readback');
      expect(rotated.browserPolicy.graphicsBackend).toBe('angle-opengl');

      expect(rotated.guestUsers.workspaceUser).not.toBe(original.guestUsers.workspaceUser);
      expect(rotated.guestUsers.workspaceUser).not.toBe(original.guestUsers.browserUser);
      expect(rotated.guestUsers.browserUser).not.toBe(original.guestUsers.browserUser);
      expect(rotated.guestUsers.browserUser).not.toBe(original.guestUsers.workspaceUser);

      expect(rotated.hostname).not.toBe(original.hostname);
      expect(rotated.machineId).not.toBe(original.machineId);
      expect(rotated.hardwareUuid).not.toBe(original.hardwareUuid);
      expect(rotated.macAddress).not.toBe(original.macAddress);
      expect(rotated.gatewayMacAddress).not.toBe(original.gatewayMacAddress);
      expect(rotated.rotatedAt).toBe(rotatedTime.toISOString());
    });
  });

  describe('non-correlated profile cloning', () => {
    it('keeps display resolution and browser graphics policies while regenerating all correlation vectors', () => {
      const source = generateFingerprint({
        webgl: 'disabled',
        canvas: 'block-readback',
        graphicsBackend: 'angle-vulkan',
        screenWidth: 2560,
        screenHeight: 1600,
        now: new Date('2026-01-01T00:00:00.000Z'),
      });

      const cloneTime = new Date('2026-04-01T10:00:00.000Z');
      const cloneA = cloneFingerprintIdentity(source, cloneTime);
      const cloneB = cloneFingerprintIdentity(source, cloneTime);

      for (const clone of [cloneA, cloneB]) {
        expect(() => FingerprintIdentitySchema.parse(clone)).not.toThrow();
        expect(clone.browserPolicy.webgl).toBe(source.browserPolicy.webgl);
        expect(clone.browserPolicy.canvas).toBe(source.browserPolicy.canvas);
        expect(clone.browserPolicy.graphicsBackend).toBe(source.browserPolicy.graphicsBackend);
        expect(clone.display.screenWidth).toBe(2560);
        expect(clone.display.screenHeight).toBe(1600);
        expect(clone.display.pixelRatio).toBe(source.display.pixelRatio);
        expect(clone.createdAt).toBe(cloneTime.toISOString());
      }

      const profiles = [source, cloneA, cloneB];
      expect(new Set(profiles.map((p) => p.hostname)).size).toBe(3);
      expect(new Set(profiles.map((p) => p.machineId)).size).toBe(3);
      expect(new Set(profiles.map((p) => p.hardwareUuid)).size).toBe(3);
      expect(new Set(profiles.flatMap((p) => [p.macAddress, p.gatewayMacAddress])).size).toBe(6);
      expect(
        new Set(
          profiles.flatMap((p) => [
            p.smbios.systemSerial,
            p.smbios.boardSerial,
            p.smbios.chassisSerial,
          ]),
        ).size,
      ).toBe(9);
      expect(new Set(profiles.map((p) => p.guestUsers.workspaceUser)).size).toBe(3);
      expect(new Set(profiles.map((p) => p.guestUsers.browserUser)).size).toBe(3);
      expect(new Set(profiles.map((p) => p.audioDevice.sinkName)).size).toBe(3);
      expect(new Set(profiles.map((p) => p.browserPolicy.extensionId)).size).toBe(3);
    });

    it('preserves customConfigured: true and exact 1x/2x scale across generateFingerprintIdentity and cloneFingerprintIdentity', () => {
      const autoFp = generateFingerprintIdentity();
      expect(autoFp.display.customConfigured).toBeUndefined();

      const customQhd1x = generateFingerprintIdentity({
        screenWidth: 2560,
        screenHeight: 1440,
        pixelRatio: 1,
      });
      expect(customQhd1x.display.screenWidth).toBe(2560);
      expect(customQhd1x.display.screenHeight).toBe(1440);
      expect(customQhd1x.display.pixelRatio).toBe(1);
      expect(customQhd1x.display.customConfigured).toBe(true);

      const clonedCustom = cloneFingerprintIdentity(customQhd1x);
      expect(clonedCustom.display.screenWidth).toBe(2560);
      expect(clonedCustom.display.screenHeight).toBe(1440);
      expect(clonedCustom.display.pixelRatio).toBe(1);
      expect(clonedCustom.display.customConfigured).toBe(true);

      const clonedAuto = cloneFingerprintIdentity(autoFp);
      expect(clonedAuto.display.customConfigured).toBeUndefined();

      const explicitNonCustom = generateFingerprint({
        screenWidth: 2560,
        screenHeight: 1440,
        pixelRatio: 2,
        customDisplay: false,
      });
      expect(explicitNonCustom.display.customConfigured).toBeUndefined();
    });
  });

  describe('Chromium fingerprint flag builder', () => {
    it('returns deterministic flags for native defaults and WebRTC leak guards', () => {
      const fp = generateFingerprint({
        webgl: 'native',
        canvas: 'native',
        graphicsBackend: 'auto',
      });
      const geo = { tz: 'America/Los_Angeles', browserLang: 'en-US' };

      const firstArgs = buildChromiumFingerprintArgs(fp, geo);
      const secondArgs = buildChromiumFingerprintArgs(fp, geo);
      expect(firstArgs).toEqual(secondArgs);

      expect(firstArgs).toContain(`--user-data-dir=${fp.guestUsers.browserHome}/.config/chromium`);
      expect(firstArgs).toContain('--lang=en-US');
      expect(firstArgs).toContain(
        `--window-size=${fp.display.windowWidth},${fp.display.windowHeight}`,
      );
      expect(firstArgs).toContain(`--force-device-scale-factor=${fp.display.pixelRatio}`);
      expect(firstArgs).toContain('--force-webrtc-ip-handling-policy=disable_non_proxied_udp');
      expect(firstArgs).toContain('--enforce-webrtc-ip-permission-check');
      expect(firstArgs).toContain('--disable-quic');
      expect(firstArgs.filter((a) => a === '--disable-quic')).toHaveLength(1);
      expect(new Set(firstArgs).size).toBe(firstArgs.length);
      expect(firstArgs).not.toContain('--disable-ipv6');
      expect(firstArgs).toContain('--no-first-run');
      expect(firstArgs).toContain('--no-default-browser-check');
      expect(firstArgs).toContain('--disable-background-networking');
      expect(firstArgs).toContain('--disable-sync');

      expect(firstArgs).not.toContain('--disable-3d-apis');
      expect(firstArgs).not.toContain('--disable-webgl');
      expect(firstArgs).not.toContain('--disable-reading-from-canvas');
      expect(firstArgs.some((a) => a.startsWith('--use-gl='))).toBe(false);
      expect(firstArgs.some((a) => a.startsWith('--use-angle='))).toBe(false);
    });

    it('emits WebGL, Canvas, and ANGLE/SwiftShader flags per policy', () => {
      const geo = { tz: 'Europe/London', browserLang: 'en-GB' };

      const glArgs = buildChromiumFingerprintArgs(
        generateFingerprint({
          webgl: 'disabled',
          canvas: 'block-readback',
          graphicsBackend: 'angle-opengl',
        }),
        geo,
      );
      expect(glArgs).toContain('--lang=en-GB');
      expect(glArgs).toContain('--disable-3d-apis');
      expect(glArgs).toContain('--disable-webgl');
      expect(glArgs).toContain('--disable-reading-from-canvas');
      expect(glArgs).toContain('--use-gl=angle');
      expect(glArgs).toContain('--use-angle=gl');

      const vulkanArgs = buildChromiumFingerprintArgs(
        generateFingerprint({ graphicsBackend: 'angle-vulkan' }),
        geo,
      );
      expect(vulkanArgs).toContain('--use-gl=angle');
      expect(vulkanArgs).toContain('--use-angle=vulkan');

      const swiftArgs = buildChromiumFingerprintArgs(
        generateFingerprint({ graphicsBackend: 'swiftshader' }),
        geo,
      );
      expect(swiftArgs).toContain('--use-gl=angle');
      expect(swiftArgs).toContain('--use-angle=swiftshader');
    });

    it('fails closed when geo tz or browserLang is blank', () => {
      const fp = generateFingerprint();
      expect(() => buildChromiumFingerprintArgs(fp, { tz: '   ', browserLang: 'en-US' })).toThrow();
      expect(() =>
        buildChromiumFingerprintArgs(fp, { tz: 'America/New_York', browserLang: '' }),
      ).toThrow();
    });
  });

  describe('osPersona lifecycle support', () => {
    it('supports osPersona across generateFingerprintIdentity, cloneFingerprintIdentity, and rotateFingerprintIdentity', () => {
      const defaultFp = generateFingerprintIdentity();
      expect(defaultFp.osPersona).toBeUndefined();

      for (const persona of ['macos', 'windows', 'linux'] as const) {
        const created = generateFingerprintIdentity({ osPersona: persona });
        expect(created.osPersona).toBe(persona);
        expect(() => FingerprintIdentitySchema.parse(created)).not.toThrow();

        const clonedSame = cloneFingerprintIdentity(created);
        expect(clonedSame.osPersona).toBe(persona);

        const quickRotated = rotateFingerprintIdentity(created, 'quick');
        expect(quickRotated.osPersona).toBe(persona);

        const fullRotated = rotateFingerprintIdentity(created, 'full');
        expect(fullRotated.osPersona).toBe(persona);
      }

      const macFp = generateFingerprintIdentity({ osPersona: 'macos' });
      const clonedWin = cloneFingerprintIdentity(macFp, undefined, undefined, {
        osPersona: 'windows',
      });
      expect(clonedWin.osPersona).toBe('windows');

      const rotatedLinux = rotateFingerprintIdentity(macFp, 'quick', undefined, undefined, {
        osPersona: 'linux',
      });
      expect(rotatedLinux.osPersona).toBe('linux');

      expect(() =>
        generateFingerprintIdentity({ osPersona: 'freebsd' as unknown as OsPersona }),
      ).toThrow();
    });
  });

  describe('HardwareGpuTuple & OS font catalogs', () => {
    it('covers realistic macOS, Windows, and Linux GPU capability tuples with coherent codec & texture rules', () => {
      expect(HARDWARE_GPU_TUPLES).toHaveLength(11);

      const expectedRenderersByPersona: Record<OsPersona, string[]> = {
        macos: ['Apple M1', 'Apple M2 Pro', 'Apple M3', 'Apple M4'],
        windows: [
          'NVIDIA GeForce RTX 3060',
          'NVIDIA GeForce RTX 4060',
          'Intel(R) Iris(R) Xe Graphics',
          'AMD Radeon RX 7600',
        ],
        linux: [
          'Mesa Intel(R) UHD Graphics 770 (ADL-S GT1)',
          'AMD Radeon RX 6600 (radeonsi, navi23, LLVM 17.0.6)',
          'Mesa llvmpipe (LLVM 17.0.6, 256 bits)',
        ],
      };

      const requiredParamConstants = [
        0x8d57, 0x0d33, 0x851c, 0x84e8, 0x8a30, 0x8dfd, 0x8869, 0x8872, 0x8b4c, 0x8cdf, 0x8824,
        0x846e, 0x846d,
      ] as const;

      for (const persona of ['macos', 'windows', 'linux'] as const) {
        const personaTuples = HARDWARE_GPU_TUPLES.filter((t) => t.osPersona === persona);
        expect(personaTuples).toHaveLength(expectedRenderersByPersona[persona].length);

        for (const expectedSubstring of expectedRenderersByPersona[persona]) {
          expect(personaTuples.some((t) => t.webglRenderer.includes(expectedSubstring))).toBe(true);
        }
      }

      for (const tuple of HARDWARE_GPU_TUPLES) {
        for (const param of requiredParamConstants) {
          expect(tuple.webglParameters[param]).toBeDefined();
        }
        expect(Array.isArray(tuple.webglParameters[0x846e])).toBe(true);
        expect(Array.isArray(tuple.webglParameters[0x846d])).toBe(true);
        expect(tuple.webgpuSubgroupMinSize).toBeLessThanOrEqual(tuple.webgpuSubgroupMaxSize);
        expect(tuple.webgpuLimits.maxTextureDimension2D).toBeGreaterThanOrEqual(8192);
        expect(tuple.webgpuLimits.maxBufferSize).toBeGreaterThan(0);

        if (tuple.osPersona === 'macos') {
          expect(tuple.webglExtensions).toContain('WEBGL_compressed_texture_astc');
          expect(tuple.webgpuFeatures).toContain('texture-compression-astc');
        } else {
          expect(tuple.webglExtensions).toContain('WEBGL_compressed_texture_s3tc');
          expect(tuple.webglExtensions).not.toContain('WEBGL_compressed_texture_astc');
          expect(tuple.webgpuFeatures).toContain('texture-compression-bc');
          expect(tuple.webgpuFeatures).not.toContain('texture-compression-astc');
        }
      }

      // Critical Apple Silicon & Desktop AV1 hardware decode parity invariants
      const m1 = HARDWARE_GPU_TUPLES.find((t) => t.id === 'macos-apple-m1')!;
      const m2Pro = HARDWARE_GPU_TUPLES.find((t) => t.id === 'macos-apple-m2-pro')!;
      const m3 = HARDWARE_GPU_TUPLES.find((t) => t.id === 'macos-apple-m3')!;
      const m4 = HARDWARE_GPU_TUPLES.find((t) => t.id === 'macos-apple-m4')!;
      const rtx4060 = HARDWARE_GPU_TUPLES.find((t) => t.id === 'windows-nvidia-rtx-4060')!;
      const rx7600 = HARDWARE_GPU_TUPLES.find((t) => t.id === 'windows-amd-rx-7600')!;
      const llvmpipe = HARDWARE_GPU_TUPLES.find((t) => t.id === 'linux-mesa-llvmpipe')!;

      expect(m1.mediaCodecs.hardwareAv1Decode).toBe(false);
      expect(m2Pro.mediaCodecs.hardwareAv1Decode).toBe(false);
      expect(m3.mediaCodecs.hardwareAv1Decode).toBe(true);
      expect(m4.mediaCodecs.hardwareAv1Decode).toBe(true);
      expect(rtx4060.mediaCodecs.hardwareAv1Decode).toBe(true);
      expect(rx7600.mediaCodecs.hardwareAv1Decode).toBe(true);
      expect(llvmpipe.mediaCodecs).toEqual({
        hardwareAv1Decode: false,
        hardwareHevcDecode: false,
        hardwareVp9Decode: false,
        hardwareH264Encode: false,
      });
    });

    it('deterministically selects GPU tuples and persona font allowlists without Math.random', () => {
      const spy = vi.spyOn(Math, 'random');
      try {
        const seenMacTuples = new Set<string>();
        for (let i = 0; i < 64; i += 1) {
          const machineId = i.toString(16).padStart(32, 'a');
          const tupleA = selectDeterministicHardwareGpuTuple(machineId, 'macos');
          const tupleB = selectDeterministicHardwareGpuTuple(machineId, 'macos');
          expect(tupleA).toEqual(tupleB);
          seenMacTuples.add(tupleA.id);

          const fontsA = selectDeterministicFontAllowlist(machineId, 'macos');
          const fontsB = selectDeterministicFontAllowlist(machineId, 'macos');
          expect(fontsA).toEqual(fontsB);
          expect(fontsA).toContain('SF Pro');
          expect(fontsA).toContain('Helvetica Neue');
          expect(fontsA).not.toContain('JetBrains Mono');

          const optionalIncluded = fontsA.filter((f) => COMMON_OPTIONAL_FONTS_POOL.includes(f));
          expect(optionalIncluded.length).toBeGreaterThanOrEqual(3);
          expect(optionalIncluded.length).toBeLessThanOrEqual(8);
        }
        expect(seenMacTuples.size).toBe(4);
        expect(OS_STANDARD_FONTS_BY_PERSONA.windows).toContain('Segoe UI');
        expect(OS_STANDARD_FONTS_BY_PERSONA.linux).toContain('DejaVu Sans');
        expect(spy).not.toHaveBeenCalled();
      } finally {
        spy.mockRestore();
      }
    });
  });

  describe('buildDeepHardwareParityScript VM realm execution', () => {
    function findMachineIdForTupleId(targetId: string, persona: OsPersona): string {
      for (let i = 0; i < 512; i += 1) {
        const candidate = `seed-${i.toString(16).padStart(8, '0')}`;
        if (selectDeterministicHardwareGpuTuple(candidate, persona).id === targetId) {
          return candidate;
        }
      }
      throw new Error(`Unable to locate machineId for tuple ${targetId}`);
    }

    function createMockWindowRealm() {
      const sandboxSource = `
        globalThis.window = globalThis;

        class FontFaceSet {
          constructor(hostInstalled) {
            this._hostInstalled = new Set(hostInstalled);
            this._faces = new Set();
          }
          add(face) {
            this._faces.add(face);
            return this;
          }
          delete(face) {
            return this._faces.delete(face);
          }
          clear() {
            this._faces.clear();
          }
          forEach(cb, thisArg) {
            this._faces.forEach((f) => cb.call(thisArg, f, f, this));
          }
          check(font) {
            if (typeof font !== 'string' || !font.trim()) {
              throw new SyntaxError('Invalid font syntax');
            }
            return true;
          }
        }

        class CanvasRenderingContext2D {
          constructor() {
            this.font = '16px sans-serif';
          }
          measureText(text) {
            const len = String(text).length;
            return {
              width: len * 8,
              actualBoundingBoxAscent: len > 0 ? 12 : 0,
              actualBoundingBoxDescent: len > 0 ? 3 : 0,
            };
          }
        }

        class OffscreenCanvasRenderingContext2D extends CanvasRenderingContext2D {}

        class DOMRect {
          constructor(x = 0, y = 0, width = 0, height = 0) {
            this.x = x;
            this.y = y;
            this.width = width;
            this.height = height;
          }
          get left() { return Math.min(this.x, this.x + this.width); }
          get top() { return Math.min(this.y, this.y + this.height); }
          get right() { return Math.max(this.x, this.x + this.width); }
          get bottom() { return Math.max(this.y, this.y + this.height); }
        }

        class DOMRectList {}

        class Element {
          constructor(tagName, rect, clientRects) {
            this.tagName = tagName;
            this.className = 'prose-node';
            this.childNodes = [1, 2];
            this._rect = rect;
            this._clientRects = clientRects || [rect];
          }
          getBoundingClientRect() {
            return this._rect;
          }
          getClientRects() {
            const list = Object.create(DOMRectList.prototype);
            this._clientRects.forEach((r, idx) => { list[idx] = r; });
            list.length = this._clientRects.length;
            list.item = (i) => this._clientRects[i] || null;
            return list;
          }
        }

        class Range {
          constructor(rect, clientRects, startOffset = 0, endOffset = 5) {
            this._rect = rect;
            this._clientRects = clientRects || [rect];
            this.startOffset = startOffset;
            this.endOffset = endOffset;
            this.startContainer = { nodeName: '#text' };
          }
          getBoundingClientRect() {
            return this._rect;
          }
          getClientRects() {
            return this._clientRects;
          }
        }

        class WebGLRenderingContext {
          getParameter(pname) {
            if (pname === 0x1f02) return 'WebGL 1.0';
            return null;
          }
          getSupportedExtensions() {
            return [
              'OES_texture_float',
              'WEBGL_compressed_texture_astc',
              'WEBGL_compressed_texture_s3tc',
              'WEBGL_debug_renderer_info',
              'MOZ_FAKE_HOST_LEAK_EXT',
            ];
          }
          getExtension(name) {
            if (name === 'MOZ_FAKE_HOST_LEAK_EXT') return { leaked: true };
            return null;
          }
        }

        class WebGL2RenderingContext extends WebGLRenderingContext {}

        class GPUSupportedFeatures {}
        class GPUSupportedLimits {}
        class GPUAdapterInfo {}

        class GPUAdapter {
          get features() {
            return new Set(['depth-clip-control']);
          }
          get limits() {
            return {
              maxTextureDimension2D: 8192,
              maxBufferSize: 268435456,
              maxStorageBufferBindingSize: 134217728,
              maxComputeInvocationsPerWorkgroup: 256,
              maxComputeWorkgroupSizeX: 256,
              maxBindGroups: 4,
            };
          }
          get info() {
            return {
              vendor: 'host-leak-vendor',
              architecture: 'host-leak-arch',
              device: '',
              description: '',
              subgroupMinSize: 16,
              subgroupMaxSize: 16,
            };
          }
        }

        class GPUDevice {
          get features() {
            return new Set();
          }
          get limits() {
            return {
              maxTextureDimension2D: 8192,
              maxBufferSize: 268435456,
              maxStorageBufferBindingSize: 134217728,
              maxComputeInvocationsPerWorkgroup: 256,
              maxComputeWorkgroupSizeX: 256,
              maxBindGroups: 4,
            };
          }
        }

        class VideoDecoder {
          static isConfigSupported(config) {
            return Promise.resolve({
              supported: true,
              config: { ...config },
            });
          }
        }

        class VideoEncoder {
          static isConfigSupported(config) {
            return Promise.resolve({
              supported: true,
              config: { ...config },
            });
          }
        }

        class MediaCapabilities {
          decodingInfo(configuration) {
            return Promise.resolve({
              supported: true,
              smooth: true,
              powerEfficient: true,
              configuration,
            });
          }
          encodingInfo(configuration) {
            return Promise.resolve({
              supported: true,
              smooth: true,
              powerEfficient: true,
              configuration,
            });
          }
        }

        globalThis.FontFaceSet = FontFaceSet;
        globalThis.CanvasRenderingContext2D = CanvasRenderingContext2D;
        globalThis.OffscreenCanvasRenderingContext2D = OffscreenCanvasRenderingContext2D;
        globalThis.DOMRect = DOMRect;
        globalThis.DOMRectList = DOMRectList;
        globalThis.Element = Element;
        globalThis.Range = Range;
        globalThis.WebGLRenderingContext = WebGLRenderingContext;
        globalThis.WebGL2RenderingContext = WebGL2RenderingContext;
        globalThis.GPUSupportedFeatures = GPUSupportedFeatures;
        globalThis.GPUSupportedLimits = GPUSupportedLimits;
        globalThis.GPUAdapterInfo = GPUAdapterInfo;
        globalThis.GPUAdapter = GPUAdapter;
        globalThis.GPUDevice = GPUDevice;
        globalThis.VideoDecoder = VideoDecoder;
        globalThis.VideoEncoder = VideoEncoder;
        globalThis.MediaCapabilities = MediaCapabilities;
        globalThis.document = {
          fonts: new FontFaceSet(['Helvetica Neue', 'JetBrains Mono', 'Adobe Clean']),
        };
        globalThis.navigator = {
          mediaCapabilities: new MediaCapabilities(),
        };
        globalThis.queryLocalFonts = () => Promise.resolve([{ family: 'JetBrains Mono' }]);
      `;

      const ctx = vm.createContext({ DOMException });
      vm.runInContext(sandboxSource, ctx);
      return ctx;
    }

    it('masks Function.prototype.toString as [native code] and hides .prototype on hooked methods', () => {
      const m1MachineId = findMachineIdForTupleId('macos-apple-m1', 'macos');
      const script = buildDeepHardwareParityScript({
        machineId: m1MachineId,
        osPersona: 'macos',
        webglPolicy: 'native',
        canvasPolicy: 'native',
      });

      const ctx = createMockWindowRealm();
      vm.runInContext(script, ctx);

      const checks = vm.runInContext(
        `({
          fnToString: Function.prototype.toString.toString(),
          checkStr: Function.prototype.toString.call(FontFaceSet.prototype.check),
          measureStr: CanvasRenderingContext2D.prototype.measureText.toString(),
          rectStr: Element.prototype.getBoundingClientRect.toString(),
          glParamStr: WebGL2RenderingContext.prototype.getParameter.toString(),
          videoDecStr: VideoDecoder.isConfigSupported.toString(),
          mcDecodeStr: MediaCapabilities.prototype.decodingInfo.toString(),
          gpuFeaturesGetterStr: Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'features').get.toString(),
          gpuLimitsGetterStr: Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'limits').get.toString(),
          queryLocalFontsStr: window.queryLocalFonts.toString(),
          hasPrototypeOnCheck: 'prototype' in FontFaceSet.prototype.check,
          hasPrototypeOnRect: 'prototype' in Element.prototype.getBoundingClientRect,
          hasPrototypeOnGl: 'prototype' in WebGL2RenderingContext.prototype.getParameter,
        })`,
        ctx,
      );

      expect(checks.fnToString).toBe('function toString() { [native code] }');
      expect(checks.checkStr).toBe('function check() { [native code] }');
      expect(checks.measureStr).toBe('function measureText() { [native code] }');
      expect(checks.rectStr).toBe('function getBoundingClientRect() { [native code] }');
      expect(checks.glParamStr).toBe('function getParameter() { [native code] }');
      expect(checks.videoDecStr).toBe('function isConfigSupported() { [native code] }');
      expect(checks.mcDecodeStr).toBe('function decodingInfo() { [native code] }');
      expect(checks.gpuFeaturesGetterStr).toBe('function get features() { [native code] }');
      expect(checks.gpuLimitsGetterStr).toBe('function get limits() { [native code] }');
      expect(checks.queryLocalFontsStr).toBe('function queryLocalFonts() { [native code] }');
      expect(checks.hasPrototypeOnCheck).toBe(false);
      expect(checks.hasPrototypeOnRect).toBe(false);
      expect(checks.hasPrototypeOnGl).toBe(false);
    });

    it('enforces M1 AV1 hardware decode masking in WebCodecs & MediaCapabilities while preserving M3 AV1 hardware decode', async () => {
      const m1MachineId = findMachineIdForTupleId('macos-apple-m1', 'macos');
      const m3MachineId = findMachineIdForTupleId('macos-apple-m3', 'macos');

      const m1Ctx = createMockWindowRealm();
      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: m1MachineId,
          osPersona: 'macos',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        m1Ctx,
      );

      const m1Results = await vm.runInContext(
        `(async () => {
          const av1Hw = await VideoDecoder.isConfigSupported({
            codec: 'av01.0.04M.08',
            hardwareAcceleration: 'prefer-hardware',
          });
          const av1Sw = await VideoDecoder.isConfigSupported({
            codec: 'av01.0.04M.08',
            hardwareAcceleration: 'no-preference',
          });
          const hevcHw = await VideoDecoder.isConfigSupported({
            codec: 'hvc1.1.6.L93.B0',
            hardwareAcceleration: 'prefer-hardware',
          });
          const mcAv1 = await navigator.mediaCapabilities.decodingInfo({
            type: 'file',
            video: {
              contentType: 'video/mp4; codecs="av01.0.08M.08"',
              width: 1920,
              height: 1080,
              bitrate: 4000000,
              framerate: 60,
            },
          });
          const mcVp9 = await navigator.mediaCapabilities.decodingInfo({
            type: 'file',
            video: {
              contentType: 'video/webm; codecs="vp09.00.10.08"',
              width: 1920,
              height: 1080,
              bitrate: 4000000,
              framerate: 60,
            },
          });
          return { av1Hw, av1Sw, hevcHw, mcAv1, mcVp9 };
        })()`,
        m1Ctx,
      );

      expect(m1Results.av1Hw.supported).toBe(false);
      expect(m1Results.av1Sw.supported).toBe(true);
      expect(m1Results.hevcHw.supported).toBe(true);
      expect(m1Results.mcAv1.supported).toBe(true);
      expect(m1Results.mcAv1.powerEfficient).toBe(false);
      expect(m1Results.mcVp9.powerEfficient).toBe(true);

      const m3Ctx = createMockWindowRealm();
      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: m3MachineId,
          osPersona: 'macos',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        m3Ctx,
      );

      const m3Results = await vm.runInContext(
        `(async () => ({
          av1Hw: await VideoDecoder.isConfigSupported({
            codec: 'av01.0.04M.08',
            hardwareAcceleration: 'prefer-hardware',
          }),
          mcAv1: await navigator.mediaCapabilities.decodingInfo({
            type: 'file',
            video: {
              contentType: 'video/mp4; codecs="av01.0.08M.08"',
              width: 1920,
              height: 1080,
              bitrate: 4000000,
              framerate: 60,
            },
          }),
        }))()`,
        m3Ctx,
      );

      expect(m3Results.av1Hw.supported).toBe(true);
      expect(m3Results.mcAv1.powerEfficient).toBe(true);
    });

    it('perturbs non-zero TextMetrics & DOMRect within ±1e-4..±2.5e-3 px while strictly preserving zero-rects and right === x + width', () => {
      const ctxA = createMockWindowRealm();
      const ctxB = createMockWindowRealm();

      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: '11112222333344445555666677778888',
          osPersona: 'macos',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        ctxA,
      );
      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: '9999aaaabbbbccccddddeeeeffff0000',
          osPersona: 'macos',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        ctxB,
      );

      const sampleExpr = `(() => {
        const c2d = new CanvasRenderingContext2D();
        const tm1 = c2d.measureText('Claude Pro Workspace');
        const tm2 = c2d.measureText('Claude Pro Workspace');
        const tmEmpty = c2d.measureText('');

        const nonZeroEl = new Element('DIV', new DOMRect(12, 24, 320, 64));
        const r1 = nonZeroEl.getBoundingClientRect();
        const r2 = nonZeroEl.getBoundingClientRect();

        // Collapsed ProseMirror caret rect (width === 0) & hidden element (height === 0)
        const caretRange = new Range(
          new DOMRect(44, 88, 0, 20),
          [new DOMRect(44, 88, 0, 20), new DOMRect(44, 108, 120, 20)],
          3,
          3,
        );
        const caretRect = caretRange.getBoundingClientRect();
        const rangeRects = Array.from(caretRange.getClientRects());

        const hiddenEl = new Element('SPAN', new DOMRect(0, 0, 0, 0));
        const hiddenRect = hiddenEl.getBoundingClientRect();

        return {
          tmWidth1: tm1.width,
          tmWidth2: tm2.width,
          tmAscent: tm1.actualBoundingBoxAscent,
          tmDescent: tm1.actualBoundingBoxDescent,
          tmEmptyWidth: tmEmpty.width,
          r1: {
            x: r1.x,
            y: r1.y,
            width: r1.width,
            height: r1.height,
            left: r1.left,
            top: r1.top,
            right: r1.right,
            bottom: r1.bottom,
            rightExact: r1.right === r1.x + r1.width,
            bottomExact: r1.bottom === r1.y + r1.height,
            leftExact: r1.left === r1.x,
            topExact: r1.top === r1.y,
          },
          r2Width: r2.width,
          caretRect: { x: caretRect.x, y: caretRect.y, width: caretRect.width, height: caretRect.height },
          rangeFirstWidth: rangeRects[0].width,
          rangeSecondExact: rangeRects[1].right === rangeRects[1].x + rangeRects[1].width,
          rangeSecondDeltaW: Math.abs(rangeRects[1].width - 120),
          hiddenRect: { width: hiddenRect.width, height: hiddenRect.height },
        };
      })()`;

      const resA = vm.runInContext(sampleExpr, ctxA);
      const resB = vm.runInContext(sampleExpr, ctxB);

      // Deterministic within same profile, distinct across profiles
      expect(resA.tmWidth1).toBe(resA.tmWidth2);
      expect(resA.tmWidth1).not.toBe(resB.tmWidth1);
      expect(resA.tmEmptyWidth).toBe(0);

      const tmDelta = Math.abs(resA.tmWidth1 - 20 * 8);
      expect(tmDelta).toBeGreaterThanOrEqual(1e-4);
      expect(tmDelta).toBeLessThanOrEqual(2.5e-3);

      // Exact layout invariants on DOMRect
      expect(resA.r1.width).toBe(resA.r2Width);
      expect(resA.r1.width).not.toBe(resB.r1.width);
      expect(resA.r1.rightExact).toBe(true);
      expect(resA.r1.bottomExact).toBe(true);
      expect(resA.r1.leftExact).toBe(true);
      expect(resA.r1.topExact).toBe(true);
      expect(Math.abs(resA.r1.width - 320)).toBeGreaterThanOrEqual(1e-4);
      expect(Math.abs(resA.r1.width - 320)).toBeLessThanOrEqual(2.5e-3);

      // Strictly zero perturbation on 0-width / 0-height rects
      expect(resA.caretRect).toEqual({ x: 44, y: 88, width: 0, height: 20 });
      expect(resA.rangeFirstWidth).toBe(0);
      expect(resA.rangeSecondExact).toBe(true);
      expect(resA.rangeSecondDeltaW).toBeGreaterThanOrEqual(1e-4);
      expect(resA.rangeSecondDeltaW).toBeLessThanOrEqual(2.5e-3);
      expect(resA.hiddenRect).toEqual({ width: 0, height: 0 });
    });

    it('enforces WebGL2 Float32Array ranges, extension filtering, WebGPU limits/features, and FontFaceSet isolation', async () => {
      const rtx4060Id = findMachineIdForTupleId('windows-nvidia-rtx-4060', 'windows');
      const ctx = createMockWindowRealm();

      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: rtx4060Id,
          osPersona: 'windows',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        ctx,
      );

      const out = await vm.runInContext(
        `(async () => {
          const gl2 = new WebGL2RenderingContext();
          const lineRange = gl2.getParameter(0x846e);
          const pointRange = gl2.getParameter(0x846d);
          const exts = gl2.getSupportedExtensions();
          const leakedExt = gl2.getExtension('MOZ_FAKE_HOST_LEAK_EXT');
          const astcExt = gl2.getExtension('WEBGL_compressed_texture_astc');

          const adapter = new GPUAdapter();
          const device = new GPUDevice();
          const adapterFeatureList = Array.from(adapter.features);

          const segoeAllowed = document.fonts.check('14px "Segoe UI"');
          const hostFontBlocked = document.fonts.check('14px "JetBrains Mono"');
          const adobeBlocked = document.fonts.check('italic 600 16px/1.4 "Adobe Clean", monospace');

          document.fonts.add({ family: 'ClaudeDynamicSans', status: 'loaded' });
          const dynamicAllowed = document.fonts.check('14px "ClaudeDynamicSans"');

          let localFontsErrorName = '';
          try {
            await window.queryLocalFonts();
          } catch (err) {
            localFontsErrorName = err && err.name ? err.name : String(err);
          }

          return {
            vendor: gl2.getParameter(0x9245),
            renderer: gl2.getParameter(0x9246),
            maxSamples: gl2.getParameter(0x8d57),
            maxVarying: gl2.getParameter(0x8dfd),
            isLineFloat32: lineRange instanceof Float32Array,
            isPointFloat32: pointRange instanceof Float32Array,
            lineRange: Array.from(lineRange),
            pointRange: Array.from(pointRange),
            exts,
            leakedExt,
            astcExt,
            hasBcFeature: adapter.features.has('texture-compression-bc'),
            hasAstcFeature: adapter.features.has('texture-compression-astc'),
            featureCount: adapter.features.size,
            adapterFeatureList,
            deviceMaxBuffer: device.limits.maxBufferSize,
            adapterMaxBuffer: adapter.limits.maxBufferSize,
            preservedMaxBindGroups: adapter.limits.maxBindGroups,
            adapterVendor: adapter.info.vendor,
            segoeAllowed,
            hostFontBlocked,
            adobeBlocked,
            dynamicAllowed,
            localFontsErrorName,
          };
        })()`,
        ctx,
      );

      expect(out.vendor).toBe('Google Inc. (NVIDIA)');
      expect(out.renderer).toContain('NVIDIA GeForce RTX 4060');
      expect(out.maxSamples).toBe(8);
      expect(out.maxVarying).toBe(30);
      expect(out.isLineFloat32).toBe(true);
      expect(out.isPointFloat32).toBe(true);
      expect(out.lineRange).toEqual([1, 1]);
      expect(out.pointRange).toEqual([1, 1024]);
      expect(out.exts).toContain('WEBGL_compressed_texture_s3tc');
      expect(out.exts).not.toContain('WEBGL_compressed_texture_astc');
      expect(out.exts).not.toContain('MOZ_FAKE_HOST_LEAK_EXT');
      expect(out.leakedExt).toBeNull();
      expect(out.astcExt).toBeNull();

      expect(out.hasBcFeature).toBe(true);
      expect(out.hasAstcFeature).toBe(false);
      expect(out.featureCount).toBe(out.adapterFeatureList.length);
      expect(out.adapterMaxBuffer).toBe(4294967296);
      expect(out.deviceMaxBuffer).toBe(4294967296);
      expect(out.preservedMaxBindGroups).toBe(4);
      expect(out.adapterVendor).toBe('nvidia');

      expect(out.segoeAllowed).toBe(true);
      expect(out.hostFontBlocked).toBe(false);
      expect(out.adobeBlocked).toBe(false);
      expect(out.dynamicAllowed).toBe(true);
      expect(out.localFontsErrorName).toBe('NotAllowedError');
    });

    it('executes cleanly inside Worker realms lacking window, document, and Element', () => {
      const workerCtx = vm.createContext({});
      vm.runInContext(
        `
        globalThis.self = globalThis;
        class OffscreenCanvasRenderingContext2D {
          measureText(t) { return { width: t.length * 7, actualBoundingBoxAscent: 10, actualBoundingBoxDescent: 2 }; }
        }
        class WebGL2RenderingContext {
          getParameter() { return null; }
          getSupportedExtensions() { return ['WEBGL_debug_renderer_info']; }
          getExtension() { return null; }
        }
        globalThis.OffscreenCanvasRenderingContext2D = OffscreenCanvasRenderingContext2D;
        globalThis.WebGL2RenderingContext = WebGL2RenderingContext;
      `,
        workerCtx,
      );

      const script = buildDeepHardwareParityScript({
        machineId: 'abcdef0123456789abcdef0123456789',
        osPersona: 'linux',
        webglPolicy: 'native',
        canvasPolicy: 'native',
      });

      expect(() => vm.runInContext(script, workerCtx)).not.toThrow();
      const workerCheck = vm.runInContext(
        `({
          hasQueryLocalFonts: 'queryLocalFonts' in globalThis,
          renderer: new WebGL2RenderingContext().getParameter(0x9246),
          measured: new OffscreenCanvasRenderingContext2D().measureText('worker').width,
        })`,
        workerCtx,
      );
      expect(workerCheck.hasQueryLocalFonts).toBe(false);
      expect(workerCheck.renderer).toMatch(/Mesa|AMD Radeon RX 6600/);
      expect(workerCheck.measured).not.toBe(42);
    });

    it('skips WebGL prototype overrides when webglPolicy is disabled and masks all codecs on llvmpipe', async () => {
      const llvmpipeId = findMachineIdForTupleId('linux-mesa-llvmpipe', 'linux');
      const ctx = createMockWindowRealm();

      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: llvmpipeId,
          osPersona: 'linux',
          webglPolicy: 'disabled',
          canvasPolicy: 'block-readback',
        }),
        ctx,
      );

      const res = await vm.runInContext(
        `(async () => {
          const gl = new WebGL2RenderingContext();
          const vp9Hw = await VideoDecoder.isConfigSupported({
            codec: 'vp09.00.10.08',
            hardwareAcceleration: 'prefer-hardware',
          });
          const h264EncHw = await VideoEncoder.isConfigSupported({
            codec: 'avc1.42001E',
            hardwareAcceleration: 'prefer-hardware',
          });
          return {
            unmaskedRenderer: gl.getParameter(0x9246),
            vp9HwSupported: vp9Hw.supported,
            h264EncHwSupported: h264EncHw.supported,
          };
        })()`,
        ctx,
      );

      expect(res.unmaskedRenderer).toBeNull();
      expect(res.vp9HwSupported).toBe(false);
      expect(res.h264EncHwSupported).toBe(false);
    });
  });

  describe('Guest Chromium MV3 bundle generator', () => {
    it('builds valid MV3 manifest, Linux Chromium managed policy, and MAIN-world injection script', () => {
      const fpA = generateFingerprintIdentity({ osPersona: 'linux' });
      const fpB = generateFingerprintIdentity({ osPersona: 'linux' }, [fpA]);

      const bundleA = buildGuestChromiumMv3Bundle({
        identity: fpA,
        timezone: 'Europe/Berlin',
        locale: 'de-DE',
        acceptLanguage: 'de-DE,de;q=0.9,en-US;q=0.8',
        cpuCores: 8,
        memoryGb: 16,
      });
      const bundleB = buildGuestChromiumMv3Bundle({
        identity: fpB,
        timezone: 'America/New_York',
        locale: 'en-US',
        acceptLanguage: 'en-US,en;q=0.9',
        cpuCores: 4,
        memoryGb: 4,
      });

      expect(bundleA.extensionDirName).toBe(fpA.browserPolicy.extensionId);
      const manifest = JSON.parse(bundleA.manifestJson) as {
        manifest_version: number;
        name: string;
        content_scripts: Array<{
          matches: string[];
          js: string[];
          run_at: string;
          all_frames: boolean;
          world: string;
        }>;
      };
      expect(manifest.manifest_version).toBe(3);
      expect(manifest.name).toBe(fpA.browserPolicy.extensionName);
      expect(manifest.content_scripts).toHaveLength(1);
      expect(manifest.content_scripts[0]).toMatchObject({
        matches: ['<all_urls>'],
        js: ['inject-main.js'],
        run_at: 'document_start',
        all_frames: true,
        world: 'MAIN',
      });

      const policy = JSON.parse(bundleA.managedPolicyJson) as Record<string, unknown>;
      expect(policy.QuicAllowed).toBe(false);
      expect(policy.WebRtcIPHandling).toBe('disable_non_proxied_udp');
      expect(policy.ForcedLanguages).toEqual(['de-DE', 'de', 'en-US']);
      expect(policy.ExtensionSettings).toEqual({
        '*': { installation_mode: 'allowed' },
      });

      function evalGuestBundle(injectMainJs: string) {
        const guestCtx = vm.createContext({ Intl, Date });
        vm.runInContext(
          `
          globalThis.window = globalThis;
          class Navigator {}
          globalThis.Navigator = Navigator;
          globalThis.navigator = Object.create(Navigator.prototype);

          class WebGL2RenderingContext {
            getParameter() { return null; }
            getSupportedExtensions() { return ['WEBGL_compressed_texture_s3tc']; }
            getExtension() { return null; }
          }
          globalThis.WebGL2RenderingContext = WebGL2RenderingContext;

          class CanvasRenderingContext2D {
            constructor(pixels) {
              this._pixels = pixels;
            }
            getImageData(x, y, w, h) {
              return { width: w, height: h, data: new Uint8ClampedArray(this._pixels) };
            }
          }
          globalThis.CanvasRenderingContext2D = CanvasRenderingContext2D;

          class AudioBuffer {
            constructor() {
              const arr = new Float32Array(64);
              for (let i = 0; i < arr.length; i += 1) {
                arr[i] = i === 0 ? 0 : Math.sin(i * 0.25);
              }
              this._ch0 = arr;
            }
            getChannelData() {
              return this._ch0;
            }
          }
          globalThis.AudioBuffer = AudioBuffer;
        `,
          guestCtx,
        );

        vm.runInContext(injectMainJs, guestCtx);

        return vm.runInContext(
          `(() => {
            const painted = new Uint8ClampedArray(16 * 4);
            for (let i = 0; i < 16; i += 1) {
              painted[i * 4] = (i * 17) % 255;
              painted[i * 4 + 1] = (i * 31) % 255;
              painted[i * 4 + 2] = (i * 47) % 255;
              painted[i * 4 + 3] = 255;
            }
            const c2d = new CanvasRenderingContext2D(painted);
            const img1 = Array.from(c2d.getImageData(0, 0, 4, 4).data);
            const img2 = Array.from(c2d.getImageData(0, 0, 4, 4).data);

            const blank = new Uint8ClampedArray(16 * 4);
            const blankOut = Array.from(new CanvasRenderingContext2D(blank).getImageData(0, 0, 4, 4).data);

            const ab = new AudioBuffer();
            const chFirst = Array.from(ab.getChannelData(0));
            const chSecond = Array.from(ab.getChannelData(0));

            return {
              cores: navigator.hardwareConcurrency,
              mem: navigator.deviceMemory,
              lang: navigator.language,
              langs: Array.from(navigator.languages),
              tz: new Intl.DateTimeFormat().resolvedOptions().timeZone,
              explicitTz: new Intl.DateTimeFormat('en-US', { timeZone: 'UTC' }).resolvedOptions().timeZone,
              winterOffsetMin: new Date('2026-01-15T12:00:00Z').getTimezoneOffset(),
              renderer: new WebGL2RenderingContext().getParameter(0x9246),
              dtfNativeStr: Intl.DateTimeFormat.toString(),
              coresGetterStr: Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency').get.toString(),
              img1,
              img2,
              paintedOrig: Array.from(painted),
              blankOut,
              chFirst,
              chSecond,
            };
          })()`,
          guestCtx,
        );
      }

      const resA = evalGuestBundle(bundleA.injectMainJs);
      const resB = evalGuestBundle(bundleB.injectMainJs);

      expect(resA.cores).toBe(8);
      expect(resA.mem).toBe(8); // W3C Device Memory spec clamps 16 -> 8
      expect(resA.lang).toBe('de-DE');
      expect(resA.langs).toEqual(['de-DE', 'de', 'en-US']);
      expect(resA.tz).toBe('Europe/Berlin');
      expect(resA.explicitTz).toBe('UTC');
      expect(resA.winterOffsetMin).toBe(-60);
      expect(resA.renderer).toMatch(/Mesa|AMD Radeon RX 6600/);
      expect(resA.dtfNativeStr).toBe('function DateTimeFormat() { [native code] }');
      expect(resA.coresGetterStr).toBe('function get hardwareConcurrency() { [native code] }');

      // Deterministic 2D Canvas noise: consistent per profile, distinct from raw, untouched when blank
      expect(resA.img1).toEqual(resA.img2);
      expect(resA.img1).not.toEqual(resA.paintedOrig);
      expect(resA.blankOut.every((v: number) => v === 0)).toBe(true);

      // Deterministic AudioBuffer noise: idempotent across repeated getChannelData(0) calls, silent sample[0] === 0
      expect(resA.chFirst).toEqual(resA.chSecond);
      expect(resA.chFirst[0]).toBe(0);
      expect(resA.chFirst).not.toEqual(resB.chFirst);

      expect(resB.cores).toBe(4);
      expect(resB.mem).toBe(4);
      expect(resB.tz).toBe('America/New_York');
      expect(resB.winterOffsetMin).toBe(300);
    });

    it('covers all 4 AnalyserNode methods, preserves solid-fill canvases, and shares one toString WeakMap across injectMainJs', () => {
      const fpA = generateFingerprintIdentity({ osPersona: 'linux' });
      const fpB = generateFingerprintIdentity({ osPersona: 'linux' }, [fpA]);

      const bundleA = buildGuestChromiumMv3Bundle({
        identity: fpA,
        timezone: 'Europe/London',
        locale: 'en-GB',
        acceptLanguage: 'en-GB,en;q=0.9',
      });
      const bundleB = buildGuestChromiumMv3Bundle({
        identity: fpB,
        timezone: 'Europe/London',
        locale: 'en-GB',
        acceptLanguage: 'en-GB,en;q=0.9',
      });

      function runMv3AudioAndCanvasChecks(injectMainJs: string) {
        const guestCtx = vm.createContext({ Intl, Date });
        vm.runInContext(
          `
          globalThis.window = globalThis;
          class Navigator {}
          globalThis.Navigator = Navigator;
          globalThis.navigator = Object.create(Navigator.prototype);

          class Element {
            getBoundingClientRect() { return { x: 1, y: 2, width: 100, height: 20, left: 1, top: 2, right: 101, bottom: 22 }; }
            getClientRects() { return [this.getBoundingClientRect()]; }
          }
          globalThis.Element = Element;

          class CanvasRenderingContext2D {
            constructor(pixels) { this._pixels = pixels; }
            getImageData(x, y, w, h) {
              return { width: w, height: h, data: new Uint8ClampedArray(this._pixels) };
            }
          }
          globalThis.CanvasRenderingContext2D = CanvasRenderingContext2D;

          class AnalyserNode {
            getFloatFrequencyData(arr) {
              for (let i = 0; i < arr.length; i += 1) {
                arr[i] = i === 0 ? -Infinity : i === 1 ? 0 : -45.5 - i * 0.5;
              }
            }
            getFloatTimeDomainData(arr) {
              for (let i = 0; i < arr.length; i += 1) {
                arr[i] = i === 0 ? 0 : Math.sin((i + 1) * 0.2) * 0.75;
              }
            }
            getByteFrequencyData(arr) {
              for (let i = 0; i < arr.length; i += 1) {
                arr[i] = i === 0 ? 0 : ((i * 19) % 250) + 2;
              }
            }
            getByteTimeDomainData(arr) {
              for (let i = 0; i < arr.length; i += 1) {
                arr[i] = i === 0 ? 128 : ((i * 13) % 100) + 140;
              }
            }
          }
          globalThis.AnalyserNode = AnalyserNode;
        `,
          guestCtx,
        );

        vm.runInContext(injectMainJs, guestCtx);

        return vm.runInContext(
          `(() => {
            const analyser = new AnalyserNode();

            const rawFloatFreq = new Float32Array(32);
            for (let i = 0; i < 32; i += 1) rawFloatFreq[i] = i === 0 ? -Infinity : i === 1 ? 0 : -45.5 - i * 0.5;
            const ff1 = new Float32Array(32);
            const ff2 = new Float32Array(32);
            analyser.getFloatFrequencyData(ff1);
            analyser.getFloatFrequencyData(ff2);

            const rawFloatTime = new Float32Array(32);
            for (let i = 0; i < 32; i += 1) rawFloatTime[i] = i === 0 ? 0 : Math.sin((i + 1) * 0.2) * 0.75;
            const ft1 = new Float32Array(32);
            const ft2 = new Float32Array(32);
            analyser.getFloatTimeDomainData(ft1);
            analyser.getFloatTimeDomainData(ft2);

            const rawByteFreq = new Uint8Array(32);
            for (let i = 0; i < 32; i += 1) rawByteFreq[i] = i === 0 ? 0 : ((i * 19) % 250) + 2;
            const bf1 = new Uint8Array(32);
            const bf2 = new Uint8Array(32);
            analyser.getByteFrequencyData(bf1);
            analyser.getByteFrequencyData(bf2);

            const rawByteTime = new Uint8Array(32);
            for (let i = 0; i < 32; i += 1) rawByteTime[i] = i === 0 ? 128 : ((i * 13) % 100) + 140;
            const bt1 = new Uint8Array(32);
            const bt2 = new Uint8Array(32);
            analyser.getByteTimeDomainData(bt1);
            analyser.getByteTimeDomainData(bt2);

            // Solid-fill opaque canvas must remain 100% untouched (defeating solid-fill lie detectors)
            const solid = new Uint8ClampedArray(16 * 16 * 4);
            for (let i = 0; i < 16 * 16; i += 1) {
              solid[i * 4] = 210;
              solid[i * 4 + 1] = 64;
              solid[i * 4 + 2] = 128;
              solid[i * 4 + 3] = 255;
            }
            const solidRead = Array.from(new CanvasRenderingContext2D(solid).getImageData(0, 0, 16, 16).data);

            const brandErrors = [];
            for (const methodName of [
              'getFloatFrequencyData',
              'getFloatTimeDomainData',
              'getByteFrequencyData',
              'getByteTimeDomainData',
            ]) {
              try {
                AnalyserNode.prototype[methodName].call({}, new Uint8Array(8));
                brandErrors.push(methodName + ':NO_THROW');
              } catch (err) {
                brandErrors.push(err instanceof TypeError ? err.message : String(err));
              }
            }

            return {
              rawFloatFreq: Array.from(rawFloatFreq),
              ff1: Array.from(ff1),
              ff2: Array.from(ff2),
              rawFloatTime: Array.from(rawFloatTime),
              ft1: Array.from(ft1),
              ft2: Array.from(ft2),
              rawByteFreq: Array.from(rawByteFreq),
              bf1: Array.from(bf1),
              bf2: Array.from(bf2),
              rawByteTime: Array.from(rawByteTime),
              bt1: Array.from(bt1),
              bt2: Array.from(bt2),
              solidOrig: Array.from(solid),
              solidRead,
              brandErrors,
              mem: navigator.deviceMemory,
              toStringChecks: {
                rect: Element.prototype.getBoundingClientRect.toString(),
                dtf: Intl.DateTimeFormat.toString(),
                ff: AnalyserNode.prototype.getFloatFrequencyData.toString(),
                ft: AnalyserNode.prototype.getFloatTimeDomainData.toString(),
                bf: AnalyserNode.prototype.getByteFrequencyData.toString(),
                bt: AnalyserNode.prototype.getByteTimeDomainData.toString(),
              },
            };
          })()`,
          guestCtx,
        );
      }

      const resA = runMv3AudioAndCanvasChecks(bundleA.injectMainJs);
      const resB = runMv3AudioAndCanvasChecks(bundleB.injectMainJs);

      // Default deviceMemory strictly respects W3C [4, 8] cap
      expect([4, 8]).toContain(resA.mem);
      expect([4, 8]).toContain(resB.mem);

      // All 4 AnalyserNode methods: deterministic, perturbed vs raw, silent samples preserved
      expect(resA.ff1).toEqual(resA.ff2);
      expect(resA.ff1).not.toEqual(resA.rawFloatFreq);
      expect(resA.ff1[0]).toBe(-Infinity);
      expect(resA.ff1[1]).toBe(0);
      expect(resA.ff1).not.toEqual(resB.ff1);

      expect(resA.ft1).toEqual(resA.ft2);
      expect(resA.ft1).not.toEqual(resA.rawFloatTime);
      expect(resA.ft1[0]).toBe(0);
      expect(resA.ft1).not.toEqual(resB.ft1);

      expect(resA.bf1).toEqual(resA.bf2);
      expect(resA.bf1).not.toEqual(resA.rawByteFreq);
      expect(resA.bf1[0]).toBe(0);

      expect(resA.bt1).toEqual(resA.bt2);
      expect(resA.bt1).not.toEqual(resA.rawByteTime);
      expect(resA.bt1[0]).toBe(128);

      // WebIDL brand checks throw TypeError: Illegal invocation on invalid receivers
      expect(resA.brandErrors).toEqual([
        'Illegal invocation',
        'Illegal invocation',
        'Illegal invocation',
        'Illegal invocation',
      ]);

      // Solid-fill canvas is 100% untouched
      expect(resA.solidRead).toEqual(resA.solidOrig);

      // Single unified Function.prototype.toString WeakMap across deepHardwareScript + guestCompanionScript
      expect(resA.toStringChecks).toEqual({
        rect: 'function getBoundingClientRect() { [native code] }',
        dtf: 'function DateTimeFormat() { [native code] }',
        ff: 'function getFloatFrequencyData() { [native code] }',
        ft: 'function getFloatTimeDomainData() { [native code] }',
        bf: 'function getByteFrequencyData() { [native code] }',
        bt: 'function getByteTimeDomainData() { [native code] }',
      });
    });
  });

  describe('v0.3.0 2026 Client-Hints helpers, deviceMemory cap, and Lie-Detector defenses', () => {
    it('resolves deterministic 2026 platformVersion values for macOS, Windows, and Linux without Math.random', () => {
      const spy = vi.spyOn(Math, 'random');
      try {
        const expectedByPersona: Record<OsPersona, readonly string[]> = {
          macos: ['15.2.0', '15.3.1', '15.4.0', '15.4.1', '15.5.0'],
          windows: ['15.0.0', '19.0.0'],
          linux: ['6.8.0', '6.11.0', '6.12.0'],
        };

        expect(OS_PLATFORM_VERSIONS_BY_PERSONA).toEqual(expectedByPersona);

        for (const persona of ['macos', 'windows', 'linux'] as const) {
          const observed = new Set<string>();
          for (let i = 0; i < 128; i += 1) {
            const seed = `profile-seed-${i}`;
            const v1 = resolvePersonaPlatformVersion(persona, seed);
            const v2 = resolvePersonaPlatformVersion(persona, seed);
            expect(v1).toBe(v2);
            expect(expectedByPersona[persona]).toContain(v1);
            observed.add(v1);
          }
          expect(observed.size).toBe(expectedByPersona[persona].length);
        }

        expect(() =>
          resolvePersonaPlatformVersion('solaris' as unknown as OsPersona, 'seed-1'),
        ).toThrow();
        expect(spy).not.toHaveBeenCalled();
      } finally {
        spy.mockRestore();
      }
    });

    it('derives persona architecture strictly from osPersona & HardwareGpuTuple without leaking host process.arch', () => {
      // Every catalog tuple maps to its expected architecture regardless of host CPU arch
      for (const tuple of HARDWARE_GPU_TUPLES) {
        const info = resolvePersonaArchitecture(tuple.osPersona, tuple);
        expect(info.bitness).toBe('64');
        expect(info.model).toBe('');
        if (tuple.osPersona === 'macos') {
          expect(info.architecture).toBe('arm');
        } else {
          expect(info.architecture).toBe('x86');
        }
      }

      // Defaults when hardwareGpuTuple is omitted
      expect(resolvePersonaArchitecture('macos')).toEqual({
        architecture: 'arm',
        bitness: '64',
        model: '',
      });
      expect(resolvePersonaArchitecture('windows')).toEqual({
        architecture: 'x86',
        bitness: '64',
        model: '',
      });
      expect(resolvePersonaArchitecture('linux')).toEqual({
        architecture: 'x86',
        bitness: '64',
        model: '',
      });

      // Hypothetical Intel GPU tuple on macOS resolves to x86, not host arch
      const intelTuple = HARDWARE_GPU_TUPLES.find((t) => t.id === 'windows-intel-iris-xe')!;
      expect(
        resolvePersonaArchitecture('macos', {
          ...intelTuple,
          osPersona: 'macos',
        }),
      ).toEqual({
        architecture: 'x86',
        bitness: '64',
        model: '',
      });
    });

    it('enforces W3C Device Memory cap (<= 8, default [4, 8], never 16)', () => {
      expect(SAFE_DEVICE_MEMORY_BUCKETS).toEqual([4, 8]);
      expect(clampW3cDeviceMemory(0.1)).toBe(0.25);
      expect(clampW3cDeviceMemory(0.5)).toBe(0.5);
      expect(clampW3cDeviceMemory(1)).toBe(1);
      expect(clampW3cDeviceMemory(2)).toBe(2);
      expect(clampW3cDeviceMemory(4)).toBe(4);
      expect(clampW3cDeviceMemory(8)).toBe(8);
      expect(clampW3cDeviceMemory(16)).toBe(8);
      expect(clampW3cDeviceMemory(32)).toBe(8);
      expect(clampW3cDeviceMemory(64)).toBe(8);
      expect(() => clampW3cDeviceMemory(0)).toThrow(RangeError);
      expect(() => clampW3cDeviceMemory(-4)).toThrow(RangeError);
      expect(() => clampW3cDeviceMemory(Number.NaN)).toThrow(RangeError);

      const seenDefaults = new Set<number>();
      for (let i = 0; i < 64; i += 1) {
        const mem = resolveSafeDeviceMemory(`mem-seed-${i}`);
        expect(mem).toBeLessThanOrEqual(8);
        expect([4, 8]).toContain(mem);
        seenDefaults.add(mem);
      }
      expect(seenDefaults).toEqual(new Set([4, 8]));
      expect(resolveSafeDeviceMemory('mem-seed-1', 16)).toBe(8);
      expect(resolveSafeDeviceMemory('mem-seed-1', 4)).toBe(4);
    });

    it('enforces WebGPU GPUAdapterInfo prototype accessors (0 own props, adapter.info === device.adapterInfo, zero host GPU leak) and WebIDL Illegal invocation brand checks', () => {
      const m4MachineId = (() => {
        for (let i = 0; i < 512; i += 1) {
          const id = `gpu-m4-${i}`;
          if (selectDeterministicHardwareGpuTuple(id, 'macos').id === 'macos-apple-m4') {
            return id;
          }
        }
        throw new Error('Could not find macos-apple-m4 seed');
      })();

      const ctx = vm.createContext({ DOMException });
      vm.runInContext(
        `
        globalThis.window = globalThis;

        class WebGLRenderingContext {
          getParameter(pname) {
            if (!(this instanceof WebGLRenderingContext)) throw new TypeError('Illegal invocation');
            return pname === 0x1f02 ? 'WebGL 1.0' : null;
          }
          getSupportedExtensions() {
            if (!(this instanceof WebGLRenderingContext)) throw new TypeError('Illegal invocation');
            return ['WEBGL_debug_renderer_info', 'WEBGL_compressed_texture_astc'];
          }
          getExtension() {
            if (!(this instanceof WebGLRenderingContext)) throw new TypeError('Illegal invocation');
            return null;
          }
        }

        class WebGL2RenderingContext {
          getParameter(pname) {
            if (!(this instanceof WebGL2RenderingContext)) throw new TypeError('Illegal invocation');
            return pname === 0x1f02 ? 'WebGL 2.0' : null;
          }
          getSupportedExtensions() {
            if (!(this instanceof WebGL2RenderingContext)) throw new TypeError('Illegal invocation');
            return ['WEBGL_debug_renderer_info', 'WEBGL_compressed_texture_astc'];
          }
          getExtension() {
            if (!(this instanceof WebGL2RenderingContext)) throw new TypeError('Illegal invocation');
            return null;
          }
        }

        class GPUSupportedFeatures {}
        class GPUSupportedLimits {}
        class GPUAdapterInfo {
          get vendor() {
            if (!(this instanceof GPUAdapterInfo)) throw new TypeError('Illegal invocation');
            return 'HOST_NVIDIA_LEAK';
          }
          get architecture() {
            if (!(this instanceof GPUAdapterInfo)) throw new TypeError('Illegal invocation');
            return 'HOST_ADA_LEAK';
          }
          get device() {
            if (!(this instanceof GPUAdapterInfo)) throw new TypeError('Illegal invocation');
            return 'RTX 4090 SUPER HOST LEAK';
          }
          get description() {
            if (!(this instanceof GPUAdapterInfo)) throw new TypeError('Illegal invocation');
            return 'Host Physical GPU 0x2684';
          }
        }

        class GPUAdapter {
          get features() {
            if (!(this instanceof GPUAdapter)) throw new TypeError('Illegal invocation');
            return new Set();
          }
          get limits() {
            if (!(this instanceof GPUAdapter)) throw new TypeError('Illegal invocation');
            return { maxBindGroups: 4 };
          }
          get info() {
            if (!(this instanceof GPUAdapter)) throw new TypeError('Illegal invocation');
            return {
              vendor: 'HOST_NVIDIA_LEAK',
              architecture: 'HOST_ADA_LEAK',
              device: 'RTX 4090 SUPER HOST LEAK',
              description: 'Host Physical GPU 0x2684',
              subgroupMinSize: 32,
              subgroupMaxSize: 32,
            };
          }
        }

        class GPUDevice {
          get features() {
            if (!(this instanceof GPUDevice)) throw new TypeError('Illegal invocation');
            return new Set();
          }
          get limits() {
            if (!(this instanceof GPUDevice)) throw new TypeError('Illegal invocation');
            return { maxBindGroups: 4 };
          }
          get adapterInfo() {
            if (!(this instanceof GPUDevice)) throw new TypeError('Illegal invocation');
            return {
              vendor: 'HOST_NVIDIA_LEAK',
              architecture: 'HOST_ADA_LEAK',
              device: 'RTX 4090 SUPER HOST LEAK',
              description: 'Host Physical GPU 0x2684',
              subgroupMinSize: 32,
              subgroupMaxSize: 32,
            };
          }
        }

        globalThis.WebGLRenderingContext = WebGLRenderingContext;
        globalThis.WebGL2RenderingContext = WebGL2RenderingContext;
        globalThis.GPUSupportedFeatures = GPUSupportedFeatures;
        globalThis.GPUSupportedLimits = GPUSupportedLimits;
        globalThis.GPUAdapterInfo = GPUAdapterInfo;
        globalThis.GPUAdapter = GPUAdapter;
        globalThis.GPUDevice = GPUDevice;
      `,
        ctx,
      );

      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: m4MachineId,
          osPersona: 'macos',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        ctx,
      );

      const res = vm.runInContext(
        `(() => {
          const adapter = new GPUAdapter();
          const device = new GPUDevice();
          const gl1 = new WebGLRenderingContext();
          const gl2 = new WebGL2RenderingContext();

          const aInfo = adapter.info;
          const dInfo = device.adapterInfo;

          const captureIllegal = (fn) => {
            try {
              fn();
              return 'NO_THROW';
            } catch (err) {
              return (err instanceof TypeError ? 'TypeError:' : 'Other:') + err.message;
            }
          };

          return {
            sameInfoRef: aInfo === dInfo,
            infoInstanceof: aInfo instanceof GPUAdapterInfo,
            ownPropNamesAdapterInfo: Object.getOwnPropertyNames(aInfo),
            ownPropNamesDeviceInfo: Object.getOwnPropertyNames(dInfo),
            ownSymbolsAdapterInfo: Object.getOwnPropertySymbols(aInfo).length,
            fields: {
              vendor: aInfo.vendor,
              architecture: aInfo.architecture,
              device: aInfo.device,
              description: aInfo.description,
              subgroupMinSize: aInfo.subgroupMinSize,
              subgroupMaxSize: aInfo.subgroupMaxSize,
              isFallbackAdapter: aInfo.isFallbackAdapter,
            },
            protoGetterToStrings: {
              vendor: Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'vendor').get.toString(),
              architecture: Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'architecture').get.toString(),
              device: Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'device').get.toString(),
              description: Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'description').get.toString(),
              subgroupMinSize: Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'subgroupMinSize').get.toString(),
              subgroupMaxSize: Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'subgroupMaxSize').get.toString(),
              isFallbackAdapter: Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'isFallbackAdapter').get.toString(),
              adapterInfoGetter: Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'info').get.toString(),
              deviceAdapterInfoGetter: Object.getOwnPropertyDescriptor(GPUDevice.prototype, 'adapterInfo').get.toString(),
            },
            brandChecks: {
              gl1BadObj: captureIllegal(() => WebGLRenderingContext.prototype.getParameter.call({}, 0x9245)),
              gl1Proto: captureIllegal(() => WebGLRenderingContext.prototype.getParameter.call(WebGLRenderingContext.prototype, 0x9245)),
              gl1WithGl2: captureIllegal(() => WebGLRenderingContext.prototype.getParameter.call(gl2, 0x9245)),
              gl2BadObj: captureIllegal(() => WebGL2RenderingContext.prototype.getParameter.call({}, 0x9246)),
              gl2WithGl1: captureIllegal(() => WebGL2RenderingContext.prototype.getParameter.call(gl1, 0x9246)),
              adapterInfoBad: captureIllegal(() => Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'info').get.call({})),
              adapterFeaturesBad: captureIllegal(() => Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'features').get.call(GPUAdapter.prototype)),
              adapterLimitsBad: captureIllegal(() => Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'limits').get.call(device)),
              deviceAdapterInfoBad: captureIllegal(() => Object.getOwnPropertyDescriptor(GPUDevice.prototype, 'adapterInfo').get.call({})),
              deviceFeaturesBad: captureIllegal(() => Object.getOwnPropertyDescriptor(GPUDevice.prototype, 'features').get.call(adapter)),
              deviceLimitsBad: captureIllegal(() => Object.getOwnPropertyDescriptor(GPUDevice.prototype, 'limits').get.call(null)),
              adapterInfoProtoVendorBad: captureIllegal(() => Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'vendor').get.call({})),
            },
            validGl1Vendor: gl1.getParameter(0x9245),
            validGl2Renderer: gl2.getParameter(0x9246),
          };
        })()`,
        ctx,
      );

      expect(res.sameInfoRef).toBe(true);
      expect(res.infoInstanceof).toBe(true);
      expect(res.ownPropNamesAdapterInfo).toEqual([]);
      expect(res.ownPropNamesDeviceInfo).toEqual([]);
      expect(res.ownSymbolsAdapterInfo).toBe(0);
      expect(res.fields).toEqual({
        vendor: 'apple',
        architecture: 'metal-3',
        device: '',
        description: '',
        subgroupMinSize: 4,
        subgroupMaxSize: 64,
        isFallbackAdapter: false,
      });

      expect(res.protoGetterToStrings).toEqual({
        vendor: 'function get vendor() { [native code] }',
        architecture: 'function get architecture() { [native code] }',
        device: 'function get device() { [native code] }',
        description: 'function get description() { [native code] }',
        subgroupMinSize: 'function get subgroupMinSize() { [native code] }',
        subgroupMaxSize: 'function get subgroupMaxSize() { [native code] }',
        isFallbackAdapter: 'function get isFallbackAdapter() { [native code] }',
        adapterInfoGetter: 'function get info() { [native code] }',
        deviceAdapterInfoGetter: 'function get adapterInfo() { [native code] }',
      });

      for (const outcome of Object.values(res.brandChecks)) {
        expect(outcome).toBe('TypeError:Illegal invocation');
      }

      expect(res.validGl1Vendor).toBe('Google Inc. (Apple)');
      expect(res.validGl2Renderer).toContain('Apple M4');
    });

    it('derives Element.getBoundingClientRect() as exact bounding union of perturbed getClientRects() boxes', () => {
      const ctx = vm.createContext({});
      vm.runInContext(
        `
        globalThis.window = globalThis;
        class DOMRect {
          constructor(x = 0, y = 0, width = 0, height = 0) {
            this.x = x;
            this.y = y;
            this.width = width;
            this.height = height;
          }
          get left() { return Math.min(this.x, this.x + this.width); }
          get top() { return Math.min(this.y, this.y + this.height); }
          get right() { return Math.max(this.x, this.x + this.width); }
          get bottom() { return Math.max(this.y, this.y + this.height); }
        }
        class DOMRectList {}
        class Element {
          constructor(tagName, boxes) {
            this.tagName = tagName;
            this.className = 'card-title';
            this.childNodes = [1];
            this._boxes = boxes;
          }
          getBoundingClientRect() {
            const minL = Math.min(...this._boxes.map((b) => b.left));
            const minT = Math.min(...this._boxes.map((b) => b.top));
            const maxR = Math.max(...this._boxes.map((b) => b.right));
            const maxB = Math.max(...this._boxes.map((b) => b.bottom));
            return new DOMRect(minL, minT, maxR - minL, maxB - minT);
          }
          getClientRects() {
            const list = Object.create(DOMRectList.prototype);
            this._boxes.forEach((b, i) => { list[i] = b; });
            list.length = this._boxes.length;
            list.item = (i) => this._boxes[i] || null;
            return list;
          }
        }
        globalThis.DOMRect = DOMRect;
        globalThis.DOMRectList = DOMRectList;
        globalThis.Element = Element;
      `,
        ctx,
      );

      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: 'abcdef0123456789abcdef0123456789',
          osPersona: 'windows',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        ctx,
      );

      const res = vm.runInContext(
        `(() => {
          const singleEl = new Element('DIV', [new DOMRect(15.5, 42.25, 248.75, 36.5)]);
          const singleBounding = singleEl.getBoundingClientRect();
          const singleFirst = singleEl.getClientRects()[0];

          const multiEl = new Element('SPAN', [
            new DOMRect(20, 100, 140, 18),
            new DOMRect(10, 120, 260, 18),
            new DOMRect(10, 140, 95, 18),
          ]);
          const multiRects = Array.from(multiEl.getClientRects());
          const multiBounding = multiEl.getBoundingClientRect();

          const expectedMinLeft = Math.min(...multiRects.map((r) => r.left));
          const expectedMinTop = Math.min(...multiRects.map((r) => r.top));
          const expectedMaxRight = Math.max(...multiRects.map((r) => r.right));
          const expectedMaxBottom = Math.max(...multiRects.map((r) => r.bottom));

          return {
            singleWidthExact: singleBounding.width === singleFirst.width,
            singleHeightExact: singleBounding.height === singleFirst.height,
            singleLeftExact: singleBounding.left === singleFirst.left,
            singleTopExact: singleBounding.top === singleFirst.top,
            singleRightExact: singleBounding.right === singleFirst.right,
            singleBottomExact: singleBounding.bottom === singleFirst.bottom,
            singleDistinctObj: singleBounding !== singleFirst,
            singlePerturbed: Math.abs(singleBounding.width - 248.75) >= 1e-4,
            multiLeftExact: multiBounding.left === expectedMinLeft,
            multiTopExact: multiBounding.top === expectedMinTop,
            multiWidthExact: multiBounding.width === expectedMaxRight - expectedMinLeft,
            multiHeightExact: multiBounding.height === expectedMaxBottom - expectedMinTop,
            multiRightExact: multiBounding.right === multiBounding.x + multiBounding.width,
            multiBottomExact: multiBounding.bottom === multiBounding.y + multiBounding.height,
          };
        })()`,
        ctx,
      );

      expect(res.singleWidthExact).toBe(true);
      expect(res.singleHeightExact).toBe(true);
      expect(res.singleLeftExact).toBe(true);
      expect(res.singleTopExact).toBe(true);
      expect(res.singleRightExact).toBe(true);
      expect(res.singleBottomExact).toBe(true);
      expect(res.singleDistinctObj).toBe(true);
      expect(res.singlePerturbed).toBe(true);

      expect(res.multiLeftExact).toBe(true);
      expect(res.multiTopExact).toBe(true);
      expect(res.multiWidthExact).toBe(true);
      expect(res.multiHeightExact).toBe(true);
      expect(res.multiRightExact).toBe(true);
      expect(res.multiBottomExact).toBe(true);
    });

    it('shares Function.prototype.toString WeakMap across top window and child iframe via buildDeepParityRealmPatchSource, buildDeepParityRealmBody, and standalone covert rendezvous', () => {
      const parityOptions = {
        machineId: '00112233445566778899aabbccddeeff',
        osPersona: 'macos' as const,
        webglPolicy: 'native' as const,
        canvasPolicy: 'native' as const,
      };

      function makeMinimalDomRealm() {
        const c = vm.createContext({ DOMException });
        const win = vm.runInContext(
          `
          globalThis.window = globalThis;
          class DOMRect {
            constructor(x = 0, y = 0, w = 0, h = 0) { this.x = x; this.y = y; this.width = w; this.height = h; }
            get left() { return this.x; }
            get top() { return this.y; }
            get right() { return this.x + this.width; }
            get bottom() { return this.y + this.height; }
          }
          class DOMRectList {}
          class Element {
            constructor() { this.tagName = 'DIV'; this.className = 'box'; this.childNodes = []; }
            getBoundingClientRect() { return new DOMRect(10, 10, 100, 40); }
            getClientRects() {
              const list = Object.create(DOMRectList.prototype);
              list[0] = new DOMRect(10, 10, 100, 40);
              list.length = 1;
              list.item = (i) => (i === 0 ? list[0] : null);
              return list;
            }
          }
          class GPUAdapterInfo {}
          class GPUAdapter {
            get features() { return new Set(); }
            get limits() { return {}; }
            get info() { return { vendor: 'LEAK', device: 'HOST_LEAK', description: 'HOST_LEAK' }; }
          }
          class GPUDevice {
            get features() { return new Set(); }
            get limits() { return {}; }
            get adapterInfo() { return { vendor: 'LEAK', device: 'HOST_LEAK', description: 'HOST_LEAK' }; }
          }
          globalThis.DOMRect = DOMRect;
          globalThis.DOMRectList = DOMRectList;
          globalThis.Element = Element;
          globalThis.GPUAdapterInfo = GPUAdapterInfo;
          globalThis.GPUAdapter = GPUAdapter;
          globalThis.GPUDevice = GPUDevice;
          globalThis;
        `,
          c,
        );
        return { ctx: c, win };
      }

      // 1. patchDeepParityForRealm via buildDeepParityRealmPatchSource inside simulated patchRealm(G)
      const topRealm = makeMinimalDomRealm();
      const iframeRealm = makeMinimalDomRealm();
      topRealm.win.__iframeWin = iframeRealm.win;
      iframeRealm.win.top = topRealm.win;
      iframeRealm.win.parent = topRealm.win;

      const patchSource = buildDeepParityRealmPatchSource(parityOptions);
      const patchRealmResult = vm.runInContext(
        `(() => {
          const maskedNativeFns = new WeakMap();
          const patchDeepParityForRealm = ${patchSource};

          function patchRealm(G) {
            const RObject = G.Object;
            const RFunction = G.Function;
            const origToString = RFunction.prototype.toString;
            const markAsNative = (fn, name, expectedLength) => {
              if (RObject.getPrototypeOf(fn) !== RFunction.prototype) {
                RObject.setPrototypeOf(fn, RFunction.prototype);
              }
              RObject.defineProperty(fn, 'name', { value: name, writable: false, enumerable: false, configurable: true });
              if (typeof expectedLength === 'number') {
                RObject.defineProperty(fn, 'length', { value: expectedLength, writable: false, enumerable: false, configurable: true });
              }
              maskedNativeFns.set(fn, 'function ' + name + '() { [native code] }');
              return fn;
            };
            const patchedToString = {
              toString() {
                if (typeof this === 'function' && maskedNativeFns.has(this)) {
                  return maskedNativeFns.get(this);
                }
                return Reflect.apply(origToString, this, arguments);
              },
            }.toString;
            markAsNative(patchedToString, 'toString', 0);
            RObject.defineProperty(RFunction.prototype, 'toString', {
              value: patchedToString,
              writable: true,
              enumerable: false,
              configurable: true,
            });
            patchDeepParityForRealm(G, markAsNative, maskedNativeFns);
            // Calling twice must be idempotent (no double perturbation)
            patchDeepParityForRealm(G, markAsNative, maskedNativeFns);
          }

          patchRealm(globalThis);
          patchRealm(globalThis.__iframeWin);

          const iw = globalThis.__iframeWin;
          const topEl = new Element();
          const iframeEl = new iw.Element();
          const iframeAdapter = new iw.GPUAdapter();
          const iframeDevice = new iw.GPUDevice();

          return {
            iframeToStringOnTopRect: iw.Function.prototype.toString.call(Element.prototype.getBoundingClientRect),
            topToStringOnIframeRect: Function.prototype.toString.call(iw.Element.prototype.getBoundingClientRect),
            iframeRectInstanceofIframeFn: iw.Element.prototype.getBoundingClientRect instanceof iw.Function,
            iframeSingleBoxConsistent: iframeEl.getBoundingClientRect().width === iframeEl.getClientRects()[0].width,
            topAndIframeWidthsMatch: topEl.getBoundingClientRect().width === iframeEl.getBoundingClientRect().width,
            iframeAdapterEqualsDeviceInfo: iframeAdapter.info === iframeDevice.adapterInfo,
            iframeAdapterInfoZeroOwnProps: iw.Object.getOwnPropertyNames(iframeAdapter.info).length,
            iframeAdapterDeviceEmpty: iframeAdapter.info.device,
          };
        })()`,
        topRealm.ctx,
      );

      expect(patchRealmResult.iframeToStringOnTopRect).toBe(
        'function getBoundingClientRect() { [native code] }',
      );
      expect(patchRealmResult.topToStringOnIframeRect).toBe(
        'function getBoundingClientRect() { [native code] }',
      );
      expect(patchRealmResult.iframeRectInstanceofIframeFn).toBe(true);
      expect(patchRealmResult.iframeSingleBoxConsistent).toBe(true);
      expect(patchRealmResult.topAndIframeWidthsMatch).toBe(true);
      expect(patchRealmResult.iframeAdapterEqualsDeviceInfo).toBe(true);
      expect(patchRealmResult.iframeAdapterInfoZeroOwnProps).toBe(0);
      expect(patchRealmResult.iframeAdapterDeviceEmpty).toBe('');

      // 2. buildDeepParityRealmBody inlined directly into a patchRealm(G) with colliding local identifiers
      const inlineTop = makeMinimalDomRealm();
      const inlineBody = buildDeepParityRealmBody(parityOptions);
      const inlineRes = vm.runInContext(
        `(() => {
          const maskedNativeFns = new WeakMap();
          function patchRealm(G) {
            const RObject = G.Object;
            const RFunction = G.Function;
            const RTypeError = G.TypeError;
            const markAsNative = (fn, name, len) => {
              RObject.defineProperty(fn, 'name', { value: name, configurable: true });
              if (typeof len === 'number') RObject.defineProperty(fn, 'length', { value: len, configurable: true });
              maskedNativeFns.set(fn, 'function ' + name + '() { [native code] }');
              return fn;
            };
            ${inlineBody}
            return typeof RTypeError === 'function';
          }
          const ok = patchRealm(globalThis);
          return {
            ok,
            rectMasked: maskedNativeFns.get(Element.prototype.getBoundingClientRect),
          };
        })()`,
        inlineTop.ctx,
      );
      expect(inlineRes.ok).toBe(true);
      expect(inlineRes.rectMasked).toBe('function getBoundingClientRect() { [native code] }');

      // 3. Standalone buildDeepHardwareParityScript on top + iframe automatically joins shared WeakMap with 0 symbol properties on window
      const standaloneTop = makeMinimalDomRealm();
      const standaloneIframe = makeMinimalDomRealm();
      standaloneIframe.win.top = standaloneTop.win;
      standaloneIframe.win.parent = standaloneTop.win;
      standaloneTop.win.__iframeWin = standaloneIframe.win;

      const standaloneScript = buildDeepHardwareParityScript(parityOptions);
      vm.runInContext(standaloneScript, standaloneTop.ctx);
      vm.runInContext(standaloneScript, standaloneIframe.ctx);

      const standaloneRes = vm.runInContext(
        `(() => {
          const iw = globalThis.__iframeWin;
          return {
            topSymbolsCount: Object.getOwnPropertySymbols(globalThis).length,
            iframeSymbolsCount: iw.Object.getOwnPropertySymbols(iw).length,
            iframeToStringOnTopRect: iw.Function.prototype.toString.call(Element.prototype.getBoundingClientRect),
            topToStringOnIframeRect: Function.prototype.toString.call(iw.Element.prototype.getBoundingClientRect),
          };
        })()`,
        standaloneTop.ctx,
      );
      expect(standaloneRes.topSymbolsCount).toBe(0);
      expect(standaloneRes.iframeSymbolsCount).toBe(0);
      expect(standaloneRes.iframeToStringOnTopRect).toBe(
        'function getBoundingClientRect() { [native code] }',
      );
      expect(standaloneRes.topToStringOnIframeRect).toBe(
        'function getBoundingClientRect() { [native code] }',
      );

      // 4. Pre-existing globalThis[Symbol.for('__claudedeck_native_fn_map__')] WeakMap is joined cleanly
      const preMapRealm = makeMinimalDomRealm();
      const preSharedMap = new WeakMap<object, string>();
      preMapRealm.win[Symbol.for(DEFAULT_SHARED_NATIVE_FN_MAP_SYMBOL)] = preSharedMap;
      vm.runInContext(standaloneScript, preMapRealm.ctx);
      const hookedRectFn = vm.runInContext('Element.prototype.getBoundingClientRect', preMapRealm.ctx);
      expect(preSharedMap.get(hookedRectFn)).toBe(
        'function getBoundingClientRect() { [native code] }',
      );
    });

    it('EDGE_SAFE_CANVAS_PERTURB_SNIPPET and perturbEdgeSafeCanvasBuffer only perturb edge pixels and leave blank & solid-fill canvases 100% untouched', () => {
      // 1. Blank transparent 16x16 canvas -> 0 pixels changed
      const blank = new Uint8ClampedArray(16 * 16 * 4);
      expect(perturbEdgeSafeCanvasBuffer(blank, 16, 16, 'seed-alpha')).toBe(0);
      expect(blank.every((b) => b === 0)).toBe(true);

      // 2. Solid-fill opaque 32x32 canvas -> 0 pixels changed (defeats solid-fill lie detectors)
      const solid = new Uint8ClampedArray(32 * 32 * 4);
      for (let i = 0; i < 32 * 32; i += 1) {
        solid[i * 4] = 180;
        solid[i * 4 + 1] = 42;
        solid[i * 4 + 2] = 99;
        solid[i * 4 + 3] = 255;
      }
      const solidSnapshot = new Uint8ClampedArray(solid);
      expect(perturbEdgeSafeCanvasBuffer(solid, 32, 32, 'seed-alpha')).toBe(0);
      expect(solid).toEqual(solidSnapshot);

      // 3. 32x32 white canvas with a 16x16 solid blue square at (8..23, 8..23):
      //    interior of square (9..22, 9..22) & outer flat white must be 100% untouched;
      //    only 1px boundary pixels may change by ±1 on one RGB channel (never alpha).
      const framed = new Uint8ClampedArray(32 * 32 * 4);
      for (let y = 0; y < 32; y += 1) {
        for (let x = 0; x < 32; x += 1) {
          const base = (y * 32 + x) * 4;
          const inside = x >= 8 && x < 24 && y >= 8 && y < 24;
          framed[base] = inside ? 20 : 255;
          framed[base + 1] = inside ? 80 : 255;
          framed[base + 2] = inside ? 220 : 255;
          framed[base + 3] = 255;
        }
      }
      const framedOrig = new Uint8ClampedArray(framed);
      const framedForSnippet = new Uint8ClampedArray(framed);
      const changedCount = perturbEdgeSafeCanvasBuffer(framed, 32, 32, 'seed-alpha');
      expect(changedCount).toBeGreaterThan(0);

      for (let y = 0; y < 32; y += 1) {
        for (let x = 0; x < 32; x += 1) {
          const base = (y * 32 + x) * 4;
          // Alpha channel is never touched
          expect(framed[base + 3]).toBe(255);

          const isStrictInterior = x >= 9 && x <= 22 && y >= 9 && y <= 22;
          const isFarBackground = x <= 6 || x >= 25 || y <= 6 || y >= 25;
          if (isStrictInterior || isFarBackground) {
            expect(framed[base]).toBe(framedOrig[base]);
            expect(framed[base + 1]).toBe(framedOrig[base + 1]);
            expect(framed[base + 2]).toBe(framedOrig[base + 2]);
          } else {
            // Even on edge pixels, delta per RGB channel is at most 1
            expect(Math.abs(framed[base]! - framedOrig[base]!)).toBeLessThanOrEqual(1);
            expect(Math.abs(framed[base + 1]! - framedOrig[base + 1]!)).toBeLessThanOrEqual(1);
            expect(Math.abs(framed[base + 2]! - framedOrig[base + 2]!)).toBeLessThanOrEqual(1);
          }
        }
      }

      // Verify JS snippet produces byte-for-byte identical output to TS helper
      const snippetCtx = vm.createContext({ buf: framedForSnippet });
      const snippetChanged = vm.runInContext(
        `${EDGE_SAFE_CANVAS_PERTURB_SNIPPET}\nperturbEdgeSafeImageData(buf, 32, 32, 0, 0, 'seed-alpha', false);`,
        snippetCtx,
      );
      expect(snippetChanged).toBe(changedCount);
      expect(framedForSnippet).toEqual(framed);
    });

    it('enforces genuine WebIDL brand checks against Object.create(Proto) forgery and keeps 0 own properties on adapter.features & adapter.limits', async () => {
      const m4MachineId = (() => {
        for (let i = 0; i < 512; i += 1) {
          const id = `brand-m4-${i}`;
          if (selectDeterministicHardwareGpuTuple(id, 'macos').id === 'macos-apple-m4') {
            return id;
          }
        }
        throw new Error('Could not find macos-apple-m4 seed');
      })();

      // 1. Realm with full WebGPU prototypes & Blink-like internal slot checks on WebGL/WebGPU
      const ctx = vm.createContext({ DOMException });
      vm.runInContext(
        `
        globalThis.window = globalThis;
        const genuineGl1 = new WeakSet();
        const genuineGl2 = new WeakSet();
        const genuineLimits = new WeakMap();
        const genuineAdapters = new WeakSet();
        const genuineDevices = new WeakSet();

        class WebGLRenderingContext {
          constructor() { genuineGl1.add(this); }
          getParameter(pname) {
            if (!genuineGl1.has(this)) throw new TypeError('Illegal invocation');
            return pname === 0x1f02 ? 'WebGL 1.0' : null;
          }
          getSupportedExtensions() {
            if (!genuineGl1.has(this)) throw new TypeError('Illegal invocation');
            return ['WEBGL_debug_renderer_info', 'WEBGL_compressed_texture_astc'];
          }
          getExtension() {
            if (!genuineGl1.has(this)) throw new TypeError('Illegal invocation');
            return null;
          }
        }

        class WebGL2RenderingContext {
          constructor() { genuineGl2.add(this); }
          getParameter(pname) {
            if (!genuineGl2.has(this)) throw new TypeError('Illegal invocation');
            return pname === 0x1f02 ? 'WebGL 2.0' : null;
          }
          getSupportedExtensions() {
            if (!genuineGl2.has(this)) throw new TypeError('Illegal invocation');
            return ['WEBGL_debug_renderer_info', 'WEBGL_compressed_texture_astc'];
          }
          getExtension() {
            if (!genuineGl2.has(this)) throw new TypeError('Illegal invocation');
            return null;
          }
        }

        class GPUSupportedFeatures {}
        class GPUSupportedLimits {
          constructor(vals) { genuineLimits.set(this, vals); }
          get maxBindGroups() {
            if (!genuineLimits.has(this)) throw new TypeError('Illegal invocation');
            return genuineLimits.get(this).maxBindGroups;
          }
          get maxBufferSize() {
            if (!genuineLimits.has(this)) throw new TypeError('Illegal invocation');
            return genuineLimits.get(this).maxBufferSize;
          }
        }
        class GPUAdapterInfo {
          get vendor() { return 'HOST_LEAK'; }
          get architecture() { return 'HOST_LEAK'; }
        }
        class GPUDevice {
          constructor() { genuineDevices.add(this); }
          get features() {
            if (!genuineDevices.has(this)) throw new TypeError('Illegal invocation');
            return new Set();
          }
          get limits() {
            if (!genuineDevices.has(this)) throw new TypeError('Illegal invocation');
            return new GPUSupportedLimits({ maxBindGroups: 4, maxBufferSize: 123456 });
          }
          get adapterInfo() {
            if (!genuineDevices.has(this)) throw new TypeError('Illegal invocation');
            return Object.create(GPUAdapterInfo.prototype);
          }
        }
        class GPUAdapter {
          constructor() { genuineAdapters.add(this); }
          get features() {
            if (!genuineAdapters.has(this)) throw new TypeError('Illegal invocation');
            return new Set();
          }
          get limits() {
            if (!genuineAdapters.has(this)) throw new TypeError('Illegal invocation');
            return new GPUSupportedLimits({ maxBindGroups: 4, maxBufferSize: 123456 });
          }
          get info() {
            if (!genuineAdapters.has(this)) throw new TypeError('Illegal invocation');
            return Object.create(GPUAdapterInfo.prototype);
          }
          async requestDevice() {
            if (!genuineAdapters.has(this)) throw new TypeError('Illegal invocation');
            return new GPUDevice();
          }
        }
        class GPU {
          async requestAdapter() {
            return new GPUAdapter();
          }
        }

        globalThis.WebGLRenderingContext = WebGLRenderingContext;
        globalThis.WebGL2RenderingContext = WebGL2RenderingContext;
        globalThis.GPUSupportedFeatures = GPUSupportedFeatures;
        globalThis.GPUSupportedLimits = GPUSupportedLimits;
        globalThis.GPUAdapterInfo = GPUAdapterInfo;
        globalThis.GPUAdapter = GPUAdapter;
        globalThis.GPUDevice = GPUDevice;
        globalThis.GPU = GPU;
        globalThis.navigator = { gpu: new GPU() };
      `,
        ctx,
      );

      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: m4MachineId,
          osPersona: 'macos',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        ctx,
      );

      const res = await vm.runInContext(
        `(async () => {
          const adapter = await navigator.gpu.requestAdapter();
          const device = await adapter.requestDevice();
          const gl1 = new WebGLRenderingContext();
          const gl2 = new WebGL2RenderingContext();

          const captureErr = (fn) => {
            try {
              fn();
              return 'NO_THROW';
            } catch (err) {
              return (err instanceof TypeError ? 'TypeError:' : 'Other:') + err.message;
            }
          };

          const forgedInfo = Object.create(GPUAdapterInfo.prototype);
          const forgedFeatures = Object.create(GPUSupportedFeatures.prototype);
          const forgedLimits = Object.create(GPUSupportedLimits.prototype);
          const forgedAdapter = Object.create(GPUAdapter.prototype);
          const forgedDevice = Object.create(GPUDevice.prototype);
          const forgedGl1 = Object.create(WebGLRenderingContext.prototype);
          const forgedGl2 = Object.create(WebGL2RenderingContext.prototype);

          return {
            adapterInfoOwnProps: Object.getOwnPropertyNames(adapter.info),
            adapterLimitsOwnProps: Object.getOwnPropertyNames(adapter.limits),
            adapterLimitsOwnSymbols: Object.getOwnPropertySymbols(adapter.limits).length,
            adapterFeaturesOwnProps: Object.getOwnPropertyNames(adapter.features),
            adapterFeaturesOwnSymbols: Object.getOwnPropertySymbols(adapter.features).length,
            deviceLimitsOwnProps: Object.getOwnPropertyNames(device.limits),
            deviceFeaturesOwnProps: Object.getOwnPropertyNames(device.features),
            limitsInstanceof: adapter.limits instanceof GPUSupportedLimits,
            featuresInstanceof: adapter.features instanceof GPUSupportedFeatures,
            preservedMaxBindGroups: adapter.limits.maxBindGroups,
            spoofedMaxBufferSize: adapter.limits.maxBufferSize,
            hasAstc: adapter.features.has('texture-compression-astc'),
            featureCount: adapter.features.size,
            iteratedFeaturesCount: Array.from(adapter.features).length,
            validGl1Vendor: gl1.getParameter(0x9245),
            validGl2Renderer: gl2.getParameter(0x9246),
            forgedChecks: {
              infoVendor: captureErr(() => Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'vendor').get.call(forgedInfo)),
              infoArch: captureErr(() => Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'architecture').get.call(forgedInfo)),
              featuresSize: captureErr(() => Object.getOwnPropertyDescriptor(GPUSupportedFeatures.prototype, 'size').get.call(forgedFeatures)),
              featuresHas: captureErr(() => GPUSupportedFeatures.prototype.has.call(forgedFeatures, 'texture-compression-astc')),
              featuresValues: captureErr(() => GPUSupportedFeatures.prototype.values.call({})),
              limitsMaxBuffer: captureErr(() => Object.getOwnPropertyDescriptor(GPUSupportedLimits.prototype, 'maxBufferSize').get.call(forgedLimits)),
              limitsMaxBindGroups: captureErr(() => Object.getOwnPropertyDescriptor(GPUSupportedLimits.prototype, 'maxBindGroups').get.call(forgedLimits)),
              adapterInfoForged: captureErr(() => Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'info').get.call(forgedAdapter)),
              adapterLimitsForged: captureErr(() => Object.getOwnPropertyDescriptor(GPUAdapter.prototype, 'limits').get.call(forgedAdapter)),
              deviceAdapterInfoForged: captureErr(() => Object.getOwnPropertyDescriptor(GPUDevice.prototype, 'adapterInfo').get.call(forgedDevice)),
              gl1GetParamForged: captureErr(() => WebGLRenderingContext.prototype.getParameter.call(forgedGl1, 0x9245)),
              gl1GetExtForged: captureErr(() => WebGLRenderingContext.prototype.getExtension.call(forgedGl1, 'UNALLOWED_EXT')),
              gl2GetParamForged: captureErr(() => WebGL2RenderingContext.prototype.getParameter.call(forgedGl2, 0x9246)),
            },
          };
        })()`,
        ctx,
      );

      expect(res.adapterInfoOwnProps).toEqual([]);
      expect(res.adapterLimitsOwnProps).toEqual([]);
      expect(res.adapterLimitsOwnSymbols).toBe(0);
      expect(res.adapterFeaturesOwnProps).toEqual([]);
      expect(res.adapterFeaturesOwnSymbols).toBe(0);
      expect(res.deviceLimitsOwnProps).toEqual([]);
      expect(res.deviceFeaturesOwnProps).toEqual([]);
      expect(res.limitsInstanceof).toBe(true);
      expect(res.featuresInstanceof).toBe(true);
      expect(res.preservedMaxBindGroups).toBe(4);
      expect(res.spoofedMaxBufferSize).toBeGreaterThan(123456);
      expect(res.hasAstc).toBe(true);
      expect(res.featureCount).toBe(res.iteratedFeaturesCount);
      expect(res.validGl1Vendor).toBe('Google Inc. (Apple)');
      expect(res.validGl2Renderer).toContain('Apple M4');

      for (const outcome of Object.values(res.forgedChecks)) {
        expect(outcome).toBe('TypeError:Illegal invocation');
      }

      // 2. Safe fallback when GPUSupportedFeatures / GPUSupportedLimits constructors do not exist in a minimal mock
      const minimalCtx = vm.createContext({});
      vm.runInContext(
        `
        globalThis.window = globalThis;
        class GPUAdapter {
          get features() { return new Set(); }
          get limits() { return { maxBindGroups: 4 }; }
          get info() { return {}; }
        }
        globalThis.GPUAdapter = GPUAdapter;
      `,
        minimalCtx,
      );
      vm.runInContext(
        buildDeepHardwareParityScript({
          machineId: m4MachineId,
          osPersona: 'macos',
          webglPolicy: 'native',
          canvasPolicy: 'native',
        }),
        minimalCtx,
      );
      const minimalRes = vm.runInContext(
        `(() => {
          const adapter = new GPUAdapter();
          return {
            hasAstc: adapter.features.has('texture-compression-astc'),
            maxBindGroups: adapter.limits.maxBindGroups,
            vendor: adapter.info.vendor,
          };
        })()`,
        minimalCtx,
      );
      expect(minimalRes.hasAstc).toBe(true);
      expect(minimalRes.maxBindGroups).toBe(4);
      expect(minimalRes.vendor).toBe('apple');
    });

    it('enforces WebIDL receiver brand checks on Navigator.prototype.webdriver and companion getters in Guest Chromium MV3 bundle', () => {
      const fp = generateFingerprintIdentity({ osPersona: 'linux' });
      const bundle = buildGuestChromiumMv3Bundle({
        identity: fp,
        timezone: 'America/New_York',
        locale: 'en-US',
        acceptLanguage: 'en-US,en;q=0.9',
        cpuCores: 8,
        memoryGb: 8,
      });

      // Scenario A: Native Navigator.prototype getters present with Blink-style internal brand slot
      const ctxWithOrig = vm.createContext({ Intl, Date });
      vm.runInContext(
        `
        globalThis.window = globalThis;
        const genuineNavs = new WeakSet();
        class Navigator {
          constructor() { genuineNavs.add(this); }
          get webdriver() {
            if (!genuineNavs.has(this)) throw new TypeError('Illegal invocation');
            return true;
          }
          get hardwareConcurrency() {
            if (!genuineNavs.has(this)) throw new TypeError('Illegal invocation');
            return 32;
          }
          get language() {
            if (!genuineNavs.has(this)) throw new TypeError('Illegal invocation');
            return 'C';
          }
        }
        class WorkerNavigator {}
        globalThis.Navigator = Navigator;
        globalThis.WorkerNavigator = WorkerNavigator;
        globalThis.navigator = new Navigator();
      `,
        ctxWithOrig,
      );
      vm.runInContext(bundle.injectMainJs, ctxWithOrig);

      const resA = vm.runInContext(
        `(() => {
          const captureErr = (fn) => {
            try {
              fn();
              return 'NO_THROW';
            } catch (err) {
              return (err instanceof TypeError ? 'TypeError:' : 'Other:') + err.message;
            }
          };
          const wdDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver');
          const hcDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency');
          const forgedNav = Object.create(Navigator.prototype);
          return {
            navWebdriver: navigator.webdriver,
            navCores: navigator.hardwareConcurrency,
            wdGetterStr: wdDesc.get.toString(),
            workerHasWebdriver: 'webdriver' in WorkerNavigator.prototype,
            wdOnPlainObj: captureErr(() => wdDesc.get.call({})),
            wdOnProto: captureErr(() => wdDesc.get.call(Navigator.prototype)),
            wdOnForged: captureErr(() => wdDesc.get.call(forgedNav)),
            hcOnPlainObj: captureErr(() => hcDesc.get.call({})),
            hcOnForged: captureErr(() => hcDesc.get.call(forgedNav)),
          };
        })()`,
        ctxWithOrig,
      );

      expect(resA.navWebdriver).toBe(false);
      expect(resA.navCores).toBe(8);
      expect(resA.wdGetterStr).toBe('function get webdriver() { [native code] }');
      expect(resA.workerHasWebdriver).toBe(false);
      expect(resA.wdOnPlainObj).toBe('TypeError:Illegal invocation');
      expect(resA.wdOnProto).toBe('TypeError:Illegal invocation');
      expect(resA.wdOnForged).toBe('TypeError:Illegal invocation');
      expect(resA.hcOnPlainObj).toBe('TypeError:Illegal invocation');
      expect(resA.hcOnForged).toBe('TypeError:Illegal invocation');

      // Scenario B: Minimal Navigator mock without pre-existing origDesc.get still rejects {} and forged receivers
      const ctxMinimal = vm.createContext({ Intl, Date });
      vm.runInContext(
        `
        globalThis.window = globalThis;
        class Navigator {}
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
      `,
        ctxMinimal,
      );
      vm.runInContext(bundle.injectMainJs, ctxMinimal);

      const resB = vm.runInContext(
        `(() => {
          const captureErr = (fn) => {
            try {
              fn();
              return 'NO_THROW';
            } catch (err) {
              return (err instanceof TypeError ? 'TypeError:' : 'Other:') + err.message;
            }
          };
          const wdDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver');
          return {
            navWebdriver: navigator.webdriver,
            wdOnPlainObj: captureErr(() => wdDesc.get.call({})),
            wdOnForged: captureErr(() => wdDesc.get.call(Object.create(Navigator.prototype))),
          };
        })()`,
        ctxMinimal,
      );

      expect(resB.navWebdriver).toBe(false);
      expect(resB.wdOnPlainObj).toBe('TypeError:Illegal invocation');
      expect(resB.wdOnForged).toBe('TypeError:Illegal invocation');
    });
  });
});
