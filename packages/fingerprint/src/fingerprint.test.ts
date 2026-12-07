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
  DISPLAY_PRESETS,
  HARDWARE_CATALOG,
  HARDWARE_GPU_TUPLES,
  OS_STANDARD_FONTS_BY_PERSONA,
  RESERVED_GUEST_USERS,
  UPPER_ALPHANUM,
  buildChromiumFingerprintArgs,
  buildDeepHardwareParityScript,
  buildGuestChromiumMv3Bundle,
  cloneFingerprintIdentity,
  generateFingerprint,
  generateFingerprintIdentity,
  generateHostname,
  generateLocallyAdministeredMac,
  randomIntUniform,
  randomStringFromAlphabet,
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
  });
});
