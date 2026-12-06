import { describe, expect, it, vi } from 'vitest';
import {
  AudioDeviceIdentitySchema,
  DisplayIdentitySchema,
  FingerprintIdentitySchema,
  HostnameSchema,
  LocallyAdministeredUnicastMacSchema,
  type FingerprintIdentity,
} from '@claudedeck/shared';

import * as randomMod from './random.js';

import {
  AUDIO_MODELS_CATALOG,
  DISPLAY_PRESETS,
  HARDWARE_CATALOG,
  RESERVED_GUEST_USERS,
  UPPER_ALPHANUM,
  buildChromiumFingerprintArgs,
  cloneFingerprintIdentity,
  generateFingerprint,
  generateFingerprintIdentity,
  generateHostname,
  generateLocallyAdministeredMac,
  randomIntUniform,
  randomStringFromAlphabet,
  rotateFingerprintIdentity,
  selectCoherentHardwareForExplicitHostname,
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
});
