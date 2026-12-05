import type { LocaleMode } from './schemas.js';

export class GeoAlignmentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GeoAlignmentError';
  }
}

const COUNTRY_TO_ENGLISH_LOCALE: Readonly<Record<string, { posix: string; browser: string }>> = {
  US: { posix: 'en_US.UTF-8', browser: 'en-US' },
  GB: { posix: 'en_GB.UTF-8', browser: 'en-GB' },
  CA: { posix: 'en_CA.UTF-8', browser: 'en-CA' },
  AU: { posix: 'en_AU.UTF-8', browser: 'en-AU' },
  NZ: { posix: 'en_NZ.UTF-8', browser: 'en-NZ' },
  IE: { posix: 'en_IE.UTF-8', browser: 'en-IE' },
  SG: { posix: 'en_SG.UTF-8', browser: 'en-SG' },
};

export const ENGLISH_POSIX_LOCALE_REGEX = /^en_[A-Z]{2}\.UTF-8$/;
export const ENGLISH_BROWSER_LANG_REGEX = /^en-[A-Z]{2}$/;
export const SUPPORTED_POSIX_LOCALE_REGEX = /^(?:en_[A-Z]{2}|zh_CN)\.UTF-8$/;
export const SUPPORTED_BROWSER_LANG_REGEX = /^(?:en-[A-Z]{2}|zh-CN)$/;

export function getDefaultLocaleForMode(localeMode: LocaleMode): {
  posixLocale: string;
  browserLang: string;
  acceptLanguage: string;
} {
  if (localeMode === 'zh_CN') {
    return {
      posixLocale: 'zh_CN.UTF-8',
      browserLang: 'zh-CN',
      acceptLanguage: 'zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7',
    };
  }
  return {
    posixLocale: 'en_US.UTF-8',
    browserLang: 'en-US',
    acceptLanguage: 'en-US,en;q=0.9',
  };
}

export function isAllowedPosixLocaleForMode(
  posixLocale: string,
  localeMode: LocaleMode = 'en_US',
): boolean {
  if (localeMode === 'zh_CN') {
    return posixLocale === 'zh_CN.UTF-8';
  }
  return ENGLISH_POSIX_LOCALE_REGEX.test(posixLocale);
}

export function isAllowedBrowserLangForMode(
  browserLang: string,
  localeMode: LocaleMode = 'en_US',
): boolean {
  if (localeMode === 'zh_CN') {
    return browserLang === 'zh-CN';
  }
  return ENGLISH_BROWSER_LANG_REGEX.test(browserLang);
}

export interface AlignedGeoLocale {
  tz: string;
  posixLocale: string;
  browserLang: string;
  acceptLanguage: string;
}

/**
 * Validates that a string is a recognized IANA timezone identifier (e.g. 'America/Los_Angeles').
 * Rejects empty strings, fixed numeric offsets like '+08:00', or control characters.
 */
export function isValidIanaTimezone(tz: string): boolean {
  const trimmed = tz.trim();
  if (!trimmed || trimmed.length > 64) return false;
  if (!/^[A-Za-z][A-Za-z0-9_+-]*(?:\/[A-Za-z0-9_+-]+)*$/.test(trimmed)) {
    return false;
  }
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: trimmed });
    return true;
  } catch {
    return false;
  }
}

/**
 * Enforces the mandatory invariant:
 * - TZ MUST come from the verified proxy exit node's IANA timezone (never host TZ).
 * - Locale defaults strictly to en_US.UTF-8 (or country-matched English locale), and ONLY emits
 *   zh_CN.UTF-8 when the user explicitly opts into `localeMode === 'zh_CN'` — never inherited from host env.
 */
export function resolveAlignedGeoLocale(
  egress: { timezone: string | null | undefined; countryCode?: string | null | undefined },
  localeMode: LocaleMode = 'en_US',
): AlignedGeoLocale {
  const rawTz = egress.timezone?.trim() ?? '';
  if (!rawTz || !isValidIanaTimezone(rawTz)) {
    throw new GeoAlignmentError(
      `Proxy exit node did not provide a valid IANA timezone (got "${rawTz || 'empty'}"); aborting profile launch to prevent timezone leak.`,
    );
  }

  const canonicalTz = new Intl.DateTimeFormat('en-US', { timeZone: rawTz }).resolvedOptions()
    .timeZone;
  if (!canonicalTz || !isValidIanaTimezone(canonicalTz)) {
    throw new GeoAlignmentError(
      `Proxy exit node timezone "${rawTz}" resolved to invalid IANA timezone "${canonicalTz || 'empty'}"; aborting profile launch to prevent timezone leak.`,
    );
  }

  if (localeMode === 'zh_CN') {
    return {
      tz: canonicalTz,
      posixLocale: 'zh_CN.UTF-8',
      browserLang: 'zh-CN',
      acceptLanguage: 'zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7',
    };
  }

  const cc = egress.countryCode?.trim().toUpperCase() ?? 'US';
  const mapped =
    localeMode === 'auto-english-by-country'
      ? (COUNTRY_TO_ENGLISH_LOCALE[cc] ?? COUNTRY_TO_ENGLISH_LOCALE.US!)
      : COUNTRY_TO_ENGLISH_LOCALE.US!;

  const acceptLanguage =
    mapped.browser === 'en-US' ? 'en-US,en;q=0.9' : `${mapped.browser},en-US;q=0.9,en;q=0.8`;

  return {
    tz: canonicalTz,
    posixLocale: mapped.posix,
    browserLang: mapped.browser,
    acceptLanguage,
  };
}
