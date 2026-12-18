export type Locale = 'zh-CN' | 'zh-HK' | 'zh-TW' | 'en' | 'fr' | 'ja' | 'ko' | 'es'

export type LocalePreference = 'auto' | Locale

export interface LocaleOption {
  code: Locale
  nativeName: string
  shortLabel: string
  regionHint: string
}

export const LOCALE_OPTIONS: readonly LocaleOption[] = [
  { code: 'zh-CN', nativeName: '简体中文', shortLabel: '简中', regionHint: '中国大陆' },
  { code: 'zh-HK', nativeName: '繁體中文（香港）', shortLabel: '繁體 HK', regionHint: '香港 / 澳門' },
  { code: 'zh-TW', nativeName: '繁體中文（台灣）', shortLabel: '繁體 TW', regionHint: '台灣' },
  { code: 'en', nativeName: 'English', shortLabel: 'EN', regionHint: 'International' },
  { code: 'fr', nativeName: 'Français', shortLabel: 'FR', regionHint: 'France' },
  { code: 'ja', nativeName: '日本語', shortLabel: '日本語', regionHint: 'Japan' },
  { code: 'ko', nativeName: '한국어', shortLabel: '한국어', regionHint: 'Korea' },
  { code: 'es', nativeName: 'Español', shortLabel: 'ES', regionHint: 'España / LatAm' },
] as const

export const ALL_LOCALES: readonly Locale[] = LOCALE_OPTIONS.map((o) => o.code)

export function isSupportedLocale(v: string | null | undefined): v is Locale {
  if (!v) return false
  return ALL_LOCALES.includes(v as Locale)
}
