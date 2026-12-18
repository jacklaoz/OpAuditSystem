import { isSupportedLocale, type Locale, type LocalePreference } from './types'

export const LANG_STORAGE_KEY = 'op_audit_lang'

/**
 * 根据浏览器语言列表自动匹配最贴近的内置语种：
 * - zh-HK / zh-MO / zh-Hant-HK -> zh-HK
 * - zh-TW / zh-Hant / zh-Hant-TW -> zh-TW
 * - zh / zh-CN / zh-SG / zh-Hans -> zh-CN
 * - fr / ja / ko / es -> 对应语种
 * - 其余或未识别语言 -> en
 */
export function resolveBrowserLocale(languages?: readonly string[]): Locale {
  const candidates: string[] = []
  if (languages !== undefined) {
    candidates.push(...languages)
  } else if (typeof navigator !== 'undefined') {
    if (Array.isArray(navigator.languages) && navigator.languages.length > 0) {
      candidates.push(...navigator.languages)
    }
    if (navigator.language) {
      candidates.push(navigator.language)
    }
  }

  for (const raw of candidates) {
    if (!raw) continue
    const norm = raw.trim().toLowerCase().replace(/_/g, '-')
    if (!norm) continue

    if (norm === 'zh-hk' || norm === 'zh-mo' || norm.startsWith('zh-hant-hk') || norm.startsWith('zh-hant-mo')) {
      return 'zh-HK'
    }
    if (norm === 'zh-tw' || norm === 'zh-hant' || norm.startsWith('zh-hant-tw')) {
      return 'zh-TW'
    }
    if (norm === 'zh' || norm === 'zh-cn' || norm === 'zh-sg' || norm.startsWith('zh-hans') || norm.startsWith('zh-')) {
      return 'zh-CN'
    }
    if (norm === 'fr' || norm.startsWith('fr-')) return 'fr'
    if (norm === 'ja' || norm.startsWith('ja-')) return 'ja'
    if (norm === 'ko' || norm.startsWith('ko-')) return 'ko'
    if (norm === 'es' || norm.startsWith('es-')) return 'es'
    if (norm === 'en' || norm.startsWith('en-')) return 'en'
  }
  return 'en'
}

export function loadStoredPreference(): LocalePreference {
  try {
    if (typeof localStorage === 'undefined') return 'auto'
    const saved = localStorage.getItem(LANG_STORAGE_KEY)
    if (!saved || saved === 'auto') return 'auto'
    if (isSupportedLocale(saved)) return saved
  } catch {
    // ignore storage errors
  }
  return 'auto'
}

export function saveStoredPreference(pref: LocalePreference): void {
  try {
    if (typeof localStorage === 'undefined') return
    if (pref === 'auto') {
      localStorage.removeItem(LANG_STORAGE_KEY)
    } else {
      localStorage.setItem(LANG_STORAGE_KEY, pref)
    }
  } catch {
    // ignore storage errors
  }
}

export function getEffectiveLocale(pref: LocalePreference, browserLangs?: readonly string[]): Locale {
  if (pref !== 'auto' && isSupportedLocale(pref)) {
    return pref
  }
  return resolveBrowserLocale(browserLangs)
}
