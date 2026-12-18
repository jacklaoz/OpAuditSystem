import { useEffect, useRef, useState } from 'react'
import { Check, ChevronDown, Globe } from 'lucide-react'
import { useI18n } from '../i18n/I18nContext'
import { LOCALE_OPTIONS, type LocalePreference } from '../i18n/types'

interface Props {
  variant?: 'light' | 'dark'
}

export function LanguageSwitcher({ variant = 'light' }: Props) {
  const { locale, preference, browserLocale, setPreference, t } = useI18n()
  const [open, setOpen] = useState(false)
  const boxRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocClick)
    return () => document.removeEventListener('mousedown', onDocClick)
  }, [])

  const currentOpt = LOCALE_OPTIONS.find((o) => o.code === locale) || LOCALE_OPTIONS[0]
  const browserOpt = LOCALE_OPTIONS.find((o) => o.code === browserLocale) || LOCALE_OPTIONS[3]

  const choose = (pref: LocalePreference) => {
    setPreference(pref)
    setOpen(false)
  }

  const btnClass =
    variant === 'dark'
      ? 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800/90 hover:bg-slate-700/90 text-slate-200 border border-slate-700 transition-colors'
      : 'inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 transition-colors'

  const menuClass =
    variant === 'dark'
      ? 'absolute right-0 mt-1.5 w-56 rounded-xl bg-slate-900 border border-slate-700 shadow-2xl py-1.5 z-50 text-slate-200'
      : 'absolute right-0 mt-1.5 w-56 rounded-xl bg-white border border-slate-200 shadow-xl py-1.5 z-50 text-slate-700'

  const itemHover = variant === 'dark' ? 'hover:bg-slate-800' : 'hover:bg-slate-50'
  const dividerClass = variant === 'dark' ? 'border-slate-800' : 'border-slate-100'
  const mutedClass = variant === 'dark' ? 'text-slate-400' : 'text-slate-400'

  return (
    <div ref={boxRef} className="relative" data-no-i18n="true">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className={btnClass}
        title={`${t('lang.label')}: ${currentOpt.nativeName}`}
      >
        <Globe className="h-3.5 w-3.5 text-indigo-500 shrink-0" />
        <span>{currentOpt.shortLabel}</span>
        {preference === 'auto' && (
          <span className={`text-[10px] ${mutedClass}`}>({t('lang.autoShort')})</span>
        )}
        <ChevronDown className="h-3 w-3 opacity-60" />
      </button>

      {open && (
        <div className={menuClass}>
          <button
            type="button"
            onClick={() => choose('auto')}
            className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 ${itemHover}`}
          >
            <div className="min-w-0">
              <div className="font-medium truncate">{t('lang.auto')}</div>
              <div className={`text-[10px] truncate ${mutedClass}`}>
                Browser → {browserOpt.nativeName}
              </div>
            </div>
            {preference === 'auto' && <Check className="h-3.5 w-3.5 text-indigo-500 shrink-0" />}
          </button>

          <div className={`my-1 border-t ${dividerClass}`} />

          {LOCALE_OPTIONS.map((opt) => {
            const active = preference === opt.code
            return (
              <button
                key={opt.code}
                type="button"
                onClick={() => choose(opt.code)}
                className={`w-full px-3 py-1.5 text-left text-xs flex items-center justify-between gap-2 ${itemHover}`}
              >
                <div className="min-w-0">
                  <span className="font-medium">{opt.nativeName}</span>
                  <span className={`ml-1.5 text-[10px] ${mutedClass}`}>{opt.code}</span>
                </div>
                {active && <Check className="h-3.5 w-3.5 text-indigo-500 shrink-0" />}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
