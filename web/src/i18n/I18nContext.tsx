import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { CORE_DICTIONARIES, type MessageKey } from './dictionaries'
import { getEffectiveLocale, loadStoredPreference, resolveBrowserLocale, saveStoredPreference } from './detect'
import { translatePhraseText } from './phrases'
import type { Locale, LocalePreference } from './types'

interface I18nContextValue {
  locale: Locale
  preference: LocalePreference
  browserLocale: Locale
  setPreference: (pref: LocalePreference) => void
  t: (key: MessageKey, params?: Record<string, string | number>) => string
}

const I18nContext = createContext<I18nContextValue>({
  locale: 'zh-CN',
  preference: 'auto',
  browserLocale: 'zh-CN',
  setPreference: () => {},
  t: (key) => CORE_DICTIONARIES['zh-CN'][key] || key,
})

const SKIP_TAGS = new Set(['CODE', 'PRE', 'SCRIPT', 'STYLE', 'TEXTAREA', 'NOSCRIPT'])

function shouldSkipNode(node: Node | null): boolean {
  let el: Element | null = node instanceof Element ? node : node?.parentElement || null
  while (el) {
    if (SKIP_TAGS.has(el.tagName)) return true
    if (el.getAttribute('data-no-i18n') === 'true') return true
    if (
      el.classList.contains('xterm') ||
      el.classList.contains('ap-player') ||
      el.classList.contains('asciinema-player')
    ) {
      return true
    }
    el = el.parentElement
  }
  return false
}

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [preference, setPrefState] = useState<LocalePreference>(() => loadStoredPreference())
  const [browserLocale, setBrowserLocale] = useState<Locale>(() => resolveBrowserLocale())

  // 监听浏览器语言偏好动态变化（如用户在浏览器设置中切换语言）
  useEffect(() => {
    const onLangChange = () => setBrowserLocale(resolveBrowserLocale())
    window.addEventListener('languagechange', onLangChange)
    return () => window.removeEventListener('languagechange', onLangChange)
  }, [])

  const locale = useMemo<Locale>(
    () => getEffectiveLocale(preference, [browserLocale]),
    [preference, browserLocale]
  )

  const setPreference = useCallback((next: LocalePreference) => {
    saveStoredPreference(next)
    setPrefState(next)
  }, [])

  const t = useCallback(
    (key: MessageKey, params?: Record<string, string | number>): string => {
      const dict = CORE_DICTIONARIES[locale] || CORE_DICTIONARIES.en
      let text = dict[key] ?? CORE_DICTIONARIES.en[key] ?? CORE_DICTIONARIES['zh-CN'][key] ?? key
      if (params) {
        for (const [k, v] of Object.entries(params)) {
          text = text.split(`{${k}}`).join(String(v))
        }
      }
      return text
    },
    [locale]
  )

  // 同步 HTML lang 属性与页面标题
  useEffect(() => {
    document.documentElement.lang = locale
    document.title = t('app.title')
  }, [locale, t])

  // 为全站深层子页面/弹窗中的中文静态标签与 placeholder 提供无侵入自动本地化，切换回 zh-CN 时 100% 还原
  useEffect(() => {
    const root = document.getElementById('root')
    if (!root) return

    const origTextMap = ((window as unknown as { __opAuditOrigText?: WeakMap<Text, string> }).__opAuditOrigText ||=
      new WeakMap<Text, string>())
    const origPlaceholderMap = ((
      window as unknown as { __opAuditOrigPh?: WeakMap<Element, string> }
    ).__opAuditOrigPh ||= new WeakMap<Element, string>())
    const origTitleMap = ((
      window as unknown as { __opAuditOrigTitle?: WeakMap<Element, string> }
    ).__opAuditOrigTitle ||= new WeakMap<Element, string>())

    let applying = false

    const processTextNode = (node: Text) => {
      if (shouldSkipNode(node)) return
      const cur = node.nodeValue || ''
      if (!cur.trim()) return

      if (locale === 'zh-CN') {
        const orig = origTextMap.get(node)
        if (orig !== undefined && orig !== cur) {
          node.nodeValue = orig
        }
        return
      }

      let base = origTextMap.get(node)
      // 若 React 渲染了全新的中文文本，刷新原始缓存
      if (base === undefined || (/[\u4e00-\u9fff]/.test(cur) && cur !== translatePhraseText(base, locale))) {
        base = cur
        origTextMap.set(node, base)
      }
      const next = translatePhraseText(base, locale)
      if (next !== cur) {
        node.nodeValue = next
      }
    }

    const processElementAttrs = (el: Element) => {
      if (shouldSkipNode(el)) return

      const ph = el.getAttribute('placeholder')
      if (ph !== null) {
        if (locale === 'zh-CN') {
          const orig = origPlaceholderMap.get(el)
          if (orig !== undefined && orig !== ph) el.setAttribute('placeholder', orig)
        } else {
          let base = origPlaceholderMap.get(el)
          if (base === undefined || (/[\u4e00-\u9fff]/.test(ph) && ph !== translatePhraseText(base, locale))) {
            base = ph
            origPlaceholderMap.set(el, base)
          }
          const next = translatePhraseText(base, locale)
          if (next !== ph) el.setAttribute('placeholder', next)
        }
      }

      const title = el.getAttribute('title')
      if (title !== null) {
        if (locale === 'zh-CN') {
          const orig = origTitleMap.get(el)
          if (orig !== undefined && orig !== title) el.setAttribute('title', orig)
        } else {
          let base = origTitleMap.get(el)
          if (base === undefined || (/[\u4e00-\u9fff]/.test(title) && title !== translatePhraseText(base, locale))) {
            base = title
            origTitleMap.set(el, base)
          }
          const next = translatePhraseText(base, locale)
          if (next !== title) el.setAttribute('title', next)
        }
      }
    }

    const walk = (target: Node) => {
      if (target.nodeType === Node.TEXT_NODE) {
        processTextNode(target as Text)
        return
      }
      if (target.nodeType === Node.ELEMENT_NODE) {
        const el = target as Element
        if (shouldSkipNode(el)) return
        processElementAttrs(el)
        const walker = document.createTreeWalker(el, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT)
        let cur: Node | null = walker.nextNode()
        while (cur) {
          if (cur.nodeType === Node.TEXT_NODE) {
            processTextNode(cur as Text)
          } else if (cur.nodeType === Node.ELEMENT_NODE) {
            processElementAttrs(cur as Element)
          }
          cur = walker.nextNode()
        }
      }
    }

    const runWalk = (node: Node) => {
      if (applying) return
      applying = true
      try {
        walk(node)
      } finally {
        applying = false
      }
    }

    runWalk(root)

    if (locale === 'zh-CN') {
      return
    }

    const observer = new MutationObserver((mutations) => {
      if (applying) return
      applying = true
      try {
        for (const m of mutations) {
          if (m.type === 'characterData' && m.target.nodeType === Node.TEXT_NODE) {
            processTextNode(m.target as Text)
          } else if (m.type === 'childList') {
            m.addedNodes.forEach((n) => walk(n))
          }
        }
      } finally {
        applying = false
      }
    })
    observer.observe(root, { childList: true, subtree: true, characterData: true })
    return () => observer.disconnect()
  }, [locale])

  return (
    <I18nContext.Provider value={{ locale, preference, browserLocale, setPreference, t }}>
      {children}
    </I18nContext.Provider>
  )
}

export function useI18n() {
  return useContext(I18nContext)
}
