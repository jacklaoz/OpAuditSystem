import { useEffect, useMemo, useState } from 'react'

interface Props {
  enabled: boolean
  prefixText?: string
  webUsername: string
  clientIP?: string
  targetLabel: string
  isLightTheme?: boolean
}

function nowStamp(): string {
  const d = new Date()
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function TerminalWatermark({
  enabled,
  prefixText,
  webUsername,
  clientIP,
  targetLabel,
  isLightTheme = false,
}: Props) {
  const [stamp, setStamp] = useState(nowStamp)

  useEffect(() => {
    if (!enabled) return
    const timer = window.setInterval(() => setStamp(nowStamp()), 60000)
    return () => window.clearInterval(timer)
  }, [enabled])

  const bgImage = useMemo(() => {
    if (!enabled) return ''
    const line1 = [prefixText?.trim() || 'eBPF Audit', `@${webUsername || 'user'}`, clientIP || '']
      .filter(Boolean)
      .join(' · ')
    const line2 = `${targetLabel} · ${stamp}`
    const esc = (s: string) =>
      s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

    const fill = isLightTheme ? 'rgba(15, 23, 42, 0.085)' : 'rgba(226, 232, 240, 0.085)'
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="380" height="220">
      <g transform="translate(190,110) rotate(-22)" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, sans-serif">
        <text x="0" y="-8" fill="${fill}" font-size="13" font-weight="600">${esc(line1)}</text>
        <text x="0" y="12" fill="${fill}" font-size="11">${esc(line2)}</text>
      </g>
    </svg>`
    return `url("data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}")`
  }, [enabled, prefixText, webUsername, clientIP, targetLabel, stamp, isLightTheme])

  if (!enabled) return null

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none select-none absolute inset-0 z-10"
      style={{
        backgroundImage: bgImage,
        backgroundRepeat: 'repeat',
      }}
    />
  )
}
