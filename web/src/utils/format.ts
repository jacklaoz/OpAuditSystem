export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let idx = 0
  let v = bytes
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024
    idx++
  }
  return `${v < 10 && idx > 0 ? v.toFixed(1) : Math.round(v)} ${units[idx]}`
}

export function formatDuration(sec: number): string {
  if (!sec || sec < 0) return '00:00'
  const total = Math.floor(sec)
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  if (h > 0) {
    return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
  }
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
}

export function formatRelSec(sec: number): string {
  const m = Math.floor(sec / 60)
  const s = (sec % 60).toFixed(1).padStart(4, '0')
  return `${String(m).padStart(2, '0')}:${s}`
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function severityBadgeClass(sev: string): string {
  switch (sev?.toUpperCase()) {
    case 'CRITICAL':
      return 'bg-rose-100 text-rose-800 border border-rose-200'
    case 'HIGH':
      return 'bg-orange-100 text-orange-800 border border-orange-200'
    case 'MEDIUM':
      return 'bg-amber-100 text-amber-800 border border-amber-200'
    case 'LOW':
      return 'bg-sky-100 text-sky-800 border border-sky-200'
    default:
      return 'bg-slate-100 text-slate-700 border border-slate-200'
  }
}

export function eventStatusLabel(status: string): { text: string; cls: string } {
  switch (status) {
    case 'open':
      return { text: '待处置', cls: 'bg-rose-50 text-rose-700 border border-rose-200' }
    case 'acknowledged':
      return { text: '已确认', cls: 'bg-amber-50 text-amber-700 border border-amber-200' }
    case 'resolved':
      return { text: '已处置', cls: 'bg-emerald-50 text-emerald-700 border border-emerald-200' }
    case 'false_positive':
      return { text: '误报忽略', cls: 'bg-slate-100 text-slate-600 border border-slate-200' }
    default:
      return { text: status, cls: 'bg-slate-100 text-slate-600' }
  }
}
