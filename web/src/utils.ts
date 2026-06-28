export function esc(s: string): string {
  if (!s) return ''
  const d = document.createElement('div')
  d.textContent = s
  return d.innerHTML
}

export function timeAgo(dateStr?: string | null): string {
  if (!dateStr) return '-'
  const d = new Date(dateStr).getTime()
  const now = Date.now()
  const diff = Math.floor((now - d) / 1000)
  if (diff < 5) return '刚刚'
  if (diff < 60) return diff + 's'
  if (diff < 3600) return Math.floor(diff / 60) + 'm'
  if (diff < 86400) return Math.floor(diff / 3600) + 'h'
  return Math.floor(diff / 86400) + 'd'
}

export function fmtDuration(ms?: number | null): string {
  if (!ms) return '-'
  if (ms < 1000) return ms + 'ms'
  const s = Math.floor(ms / 1000)
  if (s < 60) return s + 's'
  const m = Math.floor(s / 60)
  const rs = s % 60
  if (m < 60) return m + 'm ' + rs + 's'
  return Math.floor(m / 60) + 'h ' + (m % 60) + 'm'
}

export function sevBadge(severity: string): { text: string; type: string } {
  const map: Record<string, string> = { critical: 'danger', high: 'warning', medium: '', low: 'info', info: 'success' }
  return { text: severity || 'info', type: map[severity] || 'info' }
}

export function statusBadge(status: string): { text: string; type: string } {
  const map: Record<string, string> = {
    online: 'success', offline: 'info', busy: 'warning', provisioning: '', terminating: 'danger',
    running: '', pending: 'warning', queued: 'info', completed: 'success', failed: 'danger', cancelled: 'info',
    open: 'danger', confirmed: 'warning', fixed: 'success', false_positive: 'info', accepted: '',
    active: 'success', inactive: 'info', archived: '',
  }
  return { text: status || '-', type: map[status] || '' }
}
