import { ref } from 'vue'
import { t, fmtLocaleDate } from '../i18n'

export interface ToastMsg {
  id: number
  text: string
  kind: 'ok' | 'err' | 'info'
}

export interface SessionMeta {
  session_id: string
  expires_at: number
  idle_expires_at: number
  warning_secs: number
  server_offset_secs: number
}

export const csrfToken = ref<string>('')
export const authUser = ref<{ username: string; role: string } | null>(null)
export const sessionMeta = ref<SessionMeta | null>(null)
export const sessionExpiredNotice = ref<boolean>(false)
export const toasts = ref<ToastMsg[]>([])

let nextToast = 1
let csrfSyncInFlight: Promise<boolean> | null = null
let activeAbortControllers = new Set<AbortController>()
let cleanupCallbacks: Array<() => void> = []
let onUnauthorizedHandler: ((reasonKey: string) => void) | null = null
let authChannel: BroadcastChannel | null = null

try {
  if (typeof BroadcastChannel !== 'undefined') {
    authChannel = new BroadcastChannel('aegis_auth')
  }
} catch {
  authChannel = null
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const PUBLIC_AUTH_PATHS = new Set(['/api/v1/auth/login', '/api/v1/auth/setup'])

export function setUnauthorizedHandler(fn: (reasonKey: string) => void) {
  onUnauthorizedHandler = fn
}

export function registerAuthCleanup(fn: () => void): () => void {
  cleanupCallbacks.push(fn)
  return () => {
    cleanupCallbacks = cleanupCallbacks.filter(c => c !== fn)
  }
}

export function runAuthCleanups() {
  for (const c of [...activeAbortControllers]) {
    try { c.abort() } catch {}
  }
  activeAbortControllers.clear()
  for (const fn of [...cleanupCallbacks]) {
    try { fn() } catch {}
  }
}

export function broadcastLogout(reasonKey = 'session.expired') {
  try {
    authChannel?.postMessage({ type: 'logout', reasonKey, ts: Date.now() })
    // Timestamp-only event fallback (NEVER store auth tokens in localStorage!)
    localStorage.setItem('aegis_logout_evt', `${Date.now()}:${reasonKey}`)
  } catch {}
}

export function listenCrossTabAuth(onLogout: (reasonKey: string) => void) {
  const onMsg = (ev: MessageEvent) => {
    if (ev.data?.type === 'logout') onLogout(ev.data.reasonKey || 'session.expired')
  }
  const onStorage = (ev: StorageEvent) => {
    if (ev.key === 'aegis_logout_evt' && ev.newValue) {
      const reason = ev.newValue.split(':').slice(1).join(':') || 'session.expired'
      onLogout(reason)
    }
  }
  authChannel?.addEventListener('message', onMsg)
  window.addEventListener('storage', onStorage)
  return () => {
    authChannel?.removeEventListener('message', onMsg)
    window.removeEventListener('storage', onStorage)
  }
}

export function applyAuthPayload(payload: any) {
  if (!payload) return
  const tok = payload?.user?.csrf_token || payload?.csrf_token || ''
  if (tok) csrfToken.value = tok
  const u = payload?.user?.username || payload?.username
  const r = payload?.user?.role || payload?.role
  if (u) authUser.value = { username: u, role: r || 'Administrator' }
  const exp = Number(payload?.expires_at || 0)
  const idle = Number(payload?.idle_expires_at || exp || 0)
  const warn = Number(payload?.warning_secs || 120)
  const st = Number(payload?.server_time || 0)
  if (exp > 0) {
    sessionMeta.value = {
      session_id: payload?.session_id || payload?.user?.session_id || '',
      expires_at: exp,
      idle_expires_at: idle,
      warning_secs: warn,
      server_offset_secs: st > 0 ? st - Math.floor(Date.now() / 1000) : 0,
    }
  }
  sessionExpiredNotice.value = false
}

export function clearAuthState(markExpired = false) {
  csrfToken.value = ''
  authUser.value = null
  sessionMeta.value = null
  if (markExpired) sessionExpiredNotice.value = true
  runAuthCleanups()
}

export function notify(text: string, kind: 'ok' | 'err' | 'info' = 'ok') {
  const id = nextToast++
  toasts.value.push({ id, text, kind })
  setTimeout(() => {
    toasts.value = toasts.value.filter(x => x.id !== id)
  }, kind === 'err' ? 6500 : 4000)
}

function handleSessionInvalid(path: string, code: string) {
  if (PUBLIC_AUTH_PATHS.has(path) || path === '/api/v1/auth/logout') return
  const wasAuthed = !!authUser.value
  clearAuthState(true)
  if (wasAuthed) {
    broadcastLogout(code === 'session_expired' ? 'session.expired' : 'errors.auth_required')
  }
  if (onUnauthorizedHandler) {
    onUnauthorizedHandler('session.expired')
  }
}

async function hydrateCsrfTokenOnce(): Promise<boolean> {
  if (csrfToken.value) return true
  if (csrfSyncInFlight) return csrfSyncInFlight
  csrfSyncInFlight = (async () => {
    try {
      const res = await fetch('/api/v1/auth/status', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'X-Aegis-Poll': '1' },
      })
      if (!res.ok) return false
      const data = await res.json()
      if (data?.authenticated) {
        applyAuthPayload(data)
        return !!csrfToken.value
      }
      if (data?.code === 'session_expired') {
        handleSessionInvalid('/api/v1/auth/status', 'session_expired')
      }
      return false
    } catch {
      return false
    } finally {
      csrfSyncInFlight = null
    }
  })()
  return csrfSyncInFlight
}

function formatApiError(status: number, data: any): string {
  const code = data?.code || ''
  const raw = data?.error || data?.message || ''
  if (status === 401) {
    if (code === 'invalid_credentials') return t('errors.invalid_credentials')
    if (code === 'session_expired') return t('session.expired')
    return t('errors.auth_required')
  }
  if (code === 'account_disabled') return t('errors.account_disabled')
  if (status === 429 || code === 'rate_limited') return t('errors.rate_limited')
  if (code === 'csrf_missing') return t('errors.csrf_missing')
  if (code === 'csrf_invalid') return t('errors.csrf_invalid')
  if (code === 'csrf_origin_mismatch') return t('errors.csrf_origin_mismatch')
  if (status === 403) return raw ? `${t('errors.forbidden')} (${raw})` : t('errors.forbidden')
  if (status === 400) return raw ? t('errors.validation', { detail: raw }) : t('errors.generic', { status })
  if (status >= 500) return t('errors.server', { status, detail: raw || 'internal error' })
  return raw || t('errors.generic', { status })
}

export async function api<T = any>(path: string, method = 'GET', body?: any, opts?: { isPoll?: boolean }): Promise<T> {
  const upper = method.toUpperCase()
  const isMutation = !SAFE_METHODS.has(upper)
  if (isMutation && !PUBLIC_AUTH_PATHS.has(path) && !csrfToken.value) {
    await hydrateCsrfTokenOnce()
  }
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (opts?.isPoll) headers['X-Aegis-Poll'] = '1'
  if (isMutation && !PUBLIC_AUTH_PATHS.has(path) && csrfToken.value) {
    headers['X-CSRF-Token'] = csrfToken.value
  }
  const ac = new AbortController()
  activeAbortControllers.add(ac)
  let res: Response
  try {
    res = await fetch(path, {
      method: upper,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: 'same-origin',
      cache: 'no-store',
      signal: ac.signal,
    })
  } catch (e: any) {
    activeAbortControllers.delete(ac)
    if (e?.name === 'AbortError') throw e
    const ne: any = new Error(t('errors.network'))
    ne.status = 0
    ne.code = 'network_error'
    throw ne
  } finally {
    activeAbortControllers.delete(ac)
  }
  const text = await res.text()
  let data: any = null
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    data = { raw: text }
  }
  if (!res.ok) {
    // CRITICAL: Distinguish HTTP 401 (expired/invalid session) from 403 (CSRF/RBAC), 429, 503, network error!
    if (res.status === 401 && !PUBLIC_AUTH_PATHS.has(path)) {
      handleSessionInvalid(path, data?.code || 'auth_required')
    }
    const err: any = new Error(formatApiError(res.status, data))
    err.status = res.status
    err.code = data?.code
    throw err
  }
  return data as T
}

export async function apiPoll<T = any>(path: string): Promise<T> {
  return api<T>(path, 'GET', undefined, { isPoll: true })
}

export async function streamAiChat(
  prompt: string,
  onMeta: (m: any) => void,
  onDelta: (d: string) => void,
  onDone: () => void,
) {
  if (!csrfToken.value) await hydrateCsrfTokenOnce()
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (csrfToken.value) headers['X-CSRF-Token'] = csrfToken.value
  const ac = new AbortController()
  activeAbortControllers.add(ac)
  try {
    const res = await fetch('/api/v1/ai/chat/stream', {
      method: 'POST',
      headers,
      body: JSON.stringify({ prompt }),
      credentials: 'same-origin',
      cache: 'no-store',
      signal: ac.signal,
    })
    if (res.status === 401) {
      handleSessionInvalid('/api/v1/ai/chat/stream', 'session_expired')
      throw new Error(t('session.expired'))
    }
    if (!res.ok || !res.body) {
      throw new Error(t('errors.generic', { status: res.status }))
    }
    const reader = res.body.getReader()
    const decoder = new TextDecoder()
    let buf = ''
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      buf += decoder.decode(value, { stream: true })
      const blocks = buf.split('\n\n')
      buf = blocks.pop() || ''
      for (const blk of blocks) {
        let ev = 'message'
        let raw = ''
        for (const line of blk.split('\n')) {
          if (line.startsWith('event:')) ev = line.slice(6).trim()
          if (line.startsWith('data:')) raw += line.slice(5).trim()
        }
        if (!raw) continue
        try {
          const obj = JSON.parse(raw)
          if (ev === 'meta') onMeta(obj)
          else if (ev === 'delta') onDelta(obj.delta || '')
          else if (ev === 'done') onDone()
        } catch {}
      }
    }
    onDone()
  } finally {
    activeAbortControllers.delete(ac)
  }
}

export function fmtBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return t('common.na')
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let v = Number(bytes)
  let i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

export function fmtEpoch(ts?: number | string | null): string {
  return fmtLocaleDate(ts)
}

export function fmtDuration(secs?: number | null): string {
  if (secs === null || secs === undefined) return t('common.na')
  const s = Math.max(0, Math.floor(secs))
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d}d ${h}h ${m}m`
  if (h > 0) return `${h}h ${m}m`
  if (m > 0) return `${m}m ${s % 60}s`
  return `${s}s`
}

export function downloadText(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
