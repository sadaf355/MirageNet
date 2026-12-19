// Phase 10: bearer-token auth for the dashboard. The token lives in sessionStorage (cleared when the tab
// closes). fetch() is wrapped once so every existing call to /api/* carries the token without edits.
const API_BASE: string = import.meta.env.VITE_API_BASE_URL ?? ''
const KEY = 'miragenet.token'

export const getToken = (): string | null => { try { return sessionStorage.getItem(KEY) } catch { return null } }
export const setToken = (t: string) => { try { sessionStorage.setItem(KEY, t) } catch { /* storage unavailable */ } }
export const clearToken = () => { try { sessionStorage.removeItem(KEY) } catch { /* storage unavailable */ } }

/** Browsers cannot set headers on WebSocket handshakes or plain download links, so those use a query token. */
export function withToken(url: string): string {
  const t = getToken()
  return t ? `${url}${url.includes('?') ? '&' : '?'}access_token=${encodeURIComponent(t)}` : url
}

const PUBLIC_API = ['/api/auth/login', '/api/auth/config', '/api/health', '/api/ready']

export function installFetchAuth() {
  const w = window as unknown as { __mnFetchPatched?: boolean }
  if (w.__mnFetchPatched) return
  w.__mnFetchPatched = true
  const original = window.fetch.bind(window)
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    if (typeof input === 'string' && API_BASE && input.startsWith('/api/')) input = `${API_BASE}${input}`  // some views use relative URLs
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const isApi = url.startsWith(`${API_BASE}/api/`) || url.startsWith('/api/')
    const isPublic = PUBLIC_API.some((p) => url.includes(p))
    let finalInit = init
    const token = getToken()
    if (isApi && !isPublic && token) {
      const headers = new Headers(init?.headers ?? (typeof input === 'object' && 'headers' in input ? input.headers : undefined))
      if (!headers.has('Authorization')) headers.set('Authorization', `Bearer ${token}`)
      finalInit = { ...init, headers }
    }
    const response = await original(input, finalInit)
    if (isApi && !isPublic && response.status === 401) {
      clearToken()
      window.dispatchEvent(new Event('mn-unauthorized'))
    }
    return response
  }
}

export type AuthConfig = { auth_required: boolean; demo?: { username: string; password: string; role: string } }
export type Me = { username: string; role: string; auth_required: boolean }

export async function fetchAuthConfig(): Promise<AuthConfig | null> {
  try { const r = await fetch(`${API_BASE}/api/auth/config`); return r.ok ? await r.json() : null } catch { return null }
}
export async function fetchMe(): Promise<Me | null> {
  try { const r = await fetch(`${API_BASE}/api/auth/me`); return r.ok ? await r.json() : null } catch { return null }
}
export async function login(username: string, password: string): Promise<void> {
  const r = await fetch(`${API_BASE}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }),
  })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(r.status === 429 ? 'Too many attempts. Wait a minute and try again.' : (data.detail ?? `Sign-in failed (${r.status})`))
  setToken(data.access_token)
}
