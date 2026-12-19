import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { LogOut, ShieldCheck } from 'lucide-react'
import { clearToken, fetchAuthConfig, fetchMe, getToken, login, type AuthConfig, type Me } from '../../services/auth'

type Phase = 'checking' | 'open' | 'login'

export function LoginGate({ children }: { children: ReactNode }) {
  const [phase, setPhase] = useState<Phase>('checking')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [demo, setDemo] = useState<AuthConfig['demo']>()

  async function evaluate() {
    const config = await fetchAuthConfig()
    setDemo(config?.demo)
    if (!config || !config.auth_required) return setPhase('open')   // demo mode, or API offline (app shows its own state)
    if (getToken() && (await fetchMe())) return setPhase('open')
    setPhase('login')
  }
  useEffect(() => { void evaluate(); const h = () => setPhase('login'); window.addEventListener('mn-unauthorized', h); return () => window.removeEventListener('mn-unauthorized', h) }, [])

  async function submit(e: FormEvent, creds?: { username: string; password: string }) {
    e.preventDefault(); setBusy(true); setError('')
    try { await login(creds?.username ?? username.trim(), creds?.password ?? password); setPassword(''); setPhase('open') }
    catch (err) { setError(err instanceof Error ? err.message : 'Sign-in failed') }
    finally { setBusy(false) }
  }

  if (phase === 'checking') return <div className="login-shell" role="status" aria-live="polite"><p className="login-hint">Connecting… free hosting can take up to a minute to wake the server.</p></div>
  if (phase === 'login') return (
    <div className="login-shell">
      <form className="login-card" onSubmit={submit} aria-labelledby="login-title">
        <div className="login-mark"><ShieldCheck size={22} /></div>
        <h1 id="login-title">MirageNet</h1>
        <p className="login-hint">Sign in to the deception operations console.</p>
        <label>Username<input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required /></label>
        <label>Password<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
        {error && <div className="inline-error" role="alert">{error}</div>}
        <button className="button-primary" disabled={busy || !username || !password}>{busy ? 'Signing in…' : 'Sign in'}</button>
        {demo && <button type="button" className="button-secondary" disabled={busy} onClick={(e) => void submit(e, demo)}>Explore the live demo (analyst)</button>}
      </form>
    </div>
  )
  return <>{children}</>
}

/** Shown in the top bar only when authentication is enforced. */
export function UserMenu() {
  const [me, setMe] = useState<Me | null>(null)
  useEffect(() => { void fetchMe().then(setMe) }, [])
  if (!me || !me.auth_required) return null
  return (
    <div className="user-menu">
      <span><strong>{me.username}</strong><small>{me.role}</small></span>
      <button className="icon-button" aria-label="Sign out" title="Sign out" onClick={() => { clearToken(); window.dispatchEvent(new Event('mn-unauthorized')) }}><LogOut size={16} /></button>
    </div>
  )
}
