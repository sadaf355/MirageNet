import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Copy, KeyRound, RadioTower, Trash2 } from 'lucide-react'

interface CanaryToken {
  id: string
  label: string
  kind: string
  host_id: string
  active?: boolean
  embed?: string
  trigger_count?: number
  last_triggered_at?: string | null
}

interface ApiKeyRecord {
  id: string
  name: string
  host_id?: string | null
  prefix: string
  api_key?: string
  revoked?: boolean
  last_used_at?: string | null
  meta?: { version?: string; watching?: number } | null
}

interface HoneyAccount {
  id: string
  username: string
  service?: string
  note?: string | null
  active?: boolean
  trigger_count?: number
}

interface AllowlistEntry {
  id?: string
  kind: string
  value: string
  note?: string | null
  created_by?: string | null
  expires_at?: string | null
}

interface ScoringConfig {
  config: Record<string, number>
  defaults: Record<string, number>
}

interface ScoringSuggestion {
  ready: boolean
  samples: number
  true_positive?: number
  false_positive?: number
  current?: Record<string, number>
  suggested?: Record<string, number>
  reason?: string
}

// ---- tiny API helper (fetch is already auth-wrapped in services/auth.ts) -----------------------------
async function call<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, { method, headers: body ? { 'Content-Type': 'application/json' } : undefined, body: body ? JSON.stringify(body) : undefined })
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(typeof data.detail === 'string' ? data.detail : r.status === 403 ? 'Your role cannot do this.' : `Request failed (${r.status})`)
  return data as T
}
const when = (v?: string | null) => (v ? new Date(v).toLocaleString() : 'never')
const HOSTS = ['web-01', 'ws-01', 'fs-01', 'jmp-01', 'db-01', 'git-01', 'bkp-01']
const TABS = ['Canary tokens', 'Agent keys', 'Honey accounts', 'Allow-list', 'Scoring', 'Notifications'] as const
type Tab = (typeof TABS)[number]

function Notice({ error, text }: { error?: boolean; text: string }) {
  return text ? <div className={error ? 'inline-error' : 'inline-success'} role="status">{text}</div> : null
}
function CopyButton({ value }: { value: string }) {
  return <button className="icon-button" aria-label="Copy" title="Copy" onClick={() => void navigator.clipboard?.writeText(value)}><Copy size={14} /></button>
}
function Card({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return <section className="panel sx-card"><div className="sx-head"><h2>{title}</h2>{hint && <p>{hint}</p>}</div>{children}</section>
}

export default function SensorsPage() {
  const [tab, setTab] = useState<Tab>('Canary tokens')
  return (
    <div className="sx-page">
      <div className="sx-tabs" role="tablist" aria-label="Sensors and tuning">
        {TABS.map((t) => <button key={t} role="tab" aria-selected={tab === t} className={`sx-tab ${tab === t ? 'active' : ''}`} onClick={() => setTab(t)}>{t}</button>)}
      </div>
      {tab === 'Canary tokens' && <Canaries />}
      {tab === 'Agent keys' && <AgentKeys />}
      {tab === 'Honey accounts' && <HoneyAccounts />}
      {tab === 'Allow-list' && <Allowlist />}
      {tab === 'Scoring' && <Scoring />}
      {tab === 'Notifications' && <Notifications />}
    </div>
  )
}

// ---- Canary tokens -----------------------------------------------------------------------------------
function Canaries() {
  const [rows, setRows] = useState<CanaryToken[]>([])
  const [label, setLabel] = useState('')
  const [kind, setKind] = useState('url')
  const [msg, setMsg] = useState({ text: '', error: false })
  const load = useCallback(() => call<CanaryToken[]>('GET', '/api/canary').then(setRows).catch((e) => setMsg({ text: e.message, error: true })), [])
  useEffect(() => { void load() }, [load])
  async function create() {
    try { await call('POST', '/api/canary', { label, kind }); setLabel(''); setMsg({ text: 'Canary created.', error: false }); void load() }
    catch (e) { setMsg({ text: (e as Error).message, error: true }) }
  }
  return (
    <Card title="Canary tokens" hint="Secret links that alert the moment anyone opens them. Paste the embed into a document, wiki page or e-mail; real-world hits are attributed by source IP and user-agent.">
      <div className="sx-form">
        <label>Label<input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Q4 payroll workbook" maxLength={160} /></label>
        <label>Type<select value={kind} onChange={(e) => setKind(e.target.value)}><option value="url">URL</option><option value="doc">Document pixel</option><option value="dns">DNS name</option></select></label>
        <button className="button-primary" disabled={!label.trim()} onClick={() => void create()}><RadioTower size={14} /> Create canary</button>
      </div>
      <Notice error={msg.error} text={msg.text} />
      <div className="sx-table-wrap"><table className="sx-table"><thead><tr><th>Label</th><th>Type</th><th>Embed / link</th><th>Hits</th><th>Last hit</th><th /></tr></thead><tbody>
        {rows.filter((r) => r.active).map((r) => <tr key={r.id}><td>{r.label}</td><td>{r.kind}</td><td><code className="sx-code">{r.embed}</code> <CopyButton value={r.embed ?? ''} /></td><td>{r.trigger_count}</td><td>{when(r.last_triggered_at)}</td>
          <td><button className="icon-button" aria-label={`Deactivate ${r.label}`} onClick={() => void call('DELETE', `/api/canary/${r.id}`).then(load)}><Trash2 size={14} /></button></td></tr>)}
        {!rows.some((r) => r.active) && <tr><td colSpan={6} className="sx-empty">No active canaries yet.</td></tr>}
      </tbody></table></div>
    </Card>
  )
}

// ---- Agent keys --------------------------------------------------------------------------------------
function AgentKeys() {
  const [rows, setRows] = useState<ApiKeyRecord[]>([])
  const [name, setName] = useState('')
  const [host, setHost] = useState(HOSTS[1])
  const [fresh, setFresh] = useState<ApiKeyRecord | null>(null)
  const [msg, setMsg] = useState({ text: '', error: false })
  const load = useCallback(() => call<ApiKeyRecord[]>('GET', '/api/auth/api-keys').then(setRows).catch((e) => setMsg({ text: e.message, error: true })), [])
  useEffect(() => { void load() }, [load])
  async function create() {
    try { setFresh(await call('POST', '/api/auth/api-keys', { name, host_id: host })); setName(''); void load() }
    catch (e) { setMsg({ text: (e as Error).message, error: true }) }
  }
  const command = fresh ? `MIRAGENET_API_KEY=${fresh.api_key} python miragenet_agent.py --server ${window.location.origin} --root /srv/finance/_archive run` : ''
  return (
    <Card title="Agent keys" hint="Host-bound credentials for the file-access agent and log forwarders. Keys are shown once and stored only as a hash. Admin role required.">
      <div className="sx-form">
        <label>Name<input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. fs-01 agent" maxLength={120} /></label>
        <label>Bound to host<select value={host} onChange={(e) => setHost(e.target.value)}>{HOSTS.map((h) => <option key={h}>{h}</option>)}</select></label>
        <button className="button-primary" disabled={!name.trim()} onClick={() => void create()}><KeyRound size={14} /> Create key</button>
      </div>
      <Notice error={msg.error} text={msg.text} />
      {fresh && <div className="sx-secret" role="status"><b>Copy this key now — it will not be shown again.</b><div><code className="sx-code">{fresh.api_key}</code> {fresh.api_key && <CopyButton value={fresh.api_key} />}</div><small>Start the agent:</small><div><code className="sx-code">{command}</code> <CopyButton value={command} /></div></div>}
      <div className="sx-table-wrap"><table className="sx-table"><thead><tr><th>Name</th><th>Host</th><th>Prefix</th><th>Last seen</th><th>Agent</th><th /></tr></thead><tbody>
        {rows.filter((r) => !r.revoked).map((r) => <tr key={r.id}><td>{r.name}</td><td>{r.host_id ?? 'any'}</td><td><code>{r.prefix}…</code></td><td>{when(r.last_used_at)}</td><td>{r.meta?.version ? `v${r.meta.version} · ${r.meta.watching ?? 0} files` : '—'}</td>
          <td><button className="icon-button" aria-label={`Revoke ${r.name}`} onClick={() => void call('DELETE', `/api/auth/api-keys/${r.id}`).then(load)}><Trash2 size={14} /></button></td></tr>)}
        {!rows.some((r) => !r.revoked) && <tr><td colSpan={6} className="sx-empty">No active keys.</td></tr>}
      </tbody></table></div>
    </Card>
  )
}

// ---- Honey accounts ----------------------------------------------------------------------------------
function HoneyAccounts() {
  const [rows, setRows] = useState<HoneyAccount[]>([])
  const [username, setUsername] = useState('')
  const [service, setService] = useState('ssh')
  const [note, setNote] = useState('')
  const [msg, setMsg] = useState({ text: '', error: false })
  const load = useCallback(() => call<HoneyAccount[]>('GET', '/api/honey-accounts').then(setRows).catch((e) => setMsg({ text: e.message, error: true })), [])
  useEffect(() => { void load() }, [load])
  async function create() {
    try { await call('POST', '/api/honey-accounts', { username, service, note }); setUsername(''); setNote(''); void load() }
    catch (e) { setMsg({ text: (e as Error).message, error: true }) }
  }
  return (
    <Card title="Honey accounts" hint="Accounts or cloud keys that nobody should ever use. The agent (--auth-log) or any forwarder posting to /api/sensor/honey-account raises an alert on any use; other logins are ignored.">
      <div className="sx-form">
        <label>Username / key id<input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="svc_backup_admin" maxLength={120} /></label>
        <label>Service<select value={service} onChange={(e) => setService(e.target.value)}><option value="ssh">SSH</option><option value="ad">Active Directory</option><option value="cloud">Cloud key</option><option value="web">Web login</option></select></label>
        <label>Note<input value={note} onChange={(e) => setNote(e.target.value)} maxLength={240} /></label>
        <button className="button-primary" disabled={!username.trim()} onClick={() => void create()}>Add account</button>
      </div>
      <Notice error={msg.error} text={msg.text} />
      <div className="sx-table-wrap"><table className="sx-table"><thead><tr><th>Account</th><th>Service</th><th>Note</th><th>Uses</th><th /></tr></thead><tbody>
        {rows.filter((r) => r.active).map((r) => <tr key={r.id}><td><code>{r.username}</code></td><td>{r.service}</td><td>{r.note || '—'}</td><td>{r.trigger_count}</td><td><button className="icon-button" aria-label={`Remove ${r.username}`} onClick={() => void call('DELETE', `/api/honey-accounts/${r.id}`).then(load)}><Trash2 size={14} /></button></td></tr>)}
        {!rows.some((r) => r.active) && <tr><td colSpan={5} className="sx-empty">No honey accounts registered.</td></tr>}
      </tbody></table></div>
    </Card>
  )
}

// ---- Allow-list --------------------------------------------------------------------------------------
function Allowlist() {
  const [data, setData] = useState<{ kinds: string[]; entries: AllowlistEntry[]; builtin: AllowlistEntry[] }>({ kinds: [], entries: [], builtin: [] })
  const [kind, setKind] = useState('ip')
  const [value, setValue] = useState('')
  const [note, setNote] = useState('')
  const [hours, setHours] = useState('')
  const [msg, setMsg] = useState({ text: '', error: false })
  const load = useCallback(() => call<{ kinds: string[]; entries: AllowlistEntry[]; builtin: AllowlistEntry[] }>('GET', '/api/allowlist').then(setData).catch((e) => setMsg({ text: e.message, error: true })), [])
  useEffect(() => { void load() }, [load])
  async function add() {
    try { await call('POST', '/api/allowlist', { kind, value, note, expires_hours: hours ? Number(hours) : null }); setValue(''); setNote(''); setHours(''); setMsg({ text: 'Added.', error: false }); void load() }
    catch (e) { setMsg({ text: (e as Error).message, error: true }) }
  }
  return (
    <Card title="Benign-actor allow-list" hint="Matching activity is still recorded but down-scored by the benign penalty, so scanners and backup jobs stop paging analysts. Entries can expire automatically.">
      <div className="sx-form">
        <label>Match by<select value={kind} onChange={(e) => setKind(e.target.value)}>{(data.kinds.length ? data.kinds : ['ip', 'cidr', 'actor', 'user', 'user_agent', 'process']).map((k) => <option key={k}>{k}</option>)}</select></label>
        <label>Value<input value={value} onChange={(e) => setValue(e.target.value)} placeholder={kind === 'cidr' ? '10.20.0.0/16' : kind === 'process' ? 'restic*' : kind === 'user_agent' ? 'internal-scanner/*' : ''} maxLength={240} /></label>
        <label>Note<input value={note} onChange={(e) => setNote(e.target.value)} maxLength={240} /></label>
        <label>Expires (hours)<input type="number" min={1} value={hours} onChange={(e) => setHours(e.target.value)} placeholder="never" /></label>
        <button className="button-primary" disabled={!value.trim()} onClick={() => void add()}>Add entry</button>
      </div>
      <Notice error={msg.error} text={msg.text} />
      <div className="sx-table-wrap"><table className="sx-table"><thead><tr><th>Type</th><th>Value</th><th>Note</th><th>By</th><th>Expires</th><th /></tr></thead><tbody>
        {data.entries.map((e) => <tr key={e.id}><td>{e.kind}</td><td><code>{e.value}</code></td><td>{e.note || '—'}</td><td>{e.created_by}</td><td>{e.expires_at ? when(e.expires_at) : 'never'}</td><td><button className="icon-button" aria-label={`Remove ${e.value}`} onClick={() => void call('DELETE', `/api/allowlist/${e.id}`).then(load)}><Trash2 size={14} /></button></td></tr>)}
        {!data.entries.length && <tr><td colSpan={6} className="sx-empty">No custom entries.</td></tr>}
      </tbody></table></div>
      <details className="sx-builtin"><summary>{data.builtin.length} built-in link-preview and mail-scanner patterns (read-only)</summary><div>{data.builtin.map((b) => <code key={b.value} className="sx-chip">{b.value}</code>)}</div></details>
    </Card>
  )
}

// ---- Scoring -----------------------------------------------------------------------------------------
const FIELDS: [string, string][] = [['w_decoy', 'Decoy sensitivity (D)'], ['w_novelty', 'Actor novelty (N)'], ['w_credential', 'Credential evidence (U)'], ['w_progress', 'Breadcrumb progress (P)'], ['benign_penalty', 'Benign penalty'], ['medium_threshold', 'Medium ≥'], ['high_threshold', 'High ≥'], ['rotate_threshold', 'Auto-rotate ≥']]

function Scoring() {
  const [cfg, setCfg] = useState<Record<string, number> | null>(null)
  const [defaults, setDefaults] = useState<Record<string, number>>({})
  const [suggestion, setSuggestion] = useState<ScoringSuggestion | null>(null)
  const [msg, setMsg] = useState({ text: '', error: false })
  const load = useCallback(() => call<ScoringConfig>('GET', '/api/settings/scoring').then((d) => { setCfg(d.config); setDefaults(d.defaults) }).catch((e) => setMsg({ text: e.message, error: true })), [])
  useEffect(() => { void load() }, [load])
  if (!cfg) return <Card title="Scoring"><Notice error text={msg.text || 'Loading…'} /></Card>
  const sum = cfg.w_decoy + cfg.w_novelty + cfg.w_credential + cfg.w_progress
  const set = (k: string, v: string) => setCfg({ ...cfg, [k]: v === '' ? 0 : Number(v) })
  async function save() { try { const d = await call<ScoringConfig>('PUT', '/api/settings/scoring', cfg); setCfg(d.config); setMsg({ text: 'Scoring saved. New events use it immediately.', error: false }) } catch (e) { setMsg({ text: (e as Error).message, error: true }) } }
  async function reset() { try { const d = await call<ScoringConfig>('POST', '/api/settings/scoring/reset'); setCfg(d.config); setMsg({ text: 'Defaults restored.', error: false }) } catch (e) { setMsg({ text: (e as Error).message, error: true }) } }
  async function suggest() { try { setSuggestion(await call<ScoringSuggestion>('GET', '/api/settings/scoring/suggestion')) } catch (e) { setMsg({ text: (e as Error).message, error: true }) } }
  return (
    <Card title="Scoring weights and thresholds" hint="confidence = wD·D + wN·N + wU·U + wP·P − penalty·(benign). Weights must sum to 1.0. Changes affect new events only; admin role required to save.">
      <div className="sx-grid">{FIELDS.map(([k, label]) => <label key={k}>{label}<input type="number" step="0.01" min="0" max="1" value={cfg[k]} onChange={(e) => set(k, e.target.value)} /><small>default {defaults[k]}</small></label>)}</div>
      <p className={Math.abs(sum - 1) > 0.01 ? 'inline-error' : 'sx-sum'}>Weights sum: <b>{sum.toFixed(2)}</b></p>
      <div className="sx-actions"><button className="button-primary" onClick={() => void save()}>Save</button><button className="button-secondary" onClick={() => void reset()}>Reset to defaults</button><button className="button-secondary" onClick={() => void suggest()}>Suggest from feedback</button></div>
      <Notice error={msg.error} text={msg.text} />
      {suggestion && (suggestion.ready
        ? <div className="sx-secret"><b>Suggested weights</b> from {suggestion.samples} labelled alerts ({suggestion.true_positive} true / {suggestion.false_positive} false).<div className="sx-chips">{Object.entries(suggestion.suggested as Record<string, number>).map(([k, v]) => <code key={k} className="sx-chip">{k}: {suggestion.current?.[k]} → {v}</code>)}</div><button className="button-secondary" onClick={() => setCfg({ ...cfg, ...suggestion.suggested })}>Load into form (review, then save)</button></div>
        : <div className="sx-hint">{suggestion.reason} Currently {suggestion.samples} labelled.</div>)}
    </Card>
  )
}

// ---- Notifications -----------------------------------------------------------------------------------
interface NotificationConfig {
  enabled: boolean
  webhook_url: string
  slack_webhook_url: string
  has_webhook_secret: boolean
}
interface DeliveryEntry {
  timestamp: string
  target: string
  ok: boolean
  status: number | null
  detail: string
}

function Notifications() {
  const [cfg, setCfg] = useState<NotificationConfig>({ enabled: false, webhook_url: '', slack_webhook_url: '', has_webhook_secret: false })
  const [secret, setSecret] = useState('')
  const [clearSecret, setClearSecret] = useState(false)
  const [deliveries, setDeliveries] = useState<DeliveryEntry[]>([])
  const [msg, setMsg] = useState({ text: '', error: false })
  const load = useCallback(() => call<{ config: NotificationConfig; deliveries: DeliveryEntry[] }>('GET', '/api/settings/notifications')
    .then((d) => { setCfg(d.config); setDeliveries(d.deliveries) })
    .catch((e) => setMsg({ text: e.message, error: true })), [])
  useEffect(() => { void load() }, [load])

  async function save() {
    try {
      const body: Record<string, unknown> = {
        enabled: cfg.enabled,
        webhook_url: cfg.webhook_url,
        slack_webhook_url: cfg.slack_webhook_url,
        clear_secret: clearSecret,
      }
      if (secret) body.webhook_secret = secret
      const d = await call<{ config: NotificationConfig; deliveries: DeliveryEntry[] }>('PUT', '/api/settings/notifications', body)
      setCfg(d.config)
      setDeliveries(d.deliveries)
      setSecret('')
      setClearSecret(false)
      setMsg({ text: 'Notification settings saved.', error: false })
    } catch (e) { setMsg({ text: (e as Error).message, error: true }) }
  }

  async function sendTest() {
    try {
      const d = await call<{ results: DeliveryEntry[]; deliveries: DeliveryEntry[] }>('POST', '/api/settings/notifications/test')
      setDeliveries(d.deliveries)
      const allOk = d.results.length > 0 && d.results.every((r) => r.ok)
      setMsg({ text: allOk ? 'Test notification delivered.' : 'Test notification attempted; check delivery log.', error: !allOk })
    } catch (e) { setMsg({ text: (e as Error).message, error: true }) }
  }

  return (
    <Card title="Outbound notifications" hint="Asynchronously send high-severity, non-benign alerts to an HMAC-SHA256 signed webhook and/or Slack incoming webhook. Admin role required; secrets are never returned after saving.">
      <div className="sx-form">
        <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <input type="checkbox" checked={cfg.enabled} onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })} style={{ width: 'auto' }} />
          Enable high-severity alert delivery
        </label>
        <label>Webhook URL<input value={cfg.webhook_url} onChange={(e) => setCfg({ ...cfg, webhook_url: e.target.value })} placeholder="https://hooks.example.com/miragenet" maxLength={500} /></label>
        <label>HMAC secret<input type="password" value={secret} onChange={(e) => { setSecret(e.target.value); setClearSecret(false) }} placeholder={cfg.has_webhook_secret ? 'Saved (leave blank to keep)' : 'Optional HMAC-SHA256 secret'} maxLength={200} /></label>
        <label>Slack webhook URL<input value={cfg.slack_webhook_url} onChange={(e) => setCfg({ ...cfg, slack_webhook_url: e.target.value })} placeholder="https://hooks.slack.com/services/..." maxLength={500} /></label>
      </div>
      {cfg.has_webhook_secret && (
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.85rem', marginBottom: '0.6rem' }}>
          <input type="checkbox" checked={clearSecret} onChange={(e) => setClearSecret(e.target.checked)} style={{ width: 'auto' }} />
          Clear saved HMAC secret on save
        </label>
      )}
      <div className="sx-actions">
        <button className="button-primary" onClick={() => void save()}>Save settings</button>
        <button className="button-secondary" onClick={() => void sendTest()}>Send test notification</button>
        <button className="button-secondary" onClick={() => void load()}>Refresh log</button>
      </div>
      <Notice error={msg.error} text={msg.text} />
      <div className="sx-table-wrap"><table className="sx-table"><thead><tr><th>Timestamp</th><th>Target</th><th>Outcome</th><th>Status</th><th>Detail</th></tr></thead><tbody>
        {deliveries.map((d, idx) => (
          <tr key={`${d.timestamp}-${idx}`}>
            <td>{when(d.timestamp)}</td>
            <td>{d.target}</td>
            <td>{d.ok ? 'Delivered' : 'Failed'}</td>
            <td>{d.status ?? '—'}</td>
            <td><code>{d.detail}</code></td>
          </tr>
        ))}
        {!deliveries.length && <tr><td colSpan={5} className="sx-empty">No deliveries recorded yet.</td></tr>}
      </tbody></table></div>
    </Card>
  )
}
