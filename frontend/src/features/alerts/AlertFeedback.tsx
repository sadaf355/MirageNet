import { useState } from 'react'
import { Check, ShieldOff, ThumbsDown } from 'lucide-react'
import type { Alert } from '../../services/api'

type Verdict = 'true_positive' | 'false_positive' | 'benign_expected'
const LABEL: Record<string, string> = { confirmed: 'Confirmed threat', false_positive: 'Marked false positive', benign_expected: 'Marked expected activity' }

export function AlertFeedback({ alert, onChange }: { alert: Alert; onChange: (a: Alert) => void }) {
  const [allow, setAllow] = useState('')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [failed, setFailed] = useState(false)
  const repeats = Number(alert.evidence?.repeat_count ?? 1)

  async function send(verdict: Verdict) {
    setBusy(true); setMessage(''); setFailed(false)
    try {
      const r = await fetch(`/api/alerts/${alert.id}/feedback`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ verdict, note, allowlist_kind: verdict !== 'true_positive' && allow ? allow : null }),
      })
      const data = await r.json().catch(() => ({}))
      if (!r.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `Request failed (${r.status})`)
      onChange({ ...alert, status: data.status })
      setMessage(data.allowlist_entry ? `Saved. ${data.allowlist_entry.kind} ${data.allowlist_entry.value} added to the allow-list.` : 'Feedback saved.')
    } catch (e) { setFailed(true); setMessage(e instanceof Error ? e.message : 'Could not save feedback') }
    finally { setBusy(false) }
  }

  return (
    <div className="alert-feedback">
      {repeats > 1 && <p className="feedback-repeat"><b>Seen {repeats} times</b> within the dedup window — repeat touches were merged into this alert.</p>}
      <div className="feedback-head"><b>Analyst verdict</b>{LABEL[alert.status] && <span className="feedback-status">{LABEL[alert.status]}</span>}</div>
      <div className="feedback-row">
        <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Optional note" maxLength={500} aria-label="Feedback note" />
        <label>Also allow-list<select value={allow} onChange={(e) => setAllow(e.target.value)}><option value="">Nothing</option><option value="ip">Source IP</option><option value="actor">Actor</option><option value="user">User</option><option value="process">Process</option><option value="user_agent">User-Agent</option></select></label>
      </div>
      <div className="feedback-actions">
        <button className="button-secondary" disabled={busy} onClick={() => void send('true_positive')}><Check size={13} /> True positive</button>
        <button className="button-secondary" disabled={busy} onClick={() => void send('false_positive')}><ThumbsDown size={13} /> False positive</button>
        <button className="button-secondary" disabled={busy} onClick={() => void send('benign_expected')}><ShieldOff size={13} /> Expected activity</button>
      </div>
      {message && <div className={failed ? 'inline-error' : 'inline-success'} role="status">{message}</div>}
    </div>
  )
}
