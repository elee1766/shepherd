import React, { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  FileUp,
  History,
  KeyRound,
  Plus,
  RefreshCw,
  Rocket,
  RotateCcw,
  Server,
  Trash2,
  Upload,
  Users,
  X,
} from 'lucide-react'
import { ConfigRevision, apiFetch, formatBps, formatBytes, timeAgo } from '../api'
import { ProgressBar } from '../components/Charts'

interface SystemViewProps {
  refreshTick: number
}

interface ChangeEntry {
  kind: string
  action: string
  id: string
  detail?: string
}

interface StateDiff {
  changed: boolean
  summary: string
  changes: ChangeEntry[]
}

interface ValidationErrorItem {
  path: string
  message: string
}

interface UserRecord {
  id: string
  username: string
  role: string
  created_at: string
}

interface APITokenRecord {
  id: string
  name: string
  prefix: string
  scope: string
  created_by: string
  created_at: string
  last_used_at?: string
  expires_at?: string
}

interface HostInterface {
  name?: string
  interface?: string
  up?: boolean
  state?: string
  mac?: string
  ips?: string[]
  rx_bps?: number
  tx_bps?: number
  rx_bytes?: number
  tx_bytes?: number
}

interface HostTelemetry {
  hostname?: string
  os?: string
  arch?: string
  kernel?: string
  cpu_pct?: number
  cpu_percent?: number
  mem_pct?: number
  mem_percent?: number
  memory_percent?: number
  mem_used_bytes?: number
  mem_total_bytes?: number
  disk_pct?: number
  disk_percent?: number
  disk_used_bytes?: number
  disk_total_bytes?: number
  load_1?: number
  load1?: number
  load_5?: number
  load5?: number
  load_15?: number
  load15?: number
  uptime_sec?: number
  uptime_seconds?: number
  interfaces?: HostInterface[]
}

interface UpgradeStatus {
  version?: string
  pid?: number
  supported?: boolean
  in_progress?: boolean
  socket_path?: string
  last_upgrade?: string
  last_error?: string
  [key: string]: any
}

type SystemTab = 'yaml' | 'revisions' | 'jelly' | 'auth' | 'host'

function toYAML(val: any, indent = 0): string {
  const pad = '  '.repeat(indent)
  if (val === null || val === undefined) return 'null'
  if (typeof val === 'boolean' || typeof val === 'number') return String(val)
  if (typeof val === 'string') {
    if (val === '' || /[:#\n\r\t{}[\],&*?|>!'"%@`]|^\s|\s$/.test(val) || /^(true|false|null|yes|no|\d+(\.\d+)?)$/i.test(val)) {
      return JSON.stringify(val)
    }
    return val
  }
  if (Array.isArray(val)) {
    if (val.length === 0) return '[]'
    return val
      .map((item) => {
        if (item !== null && typeof item === 'object' && !Array.isArray(item)) {
          const entries = Object.entries(item)
          if (entries.length === 0) return `${pad}- {}`
          const [firstK, firstV] = entries[0]
          const firstLine = `${pad}- ${firstK}: ${isScalarOrEmpty(firstV) ? toYAML(firstV, indent + 2) : '\n' + toYAML(firstV, indent + 2)}`
          const rest = entries
            .slice(1)
            .map(([k, v]) => `${pad}  ${k}: ${isScalarOrEmpty(v) ? toYAML(v, indent + 2) : '\n' + toYAML(v, indent + 2)}`)
          return [firstLine, ...rest].join('\n')
        }
        return `${pad}- ${toYAML(item, indent + 1)}`
      })
      .join('\n')
  }
  const entries = Object.entries(val)
  if (entries.length === 0) return '{}'
  return entries
    .map(([k, v]) => {
      if (isScalarOrEmpty(v)) return `${pad}${k}: ${toYAML(v, indent + 1)}`
      return `${pad}${k}:\n${toYAML(v, indent + 1)}`
    })
    .join('\n')
}

function isScalarOrEmpty(v: any): boolean {
  if (v === null || v === undefined || typeof v !== 'object') return true
  if (Array.isArray(v)) return v.length === 0
  return Object.keys(v).length === 0
}

export function SystemView({ refreshTick }: SystemViewProps) {
  const [subTab, setSubTab] = useState<SystemTab>('yaml')
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  // YAML tab state
  const [yamlText, setYamlText] = useState('')
  const [yamlSummary, setYamlSummary] = useState('')
  const [yamlLoading, setYamlLoading] = useState(false)
  const [planDiff, setPlanDiff] = useState<StateDiff | null>(null)
  const [valErrors, setValErrors] = useState<ValidationErrorItem[]>([])

  // Revisions tab state
  const [revisions, setRevisions] = useState<ConfigRevision[]>([])
  const [inspectRev, setInspectRev] = useState<{ revision: ConfigRevision; state: any } | null>(null)
  const [confirmRollbackId, setConfirmRollbackId] = useState<number | null>(null)

  // Jelly Importer tab state
  const [jellyInputs, setJellyInputs] = useState({ kea4: '', kea6: '', adguard: '', radvd: '' })
  const [jellyImporting, setJellyImporting] = useState(false)
  const [jellyResult, setJellyResult] = useState<Record<string, any> | null>(null)

  // Users & Tokens tab state
  const [users, setUsers] = useState<UserRecord[]>([])
  const [tokens, setTokens] = useState<APITokenRecord[]>([])
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'readonly' })
  const [newToken, setNewToken] = useState({ name: '', scope: 'readonly', expires_in_days: 90 })
  const [createdRawToken, setCreatedRawToken] = useState<string | null>(null)

  // Host & Upgrades tab state
  const [host, setHost] = useState<HostTelemetry | null>(null)
  const [upgrade, setUpgrade] = useState<UpgradeStatus | null>(null)
  const [upgradeBinaryPath, setUpgradeBinaryPath] = useState('')
  const [upgrading, setUpgrading] = useState(false)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4000)
  }

  const loadYAML = useCallback(async () => {
    setYamlLoading(true)
    try {
      const txt = await apiFetch<string>('/api/v1/state?format=yaml')
      setYamlText(typeof txt === 'string' ? txt : toYAML(txt))
      setPlanDiff(null)
      setValErrors([])
    } catch (e: any) {
      setError(e?.message || 'Failed to load declarative YAML')
    } finally {
      setYamlLoading(false)
    }
  }, [])

  const loadRevisions = useCallback(async () => {
    try {
      const list = await apiFetch<ConfigRevision[]>('/api/v1/revisions?limit=50')
      setRevisions(Array.isArray(list) ? list : [])
    } catch (e: any) {
      setError(e?.message || 'Failed to load revisions')
    }
  }, [])

  const loadAuth = useCallback(async () => {
    try {
      const [u, t] = await Promise.all([
        apiFetch<UserRecord[]>('/api/v1/auth/users'),
        apiFetch<APITokenRecord[]>('/api/v1/auth/tokens'),
      ])
      setUsers(Array.isArray(u) ? u : [])
      setTokens(Array.isArray(t) ? t : [])
    } catch (e: any) {
      setError(e?.message || 'Failed to load users and API tokens')
    }
  }, [])

  const loadHostAndUpgrade = useCallback(async () => {
    try {
      const [hRes, uRes] = await Promise.allSettled([
        apiFetch<HostTelemetry>('/api/v1/monitor/host'),
        apiFetch<UpgradeStatus>('/api/v1/system/upgrade'),
      ])
      if (hRes.status === 'fulfilled') setHost(hRes.value || null)
      if (uRes.status === 'fulfilled') setUpgrade(uRes.value || null)
    } catch (e: any) {
      setError(e?.message || 'Failed to load host/upgrade info')
    }
  }, [])

  useEffect(() => {
    if (subTab === 'yaml' && !yamlText) loadYAML()
    if (subTab === 'revisions') loadRevisions()
    if (subTab === 'auth') loadAuth()
    if (subTab === 'host') loadHostAndUpgrade()
  }, [subTab, yamlText, loadYAML, loadRevisions, loadAuth, loadHostAndUpgrade, refreshTick])

  // YAML Plan / Apply helpers preserving 422 validation errors
  const handlePlan = async () => {
    setYamlLoading(true)
    setError(null)
    setPlanDiff(null)
    setValErrors([])
    try {
      const res = await fetch('/api/v1/state/plan?format=yaml', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/yaml' },
        body: yamlText,
      })
      const body = await res.json().catch(() => ({}))
      if (res.status === 422 && Array.isArray(body.errors)) {
        setValErrors(body.errors)
        return
      }
      if (!res.ok) {
        throw new Error(body.error || `HTTP ${res.status}`)
      }
      setPlanDiff(body.diff || { changed: false, summary: 'no changes', changes: [] })
    } catch (e: any) {
      setError(e?.message || 'Plan failed')
    } finally {
      setYamlLoading(false)
    }
  }

  const handleApplyYAML = async (rawBody?: string, customSummary?: string) => {
    setYamlLoading(true)
    setError(null)
    setValErrors([])
    try {
      const sum = (customSummary ?? yamlSummary).trim()
      const q = sum ? `?format=yaml&summary=${encodeURIComponent(sum)}` : '?format=yaml'
      const res = await fetch(`/api/v1/state${q}`, {
        method: 'PUT',
        credentials: 'include',
        headers: { 'Content-Type': 'application/yaml' },
        body: rawBody ?? yamlText,
      })
      const body = await res.json().catch(() => ({}))
      if (res.status === 422 && Array.isArray(body.errors)) {
        setValErrors(body.errors)
        return
      }
      if (!res.ok) {
        throw new Error(body.error || `HTTP ${res.status}`)
      }
      setPlanDiff(body.diff || null)
      setYamlSummary('')
      showToast(body.changed ? `Applied revision #${body.revision_id} (${body.diff?.summary || 'updated'})` : 'State already up to date (no changes)')
      await loadRevisions()
    } catch (e: any) {
      setError(e?.message || 'Apply failed')
    } finally {
      setYamlLoading(false)
    }
  }

  const downloadYAML = () => {
    const blob = new Blob([yamlText], { type: 'application/yaml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `shepherd-state-${new Date().toISOString().slice(0, 10)}.yaml`
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleInspectRevision = async (id: number) => {
    try {
      const data = await apiFetch<{ revision: ConfigRevision; state: any }>(`/api/v1/revisions/${id}`)
      setInspectRev(data)
    } catch (e: any) {
      setError(e?.message || 'Failed to inspect revision')
    }
  }

  const handleRollback = async (id: number) => {
    try {
      const res = await apiFetch<{ revision?: ConfigRevision; diff?: StateDiff }>(`/api/v1/revisions/${id}/rollback`, {
        method: 'POST',
      })
      setConfirmRollbackId(null)
      showToast(`Rolled back to revision #${id} (${res.diff?.summary || 'restored'})`)
      await loadRevisions()
      await loadYAML()
    } catch (e: any) {
      setError(e?.message || 'Rollback failed')
    }
  }

  const readFileInto = (field: keyof typeof jellyInputs, file: File | null) => {
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      setJellyInputs((prev) => ({ ...prev, [field]: String(reader.result || '') }))
    }
    reader.readAsText(file)
  }

  const handleImportJelly = async () => {
    setJellyImporting(true)
    setError(null)
    try {
      const res = await apiFetch<Record<string, any>>('/api/v1/import/jelly', {
        method: 'POST',
        body: JSON.stringify(jellyInputs),
      })
      setJellyResult(res || null)
      showToast('Jelly configs analyzed successfully')
    } catch (e: any) {
      setError(e?.message || 'Import failed')
    } finally {
      setJellyImporting(false)
    }
  }

  const loadImportedIntoYAML = () => {
    if (!jellyResult) return
    const txt =
      typeof jellyResult.yaml === 'string'
        ? jellyResult.yaml
        : jellyResult.state
          ? toYAML(jellyResult.state)
          : toYAML(jellyResult)
    setYamlText(txt)
    setPlanDiff(null)
    setValErrors([])
    setSubTab('yaml')
    showToast('Imported state loaded into Declarative YAML editor — run Plan / Diff to review')
  }

  const applyImportedDirectly = async () => {
    if (!jellyResult) return
    const stateObj = jellyResult.state || jellyResult
    setYamlLoading(true)
    setError(null)
    try {
      const res = await apiFetch<{ changed?: boolean; revision_id?: number; diff?: StateDiff }>(
        '/api/v1/state?summary=Import+from+Jelly+configs',
        {
          method: 'PUT',
          body: JSON.stringify(stateObj),
        },
      )
      showToast(res.changed ? `Applied imported state as revision #${res.revision_id}` : 'Imported state matches current state')
      await loadYAML()
      await loadRevisions()
    } catch (e: any) {
      setError(e?.message || 'Failed to apply imported state')
    } finally {
      setYamlLoading(false)
    }
  }

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newUser.username.trim() || !newUser.password) return
    try {
      await apiFetch('/api/v1/auth/users', { method: 'POST', body: JSON.stringify(newUser) })
      setNewUser({ username: '', password: '', role: 'readonly' })
      showToast('User created')
      await loadAuth()
    } catch (e: any) {
      setError(e?.message || 'Failed to create user')
    }
  }

  const deleteUser = async (id: string) => {
    try {
      await apiFetch(`/api/v1/auth/users/${encodeURIComponent(id)}`, { method: 'DELETE' })
      await loadAuth()
    } catch (e: any) {
      setError(e?.message || 'Failed to delete user')
    }
  }

  const createToken = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newToken.name.trim()) return
    try {
      const res = await apiFetch<{ token: string; meta: APITokenRecord }>('/api/v1/auth/tokens', {
        method: 'POST',
        body: JSON.stringify({
          name: newToken.name.trim(),
          scope: newToken.scope,
          expires_in_days: Number(newToken.expires_in_days) || 0,
        }),
      })
      setCreatedRawToken(res.token)
      setNewToken({ name: '', scope: 'readonly', expires_in_days: 90 })
      await loadAuth()
    } catch (e: any) {
      setError(e?.message || 'Failed to create API token')
    }
  }

  const deleteToken = async (id: string) => {
    try {
      await apiFetch(`/api/v1/auth/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' })
      await loadAuth()
    } catch (e: any) {
      setError(e?.message || 'Failed to revoke token')
    }
  }

  const triggerUpgrade = async () => {
    setUpgrading(true)
    setError(null)
    try {
      await apiFetch('/api/v1/system/upgrade', {
        method: 'POST',
        body: JSON.stringify({ binary_path: upgradeBinaryPath.trim() }),
      })
      showToast('Zero-downtime upgrade initiated')
      await loadHostAndUpgrade()
    } catch (e: any) {
      setError(e?.message || 'Upgrade trigger failed')
    } finally {
      setUpgrading(false)
    }
  }

  const jellyConflicts: any[] = Array.isArray(jellyResult?.conflicts)
    ? jellyResult.conflicts
    : Array.isArray(jellyResult?.warnings)
      ? jellyResult.warnings
      : []

  const cpuPct = host?.cpu_pct ?? host?.cpu_percent ?? 0
  const memPct = host?.mem_pct ?? host?.mem_percent ?? host?.memory_percent ?? 0
  const diskPct = host?.disk_pct ?? host?.disk_percent ?? 0

  return (
    <div className="space-y-4">
      {error && (
        <div className="flex items-center justify-between rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-400">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-xs underline">
            Dismiss
          </button>
        </div>
      )}
      {toast && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-400">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {toast}
        </div>
      )}

      {/* Sub-tabs */}
      <div className="card p-3.5">
        <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
          {(
            [
              ['yaml', 'Declarative YAML', FileCode2],
              ['revisions', 'Revisions & Rollback', History],
              ['jelly', 'Jelly Importer', FileUp],
              ['auth', 'Users & API Tokens', Users],
              ['host', 'Host & Upgrades', Server],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setSubTab(id)}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                subTab === id
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                  : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* TAB 1: Declarative YAML */}
      {subTab === 'yaml' && (
        <div className="space-y-4">
          <div className="card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Declarative Desired State (YAML)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Edit the complete control-plane state, preview diffs with Plan, and apply atomically
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button onClick={loadYAML} disabled={yamlLoading} className="btn-secondary text-xs">
                  <RefreshCw className={`h-3.5 w-3.5 ${yamlLoading ? 'animate-spin' : ''}`} />
                  Reload
                </button>
                <button onClick={downloadYAML} className="btn-secondary text-xs">
                  <Download className="h-3.5 w-3.5" />
                  Download YAML
                </button>
                <button onClick={handlePlan} disabled={yamlLoading} className="btn-secondary text-xs">
                  Plan / Diff
                </button>
                <button onClick={() => handleApplyYAML()} disabled={yamlLoading} className="btn-primary text-xs">
                  <Upload className="h-3.5 w-3.5" />
                  Apply State
                </button>
              </div>
            </div>

            <input
              value={yamlSummary}
              onChange={(e) => setYamlSummary(e.target.value)}
              placeholder="Optional revision summary (e.g. Add printer reservation)..."
              className="input-field text-xs"
            />

            {/* Validation Errors */}
            {valErrors.length > 0 && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-300 space-y-1.5">
                <div className="flex items-center gap-1.5 font-semibold text-rose-400">
                  <AlertTriangle className="h-4 w-4" />
                  Validation Failed ({valErrors.length} error{valErrors.length === 1 ? '' : 's'})
                </div>
                <ul className="list-disc pl-5 space-y-0.5 font-mono">
                  {valErrors.map((ve, i) => (
                    <li key={i}>
                      <strong>{ve.path}</strong>: {ve.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Structured Plan Diff */}
            {planDiff && (
              <div className="rounded-xl border border-blue-500/30 bg-blue-500/5 p-3.5 text-xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    Plan Result: {planDiff.changed ? planDiff.summary : 'No changes detected'}
                  </span>
                  <button onClick={() => setPlanDiff(null)} className="text-slate-400 hover:text-slate-200">
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
                {(planDiff.changes || []).length > 0 && (
                  <div className="space-y-1 font-mono">
                    {planDiff.changes.map((c, idx) => (
                      <div key={idx} className="flex items-center gap-2">
                        <span
                          className={`inline-flex w-14 justify-center rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                            c.action === 'add'
                              ? 'bg-emerald-500/20 text-emerald-400'
                              : c.action === 'remove'
                                ? 'bg-rose-500/20 text-rose-400'
                                : 'bg-amber-500/20 text-amber-400'
                          }`}
                        >
                          {c.action}
                        </span>
                        <span className="text-slate-400">{c.kind}</span>
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{c.id}</span>
                        {c.detail && <span className="text-slate-500">— {c.detail}</span>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <textarea
              rows={22}
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
              spellCheck={false}
              className="input-field font-mono text-xs leading-relaxed"
            />
          </div>
        </div>
      )}

      {/* TAB 2: Revisions & Rollback */}
      {subTab === 'revisions' && (
        <div className="card overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-200 p-4 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Configuration Revisions</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Every mutation creates an immutable snapshot with instant rollback
              </p>
            </div>
            <button onClick={loadRevisions} className="btn-secondary text-xs">
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50/80 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Rev</th>
                  <th className="px-4 py-2.5">Timestamp</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Summary</th>
                  <th className="px-4 py-2.5">Diff</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                {revisions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                      No configuration revisions yet.
                    </td>
                  </tr>
                ) : (
                  revisions.map((r, idx) => (
                    <tr key={r.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="px-4 py-2.5 font-mono font-bold text-blue-400">
                        #{r.id}
                        {idx === 0 && (
                          <span className="ml-1.5 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-500">
                            Current
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap text-slate-500 dark:text-slate-400">
                        {new Date(r.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">{r.actor}</td>
                      <td className="px-4 py-2.5 text-slate-700 dark:text-slate-200">{r.summary || '—'}</td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {r.diff_summary || '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button onClick={() => handleInspectRevision(r.id)} className="btn-secondary px-2 py-1 text-xs">
                            Inspect
                          </button>
                          {idx > 0 &&
                            (confirmRollbackId === r.id ? (
                              <button onClick={() => handleRollback(r.id)} className="btn-danger px-2 py-1 text-xs">
                                Confirm Rollback
                              </button>
                            ) : (
                              <button
                                onClick={() => setConfirmRollbackId(r.id)}
                                className="btn-secondary px-2 py-1 text-xs text-amber-400"
                              >
                                <RotateCcw className="h-3 w-3" /> Rollback
                              </button>
                            ))}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Inspect Revision Modal */}
          {inspectRev && (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
              <div className="card w-full max-w-3xl max-h-[85vh] flex flex-col p-5">
                <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
                  <div>
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Revision #{inspectRev.revision.id} — {inspectRev.revision.summary}
                    </h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {inspectRev.revision.actor} · {new Date(inspectRev.revision.created_at).toLocaleString()}
                    </p>
                  </div>
                  <button
                    onClick={() => setInspectRev(null)}
                    className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
                <pre className="mt-3 flex-1 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-200">
                  {toYAML(inspectRev.state)}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Jelly Importer */}
      {subTab === 'jelly' && (
        <div className="space-y-4">
          <div className="card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Jelly Migration Importer
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Paste or upload existing <code className="font-mono">kea-dhcp4.conf</code>,{' '}
                  <code className="font-mono">kea-dhcp6.conf</code>,{' '}
                  <code className="font-mono">AdGuardHome.yaml</code>, and{' '}
                  <code className="font-mono">radvd.conf</code> to synthesize Shepherd state &amp; detect drift conflicts
                </p>
              </div>
              <button onClick={handleImportJelly} disabled={jellyImporting} className="btn-primary text-xs">
                <FileUp className="h-3.5 w-3.5" />
                {jellyImporting ? 'Analyzing...' : 'Analyze & Import'}
              </button>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {(
                [
                  ['kea4', 'kea-dhcp4.conf', 'Paste Kea DHCPv4 JSON config...'],
                  ['kea6', 'kea-dhcp6.conf', 'Paste Kea DHCPv6 JSON config...'],
                  ['adguard', 'AdGuardHome.yaml', 'Paste AdGuardHome.yaml config...'],
                  ['radvd', 'radvd.conf', 'Paste radvd.conf interface blocks...'],
                ] as const
              ).map(([field, label, placeholder]) => (
                <div key={field} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-slate-700 dark:text-slate-200">{label}</span>
                    <label className="cursor-pointer text-blue-500 hover:underline">
                      Upload file
                      <input
                        type="file"
                        className="hidden"
                        onChange={(e) => readFileInto(field, e.target.files?.[0] || null)}
                      />
                    </label>
                  </div>
                  <textarea
                    rows={6}
                    value={jellyInputs[field]}
                    onChange={(e) => setJellyInputs((prev) => ({ ...prev, [field]: e.target.value }))}
                    placeholder={placeholder}
                    spellCheck={false}
                    className="input-field font-mono text-xs"
                  />
                </div>
              ))}
            </div>
          </div>

          {jellyResult && (
            <div className="card p-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Import Analysis Report</h4>
                <div className="flex items-center gap-2">
                  <button onClick={loadImportedIntoYAML} className="btn-secondary text-xs">
                    Load into Declarative YAML
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                  <button onClick={applyImportedDirectly} disabled={yamlLoading} className="btn-primary text-xs">
                    Apply Imported State
                  </button>
                </div>
              </div>

              {/* Stats summary */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  ['Networks', jellyResult.stats?.networks ?? jellyResult.state?.networks?.length ?? 0],
                  ['Devices', jellyResult.stats?.devices ?? jellyResult.state?.devices?.length ?? 0],
                  ['Blocklists', jellyResult.stats?.blocklists ?? jellyResult.state?.dns?.blocklists?.length ?? 0],
                  ['Conflicts', jellyConflicts.length],
                ].map(([label, val]) => (
                  <div
                    key={String(label)}
                    className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
                  >
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">{label}</div>
                    <div
                      className={`mt-1 text-xl font-bold ${
                        label === 'Conflicts' && Number(val) > 0
                          ? 'text-amber-400'
                          : 'text-slate-900 dark:text-slate-100'
                      }`}
                    >
                      {val}
                    </div>
                  </div>
                ))}
              </div>

              {/* Highlighted Conflicts */}
              {jellyConflicts.length > 0 && (
                <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-amber-400">
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                    Detected Drift &amp; Conflicts ({jellyConflicts.length}) — Review Before Applying
                  </div>
                  <div className="space-y-1.5 text-xs text-amber-200/90">
                    {jellyConflicts.map((c, i) => (
                      <div key={i} className="rounded-lg bg-slate-950/60 p-2.5 font-mono">
                        {typeof c === 'string' ? (
                          c
                        ) : (
                          <div>
                            <span className="font-bold text-amber-300">
                              {c.hostname || c.entity || c.field || 'Conflict'}
                            </span>
                            {c.message || c.detail || c.description ? `: ${c.message || c.detail || c.description}` : ''}
                            {(c.kea_value || c.adguard_value || c.values) && (
                              <div className="mt-1 text-[11px] text-slate-300">
                                {c.kea_value ? `Kea: ${c.kea_value} ` : ''}
                                {c.adguard_value ? `AdGuard: ${c.adguard_value}` : ''}
                                {c.values ? JSON.stringify(c.values) : ''}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 4: Users & API Tokens */}
      {subTab === 'auth' && (
        <div className="space-y-4">
          {createdRawToken && (
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-400">
                  API Token Created — Copy it now, it will not be shown again!
                </span>
                <button onClick={() => setCreatedRawToken(null)} className="text-slate-400 hover:text-white">
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="flex items-center gap-2">
                <code className="flex-1 overflow-x-auto rounded-lg bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300">
                  {createdRawToken}
                </code>
                <button
                  onClick={() => {
                    navigator.clipboard?.writeText(createdRawToken)
                    showToast('Token copied to clipboard')
                  }}
                  className="btn-primary text-xs shrink-0"
                >
                  <Copy className="h-3.5 w-3.5" /> Copy
                </button>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Users */}
            <div className="card p-4 space-y-4">
              <div className="flex items-center gap-2">
                <Users className="h-4 w-4 text-blue-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Web UI Users</h3>
              </div>

              <form onSubmit={createUser} className="grid grid-cols-12 gap-2">
                <input
                  required
                  value={newUser.username}
                  onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
                  placeholder="Username"
                  className="input-field col-span-4 text-xs"
                />
                <input
                  required
                  type="password"
                  value={newUser.password}
                  onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
                  placeholder="Password"
                  className="input-field col-span-4 text-xs"
                />
                <select
                  value={newUser.role}
                  onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
                  className="input-field col-span-2 text-xs"
                >
                  <option value="readonly">RO</option>
                  <option value="admin">Admin</option>
                </select>
                <button type="submit" className="btn-primary col-span-2 text-xs">
                  <Plus className="h-3.5 w-3.5" />
                </button>
              </form>

              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {users.map((u) => (
                  <div key={u.id} className="flex items-center justify-between py-2.5 text-xs">
                    <div>
                      <span className="font-semibold text-slate-900 dark:text-slate-100">{u.username}</span>
                      <span
                        className={`ml-2 rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          u.role === 'admin' ? 'bg-blue-500/15 text-blue-400' : 'bg-slate-500/15 text-slate-400'
                        }`}
                      >
                        {u.role}
                      </span>
                      <div className="text-[11px] text-slate-400">Created {timeAgo(u.created_at)}</div>
                    </div>
                    <button onClick={() => deleteUser(u.id)} className="btn-secondary p-1.5 text-rose-400">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>

            {/* Scoped API Tokens */}
            <div className="card p-4 space-y-4">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-purple-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Scoped API Tokens</h3>
              </div>

              <form onSubmit={createToken} className="grid grid-cols-12 gap-2">
                <input
                  required
                  value={newToken.name}
                  onChange={(e) => setNewToken({ ...newToken, name: e.target.value })}
                  placeholder="Token name"
                  className="input-field col-span-5 text-xs"
                />
                <select
                  value={newToken.scope}
                  onChange={(e) => setNewToken({ ...newToken, scope: e.target.value })}
                  className="input-field col-span-3 text-xs"
                >
                  <option value="readonly">readonly</option>
                  <option value="metrics">metrics</option>
                  <option value="admin">admin</option>
                </select>
                <input
                  type="number"
                  min={0}
                  value={newToken.expires_in_days}
                  onChange={(e) => setNewToken({ ...newToken, expires_in_days: Number(e.target.value) })}
                  placeholder="Days"
                  title="Expires in days (0 = never)"
                  className="input-field col-span-2 font-mono text-xs"
                />
                <button type="submit" className="btn-primary col-span-2 text-xs">
                  <Plus className="h-3.5 w-3.5" />
                </button>
              </form>

              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {tokens.length === 0 ? (
                  <p className="py-5 text-center text-xs text-slate-400">No API tokens created yet.</p>
                ) : (
                  tokens.map((t) => (
                    <div key={t.id} className="flex items-center justify-between py-2.5 text-xs">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">{t.name}</span>
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-300">
                            {t.prefix}...
                          </span>
                          <span className="rounded-full bg-purple-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-purple-400">
                            {t.scope}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400">
                          By {t.created_by} · Last used: {t.last_used_at ? timeAgo(t.last_used_at) : 'never'}
                          {t.expires_at ? ` · Exp ${new Date(t.expires_at).toLocaleDateString()}` : ''}
                        </div>
                      </div>
                      <button onClick={() => deleteToken(t.id)} className="btn-secondary p-1.5 text-rose-400">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: Host & Zero-Downtime Upgrades */}
      {subTab === 'host' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Host Telemetry */}
            <div className="card p-4 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Server className="h-4 w-4 text-blue-500" />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Host Telemetry {host?.hostname ? `— ${host.hostname}` : ''}
                  </h3>
                </div>
                <button onClick={loadHostAndUpgrade} className="btn-secondary px-2 py-1 text-xs">
                  <RefreshCw className="h-3 w-3" />
                </button>
              </div>

              <div className="space-y-3 text-xs">
                <div>
                  <div className="mb-1 flex justify-between">
                    <span className="text-slate-500 dark:text-slate-400">CPU Usage</span>
                    <span className="font-mono font-semibold">{cpuPct.toFixed(1)}%</span>
                  </div>
                  <ProgressBar percent={cpuPct} colorClass="bg-blue-500" />
                </div>
                <div>
                  <div className="mb-1 flex justify-between">
                    <span className="text-slate-500 dark:text-slate-400">Memory Usage</span>
                    <span className="font-mono font-semibold">
                      {memPct.toFixed(1)}%
                      {host?.mem_total_bytes ? ` (${formatBytes(host.mem_used_bytes)} / ${formatBytes(host.mem_total_bytes)})` : ''}
                    </span>
                  </div>
                  <ProgressBar percent={memPct} colorClass="bg-indigo-500" />
                </div>
                <div>
                  <div className="mb-1 flex justify-between">
                    <span className="text-slate-500 dark:text-slate-400">Disk Usage</span>
                    <span className="font-mono font-semibold">
                      {diskPct.toFixed(1)}%
                      {host?.disk_total_bytes ? ` (${formatBytes(host.disk_used_bytes)} / ${formatBytes(host.disk_total_bytes)})` : ''}
                    </span>
                  </div>
                  <ProgressBar percent={diskPct} colorClass="bg-emerald-500" />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
                <div>
                  <span className="text-slate-500 dark:text-slate-400">Load Avg: </span>
                  <span className="font-mono">
                    {(host?.load_1 ?? host?.load1 ?? 0).toFixed(2)} / {(host?.load_5 ?? host?.load5 ?? 0).toFixed(2)} /{' '}
                    {(host?.load_15 ?? host?.load15 ?? 0).toFixed(2)}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400">Uptime: </span>
                  <span className="font-mono">
                    {host?.uptime_sec || host?.uptime_seconds
                      ? `${Math.floor((host.uptime_sec ?? host.uptime_seconds ?? 0) / 3600)}h`
                      : '—'}
                  </span>
                </div>
              </div>
            </div>

            {/* Zero-Downtime Upgrades */}
            <div className="card p-4 space-y-4">
              <div className="flex items-center gap-2">
                <Rocket className="h-4 w-4 text-emerald-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Zero-Downtime Binary Upgrade</h3>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Uses <code className="font-mono">SO_REUSEPORT</code> and Unix-socket FD + ephemeral DNS pause handoff so
                DNS, DHCP, and HTTP stay live with zero dropped packets.
              </p>

              <dl className="grid grid-cols-2 gap-2 text-xs rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Current Version</dt>
                  <dd className="font-mono font-semibold text-slate-900 dark:text-slate-100">{upgrade?.version || 'dev'}</dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Live Handoff</dt>
                  <dd className={`font-semibold ${upgrade?.supported ? 'text-emerald-500' : 'text-amber-400'}`}>
                    {upgrade?.supported ? 'Supported' : 'Not Active'}
                  </dd>
                </div>
                {upgrade?.pid && (
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Daemon PID</dt>
                    <dd className="font-mono">{upgrade.pid}</dd>
                  </div>
                )}
                {upgrade?.socket_path && (
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Control Socket</dt>
                    <dd className="truncate font-mono">{upgrade.socket_path}</dd>
                  </div>
                )}
              </dl>

              <div className="space-y-2">
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-300">
                  Target Binary Path (blank = re-exec current binary)
                </label>
                <div className="flex gap-2">
                  <input
                    value={upgradeBinaryPath}
                    onChange={(e) => setUpgradeBinaryPath(e.target.value)}
                    placeholder="/usr/local/bin/shepherd"
                    className="input-field font-mono text-xs"
                  />
                  <button
                    onClick={triggerUpgrade}
                    disabled={upgrading || upgrade?.supported === false}
                    className="btn-primary text-xs shrink-0"
                  >
                    <Rocket className="h-3.5 w-3.5" />
                    {upgrading ? 'Upgrading...' : 'Trigger Upgrade'}
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Host Interfaces Table */}
          {host?.interfaces && host.interfaces.length > 0 && (
            <div className="card overflow-hidden">
              <div className="border-b border-slate-200 px-4 py-3 dark:border-slate-800">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Host Network Interfaces</h3>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50/80 text-[11px] uppercase text-slate-500 dark:bg-slate-950/60 dark:text-slate-400">
                    <tr>
                      <th className="px-4 py-2">Interface</th>
                      <th className="px-4 py-2">State</th>
                      <th className="px-4 py-2">MAC / IPs</th>
                      <th className="px-4 py-2 text-right">Rx / Tx Rate</th>
                      <th className="px-4 py-2 text-right">Total Bytes</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                    {host.interfaces.map((iface, i) => {
                      const ifName = iface.name || iface.interface || `eth${i}`
                      const isUp = iface.up ?? iface.state?.toLowerCase() === 'up'
                      return (
                        <tr key={ifName}>
                          <td className="px-4 py-2 font-semibold">{ifName}</td>
                          <td className="px-4 py-2">
                            <span
                              className={`rounded-full px-2 py-0.5 font-sans text-[10px] font-semibold uppercase ${
                                isUp ? 'bg-emerald-500/15 text-emerald-500' : 'bg-slate-500/15 text-slate-400'
                              }`}
                            >
                              {iface.state || (isUp ? 'up' : 'down')}
                            </span>
                          </td>
                          <td className="px-4 py-2 text-[11px] text-slate-400">
                            <div>{iface.mac || '—'}</div>
                            {iface.ips && iface.ips.length > 0 && <div>{iface.ips.join(', ')}</div>}
                          </td>
                          <td className="px-4 py-2 text-right">
                            <span className="text-emerald-500">↓ {formatBps(iface.rx_bps)}</span> /{' '}
                            <span className="text-indigo-400">↑ {formatBps(iface.tx_bps)}</span>
                          </td>
                          <td className="px-4 py-2 text-right text-slate-400">
                            {formatBytes(iface.rx_bytes)} / {formatBytes(iface.tx_bytes)}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
