import React, { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Columns2,
  Copy,
  Database,
  Download,
  FileCode2,
  FileUp,
  GitCompareArrows,
  History,
  KeyRound,
  Plus,
  RefreshCw,
  Rocket,
  RotateCcw,
  Rows3,
  Server,
  Sparkles,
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
  oper_state?: string
  speed_mbps?: number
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
  db_size_bytes?: number
  telemetry_db_size_bytes?: number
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

interface RevisionDiffPayload {
  revision_id?: number
  against?: string
  against_id?: number
  diff?: StateDiff
  changes?: ChangeEntry[]
  summary?: string
  changed?: boolean
  from_yaml?: string
  to_yaml?: string
  base_yaml?: string
  target_yaml?: string
  old_yaml?: string
  new_yaml?: string
  left_yaml?: string
  right_yaml?: string
  unified_diff?: string
  yaml_diff?: string
  from_state?: any
  to_state?: any
}

interface CompactResponse {
  before_bytes?: number
  after_bytes?: number
  reclaimed_bytes?: number
  freed_bytes?: number
  size_before_bytes?: number
  size_after_bytes?: number
  duration_ms?: number
}

interface DiffLine {
  type: 'same' | 'add' | 'remove'
  oldNum?: number
  newNum?: number
  text: string
}

interface SideBySideRow {
  left?: { num?: number; text: string; type: 'same' | 'remove' | 'empty' }
  right?: { num?: number; text: string; type: 'same' | 'add' | 'empty' }
}

function computeLineDiff(oldText: string, newText: string): DiffLine[] {
  const a = oldText === '' ? [] : oldText.replace(/\r\n/g, '\n').split('\n')
  const b = newText === '' ? [] : newText.replace(/\r\n/g, '\n').split('\n')
  const m = a.length
  const n = b.length

  // Guard against huge quadratic DP tables; fall back to simple prefix/suffix match if very large
  if (m * n > 250000) {
    const out: DiffLine[] = []
    let i = 0
    while (i < m && i < n && a[i] === b[i]) {
      out.push({ type: 'same', oldNum: i + 1, newNum: i + 1, text: a[i] })
      i++
    }
    for (let x = i; x < m; x++) out.push({ type: 'remove', oldNum: x + 1, text: a[x] })
    for (let y = i; y < n; y++) out.push({ type: 'add', newNum: y + 1, text: b[y] })
    return out
  }

  const dp: Uint32Array[] = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1))
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1]
      }
    }
  }

  const out: DiffLine[] = []
  let i = 0
  let j = 0
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ type: 'same', oldNum: i + 1, newNum: j + 1, text: a[i] })
      i++
      j++
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ type: 'remove', oldNum: i + 1, text: a[i] })
      i++
    } else {
      out.push({ type: 'add', newNum: j + 1, text: b[j] })
      j++
    }
  }
  while (i < m) {
    out.push({ type: 'remove', oldNum: i + 1, text: a[i] })
    i++
  }
  while (j < n) {
    out.push({ type: 'add', newNum: j + 1, text: b[j] })
    j++
  }
  return out
}

function toSideBySide(lines: DiffLine[]): SideBySideRow[] {
  const rows: SideBySideRow[] = []
  let i = 0
  while (i < lines.length) {
    const cur = lines[i]
    if (cur.type === 'same') {
      rows.push({
        left: { num: cur.oldNum, text: cur.text, type: 'same' },
        right: { num: cur.newNum, text: cur.text, type: 'same' },
      })
      i++
    } else {
      const removed: DiffLine[] = []
      const added: DiffLine[] = []
      while (i < lines.length && lines[i].type !== 'same') {
        if (lines[i].type === 'remove') removed.push(lines[i])
        else added.push(lines[i])
        i++
      }
      const maxLen = Math.max(removed.length, added.length)
      for (let k = 0; k < maxLen; k++) {
        rows.push({
          left: removed[k]
            ? { num: removed[k].oldNum, text: removed[k].text, type: 'remove' }
            : { text: '', type: 'empty' },
          right: added[k]
            ? { num: added[k].newNum, text: added[k].text, type: 'add' }
            : { text: '', type: 'empty' },
        })
      }
    }
  }
  return rows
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
  const [diffModalOpen, setDiffModalOpen] = useState(false)
  const [diffRevId, setDiffRevId] = useState<number | null>(null)
  const [diffAgainst, setDiffAgainst] = useState<'prev' | 'current'>('prev')
  const [diffViewMode, setDiffViewMode] = useState<'side-by-side' | 'unified'>('side-by-side')
  const [diffData, setDiffData] = useState<RevisionDiffPayload | null>(null)
  const [diffLoading, setDiffLoading] = useState(false)
  const [diffError, setDiffError] = useState<string | null>(null)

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

  // Host, DB Maintenance & Upgrades tab state
  const [host, setHost] = useState<HostTelemetry | null>(null)
  const [telemetryDbBytes, setTelemetryDbBytes] = useState<number | null>(null)
  const [upgrade, setUpgrade] = useState<UpgradeStatus | null>(null)
  const [upgradeBinaryPath, setUpgradeBinaryPath] = useState('')
  const [upgrading, setUpgrading] = useState(false)
  const [downloadingBackup, setDownloadingBackup] = useState(false)
  const [compactingDb, setCompactingDb] = useState(false)
  const [lastCompactInfo, setLastCompactInfo] = useState<{ reclaimed: number; after?: number } | null>(null)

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
      const [hRes, uRes, ovRes] = await Promise.allSettled([
        apiFetch<HostTelemetry>('/api/v1/monitor/host'),
        apiFetch<UpgradeStatus>('/api/v1/system/upgrade'),
        apiFetch<Record<string, any>>('/api/v1/monitor/overview'),
      ])
      if (hRes.status === 'fulfilled') setHost(hRes.value || null)
      if (uRes.status === 'fulfilled') setUpgrade(uRes.value || null)
      const ovDb =
        ovRes.status === 'fulfilled' && typeof ovRes.value?.db_size_bytes === 'number'
          ? ovRes.value.db_size_bytes
          : null
      const hostDb =
        hRes.status === 'fulfilled'
          ? (hRes.value?.telemetry_db_size_bytes ?? hRes.value?.db_size_bytes ?? null)
          : null
      setTelemetryDbBytes(ovDb ?? hostDb)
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

  const fetchRevisionDiff = async (id: number, against: 'prev' | 'current') => {
    setDiffLoading(true)
    setDiffError(null)
    try {
      const data = await apiFetch<RevisionDiffPayload>(
        `/api/v1/revisions/${id}/diff?against=${encodeURIComponent(against)}`,
      )
      setDiffData(data || null)
    } catch (e: any) {
      setDiffData(null)
      setDiffError(e?.message || 'Failed to load revision diff')
    } finally {
      setDiffLoading(false)
    }
  }

  const handleOpenDiff = (id: number) => {
    setDiffRevId(id)
    setDiffAgainst('prev')
    setDiffModalOpen(true)
    fetchRevisionDiff(id, 'prev')
  }

  const handleSwitchDiffAgainst = (nextAgainst: 'prev' | 'current') => {
    setDiffAgainst(nextAgainst)
    if (diffRevId !== null) {
      fetchRevisionDiff(diffRevId, nextAgainst)
    }
  }

  const handleDownloadBackup = async () => {
    setDownloadingBackup(true)
    setError(null)
    try {
      const res = await fetch('/api/v1/system/backup', { credentials: 'include' })
      if (!res.ok) {
        const text = await res.text().catch(() => '')
        throw new Error(text || `Backup download failed (HTTP ${res.status})`)
      }
      const blob = await res.blob()
      const cd = res.headers.get('Content-Disposition') || ''
      const match = /filename="?([^";]+)"?/i.exec(cd)
      const filename = match?.[1] || `shepherd-config-${new Date().toISOString().slice(0, 10)}.db`
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      showToast(`Downloaded config backup (${filename}, ${formatBytes(blob.size)})`)
    } catch (e: any) {
      setError(e?.message || 'Failed to download config backup')
    } finally {
      setDownloadingBackup(false)
    }
  }

  const handleCompactDB = async () => {
    setCompactingDb(true)
    setError(null)
    try {
      const res = await apiFetch<CompactResponse>('/api/v1/system/compact', { method: 'POST' })
      const before = res?.before_bytes ?? res?.size_before_bytes
      const after = res?.after_bytes ?? res?.size_after_bytes
      const reclaimed =
        res?.reclaimed_bytes ??
        res?.freed_bytes ??
        (typeof before === 'number' && typeof after === 'number' ? Math.max(0, before - after) : 0)
      setLastCompactInfo({ reclaimed, after })
      if (typeof after === 'number') setTelemetryDbBytes(after)
      showToast(
        reclaimed > 0
          ? `Compacted telemetry DB — reclaimed ${formatBytes(reclaimed)}`
          : 'Telemetry DB compacted (already optimal, 0 B reclaimed)',
      )
      await loadHostAndUpgrade()
    } catch (e: any) {
      setError(e?.message || 'Failed to compact telemetry DB')
    } finally {
      setCompactingDb(false)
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
                          <button onClick={() => handleOpenDiff(r.id)} className="btn-secondary px-2 py-1 text-xs">
                            <GitCompareArrows className="h-3 w-3 text-blue-400" /> Diff
                          </button>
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

          {/* Side-by-Side / Unified Revision Diff Modal */}
          {diffModalOpen && diffRevId !== null && (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm">
              <div className="card flex max-h-[90vh] w-full max-w-6xl flex-col p-5">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
                  <div>
                    <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                      <GitCompareArrows className="h-4 w-4 text-blue-500" />
                      Revision #{diffRevId} Diff
                      {diffData?.against_id ? (
                        <span className="font-mono text-xs font-normal text-slate-500 dark:text-slate-400">
                          (compared against #{diffData.against_id})
                        </span>
                      ) : null}
                    </h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Structured resource changes and line-by-line YAML comparison
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {/* Compare Target Toggle */}
                    <div className="flex items-center gap-0.5 rounded-lg bg-slate-100 p-0.5 text-xs dark:bg-slate-950">
                      <button
                        onClick={() => handleSwitchDiffAgainst('prev')}
                        className={`rounded-md px-2.5 py-1 font-medium transition ${
                          diffAgainst === 'prev'
                            ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                            : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                        }`}
                      >
                        vs Previous
                      </button>
                      <button
                        onClick={() => handleSwitchDiffAgainst('current')}
                        className={`rounded-md px-2.5 py-1 font-medium transition ${
                          diffAgainst === 'current'
                            ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                            : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                        }`}
                      >
                        vs Current Active
                      </button>
                    </div>

                    {/* Side-by-Side / Unified Toggle */}
                    <div className="flex items-center gap-0.5 rounded-lg bg-slate-100 p-0.5 text-xs dark:bg-slate-950">
                      <button
                        onClick={() => setDiffViewMode('side-by-side')}
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition ${
                          diffViewMode === 'side-by-side'
                            ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        <Columns2 className="h-3 w-3" /> Split
                      </button>
                      <button
                        onClick={() => setDiffViewMode('unified')}
                        className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition ${
                          diffViewMode === 'unified'
                            ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        <Rows3 className="h-3 w-3" /> Unified
                      </button>
                    </div>

                    <button
                      onClick={() => setDiffModalOpen(false)}
                      className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>
                </div>

                <div className="mt-3 flex-1 overflow-y-auto space-y-3">
                  {diffLoading ? (
                    <div className="flex items-center justify-center py-12 text-xs text-slate-400">
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Computing revision diff...
                    </div>
                  ) : diffError ? (
                    <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-400">
                      {diffError}
                    </div>
                  ) : diffData ? (
                    (() => {
                      const structured = diffData.diff || {
                        changed: Boolean(diffData.changed),
                        summary: diffData.summary || '',
                        changes: Array.isArray(diffData.changes) ? diffData.changes : [],
                      }
                      const changes = structured.changes || []
                      const addCount = changes.filter((c) => c.action === 'add').length
                      const updCount = changes.filter((c) => c.action === 'update').length
                      const remCount = changes.filter((c) => c.action === 'remove').length

                      const leftYAML =
                        diffData.from_yaml ??
                        diffData.base_yaml ??
                        diffData.old_yaml ??
                        diffData.left_yaml ??
                        (diffData.from_state ? toYAML(diffData.from_state) : undefined)
                      const rightYAML =
                        diffData.to_yaml ??
                        diffData.target_yaml ??
                        diffData.new_yaml ??
                        diffData.right_yaml ??
                        (diffData.to_state ? toYAML(diffData.to_state) : undefined)
                      const rawUnified = diffData.unified_diff ?? diffData.yaml_diff

                      const computedLines =
                        typeof leftYAML === 'string' && typeof rightYAML === 'string'
                          ? computeLineDiff(leftYAML, rightYAML)
                          : null
                      const sideRows = computedLines ? toSideBySide(computedLines) : null

                      return (
                        <>
                          {/* Structured Change Badges */}
                          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60 space-y-2.5">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="font-semibold text-slate-800 dark:text-slate-100">
                                {structured.summary || (changes.length > 0 ? `${changes.length} structured change(s)` : 'No structural differences')}
                              </span>
                              <div className="flex items-center gap-1.5 font-mono text-[11px]">
                                <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-semibold text-emerald-500">
                                  +{addCount} added
                                </span>
                                <span className="rounded bg-amber-500/15 px-2 py-0.5 font-semibold text-amber-500">
                                  ~{updCount} updated
                                </span>
                                <span className="rounded bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-400">
                                  -{remCount} removed
                                </span>
                              </div>
                            </div>

                            {changes.length > 0 && (
                              <div className="flex flex-wrap gap-1.5">
                                {changes.map((c, idx) => (
                                  <span
                                    key={idx}
                                    title={c.detail || `${c.action} ${c.kind} ${c.id}`}
                                    className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 font-mono text-[11px] ${
                                      c.action === 'add'
                                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-500'
                                        : c.action === 'remove'
                                          ? 'border-rose-500/30 bg-rose-500/10 text-rose-400'
                                          : 'border-amber-500/30 bg-amber-500/10 text-amber-500'
                                    }`}
                                  >
                                    <span className="font-bold">
                                      {c.action === 'add' ? '+' : c.action === 'remove' ? '-' : '~'}
                                    </span>
                                    <span className="opacity-75">{c.kind}</span>
                                    <span className="font-semibold">{c.id}</span>
                                    {c.detail ? <span className="opacity-75">({c.detail})</span> : null}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>

                          {/* YAML Diff View */}
                          {computedLines && diffViewMode === 'side-by-side' && sideRows ? (
                            <div className="overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800">
                              <div className="grid grid-cols-2 border-b border-slate-200 bg-slate-100 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
                                <div className="border-r border-slate-200 px-3 py-1.5 dark:border-slate-800">
                                  {diffAgainst === 'prev'
                                    ? `Base (Previous${diffData.against_id ? ` #${diffData.against_id}` : ''})`
                                    : `Revision #${diffRevId}`}
                                </div>
                                <div className="px-3 py-1.5">
                                  {diffAgainst === 'prev' ? `Target (Revision #${diffRevId})` : 'Current Active State'}
                                </div>
                              </div>
                              <div className="max-h-[460px] overflow-auto bg-slate-950 font-mono text-[11px] leading-5 text-slate-200">
                                {sideRows.map((row, idx) => (
                                  <div key={idx} className="grid grid-cols-2 border-b border-slate-900/60">
                                    <div
                                      className={`flex border-r border-slate-800/80 ${
                                        row.left?.type === 'remove'
                                          ? 'bg-rose-500/15 text-rose-200'
                                          : row.left?.type === 'empty'
                                            ? 'bg-slate-900/40'
                                            : ''
                                      }`}
                                    >
                                      <span className="w-10 shrink-0 select-none px-2 text-right text-slate-500">
                                        {row.left?.num ?? ''}
                                      </span>
                                      <span className="w-4 shrink-0 select-none text-center font-bold text-rose-400">
                                        {row.left?.type === 'remove' ? '-' : ''}
                                      </span>
                                      <span className="whitespace-pre pr-2">{row.left?.text ?? ''}</span>
                                    </div>
                                    <div
                                      className={`flex ${
                                        row.right?.type === 'add'
                                          ? 'bg-emerald-500/15 text-emerald-200'
                                          : row.right?.type === 'empty'
                                            ? 'bg-slate-900/40'
                                            : ''
                                      }`}
                                    >
                                      <span className="w-10 shrink-0 select-none px-2 text-right text-slate-500">
                                        {row.right?.num ?? ''}
                                      </span>
                                      <span className="w-4 shrink-0 select-none text-center font-bold text-emerald-400">
                                        {row.right?.type === 'add' ? '+' : ''}
                                      </span>
                                      <span className="whitespace-pre pr-2">{row.right?.text ?? ''}</span>
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          ) : computedLines ? (
                            <div className="max-h-[480px] overflow-auto rounded-xl border border-slate-200 bg-slate-950 font-mono text-[11px] leading-5 text-slate-200 dark:border-slate-800">
                              {computedLines.map((line, idx) => (
                                <div
                                  key={idx}
                                  className={`flex ${
                                    line.type === 'add'
                                      ? 'bg-emerald-500/15 text-emerald-200'
                                      : line.type === 'remove'
                                        ? 'bg-rose-500/15 text-rose-200'
                                        : ''
                                  }`}
                                >
                                  <span className="w-10 shrink-0 select-none px-2 text-right text-slate-500">
                                    {line.oldNum ?? ''}
                                  </span>
                                  <span className="w-10 shrink-0 select-none px-2 text-right text-slate-500">
                                    {line.newNum ?? ''}
                                  </span>
                                  <span
                                    className={`w-5 shrink-0 select-none text-center font-bold ${
                                      line.type === 'add'
                                        ? 'text-emerald-400'
                                        : line.type === 'remove'
                                          ? 'text-rose-400'
                                          : 'text-slate-600'
                                    }`}
                                  >
                                    {line.type === 'add' ? '+' : line.type === 'remove' ? '-' : ' '}
                                  </span>
                                  <span className="whitespace-pre pr-3">{line.text}</span>
                                </div>
                              ))}
                            </div>
                          ) : rawUnified ? (
                            <div className="max-h-[480px] overflow-auto rounded-xl border border-slate-200 bg-slate-950 p-3 font-mono text-[11px] leading-5 dark:border-slate-800">
                              {rawUnified.split('\n').map((line, idx) => (
                                <div
                                  key={idx}
                                  className={`whitespace-pre px-1.5 ${
                                    line.startsWith('+') && !line.startsWith('+++')
                                      ? 'bg-emerald-500/15 text-emerald-300'
                                      : line.startsWith('-') && !line.startsWith('---')
                                        ? 'bg-rose-500/15 text-rose-300'
                                        : line.startsWith('@@')
                                          ? 'bg-blue-500/10 text-cyan-300'
                                          : 'text-slate-300'
                                  }`}
                                >
                                  {line || ' '}
                                </div>
                              ))}
                            </div>
                          ) : (
                            <div className="rounded-xl border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                              No YAML line diff available for this revision.
                            </div>
                          )}
                        </>
                      )
                    })()
                  ) : null}
                </div>
              </div>
            </div>
          )}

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

          {/* Database Backup & Maintenance Card */}
          <div className="card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-indigo-500/10 text-indigo-400">
                  <Database className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Database Backup &amp; Maintenance
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Snapshot Shepherd&apos;s SQLite configuration database or reclaim disk space via telemetry compaction
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={handleDownloadBackup}
                  disabled={downloadingBackup}
                  className="btn-secondary text-xs"
                >
                  <Download className={`h-3.5 w-3.5 ${downloadingBackup ? 'animate-bounce' : ''}`} />
                  {downloadingBackup ? 'Downloading...' : 'Download Config Backup (.db)'}
                </button>
                <button
                  onClick={handleCompactDB}
                  disabled={compactingDb}
                  className="btn-primary text-xs"
                >
                  <Sparkles className={`h-3.5 w-3.5 ${compactingDb ? 'animate-spin' : ''}`} />
                  {compactingDb ? 'Compacting...' : 'Compact Telemetry DB'}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="text-slate-500 dark:text-slate-400">Telemetry DB Size</div>
                <div className="mt-1 font-mono text-base font-bold text-slate-900 dark:text-slate-100">
                  {telemetryDbBytes !== null ? formatBytes(telemetryDbBytes) : '—'}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="text-slate-500 dark:text-slate-400">Last Compaction Reclaimed</div>
                <div className="mt-1 font-mono text-base font-bold text-emerald-500">
                  {lastCompactInfo ? formatBytes(lastCompactInfo.reclaimed) : '—'}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="text-slate-500 dark:text-slate-400">Backup Format</div>
                <div className="mt-1 font-mono text-sm font-semibold text-slate-800 dark:text-slate-200">
                  SQLite WAL Snapshot (.db)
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
                      const stateText = iface.state || iface.oper_state
                      const isUp = iface.up ?? stateText?.toLowerCase() === 'up'
                      return (
                        <tr key={ifName}>
                          <td className="px-4 py-2 font-semibold">{ifName}</td>
                          <td className="px-4 py-2">
                            <span
                              className={`rounded-full px-2 py-0.5 font-sans text-[10px] font-semibold uppercase ${
                                isUp ? 'bg-emerald-500/15 text-emerald-500' : 'bg-slate-500/15 text-slate-400'
                              }`}
                            >
                              {stateText || (isUp ? 'up' : 'down')}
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
