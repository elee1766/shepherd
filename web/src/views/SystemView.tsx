import { useClipboard } from '@mantine/hooks'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  AlertTriangle,
  BookOpen,
  Check,
  CheckCircle2,
  Columns2,
  Copy,
  Database,
  Download,
  ExternalLink,
  Eye,
  FileCode2,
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
import React, { useMemo, useState } from 'react'
import { useParams } from 'wouter'
import {
  api,
  formatBps,
  formatBytes,
  getErrorMessage,
  timeAgo,
  type APITokenRecord,
  type ConfigRevision,
  type CreateTokenRequest,
  type CreateUserRequest,
  type InterfaceStats,
  type StateDiff,
  type UserRecord,
  type ValidationErrorItem,
} from '../api'
import { ProgressBar } from '../components/Charts'
import { DataTable, type UniFiColumnDef } from '../components/ui/DataTable'
import { InspectorDrawer, Panel, SegmentedTabs, StatusPill } from '../components/ui/UniFiPrimitives'
import { qk, queryClient } from '../state/queries'
import { navigateTo } from '../state/router'

type SystemTab = 'yaml' | 'revisions' | 'access' | 'host'
type DrawerMode = 'view' | 'diff'
type DiffAgainst = 'prev' | 'current'
type DiffViewMode = 'side-by-side' | 'unified'
type PillTone = 'neutral' | 'accent' | 'ok' | 'warn' | 'danger'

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

function isScalarOrEmpty(v: unknown): boolean {
  if (v === null || v === undefined || typeof v !== 'object') return true
  if (Array.isArray(v)) return v.length === 0
  return Object.keys(v as Record<string, unknown>).length === 0
}

function toYAML(val: unknown, indent = 0): string {
  const pad = '  '.repeat(indent)
  if (val === null || val === undefined) return 'null'
  if (typeof val === 'boolean' || typeof val === 'number') return String(val)
  if (typeof val === 'string') {
    if (
      val === '' ||
      /[:#\n\r\t{}[\],&*?|>!'"%@`]|^\s|\s$/.test(val) ||
      /^(true|false|null|yes|no|\d+(\.\d+)?)$/i.test(val)
    ) {
      return JSON.stringify(val)
    }
    return val
  }
  if (Array.isArray(val)) {
    if (val.length === 0) return '[]'
    return val
      .map((item) => {
        if (item !== null && typeof item === 'object' && !Array.isArray(item)) {
          const entries = Object.entries(item as Record<string, unknown>)
          if (entries.length === 0) return `${pad}- {}`
          const [firstK, firstV] = entries[0]
          const firstLine = `${pad}- ${firstK}: ${
            isScalarOrEmpty(firstV) ? toYAML(firstV, indent + 2) : `\n${toYAML(firstV, indent + 2)}`
          }`
          const rest = entries
            .slice(1)
            .map(
              ([k, v]) =>
                `${pad}  ${k}: ${isScalarOrEmpty(v) ? toYAML(v, indent + 2) : `\n${toYAML(v, indent + 2)}`}`,
            )
          return [firstLine, ...rest].join('\n')
        }
        return `${pad}- ${toYAML(item, indent + 1)}`
      })
      .join('\n')
  }
  const entries = Object.entries(val as Record<string, unknown>)
  if (entries.length === 0) return '{}'
  return entries
    .map(([k, v]) => {
      if (isScalarOrEmpty(v)) return `${pad}${k}: ${toYAML(v, indent + 1)}`
      return `${pad}${k}:\n${toYAML(v, indent + 1)}`
    })
    .join('\n')
}

function tokenScopeTone(scope: string): PillTone {
  switch (scope) {
    case 'admin':
      return 'danger'
    case 'propose':
      return 'warn'
    case 'metrics':
      return 'accent'
    default:
      return 'neutral'
  }
}

const EMPTY_REVISIONS: ConfigRevision[] = []
const EMPTY_USERS: UserRecord[] = []
const EMPTY_TOKENS: APITokenRecord[] = []
const EMPTY_INTERFACES: InterfaceStats[] = []

export function SystemView() {
  const params = useParams<{ tab?: string }>()
  const activeTab: SystemTab =
    params.tab === 'revisions' || params.tab === 'access' || params.tab === 'host' ? params.tab : 'yaml'

  const setTab = (next: SystemTab) => {
    navigateTo(`/system/${next}`, { replace: true })
  }

  // Shared feedback
  const [errorBanner, setErrorBanner] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4000)
  }

  // YAML editor state (null = clean, synced with server query)
  const [yamlDraft, setYamlDraft] = useState<string | null>(null)
  const [yamlSummary, setYamlSummary] = useState('')
  const [planDiff, setPlanDiff] = useState<StateDiff | null>(null)
  const [valErrors, setValErrors] = useState<ValidationErrorItem[]>([])

  // Revisions inspector state
  const [selectedRevId, setSelectedRevId] = useState<number | null>(null)
  const [drawerMode, setDrawerMode] = useState<DrawerMode>('view')
  const [diffAgainst, setDiffAgainst] = useState<DiffAgainst>('prev')
  const [diffViewMode, setDiffViewMode] = useState<DiffViewMode>('side-by-side')
  const [confirmRollbackId, setConfirmRollbackId] = useState<number | null>(null)

  // Users & Tokens form state
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'readonly' })
  const [newToken, setNewToken] = useState({ name: '', scope: 'readonly', expires_in_days: 90 })
  const [createdRawToken, setCreatedRawToken] = useState<string | null>(null)

  // Host & Maintenance state
  const [upgradeBinaryPath, setUpgradeBinaryPath] = useState('')
  const [lastCompactInfo, setLastCompactInfo] = useState<{ reclaimed: number; after: number } | null>(null)

  const tokenClipboard = useClipboard({ timeout: 2000 })
  const snapshotClipboard = useClipboard({ timeout: 2000 })

  // Queries
  const yamlQ = useQuery({
    queryKey: qk.stateYAML,
    queryFn: () => api.state.getYAML(),
    enabled: activeTab === 'yaml',
  })

  const yamlValue = yamlDraft ?? yamlQ.data ?? ''

  const revisionsQ = useQuery({
    queryKey: qk.revisions(50),
    queryFn: () => api.revisions.list({ limit: 50 }),
  })

  const revDetailQ = useQuery({
    queryKey: ['revisions', selectedRevId, 'detail'],
    queryFn: () => api.revisions.get(selectedRevId as number),
    enabled: selectedRevId !== null && drawerMode === 'view',
  })

  const revDiffQ = useQuery({
    queryKey: ['revisions', selectedRevId, 'diff', diffAgainst],
    queryFn: () =>
      api.revisions.diff(selectedRevId as number, diffAgainst === 'prev' ? { against: 'prev' } : undefined),
    enabled: selectedRevId !== null && drawerMode === 'diff',
  })

  const usersQ = useQuery({
    queryKey: qk.users,
    queryFn: () => api.auth.listUsers(),
    enabled: activeTab === 'access',
  })

  const tokensQ = useQuery({
    queryKey: qk.tokens,
    queryFn: () => api.auth.listTokens(),
    enabled: activeTab === 'access',
  })

  const hostQ = useQuery({
    queryKey: qk.host,
    queryFn: () => api.monitor.host(),
    enabled: activeTab === 'host',
    refetchInterval: 10_000,
  })

  const upgradeQ = useQuery({
    queryKey: qk.upgrade,
    queryFn: () => api.system.upgradeStatus(),
    enabled: activeTab === 'host',
    refetchInterval: 10_000,
  })

  const overviewQ = useQuery({
    queryKey: qk.overview,
    queryFn: () => api.monitor.overview(),
    enabled: activeTab === 'host',
  })

  const revisions = revisionsQ.data ?? EMPTY_REVISIONS
  const latestRevisionId = revisions.length > 0 ? revisions[0].id : null
  const users = usersQ.data ?? EMPTY_USERS
  const tokens = tokensQ.data ?? EMPTY_TOKENS
  const host = hostQ.data ?? null
  const hostInterfaces = host?.interfaces ?? EMPTY_INTERFACES
  const upgrade = upgradeQ.data ?? null
  const telemetryDbBytes = lastCompactInfo?.after ?? overviewQ.data?.db_size_bytes ?? null

  // Mutations
  const planYAMLMutation = useMutation({
    mutationFn: (text: string) => api.state.planYAML(text),
    onSuccess: (outcome) => {
      setErrorBanner(null)
      if (!outcome.valid) {
        setPlanDiff(null)
        setValErrors(outcome.errors)
        return
      }
      setValErrors([])
      setPlanDiff(outcome.diff)
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Plan failed'))
    },
  })

  const applyYAMLMutation = useMutation({
    mutationFn: ({ text, summary }: { text: string; summary?: string }) => api.state.applyYAML(text, summary),
    onSuccess: async (outcome) => {
      setErrorBanner(null)
      if (!outcome.ok) {
        setValErrors(outcome.errors)
        return
      }
      setValErrors([])
      setYamlDraft(null)
      const body = outcome.result
      setPlanDiff(body.diff || null)
      setYamlSummary('')
      showToast(
        body.changed
          ? `Applied revision #${body.revision_id} (${body.diff?.summary || 'updated'})`
          : 'State already up to date (no changes)',
      )
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: qk.stateYAML }),
        queryClient.invalidateQueries({ queryKey: ['revisions'] }),
        queryClient.invalidateQueries({ queryKey: qk.devices }),
        queryClient.invalidateQueries({ queryKey: qk.networks }),
        queryClient.invalidateQueries({ queryKey: qk.groups }),
        queryClient.invalidateQueries({ queryKey: ['dns'] }),
        queryClient.invalidateQueries({ queryKey: ['topology'] }),
        queryClient.invalidateQueries({ queryKey: ['audit'] }),
      ])
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Apply failed'))
    },
  })

  const rollbackMutation = useMutation({
    mutationFn: (id: number) => api.revisions.rollback(id),
    onSuccess: async (res, id) => {
      setErrorBanner(null)
      setConfirmRollbackId(null)
      setYamlDraft(null)
      showToast(`Rolled back to revision #${id} (${res.diff?.summary || 'restored'})`)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['revisions'] }),
        queryClient.invalidateQueries({ queryKey: qk.stateYAML }),
        queryClient.invalidateQueries({ queryKey: qk.devices }),
        queryClient.invalidateQueries({ queryKey: qk.networks }),
        queryClient.invalidateQueries({ queryKey: qk.groups }),
        queryClient.invalidateQueries({ queryKey: ['dns'] }),
        queryClient.invalidateQueries({ queryKey: ['topology'] }),
        queryClient.invalidateQueries({ queryKey: ['audit'] }),
      ])
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Rollback failed'))
    },
  })

  const createUserMutation = useMutation({
    mutationFn: (body: CreateUserRequest) => api.auth.createUser(body),
    onSuccess: async () => {
      setErrorBanner(null)
      setNewUser({ username: '', password: '', role: 'readonly' })
      showToast('User created')
      await queryClient.invalidateQueries({ queryKey: qk.users })
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to create user'))
    },
  })

  const deleteUserMutation = useMutation({
    mutationFn: (id: string) => api.auth.deleteUser(id),
    onSuccess: async () => {
      setErrorBanner(null)
      showToast('User deleted')
      await queryClient.invalidateQueries({ queryKey: qk.users })
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to delete user'))
    },
  })

  const createTokenMutation = useMutation({
    mutationFn: (body: CreateTokenRequest) => api.auth.createToken(body),
    onSuccess: async (res) => {
      setErrorBanner(null)
      setCreatedRawToken(res.token)
      setNewToken({ name: '', scope: 'readonly', expires_in_days: 90 })
      await queryClient.invalidateQueries({ queryKey: qk.tokens })
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to create API token'))
    },
  })

  const deleteTokenMutation = useMutation({
    mutationFn: (id: string) => api.auth.deleteToken(id),
    onSuccess: async () => {
      setErrorBanner(null)
      showToast('API token revoked')
      await queryClient.invalidateQueries({ queryKey: qk.tokens })
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to revoke token'))
    },
  })

  const backupMutation = useMutation({
    mutationFn: () => api.system.downloadBackup(),
    onSuccess: ({ blob, filename }) => {
      setErrorBanner(null)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      showToast(`Downloaded config backup (${filename}, ${formatBytes(blob.size)})`)
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to download config backup'))
    },
  })

  const compactMutation = useMutation({
    mutationFn: () => api.system.compact(),
    onSuccess: async (res) => {
      setErrorBanner(null)
      setLastCompactInfo({ reclaimed: res.reclaimed_bytes, after: res.after_bytes })
      showToast(
        res.reclaimed_bytes > 0
          ? `Compacted telemetry DB — reclaimed ${formatBytes(res.reclaimed_bytes)}`
          : 'Telemetry DB compacted (already optimal, 0 B reclaimed)',
      )
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: qk.overview }),
        queryClient.invalidateQueries({ queryKey: qk.host }),
      ])
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to compact telemetry DB'))
    },
  })

  const upgradeMutation = useMutation({
    mutationFn: (binaryPath?: string) =>
      api.system.triggerUpgrade(binaryPath ? { binary_path: binaryPath } : undefined),
    onSuccess: async () => {
      setErrorBanner(null)
      showToast('Zero-downtime upgrade initiated')
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: qk.upgrade }),
        queryClient.invalidateQueries({ queryKey: qk.host }),
      ])
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Upgrade trigger failed'))
    },
  })

  // Handlers
  const handleReloadYAML = async () => {
    setPlanDiff(null)
    setValErrors([])
    setYamlDraft(null)
    await yamlQ.refetch()
  }

  const handleDownloadYAML = () => {
    if (!yamlValue.trim() || (yamlDraft === null && !yamlQ.isSuccess)) return
    const blob = new Blob([yamlValue], { type: 'application/yaml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `shepherd-state-${new Date().toISOString().slice(0, 10)}.yaml`
    a.click()
    URL.revokeObjectURL(url)
  }

  const openRevisionDrawer = (id: number, mode: DrawerMode) => {
    setErrorBanner(null)
    setSelectedRevId(id)
    setDrawerMode(mode)
    setConfirmRollbackId(null)
    if (mode === 'diff') {
      setDiffAgainst('prev')
    }
  }

  const handleCreateUser = (e: React.FormEvent) => {
    e.preventDefault()
    if (!newUser.username.trim() || !newUser.password) return
    createUserMutation.mutate({
      username: newUser.username.trim(),
      password: newUser.password,
      role: newUser.role,
    })
  }

  const handleCreateToken = (e: React.FormEvent) => {
    e.preventDefault()
    if (!newToken.name.trim()) return
    createTokenMutation.mutate({
      name: newToken.name.trim(),
      scope: newToken.scope,
      expires_in_days: Number(newToken.expires_in_days) || 0,
    })
  }

  // Columns: Config Revisions
  const revisionColumns = useMemo<UniFiColumnDef<ConfigRevision>[]>(
    () => [
      {
        accessorKey: 'id',
        header: 'Rev',
        cell: ({ row }) => {
          const r = row.original
          const isCurrent = r.id === latestRevisionId
          return (
            <div className="flex items-center gap-1.5 whitespace-nowrap">
              <span className="font-mono font-semibold text-accent tabular-nums">#{r.id}</span>
              {isCurrent && <StatusPill tone="ok">Current</StatusPill>}
            </div>
          )
        },
      },
      {
        accessorKey: 'actor',
        header: 'Actor',
        cell: ({ row }) => <span className="font-medium text-ink">{row.original.actor}</span>,
      },
      {
        accessorKey: 'summary',
        header: 'Summary',
        cell: ({ row }) => <span className="text-ink">{row.original.summary || '—'}</span>,
      },
      {
        accessorKey: 'diff_summary',
        header: 'Diff Summary',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-ink-secondary">{row.original.diff_summary || '—'}</span>
        ),
      },
      {
        accessorKey: 'created_at',
        header: 'Created',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap text-xs text-ink-muted tabular-nums"
            title={new Date(row.original.created_at).toLocaleString()}
          >
            {timeAgo(row.original.created_at)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const r = row.original
          const isCurrent = r.id === latestRevisionId
          const confirming = confirmRollbackId === r.id
          return (
            <div
              className="flex items-center justify-end gap-1.5 whitespace-nowrap"
              onClick={(e) => e.stopPropagation()}
            >
              <button
                type="button"
                onClick={() => openRevisionDrawer(r.id, 'view')}
                className="btn-secondary px-2 py-1 text-[11px]"
              >
                <Eye className="h-3 w-3" />
                View
              </button>
              <button
                type="button"
                onClick={() => openRevisionDrawer(r.id, 'diff')}
                className="btn-secondary px-2 py-1 text-[11px]"
              >
                <GitCompareArrows className="h-3 w-3 text-accent" />
                Diff
              </button>
              {!isCurrent &&
                (confirming ? (
                  <button
                    type="button"
                    disabled={rollbackMutation.isPending}
                    onClick={() => rollbackMutation.mutate(r.id)}
                    className="btn-danger px-2 py-1 text-[11px]"
                  >
                    Confirm Rollback
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmRollbackId(r.id)}
                    className="btn-secondary px-2 py-1 text-[11px] text-warn"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Rollback
                  </button>
                ))}
            </div>
          )
        },
      },
    ],
    [latestRevisionId, confirmRollbackId, rollbackMutation],
  )

  // Columns: Local Users
  const userColumns = useMemo<UniFiColumnDef<UserRecord>[]>(
    () => [
      {
        accessorKey: 'username',
        header: 'Username',
        cell: ({ row }) => <span className="font-semibold text-ink">{row.original.username}</span>,
      },
      {
        accessorKey: 'role',
        header: 'Role',
        cell: ({ row }) => (
          <StatusPill tone={row.original.role === 'admin' ? 'accent' : 'neutral'}>
            {row.original.role}
          </StatusPill>
        ),
      },
      {
        accessorKey: 'created_at',
        header: 'Created',
        cell: ({ row }) => (
          <span
            className="text-xs text-ink-muted tabular-nums"
            title={new Date(row.original.created_at).toLocaleString()}
          >
            {timeAgo(row.original.created_at)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => (
          <div className="flex justify-end">
            <button
              type="button"
              disabled={deleteUserMutation.isPending}
              onClick={() => deleteUserMutation.mutate(row.original.id)}
              title="Delete user"
              className="btn-secondary px-2 py-1 text-danger hover:border-danger/40"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        ),
      },
    ],
    [deleteUserMutation],
  )

  // Columns: API Tokens
  const tokenColumns = useMemo<UniFiColumnDef<APITokenRecord>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Name',
        cell: ({ row }) => <span className="font-semibold text-ink">{row.original.name}</span>,
      },
      {
        accessorKey: 'prefix',
        header: 'Prefix',
        cell: ({ row }) => (
          <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary">
            {row.original.prefix}...
          </code>
        ),
      },
      {
        accessorKey: 'scope',
        header: 'Scope',
        cell: ({ row }) => (
          <StatusPill tone={tokenScopeTone(row.original.scope)}>{row.original.scope}</StatusPill>
        ),
      },
      {
        accessorKey: 'created_by',
        header: 'Created By',
        cell: ({ row }) => <span className="text-xs text-ink-secondary">{row.original.created_by}</span>,
      },
      {
        id: 'last_used_at',
        accessorFn: (row) => row.last_used_at ?? '',
        header: 'Last Used',
        cell: ({ row }) => (
          <span className="text-xs text-ink-muted tabular-nums">
            {row.original.last_used_at ? timeAgo(row.original.last_used_at) : 'never'}
          </span>
        ),
      },
      {
        id: 'expires_at',
        accessorFn: (row) => row.expires_at ?? '',
        header: 'Expires',
        cell: ({ row }) => (
          <span className="text-xs text-ink-muted tabular-nums">
            {row.original.expires_at ? new Date(row.original.expires_at).toLocaleDateString() : 'Never'}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => (
          <div className="flex justify-end">
            <button
              type="button"
              disabled={deleteTokenMutation.isPending}
              onClick={() => deleteTokenMutation.mutate(row.original.id)}
              title="Revoke token"
              className="btn-secondary px-2 py-1 text-[11px] text-danger hover:border-danger/40"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Revoke
            </button>
          </div>
        ),
      },
    ],
    [deleteTokenMutation],
  )

  // Columns: Host NICs
  const nicColumns = useMemo<UniFiColumnDef<InterfaceStats>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Interface',
        cell: ({ row }) => <span className="font-mono font-semibold text-ink">{row.original.name}</span>,
      },
      {
        accessorKey: 'oper_state',
        header: 'State',
        cell: ({ row }) => {
          const isUp = row.original.oper_state.toLowerCase() === 'up'
          return (
            <StatusPill tone={isUp ? 'ok' : 'neutral'} dot>
              {row.original.oper_state || 'unknown'}
            </StatusPill>
          )
        },
      },
      {
        accessorKey: 'speed_mbps',
        header: 'Link Speed',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-ink-secondary tabular-nums">
            {row.original.speed_mbps > 0 ? `${row.original.speed_mbps} Mbps` : '—'}
          </span>
        ),
      },
      {
        id: 'packets',
        accessorFn: (row) => row.rx_packets + row.tx_packets,
        header: 'Packets (Rx / Tx)',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-ink-muted tabular-nums">
            {row.original.rx_packets.toLocaleString()} / {row.original.tx_packets.toLocaleString()}
          </span>
        ),
      },
      {
        id: 'rate',
        accessorFn: (row) => row.rx_bps + row.tx_bps,
        header: 'Rate (Rx / Tx)',
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums">
            <span className="text-ok">↓ {formatBps(row.original.rx_bps)}</span>
            <span className="mx-1.5 text-ink-muted">/</span>
            <span className="text-accent">↑ {formatBps(row.original.tx_bps)}</span>
          </span>
        ),
      },
      {
        id: 'bytes',
        accessorFn: (row) => row.rx_bytes + row.tx_bytes,
        header: 'Total Bytes (Rx / Tx)',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-ink-secondary tabular-nums">
            {formatBytes(row.original.rx_bytes)} / {formatBytes(row.original.tx_bytes)}
          </span>
        ),
      },
    ],
    [],
  )

  const selectedRevMeta = useMemo(
    () => (selectedRevId !== null ? (revisions.find((r) => r.id === selectedRevId) ?? null) : null),
    [selectedRevId, revisions],
  )

  const computedDiff = useMemo(() => {
    if (!revDiffQ.data) return null
    const lines = computeLineDiff(revDiffQ.data.from_yaml, revDiffQ.data.to_yaml)
    return {
      lines,
      sideRows: toSideBySide(lines),
    }
  }, [revDiffQ.data])

  const snapshotYAML = useMemo(
    () => (revDetailQ.data ? toYAML(revDetailQ.data.state) : ''),
    [revDetailQ.data],
  )

  const yamlBusy = yamlQ.isFetching || planYAMLMutation.isPending || applyYAMLMutation.isPending
  const yamlUnavailable = !yamlValue.trim() || (yamlDraft === null && !yamlQ.isSuccess)
  const cpuPct = host?.cpu_pct ?? 0
  const memPct = host?.mem_pct ?? 0
  const diskPct = host?.disk_pct ?? 0

  const tabQueryError =
    (activeTab === 'yaml' && yamlQ.error) ||
    (activeTab === 'revisions' && revisionsQ.error) ||
    (activeTab === 'access' && (usersQ.error || tokensQ.error)) ||
    (activeTab === 'host' && (hostQ.error || upgradeQ.error)) ||
    null

  const displayError =
    errorBanner || (tabQueryError ? getErrorMessage(tabQueryError, 'Failed to load system data') : null)

  return (
    <div className="space-y-5">
      {/* Feedback Banners */}
      {displayError && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-danger/30 bg-danger/10 px-4 py-2.5 text-xs text-danger">
          <span>{displayError}</span>
          {errorBanner && (
            <button type="button" onClick={() => setErrorBanner(null)} className="underline cursor-pointer">
              Dismiss
            </button>
          )}
        </div>
      )}

      {toast && (
        <div className="flex items-center gap-2 rounded-lg border border-ok/30 bg-ok/10 px-4 py-2.5 text-xs font-medium text-ok">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{toast}</span>
        </div>
      )}

      {/* Segmented Tabs with unobtrusive API Docs link in rightSlot */}
      <SegmentedTabs<SystemTab>
        value={activeTab}
        onChange={setTab}
        tabs={[
          {
            id: 'yaml',
            label: 'Declarative YAML',
            icon: <FileCode2 className="h-3.5 w-3.5" />,
          },
          {
            id: 'revisions',
            label: 'Revisions',
            count: revisions.length,
            icon: <History className="h-3.5 w-3.5" />,
          },
          {
            id: 'access',
            label: 'Users & Tokens',
            icon: <Users className="h-3.5 w-3.5" />,
          },
          {
            id: 'host',
            label: 'Host & Maintenance',
            icon: <Server className="h-3.5 w-3.5" />,
          },
        ]}
        rightSlot={
          <a
            href="/docs"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs font-medium text-ink-secondary transition hover:border-line-strong hover:text-accent"
            title="Open interactive OpenAPI 3.1 API documentation"
          >
            <BookOpen className="h-3.5 w-3.5" />
            <span>API Docs</span>
            <ExternalLink className="h-3 w-3 opacity-65" />
          </a>
        }
      />

      {/* TAB 1: Declarative YAML */}
      {activeTab === 'yaml' && (
        <Panel
          title="Declarative Desired State (YAML)"
          subtitle="Edit the full control-plane configuration, preview structured diffs with Plan, and apply atomically"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleReloadYAML}
                disabled={yamlBusy}
                className="btn-secondary text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${yamlQ.isFetching ? 'animate-spin' : ''}`} />
                Reload
              </button>
              <button
                type="button"
                onClick={handleDownloadYAML}
                disabled={yamlUnavailable}
                className="btn-secondary text-xs"
              >
                <Download className="h-3.5 w-3.5" />
                Download YAML
              </button>
              <button
                type="button"
                onClick={() => {
                  if (!yamlUnavailable) planYAMLMutation.mutate(yamlValue)
                }}
                disabled={yamlBusy || yamlUnavailable}
                className="btn-secondary text-xs"
              >
                <GitCompareArrows className="h-3.5 w-3.5" />
                {planYAMLMutation.isPending ? 'Planning...' : 'Plan / Diff'}
              </button>
              <button
                type="button"
                onClick={() => {
                  if (!yamlUnavailable) {
                    applyYAMLMutation.mutate({
                      text: yamlValue,
                      summary: yamlSummary.trim() || undefined,
                    })
                  }
                }}
                disabled={yamlBusy || yamlUnavailable}
                className="btn-primary text-xs"
              >
                <Upload className="h-3.5 w-3.5" />
                {applyYAMLMutation.isPending ? 'Applying...' : 'Apply State'}
              </button>
            </div>
          }
        >
          <div className="space-y-3">
            <input
              value={yamlSummary}
              onChange={(e) => setYamlSummary(e.target.value)}
              placeholder="Optional revision summary (e.g. Add printer reservation)..."
              className="input-field text-xs"
            />

            {/* Validation Errors */}
            {valErrors.length > 0 && (
              <div className="space-y-1.5 rounded-lg border border-danger/35 bg-danger/10 p-3.5 text-xs text-danger">
                <div className="flex items-center gap-1.5 font-semibold">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  Validation Failed ({valErrors.length} error{valErrors.length === 1 ? '' : 's'})
                </div>
                <ul className="list-disc space-y-0.5 pl-5 font-mono text-[11px]">
                  {valErrors.map((ve, idx) => (
                    <li key={idx}>
                      <strong>{ve.path || 'root'}</strong>: {ve.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Structured Plan Diff */}
            {planDiff && (
              <div className="space-y-2 rounded-lg border border-accent/25 bg-accent-soft p-3.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-ink">
                    Plan Result: {planDiff.changed ? planDiff.summary : 'No changes detected'}
                  </span>
                  <button
                    type="button"
                    onClick={() => setPlanDiff(null)}
                    className="rounded p-0.5 text-ink-muted transition hover:bg-surface hover:text-ink cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
                {(planDiff.changes || []).length > 0 && (
                  <div className="space-y-1 font-mono text-[11px]">
                    {planDiff.changes.map((c, idx) => (
                      <div key={idx} className="flex flex-wrap items-center gap-2">
                        <StatusPill
                          tone={c.action === 'add' ? 'ok' : c.action === 'remove' ? 'danger' : 'warn'}
                        >
                          {c.action}
                        </StatusPill>
                        <span className="text-ink-muted">{c.kind}</span>
                        <span className="font-semibold text-ink">{c.id}</span>
                        {c.detail && <span className="text-ink-secondary">— {c.detail}</span>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <textarea
              rows={24}
              value={yamlValue}
              onChange={(e) => setYamlDraft(e.target.value)}
              spellCheck={false}
              placeholder={yamlQ.isLoading ? 'Loading declarative YAML...' : ''}
              className="input-field font-mono text-xs leading-relaxed"
            />
          </div>
        </Panel>
      )}

      {/* TAB 2: Revisions */}
      {activeTab === 'revisions' && (
        <Panel
          title="Configuration Revisions"
          subtitle="Every mutation stores an immutable snapshot with structured diffs and 1-click rollback"
          action={
            <button
              type="button"
              onClick={() => void revisionsQ.refetch()}
              disabled={revisionsQ.isFetching}
              className="btn-secondary text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${revisionsQ.isFetching ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          }
        >
          <DataTable
            data={revisions}
            columns={revisionColumns}
            searchPlaceholder="Search revisions by actor, summary, or diff..."
            emptyText={
              revisionsQ.isLoading ? 'Loading configuration revisions...' : 'No configuration revisions yet.'
            }
            onRowClick={(r) => openRevisionDrawer(r.id, 'view')}
            getRowActive={(r) => r.id === selectedRevId}
          />
        </Panel>
      )}

      {/* TAB 3: Users & API Tokens */}
      {activeTab === 'access' && (
        <div className="space-y-4">
          {createdRawToken && (
            <div className="space-y-2.5 rounded-lg border border-ok/35 bg-ok/10 p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-ok">
                  API Token Created — Copy it now, it will not be shown again.
                </span>
                <button
                  type="button"
                  onClick={() => setCreatedRawToken(null)}
                  aria-label="Dismiss created token banner"
                  className="rounded p-1 text-ink-muted transition hover:bg-surface hover:text-ink cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <code className="flex-1 overflow-x-auto rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-xs text-ink">
                  {createdRawToken}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    tokenClipboard.copy(createdRawToken)
                    showToast('Token copied to clipboard')
                  }}
                  className="btn-primary shrink-0 text-xs"
                >
                  {tokenClipboard.copied ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {tokenClipboard.copied ? 'Copied' : 'Copy Token'}
                </button>
              </div>
            </div>
          )}

          {/* Local Users */}
          <Panel
            title="Local Users"
            subtitle="Manage Web UI accounts and administrative roles"
            action={<Users className="h-4 w-4 text-ink-muted" />}
          >
            <div className="space-y-4">
              <form onSubmit={handleCreateUser} className="grid grid-cols-1 gap-2 sm:grid-cols-12">
                <input
                  required
                  value={newUser.username}
                  onChange={(e) => setNewUser((prev) => ({ ...prev, username: e.target.value }))}
                  placeholder="Username"
                  className="input-field text-xs sm:col-span-4"
                />
                <input
                  required
                  type="password"
                  value={newUser.password}
                  onChange={(e) => setNewUser((prev) => ({ ...prev, password: e.target.value }))}
                  placeholder="Password"
                  className="input-field text-xs sm:col-span-4"
                />
                <select
                  value={newUser.role}
                  onChange={(e) => setNewUser((prev) => ({ ...prev, role: e.target.value }))}
                  className="input-field text-xs sm:col-span-2"
                >
                  <option value="readonly">Read-only</option>
                  <option value="admin">Admin</option>
                </select>
                <button
                  type="submit"
                  disabled={createUserMutation.isPending}
                  className="btn-primary text-xs sm:col-span-2"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add User
                </button>
              </form>

              <DataTable
                data={users}
                columns={userColumns}
                showSearch={users.length > 6}
                searchPlaceholder="Search users..."
                emptyText={usersQ.isLoading ? 'Loading users...' : 'No local users found.'}
              />
            </div>
          </Panel>

          {/* Scoped API Tokens */}
          <Panel
            title="Scoped API Tokens"
            subtitle="Issue bearer tokens for automation, monitoring, and curator agents"
            action={<KeyRound className="h-4 w-4 text-ink-muted" />}
          >
            <div className="space-y-4">
              <form onSubmit={handleCreateToken} className="grid grid-cols-1 gap-2 sm:grid-cols-12">
                <input
                  required
                  value={newToken.name}
                  onChange={(e) => setNewToken((prev) => ({ ...prev, name: e.target.value }))}
                  placeholder="Token name (e.g. prometheus-scraper)"
                  className="input-field text-xs sm:col-span-4"
                />
                <select
                  value={newToken.scope}
                  onChange={(e) => setNewToken((prev) => ({ ...prev, scope: e.target.value }))}
                  className="input-field text-xs sm:col-span-4"
                >
                  <option value="readonly">readonly — Read-only access</option>
                  <option value="metrics">metrics — Prometheus / telemetry</option>
                  <option value="propose">propose — Read + submit proposals &amp; flags</option>
                  <option value="admin">admin — Full control plane</option>
                </select>
                <input
                  type="number"
                  min={0}
                  value={newToken.expires_in_days}
                  onChange={(e) =>
                    setNewToken((prev) => ({ ...prev, expires_in_days: Number(e.target.value) }))
                  }
                  placeholder="Days (0 = never)"
                  title="Expires in days (0 = never)"
                  className="input-field font-mono text-xs tabular-nums sm:col-span-2"
                />
                <button
                  type="submit"
                  disabled={createTokenMutation.isPending}
                  className="btn-primary text-xs sm:col-span-2"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Create Token
                </button>
              </form>

              <DataTable
                data={tokens}
                columns={tokenColumns}
                showSearch={tokens.length > 6}
                searchPlaceholder="Search tokens by name, scope, or creator..."
                emptyText={tokensQ.isLoading ? 'Loading API tokens...' : 'No API tokens created yet.'}
              />
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 4: Host & Maintenance */}
      {activeTab === 'host' && (
        <div className="space-y-4">
          {/* Host Resource ProgressBar Cards */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div className="card space-y-2.5 p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-ink-secondary">CPU Utilization</span>
                <span className="font-mono font-semibold text-ink tabular-nums">{cpuPct.toFixed(1)}%</span>
              </div>
              <ProgressBar percent={cpuPct} colorClass="bg-accent" />
              <div className="flex items-center justify-between text-[11px] text-ink-muted tabular-nums">
                <span>
                  Load: {(host?.load1 ?? 0).toFixed(2)} / {(host?.load5 ?? 0).toFixed(2)} /{' '}
                  {(host?.load15 ?? 0).toFixed(2)}
                </span>
                <span>Uptime: {host?.uptime_sec ? `${Math.floor(host.uptime_sec / 3600)}h` : '—'}</span>
              </div>
            </div>

            <div className="card space-y-2.5 p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-ink-secondary">Memory Utilization</span>
                <span className="font-mono font-semibold text-ink tabular-nums">{memPct.toFixed(1)}%</span>
              </div>
              <ProgressBar percent={memPct} colorClass="bg-accent" />
              <div className="text-[11px] text-ink-muted font-mono tabular-nums">
                {host?.mem_total_bytes
                  ? `${formatBytes(host.mem_used_bytes)} / ${formatBytes(host.mem_total_bytes)}`
                  : 'Waiting for host sample...'}
              </div>
            </div>

            <div className="card space-y-2.5 p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-ink-secondary">Disk Utilization</span>
                <span className="font-mono font-semibold text-ink tabular-nums">{diskPct.toFixed(1)}%</span>
              </div>
              <ProgressBar percent={diskPct} colorClass="bg-ok" />
              <div className="text-[11px] text-ink-muted font-mono tabular-nums">
                {host?.disk_total_bytes
                  ? `${formatBytes(host.disk_used_bytes)} / ${formatBytes(host.disk_total_bytes)}`
                  : 'Waiting for host sample...'}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Database Backup & Maintenance */}
            <Panel
              title="Database Backup & Maintenance"
              subtitle="Online SQLite configuration backup and telemetry.db space compaction"
              action={<Database className="h-4 w-4 text-ink-muted" />}
            >
              <div className="space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
                  <div className="rounded-lg border border-line bg-surface-subtle/50 p-3">
                    <div className="text-[11px] text-ink-muted">Telemetry DB Size</div>
                    <div className="mt-1 font-mono text-sm font-semibold text-ink tabular-nums">
                      {telemetryDbBytes !== null ? formatBytes(telemetryDbBytes) : '—'}
                    </div>
                  </div>
                  <div className="rounded-lg border border-line bg-surface-subtle/50 p-3">
                    <div className="text-[11px] text-ink-muted">Last Reclaimed</div>
                    <div className="mt-1 font-mono text-sm font-semibold text-ok tabular-nums">
                      {lastCompactInfo ? formatBytes(lastCompactInfo.reclaimed) : '—'}
                    </div>
                  </div>
                  <div className="rounded-lg border border-line bg-surface-subtle/50 p-3">
                    <div className="text-[11px] text-ink-muted">Backup Format</div>
                    <div className="mt-1 font-mono text-xs font-semibold text-ink">SQLite WAL (.db)</div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => backupMutation.mutate()}
                    disabled={backupMutation.isPending}
                    className="btn-secondary text-xs"
                  >
                    <Download className={`h-3.5 w-3.5 ${backupMutation.isPending ? 'animate-bounce' : ''}`} />
                    {backupMutation.isPending ? 'Downloading...' : 'Download SQLite Backup (.db)'}
                  </button>
                  <button
                    type="button"
                    onClick={() => compactMutation.mutate()}
                    disabled={compactMutation.isPending}
                    className="btn-primary text-xs"
                  >
                    <Sparkles className={`h-3.5 w-3.5 ${compactMutation.isPending ? 'animate-spin' : ''}`} />
                    {compactMutation.isPending ? 'Compacting...' : 'Compact telemetry.db'}
                  </button>
                </div>
              </div>
            </Panel>

            {/* Zero-Downtime Upgrades */}
            <Panel
              title="Zero-Downtime Binary Upgrade"
              subtitle="SO_REUSEPORT + FD handoff keeps DNS, DHCP, and HTTP live during upgrades"
              action={<Rocket className="h-4 w-4 text-ink-muted" />}
            >
              <div className="space-y-4">
                <dl className="grid grid-cols-2 gap-2.5 rounded-lg border border-line bg-surface-subtle/50 p-3 text-xs sm:grid-cols-3">
                  <div>
                    <dt className="text-[11px] text-ink-muted">Version</dt>
                    <dd className="mt-0.5 font-mono font-semibold text-ink">{upgrade?.version || 'dev'}</dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-ink-muted">Live Handoff</dt>
                    <dd className="mt-0.5">
                      <StatusPill tone={upgrade?.supported ? 'ok' : 'warn'} dot>
                        {upgrade?.supported ? 'Supported' : 'Inactive'}
                      </StatusPill>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-ink-muted">State</dt>
                    <dd className="mt-0.5 font-mono capitalize text-ink">{upgrade?.state || '—'}</dd>
                  </div>
                  {upgrade?.pid ? (
                    <div>
                      <dt className="text-[11px] text-ink-muted">Daemon PID</dt>
                      <dd className="mt-0.5 font-mono text-ink-secondary tabular-nums">{upgrade.pid}</dd>
                    </div>
                  ) : null}
                  {upgrade?.listeners && upgrade.listeners.length > 0 && (
                    <div>
                      <dt className="text-[11px] text-ink-muted">Managed Listeners</dt>
                      <dd className="mt-0.5 font-mono text-ink-secondary tabular-nums">
                        {upgrade.listeners.length}
                      </dd>
                    </div>
                  )}
                  {upgrade?.upgraded_at && (
                    <div>
                      <dt className="text-[11px] text-ink-muted">Last Upgrade</dt>
                      <dd className="mt-0.5 font-mono text-ink-secondary tabular-nums">
                        {timeAgo(upgrade.upgraded_at)}
                      </dd>
                    </div>
                  )}
                </dl>

                {upgrade?.last_error && (
                  <div className="rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-xs text-danger">
                    Last upgrade error: {upgrade.last_error}
                  </div>
                )}

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-ink-secondary">
                    Target Binary Path{' '}
                    <span className="text-[11px] text-ink-muted">(blank = re-exec current)</span>
                  </label>
                  <div className="flex gap-2">
                    <input
                      value={upgradeBinaryPath}
                      onChange={(e) => setUpgradeBinaryPath(e.target.value)}
                      placeholder="/usr/local/bin/shepherd"
                      className="input-field font-mono text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => upgradeMutation.mutate(upgradeBinaryPath.trim() || undefined)}
                      disabled={
                        upgradeMutation.isPending ||
                        !upgrade?.supported ||
                        upgrade.state === 'spawning' ||
                        upgrade.state === 'draining'
                      }
                      className="btn-primary shrink-0 text-xs"
                    >
                      <Rocket className="h-3.5 w-3.5" />
                      {upgradeMutation.isPending ||
                      upgrade?.state === 'spawning' ||
                      upgrade?.state === 'draining'
                        ? 'Upgrading...'
                        : 'Trigger Upgrade'}
                    </button>
                  </div>
                </div>
              </div>
            </Panel>
          </div>

          {/* Host Network Interfaces Table */}
          <Panel
            title="Host Network Interfaces"
            subtitle="Live NIC operational state, link speed, packet counters, and throughput"
            action={
              <button
                type="button"
                onClick={() => {
                  void hostQ.refetch()
                  void upgradeQ.refetch()
                }}
                disabled={hostQ.isFetching}
                className="btn-secondary text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${hostQ.isFetching ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            }
          >
            <DataTable
              data={hostInterfaces}
              columns={nicColumns}
              showSearch={hostInterfaces.length > 8}
              searchPlaceholder="Search interfaces..."
              emptyText={
                hostQ.isLoading ? 'Loading host interfaces...' : 'No host network interfaces reported.'
              }
            />
          </Panel>
        </div>
      )}

      {/* Revision Snapshot / Diff Inspector Drawer */}
      <InspectorDrawer
        open={selectedRevId !== null}
        onClose={() => {
          setSelectedRevId(null)
          setConfirmRollbackId(null)
          setErrorBanner(null)
        }}
        error={errorBanner}
        widthClass="max-w-[780px]"
        title={
          selectedRevId !== null
            ? `Revision #${selectedRevId}${selectedRevMeta?.summary ? ` — ${selectedRevMeta.summary}` : ''}`
            : 'Revision'
        }
        subtitle={
          selectedRevMeta
            ? `${selectedRevMeta.actor} · ${new Date(selectedRevMeta.created_at).toLocaleString()}`
            : undefined
        }
        badge={
          selectedRevId !== null && selectedRevId === latestRevisionId ? (
            <StatusPill tone="ok">Current</StatusPill>
          ) : undefined
        }
        footer={
          selectedRevId !== null && selectedRevId !== latestRevisionId ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-ink-muted">
                Restoring creates a new revision matching snapshot #{selectedRevId}.
              </span>
              <div className="flex items-center gap-2">
                {confirmRollbackId === selectedRevId ? (
                  <>
                    <button
                      type="button"
                      onClick={() => setConfirmRollbackId(null)}
                      className="btn-secondary text-xs"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={rollbackMutation.isPending}
                      onClick={() => rollbackMutation.mutate(selectedRevId)}
                      className="btn-danger text-xs"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      {rollbackMutation.isPending
                        ? 'Rolling Back...'
                        : `Confirm Rollback to #${selectedRevId}`}
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmRollbackId(selectedRevId)}
                    className="btn-secondary text-xs text-warn"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Rollback to #{selectedRevId}
                  </button>
                )}
              </div>
            </div>
          ) : undefined
        }
      >
        <div className="space-y-4">
          {/* Mode Switcher + Diff Controls */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center gap-0.5 rounded-lg border border-line bg-surface-subtle p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setDrawerMode('view')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
                  drawerMode === 'view' ? 'bg-surface text-ink shadow-xs' : 'text-ink-muted hover:text-ink'
                }`}
              >
                <Eye className="h-3.5 w-3.5" />
                Snapshot YAML
              </button>
              <button
                type="button"
                onClick={() => setDrawerMode('diff')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
                  drawerMode === 'diff' ? 'bg-surface text-ink shadow-xs' : 'text-ink-muted hover:text-ink'
                }`}
              >
                <GitCompareArrows className="h-3.5 w-3.5" />
                Diff
              </button>
            </div>

            {drawerMode === 'view' && snapshotYAML && (
              <button
                type="button"
                onClick={() => snapshotClipboard.copy(snapshotYAML)}
                className="btn-secondary px-2.5 py-1 text-xs"
              >
                {snapshotClipboard.copied ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {snapshotClipboard.copied ? 'Copied' : 'Copy YAML'}
              </button>
            )}

            {drawerMode === 'diff' && (
              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex items-center gap-0.5 rounded-lg border border-line bg-surface-subtle p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setDiffAgainst('prev')}
                    className={`rounded-md px-2 py-1 font-medium transition cursor-pointer ${
                      diffAgainst === 'prev'
                        ? 'bg-surface text-ink shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    vs Previous
                  </button>
                  <button
                    type="button"
                    onClick={() => setDiffAgainst('current')}
                    className={`rounded-md px-2 py-1 font-medium transition cursor-pointer ${
                      diffAgainst === 'current'
                        ? 'bg-surface text-ink shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    vs Current
                  </button>
                </div>

                <div className="inline-flex items-center gap-0.5 rounded-lg border border-line bg-surface-subtle p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setDiffViewMode('side-by-side')}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition cursor-pointer ${
                      diffViewMode === 'side-by-side'
                        ? 'bg-surface text-ink shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    <Columns2 className="h-3 w-3" />
                    Split
                  </button>
                  <button
                    type="button"
                    onClick={() => setDiffViewMode('unified')}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium transition cursor-pointer ${
                      diffViewMode === 'unified'
                        ? 'bg-surface text-ink shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    <Rows3 className="h-3 w-3" />
                    Unified
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Drawer Content: Snapshot YAML */}
          {drawerMode === 'view' &&
            (revDetailQ.isLoading ? (
              <div className="flex items-center justify-center py-12 text-xs text-ink-muted">
                <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                Loading revision snapshot...
              </div>
            ) : revDetailQ.isError ? (
              <div className="rounded-lg border border-danger/30 bg-danger/10 p-3.5 text-xs text-danger">
                {getErrorMessage(revDetailQ.error, 'Failed to load revision snapshot')}
              </div>
            ) : (
              <pre className="overflow-auto rounded-lg border border-line bg-canvas p-3.5 font-mono text-[11px] leading-relaxed text-ink">
                {snapshotYAML}
              </pre>
            ))}

          {/* Drawer Content: Revision Diff */}
          {drawerMode === 'diff' &&
            (revDiffQ.isLoading ? (
              <div className="flex items-center justify-center py-12 text-xs text-ink-muted">
                <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                Computing revision diff...
              </div>
            ) : revDiffQ.isError ? (
              <div className="rounded-lg border border-danger/30 bg-danger/10 p-3.5 text-xs text-danger">
                {getErrorMessage(revDiffQ.error, 'Failed to load revision diff')}
              </div>
            ) : revDiffQ.data && computedDiff ? (
              (() => {
                const diffData = revDiffQ.data
                const changes = diffData.diff.changes || []
                const addCount = changes.filter((c) => c.action === 'add').length
                const updCount = changes.filter((c) => c.action === 'update').length
                const remCount = changes.filter((c) => c.action === 'remove').length

                return (
                  <div className="space-y-3">
                    {/* Structured Diff Summary */}
                    <div className="space-y-2.5 rounded-lg border border-line bg-surface-subtle/50 p-3.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-ink">
                          {diffData.diff.summary ||
                            (changes.length > 0
                              ? `${changes.length} structured change(s)`
                              : 'No structural differences')}
                          <span className="ml-2 font-mono text-[11px] font-normal text-ink-muted">
                            (#{diffData.from_revision} → #{diffData.to_revision})
                          </span>
                        </span>
                        <div className="flex items-center gap-1.5 font-mono text-[11px] tabular-nums">
                          <StatusPill tone="ok">+{addCount} added</StatusPill>
                          <StatusPill tone="warn">~{updCount} updated</StatusPill>
                          <StatusPill tone="danger">-{remCount} removed</StatusPill>
                        </div>
                      </div>

                      {changes.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {changes.map((c, idx) => (
                            <span
                              key={idx}
                              title={c.detail || `${c.action} ${c.kind} ${c.id}`}
                              className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                                c.action === 'add'
                                  ? 'border-ok/30 bg-ok/10 text-ok'
                                  : c.action === 'remove'
                                    ? 'border-danger/30 bg-danger/10 text-danger'
                                    : 'border-warn/30 bg-warn/10 text-warn'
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

                    {/* Line-by-Line YAML Diff */}
                    {diffViewMode === 'side-by-side' ? (
                      <div className="overflow-hidden rounded-lg border border-line">
                        <div className="grid grid-cols-2 border-b border-line bg-surface-subtle text-[11px] font-semibold text-ink-secondary">
                          <div className="border-r border-line px-3 py-1.5">
                            {diffAgainst === 'prev'
                              ? `Previous (#${diffData.from_revision})`
                              : `Current Active (#${diffData.from_revision})`}
                          </div>
                          <div className="px-3 py-1.5">Target (#{diffData.to_revision})</div>
                        </div>
                        <div className="max-h-[520px] overflow-auto bg-canvas font-mono text-[11px] leading-5 text-ink">
                          {computedDiff.sideRows.map((row, idx) => (
                            <div key={idx} className="grid grid-cols-2 border-b border-line/50">
                              <div
                                className={`flex min-w-0 overflow-x-auto border-r border-line ${
                                  row.left?.type === 'remove'
                                    ? 'bg-danger/10 text-danger'
                                    : row.left?.type === 'empty'
                                      ? 'bg-surface-subtle/50'
                                      : ''
                                }`}
                              >
                                <span className="w-9 shrink-0 select-none px-1.5 text-right text-ink-muted tabular-nums">
                                  {row.left?.num ?? ''}
                                </span>
                                <span className="w-4 shrink-0 select-none text-center font-bold text-danger">
                                  {row.left?.type === 'remove' ? '-' : ''}
                                </span>
                                <span className="whitespace-pre pr-2">{row.left?.text ?? ''}</span>
                              </div>
                              <div
                                className={`flex min-w-0 overflow-x-auto ${
                                  row.right?.type === 'add'
                                    ? 'bg-ok/10 text-ok'
                                    : row.right?.type === 'empty'
                                      ? 'bg-surface-subtle/50'
                                      : ''
                                }`}
                              >
                                <span className="w-9 shrink-0 select-none px-1.5 text-right text-ink-muted tabular-nums">
                                  {row.right?.num ?? ''}
                                </span>
                                <span className="w-4 shrink-0 select-none text-center font-bold text-ok">
                                  {row.right?.type === 'add' ? '+' : ''}
                                </span>
                                <span className="whitespace-pre pr-2">{row.right?.text ?? ''}</span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <div className="max-h-[520px] overflow-auto rounded-lg border border-line bg-canvas font-mono text-[11px] leading-5 text-ink">
                        {computedDiff.lines.map((line, idx) => (
                          <div
                            key={idx}
                            className={`flex ${
                              line.type === 'add'
                                ? 'bg-ok/10 text-ok'
                                : line.type === 'remove'
                                  ? 'bg-danger/10 text-danger'
                                  : ''
                            }`}
                          >
                            <span className="w-9 shrink-0 select-none px-1.5 text-right text-ink-muted tabular-nums">
                              {line.oldNum ?? ''}
                            </span>
                            <span className="w-9 shrink-0 select-none px-1.5 text-right text-ink-muted tabular-nums">
                              {line.newNum ?? ''}
                            </span>
                            <span
                              className={`w-5 shrink-0 select-none text-center font-bold ${
                                line.type === 'add'
                                  ? 'text-ok'
                                  : line.type === 'remove'
                                    ? 'text-danger'
                                    : 'text-ink-muted'
                              }`}
                            >
                              {line.type === 'add' ? '+' : line.type === 'remove' ? '-' : ' '}
                            </span>
                            <span className="whitespace-pre pr-3">{line.text}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )
              })()
            ) : null)}
        </div>
      </InspectorDrawer>
    </div>
  )
}
