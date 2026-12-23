import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Flag,
  GitPullRequest,
  Link2,
  Play,
  Plus,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Sliders,
  X,
  XCircle,
} from 'lucide-react'
import { DataFlag, Proposal, ReconcileConfig, apiFetch, timeAgo } from '../api'

interface ProposalsViewProps {
  refreshTick: number
  onQueueChanged?: () => void
}

type MainSubTab = 'proposals' | 'flags' | 'policy'
type ProposalFilter = 'active' | 'validated' | 'conflicted' | 'invalid' | 'applied' | 'rejected' | 'all'
type FlagFilter = 'active' | 'resolved' | 'dismissed' | 'all'

const PROPOSAL_FILTERS: { id: ProposalFilter; label: string }[] = [
  { id: 'active', label: 'Active' },
  { id: 'validated', label: 'Validated' },
  { id: 'conflicted', label: 'Conflicted' },
  { id: 'invalid', label: 'Invalid' },
  { id: 'applied', label: 'Applied' },
  { id: 'rejected', label: 'Rejected' },
  { id: 'all', label: 'All' },
]

const FLAG_FILTERS: { id: FlagFilter; label: string }[] = [
  { id: 'active', label: 'Open & In Review' },
  { id: 'resolved', label: 'Resolved' },
  { id: 'dismissed', label: 'Dismissed' },
  { id: 'all', label: 'All' },
]

const FLAG_TARGET_KINDS: { value: string; label: string }[] = [
  { value: 'device', label: 'Device' },
  { value: 'network', label: 'Network' },
  { value: 'dns_record', label: 'DNS Record' },
  { value: 'group', label: 'Device Group' },
  { value: 'infra_node', label: 'Infra Node' },
  { value: 'device_link', label: 'Device Link' },
  { value: 'dns_config', label: 'DNS Config' },
]

const FLAG_REASONS: { value: string; label: string }[] = [
  { value: 'outdated', label: 'Outdated' },
  { value: 'possibly_incorrect', label: 'Possibly Incorrect' },
  { value: 'stale', label: 'Stale' },
  { value: 'duplicate', label: 'Duplicate' },
  { value: 'missing_metadata', label: 'Missing Metadata' },
]

const PROPOSAL_KINDS: { kind: string; label: string; description: string; destructive?: boolean }[] = [
  { kind: 'upsert_device', label: 'Upsert Device', description: 'Create or update device inventory, MACs, aliases & reservations' },
  { kind: 'delete_device', label: 'Delete Device', description: 'Remove a device from the Shepherd registry', destructive: true },
  { kind: 'upsert_dns_record', label: 'Upsert DNS Record', description: 'Create or modify a custom local DNS record' },
  { kind: 'delete_dns_record', label: 'Delete DNS Record', description: 'Remove a custom local DNS record', destructive: true },
  { kind: 'add_user_rule', label: 'Add DNS Rule', description: 'Append a custom AdGuard/AdBlock filter rule' },
  { kind: 'remove_user_rule', label: 'Remove DNS Rule', description: 'Remove a custom DNS filter rule', destructive: true },
  { kind: 'upsert_group', label: 'Upsert Group', description: 'Create or modify a device group and its DNS profile' },
  { kind: 'delete_group', label: 'Delete Group', description: 'Remove a device group', destructive: true },
  { kind: 'upsert_network', label: 'Upsert Network', description: 'Create or modify a network subnet, DHCP pool, or RA config' },
  { kind: 'delete_network', label: 'Delete Network', description: 'Remove a network configuration', destructive: true },
  { kind: 'upsert_infra_node', label: 'Upsert Infra Node', description: 'Create or modify a switch, AP, or topology node' },
  { kind: 'delete_infra_node', label: 'Delete Infra Node', description: 'Remove an infrastructure node from topology', destructive: true },
  { kind: 'upsert_device_link', label: 'Upsert Device Link', description: 'Create or modify a manual device-to-infrastructure link' },
  { kind: 'delete_device_link', label: 'Delete Device Link', description: 'Remove a manual device link', destructive: true },
]

const DEFAULT_RECONCILE_CONFIG: ReconcileConfig = {
  enabled: true,
  interval_sec: 60,
  default_action: 'require_approval',
  min_auto_apply_confidence: 0.9,
  kind_policies: {},
}

function isProposalActive(status: string): boolean {
  return status === 'pending' || status === 'validated' || status === 'invalid' || status === 'conflicted'
}

function isFlagActive(status: string): boolean {
  return status === 'open' || status === 'in_review'
}

function proposalStatusClass(status: string): string {
  switch (status) {
    case 'validated':
      return 'border-blue-500/30 bg-blue-500/10 text-blue-600 dark:text-blue-400'
    case 'conflicted':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400'
    case 'invalid':
      return 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
    case 'applied':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
    case 'rejected':
      return 'border-slate-400/30 bg-slate-500/10 text-slate-600 dark:text-slate-400'
    case 'superseded':
      return 'border-purple-500/30 bg-purple-500/10 text-purple-600 dark:text-purple-400'
    default:
      return 'border-cyan-500/30 bg-cyan-500/10 text-cyan-600 dark:text-cyan-400'
  }
}

function proposalKindClass(kind: string): string {
  if (kind.startsWith('delete_') || kind.startsWith('remove_')) {
    return 'border-rose-500/25 bg-rose-500/10 text-rose-600 dark:text-rose-300'
  }
  return 'border-indigo-500/25 bg-indigo-500/10 text-indigo-600 dark:text-indigo-300'
}

function confidenceClass(confidence: number): string {
  if (confidence >= 0.85) return 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
  if (confidence >= 0.6) return 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
  return 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
}

function flagReasonClass(reason: string): string {
  switch (reason) {
    case 'outdated':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400'
    case 'possibly_incorrect':
      return 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
    case 'stale':
      return 'border-orange-500/30 bg-orange-500/10 text-orange-600 dark:text-orange-400'
    case 'duplicate':
      return 'border-purple-500/30 bg-purple-500/10 text-purple-600 dark:text-purple-400'
    case 'missing_metadata':
      return 'border-blue-500/30 bg-blue-500/10 text-blue-600 dark:text-blue-400'
    default:
      return 'border-slate-400/30 bg-slate-500/10 text-slate-600 dark:text-slate-300'
  }
}

function flagStatusClass(status: string): string {
  switch (status) {
    case 'open':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400'
    case 'in_review':
      return 'border-blue-500/30 bg-blue-500/10 text-blue-600 dark:text-blue-400'
    case 'resolved':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
    case 'dismissed':
      return 'border-slate-400/30 bg-slate-500/10 text-slate-500 dark:text-slate-400'
    default:
      return 'border-slate-400/30 bg-slate-500/10 text-slate-500 dark:text-slate-400'
  }
}

function formatPayloadJSON(payload: any): string {
  if (payload === null || payload === undefined) return 'null'
  if (typeof payload === 'string') {
    try {
      return JSON.stringify(JSON.parse(payload), null, 2)
    } catch {
      return payload
    }
  }
  try {
    return JSON.stringify(payload, null, 2)
  } catch {
    return String(payload)
  }
}

export function ProposalsView({ refreshTick, onQueueChanged }: ProposalsViewProps) {
  const [subTab, setSubTab] = useState<MainSubTab>('proposals')

  // Proposals state
  const [proposalFilter, setProposalFilter] = useState<ProposalFilter>('active')
  const [proposalSearch, setProposalSearch] = useState('')
  const [proposals, setProposals] = useState<Proposal[]>([])
  const [activeProposalsCount, setActiveProposalsCount] = useState(0)
  const [expandedPayloads, setExpandedPayloads] = useState<Record<string, boolean>>({})
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({})
  const [actingProposalId, setActingProposalId] = useState<string | null>(null)
  const [reconciling, setReconciling] = useState(false)

  // Flags state
  const [flagFilter, setFlagFilter] = useState<FlagFilter>('active')
  const [flagSearch, setFlagSearch] = useState('')
  const [flags, setFlags] = useState<DataFlag[]>([])
  const [activeFlagsCount, setActiveFlagsCount] = useState(0)
  const [flagResolutionNotes, setFlagResolutionNotes] = useState<Record<string, string>>({})
  const [actingFlagId, setActingFlagId] = useState<string | null>(null)

  // Create Flag modal state
  const [flagModalOpen, setFlagModalOpen] = useState(false)
  const [flagForm, setFlagForm] = useState({
    target_kind: 'device',
    target_id: '',
    field: '',
    reason: 'outdated',
    note: '',
  })
  const [creatingFlag, setCreatingFlag] = useState(false)

  // Reconciler Policy state
  const [policy, setPolicy] = useState<ReconcileConfig>(DEFAULT_RECONCILE_CONFIG)
  const [policyLoaded, setPolicyLoaded] = useState(false)
  const [savingPolicy, setSavingPolicy] = useState(false)

  // Shared UI state
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4000)
  }

  const loadProposals = useCallback(async () => {
    const query = proposalFilter === 'all' ? '' : `?status=${encodeURIComponent(proposalFilter)}`
    const [listRes, activeRes] = await Promise.allSettled([
      apiFetch<Proposal[]>(`/api/v1/proposals${query}`),
      proposalFilter === 'active'
        ? Promise.resolve(null)
        : apiFetch<Proposal[]>('/api/v1/proposals?status=active'),
    ])
    if (listRes.status === 'fulfilled') {
      const rows = Array.isArray(listRes.value) ? listRes.value : []
      setProposals(rows)
      if (proposalFilter === 'active') {
        setActiveProposalsCount(rows.length)
      }
    } else {
      throw listRes.reason
    }
    if (proposalFilter !== 'active' && activeRes.status === 'fulfilled' && Array.isArray(activeRes.value)) {
      setActiveProposalsCount(activeRes.value.length)
    }
  }, [proposalFilter])

  const loadFlags = useCallback(async () => {
    const query = flagFilter === 'all' ? '' : `?status=${encodeURIComponent(flagFilter)}`
    const [listRes, activeRes] = await Promise.allSettled([
      apiFetch<DataFlag[]>(`/api/v1/flags${query}`),
      flagFilter === 'active' ? Promise.resolve(null) : apiFetch<DataFlag[]>('/api/v1/flags?status=active'),
    ])
    if (listRes.status === 'fulfilled') {
      const rows = Array.isArray(listRes.value) ? listRes.value : []
      setFlags(rows)
      if (flagFilter === 'active') {
        setActiveFlagsCount(rows.length)
      }
    } else {
      throw listRes.reason
    }
    if (flagFilter !== 'active' && activeRes.status === 'fulfilled' && Array.isArray(activeRes.value)) {
      setActiveFlagsCount(activeRes.value.length)
    }
  }, [flagFilter])

  const loadPolicy = useCallback(async () => {
    const cfg = await apiFetch<ReconcileConfig>('/api/v1/reconcile/config')
    if (cfg) {
      setPolicy({
        enabled: Boolean(cfg.enabled),
        interval_sec: Number(cfg.interval_sec) || 60,
        default_action: cfg.default_action || 'require_approval',
        min_auto_apply_confidence:
          typeof cfg.min_auto_apply_confidence === 'number' ? cfg.min_auto_apply_confidence : 0.9,
        kind_policies: { ...(cfg.kind_policies || {}) },
      })
      setPolicyLoaded(true)
    }
  }, [])

  const loadAll = useCallback(async () => {
    setLoading(true)
    try {
      const tasks: Promise<unknown>[] = [loadProposals(), loadFlags()]
      if (subTab === 'policy' || !policyLoaded) {
        tasks.push(loadPolicy())
      }
      const results = await Promise.allSettled(tasks)
      const firstRejected = results.find((r) => r.status === 'rejected') as PromiseRejectedResult | undefined
      if (firstRejected) {
        setError(firstRejected.reason?.message || 'Failed to load review queue data')
      } else {
        setError(null)
      }
    } finally {
      setLoading(false)
    }
  }, [loadProposals, loadFlags, loadPolicy, subTab, policyLoaded])

  useEffect(() => {
    loadAll()
  }, [loadAll, refreshTick])

  const filteredProposals = useMemo(() => {
    const q = proposalSearch.trim().toLowerCase()
    if (!q) return proposals
    return proposals.filter(
      (p) =>
        p.id.toLowerCase().includes(q) ||
        p.kind.toLowerCase().includes(q) ||
        p.target_key.toLowerCase().includes(q) ||
        p.summary.toLowerCase().includes(q) ||
        (p.rationale || '').toLowerCase().includes(q) ||
        p.proposed_by.toLowerCase().includes(q) ||
        (p.flag_id || '').toLowerCase().includes(q),
    )
  }, [proposals, proposalSearch])

  const filteredFlags = useMemo(() => {
    const q = flagSearch.trim().toLowerCase()
    if (!q) return flags
    return flags.filter(
      (f) =>
        f.id.toLowerCase().includes(q) ||
        f.target_kind.toLowerCase().includes(q) ||
        f.target_id.toLowerCase().includes(q) ||
        (f.field || '').toLowerCase().includes(q) ||
        f.reason.toLowerCase().includes(q) ||
        f.note.toLowerCase().includes(q) ||
        f.reported_by.toLowerCase().includes(q) ||
        (f.linked_proposal_id || '').toLowerCase().includes(q),
    )
  }, [flags, flagSearch])

  const handleReconcileNow = async () => {
    setReconciling(true)
    setError(null)
    try {
      const res = await apiFetch<Record<string, any> | undefined>('/api/v1/reconcile/run', { method: 'POST' })
      if (res && typeof res === 'object') {
        const parts: string[] = []
        if (typeof res.checked === 'number') parts.push(`${res.checked} checked`)
        if (typeof res.validated === 'number') parts.push(`${res.validated} validated`)
        if (typeof res.applied === 'number') parts.push(`${res.applied} applied`)
        if (typeof res.conflicted === 'number' && res.conflicted > 0) parts.push(`${res.conflicted} conflicted`)
        if (typeof res.invalid === 'number' && res.invalid > 0) parts.push(`${res.invalid} invalid`)
        if (typeof res.superseded === 'number' && res.superseded > 0) parts.push(`${res.superseded} superseded`)
        showToast(parts.length > 0 ? `Reconciliation complete: ${parts.join(', ')}` : 'Reconciliation pass completed')
      } else {
        showToast('Reconciliation pass completed')
      }
      await loadAll()
      onQueueChanged?.()
    } catch (e: any) {
      setError(e?.message || 'Reconciliation run failed')
    } finally {
      setReconciling(false)
    }
  }

  const handleApproveProposal = async (p: Proposal) => {
    setActingProposalId(p.id)
    setError(null)
    try {
      const note = (reviewNotes[p.id] || '').trim()
      await apiFetch(`/api/v1/proposals/${encodeURIComponent(p.id)}/approve`, {
        method: 'POST',
        body: JSON.stringify({ note }),
      })
      setReviewNotes((prev) => {
        const next = { ...prev }
        delete next[p.id]
        return next
      })
      showToast(`Approved and applied proposal "${p.summary}"`)
      await loadAll()
      onQueueChanged?.()
    } catch (e: any) {
      setError(e?.message || 'Failed to approve proposal')
    } finally {
      setActingProposalId(null)
    }
  }

  const handleRejectProposal = async (p: Proposal) => {
    setActingProposalId(p.id)
    setError(null)
    try {
      const note = (reviewNotes[p.id] || '').trim()
      await apiFetch(`/api/v1/proposals/${encodeURIComponent(p.id)}/reject`, {
        method: 'POST',
        body: JSON.stringify({ note }),
      })
      setReviewNotes((prev) => {
        const next = { ...prev }
        delete next[p.id]
        return next
      })
      showToast(`Rejected proposal "${p.summary}"`)
      await loadAll()
      onQueueChanged?.()
    } catch (e: any) {
      setError(e?.message || 'Failed to reject proposal')
    } finally {
      setActingProposalId(null)
    }
  }

  const handleCreateFlag = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!flagForm.target_id.trim()) return
    setCreatingFlag(true)
    setError(null)
    try {
      await apiFetch('/api/v1/flags', {
        method: 'POST',
        body: JSON.stringify({
          target_kind: flagForm.target_kind,
          target_id: flagForm.target_id.trim(),
          field: flagForm.field.trim() || undefined,
          reason: flagForm.reason,
          note: flagForm.note.trim(),
        }),
      })
      setFlagModalOpen(false)
      setFlagForm({ target_kind: 'device', target_id: '', field: '', reason: 'outdated', note: '' })
      showToast('Data quality flag created')
      await loadAll()
      onQueueChanged?.()
    } catch (e: any) {
      setError(e?.message || 'Failed to create data flag')
    } finally {
      setCreatingFlag(false)
    }
  }

  const handleResolveFlag = async (f: DataFlag, status: 'resolved' | 'dismissed') => {
    setActingFlagId(f.id)
    setError(null)
    try {
      const note = (flagResolutionNotes[f.id] || '').trim()
      await apiFetch(`/api/v1/flags/${encodeURIComponent(f.id)}/resolve`, {
        method: 'POST',
        body: JSON.stringify({ status, note }),
      })
      setFlagResolutionNotes((prev) => {
        const next = { ...prev }
        delete next[f.id]
        return next
      })
      showToast(`Flag on ${f.target_kind}/${f.target_id} marked ${status}`)
      await loadAll()
      onQueueChanged?.()
    } catch (e: any) {
      setError(e?.message || `Failed to mark flag ${status}`)
    } finally {
      setActingFlagId(null)
    }
  }

  const handleKindPolicyChange = (kind: string, value: string) => {
    setPolicy((prev) => {
      const nextMap = { ...(prev.kind_policies || {}) }
      if (value === 'inherit') {
        delete nextMap[kind]
      } else {
        nextMap[kind] = value
      }
      return { ...prev, kind_policies: nextMap }
    })
  }

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingPolicy(true)
    setError(null)
    try {
      const cleanPolicies: Record<string, string> = {}
      for (const [k, v] of Object.entries(policy.kind_policies || {})) {
        if (v === 'require_approval' || v === 'auto_apply') {
          cleanPolicies[k] = v
        }
      }
      const clampedConf = Math.max(0, Math.min(1, Number(policy.min_auto_apply_confidence) || 0))
      const payload: ReconcileConfig = {
        enabled: Boolean(policy.enabled),
        interval_sec: Math.max(5, Number(policy.interval_sec) || 60),
        default_action: policy.default_action === 'auto_apply' ? 'auto_apply' : 'require_approval',
        min_auto_apply_confidence: Number(clampedConf.toFixed(2)),
        kind_policies: cleanPolicies,
      }
      await apiFetch('/api/v1/reconcile/config', {
        method: 'PUT',
        body: JSON.stringify(payload),
      })
      setPolicy(payload)
      showToast('Reconciler policy saved')
    } catch (e: any) {
      setError(e?.message || 'Failed to save reconciler policy')
    } finally {
      setSavingPolicy(false)
    }
  }

  const jumpToFlag = (flagId: string) => {
    setSubTab('flags')
    setFlagFilter('all')
    setFlagSearch(flagId)
  }

  const jumpToProposal = (proposalId: string) => {
    setSubTab('proposals')
    setProposalFilter('all')
    setProposalSearch(proposalId)
  }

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
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-500 dark:text-emerald-400">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {toast}
        </div>
      )}

      {/* Top Sub-Tab Switcher */}
      <div className="card p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
          <button
            onClick={() => setSubTab('proposals')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'proposals'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
            }`}
          >
            <GitPullRequest className="h-3.5 w-3.5" />
            Pending Proposals
            {activeProposalsCount > 0 && (
              <span className="rounded-full bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-bold text-blue-600 dark:text-blue-400">
                {activeProposalsCount}
              </span>
            )}
          </button>
          <button
            onClick={() => setSubTab('flags')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'flags'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
            }`}
          >
            <Flag className="h-3.5 w-3.5" />
            Data Flags
            {activeFlagsCount > 0 && (
              <span className="rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-bold text-amber-600 dark:text-amber-400">
                {activeFlagsCount}
              </span>
            )}
          </button>
          <button
            onClick={() => setSubTab('policy')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'policy'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
            }`}
          >
            <Sliders className="h-3.5 w-3.5" />
            Reconciler Policy
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button onClick={loadAll} disabled={loading} className="btn-secondary text-xs" title="Refresh">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          {subTab === 'proposals' && (
            <button onClick={handleReconcileNow} disabled={reconciling} className="btn-primary text-xs">
              <Play className={`h-3.5 w-3.5 ${reconciling ? 'animate-pulse' : ''}`} />
              {reconciling ? 'Reconciling...' : 'Reconcile Now'}
            </button>
          )}
          {subTab === 'flags' && (
            <button onClick={() => setFlagModalOpen(true)} className="btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              Flag Data
            </button>
          )}
        </div>
      </div>

      {/* SUB-TAB 1: Pending Proposals */}
      {subTab === 'proposals' && (
        <div className="space-y-4">
          <div className="card p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
                {PROPOSAL_FILTERS.map((f) => (
                  <button
                    key={f.id}
                    onClick={() => setProposalFilter(f.id)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                      proposalFilter === f.id
                        ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                        : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {filteredProposals.length} proposal{filteredProposals.length === 1 ? '' : 's'}
              </span>
            </div>

            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                value={proposalSearch}
                onChange={(e) => setProposalSearch(e.target.value)}
                placeholder="Filter by summary, target key, kind, agent, rationale, or proposal ID..."
                className="input-field pl-9 text-xs"
              />
            </div>
          </div>

          {filteredProposals.length === 0 ? (
            <div className="card p-10 text-center space-y-2">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-blue-500/10 text-blue-500">
                <GitPullRequest className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {loading ? 'Loading proposals...' : 'No proposals match this filter'}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Agent-submitted inventory, DNS, and topology changes appear here for validation and review.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {filteredProposals.map((p) => {
                const active = isProposalActive(p.status)
                const payloadOpen = Boolean(expandedPayloads[p.id])
                const pct = Math.round((p.confidence ?? 0) * 100)
                const busy = actingProposalId === p.id
                return (
                  <div key={p.id} className="card p-4 space-y-3">
                    {/* Header Row */}
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${proposalKindClass(p.kind)}`}
                          >
                            {p.kind}
                          </span>
                          <span
                            className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide ${proposalStatusClass(p.status)}`}
                          >
                            {p.status}
                          </span>
                          <span
                            className={`inline-flex items-center rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold ${confidenceClass(p.confidence)}`}
                            title="Agent confidence score"
                          >
                            {pct}% conf
                          </span>
                          {p.flag_id && (
                            <button
                              type="button"
                              onClick={() => jumpToFlag(p.flag_id!)}
                              className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-600 transition hover:bg-amber-500/20 dark:text-amber-400"
                              title="View linked data flag"
                            >
                              <Flag className="h-2.5 w-2.5" />
                              {p.flag_id}
                            </button>
                          )}
                          {p.applied_revision_id ? (
                            <span className="inline-flex items-center rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                              Rev #{p.applied_revision_id}
                            </span>
                          ) : null}
                        </div>

                        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {p.summary || '(No summary)'}
                        </h3>

                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                          <span className="inline-flex items-center gap-1">
                            Target:
                            <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                              {p.target_key}
                            </code>
                          </span>
                          <span className="inline-flex items-center gap-1">
                            <Bot className="h-3.5 w-3.5 text-slate-400" />
                            <span className="font-medium text-slate-700 dark:text-slate-200">{p.proposed_by}</span>
                          </span>
                          <span title={new Date(p.created_at).toLocaleString()}>Created {timeAgo(p.created_at)}</span>
                          {p.reconciled_at && (
                            <span title={new Date(p.reconciled_at).toLocaleString()}>
                              Reconciled {timeAgo(p.reconciled_at)}
                            </span>
                          )}
                          <span className="font-mono text-[10px] text-slate-400">{p.id}</span>
                        </div>
                      </div>
                    </div>

                    {/* Rationale */}
                    {p.rationale && (
                      <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">{p.rationale}</p>
                    )}

                    {/* Diff Summary */}
                    {p.diff_summary && (
                      <div className="rounded-lg border border-blue-500/20 bg-blue-500/5 px-3 py-2 font-mono text-[11px] text-slate-700 dark:text-slate-200">
                        <span className="mr-2 font-sans text-[10px] font-bold uppercase tracking-wider text-blue-500">
                          Diff
                        </span>
                        {p.diff_summary}
                      </div>
                    )}

                    {/* Validation Errors Callout */}
                    {p.validation_errors && p.validation_errors.length > 0 && (
                      <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-600 dark:text-rose-300 space-y-1">
                        <div className="flex items-center gap-1.5 font-semibold text-rose-600 dark:text-rose-400">
                          <ShieldAlert className="h-4 w-4 shrink-0" />
                          Validation Errors ({p.validation_errors.length})
                        </div>
                        <ul className="list-disc pl-5 space-y-0.5 font-mono text-[11px]">
                          {p.validation_errors.map((ve, idx) => (
                            <li key={idx}>{ve}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Cross-Proposal Conflicts Callout */}
                    {p.conflicts_with && p.conflicts_with.length > 0 && (
                      <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300 space-y-1.5">
                        <div className="flex items-center gap-1.5 font-semibold text-amber-600 dark:text-amber-400">
                          <AlertTriangle className="h-4 w-4 shrink-0" />
                          Cross-Proposal Conflicts ({p.conflicts_with.length})
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {p.conflicts_with.map((cid) => (
                            <button
                              key={cid}
                              type="button"
                              onClick={() => setProposalSearch(cid)}
                              className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] hover:bg-amber-500/20"
                            >
                              {cid}
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Collapsible JSON Payload Preview */}
                    <div>
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedPayloads((prev) => ({
                            ...prev,
                            [p.id]: !prev[p.id],
                          }))
                        }
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 transition hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                      >
                        {payloadOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        <Code2 className="h-3.5 w-3.5" />
                        {payloadOpen ? 'Hide JSON Payload' : 'Inspect JSON Payload'}
                      </button>
                      {payloadOpen && (
                        <pre className="mt-2 max-h-64 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-200 dark:border-slate-800">
                          {formatPayloadJSON(p.payload)}
                        </pre>
                      )}
                    </div>

                    {/* Review Actions or Resolution Metadata */}
                    {active ? (
                      <div className="flex flex-wrap items-center gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                        <input
                          value={reviewNotes[p.id] || ''}
                          onChange={(e) =>
                            setReviewNotes((prev) => ({
                              ...prev,
                              [p.id]: e.target.value,
                            }))
                          }
                          placeholder="Optional review note..."
                          className="input-field flex-1 min-w-[200px] py-1.5 text-xs"
                        />
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleRejectProposal(p)}
                            className="btn-secondary text-xs text-rose-500 hover:border-rose-500/40 dark:text-rose-400"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            Reject
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleApproveProposal(p)}
                            className="btn-primary text-xs"
                          >
                            <Check className="h-3.5 w-3.5" />
                            {busy ? 'Applying...' : 'Approve & Apply'}
                          </button>
                        </div>
                      </div>
                    ) : (
                      (p.reviewed_by || p.review_note || p.resolved_at) && (
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-slate-200 pt-2.5 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                          {p.reviewed_by && (
                            <span>
                              Reviewed by{' '}
                              <strong className="text-slate-700 dark:text-slate-200">{p.reviewed_by}</strong>
                            </span>
                          )}
                          {p.resolved_at && <span>{timeAgo(p.resolved_at)}</span>}
                          {p.review_note && <span className="italic">&ldquo;{p.review_note}&rdquo;</span>}
                        </div>
                      )
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 2: Data Flags */}
      {subTab === 'flags' && (
        <div className="space-y-4">
          <div className="card p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
                {FLAG_FILTERS.map((f) => (
                  <button
                    key={f.id}
                    onClick={() => setFlagFilter(f.id)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                      flagFilter === f.id
                        ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                        : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {filteredFlags.length} flag{filteredFlags.length === 1 ? '' : 's'}
              </span>
            </div>

            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                value={flagSearch}
                onChange={(e) => setFlagSearch(e.target.value)}
                placeholder="Filter by target kind/ID, field, reason, reporter, note, or linked proposal..."
                className="input-field pl-9 text-xs"
              />
            </div>
          </div>

          {filteredFlags.length === 0 ? (
            <div className="card p-10 text-center space-y-2">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-amber-500/10 text-amber-500">
                <Flag className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {loading ? 'Loading data flags...' : 'No data quality flags match this filter'}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Flag outdated or possibly incorrect records so curator agents and operators can verify and update them.
              </p>
              <div className="pt-1">
                <button onClick={() => setFlagModalOpen(true)} className="btn-primary text-xs">
                  <Plus className="h-3.5 w-3.5" />
                  Flag Data
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {filteredFlags.map((f) => {
                const active = isFlagActive(f.status)
                const busy = actingFlagId === f.id
                return (
                  <div key={f.id} className="card p-4 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="inline-flex items-center rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-xs font-semibold text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100">
                            {f.target_kind} / {f.target_id}
                          </span>
                          {f.field && (
                            <span className="inline-flex items-center rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-950 dark:text-slate-300">
                              field: {f.field}
                            </span>
                          )}
                          <span
                            className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide ${flagReasonClass(f.reason)}`}
                          >
                            {f.reason.replace(/_/g, ' ')}
                          </span>
                          <span
                            className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide ${flagStatusClass(f.status)}`}
                          >
                            {f.status.replace(/_/g, ' ')}
                          </span>
                          {f.linked_proposal_id && (
                            <button
                              type="button"
                              onClick={() => jumpToProposal(f.linked_proposal_id!)}
                              className="inline-flex items-center gap-1 rounded-full border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-blue-600 transition hover:bg-blue-500/20 dark:text-blue-400"
                              title="Jump to linked proposal"
                            >
                              <Link2 className="h-2.5 w-2.5" />
                              {f.linked_proposal_id}
                            </button>
                          )}
                        </div>

                        <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-200">
                          {f.note || '(No note provided)'}
                        </p>

                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                          <span>
                            Reported by{' '}
                            <strong className="font-medium text-slate-700 dark:text-slate-200">{f.reported_by}</strong>
                          </span>
                          <span title={new Date(f.created_at).toLocaleString()}>{timeAgo(f.created_at)}</span>
                          <span className="font-mono text-[10px] text-slate-400">{f.id}</span>
                        </div>
                      </div>
                    </div>

                    {active ? (
                      <div className="flex flex-wrap items-center gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                        <input
                          value={flagResolutionNotes[f.id] || ''}
                          onChange={(e) =>
                            setFlagResolutionNotes((prev) => ({
                              ...prev,
                              [f.id]: e.target.value,
                            }))
                          }
                          placeholder="Optional resolution note..."
                          className="input-field flex-1 min-w-[200px] py-1.5 text-xs"
                        />
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleResolveFlag(f, 'dismissed')}
                            className="btn-secondary text-xs"
                          >
                            <XCircle className="h-3.5 w-3.5 text-slate-400" />
                            Dismiss
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleResolveFlag(f, 'resolved')}
                            className="btn-primary text-xs"
                          >
                            <Check className="h-3.5 w-3.5" />
                            Resolve
                          </button>
                        </div>
                      </div>
                    ) : (
                      (f.resolved_by || f.resolution_note || f.resolved_at) && (
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-slate-200 pt-2.5 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                          {f.resolved_by && (
                            <span>
                              Closed by{' '}
                              <strong className="text-slate-700 dark:text-slate-200">{f.resolved_by}</strong>
                            </span>
                          )}
                          {f.resolved_at && <span>{timeAgo(f.resolved_at)}</span>}
                          {f.resolution_note && <span className="italic">&ldquo;{f.resolution_note}&rdquo;</span>}
                        </div>
                      )
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* SUB-TAB 3: Reconciler Policy */}
      {subTab === 'policy' && (
        <form onSubmit={handleSavePolicy} className="space-y-4">
          <div className="card p-5 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Background Reconciler Policy
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Control how Shepherd validates agent proposals, detects conflicts, and decides when high-confidence
                  edits can auto-apply versus requiring human approval.
                </p>
              </div>
              <button type="submit" disabled={savingPolicy} className="btn-primary text-xs">
                <Save className="h-3.5 w-3.5" />
                {savingPolicy ? 'Saving...' : 'Save Policy'}
              </button>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {/* Enabled Toggle */}
              <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                <div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Background Reconciler Enabled
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Periodically validate pending proposals and run auto-apply rules
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setPolicy((prev) => ({ ...prev, enabled: !prev.enabled }))}
                  className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full transition-colors ${
                    policy.enabled ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
                      policy.enabled ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              {/* Interval (sec) */}
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                <label className="mb-1 block text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Reconcile Interval (seconds)
                </label>
                <input
                  type="number"
                  min={5}
                  max={86400}
                  value={policy.interval_sec}
                  onChange={(e) => setPolicy((prev) => ({ ...prev, interval_sec: Number(e.target.value) }))}
                  className="input-field font-mono text-xs"
                />
              </div>

              {/* Default Action */}
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                <label className="mb-1 block text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Default Policy Action
                </label>
                <select
                  value={policy.default_action}
                  onChange={(e) => setPolicy((prev) => ({ ...prev, default_action: e.target.value }))}
                  className="input-field text-xs"
                >
                  <option value="require_approval">require_approval — Hold for human review</option>
                  <option value="auto_apply">auto_apply — Apply automatically when validated &amp; confident</option>
                </select>
              </div>

              {/* Minimum Auto-Apply Confidence */}
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 space-y-2 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Minimum Auto-Apply Confidence
                  </label>
                  <span className="rounded-full bg-blue-500/15 px-2 py-0.5 font-mono text-xs font-bold text-blue-600 dark:text-blue-400">
                    {Math.round(policy.min_auto_apply_confidence * 100)}% ({policy.min_auto_apply_confidence.toFixed(2)})
                  </span>
                </div>
                <div className="flex items-center gap-3">
                  <input
                    type="range"
                    min={0}
                    max={1}
                    step={0.05}
                    value={policy.min_auto_apply_confidence}
                    onChange={(e) =>
                      setPolicy((prev) => ({ ...prev, min_auto_apply_confidence: parseFloat(e.target.value) }))
                    }
                    className="flex-1 accent-blue-600"
                  />
                  <input
                    type="number"
                    min={0}
                    max={1}
                    step={0.01}
                    value={policy.min_auto_apply_confidence}
                    onChange={(e) => {
                      const v = parseFloat(e.target.value)
                      setPolicy((prev) => ({
                        ...prev,
                        min_auto_apply_confidence: Number.isFinite(v) ? Math.max(0, Math.min(1, v)) : 0,
                      }))
                    }}
                    className="input-field w-20 font-mono text-xs"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Per-Kind Policy Overrides Table */}
          <div className="card overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 dark:border-slate-800">
              <div>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Per-Kind Policy Overrides</h4>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Override the default action for specific proposal kinds (destructive operations default safely when set
                  to Require Approval)
                </p>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50/80 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Proposal Kind</th>
                    <th className="px-4 py-2.5">Description</th>
                    <th className="px-4 py-2.5">Effective</th>
                    <th className="px-4 py-2.5 text-right">Policy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {PROPOSAL_KINDS.map((item) => {
                    const override = policy.kind_policies?.[item.kind] || 'inherit'
                    const effective = override === 'inherit' ? policy.default_action : override
                    return (
                      <tr key={item.kind} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span
                            className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${proposalKindClass(item.kind)}`}
                          >
                            {item.kind}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{item.description}</td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span
                            className={`inline-flex rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                              effective === 'auto_apply'
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                            }`}
                          >
                            {effective === 'auto_apply' ? 'Auto-Apply' : 'Require Approval'}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          <select
                            value={override}
                            onChange={(e) => handleKindPolicyChange(item.kind, e.target.value)}
                            className="input-field w-auto py-1 text-xs"
                          >
                            <option value="inherit">Inherit ({policy.default_action})</option>
                            <option value="require_approval">require_approval</option>
                            <option value="auto_apply">auto_apply</option>
                          </select>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <div className="flex justify-end border-t border-slate-200 px-4 py-3 dark:border-slate-800">
              <button type="submit" disabled={savingPolicy} className="btn-primary text-xs">
                <Save className="h-3.5 w-3.5" />
                {savingPolicy ? 'Saving...' : 'Save Policy'}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* + Flag Data Modal */}
      {flagModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="card w-full max-w-md p-5">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Flag className="h-4 w-4 text-amber-500" />
                <div>
                  <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">Flag Data for Review</h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Mark a record as outdated or possibly incorrect
                  </p>
                </div>
              </div>
              <button
                onClick={() => setFlagModalOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleCreateFlag} className="mt-4 space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    Target Kind *
                  </label>
                  <select
                    value={flagForm.target_kind}
                    onChange={(e) => setFlagForm({ ...flagForm, target_kind: e.target.value })}
                    className="input-field text-xs"
                  >
                    {FLAG_TARGET_KINDS.map((k) => (
                      <option key={k.value} value={k.value}>
                        {k.label} ({k.value})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    Target ID *
                  </label>
                  <input
                    required
                    value={flagForm.target_id}
                    onChange={(e) => setFlagForm({ ...flagForm, target_id: e.target.value })}
                    placeholder="e.g. dev-nanami"
                    className="input-field font-mono text-xs"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    Reason *
                  </label>
                  <select
                    value={flagForm.reason}
                    onChange={(e) => setFlagForm({ ...flagForm, reason: e.target.value })}
                    className="input-field text-xs"
                  >
                    {FLAG_REASONS.map((r) => (
                      <option key={r.value} value={r.value}>
                        {r.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    Field <span className="text-[10px] opacity-70">(optional)</span>
                  </label>
                  <input
                    value={flagForm.field}
                    onChange={(e) => setFlagForm({ ...flagForm, field: e.target.value })}
                    placeholder="e.g. reservations, macs"
                    className="input-field font-mono text-xs"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Note *</label>
                <textarea
                  required
                  rows={3}
                  value={flagForm.note}
                  onChange={(e) => setFlagForm({ ...flagForm, note: e.target.value })}
                  placeholder="Describe what appears outdated or incorrect..."
                  className="input-field text-xs"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setFlagModalOpen(false)} className="btn-secondary text-xs">
                  Cancel
                </button>
                <button type="submit" disabled={creatingFlag} className="btn-primary text-xs">
                  <Flag className="h-3.5 w-3.5" />
                  {creatingFlag ? 'Submitting...' : 'Submit Flag'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
