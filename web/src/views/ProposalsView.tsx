import { useClipboard } from '@mantine/hooks'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Flag,
  GitPullRequest,
  Link2,
  Play,
  Plus,
  RefreshCw,
  Save,
  ShieldAlert,
  Sliders,
  X,
  XCircle,
} from 'lucide-react'
import React, { useEffect, useMemo, useRef, useState } from 'react'
import { useParams } from 'wouter'
import {
  api,
  getErrorMessage,
  timeAgo,
  type CreateFlagRequest,
  type DataFlag,
  type Proposal,
  type ReconcileConfig,
  type ReconcileSummary,
  type SubmitProposalRequest,
} from '../api'
import { DataTable, type UniFiColumnDef } from '../components/ui/DataTable'
import {
  InspectorDrawer,
  MetricTile,
  ModalDialog,
  Panel,
  SegmentedTabs,
  StatusPill,
} from '../components/ui/UniFiPrimitives'
import { qk, queryClient } from '../state/queries'
import { navigateTo } from '../state/router'

type ReviewTab = 'proposals' | 'flags' | 'policy'
type ProposalFilter = 'active' | 'validated' | 'conflicted' | 'invalid' | 'applied' | 'rejected' | 'all'
type FlagFilter = 'active' | 'resolved' | 'dismissed' | 'all'
type FlagResolutionStatus = 'resolved' | 'dismissed' | 'open' | 'in_review'
type PillTone = 'neutral' | 'accent' | 'ok' | 'warn' | 'danger'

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

const PROPOSAL_KINDS: {
  kind: string
  label: string
  description: string
  destructive?: boolean
  samplePayload: string
}[] = [
  {
    kind: 'upsert_device',
    label: 'Upsert Device',
    description: 'Create or update device inventory, MACs, aliases & reservations',
    samplePayload:
      '{\n  "id": "dev-example",\n  "hostname": "example-host",\n  "macs": ["aa:bb:cc:dd:ee:ff"]\n}',
  },
  {
    kind: 'delete_device',
    label: 'Delete Device',
    description: 'Remove a device from the Shepherd registry',
    destructive: true,
    samplePayload: '{\n  "id": "dev-example"\n}',
  },
  {
    kind: 'upsert_dns_record',
    label: 'Upsert DNS Record',
    description: 'Create or modify a custom local DNS record',
    samplePayload:
      '{\n  "id": "rec-example",\n  "domain": "app.lan",\n  "type": "A",\n  "value": "192.168.1.50"\n}',
  },
  {
    kind: 'delete_dns_record',
    label: 'Delete DNS Record',
    description: 'Remove a custom local DNS record',
    destructive: true,
    samplePayload: '{\n  "id": "rec-example"\n}',
  },
  {
    kind: 'add_user_rule',
    label: 'Add DNS Rule',
    description: 'Append a custom AdGuard/AdBlock filter rule',
    samplePayload: '{\n  "rule": "||ads.example.com^"\n}',
  },
  {
    kind: 'remove_user_rule',
    label: 'Remove DNS Rule',
    description: 'Remove a custom DNS filter rule',
    destructive: true,
    samplePayload: '{\n  "rule": "||ads.example.com^"\n}',
  },
  {
    kind: 'upsert_group',
    label: 'Upsert Group',
    description: 'Create or modify a device group and its DNS profile',
    samplePayload: '{\n  "name": "iot",\n  "description": "IoT devices"\n}',
  },
  {
    kind: 'delete_group',
    label: 'Delete Group',
    description: 'Remove a device group',
    destructive: true,
    samplePayload: '{\n  "name": "iot"\n}',
  },
  {
    kind: 'upsert_network',
    label: 'Upsert Network',
    description: 'Create or modify a network subnet, DHCP pool, or RA config',
    samplePayload: '{\n  "id": "lan",\n  "name": "Primary LAN"\n}',
  },
  {
    kind: 'delete_network',
    label: 'Delete Network',
    description: 'Remove a network configuration',
    destructive: true,
    samplePayload: '{\n  "id": "lan"\n}',
  },
  {
    kind: 'upsert_infra_node',
    label: 'Upsert Infra Node',
    description: 'Create or modify a switch, AP, or topology node',
    samplePayload: '{\n  "id": "sw-core",\n  "name": "Core Switch",\n  "kind": "switch"\n}',
  },
  {
    kind: 'delete_infra_node',
    label: 'Delete Infra Node',
    description: 'Remove an infrastructure node from topology',
    destructive: true,
    samplePayload: '{\n  "id": "sw-core"\n}',
  },
  {
    kind: 'upsert_device_link',
    label: 'Upsert Device Link',
    description: 'Create or modify a manual device-to-infrastructure link',
    samplePayload: '{\n  "device_id": "dev-example",\n  "infra_node_id": "sw-core",\n  "port": "eth1"\n}',
  },
  {
    kind: 'delete_device_link',
    label: 'Delete Device Link',
    description: 'Remove a manual device link',
    destructive: true,
    samplePayload: '{\n  "device_id": "dev-example"\n}',
  },
]

const DEFAULT_RECONCILE_CONFIG: ReconcileConfig = {
  enabled: true,
  interval_sec: 60,
  default_action: 'require_approval',
  min_auto_apply_confidence: 0.9,
  kind_policies: {},
}

const EMPTY_PROPOSALS: Proposal[] = []
const EMPTY_FLAGS: DataFlag[] = []

function isProposalActive(status: string): boolean {
  return status === 'pending' || status === 'validated' || status === 'invalid' || status === 'conflicted'
}

function proposalStatusTone(status: string): PillTone {
  switch (status) {
    case 'validated':
      return 'accent'
    case 'conflicted':
      return 'warn'
    case 'invalid':
      return 'danger'
    case 'applied':
      return 'ok'
    case 'rejected':
    case 'superseded':
      return 'neutral'
    default:
      return 'accent'
  }
}

function isDestructiveKind(kind: string): boolean {
  return kind.startsWith('delete_') || kind.startsWith('remove_')
}

function confidenceToneClass(confidence: number): string {
  if (confidence >= 0.85) return 'text-ok'
  if (confidence >= 0.6) return 'text-warn'
  return 'text-danger'
}

function flagReasonTone(reason: string): PillTone {
  switch (reason) {
    case 'possibly_incorrect':
      return 'danger'
    case 'outdated':
    case 'stale':
      return 'warn'
    case 'duplicate':
    case 'missing_metadata':
      return 'accent'
    default:
      return 'neutral'
  }
}

function flagStatusTone(status: string): PillTone {
  switch (status) {
    case 'open':
      return 'warn'
    case 'in_review':
      return 'accent'
    case 'resolved':
      return 'ok'
    case 'dismissed':
      return 'neutral'
    default:
      return 'neutral'
  }
}

function formatPayloadJSON(payload: unknown): string {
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

function normalizeFlagResolutionStatus(status: string): FlagResolutionStatus {
  if (status === 'open' || status === 'in_review' || status === 'resolved' || status === 'dismissed') {
    return status
  }
  return 'resolved'
}

export function ProposalsView() {
  const params = useParams<{ tab?: string }>()
  const activeTab: ReviewTab = params.tab === 'flags' || params.tab === 'policy' ? params.tab : 'proposals'

  const setTab = (next: ReviewTab) => {
    navigateTo(`/review/${next}`, { replace: true })
  }

  // Filter & selection state
  const [proposalFilter, setProposalFilter] = useState<ProposalFilter>('active')
  const [flagFilter, setFlagFilter] = useState<FlagFilter>('active')
  const [selectedProposalId, setSelectedProposalId] = useState<string | null>(null)
  const [selectedFlagId, setSelectedFlagId] = useState<string | null>(null)
  const [selectedFlagSnapshot, setSelectedFlagSnapshot] = useState<DataFlag | null>(null)

  // Inspector review inputs
  const [proposalReviewNote, setProposalReviewNote] = useState('')
  const [flagResolutionStatus, setFlagResolutionStatus] = useState<FlagResolutionStatus>('resolved')
  const [flagResolutionNote, setFlagResolutionNote] = useState('')

  // Modals state
  const [newProposalOpen, setNewProposalOpen] = useState(false)
  const [proposalForm, setProposalForm] = useState({
    kind: 'upsert_device',
    target_key: '',
    summary: '',
    confidence: 0.9,
    flag_id: '',
    rationale: '',
    payloadText: PROPOSAL_KINDS[0].samplePayload,
  })
  const [proposalPayloadError, setProposalPayloadError] = useState<string | null>(null)

  const [flagModalOpen, setFlagModalOpen] = useState(false)
  const [flagForm, setFlagForm] = useState({
    target_kind: 'device',
    target_id: '',
    field: '',
    reason: 'outdated',
    note: '',
  })

  // Policy editable draft (null = clean, synced with server query)
  const [policyOverrides, setPolicyOverrides] = useState<ReconcileConfig | null>(null)

  // Feedback banners
  const [reconcileSummary, setReconcileSummary] = useState<ReconcileSummary | null>(null)
  const [errorBanner, setErrorBanner] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const payloadClipboard = useClipboard({ timeout: 2000 })

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4000)
  }

  // Queries
  const activeProposalsQ = useQuery({
    queryKey: qk.proposals({ status: 'active' }),
    queryFn: () => api.proposals.list({ status: 'active' }),
  })

  const proposalsParams = proposalFilter === 'all' ? undefined : { status: proposalFilter }
  const proposalsQ = useQuery({
    queryKey: qk.proposals(proposalsParams),
    queryFn: () => api.proposals.list(proposalsParams),
  })

  const activeFlagsQ = useQuery({
    queryKey: qk.flags({ status: 'active' }),
    queryFn: () => api.flags.list({ status: 'active' }),
  })

  const flagsParams = flagFilter === 'all' ? undefined : { status: flagFilter }
  const flagsQ = useQuery({
    queryKey: qk.flags(flagsParams),
    queryFn: () => api.flags.list(flagsParams),
  })

  const policyQ = useQuery({
    queryKey: qk.reconcileConfig,
    queryFn: () => api.reconcile.getConfig(),
  })

  const basePolicy = useMemo<ReconcileConfig>(() => {
    if (!policyQ.data) return DEFAULT_RECONCILE_CONFIG
    return {
      enabled: Boolean(policyQ.data.enabled),
      interval_sec: Number(policyQ.data.interval_sec) || 60,
      default_action: policyQ.data.default_action || 'require_approval',
      min_auto_apply_confidence:
        typeof policyQ.data.min_auto_apply_confidence === 'number'
          ? policyQ.data.min_auto_apply_confidence
          : 0.9,
      kind_policies: { ...policyQ.data.kind_policies },
    }
  }, [policyQ.data])

  const policyDraft = policyOverrides ?? basePolicy
  const updatePolicyDraft = (updater: (prev: ReconcileConfig) => ReconcileConfig) => {
    setPolicyOverrides((prev) => updater(prev ?? basePolicy))
  }

  const activeProposals = activeProposalsQ.data ?? EMPTY_PROPOSALS
  const proposals = proposalsQ.data ?? EMPTY_PROPOSALS
  const activeFlags = activeFlagsQ.data ?? EMPTY_FLAGS
  const flags = flagsQ.data ?? EMPTY_FLAGS

  // Resolve selected proposal from loaded lists or fetch by ID if cross-linked
  const proposalFromLists = useMemo(() => {
    if (!selectedProposalId) return null
    return (
      proposals.find((p) => p.id === selectedProposalId) ??
      activeProposals.find((p) => p.id === selectedProposalId) ??
      null
    )
  }, [selectedProposalId, proposals, activeProposals])

  const proposalDetailQ = useQuery({
    queryKey: ['proposals', 'detail', selectedProposalId],
    queryFn: () => api.proposals.get(selectedProposalId as string),
    enabled: Boolean(selectedProposalId && !proposalFromLists),
  })

  const selectedProposal: Proposal | null = proposalFromLists ?? proposalDetailQ.data ?? null

  const selectedFlag: DataFlag | null = useMemo(() => {
    if (!selectedFlagId) return null
    return (
      flags.find((f) => f.id === selectedFlagId) ??
      activeFlags.find((f) => f.id === selectedFlagId) ??
      (selectedFlagSnapshot?.id === selectedFlagId ? selectedFlagSnapshot : null)
    )
  }, [selectedFlagId, flags, activeFlags, selectedFlagSnapshot])

  const openProposal = (id: string) => {
    setErrorBanner(null)
    setSelectedProposalId(id)
    setProposalReviewNote('')
  }

  const closeProposalDrawer = () => {
    setSelectedProposalId(null)
    setErrorBanner(null)
  }

  const openFlag = (flag: DataFlag) => {
    setErrorBanner(null)
    setSelectedFlagId(flag.id)
    setSelectedFlagSnapshot(flag)
    setFlagResolutionStatus(
      flag.status === 'open' || flag.status === 'in_review'
        ? 'resolved'
        : normalizeFlagResolutionStatus(flag.status),
    )
    setFlagResolutionNote(flag.resolution_note ?? '')
  }

  const closeFlagDrawer = () => {
    setSelectedFlagId(null)
    setSelectedFlagSnapshot(null)
    setErrorBanner(null)
  }

  const openNewProposalModal = () => {
    setErrorBanner(null)
    setProposalPayloadError(null)
    setNewProposalOpen(true)
  }

  const closeNewProposalModal = () => {
    setNewProposalOpen(false)
    setProposalPayloadError(null)
    setErrorBanner(null)
  }

  const openFlagModal = () => {
    setErrorBanner(null)
    setFlagModalOpen(true)
  }

  const closeFlagModal = () => {
    setFlagModalOpen(false)
    setErrorBanner(null)
  }

  // Metrics
  const { validatedCount, conflictedCount, invalidCount, conflictedOrInvalid } = useMemo(() => {
    let validated = 0
    let conflicted = 0
    let invalid = 0
    for (const p of activeProposals) {
      if (p.status === 'validated') validated++
      else if (p.status === 'conflicted') conflicted++
      else if (p.status === 'invalid') invalid++
    }
    return {
      validatedCount: validated,
      conflictedCount: conflicted,
      invalidCount: invalid,
      conflictedOrInvalid: conflicted + invalid,
    }
  }, [activeProposals])

  const inReviewFlagsCount = useMemo(
    () => activeFlags.filter((f) => f.status === 'in_review').length,
    [activeFlags],
  )

  // Mutations
  const invalidateReviewQueries = async (includeState = false) => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['proposals'] }),
      queryClient.invalidateQueries({ queryKey: ['flags'] }),
      ...(includeState
        ? [
            queryClient.invalidateQueries({ queryKey: ['revisions'] }),
            queryClient.invalidateQueries({ queryKey: qk.stateYAML }),
            queryClient.invalidateQueries({ queryKey: qk.devices }),
            queryClient.invalidateQueries({ queryKey: qk.networks }),
            queryClient.invalidateQueries({ queryKey: qk.groups }),
            queryClient.invalidateQueries({ queryKey: ['dns'] }),
            queryClient.invalidateQueries({ queryKey: ['topology'] }),
          ]
        : []),
    ])
  }

  const reconcileMutation = useMutation({
    mutationFn: () => api.reconcile.run(),
    onSuccess: async (summary) => {
      setErrorBanner(null)
      setReconcileSummary(summary)
      await invalidateReviewQueries(summary.applied > 0)
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Reconciliation run failed'))
    },
  })

  const approveMutation = useMutation({
    mutationFn: ({ id, note }: { id: string; note?: string }) =>
      api.proposals.approve(id, note ? { note } : undefined),
    onSuccess: async (updated) => {
      setErrorBanner(null)
      setProposalReviewNote('')
      showToast(`Approved and applied "${updated.summary || updated.id}"`)
      await invalidateReviewQueries(true)
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to approve proposal'))
    },
  })

  const rejectMutation = useMutation({
    mutationFn: ({ id, note }: { id: string; note?: string }) =>
      api.proposals.reject(id, note ? { note } : undefined),
    onSuccess: async (updated) => {
      setErrorBanner(null)
      setProposalReviewNote('')
      showToast(`Rejected "${updated.summary || updated.id}"`)
      await invalidateReviewQueries(false)
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to reject proposal'))
    },
  })

  const submitProposalMutation = useMutation({
    mutationFn: (body: SubmitProposalRequest) => api.proposals.submit(body),
    onSuccess: async (created) => {
      setErrorBanner(null)
      setNewProposalOpen(false)
      setProposalPayloadError(null)
      setProposalForm({
        kind: 'upsert_device',
        target_key: '',
        summary: '',
        confidence: 0.9,
        flag_id: '',
        rationale: '',
        payloadText: PROPOSAL_KINDS[0].samplePayload,
      })
      showToast(`Submitted proposal "${created.summary || created.id}"`)
      await invalidateReviewQueries(false)
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to submit proposal'))
    },
  })

  const createFlagMutation = useMutation({
    mutationFn: (body: CreateFlagRequest) => api.flags.create(body),
    onSuccess: async () => {
      setErrorBanner(null)
      setFlagModalOpen(false)
      setFlagForm({ target_kind: 'device', target_id: '', field: '', reason: 'outdated', note: '' })
      showToast('Data quality flag created')
      await queryClient.invalidateQueries({ queryKey: ['flags'] })
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to create data flag'))
    },
  })

  const resolveFlagMutation = useMutation({
    mutationFn: ({ id, status, note }: { id: string; status: FlagResolutionStatus; note?: string }) =>
      api.flags.resolve(id, { status, note: note || undefined }),
    onSuccess: async (updated) => {
      setErrorBanner(null)
      setSelectedFlagSnapshot(updated)
      showToast(`Flag on ${updated.target_kind}/${updated.target_id} marked ${updated.status}`)
      await queryClient.invalidateQueries({ queryKey: ['flags'] })
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to update data flag'))
    },
  })

  const savePolicyMutation = useMutation({
    mutationFn: (body: ReconcileConfig) => api.reconcile.updateConfig(body),
    onSuccess: async (saved) => {
      setErrorBanner(null)
      queryClient.setQueryData(qk.reconcileConfig, saved)
      setPolicyOverrides(null)
      showToast('Reconciler policy saved')
      await queryClient.invalidateQueries({ queryKey: qk.reconcileConfig })
    },
    onError: (err: unknown) => {
      setErrorBanner(getErrorMessage(err, 'Failed to save reconciler policy'))
    },
  })

  // Handlers
  const handleRefresh = () => {
    void Promise.all([
      queryClient.invalidateQueries({ queryKey: ['proposals'] }),
      queryClient.invalidateQueries({ queryKey: ['flags'] }),
      queryClient.invalidateQueries({ queryKey: qk.reconcileConfig }),
    ])
  }

  const handleSubmitNewProposal = (e: React.FormEvent) => {
    e.preventDefault()
    setProposalPayloadError(null)
    let parsedPayload: unknown
    try {
      parsedPayload = JSON.parse(proposalForm.payloadText)
    } catch (err: unknown) {
      setProposalPayloadError(getErrorMessage(err, 'Payload must be valid JSON'))
      return
    }
    const clampedConf = Math.max(0, Math.min(1, Number(proposalForm.confidence) || 0))
    submitProposalMutation.mutate({
      kind: proposalForm.kind,
      target_key: proposalForm.target_key.trim() || undefined,
      summary: proposalForm.summary.trim() || undefined,
      confidence: Number(clampedConf.toFixed(2)),
      flag_id: proposalForm.flag_id.trim() || undefined,
      rationale: proposalForm.rationale.trim() || undefined,
      payload: parsedPayload,
    })
  }

  const handleCreateFlag = (e: React.FormEvent) => {
    e.preventDefault()
    if (!flagForm.target_id.trim()) return
    createFlagMutation.mutate({
      target_kind: flagForm.target_kind,
      target_id: flagForm.target_id.trim(),
      field: flagForm.field.trim() || undefined,
      reason: flagForm.reason,
      note: flagForm.note.trim(),
    })
  }

  const handleKindPolicyChange = (kind: string, value: string) => {
    updatePolicyDraft((prev) => {
      const nextMap = { ...prev.kind_policies }
      if (value === 'inherit') {
        delete nextMap[kind]
      } else {
        nextMap[kind] = value
      }
      return { ...prev, kind_policies: nextMap }
    })
  }

  const handleSavePolicy = (e: React.FormEvent) => {
    e.preventDefault()
    if (!policyQ.data) return
    const cleanPolicies: Record<string, string> = {}
    for (const [k, v] of Object.entries(policyDraft.kind_policies || {})) {
      if (v === 'require_approval' || v === 'auto_apply') {
        cleanPolicies[k] = v
      }
    }
    const clampedConf = Math.max(0, Math.min(1, Number(policyDraft.min_auto_apply_confidence) || 0))
    savePolicyMutation.mutate({
      enabled: Boolean(policyDraft.enabled),
      interval_sec: Math.max(5, Number(policyDraft.interval_sec) || 60),
      default_action: policyDraft.default_action === 'auto_apply' ? 'auto_apply' : 'require_approval',
      min_auto_apply_confidence: Number(clampedConf.toFixed(2)),
      kind_policies: cleanPolicies,
    })
  }

  const syncedFlagIdRef = useRef<string | null>(null)
  useEffect(() => {
    if (!selectedFlag) {
      syncedFlagIdRef.current = null
      return
    }
    if (syncedFlagIdRef.current !== selectedFlag.id) {
      syncedFlagIdRef.current = selectedFlag.id
      setFlagResolutionStatus(
        selectedFlag.status === 'open' || selectedFlag.status === 'in_review'
          ? 'resolved'
          : normalizeFlagResolutionStatus(selectedFlag.status),
      )
      setFlagResolutionNote(selectedFlag.resolution_note ?? '')
    }
  }, [selectedFlag])

  const jumpToFlag = (flagId: string) => {
    setErrorBanner(null)
    setSelectedProposalId(null)
    setTab('flags')
    setFlagFilter('all')
    const existing = flags.find((f) => f.id === flagId) ?? activeFlags.find((f) => f.id === flagId) ?? null
    if (existing) {
      openFlag(existing)
    } else {
      setSelectedFlagSnapshot(null)
      setSelectedFlagId(flagId)
      setFlagResolutionStatus('resolved')
      setFlagResolutionNote('')
    }
  }

  const jumpToProposal = (proposalId: string) => {
    setSelectedFlagId(null)
    setSelectedFlagSnapshot(null)
    setTab('proposals')
    setProposalFilter('all')
    openProposal(proposalId)
  }

  const actingProposalId = approveMutation.isPending
    ? approveMutation.variables?.id
    : rejectMutation.isPending
      ? rejectMutation.variables?.id
      : null

  // Table columns: Proposals
  const proposalColumns = useMemo<UniFiColumnDef<Proposal>[]>(
    () => [
      {
        accessorKey: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <StatusPill tone={proposalStatusTone(row.original.status)} dot>
            {row.original.status}
          </StatusPill>
        ),
      },
      {
        accessorKey: 'kind',
        header: 'Kind',
        cell: ({ row }) => {
          const destructive = isDestructiveKind(row.original.kind)
          return (
            <span
              className={`inline-flex rounded-md border px-1.5 py-0.5 font-mono text-[11px] font-medium whitespace-nowrap ${
                destructive
                  ? 'border-danger/25 bg-danger/10 text-danger'
                  : 'border-accent/25 bg-accent-soft text-accent'
              }`}
            >
              {row.original.kind}
            </span>
          )
        },
      },
      {
        accessorKey: 'summary',
        header: 'Summary',
        cell: ({ row }) => {
          const p = row.original
          const errCount = p.validation_errors?.length ?? 0
          const conflictCount = p.conflicts_with?.length ?? 0
          return (
            <div className="max-w-xs space-y-0.5">
              <div className="truncate font-medium text-ink">{p.summary || '(No summary)'}</div>
              {(errCount > 0 || conflictCount > 0 || p.flag_id) && (
                <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                  {errCount > 0 && (
                    <span className="inline-flex items-center gap-0.5 font-medium text-danger">
                      <ShieldAlert className="h-3 w-3" />
                      {errCount} err
                    </span>
                  )}
                  {conflictCount > 0 && (
                    <span className="inline-flex items-center gap-0.5 font-medium text-warn">
                      <AlertTriangle className="h-3 w-3" />
                      {conflictCount} conflict{conflictCount === 1 ? '' : 's'}
                    </span>
                  )}
                  {p.flag_id && (
                    <span className="inline-flex items-center gap-0.5 font-mono text-ink-muted">
                      <Flag className="h-2.5 w-2.5 text-warn" />
                      {p.flag_id}
                    </span>
                  )}
                </div>
              )}
            </div>
          )
        },
      },
      {
        accessorKey: 'target_key',
        header: 'Target',
        cell: ({ row }) => (
          <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary">
            {row.original.target_key}
          </code>
        ),
      },
      {
        accessorKey: 'confidence',
        header: 'Confidence',
        cell: ({ row }) => {
          const pct = Math.round((row.original.confidence ?? 0) * 100)
          return (
            <span
              className={`font-mono text-xs font-semibold tabular-nums ${confidenceToneClass(row.original.confidence)}`}
            >
              {pct}%
            </span>
          )
        },
      },
      {
        accessorKey: 'proposed_by',
        header: 'Proposed By',
        cell: ({ row }) => (
          <span className="inline-flex items-center gap-1.5 text-xs text-ink-secondary whitespace-nowrap">
            <Bot className="h-3.5 w-3.5 text-ink-muted" />
            {row.original.proposed_by}
          </span>
        ),
      },
      {
        id: 'updated_at',
        accessorFn: (row) => row.updated_at || row.created_at,
        header: 'Updated',
        cell: ({ row }) => {
          const ts = row.original.updated_at || row.original.created_at
          return (
            <span
              className="whitespace-nowrap text-xs text-ink-muted tabular-nums"
              title={new Date(ts).toLocaleString()}
            >
              {timeAgo(ts)}
            </span>
          )
        },
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const p = row.original
          const active = isProposalActive(p.status)
          const busy = actingProposalId === p.id
          if (!active) {
            return (
              <div className="flex justify-end">
                {p.applied_revision_id ? (
                  <StatusPill tone="ok">Rev #{p.applied_revision_id}</StatusPill>
                ) : (
                  <span className="text-[11px] text-ink-muted">{p.reviewed_by || '—'}</span>
                )}
              </div>
            )
          }
          return (
            <div className="flex items-center justify-end gap-1.5" onClick={(e) => e.stopPropagation()}>
              <button
                type="button"
                disabled={busy}
                onClick={() => approveMutation.mutate({ id: p.id })}
                title="Approve & Apply"
                className="btn-primary px-2 py-1 text-[11px]"
              >
                <Check className="h-3 w-3" />
                Approve
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => rejectMutation.mutate({ id: p.id })}
                title="Reject Proposal"
                className="btn-secondary px-2 py-1 text-[11px] text-danger hover:border-danger/40"
              >
                <XCircle className="h-3 w-3" />
                Reject
              </button>
            </div>
          )
        },
      },
    ],
    [actingProposalId, approveMutation, rejectMutation],
  )

  // Table columns: Data Quality Flags
  const flagColumns = useMemo<UniFiColumnDef<DataFlag>[]>(
    () => [
      {
        accessorKey: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <StatusPill tone={flagStatusTone(row.original.status)} dot>
            {row.original.status.replace(/_/g, ' ')}
          </StatusPill>
        ),
      },
      {
        accessorKey: 'reason',
        header: 'Reason',
        cell: ({ row }) => (
          <StatusPill tone={flagReasonTone(row.original.reason)}>
            {row.original.reason.replace(/_/g, ' ')}
          </StatusPill>
        ),
      },
      {
        id: 'target',
        accessorFn: (row) => `${row.target_kind}/${row.target_id} ${row.field ?? ''}`,
        header: 'Target',
        cell: ({ row }) => {
          const f = row.original
          return (
            <div className="flex flex-wrap items-center gap-1.5">
              <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] font-medium text-ink">
                {f.target_kind}/{f.target_id}
              </code>
              {f.field && (
                <code className="rounded border border-line px-1.5 py-0.5 font-mono text-[10px] text-ink-muted">
                  .{f.field}
                </code>
              )}
            </div>
          )
        },
      },
      {
        accessorKey: 'note',
        header: 'Note',
        cell: ({ row }) => (
          <div className="max-w-md space-y-0.5">
            <div className="truncate text-xs text-ink">{row.original.note || '—'}</div>
            {row.original.linked_proposal_id && (
              <span className="inline-flex items-center gap-1 font-mono text-[10px] text-accent">
                <Link2 className="h-2.5 w-2.5" />
                {row.original.linked_proposal_id}
              </span>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'reported_by',
        header: 'Reported By',
        cell: ({ row }) => <span className="text-xs text-ink-secondary">{row.original.reported_by}</span>,
      },
      {
        id: 'updated_at',
        accessorFn: (row) => row.updated_at || row.created_at,
        header: 'Updated',
        cell: ({ row }) => {
          const ts = row.original.updated_at || row.original.created_at
          return (
            <span
              className="whitespace-nowrap text-xs text-ink-muted tabular-nums"
              title={new Date(ts).toLocaleString()}
            >
              {timeAgo(ts)}
            </span>
          )
        },
      },
    ],
    [],
  )

  const queryError =
    (activeTab === 'proposals' && proposalsQ.error) ||
    (activeTab === 'flags' && flagsQ.error) ||
    (activeTab === 'policy' && policyQ.error) ||
    null

  const displayError =
    errorBanner || (queryError ? getErrorMessage(queryError, 'Failed to load review queue') : null)
  const isRefreshing = proposalsQ.isFetching || flagsQ.isFetching || policyQ.isFetching
  const livePolicy = policyQ.data ?? policyDraft

  return (
    <div className="space-y-5">
      {/* Top MetricTile Bar */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricTile
          label="Active Proposals"
          value={activeProposals.length}
          subtext={`${validatedCount} validated ready for review`}
          tone={activeProposals.length > 0 ? 'accent' : 'neutral'}
          icon={<GitPullRequest className="h-4 w-4" />}
          onClick={() => {
            setTab('proposals')
            setProposalFilter('active')
          }}
        />
        <MetricTile
          label="Conflicted / Invalid"
          value={conflictedOrInvalid}
          subtext={`${conflictedCount} conflicted · ${invalidCount} invalid`}
          tone={conflictedOrInvalid > 0 ? 'danger' : 'ok'}
          icon={<AlertTriangle className="h-4 w-4" />}
          onClick={() => {
            setTab('proposals')
            setProposalFilter(conflictedCount > 0 ? 'conflicted' : 'invalid')
          }}
        />
        <MetricTile
          label="Open Flags"
          value={activeFlags.length}
          subtext={`${inReviewFlagsCount} in review`}
          tone={activeFlags.length > 0 ? 'warn' : 'ok'}
          icon={<Flag className="h-4 w-4" />}
          onClick={() => {
            setTab('flags')
            setFlagFilter('active')
          }}
        />
        <MetricTile
          label="Reconciler Policy"
          value={livePolicy.default_action === 'auto_apply' ? 'Auto-Apply' : 'Require Approval'}
          subtext={`${livePolicy.enabled ? `Every ${livePolicy.interval_sec}s` : 'Disabled'} · ≥${Math.round(livePolicy.min_auto_apply_confidence * 100)}% conf`}
          tone={
            !livePolicy.enabled ? 'neutral' : livePolicy.default_action === 'auto_apply' ? 'ok' : 'accent'
          }
          icon={<Sliders className="h-4 w-4" />}
          onClick={() => setTab('policy')}
        />
      </div>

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

      {reconcileSummary && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-accent/30 bg-accent-soft px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-accent" />
            <span className="font-semibold text-ink">Reconcile Pass Complete</span>
            <span className="text-ink-secondary tabular-nums">
              {reconcileSummary.checked} checked · {reconcileSummary.validated} validated ·{' '}
              <strong className="text-ok">{reconcileSummary.applied} applied</strong>
              {reconcileSummary.conflicted > 0 && (
                <>
                  {' · '}
                  <strong className="text-warn">{reconcileSummary.conflicted} conflicted</strong>
                </>
              )}
              {reconcileSummary.invalid > 0 && (
                <>
                  {' · '}
                  <strong className="text-danger">{reconcileSummary.invalid} invalid</strong>
                </>
              )}
              {reconcileSummary.superseded > 0 && <> · {reconcileSummary.superseded} superseded</>}
            </span>
            {reconcileSummary.ran_at && (
              <span className="font-mono text-[11px] text-ink-muted">
                ({timeAgo(reconcileSummary.ran_at)})
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setReconcileSummary(null)}
            aria-label="Dismiss reconcile summary"
            className="rounded p-1 text-ink-muted transition hover:bg-surface hover:text-ink cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Segmented Tabs + Quick Actions */}
      <SegmentedTabs<ReviewTab>
        value={activeTab}
        onChange={setTab}
        tabs={[
          {
            id: 'proposals',
            label: 'Proposals',
            count: activeProposals.length,
            icon: <GitPullRequest className="h-3.5 w-3.5" />,
          },
          {
            id: 'flags',
            label: 'Data Flags',
            count: activeFlags.length,
            icon: <Flag className="h-3.5 w-3.5" />,
          },
          {
            id: 'policy',
            label: 'Reconciler Policy',
            icon: <Sliders className="h-3.5 w-3.5" />,
          },
        ]}
        rightSlot={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleRefresh}
              disabled={isRefreshing}
              className="btn-secondary text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button type="button" onClick={openNewProposalModal} className="btn-secondary text-xs">
              <Plus className="h-3.5 w-3.5" />
              New Proposal
            </button>
            <button type="button" onClick={openFlagModal} className="btn-secondary text-xs">
              <Flag className="h-3.5 w-3.5" />
              Flag Data
            </button>
            <button
              type="button"
              onClick={() => reconcileMutation.mutate()}
              disabled={reconcileMutation.isPending}
              className="btn-primary text-xs"
            >
              <Play className={`h-3.5 w-3.5 ${reconcileMutation.isPending ? 'animate-pulse' : ''}`} />
              {reconcileMutation.isPending ? 'Reconciling...' : 'Run Reconcile'}
            </button>
          </div>
        }
      />

      {/* TAB 1: Proposals */}
      {activeTab === 'proposals' && (
        <Panel
          title="Agent Proposals"
          subtitle="Click any proposal to inspect full rationale, JSON payload, validation errors, and conflicts"
        >
          <DataTable
            data={proposals}
            columns={proposalColumns}
            searchPlaceholder="Search proposals by summary, target, kind, or agent..."
            emptyText={
              proposalsQ.isLoading ? 'Loading proposals...' : 'No proposals match the current filter.'
            }
            onRowClick={(p) => openProposal(p.id)}
            getRowActive={(p) => p.id === selectedProposalId}
            toolbarRight={
              <div className="flex flex-wrap items-center gap-1 rounded-lg border border-line bg-surface-subtle p-0.5">
                {PROPOSAL_FILTERS.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setProposalFilter(f.id)}
                    className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition cursor-pointer ${
                      proposalFilter === f.id
                        ? 'bg-surface text-ink shadow-xs'
                        : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            }
          />
        </Panel>
      )}

      {/* TAB 2: Data Flags */}
      {activeTab === 'flags' && (
        <Panel
          title="Data Quality Flags"
          subtitle="Click any flag to view details, jump to linked proposals, or update resolution status"
        >
          <DataTable
            data={flags}
            columns={flagColumns}
            searchPlaceholder="Search flags by target, field, reason, note, or reporter..."
            emptyText={
              flagsQ.isLoading ? 'Loading data flags...' : 'No data quality flags match the current filter.'
            }
            onRowClick={(f) => openFlag(f)}
            getRowActive={(f) => f.id === selectedFlagId}
            toolbarRight={
              <div className="flex flex-wrap items-center gap-1 rounded-lg border border-line bg-surface-subtle p-0.5">
                {FLAG_FILTERS.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setFlagFilter(f.id)}
                    className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition cursor-pointer ${
                      flagFilter === f.id ? 'bg-surface text-ink shadow-xs' : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            }
          />
        </Panel>
      )}

      {/* TAB 3: Reconciler Policy */}
      {activeTab === 'policy' && (
        <form onSubmit={handleSavePolicy} className="space-y-4">
          <Panel
            title="Background Reconciler Policy"
            subtitle="Control how Shepherd validates agent proposals, detects conflicts, and auto-applies high-confidence edits"
            action={
              <button
                type="submit"
                disabled={!policyQ.data || savePolicyMutation.isPending}
                className="btn-primary text-xs"
              >
                <Save className="h-3.5 w-3.5" />
                {savePolicyMutation.isPending ? 'Saving...' : 'Save Policy'}
              </button>
            }
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {/* Enabled Toggle */}
              <div className="flex items-center justify-between rounded-lg border border-line bg-surface-subtle/60 p-3.5">
                <div>
                  <div className="text-xs font-semibold text-ink">Background Reconciler Enabled</div>
                  <div className="mt-0.5 text-[11px] text-ink-muted">
                    Periodically validate pending proposals and evaluate auto-apply rules
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={policyDraft.enabled}
                  onClick={() => updatePolicyDraft((prev) => ({ ...prev, enabled: !prev.enabled }))}
                  className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full transition-colors ${
                    policyDraft.enabled ? 'bg-accent' : 'bg-line-strong'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 transform rounded-full bg-surface shadow transition ${
                      policyDraft.enabled ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              {/* Interval (sec) */}
              <div className="rounded-lg border border-line bg-surface-subtle/60 p-3.5">
                <label className="mb-1.5 block text-xs font-semibold text-ink">
                  Reconcile Interval (seconds)
                </label>
                <input
                  type="number"
                  min={5}
                  max={86400}
                  value={policyDraft.interval_sec}
                  onChange={(e) =>
                    updatePolicyDraft((prev) => ({ ...prev, interval_sec: Number(e.target.value) }))
                  }
                  className="input-field font-mono text-xs tabular-nums"
                />
              </div>

              {/* Default Action */}
              <div className="rounded-lg border border-line bg-surface-subtle/60 p-3.5">
                <label className="mb-1.5 block text-xs font-semibold text-ink">Default Policy Action</label>
                <select
                  value={policyDraft.default_action}
                  onChange={(e) => updatePolicyDraft((prev) => ({ ...prev, default_action: e.target.value }))}
                  className="input-field text-xs"
                >
                  <option value="require_approval">require_approval — Hold for human review</option>
                  <option value="auto_apply">
                    auto_apply — Apply automatically when validated &amp; confident
                  </option>
                </select>
              </div>

              {/* Minimum Auto-Apply Confidence */}
              <div className="space-y-2 rounded-lg border border-line bg-surface-subtle/60 p-3.5">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-semibold text-ink">Minimum Auto-Apply Confidence</label>
                  <StatusPill tone="accent">
                    <span className="font-mono tabular-nums">
                      {Math.round(policyDraft.min_auto_apply_confidence * 100)}% (
                      {policyDraft.min_auto_apply_confidence.toFixed(2)})
                    </span>
                  </StatusPill>
                </div>
                <div className="flex items-center gap-3">
                  <input
                    type="range"
                    min={0}
                    max={1}
                    step={0.05}
                    value={policyDraft.min_auto_apply_confidence}
                    onChange={(e) =>
                      updatePolicyDraft((prev) => ({
                        ...prev,
                        min_auto_apply_confidence: parseFloat(e.target.value),
                      }))
                    }
                    className="flex-1 accent-accent"
                  />
                  <input
                    type="number"
                    min={0}
                    max={1}
                    step={0.01}
                    value={policyDraft.min_auto_apply_confidence}
                    onChange={(e) => {
                      const v = parseFloat(e.target.value)
                      updatePolicyDraft((prev) => ({
                        ...prev,
                        min_auto_apply_confidence: Number.isFinite(v) ? Math.max(0, Math.min(1, v)) : 0,
                      }))
                    }}
                    className="input-field w-20 font-mono text-xs tabular-nums"
                  />
                </div>
              </div>
            </div>
          </Panel>

          {/* Per-Kind Policy Overrides */}
          <Panel
            title="Per-Kind Policy Overrides"
            subtitle="Override the default action for specific proposal kinds"
            bodyClassName="p-0"
          >
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-line bg-surface-subtle/60 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                    <th className="px-4 py-2.5">Proposal Kind</th>
                    <th className="px-4 py-2.5">Description</th>
                    <th className="px-4 py-2.5">Effective</th>
                    <th className="px-4 py-2.5 text-right">Policy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {PROPOSAL_KINDS.map((item) => {
                    const override = policyDraft.kind_policies?.[item.kind] || 'inherit'
                    const effective = override === 'inherit' ? policyDraft.default_action : override
                    return (
                      <tr key={item.kind} className="transition-colors hover:bg-surface-hover">
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span
                            className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${
                              item.destructive
                                ? 'border-danger/25 bg-danger/10 text-danger'
                                : 'border-accent/25 bg-accent-soft text-accent'
                            }`}
                          >
                            {item.kind}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-ink-secondary">{item.description}</td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <StatusPill tone={effective === 'auto_apply' ? 'ok' : 'warn'} dot>
                            {effective === 'auto_apply' ? 'Auto-Apply' : 'Require Approval'}
                          </StatusPill>
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          <select
                            value={override}
                            onChange={(e) => handleKindPolicyChange(item.kind, e.target.value)}
                            className="input-field w-auto py-1 text-xs"
                          >
                            <option value="inherit">Inherit ({policyDraft.default_action})</option>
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
            <div className="flex justify-end border-t border-line bg-surface-subtle/40 px-4 py-3">
              <button
                type="submit"
                disabled={!policyQ.data || savePolicyMutation.isPending}
                className="btn-primary text-xs"
              >
                <Save className="h-3.5 w-3.5" />
                {savePolicyMutation.isPending ? 'Saving...' : 'Save Policy'}
              </button>
            </div>
          </Panel>
        </form>
      )}

      {/* Proposal Inspector Drawer */}
      <InspectorDrawer
        open={Boolean(selectedProposalId)}
        onClose={closeProposalDrawer}
        error={errorBanner}
        widthClass="max-w-[560px]"
        title={selectedProposal ? selectedProposal.summary || '(No summary)' : 'Loading proposal...'}
        subtitle={
          selectedProposal
            ? `${selectedProposal.id} · ${selectedProposal.target_key}`
            : selectedProposalId || undefined
        }
        badge={
          selectedProposal ? (
            <StatusPill tone={proposalStatusTone(selectedProposal.status)} dot>
              {selectedProposal.status}
            </StatusPill>
          ) : undefined
        }
        footer={
          selectedProposal && isProposalActive(selectedProposal.status) ? (
            <div className="space-y-2.5">
              <input
                value={proposalReviewNote}
                onChange={(e) => setProposalReviewNote(e.target.value)}
                placeholder="Optional review note..."
                className="input-field text-xs"
              />
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  disabled={actingProposalId === selectedProposal.id}
                  onClick={() =>
                    rejectMutation.mutate({
                      id: selectedProposal.id,
                      note: proposalReviewNote.trim() || undefined,
                    })
                  }
                  className="btn-danger text-xs"
                >
                  <XCircle className="h-3.5 w-3.5" />
                  Reject
                </button>
                <button
                  type="button"
                  disabled={actingProposalId === selectedProposal.id}
                  onClick={() =>
                    approveMutation.mutate({
                      id: selectedProposal.id,
                      note: proposalReviewNote.trim() || undefined,
                    })
                  }
                  className="btn-primary text-xs"
                >
                  <Check className="h-3.5 w-3.5" />
                  {approveMutation.isPending && approveMutation.variables?.id === selectedProposal.id
                    ? 'Applying...'
                    : 'Approve & Apply'}
                </button>
              </div>
            </div>
          ) : undefined
        }
      >
        {!selectedProposal ? (
          <div className="flex items-center justify-center py-12 text-xs text-ink-muted">
            {proposalDetailQ.isError
              ? getErrorMessage(proposalDetailQ.error, 'Proposal not found')
              : 'Loading proposal details...'}
          </div>
        ) : (
          <div className="space-y-4">
            {/* Metadata Grid */}
            <dl className="grid grid-cols-2 gap-3 rounded-lg border border-line bg-surface-subtle/50 p-3.5 text-xs">
              <div>
                <dt className="text-[11px] text-ink-muted">Kind</dt>
                <dd className="mt-1">
                  <span
                    className={`inline-flex rounded-md border px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                      isDestructiveKind(selectedProposal.kind)
                        ? 'border-danger/25 bg-danger/10 text-danger'
                        : 'border-accent/25 bg-accent-soft text-accent'
                    }`}
                  >
                    {selectedProposal.kind}
                  </span>
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Confidence</dt>
                <dd
                  className={`mt-1 font-mono text-sm font-semibold tabular-nums ${confidenceToneClass(selectedProposal.confidence)}`}
                >
                  {Math.round((selectedProposal.confidence ?? 0) * 100)}%
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Proposed By</dt>
                <dd className="mt-1 flex items-center gap-1.5 font-medium text-ink">
                  <Bot className="h-3.5 w-3.5 text-ink-muted" />
                  {selectedProposal.proposed_by}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Target Key</dt>
                <dd className="mt-1 truncate font-mono text-[11px] text-ink">
                  {selectedProposal.target_key}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Created</dt>
                <dd
                  className="mt-0.5 text-ink-secondary tabular-nums"
                  title={new Date(selectedProposal.created_at).toLocaleString()}
                >
                  {timeAgo(selectedProposal.created_at)}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Reconciled</dt>
                <dd
                  className="mt-0.5 text-ink-secondary tabular-nums"
                  title={
                    selectedProposal.reconciled_at
                      ? new Date(selectedProposal.reconciled_at).toLocaleString()
                      : undefined
                  }
                >
                  {selectedProposal.reconciled_at ? timeAgo(selectedProposal.reconciled_at) : '—'}
                </dd>
              </div>
              {selectedProposal.applied_revision_id ? (
                <div>
                  <dt className="text-[11px] text-ink-muted">Applied Revision</dt>
                  <dd className="mt-1">
                    <StatusPill tone="ok">Rev #{selectedProposal.applied_revision_id}</StatusPill>
                  </dd>
                </div>
              ) : null}
              {selectedProposal.flag_id && (
                <div>
                  <dt className="text-[11px] text-ink-muted">Linked Flag</dt>
                  <dd className="mt-1">
                    <button
                      type="button"
                      onClick={() => jumpToFlag(selectedProposal.flag_id as string)}
                      className="inline-flex items-center gap-1 rounded-full border border-warn/30 bg-warn/10 px-2 py-0.5 font-mono text-[11px] font-medium text-warn transition hover:bg-warn/20 cursor-pointer"
                    >
                      <Flag className="h-3 w-3" />
                      {selectedProposal.flag_id}
                    </button>
                  </dd>
                </div>
              )}
            </dl>

            {/* Rationale */}
            <div className="space-y-1.5">
              <h3 className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Rationale</h3>
              <p className="rounded-lg border border-line bg-canvas p-3 text-xs leading-relaxed text-ink">
                {selectedProposal.rationale || 'No rationale provided.'}
              </p>
            </div>

            {/* Diff Summary */}
            {selectedProposal.diff_summary && (
              <div className="space-y-1.5">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  Diff Summary
                </h3>
                <div className="rounded-lg border border-accent/25 bg-accent-soft px-3 py-2.5 font-mono text-[11px] text-ink">
                  {selectedProposal.diff_summary}
                </div>
              </div>
            )}

            {/* Validation Errors */}
            {selectedProposal.validation_errors && selectedProposal.validation_errors.length > 0 && (
              <div className="space-y-1.5 rounded-lg border border-danger/35 bg-danger/10 p-3 text-xs text-danger">
                <div className="flex items-center gap-1.5 font-semibold">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  Validation Errors ({selectedProposal.validation_errors.length})
                </div>
                <ul className="list-disc space-y-0.5 pl-5 font-mono text-[11px]">
                  {selectedProposal.validation_errors.map((ve, idx) => (
                    <li key={idx}>{ve}</li>
                  ))}
                </ul>
              </div>
            )}

            {/* Cross-Proposal Conflicts */}
            {selectedProposal.conflicts_with && selectedProposal.conflicts_with.length > 0 && (
              <div className="space-y-2 rounded-lg border border-warn/35 bg-warn/10 p-3 text-xs text-warn">
                <div className="flex items-center gap-1.5 font-semibold">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  Conflicting Proposals ({selectedProposal.conflicts_with.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {selectedProposal.conflicts_with.map((cid) => (
                    <button
                      key={cid}
                      type="button"
                      onClick={() => openProposal(cid)}
                      className="rounded-md border border-warn/30 bg-surface px-2 py-0.5 font-mono text-[11px] text-warn transition hover:bg-surface-hover cursor-pointer"
                    >
                      {cid}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* JSON Payload */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  <Code2 className="h-3.5 w-3.5" />
                  JSON Payload
                </h3>
                <button
                  type="button"
                  onClick={() => payloadClipboard.copy(formatPayloadJSON(selectedProposal.payload))}
                  className="btn-secondary px-2 py-1 text-[11px]"
                >
                  <Copy className="h-3 w-3" />
                  {payloadClipboard.copied ? 'Copied' : 'Copy JSON'}
                </button>
              </div>
              <pre className="max-h-72 overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-[11px] leading-relaxed text-ink">
                {formatPayloadJSON(selectedProposal.payload)}
              </pre>
            </div>

            {/* Review Resolution Metadata */}
            {(selectedProposal.reviewed_by ||
              selectedProposal.review_note ||
              selectedProposal.resolved_at) && (
              <div className="space-y-1 rounded-lg border border-line bg-surface-subtle/50 p-3 text-xs">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  Review Decision
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-ink-secondary">
                  {selectedProposal.reviewed_by && (
                    <span>
                      Reviewed by <strong className="text-ink">{selectedProposal.reviewed_by}</strong>
                    </span>
                  )}
                  {selectedProposal.resolved_at && <span>{timeAgo(selectedProposal.resolved_at)}</span>}
                </div>
                {selectedProposal.review_note && (
                  <p className="italic text-ink">&ldquo;{selectedProposal.review_note}&rdquo;</p>
                )}
              </div>
            )}
          </div>
        )}
      </InspectorDrawer>

      {/* Data Flag Inspector Drawer */}
      <InspectorDrawer
        open={Boolean(selectedFlagId)}
        onClose={closeFlagDrawer}
        error={errorBanner}
        widthClass="max-w-[480px]"
        title={selectedFlag ? `${selectedFlag.target_kind} / ${selectedFlag.target_id}` : 'Data Flag'}
        subtitle={selectedFlag?.id ?? selectedFlagId ?? undefined}
        badge={
          selectedFlag ? (
            <StatusPill tone={flagStatusTone(selectedFlag.status)} dot>
              {selectedFlag.status.replace(/_/g, ' ')}
            </StatusPill>
          ) : undefined
        }
        footer={
          selectedFlag ? (
            <div className="flex items-center justify-end gap-2">
              <button type="button" onClick={closeFlagDrawer} className="btn-secondary text-xs">
                Close
              </button>
              <button
                type="button"
                disabled={resolveFlagMutation.isPending}
                onClick={() =>
                  resolveFlagMutation.mutate({
                    id: selectedFlag.id,
                    status: flagResolutionStatus,
                    note: flagResolutionNote.trim() || undefined,
                  })
                }
                className="btn-primary text-xs"
              >
                <Check className="h-3.5 w-3.5" />
                {resolveFlagMutation.isPending ? 'Updating...' : 'Update Flag'}
              </button>
            </div>
          ) : undefined
        }
      >
        {!selectedFlag ? (
          <div className="py-12 text-center text-xs text-ink-muted">
            {flagsQ.isLoading || flagsQ.isFetching
              ? 'Loading flag details...'
              : 'Flag not found in current list.'}
          </div>
        ) : (
          <div className="space-y-4">
            <dl className="grid grid-cols-2 gap-3 rounded-lg border border-line bg-surface-subtle/50 p-3.5 text-xs">
              <div>
                <dt className="text-[11px] text-ink-muted">Target Kind</dt>
                <dd className="mt-0.5 font-mono font-medium text-ink">{selectedFlag.target_kind}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Target ID</dt>
                <dd className="mt-0.5 truncate font-mono font-medium text-ink">{selectedFlag.target_id}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Field</dt>
                <dd className="mt-0.5 font-mono text-ink-secondary">{selectedFlag.field || '—'}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Reason</dt>
                <dd className="mt-1">
                  <StatusPill tone={flagReasonTone(selectedFlag.reason)}>
                    {selectedFlag.reason.replace(/_/g, ' ')}
                  </StatusPill>
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Reported By</dt>
                <dd className="mt-0.5 font-medium text-ink">{selectedFlag.reported_by}</dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Reported</dt>
                <dd
                  className="mt-0.5 text-ink-secondary tabular-nums"
                  title={new Date(selectedFlag.created_at).toLocaleString()}
                >
                  {timeAgo(selectedFlag.created_at)}
                </dd>
              </div>
              {selectedFlag.linked_proposal_id && (
                <div className="col-span-2">
                  <dt className="text-[11px] text-ink-muted">Linked Proposal</dt>
                  <dd className="mt-1">
                    <button
                      type="button"
                      onClick={() => jumpToProposal(selectedFlag.linked_proposal_id as string)}
                      className="inline-flex items-center gap-1.5 rounded-full border border-accent/25 bg-accent-soft px-2.5 py-0.5 font-mono text-[11px] font-medium text-accent transition hover:opacity-85 cursor-pointer"
                    >
                      <Link2 className="h-3 w-3" />
                      {selectedFlag.linked_proposal_id}
                    </button>
                  </dd>
                </div>
              )}
            </dl>

            <div className="space-y-1.5">
              <h3 className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                Report Note
              </h3>
              <p className="rounded-lg border border-line bg-canvas p-3 text-xs leading-relaxed text-ink">
                {selectedFlag.note || '(No note provided)'}
              </p>
            </div>

            {(selectedFlag.resolved_by || selectedFlag.resolved_at) && (
              <div className="rounded-lg border border-line bg-surface-subtle/50 p-3 text-xs text-ink-secondary">
                Last updated by <strong className="text-ink">{selectedFlag.resolved_by || 'system'}</strong>
                {selectedFlag.resolved_at && <> · {timeAgo(selectedFlag.resolved_at)}</>}
              </div>
            )}

            {/* Resolution Form */}
            <div className="space-y-3 border-t border-line pt-4">
              <h3 className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                Resolution
              </h3>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">Status</label>
                <select
                  value={flagResolutionStatus}
                  onChange={(e) => setFlagResolutionStatus(normalizeFlagResolutionStatus(e.target.value))}
                  className="input-field text-xs"
                >
                  <option value="resolved">resolved</option>
                  <option value="dismissed">dismissed</option>
                  <option value="open">open</option>
                  <option value="in_review">in_review</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">Resolution Note</label>
                <textarea
                  rows={3}
                  value={flagResolutionNote}
                  onChange={(e) => setFlagResolutionNote(e.target.value)}
                  placeholder="Optional resolution note..."
                  className="input-field text-xs"
                />
              </div>
            </div>
          </div>
        )}
      </InspectorDrawer>

      {/* New Proposal Modal */}
      <ModalDialog
        open={newProposalOpen}
        onClose={closeNewProposalModal}
        error={errorBanner}
        title="Submit New Proposal"
        subtitle="Propose a validated configuration change into the review queue"
        maxWidth="max-w-xl"
      >
        <form onSubmit={handleSubmitNewProposal} className="space-y-3.5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Proposal Kind *</label>
              <select
                value={proposalForm.kind}
                onChange={(e) => {
                  const nextKind = e.target.value
                  const match = PROPOSAL_KINDS.find((k) => k.kind === nextKind)
                  setProposalForm((prev) => ({
                    ...prev,
                    kind: nextKind,
                    payloadText: match ? match.samplePayload : prev.payloadText,
                  }))
                  setProposalPayloadError(null)
                }}
                className="input-field text-xs"
              >
                {PROPOSAL_KINDS.map((k) => (
                  <option key={k.kind} value={k.kind}>
                    {k.label} ({k.kind})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Target Key <span className="text-[10px] text-ink-muted">(optional)</span>
              </label>
              <input
                value={proposalForm.target_key}
                onChange={(e) => setProposalForm((prev) => ({ ...prev, target_key: e.target.value }))}
                placeholder="e.g. device:dev-example"
                className="input-field font-mono text-xs"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Summary</label>
            <input
              value={proposalForm.summary}
              onChange={(e) => setProposalForm((prev) => ({ ...prev, summary: e.target.value }))}
              placeholder="Short description of the proposed edit..."
              className="input-field text-xs"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Confidence (0.0 – 1.0)
              </label>
              <input
                type="number"
                min={0}
                max={1}
                step={0.05}
                value={proposalForm.confidence}
                onChange={(e) =>
                  setProposalForm((prev) => ({ ...prev, confidence: parseFloat(e.target.value) || 0 }))
                }
                className="input-field font-mono text-xs tabular-nums"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Linked Flag ID <span className="text-[10px] text-ink-muted">(optional)</span>
              </label>
              <input
                value={proposalForm.flag_id}
                onChange={(e) => setProposalForm((prev) => ({ ...prev, flag_id: e.target.value }))}
                placeholder="e.g. flg-..."
                className="input-field font-mono text-xs"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Rationale</label>
            <textarea
              rows={2}
              value={proposalForm.rationale}
              onChange={(e) => setProposalForm((prev) => ({ ...prev, rationale: e.target.value }))}
              placeholder="Evidence or reasoning supporting this change..."
              className="input-field text-xs"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">JSON Payload *</label>
            <textarea
              required
              rows={6}
              spellCheck={false}
              value={proposalForm.payloadText}
              onChange={(e) => {
                setProposalForm((prev) => ({ ...prev, payloadText: e.target.value }))
                setProposalPayloadError(null)
              }}
              className="input-field font-mono text-xs leading-relaxed"
            />
            {proposalPayloadError && <p className="mt-1 text-[11px] text-danger">{proposalPayloadError}</p>}
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={closeNewProposalModal} className="btn-secondary text-xs">
              Cancel
            </button>
            <button type="submit" disabled={submitProposalMutation.isPending} className="btn-primary text-xs">
              <GitPullRequest className="h-3.5 w-3.5" />
              {submitProposalMutation.isPending ? 'Submitting...' : 'Submit Proposal'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Flag Data Modal */}
      <ModalDialog
        open={flagModalOpen}
        onClose={closeFlagModal}
        error={errorBanner}
        title="Flag Data for Review"
        subtitle="Mark a registry record as outdated, stale, or possibly incorrect"
        maxWidth="max-w-md"
      >
        <form onSubmit={handleCreateFlag} className="space-y-3.5">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Target Kind *</label>
              <select
                value={flagForm.target_kind}
                onChange={(e) => setFlagForm((prev) => ({ ...prev, target_kind: e.target.value }))}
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
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Target ID *</label>
              <input
                required
                value={flagForm.target_id}
                onChange={(e) => setFlagForm((prev) => ({ ...prev, target_id: e.target.value }))}
                placeholder="e.g. dev-nanami"
                className="input-field font-mono text-xs"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Reason *</label>
              <select
                value={flagForm.reason}
                onChange={(e) => setFlagForm((prev) => ({ ...prev, reason: e.target.value }))}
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
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Field <span className="text-[10px] text-ink-muted">(optional)</span>
              </label>
              <input
                value={flagForm.field}
                onChange={(e) => setFlagForm((prev) => ({ ...prev, field: e.target.value }))}
                placeholder="e.g. reservations, macs"
                className="input-field font-mono text-xs"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Note *</label>
            <textarea
              required
              rows={3}
              value={flagForm.note}
              onChange={(e) => setFlagForm((prev) => ({ ...prev, note: e.target.value }))}
              placeholder="Describe what appears outdated or incorrect..."
              className="input-field text-xs"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={closeFlagModal} className="btn-secondary text-xs">
              Cancel
            </button>
            <button type="submit" disabled={createFlagMutation.isPending} className="btn-primary text-xs">
              <Flag className="h-3.5 w-3.5" />
              {createFlagMutation.isPending ? 'Submitting...' : 'Submit Flag'}
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  )
}
