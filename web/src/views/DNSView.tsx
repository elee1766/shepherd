import { useMutation, useQuery } from '@tanstack/react-query'
import { useAtomValue } from 'jotai'
import {
  Activity,
  Ban,
  CheckCircle2,
  Clock,
  Database,
  Edit2,
  FlaskConical,
  Gauge,
  Globe,
  ListFilter,
  Lock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UserCheck,
  X,
} from 'lucide-react'
import React, { useCallback, useMemo, useState } from 'react'
import { useParams } from 'wouter'
import {
  api,
  getErrorMessage,
  timeAgo,
  type Blocklist,
  type BlocklistInfo,
  type DNSConfig,
  type DNSQueryEntry,
  type DNSRecord,
  type DNSTestResult,
  type RankedCount,
  type SetDNSPauseRequest,
  type TestDomainRequest,
  type TLSMode,
} from '../api'
import { ProgressBar, TimeSeriesChart, type ChartSeries } from '../components/Charts'
import { DataTable, type UniFiColumnDef } from '../components/ui/DataTable'
import { MetricTile, ModalDialog, Panel, SegmentedTabs, StatusPill } from '../components/ui/UniFiPrimitives'
import { liveDNSStreamAtom } from '../state/atoms'
import { qk, queryClient } from '../state/queries'
import { navigateTo } from '../state/router'

type DNSTab = 'overview' | 'queries' | 'blocklists' | 'records' | 'settings'
type QueryActionFilter = 'all' | 'blocked' | 'allowed' | 'local' | 'cached'

const VALID_TABS: readonly DNSTab[] = ['overview', 'queries', 'blocklists', 'records', 'settings']
const ACTION_FILTERS: readonly QueryActionFilter[] = ['all', 'blocked', 'allowed', 'local', 'cached']
const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'SRV', 'MX'] as const
const TEST_QTYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'HTTPS', 'MX', 'PTR', 'SRV', 'NS'] as const

function isValidTab(value?: string): value is DNSTab {
  return Boolean(value && (VALID_TABS as readonly string[]).includes(value))
}

function queryEntryKey(e: DNSQueryEntry): string {
  return `${e.timestamp}|${e.domain}|${e.client_ip}|${e.qtype}|${e.action}`
}

function actionTone(action: string): 'ok' | 'danger' | 'accent' | 'warn' | 'neutral' {
  switch (action) {
    case 'blocked':
      return 'danger'
    case 'allowed':
      return 'ok'
    case 'local':
      return 'accent'
    case 'cached':
      return 'neutral'
    case 'error':
      return 'warn'
    default:
      return 'neutral'
  }
}

interface BlocklistFormState {
  id: string
  name: string
  url: string
  enabled: boolean
  refresh_interval_hours: number
}

interface RecordFormState {
  id: string
  domain: string
  type: string
  value: string
  ttl: number
  enabled: boolean
  comment: string
}

interface SettingsDraft {
  enabled: boolean
  port: number
  listenAddressesText: string
  refuse_any: boolean
  doh_enabled: boolean
  doh_path: string
  dot_enabled: boolean
  dot_port: number
  tlsMode: TLSMode
  tlsServerName: string
  tlsCertFile: string
  tlsKeyFile: string
  tlsAcmeChallenge: string
  tlsAcmeDnsProvider: string
  tlsAcmeDomainsText: string
  tlsAcmeEmail: string
  tlsAcmeDirectoryUrl: string
  upstream_mode: string
  upstream_timeout_ms: number
  upstreamsText: string
  fallbacksText: string
  bootstrapText: string
  cache_size: number
  cache_min_ttl: number
  cache_max_ttl: number
  cache_optimistic: boolean
  rate_limit_per_sec: number
  blocking_enabled: boolean
  blocking_mode: string
  blocked_ttl: number
  query_log_enabled: boolean
  queryLogIgnoredText: string
}

function configToSettingsDraft(cfg: DNSConfig): SettingsDraft {
  const rawMode = cfg.tls?.mode
  const tlsMode: TLSMode = rawMode === 'file' || rawMode === 'acme' ? rawMode : 'self-signed'
  return {
    enabled: cfg.enabled,
    port: cfg.port || 53,
    listenAddressesText: (cfg.listen_addresses || []).join(', '),
    refuse_any: cfg.refuse_any,
    doh_enabled: cfg.doh_enabled,
    doh_path: cfg.doh_path || '/dns-query',
    dot_enabled: cfg.dot_enabled,
    dot_port: cfg.dot_port || 853,
    tlsMode,
    tlsServerName: cfg.tls?.server_name || '',
    tlsCertFile: cfg.tls?.cert_file || '',
    tlsKeyFile: cfg.tls?.key_file || '',
    tlsAcmeChallenge: cfg.tls?.acme_challenge || 'http-01',
    tlsAcmeDnsProvider: cfg.tls?.acme_dns_provider || '',
    tlsAcmeDomainsText: (cfg.tls?.acme_domains || []).join(', '),
    tlsAcmeEmail: cfg.tls?.acme_email || '',
    tlsAcmeDirectoryUrl: cfg.tls?.acme_directory_url || '',
    upstream_mode: cfg.upstream_mode || 'parallel',
    upstream_timeout_ms: cfg.upstream_timeout_ms || 3000,
    upstreamsText: (cfg.upstreams || []).join('\n'),
    fallbacksText: (cfg.fallback_upstreams || []).join('\n'),
    bootstrapText: (cfg.bootstrap_dns || []).join(', '),
    cache_size: cfg.cache_size ?? 4096,
    cache_min_ttl: cfg.cache_min_ttl ?? 0,
    cache_max_ttl: cfg.cache_max_ttl ?? 86400,
    cache_optimistic: cfg.cache_optimistic,
    rate_limit_per_sec: cfg.rate_limit_per_sec ?? 0,
    blocking_enabled: cfg.blocking_enabled,
    blocking_mode: cfg.blocking_mode || 'nxdomain',
    blocked_ttl: cfg.blocked_ttl ?? 60,
    query_log_enabled: cfg.query_log_enabled,
    queryLogIgnoredText: (cfg.query_log_ignored || []).join('\n'),
  }
}

function splitList(raw: string): string[] {
  return raw
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function splitLines(raw: string): string[] {
  return raw
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
}

function RankedListPanel({
  title,
  subtitle,
  items,
  emptyText,
  barColorClass = 'bg-accent',
  renderAction,
}: {
  title: string
  subtitle: string
  items: RankedCount[]
  emptyText: string
  barColorClass?: string
  renderAction?: (item: RankedCount) => React.ReactNode
}) {
  const max = items.reduce((acc, it) => Math.max(acc, it.count), 1)
  return (
    <Panel title={title} subtitle={subtitle} bodyClassName="p-0">
      {items.length === 0 ? (
        <div className="px-4 py-8 text-center text-xs text-ink-muted">{emptyText}</div>
      ) : (
        <ul className="divide-y divide-line">
          {items.slice(0, 10).map((item) => (
            <li key={item.key} className="px-4 py-2.5 transition-colors hover:bg-surface-hover">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="truncate font-mono text-ink" title={item.key}>
                  {item.key}
                </span>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="font-mono text-[11px] font-medium text-ink-secondary tabular-nums">
                    {item.count.toLocaleString()}
                  </span>
                  {renderAction?.(item)}
                </div>
              </div>
              <div className="mt-1.5">
                <ProgressBar
                  percent={(item.count / max) * 100}
                  colorClass={barColorClass}
                  thresholdColors={false}
                />
              </div>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

export function DNSView() {
  const params = useParams<{ tab?: string }>()
  const activeTab: DNSTab = isValidTab(params.tab) ? params.tab : 'overview'

  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  // Query log controls
  const [actionFilter, setActionFilter] = useState<QueryActionFilter>('all')
  const [livePaused, setLivePaused] = useState(false)
  const [frozenQueries, setFrozenQueries] = useState<DNSQueryEntry[] | null>(null)
  const [pausedHeadKey, setPausedHeadKey] = useState<string | null>(null)

  // Test Domain Simulator state
  const [testDomain, setTestDomain] = useState('')
  const [testQType, setTestQType] = useState('A')
  const [testClientIP, setTestClientIP] = useState('')
  const [testResult, setTestResult] = useState<DNSTestResult | null>(null)

  // Blocklist modal state
  const [blocklistModalOpen, setBlocklistModalOpen] = useState(false)
  const [blocklistForm, setBlocklistForm] = useState<BlocklistFormState>({
    id: '',
    name: '',
    url: '',
    enabled: true,
    refresh_interval_hours: 24,
  })
  const [editingBlocklistId, setEditingBlocklistId] = useState<string | null>(null)

  // User rules editor draft (null means synced with server)
  const [userRulesDraft, setUserRulesDraft] = useState<string | null>(null)

  // Custom Record modal state
  const [recordModalOpen, setRecordModalOpen] = useState(false)
  const [recordForm, setRecordForm] = useState<RecordFormState>({
    id: '',
    domain: '',
    type: 'A',
    value: '',
    ttl: 300,
    enabled: true,
    comment: '',
  })
  const [editingRecordId, setEditingRecordId] = useState<string | null>(null)

  // Full Settings form draft (null means synced with server)
  const [settingsDraft, setSettingsDraft] = useState<SettingsDraft | null>(null)

  const showToast = useCallback((msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3500)
  }, [])

  const switchTab = useCallback((next: DNSTab) => {
    navigateTo(`/dns/${next}`, { replace: true })
  }, [])

  // --- Queries ---
  const statsQuery = useQuery({
    queryKey: qk.dnsStats,
    queryFn: () => api.dns.stats(),
    refetchInterval: 10_000,
  })

  const configQuery = useQuery({
    queryKey: qk.dnsConfig,
    queryFn: () => api.dns.getConfig(),
  })

  const blocklistsQuery = useQuery({
    queryKey: qk.dnsBlocklists,
    queryFn: () => api.dns.listBlocklists(),
  })

  const recordsQuery = useQuery({
    queryKey: qk.dnsRecords,
    queryFn: () => api.dns.listRecords(),
  })

  const pausesQuery = useQuery({
    queryKey: qk.dnsPauses,
    queryFn: () => api.dns.listPauses(),
    refetchInterval: 15_000,
  })

  const queriesQuery = useQuery({
    queryKey: qk.dnsQueries({ limit: 250 }),
    queryFn: () => api.dns.queries({ limit: 250 }),
    refetchInterval: 15_000,
  })

  const qpsQuery = useQuery({
    queryKey: qk.metrics({ resolution: '10s', series: 'dns_qps', from: '1h' }),
    queryFn: () => {
      const now = new Date()
      const from = new Date(now.getTime() - 3600 * 1000).toISOString()
      return api.metrics.query({ series: 'dns_qps', resolution: '10s', from, to: now.toISOString() })
    },
    refetchInterval: 15_000,
    enabled: activeTab === 'overview',
  })

  const blockedQpsQuery = useQuery({
    queryKey: qk.metrics({ resolution: '10s', series: 'dns_blocked_qps', from: '1h' }),
    queryFn: () => {
      const now = new Date()
      const from = new Date(now.getTime() - 3600 * 1000).toISOString()
      return api.metrics.query({ series: 'dns_blocked_qps', resolution: '10s', from, to: now.toISOString() })
    },
    refetchInterval: 15_000,
    enabled: activeTab === 'overview',
  })

  const liveStreamEntries = useAtomValue(liveDNSStreamAtom)

  const stats = statsQuery.data ?? null
  const config = configQuery.data ?? null
  const blocklists = useMemo(() => blocklistsQuery.data ?? [], [blocklistsQuery.data])
  const records = useMemo(() => recordsQuery.data ?? [], [recordsQuery.data])
  const pauses = useMemo(() => pausesQuery.data ?? [], [pausesQuery.data])

  // Merge live WebSocket DNS entries seamlessly on top of TanStack Query log results
  const mergedQueries = useMemo(() => {
    const seenIds = new Set<number>()
    const seenKeys = new Set<string>()
    const out: DNSQueryEntry[] = []
    const pushUnique = (entry: DNSQueryEntry) => {
      if (entry.id > 0 && seenIds.has(entry.id)) return
      const key = queryEntryKey(entry)
      if (seenKeys.has(key)) return
      if (entry.id > 0) seenIds.add(entry.id)
      seenKeys.add(key)
      out.push(entry)
    }
    for (const entry of liveStreamEntries) pushUnique(entry)
    for (const entry of queriesQuery.data ?? []) pushUnique(entry)
    return out
  }, [liveStreamEntries, queriesQuery.data])

  const pausedIncomingCount = useMemo(() => {
    if (!livePaused) return 0
    if (!pausedHeadKey) return liveStreamEntries.length
    const idx = liveStreamEntries.findIndex((e) => queryEntryKey(e) === pausedHeadKey)
    return idx === -1 ? liveStreamEntries.length : idx
  }, [livePaused, pausedHeadKey, liveStreamEntries])

  const displayedQueries = useMemo(() => {
    const base = livePaused && frozenQueries ? frozenQueries : mergedQueries
    if (actionFilter === 'all') return base
    return base.filter((q) => q.action === actionFilter)
  }, [livePaused, frozenQueries, mergedQueries, actionFilter])

  const qpsSeries = useMemo<ChartSeries[]>(() => {
    const totalPts = (qpsQuery.data ?? []).map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value }))
    const blockedPts = (blockedQpsQuery.data ?? []).map((p) => ({
      x: new Date(p.timestamp).getTime(),
      y: p.value,
    }))
    return [
      { name: 'Total QPS', color: '#2e85ff', points: totalPts },
      { name: 'Blocked QPS', color: '#ef4444', points: blockedPts },
    ]
  }, [qpsQuery.data, blockedQpsQuery.data])

  // --- Mutations ---
  const setPauseMutation = useMutation({
    mutationFn: (body: SetDNSPauseRequest) => api.dns.setPause(body),
    onSuccess: (_data, vars) => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsPauses })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
      showToast(`DNS blocking paused for ${Math.round(vars.duration_seconds / 60)}m`)
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to pause DNS blocking')),
  })

  const clearPauseMutation = useMutation({
    mutationFn: (scope: string) => api.dns.clearPause(scope),
    onSuccess: (_data, scope) => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsPauses })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
      showToast(`Resumed DNS blocking (${scope})`)
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to clear pause')),
  })

  const updateConfigMutation = useMutation({
    mutationFn: (body: DNSConfig) => api.dns.updateConfig(body),
    onSuccess: () => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsConfig })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to update DNS configuration')),
  })

  const quickRuleMutation = useMutation({
    mutationFn: async ({
      domain,
      allow,
      clientScope,
    }: {
      domain: string
      allow: boolean
      clientScope?: string
    }) => {
      if (!config) throw new Error('DNS configuration not loaded')
      const clean = domain.replace(/\.$/, '').toLowerCase()
      const safeClient = clientScope ? clientScope.replace(/'/g, '').trim() : ''
      const suffix = safeClient ? `$client='${safeClient}'` : ''
      const rule = allow ? `@@||${clean}^${suffix}` : `||${clean}^${suffix}`
      const existing = config.user_rules || []
      if (existing.includes(rule)) {
        return { rule, duplicate: true, allow, safeClient }
      }
      await api.dns.updateConfig({ ...config, user_rules: [...existing, rule] })
      return { rule, duplicate: false, allow, safeClient }
    },
    onSuccess: ({ rule, duplicate, allow, safeClient }) => {
      setError(null)
      if (duplicate) {
        showToast(`Rule already present: ${rule}`)
        return
      }
      setUserRulesDraft(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsConfig })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
      showToast(
        `Added ${safeClient ? `client-scoped (${safeClient}) ` : 'global '}${allow ? 'allow' : 'block'} rule: ${rule}`,
      )
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to update filter rule')),
  })

  const testDomainMutation = useMutation({
    mutationFn: (body: TestDomainRequest) => api.dns.test(body),
    onSuccess: (res) => {
      setError(null)
      setTestResult(res)
    },
    onError: (err) => setError(getErrorMessage(err, 'DNS resolution test failed')),
  })

  const refreshBlocklistsMutation = useMutation({
    mutationFn: () => api.dns.refreshBlocklists(),
    onSuccess: () => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsBlocklists })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
      showToast('All blocklists refreshed')
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to refresh blocklists')),
  })

  const saveBlocklistMutation = useMutation({
    mutationFn: ({ isEdit, body }: { isEdit: boolean; body: Blocklist }) =>
      isEdit ? api.dns.updateBlocklist(body.id, body) : api.dns.createBlocklist(body),
    onSuccess: (_data, vars) => {
      setError(null)
      setBlocklistModalOpen(false)
      void queryClient.invalidateQueries({ queryKey: qk.dnsBlocklists })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
      void queryClient.invalidateQueries({ queryKey: qk.dnsConfig })
      showToast(vars.isEdit ? 'Blocklist updated' : 'Blocklist added')
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to save blocklist')),
  })

  const deleteBlocklistMutation = useMutation({
    mutationFn: (id: string) => api.dns.deleteBlocklist(id),
    onSuccess: () => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsBlocklists })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
      void queryClient.invalidateQueries({ queryKey: qk.dnsConfig })
      showToast('Blocklist deleted')
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to delete blocklist')),
  })

  const saveRecordMutation = useMutation({
    mutationFn: ({ isEdit, body }: { isEdit: boolean; body: DNSRecord }) =>
      isEdit ? api.dns.updateRecord(body.id, body) : api.dns.createRecord(body),
    onSuccess: (_data, vars) => {
      setError(null)
      setRecordModalOpen(false)
      void queryClient.invalidateQueries({ queryKey: qk.dnsRecords })
      void queryClient.invalidateQueries({ queryKey: qk.dnsConfig })
      showToast(vars.isEdit ? 'DNS record updated' : 'DNS record created')
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to save DNS record')),
  })

  const deleteRecordMutation = useMutation({
    mutationFn: (id: string) => api.dns.deleteRecord(id),
    onSuccess: () => {
      setError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsRecords })
      void queryClient.invalidateQueries({ queryKey: qk.dnsConfig })
      showToast('DNS record deleted')
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to delete DNS record')),
  })

  // --- Handlers ---
  const openAddBlocklist = () => {
    setError(null)
    setEditingBlocklistId(null)
    setBlocklistForm({
      id: '',
      name: '',
      url: '',
      enabled: true,
      refresh_interval_hours: 24,
    })
    setBlocklistModalOpen(true)
  }

  const openEditBlocklist = (bl: BlocklistInfo) => {
    setError(null)
    setEditingBlocklistId(bl.id)
    setBlocklistForm({
      id: bl.id,
      name: bl.name,
      url: bl.url,
      enabled: bl.enabled,
      refresh_interval_hours: bl.refresh_interval_hours || 24,
    })
    setBlocklistModalOpen(true)
  }

  const closeBlocklistModal = () => {
    setBlocklistModalOpen(false)
    setError(null)
  }

  const handleSaveBlocklist = (e: React.FormEvent) => {
    e.preventDefault()
    if (!blocklistForm.name.trim() || !blocklistForm.url.trim()) return
    const isEdit = editingBlocklistId !== null
    saveBlocklistMutation.mutate({
      isEdit,
      body: {
        id: isEdit ? editingBlocklistId : '',
        name: blocklistForm.name.trim(),
        url: blocklistForm.url.trim(),
        enabled: blocklistForm.enabled,
        refresh_interval_hours: Number(blocklistForm.refresh_interval_hours) || 24,
      },
    })
  }

  const handleToggleBlocklist = (bl: BlocklistInfo) => {
    saveBlocklistMutation.mutate({
      isEdit: true,
      body: {
        id: bl.id,
        name: bl.name,
        url: bl.url,
        enabled: !bl.enabled,
        refresh_interval_hours: bl.refresh_interval_hours || 24,
      },
    })
  }

  const openAddRecord = () => {
    setError(null)
    setEditingRecordId(null)
    setRecordForm({
      id: '',
      domain: '',
      type: 'A',
      value: '',
      ttl: 300,
      enabled: true,
      comment: '',
    })
    setRecordModalOpen(true)
  }

  const openEditRecord = useCallback((rec: DNSRecord) => {
    setError(null)
    setEditingRecordId(rec.id)
    setRecordForm({
      id: rec.id,
      domain: rec.domain,
      type: rec.type,
      value: rec.value,
      ttl: rec.ttl || 300,
      enabled: rec.enabled,
      comment: rec.comment || '',
    })
    setRecordModalOpen(true)
  }, [])

  const closeRecordModal = () => {
    setRecordModalOpen(false)
    setError(null)
  }

  const handleSaveRecord = (e: React.FormEvent) => {
    e.preventDefault()
    if (!recordForm.domain.trim() || !recordForm.value.trim()) return
    const isEdit = editingRecordId !== null
    saveRecordMutation.mutate({
      isEdit,
      body: {
        id: isEdit ? editingRecordId : '',
        domain: recordForm.domain.trim(),
        type: recordForm.type,
        value: recordForm.value.trim(),
        ttl: Number(recordForm.ttl) || 300,
        enabled: recordForm.enabled,
        comment: recordForm.comment.trim() || undefined,
      },
    })
  }

  const handleSaveUserRules = () => {
    if (!config) return
    const text = userRulesDraft ?? (config.user_rules || []).join('\n')
    updateConfigMutation.mutate(
      { ...config, user_rules: splitLines(text) },
      {
        onSuccess: () => {
          setUserRulesDraft(null)
          showToast('Custom user rules saved')
        },
      },
    )
  }

  const settingsForm = useMemo<SettingsDraft | null>(() => {
    if (settingsDraft) return settingsDraft
    return config ? configToSettingsDraft(config) : null
  }, [settingsDraft, config])

  const patchSettings = (patch: Partial<SettingsDraft>) => {
    if (!settingsForm) return
    setSettingsDraft({ ...settingsForm, ...patch })
  }

  const handleSaveSettings = (e: React.FormEvent) => {
    e.preventDefault()
    if (!config || !settingsForm) return
    const updated: DNSConfig = {
      ...config,
      enabled: settingsForm.enabled,
      port: Number(settingsForm.port) || 53,
      listen_addresses: splitList(settingsForm.listenAddressesText),
      refuse_any: settingsForm.refuse_any,
      doh_enabled: settingsForm.doh_enabled,
      doh_path: settingsForm.doh_path.trim() || '/dns-query',
      dot_enabled: settingsForm.dot_enabled,
      dot_port: Number(settingsForm.dot_port) || 853,
      tls: {
        mode: settingsForm.tlsMode,
        server_name: settingsForm.tlsServerName.trim() || undefined,
        cert_file: settingsForm.tlsCertFile.trim() || undefined,
        key_file: settingsForm.tlsKeyFile.trim() || undefined,
        acme_challenge: settingsForm.tlsAcmeChallenge || undefined,
        acme_dns_provider: settingsForm.tlsAcmeDnsProvider.trim() || undefined,
        acme_domains: splitList(settingsForm.tlsAcmeDomainsText),
        acme_email: settingsForm.tlsAcmeEmail.trim() || undefined,
        acme_directory_url: settingsForm.tlsAcmeDirectoryUrl.trim() || undefined,
      },
      upstream_mode: settingsForm.upstream_mode,
      upstream_timeout_ms: Number(settingsForm.upstream_timeout_ms) || 3000,
      upstreams: splitLines(settingsForm.upstreamsText),
      fallback_upstreams: splitLines(settingsForm.fallbacksText),
      bootstrap_dns: splitList(settingsForm.bootstrapText),
      cache_size: Math.max(0, Number(settingsForm.cache_size) || 0),
      cache_min_ttl: Math.max(0, Number(settingsForm.cache_min_ttl) || 0),
      cache_max_ttl: Math.max(0, Number(settingsForm.cache_max_ttl) || 0),
      cache_optimistic: settingsForm.cache_optimistic,
      rate_limit_per_sec: Math.max(0, Number(settingsForm.rate_limit_per_sec) || 0),
      blocking_enabled: settingsForm.blocking_enabled,
      blocking_mode: settingsForm.blocking_mode,
      blocked_ttl: Math.max(0, Number(settingsForm.blocked_ttl) || 0),
      query_log_enabled: settingsForm.query_log_enabled,
      query_log_ignored: splitList(settingsForm.queryLogIgnoredText),
    }
    updateConfigMutation.mutate(updated, {
      onSuccess: () => {
        setSettingsDraft(null)
        showToast('DNS resolver & TLS settings saved')
      },
    })
  }

  const handleRunTest = (e: React.FormEvent) => {
    e.preventDefault()
    if (!testDomain.trim()) return
    testDomainMutation.mutate({
      domain: testDomain.trim(),
      qtype: testQType,
      client_ip: testClientIP.trim() || undefined,
    })
  }

  const toggleLiveStream = () => {
    if (!livePaused) {
      setFrozenQueries(mergedQueries)
      setPausedHeadKey(liveStreamEntries[0] ? queryEntryKey(liveStreamEntries[0]) : null)
      setLivePaused(true)
    } else {
      setLivePaused(false)
      setFrozenQueries(null)
      setPausedHeadKey(null)
      void queriesQuery.refetch()
    }
  }

  // --- Columns ---
  const queryColumns = useMemo<UniFiColumnDef<DNSQueryEntry>[]>(
    () => [
      {
        accessorKey: 'timestamp',
        header: 'Time',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap font-mono text-[11px] text-ink-secondary tabular-nums"
            title={new Date(row.original.timestamp).toLocaleString()}
          >
            {new Date(row.original.timestamp).toLocaleTimeString([], {
              hour: '2-digit',
              minute: '2-digit',
              second: '2-digit',
            })}
          </span>
        ),
      },
      {
        id: 'client',
        header: 'Client',
        accessorFn: (r) => `${r.device_name || ''} ${r.client_ip}`.trim(),
        cell: ({ row }) => {
          const q = row.original
          return (
            <div className="min-w-[110px]">
              <div className="truncate font-medium text-ink">{q.device_name || q.client_ip}</div>
              {q.device_name && (
                <div className="font-mono text-[10px] text-ink-muted tabular-nums">{q.client_ip}</div>
              )}
            </div>
          )
        },
      },
      {
        accessorKey: 'domain',
        header: 'Domain',
        cell: ({ row }) => {
          const q = row.original
          return (
            <div className="max-w-[280px]">
              <div className="truncate font-mono text-ink" title={q.domain}>
                {q.domain}
              </div>
              <div className="flex items-center gap-1.5 text-[10px] uppercase text-ink-muted">
                <span>{q.protocol}</span>
                {q.rcode && (
                  <>
                    <span>·</span>
                    <span className="font-mono">{q.rcode}</span>
                  </>
                )}
              </div>
            </div>
          )
        },
      },
      {
        accessorKey: 'qtype',
        header: 'Type',
        cell: ({ row }) => (
          <span className="rounded border border-line bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-ink-secondary">
            {row.original.qtype}
          </span>
        ),
      },
      {
        accessorKey: 'action',
        header: 'Action',
        cell: ({ row }) => (
          <StatusPill tone={actionTone(row.original.action)} dot>
            <span className="capitalize">{row.original.action}</span>
          </StatusPill>
        ),
      },
      {
        id: 'rule_upstream',
        header: 'Rule / Upstream',
        accessorFn: (r) => [r.rule, r.upstream, r.answer].filter(Boolean).join(' '),
        cell: ({ row }) => {
          const q = row.original
          const primary = q.rule || q.upstream || q.answer || '—'
          return (
            <div className="max-w-[220px]">
              <div className="truncate font-mono text-[11px] text-ink-secondary" title={primary}>
                {primary}
              </div>
              {q.rule && q.answer && (
                <div className="truncate font-mono text-[10px] text-ink-muted" title={q.answer}>
                  {q.answer}
                </div>
              )}
              {!q.rule && q.upstream && q.answer && (
                <div className="truncate font-mono text-[10px] text-ink-muted" title={q.answer}>
                  {q.answer}
                </div>
              )}
            </div>
          )
        },
      },
      {
        accessorKey: 'duration_ms',
        header: 'Latency',
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-[11px] text-ink-secondary tabular-nums">
            {(row.original.duration_ms ?? 0).toFixed(1)} ms
          </span>
        ),
      },
      {
        id: 'quick_rule',
        header: 'Quick Rule',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const q = row.original
          const cleanDom = q.domain.replace(/\.$/, '').toLowerCase()
          const clientTag = (q.device_name || q.client_ip || '').trim()
          const isBlocked = q.action === 'blocked'
          return (
            <div className="flex items-center justify-end gap-1 whitespace-nowrap">
              <button
                type="button"
                disabled={quickRuleMutation.isPending || !config}
                onClick={() => quickRuleMutation.mutate({ domain: q.domain, allow: isBlocked })}
                title={isBlocked ? `Global allow: @@||${cleanDom}^` : `Global block: ||${cleanDom}^`}
                className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium transition cursor-pointer disabled:opacity-50 ${
                  isBlocked
                    ? 'border-ok/30 bg-ok/10 text-ok hover:bg-ok/20'
                    : 'border-danger/30 bg-danger/10 text-danger hover:bg-danger/20'
                }`}
              >
                {isBlocked ? <ShieldCheck className="h-3 w-3" /> : <Ban className="h-3 w-3" />}
                {isBlocked ? 'Allow' : 'Block'}
              </button>
              {clientTag && (
                <button
                  type="button"
                  disabled={quickRuleMutation.isPending || !config}
                  onClick={() =>
                    quickRuleMutation.mutate({ domain: q.domain, allow: isBlocked, clientScope: clientTag })
                  }
                  title={
                    isBlocked
                      ? `Client allow: @@||${cleanDom}^$client='${clientTag}'`
                      : `Client block: ||${cleanDom}^$client='${clientTag}'`
                  }
                  className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface-subtle px-2 py-1 text-[11px] font-medium text-ink-secondary transition hover:bg-surface-hover hover:text-ink cursor-pointer disabled:opacity-50"
                >
                  <UserCheck className="h-3 w-3" />
                  Client
                </button>
              )}
            </div>
          )
        },
      },
    ],
    [config, quickRuleMutation],
  )

  const recordColumns = useMemo<UniFiColumnDef<DNSRecord>[]>(
    () => [
      {
        accessorKey: 'domain',
        header: 'Domain',
        cell: ({ row }) => <span className="font-mono font-medium text-ink">{row.original.domain}</span>,
      },
      {
        accessorKey: 'type',
        header: 'Type',
        cell: ({ row }) => (
          <StatusPill tone="accent">
            <span className="font-mono">{row.original.type}</span>
          </StatusPill>
        ),
      },
      {
        accessorKey: 'value',
        header: 'Value',
        cell: ({ row }) => (
          <span
            className="block max-w-[260px] truncate font-mono text-ink-secondary"
            title={row.original.value}
          >
            {row.original.value}
          </span>
        ),
      },
      {
        accessorKey: 'ttl',
        header: 'TTL',
        cell: ({ row }) => (
          <span className="font-mono text-ink-secondary tabular-nums">{row.original.ttl}s</span>
        ),
      },
      {
        accessorKey: 'enabled',
        header: 'Enabled',
        cell: ({ row }) => (
          <StatusPill tone={row.original.enabled ? 'ok' : 'neutral'} dot>
            {row.original.enabled ? 'Enabled' : 'Disabled'}
          </StatusPill>
        ),
      },
      {
        accessorKey: 'comment',
        header: 'Comment',
        cell: ({ row }) => (
          <span
            className="block max-w-[200px] truncate text-ink-secondary"
            title={row.original.comment || ''}
          >
            {row.original.comment || '—'}
          </span>
        ),
      },
      {
        id: 'actions',
        header: 'Actions',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1.5">
            <button
              type="button"
              onClick={() => openEditRecord(row.original)}
              className="btn-secondary px-2 py-1 text-[11px]"
            >
              <Edit2 className="h-3 w-3" />
              Edit
            </button>
            <button
              type="button"
              disabled={deleteRecordMutation.isPending}
              onClick={() => deleteRecordMutation.mutate(row.original.id)}
              aria-label={`Delete ${row.original.domain}`}
              className="btn-secondary px-2 py-1 text-[11px] text-danger hover:border-danger/40"
            >
              <Trash2 className="h-3 w-3" />
            </button>
          </div>
        ),
      },
    ],
    [openEditRecord, deleteRecordMutation],
  )

  const enabledBlocklistsCount = blocklists.filter((b) => b.enabled).length
  const globalPaused = pauses.some((p) => p.scope === 'global')
  const busyPause = setPauseMutation.isPending || clearPauseMutation.isPending
  const loadError =
    error ||
    (statsQuery.isError ? getErrorMessage(statsQuery.error, 'Failed to load DNS stats') : null) ||
    (configQuery.isError ? getErrorMessage(configQuery.error, 'Failed to load DNS config') : null)

  const currentUserRulesText = userRulesDraft ?? (config?.user_rules || []).join('\n')

  return (
    <div className="space-y-4">
      {loadError && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-danger/30 bg-danger/10 px-4 py-2.5 text-xs text-danger">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="rounded p-0.5 text-danger hover:bg-danger/15 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
      {toast && (
        <div className="flex items-center gap-2 rounded-lg border border-ok/30 bg-ok/10 px-4 py-2.5 text-xs text-ok">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{toast}</span>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
        <MetricTile
          label="Total Queries"
          value={(stats?.total_queries ?? 0).toLocaleString()}
          subtext={`${(stats?.cached_queries ?? 0).toLocaleString()} cached · ${(stats?.local_queries ?? 0).toLocaleString()} local`}
          tone="accent"
          icon={<Activity className="h-3.5 w-3.5" />}
        />
        <MetricTile
          label="Blocked"
          value={`${(stats?.blocked_pct ?? 0).toFixed(1)}%`}
          subtext={`${(stats?.blocked_queries ?? 0).toLocaleString()} blocked queries`}
          tone={(stats?.blocked_pct ?? 0) > 0 ? 'warn' : 'neutral'}
          icon={<ShieldAlert className="h-3.5 w-3.5" />}
        />
        <MetricTile
          label="Avg Latency"
          value={`${(stats?.avg_latency_ms ?? 0).toFixed(1)} ms`}
          subtext={
            stats?.error_queries
              ? `${stats.error_queries.toLocaleString()} resolver errors`
              : '0 resolver errors'
          }
          tone={(stats?.avg_latency_ms ?? 0) > 100 ? 'warn' : 'ok'}
          icon={<Gauge className="h-3.5 w-3.5" />}
        />
        <MetricTile
          label="Active Filter Rules"
          value={(stats?.filter_rules ?? 0).toLocaleString()}
          subtext={`${enabledBlocklistsCount}/${blocklists.length} lists · ${config?.user_rules?.length ?? 0} custom`}
          tone={config?.blocking_enabled === false ? 'warn' : 'ok'}
          icon={<Shield className="h-3.5 w-3.5" />}
          onClick={() => switchTab('blocklists')}
        />
        <MetricTile
          label="Active Pauses"
          value={pauses.length}
          subtext={
            globalPaused
              ? 'Global blocking paused'
              : pauses.length > 0
                ? `${pauses.length} scoped pause${pauses.length === 1 ? '' : 's'}`
                : 'Protection active'
          }
          tone={pauses.length > 0 ? 'warn' : 'ok'}
          icon={
            pauses.length > 0 ? (
              <ShieldOff className="h-3.5 w-3.5" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5" />
            )
          }
        />
      </div>

      {/* Quick Pause Control Strip */}
      <div className="card flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          {config?.blocking_enabled === false ? (
            <StatusPill tone="warn" dot>
              Blocking Disabled in Settings
            </StatusPill>
          ) : globalPaused ? (
            <StatusPill tone="warn" dot>
              Adblocking Paused Globally
            </StatusPill>
          ) : (
            <StatusPill tone="ok" dot>
              DNS Protection Active
            </StatusPill>
          )}

          {pauses.map((p) => (
            <span
              key={p.scope}
              className="inline-flex items-center gap-2 rounded-full border border-warn/30 bg-warn/10 px-2.5 py-0.5 text-[11px] text-warn"
            >
              <Clock className="h-3 w-3" />
              <span>
                <strong className="font-mono">{p.scope}</strong> until{' '}
                <span className="tabular-nums">
                  {new Date(p.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                </span>
              </span>
              <button
                type="button"
                disabled={busyPause}
                onClick={() => clearPauseMutation.mutate(p.scope)}
                className="inline-flex items-center gap-0.5 font-semibold underline decoration-warn/50 underline-offset-2 hover:text-ink cursor-pointer disabled:opacity-50"
              >
                Clear
              </button>
            </span>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[11px] font-medium text-ink-muted">Pause Global:</span>
          {(
            [
              ['5m', 300],
              ['15m', 900],
              ['1h', 3600],
            ] as const
          ).map(([label, seconds]) => (
            <button
              key={label}
              type="button"
              disabled={busyPause}
              onClick={() =>
                setPauseMutation.mutate({
                  scope: 'global',
                  duration_seconds: seconds,
                  reason: `Quick pause (${label}) from DNS view`,
                })
              }
              className="btn-secondary px-2.5 py-1 text-xs"
            >
              <Pause className="h-3 w-3 text-warn" />
              {label}
            </button>
          ))}
          {globalPaused && (
            <button
              type="button"
              disabled={busyPause}
              onClick={() => clearPauseMutation.mutate('global')}
              className="btn-primary px-2.5 py-1 text-xs"
            >
              <Play className="h-3 w-3" />
              Clear Pause
            </button>
          )}
        </div>
      </div>

      {/* Sub-Navigation */}
      <SegmentedTabs<DNSTab>
        value={activeTab}
        onChange={switchTab}
        tabs={[
          { id: 'overview', label: 'Overview', icon: <Activity className="h-3.5 w-3.5" /> },
          {
            id: 'queries',
            label: 'Query Log',
            count: mergedQueries.length,
            icon: <ListFilter className="h-3.5 w-3.5" />,
          },
          {
            id: 'blocklists',
            label: 'Blocklists & Rules',
            count: blocklists.length,
            icon: <Shield className="h-3.5 w-3.5" />,
          },
          {
            id: 'records',
            label: 'Local Records',
            count: records.length,
            icon: <Database className="h-3.5 w-3.5" />,
          },
          { id: 'settings', label: 'Settings', icon: <Settings className="h-3.5 w-3.5" /> },
        ]}
        rightSlot={
          <button
            type="button"
            onClick={() => {
              void queryClient.invalidateQueries({ queryKey: ['dns'] })
            }}
            className="btn-secondary px-2.5 py-1 text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${statsQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        }
      />

      {/* TAB: OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-4">
          {/* Query Rate Time-Series Chart */}
          <Panel
            title="DNS Query Throughput (Last 1h)"
            subtitle="Total queries per second vs. blocked queries per second"
          >
            <TimeSeriesChart
              series={qpsSeries}
              height={180}
              formatValue={(v) => `${v.toFixed(1)} q/s`}
              emptyText="Waiting for DNS QPS telemetry samples..."
            />
          </Panel>

          {/* Upstream Health Table + TLS Status Card */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Panel
              title="Upstream Resolvers"
              subtitle="Live probe health, EWMA latency, and success/error counters"
              className="lg:col-span-2"
              bodyClassName="p-0"
              action={
                config?.upstream_mode && (
                  <StatusPill tone="accent">
                    <span className="capitalize">{config.upstream_mode}</span>
                  </StatusPill>
                )
              }
            >
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-line bg-surface-subtle/60 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                      <th className="px-4 py-2.5">Upstream</th>
                      <th className="px-3.5 py-2.5">Protocol</th>
                      <th className="px-3.5 py-2.5">Status</th>
                      <th className="px-3.5 py-2.5 text-right">Latency</th>
                      <th className="px-3.5 py-2.5 text-right">OK / Err</th>
                      <th className="px-4 py-2.5 text-right">Checked</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {(stats?.upstreams ?? []).length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-4 py-8 text-center text-ink-muted">
                          No upstream health telemetry reported yet.
                        </td>
                      </tr>
                    ) : (
                      (stats?.upstreams ?? []).map((u) => (
                        <tr key={u.address} className="transition-colors hover:bg-surface-hover">
                          <td className="px-4 py-2.5">
                            <div className="max-w-[260px] truncate font-mono text-ink" title={u.address}>
                              {u.address}
                            </div>
                            {u.last_error && (
                              <div
                                className="mt-0.5 max-w-[260px] truncate text-[11px] text-danger"
                                title={u.last_error}
                              >
                                {u.last_error}
                              </div>
                            )}
                          </td>
                          <td className="px-3.5 py-2.5">
                            <span className="inline-flex items-center gap-1 rounded border border-line bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-ink-secondary">
                              <Globe className="h-3 w-3 text-accent" />
                              {u.protocol}
                            </span>
                          </td>
                          <td className="px-3.5 py-2.5">
                            <StatusPill tone={u.healthy ? 'ok' : 'danger'} dot>
                              {u.healthy ? 'Healthy' : 'Degraded'}
                            </StatusPill>
                          </td>
                          <td className="px-3.5 py-2.5 text-right font-mono text-ink-secondary tabular-nums">
                            {(u.avg_latency_ms ?? 0).toFixed(1)} ms
                          </td>
                          <td className="px-3.5 py-2.5 text-right font-mono tabular-nums">
                            <span className="text-ok">{u.successes.toLocaleString()}</span>
                            <span className="mx-1 text-ink-muted">/</span>
                            <span className={u.errors > 0 ? 'text-danger' : 'text-ink-muted'}>
                              {u.errors.toLocaleString()}
                            </span>
                          </td>
                          <td className="px-4 py-2.5 text-right text-[11px] text-ink-muted tabular-nums">
                            {timeAgo(u.last_checked)}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </Panel>

            {/* TLS Status Card */}
            <Panel
              title="LAN DoH / DoT & TLS Status"
              subtitle="Encrypted local resolver endpoints and certificate state"
              action={
                <button
                  type="button"
                  onClick={() => switchTab('settings')}
                  className="btn-secondary px-2 py-1 text-[11px]"
                >
                  Configure
                </button>
              }
            >
              <dl className="space-y-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-ink-muted">DoH Endpoint</dt>
                  <dd className="font-mono text-ink">
                    {config?.doh_enabled ? (
                      <StatusPill tone="ok" dot>
                        {config.doh_path || '/dns-query'}
                      </StatusPill>
                    ) : (
                      <StatusPill tone="neutral">Disabled</StatusPill>
                    )}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-ink-muted">DoT Listener</dt>
                  <dd className="font-mono text-ink">
                    {config?.dot_enabled ? (
                      <StatusPill tone="ok" dot>
                        Port {config.dot_port || 853}
                      </StatusPill>
                    ) : (
                      <StatusPill tone="neutral">Disabled</StatusPill>
                    )}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 border-t border-line pt-2.5">
                  <dt className="text-ink-muted">Cert Source</dt>
                  <dd className="inline-flex items-center gap-1.5 font-mono capitalize text-ink">
                    <Lock className="h-3 w-3 text-ok" />
                    {stats?.tls?.source || config?.tls?.mode || '—'}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-ink-muted">TLS Mode</dt>
                  <dd className="font-mono text-ink-secondary">
                    {stats?.tls?.mode || config?.tls?.mode || '—'}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-ink-muted">Subject</dt>
                  <dd
                    className="max-w-[190px] truncate font-mono text-ink"
                    title={stats?.tls?.subject || config?.tls?.server_name || ''}
                  >
                    {stats?.tls?.subject || config?.tls?.server_name || '—'}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-ink-muted">Loaded</dt>
                  <dd className="font-mono text-ink-secondary tabular-nums">
                    {timeAgo(stats?.tls?.loaded_at)}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-ink-muted">Expires</dt>
                  <dd className="font-mono text-ink-secondary tabular-nums">
                    {stats?.tls?.not_after && !stats.tls.not_after.startsWith('0001-')
                      ? new Date(stats.tls.not_after).toLocaleDateString()
                      : '—'}
                  </dd>
                </div>
                {stats?.tls?.last_error && (
                  <div className="rounded-lg border border-danger/30 bg-danger/10 p-2.5 text-[11px] text-danger">
                    {stats.tls.last_error}
                  </div>
                )}
              </dl>
            </Panel>
          </div>

          {/* Top Lists */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <RankedListPanel
              title="Top Domains"
              subtitle="Most queried hostnames"
              items={stats?.top_domains ?? []}
              emptyText="No domain statistics yet."
              barColorClass="bg-accent"
              renderAction={(item) => (
                <button
                  type="button"
                  onClick={() => {
                    setTestDomain(item.key)
                    testDomainMutation.mutate({ domain: item.key, qtype: testQType })
                  }}
                  title={`Test ${item.key}`}
                  className="rounded p-1 text-ink-muted transition hover:bg-surface-subtle hover:text-accent cursor-pointer"
                >
                  <FlaskConical className="h-3 w-3" />
                </button>
              )}
            />
            <RankedListPanel
              title="Top Blocked"
              subtitle="Most frequently filtered domains"
              items={stats?.top_blocked ?? []}
              emptyText="No blocked domains recorded yet."
              barColorClass="bg-danger"
              renderAction={(item) => (
                <button
                  type="button"
                  disabled={quickRuleMutation.isPending || !config}
                  onClick={() => quickRuleMutation.mutate({ domain: item.key, allow: true })}
                  title={`Allow ${item.key}`}
                  className="rounded p-1 text-ink-muted transition hover:bg-ok/10 hover:text-ok cursor-pointer disabled:opacity-50"
                >
                  <ShieldCheck className="h-3 w-3" />
                </button>
              )}
            />
            <RankedListPanel
              title="Top Clients"
              subtitle="Busiest DNS clients on the LAN"
              items={stats?.top_clients ?? []}
              emptyText="No client query statistics yet."
              barColorClass="bg-ok"
            />
          </div>

          {/* Interactive Test Domain Simulator */}
          <Panel
            title="Test Domain Simulator"
            subtitle="Simulate local zone lookup, blocklist/user-rule evaluation, and upstream resolution"
          >
            <form onSubmit={handleRunTest} className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
              <input
                required
                value={testDomain}
                onChange={(e) => setTestDomain(e.target.value)}
                placeholder="e.g. ads.google.com or jelly.lan"
                className="input-field font-mono sm:col-span-5"
              />
              <select
                value={testQType}
                onChange={(e) => setTestQType(e.target.value)}
                className="input-field sm:col-span-2"
              >
                {TEST_QTYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
              <input
                value={testClientIP}
                onChange={(e) => setTestClientIP(e.target.value)}
                placeholder="Client IP (optional)"
                className="input-field font-mono sm:col-span-3"
              />
              <button
                type="submit"
                disabled={testDomainMutation.isPending}
                className="btn-primary sm:col-span-2"
              >
                <FlaskConical className="h-3.5 w-3.5" />
                {testDomainMutation.isPending ? 'Testing...' : 'Test Domain'}
              </button>
            </form>

            {testResult && (
              <div className="mt-4 space-y-3 rounded-lg border border-line bg-canvas p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-mono text-sm font-semibold text-ink">
                    <span>{testResult.domain}</span>
                    <span className="text-xs font-normal text-ink-muted">({testResult.qtype})</span>
                    {testResult.client_ip && (
                      <span className="text-[11px] font-normal text-ink-muted">
                        from {testResult.client_ip}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusPill tone={actionTone(testResult.action)} dot>
                      <span className="uppercase">{testResult.action}</span>
                    </StatusPill>
                    <span className="rounded border border-line bg-surface px-2 py-0.5 font-mono text-[11px] text-ink-secondary">
                      {testResult.rcode}
                    </span>
                    <span className="font-mono text-xs text-ink-muted tabular-nums">
                      {(testResult.latency_ms ?? 0).toFixed(1)} ms
                    </span>
                  </div>
                </div>

                {(testResult.rule || testResult.upstream) && (
                  <div className="flex flex-wrap items-center gap-4 text-xs">
                    {testResult.rule && (
                      <div>
                        <span className="text-ink-muted">Matched Rule: </span>
                        <code className="rounded border border-line bg-surface px-1.5 py-0.5 font-mono text-ink">
                          {testResult.rule}
                        </code>
                        {testResult.source && (
                          <span className="ml-1.5 text-ink-muted">({testResult.source})</span>
                        )}
                      </div>
                    )}
                    {testResult.upstream && (
                      <div>
                        <span className="text-ink-muted">Upstream: </span>
                        <span className="font-mono text-ink">{testResult.upstream}</span>
                      </div>
                    )}
                  </div>
                )}

                <div>
                  <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                    Answers
                  </div>
                  {!testResult.answers || testResult.answers.length === 0 ? (
                    <p className="text-xs text-ink-muted">No answer records returned.</p>
                  ) : (
                    <ul className="space-y-1 font-mono text-xs text-ink">
                      {testResult.answers.map((ans, idx) => (
                        <li key={idx} className="rounded border border-line bg-surface px-2.5 py-1.5">
                          {ans}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB: QUERIES */}
      {activeTab === 'queries' && (
        <DataTable<DNSQueryEntry>
          data={displayedQueries}
          columns={queryColumns}
          pageSize={30}
          searchPlaceholder="Search domain, client IP, device, rule, upstream..."
          emptyText="No DNS queries match your filters."
          toolbarRight={
            <>
              <div className="flex items-center rounded-lg border border-line bg-surface p-0.5">
                {ACTION_FILTERS.map((act) => {
                  const active = actionFilter === act
                  return (
                    <button
                      key={act}
                      type="button"
                      onClick={() => setActionFilter(act)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize transition cursor-pointer ${
                        active
                          ? 'bg-accent text-white'
                          : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
                      }`}
                    >
                      {act}
                    </button>
                  )
                })}
              </div>

              <button
                type="button"
                onClick={toggleLiveStream}
                title={livePaused ? 'Resume live query stream' : 'Pause live query stream'}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition cursor-pointer ${
                  !livePaused
                    ? 'border-ok/30 bg-ok/10 text-ok hover:bg-ok/20'
                    : 'border-warn/30 bg-warn/10 text-warn hover:bg-warn/20'
                }`}
              >
                {!livePaused ? (
                  <>
                    <span className="h-2 w-2 animate-pulse rounded-full bg-ok" />
                    <Pause className="h-3 w-3" />
                    Live
                  </>
                ) : (
                  <>
                    <Play className="h-3 w-3" />
                    Paused
                    {pausedIncomingCount > 0 && (
                      <span className="tabular-nums">
                        (+{pausedIncomingCount > 99 ? '99+' : pausedIncomingCount})
                      </span>
                    )}
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => void queriesQuery.refetch()}
                className="btn-secondary px-2.5 py-1.5 text-xs"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${queriesQuery.isFetching ? 'animate-spin' : ''}`} />
                Sync
              </button>
            </>
          }
        />
      )}

      {/* TAB: BLOCKLISTS & USER RULES */}
      {activeTab === 'blocklists' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <Panel
            title="Blocklist Subscriptions"
            subtitle="Hosts files and AdGuard/AdBlock filter lists"
            className="xl:col-span-7"
            bodyClassName="p-0"
            action={
              <>
                <button
                  type="button"
                  disabled={refreshBlocklistsMutation.isPending}
                  onClick={() => refreshBlocklistsMutation.mutate()}
                  className="btn-secondary px-2.5 py-1.5 text-xs"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${refreshBlocklistsMutation.isPending ? 'animate-spin' : ''}`}
                  />
                  {refreshBlocklistsMutation.isPending ? 'Refreshing...' : 'Refresh All'}
                </button>
                <button
                  type="button"
                  onClick={openAddBlocklist}
                  className="btn-primary px-2.5 py-1.5 text-xs"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Blocklist
                </button>
              </>
            }
          >
            {blocklists.length === 0 ? (
              <div className="px-4 py-10 text-center text-xs text-ink-muted">
                No blocklists configured yet. Click &ldquo;Add Blocklist&rdquo; to subscribe to a filter list.
              </div>
            ) : (
              <div className="divide-y divide-line">
                {blocklists.map((bl) => (
                  <div
                    key={bl.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 transition-colors hover:bg-surface-hover"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-3">
                      <input
                        type="checkbox"
                        checked={bl.enabled}
                        disabled={saveBlocklistMutation.isPending}
                        onChange={() => handleToggleBlocklist(bl)}
                        aria-label={`Toggle ${bl.name}`}
                        className="mt-1 h-4 w-4 rounded border-line-strong accent-accent cursor-pointer"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[13px] font-semibold text-ink">{bl.name}</span>
                          <StatusPill tone={bl.enabled ? 'ok' : 'neutral'} dot>
                            {bl.enabled ? 'Active' : 'Disabled'}
                          </StatusPill>
                          <span className="rounded border border-line bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-ink-secondary tabular-nums">
                            {(bl.rule_count ?? 0).toLocaleString()} rules
                          </span>
                        </div>
                        <div
                          className="mt-0.5 truncate font-mono text-[11px] text-ink-secondary"
                          title={bl.url}
                        >
                          {bl.url}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-3 text-[11px] text-ink-muted tabular-nums">
                          <span>Updated: {timeAgo(bl.last_updated)}</span>
                          <span>Interval: every {bl.refresh_interval_hours || 24}h</span>
                        </div>
                        {bl.last_error && (
                          <div className="mt-1 text-[11px] text-danger">Sync error: {bl.last_error}</div>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => openEditBlocklist(bl)}
                        className="btn-secondary px-2 py-1 text-xs"
                      >
                        <Edit2 className="h-3 w-3" />
                        Edit
                      </button>
                      <button
                        type="button"
                        disabled={deleteBlocklistMutation.isPending}
                        onClick={() => deleteBlocklistMutation.mutate(bl.id)}
                        aria-label={`Delete ${bl.name}`}
                        className="btn-secondary px-2 py-1 text-xs text-danger hover:border-danger/40"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          {/* User Rules Editor */}
          <Panel
            title="Custom Filter Rules (User Rules)"
            subtitle="AdGuard filter syntax: ||block^, @@||allow^, $client='group-or-ip'"
            className="xl:col-span-5"
            action={
              config && (
                <StatusPill tone={config.blocking_enabled ? 'ok' : 'warn'} dot>
                  {config.blocking_enabled ? `Mode: ${config.blocking_mode}` : 'Blocking Off'}
                </StatusPill>
              )
            }
          >
            <div className="space-y-3">
              <textarea
                rows={14}
                value={currentUserRulesText}
                onChange={(e) => setUserRulesDraft(e.target.value)}
                placeholder={`||ads.example.com^\n@@||analytics.trusted.com^\n||tiktok.com^$client='kids'`}
                className="input-field font-mono text-xs leading-relaxed"
              />
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-ink-muted tabular-nums">
                  {splitLines(currentUserRulesText).length} rule
                  {splitLines(currentUserRulesText).length === 1 ? '' : 's'}
                  {userRulesDraft !== null ? ' · Unsaved changes' : ''}
                </span>
                <div className="flex items-center gap-2">
                  {userRulesDraft !== null && (
                    <button
                      type="button"
                      onClick={() => setUserRulesDraft(null)}
                      className="btn-secondary px-2.5 py-1.5 text-xs"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Reset
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={updateConfigMutation.isPending || !config}
                    onClick={handleSaveUserRules}
                    className="btn-primary px-3 py-1.5 text-xs"
                  >
                    <Save className="h-3.5 w-3.5" />
                    {updateConfigMutation.isPending ? 'Saving...' : 'Save User Rules'}
                  </button>
                </div>
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB: LOCAL RECORDS */}
      {activeTab === 'records' && (
        <DataTable<DNSRecord>
          data={records}
          columns={recordColumns}
          pageSize={25}
          searchPlaceholder="Search domain, type, value, comment..."
          emptyText="No custom local DNS records configured yet."
          toolbarRight={
            <button type="button" onClick={openAddRecord} className="btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              Add Record
            </button>
          }
        />
      )}

      {/* TAB: SETTINGS */}
      {activeTab === 'settings' && settingsForm && (
        <form onSubmit={handleSaveSettings} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Resolver & Listeners */}
            <Panel
              title="Resolver & Listeners"
              subtitle="Core DNS listener ports, bind interfaces, and query safety"
            >
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-5 text-xs">
                  <label className="inline-flex items-center gap-2 font-medium text-ink cursor-pointer">
                    <input
                      type="checkbox"
                      checked={settingsForm.enabled}
                      onChange={(e) => patchSettings({ enabled: e.target.checked })}
                      className="h-4 w-4 rounded border-line-strong accent-accent"
                    />
                    DNS Resolver Enabled
                  </label>
                  <label className="inline-flex items-center gap-2 font-medium text-ink cursor-pointer">
                    <input
                      type="checkbox"
                      checked={settingsForm.refuse_any}
                      onChange={(e) => patchSettings({ refuse_any: e.target.checked })}
                      className="h-4 w-4 rounded border-line-strong accent-accent"
                    />
                    Refuse ANY Queries
                  </label>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">UDP/TCP Port</label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={settingsForm.port}
                      onChange={(e) => patchSettings({ port: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label className="mb-1 block text-xs text-ink-secondary">
                      Listen Addresses (comma-separated)
                    </label>
                    <input
                      value={settingsForm.listenAddressesText}
                      onChange={(e) => patchSettings({ listenAddressesText: e.target.value })}
                      placeholder="0.0.0.0, ::"
                      className="input-field font-mono"
                    />
                  </div>
                </div>
              </div>
            </Panel>

            {/* Blocking & Query Log */}
            <Panel
              title="Blocking & Query Logging"
              subtitle="Filter response mode, blocked TTL, and log exclusions"
            >
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-5 text-xs">
                  <label className="inline-flex items-center gap-2 font-medium text-ink cursor-pointer">
                    <input
                      type="checkbox"
                      checked={settingsForm.blocking_enabled}
                      onChange={(e) => patchSettings({ blocking_enabled: e.target.checked })}
                      className="h-4 w-4 rounded border-line-strong accent-accent"
                    />
                    Blocking Enabled
                  </label>
                  <label className="inline-flex items-center gap-2 font-medium text-ink cursor-pointer">
                    <input
                      type="checkbox"
                      checked={settingsForm.query_log_enabled}
                      onChange={(e) => patchSettings({ query_log_enabled: e.target.checked })}
                      className="h-4 w-4 rounded border-line-strong accent-accent"
                    />
                    Query Log Enabled
                  </label>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">Blocking Mode</label>
                    <select
                      value={settingsForm.blocking_mode}
                      onChange={(e) => patchSettings({ blocking_mode: e.target.value })}
                      className="input-field"
                    >
                      <option value="nxdomain">NXDOMAIN</option>
                      <option value="null-ip">Null IP (0.0.0.0 / ::)</option>
                      <option value="refused">REFUSED</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">
                      Blocked Response TTL (sec)
                    </label>
                    <input
                      type="number"
                      min={0}
                      value={settingsForm.blocked_ttl}
                      onChange={(e) => patchSettings({ blocked_ttl: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-xs text-ink-secondary">
                    Ignored Query Log Domains (one per line or comma-separated)
                  </label>
                  <textarea
                    rows={2}
                    value={settingsForm.queryLogIgnoredText}
                    onChange={(e) => patchSettings({ queryLogIgnoredText: e.target.value })}
                    placeholder="in-addr.arpa, ip6.arpa"
                    className="input-field font-mono text-xs"
                  />
                </div>
              </div>
            </Panel>

            {/* Encrypted DNS (DoH/DoT) & TLS */}
            <Panel
              title="LAN DoH / DoT & TLS Certificate"
              subtitle="Encrypted DNS transport listeners and certificate provisioning"
              className="lg:col-span-2"
            >
              <div className="space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
                  <div className="flex flex-col justify-center gap-2 rounded-lg border border-line bg-canvas px-3 py-2 text-xs">
                    <label className="inline-flex items-center gap-2 font-medium text-ink cursor-pointer">
                      <input
                        type="checkbox"
                        checked={settingsForm.doh_enabled}
                        onChange={(e) => patchSettings({ doh_enabled: e.target.checked })}
                        className="h-4 w-4 rounded border-line-strong accent-accent"
                      />
                      LAN DoH Enabled
                    </label>
                    <label className="inline-flex items-center gap-2 font-medium text-ink cursor-pointer">
                      <input
                        type="checkbox"
                        checked={settingsForm.dot_enabled}
                        onChange={(e) => patchSettings({ dot_enabled: e.target.checked })}
                        className="h-4 w-4 rounded border-line-strong accent-accent"
                      />
                      LAN DoT Enabled
                    </label>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">DoH Path</label>
                    <input
                      value={settingsForm.doh_path}
                      onChange={(e) => patchSettings({ doh_path: e.target.value })}
                      placeholder="/dns-query"
                      className="input-field font-mono"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">DoT Port</label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={settingsForm.dot_port}
                      onChange={(e) => patchSettings({ dot_port: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">TLS Mode</label>
                    <select
                      value={settingsForm.tlsMode}
                      onChange={(e) => patchSettings({ tlsMode: e.target.value as TLSMode })}
                      className="input-field"
                    >
                      <option value="self-signed">Self-Signed</option>
                      <option value="file">Cert File (Hot-Reload)</option>
                      <option value="acme">Built-in ACME</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-xs text-ink-secondary">
                    TLS Server Name (SNI / Hostname)
                  </label>
                  <input
                    value={settingsForm.tlsServerName}
                    onChange={(e) => patchSettings({ tlsServerName: e.target.value })}
                    placeholder="dns.home.arpa"
                    className="input-field font-mono sm:max-w-md"
                  />
                </div>

                {settingsForm.tlsMode === 'file' && (
                  <div className="grid grid-cols-1 gap-3 rounded-lg border border-line bg-canvas p-3.5 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs text-ink-secondary">Certificate File Path</label>
                      <input
                        value={settingsForm.tlsCertFile}
                        onChange={(e) => patchSettings({ tlsCertFile: e.target.value })}
                        placeholder="/var/lib/caddy/.../fullchain.pem"
                        className="input-field font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs text-ink-secondary">Private Key File Path</label>
                      <input
                        value={settingsForm.tlsKeyFile}
                        onChange={(e) => patchSettings({ tlsKeyFile: e.target.value })}
                        placeholder="/var/lib/caddy/.../privkey.pem"
                        className="input-field font-mono text-xs"
                      />
                    </div>
                  </div>
                )}

                {settingsForm.tlsMode === 'acme' && (
                  <div className="space-y-3 rounded-lg border border-accent/25 bg-accent-soft p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h4 className="text-xs font-semibold text-ink">
                          ACME Automatic Certificate Settings
                        </h4>
                        <p className="text-[11px] text-ink-secondary">
                          Provision LAN DoH/DoT certificates automatically via HTTP-01 or DNS-01
                        </p>
                      </div>
                      <StatusPill tone="accent">
                        <span className="font-mono uppercase">
                          {settingsForm.tlsAcmeChallenge || 'http-01'}
                        </span>
                      </StatusPill>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">ACME Challenge</label>
                        <select
                          value={settingsForm.tlsAcmeChallenge}
                          onChange={(e) => patchSettings({ tlsAcmeChallenge: e.target.value })}
                          className="input-field"
                        >
                          <option value="http-01">HTTP-01 (Port 80 reachable)</option>
                          <option value="dns-01">DNS-01 (Cloudflare / Exec Hook)</option>
                        </select>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">
                          ACME DNS Provider (for dns-01)
                        </label>
                        <input
                          value={settingsForm.tlsAcmeDnsProvider}
                          onChange={(e) => patchSettings({ tlsAcmeDnsProvider: e.target.value })}
                          placeholder="cloudflare or exec:/usr/local/bin/acme-dns-hook"
                          className="input-field font-mono text-xs"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">
                          ACME Domains (comma-separated)
                        </label>
                        <input
                          value={settingsForm.tlsAcmeDomainsText}
                          onChange={(e) => patchSettings({ tlsAcmeDomainsText: e.target.value })}
                          placeholder="dns.example.com, shepherd.example.com"
                          className="input-field font-mono text-xs"
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">ACME Contact Email</label>
                        <input
                          type="email"
                          value={settingsForm.tlsAcmeEmail}
                          onChange={(e) => patchSettings({ tlsAcmeEmail: e.target.value })}
                          placeholder="admin@example.com"
                          className="input-field text-xs"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="mb-1 block text-xs text-ink-secondary">
                        ACME Directory URL (blank = Let&apos;s Encrypt production)
                      </label>
                      <input
                        value={settingsForm.tlsAcmeDirectoryUrl}
                        onChange={(e) => patchSettings({ tlsAcmeDirectoryUrl: e.target.value })}
                        placeholder="https://acme-v02.api.letsencrypt.org/directory"
                        className="input-field font-mono text-xs"
                      />
                    </div>
                  </div>
                )}
              </div>
            </Panel>

            {/* Upstreams & Bootstrap */}
            <Panel
              title="Upstreams & Bootstrap DNS"
              subtitle="Primary/fallback recursive resolvers (DoH, DoT, DoQ, sdns://, or IP)"
            >
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">Upstream Strategy</label>
                    <select
                      value={settingsForm.upstream_mode}
                      onChange={(e) => patchSettings({ upstream_mode: e.target.value })}
                      className="input-field"
                    >
                      <option value="parallel">Parallel (Fastest Wins)</option>
                      <option value="fastest">Fastest (EWMA)</option>
                      <option value="round-robin">Round-Robin</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">Upstream Timeout (ms)</label>
                    <input
                      type="number"
                      min={250}
                      value={settingsForm.upstream_timeout_ms}
                      onChange={(e) => patchSettings({ upstream_timeout_ms: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">
                      Primary Upstreams (one per line)
                    </label>
                    <textarea
                      rows={4}
                      value={settingsForm.upstreamsText}
                      onChange={(e) => patchSettings({ upstreamsText: e.target.value })}
                      placeholder={`https://1.1.1.1/dns-query\ntls://9.9.9.9`}
                      className="input-field font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">
                      Fallback Upstreams (one per line)
                    </label>
                    <textarea
                      rows={4}
                      value={settingsForm.fallbacksText}
                      onChange={(e) => patchSettings({ fallbacksText: e.target.value })}
                      placeholder="1.0.0.1"
                      className="input-field font-mono text-xs"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-xs text-ink-secondary">
                    Bootstrap DNS (comma-separated)
                  </label>
                  <input
                    value={settingsForm.bootstrapText}
                    onChange={(e) => patchSettings({ bootstrapText: e.target.value })}
                    placeholder="1.1.1.1, 8.8.8.8"
                    className="input-field font-mono text-xs"
                  />
                </div>
              </div>
            </Panel>

            {/* Cache & Rate Limiting */}
            <Panel
              title="Cache & Rate Limiting"
              subtitle="In-memory DNS response cache bounds and per-client QPS limit"
            >
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">Cache Size (entries)</label>
                    <input
                      type="number"
                      min={0}
                      value={settingsForm.cache_size}
                      onChange={(e) => patchSettings({ cache_size: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">
                      Rate Limit (QPS/client, 0 = off)
                    </label>
                    <input
                      type="number"
                      min={0}
                      value={settingsForm.rate_limit_per_sec}
                      onChange={(e) => patchSettings({ rate_limit_per_sec: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">Cache Min TTL (sec)</label>
                    <input
                      type="number"
                      min={0}
                      value={settingsForm.cache_min_ttl}
                      onChange={(e) => patchSettings({ cache_min_ttl: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">Cache Max TTL (sec)</label>
                    <input
                      type="number"
                      min={0}
                      value={settingsForm.cache_max_ttl}
                      onChange={(e) => patchSettings({ cache_max_ttl: Number(e.target.value) })}
                      className="input-field font-mono tabular-nums"
                    />
                  </div>
                </div>

                <label className="inline-flex items-center gap-2 pt-1 text-xs font-medium text-ink cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settingsForm.cache_optimistic}
                    onChange={(e) => patchSettings({ cache_optimistic: e.target.checked })}
                    className="h-4 w-4 rounded border-line-strong accent-accent"
                  />
                  Optimistic Caching (serve stale entry immediately while refreshing in background)
                </label>
              </div>
            </Panel>
          </div>

          <div className="flex items-center justify-end gap-2">
            {settingsDraft !== null && (
              <button type="button" onClick={() => setSettingsDraft(null)} className="btn-secondary text-xs">
                <RotateCcw className="h-3.5 w-3.5" />
                Discard Changes
              </button>
            )}
            <button type="submit" disabled={updateConfigMutation.isPending} className="btn-primary text-xs">
              <Save className="h-3.5 w-3.5" />
              {updateConfigMutation.isPending ? 'Saving...' : 'Save DNS Settings'}
            </button>
          </div>
        </form>
      )}

      {/* Modal: Add / Edit Blocklist */}
      <ModalDialog
        open={blocklistModalOpen}
        onClose={closeBlocklistModal}
        error={error}
        title={editingBlocklistId ? 'Edit Blocklist' : 'Add Blocklist'}
        subtitle="Subscribe to a remote Hosts or AdGuard/AdBlock filter list"
      >
        <form onSubmit={handleSaveBlocklist} className="space-y-3.5">
          <div>
            <label className="mb-1 block text-xs text-ink-secondary">Name</label>
            <input
              required
              autoFocus
              value={blocklistForm.name}
              onChange={(e) => setBlocklistForm({ ...blocklistForm, name: e.target.value })}
              placeholder="e.g. OISD Big"
              className="input-field"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-ink-secondary">URL</label>
            <input
              required
              type="url"
              value={blocklistForm.url}
              onChange={(e) => setBlocklistForm({ ...blocklistForm, url: e.target.value })}
              placeholder="https://big.oisd.nl/"
              className="input-field font-mono text-xs"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs text-ink-secondary">Refresh Interval (hours)</label>
              <input
                type="number"
                min={1}
                value={blocklistForm.refresh_interval_hours}
                onChange={(e) =>
                  setBlocklistForm({ ...blocklistForm, refresh_interval_hours: Number(e.target.value) })
                }
                className="input-field font-mono tabular-nums"
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="inline-flex items-center gap-2 text-xs font-medium text-ink cursor-pointer">
                <input
                  type="checkbox"
                  checked={blocklistForm.enabled}
                  onChange={(e) => setBlocklistForm({ ...blocklistForm, enabled: e.target.checked })}
                  className="h-4 w-4 rounded border-line-strong accent-accent"
                />
                Enabled
              </label>
            </div>
          </div>

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <button type="button" onClick={closeBlocklistModal} className="btn-secondary text-xs">
              Cancel
            </button>
            <button type="submit" disabled={saveBlocklistMutation.isPending} className="btn-primary text-xs">
              <Save className="h-3.5 w-3.5" />
              {saveBlocklistMutation.isPending
                ? 'Saving...'
                : editingBlocklistId
                  ? 'Save Blocklist'
                  : 'Add Blocklist'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Modal: Add / Edit Custom DNS Record */}
      <ModalDialog
        open={recordModalOpen}
        onClose={closeRecordModal}
        error={error}
        title={editingRecordId ? 'Edit Local DNS Record' : 'Add Local DNS Record'}
        subtitle="Authoritative LAN override (supports wildcards like *.lab.lan)"
      >
        <form onSubmit={handleSaveRecord} className="space-y-3.5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-ink-secondary">Domain</label>
              <input
                required
                autoFocus
                value={recordForm.domain}
                onChange={(e) => setRecordForm({ ...recordForm, domain: e.target.value })}
                placeholder="*.svc.lan"
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-ink-secondary">Record Type</label>
              <select
                value={recordForm.type}
                onChange={(e) => setRecordForm({ ...recordForm, type: e.target.value })}
                className="input-field font-mono"
              >
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-ink-secondary">Value</label>
            <input
              required
              value={recordForm.value}
              onChange={(e) => setRecordForm({ ...recordForm, value: e.target.value })}
              placeholder="192.168.1.10"
              className="input-field font-mono"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs text-ink-secondary">TTL (seconds)</label>
              <input
                type="number"
                min={0}
                value={recordForm.ttl}
                onChange={(e) => setRecordForm({ ...recordForm, ttl: Number(e.target.value) })}
                className="input-field font-mono tabular-nums"
              />
            </div>
            <div className="flex items-end pb-2">
              <label className="inline-flex items-center gap-2 text-xs font-medium text-ink cursor-pointer">
                <input
                  type="checkbox"
                  checked={recordForm.enabled}
                  onChange={(e) => setRecordForm({ ...recordForm, enabled: e.target.checked })}
                  className="h-4 w-4 rounded border-line-strong accent-accent"
                />
                Enabled
              </label>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-ink-secondary">Comment (optional)</label>
            <input
              value={recordForm.comment}
              onChange={(e) => setRecordForm({ ...recordForm, comment: e.target.value })}
              placeholder="Internal reverse proxy"
              className="input-field"
            />
          </div>

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <button type="button" onClick={closeRecordModal} className="btn-secondary text-xs">
              Cancel
            </button>
            <button type="submit" disabled={saveRecordMutation.isPending} className="btn-primary text-xs">
              <Save className="h-3.5 w-3.5" />
              {saveRecordMutation.isPending ? 'Saving...' : editingRecordId ? 'Save Record' : 'Create Record'}
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  )
}
