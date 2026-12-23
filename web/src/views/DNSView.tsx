import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  Ban,
  CheckCircle2,
  FlaskConical,
  Globe,
  ListFilter,
  Lock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Save,
  Search,
  Shield,
  ShieldCheck,
  Trash2,
  UserCheck,
} from 'lucide-react'
import { BlocklistStatus, DNSQueryEntry, DNSRecord, WSEvent, apiFetch, timeAgo } from '../api'

interface DNSViewProps {
  refreshTick: number
  lastEvent?: WSEvent | null
}

interface UpstreamHealth {
  address: string
  protocol: string
  healthy: boolean
  avg_latency_ms: number
  successes: number
  errors: number
  last_error?: string
  last_checked?: string
}

interface TLSStatus {
  mode: string
  source: string
  subject?: string
  not_after?: string
  loaded_at?: string
  last_error?: string
}

interface DNSStats {
  total_queries?: number
  blocked_queries?: number
  cached_queries?: number
  local_queries?: number
  blocked_pct?: number
  avg_latency_ms?: number
  filter_rules?: number
  upstreams?: UpstreamHealth[]
  tls?: TLSStatus
}

interface DNSConfig {
  enabled: boolean
  listen_addresses: string[]
  port: number
  doh_enabled: boolean
  doh_path: string
  dot_enabled: boolean
  dot_port: number
  tls: {
    mode: string
    server_name?: string
    cert_file?: string
    key_file?: string
    acme_domains: string[]
    acme_email?: string
    acme_challenge?: string
    acme_dns_provider?: string
    acme_directory_url?: string
  }
  upstream_mode: string
  upstreams: string[]
  fallback_upstreams: string[]
  bootstrap_dns: string[]
  upstream_timeout_ms: number
  cache_size: number
  cache_min_ttl: number
  cache_max_ttl: number
  cache_optimistic: boolean
  rate_limit_per_sec: number
  refuse_any: boolean
  blocking_enabled: boolean
  blocking_mode: string
  blocked_ttl: number
  blocklists: BlocklistStatus[]
  user_rules: string[]
  custom_records: DNSRecord[]
  query_log_enabled: boolean
  query_log_ignored: string[]
}

interface DNSTestResult {
  domain: string
  qtype: string
  client_ip: string
  action: string
  rule?: string
  source?: string
  rcode: string
  answers?: string[]
  upstream?: string
  latency_ms: number
}

type DNSTab = 'queries' | 'blocklists' | 'rules' | 'upstreams' | 'test'

export function DNSView({ refreshTick, lastEvent }: DNSViewProps) {
  const [subTab, setSubTab] = useState<DNSTab>('queries')
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const [stats, setStats] = useState<DNSStats | null>(null)
  const [config, setConfig] = useState<DNSConfig | null>(null)
  const [blocklists, setBlocklists] = useState<BlocklistStatus[]>([])
  const [records, setRecords] = useState<DNSRecord[]>([])
  const [queries, setQueries] = useState<DNSQueryEntry[]>([])

  // Query log filters & live stream controls
  const [qDomain, setQDomain] = useState('')
  const [qClient, setQClient] = useState('')
  const [qAction, setQAction] = useState('')
  const [loadingLogs, setLoadingLogs] = useState(false)
  const [liveStream, setLiveStream] = useState(true)
  const [pausedEvents, setPausedEvents] = useState(0)
  const synthIdRef = useRef(-1)

  // Blocklist form
  const [refreshingLists, setRefreshingLists] = useState(false)
  const [newList, setNewList] = useState({ name: '', url: '', refresh_interval_hours: 24 })

  // User rules & record form
  const [userRulesText, setUserRulesText] = useState('')
  const [savingConfig, setSavingConfig] = useState(false)
  const [newRec, setNewRec] = useState({ domain: '', type: 'A', value: '', ttl: 300, comment: '' })

  // Upstreams & TLS form
  const [upstreamsText, setUpstreamsText] = useState('')
  const [fallbacksText, setFallbacksText] = useState('')
  const [bootstrapText, setBootstrapText] = useState('')
  const [acmeDomainsText, setAcmeDomainsText] = useState('')

  // Test Domain widget
  const [testDomain, setTestDomain] = useState('')
  const [testQType, setTestQType] = useState('A')
  const [testClientIP, setTestClientIP] = useState('')
  const [testResult, setTestResult] = useState<DNSTestResult | null>(null)
  const [testing, setTesting] = useState(false)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3500)
  }

  const loadMeta = useCallback(async () => {
    try {
      const [st, cfg, bl, recs] = await Promise.all([
        apiFetch<DNSStats>('/api/v1/dns/stats'),
        apiFetch<DNSConfig>('/api/v1/dns/config'),
        apiFetch<BlocklistStatus[]>('/api/v1/dns/blocklists'),
        apiFetch<DNSRecord[]>('/api/v1/dns/records'),
      ])
      setStats(st || null)
      if (cfg) {
        setConfig(cfg)
        setUserRulesText((cfg.user_rules || []).join('\n'))
        setUpstreamsText((cfg.upstreams || []).join('\n'))
        setFallbacksText((cfg.fallback_upstreams || []).join('\n'))
        setBootstrapText((cfg.bootstrap_dns || []).join('\n'))
        setAcmeDomainsText((cfg.tls?.acme_domains || []).join(', '))
      }
      setBlocklists(Array.isArray(bl) ? bl : [])
      setRecords(Array.isArray(recs) ? recs : [])
      setError(null)
    } catch (e: any) {
      setError(e?.message || 'Failed to load DNS configuration')
    }
  }, [])

  const loadQueryLog = useCallback(async () => {
    setLoadingLogs(true)
    try {
      const params = new URLSearchParams({ limit: '150' })
      if (qDomain.trim()) params.set('domain', qDomain.trim())
      if (qClient.trim()) params.set('client_ip', qClient.trim())
      if (qAction) params.set('action', qAction)
      const list = await apiFetch<DNSQueryEntry[]>(`/api/v1/dns/queries?${params.toString()}`)
      setQueries(Array.isArray(list) ? list : [])
    } catch (e: any) {
      setError(e?.message || 'Failed to load DNS query log')
    } finally {
      setLoadingLogs(false)
    }
  }, [qDomain, qClient, qAction])

  useEffect(() => {
    loadMeta()
  }, [loadMeta, refreshTick])

  useEffect(() => {
    loadQueryLog()
  }, [loadQueryLog])

  // Stream live dns.query WebSocket events directly into the Query Log
  useEffect(() => {
    if (!lastEvent || lastEvent.type !== 'dns.query' || !lastEvent.payload) return
    const raw = lastEvent.payload as Partial<DNSQueryEntry>
    if (!raw.domain) return

    // Keep header counters fresh even when query table is paused
    setStats((prev) => {
      if (!prev) return prev
      const total = (prev.total_queries ?? 0) + 1
      const blocked = (prev.blocked_queries ?? 0) + (raw.action === 'blocked' ? 1 : 0)
      return {
        ...prev,
        total_queries: total,
        blocked_queries: blocked,
        blocked_pct: total > 0 ? (blocked / total) * 100 : 0,
      }
    })

    if (!liveStream) {
      setPausedEvents((c) => c + 1)
      return
    }

    const domFilter = qDomain.trim().toLowerCase()
    const cliFilter = qClient.trim().toLowerCase()
    if (domFilter && !raw.domain.toLowerCase().includes(domFilter)) return
    if (
      cliFilter &&
      !(raw.client_ip || '').toLowerCase().includes(cliFilter) &&
      !(raw.device_name || '').toLowerCase().includes(cliFilter)
    ) {
      return
    }
    if (qAction && raw.action !== qAction) return

    const entry: DNSQueryEntry = {
      id: typeof raw.id === 'number' && raw.id !== 0 ? raw.id : synthIdRef.current--,
      timestamp: raw.timestamp || lastEvent.timestamp || new Date().toISOString(),
      client_ip: raw.client_ip || '',
      device_id: raw.device_id,
      device_name: raw.device_name,
      domain: raw.domain,
      qtype: raw.qtype || 'A',
      protocol: raw.protocol || 'udp',
      action: raw.action || 'allowed',
      rule: raw.rule,
      upstream: raw.upstream,
      rcode: raw.rcode || 'NOERROR',
      answer: raw.answer,
      duration_ms: raw.duration_ms ?? 0,
    }

    setQueries((prev) => {
      if (entry.id > 0 && prev.some((x) => x.id === entry.id)) return prev
      return [entry, ...prev].slice(0, 200)
    })
  }, [lastEvent, liveStream, qDomain, qClient, qAction])

  const quickToggleRule = async (domain: string, allow: boolean, clientScope?: string) => {
    if (!config) return
    const clean = domain.replace(/\.$/, '').toLowerCase()
    const safeClient = clientScope ? clientScope.replace(/'/g, '').trim() : ''
    const suffix = safeClient ? `$client='${safeClient}'` : ''
    const rule = allow ? `@@||${clean}^${suffix}` : `||${clean}^${suffix}`
    const existing = config.user_rules || []
    if (existing.includes(rule)) {
      showToast(`Rule already present: ${rule}`)
      return
    }
    try {
      const updated: DNSConfig = { ...config, user_rules: [...existing, rule] }
      await apiFetch('/api/v1/dns/config', { method: 'PUT', body: JSON.stringify(updated) })
      setConfig(updated)
      setUserRulesText(updated.user_rules.join('\n'))
      showToast(
        `Added ${safeClient ? `client-scoped (${safeClient}) ` : 'global '}${allow ? 'allow' : 'block'} rule: ${rule}`,
      )
    } catch (e: any) {
      setError(e?.message || 'Failed to update rule')
    }
  }

  const toggleBlocklist = async (bl: BlocklistStatus) => {
    try {
      await apiFetch(`/api/v1/dns/blocklists/${encodeURIComponent(bl.id)}`, {
        method: 'PUT',
        body: JSON.stringify({
          id: bl.id,
          name: bl.name,
          url: bl.url,
          enabled: !bl.enabled,
          refresh_interval_hours: bl.refresh_interval_hours || 24,
        }),
      })
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to update blocklist')
    }
  }

  const addBlocklist = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newList.name.trim() || !newList.url.trim()) return
    try {
      await apiFetch('/api/v1/dns/blocklists', {
        method: 'POST',
        body: JSON.stringify({
          name: newList.name.trim(),
          url: newList.url.trim(),
          enabled: true,
          refresh_interval_hours: Number(newList.refresh_interval_hours) || 24,
        }),
      })
      setNewList({ name: '', url: '', refresh_interval_hours: 24 })
      showToast('Blocklist added')
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to add blocklist')
    }
  }

  const deleteBlocklist = async (id: string) => {
    try {
      await apiFetch(`/api/v1/dns/blocklists/${encodeURIComponent(id)}`, { method: 'DELETE' })
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to delete blocklist')
    }
  }

  const refreshAllBlocklists = async () => {
    setRefreshingLists(true)
    setError(null)
    try {
      const updated = await apiFetch<BlocklistStatus[]>('/api/v1/dns/blocklists/refresh', { method: 'POST' })
      if (Array.isArray(updated)) setBlocklists(updated)
      showToast('Blocklists refreshed')
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to refresh blocklists')
    } finally {
      setRefreshingLists(false)
    }
  }

  const saveUserRules = async () => {
    if (!config) return
    setSavingConfig(true)
    try {
      const updated: DNSConfig = {
        ...config,
        user_rules: userRulesText
          .split('\n')
          .map((l) => l.trim())
          .filter(Boolean),
      }
      await apiFetch('/api/v1/dns/config', { method: 'PUT', body: JSON.stringify(updated) })
      setConfig(updated)
      showToast('User rules & blocking settings saved')
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to save user rules')
    } finally {
      setSavingConfig(false)
    }
  }

  const addRecord = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newRec.domain.trim() || !newRec.value.trim()) return
    try {
      await apiFetch('/api/v1/dns/records', {
        method: 'POST',
        body: JSON.stringify({
          domain: newRec.domain.trim(),
          type: newRec.type,
          value: newRec.value.trim(),
          ttl: Number(newRec.ttl) || 300,
          enabled: true,
          comment: newRec.comment.trim(),
        }),
      })
      setNewRec({ domain: '', type: 'A', value: '', ttl: 300, comment: '' })
      showToast('DNS record created')
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to create record')
    }
  }

  const deleteRecord = async (id: string) => {
    try {
      await apiFetch(`/api/v1/dns/records/${encodeURIComponent(id)}`, { method: 'DELETE' })
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to delete record')
    }
  }

  const saveUpstreamsAndTLS = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!config) return
    setSavingConfig(true)
    try {
      const parsedAcmeDomains = acmeDomainsText
        .split(/[,\n]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      const updated: DNSConfig = {
        ...config,
        tls: {
          ...(config.tls || { mode: 'self-signed', acme_domains: [] }),
          acme_domains: parsedAcmeDomains,
        },
        upstreams: upstreamsText
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        fallback_upstreams: fallbacksText
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        bootstrap_dns: bootstrapText
          .split(/[,\n]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      }
      await apiFetch('/api/v1/dns/config', { method: 'PUT', body: JSON.stringify(updated) })
      setConfig(updated)
      showToast('Upstreams & LAN TLS configuration saved')
      await loadMeta()
    } catch (e: any) {
      setError(e?.message || 'Failed to save DNS upstreams')
    } finally {
      setSavingConfig(false)
    }
  }

  const runDomainTest = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!testDomain.trim()) return
    setTesting(true)
    setError(null)
    try {
      const res = await apiFetch<DNSTestResult>('/api/v1/dns/test', {
        method: 'POST',
        body: JSON.stringify({
          domain: testDomain.trim(),
          qtype: testQType,
          client_ip: testClientIP.trim(),
        }),
      })
      setTestResult(res)
    } catch (e: any) {
      setError(e?.message || 'DNS test failed')
    } finally {
      setTesting(false)
    }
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
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-400">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {toast}
        </div>
      )}

      {/* Summary & Sub-Tabs */}
      <div className="card p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
          {(
            [
              ['queries', 'Query Log', ListFilter],
              ['blocklists', 'Blocklists', Shield],
              ['rules', 'User Rules & Records', ShieldCheck],
              ['upstreams', 'Upstreams & LAN TLS', Lock],
              ['test', 'Test Domain', FlaskConical],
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

        <div className="flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
          <span>
            Queries: <strong className="text-slate-900 dark:text-slate-100">{(stats?.total_queries ?? 0).toLocaleString()}</strong>
          </span>
          <span>
            Blocked: <strong className="text-rose-400">{(stats?.blocked_pct ?? 0).toFixed(1)}%</strong>
          </span>
          <span>
            Rules: <strong className="text-blue-400">{(stats?.filter_rules ?? 0).toLocaleString()}</strong>
          </span>
        </div>
      </div>

      {/* TAB 1: Query Log */}
      {subTab === 'queries' && (
        <div className="space-y-3">
          <div className="card p-3.5 flex flex-wrap items-center gap-2.5">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                value={qDomain}
                onChange={(e) => setQDomain(e.target.value)}
                placeholder="Filter by domain..."
                className="input-field pl-9"
              />
            </div>
            <input
              value={qClient}
              onChange={(e) => setQClient(e.target.value)}
              placeholder="Client IP..."
              className="input-field w-40 font-mono"
            />
            <select value={qAction} onChange={(e) => setQAction(e.target.value)} className="input-field w-36">
              <option value="">All Actions</option>
              <option value="allowed">Allowed</option>
              <option value="blocked">Blocked</option>
              <option value="local">Local Zone</option>
              <option value="cached">Cached</option>
              <option value="error">Error</option>
            </select>
            <button
              onClick={() => {
                if (!liveStream) {
                  setLiveStream(true)
                  setPausedEvents(0)
                  loadQueryLog()
                } else {
                  setLiveStream(false)
                }
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                liveStream
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-500 hover:bg-emerald-500/20'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-400 hover:bg-amber-500/20'
              }`}
              title={liveStream ? 'Pause live WebSocket query stream' : 'Resume live WebSocket query stream'}
            >
              {liveStream ? (
                <>
                  <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
                  <Pause className="h-3 w-3" />
                  Live
                </>
              ) : (
                <>
                  <Play className="h-3 w-3" />
                  Paused{pausedEvents > 0 ? ` (+${pausedEvents > 99 ? '99+' : pausedEvents})` : ''}
                </>
              )}
            </button>
            <button onClick={loadQueryLog} className="btn-secondary text-xs">
              <RefreshCw className={`h-3.5 w-3.5 ${loadingLogs ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>

          <div className="card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50/80 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Time</th>
                    <th className="px-4 py-2.5">Client</th>
                    <th className="px-4 py-2.5">Domain</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Answer / Rule</th>
                    <th className="px-4 py-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {queries.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                        No DNS queries match your filters.
                      </td>
                    </tr>
                  ) : (
                    queries.map((q) => (
                      <tr key={q.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="px-4 py-2.5 whitespace-nowrap text-slate-500 dark:text-slate-400">
                          {new Date(q.timestamp).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                            second: '2-digit',
                          })}
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="font-medium text-slate-800 dark:text-slate-200">
                            {q.device_name || q.client_ip}
                          </div>
                          {q.device_name && <div className="font-mono text-[10px] text-slate-400">{q.client_ip}</div>}
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="font-mono text-slate-900 dark:text-slate-100">{q.domain}</div>
                          <div className="flex items-center gap-1.5 text-[10px] text-slate-400">
                            <span className="uppercase">{q.qtype}</span>
                            <span>·</span>
                            <span className="uppercase">{q.protocol}</span>
                            <span>·</span>
                            <span>{(q.duration_ms ?? 0).toFixed(1)} ms</span>
                          </div>
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold capitalize ${
                              q.action === 'blocked'
                                ? 'bg-rose-500/15 text-rose-400'
                                : q.action === 'local'
                                  ? 'bg-cyan-500/15 text-cyan-400'
                                  : q.action === 'cached'
                                    ? 'bg-indigo-500/15 text-indigo-400'
                                    : q.action === 'error'
                                      ? 'bg-amber-500/15 text-amber-400'
                                      : 'bg-emerald-500/15 text-emerald-500'
                            }`}
                          >
                            {q.action}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 max-w-[220px] truncate">
                          {q.rule || q.answer || q.rcode}
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          {(() => {
                            const clientTag = (q.device_name || q.client_ip || '').trim()
                            const cleanDom = q.domain.replace(/\.$/, '').toLowerCase()
                            return (
                              <div className="inline-flex items-center justify-end gap-1.5">
                                {q.action === 'blocked' ? (
                                  <>
                                    <button
                                      onClick={() => quickToggleRule(q.domain, true)}
                                      title={`Global allow: @@||${cleanDom}^`}
                                      className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] font-medium text-emerald-500 hover:bg-emerald-500/20 dark:text-emerald-400"
                                    >
                                      <ShieldCheck className="h-3 w-3" /> Allow
                                    </button>
                                    {clientTag && (
                                      <button
                                        onClick={() => quickToggleRule(q.domain, true, clientTag)}
                                        title={`Client-only allow: @@||${cleanDom}^$client='${clientTag}'`}
                                        className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2 py-1 text-[11px] font-medium text-cyan-600 hover:bg-cyan-500/20 dark:text-cyan-400"
                                      >
                                        <UserCheck className="h-3 w-3" /> Allow (client)
                                      </button>
                                    )}
                                  </>
                                ) : (
                                  <>
                                    <button
                                      onClick={() => quickToggleRule(q.domain, false)}
                                      title={`Global block: ||${cleanDom}^`}
                                      className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-500 hover:bg-rose-500/20 dark:text-rose-400"
                                    >
                                      <Ban className="h-3 w-3" /> Block
                                    </button>
                                    {clientTag && (
                                      <button
                                        onClick={() => quickToggleRule(q.domain, false, clientTag)}
                                        title={`Client-only block: ||${cleanDom}^$client='${clientTag}'`}
                                        className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-medium text-amber-600 hover:bg-amber-500/20 dark:text-amber-400"
                                      >
                                        <UserCheck className="h-3 w-3" /> Block (client)
                                      </button>
                                    )}
                                  </>
                                )}
                              </div>
                            )
                          })()}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Blocklists */}
      {subTab === 'blocklists' && (
        <div className="space-y-4">
          <div className="card p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">DNS Blocklists</h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Supports Hosts files and AdGuard/AdBlock filter syntax
                </p>
              </div>
              <button onClick={refreshAllBlocklists} disabled={refreshingLists} className="btn-primary text-xs">
                <RefreshCw className={`h-3.5 w-3.5 ${refreshingLists ? 'animate-spin' : ''}`} />
                {refreshingLists ? 'Refreshing...' : 'Refresh All'}
              </button>
            </div>

            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {blocklists.length === 0 ? (
                <p className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">No blocklists configured yet.</p>
              ) : (
                blocklists.map((bl) => (
                  <div key={bl.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                    <div className="flex items-start gap-3 min-w-0 flex-1">
                      <input
                        type="checkbox"
                        checked={bl.enabled}
                        onChange={() => toggleBlocklist(bl)}
                        className="mt-1 h-4 w-4 rounded border-slate-600 text-blue-600"
                      />
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">{bl.name}</span>
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                            {(bl.rule_count ?? 0).toLocaleString()} rules
                          </span>
                        </div>
                        <div className="truncate font-mono text-xs text-slate-500 dark:text-slate-400">{bl.url}</div>
                        <div className="mt-0.5 flex items-center gap-3 text-[11px] text-slate-400">
                          <span>Updated: {timeAgo(bl.last_updated)}</span>
                          <span>Every {bl.refresh_interval_hours || 24}h</span>
                        </div>
                        {bl.last_error && (
                          <div className="mt-1 text-xs text-rose-400">Sync error: {bl.last_error}</div>
                        )}
                      </div>
                    </div>
                    <button onClick={() => deleteBlocklist(bl.id)} className="btn-secondary p-2 text-rose-400">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          <form onSubmit={addBlocklist} className="card p-4 space-y-3">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Add Blocklist</h4>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
              <input
                required
                value={newList.name}
                onChange={(e) => setNewList({ ...newList, name: e.target.value })}
                placeholder="Name (e.g. OISD Big)"
                className="input-field md:col-span-3"
              />
              <input
                required
                value={newList.url}
                onChange={(e) => setNewList({ ...newList, url: e.target.value })}
                placeholder="https://..."
                className="input-field font-mono md:col-span-6"
              />
              <input
                type="number"
                min={1}
                value={newList.refresh_interval_hours}
                onChange={(e) => setNewList({ ...newList, refresh_interval_hours: Number(e.target.value) })}
                placeholder="Hours"
                className="input-field font-mono md:col-span-1"
              />
              <button type="submit" className="btn-primary md:col-span-2">
                <Plus className="h-4 w-4" /> Add
              </button>
            </div>
          </form>
        </div>
      )}

      {/* TAB 3: User Rules & Custom Records */}
      {subTab === 'rules' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* User Rules */}
          <div className="card p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Custom Filter Rules</h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  AdGuard syntax: <code className="font-mono">||domain^</code>, <code className="font-mono">@@||allow^</code>,{' '}
                  <code className="font-mono">$client='iot'</code>
                </p>
              </div>
              {config && (
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200">
                  <input
                    type="checkbox"
                    checked={config.blocking_enabled}
                    onChange={(e) => setConfig({ ...config, blocking_enabled: e.target.checked })}
                    className="h-4 w-4 rounded"
                  />
                  Blocking On
                </label>
              )}
            </div>

            {config && (
              <div className="flex items-center gap-3">
                <label className="text-xs text-slate-500 dark:text-slate-400">Blocking Response:</label>
                <select
                  value={config.blocking_mode}
                  onChange={(e) => setConfig({ ...config, blocking_mode: e.target.value })}
                  className="input-field w-40 py-1 text-xs"
                >
                  <option value="nxdomain">NXDOMAIN</option>
                  <option value="null-ip">Null IP (0.0.0.0 / ::)</option>
                  <option value="refused">REFUSED</option>
                </select>
              </div>
            )}

            <textarea
              rows={12}
              value={userRulesText}
              onChange={(e) => setUserRulesText(e.target.value)}
              placeholder={`||ads.example.com^\n@@||analytics.trusted.com^\n||tiktok.com^$client='kids'`}
              className="input-field font-mono text-xs"
            />
            <div className="flex justify-end">
              <button onClick={saveUserRules} disabled={savingConfig} className="btn-primary text-xs">
                <Save className="h-3.5 w-3.5" />
                {savingConfig ? 'Saving...' : 'Save User Rules'}
              </button>
            </div>
          </div>

          {/* Custom / Wildcard DNS Records */}
          <div className="card p-4 space-y-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Custom & Wildcard DNS Records</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Local authoritative overrides (supports wildcards like <code className="font-mono">*.lab.a</code>)
              </p>
            </div>

            <form onSubmit={addRecord} className="grid grid-cols-12 gap-2">
              <input
                required
                value={newRec.domain}
                onChange={(e) => setNewRec({ ...newRec, domain: e.target.value })}
                placeholder="*.svc.a"
                className="input-field col-span-4 font-mono text-xs"
              />
              <select
                value={newRec.type}
                onChange={(e) => setNewRec({ ...newRec, type: e.target.value })}
                className="input-field col-span-2 text-xs"
              >
                <option value="A">A</option>
                <option value="AAAA">AAAA</option>
                <option value="CNAME">CNAME</option>
                <option value="TXT">TXT</option>
                <option value="SRV">SRV</option>
                <option value="MX">MX</option>
              </select>
              <input
                required
                value={newRec.value}
                onChange={(e) => setNewRec({ ...newRec, value: e.target.value })}
                placeholder="192.168.1.10"
                className="input-field col-span-4 font-mono text-xs"
              />
              <button type="submit" className="btn-primary col-span-2 text-xs">
                <Plus className="h-3.5 w-3.5" /> Add
              </button>
            </form>

            <div className="max-h-[340px] overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-[11px] text-slate-500 dark:bg-slate-950 dark:text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Domain</th>
                    <th className="px-3 py-2">Type</th>
                    <th className="px-3 py-2">Value</th>
                    <th className="px-3 py-2 text-right">Del</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                  {records.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-3 py-6 text-center font-sans text-slate-400">
                        No custom DNS records yet.
                      </td>
                    </tr>
                  ) : (
                    records.map((r) => (
                      <tr key={r.id}>
                        <td className="px-3 py-2">{r.domain}</td>
                        <td className="px-3 py-2">
                          <span className="rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] text-blue-400">{r.type}</span>
                        </td>
                        <td className="px-3 py-2 truncate max-w-[160px]">{r.value}</td>
                        <td className="px-3 py-2 text-right">
                          <button onClick={() => deleteRecord(r.id)} className="text-slate-400 hover:text-rose-400">
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Upstreams & LAN TLS */}
      {subTab === 'upstreams' && (
        <div className="space-y-4">
          {/* Upstream Health Cards */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {(stats?.upstreams || []).map((u) => (
              <div key={u.address} className="card p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase text-blue-400">
                    <Globe className="h-3.5 w-3.5" />
                    {u.protocol}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                      u.healthy ? 'bg-emerald-500/15 text-emerald-500' : 'bg-rose-500/15 text-rose-400'
                    }`}
                  >
                    {u.healthy ? 'Healthy' : 'Degraded'}
                  </span>
                </div>
                <div className="mt-1.5 truncate font-mono text-xs text-slate-900 dark:text-slate-100" title={u.address}>
                  {u.address}
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                  <span>Latency: {(u.avg_latency_ms ?? 0).toFixed(1)} ms</span>
                  <span>
                    {u.successes} ok / {u.errors} err
                  </span>
                </div>
                {u.last_error && <div className="mt-1 truncate text-[11px] text-rose-400">{u.last_error}</div>}
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {/* LAN TLS Status Card */}
            <div className="card p-4 space-y-2.5">
              <div className="flex items-center gap-2">
                <Lock className="h-4 w-4 text-emerald-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">LAN DoH / DoT & TLS Status</h3>
              </div>
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">DoH Endpoint</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100">
                    {config?.doh_enabled ? config.doh_path || '/dns-query' : 'Disabled'}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">DoT Listener</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100">
                    {config?.dot_enabled ? `Port ${config.dot_port || 853}` : 'Disabled'}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">Cert Source</dt>
                  <dd className="font-mono capitalize text-emerald-400">{stats?.tls?.source || config?.tls?.mode || '—'}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">Subject</dt>
                  <dd className="font-mono truncate max-w-[180px] text-slate-800 dark:text-slate-200">
                    {stats?.tls?.subject || config?.tls?.server_name || '—'}
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500 dark:text-slate-400">Expires</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200">
                    {stats?.tls?.not_after ? new Date(stats.tls.not_after).toLocaleDateString() : '—'}
                  </dd>
                </div>
                {stats?.tls?.last_error && (
                  <div className="rounded-lg bg-rose-500/10 p-2 text-rose-400">{stats.tls.last_error}</div>
                )}
              </dl>
            </div>

            {/* Upstream & TLS Editor */}
            {config && (
              <form onSubmit={saveUpstreamsAndTLS} className="card p-4 space-y-3 lg:col-span-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Upstreams & Encrypted DNS Config</h3>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Upstream Mode</label>
                    <select
                      value={config.upstream_mode}
                      onChange={(e) => setConfig({ ...config, upstream_mode: e.target.value })}
                      className="input-field"
                    >
                      <option value="parallel">Parallel (Fastest Wins)</option>
                      <option value="fastest">Fastest (EWMA)</option>
                      <option value="round-robin">Round-Robin</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">TLS Mode</label>
                    <select
                      value={config.tls?.mode || 'self-signed'}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          tls: { ...(config.tls || { mode: 'self-signed', acme_domains: [] }), mode: e.target.value },
                        })
                      }
                      className="input-field"
                    >
                      <option value="self-signed">Self-Signed</option>
                      <option value="file">Cert File (Caddy Hot-Reload)</option>
                      <option value="acme">Built-in ACME</option>
                      <option value="auto">Auto</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">TLS Server Name</label>
                    <input
                      value={config.tls?.server_name || ''}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          tls: { ...(config.tls || { mode: 'self-signed', acme_domains: [] }), server_name: e.target.value },
                        })
                      }
                      className="input-field font-mono"
                    />
                  </div>
                </div>

                {(config.tls?.mode === 'acme' || config.tls?.mode === 'auto') && (
                  <div className="rounded-xl border border-blue-500/25 bg-blue-500/5 p-3.5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          ACME Automatic Certificate Settings
                        </h4>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          Issue LAN DoH/DoT certificates automatically via HTTP-01 or DNS-01 (works behind CGNAT / private LANs)
                        </p>
                      </div>
                      <span className="rounded-full bg-blue-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-blue-400">
                        {config.tls?.acme_challenge || 'http-01'}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">ACME Challenge</label>
                        <select
                          value={config.tls?.acme_challenge || 'http-01'}
                          onChange={(e) =>
                            setConfig({
                              ...config,
                              tls: {
                                ...(config.tls || { mode: 'acme', acme_domains: [] }),
                                acme_challenge: e.target.value,
                              },
                            })
                          }
                          className="input-field"
                        >
                          <option value="http-01">HTTP-01 (Port 80 reachable)</option>
                          <option value="dns-01">DNS-01 (Cloudflare / Exec Hook)</option>
                        </select>
                      </div>

                      <div>
                        <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">
                          ACME DNS Provider{' '}
                          <span className="text-[10px] opacity-75">(for dns-01: cloudflare or exec:/path/to/hook)</span>
                        </label>
                        <input
                          value={config.tls?.acme_dns_provider || ''}
                          onChange={(e) =>
                            setConfig({
                              ...config,
                              tls: {
                                ...(config.tls || { mode: 'acme', acme_domains: [] }),
                                acme_dns_provider: e.target.value,
                              },
                            })
                          }
                          placeholder="cloudflare or exec:/usr/local/bin/acme-dns-hook"
                          className="input-field font-mono text-xs"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">
                          ACME Domains (comma-separated)
                        </label>
                        <input
                          value={acmeDomainsText}
                          onChange={(e) => setAcmeDomainsText(e.target.value)}
                          placeholder="dns.example.com, shepherd.example.com"
                          className="input-field font-mono text-xs"
                        />
                      </div>

                      <div>
                        <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">ACME Contact Email</label>
                        <input
                          type="email"
                          value={config.tls?.acme_email || ''}
                          onChange={(e) =>
                            setConfig({
                              ...config,
                              tls: {
                                ...(config.tls || { mode: 'acme', acme_domains: [] }),
                                acme_email: e.target.value,
                              },
                            })
                          }
                          placeholder="admin@example.com"
                          className="input-field text-xs"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">
                        ACME Directory URL <span className="text-[10px] opacity-75">(optional; blank = Let&apos;s Encrypt production)</span>
                      </label>
                      <input
                        value={config.tls?.acme_directory_url || ''}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            tls: {
                              ...(config.tls || { mode: 'acme', acme_domains: [] }),
                              acme_directory_url: e.target.value,
                            },
                          })
                        }
                        placeholder="https://acme-v02.api.letsencrypt.org/directory"
                        className="input-field font-mono text-xs"
                      />
                    </div>
                  </div>
                )}

                {config.tls?.mode === 'file' && (
                  <div className="grid grid-cols-1 gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Certificate File Path</label>
                      <input
                        value={config.tls?.cert_file || ''}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            tls: { ...(config.tls || { mode: 'file', acme_domains: [] }), cert_file: e.target.value },
                          })
                        }
                        placeholder="/var/lib/caddy/.../fullchain.pem"
                        className="input-field font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Private Key File Path</label>
                      <input
                        value={config.tls?.key_file || ''}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            tls: { ...(config.tls || { mode: 'file', acme_domains: [] }), key_file: e.target.value },
                          })
                        }
                        placeholder="/var/lib/caddy/.../privkey.pem"
                        className="input-field font-mono text-xs"
                      />
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">
                      Primary Upstreams (DoH / DoT / sdns:// / IP, one per line)
                    </label>
                    <textarea
                      rows={4}
                      value={upstreamsText}
                      onChange={(e) => setUpstreamsText(e.target.value)}
                      className="input-field font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">
                      Fallback Upstreams (one per line)
                    </label>
                    <textarea
                      rows={4}
                      value={fallbacksText}
                      onChange={(e) => setFallbacksText(e.target.value)}
                      className="input-field font-mono text-xs"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Bootstrap DNS</label>
                    <input
                      value={bootstrapText}
                      onChange={(e) => setBootstrapText(e.target.value)}
                      placeholder="1.1.1.1, 8.8.8.8"
                      className="input-field font-mono text-xs"
                    />
                  </div>
                  <div className="flex items-end gap-4 pb-1.5 text-xs">
                    <label className="inline-flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={config.doh_enabled}
                        onChange={(e) => setConfig({ ...config, doh_enabled: e.target.checked })}
                        className="h-4 w-4 rounded"
                      />
                      LAN DoH
                    </label>
                    <label className="inline-flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={config.dot_enabled}
                        onChange={(e) => setConfig({ ...config, dot_enabled: e.target.checked })}
                        className="h-4 w-4 rounded"
                      />
                      LAN DoT (:{config.dot_port || 853})
                    </label>
                  </div>
                </div>

                <div className="flex justify-end">
                  <button type="submit" disabled={savingConfig} className="btn-primary text-xs">
                    <Save className="h-3.5 w-3.5" />
                    {savingConfig ? 'Saving...' : 'Save Upstream & TLS Settings'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* TAB 5: Test Domain */}
      {subTab === 'test' && (
        <div className="card p-5 max-w-2xl space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Interactive DNS Resolution & Policy Tester</h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Simulate a DNS query against Shepherd&apos;s local zone, filter engine, and upstream resolvers
            </p>
          </div>

          <form onSubmit={runDomainTest} className="grid grid-cols-1 gap-3 sm:grid-cols-12">
            <input
              required
              value={testDomain}
              onChange={(e) => setTestDomain(e.target.value)}
              placeholder="e.g. ads.google.com or jelly.a"
              className="input-field font-mono sm:col-span-5"
            />
            <select
              value={testQType}
              onChange={(e) => setTestQType(e.target.value)}
              className="input-field sm:col-span-2"
            >
              <option value="A">A</option>
              <option value="AAAA">AAAA</option>
              <option value="CNAME">CNAME</option>
              <option value="TXT">TXT</option>
              <option value="HTTPS">HTTPS</option>
              <option value="MX">MX</option>
              <option value="PTR">PTR</option>
            </select>
            <input
              value={testClientIP}
              onChange={(e) => setTestClientIP(e.target.value)}
              placeholder="Client IP (optional)"
              className="input-field font-mono sm:col-span-3"
            />
            <button type="submit" disabled={testing} className="btn-primary sm:col-span-2">
              {testing ? '...' : 'Test'}
            </button>
          </form>

          {testResult && (
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/70 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {testResult.domain} <span className="text-slate-400">({testResult.qtype})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase ${
                      testResult.action === 'blocked'
                        ? 'bg-rose-500/15 text-rose-400'
                        : testResult.action === 'local'
                          ? 'bg-cyan-500/15 text-cyan-400'
                          : 'bg-emerald-500/15 text-emerald-500'
                    }`}
                  >
                    {testResult.action}
                  </span>
                  <span className="rounded bg-slate-200 px-2 py-0.5 font-mono text-xs dark:bg-slate-800">
                    {testResult.rcode}
                  </span>
                  <span className="text-xs text-slate-400">{(testResult.latency_ms ?? 0).toFixed(1)} ms</span>
                </div>
              </div>

              {testResult.rule && (
                <div className="text-xs">
                  <span className="text-slate-500 dark:text-slate-400">Matched Rule: </span>
                  <code className="rounded bg-slate-200 px-1.5 py-0.5 font-mono dark:bg-slate-800">
                    {testResult.rule}
                  </code>
                  {testResult.source && <span className="ml-2 text-slate-400">({testResult.source})</span>}
                </div>
              )}

              {testResult.upstream && (
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Upstream: <span className="font-mono text-slate-800 dark:text-slate-200">{testResult.upstream}</span>
                </div>
              )}

              <div>
                <div className="mb-1 text-xs font-semibold text-slate-500 dark:text-slate-400">Answers</div>
                {!testResult.answers || testResult.answers.length === 0 ? (
                  <p className="text-xs text-slate-400">No answer records returned.</p>
                ) : (
                  <ul className="space-y-1 font-mono text-xs text-slate-800 dark:text-slate-200">
                    {testResult.answers.map((ans, idx) => (
                      <li key={idx} className="rounded bg-white px-2.5 py-1 dark:bg-slate-900">
                        {ans}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
