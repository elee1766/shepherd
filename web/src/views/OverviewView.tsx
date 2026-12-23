import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Cpu,
  Globe,
  HardDrive,
  Laptop,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldOff,
  X,
} from 'lucide-react'
import {
  AlertRecord,
  Device,
  DiscoveredDevice,
  DNSPause,
  MetricPoint,
  apiFetch,
  formatBps,
  formatBytes,
  timeAgo,
} from '../api'
import { ProgressBar, TimeSeriesChart } from '../components/Charts'

interface OverviewViewProps {
  refreshTick: number
  onNavigate?: (tab: string) => void
  onAlertsChanged?: () => void
}

interface RankedCount {
  key: string
  count: number
}

interface DNSStats {
  total_queries?: number
  blocked_queries?: number
  cached_queries?: number
  local_queries?: number
  error_queries?: number
  blocked_pct?: number
  avg_latency_ms?: number
  filter_rules?: number
  top_domains?: RankedCount[]
  top_blocked?: RankedCount[]
  top_clients?: RankedCount[]
}

interface WANHealth {
  status?: string
  online?: boolean
  up?: boolean
  interface?: string
  ipv4?: string
  public_ipv4?: string
  ipv6?: string
  public_ipv6?: string
  prefix?: string
  ipv6_prefix?: string
  latency_ms?: number
  jitter_ms?: number
  packet_loss_pct?: number
  loss_pct?: number
  rx_bps?: number
  tx_bps?: number
}

interface HostHealth {
  hostname?: string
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
  uptime_sec?: number
  uptime_seconds?: number
  warnings?: string[]
  conntrack_accounting_enabled?: boolean
}

interface DeviceTraffic {
  device_id?: string
  hostname?: string
  name?: string
  ip?: string
  mac?: string
  rx_bps?: number
  tx_bps?: number
  rx_bytes?: number
  tx_bytes?: number
  total_bytes?: number
  active_flows?: number
}

export function OverviewView({ refreshTick, onNavigate, onAlertsChanged }: OverviewViewProps) {
  const [range, setRange] = useState<'1h' | '6h' | '24h'>('1h')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [busyPause, setBusyPause] = useState(false)
  const [ackingId, setAckingId] = useState<string | null>(null)

  const [wan, setWan] = useState<WANHealth | null>(null)
  const [host, setHost] = useState<HostHealth | null>(null)
  const [dnsStats, setDnsStats] = useState<DNSStats | null>(null)
  const [pauses, setPauses] = useState<DNSPause[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [discovered, setDiscovered] = useState<DiscoveredDevice[]>([])
  const [deviceTraffic, setDeviceTraffic] = useState<DeviceTraffic[]>([])
  const [alerts, setAlerts] = useState<AlertRecord[]>([])
  const [wanRxPts, setWanRxPts] = useState<MetricPoint[]>([])
  const [wanTxPts, setWanTxPts] = useState<MetricPoint[]>([])
  const [dnsQpsPts, setDnsQpsPts] = useState<MetricPoint[]>([])
  const [dnsBlockedPts, setDnsBlockedPts] = useState<MetricPoint[]>([])
  const [overviewRaw, setOverviewRaw] = useState<Record<string, any> | null>(null)
  const [dismissedWarningsKey, setDismissedWarningsKey] = useState<string | null>(null)

  const loadData = useCallback(async () => {
    try {
      const now = new Date()
      const hours = range === '24h' ? 24 : range === '6h' ? 6 : 1
      const from = new Date(now.getTime() - hours * 3600 * 1000).toISOString()
      const to = now.toISOString()
      const res = range === '1h' ? '10s' : '1m'

      const [
        ovRes,
        wanRes,
        hostRes,
        dnsRes,
        pauseRes,
        devRes,
        discRes,
        devMonRes,
        alertRes,
        rxRes,
        txRes,
        qpsRes,
        blkQpsRes,
      ] = await Promise.allSettled([
        apiFetch<Record<string, any>>('/api/v1/monitor/overview'),
        apiFetch<WANHealth>('/api/v1/monitor/wan'),
        apiFetch<HostHealth>('/api/v1/monitor/host'),
        apiFetch<DNSStats>('/api/v1/dns/stats'),
        apiFetch<DNSPause[]>('/api/v1/dns/pauses'),
        apiFetch<Device[]>('/api/v1/devices'),
        apiFetch<DiscoveredDevice[]>('/api/v1/discovered'),
        apiFetch<DeviceTraffic[]>('/api/v1/monitor/devices'),
        apiFetch<AlertRecord[]>('/api/v1/alerts?unacked=true&limit=8'),
        apiFetch<MetricPoint[]>(
          `/api/v1/metrics/query?series=wan_rx_bps&resolution=${res}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
        ),
        apiFetch<MetricPoint[]>(
          `/api/v1/metrics/query?series=wan_tx_bps&resolution=${res}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
        ),
        apiFetch<MetricPoint[]>(
          `/api/v1/metrics/query?series=dns_qps&resolution=${res}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
        ),
        apiFetch<MetricPoint[]>(
          `/api/v1/metrics/query?series=dns_blocked_qps&resolution=${res}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
        ),
      ])

      const ov = ovRes.status === 'fulfilled' && ovRes.value && typeof ovRes.value === 'object' ? ovRes.value : null
      setOverviewRaw(ov)

      const wanVal = wanRes.status === 'fulfilled' && wanRes.value ? wanRes.value : ov?.wan || null
      setWan(wanVal)

      const hostVal = hostRes.status === 'fulfilled' && hostRes.value ? hostRes.value : ov?.host || null
      setHost(hostVal)

      if (dnsRes.status === 'fulfilled') setDnsStats(dnsRes.value || null)
      if (pauseRes.status === 'fulfilled') setPauses(Array.isArray(pauseRes.value) ? pauseRes.value : [])
      if (devRes.status === 'fulfilled') setDevices(Array.isArray(devRes.value) ? devRes.value : [])
      if (discRes.status === 'fulfilled') setDiscovered(Array.isArray(discRes.value) ? discRes.value : [])
      if (devMonRes.status === 'fulfilled') {
        const list = Array.isArray(devMonRes.value)
          ? devMonRes.value
          : Array.isArray(ov?.top_talkers)
            ? ov.top_talkers
            : []
        setDeviceTraffic(list)
      }
      if (alertRes.status === 'fulfilled') setAlerts(Array.isArray(alertRes.value) ? alertRes.value : [])
      if (rxRes.status === 'fulfilled') setWanRxPts(Array.isArray(rxRes.value) ? rxRes.value : [])
      if (txRes.status === 'fulfilled') setWanTxPts(Array.isArray(txRes.value) ? txRes.value : [])
      if (qpsRes.status === 'fulfilled') setDnsQpsPts(Array.isArray(qpsRes.value) ? qpsRes.value : [])
      if (blkQpsRes.status === 'fulfilled') setDnsBlockedPts(Array.isArray(blkQpsRes.value) ? blkQpsRes.value : [])
      setError(null)
    } catch (e: any) {
      setError(e?.message || 'Failed to load dashboard telemetry')
    } finally {
      setLoading(false)
    }
  }, [range])

  useEffect(() => {
    loadData()
  }, [loadData, refreshTick])

  useEffect(() => {
    const id = window.setInterval(loadData, 15000)
    return () => window.clearInterval(id)
  }, [loadData])

  const clientStats = useMemo(() => {
    const knownMacs = new Set<string>()
    for (const d of devices) {
      for (const m of d.macs || []) knownMacs.add(m.toLowerCase())
    }
    const onlineKnownIds = new Set<string>()
    let onlineUnknown = 0
    let totalUnknown = 0
    for (const disc of discovered) {
      const isKnown = Boolean(disc.device_id) || knownMacs.has((disc.mac || '').toLowerCase())
      if (isKnown) {
        if (disc.online) onlineKnownIds.add(disc.device_id || disc.mac.toLowerCase())
      } else {
        totalUnknown++
        if (disc.online) onlineUnknown++
      }
    }
    return {
      totalKnown: devices.length,
      onlineKnown: onlineKnownIds.size,
      totalUnknown,
      onlineUnknown,
      totalOnline: onlineKnownIds.size + onlineUnknown,
    }
  }, [devices, discovered])

  const liveRxBps = useMemo(() => {
    if (typeof wan?.rx_bps === 'number') return wan.rx_bps
    if (typeof overviewRaw?.wan_rx_bps === 'number') return overviewRaw.wan_rx_bps
    if (wanRxPts.length > 0) return wanRxPts[wanRxPts.length - 1].value
    return 0
  }, [wan, overviewRaw, wanRxPts])

  const liveTxBps = useMemo(() => {
    if (typeof wan?.tx_bps === 'number') return wan.tx_bps
    if (typeof overviewRaw?.wan_tx_bps === 'number') return overviewRaw.wan_tx_bps
    if (wanTxPts.length > 0) return wanTxPts[wanTxPts.length - 1].value
    return 0
  }, [wan, overviewRaw, wanTxPts])

  const topTalkers = useMemo(() => {
    const list = [...deviceTraffic]
    list.sort((a, b) => {
      const rateA = (a.rx_bps || 0) + (a.tx_bps || 0)
      const rateB = (b.rx_bps || 0) + (b.tx_bps || 0)
      if (rateB !== rateA) return rateB - rateA
      const bytesA = a.total_bytes ?? (a.rx_bytes || 0) + (a.tx_bytes || 0)
      const bytesB = b.total_bytes ?? (b.rx_bytes || 0) + (b.tx_bytes || 0)
      return bytesB - bytesA
    })
    return list.slice(0, 6)
  }, [deviceTraffic])

  const wanStatusLabel = useMemo(() => {
    if (wan?.status) return wan.status
    if (wan?.online === true || wan?.up === true) return 'Online'
    if (wan?.online === false || wan?.up === false) return 'Offline'
    return 'Monitoring'
  }, [wan])

  const wanIsUp = wanStatusLabel.toLowerCase() === 'online' || wanStatusLabel.toLowerCase() === 'up' || wanStatusLabel.toLowerCase() === 'healthy'
  const wanIP = wan?.public_ipv4 || wan?.ipv4 || '—'
  const wanLatency = typeof wan?.latency_ms === 'number' ? wan.latency_ms : null
  const wanLoss = typeof wan?.packet_loss_pct === 'number' ? wan.packet_loss_pct : typeof wan?.loss_pct === 'number' ? wan.loss_pct : null

  const cpuPct = host?.cpu_pct ?? host?.cpu_percent ?? 0
  const memPct = host?.mem_pct ?? host?.mem_percent ?? host?.memory_percent ?? 0
  const diskPct = host?.disk_pct ?? host?.disk_percent ?? 0
  const load1 = host?.load_1 ?? host?.load1

  const pauseGlobal = async (seconds: number) => {
    setBusyPause(true)
    try {
      await apiFetch('/api/v1/dns/pauses', {
        method: 'POST',
        body: JSON.stringify({
          scope: 'global',
          duration_seconds: seconds,
          reason: `Quick pause (${Math.round(seconds / 60)}m) from Overview`,
        }),
      })
      await loadData()
    } catch (e: any) {
      setError(e?.message || 'Failed to pause adblocking')
    } finally {
      setBusyPause(false)
    }
  }

  const clearPause = async (scope: string) => {
    setBusyPause(true)
    try {
      await apiFetch(`/api/v1/dns/pauses/${encodeURIComponent(scope)}`, { method: 'DELETE' })
      await loadData()
    } catch (e: any) {
      setError(e?.message || 'Failed to resume blocking')
    } finally {
      setBusyPause(false)
    }
  }

  const ackAlert = async (id: string) => {
    setAckingId(id)
    try {
      await apiFetch(`/api/v1/alerts/${encodeURIComponent(id)}/ack`, { method: 'POST' })
      setAlerts((prev) => prev.filter((a) => a.id !== id))
      onAlertsChanged?.()
    } catch (e: any) {
      setError(e?.message || 'Failed to acknowledge alert')
    } finally {
      setAckingId(null)
    }
  }

  const globalPaused = pauses.some((p) => p.scope === 'global')

  const systemWarnings = useMemo(() => {
    const out: string[] = []
    const pushUnique = (msg: string) => {
      const trimmed = msg.trim()
      if (trimmed && !out.includes(trimmed)) out.push(trimmed)
    }
    if (Array.isArray(overviewRaw?.warnings)) {
      for (const w of overviewRaw.warnings) {
        if (typeof w === 'string') pushUnique(w)
      }
    }
    if (Array.isArray(host?.warnings)) {
      for (const w of host.warnings) {
        if (typeof w === 'string') pushUnique(w)
      }
    }
    const conntrackDisabled =
      overviewRaw?.conntrack_accounting_enabled === false || host?.conntrack_accounting_enabled === false
    if (conntrackDisabled && !out.some((w) => w.toLowerCase().includes('conntrack'))) {
      pushUnique(
        'Conntrack byte accounting is disabled (net.netfilter.nf_conntrack_acct = 0). Per-device bandwidth and flow byte counters will stay at 0 until enabled via: sysctl -w net.netfilter.nf_conntrack_acct=1',
      )
    }
    return out
  }, [overviewRaw, host])

  const warningsKey = systemWarnings.join('|')
  const showWarningsBanner = systemWarnings.length > 0 && dismissedWarningsKey !== warningsKey

  return (
    <div className="space-y-5">
      {error && (
        <div className="flex items-center justify-between rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-400">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="text-xs underline">
            Dismiss
          </button>
        </div>
      )}

      {showWarningsBanner && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
              <div className="space-y-1.5 min-w-0">
                <div className="font-semibold text-amber-700 dark:text-amber-300">
                  System Operational {systemWarnings.length === 1 ? 'Warning' : `Warnings (${systemWarnings.length})`}
                </div>
                <ul className="space-y-1 text-amber-700/90 dark:text-amber-200/90">
                  {systemWarnings.map((w, idx) => (
                    <li key={idx} className="leading-relaxed">
                      {w}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
            <button
              onClick={() => setDismissedWarningsKey(warningsKey)}
              className="rounded-lg p-1 text-amber-500/80 transition hover:bg-amber-500/15 hover:text-amber-300 shrink-0"
              title="Dismiss warning banner"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {/* Quick Action Bar */}
      <div className="card flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2.5">
          {globalPaused ? (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/15 px-3 py-1 text-xs font-medium text-amber-400 ring-1 ring-amber-500/30">
              <ShieldOff className="h-3.5 w-3.5" />
              Adblocking Paused Globally
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-medium text-emerald-500 ring-1 ring-emerald-500/30">
              <Shield className="h-3.5 w-3.5" />
              DNS Protection Active
            </span>
          )}

          {pauses.map((p) => (
            <span
              key={p.scope}
              className="inline-flex items-center gap-2 rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs text-amber-300"
            >
              <span>
                <strong>{p.scope}</strong> until {new Date(p.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
              </span>
              <button
                onClick={() => clearPause(p.scope)}
                disabled={busyPause}
                className="inline-flex items-center gap-0.5 font-semibold text-amber-200 hover:text-white"
              >
                <PlayCircle className="h-3.5 w-3.5" />
                Resume
              </button>
            </span>
          ))}
        </div>

        <div className="flex items-center gap-2">
          {!globalPaused ? (
            <button onClick={() => pauseGlobal(900)} disabled={busyPause} className="btn-secondary text-xs">
              <PauseCircle className="h-3.5 w-3.5 text-amber-500" />
              Pause Adblocking 15m
            </button>
          ) : (
            <button onClick={() => clearPause('global')} disabled={busyPause} className="btn-primary text-xs">
              <PlayCircle className="h-3.5 w-3.5" />
              Resume Global Blocking
            </button>
          )}
          <button onClick={loadData} disabled={loading} className="btn-secondary text-xs" title="Refresh metrics">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Top KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {/* WAN Status */}
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              WAN Uplink
            </span>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                wanIsUp
                  ? 'bg-emerald-500/15 text-emerald-500'
                  : wanStatusLabel.toLowerCase() === 'offline'
                    ? 'bg-red-500/15 text-red-400'
                    : 'bg-blue-500/15 text-blue-400'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  wanIsUp ? 'bg-emerald-500' : wanStatusLabel.toLowerCase() === 'offline' ? 'bg-red-500' : 'bg-blue-500'
                }`}
              />
              {wanStatusLabel}
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <Globe className="h-5 w-5 text-blue-500 shrink-0" />
            <span className="truncate font-mono text-lg font-bold text-slate-900 dark:text-slate-100">{wanIP}</span>
          </div>
          <div className="mt-2 flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
            <span>Latency: {wanLatency !== null ? `${wanLatency.toFixed(1)} ms` : '—'}</span>
            <span>Loss: {wanLoss !== null ? `${wanLoss.toFixed(1)}%` : '—'}</span>
          </div>
        </div>

        {/* Live Throughput */}
        <div className="card p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Live Throughput
            </span>
            <Activity className="h-4 w-4 text-blue-500" />
          </div>
          <div className="mt-2 text-lg font-bold text-slate-900 dark:text-slate-100">
            {formatBps(liveRxBps + liveTxBps)}
          </div>
          <div className="mt-2 flex items-center gap-4 text-xs">
            <span className="inline-flex items-center gap-1 text-emerald-500 font-medium">
              <ArrowDownLeft className="h-3.5 w-3.5" />
              {formatBps(liveRxBps)}
            </span>
            <span className="inline-flex items-center gap-1 text-indigo-400 font-medium">
              <ArrowUpRight className="h-3.5 w-3.5" />
              {formatBps(liveTxBps)}
            </span>
          </div>
        </div>

        {/* Active Clients */}
        <button
          onClick={() => onNavigate?.('clients')}
          className="card p-4 text-left transition hover:border-blue-500/50"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Active Clients
            </span>
            <Laptop className="h-4 w-4 text-cyan-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 dark:text-slate-100">{clientStats.totalOnline}</span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              online ({clientStats.totalKnown + clientStats.totalUnknown} total)
            </span>
          </div>
          <div className="mt-2 flex items-center gap-3 text-xs">
            <span className="text-emerald-500 font-medium">
              {clientStats.onlineKnown}/{clientStats.totalKnown} Known
            </span>
            <span className={clientStats.totalUnknown > 0 ? 'text-amber-500 font-medium' : 'text-slate-400'}>
              {clientStats.onlineUnknown} Unknown
            </span>
          </div>
        </button>

        {/* DNS Queries & Block % */}
        <button
          onClick={() => onNavigate?.('dns')}
          className="card p-4 text-left transition hover:border-blue-500/50"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              DNS Queries
            </span>
            <ShieldAlert className="h-4 w-4 text-purple-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 dark:text-slate-100">
              {(dnsStats?.total_queries ?? 0).toLocaleString()}
            </span>
            <span className="rounded bg-purple-500/15 px-1.5 py-0.5 text-xs font-semibold text-purple-400">
              {(dnsStats?.blocked_pct ?? 0).toFixed(1)}% blocked
            </span>
          </div>
          <div className="mt-2 flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
            <span>{(dnsStats?.blocked_queries ?? 0).toLocaleString()} blocked</span>
            <span>Avg {(dnsStats?.avg_latency_ms ?? 0).toFixed(1)} ms</span>
          </div>
        </button>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="card p-4">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">WAN Throughput</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">Live download & upload bandwidth</p>
            </div>
            <div className="flex items-center gap-1 rounded-lg border border-slate-200 p-0.5 text-xs dark:border-slate-800">
              {(['1h', '6h', '24h'] as const).map((r) => (
                <button
                  key={r}
                  onClick={() => setRange(r)}
                  className={`rounded-md px-2 py-1 font-medium transition ${
                    range === r
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  {r}
                </button>
              ))}
            </div>
          </div>
          <TimeSeriesChart
            height={190}
            formatValue={(v) => formatBps(v)}
            series={[
              {
                name: 'Download (Rx)',
                color: '#10b981',
                points: wanRxPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
              },
              {
                name: 'Upload (Tx)',
                color: '#6366f1',
                points: wanTxPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
              },
            ]}
          />
        </div>

        <div className="card p-4">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">DNS Query Rate</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">Queries per second & blocked traffic</p>
            </div>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {(dnsStats?.filter_rules ?? 0).toLocaleString()} active rules
            </span>
          </div>
          <TimeSeriesChart
            height={190}
            formatValue={(v) => `${v.toFixed(1)} q/s`}
            series={[
              {
                name: 'Total QPS',
                color: '#3b82f6',
                points: dnsQpsPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
              },
              {
                name: 'Blocked QPS',
                color: '#f43f5e',
                points: dnsBlockedPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
              },
            ]}
          />
        </div>
      </div>

      {/* Bottom Insights Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Top Talkers */}
        <div className="card p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Top Talkers</h3>
            <button onClick={() => onNavigate?.('clients')} className="text-xs font-medium text-blue-500 hover:underline">
              All Clients
            </button>
          </div>
          {topTalkers.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">No active device traffic recorded yet.</p>
          ) : (
            <div className="space-y-2.5">
              {topTalkers.map((t, idx) => {
                const label = t.hostname || t.name || t.ip || t.mac || `Client ${idx + 1}`
                const totalRate = (t.rx_bps || 0) + (t.tx_bps || 0)
                const totalBytes = t.total_bytes ?? (t.rx_bytes || 0) + (t.tx_bytes || 0)
                const maxRate = Math.max(1, (topTalkers[0].rx_bps || 0) + (topTalkers[0].tx_bps || 0))
                const pct = totalRate > 0 ? (totalRate / maxRate) * 100 : 15
                return (
                  <div key={`${label}-${idx}`} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-medium text-slate-800 dark:text-slate-200 truncate">{label}</span>
                        {t.ip && <span className="font-mono text-[11px] text-slate-400">{t.ip}</span>}
                      </div>
                      <div className="shrink-0 font-mono text-slate-600 dark:text-slate-300">
                        {totalRate > 0 ? formatBps(totalRate) : formatBytes(totalBytes)}
                      </div>
                    </div>
                    <ProgressBar percent={pct} colorClass="bg-blue-500" />
                  </div>
                )
              })}
            </div>
          )}
        </div>

        {/* Top Blocked Domains */}
        <div className="card p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Top Blocked Domains</h3>
            <button onClick={() => onNavigate?.('dns')} className="text-xs font-medium text-blue-500 hover:underline">
              DNS Log
            </button>
          </div>
          {!dnsStats?.top_blocked || dnsStats.top_blocked.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">No blocked queries recorded yet.</p>
          ) : (
            <div className="space-y-2.5">
              {dnsStats.top_blocked.slice(0, 6).map((item) => {
                const maxCount = Math.max(1, dnsStats.top_blocked?.[0]?.count || 1)
                return (
                  <div key={item.key} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="truncate font-mono text-slate-800 dark:text-slate-200">{item.key}</span>
                      <span className="shrink-0 font-mono text-rose-400">{item.count.toLocaleString()}</span>
                    </div>
                    <ProgressBar percent={(item.count / maxCount) * 100} colorClass="bg-rose-500" />
                  </div>
                )
              })}
            </div>
          )}
        </div>

        {/* Recent Unacknowledged Alerts */}
        <div className="card p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Recent Unacknowledged Alerts</h3>
            <button onClick={() => onNavigate?.('alerts')} className="text-xs font-medium text-blue-500 hover:underline">
              View All
            </button>
          </div>
          {alerts.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-6 text-xs text-slate-500 dark:text-slate-400">
              <Check className="mb-1 h-5 w-5 text-emerald-500" />
              All caught up — no unacknowledged alerts.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {alerts.slice(0, 5).map((al) => (
                <div key={al.id} className="flex items-start justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span
                        className={`inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          al.severity === 'critical'
                            ? 'bg-red-500/15 text-red-400'
                            : al.severity === 'warning'
                              ? 'bg-amber-500/15 text-amber-400'
                              : 'bg-blue-500/15 text-blue-400'
                        }`}
                      >
                        {al.severity}
                      </span>
                      <span className="truncate text-xs font-semibold text-slate-800 dark:text-slate-100">{al.title}</span>
                    </div>
                    <p className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">{al.message}</p>
                    <span className="text-[10px] text-slate-400">{timeAgo(al.created_at)}</span>
                  </div>
                  <button
                    onClick={() => ackAlert(al.id)}
                    disabled={ackingId === al.id}
                    className="btn-secondary shrink-0 px-2 py-1 text-xs"
                  >
                    Ack
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Host CPU / RAM / Disk Mini-Card */}
        <div className="card p-4">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4 text-blue-500" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Host Health {host?.hostname ? `(${host.hostname})` : ''}
              </h3>
            </div>
            <button onClick={() => onNavigate?.('system')} className="text-xs font-medium text-blue-500 hover:underline">
              System Details
            </button>
          </div>
          <div className="space-y-3.5">
            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                  <Cpu className="h-3.5 w-3.5 text-blue-400" />
                  CPU Utilization
                </span>
                <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">
                  {cpuPct.toFixed(1)}%
                  {typeof load1 === 'number' ? ` · load ${load1.toFixed(2)}` : ''}
                </span>
              </div>
              <ProgressBar percent={cpuPct} colorClass="bg-blue-500" />
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                  <Activity className="h-3.5 w-3.5 text-indigo-400" />
                  Memory
                </span>
                <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">
                  {memPct.toFixed(1)}%
                  {host?.mem_used_bytes && host?.mem_total_bytes
                    ? ` (${formatBytes(host.mem_used_bytes)} / ${formatBytes(host.mem_total_bytes)})`
                    : ''}
                </span>
              </div>
              <ProgressBar percent={memPct} colorClass="bg-indigo-500" />
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                  <HardDrive className="h-3.5 w-3.5 text-emerald-400" />
                  Storage / Disk
                </span>
                <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">
                  {diskPct.toFixed(1)}%
                  {host?.disk_used_bytes && host?.disk_total_bytes
                    ? ` (${formatBytes(host.disk_used_bytes)} / ${formatBytes(host.disk_total_bytes)})`
                    : ''}
                </span>
              </div>
              <ProgressBar percent={diskPct} colorClass="bg-emerald-500" />
            </div>

            {alerts.some((a) => a.severity === 'critical') && (
              <div className="flex items-center gap-2 rounded-lg bg-amber-500/10 px-3 py-2 text-xs text-amber-400">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                Active critical alerts detected — review Alerts & Activity.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
