import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Clock,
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
import { useMemo, useState } from 'react'
import {
  api,
  formatBps,
  formatBytes,
  getErrorMessage,
  timeAgo,
  type AlertRecord,
  type Device,
  type DeviceTrafficStats,
  type DiscoveredDevice,
  type DNSPause,
  type MetricPoint,
} from '../api'
import { ISPUptimeBar, ProgressBar, TimeSeriesChart } from '../components/Charts'
import { MetricTile, Panel, StatusPill } from '../components/ui/UniFiPrimitives'
import { qk, queryClient } from '../state/queries'
import { navigateTo } from '../state/router'

const EMPTY_PAUSES: DNSPause[] = []
const EMPTY_DEVICES: Device[] = []
const EMPTY_DISCOVERED: DiscoveredDevice[] = []
const EMPTY_TRAFFIC: DeviceTrafficStats[] = []
const EMPTY_ALERTS: AlertRecord[] = []
const EMPTY_POINTS: MetricPoint[] = []

type TimeRange = '15m' | '1h' | '6h' | '24h'
type TelemetryMode = 'both' | 'latency' | 'dns'

const TIME_RANGES: { id: TimeRange; label: string; windowMs: number; resolution: string }[] = [
  { id: '15m', label: '15m', windowMs: 15 * 60 * 1000, resolution: '10s' },
  { id: '1h', label: '1H', windowMs: 60 * 60 * 1000, resolution: '10s' },
  { id: '6h', label: '6H', windowMs: 6 * 60 * 60 * 1000, resolution: '1m' },
  { id: '24h', label: '24H', windowMs: 24 * 60 * 60 * 1000, resolution: '1m' },
]

function formatUptime(sec?: number): string {
  if (!sec || sec <= 0) return '—'
  const days = Math.floor(sec / 86400)
  const hours = Math.floor((sec % 86400) / 3600)
  const mins = Math.floor((sec % 3600) / 60)
  if (days > 0) return `${days}d ${hours}h`
  if (hours > 0) return `${hours}h ${mins}m`
  return `${mins}m`
}

function toChartPoints(pts: MetricPoint[]): { x: number; y: number }[] {
  return pts
    .map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value }))
    .filter((p) => Number.isFinite(p.x) && Number.isFinite(p.y))
}

function alertTone(severity: string): 'danger' | 'warn' | 'accent' {
  if (severity === 'critical') return 'danger'
  if (severity === 'warning') return 'warn'
  return 'accent'
}

export function OverviewView() {
  const [range, setRange] = useState<TimeRange>('1h')
  const [telemetryMode, setTelemetryMode] = useState<TelemetryMode>('both')
  const [actionError, setActionError] = useState<string | null>(null)
  const [dismissedWarningsKey, setDismissedWarningsKey] = useState<string | null>(null)

  const rangeSpec = TIME_RANGES.find((r) => r.id === range) ?? TIME_RANGES[1]

  const overviewQ = useQuery({
    queryKey: qk.overview,
    queryFn: () => api.monitor.overview(),
    refetchInterval: 10_000,
  })

  const dnsStatsQ = useQuery({
    queryKey: qk.dnsStats,
    queryFn: () => api.dns.stats(),
    refetchInterval: 15_000,
  })

  const pausesQ = useQuery({
    queryKey: qk.dnsPauses,
    queryFn: () => api.dns.listPauses(),
    refetchInterval: 15_000,
  })

  const devicesQ = useQuery({
    queryKey: qk.devices,
    queryFn: () => api.devices.list(),
  })

  const discoveredQ = useQuery({
    queryKey: qk.discovered,
    queryFn: () => api.discovered.list(),
    refetchInterval: 15_000,
  })

  const deviceTrafficQ = useQuery({
    queryKey: qk.monitorDevices,
    queryFn: () => api.monitor.devices(),
    refetchInterval: 10_000,
  })

  const alertsQ = useQuery({
    queryKey: qk.alerts({ unacked: true, limit: 8 }),
    queryFn: () => api.alerts.list({ unacked: true, limit: 8 }),
    refetchInterval: 15_000,
  })

  const querySeries = (series: string) => {
    const now = Date.now()
    const from = new Date(now - rangeSpec.windowMs).toISOString()
    const to = new Date(now).toISOString()
    return api.metrics.query({ series, resolution: rangeSpec.resolution, from, to })
  }

  const wanRxQ = useQuery({
    queryKey: qk.metrics({ resolution: rangeSpec.resolution, series: 'wan_rx_bps', from: range }),
    queryFn: () => querySeries('wan_rx_bps'),
    refetchInterval: 15_000,
  })

  const wanTxQ = useQuery({
    queryKey: qk.metrics({ resolution: rangeSpec.resolution, series: 'wan_tx_bps', from: range }),
    queryFn: () => querySeries('wan_tx_bps'),
    refetchInterval: 15_000,
  })

  const wanLatencyQ = useQuery({
    queryKey: qk.metrics({ resolution: rangeSpec.resolution, series: 'wan_latency_ms', from: range }),
    queryFn: () => querySeries('wan_latency_ms'),
    refetchInterval: 15_000,
  })

  const wanUpQ = useQuery({
    queryKey: qk.metrics({ resolution: rangeSpec.resolution, series: 'wan_up', from: range }),
    queryFn: () => querySeries('wan_up'),
    refetchInterval: 15_000,
  })

  const dnsQpsQ = useQuery({
    queryKey: qk.metrics({ resolution: rangeSpec.resolution, series: 'dns_qps', from: range }),
    queryFn: () => querySeries('dns_qps'),
    refetchInterval: 15_000,
  })

  const pauseGlobalMutation = useMutation({
    mutationFn: (seconds: number) =>
      api.dns.setPause({
        scope: 'global',
        duration_seconds: seconds,
        reason: `Quick pause (${Math.round(seconds / 60)}m) from Dashboard`,
      }),
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsPauses })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
    },
    onError: (err: unknown) => {
      setActionError(getErrorMessage(err, 'Failed to pause DNS filtering'))
    },
  })

  const clearPauseMutation = useMutation({
    mutationFn: (scope: string) => api.dns.clearPause(scope),
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: qk.dnsPauses })
      void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
    },
    onError: (err: unknown) => {
      setActionError(getErrorMessage(err, 'Failed to resume DNS filtering'))
    },
  })

  const ackAlertMutation = useMutation({
    mutationFn: (id: string) => api.alerts.ack(id),
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
    },
    onError: (err: unknown) => {
      setActionError(getErrorMessage(err, 'Failed to acknowledge alert'))
    },
  })

  const overview = overviewQ.data ?? null
  const wan = overview?.wan ?? null
  const host = overview?.host ?? null
  const dnsStats = dnsStatsQ.data ?? null
  const pauses = pausesQ.data ?? EMPTY_PAUSES
  const devices = devicesQ.data ?? EMPTY_DEVICES
  const discovered = discoveredQ.data ?? EMPTY_DISCOVERED
  const deviceTraffic = deviceTrafficQ.data ?? EMPTY_TRAFFIC
  const alerts: AlertRecord[] = alertsQ.data ?? EMPTY_ALERTS
  const wanRxPts = wanRxQ.data ?? EMPTY_POINTS
  const wanTxPts = wanTxQ.data ?? EMPTY_POINTS
  const wanLatencyPts = wanLatencyQ.data ?? EMPTY_POINTS
  const wanUpPts = wanUpQ.data ?? EMPTY_POINTS
  const dnsQpsPts = dnsQpsQ.data ?? EMPTY_POINTS

  const globalPaused = pauses.some((p) => p.scope === 'global')
  const busyPause = pauseGlobalMutation.isPending || clearPauseMutation.isPending
  const isRefreshing =
    overviewQ.isFetching ||
    wanRxQ.isFetching ||
    wanTxQ.isFetching ||
    wanLatencyQ.isFetching ||
    wanUpQ.isFetching

  const handleRefreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: qk.overview })
    void queryClient.invalidateQueries({ queryKey: qk.dnsStats })
    void queryClient.invalidateQueries({ queryKey: qk.dnsPauses })
    void queryClient.invalidateQueries({ queryKey: qk.monitorDevices })
    void queryClient.invalidateQueries({ queryKey: ['metrics'] })
    void queryClient.invalidateQueries({ queryKey: ['alerts'] })
  }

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

  const liveRxBps = overview?.total_rx_bps ?? (wanRxPts.length > 0 ? wanRxPts[wanRxPts.length - 1].value : 0)
  const liveTxBps = overview?.total_tx_bps ?? (wanTxPts.length > 0 ? wanTxPts[wanTxPts.length - 1].value : 0)

  const topTalkers = useMemo<DeviceTrafficStats[]>(() => {
    const list = [...deviceTraffic]
    list.sort((a, b) => {
      const rateA = a.rx_bps + a.tx_bps
      const rateB = b.rx_bps + b.tx_bps
      if (rateB !== rateA) return rateB - rateA
      return b.total_rx_bytes + b.total_tx_bytes - (a.total_rx_bytes + a.total_tx_bytes)
    })
    return list.slice(0, 6)
  }, [deviceTraffic])

  const wanUptimeSamples = useMemo(() => {
    if (wanUpPts.length > 0) {
      const latencyBySec = new Map<number, number>()
      for (const p of wanLatencyPts) {
        const ms = new Date(p.timestamp).getTime()
        if (Number.isFinite(ms)) {
          latencyBySec.set(Math.round(ms / 1000), p.value)
        }
      }
      const out: { x: number; latencyMs?: number; up?: boolean }[] = []
      const seenSecs = new Set<number>()
      for (const p of wanUpPts) {
        const ms = new Date(p.timestamp).getTime()
        if (!Number.isFinite(ms)) continue
        const sec = Math.round(ms / 1000)
        seenSecs.add(sec)
        const up = p.value >= 0.5
        const lat = latencyBySec.get(sec)
        out.push({
          x: ms,
          up,
          latencyMs: up && lat !== undefined ? lat : undefined,
        })
      }
      for (const p of wanLatencyPts) {
        const ms = new Date(p.timestamp).getTime()
        if (!Number.isFinite(ms)) continue
        const sec = Math.round(ms / 1000)
        if (seenSecs.has(sec)) continue
        out.push({
          x: ms,
          latencyMs: p.value,
          up: p.value >= 0,
        })
      }
      return out
    }
    return wanLatencyPts
      .map((p) => ({
        x: new Date(p.timestamp).getTime(),
        latencyMs: p.value,
        up: p.value >= 0,
      }))
      .filter((p) => Number.isFinite(p.x))
  }, [wanUpPts, wanLatencyPts])

  const wanWindowEndMs = Math.max(wanUpQ.dataUpdatedAt, wanLatencyQ.dataUpdatedAt) || undefined

  const systemWarnings = useMemo(() => {
    const out: string[] = []
    const pushUnique = (msg: string) => {
      const trimmed = msg.trim()
      if (trimmed && !out.includes(trimmed)) out.push(trimmed)
    }
    for (const w of overview?.warnings || []) pushUnique(w)
    for (const w of host?.warnings || []) pushUnique(w)
    return out
  }, [overview, host])

  const warningsKey = systemWarnings.join('|')
  const showWarningsBanner = systemWarnings.length > 0 && dismissedWarningsKey !== warningsKey

  const displayError =
    actionError ||
    (overviewQ.isError ? getErrorMessage(overviewQ.error, 'Failed to load dashboard telemetry') : null)

  const wanStatusLabel = wan ? (wan.up ? 'Online' : 'Offline') : 'Monitoring'
  const wanTone: 'ok' | 'danger' | 'accent' = wan ? (wan.up ? 'ok' : 'danger') : 'accent'
  const blockedPct = dnsStats?.blocked_pct ?? overview?.dns.blocked_pct ?? 0
  const totalQueries = dnsStats?.total_queries ?? overview?.dns.total_queries ?? 0
  const blockedQueries = dnsStats?.blocked_queries ?? overview?.dns.blocked_queries ?? 0
  const cpuPct = host?.cpu_pct ?? 0
  const memPct = host?.mem_pct ?? 0
  const diskPct = host?.disk_pct ?? 0
  const hasCriticalAlert = alerts.some((a) => a.severity === 'critical')
  const upstreams = dnsStats?.upstreams ?? overview?.dns.upstreams ?? []

  return (
    <div className="space-y-4">
      {displayError && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-danger/30 bg-red-500/10 px-4 py-2.5 text-xs text-danger">
          <span>{displayError}</span>
          {actionError && (
            <button
              type="button"
              onClick={() => setActionError(null)}
              className="font-medium underline cursor-pointer"
            >
              Dismiss
            </button>
          )}
        </div>
      )}

      {showWarningsBanner && (
        <div className="rounded-lg border border-warn/35 bg-amber-500/10 px-4 py-3 text-xs text-warn">
          <div className="flex items-start justify-between gap-3">
            <div className="flex min-w-0 items-start gap-2.5">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" />
              <div className="min-w-0 space-y-1">
                <div className="font-semibold text-ink">
                  System Operational{' '}
                  {systemWarnings.length === 1 ? 'Warning' : `Warnings (${systemWarnings.length})`}
                </div>
                <ul className="space-y-1 text-ink-secondary">
                  {systemWarnings.map((w, idx) => (
                    <li key={idx} className="leading-relaxed">
                      {w}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setDismissedWarningsKey(warningsKey)}
              className="shrink-0 rounded-md p-1 text-ink-muted transition hover:bg-surface-hover hover:text-ink cursor-pointer"
              title="Dismiss warning banner"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {/* Top ISP / WAN Health Hero Strip */}
      <Panel
        title={
          <span className="inline-flex items-center gap-2">
            <Globe className="h-4 w-4 text-accent" />
            <span>ISP & WAN Health</span>
            {wan?.interface && (
              <span className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] font-medium text-ink-muted">
                {wan.interface}
              </span>
            )}
          </span>
        }
        subtitle={
          wan?.last_checked
            ? `Last probe ${timeAgo(wan.last_checked)}${wan.last_error ? ` · ${wan.last_error}` : ''}`
            : 'Real-time gateway connectivity and ISP probe history'
        }
        action={
          <>
            <StatusPill tone={wanTone} dot>
              {wanStatusLabel}
            </StatusPill>
            <button
              type="button"
              onClick={handleRefreshAll}
              disabled={isRefreshing}
              className="btn-secondary text-xs"
              title="Refresh telemetry"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-lg border border-line bg-canvas/60 px-3 py-2.5">
              <div className="text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                Public IPv4
              </div>
              <div className="mt-1 truncate font-mono text-xs font-semibold text-ink tabular-nums">
                {wan?.ipv4 || '—'}
              </div>
              {wan?.ipv6 && (
                <div
                  className="mt-0.5 truncate font-mono text-[10px] text-ink-muted tabular-nums"
                  title={wan.ipv6}
                >
                  {wan.ipv6}
                </div>
              )}
            </div>

            <div className="rounded-lg border border-line bg-canvas/60 px-3 py-2.5">
              <div className="text-[10px] font-medium uppercase tracking-wider text-ink-muted">Latency</div>
              <div className="mt-1 text-sm font-semibold text-ink tabular-nums">
                {wan ? `${wan.latency_ms.toFixed(1)} ms` : '—'}
              </div>
              <div className="mt-0.5 text-[10px] text-ink-muted tabular-nums">
                Jitter {wan ? `${wan.jitter_ms.toFixed(1)} ms` : '—'}
              </div>
            </div>

            <div className="rounded-lg border border-line bg-canvas/60 px-3 py-2.5">
              <div className="text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                Packet Loss
              </div>
              <div
                className={`mt-1 text-sm font-semibold tabular-nums ${
                  wan && wan.packet_loss_pct > 2
                    ? 'text-danger'
                    : wan && wan.packet_loss_pct > 0
                      ? 'text-warn'
                      : 'text-ok'
                }`}
              >
                {wan ? `${wan.packet_loss_pct.toFixed(1)}%` : '—'}
              </div>
              <div className="mt-0.5 text-[10px] text-ink-muted">ICMP probe</div>
            </div>

            <div className="rounded-lg border border-line bg-canvas/60 px-3 py-2.5">
              <div className="text-[10px] font-medium uppercase tracking-wider text-ink-muted">Uptime</div>
              <div className="mt-1 text-sm font-semibold text-ok tabular-nums">
                {wan ? `${wan.uptime_pct.toFixed(2)}%` : '—'}
              </div>
              <div className="mt-0.5 text-[10px] text-ink-muted">Rolling probe window</div>
            </div>

            <div className="rounded-lg border border-line bg-canvas/60 px-3 py-2.5">
              <div className="flex items-center gap-1 text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                <ArrowDownLeft className="h-3 w-3 text-ok" />
                Download
              </div>
              <div className="mt-1 text-sm font-semibold text-ink tabular-nums">{formatBps(liveRxBps)}</div>
              <div className="mt-0.5 text-[10px] text-ink-muted">Live Rx rate</div>
            </div>

            <div className="rounded-lg border border-line bg-canvas/60 px-3 py-2.5">
              <div className="flex items-center gap-1 text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                <ArrowUpRight className="h-3 w-3 text-accent" />
                Upload
              </div>
              <div className="mt-1 text-sm font-semibold text-ink tabular-nums">{formatBps(liveTxBps)}</div>
              <div className="mt-0.5 text-[10px] text-ink-muted">Live Tx rate</div>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-medium text-ink-secondary">
                ISP Availability & Latency Strip ({rangeSpec.label})
              </span>
              <span className="text-ink-muted tabular-nums">
                {wanUptimeSamples.length > 0
                  ? `${wanUptimeSamples.length} samples · hover bar for latency`
                  : 'Collecting WAN probe history'}
              </span>
            </div>
            <ISPUptimeBar
              samples={wanUptimeSamples}
              segments={48}
              windowMs={rangeSpec.windowMs}
              windowEndMs={wanWindowEndMs}
            />
          </div>
        </div>
      </Panel>

      {/* Active DNS Pause Banner (when any pause scope is active) */}
      {pauses.length > 0 && (
        <div className="card flex flex-wrap items-center justify-between gap-2 border-warn/30 bg-amber-500/5 px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <StatusPill tone="warn" dot>
              <ShieldOff className="h-3 w-3" />
              DNS Filtering Paused
            </StatusPill>
            {pauses.map((p) => (
              <span
                key={p.scope}
                className="inline-flex items-center gap-2 rounded-full border border-line bg-surface px-2.5 py-0.5 text-[11px] text-ink-secondary tabular-nums"
              >
                <span>
                  <strong className="text-ink">{p.scope}</strong> until{' '}
                  {new Date(p.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                </span>
                <button
                  type="button"
                  onClick={() => clearPauseMutation.mutate(p.scope)}
                  disabled={busyPause}
                  className="inline-flex items-center gap-0.5 font-semibold text-accent hover:underline cursor-pointer"
                >
                  <PlayCircle className="h-3 w-3" />
                  Resume
                </button>
              </span>
            ))}
          </div>
        </div>
      )}

      {/* KPI Metric Row */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        <MetricTile
          label="Active Clients"
          value={clientStats.totalOnline}
          subtext={`${clientStats.onlineKnown}/${clientStats.totalKnown} known · ${clientStats.onlineUnknown} unknown`}
          tone="accent"
          icon={<Laptop className="h-4 w-4" />}
          onClick={() => navigateTo('/clients')}
        />

        <MetricTile
          label="Live Throughput"
          value={formatBps(liveRxBps + liveTxBps)}
          subtext={`↓ ${formatBps(liveRxBps)} · ↑ ${formatBps(liveTxBps)}`}
          tone="ok"
          icon={<Activity className="h-4 w-4" />}
        />

        <MetricTile
          label="DNS Filtering"
          value={`${blockedPct.toFixed(1)}%`}
          subtext={
            <span className="flex items-center justify-between gap-2">
              <span className="truncate">
                {blockedQueries.toLocaleString()} / {totalQueries.toLocaleString()} blocked
              </span>
            </span>
          }
          tone={globalPaused ? 'warn' : 'ok'}
          icon={
            <button
              type="button"
              disabled={busyPause}
              onClick={(e) => {
                e.stopPropagation()
                if (globalPaused) {
                  clearPauseMutation.mutate('global')
                } else {
                  pauseGlobalMutation.mutate(900)
                }
              }}
              className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-semibold transition cursor-pointer ${
                globalPaused
                  ? 'border-accent/30 bg-accent-soft text-accent hover:bg-accent hover:text-white'
                  : 'border-line-strong bg-surface-subtle text-ink-secondary hover:border-warn/50 hover:text-warn'
              }`}
              title={globalPaused ? 'Resume global DNS blocking' : 'Pause global DNS blocking for 15 minutes'}
            >
              {globalPaused ? (
                <>
                  <PlayCircle className="h-3 w-3" />
                  Resume
                </>
              ) : (
                <>
                  <PauseCircle className="h-3 w-3" />
                  Pause 15m
                </>
              )}
            </button>
          }
          onClick={() => navigateTo('/dns')}
        />

        <MetricTile
          label="Unacked Alerts"
          value={alerts.length}
          subtext={
            alerts.length === 0
              ? 'All systems nominal'
              : hasCriticalAlert
                ? 'Critical alert requires review'
                : `Latest ${timeAgo(alerts[0].created_at)}`
          }
          tone={hasCriticalAlert ? 'danger' : alerts.length > 0 ? 'warn' : 'ok'}
          icon={<ShieldAlert className="h-4 w-4" />}
          onClick={() => navigateTo('/alerts')}
        />

        <MetricTile
          label="Host Health"
          value={`CPU ${cpuPct.toFixed(0)}% · RAM ${memPct.toFixed(0)}%`}
          subtext={
            <span className="inline-flex items-center gap-1.5">
              <Clock className="h-3 w-3 shrink-0 text-ink-muted" />
              <span>
                Up {formatUptime(host?.uptime_sec)}
                {typeof host?.load1 === 'number' ? ` · load ${host.load1.toFixed(2)}` : ''}
              </span>
            </span>
          }
          tone={cpuPct >= 85 || memPct >= 85 ? 'warn' : 'neutral'}
          icon={<Server className="h-4 w-4" />}
          onClick={() => navigateTo('/system')}
        />
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel
          title="WAN Throughput"
          subtitle="Download (Rx) and upload (Tx) gateway bandwidth"
          action={
            <div className="flex items-center gap-0.5 rounded-lg border border-line bg-canvas p-0.5 text-[11px]">
              {TIME_RANGES.map((r) => (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => setRange(r.id)}
                  className={`rounded-md px-2 py-0.5 font-medium transition cursor-pointer ${
                    range === r.id
                      ? 'bg-accent text-white'
                      : 'text-ink-muted hover:bg-surface-hover hover:text-ink'
                  }`}
                >
                  {r.label}
                </button>
              ))}
            </div>
          }
        >
          <TimeSeriesChart
            height={236}
            resetKey={range}
            formatValue={(v) => formatBps(v)}
            series={[
              {
                name: 'Download (Rx)',
                color: '#10b981',
                points: toChartPoints(wanRxPts),
              },
              {
                name: 'Upload (Tx)',
                color: '#2e85ff',
                points: toChartPoints(wanTxPts),
              },
            ]}
          />
        </Panel>

        <Panel
          title="WAN Latency & DNS QPS"
          subtitle={
            dnsStats
              ? `${dnsStats.filter_rules.toLocaleString()} filter rules · avg DNS ${dnsStats.avg_latency_ms.toFixed(1)} ms`
              : 'Gateway probe latency and live resolver query rate'
          }
          action={
            <div className="flex items-center gap-0.5 rounded-lg border border-line bg-canvas p-0.5 text-[11px]">
              {(
                [
                  { id: 'both', label: 'Both' },
                  { id: 'latency', label: 'Latency' },
                  { id: 'dns', label: 'DNS QPS' },
                ] as const
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setTelemetryMode(m.id)}
                  className={`rounded-md px-2 py-0.5 font-medium transition cursor-pointer ${
                    telemetryMode === m.id
                      ? 'bg-accent text-white'
                      : 'text-ink-muted hover:bg-surface-hover hover:text-ink'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          }
        >
          {telemetryMode === 'both' ? (
            <div className="space-y-3">
              <TimeSeriesChart
                height={102}
                resetKey={range}
                formatValue={(v) => `${v.toFixed(1)} ms`}
                emptyText="Waiting for WAN latency samples..."
                series={[
                  {
                    name: 'WAN Latency',
                    color: '#f59e0b',
                    points: toChartPoints(wanLatencyPts),
                  },
                ]}
              />
              <div className="border-t border-line pt-2.5">
                <TimeSeriesChart
                  height={102}
                  resetKey={range}
                  formatValue={(v) => `${v.toFixed(1)} q/s`}
                  emptyText="Waiting for DNS QPS samples..."
                  series={[
                    {
                      name: 'DNS QPS',
                      color: '#006fff',
                      points: toChartPoints(dnsQpsPts),
                    },
                  ]}
                />
              </div>
            </div>
          ) : telemetryMode === 'latency' ? (
            <TimeSeriesChart
              height={236}
              resetKey={range}
              formatValue={(v) => `${v.toFixed(1)} ms`}
              emptyText="Waiting for WAN latency samples..."
              series={[
                {
                  name: 'WAN Latency',
                  color: '#f59e0b',
                  points: toChartPoints(wanLatencyPts),
                },
              ]}
            />
          ) : (
            <TimeSeriesChart
              height={236}
              resetKey={range}
              formatValue={(v) => `${v.toFixed(1)} q/s`}
              emptyText="Waiting for DNS QPS samples..."
              series={[
                {
                  name: 'DNS QPS',
                  color: '#006fff',
                  points: toChartPoints(dnsQpsPts),
                },
              ]}
            />
          )}
        </Panel>
      </div>

      {/* Bottom Insights Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Top Active Clients */}
        <Panel
          title="Top Active Clients"
          subtitle="Ranked by live bandwidth, click to open client profile"
          action={
            <button
              type="button"
              onClick={() => navigateTo('/clients')}
              className="text-xs font-medium text-accent hover:underline cursor-pointer"
            >
              All Clients →
            </button>
          }
        >
          {topTalkers.length === 0 ? (
            <p className="py-8 text-center text-xs text-ink-muted">No active client traffic recorded yet.</p>
          ) : (
            <div className="space-y-1.5">
              {topTalkers.map((t, idx) => {
                const label = t.display_name || t.hostname || t.ipv4 || t.mac || `Client ${idx + 1}`
                const totalRate = t.rx_bps + t.tx_bps
                const totalBytes = t.total_rx_bytes + t.total_tx_bytes
                const maxRate = Math.max(1, topTalkers[0].rx_bps + topTalkers[0].tx_bps)
                const pct = totalRate > 0 ? (totalRate / maxRate) * 100 : 12
                const target = t.device_id ? `/clients/${encodeURIComponent(t.device_id)}` : '/clients'
                return (
                  <button
                    key={`${t.device_id || label}-${idx}`}
                    type="button"
                    onClick={() => navigateTo(target)}
                    className="w-full rounded-lg px-2 py-2 text-left transition hover:bg-surface-hover cursor-pointer"
                  >
                    <div className="mb-1 flex items-center justify-between gap-2 text-xs">
                      <div className="flex min-w-0 items-center gap-2">
                        <span
                          className={`h-1.5 w-1.5 shrink-0 rounded-full ${t.online ? 'bg-ok' : 'bg-ink-muted'}`}
                        />
                        <span className="truncate font-medium text-ink">{label}</span>
                        {t.ipv4 && <span className="font-mono text-[11px] text-ink-muted">{t.ipv4}</span>}
                      </div>
                      <span className="shrink-0 font-mono text-xs font-medium text-ink-secondary tabular-nums">
                        {totalRate > 0 ? formatBps(totalRate) : formatBytes(totalBytes)}
                      </span>
                    </div>
                    <ProgressBar percent={pct} colorClass="bg-accent" thresholdColors={false} />
                  </button>
                )
              })}
            </div>
          )}
        </Panel>

        {/* Top Blocked Domains & DNS Upstreams Health */}
        <Panel
          title="DNS Filtering & Upstreams"
          subtitle="Most frequently blocked domains and resolver upstream health"
          action={
            <button
              type="button"
              onClick={() => navigateTo('/dns')}
              className="text-xs font-medium text-accent hover:underline cursor-pointer"
            >
              DNS Log →
            </button>
          }
        >
          <div className="space-y-4">
            <div>
              <div className="mb-2 flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                <span>Top Blocked Domains</span>
                <span className="inline-flex items-center gap-1 normal-case tracking-normal text-ink-secondary">
                  <Shield className="h-3 w-3 text-ok" />
                  {globalPaused ? 'Paused' : 'Active'}
                </span>
              </div>
              {!dnsStats?.top_blocked || dnsStats.top_blocked.length === 0 ? (
                <p className="py-4 text-center text-xs text-ink-muted">No blocked queries recorded yet.</p>
              ) : (
                <div className="space-y-2">
                  {dnsStats.top_blocked.slice(0, 5).map((item) => {
                    const maxCount = Math.max(1, dnsStats.top_blocked[0]?.count || 1)
                    return (
                      <div key={item.key} className="space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="truncate font-mono text-ink">{item.key}</span>
                          <span className="shrink-0 font-mono text-danger tabular-nums">
                            {item.count.toLocaleString()}
                          </span>
                        </div>
                        <ProgressBar
                          percent={(item.count / maxCount) * 100}
                          colorClass="bg-danger"
                          thresholdColors={false}
                        />
                      </div>
                    )
                  })}
                </div>
              )}
            </div>

            {upstreams.length > 0 && (
              <div className="border-t border-line pt-3">
                <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                  DNS Upstreams
                </div>
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {upstreams.slice(0, 4).map((u) => (
                    <div
                      key={u.address}
                      className="flex items-center justify-between gap-2 rounded-lg border border-line bg-canvas/60 px-2.5 py-1.5 text-xs"
                    >
                      <div className="min-w-0">
                        <div
                          className="truncate font-mono text-[11px] font-medium text-ink"
                          title={u.address}
                        >
                          {u.address}
                        </div>
                        <div className="text-[10px] uppercase text-ink-muted">{u.protocol || 'dns'}</div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <span className="font-mono text-[11px] text-ink-secondary tabular-nums">
                          {u.avg_latency_ms.toFixed(0)} ms
                        </span>
                        <StatusPill tone={u.healthy ? 'ok' : 'danger'} dot>
                          {u.healthy ? 'OK' : 'Down'}
                        </StatusPill>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </Panel>

        {/* Recent Unacknowledged Alerts */}
        <Panel
          title="Recent Unacknowledged Alerts"
          subtitle={alerts.length > 0 ? `${alerts.length} pending acknowledgement` : 'No pending alerts'}
          action={
            <button
              type="button"
              onClick={() => navigateTo('/alerts')}
              className="text-xs font-medium text-accent hover:underline cursor-pointer"
            >
              View All →
            </button>
          }
        >
          {alerts.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-8 text-xs text-ink-muted">
              <Check className="mb-1.5 h-5 w-5 text-ok" />
              All caught up — no unacknowledged alerts.
            </div>
          ) : (
            <div className="divide-y divide-line">
              {alerts.slice(0, 5).map((al) => {
                const isAcking = ackAlertMutation.isPending && ackAlertMutation.variables === al.id
                return (
                  <div
                    key={al.id}
                    className="flex items-start justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <StatusPill tone={alertTone(al.severity)}>{al.severity}</StatusPill>
                        <span className="truncate text-xs font-semibold text-ink">{al.title}</span>
                      </div>
                      <p className="mt-1 truncate text-xs text-ink-secondary">{al.message}</p>
                      <span className="text-[10px] text-ink-muted tabular-nums">
                        {timeAgo(al.created_at)}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => ackAlertMutation.mutate(al.id)}
                      disabled={isAcking}
                      className="btn-secondary shrink-0 px-2.5 py-1 text-xs"
                    >
                      {isAcking ? '...' : 'Ack'}
                    </button>
                  </div>
                )
              })}
            </div>
          )}
        </Panel>

        {/* Host Resources */}
        <Panel
          title="Host Resources"
          subtitle={
            overview
              ? `${overview.active_flows.toLocaleString()} active flows · DB ${formatBytes(overview.db_size_bytes)}`
              : 'Gateway appliance CPU, memory, and storage utilization'
          }
          action={
            <button
              type="button"
              onClick={() => navigateTo('/system')}
              className="text-xs font-medium text-accent hover:underline cursor-pointer"
            >
              System Details →
            </button>
          }
        >
          <div className="space-y-3.5">
            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 text-ink-secondary">
                  <Cpu className="h-3.5 w-3.5 text-accent" />
                  CPU Utilization
                </span>
                <span className="font-mono font-semibold text-ink tabular-nums">
                  {cpuPct.toFixed(1)}%
                  {typeof host?.load1 === 'number' ? ` · load ${host.load1.toFixed(2)}` : ''}
                </span>
              </div>
              <ProgressBar percent={cpuPct} colorClass="bg-accent" />
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 text-ink-secondary">
                  <Activity className="h-3.5 w-3.5 text-accent" />
                  Memory
                </span>
                <span className="font-mono font-semibold text-ink tabular-nums">
                  {memPct.toFixed(1)}%
                  {host?.mem_used_bytes && host?.mem_total_bytes
                    ? ` (${formatBytes(host.mem_used_bytes)} / ${formatBytes(host.mem_total_bytes)})`
                    : ''}
                </span>
              </div>
              <ProgressBar percent={memPct} colorClass="bg-accent" />
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 text-ink-secondary">
                  <HardDrive className="h-3.5 w-3.5 text-ok" />
                  Storage / Disk
                </span>
                <span className="font-mono font-semibold text-ink tabular-nums">
                  {diskPct.toFixed(1)}%
                  {host?.disk_used_bytes && host?.disk_total_bytes
                    ? ` (${formatBytes(host.disk_used_bytes)} / ${formatBytes(host.disk_total_bytes)})`
                    : ''}
                </span>
              </div>
              <ProgressBar percent={diskPct} colorClass="bg-ok" />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2.5 text-[11px] text-ink-muted tabular-nums">
              <span>Host uptime: {formatUptime(host?.uptime_sec)}</span>
              {host && (
                <span>
                  Load avg: {host.load1.toFixed(2)} / {host.load5.toFixed(2)} / {host.load15.toFixed(2)}
                </span>
              )}
            </div>
          </div>
        </Panel>
      </div>
    </div>
  )
}
