import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Bell,
  Check,
  CheckCircle2,
  ClipboardList,
  RefreshCw,
  Save,
  Search,
  Sliders,
} from 'lucide-react'
import { AlertRecord, AuditEntry, apiFetch, timeAgo } from '../api'

interface AlertsViewProps {
  refreshTick: number
  onAlertsChanged?: () => void
}

interface AlertsConfig {
  enabled: boolean
  notify_unknown_device: boolean
  notify_watched_offline: boolean
  notify_dns_upstream_down: boolean
  notify_wan_down: boolean
  notify_wan_ip_change: boolean
  notify_prefix_change: boolean
  dhcp_pool_warn_pct: number
  wan_latency_warn_ms: number
  cooldown_sec: number
  db_quota_warn_mb: number
}

type AlertsTab = 'feed' | 'rules' | 'audit'

export function AlertsView({ refreshTick, onAlertsChanged }: AlertsViewProps) {
  const [subTab, setSubTab] = useState<AlertsTab>('feed')
  const [onlyUnacked, setOnlyUnacked] = useState(true)
  const [severityFilter, setSeverityFilter] = useState('all')
  const [auditSearch, setAuditSearch] = useState('')

  const [alerts, setAlerts] = useState<AlertRecord[]>([])
  const [config, setConfig] = useState<AlertsConfig | null>(null)
  const [audit, setAudit] = useState<AuditEntry[]>([])

  const [loading, setLoading] = useState(true)
  const [ackingId, setAckingId] = useState<string | null>(null)
  const [savingConfig, setSavingConfig] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3000)
  }

  const loadAll = useCallback(async () => {
    try {
      const [alRes, cfgRes, audRes] = await Promise.all([
        apiFetch<AlertRecord[]>(`/api/v1/alerts?limit=150&unacked=${onlyUnacked ? 'true' : 'false'}`),
        apiFetch<AlertsConfig>('/api/v1/alerts/config'),
        apiFetch<AuditEntry[]>('/api/v1/audit?limit=150'),
      ])
      setAlerts(Array.isArray(alRes) ? alRes : [])
      setConfig(cfgRes || null)
      setAudit(Array.isArray(audRes) ? audRes : [])
      setError(null)
    } catch (e: any) {
      setError(e?.message || 'Failed to load alerts & audit log')
    } finally {
      setLoading(false)
    }
  }, [onlyUnacked])

  useEffect(() => {
    loadAll()
  }, [loadAll, refreshTick])

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a) => (severityFilter === 'all' ? true : a.severity === severityFilter))
  }, [alerts, severityFilter])

  const filteredAudit = useMemo(() => {
    const q = auditSearch.trim().toLowerCase()
    if (!q) return audit
    return audit.filter(
      (e) =>
        e.actor.toLowerCase().includes(q) ||
        e.action.toLowerCase().includes(q) ||
        e.target.toLowerCase().includes(q) ||
        (e.detail || '').toLowerCase().includes(q),
    )
  }, [audit, auditSearch])

  const ackAlert = async (id: string) => {
    setAckingId(id)
    try {
      await apiFetch(`/api/v1/alerts/${encodeURIComponent(id)}/ack`, { method: 'POST' })
      await loadAll()
      onAlertsChanged?.()
    } catch (e: any) {
      setError(e?.message || 'Failed to acknowledge alert')
    } finally {
      setAckingId(null)
    }
  }

  const saveConfig = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!config) return
    setSavingConfig(true)
    setError(null)
    try {
      await apiFetch('/api/v1/alerts/config', {
        method: 'PUT',
        body: JSON.stringify({
          ...config,
          dhcp_pool_warn_pct: Number(config.dhcp_pool_warn_pct) || 80,
          wan_latency_warn_ms: Number(config.wan_latency_warn_ms) || 150,
          cooldown_sec: Number(config.cooldown_sec) || 300,
          db_quota_warn_mb: Number(config.db_quota_warn_mb) || 1024,
        }),
      })
      showToast('Alert rules and thresholds saved')
    } catch (e: any) {
      setError(e?.message || 'Failed to save alert rules')
    } finally {
      setSavingConfig(false)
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

      {/* Sub-Tabs */}
      <div className="card p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
          {(
            [
              ['feed', 'Alerts Feed', Bell],
              ['rules', 'Rules & Thresholds', Sliders],
              ['audit', 'Config Audit Log', ClipboardList],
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

        <button onClick={loadAll} className="btn-secondary text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* TAB 1: Alerts Feed */}
      {subTab === 'feed' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white p-1 text-xs dark:border-slate-800 dark:bg-slate-900">
              <button
                onClick={() => setOnlyUnacked(true)}
                className={`rounded-md px-3 py-1 font-medium transition ${
                  onlyUnacked ? 'bg-blue-600 text-white' : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                Unacknowledged
              </button>
              <button
                onClick={() => setOnlyUnacked(false)}
                className={`rounded-md px-3 py-1 font-medium transition ${
                  !onlyUnacked ? 'bg-blue-600 text-white' : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                All Alerts
              </button>
            </div>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="input-field w-40 py-1.5 text-xs"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="warning">Warning</option>
              <option value="info">Info</option>
            </select>
          </div>

          <div className="card divide-y divide-slate-200 dark:divide-slate-800">
            {filteredAlerts.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-12 text-xs text-slate-500 dark:text-slate-400">
                <Check className="mb-2 h-6 w-6 text-emerald-500" />
                {onlyUnacked ? 'No unacknowledged alerts.' : 'No alerts recorded yet.'}
              </div>
            ) : (
              filteredAlerts.map((a) => (
                <div key={a.id} className="flex flex-wrap items-start justify-between gap-3 p-4">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                          a.severity === 'critical'
                            ? 'bg-red-500/15 text-red-400'
                            : a.severity === 'warning'
                              ? 'bg-amber-500/15 text-amber-400'
                              : 'bg-blue-500/15 text-blue-400'
                        }`}
                      >
                        {a.severity}
                      </span>
                      <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{a.title}</h4>
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                        {a.rule}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-300">{a.message}</p>
                    <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
                      <span>Triggered {timeAgo(a.created_at)}</span>
                      {a.entity_key && <span className="font-mono">Entity: {a.entity_key}</span>}
                      {a.acknowledged_at && (
                        <span className="text-emerald-500">Acked {timeAgo(a.acknowledged_at)}</span>
                      )}
                      {a.resolved_at && <span className="text-blue-400">Resolved {timeAgo(a.resolved_at)}</span>}
                    </div>
                  </div>
                  {!a.acknowledged_at && (
                    <button
                      onClick={() => ackAlert(a.id)}
                      disabled={ackingId === a.id}
                      className="btn-secondary text-xs shrink-0"
                    >
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                      {ackingId === a.id ? 'Acking...' : 'Acknowledge'}
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Alert Rules & Thresholds */}
      {subTab === 'rules' && config && (
        <form onSubmit={saveConfig} className="card max-w-3xl p-5 space-y-5">
          <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">In-UI Alert Engine Rules</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Configure which network events raise alerts in Shepherd&apos;s live feed
              </p>
            </div>
            <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
              <input
                type="checkbox"
                checked={config.enabled}
                onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
                className="h-4 w-4 rounded"
              />
              Alerts Enabled
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {(
              [
                ['notify_unknown_device', 'New Unknown Device', 'Alert when an unregistered MAC joins the LAN'],
                ['notify_watched_offline', 'Watched Device Offline', 'Alert when a watched device stops responding'],
                ['notify_dns_upstream_down', 'DNS Upstream Degraded', 'Alert when a configured upstream fails health checks'],
                ['notify_wan_down', 'WAN Link Down', 'Alert on sustained WAN connectivity loss'],
                ['notify_wan_ip_change', 'WAN Public IP Changed', 'Alert when ISP assigns a new WAN IPv4/IPv6'],
                ['notify_prefix_change', 'IPv6 PD Prefix Rotated', 'Alert when ISP delegates a new IPv6 /64 prefix'],
              ] as const
            ).map(([key, title, desc]) => (
              <label
                key={key}
                className="flex items-start gap-2.5 rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800"
              >
                <input
                  type="checkbox"
                  checked={config[key]}
                  onChange={(e) => setConfig({ ...config, [key]: e.target.checked })}
                  className="mt-0.5 h-4 w-4 rounded"
                />
                <div>
                  <div className="font-semibold text-slate-800 dark:text-slate-200">{title}</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">{desc}</div>
                </div>
              </label>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-3 border-t border-slate-200 pt-4 sm:grid-cols-2 lg:grid-cols-4 dark:border-slate-800">
            <div>
              <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">DHCP Pool Warn (%)</label>
              <input
                type="number"
                min={10}
                max={100}
                value={config.dhcp_pool_warn_pct}
                onChange={(e) => setConfig({ ...config, dhcp_pool_warn_pct: Number(e.target.value) })}
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">WAN Latency Warn (ms)</label>
              <input
                type="number"
                min={10}
                value={config.wan_latency_warn_ms}
                onChange={(e) => setConfig({ ...config, wan_latency_warn_ms: Number(e.target.value) })}
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Alert Cooldown (sec)</label>
              <input
                type="number"
                min={0}
                value={config.cooldown_sec}
                onChange={(e) => setConfig({ ...config, cooldown_sec: Number(e.target.value) })}
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">DB Quota Warn (MB)</label>
              <input
                type="number"
                min={64}
                value={config.db_quota_warn_mb}
                onChange={(e) => setConfig({ ...config, db_quota_warn_mb: Number(e.target.value) })}
                className="input-field font-mono"
              />
            </div>
          </div>

          <div className="flex justify-end">
            <button type="submit" disabled={savingConfig} className="btn-primary text-xs">
              <Save className="h-3.5 w-3.5" />
              {savingConfig ? 'Saving...' : 'Save Alert Rules'}
            </button>
          </div>
        </form>
      )}

      {/* TAB 3: Config Audit Log */}
      {subTab === 'audit' && (
        <div className="card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 p-4 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Configuration & Auth Audit Log ({filteredAudit.length})
            </h3>
            <div className="relative w-full sm:w-64">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Filter audit entries..."
                className="input-field py-1.5 pl-8 text-xs"
              />
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50/80 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Time</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                {filteredAudit.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                      No audit entries recorded yet.
                    </td>
                  </tr>
                ) : (
                  filteredAudit.map((e) => (
                    <tr key={e.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="px-4 py-2.5 whitespace-nowrap text-slate-500 dark:text-slate-400">
                        {new Date(e.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">{e.actor}</td>
                      <td className="px-4 py-2.5">
                        <span className="rounded bg-blue-500/15 px-2 py-0.5 font-mono text-[11px] text-blue-400">
                          {e.action}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">{e.target}</td>
                      <td className="px-4 py-2.5 text-slate-500 dark:text-slate-400 max-w-xs truncate">{e.detail || '—'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
