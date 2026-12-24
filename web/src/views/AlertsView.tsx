import { useMutation, useQuery } from '@tanstack/react-query'
import {
  AlertTriangle,
  Bell,
  BellOff,
  Check,
  CheckCircle2,
  ClipboardList,
  ExternalLink,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  Sliders,
  X,
} from 'lucide-react'
import React, { useCallback, useMemo, useState } from 'react'
import { useParams } from 'wouter'
import { api, getErrorMessage, timeAgo, type AlertRecord, type AlertsConfig, type AuditEntry } from '../api'
import { DataTable, type UniFiColumnDef } from '../components/ui/DataTable'
import {
  InspectorDrawer,
  MetricTile,
  Panel,
  SegmentedTabs,
  StatusPill,
} from '../components/ui/UniFiPrimitives'
import { qk, queryClient } from '../state/queries'
import { navigateTo } from '../state/router'

type AlertsTab = 'alerts' | 'rules' | 'audit'
type SeverityFilter = 'all' | 'critical' | 'warning' | 'info'

const VALID_TABS: readonly AlertsTab[] = ['alerts', 'rules', 'audit']
const SEVERITIES: readonly SeverityFilter[] = ['all', 'critical', 'warning', 'info']

function isValidTab(value?: string): value is AlertsTab {
  return Boolean(value && (VALID_TABS as readonly string[]).includes(value))
}

function severityTone(severity: string): 'danger' | 'warn' | 'accent' | 'neutral' {
  switch (severity) {
    case 'critical':
      return 'danger'
    case 'warning':
      return 'warn'
    case 'info':
      return 'accent'
    default:
      return 'neutral'
  }
}

function auditActionTone(action: string): 'danger' | 'ok' | 'accent' | 'neutral' {
  const lower = action.toLowerCase()
  if (lower.includes('delete') || lower.includes('revoke') || lower.includes('reject')) return 'danger'
  if (lower.includes('create') || lower.includes('approve') || lower.includes('setup')) return 'ok'
  return 'accent'
}

const RULE_TOGGLES: readonly {
  key: keyof Pick<
    AlertsConfig,
    | 'notify_unknown_device'
    | 'notify_watched_offline'
    | 'notify_dns_upstream_down'
    | 'notify_wan_down'
    | 'notify_wan_ip_change'
    | 'notify_prefix_change'
  >
  title: string
  description: string
}[] = [
  {
    key: 'notify_unknown_device',
    title: 'New Unknown Device',
    description: 'Alert when an unregistered MAC joins the LAN',
  },
  {
    key: 'notify_watched_offline',
    title: 'Watched Device Offline',
    description: 'Alert when a watched device stops responding',
  },
  {
    key: 'notify_dns_upstream_down',
    title: 'DNS Upstream Degraded',
    description: 'Alert when a configured upstream fails health checks',
  },
  {
    key: 'notify_wan_down',
    title: 'WAN Link Down',
    description: 'Alert on sustained WAN connectivity loss',
  },
  {
    key: 'notify_wan_ip_change',
    title: 'WAN Public IP Changed',
    description: 'Alert when ISP assigns a new WAN IPv4/IPv6',
  },
  {
    key: 'notify_prefix_change',
    title: 'IPv6 PD Prefix Rotated',
    description: 'Alert when ISP delegates a new IPv6 /64 prefix',
  },
]

export function AlertsView() {
  const params = useParams<{ tab?: string }>()
  const activeTab: AlertsTab = isValidTab(params.tab) ? params.tab : 'alerts'

  const [onlyUnacked, setOnlyUnacked] = useState(true)
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all')
  const [selectedAlert, setSelectedAlert] = useState<AlertRecord | null>(null)
  const [configDraft, setConfigDraft] = useState<AlertsConfig | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const showToast = useCallback((msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3200)
  }, [])

  const switchTab = useCallback((next: AlertsTab) => {
    navigateTo(`/alerts/${next}`, { replace: true })
  }, [])

  // --- Queries ---
  const alertsQuery = useQuery({
    queryKey: qk.alerts({ unacked: onlyUnacked, limit: 200 }),
    queryFn: () => api.alerts.list({ unacked: onlyUnacked, limit: 200 }),
  })

  const configQuery = useQuery({
    queryKey: qk.alertsConfig,
    queryFn: () => api.alerts.getConfig(),
  })

  const auditQuery = useQuery({
    queryKey: qk.audit(200),
    queryFn: () => api.audit.list({ limit: 200 }),
  })

  const alerts = useMemo(() => alertsQuery.data ?? [], [alertsQuery.data])
  const auditEntries = useMemo(() => auditQuery.data ?? [], [auditQuery.data])
  const configForm = configDraft ?? configQuery.data ?? null

  const filteredAlerts = useMemo(() => {
    if (severityFilter === 'all') return alerts
    return alerts.filter((a) => a.severity === severityFilter)
  }, [alerts, severityFilter])

  // Keep drawer synced with latest query data if alert is still in list
  const inspectedAlert = useMemo(() => {
    if (!selectedAlert) return null
    return alerts.find((a) => a.id === selectedAlert.id) ?? selectedAlert
  }, [selectedAlert, alerts])

  // --- Mutations ---
  const ackMutation = useMutation({
    mutationFn: (id: string) => api.alerts.ack(id),
    onSuccess: (_data, id) => {
      setError(null)
      setSelectedAlert((cur) =>
        cur && cur.id === id ? { ...cur, acknowledged_at: new Date().toISOString() } : cur,
      )
      void queryClient.invalidateQueries({ queryKey: ['alerts'] })
      showToast('Alert acknowledged')
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to acknowledge alert')),
  })

  const updateConfigMutation = useMutation({
    mutationFn: (body: AlertsConfig) => api.alerts.updateConfig(body),
    onSuccess: () => {
      setError(null)
      setConfigDraft(null)
      void queryClient.invalidateQueries({ queryKey: qk.alertsConfig })
      showToast('Alert rules and thresholds saved')
    },
    onError: (err) => setError(getErrorMessage(err, 'Failed to save alert rules')),
  })

  const patchConfig = (patch: Partial<AlertsConfig>) => {
    if (!configForm) return
    setConfigDraft({ ...configForm, ...patch })
  }

  const handleSaveConfig = (e: React.FormEvent) => {
    e.preventDefault()
    if (!configForm) return
    updateConfigMutation.mutate({
      ...configForm,
      dhcp_pool_warn_pct: Number(configForm.dhcp_pool_warn_pct) || 80,
      wan_latency_warn_ms: Number(configForm.wan_latency_warn_ms) || 150,
      cooldown_sec: Math.max(0, Number(configForm.cooldown_sec) || 0),
      db_quota_warn_mb: Number(configForm.db_quota_warn_mb) || 1024,
    })
  }

  // --- Table Columns ---
  const alertColumns = useMemo<UniFiColumnDef<AlertRecord>[]>(
    () => [
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <StatusPill tone={severityTone(row.original.severity)} dot>
            <span className="uppercase">{row.original.severity}</span>
          </StatusPill>
        ),
      },
      {
        id: 'title',
        header: 'Title / Message',
        accessorFn: (a) => `${a.title} ${a.message} ${a.entity_key || ''}`.trim(),
        cell: ({ row }) => {
          const a = row.original
          return (
            <div className="max-w-md min-w-[200px]">
              <div className="truncate font-medium text-ink">{a.title}</div>
              <div className="mt-0.5 truncate text-[11px] text-ink-secondary" title={a.message}>
                {a.message}
              </div>
            </div>
          )
        },
      },
      {
        accessorKey: 'rule',
        header: 'Rule',
        cell: ({ row }) => (
          <span className="rounded border border-line bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary">
            {row.original.rule}
          </span>
        ),
      },
      {
        accessorKey: 'created_at',
        header: 'Time',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap text-[11px] text-ink-secondary tabular-nums"
            title={new Date(row.original.created_at).toLocaleString()}
          >
            {timeAgo(row.original.created_at)}
          </span>
        ),
      },
      {
        id: 'status',
        header: 'Status',
        accessorFn: (a) => (a.resolved_at ? 'resolved' : a.acknowledged_at ? 'acknowledged' : 'unacked'),
        cell: ({ row }) => {
          const a = row.original
          if (a.resolved_at) {
            return (
              <StatusPill tone="accent" dot>
                Resolved
              </StatusPill>
            )
          }
          if (a.acknowledged_at) {
            return (
              <StatusPill tone="ok" dot>
                Acked
              </StatusPill>
            )
          }
          return (
            <StatusPill tone="warn" dot>
              Unacked
            </StatusPill>
          )
        },
      },
      {
        id: 'ack_action',
        header: '',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const a = row.original
          if (a.acknowledged_at) {
            return (
              <span className="text-[11px] text-ink-muted tabular-nums">{timeAgo(a.acknowledged_at)}</span>
            )
          }
          const isPending = ackMutation.isPending && ackMutation.variables === a.id
          return (
            <div className="flex justify-end">
              <button
                type="button"
                disabled={isPending}
                onClick={(e) => {
                  e.stopPropagation()
                  ackMutation.mutate(a.id)
                }}
                className="btn-secondary px-2.5 py-1 text-[11px]"
              >
                <Check className="h-3 w-3 text-ok" />
                {isPending ? 'Acking...' : 'Ack'}
              </button>
            </div>
          )
        },
      },
    ],
    [ackMutation],
  )

  const auditColumns = useMemo<UniFiColumnDef<AuditEntry>[]>(
    () => [
      {
        accessorKey: 'created_at',
        header: 'Time',
        cell: ({ row }) => (
          <div className="whitespace-nowrap tabular-nums">
            <div className="font-mono text-[11px] text-ink">
              {new Date(row.original.created_at).toLocaleString()}
            </div>
            <div className="text-[10px] text-ink-muted">{timeAgo(row.original.created_at)}</div>
          </div>
        ),
      },
      {
        accessorKey: 'actor',
        header: 'Actor',
        cell: ({ row }) => <span className="font-medium text-ink">{row.original.actor}</span>,
      },
      {
        accessorKey: 'action',
        header: 'Action',
        cell: ({ row }) => (
          <StatusPill tone={auditActionTone(row.original.action)}>
            <span className="font-mono">{row.original.action}</span>
          </StatusPill>
        ),
      },
      {
        accessorKey: 'target',
        header: 'Target',
        cell: ({ row }) => (
          <span
            className="block max-w-[220px] truncate font-mono text-ink-secondary"
            title={row.original.target}
          >
            {row.original.target}
          </span>
        ),
      },
      {
        accessorKey: 'detail',
        header: 'Detail',
        cell: ({ row }) => (
          <span className="block max-w-md truncate text-ink-secondary" title={row.original.detail || ''}>
            {row.original.detail || '—'}
          </span>
        ),
      },
    ],
    [],
  )

  const criticalCount = alerts.filter((a) => a.severity === 'critical').length
  const warningCount = alerts.filter((a) => a.severity === 'warning').length
  const unackedInView = alerts.filter((a) => !a.acknowledged_at).length

  const loadError =
    error ||
    (alertsQuery.isError ? getErrorMessage(alertsQuery.error, 'Failed to load alerts') : null) ||
    (configQuery.isError ? getErrorMessage(configQuery.error, 'Failed to load alert rules') : null) ||
    (auditQuery.isError ? getErrorMessage(auditQuery.error, 'Failed to load audit log') : null)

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

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricTile
          label={onlyUnacked ? 'Unacked Alerts' : 'Total Alerts'}
          value={alerts.length}
          subtext={onlyUnacked ? 'Awaiting acknowledgement' : `${unackedInView} unacknowledged`}
          tone={unackedInView > 0 ? 'warn' : 'ok'}
          icon={<Bell className="h-3.5 w-3.5" />}
        />
        <MetricTile
          label="Critical"
          value={criticalCount}
          subtext={criticalCount > 0 ? 'Requires immediate attention' : 'No critical events'}
          tone={criticalCount > 0 ? 'danger' : 'ok'}
          icon={<ShieldAlert className="h-3.5 w-3.5" />}
        />
        <MetricTile
          label="Warnings"
          value={warningCount}
          subtext={warningCount > 0 ? 'Degraded conditions observed' : 'No active warnings'}
          tone={warningCount > 0 ? 'warn' : 'ok'}
          icon={<AlertTriangle className="h-3.5 w-3.5" />}
        />
        <MetricTile
          label="Alert Engine"
          value={configForm?.enabled === false ? 'Paused' : 'Active'}
          subtext={
            configForm
              ? `Cooldown ${configForm.cooldown_sec}s · Pool ${configForm.dhcp_pool_warn_pct}%`
              : 'Loading policy...'
          }
          tone={configForm?.enabled === false ? 'warn' : 'ok'}
          icon={
            configForm?.enabled === false ? (
              <BellOff className="h-3.5 w-3.5" />
            ) : (
              <Sliders className="h-3.5 w-3.5" />
            )
          }
          onClick={() => switchTab('rules')}
        />
      </div>

      {/* Sub-Navigation */}
      <SegmentedTabs<AlertsTab>
        value={activeTab}
        onChange={switchTab}
        tabs={[
          {
            id: 'alerts',
            label: 'Alerts Feed',
            count: alerts.length,
            icon: <Bell className="h-3.5 w-3.5" />,
          },
          {
            id: 'rules',
            label: 'Notification Rules & Thresholds',
            icon: <Sliders className="h-3.5 w-3.5" />,
          },
          {
            id: 'audit',
            label: 'Audit Log',
            count: auditEntries.length,
            icon: <ClipboardList className="h-3.5 w-3.5" />,
          },
        ]}
        rightSlot={
          <button
            type="button"
            onClick={() => {
              void queryClient.invalidateQueries({ queryKey: ['alerts'] })
              void queryClient.invalidateQueries({ queryKey: qk.audit(200) })
            }}
            className="btn-secondary px-2.5 py-1 text-xs"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${
                alertsQuery.isFetching || auditQuery.isFetching ? 'animate-spin' : ''
              }`}
            />
            Refresh
          </button>
        }
      />

      {/* TAB: ALERTS */}
      {activeTab === 'alerts' && (
        <DataTable<AlertRecord>
          data={filteredAlerts}
          columns={alertColumns}
          pageSize={25}
          searchPlaceholder="Search alert title, message, rule, entity..."
          emptyText={onlyUnacked ? 'No unacknowledged alerts.' : 'No alerts match the current filter.'}
          onRowClick={(row) => {
            setError(null)
            setSelectedAlert(row)
          }}
          getRowActive={(row) => inspectedAlert?.id === row.id}
          toolbarRight={
            <>
              <div className="flex items-center rounded-lg border border-line bg-surface p-0.5">
                <button
                  type="button"
                  onClick={() => setOnlyUnacked(true)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition cursor-pointer ${
                    onlyUnacked
                      ? 'bg-accent text-white'
                      : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
                  }`}
                >
                  Unacked
                </button>
                <button
                  type="button"
                  onClick={() => setOnlyUnacked(false)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition cursor-pointer ${
                    !onlyUnacked
                      ? 'bg-accent text-white'
                      : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
                  }`}
                >
                  All
                </button>
              </div>

              <div className="flex items-center rounded-lg border border-line bg-surface p-0.5">
                {SEVERITIES.map((sev) => {
                  const active = severityFilter === sev
                  return (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize transition cursor-pointer ${
                        active
                          ? 'bg-accent text-white'
                          : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
                      }`}
                    >
                      {sev}
                    </button>
                  )
                })}
              </div>
            </>
          }
        />
      )}

      {/* TAB: NOTIFICATION RULES & THRESHOLDS */}
      {activeTab === 'rules' && configForm && (
        <form onSubmit={handleSaveConfig} className="max-w-3xl space-y-4">
          <Panel
            title="In-UI Alert Engine Rules"
            subtitle="Configure which network events raise alerts in Shepherd's live feed"
            action={
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-ink cursor-pointer">
                <input
                  type="checkbox"
                  checked={configForm.enabled}
                  onChange={(e) => patchConfig({ enabled: e.target.checked })}
                  className="h-4 w-4 rounded border-line-strong accent-accent"
                />
                Alerts Enabled
              </label>
            }
          >
            <div className="space-y-5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {RULE_TOGGLES.map((item) => (
                  <label
                    key={item.key}
                    className="flex items-start gap-2.5 rounded-lg border border-line bg-canvas p-3 text-xs transition hover:border-line-strong cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={configForm[item.key]}
                      onChange={(e) => patchConfig({ [item.key]: e.target.checked })}
                      className="mt-0.5 h-4 w-4 rounded border-line-strong accent-accent"
                    />
                    <div>
                      <div className="font-semibold text-ink">{item.title}</div>
                      <div className="mt-0.5 text-[11px] text-ink-secondary">{item.description}</div>
                    </div>
                  </label>
                ))}
              </div>

              <div className="grid grid-cols-1 gap-3 border-t border-line pt-4 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <label className="mb-1 block text-xs text-ink-secondary">DHCP Pool Warn (%)</label>
                  <input
                    type="number"
                    min={10}
                    max={100}
                    value={configForm.dhcp_pool_warn_pct}
                    onChange={(e) => patchConfig({ dhcp_pool_warn_pct: Number(e.target.value) })}
                    className="input-field font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-ink-secondary">WAN Latency Warn (ms)</label>
                  <input
                    type="number"
                    min={10}
                    value={configForm.wan_latency_warn_ms}
                    onChange={(e) => patchConfig({ wan_latency_warn_ms: Number(e.target.value) })}
                    className="input-field font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-ink-secondary">Alert Cooldown (sec)</label>
                  <input
                    type="number"
                    min={0}
                    value={configForm.cooldown_sec}
                    onChange={(e) => patchConfig({ cooldown_sec: Number(e.target.value) })}
                    className="input-field font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-ink-secondary">DB Quota Warn (MB)</label>
                  <input
                    type="number"
                    min={64}
                    value={configForm.db_quota_warn_mb}
                    onChange={(e) => patchConfig({ db_quota_warn_mb: Number(e.target.value) })}
                    className="input-field font-mono tabular-nums"
                  />
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 border-t border-line pt-3">
                {configDraft !== null && (
                  <button
                    type="button"
                    onClick={() => setConfigDraft(null)}
                    className="btn-secondary text-xs"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Reset
                  </button>
                )}
                <button
                  type="submit"
                  disabled={updateConfigMutation.isPending}
                  className="btn-primary text-xs"
                >
                  <Save className="h-3.5 w-3.5" />
                  {updateConfigMutation.isPending ? 'Saving...' : 'Save Alert Rules'}
                </button>
              </div>
            </div>
          </Panel>
        </form>
      )}

      {/* TAB: AUDIT LOG */}
      {activeTab === 'audit' && (
        <DataTable<AuditEntry>
          data={auditEntries}
          columns={auditColumns}
          pageSize={30}
          searchPlaceholder="Search actor, action, target, detail..."
          emptyText="No audit log entries recorded yet."
        />
      )}

      {/* Right-Hand Alert Inspector Drawer */}
      <InspectorDrawer
        open={inspectedAlert !== null}
        onClose={() => {
          setSelectedAlert(null)
          setError(null)
        }}
        error={error}
        title={inspectedAlert?.title ?? ''}
        subtitle={inspectedAlert?.id}
        badge={
          inspectedAlert && (
            <StatusPill tone={severityTone(inspectedAlert.severity)} dot>
              <span className="uppercase">{inspectedAlert.severity}</span>
            </StatusPill>
          )
        }
        footer={
          inspectedAlert && (
            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => {
                  setSelectedAlert(null)
                  setError(null)
                }}
                className="btn-secondary text-xs"
              >
                Close
              </button>
              {!inspectedAlert.acknowledged_at ? (
                <button
                  type="button"
                  disabled={ackMutation.isPending}
                  onClick={() => ackMutation.mutate(inspectedAlert.id)}
                  className="btn-primary text-xs"
                >
                  <Check className="h-3.5 w-3.5" />
                  {ackMutation.isPending ? 'Acknowledging...' : 'Acknowledge Alert'}
                </button>
              ) : (
                <StatusPill tone="ok" dot>
                  Acknowledged {timeAgo(inspectedAlert.acknowledged_at)}
                </StatusPill>
              )}
            </div>
          )
        }
      >
        {inspectedAlert && (
          <div className="space-y-5 text-xs">
            <div className="rounded-lg border border-line bg-canvas p-3.5 leading-relaxed text-ink">
              {inspectedAlert.message}
            </div>

            <dl className="divide-y divide-line rounded-lg border border-line bg-surface">
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Rule</dt>
                <dd className="font-mono text-ink">{inspectedAlert.rule}</dd>
              </div>
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Entity Key</dt>
                <dd className="font-mono text-ink">{inspectedAlert.entity_key || '—'}</dd>
              </div>
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Device</dt>
                <dd>
                  {inspectedAlert.device_id ? (
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedAlert(null)
                        navigateTo(`/clients/${encodeURIComponent(inspectedAlert.device_id || '')}`)
                      }}
                      className="inline-flex items-center gap-1 font-mono text-accent hover:underline cursor-pointer"
                    >
                      {inspectedAlert.device_id}
                      <ExternalLink className="h-3 w-3" />
                    </button>
                  ) : (
                    <span className="text-ink-muted">—</span>
                  )}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Triggered</dt>
                <dd className="text-right tabular-nums">
                  <div className="font-mono text-ink">
                    {new Date(inspectedAlert.created_at).toLocaleString()}
                  </div>
                  <div className="text-[10px] text-ink-muted">{timeAgo(inspectedAlert.created_at)}</div>
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Acknowledged</dt>
                <dd className="text-right tabular-nums">
                  {inspectedAlert.acknowledged_at ? (
                    <>
                      <div className="font-mono text-ok">
                        {new Date(inspectedAlert.acknowledged_at).toLocaleString()}
                      </div>
                      <div className="text-[10px] text-ink-muted">
                        {timeAgo(inspectedAlert.acknowledged_at)}
                      </div>
                    </>
                  ) : (
                    <StatusPill tone="warn">Pending</StatusPill>
                  )}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Resolved</dt>
                <dd className="text-right tabular-nums">
                  {inspectedAlert.resolved_at ? (
                    <>
                      <div className="font-mono text-accent">
                        {new Date(inspectedAlert.resolved_at).toLocaleString()}
                      </div>
                      <div className="text-[10px] text-ink-muted">{timeAgo(inspectedAlert.resolved_at)}</div>
                    </>
                  ) : (
                    <span className="text-ink-muted">Active</span>
                  )}
                </dd>
              </div>
            </dl>
          </div>
        )}
      </InspectorDrawer>
    </div>
  )
}
