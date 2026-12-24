import { useClipboard } from '@mantine/hooks'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Activity,
  ArrowUpRight,
  Cable,
  Check,
  CheckCircle2,
  Copy,
  Edit2,
  Eye,
  Flag,
  Flame,
  Laptop,
  Layers,
  PauseCircle,
  PlayCircle,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Shield,
  ShieldOff,
  Sparkles,
  Trash2,
  Wifi,
} from 'lucide-react'
import React, { useMemo, useState } from 'react'
import { useParams } from 'wouter'
import {
  api,
  formatBps,
  formatBytes,
  getErrorMessage,
  timeAgo,
  type DataFlag,
  type Device,
  type DeviceGroup,
  type DeviceTrafficStats,
  type DiscoveredDevice,
  type DNSPause,
  type FlowRecord,
  type GraphEdge,
  type GraphNode,
  type Lease,
  type MetricPoint,
  type Network,
} from '../api'
import { TimeSeriesChart } from '../components/Charts'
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

interface AttachmentInfo {
  label: string
  kind: 'wifi' | 'wired' | 'direct'
  detail?: string
}

interface ClientDNSInfo {
  total: number
  blocked: number
  blockedPct: number
}

interface KnownClientRow {
  id: string
  online: boolean
  name: string
  hostname: string
  vendor: string
  ipv4: string
  ipv6: string
  macs: string[]
  groups: string[]
  rxBps: number
  txBps: number
  leaseState: string
  isStatic: boolean
  lastSeen?: string
  watchOffline: boolean
  attachment?: AttachmentInfo
  dnsStats?: ClientDNSInfo
  activeFlags: DataFlag[]
  device: Device
  discovered?: DiscoveredDevice
}

interface UnknownClientRow {
  mac: string
  online: boolean
  name: string
  hostname: string
  vendor: string
  ipv4: string
  ipv6: string
  rxBps: number
  txBps: number
  leaseState: string
  lastSeen?: string
  attachment?: AttachmentInfo
  dnsStats?: ClientDNSInfo
  discovered: DiscoveredDevice
}

type ClientsTab = 'known' | 'discovered' | 'groups'
type StatusFilter = 'all' | 'online' | 'offline'
type InspectorTab = 'overview' | 'settings'
type ChartRange = '1h' | '6h' | '24h'

const GROUP_COLOR_SWATCHES = [
  '#006fff',
  '#16a34a',
  '#a855f7',
  '#d97706',
  '#dc2626',
  '#06b6d4',
  '#ec4899',
  '#6366f1',
]

const emptyGroup = (): DeviceGroup => ({
  name: '',
  description: '',
  color: '#006fff',
  firewall_zone: '',
  dns_profile: { blocking_enabled: true, upstream_override: '' },
})

const emptyDevice = (): Device => ({
  id: '',
  hostname: '',
  display_name: '',
  device_type: '',
  notes: '',
  macs: [],
  reservations: [],
  aliases: [],
  groups: [],
  watch_offline: false,
  dns_policy: { blocking_mode: 'inherit', custom_rules: [] },
})

function cloneDevice(dev: Device): Device {
  return {
    ...emptyDevice(),
    ...dev,
    macs: [...(dev.macs || [])],
    reservations: (dev.reservations || []).map((r) => ({ ...r })),
    aliases: [...(dev.aliases || [])],
    groups: [...(dev.groups || [])],
    dns_policy: {
      blocking_mode: dev.dns_policy?.blocking_mode || 'inherit',
      custom_rules: [...(dev.dns_policy?.custom_rules || [])],
    },
  }
}

function formatLinkSpeedShort(mbps?: number): string {
  if (!mbps || mbps <= 0) return ''
  if (mbps >= 1000) {
    const g = mbps / 1000
    return Number.isInteger(g) ? `${g}G` : `${g.toFixed(1)}G`
  }
  return `${mbps}M`
}

function CopyButton({ value, label }: { value: string; label?: string }) {
  const clipboard = useClipboard({ timeout: 1500 })
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation()
        clipboard.copy(value)
      }}
      title={clipboard.copied ? 'Copied' : `Copy ${label ?? value}`}
      className="inline-flex items-center gap-1 rounded p-1 text-ink-muted transition hover:bg-surface-hover hover:text-ink cursor-pointer"
    >
      {clipboard.copied ? <Check className="h-3 w-3 text-ok" /> : <Copy className="h-3 w-3" />}
    </button>
  )
}

function AttachmentBadge({ attachment }: { attachment?: AttachmentInfo }) {
  if (!attachment) return <span className="text-ink-muted">—</span>
  const tone = attachment.kind === 'wifi' ? 'accent' : attachment.kind === 'wired' ? 'ok' : 'neutral'
  return (
    <span title={attachment.detail || attachment.label}>
      <StatusPill tone={tone}>
        {attachment.kind === 'wifi' ? (
          <Wifi className="h-3 w-3 shrink-0" />
        ) : (
          <Cable className="h-3 w-3 shrink-0" />
        )}
        <span className="max-w-[165px] truncate">{attachment.label}</span>
      </StatusPill>
    </span>
  )
}

function buildDevicePayload(draft: Device, macs: string, aliases: string, customRules: string): Device {
  return {
    ...draft,
    hostname: draft.hostname.trim(),
    display_name: draft.display_name?.trim() || '',
    device_type: draft.device_type?.trim() || '',
    notes: draft.notes?.trim() || '',
    macs: macs
      .split(/[,\n\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    aliases: aliases
      .split(/[,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean),
    reservations: (draft.reservations || []).filter((r) => r.network_id && (r.ipv4 || r.ipv6_interface_id)),
    dns_policy: {
      blocking_mode: draft.dns_policy?.blocking_mode || 'inherit',
      custom_rules: customRules
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean),
    },
  }
}

function DeviceInspectorDrawer({
  row,
  groups,
  networks,
  groupColorMap,
  pauses,
  error,
  onClose,
  onError,
  onToast,
}: {
  row: KnownClientRow
  groups: DeviceGroup[]
  networks: Network[]
  groupColorMap: Map<string, string>
  pauses: DNSPause[]
  error?: string | null
  onClose: () => void
  onError: (msg: string | null) => void
  onToast: (msg: string) => void
}) {
  const device = row.device
  const initialDraft = useMemo(() => cloneDevice(device), [device])

  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('overview')
  const [devChartRange, setDevChartRange] = useState<ChartRange>('1h')
  const [editDev, setEditDev] = useState<Device>(() => initialDraft)
  const [macsText, setMacsText] = useState(() => initialDraft.macs.join(', '))
  const [aliasesText, setAliasesText] = useState(() => initialDraft.aliases.join(', '))
  const [customRulesText, setCustomRulesText] = useState(() =>
    initialDraft.dns_policy.custom_rules.join('\n'),
  )
  const [confirmDeleteDev, setConfirmDeleteDev] = useState(false)

  // Inline Data Quality Flag state inside Inspector Overview
  const [flagFormOpen, setFlagFormOpen] = useState(false)
  const [flagReason, setFlagReason] = useState('outdated')
  const [flagField, setFlagField] = useState('')
  const [flagNote, setFlagNote] = useState('')

  const flowsQ = useQuery({
    queryKey: qk.deviceFlows(device.id),
    queryFn: () => api.monitor.deviceFlows(device.id),
    refetchInterval: 10_000,
  })

  const metricResolution = devChartRange === '1h' ? '10s' : '1m'
  const rangeHours = devChartRange === '24h' ? 24 : devChartRange === '6h' ? 6 : 1

  const devRxQ = useQuery({
    queryKey: qk.metrics({
      series: 'device_rx_bps',
      label: device.id,
      resolution: metricResolution,
      from: devChartRange,
    }),
    queryFn: () => {
      const now = new Date()
      const from = new Date(now.getTime() - rangeHours * 3600 * 1000).toISOString()
      return api.metrics.query({
        series: 'device_rx_bps',
        label: device.id,
        resolution: metricResolution,
        from,
        to: now.toISOString(),
      })
    },
    refetchInterval: 15_000,
  })

  const devTxQ = useQuery({
    queryKey: qk.metrics({
      series: 'device_tx_bps',
      label: device.id,
      resolution: metricResolution,
      from: devChartRange,
    }),
    queryFn: () => {
      const now = new Date()
      const from = new Date(now.getTime() - rangeHours * 3600 * 1000).toISOString()
      return api.metrics.query({
        series: 'device_tx_bps',
        label: device.id,
        resolution: metricResolution,
        from,
        to: now.toISOString(),
      })
    },
    refetchInterval: 15_000,
  })

  const updateDeviceMutation = useMutation({
    mutationFn: (payload: Device) => api.devices.update(device.id, payload),
    onSuccess: (_data, payload) => {
      onError(null)
      onToast(`Saved "${payload.display_name || payload.hostname}"`)
      void queryClient.invalidateQueries({ queryKey: qk.devices })
      void queryClient.invalidateQueries({ queryKey: qk.discovered })
      void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
      void queryClient.invalidateQueries({ queryKey: qk.monitorDevices })
    },
    onError: (e: unknown) => onError(getErrorMessage(e, 'Failed to save device')),
  })

  const deleteDeviceMutation = useMutation({
    mutationFn: () => api.devices.delete(device.id),
    onSuccess: () => {
      onError(null)
      onClose()
      onToast('Device deleted')
      void queryClient.invalidateQueries({ queryKey: qk.devices })
      void queryClient.invalidateQueries({ queryKey: qk.discovered })
      void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
      void queryClient.invalidateQueries({ queryKey: qk.monitorDevices })
    },
    onError: (e: unknown) => onError(getErrorMessage(e, 'Failed to delete device')),
  })

  const pauseMutation = useMutation({
    mutationFn: async (currentlyPaused: boolean) => {
      const scope = `device:${device.id}`
      if (currentlyPaused) {
        await api.dns.clearPause(scope)
        return false
      }
      await api.dns.setPause({
        scope,
        duration_seconds: 900,
        reason: `Paused 15m for ${device.hostname}`,
      })
      return true
    },
    onSuccess: (paused) => {
      onError(null)
      onToast(paused ? 'DNS blocking paused for 15 minutes' : 'DNS blocking resumed')
      void queryClient.invalidateQueries({ queryKey: qk.dnsPauses })
    },
    onError: (e: unknown) => onError(getErrorMessage(e, 'Failed to update device DNS pause')),
  })

  const createFlagMutation = useMutation({
    mutationFn: (body: { reason: string; field?: string; note: string }) =>
      api.flags.create({
        target_kind: 'device',
        target_id: device.id,
        reason: body.reason,
        field: body.field,
        note: body.note,
      }),
    onSuccess: () => {
      onError(null)
      setFlagFormOpen(false)
      setFlagReason('outdated')
      setFlagField('')
      setFlagNote('')
      onToast(`Flagged "${device.display_name || device.hostname}" for review`)
      void queryClient.invalidateQueries({ queryKey: ['flags'] })
    },
    onError: (e: unknown) => onError(getErrorMessage(e, 'Failed to create data quality flag')),
  })

  const flows: FlowRecord[] = Array.isArray(flowsQ.data) ? flowsQ.data : []
  const devRxPts: MetricPoint[] = Array.isArray(devRxQ.data) ? devRxQ.data : []
  const devTxPts: MetricPoint[] = Array.isArray(devTxQ.data) ? devTxQ.data : []
  const activeDevicePause = pauses.find((p) => p.scope === `device:${device.id}`)

  const handleSaveSettings = (e: React.FormEvent) => {
    e.preventDefault()
    if (!editDev.hostname.trim()) return
    updateDeviceMutation.mutate(buildDevicePayload(editDev, macsText, aliasesText, customRulesText))
  }

  return (
    <InspectorDrawer
      open
      onClose={onClose}
      error={error}
      widthClass="max-w-[520px]"
      title={row.name}
      subtitle={`${device.hostname} · ${device.id}`}
      badge={
        <StatusPill tone={row.online ? 'ok' : 'neutral'} dot>
          {row.online ? 'Online' : 'Offline'}
        </StatusPill>
      }
      footer={
        inspectorTab === 'settings' ? (
          <div className="flex items-center justify-between gap-2">
            {confirmDeleteDev ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={deleteDeviceMutation.isPending}
                  onClick={() => deleteDeviceMutation.mutate()}
                  className="btn-danger text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {deleteDeviceMutation.isPending ? 'Deleting...' : 'Confirm Delete'}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmDeleteDev(false)}
                  className="btn-secondary text-xs"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmDeleteDev(true)}
                className="btn-secondary text-xs text-danger"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Delete
              </button>
            )}
            <div className="flex items-center gap-2">
              <button type="button" onClick={onClose} className="btn-secondary text-xs">
                Close
              </button>
              <button
                type="submit"
                form="device-inspector-settings-form"
                disabled={updateDeviceMutation.isPending}
                className="btn-primary text-xs"
              >
                <Save className="h-3.5 w-3.5" />
                {updateDeviceMutation.isPending ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </div>
        ) : undefined
      }
    >
      <div className="space-y-4">
        <SegmentedTabs<InspectorTab>
          value={inspectorTab}
          onChange={setInspectorTab}
          tabs={[
            { id: 'overview', label: 'Overview' },
            { id: 'settings', label: 'Settings' },
          ]}
        />

        {inspectorTab === 'overview' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={pauseMutation.isPending}
                onClick={() => pauseMutation.mutate(Boolean(activeDevicePause))}
                className={activeDevicePause ? 'btn-primary text-xs' : 'btn-secondary text-xs'}
              >
                {activeDevicePause ? (
                  <>
                    <PlayCircle className="h-3.5 w-3.5" />
                    Resume DNS (
                    {new Date(activeDevicePause.until).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                    )
                  </>
                ) : (
                  <>
                    <PauseCircle className="h-3.5 w-3.5 text-warn" />
                    Pause DNS 15m
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => setFlagFormOpen((o) => !o)}
                className="btn-secondary text-xs text-warn"
              >
                <Flag className="h-3.5 w-3.5" />
                {flagFormOpen ? 'Close Flag Form' : 'Flag Data'}
              </button>
            </div>

            {(row.activeFlags.length > 0 || flagFormOpen) && (
              <div className="space-y-2.5 rounded-lg border border-line bg-surface-subtle/60 p-3">
                {row.activeFlags.map((f) => (
                  <div
                    key={f.id}
                    className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-[11px] text-warn"
                  >
                    <div className="flex flex-wrap items-center gap-1.5 font-semibold">
                      <Flag className="h-3 w-3 shrink-0" />
                      <span className="uppercase">{f.reason.replace(/_/g, ' ')}</span>
                      {f.field && <span className="font-mono opacity-80">({f.field})</span>}
                      <span className="ml-auto font-normal text-ink-muted">
                        {f.reported_by} · {timeAgo(f.created_at)}
                      </span>
                    </div>
                    {f.note && <div className="mt-1 text-ink">{f.note}</div>}
                  </div>
                ))}

                {flagFormOpen && (
                  <div className="space-y-2.5 pt-1">
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-[11px] font-medium text-ink-secondary">
                          Reason
                        </label>
                        <select
                          value={flagReason}
                          onChange={(e) => setFlagReason(e.target.value)}
                          className="input-field py-1.5 text-xs"
                        >
                          <option value="outdated">Outdated</option>
                          <option value="possibly_incorrect">Possibly Incorrect</option>
                          <option value="stale">Stale</option>
                          <option value="duplicate">Duplicate</option>
                          <option value="missing_metadata">Missing Metadata</option>
                        </select>
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] font-medium text-ink-secondary">
                          Field (optional)
                        </label>
                        <input
                          value={flagField}
                          onChange={(e) => setFlagField(e.target.value)}
                          placeholder="e.g. reservations, macs"
                          className="input-field py-1.5 font-mono text-xs"
                        />
                      </div>
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] font-medium text-ink-secondary">Note *</label>
                      <input
                        value={flagNote}
                        onChange={(e) => setFlagNote(e.target.value)}
                        placeholder="Describe what appears outdated or incorrect..."
                        className="input-field py-1.5 text-xs"
                      />
                    </div>
                    <div className="flex justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => setFlagFormOpen(false)}
                        className="btn-secondary px-2.5 py-1 text-xs"
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        disabled={createFlagMutation.isPending || !flagNote.trim()}
                        onClick={() =>
                          createFlagMutation.mutate({
                            reason: flagReason,
                            field: flagField.trim() || undefined,
                            note: flagNote.trim(),
                          })
                        }
                        className="btn-primary px-2.5 py-1 text-xs"
                      >
                        <Flag className="h-3 w-3" />
                        {createFlagMutation.isPending ? 'Submitting...' : 'Submit Flag'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="divide-y divide-line rounded-lg border border-line bg-surface-subtle/40 text-xs">
              <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                <span className="text-ink-muted">IPv4 Address</span>
                <div className="flex items-center gap-1.5 font-mono text-ink tabular-nums">
                  <span>{row.ipv4 || '—'}</span>
                  {row.isStatic && <StatusPill tone="accent">Static</StatusPill>}
                  {row.ipv4 && <CopyButton value={row.ipv4} label="IPv4" />}
                </div>
              </div>

              {row.ipv6 && (
                <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                  <span className="text-ink-muted">IPv6 Address</span>
                  <div className="flex items-center gap-1 font-mono text-[11px] text-ink tabular-nums min-w-0">
                    <span className="truncate">{row.ipv6}</span>
                    <CopyButton value={row.ipv6} label="IPv6" />
                  </div>
                </div>
              )}

              <div className="flex items-start justify-between gap-2 px-3.5 py-2.5">
                <span className="pt-0.5 text-ink-muted">MAC Address{row.macs.length > 1 ? 'es' : ''}</span>
                <div className="flex flex-col items-end gap-1 font-mono text-[11px] text-ink tabular-nums">
                  {row.macs.length === 0 ? (
                    <span className="text-ink-muted">—</span>
                  ) : (
                    row.macs.map((mac) => (
                      <span key={mac} className="inline-flex items-center gap-1">
                        <span>{mac}</span>
                        <CopyButton value={mac} label="MAC" />
                      </span>
                    ))
                  )}
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                <span className="text-ink-muted">Topology Attachment</span>
                <AttachmentBadge attachment={row.attachment} />
              </div>

              <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                <span className="text-ink-muted">Groups</span>
                <div className="flex flex-wrap justify-end gap-1">
                  {row.groups.length === 0 ? (
                    <span className="text-ink-muted">None</span>
                  ) : (
                    row.groups.map((g) => (
                      <span
                        key={g}
                        className="inline-flex items-center gap-1 rounded-full border border-line bg-surface px-2 py-0.5 text-[11px] font-medium text-ink"
                      >
                        <span
                          className="h-1.5 w-1.5 rounded-full"
                          style={{ backgroundColor: groupColorMap.get(g) || '#006fff' }}
                        />
                        {g}
                      </span>
                    ))
                  )}
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                <span className="text-ink-muted">Vendor / Type</span>
                <span className="text-ink">{row.vendor || '—'}</span>
              </div>

              <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                <span className="text-ink-muted">DNS Activity</span>
                <span className="font-mono text-ink tabular-nums">
                  {row.dnsStats && row.dnsStats.total > 0
                    ? `${row.dnsStats.total.toLocaleString()} queries (${row.dnsStats.blockedPct.toFixed(1)}% blocked)`
                    : 'No queries recorded'}
                </span>
              </div>

              <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
                <span className="text-ink-muted">Last Seen</span>
                <span className="text-ink tabular-nums">
                  {row.online ? 'Active now' : timeAgo(row.lastSeen)}
                </span>
              </div>
            </div>

            <div className="space-y-2 rounded-lg border border-line bg-surface p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                    <Activity className="h-3.5 w-3.5 text-ok" />
                    Live Bandwidth (Rx / Tx)
                  </h4>
                  <p className="font-mono text-[11px] text-ink-muted tabular-nums">
                    Now: ↓ {formatBps(row.rxBps)} · ↑ {formatBps(row.txBps)}
                  </p>
                </div>
                <div className="inline-flex items-center gap-0.5 rounded-lg border border-line bg-surface-subtle p-0.5 text-[11px]">
                  {(['1h', '6h', '24h'] as const).map((r) => (
                    <button
                      key={r}
                      type="button"
                      onClick={() => setDevChartRange(r)}
                      className={`rounded px-2 py-0.5 font-medium transition cursor-pointer ${
                        devChartRange === r ? 'bg-accent text-white' : 'text-ink-muted hover:text-ink'
                      }`}
                    >
                      {r}
                    </button>
                  ))}
                </div>
              </div>
              <TimeSeriesChart
                height={155}
                resetKey={devChartRange}
                formatValue={(v) => formatBps(v)}
                emptyText={
                  devRxQ.isLoading || devTxQ.isLoading
                    ? 'Loading bandwidth telemetry...'
                    : 'No historical bandwidth samples recorded yet.'
                }
                series={[
                  {
                    name: 'Download (Rx)',
                    color: '#22c55e',
                    points: devRxPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
                  },
                  {
                    name: 'Upload (Tx)',
                    color: '#2e85ff',
                    points: devTxPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
                  },
                ]}
              />
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                  <ArrowUpRight className="h-3.5 w-3.5 text-accent" />
                  Active Conntrack Flows
                </h4>
                <span className="font-mono text-[11px] text-ink-muted tabular-nums">{flows.length}</span>
              </div>

              {flowsQ.isLoading ? (
                <p className="py-4 text-center text-xs text-ink-muted">Loading active flows...</p>
              ) : flows.length === 0 ? (
                <p className="rounded-lg border border-dashed border-line p-4 text-center text-xs text-ink-muted">
                  No active conntrack flows observed for this device.
                </p>
              ) : (
                <div className="max-h-56 overflow-y-auto rounded-lg border border-line">
                  <table className="w-full border-collapse text-left text-[11px]">
                    <thead className="sticky top-0 border-b border-line bg-surface-subtle text-[10px] uppercase tracking-wider text-ink-muted">
                      <tr>
                        <th className="px-3 py-2">Destination</th>
                        <th className="px-3 py-2">Proto</th>
                        <th className="px-3 py-2 text-right">Traffic</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line font-mono tabular-nums">
                      {flows.map((fl, i) => {
                        const host = fl.dst_domain || fl.dst_ip || '—'
                        const bytes = fl.rx_bytes + fl.tx_bytes
                        const bps = fl.rx_bps + fl.tx_bps
                        return (
                          <tr
                            key={`${fl.proto}-${fl.src_ip}:${fl.src_port}-${fl.dst_ip}:${fl.dst_port}-${i}`}
                            className="hover:bg-surface-hover"
                          >
                            <td className="max-w-[240px] truncate px-3 py-1.5 text-ink" title={host}>
                              {host}
                              {fl.dst_port ? `:${fl.dst_port}` : ''}
                            </td>
                            <td className="px-3 py-1.5 uppercase text-ink-muted">{fl.proto}</td>
                            <td className="px-3 py-1.5 text-right text-ink-secondary">
                              {bps > 0 ? formatBps(bps) : formatBytes(bytes)}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}

        {inspectorTab === 'settings' && (
          <form id="device-inspector-settings-form" onSubmit={handleSaveSettings} className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">Hostname *</label>
                <input
                  required
                  value={editDev.hostname}
                  onChange={(e) => setEditDev({ ...editDev, hostname: e.target.value })}
                  placeholder="e.g. nanami"
                  className="input-field font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">Display Name</label>
                <input
                  value={editDev.display_name || ''}
                  onChange={(e) => setEditDev({ ...editDev, display_name: e.target.value })}
                  placeholder="Friendly label"
                  className="input-field"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">Device Type</label>
                <input
                  value={editDev.device_type || ''}
                  onChange={(e) => setEditDev({ ...editDev, device_type: e.target.value })}
                  placeholder="e.g. server, workstation, ap"
                  className="input-field"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">DNS Aliases</label>
                <input
                  value={aliasesText}
                  onChange={(e) => setAliasesText(e.target.value)}
                  placeholder="media, plex"
                  className="input-field font-mono"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                MAC Addresses (comma-separated)
              </label>
              <input
                value={macsText}
                onChange={(e) => setMacsText(e.target.value)}
                placeholder="aa:bb:cc:dd:ee:ff"
                className="input-field font-mono"
              />
            </div>

            <div className="space-y-2 border-t border-line pt-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-ink">Static IPv4 / IPv6 Reservations</span>
                <button
                  type="button"
                  onClick={() =>
                    setEditDev({
                      ...editDev,
                      reservations: [
                        ...(editDev.reservations || []),
                        { network_id: networks[0]?.id || '', ipv4: '', ipv6_interface_id: '' },
                      ],
                    })
                  }
                  className="text-xs font-medium text-accent hover:underline cursor-pointer"
                >
                  + Add Reservation
                </button>
              </div>

              {(editDev.reservations || []).length === 0 ? (
                <p className="text-xs text-ink-muted">No static reservations configured.</p>
              ) : (
                <div className="space-y-2">
                  {(editDev.reservations || []).map((res, idx) => (
                    <div key={idx} className="grid grid-cols-12 items-center gap-1.5">
                      <select
                        value={res.network_id}
                        onChange={(e) => {
                          const next = [...editDev.reservations]
                          next[idx] = { ...next[idx], network_id: e.target.value }
                          setEditDev({ ...editDev, reservations: next })
                        }}
                        className="input-field col-span-4 px-2 text-xs"
                      >
                        <option value="">Network...</option>
                        {networks.map((n) => (
                          <option key={n.id} value={n.id}>
                            {n.name}
                          </option>
                        ))}
                      </select>
                      <input
                        value={res.ipv4 || ''}
                        onChange={(e) => {
                          const next = [...editDev.reservations]
                          next[idx] = { ...next[idx], ipv4: e.target.value }
                          setEditDev({ ...editDev, reservations: next })
                        }}
                        placeholder="192.168.1.50"
                        className="input-field col-span-4 px-2 font-mono text-xs"
                      />
                      <input
                        value={res.ipv6_interface_id || ''}
                        onChange={(e) => {
                          const next = [...editDev.reservations]
                          next[idx] = { ...next[idx], ipv6_interface_id: e.target.value }
                          setEditDev({ ...editDev, reservations: next })
                        }}
                        placeholder="::50"
                        className="input-field col-span-3 px-2 font-mono text-xs"
                      />
                      <button
                        type="button"
                        onClick={() =>
                          setEditDev({
                            ...editDev,
                            reservations: editDev.reservations.filter((_, i) => i !== idx),
                          })
                        }
                        className="col-span-1 flex justify-center text-ink-muted hover:text-danger cursor-pointer"
                        aria-label="Remove reservation"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border-t border-line pt-3">
              <label className="mb-1.5 block text-xs font-semibold text-ink">Groups</label>
              <div className="flex flex-wrap gap-1.5">
                {groups.length === 0 ? (
                  <span className="text-xs text-ink-muted">No groups defined yet.</span>
                ) : (
                  groups.map((g) => {
                    const checked = (editDev.groups || []).includes(g.name)
                    return (
                      <button
                        key={g.name}
                        type="button"
                        onClick={() => {
                          const next = checked
                            ? editDev.groups.filter((x) => x !== g.name)
                            : [...editDev.groups, g.name]
                          setEditDev({ ...editDev, groups: next })
                        }}
                        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition cursor-pointer ${
                          checked
                            ? 'border-accent bg-accent-soft text-accent'
                            : 'border-line text-ink-secondary hover:border-line-strong'
                        }`}
                      >
                        <span
                          className="h-1.5 w-1.5 rounded-full"
                          style={{ backgroundColor: g.color || '#006fff' }}
                        />
                        {g.name}
                      </button>
                    )
                  })
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 border-t border-line pt-3 sm:grid-cols-2">
              <label className="flex items-center gap-2.5 rounded-lg border border-line bg-surface-subtle/40 p-3 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(editDev.watch_offline)}
                  onChange={(e) => setEditDev({ ...editDev, watch_offline: e.target.checked })}
                  className="h-4 w-4 rounded accent-accent"
                />
                <div>
                  <div className="font-medium text-ink">Watch Offline</div>
                  <div className="text-[11px] text-ink-muted">Alert if device goes offline</div>
                </div>
              </label>

              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">DNS Blocking Mode</label>
                <select
                  value={editDev.dns_policy?.blocking_mode || 'inherit'}
                  onChange={(e) =>
                    setEditDev({
                      ...editDev,
                      dns_policy: { ...editDev.dns_policy, blocking_mode: e.target.value },
                    })
                  }
                  className="input-field"
                >
                  <option value="inherit">Inherit (Group / Global)</option>
                  <option value="enabled">Force Enabled</option>
                  <option value="disabled">Bypass Blocking</option>
                </select>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Per-Device Custom DNS Rules (one per line)
              </label>
              <textarea
                rows={3}
                value={customRulesText}
                onChange={(e) => setCustomRulesText(e.target.value)}
                placeholder="@@||allowed.example.com^"
                className="input-field font-mono text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Notes</label>
              <input
                value={editDev.notes || ''}
                onChange={(e) => setEditDev({ ...editDev, notes: e.target.value })}
                placeholder="Optional notes"
                className="input-field"
              />
            </div>
          </form>
        )}
      </div>
    </InspectorDrawer>
  )
}

export function ClientsView() {
  const params = useParams<{ id?: string }>()
  const routeDeviceId = useMemo(() => {
    if (!params.id) return null
    try {
      return decodeURIComponent(params.id)
    } catch {
      return params.id
    }
  }, [params.id])

  const [activeTab, setActiveTab] = useState<ClientsTab>('known')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [groupFilter, setGroupFilter] = useState<string>('all')
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3500)
  }

  // Primary TanStack Queries
  const devicesQ = useQuery({
    queryKey: qk.devices,
    queryFn: () => api.devices.list(),
  })
  const discoveredQ = useQuery({
    queryKey: qk.discovered,
    queryFn: () => api.discovered.list(),
  })
  const leasesQ = useQuery({
    queryKey: qk.leases(true),
    queryFn: () => api.leases.list(),
  })
  const monDevicesQ = useQuery({
    queryKey: qk.monitorDevices,
    queryFn: () => api.monitor.devices(),
    refetchInterval: 10_000,
  })
  const groupsQ = useQuery({
    queryKey: qk.groups,
    queryFn: () => api.groups.list(),
  })
  const networksQ = useQuery({
    queryKey: qk.networks,
    queryFn: () => api.networks.list(),
  })
  const pausesQ = useQuery({
    queryKey: qk.dnsPauses,
    queryFn: () => api.dns.listPauses(),
  })
  const topoQ = useQuery({
    queryKey: qk.topologyGraph,
    queryFn: () => api.topology.graph(),
  })
  const dnsDevicesQ = useQuery({
    queryKey: qk.dnsDevices,
    queryFn: () => api.dns.devices(),
  })
  const flagsQ = useQuery({
    queryKey: qk.flags({ status: 'active', target_kind: 'device' }),
    queryFn: () => api.flags.list({ status: 'active', target_kind: 'device' }),
  })

  const devices = useMemo(() => (Array.isArray(devicesQ.data) ? devicesQ.data : []), [devicesQ.data])
  const discovered = useMemo(
    () => (Array.isArray(discoveredQ.data) ? discoveredQ.data : []),
    [discoveredQ.data],
  )
  const leases = useMemo(() => (Array.isArray(leasesQ.data) ? leasesQ.data : []), [leasesQ.data])
  const monDevices = useMemo(
    () => (Array.isArray(monDevicesQ.data) ? monDevicesQ.data : []),
    [monDevicesQ.data],
  )
  const groups = useMemo(() => (Array.isArray(groupsQ.data) ? groupsQ.data : []), [groupsQ.data])
  const networks = useMemo(() => (Array.isArray(networksQ.data) ? networksQ.data : []), [networksQ.data])
  const pauses = useMemo(() => (Array.isArray(pausesQ.data) ? pausesQ.data : []), [pausesQ.data])
  const dnsDevices = useMemo(
    () => (Array.isArray(dnsDevicesQ.data) ? dnsDevicesQ.data : []),
    [dnsDevicesQ.data],
  )
  const deviceFlags = useMemo(() => (Array.isArray(flagsQ.data) ? flagsQ.data : []), [flagsQ.data])

  const refreshing = devicesQ.isFetching || discoveredQ.isFetching || monDevicesQ.isFetching

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: qk.devices })
    void queryClient.invalidateQueries({ queryKey: qk.discovered })
    void queryClient.invalidateQueries({ queryKey: ['leases'] })
    void queryClient.invalidateQueries({ queryKey: qk.monitorDevices })
    void queryClient.invalidateQueries({ queryKey: qk.groups })
    void queryClient.invalidateQueries({ queryKey: qk.networks })
    void queryClient.invalidateQueries({ queryKey: qk.dnsPauses })
    void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
    void queryClient.invalidateQueries({ queryKey: qk.dnsDevices })
    void queryClient.invalidateQueries({ queryKey: ['flags'] })
  }

  // Indexing helpers
  const groupColorMap = useMemo(() => {
    const map = new Map<string, string>()
    for (const g of groups) {
      if (g.color) map.set(g.name, g.color)
    }
    return map
  }, [groups])

  const flagsByDeviceId = useMemo(() => {
    const map = new Map<string, DataFlag[]>()
    for (const f of deviceFlags) {
      if (!f.target_id) continue
      const arr = map.get(f.target_id) || []
      arr.push(f)
      map.set(f.target_id, arr)
    }
    return map
  }, [deviceFlags])

  const groupMemberCounts = useMemo(() => {
    const counts = new Map<string, number>()
    for (const d of devices) {
      for (const g of d.groups || []) {
        counts.set(g, (counts.get(g) || 0) + 1)
      }
    }
    return counts
  }, [devices])

  const attachmentIndex = useMemo(() => {
    const nodes = topoQ.data?.nodes ?? []
    const edges = topoQ.data?.edges ?? []
    const nodeById = new Map<string, GraphNode>()
    const nodeByMac = new Map<string, GraphNode>()
    for (const n of nodes) {
      nodeById.set(n.id, n)
      if (n.mac) nodeByMac.set(n.mac.toLowerCase(), n)
    }
    const edgeToTarget = new Map<string, GraphEdge>()
    for (const e of edges) {
      if (!edgeToTarget.has(e.target)) edgeToTarget.set(e.target, e)
    }

    const resolveForNode = (nodeId: string, fallbackIface?: string): AttachmentInfo | undefined => {
      const edge = edgeToTarget.get(nodeId)
      if (!edge) {
        return fallbackIface ? { label: fallbackIface, kind: 'direct' } : undefined
      }
      const parent = nodeById.get(edge.source)
      const parentName = parent?.name || edge.source
      if (edge.kind === 'wifi') {
        const parts = [parentName]
        if (edge.ssid) parts.push(edge.ssid)
        const rssiText = typeof edge.rssi === 'number' && edge.rssi !== 0 ? ` (${edge.rssi} dBm)` : ''
        return {
          label: `${parts.join(' · ')}${rssiText}`,
          kind: 'wifi',
          detail: [edge.band, edge.source_type].filter(Boolean).join(' · ') || undefined,
        }
      }
      if (parent && (parent.kind === 'switch' || parent.kind === 'ap' || parent.kind === 'other')) {
        const parts = [parentName]
        if (edge.port) parts.push(edge.port)
        const speed = formatLinkSpeedShort(edge.speed_mbps)
        return {
          label: `${parts.join(' · ')}${speed ? ` (${speed})` : ''}`,
          kind: 'wired',
          detail: edge.remote_port ? `Remote: ${edge.remote_port}` : undefined,
        }
      }
      const metaIface =
        typeof parent?.metadata?.interface === 'string' ? parent.metadata.interface : undefined
      const ifaceLabel = edge.port || metaIface || fallbackIface || parentName
      const speed = formatLinkSpeedShort(edge.speed_mbps)
      return {
        label: `${ifaceLabel}${speed ? ` (${speed})` : ''}`,
        kind: 'direct',
        detail: parent?.kind === 'network' ? parent.name : undefined,
      }
    }

    return { nodeByMac, resolveForNode }
  }, [topoQ.data])

  const dnsDeviceIndex = useMemo(() => {
    const byDevId = new Map<string, ClientDNSInfo>()
    const byIp = new Map<string, ClientDNSInfo>()
    const byName = new Map<string, ClientDNSInfo>()
    for (const d of dnsDevices) {
      const info: ClientDNSInfo = {
        total: d.total_queries,
        blocked: d.blocked_queries,
        blockedPct: d.blocked_pct,
      }
      if (d.device_id) byDevId.set(d.device_id, info)
      if (d.client_ip) byIp.set(d.client_ip.toLowerCase(), info)
      if (d.hostname) byName.set(d.hostname.toLowerCase(), info)
    }
    return { byDevId, byIp, byName }
  }, [dnsDevices])

  // Split into Known Devices and Discovered Unknown Devices
  const { knownRows, unknownRows } = useMemo(() => {
    const discByMac = new Map<string, DiscoveredDevice>()
    const discByDevId = new Map<string, DiscoveredDevice>()
    for (const d of discovered) {
      if (d.mac) discByMac.set(d.mac.toLowerCase(), d)
      if (d.device_id) discByDevId.set(d.device_id, d)
    }

    const leasesByDevId = new Map<string, Lease[]>()
    const leasesByMac = new Map<string, Lease[]>()
    for (const l of leases) {
      if (l.device_id) {
        const arr = leasesByDevId.get(l.device_id) || []
        arr.push(l)
        leasesByDevId.set(l.device_id, arr)
      }
      if (l.mac) {
        const arr = leasesByMac.get(l.mac.toLowerCase()) || []
        arr.push(l)
        leasesByMac.set(l.mac.toLowerCase(), arr)
      }
    }

    const monByDevId = new Map<string, DeviceTrafficStats>()
    const monByMac = new Map<string, DeviceTrafficStats>()
    const monByIP = new Map<string, DeviceTrafficStats>()
    for (const m of monDevices) {
      if (m.device_id) monByDevId.set(m.device_id, m)
      if (m.mac) monByMac.set(m.mac.toLowerCase(), m)
      if (m.ipv4) monByIP.set(m.ipv4, m)
      if (m.ipv6) monByIP.set(m.ipv6, m)
    }

    const matchedDiscMacs = new Set<string>()
    const known: KnownClientRow[] = []

    for (const dev of devices) {
      const macList = (dev.macs || []).map((m) => m.toLowerCase())
      let disc = discByDevId.get(dev.id)
      for (const m of macList) {
        const dm = discByMac.get(m)
        if (dm) {
          matchedDiscMacs.add(m)
          if (!disc || (dm.online && !disc.online)) disc = dm
        }
      }
      if (disc?.mac) matchedDiscMacs.add(disc.mac.toLowerCase())

      const devLeases: Lease[] = [...(leasesByDevId.get(dev.id) || [])]
      for (const m of macList) {
        for (const l of leasesByMac.get(m) || []) {
          if (!devLeases.some((x) => x.id === l.id)) devLeases.push(l)
        }
      }

      const v4Lease =
        devLeases.find((l) => l.family === 4 && l.state === 'active') || devLeases.find((l) => l.family === 4)
      const v6Lease =
        devLeases.find((l) => l.family === 6 && l.state === 'active') || devLeases.find((l) => l.family === 6)
      const resV4 = (dev.reservations || []).find((r) => r.ipv4)?.ipv4 || ''
      const ipv4 = v4Lease?.ip || disc?.last_ipv4 || resV4 || ''
      const ipv6 = v6Lease?.ip || disc?.last_ipv6 || ''

      let mon = monByDevId.get(dev.id)
      if (!mon) {
        for (const m of macList) {
          if (monByMac.has(m)) {
            mon = monByMac.get(m)
            break
          }
        }
      }
      if (!mon && ipv4) mon = monByIP.get(ipv4)

      const isStatic = Boolean(v4Lease?.is_static || resV4)
      const leaseState = v4Lease ? (v4Lease.is_static ? 'Static' : v4Lease.state) : resV4 ? 'Reserved' : '—'

      let attachment = attachmentIndex.resolveForNode(`device:${dev.id}`, disc?.interface)
      if (!attachment || (attachment.kind === 'direct' && attachment.label === disc?.interface)) {
        for (const m of macList) {
          const matchedNode = attachmentIndex.nodeByMac.get(m)
          if (matchedNode) {
            const alt = attachmentIndex.resolveForNode(matchedNode.id, disc?.interface)
            if (alt) {
              attachment = alt
              break
            }
          }
        }
      }

      const dnsStats =
        dnsDeviceIndex.byDevId.get(dev.id) ||
        (ipv4 ? dnsDeviceIndex.byIp.get(ipv4.toLowerCase()) : undefined) ||
        (ipv6 ? dnsDeviceIndex.byIp.get(ipv6.toLowerCase()) : undefined) ||
        dnsDeviceIndex.byName.get(dev.hostname.toLowerCase())

      known.push({
        id: dev.id,
        online: Boolean(disc?.online || v4Lease?.state === 'active'),
        name: dev.display_name || dev.hostname,
        hostname: dev.hostname,
        vendor: disc?.vendor || dev.device_type || '',
        ipv4,
        ipv6,
        macs: dev.macs || [],
        groups: dev.groups || [],
        rxBps: mon?.rx_bps || 0,
        txBps: mon?.tx_bps || 0,
        leaseState,
        isStatic,
        lastSeen: disc?.last_seen,
        watchOffline: Boolean(dev.watch_offline),
        attachment,
        dnsStats,
        activeFlags: flagsByDeviceId.get(dev.id) || [],
        device: dev,
        discovered: disc,
      })
    }

    const unknown: UnknownClientRow[] = []
    for (const disc of discovered) {
      const macLow = (disc.mac || '').toLowerCase()
      if (disc.device_id || matchedDiscMacs.has(macLow)) continue
      const dLeases = leasesByMac.get(macLow) || []
      const v4Lease = dLeases.find((l) => l.family === 4)
      const v6Lease = dLeases.find((l) => l.family === 6)
      const ipv4 = v4Lease?.ip || disc.last_ipv4 || ''
      const ipv6 = v6Lease?.ip || disc.last_ipv6 || ''
      const mon = monByMac.get(macLow) || (ipv4 ? monByIP.get(ipv4) : undefined)
      const topoNode = attachmentIndex.nodeByMac.get(macLow)
      const attachment = attachmentIndex.resolveForNode(topoNode?.id || `unknown:${macLow}`, disc.interface)
      const dnsStats =
        (ipv4 ? dnsDeviceIndex.byIp.get(ipv4.toLowerCase()) : undefined) ||
        (ipv6 ? dnsDeviceIndex.byIp.get(ipv6.toLowerCase()) : undefined) ||
        (disc.observed_hostname ? dnsDeviceIndex.byName.get(disc.observed_hostname.toLowerCase()) : undefined)

      unknown.push({
        mac: disc.mac,
        online: Boolean(disc.online),
        name: disc.observed_hostname || disc.vendor || disc.mac,
        hostname: disc.observed_hostname || '',
        vendor: disc.vendor || 'Unknown Vendor',
        ipv4,
        ipv6,
        rxBps: mon?.rx_bps || 0,
        txBps: mon?.tx_bps || 0,
        leaseState: v4Lease ? v4Lease.state : 'Observed',
        lastSeen: disc.last_seen,
        attachment,
        dnsStats,
        discovered: disc,
      })
    }

    known.sort((a, b) => (a.online !== b.online ? (a.online ? -1 : 1) : a.name.localeCompare(b.name)))
    unknown.sort((a, b) => (a.online !== b.online ? (a.online ? -1 : 1) : a.name.localeCompare(b.name)))

    return { knownRows: known, unknownRows: unknown }
  }, [devices, discovered, leases, monDevices, attachmentIndex, dnsDeviceIndex, flagsByDeviceId])

  const filteredKnown = useMemo(() => {
    return knownRows.filter((c) => {
      if (statusFilter === 'online' && !c.online) return false
      if (statusFilter === 'offline' && c.online) return false
      if (groupFilter !== 'all' && !c.groups.includes(groupFilter)) return false
      return true
    })
  }, [knownRows, statusFilter, groupFilter])

  const summary = useMemo(() => {
    const onlineKnown = knownRows.filter((r) => r.online).length
    const onlineUnknown = unknownRows.filter((r) => r.online).length
    const watched = knownRows.filter((r) => r.watchOffline).length
    let totalRx = 0
    let totalTx = 0
    for (const r of knownRows) {
      totalRx += r.rxBps
      totalTx += r.txBps
    }
    for (const r of unknownRows) {
      totalRx += r.rxBps
      totalTx += r.txBps
    }
    return { onlineKnown, onlineUnknown, watched, totalRx, totalTx }
  }, [knownRows, unknownRows])

  // Inspector drawer driven directly by Wouter :id param
  const inspectedRow = useMemo(() => {
    if (!routeDeviceId) return null
    return knownRows.find((r) => r.id === routeDeviceId || r.hostname === routeDeviceId) ?? null
  }, [knownRows, routeDeviceId])

  const closeInspector = () => {
    setError(null)
    navigateTo('/clients', { replace: true })
  }

  // Add Device Modal state
  const [addModalOpen, setAddModalOpen] = useState(false)
  const [newDev, setNewDev] = useState<Device>(emptyDevice)
  const [newMacsText, setNewMacsText] = useState('')
  const [newAliasesText, setNewAliasesText] = useState('')
  const [newCustomRulesText, setNewCustomRulesText] = useState('')

  const openAddDeviceModal = () => {
    setError(null)
    setNewDev(emptyDevice())
    setNewMacsText('')
    setNewAliasesText('')
    setNewCustomRulesText('')
    setAddModalOpen(true)
  }

  const closeAddDeviceModal = () => {
    setAddModalOpen(false)
    setError(null)
  }

  // Promote Modal state
  const [promoteTarget, setPromoteTarget] = useState<DiscoveredDevice | null>(null)
  const [promoteForm, setPromoteForm] = useState({
    hostname: '',
    display_name: '',
    network_id: '',
    ipv4: '',
    ipv6_interface_id: '',
    groups: [] as string[],
    watch_offline: false,
    blocking_mode: 'inherit',
  })

  const openPromoteModal = (disc: DiscoveredDevice) => {
    setError(null)
    const cleanHost = (disc.observed_hostname || '')
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/^-+|-+$/g, '')
    setPromoteTarget(disc)
    setPromoteForm({
      hostname: cleanHost || `client-${disc.mac.replace(/:/g, '').slice(-4)}`,
      display_name: disc.observed_hostname || disc.vendor || '',
      network_id: disc.network_id || networks[0]?.id || '',
      ipv4: disc.last_ipv4 || '',
      ipv6_interface_id: '',
      groups: [],
      watch_offline: false,
      blocking_mode: 'inherit',
    })
  }

  const closePromoteModal = () => {
    setPromoteTarget(null)
    setError(null)
  }

  // Group Modal state
  const [groupModalOpen, setGroupModalOpen] = useState(false)
  const [editingGroupOriginalName, setEditingGroupOriginalName] = useState<string | null>(null)
  const [editGroup, setEditGroup] = useState<DeviceGroup>(emptyGroup)
  const [confirmDeleteGroup, setConfirmDeleteGroup] = useState<string | null>(null)

  const openAddGroup = () => {
    setError(null)
    setEditingGroupOriginalName(null)
    setEditGroup(emptyGroup())
    setGroupModalOpen(true)
  }

  const openEditGroup = (g: DeviceGroup) => {
    setError(null)
    setEditingGroupOriginalName(g.name)
    setEditGroup({
      name: g.name,
      description: g.description || '',
      color: g.color || '#006fff',
      firewall_zone: g.firewall_zone || '',
      dns_profile: {
        blocking_enabled: Boolean(g.dns_profile?.blocking_enabled),
        upstream_override: g.dns_profile?.upstream_override || '',
      },
    })
    setGroupModalOpen(true)
  }

  const closeGroupModal = () => {
    setGroupModalOpen(false)
    setError(null)
  }

  // Mutations
  const createDeviceMutation = useMutation({
    mutationFn: (payload: Device) => api.devices.create(payload),
    onSuccess: (_data, payload) => {
      setError(null)
      setAddModalOpen(false)
      showToast(`Added device "${payload.display_name || payload.hostname}"`)
      void queryClient.invalidateQueries({ queryKey: qk.devices })
      void queryClient.invalidateQueries({ queryKey: qk.discovered })
      void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
      void queryClient.invalidateQueries({ queryKey: qk.monitorDevices })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to create device')),
  })

  const promoteMutation = useMutation({
    mutationFn: ({ mac, payload }: { mac: string; payload: Device }) => api.discovered.promote(mac, payload),
    onSuccess: (_data, vars) => {
      setError(null)
      setPromoteTarget(null)
      showToast(`Promoted "${vars.payload.display_name || vars.payload.hostname}" to known devices`)
      void queryClient.invalidateQueries({ queryKey: qk.devices })
      void queryClient.invalidateQueries({ queryKey: qk.discovered })
      void queryClient.invalidateQueries({ queryKey: ['leases'] })
      void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to promote device')),
  })

  const saveGroupMutation = useMutation({
    mutationFn: async ({ originalName, payload }: { originalName: string | null; payload: DeviceGroup }) => {
      if (originalName) {
        return api.groups.update(originalName, payload)
      }
      return api.groups.create(payload)
    },
    onSuccess: (_data, vars) => {
      setError(null)
      setGroupModalOpen(false)
      showToast(
        vars.originalName ? `Group "${vars.payload.name}" updated` : `Group "${vars.payload.name}" created`,
      )
      void queryClient.invalidateQueries({ queryKey: qk.groups })
      void queryClient.invalidateQueries({ queryKey: qk.devices })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to save device group')),
  })

  const toggleGroupBlockingMutation = useMutation({
    mutationFn: async (g: DeviceGroup) => {
      const updated: DeviceGroup = {
        ...g,
        dns_profile: {
          ...(g.dns_profile || { blocking_enabled: true }),
          blocking_enabled: !g.dns_profile?.blocking_enabled,
        },
      }
      await api.groups.update(g.name, updated)
      return updated
    },
    onSuccess: (updated) => {
      setError(null)
      showToast(
        `DNS blocking ${updated.dns_profile.blocking_enabled ? 'enabled' : 'disabled'} for "${updated.name}"`,
      )
      void queryClient.invalidateQueries({ queryKey: qk.groups })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to toggle group DNS blocking')),
  })

  const deleteGroupMutation = useMutation({
    mutationFn: (name: string) => api.groups.delete(name),
    onSuccess: (_data, name) => {
      setError(null)
      setConfirmDeleteGroup(null)
      if (groupFilter === name) setGroupFilter('all')
      showToast(`Group "${name}" deleted`)
      void queryClient.invalidateQueries({ queryKey: qk.groups })
      void queryClient.invalidateQueries({ queryKey: qk.devices })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to delete group')),
  })

  const handleCreateDevice = (e: React.FormEvent) => {
    e.preventDefault()
    if (!newDev.hostname.trim()) return
    const payload = buildDevicePayload(newDev, newMacsText, newAliasesText, newCustomRulesText)
    createDeviceMutation.mutate(payload)
  }

  const handlePromoteSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!promoteTarget || !promoteForm.hostname.trim()) return
    const payload: Device = {
      id: '',
      hostname: promoteForm.hostname.trim(),
      display_name: promoteForm.display_name.trim(),
      device_type: '',
      notes: '',
      macs: [promoteTarget.mac],
      groups: promoteForm.groups,
      watch_offline: promoteForm.watch_offline,
      reservations:
        promoteForm.network_id && (promoteForm.ipv4 || promoteForm.ipv6_interface_id)
          ? [
              {
                network_id: promoteForm.network_id,
                ipv4: promoteForm.ipv4.trim() || undefined,
                ipv6_interface_id: promoteForm.ipv6_interface_id.trim() || undefined,
              },
            ]
          : [],
      aliases: [],
      dns_policy: { blocking_mode: promoteForm.blocking_mode, custom_rules: [] },
    }
    promoteMutation.mutate({ mac: promoteTarget.mac, payload })
  }

  const handleSaveGroup = (e: React.FormEvent) => {
    e.preventDefault()
    const cleanName = editGroup.name.trim()
    if (!cleanName) return
    const payload: DeviceGroup = {
      name: cleanName,
      description: editGroup.description?.trim() || '',
      color: editGroup.color || '#006fff',
      firewall_zone: editGroup.firewall_zone?.trim() || '',
      dns_profile: {
        blocking_enabled: Boolean(editGroup.dns_profile?.blocking_enabled),
        upstream_override: editGroup.dns_profile?.upstream_override?.trim() || '',
      },
    }
    saveGroupMutation.mutate({ originalName: editingGroupOriginalName, payload })
  }

  // TanStack Table v9 Columns — Known Devices
  const knownColumns = useMemo<UniFiColumnDef<KnownClientRow>[]>(
    () => [
      {
        id: 'device',
        header: 'Device',
        accessorFn: (r) => `${r.name} ${r.hostname} ${r.vendor} ${(r.device.aliases || []).join(' ')}`,
        cell: ({ row }) => {
          const c = row.original
          return (
            <div className="flex items-center gap-2.5 min-w-[170px]">
              <span
                className={`h-2 w-2 shrink-0 rounded-full ${c.online ? 'bg-ok' : 'bg-ink-muted/40'}`}
                title={c.online ? 'Online' : `Last seen ${timeAgo(c.lastSeen)}`}
              />
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="truncate font-semibold text-ink">{c.name}</span>
                  {c.activeFlags.length > 0 && (
                    <span
                      title={c.activeFlags
                        .map(
                          (f) => `${f.reason.replace(/_/g, ' ')}${f.field ? ` (${f.field})` : ''}: ${f.note}`,
                        )
                        .join('\n')}
                    >
                      <StatusPill tone="warn">
                        <Flag className="h-2.5 w-2.5" />
                        {c.activeFlags.length}
                      </StatusPill>
                    </span>
                  )}
                  {c.watchOffline && (
                    <span title="Watched for offline alerts" className="text-accent">
                      <Eye className="h-3 w-3" />
                    </span>
                  )}
                </div>
                <div className="truncate text-[11px] text-ink-muted">
                  {c.hostname !== c.name ? `${c.hostname} · ` : ''}
                  {c.vendor || (c.online ? 'Online' : timeAgo(c.lastSeen))}
                </div>
              </div>
            </div>
          )
        },
      },
      {
        id: 'ip',
        header: 'IP Address',
        accessorFn: (r) => `${r.ipv4} ${r.ipv6} ${r.leaseState}`,
        cell: ({ row }) => {
          const c = row.original
          return (
            <div className="space-y-0.5 font-mono tabular-nums">
              <div className="flex items-center gap-1.5">
                <span className="text-ink">{c.ipv4 || '—'}</span>
                {c.isStatic && <StatusPill tone="accent">Static</StatusPill>}
              </div>
              {c.ipv6 && (
                <div className="max-w-[175px] truncate text-[10px] text-ink-muted" title={c.ipv6}>
                  {c.ipv6}
                </div>
              )}
            </div>
          )
        },
      },
      {
        id: 'mac',
        header: 'MAC',
        accessorFn: (r) => r.macs.join(' '),
        cell: ({ row }) => {
          const macs = row.original.macs
          if (macs.length === 0) return <span className="text-ink-muted">—</span>
          return (
            <div className="font-mono text-[11px] text-ink-secondary tabular-nums whitespace-nowrap">
              {macs[0]}
              {macs.length > 1 && <span className="ml-1 text-ink-muted">+{macs.length - 1}</span>}
            </div>
          )
        },
      },
      {
        id: 'groups',
        header: 'Groups',
        accessorFn: (r) => r.groups.join(' '),
        cell: ({ row }) => {
          const list = row.original.groups
          if (list.length === 0) return <span className="text-ink-muted">—</span>
          return (
            <div className="flex flex-wrap gap-1">
              {list.map((g) => (
                <span
                  key={g}
                  className="inline-flex items-center gap-1 rounded-full border border-line bg-surface-subtle px-2 py-0.5 text-[11px] font-medium text-ink-secondary"
                >
                  <span
                    className="h-1.5 w-1.5 rounded-full"
                    style={{ backgroundColor: groupColorMap.get(g) || '#006fff' }}
                  />
                  {g}
                </span>
              ))}
            </div>
          )
        },
      },
      {
        id: 'connection',
        header: 'Connection',
        accessorFn: (r) => r.attachment?.label ?? '',
        cell: ({ row }) => <AttachmentBadge attachment={row.original.attachment} />,
      },
      {
        id: 'traffic',
        header: 'Live Rx / Tx',
        accessorFn: (r) => r.rxBps + r.txBps,
        cell: ({ row }) => {
          const c = row.original
          return (
            <div className="font-mono text-[11px] tabular-nums whitespace-nowrap">
              <div className="text-ok">↓ {formatBps(c.rxBps)}</div>
              <div className="text-accent">↑ {formatBps(c.txBps)}</div>
            </div>
          )
        },
      },
      {
        id: 'dns',
        header: 'DNS',
        accessorFn: (r) => r.dnsStats?.total ?? 0,
        cell: ({ row }) => {
          const stats = row.original.dnsStats
          if (!stats || stats.total === 0) return <span className="text-ink-muted">—</span>
          return (
            <div className="tabular-nums whitespace-nowrap">
              <div className="font-mono font-medium text-ink">
                {stats.total.toLocaleString()}{' '}
                <span className="font-sans text-[10px] font-normal text-ink-muted">q</span>
              </div>
              <div
                className={`text-[10px] font-medium ${stats.blockedPct > 0 ? 'text-danger' : 'text-ink-muted'}`}
              >
                {stats.blocked.toLocaleString()} blocked ({stats.blockedPct.toFixed(1)}%)
              </div>
            </div>
          )
        },
      },
    ],
    [groupColorMap],
  )

  // TanStack Table v9 Columns — Discovered Unknown Devices
  const unknownColumns = useMemo<UniFiColumnDef<UnknownClientRow>[]>(
    () => [
      {
        id: 'observed',
        header: 'Observed Device',
        accessorFn: (r) => `${r.name} ${r.hostname} ${r.vendor} ${r.discovered.fingerprint || ''}`,
        cell: ({ row }) => {
          const c = row.original
          return (
            <div className="flex items-center gap-2.5 min-w-[160px]">
              <span
                className={`h-2 w-2 shrink-0 rounded-full ${c.online ? 'bg-ok' : 'bg-ink-muted/40'}`}
                title={c.online ? 'Online' : `Last seen ${timeAgo(c.lastSeen)}`}
              />
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="truncate font-semibold text-ink">{c.name}</span>
                  <StatusPill tone="warn">Unknown</StatusPill>
                </div>
                <div className="truncate text-[11px] text-ink-muted">
                  {c.vendor}
                  {c.discovered.fingerprint ? ` · ${c.discovered.fingerprint}` : ''}
                </div>
              </div>
            </div>
          )
        },
      },
      {
        id: 'ip',
        header: 'IP Address',
        accessorFn: (r) => `${r.ipv4} ${r.ipv6}`,
        cell: ({ row }) => {
          const c = row.original
          return (
            <div className="space-y-0.5 font-mono tabular-nums">
              <div className="text-ink">{c.ipv4 || '—'}</div>
              {c.ipv6 && (
                <div className="max-w-[175px] truncate text-[10px] text-ink-muted" title={c.ipv6}>
                  {c.ipv6}
                </div>
              )}
            </div>
          )
        },
      },
      {
        id: 'mac',
        header: 'MAC',
        accessorFn: (r) => r.mac,
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-ink-secondary tabular-nums whitespace-nowrap">
            {row.original.mac}
          </span>
        ),
      },
      {
        id: 'connection',
        header: 'Connection',
        accessorFn: (r) => r.attachment?.label ?? '',
        cell: ({ row }) => <AttachmentBadge attachment={row.original.attachment} />,
      },
      {
        id: 'traffic',
        header: 'Live Rx / Tx',
        accessorFn: (r) => r.rxBps + r.txBps,
        cell: ({ row }) => {
          const c = row.original
          return (
            <div className="font-mono text-[11px] tabular-nums whitespace-nowrap">
              <div className="text-ok">↓ {formatBps(c.rxBps)}</div>
              <div className="text-accent">↑ {formatBps(c.txBps)}</div>
            </div>
          )
        },
      },
      {
        id: 'lastSeen',
        header: 'Last Seen',
        accessorFn: (r) => r.lastSeen || '',
        cell: ({ row }) => (
          <span className="text-ink-secondary tabular-nums whitespace-nowrap">
            {timeAgo(row.original.lastSeen)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => (
          <div className="flex justify-end" onClick={(e) => e.stopPropagation()}>
            <button
              type="button"
              onClick={() => openPromoteModal(row.original.discovered)}
              className="btn-primary px-2.5 py-1 text-xs whitespace-nowrap"
            >
              <Sparkles className="h-3 w-3" />
              Promote to Known
            </button>
          </div>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [networks],
  )

  return (
    <div className="space-y-5">
      {error && (
        <div className="flex items-center justify-between rounded-lg border border-danger/30 bg-red-500/10 px-4 py-2.5 text-xs text-danger">
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="font-medium underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}
      {toast && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-ok">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{toast}</span>
        </div>
      )}

      {/* Top MetricTile Summary */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricTile
          label="Online Clients"
          value={summary.onlineKnown + summary.onlineUnknown}
          subtext={`${summary.onlineKnown} known · ${summary.onlineUnknown} discovered`}
          tone="ok"
          icon={<Laptop className="h-4 w-4" />}
        />
        <MetricTile
          label="Known Inventory"
          value={knownRows.length}
          subtext={`${summary.watched} watched offline · ${groups.length} groups`}
          tone="accent"
          icon={<Shield className="h-4 w-4" />}
          onClick={() => setActiveTab('known')}
        />
        <MetricTile
          label="Discovered Unknown"
          value={unknownRows.length}
          subtext={
            unknownRows.length > 0
              ? `${summary.onlineUnknown} active awaiting promotion`
              : 'All devices classified'
          }
          tone={unknownRows.length > 0 ? 'warn' : 'neutral'}
          icon={<Radio className="h-4 w-4" />}
          onClick={() => setActiveTab('discovered')}
        />
        <MetricTile
          label="Client Throughput"
          value={formatBps(summary.totalRx + summary.totalTx)}
          subtext={`↓ ${formatBps(summary.totalRx)} · ↑ ${formatBps(summary.totalTx)}`}
          tone="neutral"
          icon={<Activity className="h-4 w-4" />}
        />
      </div>

      {/* Main SegmentedTabs: Known | Discovered | Groups */}
      <SegmentedTabs<ClientsTab>
        value={activeTab}
        onChange={setActiveTab}
        tabs={[
          {
            id: 'known',
            label: 'Known Devices',
            count: knownRows.length,
            icon: <Laptop className="h-3.5 w-3.5" />,
          },
          {
            id: 'discovered',
            label: 'Discovered Unknown',
            count: unknownRows.length,
            icon: <Sparkles className="h-3.5 w-3.5" />,
          },
          {
            id: 'groups',
            label: 'Device Groups',
            count: groups.length,
            icon: <Layers className="h-3.5 w-3.5" />,
          },
        ]}
        rightSlot={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={refreshAll}
              disabled={refreshing}
              className="btn-secondary py-1.5 text-xs"
              title="Refresh clients"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            {activeTab === 'groups' ? (
              <button type="button" onClick={openAddGroup} className="btn-primary py-1.5 text-xs">
                <Plus className="h-3.5 w-3.5" />
                Add Group
              </button>
            ) : (
              <button type="button" onClick={openAddDeviceModal} className="btn-primary py-1.5 text-xs">
                <Plus className="h-3.5 w-3.5" />
                Add Device
              </button>
            )}
          </div>
        }
      />

      {/* TAB 1: Known Devices (TanStack Table v9) */}
      {activeTab === 'known' && (
        <DataTable
          data={filteredKnown}
          columns={knownColumns}
          searchPlaceholder="Search hostname, display name, IP, MAC, group, port, alias..."
          emptyText={
            devicesQ.isLoading ? 'Loading known devices...' : 'No known devices match the current filter.'
          }
          onRowClick={(row) => {
            setError(null)
            navigateTo(`/clients/${encodeURIComponent(row.id)}`)
          }}
          getRowActive={(row) => inspectedRow?.id === row.id}
          toolbarRight={
            <>
              <div className="inline-flex items-center rounded-lg border border-line bg-surface-subtle p-0.5 text-xs">
                {(['all', 'online', 'offline'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setStatusFilter(st)}
                    className={`rounded-md px-2.5 py-1 capitalize font-medium transition cursor-pointer ${
                      statusFilter === st ? 'bg-surface text-ink shadow-xs' : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
              <select
                value={groupFilter}
                onChange={(e) => setGroupFilter(e.target.value)}
                className="input-field w-auto py-1.5 text-xs"
                aria-label="Filter by group"
              >
                <option value="all">All Groups</option>
                {groups.map((g) => (
                  <option key={g.name} value={g.name}>
                    {g.name}
                  </option>
                ))}
              </select>
            </>
          }
        />
      )}

      {/* TAB 2: Discovered Unknown Devices (TanStack Table v9) */}
      {activeTab === 'discovered' && (
        <DataTable
          data={unknownRows}
          columns={unknownColumns}
          searchPlaceholder="Search unknown MAC, vendor, hostname, IP, interface..."
          emptyText={
            discoveredQ.isLoading
              ? 'Loading discovered devices...'
              : 'No unclassified devices observed on the network.'
          }
          onRowClick={(row) => openPromoteModal(row.discovered)}
        />
      )}

      {/* TAB 3: Device Groups */}
      {activeTab === 'groups' && (
        <div className="space-y-4">
          {groups.length === 0 ? (
            <Panel bodyClassName="p-10 text-center space-y-3">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-accent-soft text-accent">
                <Layers className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-ink">No Device Groups Yet</h3>
                <p className="mt-1 text-xs text-ink-muted">
                  Group clients (e.g. Trusted, IoT, Kids, Servers) to manage shared DNS blocking profiles,
                  upstream overrides, and firewall zone policies.
                </p>
              </div>
              <button type="button" onClick={openAddGroup} className="btn-primary text-xs">
                <Plus className="h-3.5 w-3.5" />
                Add First Group
              </button>
            </Panel>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
              {groups.map((g) => {
                const memberCount = groupMemberCounts.get(g.name) || 0
                const blockingOn = Boolean(g.dns_profile?.blocking_enabled)
                const toggling =
                  toggleGroupBlockingMutation.isPending &&
                  toggleGroupBlockingMutation.variables?.name === g.name
                return (
                  <div key={g.name} className="card flex flex-col justify-between gap-4 p-4">
                    <div className="space-y-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span
                            className="h-3 w-3 shrink-0 rounded-full ring-2 ring-surface"
                            style={{ backgroundColor: g.color || '#006fff' }}
                          />
                          <div className="min-w-0">
                            <h3 className="truncate text-sm font-semibold text-ink">{g.name}</h3>
                            <button
                              type="button"
                              onClick={() => {
                                setGroupFilter(g.name)
                                setActiveTab('known')
                              }}
                              className="text-[11px] font-medium text-accent hover:underline cursor-pointer"
                            >
                              {memberCount} member{memberCount === 1 ? '' : 's'}
                            </button>
                          </div>
                        </div>
                        {g.firewall_zone ? (
                          <StatusPill tone="warn">
                            <Flame className="h-3 w-3" />
                            {g.firewall_zone}
                          </StatusPill>
                        ) : (
                          <StatusPill tone="neutral">No Zone</StatusPill>
                        )}
                      </div>

                      <p className="min-h-[18px] text-xs text-ink-secondary">
                        {g.description || 'No description provided.'}
                      </p>

                      <div className="space-y-2 rounded-lg border border-line bg-surface-subtle/60 p-3 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-medium text-ink">
                            {blockingOn ? (
                              <Shield className="h-3.5 w-3.5 text-ok" />
                            ) : (
                              <ShieldOff className="h-3.5 w-3.5 text-warn" />
                            )}
                            DNS Blocking
                          </span>
                          <button
                            type="button"
                            disabled={toggling}
                            onClick={() => toggleGroupBlockingMutation.mutate(g)}
                            className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full transition-colors disabled:opacity-50 ${
                              blockingOn ? 'bg-ok' : 'bg-line-strong'
                            }`}
                            title={
                              blockingOn ? 'Disable DNS blocking for group' : 'Enable DNS blocking for group'
                            }
                          >
                            <span
                              className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                                blockingOn ? 'translate-x-[18px]' : 'translate-x-[2px]'
                              }`}
                            />
                          </button>
                        </div>

                        <div className="flex items-center justify-between gap-2 border-t border-line pt-2">
                          <span className="text-ink-muted">Upstream Override</span>
                          <span
                            className="max-w-[175px] truncate font-mono text-[11px] text-ink"
                            title={g.dns_profile?.upstream_override || 'Global Default'}
                          >
                            {g.dns_profile?.upstream_override || 'Global Default'}
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center justify-end gap-1.5 border-t border-line pt-2.5">
                      <button
                        type="button"
                        onClick={() => openEditGroup(g)}
                        className="btn-secondary px-2.5 py-1 text-xs"
                      >
                        <Edit2 className="h-3 w-3" />
                        Edit
                      </button>
                      {confirmDeleteGroup === g.name ? (
                        <>
                          <button
                            type="button"
                            disabled={deleteGroupMutation.isPending}
                            onClick={() => deleteGroupMutation.mutate(g.name)}
                            className="btn-danger px-2.5 py-1 text-xs"
                          >
                            Confirm Delete
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteGroup(null)}
                            className="btn-secondary px-2 py-1 text-xs"
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteGroup(g.name)}
                          className="btn-secondary px-2 py-1 text-xs text-danger"
                          title="Delete group"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* UniFi Right-Hand Device Inspector Drawer */}
      {inspectedRow && (
        <DeviceInspectorDrawer
          key={inspectedRow.id}
          row={inspectedRow}
          groups={groups}
          networks={networks}
          groupColorMap={groupColorMap}
          pauses={pauses}
          error={error}
          onClose={closeInspector}
          onError={setError}
          onToast={showToast}
        />
      )}

      {/* Add Known Device Modal */}
      <ModalDialog
        open={addModalOpen}
        onClose={closeAddDeviceModal}
        error={error}
        title="Add Known Device"
        subtitle="Register a static or known client in Shepherd"
        maxWidth="max-w-xl"
      >
        <form onSubmit={handleCreateDevice} className="space-y-3.5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Hostname *</label>
              <input
                required
                value={newDev.hostname}
                onChange={(e) => setNewDev({ ...newDev, hostname: e.target.value })}
                placeholder="e.g. nas-01"
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Display Name</label>
              <input
                value={newDev.display_name || ''}
                onChange={(e) => setNewDev({ ...newDev, display_name: e.target.value })}
                placeholder="Friendly label"
                className="input-field"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Device Type</label>
              <input
                value={newDev.device_type || ''}
                onChange={(e) => setNewDev({ ...newDev, device_type: e.target.value })}
                placeholder="server, laptop, iot..."
                className="input-field"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">MAC Addresses</label>
              <input
                value={newMacsText}
                onChange={(e) => setNewMacsText(e.target.value)}
                placeholder="aa:bb:cc:dd:ee:ff"
                className="input-field font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">DNS Aliases</label>
              <input
                value={newAliasesText}
                onChange={(e) => setNewAliasesText(e.target.value)}
                placeholder="media, files"
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">DNS Blocking Mode</label>
              <select
                value={newDev.dns_policy?.blocking_mode || 'inherit'}
                onChange={(e) =>
                  setNewDev({
                    ...newDev,
                    dns_policy: { ...newDev.dns_policy, blocking_mode: e.target.value },
                  })
                }
                className="input-field"
              >
                <option value="inherit">Inherit (Group / Global)</option>
                <option value="enabled">Force Enabled</option>
                <option value="disabled">Bypass Blocking</option>
              </select>
            </div>
          </div>

          {/* Reservations */}
          <div className="space-y-2 border-t border-line pt-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-ink">Static Reservations</span>
              <button
                type="button"
                onClick={() =>
                  setNewDev({
                    ...newDev,
                    reservations: [
                      ...(newDev.reservations || []),
                      { network_id: networks[0]?.id || '', ipv4: '', ipv6_interface_id: '' },
                    ],
                  })
                }
                className="text-xs font-medium text-accent hover:underline cursor-pointer"
              >
                + Add Reservation
              </button>
            </div>
            {(newDev.reservations || []).map((res, idx) => (
              <div key={idx} className="grid grid-cols-12 items-center gap-1.5">
                <select
                  value={res.network_id}
                  onChange={(e) => {
                    const next = [...newDev.reservations]
                    next[idx] = { ...next[idx], network_id: e.target.value }
                    setNewDev({ ...newDev, reservations: next })
                  }}
                  className="input-field col-span-4 px-2 text-xs"
                >
                  <option value="">Network...</option>
                  {networks.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name}
                    </option>
                  ))}
                </select>
                <input
                  value={res.ipv4 || ''}
                  onChange={(e) => {
                    const next = [...newDev.reservations]
                    next[idx] = { ...next[idx], ipv4: e.target.value }
                    setNewDev({ ...newDev, reservations: next })
                  }}
                  placeholder="192.168.1.50"
                  className="input-field col-span-4 px-2 font-mono text-xs"
                />
                <input
                  value={res.ipv6_interface_id || ''}
                  onChange={(e) => {
                    const next = [...newDev.reservations]
                    next[idx] = { ...next[idx], ipv6_interface_id: e.target.value }
                    setNewDev({ ...newDev, reservations: next })
                  }}
                  placeholder="::50"
                  className="input-field col-span-3 px-2 font-mono text-xs"
                />
                <button
                  type="button"
                  onClick={() =>
                    setNewDev({ ...newDev, reservations: newDev.reservations.filter((_, i) => i !== idx) })
                  }
                  className="col-span-1 flex justify-center text-ink-muted hover:text-danger cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>

          {groups.length > 0 && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-ink-secondary">Groups</label>
              <div className="flex flex-wrap gap-1.5">
                {groups.map((g) => {
                  const selected = newDev.groups.includes(g.name)
                  return (
                    <button
                      key={g.name}
                      type="button"
                      onClick={() =>
                        setNewDev({
                          ...newDev,
                          groups: selected
                            ? newDev.groups.filter((x) => x !== g.name)
                            : [...newDev.groups, g.name],
                        })
                      }
                      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs transition cursor-pointer ${
                        selected
                          ? 'border-accent bg-accent-soft text-accent'
                          : 'border-line text-ink-secondary hover:border-line-strong'
                      }`}
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: g.color || '#006fff' }}
                      />
                      {g.name}
                    </button>
                  )
                })}
              </div>
            </div>
          )}

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">
              Custom DNS Rules (one per line)
            </label>
            <textarea
              rows={2}
              value={newCustomRulesText}
              onChange={(e) => setNewCustomRulesText(e.target.value)}
              placeholder="@@||allowed.example.com^"
              className="input-field font-mono text-xs"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-ink-secondary cursor-pointer">
            <input
              type="checkbox"
              checked={Boolean(newDev.watch_offline)}
              onChange={(e) => setNewDev({ ...newDev, watch_offline: e.target.checked })}
              className="h-4 w-4 rounded accent-accent"
            />
            Alert when this device goes offline
          </label>

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <button type="button" onClick={closeAddDeviceModal} className="btn-secondary text-xs">
              Cancel
            </button>
            <button type="submit" disabled={createDeviceMutation.isPending} className="btn-primary text-xs">
              <Save className="h-3.5 w-3.5" />
              {createDeviceMutation.isPending ? 'Creating...' : 'Create Device'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Promote Unknown Device Modal */}
      <ModalDialog
        open={Boolean(promoteTarget)}
        onClose={closePromoteModal}
        error={error}
        title="Promote to Known Device"
        subtitle={
          promoteTarget
            ? `${promoteTarget.mac}${promoteTarget.vendor ? ` · ${promoteTarget.vendor}` : ''}`
            : ''
        }
        maxWidth="max-w-md"
      >
        <form onSubmit={handlePromoteSubmit} className="space-y-3.5">
          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Hostname *</label>
            <input
              required
              value={promoteForm.hostname}
              onChange={(e) => setPromoteForm({ ...promoteForm, hostname: e.target.value })}
              className="input-field font-mono"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Display Name</label>
            <input
              value={promoteForm.display_name}
              onChange={(e) => setPromoteForm({ ...promoteForm, display_name: e.target.value })}
              className="input-field"
            />
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Network</label>
              <select
                value={promoteForm.network_id}
                onChange={(e) => setPromoteForm({ ...promoteForm, network_id: e.target.value })}
                className="input-field"
              >
                <option value="">None</option>
                {networks.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Static IPv4 (optional)
              </label>
              <input
                value={promoteForm.ipv4}
                onChange={(e) => setPromoteForm({ ...promoteForm, ipv4: e.target.value })}
                placeholder="192.168.1.x"
                className="input-field font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">IPv6 IID (optional)</label>
              <input
                value={promoteForm.ipv6_interface_id}
                onChange={(e) => setPromoteForm({ ...promoteForm, ipv6_interface_id: e.target.value })}
                placeholder="::50"
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">DNS Blocking</label>
              <select
                value={promoteForm.blocking_mode}
                onChange={(e) => setPromoteForm({ ...promoteForm, blocking_mode: e.target.value })}
                className="input-field"
              >
                <option value="inherit">Inherit</option>
                <option value="enabled">Force Enabled</option>
                <option value="disabled">Bypass</option>
              </select>
            </div>
          </div>

          {groups.length > 0 && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-ink-secondary">Groups</label>
              <div className="flex flex-wrap gap-1.5">
                {groups.map((g) => {
                  const selected = promoteForm.groups.includes(g.name)
                  return (
                    <button
                      key={g.name}
                      type="button"
                      onClick={() =>
                        setPromoteForm({
                          ...promoteForm,
                          groups: selected
                            ? promoteForm.groups.filter((x) => x !== g.name)
                            : [...promoteForm.groups, g.name],
                        })
                      }
                      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs transition cursor-pointer ${
                        selected
                          ? 'border-accent bg-accent-soft text-accent'
                          : 'border-line text-ink-secondary hover:border-line-strong'
                      }`}
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: g.color || '#006fff' }}
                      />
                      {g.name}
                    </button>
                  )
                })}
              </div>
            </div>
          )}

          <label className="flex items-center gap-2 text-xs text-ink-secondary cursor-pointer">
            <input
              type="checkbox"
              checked={promoteForm.watch_offline}
              onChange={(e) => setPromoteForm({ ...promoteForm, watch_offline: e.target.checked })}
              className="h-4 w-4 rounded accent-accent"
            />
            Alert when this device goes offline
          </label>

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <button type="button" onClick={closePromoteModal} className="btn-secondary text-xs">
              Cancel
            </button>
            <button type="submit" disabled={promoteMutation.isPending} className="btn-primary text-xs">
              <Sparkles className="h-3.5 w-3.5" />
              {promoteMutation.isPending ? 'Promoting...' : 'Promote Device'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Add / Edit Device Group Modal */}
      <ModalDialog
        open={groupModalOpen}
        onClose={closeGroupModal}
        error={error}
        title={editingGroupOriginalName ? `Edit Group: ${editingGroupOriginalName}` : 'Add Device Group'}
        subtitle="Configure shared DNS blocking, upstream resolver override & firewall zone"
        maxWidth="max-w-md"
      >
        <form onSubmit={handleSaveGroup} className="space-y-3.5">
          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Group Name *</label>
            <input
              required
              disabled={Boolean(editingGroupOriginalName)}
              value={editGroup.name}
              onChange={(e) => setEditGroup({ ...editGroup, name: e.target.value })}
              placeholder="e.g. iot, trusted, kids, servers"
              className="input-field font-mono disabled:opacity-60"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Description</label>
            <input
              value={editGroup.description || ''}
              onChange={(e) => setEditGroup({ ...editGroup, description: e.target.value })}
              placeholder="Smart home sensors & appliances"
              className="input-field"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Badge Color</label>
              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                {GROUP_COLOR_SWATCHES.map((swatch) => (
                  <button
                    key={swatch}
                    type="button"
                    onClick={() => setEditGroup({ ...editGroup, color: swatch })}
                    style={{ backgroundColor: swatch }}
                    className={`h-6 w-6 rounded-full transition cursor-pointer ${
                      editGroup.color === swatch
                        ? 'ring-2 ring-accent ring-offset-2 ring-offset-surface'
                        : 'opacity-80 hover:opacity-100'
                    }`}
                    title={swatch}
                  />
                ))}
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Firewall Zone (optional)
              </label>
              <input
                value={editGroup.firewall_zone || ''}
                onChange={(e) => setEditGroup({ ...editGroup, firewall_zone: e.target.value })}
                placeholder="e.g. iot, dmz, trusted"
                className="input-field font-mono"
              />
            </div>
          </div>

          <div className="space-y-3 rounded-lg border border-line bg-surface-subtle/60 p-3">
            <label className="flex items-center justify-between text-xs font-medium text-ink cursor-pointer">
              <span>Enable DNS Adblocking for Members</span>
              <input
                type="checkbox"
                checked={Boolean(editGroup.dns_profile?.blocking_enabled)}
                onChange={(e) =>
                  setEditGroup({
                    ...editGroup,
                    dns_profile: {
                      ...(editGroup.dns_profile || { blocking_enabled: true }),
                      blocking_enabled: e.target.checked,
                    },
                  })
                }
                className="h-4 w-4 rounded accent-accent"
              />
            </label>

            <div>
              <label className="mb-1 block text-xs text-ink-muted">DNS Upstream Override (optional)</label>
              <input
                value={editGroup.dns_profile?.upstream_override || ''}
                onChange={(e) =>
                  setEditGroup({
                    ...editGroup,
                    dns_profile: {
                      ...(editGroup.dns_profile || { blocking_enabled: true }),
                      upstream_override: e.target.value,
                    },
                  })
                }
                placeholder="https://family.cloudflare-dns.com/dns-query"
                className="input-field font-mono text-xs"
              />
            </div>
          </div>

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <button type="button" onClick={closeGroupModal} className="btn-secondary text-xs">
              Cancel
            </button>
            <button type="submit" disabled={saveGroupMutation.isPending} className="btn-primary text-xs">
              <Save className="h-3.5 w-3.5" />
              {saveGroupMutation.isPending
                ? 'Saving...'
                : editingGroupOriginalName
                  ? 'Save Changes'
                  : 'Create Group'}
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  )
}
