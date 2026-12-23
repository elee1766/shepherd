import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  ArrowUpRight,
  Cable,
  CheckCircle2,
  Edit2,
  Eye,
  Flag,
  Flame,
  Laptop,
  Layers,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
  Save,
  Search,
  Shield,
  ShieldOff,
  Sparkles,
  Trash2,
  Wifi,
  X,
} from 'lucide-react'
import {
  DataFlag,
  Device,
  DeviceDNSStats,
  DeviceGroup,
  DeviceTrafficStats,
  DiscoveredDevice,
  DNSPause,
  FlowRecord,
  GraphEdge,
  GraphNode,
  Lease,
  MetricPoint,
  Network,
  TopologyGraph,
  apiFetch,
  formatBps,
  formatBytes,
  timeAgo,
} from '../api'
import { TimeSeriesChart } from '../components/Charts'

interface ClientsViewProps {
  refreshTick: number
  onFlagsChanged?: () => void
}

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

interface UnifiedClient {
  key: string
  known: boolean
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
  lastSeen?: string
  watchOffline: boolean
  attachment?: AttachmentInfo
  dnsStats?: ClientDNSInfo
  activeFlags?: DataFlag[]
  device?: Device
  discovered?: DiscoveredDevice
}

type MainSubTab = 'clients' | 'groups'
type FilterTab = 'all' | 'known' | 'unknown' | 'online' | 'offline'

const GROUP_COLOR_SWATCHES = [
  '#3b82f6',
  '#10b981',
  '#a855f7',
  '#f59e0b',
  '#ef4444',
  '#06b6d4',
  '#ec4899',
  '#6366f1',
]

const emptyGroup = (): DeviceGroup => ({
  name: '',
  description: '',
  color: '#3b82f6',
  firewall_zone: '',
  dns_profile: { blocking_enabled: true, upstream_override: '' },
})

function formatLinkSpeedShort(mbps?: number): string {
  if (!mbps || mbps <= 0) return ''
  if (mbps >= 1000) {
    const g = mbps / 1000
    return Number.isInteger(g) ? `${g}G` : `${g.toFixed(1)}G`
  }
  return `${mbps}M`
}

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

export function ClientsView({ refreshTick, onFlagsChanged }: ClientsViewProps) {
  const [subTab, setSubTab] = useState<MainSubTab>('clients')
  const [devices, setDevices] = useState<Device[]>([])
  const [discovered, setDiscovered] = useState<DiscoveredDevice[]>([])
  const [leases, setLeases] = useState<Lease[]>([])
  const [monDevices, setMonDevices] = useState<DeviceTrafficStats[]>([])
  const [groups, setGroups] = useState<DeviceGroup[]>([])
  const [networks, setNetworks] = useState<Network[]>([])
  const [pauses, setPauses] = useState<DNSPause[]>([])
  const [topologyGraph, setTopologyGraph] = useState<TopologyGraph>({ nodes: [], edges: [] })
  const [dnsDevices, setDnsDevices] = useState<DeviceDNSStats[]>([])
  const [deviceFlags, setDeviceFlags] = useState<DataFlag[]>([])

  const [filterTab, setFilterTab] = useState<FilterTab>('all')
  const [groupFilter, setGroupFilter] = useState<string>('all')
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)

  // Group CRUD modal state
  const [groupModalOpen, setGroupModalOpen] = useState(false)
  const [editingGroupOriginalName, setEditingGroupOriginalName] = useState<string | null>(null)
  const [editGroup, setEditGroup] = useState<DeviceGroup>(emptyGroup)
  const [savingGroup, setSavingGroup] = useState(false)
  const [togglingGroup, setTogglingGroup] = useState<string | null>(null)
  const [confirmDeleteGroup, setConfirmDeleteGroup] = useState<string | null>(null)

  // Slide-over Inspector state
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editDev, setEditDev] = useState<Device>(emptyDevice)
  const [macsText, setMacsText] = useState('')
  const [aliasesText, setAliasesText] = useState('')
  const [customRulesText, setCustomRulesText] = useState('')
  const [flows, setFlows] = useState<FlowRecord[]>([])
  const [flowsLoading, setFlowsLoading] = useState(false)
  const [devChartRange, setDevChartRange] = useState<'1h' | '6h' | '24h'>('1h')
  const [devRxPts, setDevRxPts] = useState<MetricPoint[]>([])
  const [devTxPts, setDevTxPts] = useState<MetricPoint[]>([])
  const [devMetricsLoading, setDevMetricsLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [pausingDev, setPausingDev] = useState(false)

  // Inline Data Quality Flag state inside Device Inspector
  const [flagFormOpen, setFlagFormOpen] = useState(false)
  const [flagReason, setFlagReason] = useState('outdated')
  const [flagField, setFlagField] = useState('')
  const [flagNote, setFlagNote] = useState('')
  const [submittingFlag, setSubmittingFlag] = useState(false)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3500)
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

  const loadAll = useCallback(async () => {
    try {
      const [devRes, discRes, leaseRes, monRes, grpRes, netRes, pauseRes, topoRes, dnsDevRes, flagRes] =
        await Promise.allSettled([
          apiFetch<Device[]>('/api/v1/devices'),
          apiFetch<DiscoveredDevice[]>('/api/v1/discovered'),
          apiFetch<Lease[]>('/api/v1/leases'),
          apiFetch<DeviceTrafficStats[]>('/api/v1/monitor/devices'),
          apiFetch<DeviceGroup[]>('/api/v1/groups'),
          apiFetch<Network[]>('/api/v1/networks'),
          apiFetch<DNSPause[]>('/api/v1/dns/pauses'),
          apiFetch<TopologyGraph>('/api/v1/topology/graph'),
          apiFetch<DeviceDNSStats[]>('/api/v1/dns/devices'),
          apiFetch<DataFlag[]>('/api/v1/flags?status=active&target_kind=device'),
        ])
      if (devRes.status === 'fulfilled') setDevices(Array.isArray(devRes.value) ? devRes.value : [])
      if (discRes.status === 'fulfilled') setDiscovered(Array.isArray(discRes.value) ? discRes.value : [])
      if (leaseRes.status === 'fulfilled') setLeases(Array.isArray(leaseRes.value) ? leaseRes.value : [])
      if (monRes.status === 'fulfilled') setMonDevices(Array.isArray(monRes.value) ? monRes.value : [])
      if (grpRes.status === 'fulfilled') setGroups(Array.isArray(grpRes.value) ? grpRes.value : [])
      if (netRes.status === 'fulfilled') setNetworks(Array.isArray(netRes.value) ? netRes.value : [])
      if (pauseRes.status === 'fulfilled') setPauses(Array.isArray(pauseRes.value) ? pauseRes.value : [])
      if (topoRes.status === 'fulfilled' && topoRes.value) {
        setTopologyGraph({
          generated_at: topoRes.value.generated_at,
          nodes: Array.isArray(topoRes.value.nodes) ? topoRes.value.nodes : [],
          edges: Array.isArray(topoRes.value.edges) ? topoRes.value.edges : [],
          warnings: Array.isArray(topoRes.value.warnings) ? topoRes.value.warnings : [],
        })
      }
      if (dnsDevRes.status === 'fulfilled') {
        setDnsDevices(Array.isArray(dnsDevRes.value) ? dnsDevRes.value : [])
      }
      if (flagRes.status === 'fulfilled') {
        setDeviceFlags(Array.isArray(flagRes.value) ? flagRes.value : [])
      }
      setError(null)
    } catch (e: any) {
      setError(e?.message || 'Failed to load clients')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll, refreshTick])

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

  // Derive per-client topology attachment badges from /api/v1/topology/graph
  const attachmentIndex = useMemo(() => {
    const nodeById = new Map<string, GraphNode>()
    const nodeByMac = new Map<string, GraphNode>()
    for (const n of topologyGraph.nodes || []) {
      nodeById.set(n.id, n)
      if (n.mac) nodeByMac.set(n.mac.toLowerCase(), n)
    }
    const edgeToTarget = new Map<string, GraphEdge>()
    for (const e of topologyGraph.edges || []) {
      if (!edgeToTarget.has(e.target)) edgeToTarget.set(e.target, e)
    }

    const resolveForNode = (nodeId: string, fallbackIface?: string): AttachmentInfo | undefined => {
      const edge = edgeToTarget.get(nodeId)
      if (!edge) {
        if (fallbackIface) return { label: fallbackIface, kind: 'direct' }
        return undefined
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
      const ifaceLabel = edge.port || (parent?.metadata?.interface as string | undefined) || fallbackIface || parentName
      const speed = formatLinkSpeedShort(edge.speed_mbps)
      return {
        label: `${ifaceLabel}${speed ? ` (${speed})` : ''}`,
        kind: 'direct',
        detail: parent?.kind === 'network' ? parent.name : undefined,
      }
    }

    return { nodeByMac, resolveForNode }
  }, [topologyGraph])

  // Index per-device DNS query stats from /api/v1/dns/devices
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

  const unified: UnifiedClient[] = useMemo(() => {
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
    const rows: UnifiedClient[] = []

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

      const v4Lease = devLeases.find((l) => l.family === 4 && l.state === 'active') || devLeases.find((l) => l.family === 4)
      const v6Lease = devLeases.find((l) => l.family === 6 && l.state === 'active') || devLeases.find((l) => l.family === 6)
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

      const leaseState = v4Lease
        ? v4Lease.is_static
          ? 'Static'
          : v4Lease.state
        : resV4
          ? 'Reserved'
          : '—'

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

      rows.push({
        key: `dev:${dev.id}`,
        known: true,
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
        lastSeen: disc?.last_seen,
        watchOffline: Boolean(dev.watch_offline),
        attachment,
        dnsStats,
        activeFlags: flagsByDeviceId.get(dev.id),
        device: dev,
        discovered: disc,
      })
    }

    // Add unknown discovered clients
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

      rows.push({
        key: `disc:${macLow}`,
        known: false,
        online: Boolean(disc.online),
        name: disc.observed_hostname || disc.vendor || disc.mac,
        hostname: disc.observed_hostname || '',
        vendor: disc.vendor || 'Unknown Vendor',
        ipv4,
        ipv6,
        macs: disc.mac ? [disc.mac] : [],
        groups: [],
        rxBps: mon?.rx_bps || 0,
        txBps: mon?.tx_bps || 0,
        leaseState: v4Lease ? v4Lease.state : 'Observed',
        lastSeen: disc.last_seen,
        watchOffline: false,
        attachment,
        dnsStats,
        discovered: disc,
      })
    }

    rows.sort((a, b) => {
      if (a.online !== b.online) return a.online ? -1 : 1
      return a.name.localeCompare(b.name)
    })
    return rows
  }, [devices, discovered, leases, monDevices, attachmentIndex, dnsDeviceIndex, flagsByDeviceId])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return unified.filter((c) => {
      if (filterTab === 'known' && !c.known) return false
      if (filterTab === 'unknown' && c.known) return false
      if (filterTab === 'online' && !c.online) return false
      if (filterTab === 'offline' && c.online) return false
      if (groupFilter !== 'all' && !c.groups.includes(groupFilter)) return false
      if (!q) return true
      return (
        c.name.toLowerCase().includes(q) ||
        c.hostname.toLowerCase().includes(q) ||
        c.vendor.toLowerCase().includes(q) ||
        c.ipv4.toLowerCase().includes(q) ||
        c.ipv6.toLowerCase().includes(q) ||
        c.macs.some((m) => m.toLowerCase().includes(q)) ||
        c.groups.some((g) => g.toLowerCase().includes(q)) ||
        (c.attachment?.label || '').toLowerCase().includes(q) ||
        (c.device?.aliases || []).some((a) => a.toLowerCase().includes(q))
      )
    })
  }, [unified, filterTab, groupFilter, search])

  const counts = useMemo(
    () => ({
      all: unified.length,
      known: unified.filter((c) => c.known).length,
      unknown: unified.filter((c) => !c.known).length,
      online: unified.filter((c) => c.online).length,
      offline: unified.filter((c) => !c.online).length,
    }),
    [unified],
  )

  const loadDeviceMetrics = useCallback(async (deviceId: string, range: '1h' | '6h' | '24h') => {
    setDevMetricsLoading(true)
    try {
      const now = new Date()
      const hours = range === '24h' ? 24 : range === '6h' ? 6 : 1
      const from = new Date(now.getTime() - hours * 3600 * 1000).toISOString()
      const to = now.toISOString()
      const res = range === '1h' ? '10s' : '1m'
      const [rxRes, txRes] = await Promise.allSettled([
        apiFetch<MetricPoint[]>(
          `/api/v1/metrics/query?series=device_rx_bps&label=${encodeURIComponent(deviceId)}&resolution=${res}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
        ),
        apiFetch<MetricPoint[]>(
          `/api/v1/metrics/query?series=device_tx_bps&label=${encodeURIComponent(deviceId)}&resolution=${res}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
        ),
      ])
      setDevRxPts(rxRes.status === 'fulfilled' && Array.isArray(rxRes.value) ? rxRes.value : [])
      setDevTxPts(txRes.status === 'fulfilled' && Array.isArray(txRes.value) ? txRes.value : [])
    } finally {
      setDevMetricsLoading(false)
    }
  }, [])

  useEffect(() => {
    if (drawerOpen && editDev.id) {
      loadDeviceMetrics(editDev.id, devChartRange)
    }
  }, [drawerOpen, editDev.id, devChartRange, loadDeviceMetrics, refreshTick])

  const openInspector = async (dev: Device) => {
    const cloned: Device = {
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
    setEditDev(cloned)
    setMacsText(cloned.macs.join(', '))
    setAliasesText(cloned.aliases.join(', '))
    setCustomRulesText(cloned.dns_policy.custom_rules.join('\n'))
    setFlows([])
    setDevRxPts([])
    setDevTxPts([])
    setDevChartRange('1h')
    setFlagFormOpen(false)
    setFlagReason('outdated')
    setFlagField('')
    setFlagNote('')
    setDrawerOpen(true)

    if (dev.id) {
      setFlowsLoading(true)
      try {
        const fl = await apiFetch<FlowRecord[]>(`/api/v1/monitor/devices/${encodeURIComponent(dev.id)}/flows`)
        setFlows(Array.isArray(fl) ? fl : [])
      } catch {
        setFlows([])
      } finally {
        setFlowsLoading(false)
      }
    }
  }

  const openCreateDevice = () => {
    const d = emptyDevice()
    setEditDev(d)
    setMacsText('')
    setAliasesText('')
    setCustomRulesText('')
    setFlows([])
    setDevRxPts([])
    setDevTxPts([])
    setFlagFormOpen(false)
    setFlagReason('outdated')
    setFlagField('')
    setFlagNote('')
    setDrawerOpen(true)
  }

  // Group CRUD handlers
  const openAddGroup = () => {
    setEditingGroupOriginalName(null)
    setEditGroup(emptyGroup())
    setGroupModalOpen(true)
  }

  const openEditGroup = (g: DeviceGroup) => {
    setEditingGroupOriginalName(g.name)
    setEditGroup({
      name: g.name,
      description: g.description || '',
      color: g.color || '#3b82f6',
      firewall_zone: g.firewall_zone || '',
      dns_profile: {
        blocking_enabled: Boolean(g.dns_profile?.blocking_enabled),
        upstream_override: g.dns_profile?.upstream_override || '',
      },
    })
    setGroupModalOpen(true)
  }

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault()
    const cleanName = editGroup.name.trim()
    if (!cleanName) return
    setSavingGroup(true)
    setError(null)
    try {
      const payload: DeviceGroup = {
        name: cleanName,
        description: editGroup.description?.trim() || '',
        color: editGroup.color || '#3b82f6',
        firewall_zone: editGroup.firewall_zone?.trim() || '',
        dns_profile: {
          blocking_enabled: Boolean(editGroup.dns_profile?.blocking_enabled),
          upstream_override: editGroup.dns_profile?.upstream_override?.trim() || '',
        },
      }
      if (editingGroupOriginalName) {
        await apiFetch(`/api/v1/groups/${encodeURIComponent(editingGroupOriginalName)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        })
        showToast(`Group "${cleanName}" updated`)
      } else {
        await apiFetch('/api/v1/groups', {
          method: 'POST',
          body: JSON.stringify(payload),
        })
        showToast(`Group "${cleanName}" created`)
      }
      setGroupModalOpen(false)
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to save device group')
    } finally {
      setSavingGroup(false)
    }
  }

  const handleToggleGroupBlocking = async (g: DeviceGroup) => {
    setTogglingGroup(g.name)
    setError(null)
    try {
      const updated: DeviceGroup = {
        ...g,
        dns_profile: {
          ...(g.dns_profile || { blocking_enabled: true }),
          blocking_enabled: !g.dns_profile?.blocking_enabled,
        },
      }
      await apiFetch(`/api/v1/groups/${encodeURIComponent(g.name)}`, {
        method: 'PUT',
        body: JSON.stringify(updated),
      })
      showToast(
        `DNS blocking ${updated.dns_profile.blocking_enabled ? 'enabled' : 'disabled'} for group "${g.name}"`,
      )
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to toggle group DNS blocking')
    } finally {
      setTogglingGroup(null)
    }
  }

  const handleDeleteGroup = async (name: string) => {
    setError(null)
    try {
      await apiFetch(`/api/v1/groups/${encodeURIComponent(name)}`, { method: 'DELETE' })
      setConfirmDeleteGroup(null)
      if (groupFilter === name) setGroupFilter('all')
      showToast(`Group "${name}" deleted`)
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to delete group')
    }
  }

  const handleSaveDevice = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editDev.hostname.trim()) return
    setSaving(true)
    setError(null)
    try {
      const payload: Device = {
        ...editDev,
        hostname: editDev.hostname.trim(),
        display_name: editDev.display_name?.trim() || '',
        macs: macsText
          .split(/[,\n\s]+/)
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean),
        aliases: aliasesText
          .split(/[,\n]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        reservations: (editDev.reservations || []).filter((r) => r.network_id && (r.ipv4 || r.ipv6_interface_id)),
        dns_policy: {
          blocking_mode: editDev.dns_policy?.blocking_mode || 'inherit',
          custom_rules: customRulesText
            .split('\n')
            .map((s) => s.trim())
            .filter(Boolean),
        },
      }
      if (editDev.id) {
        await apiFetch(`/api/v1/devices/${encodeURIComponent(editDev.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        })
      } else {
        await apiFetch('/api/v1/devices', {
          method: 'POST',
          body: JSON.stringify(payload),
        })
      }
      setDrawerOpen(false)
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to save device')
    } finally {
      setSaving(false)
    }
  }

  const handleDeleteDevice = async () => {
    if (!editDev.id) return
    setDeleting(true)
    setError(null)
    try {
      await apiFetch(`/api/v1/devices/${encodeURIComponent(editDev.id)}`, { method: 'DELETE' })
      setDrawerOpen(false)
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to delete device')
    } finally {
      setDeleting(false)
    }
  }

  const devicePauseScope = editDev.id ? `device:${editDev.id}` : ''
  const activeDevicePause = pauses.find((p) => p.scope === devicePauseScope)

  const toggleDevicePause = async () => {
    if (!editDev.id) return
    setPausingDev(true)
    try {
      if (activeDevicePause) {
        await apiFetch(`/api/v1/dns/pauses/${encodeURIComponent(devicePauseScope)}`, { method: 'DELETE' })
      } else {
        await apiFetch('/api/v1/dns/pauses', {
          method: 'POST',
          body: JSON.stringify({
            scope: devicePauseScope,
            duration_seconds: 900,
            reason: `Paused 15m for ${editDev.hostname}`,
          }),
        })
      }
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to toggle device DNS pause')
    } finally {
      setPausingDev(false)
    }
  }

  const handleSubmitDeviceFlag = async () => {
    if (!editDev.id || !flagNote.trim()) return
    setSubmittingFlag(true)
    setError(null)
    try {
      await apiFetch('/api/v1/flags', {
        method: 'POST',
        body: JSON.stringify({
          target_kind: 'device',
          target_id: editDev.id,
          field: flagField.trim() || undefined,
          reason: flagReason,
          note: flagNote.trim(),
        }),
      })
      setFlagFormOpen(false)
      setFlagReason('outdated')
      setFlagField('')
      setFlagNote('')
      showToast(`Flagged "${editDev.display_name || editDev.hostname}" for review`)
      await loadAll()
      onFlagsChanged?.()
    } catch (e: any) {
      setError(e?.message || 'Failed to submit data quality flag')
    } finally {
      setSubmittingFlag(false)
    }
  }

  const openPromoteModal = (disc: DiscoveredDevice) => {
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

  const handlePromoteSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!promoteTarget || !promoteForm.hostname.trim()) return
    setSaving(true)
    setError(null)
    try {
      const payload: Partial<Device> = {
        hostname: promoteForm.hostname.trim(),
        display_name: promoteForm.display_name.trim(),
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
      await apiFetch(`/api/v1/discovered/${encodeURIComponent(promoteTarget.mac)}/promote`, {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      setPromoteTarget(null)
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to promote device')
    } finally {
      setSaving(false)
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

      {/* Top Sub-Tab Switcher: Clients | Device Groups */}
      <div className="card p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
          <button
            onClick={() => setSubTab('clients')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'clients'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
            }`}
          >
            <Laptop className="h-3.5 w-3.5" />
            Clients
            <span className="ml-0.5 rounded-full bg-slate-200/80 px-1.5 py-0.5 text-[10px] dark:bg-slate-700/80">
              {counts.all}
            </span>
          </button>
          <button
            onClick={() => setSubTab('groups')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'groups'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
            }`}
          >
            <Layers className="h-3.5 w-3.5" />
            Device Groups
            <span className="ml-0.5 rounded-full bg-slate-200/80 px-1.5 py-0.5 text-[10px] dark:bg-slate-700/80">
              {groups.length}
            </span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button onClick={loadAll} className="btn-secondary text-xs" title="Refresh">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
          {subTab === 'clients' ? (
            <button onClick={openCreateDevice} className="btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              Add Device
            </button>
          ) : (
            <button onClick={openAddGroup} className="btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              Add Group
            </button>
          )}
        </div>
      </div>

      {/* SUB-TAB 1: Clients */}
      {subTab === 'clients' && (
        <>
          {/* Filter & Search Bar */}
          <div className="card p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
                {(
                  [
                    ['all', 'All'],
                    ['known', 'Known'],
                    ['unknown', 'Unknown'],
                    ['online', 'Online'],
                    ['offline', 'Offline'],
                  ] as [FilterTab, string][]
                ).map(([id, label]) => (
                  <button
                    key={id}
                    onClick={() => setFilterTab(id)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                      filterTab === id
                        ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                        : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                    }`}
                  >
                    {label} <span className="ml-1 opacity-70">{counts[id]}</span>
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={groupFilter}
                  onChange={(e) => setGroupFilter(e.target.value)}
                  className="input-field w-auto py-1.5 text-xs"
                >
                  <option value="all">All Groups</option>
                  {groups.map((g) => (
                    <option key={g.name} value={g.name}>
                      {g.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by hostname, display name, IP, MAC, vendor, switch/AP port, alias, or group..."
                className="input-field pl-9"
              />
            </div>
          </div>

          {/* Unified Clients Table */}
          <div className="card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50/80 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Client</th>
                    <th className="px-4 py-3">Connection</th>
                    <th className="px-4 py-3">IP & MAC</th>
                    <th className="px-4 py-3">Groups</th>
                    <th className="px-4 py-3">Live Rate</th>
                    <th className="px-4 py-3">DNS</th>
                    <th className="px-4 py-3">Lease</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {filtered.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-10 text-center text-slate-500 dark:text-slate-400">
                        {loading ? 'Loading devices...' : 'No clients match the current filter.'}
                      </td>
                    </tr>
                  ) : (
                    filtered.map((c) => (
                      <tr
                        key={c.key}
                        onClick={() => (c.device ? openInspector(c.device) : c.discovered && openPromoteModal(c.discovered))}
                        className="cursor-pointer transition hover:bg-slate-50 dark:hover:bg-slate-800/40"
                      >
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2.5">
                            <span
                              className={`h-2.5 w-2.5 shrink-0 rounded-full ${c.online ? 'bg-emerald-500' : 'bg-slate-400'}`}
                              title={c.online ? 'Online' : `Last seen ${timeAgo(c.lastSeen)}`}
                            />
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">{c.name}</span>
                                {!c.known && (
                                  <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-500">
                                    Unknown
                                  </span>
                                )}
                                {c.activeFlags && c.activeFlags.length > 0 && (
                                  <span
                                    title={c.activeFlags
                                      .map(
                                        (f) =>
                                          `${f.reason.replace(/_/g, ' ')}${f.field ? ` (${f.field})` : ''}: ${f.note}`,
                                      )
                                      .join('\n')}
                                    className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-600 dark:text-amber-400"
                                  >
                                    <Flag className="h-2.5 w-2.5 shrink-0" />
                                    Flagged{c.activeFlags.length > 1 ? ` (${c.activeFlags.length})` : ''}
                                  </span>
                                )}
                                {c.watchOffline && (
                                  <span title="Watched for offline alerts">
                                    <Eye className="h-3.5 w-3.5 text-blue-400" />
                                  </span>
                                )}
                              </div>
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                                {c.hostname && c.hostname !== c.name ? `${c.hostname} · ` : ''}
                                {c.vendor || '—'}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          {c.attachment ? (
                            <span
                              title={c.attachment.detail || c.attachment.label}
                              className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                                c.attachment.kind === 'wifi'
                                  ? 'border-purple-500/30 bg-purple-500/10 text-purple-600 dark:text-purple-300'
                                  : c.attachment.kind === 'wired'
                                    ? 'border-blue-500/30 bg-blue-500/10 text-blue-600 dark:text-blue-300'
                                    : 'border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300'
                              }`}
                            >
                              {c.attachment.kind === 'wifi' ? (
                                <Wifi className="h-3 w-3 shrink-0" />
                              ) : (
                                <Cable className="h-3 w-3 shrink-0" />
                              )}
                              <span className="max-w-[190px] truncate">{c.attachment.label}</span>
                            </span>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono">
                          <div className="text-slate-800 dark:text-slate-200">{c.ipv4 || '—'}</div>
                          {c.ipv6 && <div className="text-[10px] text-slate-400 truncate max-w-[180px]">{c.ipv6}</div>}
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">{c.macs[0] || '—'}</div>
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap gap-1">
                            {c.groups.length === 0 ? (
                              <span className="text-slate-400">—</span>
                            ) : (
                              c.groups.map((g) => (
                                <span
                                  key={g}
                                  className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200"
                                >
                                  <span
                                    className="h-1.5 w-1.5 rounded-full"
                                    style={{ backgroundColor: groupColorMap.get(g) || '#3b82f6' }}
                                  />
                                  {g}
                                </span>
                              ))
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono whitespace-nowrap">
                          <div className="text-emerald-500">↓ {formatBps(c.rxBps)}</div>
                          <div className="text-indigo-400">↑ {formatBps(c.txBps)}</div>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          {c.dnsStats && c.dnsStats.total > 0 ? (
                            <div>
                              <div className="font-mono font-medium text-slate-800 dark:text-slate-200">
                                {c.dnsStats.total.toLocaleString()} <span className="text-[10px] font-sans text-slate-400">q</span>
                              </div>
                              <div
                                className={`text-[10px] font-semibold ${
                                  c.dnsStats.blockedPct > 0 ? 'text-rose-400' : 'text-slate-400'
                                }`}
                              >
                                {c.dnsStats.blockedPct.toFixed(1)}% blocked
                              </div>
                            </div>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium capitalize ${
                              c.leaseState === 'Static'
                                ? 'bg-blue-500/15 text-blue-400'
                                : c.leaseState === 'active'
                                  ? 'bg-emerald-500/15 text-emerald-500'
                                  : 'bg-slate-200/70 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                            }`}
                          >
                            {c.leaseState}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                          {!c.known && c.discovered ? (
                            <button onClick={() => openPromoteModal(c.discovered!)} className="btn-primary px-2.5 py-1 text-xs">
                              <Sparkles className="h-3 w-3" />
                              Promote
                            </button>
                          ) : c.device ? (
                            <button onClick={() => openInspector(c.device!)} className="btn-secondary px-2.5 py-1 text-xs">
                              Inspect
                            </button>
                          ) : null}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* SUB-TAB 2: Device Groups CRUD */}
      {subTab === 'groups' && (
        <div className="space-y-4">
          {groups.length === 0 ? (
            <div className="card p-10 text-center space-y-3">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-blue-500/10 text-blue-500">
                <Layers className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">No Device Groups Yet</h3>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Organize clients into groups (e.g. Trusted, IoT, Kids, Servers) to apply shared DNS blocking profiles,
                  upstream overrides, and firewall zone policies.
                </p>
              </div>
              <button onClick={openAddGroup} className="btn-primary text-xs">
                <Plus className="h-3.5 w-3.5" /> Add First Group
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
              {groups.map((g) => {
                const memberCount = groupMemberCounts.get(g.name) || 0
                const blockingOn = Boolean(g.dns_profile?.blocking_enabled)
                return (
                  <div key={g.name} className="card p-4 flex flex-col justify-between gap-4">
                    <div className="space-y-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span
                            className="h-3.5 w-3.5 shrink-0 rounded-full ring-2 ring-white dark:ring-slate-900 shadow-sm"
                            style={{ backgroundColor: g.color || '#3b82f6' }}
                          />
                          <div className="min-w-0">
                            <h3 className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                              {g.name}
                            </h3>
                            <button
                              onClick={() => {
                                setGroupFilter(g.name)
                                setSubTab('clients')
                              }}
                              className="text-[11px] font-medium text-blue-500 hover:underline"
                            >
                              {memberCount} member{memberCount === 1 ? '' : 's'}
                            </button>
                          </div>
                        </div>
                        {g.firewall_zone ? (
                          <span
                            title="Future firewalld zone assignment"
                            className="inline-flex items-center gap-1 rounded-full border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-orange-500 dark:text-orange-300"
                          >
                            <Flame className="h-3 w-3" />
                            {g.firewall_zone}
                          </span>
                        ) : (
                          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-400 dark:bg-slate-800">
                            No Zone
                          </span>
                        )}
                      </div>

                      <p className="text-xs text-slate-500 dark:text-slate-400 min-h-[18px]">
                        {g.description || 'No description provided.'}
                      </p>

                      {/* DNS Profile Row */}
                      <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs space-y-2 dark:border-slate-800 dark:bg-slate-950/60">
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                            {blockingOn ? (
                              <Shield className="h-3.5 w-3.5 text-emerald-500" />
                            ) : (
                              <ShieldOff className="h-3.5 w-3.5 text-amber-500" />
                            )}
                            DNS Blocking
                          </span>
                          <button
                            type="button"
                            disabled={togglingGroup === g.name}
                            onClick={() => handleToggleGroupBlocking(g)}
                            className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full transition-colors disabled:opacity-50 ${
                              blockingOn ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-700'
                            }`}
                            title={blockingOn ? 'Disable DNS blocking for group' : 'Enable DNS blocking for group'}
                          >
                            <span
                              className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition ${
                                blockingOn ? 'translate-x-[18px]' : 'translate-x-[2px]'
                              }`}
                            />
                          </button>
                        </div>

                        <div className="flex items-center justify-between gap-2 border-t border-slate-200 pt-2 dark:border-slate-800">
                          <span className="text-slate-500 dark:text-slate-400">Upstream Override</span>
                          <span
                            className="truncate max-w-[170px] font-mono text-[11px] text-slate-800 dark:text-slate-200"
                            title={g.dns_profile?.upstream_override || 'Global Default'}
                          >
                            {g.dns_profile?.upstream_override || 'Global Default'}
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center justify-end gap-1.5 border-t border-slate-200 pt-2.5 dark:border-slate-800">
                      <button onClick={() => openEditGroup(g)} className="btn-secondary px-2.5 py-1 text-xs">
                        <Edit2 className="h-3 w-3" /> Edit
                      </button>
                      {confirmDeleteGroup === g.name ? (
                        <>
                          <button onClick={() => handleDeleteGroup(g.name)} className="btn-danger px-2.5 py-1 text-xs">
                            Confirm Delete
                          </button>
                          <button
                            onClick={() => setConfirmDeleteGroup(null)}
                            className="btn-secondary px-2 py-1 text-xs"
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          onClick={() => setConfirmDeleteGroup(g.name)}
                          className="btn-secondary px-2 py-1 text-xs text-rose-400"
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

      {/* Slide-over Device Inspector Drawer */}
      {drawerOpen && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/60 backdrop-blur-sm">
          <div className="flex h-full w-full max-w-xl flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {editDev.id ? editDev.display_name || editDev.hostname : 'Add New Device'}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {editDev.id ? `Device ID: ${editDev.id}` : 'Register a static/known device in Shepherd'}
                </p>
              </div>
              <button
                onClick={() => setDrawerOpen(false)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleSaveDevice} className="flex-1 overflow-y-auto p-5 space-y-4">
              {/* Per-device Pause 15m Quick Bar */}
              {editDev.id && (
                <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                  <div className="text-xs">
                    <div className="font-semibold text-slate-800 dark:text-slate-200">Per-Device DNS Adblocking</div>
                    <div className="text-slate-500 dark:text-slate-400">
                      {activeDevicePause
                        ? `Paused until ${new Date(activeDevicePause.until).toLocaleTimeString()}`
                        : 'Temporarily bypass blocklists for this device only'}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={toggleDevicePause}
                    disabled={pausingDev}
                    className={activeDevicePause ? 'btn-primary text-xs' : 'btn-secondary text-xs'}
                  >
                    {activeDevicePause ? (
                      <>
                        <PlayCircle className="h-3.5 w-3.5" /> Resume
                      </>
                    ) : (
                      <>
                        <PauseCircle className="h-3.5 w-3.5 text-amber-500" /> Pause 15m
                      </>
                    )}
                  </button>
                </div>
              )}

              {/* Data Quality Flag Bar & Inline Action */}
              {editDev.id && (
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 space-y-2.5 dark:border-slate-800 dark:bg-slate-950/60">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <div className="font-semibold text-slate-800 dark:text-slate-200">Data Quality Review</div>
                      <div className="text-slate-500 dark:text-slate-400">
                        Flag stale or questionable device fields for agent &amp; operator review
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => setFlagFormOpen((o) => !o)}
                      className="btn-secondary text-xs text-amber-600 dark:text-amber-400"
                    >
                      <Flag className="h-3.5 w-3.5" />
                      {flagFormOpen ? 'Close' : 'Flag as Outdated / Incorrect'}
                    </button>
                  </div>

                  {(flagsByDeviceId.get(editDev.id) || []).length > 0 && (
                    <div className="space-y-1.5">
                      {(flagsByDeviceId.get(editDev.id) || []).map((f) => (
                        <div
                          key={f.id}
                          className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-700 dark:text-amber-300"
                        >
                          <div className="flex flex-wrap items-center gap-1.5 font-semibold">
                            <Flag className="h-3 w-3 shrink-0" />
                            <span className="uppercase">{f.reason.replace(/_/g, ' ')}</span>
                            {f.field && <span className="font-mono opacity-80">({f.field})</span>}
                            <span className="ml-auto font-normal opacity-75">
                              {f.reported_by} · {timeAgo(f.created_at)}
                            </span>
                          </div>
                          {f.note && <div className="mt-0.5 text-amber-800/90 dark:text-amber-200/90">{f.note}</div>}
                        </div>
                      ))}
                    </div>
                  )}

                  {flagFormOpen && (
                    <div className="space-y-2.5 border-t border-slate-200 pt-2.5 dark:border-slate-800">
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <div>
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-300">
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
                          <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-300">
                            Field <span className="opacity-70">(optional)</span>
                          </label>
                          <input
                            value={flagField}
                            onChange={(e) => setFlagField(e.target.value)}
                            placeholder="e.g. reservations, macs, hostname"
                            className="input-field py-1.5 font-mono text-xs"
                          />
                        </div>
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-300">
                          Note *
                        </label>
                        <input
                          value={flagNote}
                          onChange={(e) => setFlagNote(e.target.value)}
                          placeholder="Explain what looks outdated or incorrect..."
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
                          disabled={submittingFlag || !flagNote.trim()}
                          onClick={handleSubmitDeviceFlag}
                          className="btn-primary px-2.5 py-1 text-xs"
                        >
                          <Flag className="h-3 w-3" />
                          {submittingFlag ? 'Submitting...' : 'Submit Flag'}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Hostname *</label>
                  <input
                    required
                    value={editDev.hostname}
                    onChange={(e) => setEditDev({ ...editDev, hostname: e.target.value })}
                    placeholder="e.g. nanami"
                    className="input-field font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Display Name</label>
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
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    MAC Addresses (comma-separated)
                  </label>
                  <input
                    value={macsText}
                    onChange={(e) => setMacsText(e.target.value)}
                    placeholder="aa:bb:cc:dd:ee:ff"
                    className="input-field font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    DNS Aliases (comma-separated)
                  </label>
                  <input
                    value={aliasesText}
                    onChange={(e) => setAliasesText(e.target.value)}
                    placeholder="media, plex"
                    className="input-field font-mono"
                  />
                </div>
              </div>

              {/* Reservations */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                    Static IPv4 / IPv6 Reservations
                  </label>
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
                    className="text-xs font-medium text-blue-500 hover:underline"
                  >
                    + Add Reservation
                  </button>
                </div>

                {(editDev.reservations || []).length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">No static reservations configured.</p>
                ) : (
                  <div className="space-y-2">
                    {(editDev.reservations || []).map((res, idx) => (
                      <div key={idx} className="grid grid-cols-12 gap-2 items-center">
                        <select
                          value={res.network_id}
                          onChange={(e) => {
                            const next = [...editDev.reservations]
                            next[idx] = { ...next[idx], network_id: e.target.value }
                            setEditDev({ ...editDev, reservations: next })
                          }}
                          className="input-field col-span-4 text-xs"
                        >
                          <option value="">Network...</option>
                          {networks.map((n) => (
                            <option key={n.id} value={n.id}>
                              {n.name} ({n.interface})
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
                          placeholder="IPv4 (e.g. 192.168.1.50)"
                          className="input-field col-span-4 font-mono text-xs"
                        />
                        <input
                          value={res.ipv6_interface_id || ''}
                          onChange={(e) => {
                            const next = [...editDev.reservations]
                            next[idx] = { ...next[idx], ipv6_interface_id: e.target.value }
                            setEditDev({ ...editDev, reservations: next })
                          }}
                          placeholder="IPv6 IID (::50)"
                          className="input-field col-span-3 font-mono text-xs"
                        />
                        <button
                          type="button"
                          onClick={() => {
                            const next = editDev.reservations.filter((_, i) => i !== idx)
                            setEditDev({ ...editDev, reservations: next })
                          }}
                          className="col-span-1 flex justify-center text-slate-400 hover:text-red-400"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Groups */}
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-slate-200">Groups</label>
                <div className="flex flex-wrap gap-2">
                  {groups.map((g) => {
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
                        className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                          checked
                            ? 'border-blue-500 bg-blue-500/15 text-blue-400'
                            : 'border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300'
                        }`}
                      >
                        <span
                          className="h-2 w-2 rounded-full"
                          style={{ backgroundColor: g.color || '#3b82f6' }}
                        />
                        {g.name}
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* Watch Offline & DNS Policy */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="flex items-center gap-2.5 rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800">
                  <input
                    type="checkbox"
                    checked={Boolean(editDev.watch_offline)}
                    onChange={(e) => setEditDev({ ...editDev, watch_offline: e.target.checked })}
                    className="h-4 w-4 rounded border-slate-600 text-blue-600"
                  />
                  <div>
                    <div className="font-medium text-slate-800 dark:text-slate-200">Watch Offline</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Alert if device goes offline</div>
                  </div>
                </label>

                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    DNS Blocking Mode
                  </label>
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
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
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
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Notes</label>
                <input
                  value={editDev.notes || ''}
                  onChange={(e) => setEditDev({ ...editDev, notes: e.target.value })}
                  className="input-field"
                />
              </div>

              {/* Historical Per-Device Bandwidth Chart */}
              {editDev.id && (
                <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
                  <div className="mb-2.5 flex items-center justify-between">
                    <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      <Activity className="h-3.5 w-3.5 text-emerald-500" />
                      Bandwidth History
                    </h4>
                    <div className="flex items-center gap-1 rounded-lg border border-slate-200 p-0.5 text-[11px] dark:border-slate-800">
                      {(['1h', '6h', '24h'] as const).map((r) => (
                        <button
                          key={r}
                          type="button"
                          onClick={() => setDevChartRange(r)}
                          className={`rounded px-2 py-0.5 font-medium transition ${
                            devChartRange === r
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
                    height={150}
                    formatValue={(v) => formatBps(v)}
                    emptyText={
                      devMetricsLoading
                        ? 'Loading device bandwidth telemetry...'
                        : 'No historical bandwidth samples recorded for this device yet.'
                    }
                    series={[
                      {
                        name: 'Download (Rx)',
                        color: '#10b981',
                        points: devRxPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
                      },
                      {
                        name: 'Upload (Tx)',
                        color: '#6366f1',
                        points: devTxPts.map((p) => ({ x: new Date(p.timestamp).getTime(), y: p.value })),
                      },
                    ]}
                  />
                </div>
              )}

              {/* Active Flows Table */}
              {editDev.id && (
                <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
                  <div className="mb-2 flex items-center justify-between">
                    <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      <Activity className="h-3.5 w-3.5 text-blue-500" />
                      Active Flows ({flows.length})
                    </h4>
                  </div>
                  {flowsLoading ? (
                    <p className="text-xs text-slate-400">Loading active flows...</p>
                  ) : flows.length === 0 ? (
                    <p className="rounded-lg border border-dashed border-slate-300 p-3 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                      No active conntrack flows observed for this device.
                    </p>
                  ) : (
                    <div className="max-h-48 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800">
                      <table className="w-full text-left text-[11px]">
                        <thead className="bg-slate-50 text-slate-500 dark:bg-slate-950 dark:text-slate-400">
                          <tr>
                            <th className="px-2.5 py-1.5">Destination</th>
                            <th className="px-2.5 py-1.5">Proto</th>
                            <th className="px-2.5 py-1.5 text-right">Traffic</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                          {flows.map((fl, i) => {
                            const host = fl.dst_domain || fl.dst_ip || '—'
                            const bytes = fl.rx_bytes + fl.tx_bytes
                            const bps = fl.rx_bps + fl.tx_bps
                            return (
                              <tr key={`${fl.proto}-${fl.src_ip}:${fl.src_port}-${fl.dst_ip}:${fl.dst_port}-${i}`}>
                                <td className="px-2.5 py-1.5 truncate max-w-[220px]" title={host}>
                                  <span className="inline-flex items-center gap-1">
                                    <ArrowUpRight className="h-3 w-3 text-slate-400 shrink-0" />
                                    {host}
                                    {fl.dst_port ? `:${fl.dst_port}` : ''}
                                  </span>
                                </td>
                                <td className="px-2.5 py-1.5 uppercase text-slate-400">{fl.proto}</td>
                                <td className="px-2.5 py-1.5 text-right">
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
              )}

              <div className="flex items-center justify-between gap-2 border-t border-slate-200 pt-4 dark:border-slate-800">
                {editDev.id ? (
                  <button
                    type="button"
                    onClick={handleDeleteDevice}
                    disabled={deleting}
                    className="btn-danger text-xs"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {deleting ? 'Deleting...' : 'Delete Device'}
                  </button>
                ) : (
                  <div />
                )}
                <div className="flex items-center gap-2">
                  <button type="button" onClick={() => setDrawerOpen(false)} className="btn-secondary text-xs">
                    Cancel
                  </button>
                  <button type="submit" disabled={saving} className="btn-primary text-xs">
                    <Save className="h-3.5 w-3.5" />
                    {saving ? 'Saving...' : 'Save Device'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Promote Unknown Device Modal */}
      {promoteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="card w-full max-w-md p-5">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">Promote Unknown Device</h3>
                <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                  {promoteTarget.mac} {promoteTarget.vendor ? `· ${promoteTarget.vendor}` : ''}
                </p>
              </div>
              <button
                onClick={() => setPromoteTarget(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handlePromoteSubmit} className="mt-4 space-y-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Hostname *</label>
                <input
                  required
                  value={promoteForm.hostname}
                  onChange={(e) => setPromoteForm({ ...promoteForm, hostname: e.target.value })}
                  className="input-field font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Display Name</label>
                <input
                  value={promoteForm.display_name}
                  onChange={(e) => setPromoteForm({ ...promoteForm, display_name: e.target.value })}
                  className="input-field"
                />
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Network</label>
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
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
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

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Groups</label>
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
                        className={`rounded-full border px-2.5 py-0.5 text-xs ${
                          selected
                            ? 'border-blue-500 bg-blue-500/15 text-blue-400'
                            : 'border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300'
                        }`}
                      >
                        {g.name}
                      </button>
                    )
                  })}
                </div>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={promoteForm.watch_offline}
                  onChange={(e) => setPromoteForm({ ...promoteForm, watch_offline: e.target.checked })}
                  className="h-4 w-4 rounded"
                />
                Alert when this device goes offline
              </label>

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setPromoteTarget(null)} className="btn-secondary text-xs">
                  Cancel
                </button>
                <button type="submit" disabled={saving} className="btn-primary text-xs">
                  <Sparkles className="h-3.5 w-3.5" />
                  {saving ? 'Promoting...' : 'Promote Device'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add / Edit Device Group Modal */}
      {groupModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="card w-full max-w-md p-5">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {editingGroupOriginalName ? `Edit Group: ${editingGroupOriginalName}` : 'Add Device Group'}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Configure shared DNS blocking, upstream resolver override &amp; firewall zone
                </p>
              </div>
              <button
                onClick={() => setGroupModalOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSaveGroup} className="mt-4 space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Group Name *</label>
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
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Description</label>
                <input
                  value={editGroup.description || ''}
                  onChange={(e) => setEditGroup({ ...editGroup, description: e.target.value })}
                  placeholder="Smart home sensors & appliances"
                  className="input-field"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Badge Color</label>
                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    {GROUP_COLOR_SWATCHES.map((swatch) => (
                      <button
                        key={swatch}
                        type="button"
                        onClick={() => setEditGroup({ ...editGroup, color: swatch })}
                        style={{ backgroundColor: swatch }}
                        className={`h-6 w-6 rounded-full transition ${
                          editGroup.color === swatch
                            ? 'ring-2 ring-offset-2 ring-blue-500 dark:ring-offset-slate-900'
                            : 'opacity-80 hover:opacity-100'
                        }`}
                        title={swatch}
                      />
                    ))}
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    Firewall Zone <span className="text-[10px] opacity-70">(optional)</span>
                  </label>
                  <input
                    value={editGroup.firewall_zone || ''}
                    onChange={(e) => setEditGroup({ ...editGroup, firewall_zone: e.target.value })}
                    placeholder="e.g. iot, dmz, trusted"
                    className="input-field font-mono"
                  />
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 space-y-3 dark:border-slate-800 dark:bg-slate-950/60">
                <label className="flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-200">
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
                    className="h-4 w-4 rounded border-slate-600 text-blue-600"
                  />
                </label>

                <div>
                  <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">
                    DNS Upstream Override <span className="text-[10px] opacity-75">(optional)</span>
                  </label>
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

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setGroupModalOpen(false)} className="btn-secondary text-xs">
                  Cancel
                </button>
                <button type="submit" disabled={savingGroup} className="btn-primary text-xs">
                  <Save className="h-3.5 w-3.5" />
                  {savingGroup ? 'Saving...' : editingGroupOriginalName ? 'Save Changes' : 'Create Group'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
