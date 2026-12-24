import { useMutation, useQuery } from '@tanstack/react-query'
import {
  CheckCircle2,
  Edit2,
  Layers,
  List,
  Network as NetworkIcon,
  Pin,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Trash2,
} from 'lucide-react'
import React, { useMemo, useState } from 'react'
import { useParams } from 'wouter'
import {
  api,
  getErrorMessage,
  timeAgo,
  type DeviceGroup,
  type Lease,
  type Network,
  type PoolUtilization,
  type RAInterfaceStatus,
} from '../api'
import { ProgressBar } from '../components/Charts'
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

type NetworksTab = 'networks' | 'leases' | 'ra'
type FamilyFilter = 'all' | '4' | '6'

const VALID_TABS: readonly NetworksTab[] = ['networks', 'leases', 'ra']

function parseTab(raw?: string): NetworksTab {
  if (raw && (VALID_TABS as readonly string[]).includes(raw)) {
    return raw as NetworksTab
  }
  return 'networks'
}

const emptyNetwork = (): Network => ({
  id: '',
  name: '',
  interface: '',
  enabled: true,
  ipv4_cidr: '192.168.1.0/24',
  ipv4_gateway: '192.168.1.1',
  dhcpv4_enabled: true,
  lease_duration_sec: 86400,
  max_lease_duration_sec: 172800,
  authoritative: true,
  dhcpv4_dns_servers: [],
  dhcpv4_options: [],
  dhcpv4_pools: [{ name: 'default', start: '192.168.1.100', end: '192.168.1.250', client_class: 'any' }],
  ipv6_mode: 'pd-auto',
  ipv6_prefix: '',
  dhcpv6_enabled: true,
  dhcpv6_pool_start: '::1000',
  dhcpv6_pool_end: '::ffff',
  dhcpv6_dns_server: '',
  ra_enabled: true,
  ra_managed_flag: true,
  ra_other_config_flag: true,
  ra_autonomous_flag: true,
  ra_mtu: 1500,
  ra_max_interval_sec: 60,
  ra_advertise_dns: true,
})

function RAFlagPills({
  managed,
  otherConfig,
  autonomous,
}: {
  managed: boolean
  otherConfig: boolean
  autonomous: boolean
}) {
  return (
    <div className="inline-flex items-center gap-1">
      <span
        title="Managed Address Config (M)"
        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
          managed
            ? 'border-accent/30 bg-accent-soft text-accent'
            : 'border-line bg-surface-subtle text-ink-muted'
        }`}
      >
        M
      </span>
      <span
        title="Other Config (O)"
        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
          otherConfig
            ? 'border-emerald-500/30 bg-emerald-500/10 text-ok'
            : 'border-line bg-surface-subtle text-ink-muted'
        }`}
      >
        O
      </span>
      <span
        title="Autonomous SLAAC (A)"
        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
          autonomous
            ? 'border-amber-500/30 bg-amber-500/10 text-warn'
            : 'border-line bg-surface-subtle text-ink-muted'
        }`}
      >
        A
      </span>
    </div>
  )
}

export function NetworksView() {
  const params = useParams<{ tab?: string }>()
  const activeTab = parseTab(params.tab)

  const [activeOnly, setActiveOnly] = useState(true)
  const [familyFilter, setFamilyFilter] = useState<FamilyFilter>('all')
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null)

  // Right-hand InspectorDrawer for Add / Edit Network
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [isEditingExisting, setIsEditingExisting] = useState(false)
  const [editNet, setEditNet] = useState<Network>(emptyNetwork)
  const [dnsServersText, setDnsServersText] = useState('')

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3800)
  }

  // TanStack Queries
  const networksQ = useQuery({
    queryKey: qk.networks,
    queryFn: () => api.networks.list(),
  })
  const poolsQ = useQuery({
    queryKey: qk.dhcpPools,
    queryFn: () => api.dhcp.pools(),
  })
  const leasesQ = useQuery({
    queryKey: qk.leases(activeOnly),
    queryFn: () => api.leases.list({ active: activeOnly ? 'true' : 'false' }),
  })
  const raQ = useQuery({
    queryKey: qk.raStatus,
    queryFn: () => api.ra.status(),
  })
  const groupsQ = useQuery({
    queryKey: qk.groups,
    queryFn: () => api.groups.list(),
  })

  const networks: Network[] = useMemo(
    () => (Array.isArray(networksQ.data) ? networksQ.data : []),
    [networksQ.data],
  )
  const pools: PoolUtilization[] = useMemo(
    () => (Array.isArray(poolsQ.data) ? poolsQ.data : []),
    [poolsQ.data],
  )
  const leases: Lease[] = useMemo(() => (Array.isArray(leasesQ.data) ? leasesQ.data : []), [leasesQ.data])
  const raStatus: RAInterfaceStatus[] = useMemo(() => (Array.isArray(raQ.data) ? raQ.data : []), [raQ.data])
  const groups: DeviceGroup[] = useMemo(
    () => (Array.isArray(groupsQ.data) ? groupsQ.data : []),
    [groupsQ.data],
  )

  const knownClientClasses = useMemo(() => {
    const set = new Set<string>(['any', 'known', 'unknown'])
    for (const g of groups) set.add(`tag:${g.name}`)
    return set
  }, [groups])

  const refreshing = networksQ.isFetching || poolsQ.isFetching || leasesQ.isFetching || raQ.isFetching

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: qk.networks })
    void queryClient.invalidateQueries({ queryKey: qk.dhcpPools })
    void queryClient.invalidateQueries({ queryKey: ['leases'] })
    void queryClient.invalidateQueries({ queryKey: qk.raStatus })
  }

  const handleTabChange = (next: NetworksTab) => {
    navigateTo(`/networks/${next}`, { replace: true })
  }

  // Group pools by network_id for per-network progress bars
  const poolsByNetwork = useMemo(() => {
    const map = new Map<string, PoolUtilization[]>()
    for (const p of pools) {
      const list = map.get(p.network_id) || []
      list.push(p)
      map.set(p.network_id, list)
    }
    return map
  }, [pools])

  // Top MetricTile aggregates
  const metrics = useMemo(() => {
    const enabledNetworks = networks.filter((n) => n.enabled).length
    const dhcpv4Networks = networks.filter((n) => n.dhcpv4_enabled).length
    const activeLeases = leases.filter((l) => l.state === 'active')
    const staticLeases = activeLeases.filter((l) => l.is_static).length
    const v6Leases = activeLeases.filter((l) => l.family === 6).length

    let totalUsed = 0
    let totalCapacity = 0
    for (const p of pools) {
      totalUsed += p.used ?? 0
      totalCapacity += p.total ?? 0
    }
    const poolPct = totalCapacity > 0 ? (totalUsed / totalCapacity) * 100 : 0
    const totalRAs = raStatus.reduce((acc, r) => acc + (r.advertisements_sent || 0), 0)

    return {
      enabledNetworks,
      dhcpv4Networks,
      activeLeaseCount: activeLeases.length,
      staticLeases,
      v6Leases,
      totalUsed,
      totalCapacity,
      poolPct,
      totalRAs,
    }
  }, [networks, leases, pools, raStatus])

  const filteredLeases = useMemo(() => {
    return leases.filter((l) => {
      if (familyFilter === '4' && l.family !== 4) return false
      if (familyFilter === '6' && l.family !== 6) return false
      return true
    })
  }, [leases, familyFilter])

  // Mutations
  const saveNetworkMutation = useMutation({
    mutationFn: async ({ isEdit, payload }: { isEdit: boolean; payload: Network }) => {
      if (isEdit) {
        return api.networks.update(payload.id, payload)
      }
      return api.networks.create(payload)
    },
    onSuccess: (_data, vars) => {
      setError(null)
      setDrawerOpen(false)
      showToast(
        vars.isEdit ? `Network "${vars.payload.name}" updated` : `Network "${vars.payload.name}" created`,
      )
      void queryClient.invalidateQueries({ queryKey: qk.networks })
      void queryClient.invalidateQueries({ queryKey: qk.dhcpPools })
      void queryClient.invalidateQueries({ queryKey: qk.raStatus })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to save network')),
  })

  const deleteNetworkMutation = useMutation({
    mutationFn: (id: string) => api.networks.delete(id),
    onSuccess: (_data, id) => {
      setError(null)
      setConfirmDeleteId(null)
      showToast(`Network "${id}" deleted`)
      void queryClient.invalidateQueries({ queryKey: qk.networks })
      void queryClient.invalidateQueries({ queryKey: qk.dhcpPools })
      void queryClient.invalidateQueries({ queryKey: qk.raStatus })
      void queryClient.invalidateQueries({ queryKey: ['leases'] })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to delete network')),
  })

  const makeStaticMutation = useMutation({
    mutationFn: (lease: Lease) => api.leases.makeStatic(lease.ip),
    onSuccess: (_data, lease) => {
      setError(null)
      showToast(`Pinned ${lease.ip}${lease.hostname ? ` (${lease.hostname})` : ''} as a static reservation`)
      void queryClient.invalidateQueries({ queryKey: ['leases'] })
      void queryClient.invalidateQueries({ queryKey: qk.devices })
      void queryClient.invalidateQueries({ queryKey: qk.dhcpPools })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to convert lease to static reservation')),
  })

  const revokeLeaseMutation = useMutation({
    mutationFn: (ip: string) => api.leases.revoke(ip),
    onSuccess: (_data, ip) => {
      setError(null)
      showToast(`Lease ${ip} revoked`)
      void queryClient.invalidateQueries({ queryKey: ['leases'] })
      void queryClient.invalidateQueries({ queryKey: qk.dhcpPools })
    },
    onError: (e: unknown) => setError(getErrorMessage(e, 'Failed to revoke lease')),
  })

  const openAddDrawer = () => {
    setError(null)
    const fresh = emptyNetwork()
    setEditNet(fresh)
    setDnsServersText('')
    setIsEditingExisting(false)
    setDrawerOpen(true)
  }

  const openEditDrawer = (n: Network) => {
    setError(null)
    const cloned: Network = {
      ...emptyNetwork(),
      ...n,
      max_lease_duration_sec: n.max_lease_duration_sec ?? 172800,
      dhcpv4_options: (n.dhcpv4_options || []).map((o) => ({ ...o })),
      dhcpv4_pools: (n.dhcpv4_pools || []).map((p) => ({ ...p })),
      dhcpv4_dns_servers: [...(n.dhcpv4_dns_servers || [])],
    }
    setEditNet(cloned)
    setDnsServersText((cloned.dhcpv4_dns_servers || []).join(', '))
    setIsEditingExisting(true)
    setDrawerOpen(true)
  }

  const closeDrawer = () => {
    setDrawerOpen(false)
    setError(null)
  }

  const handleSaveNetwork = (e: React.FormEvent) => {
    e.preventDefault()
    if (!editNet.name.trim() || !editNet.interface.trim()) return
    const payload: Network = {
      ...editNet,
      id:
        editNet.id.trim() ||
        editNet.name
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9-]+/g, '-'),
      name: editNet.name.trim(),
      interface: editNet.interface.trim(),
      lease_duration_sec: Number(editNet.lease_duration_sec) || 86400,
      max_lease_duration_sec: Number(editNet.max_lease_duration_sec) || 172800,
      dhcpv4_dns_servers: dnsServersText
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean),
      dhcpv4_options: (editNet.dhcpv4_options || [])
        .filter((o) => Number(o.code) > 0 && o.value.trim() !== '')
        .map((o) => ({
          code: Number(o.code),
          name: o.name?.trim() || undefined,
          value: o.value.trim(),
        })),
      ra_mtu: Number(editNet.ra_mtu) || 1500,
      ra_max_interval_sec: Number(editNet.ra_max_interval_sec) || 60,
    }
    saveNetworkMutation.mutate({ isEdit: isEditingExisting, payload })
  }

  // TanStack Table v9 Columns — DHCP Leases
  const leaseColumns = useMemo<UniFiColumnDef<Lease>[]>(
    () => [
      {
        id: 'ip',
        header: 'IP Address',
        accessorFn: (l) => `${l.ip} v${l.family}`,
        cell: ({ row }) => {
          const l = row.original
          return (
            <div className="flex items-center gap-1.5 font-mono tabular-nums whitespace-nowrap">
              <StatusPill tone={l.family === 6 ? 'accent' : 'neutral'}>v{l.family}</StatusPill>
              <span className="font-medium text-ink">{l.ip}</span>
            </div>
          )
        },
      },
      {
        id: 'mac',
        header: 'MAC / DUID',
        accessorFn: (l) => `${l.mac || ''} ${l.duid || ''}`,
        cell: ({ row }) => {
          const l = row.original
          return (
            <div className="font-mono text-[11px] text-ink-secondary tabular-nums">
              <div>{l.mac || '—'}</div>
              {l.duid && (
                <div className="max-w-[165px] truncate text-[10px] text-ink-muted" title={l.duid}>
                  {l.duid}
                </div>
              )}
            </div>
          )
        },
      },
      {
        id: 'hostname',
        header: 'Hostname',
        accessorFn: (l) => l.hostname || '',
        cell: ({ row }) => <span className="font-medium text-ink">{row.original.hostname || '—'}</span>,
      },
      {
        id: 'network',
        header: 'Network / Pool',
        accessorFn: (l) => `${l.network_id} ${l.pool_name || ''} ${l.is_static ? 'static' : ''}`,
        cell: ({ row }) => {
          const l = row.original
          return (
            <div className="flex items-center gap-1.5 whitespace-nowrap">
              <span className="font-mono text-ink-secondary">{l.network_id}</span>
              {l.is_static ? (
                <StatusPill tone="accent">Static</StatusPill>
              ) : l.pool_name ? (
                <span className="text-[11px] text-ink-muted">({l.pool_name})</span>
              ) : null}
            </div>
          )
        },
      },
      {
        id: 'state',
        header: 'State',
        accessorFn: (l) => l.state,
        cell: ({ row }) => {
          const state = row.original.state
          return (
            <StatusPill tone={state === 'active' ? 'ok' : 'neutral'} dot>
              <span className="capitalize">{state}</span>
            </StatusPill>
          )
        },
      },
      {
        id: 'expires',
        header: 'Expires',
        accessorFn: (l) => l.expires_at || '',
        cell: ({ row }) => (
          <span className="text-ink-secondary tabular-nums whitespace-nowrap">
            {row.original.expires_at ? new Date(row.original.expires_at).toLocaleString() : '—'}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        enableGlobalFilter: false,
        cell: ({ row }) => {
          const l = row.original
          const pinning = makeStaticMutation.isPending && makeStaticMutation.variables?.ip === l.ip
          const revoking = revokeLeaseMutation.isPending && revokeLeaseMutation.variables === l.ip
          return (
            <div className="flex items-center justify-end gap-1.5 whitespace-nowrap">
              {!l.is_static && l.state === 'active' && (
                <button
                  type="button"
                  disabled={pinning}
                  onClick={() => makeStaticMutation.mutate(l)}
                  title="Convert this active DHCP lease into a static reservation"
                  className="inline-flex items-center gap-1 rounded-md border border-accent/35 bg-accent-soft px-2 py-1 text-xs font-medium text-accent transition hover:bg-accent/20 disabled:opacity-50 cursor-pointer"
                >
                  <Pin className="h-3 w-3" />
                  {pinning ? 'Pinning...' : 'Make Static'}
                </button>
              )}
              <button
                type="button"
                disabled={revoking}
                onClick={() => revokeLeaseMutation.mutate(l.ip)}
                className="btn-secondary px-2 py-1 text-xs text-danger"
              >
                {revoking ? '...' : 'Revoke'}
              </button>
            </div>
          )
        },
      },
    ],
    [makeStaticMutation, revokeLeaseMutation],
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
          label="Total Networks"
          value={networks.length}
          subtext={`${metrics.enabledNetworks} active · ${metrics.dhcpv4Networks} DHCPv4`}
          tone="accent"
          icon={<NetworkIcon className="h-4 w-4" />}
          onClick={() => handleTabChange('networks')}
        />
        <MetricTile
          label="Active Leases"
          value={metrics.activeLeaseCount}
          subtext={`${metrics.staticLeases} static · ${metrics.v6Leases} IPv6`}
          tone="ok"
          icon={<List className="h-4 w-4" />}
          onClick={() => handleTabChange('leases')}
        />
        <MetricTile
          label="Pool Utilization"
          value={`${metrics.poolPct.toFixed(1)}%`}
          subtext={`${metrics.totalUsed} / ${metrics.totalCapacity} IPs across ${pools.length} pool${pools.length === 1 ? '' : 's'}`}
          tone={metrics.poolPct >= 85 ? 'danger' : metrics.poolPct >= 70 ? 'warn' : 'ok'}
          icon={<Layers className="h-4 w-4" />}
        />
        <MetricTile
          label="IPv6 RA Interfaces"
          value={raStatus.length}
          subtext={`${metrics.totalRAs.toLocaleString()} advertisements sent`}
          tone={raStatus.length > 0 ? 'accent' : 'neutral'}
          icon={<Radio className="h-4 w-4" />}
          onClick={() => handleTabChange('ra')}
        />
      </div>

      {/* SegmentedTabs: Networks | DHCP Leases | IPv6 RA */}
      <SegmentedTabs<NetworksTab>
        value={activeTab}
        onChange={handleTabChange}
        tabs={[
          {
            id: 'networks',
            label: 'Networks',
            count: networks.length,
            icon: <NetworkIcon className="h-3.5 w-3.5" />,
          },
          {
            id: 'leases',
            label: 'DHCP Leases',
            count: filteredLeases.length,
            icon: <List className="h-3.5 w-3.5" />,
          },
          { id: 'ra', label: 'IPv6 RA', count: raStatus.length, icon: <Radio className="h-3.5 w-3.5" /> },
        ]}
        rightSlot={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={refreshAll}
              disabled={refreshing}
              className="btn-secondary py-1.5 text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button type="button" onClick={openAddDrawer} className="btn-primary py-1.5 text-xs">
              <Plus className="h-3.5 w-3.5" />
              Add Network
            </button>
          </div>
        }
      />

      {/* TAB 1: Networks */}
      {activeTab === 'networks' && (
        <div className="space-y-4">
          {networks.length === 0 ? (
            <Panel bodyClassName="p-10 text-center space-y-3">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-accent-soft text-accent">
                <NetworkIcon className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-ink">No Networks Configured</h3>
                <p className="mt-1 text-xs text-ink-muted">
                  Click &ldquo;Add Network&rdquo; to configure a LAN subnet, DHCPv4 pool, and IPv6 Router
                  Advertisement.
                </p>
              </div>
              <button type="button" onClick={openAddDrawer} className="btn-primary text-xs">
                <Plus className="h-3.5 w-3.5" />
                Add First Network
              </button>
            </Panel>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
              {networks.map((n) => {
                const netPools = poolsByNetwork.get(n.id) || []
                return (
                  <div key={n.id} className="card flex flex-col justify-between gap-4 p-4">
                    <div className="space-y-3.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent-soft text-accent">
                            <NetworkIcon className="h-4 w-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <h3 className="truncate text-sm font-semibold text-ink">{n.name}</h3>
                              <span className="rounded border border-line bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] font-medium text-ink-secondary">
                                {n.interface}
                              </span>
                            </div>
                            <div className="font-mono text-[11px] text-ink-muted">{n.id}</div>
                          </div>
                        </div>
                        <StatusPill tone={n.enabled ? 'ok' : 'neutral'} dot>
                          {n.enabled ? 'Active' : 'Disabled'}
                        </StatusPill>
                      </div>

                      <dl className="grid grid-cols-2 gap-x-3 gap-y-2.5 text-xs">
                        <div>
                          <dt className="text-[11px] text-ink-muted">IPv4 Subnet</dt>
                          <dd className="font-mono font-medium text-ink tabular-nums">
                            {n.ipv4_cidr || '—'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-ink-muted">IPv4 Gateway</dt>
                          <dd className="font-mono font-medium text-ink tabular-nums">
                            {n.ipv4_gateway || '—'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-ink-muted">IPv6 Mode</dt>
                          <dd className="mt-0.5 flex flex-wrap items-center gap-1">
                            <StatusPill
                              tone={n.ipv6_mode && n.ipv6_mode !== 'disabled' ? 'accent' : 'neutral'}
                            >
                              {n.ipv6_mode || 'disabled'}
                            </StatusPill>
                            {n.ipv6_prefix && (
                              <span
                                className="truncate font-mono text-[11px] text-ink-secondary"
                                title={n.ipv6_prefix}
                              >
                                {n.ipv6_prefix}
                              </span>
                            )}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-[11px] text-ink-muted">RA Flags</dt>
                          <dd className="mt-0.5">
                            {n.ra_enabled ? (
                              <RAFlagPills
                                managed={n.ra_managed_flag}
                                otherConfig={n.ra_other_config_flag}
                                autonomous={n.ra_autonomous_flag}
                              />
                            ) : (
                              <StatusPill tone="neutral">RA Off</StatusPill>
                            )}
                          </dd>
                        </div>
                      </dl>

                      {/* Per-Pool DHCPv4 Utilization ProgressBars */}
                      <div className="space-y-2.5 border-t border-line pt-3">
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="font-semibold uppercase tracking-wider text-ink-muted">
                            DHCPv4 Pools
                          </span>
                          <span className="text-ink-muted tabular-nums">
                            {n.dhcpv4_enabled
                              ? `Lease ${Math.round((n.lease_duration_sec || 0) / 3600)}h / max ${Math.round((n.max_lease_duration_sec || 0) / 3600)}h`
                              : 'DHCPv4 Disabled'}
                          </span>
                        </div>

                        {netPools.length > 0 ? (
                          <div className="space-y-2.5">
                            {netPools.map((p, idx) => (
                              <div key={`${p.pool_name}-${idx}`} className="space-y-1">
                                <div className="flex items-center justify-between gap-2 text-xs">
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <span className="truncate font-medium text-ink">{p.pool_name}</span>
                                    <span className="rounded bg-surface-subtle px-1.5 py-0.2 text-[10px] uppercase text-ink-muted">
                                      {p.client_class || 'any'}
                                    </span>
                                  </div>
                                  <span className="shrink-0 font-mono text-[11px] text-ink-secondary tabular-nums">
                                    {p.used ?? 0}/{p.total ?? 0} ({(p.percent ?? 0).toFixed(0)}%)
                                  </span>
                                </div>
                                <ProgressBar percent={p.percent ?? 0} />
                                <div className="font-mono text-[10px] text-ink-muted tabular-nums">
                                  {p.start} – {p.end}
                                </div>
                              </div>
                            ))}
                          </div>
                        ) : (n.dhcpv4_pools || []).length > 0 ? (
                          <div className="space-y-1.5">
                            {(n.dhcpv4_pools || []).map((p, idx) => (
                              <div
                                key={`${p.name}-${idx}`}
                                className="flex items-center justify-between text-[11px] text-ink-secondary"
                              >
                                <span className="font-medium text-ink">{p.name}</span>
                                <span className="font-mono tabular-nums text-ink-muted">
                                  {p.start} – {p.end}
                                </span>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <p className="text-[11px] text-ink-muted">No dynamic pools configured.</p>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center justify-between border-t border-line pt-2.5 text-[11px]">
                      <span className="text-ink-muted tabular-nums">
                        {(n.dhcpv4_options || []).length > 0
                          ? `${n.dhcpv4_options.length} DHCP option${n.dhcpv4_options.length === 1 ? '' : 's'}`
                          : n.authoritative
                            ? 'Authoritative'
                            : 'Non-authoritative'}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => openEditDrawer(n)}
                          className="btn-secondary px-2.5 py-1 text-xs"
                        >
                          <Edit2 className="h-3 w-3" />
                          Edit
                        </button>
                        {confirmDeleteId === n.id ? (
                          <>
                            <button
                              type="button"
                              disabled={deleteNetworkMutation.isPending}
                              onClick={() => deleteNetworkMutation.mutate(n.id)}
                              className="btn-danger px-2 py-1 text-xs"
                            >
                              Delete
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(null)}
                              className="btn-secondary px-2 py-1 text-xs"
                            >
                              Cancel
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(n.id)}
                            className="btn-secondary px-2 py-1 text-xs text-danger"
                            title="Delete network"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: DHCP Leases (TanStack Table v9) */}
      {activeTab === 'leases' && (
        <DataTable
          data={filteredLeases}
          columns={leaseColumns}
          searchPlaceholder="Search IP, MAC, DUID, hostname, network, pool..."
          emptyText={
            leasesQ.isLoading ? 'Loading DHCP leases...' : 'No DHCP leases match the current filter.'
          }
          toolbarRight={
            <>
              <div className="inline-flex items-center rounded-lg border border-line bg-surface-subtle p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setActiveOnly(true)}
                  className={`rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
                    activeOnly ? 'bg-surface text-ink shadow-xs' : 'text-ink-muted hover:text-ink'
                  }`}
                >
                  Active
                </button>
                <button
                  type="button"
                  onClick={() => setActiveOnly(false)}
                  className={`rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
                    !activeOnly ? 'bg-surface text-ink shadow-xs' : 'text-ink-muted hover:text-ink'
                  }`}
                >
                  All
                </button>
              </div>
              <div className="inline-flex items-center rounded-lg border border-line bg-surface-subtle p-0.5 text-xs">
                {(['all', '4', '6'] as const).map((fam) => (
                  <button
                    key={fam}
                    type="button"
                    onClick={() => setFamilyFilter(fam)}
                    className={`rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
                      familyFilter === fam ? 'bg-surface text-ink shadow-xs' : 'text-ink-muted hover:text-ink'
                    }`}
                  >
                    {fam === 'all' ? 'All' : fam === '4' ? 'IPv4' : 'IPv6'}
                  </button>
                ))}
              </div>
            </>
          }
        />
      )}

      {/* TAB 3: IPv6 RA */}
      {activeTab === 'ra' && (
        <div className="space-y-4">
          {raStatus.length === 0 ? (
            <Panel bodyClassName="p-10 text-center space-y-2">
              <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-xl bg-surface-subtle text-ink-muted">
                <Radio className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-semibold text-ink">No Active ICMPv6 RA Interfaces</h3>
              <p className="text-xs text-ink-muted">
                Enable IPv6 and ICMPv6 Router Advertisements on a network to advertise prefixes and RDNSS.
              </p>
            </Panel>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {raStatus.map((ra) => (
                <div key={ra.network_id} className="card p-4 space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent-soft text-accent">
                        <Radio className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <h3 className="font-mono text-sm font-semibold text-ink">{ra.interface}</h3>
                          <span className="text-xs text-ink-muted">({ra.network_id})</span>
                        </div>
                        <p className="text-[11px] text-ink-muted tabular-nums">
                          Last sent {timeAgo(ra.last_advertised_at)}
                        </p>
                      </div>
                    </div>
                    <RAFlagPills
                      managed={ra.managed_flag}
                      otherConfig={ra.other_config_flag}
                      autonomous={ra.autonomous_flag}
                    />
                  </div>

                  <div className="space-y-2 rounded-lg border border-line bg-surface-subtle/50 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-ink-muted">Active Prefix</span>
                      {ra.active_prefix ? (
                        <StatusPill tone="ok">
                          <span className="font-mono">{ra.active_prefix}</span>
                        </StatusPill>
                      ) : (
                        <StatusPill tone="warn">Awaiting PD</StatusPill>
                      )}
                    </div>

                    {ra.deprecated_prefix && (
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-ink-muted">Deprecated Prefix</span>
                        <StatusPill tone="warn">
                          <span className="font-mono">{ra.deprecated_prefix}</span>
                        </StatusPill>
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-2">
                      <span className="text-ink-muted">RDNSS</span>
                      <span className="font-mono text-ink">{ra.rdnss || '—'}</span>
                    </div>

                    <div className="grid grid-cols-2 gap-2 border-t border-line pt-2 tabular-nums">
                      <div className="flex items-center justify-between">
                        <span className="text-ink-muted">MTU</span>
                        <span className="font-mono font-medium text-ink">{ra.mtu || 1500}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-ink-muted">RAs Sent</span>
                        <span className="font-mono font-medium text-ink">
                          {(ra.advertisements_sent ?? 0).toLocaleString()}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Right-Hand Network Inspector Drawer (Add / Edit) */}
      <InspectorDrawer
        open={drawerOpen}
        onClose={closeDrawer}
        error={error}
        widthClass="max-w-[540px]"
        title={isEditingExisting ? `Edit Network: ${editNet.name || editNet.id}` : 'Add Network'}
        subtitle={
          isEditingExisting
            ? `${editNet.id} · ${editNet.interface}`
            : 'Configure LAN subnet, DHCPv4 pools, options, DHCPv6 & ICMPv6 RA'
        }
        badge={
          <StatusPill tone={editNet.enabled ? 'ok' : 'neutral'} dot>
            {editNet.enabled ? 'Enabled' : 'Disabled'}
          </StatusPill>
        }
        footer={
          <div className="flex items-center justify-end gap-2">
            <button type="button" onClick={closeDrawer} className="btn-secondary text-xs">
              Cancel
            </button>
            <button
              type="submit"
              form="network-editor-form"
              disabled={saveNetworkMutation.isPending}
              className="btn-primary text-xs"
            >
              <Save className="h-3.5 w-3.5" />
              {saveNetworkMutation.isPending
                ? 'Saving...'
                : isEditingExisting
                  ? 'Save Network'
                  : 'Create Network'}
            </button>
          </div>
        }
      >
        <form id="network-editor-form" onSubmit={handleSaveNetwork} className="space-y-4">
          {/* Basic Identity */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Name *</label>
              <input
                required
                value={editNet.name}
                onChange={(e) => setEditNet({ ...editNet, name: e.target.value })}
                placeholder="Main LAN"
                className="input-field"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">ID</label>
              <input
                disabled={isEditingExisting}
                value={editNet.id}
                onChange={(e) => setEditNet({ ...editNet, id: e.target.value })}
                placeholder="lan (auto)"
                className="input-field font-mono disabled:opacity-60"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Interface *</label>
              <input
                required
                value={editNet.interface}
                onChange={(e) => setEditNet({ ...editNet, interface: e.target.value })}
                placeholder="eth3 / br-lan"
                className="input-field font-mono"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-5 text-xs text-ink">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={editNet.enabled}
                onChange={(e) => setEditNet({ ...editNet, enabled: e.target.checked })}
                className="h-4 w-4 rounded accent-accent"
              />
              Enabled
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={editNet.dhcpv4_enabled}
                onChange={(e) => setEditNet({ ...editNet, dhcpv4_enabled: e.target.checked })}
                className="h-4 w-4 rounded accent-accent"
              />
              DHCPv4 Enabled
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={editNet.authoritative}
                onChange={(e) => setEditNet({ ...editNet, authoritative: e.target.checked })}
                className="h-4 w-4 rounded accent-accent"
              />
              Authoritative
            </label>
          </div>

          {/* IPv4 & Lease Timers */}
          <div className="grid grid-cols-1 gap-3 border-t border-line pt-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">IPv4 CIDR</label>
              <input
                value={editNet.ipv4_cidr}
                onChange={(e) => setEditNet({ ...editNet, ipv4_cidr: e.target.value })}
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">IPv4 Gateway</label>
              <input
                value={editNet.ipv4_gateway}
                onChange={(e) => setEditNet({ ...editNet, ipv4_gateway: e.target.value })}
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Lease Duration (sec)
              </label>
              <input
                type="number"
                value={editNet.lease_duration_sec}
                onChange={(e) => setEditNet({ ...editNet, lease_duration_sec: Number(e.target.value) })}
                className="input-field font-mono tabular-nums"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                Max Lease Duration (sec)
              </label>
              <input
                type="number"
                value={editNet.max_lease_duration_sec}
                onChange={(e) => setEditNet({ ...editNet, max_lease_duration_sec: Number(e.target.value) })}
                className="input-field font-mono tabular-nums"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">
              DHCPv4 DNS Servers (comma-separated, optional)
            </label>
            <input
              value={dnsServersText}
              onChange={(e) => setDnsServersText(e.target.value)}
              placeholder="Defaults to gateway IP"
              className="input-field font-mono"
            />
          </div>

          {/* DHCPv4 Pools */}
          <div className="space-y-2 border-t border-line pt-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-ink">DHCPv4 Pools</span>
              <button
                type="button"
                onClick={() =>
                  setEditNet({
                    ...editNet,
                    dhcpv4_pools: [
                      ...(editNet.dhcpv4_pools || []),
                      { name: 'pool', start: '', end: '', client_class: 'any' },
                    ],
                  })
                }
                className="text-xs font-medium text-accent hover:underline cursor-pointer"
              >
                + Add Pool
              </button>
            </div>
            {(editNet.dhcpv4_pools || []).length === 0 ? (
              <p className="text-xs text-ink-muted">No DHCPv4 pools defined.</p>
            ) : (
              <div className="space-y-2">
                {(editNet.dhcpv4_pools || []).map((pool, idx) => (
                  <div key={idx} className="grid grid-cols-12 items-center gap-1.5">
                    <input
                      value={pool.name}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], name: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      placeholder="name"
                      className="input-field col-span-2 px-2 text-xs"
                    />
                    <input
                      value={pool.start}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], start: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      placeholder="Start IP"
                      className="input-field col-span-3 px-2 font-mono text-xs"
                    />
                    <input
                      value={pool.end}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], end: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      placeholder="End IP"
                      className="input-field col-span-3 px-2 font-mono text-xs"
                    />
                    <select
                      value={pool.client_class}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], client_class: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      className="input-field col-span-3 px-2 text-xs"
                    >
                      <option value="any">any</option>
                      <option value="known">known</option>
                      <option value="unknown">unknown</option>
                      {groups.map((g) => (
                        <option key={g.name} value={`tag:${g.name}`}>
                          tag:{g.name}
                        </option>
                      ))}
                      {pool.client_class && !knownClientClasses.has(pool.client_class) && (
                        <option value={pool.client_class}>{pool.client_class}</option>
                      )}
                    </select>
                    <button
                      type="button"
                      onClick={() =>
                        setEditNet({
                          ...editNet,
                          dhcpv4_pools: editNet.dhcpv4_pools.filter((_, i) => i !== idx),
                        })
                      }
                      className="col-span-1 flex justify-center text-ink-muted hover:text-danger cursor-pointer"
                      aria-label="Remove pool"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* DHCPv4 Options (preserved & editable) */}
          <div className="space-y-2 border-t border-line pt-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-ink">DHCPv4 Options</span>
              <button
                type="button"
                onClick={() =>
                  setEditNet({
                    ...editNet,
                    dhcpv4_options: [...(editNet.dhcpv4_options || []), { code: 42, name: '', value: '' }],
                  })
                }
                className="text-xs font-medium text-accent hover:underline cursor-pointer"
              >
                + Add Option
              </button>
            </div>
            {(editNet.dhcpv4_options || []).length === 0 ? (
              <p className="text-xs text-ink-muted">No custom DHCPv4 options configured.</p>
            ) : (
              <div className="space-y-2">
                {(editNet.dhcpv4_options || []).map((opt, idx) => (
                  <div key={idx} className="grid grid-cols-12 items-center gap-1.5">
                    <input
                      type="number"
                      value={opt.code}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_options]
                        next[idx] = { ...next[idx], code: Number(e.target.value) }
                        setEditNet({ ...editNet, dhcpv4_options: next })
                      }}
                      placeholder="Code"
                      className="input-field col-span-2 px-2 font-mono text-xs tabular-nums"
                    />
                    <input
                      value={opt.name || ''}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_options]
                        next[idx] = { ...next[idx], name: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_options: next })
                      }}
                      placeholder="Name (optional)"
                      className="input-field col-span-4 px-2 text-xs"
                    />
                    <input
                      value={opt.value}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_options]
                        next[idx] = { ...next[idx], value: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_options: next })
                      }}
                      placeholder="Value"
                      className="input-field col-span-5 px-2 font-mono text-xs"
                    />
                    <button
                      type="button"
                      onClick={() =>
                        setEditNet({
                          ...editNet,
                          dhcpv4_options: editNet.dhcpv4_options.filter((_, i) => i !== idx),
                        })
                      }
                      className="col-span-1 flex justify-center text-ink-muted hover:text-danger cursor-pointer"
                      aria-label="Remove option"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* IPv6 & ICMPv6 RA */}
          <div className="space-y-3 border-t border-line pt-3">
            <span className="block text-xs font-semibold text-ink">IPv6 &amp; Router Advertisements</span>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">IPv6 Mode</label>
                <select
                  value={editNet.ipv6_mode}
                  onChange={(e) => setEditNet({ ...editNet, ipv6_mode: e.target.value })}
                  className="input-field"
                >
                  <option value="pd-auto">PD Auto (ISP Delegated)</option>
                  <option value="static">Static Prefix</option>
                  <option value="disabled">Disabled</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">
                  Static IPv6 Prefix
                </label>
                <input
                  value={editNet.ipv6_prefix || ''}
                  onChange={(e) => setEditNet({ ...editNet, ipv6_prefix: e.target.value })}
                  placeholder="fd00:1::/64"
                  className="input-field font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">DHCPv6 Pool Start</label>
                <input
                  value={editNet.dhcpv6_pool_start || ''}
                  onChange={(e) => setEditNet({ ...editNet, dhcpv6_pool_start: e.target.value })}
                  placeholder="::1000"
                  className="input-field font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">DHCPv6 Pool End</label>
                <input
                  value={editNet.dhcpv6_pool_end || ''}
                  onChange={(e) => setEditNet({ ...editNet, dhcpv6_pool_end: e.target.value })}
                  placeholder="::ffff"
                  className="input-field font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">RA MTU</label>
                <input
                  type="number"
                  value={editNet.ra_mtu}
                  onChange={(e) => setEditNet({ ...editNet, ra_mtu: Number(e.target.value) })}
                  className="input-field font-mono tabular-nums"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink-secondary">
                  RA Max Interval (sec)
                </label>
                <input
                  type="number"
                  value={editNet.ra_max_interval_sec}
                  onChange={(e) => setEditNet({ ...editNet, ra_max_interval_sec: Number(e.target.value) })}
                  className="input-field font-mono tabular-nums"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                DHCPv6 DNS Server (optional)
              </label>
              <input
                value={editNet.dhcpv6_dns_server || ''}
                onChange={(e) => setEditNet({ ...editNet, dhcpv6_dns_server: e.target.value })}
                placeholder="Defaults to router link-local / global IPv6"
                className="input-field font-mono"
              />
            </div>

            <div className="flex flex-wrap gap-4 text-xs text-ink">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editNet.dhcpv6_enabled}
                  onChange={(e) => setEditNet({ ...editNet, dhcpv6_enabled: e.target.checked })}
                  className="h-4 w-4 rounded accent-accent"
                />
                DHCPv6
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editNet.ra_enabled}
                  onChange={(e) => setEditNet({ ...editNet, ra_enabled: e.target.checked })}
                  className="h-4 w-4 rounded accent-accent"
                />
                ICMPv6 RA
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editNet.ra_managed_flag}
                  onChange={(e) => setEditNet({ ...editNet, ra_managed_flag: e.target.checked })}
                  className="h-4 w-4 rounded accent-accent"
                />
                M Flag
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editNet.ra_other_config_flag}
                  onChange={(e) => setEditNet({ ...editNet, ra_other_config_flag: e.target.checked })}
                  className="h-4 w-4 rounded accent-accent"
                />
                O Flag
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editNet.ra_autonomous_flag}
                  onChange={(e) => setEditNet({ ...editNet, ra_autonomous_flag: e.target.checked })}
                  className="h-4 w-4 rounded accent-accent"
                />
                A Flag (SLAAC)
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editNet.ra_advertise_dns}
                  onChange={(e) => setEditNet({ ...editNet, ra_advertise_dns: e.target.checked })}
                  className="h-4 w-4 rounded accent-accent"
                />
                RDNSS / DNSSL
              </label>
            </div>
          </div>
        </form>
      </InspectorDrawer>
    </div>
  )
}
