import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  CheckCircle2,
  Edit2,
  Layers,
  Network as NetworkIcon,
  Pin,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Trash2,
  X,
} from 'lucide-react'
import { Lease, Network, apiFetch, timeAgo } from '../api'
import { ProgressBar } from '../components/Charts'

interface NetworksViewProps {
  refreshTick: number
}

interface PoolUtilization {
  network_id: string
  network_name: string
  pool_name: string
  client_class: string
  start: string
  end: string
  total: number
  used: number
  percent: number
}

interface RAInterfaceStatus {
  network_id: string
  interface: string
  active_prefix?: string
  deprecated_prefix?: string
  managed_flag: boolean
  other_config_flag: boolean
  autonomous_flag: boolean
  mtu: number
  rdnss?: string
  last_advertised_at?: string
  advertisements_sent: number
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

export function NetworksView({ refreshTick }: NetworksViewProps) {
  const [networks, setNetworks] = useState<Network[]>([])
  const [pools, setPools] = useState<PoolUtilization[]>([])
  const [leases, setLeases] = useState<Lease[]>([])
  const [raStatus, setRaStatus] = useState<RAInterfaceStatus[]>([])

  const [familyFilter, setFamilyFilter] = useState<'all' | '4' | '6'>('all')
  const [leaseSearch, setLeaseSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)
  const [revokingIp, setRevokingIp] = useState<string | null>(null)
  const [makingStaticIp, setMakingStaticIp] = useState<string | null>(null)

  const showToast = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3800)
  }

  const [modalOpen, setModalOpen] = useState(false)
  const [editNet, setEditNet] = useState<Network>(emptyNetwork)
  const [isEditingExisting, setIsEditingExisting] = useState(false)
  const [saving, setSaving] = useState(false)

  const loadAll = useCallback(async () => {
    try {
      const [nRes, pRes, lRes, raRes] = await Promise.allSettled([
        apiFetch<Network[]>('/api/v1/networks'),
        apiFetch<PoolUtilization[]>('/api/v1/dhcp/pools'),
        apiFetch<Lease[]>('/api/v1/leases?active=false'),
        apiFetch<RAInterfaceStatus[] | { enabled?: boolean }>('/api/v1/ra/status'),
      ])
      if (nRes.status === 'fulfilled') setNetworks(Array.isArray(nRes.value) ? nRes.value : [])
      if (pRes.status === 'fulfilled') setPools(Array.isArray(pRes.value) ? pRes.value : [])
      if (lRes.status === 'fulfilled') setLeases(Array.isArray(lRes.value) ? lRes.value : [])
      if (raRes.status === 'fulfilled') {
        setRaStatus(Array.isArray(raRes.value) ? raRes.value : [])
      }
      setError(null)
    } catch (e: any) {
      setError(e?.message || 'Failed to load networks & DHCP state')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll, refreshTick])

  const filteredLeases = useMemo(() => {
    const q = leaseSearch.trim().toLowerCase()
    return leases.filter((l) => {
      if (familyFilter === '4' && l.family !== 4) return false
      if (familyFilter === '6' && l.family !== 6) return false
      if (!q) return true
      return (
        l.ip.toLowerCase().includes(q) ||
        (l.mac || '').toLowerCase().includes(q) ||
        (l.hostname || '').toLowerCase().includes(q) ||
        (l.network_id || '').toLowerCase().includes(q)
      )
    })
  }, [leases, familyFilter, leaseSearch])

  const openAdd = () => {
    setEditNet(emptyNetwork())
    setIsEditingExisting(false)
    setModalOpen(true)
  }

  const openEdit = (n: Network) => {
    setEditNet({
      ...emptyNetwork(),
      ...n,
      dhcpv4_pools: (n.dhcpv4_pools || []).map((p) => ({ ...p })),
      dhcpv4_dns_servers: [...(n.dhcpv4_dns_servers || [])],
    })
    setIsEditingExisting(true)
    setModalOpen(true)
  }

  const saveNetwork = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editNet.name.trim() || !editNet.interface.trim()) return
    setSaving(true)
    setError(null)
    try {
      const payload: Network = {
        ...editNet,
        id: editNet.id.trim() || editNet.name.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-'),
        name: editNet.name.trim(),
        interface: editNet.interface.trim(),
        lease_duration_sec: Number(editNet.lease_duration_sec) || 86400,
        ra_mtu: Number(editNet.ra_mtu) || 1500,
        ra_max_interval_sec: Number(editNet.ra_max_interval_sec) || 60,
      }
      if (isEditingExisting) {
        await apiFetch(`/api/v1/networks/${encodeURIComponent(payload.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        })
      } else {
        await apiFetch('/api/v1/networks', {
          method: 'POST',
          body: JSON.stringify(payload),
        })
      }
      setModalOpen(false)
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to save network')
    } finally {
      setSaving(false)
    }
  }

  const deleteNetwork = async (id: string) => {
    try {
      await apiFetch(`/api/v1/networks/${encodeURIComponent(id)}`, { method: 'DELETE' })
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to delete network')
    }
  }

  const revokeLease = async (ip: string) => {
    setRevokingIp(ip)
    try {
      await apiFetch(`/api/v1/leases/${encodeURIComponent(ip)}`, { method: 'DELETE' })
      showToast(`Lease ${ip} revoked`)
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to revoke lease')
    } finally {
      setRevokingIp(null)
    }
  }

  const makeLeaseStatic = async (lease: Lease) => {
    setMakingStaticIp(lease.ip)
    setError(null)
    try {
      await apiFetch(`/api/v1/leases/${encodeURIComponent(lease.ip)}/make-static`, { method: 'POST' })
      showToast(
        `Converted ${lease.ip}${lease.hostname ? ` (${lease.hostname})` : ''} to a static reservation`,
      )
      await loadAll()
    } catch (e: any) {
      setError(e?.message || 'Failed to convert lease to static reservation')
    } finally {
      setMakingStaticIp(null)
    }
  }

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
      {toast && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-400">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {toast}
        </div>
      )}

      {/* Network Interfaces Section */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              LAN Interfaces & Subnets ({networks.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              DHCPv4, DHCPv6, and ICMPv6 Router Advertisement configuration per interface
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button onClick={loadAll} className="btn-secondary text-xs">
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button onClick={openAdd} className="btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              Add Network
            </button>
          </div>
        </div>

        {networks.length === 0 ? (
          <div className="card p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No networks configured yet. Click &ldquo;Add Network&rdquo; or import from Jelly in System &amp; Settings.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {networks.map((n) => (
              <div key={n.id} className="card p-4 flex flex-col justify-between gap-3">
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-blue-500/10 text-blue-500">
                        <NetworkIcon className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <h3 className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">{n.name}</h3>
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                            {n.interface}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{n.id}</div>
                      </div>
                    </div>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        n.enabled ? 'bg-emerald-500/15 text-emerald-500' : 'bg-slate-500/15 text-slate-400'
                      }`}
                    >
                      {n.enabled ? 'Active' : 'Disabled'}
                    </span>
                  </div>

                  <dl className="mt-3 grid grid-cols-2 gap-y-2 gap-x-3 text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">IPv4 Subnet</dt>
                      <dd className="font-mono font-medium text-slate-800 dark:text-slate-200">{n.ipv4_cidr || '—'}</dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Gateway</dt>
                      <dd className="font-mono font-medium text-slate-800 dark:text-slate-200">{n.ipv4_gateway || '—'}</dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">IPv6 Mode</dt>
                      <dd className="font-mono font-medium text-slate-800 dark:text-slate-200">
                        {n.ipv6_mode || 'disabled'}
                        {n.ipv6_prefix ? ` (${n.ipv6_prefix})` : ''}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">RA Flags</dt>
                      <dd className="flex items-center gap-1 mt-0.5">
                        {n.ra_enabled ? (
                          <>
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                                n.ra_managed_flag ? 'bg-blue-500/20 text-blue-400' : 'bg-slate-800/40 text-slate-500'
                              }`}
                              title="Managed Address Config (M)"
                            >
                              M
                            </span>
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                                n.ra_other_config_flag ? 'bg-cyan-500/20 text-cyan-400' : 'bg-slate-800/40 text-slate-500'
                              }`}
                              title="Other Config (O)"
                            >
                              O
                            </span>
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                                n.ra_autonomous_flag ? 'bg-purple-500/20 text-purple-400' : 'bg-slate-800/40 text-slate-500'
                              }`}
                              title="Autonomous SLAAC (A)"
                            >
                              A
                            </span>
                          </>
                        ) : (
                          <span className="text-slate-400">RA Off</span>
                        )}
                      </dd>
                    </div>
                  </dl>
                </div>

                <div className="flex items-center justify-between border-t border-slate-200 pt-2.5 text-[11px] dark:border-slate-800">
                  <span className="text-slate-500 dark:text-slate-400">
                    {(n.dhcpv4_pools || []).length} pool{(n.dhcpv4_pools || []).length === 1 ? '' : 's'} ·{' '}
                    {n.dhcpv4_enabled ? `DHCPv4 ${Math.round((n.lease_duration_sec || 0) / 3600)}h` : 'DHCPv4 Off'}
                  </span>
                  <div className="flex items-center gap-1">
                    <button onClick={() => openEdit(n)} className="btn-secondary px-2 py-1 text-xs">
                      <Edit2 className="h-3 w-3" /> Edit
                    </button>
                    <button onClick={() => deleteNetwork(n.id)} className="btn-secondary px-2 py-1 text-xs text-rose-400">
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* DHCPv4 Pools + IPv6 RA Status */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* DHCPv4 Pool Utilization */}
        <div className="card p-4 space-y-3">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-blue-500" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">DHCPv4 Pool Utilization</h3>
          </div>
          {pools.length === 0 ? (
            <p className="py-5 text-center text-xs text-slate-500 dark:text-slate-400">No active DHCPv4 pools reported.</p>
          ) : (
            <div className="space-y-3.5">
              {pools.map((p, i) => (
                <div key={`${p.network_id}-${p.pool_name}-${i}`} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-slate-800 dark:text-slate-100">
                        {p.network_name || p.network_id} / {p.pool_name}
                      </span>
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                        {p.client_class || 'any'}
                      </span>
                    </div>
                    <span className="font-mono text-slate-700 dark:text-slate-200">
                      {p.used ?? 0} / {p.total ?? 0} ({(p.percent ?? 0).toFixed(1)}%)
                    </span>
                  </div>
                  <ProgressBar percent={p.percent} />
                  <div className="font-mono text-[10px] text-slate-400">
                    Range: {p.start} – {p.end}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* IPv6 Router Advertisement Status */}
        <div className="card p-4 space-y-3">
          <div className="flex items-center gap-2">
            <Radio className="h-4 w-4 text-purple-500" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">IPv6 Router Advertisements (RA)</h3>
          </div>
          {raStatus.length === 0 ? (
            <p className="py-5 text-center text-xs text-slate-500 dark:text-slate-400">
              No active ICMPv6 RA interfaces running.
            </p>
          ) : (
            <div className="space-y-2.5">
              {raStatus.map((ra) => (
                <div
                  key={ra.network_id}
                  className="rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {ra.interface} <span className="font-normal text-slate-400">({ra.network_id})</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {ra.advertisements_sent} RAs · MTU {ra.mtu || 1500}
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px]">
                    <span className="text-emerald-500">Prefix: {ra.active_prefix || 'awaiting PD'}</span>
                    {ra.deprecated_prefix && <span className="text-amber-400">Deprecating: {ra.deprecated_prefix}</span>}
                    {ra.rdnss && <span className="text-slate-400">RDNSS: {ra.rdnss}</span>}
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-[10px] text-slate-400">
                    <span>
                      Flags: M={ra.managed_flag ? '1' : '0'} O={ra.other_config_flag ? '1' : '0'} A=
                      {ra.autonomous_flag ? '1' : '0'}
                    </span>
                    <span>Last sent: {timeAgo(ra.last_advertised_at)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Active Leases Table */}
      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 p-4 dark:border-slate-800">
          <div className="flex items-center gap-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              DHCP Leases ({filteredLeases.length})
            </h3>
            <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-0.5 text-xs dark:bg-slate-950">
              {(['all', '4', '6'] as const).map((fam) => (
                <button
                  key={fam}
                  onClick={() => setFamilyFilter(fam)}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    familyFilter === fam
                      ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {fam === 'all' ? 'All' : fam === '4' ? 'IPv4' : 'IPv6'}
                </button>
              ))}
            </div>
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              value={leaseSearch}
              onChange={(e) => setLeaseSearch(e.target.value)}
              placeholder="Filter leases..."
              className="input-field py-1.5 pl-8 text-xs"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50/80 text-[11px] uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">IP Address</th>
                <th className="px-4 py-2.5">MAC / DUID</th>
                <th className="px-4 py-2.5">Hostname</th>
                <th className="px-4 py-2.5">Network / Pool</th>
                <th className="px-4 py-2.5">State</th>
                <th className="px-4 py-2.5">Expires</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
              {filteredLeases.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                    No DHCP leases found.
                  </td>
                </tr>
              ) : (
                filteredLeases.map((l) => (
                  <tr key={l.id || l.ip} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-2.5 font-mono font-medium text-slate-900 dark:text-slate-100">
                      <span className="mr-1.5 rounded bg-slate-100 px-1 py-0.5 text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                        v{l.family}
                      </span>
                      {l.ip}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-300">
                      <div>{l.mac || '—'}</div>
                      {l.duid && <div className="text-[10px] text-slate-400 truncate max-w-[160px]">{l.duid}</div>}
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-800 dark:text-slate-200">{l.hostname || '—'}</td>
                    <td className="px-4 py-2.5 text-slate-500 dark:text-slate-400">
                      <span>{l.network_id}</span>
                      {l.is_static ? (
                        <span className="ml-1.5 rounded bg-blue-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-blue-400">
                          Static
                        </span>
                      ) : l.pool_name ? (
                        <span className="ml-1.5 text-[11px] text-slate-400">({l.pool_name})</span>
                      ) : null}
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-medium capitalize ${
                          l.state === 'active'
                            ? 'bg-emerald-500/15 text-emerald-500'
                            : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                        }`}
                      >
                        {l.state}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {l.expires_at ? new Date(l.expires_at).toLocaleString() : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {!l.is_static && l.state === 'active' && (
                          <button
                            onClick={() => makeLeaseStatic(l)}
                            disabled={makingStaticIp === l.ip}
                            className="inline-flex items-center gap-1 rounded-lg border border-blue-500/40 bg-blue-500/10 px-2.5 py-1 text-xs font-medium text-blue-500 transition hover:bg-blue-500/20 disabled:opacity-50 dark:text-blue-400"
                            title="Convert this active DHCP lease into a static reservation"
                          >
                            <Pin className="h-3 w-3" />
                            {makingStaticIp === l.ip ? 'Pinning...' : 'Make Static'}
                          </button>
                        )}
                        <button
                          onClick={() => revokeLease(l.ip)}
                          disabled={revokingIp === l.ip}
                          className="btn-secondary px-2 py-1 text-xs text-rose-400"
                        >
                          {revokingIp === l.ip ? '...' : 'Revoke'}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add / Edit Network Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="card w-full max-w-2xl max-h-[90vh] overflow-y-auto p-5">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {isEditingExisting ? `Edit Network (${editNet.id})` : 'Add Network'}
              </h3>
              <button
                onClick={() => setModalOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={saveNetwork} className="mt-4 space-y-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Name *</label>
                  <input
                    required
                    value={editNet.name}
                    onChange={(e) => setEditNet({ ...editNet, name: e.target.value })}
                    placeholder="Main LAN"
                    className="input-field"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">ID</label>
                  <input
                    disabled={isEditingExisting}
                    value={editNet.id}
                    onChange={(e) => setEditNet({ ...editNet, id: e.target.value })}
                    placeholder="lan (auto if blank)"
                    className="input-field font-mono disabled:opacity-60"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Interface *</label>
                  <input
                    required
                    value={editNet.interface}
                    onChange={(e) => setEditNet({ ...editNet, interface: e.target.value })}
                    placeholder="eth3 or br-pan"
                    className="input-field font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">IPv4 CIDR</label>
                  <input
                    value={editNet.ipv4_cidr}
                    onChange={(e) => setEditNet({ ...editNet, ipv4_cidr: e.target.value })}
                    className="input-field font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">IPv4 Gateway</label>
                  <input
                    value={editNet.ipv4_gateway}
                    onChange={(e) => setEditNet({ ...editNet, ipv4_gateway: e.target.value })}
                    className="input-field font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
                    Lease Duration (sec)
                  </label>
                  <input
                    type="number"
                    value={editNet.lease_duration_sec}
                    onChange={(e) => setEditNet({ ...editNet, lease_duration_sec: Number(e.target.value) })}
                    className="input-field font-mono"
                  />
                </div>
              </div>

              <div className="flex flex-wrap gap-5 text-xs">
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={editNet.enabled}
                    onChange={(e) => setEditNet({ ...editNet, enabled: e.target.checked })}
                    className="h-4 w-4 rounded"
                  />
                  Enabled
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={editNet.dhcpv4_enabled}
                    onChange={(e) => setEditNet({ ...editNet, dhcpv4_enabled: e.target.checked })}
                    className="h-4 w-4 rounded"
                  />
                  DHCPv4 Enabled
                </label>
                <label className="inline-flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={editNet.authoritative}
                    onChange={(e) => setEditNet({ ...editNet, authoritative: e.target.checked })}
                    className="h-4 w-4 rounded"
                  />
                  Authoritative
                </label>
              </div>

              {/* DHCPv4 Pools */}
              <div className="space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-700 dark:text-slate-200">DHCPv4 Pools</span>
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
                    className="text-xs font-medium text-blue-500 hover:underline"
                  >
                    + Add Pool
                  </button>
                </div>
                {(editNet.dhcpv4_pools || []).map((pool, idx) => (
                  <div key={idx} className="grid grid-cols-12 gap-2 items-center">
                    <input
                      value={pool.name}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], name: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      placeholder="name"
                      className="input-field col-span-2 text-xs"
                    />
                    <input
                      value={pool.start}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], start: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      placeholder="Start IP"
                      className="input-field col-span-3 font-mono text-xs"
                    />
                    <input
                      value={pool.end}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], end: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      placeholder="End IP"
                      className="input-field col-span-3 font-mono text-xs"
                    />
                    <select
                      value={pool.client_class}
                      onChange={(e) => {
                        const next = [...editNet.dhcpv4_pools]
                        next[idx] = { ...next[idx], client_class: e.target.value }
                        setEditNet({ ...editNet, dhcpv4_pools: next })
                      }}
                      className="input-field col-span-3 text-xs"
                    >
                      <option value="any">any</option>
                      <option value="known">known</option>
                      <option value="unknown">unknown</option>
                    </select>
                    <button
                      type="button"
                      onClick={() =>
                        setEditNet({ ...editNet, dhcpv4_pools: editNet.dhcpv4_pools.filter((_, i) => i !== idx) })
                      }
                      className="col-span-1 flex justify-center text-slate-400 hover:text-rose-400"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                ))}
              </div>

              {/* IPv6 & RA */}
              <div className="space-y-3 border-t border-slate-200 pt-3 dark:border-slate-800">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">IPv6 Mode</label>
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
                    <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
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
                    <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">RA MTU</label>
                    <input
                      type="number"
                      value={editNet.ra_mtu}
                      onChange={(e) => setEditNet({ ...editNet, ra_mtu: Number(e.target.value) })}
                      className="input-field font-mono"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap gap-4 text-xs">
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={editNet.dhcpv6_enabled}
                      onChange={(e) => setEditNet({ ...editNet, dhcpv6_enabled: e.target.checked })}
                      className="h-4 w-4 rounded"
                    />
                    DHCPv6
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={editNet.ra_enabled}
                      onChange={(e) => setEditNet({ ...editNet, ra_enabled: e.target.checked })}
                      className="h-4 w-4 rounded"
                    />
                    ICMPv6 RA
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={editNet.ra_managed_flag}
                      onChange={(e) => setEditNet({ ...editNet, ra_managed_flag: e.target.checked })}
                      className="h-4 w-4 rounded"
                    />
                    M Flag
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={editNet.ra_other_config_flag}
                      onChange={(e) => setEditNet({ ...editNet, ra_other_config_flag: e.target.checked })}
                      className="h-4 w-4 rounded"
                    />
                    O Flag
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={editNet.ra_autonomous_flag}
                      onChange={(e) => setEditNet({ ...editNet, ra_autonomous_flag: e.target.checked })}
                      className="h-4 w-4 rounded"
                    />
                    A Flag (SLAAC)
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={editNet.ra_advertise_dns}
                      onChange={(e) => setEditNet({ ...editNet, ra_advertise_dns: e.target.checked })}
                      className="h-4 w-4 rounded"
                    />
                    RDNSS / DNSSL
                  </label>
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="btn-secondary text-xs">
                  Cancel
                </button>
                <button type="submit" disabled={saving} className="btn-primary text-xs">
                  {saving ? 'Saving...' : 'Save Network'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
