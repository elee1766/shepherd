import React, { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  Cable,
  Network,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Wifi,
  X,
} from 'lucide-react'
import { GraphEdge, GraphNode, TopologyGraph, apiFetch, formatBps } from '../api'
import { TopologyCanvas } from '../components/TopologyCanvas'

interface TopologyViewProps {
  refreshTick: number
}

interface InfraNode {
  id: string
  name: string
  kind: string
  vendor: string
  management_ip?: string
  parent_node_id?: string
  uplink_port?: string
  snmp_enabled?: boolean
  snmp_port?: number
  snmp_version?: string
  snmp_community?: string
  snmpv3_user?: string
  snmpv3_auth_proto?: string
  snmpv3_auth_pass?: string
  snmpv3_priv_proto?: string
  snmpv3_priv_pass?: string
  port_labels?: Record<string, string>
  notes?: string
}

interface TopologyConfig {
  lldp_enabled: boolean
  poll_interval_sec: number
  infra_nodes: InfraNode[]
}

const emptyInfraForm = (): InfraNode => ({
  id: '',
  name: '',
  kind: 'switch',
  vendor: 'zyxel',
  management_ip: '',
  parent_node_id: '',
  uplink_port: '',
  snmp_enabled: true,
  snmp_port: 161,
  snmp_version: '2c',
  snmp_community: 'public',
  snmpv3_user: '',
  snmpv3_auth_proto: 'SHA',
  snmpv3_auth_pass: '',
  snmpv3_priv_proto: 'AES',
  snmpv3_priv_pass: '',
  port_labels: {},
  notes: '',
})

export function TopologyView({ refreshTick }: TopologyViewProps) {
  const [graph, setGraph] = useState<TopologyGraph>({ nodes: [], edges: [] })
  const [topoConfig, setTopoConfig] = useState<TopologyConfig | null>(null)
  const [search, setSearch] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [polling, setPolling] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [showAddModal, setShowAddModal] = useState(false)
  const [form, setForm] = useState<InfraNode>(emptyInfraForm)
  const [saving, setSaving] = useState(false)
  const [deleting, setDeleting] = useState(false)

  const loadTopology = useCallback(async () => {
    try {
      const [g, cfg] = await Promise.all([
        apiFetch<TopologyGraph>('/api/v1/topology/graph'),
        apiFetch<TopologyConfig>('/api/v1/topology/config'),
      ])
      setGraph({
        generated_at: g?.generated_at,
        nodes: Array.isArray(g?.nodes) ? g.nodes : [],
        edges: Array.isArray(g?.edges) ? g.edges : [],
        warnings: Array.isArray(g?.warnings) ? g.warnings : [],
      })
      setTopoConfig(cfg || null)
      setError(null)
    } catch (e: any) {
      setError(e?.message || 'Failed to load topology')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadTopology()
  }, [loadTopology, refreshTick])

  const selectedNode: GraphNode | null = useMemo(() => {
    if (!selectedId) return null
    return (graph.nodes || []).find((n) => n.id === selectedId) || null
  }, [graph.nodes, selectedId])

  const nodeById = useMemo(() => {
    const m = new Map<string, GraphNode>()
    for (const n of graph.nodes || []) m.set(n.id, n)
    return m
  }, [graph.nodes])

  const connectedEdges: GraphEdge[] = useMemo(() => {
    if (!selectedNode) return []
    return (graph.edges || []).filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
  }, [graph.edges, selectedNode])

  const matchingInfraNode: InfraNode | null = useMemo(() => {
    if (!selectedNode || !topoConfig?.infra_nodes) return null
    const rawId = selectedNode.id.replace(/^infra:/, '')
    return (
      topoConfig.infra_nodes.find(
        (n) =>
          n.id === selectedNode.id ||
          n.id === rawId ||
          (selectedNode.metadata?.infra_node_id && n.id === selectedNode.metadata.infra_node_id),
      ) || null
    )
  }, [selectedNode, topoConfig])

  const handlePoll = async () => {
    setPolling(true)
    setError(null)
    try {
      const updated = await apiFetch<TopologyGraph>('/api/v1/topology/poll', { method: 'POST' })
      if (updated && Array.isArray(updated.nodes)) {
        setGraph({
          generated_at: updated.generated_at,
          nodes: updated.nodes,
          edges: Array.isArray(updated.edges) ? updated.edges : [],
          warnings: Array.isArray(updated.warnings) ? updated.warnings : [],
        })
      } else {
        await loadTopology()
      }
    } catch (e: any) {
      setError(e?.message || 'Topology poll failed')
    } finally {
      setPolling(false)
    }
  }

  const handleSaveInfra = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!form.name.trim()) return
    setSaving(true)
    setError(null)
    try {
      const payload: InfraNode = {
        ...form,
        name: form.name.trim(),
        snmp_port: form.snmp_enabled ? Number(form.snmp_port) || 161 : 0,
      }
      if (form.id) {
        await apiFetch(`/api/v1/topology/nodes/${encodeURIComponent(form.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        })
      } else {
        await apiFetch('/api/v1/topology/nodes', {
          method: 'POST',
          body: JSON.stringify(payload),
        })
      }
      setShowAddModal(false)
      setForm(emptyInfraForm())
      await loadTopology()
    } catch (e: any) {
      setError(e?.message || 'Failed to save infrastructure node')
    } finally {
      setSaving(false)
    }
  }

  const handleDeleteInfra = async (infraId: string) => {
    setDeleting(true)
    setError(null)
    try {
      await apiFetch(`/api/v1/topology/nodes/${encodeURIComponent(infraId)}`, { method: 'DELETE' })
      setSelectedId(null)
      await loadTopology()
    } catch (e: any) {
      setError(e?.message || 'Failed to delete infrastructure node')
    } finally {
      setDeleting(false)
    }
  }

  const onlineCount = (graph.nodes || []).filter((n) => n.online).length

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

      {/* Toolbar */}
      <div className="card flex flex-wrap items-center justify-between gap-3 p-3.5">
        <div className="flex flex-1 flex-wrap items-center gap-3 min-w-[220px]">
          <div className="relative flex-1 max-w-sm">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Highlight node by name, IP, MAC, vendor..."
              className="input-field pl-9"
            />
          </div>
          <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
            <span>
              <strong className="text-slate-800 dark:text-slate-200">{graph.nodes.length}</strong> nodes
            </span>
            <span>
              <strong className="text-emerald-500">{onlineCount}</strong> online
            </span>
            <span>
              <strong className="text-slate-800 dark:text-slate-200">{graph.edges.length}</strong> links
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button onClick={handlePoll} disabled={polling} className="btn-secondary text-xs">
            <RefreshCw className={`h-3.5 w-3.5 ${polling ? 'animate-spin' : ''}`} />
            {polling ? 'Polling...' : 'Poll Switch/AP Now'}
          </button>
          <button
            onClick={() => {
              setForm(emptyInfraForm())
              setShowAddModal(true)
            }}
            className="btn-primary text-xs"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Infrastructure Node
          </button>
        </div>
      </div>

      {/* Warnings Banner */}
      {graph.warnings && graph.warnings.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-300">
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            Topology Discovery Warnings
          </div>
          <ul className="mt-1 list-disc pl-5 space-y-0.5 text-amber-200/90">
            {graph.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Main Canvas + Right Detail Drawer */}
      <div className="flex flex-col gap-4 xl:flex-row">
        <div className="min-w-0 flex-1">
          {loading && graph.nodes.length === 0 ? (
            <div className="card flex h-[560px] items-center justify-center text-sm text-slate-400">
              Loading network topology...
            </div>
          ) : (
            <TopologyCanvas
              graph={graph}
              search={search}
              selectedId={selectedId}
              onSelect={(n) => setSelectedId(n.id)}
            />
          )}

          {/* Legend */}
          <div className="mt-2.5 flex flex-wrap items-center gap-4 px-1 text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-0.5 w-5 bg-emerald-500" /> WAN Uplink
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-0.5 w-5 bg-blue-500" /> Wired Ethernet
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-0.5 w-5 border-t-2 border-dashed border-purple-500" /> Wi-Fi Client
            </span>
            <span className="ml-auto text-[11px]">Drag canvas to pan · Scroll to zoom · Click a node to inspect</span>
          </div>
        </div>

        {/* Right-side Node Detail Drawer */}
        {selectedNode && (
          <div className="card w-full shrink-0 p-4 xl:w-96 flex flex-col max-h-[600px] overflow-y-auto">
            <div className="flex items-start justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span
                    className={`h-2.5 w-2.5 rounded-full ${selectedNode.online ? 'bg-emerald-500' : 'bg-slate-400'}`}
                  />
                  <h3 className="truncate text-base font-semibold text-slate-900 dark:text-slate-100">
                    {selectedNode.name}
                  </h3>
                </div>
                <div className="mt-1 flex items-center gap-2">
                  <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-medium uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                    {selectedNode.kind}
                  </span>
                  {selectedNode.vendor && (
                    <span className="text-xs text-slate-500 dark:text-slate-400">{selectedNode.vendor}</span>
                  )}
                </div>
              </div>
              <button
                onClick={() => setSelectedId(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <dl className="mt-3 grid grid-cols-2 gap-y-2.5 gap-x-3 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">IP Address</dt>
                <dd className="font-mono font-medium text-slate-900 dark:text-slate-100">{selectedNode.ip || '—'}</dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">MAC Address</dt>
                <dd className="font-mono font-medium text-slate-900 dark:text-slate-100">{selectedNode.mac || '—'}</dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Download (Rx)</dt>
                <dd className="font-mono font-medium text-emerald-500">{formatBps(selectedNode.rx_bps)}</dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Upload (Tx)</dt>
                <dd className="font-mono font-medium text-indigo-400">{formatBps(selectedNode.tx_bps)}</dd>
              </div>
              {selectedNode.port_count ? (
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Ports</dt>
                  <dd className="font-medium text-slate-900 dark:text-slate-100">{selectedNode.port_count}</dd>
                </div>
              ) : null}
              {selectedNode.groups && selectedNode.groups.length > 0 && (
                <div className="col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400 mb-1">Groups</dt>
                  <dd className="flex flex-wrap gap-1">
                    {selectedNode.groups.map((g) => (
                      <span
                        key={g}
                        className="rounded-full bg-blue-500/15 px-2 py-0.5 text-[11px] font-medium text-blue-400"
                      >
                        {g}
                      </span>
                    ))}
                  </dd>
                </div>
              )}
            </dl>

            {/* Connected Links / Ports / SSIDs */}
            <div className="mt-4 border-t border-slate-200 pt-3 dark:border-slate-800">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Connected Links ({connectedEdges.length})
              </h4>
              {connectedEdges.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">No direct edges attached.</p>
              ) : (
                <div className="space-y-2">
                  {connectedEdges.map((edge) => {
                    const isOutgoing = edge.source === selectedNode.id
                    const peer = nodeById.get(isOutgoing ? edge.target : edge.source)
                    return (
                      <button
                        key={edge.id}
                        onClick={() => peer && setSelectedId(peer.id)}
                        className="w-full rounded-lg border border-slate-200 p-2 text-left transition hover:border-blue-500/50 dark:border-slate-800 dark:bg-slate-950/60"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="inline-flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-200 truncate">
                            {edge.kind === 'wifi' ? (
                              <Wifi className="h-3.5 w-3.5 text-purple-400 shrink-0" />
                            ) : (
                              <Cable className="h-3.5 w-3.5 text-blue-400 shrink-0" />
                            )}
                            {peer?.name || (isOutgoing ? edge.target : edge.source)}
                          </span>
                          <span className="text-[10px] uppercase text-slate-400 shrink-0">
                            {isOutgoing ? 'downstream' : 'uplink'}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                          {edge.port && <span>Port: {edge.port}</span>}
                          {edge.remote_port && <span>Remote: {edge.remote_port}</span>}
                          {edge.speed_mbps ? <span>{edge.speed_mbps} Mbps</span> : null}
                          {edge.ssid && <span>SSID: {edge.ssid}</span>}
                          {edge.band && <span>{edge.band}</span>}
                          {edge.rssi ? <span>{edge.rssi} dBm</span> : null}
                        </div>
                      </button>
                    )
                  })}
                </div>
              )}
            </div>

            {/* Metadata */}
            {selectedNode.metadata && Object.keys(selectedNode.metadata).length > 0 && (
              <div className="mt-4 border-t border-slate-200 pt-3 dark:border-slate-800">
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Metadata
                </h4>
                <div className="space-y-1 text-xs">
                  {Object.entries(selectedNode.metadata).map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2">
                      <span className="text-slate-500 dark:text-slate-400">{k}</span>
                      <span className="truncate font-mono text-slate-800 dark:text-slate-200">
                        {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Infra Node Actions */}
            {matchingInfraNode && (
              <div className="mt-4 flex items-center gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                <button
                  onClick={() => {
                    setForm({ ...emptyInfraForm(), ...matchingInfraNode })
                    setShowAddModal(true)
                  }}
                  className="btn-secondary flex-1 text-xs"
                >
                  <Network className="h-3.5 w-3.5" />
                  Edit Node
                </button>
                <button
                  onClick={() => handleDeleteInfra(matchingInfraNode.id)}
                  disabled={deleting}
                  className="btn-danger text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {deleting ? 'Deleting...' : 'Delete'}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Add / Edit Infrastructure Node Modal */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="card w-full max-w-lg max-h-[90vh] overflow-y-auto p-5">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {form.id ? 'Edit Infrastructure Node' : 'Add Infrastructure Node'}
              </h3>
              <button
                onClick={() => setShowAddModal(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSaveInfra} className="mt-4 space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Name *</label>
                  <input
                    required
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="e.g. Core Zyxel Switch"
                    className="input-field"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Device Kind</label>
                  <select
                    value={form.kind}
                    onChange={(e) => setForm({ ...form, kind: e.target.value })}
                    className="input-field"
                  >
                    <option value="switch">Managed Switch</option>
                    <option value="ap">Wireless Access Point</option>
                    <option value="router">Router / Gateway</option>
                    <option value="other">Other Infrastructure</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Vendor Profile</label>
                  <select
                    value={form.vendor}
                    onChange={(e) => setForm({ ...form, vendor: e.target.value })}
                    className="input-field"
                  >
                    <option value="zyxel">Zyxel (Switch / AP MIBs)</option>
                    <option value="generic">Generic Standard MIBs</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Management IP</label>
                  <input
                    value={form.management_ip || ''}
                    onChange={(e) => setForm({ ...form, management_ip: e.target.value })}
                    placeholder="192.168.1.2"
                    className="input-field font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Parent Node ID</label>
                  <input
                    value={form.parent_node_id || ''}
                    onChange={(e) => setForm({ ...form, parent_node_id: e.target.value })}
                    placeholder="router (optional)"
                    className="input-field font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Uplink Port</label>
                  <input
                    value={form.uplink_port || ''}
                    onChange={(e) => setForm({ ...form, uplink_port: e.target.value })}
                    placeholder="e.g. eth3 or port 1"
                    className="input-field"
                  />
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800 dark:bg-slate-950/50 space-y-3">
                <label className="flex items-center justify-between text-xs font-semibold text-slate-700 dark:text-slate-200">
                  <span>Enable SNMP Polling (BRIDGE/LLDP/Wi-Fi MIBs)</span>
                  <input
                    type="checkbox"
                    checked={Boolean(form.snmp_enabled)}
                    onChange={(e) => setForm({ ...form, snmp_enabled: e.target.checked })}
                    className="h-4 w-4 rounded border-slate-600 text-blue-600"
                  />
                </label>

                {form.snmp_enabled && (
                  <div className="space-y-3 pt-1">
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">SNMP Version</label>
                        <select
                          value={form.snmp_version || '2c'}
                          onChange={(e) => setForm({ ...form, snmp_version: e.target.value })}
                          className="input-field"
                        >
                          <option value="2c">SNMP v2c</option>
                          <option value="3">SNMP v3 (USM)</option>
                        </select>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">SNMP Port</label>
                        <input
                          type="number"
                          value={form.snmp_port || 161}
                          onChange={(e) => setForm({ ...form, snmp_port: Number(e.target.value) })}
                          className="input-field font-mono"
                        />
                      </div>
                    </div>

                    {(form.snmp_version || '2c') === '2c' ? (
                      <div>
                        <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Community String</label>
                        <input
                          value={form.snmp_community || ''}
                          onChange={(e) => setForm({ ...form, snmp_community: e.target.value })}
                          placeholder="public"
                          className="input-field font-mono"
                        />
                      </div>
                    ) : (
                      <div className="space-y-2.5">
                        <div>
                          <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">SNMPv3 Username</label>
                          <input
                            value={form.snmpv3_user || ''}
                            onChange={(e) => setForm({ ...form, snmpv3_user: e.target.value })}
                            className="input-field"
                          />
                        </div>
                        <div className="grid grid-cols-2 gap-2.5">
                          <div>
                            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Auth Protocol</label>
                            <select
                              value={form.snmpv3_auth_proto || 'SHA'}
                              onChange={(e) => setForm({ ...form, snmpv3_auth_proto: e.target.value })}
                              className="input-field"
                            >
                              <option value="SHA">SHA</option>
                              <option value="SHA256">SHA256</option>
                              <option value="MD5">MD5</option>
                              <option value="">None</option>
                            </select>
                          </div>
                          <div>
                            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Auth Password</label>
                            <input
                              type="password"
                              value={form.snmpv3_auth_pass || ''}
                              onChange={(e) => setForm({ ...form, snmpv3_auth_pass: e.target.value })}
                              className="input-field"
                            />
                          </div>
                        </div>
                        <div className="grid grid-cols-2 gap-2.5">
                          <div>
                            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Priv Protocol</label>
                            <select
                              value={form.snmpv3_priv_proto || 'AES'}
                              onChange={(e) => setForm({ ...form, snmpv3_priv_proto: e.target.value })}
                              className="input-field"
                            >
                              <option value="AES">AES</option>
                              <option value="DES">DES</option>
                              <option value="">None</option>
                            </select>
                          </div>
                          <div>
                            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">Priv Password</label>
                            <input
                              type="password"
                              value={form.snmpv3_priv_pass || ''}
                              onChange={(e) => setForm({ ...form, snmpv3_priv_pass: e.target.value })}
                              className="input-field"
                            />
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Notes</label>
                <input
                  value={form.notes || ''}
                  onChange={(e) => setForm({ ...form, notes: e.target.value })}
                  placeholder="Optional rack / location notes"
                  className="input-field"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setShowAddModal(false)} className="btn-secondary">
                  Cancel
                </button>
                <button type="submit" disabled={saving} className="btn-primary">
                  {saving ? 'Saving...' : form.id ? 'Update Node' : 'Add Node'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
