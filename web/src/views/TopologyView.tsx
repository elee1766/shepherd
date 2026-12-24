import { useMutation, useQuery } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowUpRight,
  Cable,
  Network,
  Plus,
  RefreshCw,
  Search,
  Settings2,
  Trash2,
  Wifi,
  X,
} from 'lucide-react'
import React, { useCallback, useMemo, useState } from 'react'
import {
  api,
  formatBps,
  getErrorMessage,
  timeAgo,
  type GraphEdge,
  type GraphNode,
  type InfraNode,
  type TopologyConfig,
  type TopologyGraph,
} from '../api'
import { TopologyCanvas } from '../components/TopologyCanvas'
import { InspectorDrawer, ModalDialog, StatusPill } from '../components/ui/UniFiPrimitives'
import { qk, queryClient } from '../state/queries'
import { navigateTo } from '../state/router'

const EMPTY_GRAPH: TopologyGraph = {
  generated_at: '',
  nodes: [],
  edges: [],
  warnings: [],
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

interface PortLabelDraft {
  port: string
  label: string
}

function portLabelsToDrafts(labels?: Record<string, string>): PortLabelDraft[] {
  if (!labels) return []
  return Object.entries(labels).map(([port, label]) => ({ port, label }))
}

function draftsToPortLabels(drafts: PortLabelDraft[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const row of drafts) {
    const p = row.port.trim()
    const l = row.label.trim()
    if (p && l) out[p] = l
  }
  return out
}

function extractClientDeviceId(node: GraphNode): string | null {
  if (node.id.startsWith('device:')) {
    return node.id.slice('device:'.length)
  }
  const metaDevId = node.metadata?.device_id
  if (typeof metaDevId === 'string' && metaDevId.trim()) {
    return metaDevId.trim()
  }
  if (node.kind === 'client' || node.kind === 'device') {
    return node.id
  }
  return null
}

function isStringRecord(val: unknown): val is Record<string, string> {
  if (typeof val !== 'object' || val === null || Array.isArray(val)) return false
  return Object.values(val).every((v) => typeof v === 'string')
}

export function TopologyView() {
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [actionError, setActionError] = useState<string | null>(null)

  const [showInfraModal, setShowInfraModal] = useState(false)
  const [infraForm, setInfraForm] = useState<InfraNode>(emptyInfraForm)
  const [portDrafts, setPortDrafts] = useState<PortLabelDraft[]>([])

  const [showSettingsModal, setShowSettingsModal] = useState(false)
  const [lldpDraft, setLldpDraft] = useState(true)
  const [pollIntervalDraft, setPollIntervalDraft] = useState(60)

  const graphQ = useQuery({
    queryKey: qk.topologyGraph,
    queryFn: () => api.topology.graph(),
    refetchInterval: 15_000,
  })

  const configQ = useQuery({
    queryKey: qk.topologyConfig,
    queryFn: () => api.topology.getConfig(),
  })

  const pollMutation = useMutation({
    mutationFn: () => api.topology.poll(),
    onSuccess: (updated) => {
      setActionError(null)
      if (updated && Array.isArray(updated.nodes)) {
        queryClient.setQueryData(qk.topologyGraph, updated)
      } else {
        void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
      }
    },
    onError: (err: unknown) => {
      setActionError(getErrorMessage(err, 'Topology poll failed'))
    },
  })

  const saveInfraMutation = useMutation({
    mutationFn: (payload: InfraNode) =>
      payload.id ? api.topology.updateNode(payload.id, payload) : api.topology.createNode(payload),
    onSuccess: () => {
      setActionError(null)
      setShowInfraModal(false)
      setInfraForm(emptyInfraForm())
      setPortDrafts([])
      void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
      void queryClient.invalidateQueries({ queryKey: qk.topologyConfig })
    },
    onError: (err: unknown) => {
      setActionError(getErrorMessage(err, 'Failed to save infrastructure node'))
    },
  })

  const deleteInfraMutation = useMutation({
    mutationFn: (infraId: string) => api.topology.deleteNode(infraId),
    onSuccess: () => {
      setActionError(null)
      setSelectedId(null)
      void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
      void queryClient.invalidateQueries({ queryKey: qk.topologyConfig })
    },
    onError: (err: unknown) => {
      setActionError(getErrorMessage(err, 'Failed to delete infrastructure node'))
    },
  })

  const saveConfigMutation = useMutation({
    mutationFn: (nextConfig: TopologyConfig) => api.topology.updateConfig(nextConfig),
    onSuccess: (updated) => {
      setActionError(null)
      setShowSettingsModal(false)
      queryClient.setQueryData(qk.topologyConfig, updated)
      void queryClient.invalidateQueries({ queryKey: qk.topologyGraph })
    },
    onError: (err: unknown) => {
      setActionError(getErrorMessage(err, 'Failed to update topology settings'))
    },
  })

  const graph = graphQ.data ?? EMPTY_GRAPH
  const topoConfig = configQ.data ?? null

  const nodes = useMemo(() => graph.nodes ?? [], [graph.nodes])
  const edges = useMemo(() => graph.edges ?? [], [graph.edges])
  const warnings = useMemo(() => graph.warnings ?? [], [graph.warnings])

  const nodeById = useMemo(() => {
    const map = new Map<string, GraphNode>()
    for (const n of nodes) map.set(n.id, n)
    return map
  }, [nodes])

  const selectedNode: GraphNode | null = useMemo(() => {
    if (!selectedId) return null
    return nodeById.get(selectedId) ?? null
  }, [nodeById, selectedId])

  const connectedEdges: GraphEdge[] = useMemo(() => {
    if (!selectedNode) return []
    return edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
  }, [edges, selectedNode])

  const matchingInfraNode: InfraNode | null = useMemo(() => {
    if (!selectedNode || !topoConfig?.infra_nodes) return null
    const rawId = selectedNode.id.replace(/^infra:/, '')
    const metaInfraId =
      typeof selectedNode.metadata?.infra_id === 'string'
        ? selectedNode.metadata.infra_id
        : typeof selectedNode.metadata?.infra_node_id === 'string'
          ? selectedNode.metadata.infra_node_id
          : undefined
    return (
      topoConfig.infra_nodes.find(
        (n) =>
          n.id === selectedNode.id || n.id === rawId || (metaInfraId !== undefined && n.id === metaInfraId),
      ) ?? null
    )
  }, [selectedNode, topoConfig])

  const searchMatches = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return []
    return nodes
      .filter((n) =>
        [n.name, n.id, n.ip, n.mac, n.vendor, n.kind].some(
          (f) => typeof f === 'string' && f.toLowerCase().includes(q),
        ),
      )
      .slice(0, 6)
  }, [nodes, search])

  const handleSelectNode = useCallback((node: GraphNode | null) => {
    setActionError(null)
    setSelectedId(node ? node.id : null)
  }, [])

  const closeInspector = () => {
    setSelectedId(null)
    setActionError(null)
  }

  const openAddInfraModal = () => {
    setActionError(null)
    setInfraForm(emptyInfraForm())
    setPortDrafts([])
    setShowInfraModal(true)
  }

  const openEditInfraModal = (node: InfraNode) => {
    setActionError(null)
    const merged: InfraNode = {
      ...emptyInfraForm(),
      ...node,
      port_labels: node.port_labels ?? {},
    }
    setInfraForm(merged)
    setPortDrafts(portLabelsToDrafts(merged.port_labels))
    setShowInfraModal(true)
  }

  const closeInfraModal = () => {
    setShowInfraModal(false)
    setActionError(null)
  }

  const openSettingsModal = () => {
    if (!topoConfig) return
    setActionError(null)
    setLldpDraft(topoConfig.lldp_enabled ?? true)
    setPollIntervalDraft(topoConfig.poll_interval_sec ?? 60)
    setShowSettingsModal(true)
  }

  const closeSettingsModal = () => {
    setShowSettingsModal(false)
    setActionError(null)
  }

  const handleSaveInfra = (e: React.FormEvent) => {
    e.preventDefault()
    if (!infraForm.name.trim()) return
    const payload: InfraNode = {
      ...infraForm,
      name: infraForm.name.trim(),
      port_labels: draftsToPortLabels(portDrafts),
      snmp_port: infraForm.snmp_enabled ? Number(infraForm.snmp_port) || 161 : 0,
    }
    saveInfraMutation.mutate(payload)
  }

  const handleSaveSettings = (e: React.FormEvent) => {
    e.preventDefault()
    if (!topoConfig) return
    const nextConfig: TopologyConfig = {
      lldp_enabled: lldpDraft,
      poll_interval_sec: Math.max(10, Number(pollIntervalDraft) || 60),
      infra_nodes: topoConfig.infra_nodes ?? [],
      device_links: topoConfig.device_links ?? [],
    }
    saveConfigMutation.mutate(nextConfig)
  }

  const onlineCount = nodes.filter((n) => n.online).length
  const displayError =
    actionError || (graphQ.isError ? getErrorMessage(graphQ.error, 'Failed to load topology') : null)

  // Extract structured switch/AP metadata from selectedNode
  const selectedMeta = selectedNode?.metadata ?? {}
  const selectedPortLabels = isStringRecord(selectedMeta.port_labels) ? selectedMeta.port_labels : null
  const selectedWifiCount =
    typeof selectedMeta.wifi_client_count === 'number' ? selectedMeta.wifi_client_count : null
  const selectedLastPolled = typeof selectedMeta.last_polled === 'string' ? selectedMeta.last_polled : null
  const selectedSnmpError =
    typeof selectedMeta.snmp_error === 'string' && selectedMeta.snmp_error ? selectedMeta.snmp_error : null
  const selectedSysDescr =
    typeof selectedMeta.lldp_sys_descr === 'string' && selectedMeta.lldp_sys_descr
      ? selectedMeta.lldp_sys_descr
      : null
  const selectedPvid = typeof selectedMeta.pvid === 'number' ? selectedMeta.pvid : null
  const selectedNotes =
    typeof selectedMeta.notes === 'string' && selectedMeta.notes ? selectedMeta.notes : null

  const structuredMetaKeys = new Set([
    'port_labels',
    'wifi_client_count',
    'last_polled',
    'snmp_error',
    'lldp_sys_descr',
    'pvid',
    'notes',
  ])
  const extraMetadataEntries = Object.entries(selectedMeta).filter(([k]) => !structuredMetaKeys.has(k))

  const clientDeviceId = selectedNode ? extractClientDeviceId(selectedNode) : null
  const isUnknownClient = selectedNode?.kind === 'unknown' || selectedNode?.kind === 'discovered'
  const isInfraKind = selectedNode?.kind === 'switch' || selectedNode?.kind === 'ap'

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

      {/* Full-width UniFi Topology Header Bar */}
      <div className="card flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="flex flex-1 flex-wrap items-center gap-3 min-w-[240px]">
          <div className="relative flex-1 max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-ink-muted" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Jump to node by name, IP, MAC..."
              className="input-field pl-8"
            />
            {searchMatches.length > 0 && (
              <div className="absolute left-0 right-0 top-full z-30 mt-1 overflow-hidden rounded-lg border border-line bg-surface shadow-xl">
                {searchMatches.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => {
                      setActionError(null)
                      setSelectedId(m.id)
                      setSearch('')
                    }}
                    className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs transition hover:bg-surface-hover cursor-pointer"
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${m.online ? 'bg-ok' : 'bg-ink-muted'}`}
                      />
                      <span className="truncate font-medium text-ink">{m.name || m.id}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-ink-muted">{m.ip || m.kind}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs text-ink-secondary tabular-nums">
            <span>
              <strong className="font-semibold text-ink">{nodes.length}</strong> nodes
            </span>
            <span>
              <strong className="font-semibold text-ok">{onlineCount}</strong> online
            </span>
            <span>
              <strong className="font-semibold text-ink">{edges.length}</strong> links
            </span>
            {topoConfig && (
              <StatusPill tone={topoConfig.lldp_enabled ? 'accent' : 'neutral'}>
                LLDP {topoConfig.lldp_enabled ? 'On' : 'Off'} · {topoConfig.poll_interval_sec}s
              </StatusPill>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => pollMutation.mutate()}
            disabled={pollMutation.isPending}
            className="btn-secondary text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${pollMutation.isPending ? 'animate-spin' : ''}`} />
            {pollMutation.isPending ? 'Polling...' : 'Poll Now'}
          </button>

          <button
            type="button"
            onClick={openSettingsModal}
            disabled={!topoConfig}
            className="btn-secondary text-xs"
          >
            <Settings2 className="h-3.5 w-3.5" />
            LLDP / SNMP Settings
          </button>

          <button type="button" onClick={openAddInfraModal} className="btn-primary text-xs">
            <Plus className="h-3.5 w-3.5" />
            Add Switch / AP
          </button>
        </div>
      </div>

      {/* Discovery Warnings Banner */}
      {warnings.length > 0 && (
        <div className="rounded-lg border border-warn/35 bg-amber-500/10 px-4 py-2.5 text-xs">
          <div className="flex items-center gap-2 font-semibold text-warn">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            Topology Discovery Warnings ({warnings.length})
          </div>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-ink-secondary">
            {warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {/* PixiJS v8 Topology Map */}
      <div>
        {graphQ.isLoading && nodes.length === 0 ? (
          <div className="card flex h-[600px] items-center justify-center text-xs text-ink-muted">
            Loading network topology map...
          </div>
        ) : (
          <TopologyCanvas
            graph={graph}
            selectedId={selectedId}
            onSelectNode={handleSelectNode}
            height={600}
          />
        )}
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 px-1 text-[11px] text-ink-muted">
          <span>
            {graph.generated_at
              ? `Graph updated ${timeAgo(graph.generated_at)}`
              : 'Interactive L2/L3 topology canvas'}
          </span>
          <span>Drag canvas to pan · Scroll to zoom · Click any node to open inspector</span>
        </div>
      </div>

      {/* UniFi Right-hand Node Inspector Drawer */}
      <InspectorDrawer
        open={Boolean(selectedNode) && !showInfraModal && !showSettingsModal}
        onClose={closeInspector}
        error={actionError}
        title={selectedNode?.name || selectedNode?.id || ''}
        subtitle={selectedNode?.ip || selectedNode?.mac || selectedNode?.id}
        badge={
          selectedNode && (
            <StatusPill tone={selectedNode.online ? 'ok' : 'neutral'} dot>
              {selectedNode.online ? 'Online' : 'Offline'}
            </StatusPill>
          )
        }
        footer={
          selectedNode && (
            <div className="flex flex-wrap items-center gap-2">
              {clientDeviceId && (
                <button
                  type="button"
                  onClick={() => navigateTo(`/clients/${encodeURIComponent(clientDeviceId)}`)}
                  className="btn-primary flex-1 text-xs"
                >
                  Open Client Profile
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              )}

              {!clientDeviceId && isUnknownClient && (
                <button
                  type="button"
                  onClick={() => navigateTo('/clients')}
                  className="btn-primary flex-1 text-xs"
                >
                  Open Clients Inventory
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              )}

              {selectedNode.kind === 'network' && (
                <button
                  type="button"
                  onClick={() => navigateTo('/networks')}
                  className="btn-primary flex-1 text-xs"
                >
                  Manage Networks
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              )}

              {matchingInfraNode && (
                <>
                  <button
                    type="button"
                    onClick={() => openEditInfraModal(matchingInfraNode)}
                    className="btn-secondary flex-1 text-xs"
                  >
                    <Network className="h-3.5 w-3.5" />
                    Edit {isInfraKind ? selectedNode.kind.toUpperCase() : 'Node'}
                  </button>
                  <button
                    type="button"
                    onClick={() => deleteInfraMutation.mutate(matchingInfraNode.id)}
                    disabled={deleteInfraMutation.isPending}
                    className="btn-danger text-xs"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {deleteInfraMutation.isPending ? 'Deleting...' : 'Delete'}
                  </button>
                </>
              )}
            </div>
          )
        }
      >
        {selectedNode && (
          <div className="space-y-5">
            {/* Core Identity & Bandwidth */}
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill tone="accent">{selectedNode.kind.toUpperCase()}</StatusPill>
              {selectedNode.vendor && <StatusPill tone="neutral">{selectedNode.vendor}</StatusPill>}
              {selectedWifiCount !== null && (
                <StatusPill tone="accent">
                  <Wifi className="h-3 w-3" />
                  {selectedWifiCount} Wi-Fi {selectedWifiCount === 1 ? 'client' : 'clients'}
                </StatusPill>
              )}
            </div>

            {selectedSnmpError && (
              <div className="flex items-start gap-2 rounded-lg border border-warn/35 bg-amber-500/10 px-3 py-2 text-xs text-warn">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>SNMP Poll Warning: {selectedSnmpError}</span>
              </div>
            )}

            <dl className="grid grid-cols-2 gap-3 rounded-lg border border-line bg-canvas/60 p-3 text-xs">
              <div>
                <dt className="text-[11px] text-ink-muted">IP Address</dt>
                <dd className="mt-0.5 font-mono font-medium text-ink tabular-nums">
                  {selectedNode.ip || '—'}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">MAC Address</dt>
                <dd className="mt-0.5 font-mono font-medium text-ink tabular-nums">
                  {selectedNode.mac || '—'}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Download (Rx)</dt>
                <dd className="mt-0.5 font-mono font-semibold text-ok tabular-nums">
                  {formatBps(selectedNode.rx_bps)}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] text-ink-muted">Upload (Tx)</dt>
                <dd className="mt-0.5 font-mono font-semibold text-accent tabular-nums">
                  {formatBps(selectedNode.tx_bps)}
                </dd>
              </div>
              {selectedNode.port_count ? (
                <div>
                  <dt className="text-[11px] text-ink-muted">Switch Ports</dt>
                  <dd className="mt-0.5 font-medium text-ink tabular-nums">{selectedNode.port_count}</dd>
                </div>
              ) : null}
              {selectedPvid !== null && (
                <div>
                  <dt className="text-[11px] text-ink-muted">Port VLAN (PVID)</dt>
                  <dd className="mt-0.5 font-mono font-medium text-ink tabular-nums">VLAN {selectedPvid}</dd>
                </div>
              )}
              {selectedLastPolled && (
                <div className="col-span-2">
                  <dt className="text-[11px] text-ink-muted">Last SNMP Poll</dt>
                  <dd className="mt-0.5 text-ink-secondary tabular-nums">{timeAgo(selectedLastPolled)}</dd>
                </div>
              )}
            </dl>

            {selectedNode.groups && selectedNode.groups.length > 0 && (
              <div>
                <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  Groups
                </h4>
                <div className="flex flex-wrap gap-1.5">
                  {selectedNode.groups.map((g) => (
                    <StatusPill key={g} tone="accent">
                      {g}
                    </StatusPill>
                  ))}
                </div>
              </div>
            )}

            {/* Switch Port Labels & Infra Details */}
            {selectedPortLabels && Object.keys(selectedPortLabels).length > 0 && (
              <div>
                <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  Port Labels
                </h4>
                <div className="grid grid-cols-2 gap-1.5">
                  {Object.entries(selectedPortLabels).map(([port, label]) => (
                    <div
                      key={port}
                      className="flex items-center justify-between gap-2 rounded-md border border-line bg-surface-subtle/60 px-2.5 py-1.5 text-xs"
                    >
                      <span className="font-mono text-[11px] font-semibold text-accent">P{port}</span>
                      <span className="truncate text-ink">{label}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {selectedSysDescr && (
              <div>
                <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  LLDP System Description
                </h4>
                <p className="rounded-lg border border-line bg-canvas/60 px-3 py-2 font-mono text-[11px] text-ink-secondary">
                  {selectedSysDescr}
                </p>
              </div>
            )}

            {selectedNotes && (
              <div>
                <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  Notes
                </h4>
                <p className="text-xs text-ink-secondary">{selectedNotes}</p>
              </div>
            )}

            {/* Connected Links */}
            <div>
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                Connected Links ({connectedEdges.length})
              </h4>
              {connectedEdges.length === 0 ? (
                <p className="text-xs text-ink-muted">No direct links attached to this node.</p>
              ) : (
                <div className="space-y-1.5">
                  {connectedEdges.map((edge) => {
                    const isOutgoing = edge.source === selectedNode.id
                    const peerId = isOutgoing ? edge.target : edge.source
                    const peer = nodeById.get(peerId)
                    return (
                      <button
                        key={edge.id}
                        type="button"
                        onClick={() => peer && setSelectedId(peer.id)}
                        className="w-full rounded-lg border border-line bg-canvas/50 p-2.5 text-left transition hover:border-line-strong hover:bg-surface-hover cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="inline-flex min-w-0 items-center gap-1.5 font-medium text-ink">
                            {edge.kind === 'wifi' ? (
                              <Wifi className="h-3.5 w-3.5 shrink-0 text-accent" />
                            ) : (
                              <Cable className="h-3.5 w-3.5 shrink-0 text-ok" />
                            )}
                            <span className="truncate">{peer?.name || peerId}</span>
                          </span>
                          <span className="shrink-0 rounded bg-surface-subtle px-1.5 py-0.5 text-[10px] font-medium uppercase text-ink-muted">
                            {isOutgoing ? 'downstream' : 'uplink'}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-ink-muted tabular-nums">
                          {edge.port && <span>Port {edge.port}</span>}
                          {edge.remote_port && <span>Remote {edge.remote_port}</span>}
                          {edge.speed_mbps ? <span>{edge.speed_mbps} Mbps</span> : null}
                          {edge.ssid && <span>SSID: {edge.ssid}</span>}
                          {edge.band && <span>{edge.band}</span>}
                          {edge.rssi ? <span>{edge.rssi} dBm</span> : null}
                          {edge.source_type && <span className="uppercase">{edge.source_type}</span>}
                        </div>
                      </button>
                    )
                  })}
                </div>
              )}
            </div>

            {/* Additional Metadata */}
            {extraMetadataEntries.length > 0 && (
              <div>
                <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  Additional Metadata
                </h4>
                <div className="divide-y divide-line rounded-lg border border-line bg-canvas/50 px-3 text-xs">
                  {extraMetadataEntries.map(([k, v]) => (
                    <div key={k} className="flex items-center justify-between gap-3 py-2">
                      <span className="text-ink-muted">{k}</span>
                      <span className="truncate font-mono text-[11px] text-ink">
                        {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </InspectorDrawer>

      {/* Add / Edit Infrastructure Node Modal */}
      <ModalDialog
        open={showInfraModal}
        onClose={closeInfraModal}
        error={actionError}
        title={infraForm.id ? 'Edit Infrastructure Node' : 'Add Infrastructure Node'}
        subtitle="Configure a managed switch or access point for SNMP / LLDP topology discovery"
      >
        <form onSubmit={handleSaveInfra} className="space-y-3.5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Name *</label>
              <input
                required
                value={infraForm.name}
                onChange={(e) => setInfraForm({ ...infraForm, name: e.target.value })}
                placeholder="e.g. Core Zyxel Switch"
                className="input-field"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Device Kind</label>
              <select
                value={infraForm.kind}
                onChange={(e) => setInfraForm({ ...infraForm, kind: e.target.value })}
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
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Vendor Profile</label>
              <select
                value={infraForm.vendor}
                onChange={(e) => setInfraForm({ ...infraForm, vendor: e.target.value })}
                className="input-field"
              >
                <option value="zyxel">Zyxel (Switch / AP MIBs)</option>
                <option value="generic">Generic Standard MIBs</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Management IP</label>
              <input
                value={infraForm.management_ip || ''}
                onChange={(e) => setInfraForm({ ...infraForm, management_ip: e.target.value })}
                placeholder="192.168.1.2"
                className="input-field font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Parent Node ID</label>
              <input
                value={infraForm.parent_node_id || ''}
                onChange={(e) => setInfraForm({ ...infraForm, parent_node_id: e.target.value })}
                placeholder="router (optional)"
                className="input-field font-mono"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-ink-secondary">Uplink Port</label>
              <input
                value={infraForm.uplink_port || ''}
                onChange={(e) => setInfraForm({ ...infraForm, uplink_port: e.target.value })}
                placeholder="e.g. eth3 or port 1"
                className="input-field"
              />
            </div>
          </div>

          {/* SNMP Section */}
          <div className="space-y-3 rounded-lg border border-line bg-canvas/60 p-3">
            <label className="flex items-center justify-between text-xs font-semibold text-ink cursor-pointer">
              <span>Enable SNMP Polling (BRIDGE / LLDP / Wi-Fi MIBs)</span>
              <input
                type="checkbox"
                checked={Boolean(infraForm.snmp_enabled)}
                onChange={(e) => setInfraForm({ ...infraForm, snmp_enabled: e.target.checked })}
                className="h-4 w-4 rounded accent-accent"
              />
            </label>

            {infraForm.snmp_enabled && (
              <div className="space-y-3 pt-1">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">SNMP Version</label>
                    <select
                      value={infraForm.snmp_version || '2c'}
                      onChange={(e) => setInfraForm({ ...infraForm, snmp_version: e.target.value })}
                      className="input-field"
                    >
                      <option value="2c">SNMP v2c</option>
                      <option value="3">SNMP v3 (USM)</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">SNMP Port</label>
                    <input
                      type="number"
                      value={infraForm.snmp_port || 161}
                      onChange={(e) => setInfraForm({ ...infraForm, snmp_port: Number(e.target.value) })}
                      className="input-field font-mono"
                    />
                  </div>
                </div>

                {(infraForm.snmp_version || '2c') === '2c' ? (
                  <div>
                    <label className="mb-1 block text-xs text-ink-secondary">Community String</label>
                    <input
                      value={infraForm.snmp_community || ''}
                      onChange={(e) => setInfraForm({ ...infraForm, snmp_community: e.target.value })}
                      placeholder="public"
                      className="input-field font-mono"
                    />
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    <div>
                      <label className="mb-1 block text-xs text-ink-secondary">SNMPv3 Username</label>
                      <input
                        value={infraForm.snmpv3_user || ''}
                        onChange={(e) => setInfraForm({ ...infraForm, snmpv3_user: e.target.value })}
                        className="input-field"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-2.5">
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">Auth Protocol</label>
                        <select
                          value={infraForm.snmpv3_auth_proto || 'SHA'}
                          onChange={(e) => setInfraForm({ ...infraForm, snmpv3_auth_proto: e.target.value })}
                          className="input-field"
                        >
                          <option value="SHA">SHA</option>
                          <option value="SHA256">SHA256</option>
                          <option value="MD5">MD5</option>
                          <option value="">None</option>
                        </select>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">Auth Password</label>
                        <input
                          type="password"
                          value={infraForm.snmpv3_auth_pass || ''}
                          onChange={(e) => setInfraForm({ ...infraForm, snmpv3_auth_pass: e.target.value })}
                          className="input-field"
                        />
                      </div>
                    </div>
                    <div className="grid grid-cols-2 gap-2.5">
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">Priv Protocol</label>
                        <select
                          value={infraForm.snmpv3_priv_proto || 'AES'}
                          onChange={(e) => setInfraForm({ ...infraForm, snmpv3_priv_proto: e.target.value })}
                          className="input-field"
                        >
                          <option value="AES">AES</option>
                          <option value="DES">DES</option>
                          <option value="">None</option>
                        </select>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs text-ink-secondary">Priv Password</label>
                        <input
                          type="password"
                          value={infraForm.snmpv3_priv_pass || ''}
                          onChange={(e) => setInfraForm({ ...infraForm, snmpv3_priv_pass: e.target.value })}
                          className="input-field"
                        />
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Port Labels Editor */}
          <div className="space-y-2 rounded-lg border border-line bg-canvas/60 p-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-ink">Port Labels</span>
              <button
                type="button"
                onClick={() => setPortDrafts((prev) => [...prev, { port: '', label: '' }])}
                className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline cursor-pointer"
              >
                <Plus className="h-3 w-3" />
                Add Port Label
              </button>
            </div>
            {portDrafts.length === 0 ? (
              <p className="text-[11px] text-ink-muted">
                Optional custom names for switch ports (e.g. Port 1 → Office AP).
              </p>
            ) : (
              <div className="space-y-1.5">
                {portDrafts.map((row, idx) => (
                  <div key={idx} className="flex items-center gap-2">
                    <input
                      value={row.port}
                      onChange={(e) =>
                        setPortDrafts((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, port: e.target.value } : item)),
                        )
                      }
                      placeholder="Port #"
                      className="input-field w-24 font-mono"
                    />
                    <input
                      value={row.label}
                      onChange={(e) =>
                        setPortDrafts((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, label: e.target.value } : item)),
                        )
                      }
                      placeholder="Label (e.g. Living Room AP)"
                      className="input-field flex-1"
                    />
                    <button
                      type="button"
                      onClick={() => setPortDrafts((prev) => prev.filter((_, i) => i !== idx))}
                      className="rounded-md p-1.5 text-ink-muted hover:bg-surface-hover hover:text-danger cursor-pointer"
                      aria-label="Remove port label"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">Notes</label>
            <input
              value={infraForm.notes || ''}
              onChange={(e) => setInfraForm({ ...infraForm, notes: e.target.value })}
              placeholder="Optional rack or location notes"
              className="input-field"
            />
          </div>

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <button type="button" onClick={closeInfraModal} className="btn-secondary">
              Cancel
            </button>
            <button type="submit" disabled={saveInfraMutation.isPending} className="btn-primary">
              {saveInfraMutation.isPending ? 'Saving...' : infraForm.id ? 'Update Node' : 'Add Node'}
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* LLDP & SNMP Topology Settings Modal */}
      <ModalDialog
        open={showSettingsModal}
        onClose={closeSettingsModal}
        error={actionError}
        title="Topology Discovery Settings"
        subtitle="Control LLDP neighbor discovery and background SNMP polling cadence"
      >
        <form onSubmit={handleSaveSettings} className="space-y-4">
          <div className="space-y-3 rounded-lg border border-line bg-canvas/60 p-3.5">
            <label className="flex items-start justify-between gap-3 cursor-pointer">
              <div>
                <div className="text-xs font-semibold text-ink">Enable LLDP Discovery</div>
                <p className="mt-0.5 text-[11px] text-ink-muted">
                  Discover upstream and downstream switches/APs via Link Layer Discovery Protocol on router
                  interfaces.
                </p>
              </div>
              <input
                type="checkbox"
                checked={lldpDraft}
                onChange={(e) => setLldpDraft(e.target.checked)}
                className="mt-0.5 h-4 w-4 shrink-0 rounded accent-accent"
              />
            </label>

            <div className="border-t border-line pt-3">
              <label className="mb-1 block text-xs font-medium text-ink-secondary">
                SNMP / Topology Poll Interval (seconds)
              </label>
              <input
                type="number"
                min={10}
                max={3600}
                value={pollIntervalDraft}
                onChange={(e) => setPollIntervalDraft(Number(e.target.value))}
                className="input-field font-mono"
              />
              <p className="mt-1 text-[11px] text-ink-muted">
                Recommended: 60s for active networks (minimum 10s).
              </p>
            </div>
          </div>

          {topoConfig && topoConfig.infra_nodes.length > 0 && (
            <div>
              <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                Configured Switches & APs ({topoConfig.infra_nodes.length})
              </div>
              <div className="divide-y divide-line rounded-lg border border-line bg-canvas/50">
                {topoConfig.infra_nodes.map((node) => (
                  <div key={node.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                    <div className="min-w-0">
                      <div className="truncate font-medium text-ink">{node.name}</div>
                      <div className="font-mono text-[11px] text-ink-muted">
                        {node.kind} · {node.management_ip || 'no IP'} · SNMP{' '}
                        {node.snmp_enabled ? node.snmp_version || '2c' : 'off'}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setShowSettingsModal(false)
                        openEditInfraModal(node)
                      }}
                      className="btn-secondary shrink-0 px-2.5 py-1 text-xs"
                    >
                      Edit
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <button type="button" onClick={closeSettingsModal} className="btn-secondary">
              Cancel
            </button>
            <button
              type="submit"
              disabled={!topoConfig || saveConfigMutation.isPending}
              className="btn-primary"
            >
              {saveConfigMutation.isPending ? 'Saving...' : 'Save Settings'}
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  )
}
