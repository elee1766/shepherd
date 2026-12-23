import { useEffect, useRef, useState } from 'react'

export interface Principal {
  subject: string
  role: string
  method: string
}

export interface AuthStatus {
  needs_setup: boolean
  authenticated: boolean
  principal?: Principal
}

export interface UserRecord {
  id: string
  username: string
  role: string
  created_at: string
}

export interface APITokenRecord {
  id: string
  name: string
  prefix: string
  scope: string
  created_by: string
  created_at: string
  last_used_at?: string
  expires_at?: string
}

export interface Network {
  id: string
  name: string
  interface: string
  enabled: boolean
  ipv4_cidr: string
  ipv4_gateway: string
  dhcpv4_enabled: boolean
  lease_duration_sec: number
  max_lease_duration_sec?: number
  authoritative: boolean
  dhcpv4_dns_servers?: string[]
  dhcpv4_pools: { name: string; start: string; end: string; client_class: string }[]
  ipv6_mode: string
  ipv6_prefix?: string
  dhcpv6_enabled: boolean
  dhcpv6_pool_start?: string
  dhcpv6_pool_end?: string
  dhcpv6_dns_server?: string
  ra_enabled: boolean
  ra_managed_flag: boolean
  ra_other_config_flag: boolean
  ra_autonomous_flag: boolean
  ra_mtu: number
  ra_max_interval_sec: number
  ra_advertise_dns: boolean
}

export interface DeviceGroup {
  name: string
  description?: string
  color?: string
  firewall_zone?: string
  dns_profile: { blocking_enabled: boolean; upstream_override?: string }
}

export interface Device {
  id: string
  hostname: string
  display_name?: string
  device_type?: string
  notes?: string
  macs: string[]
  reservations: { network_id: string; ipv4?: string; ipv6_interface_id?: string }[]
  aliases: string[]
  groups: string[]
  watch_offline?: boolean
  dns_policy: { blocking_mode?: string; custom_rules: string[] }
}

export interface DiscoveredDevice {
  mac: string
  vendor?: string
  last_ipv4?: string
  last_ipv6?: string
  observed_hostname?: string
  fingerprint?: string
  network_id?: string
  interface?: string
  first_seen: string
  last_seen: string
  online: boolean
  device_id?: string
}

export interface Lease {
  id: string
  family: number
  network_id: string
  ip: string
  mac: string
  duid?: string
  hostname?: string
  device_id?: string
  pool_name?: string
  is_static: boolean
  acquired_at: string
  expires_at: string
  state: string
}

export interface DNSQueryEntry {
  id: number
  timestamp: string
  client_ip: string
  device_id?: string
  device_name?: string
  domain: string
  qtype: string
  protocol: string
  action: string
  rule?: string
  upstream?: string
  rcode: string
  answer?: string
  duration_ms: number
}

export interface DNSRecord {
  id: string
  domain: string
  type: string
  value: string
  ttl: number
  enabled: boolean
  comment?: string
}

export interface BlocklistStatus {
  id: string
  name: string
  url: string
  enabled: boolean
  refresh_interval_hours: number
  rule_count: number
  last_updated?: string
  last_error?: string
}

export type TLSMode = 'self-signed' | 'file' | 'acme'

export interface TLSConfig {
  mode: TLSMode
  server_name?: string
  cert_file?: string
  key_file?: string
  acme_domains: string[]
  acme_email?: string
  acme_challenge?: string
  acme_dns_provider?: string
  acme_directory_url?: string
}

export interface DNSConfig {
  enabled: boolean
  listen_addresses: string[]
  port: number
  doh_enabled: boolean
  doh_path: string
  dot_enabled: boolean
  dot_port: number
  tls: TLSConfig
  upstream_mode: string
  upstreams: string[]
  fallback_upstreams: string[]
  bootstrap_dns: string[]
  upstream_timeout_ms: number
  cache_size: number
  cache_min_ttl: number
  cache_max_ttl: number
  cache_optimistic: boolean
  rate_limit_per_sec: number
  refuse_any: boolean
  blocking_enabled: boolean
  blocking_mode: string
  blocked_ttl: number
  blocklists: BlocklistStatus[]
  user_rules: string[]
  custom_records: DNSRecord[]
  query_log_enabled: boolean
  query_log_ignored: string[]
}

export interface UpstreamHealth {
  address: string
  protocol: string
  healthy: boolean
  avg_latency_ms: number
  successes: number
  errors: number
  last_error?: string
  last_checked?: string
}

export interface TLSStatus {
  mode: string
  source: string
  subject?: string
  not_after?: string
  loaded_at?: string
  last_error?: string
}

export interface RankedCount {
  key: string
  count: number
}

export interface DNSStatsSnapshot {
  total_queries: number
  blocked_queries: number
  cached_queries: number
  local_queries: number
  error_queries: number
  blocked_pct: number
  avg_latency_ms: number
  filter_rules: number
  upstreams: UpstreamHealth[]
  tls: TLSStatus
  top_domains: RankedCount[]
  top_blocked: RankedCount[]
  top_clients: RankedCount[]
}

export interface DNSTestResult {
  domain: string
  qtype: string
  client_ip: string
  action: string
  rule?: string
  source?: string
  rcode: string
  answers: string[]
  upstream?: string
  latency_ms: number
}

export interface DNSPause {
  scope: string
  until: string
  reason?: string
  created_by?: string
}

export interface PoolUtilization {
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

export interface RAInterfaceStatus {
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

export interface AlertsConfig {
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

export interface AlertRecord {
  id: string
  rule: string
  severity: string
  title: string
  message: string
  entity_key?: string
  device_id?: string
  created_at: string
  acknowledged_at?: string
  resolved_at?: string
}

export interface Proposal {
  id: string
  kind: string
  target_key: string
  payload: any
  summary: string
  rationale?: string
  confidence: number
  proposed_by: string
  flag_id?: string
  status: string
  validation_errors?: string[]
  conflicts_with?: string[]
  diff_summary?: string
  applied_revision_id?: number
  reviewed_by?: string
  review_note?: string
  created_at: string
  updated_at: string
  reconciled_at?: string
  resolved_at?: string
}

export interface DataFlag {
  id: string
  target_kind: string
  target_id: string
  field?: string
  reason: string
  note: string
  reported_by: string
  status: string
  linked_proposal_id?: string
  resolved_by?: string
  resolution_note?: string
  created_at: string
  updated_at: string
  resolved_at?: string
}

export interface ReconcileConfig {
  enabled: boolean
  interval_sec: number
  default_action: string
  min_auto_apply_confidence: number
  kind_policies: Record<string, string>
}

export interface ConfigRevision {
  id: number
  created_at: string
  actor: string
  summary: string
  diff_summary: string
}

export interface ChangeEntry {
  kind: string
  action: string
  id: string
  detail?: string
}

export interface StateDiff {
  changed: boolean
  summary: string
  changes: ChangeEntry[]
}

export interface ValidationErrorItem {
  path: string
  message: string
}

export interface RevisionDiffResponse {
  from_revision: number
  to_revision: number
  diff: StateDiff
  from_yaml: string
  to_yaml: string
}

export interface CompactResponse {
  before_bytes: number
  after_bytes: number
  reclaimed_bytes: number
}

export interface AuditEntry {
  id: number
  created_at: string
  actor: string
  action: string
  target: string
  detail?: string
}

export interface MetricPoint {
  timestamp: string
  series: string
  label: string
  value: number
}

export interface InfraNode {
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

export interface ManualDeviceLink {
  device_id: string
  infra_node_id: string
  port?: string
  connection_type?: string
  ssid?: string
}

export interface TopologyConfig {
  lldp_enabled: boolean
  poll_interval_sec: number
  infra_nodes: InfraNode[]
  device_links: ManualDeviceLink[]
}

export interface GraphNode {
  id: string
  kind: string
  name: string
  vendor?: string
  ip?: string
  mac?: string
  online: boolean
  groups?: string[]
  rx_bps?: number
  tx_bps?: number
  port_count?: number
  metadata?: Record<string, any>
}

export interface GraphEdge {
  id: string
  source: string
  target: string
  kind: string
  port?: string
  remote_port?: string
  speed_mbps?: number
  ssid?: string
  band?: string
  rssi?: number
  rx_bps?: number
  tx_bps?: number
  source_type?: string
}

export interface TopologyGraph {
  generated_at?: string
  nodes: GraphNode[]
  edges: GraphEdge[]
  warnings?: string[]
}

export interface DeviceDNSStats {
  device_id: string
  client_ip: string
  hostname: string
  total_queries: number
  blocked_queries: number
  blocked_pct: number
  last_query_at?: string
}

export interface DNSUpstreamSummary {
  address: string
  protocol: string
  healthy: boolean
  avg_latency_ms: number
}

export interface DNSSummary {
  total_queries: number
  blocked_queries: number
  cached_queries: number
  local_queries: number
  error_queries: number
  blocked_pct: number
  avg_latency_ms: number
  qps: number
  upstreams?: DNSUpstreamSummary[]
}

export interface WANHealthSnapshot {
  up: boolean
  interface: string
  ipv4?: string
  ipv6?: string
  prev_ipv4?: string
  prev_ipv6?: string
  ip_changed?: boolean
  latency_ms: number
  jitter_ms: number
  packet_loss_pct: number
  uptime_pct: number
  last_checked: string
  last_error?: string
}

export interface InterfaceStats {
  name: string
  oper_state: string
  speed_mbps: number
  rx_bytes: number
  tx_bytes: number
  rx_packets: number
  tx_packets: number
  rx_bps: number
  tx_bps: number
}

export interface HostHealthSnapshot {
  cpu_pct: number
  mem_used_bytes: number
  mem_total_bytes: number
  mem_pct: number
  disk_used_bytes: number
  disk_total_bytes: number
  disk_pct: number
  load1: number
  load5: number
  load15: number
  uptime_sec: number
  interfaces: InterfaceStats[]
  conntrack_accounting_enabled?: boolean
  warnings?: string[]
  sampled_at: string
}

export interface OverviewSnapshot {
  wan: WANHealthSnapshot
  total_rx_bps: number
  total_tx_bps: number
  active_clients: number
  total_devices: number
  active_flows: number
  dns: DNSSummary
  host: HostHealthSnapshot
  conntrack_accounting_enabled?: boolean
  warnings?: string[]
  db_size_bytes: number
  updated_at: string
}

export interface DeviceTrafficStats {
  device_id: string
  hostname: string
  display_name?: string
  mac?: string
  ipv4?: string
  ipv6?: string
  groups: string[]
  online: boolean
  rx_bps: number
  tx_bps: number
  total_rx_bytes: number
  total_tx_bytes: number
  active_flows: number
  last_seen?: string
}

export interface FlowRecord {
  proto: string
  src_ip: string
  src_port: number
  dst_ip: string
  dst_port: number
  dst_domain?: string
  rx_bytes: number
  tx_bytes: number
  rx_packets: number
  tx_packets: number
  rx_bps: number
  tx_bps: number
}

export interface UpgradeStatus {
  version: string
  pid?: number
  supported: boolean
  state?: string
  inherited?: boolean
  parent_pid?: number
  child_pid?: number
  listeners?: string[]
  last_error?: string
  upgraded_at?: string
}

export interface WSEvent {
  type: string
  timestamp: string
  payload?: any
}

export async function apiFetch<T = any>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'include',
    ...init,
    headers: {
      ...(init?.body && !(init.headers as Record<string, string>)?.['Content-Type']
        ? { 'Content-Type': 'application/json' }
        : {}),
      ...(init?.headers || {}),
    },
  })
  const text = await res.text()
  if (!res.ok) {
    let msg = text || `HTTP ${res.status}`
    try {
      const parsed = JSON.parse(text)
      if (parsed.error) msg = parsed.error
      if (parsed.errors && Array.isArray(parsed.errors)) {
        msg += ': ' + parsed.errors.map((e: any) => `${e.path}: ${e.message}`).join('; ')
      }
    } catch {
      // keep raw text
    }
    throw new Error(msg)
  }
  if (!text) return undefined as T
  const ct = res.headers.get('Content-Type') || ''
  if (ct.includes('yaml') || ct.includes('text/plain')) {
    return text as unknown as T
  }
  return JSON.parse(text) as T
}

export function useShepherdWS(enabled: boolean, onEvent: (ev: WSEvent) => void) {
  const [connected, setConnected] = useState(false)
  const cbRef = useRef(onEvent)
  cbRef.current = onEvent

  useEffect(() => {
    if (!enabled) return
    let ws: WebSocket | null = null
    let timer: number | null = null
    let closed = false

    const connect = () => {
      if (closed) return
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      ws = new WebSocket(`${proto}//${window.location.host}/api/v1/ws`)
      ws.onopen = () => setConnected(true)
      ws.onclose = () => {
        setConnected(false)
        if (!closed) {
          timer = window.setTimeout(connect, 2500)
        }
      }
      ws.onerror = () => ws?.close()
      ws.onmessage = (e) => {
        try {
          cbRef.current(JSON.parse(e.data))
        } catch {
          // ignore non-json
        }
      }
    }
    connect()
    return () => {
      closed = true
      if (timer) window.clearTimeout(timer)
      ws?.close()
    }
  }, [enabled])

  return connected
}

export function formatBps(bps?: number): string {
  const v = bps || 0
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} Gbps`
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)} Mbps`
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)} Kbps`
  return `${Math.round(v)} bps`
}

export function formatBytes(bytes?: number): string {
  const v = bytes || 0
  if (v >= 1e12) return `${(v / 1e12).toFixed(2)} TB`
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} GB`
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} MB`
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)} KB`
  return `${Math.round(v)} B`
}

export function timeAgo(iso?: string): string {
  if (!iso || iso.startsWith('0001-')) return '—'
  const ts = new Date(iso).getTime()
  if (!Number.isFinite(ts) || ts <= 0) return '—'
  const diff = (Date.now() - ts) / 1000
  if (diff < 0) return 'just now'
  if (diff < 60) return `${Math.floor(diff)}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}
