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
  rule_count?: number
  last_updated?: string
  last_error?: string
}

export interface DNSPause {
  scope: string
  until: string
  reason?: string
  created_by?: string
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

export interface ConfigRevision {
  id: number
  created_at: string
  actor: string
  summary: string
  diff_summary: string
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
  device_id?: string
  device_name?: string
  hostname?: string
  client_ip?: string
  total_queries?: number
  queries?: number
  total?: number
  blocked_queries?: number
  blocked?: number
  cached_queries?: number
  blocked_pct?: number
  block_pct?: number
  last_query_at?: string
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
