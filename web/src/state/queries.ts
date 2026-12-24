import { QueryClient, useQuery } from '@tanstack/react-query'
import { useSetAtom } from 'jotai'
import { useEffect, useRef } from 'react'
import { api, type DNSQueryEntry, type WSEvent } from '../api'
import { lastWSEventAtom, liveDNSStreamAtom, wsConnectedAtom } from './atoms'

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
})

export const qk = {
  authStatus: ['auth', 'status'] as const,
  users: ['auth', 'users'] as const,
  tokens: ['auth', 'tokens'] as const,
  overview: ['monitor', 'overview'] as const,
  monitorDevices: ['monitor', 'devices'] as const,
  deviceFlows: (id: string) => ['monitor', 'devices', id, 'flows'] as const,
  wan: ['monitor', 'wan'] as const,
  host: ['monitor', 'host'] as const,
  metrics: (params: { resolution: string; series: string; label?: string; from?: string }) =>
    ['metrics', params] as const,
  devices: ['devices'] as const,
  discovered: ['discovered'] as const,
  groups: ['groups'] as const,
  networks: ['networks'] as const,
  leases: (activeOnly = true) => ['leases', activeOnly] as const,
  dhcpPools: ['dhcp', 'pools'] as const,
  raStatus: ['ra', 'status'] as const,
  dnsConfig: ['dns', 'config'] as const,
  dnsStats: ['dns', 'stats'] as const,
  dnsDevices: ['dns', 'devices'] as const,
  dnsBlocklists: ['dns', 'blocklists'] as const,
  dnsRecords: ['dns', 'records'] as const,
  dnsPauses: ['dns', 'pauses'] as const,
  dnsQueries: (params: { domain?: string; action?: string; client_ip?: string; limit?: number }) =>
    ['dns', 'queries', params] as const,
  topologyGraph: ['topology', 'graph'] as const,
  topologyConfig: ['topology', 'config'] as const,
  alerts: (params?: { unacked?: boolean; limit?: number }) => ['alerts', params ?? {}] as const,
  alertsConfig: ['alerts', 'config'] as const,
  audit: (limit = 100) => ['audit', limit] as const,
  proposals: (params?: { status?: string; kind?: string }) => ['proposals', params ?? {}] as const,
  flags: (params?: { status?: string; target_kind?: string; target_id?: string }) =>
    ['flags', params ?? {}] as const,
  reconcileConfig: ['reconcile', 'config'] as const,
  revisions: (limit = 50) => ['revisions', limit] as const,
  stateYAML: ['state', 'yaml'] as const,
  upgrade: ['system', 'upgrade'] as const,
}

export function useAuthStatus() {
  return useQuery({
    queryKey: qk.authStatus,
    queryFn: () => api.auth.status(),
    staleTime: 30_000,
    retry: false,
  })
}

export function useOverview(enabled = true) {
  return useQuery({
    queryKey: qk.overview,
    queryFn: () => api.monitor.overview(),
    enabled,
    refetchInterval: 10_000,
  })
}

export function useDevices(enabled = true) {
  return useQuery({
    queryKey: qk.devices,
    queryFn: () => api.devices.list(),
    enabled,
  })
}

export function useUnackedAlertsCount(enabled = true) {
  return useQuery({
    queryKey: qk.alerts({ unacked: true, limit: 200 }),
    queryFn: () => api.alerts.list({ unacked: true, limit: 200 }),
    enabled,
    select: (list) => list.length,
    refetchInterval: 30_000,
  })
}

export function useReviewQueueCount(enabled = true) {
  const propsQ = useQuery({
    queryKey: qk.proposals({ status: 'active' }),
    queryFn: () => api.proposals.list({ status: 'active' }),
    enabled,
    refetchInterval: 30_000,
  })
  const flagsQ = useQuery({
    queryKey: qk.flags({ status: 'active' }),
    queryFn: () => api.flags.list({ status: 'active' }),
    enabled,
    refetchInterval: 30_000,
  })
  return (propsQ.data?.length ?? 0) + (flagsQ.data?.length ?? 0)
}

function isDNSQueryPayload(v: unknown): v is DNSQueryEntry {
  return typeof v === 'object' && v !== null && 'domain' in v && 'client_ip' in v
}

/**
 * Connects to /api/v1/ws and performs targeted TanStack Query invalidations
 * + direct Jotai atom updates (zero global refreshTick cascades).
 */
export function useShepherdLiveSync(enabled: boolean) {
  const setConnected = useSetAtom(wsConnectedAtom)
  const setLastEvent = useSetAtom(lastWSEventAtom)
  const setLiveDNS = useSetAtom(liveDNSStreamAtom)
  const pendingInvalidations = useRef<Set<string>>(new Set())
  const flushTimer = useRef<number | null>(null)

  useEffect(() => {
    if (!enabled) {
      setConnected(false)
      return
    }

    let ws: WebSocket | null = null
    let closed = false
    let retryTimer: number | null = null

    const scheduleInvalidate = (prefixes: string[]) => {
      for (const p of prefixes) pendingInvalidations.current.add(p)
      if (flushTimer.current === null) {
        flushTimer.current = window.setTimeout(() => {
          flushTimer.current = null
          const keys = Array.from(pendingInvalidations.current)
          pendingInvalidations.current.clear()
          for (const key of keys) {
            void queryClient.invalidateQueries({ queryKey: [key] })
          }
        }, 700)
      }
    }

    const connect = () => {
      if (closed) return
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      ws = new WebSocket(`${proto}//${window.location.host}/api/v1/ws`)
      ws.onopen = () => setConnected(true)
      ws.onclose = () => {
        setConnected(false)
        if (!closed) {
          retryTimer = window.setTimeout(connect, 3000)
        }
      }
      ws.onerror = () => ws?.close()
      ws.onmessage = (msg) => {
        try {
          const ev = JSON.parse(msg.data) as WSEvent
          setLastEvent(ev)
          if (ev.type === 'dns.query') {
            if (isDNSQueryPayload(ev.payload)) {
              const entry = ev.payload
              setLiveDNS((prev) => [entry, ...prev].slice(0, 150))
            }
            return
          }
          if (ev.type.startsWith('alert.')) {
            scheduleInvalidate(['alerts'])
          } else if (ev.type.startsWith('proposal.') || ev.type.startsWith('flag.')) {
            scheduleInvalidate(['proposals', 'flags'])
          } else if (ev.type.startsWith('topology.')) {
            scheduleInvalidate(['topology'])
          } else if (ev.type.startsWith('lease.') || ev.type.startsWith('dhcp.')) {
            scheduleInvalidate(['leases', 'dhcp', 'discovered'])
          } else if (ev.type.startsWith('traffic.') || ev.type.startsWith('wan.')) {
            scheduleInvalidate(['monitor'])
          } else if (ev.type.startsWith('config.') || ev.type.startsWith('state.')) {
            scheduleInvalidate([
              'devices',
              'networks',
              'groups',
              'dns',
              'topology',
              'revisions',
              'audit',
              'state',
            ])
          } else {
            scheduleInvalidate(['monitor', 'devices', 'discovered'])
          }
        } catch {
          // ignore malformed WS frames
        }
      }
    }

    connect()
    return () => {
      closed = true
      if (retryTimer !== null) window.clearTimeout(retryTimer)
      if (flushTimer.current !== null) window.clearTimeout(flushTimer.current)
      ws?.close()
    }
  }, [enabled, setConnected, setLastEvent, setLiveDNS])
}
