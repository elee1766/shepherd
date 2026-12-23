import { useEffect, useRef, useState } from 'react'
import createClient from 'openapi-fetch'
import type { components, paths } from './schema'

export type { components, paths }
export type Schema = components['schemas']

// OpenAPI 3.1 schema type aliases (single source of truth from ./schema)
export type Principal = Schema['Principal']
export type AuthStatus = Schema['AuthStatusResponse']
export type AuthUserResponse = Schema['AuthUserResponse']
export type UserRecord = Schema['User']
export type APITokenRecord = Schema['APIToken']
export type CreateTokenRequest = Schema['CreateTokenRequest']
export type CreateTokenResponse = Schema['CreateTokenResponse']
export type CreateUserRequest = Schema['CreateUserRequest']
export type LoginRequest = Schema['LoginRequest']

export type Network = Schema['Network']
export type IPv4Pool = Schema['IPv4Pool']
export type DHCPOption = Schema['DHCPOption']
export type DeviceGroup = Schema['DeviceGroup']
export type GroupDNSProfile = Schema['GroupDNSProfile']
export type Device = Schema['Device']
export type DeviceDNSPolicy = Schema['DeviceDNSPolicy']
export type Reservation = Schema['Reservation']
export type DiscoveredDevice = Schema['DiscoveredDevice']
export type Lease = Schema['Lease']

export type DNSQueryEntry = Schema['DNSQueryEntry']
export type DNSRecord = Schema['DNSRecord']
export type Blocklist = Schema['Blocklist']
export type BlocklistInfo = Schema['BlocklistInfo']
export type BlocklistStatus = Schema['BlocklistInfo']
export type TLSConfig = Schema['TLSConfig']
export type DNSConfig = Schema['DNSConfig']
export type UpstreamHealth = Schema['UpstreamHealth']
export type TLSStatus = Schema['TLSStatus']
export type RankedCount = Schema['RankedCount']
export type DNSStatsSnapshot = Schema['StatsSnapshot']
export type DNSTestResult = Schema['TestResult']
export type TestDomainRequest = Schema['TestDomainRequest']
export type DNSPause = Schema['DNSPause']
export type SetDNSPauseRequest = Schema['SetDNSPauseRequest']
export type DeviceDNSStats = Schema['DeviceDNSStats']
export type DNSUpstreamSummary = Schema['DNSUpstreamSummary']
export type DNSSummary = Schema['DNSSummary']

export type PoolUtilization = Schema['PoolUtilization']
export type RAInterfaceStatus = Schema['InterfaceStatus']

export type AlertsConfig = Schema['AlertsConfig']
export type AlertRecord = Schema['AlertRecord']

export type Proposal = Schema['Proposal']
export type SubmitProposalRequest = Schema['SubmitProposalRequest']
export type ReviewNoteRequest = Schema['ReviewNoteRequest']
export type DataFlag = Schema['DataFlag']
export type CreateFlagRequest = Schema['CreateFlagRequest']
export type ResolveFlagRequest = Schema['ResolveFlagRequest']
export type ReconcileConfig = Schema['ReconcileConfig']
export type ReconcileSummary = Schema['ReconcileSummary']

export type DesiredState = Schema['DesiredState']
export type SystemConfig = Schema['SystemConfig']
export type ConfigRevision = Schema['ConfigRevision']
export type RevisionDetailResponse = Schema['RevisionDetailResponse']
export type ChangeEntry = Schema['ChangeEntry']
export type StateDiff = Schema['StateDiff']
export type ValidationErrorItem = Schema['ValidationError']
export type RevisionDiffResponse = Schema['RevisionDiffResponse']
export type RollbackResponse = Schema['RollbackResponse']
export type ApplyStateResponse = Schema['ApplyStateResponse']
export type PlanStateResponse = Schema['PlanStateResponse']
export type CompactResponse = Schema['CompactResponse']
export type AuditEntry = Schema['AuditEntry']
export type MetricPoint = Schema['MetricPoint']

export type InfraNode = Schema['InfraNode']
export type ManualDeviceLink = Schema['ManualDeviceLink']
export type TopologyConfig = Schema['TopologyConfig']
export type GraphNode = Schema['GraphNode']
export type GraphEdge = Schema['GraphEdge']
export type TopologyGraph = Schema['Graph']

export type WANHealthSnapshot = Schema['WANHealthSnapshot']
export type InterfaceStats = Schema['InterfaceStats']
export type HostHealthSnapshot = Schema['HostHealthSnapshot']
export type OverviewSnapshot = Schema['OverviewSnapshot']
export type DeviceTrafficStats = Schema['DeviceTrafficStats']
export type FlowRecord = Schema['FlowRecord']
export type UpgradeStatus = Schema['UpgradeStatus']
export type TriggerUpgradeRequest = Schema['TriggerUpgradeRequest']

export type ErrorModel = Schema['ErrorModel']
export type ErrorDetail = Schema['ErrorDetail']

// UI-only types outside the OpenAPI REST schema
export type TLSMode = 'self-signed' | 'file' | 'acme'

export interface WSEvent {
  type: string
  timestamp: string
  payload?: unknown
}

export const apiClient = createClient<paths>({
  credentials: 'include',
})

interface RawErrorBody {
  detail?: unknown
  title?: unknown
  error?: unknown
  status?: unknown
  errors?: Array<{ location?: unknown; path?: unknown; message?: unknown }>
}

export function formatAPIError(error: unknown, response?: Response): string {
  if (typeof error === 'string' && error.trim()) {
    return error.trim()
  }
  if (error && typeof error === 'object') {
    const err = error as RawErrorBody
    const status = typeof err.status === 'number' ? err.status : response?.status
    const base =
      (typeof err.detail === 'string' && err.detail.trim()) ||
      (typeof err.error === 'string' && err.error.trim()) ||
      (typeof err.title === 'string' && err.title.trim()) ||
      (status ? `HTTP ${status}` : 'Request failed')

    if (Array.isArray(err.errors) && err.errors.length > 0) {
      const details = err.errors
        .map((item) => {
          const loc =
            typeof item.location === 'string' && item.location
              ? item.location
              : typeof item.path === 'string' && item.path
                ? item.path
                : ''
          const msg = typeof item.message === 'string' ? item.message : ''
          if (loc && msg) return `${loc}: ${msg}`
          return msg || loc
        })
        .filter(Boolean)
        .join('; ')
      if (details) return `${base}: ${details}`
    }
    return base
  }
  if (response) {
    return response.statusText ? `HTTP ${response.status} ${response.statusText}` : `HTTP ${response.status}`
  }
  return 'Request failed'
}

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message
  if (typeof err === 'string' && err.trim()) return err
  return fallback
}

export async function unwrap<T>(
  promise: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  const { data, error, response } = await promise
  if (error !== undefined || !response.ok) {
    throw new Error(formatAPIError(error, response))
  }
  return data as T
}

function extractValidationErrors(body: unknown): ValidationErrorItem[] | null {
  if (!body || typeof body !== 'object') return null
  const raw = (body as RawErrorBody).errors
  if (!Array.isArray(raw) || raw.length === 0) return null
  return raw.map((item) => ({
    path:
      typeof item.path === 'string' && item.path
        ? item.path
        : typeof item.location === 'string'
          ? item.location
          : '',
    message: typeof item.message === 'string' ? item.message : 'validation error',
  }))
}

export type YAMLPlanOutcome =
  | { valid: true; diff: StateDiff }
  | { valid: false; errors: ValidationErrorItem[] }

export type YAMLApplyOutcome =
  | { ok: true; result: ApplyStateResponse }
  | { ok: false; errors: ValidationErrorItem[] }

export const api = {
  auth: {
    status: () => unwrap(apiClient.GET('/api/v1/auth/status')),
    setup: (body: LoginRequest) => unwrap(apiClient.POST('/api/v1/auth/setup', { body })),
    login: (body: LoginRequest) => unwrap(apiClient.POST('/api/v1/auth/login', { body })),
    logout: () => unwrap(apiClient.POST('/api/v1/auth/logout')),
    listUsers: () => unwrap(apiClient.GET('/api/v1/auth/users')),
    createUser: (body: CreateUserRequest) => unwrap(apiClient.POST('/api/v1/auth/users', { body })),
    deleteUser: (id: string) => unwrap(apiClient.DELETE('/api/v1/auth/users/{id}', { params: { path: { id } } })),
    listTokens: () => unwrap(apiClient.GET('/api/v1/auth/tokens')),
    createToken: (body: CreateTokenRequest) => unwrap(apiClient.POST('/api/v1/auth/tokens', { body })),
    deleteToken: (id: string) => unwrap(apiClient.DELETE('/api/v1/auth/tokens/{id}', { params: { path: { id } } })),
  },

  alerts: {
    list: (query?: { limit?: number; unacked?: boolean }) =>
      unwrap(apiClient.GET('/api/v1/alerts', { params: { query } })),
    ack: (id: string) => unwrap(apiClient.POST('/api/v1/alerts/{id}/ack', { params: { path: { id } } })),
    getConfig: () => unwrap(apiClient.GET('/api/v1/alerts/config')),
    updateConfig: (body: AlertsConfig) => unwrap(apiClient.PUT('/api/v1/alerts/config', { body })),
  },

  audit: {
    list: (query?: { limit?: number }) => unwrap(apiClient.GET('/api/v1/audit', { params: { query } })),
  },

  devices: {
    list: () => unwrap(apiClient.GET('/api/v1/devices')),
    get: (id: string) => unwrap(apiClient.GET('/api/v1/devices/{id}', { params: { path: { id } } })),
    create: (body: Device) => unwrap(apiClient.POST('/api/v1/devices', { body })),
    update: (id: string, body: Device) =>
      unwrap(apiClient.PUT('/api/v1/devices/{id}', { params: { path: { id } }, body })),
    delete: (id: string) => unwrap(apiClient.DELETE('/api/v1/devices/{id}', { params: { path: { id } } })),
  },

  discovered: {
    list: () => unwrap(apiClient.GET('/api/v1/discovered')),
    promote: (mac: string, body: Device) =>
      unwrap(apiClient.POST('/api/v1/discovered/{mac}/promote', { params: { path: { mac } }, body })),
  },

  groups: {
    list: () => unwrap(apiClient.GET('/api/v1/groups')),
    create: (body: DeviceGroup) => unwrap(apiClient.POST('/api/v1/groups', { body })),
    update: (name: string, body: DeviceGroup) =>
      unwrap(apiClient.PUT('/api/v1/groups/{name}', { params: { path: { name } }, body })),
    delete: (name: string) => unwrap(apiClient.DELETE('/api/v1/groups/{name}', { params: { path: { name } } })),
  },

  networks: {
    list: () => unwrap(apiClient.GET('/api/v1/networks')),
    create: (body: Network) => unwrap(apiClient.POST('/api/v1/networks', { body })),
    update: (id: string, body: Network) =>
      unwrap(apiClient.PUT('/api/v1/networks/{id}', { params: { path: { id } }, body })),
    delete: (id: string) => unwrap(apiClient.DELETE('/api/v1/networks/{id}', { params: { path: { id } } })),
  },

  dhcp: {
    pools: () => unwrap(apiClient.GET('/api/v1/dhcp/pools')),
  },

  leases: {
    list: (query?: { family?: number; active?: string }) =>
      unwrap(apiClient.GET('/api/v1/leases', { params: { query } })),
    revoke: (ip: string) => unwrap(apiClient.DELETE('/api/v1/leases/{ip}', { params: { path: { ip } } })),
    makeStatic: (ip: string) => unwrap(apiClient.POST('/api/v1/leases/{ip}/make-static', { params: { path: { ip } } })),
  },

  ra: {
    status: () => unwrap(apiClient.GET('/api/v1/ra/status')),
  },

  dns: {
    stats: () => unwrap(apiClient.GET('/api/v1/dns/stats')),
    getConfig: () => unwrap(apiClient.GET('/api/v1/dns/config')),
    updateConfig: (body: DNSConfig) => unwrap(apiClient.PUT('/api/v1/dns/config', { body })),
    devices: () => unwrap(apiClient.GET('/api/v1/dns/devices')),
    queries: (query?: {
      client_ip?: string
      device_id?: string
      domain?: string
      action?: string
      limit?: number
      offset?: number
    }) => unwrap(apiClient.GET('/api/v1/dns/queries', { params: { query } })),
    listBlocklists: () => unwrap(apiClient.GET('/api/v1/dns/blocklists')),
    createBlocklist: (body: Blocklist) => unwrap(apiClient.POST('/api/v1/dns/blocklists', { body })),
    updateBlocklist: (id: string, body: Blocklist) =>
      unwrap(apiClient.PUT('/api/v1/dns/blocklists/{id}', { params: { path: { id } }, body })),
    deleteBlocklist: (id: string) =>
      unwrap(apiClient.DELETE('/api/v1/dns/blocklists/{id}', { params: { path: { id } } })),
    refreshBlocklists: () => unwrap(apiClient.POST('/api/v1/dns/blocklists/refresh')),
    listRecords: () => unwrap(apiClient.GET('/api/v1/dns/records')),
    createRecord: (body: DNSRecord) => unwrap(apiClient.POST('/api/v1/dns/records', { body })),
    updateRecord: (id: string, body: DNSRecord) =>
      unwrap(apiClient.PUT('/api/v1/dns/records/{id}', { params: { path: { id } }, body })),
    deleteRecord: (id: string) =>
      unwrap(apiClient.DELETE('/api/v1/dns/records/{id}', { params: { path: { id } } })),
    listPauses: () => unwrap(apiClient.GET('/api/v1/dns/pauses')),
    setPause: (body: SetDNSPauseRequest) => unwrap(apiClient.POST('/api/v1/dns/pauses', { body })),
    clearPause: (scope: string) =>
      unwrap(apiClient.DELETE('/api/v1/dns/pauses/{scope}', { params: { path: { scope } } })),
    test: (body: TestDomainRequest) => unwrap(apiClient.POST('/api/v1/dns/test', { body })),
  },

  monitor: {
    overview: () => unwrap(apiClient.GET('/api/v1/monitor/overview')),
    host: () => unwrap(apiClient.GET('/api/v1/monitor/host')),
    wan: () => unwrap(apiClient.GET('/api/v1/monitor/wan')),
    devices: () => unwrap(apiClient.GET('/api/v1/monitor/devices')),
    deviceFlows: (id: string) =>
      unwrap(apiClient.GET('/api/v1/monitor/devices/{id}/flows', { params: { path: { id } } })),
  },

  metrics: {
    query: (query: {
      series: string
      resolution?: string
      label?: string
      from?: string
      to?: string
    }) => unwrap(apiClient.GET('/api/v1/metrics/query', { params: { query } })),
  },

  topology: {
    graph: () => unwrap(apiClient.GET('/api/v1/topology/graph')),
    getConfig: () => unwrap(apiClient.GET('/api/v1/topology/config')),
    updateConfig: (body: TopologyConfig) => unwrap(apiClient.PUT('/api/v1/topology/config', { body })),
    poll: () => unwrap(apiClient.POST('/api/v1/topology/poll')),
    createNode: (body: InfraNode) => unwrap(apiClient.POST('/api/v1/topology/nodes', { body })),
    updateNode: (id: string, body: InfraNode) =>
      unwrap(apiClient.PUT('/api/v1/topology/nodes/{id}', { params: { path: { id } }, body })),
    deleteNode: (id: string) =>
      unwrap(apiClient.DELETE('/api/v1/topology/nodes/{id}', { params: { path: { id } } })),
  },

  proposals: {
    list: (query?: { status?: string; kind?: string; limit?: number }) =>
      unwrap(apiClient.GET('/api/v1/proposals', { params: { query } })),
    get: (id: string) => unwrap(apiClient.GET('/api/v1/proposals/{id}', { params: { path: { id } } })),
    submit: (body: SubmitProposalRequest) => unwrap(apiClient.POST('/api/v1/proposals', { body })),
    approve: (id: string, body?: ReviewNoteRequest) =>
      unwrap(apiClient.POST('/api/v1/proposals/{id}/approve', { params: { path: { id } }, body })),
    reject: (id: string, body?: ReviewNoteRequest) =>
      unwrap(apiClient.POST('/api/v1/proposals/{id}/reject', { params: { path: { id } }, body })),
  },

  flags: {
    list: (query?: { status?: string; target_kind?: string; target_id?: string; limit?: number }) =>
      unwrap(apiClient.GET('/api/v1/flags', { params: { query } })),
    create: (body: CreateFlagRequest) => unwrap(apiClient.POST('/api/v1/flags', { body })),
    resolve: (id: string, body?: ResolveFlagRequest) =>
      unwrap(apiClient.POST('/api/v1/flags/{id}/resolve', { params: { path: { id } }, body })),
  },

  reconcile: {
    getConfig: () => unwrap(apiClient.GET('/api/v1/reconcile/config')),
    updateConfig: (body: ReconcileConfig) => unwrap(apiClient.PUT('/api/v1/reconcile/config', { body })),
    run: () => unwrap(apiClient.POST('/api/v1/reconcile/run')),
  },

  revisions: {
    list: (query?: { limit?: number }) => unwrap(apiClient.GET('/api/v1/revisions', { params: { query } })),
    get: (id: number) => unwrap(apiClient.GET('/api/v1/revisions/{id}', { params: { path: { id } } })),
    diff: (id: number, query?: { against?: string }) =>
      unwrap(apiClient.GET('/api/v1/revisions/{id}/diff', { params: { path: { id }, query } })),
    rollback: (id: number) => unwrap(apiClient.POST('/api/v1/revisions/{id}/rollback', { params: { path: { id } } })),
  },

  // Raw fetch strictly for non-JSON YAML state and binary backup endpoints
  state: {
    async getYAML(): Promise<string> {
      const res = await fetch('/api/v1/state?format=yaml', { credentials: 'include' })
      const text = await res.text()
      if (!res.ok) {
        let parsed: unknown = text
        try {
          parsed = JSON.parse(text)
        } catch {
          // keep raw text
        }
        throw new Error(formatAPIError(parsed, res))
      }
      return text
    },

    async planYAML(yamlText: string): Promise<YAMLPlanOutcome> {
      const res = await fetch('/api/v1/state/plan?format=yaml', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/yaml' },
        body: yamlText,
      })
      const text = await res.text()
      let body: unknown = text
      try {
        body = text ? JSON.parse(text) : {}
      } catch {
        // keep raw text
      }
      if (res.status === 422) {
        const errors = extractValidationErrors(body)
        if (errors) return { valid: false, errors }
      }
      if (!res.ok) {
        throw new Error(formatAPIError(body, res))
      }
      const parsed = body as PlanStateResponse
      return {
        valid: true,
        diff: parsed.diff || { changed: false, summary: 'no changes', changes: [] },
      }
    },

    async applyYAML(yamlText: string, summary?: string): Promise<YAMLApplyOutcome> {
      const q = summary ? `?format=yaml&summary=${encodeURIComponent(summary)}` : '?format=yaml'
      const res = await fetch(`/api/v1/state${q}`, {
        method: 'PUT',
        credentials: 'include',
        headers: { 'Content-Type': 'application/yaml' },
        body: yamlText,
      })
      const text = await res.text()
      let body: unknown = text
      try {
        body = text ? JSON.parse(text) : {}
      } catch {
        // keep raw text
      }
      if (res.status === 422) {
        const errors = extractValidationErrors(body)
        if (errors) return { ok: false, errors }
      }
      if (!res.ok) {
        throw new Error(formatAPIError(body, res))
      }
      return { ok: true, result: body as ApplyStateResponse }
    },
  },

  system: {
    upgradeStatus: () => unwrap(apiClient.GET('/api/v1/system/upgrade')),
    triggerUpgrade: (body?: TriggerUpgradeRequest) => unwrap(apiClient.POST('/api/v1/system/upgrade', { body })),
    compact: () => unwrap(apiClient.POST('/api/v1/system/compact')),
    async downloadBackup(): Promise<{ blob: Blob; filename: string }> {
      const res = await fetch('/api/v1/system/backup', { credentials: 'include' })
      if (!res.ok) {
        const text = await res.text().catch(() => '')
        let parsed: unknown = text
        try {
          parsed = text ? JSON.parse(text) : text
        } catch {
          // keep raw text
        }
        throw new Error(formatAPIError(parsed, res))
      }
      const blob = await res.blob()
      const cd = res.headers.get('Content-Disposition') || ''
      const match = /filename="?([^";]+)"?/i.exec(cd)
      const filename = match?.[1] || `shepherd-config-${new Date().toISOString().slice(0, 10)}.db`
      return { blob, filename }
    },
  },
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
          cbRef.current(JSON.parse(e.data) as WSEvent)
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
