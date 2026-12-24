import { useHotkeys } from '@mantine/hooks'
import { useAtom, useAtomValue, useSetAtom } from 'jotai'
import {
  Bell,
  GitFork,
  GitPullRequest,
  Laptop,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Radio,
  Router as RouterIcon,
  Search,
  Settings,
  Shield,
  Sun,
  X,
} from 'lucide-react'
import React, { Suspense, useEffect, useMemo, useState } from 'react'
import { Link, Route, Switch } from 'wouter'
import { api, getErrorMessage } from './api'
import { CommandPalette, type CommandItem } from './components/ui/UniFiPrimitives'
import {
  commandPaletteOpenAtom,
  lastWSEventAtom,
  liveDNSStreamAtom,
  themeAtom,
  wsConnectedAtom,
} from './state/atoms'
import {
  qk,
  queryClient,
  useAuthStatus,
  useDevices,
  useOverview,
  useReviewQueueCount,
  useShepherdLiveSync,
  useUnackedAlertsCount,
} from './state/queries'
import { lazyRoute, navigateTo, pathnameAtom } from './state/router'

const OverviewRoute = lazyRoute(() =>
  import('./views/OverviewView').then((m) => ({ default: m.OverviewView })),
)
const TopologyRoute = lazyRoute(() =>
  import('./views/TopologyView').then((m) => ({ default: m.TopologyView })),
)
const ClientsRoute = lazyRoute(() => import('./views/ClientsView').then((m) => ({ default: m.ClientsView })))
const DNSRoute = lazyRoute(() => import('./views/DNSView').then((m) => ({ default: m.DNSView })))
const NetworksRoute = lazyRoute(() =>
  import('./views/NetworksView').then((m) => ({ default: m.NetworksView })),
)
const AlertsRoute = lazyRoute(() => import('./views/AlertsView').then((m) => ({ default: m.AlertsView })))
const ProposalsRoute = lazyRoute(() =>
  import('./views/ProposalsView').then((m) => ({ default: m.ProposalsView })),
)
const SystemRoute = lazyRoute(() => import('./views/SystemView').then((m) => ({ default: m.SystemView })))

interface NavEntry {
  id: string
  path: string
  label: string
  subtitle: string
  icon: React.ComponentType<{ className?: string }>
  preload: () => void
  prefetch?: () => void
  pinnedBottom?: boolean
}

const NAV_ITEMS: NavEntry[] = [
  {
    id: 'overview',
    path: '/',
    label: 'Dashboard',
    subtitle: 'WAN telemetry, ISP uptime, live throughput & network health',
    icon: LayoutDashboard,
    preload: OverviewRoute.preload,
    prefetch: () =>
      void queryClient.prefetchQuery({ queryKey: qk.overview, queryFn: () => api.monitor.overview() }),
  },
  {
    id: 'topology',
    path: '/topology',
    label: 'Topology',
    subtitle: 'GPU-accelerated L2/L3 infrastructure & client graph',
    icon: GitFork,
    preload: TopologyRoute.preload,
    prefetch: () =>
      void queryClient.prefetchQuery({ queryKey: qk.topologyGraph, queryFn: () => api.topology.graph() }),
  },
  {
    id: 'clients',
    path: '/clients',
    label: 'Clients',
    subtitle: 'Known inventory, discovered devices, flows & per-device policy',
    icon: Laptop,
    preload: ClientsRoute.preload,
    prefetch: () =>
      void queryClient.prefetchQuery({ queryKey: qk.devices, queryFn: () => api.devices.list() }),
  },
  {
    id: 'dns',
    path: '/dns',
    label: 'DNS & Filtering',
    subtitle: 'Live query stream, adblock lists, local records & encrypted upstreams',
    icon: Shield,
    preload: DNSRoute.preload,
    prefetch: () => void queryClient.prefetchQuery({ queryKey: qk.dnsStats, queryFn: () => api.dns.stats() }),
  },
  {
    id: 'networks',
    path: '/networks',
    label: 'Networks',
    subtitle: 'Subnets, DHCPv4 pools, active leases & IPv6 Router Advertisements',
    icon: RouterIcon,
    preload: NetworksRoute.preload,
    prefetch: () =>
      void queryClient.prefetchQuery({ queryKey: qk.networks, queryFn: () => api.networks.list() }),
  },
  {
    id: 'alerts',
    path: '/alerts',
    label: 'Activity & Alerts',
    subtitle: 'Alert feed, notification thresholds & configuration audit log',
    icon: Bell,
    preload: AlertsRoute.preload,
    prefetch: () =>
      void queryClient.prefetchQuery({ queryKey: qk.alerts(), queryFn: () => api.alerts.list() }),
  },
  {
    id: 'proposals',
    path: '/review',
    label: 'Review Queue',
    subtitle: 'Agent proposals, data quality flags & background reconciler policy',
    icon: GitPullRequest,
    preload: ProposalsRoute.preload,
    prefetch: () =>
      void queryClient.prefetchQuery({ queryKey: qk.proposals(), queryFn: () => api.proposals.list() }),
  },
  {
    id: 'system',
    path: '/system',
    label: 'Settings',
    subtitle: 'Declarative YAML, revisions, users, API tokens & host maintenance',
    icon: Settings,
    preload: SystemRoute.preload,
    pinnedBottom: true,
  },
]

function isPathActive(currentPath: string, itemPath: string): boolean {
  if (itemPath === '/') return currentPath === '/'
  return currentPath === itemPath || currentPath.startsWith(`${itemPath}/`)
}

function ViewFallback() {
  return (
    <div className="flex h-64 items-center justify-center">
      <div className="flex items-center gap-2 text-xs text-ink-muted">
        <span className="h-2 w-2 animate-pulse rounded-full bg-accent" />
        Loading view...
      </div>
    </div>
  )
}

export default function App() {
  const [theme, setTheme] = useAtom(themeAtom)
  const [paletteOpen, setPaletteOpen] = useAtom(commandPaletteOpenAtom)
  const pathname = useAtomValue(pathnameAtom)
  const wsConnected = useAtomValue(wsConnectedAtom)
  const setLiveDNSStream = useSetAtom(liveDNSStreamAtom)
  const setLastWSEvent = useSetAtom(lastWSEventAtom)

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)
  const [submittingAuth, setSubmittingAuth] = useState(false)

  useEffect(() => {
    const root = document.documentElement
    if (theme === 'dark') {
      root.classList.add('dark')
    } else {
      root.classList.remove('dark')
    }
  }, [theme])

  const authQuery = useAuthStatus()
  const auth = authQuery.data
  const authenticated = Boolean(auth?.authenticated)

  useShepherdLiveSync(authenticated)

  const unackedQuery = useUnackedAlertsCount(authenticated)
  const unackedCount = unackedQuery.data ?? 0
  const reviewQueueCount = useReviewQueueCount(authenticated)
  const overviewQuery = useOverview(authenticated)
  const devicesQuery = useDevices(authenticated)

  useHotkeys(authenticated ? [['mod+K', () => setPaletteOpen((o) => !o)]] : [])

  const commandItems = useMemo<CommandItem[]>(() => {
    const navCmds: CommandItem[] = NAV_ITEMS.map((item) => {
      const Icon = item.icon
      return {
        id: `nav-${item.id}`,
        group: 'View',
        label: item.label,
        hint: item.path,
        icon: <Icon className="h-3.5 w-3.5" />,
        onSelect: () => navigateTo(item.path),
      }
    })
    const deviceCmds: CommandItem[] = (devicesQuery.data ?? []).map((dev) => ({
      id: `dev-${dev.id}`,
      group: 'Client',
      label: dev.display_name || dev.hostname,
      hint: dev.reservations[0]?.ipv4 || dev.macs[0] || dev.hostname,
      icon: <Laptop className="h-3.5 w-3.5" />,
      onSelect: () => navigateTo(`/clients/${encodeURIComponent(dev.id)}`),
    }))
    return [...navCmds, ...deviceCmds]
  }, [devicesQuery.data])

  const handleSetup = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!username.trim() || !password) return
    if (password !== confirmPassword) {
      setAuthError('Passwords do not match')
      return
    }
    setSubmittingAuth(true)
    setAuthError(null)
    try {
      await api.auth.setup({ username: username.trim(), password })
      setPassword('')
      setConfirmPassword('')
      await queryClient.invalidateQueries({ queryKey: qk.authStatus })
    } catch (err: unknown) {
      setAuthError(getErrorMessage(err, 'Setup failed'))
    } finally {
      setSubmittingAuth(false)
    }
  }

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!username.trim() || !password) return
    setSubmittingAuth(true)
    setAuthError(null)
    try {
      await api.auth.login({ username: username.trim(), password })
      setPassword('')
      await queryClient.invalidateQueries({ queryKey: qk.authStatus })
    } catch (err: unknown) {
      setAuthError(getErrorMessage(err, 'Invalid credentials'))
    } finally {
      setSubmittingAuth(false)
    }
  }

  const handleLogout = async () => {
    try {
      await api.auth.logout()
    } catch {
      // best-effort server logout
    } finally {
      setMobileMenuOpen(false)
      setPaletteOpen(false)
      setLiveDNSStream([])
      setLastWSEvent(null)
      queryClient.clear()
      queryClient.setQueryData(qk.authStatus, { needs_setup: false, authenticated: false })
    }
  }

  if (authQuery.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas">
        <div className="flex flex-col items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-accent-soft text-accent ring-1 ring-accent/25">
            <Shield className="h-5 w-5 animate-pulse" />
          </div>
          <span className="text-xs font-medium text-ink-muted">Connecting to Shepherd...</span>
        </div>
      </div>
    )
  }

  if (!authenticated) {
    const isSetup = Boolean(auth?.needs_setup)
    const displayErr =
      authError || (authQuery.isError ? getErrorMessage(authQuery.error, 'API unreachable') : null)
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas p-4">
        <div className="card w-full max-w-sm p-6 shadow-xl">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent text-white">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <h1 className="text-sm font-semibold tracking-tight text-ink">Shepherd</h1>
                <p className="text-[11px] text-ink-muted">Network Control Plane</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              className="rounded-md p-1.5 text-ink-muted transition hover:bg-surface-subtle hover:text-ink cursor-pointer"
              title="Toggle theme"
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>

          <div className="mt-5">
            <h2 className="text-[15px] font-semibold text-ink">
              {isSetup ? 'Initial Administrator Setup' : 'Sign In'}
            </h2>
            <p className="mt-1 text-xs text-ink-muted">
              {isSetup
                ? 'Create the local admin account for your Shepherd appliance.'
                : 'Authenticate to manage DHCP, DNS, topology, and telemetry.'}
            </p>
          </div>

          {displayErr && (
            <div className="mt-4 rounded-lg border border-danger/30 bg-red-500/10 px-3 py-2 text-xs text-danger">
              {displayErr}
            </div>
          )}

          <form onSubmit={isSetup ? handleSetup : handleLogin} className="mt-5 space-y-3">
            <div>
              <label className="mb-1 block text-[11px] font-medium text-ink-secondary">Username</label>
              <input
                required
                autoFocus
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                className="input-field"
              />
            </div>

            <div>
              <label className="mb-1 block text-[11px] font-medium text-ink-secondary">Password</label>
              <input
                required
                type="password"
                autoComplete={isSetup ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="input-field"
              />
            </div>

            {isSetup && (
              <div>
                <label className="mb-1 block text-[11px] font-medium text-ink-secondary">
                  Confirm Password
                </label>
                <input
                  required
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="input-field"
                />
              </div>
            )}

            <button type="submit" disabled={submittingAuth} className="btn-primary mt-2 w-full py-2">
              {submittingAuth
                ? isSetup
                  ? 'Initializing...'
                  : 'Signing In...'
                : isSetup
                  ? 'Initialize Shepherd'
                  : 'Sign In'}
            </button>
          </form>
        </div>
      </div>
    )
  }

  const currentNav = NAV_ITEMS.find((n) => isPathActive(pathname, n.path)) ?? NAV_ITEMS[0]
  const topNav = NAV_ITEMS.filter((i) => !i.pinnedBottom)
  const bottomNav = NAV_ITEMS.filter((i) => i.pinnedBottom)
  const wanUp = overviewQuery.data?.wan?.up
  const wanLatency = overviewQuery.data?.wan?.latency_ms

  const badgeFor = (id: string) => {
    if (id === 'alerts' && unackedCount > 0) return { count: unackedCount, color: 'bg-danger' }
    if (id === 'proposals' && reviewQueueCount > 0) return { count: reviewQueueCount, color: 'bg-warn' }
    return null
  }

  return (
    <div className="min-h-screen bg-canvas text-ink">
      {/* Desktop UniFi Narrow Icon Rail (56px) */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-14 flex-col items-center border-r border-line bg-rail py-2.5 lg:flex">
        <Link
          href="/"
          className="mb-3 flex h-9 w-9 items-center justify-center rounded-lg bg-accent text-white shadow-sm transition hover:bg-accent-hover"
          title="Shepherd Control Plane"
        >
          <Shield className="h-[18px] w-[18px]" />
        </Link>

        <nav className="flex flex-1 flex-col items-center gap-1">
          {topNav.map((item) => {
            const Icon = item.icon
            const active = isPathActive(pathname, item.path)
            const badge = badgeFor(item.id)
            return (
              <Link
                key={item.id}
                href={item.path}
                onMouseEnter={() => {
                  item.preload()
                  item.prefetch?.()
                }}
                onFocus={item.preload}
                title={item.label}
                aria-label={item.label}
                className={`group relative flex h-10 w-10 items-center justify-center rounded-lg transition ${
                  active
                    ? 'bg-accent-soft text-accent'
                    : 'text-ink-muted hover:bg-surface-hover hover:text-ink'
                }`}
              >
                {active && (
                  <span className="absolute -left-[8px] top-2 bottom-2 w-[3px] rounded-r-full bg-accent" />
                )}
                <Icon className="h-[18px] w-[18px]" />
                {badge && (
                  <span
                    className={`absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-[9px] font-bold text-white tabular-nums ${badge.color}`}
                  >
                    {badge.count > 99 ? '99+' : badge.count}
                  </span>
                )}
                {/* UniFi hover label */}
                <span className="pointer-events-none absolute left-12 z-50 hidden whitespace-nowrap rounded-md border border-line bg-surface px-2 py-1 text-[11px] font-medium text-ink shadow-lg group-hover:block">
                  {item.label}
                </span>
              </Link>
            )
          })}
        </nav>

        <div className="flex flex-col items-center gap-1 border-t border-line pt-2">
          {bottomNav.map((item) => {
            const Icon = item.icon
            const active = isPathActive(pathname, item.path)
            return (
              <Link
                key={item.id}
                href={item.path}
                onMouseEnter={item.preload}
                title={item.label}
                aria-label={item.label}
                className={`group relative flex h-10 w-10 items-center justify-center rounded-lg transition ${
                  active
                    ? 'bg-accent-soft text-accent'
                    : 'text-ink-muted hover:bg-surface-hover hover:text-ink'
                }`}
              >
                {active && (
                  <span className="absolute -left-[8px] top-2 bottom-2 w-[3px] rounded-r-full bg-accent" />
                )}
                <Icon className="h-[18px] w-[18px]" />
                <span className="pointer-events-none absolute left-12 z-50 hidden whitespace-nowrap rounded-md border border-line bg-surface px-2 py-1 text-[11px] font-medium text-ink shadow-lg group-hover:block">
                  {item.label}
                </span>
              </Link>
            )
          })}
          <button
            type="button"
            onClick={handleLogout}
            title={`Sign out (${auth?.principal?.subject || 'admin'})`}
            className="flex h-9 w-9 items-center justify-center rounded-lg text-ink-muted transition hover:bg-surface-hover hover:text-danger cursor-pointer"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/50 backdrop-blur-[1px]"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col border-r border-line bg-rail">
            <div className="flex h-13 items-center justify-between border-b border-line px-4">
              <div className="flex items-center gap-2">
                <div className="flex h-7 w-7 items-center justify-center rounded-md bg-accent text-white">
                  <Shield className="h-4 w-4" />
                </div>
                <span className="text-sm font-semibold text-ink">Shepherd</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-md p-1 text-ink-muted hover:bg-surface-hover"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="flex-1 space-y-0.5 overflow-y-auto p-2">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon
                const active = isPathActive(pathname, item.path)
                const badge = badgeFor(item.id)
                return (
                  <Link
                    key={item.id}
                    href={item.path}
                    onClick={() => setMobileMenuOpen(false)}
                    className={`flex items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition ${
                      active
                        ? 'bg-accent-soft text-accent'
                        : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="h-4 w-4" />
                      {item.label}
                    </span>
                    {badge && (
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold text-white ${badge.color}`}
                      >
                        {badge.count}
                      </span>
                    )}
                  </Link>
                )
              })}
            </nav>
            <div className="border-t border-line p-3 flex items-center justify-between text-xs">
              <span className="truncate font-medium text-ink-secondary">
                {auth?.principal?.subject || 'admin'} ({auth?.principal?.role || 'admin'})
              </span>
              <button
                type="button"
                onClick={handleLogout}
                className="rounded-md p-1.5 text-ink-muted hover:text-danger"
                title="Sign Out"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-h-screen flex-col lg:pl-14">
        <header className="sticky top-0 z-20 flex h-13 items-center justify-between gap-3 border-b border-line bg-surface/90 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open menu"
              className="rounded-md p-1.5 text-ink-muted hover:bg-surface-hover lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 min-w-0">
              <span className="hidden text-xs font-medium text-ink-muted sm:inline">Shepherd</span>
              <span className="hidden text-ink-muted/50 sm:inline">/</span>
              <h1 className="truncate text-[14px] font-semibold tracking-tight text-ink">
                {currentNav.label}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* UniFi Spotlight Search */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="hidden items-center gap-2 rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink-muted transition hover:border-line-strong hover:text-ink md:inline-flex cursor-pointer"
            >
              <Search className="h-3.5 w-3.5" />
              <span>Search devices & views...</span>
              <kbd className="rounded border border-line bg-surface px-1 py-0.2 font-mono text-[10px]">
                ⌘K
              </kbd>
            </button>

            {/* WAN Status Indicator */}
            {overviewQuery.data && (
              <div className="hidden items-center gap-1.5 rounded-full border border-line bg-canvas px-2.5 py-1 text-[11px] tabular-nums xl:inline-flex">
                <span className={`h-1.5 w-1.5 rounded-full ${wanUp ? 'bg-ok' : 'bg-danger'}`} />
                <span className="font-medium text-ink-secondary">{wanUp ? 'WAN Up' : 'WAN Down'}</span>
                {typeof wanLatency === 'number' && wanLatency > 0 && (
                  <span className="font-mono text-ink-muted">{wanLatency.toFixed(1)} ms</span>
                )}
              </div>
            )}

            {/* Live WebSocket Pill */}
            <div
              className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium sm:inline-flex ${
                wsConnected
                  ? 'border-emerald-500/25 bg-emerald-500/10 text-ok'
                  : 'border-amber-500/25 bg-amber-500/10 text-warn'
              }`}
            >
              <Radio className="h-3 w-3" />
              <span>{wsConnected ? 'Live' : 'Syncing'}</span>
            </div>

            <Link
              href="/alerts"
              className="relative rounded-md p-1.5 text-ink-muted transition hover:bg-surface-hover hover:text-ink"
              title="Activity & Alerts"
            >
              <Bell className="h-4 w-4" />
              {unackedCount > 0 && (
                <span className="absolute right-0.5 top-0.5 flex h-3.5 min-w-3.5 items-center justify-center rounded-full bg-danger px-1 text-[9px] font-bold text-white">
                  {unackedCount > 9 ? '9+' : unackedCount}
                </span>
              )}
            </Link>

            <button
              type="button"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              className="rounded-md p-1.5 text-ink-muted transition hover:bg-surface-hover hover:text-ink cursor-pointer"
              title={theme === 'dark' ? 'Switch to UniFi Light' : 'Switch to UniFi Dark'}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6">
          <div className="mx-auto max-w-[1440px]">
            <Suspense fallback={<ViewFallback />}>
              <Switch>
                <Route path="/" component={OverviewRoute.Component} />
                <Route path="/topology" component={TopologyRoute.Component} />
                <Route path="/clients" component={ClientsRoute.Component} />
                <Route path="/clients/:id" component={ClientsRoute.Component} />
                <Route path="/dns" component={DNSRoute.Component} />
                <Route path="/dns/:tab" component={DNSRoute.Component} />
                <Route path="/networks" component={NetworksRoute.Component} />
                <Route path="/networks/:tab" component={NetworksRoute.Component} />
                <Route path="/alerts" component={AlertsRoute.Component} />
                <Route path="/alerts/:tab" component={AlertsRoute.Component} />
                <Route path="/review" component={ProposalsRoute.Component} />
                <Route path="/review/:tab" component={ProposalsRoute.Component} />
                <Route path="/system" component={SystemRoute.Component} />
                <Route path="/system/:tab" component={SystemRoute.Component} />
                <Route>{() => <OverviewRoute.Component />}</Route>
              </Switch>
            </Suspense>
          </div>
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} items={commandItems} />
    </div>
  )
}
