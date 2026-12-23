import React, { useCallback, useEffect, useRef, useState } from 'react'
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
  Router,
  Settings,
  Shield,
  Sun,
  User,
  X,
} from 'lucide-react'
import { AlertRecord, AuthStatus, DataFlag, Proposal, WSEvent, apiFetch, useShepherdWS } from './api'
import { OverviewView } from './views/OverviewView'
import { TopologyView } from './views/TopologyView'
import { ClientsView } from './views/ClientsView'
import { DNSView } from './views/DNSView'
import { NetworksView } from './views/NetworksView'
import { AlertsView } from './views/AlertsView'
import { ProposalsView } from './views/ProposalsView'
import { SystemView } from './views/SystemView'

type NavId = 'overview' | 'topology' | 'clients' | 'dns' | 'networks' | 'alerts' | 'proposals' | 'system'

const NAV_ITEMS: { id: NavId; label: string; subtitle: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', label: 'Overview', subtitle: 'WAN telemetry, throughput & live network health', icon: LayoutDashboard },
  { id: 'topology', label: 'Topology Map', subtitle: 'Interactive L2/L3 infrastructure & client graph', icon: GitFork },
  { id: 'clients', label: 'Clients & Devices', subtitle: 'Known inventory, unknown discovery & per-device policy', icon: Laptop },
  { id: 'dns', label: 'DNS', subtitle: 'Query log, adblocking, custom records & encrypted upstreams', icon: Shield },
  { id: 'networks', label: 'Networks & DHCP', subtitle: 'Interfaces, IPv4 pools, active leases & IPv6 RA', icon: Router },
  { id: 'alerts', label: 'Alerts & Activity', subtitle: 'Live alert feed, rules & configuration audit log', icon: Bell },
  { id: 'proposals', label: 'Review Queue', subtitle: 'Agent proposals, data quality flags & reconciler policy', icon: GitPullRequest },
  { id: 'system', label: 'System & Settings', subtitle: 'Declarative YAML, revisions, access control & host health', icon: Settings },
]

export default function App() {
  const [auth, setAuth] = useState<AuthStatus | null>(null)
  const [authLoading, setAuthLoading] = useState(true)
  const [authError, setAuthError] = useState<string | null>(null)

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [submittingAuth, setSubmittingAuth] = useState(false)

  const [activeNav, setActiveNav] = useState<NavId>('overview')
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [unackedCount, setUnackedCount] = useState(0)
  const [reviewQueueCount, setReviewQueueCount] = useState(0)
  const [refreshTick, setRefreshTick] = useState(0)
  const [lastEvent, setLastEvent] = useState<WSEvent | null>(null)

  const [darkMode, setDarkMode] = useState<boolean>(() => {
    const saved = window.localStorage.getItem('shepherd_theme')
    if (saved === 'light') return false
    return true
  })

  useEffect(() => {
    const root = document.documentElement
    if (darkMode) {
      root.classList.add('dark')
      document.body.classList.remove('bg-slate-50', 'text-slate-900')
      document.body.classList.add('bg-slate-950', 'text-slate-100')
    } else {
      root.classList.remove('dark')
      document.body.classList.remove('bg-slate-950', 'text-slate-100')
      document.body.classList.add('bg-slate-50', 'text-slate-900')
    }
    window.localStorage.setItem('shepherd_theme', darkMode ? 'dark' : 'light')
  }, [darkMode])

  const checkAuth = useCallback(async () => {
    try {
      const status = await apiFetch<AuthStatus>('/api/v1/auth/status')
      setAuth(status)
      setAuthError(null)
    } catch (e: any) {
      setAuthError(e?.message || 'Unable to reach Shepherd API')
    } finally {
      setAuthLoading(false)
    }
  }, [])

  useEffect(() => {
    checkAuth()
  }, [checkAuth])

  const fetchUnackedCount = useCallback(async () => {
    if (!auth?.authenticated) return
    try {
      const list = await apiFetch<AlertRecord[]>('/api/v1/alerts?unacked=true&limit=200')
      setUnackedCount(Array.isArray(list) ? list.length : 0)
    } catch {
      // ignore transient errors
    }
  }, [auth?.authenticated])

  const fetchReviewQueueCount = useCallback(async () => {
    if (!auth?.authenticated) return
    try {
      const [propRes, flagRes] = await Promise.allSettled([
        apiFetch<Proposal[]>('/api/v1/proposals?status=active'),
        apiFetch<DataFlag[]>('/api/v1/flags?status=active'),
      ])
      const propCount = propRes.status === 'fulfilled' && Array.isArray(propRes.value) ? propRes.value.length : 0
      const flagCount = flagRes.status === 'fulfilled' && Array.isArray(flagRes.value) ? flagRes.value.length : 0
      setReviewQueueCount(propCount + flagCount)
    } catch {
      // ignore transient errors
    }
  }, [auth?.authenticated])

  useEffect(() => {
    fetchUnackedCount()
    fetchReviewQueueCount()
  }, [fetchUnackedCount, fetchReviewQueueCount])

  // Debounced refresh signal from live WebSocket events
  const throttleTimer = useRef<number | null>(null)
  const handleWSEvent = useCallback(
    (ev: WSEvent) => {
      setLastEvent(ev)
      if (ev.type === 'alert.triggered' || ev.type === 'alert.resolved') {
        fetchUnackedCount()
      }
      if (ev.type.startsWith('proposal.') || ev.type.startsWith('flag.')) {
        fetchReviewQueueCount()
      }
      // Stream dns.query directly via lastEvent without triggering full table refetches
      if (ev.type === 'dns.query') {
        return
      }
      if (throttleTimer.current === null) {
        throttleTimer.current = window.setTimeout(() => {
          throttleTimer.current = null
          setRefreshTick((t) => t + 1)
        }, 800)
      }
    },
    [fetchUnackedCount, fetchReviewQueueCount],
  )

  useEffect(() => {
    return () => {
      if (throttleTimer.current !== null) window.clearTimeout(throttleTimer.current)
    }
  }, [])

  const wsConnected = useShepherdWS(Boolean(auth?.authenticated), handleWSEvent)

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
      await apiFetch('/api/v1/auth/setup', {
        method: 'POST',
        body: JSON.stringify({ username: username.trim(), password }),
      })
      setPassword('')
      setConfirmPassword('')
      await checkAuth()
    } catch (e: any) {
      setAuthError(e?.message || 'Setup failed')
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
      await apiFetch('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: username.trim(), password }),
      })
      setPassword('')
      await checkAuth()
    } catch (e: any) {
      setAuthError(e?.message || 'Invalid credentials')
    } finally {
      setSubmittingAuth(false)
    }
  }

  const handleLogout = async () => {
    try {
      await apiFetch('/api/v1/auth/logout', { method: 'POST' })
    } finally {
      setAuth({ needs_setup: false, authenticated: false })
      setUnackedCount(0)
      setReviewQueueCount(0)
    }
  }

  // Loading Splash
  if (authLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 dark:bg-slate-950">
        <div className="flex flex-col items-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-blue-600/20 text-blue-500 ring-1 ring-blue-500/30">
            <Shield className="h-6 w-6 animate-pulse" />
          </div>
          <span className="text-sm font-medium text-slate-500 dark:text-slate-400">Connecting to Shepherd...</span>
        </div>
      </div>
    )
  }

  // First-Run Setup or Sign In
  if (!auth?.authenticated) {
    const isSetup = Boolean(auth?.needs_setup)
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 p-4 dark:bg-slate-950">
        <div className="card w-full max-w-md p-7">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-blue-600 text-white shadow-lg shadow-blue-600/30">
                <Shield className="h-6 w-6" />
              </div>
              <div>
                <h1 className="text-lg font-bold tracking-tight text-slate-900 dark:text-white">Shepherd</h1>
                <p className="text-xs text-slate-500 dark:text-slate-400">Network Control Plane</p>
              </div>
            </div>
            <button
              onClick={() => setDarkMode((d) => !d)}
              className="rounded-lg p-2 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              title="Toggle theme"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>

          <div className="mt-6">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              {isSetup ? 'First-Run Admin Setup' : 'Sign in to Control Plane'}
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {isSetup
                ? 'Create the initial administrator account to secure your Shepherd instance.'
                : 'Authenticate with your Shepherd administrator or read-only account.'}
            </p>
          </div>

          {authError && (
            <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-400">
              {authError}
            </div>
          )}

          <form onSubmit={isSetup ? handleSetup : handleLogin} className="mt-5 space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Username</label>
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
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">Password</label>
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
                <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">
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

            <button type="submit" disabled={submittingAuth} className="btn-primary mt-2 w-full py-2.5">
              {submittingAuth
                ? isSetup
                  ? 'Creating Admin...'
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

  const currentNavMeta = NAV_ITEMS.find((n) => n.id === activeNav) || NAV_ITEMS[0]

  const navigateTo = (tab: string) => {
    if (NAV_ITEMS.some((i) => i.id === tab)) {
      setActiveNav(tab as NavId)
      setMobileMenuOpen(false)
    }
  }

  const SidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex h-16 items-center justify-between border-b border-slate-200 px-4 dark:border-slate-800/80">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-blue-600 text-white shadow-md shadow-blue-600/25">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-white">Shepherd</div>
            <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Control Plane
            </div>
          </div>
        </div>
        <button
          onClick={() => setMobileMenuOpen(false)}
          className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 lg:hidden dark:hover:bg-slate-800"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto p-3">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon
          const active = activeNav === item.id
          return (
            <button
              key={item.id}
              onClick={() => navigateTo(item.id)}
              className={`flex w-full items-center justify-between rounded-xl px-3 py-2.5 text-sm font-medium transition ${
                active
                  ? 'bg-blue-600 text-white shadow-sm shadow-blue-600/25'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100'
              }`}
            >
              <span className="flex items-center gap-3">
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </span>
              {item.id === 'alerts' && unackedCount > 0 && (
                <span
                  className={`rounded-full px-2 py-0.5 text-[11px] font-bold ${
                    active ? 'bg-white/20 text-white' : 'bg-rose-500 text-white'
                  }`}
                >
                  {unackedCount > 99 ? '99+' : unackedCount}
                </span>
              )}
              {item.id === 'proposals' && reviewQueueCount > 0 && (
                <span
                  className={`rounded-full px-2 py-0.5 text-[11px] font-bold ${
                    active ? 'bg-white/20 text-white' : 'bg-amber-500 text-white'
                  }`}
                >
                  {reviewQueueCount > 99 ? '99+' : reviewQueueCount}
                </span>
              )}
            </button>
          )
        })}
      </nav>

      {/* Bottom Live Status & User Card */}
      <div className="border-t border-slate-200 p-3 dark:border-slate-800/80 space-y-2.5">
        <div className="flex items-center justify-between rounded-lg bg-slate-100 px-3 py-2 text-xs dark:bg-slate-900">
          <span className="inline-flex items-center gap-2 font-medium text-slate-600 dark:text-slate-300">
            <Radio className={`h-3.5 w-3.5 ${wsConnected ? 'text-emerald-500' : 'text-amber-500'}`} />
            Telemetry Stream
          </span>
          <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold">
            <span
              className={`h-2 w-2 rounded-full ${wsConnected ? 'bg-emerald-500 animate-pulse' : 'bg-amber-500'}`}
            />
            <span className={wsConnected ? 'text-emerald-500' : 'text-amber-500'}>
              {wsConnected ? 'Live' : 'Reconnecting'}
            </span>
          </span>
        </div>

        <div className="flex items-center justify-between gap-2 px-1">
          <div className="flex items-center gap-2 min-w-0">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-200">
              <User className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                {auth.principal?.subject || 'admin'}
              </div>
              <div className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                {auth.principal?.role || 'admin'}
              </div>
            </div>
          </div>
          <button
            onClick={handleLogout}
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-rose-500 dark:hover:bg-slate-800"
            title="Sign Out"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 border-r border-slate-200 bg-white lg:block dark:border-slate-800/80 dark:bg-slate-950">
        {SidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="fixed inset-0 bg-slate-950/70 backdrop-blur-sm" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative z-10 w-64 border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-950">
            {SidebarContent}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-h-screen flex-col lg:pl-64">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white/85 px-4 backdrop-blur lg:px-6 dark:border-slate-800/80 dark:bg-slate-950/85">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg p-2 text-slate-500 hover:bg-slate-100 lg:hidden dark:text-slate-400 dark:hover:bg-slate-800"
              aria-label="Open menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="min-w-0">
              <h1 className="truncate text-base font-bold tracking-tight text-slate-900 dark:text-white">
                {currentNavMeta.label}
              </h1>
              <p className="hidden truncate text-xs text-slate-500 sm:block dark:text-slate-400">
                {currentNavMeta.subtitle}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Live WS Pill */}
            <div
              className={`hidden sm:inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                wsConnected
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-500'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-500'
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${wsConnected ? 'bg-emerald-500' : 'bg-amber-500'}`} />
              {wsConnected ? 'WS Live' : 'Offline'}
            </div>

            {/* Alerts Shortcut */}
            <button
              onClick={() => navigateTo('alerts')}
              className="relative rounded-lg p-2 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
              title="Alerts & Activity"
            >
              <Bell className="h-4 w-4" />
              {unackedCount > 0 && (
                <span className="absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-rose-500 px-1 text-[9px] font-bold text-white">
                  {unackedCount > 9 ? '9+' : unackedCount}
                </span>
              )}
            </button>

            {/* Dark/Light Theme Toggle */}
            <button
              onClick={() => setDarkMode((d) => !d)}
              className="rounded-lg p-2 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
              title={darkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6">
          <div className="mx-auto max-w-7xl">
            {activeNav === 'overview' && (
              <OverviewView
                refreshTick={refreshTick}
                onNavigate={navigateTo}
                onAlertsChanged={fetchUnackedCount}
              />
            )}
            {activeNav === 'topology' && <TopologyView refreshTick={refreshTick} />}
            {activeNav === 'clients' && (
              <ClientsView refreshTick={refreshTick} onFlagsChanged={fetchReviewQueueCount} />
            )}
            {activeNav === 'dns' && <DNSView refreshTick={refreshTick} lastEvent={lastEvent} />}
            {activeNav === 'networks' && <NetworksView refreshTick={refreshTick} />}
            {activeNav === 'alerts' && (
              <AlertsView refreshTick={refreshTick} onAlertsChanged={fetchUnackedCount} />
            )}
            {activeNav === 'proposals' && (
              <ProposalsView refreshTick={refreshTick} onQueueChanged={fetchReviewQueueCount} />
            )}
            {activeNav === 'system' && <SystemView refreshTick={refreshTick} />}
          </div>
        </main>
      </div>
    </div>
  )
}
