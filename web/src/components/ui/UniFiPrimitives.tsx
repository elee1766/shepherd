import { useFocusTrap } from '@mantine/hooks'
import { AlertTriangle, Search, X } from 'lucide-react'
import React, { useEffect, useMemo, useRef, useState } from 'react'

const escapeOverlayStack: Array<{ id: symbol; onClose: () => void }> = []

function handleEscapeOverlayKeyDown(e: KeyboardEvent) {
  if (e.key !== 'Escape' || escapeOverlayStack.length === 0) return
  const top = escapeOverlayStack[escapeOverlayStack.length - 1]
  e.preventDefault()
  top.onClose()
}

function useEscapeOverlay(open: boolean, onClose: () => void) {
  const onCloseRef = useRef(onClose)
  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  useEffect(() => {
    if (!open) return
    const entry = {
      id: Symbol('escape-overlay'),
      onClose: () => onCloseRef.current(),
    }
    const wasEmpty = escapeOverlayStack.length === 0
    escapeOverlayStack.push(entry)
    if (wasEmpty) {
      window.addEventListener('keydown', handleEscapeOverlayKeyDown)
    }
    return () => {
      const idx = escapeOverlayStack.findIndex((item) => item.id === entry.id)
      if (idx !== -1) {
        escapeOverlayStack.splice(idx, 1)
      }
      if (escapeOverlayStack.length === 0) {
        window.removeEventListener('keydown', handleEscapeOverlayKeyDown)
      }
    }
  }, [open])
}

export function Panel({
  title,
  subtitle,
  action,
  className = '',
  bodyClassName = 'p-4',
  children,
}: {
  title?: React.ReactNode
  subtitle?: React.ReactNode
  action?: React.ReactNode
  className?: string
  bodyClassName?: string
  children: React.ReactNode
}) {
  return (
    <section className={`card overflow-hidden ${className}`}>
      {(title || action) && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0">
            {title && <h2 className="truncate text-[13px] font-semibold text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 truncate text-[11px] text-ink-muted">{subtitle}</p>}
          </div>
          {action && <div className="flex shrink-0 items-center gap-2">{action}</div>}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  )
}

export function MetricTile({
  label,
  value,
  subtext,
  icon,
  tone = 'neutral',
  onClick,
}: {
  label: string
  value: React.ReactNode
  subtext?: React.ReactNode
  icon?: React.ReactNode
  tone?: 'neutral' | 'accent' | 'ok' | 'warn' | 'danger'
  onClick?: () => void
}) {
  const toneDot: Record<string, string> = {
    neutral: 'bg-ink-muted',
    accent: 'bg-accent',
    ok: 'bg-ok',
    warn: 'bg-warn',
    danger: 'bg-danger',
  }
  const interactive = onClick
    ? 'cursor-pointer transition hover:border-line-strong hover:bg-surface-hover'
    : ''
  return (
    <div onClick={onClick} className={`card px-4 py-3.5 ${interactive}`}>
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
          <span className={`h-1.5 w-1.5 rounded-full ${toneDot[tone]}`} />
          {label}
        </span>
        {icon && <span className="text-ink-muted">{icon}</span>}
      </div>
      <div className="mt-1.5 text-xl font-semibold tracking-tight text-ink tabular-nums">{value}</div>
      {subtext && (
        <div className="mt-0.5 truncate text-[11px] text-ink-secondary tabular-nums">{subtext}</div>
      )}
    </div>
  )
}

export function StatusPill({
  tone = 'neutral',
  dot = false,
  children,
}: {
  tone?: 'neutral' | 'accent' | 'ok' | 'warn' | 'danger'
  dot?: boolean
  children: React.ReactNode
}) {
  const styles: Record<string, string> = {
    neutral: 'bg-surface-subtle text-ink-secondary border-line',
    accent: 'bg-accent-soft text-accent border-accent/25',
    ok: 'bg-emerald-500/10 text-ok border-emerald-500/25',
    warn: 'bg-amber-500/10 text-warn border-amber-500/25',
    danger: 'bg-red-500/10 text-danger border-red-500/25',
  }
  const dotColor: Record<string, string> = {
    neutral: 'bg-ink-muted',
    accent: 'bg-accent',
    ok: 'bg-ok',
    warn: 'bg-warn',
    danger: 'bg-danger',
  }
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium leading-4 ${styles[tone]}`}
    >
      {dot && <span className={`h-1.5 w-1.5 rounded-full ${dotColor[tone]}`} />}
      {children}
    </span>
  )
}

export function SegmentedTabs<T extends string>({
  tabs,
  value,
  onChange,
  rightSlot,
}: {
  tabs: { id: T; label: string; count?: number; icon?: React.ReactNode }[]
  value: T
  onChange: (next: T) => void
  rightSlot?: React.ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line">
      <div className="flex items-center gap-1 overflow-x-auto">
        {tabs.map((tab) => {
          const active = tab.id === value
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => onChange(tab.id)}
              className={`relative inline-flex items-center gap-1.5 whitespace-nowrap px-3 py-2.5 text-[13px] font-medium transition cursor-pointer ${
                active ? 'text-accent' : 'text-ink-secondary hover:text-ink'
              }`}
            >
              {tab.icon}
              <span>{tab.label}</span>
              {typeof tab.count === 'number' && (
                <span
                  className={`rounded-full px-1.5 py-0.2 text-[10px] font-semibold tabular-nums ${
                    active ? 'bg-accent-soft text-accent' : 'bg-surface-subtle text-ink-muted'
                  }`}
                >
                  {tab.count}
                </span>
              )}
              {active && <span className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-accent" />}
            </button>
          )
        })}
      </div>
      {rightSlot && <div className="pb-1.5">{rightSlot}</div>}
    </div>
  )
}

/**
 * Signature UniFi right-hand slide-over Inspector Drawer.
 * Keeps underlying tables or topology canvas visible while inspecting/editing.
 */
export function InspectorDrawer({
  open,
  onClose,
  title,
  subtitle,
  badge,
  error,
  widthClass = 'max-w-[460px]',
  footer,
  children,
}: {
  open: boolean
  onClose: () => void
  title: React.ReactNode
  subtitle?: React.ReactNode
  badge?: React.ReactNode
  error?: string | null
  widthClass?: string
  footer?: React.ReactNode
  children: React.ReactNode
}) {
  const trapRef = useFocusTrap(open)
  useEscapeOverlay(open, onClose)

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-black/35 backdrop-blur-[1px]" onClick={onClose} />
      <aside
        ref={trapRef}
        role="dialog"
        aria-modal="true"
        className={`relative z-10 flex h-full w-full ${widthClass} flex-col border-l border-line bg-surface shadow-2xl`}
      >
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 className="truncate text-[15px] font-semibold text-ink">{title}</h2>
              {badge}
            </div>
            {subtitle && <p className="mt-0.5 truncate text-xs text-ink-muted font-mono">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="rounded-md p-1.5 text-ink-muted transition hover:bg-surface-subtle hover:text-ink cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="flex-1 overflow-y-auto px-5 py-4">
          {error && (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2 rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-xs text-danger"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span className="min-w-0 break-words">{error}</span>
            </div>
          )}
          {children}
        </div>
        {footer && <footer className="border-t border-line bg-surface-subtle/50 px-5 py-3">{footer}</footer>}
      </aside>
    </div>
  )
}

export function ModalDialog({
  open,
  onClose,
  title,
  subtitle,
  error,
  maxWidth = 'max-w-lg',
  children,
}: {
  open: boolean
  onClose: () => void
  title: React.ReactNode
  subtitle?: React.ReactNode
  error?: string | null
  maxWidth?: string
  children: React.ReactNode
}) {
  const trapRef = useFocusTrap(open)
  useEscapeOverlay(open, onClose)

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-black/45 backdrop-blur-[1px]" onClick={onClose} />
      <div
        ref={trapRef}
        role="dialog"
        aria-modal="true"
        className={`relative z-10 flex max-h-[90vh] w-full ${maxWidth} flex-col overflow-hidden rounded-xl border border-line bg-surface shadow-2xl`}
      >
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <h2 className="truncate text-[15px] font-semibold text-ink">{title}</h2>
            {subtitle && <p className="mt-0.5 text-xs text-ink-muted">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="rounded-md p-1.5 text-ink-muted transition hover:bg-surface-subtle hover:text-ink cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="flex-1 overflow-y-auto px-5 py-4">
          {error && (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2 rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-xs text-danger"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span className="min-w-0 break-words">{error}</span>
            </div>
          )}
          {children}
        </div>
      </div>
    </div>
  )
}

export interface CommandItem {
  id: string
  group: string
  label: string
  hint?: string
  icon?: React.ReactNode
  onSelect: () => void
}

export function CommandPalette({
  open,
  onClose,
  items,
}: {
  open: boolean
  onClose: () => void
  items: CommandItem[]
}) {
  const [query, setQuery] = useState('')
  const trapRef = useFocusTrap(open)
  useEscapeOverlay(open, onClose)

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return items.slice(0, 16)
    return items
      .filter((it) => it.label.toLowerCase().includes(q) || (it.hint && it.hint.toLowerCase().includes(q)))
      .slice(0, 16)
  }, [items, query])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] p-4">
      <div className="fixed inset-0 bg-black/45 backdrop-blur-[1px]" onClick={onClose} />
      <div
        ref={trapRef}
        role="dialog"
        aria-modal="true"
        className="relative z-10 w-full max-w-lg overflow-hidden rounded-xl border border-line bg-surface shadow-2xl"
      >
        <div className="flex items-center gap-2.5 border-b border-line px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-ink-muted" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to view, device, IP, or action..."
            className="w-full bg-transparent text-sm text-ink placeholder:text-ink-muted focus:outline-none"
          />
          <kbd className="rounded border border-line bg-surface-subtle px-1.5 py-0.5 text-[10px] font-mono text-ink-muted">
            ESC
          </kbd>
        </div>
        <div className="max-h-80 overflow-y-auto p-1.5">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-ink-muted">No matching views or devices</div>
          ) : (
            filtered.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  item.onSelect()
                  setQuery('')
                  onClose()
                }}
                className="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-xs transition hover:bg-surface-hover cursor-pointer"
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <span className="text-ink-muted">{item.icon}</span>
                  <span className="truncate font-medium text-ink">{item.label}</span>
                </span>
                <span className="flex shrink-0 items-center gap-2 text-[11px] text-ink-muted">
                  {item.hint && <span className="font-mono">{item.hint}</span>}
                  <span className="rounded bg-surface-subtle px-1.5 py-0.5 text-[10px]">{item.group}</span>
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
