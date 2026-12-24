import { atom, getDefaultStore, useAtomValue } from 'jotai'
import { lazy, useCallback, type ComponentType } from 'react'
import type { BaseLocationHook, BaseSearchHook, NavigateOptions, Path } from 'wouter'

export interface LocationSnapshot {
  pathname: string
  search: string
}

function readWindowLocation(): LocationSnapshot {
  if (typeof window === 'undefined') {
    return { pathname: '/', search: '' }
  }
  return {
    pathname: window.location.pathname || '/',
    search: window.location.search.replace(/^\?/, ''),
  }
}

const baseLocationAtom = atom<LocationSnapshot>(readWindowLocation())

baseLocationAtom.onMount = (setAtom) => {
  if (typeof window === 'undefined') return
  const onPopState = () => setAtom(readWindowLocation())
  window.addEventListener('popstate', onPopState)
  return () => window.removeEventListener('popstate', onPopState)
}

function splitTarget(to: string): LocationSnapshot {
  const qIdx = to.indexOf('?')
  if (qIdx === -1) {
    return { pathname: to || '/', search: '' }
  }
  return {
    pathname: to.slice(0, qIdx) || '/',
    search: to.slice(qIdx + 1),
  }
}

/**
 * Single source of truth for browser URL state inside Jotai.
 * Both Wouter routes and derived Jotai atoms read/write this atom directly.
 */
export const locationAtom = atom(
  (get) => get(baseLocationAtom),
  (_get, set, target: { to: string; replace?: boolean; state?: unknown }) => {
    const next = splitTarget(target.to)
    const fullURL = next.search ? `${next.pathname}?${next.search}` : next.pathname
    if (typeof window !== 'undefined') {
      if (target.replace) {
        window.history.replaceState(target.state ?? null, '', fullURL)
      } else {
        window.history.pushState(target.state ?? null, '', fullURL)
      }
    }
    set(baseLocationAtom, next)
  },
)

export const pathnameAtom = atom((get) => get(locationAtom).pathname)
export const searchAtom = atom((get) => get(locationAtom).search)
export const searchParamsAtom = atom((get) => new URLSearchParams(get(locationAtom).search))

export const navigateAtom = atom(null, (_get, set, to: string, options?: NavigateOptions) => {
  set(locationAtom, { to, replace: options?.replace, state: options?.state })
})

/** Imperative navigation helper usable outside React (e.g. command palette, WS handlers). */
export function navigateTo(to: string, options?: NavigateOptions): void {
  getDefaultStore().set(locationAtom, { to, replace: options?.replace, state: options?.state })
}

/** Wouter location hook backed directly by Jotai `locationAtom`. */
export const useJotaiLocation: BaseLocationHook = () => {
  const pathname = useAtomValue(pathnameAtom)
  const navigate = useCallback((to: Path, options?: NavigateOptions) => {
    navigateTo(to, options)
  }, [])
  return [pathname, navigate]
}

/** Wouter search hook backed directly by Jotai `searchAtom`. */
export const useJotaiSearch: BaseSearchHook = () => useAtomValue(searchAtom)

/**
 * Creates a code-split lazy React component paired with a `preload()` handle
 * so hovering a nav icon preloads the JS chunk before click.
 */
export function lazyRoute(loader: () => Promise<{ default: ComponentType }>): {
  Component: React.LazyExoticComponent<ComponentType>
  preload: () => void
} {
  let loaded = false
  const preload = () => {
    if (!loaded) {
      loaded = true
      void loader()
    }
  }
  const Component = lazy(loader)
  return { Component, preload }
}
