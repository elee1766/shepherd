import { atom } from 'jotai'
import { atomWithStorage } from 'jotai/utils'
import type { DNSQueryEntry, WSEvent } from '../api'

export type ThemeMode = 'dark' | 'light'

export const themeAtom = atomWithStorage<ThemeMode>('shepherd_theme', 'dark')
export const wsConnectedAtom = atom<boolean>(false)
export const lastWSEventAtom = atom<WSEvent | null>(null)
export const commandPaletteOpenAtom = atom<boolean>(false)

/** Live DNS query ring buffer updated directly from WebSocket without forcing full refetches. */
export const liveDNSStreamAtom = atom<DNSQueryEntry[]>([])
