import { useElementSize } from '@mantine/hooks'
import { useAtomValue } from 'jotai'
import { useEffect, useMemo, useRef, useState } from 'react'
import uPlot from 'uplot'
import { themeAtom } from '../state/atoms'

export interface ChartSeries {
  name: string
  color: string
  points: { x: number; y: number }[]
}

function hexToRgba(hex: string, alpha: number): string {
  const clean = hex.replace('#', '')
  if (clean.length !== 6) return hex
  const r = parseInt(clean.slice(0, 2), 16)
  const g = parseInt(clean.slice(2, 4), 16)
  const b = parseInt(clean.slice(4, 6), 16)
  return `rgba(${r}, ${g}, ${b}, ${alpha})`
}

/**
 * High-performance Canvas 2D time-series chart powered by uPlot.
 * Features UniFi-style hairline grid, gradient fills, hover crosshair tooltip, and drag-to-zoom.
 */
export function TimeSeriesChart({
  series,
  height = 200,
  formatValue = (v) => v.toFixed(1),
  emptyText = 'Waiting for telemetry samples...',
}: {
  series: ChartSeries[]
  height?: number
  formatValue?: (v: number) => string
  emptyText?: string
}) {
  const theme = useAtomValue(themeAtom)
  const { ref: sizeRef, width } = useElementSize<HTMLDivElement>()
  const hostRef = useRef<HTMLDivElement | null>(null)
  const plotRef = useRef<uPlot | null>(null)
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  // Merge all series timestamps onto a single aligned uPlot column array (seconds epoch).
  const aligned = useMemo(() => {
    const tsSet = new Set<number>()
    for (const s of series) {
      for (const p of s.points) {
        tsSet.add(Math.round(p.x / 1000))
      }
    }
    const xs = Array.from(tsSet).sort((a, b) => a - b)
    if (xs.length < 2) return null

    const ys: (number | null)[][] = series.map((s) => {
      const map = new Map<number, number>()
      for (const p of s.points) {
        map.set(Math.round(p.x / 1000), p.y)
      }
      return xs.map((x) => map.get(x) ?? null)
    })
    return { xs, ys }
  }, [series])

  useEffect(() => {
    const host = hostRef.current
    if (!host || !aligned || width < 40) return

    plotRef.current?.destroy()
    host.innerHTML = ''

    const isDark = theme === 'dark'
    const axisStroke = isDark ? '#727a86' : '#6c7582'
    const gridStroke = isDark ? 'rgba(255,255,255,0.06)' : 'rgba(15,23,42,0.06)'

    const uSeries: uPlot.Series[] = [
      {},
      ...series.map((s) => ({
        label: s.name,
        stroke: s.color,
        width: 1.75,
        spanGaps: true,
        points: { show: false },
        fill: (u: uPlot) => {
          const h = u.bbox.height / devicePixelRatio
          if (!Number.isFinite(h) || h <= 0) return hexToRgba(s.color, 0.12)
          const grad = u.ctx.createLinearGradient(0, 0, 0, Math.max(1, h))
          grad.addColorStop(0, hexToRgba(s.color, isDark ? 0.24 : 0.18))
          grad.addColorStop(1, hexToRgba(s.color, 0.01))
          return grad
        },
      })),
    ]

    const opts: uPlot.Options = {
      width: Math.max(200, Math.floor(width)),
      height,
      padding: [10, 10, 0, 0],
      cursor: {
        drag: { x: true, y: false },
        points: {
          size: 7,
          width: 2,
        },
      },
      legend: { show: false },
      scales: {
        x: { time: true },
        y: {
          auto: true,
          range: (_u, _min, max) => [0, Math.max(1, max * 1.15)],
        },
      },
      axes: [
        {
          stroke: axisStroke,
          grid: { show: false },
          ticks: { show: false },
          font: '11px Inter, system-ui, sans-serif',
          size: 26,
        },
        {
          stroke: axisStroke,
          grid: { stroke: gridStroke, width: 1 },
          ticks: { show: false },
          font: '11px Inter, system-ui, sans-serif',
          size: 56,
          values: (_u, splits) => splits.map((v) => (v == null ? '' : formatValue(v))),
        },
      ],
      series: uSeries,
      hooks: {
        setCursor: [
          (u) => {
            const idx = u.cursor.idx
            setHoverIdx(typeof idx === 'number' ? idx : null)
          },
        ],
      },
    }

    const data: uPlot.AlignedData = [aligned.xs, ...aligned.ys]
    const plot = new uPlot(opts, data, host)
    plotRef.current = plot

    return () => {
      plot.destroy()
      plotRef.current = null
    }
  }, [aligned, series, width, height, theme, formatValue])

  const activeIdx =
    hoverIdx !== null && aligned && hoverIdx < aligned.xs.length
      ? hoverIdx
      : aligned
        ? aligned.xs.length - 1
        : null
  const activeTime =
    activeIdx !== null && aligned
      ? new Date(aligned.xs[activeIdx] * 1000).toLocaleTimeString([], {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        })
      : null

  return (
    <div ref={sizeRef} className="w-full">
      {!aligned ? (
        <div
          className="flex items-center justify-center rounded-lg border border-dashed border-line text-xs text-ink-muted"
          style={{ height }}
        >
          {emptyText}
        </div>
      ) : (
        <>
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] tabular-nums">
            <div className="flex flex-wrap items-center gap-4">
              {series.map((s, idx) => {
                const rawVal = activeIdx !== null ? aligned.ys[idx]?.[activeIdx] : null
                return (
                  <span key={s.name} className="inline-flex items-center gap-1.5 text-ink-secondary">
                    <span className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} />
                    <span>{s.name}</span>
                    {rawVal != null && (
                      <strong className="font-semibold text-ink">{formatValue(rawVal)}</strong>
                    )}
                  </span>
                )
              })}
            </div>
            {activeTime && <span className="font-mono text-[10px] text-ink-muted">{activeTime}</span>}
          </div>
          <div ref={hostRef} className="w-full overflow-hidden" />
        </>
      )}
    </div>
  )
}

/**
 * UniFi-inspired segmented ISP / WAN uptime bar strip.
 */
export function ISPUptimeBar({
  samples,
  segments = 48,
}: {
  samples: { x: number; latencyMs: number; up?: boolean }[]
  segments?: number
}) {
  const buckets = useMemo(() => {
    if (samples.length === 0) {
      return Array.from({ length: segments }, () => ({ state: 'idle' as const, label: 'No sample' }))
    }
    const sorted = [...samples].sort((a, b) => a.x - b.x)
    const minX = sorted[0].x
    const maxX = sorted[sorted.length - 1].x
    const span = Math.max(1, maxX - minX)
    return Array.from({ length: segments }, (_, i) => {
      const start = minX + (span * i) / segments
      const end = minX + (span * (i + 1)) / segments
      const inBucket = sorted.filter((p) => p.x >= start && (i === segments - 1 ? p.x <= end : p.x < end))
      if (inBucket.length === 0) {
        return {
          state: 'ok' as const,
          label: `${new Date(start).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} · Online`,
        }
      }
      const avgLat = inBucket.reduce((acc, p) => acc + p.latencyMs, 0) / inBucket.length
      const hasDown = inBucket.some((p) => p.up === false || p.latencyMs < 0)
      const state = hasDown ? ('down' as const) : avgLat >= 100 ? ('warn' as const) : ('ok' as const)
      const ts = new Date(start).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      return {
        state,
        label: hasDown ? `${ts} · Outage` : `${ts} · ${avgLat.toFixed(1)} ms`,
      }
    })
  }, [samples, segments])

  return (
    <div className="flex h-3.5 w-full items-stretch gap-[2px]" role="img" aria-label="WAN uptime timeline">
      {buckets.map((b, idx) => (
        <div
          key={idx}
          title={b.label}
          className={`flex-1 rounded-[2px] transition-opacity hover:opacity-80 ${
            b.state === 'ok'
              ? 'bg-emerald-500/85'
              : b.state === 'warn'
                ? 'bg-amber-500/85'
                : b.state === 'down'
                  ? 'bg-red-500/90'
                  : 'bg-surface-subtle'
          }`}
        />
      ))}
    </div>
  )
}

export function ProgressBar({ percent, colorClass = 'bg-accent' }: { percent: number; colorClass?: string }) {
  const clamped = Math.max(0, Math.min(100, percent))
  const barColor = clamped >= 85 ? 'bg-danger' : clamped >= 70 ? 'bg-warn' : colorClass
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-subtle">
      <div className={`h-full rounded-full transition-all ${barColor}`} style={{ width: `${clamped}%` }} />
    </div>
  )
}
