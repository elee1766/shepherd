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

function alignedDataEqual(a: uPlot.AlignedData, b: uPlot.AlignedData): boolean {
  if (a.length !== b.length) return false
  for (let s = 0; s < a.length; s++) {
    const colA = a[s]
    const colB = b[s]
    if (colA.length !== colB.length) return false
    for (let i = 0; i < colA.length; i++) {
      if (colA[i] !== colB[i]) return false
    }
  }
  return true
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
  resetKey,
}: {
  series: ChartSeries[]
  height?: number
  formatValue?: (v: number) => string
  emptyText?: string
  resetKey?: string | number
}) {
  const theme = useAtomValue(themeAtom)
  const { ref: sizeRef, width } = useElementSize<HTMLDivElement>()
  const hostRef = useRef<HTMLDivElement | null>(null)
  const plotRef = useRef<uPlot | null>(null)
  const formatValueRef = useRef(formatValue)
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  useEffect(() => {
    formatValueRef.current = formatValue
  }, [formatValue])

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

  const hasData = aligned !== null
  const seriesKey = series.map((s) => `${s.name}\u0000${s.color}`).join('\u0001')

  const latestRef = useRef({ aligned, series, width, height })
  useEffect(() => {
    latestRef.current = { aligned, series, width, height }
  }, [aligned, series, width, height])

  // Create uPlot instance only when data availability, series schema, or theme changes
  useEffect(() => {
    const host = hostRef.current
    const initial = latestRef.current
    if (!hasData || !host || !initial.aligned) return

    plotRef.current?.destroy()
    host.innerHTML = ''

    const isDark = theme === 'dark'
    const axisStroke = isDark ? '#727a86' : '#6c7582'
    const gridStroke = isDark ? 'rgba(255,255,255,0.06)' : 'rgba(15,23,42,0.06)'

    const uSeries: uPlot.Series[] = [
      {},
      ...initial.series.map((s) => ({
        label: s.name,
        stroke: s.color,
        width: 1.75,
        spanGaps: true,
        points: { show: false },
        fill: (u: uPlot) => {
          const top = u.bbox.top
          const heightPx = u.bbox.height
          if (!Number.isFinite(top) || !Number.isFinite(heightPx) || heightPx <= 0) {
            return hexToRgba(s.color, 0.12)
          }
          const grad = u.ctx.createLinearGradient(0, top, 0, top + Math.max(1, heightPx))
          grad.addColorStop(0, hexToRgba(s.color, isDark ? 0.24 : 0.18))
          grad.addColorStop(1, hexToRgba(s.color, 0.01))
          return grad
        },
      })),
    ]

    const initWidth = Math.max(200, Math.floor(initial.width || host.clientWidth || 300))
    const opts: uPlot.Options = {
      width: initWidth,
      height: initial.height,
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
          values: (_u, splits) => splits.map((v) => (v == null ? '' : formatValueRef.current(v))),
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

    const data: uPlot.AlignedData = [initial.aligned.xs, ...initial.aligned.ys]
    const plot = new uPlot(opts, data, host)
    plotRef.current = plot

    return () => {
      plot.destroy()
      plotRef.current = null
    }
  }, [hasData, seriesKey, theme])

  const prevResetKeyRef = useRef(resetKey)

  // Update uPlot data in place without recreating the chart (preserving drag-to-zoom)
  useEffect(() => {
    const resetRequested = prevResetKeyRef.current !== resetKey
    prevResetKeyRef.current = resetKey

    const plot = plotRef.current
    if (!plot || !aligned) return
    const nextData: uPlot.AlignedData = [aligned.xs, ...aligned.ys]
    if (!resetRequested && alignedDataEqual(plot.data, nextData)) return

    const prevX = plot.data[0]
    const prevMin = prevX.length > 0 ? prevX[0] : undefined
    const prevMax = prevX.length > 0 ? prevX[prevX.length - 1] : undefined
    const curMin = plot.scales.x.min
    const curMax = plot.scales.x.max
    const isZoomed =
      !resetRequested &&
      prevMin != null &&
      prevMax != null &&
      curMin != null &&
      curMax != null &&
      (curMin > prevMin + 1 || curMax < prevMax - 1) &&
      curMax >= aligned.xs[0] &&
      curMin <= aligned.xs[aligned.xs.length - 1]

    plot.setData(nextData, !isZoomed)
  }, [aligned, resetKey])

  // Resize existing uPlot instance in place
  useEffect(() => {
    const plot = plotRef.current
    if (!plot || width < 40) return
    const nextW = Math.max(200, Math.floor(width))
    if (plot.width !== nextW || plot.height !== height) {
      plot.setSize({ width: nextW, height })
    }
  }, [hasData, width, height])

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
  windowMs,
  windowEndMs,
}: {
  samples: { x: number; latencyMs?: number; up?: boolean }[]
  segments?: number
  windowMs?: number
  windowEndMs?: number
}) {
  const buckets = useMemo(() => {
    const sorted = [...samples].sort((a, b) => a.x - b.x)
    const hasWindow = typeof windowMs === 'number' && windowMs > 0
    if (sorted.length === 0 && !hasWindow) {
      return Array.from({ length: segments }, () => ({
        state: 'idle' as const,
        label: 'No sample / Offline',
      }))
    }
    const maxX = hasWindow
      ? (windowEndMs ?? (sorted.length > 0 ? sorted[sorted.length - 1].x : 0))
      : sorted[sorted.length - 1].x
    const hasTimestamps = !hasWindow || windowEndMs !== undefined || sorted.length > 0
    if (!hasTimestamps) {
      return Array.from({ length: segments }, () => ({
        state: 'idle' as const,
        label: 'No sample / Offline',
      }))
    }
    const minX = hasWindow ? maxX - windowMs : sorted[0].x
    const span = Math.max(1, maxX - minX)

    return Array.from({ length: segments }, (_, i) => {
      const start = minX + (span * i) / segments
      const end = minX + (span * (i + 1)) / segments
      const inBucket = sorted.filter((p) => p.x >= start && (i === segments - 1 ? p.x <= end : p.x < end))
      const ts = new Date(start).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      if (inBucket.length === 0) {
        return {
          state: 'idle' as const,
          label: `${ts} · No sample / Offline`,
        }
      }
      const hasDown = inBucket.some(
        (p) => p.up === false || (typeof p.latencyMs === 'number' && p.latencyMs < 0),
      )
      const latPoints = inBucket.filter((p) => typeof p.latencyMs === 'number' && p.latencyMs >= 0)
      const avgLat =
        latPoints.length > 0
          ? latPoints.reduce((acc, p) => acc + (p.latencyMs ?? 0), 0) / latPoints.length
          : null
      const state = hasDown
        ? ('down' as const)
        : avgLat !== null && avgLat >= 100
          ? ('warn' as const)
          : ('ok' as const)
      return {
        state,
        label: hasDown
          ? `${ts} · Outage`
          : avgLat !== null
            ? `${ts} · ${avgLat.toFixed(1)} ms`
            : `${ts} · Online`,
      }
    })
  }, [samples, segments, windowMs, windowEndMs])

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

export function ProgressBar({
  percent,
  colorClass = 'bg-accent',
  thresholdColors = true,
}: {
  percent: number
  colorClass?: string
  thresholdColors?: boolean
}) {
  const clamped = Math.max(0, Math.min(100, percent))
  const barColor = thresholdColors
    ? clamped >= 85
      ? 'bg-danger'
      : clamped >= 70
        ? 'bg-warn'
        : colorClass
    : colorClass
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-subtle">
      <div className={`h-full rounded-full transition-all ${barColor}`} style={{ width: `${clamped}%` }} />
    </div>
  )
}
