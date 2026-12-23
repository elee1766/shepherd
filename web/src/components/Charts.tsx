import React from 'react'

export interface ChartSeries {
  name: string
  color: string
  points: { x: number; y: number }[]
}

export function TimeSeriesChart({
  series,
  height = 180,
  formatValue = (v) => v.toFixed(1),
  emptyText = 'Waiting for telemetry samples...',
}: {
  series: ChartSeries[]
  height?: number
  formatValue?: (v: number) => string
  emptyText?: string
}) {
  const allPts = series.flatMap((s) => s.points)
  if (allPts.length < 2) {
    return (
      <div
        className="flex items-center justify-center rounded-lg border border-dashed border-slate-700/60 text-xs text-slate-400"
        style={{ height }}
      >
        {emptyText}
      </div>
    )
  }

  const width = 640
  const padL = 54
  const padR = 12
  const padT = 12
  const padB = 22
  const plotW = width - padL - padR
  const plotH = height - padT - padB

  const minX = Math.min(...allPts.map((p) => p.x))
  const maxX = Math.max(...allPts.map((p) => p.x))
  const maxY = Math.max(1, ...allPts.map((p) => p.y)) * 1.15
  const spanX = Math.max(1, maxX - minX)

  const toX = (x: number) => padL + ((x - minX) / spanX) * plotW
  const toY = (y: number) => padT + plotH - (y / maxY) * plotH

  const gridTicks = [0, 0.25, 0.5, 0.75, 1]

  return (
    <div className="w-full">
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full overflow-visible" style={{ height }}>
        <defs>
          {series.map((s, idx) => (
            <linearGradient key={s.name} id={`grad-${idx}-${s.name.replace(/\W/g, '')}`} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor={s.color} stopOpacity="0.28" />
              <stop offset="100%" stopColor={s.color} stopOpacity="0.02" />
            </linearGradient>
          ))}
        </defs>

        {gridTicks.map((t) => {
          const val = maxY * t
          const y = toY(val)
          return (
            <g key={t}>
              <line
                x1={padL}
                x2={width - padR}
                y1={y}
                y2={y}
                className="stroke-slate-200 dark:stroke-slate-800"
                strokeDasharray="3 3"
              />
              <text x={padL - 6} y={y + 3} textAnchor="end" className="fill-slate-400 text-[10px]">
                {formatValue(val)}
              </text>
            </g>
          )
        })}

        {series.map((s, idx) => {
          if (s.points.length < 2) return null
          const sorted = [...s.points].sort((a, b) => a.x - b.x)
          const linePath = sorted
            .map((p, i) => `${i === 0 ? 'M' : 'L'} ${toX(p.x).toFixed(1)} ${toY(p.y).toFixed(1)}`)
            .join(' ')
          const areaPath = `${linePath} L ${toX(sorted[sorted.length - 1].x).toFixed(1)} ${(padT + plotH).toFixed(1)} L ${toX(sorted[0].x).toFixed(1)} ${(padT + plotH).toFixed(1)} Z`
          const gradId = `grad-${idx}-${s.name.replace(/\W/g, '')}`
          return (
            <g key={s.name}>
              <path d={areaPath} fill={`url(#${gradId})`} />
              <path d={linePath} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" />
            </g>
          )
        })}

        <text x={padL} y={height - 4} className="fill-slate-400 text-[10px]">
          {new Date(minX).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
        </text>
        <text x={width - padR} y={height - 4} textAnchor="end" className="fill-slate-400 text-[10px]">
          {new Date(maxX).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
        </text>
      </svg>

      <div className="mt-1 flex flex-wrap gap-4 text-xs text-slate-500 dark:text-slate-400">
        {series.map((s) => (
          <span key={s.name} className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: s.color }} />
            {s.name}
          </span>
        ))}
      </div>
    </div>
  )
}

export function ProgressBar({ percent, colorClass = 'bg-blue-500' }: { percent: number; colorClass?: string }) {
  const clamped = Math.max(0, Math.min(100, percent))
  const barColor = clamped >= 85 ? 'bg-red-500' : clamped >= 70 ? 'bg-amber-500' : colorClass
  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
      <div className={`h-full rounded-full transition-all ${barColor}`} style={{ width: `${clamped}%` }} />
    </div>
  )
}
