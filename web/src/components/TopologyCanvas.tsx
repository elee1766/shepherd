import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Globe,
  Router,
  Network,
  Wifi,
  Server,
  Laptop,
  HelpCircle,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Maximize2,
} from 'lucide-react'
import { GraphEdge, GraphNode, TopologyGraph, formatBps } from '../api'

interface PositionedNode extends GraphNode {
  x: number
  y: number
  depth: number
  compact: boolean
}

const NODE_WIDTH = 176
const NODE_HEIGHT_NORMAL = 64
const NODE_HEIGHT_COMPACT = 56

function formatSpeed(mbps?: number): string {
  if (!mbps || mbps <= 0) return ''
  if (mbps >= 1000) {
    const g = mbps / 1000
    return Number.isInteger(g) ? `${g} Gbps` : `${g.toFixed(1)} Gbps`
  }
  return `${mbps} Mbps`
}

export function TopologyCanvas({
  graph,
  search,
  selectedId,
  onSelect,
}: {
  graph: TopologyGraph
  search: string
  selectedId: string | null
  onSelect: (node: GraphNode) => void
}) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const hasAutoFittedRef = useRef(false)

  const [zoom, setZoom] = useState(1)
  const [pan, setPan] = useState({ x: 40, y: 40 })
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null)
  const dragging = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null)

  const layout = useMemo(() => {
    const nodes = graph.nodes || []
    const edges = graph.edges || []
    if (nodes.length === 0) {
      return {
        nodes: [] as PositionedNode[],
        byId: new Map<string, PositionedNode>(),
        edges,
        bounds: { minX: 0, minY: 0, maxX: 0, maxY: 0, width: 0, height: 0 },
      }
    }

    // BFS layering from internet/router roots
    const adj = new Map<string, string[]>()
    const inDeg = new Map<string, number>()
    for (const n of nodes) {
      adj.set(n.id, [])
      inDeg.set(n.id, 0)
    }
    for (const e of edges) {
      if (adj.has(e.source) && inDeg.has(e.target)) {
        adj.get(e.source)!.push(e.target)
        inDeg.set(e.target, (inDeg.get(e.target) || 0) + 1)
      }
    }

    const depth = new Map<string, number>()
    const queue: string[] = []
    for (const n of nodes) {
      if ((inDeg.get(n.id) || 0) === 0 || n.kind === 'internet') {
        depth.set(n.id, 0)
        queue.push(n.id)
      }
    }
    while (queue.length > 0) {
      const cur = queue.shift()!
      const d = depth.get(cur) || 0
      for (const nxt of adj.get(cur) || []) {
        if (!depth.has(nxt) || depth.get(nxt)! < d + 1) {
          depth.set(nxt, Math.min(d + 1, 6))
          queue.push(nxt)
        }
      }
    }
    for (const n of nodes) {
      if (!depth.has(n.id)) depth.set(n.id, 3)
    }

    const byDepth = new Map<number, GraphNode[]>()
    for (const n of nodes) {
      const d = depth.get(n.id) || 0
      const list = byDepth.get(d) || []
      list.push(n)
      byDepth.set(d, list)
    }

    const positioned: PositionedNode[] = []
    const byId = new Map<string, PositionedNode>()
    const colGap = 248

    const sortedDepths = Array.from(byDepth.keys()).sort((a, b) => a - b)

    // Compute per-column row gap (tighten when a column has > 8 nodes)
    const colRowGap = (count: number) => {
      if (count > 16) return 68
      if (count > 8) return 76
      return 94
    }

    const colHeights = sortedDepths.map((d) => {
      const len = byDepth.get(d)!.length
      return len * colRowGap(len)
    })
    const totalH = Math.max(240, ...colHeights)

    let minX = Infinity
    let minY = Infinity
    let maxX = -Infinity
    let maxY = -Infinity

    sortedDepths.forEach((d, colIdx) => {
      const list = byDepth.get(d)!.sort((a, b) => a.name.localeCompare(b.name))
      const gap = colRowGap(list.length)
      const isCompact = list.length > 8
      const cardH = isCompact ? NODE_HEIGHT_COMPACT : NODE_HEIGHT_NORMAL
      const colH = (list.length - 1) * gap + cardH
      const startY = (totalH - colH) / 2 + 40

      list.forEach((n, idx) => {
        const x = colIdx * colGap + 40
        const y = startY + idx * gap
        const pn: PositionedNode = {
          ...n,
          depth: d,
          x,
          y,
          compact: isCompact,
        }
        positioned.push(pn)
        byId.set(n.id, pn)

        if (x < minX) minX = x
        if (y < minY) minY = y
        if (x + NODE_WIDTH > maxX) maxX = x + NODE_WIDTH
        if (y + cardH > maxY) maxY = y + cardH
      })
    })

    const bounds = {
      minX: Number.isFinite(minX) ? minX : 0,
      minY: Number.isFinite(minY) ? minY : 0,
      maxX: Number.isFinite(maxX) ? maxX : 0,
      maxY: Number.isFinite(maxY) ? maxY : 0,
      width: Number.isFinite(maxX - minX) ? Math.max(1, maxX - minX) : 0,
      height: Number.isFinite(maxY - minY) ? Math.max(1, maxY - minY) : 0,
    }

    return { nodes: positioned, byId, edges, bounds }
  }, [graph])

  const fitToView = useCallback(() => {
    if (layout.nodes.length === 0) {
      setZoom(1)
      setPan({ x: 40, y: 40 })
      return
    }
    const el = containerRef.current
    const viewW = el?.clientWidth || 960
    const viewH = el?.clientHeight || 560
    const padX = 56
    const padY = 56
    const availW = Math.max(200, viewW - padX * 2)
    const availH = Math.max(200, viewH - padY * 2)

    const scaleX = availW / Math.max(1, layout.bounds.width)
    const scaleY = availH / Math.max(1, layout.bounds.height)
    const nextZoom = Math.max(0.28, Math.min(1.25, Math.min(scaleX, scaleY)))

    const contentCenterX = layout.bounds.minX + layout.bounds.width / 2
    const contentCenterY = layout.bounds.minY + layout.bounds.height / 2

    setZoom(nextZoom)
    setPan({
      x: viewW / 2 - contentCenterX * nextZoom,
      y: viewH / 2 - contentCenterY * nextZoom,
    })
  }, [layout.nodes.length, layout.bounds])

  // Auto-fit on initial populated graph load when node count > 6
  useEffect(() => {
    if (layout.nodes.length > 6 && !hasAutoFittedRef.current) {
      hasAutoFittedRef.current = true
      fitToView()
    }
  }, [layout.nodes.length, fitToView])

  const hoveredEdgeMeta = useMemo(() => {
    if (!hoveredEdgeId) return null
    const edge = layout.edges.find((e) => e.id === hoveredEdgeId)
    if (!edge) return null
    const src = layout.byId.get(edge.source)
    const dst = layout.byId.get(edge.target)
    if (!src || !dst) return null
    const srcH = src.compact ? NODE_HEIGHT_COMPACT : NODE_HEIGHT_NORMAL
    const dstH = dst.compact ? NODE_HEIGHT_COMPACT : NODE_HEIGHT_NORMAL
    const x1 = src.x + NODE_WIDTH
    const y1 = src.y + srcH / 2
    const x2 = dst.x
    const y2 = dst.y + dstH / 2
    const midX = (x1 + x2) / 2
    const midY = (y1 + y2) / 2
    return {
      edge,
      src,
      dst,
      screenX: midX * zoom + pan.x,
      screenY: midY * zoom + pan.y,
    }
  }, [hoveredEdgeId, layout.edges, layout.byId, zoom, pan])

  const term = search.trim().toLowerCase()

  const onPointerDown = (e: React.PointerEvent) => {
    if ((e.target as HTMLElement).closest('[data-node-card]') || (e.target as HTMLElement).closest('[data-canvas-ui]')) {
      return
    }
    dragging.current = { startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y }
  }
  const onPointerMove = (e: React.PointerEvent) => {
    if (!dragging.current) return
    setPan({
      x: dragging.current.origX + (e.clientX - dragging.current.startX),
      y: dragging.current.origY + (e.clientY - dragging.current.startY),
    })
  }
  const onPointerUp = () => {
    dragging.current = null
  }

  const svgWidth = Math.max(2400, Math.ceil(layout.bounds.maxX + 400))
  const svgHeight = Math.max(1600, Math.ceil(layout.bounds.maxY + 400))

  return (
    <div
      ref={containerRef}
      className="relative h-[560px] w-full overflow-hidden rounded-xl border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/90 select-none cursor-grab active:cursor-grabbing"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerLeave={() => {
        onPointerUp()
        setHoveredEdgeId(null)
      }}
      onWheel={(e) => {
        e.preventDefault()
        setZoom((z) => Math.max(0.25, Math.min(2, z + (e.deltaY < 0 ? 0.1 : -0.1))))
      }}
    >
      {/* Controls */}
      <div
        data-canvas-ui
        className="absolute right-3 top-3 z-20 flex items-center gap-1 rounded-lg border border-slate-300 bg-white/90 p-1 shadow-sm backdrop-blur dark:border-slate-700 dark:bg-slate-900/90"
      >
        <button
          className="rounded p-1.5 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
          onClick={() => setZoom((z) => Math.max(0.25, z - 0.15))}
          title="Zoom out"
        >
          <ZoomOut className="h-4 w-4" />
        </button>
        <span className="min-w-[40px] text-center font-mono text-[11px] font-medium text-slate-500 dark:text-slate-400">
          {Math.round(zoom * 100)}%
        </span>
        <button
          className="rounded p-1.5 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
          onClick={() => setZoom((z) => Math.min(2, z + 0.15))}
          title="Zoom in"
        >
          <ZoomIn className="h-4 w-4" />
        </button>
        <div className="mx-0.5 h-4 w-px bg-slate-200 dark:bg-slate-700" />
        <button
          className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
          onClick={fitToView}
          title="Fit all nodes to view"
        >
          <Maximize2 className="h-3.5 w-3.5" />
          Fit View
        </button>
        <button
          className="rounded p-1.5 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
          onClick={() => {
            setZoom(1)
            setPan({ x: 40, y: 40 })
          }}
          title="Reset to 100%"
        >
          <RotateCcw className="h-4 w-4" />
        </button>
      </div>

      {/* In-Canvas Legend Pill */}
      <div
        data-canvas-ui
        className="pointer-events-none absolute bottom-3 left-3 z-20 flex flex-wrap items-center gap-3 rounded-lg border border-slate-200/90 bg-white/85 px-3 py-1.5 text-[11px] text-slate-600 shadow-sm backdrop-blur dark:border-slate-800 dark:bg-slate-900/85 dark:text-slate-300"
      >
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 rounded bg-emerald-500" />
          WAN
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 rounded bg-blue-500" />
          Wired
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 border-t-2 border-dashed border-purple-500" />
          Wi-Fi
        </span>
      </div>

      {/* Hover Edge Tooltip */}
      {hoveredEdgeMeta && (
        <div
          data-canvas-ui
          style={{
            left: Math.max(12, Math.min((containerRef.current?.clientWidth || 900) - 240, hoveredEdgeMeta.screenX - 110)),
            top: Math.max(12, hoveredEdgeMeta.screenY - 88),
          }}
          className="pointer-events-none absolute z-30 w-56 rounded-lg border border-slate-300 bg-white/95 p-2.5 text-[11px] shadow-lg backdrop-blur dark:border-slate-700 dark:bg-slate-900/95"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
              {hoveredEdgeMeta.src.name} → {hoveredEdgeMeta.dst.name}
            </span>
            <span
              className={`shrink-0 rounded px-1.5 py-0.5 text-[9px] font-bold uppercase ${
                hoveredEdgeMeta.edge.kind === 'wifi'
                  ? 'bg-purple-500/15 text-purple-400'
                  : hoveredEdgeMeta.edge.kind === 'wan'
                    ? 'bg-emerald-500/15 text-emerald-500'
                    : 'bg-blue-500/15 text-blue-400'
              }`}
            >
              {hoveredEdgeMeta.edge.kind || 'wired'}
            </span>
          </div>
          <div className="mt-1 space-y-0.5 text-slate-500 dark:text-slate-400">
            {hoveredEdgeMeta.edge.port && (
              <div>
                Port: <span className="font-mono text-slate-800 dark:text-slate-200">{hoveredEdgeMeta.edge.port}</span>
                {hoveredEdgeMeta.edge.remote_port ? ` ↔ ${hoveredEdgeMeta.edge.remote_port}` : ''}
              </div>
            )}
            {hoveredEdgeMeta.edge.speed_mbps ? (
              <div>
                Link Speed:{' '}
                <span className="font-mono text-slate-800 dark:text-slate-200">
                  {formatSpeed(hoveredEdgeMeta.edge.speed_mbps)}
                </span>
              </div>
            ) : null}
            {hoveredEdgeMeta.edge.ssid && (
              <div>
                SSID: <span className="font-mono text-slate-800 dark:text-slate-200">{hoveredEdgeMeta.edge.ssid}</span>
                {hoveredEdgeMeta.edge.band ? ` (${hoveredEdgeMeta.edge.band})` : ''}
              </div>
            )}
            {typeof hoveredEdgeMeta.edge.rssi === 'number' && hoveredEdgeMeta.edge.rssi !== 0 && (
              <div>
                Signal: <span className="font-mono text-slate-800 dark:text-slate-200">{hoveredEdgeMeta.edge.rssi} dBm</span>
              </div>
            )}
            {((hoveredEdgeMeta.edge.rx_bps || 0) > 0 || (hoveredEdgeMeta.edge.tx_bps || 0) > 0) && (
              <div className="font-mono">
                <span className="text-emerald-500">↓ {formatBps(hoveredEdgeMeta.edge.rx_bps)}</span>{' '}
                <span className="text-indigo-400">↑ {formatBps(hoveredEdgeMeta.edge.tx_bps)}</span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Pan/Zoom Layer */}
      <div
        className="absolute inset-0 origin-top-left"
        style={{ transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})` }}
      >
        <svg className="pointer-events-none absolute left-0 top-0 overflow-visible" width={svgWidth} height={svgHeight}>
          {layout.edges.map((e: GraphEdge) => {
            const src = layout.byId.get(e.source)
            const dst = layout.byId.get(e.target)
            if (!src || !dst) return null
            const srcH = src.compact ? NODE_HEIGHT_COMPACT : NODE_HEIGHT_NORMAL
            const dstH = dst.compact ? NODE_HEIGHT_COMPACT : NODE_HEIGHT_NORMAL
            const x1 = src.x + NODE_WIDTH
            const y1 = src.y + srcH / 2
            const x2 = dst.x
            const y2 = dst.y + dstH / 2
            const midX = (x1 + x2) / 2
            const bps = (e.rx_bps || 0) + (e.tx_bps || 0)
            const baseStrokeW = bps > 100e6 ? 4 : bps > 10e6 ? 3 : bps > 1e6 ? 2.2 : 1.5
            const isHovered = hoveredEdgeId === e.id
            const isWifi = e.kind === 'wifi'
            const pathD = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`
            const label = e.ssid
              ? `${e.ssid}${e.rssi ? ` (${e.rssi} dBm)` : ''}`
              : e.port || (e.speed_mbps ? formatSpeed(e.speed_mbps) : '')

            return (
              <g key={e.id}>
                <path
                  d={pathD}
                  fill="none"
                  stroke={isWifi ? '#a855f7' : e.kind === 'wan' ? '#22c55e' : '#3b82f6'}
                  strokeOpacity={isHovered ? 1 : dst.online ? 0.65 : 0.25}
                  strokeWidth={isHovered ? baseStrokeW + 1.5 : baseStrokeW}
                  strokeDasharray={isWifi ? '5 4' : undefined}
                />
                {/* Invisible wider hit target for hover tooltips */}
                <path
                  d={pathD}
                  fill="none"
                  stroke="transparent"
                  strokeWidth={14}
                  className="pointer-events-auto cursor-pointer"
                  onMouseEnter={() => setHoveredEdgeId(e.id)}
                  onMouseLeave={() => setHoveredEdgeId((cur) => (cur === e.id ? null : cur))}
                />
                {label && (
                  <text
                    x={midX}
                    y={(y1 + y2) / 2 - 5}
                    textAnchor="middle"
                    className={`text-[10px] ${
                      isHovered
                        ? 'fill-slate-900 font-semibold dark:fill-white'
                        : 'fill-slate-500 dark:fill-slate-400'
                    }`}
                  >
                    {label}
                  </text>
                )}
              </g>
            )
          })}
        </svg>

        {layout.nodes.map((n) => {
          const matches =
            !term ||
            n.name.toLowerCase().includes(term) ||
            (n.ip || '').toLowerCase().includes(term) ||
            (n.mac || '').toLowerCase().includes(term) ||
            (n.vendor || '').toLowerCase().includes(term)
          const selected = n.id === selectedId
          const totalBps = (n.rx_bps || 0) + (n.tx_bps || 0)

          return (
            <button
              key={n.id}
              data-node-card
              onClick={() => onSelect(n)}
              style={{ left: n.x, top: n.y, width: NODE_WIDTH }}
              className={`absolute flex items-center gap-2.5 rounded-xl border text-left transition ${
                n.compact ? 'p-2' : 'p-2.5'
              } ${
                selected
                  ? 'border-blue-500 bg-blue-500/15 ring-2 ring-blue-500/40'
                  : 'border-slate-300 bg-white/95 hover:border-blue-400 dark:border-slate-700/90 dark:bg-slate-900/95'
              } ${matches ? 'opacity-100' : 'opacity-25'}`}
            >
              <div
                className={`relative flex shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200 ${
                  n.compact ? 'h-8 w-8' : 'h-9 w-9'
                }`}
              >
                <NodeIcon kind={n.kind} />
                <span
                  className={`absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full ring-2 ring-white dark:ring-slate-900 ${
                    n.online ? 'bg-emerald-500' : 'bg-slate-400'
                  }`}
                />
              </div>
              <div className="min-w-0 flex-1">
                <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">{n.name}</div>
                <div className="truncate text-[10px] text-slate-500 dark:text-slate-400">
                  {n.ip || n.vendor || n.kind}
                </div>
                {totalBps > 0 && (
                  <div className="text-[10px] font-medium text-blue-500">{formatBps(totalBps)}</div>
                )}
              </div>
            </button>
          )
        })}
      </div>
    </div>
  )
}

function NodeIcon({ kind }: { kind: string }) {
  switch (kind) {
    case 'internet':
      return <Globe className="h-4 w-4 text-emerald-500" />
    case 'router':
      return <Router className="h-4 w-4 text-blue-500" />
    case 'network':
    case 'switch':
      return <Network className="h-4 w-4 text-cyan-500" />
    case 'ap':
      return <Wifi className="h-4 w-4 text-purple-500" />
    case 'device':
      return <Server className="h-4 w-4 text-indigo-400" />
    case 'unknown':
      return <HelpCircle className="h-4 w-4 text-amber-500" />
    default:
      return <Laptop className="h-4 w-4" />
  }
}
