import React, { useMemo, useRef, useState } from 'react'
import { Globe, Router, Network, Wifi, Server, Laptop, HelpCircle, ZoomIn, ZoomOut, RotateCcw } from 'lucide-react'
import { GraphEdge, GraphNode, TopologyGraph, formatBps } from '../api'

interface PositionedNode extends GraphNode {
  x: number
  y: number
  depth: number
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
  const [zoom, setZoom] = useState(1)
  const [pan, setPan] = useState({ x: 40, y: 40 })
  const dragging = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null)

  const layout = useMemo(() => {
    const nodes = graph.nodes || []
    const edges = graph.edges || []
    if (nodes.length === 0) return { nodes: [] as PositionedNode[], byId: new Map<string, PositionedNode>(), edges }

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
    const colGap = 240
    const rowGap = 94

    const sortedDepths = Array.from(byDepth.keys()).sort((a, b) => a - b)
    const maxRows = Math.max(1, ...Array.from(byDepth.values()).map((l) => l.length))
    const totalH = maxRows * rowGap

    for (const d of sortedDepths) {
      const list = byDepth.get(d)!.sort((a, b) => a.name.localeCompare(b.name))
      const startY = (totalH - list.length * rowGap) / 2 + 40
      list.forEach((n, idx) => {
        const pn: PositionedNode = {
          ...n,
          depth: d,
          x: d * colGap + 40,
          y: startY + idx * rowGap,
        }
        positioned.push(pn)
        byId.set(n.id, pn)
      })
    }

    return { nodes: positioned, byId, edges }
  }, [graph])

  const term = search.trim().toLowerCase()

  const onPointerDown = (e: React.PointerEvent) => {
    if ((e.target as HTMLElement).closest('[data-node-card]')) return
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

  return (
    <div
      className="relative h-[560px] w-full overflow-hidden rounded-xl border border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/90 select-none cursor-grab active:cursor-grabbing"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerLeave={onPointerUp}
      onWheel={(e) => {
        e.preventDefault()
        setZoom((z) => Math.max(0.4, Math.min(2, z + (e.deltaY < 0 ? 0.1 : -0.1))))
      }}
    >
      {/* Controls */}
      <div className="absolute right-3 top-3 z-10 flex items-center gap-1 rounded-lg border border-slate-300 bg-white/90 p-1 backdrop-blur dark:border-slate-700 dark:bg-slate-900/90">
        <button className="p-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 rounded" onClick={() => setZoom((z) => Math.min(2, z + 0.15))} title="Zoom in">
          <ZoomIn className="h-4 w-4" />
        </button>
        <button className="p-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 rounded" onClick={() => setZoom((z) => Math.max(0.4, z - 0.15))} title="Zoom out">
          <ZoomOut className="h-4 w-4" />
        </button>
        <button
          className="p-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 rounded"
          onClick={() => {
            setZoom(1)
            setPan({ x: 40, y: 40 })
          }}
          title="Reset view"
        >
          <RotateCcw className="h-4 w-4" />
        </button>
      </div>

      {/* Pan/Zoom Layer */}
      <div
        className="absolute inset-0 origin-top-left"
        style={{ transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})` }}
      >
        <svg className="pointer-events-none absolute left-0 top-0 overflow-visible" width="2400" height="1600">
          {layout.edges.map((e) => {
            const src = layout.byId.get(e.source)
            const dst = layout.byId.get(e.target)
            if (!src || !dst) return null
            const x1 = src.x + 176
            const y1 = src.y + 32
            const x2 = dst.x
            const y2 = dst.y + 32
            const midX = (x1 + x2) / 2
            const bps = (e.rx_bps || 0) + (e.tx_bps || 0)
            const strokeW = bps > 100e6 ? 4 : bps > 10e6 ? 3 : bps > 1e6 ? 2.2 : 1.5
            const isWifi = e.kind === 'wifi'
            const label = e.ssid ? `${e.ssid}${e.rssi ? ` (${e.rssi} dBm)` : ''}` : e.port || (e.speed_mbps ? `${e.speed_mbps}M` : '')

            return (
              <g key={e.id}>
                <path
                  d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={isWifi ? '#a855f7' : e.kind === 'wan' ? '#22c55e' : '#3b82f6'}
                  strokeOpacity={dst.online ? 0.65 : 0.25}
                  strokeWidth={strokeW}
                  strokeDasharray={isWifi ? '5 4' : undefined}
                />
                {label && (
                  <text x={midX} y={(y1 + y2) / 2 - 5} textAnchor="middle" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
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
              style={{ left: n.x, top: n.y, width: 176 }}
              className={`absolute flex items-center gap-2.5 rounded-xl border p-2.5 text-left transition ${
                selected
                  ? 'border-blue-500 bg-blue-500/15 ring-2 ring-blue-500/40'
                  : 'border-slate-300 bg-white/95 hover:border-blue-400 dark:border-slate-700/90 dark:bg-slate-900/95'
              } ${matches ? 'opacity-100' : 'opacity-25'}`}
            >
              <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200">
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
