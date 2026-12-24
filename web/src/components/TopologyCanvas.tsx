import { useElementSize } from '@mantine/hooks'
import { useAtomValue } from 'jotai'
import { Activity, ArrowDownUp, ArrowLeftRight, Eye, EyeOff, Maximize2, ZoomIn, ZoomOut } from 'lucide-react'
import { Application, Container, Graphics, Text, TextStyle } from 'pixi.js'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { formatBps, type GraphEdge, type GraphNode, type TopologyGraph } from '../api'
import { themeAtom } from '../state/atoms'

interface PositionedNode {
  node: GraphNode
  x: number
  y: number
  depth: number
}

interface PositionedEdge {
  edge: GraphEdge
  from: PositionedNode
  to: PositionedNode
}

const NODE_W = 168
const NODE_H = 54

const KIND_ACCENT: Record<string, number> = {
  internet: 0x0ea5e9,
  router: 0x006fff,
  network: 0x6366f1,
  switch: 0x10b981,
  ap: 0x8b5cf6,
  device: 0x64748b,
  client: 0x64748b,
  unknown: 0xf59e0b,
  discovered: 0xf59e0b,
}

const EDGE_COLOR: Record<string, number> = {
  wan: 0x0ea5e9,
  interface: 0x6366f1,
  uplink: 0x2e85ff,
  wired: 0x10b981,
  ethernet: 0x10b981,
  wifi: 0x8b5cf6,
  manual: 0xf59e0b,
  inferred: 0x64748b,
}

interface AnimatedEdge {
  x0: number
  y0: number
  cx1: number
  cy1: number
  cx2: number
  cy2: number
  x1: number
  y1: number
  color: number
  speed: number
  phase: number
}

function layoutTopology(
  graph: TopologyGraph,
  orientation: 'horizontal' | 'vertical',
  showOffline: boolean,
): {
  nodes: PositionedNode[]
  edges: PositionedEdge[]
  bounds: { minX: number; minY: number; maxX: number; maxY: number }
} {
  const allNodes = graph.nodes ?? []
  const allEdges = graph.edges ?? []

  const visibleNodes = allNodes.filter((n) => {
    if (showOffline) return true
    if (n.kind === 'device' || n.kind === 'unknown' || n.kind === 'client' || n.kind === 'discovered') {
      return n.online
    }
    return true
  })
  const visibleIds = new Set(visibleNodes.map((n) => n.id))
  const visibleEdges = allEdges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))

  const childrenMap = new Map<string, string[]>()
  const hasParent = new Set<string>()
  for (const e of visibleEdges) {
    const arr = childrenMap.get(e.source) ?? []
    arr.push(e.target)
    childrenMap.set(e.source, arr)
    hasParent.add(e.target)
  }

  const roots = visibleNodes.filter((n) => !hasParent.has(n.id)).map((n) => n.id)
  if (roots.length === 0 && visibleNodes.length > 0) {
    roots.push(visibleNodes[0].id)
  }

  const nodeMap = new Map<string, GraphNode>()
  for (const n of visibleNodes) nodeMap.set(n.id, n)

  // Deterministic subtree leaf-width layout
  const visited = new Set<string>()
  const subtreeSpan = new Map<string, number>()

  const measure = (id: string): number => {
    if (visited.has(id)) return 1
    visited.add(id)
    const kids = (childrenMap.get(id) ?? []).filter((k) => !visited.has(k))
    if (kids.length === 0) {
      subtreeSpan.set(id, 1)
      return 1
    }
    let total = 0
    for (const k of kids) total += measure(k)
    const span = Math.max(1, total)
    subtreeSpan.set(id, span)
    return span
  }
  for (const r of roots) measure(r)

  const placed = new Map<string, PositionedNode>()
  const layerGap = orientation === 'horizontal' ? 248 : 112
  const siblingGap = orientation === 'horizontal' ? 76 : 196

  const assign = (id: string, depth: number, cursor: number): number => {
    if (placed.has(id)) return cursor
    const node = nodeMap.get(id)
    if (!node) return cursor

    const kids = (childrenMap.get(id) ?? []).filter((k) => !placed.has(k))
    const span = subtreeSpan.get(id) ?? 1

    const centerSlot = cursor + (span - 1) / 2
    const x = orientation === 'horizontal' ? depth * layerGap : centerSlot * siblingGap
    const y = orientation === 'horizontal' ? centerSlot * siblingGap : depth * layerGap
    placed.set(id, { node, x, y, depth })

    let childCursor = cursor
    for (const k of kids) {
      childCursor = assign(k, depth + 1, childCursor)
    }
    return cursor + span
  }

  let rootCursor = 0
  for (const r of roots) {
    rootCursor = assign(r, 0, rootCursor) + 0.5
  }
  // Place any remaining disconnected nodes neatly
  for (const n of visibleNodes) {
    if (!placed.has(n.id)) {
      rootCursor = assign(n.id, 0, rootCursor) + 0.3
    }
  }

  const positionedNodes = Array.from(placed.values())
  const positionedEdges: PositionedEdge[] = []
  for (const edge of visibleEdges) {
    const from = placed.get(edge.source)
    const to = placed.get(edge.target)
    if (from && to) positionedEdges.push({ edge, from, to })
  }

  let minX = Infinity
  let minY = Infinity
  let maxX = -Infinity
  let maxY = -Infinity
  for (const p of positionedNodes) {
    minX = Math.min(minX, p.x - NODE_W / 2)
    minY = Math.min(minY, p.y - NODE_H / 2)
    maxX = Math.max(maxX, p.x + NODE_W / 2)
    maxY = Math.max(maxY, p.y + NODE_H / 2)
  }
  if (!Number.isFinite(minX)) {
    minX = -200
    minY = -120
    maxX = 200
    maxY = 120
  }
  return { nodes: positionedNodes, edges: positionedEdges, bounds: { minX, minY, maxX, maxY } }
}

function cubicPoint(
  t: number,
  x0: number,
  y0: number,
  cx1: number,
  cy1: number,
  cx2: number,
  cy2: number,
  x1: number,
  y1: number,
): [number, number] {
  const mt = 1 - t
  const mt2 = mt * mt
  const t2 = t * t
  const x = mt2 * mt * x0 + 3 * mt2 * t * cx1 + 3 * mt * t2 * cx2 + t2 * t * x1
  const y = mt2 * mt * y0 + 3 * mt2 * t * cy1 + 3 * mt * t2 * cy2 + t2 * t * y1
  return [x, y]
}

export function TopologyCanvas({
  graph,
  selectedId,
  onSelectNode,
  height = 580,
}: {
  graph: TopologyGraph
  selectedId: string | null
  onSelectNode: (node: GraphNode | null) => void
  height?: number
}) {
  const theme = useAtomValue(themeAtom)
  const { ref: sizeRef, width } = useElementSize<HTMLDivElement>()
  const mountRef = useRef<HTMLDivElement | null>(null)
  const appRef = useRef<Application | null>(null)
  const worldRef = useRef<Container | null>(null)
  const sceneRef = useRef<Container | null>(null)
  const particleLayerRef = useRef<Graphics | null>(null)
  const animEdgesRef = useRef<AnimatedEdge[]>([])
  const viewTransformRef = useRef({ x: 80, y: 80, scale: 1 })
  const [orientation, setOrientation] = useState<'horizontal' | 'vertical'>('horizontal')
  const [showOffline, setShowOffline] = useState(true)
  const [animateFlow, setAnimateFlow] = useState(true)
  const [zoomPct, setZoomPct] = useState(100)
  const [rendererKind, setRendererKind] = useState<string>('')
  const [appReady, setAppReady] = useState(false)

  const onSelectNodeRef = useRef(onSelectNode)
  const animateFlowRef = useRef(animateFlow)
  const widthRef = useRef(width)
  const heightRef = useRef(height)
  const themeRef = useRef(theme)
  const hasAutoFitRef = useRef(false)
  const prevOrientationRef = useRef(orientation)
  const didDragRef = useRef(false)

  useEffect(() => {
    onSelectNodeRef.current = onSelectNode
  }, [onSelectNode])

  useEffect(() => {
    animateFlowRef.current = animateFlow
  }, [animateFlow])

  useEffect(() => {
    widthRef.current = width
    heightRef.current = height
  }, [width, height])

  useEffect(() => {
    themeRef.current = theme
  }, [theme])

  const layout = useMemo(
    () => layoutTopology(graph, orientation, showOffline),
    [graph, orientation, showOffline],
  )

  const applyTransform = useCallback(() => {
    const world = worldRef.current
    if (!world) return
    const t = viewTransformRef.current
    world.position.set(t.x, t.y)
    world.scale.set(t.scale)
    setZoomPct(Math.round(t.scale * 100))
  }, [])

  const fitView = useCallback(() => {
    const w = Math.max(300, width)
    const h = height
    const { minX, minY, maxX, maxY } = layout.bounds
    const bw = Math.max(120, maxX - minX + 96)
    const bh = Math.max(120, maxY - minY + 96)
    const scale = Math.min(1.15, Math.max(0.35, Math.min(w / bw, h / bh)))
    const cx = (minX + maxX) / 2
    const cy = (minY + maxY) / 2
    viewTransformRef.current = {
      x: w / 2 - cx * scale,
      y: h / 2 - cy * scale,
      scale,
    }
    applyTransform()
  }, [layout.bounds, width, height, applyTransform])

  const zoomBy = useCallback(
    (factor: number) => {
      const w = Math.max(300, width)
      const h = height
      const t = viewTransformRef.current
      const nextScale = Math.min(2.2, Math.max(0.28, t.scale * factor))
      const cx = w / 2
      const cy = h / 2
      t.x = cx - ((cx - t.x) / t.scale) * nextScale
      t.y = cy - ((cy - t.y) / t.scale) * nextScale
      t.scale = nextScale
      applyTransform()
    },
    [width, height, applyTransform],
  )

  // Initialize ONE PixiJS v8 Application per mount, guarding against React 19 StrictMode unmount races.
  useEffect(() => {
    const mount = mountRef.current
    if (!mount) return

    let destroyed = false
    let initialized = false
    let cleanupEvents: (() => void) | undefined
    const app = new Application()

    const destroyApp = () => {
      try {
        app.destroy(
          { removeView: true },
          { children: true, texture: true, textureSource: true, context: true },
        )
      } catch {
        // ignore if renderer context was already torn down
      }
    }

    const init = async () => {
      const initOpts = {
        width: Math.max(300, Math.floor(widthRef.current || mount.clientWidth || 640)),
        height: heightRef.current,
        backgroundColor: themeRef.current === 'dark' ? 0x131518 : 0xf5f6f8,
        antialias: true,
        autoDensity: true,
        resolution: Math.min(2, window.devicePixelRatio || 1),
      }
      try {
        await app.init({ ...initOpts, preference: 'webgl' })
      } catch {
        if (destroyed) return
        // Fallback cleanly to Canvas 2D renderer if WebGL is disabled (e.g., headless software envs)
        await app.init({ ...initOpts, preference: 'canvas' })
      }

      initialized = true
      if (destroyed) {
        destroyApp()
        return
      }

      appRef.current = app
      setRendererKind(app.renderer.name)
      mount.innerHTML = ''
      mount.appendChild(app.canvas)
      app.canvas.style.display = 'block'
      app.canvas.style.cursor = 'grab'

      const world = new Container()
      const scene = new Container()
      world.addChild(scene)
      app.stage.addChild(world)
      worldRef.current = world
      sceneRef.current = scene
      applyTransform()

      // Animate live traffic pulses along active links
      let elapsed = 0
      app.ticker.add((ticker) => {
        const particleLayer = particleLayerRef.current
        if (!particleLayer || particleLayer.destroyed) return
        particleLayer.clear()
        if (!animateFlowRef.current) return
        const animEdges = animEdgesRef.current
        if (animEdges.length === 0) return
        elapsed += ticker.deltaMS / 1000
        for (const ae of animEdges) {
          const t = (elapsed * ae.speed + ae.phase) % 1
          const [px, py] = cubicPoint(t, ae.x0, ae.y0, ae.cx1, ae.cy1, ae.cx2, ae.cy2, ae.x1, ae.y1)
          particleLayer.circle(px, py, 2.8).fill({ color: ae.color, alpha: 0.92 })
        }
      })

      // Pointer drag pan + wheel zoom directly on the canvas
      let dragging = false
      let startX = 0
      let startY = 0
      let lastX = 0
      let lastY = 0

      const onDown = (e: PointerEvent) => {
        if (e.button !== 0) return
        dragging = true
        didDragRef.current = false
        startX = e.clientX
        startY = e.clientY
        lastX = e.clientX
        lastY = e.clientY
        app.canvas.style.cursor = 'grabbing'
      }
      const onMove = (e: PointerEvent) => {
        if (!dragging) return
        if (!didDragRef.current && Math.hypot(e.clientX - startX, e.clientY - startY) > 4) {
          didDragRef.current = true
        }
        const dx = e.clientX - lastX
        const dy = e.clientY - lastY
        lastX = e.clientX
        lastY = e.clientY
        viewTransformRef.current.x += dx
        viewTransformRef.current.y += dy
        applyTransform()
      }
      const onUp = () => {
        dragging = false
        app.canvas.style.cursor = 'grab'
      }
      const onWheel = (e: WheelEvent) => {
        e.preventDefault()
        const rect = app.canvas.getBoundingClientRect()
        const mx = e.clientX - rect.left
        const my = e.clientY - rect.top
        const t = viewTransformRef.current
        const factor = e.deltaY < 0 ? 1.1 : 0.9
        const nextScale = Math.min(2.2, Math.max(0.28, t.scale * factor))
        t.x = mx - ((mx - t.x) / t.scale) * nextScale
        t.y = my - ((my - t.y) / t.scale) * nextScale
        t.scale = nextScale
        applyTransform()
      }

      app.canvas.addEventListener('pointerdown', onDown)
      window.addEventListener('pointermove', onMove)
      window.addEventListener('pointerup', onUp)
      window.addEventListener('pointercancel', onUp)
      app.canvas.addEventListener('wheel', onWheel, { passive: false })

      cleanupEvents = () => {
        app.canvas.removeEventListener('pointerdown', onDown)
        window.removeEventListener('pointermove', onMove)
        window.removeEventListener('pointerup', onUp)
        window.removeEventListener('pointercancel', onUp)
        app.canvas.removeEventListener('wheel', onWheel)
      }

      setAppReady(true)
    }

    void init().catch(() => {
      if (destroyed && initialized) {
        destroyApp()
      }
    })

    return () => {
      destroyed = true
      cleanupEvents?.()
      appRef.current = null
      worldRef.current = null
      sceneRef.current = null
      particleLayerRef.current = null
      animEdgesRef.current = []
      if (initialized) {
        destroyApp()
      }
    }
  }, [applyTransform])

  // Resize renderer without tearing down the WebGL context
  useEffect(() => {
    if (!appReady || !appRef.current || width < 40) return
    appRef.current.renderer.resize(Math.floor(width), height)
  }, [appReady, width, height])

  // Auto-fit only on initial non-empty graph load or explicit orientation change
  useEffect(() => {
    if (!appReady || width < 40) return
    const orientationChanged = prevOrientationRef.current !== orientation
    if (orientationChanged) {
      prevOrientationRef.current = orientation
      if (layout.nodes.length > 0) {
        hasAutoFitRef.current = true
        fitView()
      }
      return
    }
    if (!hasAutoFitRef.current && layout.nodes.length > 0) {
      hasAutoFitRef.current = true
      fitView()
    }
  }, [appReady, width, orientation, layout.nodes.length, fitView])

  // Redraw scene graph without recreating PixiJS Application or resetting pan/zoom
  useEffect(() => {
    const app = appRef.current
    const scene = sceneRef.current
    if (!appReady || !app || !scene) return

    const isDark = theme === 'dark'
    app.renderer.background.color = isDark ? 0x131518 : 0xf5f6f8

    particleLayerRef.current = null
    animEdgesRef.current = []
    const oldChildren = scene.removeChildren()
    for (const child of oldChildren) {
      child.destroy({ children: true, texture: true, textureSource: true })
    }

    // Subtle UniFi dot grid background (drawn in world space)
    const gridG = new Graphics()
    const dotColor = isDark ? 0x262b33 : 0xd9dee7
    const { minX, minY, maxX, maxY } = layout.bounds
    const pad = 600
    const step = 32
    for (let gx = Math.floor((minX - pad) / step) * step; gx <= maxX + pad; gx += step) {
      for (let gy = Math.floor((minY - pad) / step) * step; gy <= maxY + pad; gy += step) {
        gridG.circle(gx, gy, 1).fill({ color: dotColor, alpha: 0.7 })
      }
    }
    scene.addChild(gridG)

    const edgeLayer = new Graphics()
    const particleLayer = new Graphics()
    const labelLayer = new Container()
    const nodeLayer = new Container()
    scene.addChild(edgeLayer, particleLayer, labelLayer, nodeLayer)

    const animEdges: AnimatedEdge[] = []

    const labelStyle = new TextStyle({
      fontFamily: 'Inter, system-ui, sans-serif',
      fontSize: 10,
      fontWeight: '500',
      fill: isDark ? 0x8f98a6 : 0x5c6470,
    })

    for (let i = 0; i < layout.edges.length; i++) {
      const { edge, from, to } = layout.edges[i]
      const x0 = orientation === 'horizontal' ? from.x + NODE_W / 2 : from.x
      const y0 = orientation === 'horizontal' ? from.y : from.y + NODE_H / 2
      const x1 = orientation === 'horizontal' ? to.x - NODE_W / 2 : to.x
      const y1 = orientation === 'horizontal' ? to.y : to.y - NODE_H / 2

      const cx1 = orientation === 'horizontal' ? x0 + (x1 - x0) * 0.5 : x0
      const cy1 = orientation === 'horizontal' ? y0 : y0 + (y1 - y0) * 0.5
      const cx2 = orientation === 'horizontal' ? x0 + (x1 - x0) * 0.5 : x1
      const cy2 = orientation === 'horizontal' ? y1 : y0 + (y1 - y0) * 0.5

      const color = EDGE_COLOR[edge.kind] ?? (isDark ? 0x4b5563 : 0x94a3b8)
      const isHighlighted = selectedId === edge.source || selectedId === edge.target
      edgeLayer
        .moveTo(x0, y0)
        .bezierCurveTo(cx1, cy1, cx2, cy2, x1, y1)
        .stroke({
          color,
          width: isHighlighted ? 2.4 : 1.5,
          alpha: to.node.online ? (isHighlighted ? 0.95 : 0.65) : 0.25,
        })

      const caption = [edge.port, edge.speed_mbps ? `${edge.speed_mbps}M` : '', edge.ssid]
        .filter(Boolean)
        .join(' · ')
      if (caption) {
        const [mx, my] = cubicPoint(0.5, x0, y0, cx1, cy1, cx2, cy2, x1, y1)
        const txt = new Text({ text: caption, style: labelStyle })
        txt.anchor.set(0.5, 0.5)
        txt.position.set(mx, my - 9)
        labelLayer.addChild(txt)
      }

      if (animateFlow && to.node.online) {
        const totalBps = (to.node.rx_bps ?? 0) + (to.node.tx_bps ?? 0)
        const speed = totalBps > 0 ? Math.min(0.65, 0.16 + Math.log10(totalBps + 10) * 0.06) : 0.14
        animEdges.push({ x0, y0, cx1, cy1, cx2, cy2, x1, y1, color, speed, phase: (i * 0.31) % 1 })
      }
    }

    const titleStyle = new TextStyle({
      fontFamily: 'Inter, system-ui, sans-serif',
      fontSize: 12,
      fontWeight: '600',
      fill: isDark ? 0xf1f3f6 : 0x1b1f24,
    })
    const subStyle = new TextStyle({
      fontFamily: 'JetBrains Mono, ui-monospace, monospace',
      fontSize: 10,
      fill: isDark ? 0x8f98a6 : 0x5c6470,
    })

    for (const p of layout.nodes) {
      const { node, x, y } = p
      const card = new Container()
      card.position.set(x - NODE_W / 2, y - NODE_H / 2)
      card.eventMode = 'static'
      card.cursor = 'pointer'

      const accent = KIND_ACCENT[node.kind] ?? 0x64748b
      const isSelected = selectedId === node.id
      const bg = new Graphics()

      const drawCard = (hover: boolean) => {
        bg.clear()
        if (isSelected) {
          bg.roundRect(-3, -3, NODE_W + 6, NODE_H + 6, 11).stroke({ color: 0x2e85ff, width: 2, alpha: 0.9 })
        }
        bg.roundRect(0, 0, NODE_W, NODE_H, 8)
          .fill({ color: isDark ? (hover ? 0x23272e : 0x1b1e23) : hover ? 0xf8fafc : 0xffffff })
          .stroke({
            color: isSelected ? 0x2e85ff : isDark ? 0x2e343d : 0xdce1e9,
            width: 1,
          })
        // UniFi kind indicator strip on left edge
        bg.roundRect(0, 8, 3.5, NODE_H - 16, 2).fill({ color: accent, alpha: node.online ? 1 : 0.4 })
        // Online status dot
        bg.circle(NODE_W - 13, 14, 3.5).fill({ color: node.online ? 0x22c55e : 0x6b7280 })
      }

      drawCard(false)
      card.addChild(bg)

      const rawLabel = node.name || node.id
      const shortLabel = rawLabel.length > 18 ? `${rawLabel.slice(0, 17)}…` : rawLabel
      const title = new Text({ text: shortLabel, style: titleStyle })
      title.position.set(12, 9)
      card.addChild(title)

      const totalBps = (node.rx_bps ?? 0) + (node.tx_bps ?? 0)
      const subText = node.ip || (totalBps > 0 ? formatBps(totalBps) : node.kind.toUpperCase())
      const sub = new Text({ text: subText.slice(0, 22), style: subStyle })
      sub.position.set(12, 29)
      card.addChild(sub)

      card.on('pointerover', () => drawCard(true))
      card.on('pointerout', () => drawCard(false))
      card.on('pointertap', (e) => {
        e.stopPropagation()
        if (didDragRef.current) return
        onSelectNodeRef.current(node)
      })

      nodeLayer.addChild(card)
    }

    particleLayerRef.current = particleLayer
    animEdgesRef.current = animEdges
  }, [appReady, layout, selectedId, theme, orientation, animateFlow])

  return (
    <div
      ref={sizeRef}
      className="relative overflow-hidden rounded-lg border border-line bg-canvas"
      style={{ height }}
    >
      <div ref={mountRef} className="h-full w-full" />

      {/* Floating UniFi Map Controls */}
      <div className="pointer-events-auto absolute bottom-3 left-3 flex items-center gap-1 rounded-lg border border-line bg-surface/95 p-1 shadow-md backdrop-blur">
        <button
          type="button"
          onClick={() => zoomBy(1.18)}
          className="rounded-md p-1.5 text-ink-secondary transition hover:bg-surface-hover hover:text-ink cursor-pointer"
          title="Zoom in"
        >
          <ZoomIn className="h-3.5 w-3.5" />
        </button>
        <span className="min-w-10 text-center font-mono text-[11px] text-ink-muted tabular-nums">
          {zoomPct}%
        </span>
        <button
          type="button"
          onClick={() => zoomBy(0.84)}
          className="rounded-md p-1.5 text-ink-secondary transition hover:bg-surface-hover hover:text-ink cursor-pointer"
          title="Zoom out"
        >
          <ZoomOut className="h-3.5 w-3.5" />
        </button>
        <div className="mx-0.5 h-4 w-px bg-line" />
        <button
          type="button"
          onClick={fitView}
          className="rounded-md p-1.5 text-ink-secondary transition hover:bg-surface-hover hover:text-ink cursor-pointer"
          title="Fit graph"
        >
          <Maximize2 className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={() => setOrientation((o) => (o === 'horizontal' ? 'vertical' : 'horizontal'))}
          className="rounded-md p-1.5 text-ink-secondary transition hover:bg-surface-hover hover:text-ink cursor-pointer"
          title={orientation === 'horizontal' ? 'Switch to vertical tree' : 'Switch to horizontal tree'}
        >
          {orientation === 'horizontal' ? (
            <ArrowDownUp className="h-3.5 w-3.5" />
          ) : (
            <ArrowLeftRight className="h-3.5 w-3.5" />
          )}
        </button>
        <button
          type="button"
          onClick={() => setShowOffline((v) => !v)}
          className={`rounded-md p-1.5 transition cursor-pointer ${
            showOffline
              ? 'text-accent bg-accent-soft'
              : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
          }`}
          title={showOffline ? 'Hide offline clients' : 'Show offline clients'}
        >
          {showOffline ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
        </button>
        <button
          type="button"
          onClick={() => setAnimateFlow((v) => !v)}
          className={`rounded-md p-1.5 transition cursor-pointer ${
            animateFlow
              ? 'text-accent bg-accent-soft'
              : 'text-ink-secondary hover:bg-surface-hover hover:text-ink'
          }`}
          title={animateFlow ? 'Pause traffic flow animation' : 'Animate traffic flow'}
        >
          <Activity className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* Legend & PixiJS renderer badge */}
      <div className="pointer-events-none absolute top-3 right-3 flex items-center gap-3 rounded-lg border border-line bg-surface/90 px-2.5 py-1.5 text-[10px] text-ink-muted backdrop-blur">
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-[#0ea5e9]" /> WAN
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-[#10b981]" /> Wired
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-full bg-[#8b5cf6]" /> Wi-Fi
        </span>
        {rendererKind && (
          <span className="border-l border-line pl-2 font-mono uppercase">{rendererKind}</span>
        )}
      </div>
    </div>
  )
}
