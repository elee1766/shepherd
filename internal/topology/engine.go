package topology

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

// BandwidthLookup returns current live rx/tx bits-per-second for a device/client.
type BandwidthLookup func(deviceID, mac, ip string) (rxBps, txBps float64)

// PresenceLookup returns live presence information for a device or MAC.
type PresenceLookup func(deviceID, mac string) (online bool, ip, iface, vendor string)

// Option configures the topology Engine.
type Option func(*Engine)

func WithLogger(l *slog.Logger) Option {
	return func(e *Engine) {
		if l != nil {
			e.logger = l
		}
	}
}

func WithSNMPWalker(w SNMPWalker) Option {
	return func(e *Engine) {
		if w != nil {
			e.walker = w
		}
	}
}

func WithLLDPListener(l *LLDPListener) Option {
	return func(e *Engine) {
		e.lldp = l
	}
}

func WithBandwidthLookup(fn BandwidthLookup) Option {
	return func(e *Engine) {
		e.bwLookup = fn
	}
}

func WithPresenceLookup(fn PresenceLookup) Option {
	return func(e *Engine) {
		e.presenceLookup = fn
	}
}

func WithRouterMACs(macs ...string) Option {
	return func(e *Engine) {
		for _, m := range macs {
			if hw, err := net.ParseMAC(strings.TrimSpace(m)); err == nil && len(hw) == 6 {
				e.routerMACs[strings.ToLower(hw.String())] = struct{}{}
			}
		}
	}
}

func WithNowFunc(fn func() time.Time) Option {
	return func(e *Engine) {
		if fn != nil {
			e.nowFunc = fn
		}
	}
}

type portCounterSnapshot struct {
	at        time.Time
	inOctets  uint64
	outOctets uint64
}

type portRate struct {
	rxBps float64
	txBps float64
}

// Engine builds and maintains the live network topology graph by combining:
//   - Declarative state (networks, devices, infra nodes, manual links)
//   - Passive IEEE 802.1AB LLDP frames received on LAN interfaces
//   - Active SNMP v2c/v3 polling of switches and APs (Zyxel-aware)
//   - Telemetry store (active leases & discovered devices) and live presence/bandwidth hooks
type Engine struct {
	reg    *registry.Manager
	stores *store.Stores
	bus    *bus.Bus
	logger *slog.Logger
	walker SNMPWalker
	lldp   *LLDPListener

	bwLookup       BandwidthLookup
	presenceLookup PresenceLookup
	routerMACs     map[string]struct{}
	nowFunc        func() time.Time

	mu          sync.RWMutex
	graph       *Graph
	lastHash    string
	pollResults map[string]*InfraPollResult
	prevCounts  map[string]portCounterSnapshot // key: nodeID + ":" + ifIndex
	portRates   map[string]portRate            // key: nodeID + ":" + ifIndex

	pollMu   sync.Mutex
	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewEngine creates a topology Engine implementing api.TopologyProvider.
func NewEngine(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, opts ...Option) *Engine {
	e := &Engine{
		reg:         reg,
		stores:      stores,
		bus:         evBus,
		logger:      slog.Default(),
		walker:      NewGoSNMPWalker(),
		routerMACs:  make(map[string]struct{}),
		nowFunc:     func() time.Time { return time.Now().UTC() },
		pollResults: make(map[string]*InfraPollResult),
		prevCounts:  make(map[string]portCounterSnapshot),
		portRates:   make(map[string]portRate),
		stopCh:      make(chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	if e.lldp == nil {
		e.lldp = NewLLDPListener(e.logger, func(_ LLDPNeighbor) {
			e.Rebuild(context.Background())
		})
	}
	e.graph = NewEmptyGraph(e.nowFunc())
	return e
}

// SetBandwidthLookup installs or replaces the live per-device bandwidth callback.
func (e *Engine) SetBandwidthLookup(fn BandwidthLookup) {
	e.mu.Lock()
	e.bwLookup = fn
	e.mu.Unlock()
}

// SetPresenceLookup installs or replaces the live device presence callback.
func (e *Engine) SetPresenceLookup(fn PresenceLookup) {
	e.mu.Lock()
	e.presenceLookup = fn
	e.mu.Unlock()
}

// LLDPListener returns the underlying passive LLDP listener.
func (e *Engine) LLDPListener() *LLDPListener {
	return e.lldp
}

// Graph implements api.TopologyProvider, returning a snapshot of the live topology graph.
func (e *Engine) Graph() any {
	return e.CurrentGraph()
}

// CurrentGraph returns a deep copy of the latest computed Graph.
func (e *Engine) CurrentGraph() *Graph {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.graph == nil {
		return NewEmptyGraph(e.nowFunc())
	}
	return e.graph.Clone()
}

// Start launches the passive LLDP listener, initial topology build, event bus watcher,
// and periodic SNMP polling loop.
func (e *Engine) Start(ctx context.Context) {
	st, _ := e.reg.State()

	// Collect local interface MACs for router self-identification.
	e.discoverLocalRouterMACs()

	if st.Topology.LLDPEnabled && e.lldp != nil {
		var ifaces []string
		for _, n := range st.Networks {
			if n.Enabled && n.Interface != "" {
				ifaces = append(ifaces, n.Interface)
			}
		}
		e.lldp.Start(ctx, ifaces)
	}

	// Build initial graph immediately from declarative state + store.
	e.Rebuild(ctx)

	// Event bus watcher for reactive graph updates.
	if e.bus != nil {
		ch, unsub := e.bus.Subscribe(
			bus.EventConfigApplied,
			bus.EventConfigRolledBack,
			bus.EventDeviceUpserted,
			bus.EventDeviceDeleted,
			bus.EventDeviceDiscovered,
			bus.EventDevicePresenceChanged,
			bus.EventLeaseAcquired,
			bus.EventLeaseReleased,
			bus.EventLeaseExpired,
		)
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			defer unsub()
			for {
				select {
				case <-e.stopCh:
					return
				case <-ctx.Done():
					return
				case _, ok := <-ch:
					if !ok {
						return
					}
					e.Rebuild(ctx)
				}
			}
		}()
	}

	// Periodic SNMP polling loop.
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		// Initial poll shortly after startup.
		_ = e.TriggerPoll(ctx)

		for {
			st, _ := e.reg.State()
			interval := time.Duration(st.Topology.PollIntervalSec) * time.Second
			if interval < 5*time.Second {
				interval = 60 * time.Second
			}
			timer := time.NewTimer(interval)
			select {
			case <-e.stopCh:
				timer.Stop()
				return
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				_ = e.TriggerPoll(ctx)
			}
		}
	}()
}

// Stop halts background polling, bus subscriptions, and the passive LLDP listener.
func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		close(e.stopCh)
	})
	if e.lldp != nil {
		e.lldp.Stop()
	}
	e.wg.Wait()
}

// TriggerPoll implements api.TopologyProvider. It polls all SNMP-enabled InfraNodes
// concurrently, updates port octet rate deltas, and rebuilds the topology graph.
func (e *Engine) TriggerPoll(ctx context.Context) error {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	st, _ := e.reg.State()
	var targets []model.InfraNode
	for _, n := range st.Topology.InfraNodes {
		if n.SNMPEnabled && strings.TrimSpace(n.ManagementIP) != "" {
			targets = append(targets, n)
		}
	}

	var wg sync.WaitGroup
	var resMu sync.Mutex
	results := make(map[string]*InfraPollResult, len(targets))

	// Bound concurrent SNMP polls.
	sem := make(chan struct{}, 8)
	for _, node := range targets {
		wg.Add(1)
		go func(n model.InfraNode) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			pollRes, err := PollInfraNode(ctx, e.walker, n)
			if pollRes == nil {
				pollRes = &InfraPollResult{
					NodeID:   n.ID,
					PolledAt: e.nowFunc(),
					Online:   false,
					Ports:    map[int]*PortInfo{},
				}
				if err != nil {
					pollRes.Error = err.Error()
				}
			}
			resMu.Lock()
			results[n.ID] = pollRes
			resMu.Unlock()
		}(node)
	}
	wg.Wait()

	// Update poll snapshots and compute port traffic rates.
	e.mu.Lock()
	// Prune pollResults for removed infra nodes.
	activeIDs := make(map[string]struct{}, len(st.Topology.InfraNodes))
	for _, n := range st.Topology.InfraNodes {
		activeIDs[n.ID] = struct{}{}
	}
	for id := range e.pollResults {
		if _, ok := activeIDs[id]; !ok {
			delete(e.pollResults, id)
		}
	}
	for id, pr := range results {
		e.pollResults[id] = pr
		if !pr.Online {
			continue
		}
		for ifIdx, port := range pr.Ports {
			key := fmt.Sprintf("%s:%d", id, ifIdx)
			if prev, ok := e.prevCounts[key]; ok {
				dt := pr.PolledAt.Sub(prev.at).Seconds()
				if dt > 0 {
					var rxBps, txBps float64
					if port.InOctets >= prev.inOctets {
						rxBps = float64(port.InOctets-prev.inOctets) * 8.0 / dt
					}
					if port.OutOctets >= prev.outOctets {
						txBps = float64(port.OutOctets-prev.outOctets) * 8.0 / dt
					}
					e.portRates[key] = portRate{rxBps: rxBps, txBps: txBps}
				}
			}
			e.prevCounts[key] = portCounterSnapshot{
				at:        pr.PolledAt,
				inOctets:  port.InOctets,
				outOctets: port.OutOctets,
			}
		}
	}
	e.mu.Unlock()

	e.Rebuild(ctx)
	return ctx.Err()
}

// Rebuild recomputes the topology Graph from current state, SNMP poll snapshots,
// passive LLDP neighbors, telemetry store, and live hooks, emitting EventTopologyUpdated
// if the graph changed.
func (e *Engine) Rebuild(ctx context.Context) *Graph {
	st, _ := e.reg.State()

	var leases []model.Lease
	var discovered []model.DiscoveredDevice
	if e.stores != nil && e.stores.Telemetry != nil {
		if l, err := e.stores.Telemetry.ListLeases(ctx, 0, true); err == nil {
			leases = l
		}
		if d, err := e.stores.Telemetry.ListDiscovered(ctx); err == nil {
			discovered = d
		}
	}

	var passiveLLDP []LLDPNeighbor
	var lldpWarnings []string
	if e.lldp != nil {
		passiveLLDP = e.lldp.Neighbors()
		lldpWarnings = e.lldp.Warnings()
	}

	e.mu.RLock()
	polls := make(map[string]*InfraPollResult, len(e.pollResults))
	for k, v := range e.pollResults {
		polls[k] = v
	}
	rates := make(map[string]portRate, len(e.portRates))
	for k, v := range e.portRates {
		rates[k] = v
	}
	bwFn := e.bwLookup
	presFn := e.presenceLookup
	routerMACs := make(map[string]struct{}, len(e.routerMACs))
	for m := range e.routerMACs {
		routerMACs[m] = struct{}{}
	}
	e.mu.RUnlock()

	g := e.buildGraph(st, leases, discovered, passiveLLDP, lldpWarnings, polls, rates, bwFn, presFn, routerMACs)
	hash := g.ContentHash()

	var changed bool
	e.mu.Lock()
	if hash != e.lastHash {
		e.lastHash = hash
		changed = true
	}
	e.graph = g
	e.mu.Unlock()

	if changed && e.bus != nil {
		e.bus.Publish(bus.Event{
			Type:    bus.EventTopologyUpdated,
			Payload: g.Clone(),
		})
	}
	return g.Clone()
}

func (e *Engine) discoverLocalRouterMACs() {
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ifc := range ifaces {
		if len(ifc.HardwareAddr) == 6 {
			e.routerMACs[strings.ToLower(ifc.HardwareAddr.String())] = struct{}{}
		}
	}
}

// buildGraph executes the Smart Topology Resolver to construct an acyclic graph:
//
//	internet -> router -> networks -> infra hierarchy (switches -> APs) -> client devices
//
// with trunk vs. access port disambiguation and manual override priority.
func (e *Engine) buildGraph(
	st *model.DesiredState,
	leases []model.Lease,
	discovered []model.DiscoveredDevice,
	passiveLLDP []LLDPNeighbor,
	lldpWarnings []string,
	polls map[string]*InfraPollResult,
	rates map[string]portRate,
	bwFn BandwidthLookup,
	presFn PresenceLookup,
	routerMACs map[string]struct{},
) *Graph {
	g := NewEmptyGraph(e.nowFunc())
	g.Warnings = append(g.Warnings, lldpWarnings...)

	nodes := make(map[string]GraphNode)
	parentOf := make(map[string]string) // childNodeID -> parentNodeID (ensures acyclic tree)
	edges := make([]GraphEdge, 0)

	addNode := func(n GraphNode) {
		nodes[n.ID] = n
	}

	wouldCycle := func(src, dst string) bool {
		if src == dst {
			return true
		}
		cur := src
		for cur != "" {
			if cur == dst {
				return true
			}
			cur = parentOf[cur]
		}
		return false
	}

	addEdge := func(edge GraphEdge) bool {
		if edge.Source == "" || edge.Target == "" {
			return false
		}
		if _, already := parentOf[edge.Target]; already {
			return false
		}
		if wouldCycle(edge.Source, edge.Target) {
			g.Warnings = append(g.Warnings, fmt.Sprintf("skipped cyclic edge %s -> %s", edge.Source, edge.Target))
			return false
		}
		if edge.ID == "" {
			edge.ID = edge.Source + "->" + edge.Target
		}
		parentOf[edge.Target] = edge.Source
		edges = append(edges, edge)
		return true
	}

	// 1. Internet & Router root nodes.
	routerName := st.System.Hostname
	if routerName == "" {
		routerName = "jelly"
	}
	addNode(GraphNode{
		ID:     "internet",
		Kind:   NodeKindInternet,
		Name:   "Internet",
		Online: true,
	})
	addNode(GraphNode{
		ID:     "router",
		Kind:   NodeKindRouter,
		Name:   routerName,
		Online: true,
		Metadata: map[string]any{
			"wan_interface": st.System.WANInterface,
			"local_domain":  st.System.LocalDomain,
		},
	})
	addEdge(GraphEdge{
		Source:     "internet",
		Target:     "router",
		Kind:       EdgeKindWAN,
		Port:       st.System.WANInterface,
		SourceType: SourceInferred,
	})

	// 2. LAN Networks / Router Interfaces.
	type netEntry struct {
		cfg    model.Network
		prefix netip.Prefix
		hasPfx bool
	}
	enabledNets := make([]netEntry, 0, len(st.Networks))
	netByID := make(map[string]netEntry)
	netByIface := make(map[string]netEntry)
	routerGWIPs := make(map[string]struct{})

	for _, n := range st.Networks {
		if !n.Enabled {
			continue
		}
		ne := netEntry{cfg: n}
		if n.IPv4CIDR != "" {
			if pfx, err := netip.ParsePrefix(n.IPv4CIDR); err == nil {
				ne.prefix = pfx
				ne.hasPfx = true
			}
		}
		if n.IPv4Gateway != "" {
			routerGWIPs[n.IPv4Gateway] = struct{}{}
		}
		enabledNets = append(enabledNets, ne)
		netByID[n.ID] = ne
		if n.Interface != "" {
			netByIface[n.Interface] = ne
		}

		netName := n.Name
		if netName == "" {
			netName = n.ID
		}
		meta := map[string]any{
			"network_id": n.ID,
			"interface":  n.Interface,
		}
		if n.IPv4CIDR != "" {
			meta["ipv4_cidr"] = n.IPv4CIDR
		}
		if n.IPv6Prefix != "" {
			meta["ipv6_prefix"] = n.IPv6Prefix
		}
		netNodeID := "net:" + n.ID
		addNode(GraphNode{
			ID:       netNodeID,
			Kind:     NodeKindNetwork,
			Name:     netName,
			IP:       n.IPv4Gateway,
			Online:   true,
			Metadata: meta,
		})
		addEdge(GraphEdge{
			Source:     "router",
			Target:     netNodeID,
			Kind:       EdgeKindInterface,
			Port:       n.Interface,
			SourceType: SourceInferred,
		})
	}

	resolveNetworkNodeForIP := func(ipStr, netID, iface string) string {
		if netID != "" {
			if _, ok := netByID[netID]; ok {
				return "net:" + netID
			}
		}
		if iface != "" {
			if ne, ok := netByIface[iface]; ok {
				return "net:" + ne.cfg.ID
			}
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil && addr.Is4() {
			for _, ne := range enabledNets {
				if ne.hasPfx && ne.prefix.Contains(addr) {
					return "net:" + ne.cfg.ID
				}
			}
		}
		if len(enabledNets) == 1 {
			return "net:" + enabledNets[0].cfg.ID
		}
		return "router"
	}

	// 3. Prepare Infrastructure Nodes (Switches, APs, Manual Infra).
	infraByID := make(map[string]model.InfraNode, len(st.Topology.InfraNodes))
	infraMACs := make(map[string]string)   // mac -> infraID
	infraIPs := make(map[string]string)    // mgmtIP -> infraID
	infraNames := make(map[string]string)  // lower(name or id) -> infraID
	infraLLDPIface := make(map[string]LLDPNeighbor) // infraID -> passive LLDP heard on router

	for _, in := range st.Topology.InfraNodes {
		infraByID[in.ID] = in
		infraNames[strings.ToLower(in.ID)] = in.ID
		if in.Name != "" {
			infraNames[strings.ToLower(in.Name)] = in.ID
		}
		if in.ManagementIP != "" {
			infraIPs[strings.TrimSpace(in.ManagementIP)] = in.ID
		}
		if pr, ok := polls[in.ID]; ok {
			if pr.BridgeMAC != "" {
				infraMACs[pr.BridgeMAC] = in.ID
			}
			for _, p := range pr.Ports {
				if p.MAC != "" {
					infraMACs[p.MAC] = in.ID
				}
			}
		}
	}

	// Also match known devices whose reservation IP equals an InfraNode's ManagementIP to capture their MACs.
	for _, d := range st.Devices {
		for _, r := range d.Reservations {
			if infraID, ok := infraIPs[r.IPv4]; ok {
				for _, m := range d.MACs {
					infraMACs[strings.ToLower(m)] = infraID
				}
			}
		}
	}

	matchInfra := func(sysName, chassisMAC, chassisID, mgmtIP string) string {
		if mgmtIP != "" {
			if id, ok := infraIPs[strings.TrimSpace(mgmtIP)]; ok {
				return id
			}
		}
		if chassisMAC != "" {
			if id, ok := infraMACs[strings.ToLower(chassisMAC)]; ok {
				return id
			}
		}
		if chassisID != "" {
			if id, ok := infraMACs[strings.ToLower(chassisID)]; ok {
				return id
			}
		}
		if sysName != "" {
			low := strings.ToLower(strings.TrimSpace(sysName))
			if id, ok := infraNames[low]; ok {
				return id
			}
			// Match bare hostname before first dot (e.g. "zyxel-ap.a" -> "zyxel-ap").
			if dot := strings.IndexByte(low, '.'); dot > 0 {
				if id, ok := infraNames[low[:dot]]; ok {
					return id
				}
			}
		}
		return ""
	}

	isRouterNeighbor := func(sysName, chassisMAC, mgmtIP string) bool {
		if chassisMAC != "" {
			if _, ok := routerMACs[strings.ToLower(chassisMAC)]; ok {
				return true
			}
		}
		if mgmtIP != "" {
			if _, ok := routerGWIPs[strings.TrimSpace(mgmtIP)]; ok {
				return true
			}
		}
		if sysName != "" {
			low := strings.ToLower(strings.TrimSpace(sysName))
			rLow := strings.ToLower(routerName)
			if low == rLow || (st.System.LocalDomain != "" && low == rLow+"."+strings.ToLower(st.System.LocalDomain)) {
				return true
			}
		}
		return false
	}

	// Match passive LLDP neighbors heard directly on router interfaces.
	for _, ln := range passiveLLDP {
		if id := matchInfra(ln.SystemName, ln.ChassisMAC, ln.ChassisID, ln.ManagementIP); id != "" {
			infraLLDPIface[id] = ln
			if ln.ChassisMAC != "" {
				infraMACs[ln.ChassisMAC] = id
			}
			if ln.SrcMAC != "" {
				infraMACs[ln.SrcMAC] = id
			}
		}
	}

	// Create GraphNodes for every configured InfraNode.
	for _, in := range st.Topology.InfraNodes {
		kind := normalizeInfraKind(in.Kind)
		online := true
		mac := ""
		portCount := 0
		vendor := in.Vendor
		meta := map[string]any{
			"infra_id":     in.ID,
			"snmp_enabled": in.SNMPEnabled,
		}
		if in.Notes != "" {
			meta["notes"] = in.Notes
		}
		if len(in.PortLabels) > 0 {
			meta["port_labels"] = in.PortLabels
		}

		if pr, ok := polls[in.ID]; ok {
			online = pr.Online
			mac = pr.BridgeMAC
			portCount = len(pr.Ports)
			meta["last_polled"] = pr.PolledAt
			if pr.Error != "" {
				meta["snmp_error"] = pr.Error
				g.Warnings = append(g.Warnings, fmt.Sprintf("snmp poll %s (%s): %s", in.Name, in.ManagementIP, pr.Error))
			}
			if len(pr.WiFiClients) > 0 {
				meta["wifi_client_count"] = len(pr.WiFiClients)
			}
		}
		if ln, ok := infraLLDPIface[in.ID]; ok {
			if mac == "" {
				mac = ln.ChassisMAC
			}
			if vendor == "" && ln.Vendor != "" {
				vendor = ln.Vendor
			}
			if ln.SystemDescription != "" {
				meta["lldp_sys_descr"] = ln.SystemDescription
			}
			if ln.PortVLANID > 0 {
				meta["pvid"] = ln.PortVLANID
			}
		}

		name := in.Name
		if name == "" {
			name = in.ID
		}
		addNode(GraphNode{
			ID:        "infra:" + in.ID,
			Kind:      kind,
			Name:      name,
			Vendor:    vendor,
			IP:        in.ManagementIP,
			MAC:       mac,
			Online:    online,
			PortCount: portCount,
			Metadata:  meta,
		})
	}

	// 4. Resolve InfraNode Uplinks & Hierarchy (Router/Networks -> Switches -> APs).
	// Collect LLDP-MIB links between InfraNodes and between InfraNodes and Router.
	type infraLLDPLink struct {
		fromID       string
		toID         string
		fromIfIndex  int
		fromPortName string
		toPortName   string
		speedMbps    int
	}
	var lldpLinks []infraLLDPLink
	routerUplinkByInfra := make(map[string]SNMPLLDPNeighbor)
	// trunkPorts tracks ports on an InfraNode that connect to another InfraNode or Router.
	trunkPorts := make(map[string]map[int]bool) // infraID -> ifIndex -> true
	markTrunk := func(infraID string, ifIdx int) {
		if ifIdx <= 0 {
			return
		}
		if trunkPorts[infraID] == nil {
			trunkPorts[infraID] = make(map[int]bool)
		}
		trunkPorts[infraID][ifIdx] = true
	}

	for _, in := range st.Topology.InfraNodes {
		pr, ok := polls[in.ID]
		if !ok || !pr.Online {
			continue
		}
		// Mark configured UplinkPort as trunk.
		if in.UplinkPort != "" {
			if idx := matchPortIndex(pr.Ports, in.PortLabels, in.UplinkPort); idx > 0 {
				markTrunk(in.ID, idx)
			}
		}

		for _, nb := range pr.LLDPNeighbors {
			if isRouterNeighbor(nb.RemoteSysName, nb.RemoteChassisMAC, "") {
				routerUplinkByInfra[in.ID] = nb
				markTrunk(in.ID, nb.LocalIfIndex)
				continue
			}
			targetID := matchInfra(nb.RemoteSysName, nb.RemoteChassisMAC, nb.RemoteChassisID, "")
			if targetID != "" && targetID != in.ID {
				markTrunk(in.ID, nb.LocalIfIndex)
				spd := 0
				if p, ok := pr.Ports[nb.LocalIfIndex]; ok {
					spd = p.SpeedMbps
				}
				remotePort := nb.RemotePortID
				if remotePort == "" {
					remotePort = nb.RemotePortDesc
				}
				lldpLinks = append(lldpLinks, infraLLDPLink{
					fromID:       in.ID,
					toID:         targetID,
					fromIfIndex:  nb.LocalIfIndex,
					fromPortName: formatPortLabel(in, nb.LocalIfIndex, nb.LocalPortNum, nb.LocalPortName),
					toPortName:   remotePort,
					speedMbps:    spd,
				})
			}
		}
	}

	findLLDPLinkBetween := func(parentID, childID string) (port, remotePort string, speedMbps int, ifIdx int, found bool) {
		// Prefer link reported by parent pointing to child.
		for _, l := range lldpLinks {
			if l.fromID == parentID && l.toID == childID {
				return l.fromPortName, l.toPortName, l.speedMbps, l.fromIfIndex, true
			}
		}
		// Fallback to reverse link reported by child pointing to parent.
		for _, l := range lldpLinks {
			if l.fromID == childID && l.toID == parentID {
				return l.toPortName, l.fromPortName, l.speedMbps, 0, true
			}
		}
		return "", "", 0, 0, false
	}

	placedInfra := make(map[string]bool)
	infraDepth := make(map[string]int)

	// Step 4a: Place InfraNodes with explicit ParentNodeID == "router", or heard directly by router LLDP (when no infra parent set).
	placeToRouter := func(in model.InfraNode) {
		var targetNet string
		var srcPort, remPort string
		var speed int
		srcType := SourceManual
		if in.ParentNodeID == "" {
			srcType = SourceInferred
		}

		if ln, ok := infraLLDPIface[in.ID]; ok {
			targetNet = resolveNetworkNodeForIP(in.ManagementIP, "", ln.Interface)
			srcPort = ln.Interface
			remPort = ln.PortID
			srcType = SourceLLDP
		} else {
			targetNet = resolveNetworkNodeForIP(in.ManagementIP, "", "")
		}

		if rnb, ok := routerUplinkByInfra[in.ID]; ok {
			if srcPort == "" {
				srcPort = rnb.RemotePortID
			}
			remPort = formatPortLabel(in, rnb.LocalIfIndex, rnb.LocalPortNum, rnb.LocalPortName)
			if pr := polls[in.ID]; pr != nil {
				if p := pr.Ports[rnb.LocalIfIndex]; p != nil {
					speed = p.SpeedMbps
				}
			}
			srcType = SourceLLDP
		} else if remPort == "" && in.UplinkPort != "" {
			remPort = in.UplinkPort
		}

		var rxBps, txBps float64
		if rnb, ok := routerUplinkByInfra[in.ID]; ok {
			if rt, ok := rates[fmt.Sprintf("%s:%d", in.ID, rnb.LocalIfIndex)]; ok {
				rxBps, txBps = rt.rxBps, rt.txBps
			}
		}

		if addEdge(GraphEdge{
			Source:     targetNet,
			Target:     "infra:" + in.ID,
			Kind:       EdgeKindUplink,
			Port:       srcPort,
			RemotePort: remPort,
			SpeedMbps:  speed,
			RxBps:      rxBps,
			TxBps:      txBps,
			SourceType: srcType,
		}) {
			placedInfra[in.ID] = true
			infraDepth[in.ID] = 1
		}
	}

	// Deterministic ordering of InfraNodes.
	sortedInfra := append([]model.InfraNode(nil), st.Topology.InfraNodes...)
	sort.Slice(sortedInfra, func(i, j int) bool { return sortedInfra[i].ID < sortedInfra[j].ID })

	for _, in := range sortedInfra {
		if in.ParentNodeID == "router" {
			placeToRouter(in)
		} else if in.ParentNodeID == "" {
			if _, heard := infraLLDPIface[in.ID]; heard {
				placeToRouter(in)
			} else if _, seesRouter := routerUplinkByInfra[in.ID]; seesRouter {
				placeToRouter(in)
			}
		}
	}

	// Step 4b: Iteratively place remaining InfraNodes via explicit ParentNodeID or LLDP-MIB from already-placed InfraNodes.
	// If no top-level switch was placed yet, promote switches with no parent before APs so switch->AP LLDP resolves properly.
	for progress := true; progress; {
		progress = false

		// First: explicit ParentNodeID pointing to an already-placed infra node.
		for _, in := range sortedInfra {
			if placedInfra[in.ID] || in.ParentNodeID == "" || in.ParentNodeID == "router" {
				continue
			}
			if !placedInfra[in.ParentNodeID] {
				continue
			}
			port, remPort, speed, parentIfIdx, hasLLDP := findLLDPLinkBetween(in.ParentNodeID, in.ID)
			srcType := SourceManual
			if hasLLDP {
				srcType = SourceLLDP
			} else {
				port = in.UplinkPort
			}
			var rxBps, txBps float64
			if parentIfIdx > 0 {
				if rt, ok := rates[fmt.Sprintf("%s:%d", in.ParentNodeID, parentIfIdx)]; ok {
					rxBps, txBps = rt.rxBps, rt.txBps
				}
			}
			if addEdge(GraphEdge{
				Source:     "infra:" + in.ParentNodeID,
				Target:     "infra:" + in.ID,
				Kind:       EdgeKindUplink,
				Port:       port,
				RemotePort: remPort,
				SpeedMbps:  speed,
				RxBps:      rxBps,
				TxBps:      txBps,
				SourceType: srcType,
			}) {
				placedInfra[in.ID] = true
				infraDepth[in.ID] = infraDepth[in.ParentNodeID] + 1
				progress = true
			}
		}

		// Second: LLDP-MIB links from already-placed infra nodes to unplaced infra nodes (without conflicting ParentNodeID).
		for _, in := range sortedInfra {
			if placedInfra[in.ID] || in.ParentNodeID != "" {
				continue
			}
			for _, candidateParent := range sortedInfra {
				if !placedInfra[candidateParent.ID] || candidateParent.ID == in.ID {
					continue
				}
				port, remPort, speed, parentIfIdx, hasLLDP := findLLDPLinkBetween(candidateParent.ID, in.ID)
				if !hasLLDP {
					continue
				}
				var rxBps, txBps float64
				if parentIfIdx > 0 {
					if rt, ok := rates[fmt.Sprintf("%s:%d", candidateParent.ID, parentIfIdx)]; ok {
						rxBps, txBps = rt.rxBps, rt.txBps
					}
				}
				if addEdge(GraphEdge{
					Source:     "infra:" + candidateParent.ID,
					Target:     "infra:" + in.ID,
					Kind:       EdgeKindUplink,
					Port:       port,
					RemotePort: remPort,
					SpeedMbps:  speed,
					RxBps:      rxBps,
					TxBps:      txBps,
					SourceType: SourceLLDP,
				}) {
					placedInfra[in.ID] = true
					infraDepth[in.ID] = infraDepth[candidateParent.ID] + 1
					progress = true
					break
				}
			}
		}

		// Third: if no progress and unplaced switches remain with ParentNodeID == "", root a switch at router so downstream APs can hang off it via LLDP.
		if !progress {
			for _, in := range sortedInfra {
				if placedInfra[in.ID] || in.ParentNodeID != "" {
					continue
				}
				if normalizeInfraKind(in.Kind) == NodeKindSwitch {
					placeToRouter(in)
					progress = true
					break
				}
			}
		}
	}

	// Step 4c: Any remaining unplaced InfraNodes attach directly to their network/router.
	for _, in := range sortedInfra {
		if !placedInfra[in.ID] {
			placeToRouter(in)
		}
	}

	// 5. Build client index (known devices + leases + discovered devices).
	leaseByMAC := make(map[string]model.Lease)
	for _, l := range leases {
		m := strings.ToLower(strings.TrimSpace(l.MAC))
		if m == "" {
			continue
		}
		if prev, exists := leaseByMAC[m]; !exists || (l.Family == 4 && prev.Family != 4) {
			leaseByMAC[m] = l
		}
	}
	discByMAC := make(map[string]model.DiscoveredDevice)
	for _, d := range discovered {
		m := strings.ToLower(strings.TrimSpace(d.MAC))
		if m != "" {
			discByMAC[m] = d
		}
	}

	devByID := make(map[string]model.Device, len(st.Devices))
	devByMAC := make(map[string]string) // mac -> deviceID
	infraDeviceIDs := make(map[string]bool)

	for _, d := range st.Devices {
		devByID[d.ID] = d
		isInfra := false
		for _, r := range d.Reservations {
			if _, ok := infraIPs[r.IPv4]; ok {
				isInfra = true
			}
		}
		for _, m := range d.MACs {
			nm := strings.ToLower(m)
			if _, ok := infraMACs[nm]; ok {
				isInfra = true
			}
			devByMAC[nm] = d.ID
		}
		if isInfra {
			infraDeviceIDs[d.ID] = true
		}
	}

	// Build GraphNodes for all known non-infra devices.
	deviceIP := make(map[string]string)
	deviceNetID := make(map[string]string)
	deviceIface := make(map[string]string)

	for _, d := range st.Devices {
		if infraDeviceIDs[d.ID] {
			continue
		}
		primaryMAC := ""
		if len(d.MACs) > 0 {
			primaryMAC = strings.ToLower(d.MACs[0])
		}
		ip := ""
		netID := ""
		iface := ""
		vendor := ""
		online := false

		for _, r := range d.Reservations {
			if r.IPv4 != "" && ip == "" {
				ip = r.IPv4
				netID = r.NetworkID
			}
		}
		for _, m := range d.MACs {
			nm := strings.ToLower(m)
			if l, ok := leaseByMAC[nm]; ok {
				if ip == "" && l.IP != "" {
					ip = l.IP
				}
				if netID == "" && l.NetworkID != "" {
					netID = l.NetworkID
				}
			}
			if disc, ok := discByMAC[nm]; ok {
				if disc.Online {
					online = true
				}
				if ip == "" && disc.LastIPv4 != "" {
					ip = disc.LastIPv4
				}
				if netID == "" && disc.NetworkID != "" {
					netID = disc.NetworkID
				}
				if iface == "" && disc.Interface != "" {
					iface = disc.Interface
				}
				if vendor == "" && disc.Vendor != "" {
					vendor = disc.Vendor
				}
			}
			if presFn != nil {
				if pOnline, pIP, pIf, pVend := presFn(d.ID, nm); pOnline || pIP != "" || pIf != "" || pVend != "" {
					if pOnline {
						online = true
					}
					if ip == "" && pIP != "" {
						ip = pIP
					}
					if iface == "" && pIf != "" {
						iface = pIf
					}
					if vendor == "" && pVend != "" {
						vendor = pVend
					}
				}
			}
		}

		var rxBps, txBps float64
		if bwFn != nil {
			rxBps, txBps = bwFn(d.ID, primaryMAC, ip)
		}

		name := d.DisplayName
		if name == "" {
			name = d.Hostname
		}
		var meta map[string]any
		if d.DeviceType != "" || d.Hostname != "" {
			meta = map[string]any{
				"hostname": d.Hostname,
			}
			if d.DeviceType != "" {
				meta["device_type"] = d.DeviceType
			}
		}

		deviceIP[d.ID] = ip
		deviceNetID[d.ID] = netID
		deviceIface[d.ID] = iface

		addNode(GraphNode{
			ID:       "device:" + d.ID,
			Kind:     NodeKindDevice,
			Name:     name,
			Vendor:   vendor,
			IP:       ip,
			MAC:      primaryMAC,
			Online:   online,
			Groups:   append([]string(nil), d.Groups...),
			RxBps:    rxBps,
			TxBps:    txBps,
			Metadata: meta,
		})
	}

	// Helper to resolve any client MAC to its GraphNode ID (creating an unknown node if needed).
	ensureClientNode := func(mac string) (nodeID string, ok bool) {
		nm := strings.ToLower(strings.TrimSpace(mac))
		if nm == "" {
			return "", false
		}
		if _, isRouter := routerMACs[nm]; isRouter {
			return "", false
		}
		if _, isInfra := infraMACs[nm]; isInfra {
			return "", false
		}
		if devID, known := devByMAC[nm]; known {
			if infraDeviceIDs[devID] {
				return "", false
			}
			return "device:" + devID, true
		}
		uid := "unknown:" + nm
		if _, exists := nodes[uid]; !exists {
			disc := discByMAC[nm]
			lease := leaseByMAC[nm]
			ip := disc.LastIPv4
			if ip == "" {
				ip = lease.IP
			}
			name := disc.ObservedHostname
			if name == "" {
				name = lease.Hostname
			}
			if name == "" {
				name = nm
			}
			online := disc.Online
			vendor := disc.Vendor
			if presFn != nil {
				pOnline, pIP, _, pVend := presFn("", nm)
				if pOnline {
					online = true
				}
				if ip == "" && pIP != "" {
					ip = pIP
				}
				if vendor == "" && pVend != "" {
					vendor = pVend
				}
			}
			var rxBps, txBps float64
			if bwFn != nil {
				rxBps, txBps = bwFn("", nm, ip)
			}
			addNode(GraphNode{
				ID:     uid,
				Kind:   NodeKindUnknown,
				Name:   name,
				Vendor: vendor,
				IP:     ip,
				MAC:    nm,
				Online: online,
				RxBps:  rxBps,
				TxBps:  txBps,
			})
		}
		return uid, true
	}

	// Ensure all unknown discovered devices exist as nodes.
	for _, disc := range discovered {
		if disc.DeviceID != "" {
			continue
		}
		ensureClientNode(disc.MAC)
	}

	// 6. Client Attachment with Strict Priority & Trunk vs. Access Port Disambiguation!
	claimedClients := make(map[string]string) // clientNodeID -> attachedInfraID (or "router")
	claimedMACs := make(map[string]string)    // mac -> attachedInfraID

	// Step 6a: Explicit ManualDeviceLinks (HIGHEST PRIORITY).
	for _, link := range st.Topology.DeviceLinks {
		if infraDeviceIDs[link.DeviceID] {
			continue
		}
		dev, ok := devByID[link.DeviceID]
		if !ok {
			continue
		}
		targetNodeID := "device:" + dev.ID
		var sourceNodeID string
		if link.InfraNodeID == "router" {
			sourceNodeID = "router"
		} else if _, ok := infraByID[link.InfraNodeID]; ok {
			sourceNodeID = "infra:" + link.InfraNodeID
		} else {
			continue
		}

		edgeKind := EdgeKindManual
		switch strings.ToLower(strings.TrimSpace(link.ConnectionType)) {
		case "wired":
			edgeKind = EdgeKindWired
		case "wifi":
			edgeKind = EdgeKindWiFi
		}

		nd := nodes[targetNodeID]
		if addEdge(GraphEdge{
			Source:     sourceNodeID,
			Target:     targetNodeID,
			Kind:       edgeKind,
			Port:       link.Port,
			SSID:       link.SSID,
			RxBps:      nd.RxBps,
			TxBps:      nd.TxBps,
			SourceType: SourceManual,
		}) {
			claimedClients[targetNodeID] = link.InfraNodeID
			for _, m := range dev.MACs {
				claimedMACs[strings.ToLower(m)] = link.InfraNodeID
			}
		}
	}

	// Step 6b: Zyxel AP Wireless Client Tables (leaf wireless associations).
	for _, in := range sortedInfra {
		pr, ok := polls[in.ID]
		if !ok || !pr.Online || len(pr.WiFiClients) == 0 {
			continue
		}
		for _, wc := range pr.WiFiClients {
			clientNodeID, valid := ensureClientNode(wc.MAC)
			if !valid {
				continue
			}
			if _, already := claimedClients[clientNodeID]; already {
				continue
			}
			// Mark client online when actively associated to an AP.
			nd := nodes[clientNodeID]
			nd.Online = true
			nodes[clientNodeID] = nd

			if addEdge(GraphEdge{
				Source:     "infra:" + in.ID,
				Target:     clientNodeID,
				Kind:       EdgeKindWiFi,
				SSID:       wc.SSID,
				Band:       wc.Band,
				RSSI:       wc.RSSI,
				RxBps:      nd.RxBps,
				TxBps:      nd.TxBps,
				SourceType: SourceSNMP,
			}) {
				claimedClients[clientNodeID] = in.ID
				claimedMACs[strings.ToLower(wc.MAC)] = in.ID
				if devID, known := devByMAC[strings.ToLower(wc.MAC)]; known {
					for _, m := range devByID[devID].MACs {
						claimedMACs[strings.ToLower(m)] = in.ID
					}
				}
			}
		}
	}

	// Step 6c: SNMP FDB (BRIDGE-MIB / Q-BRIDGE-MIB) in bottom-up order (deepest infra node first)
	// with Trunk vs. Access Port Disambiguation!
	infraByDepthDesc := append([]model.InfraNode(nil), sortedInfra...)
	sort.SliceStable(infraByDepthDesc, func(i, j int) bool {
		di := infraDepth[infraByDepthDesc[i].ID]
		dj := infraDepth[infraByDepthDesc[j].ID]
		if di != dj {
			return di > dj
		}
		return infraByDepthDesc[i].ID < infraByDepthDesc[j].ID
	})

	isDescendantInfra := func(ancestorID, candidateID string) bool {
		if ancestorID == "" || candidateID == "" || ancestorID == candidateID {
			return false
		}
		cur := "infra:" + candidateID
		target := "infra:" + ancestorID
		for cur != "" {
			if cur == target {
				return true
			}
			cur = parentOf[cur]
		}
		return false
	}

	for _, in := range infraByDepthDesc {
		pr, ok := polls[in.ID]
		if !ok || !pr.Online || len(pr.FDB) == 0 {
			continue
		}

		// Detect additional trunk ports dynamically:
		// If a port sees the MAC of another InfraNode, the router, or any MAC already claimed
		// by a downstream InfraNode (e.g. a Zyxel AP or child switch), that port is a TRUNK port!
		for _, fdb := range pr.FDB {
			mac := strings.ToLower(fdb.MAC)
			if _, isRouter := routerMACs[mac]; isRouter {
				markTrunk(in.ID, fdb.IfIndex)
				continue
			}
			if otherInfra, isInfra := infraMACs[mac]; isInfra && otherInfra != in.ID {
				markTrunk(in.ID, fdb.IfIndex)
				continue
			}
			if claimedBy, ok := claimedMACs[mac]; ok && claimedBy != in.ID {
				if isDescendantInfra(in.ID, claimedBy) {
					markTrunk(in.ID, fdb.IfIndex)
				}
			}
		}

		// Attach unclaimed clients seen on non-trunk access ports.
		for _, fdb := range pr.FDB {
			if trunkPorts[in.ID][fdb.IfIndex] {
				continue
			}
			clientNodeID, valid := ensureClientNode(fdb.MAC)
			if !valid {
				continue
			}
			if _, already := claimedClients[clientNodeID]; already {
				continue
			}

			nd := nodes[clientNodeID]
			nd.Online = true
			nodes[clientNodeID] = nd

			portLabel := formatPortLabel(in, fdb.IfIndex, fdb.BridgePort, fdb.PortName)
			speed := 0
			if p, ok := pr.Ports[fdb.IfIndex]; ok {
				speed = p.SpeedMbps
			}
			rxBps, txBps := nd.RxBps, nd.TxBps
			if rxBps == 0 && txBps == 0 {
				if rt, ok := rates[fmt.Sprintf("%s:%d", in.ID, fdb.IfIndex)]; ok {
					rxBps, txBps = rt.rxBps, rt.txBps
				}
			}

			if addEdge(GraphEdge{
				Source:     "infra:" + in.ID,
				Target:     clientNodeID,
				Kind:       EdgeKindWired,
				Port:       portLabel,
				SpeedMbps:  speed,
				RxBps:      rxBps,
				TxBps:      txBps,
				SourceType: SourceSNMP,
			}) {
				claimedClients[clientNodeID] = in.ID
				claimedMACs[strings.ToLower(fdb.MAC)] = in.ID
				if devID, known := devByMAC[strings.ToLower(fdb.MAC)]; known {
					for _, m := range devByID[devID].MACs {
						claimedMACs[strings.ToLower(m)] = in.ID
					}
				}
			}
		}
	}

	// Step 6d: Fallback attachment for unclaimed known devices & unknown discovered devices
	// directly to their matching LAN network (or router).
	for _, d := range st.Devices {
		if infraDeviceIDs[d.ID] {
			continue
		}
		clientNodeID := "device:" + d.ID
		if _, already := claimedClients[clientNodeID]; already {
			continue
		}
		parent := resolveNetworkNodeForIP(deviceIP[d.ID], deviceNetID[d.ID], deviceIface[d.ID])
		nd := nodes[clientNodeID]
		addEdge(GraphEdge{
			Source:     parent,
			Target:     clientNodeID,
			Kind:       EdgeKindWired,
			RxBps:      nd.RxBps,
			TxBps:      nd.TxBps,
			SourceType: SourceInferred,
		})
	}

	for id, nd := range nodes {
		if nd.Kind != NodeKindUnknown {
			continue
		}
		if _, already := parentOf[id]; already {
			continue
		}
		disc := discByMAC[nd.MAC]
		lease := leaseByMAC[nd.MAC]
		netID := disc.NetworkID
		if netID == "" {
			netID = lease.NetworkID
		}
		parent := resolveNetworkNodeForIP(nd.IP, netID, disc.Interface)
		addEdge(GraphEdge{
			Source:     parent,
			Target:     id,
			Kind:       EdgeKindWired,
			RxBps:      nd.RxBps,
			TxBps:      nd.TxBps,
			SourceType: SourceInferred,
		})
	}

	// Assemble final Graph.
	g.Nodes = make([]GraphNode, 0, len(nodes))
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, n)
	}
	g.Edges = edges
	g.Normalize()
	return g
}

func normalizeInfraKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "switch":
		return NodeKindSwitch
	case "ap", "access_point", "wifi":
		return NodeKindAP
	case "router":
		return NodeKindRouter
	default:
		return NodeKindSwitch
	}
}

func formatPortLabel(in model.InfraNode, ifIdx, bridgePort int, portName string) string {
	base := strings.TrimSpace(portName)
	if base == "" && ifIdx > 0 {
		base = fmt.Sprintf("port-%d", ifIdx)
	}
	var label string
	if len(in.PortLabels) > 0 {
		if v, ok := in.PortLabels[base]; ok && v != "" {
			label = v
		} else if v, ok := in.PortLabels[strings.ToLower(base)]; ok && v != "" {
			label = v
		} else if ifIdx > 0 && in.PortLabels[strconv.Itoa(ifIdx)] != "" {
			label = in.PortLabels[strconv.Itoa(ifIdx)]
		} else if bridgePort > 0 && in.PortLabels[strconv.Itoa(bridgePort)] != "" {
			label = in.PortLabels[strconv.Itoa(bridgePort)]
		}
	}
	if label == "" {
		return base
	}
	if base == "" || strings.EqualFold(base, label) {
		return label
	}
	return fmt.Sprintf("%s (%s)", base, label)
}

func matchPortIndex(ports map[int]*PortInfo, labels map[string]string, target string) int {
	t := strings.TrimSpace(target)
	if t == "" {
		return 0
	}
	if idx, err := strconv.Atoi(t); err == nil {
		if _, ok := ports[idx]; ok {
			return idx
		}
	}
	for idx, p := range ports {
		if strings.EqualFold(p.Name, t) || strings.EqualFold(p.Descr, t) || strings.EqualFold(p.Alias, t) {
			return idx
		}
		if lbl, ok := labels[strconv.Itoa(idx)]; ok && strings.EqualFold(lbl, t) {
			return idx
		}
		if lbl, ok := labels[p.Name]; ok && strings.EqualFold(lbl, t) {
			return idx
		}
	}
	return 0
}
