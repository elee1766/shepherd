package topology

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

type resolveInput struct {
	now          time.Time
	state        *model.DesiredState
	leases       []model.Lease
	discovered   []model.DiscoveredDevice
	passiveLLDP  []LLDPNeighbor
	lldpWarnings []string
	polls        map[string]*InfraPollResult
	rates        map[string]portRate
	bwLookup     BandwidthLookup
	presLookup   PresenceLookup
	routerMACs   map[string]struct{}
}

type netEntry struct {
	cfg    model.Network
	prefix netip.Prefix
	hasPfx bool
}

type infraLLDPLink struct {
	fromID       string
	toID         string
	fromIfIndex  int
	fromPortName string
	toPortName   string
	speedMbps    int
}

// graphResolver executes the Smart Topology Resolver to construct an acyclic graph:
//
//	internet -> router -> networks -> infra hierarchy (switches -> APs) -> client devices
//
// with trunk vs. access port disambiguation and manual override priority.
type graphResolver struct {
	in         resolveInput
	graph      *Graph
	routerName string

	nodes    map[string]GraphNode
	parentOf map[string]string // childNodeID -> parentNodeID (ensures acyclic tree)
	edges    []GraphEdge

	enabledNets []netEntry
	netByID     map[string]netEntry
	netByIface  map[string]netEntry
	routerGWIPs map[string]struct{}

	sortedInfra    []model.InfraNode
	infraByID      map[string]model.InfraNode
	infraMACs      map[string]string // mac -> infraID
	infraIPs       map[string]string // mgmtIP -> infraID
	infraNames     map[string]string // lower(name or id) -> infraID
	infraLLDPIface map[string]LLDPNeighbor
	trunkPorts     map[string]map[int]bool // infraID -> ifIndex -> true
	infraDepth     map[string]int

	leaseByMAC     map[string]model.Lease
	discByMAC      map[string]model.DiscoveredDevice
	devByID        map[string]model.Device
	devByMAC       map[string]string // mac -> deviceID
	infraDeviceIDs map[string]bool
	deviceIP       map[string]string
	deviceNetID    map[string]string
	deviceIface    map[string]string

	claimedClients map[string]string // clientNodeID -> attachedInfraID (or "router")
	claimedMACs    map[string]string // mac -> attachedInfraID
}

func resolveGraph(in resolveInput) *Graph {
	r := &graphResolver{
		in:             in,
		graph:          NewEmptyGraph(in.now),
		nodes:          make(map[string]GraphNode),
		parentOf:       make(map[string]string),
		netByID:        make(map[string]netEntry),
		netByIface:     make(map[string]netEntry),
		routerGWIPs:    make(map[string]struct{}),
		infraByID:      make(map[string]model.InfraNode, len(in.state.Topology.InfraNodes)),
		infraMACs:      make(map[string]string),
		infraIPs:       make(map[string]string),
		infraNames:     make(map[string]string),
		infraLLDPIface: make(map[string]LLDPNeighbor),
		trunkPorts:     make(map[string]map[int]bool),
		infraDepth:     make(map[string]int),
		leaseByMAC:     make(map[string]model.Lease),
		discByMAC:      make(map[string]model.DiscoveredDevice),
		devByID:        make(map[string]model.Device, len(in.state.Devices)),
		devByMAC:       make(map[string]string),
		infraDeviceIDs: make(map[string]bool),
		deviceIP:       make(map[string]string),
		deviceNetID:    make(map[string]string),
		deviceIface:    make(map[string]string),
		claimedClients: make(map[string]string),
		claimedMACs:    make(map[string]string),
	}
	return r.resolve()
}

func (r *graphResolver) resolve() *Graph {
	r.graph.Warnings = append(r.graph.Warnings, r.in.lldpWarnings...)

	r.addRootAndNetworks()
	r.indexAndAddInfraNodes()
	r.resolveInfraHierarchy()
	r.buildClientNodes()
	r.attachClients()

	r.graph.Nodes = make([]GraphNode, 0, len(r.nodes))
	for _, n := range r.nodes {
		r.graph.Nodes = append(r.graph.Nodes, n)
	}
	r.graph.Edges = r.edges
	r.graph.Normalize()
	return r.graph
}

func (r *graphResolver) addNode(n GraphNode) {
	r.nodes[n.ID] = n
}

func (r *graphResolver) wouldCycle(src, dst string) bool {
	if src == dst {
		return true
	}
	for cur := src; cur != ""; cur = r.parentOf[cur] {
		if cur == dst {
			return true
		}
	}
	return false
}

func (r *graphResolver) addEdge(edge GraphEdge) bool {
	if edge.Source == "" || edge.Target == "" {
		return false
	}
	if _, already := r.parentOf[edge.Target]; already {
		return false
	}
	if r.wouldCycle(edge.Source, edge.Target) {
		r.graph.Warnings = append(r.graph.Warnings, fmt.Sprintf("skipped cyclic edge %s -> %s", edge.Source, edge.Target))
		return false
	}
	if edge.ID == "" {
		edge.ID = edge.Source + "->" + edge.Target
	}
	r.parentOf[edge.Target] = edge.Source
	r.edges = append(r.edges, edge)
	return true
}

func (r *graphResolver) markTrunk(infraID string, ifIdx int) {
	if ifIdx <= 0 {
		return
	}
	if r.trunkPorts[infraID] == nil {
		r.trunkPorts[infraID] = make(map[int]bool)
	}
	r.trunkPorts[infraID][ifIdx] = true
}

// Phase 1 & 2: Internet, Router, and LAN Network nodes.
func (r *graphResolver) addRootAndNetworks() {
	st := r.in.state
	r.routerName = st.System.Hostname
	if r.routerName == "" {
		r.routerName = "jelly"
	}

	r.addNode(GraphNode{
		ID:     "internet",
		Kind:   NodeKindInternet,
		Name:   "Internet",
		Online: true,
	})
	r.addNode(GraphNode{
		ID:     "router",
		Kind:   NodeKindRouter,
		Name:   r.routerName,
		Online: true,
		Metadata: map[string]any{
			"wan_interface": st.System.WANInterface,
			"local_domain":  st.System.LocalDomain,
		},
	})
	r.addEdge(GraphEdge{
		Source:     "internet",
		Target:     "router",
		Kind:       EdgeKindWAN,
		Port:       st.System.WANInterface,
		SourceType: SourceInferred,
	})

	r.enabledNets = make([]netEntry, 0, len(st.Networks))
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
			r.routerGWIPs[n.IPv4Gateway] = struct{}{}
		}
		r.enabledNets = append(r.enabledNets, ne)
		r.netByID[n.ID] = ne
		if n.Interface != "" {
			r.netByIface[n.Interface] = ne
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
		r.addNode(GraphNode{
			ID:       netNodeID,
			Kind:     NodeKindNetwork,
			Name:     netName,
			IP:       n.IPv4Gateway,
			Online:   true,
			Metadata: meta,
		})
		r.addEdge(GraphEdge{
			Source:     "router",
			Target:     netNodeID,
			Kind:       EdgeKindInterface,
			Port:       n.Interface,
			SourceType: SourceInferred,
		})
	}
}

func (r *graphResolver) resolveNetworkNodeForIP(ipStr, netID, iface string) string {
	if netID != "" {
		if _, ok := r.netByID[netID]; ok {
			return "net:" + netID
		}
	}
	if iface != "" {
		if ne, ok := r.netByIface[iface]; ok {
			return "net:" + ne.cfg.ID
		}
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil && addr.Is4() {
		for _, ne := range r.enabledNets {
			if ne.hasPfx && ne.prefix.Contains(addr) {
				return "net:" + ne.cfg.ID
			}
		}
	}
	if len(r.enabledNets) == 1 {
		return "net:" + r.enabledNets[0].cfg.ID
	}
	return "router"
}

// Phase 3: Index and create GraphNodes for all configured Infrastructure Nodes.
func (r *graphResolver) indexAndAddInfraNodes() {
	st := r.in.state
	r.sortedInfra = append([]model.InfraNode(nil), st.Topology.InfraNodes...)
	sort.Slice(r.sortedInfra, func(i, j int) bool { return r.sortedInfra[i].ID < r.sortedInfra[j].ID })

	for _, in := range st.Topology.InfraNodes {
		r.infraByID[in.ID] = in
		r.infraNames[strings.ToLower(in.ID)] = in.ID
		if in.Name != "" {
			r.infraNames[strings.ToLower(in.Name)] = in.ID
		}
		if in.ManagementIP != "" {
			r.infraIPs[strings.TrimSpace(in.ManagementIP)] = in.ID
		}
		if pr, ok := r.in.polls[in.ID]; ok {
			if pr.BridgeMAC != "" {
				r.infraMACs[pr.BridgeMAC] = in.ID
			}
			for _, p := range pr.Ports {
				if p.MAC != "" {
					r.infraMACs[p.MAC] = in.ID
				}
			}
		}
	}

	// Capture MACs for infra nodes that also appear as reserved devices.
	for _, d := range st.Devices {
		for _, res := range d.Reservations {
			if infraID, ok := r.infraIPs[res.IPv4]; ok {
				for _, m := range d.MACs {
					r.infraMACs[strings.ToLower(m)] = infraID
				}
			}
		}
	}

	// Match passive LLDP neighbors heard directly on router interfaces.
	for _, ln := range r.in.passiveLLDP {
		if id := r.matchInfra(ln.SystemName, ln.ChassisMAC, ln.ChassisID, ln.ManagementIP); id != "" {
			r.infraLLDPIface[id] = ln
			if ln.ChassisMAC != "" {
				r.infraMACs[ln.ChassisMAC] = id
			}
			if ln.SrcMAC != "" {
				r.infraMACs[ln.SrcMAC] = id
			}
		}
	}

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

		if pr, ok := r.in.polls[in.ID]; ok {
			online = pr.Online
			mac = pr.BridgeMAC
			portCount = len(pr.Ports)
			meta["last_polled"] = pr.PolledAt
			if pr.Error != "" {
				meta["snmp_error"] = pr.Error
				r.graph.Warnings = append(r.graph.Warnings, fmt.Sprintf("snmp poll %s (%s): %s", in.Name, in.ManagementIP, pr.Error))
			}
			if len(pr.WiFiClients) > 0 {
				meta["wifi_client_count"] = len(pr.WiFiClients)
			}
		}
		if ln, ok := r.infraLLDPIface[in.ID]; ok {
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
		r.addNode(GraphNode{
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
}

func (r *graphResolver) matchInfra(sysName, chassisMAC, chassisID, mgmtIP string) string {
	if mgmtIP != "" {
		if id, ok := r.infraIPs[strings.TrimSpace(mgmtIP)]; ok {
			return id
		}
	}
	if chassisMAC != "" {
		if id, ok := r.infraMACs[strings.ToLower(chassisMAC)]; ok {
			return id
		}
	}
	if chassisID != "" {
		if id, ok := r.infraMACs[strings.ToLower(chassisID)]; ok {
			return id
		}
	}
	if sysName != "" {
		low := strings.ToLower(strings.TrimSpace(sysName))
		if id, ok := r.infraNames[low]; ok {
			return id
		}
		if dot := strings.IndexByte(low, '.'); dot > 0 {
			if id, ok := r.infraNames[low[:dot]]; ok {
				return id
			}
		}
	}
	return ""
}

func (r *graphResolver) isRouterNeighbor(sysName, chassisMAC, mgmtIP string) bool {
	if chassisMAC != "" {
		if _, ok := r.in.routerMACs[strings.ToLower(chassisMAC)]; ok {
			return true
		}
	}
	if mgmtIP != "" {
		if _, ok := r.routerGWIPs[strings.TrimSpace(mgmtIP)]; ok {
			return true
		}
	}
	if sysName != "" {
		low := strings.ToLower(strings.TrimSpace(sysName))
		rLow := strings.ToLower(r.routerName)
		if low == rLow || (r.in.state.System.LocalDomain != "" && low == rLow+"."+strings.ToLower(r.in.state.System.LocalDomain)) {
			return true
		}
	}
	return false
}

// Phase 4: Resolve InfraNode uplinks and hierarchy (Router/Networks -> Switches -> APs).
func (r *graphResolver) resolveInfraHierarchy() {
	var lldpLinks []infraLLDPLink
	routerUplinkByInfra := make(map[string]SNMPLLDPNeighbor)

	for _, in := range r.in.state.Topology.InfraNodes {
		pr, ok := r.in.polls[in.ID]
		if !ok || !pr.Online {
			continue
		}
		if in.UplinkPort != "" {
			if idx := matchPortIndex(pr.Ports, in.PortLabels, in.UplinkPort); idx > 0 {
				r.markTrunk(in.ID, idx)
			}
		}

		for _, nb := range pr.LLDPNeighbors {
			if r.isRouterNeighbor(nb.RemoteSysName, nb.RemoteChassisMAC, "") {
				routerUplinkByInfra[in.ID] = nb
				r.markTrunk(in.ID, nb.LocalIfIndex)
				continue
			}
			targetID := r.matchInfra(nb.RemoteSysName, nb.RemoteChassisMAC, nb.RemoteChassisID, "")
			if targetID != "" && targetID != in.ID {
				r.markTrunk(in.ID, nb.LocalIfIndex)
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
		for _, l := range lldpLinks {
			if l.fromID == parentID && l.toID == childID {
				return l.fromPortName, l.toPortName, l.speedMbps, l.fromIfIndex, true
			}
		}
		for _, l := range lldpLinks {
			if l.fromID == childID && l.toID == parentID {
				return l.toPortName, l.fromPortName, l.speedMbps, 0, true
			}
		}
		return "", "", 0, 0, false
	}

	placedInfra := make(map[string]bool)

	placeToRouter := func(in model.InfraNode) {
		var targetNet, srcPort, remPort string
		var speed int
		srcType := SourceManual
		if in.ParentNodeID == "" {
			srcType = SourceInferred
		}

		if ln, ok := r.infraLLDPIface[in.ID]; ok {
			targetNet = r.resolveNetworkNodeForIP(in.ManagementIP, "", ln.Interface)
			srcPort = ln.Interface
			remPort = ln.PortID
			srcType = SourceLLDP
		} else {
			targetNet = r.resolveNetworkNodeForIP(in.ManagementIP, "", "")
		}

		if rnb, ok := routerUplinkByInfra[in.ID]; ok {
			if srcPort == "" {
				srcPort = rnb.RemotePortID
			}
			remPort = formatPortLabel(in, rnb.LocalIfIndex, rnb.LocalPortNum, rnb.LocalPortName)
			if pr := r.in.polls[in.ID]; pr != nil {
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
			if rt, ok := r.in.rates[fmt.Sprintf("%s:%d", in.ID, rnb.LocalIfIndex)]; ok {
				rxBps, txBps = rt.rxBps, rt.txBps
			}
		}

		if r.addEdge(GraphEdge{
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
			r.infraDepth[in.ID] = 1
		}
	}

	// Step 4a: Place InfraNodes with explicit ParentNodeID == "router" or direct router LLDP.
	for _, in := range r.sortedInfra {
		if in.ParentNodeID == "router" {
			placeToRouter(in)
		} else if in.ParentNodeID == "" {
			if _, heard := r.infraLLDPIface[in.ID]; heard {
				placeToRouter(in)
			} else if _, seesRouter := routerUplinkByInfra[in.ID]; seesRouter {
				placeToRouter(in)
			}
		}
	}

	// Step 4b: Iteratively place remaining InfraNodes via explicit ParentNodeID or LLDP-MIB.
	for progress := true; progress; {
		progress = false

		for _, in := range r.sortedInfra {
			if placedInfra[in.ID] || in.ParentNodeID == "" || in.ParentNodeID == "router" || !placedInfra[in.ParentNodeID] {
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
				if rt, ok := r.in.rates[fmt.Sprintf("%s:%d", in.ParentNodeID, parentIfIdx)]; ok {
					rxBps, txBps = rt.rxBps, rt.txBps
				}
			}
			if r.addEdge(GraphEdge{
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
				r.infraDepth[in.ID] = r.infraDepth[in.ParentNodeID] + 1
				progress = true
			}
		}

		for _, in := range r.sortedInfra {
			if placedInfra[in.ID] || in.ParentNodeID != "" {
				continue
			}
			for _, candidateParent := range r.sortedInfra {
				if !placedInfra[candidateParent.ID] || candidateParent.ID == in.ID {
					continue
				}
				port, remPort, speed, parentIfIdx, hasLLDP := findLLDPLinkBetween(candidateParent.ID, in.ID)
				if !hasLLDP {
					continue
				}
				var rxBps, txBps float64
				if parentIfIdx > 0 {
					if rt, ok := r.in.rates[fmt.Sprintf("%s:%d", candidateParent.ID, parentIfIdx)]; ok {
						rxBps, txBps = rt.rxBps, rt.txBps
					}
				}
				if r.addEdge(GraphEdge{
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
					r.infraDepth[in.ID] = r.infraDepth[candidateParent.ID] + 1
					progress = true
					break
				}
			}
		}

		// Promote an unplaced top-level switch first so downstream APs can hang off it via LLDP;
		// once no unplaced rootless switches remain, promote any other unplaced rootless infra node
		// so children with explicit ParentNodeID pointing to it aren't reparented to the router in Step 4c.
		if !progress {
			for _, in := range r.sortedInfra {
				if placedInfra[in.ID] || in.ParentNodeID != "" {
					continue
				}
				if normalizeInfraKind(in.Kind) == NodeKindSwitch {
					placeToRouter(in)
					if placedInfra[in.ID] {
						progress = true
						break
					}
				}
			}
		}
		if !progress {
			for _, in := range r.sortedInfra {
				if placedInfra[in.ID] || in.ParentNodeID != "" {
					continue
				}
				placeToRouter(in)
				if placedInfra[in.ID] {
					progress = true
					break
				}
			}
		}
	}

	// Step 4c: Attach any remaining unplaced InfraNodes directly to their network/router.
	for _, in := range r.sortedInfra {
		if !placedInfra[in.ID] {
			placeToRouter(in)
		}
	}
}

// Phase 5: Index leases, discovered devices, and known devices, and create client GraphNodes.
func (r *graphResolver) buildClientNodes() {
	for _, l := range r.in.leases {
		m := strings.ToLower(strings.TrimSpace(l.MAC))
		if m == "" {
			continue
		}
		if prev, exists := r.leaseByMAC[m]; !exists || (l.Family == 4 && prev.Family != 4) {
			r.leaseByMAC[m] = l
		}
	}
	for _, d := range r.in.discovered {
		m := strings.ToLower(strings.TrimSpace(d.MAC))
		if m != "" {
			r.discByMAC[m] = d
		}
	}

	for _, d := range r.in.state.Devices {
		r.devByID[d.ID] = d
		isInfra := false
		for _, res := range d.Reservations {
			if _, ok := r.infraIPs[res.IPv4]; ok {
				isInfra = true
			}
		}
		for _, m := range d.MACs {
			nm := strings.ToLower(m)
			if _, ok := r.infraMACs[nm]; ok {
				isInfra = true
			}
			r.devByMAC[nm] = d.ID
		}
		if isInfra {
			r.infraDeviceIDs[d.ID] = true
		}
	}

	for _, d := range r.in.state.Devices {
		if r.infraDeviceIDs[d.ID] {
			continue
		}
		primaryMAC := ""
		if len(d.MACs) > 0 {
			primaryMAC = strings.ToLower(d.MACs[0])
		}
		var ip, netID, iface, vendor string
		online := false

		for _, res := range d.Reservations {
			if res.IPv4 != "" && ip == "" {
				ip = res.IPv4
				netID = res.NetworkID
			}
		}
		for _, m := range d.MACs {
			nm := strings.ToLower(m)
			if l, ok := r.leaseByMAC[nm]; ok {
				if ip == "" && l.IP != "" {
					ip = l.IP
				}
				if netID == "" && l.NetworkID != "" {
					netID = l.NetworkID
				}
			}
			if disc, ok := r.discByMAC[nm]; ok {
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
			if r.in.presLookup != nil {
				if pOnline, pIP, pIf, pVend := r.in.presLookup(d.ID, nm); pOnline || pIP != "" || pIf != "" || pVend != "" {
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
		if r.in.bwLookup != nil {
			rxBps, txBps = r.in.bwLookup(d.ID, primaryMAC, ip)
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

		r.deviceIP[d.ID] = ip
		r.deviceNetID[d.ID] = netID
		r.deviceIface[d.ID] = iface

		r.addNode(GraphNode{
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

	for _, disc := range r.in.discovered {
		if disc.DeviceID != "" {
			if _, exists := r.devByID[disc.DeviceID]; exists {
				continue
			}
		}
		r.ensureClientNode(disc.MAC)
	}
}

func (r *graphResolver) ensureClientNode(mac string) (string, bool) {
	nm := strings.ToLower(strings.TrimSpace(mac))
	if nm == "" {
		return "", false
	}
	if _, isRouter := r.in.routerMACs[nm]; isRouter {
		return "", false
	}
	if _, isInfra := r.infraMACs[nm]; isInfra {
		return "", false
	}
	if devID, known := r.devByMAC[nm]; known {
		if r.infraDeviceIDs[devID] {
			return "", false
		}
		return "device:" + devID, true
	}
	uid := "unknown:" + nm
	if _, exists := r.nodes[uid]; !exists {
		disc := r.discByMAC[nm]
		lease := r.leaseByMAC[nm]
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
		if r.in.presLookup != nil {
			pOnline, pIP, _, pVend := r.in.presLookup("", nm)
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
		if r.in.bwLookup != nil {
			rxBps, txBps = r.in.bwLookup("", nm, ip)
		}
		r.addNode(GraphNode{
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

// Phase 6: Attach clients in strict priority order:
// ManualDeviceLinks -> Wi-Fi Station Tables -> bottom-up SNMP FDB (access ports only) -> LAN network.
func (r *graphResolver) attachClients() {
	r.attachManualLinks()
	r.attachWiFiClients()
	r.attachSNMPFDBClients()
	r.attachUnclaimedClients()
}

func (r *graphResolver) claimClientMACs(clientNodeID, mac, infraID string) {
	r.claimedClients[clientNodeID] = infraID
	nm := strings.ToLower(mac)
	if nm != "" {
		r.claimedMACs[nm] = infraID
		if devID, known := r.devByMAC[nm]; known {
			for _, m := range r.devByID[devID].MACs {
				r.claimedMACs[strings.ToLower(m)] = infraID
			}
		}
	}
}

func (r *graphResolver) attachManualLinks() {
	for _, link := range r.in.state.Topology.DeviceLinks {
		if r.infraDeviceIDs[link.DeviceID] {
			continue
		}
		dev, ok := r.devByID[link.DeviceID]
		if !ok {
			continue
		}
		targetNodeID := "device:" + dev.ID
		var sourceNodeID string
		if link.InfraNodeID == "router" {
			sourceNodeID = "router"
		} else if _, ok := r.infraByID[link.InfraNodeID]; ok {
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

		nd := r.nodes[targetNodeID]
		if r.addEdge(GraphEdge{
			Source:     sourceNodeID,
			Target:     targetNodeID,
			Kind:       edgeKind,
			Port:       link.Port,
			SSID:       link.SSID,
			RxBps:      nd.RxBps,
			TxBps:      nd.TxBps,
			SourceType: SourceManual,
		}) {
			r.claimedClients[targetNodeID] = link.InfraNodeID
			for _, m := range dev.MACs {
				r.claimedMACs[strings.ToLower(m)] = link.InfraNodeID
			}
		}
	}
}

func (r *graphResolver) attachWiFiClients() {
	for _, in := range r.sortedInfra {
		pr, ok := r.in.polls[in.ID]
		if !ok || !pr.Online || len(pr.WiFiClients) == 0 {
			continue
		}
		for _, wc := range pr.WiFiClients {
			clientNodeID, valid := r.ensureClientNode(wc.MAC)
			if !valid {
				continue
			}
			if _, already := r.claimedClients[clientNodeID]; already {
				continue
			}
			nd := r.nodes[clientNodeID]
			nd.Online = true
			r.nodes[clientNodeID] = nd

			if r.addEdge(GraphEdge{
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
				r.claimClientMACs(clientNodeID, wc.MAC, in.ID)
			}
		}
	}
}

func (r *graphResolver) isDescendantInfra(ancestorID, candidateID string) bool {
	if ancestorID == "" || candidateID == "" || ancestorID == candidateID {
		return false
	}
	target := "infra:" + ancestorID
	for cur := "infra:" + candidateID; cur != ""; cur = r.parentOf[cur] {
		if cur == target {
			return true
		}
	}
	return false
}

func (r *graphResolver) attachSNMPFDBClients() {
	infraByDepthDesc := append([]model.InfraNode(nil), r.sortedInfra...)
	sort.SliceStable(infraByDepthDesc, func(i, j int) bool {
		di := r.infraDepth[infraByDepthDesc[i].ID]
		dj := r.infraDepth[infraByDepthDesc[j].ID]
		if di != dj {
			return di > dj
		}
		return infraByDepthDesc[i].ID < infraByDepthDesc[j].ID
	})

	for _, in := range infraByDepthDesc {
		pr, ok := r.in.polls[in.ID]
		if !ok || !pr.Online || len(pr.FDB) == 0 {
			continue
		}

		// Detect trunk ports dynamically: any port learning the router MAC, another infra node MAC,
		// or a MAC already claimed by a downstream infra node (e.g. a Zyxel AP or child switch).
		for _, fdb := range pr.FDB {
			mac := strings.ToLower(fdb.MAC)
			if _, isRouter := r.in.routerMACs[mac]; isRouter {
				r.markTrunk(in.ID, fdb.IfIndex)
				continue
			}
			if otherInfra, isInfra := r.infraMACs[mac]; isInfra && otherInfra != in.ID {
				r.markTrunk(in.ID, fdb.IfIndex)
				continue
			}
			if claimedBy, ok := r.claimedMACs[mac]; ok && claimedBy != in.ID {
				if r.isDescendantInfra(in.ID, claimedBy) {
					r.markTrunk(in.ID, fdb.IfIndex)
				}
			}
		}

		for _, fdb := range pr.FDB {
			if r.trunkPorts[in.ID][fdb.IfIndex] {
				continue
			}
			clientNodeID, valid := r.ensureClientNode(fdb.MAC)
			if !valid {
				continue
			}
			if _, already := r.claimedClients[clientNodeID]; already {
				continue
			}

			nd := r.nodes[clientNodeID]
			nd.Online = true
			r.nodes[clientNodeID] = nd

			portLabel := formatPortLabel(in, fdb.IfIndex, fdb.BridgePort, fdb.PortName)
			speed := 0
			if p, ok := pr.Ports[fdb.IfIndex]; ok {
				speed = p.SpeedMbps
			}
			rxBps, txBps := nd.RxBps, nd.TxBps
			if rxBps == 0 && txBps == 0 {
				if rt, ok := r.in.rates[fmt.Sprintf("%s:%d", in.ID, fdb.IfIndex)]; ok {
					// Switch port InOctets (rt.rxBps) is client upload (TX);
					// switch port OutOctets (rt.txBps) is client download (RX).
					rxBps, txBps = rt.txBps, rt.rxBps
				}
			}

			if r.addEdge(GraphEdge{
				Source:     "infra:" + in.ID,
				Target:     clientNodeID,
				Kind:       EdgeKindWired,
				Port:       portLabel,
				SpeedMbps:  speed,
				RxBps:      rxBps,
				TxBps:      txBps,
				SourceType: SourceSNMP,
			}) {
				r.claimClientMACs(clientNodeID, fdb.MAC, in.ID)
			}
		}
	}
}

func (r *graphResolver) attachUnclaimedClients() {
	for _, d := range r.in.state.Devices {
		if r.infraDeviceIDs[d.ID] {
			continue
		}
		clientNodeID := "device:" + d.ID
		if _, already := r.claimedClients[clientNodeID]; already {
			continue
		}
		parent := r.resolveNetworkNodeForIP(r.deviceIP[d.ID], r.deviceNetID[d.ID], r.deviceIface[d.ID])
		nd := r.nodes[clientNodeID]
		r.addEdge(GraphEdge{
			Source:     parent,
			Target:     clientNodeID,
			Kind:       EdgeKindWired,
			RxBps:      nd.RxBps,
			TxBps:      nd.TxBps,
			SourceType: SourceInferred,
		})
	}

	for id, nd := range r.nodes {
		if nd.Kind != NodeKindUnknown {
			continue
		}
		if _, already := r.parentOf[id]; already {
			continue
		}
		disc := r.discByMAC[nd.MAC]
		lease := r.leaseByMAC[nd.MAC]
		netID := disc.NetworkID
		if netID == "" {
			netID = lease.NetworkID
		}
		parent := r.resolveNetworkNodeForIP(nd.IP, netID, disc.Interface)
		r.addEdge(GraphEdge{
			Source:     parent,
			Target:     id,
			Kind:       EdgeKindWired,
			RxBps:      nd.RxBps,
			TxBps:      nd.TxBps,
			SourceType: SourceInferred,
		})
	}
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
