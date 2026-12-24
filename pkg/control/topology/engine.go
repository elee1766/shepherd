package topology

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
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

	pollMu    sync.Mutex
	runMu     sync.Mutex
	started   bool
	runCancel context.CancelFunc
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// NewEngine creates a topology Engine implementing api.TopologyProvider.
func NewEngine(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, opts ...Option) *Engine {
	e := &Engine{
		reg:         reg,
		stores:      stores,
		bus:         evBus,
		logger:      slog.New(slog.DiscardHandler),
		walker:      NewGoSNMPWalker(),
		routerMACs:  make(map[string]struct{}),
		nowFunc:     func() time.Time { return time.Now().UTC() },
		pollResults: make(map[string]*InfraPollResult),
		prevCounts:  make(map[string]portCounterSnapshot),
		portRates:   make(map[string]portRate),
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
func (e *Engine) Graph() *Graph {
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

// SwitchPortTelemetry summarizes a single SNMP-polled switch/AP port's live throughput.
type SwitchPortTelemetry struct {
	NodeID    string
	NodeName  string
	PortName  string
	OperUp    bool
	SpeedMbps int
	RxBps     float64
	TxBps     float64
}

// WiFiClientTelemetry summarizes a single associated wireless station from AP SNMP telemetry.
type WiFiClientTelemetry struct {
	NodeID string
	MAC    string
	SSID   string
	Band   string
	RSSI   int
}

// InfraTelemetrySnapshot returns the latest switch port rates and wireless station signal metrics.
type InfraTelemetrySnapshot struct {
	SwitchPorts []SwitchPortTelemetry
	WiFiClients []WiFiClientTelemetry
}

// TelemetrySnapshot returns a point-in-time snapshot of SNMP switch port rates and AP Wi-Fi RSSI.
func (e *Engine) TelemetrySnapshot() InfraTelemetrySnapshot {
	st, _ := e.reg.State()
	nodeNames := make(map[string]string, len(st.Topology.InfraNodes))
	for _, n := range st.Topology.InfraNodes {
		name := n.Name
		if name == "" {
			name = n.ID
		}
		nodeNames[n.ID] = name
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	var snap InfraTelemetrySnapshot
	for nodeID, pr := range e.pollResults {
		if pr == nil || !pr.Online {
			continue
		}
		nodeName := nodeNames[nodeID]
		if nodeName == "" {
			nodeName = nodeID
		}
		for ifIdx, port := range pr.Ports {
			if port == nil || !port.OperUp {
				continue
			}
			key := fmt.Sprintf("%s:%d", nodeID, ifIdx)
			rate := e.portRates[key]
			snap.SwitchPorts = append(snap.SwitchPorts, SwitchPortTelemetry{
				NodeID:    nodeID,
				NodeName:  nodeName,
				PortName:  port.Name,
				OperUp:    port.OperUp,
				SpeedMbps: port.SpeedMbps,
				RxBps:     rate.rxBps,
				TxBps:     rate.txBps,
			})
		}
		for _, cli := range pr.WiFiClients {
			if cli.MAC == "" || cli.RSSI == 0 {
				continue
			}
			snap.WiFiClients = append(snap.WiFiClients, WiFiClientTelemetry{
				NodeID: nodeID,
				MAC:    cli.MAC,
				SSID:   cli.SSID,
				Band:   cli.Band,
				RSSI:   cli.RSSI,
			})
		}
	}
	return snap
}

// Start launches the passive LLDP listener, initial topology build, event bus watcher,
// and periodic SNMP polling loop.
func (e *Engine) Start(ctx context.Context) {
	e.runMu.Lock()
	if e.started {
		e.runMu.Unlock()
		return
	}
	runCtx, runCancel := context.WithCancel(ctx)
	stopCh := make(chan struct{})
	e.started = true
	e.runCancel = runCancel
	e.stopCh = stopCh
	e.runMu.Unlock()

	st, _ := e.reg.State()

	// Collect local interface MACs for router self-identification.
	e.discoverLocalRouterMACs()

	e.reconcileLLDP(runCtx, st)

	// Build initial graph immediately from declarative state + store.
	e.Rebuild(runCtx)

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
				case <-stopCh:
					return
				case <-runCtx.Done():
					return
				case ev, ok := <-ch:
					if !ok {
						return
					}
					if ev.Type == bus.EventConfigApplied || ev.Type == bus.EventConfigRolledBack {
						st, _ := e.reg.State()
						e.reconcileLLDP(runCtx, st)
					}
					e.Rebuild(runCtx)
				}
			}
		}()
	}

	// Periodic SNMP polling loop.
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		// Initial poll shortly after startup.
		_ = e.TriggerPoll(runCtx)

		for {
			st, _ := e.reg.State()
			interval := time.Duration(st.Topology.PollIntervalSec) * time.Second
			if interval < 5*time.Second {
				interval = 60 * time.Second
			}
			timer := time.NewTimer(interval)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-runCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
				_ = e.TriggerPoll(runCtx)
			}
		}
	}()
}

// Stop halts background polling, bus subscriptions, and the passive LLDP listener.
func (e *Engine) Stop() {
	e.runMu.Lock()
	if !e.started {
		e.runMu.Unlock()
		return
	}
	e.started = false
	cancel := e.runCancel
	e.runCancel = nil
	close(e.stopCh)
	e.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if e.lldp != nil {
		e.lldp.Stop()
	}
	e.wg.Wait()
}

func (e *Engine) reconcileLLDP(ctx context.Context, st *model.DesiredState) {
	if e.lldp == nil {
		return
	}
	var ifaces []string
	if st != nil && st.Topology.LLDPEnabled {
		for _, n := range st.Networks {
			if n.Enabled && n.Interface != "" {
				ifaces = append(ifaces, n.Interface)
			}
		}
	}
	e.lldp.Reconcile(ctx, ifaces)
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
	activeIDs := make(map[string]struct{}, len(targets))
	for _, n := range targets {
		activeIDs[n.ID] = struct{}{}
	}
	for id := range e.pollResults {
		if _, ok := activeIDs[id]; !ok {
			delete(e.pollResults, id)
		}
	}
	for key := range e.prevCounts {
		if nodeID, _, ok := strings.Cut(key, ":"); ok {
			if _, active := activeIDs[nodeID]; !active {
				delete(e.prevCounts, key)
				delete(e.portRates, key)
			}
		}
	}
	for key := range e.portRates {
		if nodeID, _, ok := strings.Cut(key, ":"); ok {
			if _, active := activeIDs[nodeID]; !active {
				delete(e.portRates, key)
			}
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

	g := resolveGraph(resolveInput{
		now:          e.nowFunc(),
		state:        st,
		leases:       leases,
		discovered:   discovered,
		passiveLLDP:  passiveLLDP,
		lldpWarnings: lldpWarnings,
		polls:        polls,
		rates:        rates,
		bwLookup:     bwFn,
		presLookup:   presFn,
		routerMACs:   routerMACs,
	})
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
