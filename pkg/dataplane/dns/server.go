package dns

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

// Server is Shepherd's unified DNS server, local authoritative resolver, ad-blocker,
// and encrypted upstream/downstream (UDP/TCP/DoH/DoT/DNSCrypt) forwarder.
type Server struct {
	dataDir    string
	reg        *registry.Manager
	stores     *store.Stores
	bus        *bus.Bus
	logger     *slog.Logger
	tlsMgr     *TLSManager
	blocklists *BlocklistManager

	zone      atomic.Pointer[LocalZone]
	filter    atomic.Pointer[FilterEngine]
	forwarder atomic.Pointer[Forwarder]
	cache     atomic.Pointer[ResponseCache]

	dynMu          sync.RWMutex
	activePrefixes map[string]netip.Prefix // networkID -> active /64 PD prefix
	observedIPv6   map[string][]string     // deviceID -> observed SLAAC IPv6 addresses
	ipToDomain     map[string]string       // remote IP -> last resolved domain (for flow enrichment)

	// Concurrency & rate limiting
	upstreamSem chan struct{}
	rlMu        sync.Mutex
	rlBuckets   map[string]*clientBucket

	// Async non-blocking query logger
	logCh chan model.DNSQueryEntry

	// Stats
	totalQueries   atomic.Uint64
	blockedQueries atomic.Uint64
	cachedQueries  atomic.Uint64
	localQueries   atomic.Uint64
	errorQueries   atomic.Uint64
	latencySumUs   atomic.Uint64

	statsMu     sync.Mutex
	topDomains  map[string]uint64
	topBlocked  map[string]uint64
	topClients  map[string]uint64
	deviceStats map[string]*DeviceDNSStats

	// Running listeners
	rebindMu  sync.Mutex
	srvMu     sync.Mutex
	selfBound bool
	boundSpec listenerSpec
	listeners []*managedListener
	stopped   bool

	stopCh chan struct{}
	bgOnce sync.Once
	wg     sync.WaitGroup
}

type listenerSpec struct {
	valid           bool
	Enabled         bool
	ListenAddresses []string
	Port            int
	DoTEnabled      bool
	DoTPort         int
}

func specFromDNSConfig(cfg model.DNSConfig) listenerSpec {
	addrs := make([]string, 0, len(cfg.ListenAddresses))
	for _, a := range cfg.ListenAddresses {
		a = strings.TrimSpace(a)
		if a != "" {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		addrs = []string{"0.0.0.0"}
	}
	sort.Strings(addrs)
	addrs = slices.Compact(addrs)
	return listenerSpec{
		valid:           true,
		Enabled:         cfg.Enabled,
		ListenAddresses: addrs,
		Port:            cfg.Port,
		DoTEnabled:      cfg.DoTEnabled,
		DoTPort:         cfg.DoTPort,
	}
}

func (a listenerSpec) equal(b listenerSpec) bool {
	return a.valid == b.valid &&
		a.Enabled == b.Enabled &&
		a.Port == b.Port &&
		a.DoTEnabled == b.DoTEnabled &&
		a.DoTPort == b.DoTPort &&
		slices.Equal(a.ListenAddresses, b.ListenAddresses)
}

type listenerTarget struct {
	key   string
	proto string // "udp", "tcp", "dot"
	addr  string
	port  int
}

func desiredTargetsForSpec(spec listenerSpec) []listenerTarget {
	if !spec.Enabled {
		return nil
	}
	var out []listenerTarget
	for _, host := range spec.ListenAddresses {
		addr := net.JoinHostPort(host, strconv.Itoa(spec.Port))
		out = append(out,
			listenerTarget{key: "udp|" + addr, proto: "udp", addr: addr, port: spec.Port},
			listenerTarget{key: "tcp|" + addr, proto: "tcp", addr: addr, port: spec.Port},
		)
		if spec.DoTEnabled {
			dotAddr := net.JoinHostPort(host, strconv.Itoa(spec.DoTPort))
			out = append(out, listenerTarget{key: "dot|" + dotAddr, proto: "dot", addr: dotAddr, port: spec.DoTPort})
		}
	}
	return out
}

type managedListener struct {
	key   string
	proto string // "udp", "tcp", "dot"
	addr  string
	port  int
	srv   *mdns.Server
	udpPC net.PacketConn
	tcpLN net.Listener
}

func (m *managedListener) closeRaw() {
	if m.udpPC != nil {
		_ = m.udpPC.Close()
	}
	if m.tcpLN != nil {
		_ = m.tcpLN.Close()
	}
}

func (m *managedListener) transportFamily() string {
	if m.proto == "udp" {
		return "udp"
	}
	return "tcp"
}

type DeviceDNSStats struct {
	DeviceID       string    `json:"device_id"`
	ClientIP       string    `json:"client_ip"`
	Hostname       string    `json:"hostname"`
	TotalQueries   uint64    `json:"total_queries"`
	BlockedQueries uint64    `json:"blocked_queries"`
	BlockedPct     float64   `json:"blocked_pct"`
	LastQueryAt    time.Time `json:"last_query_at,omitempty"`
}

type clientBucket struct {
	tokens float64
	last   time.Time
}

type StatsSnapshot struct {
	TotalQueries   uint64           `json:"total_queries"`
	BlockedQueries uint64           `json:"blocked_queries"`
	CachedQueries  uint64           `json:"cached_queries"`
	LocalQueries   uint64           `json:"local_queries"`
	ErrorQueries   uint64           `json:"error_queries"`
	BlockedPct     float64          `json:"blocked_pct"`
	AvgLatencyMs   float64          `json:"avg_latency_ms"`
	FilterRules    int              `json:"filter_rules"`
	Upstreams      []UpstreamHealth `json:"upstreams"`
	TLS            TLSStatus        `json:"tls"`
	TopDomains     []RankedCount    `json:"top_domains"`
	TopBlocked     []RankedCount    `json:"top_blocked"`
	TopClients     []RankedCount    `json:"top_clients"`
}

type RankedCount struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

type TestResult struct {
	Domain    string   `json:"domain"`
	QType     string   `json:"qtype"`
	ClientIP  string   `json:"client_ip"`
	Action    string   `json:"action"` // local, blocked, allowed, cached, error
	Rule      string   `json:"rule,omitempty"`
	Source    string   `json:"source,omitempty"`
	RCode     string   `json:"rcode"`
	Answers   []string `json:"answers"`
	Upstream  string   `json:"upstream,omitempty"`
	LatencyMs float64  `json:"latency_ms"`
}

// Listeners allows injecting pre-bound sockets (for tests and zero-downtime FD handoff).
type Listeners struct {
	UDP []net.PacketConn
	TCP []net.Listener
	DoT []net.Listener
}

func NewServer(ctx context.Context, dataDir string, reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	st, _ := reg.State()
	tlsMgr, err := NewTLSManager(dataDir, st.DNS.TLS, logger)
	if err != nil {
		return nil, fmt.Errorf("init tls manager: %w", err)
	}

	s := &Server{
		dataDir:        dataDir,
		reg:            reg,
		stores:         stores,
		bus:            evBus,
		logger:         logger,
		tlsMgr:         tlsMgr,
		blocklists:     NewBlocklistManager(dataDir),
		activePrefixes: make(map[string]netip.Prefix),
		observedIPv6:   make(map[string][]string),
		ipToDomain:     make(map[string]string),
		upstreamSem:    make(chan struct{}, 256),
		rlBuckets:      make(map[string]*clientBucket),
		logCh:          make(chan model.DNSQueryEntry, 4096),
		topDomains:     make(map[string]uint64),
		topBlocked:     make(map[string]uint64),
		topClients:     make(map[string]uint64),
		deviceStats:    make(map[string]*DeviceDNSStats),
		stopCh:         make(chan struct{}),
	}

	if err := s.reloadAll(ctx, false); err != nil {
		tlsMgr.Close()
		return nil, err
	}
	s.hydrateStats(ctx)
	return s, nil
}

func (s *Server) TLSManager() *TLSManager { return s.tlsMgr }

// LookupDomainForIP returns the most recent DNS domain resolved to the given remote IP.
func (s *Server) LookupDomainForIP(ip string) string {
	s.dynMu.RLock()
	defer s.dynMu.RUnlock()
	return s.ipToDomain[ip]
}

// UpdateNetworkPrefix records an active delegated IPv6 prefix and rebuilds the local zone.
func (s *Server) UpdateNetworkPrefix(ctx context.Context, networkID string, pfx netip.Prefix) {
	s.dynMu.Lock()
	s.activePrefixes[networkID] = pfx
	s.dynMu.Unlock()
	s.rebuildLocalZone(ctx)
}

// UpdateObservedIPv6 records SLAAC/NDP observed global IPv6 addresses for a device and rebuilds the local zone.
func (s *Server) UpdateObservedIPv6(ctx context.Context, deviceID string, addrs []string) {
	s.dynMu.Lock()
	s.observedIPv6[deviceID] = append([]string(nil), addrs...)
	s.dynMu.Unlock()
	s.rebuildLocalZone(ctx)
}

// Start binds configured UDP/TCP/DoT listeners and starts background loops.
func (s *Server) Start(ctx context.Context) error {
	st, _ := s.reg.State()
	spec := specFromDNSConfig(st.DNS)

	s.rebindMu.Lock()
	defer s.rebindMu.Unlock()

	s.srvMu.Lock()
	if s.stopped {
		s.srvMu.Unlock()
		return errors.New("dns server already stopped")
	}
	s.selfBound = true
	s.srvMu.Unlock()

	if spec.Enabled {
		added, err := s.bindTargets(desiredTargetsForSpec(spec))
		if err != nil {
			return err
		}
		if err := s.activateManagedListeners(added); err != nil {
			return err
		}
	}

	s.srvMu.Lock()
	s.boundSpec = spec
	s.srvMu.Unlock()

	s.startBackgroundLoops(ctx)
	return nil
}

// StartWithListeners runs UDP/TCP/DoT DNS servers on pre-bound sockets.
func (s *Server) StartWithListeners(ctx context.Context, l Listeners) error {
	var added []*managedListener
	for _, pc := range l.UDP {
		added = append(added, &managedListener{
			key:   "udp|" + pc.LocalAddr().String(),
			proto: "udp",
			addr:  pc.LocalAddr().String(),
			udpPC: pc,
		})
	}
	for _, ln := range l.TCP {
		added = append(added, &managedListener{
			key:   "tcp|" + ln.Addr().String(),
			proto: "tcp",
			addr:  ln.Addr().String(),
			tcpLN: ln,
		})
	}
	for _, ln := range l.DoT {
		added = append(added, &managedListener{
			key:   "dot|" + ln.Addr().String(),
			proto: "dot",
			addr:  ln.Addr().String(),
			tcpLN: ln,
		})
	}

	s.rebindMu.Lock()
	defer s.rebindMu.Unlock()

	s.srvMu.Lock()
	if s.stopped {
		s.srvMu.Unlock()
		for _, ml := range added {
			ml.closeRaw()
		}
		return errors.New("dns server already stopped")
	}
	s.selfBound = false
	s.srvMu.Unlock()
	if err := s.activateManagedListeners(added); err != nil {
		return err
	}

	s.startBackgroundLoops(ctx)
	return nil
}

func (s *Server) bindTargets(targets []listenerTarget) ([]*managedListener, error) {
	bound := make([]*managedListener, 0, len(targets))
	closeAll := func() {
		for _, ml := range bound {
			ml.closeRaw()
		}
	}
	for _, t := range targets {
		switch t.proto {
		case "udp":
			pc, err := net.ListenPacket("udp", t.addr)
			if err != nil {
				closeAll()
				return nil, fmt.Errorf("listen udp %s: %w", t.addr, err)
			}
			bound = append(bound, &managedListener{
				key:   t.key,
				proto: "udp",
				addr:  t.addr,
				port:  t.port,
				udpPC: pc,
			})
		case "tcp":
			ln, err := net.Listen("tcp", t.addr)
			if err != nil {
				closeAll()
				return nil, fmt.Errorf("listen tcp %s: %w", t.addr, err)
			}
			bound = append(bound, &managedListener{
				key:   t.key,
				proto: "tcp",
				addr:  t.addr,
				port:  t.port,
				tcpLN: ln,
			})
		case "dot":
			dln, err := net.Listen("tcp", t.addr)
			if err != nil {
				closeAll()
				return nil, fmt.Errorf("listen dot %s: %w", t.addr, err)
			}
			bound = append(bound, &managedListener{
				key:   t.key,
				proto: "dot",
				addr:  t.addr,
				port:  t.port,
				tcpLN: dln,
			})
		}
	}
	return bound, nil
}

func (s *Server) activateManagedListeners(added []*managedListener) error {
	for i, ml := range added {
		started := make(chan struct{})
		var ds *mdns.Server
		switch ml.proto {
		case "udp":
			ds = &mdns.Server{
				PacketConn:        ml.udpPC,
				Handler:           mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) { s.serveDNS(w, r, "udp") }),
				ReadTimeout:       5 * time.Second,
				WriteTimeout:      5 * time.Second,
				NotifyStartedFunc: func() { close(started) },
			}
		case "tcp":
			ds = &mdns.Server{
				Listener:          ml.tcpLN,
				Handler:           mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) { s.serveDNS(w, r, "tcp") }),
				ReadTimeout:       5 * time.Second,
				WriteTimeout:      5 * time.Second,
				IdleTimeout:       func() time.Duration { return 10 * time.Second },
				NotifyStartedFunc: func() { close(started) },
			}
		case "dot":
			tlsLn := tls.NewListener(ml.tcpLN, s.tlsMgr.TLSConfig())
			ds = &mdns.Server{
				Listener:          tlsLn,
				Net:               "tcp-tls",
				Handler:           mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) { s.serveDNS(w, r, "dot") }),
				ReadTimeout:       5 * time.Second,
				WriteTimeout:      5 * time.Second,
				IdleTimeout:       func() time.Duration { return 15 * time.Second },
				NotifyStartedFunc: func() { close(started) },
			}
		}
		ml.srv = ds

		s.srvMu.Lock()
		if s.stopped {
			s.srvMu.Unlock()
			for _, rem := range added[i:] {
				rem.closeRaw()
			}
			return errors.New("dns server stopped")
		}
		s.listeners = append(s.listeners, ml)
		s.wg.Add(1)
		s.srvMu.Unlock()

		go func(srv *mdns.Server, proto string) {
			defer s.wg.Done()
			if err := srv.ActivateAndServe(); err != nil {
				s.logger.Debug(proto+" dns server stopped", "err", err)
			}
		}(ds, ml.proto)

		select {
		case <-started:
		case <-s.stopCh:
		case <-time.After(200 * time.Millisecond):
		}
	}
	return nil
}

func (s *Server) reconcileListeners(ctx context.Context, cfg model.DNSConfig) error {
	s.rebindMu.Lock()
	defer s.rebindMu.Unlock()

	newSpec := specFromDNSConfig(cfg)

	s.srvMu.Lock()
	if !s.selfBound || s.stopped {
		s.srvMu.Unlock()
		return nil
	}
	if s.boundSpec.equal(newSpec) {
		s.srvMu.Unlock()
		return nil
	}
	prevSpec := s.boundSpec
	current := append([]*managedListener(nil), s.listeners...)
	s.srvMu.Unlock()

	desiredList := desiredTargetsForSpec(newSpec)
	desiredMap := make(map[string]listenerTarget, len(desiredList))
	for _, t := range desiredList {
		desiredMap[t.key] = t
	}

	existingKeys := make(map[string]struct{}, len(current))
	var remove []*managedListener
	for _, ml := range current {
		if _, ok := desiredMap[ml.key]; ok {
			existingKeys[ml.key] = struct{}{}
		} else {
			remove = append(remove, ml)
		}
	}

	var toAdd []listenerTarget
	addPorts := make(map[string]struct{})
	for _, t := range desiredList {
		if _, ok := existingKeys[t.key]; !ok {
			toAdd = append(toAdd, t)
			if t.port > 0 {
				fam := "tcp"
				if t.proto == "udp" {
					fam = "udp"
				}
				addPorts[fam+":"+strconv.Itoa(t.port)] = struct{}{}
			}
		}
	}

	var removeBefore, removeAfter []*managedListener
	for _, ml := range remove {
		if ml.port > 0 {
			if _, conflict := addPorts[ml.transportFamily()+":"+strconv.Itoa(ml.port)]; conflict {
				removeBefore = append(removeBefore, ml)
				continue
			}
		}
		removeAfter = append(removeAfter, ml)
	}

	shutdownListeners := func(list []*managedListener) {
		if len(list) == 0 {
			return
		}
		dropSet := make(map[*managedListener]struct{}, len(list))
		for _, ml := range list {
			dropSet[ml] = struct{}{}
		}
		s.srvMu.Lock()
		kept := s.listeners[:0]
		for _, ml := range s.listeners {
			if _, drop := dropSet[ml]; !drop {
				kept = append(kept, ml)
			}
		}
		s.listeners = kept
		s.srvMu.Unlock()

		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for _, ml := range list {
			if ml.srv != nil {
				if err := ml.srv.ShutdownContext(shutCtx); err != nil {
					ml.closeRaw()
				}
			} else {
				ml.closeRaw()
			}
		}
	}

	// Shut down listeners on conflicting ports first (e.g. 127.0.0.1:53 -> 0.0.0.0:53)
	shutdownListeners(removeBefore)

	rollbackRemoved := func() {
		// Invalidate boundSpec so reverting config always rebinds even if best-effort rollback fails.
		s.srvMu.Lock()
		s.boundSpec = listenerSpec{}
		s.srvMu.Unlock()

		if len(removeBefore) == 0 {
			return
		}
		rollbackTargets := make([]listenerTarget, 0, len(removeBefore))
		for _, ml := range removeBefore {
			rollbackTargets = append(rollbackTargets, listenerTarget{
				key:   ml.key,
				proto: ml.proto,
				addr:  ml.addr,
				port:  ml.port,
			})
		}
		restored, rerr := s.bindTargets(rollbackTargets)
		if rerr != nil {
			s.logger.Warn("failed to restore previous dns listeners after rebind error", "err", rerr)
			return
		}
		if aerr := s.activateManagedListeners(restored); aerr != nil {
			s.logger.Warn("failed to activate restored dns listeners after rebind error", "err", aerr)
			return
		}
		s.srvMu.Lock()
		s.boundSpec = prevSpec
		s.srvMu.Unlock()
	}

	// Bind and start new listeners before shutting down non-conflicting old listeners
	if len(toAdd) > 0 {
		added, err := s.bindTargets(toAdd)
		if err != nil {
			s.logger.Warn("failed to rebind dns listeners", "err", err)
			rollbackRemoved()
			return err
		}
		if err := s.activateManagedListeners(added); err != nil {
			rollbackRemoved()
			return err
		}
	}

	shutdownListeners(removeAfter)

	s.srvMu.Lock()
	s.boundSpec = newSpec
	s.srvMu.Unlock()
	s.logger.Info("reconciled DNS listeners", "enabled", newSpec.Enabled, "addrs", newSpec.ListenAddresses, "port", newSpec.Port, "dot", newSpec.DoTEnabled, "dot_port", newSpec.DoTPort)
	return nil
}

func (s *Server) Stop(ctx context.Context) error {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}

	s.rebindMu.Lock()
	s.srvMu.Lock()
	s.stopped = true
	listeners := append([]*managedListener(nil), s.listeners...)
	s.listeners = nil
	s.srvMu.Unlock()
	s.rebindMu.Unlock()

	for _, ml := range listeners {
		if ml.srv != nil {
			if err := ml.srv.ShutdownContext(ctx); err != nil {
				ml.closeRaw()
			}
		} else {
			ml.closeRaw()
		}
	}

	s.wg.Wait()
	if prev := s.forwarder.Load(); prev != nil {
		prev.Close()
	}
	s.tlsMgr.Close()
	return nil
}

// BoundAddresses returns the actual bound UDP/TCP/DoT socket addresses (useful for tests & status).
func (s *Server) BoundAddresses() (udpAddrs, tcpAddrs, dotAddrs []string) {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	for _, ml := range s.listeners {
		switch ml.proto {
		case "udp":
			if ml.udpPC != nil {
				udpAddrs = append(udpAddrs, ml.udpPC.LocalAddr().String())
			}
		case "tcp":
			if ml.tcpLN != nil {
				tcpAddrs = append(tcpAddrs, ml.tcpLN.Addr().String())
			}
		case "dot":
			if ml.tcpLN != nil {
				dotAddrs = append(dotAddrs, ml.tcpLN.Addr().String())
			}
		}
	}
	return
}

// StartBackground starts the Event Bus watcher, query log writer, and blocklist refresh loops
// without binding UDP/TCP/DoT sockets (safe to call even before Start/StartWithListeners).
func (s *Server) StartBackground(ctx context.Context) {
	s.startBackgroundLoops(ctx)
}

func (s *Server) startBackgroundLoops(ctx context.Context) {
	s.bgOnce.Do(func() {
		// Event bus watcher for config & lease changes
		if s.bus != nil {
			ch, unsub := s.bus.Subscribe(
				bus.EventConfigApplied,
				bus.EventLeaseAcquired,
				bus.EventLeaseRenewed,
				bus.EventLeaseReleased,
				bus.EventLeaseExpired,
				bus.EventPrefixChanged,
			)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer unsub()
				for {
					select {
					case <-s.stopCh:
						return
					case <-ctx.Done():
						return
					case ev, ok := <-ch:
						if !ok {
							return
						}
						switch ev.Type {
						case bus.EventConfigApplied:
							_ = s.reloadAll(ctx, false)
							st, _ := s.reg.State()
							_ = s.reconcileListeners(ctx, st.DNS)
						default:
							s.rebuildLocalZone(ctx)
						}
					}
				}
			}()
		}

		// Non-blocking batched query log writer & retention pruner
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			flushTicker := time.NewTicker(1 * time.Second)
			pruneTicker := time.NewTicker(15 * time.Minute)
			defer flushTicker.Stop()
			defer pruneTicker.Stop()

			batch := make([]model.DNSQueryEntry, 0, 128)
			flush := func() {
				if len(batch) == 0 || s.stores == nil || s.stores.Telemetry == nil {
					batch = batch[:0]
					return
				}
				_ = s.stores.Telemetry.InsertDNSQueries(context.Background(), batch)
				batch = batch[:0]
			}
			for {
				select {
				case <-ctx.Done():
					flush()
					return
				case <-s.stopCh:
					for {
						select {
						case entry := <-s.logCh:
							batch = append(batch, entry)
							if len(batch) >= 128 {
								flush()
							}
						default:
							flush()
							return
						}
					}
				case entry := <-s.logCh:
					batch = append(batch, entry)
					if len(batch) >= 128 {
						flush()
					}
				case <-flushTicker.C:
					flush()
				case <-pruneTicker.C:
					if s.stores != nil && s.stores.Telemetry != nil {
						st, _ := s.reg.State()
						age := time.Duration(st.System.QueryLogRetentionDays) * 24 * time.Hour
						_ = s.stores.Telemetry.PruneDNSLog(context.Background(), age, st.System.QueryLogMaxRows)
					}
				}
			}
		}()

		// Periodic blocklist refresh
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ticker := time.NewTicker(6 * time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-s.stopCh:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					_ = s.RefreshBlocklists(ctx)
				}
			}
		}()
	})
}

func (s *Server) reloadAll(ctx context.Context, fetchBlocklists bool) error {
	st, _ := s.reg.State()
	if err := s.tlsMgr.ApplyConfig(st.DNS.TLS); err != nil {
		s.logger.Warn("failed to apply TLS config", "mode", st.DNS.TLS.Mode, "err", err)
	}

	fwd, err := NewForwarder(st.DNS, func(h UpstreamHealth) {
		if s.bus != nil {
			s.bus.Publish(bus.Event{Type: bus.EventDNSUpstreamHealth, Payload: h})
		}
	})
	if err != nil {
		return err
	}
	if prev := s.forwarder.Swap(fwd); prev != nil {
		prev.Close()
	}
	s.cache.Store(NewResponseCache(st.DNS.CacheSize, st.DNS.CacheMinTTL, st.DNS.CacheMaxTTL))

	eng, _ := s.blocklists.Build(ctx, st.DNS.Blocklists, s.collectAllUserRules(st), fetchBlocklists)
	s.filter.Store(eng)

	s.rebuildLocalZone(ctx)
	return nil
}

func (s *Server) collectAllUserRules(st *model.DesiredState) []string {
	rules := append([]string(nil), st.DNS.UserRules...)
	// Include per-device custom rules scoped automatically to that device
	for _, d := range st.Devices {
		for _, r := range d.DNSPolicy.CustomRules {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			if !strings.Contains(r, "$client=") && !strings.Contains(r, ",client=") {
				if strings.Contains(r, "$") {
					r = r + ",client='" + d.Hostname + "'"
				} else {
					r = r + "$client='" + d.Hostname + "'"
				}
			}
			rules = append(rules, r)
		}
	}
	return rules
}

func (s *Server) rebuildLocalZone(ctx context.Context) {
	st, _ := s.reg.State()
	var leases []model.Lease
	if s.stores != nil {
		leases, _ = s.stores.Telemetry.ListLeases(ctx, 0, true)
	}
	s.dynMu.RLock()
	pfxs := make(map[string]netip.Prefix, len(s.activePrefixes))
	for k, v := range s.activePrefixes {
		pfxs[k] = v
	}
	obs6 := make(map[string][]string, len(s.observedIPv6))
	for k, v := range s.observedIPv6 {
		obs6[k] = append([]string(nil), v...)
	}
	s.dynMu.RUnlock()

	z := BuildLocalZone(LocalZoneInput{
		State:        st,
		Leases:       leases,
		ActivePrefix: pfxs,
		ObservedIPv6: obs6,
	})
	s.zone.Store(z)
}

// --- Core DNS Resolution Pipeline ---

func (s *Server) serveDNS(w mdns.ResponseWriter, req *mdns.Msg, proto string) {
	clientAddr := ""
	if w.RemoteAddr() != nil {
		host, _, err := net.SplitHostPort(w.RemoteAddr().String())
		if err == nil {
			clientAddr = host
		} else {
			clientAddr = w.RemoteAddr().String()
		}
	}
	resp, _ := s.handleQuery(context.Background(), req, clientAddr, proto, true)
	_ = w.WriteMsg(resp)
}

// DoHHandler implements RFC 8484 DNS-over-HTTPS (GET ?dns= and POST application/dns-message).
func (s *Server) DoHHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var wire []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			b64 := r.URL.Query().Get("dns")
			if b64 == "" {
				http.Error(w, "missing dns query parameter", http.StatusBadRequest)
				return
			}
			wire, err = base64.RawURLEncoding.DecodeString(b64)
			if err != nil {
				http.Error(w, "invalid base64url dns parameter", http.StatusBadRequest)
				return
			}
		case http.MethodPost:
			wire, err = io.ReadAll(io.LimitReader(r.Body, 65535))
			if err != nil {
				http.Error(w, "failed to read request body", http.StatusBadRequest)
				return
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		req := new(mdns.Msg)
		if err := req.Unpack(wire); err != nil {
			http.Error(w, "invalid DNS message", http.StatusBadRequest)
			return
		}

		clientAddr, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			clientAddr = r.RemoteAddr
		}
		resp, _ := s.handleQuery(r.Context(), req, clientAddr, "doh", true)
		out, err := resp.Pack()
		if err != nil {
			http.Error(w, "failed to pack DNS response", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	})
}

func (s *Server) handleQuery(ctx context.Context, req *mdns.Msg, clientIP, proto string, recordStats bool) (*mdns.Msg, TestResult) {
	start := time.Now()
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		resp.Rcode = mdns.RcodeFormatError
		return resp, TestResult{RCode: "FORMERR"}
	}
	q := req.Question[0]
	domain := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	qtypeStr := mdns.TypeToString[q.Qtype]
	if qtypeStr == "" {
		qtypeStr = strconv.Itoa(int(q.Qtype))
	}

	st, _ := s.reg.State()

	// Refuse ANY queries if configured
	if st.DNS.RefuseANY && q.Qtype == mdns.TypeANY {
		resp.Rcode = mdns.RcodeRefused
		return resp, TestResult{Domain: domain, QType: qtypeStr, ClientIP: clientIP, Action: "blocked", RCode: "REFUSED"}
	}

	// Per-client rate limit
	if st.DNS.RateLimitPerSec > 0 && !s.allowRate(clientIP, st.DNS.RateLimitPerSec) {
		resp.Rcode = mdns.RcodeRefused
		return resp, TestResult{Domain: domain, QType: qtypeStr, ClientIP: clientIP, Action: "blocked", Rule: "ratelimit", RCode: "REFUSED"}
	}

	z := s.zone.Load()
	client := z.ClientForIP(clientIP)

	res := TestResult{
		Domain:   domain,
		QType:    qtypeStr,
		ClientIP: clientIP,
	}

	// 1. Authoritative local zone + custom/wildcard records (always fast, never touches upstream!)
	if answers, authority, rcode, handled := z.Resolve(q); handled {
		resp.Authoritative = true
		resp.Answer = answers
		resp.Ns = authority
		resp.Rcode = rcode
		res.Action = "local"

		// If a custom CNAME points to an external domain for an A/AAAA query, chase it upstream
		// so stub resolvers receive the final A/AAAA answer alongside the CNAME record.
		if target, needChase := z.NeedsUpstreamCNAMEChase(q, answers, rcode); needChase {
			fwd := s.forwarder.Load()
			if fwd.HasUpstreams() {
				targetQ := mdns.Question{Name: target, Qtype: q.Qtype, Qclass: q.Qclass}
				upMsg, upAddr, _, upErr := s.resolveExternal(ctx, targetQ)
				if upErr == nil && upMsg != nil {
					resp.Authoritative = false
					resp.Answer = append(resp.Answer, upMsg.Answer...)
					if upMsg.Rcode != mdns.RcodeSuccess {
						resp.Rcode = upMsg.Rcode
						resp.Ns = upMsg.Ns
					}
					res.Upstream = upAddr
					s.learnIPDomains(domain, upMsg.Answer)
				} else {
					resp.Authoritative = false
					res.Action = "error"
					res.Upstream = upAddr
					if upMsg != nil {
						resp.Rcode = upMsg.Rcode
					} else {
						resp.Rcode = mdns.RcodeServerFailure
					}
				}
			}
		}

		res.RCode = mdns.RcodeToString[resp.Rcode]
		if res.RCode == "" {
			res.RCode = "NOERROR"
		}
		res.Answers = formatRRs(resp.Answer)
		res.LatencyMs = elapsedMs(start)
		if recordStats {
			s.recordQuery(st, client, q, proto, res, start)
		}
		return resp, res
	}

	// 2. Blocking / Filtering evaluation
	if s.shouldFilter(st, client) {
		if fe := s.filter.Load(); fe != nil {
			dec := fe.Evaluate(domain, qtypeStr, client)
			if dec.Blocked {
				s.applyBlockedResponse(st.DNS, q, resp)
				res.Action = "blocked"
				res.Rule = dec.Rule
				res.Source = dec.Source
				res.RCode = mdns.RcodeToString[resp.Rcode]
				res.Answers = formatRRs(resp.Answer)
				res.LatencyMs = elapsedMs(start)
				if recordStats {
					s.recordQuery(st, client, q, proto, res, start)
				}
				return resp, res
			}
		}
	}

	// 3 & 4. Cache lookup and bounded upstream resolution with detached singleflight deduplication
	upMsg, upAddr, fromCache, err := s.resolveExternal(ctx, q)
	if fromCache && upMsg != nil {
		rcode := upMsg.Rcode
		upMsg.SetReply(req)
		upMsg.Rcode = rcode
		upMsg.RecursionAvailable = true
		res.Action = "cached"
		res.RCode = mdns.RcodeToString[upMsg.Rcode]
		res.Answers = formatRRs(upMsg.Answer)
		res.LatencyMs = elapsedMs(start)
		if recordStats {
			s.recordQuery(st, client, q, proto, res, start)
		}
		return upMsg, res
	}
	if err != nil || upMsg == nil {
		if upMsg != nil {
			rcode := upMsg.Rcode
			upMsg.SetReply(req)
			upMsg.Rcode = rcode
			upMsg.RecursionAvailable = true
			res.Action = "error"
			res.RCode = mdns.RcodeToString[upMsg.Rcode]
			if res.RCode == "" {
				res.RCode = "SERVFAIL"
			}
			res.Upstream = upAddr
			res.LatencyMs = elapsedMs(start)
			if recordStats {
				s.recordQuery(st, client, q, proto, res, start)
			}
			return upMsg, res
		}
		resp.Rcode = mdns.RcodeServerFailure
		res.Action = "error"
		res.RCode = "SERVFAIL"
		res.Upstream = upAddr
		res.LatencyMs = elapsedMs(start)
		if recordStats {
			s.recordQuery(st, client, q, proto, res, start)
		}
		return resp, res
	}

	rcode := upMsg.Rcode
	upMsg.SetReply(req)
	upMsg.Rcode = rcode
	upMsg.RecursionAvailable = true
	s.learnIPDomains(domain, upMsg.Answer)

	res.Action = "allowed"
	res.Upstream = upAddr
	res.RCode = mdns.RcodeToString[upMsg.Rcode]
	res.Answers = formatRRs(upMsg.Answer)
	res.LatencyMs = elapsedMs(start)
	if recordStats {
		s.recordQuery(st, client, q, proto, res, start)
	}
	return upMsg, res
}

var errUpstreamBusy = errors.New("upstream concurrency limit reached")

func (s *Server) resolveExternal(ctx context.Context, q mdns.Question) (*mdns.Msg, string, bool, error) {
	cache := s.cache.Load()
	if cached, ok := cache.Get(q); ok {
		return cached, "", true, nil
	}

	fwd := s.forwarder.Load()
	upMsg, upAddr, err := cache.DoContext(ctx, q, func() (*mdns.Msg, string, error) {
		select {
		case s.upstreamSem <- struct{}{}:
			defer func() { <-s.upstreamSem }()
		default:
			return nil, "", errUpstreamBusy
		}
		// Detach from the initiating client's cancellation so coalesced singleflight waiters
		// are not poisoned if one client (e.g. DoH) disconnects early, while keeping a strict timeout.
		sfCtx, sfCancel := context.WithTimeout(context.WithoutCancel(ctx), fwd.TotalTimeout())
		defer sfCancel()

		upReq := new(mdns.Msg)
		upReq.SetQuestion(q.Name, q.Qtype)
		upReq.RecursionDesired = true
		m, a, e := fwd.Exchange(sfCtx, upReq)
		if e == nil && m != nil {
			cache.Set(q, m)
		}
		return m, a, e
	})
	return upMsg, upAddr, false, err
}

func (s *Server) shouldFilter(st *model.DesiredState, client ClientContext) bool {
	if !st.DNS.BlockingEnabled {
		return false
	}
	if s.reg.Ephemeral().IsBlockingPaused(client.DeviceID, client.Groups) {
		return false
	}
	// Check per-device explicit policy
	if client.DeviceID != "" {
		for _, d := range st.Devices {
			if d.ID == client.DeviceID {
				switch d.DNSPolicy.BlockingMode {
				case "disabled":
					return false
				case "enabled":
					return true
				}
				break
			}
		}
	}
	// Check group profiles (if device belongs to a group with blocking disabled and none override)
	if len(client.Groups) > 0 {
		anyGroupEnabled := false
		matchedGroup := false
		for _, gName := range client.Groups {
			for _, g := range st.Groups {
				if g.Name == gName {
					matchedGroup = true
					if g.DNSProfile.BlockingEnabled {
						anyGroupEnabled = true
					}
				}
			}
		}
		if matchedGroup && !anyGroupEnabled {
			return false
		}
	}
	return true
}

func (s *Server) applyBlockedResponse(cfg model.DNSConfig, q mdns.Question, resp *mdns.Msg) {
	ttl := uint32(cfg.BlockedTTL)
	if ttl == 0 {
		ttl = 10
	}
	switch cfg.BlockingMode {
	case "null-ip":
		resp.Rcode = mdns.RcodeSuccess
		if q.Qtype == mdns.TypeA {
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: ttl},
				A:   net.IPv4zero,
			})
		} else if q.Qtype == mdns.TypeAAAA {
			resp.Answer = append(resp.Answer, &mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: ttl},
				AAAA: net.IPv6zero,
			})
		}
	case "refused":
		resp.Rcode = mdns.RcodeRefused
	default: // nxdomain
		resp.Rcode = mdns.RcodeNameError
	}
}

func (s *Server) learnIPDomains(domain string, answers []mdns.RR) {
	if len(answers) == 0 {
		return
	}
	s.dynMu.Lock()
	if len(s.ipToDomain) > 20000 {
		s.ipToDomain = make(map[string]string, 4096)
	}
	for _, rr := range answers {
		switch v := rr.(type) {
		case *mdns.A:
			s.ipToDomain[v.A.String()] = domain
		case *mdns.AAAA:
			s.ipToDomain[v.AAAA.String()] = domain
		}
	}
	s.dynMu.Unlock()
}

const (
	maxRLBuckets      = 10000
	rlBucketStaleTTL  = 5 * time.Minute
	maxTrackedCounter = 10000
)

func (s *Server) allowRate(clientIP string, limitPerSec int) bool {
	now := time.Now()
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	b, ok := s.rlBuckets[clientIP]
	if !ok {
		if len(s.rlBuckets) >= maxRLBuckets {
			// Evict stale client buckets first.
			for k, v := range s.rlBuckets {
				if now.Sub(v.last) > rlBucketStaleTTL {
					delete(s.rlBuckets, k)
				}
			}
			// If still at capacity, evict the oldest half to bound memory strictly.
			if len(s.rlBuckets) >= maxRLBuckets {
				type entry struct {
					k    string
					last time.Time
				}
				all := make([]entry, 0, len(s.rlBuckets))
				for k, v := range s.rlBuckets {
					all = append(all, entry{k: k, last: v.last})
				}
				sort.Slice(all, func(i, j int) bool { return all[i].last.Before(all[j].last) })
				drop := len(all) / 2
				for i := 0; i < drop; i++ {
					delete(s.rlBuckets, all[i].k)
				}
			}
		}
		b = &clientBucket{tokens: float64(limitPerSec), last: now}
		s.rlBuckets[clientIP] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * float64(limitPerSec)
	if b.tokens > float64(limitPerSec*2) {
		b.tokens = float64(limitPerSec * 2)
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func incrementBoundedCounter(m map[string]uint64, key string, maxSize int) {
	if _, exists := m[key]; !exists && len(m) >= maxSize {
		keep := topN(m, maxSize/2)
		clear(m)
		for _, rc := range keep {
			m[rc.Key] = rc.Count
		}
	}
	m[key]++
}

func (s *Server) recordQuery(st *model.DesiredState, client ClientContext, q mdns.Question, proto string, res TestResult, start time.Time) {
	s.totalQueries.Add(1)
	s.latencySumUs.Add(uint64(time.Since(start).Microseconds()))
	switch res.Action {
	case "blocked":
		s.blockedQueries.Add(1)
	case "cached":
		s.cachedQueries.Add(1)
	case "local":
		s.localQueries.Add(1)
	case "error":
		s.errorQueries.Add(1)
	}

	// Skip ignored domains from top stats & query log
	for _, ign := range st.DNS.QueryLogIgnored {
		if strings.EqualFold(ign, res.Domain) || strings.HasSuffix(res.Domain, "."+strings.ToLower(ign)) {
			return
		}
	}

	clientKey := client.Hostname
	if clientKey == "" {
		clientKey = client.IP
	}
	s.statsMu.Lock()
	incrementBoundedCounter(s.topDomains, res.Domain, maxTrackedCounter)
	if res.Action == "blocked" {
		incrementBoundedCounter(s.topBlocked, res.Domain, maxTrackedCounter)
	}
	incrementBoundedCounter(s.topClients, clientKey, maxTrackedCounter)
	s.updateDeviceStatLocked(client.DeviceID, client.IP, client.Hostname, res.Action, start.UTC())
	s.statsMu.Unlock()

	if !st.DNS.QueryLogEnabled {
		return
	}
	entry := model.DNSQueryEntry{
		Timestamp:  start.UTC(),
		ClientIP:   client.IP,
		DeviceID:   client.DeviceID,
		DeviceName: client.Hostname,
		Domain:     res.Domain,
		QType:      res.QType,
		Protocol:   proto,
		Action:     res.Action,
		Rule:       res.Rule,
		Upstream:   res.Upstream,
		RCode:      res.RCode,
		Answer:     strings.Join(res.Answers, ", "),
		DurationMs: res.LatencyMs,
	}
	select {
	case s.logCh <- entry:
	default:
		// Never block DNS resolution if telemetry writer lags.
	}
	if s.bus != nil {
		s.bus.Publish(bus.Event{Type: bus.EventDNSQuery, Payload: entry})
	}
}

func (s *Server) hydrateStats(ctx context.Context) {
	if s.stores == nil || s.stores.Telemetry == nil {
		return
	}
	z := s.zone.Load()
	const pageSize = 1000
	const maxRows = 10000

	for offset := 0; offset < maxRows; offset += pageSize {
		rows, err := s.stores.Telemetry.QueryDNSLog(ctx, store.DNSQueryFilter{
			Limit:  pageSize,
			Offset: offset,
		})
		if err != nil || len(rows) == 0 {
			break
		}
		s.statsMu.Lock()
		for _, e := range rows {
			s.totalQueries.Add(1)
			if e.DurationMs > 0 {
				s.latencySumUs.Add(uint64(e.DurationMs * 1000.0))
			}
			switch e.Action {
			case "blocked":
				s.blockedQueries.Add(1)
			case "cached":
				s.cachedQueries.Add(1)
			case "local":
				s.localQueries.Add(1)
			case "error":
				s.errorQueries.Add(1)
			}
			if e.Domain != "" {
				incrementBoundedCounter(s.topDomains, e.Domain, maxTrackedCounter)
				if e.Action == "blocked" {
					incrementBoundedCounter(s.topBlocked, e.Domain, maxTrackedCounter)
				}
			}
			deviceID := e.DeviceID
			hostname := e.DeviceName
			if (deviceID == "" || hostname == "") && e.ClientIP != "" && z != nil {
				c := z.ClientForIP(e.ClientIP)
				if deviceID == "" {
					deviceID = c.DeviceID
				}
				if hostname == "" {
					hostname = c.Hostname
				}
			}
			clientKey := hostname
			if clientKey == "" {
				clientKey = e.ClientIP
			}
			if clientKey != "" {
				s.topClients[clientKey]++
			}
			s.updateDeviceStatLocked(deviceID, e.ClientIP, hostname, e.Action, e.Timestamp)
		}
		s.statsMu.Unlock()
		if len(rows) < pageSize {
			break
		}
	}
}

func (s *Server) updateDeviceStatLocked(deviceID, clientIP, hostname, action string, ts time.Time) {
	var key string
	switch {
	case deviceID != "":
		key = "dev:" + deviceID
	case clientIP != "":
		key = "ip:" + clientIP
	case hostname != "":
		key = "host:" + hostname
	default:
		return
	}
	ds, ok := s.deviceStats[key]
	if !ok {
		if len(s.deviceStats) >= maxTrackedCounter {
			oldestIPKey := ""
			var oldestIPTime time.Time
			oldestAnyKey := ""
			var oldestAnyTime time.Time
			for k, v := range s.deviceStats {
				if strings.HasPrefix(k, "ip:") {
					if oldestIPKey == "" || v.LastQueryAt.Before(oldestIPTime) {
						oldestIPKey = k
						oldestIPTime = v.LastQueryAt
					}
				}
				if oldestAnyKey == "" || v.LastQueryAt.Before(oldestAnyTime) {
					oldestAnyKey = k
					oldestAnyTime = v.LastQueryAt
				}
			}
			if oldestIPKey != "" {
				delete(s.deviceStats, oldestIPKey)
			} else if oldestAnyKey != "" {
				delete(s.deviceStats, oldestAnyKey)
			}
		}
		ds = &DeviceDNSStats{
			DeviceID: deviceID,
			ClientIP: clientIP,
			Hostname: hostname,
		}
		s.deviceStats[key] = ds
	}
	ds.TotalQueries++
	if action == "blocked" {
		ds.BlockedQueries++
	}
	if ds.TotalQueries > 0 {
		ds.BlockedPct = float64(ds.BlockedQueries) * 100.0 / float64(ds.TotalQueries)
	}
	if ts.After(ds.LastQueryAt) {
		ds.LastQueryAt = ts
		if clientIP != "" {
			ds.ClientIP = clientIP
		}
	} else if ds.ClientIP == "" && clientIP != "" {
		ds.ClientIP = clientIP
	}
	if ds.DeviceID == "" && deviceID != "" {
		ds.DeviceID = deviceID
	}
	if ds.Hostname == "" && hostname != "" {
		ds.Hostname = hostname
	}
}

// --- api.DNSProvider Implementation ---

func (s *Server) DeviceStats() []DeviceDNSStats {
	s.statsMu.Lock()
	out := make([]DeviceDNSStats, 0, len(s.deviceStats))
	for _, ds := range s.deviceStats {
		cp := *ds
		if cp.TotalQueries > 0 {
			cp.BlockedPct = float64(cp.BlockedQueries) * 100.0 / float64(cp.TotalQueries)
		}
		out = append(out, cp)
	}
	s.statsMu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalQueries != out[j].TotalQueries {
			return out[i].TotalQueries > out[j].TotalQueries
		}
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].ClientIP < out[j].ClientIP
	})
	return out
}

func (s *Server) Stats() StatsSnapshot {
	tot := s.totalQueries.Load()
	blk := s.blockedQueries.Load()
	pct := 0.0
	avgMs := 0.0
	if tot > 0 {
		pct = float64(blk) * 100.0 / float64(tot)
		avgMs = (float64(s.latencySumUs.Load()) / float64(tot)) / 1000.0
	}
	rules := 0
	if fe := s.filter.Load(); fe != nil {
		rules = fe.TotalRules
	}
	s.statsMu.Lock()
	td := topN(s.topDomains, 10)
	tb := topN(s.topBlocked, 10)
	tc := topN(s.topClients, 10)
	s.statsMu.Unlock()

	return StatsSnapshot{
		TotalQueries:   tot,
		BlockedQueries: blk,
		CachedQueries:  s.cachedQueries.Load(),
		LocalQueries:   s.localQueries.Load(),
		ErrorQueries:   s.errorQueries.Load(),
		BlockedPct:     pct,
		AvgLatencyMs:   avgMs,
		FilterRules:    rules,
		Upstreams:      s.forwarder.Load().Health(),
		TLS:            s.tlsMgr.Status(),
		TopDomains:     td,
		TopBlocked:     tb,
		TopClients:     tc,
	}
}

func (s *Server) BlocklistStatus() []BlocklistInfo {
	st, _ := s.reg.State()
	return s.blocklists.Status(st.DNS.Blocklists)
}

func (s *Server) RefreshBlocklists(ctx context.Context) error {
	st, _ := s.reg.State()
	eng, fetchErrs := s.blocklists.Build(ctx, st.DNS.Blocklists, s.collectAllUserRules(st), true)
	s.filter.Store(eng)
	if s.bus != nil {
		s.bus.Publish(bus.Event{
			Type: bus.EventDNSBlocklistReloaded,
			Payload: map[string]any{
				"total_rules": eng.TotalRules,
				"errors":      fetchErrs,
			},
		})
	}
	if len(fetchErrs) > 0 {
		return errors.New(strings.Join(fetchErrs, "; "))
	}
	return nil
}

func (s *Server) TestDomain(ctx context.Context, domain, qtype, clientIP string) (TestResult, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return TestResult{}, errors.New("domain is required")
	}
	qt := mdns.TypeA
	if qtype != "" {
		if parsed, ok := mdns.StringToType[strings.ToUpper(qtype)]; ok {
			qt = parsed
		} else {
			return TestResult{}, fmt.Errorf("unknown qtype %q", qtype)
		}
	}
	req := new(mdns.Msg)
	req.SetQuestion(mdns.Fqdn(domain), qt)
	_, res := s.handleQuery(ctx, req, clientIP, "test", false)
	return res, nil
}

func formatRRs(rrs []mdns.RR) []string {
	out := make([]string, 0, len(rrs))
	for _, rr := range rrs {
		switch v := rr.(type) {
		case *mdns.A:
			out = append(out, v.A.String())
		case *mdns.AAAA:
			out = append(out, v.AAAA.String())
		case *mdns.PTR:
			out = append(out, v.Ptr)
		case *mdns.CNAME:
			out = append(out, v.Target)
		case *mdns.TXT:
			out = append(out, strings.Join(v.Txt, " "))
		default:
			out = append(out, rr.String())
		}
	}
	return out
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}

func topN(m map[string]uint64, n int) []RankedCount {
	out := make([]RankedCount, 0, len(m))
	for k, v := range m {
		out = append(out, RankedCount{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
