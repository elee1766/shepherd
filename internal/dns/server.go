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
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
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

	statsMu    sync.Mutex
	topDomains map[string]uint64
	topBlocked map[string]uint64
	topClients map[string]uint64

	// Running listeners
	srvMu      sync.Mutex
	dnsServers []*mdns.Server
	udpConns   []net.PacketConn
	tcpListens []net.Listener
	dotListens []net.Listener

	stopCh chan struct{}
	bgOnce sync.Once
	wg     sync.WaitGroup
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
		logger = slog.Default()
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
		stopCh:         make(chan struct{}),
	}

	if err := s.reloadAll(ctx, false); err != nil {
		tlsMgr.Close()
		return nil, err
	}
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
	if !st.DNS.Enabled {
		s.startBackgroundLoops(ctx)
		return nil
	}

	var l Listeners
	addrs := st.DNS.ListenAddresses
	if len(addrs) == 0 {
		addrs = []string{"0.0.0.0"}
	}
	for _, host := range addrs {
		addr := net.JoinHostPort(host, strconv.Itoa(st.DNS.Port))
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			s.closeListeners(l)
			return fmt.Errorf("listen udp %s: %w", addr, err)
		}
		l.UDP = append(l.UDP, pc)

		ln, err := net.Listen("tcp", addr)
		if err != nil {
			s.closeListeners(l)
			return fmt.Errorf("listen tcp %s: %w", addr, err)
		}
		l.TCP = append(l.TCP, ln)

		if st.DNS.DoTEnabled {
			dotAddr := net.JoinHostPort(host, strconv.Itoa(st.DNS.DoTPort))
			dln, err := net.Listen("tcp", dotAddr)
			if err != nil {
				s.closeListeners(l)
				return fmt.Errorf("listen dot %s: %w", dotAddr, err)
			}
			l.DoT = append(l.DoT, dln)
		}
	}
	return s.StartWithListeners(ctx, l)
}

// StartWithListeners runs UDP/TCP/DoT DNS servers on pre-bound sockets.
func (s *Server) StartWithListeners(ctx context.Context, l Listeners) error {
	s.srvMu.Lock()
	s.udpConns = l.UDP
	s.tcpListens = l.TCP
	s.dotListens = l.DoT

	for _, pc := range l.UDP {
		ds := &mdns.Server{
			PacketConn:   pc,
			Handler:      mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) { s.serveDNS(w, r, "udp") }),
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
		}
		s.dnsServers = append(s.dnsServers, ds)
		s.wg.Add(1)
		go func(srv *mdns.Server) {
			defer s.wg.Done()
			if err := srv.ActivateAndServe(); err != nil {
				s.logger.Debug("udp dns server stopped", "err", err)
			}
		}(ds)
	}

	for _, ln := range l.TCP {
		ds := &mdns.Server{
			Listener:     ln,
			Handler:      mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) { s.serveDNS(w, r, "tcp") }),
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
			IdleTimeout:  func() time.Duration { return 10 * time.Second },
		}
		s.dnsServers = append(s.dnsServers, ds)
		s.wg.Add(1)
		go func(srv *mdns.Server) {
			defer s.wg.Done()
			if err := srv.ActivateAndServe(); err != nil {
				s.logger.Debug("tcp dns server stopped", "err", err)
			}
		}(ds)
	}

	for _, ln := range l.DoT {
		tlsLn := tls.NewListener(ln, s.tlsMgr.TLSConfig())
		ds := &mdns.Server{
			Listener:     tlsLn,
			Net:          "tcp-tls",
			Handler:      mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) { s.serveDNS(w, r, "dot") }),
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
			IdleTimeout:  func() time.Duration { return 15 * time.Second },
		}
		s.dnsServers = append(s.dnsServers, ds)
		s.wg.Add(1)
		go func(srv *mdns.Server) {
			defer s.wg.Done()
			if err := srv.ActivateAndServe(); err != nil {
				s.logger.Debug("dot dns server stopped", "err", err)
			}
		}(ds)
	}
	s.srvMu.Unlock()

	s.startBackgroundLoops(ctx)
	return nil
}

func (s *Server) closeListeners(l Listeners) {
	for _, c := range l.UDP {
		_ = c.Close()
	}
	for _, ln := range l.TCP {
		_ = ln.Close()
	}
	for _, ln := range l.DoT {
		_ = ln.Close()
	}
}

func (s *Server) Stop(ctx context.Context) error {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	s.srvMu.Lock()
	servers := append([]*mdns.Server(nil), s.dnsServers...)
	s.srvMu.Unlock()
	for _, ds := range servers {
		_ = ds.ShutdownContext(ctx)
	}
	s.wg.Wait()
	s.tlsMgr.Close()
	return nil
}

// BoundAddresses returns the actual bound UDP/TCP/DoT socket addresses (useful for tests & status).
func (s *Server) BoundAddresses() (udpAddrs, tcpAddrs, dotAddrs []string) {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	for _, c := range s.udpConns {
		udpAddrs = append(udpAddrs, c.LocalAddr().String())
	}
	for _, l := range s.tcpListens {
		tcpAddrs = append(tcpAddrs, l.Addr().String())
	}
	for _, l := range s.dotListens {
		dotAddrs = append(dotAddrs, l.Addr().String())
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
				if len(batch) == 0 || s.stores == nil {
					return
				}
				_ = s.stores.Telemetry.InsertDNSQueries(context.Background(), batch)
				batch = batch[:0]
			}
			for {
				select {
				case <-s.stopCh:
					flush()
					return
				case entry := <-s.logCh:
					batch = append(batch, entry)
					if len(batch) >= 128 {
						flush()
					}
				case <-flushTicker.C:
					flush()
				case <-pruneTicker.C:
					st, _ := s.reg.State()
					age := time.Duration(st.System.QueryLogRetentionDays) * 24 * time.Hour
					_ = s.stores.Telemetry.PruneDNSLog(context.Background(), age, st.System.QueryLogMaxRows)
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
	_ = s.tlsMgr.ApplyConfig(st.DNS.TLS)

	fwd, err := NewForwarder(st.DNS, func(h UpstreamHealth) {
		if s.bus != nil {
			s.bus.Publish(bus.Event{Type: bus.EventDNSUpstreamHealth, Payload: h})
		}
	})
	if err != nil {
		return err
	}
	s.forwarder.Store(fwd)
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
			if !strings.Contains(r, "$client=") {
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
	if answers, handled := z.Resolve(q); handled {
		resp.Authoritative = true
		resp.Answer = answers
		resp.Rcode = mdns.RcodeSuccess
		res.Action = "local"
		res.RCode = "NOERROR"
		res.Answers = formatRRs(answers)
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

	// 3. Cache lookup
	cache := s.cache.Load()
	if cached, ok := cache.Get(q); ok {
		cached.SetReply(req)
		cached.RecursionAvailable = true
		res.Action = "cached"
		res.RCode = mdns.RcodeToString[cached.Rcode]
		res.Answers = formatRRs(cached.Answer)
		res.LatencyMs = elapsedMs(start)
		if recordStats {
			s.recordQuery(st, client, q, proto, res, start)
		}
		return cached, res
	}

	// 4. Bounded upstream resolution with singleflight deduplication
	select {
	case s.upstreamSem <- struct{}{}:
		defer func() { <-s.upstreamSem }()
	default:
		resp.Rcode = mdns.RcodeServerFailure
		res.Action = "error"
		res.RCode = "SERVFAIL"
		res.LatencyMs = elapsedMs(start)
		if recordStats {
			s.recordQuery(st, client, q, proto, res, start)
		}
		return resp, res
	}

	fwd := s.forwarder.Load()
	upMsg, upAddr, err := cache.Do(q, func() (*mdns.Msg, string, error) {
		upReq := new(mdns.Msg)
		upReq.SetQuestion(q.Name, q.Qtype)
		upReq.RecursionDesired = true
		m, a, e := fwd.Exchange(ctx, upReq)
		if e == nil && m != nil {
			cache.Set(q, m)
		}
		return m, a, e
	})
	if err != nil || upMsg == nil {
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

	upMsg.SetReply(req)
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

func (s *Server) allowRate(clientIP string, limitPerSec int) bool {
	now := time.Now()
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	b, ok := s.rlBuckets[clientIP]
	if !ok {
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
	s.topDomains[res.Domain]++
	if res.Action == "blocked" {
		s.topBlocked[res.Domain]++
	}
	s.topClients[clientKey]++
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

// --- api.DNSProvider Implementation ---

func (s *Server) Stats() any {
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

func (s *Server) BlocklistStatus() any {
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

func (s *Server) TestDomain(ctx context.Context, domain, qtype, clientIP string) (any, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil, errors.New("domain is required")
	}
	qt := mdns.TypeA
	if qtype != "" {
		if parsed, ok := mdns.StringToType[strings.ToUpper(qtype)]; ok {
			qt = parsed
		} else {
			return nil, fmt.Errorf("unknown qtype %q", qtype)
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
