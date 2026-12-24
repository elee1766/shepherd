package dns

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ameshkov/dnscrypt/v2"
	"github.com/ameshkov/dnsstamps"
	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/pkg/model"
)

// UpstreamHealth tracks operational telemetry for a single upstream resolver.
type UpstreamHealth struct {
	Address     string    `json:"address"`
	Protocol    string    `json:"protocol"`
	Healthy     bool      `json:"healthy"`
	AvgLatencyMs float64  `json:"avg_latency_ms"`
	Successes   uint64    `json:"successes"`
	Errors      uint64    `json:"errors"`
	LastError   string    `json:"last_error,omitempty"`
	LastChecked time.Time `json:"last_checked,omitempty"`
}

type upstreamClient interface {
	Address() string
	Protocol() string
	Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error)
}

type trackedUpstream struct {
	client       upstreamClient
	mu           sync.RWMutex
	healthy      bool
	consecFails  int
	ewmaMs       float64
	successes    uint64
	errors       uint64
	lastErr      string
	lastChecked  time.Time
}

func (u *trackedUpstream) recordSuccess(d time.Duration) (healthChanged bool) {
	ms := float64(d.Microseconds()) / 1000.0
	u.mu.Lock()
	defer u.mu.Unlock()
	wasHealthy := u.healthy
	u.healthy = true
	u.consecFails = 0
	u.successes++
	u.lastErr = ""
	u.lastChecked = time.Now().UTC()
	if u.ewmaMs == 0 {
		u.ewmaMs = ms
	} else {
		u.ewmaMs = 0.7*u.ewmaMs + 0.3*ms
	}
	return !wasHealthy
}

func (u *trackedUpstream) recordFailure(err error) (healthChanged bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	wasHealthy := u.healthy
	u.errors++
	u.consecFails++
	u.lastErr = err.Error()
	u.lastChecked = time.Now().UTC()
	if u.consecFails >= 3 {
		u.healthy = false
	}
	return wasHealthy && !u.healthy
}

func (u *trackedUpstream) snapshot() UpstreamHealth {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return UpstreamHealth{
		Address:      u.client.Address(),
		Protocol:     u.client.Protocol(),
		Healthy:      u.healthy,
		AvgLatencyMs: u.ewmaMs,
		Successes:    u.successes,
		Errors:       u.errors,
		LastError:    u.lastErr,
		LastChecked:  u.lastChecked,
	}
}

var errSiblingWon = errors.New("sibling upstream won")

func isRetriableRcode(rcode int) bool {
	return rcode == mdns.RcodeServerFailure || rcode == mdns.RcodeRefused || rcode == mdns.RcodeFormatError
}

// Forwarder dispatches DNS queries across configured DoH, DoT, DNSCrypt, and UDP/TCP upstreams.
type Forwarder struct {
	mode          string // parallel, fastest, round-robin
	timeout       time.Duration
	primaries     []*trackedUpstream
	fallbacks     []*trackedUpstream
	rrCounter     atomic.Uint64
	onHealthChange func(UpstreamHealth)
}

func NewForwarder(cfg model.DNSConfig, onHealthChange func(UpstreamHealth)) (*Forwarder, error) {
	timeout := time.Duration(cfg.UpstreamTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	f := &Forwarder{
		mode:           cfg.UpstreamMode,
		timeout:        timeout,
		onHealthChange: onHealthChange,
	}
	if f.mode == "" {
		f.mode = "parallel"
	}
	for _, spec := range cfg.Upstreams {
		c, err := buildUpstreamClient(spec, cfg.BootstrapDNS, timeout)
		if err != nil {
			continue
		}
		f.primaries = append(f.primaries, &trackedUpstream{client: c, healthy: true})
	}
	for _, spec := range cfg.FallbackUpstreams {
		c, err := buildUpstreamClient(spec, cfg.BootstrapDNS, timeout)
		if err != nil {
			continue
		}
		f.fallbacks = append(f.fallbacks, &trackedUpstream{client: c, healthy: true})
	}
	return f, nil
}

func (f *Forwarder) Health() []UpstreamHealth {
	if f == nil {
		return nil
	}
	out := make([]UpstreamHealth, 0, len(f.primaries)+len(f.fallbacks))
	for _, u := range f.primaries {
		out = append(out, u.snapshot())
	}
	for _, u := range f.fallbacks {
		out = append(out, u.snapshot())
	}
	return out
}

// Close releases idle transport resources held by upstream clients (e.g. DoH HTTP pools).
func (f *Forwarder) Close() {
	if f == nil {
		return
	}
	for _, u := range f.primaries {
		if c, ok := u.client.(io.Closer); ok {
			_ = c.Close()
		}
	}
	for _, u := range f.fallbacks {
		if c, ok := u.client.(io.Closer); ok {
			_ = c.Close()
		}
	}
}

// HasUpstreams reports whether at least one primary or fallback upstream is configured.
func (f *Forwarder) HasUpstreams() bool {
	return f != nil && (len(f.primaries) > 0 || len(f.fallbacks) > 0)
}

// TotalTimeout returns a bounded total timeout covering primary and fallback attempts.
func (f *Forwarder) TotalTimeout() time.Duration {
	if f == nil || f.timeout <= 0 {
		return 10 * time.Second
	}
	if len(f.primaries) > 0 && len(f.fallbacks) > 0 {
		return 2 * f.timeout
	}
	return f.timeout
}

// Exchange forwards req using the configured strategy and falls back if primaries fail.
func (f *Forwarder) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, string, error) {
	if f == nil || (len(f.primaries) == 0 && len(f.fallbacks) == 0) {
		return nil, "", errors.New("no upstream resolvers configured")
	}
	qCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	var lastResp *mdns.Msg
	var lastAddr string
	var lastErr error

	if len(f.primaries) > 0 {
		resp, addr, err := f.exchangePool(qCtx, f.primaries, req)
		if err == nil {
			return resp, addr, nil
		}
		lastResp, lastAddr, lastErr = resp, addr, err
	}
	if len(f.fallbacks) > 0 {
		fbCtx, fbCancel := context.WithTimeout(ctx, f.timeout)
		defer fbCancel()
		resp, addr, err := f.exchangePool(fbCtx, f.fallbacks, req)
		if err == nil {
			return resp, addr, nil
		}
		if resp != nil || lastResp == nil {
			lastResp, lastAddr, lastErr = resp, addr, err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream resolvers failed")
	}
	return lastResp, lastAddr, lastErr
}

func (f *Forwarder) remainingBudget(ctx context.Context) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		return time.Until(dl)
	}
	return f.timeout
}

func (f *Forwarder) exchangePool(ctx context.Context, pool []*trackedUpstream, req *mdns.Msg) (*mdns.Msg, string, error) {
	if len(pool) == 1 {
		return f.callOne(ctx, pool[0], req)
	}
	switch f.mode {
	case "round-robin":
		idx := int(f.rrCounter.Add(1)-1) % len(pool)
		var lastResp *mdns.Msg
		var lastAddr string
		var lastErr error
		for i := 0; i < len(pool); i++ {
			rem := f.remainingBudget(ctx)
			if rem <= 0 {
				if lastErr == nil {
					lastErr = ctx.Err()
				}
				break
			}
			attemptsLeft := len(pool) - i
			attemptTimeout := rem / time.Duration(attemptsLeft)
			if attemptTimeout <= 0 {
				attemptTimeout = rem
			}
			aCtx, aCancel := context.WithTimeout(ctx, attemptTimeout)
			u := pool[(idx+i)%len(pool)]
			resp, addr, err := f.callOne(aCtx, u, req.Copy())
			aCancel()
			if err == nil {
				return resp, addr, nil
			}
			if resp != nil || lastResp == nil {
				lastResp, lastAddr, lastErr = resp, addr, err
			}
		}
		if lastErr == nil {
			lastErr = errors.New("round-robin upstreams failed")
		}
		return lastResp, lastAddr, lastErr

	case "fastest":
		bestIdx := 0
		bestScore := 1e9
		for i, u := range pool {
			snap := u.snapshot()
			score := snap.AvgLatencyMs
			if !snap.Healthy {
				score += 10000
			}
			if score < bestScore {
				bestScore = score
				bestIdx = i
			}
		}
		rem := f.remainingBudget(ctx)
		if rem <= 0 {
			return nil, "", ctx.Err()
		}
		primaryTimeout := rem / 2
		if primaryTimeout <= 0 {
			primaryTimeout = rem
		}
		aCtx, aCancel := context.WithTimeout(ctx, primaryTimeout)
		resp, addr, err := f.callOne(aCtx, pool[bestIdx], req.Copy())
		aCancel()
		if err == nil {
			return resp, addr, nil
		}
		// Fallback to parallel across the remaining upstreams with the remaining budget.
		rest := make([]*trackedUpstream, 0, len(pool)-1)
		for i, u := range pool {
			if i != bestIdx {
				rest = append(rest, u)
			}
		}
		if len(rest) == 0 || ctx.Err() != nil {
			return resp, addr, err
		}
		fbResp, fbAddr, fbErr := f.exchangeParallel(ctx, rest, req)
		if fbErr == nil {
			return fbResp, fbAddr, nil
		}
		if fbResp != nil {
			return fbResp, fbAddr, fbErr
		}
		return resp, addr, fbErr

	default: // parallel
		return f.exchangeParallel(ctx, pool, req)
	}
}

func (f *Forwarder) exchangeParallel(ctx context.Context, pool []*trackedUpstream, req *mdns.Msg) (*mdns.Msg, string, error) {
	pCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	type res struct {
		msg  *mdns.Msg
		addr string
		err  error
	}
	ch := make(chan res, len(pool))
	for _, u := range pool {
		go func(up *trackedUpstream) {
			m, a, err := f.callOne(pCtx, up, req.Copy())
			ch <- res{msg: m, addr: a, err: err}
		}(u)
	}

	var lastResp *mdns.Msg
	var lastAddr string
	var lastErr error
	for i := 0; i < len(pool); i++ {
		select {
		case <-ctx.Done():
			return lastResp, lastAddr, ctx.Err()
		case r := <-ch:
			if r.err == nil && r.msg != nil {
				cancel(errSiblingWon)
				return r.msg, r.addr, nil
			}
			if r.msg != nil || lastResp == nil {
				lastResp = r.msg
				lastAddr = r.addr
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("parallel upstream exchange failed")
	}
	return lastResp, lastAddr, lastErr
}

func (f *Forwarder) callOne(ctx context.Context, u *trackedUpstream, req *mdns.Msg) (*mdns.Msg, string, error) {
	start := time.Now()
	resp, err := u.client.Exchange(ctx, req)
	elapsed := time.Since(start)
	if err != nil {
		// Do not penalize an upstream whose request was canceled solely because a sibling already won.
		if !errors.Is(context.Cause(ctx), errSiblingWon) {
			if u.recordFailure(err) && f.onHealthChange != nil {
				f.onHealthChange(u.snapshot())
			}
		}
		return nil, u.client.Address(), err
	}
	if resp != nil && isRetriableRcode(resp.Rcode) {
		rErr := fmt.Errorf("upstream returned %s", mdns.RcodeToString[resp.Rcode])
		if u.recordFailure(rErr) && f.onHealthChange != nil {
			f.onHealthChange(u.snapshot())
		}
		return resp, u.client.Address(), rErr
	}
	if u.recordSuccess(elapsed) && f.onHealthChange != nil {
		f.onHealthChange(u.snapshot())
	}
	return resp, u.client.Address(), nil
}

// --- Upstream Transport Implementations ---

func buildUpstreamClient(raw string, bootstrap []string, timeout time.Duration) (upstreamClient, error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return nil, errors.New("empty upstream address")
	}
	switch {
	case strings.HasPrefix(spec, "https://"):
		return newDoHUpstream(spec, bootstrap, timeout)
	case strings.HasPrefix(spec, "tls://"):
		return newDoTUpstream(spec, bootstrap, timeout)
	case strings.HasPrefix(spec, "sdns://"):
		return newSDNSUpstream(spec, bootstrap, timeout)
	case strings.HasPrefix(spec, "tcp://"):
		addr := strings.TrimPrefix(spec, "tcp://")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		return &plainUpstream{raw: spec, net: "tcp", addr: addr, timeout: timeout}, nil
	default:
		addr := strings.TrimPrefix(spec, "udp://")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		return &plainUpstream{raw: spec, net: "udp", addr: addr, timeout: timeout}, nil
	}
}

type plainUpstream struct {
	raw     string
	net     string
	addr    string
	timeout time.Duration
}

func (u *plainUpstream) Address() string  { return u.raw }
func (u *plainUpstream) Protocol() string { return u.net }
func (u *plainUpstream) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	sendReq := req
	if u.net == "udp" && req.IsEdns0() == nil {
		sendReq = req.Copy()
		sendReq.SetEdns0(1232, false)
	}
	c := &mdns.Client{Net: u.net, Timeout: u.timeout, UDPSize: 1232}
	resp, _, err := c.ExchangeContext(ctx, sendReq, u.addr)
	if err == nil && resp != nil && resp.Truncated && u.net == "udp" {
		tcpClient := &mdns.Client{Net: "tcp", Timeout: u.timeout}
		tcpResp, _, tcpErr := tcpClient.ExchangeContext(ctx, req, u.addr)
		if tcpErr != nil {
			return nil, tcpErr
		}
		return tcpResp, nil
	}
	return resp, err
}

type dotUpstream struct {
	raw        string
	host       string
	port       string
	addr       string
	serverName string
	bootstrap  []string
	dialer     *net.Dialer
	timeout    time.Duration
}

func newBootstrapNetDialer(bootstrap []string, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if len(bootstrap) > 0 {
		var rr atomic.Uint64
		addrs := make([]string, 0, len(bootstrap))
		for _, b := range bootstrap {
			b = strings.TrimSpace(b)
			if b == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(b); err != nil {
				b = net.JoinHostPort(b, "53")
			}
			addrs = append(addrs, b)
		}
		if len(addrs) > 0 {
			rawDialer := &net.Dialer{Timeout: 2 * time.Second}
			d.Resolver = &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					idx := int(rr.Add(1)-1) % len(addrs)
					return rawDialer.DialContext(ctx, network, addrs[idx])
				},
			}
		}
	}
	return d
}

func cleanBootstrapDNS(bootstrap []string) []string {
	if len(bootstrap) == 0 {
		return nil
	}
	cleaned := make([]string, 0, len(bootstrap))
	for _, b := range bootstrap {
		b = strings.TrimSpace(b)
		if b != "" {
			cleaned = append(cleaned, b)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	return cleaned
}

func newDoTUpstream(spec string, bootstrap []string, timeout time.Duration) (*dotUpstream, error) {
	hostport := strings.TrimPrefix(spec, "tls://")
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = "853"
	}
	bs := cleanBootstrapDNS(bootstrap)
	return &dotUpstream{
		raw:        spec,
		host:       host,
		port:       port,
		addr:       net.JoinHostPort(host, port),
		serverName: host,
		bootstrap:  bs,
		dialer:     newBootstrapNetDialer(bs, timeout),
		timeout:    timeout,
	}, nil
}

func (u *dotUpstream) Address() string  { return u.raw }
func (u *dotUpstream) Protocol() string { return "dot" }
func (u *dotUpstream) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	targetAddr := u.addr
	if len(u.bootstrap) > 0 && net.ParseIP(u.host) == nil {
		ip := resolveBootstrap(ctx, u.host, u.bootstrap)
		if ip == "" {
			return nil, fmt.Errorf("bootstrap dns failed to resolve %s", u.host)
		}
		targetAddr = net.JoinHostPort(ip, u.port)
	}
	c := &mdns.Client{
		Net:     "tcp-tls",
		Timeout: u.timeout,
		Dialer:  u.dialer,
		TLSConfig: &tls.Config{
			ServerName: u.serverName,
			MinVersion: tls.VersionTLS12,
		},
	}
	resp, _, err := c.ExchangeContext(ctx, req, targetAddr)
	return resp, err
}

type dohUpstream struct {
	raw    string
	client *http.Client
}

func newDoHUpstream(spec string, bootstrap []string, timeout time.Duration) (*dohUpstream, error) {
	if _, err := url.Parse(spec); err != nil {
		return nil, err
	}
	bs := cleanBootstrapDNS(bootstrap)
	dialer := newBootstrapNetDialer(bs, timeout)
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if len(bs) > 0 {
				host, port, err := net.SplitHostPort(addr)
				if err == nil && net.ParseIP(host) == nil {
					ip := resolveBootstrap(ctx, host, bs)
					if ip == "" {
						return nil, fmt.Errorf("bootstrap dns failed to resolve %s", host)
					}
					return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	return &dohUpstream{
		raw:    spec,
		client: &http.Client{Transport: tr, Timeout: timeout},
	}, nil
}

func (u *dohUpstream) Close() error {
	if u.client != nil {
		u.client.CloseIdleConnections()
	}
	return nil
}

func (u *dohUpstream) Address() string  { return u.raw }
func (u *dohUpstream) Protocol() string { return "doh" }
func (u *dohUpstream) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.raw, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")
	resp, err := u.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh upstream HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out mdns.Msg
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	return &out, nil
}

type dnscryptUpstream struct {
	raw     string
	stamp   dnsstamps.ServerStamp
	client  *dnscrypt.Client
	mu      sync.Mutex
	resInfo *dnscrypt.ResolverInfo
}

func newSDNSUpstream(spec string, bootstrap []string, timeout time.Duration) (upstreamClient, error) {
	stamp, err := dnsstamps.NewServerStampFromString(spec)
	if err != nil {
		return nil, fmt.Errorf("parse sdns stamp: %w", err)
	}
	switch stamp.Proto {
	case dnsstamps.StampProtoTypeDoH:
		dohURL := fmt.Sprintf("https://%s%s", stamp.ProviderName, stamp.Path)
		return newDoHUpstream(dohURL, bootstrap, timeout)
	case dnsstamps.StampProtoTypeTLS:
		return newDoTUpstream("tls://"+stamp.ProviderName, bootstrap, timeout)
	case dnsstamps.StampProtoTypeDNSCrypt:
		return &dnscryptUpstream{
			raw:    spec,
			stamp:  stamp,
			client: &dnscrypt.Client{Net: "udp", Timeout: timeout},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported sdns protocol %v", stamp.Proto)
	}
}

func (u *dnscryptUpstream) Address() string  { return u.raw }
func (u *dnscryptUpstream) Protocol() string { return "dnscrypt" }
func (u *dnscryptUpstream) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	u.mu.Lock()
	ri := u.resInfo
	if ri == nil || time.Now().Unix() >= int64(ri.ResolverCert.NotAfter) {
		var err error
		ri, err = u.client.Dial(u.raw)
		if err != nil {
			u.mu.Unlock()
			return nil, err
		}
		u.resInfo = ri
	}
	u.mu.Unlock()

	type res struct {
		msg *mdns.Msg
		err error
	}
	ch := make(chan res, 1)
	go func() {
		m, err := u.client.Exchange(req, ri)
		ch <- res{msg: m, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.msg, r.err
	}
}

func resolveBootstrap(ctx context.Context, host string, bootstrap []string) string {
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		m := new(mdns.Msg)
		m.SetQuestion(mdns.Fqdn(host), qtype)
		for _, b := range bootstrap {
			addr := strings.TrimSpace(b)
			if addr == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "53")
			}
			resp, _, err := c.ExchangeContext(ctx, m, addr)
			if err != nil || resp == nil {
				continue
			}
			for _, ans := range resp.Answer {
				switch rr := ans.(type) {
				case *mdns.A:
					return rr.A.String()
				case *mdns.AAAA:
					return rr.AAAA.String()
				}
			}
		}
	}
	return ""
}

// --- LRU DNS Response Cache with Singleflight Deduplication ---

type cacheEntry struct {
	key       string
	msg       *mdns.Msg
	storedAt  time.Time
	expiresAt time.Time
}

type ResponseCache struct {
	mu       sync.Mutex
	maxSize  int
	minTTL   time.Duration
	maxTTL   time.Duration
	items    map[string]*list.Element
	lru      *list.List
	inflight map[string]*inflightCall
}

type inflightCall struct {
	done chan struct{}
	msg  *mdns.Msg
	up   string
	err  error
}

func NewResponseCache(maxSize, minTTLSec, maxTTLSec int) *ResponseCache {
	if maxSize <= 0 {
		maxSize = 10000
	}
	if minTTLSec < 0 {
		minTTLSec = 0
	}
	if maxTTLSec <= 0 {
		maxTTLSec = 3600
	}
	return &ResponseCache{
		maxSize:  maxSize,
		minTTL:   time.Duration(minTTLSec) * time.Second,
		maxTTL:   time.Duration(maxTTLSec) * time.Second,
		items:    make(map[string]*list.Element, maxSize),
		lru:      list.New(),
		inflight: make(map[string]*inflightCall),
	}
}

func cacheKey(q mdns.Question) string {
	return fmt.Sprintf("%s|%d|%d", strings.ToLower(q.Name), q.Qtype, q.Qclass)
}

func (c *ResponseCache) Get(q mdns.Question) (*mdns.Msg, bool) {
	if c == nil || c.maxSize == 0 {
		return nil, false
	}
	key := cacheKey(q)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	ent := el.Value.(*cacheEntry)
	if now.After(ent.expiresAt) {
		c.lru.Remove(el)
		delete(c.items, key)
		return nil, false
	}
	c.lru.MoveToFront(el)
	cp := ent.msg.Copy()
	elapsed := uint32(now.Sub(ent.storedAt).Seconds())
	for _, rr := range cp.Answer {
		if rr.Header().Ttl > elapsed {
			rr.Header().Ttl -= elapsed
		} else {
			rr.Header().Ttl = 1
		}
	}
	return cp, true
}

func (c *ResponseCache) Set(q mdns.Question, msg *mdns.Msg) {
	if c == nil || c.maxSize == 0 || msg == nil {
		return
	}
	// Never cache truncated responses or error rcodes (SERVFAIL, REFUSED, FORMERR, etc.).
	if msg.Truncated || (msg.Rcode != mdns.RcodeSuccess && msg.Rcode != mdns.RcodeNameError) {
		return
	}
	ttl := extractMinTTL(msg)
	if ttl < c.minTTL {
		ttl = c.minTTL
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl <= 0 {
		return
	}
	key := cacheKey(q)
	now := time.Now()
	ent := &cacheEntry{
		key:       key,
		msg:       msg.Copy(),
		storedAt:  now,
		expiresAt: now.Add(ttl),
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		el.Value = ent
		c.lru.MoveToFront(el)
		return
	}
	el := c.lru.PushFront(ent)
	c.items[key] = el
	for c.lru.Len() > c.maxSize {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		c.lru.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry).key)
	}
}

// Do deduplicates concurrent upstream resolutions for identical questions.
func (c *ResponseCache) Do(q mdns.Question, fn func() (*mdns.Msg, string, error)) (*mdns.Msg, string, error) {
	return c.DoContext(context.Background(), q, fn)
}

// DoContext deduplicates concurrent upstream resolutions for identical questions.
// The leader runs fn in a background goroutine so canceling one waiter's ctx unblocks
// that waiter without aborting the shared flight for coalesced waiters.
func (c *ResponseCache) DoContext(ctx context.Context, q mdns.Question, fn func() (*mdns.Msg, string, error)) (*mdns.Msg, string, error) {
	key := cacheKey(q)
	c.mu.Lock()
	call, ok := c.inflight[key]
	if !ok {
		call = &inflightCall{done: make(chan struct{})}
		c.inflight[key] = call
		c.mu.Unlock()
		go func() {
			defer func() {
				c.mu.Lock()
				delete(c.inflight, key)
				c.mu.Unlock()
				close(call.done)
			}()
			call.msg, call.up, call.err = fn()
		}()
	} else {
		c.mu.Unlock()
	}

	select {
	case <-call.done:
		if call.msg != nil {
			return call.msg.Copy(), call.up, call.err
		}
		return nil, call.up, call.err
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

func extractMinTTL(m *mdns.Msg) time.Duration {
	var min uint32 = 300
	found := false
	for _, rr := range m.Answer {
		if !found || rr.Header().Ttl < min {
			min = rr.Header().Ttl
			found = true
		}
	}
	if !found {
		for _, rr := range m.Ns {
			if !found || rr.Header().Ttl < min {
				min = rr.Header().Ttl
				found = true
			}
		}
	}
	if !found {
		min = 30
	}
	return time.Duration(min) * time.Second
}
