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

	"github.com/elee1766/shepherd/internal/model"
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

// Exchange forwards req using the configured strategy and falls back if primaries fail.
func (f *Forwarder) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, string, error) {
	if f == nil || (len(f.primaries) == 0 && len(f.fallbacks) == 0) {
		return nil, "", errors.New("no upstream resolvers configured")
	}
	qCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()

	if len(f.primaries) > 0 {
		resp, addr, err := f.exchangePool(qCtx, f.primaries, req)
		if err == nil {
			return resp, addr, nil
		}
	}
	if len(f.fallbacks) > 0 {
		fbCtx, fbCancel := context.WithTimeout(ctx, f.timeout)
		defer fbCancel()
		return f.exchangePool(fbCtx, f.fallbacks, req)
	}
	return nil, "", errors.New("all upstream resolvers failed")
}

func (f *Forwarder) exchangePool(ctx context.Context, pool []*trackedUpstream, req *mdns.Msg) (*mdns.Msg, string, error) {
	if len(pool) == 1 {
		return f.callOne(ctx, pool[0], req)
	}
	switch f.mode {
	case "round-robin":
		idx := int(f.rrCounter.Add(1)-1) % len(pool)
		for i := 0; i < len(pool); i++ {
			u := pool[(idx+i)%len(pool)]
			if resp, addr, err := f.callOne(ctx, u, req); err == nil {
				return resp, addr, nil
			}
		}
		return nil, "", errors.New("round-robin upstreams failed")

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
		if resp, addr, err := f.callOne(ctx, pool[bestIdx], req); err == nil {
			return resp, addr, nil
		}
		// Fallback to parallel across the rest
		return f.exchangeParallel(ctx, pool, req)

	default: // parallel
		return f.exchangeParallel(ctx, pool, req)
	}
}

func (f *Forwarder) exchangeParallel(ctx context.Context, pool []*trackedUpstream, req *mdns.Msg) (*mdns.Msg, string, error) {
	pCtx, cancel := context.WithCancel(ctx)
	defer cancel()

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

	var lastErr error
	for i := 0; i < len(pool); i++ {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case r := <-ch:
			if r.err == nil && r.msg != nil {
				cancel()
				return r.msg, r.addr, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("parallel upstream exchange failed")
	}
	return nil, "", lastErr
}

func (f *Forwarder) callOne(ctx context.Context, u *trackedUpstream, req *mdns.Msg) (*mdns.Msg, string, error) {
	start := time.Now()
	resp, err := u.client.Exchange(ctx, req)
	elapsed := time.Since(start)
	if err != nil {
		if u.recordFailure(err) && f.onHealthChange != nil {
			f.onHealthChange(u.snapshot())
		}
		return nil, u.client.Address(), err
	}
	if u.recordSuccess(elapsed) && f.onHealthChange != nil {
		f.onHealthChange(u.snapshot())
	}
	return resp, u.client.Address(), nil
}

// --- Upstream Transport Implementations ---

func buildUpstreamClient(raw string, bootstrap []string, timeout time.Duration) (upstreamClient, error) {
	spec := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(spec, "https://"):
		return newDoHUpstream(spec, bootstrap, timeout)
	case strings.HasPrefix(spec, "tls://"):
		return newDoTUpstream(spec, timeout)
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
	c := &mdns.Client{Net: u.net, Timeout: u.timeout}
	resp, _, err := c.ExchangeContext(ctx, req, u.addr)
	return resp, err
}

type dotUpstream struct {
	raw        string
	addr       string
	serverName string
	timeout    time.Duration
}

func newDoTUpstream(spec string, timeout time.Duration) (*dotUpstream, error) {
	hostport := strings.TrimPrefix(spec, "tls://")
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = "853"
	}
	return &dotUpstream{
		raw:        spec,
		addr:       net.JoinHostPort(host, port),
		serverName: host,
		timeout:    timeout,
	}, nil
}

func (u *dotUpstream) Address() string  { return u.raw }
func (u *dotUpstream) Protocol() string { return "dot" }
func (u *dotUpstream) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	c := &mdns.Client{
		Net:     "tcp-tls",
		Timeout: u.timeout,
		TLSConfig: &tls.Config{
			ServerName: u.serverName,
			MinVersion: tls.VersionTLS12,
		},
	}
	resp, _, err := c.ExchangeContext(ctx, req, u.addr)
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
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if len(bootstrap) > 0 {
				host, port, err := net.SplitHostPort(addr)
				if err == nil && net.ParseIP(host) == nil {
					if ip := resolveBootstrap(ctx, host, bootstrap); ip != "" {
						return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
					}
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
		return newDoTUpstream("tls://"+stamp.ProviderName, timeout)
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
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(host), mdns.TypeA)
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	for _, b := range bootstrap {
		addr := b
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		resp, _, err := c.ExchangeContext(ctx, m, addr)
		if err != nil || resp == nil {
			continue
		}
		for _, ans := range resp.Answer {
			if a, ok := ans.(*mdns.A); ok {
				return a.A.String()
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
	key := cacheKey(q)
	c.mu.Lock()
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		<-call.done
		if call.msg != nil {
			return call.msg.Copy(), call.up, call.err
		}
		return nil, call.up, call.err
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	call.msg, call.up, call.err = fn()
	close(call.done)

	c.mu.Lock()
	delete(c.inflight, key)
	c.mu.Unlock()

	if call.msg != nil {
		return call.msg.Copy(), call.up, call.err
	}
	return nil, call.up, call.err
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
