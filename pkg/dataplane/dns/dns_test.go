package dns_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/pkg/support/bus"
	sdns "github.com/elee1766/shepherd/pkg/dataplane/dns"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

func startStubUpstream(t *testing.T, delay time.Duration, answers map[string]string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stub upstream: %v", err)
	}
	srv := &mdns.Server{
		PacketConn: pc,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			if delay > 0 {
				time.Sleep(delay)
			}
			m := new(mdns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				if ipStr, ok := answers[q.Name]; ok && q.Qtype == mdns.TypeA {
					m.Answer = append(m.Answer, &mdns.A{
						Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120},
						A:   net.ParseIP(ipStr).To4(),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func startTestDNSServer(t *testing.T, state *model.DesiredState) (*sdns.Server, *registry.Manager, *store.Stores, string, string, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	evBus := bus.New(128)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if state != nil {
		if _, _, _, err := reg.Apply(ctx, state, "test", "seed"); err != nil {
			t.Fatalf("apply state: %v", err)
		}
	}

	srv, err := sdns.NewServer(ctx, dir, reg, stores, evBus, nil)
	if err != nil {
		t.Fatalf("new dns server: %v", err)
	}

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	tcpLN, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	dotLN, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dot: %v", err)
	}

	if err := srv.StartWithListeners(ctx, sdns.Listeners{
		UDP: []net.PacketConn{udpPC},
		TCP: []net.Listener{tcpLN},
		DoT: []net.Listener{dotLN},
	}); err != nil {
		t.Fatalf("start dns server: %v", err)
	}

	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Stop(shutCtx)
		_ = stores.Close()
	})
	return srv, reg, stores, udpPC.LocalAddr().String(), tcpLN.Addr().String(), dotLN.Addr().String()
}

func TestDNSLocalZoneCustomWildcardsBlockingDoHDoTAndDNSCryptStamp(t *testing.T) {
	upstreamAddr := startStubUpstream(t, 0, map[string]string{
		"example.com.":         "93.184.216.34",
		"ads.tracker.net.":     "1.2.3.4",
		"allowed.tracker.net.": "5.6.7.8",
		"events.appsflyer.com.": "9.9.9.9",
	})

	// Local hosts & AdGuard filter file
	blFile := filepath.Join(t.TempDir(), "blocklist.txt")
	blContent := `
# StevenBlack style hosts
0.0.0.0 hosts-blocked.example
# AdGuard style domain block
||tracker.net^
||events.appsflyer.com^
`
	if err := os.WriteFile(blFile, []byte(blContent), 0o644); err != nil {
		t.Fatal(err)
	}

	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{
			ID:          "lan",
			Name:        "LAN",
			Interface:   "eth3",
			Enabled:     true,
			IPv4CIDR:    "192.168.0.0/17",
			IPv4Gateway: "192.168.0.1",
			IPv6Mode:    "pd-auto",
		},
	}
	st.Devices = []model.Device{
		{
			ID:       "dev-dog",
			Hostname: "dog",
			Aliases:  []string{"workstation"},
			MACs:     []string{"98:b7:85:21:e1:b3"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.67", IPv6InterfaceID: "::67"},
			},
			Groups: []string{"trusted"},
		},
	}
	st.DNS.Upstreams = []string{
		upstreamAddr,
		// Validate real DNSCrypt sdns:// stamp parsing from jelly's AdGuardHome config
		"sdns://AQcAAAAAAAAAETQ1LjQxLjIwNC4yMDQ6NDQzIG0P93VJy8f90d1Hh4m35c0CAygqjBnFYogD37bdng2yGTIuZG5zY3J5cHQtY2VydC5kbnNjcnkucHQ",
	}
	st.DNS.UpstreamMode = "fastest"
	st.DNS.Blocklists = []model.Blocklist{
		{ID: "bl1", Name: "test-list", URL: "file://" + blFile, Enabled: true},
	}
	st.DNS.UserRules = []string{
		"@@||allowed.tracker.net^$important",
		"@@||events.appsflyer.com^$client='192.168.0.67'",
	}
	st.DNS.CustomRecords = []model.DNSRecord{
		{ID: "r1", Domain: "*.dev.gfx", Type: "A", Value: "143.244.211.106", TTL: 60, Enabled: true},
		{ID: "r2", Domain: "dove", Type: "A", Value: "66.118.233.105", TTL: 60, Enabled: true},
	}

	srv, reg, _, udpAddr, tcpAddr, dotAddr := startTestDNSServer(t, st)
	srv.UpdateNetworkPrefix(context.Background(), "lan", netip.MustParsePrefix("2600:1702:a90:a27f::/64"))

	// 1. UDP: Bare hostname, local domain, alias, IPv6 PD+IID AAAA, PTR, and wildcard custom record.
	udpClient := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	queryA := func(c *mdns.Client, addr, name string) *mdns.Msg {
		t.Helper()
		m := new(mdns.Msg)
		m.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
		resp, _, err := c.Exchange(m, addr)
		if err != nil {
			t.Fatalf("query %s via %s: %v", name, c.Net, err)
		}
		return resp
	}

	for _, name := range []string{"dog", "dog.a", "workstation", "workstation.a"} {
		resp := queryA(udpClient, udpAddr, name)
		if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "192.168.0.67" {
			t.Fatalf("expected %s -> 192.168.0.67, got %+v", name, resp.Answer)
		}
	}

	// AAAA composed from PD prefix + ::67
	q6 := new(mdns.Msg)
	q6.SetQuestion("dog.a.", mdns.TypeAAAA)
	resp6, _, err := udpClient.Exchange(q6, udpAddr)
	if err != nil || len(resp6.Answer) != 1 || resp6.Answer[0].(*mdns.AAAA).AAAA.String() != "2600:1702:a90:a27f::67" {
		t.Fatalf("expected dog.a AAAA 2600:1702:a90:a27f::67, got err=%v ans=%+v", err, resp6.Answer)
	}

	// PTR reverse lookup
	revName, _ := mdns.ReverseAddr("192.168.0.67")
	qPTR := new(mdns.Msg)
	qPTR.SetQuestion(revName, mdns.TypePTR)
	respPTR, _, err := udpClient.Exchange(qPTR, udpAddr)
	if err != nil || len(respPTR.Answer) != 1 || respPTR.Answer[0].(*mdns.PTR).Ptr != "dog.a." {
		t.Fatalf("expected PTR -> dog.a., got err=%v ans=%+v", err, respPTR.Answer)
	}

	// Wildcard custom record *.dev.gfx
	respWild := queryA(udpClient, udpAddr, "api.dev.gfx")
	if len(respWild.Answer) != 1 || respWild.Answer[0].(*mdns.A).A.String() != "143.244.211.106" {
		t.Fatalf("expected api.dev.gfx -> 143.244.211.106, got %+v", respWild.Answer)
	}

	// 2. TCP: Blocked vs $important allow vs per-client $client exception.
	tcpClient := &mdns.Client{Net: "tcp", Timeout: 2 * time.Second}
	blockedResp := queryA(tcpClient, tcpAddr, "ads.tracker.net")
	if blockedResp.Rcode != mdns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for ads.tracker.net, got %s", mdns.RcodeToString[blockedResp.Rcode])
	}
	hostsBlocked := queryA(tcpClient, tcpAddr, "hosts-blocked.example")
	if hostsBlocked.Rcode != mdns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for hosts-blocked.example, got %s", mdns.RcodeToString[hostsBlocked.Rcode])
	}
	allowedResp := queryA(tcpClient, tcpAddr, "allowed.tracker.net")
	if allowedResp.Rcode != mdns.RcodeSuccess || len(allowedResp.Answer) != 1 {
		t.Fatalf("expected allowed.tracker.net to pass via $important allow, got rcode=%d ans=%v", allowedResp.Rcode, allowedResp.Answer)
	}

	// Per-client allow rule: 192.168.0.67 (dog) allowed, 192.168.64.5 blocked.
	testDog, err := srv.TestDomain(context.Background(), "events.appsflyer.com", "A", "192.168.0.67")
	if err != nil || testDog.Action == "blocked" {
		t.Fatalf("expected events.appsflyer.com allowed for 192.168.0.67, got %+v err=%v", testDog, err)
	}
	testOther, err := srv.TestDomain(context.Background(), "events.appsflyer.com", "A", "192.168.64.5")
	if err != nil || testOther.Action != "blocked" {
		t.Fatalf("expected events.appsflyer.com blocked for 192.168.64.5, got %+v err=%v", testOther, err)
	}

	// 3. Ephemeral TTL pause temporarily unblocks ads.tracker.net.
	reg.Ephemeral().SetDNSPause("global", 100*time.Millisecond, "test", "admin")
	unblocked := queryA(udpClient, udpAddr, "ads.tracker.net")
	if unblocked.Rcode != mdns.RcodeSuccess {
		t.Fatalf("expected ads.tracker.net unblocked during pause, got %s", mdns.RcodeToString[unblocked.Rcode])
	}
	time.Sleep(130 * time.Millisecond)
	reblocked := queryA(udpClient, udpAddr, "ads.tracker.net")
	if reblocked.Rcode != mdns.RcodeNameError {
		t.Fatalf("expected ads.tracker.net re-blocked after pause expiry, got %s", mdns.RcodeToString[reblocked.Rcode])
	}

	// 4. LAN DoT (TLS) query.
	dotClient := &mdns.Client{
		Net:       "tcp-tls",
		Timeout:   2 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	}
	dotResp := queryA(dotClient, dotAddr, "dove")
	if len(dotResp.Answer) != 1 || dotResp.Answer[0].(*mdns.A).A.String() != "66.118.233.105" {
		t.Fatalf("expected DoT dove -> 66.118.233.105, got %+v", dotResp.Answer)
	}

	// 5. LAN DoH (RFC 8484 POST & GET) queries.
	dohSrv := httptest.NewServer(srv.DoHHandler())
	defer dohSrv.Close()
	dohMsg := new(mdns.Msg)
	dohMsg.SetQuestion("dog.a.", mdns.TypeA)
	wire, _ := dohMsg.Pack()

	// POST
	httpResp, err := http.Post(dohSrv.URL+"/dns-query", "application/dns-message", bytes.NewReader(wire))
	if err != nil || httpResp.StatusCode != http.StatusOK {
		t.Fatalf("DoH POST failed: err=%v status=%v", err, httpResp)
	}
	body, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	var parsed mdns.Msg
	if err := parsed.Unpack(body); err != nil || len(parsed.Answer) != 1 {
		t.Fatalf("DoH POST invalid response: err=%v ans=%+v", err, parsed.Answer)
	}
	// GET
	getResp, err := http.Get(dohSrv.URL + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(wire))
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("DoH GET failed: err=%v", err)
	}
	_ = getResp.Body.Close()

	// Verify IP -> Domain reverse learning from upstream answer.
	if dom := srv.LookupDomainForIP("5.6.7.8"); dom != "allowed.tracker.net" {
		t.Fatalf("expected learned domain allowed.tracker.net for 5.6.7.8, got %q", dom)
	}
}

func TestDNSStaysResponsiveWhenUpstreamsBlackhole(t *testing.T) {
	// Start an upstream that hangs for 2s while our upstream timeout is 150ms.
	slowUpstream := startStubUpstream(t, 2*time.Second, map[string]string{"slow.example.": "1.1.1.1"})

	st := model.DefaultDesiredState()
	st.DNS.Upstreams = []string{slowUpstream}
	st.DNS.FallbackUpstreams = nil
	st.DNS.UpstreamTimeoutMs = 150
	st.DNS.CustomRecords = []model.DNSRecord{
		{ID: "local1", Domain: "fast.local", Type: "A", Value: "192.168.0.1", TTL: 60, Enabled: true},
	}

	_, _, _, udpAddr, tcpAddr, _ := startTestDNSServer(t, st)

	// Flood 40 concurrent slow queries across TCP while concurrently issuing fast local TCP/UDP queries.
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := &mdns.Client{Net: "tcp", Timeout: 500 * time.Millisecond}
			m := new(mdns.Msg)
			m.SetQuestion("hang.example.", mdns.TypeA)
			_, _, _ = c.Exchange(m, tcpAddr)
		}(i)
	}

	// Local TCP and UDP queries MUST complete quickly (< 100ms) despite slow upstream flood.
	time.Sleep(20 * time.Millisecond)
	for _, netKind := range []string{"udp", "tcp"} {
		addr := udpAddr
		if netKind == "tcp" {
			addr = tcpAddr
		}
		c := &mdns.Client{Net: netKind, Timeout: 500 * time.Millisecond}
		m := new(mdns.Msg)
		m.SetQuestion("fast.local.", mdns.TypeA)
		start := time.Now()
		resp, _, err := c.Exchange(m, addr)
		elapsed := time.Since(start)
		if err != nil || len(resp.Answer) != 1 {
			t.Fatalf("%s local query failed during upstream stall: err=%v", netKind, err)
		}
		if elapsed > 100*time.Millisecond {
			t.Fatalf("%s local query stalled for %v under slow upstream load", netKind, elapsed)
		}
	}
	wg.Wait()
}

func TestTLSCertHotReloadFromDisk(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")

	writeSelfSigned(t, certFile, keyFile, "v1.jelly.a")
	mgr, err := sdns.NewTLSManager(dir, model.TLSConfig{
		Mode:     "file",
		CertFile: certFile,
		KeyFile:  keyFile,
	}, nil)
	if err != nil {
		t.Fatalf("new tls manager: %v", err)
	}
	defer mgr.Close()

	if st := mgr.Status(); st.Subject != "v1.jelly.a" || st.Source != "file" {
		t.Fatalf("expected v1.jelly.a from file, got %+v", st)
	}

	// Overwrite cert on disk (simulating Caddy renewal) and verify hot reload.
	writeSelfSigned(t, certFile, keyFile, "v2.jelly.a")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Status().Subject == "v2.jelly.a" {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("TLSManager did not hot-reload updated cert from disk; subject still %q", mgr.Status().Subject)
}

func writeSelfSigned(t *testing.T, certPath, keyPath, cn string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func startCountingStubUpstream(t *testing.T, answers map[string]string) (string, *atomic.Int64) {
	t.Helper()
	var count atomic.Int64
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen counting stub upstream: %v", err)
	}
	srv := &mdns.Server{
		PacketConn: pc,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			count.Add(1)
			m := new(mdns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				if ipStr, ok := answers[q.Name]; ok && q.Qtype == mdns.TypeA {
					m.Answer = append(m.Answer, &mdns.A{
						Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120},
						A:   net.ParseIP(ipStr).To4(),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), &count
}

func testLANNetwork() model.Network {
	return model.Network{
		ID:          "lan",
		Name:        "LAN",
		Interface:   "eth3",
		Enabled:     true,
		IPv4CIDR:    "192.168.0.0/17",
		IPv4Gateway: "192.168.0.1",
		IPv6Mode:    "pd-auto",
	}
}

func TestAuthoritativeLocalDomainNXDOMAIN(t *testing.T) {
	upstreamAddr, upstreamHits := startCountingStubUpstream(t, map[string]string{
		"example.com.": "93.184.216.34",
	})

	st := model.DefaultDesiredState()
	st.System.LocalDomain = "a"
	st.Networks = []model.Network{testLANNetwork()}
	st.Devices = []model.Device{
		{
			ID:       "dev-dog",
			Hostname: "dog",
			MACs:     []string{"98:b7:85:21:e1:b3"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.67"},
			},
		},
	}
	st.DNS.Upstreams = []string{upstreamAddr}
	st.DNS.FallbackUpstreams = nil
	st.DNS.CustomRecords = []model.DNSRecord{
		{ID: "w-local", Domain: "*.lab.a", Type: "A", Value: "192.168.0.200", TTL: 60, Enabled: true},
		{ID: "w-ext", Domain: "*.dev.gfx", Type: "A", Value: "143.244.211.106", TTL: 60, Enabled: true},
	}

	_, _, _, udpAddr, _, _ := startTestDNSServer(t, st)
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}

	query := func(name string, qtype uint16) *mdns.Msg {
		t.Helper()
		m := new(mdns.Msg)
		m.SetQuestion(mdns.Fqdn(name), qtype)
		resp, _, err := c.Exchange(m, udpAddr)
		if err != nil {
			t.Fatalf("query %s: %v", name, err)
		}
		return resp
	}

	// Unmatched local-domain names must return authoritative NXDOMAIN + SOA and NEVER hit upstream.
	for _, missing := range []string{"nonexistent.a", "sub.nonexistent.a", "a"} {
		resp := query(missing, mdns.TypeA)
		if resp.Rcode != mdns.RcodeNameError {
			t.Fatalf("%s: expected NXDOMAIN, got %s", missing, mdns.RcodeToString[resp.Rcode])
		}
		if !resp.Authoritative {
			t.Fatalf("%s: expected Authoritative=true", missing)
		}
		if len(resp.Answer) != 0 {
			t.Fatalf("%s: expected empty Answer, got %+v", missing, resp.Answer)
		}
		if len(resp.Ns) != 1 {
			t.Fatalf("%s: expected 1 SOA record in Ns, got %+v", missing, resp.Ns)
		}
		soa, ok := resp.Ns[0].(*mdns.SOA)
		if !ok {
			t.Fatalf("%s: expected *dns.SOA in Ns, got %T", missing, resp.Ns[0])
		}
		if soa.Hdr.Name != "a." || soa.Ns != "ns.a." || soa.Mbox != "hostmaster.a." {
			t.Fatalf("%s: unexpected SOA record: %+v", missing, soa)
		}
	}

	// Known local device, wildcard inside .a, and wildcard outside .a must still resolve authoritatively.
	if resp := query("dog.a", mdns.TypeA); resp.Rcode != mdns.RcodeSuccess || !resp.Authoritative || len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "192.168.0.67" {
		t.Fatalf("unexpected dog.a response: %+v", resp)
	}
	if resp := query("app.lab.a", mdns.TypeA); resp.Rcode != mdns.RcodeSuccess || !resp.Authoritative || len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "192.168.0.200" {
		t.Fatalf("unexpected app.lab.a response: %+v", resp)
	}
	if resp := query("api.dev.gfx", mdns.TypeA); resp.Rcode != mdns.RcodeSuccess || !resp.Authoritative || len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "143.244.211.106" {
		t.Fatalf("unexpected api.dev.gfx response: %+v", resp)
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream queries for local/custom names, got %d", hits)
	}

	// External non-local query should still forward to upstream cleanly.
	extResp := query("example.com", mdns.TypeA)
	if extResp.Rcode != mdns.RcodeSuccess || len(extResp.Answer) != 1 || extResp.Answer[0].(*mdns.A).A.String() != "93.184.216.34" {
		t.Fatalf("expected example.com -> 93.184.216.34, got %+v", extResp)
	}
	if hits := upstreamHits.Load(); hits != 1 {
		t.Fatalf("expected 1 upstream query after external lookup, got %d", hits)
	}
}

func TestDNSStatsRestartHydrationAndDeviceStats(t *testing.T) {
	ctx := context.Background()
	upstreamAddr := startStubUpstream(t, 0, map[string]string{
		"good.example.": "93.184.216.34",
		"ads.example.":  "1.2.3.4",
	})

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.db")
	telPath := filepath.Join(dir, "telemetry.db")

	st := model.DefaultDesiredState()
	st.Networks = []model.Network{testLANNetwork()}
	st.Devices = []model.Device{
		{
			ID:       "dev-dog",
			Hostname: "dog",
			MACs:     []string{"aa:bb:cc:dd:ee:01"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.67"},
			},
		},
		{
			ID:       "dev-cat",
			Hostname: "cat",
			MACs:     []string{"aa:bb:cc:dd:ee:02"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.68"},
			},
		},
	}
	st.DNS.Upstreams = []string{upstreamAddr}
	st.DNS.FallbackUpstreams = nil
	st.DNS.UserRules = []string{"||ads.example^"}

	sendDoH := func(h http.Handler, clientIP, domain string) {
		t.Helper()
		m := new(mdns.Msg)
		m.SetQuestion(mdns.Fqdn(domain), mdns.TypeA)
		wire, err := m.Pack()
		if err != nil {
			t.Fatalf("pack dns msg: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
		req.Header.Set("Content-Type", "application/dns-message")
		req.RemoteAddr = net.JoinHostPort(clientIP, "54321")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("DoH %s from %s returned %d", domain, clientIP, rec.Code)
		}
	}

	// --- Server A ---
	storesA, err := store.OpenPaths(ctx, cfgPath, telPath)
	if err != nil {
		t.Fatalf("open stores A: %v", err)
	}
	busA := bus.New(128)
	regA, err := registry.NewManager(ctx, storesA, busA)
	if err != nil {
		t.Fatalf("new manager A: %v", err)
	}
	if _, _, _, err := regA.Apply(ctx, st, "test", "seed"); err != nil {
		t.Fatalf("apply state: %v", err)
	}
	srvA, err := sdns.NewServer(ctx, dir, regA, storesA, busA, nil)
	if err != nil {
		t.Fatalf("new server A: %v", err)
	}
	srvA.StartBackground(ctx)

	dohA := srvA.DoHHandler()
	// dev-dog: 2 local, 1 allowed, 1 blocked => 4 total, 1 blocked (25%)
	sendDoH(dohA, "192.168.0.67", "dog.a")
	sendDoH(dohA, "192.168.0.67", "dog.a")
	sendDoH(dohA, "192.168.0.67", "good.example")
	sendDoH(dohA, "192.168.0.67", "ads.example")
	// dev-cat: 1 cached, 1 blocked => 2 total, 1 blocked (50%)
	sendDoH(dohA, "192.168.0.68", "good.example")
	sendDoH(dohA, "192.168.0.68", "ads.example")
	// unknown client: 1 blocked => 1 total, 1 blocked (100%)
	sendDoH(dohA, "192.168.0.99", "ads.example")

	statsA := srvA.Stats()
	if statsA.TotalQueries != 7 || statsA.BlockedQueries != 3 || statsA.LocalQueries != 2 || statsA.CachedQueries != 1 {
		t.Fatalf("server A unexpected stats: %+v", statsA)
	}

	// Stop server A cleanly so all buffered query logs flush to telemetry.db.
	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	if err := srvA.Stop(stopCtx); err != nil {
		t.Fatalf("stop server A: %v", err)
	}
	cancel()
	_ = storesA.Close()

	// --- Server B (restarted against the exact same config.db & telemetry.db) ---
	storesB, err := store.OpenPaths(ctx, cfgPath, telPath)
	if err != nil {
		t.Fatalf("open stores B: %v", err)
	}
	defer storesB.Close()
	busB := bus.New(128)
	regB, err := registry.NewManager(ctx, storesB, busB)
	if err != nil {
		t.Fatalf("new manager B: %v", err)
	}
	srvB, err := sdns.NewServer(ctx, dir, regB, storesB, busB, nil)
	if err != nil {
		t.Fatalf("new server B: %v", err)
	}
	srvB.StartBackground(ctx)
	defer func() {
		sc, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		_ = srvB.Stop(sc)
	}()

	statsB := srvB.Stats()
	if statsB.TotalQueries != 7 || statsB.BlockedQueries != 3 || statsB.LocalQueries != 2 || statsB.CachedQueries != 1 {
		t.Fatalf("server B hydrated stats mismatch: got %+v", statsB)
	}
	if len(statsB.TopDomains) == 0 || len(statsB.TopBlocked) == 0 || len(statsB.TopClients) == 0 {
		t.Fatalf("server B expected hydrated top lists, got domains=%+v blocked=%+v clients=%+v",
			statsB.TopDomains, statsB.TopBlocked, statsB.TopClients)
	}

	devStats := srvB.DeviceStats()
	if len(devStats) != 3 {
		t.Fatalf("expected 3 device stats entries, got %+v", devStats)
	}
	if devStats[0].DeviceID != "dev-dog" || devStats[0].Hostname != "dog" || devStats[0].TotalQueries != 4 || devStats[0].BlockedQueries != 1 || devStats[0].BlockedPct != 25.0 || devStats[0].LastQueryAt.IsZero() {
		t.Fatalf("unexpected devStats[0]: %+v", devStats[0])
	}
	if devStats[1].DeviceID != "dev-cat" || devStats[1].Hostname != "cat" || devStats[1].TotalQueries != 2 || devStats[1].BlockedQueries != 1 || devStats[1].BlockedPct != 50.0 {
		t.Fatalf("unexpected devStats[1]: %+v", devStats[1])
	}
	if devStats[2].DeviceID != "" || devStats[2].ClientIP != "192.168.0.99" || devStats[2].TotalQueries != 1 || devStats[2].BlockedQueries != 1 || devStats[2].BlockedPct != 100.0 {
		t.Fatalf("unexpected devStats[2]: %+v", devStats[2])
	}

	// Verify live queries on server B increment on top of hydrated stats.
	sendDoH(srvB.DoHHandler(), "192.168.0.68", "ads.example")
	statsB2 := srvB.Stats()
	if statsB2.TotalQueries != 8 || statsB2.BlockedQueries != 4 {
		t.Fatalf("expected live increment on server B, got %+v", statsB2)
	}
	devStats2 := srvB.DeviceStats()
	if devStats2[1].DeviceID != "dev-cat" || devStats2[1].TotalQueries != 3 || devStats2[1].BlockedQueries != 2 {
		t.Fatalf("expected dev-cat live increment to 3/2, got %+v", devStats2[1])
	}
}

type memDNS01Provider struct {
	mu           sync.Mutex
	active       map[string][]string // fqdn -> values
	presentCalls []dns01Call
	cleanupCalls []dns01Call
}

type dns01Call struct {
	Domain string
	FQDN   string
	Value  string
}

func newMemDNS01Provider() *memDNS01Provider {
	return &memDNS01Provider{active: make(map[string][]string)}
}

func (p *memDNS01Provider) Present(_ context.Context, domain, fqdn, value string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[fqdn] = append(p.active[fqdn], value)
	p.presentCalls = append(p.presentCalls, dns01Call{Domain: domain, FQDN: fqdn, Value: value})
	return nil
}

func (p *memDNS01Provider) CleanUp(_ context.Context, domain, fqdn, value string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	vals := p.active[fqdn]
	kept := vals[:0]
	for _, v := range vals {
		if v != value {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		delete(p.active, fqdn)
	} else {
		p.active[fqdn] = kept
	}
	p.cleanupCalls = append(p.cleanupCalls, dns01Call{Domain: domain, FQDN: fqdn, Value: value})
	return nil
}

func (p *memDNS01Provider) hasTXT(fqdn, value string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, v := range p.active[fqdn] {
		if v == value {
			return true
		}
	}
	return false
}

func (p *memDNS01Provider) counts() (present, cleanup, active int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.presentCalls), len(p.cleanupCalls), len(p.active)
}

func TestACMEDNS01EndToEndIssuancePersistenceAndReload(t *testing.T) {
	// Generate a test CA for signing issued ACME certificates.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Shepherd Test ACME CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	prov := newMemDNS01Provider()

	type fakeAuthz struct {
		ID         string
		Domain     string
		Token      string
		Status     string
		ChalStatus string
		OrderID    string
	}
	type fakeOrder struct {
		ID        string
		Status    string
		Domains   []string
		AuthzIDs  []string
		CertPEM   []byte
	}

	var (
		mu             sync.Mutex
		nonceSeq       int64
		orderSeq       int
		authzSeq       int
		certSerial     int64 = 100
		acctRegistered bool
		acctThumbprint string
		orders         = make(map[string]*fakeOrder)
		authzs         = make(map[string]*fakeAuthz)
		certLifetime   = 90 * 24 * time.Hour
	)

	decodeJWS := func(r *http.Request) (protected map[string]any, payload []byte, err error) {
		var body struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, nil, err
		}
		pBytes, err := base64.RawURLEncoding.DecodeString(body.Protected)
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(pBytes, &protected); err != nil {
			return nil, nil, err
		}
		if body.Payload != "" {
			payload, err = base64.RawURLEncoding.DecodeString(body.Payload)
			if err != nil {
				return nil, nil, err
			}
		}
		return protected, payload, nil
	}

	var acmeSrv *httptest.Server
	acmeSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		nonceSeq++
		nonce := fmt.Sprintf("nonce-%d", nonceSeq)
		mu.Unlock()
		w.Header().Set("Replay-Nonce", nonce)

		base := acmeSrv.URL
		path := r.URL.Path

		switch {
		case path == "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   base + "/new-nonce",
				"newAccount": base + "/new-account",
				"newOrder":   base + "/new-order",
			})

		case path == "/new-nonce":
			w.WriteHeader(http.StatusNoContent)

		case path == "/new-account":
			prot, _, err := decodeJWS(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			jwkMap, ok := prot["jwk"].(map[string]any)
			if !ok {
				http.Error(w, "missing jwk", http.StatusBadRequest)
				return
			}
			// RFC 7638 canonical JWK thumbprint for EC P-256 keys (alphabetical keys: crv, kty, x, y)
			canon := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`,
				jwkMap["crv"], jwkMap["kty"], jwkMap["x"], jwkMap["y"])
			sum := sha256.Sum256([]byte(canon))
			thumb := base64.RawURLEncoding.EncodeToString(sum[:])

			mu.Lock()
			already := acctRegistered && acctThumbprint == thumb
			acctRegistered = true
			acctThumbprint = thumb
			mu.Unlock()

			w.Header().Set("Location", base+"/acct/1")
			w.Header().Set("Content-Type", "application/json")
			if already {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusCreated)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})

		case path == "/new-order":
			_, payload, err := decodeJWS(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var req struct {
				Identifiers []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"identifiers"`
			}
			if err := json.Unmarshal(payload, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			mu.Lock()
			orderSeq++
			oid := strconv.Itoa(orderSeq)
			ord := &fakeOrder{ID: oid, Status: "pending"}
			var authzURLs []string
			var idResp []map[string]string
			for _, id := range req.Identifiers {
				authzSeq++
				aid := strconv.Itoa(authzSeq)
				ord.Domains = append(ord.Domains, id.Value)
				ord.AuthzIDs = append(ord.AuthzIDs, aid)
				authzs[aid] = &fakeAuthz{
					ID:         aid,
					Domain:     id.Value,
					Token:      fmt.Sprintf("tok-%s-%s", oid, aid),
					Status:     "pending",
					ChalStatus: "pending",
					OrderID:    oid,
				}
				authzURLs = append(authzURLs, base+"/authz/"+aid)
				idResp = append(idResp, map[string]string{"type": id.Type, "value": id.Value})
			}
			orders[oid] = ord
			mu.Unlock()

			w.Header().Set("Location", base+"/order/"+oid)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         ord.Status,
				"identifiers":    idResp,
				"authorizations": authzURLs,
				"finalize":       base + "/finalize/" + oid,
			})

		case strings.HasPrefix(path, "/authz/"):
			aid := strings.TrimPrefix(path, "/authz/")
			mu.Lock()
			az := authzs[aid]
			mu.Unlock()
			if az == nil {
				http.NotFound(w, r)
				return
			}
			baseDom := strings.TrimPrefix(az.Domain, "*.")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     az.Status,
				"identifier": map[string]string{"type": "dns", "value": baseDom},
				"wildcard":   strings.HasPrefix(az.Domain, "*."),
				"challenges": []map[string]any{
					{
						"type":   "dns-01",
						"url":    base + "/chal/" + aid,
						"token":  az.Token,
						"status": az.ChalStatus,
					},
				},
			})

		case strings.HasPrefix(path, "/chal/"):
			aid := strings.TrimPrefix(path, "/chal/")
			mu.Lock()
			az := authzs[aid]
			thumb := acctThumbprint
			mu.Unlock()
			if az == nil {
				http.NotFound(w, r)
				return
			}
			// Verify the TXT record is actually present with the exact RFC 8555 digest!
			keyAuth := az.Token + "." + thumb
			sum := sha256.Sum256([]byte(keyAuth))
			expectedTXT := base64.RawURLEncoding.EncodeToString(sum[:])
			fqdn := "_acme-challenge." + strings.TrimPrefix(az.Domain, "*.") + "."
			if !prov.hasTXT(fqdn, expectedTXT) {
				http.Error(w, fmt.Sprintf("missing expected TXT %s=%s", fqdn, expectedTXT), http.StatusBadRequest)
				return
			}

			mu.Lock()
			az.ChalStatus = "valid"
			az.Status = "valid"
			ord := orders[az.OrderID]
			allValid := true
			for _, id := range ord.AuthzIDs {
				if authzs[id].Status != "valid" {
					allValid = false
					break
				}
			}
			if allValid {
				ord.Status = "ready"
			}
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "dns-01",
				"url":    base + "/chal/" + aid,
				"token":  az.Token,
				"status": "valid",
			})

		case strings.HasPrefix(path, "/order/"):
			oid := strings.TrimPrefix(path, "/order/")
			mu.Lock()
			ord := orders[oid]
			mu.Unlock()
			if ord == nil {
				http.NotFound(w, r)
				return
			}
			resp := map[string]any{
				"status":   ord.Status,
				"finalize": base + "/finalize/" + oid,
			}
			if ord.Status == "valid" {
				resp["certificate"] = base + "/cert/" + oid
			}
			w.Header().Set("Location", base+"/order/"+oid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)

		case strings.HasPrefix(path, "/finalize/"):
			oid := strings.TrimPrefix(path, "/finalize/")
			_, payload, err := decodeJWS(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var req struct {
				CSR string `json:"csr"`
			}
			if err := json.Unmarshal(payload, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			mu.Lock()
			ord := orders[oid]
			certSerial++
			serial := certSerial
			life := certLifetime
			mu.Unlock()
			if ord == nil {
				http.NotFound(w, r)
				return
			}

			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(serial),
				Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-5 * time.Minute),
				NotAfter:     time.Now().Add(life),
				KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			var bundle bytes.Buffer
			_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})

			mu.Lock()
			ord.CertPEM = bundle.Bytes()
			ord.Status = "valid"
			mu.Unlock()

			w.Header().Set("Location", base+"/order/"+oid)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "valid",
				"finalize":    base + "/finalize/" + oid,
				"certificate": base + "/cert/" + oid,
			})

		case strings.HasPrefix(path, "/cert/"):
			oid := strings.TrimPrefix(path, "/cert/")
			mu.Lock()
			ord := orders[oid]
			mu.Unlock()
			if ord == nil || len(ord.CertPEM) == 0 {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(ord.CertPEM)

		default:
			http.NotFound(w, r)
		}
	}))
	defer acmeSrv.Close()

	dir := t.TempDir()
	tlsCfg := model.TLSConfig{
		Mode:             "acme",
		ServerName:       "jelly.example.test",
		ACMEDomains:      []string{"jelly.example.test", "*.lab.example.test"},
		ACMEEmail:        "admin@example.test",
		ACMEChallenge:    "dns-01",
		ACMEDirectoryURL: acmeSrv.URL + "/directory",
	}

	// 1. Initial issuance via ACME v2 DNS-01 runs asynchronously so startup/ApplyConfig never blocks;
	// a self-signed fallback cert is served immediately until issuance finishes.
	mgr1, err := sdns.NewTLSManagerWithOptions(
		dir, tlsCfg, nil,
		sdns.WithDNS01Provider(prov),
		sdns.WithACMEHTTPClient(acmeSrv.Client()),
	)
	if err != nil {
		t.Fatalf("new tls manager 1: %v", err)
	}

	// Immediately serves a valid cert (self-signed fallback or issued) before waiting.
	if initCert, err := mgr1.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "jelly.example.test"}); err != nil || initCert == nil {
		t.Fatalf("expected immediate fallback/issued cert from GetCertificate, got err=%v cert=%v", err, initCert)
	}

	// Wait for asynchronous DNS-01 issuance to complete and swap in the ACME cert.
	issueDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(issueDeadline) {
		if st := mgr1.Status(); st.Source == "acme-dns01" && st.LastError == "" && st.Subject == "jelly.example.test" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	pres, clean, active := prov.counts()
	if pres != 2 || clean != 2 || active != 0 {
		t.Fatalf("expected 2 present, 2 cleanup, 0 active TXT records; got present=%d cleanup=%d active=%d", pres, clean, active)
	}
	if st := mgr1.Status(); st.Source != "acme-dns01" || st.LastError != "" || st.Subject != "jelly.example.test" {
		t.Fatalf("unexpected mgr1 status: %+v", st)
	}

	// Verify disk persistence of account key + cert + key.
	for _, f := range []string{"account.key", "acme-dns01.crt", "acme-dns01.key"} {
		if _, err := os.Stat(filepath.Join(dir, "certs", "acme-dns01", f)); err != nil {
			t.Fatalf("expected persisted %s: %v", f, err)
		}
	}

	// Verify TLSConfig().GetCertificate serves the CA-signed issued cert covering both SANs.
	served1, err := mgr1.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "jelly.example.test"})
	if err != nil || served1 == nil || len(served1.Certificate) < 2 {
		t.Fatalf("GetCertificate failed: err=%v cert=%v", err, served1)
	}
	leaf1, err := x509.ParseCertificate(served1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"jelly.example.test", "app.lab.example.test"} {
		if _, err := leaf1.Verify(x509.VerifyOptions{Roots: caPool, DNSName: host}); err != nil {
			t.Fatalf("issued cert failed verification for %s: %v", host, err)
		}
	}
	mgr1.Close()

	// 2. Restart / reload from disk WITHOUT re-issuing a new ACME order.
	mgr2, err := sdns.NewTLSManagerWithOptions(
		dir, tlsCfg, nil,
		sdns.WithDNS01Provider(prov),
		sdns.WithACMEHTTPClient(acmeSrv.Client()),
	)
	if err != nil {
		t.Fatalf("new tls manager 2: %v", err)
	}
	defer mgr2.Close()

	mu.Lock()
	ordersAfterReload := orderSeq
	mu.Unlock()
	if ordersAfterReload != 1 {
		t.Fatalf("expected reload from disk with 0 new ACME orders (total=1), got total=%d", ordersAfterReload)
	}
	pres2, _, _ := prov.counts()
	if pres2 != 2 {
		t.Fatalf("expected no additional DNS-01 Present calls on reload, got %d", pres2)
	}
	served2, err := mgr2.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "jelly.example.test"})
	if err != nil {
		t.Fatalf("mgr2 GetCertificate: %v", err)
	}
	leaf2, err := x509.ParseCertificate(served2.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf2.SerialNumber.Cmp(leaf1.SerialNumber) != 0 {
		t.Fatalf("expected reloaded cert serial %v, got %v", leaf1.SerialNumber, leaf2.SerialNumber)
	}

	// 3. Verify background renewal triggers when < renewBefore remains and atomically hot-swaps cert.
	mgr3, err := sdns.NewTLSManagerWithOptions(
		dir, tlsCfg, nil,
		sdns.WithDNS01Provider(prov),
		sdns.WithACMEHTTPClient(acmeSrv.Client()),
		sdns.WithDNS01RenewBefore(95*24*time.Hour), // forces renewal of 90-day cert
		sdns.WithDNS01RenewInterval(50*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("new tls manager 3: %v", err)
	}
	defer mgr3.Close()

	renewDeadline := time.Now().Add(5 * time.Second)
	var leaf3 *x509.Certificate
	for time.Now().Before(renewDeadline) {
		served3, err := mgr3.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "jelly.example.test"})
		if err != nil {
			t.Fatalf("mgr3 GetCertificate: %v", err)
		}
		leaf3, err = x509.ParseCertificate(served3.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if leaf3.SerialNumber.Cmp(leaf1.SerialNumber) != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaf3 == nil || leaf3.SerialNumber.Cmp(leaf1.SerialNumber) == 0 {
		t.Fatalf("expected renewed cert with new serial number, still got %v", leaf3.SerialNumber)
	}
}

func TestACMEDNS01ProvidersCloudflareAndExec(t *testing.T) {
	ctx := context.Background()

	// 1. Cloudflare DNS API v4 provider test against mock HTTP server.
	var (
		cfMu        sync.Mutex
		createdName string
		createdVal  string
		deletedPath string
	)
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-cf-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []map[string]string{{"id": "zone-123", "name": "example.com"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			cfMu.Lock()
			createdName, _ = body["name"].(string)
			createdVal, _ = body["content"].(string)
			cfMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]string{"id": "rec-999"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/zone-123/dns_records/rec-999":
			cfMu.Lock()
			deletedPath = r.URL.Path
			cfMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cfSrv.Close()

	t.Setenv("SHEPHERD_CF_API_TOKEN", "test-cf-token")
	cfProv, err := sdns.NewCloudflareDNS01Provider("")
	if err != nil {
		t.Fatalf("new cloudflare provider: %v", err)
	}
	cfProv.BaseURL = cfSrv.URL
	cfProv.HTTPClient = cfSrv.Client()

	if err := cfProv.Present(ctx, "jelly.example.com", "_acme-challenge.jelly.example.com.", "val-xyz"); err != nil {
		t.Fatalf("cloudflare present: %v", err)
	}
	if err := cfProv.CleanUp(ctx, "jelly.example.com", "_acme-challenge.jelly.example.com.", "val-xyz"); err != nil {
		t.Fatalf("cloudflare cleanup: %v", err)
	}
	cfMu.Lock()
	if createdName != "_acme-challenge.jelly.example.com" || createdVal != "val-xyz" || deletedPath != "/zones/zone-123/dns_records/rec-999" {
		t.Fatalf("unexpected cloudflare calls: name=%q val=%q deleted=%q", createdName, createdVal, deletedPath)
	}
	cfMu.Unlock()

	// 2. Exec hook provider test via NewDNS01ProviderFromSpec("exec:...").
	tmp := t.TempDir()
	logFile := filepath.Join(tmp, "hook.log")
	scriptFile := filepath.Join(tmp, "dns-hook.sh")
	script := fmt.Sprintf("#!/bin/sh\necho \"$1|$2|$3|$4\" >> %q\n", logFile)
	if err := os.WriteFile(scriptFile, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	execProv, err := sdns.NewDNS01ProviderFromSpec("exec:" + scriptFile)
	if err != nil {
		t.Fatalf("new exec provider: %v", err)
	}
	if err := execProv.Present(ctx, "jelly.example.com", "_acme-challenge.jelly.example.com.", "tok123"); err != nil {
		t.Fatalf("exec present: %v", err)
	}
	if err := execProv.CleanUp(ctx, "jelly.example.com", "_acme-challenge.jelly.example.com.", "tok123"); err != nil {
		t.Fatalf("exec cleanup: %v", err)
	}
	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	expected := "present|jelly.example.com|_acme-challenge.jelly.example.com.|tok123\ncleanup|jelly.example.com|_acme-challenge.jelly.example.com.|tok123\n"
	if string(rawLog) != expected {
		t.Fatalf("unexpected exec hook log:\ngot:\n%s\nwant:\n%s", string(rawLog), expected)
	}
}

func reserveFreePort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 32; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			_ = ln.Close()
			continue
		}
		_ = pc.Close()
		_ = ln.Close()
		return port
	}
	t.Fatal("failed to reserve free TCP+UDP port")
	return 0
}

func TestDynamicDNSListenerReconciliation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	defer stores.Close()

	evBus := bus.New(128)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	port1 := reserveFreePort(t)
	port2 := reserveFreePort(t)
	dotPort := reserveFreePort(t)
	for port2 == port1 {
		port2 = reserveFreePort(t)
	}
	for dotPort == port1 || dotPort == port2 {
		dotPort = reserveFreePort(t)
	}

	st := model.DefaultDesiredState()
	st.Networks = []model.Network{testLANNetwork()}
	st.Devices = []model.Device{
		{
			ID:           "dev-dog",
			Hostname:     "dog",
			MACs:         []string{"aa:bb:cc:dd:ee:10"},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.67"}},
		},
	}
	st.DNS.Enabled = true
	st.DNS.ListenAddresses = []string{"127.0.0.1"}
	st.DNS.Port = port1
	st.DNS.DoTEnabled = false
	st.DNS.DoTPort = dotPort
	st.DNS.Upstreams = nil
	st.DNS.FallbackUpstreams = nil

	if _, _, _, err := reg.Apply(ctx, st, "test", "initial"); err != nil {
		t.Fatalf("apply initial state: %v", err)
	}

	srv, err := sdns.NewServer(ctx, dir, reg, stores, evBus, nil)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() {
		sc, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Stop(sc)
	}()

	udpAddrs, tcpAddrs, dotAddrs := srv.BoundAddresses()
	want1 := net.JoinHostPort("127.0.0.1", strconv.Itoa(port1))
	if len(udpAddrs) != 1 || udpAddrs[0] != want1 || len(tcpAddrs) != 1 || tcpAddrs[0] != want1 || len(dotAddrs) != 0 {
		t.Fatalf("unexpected initial bound addresses: udp=%v tcp=%v dot=%v", udpAddrs, tcpAddrs, dotAddrs)
	}

	queryDog := func(c *mdns.Client, addr string) {
		t.Helper()
		m := new(mdns.Msg)
		m.SetQuestion("dog.a.", mdns.TypeA)
		resp, _, err := c.Exchange(m, addr)
		if err != nil || len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "192.168.0.67" {
			t.Fatalf("query dog.a on %s (%s) failed: err=%v resp=%+v", addr, c.Net, err, resp)
		}
	}
	queryDog(&mdns.Client{Net: "udp", Timeout: 2 * time.Second}, want1)

	// Reconfigure Port -> port2 and enable DoT on dotPort via Registry (fires EventConfigApplied).
	st2 := st.Clone()
	st2.DNS.Port = port2
	st2.DNS.DoTEnabled = true
	st2.DNS.DoTPort = dotPort
	if _, _, _, err := reg.Apply(ctx, st2, "test", "rebind-port-and-dot"); err != nil {
		t.Fatalf("apply updated state: %v", err)
	}

	want2 := net.JoinHostPort("127.0.0.1", strconv.Itoa(port2))
	wantDot := net.JoinHostPort("127.0.0.1", strconv.Itoa(dotPort))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u, tc, d := srv.BoundAddresses()
		if len(u) == 1 && u[0] == want2 && len(tc) == 1 && tc[0] == want2 && len(d) == 1 && d[0] == wantDot {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	u, tc, d := srv.BoundAddresses()
	if len(u) != 1 || u[0] != want2 || len(tc) != 1 || tc[0] != want2 || len(d) != 1 || d[0] != wantDot {
		t.Fatalf("listeners did not reconcile in time: udp=%v tcp=%v dot=%v", u, tc, d)
	}

	// Verify new UDP, TCP, and DoT listeners serve queries cleanly.
	queryDog(&mdns.Client{Net: "udp", Timeout: 2 * time.Second}, want2)
	queryDog(&mdns.Client{Net: "tcp", Timeout: 2 * time.Second}, want2)
	queryDog(&mdns.Client{
		Net:       "tcp-tls",
		Timeout:   2 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	}, wantDot)

	// Verify old TCP port was closed.
	if conn, err := net.DialTimeout("tcp", want1, 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("expected old port %s to be closed after rebind", want1)
	}
}

func TestTLSManagerExplicitModesAndErrors(t *testing.T) {
	dir := t.TempDir()

	// 1. Legacy "auto" mode must be rejected.
	if _, err := sdns.NewTLSManager(dir, model.TLSConfig{Mode: "auto"}, nil); err == nil {
		t.Fatal("expected error for unsupported auto mode")
	}

	// 2. Empty mode defaults to "self-signed".
	ssMgr, err := sdns.NewTLSManager(dir, model.TLSConfig{ServerName: "router.a"}, nil)
	if err != nil {
		t.Fatalf("default self-signed tls manager: %v", err)
	}
	if st := ssMgr.Status(); st.Mode != "self-signed" || st.Source != "self-signed" || st.Subject != "router.a" {
		t.Fatalf("unexpected default self-signed status: %+v", st)
	}
	ssMgr.Close()

	// 3. File mode with missing files must fail rather than minting a fake self-signed cert.
	if _, err := sdns.NewTLSManager(dir, model.TLSConfig{
		Mode:     "file",
		CertFile: filepath.Join(dir, "missing.crt"),
		KeyFile:  filepath.Join(dir, "missing.key"),
	}, nil); err == nil {
		t.Fatal("expected error in file mode when cert/key files are missing")
	}

	// 4. File mode preserves last known-good cert when hot-reload sees corrupt data, then recovers.
	certFile := filepath.Join(dir, "live.crt")
	keyFile := filepath.Join(dir, "live.key")
	writeSelfSigned(t, certFile, keyFile, "good-v1.a")

	fileMgr, err := sdns.NewTLSManager(dir, model.TLSConfig{
		Mode:     "file",
		CertFile: certFile,
		KeyFile:  keyFile,
	}, nil)
	if err != nil {
		t.Fatalf("file tls manager: %v", err)
	}
	defer fileMgr.Close()

	// Overwrite cert with garbage and wait for LastError to be recorded while subject stays good-v1.a.
	if err := os.WriteFile(certFile, []byte("not a pem cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := fileMgr.Status()
		if st.LastError != "" {
			if st.Subject != "good-v1.a" {
				t.Fatalf("expected last known-good cert good-v1.a preserved, got %q", st.Subject)
			}
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st := fileMgr.Status(); st.LastError == "" || st.Subject != "good-v1.a" {
		t.Fatalf("expected LastError set and subject preserved on bad reload, got %+v", st)
	}

	// Write valid v2 cert and verify hot-reload recovers and clears LastError.
	writeSelfSigned(t, certFile, keyFile, "good-v2.a")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := fileMgr.Status()
		if st.Subject == "good-v2.a" && st.LastError == "" {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("file tls manager did not recover to good-v2.a, status=%+v", fileMgr.Status())
}

func TestBlocklistManagerSchemesAndHTTPCache(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	var failHTTP atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failHTTP.Load() {
			http.Error(w, "upstream down", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("||ads.example.net^\n"))
	}))
	defer srv.Close()

	localFile := filepath.Join(dir, "local.txt")
	if err := os.WriteFile(localFile, []byte("0.0.0.0 local-bad.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	bm := sdns.NewBlocklistManager(dir)
	lists := []model.Blocklist{
		{ID: "remote", Name: "remote", URL: srv.URL + "/list.txt", Enabled: true},
		{ID: "local", Name: "local", URL: "file://" + localFile, Enabled: true},
	}

	// Initial HTTP + file:// load succeeds and populates cache.
	eng, errs := bm.Build(ctx, lists, nil, true)
	if len(errs) != 0 {
		t.Fatalf("expected no initial build errors, got %v", errs)
	}
	if !eng.Evaluate("ads.example.net", "A", sdns.ClientContext{}).Blocked {
		t.Fatal("expected ads.example.net blocked from http list")
	}
	if !eng.Evaluate("local-bad.example", "A", sdns.ClientContext{}).Blocked {
		t.Fatal("expected local-bad.example blocked from file:// list")
	}

	// When HTTP fails on refresh, last-known-good cache is reused AND error is reported.
	failHTTP.Store(true)
	eng2, errs2 := bm.Build(ctx, lists, nil, true)
	if len(errs2) != 1 {
		t.Fatalf("expected 1 fetch error on HTTP 500, got %v", errs2)
	}
	if !eng2.Evaluate("ads.example.net", "A", sdns.ClientContext{}).Blocked {
		t.Fatal("expected cached ads.example.net rule preserved when HTTP refresh failed")
	}

	// Bare filesystem path without file:// scheme must be rejected.
	_, bareErrs := bm.Build(ctx, []model.Blocklist{
		{ID: "bare", Name: "bare", URL: localFile, Enabled: true},
	}, nil, true)
	if len(bareErrs) != 1 {
		t.Fatalf("expected error for bare filesystem path without file://, got %v", bareErrs)
	}
}

func startRcodeStubUpstream(t *testing.T, handler func(w mdns.ResponseWriter, r *mdns.Msg)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stub upstream: %v", err)
	}
	srv := &mdns.Server{
		PacketConn: pc,
		Handler:    mdns.HandlerFunc(handler),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestDNSUpstreamRcodePreservationAndCachePolicy(t *testing.T) {
	var hits atomic.Int64
	upAddr := startRcodeStubUpstream(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		hits.Add(1)
		m := new(mdns.Msg)
		m.SetReply(r)
		switch r.Question[0].Name {
		case "nx.example.":
			m.Rcode = mdns.RcodeNameError
			m.Ns = []mdns.RR{&mdns.SOA{
				Hdr:    mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 60},
				Ns:     "ns1.example.",
				Mbox:   "hostmaster.example.",
				Minttl: 60,
			}}
		case "servfail.example.":
			m.Rcode = mdns.RcodeServerFailure
		case "refused.example.":
			m.Rcode = mdns.RcodeRefused
		}
		_ = w.WriteMsg(m)
	})

	st := model.DefaultDesiredState()
	st.DNS.Upstreams = []string{upAddr}
	st.DNS.FallbackUpstreams = nil
	_, _, _, udpAddr, _, _ := startTestDNSServer(t, st)
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}

	query := func(name string) *mdns.Msg {
		t.Helper()
		q := new(mdns.Msg)
		q.SetQuestion(name, mdns.TypeA)
		resp, _, err := c.Exchange(q, udpAddr)
		if err != nil {
			t.Fatalf("query %s: %v", name, err)
		}
		return resp
	}

	// 1. NXDOMAIN must be preserved on both fresh upstream reply AND cached reply.
	r1 := query("nx.example.")
	if r1.Rcode != mdns.RcodeNameError {
		t.Fatalf("fresh nx.example: got %s, want NXDOMAIN", mdns.RcodeToString[r1.Rcode])
	}
	hitsAfterFirst := hits.Load()
	r2 := query("nx.example.")
	if r2.Rcode != mdns.RcodeNameError {
		t.Fatalf("cached nx.example: got %s, want NXDOMAIN", mdns.RcodeToString[r2.Rcode])
	}
	if hits.Load() != hitsAfterFirst {
		t.Fatalf("expected nx.example to be served from cache; hits went %d -> %d", hitsAfterFirst, hits.Load())
	}

	// 2. SERVFAIL and REFUSED must be preserved (never rewritten to NOERROR) and NEVER cached.
	for _, tc := range []struct {
		name string
		want int
	}{
		{"servfail.example.", mdns.RcodeServerFailure},
		{"refused.example.", mdns.RcodeRefused},
	} {
		before := hits.Load()
		a := query(tc.name)
		b := query(tc.name)
		if a.Rcode != tc.want || b.Rcode != tc.want {
			t.Fatalf("%s: got (%s, %s), want %s", tc.name, mdns.RcodeToString[a.Rcode], mdns.RcodeToString[b.Rcode], mdns.RcodeToString[tc.want])
		}
		if hits.Load()-before < 2 {
			t.Fatalf("%s must not be cached; hits delta = %d", tc.name, hits.Load()-before)
		}
	}
}

func TestDNSFilterCosmeticUnsupportedModifiersAndClientNegation(t *testing.T) {
	// Cosmetic rules and unsupported/negating modifiers MUST be rejected.
	rejected := []string{
		"example.com##.ad-banner",
		"example.com#@#.ad-banner",
		"example.com#?#.ad-banner:has(span)",
		"example.com#$#body { display: none; }",
		"example.com#@$#body { display: none; }",
		"||good.example^$badfilter",
		"||good.example^$important,badfilter",
		"||good.example^$third-party",
		"||good.example^$3p",
		"||good.example^$denyallow=ok.good.example",
		"||good.example^$dnsrewrite=1.2.3.4",
		"||good.example^$dnstype=~A",
		"example.com#not-a-comment",
	}
	for _, line := range rejected {
		if rules, ok := sdns.ParseRuleLine(line, "test"); ok || len(rules) > 0 {
			t.Errorf("expected rule %q to be rejected, got %+v", line, rules)
		}
	}

	// Valid hosts inline comment preceded by whitespace must still parse.
	rules, ok := sdns.ParseRuleLine("0.0.0.0 bad.example # inline comment", "hosts")
	if !ok || len(rules) != 1 || rules[0].Domain != "bad.example" {
		t.Fatalf("expected hosts rule with whitespace-preceded # comment to parse, got ok=%v rules=%+v", ok, rules)
	}

	// Client negation must be evaluated even after an earlier positive group match: $client='kids|~alice'.
	fe := sdns.NewFilterEngine()
	r, ok := sdns.ParseRuleLine("||tiktok.com^$client='kids|~alice'", "user")
	if !ok || len(r) != 1 {
		t.Fatalf("failed to parse client negation rule")
	}
	fe.AddRule(r[0])

	alice := sdns.ClientContext{IP: "192.168.1.10", Hostname: "alice", Groups: []string{"kids"}}
	bob := sdns.ClientContext{IP: "192.168.1.11", Hostname: "bob", Groups: []string{"kids"}}
	parent := sdns.ClientContext{IP: "192.168.1.12", Hostname: "parent", Groups: []string{"adults"}}

	if fe.Evaluate("tiktok.com", "A", alice).Blocked {
		t.Fatal("expected alice to be excluded by ~alice despite matching kids group")
	}
	if !fe.Evaluate("tiktok.com", "A", bob).Blocked {
		t.Fatal("expected bob in kids group to be blocked")
	}
	if fe.Evaluate("tiktok.com", "A", parent).Blocked {
		t.Fatal("expected parent not in kids group to not be blocked")
	}
}

func TestDNSUpstreamEDNS0TCPRetryRcodeFailoverParallelCancelAndSubTimeout(t *testing.T) {
	// 1. UDP truncation -> automatic TCP retry + EDNS0 1232 advertised on UDP.
	var (
		udpPC net.PacketConn
		tcpLN net.Listener
		addr  string
	)
	for i := 0; i < 20; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			_ = pc.Close()
			continue
		}
		udpPC = pc
		tcpLN = ln
		addr = pc.LocalAddr().String()
		break
	}
	if udpPC == nil || tcpLN == nil {
		t.Fatal("failed to bind matching UDP+TCP port pair")
	}
	var sawEDNS0 atomic.Bool
	var tcpHits atomic.Int64
	udpSrv := &mdns.Server{
		PacketConn: udpPC,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			if opt := r.IsEdns0(); opt != nil && opt.UDPSize() == 1232 {
				sawEDNS0.Store(true)
			}
			m := new(mdns.Msg)
			m.SetReply(r)
			m.Truncated = true
			_ = w.WriteMsg(m)
		}),
	}
	tcpSrv := &mdns.Server{
		Listener: tcpLN,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			tcpHits.Add(1)
			m := new(mdns.Msg)
			m.SetReply(r)
			m.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("198.51.100.7").To4(),
			}}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})

	fwdTC, err := sdns.NewForwarder(model.DNSConfig{
		UpstreamMode:      "parallel",
		UpstreamTimeoutMs: 2000,
		Upstreams:         []string{addr},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fwdTC.Close()

	q := new(mdns.Msg)
	q.SetQuestion("big.example.", mdns.TypeA)
	resp, _, err := fwdTC.Exchange(context.Background(), q)
	if err != nil || resp == nil || resp.Truncated || len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "198.51.100.7" {
		t.Fatalf("expected TCP retry answer 198.51.100.7, got err=%v resp=%+v", err, resp)
	}
	if !sawEDNS0.Load() || tcpHits.Load() != 1 {
		t.Fatalf("expected EDNS0=1232 (%v) and 1 TCP retry (%d)", sawEDNS0.Load(), tcpHits.Load())
	}

	// 2. Failover on SERVFAIL/REFUSED/FORMERR to fallback upstream.
	badUp := startRcodeStubUpstream(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Rcode = mdns.RcodeServerFailure
		_ = w.WriteMsg(m)
	})
	goodUp := startStubUpstream(t, 0, map[string]string{"ok.example.": "203.0.113.5"})
	fwdFailover, err := sdns.NewForwarder(model.DNSConfig{
		UpstreamMode:      "round-robin",
		UpstreamTimeoutMs: 1000,
		Upstreams:         []string{badUp},
		FallbackUpstreams: []string{goodUp},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fwdFailover.Close()

	q2 := new(mdns.Msg)
	q2.SetQuestion("ok.example.", mdns.TypeA)
	resp2, upUsed, err := fwdFailover.Exchange(context.Background(), q2)
	if err != nil || upUsed != goodUp || len(resp2.Answer) != 1 {
		t.Fatalf("expected failover to %s on SERVFAIL, got up=%q err=%v resp=%+v", goodUp, upUsed, err, resp2)
	}

	// 3. Parallel sibling win must NOT record failure on the slower upstream.
	fastUp := startStubUpstream(t, 0, map[string]string{"race.example.": "198.51.100.1"})
	slowUp := startStubUpstream(t, 250*time.Millisecond, map[string]string{"race.example.": "198.51.100.2"})
	fwdPar, err := sdns.NewForwarder(model.DNSConfig{
		UpstreamMode:      "parallel",
		UpstreamTimeoutMs: 2000,
		Upstreams:         []string{fastUp, slowUp},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fwdPar.Close()

	q3 := new(mdns.Msg)
	q3.SetQuestion("race.example.", mdns.TypeA)
	for i := 0; i < 4; i++ {
		if _, _, err := fwdPar.Exchange(context.Background(), q3); err != nil {
			t.Fatalf("parallel exchange %d failed: %v", i, err)
		}
	}
	time.Sleep(30 * time.Millisecond)
	for _, h := range fwdPar.Health() {
		if h.Address == slowUp && (h.Errors > 0 || !h.Healthy) {
			t.Fatalf("slower sibling should not be penalized on sibling win: %+v", h)
		}
	}

	// 4. Round-robin / fastest sub-timeout prevents one hanging upstream from starving the healthy one.
	hangUp := startStubUpstream(t, 3*time.Second, map[string]string{"sub.example.": "198.51.100.9"})
	quickUp := startStubUpstream(t, 0, map[string]string{"sub.example.": "198.51.100.10"})
	for _, mode := range []string{"round-robin", "fastest"} {
		fwdSub, err := sdns.NewForwarder(model.DNSConfig{
			UpstreamMode:      mode,
			UpstreamTimeoutMs: 400,
			Upstreams:         []string{hangUp, quickUp},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		q4 := new(mdns.Msg)
		q4.SetQuestion("sub.example.", mdns.TypeA)
		resp4, _, err := fwdSub.Exchange(context.Background(), q4)
		fwdSub.Close()
		if err != nil || resp4 == nil || len(resp4.Answer) != 1 || resp4.Answer[0].(*mdns.A).A.String() != "198.51.100.10" {
			t.Fatalf("mode %s failed to recover from hanging upstream via sub-timeout: err=%v resp=%+v", mode, err, resp4)
		}
	}
}

func TestDNSLocalAndUpstreamCNAMEChasingAndDetachedSingleflight(t *testing.T) {
	var upstreamCalls atomic.Int64
	upAddr := startRcodeStubUpstream(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		upstreamCalls.Add(1)
		if r.Question[0].Name == "slow-sf.example." {
			time.Sleep(120 * time.Millisecond)
		}
		m := new(mdns.Msg)
		m.SetReply(r)
		switch r.Question[0].Name {
		case "ext-target.example.":
			m.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34").To4(),
			}}
		case "slow-sf.example.":
			m.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.42").To4(),
			}}
		}
		_ = w.WriteMsg(m)
	})

	st := model.DefaultDesiredState()
	st.Networks = []model.Network{testLANNetwork()}
	st.Devices = []model.Device{
		{
			ID:           "dev-dog",
			Hostname:     "dog",
			MACs:         []string{"aa:bb:cc:dd:ee:22"},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.67"}},
		},
	}
	st.DNS.Upstreams = []string{upAddr}
	st.DNS.FallbackUpstreams = nil
	st.DNS.CustomRecords = []model.DNSRecord{
		{ID: "c1", Domain: "alias1.a", Type: "CNAME", Value: "alias2.a", TTL: 60, Enabled: true},
		{ID: "c2", Domain: "alias2.a", Type: "CNAME", Value: "dog.a", TTL: 60, Enabled: true},
		{ID: "c3", Domain: "loop1.a", Type: "CNAME", Value: "loop2.a", TTL: 60, Enabled: true},
		{ID: "c4", Domain: "loop2.a", Type: "CNAME", Value: "loop1.a", TTL: 60, Enabled: true},
		{ID: "c5", Domain: "ext.a", Type: "CNAME", Value: "ext-target.example", TTL: 60, Enabled: true},
	}

	srv, _, _, udpAddr, _, _ := startTestDNSServer(t, st)
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}

	// 1. Local multi-hop CNAME chase -> returns CNAME chain + final A record.
	qLocal := new(mdns.Msg)
	qLocal.SetQuestion("alias1.a.", mdns.TypeA)
	respLocal, _, err := c.Exchange(qLocal, udpAddr)
	if err != nil || len(respLocal.Answer) != 3 {
		t.Fatalf("expected 3 RRs (2 CNAME + 1 A) for alias1.a, got err=%v ans=%+v", err, respLocal.Answer)
	}
	if a, ok := respLocal.Answer[2].(*mdns.A); !ok || a.A.String() != "192.168.0.67" {
		t.Fatalf("expected final A 192.168.0.67, got %+v", respLocal.Answer)
	}

	// 2. Local CNAME cycle terminates safely without infinite loop or upstream query.
	qLoop := new(mdns.Msg)
	qLoop.SetQuestion("loop1.a.", mdns.TypeA)
	respLoop, _, err := c.Exchange(qLoop, udpAddr)
	if err != nil || respLoop.Rcode != mdns.RcodeSuccess || len(respLoop.Answer) != 2 {
		t.Fatalf("expected bounded cycle response for loop1.a, got err=%v ans=%+v", err, respLoop.Answer)
	}

	// 3. Local CNAME pointing to external domain chases upstream for A record.
	qExt := new(mdns.Msg)
	qExt.SetQuestion("ext.a.", mdns.TypeA)
	respExt, _, err := c.Exchange(qExt, udpAddr)
	if err != nil || len(respExt.Answer) != 2 {
		t.Fatalf("expected CNAME + upstream A for ext.a, got err=%v ans=%+v", err, respExt.Answer)
	}
	if a, ok := respExt.Answer[1].(*mdns.A); !ok || a.A.String() != "93.184.216.34" {
		t.Fatalf("expected upstream chased A 93.184.216.34, got %+v", respExt.Answer)
	}

	// 4. Detached singleflight: canceling DoH client 1 MUST NOT poison coalesced client 2.
	doh := srv.DoHHandler()
	sfMsg := new(mdns.Msg)
	sfMsg.SetQuestion("slow-sf.example.", mdns.TypeA)
	wire, _ := sfMsg.Pack()

	ctx1, cancel1 := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req1 := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire)).WithContext(ctx1)
		req1.RemoteAddr = "192.168.0.10:1234"
		doh.ServeHTTP(httptest.NewRecorder(), req1)
	}()

	time.Sleep(20 * time.Millisecond)
	res2Ch := make(chan *mdns.Msg, 1)
	go func() {
		req2 := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
		req2.RemoteAddr = "192.168.0.11:1235"
		rec2 := httptest.NewRecorder()
		doh.ServeHTTP(rec2, req2)
		var out mdns.Msg
		_ = out.Unpack(rec2.Body.Bytes())
		res2Ch <- &out
	}()

	time.Sleep(20 * time.Millisecond)
	cancel1() // cancel leader DoH request mid-flight!
	wg.Wait()

	got2 := <-res2Ch
	if got2.Rcode != mdns.RcodeSuccess || len(got2.Answer) != 1 || got2.Answer[0].(*mdns.A).A.String() != "203.0.113.42" {
		t.Fatalf("coalesced client 2 poisoned by client 1 cancel: got rcode=%s ans=%+v", mdns.RcodeToString[got2.Rcode], got2.Answer)
	}
}

func TestDNSReconcileListenersRecoversAfterBindFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stores.Close()

	evBus := bus.New(128)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatal(err)
	}

	port := reserveFreePort(t)
	st := model.DefaultDesiredState()
	st.Networks = []model.Network{testLANNetwork()}
	st.DNS.Enabled = true
	st.DNS.ListenAddresses = []string{"127.0.0.1"}
	st.DNS.Port = port
	st.DNS.DoTEnabled = false
	st.DNS.Upstreams = nil
	st.DNS.FallbackUpstreams = nil
	if _, _, _, err := reg.Apply(ctx, st, "test", "init"); err != nil {
		t.Fatal(err)
	}

	srv, err := sdns.NewServer(ctx, dir, reg, stores, evBus, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		sc, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Stop(sc)
	}()

	// Switch to an unbindable IP on the SAME port (triggers removeBefore then bindTargets failure).
	bad := st.Clone()
	bad.DNS.ListenAddresses = []string{"192.0.2.254"}
	if _, _, _, err := reg.Apply(ctx, bad, "test", "bad-ip"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	// Revert to 127.0.0.1 on the same port: MUST be bound and serving (not short-circuited!).
	if _, _, _, err := reg.Apply(ctx, st, "test", "revert-good-ip"); err != nil {
		t.Fatal(err)
	}

	want := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		u, tc, _ := srv.BoundAddresses()
		if len(u) == 1 && u[0] == want && len(tc) == 1 && tc[0] == want {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	u, tc, _ := srv.BoundAddresses()
	t.Fatalf("DNS listener did not rebind after failed bind + revert; udp=%v tcp=%v", u, tc)
}

func TestDNSDoTBootstrapDNSResolution(t *testing.T) {
	// Verify DoT upstream resolves its hostname via BootstrapDNS (not /etc/resolv.conf)
	// and handles both A and AAAA bootstrap records.
	var bsQueries atomic.Int64
	bsAddr := startRcodeStubUpstream(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		bsQueries.Add(1)
		m := new(mdns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Name == "dot.bootstrap.invalid." {
			switch r.Question[0].Qtype {
			case mdns.TypeA:
				m.Answer = []mdns.RR{&mdns.A{
					Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   net.ParseIP("127.0.0.1").To4(),
				}}
			case mdns.TypeAAAA:
				m.Answer = []mdns.RR{&mdns.AAAA{
					Hdr:  mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("::1"),
				}}
			}
		}
		_ = w.WriteMsg(m)
	})

	// Bind a local TCP listener that closes immediately after accepting, proving bootstrap DNS
	// resolved dot.bootstrap.invalid -> 127.0.0.1 and dialed our local listener!
	dotLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dotLn.Close()
	var dialed atomic.Bool
	go func() {
		for {
			c, err := dotLn.Accept()
			if err != nil {
				return
			}
			dialed.Store(true)
			_ = c.Close()
		}
	}()

	_, port, _ := net.SplitHostPort(dotLn.Addr().String())
	fwd, err := sdns.NewForwarder(model.DNSConfig{
		UpstreamMode:      "parallel",
		UpstreamTimeoutMs: 1000,
		BootstrapDNS:      []string{bsAddr},
		Upstreams:         []string{"tls://dot.bootstrap.invalid:" + port},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fwd.Close()

	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	_, _, _ = fwd.Exchange(context.Background(), q)

	if bsQueries.Load() == 0 {
		t.Fatal("expected DoT upstream to query BootstrapDNS for hostname resolution")
	}
	if !dialed.Load() {
		t.Fatal("expected DoT upstream to dial the IP returned by BootstrapDNS")
	}
}

func TestDNSExternalCNAMEChaseErrorHandling(t *testing.T) {
	upAddr := startRcodeStubUpstream(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		switch r.Question[0].Name {
		case "refused-target.example.":
			m.Rcode = mdns.RcodeRefused
		case "servfail-target.example.":
			m.Rcode = mdns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	})

	st := model.DefaultDesiredState()
	st.Networks = []model.Network{testLANNetwork()}
	st.DNS.Upstreams = []string{upAddr}
	st.DNS.FallbackUpstreams = nil
	st.DNS.CustomRecords = []model.DNSRecord{
		{ID: "c1", Domain: "ref.a", Type: "CNAME", Value: "refused-target.example", TTL: 60, Enabled: true},
		{ID: "c2", Domain: "sf.a", Type: "CNAME", Value: "servfail-target.example", TTL: 60, Enabled: true},
	}

	srv, _, _, udpAddr, _, _ := startTestDNSServer(t, st)
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}

	// 1. Upstream REFUSED during external CNAME chase preserves REFUSED, clears AA, records action=error.
	qRef := new(mdns.Msg)
	qRef.SetQuestion("ref.a.", mdns.TypeA)
	respRef, _, err := c.Exchange(qRef, udpAddr)
	if err != nil {
		t.Fatalf("query ref.a: %v", err)
	}
	if respRef.Authoritative {
		t.Fatal("expected Authoritative=false on external CNAME chase error")
	}
	if respRef.Rcode != mdns.RcodeRefused {
		t.Fatalf("expected REFUSED on external CNAME chase, got %s", mdns.RcodeToString[respRef.Rcode])
	}
	testRes, err := srv.TestDomain(context.Background(), "ref.a", "A", "192.168.0.10")
	if err != nil {
		t.Fatalf("TestDomain ref.a: %v", err)
	}
	if testRes.Action != "error" || testRes.RCode != "REFUSED" || testRes.Upstream != upAddr {
		t.Fatalf("unexpected TestDomain result for ref.a: %+v", testRes)
	}

	// 2. Upstream SERVFAIL during external CNAME chase preserves SERVFAIL, clears AA, records action=error.
	qSF := new(mdns.Msg)
	qSF.SetQuestion("sf.a.", mdns.TypeA)
	respSF, _, err := c.Exchange(qSF, udpAddr)
	if err != nil {
		t.Fatalf("query sf.a: %v", err)
	}
	if respSF.Authoritative || respSF.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("expected AA=false SERVFAIL for sf.a, got AA=%v rcode=%s", respSF.Authoritative, mdns.RcodeToString[respSF.Rcode])
	}
}
