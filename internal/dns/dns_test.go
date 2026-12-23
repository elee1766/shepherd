package dns_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/internal/bus"
	sdns "github.com/elee1766/shepherd/internal/dns"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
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
	if err != nil || testDog.(sdns.TestResult).Action == "blocked" {
		t.Fatalf("expected events.appsflyer.com allowed for 192.168.0.67, got %+v err=%v", testDog, err)
	}
	testOther, err := srv.TestDomain(context.Background(), "events.appsflyer.com", "A", "192.168.64.5")
	if err != nil || testOther.(sdns.TestResult).Action != "blocked" {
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
