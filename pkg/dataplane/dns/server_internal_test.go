package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/store"
	"github.com/elee1766/shepherd/pkg/support/bus"
)

func writeInternalTestCert(t *testing.T, certPath, keyPath, cn string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDNSDeviceStatsBoundedEvictsOldestIP(t *testing.T) {
	s := &Server{
		deviceStats: make(map[string]*DeviceDNSStats),
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Insert one known device entry with the oldest timestamp (must NOT be evicted while ip: entries exist).
	s.updateDeviceStatLocked("dev-important", "192.168.0.2", "important", "allowed", base)

	// Fill remaining slots with ip:-keyed entries up to maxTrackedCounter.
	for i := 0; i < maxTrackedCounter-1; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		s.updateDeviceStatLocked("", ip, "", "allowed", base.Add(time.Duration(i+1)*time.Second))
	}
	if len(s.deviceStats) != maxTrackedCounter {
		t.Fatalf("deviceStats len = %d, want %d", len(s.deviceStats), maxTrackedCounter)
	}

	// Adding one more ip: entry must evict the oldest ip: entry (10.0.0.0) and preserve dev-important.
	s.updateDeviceStatLocked("", "10.255.255.254", "", "allowed", base.Add(time.Duration(maxTrackedCounter+10)*time.Second))
	if len(s.deviceStats) != maxTrackedCounter {
		t.Fatalf("deviceStats len after overflow = %d, want %d", len(s.deviceStats), maxTrackedCounter)
	}
	if _, ok := s.deviceStats["dev:dev-important"]; !ok {
		t.Fatal("known device entry dev:dev-important should not be evicted when ip: entries exist")
	}
	if _, ok := s.deviceStats["ip:10.0.0.0"]; ok {
		t.Fatal("oldest ip: entry ip:10.0.0.0 should have been evicted")
	}
	if _, ok := s.deviceStats["ip:10.255.255.254"]; !ok {
		t.Fatal("newest ip: entry ip:10.255.255.254 missing")
	}
}

func TestDNSStopClosesUnstartedListenerRawSocket(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stores.Close()

	evBus := bus.New(32)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ctx, dir, reg, stores, evBus, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Attach a managedListener whose mdns.Server was never started (ShutdownContext returns "server not started").
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	srv.srvMu.Lock()
	srv.listeners = append(srv.listeners, &managedListener{
		key:   "tcp|" + addr,
		proto: "tcp",
		addr:  addr,
		tcpLN: ln,
		srv:   &mdns.Server{Listener: ln},
	})
	srv.srvMu.Unlock()

	if err := srv.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	// Raw TCP listener must be closed even though mdns.Server.ShutdownContext returned an error.
	if _, err := ln.Accept(); err == nil {
		t.Fatal("expected raw listener to be closed after Stop() when ShutdownContext fails")
	}
}

func TestDNSQueryLogGoroutineExitsOnContextCancelWithNilStores(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stores.Close()

	evBus := bus.New(32)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ctx, dir, reg, nil, evBus, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.tlsMgr.Close()

	srv.StartBackground(ctx)
	cancel()

	done := make(chan struct{})
	go func() {
		srv.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("background goroutines (including query log pruner) did not exit on ctx cancel")
	}
}

func TestTLSManagerStaleWatcherGuardAndAtomicACMESwitch(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	c2, k2 := filepath.Join(dir, "b.crt"), filepath.Join(dir, "b.key")
	writeInternalTestCert(t, c1, k1, "cert-a.test")
	writeInternalTestCert(t, c2, k2, "cert-b.test")

	mgr, err := NewTLSManager(dir, model.TLSConfig{
		Mode:     "file",
		CertFile: c1,
		KeyFile:  k1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Switch to cert B.
	if err := mgr.ApplyConfig(model.TLSConfig{
		Mode:     "file",
		CertFile: c2,
		KeyFile:  k2,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Stale loadFromFiles for cert A must NOT overwrite cert B.
	if err := mgr.loadFromFiles(context.Background(), c1, k1); err != nil {
		t.Fatalf("loadFromFiles(c1, k1): %v", err)
	}
	if st := mgr.Status(); st.Subject != "cert-b.test" {
		t.Fatalf("stale cert pair overwrote active cert: got %q, want cert-b.test", st.Subject)
	}

	// 2. loadFromFiles with canceled modeCtx must NOT overwrite even for matching paths.
	writeInternalTestCert(t, c2, k2, "cert-b-stale.test")
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := mgr.loadFromFiles(canceledCtx, c2, k2); err != nil {
		t.Fatalf("loadFromFiles(canceled): %v", err)
	}
	if st := mgr.Status(); st.Subject != "cert-b.test" {
		t.Fatalf("canceled watcher overwrote active cert: got %q, want cert-b.test", st.Subject)
	}

	// 3. Switching to ACME mode must never expose a transient "no TLS certificate loaded" gap.
	stopReaders := make(chan struct{})
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopReaders:
				return
			default:
				_, err := mgr.getCertificate(&tls.ClientHelloInfo{ServerName: "not-in-whitelist.example"})
				if err != nil && strings.Contains(err.Error(), "no TLS certificate loaded") {
					select {
					case errCh <- err:
					default:
					}
					return
				}
			}
		}
	}()

	for i := 0; i < 20; i++ {
		if err := mgr.ApplyConfig(model.TLSConfig{
			Mode:        "acme",
			ACMEDomains: []string{fmt.Sprintf("router-%d.example.test", i)},
			ACMEEmail:   "admin@example.test",
		}); err != nil {
			t.Fatalf("applyACME %d: %v", i, err)
		}
		if err := mgr.ApplyConfig(model.TLSConfig{
			Mode:     "file",
			CertFile: c2,
			KeyFile:  k2,
		}); err != nil {
			t.Fatalf("applyFile %d: %v", i, err)
		}
	}
	close(stopReaders)
	wg.Wait()

	select {
	case err := <-errCh:
		t.Fatalf("observed transient gap during applyACME switch: %v", err)
	default:
	}
}

func TestBootstrapDNSTrimmingAndEmptyFiltering(t *testing.T) {
	dotEmpty, err := newDoTUpstream("tls://dns.example:853", []string{"", "   ", "\t"}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(dotEmpty.bootstrap) != 0 {
		t.Fatalf("expected empty bootstrap slice for whitespace-only input, got %q", dotEmpty.bootstrap)
	}

	dotTrim, err := newDoTUpstream("tls://dns.example:853", []string{"  ", " 1.1.1.1 ", "", "9.9.9.9\t"}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(dotTrim.bootstrap) != 2 || dotTrim.bootstrap[0] != "1.1.1.1" || dotTrim.bootstrap[1] != "9.9.9.9" {
		t.Fatalf("unexpected cleaned DoT bootstrap: %q", dotTrim.bootstrap)
	}

	if got := cleanBootstrapDNS([]string{"", "  "}); got != nil {
		t.Fatalf("cleanBootstrapDNS(empty) = %q, want nil", got)
	}

	// Ensure DoH constructor cleans whitespace-only bootstrap so DialContext does not fail trying
	// to resolve a non-IP hostname via an empty bootstrap list.
	dohLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dohLn.Close()
	go func() {
		if c, aerr := dohLn.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()
	_, dohPort, _ := net.SplitHostPort(dohLn.Addr().String())
	dohEmpty, err := newDoHUpstream("https://localhost:"+dohPort+"/dns-query", []string{"", "   "}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer dohEmpty.Close()
	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	_, exErr := dohEmpty.Exchange(context.Background(), q)
	if exErr != nil && strings.Contains(exErr.Error(), "bootstrap dns failed") {
		t.Fatalf("whitespace-only BootstrapDNS triggered DoH bootstrap resolution failure: %v", exErr)
	}
}
