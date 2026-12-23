package dhcp4

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/rfc1035label"
	"github.com/vishvananda/netlink"

	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/discovery"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

func newDHCP4TestEnv(t *testing.T, nets []model.Network) (context.Context, *registry.Manager, *store.Stores, *bus.Bus, *Server) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	evBus := bus.New(256)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	st := model.DefaultDesiredState()
	st.Networks = nets
	st.DNS.Upstreams = nil
	st.DNS.FallbackUpstreams = nil
	if _, _, _, err := reg.Apply(ctx, st, "test", "seed"); err != nil {
		t.Fatalf("apply initial state: %v", err)
	}
	disc := discovery.NewService(reg, stores, evBus, nil)
	srv := NewServer(reg, stores, evBus, disc, nil)
	t.Cleanup(func() {
		srv.Stop()
		_ = stores.Close()
	})
	return ctx, reg, stores, evBus, srv
}

func sendUDPAndReadDHCP4(t *testing.T, serverAddr net.Addr, pkt *dhcpv4.DHCPv4, timeout time.Duration) (*dhcpv4.DHCPv4, error) {
	t.Helper()
	clientConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client udp4: %v", err)
	}
	defer clientConn.Close()

	if _, err := clientConn.WriteTo(pkt.ToBytes(), serverAddr); err != nil {
		return nil, err
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, _, err := clientConn.ReadFrom(buf)
	if err != nil {
		return nil, err
	}
	return dhcpv4.FromBytes(buf[:n])
}

func TestDHCPv4RealUDPSocketDORAAndCustomOptions(t *testing.T) {
	lanNet := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/17",
		IPv4Gateway:      "192.168.0.1",
		DHCPv4Enabled:    true,
		LeaseDurationSec: 3600,
		Authoritative:    true,
		DHCPv4DNSServers: []string{"192.168.0.1"},
		DHCPv4Pools: []model.IPv4Pool{
			{Name: "default", Start: "192.168.64.1", End: "192.168.64.50", ClientClass: "any"},
		},
		DHCPv4Options: []model.DHCPOption{
			{Code: 42, Name: "ntp-servers", Value: "192.168.0.1, 192.168.0.2"},
			{Code: 26, Name: "interface-mtu", Value: "1492"},
			{Code: 58, Name: "renewal-time", Value: "1800"},
			{Code: 66, Name: "tftp-server-name", Value: "pxe.a"},
			{Code: 43, Name: "vendor-specific", Value: "0x0104c0a80001"},
			{Code: 119, Name: "domain-search", Value: "a, dev.gfx"},
		},
		IPv6Mode: "disabled",
	}

	ctx, _, _, _, srv := newDHCP4TestEnv(t, []model.Network{lanNet})

	var (
		addrMu sync.Mutex
		addrs  = make(map[string]net.Addr)
	)
	srv.SetPacketListener(func(ctx context.Context, iface, addr string) (net.PacketConn, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		addrMu.Lock()
		addrs[iface] = pc.LocalAddr()
		addrMu.Unlock()
		return pc, nil
	})

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start dhcp4: %v", err)
	}

	addrMu.Lock()
	srvAddr := addrs["eth3"]
	addrMu.Unlock()
	if srvAddr == nil {
		t.Fatalf("expected eth3 listener to bind")
	}

	mac, _ := net.ParseMAC("02:11:22:33:44:55")

	// DISCOVER -> OFFER over real OS UDP socket
	disc, err := dhcpv4.NewDiscovery(mac, dhcpv4.WithOption(dhcpv4.OptHostName("iot-cam")))
	if err != nil {
		t.Fatalf("new discovery: %v", err)
	}
	offer, err := sendUDPAndReadDHCP4(t, srvAddr, disc, 2*time.Second)
	if err != nil {
		t.Fatalf("receive offer over udp: %v", err)
	}
	if offer.MessageType() != dhcpv4.MessageTypeOffer {
		t.Fatalf("expected OFFER, got %v", offer.MessageType())
	}
	if offer.TransactionID != disc.TransactionID {
		t.Fatalf("xid mismatch: got %v want %v", offer.TransactionID, disc.TransactionID)
	}
	if offer.YourIPAddr.String() != "192.168.64.1" {
		t.Fatalf("expected offered IP 192.168.64.1, got %s", offer.YourIPAddr)
	}

	// REQUEST -> ACK over real OS UDP socket
	req, err := dhcpv4.NewRequestFromOffer(offer, dhcpv4.WithOption(dhcpv4.OptHostName("iot-cam")))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	ack, err := sendUDPAndReadDHCP4(t, srvAddr, req, 2*time.Second)
	if err != nil {
		t.Fatalf("receive ack over udp: %v", err)
	}
	if ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("expected ACK, got %v", ack.MessageType())
	}
	if ack.YourIPAddr.String() != "192.168.64.1" {
		t.Fatalf("expected acked IP 192.168.64.1, got %s", ack.YourIPAddr)
	}

	// Verify all custom DHCPv4Options arrived in the wire ACK packet
	wantNTP := append(net.ParseIP("192.168.0.1").To4(), net.ParseIP("192.168.0.2").To4()...)
	if got := ack.Options.Get(dhcpv4.GenericOptionCode(42)); !bytes.Equal(got, wantNTP) {
		t.Errorf("opt 42 (ntp): got %x want %x", got, wantNTP)
	}
	var wantMTU [2]byte
	binary.BigEndian.PutUint16(wantMTU[:], 1492)
	if got := ack.Options.Get(dhcpv4.GenericOptionCode(26)); !bytes.Equal(got, wantMTU[:]) {
		t.Errorf("opt 26 (mtu): got %x want %x", got, wantMTU[:])
	}
	var wantT1 [4]byte
	binary.BigEndian.PutUint32(wantT1[:], 1800)
	if got := ack.Options.Get(dhcpv4.GenericOptionCode(58)); !bytes.Equal(got, wantT1[:]) {
		t.Errorf("opt 58 (t1): got %x want %x", got, wantT1[:])
	}
	if got := ack.Options.Get(dhcpv4.GenericOptionCode(66)); string(got) != "pxe.a" {
		t.Errorf("opt 66 (tftp): got %q want %q", string(got), "pxe.a")
	}
	wantVendor := []byte{0x01, 0x04, 0xc0, 0xa8, 0x00, 0x01}
	if got := ack.Options.Get(dhcpv4.GenericOptionCode(43)); !bytes.Equal(got, wantVendor) {
		t.Errorf("opt 43 (vendor hex): got %x want %x", got, wantVendor)
	}
	wantSearch := (&rfc1035label.Labels{Labels: []string{"a", "dev.gfx"}}).ToBytes()
	if got := ack.Options.Get(dhcpv4.GenericOptionCode(119)); !bytes.Equal(got, wantSearch) {
		t.Errorf("opt 119 (domain-search): got %x want %x", got, wantSearch)
	}
}

func TestDHCPv4DynamicConfigAppliedReconciliation(t *testing.T) {
	eth3Net := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/17",
		IPv4Gateway:      "192.168.0.1",
		DHCPv4Enabled:    true,
		LeaseDurationSec: 3600,
		Authoritative:    true,
		DHCPv4Pools: []model.IPv4Pool{
			{Name: "lan-pool", Start: "192.168.10.1", End: "192.168.10.20", ClientClass: "any"},
		},
		IPv6Mode: "disabled",
	}

	ctx, reg, _, _, srv := newDHCP4TestEnv(t, []model.Network{eth3Net})

	var (
		mu    sync.Mutex
		addrs = make(map[string]net.Addr)
	)
	boundCh := make(chan string, 8)
	srv.SetPacketListener(func(ctx context.Context, iface, addr string) (net.PacketConn, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		mu.Lock()
		addrs[iface] = pc.LocalAddr()
		mu.Unlock()
		boundCh <- iface
		return pc, nil
	})

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start dhcp4: %v", err)
	}
	select {
	case got := <-boundCh:
		if got != "eth3" {
			t.Fatalf("expected initial bind on eth3, got %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial eth3 bind")
	}

	// Dynamically add a second network (br-pan) via Registry Apply -> EventConfigApplied
	st, _ := reg.State()
	st.Networks = append(st.Networks, model.Network{
		ID:               "pan",
		Name:             "PAN",
		Interface:        "br-pan",
		Enabled:          true,
		IPv4CIDR:         "192.168.128.0/24",
		IPv4Gateway:      "192.168.128.1",
		DHCPv4Enabled:    true,
		LeaseDurationSec: 3600,
		Authoritative:    true,
		DHCPv4Pools: []model.IPv4Pool{
			{Name: "pan-pool", Start: "192.168.128.10", End: "192.168.128.50", ClientClass: "any"},
		},
		IPv6Mode: "disabled",
	})
	if _, _, _, err := reg.Apply(ctx, st, "test", "add br-pan"); err != nil {
		t.Fatalf("apply add br-pan: %v", err)
	}

	select {
	case got := <-boundCh:
		if got != "br-pan" {
			t.Fatalf("expected dynamic bind on br-pan, got %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dynamic br-pan listener")
	}

	mu.Lock()
	panAddr := addrs["br-pan"]
	eth3Addr := addrs["eth3"]
	mu.Unlock()

	mac, _ := net.ParseMAC("02:aa:bb:cc:dd:01")
	disc, _ := dhcpv4.NewDiscovery(mac)
	offer, err := sendUDPAndReadDHCP4(t, panAddr, disc, 2*time.Second)
	if err != nil {
		t.Fatalf("expected offer on dynamically added br-pan: %v", err)
	}
	if offer.YourIPAddr.String() != "192.168.128.10" {
		t.Fatalf("expected br-pan offer 192.168.128.10, got %s", offer.YourIPAddr)
	}

	// Now remove br-pan via EventConfigApplied and verify its listener stops serving
	st2, _ := reg.State()
	st2.Networks = []model.Network{eth3Net}
	if _, _, _, err := reg.Apply(ctx, st2, "test", "remove br-pan"); err != nil {
		t.Fatalf("apply remove br-pan: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.reconcileMu.Lock()
		_, stillBound := srv.listeners["br-pan"]
		srv.reconcileMu.Unlock()
		if !stillBound {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if resp, err := sendUDPAndReadDHCP4(t, panAddr, disc, 200*time.Millisecond); err == nil {
		t.Fatalf("expected no response after removing br-pan, got %+v", resp)
	}

	// Meanwhile eth3 must still serve uninterrupted
	offer3, err := sendUDPAndReadDHCP4(t, eth3Addr, disc, 2*time.Second)
	if err != nil || offer3.YourIPAddr.String() != "192.168.10.1" {
		t.Fatalf("expected eth3 to keep serving 192.168.10.1, got offer=%+v err=%v", offer3, err)
	}
}

type failingUnicastConn struct {
	net.PacketConn
	mu          sync.Mutex
	failUnicast bool
	writes      []net.Addr
}

func (f *failingUnicastConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, addr)
	if ua, ok := addr.(*net.UDPAddr); ok && f.failUnicast && !ua.IP.Equal(net.IPv4bcast) {
		return 0, errors.New("network unreachable: no arp entry")
	}
	return len(p), nil
}

func TestDHCPv4BroadcastAndUnicastFallback(t *testing.T) {
	srv := NewServer(nil, nil, nil, nil, nil)
	mac, _ := net.ParseMAC("02:00:00:00:00:99")

	// 1. Broadcast flag set with ciaddr == 0.0.0.0 -> goes directly to 255.255.255.255:68
	bcastReq, _ := dhcpv4.NewDiscovery(mac, dhcpv4.WithBroadcast(true))
	resp, _ := dhcpv4.NewReplyFromRequest(bcastReq, dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer))
	fc1 := &failingUnicastConn{}
	srv.writeReply(fc1, "eth3", &net.UDPAddr{IP: net.ParseIP("192.168.2.99"), Port: 68}, bcastReq, resp)
	if len(fc1.writes) != 1 || fc1.writes[0].String() != "255.255.255.255:68" {
		t.Fatalf("expected single direct broadcast write, got %+v", fc1.writes)
	}

	// 2. ciaddr == 0.0.0.0, Broadcast=false, unicast WriteTo fails -> falls back to 255.255.255.255:68
	uniReq, _ := dhcpv4.NewDiscovery(mac)
	fc2 := &failingUnicastConn{failUnicast: true}
	srv.writeReply(fc2, "eth3", &net.UDPAddr{IP: net.ParseIP("192.168.2.99"), Port: 68}, uniReq, resp)
	if len(fc2.writes) != 2 || fc2.writes[0].String() != "192.168.2.99:68" || fc2.writes[1].String() != "255.255.255.255:68" {
		t.Fatalf("expected unicast attempt then broadcast fallback, got %+v", fc2.writes)
	}
}

func TestLinuxARPConflictChecker(t *testing.T) {
	otherMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	clientMAC := "aa:bb:cc:dd:ee:02"
	candIP := net.ParseIP("192.168.2.10")

	cases := []struct {
		name   string
		neighs []netlink.Neigh
		want   bool
	}{
		{
			name:   "reachable different mac conflicts",
			neighs: []netlink.Neigh{{IP: candIP, HardwareAddr: otherMAC, State: netlink.NUD_REACHABLE}},
			want:   true,
		},
		{
			name:   "delay different mac conflicts",
			neighs: []netlink.Neigh{{IP: candIP, HardwareAddr: otherMAC, State: netlink.NUD_DELAY}},
			want:   true,
		},
		{
			name:   "probe different mac conflicts",
			neighs: []netlink.Neigh{{IP: candIP, HardwareAddr: otherMAC, State: netlink.NUD_PROBE}},
			want:   true,
		},
		{
			name:   "reachable same mac does not conflict",
			neighs: []netlink.Neigh{{IP: candIP, HardwareAddr: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}, State: netlink.NUD_REACHABLE}},
			want:   false,
		},
		{
			name:   "stale different mac does not conflict",
			neighs: []netlink.Neigh{{IP: candIP, HardwareAddr: otherMAC, State: netlink.NUD_STALE}},
			want:   false,
		},
		{
			name:   "failed different mac does not conflict",
			neighs: []netlink.Neigh{{IP: candIP, HardwareAddr: otherMAC, State: netlink.NUD_FAILED}},
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasARPConflict(tc.neighs, candIP, clientMAC); got != tc.want {
				t.Fatalf("hasARPConflict() = %v, want %v", got, tc.want)
			}
		})
	}

	// Live netlink wrapper must degrade safely on nonexistent interfaces without error/panic
	checker := NewLinuxARPConflictChecker()
	if checker("shepherd-nonexistent-if0", candIP, clientMAC) {
		t.Fatalf("expected false for nonexistent interface")
	}
}
