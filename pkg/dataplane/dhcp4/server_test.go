package dhcp4

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/rfc1035label"
	"github.com/vishvananda/netlink"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/discovery"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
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

type recordingPacketConn struct {
	net.PacketConn
	mu       sync.Mutex
	writeErr error
	writes   []net.Addr
}

func (r *recordingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, addr)
	if r.writeErr != nil {
		return 0, r.writeErr
	}
	return len(p), nil
}

func TestDHCPv4ReplyAddressing(t *testing.T) {
	srv := NewServer(nil, nil, nil, nil, nil)
	mac, _ := net.ParseMAC("02:00:00:00:00:99")

	cases := []struct {
		name     string
		req      func() *dhcpv4.DHCPv4
		peer     net.Addr
		writeErr error
		wantDest string
	}{
		{
			name: "relayed request replies to giaddr:67",
			req: func() *dhcpv4.DHCPv4 {
				r, _ := dhcpv4.NewDiscovery(mac)
				r.GatewayIPAddr = net.ParseIP("10.0.0.1")
				return r
			},
			peer:     &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 67},
			wantDest: "10.0.0.1:67",
		},
		{
			name: "unconfigured client with broadcast flag replies to 255.255.255.255:68",
			req: func() *dhcpv4.DHCPv4 {
				r, _ := dhcpv4.NewDiscovery(mac, dhcpv4.WithBroadcast(true))
				return r
			},
			peer:     &net.UDPAddr{IP: net.ParseIP("192.168.2.99"), Port: 68},
			wantDest: "255.255.255.255:68",
		},
		{
			name: "unconfigured client without broadcast flag replies directly to 255.255.255.255:68",
			req: func() *dhcpv4.DHCPv4 {
				r, _ := dhcpv4.NewDiscovery(mac)
				return r
			},
			peer:     &net.UDPAddr{IP: net.ParseIP("192.168.2.99"), Port: 68},
			wantDest: "255.255.255.255:68",
		},
		{
			name: "configured client unicasts directly to ciaddr:68 without broadcast retry on error",
			req: func() *dhcpv4.DHCPv4 {
				r, _ := dhcpv4.New(
					dhcpv4.WithHwAddr(mac),
					dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
					dhcpv4.WithClientIP(net.ParseIP("192.168.2.50")),
				)
				return r
			},
			peer:     &net.UDPAddr{IP: net.ParseIP("192.168.2.50"), Port: 68},
			writeErr: errors.New("network unreachable"),
			wantDest: "192.168.2.50:68",
		},
		{
			name: "configured client with broadcast flag replies to 255.255.255.255:68",
			req: func() *dhcpv4.DHCPv4 {
				r, _ := dhcpv4.New(
					dhcpv4.WithHwAddr(mac),
					dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
					dhcpv4.WithClientIP(net.ParseIP("192.168.2.50")),
					dhcpv4.WithBroadcast(true),
				)
				return r
			},
			peer:     &net.UDPAddr{IP: net.ParseIP("192.168.2.50"), Port: 68},
			wantDest: "255.255.255.255:68",
		},
		{
			name: "loopback test peer receives direct reply",
			req: func() *dhcpv4.DHCPv4 {
				r, _ := dhcpv4.NewDiscovery(mac)
				return r
			},
			peer:     &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321},
			wantDest: "127.0.0.1:54321",
		},
		{
			name: "non-68 test port receives direct reply for configured client",
			req: func() *dhcpv4.DHCPv4 {
				r, _ := dhcpv4.New(
					dhcpv4.WithHwAddr(mac),
					dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
					dhcpv4.WithClientIP(net.ParseIP("192.168.2.50")),
				)
				return r
			},
			peer:     &net.UDPAddr{IP: net.ParseIP("192.168.2.50"), Port: 54321},
			wantDest: "192.168.2.50:54321",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req()
			resp, _ := dhcpv4.NewReplyFromRequest(req, dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer))
			rc := &recordingPacketConn{writeErr: tc.writeErr}
			srv.writeReply(rc, "eth3", tc.peer, req, resp)
			if len(rc.writes) != 1 || rc.writes[0].String() != tc.wantDest {
				t.Fatalf("writes = %v, want single write to %s", rc.writes, tc.wantDest)
			}
		})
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

func TestDHCPv4ProtocolHardeningNAKBroadcastServerIDDeclineAndSelectIP(t *testing.T) {
	lanNet := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/24",
		IPv4Gateway:      "192.168.0.1",
		DHCPv4Enabled:    true,
		LeaseDurationSec: 3600,
		Authoritative:    true,
		DHCPv4Pools: []model.IPv4Pool{
			{Name: "lan-pool", Start: "192.168.0.10", End: "192.168.0.20", ClientClass: "any"},
		},
		IPv6Mode: "disabled",
	}

	ctx, reg, stores, _, srv := newDHCP4TestEnv(t, []model.Network{lanNet})

	// 0. selectIP must safely skip IPv6 pool entries without panicking in ip4ToUint32.
	badPoolNet := lanNet
	badPoolNet.DHCPv4Pools = []model.IPv4Pool{
		{Name: "bad-v6", Start: "2001:db8::1", End: "2001:db8::10", ClientClass: "any"},
		{Name: "lan-pool", Start: "192.168.0.10", End: "192.168.0.20", ClientClass: "any"},
	}
	if ip, pool, _, ok := srv.selectIP(badPoolNet, netip.MustParsePrefix("192.168.0.0/24"), "02:11:22:33:44:88", nil, false, nil); !ok || pool != "lan-pool" || ip.String() != "192.168.0.10" {
		t.Fatalf("selectIP with IPv6 pool entry failed: ok=%v pool=%q ip=%v", ok, pool, ip)
	}

	// 1. DHCPNAK with giaddr==0 MUST broadcast to 255.255.255.255:68 even when ciaddr != 0.
	mac, _ := net.ParseMAC("02:11:22:33:44:99")
	reqWithCiaddr, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithClientIP(net.ParseIP("192.168.0.50")),
	)
	nakResp, _ := dhcpv4.NewReplyFromRequest(reqWithCiaddr, dhcpv4.WithMessageType(dhcpv4.MessageTypeNak))
	rc := &recordingPacketConn{}
	srv.writeReply(rc, "eth3", &net.UDPAddr{IP: net.ParseIP("192.168.0.50"), Port: 68}, reqWithCiaddr, nakResp)
	if len(rc.writes) != 1 || rc.writes[0].String() != "255.255.255.255:68" {
		t.Fatalf("expected DHCPNAK broadcast to 255.255.255.255:68, got %v", rc.writes)
	}

	// 2. REQUEST carrying another server's ServerIdentifier MUST be silently ignored (RFC 2131 §4.3.2).
	otherSrvReq, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("192.168.0.254"))),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("192.168.0.10"))),
	)
	if resp := srv.HandlePacket(ctx, "eth3", otherSrvReq); resp != nil {
		t.Fatalf("expected nil reply for REQUEST with non-matching ServerIdentifier, got %+v", resp)
	}

	// 3. Acquire a real lease for mac -> 192.168.0.10 (also proves IPv6 pool entry didn't panic).
	disc, _ := dhcpv4.NewDiscovery(mac)
	offer := srv.HandlePacket(ctx, "eth3", disc)
	if offer == nil || offer.YourIPAddr.String() != "192.168.0.10" {
		t.Fatalf("expected offer 192.168.0.10, got %+v", offer)
	}
	req, _ := dhcpv4.NewRequestFromOffer(offer)
	ack := srv.HandlePacket(ctx, "eth3", req)
	if ack == nil || ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("expected ACK, got %+v", ack)
	}

	// 4. Spoofed DECLINE from a DIFFERENT MAC must be ignored; lease remains active.
	spoofMAC, _ := net.ParseMAC("02:ff:ff:ff:ff:01")
	spoofDecline, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(spoofMAC),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeDecline),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("192.168.0.10"))),
	)
	srv.HandlePacket(ctx, "eth3", spoofDecline)
	leases, _ := stores.Telemetry.ListLeases(ctx, 4, true)
	if len(leases) != 1 || leases[0].IP != "192.168.0.10" {
		t.Fatalf("spoofed DECLINE should not delete another MAC's lease: %+v", leases)
	}

	// 5. Legitimate DECLINE from the owning MAC deletes lease from telemetry.db and marks IP declined.
	realDecline, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeDecline),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("192.168.0.10"))),
	)
	srv.HandlePacket(ctx, "eth3", realDecline)
	leases, _ = stores.Telemetry.ListLeases(ctx, 4, true)
	if len(leases) != 0 {
		t.Fatalf("expected lease deleted from telemetry.db after owner DECLINE, got %+v", leases)
	}
	// Next DISCOVER gets 192.168.0.11 because 192.168.0.10 is declined.
	offer2 := srv.HandlePacket(ctx, "eth3", disc)
	if offer2 == nil || offer2.YourIPAddr.String() != "192.168.0.11" {
		t.Fatalf("expected next offer 192.168.0.11 after decline, got %+v", offer2)
	}
	req2, _ := dhcpv4.NewRequestFromOffer(offer2)
	_ = srv.HandlePacket(ctx, "eth3", req2)

	// 6. If 192.168.0.11 is newly statically reserved to another device, step-4 MAC reuse MUST NOT reuse it!
	st, _ := reg.State()
	st.Devices = append(st.Devices, model.Device{
		ID:           "dev-other",
		Hostname:     "other",
		MACs:         []string{"02:99:88:77:66:55"},
		Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.11"}},
	})
	if _, _, _, err := reg.Apply(ctx, st, "test", "reserve 192.168.0.11"); err != nil {
		t.Fatal(err)
	}
	offer3 := srv.HandlePacket(ctx, "eth3", disc)
	if offer3 == nil || offer3.YourIPAddr.String() == "192.168.0.11" {
		t.Fatalf("expected MAC lease reuse to skip newly reserved 192.168.0.11, got %+v", offer3)
	}
}

func TestDHCPv4InformOmitsLeaseTimeAndCommitReleasesSupersededLease(t *testing.T) {
	lanNet := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/24",
		IPv4Gateway:      "192.168.0.1",
		DHCPv4Enabled:    true,
		LeaseDurationSec: 3600,
		Authoritative:    true,
		DHCPv4Pools: []model.IPv4Pool{
			{Name: "lan-pool", Start: "192.168.0.10", End: "192.168.0.20", ClientClass: "any"},
		},
		IPv6Mode: "disabled",
	}

	ctx, reg, stores, evBus, srv := newDHCP4TestEnv(t, []model.Network{lanNet})
	mac, _ := net.ParseMAC("02:44:55:66:77:88")

	// 1. DHCPINFORM ACK must NOT carry Option 51 (IP Address Lease Time) per RFC 2131 §4.3.5.
	inform, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeInform),
		dhcpv4.WithClientIP(net.ParseIP("192.168.0.55")),
	)
	informAck := srv.HandlePacket(ctx, "eth3", inform)
	if informAck == nil || informAck.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("expected ACK for DHCPINFORM, got %+v", informAck)
	}
	if informAck.Options.Has(dhcpv4.OptionIPAddressLeaseTime) {
		t.Fatalf("DHCPINFORM ACK must omit Option 51 (lease time), got %v", informAck.IPAddressLeaseTime(0))
	}

	// 2. Acquire lease on 192.168.0.10 (OFFER & ACK MUST include Option 51).
	disc, _ := dhcpv4.NewDiscovery(mac)
	offer := srv.HandlePacket(ctx, "eth3", disc)
	if offer == nil || !offer.Options.Has(dhcpv4.OptionIPAddressLeaseTime) {
		t.Fatalf("OFFER must include Option 51 lease time: %+v", offer)
	}
	req1, _ := dhcpv4.NewRequestFromOffer(offer)
	ack1 := srv.HandlePacket(ctx, "eth3", req1)
	if ack1 == nil || !ack1.Options.Has(dhcpv4.OptionIPAddressLeaseTime) || ack1.YourIPAddr.String() != "192.168.0.10" {
		t.Fatalf("expected ACK for 192.168.0.10 with lease time, got %+v", ack1)
	}

	// 3. Assign static reservation 192.168.0.50 to this MAC; committing the new lease must release 192.168.0.10.
	st, _ := reg.State()
	st.Devices = []model.Device{
		{
			ID:           "dev-moved",
			Hostname:     "moved",
			MACs:         []string{mac.String()},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.50"}},
		},
	}
	if _, _, _, err := reg.Apply(ctx, st, "test", "add static reservation"); err != nil {
		t.Fatal(err)
	}

	relCh, unsub := evBus.Subscribe(bus.EventLeaseReleased)
	defer unsub()

	req2, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("192.168.0.50"))),
	)
	ack2 := srv.HandlePacket(ctx, "eth3", req2)
	if ack2 == nil || ack2.MessageType() != dhcpv4.MessageTypeAck || ack2.YourIPAddr.String() != "192.168.0.50" {
		t.Fatalf("expected ACK for 192.168.0.50, got %+v", ack2)
	}

	select {
	case ev := <-relCh:
		l, ok := ev.Payload.(model.Lease)
		if !ok || l.IP != "192.168.0.10" || l.State != "released" {
			t.Fatalf("unexpected EventLeaseReleased payload: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventLeaseReleased for superseded IPv4 lease 192.168.0.10")
	}

	srv.mu.Lock()
	_, oldInMem := srv.leases["192.168.0.10"]
	_, newInMem := srv.leases["192.168.0.50"]
	srv.mu.Unlock()
	if oldInMem || !newInMem {
		t.Fatalf("in-memory leases mismatch: oldInMem=%v newInMem=%v", oldInMem, newInMem)
	}

	active, err := stores.Telemetry.ListLeases(ctx, 4, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].IP != "192.168.0.50" {
		t.Fatalf("expected only 192.168.0.50 active in telemetry.db, got %+v", active)
	}
}
