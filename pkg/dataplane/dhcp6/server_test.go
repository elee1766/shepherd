package dhcp6

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/discovery"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

func newDHCP6TestEnv(t *testing.T, nets []model.Network) (context.Context, *registry.Manager, *store.Stores, *bus.Bus, *Server) {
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
		t.Fatalf("apply state: %v", err)
	}
	disc := discovery.NewService(reg, stores, evBus, nil)
	srv := NewServer(reg, stores, evBus, disc, nil)
	t.Cleanup(func() {
		srv.Stop()
		_ = stores.Close()
	})
	return ctx, reg, stores, evBus, srv
}

func listenLoopbackUDP(t *testing.T) (net.PacketConn, string) {
	t.Helper()
	if pc, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
		return pc, "udp6"
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback udp: %v", err)
	}
	return pc, "udp4"
}

func sendUDPAndReadDHCP6(t *testing.T, netw string, serverAddr net.Addr, msg dhcpv6.DHCPv6, timeout time.Duration) (dhcpv6.DHCPv6, error) {
	t.Helper()
	bindAddr := "[::1]:0"
	if netw == "udp4" {
		bindAddr = "127.0.0.1:0"
	}
	cc, err := net.ListenPacket(netw, bindAddr)
	if err != nil {
		t.Fatalf("listen client %s: %v", netw, err)
	}
	defer cc.Close()

	if _, err := cc.WriteTo(msg.ToBytes(), serverAddr); err != nil {
		return nil, err
	}
	_ = cc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, _, err := cc.ReadFrom(buf)
	if err != nil {
		return nil, err
	}
	return dhcpv6.FromBytes(buf[:n])
}

func TestDHCPv6RealUDPSocketAndDynamicReconciliation(t *testing.T) {
	eth3Net := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/24",
		IPv4Gateway:      "192.168.0.1",
		IPv6Mode:         "static",
		IPv6Prefix:       "2001:db8:1::/64",
		DHCPv6Enabled:    true,
		DHCPv6PoolStart:  "::1000",
		DHCPv6PoolEnd:    "::10ff",
		LeaseDurationSec: 3600,
	}

	ctx, reg, _, _, srv := newDHCP6TestEnv(t, []model.Network{eth3Net})

	var (
		mu       sync.Mutex
		addrs    = make(map[string]net.Addr)
		networks = make(map[string]string)
	)
	boundCh := make(chan string, 8)
	srv.SetPacketListener(func(ctx context.Context, iface, addr string) (net.PacketConn, error) {
		pc, netw := listenLoopbackUDP(t)
		mu.Lock()
		addrs[iface] = pc.LocalAddr()
		networks[iface] = netw
		mu.Unlock()
		boundCh <- iface
		return pc, nil
	})

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start dhcp6: %v", err)
	}
	select {
	case got := <-boundCh:
		if got != "eth3" {
			t.Fatalf("expected initial bind on eth3, got %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for eth3 dhcp6 bind")
	}

	// Real wire Solicit -> Advertise -> Request -> Reply over OS UDP socket
	mu.Lock()
	eth3Addr := addrs["eth3"]
	eth3Netw := networks["eth3"]
	mu.Unlock()

	mac, _ := net.ParseMAC("02:66:00:00:00:01")
	sol, err := dhcpv6.NewSolicit(mac)
	if err != nil {
		t.Fatalf("new solicit: %v", err)
	}
	adv, err := sendUDPAndReadDHCP6(t, eth3Netw, eth3Addr, sol, 2*time.Second)
	if err != nil {
		t.Fatalf("solicit/advertise over udp: %v", err)
	}
	if adv.Type() != dhcpv6.MessageTypeAdvertise {
		t.Fatalf("expected ADVERTISE, got %v", adv.Type())
	}
	advInner, _ := adv.GetInnerMessage()
	req, err := dhcpv6.NewRequestFromAdvertise(advInner)
	if err != nil {
		t.Fatalf("new request from advertise: %v", err)
	}
	rep, err := sendUDPAndReadDHCP6(t, eth3Netw, eth3Addr, req, 2*time.Second)
	if err != nil {
		t.Fatalf("request/reply over udp: %v", err)
	}
	repInner, _ := rep.GetInnerMessage()
	if repInner.Type() != dhcpv6.MessageTypeReply {
		t.Fatalf("expected REPLY, got %v", repInner.Type())
	}
	gotIP := repInner.Options.OneIANA().Options.Addresses()[0].IPv6Addr.String()
	if gotIP != "2001:db8:1::1000" {
		t.Fatalf("expected 2001:db8:1::1000, got %s", gotIP)
	}

	// Dynamically add br-pan via EventConfigApplied -> seeds prefix & binds listener
	st, _ := reg.State()
	st.Networks = append(st.Networks, model.Network{
		ID:               "pan",
		Name:             "PAN",
		Interface:        "br-pan",
		Enabled:          true,
		IPv4CIDR:         "192.168.128.0/24",
		IPv4Gateway:      "192.168.128.1",
		IPv6Mode:         "static",
		IPv6Prefix:       "2001:db8:2::/64",
		DHCPv6Enabled:    true,
		DHCPv6PoolStart:  "::2000",
		DHCPv6PoolEnd:    "::20ff",
		LeaseDurationSec: 3600,
	})
	if _, _, _, err := reg.Apply(ctx, st, "test", "add br-pan v6"); err != nil {
		t.Fatalf("apply add br-pan: %v", err)
	}

	select {
	case got := <-boundCh:
		if got != "br-pan" {
			t.Fatalf("expected dynamic bind on br-pan, got %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for br-pan dhcp6 bind")
	}

	mu.Lock()
	panAddr := addrs["br-pan"]
	panNetw := networks["br-pan"]
	mu.Unlock()

	mac2, _ := net.ParseMAC("02:66:00:00:00:02")
	sol2, _ := dhcpv6.NewSolicit(mac2)
	adv2, err := sendUDPAndReadDHCP6(t, panNetw, panAddr, sol2, 2*time.Second)
	if err != nil {
		t.Fatalf("expected advertise on br-pan: %v", err)
	}
	adv2Inner, _ := adv2.GetInnerMessage()
	if got := adv2Inner.Options.OneIANA().Options.Addresses()[0].IPv6Addr.String(); got != "2001:db8:2::2000" {
		t.Fatalf("expected 2001:db8:2::2000 on br-pan, got %s", got)
	}

	// Disable DHCPv6 on br-pan -> listener stops serving
	st2, _ := reg.State()
	st2.Networks[1].DHCPv6Enabled = false
	if _, _, _, err := reg.Apply(ctx, st2, "test", "disable br-pan v6"); err != nil {
		t.Fatalf("apply disable br-pan: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.reconcileMu.Lock()
		_, bound := srv.listeners["br-pan"]
		srv.reconcileMu.Unlock()
		if !bound {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if resp, err := sendUDPAndReadDHCP6(t, panNetw, panAddr, sol2, 200*time.Millisecond); err == nil {
		t.Fatalf("expected no reply after disabling br-pan dhcp6, got %+v", resp)
	}
}

func TestDHCPv6RevokeLeaseAndExpirationReaper(t *testing.T) {
	eth3Net := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/24",
		IPv4Gateway:      "192.168.0.1",
		IPv6Mode:         "static",
		IPv6Prefix:       "2001:db8:9::/64",
		DHCPv6Enabled:    true,
		DHCPv6PoolStart:  "::1000",
		DHCPv6PoolEnd:    "::10ff",
		LeaseDurationSec: 3600,
	}

	ctx, _, stores, evBus, srv := newDHCP6TestEnv(t, []model.Network{eth3Net})
	srv.SetPacketListener(func(ctx context.Context, iface, addr string) (net.PacketConn, error) {
		pc, _ := listenLoopbackUDP(t)
		return pc, nil
	})
	srv.SetActivePrefix("lan", "eth3", netip.MustParsePrefix("2001:db8:9::/64"))

	// Seed an already-expired active IPv6 lease in telemetry.db so Start()'s real reaper expires it
	past := time.Now().UTC().Add(-1 * time.Minute)
	expiredIP := "2001:db8:9::1050"
	if err := stores.Telemetry.UpsertLease(ctx, model.Lease{
		ID:         "lease-exp-1",
		Family:     6,
		NetworkID:  "lan",
		IP:         expiredIP,
		MAC:        "02:aa:00:00:00:50",
		DUID:       "0003000102aa00000050",
		AcquiredAt: past.Add(-1 * time.Hour),
		ExpiresAt:  past,
		State:      "active",
	}); err != nil {
		t.Fatalf("seed expired lease: %v", err)
	}

	relCh, unsubRel := evBus.Subscribe(bus.EventLeaseReleased)
	defer unsubRel()
	expCh, unsubExp := evBus.Subscribe(bus.EventLeaseExpired)
	defer unsubExp()

	srv.reaperInterval = 25 * time.Millisecond
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start dhcp6: %v", err)
	}

	// 1. Verify background reaper marks expired IPv6 lease in telemetry.db and emits EventLeaseExpired
	select {
	case ev := <-expCh:
		l, ok := ev.Payload.(model.Lease)
		if !ok || l.IP != expiredIP || l.State != "expired" {
			t.Fatalf("unexpected EventLeaseExpired payload: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventLeaseExpired from dhcp6 reaper")
	}

	allLeases, err := stores.Telemetry.ListLeases(ctx, 6, false)
	if err != nil {
		t.Fatalf("list leases: %v", err)
	}
	foundExpired := false
	for _, l := range allLeases {
		if l.IP == expiredIP && l.State == "expired" {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatalf("expected %s to be marked expired in telemetry.db, got %+v", expiredIP, allLeases)
	}

	// 2. Acquire a fresh lease, then call RevokeLease and verify telemetry.db deletion + EventLeaseReleased
	mac, _ := net.ParseMAC("02:bb:00:00:00:01")
	sol, _ := dhcpv6.NewSolicit(mac)
	adv := srv.HandlePacket(ctx, "eth3", "fe80::1", sol)
	advInner, _ := adv.GetInnerMessage()
	req, _ := dhcpv6.NewRequestFromAdvertise(advInner)
	rep := srv.HandlePacket(ctx, "eth3", "fe80::1", req)
	repInner, _ := rep.GetInnerMessage()
	leasedIP := repInner.Options.OneIANA().Options.Addresses()[0].IPv6Addr.String()

	if err := srv.RevokeLease(ctx, leasedIP); err != nil {
		t.Fatalf("revoke lease: %v", err)
	}

	select {
	case ev := <-relCh:
		l, ok := ev.Payload.(model.Lease)
		if !ok || l.IP != leasedIP || l.State != "released" {
			t.Fatalf("unexpected EventLeaseReleased payload: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventLeaseReleased from RevokeLease")
	}

	activeLeases, err := stores.Telemetry.ListLeases(ctx, 6, true)
	if err != nil {
		t.Fatalf("list active leases: %v", err)
	}
	for _, l := range activeLeases {
		if l.IP == leasedIP {
			t.Fatalf("revoked lease %s still present in active leases", leasedIP)
		}
	}
}

func TestDHCPv6ProtocolHardeningReservedIIDOverflowClientAndServerID(t *testing.T) {
	eth3Net := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/24",
		IPv4Gateway:      "192.168.0.1",
		IPv6Mode:         "static",
		IPv6Prefix:       "2001:db8:42::/64",
		DHCPv6Enabled:    true,
		DHCPv6PoolStart:  "::ffff:ffff:ffff:fffe",
		DHCPv6PoolEnd:    "::ffff:ffff:ffff:ffff",
		LeaseDurationSec: 3600,
	}

	ctx, reg, _, _, srv := newDHCP6TestEnv(t, []model.Network{eth3Net})
	srv.SetActivePrefix("lan", "eth3", netip.MustParsePrefix("2001:db8:42::/64"))

	// Reserve ::ffff:ffff:ffff:fffe for another device so dynamic pool MUST skip it.
	st, _ := reg.State()
	st.Devices = []model.Device{
		{
			ID:           "dev-res",
			Hostname:     "reserved6",
			MACs:         []string{"02:cc:00:00:00:01"},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv6InterfaceID: "::ffff:ffff:ffff:fffe"}},
		},
	}
	if _, _, _, err := reg.Apply(ctx, st, "test", "add v6 reservation"); err != nil {
		t.Fatal(err)
	}

	// 1. Dynamic client gets ::ffff:ffff:ffff:ffff (skipping reserved ::fffe).
	mac1, _ := net.ParseMAC("02:dd:00:00:00:01")
	sol1, _ := dhcpv6.NewSolicit(mac1)
	adv1 := srv.HandlePacket(ctx, "eth3", "fe80::1", sol1)
	adv1Inner, _ := adv1.GetInnerMessage()
	got1 := adv1Inner.Options.OneIANA().Options.Addresses()[0].IPv6Addr.String()
	if got1 != "2001:db8:42:0:ffff:ffff:ffff:ffff" {
		t.Fatalf("expected 2001:db8:42:0:ffff:ffff:ffff:ffff (skipping reserved IID), got %s", got1)
	}
	req1, _ := dhcpv6.NewRequestFromAdvertise(adv1Inner)
	rep1 := srv.HandlePacket(ctx, "eth3", "fe80::1", req1)
	if rep1 == nil || rep1.Type() != dhcpv6.MessageTypeReply {
		t.Fatalf("expected REPLY, got %+v", rep1)
	}

	// 2. Second client hits exhausted pool ending at MaxUint64 -> MUST return NoAddrsAvail without infinite loop!
	mac2, _ := net.ParseMAC("02:dd:00:00:00:02")
	sol2, _ := dhcpv6.NewSolicit(mac2)
	adv2 := srv.HandlePacket(ctx, "eth3", "fe80::2", sol2)
	adv2Inner, _ := adv2.GetInnerMessage()
	if stOpt := adv2Inner.Options.Status(); stOpt == nil || stOpt.StatusCode != 2 {
		t.Fatalf("expected NoAddrsAvail status on MaxUint64 pool exhaustion, got %+v", adv2Inner)
	}

	// 3. Stateful Solicit without ClientID must be rejected.
	noClientSol, _ := dhcpv6.NewMessage()
	noClientSol.MessageType = dhcpv6.MessageTypeSolicit
	noClientSol.AddOption(&dhcpv6.OptIANA{IaId: [4]byte{1, 2, 3, 4}})
	if resp := srv.HandlePacket(ctx, "eth3", "fe80::3", noClientSol); resp != nil {
		t.Fatalf("expected nil for Solicit without ClientID, got %+v", resp)
	}

	// 4. Request with wrong ServerID must be rejected.
	badSrvReq, _ := dhcpv6.NewMessage()
	badSrvReq.MessageType = dhcpv6.MessageTypeRequest
	badSrvReq.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{HWType: 1, LinkLayerAddr: mac1}))
	badSrvReq.AddOption(dhcpv6.OptServerID(&dhcpv6.DUIDLL{HWType: 1, LinkLayerAddr: net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}}))
	badSrvReq.AddOption(&dhcpv6.OptIANA{IaId: [4]byte{1, 2, 3, 4}})
	if resp := srv.HandlePacket(ctx, "eth3", "fe80::1", badSrvReq); resp != nil {
		t.Fatalf("expected nil for Request with mismatched ServerID, got %+v", resp)
	}

	// 5. Release from a DIFFERENT client DUID must NOT delete client 1's lease!
	spoofRel, _ := dhcpv6.NewMessage()
	spoofRel.MessageType = dhcpv6.MessageTypeRelease
	spoofRel.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{HWType: 1, LinkLayerAddr: mac2}))
	spoofRel.AddOption(dhcpv6.OptServerID(srv.serverDUID))
	spoofRel.AddOption(&dhcpv6.OptIANA{
		IaId: [4]byte{1, 2, 3, 4},
		Options: dhcpv6.IdentityOptions{
			Options: []dhcpv6.Option{&dhcpv6.OptIAAddress{IPv6Addr: net.ParseIP(got1)}},
		},
	})
	_ = srv.HandlePacket(ctx, "eth3", "fe80::2", spoofRel)

	srv.mu.Lock()
	_, stillExists := srv.leases[got1]
	srv.mu.Unlock()
	if !stillExists {
		t.Fatalf("spoofed Release from another DUID deleted %s lease", got1)
	}
}

func TestDHCPv6CommitReleasesSupersededLeaseForSameDUID(t *testing.T) {
	eth3Net := model.Network{
		ID:               "lan",
		Name:             "LAN",
		Interface:        "eth3",
		Enabled:          true,
		IPv4CIDR:         "192.168.0.0/24",
		IPv4Gateway:      "192.168.0.1",
		IPv6Mode:         "static",
		IPv6Prefix:       "2001:db8:77::/64",
		DHCPv6Enabled:    true,
		DHCPv6PoolStart:  "::1000",
		DHCPv6PoolEnd:    "::10ff",
		LeaseDurationSec: 3600,
	}

	ctx, reg, stores, evBus, srv := newDHCP6TestEnv(t, []model.Network{eth3Net})
	srv.SetActivePrefix("lan", "eth3", netip.MustParsePrefix("2001:db8:77::/64"))

	mac, _ := net.ParseMAC("02:66:77:88:99:aa")

	// 1. Acquire initial dynamic lease 2001:db8:77::1000.
	sol1, _ := dhcpv6.NewSolicit(mac)
	adv1 := srv.HandlePacket(ctx, "eth3", "fe80::1", sol1)
	adv1Inner, _ := adv1.GetInnerMessage()
	req1, _ := dhcpv6.NewRequestFromAdvertise(adv1Inner)
	rep1 := srv.HandlePacket(ctx, "eth3", "fe80::1", req1)
	rep1Inner, _ := rep1.GetInnerMessage()
	oldIP := rep1Inner.Options.OneIANA().Options.Addresses()[0].IPv6Addr.String()
	if oldIP != "2001:db8:77::1000" {
		t.Fatalf("expected initial lease 2001:db8:77::1000, got %s", oldIP)
	}

	// 2. Add static IPv6 IID reservation ::200 for this device -> next commit supersedes oldIP.
	st, _ := reg.State()
	st.Devices = []model.Device{
		{
			ID:           "dev-v6-moved",
			Hostname:     "v6moved",
			MACs:         []string{mac.String()},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv6InterfaceID: "::200"}},
		},
	}
	if _, _, _, err := reg.Apply(ctx, st, "test", "add static v6 reservation"); err != nil {
		t.Fatal(err)
	}

	relCh, unsub := evBus.Subscribe(bus.EventLeaseReleased)
	defer unsub()

	sol2, _ := dhcpv6.NewSolicit(mac)
	adv2 := srv.HandlePacket(ctx, "eth3", "fe80::1", sol2)
	adv2Inner, _ := adv2.GetInnerMessage()
	req2, _ := dhcpv6.NewRequestFromAdvertise(adv2Inner)
	rep2 := srv.HandlePacket(ctx, "eth3", "fe80::1", req2)
	rep2Inner, _ := rep2.GetInnerMessage()
	newIP := rep2Inner.Options.OneIANA().Options.Addresses()[0].IPv6Addr.String()
	if newIP != "2001:db8:77::200" {
		t.Fatalf("expected new lease 2001:db8:77::200, got %s", newIP)
	}

	select {
	case ev := <-relCh:
		l, ok := ev.Payload.(model.Lease)
		if !ok || l.IP != oldIP || l.State != "released" {
			t.Fatalf("unexpected EventLeaseReleased payload: %+v", ev.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventLeaseReleased for superseded IPv6 lease")
	}

	srv.mu.Lock()
	_, oldInMem := srv.leases[oldIP]
	_, newInMem := srv.leases[newIP]
	srv.mu.Unlock()
	if oldInMem || !newInMem {
		t.Fatalf("in-memory leases mismatch: oldInMem=%v newInMem=%v", oldInMem, newInMem)
	}

	active, err := stores.Telemetry.ListLeases(ctx, 6, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].IP != newIP {
		t.Fatalf("expected only %s active in telemetry.db, got %+v", newIP, active)
	}
}
