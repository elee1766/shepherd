package dhcp4_test

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/mdlayher/ndp"
	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp4"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp6"
	"github.com/elee1766/shepherd/pkg/dataplane/discovery"
	sdns "github.com/elee1766/shepherd/pkg/dataplane/dns"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/dataplane/ra"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

func setupM3Stack(t *testing.T) (context.Context, *registry.Manager, *store.Stores, *bus.Bus, *discovery.Service, *dhcp4.Server, *dhcp6.Server, *ra.Daemon, *sdns.Server, string) {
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
	st.Networks = []model.Network{
		{
			ID:                  "lan",
			Name:                "LAN",
			Interface:           "eth3",
			Enabled:             true,
			IPv4CIDR:            "192.168.0.0/17",
			IPv4Gateway:         "192.168.0.1",
			DHCPv4Enabled:       true,
			LeaseDurationSec:    3600,
			Authoritative:       true,
			DHCPv4DNSServers:    []string{"192.168.0.1"},
			DHCPv4Pools: []model.IPv4Pool{
				{Name: "known-pool", Start: "192.168.2.1", End: "192.168.2.50", ClientClass: "known"},
				{Name: "unknown-pool", Start: "192.168.64.1", End: "192.168.64.50", ClientClass: "unknown"},
			},
			IPv6Mode:          "pd-auto",
			DHCPv6Enabled:     true,
			DHCPv6PoolStart:   "::1000",
			DHCPv6PoolEnd:     "::10ff",
			RAEnabled:         true,
			RAManagedFlag:     true,
			RAOtherConfigFlag: true,
			RAAutonomousFlag:  true,
			RAMTU:             1500,
			RAMaxIntervalSec:  15,
			RAAdvertiseDNS:    true,
		},
	}
	st.Devices = []model.Device{
		{
			ID:       "dev-dog",
			Hostname: "dog",
			MACs:     []string{"98:b7:85:21:e1:b3"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.67", IPv6InterfaceID: "::67"},
			},
			Groups: []string{"trusted"},
		},
		{
			ID:       "dev-laptop",
			Hostname: "laptop",
			MACs:     []string{"aa:bb:cc:00:00:01"},
			Groups:   []string{"trusted"},
		},
	}
	st.DNS.Upstreams = nil
	st.DNS.FallbackUpstreams = nil

	if _, _, _, err := reg.Apply(ctx, st, "test", "seed"); err != nil {
		t.Fatalf("apply state: %v", err)
	}

	disc := discovery.NewService(reg, stores, evBus, nil)
	d4 := dhcp4.NewServer(reg, stores, evBus, disc, nil)
	d6 := dhcp6.NewServer(reg, stores, evBus, disc, nil)
	rad := ra.NewDaemon(reg, evBus, nil)

	dnsSrv, err := sdns.NewServer(ctx, dir, reg, stores, evBus, nil)
	if err != nil {
		t.Fatalf("new dns: %v", err)
	}
	disc.SetIPv6Observer(dnsSrv.UpdateObservedIPv6)

	// Wire prefix changes into DNS and RA just like production cmd/shepherd
	pfxCh, unsubPfx := evBus.Subscribe(bus.EventPrefixChanged)
	go func() {
		for ev := range pfxCh {
			if pe, ok := ev.Payload.(dhcp6.PrefixEvent); ok {
				rad.UpdatePrefix(pe.NetworkID, pe.NewPrefix)
				dnsSrv.UpdateNetworkPrefix(context.Background(), pe.NetworkID, pe.NewPrefix)
			}
		}
	}()

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dns udp: %v", err)
	}
	if err := dnsSrv.StartWithListeners(ctx, sdns.Listeners{UDP: []net.PacketConn{udpPC}}); err != nil {
		t.Fatalf("start dns: %v", err)
	}

	t.Cleanup(func() {
		unsubPfx()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = dnsSrv.Stop(shutCtx)
		_ = stores.Close()
	})

	return ctx, reg, stores, evBus, disc, d4, d6, rad, dnsSrv, udpPC.LocalAddr().String()
}

func TestDHCPv4DORAPoolsNAKsAndInstantDNSSync(t *testing.T) {
	ctx, _, stores, _, _, d4, _, _, _, dnsAddr := setupM3Stack(t)

	// 1. Static reservation client (dog) gets exact 192.168.0.67
	dogMAC, _ := net.ParseMAC("98:b7:85:21:e1:b3")
	discDog, _ := dhcpv4.NewDiscovery(dogMAC)
	offerDog := d4.HandlePacket(ctx, "eth3", discDog)
	if offerDog == nil || offerDog.MessageType() != dhcpv4.MessageTypeOffer || offerDog.YourIPAddr.String() != "192.168.0.67" {
		t.Fatalf("expected dog offer 192.168.0.67, got %+v", offerDog)
	}
	reqDog, _ := dhcpv4.NewRequestFromOffer(offerDog)
	ackDog := d4.HandlePacket(ctx, "eth3", reqDog)
	if ackDog == nil || ackDog.MessageType() != dhcpv4.MessageTypeAck || ackDog.YourIPAddr.String() != "192.168.0.67" {
		t.Fatalf("expected dog ack 192.168.0.67, got %+v", ackDog)
	}

	// 2. Known client without static IP (laptop) gets assigned from known-pool (192.168.2.x)
	laptopMAC, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	discLap, _ := dhcpv4.NewDiscovery(laptopMAC)
	offerLap := d4.HandlePacket(ctx, "eth3", discLap)
	if offerLap == nil || offerLap.YourIPAddr.String() != "192.168.2.1" {
		t.Fatalf("expected known laptop offer 192.168.2.1, got %+v", offerLap)
	}
	reqLap, _ := dhcpv4.NewRequestFromOffer(offerLap)
	ackLap := d4.HandlePacket(ctx, "eth3", reqLap)
	if ackLap == nil || ackLap.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("expected laptop ACK, got %+v", ackLap)
	}

	// 3. Unknown client gets assigned from unknown-pool (192.168.64.x), recorded in discovered_devices with OUI vendor
	guestMAC, _ := net.ParseMAC("00:13:49:11:22:33") // Zyxel OUI
	discGuest, _ := dhcpv4.NewDiscovery(guestMAC, dhcpv4.WithOption(dhcpv4.OptHostName("guestphone")))
	offerGuest := d4.HandlePacket(ctx, "eth3", discGuest)
	if offerGuest == nil || offerGuest.YourIPAddr.String() != "192.168.64.1" {
		t.Fatalf("expected unknown guest offer 192.168.64.1, got %+v", offerGuest)
	}
	reqGuest, _ := dhcpv4.NewRequestFromOffer(offerGuest, dhcpv4.WithOption(dhcpv4.OptHostName("guestphone")))
	ackGuest := d4.HandlePacket(ctx, "eth3", reqGuest)
	if ackGuest == nil || ackGuest.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("expected guest ACK, got %+v", ackGuest)
	}

	// Verify discovery stored OUI vendor
	discRec, err := stores.Telemetry.GetDiscovered(ctx, "00:13:49:11:22:33")
	if err != nil || discRec.Vendor != "Zyxel Communications" {
		t.Fatalf("expected Zyxel OUI for discovered guest, got %+v err=%v", discRec, err)
	}

	// 4. Authoritative NAK when a client requests a wrong-subnet IP
	badReq, _ := dhcpv4.New(
		dhcpv4.WithHwAddr(guestMAC),
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("10.0.0.55"))),
	)
	nakResp := d4.HandlePacket(ctx, "eth3", badReq)
	if nakResp == nil || nakResp.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("expected authoritative DHCPNAK for wrong subnet, got %+v", nakResp)
	}

	// 5. Instant lease -> DNS sync: laptop.a and guestphone.a MUST resolve immediately over UDP DNS!
	udpClient := &mdns.Client{Net: "udp", Timeout: 1 * time.Second}
	waitResolve := func(name, wantIP string) {
		t.Helper()
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			m := new(mdns.Msg)
			m.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
			resp, _, err := udpClient.Exchange(m, dnsAddr)
			if err == nil && len(resp.Answer) > 0 {
				if a, ok := resp.Answer[0].(*mdns.A); ok && a.A.String() == wantIP {
					return
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("DNS did not resolve %s -> %s after DHCP lease", name, wantIP)
	}
	waitResolve("laptop.a", "192.168.2.1")
	waitResolve("guestphone.a", "192.168.64.1")

	// 6. Pool utilization reflects exact counts
	pools := d4.PoolUtilization()
	if len(pools) != 2 || pools[0].Used != 1 || pools[1].Used != 1 {
		t.Fatalf("unexpected pool utilization: %+v", pools)
	}

	// 7. Revoking guestphone lease removes it from active leases
	if err := d4.RevokeLease(ctx, "192.168.64.1"); err != nil {
		t.Fatalf("revoke lease: %v", err)
	}
	activeLeases, _ := stores.Telemetry.ListLeases(ctx, 4, true)
	if len(activeLeases) != 2 {
		t.Fatalf("expected 2 active leases after revoke, got %d", len(activeLeases))
	}
}

func TestDHCPv6SARRPrefixRotationAndRADeprecation(t *testing.T) {
	ctx, reg, _, _, _, _, d6, rad, _, dnsAddr := setupM3Stack(t)

	// Set initial ISP delegated /64 prefix
	pfx1 := netip.MustParsePrefix("2600:1702:a90:a27f::/64")
	d6.SetActivePrefix("lan", "eth3", pfx1)

	// 1. Known device (dog, MAC in DUID-LL) receives static reservation ::67 under pfx1
	dogMAC, _ := net.ParseMAC("98:b7:85:21:e1:b3")
	solDog, err := dhcpv6.NewSolicit(dogMAC)
	if err != nil {
		t.Fatalf("new solicit: %v", err)
	}
	advDog := d6.HandlePacket(ctx, "eth3", "fe80::1", solDog)
	if advDog == nil || advDog.Type() != dhcpv6.MessageTypeAdvertise {
		t.Fatalf("expected DHCPv6 ADVERTISE, got %+v", advDog)
	}
	advInner, _ := advDog.GetInnerMessage()
	iaAddrs := advInner.Options.OneIANA().Options.Addresses()
	if len(iaAddrs) != 1 || iaAddrs[0].IPv6Addr.String() != "2600:1702:a90:a27f::67" {
		t.Fatalf("expected dog IPv6 2600:1702:a90:a27f::67, got %+v", iaAddrs)
	}

	reqDog, err := dhcpv6.NewRequestFromAdvertise(advInner)
	if err != nil {
		t.Fatalf("new request from advertise: %v", err)
	}
	repDog := d6.HandlePacket(ctx, "eth3", "fe80::1", reqDog)
	if repDog == nil || repDog.Type() != dhcpv6.MessageTypeReply {
		t.Fatalf("expected DHCPv6 REPLY, got %+v", repDog)
	}

	// 2. Unknown client gets dynamic address >= ::1000 (never :: or ::1)
	unkMAC, _ := net.ParseMAC("de:ad:be:ef:00:01")
	solUnk, _ := dhcpv6.NewSolicit(unkMAC)
	advUnk := d6.HandlePacket(ctx, "eth3", "fe80::2", solUnk)
	advUnkMsg, _ := advUnk.GetInnerMessage()
	gotUnkIP := advUnkMsg.Options.OneIANA().Options.Addresses()[0].IPv6Addr.String()
	if gotUnkIP != "2600:1702:a90:a27f::1000" {
		t.Fatalf("expected dynamic DHCPv6 2600:1702:a90:a27f::1000, got %s", gotUnkIP)
	}

	// 3. Stateless Information-Request returns RDNSS
	infoReq, _ := dhcpv6.NewMessage()
	infoReq.MessageType = dhcpv6.MessageTypeInformationRequest
	infoRep := d6.HandlePacket(ctx, "eth3", "fe80::3", infoReq)
	infoInner, _ := infoRep.GetInnerMessage()
	if dnsServers := infoInner.Options.DNS(); len(dnsServers) != 1 || dnsServers[0].String() != "2600:1702:a90:a27f::1" {
		t.Fatalf("expected stateless RDNSS 2600:1702:a90:a27f::1, got %+v", dnsServers)
	}

	// 4. ISP rotates PD prefix -> RA deprecates old prefix (PreferredLifetime=0) & advertises new prefix,
	// and DNS dog.a AAAA automatically updates to new prefix!
	pfx2 := netip.MustParsePrefix("2600:1702:a90:b100::/64")
	d6.SetActivePrefix("lan", "eth3", pfx2)

	// Wait briefly for event bus propagation
	time.Sleep(80 * time.Millisecond)

	st, _ := reg.State()
	raMsg := rad.BuildAdvertisement(st, st.Networks[0], net.HardwareAddr{0x00, 0xce, 0x39, 0xd1, 0x86, 0xa2})
	if !raMsg.ManagedConfiguration || !raMsg.OtherConfiguration {
		t.Fatalf("expected RA M=1 and O=1, got M=%v O=%v", raMsg.ManagedConfiguration, raMsg.OtherConfiguration)
	}
	var sawNew, sawDeprecated, sawRDNSS bool
	for _, opt := range raMsg.Options {
		switch o := opt.(type) {
		case *ndp.PrefixInformation:
			if o.Prefix == pfx2.Addr() && o.PreferredLifetime > 0 {
				sawNew = true
			}
			if o.Prefix == pfx1.Addr() && o.PreferredLifetime == 0 {
				sawDeprecated = true
			}
		case *ndp.RecursiveDNSServer:
			if len(o.Servers) == 1 && o.Servers[0].String() == "2600:1702:a90:b100::1" {
				sawRDNSS = true
			}
		}
	}
	if !sawNew || !sawDeprecated || !sawRDNSS {
		t.Fatalf("RA missing expected options after PD shift: sawNew=%v sawDeprecated=%v sawRDNSS=%v", sawNew, sawDeprecated, sawRDNSS)
	}

	// Verify DNS AAAA updated to new prefix automatically
	udpClient := &mdns.Client{Net: "udp", Timeout: 1 * time.Second}
	q6 := new(mdns.Msg)
	q6.SetQuestion("dog.a.", mdns.TypeAAAA)
	resp6, _, err := udpClient.Exchange(q6, dnsAddr)
	if err != nil || len(resp6.Answer) == 0 {
		t.Fatalf("dog.a AAAA failed after prefix shift: err=%v", err)
	}
	foundNew := false
	for _, rr := range resp6.Answer {
		if aaaa, ok := rr.(*mdns.AAAA); ok && aaaa.AAAA.String() == "2600:1702:a90:b100::67" {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("expected dog.a AAAA to contain 2600:1702:a90:b100::67, got %+v", resp6.Answer)
	}
}
