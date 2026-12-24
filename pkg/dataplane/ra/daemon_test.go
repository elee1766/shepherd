package ra

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type fakeRAConn struct {
	sentCh chan *ndp.RouterAdvertisement
	closed chan struct{}
	once   sync.Once
}

func newFakeRAConn() *fakeRAConn {
	return &fakeRAConn{
		sentCh: make(chan *ndp.RouterAdvertisement, 16),
		closed: make(chan struct{}),
	}
}

func (f *fakeRAConn) WriteTo(m ndp.Message, _ *ipv6.ControlMessage, _ netip.Addr) error {
	if raMsg, ok := m.(*ndp.RouterAdvertisement); ok {
		select {
		case f.sentCh <- raMsg:
		default:
		}
	}
	return nil
}

func (f *fakeRAConn) ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error) {
	<-f.closed
	return nil, nil, netip.Addr{}, net.ErrClosed
}

func (f *fakeRAConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func extractMTU(ra *ndp.RouterAdvertisement) uint32 {
	for _, o := range ra.Options {
		if mtu, ok := o.(*ndp.MTU); ok {
			return mtu.MTU
		}
	}
	return 0
}

func extractPrefixInfo(ra *ndp.RouterAdvertisement) *ndp.PrefixInformation {
	for _, o := range ra.Options {
		if pi, ok := o.(*ndp.PrefixInformation); ok && pi.PreferredLifetime > 0 {
			return pi
		}
	}
	return nil
}

func TestRADynamicConfigAppliedReconciliation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = stores.Close() })

	evBus := bus.New(256)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	st := model.DefaultDesiredState()
	st.DNS.Upstreams = nil
	st.DNS.FallbackUpstreams = nil
	st.Networks = []model.Network{
		{
			ID:                "lan",
			Name:              "LAN",
			Interface:         "eth3",
			Enabled:           true,
			IPv4CIDR:          "192.168.0.0/24",
			IPv4Gateway:       "192.168.0.1",
			IPv6Mode:          "static",
			IPv6Prefix:        "2001:db8:1::/64",
			RAEnabled:         true,
			RAManagedFlag:     true,
			RAOtherConfigFlag: true,
			RAAutonomousFlag:  true,
			RAMTU:             1500,
			RAMaxIntervalSec:  60,
			RAAdvertiseDNS:    true,
		},
	}
	if _, _, _, err := reg.Apply(ctx, st, "test", "seed"); err != nil {
		t.Fatalf("apply seed: %v", err)
	}

	d := NewDaemon(reg, evBus, nil)
	var (
		mu    sync.Mutex
		conns = make(map[string]*fakeRAConn)
	)
	boundCh := make(chan string, 8)
	d.listenFn = func(iface string) (raConn, net.HardwareAddr, error) {
		fc := newFakeRAConn()
		mu.Lock()
		conns[iface] = fc
		mu.Unlock()
		boundCh <- iface
		return fc, net.HardwareAddr{0x02, 0x73, 0x68, 0x65, 0x70, 0x01}, nil
	}

	d.Start(ctx)
	t.Cleanup(d.Stop)

	select {
	case iface := <-boundCh:
		if iface != "eth3" {
			t.Fatalf("expected initial RA on eth3, got %s", iface)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for eth3 RA worker")
	}

	mu.Lock()
	eth3Conn := conns["eth3"]
	mu.Unlock()

	select {
	case msg := <-eth3Conn.sentCh:
		if !msg.ManagedConfiguration || !msg.OtherConfiguration || extractMTU(msg) != 1500 {
			t.Fatalf("unexpected initial RA: M=%v O=%v MTU=%d", msg.ManagedConfiguration, msg.OtherConfiguration, extractMTU(msg))
		}
		if pi := extractPrefixInfo(msg); pi == nil || !pi.AutonomousAddressConfiguration {
			t.Fatalf("expected initial RA A=true, got %+v", pi)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial RA packet")
	}

	// 1. Update M/O/A flags, MTU, and interval via EventConfigApplied -> immediate updated RA
	st1, _ := reg.State()
	st1.Networks[0].RAManagedFlag = false
	st1.Networks[0].RAAutonomousFlag = false
	st1.Networks[0].RAMTU = 1480
	st1.Networks[0].RAMaxIntervalSec = 5
	if _, _, _, err := reg.Apply(ctx, st1, "test", "update eth3 ra flags"); err != nil {
		t.Fatalf("apply update flags: %v", err)
	}

	select {
	case msg := <-eth3Conn.sentCh:
		if msg.ManagedConfiguration || !msg.OtherConfiguration || extractMTU(msg) != 1480 {
			t.Fatalf("expected updated RA M=false O=true MTU=1480, got M=%v O=%v MTU=%d",
				msg.ManagedConfiguration, msg.OtherConfiguration, extractMTU(msg))
		}
		if pi := extractPrefixInfo(msg); pi == nil || pi.AutonomousAddressConfiguration {
			t.Fatalf("expected updated RA A=false, got %+v", pi)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reloaded RA packet after flag/MTU change")
	}

	// 2. Add a second RA-enabled network (br-pan) -> starts new worker immediately
	st2, _ := reg.State()
	st2.Networks = append(st2.Networks, model.Network{
		ID:                "pan",
		Name:              "PAN",
		Interface:         "br-pan",
		Enabled:           true,
		IPv4CIDR:          "192.168.128.0/24",
		IPv4Gateway:       "192.168.128.1",
		IPv6Mode:          "static",
		IPv6Prefix:        "2001:db8:2::/64",
		RAEnabled:         true,
		RAManagedFlag:     false,
		RAOtherConfigFlag: true,
		RAAutonomousFlag:  true,
		RAMTU:             1500,
		RAMaxIntervalSec:  60,
	})
	if _, _, _, err := reg.Apply(ctx, st2, "test", "add br-pan ra"); err != nil {
		t.Fatalf("apply add br-pan: %v", err)
	}

	select {
	case iface := <-boundCh:
		if iface != "br-pan" {
			t.Fatalf("expected dynamic RA start on br-pan, got %s", iface)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for br-pan RA worker")
	}

	mu.Lock()
	panConn := conns["br-pan"]
	mu.Unlock()
	select {
	case msg := <-panConn.sentCh:
		if pi := extractPrefixInfo(msg); pi == nil || pi.Prefix.String() != "2001:db8:2::" {
			t.Fatalf("expected br-pan RA prefix 2001:db8:2::, got %+v", pi)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for br-pan initial RA")
	}

	// 3. Disable RA on eth3 -> stops eth3 worker goroutine and closes its conn cleanly
	st3, _ := reg.State()
	st3.Networks[0].RAEnabled = false
	if _, _, _, err := reg.Apply(ctx, st3, "test", "disable eth3 ra"); err != nil {
		t.Fatalf("apply disable eth3: %v", err)
	}

	select {
	case <-eth3Conn.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected eth3 RA connection to close cleanly when RA disabled")
	}
}

type fakeMulticastNDPConn struct {
	joined  []netip.Addr
	joinErr error
	closed  bool
}

func (f *fakeMulticastNDPConn) JoinGroup(group netip.Addr) error {
	f.joined = append(f.joined, group)
	return f.joinErr
}

func (f *fakeMulticastNDPConn) Close() error {
	f.closed = true
	return nil
}

func TestJoinAllRoutersGroup(t *testing.T) {
	okConn := &fakeMulticastNDPConn{}
	if err := joinAllRoutersGroup(okConn); err != nil {
		t.Fatalf("joinAllRoutersGroup unexpected error: %v", err)
	}
	if len(okConn.joined) != 1 || okConn.joined[0] != netip.IPv6LinkLocalAllRouters() {
		t.Fatalf("joined groups = %v, want [%s]", okConn.joined, netip.IPv6LinkLocalAllRouters())
	}
	if okConn.closed {
		t.Fatal("expected connection to remain open on JoinGroup success")
	}

	wantErr := errors.New("multicast join failed")
	failConn := &fakeMulticastNDPConn{joinErr: wantErr}
	if err := joinAllRoutersGroup(failConn); !errors.Is(err, wantErr) {
		t.Fatalf("joinAllRoutersGroup err = %v, want %v", err, wantErr)
	}
	if !failConn.closed {
		t.Fatal("expected connection to be closed when JoinGroup fails")
	}
}
