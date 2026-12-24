package discovery

import (
	"context"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

func TestDiscoveryCapsObservedSLAACIPv6ToFourMostRecent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = stores.Close() })

	evBus := bus.New(64)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	st := model.DefaultDesiredState()
	st.DNS.Upstreams = nil
	st.DNS.FallbackUpstreams = nil
	st.Devices = []model.Device{
		{
			ID:       "dev-phone",
			Hostname: "phone",
			MACs:     []string{"aa:bb:cc:11:22:33"},
		},
	}
	if _, _, _, err := reg.Apply(ctx, st, "test", "seed"); err != nil {
		t.Fatalf("apply state: %v", err)
	}

	svc := NewService(reg, stores, evBus, nil)

	var (
		mu          sync.Mutex
		lastNotifID string
		lastNotif   []string
	)
	svc.SetIPv6Observer(func(_ context.Context, deviceID string, addrs []string) {
		mu.Lock()
		lastNotifID = deviceID
		lastNotif = append([]string(nil), addrs...)
		mu.Unlock()
	})

	// Link-local address should be ignored for SLAAC AAAA tracking
	svc.Observe(ctx, "aa:bb:cc:11:22:33", "fe80::1234", "phone", "", "lan", "eth3")

	// Observe 6 distinct global unicast SLAAC privacy addresses
	addrs := []string{
		"2600:1702:a90:a27f::1",
		"2600:1702:a90:a27f::2",
		"2600:1702:a90:a27f::3",
		"2600:1702:a90:a27f::4",
		"2600:1702:a90:a27f::5",
		"2600:1702:a90:a27f::6",
	}
	for _, ip := range addrs {
		svc.Observe(ctx, "aa:bb:cc:11:22:33", ip, "phone", "", "lan", "eth3")
	}

	wantFirst := []string{
		"2600:1702:a90:a27f::6",
		"2600:1702:a90:a27f::5",
		"2600:1702:a90:a27f::4",
		"2600:1702:a90:a27f::3",
	}

	snap := svc.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 presence entry, got %d", len(snap))
	}
	if !reflect.DeepEqual(snap[0].IPv6Addrs, wantFirst) {
		t.Fatalf("PresenceInfo.IPv6Addrs = %v, want %v", snap[0].IPv6Addrs, wantFirst)
	}

	mu.Lock()
	gotID := lastNotifID
	gotNotif := append([]string(nil), lastNotif...)
	mu.Unlock()
	if gotID != "dev-phone" || !reflect.DeepEqual(gotNotif, wantFirst) {
		t.Fatalf("observer callback got (%q, %v), want (%q, %v)", gotID, gotNotif, "dev-phone", wantFirst)
	}

	// Re-observing ::3 refreshes its recency, so adding ::7 evicts ::4 (now oldest) rather than ::3
	svc.Observe(ctx, "aa:bb:cc:11:22:33", "2600:1702:a90:a27f::3", "phone", "", "lan", "eth3")
	svc.Observe(ctx, "aa:bb:cc:11:22:33", "2600:1702:a90:a27f::7", "phone", "", "lan", "eth3")

	wantAfterLRU := []string{
		"2600:1702:a90:a27f::7",
		"2600:1702:a90:a27f::3",
		"2600:1702:a90:a27f::6",
		"2600:1702:a90:a27f::5",
	}
	snap = svc.Snapshot()
	if !reflect.DeepEqual(snap[0].IPv6Addrs, wantAfterLRU) {
		t.Fatalf("after LRU refresh PresenceInfo.IPv6Addrs = %v, want %v", snap[0].IPv6Addrs, wantAfterLRU)
	}
}
