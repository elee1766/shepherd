package alerts_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/control/alerts"
	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp6"
	"github.com/elee1766/shepherd/pkg/dataplane/discovery"
	"github.com/elee1766/shepherd/pkg/dataplane/dns"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/monitor"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type memorySink struct {
	mu      sync.Mutex
	records []model.AlertRecord
}

func (s *memorySink) Notify(ctx context.Context, alert model.AlertRecord) error {
	s.mu.Lock()
	s.records = append(s.records, alert)
	s.mu.Unlock()
	return nil
}

func (s *memorySink) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func setupAlertsEnv(t *testing.T) (*store.Stores, *registry.Manager, *bus.Bus) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	evBus := bus.New(128)
	reg, err := registry.NewManager(ctx, st, evBus)
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}

	_, err = reg.Mutate(ctx, "test", "seed watched and unwatched devices", func(ds *model.DesiredState) error {
		ds.Alerts = model.AlertsConfig{
			Enabled:               true,
			NotifyUnknownDevice:   true,
			NotifyWatchedOffline:  true,
			NotifyDNSUpstreamDown: true,
			NotifyWANDown:         true,
			NotifyWANIPChange:     true,
			NotifyPrefixChange:    true,
			DHCPPoolWarnPct:       80,
			WANLatencyWarnMs:      150,
			CooldownSec:           300,
			DBQuotaWarnMB:         100,
		}
		ds.Devices = []model.Device{
			{
				ID:           "dev-nas",
				Hostname:     "nas",
				DisplayName:  "Home NAS",
				MACs:         []string{"aa:bb:cc:00:00:01"},
				WatchOffline: true,
			},
			{
				ID:           "dev-laptop",
				Hostname:     "laptop",
				MACs:         []string{"aa:bb:cc:00:00:02"},
				WatchOffline: false,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed state: %v", err)
	}
	return st, reg, evBus
}

func TestAlertRulesLifecycleAndAutoResolve(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupAlertsEnv(t)

	clk := &testClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	sink := &memorySink{}

	var poolPct float64 = 85.0
	var dbSizeBytes int64 = 120 * 1024 * 1024

	eng := alerts.NewEngine(alerts.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		Sinks:    []alerts.Sink{sink},
		Now:      clk.Now,
		DHCPPoolsFunc: func() []alerts.DHCPPoolUsage {
			return []alerts.DHCPPoolUsage{
				{NetworkID: "lan", NetworkName: "Main LAN", PoolName: "dynamic", Total: 100, Used: 85, Percent: poolPct},
			}
		},
		DBSizeFunc: func() int64 { return dbSizeBytes },
	})

	trigCh, unsubTrig := evBus.Subscribe(bus.EventAlertTriggered)
	defer unsubTrig()
	resCh, unsubRes := evBus.Subscribe(bus.EventAlertResolved)
	defer unsubRes()

	// 1. Unknown device discovered
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDeviceDiscovered,
		Payload: model.DiscoveredDevice{
			MAC:              "de:ad:be:ef:00:01",
			LastIPv4:         "192.168.1.99",
			ObservedHostname: "mystery-box",
			Vendor:           "Acme Corp",
		},
	})

	// 2. Watched device goes offline (should fire) + unwatched device goes offline (should NOT fire)
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDevicePresenceChanged,
		Payload: discovery.PresenceInfo{
			MAC:      "aa:bb:cc:00:00:01",
			DeviceID: "dev-nas",
			Online:   false,
		},
	})
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDevicePresenceChanged,
		Payload: discovery.PresenceInfo{
			MAC:      "aa:bb:cc:00:00:02",
			DeviceID: "dev-laptop",
			Online:   false,
		},
	})

	// 3. DNS upstream down
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDNSUpstreamHealth,
		Payload: dns.UpstreamHealth{
			Address:   "https://1.1.1.1/dns-query",
			Protocol:  "doh",
			Healthy:   false,
			LastError: "i/o timeout",
		},
	})

	// 4. WAN down
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{
			Up:        false,
			Interface: "eth1",
			LastError: "dial timeout",
		},
	})

	// 5. WAN recovers with high latency AND IP change -> resolves wan_down, fires wan_high_latency + wan_ip_changed
	clk.Advance(10 * time.Second)
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{
			Up:        true,
			Interface: "eth1",
			LatencyMs: 210.5,
			PrevIPv4:  "203.0.113.1",
			IPv4:      "198.51.100.9",
			IPChanged: true,
		},
	})

	// 6. IPv6 prefix changed
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventPrefixChanged,
		Payload: dhcp6.PrefixEvent{
			NetworkID: "lan",
			Interface: "br0",
			OldPrefix: netip.MustParsePrefix("2001:db8:1::/64"),
			NewPrefix: netip.MustParsePrefix("2001:db8:2::/64"),
		},
	})

	// 7. Blocklist refresh failed
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDNSBlocklistReloaded,
		Payload: map[string]any{
			"total_rules": 1000,
			"errors":      []string{"oisd: 503 service unavailable"},
		},
	})

	// 8 & 9. Periodic checks: dhcp_pool_high (85% >= 80%) and db_quota_warning (120MB >= 100MB)
	eng.CheckPeriodic(ctx)

	// Expect 10 triggered alerts total:
	// unknown_device, watched_device_offline, dns_upstream_down, wan_down,
	// wan_high_latency, wan_ip_changed, prefix_changed, blocklist_refresh_failed,
	// dhcp_pool_high, db_quota_warning.
	persisted, err := st.Telemetry.ListAlerts(ctx, 100, false)
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	if len(persisted) != 10 {
		t.Fatalf("persisted alerts = %d, want 10", len(persisted))
	}
	if sink.Count() != 10 {
		t.Errorf("sink received %d alerts, want 10", sink.Count())
	}

	// Verify auto-resolution of watched_device_offline, dns_upstream_down, wan_high_latency,
	// blocklist_refresh_failed, dhcp_pool_high, db_quota_warning.
	clk.Advance(20 * time.Second)
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDevicePresenceChanged,
		Payload: discovery.PresenceInfo{
			MAC:      "aa:bb:cc:00:00:01",
			DeviceID: "dev-nas",
			Online:   true,
		},
	})
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDNSUpstreamHealth,
		Payload: dns.UpstreamHealth{
			Address:  "https://1.1.1.1/dns-query",
			Protocol: "doh",
			Healthy:  true,
		},
	})
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{
			Up:        true,
			Interface: "eth1",
			LatencyMs: 18.0,
		},
	})
	eng.HandleEvent(ctx, bus.Event{
		Type: bus.EventDNSBlocklistReloaded,
		Payload: map[string]any{
			"total_rules": 1200,
			"errors":      []string{},
		},
	})
	poolPct = 40.0
	dbSizeBytes = 50 * 1024 * 1024
	eng.CheckPeriodic(ctx)

	// Re-read alerts from telemetry.db and verify resolved_at is populated for all 7 auto-resolvable rules
	persisted, err = st.Telemetry.ListAlerts(ctx, 100, false)
	if err != nil {
		t.Fatalf("ListAlerts after resolve: %v", err)
	}
	byRule := make(map[string]model.AlertRecord)
	for _, a := range persisted {
		byRule[a.Rule] = a
	}

	mustBeResolved := []string{
		alerts.RuleWatchedDeviceOffline,
		alerts.RuleDNSUpstreamDown,
		alerts.RuleWANDown,
		alerts.RuleWANHighLatency,
		alerts.RuleBlocklistRefreshFailed,
		alerts.RuleDHCPPoolHigh,
		alerts.RuleDBQuotaWarning,
	}
	for _, rule := range mustBeResolved {
		rec, ok := byRule[rule]
		if !ok {
			t.Errorf("missing alert for rule %q", rule)
			continue
		}
		if rec.ResolvedAt == nil {
			t.Errorf("alert %q was not auto-resolved in telemetry.db", rule)
		}
	}

	// Verify bus events: 10 triggered + 7 resolved
	drainCount := func(ch <-chan bus.Event, expected int, name string) {
		got := 0
		for {
			select {
			case <-ch:
				got++
			default:
				if got != expected {
					t.Errorf("%s bus events = %d, want %d", name, got, expected)
				}
				return
			}
		}
	}
	drainCount(trigCh, 10, "EventAlertTriggered")
	drainCount(resCh, 7, "EventAlertResolved")
}

func TestAlertCooldownDeduplication(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupAlertsEnv(t)

	clk := &testClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	eng := alerts.NewEngine(alerts.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		Now:      clk.Now,
	})

	// Fire unknown_device for MAC A at t=0
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventDeviceDiscovered,
		Payload: model.DiscoveredDevice{MAC: "11:22:33:44:55:aa", LastIPv4: "192.168.1.201"},
	})
	// Repeat MAC A at t=60s (within 300s cooldown) -> suppressed
	clk.Advance(60 * time.Second)
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventDeviceDiscovered,
		Payload: model.DiscoveredDevice{MAC: "11:22:33:44:55:aa", LastIPv4: "192.168.1.201"},
	})
	// Different entity MAC B at t=60s -> fires independently!
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventDeviceDiscovered,
		Payload: model.DiscoveredDevice{MAC: "11:22:33:44:55:bb", LastIPv4: "192.168.1.202"},
	})

	list, err := st.Telemetry.ListAlerts(ctx, 50, false)
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("alerts during cooldown = %d, want 2", len(list))
	}

	// Advance past 300s cooldown (total elapsed 310s) -> MAC A fires again
	clk.Advance(250 * time.Second)
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventDeviceDiscovered,
		Payload: model.DiscoveredDevice{MAC: "11:22:33:44:55:aa", LastIPv4: "192.168.1.201"},
	})

	list, err = st.Telemetry.ListAlerts(ctx, 50, false)
	if err != nil {
		t.Fatalf("ListAlerts after cooldown: %v", err)
	}
	if len(list) != 3 {
		t.Fatalf("alerts after cooldown = %d, want 3", len(list))
	}
}

func TestAlertDisabledConfig(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupAlertsEnv(t)

	_, err := reg.Mutate(ctx, "test", "disable alerts", func(ds *model.DesiredState) error {
		ds.Alerts.Enabled = false
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := alerts.NewEngine(alerts.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
	})
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventDeviceDiscovered,
		Payload: model.DiscoveredDevice{MAC: "aa:aa:aa:aa:aa:aa"},
	})
	list, err := st.Telemetry.ListAlerts(ctx, 20, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("expected 0 alerts when disabled, got %d", len(list))
	}
}

func TestAlertEngineLiveBusAndRestartResolution(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, reg, evBus := setupAlertsEnv(t)

	eng1 := alerts.NewEngine(alerts.Options{
		Registry:      reg,
		Stores:        st,
		Bus:           evBus,
		CheckInterval: time.Hour,
	})

	trigCh, unsubTrig := evBus.Subscribe(bus.EventAlertTriggered)
	defer unsubTrig()

	eng1.Start(ctx)
	evBus.Publish(bus.Event{
		Type: bus.EventDNSUpstreamHealth,
		Payload: dns.UpstreamHealth{
			Address:  "https://dns10.quad9.net/dns-query",
			Protocol: "doh",
			Healthy:  false,
		},
	})

	select {
	case ev := <-trigCh:
		rec := ev.Payload.(model.AlertRecord)
		if rec.Rule != alerts.RuleDNSUpstreamDown {
			t.Fatalf("triggered rule = %q, want %q", rec.Rule, alerts.RuleDNSUpstreamDown)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async EventAlertTriggered")
	}
	eng1.Stop()

	// Start a fresh Engine instance against the same telemetry.db (simulating daemon restart)
	// and verify it seeds unresolved alerts from DB and auto-resolves when upstream recovers.
	resCh, unsubRes := evBus.Subscribe(bus.EventAlertResolved)
	defer unsubRes()

	eng2 := alerts.NewEngine(alerts.Options{
		Registry:      reg,
		Stores:        st,
		Bus:           evBus,
		CheckInterval: time.Hour,
	})
	eng2.Start(ctx)
	defer eng2.Stop()

	evBus.Publish(bus.Event{
		Type: bus.EventDNSUpstreamHealth,
		Payload: dns.UpstreamHealth{
			Address:  "https://dns10.quad9.net/dns-query",
			Protocol: "doh",
			Healthy:  true,
		},
	})

	select {
	case ev := <-resCh:
		rec := ev.Payload.(model.AlertRecord)
		if rec.Rule != alerts.RuleDNSUpstreamDown || rec.ResolvedAt == nil {
			t.Fatalf("resolved payload unexpected: %+v", rec)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async EventAlertResolved after restart")
	}

	list, err := st.Telemetry.ListAlerts(ctx, 20, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ResolvedAt == nil {
		t.Fatalf("expected 1 resolved alert in DB, got %+v", list)
	}
}

func TestStatefulAlertNoDuplicateDuringPersistentOutageAndFlapCooldown(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupAlertsEnv(t)

	clk := &testClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	sink := &memorySink{}

	var poolPct float64 = 90.0
	var dbSizeBytes int64 = 150 * 1024 * 1024

	eng := alerts.NewEngine(alerts.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		Sinks:    []alerts.Sink{sink},
		Now:      clk.Now,
		DHCPPoolsFunc: func() []alerts.DHCPPoolUsage {
			return []alerts.DHCPPoolUsage{
				{NetworkID: "lan", NetworkName: "Main LAN", PoolName: "dynamic", Total: 100, Used: 90, Percent: poolPct},
			}
		},
		DBSizeFunc: func() int64 { return dbSizeBytes },
	})

	fireAll := func() {
		eng.HandleEvent(ctx, bus.Event{
			Type:    bus.EventWANHealth,
			Payload: monitor.WANHealthSnapshot{Up: false, Interface: "eth1", LastError: "timeout"},
		})
		eng.HandleEvent(ctx, bus.Event{
			Type:    bus.EventDNSUpstreamHealth,
			Payload: dns.UpstreamHealth{Address: "https://1.1.1.1/dns-query", Protocol: "doh", Healthy: false},
		})
		eng.CheckPeriodic(ctx)
	}

	// t=0: initial outage triggers 4 alerts (wan_down, dns_upstream_down, dhcp_pool_high, db_quota_warning).
	fireAll()

	// Advance past CooldownSec (300s) twice while outages persist -> must NOT insert duplicate rows.
	clk.Advance(350 * time.Second)
	fireAll()
	clk.Advance(350 * time.Second)
	fireAll()

	// Also verify wan_high_latency does not duplicate across cooldown windows while persisting.
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{Up: true, Interface: "eth1", LatencyMs: 250.0},
	})
	clk.Advance(350 * time.Second)
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{Up: true, Interface: "eth1", LatencyMs: 260.0},
	})

	list, err := st.Telemetry.ListAlerts(ctx, 100, false)
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	if len(list) != 5 {
		t.Fatalf("persisted alerts during persistent outages = %d, want 5 (no duplicates): %+v", len(list), list)
	}
	if sink.Count() != 5 {
		t.Fatalf("sink notifications = %d, want 5", sink.Count())
	}

	// Resolve wan_high_latency, then flap back into high latency within CooldownSec (60s < 300s) -> suppressed!
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{Up: true, Interface: "eth1", LatencyMs: 12.0},
	})
	clk.Advance(60 * time.Second)
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{Up: true, Interface: "eth1", LatencyMs: 240.0},
	})
	list, err = st.Telemetry.ListAlerts(ctx, 100, false)
	if err != nil {
		t.Fatalf("ListAlerts during flap cooldown: %v", err)
	}
	if len(list) != 5 {
		t.Fatalf("expected flap within CooldownSec to be suppressed, got %d alerts", len(list))
	}

	// Advance past CooldownSec (another 250s -> 310s since resolution) -> new outage fires a fresh alert!
	clk.Advance(250 * time.Second)
	eng.HandleEvent(ctx, bus.Event{
		Type:    bus.EventWANHealth,
		Payload: monitor.WANHealthSnapshot{Up: true, Interface: "eth1", LatencyMs: 240.0},
	})
	list, err = st.Telemetry.ListAlerts(ctx, 100, false)
	if err != nil {
		t.Fatalf("ListAlerts after flap cooldown: %v", err)
	}
	if len(list) != 6 {
		t.Fatalf("expected fresh alert after CooldownSec elapsed, got %d alerts", len(list))
	}
}
