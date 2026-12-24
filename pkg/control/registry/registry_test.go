package registry_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

func openTestManager(t *testing.T) (*registry.Manager, *store.Stores, *bus.Bus) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = stores.Close() })
	evBus := bus.New(64)
	mgr, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	return mgr, stores, evBus
}

func validJellyLikeState() *model.DesiredState {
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
			LeaseDurationSec:    240000,
			MaxLeaseDurationSec: 7200000,
			Authoritative:       true,
			DHCPv4Pools: []model.IPv4Pool{
				{Name: "known", Start: "192.168.2.1", End: "192.168.63.255", ClientClass: "known"},
				{Name: "unknown", Start: "192.168.64.0", End: "192.168.127.255", ClientClass: "unknown"},
			},
			IPv6Mode:          "pd-auto",
			DHCPv6Enabled:     true,
			DHCPv6PoolStart:   "::1000",
			DHCPv6PoolEnd:     "::ffff",
			RAEnabled:         true,
			RAManagedFlag:     true,
			RAOtherConfigFlag: true,
			RAAutonomousFlag:  true,
			RAMTU:             1500,
			RAMaxIntervalSec:  15,
			RAAdvertiseDNS:    true,
		},
		{
			ID:            "pan",
			Name:          "Bluetooth PAN",
			Interface:     "br-pan",
			Enabled:       true,
			IPv4CIDR:      "192.168.128.0/24",
			IPv4Gateway:   "192.168.128.1",
			DHCPv4Enabled: true,
			DHCPv4Pools: []model.IPv4Pool{
				{Name: "pan-pool", Start: "192.168.128.100", End: "192.168.128.199", ClientClass: "any"},
			},
			IPv6Mode: "disabled",
		},
	}
	st.Devices = []model.Device{
		{
			ID:       "dev-dog",
			Hostname: "dog",
			MACs:     []string{"98:B7:85:21:E1:B3"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.67", IPv6InterfaceID: "::67"},
			},
			Groups: []string{"trusted"},
		},
		{
			ID:       "dev-carthing",
			Hostname: "carthing",
			MACs:     []string{"30:e3:d6:01:2d:d6"},
			Reservations: []model.Reservation{
				{NetworkID: "pan", IPv4: "192.168.128.10"},
			},
			Groups: []string{"iot"},
		},
	}
	return st
}

func TestValidationRejectsConflictsAndPreservesState(t *testing.T) {
	mgr, _, _ := openTestManager(t)
	ctx := context.Background()

	base := validJellyLikeState()
	if _, _, changed, err := mgr.Apply(ctx, base, "tester", "seed"); err != nil || !changed {
		t.Fatalf("seed apply failed: changed=%v err=%v", changed, err)
	}

	cases := []struct {
		name   string
		mutate func(*model.DesiredState)
	}{
		{
			name: "overlapping subnets",
			mutate: func(s *model.DesiredState) {
				s.Networks[1].IPv4CIDR = "192.168.64.0/24"
				s.Networks[1].IPv4Gateway = "192.168.64.1"
			},
		},
		{
			name: "overlapping dhcp4 pools",
			mutate: func(s *model.DesiredState) {
				s.Networks[0].DHCPv4Pools[1].Start = "192.168.60.1"
			},
		},
		{
			name: "reserved low ipv6 pool start ::1",
			mutate: func(s *model.DesiredState) {
				s.Networks[0].DHCPv6PoolStart = "::1"
			},
		},
		{
			name: "duplicate MAC across devices",
			mutate: func(s *model.DesiredState) {
				s.Devices[1].MACs = []string{"98:b7:85:21:e1:b3"}
			},
		},
		{
			name: "reservation outside subnet",
			mutate: func(s *model.DesiredState) {
				s.Devices[0].Reservations[0].IPv4 = "10.0.0.5"
			},
		},
		{
			name: "unknown group reference",
			mutate: func(s *model.DesiredState) {
				s.Devices[0].Groups = []string{"nonexistent"}
			},
		},
		{
			name: "cyclic topology parent",
			mutate: func(s *model.DesiredState) {
				s.Topology.InfraNodes = []model.InfraNode{
					{ID: "sw1", Name: "Switch", Kind: "switch", ParentNodeID: "ap1"},
					{ID: "ap1", Name: "AP", Kind: "ap", ParentNodeID: "sw1"},
				}
			},
		},
		{
			name: "legacy auto tls mode rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.TLS.Mode = "auto"
			},
		},
		{
			name: "file tls mode without cert and key rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.TLS.Mode = "file"
				s.DNS.TLS.CertFile = ""
				s.DNS.TLS.KeyFile = ""
			},
		},
	}

	_, revBefore := mgr.State()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad, _ := mgr.State()
			tc.mutate(bad)
			if _, _, _, err := mgr.Apply(ctx, bad, "tester", "bad"); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
			_, revAfter := mgr.State()
			if revAfter != revBefore {
				t.Fatalf("failed apply mutated revision: %d -> %d", revBefore, revAfter)
			}
		})
	}
}

func TestDeclarativeIdempotencyRollbackAndSnapshotIsolation(t *testing.T) {
	mgr, _, evBus := openTestManager(t)
	ctx := context.Background()

	evCh, unsub := evBus.Subscribe(bus.EventDeviceUpserted, bus.EventConfigRolledBack)
	defer unsub()

	st1 := validJellyLikeState()
	rev1, diff1, changed1, err := mgr.Apply(ctx, st1, "alice", "initial network")
	if err != nil || !changed1 || !diff1.Changed {
		t.Fatalf("first apply failed: changed=%v err=%v", changed1, err)
	}

	// Re-applying identical state must be a no-op with zero new revisions.
	_, diff2, changed2, err := mgr.Apply(ctx, st1, "alice", "noop")
	if err != nil || changed2 || diff2.Changed {
		t.Fatalf("expected idempotent no-op, got changed=%v diff=%+v err=%v", changed2, diff2, err)
	}

	// Verify MAC normalization happened and snapshot clones are isolated under concurrency.
	snapA, _ := mgr.State()
	if snapA.Devices[0].MACs[0] != "98:b7:85:21:e1:b3" {
		t.Fatalf("expected lowercase MAC, got %q", snapA.Devices[0].MACs[0])
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, _ := mgr.State()
			s.Devices[0].Hostname = "mutated-by-caller"
			s.Devices[0].MACs[0] = "00:00:00:00:00:00"
		}()
	}
	wg.Wait()
	snapB, _ := mgr.State()
	if snapB.Devices[0].Hostname != "dog" || snapB.Devices[0].MACs[0] != "98:b7:85:21:e1:b3" {
		t.Fatalf("caller mutation leaked into manager state: %+v", snapB.Devices[0])
	}

	// Update device and then rollback to rev1.
	st2 := snapB.Clone()
	st2.Devices = append(st2.Devices, model.Device{
		ID:       "dev-camel",
		Hostname: "camel",
		MACs:     []string{"e4:54:e8:b3:f9:cf"},
		Reservations: []model.Reservation{
			{NetworkID: "lan", IPv4: "192.168.0.86"},
		},
	})
	if _, _, changed, err := mgr.Apply(ctx, st2, "bob", "add camel"); err != nil || !changed {
		t.Fatalf("second apply failed: %v", err)
	}

	rbRev, rbDiff, err := mgr.Rollback(ctx, rev1.ID, "alice")
	if err != nil || !rbDiff.Changed || rbRev.ID <= rev1.ID {
		t.Fatalf("rollback failed: rev=%+v diff=%+v err=%v", rbRev, rbDiff, err)
	}
	afterRB, _ := mgr.State()
	if len(afterRB.Devices) != 2 {
		t.Fatalf("expected 2 devices after rollback, got %d", len(afterRB.Devices))
	}

	// Verify rollback event emitted.
	sawRollback := false
	deadline := time.After(200 * time.Millisecond)
	for !sawRollback {
		select {
		case ev := <-evCh:
			if ev.Type == bus.EventConfigRolledBack {
				sawRollback = true
			}
		case <-deadline:
			t.Fatal("did not observe EventConfigRolledBack")
		}
	}
}

func TestEphemeralDNSPauseTTLAndHandoff(t *testing.T) {
	mgr, _, _ := openTestManager(t)
	eph := mgr.Ephemeral()

	eph.SetDNSPause("device:dev-dog", 80*time.Millisecond, "testing", "alice")
	if !eph.IsBlockingPaused("dev-dog", []string{"trusted"}) {
		t.Fatal("expected dev-dog blocking to be paused")
	}
	if eph.IsBlockingPaused("dev-other", []string{"trusted"}) {
		t.Fatal("unrelated device should not be paused")
	}

	exported := eph.ExportPauses()
	eph2 := registry.NewEphemeralStore(nil)
	eph2.ImportPauses(exported)
	if !eph2.IsBlockingPaused("dev-dog", nil) {
		t.Fatal("imported pause should remain active after handoff")
	}

	time.Sleep(110 * time.Millisecond)
	if eph.IsBlockingPaused("dev-dog", nil) {
		t.Fatal("pause should have expired after TTL")
	}
}

func TestDiffCustomRecordsAndBlocklistsByIDAndFallback(t *testing.T) {
	base := validJellyLikeState()
	base.DNS.CustomRecords = []model.DNSRecord{
		{ID: "rec-1", Domain: "app.a", Type: "A", Value: "192.168.0.10", TTL: 60, Enabled: true},
		{ID: "rec-2", Domain: "app.a", Type: "A", Value: "192.168.0.11", TTL: 60, Enabled: true},
	}
	base.DNS.Blocklists = []model.Blocklist{
		{ID: "bl-1", Name: "SharedName", URL: "https://example.com/list1.txt", Enabled: true},
		{ID: "bl-2", Name: "SharedName", URL: "https://example.com/list2.txt", Enabled: true},
	}

	// Editing one of two records sharing (Domain, Type) must produce a diff.
	editedRec := base.Clone()
	editedRec.DNS.CustomRecords[1].Value = "192.168.0.12"
	diff := registry.Diff(base, editedRec)
	if !diff.Changed {
		t.Fatalf("expected diff when editing second record sharing domain/type")
	}

	// Deleting one of two records sharing (Domain, Type) must produce a diff.
	deletedRec := base.Clone()
	deletedRec.DNS.CustomRecords = deletedRec.DNS.CustomRecords[:1]
	diff = registry.Diff(base, deletedRec)
	if !diff.Changed {
		t.Fatalf("expected diff when deleting second record sharing domain/type")
	}

	// Editing and deleting one of two blocklists sharing Name must produce a diff.
	editedBL := base.Clone()
	editedBL.DNS.Blocklists[1].Enabled = false
	if d := registry.Diff(base, editedBL); !d.Changed {
		t.Fatalf("expected diff when editing second blocklist sharing Name")
	}
	deletedBL := base.Clone()
	deletedBL.DNS.Blocklists = deletedBL.DNS.Blocklists[:1]
	if d := registry.Diff(base, deletedBL); !d.Changed {
		t.Fatalf("expected diff when deleting second blocklist sharing Name")
	}

	// Composite fallback when IDs are omitted must also detect edits/removals.
	noIDBase := base.Clone()
	noIDBase.DNS.CustomRecords[0].ID, noIDBase.DNS.CustomRecords[1].ID = "", ""
	noIDBase.DNS.Blocklists[0].ID, noIDBase.DNS.Blocklists[1].ID = "", ""
	noIDDrop := noIDBase.Clone()
	noIDDrop.DNS.CustomRecords = noIDDrop.DNS.CustomRecords[:1]
	noIDDrop.DNS.Blocklists = noIDDrop.DNS.Blocklists[:1]
	if d := registry.Diff(noIDBase, noIDDrop); !d.Changed || len(d.Changes) != 2 {
		t.Fatalf("expected composite fallback diff with 2 removals, got %+v", d)
	}
}

func TestValidationDNSIDsDoHPathAndAlertsBounds(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*model.DesiredState)
		wantErr bool
	}{
		{
			name: "valid custom DoH path and boundary alerts",
			mutate: func(s *model.DesiredState) {
				s.DNS.DoHPath = "/custom/dns-query"
				s.DNS.CustomRecords = []model.DNSRecord{
					{ID: "r1", Domain: "app.a", Type: "A", Value: "192.168.0.10", Enabled: true},
					{ID: "r2", Domain: "app.a", Type: "A", Value: "192.168.0.11", Enabled: true},
				}
				s.DNS.Blocklists = []model.Blocklist{
					{ID: "b1", Name: "List", URL: "https://example.com/1", Enabled: true},
					{ID: "b2", Name: "List", URL: "https://example.com/2", Enabled: true},
				}
				s.Alerts.CooldownSec = 0
				s.Alerts.WANLatencyWarnMs = 0
				s.Alerts.DHCPPoolWarnPct = 100
				s.Alerts.DBQuotaWarnMB = 0
			},
			wantErr: false,
		},
		{
			name: "empty custom record ID rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.CustomRecords = []model.DNSRecord{{Domain: "app.a", Type: "A", Value: "192.168.0.10"}}
			},
			wantErr: true,
		},
		{
			name: "duplicate custom record ID rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.CustomRecords = []model.DNSRecord{
					{ID: "dup", Domain: "a.a", Type: "A", Value: "192.168.0.10"},
					{ID: "dup", Domain: "b.a", Type: "A", Value: "192.168.0.11"},
				}
			},
			wantErr: true,
		},
		{
			name: "empty blocklist ID rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{{Name: "ads", URL: "https://example.com/ads"}}
			},
			wantErr: true,
		},
		{
			name: "duplicate blocklist ID rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{
					{ID: "bl", Name: "one", URL: "https://example.com/1"},
					{ID: "bl", Name: "two", URL: "https://example.com/2"},
				}
			},
			wantErr: true,
		},
		{
			name:    "DoH path without leading slash rejected",
			mutate:  func(s *model.DesiredState) { s.DNS.DoHPath = "dns-query" },
			wantErr: true,
		},
		{
			name:    "DoH path root slash rejected",
			mutate:  func(s *model.DesiredState) { s.DNS.DoHPath = "/" },
			wantErr: true,
		},
		{
			name:    "DoH path with whitespace rejected",
			mutate:  func(s *model.DesiredState) { s.DNS.DoHPath = "/dns query" },
			wantErr: true,
		},
		{
			name:    "DoH path with ServeMux wildcard rejected",
			mutate:  func(s *model.DesiredState) { s.DNS.DoHPath = "/dns/{id}" },
			wantErr: true,
		},
		{
			name:    "DoH path colliding with /api/ rejected",
			mutate:  func(s *model.DesiredState) { s.DNS.DoHPath = "/api/dns-query" },
			wantErr: true,
		},
		{
			name:    "DoH path colliding with /metrics rejected",
			mutate:  func(s *model.DesiredState) { s.DNS.DoHPath = "/metrics" },
			wantErr: true,
		},
		{
			name:    "DoH path colliding with /.well-known/ rejected",
			mutate:  func(s *model.DesiredState) { s.DNS.DoHPath = "/.well-known/dns" },
			wantErr: true,
		},
		{
			name:    "negative alerts cooldown rejected",
			mutate:  func(s *model.DesiredState) { s.Alerts.CooldownSec = -1 },
			wantErr: true,
		},
		{
			name:    "negative alerts WAN latency threshold rejected",
			mutate:  func(s *model.DesiredState) { s.Alerts.WANLatencyWarnMs = -10 },
			wantErr: true,
		},
		{
			name:    "alerts DHCP pool warn pct > 100 rejected",
			mutate:  func(s *model.DesiredState) { s.Alerts.DHCPPoolWarnPct = 101 },
			wantErr: true,
		},
		{
			name:    "alerts DHCP pool warn pct < 0 rejected",
			mutate:  func(s *model.DesiredState) { s.Alerts.DHCPPoolWarnPct = -1 },
			wantErr: true,
		},
		{
			name:    "negative alerts DB quota rejected",
			mutate:  func(s *model.DesiredState) { s.Alerts.DBQuotaWarnMB = -5 },
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := validJellyLikeState()
			tc.mutate(st)
			errs := registry.NormalizeAndValidate(st)
			if tc.wantErr && len(errs) == 0 {
				t.Fatalf("expected validation error, got nil")
			}
			if !tc.wantErr && len(errs) > 0 {
				t.Fatalf("unexpected validation errors: %v", errs)
			}
		})
	}
}

func TestValidationReconcileIntervalAndBlocklistURLs(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*model.DesiredState)
		wantErr bool
	}{
		{
			name:    "reconcile interval 0 allowed and defaults",
			mutate:  func(s *model.DesiredState) { s.Reconcile.IntervalSec = 0 },
			wantErr: false,
		},
		{
			name:    "reconcile interval max 86400 allowed",
			mutate:  func(s *model.DesiredState) { s.Reconcile.IntervalSec = 86400 },
			wantErr: false,
		},
		{
			name:    "reconcile interval negative rejected",
			mutate:  func(s *model.DesiredState) { s.Reconcile.IntervalSec = -1 },
			wantErr: true,
		},
		{
			name:    "reconcile interval above 86400 rejected",
			mutate:  func(s *model.DesiredState) { s.Reconcile.IntervalSec = 86401 },
			wantErr: true,
		},
		{
			name:    "reconcile interval duration overflow rejected",
			mutate:  func(s *model.DesiredState) { s.Reconcile.IntervalSec = 1 << 40 },
			wantErr: true,
		},
		{
			name: "blocklist http, https, and file URLs valid",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{
					{ID: "b1", Name: "HTTP", URL: "http://example.com/list.txt", RefreshIntervalHours: 0},
					{ID: "b2", Name: "HTTPS", URL: "https://example.com/list.txt", RefreshIntervalHours: 24},
					{ID: "b3", Name: "Local", URL: "file:///etc/shepherd/list.txt", RefreshIntervalHours: 1},
				}
			},
			wantErr: false,
		},
		{
			name: "blocklist empty URL rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{{ID: "b1", Name: "Empty", URL: ""}}
			},
			wantErr: true,
		},
		{
			name: "blocklist http without host rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{{ID: "b1", Name: "NoHost", URL: "https:///list.txt"}}
			},
			wantErr: true,
		},
		{
			name: "blocklist file without path rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{{ID: "b1", Name: "NoPath", URL: "file://"}}
			},
			wantErr: true,
		},
		{
			name: "blocklist bare filesystem path rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{{ID: "b1", Name: "Bare", URL: "/etc/hosts"}}
			},
			wantErr: true,
		},
		{
			name: "blocklist unsupported scheme rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{{ID: "b1", Name: "FTP", URL: "ftp://example.com/list.txt"}}
			},
			wantErr: true,
		},
		{
			name: "blocklist negative refresh_interval_hours rejected",
			mutate: func(s *model.DesiredState) {
				s.DNS.Blocklists = []model.Blocklist{{ID: "b1", Name: "NegRefresh", URL: "https://example.com/list.txt", RefreshIntervalHours: -1}}
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := validJellyLikeState()
			tc.mutate(st)
			errs := registry.NormalizeAndValidate(st)
			if tc.wantErr && len(errs) == 0 {
				t.Fatalf("expected validation error, got nil")
			}
			if !tc.wantErr && len(errs) > 0 {
				t.Fatalf("unexpected validation errors: %v", errs)
			}
		})
	}
}

func TestLinkCurrentDevicesOnApplyMutateAndRollback(t *testing.T) {
	mgr, stores, _ := openTestManager(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Seed unlinked discovered_devices rows before any devices exist in DesiredState.
	for _, d := range []model.DiscoveredDevice{
		{MAC: "98:b7:85:21:e1:b3", LastIPv4: "192.168.0.67", FirstSeen: now, LastSeen: now, Online: true},
		{MAC: "30:e3:d6:01:2d:d6", LastIPv4: "192.168.128.10", FirstSeen: now, LastSeen: now, Online: true},
		{MAC: "aa:bb:cc:dd:ee:01", LastIPv4: "192.168.0.70", FirstSeen: now, LastSeen: now, Online: true},
		{MAC: "aa:bb:cc:dd:ee:02", LastIPv4: "192.168.0.71", FirstSeen: now, LastSeen: now, Online: true},
	} {
		if err := stores.Telemetry.UpsertDiscovered(ctx, d); err != nil {
			t.Fatalf("UpsertDiscovered(%s): %v", d.MAC, err)
		}
	}

	// 1. Declarative Apply automatically links discovered rows for newly added devices.
	st1 := validJellyLikeState()
	rev1, _, changed, err := mgr.Apply(ctx, st1, "alice", "initial apply")
	if err != nil || !changed {
		t.Fatalf("Apply failed: changed=%v err=%v", changed, err)
	}
	discDog, err := stores.Telemetry.GetDiscovered(ctx, "98:b7:85:21:e1:b3")
	if err != nil || discDog.DeviceID != "dev-dog" {
		t.Fatalf("expected dog MAC linked after Apply, got %+v err=%v", discDog, err)
	}
	discCar, err := stores.Telemetry.GetDiscovered(ctx, "30:e3:d6:01:2d:d6")
	if err != nil || discCar.DeviceID != "dev-carthing" {
		t.Fatalf("expected carthing MAC linked after Apply, got %+v err=%v", discCar, err)
	}

	// 2. Mutate (as used by upsert_device proposals) links newly added device & newly added MAC on updated device.
	if _, err := mgr.Mutate(ctx, "reconciler", "add dev and extra mac", func(st *model.DesiredState) error {
		st.Devices[0].MACs = append(st.Devices[0].MACs, "AA:BB:CC:DD:EE:01")
		st.Devices = append(st.Devices, model.Device{
			ID:       "dev-new",
			Hostname: "newbox",
			MACs:     []string{"AA:BB:CC:DD:EE:02"},
		})
		return nil
	}); err != nil {
		t.Fatalf("Mutate failed: %v", err)
	}
	discExtra, err := stores.Telemetry.GetDiscovered(ctx, "aa:bb:cc:dd:ee:01")
	if err != nil || discExtra.DeviceID != "dev-dog" {
		t.Fatalf("expected updated device extra MAC linked after Mutate, got %+v err=%v", discExtra, err)
	}
	discNew, err := stores.Telemetry.GetDiscovered(ctx, "aa:bb:cc:dd:ee:02")
	if err != nil || discNew.DeviceID != "dev-new" {
		t.Fatalf("expected new device MAC linked after Mutate, got %+v err=%v", discNew, err)
	}

	// 2b. Removing a MAC from an existing device unlinks only the removed MAC.
	if _, err := mgr.Mutate(ctx, "alice", "remove extra mac from dev-dog", func(st *model.DesiredState) error {
		st.Devices[0].MACs = []string{"98:b7:85:21:e1:b3"}
		return nil
	}); err != nil {
		t.Fatalf("Mutate (remove MAC) failed: %v", err)
	}
	discExtra, err = stores.Telemetry.GetDiscovered(ctx, "aa:bb:cc:dd:ee:01")
	if err != nil || discExtra.DeviceID != "" {
		t.Fatalf("expected removed MAC unlinked after Mutate, got %+v err=%v", discExtra, err)
	}
	discDog, err = stores.Telemetry.GetDiscovered(ctx, "98:b7:85:21:e1:b3")
	if err != nil || discDog.DeviceID != "dev-dog" {
		t.Fatalf("expected remaining dog MAC to stay linked, got %+v err=%v", discDog, err)
	}

	// 3. Delete dev-dog -> unlinked; Rollback to rev1 -> automatically re-linked!
	if err := mgr.DeleteDevice(ctx, "dev-dog", "alice"); err != nil {
		t.Fatalf("DeleteDevice failed: %v", err)
	}
	discDog, err = stores.Telemetry.GetDiscovered(ctx, "98:b7:85:21:e1:b3")
	if err != nil || discDog.DeviceID != "" {
		t.Fatalf("expected dog MAC unlinked after DeleteDevice, got %+v err=%v", discDog, err)
	}

	if _, _, err := mgr.Rollback(ctx, rev1.ID, "alice"); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	discDog, err = stores.Telemetry.GetDiscovered(ctx, "98:b7:85:21:e1:b3")
	if err != nil || discDog.DeviceID != "dev-dog" {
		t.Fatalf("expected dog MAC re-linked after Rollback, got %+v err=%v", discDog, err)
	}
	discNew, err = stores.Telemetry.GetDiscovered(ctx, "aa:bb:cc:dd:ee:02")
	if err != nil || discNew.DeviceID != "" {
		t.Fatalf("expected dev-new MAC unlinked after Rollback to rev1, got %+v err=%v", discNew, err)
	}
}
