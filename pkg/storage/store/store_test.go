package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

func openTestStores(t *testing.T) (*Stores, string, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.db")
	telPath := filepath.Join(dir, "telemetry.db")
	st, err := OpenPaths(context.Background(), cfgPath, telPath)
	if err != nil {
		t.Fatalf("OpenPaths: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st, cfgPath, telPath
}

func listTables(t *testing.T, db *sql.DB) map[string]bool {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatalf("query sqlite_master: %v", err)
	}
	defer rows.Close()
	tables := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		tables[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	return tables
}

func TestOpenPathsMigrationsAndIdempotency(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.db")
	telPath := filepath.Join(dir, "telemetry.db")

	st, err := OpenPaths(ctx, cfgPath, telPath)
	if err != nil {
		t.Fatalf("first OpenPaths: %v", err)
	}

	cfgTables := listTables(t, st.Config.db)
	for _, want := range []string{
		"desired_state",
		"config_revisions",
		"users",
		"sessions",
		"api_tokens",
		"audit_log",
		"proposals",
		"data_flags",
		"goose_db_version",
	} {
		if !cfgTables[want] {
			t.Errorf("config.db missing table %q", want)
		}
	}

	telTables := listTables(t, st.Telemetry.db)
	for _, want := range []string{
		"leases",
		"discovered_devices",
		"dns_queries",
		"metrics_10s",
		"metrics_1m",
		"metrics_1h",
		"alerts",
		"goose_db_version",
	} {
		if !telTables[want] {
			t.Errorf("telemetry.db missing table %q", want)
		}
	}

	// Write data before reopening to verify idempotent reopen preserves state.
	if err := st.Config.AppendAudit(ctx, "tester", "test.action", "target", "persisted"); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	reopened, err := OpenPaths(ctx, cfgPath, telPath)
	if err != nil {
		t.Fatalf("reopen OpenPaths: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("reopened Close: %v", err)
		}
	}()

	entries, err := reopened.Config.ListAudit(ctx, 10)
	if err != nil {
		t.Fatalf("ListAudit after reopen: %v", err)
	}
	if len(entries) != 1 || entries[0].Detail != "persisted" {
		t.Fatalf("expected persisted audit entry after reopen, got %+v", entries)
	}
}

func TestOpenPathsConcurrentNoRace(t *testing.T) {
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		dir := t.TempDir()
		wg.Add(1)
		go func(idx int, d string) {
			defer wg.Done()
			st, err := OpenPaths(ctx, filepath.Join(d, "config.db"), filepath.Join(d, "telemetry.db"))
			if err != nil {
				errs <- err
				return
			}
			if _, _, err := st.Config.LoadDesiredState(ctx); err != nil {
				_ = st.Close()
				errs <- err
				return
			}
			if err := st.Close(); err != nil {
				errs <- err
			}
		}(i, dir)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent OpenPaths failed: %v", err)
	}
}

func TestQueryDNSLogFilters(t *testing.T) {
	ctx := context.Background()
	st, _, _ := openTestStores(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	seed := []model.DNSQueryEntry{
		{Timestamp: base.Add(1 * time.Second), ClientIP: "10.0.0.10", DeviceID: "dev-1", Domain: "ads.example.com", QType: "A", Protocol: "udp", Action: "blocked", RCode: "NXDOMAIN", DurationMs: 1.2},
		{Timestamp: base.Add(2 * time.Second), ClientIP: "10.0.0.10", DeviceID: "dev-1", Domain: "api.example.com", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR", DurationMs: 2.3},
		{Timestamp: base.Add(3 * time.Second), ClientIP: "10.0.0.20", DeviceID: "dev-2", Domain: "ads.tracker.net", QType: "AAAA", Protocol: "doh", Action: "blocked", RCode: "NXDOMAIN", DurationMs: 3.1},
		{Timestamp: base.Add(4 * time.Second), ClientIP: "10.0.0.10", DeviceID: "dev-1", Domain: "sub.ads.example.org", QType: "A", Protocol: "udp", Action: "blocked", RCode: "NXDOMAIN", DurationMs: 0.9},
		{Timestamp: base.Add(5 * time.Second), ClientIP: "10.0.0.10", DeviceID: "dev-1", Domain: "ads.second.example.com", QType: "A", Protocol: "udp", Action: "blocked", RCode: "NXDOMAIN", DurationMs: 1.5},
	}
	if err := st.Telemetry.InsertDNSQueries(ctx, seed); err != nil {
		t.Fatalf("InsertDNSQueries: %v", err)
	}

	all, err := st.Telemetry.QueryDNSLog(ctx, DNSQueryFilter{})
	if err != nil {
		t.Fatalf("QueryDNSLog all: %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("expected 5 rows, got %d", len(all))
	}
	if all[0].Domain != "ads.second.example.com" || all[4].Domain != "ads.example.com" {
		t.Fatalf("unexpected DESC ordering: first=%q last=%q", all[0].Domain, all[4].Domain)
	}

	// Combined filter: client_ip + device_id + domain substring + action.
	filtered, err := st.Telemetry.QueryDNSLog(ctx, DNSQueryFilter{
		ClientIP: "10.0.0.10",
		DeviceID: "dev-1",
		Domain:   "ads.",
		Action:   "blocked",
	})
	if err != nil {
		t.Fatalf("QueryDNSLog combined: %v", err)
	}
	if len(filtered) != 3 {
		t.Fatalf("expected 3 filtered rows, got %d", len(filtered))
	}

	// Limit and offset over the same combined filter.
	paged, err := st.Telemetry.QueryDNSLog(ctx, DNSQueryFilter{
		ClientIP: "10.0.0.10",
		DeviceID: "dev-1",
		Domain:   "ads.",
		Action:   "blocked",
		Limit:    1,
		Offset:   1,
	})
	if err != nil {
		t.Fatalf("QueryDNSLog paged: %v", err)
	}
	if len(paged) != 1 || paged[0].Domain != "sub.ads.example.org" {
		t.Fatalf("expected single offset row sub.ads.example.org, got %+v", paged)
	}
}

func TestListProposalsFilters(t *testing.T) {
	ctx := context.Background()
	st, _, _ := openTestStores(t)
	base := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)

	seed := []model.Proposal{
		{ID: "p1", Kind: "device_upsert", TargetKey: "dev:1", Payload: json.RawMessage(`{}`), ProposedBy: "agent", Status: "pending", CreatedAt: base.Add(1 * time.Minute), UpdatedAt: base.Add(1 * time.Minute)},
		{ID: "p2", Kind: "dns_record", TargetKey: "dns:1", Payload: json.RawMessage(`{}`), ProposedBy: "agent", Status: "validated", CreatedAt: base.Add(2 * time.Minute), UpdatedAt: base.Add(2 * time.Minute)},
		{ID: "p3", Kind: "device_upsert", TargetKey: "dev:2", Payload: json.RawMessage(`{}`), ProposedBy: "agent", Status: "conflicted", CreatedAt: base.Add(3 * time.Minute), UpdatedAt: base.Add(3 * time.Minute)},
		{ID: "p4", Kind: "device_upsert", TargetKey: "dev:3", Payload: json.RawMessage(`{}`), ProposedBy: "agent", Status: "applied", CreatedAt: base.Add(4 * time.Minute), UpdatedAt: base.Add(4 * time.Minute)},
		{ID: "p5", Kind: "dns_record", TargetKey: "dns:2", Payload: json.RawMessage(`{}`), ProposedBy: "agent", Status: "rejected", CreatedAt: base.Add(5 * time.Minute), UpdatedAt: base.Add(5 * time.Minute)},
	}
	for _, p := range seed {
		if err := st.Config.CreateProposal(ctx, p); err != nil {
			t.Fatalf("CreateProposal %s: %v", p.ID, err)
		}
	}

	// Empty status returns all in DESC order, respecting limit.
	all, err := st.Config.ListProposals(ctx, "", "", 2)
	if err != nil {
		t.Fatalf("ListProposals all: %v", err)
	}
	if len(all) != 2 || all[0].ID != "p5" || all[1].ID != "p4" {
		t.Fatalf("expected [p5 p4], got %+v", all)
	}

	// Active status returns non-terminal in ASC order.
	active, err := st.Config.ListProposals(ctx, "active", "", 10)
	if err != nil {
		t.Fatalf("ListProposals active: %v", err)
	}
	if len(active) != 3 || active[0].ID != "p1" || active[1].ID != "p2" || active[2].ID != "p3" {
		t.Fatalf("expected active [p1 p2 p3], got %+v", active)
	}

	// Combined active + kind + limit.
	activeDev, err := st.Config.ListProposals(ctx, "active", "device_upsert", 1)
	if err != nil {
		t.Fatalf("ListProposals active+kind: %v", err)
	}
	if len(activeDev) != 1 || activeDev[0].ID != "p1" {
		t.Fatalf("expected [p1], got %+v", activeDev)
	}

	// Specific terminal status + kind.
	applied, err := st.Config.ListProposals(ctx, "applied", "device_upsert", 10)
	if err != nil {
		t.Fatalf("ListProposals applied+kind: %v", err)
	}
	if len(applied) != 1 || applied[0].ID != "p4" {
		t.Fatalf("expected [p4], got %+v", applied)
	}
}

func TestListDataFlagsFilters(t *testing.T) {
	ctx := context.Background()
	st, _, _ := openTestStores(t)
	base := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)

	seed := []model.DataFlag{
		{ID: "f1", TargetKind: "device", TargetID: "dev-1", Reason: "stale", ReportedBy: "u1", Status: "open", CreatedAt: base.Add(1 * time.Minute), UpdatedAt: base.Add(1 * time.Minute)},
		{ID: "f2", TargetKind: "device", TargetID: "dev-1", Reason: "outdated", ReportedBy: "u1", Status: "in_review", CreatedAt: base.Add(2 * time.Minute), UpdatedAt: base.Add(2 * time.Minute)},
		{ID: "f3", TargetKind: "device", TargetID: "dev-2", Reason: "stale", ReportedBy: "u1", Status: "open", CreatedAt: base.Add(3 * time.Minute), UpdatedAt: base.Add(3 * time.Minute)},
		{ID: "f4", TargetKind: "network", TargetID: "net-1", Reason: "duplicate", ReportedBy: "u1", Status: "resolved", CreatedAt: base.Add(4 * time.Minute), UpdatedAt: base.Add(4 * time.Minute)},
	}
	for _, f := range seed {
		if err := st.Config.CreateDataFlag(ctx, f); err != nil {
			t.Fatalf("CreateDataFlag %s: %v", f.ID, err)
		}
	}

	all, err := st.Config.ListDataFlags(ctx, "", "", "", 10)
	if err != nil {
		t.Fatalf("ListDataFlags all: %v", err)
	}
	if len(all) != 4 || all[0].ID != "f4" {
		t.Fatalf("expected 4 flags DESC starting with f4, got %+v", all)
	}

	active, err := st.Config.ListDataFlags(ctx, "active", "device", "dev-1", 10)
	if err != nil {
		t.Fatalf("ListDataFlags active+target: %v", err)
	}
	if len(active) != 2 || active[0].ID != "f2" || active[1].ID != "f1" {
		t.Fatalf("expected [f2 f1], got %+v", active)
	}

	limited, err := st.Config.ListDataFlags(ctx, "open", "device", "", 1)
	if err != nil {
		t.Fatalf("ListDataFlags open+kind+limit: %v", err)
	}
	if len(limited) != 1 || limited[0].ID != "f3" {
		t.Fatalf("expected [f3], got %+v", limited)
	}
}

func TestListLeasesFilters(t *testing.T) {
	ctx := context.Background()
	st, _, _ := openTestStores(t)
	now := time.Now().UTC()

	seed := []model.Lease{
		{ID: "l1", Family: 4, NetworkID: "lan", IP: "10.0.0.2", MAC: "aa:bb:cc:dd:ee:01", AcquiredAt: now, ExpiresAt: now.Add(time.Hour), State: "active"},
		{ID: "l2", Family: 4, NetworkID: "lan", IP: "10.0.0.3", MAC: "aa:bb:cc:dd:ee:02", AcquiredAt: now, ExpiresAt: now.Add(time.Hour), State: "expired"},
		{ID: "l3", Family: 6, NetworkID: "lan", IP: "fd00::2", MAC: "aa:bb:cc:dd:ee:03", AcquiredAt: now, ExpiresAt: now.Add(time.Hour), State: "active"},
		{ID: "l4", Family: 6, NetworkID: "guest", IP: "fd00:1::2", MAC: "aa:bb:cc:dd:ee:04", AcquiredAt: now, ExpiresAt: now.Add(time.Hour), State: "released"},
	}
	for _, l := range seed {
		if err := st.Telemetry.UpsertLease(ctx, l); err != nil {
			t.Fatalf("UpsertLease %s: %v", l.ID, err)
		}
	}

	all, err := st.Telemetry.ListLeases(ctx, 0, false)
	if err != nil {
		t.Fatalf("ListLeases all: %v", err)
	}
	if len(all) != 4 || all[0].NetworkID != "guest" {
		t.Fatalf("expected 4 leases ordered by network_id, ip; got %+v", all)
	}

	v4Active, err := st.Telemetry.ListLeases(ctx, 4, true)
	if err != nil {
		t.Fatalf("ListLeases v4 active: %v", err)
	}
	if len(v4Active) != 1 || v4Active[0].ID != "l1" {
		t.Fatalf("expected [l1], got %+v", v4Active)
	}

	v6All, err := st.Telemetry.ListLeases(ctx, 6, false)
	if err != nil {
		t.Fatalf("ListLeases v6 all: %v", err)
	}
	if len(v6All) != 2 {
		t.Fatalf("expected 2 IPv6 leases, got %d", len(v6All))
	}

	activeOnly, err := st.Telemetry.ListLeases(ctx, 0, true)
	if err != nil {
		t.Fatalf("ListLeases active only: %v", err)
	}
	if len(activeOnly) != 2 {
		t.Fatalf("expected 2 active leases, got %d", len(activeOnly))
	}
}

func TestListAlertsAndQueryMetricsFilters(t *testing.T) {
	ctx := context.Background()
	st, _, _ := openTestStores(t)
	base := time.Date(2026, 4, 1, 9, 0, 0, 0, time.UTC)

	for _, a := range []model.AlertRecord{
		{ID: "a1", Rule: "dhcp_pool", Severity: "warning", Title: "t1", Message: "m1", CreatedAt: base.Add(1 * time.Minute)},
		{ID: "a2", Rule: "dhcp_pool", Severity: "critical", Title: "t2", Message: "m2", CreatedAt: base.Add(2 * time.Minute)},
		{ID: "a3", Rule: "dns_up", Severity: "info", Title: "t3", Message: "m3", CreatedAt: base.Add(3 * time.Minute)},
	} {
		if err := st.Telemetry.InsertAlert(ctx, a); err != nil {
			t.Fatalf("InsertAlert %s: %v", a.ID, err)
		}
	}
	if err := st.Telemetry.AcknowledgeAlert(ctx, "a2"); err != nil {
		t.Fatalf("AcknowledgeAlert: %v", err)
	}

	allAlerts, err := st.Telemetry.ListAlerts(ctx, 2, false)
	if err != nil {
		t.Fatalf("ListAlerts all: %v", err)
	}
	if len(allAlerts) != 2 || allAlerts[0].ID != "a3" || allAlerts[1].ID != "a2" {
		t.Fatalf("expected [a3 a2], got %+v", allAlerts)
	}

	unacked, err := st.Telemetry.ListAlerts(ctx, 10, true)
	if err != nil {
		t.Fatalf("ListAlerts unacked: %v", err)
	}
	if len(unacked) != 2 || unacked[0].ID != "a3" || unacked[1].ID != "a1" {
		t.Fatalf("expected unacked [a3 a1], got %+v", unacked)
	}

	pts := []model.MetricPoint{
		{Timestamp: base, Series: "dns.qps", Label: "eth0", Value: 10},
		{Timestamp: base.Add(10 * time.Second), Series: "dns.qps", Label: "eth1", Value: 20},
		{Timestamp: base.Add(20 * time.Second), Series: "dns.qps", Label: "eth0", Value: 30},
	}
	if err := st.Telemetry.InsertMetrics(ctx, "10s", pts); err != nil {
		t.Fatalf("InsertMetrics: %v", err)
	}

	allPts, err := st.Telemetry.QueryMetrics(ctx, "10s", "dns.qps", "", base, base.Add(30*time.Second))
	if err != nil {
		t.Fatalf("QueryMetrics all: %v", err)
	}
	if len(allPts) != 3 {
		t.Fatalf("expected 3 metric points, got %d", len(allPts))
	}

	eth0Pts, err := st.Telemetry.QueryMetrics(ctx, "10s", "dns.qps", "eth0", base, base.Add(30*time.Second))
	if err != nil {
		t.Fatalf("QueryMetrics eth0: %v", err)
	}
	if len(eth0Pts) != 2 || eth0Pts[0].Value != 10 || eth0Pts[1].Value != 30 {
		t.Fatalf("expected 2 eth0 points [10, 30], got %+v", eth0Pts)
	}
}
