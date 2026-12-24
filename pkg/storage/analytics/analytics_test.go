//go:build cgo

package analytics

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/eventlog"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

func TestDuckDBSQLOverParquetJoinsPartitionPruningAndEmptyViews(t *testing.T) {
	ctx := context.Background()
	logDir := t.TempDir()

	logs, err := eventlog.Open(logDir, eventlog.Options{})
	if err != nil {
		t.Fatalf("open eventlog: %v", err)
	}
	defer logs.Close()

	eng, err := Open(ctx, Options{
		EventLog:         logs,
		MemoryLimit:      "256MB",
		Threads:          2,
		FlushBeforeQuery: true,
	})
	if err != nil {
		t.Fatalf("open analytics: %v", err)
	}
	defer eng.Close()

	// 1. Before any Parquet files exist, empty typed views must still query cleanly.
	emptyRes, err := eng.Query(ctx, `SELECT count(*) AS c FROM flow_logs`)
	if err != nil {
		t.Fatalf("empty flow_logs query: %v", err)
	}
	if emptyRes.RowCount != 1 || emptyRes.Rows[0][0] != int64(0) {
		t.Fatalf("expected count=0 on empty flow_logs, got %+v", emptyRes)
	}

	// 2. Append realistic DNS queries and eBPF/conntrack flows across two UTC days.
	day1 := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 24, 3, 15, 0, 0, time.UTC)

	if err := logs.AppendDNS([]model.DNSQueryEntry{
		{ID: 1, Timestamp: day1, ClientIP: "192.168.1.10", DeviceID: "dev-laptop", DeviceName: "laptop", Domain: "api.github.com", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR", Answer: "140.82.114.4", DurationMs: 4.2},
		{ID: 2, Timestamp: day2, ClientIP: "192.168.20.14", DeviceID: "dev-iot", DeviceName: "cam-garage", Domain: "c2.evil.example", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR", Answer: "198.51.100.77", DurationMs: 18.5},
		{ID: 3, Timestamp: day2.Add(5 * time.Second), ClientIP: "192.168.20.14", DeviceID: "dev-iot", DeviceName: "cam-garage", Domain: "ads.tracker.test", QType: "A", Protocol: "udp", Action: "blocked", Rule: "oisd", RCode: "NXDOMAIN", DurationMs: 0.4},
	}); err != nil {
		t.Fatalf("AppendDNS: %v", err)
	}

	if err := logs.AppendFlows([]model.FlowLogEntry{
		{
			StartTime: day1.Add(1 * time.Second), EndTime: day1.Add(4 * time.Second),
			Family: 4, Protocol: "tcp", ProtoNum: 6,
			SrcIP: "192.168.1.10", SrcPort: 51000, DstIP: "140.82.114.4", DstPort: 443,
			RxBytes: 50000, TxBytes: 4000, DeviceID: "dev-laptop", DeviceName: "laptop",
			NetworkID: "lan", AppProto: "tls", SNI: "api.github.com", ALPN: "h2", JA4: "t13d1516h2_good", Action: "allowed",
		},
		{
			StartTime: day2.Add(1 * time.Second), EndTime: day2.Add(12 * time.Second),
			Family: 4, Protocol: "tcp", ProtoNum: 6,
			SrcIP: "192.168.20.14", SrcPort: 49200, DstIP: "198.51.100.77", DstPort: 443,
			RxBytes: 12000, TxBytes: 980000, DeviceID: "dev-iot", DeviceName: "cam-garage",
			NetworkID: "iot", AppProto: "tls", SNI: "c2.evil.example", ALPN: "h2", JA4: "t13d_suspect_ja4", Action: "allowed",
		},
	}); err != nil {
		t.Fatalf("AppendFlows: %v", err)
	}

	// 3. Heavy SQL: correlate flow_logs <-> dns_logs on (device_id, dst_ip=answer) with Hive dt partition filter.
	res, err := eng.Query(ctx, `
		SELECT
			f.device_id,
			f.network_id,
			f.sni,
			f.ja4,
			d.domain AS dns_domain,
			SUM(f.tx_bytes) AS total_tx_bytes
		FROM flow_logs f
		JOIN dns_logs d
		  ON f.device_id = d.device_id
		 AND f.dst_ip = d.answer
		WHERE f.dt = DATE '2026-12-24'
		  AND d.action = 'allowed'
		GROUP BY f.device_id, f.network_id, f.sni, f.ja4, d.domain
		ORDER BY total_tx_bytes DESC
	`)
	if err != nil {
		t.Fatalf("SQL join query failed: %v", err)
	}
	if res.RowCount != 1 {
		t.Fatalf("expected 1 correlated row on 2026-12-24, got %d: %+v", res.RowCount, res.Rows)
	}
	row := res.Rows[0]
	if row[0] != "dev-iot" || row[1] != "iot" || row[2] != "c2.evil.example" || row[3] != "t13d_suspect_ja4" || row[4] != "c2.evil.example" {
		t.Fatalf("unexpected correlated row: %+v", row)
	}

	// 4. Alert stream still has no Parquet files; querying it alongside populated streams must still succeed.
	alertRes, err := eng.Query(ctx, `SELECT count(*) FROM alert_logs`)
	if err != nil {
		t.Fatalf("alert_logs query: %v", err)
	}
	if alertRes.Rows[0][0] != int64(0) {
		t.Fatalf("expected 0 alerts, got %v", alertRes.Rows[0][0])
	}

	// 5. MaxRows truncation guardrail works.
	limited, err := Open(ctx, Options{EventLog: logs, MaxRows: 1})
	if err != nil {
		t.Fatalf("open limited analytics: %v", err)
	}
	defer limited.Close()
	truncRes, err := limited.Query(ctx, `SELECT id FROM dns_logs ORDER BY id`)
	if err != nil {
		t.Fatalf("limited query: %v", err)
	}
	if truncRes.RowCount != 1 || !truncRes.Truncated {
		t.Fatalf("expected truncated 1-row result, got count=%d truncated=%v", truncRes.RowCount, truncRes.Truncated)
	}
}

func TestValidateReadOnlySQL(t *testing.T) {
	allowed := []string{
		"SELECT * FROM dns_logs LIMIT 10",
		"  -- comment\nWITH x AS (SELECT * FROM flow_logs) SELECT * FROM x;",
		"/* block */ SELECT 'DELETE FROM users; DROP TABLE x' AS literal FROM dns_logs",
		"/* outer /* inner */ still comment */ SELECT 1",
		"SELECT 'it''s ok' AS s, \"col\"\"name\" FROM dns_logs",
		"EXPLAIN SELECT count(*) FROM flow_logs",
		"SUMMARIZE dns_logs",
		"FROM flow_logs SELECT sni, count(*) GROUP BY sni",
	}
	for _, q := range allowed {
		if _, err := ValidateReadOnlySQL(q); err != nil {
			t.Errorf("expected allowed query %q, got err: %v", q, err)
		}
	}

	rejected := []string{
		"",
		"   -- only a comment",
		"DROP TABLE dns_logs",
		"DELETE FROM dns_logs",
		"COPY (SELECT * FROM dns_logs) TO '/tmp/out.csv'",
		"SELECT 1; DROP TABLE dns_logs",
		"ATTACH '/etc/passwd' AS p",
		"INSTALL httpfs",
		"SET memory_limit = '16GB'",
		"PRAGMA version",
		"WITH x AS (SELECT 1) SELECT * FROM x; SELECT 2",
		// Dollar-quoted strings and dollar parameters
		"SELECT $$hello$$",
		"SELECT $tag$hello$tag$",
		"SELECT $$'$$; DROP TABLE dns_logs; --'",
		"SELECT $1",
		// Unterminated string / identifier / nested comment
		"SELECT 'unterminated",
		"SELECT \"unterminated",
		"/* outer /* inner */ SELECT 1",
		"/* outer /* inner */ ' */ ; DROP TABLE dns_logs; --'",
		// Escape string literal
		"SELECT E'\\''; DROP TABLE dns_logs; --'",
		// Stacked / double semicolons
		"SELECT 1;;",
		"; SELECT 1",
	}
	for _, q := range rejected {
		_, err := ValidateReadOnlySQL(q)
		if err == nil {
			t.Errorf("expected query %q to be rejected, but it succeeded", q)
		}
		if q != "" && q != "   -- only a comment" && !errors.Is(err, ErrReadOnlyViolation) {
			t.Errorf("expected ErrReadOnlyViolation for %q, got %v", q, err)
		}
	}
}

func TestDuckDBBlocksArbitraryFileReadsAndSQLInjection(t *testing.T) {
	ctx := context.Background()
	logDir := t.TempDir()
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("super-secret-token"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	logs, err := eventlog.Open(logDir, eventlog.Options{})
	if err != nil {
		t.Fatalf("open eventlog: %v", err)
	}
	defer logs.Close()

	st, err := store.OpenPaths(ctx, filepath.Join(outsideDir, "config.db"), filepath.Join(outsideDir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if err := st.Config.AppendAudit(ctx, "tester", "init", "cfg", "ok"); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	eng, err := Open(ctx, Options{
		EventLog:         logs,
		ConfigDBPath:     st.Config.Path(),
		MemoryLimit:      "128MB",
		Threads:          2,
		FlushBeforeQuery: true,
	})
	if err != nil {
		t.Fatalf("open analytics: %v", err)
	}
	defer eng.Close()

	// If DuckDB's sqlite extension attached config.db, querying cfg.audit_log must still work.
	if eng.ConfigDBAttached() {
		cfgRes, err := eng.Query(ctx, `SELECT actor FROM cfg.audit_log`)
		if err != nil {
			t.Fatalf("attached cfg.audit_log query failed under filesystem restriction: %v", err)
		}
		if cfgRes.RowCount != 1 || cfgRes.Rows[0][0] != "tester" {
			t.Fatalf("unexpected cfg.audit_log result: %+v", cfgRes)
		}
	}

	// Arbitrary host file reads must be blocked even on readable files outside eventlogDir.
	blockedReads := []string{
		"SELECT * FROM read_text('/etc/shadow')",
		"SELECT * FROM read_text('/etc/passwd')",
		"SELECT * FROM read_text('" + escapeSQLString(filepath.ToSlash(secretFile)) + "')",
		"SELECT * FROM read_blob('" + escapeSQLString(filepath.ToSlash(secretFile)) + "')",
		"SELECT * FROM glob('/etc/*')",
	}
	for _, q := range blockedReads {
		if res, err := eng.Query(ctx, q); err == nil {
			t.Errorf("expected external file read %q to be blocked, got rows=%+v", q, res.Rows)
		}
	}

	// Dollar-quote SQL injection must be rejected before reaching DuckDB.
	injectionQueries := []string{
		"SELECT $$'$$; DROP VIEW dns_logs; --'",
		"SELECT $tag$foo$tag$",
		"SELECT 'unterminated",
	}
	for _, q := range injectionQueries {
		_, err := eng.Query(ctx, q)
		if !errors.Is(err, ErrReadOnlyViolation) {
			t.Errorf("expected ErrReadOnlyViolation for %q, got %v", q, err)
		}
	}

	// Parquet views inside eventlogDir must still work after flushing new data post-Open.
	if err := logs.AppendDNS([]model.DNSQueryEntry{
		{ID: 1, Timestamp: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), ClientIP: "10.0.0.2", Domain: "ok.example", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR"},
	}); err != nil {
		t.Fatalf("AppendDNS: %v", err)
	}
	res, err := eng.Query(ctx, `SELECT domain FROM dns_logs`)
	if err != nil {
		t.Fatalf("expected dns_logs view query to succeed under filesystem restriction: %v", err)
	}
	if res.RowCount != 1 || res.Rows[0][0] != "ok.example" {
		t.Fatalf("unexpected dns_logs result: %+v", res)
	}
}
