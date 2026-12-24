package eventlog

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

func TestParquetCompressionAndLosslessRoundTrip(t *testing.T) {
	dir := t.TempDir()
	eng, err := Open(dir, Options{FlushRows: 50000})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer eng.Close()

	rng := rand.New(rand.NewPCG(7, 2026))
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

	domains := []string{
		"api.github.com", "cdn.cloudflare.net", "metrics.icloud.com",
		"ads.doubleclick.net", "youtube.com", "slack.com", "s3.amazonaws.com",
		"play.googleapis.com", "telemetry.microsoft.com", "dns.quad9.net",
	}
	ja4s := []string{
		"t13d1516h2_8daaf6152771_e5627efa2ab1",
		"t13d1715h2_5b57614c22b0_5c2c66f702b0",
		"q13d0312h3_55b375c5d22e_06cda9e17597",
	}
	devices := []struct {
		id, name, ip string
	}{
		{"dev-laptop", "work-laptop", "192.168.1.10"},
		{"dev-phone", "iphone", "192.168.1.22"},
		{"dev-tv", "livingroom-tv", "192.168.1.45"},
		{"dev-iot", "thermostat", "192.168.20.14"},
		{"dev-nas", "truenas", "192.168.1.5"},
	}

	const count = 20000
	dnsBatch := make([]model.DNSQueryEntry, count)
	flowBatch := make([]model.FlowLogEntry, count)

	for i := 0; i < count; i++ {
		ts := base.Add(time.Duration(i) * 100 * time.Millisecond)
		dev := devices[rng.IntN(len(devices))]
		dom := domains[rng.IntN(len(domains))]
		action := "allowed"
		rule := ""
		rcode := "NOERROR"
		if dom == "ads.doubleclick.net" {
			action = "blocked"
			rule = "oisd-big"
			rcode = "NXDOMAIN"
		}
		dnsBatch[i] = model.DNSQueryEntry{
			ID:         int64(i + 1),
			Timestamp:  ts,
			ClientIP:   dev.ip,
			DeviceID:   dev.id,
			DeviceName: dev.name,
			Domain:     dom,
			QType:      "A",
			Protocol:   "udp",
			Action:     action,
			Rule:       rule,
			Upstream:   "https://1.1.1.1/dns-query",
			RCode:      rcode,
			Answer:     "140.82.114.4",
			DurationMs: float64(1+rng.IntN(450)) / 10.0,
		}

		proto := "tcp"
		protoNum := uint8(6)
		app := "tls"
		alpn := "h2"
		if rng.IntN(4) == 0 {
			proto = "udp"
			protoNum = 17
			app = "quic"
			alpn = "h3"
		}
		dur := time.Duration(50+rng.IntN(30000)) * time.Millisecond
		flowBatch[i] = model.FlowLogEntry{
			StartTime:   ts,
			EndTime:     ts.Add(dur),
			DurationMs:  dur.Milliseconds(),
			Family:      4,
			Protocol:    proto,
			ProtoNum:    protoNum,
			SrcIP:       dev.ip,
			SrcPort:     uint16(32768 + rng.IntN(28000)),
			DstIP:       "140.82.114.4",
			DstPort:     443,
			NATSrcIP:    "203.0.113.9",
			NATSrcPort:  uint16(40000 + rng.IntN(20000)),
			Direction:   "outbound",
			RxBytes:     uint64(512 + rng.IntN(500_000)),
			TxBytes:     uint64(256 + rng.IntN(64_000)),
			RxPackets:   uint64(2 + rng.IntN(400)),
			TxPackets:   uint64(2 + rng.IntN(100)),
			TCPState:    "TIME_WAIT",
			CloseReason: "fin",
			DeviceID:    dev.id,
			DeviceName:  dev.name,
			NetworkID:   "lan",
			Interface:   "br0",
			DstDomain:   dom,
			AppProto:    app,
			SNI:         dom,
			ALPN:        alpn,
			JA4:         ja4s[rng.IntN(len(ja4s))],
			Action:      "allowed",
		}
	}

	if err := eng.AppendDNS(dnsBatch); err != nil {
		t.Fatalf("AppendDNS: %v", err)
	}
	if err := eng.AppendFlows(flowBatch); err != nil {
		t.Fatalf("AppendFlows: %v", err)
	}
	if err := eng.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	st := eng.Stats()
	dnsStats := st.Streams[StreamDNS]
	flowStats := st.Streams[StreamFlows]
	t.Logf("Parquet zstd stats: dns=%.2f B/row (%d bytes / %d rows), flows=%.2f B/row (%d bytes / %d rows)",
		dnsStats.BytesPerRow, dnsStats.ParquetBytes, dnsStats.ParquetRows,
		flowStats.BytesPerRow, flowStats.ParquetBytes, flowStats.ParquetRows)

	if dnsStats.ParquetRows != count || flowStats.ParquetRows != count {
		t.Fatalf("unexpected row counts: dns=%d flows=%d want=%d", dnsStats.ParquetRows, flowStats.ParquetRows, count)
	}
	if dnsStats.BytesPerRow >= 25.0 {
		t.Fatalf("expected compact zstd-Parquet DNS logs < 25 B/row, got %.2f B/row", dnsStats.BytesPerRow)
	}
	if flowStats.BytesPerRow >= 45.0 {
		t.Fatalf("expected compact zstd-Parquet flow logs < 45 B/row, got %.2f B/row", flowStats.BytesPerRow)
	}

	// Verify Hive partition path layout (dt=2026-12-24/*.parquet)
	matches, err := filepath.Glob(eng.ParquetGlob(StreamFlows))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 Hive-partitioned flow parquet file, got %v (err=%v)", matches, err)
	}

	// Verify lossless field round-trip via TailFlows & TailDNS from flushed Parquet.
	gotFlows, err := eng.TailFlows(5, FlowFilter{DeviceID: "dev-laptop", SNI: "github.com"})
	if err != nil {
		t.Fatalf("TailFlows: %v", err)
	}
	if len(gotFlows) != 5 {
		t.Fatalf("TailFlows len = %d, want 5", len(gotFlows))
	}
	for _, f := range gotFlows {
		if f.DeviceID != "dev-laptop" || f.SNI != "api.github.com" || f.JA4 == "" || f.NATSrcIP != "203.0.113.9" {
			t.Fatalf("round-trip flow corrupted: %+v", f)
		}
	}

	gotDNS, err := eng.TailDNS(5, DNSFilter{Action: "blocked"})
	if err != nil {
		t.Fatalf("TailDNS: %v", err)
	}
	if len(gotDNS) != 5 || gotDNS[0].Rule != "oisd-big" {
		t.Fatalf("TailDNS blocked unexpected: %+v", gotDNS)
	}
}

func TestWALCrashRecoveryPruneAndMaxBytesCap(t *testing.T) {
	dir := t.TempDir()
	eng, err := Open(dir, Options{
		FlushRows:      100,
		RetentionDNS:   2 * 24 * time.Hour,
		RetentionFlows: 2 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	day1 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	day3 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// Flush two older days to Parquet files, plus one recent day.
	for _, d := range []time.Time{day1, day2, day3} {
		var batch []model.FlowLogEntry
		for i := 0; i < 40; i++ {
			batch = append(batch, model.FlowLogEntry{
				StartTime: d.Add(time.Duration(i) * time.Second),
				EndTime:   d.Add(time.Duration(i+1) * time.Second),
				Family:    4,
				Protocol:  "tcp",
				SrcIP:     "192.168.1.10",
				SrcPort:   uint16(40000 + i),
				DstIP:     "93.184.216.34",
				DstPort:   443,
				RxBytes:   uint64(1000 + i),
				DeviceID:  "dev-1",
				SNI:       "example.com",
			})
		}
		if err := eng.AppendFlows(batch); err != nil {
			t.Fatalf("AppendFlows: %v", err)
		}
		if err := eng.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
	}

	// Write 5 unflushed DNS entries into head.wal and append torn garbage bytes without calling Close().
	ackAt := day3.Add(2 * time.Minute)
	if err := eng.AppendDNS([]model.DNSQueryEntry{
		{ID: 1, Timestamp: day3.Add(1 * time.Second), ClientIP: "192.168.1.10", Domain: "unflushed-1.test", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR"},
		{ID: 2, Timestamp: day3.Add(2 * time.Second), ClientIP: "192.168.1.10", Domain: "unflushed-2.test", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR"},
	}); err != nil {
		t.Fatalf("AppendDNS: %v", err)
	}
	if err := eng.AppendAlerts([]model.AlertRecord{
		{ID: "alert-1", Rule: "port_scan", Severity: "critical", Title: "Port scan", Message: "200 ports probed", DeviceID: "dev-1", CreatedAt: day3, AcknowledgedAt: &ackAt},
	}); err != nil {
		t.Fatalf("AppendAlerts: %v", err)
	}

	walPath := filepath.Join(dir, StreamDNS, "head.wal")
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	_, _ = f.Write([]byte{0x09, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02})
	_ = f.Close()

	// Reopen against the same dir: WAL entries must survive torn tail AND flushed Parquet files must be discovered.
	eng2, err := Open(dir, Options{
		FlushRows:      100,
		RetentionDNS:   2 * 24 * time.Hour,
		RetentionFlows: 2 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer eng2.Close()

	dnsGot, err := eng2.TailDNS(10, DNSFilter{})
	if err != nil {
		t.Fatalf("TailDNS after recovery: %v", err)
	}
	if len(dnsGot) != 2 || dnsGot[0].Domain != "unflushed-2.test" || dnsGot[1].Domain != "unflushed-1.test" {
		t.Fatalf("recovered DNS entries unexpected: %+v", dnsGot)
	}

	alertsGot, err := eng2.TailAlerts(5)
	if err != nil {
		t.Fatalf("TailAlerts after recovery: %v", err)
	}
	if len(alertsGot) != 1 || alertsGot[0].AcknowledgedAt == nil || !alertsGot[0].AcknowledgedAt.Equal(ackAt) {
		t.Fatalf("recovered alert optional timestamp mismatch: %+v", alertsGot)
	}

	// Prune at day3 + 6h (2026-12-24 18:00 UTC) with 2d retention -> cutoff 2026-12-22 18:00 UTC:
	// dt=2026-12-20 ended before cutoff and must be dropped in O(1); dt=2026-12-22 & dt=2026-12-24 remain.
	removed, err := eng2.Prune(day3.Add(6 * time.Hour))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if removed != 1 {
		t.Fatalf("Prune removed = %d files, want 1", removed)
	}
	if _, err := os.Stat(filepath.Join(dir, StreamFlows, "dt=2026-12-20")); !os.IsNotExist(err) {
		t.Fatalf("expired partition dt=2026-12-20 still exists")
	}
	if _, err := os.Stat(filepath.Join(dir, StreamFlows, "dt=2026-12-22")); err != nil {
		t.Fatalf("active partition dt=2026-12-22 should remain: %v", err)
	}

	// Flush remaining WAL and verify EnforceMaxBytes evicts oldest files cleanly.
	if err := eng2.Flush(); err != nil {
		t.Fatalf("Flush eng2: %v", err)
	}
	before := eng2.DiskUsageBytes()
	evicted := eng2.EnforceMaxBytes(before / 2)
	if evicted == 0 || eng2.DiskUsageBytes() > before/2 {
		t.Fatalf("EnforceMaxBytes failed: before=%d after=%d evicted=%d", before, eng2.DiskUsageBytes(), evicted)
	}
}

func TestWALTornTailTruncatesAndSurvivesSecondCrash(t *testing.T) {
	dir := t.TempDir()
	eng1, err := Open(dir, Options{FlushRows: 1000})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}

	t0 := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	if err := eng1.AppendDNS([]model.DNSQueryEntry{
		{ID: 1, Timestamp: t0, ClientIP: "10.0.0.1", Domain: "before-crash.test", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR"},
	}); err != nil {
		t.Fatalf("AppendDNS 1: %v", err)
	}

	// Simulate first crash with torn garbage bytes appended to head.wal (no Close).
	walPath := filepath.Join(dir, StreamDNS, "head.wal")
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	_, _ = f.Write([]byte{0x12, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02})
	_ = f.Close()

	// Reopen: torn tail must be truncated and fsynced before opening for append.
	eng2, err := Open(dir, Options{FlushRows: 1000})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}

	// Append a second entry after torn-tail recovery, then simulate a SECOND crash (no Close).
	if err := eng2.AppendDNS([]model.DNSQueryEntry{
		{ID: 2, Timestamp: t0.Add(5 * time.Second), ClientIP: "10.0.0.1", Domain: "after-recovery.test", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR"},
	}); err != nil {
		t.Fatalf("AppendDNS 2: %v", err)
	}

	// Reopen a third time: BOTH entries must survive.
	eng3, err := Open(dir, Options{FlushRows: 1000})
	if err != nil {
		t.Fatalf("Open 3: %v", err)
	}
	defer eng3.Close()

	got, err := eng3.TailDNS(10, DNSFilter{})
	if err != nil {
		t.Fatalf("TailDNS after second crash: %v", err)
	}
	if len(got) != 2 || got[0].Domain != "after-recovery.test" || got[1].Domain != "before-crash.test" {
		t.Fatalf("expected both pre-crash and post-recovery entries, got %+v", got)
	}
}

func TestSeqSeededOnReopenAndPartialFlushDoesNotDuplicate(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

	eng1, err := Open(dir, Options{FlushRows: 1000})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	if err := eng1.AppendDNS([]model.DNSQueryEntry{
		{ID: 1, Timestamp: t0, ClientIP: "10.0.0.1", Domain: "first.test", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR"},
	}); err != nil {
		t.Fatalf("AppendDNS 1: %v", err)
	}
	if err := eng1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen and flush another entry with identical timestamp: seq must advance, not overwrite first parquet.
	eng2, err := Open(dir, Options{FlushRows: 1000})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	if err := eng2.AppendDNS([]model.DNSQueryEntry{
		{ID: 2, Timestamp: t0, ClientIP: "10.0.0.1", Domain: "second.test", QType: "A", Protocol: "udp", Action: "allowed", RCode: "NOERROR"},
	}); err != nil {
		t.Fatalf("AppendDNS 2: %v", err)
	}
	if err := eng2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}

	eng3, err := Open(dir, Options{FlushRows: 1000})
	if err != nil {
		t.Fatalf("Open 3: %v", err)
	}
	defer eng3.Close()

	got, err := eng3.TailDNS(10, DNSFilter{})
	if err != nil {
		t.Fatalf("TailDNS: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 entries across 2 distinct parquet files, got %d: %+v", len(got), got)
	}

	// Verify partial flush failure on day 2 removes day 1 from pending so retry doesn't duplicate day 1.
	dayA := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	dayB := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	// Place a regular file at dt=2026-12-26 so MkdirAll fails on day 2 while day 1 succeeds!
	blockerPath := filepath.Join(dir, StreamAlerts, "dt=2026-12-26")
	if err := os.WriteFile(blockerPath, []byte("blocker"), 0o644); err != nil {
		t.Fatalf("create blocker file: %v", err)
	}
	if err := eng3.AppendAlerts([]model.AlertRecord{
		{ID: "a-day1", Rule: "r", Severity: "info", Title: "d1", CreatedAt: dayA},
		{ID: "a-day2", Rule: "r", Severity: "info", Title: "d2", CreatedAt: dayB},
	}); err != nil {
		t.Fatalf("AppendAlerts: %v", err)
	}
	if err := eng3.Flush(); err == nil {
		t.Fatalf("expected Flush to fail on blocked day 2 partition")
	}
	// Unblock day 2 and retry Flush.
	if err := os.Remove(blockerPath); err != nil {
		t.Fatalf("remove blocker: %v", err)
	}
	if err := eng3.Flush(); err != nil {
		t.Fatalf("retry Flush: %v", err)
	}
	alerts, err := eng3.TailAlerts(10)
	if err != nil {
		t.Fatalf("TailAlerts: %v", err)
	}
	if len(alerts) != 2 {
		t.Fatalf("expected exactly 2 alerts (no day-1 duplication), got %d: %+v", len(alerts), alerts)
	}
}

func TestWALAppendBatchWriteErrorDoesNotAdvanceSize(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "head.wal")
	w, err := openWAL[dnsRow](walPath)
	if err != nil {
		t.Fatalf("openWAL: %v", err)
	}
	row1 := dnsRow{ID: 1, TS: 1700000000000000, ClientIP: "10.0.0.1", Domain: "ok.test"}
	if err := w.appendBatch([]dnsRow{row1}); err != nil {
		t.Fatalf("first appendBatch: %v", err)
	}
	prevSize := w.size

	// Swap in a read-only fd so Write fails deterministically.
	_ = w.f.Close()
	ro, err := os.Open(walPath)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	w.f = ro
	defer func() { _ = w.f.Close() }()

	if err := w.appendBatch([]dnsRow{
		{ID: 2, TS: 1700000001000000, ClientIP: "10.0.0.1", Domain: "fail.test"},
	}); err == nil {
		t.Fatalf("expected appendBatch error on read-only fd")
	}
	if w.size != prevSize {
		t.Fatalf("w.size changed after failed write: got %d, want %d", w.size, prevSize)
	}
	fi, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat wal: %v", err)
	}
	if fi.Size() != prevSize {
		t.Fatalf("wal file size changed after failed write: got %d, want %d", fi.Size(), prevSize)
	}
	rows, validOff, err := replayWAL[dnsRow](walPath)
	if err != nil {
		t.Fatalf("replayWAL: %v", err)
	}
	if len(rows) != 1 || rows[0].Domain != "ok.test" || validOff != prevSize {
		t.Fatalf("unexpected replay after failed write: rows=%+v validOff=%d wantOff=%d", rows, validOff, prevSize)
	}
}
