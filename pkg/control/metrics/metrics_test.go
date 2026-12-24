package metrics_test

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/control/metrics"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/tsdb"
)

func openTestTSDBEngine(t *testing.T) *tsdb.Engine {
	t.Helper()
	eng, err := tsdb.Open(t.TempDir(), tsdb.Options{})
	if err != nil {
		t.Fatalf("open tsdb: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	return eng
}

func ptrFloat(v float64) *float64 { return &v }

func TestTSDBRecordSnapshotAndQuery(t *testing.T) {
	ctx := context.Background()
	eng := openTestTSDBEngine(t)
	ts := metrics.NewTSDB(eng, metrics.TSDBConfig{})

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	snap := metrics.SampleSnapshot{
		Timestamp:     now,
		WANInterface:  "eth1",
		WANRxBps:      12500000,
		WANTxBps:      4200000,
		WANLatencyMs:  ptrFloat(14.5),
		WANUp:         ptrFloat(1.0),
		IfaceRxBps:    map[string]float64{"eth1": 12500000, "br0": 11000000},
		IfaceTxBps:    map[string]float64{"eth1": 4200000, "br0": 12000000},
		DeviceRxBps:   map[string]float64{"dev-1": 8000000},
		DeviceTxBps:   map[string]float64{"dev-1": 1500000},
		DNSQPS:        ptrFloat(42.5),
		DNSBlockedQPS: ptrFloat(7.7),
		DNSBlockedPct: ptrFloat(18.2),
		DNSLatencyMs:  ptrFloat(3.7),
		DHCPPoolPct:   map[string]float64{"lan/known": 65.0},
		HostCPUPct:    ptrFloat(23.4),
		HostMemPct:    ptrFloat(51.8),
	}
	if err := ts.RecordSnapshot(ctx, snap); err != nil {
		t.Fatalf("RecordSnapshot: %v", err)
	}

	checks := []struct {
		series string
		label  string
		want   float64
	}{
		{metrics.SeriesWANRxBps, "eth1", 12500000},
		{metrics.SeriesWANTxBps, "eth1", 4200000},
		{metrics.SeriesWANLatencyMs, "eth1", 14.5},
		{metrics.SeriesWANUp, "eth1", 1.0},
		{metrics.SeriesIfaceRxBps, "br0", 11000000},
		{metrics.SeriesIfaceTxBps, "br0", 12000000},
		{metrics.SeriesDeviceRxBps, "dev-1", 8000000},
		{metrics.SeriesDeviceTxBps, "dev-1", 1500000},
		{metrics.SeriesDNSQPS, "", 42.5},
		{metrics.SeriesDNSBlockedQPS, "", 7.7},
		{metrics.SeriesDNSBlockedPct, "", 18.2},
		{metrics.SeriesDNSLatencyMs, "", 3.7},
		{metrics.SeriesDHCPPoolPct, "lan/known", 65.0},
		{metrics.SeriesHostCPUPct, "", 23.4},
		{metrics.SeriesHostMemPct, "", 51.8},
	}

	for _, tc := range checks {
		pts, err := ts.Query(ctx, metrics.Resolution10s, tc.series, tc.label, now.Add(-time.Minute), now.Add(time.Minute))
		if err != nil {
			t.Fatalf("Query(%s, %s): %v", tc.series, tc.label, err)
		}
		if len(pts) != 1 {
			t.Fatalf("Query(%s, %s): got %d points, want 1", tc.series, tc.label, len(pts))
		}
		if math.Abs(pts[0].Value-tc.want) > 1e-6 {
			t.Errorf("Query(%s, %s): got %v, want %v", tc.series, tc.label, pts[0].Value, tc.want)
		}
	}
}

func TestTSDBRollupAndRetention(t *testing.T) {
	ctx := context.Background()
	eng := openTestTSDBEngine(t)
	ts := metrics.NewTSDB(eng, metrics.TSDBConfig{})

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	// 1. Six 10s samples inside the 11:59:00 minute bucket: values 10..60 -> AVG = 35.
	minuteStart := now.Add(-1 * time.Minute)
	var pts10s []model.MetricPoint
	for i := 0; i < 6; i++ {
		pts10s = append(pts10s, model.MetricPoint{
			Timestamp: minuteStart.Add(time.Duration(i*10) * time.Second),
			Series:    metrics.SeriesWANRxBps,
			Label:     "eth1",
			Value:     float64((i + 1) * 10),
		})
	}
	// Also insert an expired 10s sample at now - 25h (older than 24h retention, within 7d 1m retention).
	expired10s := now.Add(-25 * time.Hour)
	pts10s = append(pts10s, model.MetricPoint{
		Timestamp: expired10s,
		Series:    metrics.SeriesWANRxBps,
		Label:     "eth1",
		Value:     999,
	})
	if err := ts.Record(ctx, pts10s); err != nil {
		t.Fatalf("Record 10s: %v", err)
	}

	// 2. Insert a 1m sample older than 7d (now - 8d) and verify it rolls into 1h before being pruned from 1m.
	expired1m := now.Add(-8 * 24 * time.Hour)
	if err := eng.Insert(metrics.Resolution1m, []model.MetricPoint{
		{Timestamp: expired1m, Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 500},
		{Timestamp: expired1m.Add(5 * time.Minute), Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 700},
	}); err != nil {
		t.Fatalf("Insert 1m: %v", err)
	}

	// 3. Insert 1h samples: one older than 90d (should be pruned) and one at 89d (should remain).
	expired1h := now.Add(-91 * 24 * time.Hour)
	kept1h := now.Add(-89 * 24 * time.Hour)
	if err := eng.Insert(metrics.Resolution1h, []model.MetricPoint{
		{Timestamp: expired1h, Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 111},
		{Timestamp: kept1h, Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 222},
	}); err != nil {
		t.Fatalf("Insert 1h: %v", err)
	}

	// Execute rollup & retention pass
	if err := ts.RunRollup(ctx, now); err != nil {
		t.Fatalf("RunRollup: %v", err)
	}

	// Verify 10s pruned >24h: only the 6 recent samples should remain
	got10s, err := ts.Query(ctx, metrics.Resolution10s, metrics.SeriesWANRxBps, "eth1", now.Add(-100*24*time.Hour), now)
	if err != nil {
		t.Fatalf("query 10s: %v", err)
	}
	if len(got10s) != 6 {
		t.Fatalf("10s remaining count = %d, want 6 (expired 25h point should be pruned)", len(got10s))
	}

	// Verify 1m has both the 11:59 bucket (AVG=35) and the rolled-up 25h-ago bucket (999),
	// while the 8d-old 1m samples were pruned.
	got1m, err := ts.Query(ctx, metrics.Resolution1m, metrics.SeriesWANRxBps, "eth1", now.Add(-100*24*time.Hour), now)
	if err != nil {
		t.Fatalf("query 1m: %v", err)
	}
	if len(got1m) != 2 {
		t.Fatalf("1m count = %d, want 2: %+v", len(got1m), got1m)
	}
	if math.Abs(got1m[0].Value-999) > 1e-6 {
		t.Errorf("1m[0] (25h ago) = %v, want 999", got1m[0].Value)
	}
	if math.Abs(got1m[1].Value-35) > 1e-6 || !got1m[1].Timestamp.Equal(minuteStart) {
		t.Errorf("1m[1] = %+v, want ts=%v val=35", got1m[1], minuteStart)
	}

	// Verify 1h has: kept1h (222), 8d-ago bucket (AVG(500,700)=600), 25h-ago bucket (999), and 11:00 bucket (35).
	// The 91d-old sample must be pruned!
	got1h, err := ts.Query(ctx, metrics.Resolution1h, metrics.SeriesWANRxBps, "eth1", now.Add(-100*24*time.Hour), now)
	if err != nil {
		t.Fatalf("query 1h: %v", err)
	}
	if len(got1h) != 4 {
		t.Fatalf("1h count = %d, want 4: %+v", len(got1h), got1h)
	}
	want1hVals := []float64{222, 600, 999, 35}
	for i, want := range want1hVals {
		if math.Abs(got1h[i].Value-want) > 1e-6 {
			t.Errorf("1h[%d].Value = %v, want %v", i, got1h[i].Value, want)
		}
	}
}

func TestTSDBRunRollupRepeatedCallsDoNotDuplicate(t *testing.T) {
	ctx := context.Background()
	eng := openTestTSDBEngine(t)
	ts := metrics.NewTSDB(eng, metrics.TSDBConfig{})

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// Seed multi-day data spanning multiple 24h partitions so repeated full-window rollups
	// would otherwise explode block and sample counts on every tick.
	var pts10s []model.MetricPoint
	for h := 26; h >= 1; h-- {
		tHour := now.Add(-time.Duration(h) * time.Hour)
		for s := 0; s < 6; s++ {
			pts10s = append(pts10s, model.MetricPoint{
				Timestamp: tHour.Add(time.Duration(s*10) * time.Second),
				Series:    metrics.SeriesWANRxBps,
				Label:     "eth1",
				Value:     float64(1000 + h*10 + s),
			})
		}
	}
	if err := ts.Record(ctx, pts10s); err != nil {
		t.Fatalf("Record 10s: %v", err)
	}

	// First rollup populates 1m and 1h from the initial window.
	if err := ts.RunRollup(ctx, now); err != nil {
		t.Fatalf("initial RunRollup: %v", err)
	}
	afterFirst := ts.Stats()

	// Call RunRollup 10 more times in a row at advancing 1-minute ticks with no new samples.
	for i := 1; i <= 10; i++ {
		if err := ts.RunRollup(ctx, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatalf("RunRollup #%d: %v", i, err)
		}
	}
	afterTen := ts.Stats()

	if afterTen.BlockCount != afterFirst.BlockCount {
		t.Fatalf("block count exploded across 10 RunRollup calls: first=%d after10=%d", afterFirst.BlockCount, afterTen.BlockCount)
	}
	if afterTen.BlockSamples != afterFirst.BlockSamples || afterTen.HeadSamples != afterFirst.HeadSamples {
		t.Fatalf("sample count exploded across 10 RunRollup calls: first=(block:%d,head:%d) after10=(block:%d,head:%d)",
			afterFirst.BlockSamples, afterFirst.HeadSamples, afterTen.BlockSamples, afterTen.HeadSamples)
	}

	// Simulate restart: new TSDB controller over the same engine should seed watermarks
	// from existing 1m/1h data and NOT re-roll historical buckets.
	ts2 := metrics.NewTSDB(eng, metrics.TSDBConfig{})
	for i := 11; i <= 15; i++ {
		if err := ts2.RunRollup(ctx, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatalf("restarted RunRollup #%d: %v", i, err)
		}
	}
	afterRestart := ts2.Stats()
	if afterRestart.BlockCount != afterFirst.BlockCount ||
		afterRestart.BlockSamples != afterFirst.BlockSamples ||
		afterRestart.HeadSamples != afterFirst.HeadSamples {
		t.Fatalf("restarted TSDB duplicated rollup data: first=%+v afterRestart=%+v", afterFirst, afterRestart)
	}

	// Inserting a newly completed minute bucket rolls ONLY that single bucket.
	newMin := now.Add(15 * time.Minute)
	if err := ts2.Record(ctx, []model.MetricPoint{
		{Timestamp: newMin, Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 5000},
		{Timestamp: newMin.Add(10 * time.Second), Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 7000},
	}); err != nil {
		t.Fatalf("Record new minute: %v", err)
	}
	if err := ts2.RunRollup(ctx, newMin.Add(time.Minute)); err != nil {
		t.Fatalf("RunRollup new minute: %v", err)
	}
	got1m, err := ts2.Query(ctx, metrics.Resolution1m, metrics.SeriesWANRxBps, "eth1", newMin, newMin)
	if err != nil {
		t.Fatalf("Query new 1m bucket: %v", err)
	}
	if len(got1m) != 1 || math.Abs(got1m[0].Value-6000) > 1e-6 {
		t.Fatalf("expected rolled 1m bucket avg=6000, got %+v", got1m)
	}
}

func TestTSDBRollupRecoversFromBackwardClockSkew(t *testing.T) {
	ctx := context.Background()
	eng := openTestTSDBEngine(t)
	ts := metrics.NewTSDB(eng, metrics.TSDBConfig{})

	// 1. Pre-NTP boot: clock is skewed 24h in the future.
	futureNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	futureMin := futureNow.Add(-time.Minute)
	if err := ts.Record(ctx, []model.MetricPoint{
		{Timestamp: futureMin, Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 900},
		{Timestamp: futureMin.Add(10 * time.Second), Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 1100},
	}); err != nil {
		t.Fatalf("Record future 10s: %v", err)
	}
	if err := ts.RunRollup(ctx, futureNow); err != nil {
		t.Fatalf("RunRollup future: %v", err)
	}

	// 2. NTP steps the clock backward 24h to real time.
	realNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if err := ts.Record(ctx, []model.MetricPoint{
		{Timestamp: realNow, Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 100},
		{Timestamp: realNow.Add(10 * time.Second), Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 200},
	}); err != nil {
		t.Fatalf("Record real 10s: %v", err)
	}
	// RunRollup at 12:01:30Z (non-aligned seconds verify truncation of from1m/from1h too).
	if err := ts.RunRollup(ctx, realNow.Add(time.Minute+30*time.Second)); err != nil {
		t.Fatalf("RunRollup after NTP step (1m): %v", err)
	}
	got1m, err := ts.Query(ctx, metrics.Resolution1m, metrics.SeriesWANRxBps, "eth1", realNow, realNow)
	if err != nil {
		t.Fatalf("Query real 1m: %v", err)
	}
	if len(got1m) != 1 || math.Abs(got1m[0].Value-150) > 1e-6 {
		t.Fatalf("expected 1m rollup avg=150 after backward NTP step, got %+v", got1m)
	}

	if err := ts.RunRollup(ctx, realNow.Add(time.Hour+15*time.Second)); err != nil {
		t.Fatalf("RunRollup after NTP step (1h): %v", err)
	}
	got1h, err := ts.Query(ctx, metrics.Resolution1h, metrics.SeriesWANRxBps, "eth1", realNow, realNow)
	if err != nil {
		t.Fatalf("Query real 1h: %v", err)
	}
	if len(got1h) != 1 || math.Abs(got1h[0].Value-150) > 1e-6 {
		t.Fatalf("expected 1h rollup avg=150 after backward NTP step, got %+v", got1h)
	}

	// 3. Restart over the same engine (which still contains the future 2026-12-25 samples):
	// seeding watermarks from MaxTimestamp must ignore timestamps after now.
	ts2 := metrics.NewTSDB(eng, metrics.TSDBConfig{})
	nextHour := realNow.Add(time.Hour)
	if err := ts2.Record(ctx, []model.MetricPoint{
		{Timestamp: nextHour, Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 300},
		{Timestamp: nextHour.Add(10 * time.Second), Series: metrics.SeriesWANRxBps, Label: "eth1", Value: 500},
	}); err != nil {
		t.Fatalf("Record post-restart 10s: %v", err)
	}
	if err := ts2.RunRollup(ctx, nextHour.Add(time.Minute)); err != nil {
		t.Fatalf("post-restart RunRollup (1m): %v", err)
	}
	got1mNext, err := ts2.Query(ctx, metrics.Resolution1m, metrics.SeriesWANRxBps, "eth1", nextHour, nextHour)
	if err != nil {
		t.Fatalf("Query post-restart 1m: %v", err)
	}
	if len(got1mNext) != 1 || math.Abs(got1mNext[0].Value-400) > 1e-6 {
		t.Fatalf("expected post-restart 1m rollup avg=400 despite future MaxTimestamp, got %+v", got1mNext)
	}

	if err := ts2.RunRollup(ctx, nextHour.Add(time.Hour)); err != nil {
		t.Fatalf("post-restart RunRollup (1h): %v", err)
	}
	got1hNext, err := ts2.Query(ctx, metrics.Resolution1h, metrics.SeriesWANRxBps, "eth1", nextHour, nextHour)
	if err != nil {
		t.Fatalf("Query post-restart 1h: %v", err)
	}
	if len(got1hNext) != 1 || math.Abs(got1hNext[0].Value-400) > 1e-6 {
		t.Fatalf("expected post-restart 1h rollup avg=400 despite future MaxTimestamp, got %+v", got1hNext)
	}
}

func TestPrometheusHandlerFormat(t *testing.T) {
	h := metrics.PrometheusHandler(metrics.PrometheusDeps{
		DNS: func() *metrics.DNSMetrics {
			return &metrics.DNSMetrics{
				TotalQueries:   1500,
				BlockedQueries: 300,
				CachedQueries:  900,
				LocalQueries:   120,
				ErrorQueries:   5,
				AvgLatencyMs:   4.25,
				Upstreams: []metrics.DNSUpstreamMetric{
					{Address: "https://1.1.1.1/dns-query", Protocol: "doh", Healthy: true, AvgLatencyMs: 11.2},
				},
			}
		},
		DHCPPools: func() []metrics.DHCPPoolMetric {
			return []metrics.DHCPPoolMetric{
				{NetworkID: "lan", NetworkName: "LAN", PoolName: "known", Total: 100, Used: 82, Percent: 82.0},
			}
		},
		WAN: func() *metrics.WANMetric {
			return &metrics.WANMetric{
				Interface:     "eth1",
				Up:            true,
				LatencyMs:     12.5,
				JitterMs:      1.3,
				PacketLossPct: 0,
			}
		},
		Interfaces: func() []metrics.InterfaceMetric {
			return []metrics.InterfaceMetric{
				{Name: "eth1", RxBytes: 987654321, TxBytes: 123456789, RxBps: 5000000, TxBps: 1000000},
			}
		},
		Devices: func() []metrics.DeviceMetric {
			return []metrics.DeviceMetric{
				{DeviceID: "dev-1", Hostname: `alice-"laptop"`, Online: true, TotalRxBytes: 4096, TotalTxBytes: 2048, RxBps: 8000, TxBps: 4000},
			}
		},
		Host: func() *metrics.HostMetric {
			return &metrics.HostMetric{
				CPUPct:         15.5,
				MemUsedBytes:   2 << 30,
				MemTotalBytes:  8 << 30,
				DiskUsedBytes:  10 << 30,
				DiskTotalBytes: 100 << 30,
				Load1:          0.42,
			}
		},
		DBSize: func() int64 { return 65536 },
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4" {
		t.Errorf("Content-Type = %q, want text/plain; version=0.0.4", ct)
	}

	body := rec.Body.String()
	expectedLines := []string{
		"# TYPE shepherd_up gauge",
		"shepherd_up 1",
		"shepherd_dns_queries_total 1500",
		"shepherd_dns_queries_blocked_total 300",
		`shepherd_dns_upstream_healthy{upstream="https://1.1.1.1/dns-query",protocol="doh"} 1`,
		`shepherd_dhcp_pool_utilization_percent{network="lan",pool="known"} 82`,
		`shepherd_wan_up{interface="eth1"} 1`,
		`shepherd_wan_latency_ms{interface="eth1"} 12.5`,
		`shepherd_interface_rx_bytes_total{interface="eth1"} 987654321`,
		`shepherd_interface_tx_bytes_total{interface="eth1"} 123456789`,
		`shepherd_device_rx_bytes_total{device_id="dev-1",hostname="alice-\"laptop\""} 4096`,
		`shepherd_device_tx_bytes_total{device_id="dev-1",hostname="alice-\"laptop\""} 2048`,
		"shepherd_telemetry_db_bytes 65536",
	}
	for _, want := range expectedLines {
		if !strings.Contains(body, want) {
			t.Errorf("Prometheus output missing expected line %q\nFull output:\n%s", want, body)
		}
	}
}
