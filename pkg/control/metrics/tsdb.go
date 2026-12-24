package metrics

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/tsdb"
)

// Canonical TSDB resolution names matching the embedded TSDB tiers.
const (
	Resolution10s = tsdb.Resolution10s
	Resolution1m  = tsdb.Resolution1m
	Resolution1h  = tsdb.Resolution1h
)

// Canonical TSDB series names recorded at 10s granularity.
const (
	SeriesWANRxBps        = "wan_rx_bps"
	SeriesWANTxBps        = "wan_tx_bps"
	SeriesIfaceRxBps      = "iface_rx_bps"
	SeriesIfaceTxBps      = "iface_tx_bps"
	SeriesIfaceRxDropsPS  = "iface_rx_drops_ps"
	SeriesIfaceTxDropsPS  = "iface_tx_drops_ps"
	SeriesDeviceRxBps     = "device_rx_bps"
	SeriesDeviceTxBps     = "device_tx_bps"
	SeriesDNSQPS          = "dns_qps"
	SeriesDNSBlockedPct   = "dns_blocked_pct"
	SeriesDNSCacheHitPct  = "dns_cache_hit_pct"
	SeriesDNSErrorPct     = "dns_error_pct"
	SeriesDNSLatencyMs    = "dns_latency_ms"
	SeriesDHCPPoolPct     = "dhcp_pool_pct"
	SeriesWANLatencyMs    = "wan_latency_ms"
	SeriesHostCPUPct      = "host_cpu_pct"
	SeriesHostMemPct      = "host_mem_pct"
	SeriesHostTempC       = "host_temp_c"
	SeriesConntrackCount  = "conntrack_count"
	SeriesConntrackPct    = "conntrack_pct"
	SeriesTCPRetransPS    = "tcp_retrans_ps"
	SeriesKernelDropsPS   = "kernel_drops_ps"
	SeriesSwitchPortRxBps = "switch_port_rx_bps"
	SeriesSwitchPortTxBps = "switch_port_tx_bps"
	SeriesWiFiRSSIDbm     = "wifi_rssi_dbm"
)

const (
	DefaultRetention10s   = 24 * time.Hour
	DefaultRetention1m    = 7 * 24 * time.Hour
	DefaultRetention1h    = 90 * 24 * time.Hour
	DefaultRollupInterval = 1 * time.Minute
)

// TSDBConfig configures retention horizons, disk ceiling, and background rollup cadence.
type TSDBConfig struct {
	Retention10s   time.Duration
	Retention1m    time.Duration
	Retention1h    time.Duration
	MaxBytes       int64
	RollupInterval time.Duration
	Logger         *slog.Logger
}

// TSDB wraps the embedded columnar+zstd TSDB engine to record 10s samples and perform
// periodic downsampling (10s -> 1m -> 1h), O(1) retention pruning, and disk-cap eviction.
type TSDB struct {
	engine         *tsdb.Engine
	retention10s   time.Duration
	retention1m    time.Duration
	retention1h    time.Duration
	maxBytes       int64
	rollupInterval time.Duration
	logger         *slog.Logger

	mu      sync.Mutex
	started bool
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// NewTSDB creates a metrics TSDB controller backed by an embedded tsdb.Engine.
func NewTSDB(engine *tsdb.Engine, cfg TSDBConfig) *TSDB {
	if cfg.Retention10s <= 0 {
		cfg.Retention10s = DefaultRetention10s
	}
	if cfg.Retention1m <= 0 {
		cfg.Retention1m = DefaultRetention1m
	}
	if cfg.Retention1h <= 0 {
		cfg.Retention1h = DefaultRetention1h
	}
	if cfg.RollupInterval <= 0 {
		cfg.RollupInterval = DefaultRollupInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &TSDB{
		engine:         engine,
		retention10s:   cfg.Retention10s,
		retention1m:    cfg.Retention1m,
		retention1h:    cfg.Retention1h,
		maxBytes:       cfg.MaxBytes,
		rollupInterval: cfg.RollupInterval,
		logger:         cfg.Logger,
	}
}

// SampleSnapshot carries a single 10s telemetry tick across all Shepherd subsystems.
type SampleSnapshot struct {
	Timestamp time.Time

	WANInterface string
	WANRxBps     float64
	WANTxBps     float64
	WANLatencyMs *float64

	IfaceRxBps     map[string]float64
	IfaceTxBps     map[string]float64
	IfaceRxDropsPS map[string]float64
	IfaceTxDropsPS map[string]float64

	DeviceRxBps map[string]float64
	DeviceTxBps map[string]float64

	DNSQPS         *float64
	DNSBlockedPct  *float64
	DNSCacheHitPct *float64
	DNSErrorPct    *float64
	DNSLatencyMs   *float64

	DHCPPoolPct map[string]float64

	HostCPUPct     *float64
	HostMemPct     *float64
	HostTempC      *float64
	ConntrackCount *float64
	ConntrackPct   *float64
	TCPRetransPS   *float64

	KernelDropsPS   map[string]float64
	SwitchPortRxBps map[string]float64
	SwitchPortTxBps map[string]float64
	WiFiRSSIDbm     map[string]float64
}

// Record persists raw 10s metric points into the embedded TSDB engine.
func (t *TSDB) Record(_ context.Context, points []model.MetricPoint) error {
	if t == nil || t.engine == nil || len(points) == 0 {
		return nil
	}
	return t.engine.Insert(Resolution10s, points)
}

// RecordSnapshot converts a SampleSnapshot into 10s metric points and writes them atomically.
func (t *TSDB) RecordSnapshot(ctx context.Context, snap SampleSnapshot) error {
	if t == nil || t.engine == nil {
		return nil
	}
	ts := snap.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	points := make([]model.MetricPoint, 0, 16+len(snap.IfaceRxBps)*2+len(snap.DeviceRxBps)*2+len(snap.DHCPPoolPct))

	wanLabel := snap.WANInterface
	if wanLabel != "" || snap.WANRxBps != 0 || snap.WANTxBps != 0 {
		points = append(points,
			model.MetricPoint{Timestamp: ts, Series: SeriesWANRxBps, Label: wanLabel, Value: snap.WANRxBps},
			model.MetricPoint{Timestamp: ts, Series: SeriesWANTxBps, Label: wanLabel, Value: snap.WANTxBps},
		)
	}
	if snap.WANLatencyMs != nil {
		points = append(points, model.MetricPoint{
			Timestamp: ts, Series: SeriesWANLatencyMs, Label: wanLabel, Value: *snap.WANLatencyMs,
		})
	}
	for iface, bps := range snap.IfaceRxBps {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesIfaceRxBps, Label: iface, Value: bps})
	}
	for iface, bps := range snap.IfaceTxBps {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesIfaceTxBps, Label: iface, Value: bps})
	}
	for iface, rate := range snap.IfaceRxDropsPS {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesIfaceRxDropsPS, Label: iface, Value: rate})
	}
	for iface, rate := range snap.IfaceTxDropsPS {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesIfaceTxDropsPS, Label: iface, Value: rate})
	}
	for devID, bps := range snap.DeviceRxBps {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDeviceRxBps, Label: devID, Value: bps})
	}
	for devID, bps := range snap.DeviceTxBps {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDeviceTxBps, Label: devID, Value: bps})
	}
	if snap.DNSQPS != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDNSQPS, Label: "", Value: *snap.DNSQPS})
	}
	if snap.DNSBlockedPct != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDNSBlockedPct, Label: "", Value: *snap.DNSBlockedPct})
	}
	if snap.DNSCacheHitPct != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDNSCacheHitPct, Label: "", Value: *snap.DNSCacheHitPct})
	}
	if snap.DNSErrorPct != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDNSErrorPct, Label: "", Value: *snap.DNSErrorPct})
	}
	if snap.DNSLatencyMs != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDNSLatencyMs, Label: "", Value: *snap.DNSLatencyMs})
	}
	for poolKey, pct := range snap.DHCPPoolPct {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesDHCPPoolPct, Label: poolKey, Value: pct})
	}
	if snap.HostCPUPct != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesHostCPUPct, Label: "", Value: *snap.HostCPUPct})
	}
	if snap.HostMemPct != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesHostMemPct, Label: "", Value: *snap.HostMemPct})
	}
	if snap.HostTempC != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesHostTempC, Label: "", Value: *snap.HostTempC})
	}
	if snap.ConntrackCount != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesConntrackCount, Label: "", Value: *snap.ConntrackCount})
	}
	if snap.ConntrackPct != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesConntrackPct, Label: "", Value: *snap.ConntrackPct})
	}
	if snap.TCPRetransPS != nil {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesTCPRetransPS, Label: "", Value: *snap.TCPRetransPS})
	}
	for reason, rate := range snap.KernelDropsPS {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesKernelDropsPS, Label: reason, Value: rate})
	}
	for key, bps := range snap.SwitchPortRxBps {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesSwitchPortRxBps, Label: key, Value: bps})
	}
	for key, bps := range snap.SwitchPortTxBps {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesSwitchPortTxBps, Label: key, Value: bps})
	}
	for mac, rssi := range snap.WiFiRSSIDbm {
		points = append(points, model.MetricPoint{Timestamp: ts, Series: SeriesWiFiRSSIDbm, Label: mac, Value: rssi})
	}

	return t.Record(ctx, points)
}

// Query reads metric points from the specified resolution tier ("10s", "1m", or "1h").
func (t *TSDB) Query(_ context.Context, resolution, series, label string, from, to time.Time) ([]model.MetricPoint, error) {
	if t == nil || t.engine == nil {
		return []model.MetricPoint{}, nil
	}
	if resolution == "" {
		resolution = Resolution10s
	}
	return t.engine.Query(resolution, series, label, from, to)
}

// DiskUsageBytes returns total on-disk bytes across all TSDB block and WAL files.
func (t *TSDB) DiskUsageBytes() int64 {
	if t == nil || t.engine == nil {
		return 0
	}
	return t.engine.DiskUsageBytes()
}

// Stats returns compression and storage statistics for the underlying TSDB engine.
func (t *TSDB) Stats() tsdb.EngineStats {
	if t == nil || t.engine == nil {
		return tsdb.EngineStats{}
	}
	return t.engine.Stats()
}

// RunRollup executes one deterministic downsampling, flush, retention, and disk-cap pass relative to now:
// 1. Rolls 10s -> 1m (60s buckets)
// 2. Rolls 1m  -> 1h (3600s buckets)
// 3. Flushes completed partitions to compressed .tsb blocks
// 4. Prunes 10s > 24h, 1m > 7d, 1h > 90d (or configured retention horizons) in O(1)
// 5. Enforces the hard MaxBytes ceiling if exceeded
func (t *TSDB) RunRollup(_ context.Context, now time.Time) error {
	if t == nil || t.engine == nil {
		return nil
	}
	now = now.UTC()

	// Roll 10s -> 1m across the 1m retention window so older-than-24h 10s points
	// are preserved in 1m before being pruned from 10s.
	if err := t.engine.Rollup(Resolution10s, Resolution1m, 60, now.Add(-t.retention1m), now); err != nil {
		return err
	}
	// Roll 1m -> 1h across the 1h retention window so older-than-7d 1m points
	// are preserved in 1h before being pruned from 1m.
	if err := t.engine.Rollup(Resolution1m, Resolution1h, 3600, now.Add(-t.retention1h), now); err != nil {
		return err
	}

	if err := t.engine.Flush(false); err != nil {
		return err
	}
	if err := t.engine.Prune(Resolution10s, now.Add(-t.retention10s)); err != nil {
		return err
	}
	if err := t.engine.Prune(Resolution1m, now.Add(-t.retention1m)); err != nil {
		return err
	}
	if err := t.engine.Prune(Resolution1h, now.Add(-t.retention1h)); err != nil {
		return err
	}
	if _, err := t.engine.EnforceMaxBytes(t.maxBytes); err != nil {
		return err
	}
	return nil
}

// Start launches the background rollup and retention loop.
func (t *TSDB) Start(ctx context.Context) {
	t.mu.Lock()
	if t.started {
		t.mu.Unlock()
		return
	}
	t.started = true
	t.stopCh = make(chan struct{})
	stopCh := t.stopCh
	t.mu.Unlock()

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		ticker := time.NewTicker(t.rollupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if err := t.RunRollup(ctx, now.UTC()); err != nil && ctx.Err() == nil {
					t.logger.Warn("metrics rollup failed", "err", err)
				}
			}
		}
	}()
}

// Stop halts the background rollup loop and waits for completion.
func (t *TSDB) Stop() {
	t.mu.Lock()
	if !t.started {
		t.mu.Unlock()
		return
	}
	t.started = false
	close(t.stopCh)
	t.mu.Unlock()
	t.wg.Wait()
}
