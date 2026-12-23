package metrics

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/store"
)

// Canonical TSDB resolution names matching telemetry.db tables.
const (
	Resolution10s = "10s"
	Resolution1m  = "1m"
	Resolution1h  = "1h"
)

// Canonical TSDB series names recorded at 10s granularity.
const (
	SeriesWANRxBps      = "wan_rx_bps"
	SeriesWANTxBps      = "wan_tx_bps"
	SeriesIfaceRxBps    = "iface_rx_bps"
	SeriesIfaceTxBps    = "iface_tx_bps"
	SeriesDeviceRxBps   = "device_rx_bps"
	SeriesDeviceTxBps   = "device_tx_bps"
	SeriesDNSQPS        = "dns_qps"
	SeriesDNSBlockedPct = "dns_blocked_pct"
	SeriesDNSLatencyMs  = "dns_latency_ms"
	SeriesDHCPPoolPct   = "dhcp_pool_pct"
	SeriesWANLatencyMs  = "wan_latency_ms"
	SeriesHostCPUPct    = "host_cpu_pct"
	SeriesHostMemPct    = "host_mem_pct"
)

const (
	DefaultRetention10s   = 24 * time.Hour
	DefaultRetention1m    = 7 * 24 * time.Hour
	DefaultRetention1h    = 90 * 24 * time.Hour
	DefaultRollupInterval = 1 * time.Minute
)

// TSDBConfig configures retention horizons and background rollup cadence.
type TSDBConfig struct {
	Retention10s   time.Duration
	Retention1m    time.Duration
	Retention1h    time.Duration
	RollupInterval time.Duration
	Logger         *slog.Logger
}

// TSDB wraps TelemetryStore to record 10s samples and perform periodic downsampling
// (10s -> 1m -> 1h) and retention pruning.
type TSDB struct {
	store          *store.TelemetryStore
	retention10s   time.Duration
	retention1m    time.Duration
	retention1h    time.Duration
	rollupInterval time.Duration
	logger         *slog.Logger

	mu      sync.Mutex
	started bool
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// Collector is an alias for TSDB for callers referring to the metrics collector.
type Collector = TSDB

// NewTSDB creates a TSDB backed by telemetry.db.
func NewTSDB(tel *store.TelemetryStore, cfg TSDBConfig) *TSDB {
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
		cfg.Logger = slog.Default()
	}
	return &TSDB{
		store:          tel,
		retention10s:   cfg.Retention10s,
		retention1m:    cfg.Retention1m,
		retention1h:    cfg.Retention1h,
		rollupInterval: cfg.RollupInterval,
		logger:         cfg.Logger,
	}
}

// NewCollector creates a metrics Collector backed by telemetry.db.
func NewCollector(tel *store.TelemetryStore, cfg TSDBConfig) *Collector {
	return NewTSDB(tel, cfg)
}

// SampleSnapshot carries a single 10s telemetry tick across all Shepherd subsystems.
type SampleSnapshot struct {
	Timestamp time.Time

	WANInterface string
	WANRxBps     float64
	WANTxBps     float64
	WANLatencyMs *float64

	IfaceRxBps map[string]float64
	IfaceTxBps map[string]float64

	DeviceRxBps map[string]float64
	DeviceTxBps map[string]float64

	DNSQPS        *float64
	DNSBlockedPct *float64
	DNSLatencyMs  *float64

	DHCPPoolPct map[string]float64

	HostCPUPct *float64
	HostMemPct *float64
}

// Record persists raw 10s metric points into telemetry.db.
func (t *TSDB) Record(ctx context.Context, points []model.MetricPoint) error {
	if t == nil || t.store == nil || len(points) == 0 {
		return nil
	}
	return t.store.InsertMetrics(ctx, Resolution10s, points)
}

// RecordSample persists a single 10s metric sample.
func (t *TSDB) RecordSample(ctx context.Context, ts time.Time, series, label string, value float64) error {
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return t.Record(ctx, []model.MetricPoint{{
		Timestamp: ts.UTC(),
		Series:    series,
		Label:     label,
		Value:     value,
	}})
}

// RecordSnapshot converts a SampleSnapshot into 10s metric points and writes them atomically.
func (t *TSDB) RecordSnapshot(ctx context.Context, snap SampleSnapshot) error {
	if t == nil || t.store == nil {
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

	return t.Record(ctx, points)
}

// Query reads metric points from the specified resolution table ("10s", "1m", or "1h").
func (t *TSDB) Query(ctx context.Context, resolution, series, label string, from, to time.Time) ([]model.MetricPoint, error) {
	if t == nil || t.store == nil {
		return []model.MetricPoint{}, nil
	}
	if resolution == "" {
		resolution = Resolution10s
	}
	return t.store.QueryMetrics(ctx, resolution, series, label, from, to)
}

// RunRollup executes one deterministic downsampling and retention pass relative to now:
// 1. Rolls 10s -> 1m (60s buckets)
// 2. Rolls 1m  -> 1h (3600s buckets)
// 3. Prunes 10s > 24h, 1m > 7d, 1h > 90d (or configured retention horizons)
func (t *TSDB) RunRollup(ctx context.Context, now time.Time) error {
	if t == nil || t.store == nil {
		return nil
	}
	now = now.UTC()

	// Roll 10s -> 1m across the 1m retention window so older-than-24h 10s points
	// are preserved in 1m before being pruned from 10s.
	if err := t.store.RollupMetrics(ctx, Resolution10s, Resolution1m, 60, now.Add(-t.retention1m), now); err != nil {
		return err
	}
	// Roll 1m -> 1h across the 1h retention window so older-than-7d 1m points
	// are preserved in 1h before being pruned from 1m.
	if err := t.store.RollupMetrics(ctx, Resolution1m, Resolution1h, 3600, now.Add(-t.retention1h), now); err != nil {
		return err
	}

	if err := t.store.PruneMetrics(ctx, Resolution10s, now.Add(-t.retention10s)); err != nil {
		return err
	}
	if err := t.store.PruneMetrics(ctx, Resolution1m, now.Add(-t.retention1m)); err != nil {
		return err
	}
	if err := t.store.PruneMetrics(ctx, Resolution1h, now.Add(-t.retention1h)); err != nil {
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
