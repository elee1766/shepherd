package eventlog

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/parquet-go/parquet-go/compress/zstd"

	"github.com/elee1766/shepherd/pkg/model"
)

const (
	DefaultFlushRows       = 16384
	DefaultFlushInterval   = 60 * time.Second
	DefaultPruneInterval   = 15 * time.Minute
	DefaultMaxBytes        = int64(2 << 30) // 2 GiB hard ceiling across all event streams
	DefaultRetentionDNS    = 30 * 24 * time.Hour
	DefaultRetentionFlows  = 14 * 24 * time.Hour
	DefaultRetentionAlerts = 90 * 24 * time.Hour
)

// Options configures the zstd-Parquet event log Engine.
type Options struct {
	// FlushRows flushes a stream's pending buffer to a new Parquet file once it reaches this many rows.
	FlushRows int
	// FlushInterval controls periodic background flushing of pending rows.
	FlushInterval time.Duration
	// PruneInterval controls periodic background retention and MaxBytes enforcement.
	PruneInterval time.Duration
	// MaxBytes is the hard disk ceiling across all Parquet files and WALs (<=0 uses DefaultMaxBytes).
	MaxBytes int64
	// Retention horizons per stream (<=0 uses defaults).
	RetentionDNS    time.Duration
	RetentionFlows  time.Duration
	RetentionAlerts time.Duration
	// ZstdLevel sets the zstd compression level (0 uses zstd.SpeedDefault).
	ZstdLevel zstd.Level
	Logger    *slog.Logger
}

// EngineStats summarizes storage utilization and compression across all streams.
type EngineStats struct {
	TotalBytes int64                  `json:"total_bytes"`
	TotalFiles int                    `json:"total_files"`
	TotalRows  int64                  `json:"total_rows"`
	Streams    map[string]StreamStats `json:"streams"`
}

// DNSFilter narrows TailDNS results without requiring SQL.
type DNSFilter struct {
	ClientIP string
	DeviceID string
	Domain   string // substring match
	Action   string
}

// FlowFilter narrows TailFlows results without requiring SQL.
type FlowFilter struct {
	DeviceID string
	SrcIP    string
	DstIP    string
	Protocol string
	SNI      string // substring match
	Action   string
}

// Engine manages Hive-partitioned zstd-Parquet event logs (`dns`, `flows`, `alerts`)
// with crash-safe WALs, O(1) day-partition retention, and a hard MaxBytes disk cap.
type Engine struct {
	dir             string
	maxBytes        int64
	flushInterval   time.Duration
	pruneInterval   time.Duration
	retentionDNS    time.Duration
	retentionFlows  time.Duration
	retentionAlerts time.Duration
	logger          *slog.Logger

	dns    *stream[dnsRow]
	flows  *stream[flowRow]
	alerts *stream[alertRow]

	runMu   sync.Mutex
	started bool
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// Open initializes or recovers a zstd-Parquet event log store rooted at dir.
func Open(dir string, opts Options) (*Engine, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("eventlog: mkdir %s: %w", dir, err)
	}
	if opts.FlushRows <= 0 {
		opts.FlushRows = DefaultFlushRows
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = DefaultFlushInterval
	}
	if opts.PruneInterval <= 0 {
		opts.PruneInterval = DefaultPruneInterval
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.RetentionDNS <= 0 {
		opts.RetentionDNS = DefaultRetentionDNS
	}
	if opts.RetentionFlows <= 0 {
		opts.RetentionFlows = DefaultRetentionFlows
	}
	if opts.RetentionAlerts <= 0 {
		opts.RetentionAlerts = DefaultRetentionAlerts
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}

	dnsStream, err := openStream[dnsRow](filepath.Join(dir, StreamDNS), StreamDNS, opts.FlushRows, opts.ZstdLevel)
	if err != nil {
		return nil, err
	}
	flowStream, err := openStream[flowRow](filepath.Join(dir, StreamFlows), StreamFlows, opts.FlushRows, opts.ZstdLevel)
	if err != nil {
		_ = dnsStream.close()
		return nil, err
	}
	alertStream, err := openStream[alertRow](filepath.Join(dir, StreamAlerts), StreamAlerts, opts.FlushRows, opts.ZstdLevel)
	if err != nil {
		_ = dnsStream.close()
		_ = flowStream.close()
		return nil, err
	}

	return &Engine{
		dir:             dir,
		maxBytes:        opts.MaxBytes,
		flushInterval:   opts.FlushInterval,
		pruneInterval:   opts.PruneInterval,
		retentionDNS:    opts.RetentionDNS,
		retentionFlows:  opts.RetentionFlows,
		retentionAlerts: opts.RetentionAlerts,
		logger:          opts.Logger,
		dns:             dnsStream,
		flows:           flowStream,
		alerts:          alertStream,
	}, nil
}

// Dir returns the root eventlog directory.
func (e *Engine) Dir() string { return e.dir }

// StreamDir returns the directory for a specific stream ("dns", "flows", or "alerts").
func (e *Engine) StreamDir(streamName string) string {
	return filepath.Join(e.dir, streamName)
}

// ParquetGlob returns the Hive-partitioned Parquet glob pattern for DuckDB read_parquet.
func (e *Engine) ParquetGlob(streamName string) string {
	return filepath.ToSlash(filepath.Join(e.dir, streamName, "dt=*", "*.parquet"))
}

// HasParquetFiles reports whether at least one immutable Parquet file exists for the stream.
func (e *Engine) HasParquetFiles(streamName string) bool {
	switch streamName {
	case StreamDNS:
		return e.dns.hasFiles()
	case StreamFlows:
		return e.flows.hasFiles()
	case StreamAlerts:
		return e.alerts.hasFiles()
	default:
		return false
	}
}

// AppendDNS durably records DNS query log entries to the WAL and flushes to Parquet in batches.
func (e *Engine) AppendDNS(entries []model.DNSQueryEntry) error {
	if len(entries) == 0 {
		return nil
	}
	rows := make([]dnsRow, len(entries))
	for i, entry := range entries {
		rows[i] = toDNSRow(entry)
	}
	return e.dns.append(rows)
}

// AppendFlows durably records conntrack/eBPF flow log entries to the WAL and flushes to Parquet in batches.
func (e *Engine) AppendFlows(entries []model.FlowLogEntry) error {
	if len(entries) == 0 {
		return nil
	}
	rows := make([]flowRow, len(entries))
	for i, entry := range entries {
		rows[i] = toFlowRow(entry)
	}
	return e.flows.append(rows)
}

// AppendAlerts durably records alert entries to the WAL and flushes to Parquet in batches.
func (e *Engine) AppendAlerts(entries []model.AlertRecord) error {
	if len(entries) == 0 {
		return nil
	}
	rows := make([]alertRow, len(entries))
	for i, entry := range entries {
		rows[i] = toAlertRow(entry)
	}
	return e.alerts.append(rows)
}

// TailDNS returns the newest matching DNS query entries across pending WAL memory and Parquet files.
func (e *Engine) TailDNS(limit int, f DNSFilter) ([]model.DNSQueryEntry, error) {
	rows, err := e.dns.tail(limit, func(r dnsRow) bool {
		if f.ClientIP != "" && r.ClientIP != f.ClientIP {
			return false
		}
		if f.DeviceID != "" && r.DeviceID != f.DeviceID {
			return false
		}
		if f.Domain != "" && !strings.Contains(r.Domain, f.Domain) {
			return false
		}
		if f.Action != "" && r.Action != f.Action {
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	out := make([]model.DNSQueryEntry, len(rows))
	for i, r := range rows {
		out[i] = fromDNSRow(r)
	}
	return out, nil
}

// TailFlows returns the newest matching flow entries across pending WAL memory and Parquet files.
func (e *Engine) TailFlows(limit int, f FlowFilter) ([]model.FlowLogEntry, error) {
	rows, err := e.flows.tail(limit, func(r flowRow) bool {
		if f.DeviceID != "" && r.DeviceID != f.DeviceID {
			return false
		}
		if f.SrcIP != "" && r.SrcIP != f.SrcIP {
			return false
		}
		if f.DstIP != "" && r.DstIP != f.DstIP {
			return false
		}
		if f.Protocol != "" && r.Protocol != f.Protocol {
			return false
		}
		if f.SNI != "" && !strings.Contains(r.SNI, f.SNI) {
			return false
		}
		if f.Action != "" && r.Action != f.Action {
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	out := make([]model.FlowLogEntry, len(rows))
	for i, r := range rows {
		out[i] = fromFlowRow(r)
	}
	return out, nil
}

// TailAlerts returns the newest alert records across pending WAL memory and Parquet files.
func (e *Engine) TailAlerts(limit int) ([]model.AlertRecord, error) {
	rows, err := e.alerts.tail(limit, nil)
	if err != nil {
		return nil, err
	}
	out := make([]model.AlertRecord, len(rows))
	for i, r := range rows {
		out[i] = fromAlertRow(r)
	}
	return out, nil
}

// Flush compacts all pending buffers across all streams into immutable zstd-Parquet files.
func (e *Engine) Flush() error {
	if err := e.dns.flush(); err != nil {
		return err
	}
	if err := e.flows.flush(); err != nil {
		return err
	}
	return e.alerts.flush()
}

// Prune drops expired Hive day partitions across all streams relative to now.
func (e *Engine) Prune(now time.Time) (int, error) {
	now = now.UTC()
	var total int
	n, err := e.dns.prune(now.Add(-e.retentionDNS))
	total += n
	if err != nil {
		return total, err
	}
	n, err = e.flows.prune(now.Add(-e.retentionFlows))
	total += n
	if err != nil {
		return total, err
	}
	n, err = e.alerts.prune(now.Add(-e.retentionAlerts))
	total += n
	return total, err
}

// EnforceMaxBytes evicts the oldest Parquet files (flows first, then dns, then alerts)
// until total disk usage is <= maxBytes (or e.maxBytes if maxBytes <= 0).
func (e *Engine) EnforceMaxBytes(maxBytes int64) int {
	if maxBytes <= 0 {
		maxBytes = e.maxBytes
	}
	if maxBytes <= 0 {
		return 0
	}
	evicted := 0
	if e.DiskUsageBytes() > maxBytes {
		other := e.dns.diskBytes() + e.alerts.diskBytes()
		evicted += e.flows.evictOldest(maxBytes, other)
	}
	if e.DiskUsageBytes() > maxBytes {
		other := e.flows.diskBytes() + e.alerts.diskBytes()
		evicted += e.dns.evictOldest(maxBytes, other)
	}
	if e.DiskUsageBytes() > maxBytes {
		other := e.flows.diskBytes() + e.dns.diskBytes()
		evicted += e.alerts.evictOldest(maxBytes, other)
	}
	return evicted
}

// DiskUsageBytes returns exact bytes consumed on disk across all Parquet files and WALs.
func (e *Engine) DiskUsageBytes() int64 {
	return e.dns.diskBytes() + e.flows.diskBytes() + e.alerts.diskBytes()
}

// Stats returns per-stream and aggregate storage & compression metrics.
func (e *Engine) Stats() EngineStats {
	ds := e.dns.stats()
	fs := e.flows.stats()
	as := e.alerts.stats()
	return EngineStats{
		TotalBytes: ds.TotalBytes + fs.TotalBytes + as.TotalBytes,
		TotalFiles: ds.FileCount + fs.FileCount + as.FileCount,
		TotalRows:  ds.ParquetRows + fs.ParquetRows + as.ParquetRows,
		Streams: map[string]StreamStats{
			StreamDNS:    ds,
			StreamFlows:  fs,
			StreamAlerts: as,
		},
	}
}

// Start begins periodic background flushing, retention pruning, and disk-cap enforcement.
func (e *Engine) Start(ctx context.Context) {
	e.runMu.Lock()
	if e.started {
		e.runMu.Unlock()
		return
	}
	e.started = true
	e.stopCh = make(chan struct{})
	stopCh := e.stopCh
	e.runMu.Unlock()

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		flushTick := time.NewTicker(e.flushInterval)
		pruneTick := time.NewTicker(e.pruneInterval)
		defer flushTick.Stop()
		defer pruneTick.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-flushTick.C:
				if err := e.Flush(); err != nil && ctx.Err() == nil {
					e.logger.Warn("eventlog flush failed", "err", err)
				}
			case now := <-pruneTick.C:
				if _, err := e.Prune(now.UTC()); err != nil && ctx.Err() == nil {
					e.logger.Warn("eventlog prune failed", "err", err)
				}
				e.EnforceMaxBytes(e.maxBytes)
			}
		}
	}()
}

// Stop halts background flush/prune goroutines.
func (e *Engine) Stop() {
	e.runMu.Lock()
	if !e.started {
		e.runMu.Unlock()
		return
	}
	e.started = false
	close(e.stopCh)
	e.runMu.Unlock()
	e.wg.Wait()
}

// Close stops background loops, flushes all pending buffers to Parquet, and closes WAL handles.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.Stop()
	var firstErr error
	if err := e.dns.close(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := e.flows.close(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := e.alerts.close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}
