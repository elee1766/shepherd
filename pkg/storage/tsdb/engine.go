package tsdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

const (
	Resolution10s = "10s"
	Resolution1m  = "1m"
	Resolution1h  = "1h"

	DefaultMaxBytes int64 = 256 << 20 // 256 MiB hard disk ceiling
)

// Options configures an embedded columnar+zstd TSDB Engine.
type Options struct {
	// MaxBytes is the hard disk ceiling across all tiers (<=0 uses DefaultMaxBytes).
	MaxBytes int64
	// PartitionSeconds overrides the immutable block partition size per resolution (optional).
	PartitionSeconds map[string]int64
	// Inherited skips destructive startup cleanup (deleting *.tmp files and truncating
	// head.wal) while a parent process may still be actively writing during upgrade handoff.
	Inherited bool
}

// EngineStats summarizes on-disk storage efficiency across all resolutions.
type EngineStats struct {
	TotalBytes     int64   `json:"total_bytes"`
	BlockBytes     int64   `json:"block_bytes"`
	WALBytes       int64   `json:"wal_bytes"`
	BlockCount     int     `json:"block_count"`
	BlockSamples   uint64  `json:"block_samples"`
	HeadSamples    uint64  `json:"head_samples"`
	BytesPerSample float64 `json:"bytes_per_sample"`
}

type tier struct {
	name        string
	dir         string
	partSec     int64
	mu          sync.RWMutex
	wal         *walFile
	head        map[seriesKey][]sample // unflushed recent points
	headMaxPart int64                  // highest partition ID seen in head
	blocks      []*blockMeta           // immutable .tsb files sorted by MinTS
	seq         uint64
}

// Engine is an embedded pure-Go columnar delta+zstd time-series database with
// immutable time-partitioned blocks, crash-safe WAL, O(1) file-based retention,
// and a hard MaxBytes disk cap.
type Engine struct {
	dir      string
	maxBytes int64
	tiers    map[string]*tier
	evictMu  sync.Mutex
}

func defaultPartitionSeconds(res string) int64 {
	switch res {
	case Resolution10s:
		return 2 * 3600 // 2h blocks (720 samples/series)
	case Resolution1m:
		return 24 * 3600 // 24h blocks (1440 samples/series)
	case Resolution1h:
		return 24 * 3600 // 24h blocks (24 samples/series, 1-day retention granularity)
	default:
		return 2 * 3600
	}
}

func Open(dir string, opts Options) (*Engine, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("tsdb: mkdir %s: %w", dir, err)
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	eng := &Engine{
		dir:      dir,
		maxBytes: maxBytes,
		tiers:    make(map[string]*tier, 3),
	}

	for _, res := range []string{Resolution10s, Resolution1m, Resolution1h} {
		partSec := defaultPartitionSeconds(res)
		if opts.PartitionSeconds != nil && opts.PartitionSeconds[res] > 0 {
			partSec = opts.PartitionSeconds[res]
		}
		t, err := openTier(filepath.Join(dir, res), res, partSec, opts.Inherited)
		if err != nil {
			_ = eng.CloseWithoutFlush()
			return nil, err
		}
		eng.tiers[res] = t
	}
	return eng, nil
}

func openTier(dir, name string, partSec int64, inherited bool) (*tier, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	var blocks []*blockMeta
	var maxSeq uint64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(dir, e.Name())
		if strings.HasSuffix(e.Name(), ".tmp") {
			if !inherited {
				_ = os.Remove(full)
			}
			continue
		}
		if !strings.HasSuffix(e.Name(), ".tsb") {
			continue
		}
		if seq := parseSeqSuffix(e.Name(), ".tsb"); seq > maxSeq {
			maxSeq = seq
		}
		bm, err := openBlockMeta(full)
		if err != nil {
			// Skip corrupted orphan block rather than bricking router boot.
			continue
		}
		blocks = append(blocks, bm)
	}
	sort.Slice(blocks, func(i, j int) bool {
		if blocks[i].MinTS != blocks[j].MinTS {
			return blocks[i].MinTS < blocks[j].MinTS
		}
		return blocks[i].Path < blocks[j].Path
	})

	walPath := filepath.Join(dir, "head.wal")
	replayed, validOff, err := replayWAL(walPath)
	if err != nil {
		return nil, err
	}
	if !inherited {
		if err := truncateAndSyncWAL(walPath, validOff); err != nil {
			return nil, err
		}
	}
	wal, err := openWAL(walPath)
	if err != nil {
		return nil, err
	}

	t := &tier{
		name:    name,
		dir:     dir,
		partSec: partSec,
		wal:     wal,
		head:    make(map[seriesKey][]sample),
		blocks:  blocks,
		seq:     maxSeq,
	}
	for _, p := range replayed {
		ts := p.Timestamp.UTC().Unix()
		key := seriesKey{Series: p.Series, Label: p.Label}
		t.head[key] = append(t.head[key], sample{TS: ts, Value: p.Value})
		if pid := ts / partSec; pid > t.headMaxPart {
			t.headMaxPart = pid
		}
	}
	return t, nil
}

func (e *Engine) tier(res string) (*tier, error) {
	t, ok := e.tiers[res]
	if !ok {
		return nil, fmt.Errorf("tsdb: invalid resolution %q", res)
	}
	return t, nil
}

// Insert appends metric points to the tier's crash-safe WAL and in-memory head,
// automatically flushing completed time partitions into compressed .tsb blocks.
func (e *Engine) Insert(resolution string, points []model.MetricPoint) error {
	if len(points) == 0 {
		return nil
	}
	t, err := e.tier(resolution)
	if err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.wal.appendBatch(points); err != nil {
		return err
	}

	shouldFlush := false
	for _, p := range points {
		ts := p.Timestamp.UTC().Unix()
		key := seriesKey{Series: p.Series, Label: p.Label}
		t.head[key] = append(t.head[key], sample{TS: ts, Value: p.Value})
		pid := ts / t.partSec
		if t.headMaxPart > 0 && pid > t.headMaxPart {
			shouldFlush = true
		}
		if pid > t.headMaxPart {
			t.headMaxPart = pid
		}
	}
	if shouldFlush {
		if err := t.flushLocked(false); err != nil {
			return err
		}
	}
	return nil
}

// Query returns sorted, deduplicated metric points in [from, to] for the given resolution/series/label.
func (e *Engine) Query(resolution, series, label string, from, to time.Time) ([]model.MetricPoint, error) {
	t, err := e.tier(resolution)
	if err != nil {
		return nil, err
	}
	fromTS := from.UTC().Unix()
	toTS := to.UTC().Unix()

	t.mu.RLock()
	blocksSnap := append([]*blockMeta(nil), t.blocks...)
	headMatches := make(map[seriesKey][]sample)
	for k, pts := range t.head {
		if series != "" && k.Series != series {
			continue
		}
		if label != "" && k.Label != label {
			continue
		}
		for _, p := range pts {
			if p.TS >= fromTS && p.TS <= toTS {
				headMatches[k] = append(headMatches[k], p)
			}
		}
	}
	t.mu.RUnlock()

	merged := make(map[seriesKey][]sample)
	for _, bm := range blocksSnap {
		if bm.MaxTS < fromTS || bm.MinTS > toTS {
			continue
		}
		resMap, err := queryBlock(bm, series, label, fromTS, toTS)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		for k, pts := range resMap {
			merged[k] = append(merged[k], pts...)
		}
	}
	for k, pts := range headMatches {
		merged[k] = append(merged[k], pts...)
	}

	out := make([]model.MetricPoint, 0)
	for k, pts := range merged {
		clean := dedupeSortSamples(pts)
		for _, p := range clean {
			out = append(out, model.MetricPoint{
				Timestamp: unixTimeUTC(p.TS),
				Series:    k.Series,
				Label:     k.Label,
				Value:     p.Value,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		if out[i].Series != out[j].Series {
			return out[i].Series < out[j].Series
		}
		return out[i].Label < out[j].Label
	})
	return out, nil
}

// Rollup downsamples points in [from, to] from srcRes into bucketSec averages in dstRes.
func (e *Engine) Rollup(srcRes, dstRes string, bucketSec int64, from, to time.Time) error {
	if bucketSec <= 0 {
		return fmt.Errorf("tsdb: invalid bucketSec %d", bucketSec)
	}
	pts, err := e.Query(srcRes, "", "", from, to)
	if err != nil {
		return err
	}
	if len(pts) == 0 {
		return nil
	}

	type bucketKey struct {
		series string
		label  string
		bucket int64
	}
	type agg struct {
		sum   float64
		count int
	}
	buckets := make(map[bucketKey]agg)
	for _, p := range pts {
		b := (p.Timestamp.UTC().Unix() / bucketSec) * bucketSec
		k := bucketKey{series: p.Series, label: p.Label, bucket: b}
		a := buckets[k]
		a.sum += p.Value
		a.count++
		buckets[k] = a
	}

	rolled := make([]model.MetricPoint, 0, len(buckets))
	for k, a := range buckets {
		rolled = append(rolled, model.MetricPoint{
			Timestamp: unixTimeUTC(k.bucket),
			Series:    k.series,
			Label:     k.label,
			Value:     a.sum / float64(a.count),
		})
	}
	sort.Slice(rolled, func(i, j int) bool {
		return rolled[i].Timestamp.Before(rolled[j].Timestamp)
	})
	return e.Insert(dstRes, rolled)
}

// Flush writes completed time partitions across all tiers to immutable compressed .tsb blocks.
// If flushActive is true, active in-progress partitions are also compacted into blocks.
func (e *Engine) Flush(flushActive bool) error {
	for _, res := range []string{Resolution10s, Resolution1m, Resolution1h} {
		t := e.tiers[res]
		t.mu.Lock()
		err := t.flushLocked(flushActive)
		t.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func (t *tier) flushLocked(flushActive bool) error {
	if len(t.head) == 0 {
		return nil
	}

	// Group head points by partition ID.
	byPart := make(map[int64]map[seriesKey][]sample)
	for k, pts := range t.head {
		for _, p := range pts {
			pid := p.TS / t.partSec
			m := byPart[pid]
			if m == nil {
				m = make(map[seriesKey][]sample)
				byPart[pid] = m
			}
			m[k] = append(m[k], p)
		}
	}

	pids := make([]int64, 0, len(byPart))
	for pid := range byPart {
		if flushActive || pid < t.headMaxPart {
			pids = append(pids, pid)
		}
	}
	if len(pids) == 0 {
		return nil
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })

	flushed := make(map[int64]struct{}, len(pids))
	var flushErr error
	for _, pid := range pids {
		partData := byPart[pid]
		var minTS, maxTS int64 = 1<<62 - 1, -(1 << 62)
		for _, pts := range partData {
			for _, p := range pts {
				if p.TS < minTS {
					minTS = p.TS
				}
				if p.TS > maxTS {
					maxTS = p.TS
				}
			}
		}
		t.seq++
		fname := fmt.Sprintf("%012d-%012d-%06d.tsb", minTS, maxTS, t.seq)
		bm, err := writeBlock(filepath.Join(t.dir, fname), partData)
		if err != nil {
			flushErr = err
			break
		}
		t.blocks = append(t.blocks, bm)
		flushed[pid] = struct{}{}
	}
	if len(flushed) == 0 {
		return flushErr
	}

	sort.Slice(t.blocks, func(i, j int) bool {
		if t.blocks[i].MinTS != t.blocks[j].MinTS {
			return t.blocks[i].MinTS < t.blocks[j].MinTS
		}
		return t.blocks[i].Path < t.blocks[j].Path
	})

	// Retain only unflushed partitions in head and rewrite WAL cleanly.
	newHead := make(map[seriesKey][]sample)
	var remaining []model.MetricPoint
	for pid, partData := range byPart {
		if _, ok := flushed[pid]; ok {
			continue
		}
		for k, pts := range partData {
			newHead[k] = append(newHead[k], pts...)
			for _, p := range pts {
				remaining = append(remaining, model.MetricPoint{
					Timestamp: unixTimeUTC(p.TS),
					Series:    k.Series,
					Label:     k.Label,
					Value:     p.Value,
				})
			}
		}
	}
	t.head = newHead
	walErr := t.wal.reset(remaining)
	if flushErr != nil {
		return flushErr
	}
	return walErr
}

// Prune drops expired immutable .tsb blocks in O(1) via os.Remove and trims expired head samples.
func (e *Engine) Prune(resolution string, before time.Time) error {
	t, err := e.tier(resolution)
	if err != nil {
		return err
	}
	cutoff := before.UTC().Unix()

	t.mu.Lock()
	defer t.mu.Unlock()

	keptBlocks := t.blocks[:0]
	for _, bm := range t.blocks {
		if bm.MaxTS < cutoff {
			_ = os.Remove(bm.Path)
			continue
		}
		keptBlocks = append(keptBlocks, bm)
	}
	t.blocks = keptBlocks

	// Trim expired head points if any.
	headChanged := false
	newHead := make(map[seriesKey][]sample, len(t.head))
	var remaining []model.MetricPoint
	for k, pts := range t.head {
		var kept []sample
		for _, p := range pts {
			if p.TS >= cutoff {
				kept = append(kept, p)
				remaining = append(remaining, model.MetricPoint{
					Timestamp: unixTimeUTC(p.TS),
					Series:    k.Series,
					Label:     k.Label,
					Value:     p.Value,
				})
			} else {
				headChanged = true
			}
		}
		if len(kept) > 0 {
			newHead[k] = kept
		}
	}
	if headChanged {
		t.head = newHead
		if err := t.wal.reset(remaining); err != nil {
			return err
		}
	}
	return nil
}

// EnforceMaxBytes evicts the oldest immutable blocks (starting with 10s, then 1m, then 1h)
// until total TSDB disk usage is strictly <= maxBytes (or e.maxBytes if maxBytes <= 0).
func (e *Engine) EnforceMaxBytes(maxBytes int64) (int, error) {
	if maxBytes <= 0 {
		maxBytes = e.maxBytes
	}
	if maxBytes <= 0 {
		return 0, nil
	}

	e.evictMu.Lock()
	defer e.evictMu.Unlock()

	evicted := 0
	for _, res := range []string{Resolution10s, Resolution1m, Resolution1h} {
		otherBytes := e.diskUsageExcluding(res)
		t := e.tiers[res]
		t.mu.Lock()
		for len(t.blocks) > 0 && otherBytes+t.diskBytesLocked() > maxBytes {
			oldest := t.blocks[0]
			_ = os.Remove(oldest.Path)
			t.blocks = t.blocks[1:]
			evicted++
		}
		t.mu.Unlock()
		if e.DiskUsageBytes() <= maxBytes {
			break
		}
	}
	return evicted, nil
}

// MaxTimestamp returns the highest sample timestamp present in the given resolution tier
// across both immutable blocks and the in-memory head.
func (e *Engine) MaxTimestamp(resolution string) (time.Time, bool) {
	t, err := e.tier(resolution)
	if err != nil {
		return time.Time{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	var maxTS int64
	found := false
	for _, bm := range t.blocks {
		if !found || bm.MaxTS > maxTS {
			maxTS = bm.MaxTS
			found = true
		}
	}
	for _, pts := range t.head {
		for _, p := range pts {
			if !found || p.TS > maxTS {
				maxTS = p.TS
				found = true
			}
		}
	}
	if !found {
		return time.Time{}, false
	}
	return unixTimeUTC(maxTS), true
}

func parseSeqSuffix(name, ext string) uint64 {
	base := strings.TrimSuffix(name, ext)
	idx := strings.LastIndexByte(base, '-')
	if idx < 0 || idx+1 >= len(base) {
		return 0
	}
	seq, err := strconv.ParseUint(base[idx+1:], 10, 64)
	if err != nil {
		return 0
	}
	return seq
}

func (t *tier) diskBytesLocked() int64 {
	var total int64
	for _, bm := range t.blocks {
		total += bm.SizeBytes
	}
	if t.wal != nil {
		total += t.wal.size
	}
	return total
}

func (e *Engine) diskUsageExcluding(skipRes string) int64 {
	var total int64
	for res, t := range e.tiers {
		if res == skipRes {
			continue
		}
		t.mu.RLock()
		total += t.diskBytesLocked()
		t.mu.RUnlock()
	}
	return total
}

// DiskUsageBytes returns exact bytes consumed on disk across all .tsb blocks and WAL files.
func (e *Engine) DiskUsageBytes() int64 {
	return e.diskUsageExcluding("")
}

// Stats reports block counts, sample counts, total disk bytes, and bytes/sample compression ratio.
func (e *Engine) Stats() EngineStats {
	var st EngineStats
	for _, res := range []string{Resolution10s, Resolution1m, Resolution1h} {
		t := e.tiers[res]
		t.mu.RLock()
		for _, bm := range t.blocks {
			st.BlockBytes += bm.SizeBytes
			st.BlockSamples += bm.SampleCount
			st.BlockCount++
		}
		if t.wal != nil {
			st.WALBytes += t.wal.size
		}
		for _, pts := range t.head {
			st.HeadSamples += uint64(len(pts))
		}
		t.mu.RUnlock()
	}
	st.TotalBytes = st.BlockBytes + st.WALBytes
	if st.BlockSamples > 0 {
		st.BytesPerSample = float64(st.BlockBytes) / float64(st.BlockSamples)
	}
	return st
}

// Close flushes all active head partitions into compressed .tsb blocks and closes WAL handles.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	var firstErr error
	for _, res := range []string{Resolution10s, Resolution1m, Resolution1h} {
		t, ok := e.tiers[res]
		if !ok {
			continue
		}
		t.mu.Lock()
		if err := t.flushLocked(true); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := t.wal.close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.mu.Unlock()
	}
	return firstErr
}

// CloseWithoutFlush closes WAL file handles without flushing head partitions or
// rewriting/renaming head.wal. Used by a parent daemon shutting down after handing
// off to a READY zero-downtime upgrade child so it never unlinks or replaces the
// child's WAL.
func (e *Engine) CloseWithoutFlush() error {
	if e == nil {
		return nil
	}
	var firstErr error
	for _, res := range []string{Resolution10s, Resolution1m, Resolution1h} {
		t, ok := e.tiers[res]
		if !ok {
			continue
		}
		t.mu.Lock()
		if err := t.wal.close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.mu.Unlock()
	}
	return firstErr
}

// Reload re-scans on-disk .tsb blocks, removes orphan *.tmp files, replays the
// current head.wal, and reopens head.wal on the live inode across all tiers.
// Used by an inherited upgrade child once the parent daemon has exited so any
// late parent writes/flushes are visible and child writes never go to an unlinked WAL.
func (e *Engine) Reload() error {
	if e == nil {
		return nil
	}
	for _, res := range []string{Resolution10s, Resolution1m, Resolution1h} {
		t, ok := e.tiers[res]
		if !ok {
			continue
		}
		t.mu.Lock()
		fresh, err := openTier(t.dir, t.name, t.partSec, false)
		if err != nil {
			t.mu.Unlock()
			return err
		}
		oldWAL := t.wal
		t.wal = fresh.wal
		t.head = fresh.head
		t.headMaxPart = fresh.headMaxPart
		t.blocks = fresh.blocks
		t.seq = fresh.seq
		t.mu.Unlock()
		if oldWAL != nil {
			_ = oldWAL.close()
		}
	}
	return nil
}

func unixTimeUTC(sec int64) time.Time {
	return time.Unix(sec, 0).UTC()
}
