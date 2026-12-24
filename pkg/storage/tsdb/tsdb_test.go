package tsdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

func TestCompressionRatioSubBytePerSample(t *testing.T) {
	dir := t.TempDir()
	eng, err := Open(dir, Options{MaxBytes: 64 << 20})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Simulate 6 hours of realistic 10-second router telemetry across 25 devices + WAN + DNS + Host:
	// 2,160 ticks * 56 series = 120,960 samples!
	base := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	const ticks = 2160
	batch := make([]model.MetricPoint, 0, 64)

	for i := 0; i < ticks; i++ {
		ts := base.Add(time.Duration(i*10) * time.Second)
		batch = batch[:0]

		// WAN Rx/Tx bps & latency
		wanRx := 45_000_000.0 + float64((i%30)*125_000)
		wanTx := 8_200_000.0 + float64((i%15)*40_000)
		wanLat := math.Round((11.4+math.Sin(float64(i)/20.0)*1.8)*10) / 10
		batch = append(batch,
			model.MetricPoint{Timestamp: ts, Series: "wan_rx_bps", Label: "eth1", Value: wanRx},
			model.MetricPoint{Timestamp: ts, Series: "wan_tx_bps", Label: "eth1", Value: wanTx},
			model.MetricPoint{Timestamp: ts, Series: "wan_latency_ms", Label: "eth1", Value: wanLat},
			model.MetricPoint{Timestamp: ts, Series: "dns_qps", Label: "", Value: float64(12 + (i % 7))},
			model.MetricPoint{Timestamp: ts, Series: "host_cpu_pct", Label: "", Value: math.Round((4.2+float64(i%5)*0.3)*10) / 10},
			model.MetricPoint{Timestamp: ts, Series: "host_mem_pct", Label: "", Value: 38.5},
		)

		// 25 LAN devices (mix of active streaming, periodic IoT, and idle devices)
		for d := 0; d < 25; d++ {
			id := "dev-" + string(rune('a'+d))
			var rx, tx float64
			switch {
			case d < 5: // active workstations/TVs
				rx = float64(5_000_000 + ((i+d*7)%40)*100_000)
				tx = float64(400_000 + ((i+d*3)%20)*12_000)
			case d < 15: // IoT / phones with periodic small traffic
				if (i+d)%6 == 0 {
					rx = float64(8_000 + (d * 512))
					tx = float64(2_000 + (d * 256))
				}
			default: // idle devices
				rx = 0
				tx = 0
			}
			batch = append(batch,
				model.MetricPoint{Timestamp: ts, Series: "device_rx_bps", Label: id, Value: rx},
				model.MetricPoint{Timestamp: ts, Series: "device_tx_bps", Label: id, Value: tx},
			)
		}

		if err := eng.Insert(Resolution10s, batch); err != nil {
			t.Fatalf("Insert tick %d: %v", i, err)
		}
	}

	if err := eng.Flush(true); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	stats := eng.Stats()
	t.Logf("TSDB stats: samples=%d blocks=%d block_bytes=%d wal_bytes=%d bytes/sample=%.3f",
		stats.BlockSamples, stats.BlockCount, stats.BlockBytes, stats.WALBytes, stats.BytesPerSample)

	if stats.BlockSamples != ticks*56 {
		t.Fatalf("BlockSamples = %d, want %d", stats.BlockSamples, ticks*56)
	}
	if stats.BytesPerSample >= 1.0 {
		t.Fatalf("expected VictoriaMetrics-class < 1.0 bytes/sample, got %.3f bytes/sample (%d bytes for %d samples)",
			stats.BytesPerSample, stats.BlockBytes, stats.BlockSamples)
	}

	// Verify lossless query round-trip across flushed blocks.
	got, err := eng.Query(Resolution10s, "wan_latency_ms", "eth1", base, base.Add(6*time.Hour))
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got) != ticks {
		t.Fatalf("Query len = %d, want %d", len(got), ticks)
	}
	wantLast := math.Round((11.4+math.Sin(float64(ticks-1)/20.0)*1.8)*10) / 10
	if math.Abs(got[ticks-1].Value-wantLast) > 1e-9 {
		t.Fatalf("last latency = %v, want %v", got[ticks-1].Value, wantLast)
	}

	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestCompressionRatioNoisyRealisticTelemetry(t *testing.T) {
	dir := t.TempDir()
	eng, err := Open(dir, Options{MaxBytes: 64 << 20})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Simulate 6 hours of non-periodic, pseudo-random noisy 10s router telemetry
	// across 25 devices + WAN + DNS + Host (2,160 ticks * 56 series = 120,960 samples).
	rng := rand.New(rand.NewPCG(42, 1337))
	base := time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC)
	const ticks = 2160
	batch := make([]model.MetricPoint, 0, 64)

	wanRx := 48_000_000.0
	wanTx := 9_500_000.0
	wanLat := 12.0
	cpu := 6.0
	devRx := make([]float64, 25)
	devTx := make([]float64, 25)
	for d := 0; d < 5; d++ {
		devRx[d] = 4_000_000 + float64(d)*1_500_000
		devTx[d] = 350_000 + float64(d)*80_000
	}

	var wantLastWanLat float64
	for i := 0; i < ticks; i++ {
		ts := base.Add(time.Duration(i*10) * time.Second)
		batch = batch[:0]

		// Random walk + realistic per-tick jitter (non-periodic)
		wanRx = math.Max(100_000, math.Round(wanRx+float64(rng.IntN(400_001)-200_000)))
		wanTx = math.Max(50_000, math.Round(wanTx+float64(rng.IntN(80_001)-40_000)))
		wanLat = math.Max(2.0, math.Round((wanLat+(rng.Float64()-0.5)*1.6)*10)/10)
		wantLastWanLat = wanLat
		cpu = math.Min(100, math.Max(0.5, math.Round((cpu+(rng.Float64()-0.5)*1.4)*10)/10))
		qps := float64(8 + rng.IntN(35))
		mem := math.Round((38.0+float64(rng.IntN(5))*0.1)*10) / 10

		batch = append(batch,
			model.MetricPoint{Timestamp: ts, Series: "wan_rx_bps", Label: "eth1", Value: wanRx},
			model.MetricPoint{Timestamp: ts, Series: "wan_tx_bps", Label: "eth1", Value: wanTx},
			model.MetricPoint{Timestamp: ts, Series: "wan_latency_ms", Label: "eth1", Value: wanLat},
			model.MetricPoint{Timestamp: ts, Series: "dns_qps", Label: "", Value: qps},
			model.MetricPoint{Timestamp: ts, Series: "host_cpu_pct", Label: "", Value: cpu},
			model.MetricPoint{Timestamp: ts, Series: "host_mem_pct", Label: "", Value: mem},
		)

		for d := 0; d < 25; d++ {
			id := "dev-" + string(rune('a'+d))
			var rx, tx float64
			switch {
			case d < 5: // active workstations/TVs with noisy throughput jitter
				devRx[d] = math.Max(0, math.Round(devRx[d]+float64(rng.IntN(250_001)-125_000)))
				devTx[d] = math.Max(0, math.Round(devTx[d]+float64(rng.IntN(40_001)-20_000)))
				rx, tx = devRx[d], devTx[d]
			case d < 15: // IoT / phones with sporadic random bursts
				if rng.IntN(5) == 0 {
					rx = float64(1_000 + rng.IntN(32_000))
					tx = float64(500 + rng.IntN(8_000))
				}
			default: // mostly idle devices with rare heartbeats
				if rng.IntN(60) == 0 {
					rx = float64(512 + rng.IntN(2048))
					tx = float64(256 + rng.IntN(1024))
				}
			}
			batch = append(batch,
				model.MetricPoint{Timestamp: ts, Series: "device_rx_bps", Label: id, Value: rx},
				model.MetricPoint{Timestamp: ts, Series: "device_tx_bps", Label: id, Value: tx},
			)
		}

		if err := eng.Insert(Resolution10s, batch); err != nil {
			t.Fatalf("Insert tick %d: %v", i, err)
		}
	}

	if err := eng.Flush(true); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	stats := eng.Stats()
	t.Logf("Noisy TSDB stats: samples=%d blocks=%d block_bytes=%d wal_bytes=%d bytes/sample=%.3f",
		stats.BlockSamples, stats.BlockCount, stats.BlockBytes, stats.WALBytes, stats.BytesPerSample)

	if stats.BlockSamples != ticks*56 {
		t.Fatalf("BlockSamples = %d, want %d", stats.BlockSamples, ticks*56)
	}
	if stats.BytesPerSample >= 1.5 {
		t.Fatalf("expected compact noisy telemetry < 1.5 bytes/sample, got %.3f bytes/sample (%d bytes for %d samples)",
			stats.BytesPerSample, stats.BlockBytes, stats.BlockSamples)
	}

	got, err := eng.Query(Resolution10s, "wan_latency_ms", "eth1", base, base.Add(6*time.Hour))
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got) != ticks || math.Abs(got[ticks-1].Value-wantLastWanLat) > 1e-9 {
		t.Fatalf("round-trip mismatch: len=%d last=%v want=%v", len(got), got[len(got)-1].Value, wantLastWanLat)
	}

	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestWALCrashRecoveryRollupRetentionAndMaxBytesCap(t *testing.T) {
	dir := t.TempDir()
	eng, err := Open(dir, Options{
		PartitionSeconds: map[string]int64{
			Resolution10s: 600, // 10-minute blocks for fast eviction testing
			Resolution1m:  3600,
			Resolution1h:  86400,
		},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// Insert 30 minutes of 10s data (3 blocks of 10m), leaving the latest block in WAL without calling Close.
	for i := 0; i < 180; i++ {
		ts := t0.Add(time.Duration(i*10) * time.Second)
		err := eng.Insert(Resolution10s, []model.MetricPoint{
			{Timestamp: ts, Series: "wan_rx_bps", Label: "eth1", Value: float64(1000 + i*10)},
			{Timestamp: ts, Series: "ieee_float", Label: "raw", Value: math.Pi * float64(i+1) / 7.123456789},
		})
		if err != nil {
			t.Fatalf("Insert %d: %v", i, err)
		}
	}

	// Simulate an abrupt crash: append garbage torn bytes to head.wal without calling Close(), then reopen!
	walPath := filepath.Join(dir, Resolution10s, "head.wal")
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	_, _ = f.Write([]byte{0xde, 0xad, 0xbe, 0xef, 0x10, 0x00, 0x00, 0x00, 0x01, 0x02})
	_ = f.Close()

	// Reopen against the same dir and verify all 180 samples survived (both flushed blocks AND WAL head).
	eng2, err := Open(dir, Options{
		PartitionSeconds: map[string]int64{
			Resolution10s: 600,
			Resolution1m:  3600,
			Resolution1h:  86400,
		},
	})
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer eng2.Close()

	pts, err := eng2.Query(Resolution10s, "wan_rx_bps", "eth1", t0, t0.Add(time.Hour))
	if err != nil {
		t.Fatalf("Query after crash recovery: %v", err)
	}
	if len(pts) != 180 {
		t.Fatalf("recovered wan_rx_bps len = %d, want 180", len(pts))
	}
	ieeePts, err := eng2.Query(Resolution10s, "ieee_float", "raw", t0, t0.Add(time.Hour))
	if err != nil {
		t.Fatalf("Query ieee_float: %v", err)
	}
	if len(ieeePts) != 180 || ieeePts[42].Value != math.Pi*43.0/7.123456789 {
		t.Fatalf("IEEE-754 XOR fallback did not round-trip bit-exactly: got %v", ieeePts[42].Value)
	}

	// Rollup 10s -> 1m and verify 30 buckets with exact averages.
	if err := eng2.Rollup(Resolution10s, Resolution1m, 60, t0, t0.Add(time.Hour)); err != nil {
		t.Fatalf("Rollup: %v", err)
	}
	mPts, err := eng2.Query(Resolution1m, "wan_rx_bps", "eth1", t0, t0.Add(time.Hour))
	if err != nil {
		t.Fatalf("Query 1m: %v", err)
	}
	if len(mPts) != 30 {
		t.Fatalf("1m rolled len = %d, want 30", len(mPts))
	}
	// First minute has values 1000, 1010, 1020, 1030, 1040, 1050 -> avg = 1025.
	if math.Abs(mPts[0].Value-1025.0) > 1e-9 {
		t.Fatalf("first 1m bucket avg = %v, want 1025", mPts[0].Value)
	}

	// Flush all blocks and test O(1) retention pruning of the first 10 minutes.
	if err := eng2.Flush(true); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if err := eng2.Prune(Resolution10s, t0.Add(10*time.Minute)); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	afterPrune, err := eng2.Query(Resolution10s, "wan_rx_bps", "eth1", t0, t0.Add(time.Hour))
	if err != nil {
		t.Fatalf("Query after prune: %v", err)
	}
	if len(afterPrune) != 120 {
		t.Fatalf("after 10m prune len = %d, want 120", len(afterPrune))
	}

	// Test hard MaxBytes cap evicts oldest blocks cleanly.
	beforeBytes := eng2.DiskUsageBytes()
	evicted, err := eng2.EnforceMaxBytes(beforeBytes / 2)
	if err != nil {
		t.Fatalf("EnforceMaxBytes: %v", err)
	}
	if evicted == 0 || eng2.DiskUsageBytes() > beforeBytes/2 {
		t.Fatalf("EnforceMaxBytes failed: before=%d after=%d evicted=%d", beforeBytes, eng2.DiskUsageBytes(), evicted)
	}
}

func TestWALTornTailTruncatesAndSurvivesSecondCrash(t *testing.T) {
	dir := t.TempDir()
	eng1, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}

	t0 := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	if err := eng1.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: t0, Series: "wan_rx_bps", Label: "eth1", Value: 100},
	}); err != nil {
		t.Fatalf("Insert 1: %v", err)
	}

	// Simulate first crash with torn garbage bytes at tail of WAL (do not call Close).
	walPath := filepath.Join(dir, Resolution10s, "head.wal")
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	_, _ = f.Write([]byte{0xba, 0xad, 0xf0, 0x0d, 0x20, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03})
	_ = f.Close()

	// Reopen: torn tail must be truncated before opening for append.
	eng2, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	// Write a second point AFTER recovery, then simulate a SECOND crash (no Close).
	if err := eng2.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: t0.Add(10 * time.Second), Series: "wan_rx_bps", Label: "eth1", Value: 200},
	}); err != nil {
		t.Fatalf("Insert 2: %v", err)
	}

	// Reopen a third time: BOTH the pre-crash and post-recovery points must survive!
	eng3, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open 3: %v", err)
	}
	defer eng3.Close()

	pts, err := eng3.Query(Resolution10s, "wan_rx_bps", "eth1", t0.Add(-time.Minute), t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("Query after second crash: %v", err)
	}
	if len(pts) != 2 || pts[0].Value != 100 || pts[1].Value != 200 {
		t.Fatalf("expected [100, 200] after second crash, got %+v", pts)
	}
}

func TestSeqSeededOnReopenDoesNotOverwriteBlocks(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)

	eng1, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	if err := eng1.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: t0, Series: "s1", Label: "a", Value: 1},
	}); err != nil {
		t.Fatalf("Insert 1: %v", err)
	}
	if err := eng1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen and flush another block with identical MinTS/MaxTS: must get seq=2, not overwrite seq=1.
	eng2, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	if err := eng2.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: t0, Series: "s2", Label: "b", Value: 2},
	}); err != nil {
		t.Fatalf("Insert 2: %v", err)
	}
	if err := eng2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}

	eng3, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open 3: %v", err)
	}
	defer eng3.Close()

	p1, err := eng3.Query(Resolution10s, "s1", "a", t0.Add(-time.Minute), t0.Add(time.Minute))
	if err != nil || len(p1) != 1 || p1[0].Value != 1 {
		t.Fatalf("original block was overwritten or lost: pts=%+v err=%v", p1, err)
	}
	p2, err := eng3.Query(Resolution10s, "s2", "b", t0.Add(-time.Minute), t0.Add(time.Minute))
	if err != nil || len(p2) != 1 || p2[0].Value != 2 {
		t.Fatalf("second block missing: pts=%+v err=%v", p2, err)
	}
}

func TestConcurrentQueryAndEnforceMaxBytesNoDeadlockOrNotExist(t *testing.T) {
	dir := t.TempDir()
	eng, err := Open(dir, Options{
		PartitionSeconds: map[string]int64{
			Resolution10s: 60,
			Resolution1m:  60,
			Resolution1h:  60,
		},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer eng.Close()

	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 40; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		pt := []model.MetricPoint{{Timestamp: ts, Series: "wan_rx_bps", Label: "eth1", Value: float64(i)}}
		_ = eng.Insert(Resolution10s, pt)
		_ = eng.Insert(Resolution1m, pt)
	}
	if err := eng.Flush(true); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				if _, err := eng.Query(Resolution10s, "wan_rx_bps", "eth1", base, base.Add(time.Hour)); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	for g := 0; g < 3; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if _, err := eng.EnforceMaxBytes(1); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent query/evict failed: %v", err)
	}
}

func TestReadLenStringAndOpenBlockMetaOverflowBounds(t *testing.T) {
	// readLenString must reject truncated payloads instead of returning NUL-padded strings.
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(10))
	buf.WriteString("abc")
	if _, err := readLenString(bytes.NewReader(buf.Bytes())); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF for truncated length-prefixed string, got %v", err)
	}

	// openBlockMeta must reject high-bit uint64 tocOffset that would wrap negative as int64.
	badPath := filepath.Join(t.TempDir(), "bad.tsb")
	var hdr [blockHeaderSize]byte
	copy(hdr[0:5], blockMagic[:])
	binary.LittleEndian.PutUint64(hdr[33:41], ^uint64(15)) // wraps negative in signed int64
	binary.LittleEndian.PutUint32(hdr[41:45], 16)
	if err := os.WriteFile(badPath, hdr[:], 0o644); err != nil {
		t.Fatalf("write bad block: %v", err)
	}
	if _, err := openBlockMeta(badPath); err == nil {
		t.Fatalf("expected openBlockMeta to reject overflowing tocOffset")
	}
}

func TestCloseWithoutFlushPreservesChildWAL(t *testing.T) {
	var nilEng *Engine
	if err := nilEng.CloseWithoutFlush(); err != nil {
		t.Fatalf("nil CloseWithoutFlush: %v", err)
	}

	dir := t.TempDir()
	t0 := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)

	parent, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open parent: %v", err)
	}
	if err := parent.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: t0, Series: "wan_rx_bps", Label: "eth1", Value: 111},
	}); err != nil {
		t.Fatalf("parent Insert: %v", err)
	}

	// Simulate zero-downtime upgrade child taking over the same TSDB directory:
	// child replays parent's WAL, flushes into a .tsb block (creating a new head.wal),
	// and appends new data into its own head.wal.
	child, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open child: %v", err)
	}
	if err := child.Flush(true); err != nil {
		t.Fatalf("child Flush: %v", err)
	}
	if err := child.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: t0.Add(10 * time.Second), Series: "wan_rx_bps", Label: "eth1", Value: 222},
	}); err != nil {
		t.Fatalf("child Insert: %v", err)
	}

	walPath := filepath.Join(dir, Resolution10s, "head.wal")
	beforeInfo, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat child wal before parent close: %v", err)
	}
	beforeBlocks, err := filepath.Glob(filepath.Join(dir, Resolution10s, "*.tsb"))
	if err != nil {
		t.Fatalf("glob blocks before parent close: %v", err)
	}

	// Parent shuts down without flushing: must NOT write blocks or unlink/replace child's head.wal.
	if err := parent.CloseWithoutFlush(); err != nil {
		t.Fatalf("parent CloseWithoutFlush: %v", err)
	}

	afterInfo, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat child wal after parent close: %v", err)
	}
	if !os.SameFile(beforeInfo, afterInfo) || beforeInfo.Size() != afterInfo.Size() {
		t.Fatalf("parent CloseWithoutFlush replaced or modified child WAL: before=%d after=%d", beforeInfo.Size(), afterInfo.Size())
	}
	afterBlocks, err := filepath.Glob(filepath.Join(dir, Resolution10s, "*.tsb"))
	if err != nil {
		t.Fatalf("glob blocks after parent close: %v", err)
	}
	if len(afterBlocks) != len(beforeBlocks) {
		t.Fatalf("parent CloseWithoutFlush wrote unexpected blocks: before=%v after=%v", beforeBlocks, afterBlocks)
	}

	if err := child.Close(); err != nil {
		t.Fatalf("child Close: %v", err)
	}

	reopened, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer reopened.Close()

	pts, err := reopened.Query(Resolution10s, "wan_rx_bps", "eth1", t0.Add(-time.Minute), t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(pts) != 2 || pts[0].Value != 111 || pts[1].Value != 222 {
		t.Fatalf("expected [111, 222] after child takeover, got %+v", pts)
	}
}

func TestWALAppendBatchWriteErrorDoesNotAdvanceSize(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "head.wal")
	w, err := openWAL(walPath)
	if err != nil {
		t.Fatalf("openWAL: %v", err)
	}
	t0 := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	if err := w.appendBatch([]model.MetricPoint{
		{Timestamp: t0, Series: "s", Label: "l", Value: 42},
	}); err != nil {
		t.Fatalf("first appendBatch: %v", err)
	}
	prevSize := w.size

	// Swap in a read-only fd on the same file so Write fails deterministically.
	_ = w.f.Close()
	ro, err := os.Open(walPath)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	w.f = ro
	defer func() { _ = w.f.Close() }()

	if err := w.appendBatch([]model.MetricPoint{
		{Timestamp: t0.Add(10 * time.Second), Series: "s", Label: "l", Value: 99},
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
	pts, validOff, err := replayWAL(walPath)
	if err != nil {
		t.Fatalf("replayWAL: %v", err)
	}
	if len(pts) != 1 || pts[0].Value != 42 || validOff != prevSize {
		t.Fatalf("unexpected replay after failed write: pts=%+v validOff=%d wantOff=%d", pts, validOff, prevSize)
	}
}

func TestDecodeValuesRejectsInvalidPayloadsBeforeAllocation(t *testing.T) {
	huge := math.MaxInt
	cases := []struct {
		name  string
		src   []byte
		count int
	}{
		{name: "const truncated 0 bytes", src: []byte{valEncConst}, count: huge},
		{name: "const truncated 7 bytes", src: []byte{valEncConst, 1, 2, 3, 4, 5, 6, 7}, count: huge},
		{name: "xor truncated header", src: []byte{valEncFloatXOR, 1, 2, 3}, count: huge},
		{name: "xor huge count overflow", src: append([]byte{valEncFloatXOR}, make([]byte, 16)...), count: huge},
		{name: "xor short body", src: append([]byte{valEncFloatXOR}, make([]byte, 15)...), count: 2},
		{name: "decimal delta empty body", src: []byte{valEncDecimalDelta}, count: huge},
		{name: "decimal delta 1-byte body", src: []byte{valEncDecimalDelta, 0}, count: huge},
		{name: "decimal delta bad scale", src: []byte{valEncDecimalDelta, 99, 0}, count: huge},
		{name: "decimal delta huge count", src: []byte{valEncDecimalDelta, 0, 2, 2}, count: huge},
		{name: "decimal dod empty body", src: []byte{valEncDecimalDoD}, count: huge},
		{name: "decimal dod 1-byte body", src: []byte{valEncDecimalDoD, 0}, count: huge},
		{name: "decimal dod bad scale", src: []byte{valEncDecimalDoD, 99, 0}, count: huge},
		{name: "decimal dod huge count", src: []byte{valEncDecimalDoD, 0, 2, 2}, count: huge},
		{name: "unknown mode huge count", src: []byte{0xff, 0, 1, 2, 3, 4, 5, 6, 7}, count: huge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeValues(tc.src, tc.count); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestInheritedOpenPreservesTmpAndCloseWithoutFlushKeepsParentWAL(t *testing.T) {
	dir := t.TempDir()
	parent, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("parent Open: %v", err)
	}
	defer parent.Close()

	now := time.Now().UTC().Truncate(10 * time.Second)
	if err := parent.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: now, Series: "wan_rx_bps", Label: "eth0", Value: 1000},
	}); err != nil {
		t.Fatalf("parent Insert: %v", err)
	}

	// Simulate an in-flight parent .tmp file and capture parent's head.wal stat.
	tmpPath := filepath.Join(dir, Resolution10s, "in-flight.tmp")
	if err := os.WriteFile(tmpPath, []byte("parent-in-flight"), 0o644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	walPath := filepath.Join(dir, Resolution10s, "head.wal")
	walBefore, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat wal before: %v", err)
	}

	// Inherited child opens the same dir, then rolls back before ready via CloseWithoutFlush.
	child, err := Open(dir, Options{Inherited: true})
	if err != nil {
		t.Fatalf("child Open(Inherited): %v", err)
	}
	if _, err := os.Stat(tmpPath); err != nil {
		t.Fatalf("Inherited Open must not remove parent's .tmp file: %v", err)
	}
	if err := child.CloseWithoutFlush(); err != nil {
		t.Fatalf("child CloseWithoutFlush: %v", err)
	}

	// Parent's head.wal inode must remain identical so subsequent parent writes are durable.
	walAfter, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat wal after: %v", err)
	}
	if !os.SameFile(walBefore, walAfter) {
		t.Fatalf("child CloseWithoutFlush replaced parent's head.wal inode")
	}

	if err := parent.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: now.Add(10 * time.Second), Series: "wan_rx_bps", Label: "eth0", Value: 2000},
	}); err != nil {
		t.Fatalf("parent Insert after child rollback: %v", err)
	}
	if err := parent.Close(); err != nil {
		t.Fatalf("parent Close: %v", err)
	}

	reopened, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	pts, err := reopened.Query(Resolution10s, "wan_rx_bps", "eth0", now.Add(-time.Minute), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(pts) != 2 {
		t.Fatalf("expected 2 durable parent points after child rollback, got %d: %+v", len(pts), pts)
	}
}

func TestReloadPicksUpParentFlushAndLiveWALInode(t *testing.T) {
	dir := t.TempDir()
	parent, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("parent Open: %v", err)
	}

	now := time.Now().UTC().Truncate(10 * time.Second)
	if err := parent.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: now, Series: "wan_rx_bps", Label: "eth0", Value: 100},
	}); err != nil {
		t.Fatalf("parent Insert 1: %v", err)
	}

	// Child opens inherited while parent is still alive.
	child, err := Open(dir, Options{Inherited: true})
	if err != nil {
		t.Fatalf("child Open(Inherited): %v", err)
	}

	// Parent flushes a .tsb block (replacing head.wal inode) and appends another point,
	// then exits via CloseWithoutFlush (mirroring upgrade drain).
	if err := parent.Flush(true); err != nil {
		t.Fatalf("parent Flush: %v", err)
	}
	if err := parent.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: now.Add(10 * time.Second), Series: "wan_rx_bps", Label: "eth0", Value: 200},
	}); err != nil {
		t.Fatalf("parent Insert 2: %v", err)
	}
	if err := parent.CloseWithoutFlush(); err != nil {
		t.Fatalf("parent CloseWithoutFlush: %v", err)
	}

	// Child reloads after parent exit, then writes a new point and crashes (CloseWithoutFlush).
	if err := child.Reload(); err != nil {
		t.Fatalf("child Reload: %v", err)
	}
	if err := child.Insert(Resolution10s, []model.MetricPoint{
		{Timestamp: now.Add(20 * time.Second), Series: "wan_rx_bps", Label: "eth0", Value: 300},
	}); err != nil {
		t.Fatalf("child Insert: %v", err)
	}
	if err := child.CloseWithoutFlush(); err != nil {
		t.Fatalf("child CloseWithoutFlush: %v", err)
	}

	// Reopening from disk must see ALL 3 points (parent .tsb block + parent late WAL + child WAL)!
	reopened, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	pts, err := reopened.Query(Resolution10s, "wan_rx_bps", "eth0", now.Add(-time.Minute), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(pts) != 3 || pts[0].Value != 100 || pts[1].Value != 200 || pts[2].Value != 300 {
		t.Fatalf("expected [100, 200, 300] after Reload handoff, got %+v", pts)
	}
}
