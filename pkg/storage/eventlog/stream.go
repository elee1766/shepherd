package eventlog

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
)

type timestampedRow interface {
	timestampMicros() int64
}

type fileMeta struct {
	Path      string
	Day       string // YYYY-MM-DD (UTC)
	RowCount  int64
	SizeBytes int64
}

// StreamStats summarizes on-disk storage and compression efficiency for one event stream.
type StreamStats struct {
	Stream       string  `json:"stream"`
	FileCount    int     `json:"file_count"`
	ParquetRows  int64   `json:"parquet_rows"`
	PendingRows  int     `json:"pending_rows"`
	ParquetBytes int64   `json:"parquet_bytes"`
	WALBytes     int64   `json:"wal_bytes"`
	TotalBytes   int64   `json:"total_bytes"`
	BytesPerRow  float64 `json:"bytes_per_row"`
}

type stream[R timestampedRow] struct {
	name      string
	dir       string
	flushRows int
	zstdLevel zstd.Level

	mu      sync.RWMutex
	wal     *walFile[R]
	pending []R
	files   []fileMeta // sorted chronologically by (Day, Path)
	seq     uint64
}

func openStream[R timestampedRow](dir, name string, flushRows int, level zstd.Level) (*stream[R], error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("eventlog: mkdir %s: %w", dir, err)
	}
	if flushRows <= 0 {
		flushRows = DefaultFlushRows
	}

	var files []fileMeta
	var maxSeq uint64
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "dt=") {
			continue
		}
		day := strings.TrimPrefix(e.Name(), "dt=")
		if _, err := time.Parse("2006-01-02", day); err != nil {
			continue
		}
		partDir := filepath.Join(dir, e.Name())
		partEntries, err := os.ReadDir(partDir)
		if err != nil {
			continue
		}
		for _, pe := range partEntries {
			if pe.IsDir() {
				continue
			}
			full := filepath.Join(partDir, pe.Name())
			if strings.HasSuffix(pe.Name(), ".tmp") {
				_ = os.Remove(full)
				continue
			}
			if !strings.HasSuffix(pe.Name(), ".parquet") {
				continue
			}
			if seq := parseSeqSuffix(pe.Name(), ".parquet"); seq > maxSeq {
				maxSeq = seq
			}
			fm, err := inspectParquetFile(full, day)
			if err != nil {
				continue
			}
			files = append(files, fm)
		}
	}
	sortFiles(files)

	walPath := filepath.Join(dir, "head.wal")
	replayed, validOff, err := replayWAL[R](walPath)
	if err != nil {
		return nil, fmt.Errorf("eventlog: replay %s wal: %w", name, err)
	}
	if err := truncateAndSyncWAL(walPath, validOff); err != nil {
		return nil, fmt.Errorf("eventlog: truncate %s wal: %w", name, err)
	}
	wal, err := openWAL[R](walPath)
	if err != nil {
		return nil, fmt.Errorf("eventlog: open %s wal: %w", name, err)
	}

	return &stream[R]{
		name:      name,
		dir:       dir,
		flushRows: flushRows,
		zstdLevel: level,
		wal:       wal,
		pending:   replayed,
		files:     files,
		seq:       maxSeq,
	}, nil
}

func inspectParquetFile(path, day string) (fileMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return fileMeta{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fileMeta{}, err
	}
	pf, err := parquet.OpenFile(f, fi.Size())
	if err != nil {
		return fileMeta{}, err
	}
	return fileMeta{
		Path:      path,
		Day:       day,
		RowCount:  pf.NumRows(),
		SizeBytes: fi.Size(),
	}, nil
}

func sortFiles(files []fileMeta) {
	sort.Slice(files, func(i, j int) bool {
		if files[i].Day != files[j].Day {
			return files[i].Day < files[j].Day
		}
		return files[i].Path < files[j].Path
	})
}

func (s *stream[R]) append(rows []R) error {
	if len(rows) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.wal.appendBatch(rows); err != nil {
		return err
	}
	s.pending = append(s.pending, rows...)
	if len(s.pending) >= s.flushRows {
		return s.flushLocked()
	}
	return nil
}

func (s *stream[R]) flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked()
}

func (s *stream[R]) flushLocked() error {
	if len(s.pending) == 0 {
		return nil
	}

	// Group pending rows by UTC day for Hive-partitioned directories (dt=YYYY-MM-DD).
	byDay := make(map[string][]R)
	for _, r := range s.pending {
		day := time.UnixMicro(r.timestampMicros()).UTC().Format("2006-01-02")
		byDay[day] = append(byDay[day], r)
	}

	days := make([]string, 0, len(byDay))
	for d := range byDay {
		days = append(days, d)
	}
	sort.Strings(days)

	flushedDays := make(map[string]struct{}, len(days))
	var flushErr error
	for _, day := range days {
		rows := byDay[day]
		sort.SliceStable(rows, func(i, j int) bool {
			return rows[i].timestampMicros() < rows[j].timestampMicros()
		})

		partDir := filepath.Join(s.dir, "dt="+day)
		if err := os.MkdirAll(partDir, 0o755); err != nil {
			flushErr = err
			break
		}

		s.seq++
		firstTS := time.UnixMicro(rows[0].timestampMicros()).UTC()
		fname := fmt.Sprintf("%02d-%013d-%06d.parquet", firstTS.Hour(), firstTS.UnixMilli(), s.seq)
		finalPath := filepath.Join(partDir, fname)

		size, err := writeParquetFile(finalPath, rows, s.zstdLevel)
		if err != nil {
			flushErr = err
			break
		}
		s.files = append(s.files, fileMeta{
			Path:      finalPath,
			Day:       day,
			RowCount:  int64(len(rows)),
			SizeBytes: size,
		})
		flushedDays[day] = struct{}{}
	}
	if len(flushedDays) > 0 {
		sortFiles(s.files)
	}
	if flushErr != nil {
		if len(flushedDays) > 0 {
			var rem []R
			for _, day := range days {
				if _, ok := flushedDays[day]; !ok {
					rem = append(rem, byDay[day]...)
				}
			}
			s.pending = rem
			_ = s.wal.reset(rem)
		}
		return flushErr
	}

	s.pending = nil
	return s.wal.reset(nil)
}

func writeParquetFile[R timestampedRow](path string, rows []R, level zstd.Level) (int64, error) {
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}

	codec := &zstd.Codec{Level: level}
	w := parquet.NewGenericWriter[R](f,
		parquet.Compression(codec),
		parquet.CreatedBy("shepherd", "1", ""),
		parquet.MaxRowsPerRowGroup(65536),
		parquet.SortingWriterConfig(parquet.SortingColumns(parquet.Ascending("ts"))),
	)

	if _, err := w.Write(rows); err != nil {
		_ = w.Close()
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := w.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	size := fi.Size()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	return size, nil
}

// tail returns up to limit newest matching rows across pending memory and flushed Parquet files,
// ordered newest-first.
func (s *stream[R]) tail(limit int, match func(R) bool) ([]R, error) {
	if limit <= 0 {
		limit = 100
	}

	s.mu.RLock()
	pendingSnap := append([]R(nil), s.pending...)
	filesSnap := append([]fileMeta(nil), s.files...)
	s.mu.RUnlock()

	out := make([]R, 0, min(limit, len(pendingSnap)+64))

	// Scan pending rows newest-first (sorted descending by timestamp).
	sort.SliceStable(pendingSnap, func(i, j int) bool {
		return pendingSnap[i].timestampMicros() > pendingSnap[j].timestampMicros()
	})
	for _, r := range pendingSnap {
		if match == nil || match(r) {
			out = append(out, r)
			if len(out) >= limit {
				return out, nil
			}
		}
	}

	// Spill into flushed Parquet files from newest to oldest.
	for i := len(filesSnap) - 1; i >= 0 && len(out) < limit; i-- {
		rows, err := readParquetFile[R](filesSnap[i].Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return out, err
		}
		for j := len(rows) - 1; j >= 0 && len(out) < limit; j-- {
			if match == nil || match(rows[j]) {
				out = append(out, rows[j])
			}
		}
	}
	return out, nil
}

func readParquetFile[R timestampedRow](path string) ([]R, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	pf, err := parquet.OpenFile(f, fi.Size())
	if err != nil {
		return nil, err
	}

	r := parquet.NewGenericReader[R](pf)
	defer r.Close()

	total := int(pf.NumRows())
	out := make([]R, 0, total)
	buf := make([]R, min(max(total, 1), 4096))
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// prune drops whole Hive day partitions (dt=YYYY-MM-DD) whose entire day ended
// at or before `before` in O(1) via os.RemoveAll, and trims expired pending rows.
func (s *stream[R]) prune(before time.Time) (int, error) {
	cutoff := before.UTC()
	cutoffMicros := cutoff.UnixMicro()

	s.mu.Lock()
	defer s.mu.Unlock()

	removedDays := make(map[string]struct{})
	kept := s.files[:0]
	removedFiles := 0
	for _, fm := range s.files {
		dayStart, err := time.Parse("2006-01-02", fm.Day)
		if err == nil && !dayStart.Add(24*time.Hour).After(cutoff) {
			removedDays[fm.Day] = struct{}{}
			removedFiles++
			continue
		}
		kept = append(kept, fm)
	}
	s.files = kept

	for day := range removedDays {
		_ = os.RemoveAll(filepath.Join(s.dir, "dt="+day))
	}

	// Trim expired pending rows if any.
	if len(s.pending) > 0 {
		trimmed := false
		rem := make([]R, 0, len(s.pending))
		for _, r := range s.pending {
			if r.timestampMicros() >= cutoffMicros {
				rem = append(rem, r)
			} else {
				trimmed = true
			}
		}
		if trimmed {
			s.pending = rem
			if err := s.wal.reset(rem); err != nil {
				return removedFiles, err
			}
		}
	}
	return removedFiles, nil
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

func (s *stream[R]) evictOldest(maxTotalBytes int64, otherBytes int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	evicted := 0
	for len(s.files) > 0 && otherBytes+s.diskBytesLocked() > maxTotalBytes {
		oldest := s.files[0]
		_ = os.Remove(oldest.Path)
		_ = os.Remove(filepath.Dir(oldest.Path)) // removes dt= dir only if now empty
		s.files = s.files[1:]
		evicted++
	}
	return evicted
}

func (s *stream[R]) diskBytesLocked() int64 {
	var total int64
	for _, fm := range s.files {
		total += fm.SizeBytes
	}
	if s.wal != nil {
		total += s.wal.size
	}
	return total
}

func (s *stream[R]) diskBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.diskBytesLocked()
}

func (s *stream[R]) hasFiles() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.files) > 0
}

func (s *stream[R]) stats() StreamStats {
	s.mu.RLock()
	defer s.mu.RUnlock()

	st := StreamStats{
		Stream:      s.name,
		FileCount:   len(s.files),
		PendingRows: len(s.pending),
	}
	for _, fm := range s.files {
		st.ParquetRows += fm.RowCount
		st.ParquetBytes += fm.SizeBytes
	}
	if s.wal != nil {
		st.WALBytes = s.wal.size
	}
	st.TotalBytes = st.ParquetBytes + st.WALBytes
	if st.ParquetRows > 0 {
		st.BytesPerRow = float64(st.ParquetBytes) / float64(st.ParquetRows)
	}
	return st
}

func (s *stream[R]) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	if err := s.flushLocked(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := s.wal.close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}
