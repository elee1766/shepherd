package tsdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/elee1766/shepherd/pkg/model"
)

// walRecordHeader is 4-byte IEEE CRC32 + 4-byte payload length.
const walRecordHeaderSize = 8

type walFile struct {
	path string
	f    *os.File
	size int64
}

func openWAL(path string) (*walFile, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &walFile{path: path, f: f, size: fi.Size()}, nil
}

func (w *walFile) appendBatch(points []model.MetricPoint) error {
	if len(points) == 0 {
		return nil
	}
	var payload bytes.Buffer
	_ = binary.Write(&payload, binary.LittleEndian, uint32(len(points)))
	for _, p := range points {
		writeLenString(&payload, p.Series)
		writeLenString(&payload, p.Label)
		_ = binary.Write(&payload, binary.LittleEndian, p.Timestamp.UTC().Unix())
		_ = binary.Write(&payload, binary.LittleEndian, math.Float64bits(p.Value))
	}
	raw := payload.Bytes()
	var frame bytes.Buffer
	frame.Grow(walRecordHeaderSize + len(raw))
	_ = binary.Write(&frame, binary.LittleEndian, crc32.ChecksumIEEE(raw))
	_ = binary.Write(&frame, binary.LittleEndian, uint32(len(raw)))
	frame.Write(raw)

	prevSize := w.size
	n, err := w.f.Write(frame.Bytes())
	if err != nil {
		if n > 0 {
			_ = w.f.Truncate(prevSize)
		}
		return err
	}
	w.size += int64(n)
	return nil
}

// replayWAL reads every intact CRC-verified batch from the WAL, ignoring any torn tail record,
// and returns the byte offset immediately after the last valid record.
func replayWAL(path string) ([]model.MetricPoint, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	var out []model.MetricPoint
	off := 0
	validOff := 0
	for off+walRecordHeaderSize <= len(data) {
		wantCRC := binary.LittleEndian.Uint32(data[off : off+4])
		recLen := binary.LittleEndian.Uint32(data[off+4 : off+8])
		recStart := off + walRecordHeaderSize
		if uint64(recLen) > uint64(len(data)-recStart) {
			// Torn tail after abrupt power loss; stop cleanly.
			break
		}
		recEnd := recStart + int(recLen)
		rec := data[recStart:recEnd]
		if crc32.ChecksumIEEE(rec) != wantCRC {
			break
		}
		r := bytes.NewReader(rec)
		var count uint32
		if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
			break
		}
		batch := make([]model.MetricPoint, 0, min(int(count), 1024))
		valid := true
		for i := uint32(0); i < count; i++ {
			series, err := readLenString(r)
			if err != nil {
				valid = false
				break
			}
			label, err := readLenString(r)
			if err != nil {
				valid = false
				break
			}
			var ts int64
			var bits uint64
			if err := binary.Read(r, binary.LittleEndian, &ts); err != nil {
				valid = false
				break
			}
			if err := binary.Read(r, binary.LittleEndian, &bits); err != nil {
				valid = false
				break
			}
			batch = append(batch, model.MetricPoint{
				Timestamp: unixTimeUTC(ts),
				Series:    series,
				Label:     label,
				Value:     math.Float64frombits(bits),
			})
		}
		if !valid {
			break
		}
		out = append(out, batch...)
		off = recEnd
		validOff = off
	}
	return out, int64(validOff), nil
}

// truncateAndSyncWAL trims any trailing torn/corrupt bytes beyond validOff so subsequent
// appends land directly after the last valid record.
func truncateAndSyncWAL(path string, validOff int64) error {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if validOff >= fi.Size() {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	if err := f.Truncate(validOff); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// reset atomically replaces the WAL with only the remaining unflushed head points.
// On any error, w.f remains open and valid.
func (w *walFile) reset(remaining []model.MetricPoint) error {
	nf, err := os.CreateTemp(filepath.Dir(w.path), ".head.wal.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := nf.Name()
	if err := nf.Chmod(0o644); err != nil {
		_ = nf.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	nw := &walFile{path: tmpPath, f: nf}
	if len(remaining) > 0 {
		if err := nw.appendBatch(remaining); err != nil {
			_ = nf.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	if err := nf.Sync(); err != nil {
		_ = nf.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := nf.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, w.path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	reopened, err := openWAL(w.path)
	if err != nil {
		return err
	}
	old := w.f
	w.f = reopened.f
	w.size = reopened.size
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (w *walFile) close() error {
	if w == nil || w.f == nil {
		return nil
	}
	_ = w.f.Sync()
	err := w.f.Close()
	w.f = nil
	if err != nil && err != io.EOF {
		return err
	}
	return nil
}
