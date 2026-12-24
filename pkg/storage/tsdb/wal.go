package tsdb

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"
	"os"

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

	n, err := w.f.Write(frame.Bytes())
	if err != nil {
		return err
	}
	w.size += int64(n)
	return nil
}

// replay reads every intact CRC-verified batch from the WAL, ignoring any torn tail record.
func replayWAL(path string) ([]model.MetricPoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []model.MetricPoint
	off := 0
	for off+walRecordHeaderSize <= len(data) {
		wantCRC := binary.LittleEndian.Uint32(data[off : off+4])
		recLen := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		off += walRecordHeaderSize
		if recLen < 0 || off+recLen > len(data) {
			// Torn tail after abrupt power loss; stop cleanly.
			break
		}
		rec := data[off : off+recLen]
		off += recLen
		if crc32.ChecksumIEEE(rec) != wantCRC {
			break
		}
		r := bytes.NewReader(rec)
		var count uint32
		if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
			break
		}
		batch := make([]model.MetricPoint, 0, count)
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
	}
	return out, nil
}

// reset replaces the WAL with only the remaining unflushed head points.
func (w *walFile) reset(remaining []model.MetricPoint) error {
	if err := w.f.Close(); err != nil {
		return err
	}
	tmpPath := w.path + ".tmp"
	nf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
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
	w.f = reopened.f
	w.size = reopened.size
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
