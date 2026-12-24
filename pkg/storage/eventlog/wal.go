package eventlog

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"os"
)

// walFile is a CRC32-framed append-only write-ahead log for a single event stream.
// Frame layout: [4B uint32 payloadLen][4B uint32 crc32IEEE][payload JSON bytes].
// Corrupt or truncated trailing frames from abrupt crashes are silently discarded on replay.
type walFile[R any] struct {
	path string
	f    *os.File
	size int64
}

func openWAL[R any](path string) (*walFile[R], error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &walFile[R]{path: path, f: f, size: fi.Size()}, nil
}

func (w *walFile[R]) appendBatch(rows []R) error {
	if len(rows) == 0 {
		return nil
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[4:8], crc32.ChecksumIEEE(payload))

	buf := make([]byte, 8+len(payload))
	copy(buf[0:8], hdr[:])
	copy(buf[8:], payload)

	prevSize := w.size
	n, err := w.f.Write(buf)
	if err != nil {
		if n > 0 {
			_ = w.f.Truncate(prevSize)
		}
		return err
	}
	w.size += int64(n)
	return nil
}

// reset atomically replaces the WAL with remaining rows via temp file + sync + rename.
// On any error, w.f remains open and valid.
func (w *walFile[R]) reset(remaining []R) error {
	tmpPath := w.path + ".tmp"
	nf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	nw := &walFile[R]{path: tmpPath, f: nf}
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
	reopened, err := openWAL[R](w.path)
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

func (w *walFile[R]) close() error {
	if w == nil || w.f == nil {
		return nil
	}
	_ = w.f.Sync()
	err := w.f.Close()
	w.f = nil
	return err
}

// replayWAL reads every intact CRC-verified batch from the WAL, ignoring any torn tail frame,
// and returns the byte offset immediately after the last valid frame.
func replayWAL[R any](path string) ([]R, int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	var out []R
	var validOff int64
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(f, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return out, validOff, err
		}
		plen := binary.LittleEndian.Uint32(hdr[0:4])
		wantCRC := binary.LittleEndian.Uint32(hdr[4:8])
		if plen == 0 || plen > 64<<20 {
			// Torn or corrupted tail frame.
			break
		}
		payload := make([]byte, plen)
		if _, err := io.ReadFull(f, payload); err != nil {
			// Torn tail frame.
			break
		}
		if crc32.ChecksumIEEE(payload) != wantCRC {
			// Corrupted tail frame.
			break
		}
		var batch []R
		if err := json.Unmarshal(payload, &batch); err != nil {
			break
		}
		out = append(out, batch...)
		validOff += 8 + int64(plen)
	}
	return out, validOff, nil
}

// truncateAndSyncWAL trims any trailing torn/corrupt bytes beyond validOff so subsequent
// appends land directly after the last valid frame.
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
