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

	n, err := w.f.Write(buf)
	w.size += int64(n)
	return err
}

func (w *walFile[R]) reset() error {
	if err := w.f.Close(); err != nil {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_RDWR|os.O_TRUNC|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	w.f = f
	w.size = 0
	return nil
}

func (w *walFile[R]) close() error {
	if w == nil || w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

func replayWAL[R any](path string) ([]R, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []R
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(f, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return out, err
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
	}
	return out, nil
}
