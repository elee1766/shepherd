package tsdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/klauspost/compress/zstd"
)

var blockMagic = [5]byte{'S', 'T', 'S', 'B', 0x01}

const (
	blockHeaderSize = 5 + 8 + 8 + 8 + 4 + 8 + 4 // 45 bytes
	seriesPerFrame  = 16
)

type seriesKey struct {
	Series string
	Label  string
}

type sample struct {
	TS    int64
	Value float64
}

type blockFrameMeta struct {
	Offset uint64
	Length uint32
}

type blockSeriesMeta struct {
	Series    string
	Label     string
	MinTS     int64
	MaxTS     int64
	Count     uint32
	FrameIdx  uint32
	TSOff     uint32
	TSLen     uint32
	ValOff    uint32
	ValLen    uint32
}

type blockMeta struct {
	Path        string
	MinTS       int64
	MaxTS       int64
	SampleCount uint64
	SizeBytes   int64
	Frames      []blockFrameMeta
	Series      []blockSeriesMeta // sorted by (Series, Label)
}

var (
	zstdEnc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	zstdDec, _ = zstd.NewReader(nil)
)

// writeBlock atomically writes an immutable columnar+zstd .tsb block file.
func writeBlock(path string, data map[seriesKey][]sample) (*blockMeta, error) {
	if len(data) == 0 {
		return nil, errors.New("tsdb: cannot write empty block")
	}

	keys := make([]seriesKey, 0, len(data))
	for k, pts := range data {
		if len(pts) > 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("tsdb: cannot write empty block")
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Series != keys[j].Series {
			return keys[i].Series < keys[j].Series
		}
		return keys[i].Label < keys[j].Label
	})

	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	// Reserve header space.
	var hdr [blockHeaderSize]byte
	if _, err := f.Write(hdr[:]); err != nil {
		return nil, err
	}

	var (
		fileOff     uint64 = blockHeaderSize
		globalMinTS int64  = 1<<62 - 1
		globalMaxTS int64  = -(1 << 62)
		totalCount  uint64
		frames      []blockFrameMeta
		seriesTOC   = make([]blockSeriesMeta, 0, len(keys))
	)

	var frameBuf []byte
	for start := 0; start < len(keys); start += seriesPerFrame {
		end := start + seriesPerFrame
		if end > len(keys) {
			end = len(keys)
		}
		frameIdx := uint32(len(frames))
		frameBuf = frameBuf[:0]

		for _, key := range keys[start:end] {
			pts := dedupeSortSamples(data[key])
			if len(pts) == 0 {
				continue
			}
			tsSlice := make([]int64, len(pts))
			valSlice := make([]float64, len(pts))
			for i, p := range pts {
				tsSlice[i] = p.TS
				valSlice[i] = p.Value
			}
			minTS, maxTS := tsSlice[0], tsSlice[len(tsSlice)-1]
			if minTS < globalMinTS {
				globalMinTS = minTS
			}
			if maxTS > globalMaxTS {
				globalMaxTS = maxTS
			}
			totalCount += uint64(len(pts))

			tsOff := uint32(len(frameBuf))
			frameBuf = encodeTimestamps(frameBuf, tsSlice)
			tsLen := uint32(len(frameBuf)) - tsOff

			valOff := uint32(len(frameBuf))
			frameBuf = encodeValues(frameBuf, valSlice)
			valLen := uint32(len(frameBuf)) - valOff

			seriesTOC = append(seriesTOC, blockSeriesMeta{
				Series:   key.Series,
				Label:    key.Label,
				MinTS:    minTS,
				MaxTS:    maxTS,
				Count:    uint32(len(pts)),
				FrameIdx: frameIdx,
				TSOff:    tsOff,
				TSLen:    tsLen,
				ValOff:   valOff,
				ValLen:   valLen,
			})
		}

		compressed := zstdEnc.EncodeAll(frameBuf, nil)
		if _, err := f.Write(compressed); err != nil {
			return nil, err
		}
		frames = append(frames, blockFrameMeta{
			Offset: fileOff,
			Length: uint32(len(compressed)),
		})
		fileOff += uint64(len(compressed))
	}

	// Encode and compress TOC.
	tocRaw := encodeTOC(frames, seriesTOC)
	tocCompressed := zstdEnc.EncodeAll(tocRaw, nil)
	tocOffset := fileOff
	if _, err := f.Write(tocCompressed); err != nil {
		return nil, err
	}
	fileOff += uint64(len(tocCompressed))

	// Write header at offset 0.
	copy(hdr[0:5], blockMagic[:])
	binary.LittleEndian.PutUint64(hdr[5:13], uint64(globalMinTS))
	binary.LittleEndian.PutUint64(hdr[13:21], uint64(globalMaxTS))
	binary.LittleEndian.PutUint64(hdr[21:29], totalCount)
	binary.LittleEndian.PutUint32(hdr[29:33], uint32(len(seriesTOC)))
	binary.LittleEndian.PutUint64(hdr[33:41], tocOffset)
	binary.LittleEndian.PutUint32(hdr[41:45], uint32(len(tocCompressed)))
	if _, err := f.WriteAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	cleanupTmp = false

	return &blockMeta{
		Path:        path,
		MinTS:       globalMinTS,
		MaxTS:       globalMaxTS,
		SampleCount: totalCount,
		SizeBytes:   int64(fileOff),
		Frames:      frames,
		Series:      seriesTOC,
	}, nil
}

func openBlockMeta(path string) (*blockMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() < blockHeaderSize {
		return nil, fmt.Errorf("tsdb: truncated block %s", path)
	}

	var hdr [blockHeaderSize]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:5], blockMagic[:]) {
		return nil, fmt.Errorf("tsdb: invalid block magic in %s", path)
	}

	minTS := int64(binary.LittleEndian.Uint64(hdr[5:13]))
	maxTS := int64(binary.LittleEndian.Uint64(hdr[13:21]))
	sampleCount := binary.LittleEndian.Uint64(hdr[21:29])
	tocOffset := binary.LittleEndian.Uint64(hdr[33:41])
	tocLen := binary.LittleEndian.Uint32(hdr[41:45])

	fileSize := uint64(fi.Size())
	if tocOffset < blockHeaderSize || tocOffset > fileSize || uint64(tocLen) > fileSize-tocOffset {
		return nil, fmt.Errorf("tsdb: corrupt TOC bounds in %s", path)
	}
	tocComp := make([]byte, tocLen)
	if _, err := f.ReadAt(tocComp, int64(tocOffset)); err != nil {
		return nil, err
	}
	tocRaw, err := zstdDec.DecodeAll(tocComp, nil)
	if err != nil {
		return nil, fmt.Errorf("tsdb: decompress TOC in %s: %w", path, err)
	}
	frames, seriesTOC, err := decodeTOC(tocRaw)
	if err != nil {
		return nil, fmt.Errorf("tsdb: decode TOC in %s: %w", path, err)
	}

	return &blockMeta{
		Path:        path,
		MinTS:       minTS,
		MaxTS:       maxTS,
		SampleCount: sampleCount,
		SizeBytes:   fi.Size(),
		Frames:      frames,
		Series:      seriesTOC,
	}, nil
}

// queryBlock reads only the zstd frames containing matching series and filters points to [fromTS, toTS].
func queryBlock(bm *blockMeta, series, label string, fromTS, toTS int64) (map[seriesKey][]sample, error) {
	if bm.MaxTS < fromTS || bm.MinTS > toTS {
		return nil, nil
	}

	// Binary search the sorted TOC for matching series entries.
	var matches []blockSeriesMeta
	if series == "" {
		for _, sm := range bm.Series {
			if sm.MaxTS >= fromTS && sm.MinTS <= toTS && (label == "" || sm.Label == label) {
				matches = append(matches, sm)
			}
		}
	} else {
		idx := sort.Search(len(bm.Series), func(i int) bool {
			if bm.Series[i].Series != series {
				return bm.Series[i].Series >= series
			}
			if label != "" {
				return bm.Series[i].Label >= label
			}
			return true
		})
		for i := idx; i < len(bm.Series); i++ {
			sm := bm.Series[i]
			if sm.Series != series {
				break
			}
			if label != "" && sm.Label != label {
				break
			}
			if sm.MaxTS >= fromTS && sm.MinTS <= toTS {
				matches = append(matches, sm)
			}
		}
	}
	if len(matches) == 0 {
		return nil, nil
	}

	f, err := os.Open(bm.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	frameCache := make(map[uint32][]byte)
	out := make(map[seriesKey][]sample, len(matches))

	for _, sm := range matches {
		frameRaw, ok := frameCache[sm.FrameIdx]
		if !ok {
			if int(sm.FrameIdx) >= len(bm.Frames) {
				return nil, fmt.Errorf("tsdb: invalid frame index %d", sm.FrameIdx)
			}
			fm := bm.Frames[sm.FrameIdx]
			fileSize := uint64(bm.SizeBytes)
			if fm.Offset < blockHeaderSize || fm.Offset > fileSize || uint64(fm.Length) > fileSize-fm.Offset {
				return nil, fmt.Errorf("tsdb: corrupt frame bounds for frame %d", sm.FrameIdx)
			}
			comp := make([]byte, fm.Length)
			if _, err := f.ReadAt(comp, int64(fm.Offset)); err != nil {
				return nil, err
			}
			raw, err := zstdDec.DecodeAll(comp, nil)
			if err != nil {
				return nil, err
			}
			frameCache[sm.FrameIdx] = raw
			frameRaw = raw
		}

		tsEnd := uint64(sm.TSOff) + uint64(sm.TSLen)
		valEnd := uint64(sm.ValOff) + uint64(sm.ValLen)
		if tsEnd > uint64(len(frameRaw)) || valEnd > uint64(len(frameRaw)) {
			return nil, errors.New("tsdb: corrupt series bounds in frame")
		}

		tsSlice, err := decodeTimestamps(frameRaw[sm.TSOff:tsEnd], int(sm.Count))
		if err != nil {
			return nil, err
		}
		valSlice, err := decodeValues(frameRaw[sm.ValOff:valEnd], int(sm.Count))
		if err != nil {
			return nil, err
		}

		key := seriesKey{Series: sm.Series, Label: sm.Label}
		pts := out[key]
		for i := range tsSlice {
			if tsSlice[i] >= fromTS && tsSlice[i] <= toTS {
				pts = append(pts, sample{TS: tsSlice[i], Value: valSlice[i]})
			}
		}
		if len(pts) > 0 {
			out[key] = pts
		}
	}
	return out, nil
}

func encodeTOC(frames []blockFrameMeta, series []blockSeriesMeta) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(frames)))
	for _, fm := range frames {
		_ = binary.Write(&b, binary.LittleEndian, fm.Offset)
		_ = binary.Write(&b, binary.LittleEndian, fm.Length)
	}
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(series)))
	for _, sm := range series {
		writeLenString(&b, sm.Series)
		writeLenString(&b, sm.Label)
		_ = binary.Write(&b, binary.LittleEndian, sm.MinTS)
		_ = binary.Write(&b, binary.LittleEndian, sm.MaxTS)
		_ = binary.Write(&b, binary.LittleEndian, sm.Count)
		_ = binary.Write(&b, binary.LittleEndian, sm.FrameIdx)
		_ = binary.Write(&b, binary.LittleEndian, sm.TSOff)
		_ = binary.Write(&b, binary.LittleEndian, sm.TSLen)
		_ = binary.Write(&b, binary.LittleEndian, sm.ValOff)
		_ = binary.Write(&b, binary.LittleEndian, sm.ValLen)
	}
	return b.Bytes()
}

func decodeTOC(raw []byte) ([]blockFrameMeta, []blockSeriesMeta, error) {
	r := bytes.NewReader(raw)
	var frameCount uint32
	if err := binary.Read(r, binary.LittleEndian, &frameCount); err != nil {
		return nil, nil, err
	}
	if uint64(frameCount)*12 > uint64(r.Len()) {
		return nil, nil, errors.New("tsdb: corrupt TOC frame count")
	}
	frames := make([]blockFrameMeta, frameCount)
	for i := range frames {
		if err := binary.Read(r, binary.LittleEndian, &frames[i].Offset); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &frames[i].Length); err != nil {
			return nil, nil, err
		}
	}
	var seriesCount uint32
	if err := binary.Read(r, binary.LittleEndian, &seriesCount); err != nil {
		return nil, nil, err
	}
	if uint64(seriesCount)*44 > uint64(r.Len()) {
		return nil, nil, errors.New("tsdb: corrupt TOC series count")
	}
	series := make([]blockSeriesMeta, seriesCount)
	for i := range series {
		s, err := readLenString(r)
		if err != nil {
			return nil, nil, err
		}
		l, err := readLenString(r)
		if err != nil {
			return nil, nil, err
		}
		series[i].Series = s
		series[i].Label = l
		if err := binary.Read(r, binary.LittleEndian, &series[i].MinTS); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &series[i].MaxTS); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &series[i].Count); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &series[i].FrameIdx); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &series[i].TSOff); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &series[i].TSLen); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &series[i].ValOff); err != nil {
			return nil, nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &series[i].ValLen); err != nil {
			return nil, nil, err
		}
	}
	return frames, series, nil
}

func writeLenString(b *bytes.Buffer, s string) {
	_ = binary.Write(b, binary.LittleEndian, uint16(len(s)))
	b.WriteString(s)
}

func readLenString(r *bytes.Reader) (string, error) {
	var n uint16
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func dedupeSortSamples(in []sample) []sample {
	if len(in) <= 1 {
		return append([]sample(nil), in...)
	}
	cp := append([]sample(nil), in...)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].TS < cp[j].TS })
	out := cp[:0]
	for _, s := range cp {
		if len(out) > 0 && out[len(out)-1].TS == s.TS {
			// Last write wins on duplicate timestamp.
			out[len(out)-1].Value = s.Value
		} else {
			out = append(out, s)
		}
	}
	return out
}
