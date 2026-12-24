package tsdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	valEncConst        byte = 0x00 // All samples identical (1 float64)
	valEncDecimalDelta byte = 0x01 // Decimal-scaled int64 1st-order delta (best for gauges)
	valEncDecimalDoD   byte = 0x03 // Decimal-scaled int64 delta-of-delta (best for counters/ramps)
	valEncFloatXOR     byte = 0x02 // Lossless IEEE-754 XOR byte-transposed fallback
)

var pow10 = [7]float64{1, 10, 100, 1000, 10000, 100000, 1000000}

// encodeTimestamps encodes a sorted slice of unix-second timestamps using delta-of-delta varints.
// On regular intervals (e.g. 10s), every delta-of-delta after sample 1 is 0x00, which zstd compresses
// to ~0.02 bytes/sample.
func encodeTimestamps(dst []byte, ts []int64) []byte {
	n := len(ts)
	if n == 0 {
		return dst
	}
	var buf [binary.MaxVarintLen64]byte
	k := binary.PutVarint(buf[:], ts[0])
	dst = append(dst, buf[:k]...)
	if n == 1 {
		return dst
	}
	prevDelta := ts[1] - ts[0]
	k = binary.PutVarint(buf[:], prevDelta)
	dst = append(dst, buf[:k]...)
	for i := 2; i < n; i++ {
		delta := ts[i] - ts[i-1]
		dod := delta - prevDelta
		k = binary.PutVarint(buf[:], dod)
		dst = append(dst, buf[:k]...)
		prevDelta = delta
	}
	return dst
}

func decodeTimestamps(src []byte, count int) ([]int64, error) {
	if count == 0 {
		return nil, nil
	}
	if count < 0 || count > len(src) {
		return nil, errors.New("tsdb: corrupt timestamp count")
	}
	out := make([]int64, count)
	off := 0

	v, n := binary.Varint(src[off:])
	if n <= 0 {
		return nil, errors.New("tsdb: corrupt timestamp[0]")
	}
	out[0] = v
	off += n
	if count == 1 {
		return out, nil
	}

	prevDelta, n := binary.Varint(src[off:])
	if n <= 0 {
		return nil, errors.New("tsdb: corrupt timestamp delta[1]")
	}
	out[1] = out[0] + prevDelta
	off += n

	for i := 2; i < count; i++ {
		dod, n := binary.Varint(src[off:])
		if n <= 0 {
			return nil, fmt.Errorf("tsdb: corrupt timestamp dod[%d]", i)
		}
		off += n
		prevDelta += dod
		out[i] = out[i-1] + prevDelta
	}
	return out, nil
}

// encodeValues adaptively selects the tightest lossless columnar encoding before zstd compression:
// constant RLE, decimal-scaled 1st-order delta, decimal-scaled delta-of-delta, or byte-transposed XOR.
func encodeValues(dst []byte, vals []float64) []byte {
	n := len(vals)
	if n == 0 {
		return dst
	}

	// Fast path: all identical bits (e.g. idle device 0 bps or steady 100% uptime).
	firstBits := math.Float64bits(vals[0])
	allSame := true
	for i := 1; i < n; i++ {
		if math.Float64bits(vals[i]) != firstBits {
			allSame = false
			break
		}
	}
	if allSame {
		dst = append(dst, valEncConst)
		return binary.LittleEndian.AppendUint64(dst, firstBits)
	}

	// Try VictoriaMetrics-style decimal scaling into exact int64s.
	if scale, ints, ok := tryDecimalScale(vals); ok {
		d1 := encodeIntDelta(nil, scale, ints)
		d2 := encodeIntDoD(nil, scale, ints)
		if len(d2) < len(d1) {
			dst = append(dst, valEncDecimalDoD)
			return append(dst, d2...)
		}
		dst = append(dst, valEncDecimalDelta)
		return append(dst, d1...)
	}

	// Lossless IEEE-754 XOR with byte transposition so leading/trailing zero bytes group for zstd.
	dst = append(dst, valEncFloatXOR)
	dst = binary.LittleEndian.AppendUint64(dst, firstBits)
	if n == 1 {
		return dst
	}
	xors := make([]uint64, n-1)
	prev := firstBits
	for i := 1; i < n; i++ {
		cur := math.Float64bits(vals[i])
		xors[i-1] = cur ^ prev
		prev = cur
	}
	for byteIdx := 7; byteIdx >= 0; byteIdx-- {
		shift := uint(byteIdx * 8)
		for _, x := range xors {
			dst = append(dst, byte(x>>shift))
		}
	}
	return dst
}

func tryDecimalScale(vals []float64) (byte, []int64, bool) {
	const maxScaled = 4e15 // Well within exact float64 integer range (2^53 ~= 9e15)
	for s := byte(0); s < byte(len(pow10)); s++ {
		mul := pow10[s]
		ok := true
		for _, v := range vals {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return 0, nil, false
			}
			scaled := v * mul
			if math.Abs(scaled) > maxScaled {
				ok = false
				break
			}
			rounded := math.Round(scaled)
			if rounded/mul != v {
				// Allow 1 ULP tolerance for decimal fractions like 0.3 * 10 / 10
				if math.Abs(rounded/mul-v) > 1e-12*math.Max(1, math.Abs(v)) {
					ok = false
					break
				}
			}
		}
		if ok {
			ints := make([]int64, len(vals))
			for i, v := range vals {
				ints[i] = int64(math.Round(v * mul))
			}
			return s, ints, true
		}
	}
	return 0, nil, false
}

func encodeIntDelta(dst []byte, scale byte, ints []int64) []byte {
	dst = append(dst, scale)
	var buf [binary.MaxVarintLen64]byte
	k := binary.PutVarint(buf[:], ints[0])
	dst = append(dst, buf[:k]...)
	for i := 1; i < len(ints); i++ {
		k = binary.PutVarint(buf[:], ints[i]-ints[i-1])
		dst = append(dst, buf[:k]...)
	}
	return dst
}

func encodeIntDoD(dst []byte, scale byte, ints []int64) []byte {
	dst = append(dst, scale)
	var buf [binary.MaxVarintLen64]byte
	k := binary.PutVarint(buf[:], ints[0])
	dst = append(dst, buf[:k]...)
	if len(ints) == 1 {
		return dst
	}
	prevDelta := ints[1] - ints[0]
	k = binary.PutVarint(buf[:], prevDelta)
	dst = append(dst, buf[:k]...)
	for i := 2; i < len(ints); i++ {
		delta := ints[i] - ints[i-1]
		k = binary.PutVarint(buf[:], delta-prevDelta)
		dst = append(dst, buf[:k]...)
		prevDelta = delta
	}
	return dst
}

func decodeValues(src []byte, count int) ([]float64, error) {
	if count == 0 {
		return nil, nil
	}
	if count < 0 {
		return nil, errors.New("tsdb: invalid negative value count")
	}
	if len(src) < 1 {
		return nil, errors.New("tsdb: empty value payload")
	}
	mode := src[0]
	body := src[1:]

	switch mode {
	case valEncConst:
		if len(body) < 8 {
			return nil, errors.New("tsdb: truncated const value")
		}
		out := make([]float64, count)
		v := math.Float64frombits(binary.LittleEndian.Uint64(body[:8]))
		for i := range out {
			out[i] = v
		}
		return out, nil

	case valEncDecimalDelta:
		if len(body) < 2 || int(body[0]) >= len(pow10) {
			return nil, errors.New("tsdb: invalid decimal delta header")
		}
		if count > len(body)-1 {
			return nil, errors.New("tsdb: corrupt decimal value count")
		}
		out := make([]float64, count)
		div := pow10[body[0]]
		off := 1
		cur, n := binary.Varint(body[off:])
		if n <= 0 {
			return nil, errors.New("tsdb: corrupt decimal delta[0]")
		}
		out[0] = float64(cur) / div
		off += n
		for i := 1; i < count; i++ {
			d, n := binary.Varint(body[off:])
			if n <= 0 {
				return nil, fmt.Errorf("tsdb: corrupt decimal delta[%d]", i)
			}
			off += n
			cur += d
			out[i] = float64(cur) / div
		}
		return out, nil

	case valEncDecimalDoD:
		if len(body) < 2 || int(body[0]) >= len(pow10) {
			return nil, errors.New("tsdb: invalid decimal dod header")
		}
		if count > len(body)-1 {
			return nil, errors.New("tsdb: corrupt decimal value count")
		}
		out := make([]float64, count)
		div := pow10[body[0]]
		off := 1
		cur, n := binary.Varint(body[off:])
		if n <= 0 {
			return nil, errors.New("tsdb: corrupt decimal dod[0]")
		}
		out[0] = float64(cur) / div
		off += n
		if count == 1 {
			return out, nil
		}
		prevDelta, n := binary.Varint(body[off:])
		if n <= 0 {
			return nil, errors.New("tsdb: corrupt decimal dod[1]")
		}
		cur += prevDelta
		out[1] = float64(cur) / div
		off += n
		for i := 2; i < count; i++ {
			dod, n := binary.Varint(body[off:])
			if n <= 0 {
				return nil, fmt.Errorf("tsdb: corrupt decimal dod[%d]", i)
			}
			off += n
			prevDelta += dod
			cur += prevDelta
			out[i] = float64(cur) / div
		}
		return out, nil

	case valEncFloatXOR:
		if len(body) < 8 || count-1 > (len(body)-8)/8 {
			return nil, errors.New("tsdb: truncated xor value block")
		}
		out := make([]float64, count)
		prev := binary.LittleEndian.Uint64(body[:8])
		out[0] = math.Float64frombits(prev)
		if count == 1 {
			return out, nil
		}
		m := count - 1
		xors := make([]uint64, m)
		pos := 8
		for byteIdx := 7; byteIdx >= 0; byteIdx-- {
			shift := uint(byteIdx * 8)
			for i := 0; i < m; i++ {
				xors[i] |= uint64(body[pos+i]) << shift
			}
			pos += m
		}
		for i := 0; i < m; i++ {
			prev ^= xors[i]
			out[i+1] = math.Float64frombits(prev)
		}
		return out, nil

	default:
		return nil, fmt.Errorf("tsdb: unknown value encoding 0x%02x", mode)
	}
}
