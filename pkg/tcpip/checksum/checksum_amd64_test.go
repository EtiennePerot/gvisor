// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build amd64
// +build amd64

package checksum

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/bits"
	"math/rand"
	"testing"
)

// TestAddBlocksAVX2 tests the exact 64-bit result of `addBlocksAVX2`.
// `Checksum` only shows that result modulo 0xffff.
func TestAddBlocksAVX2(t *testing.T) {
	if !hasAVX2() {
		t.Skip("no AVX2")
	}
	const size = avx2MaxLen + 64
	rnd := rand.New(rand.NewSource(42))
	random := make([]byte, size)
	_, _ = rnd.Read(random)
	accs := []uint64{0, 1, math.MaxUint32, 1 << 32, math.MaxUint64 - 1, math.MaxUint64, rnd.Uint64()}
	for name, data := range map[string][]byte{
		"random":   random,
		"zeros":    make([]byte, size),
		"ones":     bytes.Repeat([]byte{0xff}, size),
		"lowOnes":  bytes.Repeat([]byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}, size/8),
		"highOnes": bytes.Repeat([]byte{0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}, size/8),
	} {
		for _, n := range []int{0, 63, 64, 65, 127, 128, 576, avx2MaxLen} {
			for _, offset := range []int{0, 1, 8, 56} {
				buf := data[offset : offset+n]
				for _, acc := range accs {
					want := acc
					for b := buf[:n&^63]; len(b) > 0; b = b[8:] {
						var carry uint64
						want, carry = bits.Add64(want, binary.LittleEndian.Uint64(b), 0)
						want += carry
					}
					if got := addBlocksAVX2(acc, buf); got != want {
						t.Errorf("%s, len %d, offset %d, acc %#x: addBlocksAVX2 = %#x, want %#x", name, n, offset, acc, got, want)
					}
				}
			}
		}
	}
}
