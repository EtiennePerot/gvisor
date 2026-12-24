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
	"golang.org/x/sys/cpu"
)

// hasAVX2 returns true if `addBlocksAVX2` can run on this machine.
func hasAVX2() bool {
	return cpu.X86.HasAVX2
}

// `avx2MaxLen` must be less than 2^35.
// The sums in `addBlocksAVX2` cannot overflow for fewer than 2^35 bytes.
const _ = uint64(1<<35 - 1 - avx2MaxLen)

// addBlocksAVX2 adds the 64-bit words in the whole 64-byte blocks of `buf` to
// `acc`, with end-around carry.
// Does not read the last `len(buf) % 64` bytes.
//
// Preconditions:
//   - `hasAVX2` returns true.
//   - `len(buf)` <= `avx2MaxLen`.
//
//go:noescape
func addBlocksAVX2(acc uint64, buf []byte) uint64
