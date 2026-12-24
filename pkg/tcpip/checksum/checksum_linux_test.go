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

//go:build linux
// +build linux

package checksum

import (
	"math/rand"
	"testing"

	"golang.org/x/sys/unix"
)

// TestChecksumBetweenGuardPages tests that `Checksum` does not read outside
// the buffer and does not write to it.
// Such an access is a fault that ends the test binary.
func TestChecksumBetweenGuardPages(t *testing.T) {
	pageSize := unix.Getpagesize()
	m, err := unix.Mmap(-1, 0, 4*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("cannot map: %v", err)
	}
	defer unix.Munmap(m)
	_, _ = rand.New(rand.NewSource(42)).Read(m)
	if err := unix.Mprotect(m, unix.PROT_NONE); err != nil {
		t.Fatalf("cannot protect: %v", err)
	}
	data := m[pageSize : 3*pageSize]
	if err := unix.Mprotect(data, unix.PROT_READ); err != nil {
		t.Fatalf("cannot protect: %v", err)
	}
	for size := 0; size <= avx2MinLen+3*64; size++ {
		// The first buffer starts after a guard page.
		// The second buffer ends before a guard page.
		for _, buf := range [][]byte{data[:size], data[len(data)-size:]} {
			if got, want := Checksum(buf, 0x1234), old(buf, 0x1234); got != want {
				t.Errorf("size %d: Checksum = %#x, want %#x", size, got, want)
			}
		}
	}
}
