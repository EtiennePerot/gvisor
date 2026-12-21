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

package ext4

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFileDevicePunchHole(t *testing.T) {
	const (
		blockSize = 4096
		totalSize = 4 * blockSize
		punchOff  = blockSize
		punchLen  = 2 * blockSize
		fillByte  = 0xA5
	)

	path := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if err := f.Truncate(totalSize); err != nil {
		f.Close()
		t.Fatalf("Truncate: %v", err)
	}

	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	defer dev.Close()

	if got := dev.Size(); got != totalSize {
		t.Fatalf("Size() = %d, want %d", got, totalSize)
	}

	initial := bytes.Repeat([]byte{fillByte}, totalSize)
	if n, err := dev.WriteAt(initial, 0); err != nil || n != totalSize {
		t.Fatalf("WriteAt = (%d, %v), want (%d, nil)", n, err, totalSize)
	}
	if err := dev.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// Zero-length PunchHole is a no-op; negative offset or length returns EINVAL.
	if err := dev.PunchHole(0, 0); err != nil {
		t.Fatalf("PunchHole(0, 0) = %v, want nil", err)
	}
	if err := dev.PunchHole(-1, blockSize); err != unix.EINVAL {
		t.Fatalf("PunchHole(-1, %d) = %v, want EINVAL", blockSize, err)
	}
	if err := dev.PunchHole(0, -1); err != unix.EINVAL {
		t.Fatalf("PunchHole(0, -1) = %v, want EINVAL", err)
	}
	if err := dev.PunchHole(-1, 0); err != unix.EINVAL {
		t.Fatalf("PunchHole(-1, 0) = %v, want EINVAL", err)
	}

	if err := dev.PunchHole(punchOff, punchLen); err != nil {
		t.Fatalf("PunchHole(%d, %d): %v", punchOff, punchLen, err)
	}

	// Virtual size must remain unchanged regardless of hole-punch support.
	if got := dev.Size(); got != totalSize {
		t.Fatalf("Size() after PunchHole = %d, want %d", got, totalSize)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat after PunchHole: %v", err)
	}
	if got := info.Size(); got != totalSize {
		t.Fatalf("file Stat().Size() after PunchHole = %d, want %d", got, totalSize)
	}

	if dev.punchUnsupported.Load() {
		t.Skip("host filesystem does not support FALLOC_FL_PUNCH_HOLE")
	}

	got := make([]byte, totalSize)
	if n, err := dev.ReadAt(got, 0); err != nil || n != totalSize {
		t.Fatalf("ReadAt = (%d, %v), want (%d, nil)", n, err, totalSize)
	}

	want := make([]byte, totalSize)
	copy(want[:punchOff], initial[:punchOff])
	copy(want[punchOff+punchLen:], initial[punchOff+punchLen:])
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadAt after PunchHole mismatch: punched range not zeroed or surrounding data modified")
	}
}

func TestFileDeviceWriteAtBounds(t *testing.T) {
	const totalSize = 4096

	path := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if err := f.Truncate(totalSize); err != nil {
		f.Close()
		t.Fatalf("Truncate: %v", err)
	}

	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	defer dev.Close()

	// Write exactly up to EOF must succeed.
	tail := []byte{0x11, 0x22, 0x33, 0x44}
	if n, err := dev.WriteAt(tail, totalSize-int64(len(tail))); err != nil || n != len(tail) {
		t.Fatalf("WriteAt at tail = (%d, %v), want (%d, nil)", n, err, len(tail))
	}
	if n, err := dev.WriteAt(nil, totalSize); err != nil || n != 0 {
		t.Fatalf("WriteAt(nil, totalSize) = (%d, %v), want (0, nil)", n, err)
	}

	oobCases := []struct {
		name string
		data []byte
		off  int64
	}{
		{"negative offset", []byte{1}, -1},
		{"negative offset empty", nil, -1},
		{"at EOF", []byte{1}, totalSize},
		{"straddling EOF", make([]byte, 8), totalSize - 4},
		{"past EOF", []byte{1}, totalSize + 4096},
		{"past EOF empty", nil, totalSize + 1},
		{"int64 max offset", []byte{1}, math.MaxInt64},
	}
	for _, tc := range oobCases {
		n, err := dev.WriteAt(tc.data, tc.off)
		if n != 0 || err != unix.EINVAL {
			t.Errorf("%s: WriteAt(len=%d, off=%d) = (%d, %v), want (0, EINVAL)", tc.name, len(tc.data), tc.off, n, err)
		}
	}

	// Backing file size and last 4 bytes must remain unchanged.
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := info.Size(); got != totalSize {
		t.Fatalf("file size after OOB WriteAt = %d, want %d", got, totalSize)
	}
	gotTail := make([]byte, len(tail))
	if n, err := dev.ReadAt(gotTail, totalSize-int64(len(tail))); err != nil || n != len(tail) {
		t.Fatalf("ReadAt tail = (%d, %v), want (%d, nil)", n, err, len(tail))
	}
	if !bytes.Equal(gotTail, tail) {
		t.Fatalf("tail bytes modified by rejected WriteAt: got %x, want %x", gotTail, tail)
	}
}
