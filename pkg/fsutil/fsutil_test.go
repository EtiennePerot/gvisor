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

package fsutil

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestParseDirents verifies `ParseDirents` behavior.
func TestParseDirents(t *testing.T) {
	type dirent struct {
		ino    uint64
		off    int64
		ftype  uint8
		name   string
		reclen uint16
	}
	dirents := []dirent{
		{ino: 1, off: 1, ftype: unix.DT_DIR, name: ".", reclen: 24},
		{ino: 2, off: 2, ftype: unix.DT_DIR, name: "..", reclen: 24},
		{ino: 1<<40 | 3, off: 1<<41 | 4, ftype: unix.DT_REG, name: "a", reclen: 24},
		{ino: math.MaxUint64, off: math.MaxInt64, ftype: unix.DT_LNK, name: strings.Repeat("b", 255), reclen: 280},
		{ino: 7, off: 8, ftype: unix.DT_CHR, name: "...", reclen: 24},
		// Name + terminator end at the last byte of the dirent.
		{ino: 5, off: -6, ftype: unix.DT_SOCK, name: "cccc", reclen: 24},
	}
	var raw []byte
	for _, d := range dirents {
		ud := unix.Dirent{Ino: d.ino, Off: d.off, Reclen: d.reclen, Type: d.ftype}
		b := unsafe.Slice((*byte)(unsafe.Pointer(&ud)), d.reclen)
		copy(b[unsafe.Offsetof(ud.Name):], d.name)
		raw = append(raw, b...)
	}
	pageSize := os.Getpagesize()
	mem, err := unix.Mmap(-1, 0, 2*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("unix.Mmap() failed: %v", err)
	}
	defer unix.Munmap(mem)
	if err := unix.Mprotect(mem[pageSize:], unix.PROT_NONE); err != nil {
		t.Fatalf("unix.Mprotect() failed: %v", err)
	}
	// The last dirent is shorter than `unix.Dirent` and ends where a page with
	// no access starts, so reading past that faults.
	buf := mem[pageSize-len(raw) : pageSize]
	copy(buf, raw)
	var got []dirent
	ParseDirents(buf, func(ino uint64, off int64, ftype uint8, name string, reclen uint16) {
		got = append(got, dirent{ino, off, ftype, name, reclen})
	})
	if want := dirents[2:]; !slices.Equal(got, want) {
		t.Errorf("ParseDirents() got %+v, want %+v", got, want)
	}
}

// TestDirentNames verifies that `DirentNames` returns all entries on each call
// with the same FD.
func TestDirentNames(t *testing.T) {
	dir := t.TempDir()
	// More dirents than fit in one getdents64(2) buffer of `ForEachDirent`.
	var want []string
	for i := range 500 {
		name := fmt.Sprintf("file-%03d", i)
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}
		want = append(want, name)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("unix.Open(%q) failed: %v", dir, err)
	}
	defer unix.Close(fd)
	for i := range 2 {
		got, err := DirentNames(fd)
		if err != nil {
			t.Fatalf("DirentNames() call %d failed: %v", i, err)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("DirentNames() call %d got %q, want %q", i, got, want)
		}
	}
}
