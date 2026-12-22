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

package selfmaps

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// TestFile verifies `File` behavior.
func TestFile(t *testing.T) {
	// The listing is longer than the first buffer of `Mappings`.
	// A shared mapping does not merge with the mappings next to it.
	const fillerMappings = 1024
	for i := 0; i < fillerMappings; i++ {
		page, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ, unix.MAP_SHARED|unix.MAP_ANON)
		if err != nil {
			t.Fatalf("unix.Mmap() failed: %v", err)
		}
		defer unix.Munmap(page)
	}
	opened, err := Open()
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	if flags, err := unix.FcntlInt(opened.file.Fd(), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("F_GETFD got %#x, %v, expected FD_CLOEXEC", flags, err)
	}
	isVDSO := func(m Mapping) bool { return m.Name == "[vdso]" }
	for name, f := range map[string]*File{"by path": nil, "opened": opened} {
		before, err := f.Mappings()
		if err != nil {
			t.Fatalf("%s: Mappings() failed: %v", name, err)
		}
		page, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ, unix.MAP_SHARED|unix.MAP_ANON)
		if err != nil {
			t.Fatalf("unix.Mmap() failed: %v", err)
		}
		defer unix.Munmap(page)
		start := reflect.ValueOf(page).Pointer()
		after, err := f.Mappings()
		if err != nil {
			t.Fatalf("%s: Mappings() failed: %v", name, err)
		}
		i := slices.IndexFunc(after, func(m Mapping) bool { return m.Start == start })
		if i < 0 {
			t.Fatalf("%s: got no mapping at %#x in %d mappings", name, start, len(after))
		}
		got := after[i]
		got.Name = ""
		expected := Mapping{
			Start:      start,
			End:        start + uintptr(os.Getpagesize()),
			AccessType: hostarch.Read,
			Shared:     true,
		}
		if got != expected {
			t.Errorf("%s: got %+v, expected %+v", name, got, expected)
		}
		if len(after) <= fillerMappings {
			t.Errorf("%s: got %d mappings, expected more than %d", name, len(after), fillerMappings)
		}
		// The vDSO is after the mappings of the test.
		if !slices.ContainsFunc(after, isVDSO) {
			t.Errorf("%s: got no vDSO in %d mappings", name, len(after))
		}
		if !slices.ContainsFunc(before, isVDSO) {
			t.Errorf("%s: a later Mappings() call changed the names of an earlier result", name)
		}
	}
	if err := opened.Close(); err != nil {
		t.Errorf("Close() failed: %v", err)
	}
	if err := (*File)(nil).Close(); err != nil {
		t.Errorf("Close() of a nil File failed: %v", err)
	}
	if _, err := opened.Mappings(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Mappings() after Close(): got %v, expected %v", err, os.ErrClosed)
	}
}

// TestParse verifies `parse` behavior.
func TestParse(t *testing.T) {
	const listing = "55d0c7a4e000-55d0c7a50000 r--p 00000000 fd:01 1234567                    /usr/bin/cat\n" +
		"55d0c7a50000-55d0c7a55000 r-xp 00002000 103:02 1234567                   /usr/bin/cat\n" +
		"7f1c2a000000-7f1c2a021000 rw-p 00000000 00:00 0 \n" +
		"7f1c2a021000-7f1c2a022000 ---p 00000000 00:00 0\n" +
		"7f1c2a100000-7f1c2a101000 rw-s 00001000 00:01 2053                       /dev/zero (deleted)\n" +
		"7ffd1b5f2000-7ffd1b5f4000 r-xp 00000000 00:00 0                          [vdso]\n" +
		"ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]\n"
	expected := []Mapping{
		{Start: 0x55d0c7a4e000, End: 0x55d0c7a50000, AccessType: hostarch.Read, Name: "/usr/bin/cat"},
		{Start: 0x55d0c7a50000, End: 0x55d0c7a55000, AccessType: hostarch.ReadExecute, Offset: 0x2000, Name: "/usr/bin/cat"},
		{Start: 0x7f1c2a000000, End: 0x7f1c2a021000, AccessType: hostarch.ReadWrite},
		{Start: 0x7f1c2a021000, End: 0x7f1c2a022000},
		{Start: 0x7f1c2a100000, End: 0x7f1c2a101000, AccessType: hostarch.ReadWrite, Shared: true, Offset: 0x1000, Name: "/dev/zero (deleted)"},
		{Start: 0x7ffd1b5f2000, End: 0x7ffd1b5f4000, AccessType: hostarch.ReadExecute, Name: "[vdso]"},
		{Start: 0xffffffffff600000, End: 0xffffffffff601000, AccessType: hostarch.Execute, Name: "[vsyscall]"},
	}
	if got, err := parse(listing); err != nil || !slices.Equal(got, expected) {
		t.Errorf("parse() got %+v, %v, expected %+v", got, err, expected)
	}
	if got, err := parse(""); err == nil {
		t.Errorf("parse() of an empty listing got %+v, expected an error", got)
	}
	for _, malformed := range []string{
		"\n",
		"7f1c2a000000 rw-p 00000000 00:00 0 \n",
		"7f1c2a00000g-7f1c2a021000 rw-p 00000000 00:00 0 \n",
		"7f1c2a000000-10000000000000000 rw-p 00000000 00:00 0 \n",
		"7f1c2a000000-7f1c2a000000 rw-p 00000000 00:00 0 \n",
		"7f1c2a021000-7f1c2a000000 rw-p 00000000 00:00 0 \n",
		"7f1c2a000000-7f1c2a021000 rw- 00000000 00:00 0 \n",
		"7f1c2a000000-7f1c2a021000 Rw-p 00000000 00:00 0 \n",
		"7f1c2a000000-7f1c2a021000 rW-p 00000000 00:00 0 \n",
		"7f1c2a000000-7f1c2a021000 rwXp 00000000 00:00 0 \n",
		"7f1c2a000000-7f1c2a021000 rw-P 00000000 00:00 0 \n",
		"7f1c2a000000-7f1c2a021000 rw-p 0000000g 00:00 0 \n",
		"7f1c2a000000-7f1c2a021000 rw-p 00000000 00:00\n",
	} {
		if got, err := parse(listing + malformed); err == nil {
			t.Errorf("parse() of a listing that ends with %q got %+v, expected an error", malformed, got)
		}
	}
}
