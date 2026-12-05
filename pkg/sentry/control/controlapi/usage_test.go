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

package controlapi

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// newMemfd returns a memfd of the given `size` with the given `seals`.
func newMemfd(t *testing.T, size int64, seals int) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("test", unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("MemfdCreate failed: %v", err)
	}
	f := os.NewFile(uintptr(fd), "test")
	t.Cleanup(func() { _ = f.Close() })
	if err := f.Truncate(size); err != nil {
		t.Fatalf("Truncate(%d) failed: %v", size, err)
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		t.Fatalf("F_ADD_SEALS(%#x) failed: %v", seals, err)
	}
	return f
}

func TestMemoryUsageRecord(t *testing.T) {
	platformFile := newMemfd(t, 0, 0)
	statsSize := int64(usage.RTMemoryStatsSize)

	t.Run("file of usage.Init", func(t *testing.T) {
		if err := usage.Init(); err != nil {
			t.Fatalf("usage.Init failed: %v", err)
		}
		usageFile := usage.MemoryAccounting.File
		if _, err := unix.FcntlInt(usageFile.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_GROW); err == nil {
			t.Errorf("F_ADD_SEALS succeeded on the usage file")
		}
		m, err := NewMemoryUsageRecord(*usageFile, *platformFile)
		if err != nil {
			t.Fatalf("NewMemoryUsageRecord failed: %v", err)
		}
		const mapped = 0x0123456789abcdef
		rtMapped := &usage.MemoryAccounting.RTMemoryStats.RTMapped
		rtMapped.Store(mapped)
		defer rtMapped.Store(0)
		got, unknown, total, err := m.Fetch()
		if err != nil || got != mapped || total != got+unknown {
			t.Errorf("Fetch: got mapped %#x, unknown %d, total %d, error %v, want mapped %#x", got, unknown, total, err, uint64(mapped))
		}
	})

	t.Run("file smaller than the stats", func(t *testing.T) {
		// The file has a part of the page that holds the stats.
		usageFile := newMemfd(t, 1, unix.F_SEAL_SHRINK)
		m, err := NewMemoryUsageRecord(*usageFile, *platformFile)
		if err != nil {
			t.Fatalf("NewMemoryUsageRecord failed: %v", err)
		}
		if got, _, _, err := m.Fetch(); err != nil || got != 0 {
			t.Errorf("Fetch: got mapped %#x, error %v, want 0", got, err)
		}
	})

	for _, test := range []struct {
		name  string
		size  int64
		seals int
	}{
		{name: "empty file", size: 0, seals: unix.F_SEAL_SHRINK},
		{name: "file that can shrink", size: statsSize, seals: unix.F_SEAL_GROW | unix.F_SEAL_SEAL},
	} {
		t.Run(test.name, func(t *testing.T) {
			usageFile := newMemfd(t, test.size, test.seals)
			if _, err := NewMemoryUsageRecord(*usageFile, *platformFile); err == nil {
				t.Errorf("NewMemoryUsageRecord succeeded")
			}
		})
	}

	t.Run("not a memfd", func(t *testing.T) {
		// We use the test binary itself as a sample mappable file here
		// to ensure it gets rejected, since it can't have seals.
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("Executable failed: %v", err)
		}
		usageFile, err := os.Open(exe)
		if err != nil {
			t.Fatalf("Open(%q) failed: %v", exe, err)
		}
		defer usageFile.Close()
		if _, err := NewMemoryUsageRecord(*usageFile, *platformFile); err == nil {
			t.Errorf("NewMemoryUsageRecord succeeded")
		}
	})
}
