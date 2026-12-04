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

package specutils

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenAndTruncateRegularFile(t *testing.T) {
	const oldContent = "old-bytes"
	for _, tc := range []struct {
		name string
		// setup prepares path, and returns a file that must keep oldContent.
		setup   func(t *testing.T, path string) string
		wantErr bool
	}{
		{
			name:  "missing file",
			setup: func(t *testing.T, path string) string { return "" },
		},
		{
			name: "regular file",
			setup: func(t *testing.T, path string) string {
				if err := os.WriteFile(path, []byte(oldContent), 0600); err != nil {
					t.Fatalf("os.WriteFile(%q) failed: %v", path, err)
				}
				return ""
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, path string) string {
				target := path + ".target"
				if err := os.WriteFile(target, []byte(oldContent), 0600); err != nil {
					t.Fatalf("os.WriteFile(%q) failed: %v", target, err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatalf("os.Symlink(%q, %q) failed: %v", target, path, err)
				}
				return target
			},
			wantErr: true,
		},
		{
			name: "FIFO without reader",
			setup: func(t *testing.T, path string) string {
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatalf("unix.Mkfifo(%q) failed: %v", path, err)
				}
				return ""
			},
			wantErr: true,
		},
		{
			name: "FIFO with reader",
			setup: func(t *testing.T, path string) string {
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatalf("unix.Mkfifo(%q) failed: %v", path, err)
				}
				rfd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("unix.Open(%q) failed: %v", path, err)
				}
				t.Cleanup(func() {
					var buf [1]byte
					if n, err := unix.Read(rfd, buf[:]); n != 0 || err != nil {
						t.Errorf("unix.Read() from FIFO = (%d, %v), want (0, nil)", n, err)
					}
					_ = unix.Close(rfd)
				})
				return ""
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "file")
			keep := tc.setup(t, path)

			f, err := OpenAndTruncateRegularFile(path, 0644)
			if tc.wantErr {
				if err == nil {
					_ = f.Close()
					t.Fatalf("OpenAndTruncateRegularFile(%q) succeeded, want error", path)
				}
				if keep != "" {
					if got, err := os.ReadFile(keep); err != nil || string(got) != oldContent {
						t.Errorf("os.ReadFile(%q) = (%q, %v), want (%q, nil)", keep, got, err, oldContent)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("OpenAndTruncateRegularFile(%q) failed: %v", path, err)
			}
			defer func() { _ = f.Close() }()
			flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
			if err != nil {
				t.Fatalf("unix.FcntlInt(F_GETFL) failed: %v", err)
			}
			if flags&unix.O_NONBLOCK != 0 {
				t.Errorf("file status flags = %#x, want O_NONBLOCK cleared", flags)
			}
			if _, err := f.Write([]byte("new")); err != nil {
				t.Fatalf("f.Write() failed: %v", err)
			}
			if err := f.Close(); err != nil {
				t.Fatalf("f.Close() failed: %v", err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != "new" {
				t.Errorf("os.ReadFile(%q) = (%q, %v), want (%q, nil)", path, got, err, "new")
			}
		})
	}
}
