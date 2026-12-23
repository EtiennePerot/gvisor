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

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
)

func TestAbsBundleDir(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	wd, link := filepath.Join(dir, "real", "wd"), filepath.Join(dir, "link")
	if err := os.MkdirAll(wd, 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", wd, err)
	}
	b := filepath.Join(dir, "real", "b")
	if err := os.Mkdir(b, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", b, err)
	}
	if err := os.Symlink(wd, link); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	if err := os.Symlink("b", filepath.Join(dir, "real", "rb")); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	t.Chdir(link) // Working dir now has a symlink in it.
	var logs strings.Builder
	previous := log.Log().Emitter
	log.SetTarget(&log.Writer{Next: &logs})
	defer log.SetTarget(previous)
	for _, tc := range []struct {
		bundleDir   string
		want        string
		wantWarning bool
	}{
		{bundleDir: "", want: wd},
		{bundleDir: link, want: wd, wantWarning: true},
		// `..` is the parent of the directory, not of the symlink.
		{bundleDir: "../b", want: b},
		{bundleDir: "../rb", want: b, wantWarning: true},
		{bundleDir: dir + "//real/./wd/../b/", want: b},
		{bundleDir: link + "/../b", want: b, wantWarning: true},
		{bundleDir: "../../link/../b", want: b, wantWarning: true},
	} {
		logs.Reset()
		got, err := absBundleDir(tc.bundleDir)
		if err != nil || got != tc.want {
			t.Errorf("absBundleDir(%q) = (%q, %v), want %q", tc.bundleDir, got, err, tc.want)
		}
		if gotWarning := strings.Contains(logs.String(), "PERF:"); gotWarning != tc.wantWarning {
			t.Errorf("absBundleDir(%q) PERF warning: got %t, want %t", tc.bundleDir, gotWarning, tc.wantWarning)
		}
	}
	if got, err := absBundleDir("missing"); err == nil {
		t.Errorf("absBundleDir(%q) = %q, want an error", "missing", got)
	}
	// `link` leads to `wd` but is not `wd`.
	if err := checkSameFile(link, wd); err == nil {
		t.Errorf("checkSameFile(%q, %q) succeeded, want an error", link, wd)
	}

	// The text of this link names another directory than the one it leads to.
	gone, other := filepath.Join(dir, "gone"), filepath.Join(dir, "gone (deleted)")
	for _, d := range []string{gone, other} {
		if err := os.Mkdir(d, 0755); err != nil {
			t.Fatalf("os.Mkdir(%q) failed: %v", d, err)
		}
	}
	goneDir, err := os.Open(gone)
	if err != nil {
		t.Fatalf("os.Open(%q) failed: %v", gone, err)
	}
	defer goneDir.Close()
	if err := os.Remove(gone); err != nil {
		t.Fatalf("os.Remove(%q) failed: %v", gone, err)
	}
	path := fmt.Sprintf("/proc/self/fd/%d", goneDir.Fd())
	if got, err := filepath.EvalSymlinks(path); err != nil || got != other {
		t.Fatalf("filepath.EvalSymlinks(%q) = (%q, %v), want %q", path, got, err, other)
	}
	if got, err := absBundleDir(path); err == nil {
		t.Errorf("absBundleDir(%q) = %q, want an error", path, got)
	}

	realDir := filepath.Join(dir, "real")
	t.Run("mount over parent of working directory", func(t *testing.T) {
		if err := unix.Mount(realDir, realDir, "", unix.MS_BIND, ""); err != nil {
			t.Fatalf("unix.Mount(%q) failed: %v", realDir, err)
		}
		defer unix.Unmount(realDir, unix.MNT_DETACH)
		if got, err := filepath.EvalSymlinks("/proc/self/cwd"); err != nil || got != wd {
			t.Fatalf("filepath.EvalSymlinks(%q) = (%q, %v), want %q", "/proc/self/cwd", got, err, wd)
		}
		for _, bundleDir := range []string{"", "../b", "../rb", "/proc/self/cwd"} {
			if got, err := absBundleDir(bundleDir); err == nil {
				t.Errorf("absBundleDir(%q) = %q, want an error", bundleDir, got)
			}
		}
		// An absolute path does not use the working directory.
		if got, err := absBundleDir(b); err != nil || got != b {
			t.Errorf("absBundleDir(%q) = (%q, %v), want %q", b, got, err, b)
		}
	})
	t.Run("symlink in mount over ancestor of working directory", func(t *testing.T) {
		if err := unix.Mount("tmpfs", dir, "tmpfs", 0, ""); err != nil {
			t.Fatalf("unix.Mount(%q) failed: %v", dir, err)
		}
		defer unix.Unmount(dir, unix.MNT_DETACH)
		if err := os.Symlink("/proc/self/cwd/..", realDir); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		if err := checkSameFile(wd, "."); err != nil {
			t.Fatalf("checkSameFile(%q, %q) failed: %v", wd, ".", err)
		}
		for _, bundleDir := range []string{"", "../b"} {
			if got, err := absBundleDir(bundleDir); err == nil {
				t.Errorf("absBundleDir(%q) = %q, want an error", bundleDir, got)
			}
		}
	})
}

func TestCheckSymlinkFreeDir(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", sub, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0644); err != nil {
		t.Fatalf("os.WriteFile() failed: %v", err)
	}
	if err := os.Symlink("sub", filepath.Join(dir, "link")); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0644); err != nil {
		t.Fatalf("unix.Mkfifo() failed: %v", err)
	}
	t.Chdir(dir)
	check := func(path string, want bool) {
		t.Helper()
		if err := checkSymlinkFreeDir(path); (err == nil) != want {
			t.Errorf("checkSymlinkFreeDir(%q) = %v, want success: %t", path, err, want)
		}
	}
	for _, path := range []string{".", "..", "/", "sub", "sub/", "sub/../sub/.", sub} {
		check(path, true)
	}
	for _, path := range []string{"", "missing", "file", "file/", "fifo", "link", "link/", "link/../sub", dir + "/link", fmt.Sprintf("/proc/%d/cwd", os.Getpid()), fmt.Sprintf("/proc/%d/root", os.Getpid())} {
		check(path, false)
	}

	if err := unix.Mount("tmpfs", sub, "tmpfs", unix.MS_RDONLY, ""); err != nil {
		t.Fatalf("unix.Mount(%q) failed: %v", sub, err)
	}
	defer unix.Unmount(sub, unix.MNT_DETACH)
	check(sub, true)
}

func TestEvalSymlinks(t *testing.T) {
	dir := t.TempDir()
	wd := filepath.Join(dir, "a")
	for _, d := range []string{filepath.Join(wd, "b"), filepath.Join(dir, "c")} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("os.MkdirAll(%q) failed: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0644); err != nil {
		t.Fatalf("os.WriteFile() failed: %v", err)
	}
	for link, target := range map[string]string{
		"abs":      wd,
		"rel":      "a/b",
		"a/up":     "../c",
		"chain":    "rel",
		"root":     "/",
		"tofile":   "file",
		"dangling": "missing",
		"loop":     "loop",
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
	}
	t.Chdir(wd)
	for _, path := range []string{
		".", "..", "../..", "/", "//", "/..",
		"b", "b/", "./b/..", "../c", "missing",
		"up", "up/..", "../rel", "../rel/..", "../chain/../../c",
		"../abs/b", "../root", "../root/..",
		"../file", "../file/", "../file/..", "../tofile", "../tofile/",
		"../dangling", "../loop",
		dir + "/abs/up", dir + "/rel/../up", dir + "//a/./b/", dir + "/root",
	} {
		want, wantErr := filepath.EvalSymlinks(path)
		got, err := evalSymlinks(path)
		if got != want || (err != nil) != (wantErr != nil) {
			t.Errorf("evalSymlinks(%q) = (%q, %v), filepath.EvalSymlinks(%q) = (%q, %v)", path, got, err, path, want, wantErr)
		}
	}
}
