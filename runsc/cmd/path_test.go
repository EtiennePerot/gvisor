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
	"os"
	"path/filepath"
	"testing"
)

func TestAbsBundleDirOrDie(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	wd, link := filepath.Join(dir, "real", "wd"), filepath.Join(dir, "link")
	if err := os.MkdirAll(wd, 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", wd, err)
	}
	if err := os.Symlink(wd, link); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	// `PWD` then names the symlink, as after `cd` in a shell.
	t.Chdir(link)
	for _, tc := range []struct {
		bundleDir string
		want      string
	}{
		{bundleDir: "", want: wd},
		// `..` is the parent of the directory, not of the symlink.
		{bundleDir: "../b", want: filepath.Join(dir, "real", "b")},
		{bundleDir: "/a/../b", want: "/a/../b"},
	} {
		if got := absBundleDirOrDie(tc.bundleDir); got != tc.want {
			t.Errorf("absBundleDirOrDie(%q) = %q, want %q", tc.bundleDir, got, tc.want)
		}
	}
}
