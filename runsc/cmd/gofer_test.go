// Copyright 2018 The gVisor Authors.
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
	"path"
	"path/filepath"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/gofer/fs/filter"
	"gvisor.dev/gvisor/runsc/specutils"
)

func tmpDir() string {
	if dir, ok := os.LookupEnv("TEST_TMPDIR"); ok {
		return dir
	}
	return "/tmp"
}

type dir struct {
	rel  string
	link string
}

func construct(root string, dirs []dir) error {
	for _, d := range dirs {
		p := path.Join(root, d.rel)
		if d.link == "" {
			if err := os.MkdirAll(p, 0755); err != nil {
				return fmt.Errorf("error creating dir: %v", err)
			}
		} else {
			if err := os.MkdirAll(path.Dir(p), 0755); err != nil {
				return fmt.Errorf("error creating dir: %v", err)
			}
			if err := os.Symlink(d.link, p); err != nil {
				return fmt.Errorf("error creating symlink: %v", err)
			}
		}
	}
	return nil
}

func TestResolveSymlinks(t *testing.T) {
	root, err := os.MkdirTemp(tmpDir(), "root")
	if err != nil {
		t.Fatal("os.MkdirTemp() failed:", err)
	}
	dirs := []dir{
		{"dir1/dir11/dir111/dir1111", ""}, // Just a boring dir
		{"dir1/lnk12", "dir11"},           // Link to sibling
		{"dir1/lnk13", "./dir11"},         // Link to sibling through self
		{"dir1/lnk14", "../dir1/dir11"},   // Link to sibling through parent
		{"dir1/dir15/lnk151", ".."},       // Link to parent
		{"dir1/lnk16", "dir11/dir111"},    // Link to child
		{"dir1/lnk17", "."},               // Link to self
		{"dir1/lnk18", "lnk13"},           // Link to link
		{"lnk2", "dir1/lnk13"},            // Link to link to link
		{"dir3/dir21/lnk211", "../.."},    // Link to root relative
		{"dir3/lnk22", "/"},               // Link to root absolute
		{"dir3/lnk23", "/dir1"},           // Link to dir absolute
		{"dir3/lnk24", "/dir1/lnk12"},     // Link to link absolute
		{"lnk5", "../../.."},              // Link outside root
	}
	if err := construct(root, dirs); err != nil {
		t.Fatal("construct failed:", err)
	}

	tests := []struct {
		name        string
		rel         string
		want        string
		compareHost bool
	}{
		{name: "root", rel: "/", want: "/", compareHost: true},
		{name: "basic dir", rel: "/dir1/dir11/dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "dot 1", rel: "/dir1/dir11/./dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "dot 2", rel: "/dir1/././dir11/./././././dir111/.", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "dotdot 1", rel: "/dir1/dir11/../dir15", want: "/dir1/dir15", compareHost: true},
		{name: "dotdot 2", rel: "/dir1/dir11/dir1111/../..", want: "/dir1", compareHost: true},

		{name: "link sibling", rel: "/dir1/lnk12", want: "/dir1/dir11", compareHost: true},
		{name: "link sibling + dir", rel: "/dir1/lnk12/dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "link sibling through self", rel: "/dir1/lnk13", want: "/dir1/dir11", compareHost: true},
		{name: "link sibling through parent", rel: "/dir1/lnk14", want: "/dir1/dir11", compareHost: true},

		{name: "link parent", rel: "/dir1/dir15/lnk151", want: "/dir1", compareHost: true},
		{name: "link parent + dir", rel: "/dir1/dir15/lnk151/dir11", want: "/dir1/dir11", compareHost: true},
		{name: "link child", rel: "/dir1/lnk16", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "link child + dir", rel: "/dir1/lnk16/dir1111", want: "/dir1/dir11/dir111/dir1111", compareHost: true},
		{name: "link self", rel: "/dir1/lnk17", want: "/dir1", compareHost: true},
		{name: "link self + dir", rel: "/dir1/lnk17/dir11", want: "/dir1/dir11", compareHost: true},

		{name: "link^2", rel: "/dir1/lnk18", want: "/dir1/dir11", compareHost: true},
		{name: "link^2 + dir", rel: "/dir1/lnk18/dir111", want: "/dir1/dir11/dir111", compareHost: true},
		{name: "link^3", rel: "/lnk2", want: "/dir1/dir11", compareHost: true},
		{name: "link^3 + dir", rel: "/lnk2/dir111", want: "/dir1/dir11/dir111", compareHost: true},

		{name: "link abs", rel: "/dir3/lnk23", want: "/dir1"},
		{name: "link abs + dir", rel: "/dir3/lnk23/dir11", want: "/dir1/dir11"},
		{name: "link^2 abs", rel: "/dir3/lnk24", want: "/dir1/dir11"},
		{name: "link^2 abs + dir", rel: "/dir3/lnk24/dir111", want: "/dir1/dir11/dir111"},

		{name: "root link rel", rel: "/dir3/dir21/lnk211", want: "/", compareHost: true},
		{name: "root link abs", rel: "/dir3/lnk22", want: "/"},
		{name: "root contain link", rel: "/lnk5/dir1", want: "/dir1"},
		{name: "root contain dotdot", rel: "/dir1/dir11/../../../../../../../..", want: "/"},

		{name: "crazy", rel: "/dir3/dir21/lnk211/dir3/lnk22/dir1/dir11/../../lnk5/dir3/../dir3/lnk24/dir111/dir1111/..", want: "/dir1/dir11/dir111"},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got, err := sandboxsetup.ResolveSymlinks(root, tst.rel)
			if err != nil {
				t.Errorf("ResolveSymlinks(root, %q) failed: %v", tst.rel, err)
			}
			want := path.Join(root, tst.want)
			if got != want {
				t.Errorf("ResolveSymlinks(root, %q) got: %q, want: %q", tst.rel, got, want)
			}
			if tst.compareHost {
				// Check that host got to the same end result.
				host, err := filepath.EvalSymlinks(path.Join(root, tst.rel))
				if err != nil {
					t.Errorf("path.EvalSymlinks(root, %q) failed: %v", tst.rel, err)
				}
				if host != got {
					t.Errorf("ResolveSymlinks(root, %q) got: %q, want: %q", tst.rel, host, got)
				}
			}
		})
	}
}

func TestResolveSymlinksLoop(t *testing.T) {
	root, err := os.MkdirTemp(tmpDir(), "root")
	if err != nil {
		t.Fatal("os.MkdirTemp() failed:", err)
	}
	dirs := []dir{
		{"loop1", "loop2"},
		{"loop2", "loop1"},
	}
	if err := construct(root, dirs); err != nil {
		t.Fatal("construct failed:", err)
	}
	if _, err := sandboxsetup.ResolveSymlinks(root, "loop1"); err == nil {
		t.Errorf("ResolveSymlinks() should have failed")
	}
}

func TestHostFSAccess(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cfgs          []connectionConfig
		hasExtensions bool
		want          filter.HostFSAccess
	}{
		{
			name: "no connection",
			want: filter.HostFSNone,
		},
		{
			name:          "no connection with extensions",
			hasExtensions: true,
			want:          filter.HostFSNone,
		},
		{
			name: "read-only connections",
			cfgs: []connectionConfig{
				{mountPath: "/dir", readonly: true},
				{mountPath: "/file", readonly: true, nonDir: true},
			},
			want: filter.HostFSReadOnly,
		},
		{
			name:          "read-only connections with extensions",
			cfgs:          []connectionConfig{{mountPath: "/dir", readonly: true}},
			hasExtensions: true,
			want:          filter.HostFSReadWrite,
		},
		{
			name: "single writable non-dir",
			cfgs: []connectionConfig{{mountPath: "/file", nonDir: true}},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "read-only directory then writable non-dir",
			cfgs: []connectionConfig{
				{mountPath: "/dir", readonly: true},
				{mountPath: "/file", nonDir: true},
			},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "writable non-dir then read-only directory",
			cfgs: []connectionConfig{
				{mountPath: "/file", nonDir: true},
				{mountPath: "/dir", readonly: true},
			},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name:          "writable non-dir with extensions",
			cfgs:          []connectionConfig{{mountPath: "/file", nonDir: true}},
			hasExtensions: true,
			want:          filter.HostFSReadWrite,
		},
		{
			name: "dev gofer",
			cfgs: []connectionConfig{{mountPath: "/dev", nonDir: true, devGofer: true}},
			want: filter.HostFSReadWrite,
		},
		{
			name: "non-dev-gofer mount at /dev",
			cfgs: []connectionConfig{{mountPath: "/dev", nonDir: true}},
			want: filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "writable directory",
			cfgs: []connectionConfig{
				{mountPath: "/file", nonDir: true},
				{mountPath: "/dir"},
			},
			want: filter.HostFSReadWrite,
		},
		{
			name: "writable directory before non-dir",
			cfgs: []connectionConfig{
				{mountPath: "/dir"},
				{mountPath: "/file", nonDir: true},
			},
			want: filter.HostFSReadWrite,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hostFSAccess(tc.cfgs, tc.hasExtensions); got != tc.want {
				t.Errorf("hostFSAccess() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGoferFilterAccess(t *testing.T) {
	for _, tc := range []struct {
		name           string
		directFS       bool
		allowUDSCreate bool
		hasExtensions  bool
		cfgs           []connectionConfig
		wantHostFS     filter.HostFSAccess
		wantUDSCreate  bool
	}{
		{
			name:           "lisafs readonly narrows UDSCreate",
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir", readonly: true}},
			wantHostFS:     filter.HostFSReadOnly,
			wantUDSCreate:  false,
		},
		{
			name:           "lisafs writable file narrows UDSCreate",
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/file", nonDir: true}},
			wantHostFS:     filter.HostFSReadWriteExistingFiles,
			wantUDSCreate:  false,
		},
		{
			name:           "lisafs writable dir keeps UDSCreate",
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSReadWrite,
			wantUDSCreate:  true,
		},
		{
			name:           "lisafs writable dir without UDSCreate",
			allowUDSCreate: false,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSReadWrite,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs no suppression writable dir without UDSCreate",
			directFS:       true,
			allowUDSCreate: false,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs no suppression writable dir keeps UDSCreate",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir"}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  true,
		},
		{
			name:           "directfs no suppression readonly narrows UDSCreate",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir", readonly: true}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs no suppression writable file narrows UDSCreate",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/file", nonDir: true}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs partial suppression ro mount with unsuppressed writable dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs: []connectionConfig{
				{mountPath: "/dir"},
				{mountPath: "/ro", readonly: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadOnly,
			wantUDSCreate: true,
		},
		{
			name:           "directfs partial suppression writable file with unsuppressed writable dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs: []connectionConfig{
				{mountPath: "/dir"},
				{mountPath: "/file", nonDir: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadWriteExistingFiles,
			wantUDSCreate: true,
		},
		{
			name:           "directfs partial suppression writable file with unsuppressed ro dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs: []connectionConfig{
				{mountPath: "/ro", readonly: true},
				{mountPath: "/file", nonDir: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadWriteExistingFiles,
			wantUDSCreate: false,
		},
		{
			name:           "directfs partial suppression with extensions",
			directFS:       true,
			allowUDSCreate: true,
			hasExtensions:  true,
			cfgs: []connectionConfig{
				{mountPath: "/ro1", readonly: true},
				{mountPath: "/ro2", readonly: true, suppressDirectFS: true},
			},
			wantHostFS:    filter.HostFSReadWrite,
			wantUDSCreate: true,
		},
		{
			name:           "no connections narrows UDSCreate",
			allowUDSCreate: true,
			hasExtensions:  true,
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  false,
		},
		{
			name:           "directfs suppressed writable dir",
			directFS:       true,
			allowUDSCreate: true,
			cfgs:           []connectionConfig{{mountPath: "/dir", suppressDirectFS: true}},
			wantHostFS:     filter.HostFSReadWrite,
			wantUDSCreate:  true,
		},
		{
			name:           "directfs no suppression with extensions",
			directFS:       true,
			allowUDSCreate: true,
			hasExtensions:  true,
			cfgs:           []connectionConfig{{mountPath: "/ro", readonly: true}},
			wantHostFS:     filter.HostFSNone,
			wantUDSCreate:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotHostFS, gotUDSCreate := goferFilterAccess(tc.directFS, tc.allowUDSCreate, tc.hasExtensions, tc.cfgs)
			if gotHostFS != tc.wantHostFS || gotUDSCreate != tc.wantUDSCreate {
				t.Errorf("goferFilterAccess() = (%v, %t), want (%v, %t)", gotHostFS, gotUDSCreate, tc.wantHostFS, tc.wantUDSCreate)
			}
		})
	}
}

func TestRejectDirOrSymlinkRoot(t *testing.T) {
	for _, tc := range []struct {
		name              string
		cfg               connectionConfig
		directFS          bool
		hostFS            filter.HostFSAccess
		udsCreateNarrowed bool
		want              bool
	}{
		{
			name:              "readonly connection never rejects",
			cfg:               connectionConfig{readonly: true},
			hostFS:            filter.HostFSReadOnly,
			udsCreateNarrowed: true,
			want:              false,
		},
		{
			name:              "devGofer never rejects",
			cfg:               connectionConfig{devGofer: true},
			hostFS:            filter.HostFSReadWriteExistingFiles,
			udsCreateNarrowed: true,
			want:              false,
		},
		{
			name:   "lisafs narrowed hostFS rejects",
			cfg:    connectionConfig{},
			hostFS: filter.HostFSReadWriteExistingFiles,
			want:   true,
		},
		{
			name:   "lisafs full hostFS does not reject",
			cfg:    connectionConfig{},
			hostFS: filter.HostFSReadWrite,
			want:   false,
		},
		{
			name:     "directfs unsuppressed without UDSCreate narrowing does not reject",
			cfg:      connectionConfig{},
			directFS: true,
			hostFS:   filter.HostFSNone,
			want:     false,
		},
		{
			name:     "directfs unsuppressed with partial suppression readonly does not reject",
			cfg:      connectionConfig{},
			directFS: true,
			hostFS:   filter.HostFSReadOnly,
			want:     false,
		},
		{
			name:     "directfs suppressed with narrowed hostFS rejects",
			cfg:      connectionConfig{suppressDirectFS: true},
			directFS: true,
			hostFS:   filter.HostFSReadWriteExistingFiles,
			want:     true,
		},
		{
			name:              "directfs unsuppressed with UDSCreate narrowed rejects",
			cfg:               connectionConfig{},
			directFS:          true,
			hostFS:            filter.HostFSNone,
			udsCreateNarrowed: true,
			want:              true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rejectDirOrSymlinkRoot(tc.cfg, tc.directFS, tc.hostFS, tc.udsCreateNarrowed); got != tc.want {
				t.Errorf("rejectDirOrSymlinkRoot() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestConnectionConfigs(t *testing.T) {
	type wantCfg struct {
		ioFD             int
		mountPath        string
		readonly         bool
		nonDir           bool
		suppressDirectFS bool
		devGofer         bool
	}
	bindSpec := func() *specs.Spec {
		return &specs.Spec{
			Mounts: []specs.Mount{
				{
					Source:      "foo",
					Type:        "bind",
					Destination: "/mnt",
				},
			},
		}
	}
	for _, tc := range []struct {
		name       string
		spec       *specs.Spec
		mountConfs []specutils.GoferMountConf
		ioFDs      []int
		devIoFD    int
		want       []wantCfg
	}{
		{
			name: "no suppression",
			spec: bindSpec(),
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
			},
			ioFDs:   []int{10, 11},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/"},
				{ioFD: 11, mountPath: "/mnt"},
			},
		},
		{
			name: "suppressed lisafs mount and nonDir",
			spec: bindSpec(),
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, NonDir: true},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, NonDir: true, SuppressDirectFS: true},
			},
			ioFDs:   []int{10, 11},
			devIoFD: -1,
			want: []wantCfg{
				// Rootfs is always treated as a directory (nonDir: false).
				{ioFD: 10, mountPath: "/"},
				{ioFD: 11, mountPath: "/mnt", nonDir: true, suppressDirectFS: true},
			},
		},
		{
			name: "suppressed erofs mount skipped",
			spec: bindSpec(),
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Erofs, Upper: specutils.NoOverlay, SuppressDirectFS: true},
			},
			ioFDs:   []int{10},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/"},
			},
		},
		{
			name: "suppressed bind rootfs",
			spec: &specs.Spec{},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, SuppressDirectFS: true},
			},
			ioFDs:   []int{10},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/", suppressDirectFS: true},
			},
		},
		{
			name: "suppressed erofs rootfs skipped",
			spec: &specs.Spec{},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Erofs, Upper: specutils.NoOverlay, SuppressDirectFS: true},
			},
			devIoFD: -1,
		},
		{
			name: "readonly overlays non-lisafs and devGofer",
			spec: &specs.Spec{
				Root: &specs.Root{Readonly: true},
				Mounts: []specs.Mount{
					{Type: "proc", Destination: "/proc"},
					{Type: "bind", Source: "/ro", Destination: "/ro", Options: []string{"ro"}},
					{Type: "bind", Source: "/rro", Destination: "/rro", Options: []string{"rro"}},
					{Type: "bind", Source: "/ovl", Destination: "/ovl"},
					{Type: "bind", Source: "/tmpfs-ovl", Destination: "/tmpfs-ovl"},
					{Type: "bind", Source: "/rw", Destination: "/rw"},
				},
			},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.MemoryOverlay},
				{Lower: specutils.NoneLower, Upper: specutils.MemoryOverlay},
				{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, NonDir: true},
			},
			ioFDs:   []int{10, 11, 12, 13, 14},
			devIoFD: 20,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/", readonly: true},
				{ioFD: 11, mountPath: "/ro", readonly: true},
				{ioFD: 12, mountPath: "/rro", readonly: true},
				{ioFD: 13, mountPath: "/ovl", readonly: true},
				{ioFD: 14, mountPath: "/rw", readonly: false, nonDir: true},
				{ioFD: 20, mountPath: "/dev", devGofer: true},
			},
		},
		{
			name: "overlaid rootfs is readonly",
			spec: &specs.Spec{Root: &specs.Root{Readonly: false}},
			mountConfs: []specutils.GoferMountConf{
				{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
			},
			ioFDs:   []int{10},
			devIoFD: -1,
			want: []wantCfg{
				{ioFD: 10, mountPath: "/", readonly: true},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Gofer{
				ioFDs:      tc.ioFDs,
				devIoFD:    tc.devIoFD,
				mountConfs: tc.mountConfs,
			}
			got := g.connectionConfigs(tc.spec, "/root")
			if len(got) != len(tc.want) {
				t.Fatalf("connectionConfigs() returned %d entries (%+v), want %d (%+v)", len(got), got, len(tc.want), tc.want)
			}
			for i, w := range tc.want {
				g := got[i]
				if g.ioFD != w.ioFD || g.mountPath != w.mountPath || g.readonly != w.readonly || g.nonDir != w.nonDir || g.suppressDirectFS != w.suppressDirectFS || g.devGofer != w.devGofer {
					t.Errorf("connectionConfigs()[%d] = %+v, want %+v", i, g, w)
				}
			}
		})
	}
}
