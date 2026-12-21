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
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/gofer/net/egressfilter"
	"gvisor.dev/gvisor/runsc/sandbox"
)

func TestIDMapSlice(t *testing.T) {
	for _, tc := range []struct {
		input   string
		want    idMapSlice
		wantErr error
	}{
		{input: "0 1000 1", want: idMapSlice{{ContainerID: 0, HostID: 1000, Size: 1}}},
		{input: "2147483648 4294967294 1", want: idMapSlice{{ContainerID: 2147483648, HostID: 4294967294, Size: 1}}},
		{input: "0 0 4294967295", want: idMapSlice{{ContainerID: 0, HostID: 0, Size: 4294967295}}},
		{input: "0 1000 1,100 2000 10", want: idMapSlice{{ContainerID: 0, HostID: 1000, Size: 1}, {ContainerID: 100, HostID: 2000, Size: 10}}},
		{input: "foo 1000 1", wantErr: strconv.ErrSyntax},
		{input: "0 foo 1", wantErr: strconv.ErrSyntax},
		{input: "0 1000 foo", wantErr: strconv.ErrSyntax},
		{input: "-1 1000 1", wantErr: strconv.ErrSyntax},
		{input: "0 -1 1", wantErr: strconv.ErrSyntax},
		{input: "0 1000 -1", wantErr: strconv.ErrSyntax},
		{input: "4294967296 1000 1", wantErr: strconv.ErrRange},
		{input: "0 4294967296 1", wantErr: strconv.ErrRange},
		{input: "0 1000 4294967297", wantErr: strconv.ErrRange},
	} {
		t.Run(tc.input, func(t *testing.T) {
			var got idMapSlice
			if err := got.Set(tc.input); !errors.Is(err, tc.wantErr) {
				t.Errorf("Set(%q): got error %v, want %v", tc.input, err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Set(%q): unexpected mappings (-want +got):\n%s", tc.input, diff)
			}
		})
	}
}

func TestPasstResolvConf(t *testing.T) {
	filter, err := egressfilter.New(egressfilter.Options{LocalAddrs: []netip.Addr{netip.MustParseAddr("192.168.122.1")}})
	if err != nil {
		t.Fatalf("egressfilter.New() failed: %v", err)
	}

	for _, tc := range []struct {
		name   string
		in     string
		want   string
		wantOK bool
	}{
		{
			name: "loopback only falls back to 8.8.8.8 and drops search domain and options",
			in:   "# Dynamic resolv.conf\nnameserver 127.0.0.53\nnameserver 127.0.0.1\nsearch corp.example.com\ndomain corp.example.com\noptions edns0 trust-ad\n",
			want: "nameserver 8.8.8.8\n",
		},
		{
			name:   "non-loopback ipv4 kept and ipv6 link-local host-ip and guest-ip skipped",
			in:     "nameserver ::1\nnameserver 169.254.169.254\nnameserver 192.168.122.1\nnameserver 10.0.2.15\nnameserver 1.1.1.1\nnameserver 8.8.4.4\n",
			want:   "nameserver 1.1.1.1\nnameserver 8.8.4.4\n",
			wantOK: true,
		},
		{
			name: "malformed global ipv6 and ipv4-mapped loopback skipped",
			in:   "; comment\nnameserver\nnameserver not-an-ip\nnameserver 2001:4860:4860::8888\nnameserver ::ffff:127.0.0.1\n",
			want: "nameserver 8.8.8.8\n",
		},
		{
			name:   "ipv4-mapped ipv6 kept and tabs and comments removed",
			in:     "  search a.example   b.example # comment\r\ndomain sub.example ; semi\nnameserver\t::ffff:1.1.1.1 # quad1\noptions ndots:2 # opt\nsortlist 130.155.160.0\n",
			want:   "nameserver 1.1.1.1\nsearch a.example b.example\ndomain sub.example\noptions ndots:2\n",
			wantOK: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := passtResolvConf(tc.in, filter); got != tc.want || ok != tc.wantOK {
				t.Errorf("passtResolvConf() = %q, %t, want %q, %t", got, ok, tc.want, tc.wantOK)
			}
		})
	}

	// Without a filter (host interface addresses unreadable), no host
	// nameserver is known to pass netgofer, so only the fallback remains.
	if got, ok := passtResolvConf("nameserver 1.1.1.1\n", nil); got != "nameserver 8.8.8.8\n" || ok {
		t.Errorf("passtResolvConf(nil filter) = %q, %t, want %q, false", got, ok, "nameserver 8.8.8.8\n")
	}
}

func writeFakePasstScript(t *testing.T, name, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"passt %s\"\n  exit 0\nfi\nexit 1\n", version)
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", path, err)
	}
	return path
}

func writeResolvConfRoot(t *testing.T, contents string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0755); err != nil {
		t.Fatalf("os.MkdirAll() failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "resolv.conf"), []byte(contents), 0644); err != nil {
		t.Fatalf("os.WriteFile() failed: %v", err)
	}
	return root
}

func TestMountPasstResolvConf(t *testing.T) {
	t.Run("mounts filtered copy in private directory and cleans up", func(t *testing.T) {
		// The file must stay readable by non-root sandbox users under a
		// restrictive umask.
		oldMask := unix.Umask(0077)
		t.Cleanup(func() { unix.Umask(oldMask) })
		// The loopback nameserver is dropped.
		root := writeResolvConfRoot(t, "nameserver 127.0.0.53\nnameserver 192.0.2.53\nsearch corp.example\n")
		const want = "nameserver 192.0.2.53\nsearch corp.example\n"
		spec := &specs.Spec{}
		clean, err := mountPasstResolvConf(spec, root)
		if err != nil {
			t.Fatalf("mountPasstResolvConf() failed: %v", err)
		}
		t.Cleanup(clean)
		if len(spec.Mounts) != 1 || spec.Mounts[0].Destination != "/etc/resolv.conf" {
			t.Fatalf("spec.Mounts = %+v, want 1 mount for /etc/resolv.conf", spec.Mounts)
		}
		if spec.Mounts[0].Type != "bind" || !slices.Equal(spec.Mounts[0].Options, []string{"ro"}) {
			t.Errorf("spec.Mounts[0] = %+v, want Type=\"bind\" and Options=[\"ro\"]", spec.Mounts[0])
		}
		src := spec.Mounts[0].Source
		got, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("os.ReadFile(%q) failed: %v", src, err)
		}
		if string(got) != want {
			t.Errorf("resolv.conf = %q, want %q", got, want)
		}
		for path, wantPerm := range map[string]os.FileMode{src: 0644, filepath.Dir(src): 0700} {
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatalf("os.Stat(%q) failed: %v", path, err)
			}
			if fi.Mode().Perm() != wantPerm {
				t.Errorf("%q mode = %v, want permissions %v", path, fi.Mode(), wantPerm)
			}
		}

		clean()
		if _, err := os.Stat(filepath.Dir(src)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("after clean(), stat err = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("systemd-resolved stub uses upstream servers", func(t *testing.T) {
		const stub = "nameserver 127.0.0.53\nsearch stub.example\noptions edns0 trust-ad\n"
		for _, tc := range []struct {
			name     string
			upstream string
			want     string
		}{
			{name: "upstream file", upstream: "nameserver 192.0.2.53\nsearch corp.example\n", want: "nameserver 192.0.2.53\nsearch corp.example\n"},
			{name: "loopback upstream", upstream: "nameserver 127.0.0.1\nsearch corp.example\n", want: "nameserver 8.8.8.8\n"},
			{name: "no upstream file", want: "nameserver 8.8.8.8\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := writeResolvConfRoot(t, stub)
				if tc.upstream != "" {
					path := filepath.Join(root, systemdResolvedUpstream)
					if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
						t.Fatalf("os.MkdirAll() failed: %v", err)
					}
					if err := os.WriteFile(path, []byte(tc.upstream), 0644); err != nil {
						t.Fatalf("os.WriteFile() failed: %v", err)
					}
				}
				spec := &specs.Spec{}
				clean, err := mountPasstResolvConf(spec, root)
				if err != nil {
					t.Fatalf("mountPasstResolvConf() failed: %v", err)
				}
				defer clean()
				if len(spec.Mounts) != 1 {
					t.Fatalf("spec.Mounts = %+v, want 1 mount", spec.Mounts)
				}
				if got, err := os.ReadFile(spec.Mounts[0].Source); err != nil || string(got) != tc.want {
					t.Errorf("resolv.conf = %q (err %v), want %q", got, err, tc.want)
				}
			})
		}
	})

	t.Run("valid symlink resolv.conf is mounted unless volume overlaps target or symlink hops", func(t *testing.T) {
		symlinkRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(symlinkRoot, "etc"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(symlinkRoot, "var"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		stubDir := filepath.Join(symlinkRoot, "run", "systemd", "resolve")
		if err := os.MkdirAll(stubDir, 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(stubDir, "stub-resolv.conf"), []byte("nameserver 192.0.2.54\n"), 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}
		if err := os.Symlink("../run", filepath.Join(symlinkRoot, "var", "run")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(symlinkRoot, "etc", "resolv.conf")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}

		// Without conflicting user mounts (or with a non-overlapping sibling
		// mount), the generated resolv.conf is mounted.
		for _, mounts := range [][]specs.Mount{
			nil,
			{{Source: "/host/other", Destination: "/run/other", Type: "bind"}},
		} {
			spec := &specs.Spec{Mounts: append([]specs.Mount{}, mounts...)}
			clean, err := mountPasstResolvConf(spec, symlinkRoot)
			if err != nil {
				t.Fatalf("mountPasstResolvConf() failed: %v", err)
			}
			if len(spec.Mounts) != len(mounts)+1 || spec.Mounts[len(spec.Mounts)-1].Destination != "/etc/resolv.conf" {
				clean()
				t.Fatalf("spec.Mounts = %+v, want generated /etc/resolv.conf mount added", spec.Mounts)
			}
			// The file comes from the symlink target.
			got, err := os.ReadFile(spec.Mounts[len(spec.Mounts)-1].Source)
			clean()
			if err != nil || string(got) != "nameserver 192.0.2.54\n" {
				t.Errorf("generated resolv.conf = %q (err %v), want %q", got, err, "nameserver 192.0.2.54\n")
			}
		}

		// User volumes covering /, /etc/resolv.conf, /run, /var/run (symlink
		// alias for /run), or the resolved symlink target skip the mount.
		for _, dst := range []string{"/", "/etc/resolv.conf", "/run", "/var/run", "/var/run/systemd/resolve/stub-resolv.conf", "/run/systemd/resolve/stub-resolv.conf"} {
			t.Run("volume_"+dst, func(t *testing.T) {
				spec := &specs.Spec{Mounts: []specs.Mount{{Source: "/host/vol", Destination: dst, Type: "bind"}}}
				if _, err := mountPasstResolvConf(spec, symlinkRoot); err == nil || len(spec.Mounts) != 1 {
					t.Errorf("dst=%q: spec.Mounts=%+v, want user mount alone", dst, spec.Mounts)
				}
			})
		}

		// Multi-hop symlink (/etc/resolv.conf -> /var/run/nm.conf -> /run/nm.conf)
		// with user volume covering an intermediate hop (/var).
		multiHopRoot := t.TempDir()
		for _, dir := range []string{"etc", "var", "run"} {
			if err := os.MkdirAll(filepath.Join(multiHopRoot, dir), 0755); err != nil {
				t.Fatalf("os.MkdirAll(%q) failed: %v", dir, err)
			}
		}
		if err := os.WriteFile(filepath.Join(multiHopRoot, "run", "nm.conf"), []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}
		if err := os.Symlink("/run", filepath.Join(multiHopRoot, "var", "run")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		if err := os.Symlink("/var/run/nm.conf", filepath.Join(multiHopRoot, "etc", "resolv.conf")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		spec := &specs.Spec{Mounts: []specs.Mount{{Source: "/host/var", Destination: "/var", Type: "bind"}}}
		if _, err := mountPasstResolvConf(spec, multiHopRoot); err == nil || len(spec.Mounts) != 1 {
			t.Errorf("multi-hop /var mount: spec.Mounts=%+v, want user mount alone", spec.Mounts)
		}
	})

	t.Run("earlier volume covering a later volume path skips the mount", func(t *testing.T) {
		// The later volume's destination is resolved inside the earlier
		// volume's source, which may hold a symlink to /etc.
		linkRoot := writeResolvConfRoot(t, "nameserver 192.0.2.53\n")
		for _, dir := range []string{"alias", "dir"} {
			if err := os.MkdirAll(filepath.Join(linkRoot, dir), 0755); err != nil {
				t.Fatalf("os.MkdirAll() failed: %v", err)
			}
		}
		for link, target := range map[string]string{
			"link":      "alias",
			"hop":       "dir/inner",
			"dir/inner": "/unrelated",
		} {
			if err := os.Symlink(target, filepath.Join(linkRoot, link)); err != nil {
				t.Fatalf("os.Symlink() failed: %v", err)
			}
		}
		for _, tc := range []struct {
			name      string
			dsts      []string
			wantMount bool
		}{
			{name: "nested", dsts: []string{"/alias", "/alias/settings"}, wantMount: false},
			{name: "later volume through root symlink", dsts: []string{"/alias", "/link/settings"}, wantMount: false},
			{name: "earlier volume through root symlink", dsts: []string{"/link", "/alias/settings"}, wantMount: false},
			// /hop resolves through /dir/inner, which the earlier volume
			// replaces.
			{name: "later volume symlink hop", dsts: []string{"/dir", "/hop"}, wantMount: false},
			{name: "later volume shadows earlier", dsts: []string{"/alias/settings", "/alias"}, wantMount: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				spec := &specs.Spec{}
				for i, dst := range tc.dsts {
					spec.Mounts = append(spec.Mounts, specs.Mount{Source: fmt.Sprintf("/host/vol%d", i), Destination: dst, Type: "bind"})
				}
				clean, err := mountPasstResolvConf(spec, linkRoot)
				if err == nil {
					defer clean()
				}
				if gotMount := err == nil && len(spec.Mounts) == len(tc.dsts)+1; gotMount != tc.wantMount {
					t.Errorf("spec.Mounts = %+v, want generated /etc/resolv.conf mount = %t", spec.Mounts, tc.wantMount)
				}
			})
		}
	})

	t.Run("missing, non-regular, dangling, or oversized resolv.conf skips bind mount", func(t *testing.T) {
		emptyRoot := t.TempDir()
		dirRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dirRoot, "etc", "resolv.conf"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		danglingRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(danglingRoot, "etc"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(danglingRoot, "etc", "resolv.conf")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		oversizedRoot := writeResolvConfRoot(t, strings.Repeat("#", maxResolvConfBytes)+"\nnameserver 192.0.2.53\n")
		for _, root := range []string{emptyRoot, dirRoot, danglingRoot, oversizedRoot} {
			spec := &specs.Spec{}
			if _, err := mountPasstResolvConf(spec, root); err == nil || len(spec.Mounts) != 0 {
				t.Errorf("root %q: spec.Mounts = %+v, want empty", root, spec.Mounts)
			}
		}
	})
}

func TestSetupRootlessNet(t *testing.T) {
	passtBin := writeFakePasstScript(t, "passt", "2026_01_01.abcdef0")
	oldPasstBin := writeFakePasstScript(t, "old-passt", "2024_02_20.1e6f92b")
	rootWithResolv := writeResolvConfRoot(t, "nameserver 127.0.0.1\n")

	newFlagConf := func(t *testing.T, args ...string) *config.Config {
		t.Helper()
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		config.RegisterFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("fs.Parse(%v) failed: %v", args, err)
		}
		conf, err := config.NewFromFlags(fs)
		if err != nil {
			t.Fatalf("config.NewFromFlags(%v) failed: %v", args, err)
		}
		return conf
	}

	t.Run("non-sandbox network leaves config untouched", func(t *testing.T) {
		var stderr bytes.Buffer
		doCmd := &Do{errOut: &stderr}
		conf := newFlagConf(t, "--rootless", "--network=host")
		spec := &specs.Spec{Root: &specs.Root{Path: rootWithResolv}}
		gotBin, clean, err := doCmd.setupRootlessNet(conf, spec, "/", sandbox.ResolvePasstBinary)
		if err != nil {
			t.Fatalf("setupRootlessNet(host) failed: %v", err)
		}
		clean()
		if gotBin.Path() != "" {
			t.Errorf("checkedPasstBin = %q, want empty", gotBin.Path())
		}
		if conf.Network != config.NetworkHost {
			t.Errorf("conf.Network = %v, want %v", conf.Network, config.NetworkHost)
		}
		if len(spec.Mounts) != 0 || spec.Linux != nil || stderr.Len() != 0 {
			t.Errorf("mounts=%+v linux=%+v stderr=%q, want untouched", spec.Mounts, spec.Linux, stderr.String())
		}
	})

	t.Run("quiet suppresses passt notice and host fallback warning", func(t *testing.T) {
		var stderr bytes.Buffer
		doCmd := &Do{quiet: true, errOut: &stderr}
		conf := &config.Config{
			Rootless:    true,
			Network:     config.NetworkSandbox,
			PasstBinary: passtBin,
		}
		gotBin, clean, err := doCmd.setupRootlessNet(conf, &specs.Spec{Root: &specs.Root{Path: rootWithResolv}}, "/", sandbox.ResolvePasstBinary)
		if err != nil {
			t.Fatalf("setupRootlessNet(passt) failed: %v", err)
		}
		clean()
		if gotBin.Path() != passtBin {
			t.Errorf("checkedPasstBin = %q, want %q", gotBin.Path(), passtBin)
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr on passt startup with --quiet = %q, want empty", stderr.String())
		}

		fallbackConf := &config.Config{Rootless: true, Network: config.NetworkSandbox}
		missingDefault := func(*config.Config) (string, error) { return "", errors.New("passt missing") }
		gotBin, clean, err = doCmd.setupRootlessNet(fallbackConf, &specs.Spec{}, "/", missingDefault)
		if err != nil {
			t.Fatalf("setupRootlessNet(fallback) failed: %v", err)
		}
		clean()
		if gotBin.Path() != "" {
			t.Errorf("checkedPasstBin on fallback = %q, want empty", gotBin.Path())
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr on host fallback with --quiet = %q, want empty", stderr.String())
		}
	})

	t.Run("host root mounts filtered resolv.conf and keeps root copy on overlap", func(t *testing.T) {
		hostRoot := writeResolvConfRoot(t, "nameserver 192.0.2.53\n")
		for _, tc := range []struct {
			name        string
			mounts      []specs.Mount
			wantMounted bool
		}{
			{name: "no overlapping mount", wantMounted: true},
			{name: "overlapping mount keeps root resolv.conf", mounts: []specs.Mount{{Destination: "/etc/resolv.conf"}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				doCmd := &Do{errOut: &stderr}
				conf := &config.Config{
					Rootless:    true,
					Network:     config.NetworkSandbox,
					PasstBinary: passtBin,
				}
				spec := &specs.Spec{
					Root:   &specs.Root{Path: hostRoot},
					Mounts: append([]specs.Mount(nil), tc.mounts...),
				}
				gotBin, clean, err := doCmd.setupRootlessNet(conf, spec, hostRoot, sandbox.ResolvePasstBinary)
				if err != nil {
					t.Fatalf("setupRootlessNet() failed: %v", err)
				}
				defer clean()
				if gotBin.Path() != passtBin {
					t.Errorf("checkedPasstBin = %q, want %q", gotBin.Path(), passtBin)
				}
				if spec.Linux == nil || len(spec.Linux.Namespaces) != 1 || spec.Linux.Namespaces[0].Type != specs.NetworkNamespace {
					t.Errorf("spec.Linux = %+v, want a new network namespace", spec.Linux)
				}
				if tc.wantMounted {
					if len(spec.Mounts) != 1 || spec.Mounts[0].Destination != "/etc/resolv.conf" || spec.Mounts[0].Type != "bind" || !slices.Equal(spec.Mounts[0].Options, []string{"ro"}) {
						t.Errorf("spec.Mounts = %+v, want 1 read-only bind mount for /etc/resolv.conf", spec.Mounts)
					}
					if strings.Contains(stderr.String(), "Keeping /etc/resolv.conf") {
						t.Errorf("stderr = %q, must not print Keeping /etc/resolv.conf", stderr.String())
					}
				} else {
					if len(spec.Mounts) != len(tc.mounts) {
						t.Errorf("spec.Mounts = %+v, want no generated resolv.conf mount", spec.Mounts)
					}
					if !strings.Contains(stderr.String(), "Keeping /etc/resolv.conf") {
						t.Errorf("stderr = %q, want notice about keeping /etc/resolv.conf", stderr.String())
					}
				}
			})
		}
	})

	t.Run("passt enabled adds netns and custom or erofs root keeps its own resolv.conf", func(t *testing.T) {
		for _, tc := range []struct {
			erofs string
			root  string
		}{
			{root: rootWithResolv},
			// --erofs keeps the default --root=/.
			{erofs: "/images/root.erofs", root: "/"},
		} {
			erofs := tc.erofs
			var stderr bytes.Buffer
			doCmd := &Do{erofs: erofs, errOut: &stderr}
			conf := &config.Config{
				Rootless:    true,
				Network:     config.NetworkSandbox,
				PasstBinary: passtBin,
			}
			spec := &specs.Spec{Root: &specs.Root{Path: tc.root}}
			gotBin, clean, err := doCmd.setupRootlessNet(conf, spec, "/", sandbox.ResolvePasstBinary)
			if err != nil {
				t.Fatalf("setupRootlessNet(erofs=%q) failed: %v", erofs, err)
			}
			clean()
			if gotBin.Path() != passtBin {
				t.Errorf("erofs=%q: checkedPasstBin = %q, want %q", erofs, gotBin.Path(), passtBin)
			}
			if len(spec.Mounts) != 0 {
				t.Errorf("erofs=%q: spec.Mounts=%+v, want no mount", erofs, spec.Mounts)
			}
			if spec.Linux == nil || len(spec.Linux.Namespaces) != 1 || spec.Linux.Namespaces[0].Type != specs.NetworkNamespace {
				t.Errorf("erofs=%q: spec.Linux = %+v, want a new network namespace", erofs, spec.Linux)
			}
			if !strings.Contains(stderr.String(), "Using passt") || !strings.Contains(stderr.String(), "Keeping /etc/resolv.conf") {
				t.Errorf("erofs=%q: stderr = %q, want passt notice and notice about keeping /etc/resolv.conf", erofs, stderr.String())
			}
			if conf.Network != config.NetworkSandbox {
				t.Errorf("erofs=%q: conf.Network = %v, want %v", erofs, conf.Network, config.NetworkSandbox)
			}
		}
	})

	t.Run("missing or old default passt switches to valid host config with warning", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			resolve     func(*config.Config) (string, error)
			wantWarning string
		}{
			{
				name: "missing default passt",
				resolve: func(*config.Config) (string, error) {
					return "", errors.New("default passt not found")
				},
				wantWarning: "default passt not found",
			},
			{
				name: "old default passt",
				resolve: func(*config.Config) (string, error) {
					return oldPasstBin, nil
				},
				wantWarning: "2024_07_26 or newer",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				doCmd := &Do{errOut: &stderr}
				conf := &config.Config{
					Rootless:           true,
					Network:            config.NetworkSandbox,
					NumNetworkChannels: 1,
				}
				spec := &specs.Spec{Root: &specs.Root{Path: rootWithResolv}}
				gotBin, clean, err := doCmd.setupRootlessNet(conf, spec, "/", tc.resolve)
				if err != nil {
					t.Fatalf("setupRootlessNet() failed: %v", err)
				}
				defer clean()
				if gotBin.Path() != "" {
					t.Errorf("checkedPasstBin = %q, want empty on fallback", gotBin.Path())
				}
				if len(spec.Mounts) != 0 || spec.Linux != nil {
					t.Errorf("mounts=%+v linux=%+v, want no passt setup", spec.Mounts, spec.Linux)
				}
				if conf.Network != config.NetworkHost {
					t.Errorf("conf.Network = %v, want %v", conf.Network, config.NetworkHost)
				}
				if err := conf.Validate(); err != nil {
					t.Errorf("conf.Validate() failed after fallback: %v", err)
				}
				if !strings.Contains(stderr.String(), tc.wantWarning) || !strings.Contains(stderr.String(), "switching to host") {
					t.Errorf("stderr = %q, want warning with %q and \"switching to host\"", stderr.String(), tc.wantWarning)
				}
				if strings.Contains(stderr.String(), "Using passt") {
					t.Errorf("stderr = %q, must not print \"Using passt\" on fallback", stderr.String())
				}
			})
		}
	})

	t.Run("explicit passt or sandbox-only network flags return error instead of switching to host", func(t *testing.T) {
		missingDefault := func(*config.Config) (string, error) {
			return "", errors.New("default passt not found")
		}
		for _, tc := range []struct {
			name    string
			conf    *config.Config
			resolve func(*config.Config) (string, error)
			wantErr string
		}{
			{
				name:    "explicit network=sandbox",
				conf:    newFlagConf(t, "--rootless", "--network=sandbox"),
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "missing explicit passt-binary",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, PasstBinary: filepath.Join(t.TempDir(), "missing-passt")},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "not an executable file",
			},
			{
				name:    "old explicit passt-binary",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, PasstBinary: oldPasstBin},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "2024_07_26 or newer",
			},
			{
				name:    "netgofer",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, Netgofer: config.NetgoferModeProxy},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "cannot be combined with",
			},
			{
				name:    "proxy-path",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, NetworkProxyPath: "/run/p.sock"},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "cannot be combined with",
			},
			{
				name:    "xdp",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, XDP: config.XDP{Mode: config.XDPModeNS}},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "cannot be combined with",
			},
			{
				name:    "pause-external-networking",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, PauseExternalNetworking: true},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "qdisc=tbf",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, QDisc: config.QDiscTBF},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "pcap-log",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, PCAP: "/tmp/out.pcap"},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "log-packets",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, LogPackets: true},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				doCmd := &Do{errOut: &stderr}
				_, _, err := doCmd.setupRootlessNet(tc.conf, &specs.Spec{}, "/", tc.resolve)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("setupRootlessNet() = %v, want error containing %q", err, tc.wantErr)
				}
				if tc.conf.Network != config.NetworkSandbox {
					t.Errorf("conf.Network = %v, want %v (must not switch to host)", tc.conf.Network, config.NetworkSandbox)
				}
				if stderr.Len() != 0 {
					t.Errorf("stderr = %q, want empty on error", stderr.String())
				}
			})
		}
	})
}
