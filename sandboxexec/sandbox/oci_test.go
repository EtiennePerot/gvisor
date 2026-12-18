// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sandbox_test

import (
	"math"
	"os"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/sandboxexec/sandbox"
)

func TestSpec(t *testing.T) {
	for _, netMode := range []sandbox.NetworkMode{sandbox.NetworkModeNone, sandbox.NetworkModeHost, sandbox.NetworkModeSandbox} {
		t.Run(string(netMode), func(t *testing.T) {
			spec, err := sandbox.DebugSpec(sandbox.WithNetwork(netMode))
			if err != nil {
				t.Fatalf("DebugSpec(netMode=%v) failed: %v", netMode, err)
			}

			if spec.Version != "1.0.0" {
				t.Errorf("spec.Version = %q, want %q", spec.Version, "1.0.0")
			}
			if spec.Root == nil || spec.Root.Path != "rootfs" {
				t.Errorf("spec.Root.Path is not 'rootfs', got: %+v", spec.Root)
			}
			if spec.Root.Readonly {
				t.Errorf("spec.Root.Readonly is true, want false")
			}
			if spec.Linux == nil {
				t.Fatalf("spec.Linux is nil")
			}

			var expectedNamespaces []specs.LinuxNamespace
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.PIDNamespace})
			if netMode == sandbox.NetworkModeSandbox {
				expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.NetworkNamespace})
			}
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.MountNamespace})
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.UTSNamespace})
			expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.IPCNamespace})
			if os.Geteuid() != 0 {
				expectedNamespaces = append(expectedNamespaces, specs.LinuxNamespace{Type: specs.UserNamespace})
			}

			if len(spec.Linux.Namespaces) != len(expectedNamespaces) {
				t.Errorf("netMode=%v: Namespaces length = %d, want %d. Got: %+v, Want: %+v", netMode, len(spec.Linux.Namespaces), len(expectedNamespaces), spec.Linux.Namespaces, expectedNamespaces)
			}
			namespaceComparator := func(a, b specs.LinuxNamespace) int {
				if a.Type == b.Type && a.Path == b.Path {
					return 0
				}
				if a.Type < b.Type || a.Path < b.Path {
					return -1
				}
				return 1
			}
			slices.SortFunc(spec.Linux.Namespaces, namespaceComparator)
			slices.SortFunc(expectedNamespaces, namespaceComparator)
			if !slices.Equal(spec.Linux.Namespaces, expectedNamespaces) {
				t.Errorf("netMode=%v: spec.Linux.Namespaces=%+v, want: %+v", netMode, spec.Linux.Namespaces, expectedNamespaces)
			}
		})
	}
}

func TestSpecMountNormalization(t *testing.T) {
	spec, err := sandbox.DebugSpec(
		sandbox.WithMount(
			sandbox.Mount{
				Source:      "/tmp/foo/../bar",
				Destination: "/mnt/foo/./bar",
				Type:        sandbox.MountTypeBind,
			},
			sandbox.Mount{
				Destination: "/mnt/baz/..",
				Type:        sandbox.MountTypeTmpfs,
			},
		),
	)
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}

	var foundBind, foundTmpfs bool
	for _, m := range spec.Mounts {
		if m.Type == "bind" && m.Destination == "/mnt/foo/bar" {
			foundBind = true
			if m.Source != "/tmp/bar" {
				t.Errorf("bind source = %q, want %q", m.Source, "/tmp/bar")
			}
		}
		if m.Type == "tmpfs" && m.Destination == "/mnt" {
			foundTmpfs = true
		}
	}

	if !foundBind {
		t.Errorf("failed to find normalized bind mount '/mnt/foo/bar'")
	}
	if !foundTmpfs {
		t.Errorf("failed to find normalized tmpfs mount '/mnt'")
	}
}

func TestSpecEnv(t *testing.T) {
	spec, err := sandbox.DebugSpec(sandbox.WithEnv("TEST_VAR=A", "TEST_VAR=B"))
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}

	expectedEnv := []string{
		"PATH=/bin:/usr/bin:/usr/local/bin",
		"TEST_VAR=A",
		"TEST_VAR=B",
	}

	// Verify default env vars
	if !slices.Equal(spec.Process.Env, expectedEnv) {
		t.Errorf("spec.Process.Env = %+v, want %+v", spec.Process.Env, expectedEnv)
	}
}

func TestSpecWorkingDir(t *testing.T) {
	customCwd := "/custom/absolute/path"

	spec, err := sandbox.DebugSpec(sandbox.WithWorkingDir(customCwd))
	if err != nil {
		t.Fatalf("DebugSpec failed: %v", err)
	}

	if spec.Process.Cwd != customCwd {
		t.Errorf("spec.Process.Cwd = %q, want %q", spec.Process.Cwd, customCwd)
	}
}

func modePtr(mode uint32) *uint32 { return &mode }

func TestSpecMountMode(t *testing.T) {
	const dst = "/mnt/foo"

	tests := []struct {
		name    string
		mount   sandbox.Mount
		wantOpt string
	}{
		{
			name:    "TmpfsWithMode",
			mount:   sandbox.Mount{Destination: dst, Type: sandbox.MountTypeTmpfs, Mode: modePtr(0700)},
			wantOpt: "mode=0700",
		},
		{
			name:    "TmpfsWithDefaultMode",
			mount:   sandbox.Mount{Destination: dst, Type: sandbox.MountTypeTmpfs, Mode: modePtr(01777)},
			wantOpt: "mode=1777",
		},
		{
			// ociMount translates whatever Mode it is given; restricting Mode to
			// tmpfs is the caller's job.
			name:    "ModePassedThroughForBind",
			mount:   sandbox.Mount{Source: "/tmp", Destination: dst, Type: sandbox.MountTypeBind, Mode: modePtr(0700)},
			wantOpt: "mode=0700",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := sandbox.DebugSpec(sandbox.WithMount(tc.mount))
			if err != nil {
				t.Fatalf("DebugSpec failed: %v", err)
			}

			var opts []string
			found := false
			for _, m := range spec.Mounts {
				if m.Destination == dst {
					opts = m.Options
					found = true
				}
			}
			if !found {
				t.Fatalf("no mount with destination %q, got mounts: %+v", dst, spec.Mounts)
			}

			hasMode := slices.ContainsFunc(opts, func(o string) bool {
				return strings.HasPrefix(o, "mode=")
			})
			if tc.wantOpt == "" {
				if hasMode {
					t.Errorf("mount options = %v, want no mode= option", opts)
				}
				return
			}
			if !slices.Contains(opts, tc.wantOpt) {
				t.Errorf("mount options = %v, want it to contain %q", opts, tc.wantOpt)
			}
		})
	}
}

func TestSpecAsRoot(t *testing.T) {
	testutil.RunTestsAsRoot(t, "TestSpec", "TestSpecRootIDMappings", "TestSpecRootIDMappingsCallerSlice", "TestSpecIDMappingErrors", "TestSpecIDMappingLimits")
}

var userNamespace = specs.LinuxNamespace{Type: specs.UserNamespace}

func idMap(containerID, hostID, size uint32) specs.LinuxIDMapping {
	return specs.LinuxIDMapping{ContainerID: containerID, HostID: hostID, Size: size}
}

func TestSpecRootIDMappings(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root; TestSpecAsRoot runs it as root")
	}
	hostRoot := idMap(0, 0, 1)
	for _, tc := range []struct {
		name     string
		uids     []specs.LinuxIDMapping
		gids     []specs.LinuxIDMapping
		hostRoot bool
		wantUIDs []specs.LinuxIDMapping
		wantGIDs []specs.LinuxIDMapping
		wantErr  string
	}{
		{
			name:    "NoMappings",
			wantErr: "must map container UID 0",
		},
		{
			name:    "RootUnmapped",
			uids:    []specs.LinuxIDMapping{idMap(1000, 4242, 1)},
			gids:    []specs.LinuxIDMapping{idMap(1000, 4343, 1)},
			wantErr: "WithHostRootIDMapping",
		},
		{
			name:    "RootGIDUnmapped",
			uids:    []specs.LinuxIDMapping{idMap(0, 4242, 1)},
			gids:    []specs.LinuxIDMapping{idMap(1000, 4343, 1)},
			wantErr: "must map container GID 0",
		},
		{
			name:     "NoMappingsHostRoot",
			hostRoot: true,
			wantUIDs: []specs.LinuxIDMapping{hostRoot},
			wantGIDs: []specs.LinuxIDMapping{hostRoot},
		},
		{
			name:     "RootUnmappedHostRoot",
			uids:     []specs.LinuxIDMapping{idMap(1000, 4242, 1)},
			gids:     []specs.LinuxIDMapping{idMap(1000, 4343, 1)},
			hostRoot: true,
			wantUIDs: []specs.LinuxIDMapping{idMap(1000, 4242, 1), hostRoot},
			wantGIDs: []specs.LinuxIDMapping{idMap(1000, 4343, 1), hostRoot},
		},
		{
			name:     "RootGIDUnmappedHostRoot",
			uids:     []specs.LinuxIDMapping{idMap(0, 4242, 1)},
			gids:     []specs.LinuxIDMapping{idMap(1000, 4343, 1)},
			hostRoot: true,
			wantUIDs: []specs.LinuxIDMapping{idMap(0, 4242, 1)},
			wantGIDs: []specs.LinuxIDMapping{idMap(1000, 4343, 1), hostRoot},
		},
		{
			name:     "RootMappedByRange",
			uids:     []specs.LinuxIDMapping{idMap(0, 100000, 65536)},
			gids:     []specs.LinuxIDMapping{idMap(0, 100000, 65536)},
			wantUIDs: []specs.LinuxIDMapping{idMap(0, 100000, 65536)},
			wantGIDs: []specs.LinuxIDMapping{idMap(0, 100000, 65536)},
		},
		{
			name:     "HostRootMappedBeforeRoot",
			uids:     []specs.LinuxIDMapping{idMap(1000, 0, 1), idMap(0, 1000, 1)},
			gids:     []specs.LinuxIDMapping{idMap(1000, 0, 1), idMap(0, 1000, 1)},
			hostRoot: true,
			wantUIDs: []specs.LinuxIDMapping{idMap(1000, 0, 1), idMap(0, 1000, 1)},
			wantGIDs: []specs.LinuxIDMapping{idMap(1000, 0, 1), idMap(0, 1000, 1)},
		},
		{
			name:     "HostRootUIDTaken",
			uids:     []specs.LinuxIDMapping{idMap(1000, 0, 1)},
			gids:     []specs.LinuxIDMapping{idMap(0, 4343, 1)},
			hostRoot: true,
			wantErr:  "host UID 0 is already mapped",
		},
		{
			name:     "HostRootGIDTakenByRange",
			uids:     []specs.LinuxIDMapping{idMap(0, 4242, 1)},
			gids:     []specs.LinuxIDMapping{idMap(1000, 0, 10)},
			hostRoot: true,
			wantErr:  "host GID 0 is already mapped",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []sandbox.Option{
				sandbox.WithNamespaces(userNamespace),
				sandbox.WithIDMappings(tc.uids, tc.gids),
			}
			if tc.hostRoot {
				opts = append(opts, sandbox.WithHostRootIDMapping())
			}
			spec, err := sandbox.DebugSpec(opts...)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("DebugSpec() = %v, want error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("DebugSpec() failed: %v", err)
			}
			if !slices.Equal(spec.Linux.UIDMappings, tc.wantUIDs) {
				t.Errorf("UID mappings = %v, want %v", spec.Linux.UIDMappings, tc.wantUIDs)
			}
			if !slices.Equal(spec.Linux.GIDMappings, tc.wantGIDs) {
				t.Errorf("GID mappings = %v, want %v", spec.Linux.GIDMappings, tc.wantGIDs)
			}
		})
	}
}

// TestSpecRootIDMappingsCallerSlice checks that adding the host root mapping
// leaves the caller's mappings unchanged.
func TestSpecRootIDMappingsCallerSlice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root; TestSpecAsRoot runs it as root")
	}
	uids := make([]specs.LinuxIDMapping, 1, 2)
	uids[0] = idMap(1000, 4242, 1)
	gids := make([]specs.LinuxIDMapping, 1, 2)
	gids[0] = idMap(1000, 4343, 1)
	if _, err := sandbox.DebugSpec(
		sandbox.WithNamespaces(userNamespace),
		sandbox.WithIDMappings(uids, gids),
		sandbox.WithHostRootIDMapping(),
	); err != nil {
		t.Fatalf("DebugSpec() failed: %v", err)
	}
	if got := uids[:2][1]; got != (specs.LinuxIDMapping{}) {
		t.Errorf("caller's UID mappings array was changed: got %v after them", got)
	}
	if got := gids[:2][1]; got != (specs.LinuxIDMapping{}) {
		t.Errorf("caller's GID mappings array was changed: got %v after them", got)
	}
}

func TestSpecNonRootIDMappings(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a non-root user")
	}
	uids := []specs.LinuxIDMapping{idMap(1000, uint32(os.Geteuid()), 1)}
	gids := []specs.LinuxIDMapping{idMap(1000, uint32(os.Getegid()), 1)}
	spec, err := sandbox.DebugSpec(
		sandbox.WithNamespaces(userNamespace),
		sandbox.WithIDMappings(uids, gids),
		sandbox.WithHostRootIDMapping(),
	)
	if err != nil {
		t.Fatalf("DebugSpec() failed: %v", err)
	}
	if !slices.Equal(spec.Linux.UIDMappings, uids) || !slices.Equal(spec.Linux.GIDMappings, gids) {
		t.Errorf("mappings = %v, %v, want %v, %v", spec.Linux.UIDMappings, spec.Linux.GIDMappings, uids, gids)
	}
}

// TestSpecIDMappingErrors checks the mapping errors that do not depend on
// whether the sandbox is created as root.
func TestSpecIDMappingErrors(t *testing.T) {
	joined := specs.LinuxNamespace{Type: specs.UserNamespace, Path: "/proc/self/ns/user"}
	valid := []specs.LinuxIDMapping{idMap(0, uint32(os.Geteuid()), 1)}
	for _, tc := range []struct {
		name    string
		opts    []sandbox.Option
		wantErr string
	}{
		{
			name:    "MappingsWithoutUserNamespace",
			opts:    []sandbox.Option{sandbox.WithNamespaces(), sandbox.WithIDMappings(valid, nil)},
			wantErr: "require a new user namespace",
		},
		{
			// Only the first user namespace counts, as in runsc.
			name:    "MappingsWithJoinedThenNewUserNamespace",
			opts:    []sandbox.Option{sandbox.WithNamespaces(joined, userNamespace), sandbox.WithIDMappings(nil, valid)},
			wantErr: "require a new user namespace",
		},
		{
			name:    "HostRootWithoutUserNamespace",
			opts:    []sandbox.Option{sandbox.WithNamespaces(), sandbox.WithHostRootIDMapping()},
			wantErr: "requires a new user namespace",
		},
		{
			name:    "EmptyMapping",
			opts:    []sandbox.Option{sandbox.WithNamespaces(userNamespace), sandbox.WithIDMappings(valid, []specs.LinuxIDMapping{idMap(0, 0, 0)})},
			wantErr: "size must be positive",
		},
		{
			name:    "MappingPastLargestID",
			opts:    []sandbox.Option{sandbox.WithNamespaces(userNamespace), sandbox.WithIDMappings([]specs.LinuxIDMapping{idMap(math.MaxUint32, 0, 1)}, valid)},
			wantErr: "range extends past UID 4294967294",
		},
		{
			name:    "MappingWrapsAround",
			opts:    []sandbox.Option{sandbox.WithNamespaces(userNamespace), sandbox.WithIDMappings(valid, []specs.LinuxIDMapping{idMap(0, math.MaxUint32-1, 2)})},
			wantErr: "range extends past GID 4294967294",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := sandbox.DebugSpec(tc.opts...); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("DebugSpec() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestSpecIDMappingLimits checks that mappings up to the largest valid ID are
// accepted.
func TestSpecIDMappingLimits(t *testing.T) {
	uids := []specs.LinuxIDMapping{idMap(0, uint32(os.Geteuid()), 1), idMap(math.MaxUint32-1, 100000, 1)}
	gids := []specs.LinuxIDMapping{idMap(0, 0, math.MaxUint32)}
	spec, err := sandbox.DebugSpec(
		sandbox.WithNamespaces(userNamespace),
		sandbox.WithIDMappings(uids, gids),
	)
	if err != nil {
		t.Fatalf("DebugSpec() failed: %v", err)
	}
	if !slices.Equal(spec.Linux.UIDMappings, uids) || !slices.Equal(spec.Linux.GIDMappings, gids) {
		t.Errorf("mappings = %v, %v, want %v, %v", spec.Linux.UIDMappings, spec.Linux.GIDMappings, uids, gids)
	}
}
