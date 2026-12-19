// Copyright 2024 The gVisor Authors.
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

package sandboxsetup

import (
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestShouldExposeNvidiaDevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "nvidiactl", path: "/dev/nvidiactl", want: true},
		{name: "nvidia-uvm", path: "/dev/nvidia-uvm", want: true},
		{name: "nvidia0", path: "/dev/nvidia0", want: true},
		{name: "nvidia1", path: "/dev/nvidia1", want: true},
		{name: "nvidia42", path: "/dev/nvidia42", want: true},
		{name: "nvidia-uvm-tools", path: "/dev/nvidia-uvm-tools", want: true},
		{name: "nvidia-modeset", path: "/dev/nvidia-modeset", want: false},
		{name: "not nvidia", path: "/dev/sda", want: false},
		{name: "nvidia prefix but not device", path: "/dev/nvidia-cap1", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeNvidiaDevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeNvidiaDevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

func TestShouldExposeVFIODevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "vfio dir", path: "/dev/vfio/vfio", want: true},
		{name: "vfio group", path: "/dev/vfio/0", want: true},
		{name: "vfio dir itself", path: "/dev/vfio", want: true},
		{name: "not vfio", path: "/dev/sda", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeVFIODevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeVFIODevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

func TestShouldExposeTpuDevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		// VFIO devices are always detected as TPU devices regardless of sysfs.
		{name: "vfio device", path: "/dev/vfio/0", want: true},
		{name: "vfio vfio", path: "/dev/vfio/vfio", want: true},
		{name: "not tpu", path: "/dev/sda", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeTpuDevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeTpuDevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

func TestShouldExposeDevice(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/dev/nvidia0", true},
		{"/dev/vfio/0", true},
		{"/dev/infiniband/uverbs0", true},
		// Not clean.
		{"/dev/vfio/../sda", false},
		{"/dev/vfio//0", false},
		{"/dev/infiniband/uverbs/../../sda", false},
	} {
		if got := ShouldExposeDevice(tc.path, true, true, true); got != tc.want {
			t.Errorf("ShouldExposeDevice(%q) = %t, want %t", tc.path, got, tc.want)
		}
	}
}

func TestSafeSetupAndMoveMountDanglingSymlink(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", src, err)
	}
	srcFD, err := unix.OpenTree(unix.AT_FDCWD, src, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			t.Skipf("open_tree unavailable: %v", err)
		}
		t.Fatalf("unix.OpenTree(%q) failed: %v", src, err)
	}
	defer unix.Close(srcFD)

	missing := filepath.Join(dir, "missing")
	dst := filepath.Join(dir, "dst-dangling")
	if err := os.Symlink(missing, dst); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	if err := safeSetupAndMoveMount(srcFD, src, dst, ""); err == nil {
		t.Errorf("safeSetupAndMoveMount(%q -> %q) unexpectedly succeeded", dst, missing)
	} else if errors.Is(err, unix.ENOSYS) || errors.Is(err, os.ErrPermission) {
		t.Fatalf("safeSetupAndMoveMount(%q -> %q) failed unexpectedly: %v", dst, missing, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("os.Lstat(%q) err = %v, want %v", missing, err, os.ErrNotExist)
	}
}

func TestResolveMountsNonDir(t *testing.T) {
	root := t.TempDir()
	dirDst := filepath.Join(root, "dir")
	if err := os.Mkdir(dirDst, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", dirDst, err)
	}
	fileDst := filepath.Join(root, "file")
	if err := os.WriteFile(fileDst, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", fileDst, err)
	}
	erofsDst := filepath.Join(root, "erofs")
	if err := os.WriteFile(erofsDst, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", erofsDst, err)
	}
	fifoDst := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifoDst, 0644); err != nil {
		t.Fatalf("unix.Mkfifo(%q) failed: %v", fifoDst, err)
	}
	if err := os.Symlink("/file", filepath.Join(root, "file-link")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if err := os.Symlink("/dir", filepath.Join(root, "dir-link")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}

	mounts := []specs.Mount{
		{Type: "bind", Source: "/src/dir", Destination: "/dir"},
		{Type: "bind", Source: "/src/file", Destination: "/file"},
		{Type: "tmpfs", Destination: "/tmp"},
		{Type: "bind", Source: "/src/erofs", Destination: "/erofs"},
		{Type: "bind", Source: "/src/file", Destination: "/file-link"},
		{Type: "bind", Source: "/src/dir", Destination: "/dir-link"},
		{Type: "bind", Source: "/src/fifo", Destination: "/fifo"},
	}
	mountConfs := []specutils.GoferMountConf{
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}, // rootfs
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Erofs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.MemoryOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
	}

	// /erofs is a file too, but the gofer does not serve it.
	wantNonDir := []bool{false, true, false, false, true, false, true}
	wantDst := []string{"/dir", "/file", "/tmp", "/erofs", "/file", "/dir", "/fifo"}
	for _, withoutChroot := range []bool{false, true} {
		conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: withoutChroot}
		resolved, err := ResolveMounts(conf, mounts, root, mountConfs)
		if err != nil {
			t.Fatalf("ResolveMounts(withoutChroot=%t) failed: %v", withoutChroot, err)
		}
		if len(resolved) != len(mounts) {
			t.Fatalf("ResolveMounts(withoutChroot=%t) returned %d mounts, want %d", withoutChroot, len(resolved), len(mounts))
		}
		for i, m := range resolved {
			if m.NonDir != wantNonDir[i] {
				t.Errorf("ResolveMounts(withoutChroot=%t): mount %d at %q has NonDir = %t, want %t", withoutChroot, i, mounts[i].Destination, m.NonDir, wantNonDir[i])
			}
			if m.Spec.Destination != wantDst[i] {
				t.Errorf("ResolveMounts(withoutChroot=%t): mount %d at %q has destination %q, want %q", withoutChroot, i, mounts[i].Destination, m.Spec.Destination, wantDst[i])
			}
		}
	}
}

func TestWriteReadMounts(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe() failed: %v", err)
	}
	r := os.NewFile(uintptr(fds[0]), "mounts read")
	defer r.Close()

	want := []specutils.ResolvedMount{
		{Spec: specs.Mount{Type: "bind", Source: "/src", Destination: "/dst", Options: []string{"ro"}}},
		{Spec: specs.Mount{Type: "tmpfs", Destination: "/tmp"}},
		{Spec: specs.Mount{Type: "bind", Source: "/file", Destination: "/file"}, NonDir: true},
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- WriteMounts(fds[1], want)
	}()

	got, err := specutils.ReadMounts(r)
	if err != nil {
		t.Fatalf("ReadMounts() failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteMounts() failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ReadMounts() = %+v, want %+v", got, want)
	}
}

// setupRootFSChild runs `SetupRootFS` for a root filesystem and mounts below
// `dir`.
// Prints `"ok"` if the gofer root then holds them.
// `feature` selects what else the spec has, or where the test runs:
//
//   - `"hooks"`: a `createContainer` hook.
//   - `"hooks-unsearchable-cwd"`: a `createContainer` hook, in a working
//     directory that the process cannot open.
//   - `"hooks-search-only-cwd"`: a `createContainer` hook, in a working
//     directory that the process can search and cannot read, as a bundle
//     directory is for a gofer in a user namespace.
//   - `"hooks-share-all-mounts"`: a `createContainer` hook that makes every
//     mount a shared mount (`SetupRootFS` must fail).
//   - `"gpu"`: a request for GPUs through the NVIDIA hook.
//     `runsc` then mounts in the root filesystem while the gofer waits.
//   - `"gpu-shares-root-mount"`: as `"gpu"`, and that step also makes the root
//     mount, and no other mount, a shared mount.
//   - `"readonly"`: a read-only root filesystem.
//   - `"unreadable"`: a source that the process cannot read, and no mount
//     opener.
//   - `"idmapped"`: a mount with ID mappings, which `SetupRootFS` gets from the
//     mount opener as a mount that is not mounted, and moves.
//   - `"root-is-slash"`: the root directory of the host as the root filesystem.
//   - `"cwd-source"`: a mount whose source is the working directory of the
//     process, through procfs (`SetupRootFS` must refuse it).
//   - `"relative-root"`: a root path that is relative to the working directory
//     (`SetupRootFS` must refuse it).
//   - `"relative-source"`: a mount source that is relative to the working
//     directory (`SetupRootFS` must refuse it).
//
// With the suffix `",at-path"`, the test first makes a mount beneath the root
// impossible, so that the new root is at a path.
//
// Prints `"unsupported"` if the kernel has no mount_setattr(2) for a feature
// that needs it.
func setupRootFSChild(dir, feature string) error {
	feature, atPath := strings.CutSuffix(feature, ",at-path")
	switch feature {
	case "hooks", "hooks-unsearchable-cwd", "hooks-search-only-cwd", "hooks-share-all-mounts", "gpu", "gpu-shares-root-mount", "readonly", "unreadable", "idmapped", "root-is-slash", "relative-root", "cwd-source", "relative-source":
	default:
		return fmt.Errorf("unknown feature %q", feature)
	}
	if atPath {
		if err := dropCapabilities(1 << unix.CAP_SYS_CHROOT); err != nil {
			return err
		}
	}
	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer dirRoot.Close()
	bundle := filepath.Join(dir, "real", "bundle")
	rootfs := filepath.Join(bundle, "rootfs")
	for _, d := range []string{filepath.Join(rootfs, "mnt"), filepath.Join(rootfs, "gpu"), filepath.Join(rootfs, "target")} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
	}
	// The mount sources of the spec.
	// `linkSrc` is `src` through a symlink to a directory above the bundle.
	src, fileSrc := filepath.Join(bundle, "src"), filepath.Join(bundle, "file-src")
	linkSrc := filepath.Join(dir, "link", "bundle", "src")
	if err := os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "link")); err != nil {
		return err
	}
	if err := os.Mkdir(src, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(src, "marker-src"), nil, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(fileSrc, nil, 0644); err != nil {
		return err
	}
	// `/link` is a symlink in the root filesystem.
	// A mount there goes to its target.
	if err := os.Symlink("/target", filepath.Join(rootfs, "link")); err != nil {
		return err
	}
	// `/up` is a symlink that goes above the root filesystem.
	// A mount there stays in the root filesystem.
	if err := os.Symlink("../..", filepath.Join(rootfs, "up")); err != nil {
		return err
	}
	if err := os.Chdir(bundle); err != nil {
		return err
	}
	rootPath := rootfs
	if feature == "relative-root" {
		rootPath = "rootfs"
	}
	lisafs := []specutils.GoferMountConf{{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}}
	if feature == "root-is-slash" {
		// The root filesystem is the root of the host, as for `runsc do`.
		// The mount has a destination that exists, because the test must not
		// write to the root of the host.
		spec := &specs.Spec{
			Root: &specs.Root{Path: "/", Readonly: true},
			Mounts: []specs.Mount{
				{Type: "bind", Source: src, Destination: filepath.Join(rootfs, "mnt"), Options: []string{"bind"}},
			},
		}
		if err := SetupRootFS(spec, &config.Config{}, slices.Repeat(lisafs, 2), -1, nil, nil, "test", bundle); err != nil {
			return err
		}
		for _, f := range []string{filepath.Join("/root", rootfs, "mnt", "marker-src"), filepath.Join("/root", bundle, "file-src"), "/proc/self"} {
			if _, err := os.Stat(f); err != nil {
				return fmt.Errorf("in the gofer root: %w", err)
			}
		}
		// The copy of the host root does not hold the new root.
		for _, f := range []string{"/root/proc/fs/root", "/root/proc/fs/etc"} {
			if _, err := os.Stat(f); err == nil {
				return fmt.Errorf("%s exists in the copy of the host root", f)
			}
		}
		fmt.Println("ok")
		return nil
	}
	searchOnlyCwd := feature == "hooks-search-only-cwd"
	if feature == "hooks-unsearchable-cwd" || searchOnlyCwd {
		// The process cannot open its working directory, or can open it
		// only without access to what it holds.
		locked := filepath.Join(dir, "locked")
		if err := os.Mkdir(locked, 0755); err != nil {
			return err
		}
		if err := os.Chdir(locked); err != nil {
			return err
		}
		mode, openFlags := os.FileMode(0), unix.O_PATH
		if searchOnlyCwd {
			mode, openFlags = 0111, unix.O_RDONLY
		}
		if err := os.Chmod(locked, mode); err != nil {
			return err
		}
		if err := dropCapabilities(1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH); err != nil {
			return err
		}
		if _, err := unix.Open(".", openFlags|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err != unix.EACCES {
			return fmt.Errorf("open of the working directory with the flags %#x: %v, want EACCES", openFlags, err)
		}
	}
	spec := &specs.Spec{
		Root: &specs.Root{Path: rootPath},
		Mounts: []specs.Mount{
			{Type: "bind", Source: linkSrc, Destination: "/mnt", Options: []string{"bind"}},
			{Type: "bind", Source: src, Destination: "/link", Options: []string{"bind"}},
			{Type: "bind", Source: fileSrc, Destination: "/new/dir/file", Options: []string{"bind", "ro"}},
			{Type: "bind", Source: src, Destination: "/up/proc/escape", Options: []string{"bind"}},
			{Type: "bind", Source: src, Destination: "/../etc/escape", Options: []string{"bind"}},
		},
	}
	var mountOpener MountOpener
	if feature == "unreadable" {
		// The process has no permission to read one source, and there is no
		// opener, so `SetupRootFS` opens it without read permission.
		locked := filepath.Join(bundle, "locked")
		if err := os.Mkdir(locked, 0); err != nil {
			return err
		}
		if err := dropCapabilities(1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH); err != nil {
			return err
		}
		spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: locked, Destination: "/from-locked", Options: []string{"bind"}})
	}
	if feature == "idmapped" {
		if err := unix.MountSetattr(-1, "", 0, &unix.MountAttr{}); err == unix.ENOSYS {
			fmt.Println("unsupported")
			return nil
		}
		// The opener of the test does not map IDs.
		// The test checks what `SetupRootFS` does with the mount that it gets.
		ids := []specs.LinuxIDMapping{{ContainerID: 0, HostID: 0, Size: 1}}
		spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: src, Destination: "/from-idmapped", Options: []string{"bind", "ro"}, UIDMappings: ids, GIDMappings: ids})
		mountOpener = func(m *specs.Mount, flags uint32) (*os.File, error) {
			fd, err := unix.OpenTree(unix.AT_FDCWD, m.Source, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
			if err != nil {
				return nil, err
			}
			return os.NewFile(uintptr(fd), m.Source), nil
		}
	}
	gpu := strings.HasPrefix(feature, "gpu")
	var syncChroot func(gpuHook bool) error
	switch feature {
	case "hooks", "hooks-unsearchable-cwd", "hooks-search-only-cwd":
		// The hook writes its working directory and what it sees in a mount of
		// the spec.
		// It also writes the directories that it has an FD for, because a hook
		// must not get an FD of `SetupRootFS`.
		// `$1` is `dir` and `$2` is `rootfs`.
		script := `pwd -P > "$1/hook-cwd"; ls "$2/mnt" > "$1/hook-ls"; for f in /proc/$$/fd/*; do if [ -d "$f" ]; then readlink "$f"; fi; done > "$1/hook-dir-fds"`
		spec.Hooks = &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/sh", Args: []string{"sh", "-c", script, "sh", dir, rootfs}}}}
	case "hooks-share-all-mounts":
		// The hook is this test binary.
		env := []string{shareMountsHookEnv + "=1", parentMountNSEnv + "=" + os.Getenv(parentMountNSEnv)}
		spec.Hooks = &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/proc/self/exe", Env: env}}}
	case "gpu", "gpu-shares-root-mount":
		spec.Process = &specs.Process{Env: []string{"NVIDIA_VISIBLE_DEVICES=all"}}
		syncChroot = func(gpuHook bool) error {
			if !gpuHook {
				return fmt.Errorf("SetupRootFS did not signal that the root filesystem is ready for the NVIDIA hook")
			}
			gpuDir := filepath.Join(rootfs, "gpu")
			if err := unix.Mount("gpu", gpuDir, "tmpfs", 0, ""); err != nil {
				return fmt.Errorf("mount of gpu: %w", err)
			}
			if err := os.WriteFile(filepath.Join(gpuDir, "marker"), nil, 0644); err != nil {
				return err
			}
			if feature == "gpu-shares-root-mount" {
				return unix.Mount("", "/", "", unix.MS_SHARED, "")
			}
			return nil
		}
	case "readonly":
		spec.Root.Readonly = true
	}
	if feature == "relative-source" {
		spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: "proc", Destination: "/from-relative", Options: []string{"bind"}})
	}
	if feature == "cwd-source" {
		spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: "/proc/self/cwd", Destination: "/from-cwd", Options: []string{"rbind"}})
	}
	// A `/dev` gofer makes `SetupRootFS` prepare `/dev` in the root filesystem.
	const devIoFD = 0
	// This has the effect of the NVIDIA hook in the spec.
	conf := &config.Config{NVProxyDocker: gpu}
	// The gofer copies `/etc/localtime` to its new root.
	// Not every host has that file, and the test must not write to `/etc` of
	// the host.
	if err := unix.Mount("tmpfs", "/etc", "tmpfs", 0, ""); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/localtime", nil, 0644); err != nil {
		return err
	}
	dirFDsBefore, err := dirFDs()
	if err != nil {
		return err
	}
	err = SetupRootFS(spec, conf, slices.Repeat(lisafs, 1+len(spec.Mounts)), devIoFD, mountOpener, syncChroot, "test", bundle)
	if feature == "relative-root" {
		// The refusal comes before the working directory changes.
		if same, sameErr := sameFile(".", bundle); sameErr != nil || !same {
			return fmt.Errorf("the working directory is not the directory that the process started in (err: %v)", sameErr)
		}
	}
	if err != nil {
		return err
	}
	// `SetupRootFS` keeps no directory open.
	// The gofer does not always execute itself again, and a directory of the
	// host would be a way out of its root.
	if fds, err := dirFDs(); err != nil || !slices.Equal(fds, dirFDsBefore) {
		return fmt.Errorf("the FDs %v are open on a directory after SetupRootFS (err: %v), want %v", fds, err, dirFDsBefore)
	}
	// `files` are in the gofer root, and each of `mounts` is a prefix of a
	// result of `mountsBelowRoot`.
	files := []string{
		"/root/dev",
		"/proc/self",
		"/etc/localtime",
		ProcFDBindMount + "/0",
		"/root/mnt/marker-src",
		"/root/target/marker-src",
		"/root/new/dir/file",
		"/root/proc/escape/marker-src",
		"/root/etc/escape/marker-src",
	}
	mounts := []string{"/ ro,nosuid,nodev,noexec,relatime tmpfs runsc-root unbindable", "/proc ", "/proc/fs ", "/root ", "/root/mnt "}
	switch feature {
	case "unreadable":
		mounts = append(mounts, "/root/from-locked ")
	case "idmapped":
		files = append(files, "/root/from-idmapped/marker-src")
		mounts = append(mounts, "/root/from-idmapped ro,")
	case "readonly":
		mounts = append(mounts, "/root ro,")
	}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			return fmt.Errorf("in the gofer root: %w", err)
		}
	}
	if _, err := os.Stat("/etc/escape"); err == nil {
		return fmt.Errorf("a mount destination left the gofer root")
	}
	if names, err := filepath.Glob("/*"); err != nil || !slices.Equal(names, []string{"/etc", "/proc", "/root"}) {
		return fmt.Errorf("the new root holds %q (err: %v), want etc, proc and root", names, err)
	}
	got, err := mountsBelowRoot(os.DirFS("/proc"))
	if err != nil {
		return err
	}
	for _, want := range mounts {
		if !slices.ContainsFunc(got, func(m string) bool { return strings.HasPrefix(m, want) }) {
			return fmt.Errorf("no mount that starts with %q in %q", want, got)
		}
	}
	switch feature {
	case "hooks", "hooks-unsearchable-cwd", "hooks-search-only-cwd":
		// What the hook wrote: its working directory, and what it sees in a
		// mount of the spec.
		wantCwd := bundle
		if feature == "hooks-unsearchable-cwd" {
			wantCwd = "/"
		}
		if searchOnlyCwd {
			wantCwd = filepath.Join(dir, "locked")
		}
		for name, want := range map[string]string{"hook-cwd": wantCwd, "hook-ls": "marker-src", "hook-dir-fds": ""} {
			data, err := dirRoot.ReadFile(name)
			if got := strings.TrimSpace(string(data)); err != nil || got != want {
				return fmt.Errorf("%s is %q (err: %v), want %q", name, got, err, want)
			}
		}
	case "gpu", "gpu-shares-root-mount":
		if _, err := os.Stat("/root/gpu/marker"); err != nil {
			return fmt.Errorf("GPU mount in the gofer root: %w", err)
		}
	}
	fmt.Println("ok")
	return nil
}

func TestSetupRootFS(t *testing.T) {
	for _, feature := range []string{
		"hooks",
		"gpu",
		"gpu-shares-root-mount",
		"readonly",
		"root-is-slash",
		"hooks-unsearchable-cwd",
		"hooks-search-only-cwd",
		"unreadable",
		"idmapped",
	} {
		for _, suffix := range []string{"", ",at-path"} {
			t.Run(feature+suffix, func(t *testing.T) {
				result, logs := mustRunChild(t, setupRootFSEnv, feature+suffix)
				if result == "unsupported" {
					t.Skip("this kernel has no mount_setattr(2)")
				}
				if result != "ok" {
					t.Fatalf("child output: %q, want %q", result, "ok")
				}
				// The new root is beneath the old root where the kernel and
				// the capabilities of the child permit.
				var wantReason string
				switch {
				case !kernelMountsBeneath:
					wantReason = oldKernelReason
				case suffix != "":
					wantReason = "chroot: operation not permitted"
				}
				if err := checkPerfWarning(logs, wantReason); err != nil {
					t.Errorf("%v; log:\n%s", err, logs)
				}
			})
		}
	}
}

// TestSetupRootFSRefuses checks the specs and the environments that
// `SetupRootFS` must refuse, in both layouts.
func TestSetupRootFSRefuses(t *testing.T) {
	const (
		// Only the mount of the feature `cwd-source` has the flags
		// `MS_BIND|MS_REC`.
		cwdSource      = `"bind", 0x5000, "") failed: invalid argument`
		relativeRoot   = `host path "rootfs" of the spec is not absolute`
		relativeSource = `host path "proc" of the spec is not absolute`
		sharedProc     = `"/proc/fs" is in a shared mount`
		pivotRoot      = "pivot_root failed"
	)
	for _, tc := range []struct {
		feature string
		// Text in the output of the child: `want` with the new root beneath
		// the old root, `wantAtPath` with the new root at a path.
		want, wantAtPath string
	}{
		// A bind of the working directory would copy the new root, and with
		// it the old root that can be mounted on it.
		{"cwd-source", cwdSource, cwdSource},
		{"relative-root", relativeRoot, relativeRoot},
		{"relative-source", relativeSource, relativeSource},
		// The mount at `/proc` becomes shared in a hook.
		// At a path, pivot_root(2) then fails, which ends the process.
		// Beneath the old root, `SetupRootFS` makes the same refusal.
		{"hooks-share-all-mounts", sharedProc, pivotRoot},
	} {
		for _, suffix := range []string{"", ",at-path"} {
			t.Run(tc.feature+suffix, func(t *testing.T) {
				want := tc.wantAtPath
				if kernelMountsBeneath && suffix == "" {
					want = tc.want
				}
				out, logs, err := runChild(t, setupRootFSEnv, tc.feature+suffix)
				if err == nil || !strings.Contains(out+logs, want) {
					t.Fatalf("child: %v, want a failure with %q\n%s%s", err, want, out, logs)
				}
			})
		}
	}
}

func TestLockedMountFlags(t *testing.T) {
	const atimeMask = unix.MS_NOATIME | unix.MS_RELATIME | unix.MS_STRICTATIME
	for _, tc := range []struct {
		name        string
		flags       uint32
		statfsFlags int64
		want        uint32
		wantAttr    uint64
	}{
		{
			name:     "strictatime mount kept",
			want:     unix.MS_STRICTATIME,
			wantAttr: unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "relatime mount kept",
			statfsFlags: unix.ST_RELATIME,
			want:        unix.MS_RELATIME,
			wantAttr:    unix.MOUNT_ATTR_RELATIME,
		},
		{
			name:        "noatime mount kept",
			statfsFlags: unix.ST_NOATIME,
			want:        unix.MS_NOATIME,
			wantAttr:    unix.MOUNT_ATTR_NOATIME,
		},
		{
			name:        "nodiratime without atime flag keeps noatime",
			flags:       unix.MS_BIND | unix.MS_REC | unix.MS_NOSUID | unix.MS_NODIRATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        unix.MS_NOATIME,
			wantAttr:    unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NOATIME | unix.MOUNT_ATTR_NODIRATIME,
		},
		{
			name:        "strictatime replaces relatime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_RELATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "strictatime replaces noatime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "relatime replaces noatime",
			flags:       unix.MS_RELATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_RELATIME,
		},
		{
			name:        "noatime replaces relatime",
			flags:       unix.MS_NOATIME,
			statfsFlags: unix.ST_RELATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_NOATIME,
		},
		{
			name:        "other flags kept with explicit atime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_RDONLY | unix.ST_NOEXEC | unix.ST_NODEV | unix.ST_NODIRATIME | unix.ST_RELATIME,
			want:        unix.MS_RDONLY | unix.MS_NOEXEC | unix.MS_NODEV | unix.MS_NODIRATIME,
			wantAttr:    unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOEXEC | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NODIRATIME | unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "ST_NOSUID not kept",
			statfsFlags: unix.ST_NOSUID,
			want:        unix.MS_STRICTATIME,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := lockedMountFlags(tc.flags, tc.statfsFlags)
			if got != tc.want {
				t.Errorf("lockedMountFlags(%#x, %#x) = %#x, want %#x", tc.flags, tc.statfsFlags, got, tc.want)
			}
			if n := bits.OnesCount32((tc.flags | got) & atimeMask); n != 1 {
				t.Errorf("flags %#x | locked %#x has %d atime flags, want 1", tc.flags, got, n)
			}
			attrSet, attrClr := msFlagsToMountAttr(tc.flags | got)
			if attrSet != tc.wantAttr {
				t.Errorf("msFlagsToMountAttr(%#x) attrSet = %#x, want %#x", tc.flags|got, attrSet, tc.wantAttr)
			}
			if attrClr != unix.MOUNT_ATTR__ATIME {
				t.Errorf("msFlagsToMountAttr(%#x) attrClr = %#x, want %#x", tc.flags|got, attrClr, unix.MOUNT_ATTR__ATIME)
			}
		})
	}
}
