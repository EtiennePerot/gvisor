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

package sentrycmd

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostos"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/hostmm"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// Environment variables for a re-executed test binary.
// The child changes the mounts of its mount namespace, so it must not run in
// the one of the test.
const (
	// setUpChrootEnv makes the child run `setUpChrootChild` in the mode that is
	// its value.
	setUpChrootEnv = "SENTRYCMD_TEST_SET_UP_CHROOT"
	// parentMountNSEnv holds the mount namespace of the test.
	parentMountNSEnv = "SENTRYCMD_TEST_PARENT_MNTNS"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(setUpChrootEnv); mode != "" {
		// The child changes the personality of this thread.
		runtime.LockOSThread()
		if err := setUpChrootChild(mode); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	flag.Parse()
	if err := specutils.MaybeRunAsRoot(); err != nil {
		fmt.Fprintf(os.Stderr, "Error running as root: %v", err)
		os.Exit(123)
	}
	os.Exit(m.Run())
}

func setup(t *testing.T) (string, string) {
	t.Helper()
	testDir := t.TempDir()
	gvisorChroot := path.Join(testDir, "gvisor_chroot")
	os.Mkdir(gvisorChroot, 0755)

	// Mounting the gvisor chroot makes the submounts easier to cleanup at the
	// end of the test.
	if err := unix.Mount(gvisorChroot, gvisorChroot, "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("failed to bind mount gvisor chroot: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(gvisorChroot, unix.MNT_DETACH); err != nil {
			t.Fatalf("failed to unmount gvisor chroot: %v", err)
		}
	})
	// The chroot is the working directory, as in `setUpChroot`.
	t.Chdir(gvisorChroot)
	return testDir, "."
}

func TestTPUProxyV5(t *testing.T) {
	testDir, gvisorChroot := setup(t)

	for i := 0; i < 3; i++ {
		os.MkdirAll(path.Join(testDir, "sys", "kernel", "iommu_groups", fmt.Sprintf("%d", i)), 0755)
		writeFile(t, path.Join(testDir, "dev", "vfio", fmt.Sprintf("%d", i)), "")
		writeFile(t, path.Join(testDir, "dev", "vfio", "devices", fmt.Sprintf("vfio%d", i)), "")
		pciPath := path.Join(testDir, "sys", "devices", "pci0000:00", fmt.Sprintf("0000:00:00.%d", i))
		writeFile(t, path.Join(pciPath, "device"), "0x0062")
		writeFile(t, path.Join(pciPath, "vendor"), "0x1ae0")
	}

	if err := tpuProxyUpdateChroot(testDir, gvisorChroot, &specs.Spec{}, &config.Config{TPUProxy: true}); err != nil {
		t.Fatalf("failed to update chroot: %v", err)
	}

	for i := 0; i < 3; i++ {
		if _, err := os.Stat(path.Join(gvisorChroot, "sys", "kernel", "iommu_groups", fmt.Sprintf("%d", i))); err != nil {
			t.Errorf("failed to stat iommu group file: %v", err)
		}
		devicePath := path.Join(gvisorChroot, "sys", "devices", "pci0000:00", fmt.Sprintf("0000:00:00.%d", i), "device")
		if _, err := os.ReadFile(devicePath); err != nil {
			t.Errorf("failed to read device file: %v", err)
		}
		vendorPath := path.Join(gvisorChroot, "sys", "devices", "pci0000:00", fmt.Sprintf("0000:00:00.%d", i), "vendor")
		if _, err := os.ReadFile(vendorPath); err != nil {
			t.Errorf("failed to read device file: %v", err)
		}
	}
}

func TestTPUProxyV5NestedPCIDevice(t *testing.T) {
	testDir, gvisorChroot := setup(t)

	for i := 0; i < 3; i++ {
		os.MkdirAll(path.Join(testDir, "sys", "kernel", "iommu_groups", fmt.Sprintf("%d", i)), 0755)
		writeFile(t, path.Join(testDir, "dev", "vfio", fmt.Sprintf("%d", i)), "")
		writeFile(t, path.Join(testDir, "dev", "vfio", "devices", fmt.Sprintf("vfio%d", i)), "")
		pciPath := path.Join(testDir, "sys", "devices", "pci0000:00", fmt.Sprintf("0000:00:00.%d", i))
		writeFile(t, path.Join(pciPath, "device"), "0x0062")
		writeFile(t, path.Join(pciPath, "vendor"), "0x1ae0")
	}

	nestedDeviceNum := 3
	writeFile(t, path.Join(testDir, "dev", "vfio", fmt.Sprintf("%d", nestedDeviceNum)), "")
	os.MkdirAll(path.Join(testDir, "sys", "kernel", "iommu_groups", fmt.Sprintf("%d", nestedDeviceNum)), 0755)
	pciPath := path.Join(testDir, "sys", "devices", "pci0000:00", "0000:00:00.2", "0000:00:00.3.0")
	writeFile(t, path.Join(pciPath, "device"), "0x0062")
	writeFile(t, path.Join(pciPath, "vendor"), "0x1ae0")

	if err := tpuProxyUpdateChroot(testDir, gvisorChroot, &specs.Spec{}, &config.Config{TPUProxy: true}); err != nil {
		t.Fatalf("failed to update chroot: %v", err)
	}

	if _, err := os.Stat(path.Join(gvisorChroot, "sys", "kernel", "iommu_groups", fmt.Sprintf("%d", nestedDeviceNum))); err != nil {
		t.Errorf("failed to stat iommu group file: %v", err)
	}
	devicePath := path.Join(gvisorChroot, "sys", "devices", "pci0000:00", "0000:00:00.2", "0000:00:00.3.0", "device")
	if _, err := os.ReadFile(devicePath); err != nil {
		t.Errorf("failed to read device file: %v", err)
	}
}

func TestTPUProxyV4(t *testing.T) {
	testDir, gvisorChroot := setup(t)

	for i := 0; i < 3; i++ {
		os.MkdirAll(path.Join(testDir, "sys", "kernel", "iommu_groups", fmt.Sprintf("%d", i)), 0755)
		writeFile(t, path.Join(testDir, "dev", fmt.Sprintf("accel%d", i)), "")
		pciPath := path.Join(testDir, "sys", "devices", "pci0000:00", fmt.Sprintf("0000:00:00.%d", i))
		writeFile(t, path.Join(pciPath, "device"), "0x005e")
		writeFile(t, path.Join(pciPath, "vendor"), "0x1ae0")
	}

	if err := tpuProxyUpdateChroot(testDir, gvisorChroot, &specs.Spec{}, &config.Config{TPUProxy: true}); err != nil {
		t.Fatalf("failed to update chroot: %v", err)
	}

	for i := 0; i < 3; i++ {
		devicePath := path.Join(gvisorChroot, "sys", "devices", "pci0000:00", fmt.Sprintf("0000:00:00.%d", i), "device")
		if _, err := os.ReadFile(devicePath); err != nil {
			t.Errorf("failed to read device file: %v", err)
		}
		vendorPath := path.Join(gvisorChroot, "sys", "devices", "pci0000:00", fmt.Sprintf("0000:00:00.%d", i), "vendor")
		if _, err := os.ReadFile(vendorPath); err != nil {
			t.Errorf("failed to read device file: %v", err)
		}
	}
}

// TestProcSelfFDBindMount checks that the bind mount of procfs' self/fd set
// up for directfs resolves this process's FDs and does not lead back into
// procfs.
func TestProcSelfFDBindMount(t *testing.T) {
	testDir, gvisorChroot := setup(t)
	if err := setupMinimalProcfs(gvisorChroot, true /* directfs */, nil /* timer */); err != nil {
		t.Fatalf("setupMinimalProcfs failed: %v", err)
	}
	fdDir, err := unix.Open(path.Join(gvisorChroot, procSelfFDBindMount), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatalf("failed to open %q: %v", procSelfFDBindMount, err)
	}
	defer unix.Close(fdDir)

	f, err := os.CreateTemp(testDir, "file")
	if err != nil {
		t.Fatalf("failed to create file: %v", err)
	}
	defer f.Close()
	var want, got unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &want); err != nil {
		t.Fatalf("fstat failed: %v", err)
	}
	if err := unix.Fstatat(fdDir, strconv.Itoa(int(f.Fd())), &got, 0); err != nil {
		t.Fatalf("failed to stat the file through its magic link: %v", err)
	}
	if got.Dev != want.Dev || got.Ino != want.Ino {
		t.Errorf("magic link resolved to (dev %d, ino %d), want (dev %d, ino %d)", got.Dev, got.Ino, want.Dev, want.Ino)
	}

	parent, err := unix.Openat(fdDir, "..", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatalf("failed to open parent of the bind mount: %v", err)
	}
	defer unix.Close(parent)
	var statfs unix.Statfs_t
	if err := unix.Fstatfs(parent, &statfs); err != nil {
		t.Fatalf("fstatfs failed: %v", err)
	}
	if statfs.Type == unix.PROC_SUPER_MAGIC {
		t.Errorf("parent of the bind mount is in procfs")
	}
	var procRoot unix.Stat_t
	if err := unix.Stat(path.Join(gvisorChroot, "proc"), &procRoot); err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if err := unix.Fstat(parent, &got); err != nil {
		t.Fatalf("fstat failed: %v", err)
	}
	if got.Dev != procRoot.Dev || got.Ino != procRoot.Ino {
		t.Errorf("parent of the bind mount is (dev %d, ino %d), want /proc in chroot (dev %d, ino %d)", got.Dev, got.Ino, procRoot.Dev, procRoot.Ino)
	}
}

func writeFile(t *testing.T, fpath string, contents string) {
	t.Helper()
	dir := path.Dir(fpath)
	if st, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatalf("failed to create directory: %v", err)
			}
		} else {
			t.Fatalf("failed to stat directory: %v", err)
		}
	} else if !st.IsDir() {
		t.Fatalf("path %q is not a directory", dir)
	}
	f, err := os.Create(fpath)
	if err != nil {
		t.Fatalf("failed to create file: %v", err)
	}
	f.WriteString(contents)
	f.Close()
}

// setUpChrootChild runs `setUpChroot`.
// Prints `"ok"` if the peers of the mounts below the old root stay mounted.
// `mode` is `"default"` or `"old-kernel"`.
// With `"old-kernel"`, uname(2) reports a kernel release before 7.1, so that
// the chroot is mounted at the temporary directory.
// A mode that starts with `"empty-root"` runs `enterEmptyRootChild` instead.
func setUpChrootChild(mode string) error {
	mountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return err
	}
	if parent := os.Getenv(parentMountNSEnv); parent == "" || mountNS == parent {
		return fmt.Errorf("refusing to change the mounts of %s: it is not known to be a new mount namespace", mountNS)
	}
	if strings.HasPrefix(mode, "empty-root") {
		return enterEmptyRootChild(mode)
	}
	if mode == "old-kernel" {
		// uname(2) reports a 2.6 release.
		const uname26 = 0x0020000 // `UNAME26` from `<linux/personality.h>`
		if _, _, errno := unix.Syscall(unix.SYS_PERSONALITY, uname26, 0, 0); errno != 0 {
			return fmt.Errorf("personality: %w", errno)
		}
	}
	// The mounts of a host are shared mounts, and the new mount namespace of a
	// Sentry holds peers of them.
	// We make the mounts of this mount namespace shared mounts with peers in a
	// copy that is not mounted, with a mount on a mount below the root.
	// The mounts of a build container are private.
	// The first change makes sure that nothing propagates to the mount
	// namespace of the test, whatever `setUpChroot` does.
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("making mounts slave: %w", err)
	}
	peerDir := filepath.Join(os.TempDir(), "peer")
	nested := filepath.Join(peerDir, "nested")
	for _, d := range []string{peerDir, nested} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
		if err := unix.Mount("test", d, "tmpfs", 0, ""); err != nil {
			return fmt.Errorf("mounting tmpfs at %q: %w", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(nested, "marker"), nil, 0644); err != nil {
		return err
	}
	if err := unix.Mount("", "/", "", unix.MS_SHARED|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("making mounts shared: %w", err)
	}
	peerTreeFD, err := unix.OpenTree(unix.AT_FDCWD, "/", unix.OPEN_TREE_CLONE|unix.AT_RECURSIVE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return fmt.Errorf("copying the mounts: %w", err)
	}
	defer unix.Close(peerTreeFD)
	// The test reads where the chroot is mounted from the log.
	log.SetLevel(log.Debug)
	if err := setUpChroot(&specs.Spec{}, &config.Config{DirectFS: true}, nil /* timer */); err != nil {
		return err
	}
	// The unmount of the old root did not propagate to the peers.
	var marker unix.Stat_t
	if err := unix.Fstatat(peerTreeFD, strings.TrimPrefix(filepath.Join(nested, "marker"), "/"), &marker, 0); err != nil {
		return fmt.Errorf("the peer of a mount below the old root is not mounted any more: %w", err)
	}
	fmt.Println("ok")
	return nil
}

// enterEmptyRootChild runs `enterEmptyRoot`, then reads the memory mappings,
// validates the open FDs and checks `specutils.HasCapabilities`.
// Prints `"ok"` on success.
// The mode `"empty-root,stray-directory"` opens a directory, which
// `validateOpenFDs` must refuse.
// The mode `"empty-root,passed-directory"` opens a directory that is a passed
// FD, which `validateOpenFDs` must accept with a warning.
// The mode `"empty-root,unlistable"` gives `validateOpenFDs` no FD directory,
// which it must refuse.
func enterEmptyRootChild(mode string) error {
	procSelfFD, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	rootTmpfsFD, err := enterEmptyRoot()
	if err != nil {
		return err
	}
	// Each reader starts at the first mapping.
	for i := 0; i < 2; i++ {
		maps, err := hostmm.OpenSelfMaps()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(maps)
		if err != nil || !bytes.Contains(data, []byte("[vdso]")) || maps.Close() != nil {
			return fmt.Errorf("read %d of the memory mappings: %q (err: %v), want the vDSO", i, data, err)
		}
	}
	if err := hostmm.SelfMaps.Close(); err != nil {
		return err
	}
	if mode == "empty-root,unlistable" {
		validateOpenFDs(-1, nil, rootTmpfsFD)
		fmt.Println("ok")
		return nil
	}
	var passFDs []sentryapi.FDMapping
	if mode != "empty-root" {
		// The list of the open FDs is longer than one read of directory
		// entries by `fsutil.ForEachDirent` (8192 bytes, 341 entries), and the
		// directory is its last entry.
		for i := 0; i < 400; i++ {
			if _, err := unix.Dup(1); err != nil {
				return err
			}
		}
		dirFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		if mode == "empty-root,passed-directory" {
			passFDs = []sentryapi.FDMapping{{Host: dirFD}}
		}
		// `validateOpenFDs` lists from the first entry, also when the offset
		// of the directory FD is after the last entry.
		if _, err := unix.Seek(procSelfFD, 1<<20, io.SeekStart); err != nil {
			return err
		}
	}
	validateOpenFDs(procSelfFD, passFDs, rootTmpfsFD)
	// A capability that is only in the permitted set is not held.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	data[0].Effective &^= 1 << uint(capability.CAP_SYS_CHROOT)
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return err
	}
	if specutils.HasCapabilities(capability.CAP_SYS_CHROOT) || specutils.HasCapabilities(capability.CAP_SYS_ADMIN, capability.CAP_SYS_CHROOT) || !specutils.HasCapabilities(capability.CAP_SYS_ADMIN) {
		return fmt.Errorf("HasCapabilities with CAP_SYS_CHROOT only in the permitted set: want false with it and true for CAP_SYS_ADMIN")
	}
	fmt.Println("ok")
	return nil
}

// TestEnterEmptyRoot checks that a process in an empty root can read its
// memory mappings and its capabilities, and that `validateOpenFDs` sees its
// FDs there.
func TestEnterEmptyRoot(t *testing.T) {
	mountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatalf("reading the mount namespace: %v", err)
	}
	for mode, want := range map[string]struct {
		ok  bool
		log string
	}{
		"empty-root":                  {ok: true},
		"empty-root,stray-directory":  {log: "is a directory for /"},
		"empty-root,passed-directory": {ok: true, log: "which is a directory for /"},
		"empty-root,unlistable":       {log: "cannot list the open FDs"},
	} {
		cmd := exec.Command("/proc/self/exe")
		cmd.Env = append(os.Environ(), setUpChrootEnv+"="+mode, parentMountNSEnv+"="+mountNS)
		cmd.SysProcAttr = &unix.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if got := strings.TrimSpace(string(out)); (got == "ok") != want.ok || (err == nil) != want.ok || !strings.Contains(stderr.String(), want.log) {
			t.Errorf("%s: child printed %q (err: %v), log:\n%s\nwant success: %t, and %q in the log", mode, got, err, stderr.String(), want.ok, want.log)
		}
	}
}

// TestSetUpChroot runs `setUpChroot` with the chroot beneath the old root where
// the kernel can do it, and at the temporary directory.
// Checks where the log says the chroot is mounted, and that the peers of the
// mounts below the old root stay mounted.
func TestSetUpChroot(t *testing.T) {
	kernelVersion, err := hostos.KernelVersion()
	if err != nil {
		t.Fatalf("hostos.KernelVersion() failed: %v", err)
	}
	mountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatalf("reading the mount namespace: %v", err)
	}
	for _, mode := range []string{"default", "old-kernel"} {
		t.Run(mode, func(t *testing.T) {
			// The chroot can be mounted at the temporary directory, which
			// must not have a symlink in its path.
			tmpDir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
			}
			cmd := exec.Command("/proc/self/exe")
			cmd.Env = append(os.Environ(), setUpChrootEnv+"="+mode, parentMountNSEnv+"="+mountNS, "TMPDIR="+tmpDir)
			cmd.SysProcAttr = &unix.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if got := strings.TrimSpace(string(out)); err != nil || got != "ok" {
				t.Fatalf("child: %q, %v; want %q\n%s", got, err, "ok", stderr.String())
			}
			// The chroot is beneath the old root where the kernel can do it.
			// If not, it is at the temporary directory, and the child warns
			// about performance.
			atTmpDir := !kernelVersion.AtLeast(7, 1) || mode == "old-kernel"
			wantLog := "Mounted the new root beneath the old root"
			if atTmpDir {
				wantLog = fmt.Sprintf("Mounted the new root at %q", tmpDir)
			}
			if !strings.Contains(stderr.String(), wantLog) {
				t.Errorf("the log does not have %q; log:\n%s", wantLog, stderr.String())
			}
		})
	}
}
