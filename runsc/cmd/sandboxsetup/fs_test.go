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

package sandboxsetup

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/hostos"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// kernelMountsBeneath is whether the kernel is Linux 7.1 or later, which can
// mount beneath the root.
// Does not come from the code under test.
var kernelMountsBeneath bool

func TestMain(m *testing.M) {
	version, err := hostos.KernelVersion()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error getting the kernel version: %v", err)
		os.Exit(1)
	}
	kernelMountsBeneath = version.AtLeast(7, 1)
	if mode := os.Getenv(switchRootEnv); mode != "" {
		childMain(func() error { return switchRootChild(os.Getenv(childDirEnv), mode) })
	}
	if feature := os.Getenv(setupRootFSEnv); feature != "" {
		childMain(func() error { return setupRootFSChild(os.Getenv(childDirEnv), feature) })
	}
	if os.Getenv(shareMountsHookEnv) != "" {
		childMain(func() error { return unix.Mount("", "/", "", unix.MS_SHARED|unix.MS_REC, "") })
	}
	// Mounts and new mount namespaces require root.
	// We re-execute in a user namespace where that is available, as the
	// container tests do.
	if err := specutils.MaybeRunAsRoot(); err != nil {
		fmt.Fprintf(os.Stderr, "Error running as root: %v", err)
		os.Exit(123)
	}
	os.Exit(m.Run())
}

// mountOverlay mounts an overlayfs under dir and returns its mount point. It
// skips the test when overlayfs cannot be mounted (e.g. no privileges).
func mountOverlay(t *testing.T, dir string) string {
	t.Helper()
	lower := filepath.Join(dir, "lower")
	upper := filepath.Join(dir, "upper")
	work := filepath.Join(dir, "work")
	merged := filepath.Join(dir, "merged")
	for _, d := range []string{lower, upper, work, merged} {
		if err := os.Mkdir(d, 0755); err != nil {
			t.Fatalf("os.Mkdir(%q): %v", d, err)
		}
	}
	data := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work
	if err := unix.Mount("overlay", merged, "overlay", 0, data); err != nil {
		t.Skipf("cannot mount overlayfs: %v", err)
	}
	t.Cleanup(func() { unix.Unmount(merged, unix.MNT_DETACH) })
	var statfs unix.Statfs_t
	if err := unix.Statfs(merged, &statfs); err != nil {
		t.Fatalf("Statfs(%q): %v", merged, err)
	}
	if statfs.Type != unix.OVERLAYFS_SUPER_MAGIC {
		t.Skipf("overlayfs at %q reports filesystem type %#x, want OVERLAYFS_SUPER_MAGIC", merged, statfs.Type)
	}
	return merged
}

func TestAdjustMountOptions(t *testing.T) {
	dir := t.TempDir()
	// Use a known backing filesystem for the plain-directory case and for
	// overlayfs's upper layer. The worker's temporary directory can be on
	// overlayfs, which cannot serve as another overlayfs's upper layer.
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, ""); err != nil {
		t.Fatalf("mount tmpfs at %q: %v", dir, err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(dir, unix.MNT_DETACH); err != nil {
			t.Errorf("unmount tmpfs at %q: %v", dir, err)
		}
	})
	conf := &config.Config{}

	// A plain directory gets no extra options, and keeps the ones it has.
	in := []string{"rbind", "rw", "disable_file_handle_sharing"}
	if got, err := AdjustMountOptions(conf, dir, slices.Clone(in)); err != nil {
		t.Fatalf("AdjustMountOptions(%q): %v", dir, err)
	} else if !slices.Equal(got, in) {
		t.Errorf("AdjustMountOptions(%q, %q) = %q, want unchanged", dir, in, got)
	}

	// An overlayfs gets "overlayfs_stale_read" exactly once, whether or not
	// the caller already set it.
	merged := mountOverlay(t, dir)
	want := []string{"rbind", "rw", "overlayfs_stale_read"}
	for _, in := range [][]string{{"rbind", "rw"}, want} {
		if got, err := AdjustMountOptions(conf, merged, slices.Clone(in)); err != nil {
			t.Fatalf("AdjustMountOptions(%q): %v", merged, err)
		} else if !slices.Equal(got, want) {
			t.Errorf("AdjustMountOptions(%q, %q) = %q, want %q", merged, in, got, want)
		}
	}
}

// Environment variables for a re-executed test binary.
// A child changes the mounts of its mount namespace, so it must not run in the
// one of the test.
const (
	// switchRootEnv makes the child run `switchRootChild` in the mode that is
	// its value.
	switchRootEnv = "SANDBOXSETUP_TEST_SWITCH_ROOT"
	// setupRootFSEnv makes the child run `setupRootFSChild` with the feature
	// that is its value.
	setupRootFSEnv = "SANDBOXSETUP_TEST_SETUP_ROOTFS"
	// shareMountsHookEnv makes the test binary a `createContainer` hook that
	// makes every mount a shared mount.
	shareMountsHookEnv = "SANDBOXSETUP_TEST_SHARE_MOUNTS_HOOK"
	// childDirEnv holds the path of an empty directory for the child.
	childDirEnv = "SANDBOXSETUP_TEST_DIR"
	// parentMountNSEnv holds the mount namespace of the test.
	parentMountNSEnv = "SANDBOXSETUP_TEST_PARENT_MNTNS"
)

// childMain runs `f` in a re-executed test binary and exits.
// `f` prints the result.
func childMain(f func() error) {
	if err := prepareChildAndRun(f); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// prepareChildAndRun prepares a re-executed test binary and runs `f` in it.
func prepareChildAndRun(f func() error) error {
	// `f` changes the capabilities of this thread.
	runtime.LockOSThread()
	mountNS, err := os.Readlink("/proc/thread-self/ns/mnt")
	if err != nil {
		return err
	}
	if parent := os.Getenv(parentMountNSEnv); parent == "" || mountNS == parent {
		return fmt.Errorf("refusing to change the mounts of %s: it is not known to be a new mount namespace", mountNS)
	}
	// The process that runs the test can pass directory FDs on, and the
	// children check that the code under test leaves no directory open.
	fds, err := dirFDs()
	if err != nil {
		return err
	}
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
	// The Go runtime opens the FDs of its network poller when it first needs
	// them, for example for a pipe or for a timer.
	// The children count their open FDs, so we make the runtime open them now.
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	_ = r.Close()
	_ = w.Close()
	if os.Getenv(shareMountsHookEnv) == "" {
		if err := makeMountsShared(); err != nil {
			return err
		}
	}
	return f()
}

// makeMountsShared makes the mounts of this mount namespace shared mounts that
// have peers, as the mounts of a host are in the new mount namespace of a gofer
// or of a Sentry.
// A change to slave mounts then gives each of them a master.
// The mounts of a build container are private.
// The peers are an unmounted copy of the mounts, whose FD stays open.
func makeMountsShared() error {
	// The first change makes sure that nothing propagates to the mount
	// namespace of the test.
	for _, flags := range []uintptr{unix.MS_SLAVE, unix.MS_SHARED} {
		if err := unix.Mount("", "/", "", flags|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("changing the propagation of the mounts to %#x: %w", flags, err)
		}
	}
	if _, err := unix.OpenTree(unix.AT_FDCWD, "/", unix.OPEN_TREE_CLONE|unix.AT_RECURSIVE|unix.OPEN_TREE_CLOEXEC); err != nil {
		return fmt.Errorf("copying the mounts: %w", err)
	}
	return nil
}

// dirFDs returns the FDs above the standard ones that are open on a
// directory.
func dirFDs() ([]int, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	var fds []int
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd <= 2 {
			continue
		}
		// `unix.Fstat` fails for the FD of the listing.
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR {
			fds = append(fds, fd)
		}
	}
	return fds, nil
}

// mustRunChild re-executes the test binary in a new mount namespace with the
// given environment variable set, and returns the result that it prints and
// what it logs.
func mustRunChild(t *testing.T, env, value string) (string, string) {
	t.Helper()
	out, logs, err := runChild(t, env, value)
	if err != nil {
		t.Fatalf("child: %v\n%s%s", err, out, logs)
	}
	return out, logs
}

// runChild is `mustRunChild`, for a child that can fail.
// The last result is the error of the child.
func runChild(t *testing.T, env, value string) (string, string, error) {
	t.Helper()
	mountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatalf("reading the mount namespace: %v", err)
	}
	// A mount destination must not have a symlink in its path.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), env+"="+value, childDirEnv+"="+dir, parentMountNSEnv+"="+mountNS)
	cmd.SysProcAttr = &unix.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), stderr.String(), err
}

// kernelHasStatmount reports whether the kernel has statmount(2), which
// takes the unique ID of a mount.
// Does not use the code under test.
func kernelHasStatmount() bool {
	// A kernel that has statmount(2) fails this call with `EFAULT`.
	_, _, errno := unix.Syscall6(unix.SYS_STATMOUNT, 0, 0, 0, 0, 0, 0)
	return errno != unix.ENOSYS
}

// sameFile reports whether `a` and `b` are the same file.
func sameFile(a, b string) (bool, error) {
	var sa, sb unix.Stat_t
	if err := unix.Stat(a, &sa); err != nil {
		return false, err
	}
	if err := unix.Stat(b, &sb); err != nil {
		return false, err
	}
	return sa.Dev == sb.Dev && sa.Ino == sb.Ino, nil
}

// mountsBelowRoot returns the mount point, the options, the filesystem type and
// the source of each mount at or below the root directory of the caller, and
// `" unbindable"` after them if the mount is unbindable.
// The mount point has the octal escapes of mountinfo, for example `\040` for a
// space.
func mountsBelowRoot(proc fs.FS) ([]string, error) {
	info, err := fs.ReadFile(proc, "thread-self/mountinfo")
	if err != nil {
		return nil, err
	}
	var mounts []string
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		if sep := slices.Index(fields, "-"); sep > 5 && len(fields) > sep+2 {
			mount := strings.Join([]string{fields[4], fields[5], fields[sep+1], fields[sep+2]}, " ")
			if slices.Contains(fields[6:sep], "unbindable") {
				mount += " unbindable"
			}
			mounts = append(mounts, mount)
		}
	}
	slices.Sort(mounts)
	return mounts, nil
}

// openFDs returns the number of open FDs of the caller.
func openFDs(proc *os.Root) (int, error) {
	f, err := proc.Open("thread-self/fd")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	// The directory FD is in the list.
	return len(names) - 1, err
}

// dropCapabilities removes the capabilities of the bit mask `caps` from the
// effective set and from the permitted set.
// access(2) of a root user checks with the permitted set.
func dropCapabilities(caps uint32) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("reading capabilities: %w", err)
	}
	data[0].Effective &^= caps
	data[0].Permitted &^= caps
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("dropping capabilities %#x: %w", caps, err)
	}
	return nil
}

// denySyscall installs a seccomp filter that makes the system call `nr` fail
// with `errno`.
// With `errno` 0, the system call does nothing and reports success.
func denySyscall(nr uintptr, errno unix.Errno) error {
	if err := seccomp.SetFilter([]bpf.Instruction{
		bpf.Stmt(bpf.Ld|bpf.W|bpf.Abs, 0),
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, uint32(nr), 0, 1),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ERRNO.WithReturnCode(uint16(errno)))),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW)),
	}); err != nil {
		return fmt.Errorf("denying system call %d: %w", nr, err)
	}
	return nil
}

// switchRootChild mounts a new root, with `dir` as its directory, as `mode`
// says, builds it from the working directory, and switches to it.
// Prints `"ok"` if the result is what the mode expects.
// For the modes that switch, that is the sealed new root with a shared mount, a
// mount on that and an unbindable mount, and nothing else.
// Prints `"unsupported"` if the mode needs a mount beneath the root and the
// kernel is too old.
// The modes `"statmount"`, `"empty-root"` and `"empty-root-chroot-skipped"`
// mount no new root.
//
// A mode can have these prefixes, in this order:
//   - `"check,"`: only runs the checks before the mount beneath the root, and
//     prints their result.
//   - `"old-kernel,"`: uname(2) reports a kernel release before 7.1, and the
//     system calls that only a mount beneath the root needs fail.
func switchRootChild(dir, mode string) error {
	mode, checkOnly := strings.CutPrefix(mode, "check,")
	mode, oldKernel := strings.CutPrefix(mode, "old-kernel,")
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("making mounts slave: %w", err)
	}
	switch mode {
	case "statmount":
		return statmountChild(dir)
	case "empty-root":
		return emptyRootChild()
	case "empty-root-chroot-skipped":
		// The root of the process stays the old root.
		if err := denySyscall(unix.SYS_CHROOT, 0); err != nil {
			return err
		}
		if _, err := EnterEmptyRoot(); err == nil || !strings.Contains(err.Error(), "cannot use the new root") {
			return fmt.Errorf("EnterEmptyRoot without chroot(2): %v, want an error about the new root", err)
		}
		fmt.Println("ok")
		return nil
	}
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return err
	}
	defer proc.Close()
	if oldKernel {
		// uname(2) reports a 2.6 release.
		const uname26 = 0x0020000 // `UNAME26` from `<linux/personality.h>`
		if _, _, errno := unix.Syscall(unix.SYS_PERSONALITY, uname26, 0, 0); errno != 0 {
			return fmt.Errorf("personality: %w", errno)
		}
		kernelMountsBeneath = false
		// A kernel before 6.8 has no statmount(2).
		// The other system calls are only for a mount beneath the root.
		// `MountRootTmpfs` must make none of them on a kernel that cannot mount
		// beneath the root.
		for _, nr := range []uintptr{unix.SYS_STATMOUNT, unix.SYS_CHROOT, unix.SYS_MOVE_MOUNT} {
			if err := denySyscall(nr, unix.ENOSYS); err != nil {
				return err
			}
		}
	}
	// wantBeneath is whether the new root must be beneath the old root.
	var wantBeneath bool
	switch mode {
	case "default", "late-seal-denied":
		wantBeneath = kernelMountsBeneath
	case "mount-setattr-denied":
		// The tmpfs cannot be made unbindable before it is mounted.
		if err := denySyscall(unix.SYS_MOUNT_SETATTR, unix.EPERM); err != nil {
			return err
		}
	case "statmount-denied":
		// A seccomp profile that is older than the system call, as around a
		// `runsc` that runs in a container.
		if err := denySyscall(unix.SYS_STATMOUNT, unix.ENOSYS); err != nil {
			return err
		}
	case "beneath", "late-mount-on-root", "late-statx-denied", "late-chroot-skipped":
		if !kernelMountsBeneath {
			fmt.Println("unsupported")
			return nil
		}
		wantBeneath = true
		if mode == "beneath" {
			// A new root beneath the old root needs no pivot_root(2).
			if err := denySyscall(unix.SYS_PIVOT_ROOT, unix.EPERM); err != nil {
				return err
			}
		}
	case "move-mount-denied":
		// A security policy that permits mount(2) and refuses every
		// move_mount(2).
		// `MountRootTmpfs` must find that before it makes a tmpfs, and before
		// the checks that call statmount(2).
		// The warning must not name fsopen(2) or statmount(2), which fail here.
		if err := denySyscall(unix.SYS_MOVE_MOUNT, unix.EACCES); err != nil {
			return err
		}
		for _, nr := range []uintptr{unix.SYS_FSOPEN, unix.SYS_STATMOUNT} {
			if err := denySyscall(nr, unix.ENOSYS); err != nil {
				return err
			}
		}
	case "shared-root":
		// The unmount of a shared root would propagate to its peers.
		if err := unix.Mount("", "/", "", unix.MS_SHARED, ""); err != nil {
			return fmt.Errorf("making the root shared: %w", err)
		}
	case "shared-parent":
		// The root is a private mount whose parent is shared.
		// A mount beneath the root would propagate to the peers of the parent.
		// The parent is a mount of the test environment, so it is also a slave
		// mount.
		root := filepath.Join(dir, "root")
		if err := os.Mkdir(root, 0755); err != nil {
			return err
		}
		if err := unix.Mount("test", root, "tmpfs", 0, ""); err != nil {
			return fmt.Errorf("mounting tmpfs at %q: %w", root, err)
		}
		for _, m := range []struct {
			dir   string
			flags uintptr
		}{{"/", unix.MS_SHARED | unix.MS_REC}, {root, unix.MS_PRIVATE}} {
			if err := unix.Mount("", m.dir, "", m.flags, ""); err != nil {
				return fmt.Errorf("setting the propagation of %q: %w", m.dir, err)
			}
		}
		if err := unix.Chroot(root); err != nil {
			return fmt.Errorf("chroot: %w", err)
		}
	case "not-mount-root":
		// The root directory is not the root of a mount, so the kernel
		// refuses a mount beneath it.
		// `MountRootTmpfs` needs procfs there.
		procDir := filepath.Join(dir, "proc")
		if err := os.Mkdir(procDir, 0755); err != nil {
			return err
		}
		if err := unix.Mount("/proc", procDir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("binding /proc at %q: %w", procDir, err)
		}
		if err := unix.Chroot(dir); err != nil {
			return fmt.Errorf("chroot: %w", err)
		}
		dir = "/"
	case "mount-on-root":
		// A mount is on the root directory.
		// A new mount would go beneath that mount, not beneath the root mount.
		// Paths from `/` stay in the root mount.
		if err := unix.Mount(dir, "/", "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("mounting on the root directory: %w", err)
		}
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	if checkOnly {
		// The checks before the mount beneath the root need statmount(2), which
		// is older than the mount beneath the root.
		rootID, whyNot := checkMountBeneathRoot()
		if (rootID == 0) != (whyNot != "") {
			return fmt.Errorf("checkMountBeneathRoot() = %d, %q, want an ID or a reason", rootID, whyNot)
		}
		fmt.Printf("reason: %s\n", whyNot)
		return nil
	}
	dir = filepath.Join(dir, "new")
	fdsBefore, err := openFDs(proc)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	// Some modes ask for an unbindable new root, beneath the root and at a
	// path.
	unbindable := mode == "beneath" || (oldKernel && mode == "default") || mode == "mount-setattr-denied"
	var rootSuffix string
	if unbindable {
		rootSuffix = " unbindable"
	}
	rootTmpfs, err := MountRootTmpfs(dir, unbindable)
	if err != nil {
		return err
	}
	beneath := rootTmpfs.oldRootID != 0
	if beneath != wantBeneath {
		return fmt.Errorf("new root is beneath the old root: %t, want %t", beneath, wantBeneath)
	}
	var statfs unix.Statfs_t
	if err := unix.Statfs(".", &statfs); err != nil {
		return fmt.Errorf("statfs of .: %w", err)
	}
	if want := int64(unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC); statfs.Flags&(want|unix.ST_RDONLY) != want {
		return fmt.Errorf("mount flags of the new root are %#x, want %#x", statfs.Flags, want)
	}

	for _, d := range []string{"sub", "sub/on-shared", "other"} {
		if err := os.Mkdir(d, 0755); err != nil {
			return err
		}
		if err := specutils.SafeMount("test", d, "tmpfs", 0, "", "/proc"); err != nil {
			return err
		}
	}
	if err := os.WriteFile("marker", nil, 0644); err != nil {
		return err
	}
	if err := unix.Mount("", "sub", "", unix.MS_SHARED, ""); err != nil {
		return fmt.Errorf("making sub shared: %w", err)
	}
	if err := unix.Mount("", "other", "", unix.MS_UNBINDABLE, ""); err != nil {
		return fmt.Errorf("making other unbindable: %w", err)
	}
	// The modes that make `Switch` fail.
	// `Switch` must return the error of the step that fails, and not go on.
	// The FAQ quotes the error of the seal.
	sealNR := uintptr(unix.SYS_MOUNT)
	if beneath {
		sealNR = unix.SYS_MOUNT_SETATTR
	}
	fails := map[string]struct {
		// nr is a system call that fails with `errno`, or that does nothing and
		// reports success if `errno` is 0.
		// Zero means that the mode denies no system call.
		nr      uintptr
		errno   unix.Errno
		wantErr string
	}{
		"late-seal-denied":  {sealNR, unix.EPERM, "error remounting chroot in read-only: operation not permitted"},
		"late-statx-denied": {unix.SYS_STATX, unix.EPERM, "cannot check the new root: statx of the root directory: operation not permitted"},
		// The root of the process stays the old root.
		"late-chroot-skipped": {unix.SYS_CHROOT, 0, "the root directory is in the old root mount"},
		// A mount comes onto the old root directory after the checks.
		// The unmount in `Switch` then leaves the old root mounted.
		"late-mount-on-root": {wantErr: "cannot unmount the old root: a mount is still on the new root"},
		// The kernel refuses pivot_root(2) too.
		"not-mount-root": {wantErr: "pivot_root failed"},
	}[mode]
	switch {
	case mode == "late-mount-on-root":
		if err := unix.Mount("test", "/", "tmpfs", 0, ""); err != nil {
			return fmt.Errorf("mounting on the root directory: %w", err)
		}
	case fails.nr != 0:
		if err := denySyscall(fails.nr, fails.errno); err != nil {
			return err
		}
	}
	// `Switch` must not depend on the working directory.
	if err := os.Chdir("sub"); err != nil {
		return err
	}
	err = rootTmpfs.Switch()
	// `MountRootTmpfs` keeps one FD, which `Switch` closes, also after an
	// error.
	if fds, fdsErr := openFDs(proc); fdsErr != nil || fds != fdsBefore {
		return fmt.Errorf("%d FDs are open after the switch (err: %v), want %d", fds, fdsErr, fdsBefore)
	}
	if fails.wantErr != "" {
		if err == nil || !strings.Contains(err.Error(), fails.wantErr) {
			return fmt.Errorf("Switch in the mode %s: %v, want the error %q", mode, err, fails.wantErr)
		}
		fmt.Println("ok")
		return nil
	}
	if err != nil {
		return err
	}
	if same, err := sameFile(".", "/"); err != nil || !same {
		return fmt.Errorf("working directory is not the new root (err: %v)", err)
	}
	got, err := mountsBelowRoot(proc.FS())
	if err != nil {
		return err
	}
	want := []string{
		"/ ro,nosuid,nodev,noexec,relatime tmpfs runsc-root" + rootSuffix,
		"/other rw,relatime tmpfs test unbindable",
		"/sub rw,relatime tmpfs test",
		"/sub/on-shared rw,relatime tmpfs test",
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("mounts are %q, want %q", got, want)
	}
	if names, err := filepath.Glob("/*"); err != nil || !slices.Equal(names, []string{"/marker", "/other", "/sub"}) {
		return fmt.Errorf("new root holds %q (err: %v), want marker, other and sub", names, err)
	}
	fmt.Println("ok")
	return nil
}

func TestSwitchRoot(t *testing.T) {
	for _, tc := range []struct {
		mode string
		// wantReason is why the new root is not beneath the old root on a
		// kernel that can mount beneath the root.
		// Empty means that it is beneath.
		wantReason string
	}{
		{mode: "default"},
		{mode: "beneath"},
		// The kernel gives the error of this move_mount(2), so we do not pin
		// it.
		{mode: "not-mount-root", wantReason: "move_mount beneath the root: "},
		{mode: "old-kernel,default"},
		{mode: "move-mount-denied", wantReason: "move_mount of a file: got permission denied, expected EINVAL"},
		{mode: "late-mount-on-root"},
		{mode: "mount-setattr-denied", wantReason: "mount_setattr: operation not permitted"},
		{mode: "statmount-denied", wantReason: "statmount of the root mount: function not implemented"},
		{mode: "late-statx-denied"},
		{mode: "late-seal-denied"},
		{mode: "old-kernel,late-seal-denied"},
		{mode: "late-chroot-skipped"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			result, logs := mustRunChild(t, switchRootEnv, tc.mode)
			switch result {
			case "ok":
			case "unsupported":
				t.Skip("this kernel does not mount beneath the root")
			default:
				t.Fatalf("child output: %q, want %q", result, "ok")
			}
			// A new root that is not beneath the old root is a warning about
			// performance, with the reason.
			// Before Linux 7.1, the reason is the kernel release in every mode,
			// because no other check runs.
			wantReason := tc.wantReason
			if !kernelMountsBeneath || strings.Contains(tc.mode, "old-kernel,") {
				wantReason = oldKernelReason
			}
			if err := checkPerfWarning(logs, wantReason); err != nil {
				t.Errorf("%v; log:\n%s", err, logs)
			}
		})
	}
}

// emptyRootChild enters an empty root and checks what the process can reach
// from it.
// Prints `"ok"` on success.
func emptyRootChild() error {
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return err
	}
	defer proc.Close()
	fdsBefore, err := openFDs(proc)
	if err != nil {
		return err
	}
	// The working directory must not stay in the old root.
	if err := os.Chdir("/proc"); err != nil {
		return err
	}
	rootFD, err := EnterEmptyRoot()
	if err != nil {
		return err
	}
	// The process holds the tmpfs FD and nothing else.
	if fds, err := openFDs(proc); err != nil || fds != fdsBefore+1 {
		return fmt.Errorf("%d FDs are open in the new root (err: %v), want %d", fds, err, fdsBefore+1)
	}
	var statfs unix.Statfs_t
	if err := unix.Fstatfs(rootFD, &statfs); err != nil {
		return fmt.Errorf("statfs of the returned FD: %w", err)
	}
	if want := int64(unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC); statfs.Type != unix.TMPFS_MAGIC || statfs.Flags&want != want {
		return fmt.Errorf("the returned FD is on a filesystem of type %#x with the mount flags %#x, want tmpfs with all of %#x", statfs.Type, statfs.Flags, want)
	}
	// The root directory, its parent and the working directory are the
	// directory of the returned FD.
	var want unix.Stat_t
	if err := unix.Fstat(rootFD, &want); err != nil {
		return fmt.Errorf("stat of the returned FD: %w", err)
	}
	for _, path := range []string{"/", "/..", "."} {
		var got unix.Stat_t
		if err := unix.Stat(path, &got); err != nil || got.Dev != want.Dev || got.Ino != want.Ino {
			return fmt.Errorf("%q is the file %d of the device %#x (err: %v), want the file %d of the device %#x", path, got.Ino, got.Dev, err, want.Ino, want.Dev)
		}
	}
	// The new root is in no mount namespace, so no mount is at or below it.
	if mounts, err := mountsBelowRoot(proc.FS()); err != nil || len(mounts) != 0 {
		return fmt.Errorf("mounts are %q (err: %v), want none", mounts, err)
	}
	fmt.Println("ok")
	return nil
}

// TestEnterEmptyRoot checks `EnterEmptyRoot`, and that it fails if chroot(2)
// does not change the root.
func TestEnterEmptyRoot(t *testing.T) {
	for _, mode := range []string{"empty-root", "empty-root-chroot-skipped"} {
		if result, _ := mustRunChild(t, switchRootEnv, mode); result != "ok" {
			t.Fatalf("%s: child output: %q, want %q", mode, result, "ok")
		}
	}
}

// statmountChild checks the results of `statmount` for mounts below `dir`.
// Prints `"ok"` on success.
func statmountChild(dir string) error {
	parent := filepath.Join(dir, "parent")
	child := filepath.Join(parent, "child")
	for _, m := range []struct {
		dir         string
		propagation uintptr
	}{{parent, unix.MS_PRIVATE}, {child, unix.MS_SHARED}} {
		if err := os.Mkdir(m.dir, 0755); err != nil {
			return err
		}
		if err := unix.Mount("test", m.dir, "tmpfs", 0, ""); err != nil {
			return fmt.Errorf("mounting tmpfs at %q: %w", m.dir, err)
		}
		if err := unix.Mount("", m.dir, "", m.propagation, ""); err != nil {
			return fmt.Errorf("setting the propagation of %q: %w", m.dir, err)
		}
	}
	var ids [2]uint64
	for i, d := range []string{parent, child} {
		var stx unix.Statx_t
		if err := unix.Statx(unix.AT_FDCWD, d, 0, unix.STATX_MNT_ID_UNIQUE, &stx); err != nil {
			return fmt.Errorf("statx: %w", err)
		}
		ids[i] = stx.Mnt_id
	}
	parentID, childID := ids[0], ids[1]
	gotParent, propagation, err := statmount(childID)
	if err != nil {
		return fmt.Errorf("statmount of the child: %w", err)
	}
	if gotParent != parentID || propagation&unix.MS_SHARED == 0 {
		return fmt.Errorf("statmount of the shared child = parent %d, propagation %#x; want parent %d and MS_SHARED", gotParent, propagation, parentID)
	}
	if _, propagation, err = statmount(parentID); err != nil || propagation&unix.MS_SHARED != 0 {
		return fmt.Errorf("statmount of the private parent = propagation %#x, %v; want no MS_SHARED", propagation, err)
	}
	// The root mount is a slave mount, which is not shared.
	// Then it is a shared mount that is also a slave mount.
	if err := checkMountNotShared("/"); err != nil {
		return fmt.Errorf("checkMountNotShared of a slave mount: %w", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SHARED, ""); err != nil {
		return fmt.Errorf("making the root shared: %w", err)
	}
	if err := checkMountNotShared("/"); err == nil || !strings.Contains(err.Error(), "is in a shared mount") {
		return fmt.Errorf("checkMountNotShared of a shared mount: %v, want an error for a shared mount", err)
	}
	fmt.Println("ok")
	return nil
}

// TestStatmount checks `statmount` on every kernel that has statmount(2), which
// is older than the mount beneath the root.
func TestStatmount(t *testing.T) {
	if !kernelHasStatmount() {
		t.Skip("this kernel has no statmount(2)")
	}
	if result, _ := mustRunChild(t, switchRootEnv, "statmount"); result != "ok" {
		t.Fatalf("child output: %q, want %q", result, "ok")
	}
}

// TestCheckMountBeneathRoot runs the checks that come before the mount
// beneath the root, on every kernel that has statmount(2).
func TestCheckMountBeneathRoot(t *testing.T) {
	if !kernelHasStatmount() {
		t.Skip("this kernel has no statmount(2)")
	}
	for _, tc := range []struct {
		mode string
		want string
	}{
		{mode: "default"},
		{mode: "shared-root", want: "the root mount is shared"},
		{mode: "shared-parent", want: "the parent of the root mount is shared"},
		{mode: "mount-on-root", want: "a mount is on the root directory"},
		{mode: "statmount-denied", want: "statmount of the root mount: function not implemented"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			result, _ := mustRunChild(t, switchRootEnv, "check,"+tc.mode)
			reason, ok := strings.CutPrefix(result, "reason:")
			if !ok {
				t.Fatalf("child output: %q, want a line with the prefix %q", result, "reason:")
			}
			reason = strings.TrimSpace(reason)
			// The parent of the root mount is not below the root directory.
			// A kernel that cannot mount beneath the root can refuse to
			// describe it to a user namespace.
			if !kernelMountsBeneath && strings.HasPrefix(reason, "statmount of the parent of the root mount: operation not permitted") {
				t.Skipf("this kernel cannot check: %s", reason)
			}
			if reason != tc.want {
				t.Errorf("checkMountBeneathRoot: reason %q, want %q", reason, tc.want)
			}
		})
	}
}

// oldKernelReason is the reason in the warning about performance on a kernel
// that cannot mount beneath the root.
const oldKernelReason = "is not Linux 7.1 or later"

// checkPerfWarning checks that `logs` have a warning that the new root is not
// beneath the old root because of `wantReason`.
// Empty means no warning.
func checkPerfWarning(logs, wantReason string) error {
	const prefix = "] PERF: Cannot mount the new root beneath the old root: "
	for _, line := range strings.Split(logs, "\n") {
		_, reason, ok := strings.Cut(line, prefix)
		if !ok || !strings.HasPrefix(line, "W") {
			continue
		}
		if wantReason == "" || !strings.Contains(reason, wantReason) || !strings.Contains(reason, "pivot_root(2)") {
			return fmt.Errorf("warning about performance with the reason %q, want the reason %q", reason, wantReason)
		}
		return nil
	}
	if wantReason != "" {
		return fmt.Errorf("no warning about performance, want one with the reason %q", wantReason)
	}
	return nil
}

func TestReleaseCanMountBeneathRoot(t *testing.T) {
	for _, tc := range []struct {
		release string
		want    bool
	}{
		{"7.1.6-amd64", true},
		{"7.1", true},
		{"7.1-rc3", true},
		{"7.10.2", true},
		{"8.0.0-rc1", true},
		{"7.0.9", false},
		{"6.18.55+", false},
	} {
		if got := releaseCanMountBeneathRoot(tc.release); got != tc.want {
			t.Errorf("releaseCanMountBeneathRoot(%q) = %t, want %t", tc.release, got, tc.want)
		}
	}
}
