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

// Package sandboxsetup provides helpers for setting up gVisor sandboxes.
package sandboxsetup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// rootTmpfsFlags are the `mount(2)` flags of the tmpfs of a new root.
const rootTmpfsFlags = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC

// rootTmpfsSource is the mount source of the tmpfs of a new root.
const rootTmpfsSource = "runsc-root"

// mountIDStatxFlags are the `statx(2)` flags to get a mount ID.
// No attribute sync on a remote filesystem, no automount, no symlink followed.
const mountIDStatxFlags = unix.AT_STATX_DONT_SYNC | unix.AT_NO_AUTOMOUNT | unix.AT_SYMLINK_NOFOLLOW

// RootTmpfs is the tmpfs in which the process builds its new root filesystem.
//
// Where the kernel permits, the empty tmpfs goes beneath the root before the
// build.
// The switch to it is then a `chroot(2)` and an unmount: its cost does not
// grow with the threads of the host, nor with the mounts of the container.
//
// Other designs:
//   - `pivot_root(2)` only.
//     Gets slower with the threads of the host, and other processes that
//     mount or fork wait for it.
//     The fallback, see `MountRootTmpfs`.
//   - Build at a path, then move the tree beneath the root.
//     The kernel refuses to move a mount beneath a mount that it is below.
//     The tree thus moves twice: into a holder mount that is beneath the
//     root, then beneath the root.
//     Each move gets slower with the mounts of the container.
//     The holder is a new empty tmpfs (one more filesystem per process), or
//     a second mount of the tmpfs (`OPEN_TREE_CLONE`).
//   - Build at a path, then mount a recursive copy of the tree beneath the
//     root.
//     The copy gets slower with the mounts of the container.
//   - A mount namespace that starts with no host mount, in place of a copy
//     of the mount namespace of `runsc`.
//     Nothing to unmount, and no cost per host mount.
//     See `EnterEmptyRoot`.
//     The kernel refuses to bind or copy a host mount from that namespace,
//     so a process that binds host directories must first make a detached
//     copy of each.
type RootTmpfs struct {
	// dirFD is the root directory of the tmpfs.
	dirFD int

	// oldRootID is the unique ID of the root mount that the tmpfs is beneath.
	// Zero when the tmpfs is at a path.
	oldRootID uint64
}

// MountRootTmpfs mounts the tmpfs for the new root filesystem and makes it the
// working directory.
// The caller builds the new root with relative paths, then calls `Switch`.
//
// On Linux 7.1 and later, the tmpfs goes beneath the current root where the
// mounts, the capabilities and the security policy permit.
// The working directory then has no path (`os.Getwd` fails), and `..` from it
// leaves the tmpfs.
// Otherwise the tmpfs goes at `dir`, and `Switch` uses `pivot_root(2)`, which
// gets slower with the number of threads on the host.
//
// `unbindable` makes the tmpfs an unbindable mount: a recursive bind of a
// directory above it does not copy it.
// After an error, the tmpfs may stay mounted and open, and may be the
// working directory.
//
// Preconditions:
//   - `dir` is an absolute path.
//   - procfs is at `/proc`.
//   - No mount at or below the current root is shared: the unmount of the old
//     root in `Switch` propagates to the peers of a shared mount, also to a
//     bind of it in the tmpfs.
func MountRootTmpfs(dir string, unbindable bool) (*RootTmpfs, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("cannot mount tmpfs at %q: not an absolute path", dir)
	}
	r := &RootTmpfs{}
	var whyNot string
	if r.dirFD, r.oldRootID, whyNot = mountTmpfsBeneathRoot(unbindable); whyNot == "" {
		log.Debugf("Mounted the new root beneath the old root")
	} else {
		log.Warningf("PERF: Cannot mount the new root beneath the old root: %s. The root switch uses pivot_root(2), which slows down sandbox startup on hosts with many threads.", whyNot)
		if err := specutils.SafeMount(rootTmpfsSource, dir, "tmpfs", rootTmpfsFlags, "", "/proc"); err != nil {
			return nil, fmt.Errorf("cannot mount tmpfs at %q: %w", dir, err)
		}
		var err error
		if r.dirFD, _, err = specutils.OpenMountTarget(dir, "/proc"); err != nil {
			return nil, fmt.Errorf("cannot open the new root: %w", err)
		}
		log.Debugf("Mounted the new root at %q", dir)
	}
	if err := unix.Fchdir(r.dirFD); err != nil {
		return nil, fmt.Errorf("cannot change working directory to the new root: %w", err)
	}
	if unbindable && r.oldRootID == 0 {
		if err := unix.Mount("", ".", "", unix.MS_UNBINDABLE, ""); err != nil {
			return nil, fmt.Errorf("cannot make the new root unbindable: %w", err)
		}
	}
	return r, nil
}

// Switch seals the tmpfs read-only, makes it the root filesystem, and
// unmounts the old root.
// The working directory is then the new root.
// Closes the FD of the tmpfs, also after an error.
//
// With the tmpfs beneath the old root, only the tasks that share the
// filesystem attributes of the caller change root.
// Other processes, and threads after `unshare(CLONE_FS)`, keep the old root
// mount, without the mounts below it that the unmount detaches.
// `pivot_root(2)` changes their root too.
//
// Preconditions: All threads of the process share their filesystem attributes.
func (r *RootTmpfs) Switch() error {
	defer func() {
		_ = unix.Close(r.dirFD)
		r.dirFD = -1
	}()
	// `chroot(2)` and `pivot_root(2)` below act on the working directory.
	if err := unix.Fchdir(r.dirFD); err != nil {
		return fmt.Errorf("cannot change working directory to the new root: %w", err)
	}
	// `g3doc/user_guide/FAQ.md` quotes this text.
	const sealErrorFormat = "error remounting chroot in read-only: %w"
	if r.oldRootID != 0 {
		// The FD is the tmpfs mount, not the old root stacked on it.
		attrSet, _ := msFlagsToMountAttr(rootTmpfsFlags | unix.MS_RDONLY)
		if err := unix.MountSetattr(r.dirFD, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: attrSet}); err != nil {
			return fmt.Errorf(sealErrorFormat, err)
		}
		if err := unix.Chroot("."); err != nil {
			return fmt.Errorf("cannot change root directory to the new root: %w", err)
		}
	} else {
		// Kernels on this path may lack `mount_setattr(2)`.
		if err := unix.Mount("", ".", "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|rootTmpfsFlags, ""); err != nil {
			return fmt.Errorf(sealErrorFormat, err)
		}
		// pivot_root(new_root, put_old) moves the root filesystem (old_root)
		// of the calling process to the directory put_old and makes new_root
		// the new root filesystem of the calling process.
		//
		// pivot_root(".", ".") makes a mount of the working directory the new
		// root filesystem, so it will be moved in "/" and then the old_root
		// will be moved to "/" too. The parent mount of the old_root will be
		// new_root, so after umounting the old_root, we will see only
		// the new_root in "/".
		if err := unix.PivotRoot(".", "."); err != nil {
			return fmt.Errorf("pivot_root failed, make sure that the root mount has a parent: %w", err)
		}
	}
	// The old root is stacked on the working directory.
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("error umounting the old root file system: %w", err)
	}
	if r.oldRootID == 0 {
		return nil
	}
	rootID, topID, err := rootMountIDs()
	if err != nil {
		return fmt.Errorf("cannot check the new root: %w", err)
	}
	// If `chroot(2)` entered the old root, the process still has it as its
	// root after the unmount.
	if rootID == r.oldRootID {
		return fmt.Errorf("cannot use the new root: the root directory is in the old root mount")
	}
	// If a mount came onto the old root after `checkMountBeneathRoot`, the
	// unmount detached that mount, not the old root.
	if topID != rootID {
		return fmt.Errorf("cannot unmount the old root: a mount is still on the new root")
	}
	return nil
}

// EnterEmptyRoot makes a new empty read-only tmpfs the root directory and the
// working directory.
// The tmpfs is in no mount namespace: no other mount is reachable from it, and
// the switch to it needs no unmount.
// Returns the FD of the tmpfs, for the caller to keep open: its close waits
// like an unmount.
// After an error, the tmpfs may stay open, and may already be the working
// directory or the root directory.
//
// Preconditions: All threads of the process share their filesystem attributes.
func EnterEmptyRoot() (rootFD int, err error) {
	rootFD, err = newDetachedTmpfs(rootTmpfsFlags | unix.MS_RDONLY)
	if err != nil {
		return -1, fmt.Errorf("cannot make the new root: %w", err)
	}
	if err := unix.Fchdir(rootFD); err != nil {
		return -1, fmt.Errorf("cannot change working directory to the new root: %w", err)
	}
	if err := unix.Chroot("."); err != nil {
		return -1, fmt.Errorf("cannot change root directory to the new root: %w", err)
	}
	// `/..` is the root directory, or the root of a mount stacked on it.
	var root, tmpfs unix.Stat_t
	if err := unix.Stat("/..", &root); err != nil {
		return -1, fmt.Errorf("cannot check the new root: stat of /..: %w", err)
	}
	if err := unix.Fstat(rootFD, &tmpfs); err != nil {
		return -1, fmt.Errorf("cannot check the new root: stat of the tmpfs: %w", err)
	}
	if root.Dev != tmpfs.Dev || root.Ino != tmpfs.Ino {
		return -1, fmt.Errorf("cannot use the new root: the root directory is not the new tmpfs")
	}
	return rootFD, nil
}

// newDetachedTmpfs returns the root directory of a new tmpfs that is in no
// mount namespace.
// `flags` are its `mount(2)` flags.
func newDetachedTmpfs(flags uint32) (dirFD int, err error) {
	fsFD, err := unix.Fsopen("tmpfs", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("fsopen: %w", err)
	}
	defer unix.Close(fsFD)
	if err := unix.FsconfigSetString(fsFD, "source", rootTmpfsSource); err != nil {
		return -1, fmt.Errorf("fsconfig of the source: %w", err)
	}
	if err := unix.FsconfigCreate(fsFD); err != nil {
		return -1, fmt.Errorf("fsconfig create: %w", err)
	}
	attrSet, _ := msFlagsToMountAttr(flags)
	if dirFD, err = unix.Fsmount(fsFD, unix.FSMOUNT_CLOEXEC, int(attrSet)); err != nil {
		return -1, fmt.Errorf("fsmount: %w", err)
	}
	return dirFD, nil
}

// rootMountIDs returns the unique ID of the mount of the root directory, and
// of the mount in which a lookup of `/..` ends.
// `/..` is the root directory, but the lookup enters a mount stacked on it.
func rootMountIDs() (rootID, topID uint64, err error) {
	var root, parentDir unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, "/", mountIDStatxFlags, unix.STATX_MNT_ID_UNIQUE, &root); err != nil {
		return 0, 0, fmt.Errorf("statx of the root directory: %w", err)
	}
	if err := unix.Statx(unix.AT_FDCWD, "/..", mountIDStatxFlags, unix.STATX_MNT_ID_UNIQUE, &parentDir); err != nil {
		return 0, 0, fmt.Errorf("statx of the parent of the root directory: %w", err)
	}
	if root.Mask&parentDir.Mask&unix.STATX_MNT_ID_UNIQUE == 0 {
		return 0, 0, fmt.Errorf("statx did not return a unique mount ID")
	}
	return root.Mnt_id, parentDir.Mnt_id, nil
}

// releaseCanMountBeneathRoot reports whether the kernel release `release`
// ("<major>.<minor>...") is Linux 7.1 or later.
// Earlier kernels refuse a mount beneath the root.
func releaseCanMountBeneathRoot(release string) bool {
	majorStr, rest, _ := strings.Cut(release, ".")
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	major, errMajor := strconv.Atoi(majorStr)
	minor, errMinor := strconv.Atoi(rest[:end])
	return errMajor == nil && errMinor == nil && (major > 7 || (major == 7 && minor >= 1))
}

// checkMountBeneathRoot returns the unique ID of the root mount.
// A non-empty `whyNot` says why a mount cannot go beneath the root.
func checkMountBeneathRoot() (rootID uint64, whyNot string) {
	rootID, topID, err := rootMountIDs()
	if err != nil {
		return 0, err.Error()
	}
	// A new mount would go beneath the mount on the root directory, not
	// beneath the root mount.
	if topID != rootID {
		return 0, "a mount is on the root directory"
	}
	parentID, propagation, err := statmount(rootID)
	if err != nil {
		return 0, fmt.Sprintf("statmount of the root mount: %v", err)
	}
	// The unmount of the mounts on a shared old root propagates to its peers.
	if propagation&unix.MS_SHARED != 0 {
		return 0, "the root mount is shared"
	}
	_, propagation, err = statmount(parentID)
	if err != nil {
		return 0, fmt.Sprintf("statmount of the parent of the root mount: %v", err)
	}
	// A mount beneath the root propagates to the peers of the parent of the
	// root mount.
	if propagation&unix.MS_SHARED != 0 {
		return 0, "the parent of the root mount is shared"
	}
	return rootID, ""
}

// checkMountNotShared fails if the mount that holds `path` is shared.
func checkMountNotShared(path string) error {
	var stat unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, mountIDStatxFlags, unix.STATX_MNT_ID_UNIQUE, &stat); err != nil {
		return fmt.Errorf("statx of %q: %w", path, err)
	}
	if stat.Mask&unix.STATX_MNT_ID_UNIQUE == 0 {
		return fmt.Errorf("statx of %q did not return a unique mount ID", path)
	}
	_, propagation, err := statmount(stat.Mnt_id)
	if err != nil {
		return fmt.Errorf("statmount of the mount of %q: %w", path, err)
	}
	if propagation&unix.MS_SHARED != 0 {
		return fmt.Errorf("%q is in a shared mount", path)
	}
	return nil
}

// mountTmpfsBeneathRoot mounts a new tmpfs beneath the current root.
// Returns the root directory of the tmpfs and the unique ID of the root mount
// above it.
// A non-empty `whyNot` says why not.
// No tmpfs exists then.
func mountTmpfsBeneathRoot(unbindable bool) (dirFD int, oldRootID uint64, whyNot string) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return -1, 0, fmt.Sprintf("uname: %v", err)
	}
	if release := unix.ByteSliceToString(uts.Release[:]); !releaseCanMountBeneathRoot(release) {
		return -1, 0, fmt.Sprintf("the kernel release %q is not Linux 7.1 or later", release)
	}
	// Checks for `CAP_SYS_CHROOT`: the `chroot(2)` in `Switch` must not fail,
	// because a mount beneath the root cannot be taken out again.
	if err := unix.Chroot("/"); err != nil {
		return -1, 0, fmt.Sprintf("chroot: %v", err)
	}
	// A security policy can permit `mount(2)` and refuse `move_mount(2)`.
	// We find that before the tmpfs exists, because the close of a tmpfs that
	// is not mounted waits like an unmount.
	// Where the policy permits a move, a move of a file fails with `EINVAL`
	// without a wait.
	if err := unix.MoveMount(unix.AT_FDCWD, "/proc/self/status", unix.AT_FDCWD, "/", linux.MOVE_MOUNT_BENEATH); err != unix.EINVAL {
		return -1, 0, fmt.Sprintf("move_mount of a file: got %v, expected EINVAL", err)
	}
	if oldRootID, whyNot = checkMountBeneathRoot(); whyNot != "" {
		return -1, 0, whyNot
	}
	dirFD, err := newDetachedTmpfs(rootTmpfsFlags)
	if err != nil {
		return -1, 0, err.Error()
	}
	if unbindable {
		// A recursive bind of the tmpfs would copy the old root stacked on it.
		if err := unix.MountSetattr(dirFD, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Propagation: unix.MS_UNBINDABLE}); err != nil {
			_ = unix.Close(dirFD)
			return -1, 0, fmt.Sprintf("mount_setattr: %v", err)
		}
	}
	if err := unix.MoveMount(dirFD, "", unix.AT_FDCWD, "/", unix.MOVE_MOUNT_F_EMPTY_PATH|linux.MOVE_MOUNT_BENEATH); err != nil {
		_ = unix.Close(dirFD)
		return -1, 0, fmt.Sprintf("move_mount beneath the root: %v", err)
	}
	return dirFD, oldRootID, ""
}

// CopyFile copies a file from src to dst.
func CopyFile(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = out.ReadFrom(in)
	return err
}

// ResolveSymlinks walks 'rel' having 'root' as the root directory. If there
// are symlinks, they are evaluated relative to 'root' to ensure the end
// result is the same as if the process was running inside the container.
func ResolveSymlinks(root, rel string) (string, error) {
	path, _, err := resolveSymlinks(root, rel)
	return path, err
}

// resolveSymlinks is like ResolveSymlinks. It also returns the Lstat result of
// the resolved path, or nil if the path does not exist or is root.
func resolveSymlinks(root, rel string) (string, os.FileInfo, error) {
	return resolveSymlinksImpl(root, root, rel, 255)
}

func resolveSymlinksImpl(root, base, rel string, followCount uint) (string, os.FileInfo, error) {
	if followCount == 0 {
		return "", nil, fmt.Errorf("too many symlinks to follow, path: %q", filepath.Join(base, rel))
	}

	var lastFI os.FileInfo
	rel = filepath.Clean(rel)
	for _, name := range strings.Split(rel, string(filepath.Separator)) {
		if name == "" {
			continue
		}
		// Note that Join() resolves things like ".." and returns a
		// clean path.
		path := filepath.Join(base, name)
		if !strings.HasPrefix(path, root) {
			// One cannot '..' their way out of root.
			base = root
			lastFI = nil
			continue
		}
		fi, err := os.Lstat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				return "", nil, err
			}
			// Not found means there is no symlink to check. Just
			// keep walking dirs.
			base = path
			lastFI = nil
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return "", nil, err
			}
			if filepath.IsAbs(link) {
				base = root
			}
			base, lastFI, err = resolveSymlinksImpl(root, base, link, followCount-1)
			if err != nil {
				return "", nil, err
			}
			continue
		}
		base = path
		lastFI = fi
	}
	return base, lastFI, nil
}

// AdjustMountOptions adds filesystem-specific gofer mount options. An option
// is only added if opts does not already contain it, so callers may set these
// options explicitly in the spec. This lets a checkpoint taken with a mount
// source on one filesystem type be restored with the source on another type
// and still pass restore spec validation.
func AdjustMountOptions(conf *config.Config, path string, opts []string) ([]string, error) {
	rv := make([]string, len(opts))
	copy(rv, opts)

	statfs := unix.Statfs_t{}
	if err := unix.Statfs(path, &statfs); err != nil {
		return nil, err
	}
	log.Debugf("Mount %q is on filesystem type %#x", path, statfs.Type)
	switch statfs.Type {
	case unix.OVERLAYFS_SUPER_MAGIC:
		rv = appendMountOption(rv, "overlayfs_stale_read")
	case unix.NFS_SUPER_MAGIC, unix.FUSE_SUPER_MAGIC:
		// The gofer client implements remote file handle sharing for
		// performance. However, remote filesystems like NFS and FUSE
		// rely on close(2) syscall for flushing file data to the
		// server. Such handle sharing prevents the application's
		// close(2) syscall from being propagated to the host. Hence
		// disable file handle sharing, so remote files are flushed
		// correctly.
		rv = appendMountOption(rv, "disable_file_handle_sharing")
	}
	return rv, nil
}

// appendMountOption returns opts with opt appended, unless opts already
// contains opt.
func appendMountOption(opts []string, opt string) []string {
	if slices.Contains(opts, opt) {
		return opts
	}
	return append(opts, opt)
}

// WaitForFD waits for the other end of a given FD to be closed.
// The FD is closed unconditionally after that.
// This should only be called for actual FDs (i.e. fd >= 0).
func WaitForFD(fd int, fdName string) error {
	log.Debugf("Waiting on %s %d...", fdName, fd)
	f := os.NewFile(uintptr(fd), fdName)
	defer f.Close()
	var b [1]byte
	if n, err := f.Read(b[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("failed to sync on %s: %v: %v", fdName, n, err)
	}
	log.Debugf("Synced on %s %d.", fdName, fd)
	return nil
}
