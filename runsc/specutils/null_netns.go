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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/config"
)

// NullNetNSPath returns the path of the bind mount pinning the shared "null"
// network namespace.
func NullNetNSPath(conf *config.Config) string {
	return filepath.Join(conf.SharedRoot(), nullNetNSFilename)
}

// OpenNullNetNS opens the shared "null" network namespace for a new process to
// join.
// The error satisfies `os.IsNotExist` if no file is at the pin path.
func OpenNullNetNS(conf *config.Config) (*os.File, error) {
	path := NullNetNSPath(conf)
	fd, err := openNullNetNSPath(path, unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, fmt.Errorf("statfs %q: %w", path, err)
	}
	if st.Type != unix.NSFS_MAGIC {
		f.Close()
		return nil, fmt.Errorf("%q is not a namespace mount", path)
	}
	if nsType, err := unix.IoctlRetInt(int(f.Fd()), unix.NS_GET_NSTYPE); err != nil {
		f.Close()
		return nil, fmt.Errorf("getting namespace type of %q: %w", path, err)
	} else if nsType != unix.CLONE_NEWNET {
		f.Close()
		return nil, fmt.Errorf("%q is not a network namespace", path)
	}
	return f, nil
}

// openNullNetNSPath opens the null network namespace path `path`.
func openNullNetNSPath(path string, flags int, mode uint64) (int, error) {
	how := unix.OpenHow{
		// O_NONBLOCK because FIFOs at this path must not block.
		Flags:   uint64(flags | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC),
		Mode:    mode,
		Resolve: unix.RESOLVE_NO_MAGICLINKS,
	}
	for {
		fd, err := unix.Openat2(unix.AT_FDCWD, path, &how)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return -1, &os.PathError{Op: "openat2", Path: path, Err: err}
		}
		return fd, nil
	}
}

// StartInNewNullNetNS is `StartInNS` for a command that starts in a new empty
// network namespace.
// It pins that namespace by bind mount at the null network namespace path, so
// that future processes can join it.
// The user namespace of the caller owns the pinned network namespace, whatever
// user namespace `cmd` starts in.
// If the namespace cannot be created or pinned, `cmd` still starts in a new
// (and empty) network namespace.
// `nss` must have no network namespace.
//
// Pinning is not serialized across invocations, so concurrent invocations
// may stack bind mounts on top of each other.
// This is OK: all of them pin valid empty network namespaces, and future
// invocations join whichever one is mounted on top.
// (Expected to happen very infrequently in practice, as it requires multiple
// concurrent cold starts using the same shared root directory.)
func StartInNewNullNetNS(conf *config.Config, cmd *exec.Cmd, nss []specs.LinuxNamespace) error {
	if slices.ContainsFunc(nss, func(ns specs.LinuxNamespace) bool { return ns.Type == specs.NetworkNamespace }) {
		return fmt.Errorf("cannot start in a new null network namespace: `nss` has a network namespace")
	}
	warnNotPinned := func(err error) {
		log.Warningf("PERF: Unable to pin a null network namespace at %q (%v); future gofers and `--network=none` sandboxes will create new network namespaces. This slows down gVisor startup.", NullNetNSPath(conf), err)
	}
	return startOnLockedThread(func() ([]func() error, error) {
		restoreNS, err := moveNS(specs.NetworkNamespace, func() error { return unix.Unshare(unix.CLONE_NEWNET) })
		if err != nil {
			warnNotPinned(fmt.Errorf("creating a network namespace: %w", err))
			// `cmd` creates its own network namespace.
			nss = append(slices.Clip(nss), specs.LinuxNamespace{Type: specs.NetworkNamespace})
			return startInNS(cmd, nss, nil)
		}
		rstFuncs, err := startInNS(cmd, nss, nil)
		rstFuncs = append(rstFuncs, restoreNS)
		if err != nil {
			return rstFuncs, err
		}
		// The pin is mounted after `cmd` starts, so that `cmd` does not copy
		// it into a new mount namespace.
		if err := pinThreadNetNS(conf); err != nil {
			warnNotPinned(err)
		} else {
			log.Infof("Pinned null network namespace at %q", NullNetNSPath(conf))
		}
		return rstFuncs, nil
	})
}

// pinThreadNetNS bind-mounts the network namespace of the current thread at
// the null network namespace path.
//
// Preconditions: Must be called with the OS thread locked.
func pinThreadNetNS(conf *config.Config) error {
	path := NullNetNSPath(conf)
	fd, err := openNullNetNSPath(path, unix.O_RDONLY|unix.O_CREAT, 0444)
	if err != nil {
		return fmt.Errorf("creating mount point: %w", err)
	}
	defer unix.Close(fd)
	// Mount on the opened file.
	if err := unix.Mount(nsPath(specs.NetworkNamespace), fmt.Sprintf("/proc/self/fd/%d", fd), "", unix.MS_BIND, ""); err != nil {
		_ = os.Remove(path) // Best effort.
		return fmt.Errorf("bind-mounting the new network namespace: %w", err)
	}
	return nil
}
