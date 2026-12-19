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

package container

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"syscall"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/specutils"
)

// OpenMountArgs represents a mount to be opened along with its flags.
type OpenMountArgs struct {
	Mount *specs.Mount
	Flags uint32
}

type openMountRequest struct {
	args   *OpenMountArgs
	result *OpenMountResult
	done   chan error
}

// goferToHostRPC is an rpc server that allows the gofer process to do RPC
// calls outside of its namespace container. It is used to configure sandbox
// mounts.
type goferToHostRPC struct {
	mu                sync.Mutex
	openMountRequests chan *openMountRequest
	gofer             *os.Process
}

// serve serves the RPCs of the gofer on `conn` until the gofer closes its
// end.
// Then it tells the open mount thread to leave the root of the gofer.
// Does not wait for that thread.
// `rpc` cannot serve again after this returns.
func (rpc *goferToHostRPC) serve(conn *unet.Socket) {
	s := urpc.NewServer()
	s.Register(rpc)
	s.Handle(conn)
	rpc.mu.Lock()
	defer rpc.mu.Unlock()
	if rpc.openMountRequests != nil {
		// No wait for the thread, which would delay container creation.
		close(rpc.openMountRequests)
	}
}

// OpenMountResult is a result of the rpcp.OpenMount call.
type OpenMountResult struct {
	urpc.FilePayload
}

func createIDMappedUserNS(uidMappings, gidMappings []specs.LinuxIDMapping) (int, error) {
	var sysUIDMaps []syscall.SysProcIDMap
	for _, m := range uidMappings {
		sysUIDMaps = append(sysUIDMaps, syscall.SysProcIDMap{
			ContainerID: int(m.ContainerID),
			HostID:      int(m.HostID),
			Size:        int(m.Size),
		})
	}

	var sysGIDMaps []syscall.SysProcIDMap
	for _, m := range gidMappings {
		sysGIDMaps = append(sysGIDMaps, syscall.SysProcIDMap{
			ContainerID: int(m.ContainerID),
			HostID:      int(m.HostID),
			Size:        int(m.Size),
		})
	}

	proc, err := os.StartProcess("/proc/self/exe", []string{"runsc[getUsernsFD]"}, &os.ProcAttr{
		Sys: &syscall.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER,
			UidMappings: sysUIDMaps,
			GidMappings: sysGIDMaps,
			Ptrace:      true,
			Pdeathsig:   syscall.SIGKILL,
		},
	})
	if err != nil {
		return -1, fmt.Errorf("failed to start helper process for userns unshare: %w", err)
	}

	defer func() {
		proc.Kill()
		proc.Wait()
	}()

	// Ensure the Go runtime is using pidfds, which are required for the
	// proc.Signal() call to correctly guarantee we opened the usernsfd
	// for the right process.
	//
	// Technically, we could fetch the handle from the pidfd directly
	// using the PIDFD_GET_USER_NAMESPACE ioctl, but this was only added
	// in kernel 6.11.
	pidfdUsed := false
	proc.WithHandle(func(pidfd uintptr) {
		pidfdUsed = true
	})
	if !pidfdUsed {
		return -1, fmt.Errorf("failed to refer to userns helper process as pidfds are not supported")
	}

	usernsFD, err := unix.Open(fmt.Sprintf("/proc/%d/ns/user", proc.Pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("failed to open user namespace descriptor for child PID %d: %w", proc.Pid, err)
	}

	if err := proc.Signal(syscall.Signal(0)); err != nil {
		unix.Close(usernsFD)
		return -1, fmt.Errorf("failed to verify userns helper process validity: %w", err)
	}

	return usernsFD, nil
}

func openIDMappedMount(req *OpenMountArgs) (*os.File, error) {
	usernsFD, err := createIDMappedUserNS(req.Mount.UIDMappings, req.Mount.GIDMappings)
	if err != nil {
		return nil, err
	}
	defer unix.Close(usernsFD)

	openTreeFlags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC)
	if req.Flags&unix.MS_REC != 0 {
		openTreeFlags |= unix.AT_RECURSIVE
	}

	fd, err := unix.OpenTree(unix.AT_FDCWD, req.Mount.Source, openTreeFlags)
	if err != nil {
		return nil, fmt.Errorf("open_tree(%q) failed: %w", req.Mount.Source, err)
	}

	setattrFlags := uint(unix.AT_EMPTY_PATH)
	if slices.Contains(req.Mount.Options, "ridmap") {
		setattrFlags |= unix.AT_RECURSIVE
	}

	attr := &unix.MountAttr{
		Attr_set:  unix.MOUNT_ATTR_IDMAP,
		Userns_fd: uint64(usernsFD),
	}

	if err := unix.MountSetattr(fd, "", setattrFlags, attr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("mount_setattr(%q) failed: %w", req.Mount.Source, err)
	}

	return os.NewFile(uintptr(fd), req.Mount.Source), nil
}

// openMountSource opens `source` with `O_PATH`.
// Unlike `os.OpenFile`, it does not try to set `O_NONBLOCK`, which consistently
// fails for `O_PATH` FDs.
func openMountSource(source string) (*os.File, error) {
	fd, _, err := specutils.RetryEintr(func() (uintptr, uintptr, error) {
		fd, err := unix.Open(source, unix.O_PATH|unix.O_CLOEXEC, 0)
		return uintptr(fd), 0, err
	})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: source, Err: err}
	}
	return os.NewFile(fd, source), nil
}

func (rpc *goferToHostRPC) handleRequest(req *openMountRequest) {
	defer close(req.done)

	var fd *os.File
	var err error

	if specutils.IsIDMappedMount(*req.args.Mount) {
		fd, err = openIDMappedMount(req.args)
	} else {
		fd, err = openMountSource(req.args.Mount.Source)
	}
	if err != nil {
		req.done <- err
		return
	}

	req.result.Files = []*os.File{fd}
}

// openMountThread serves open mount requests on the calling thread until
// `rpc.openMountRequests` is closed.
// It works in the mount namespace and root of the gofer, then goes back to
// the root that it started with, so that its root and working directory do
// not keep a mount of the gofer in use.
// It stays in the mount namespace of the gofer.
// If it cannot go back, it stays in the root of the gofer.
//
// Preconditions: The calling goroutine is locked to its thread.
func (rpc *goferToHostRPC) openMountThread() error {
	ownRootFD, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open mount thread: open root directory: %w", err)
	}
	defer unix.Close(ownRootFD)
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("open mount thread: unshare filesystem attributes: %w", err)
	}
	var setnsErr error
	if err := rpc.gofer.WithHandle(func(pidfd uintptr) {
		setnsErr = unix.Setns(int(pidfd), unix.CLONE_NEWNS)
	}); err != nil {
		return fmt.Errorf("open mount thread: gofer pidfd: %w", err)
	}
	if setnsErr != nil {
		return fmt.Errorf("open mount thread: join container mntns: %w", setnsErr)
	}
	for req := range rpc.openMountRequests {
		rpc.handleRequest(req)
	}
	if err := unix.Fchdir(ownRootFD); err != nil {
		return fmt.Errorf("open mount thread: leave container root: fchdir: %w", err)
	}
	if err := unix.Chroot("."); err != nil {
		return fmt.Errorf("open mount thread: leave container root: chroot: %w", err)
	}
	return nil
}

// OpenMount opens a specified mount and returns a file descriptor to it. It is
// used when the mount isn't accessible from the gofer user namespace.
func (rpc *goferToHostRPC) OpenMount(reqArg *OpenMountArgs, res *OpenMountResult) error {
	rpc.mu.Lock()
	defer rpc.mu.Unlock()

	if rpc.openMountRequests == nil {
		rpc.openMountRequests = make(chan *openMountRequest)
		go func() {
			// This goroutine holds the current threads forever. It
			// never exits, because child processes can set
			// PDEATHSIG. It can't serve other go-routines, because
			// it does unshare CLONE_FS.
			runtime.LockOSThread()
			if err := rpc.openMountThread(); err != nil {
				log.Warningf("Gofer-to-host RPC: %v", err)
				for req := range rpc.openMountRequests {
					req.done <- err
				}
			}
			select {}
		}()
	}
	req := openMountRequest{
		args:   reqArg,
		result: res,
		done:   make(chan error),
	}
	rpc.openMountRequests <- &req
	err := <-req.done
	return err
}
