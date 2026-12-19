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

package container

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/hostos"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/specutils"
)

// Environment variables for a re-executed test binary that stands for a
// gofer.
const (
	// goferChildDirEnv holds the path of an empty directory.
	// The child mounts a tmpfs there.
	goferChildDirEnv = "GOFER_TO_HOST_RPC_TEST_DIR"
	// goferChildParentMountNSEnv holds the mount namespace of the test.
	goferChildParentMountNSEnv = "GOFER_TO_HOST_RPC_TEST_PARENT_MNTNS"
	// goferChildFile is the name of a file in the mount of the child.
	goferChildFile = "in-gofer"
	// openMountModeEnv holds the mode of `TestOpenMount` in a child process.
	openMountModeEnv = "GOFER_TO_HOST_RPC_TEST_MODE"
	// openMountDone is what `TestOpenMount` prints at the end of a mode.
	openMountDone = "open mount mode done"
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(goferChildDirEnv); dir != "" {
		if err := goferChild(dir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// Joining a mount namespace requires root.
	// We re-execute in a user namespace where that is available, as the
	// container tests do.
	if err := specutils.MaybeRunAsRoot(); err != nil {
		fmt.Fprintf(os.Stderr, "Error running as root: %v", err)
		os.Exit(123)
	}
	os.Exit(m.Run())
}

// goferChild mounts a tmpfs with a file at `dir`, in the mount namespace of
// this process only.
// The file is a socket, because a mount source can be a file that cannot be
// opened for I/O.
// Prints a line when the mount is there, and returns when its standard input
// closes.
func goferChild(dir string) error {
	mountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return err
	}
	if parent := os.Getenv(goferChildParentMountNSEnv); parent == "" || mountNS == parent {
		return fmt.Errorf("refusing to change the mounts of %s: it is not known to be a new mount namespace", mountNS)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("making mounts slave: %w", err)
	}
	if err := unix.Mount("test", dir, "tmpfs", 0, ""); err != nil {
		return fmt.Errorf("mounting tmpfs at %q: %w", dir, err)
	}
	if err := unix.Mknod(filepath.Join(dir, goferChildFile), unix.S_IFSOCK|0600, 0); err != nil {
		return fmt.Errorf("making a socket file: %w", err)
	}
	// A gofer builds its new root beneath its root where the kernel can do
	// that.
	// A thread that joins the mount namespace of the gofer must still get the
	// old root, which has the mount at `dir`.
	newRoot := filepath.Join(dir, "new-root")
	if err := os.Mkdir(newRoot, 0755); err != nil {
		return err
	}
	if _, err := sandboxsetup.MountRootTmpfs(newRoot, true /* unbindable */); err != nil {
		return fmt.Errorf("mounting the new root: %w", err)
	}
	fmt.Println("ready")
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}

// TestOpenMount runs each mode of `testOpenMount` in a child process.
// The thread that opens mount sources keeps its mount namespace for the life of
// the process, and one mode installs a seccomp filter.
func TestOpenMount(t *testing.T) {
	if mode := os.Getenv(openMountModeEnv); mode != "" {
		testOpenMount(t, mode)
		fmt.Println(openMountDone)
		return
	}
	kernelVersion, err := hostos.KernelVersion()
	if err != nil {
		t.Fatalf("hostos.KernelVersion() failed: %v", err)
	}
	for _, mode := range []string{"default", "cannot-join"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command("/proc/self/exe", "-test.run=^TestOpenMount$")
			cmd.Env = append(os.Environ(), openMountModeEnv+"="+mode)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), openMountDone) {
				t.Fatalf("child: %v, want a run with %q\n%s", err, openMountDone, out)
			}
			// The gofer of the test has its new root beneath its old root
			// where the kernel can do it.
			if warning := "PERF: Cannot mount the new root beneath the old root"; kernelVersion.AtLeast(7, 1) && strings.Contains(string(out), warning) {
				t.Errorf("child log has the warning %q\n%s", warning, out)
			}
		})
	}
}

// testOpenMount checks that each open mount request opens the source in the
// mount namespace of the gofer, and that the thread that opens the sources
// leaves the root of the gofer when the gofer closes its connection.
// `mode` is one of:
//
//   - `"default"`.
//   - `"cannot-join"`: setns(2) fails.
//     Each request must fail, because the thread must not open the source in
//     the mount namespace that it is in.
func testOpenMount(t *testing.T, mode string) {
	mountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatalf("reading the mount namespace: %v", err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	gofer := exec.Command("/proc/self/exe")
	gofer.Env = append(os.Environ(), goferChildDirEnv+"="+dir, goferChildParentMountNSEnv+"="+mountNS)
	gofer.SysProcAttr = &unix.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	gofer.Stderr = os.Stderr
	goferIn, err := gofer.StdinPipe()
	if err != nil {
		t.Fatalf("gofer.StdinPipe() failed: %v", err)
	}
	goferOut, err := gofer.StdoutPipe()
	if err != nil {
		t.Fatalf("gofer.StdoutPipe() failed: %v", err)
	}
	if err := gofer.Start(); err != nil {
		t.Fatalf("starting the child: %v", err)
	}
	defer func() {
		_ = goferIn.Close()
		_ = gofer.Wait()
	}()
	if line, err := bufio.NewReader(goferOut).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("child output: %q (err: %v), want a line", line, err)
	}
	// The file is in the mount namespace of the child only.
	inGofer := filepath.Join(dir, goferChildFile)
	if _, err := os.Stat(inGofer); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("os.Stat(%q) in the mount namespace of the test: %v, want %v", inGofer, err, os.ErrNotExist)
	}

	rpc := &goferToHostRPC{goferPID: gofer.Process.Pid}
	// The Go runtime opens the FDs of its network poller when it first needs
	// them.
	// The pipes of the child already made it do so.
	baseFDs, wantInherited := openFDs(t)
	// stop closes the connection of the gofer, and checks that this ends the
	// service.
	// The thread that served the requests then leaves the root of the gofer
	// and closes its FD.
	stop := func() {
		t.Helper()
		server, client, err := unet.SocketPair(false)
		if err != nil {
			t.Fatalf("unet.SocketPair() failed: %v", err)
		}
		_ = client.Close()
		rpc.serve(server)
		if err := testutil.Poll(func() error {
			if got := threadsInGofer(t, inGofer); got != 0 {
				return fmt.Errorf("%d threads are in the root of the gofer, want 0", got)
			}
			if got, _ := openFDs(t); got != baseFDs {
				return fmt.Errorf("the process has %d open FDs, want %d", got, baseFDs)
			}
			return nil
		}, 10*time.Second); err != nil {
			t.Errorf("after the gofer closed its connection: %v", err)
		}
	}
	if mode == "cannot-join" {
		// A seccomp filter makes setns(2) fail with `EPERM`.
		if err := seccomp.SetFilter([]bpf.Instruction{
			bpf.Stmt(bpf.Ld|bpf.W|bpf.Abs, 0),
			bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, unix.SYS_SETNS, 0, 1),
			bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ERRNO.WithReturnCode(uint16(unix.EPERM)))),
			bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW)),
		}); err != nil {
			t.Fatalf("denying setns(2): %v", err)
		}
		for i := 0; i < 2; i++ {
			var res OpenMountResult
			err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Type: "bind", Source: inGofer}}, &res)
			if err == nil || !strings.Contains(err.Error(), "join container mntns: operation not permitted") || len(res.Files) != 0 {
				t.Errorf("request %d with a thread that cannot join: OpenMount() = %d files, %v; want no file and an error for the join", i, len(res.Files), err)
			}
		}
		stop()
		return
	}
	for i := 0; i < 2; i++ {
		var res OpenMountResult
		err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Type: "bind", Source: inGofer}}, &res)
		// The thread holds one FD, for its own root directory, and stays in
		// the root of the gofer between requests.
		if got := threadsInGofer(t, inGofer); got != 1 {
			t.Errorf("request %d: %d threads are in the root of the gofer, want 1", i, got)
		}
		open, inherited := openFDs(t)
		// A process that `runsc` starts must not get an FD of that thread.
		if !slices.Equal(inherited, wantInherited) {
			t.Errorf("request %d: the FDs %v are not close-on-exec, want %v", i, inherited, wantInherited)
		}
		if got := open - len(res.Files); got != baseFDs+1 {
			t.Errorf("request %d: the process has %d open FDs without the result, want %d", i, got, baseFDs+1)
		}
		if err != nil || len(res.Files) != 1 {
			t.Fatalf("request %d: OpenMount(%q) = %d files, %v; want one file", i, inGofer, len(res.Files), err)
		}
		_ = res.Files[0].Close()
	}
	stop()
}

// openFDs returns the number of open FDs of this process, and the FDs that
// are not close-on-exec.
func openFDs(t *testing.T) (int, []int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("listing the open FDs: %v", err)
	}
	var inherited []int
	for _, e := range entries {
		fd, _ := strconv.Atoi(e.Name())
		// `F_GETFD` fails for the FD of the listing, which is closed by now.
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			inherited = append(inherited, fd)
		}
	}
	return len(entries), inherited
}

// threadsInGofer returns the number of threads of this process that see
// `goferFile`, a file that is only in the mount namespace of the gofer, from
// their root directory or from their working directory.
func threadsInGofer(t *testing.T, goferFile string) int {
	t.Helper()
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatalf("listing threads: %v", err)
	}
	n := 0
	for _, task := range tasks {
		for _, link := range []string{"root", "cwd"} {
			// A thread that exited has no links.
			if _, err := os.Stat(filepath.Join("/proc/self/task", task.Name(), link, goferFile)); err == nil {
				n++
				break
			}
		}
	}
	return n
}
