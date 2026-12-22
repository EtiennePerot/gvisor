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

package boot

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/gofer"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/seccheck"
	pb "gvisor.dev/gvisor/pkg/sentry/seccheck/points/points_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/selfmaps"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/test/capabilitytest"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/filter"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	fsgofer "gvisor.dev/gvisor/runsc/gofer/fs"
	"gvisor.dev/gvisor/runsc/specutils"
)

func ipv4LoopbackPrefix(last byte) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, last}), 8)
}

// procSelfFD is passed as Args.ProcSelfFD to every loader created by tests.
var procSelfFD int

func init() {
	log.SetLevel(log.Debug)
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		panic(err)
	}
	fd, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	procSelfFD = fd
}

func testConfig() *config.Config {
	testFlags := flag.NewFlagSet("test", flag.ContinueOnError)
	config.RegisterFlags(testFlags)
	conf, err := config.NewFromFlags(testFlags)
	if err != nil {
		panic(err)
	}
	// Change test defaults.
	conf.RootDir = "unused_root_dir"
	conf.Network = config.NetworkNone
	conf.DisableSeccomp = true
	return conf
}

// testSpec returns a simple spec that can be used in tests.
func testSpec() *specs.Spec {
	return &specs.Spec{
		// The host filesystem root is the sandbox root.
		Root: &specs.Root{
			Path:     "/",
			Readonly: true,
		},
		Process: &specs.Process{
			Args: []string{"/bin/true"},
		},
	}
}

// startGofer starts a new gofer routine serving 'root' path. It returns the
// sandbox side of the connection, and a function that when called will stop the
// gofer.
func startGofer(root string, conf *config.Config) (int, func(), error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, nil, err
	}
	sandboxEnd, goferEnd := fds[0], fds[1]

	socket, err := unet.NewSocket(goferEnd)
	if err != nil {
		unix.Close(sandboxEnd)
		unix.Close(goferEnd)
		return 0, nil, fmt.Errorf("error creating server on FD %d: %v", goferEnd, err)
	}
	server := lisafs.NewServer()
	connImpl := fsgofer.NewConnectionImpl(&fsgofer.Config{
		HostUDS:            conf.GetHostUDS(),
		HostFifo:           conf.HostFifo,
		DonateMountPointFD: conf.DirectFS,
	})
	c, err := server.CreateConnection(socket, root, fsgofer.ConnectionOpts(true), connImpl)
	if err != nil {
		return 0, nil, err
	}
	server.StartConnection(c)
	// Closing the gofer socket will stop the gofer and exit goroutine above.
	cleanup := func() {
		// The gofer closes the socket itself once the sandbox releases its
		// end, which makes Close return EBADF.
		if err := socket.Close(); err != nil && err != unix.EBADF {
			log.Warningf("Error closing gofer socket: %v", err)
		}
		server.Wait()
		server.Destroy()
	}
	return sandboxEnd, cleanup, nil
}

// createLoader creates a Loader for spec. The root and each bind mount of
// spec get a gofer.
func createLoader(conf *config.Config, spec *specs.Spec) (*Loader, func(), error) {
	return createLoaderWithArgs(conf, spec, func(*Args) {})
}

// createLoaderWithArgs is `createLoader`, with `setArgs` applied to the
// arguments of the Loader.
func createLoaderWithArgs(conf *config.Config, spec *specs.Spec, setArgs func(*Args)) (*Loader, func(), error) {
	sock := fmt.Sprintf("\x00loader-test.%010d", rand.Int())
	fd, err := server.CreateSocket(sock)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create socket: %w", err)
	}
	var (
		goferFDs   []int
		mountConfs []specutils.GoferMountConf
		cu         cleanup.Cleanup
		errCu      cleanup.Cleanup
	)
	defer cu.Clean()
	defer errCu.Clean()
	errCu.Add(func() { unix.Close(fd) })
	goferRoots := []string{spec.Root.Path}
	for _, m := range spec.Mounts {
		if specutils.HasMountConfig(m) {
			goferRoots = append(goferRoots, m.Source)
		}
	}
	for _, goferRoot := range goferRoots {
		sandEnd, stopGofer, err := startGofer(goferRoot, conf)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to start gofer for %q: %w", goferRoot, err)
		}
		cu.Add(stopGofer)
		errCu.Add(func() { unix.Close(sandEnd) })
		goferFDs = append(goferFDs, sandEnd)
		mountConfs = append(mountConfs, specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay})
	}

	// Loader takes ownership of stdio.
	var stdio []int
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		fd := int(f.Fd())
		newFd, err := unix.Dup(fd)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to dup FD %d: %w", fd, err)
		}
		errCu.Add(func() { unix.Close(newFd) })
		stdio = append(stdio, newFd)
	}

	args := Args{
		ID:               "foo",
		Spec:             spec,
		Conf:             conf,
		ControllerFD:     fd,
		GoferFDs:         goferFDs,
		DevGoferFD:       -1,
		StdioFDs:         stdio,
		GoferMountConfs:  mountConfs,
		PodInitConfigFD:  -1,
		ExecFD:           -1,
		ProcSelfFD:       procSelfFD,
		RootfsUpperTarFD: -1,
		CPUDMALatencyFD:  -1,
	}
	setArgs(&args)
	errCu.Release()
	l, err := New(args)
	if err != nil {
		return nil, nil, fmt.Errorf("boot.New: %w", err)
	}
	return l, cu.Release(), nil
}

// TestRun runs a simple application in a sandbox and checks that it succeeds.
func TestRun(t *testing.T) {
	selfMaps, err := selfmaps.Open()
	if err != nil {
		t.Fatalf("selfmaps.Open() failed: %v", err)
	}
	l, cleanup, err := createLoaderWithArgs(testConfig(), testSpec(), func(args *Args) { args.SelfMaps = selfMaps })
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}

	defer l.Destroy()
	defer cleanup()

	// Start a goroutine to read the start chan result, otherwise Run will
	// block forever.
	var resultChanErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		resultChanErr = <-l.ctrl.manager.startResultChan
		wg.Done()
	}()

	// Run the container.
	if err := l.Run(); err != nil {
		t.Errorf("error running container: %v", err)
	}

	// We should have not gotten an error on the startResultChan.
	wg.Wait()
	if resultChanErr != nil {
		t.Errorf("error on startResultChan: %v", resultChanErr)
	}

	if _, err := selfMaps.Mappings(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("selfMaps.Mappings() after Run(): got %v, expected %v", err, os.ErrClosed)
	}

	// Wait for the application to exit.  It should succeed.
	if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
		t.Errorf("application exited with %s, want exit status 0", status)
	}
}

// TestStartSignal tests that the controller Start message will cause
// WaitForStartSignal to return.
func TestStartSignal(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	// We aren't going to wait on this application, so the control server
	// needs to be shut down manually.
	defer l.ctrl.srv.Stop(time.Hour)

	// Start a goroutine that calls WaitForStartSignal and writes to a
	// channel when it returns.
	waitFinished := make(chan struct{})
	go func() {
		l.WaitForStartSignal()
		// Pretend that Run() executed and returned no error.
		l.ctrl.manager.startResultChan <- nil
		waitFinished <- struct{}{}
	}()

	// Nothing has been written to the channel, so waitFinished should not
	// return.  Give it a little bit of time to make sure the goroutine has
	// started.
	select {
	case <-waitFinished:
		t.Errorf("WaitForStartSignal completed but it should not have")
	case <-time.After(50 * time.Millisecond):
		// OK.
	}

	// Trigger the control server StartRoot method.
	if err := l.ctrl.manager.StartRoot(&sentryapi.StartRootArgs{CID: "foo"}, nil); err != nil {
		t.Errorf("error calling StartRoot: %v", err)
	}

	// Now WaitForStartSignal should return (within a short amount of
	// time).
	select {
	case <-waitFinished:
		// OK.
	case <-time.After(50 * time.Millisecond):
		t.Errorf("WaitForStartSignal did not complete but it should have")
	}
}

// TestStartRootParksCPUDMALatencyFD checks that the Loader sends its
// `/dev/cpu_dma_latency` FD on the FD parking socket.
func TestStartRootParksCPUDMALatencyFD(t *testing.T) {
	// Using this pipe's write end as a stand-in for
	// `/dev/cpu_dma_latency`.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer r.Close()
	// The Loader takes ownership of the FD.
	latencyFD, err := unix.Dup(int(w.Fd()))
	w.Close()
	if err != nil {
		t.Fatalf("cannot dup pipe write end: %v", err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create socket pair: %v", err)
	}

	l, cleanup, err := createLoaderWithArgs(testConfig(), testSpec(), func(args *Args) {
		args.CPUDMALatencyFD = latencyFD
	})
	if err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	run := make(chan error, 1)
	go func() {
		l.WaitForStartSignal()
		run <- l.Run()
	}()
	args := sentryapi.StartRootArgs{CID: "foo"}
	args.Files = []*os.File{os.NewFile(uintptr(fds[0]), "socket")}
	if err := l.ctrl.manager.StartRoot(&args, nil); err != nil {
		t.Errorf("error calling StartRoot: %v", err)
	}
	if err := <-run; err != nil {
		t.Errorf("error running container: %v", err)
	}

	// The pipe's write end is now in the sidecar's end of the socket, and
	// nowhere else.
	expectOpen(t, r)
	unix.Close(fds[1])
	expectEOF(t, r)

	if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
		t.Errorf("application exited with %s, want exit status 0", status)
	}
}

// TestRestoreFailBeforeStart checks that a restore that fails before it starts
// restoring reports the failure.
func TestRestoreFailBeforeStart(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()
	if err := l.ctrl.manager.Restore(&sentryapi.RestoreOpts{}, nil); err == nil {
		t.Fatalf("restoring without files succeeded")
	}
	if err := l.waitRestore(); err == nil {
		t.Errorf("waiting for the failed restore succeeded")
	}
}

// watchStartupHeapReleases replaces l.freeOSMemory. It returns a channel that
// receives a value for each release.
func watchStartupHeapReleases(l *Loader) <-chan struct{} {
	released := make(chan struct{}, 10)
	l.freeOSMemory = func() { released <- struct{}{} }
	return released
}

// expectOneStartupHeapRelease checks that exactly one release happens.
func expectOneStartupHeapRelease(t *testing.T, released <-chan struct{}) {
	t.Helper()
	select {
	case <-released:
	case <-time.After(10 * time.Second):
		t.Fatalf("startup heap was not released")
	}
	select {
	case <-released:
		t.Errorf("startup heap was released more than once")
	case <-time.After(2 * startupHeapReleaseIdleDelay):
	}
}

// TestStartupHeapReleaseOnStart checks that the startup heap is released once
// after the root container starts.
func TestStartupHeapReleaseOnStart(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()
	released := watchStartupHeapReleases(l)

	go func() { <-l.ctrl.manager.startResultChan }()
	if err := l.Run(); err != nil {
		t.Fatalf("error running container: %v", err)
	}
	expectOneStartupHeapRelease(t, released)
	if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
		t.Errorf("application exited with %s, want exit status 0", status)
	}
}

// TestStartupHeapReleaseOnRestore checks that the startup heap is released
// once after a restore is complete.
func TestStartupHeapReleaseOnRestore(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()
	released := watchStartupHeapReleases(l)
	defer l.ctrl.srv.Stop(time.Hour)

	// Put the loader in the state that a restore leaves it in after the
	// restored kernel starts (see containerManager.Restore and Loader.run).
	l.mu.Lock()
	l.state = restoringStarted
	l.mu.Unlock()
	l.ctrl.manager.onRestoreDone(sentryapi.Savings{})
	// A second trigger while the release is pending doesn't add a release.
	l.releaseStartupHeapWhenIdle()
	expectOneStartupHeapRelease(t, released)
}

// Test that network=host with raw sockets enabled requires CAP_NET_RAW on the
// host.
func TestHostnetWithRawSockets(t *testing.T) {
	capabilitytest.DropEffective(t, unix.CAP_NET_RAW)

	// Configure host network with raw sockets.
	conf := testConfig()
	conf.Network = config.NetworkHost
	conf.EnableRaw = true

	// Creating loader should fail.
	l, err := New(Args{
		ID:               "should-fail",
		Spec:             testSpec(),
		Conf:             conf,
		DevGoferFD:       -1,
		PodInitConfigFD:  -1,
		ExecFD:           -1,
		RootfsUpperTarFD: -1,
		CPUDMALatencyFD:  -1,
	})
	if err == nil {
		l.Destroy()
		t.Fatalf("expected loader.New() to fail but it did not")
	}
	// Error message must be about CAP_NET_RAW.
	if !strings.Contains(err.Error(), "CAP_NET_RAW") {
		t.Errorf("expected error to contain CAP_NET_RAW but got %q", err)
	}
}

type CreateMountTestcase struct {
	name string
	// Spec that will be used to create the mount manager.  Note
	// that we can't mount procfs without a kernel, so each spec
	// MUST contain something other than procfs mounted at /proc.
	spec specs.Spec
	// Paths that are expected to exist in the resulting fs.
	expectedPaths []string
	// Permission bits that paths are expected to have in the resulting fs.
	expectedModes map[string]linux.FileMode
}

func createMountTestcases() []*CreateMountTestcase {
	testCases := []*CreateMountTestcase{
		{
			// Only proc.
			name: "only proc mount",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
				},
			},
			// /proc, /dev, and /sys should always be mounted.
			expectedPaths: []string{"/proc", "/dev", "/sys"},
		},
		{
			// Mount at a deep path, with many components that do
			// not exist in the root.
			name: "deep mount path",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/some/very/very/deep/path",
						Type:        "tmpfs",
					},
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
				},
			},
			// /some/deep/path should be mounted, along with /proc, /dev, and /sys.
			expectedPaths: []string{"/some/very/very/deep/path", "/proc", "/dev", "/sys"},
		},
		{
			// Mounts are nested inside each other.
			name: "nested mounts",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/qux",
						Type:        "tmpfs",
					},
					{
						// File mounts with the same prefix.
						Destination: "/foo/qux-quz",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/bar",
						Type:        "tmpfs",
					},
					{
						Destination: "/foo/bar/baz",
						Type:        "tmpfs",
					},
					{
						// A deep path that is in foo but not the other mounts.
						Destination: "/foo/some/very/very/deep/path",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/foo", "/foo/bar", "/foo/bar/baz", "/foo/qux",
				"/foo/qux-quz", "/foo/some/very/very/deep/path", "/proc", "/dev", "/sys"},
		},
		{
			name: "mount inside /dev",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev",
						Type:        "tmpfs",
					},
					{
						// Mount with the same prefix.
						Destination: "/dev/fd-foo",
						Type:        "tmpfs",
					},
					{
						// Unsupported fs type.
						Destination: "/dev/mqueue",
						Type:        "mqueue",
					},
					{
						Destination: "/dev/foo",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev/bar",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/proc", "/dev", "/dev/fd-foo", "/dev/foo", "/dev/bar", "/sys"},
		},
		{
			name: "mounts inside mandatory mounts",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/sys/bar",
						Type:        "tmpfs",
					},
					{
						Destination: "/tmp/baz",
						Type:        "tmpfs",
					},
					{
						Destination: "/dev/goo",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/proc", "/sys", "/sys/bar", "/tmp", "/tmp/baz", "/dev/goo"},
		},
		{
			name: "same destination with trailing slash",
			spec: specs.Spec{
				Root: &specs.Root{
					Path:     os.TempDir(),
					Readonly: true,
				},
				Mounts: []specs.Mount{
					{
						Destination: "/proc",
						Type:        "tmpfs",
					},
					{
						Destination: "/vol",
						Type:        "tmpfs",
					},
					{
						Destination: "/vol/cache/",
						Type:        "tmpfs",
					},
					{
						Destination: "/vol/cache",
						Type:        "tmpfs",
					},
				},
			},
			expectedPaths: []string{"/proc", "/vol", "/vol/cache"},
		},
	}

	// Of many mounts at one destination, the last one in the spec is visible.
	// Use many, so that a sort that is not stable can reorder them.
	sameDest := []specs.Mount{{Destination: "/proc", Type: "tmpfs"}}
	for range 20 {
		sameDest = append(sameDest, specs.Mount{Destination: "/vol", Type: "tmpfs"})
	}
	sameDest = append(sameDest, specs.Mount{Destination: "/vol", Type: "tmpfs", Options: []string{"mode=0700"}})
	testCases = append(testCases, &CreateMountTestcase{
		name: "last of many mounts at one destination",
		spec: specs.Spec{
			Root:   &specs.Root{Path: os.TempDir(), Readonly: true},
			Mounts: sameDest,
		},
		expectedModes: map[string]linux.FileMode{"/vol": 0700},
	})

	return testCases
}

// Test that MountNamespace can be created with various specs.
func TestCreateMountNamespace(t *testing.T) {
	for _, tc := range createMountTestcases() {
		t.Run(tc.name, func(t *testing.T) {
			spec := testSpec()
			spec.Mounts = tc.spec.Mounts
			spec.Root = tc.spec.Root

			t.Logf("Using root: %q", spec.Root.Path)
			l, loaderCleanup, err := createLoader(testConfig(), spec)
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			defer l.Destroy()
			defer loaderCleanup()

			l.mu.Lock()
			defer l.mu.Unlock()
			mntr := l.newContainerMounter(&l.root)
			ctx := l.k.SupervisorContext()
			creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
			mns, err := mntr.mountAll(ctx, creds, l.root.spec, l.root.conf, &l.root.procArgs)
			if err != nil {
				t.Fatalf("mountAll: %v", err)
			}
			defer mns.DecRef(ctx)

			root := mns.Root(ctx)
			defer root.DecRef(ctx)
			for _, p := range tc.expectedPaths {
				target := &vfs.PathOperation{
					Root:  root,
					Start: root,
					Path:  fspath.Parse(p),
				}

				if d, err := l.k.VFS().GetDentryAt(ctx, l.root.procArgs.Credentials, target, &vfs.GetDentryOptions{}); err != nil {
					t.Errorf("expected path %v to exist with spec %v, but got error %v", p, tc.spec, err)
				} else {
					d.DecRef(ctx)
				}
			}
			for p, want := range tc.expectedModes {
				stat, err := l.k.VFS().StatAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}, &vfs.StatOptions{Mask: linux.STATX_MODE})
				if err != nil {
					t.Errorf("stat %v: %v", p, err)
				} else if got := linux.FileMode(stat.Mode) & linux.PermissionsMask; got != want {
					t.Errorf("mode of %v = %#o, want %#o", p, got, want)
				}
			}
		})
	}
}

type createMountPointTestCase struct {
	name string
	path string
	mode linux.FileMode
	fail bool
}

func TestCreateMountPoint(t *testing.T) {
	createMountPointTestCases := []createMountPointTestCase{
		{
			name: "File",
			path: "/test/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "Directory",
			path: "/test/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "FileWithIntDirs",
			path: "/test/a/b/c/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "DirectoryWithIntDirs",
			path: "/test/d/e/f/g/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "ExistingFile",
			path: "/test/test-file",
			mode: linux.ModeRegular,
		},
		{
			name: "ExistingDirectory",
			path: "/test/test-dir",
			mode: linux.ModeDirectory,
		},
		{
			name: "DirVSFile",
			path: "/test/test-file",
			mode: linux.ModeDirectory,
			fail: true,
		},
		{
			name: "FileVSDir",
			path: "/test/test-dir",
			mode: linux.ModeRegular,
			fail: true,
		},
	}

	spec := testSpec()
	spec.Root = &specs.Root{
		Path: os.TempDir(),
	}
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Destination: "/test",
		Type:        "tmpfs",
	})

	t.Logf("Using root: %q", spec.Root.Path)
	l, loaderCleanup, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	defer l.Destroy()
	defer loaderCleanup()

	l.mu.Lock()
	defer l.mu.Unlock()
	mntr := l.newContainerMounter(&l.root)
	ctx := l.k.SupervisorContext()
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	mns, err := mntr.mountAll(ctx, creds, l.root.spec, l.root.conf, &l.root.procArgs)
	if err != nil {
		t.Fatalf("mountAll: %v", err)
	}

	root := mns.Root(ctx)
	defer root.DecRef(ctx)

	for _, tc := range createMountPointTestCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := mntr.makeMountPoint(ctx, creds, mns, tc.path, tc.mode); err != nil {
				if tc.fail {
					return
				}
				t.Fatalf("makeMountPoint failed: %v", err)
			} else {
				if tc.fail {
					t.Fatalf("makeMountPoint doesn't fail")
				}
			}
			target := &vfs.PathOperation{
				Root:  root,
				Start: root,
				Path:  fspath.Parse(tc.path),
			}

			if mode, err := mntr.getPathMode(ctx, creds, target); err != nil {
				t.Errorf("expected path %v, but got error %v", tc.path, err)
			} else {
				if mode.IsDir() != tc.mode.IsDir() {
					t.Errorf("path mode %v doesn't match the mount mode %v", mode, tc.mode)
				}
			}
		})
	}
}

func TestMain(m *testing.M) {
	cpuid.Initialize()
	os.Exit(m.Run())
}

func TestNetworkConfig(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	// We aren't going to wait on this application, so the control server
	// needs to be shut down manually.
	defer l.ctrl.srv.Stop(time.Hour)

	go func() {
		l.WaitForStartSignal()
		l.ctrl.manager.startResultChan <- nil
	}()

	args := &sentryapi.CreateLinksAndRoutesArgs{
		LoopbackLinks: []sentryapi.LoopbackLink{
			{
				Name: "lo",
				Addresses: []netip.Prefix{
					ipv4LoopbackPrefix(1),
				},
				Routes: []sentryapi.Route{
					{
						Destination: ipv4LoopbackPrefix(0),
					},
				},
			},
		},
	}
	if err := l.ctrl.manager.SetNetworkArgs(args, nil); err != nil {
		t.Errorf("error calling SetNetworkConfig: %v", err)
	}
	var networkArgs sentryapi.CreateLinksAndRoutesArgs
	if err := l.ctrl.manager.GetNetworkConfig(nil, &networkArgs); err != nil {
		t.Errorf("error calling NetworkConfig: %v", err)
	}
	if diff := cmp.Diff(args.LoopbackLinks, networkArgs.LoopbackLinks, cmpopts.EquateComparable(netip.Prefix{}, netip.Addr{})); diff != "" {
		t.Errorf("Network config content mismatch (-want +got):\n%s", diff)
	}
}

func TestSignalUnkillablePolicyMapping(t *testing.T) {
	for _, tc := range []struct {
		confPolicy   config.SignalUnkillablePolicy
		kernelPolicy kernel.SignalUnkillablePolicy
	}{
		{config.SignalUnkillableNone, kernel.SignalUnkillableNone},
		{config.SignalUnkillableLinux, kernel.SignalUnkillableLinux},
		{config.SignalUnkillablePolicy(-1), kernel.SignalUnkillableNone},
	} {
		if got := signalUnkillablePolicy(tc.confPolicy); got != tc.kernelPolicy {
			t.Errorf("signalUnkillablePolicy(%v) = %v, want %v", tc.confPolicy, got, tc.kernelPolicy)
		}
	}
}

func TestRunRecordsHostFS(t *testing.T) {
	for _, tc := range []struct {
		name     string
		directFS bool
		want     filter.HostFSAccess
	}{
		{name: "no directfs", directFS: false, want: filter.HostFSNone},
		{name: "directfs", directFS: true, want: filter.HostFSReadWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testConfig()
			conf.DirectFS = tc.directFS
			l, loaderCleanup, err := createLoader(conf, testSpec())
			if err != nil {
				t.Fatalf("error creating loader: %v", err)
			}
			defer l.Destroy()
			defer loaderCleanup()

			var resultChanErr error
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				resultChanErr = <-l.ctrl.manager.startResultChan
				wg.Done()
			}()
			if err := l.Run(); err != nil {
				t.Fatalf("error running container: %v", err)
			}
			wg.Wait()
			if resultChanErr != nil {
				t.Fatalf("error on startResultChan: %v", resultChanErr)
			}
			l.mu.Lock()
			got := l.hostFS
			l.mu.Unlock()
			if got != tc.want {
				t.Errorf("l.hostFS = %v, want %v", got, tc.want)
			}
			if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
				t.Errorf("application exited with %s, want exit status 0", status)
			}
		})
	}
}

func TestPrepareSeccompFilters(t *testing.T) {
	t.Cleanup(func() {
		gofer.SetProcSelfFD(procSelfFD)
	})
	dupProcSelfFD := func(t *testing.T) int {
		t.Helper()
		dupFD, err := unix.FcntlInt(uintptr(procSelfFD), unix.F_DUPFD_CLOEXEC, 3)
		if err != nil {
			t.Fatalf("F_DUPFD_CLOEXEC(procSelfFD) failed: %v", err)
		}
		return dupFD
	}

	t.Run("HostFSNone closes procSelfFD after callback", func(t *testing.T) {
		dupFD := dupProcSelfFD(t)
		gofer.SetProcSelfFD(dupFD)
		conf := testConfig()
		conf.DisableSeccomp = false
		called := false
		l := &Loader{
			root:       containerInfo{conf: conf},
			procSelfFD: dupFD,
			PreSeccompCallback: func() {
				called = true
				if _, err := unix.FcntlInt(uintptr(dupFD), unix.F_GETFD, 0); err != nil {
					t.Errorf("procSelfFD is not open in PreSeccompCallback: %v", err)
				}
			},
		}
		if err := l.prepareSeccompFilters(filter.HostFSNone); err != nil {
			t.Fatalf("prepareSeccompFilters() failed: %v", err)
		}
		if !called {
			t.Errorf("PreSeccompCallback was not called")
		}
		if l.procSelfFD != -1 {
			t.Errorf("l.procSelfFD = %d, want -1", l.procSelfFD)
		}
		if _, err := unix.FcntlInt(uintptr(dupFD), unix.F_GETFD, 0); err != unix.EBADF {
			t.Errorf("dupFD still open after prepareSeccompFilters: fcntl err = %v, want EBADF", err)
		}
	})

	t.Run("close error", func(t *testing.T) {
		conf := testConfig()
		conf.DisableSeccomp = false
		l := &Loader{
			root:       containerInfo{conf: conf},
			procSelfFD: math.MaxInt32,
		}
		if err := l.installSeccompFilters(filter.HostFSNone); err == nil || !strings.Contains(err.Error(), "closing procSelfFD") {
			t.Errorf("installSeccompFilters() = %v, want closing procSelfFD error", err)
		}
	})

	t.Run("DisableSeccomp leaves procSelfFD open", func(t *testing.T) {
		dupFD := dupProcSelfFD(t)
		defer unix.Close(dupFD)
		conf := testConfig()
		conf.DisableSeccomp = true
		called := false
		l := &Loader{
			root:               containerInfo{conf: conf},
			procSelfFD:         dupFD,
			PreSeccompCallback: func() { called = true },
		}
		if err := l.installSeccompFilters(filter.HostFSNone); err != nil {
			t.Fatalf("installSeccompFilters() failed: %v", err)
		}
		if !called || l.procSelfFD != dupFD {
			t.Errorf("callback called = %t, l.procSelfFD = %d, want true, %d", called, l.procSelfFD, dupFD)
		}
		if _, err := unix.FcntlInt(uintptr(dupFD), unix.F_GETFD, 0); err != nil {
			t.Errorf("dupFD closed unexpectedly: %v", err)
		}
	})

	t.Run("selfMaps is closed before callback", func(t *testing.T) {
		selfMaps, err := selfmaps.Open()
		if err != nil {
			t.Fatalf("selfmaps.Open() failed: %v", err)
		}
		conf := testConfig()
		conf.DisableSeccomp = true
		var callbackErr error
		l := &Loader{
			root:               containerInfo{conf: conf},
			procSelfFD:         -1,
			selfMaps:           selfMaps,
			PreSeccompCallback: func() { _, callbackErr = selfMaps.Mappings() },
		}
		if err := l.prepareSeccompFilters(filter.HostFSNone); err != nil {
			t.Fatalf("prepareSeccompFilters() failed: %v", err)
		}
		if !errors.Is(callbackErr, os.ErrClosed) {
			t.Errorf("selfMaps.Mappings() in PreSeccompCallback: got %v, expected %v", callbackErr, os.ErrClosed)
		}
	})

	t.Run("HostFS above none keeps procSelfFD open", func(t *testing.T) {
		for _, level := range []filter.HostFSAccess{filter.HostFSReadOnly, filter.HostFSReadWriteExistingFiles, filter.HostFSReadWrite} {
			dupFD := dupProcSelfFD(t)
			defer unix.Close(dupFD)
			conf := testConfig()
			conf.DisableSeccomp = false
			called := false
			l := &Loader{
				root:               containerInfo{conf: conf},
				procSelfFD:         dupFD,
				PreSeccompCallback: func() { called = true },
			}
			if err := l.prepareSeccompFilters(level); err != nil {
				t.Fatalf("prepareSeccompFilters(%v) failed: %v", level, err)
			}
			if !called {
				t.Errorf("level %v: PreSeccompCallback was not called", level)
			}
			if l.procSelfFD != dupFD {
				t.Errorf("level %v: l.procSelfFD = %d, want %d", level, l.procSelfFD, dupFD)
			}
			if _, err := unix.FcntlInt(uintptr(dupFD), unix.F_GETFD, 0); err != nil {
				t.Errorf("level %v: procSelfFD closed: %v", level, err)
			}
		}
	})

	t.Run("HostFSNone with procSelfFD -1 succeeds", func(t *testing.T) {
		conf := testConfig()
		conf.DisableSeccomp = false
		called := false
		l := &Loader{
			root:               containerInfo{conf: conf},
			procSelfFD:         -1,
			PreSeccompCallback: func() { called = true },
		}
		if err := l.prepareSeccompFilters(filter.HostFSNone); err != nil {
			t.Fatalf("prepareSeccompFilters() failed: %v", err)
		}
		if !called {
			t.Errorf("PreSeccompCallback was not called")
		}
	})

	t.Run("HostFS above none requires procSelfFD", func(t *testing.T) {
		conf := testConfig()
		conf.DisableSeccomp = false
		called := false
		l := &Loader{
			root:               containerInfo{conf: conf},
			procSelfFD:         -1,
			PreSeccompCallback: func() { called = true },
		}
		if err := l.prepareSeccompFilters(filter.HostFSReadOnly); err == nil || !strings.Contains(err.Error(), "requires procSelfFD") {
			t.Errorf("prepareSeccompFilters() = %v, want requires procSelfFD error", err)
		}
		if called {
			t.Errorf("PreSeccompCallback was called despite missing procSelfFD")
		}
	})

	t.Run("procSelfFD zero rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			disableSeccomp bool
			hostFS         filter.HostFSAccess
		}{
			{"HostFSNone", false, filter.HostFSNone},
			{"HostFSReadOnly", false, filter.HostFSReadOnly},
			{"DisableSeccomp", true, filter.HostFSNone},
		} {
			t.Run(tc.name, func(t *testing.T) {
				conf := testConfig()
				conf.DisableSeccomp = tc.disableSeccomp
				called := false
				l := &Loader{
					root:               containerInfo{conf: conf},
					procSelfFD:         0,
					PreSeccompCallback: func() { called = true },
				}
				if err := l.prepareSeccompFilters(tc.hostFS); err == nil || !strings.Contains(err.Error(), "invalid procSelfFD: 0") {
					t.Errorf("prepareSeccompFilters(%v) = %v, want invalid procSelfFD: 0 error", tc.hostFS, err)
				}
				if called {
					t.Errorf("PreSeccompCallback was called despite procSelfFD == 0")
				}
			})
		}
	})

	t.Run("invalid HostFS level rejected", func(t *testing.T) {
		conf := testConfig()
		conf.DisableSeccomp = false
		for _, invalid := range []filter.HostFSAccess{-1, filter.HostFSReadWrite + 1} {
			l := &Loader{
				root:       containerInfo{conf: conf},
				procSelfFD: procSelfFD,
			}
			if err := l.prepareSeccompFilters(invalid); err == nil || !strings.Contains(err.Error(), "invalid host filesystem access level") {
				t.Errorf("prepareSeccompFilters(%v) = %v, want invalid level error", invalid, err)
			}
		}
	})
}

// Gofer mount configurations: lisafs mounts of a directory and of a file, with
// and without an overlay, and mounts that do not use lisafs.
var (
	overlayDirConf   = specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay}
	overlayFileConf  = specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.MemoryOverlay, NonDir: true}
	dirConf          = specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	noDirectFSConf   = specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, SuppressDirectFS: true}
	fileConf         = specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay, NonDir: true}
	tmpfsConf        = specutils.GoferMountConf{Lower: specutils.NoneLower, Upper: specutils.MemoryOverlay}
	erofsConf        = specutils.GoferMountConf{Lower: specutils.Erofs, Upper: specutils.NoOverlay}
	overlayErofsConf = specutils.GoferMountConf{Lower: specutils.Erofs, Upper: specutils.MemoryOverlay}
)

func TestContainerHostFSAccess(t *testing.T) {
	for _, tc := range []struct {
		name        string
		noDirectFS  bool
		hasDevGofer bool
		annotations map[string]string
		mounts      []specs.Mount
		mountConfs  []specutils.GoferMountConf
		want        filter.HostFSAccess
		wantErr     string
	}{
		{
			name:       "no directfs",
			noDirectFS: true,
			mountConfs: []specutils.GoferMountConf{dirConf},
			want:       filter.HostFSNone,
		},
		{
			name:        "dev gofer",
			hasDevGofer: true,
			mountConfs:  []specutils.GoferMountConf{erofsConf},
			want:        filter.HostFSReadWrite,
		},
		{
			name:       "root without overlay",
			mountConfs: []specutils.GoferMountConf{dirConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:       "root with overlay",
			mountConfs: []specutils.GoferMountConf{overlayDirConf},
			want:       filter.HostFSReadOnly,
		},
		{
			name:       "root with NonDir",
			mountConfs: []specutils.GoferMountConf{fileConf},
			wantErr:    "is for a non-directory",
		},
		{
			name:       "root with directfs suppressed",
			mountConfs: []specutils.GoferMountConf{noDirectFSConf},
			want:       filter.HostFSNone,
		},
		{
			name: "mounts that do not use lisafs",
			mounts: []specs.Mount{
				{Destination: "/img", Type: "erofs", Source: "/img"},
				{Destination: "/overlaid-img", Type: "erofs", Source: "/overlaid-img"},
				{Destination: "/tmpfs-img", Type: "erofs", Source: "/tmpfs-img"},
				{Destination: "/data", Type: "bind", Source: "/data"},
			},
			mountConfs: []specutils.GoferMountConf{erofsConf, erofsConf, overlayErofsConf, tmpfsConf, tmpfsConf},
			want:       filter.HostFSNone,
		},
		{
			name: "overlaid bind mount",
			mounts: []specs.Mount{
				{Destination: "/data", Type: "bind", Source: "/data"},
			},
			mountConfs: []specutils.GoferMountConf{erofsConf, overlayDirConf},
			want:       filter.HostFSReadOnly,
		},
		{
			name: "file bind mount",
			mounts: []specs.Mount{
				{Destination: "/data", Type: "bind", Source: "/data"},
				{Destination: "/file", Type: "bind", Source: "/file"},
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, overlayDirConf, fileConf},
			want:       filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "read-only file bind mount before an overlaid bind mount",
			mounts: []specs.Mount{
				{Destination: "/file", Type: "bind", Source: "/file", Options: []string{"ro"}},
				{Destination: "/data", Type: "bind", Source: "/data"},
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, fileConf, overlayDirConf},
			want:       filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "read-only directory bind mount",
			mounts: []specs.Mount{
				{Destination: "/data", Type: "bind", Source: "/data", Options: []string{"ro"}},
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, dirConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name: "directory bind mount",
			mounts: []specs.Mount{
				{Destination: "/file", Type: "bind", Source: "/file"},
				{Destination: "/data", Type: "none", Source: "/data", Options: []string{"rbind"}},
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, fileConf, dirConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name: "shared mount without overlay",
			annotations: map[string]string{
				sentryapi.MountPrefix + "m1.source": "/data",
				sentryapi.MountPrefix + "m1.type":   "tmpfs",
				sentryapi.MountPrefix + "m1.share":  "pod",
			},
			mounts: []specs.Mount{
				{Destination: "/data", Type: "bind", Source: "/data"},
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, overlayFileConf},
			want:       filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "bind mount with directfs suppressed",
			mounts: []specs.Mount{
				{Destination: "/proc", Type: "tmpfs"},
				{Destination: "/empty", Type: "bind", Source: ""},
				{Destination: "/data", Type: "none", Source: "/data", Options: []string{"bind"}},
			},
			mountConfs: []specutils.GoferMountConf{erofsConf, noDirectFSConf},
			want:       filter.HostFSNone,
		},
		{
			name: "directfs suppressed for one of two bind mounts",
			mounts: []specs.Mount{
				{Destination: "/data", Type: "bind", Source: "/data"},
				{Destination: "/file", Type: "bind", Source: "/file"},
			},
			mountConfs: []specutils.GoferMountConf{erofsConf, noDirectFSConf, fileConf},
			want:       filter.HostFSReadWriteExistingFiles,
		},
		{
			name: "missing gofer mount config",
			mounts: []specs.Mount{
				{Destination: "/data", Type: "bind", Source: "/data"},
			},
			mountConfs: []specutils.GoferMountConf{erofsConf},
			wantErr:    "gofer mount config count: got 1, want 2",
		},
		{
			name: "gofer mount config of the wrong type",
			mounts: []specs.Mount{
				{Destination: "/data", Type: "bind", Source: "/data"},
			},
			mountConfs: []specutils.GoferMountConf{erofsConf, erofsConf},
			wantErr:    "does not match gofer mount config",
		},
		{
			name: "bind mount at /dev",
			mounts: []specs.Mount{
				{Destination: "/dev", Type: "bind", Source: "/dev"},
				{Destination: "/data", Type: "bind", Source: "/data"},
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, overlayDirConf, tmpfsConf},
			wantErr:    "gofer mount config count: got 3, want 2",
		},
		{
			name:       "no root gofer mount config",
			mountConfs: nil,
			wantErr:    "missing root gofer mount config",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testConfig()
			conf.DirectFS = !tc.noDirectFS
			spec := testSpec()
			spec.Annotations = tc.annotations
			spec.Mounts = tc.mounts
			mountHints, err := sentryapi.NewPodMountHints(spec)
			if err != nil {
				t.Fatalf("NewPodMountHints() failed: %v", err)
			}
			got, err := containerHostFSAccess(conf, spec, tc.mountConfs, mountHints, tc.hasDevGofer)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("containerHostFSAccess() = %v, %v, want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("containerHostFSAccess() failed: %v", err)
			}
			if got != tc.want {
				t.Errorf("containerHostFSAccess() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestMountHostFSAccess checks the access to the host filesystem that
// containerHostFSAccess returns for a container, and the result of mounting the
// container with that access and with one level less.
func TestMountHostFSAccess(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", file, err)
	}
	symlink := filepath.Join(dir, "symlink")
	if err := os.Symlink(file, symlink); err != nil {
		t.Fatalf("os.Symlink(%q, %q) failed: %v", file, symlink, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0644); err != nil {
		t.Fatalf("unix.Mkfifo(%q) failed: %v", fifo, err)
	}
	for _, tc := range []struct {
		name              string
		source            string
		noDirectFS        bool
		disableSeccomp    bool
		subDisableSeccomp bool
		rootNoOverlay     bool
		rootReadOnly      bool
		rootSuppress      bool
		mountSuppress     bool
		overlay           bool
		nonDir            bool
		devGofer          bool
		want              filter.HostFSAccess
		// wantErr is the error of the mount with the access in want. The
		// mount succeeds with HostFSReadWrite.
		wantErr string
		// lessErr is the error of the mount with one level less than want.
		lessErr string
	}{
		{
			name:   "directory",
			source: dir,
			want:   filter.HostFSReadWrite,
		},
		{
			name:         "overlaid directory",
			source:       dir,
			overlay:      true,
			rootSuppress: true,
			want:         filter.HostFSReadOnly,
		},
		{
			name:   "file",
			source: file,
			nonDir: true,
			want:   filter.HostFSReadWriteExistingFiles,
		},
		{
			name:   "fifo",
			source: fifo,
			nonDir: true,
			want:   filter.HostFSReadWriteExistingFiles,
		},
		{
			name:   "file without NonDir",
			source: file,
			want:   filter.HostFSReadWrite,
		},
		{
			name:    "directory in place of a file",
			source:  dir,
			nonDir:  true,
			want:    filter.HostFSReadWriteExistingFiles,
			wantErr: `directory mount "/mnt"`,
			lessErr: `mount "/mnt" needs readwriteexistingfiles access`,
		},
		{
			name:              "directory in place of a file with seccomp disabled for another container",
			source:            dir,
			nonDir:            true,
			subDisableSeccomp: true,
			want:              filter.HostFSReadWriteExistingFiles,
			wantErr:           `directory mount "/mnt"`,
			lessErr:           `mount "/mnt" needs readwriteexistingfiles access`,
		},
		{
			name:    "symlink in place of a file",
			source:  symlink,
			nonDir:  true,
			want:    filter.HostFSReadWriteExistingFiles,
			wantErr: `symlink mount "/mnt"`,
			lessErr: `mount "/mnt" needs readwriteexistingfiles access`,
		},
		{
			name:         "overlaid directory in place of a file",
			source:       dir,
			nonDir:       true,
			overlay:      true,
			rootSuppress: true,
			want:         filter.HostFSReadOnly,
		},
		{
			name:          "root with overlay",
			source:        dir,
			mountSuppress: true,
			want:          filter.HostFSReadOnly,
			lessErr:       `root mount "/"`,
		},
		{
			name:          "root without overlay",
			source:        dir,
			rootNoOverlay: true,
			mountSuppress: true,
			want:          filter.HostFSReadWrite,
			lessErr:       `root mount "/"`,
		},
		{
			name:          "root without overlay with directfs suppressed",
			source:        dir,
			rootNoOverlay: true,
			rootSuppress:  true,
			want:          filter.HostFSReadWrite,
		},
		{
			name:          "directfs suppressed",
			source:        dir,
			rootSuppress:  true,
			mountSuppress: true,
			want:          filter.HostFSNone,
		},
		{
			name:       "no directfs",
			source:     dir,
			noDirectFS: true,
			want:       filter.HostFSNone,
		},
		{
			name:     "dev gofer",
			source:   dir,
			overlay:  true,
			devGofer: true,
			want:     filter.HostFSReadWrite,
			lessErr:  `device gofer "/dev"`,
		},
		{
			name:       "dev gofer without directfs",
			source:     dir,
			noDirectFS: true,
			devGofer:   true,
			want:       filter.HostFSNone,
		},
		{
			name:         "read-only root",
			source:       dir,
			rootReadOnly: true,
			want:         filter.HostFSReadWrite,
		},
		{
			name:              "seccomp disabled for another container",
			source:            dir,
			subDisableSeccomp: true,
			want:              filter.HostFSReadWrite,
		},
		{
			name:           "seccomp disabled",
			source:         dir,
			disableSeccomp: true,
			want:           filter.HostFSReadWrite,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// mount mounts the container with the mount checks set to
			// accept hostFS, and returns the access that
			// containerHostFSAccess returns for the container.
			mount := func(hostFS filter.HostFSAccess) (filter.HostFSAccess, error) {
				t.Helper()
				root := t.TempDir()
				for _, d := range []string{"dev", "proc", "sys", "tmp"} {
					if err := os.Mkdir(filepath.Join(root, d), 0755); err != nil {
						t.Fatalf("os.Mkdir(%q) failed: %v", d, err)
					}
				}
				mountPoint := filepath.Join(root, "mnt")
				if tc.source == dir {
					if err := os.Mkdir(mountPoint, 0755); err != nil {
						t.Fatalf("os.Mkdir(%q) failed: %v", mountPoint, err)
					}
				} else if err := os.WriteFile(mountPoint, nil, 0644); err != nil {
					t.Fatalf("os.WriteFile(%q) failed: %v", mountPoint, err)
				}
				spec := testSpec()
				spec.Root = &specs.Root{Path: root, Readonly: tc.rootReadOnly}
				spec.Mounts = []specs.Mount{
					{Destination: "/proc", Type: "tmpfs"},
					{Destination: "/mnt", Type: "bind", Source: tc.source},
				}
				conf := testConfig()
				conf.DirectFS = !tc.noDirectFS
				conf.DisableSeccomp = tc.disableSeccomp
				l, loaderCleanup, err := createLoader(conf, spec)
				if err != nil {
					t.Fatalf("createLoader() failed: %v", err)
				}
				defer l.Destroy()
				defer loaderCleanup()

				l.mu.Lock()
				defer l.mu.Unlock()
				l.hostFS = hostFS
				if !tc.rootNoOverlay {
					l.root.goferMountConfs[0].Upper = specutils.MemoryOverlay
				}
				if tc.overlay {
					l.root.goferMountConfs[1].Upper = specutils.MemoryOverlay
				}
				l.root.goferMountConfs[0].SuppressDirectFS = tc.rootSuppress
				l.root.goferMountConfs[1].NonDir = tc.nonDir
				l.root.goferMountConfs[1].SuppressDirectFS = tc.mountSuppress
				if tc.devGofer {
					devEnd, stopDevGofer, err := startGofer(dir, conf)
					if err != nil {
						t.Fatalf("startGofer() failed: %v", err)
					}
					defer stopDevGofer()
					l.root.devGoferFD = fd.New(devEnd)
					defer l.root.devGoferFD.Close()
				}
				need, err := containerHostFSAccess(l.root.conf, l.root.spec, l.root.goferMountConfs, l.mountHints, tc.devGofer)
				if err != nil {
					t.Fatalf("containerHostFSAccess() failed: %v", err)
				}

				mntr := l.newContainerMounter(&l.root)
				mountConf := *l.root.conf
				mountConf.DisableSeccomp = mountConf.DisableSeccomp || tc.subDisableSeccomp
				ctx := l.root.procArgs.NewContext(l.k)
				creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
				mns, err := mntr.mountAll(ctx, creds, l.root.spec, &mountConf, &l.root.procArgs)
				if err != nil {
					if l.root.procArgs.MountNamespace != nil {
						t.Errorf("mountAll() did not clear MountNamespace on error")
					}
					return need, err
				}
				defer mns.DecRef(ctx)

				// Check the directfs mount option of the gofer mounts. Skip
				// overlays, because their mount options do not show those of
				// the gofer mount below them.
				rootVD := mns.Root(ctx)
				defer rootVD.DecRef(ctx)
				for _, m := range []struct {
					path     string
					overlaid bool
					suppress bool
				}{
					{path: "/", overlaid: !tc.rootNoOverlay, suppress: tc.rootSuppress},
					{path: "/mnt", overlaid: tc.overlay, suppress: tc.mountSuppress},
				} {
					if m.overlaid {
						continue
					}
					vd, err := l.k.VFS().GetDentryAt(ctx, creds, &vfs.PathOperation{
						Root:  rootVD,
						Start: rootVD,
						Path:  fspath.Parse(m.path),
					}, &vfs.GetDentryOptions{})
					if err != nil {
						t.Fatalf("GetDentryAt(%q) failed: %v", m.path, err)
					}
					opts := vd.Mount().Filesystem().Impl().MountOptions()
					vd.DecRef(ctx)
					want := conf.DirectFS && !m.suppress
					if _, got := vfs.GenericParseMountOptions(opts)["directfs"]; got != want {
						t.Errorf("mount %q has options %q, want directfs = %t", m.path, opts, want)
					}
				}
				return need, nil
			}

			got, err := mount(tc.want)
			if got != tc.want {
				t.Errorf("containerHostFSAccess() = %v, want %v", got, tc.want)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("mountAll() with %v access = %v, want error containing %q", tc.want, err, tc.wantErr)
				}
				if _, err := mount(filter.HostFSReadWrite); err != nil {
					t.Errorf("mountAll() with %v access failed: %v", filter.HostFSReadWrite, err)
				}
			} else if err != nil {
				t.Errorf("mountAll() with %v access failed: %v", tc.want, err)
			}
			if tc.want == filter.HostFSNone {
				return
			}
			less := tc.want - 1
			_, err = mount(less)
			lessErr := tc.lessErr
			if lessErr == "" {
				lessErr = `mount "/mnt" needs`
			}
			if tc.disableSeccomp {
				if err != nil {
					t.Errorf("mountAll() with %v access failed: %v", less, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), lessErr) {
				t.Errorf("mountAll() with %v access = %v, want error containing %q", less, err, lessErr)
			}
		})
	}
}

func TestMountRootNonDir(t *testing.T) {
	conf := testConfig()
	conf.DirectFS = true
	conf.DisableSeccomp = false
	spec := testSpec()
	spec.Root = &specs.Root{Path: t.TempDir()}
	l, loaderCleanup, err := createLoader(conf, spec)
	if err != nil {
		t.Fatalf("createLoader() failed: %v", err)
	}
	defer l.Destroy()
	defer loaderCleanup()

	l.mu.Lock()
	defer l.mu.Unlock()
	l.hostFS = filter.HostFSReadWrite
	l.root.goferMountConfs[0].NonDir = true
	mntr := l.newContainerMounter(&l.root)
	ctx := l.root.procArgs.NewContext(l.k)
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	mns, err := mntr.mountAll(ctx, creds, l.root.spec, l.root.conf, &l.root.procArgs)
	if err == nil {
		mns.DecRef(ctx)
		t.Fatalf("mountAll() succeeded, want error for a NonDir root")
	}
	if !strings.Contains(err.Error(), "is for a non-directory") {
		t.Errorf("mountAll() = %v, want error containing %q", err, "is for a non-directory")
	}
	if err := l.newContainerMounter(&l.root).configureRestore(&restoreMounts{}); err == nil || !strings.Contains(err.Error(), "is for a non-directory") {
		t.Errorf("configureRestore() = %v, want error containing %q", err, "is for a non-directory")
	}
}

func TestMountSharedMasterHostFSAccess(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", file, err)
	}
	symlink := filepath.Join(dir, "symlink")
	if err := os.Symlink(file, symlink); err != nil {
		t.Fatalf("os.Symlink(%q, %q) failed: %v", file, symlink, err)
	}
	for _, tc := range []struct {
		name             string
		source           string
		nonDir           bool
		overlay          bool
		suppressDirectFS bool
		hostFS           filter.HostFSAccess
		wantErr          string
	}{
		{
			name:   "directory",
			source: dir,
			hostFS: filter.HostFSReadWrite,
		},
		{
			name:    "directory with less access",
			source:  dir,
			hostFS:  filter.HostFSReadWriteExistingFiles,
			wantErr: "needs readwrite access",
		},
		{
			name:             "directory with directfs suppressed",
			source:           dir,
			suppressDirectFS: true,
			hostFS:           filter.HostFSNone,
		},
		{
			name:    "overlaid file",
			source:  file,
			nonDir:  true,
			overlay: true,
			hostFS:  filter.HostFSReadWriteExistingFiles,
		},
		{
			name:    "overlaid file with less access",
			source:  file,
			nonDir:  true,
			overlay: true,
			hostFS:  filter.HostFSReadOnly,
			wantErr: "needs readwriteexistingfiles access",
		},
		{
			name:    "directory in place of a file",
			source:  dir,
			nonDir:  true,
			hostFS:  filter.HostFSReadWriteExistingFiles,
			wantErr: `directory mount "/shared"`,
		},
		{
			name:    "symlink in place of a file",
			source:  symlink,
			nonDir:  true,
			hostFS:  filter.HostFSReadWriteExistingFiles,
			wantErr: `symlink mount "/shared"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testConfig()
			conf.DirectFS = true
			conf.DisableSeccomp = false
			l, loaderCleanup, err := createLoader(conf, testSpec())
			if err != nil {
				t.Fatalf("createLoader() failed: %v", err)
			}
			defer l.Destroy()
			defer loaderCleanup()

			sandEnd, stopGofer, err := startGofer(tc.source, conf)
			if err != nil {
				t.Fatalf("startGofer() failed: %v", err)
			}
			defer stopGofer()
			goferFD := fd.New(sandEnd)
			defer goferFD.Close()

			l.mu.Lock()
			defer l.mu.Unlock()
			l.hostFS = tc.hostFS
			mntr := l.newContainerMounter(&l.root)
			mnt := specs.Mount{
				Type:        "bind",
				Source:      tc.source,
				Destination: "/shared",
			}
			upper := specutils.NoOverlay
			if tc.overlay {
				upper = specutils.MemoryOverlay
			}
			hints, err := sentryapi.NewPodMountHints(&specs.Spec{Annotations: map[string]string{
				sentryapi.MountPrefix + "shared.source": tc.source,
				sentryapi.MountPrefix + "shared.type":   "tmpfs",
				sentryapi.MountPrefix + "shared.share":  "pod",
			}})
			if err != nil {
				t.Fatalf("NewPodMountHints() failed: %v", err)
			}
			mntInfo := &mountInfo{
				mount:          &mnt,
				goferFD:        goferFD,
				goferMountConf: specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: upper, NonDir: tc.nonDir, SuppressDirectFS: tc.suppressDirectFS},
				hint:           hints.FindMount(tc.source),
			}
			ctx := l.k.SupervisorContext()
			creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
			sharedMnt, err := mntr.mountSharedMaster(ctx, l.root.spec, l.root.conf, mntInfo, creds)
			if sharedMnt != nil {
				defer sharedMnt.DecRef(ctx)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("mountSharedMaster() = %v, want error containing %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Errorf("mountSharedMaster() failed: %v", err)
			} else {
				opts := sharedMnt.Filesystem().Impl().MountOptions()
				if _, got := vfs.GenericParseMountOptions(opts)["directfs"]; got == tc.suppressDirectFS {
					t.Errorf("shared master has options %q, want directfs = %t", opts, !tc.suppressDirectFS)
				}
			}
		})
	}
}

func TestRootHostFSAccess(t *testing.T) {
	addUverbs := func(spec *specs.Spec) {
		if spec.Linux == nil {
			spec.Linux = &specs.Linux{}
		}
		spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{Path: "/dev/infiniband/uverbs0"})
	}
	for _, tc := range []struct {
		name            string
		directFS        bool
		noRootContainer bool
		hasDevGofer     bool
		mutate          func(*config.Config, *specs.Spec)
		mountConfs      []specutils.GoferMountConf
		want            filter.HostFSAccess
	}{
		{
			name:       "single container without directfs",
			mountConfs: []specutils.GoferMountConf{dirConf},
			want:       filter.HostFSNone,
		},
		{
			name:       "single container erofs",
			directFS:   true,
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSNone,
		},
		{
			name:       "single container dir",
			directFS:   true,
			mountConfs: []specutils.GoferMountConf{dirConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:       "single container overlaid dir",
			directFS:   true,
			mountConfs: []specutils.GoferMountConf{overlayDirConf},
			want:       filter.HostFSReadOnly,
		},
		{
			name:     "single container overlaid dir with file",
			directFS: true,
			mutate: func(_ *config.Config, spec *specs.Spec) {
				spec.Mounts = []specs.Mount{
					{Destination: "/file", Type: "bind", Source: "/file"},
				}
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, fileConf},
			want:       filter.HostFSReadWriteExistingFiles,
		},
		{
			name:     "file mount with nvproxy widens to readwrite",
			directFS: true,
			mutate: func(conf *config.Config, spec *specs.Spec) {
				conf.NVProxy = true
				spec.Mounts = []specs.Mount{
					{Destination: "/file", Type: "bind", Source: "/file"},
				}
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, fileConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:     "file mount with tpuproxy widens to readwrite",
			directFS: true,
			mutate: func(conf *config.Config, spec *specs.Spec) {
				conf.TPUProxy = true
				spec.Mounts = []specs.Mount{
					{Destination: "/file", Type: "bind", Source: "/file"},
				}
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, fileConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:     "file mount with rdma proxy and uverbs widens to readwrite",
			directFS: true,
			mutate: func(conf *config.Config, spec *specs.Spec) {
				conf.RDMAProxy = true
				addUverbs(spec)
				spec.Mounts = []specs.Mount{
					{Destination: "/file", Type: "bind", Source: "/file"},
				}
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, fileConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:     "file mount with rdma proxy without uverbs stays readwriteexistingfiles",
			directFS: true,
			mutate: func(conf *config.Config, spec *specs.Spec) {
				conf.RDMAProxy = true
				spec.Mounts = []specs.Mount{
					{Destination: "/file", Type: "bind", Source: "/file"},
				}
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf, fileConf},
			want:       filter.HostFSReadWriteExistingFiles,
		},
		{
			name:       "overlaid dir with nvproxy widens to readwrite",
			directFS:   true,
			mutate:     func(conf *config.Config, _ *specs.Spec) { conf.NVProxy = true },
			mountConfs: []specutils.GoferMountConf{overlayDirConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:       "overlaid dir with tpuproxy widens to readwrite",
			directFS:   true,
			mutate:     func(conf *config.Config, _ *specs.Spec) { conf.TPUProxy = true },
			mountConfs: []specutils.GoferMountConf{overlayDirConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:     "overlaid dir with rdma proxy and uverbs widens to readwrite",
			directFS: true,
			mutate: func(conf *config.Config, spec *specs.Spec) {
				conf.RDMAProxy = true
				addUverbs(spec)
			},
			mountConfs: []specutils.GoferMountConf{overlayDirConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:       "overlaid dir with rdma proxy without uverbs stays readonly",
			directFS:   true,
			mutate:     func(conf *config.Config, _ *specs.Spec) { conf.RDMAProxy = true },
			mountConfs: []specutils.GoferMountConf{overlayDirConf},
			want:       filter.HostFSReadOnly,
		},
		{
			name:       "erofs with nvproxy stays none",
			directFS:   true,
			mutate:     func(conf *config.Config, _ *specs.Spec) { conf.NVProxy = true },
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSNone,
		},
		{
			name:       "erofs with tpuproxy stays none",
			directFS:   true,
			mutate:     func(conf *config.Config, _ *specs.Spec) { conf.TPUProxy = true },
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSNone,
		},
		{
			name:     "erofs with rdma proxy and uverbs stays none",
			directFS: true,
			mutate: func(conf *config.Config, spec *specs.Spec) {
				conf.RDMAProxy = true
				addUverbs(spec)
			},
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSNone,
		},
		{
			name:        "single container with dev gofer",
			directFS:    true,
			hasDevGofer: true,
			mountConfs:  []specutils.GoferMountConf{erofsConf},
			want:        filter.HostFSReadWrite,
		},
		{
			name:     "single container with directfs suppressed for its submount",
			directFS: true,
			mutate: func(_ *config.Config, spec *specs.Spec) {
				spec.Mounts = []specs.Mount{
					{Destination: "/data", Type: "bind", Source: "/data"},
				}
			},
			mountConfs: []specutils.GoferMountConf{erofsConf, noDirectFSConf},
			want:       filter.HostFSNone,
		},
		{
			name:     "single container with empty mountConfs fails safe",
			directFS: true,
			want:     filter.HostFSReadWrite,
		},
		{
			name:     "pod sandbox (containerd)",
			directFS: true,
			mutate: func(_ *config.Config, spec *specs.Spec) {
				spec.Annotations = map[string]string{
					specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
				}
			},
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:     "pod sandbox (CRI-O)",
			directFS: true,
			mutate: func(_ *config.Config, spec *specs.Spec) {
				spec.Annotations = map[string]string{
					specutils.CRIOContainerTypeAnnotation: specutils.CRIOContainerTypeSandbox,
				}
			},
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name:     "pod container annotation",
			directFS: true,
			mutate: func(_ *config.Config, spec *specs.Spec) {
				spec.Annotations = map[string]string{
					specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
				}
			},
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSReadWrite,
		},
		{
			name: "pod sandbox without directfs",
			mutate: func(_ *config.Config, spec *specs.Spec) {
				spec.Annotations = map[string]string{
					specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
				}
			},
			mountConfs: []specutils.GoferMountConf{erofsConf},
			want:       filter.HostFSNone,
		},
		{
			name:            "no root container",
			directFS:        true,
			noRootContainer: true,
			want:            filter.HostFSReadWrite,
		},
		{
			name:            "no root container without directfs",
			noRootContainer: true,
			want:            filter.HostFSNone,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testConfig()
			conf.DirectFS = tc.directFS
			spec := testSpec()
			if tc.mutate != nil {
				tc.mutate(conf, spec)
			}
			mountHints, err := sentryapi.NewPodMountHints(spec)
			if err != nil {
				t.Fatalf("NewPodMountHints() failed: %v", err)
			}
			var devGoferFD *fd.FD
			if tc.hasDevGofer {
				devGoferFD = &fd.FD{}
			}
			l := &Loader{
				root: containerInfo{
					conf:            conf,
					spec:            spec,
					goferMountConfs: tc.mountConfs,
					devGoferFD:      devGoferFD,
				},
				mountHints: mountHints,
			}
			l.noRootContainer.enabled = tc.noRootContainer
			if got := l.rootHostFSAccess(); got != tc.want {
				t.Errorf("rootHostFSAccess() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCheckDirectFSMount(t *testing.T) {
	for _, tc := range []struct {
		name           string
		disableSeccomp bool
		hostFS         filter.HostFSAccess
		wantErr        bool
	}{
		{name: "HostFSNone", hostFS: filter.HostFSNone, wantErr: true},
		{name: "HostFSReadOnly", hostFS: filter.HostFSReadOnly, wantErr: true},
		{name: "HostFSReadWriteExistingFiles", hostFS: filter.HostFSReadWriteExistingFiles, wantErr: true},
		{name: "HostFSReadWrite", hostFS: filter.HostFSReadWrite},
		{name: "seccomp disabled", disableSeccomp: true, hostFS: filter.HostFSNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testConfig()
			conf.DisableSeccomp = tc.disableSeccomp
			l := &Loader{
				root:   containerInfo{conf: conf},
				hostFS: tc.hostFS,
			}
			err := l.checkDirectFSMount()
			if tc.wantErr && err == nil {
				t.Errorf("checkDirectFSMount() = nil, want an error")
			} else if !tc.wantErr && err != nil {
				t.Errorf("checkDirectFSMount() = %v, want nil", err)
			}
		})
	}
}

func TestControllerDirectFSMountCheck(t *testing.T) {
	conf := testConfig()
	conf.DisableSeccomp = false
	l, loaderCleanup, err := createLoader(conf, testSpec())
	if err != nil {
		t.Fatalf("createLoader() failed: %v", err)
	}
	defer l.Destroy()
	defer loaderCleanup()

	sock := fmt.Sprintf("\x00ctrl-directfs-test.%010d", rand.Int())
	ctrlFD, err := server.CreateSocket(sock)
	if err != nil {
		t.Fatalf("CreateSocket() failed: %v", err)
	}
	ctrl, err := newController(ctrlFD, l)
	if err != nil {
		unix.Close(ctrlFD)
		t.Fatalf("newController() failed: %v", err)
	}
	ctrl.srv.StartServing()
	defer ctrl.stop()

	callMount := func(t *testing.T) error {
		t.Helper()
		conn, err := unet.Connect(sock, false)
		if err != nil {
			t.Fatalf("unet.Connect() failed: %v", err)
		}
		client := urpc.NewClient(conn)
		defer client.Close()
		return client.Call("Fs.Mount", &control.MountOpts{
			Target: "/mnt",
			FSType: "gofer",
			Data:   "directfs",
		}, nil)
	}

	l.mu.Lock()
	l.hostFS = filter.HostFSReadOnly
	l.mu.Unlock()
	if err := callMount(t); err == nil || !strings.Contains(err.Error(), "cannot mount a directfs filesystem") {
		t.Errorf("Fs.Mount before refreshHandlers = %v, want directfs denial", err)
	}

	// Verify handler wiring survives controller.refreshHandlers (used on restore).
	ctrl.refreshHandlers()
	if err := callMount(t); err == nil || !strings.Contains(err.Error(), "cannot mount a directfs filesystem") {
		t.Errorf("Fs.Mount after refreshHandlers = %v, want directfs denial", err)
	}
}

func TestCheckSubcontainerHostFSAccess(t *testing.T) {
	for _, tc := range []struct {
		name            string
		rootNoDirectFS  bool
		rootDisableSec  bool
		containerType   string
		subMountConfs   []specutils.GoferMountConf
		hasDevGofer     bool
		hostFS          filter.HostFSAccess
		wantErr         string
		wantNoErrSubstr string
	}{
		{
			name:          "allowed",
			subMountConfs: []specutils.GoferMountConf{overlayDirConf},
			hostFS:        filter.HostFSReadOnly,
		},
		{
			name:           "allowed with seccomp disabled",
			rootDisableSec: true,
			subMountConfs:  []specutils.GoferMountConf{dirConf},
			hostFS:         filter.HostFSReadOnly,
		},
		{
			name:           "directfs disabled for the sandbox",
			rootNoDirectFS: true,
			subMountConfs:  []specutils.GoferMountConf{overlayDirConf},
			hostFS:         filter.HostFSNone,
			wantErr:        "directfs is disabled for the sandbox",
		},
		{
			name:           "no host access with directfs disabled for the sandbox",
			rootNoDirectFS: true,
			subMountConfs:  []specutils.GoferMountConf{erofsConf},
			hostFS:         filter.HostFSNone,
		},
		{
			name:           "dev gofer with directfs disabled for the sandbox",
			rootNoDirectFS: true,
			subMountConfs:  []specutils.GoferMountConf{erofsConf},
			hasDevGofer:    true,
			hostFS:         filter.HostFSNone,
			wantErr:        "directfs is disabled for the sandbox",
		},
		{
			name:          "unannotated root container",
			subMountConfs: []specutils.GoferMountConf{dirConf},
			hostFS:        filter.HostFSReadOnly,
			wantErr:       "--no-root-container",
		},
		{
			name:            "pod sandbox",
			containerType:   specutils.ContainerdContainerTypeSandbox,
			subMountConfs:   []specutils.GoferMountConf{dirConf},
			hostFS:          filter.HostFSReadOnly,
			wantErr:         "needs readwrite access",
			wantNoErrSubstr: "--no-root-container",
		},
		{
			name:    "no root gofer mount config",
			hostFS:  filter.HostFSReadWrite,
			wantErr: "missing root gofer mount config",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DirectFS = !tc.rootNoDirectFS
			rootConf.DisableSeccomp = tc.rootDisableSec
			rootSpec := testSpec()
			if tc.containerType != "" {
				rootSpec.Annotations = map[string]string{
					specutils.ContainerdContainerTypeAnnotation: tc.containerType,
				}
			}
			subConf := testConfig()
			subConf.DirectFS = true
			l := &Loader{
				root:       containerInfo{conf: rootConf, spec: rootSpec},
				hostFS:     tc.hostFS,
				mountHints: &sentryapi.PodMountHints{},
			}
			l.mu.Lock()
			err := l.checkSubcontainerHostFSAccess(subConf, testSpec(), tc.subMountConfs, tc.hasDevGofer, "sub")
			l.mu.Unlock()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("checkSubcontainerHostFSAccess() = %v, want error containing %q", err, tc.wantErr)
				}
				if tc.wantNoErrSubstr != "" && err != nil && strings.Contains(err.Error(), tc.wantNoErrSubstr) {
					t.Errorf("checkSubcontainerHostFSAccess() = %v, must not contain %q", err, tc.wantNoErrSubstr)
				}
			} else if err != nil {
				t.Errorf("checkSubcontainerHostFSAccess() = %v, want nil", err)
			}
		})
	}
}

func TestStartSubcontainerHostFSAccessRejected(t *testing.T) {
	rootConf := testConfig()
	rootConf.DirectFS = false
	rootConf.DisableSeccomp = false
	l := &Loader{
		root:          containerInfo{conf: rootConf, spec: testSpec()},
		hostFS:        filter.HostFSNone,
		processes:     map[execID]*execProcess{{cid: "sub"}: {}},
		failedToStart: map[string]struct{}{},
	}
	subConf := testConfig()
	subConf.DirectFS = true
	err := l.startSubcontainer(testSpec(), subConf, "sub", nil, nil, nil, nil, []specutils.GoferMountConf{{Lower: specutils.Lisafs}}, nil)
	if err == nil || !strings.Contains(err.Error(), "directfs is disabled for the sandbox") {
		t.Fatalf("startSubcontainer() = %v, want directfs disabled error", err)
	}
	l.mu.Lock()
	_, failed := l.failedToStart["sub"]
	l.mu.Unlock()
	if !failed {
		t.Errorf("failedToStart does not record rejected subcontainer")
	}
}

func TestHostFSAccessForSave(t *testing.T) {
	for _, tc := range []struct {
		name           string
		state          loaderState
		directFS       bool
		disableSeccomp bool
		hostFS         filter.HostFSAccess
		want           filter.HostFSAccess
		wantErr        bool
	}{
		{
			name:     "started returns HostFSNone",
			state:    started,
			directFS: true,
			hostFS:   filter.HostFSNone,
			want:     filter.HostFSNone,
		},
		{
			name:     "started returns installed level",
			state:    started,
			directFS: true,
			hostFS:   filter.HostFSReadOnly,
			want:     filter.HostFSReadOnly,
		},
		{
			name:     "restoringStarted returns installed level",
			state:    restoringStarted,
			directFS: true,
			hostFS:   filter.HostFSReadWriteExistingFiles,
			want:     filter.HostFSReadWriteExistingFiles,
		},
		{
			name:     "restored returns installed level",
			state:    restored,
			directFS: true,
			hostFS:   filter.HostFSReadOnly,
			want:     filter.HostFSReadOnly,
		},
		{
			name:     "created fails",
			state:    created,
			directFS: true,
			wantErr:  true,
		},
		{
			name:     "restoringUnstarted fails",
			state:    restoringUnstarted,
			directFS: true,
			wantErr:  true,
		},
		{
			name:     "restoreFailed fails",
			state:    restoreFailed,
			directFS: true,
			wantErr:  true,
		},
		{
			name:           "seccomp disabled with directfs widens to readwrite",
			state:          started,
			directFS:       true,
			disableSeccomp: true,
			hostFS:         filter.HostFSReadOnly,
			want:           filter.HostFSReadWrite,
		},
		{
			name:           "seccomp disabled without directfs stays none",
			state:          started,
			directFS:       false,
			disableSeccomp: true,
			hostFS:         filter.HostFSNone,
			want:           filter.HostFSNone,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testConfig()
			conf.DirectFS = tc.directFS
			conf.DisableSeccomp = tc.disableSeccomp
			l := &Loader{
				root:   containerInfo{conf: conf},
				state:  tc.state,
				hostFS: tc.hostFS,
			}
			got, err := l.hostFSAccessForSave()
			if tc.wantErr {
				if err == nil {
					t.Errorf("hostFSAccessForSave() = (%v, nil), want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("hostFSAccessForSave() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("hostFSAccessForSave() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSavedHostFSAccess(t *testing.T) {
	for _, tc := range []struct {
		name          string
		metadata      map[string]string
		want          filter.HostFSAccess
		wantErrSubstr string
	}{
		{
			name:     "none",
			metadata: map[string]string{hostFSKey: "none"},
			want:     filter.HostFSNone,
		},
		{
			name:     "readonly",
			metadata: map[string]string{hostFSKey: "readonly"},
			want:     filter.HostFSReadOnly,
		},
		{
			name:     "readwriteexistingfiles",
			metadata: map[string]string{hostFSKey: "readwriteexistingfiles"},
			want:     filter.HostFSReadWriteExistingFiles,
		},
		{
			name:     "readwrite",
			metadata: map[string]string{hostFSKey: "readwrite"},
			want:     filter.HostFSReadWrite,
		},
		{
			name:          "missing key",
			metadata:      map[string]string{},
			wantErrSubstr: "missing",
		},
		{
			name:          "nil metadata",
			metadata:      nil,
			wantErrSubstr: "missing",
		},
		{
			name:          "empty value",
			metadata:      map[string]string{hostFSKey: ""},
			wantErrSubstr: "invalid",
		},
		{
			name:          "unknown value",
			metadata:      map[string]string{hostFSKey: "everything"},
			wantErrSubstr: "invalid",
		},
		{
			name:          "wrong case",
			metadata:      map[string]string{hostFSKey: "ReadOnly"},
			wantErrSubstr: "invalid",
		},
		{
			name:          "numeric string",
			metadata:      map[string]string{hostFSKey: "0"},
			wantErrSubstr: "invalid",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := savedHostFSAccess(tc.metadata)
			if tc.wantErrSubstr != "" {
				if err == nil {
					t.Errorf("savedHostFSAccess(%v) = (%v, nil), want error containing %q", tc.metadata, got, tc.wantErrSubstr)
				} else if !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Errorf("savedHostFSAccess(%v) error = %q, want substring %q", tc.metadata, err, tc.wantErrSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("savedHostFSAccess(%v) unexpected error: %v", tc.metadata, err)
			}
			if got != tc.want {
				t.Errorf("savedHostFSAccess(%v) = %v, want %v", tc.metadata, got, tc.want)
			}
		})
	}
}

func TestRestoreHostFSAccess(t *testing.T) {
	addUverbs := func(spec *specs.Spec) {
		if spec.Linux == nil {
			spec.Linux = &specs.Linux{}
		}
		spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{Path: "/dev/infiniband/uverbs0"})
	}
	specForConfs := func(confs []specutils.GoferMountConf) *specs.Spec {
		spec := testSpec()
		for i := 1; i < len(confs); i++ {
			mntType := "bind"
			if confs[i].ShouldUseErofs() {
				mntType = "erofs"
			}
			path := fmt.Sprintf("/mnt%d", i)
			spec.Mounts = append(spec.Mounts, specs.Mount{
				Destination: path,
				Type:        mntType,
				Source:      path,
			})
		}
		return spec
	}
	for _, tc := range []struct {
		name string
		// rootDirectFS and othersDirectFS are the directfs settings of the
		// root container and of the other containers.
		rootDirectFS    bool
		othersDirectFS  bool
		noRootContainer bool
		rootHasDevGof   bool
		otherHasDevGof  bool
		mutateRoot      func(*config.Config, *specs.Spec)
		mutateOther     func(*config.Config, *specs.Spec)
		// rootConfs are the gofer mounts of the root container. Each element
		// of otherConfs has the gofer mounts of another container.
		rootConfs  []specutils.GoferMountConf
		otherConfs [][]specutils.GoferMountConf
		// saved is the access in the metadata of the checkpoint.
		saved   string
		want    filter.HostFSAccess
		wantErr bool
	}{
		{
			name:         "single container erofs with saved none",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{erofsConf},
			saved:        "none",
			want:         filter.HostFSNone,
		},
		{
			name:         "single container overlaid with saved none",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{overlayDirConf},
			saved:        "none",
			want:         filter.HostFSReadOnly,
		},
		{
			name:         "single container dir with saved none",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{dirConf},
			saved:        "none",
			want:         filter.HostFSReadWrite,
		},
		{
			name:          "root with dev gofer widens to readwrite",
			rootDirectFS:  true,
			rootHasDevGof: true,
			rootConfs:     []specutils.GoferMountConf{erofsConf},
			saved:         "none",
			want:          filter.HostFSReadWrite,
		},
		{
			name:         "single container overlaid with saved readonly",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{overlayDirConf},
			saved:        "readonly",
			want:         filter.HostFSReadOnly,
		},
		{
			name:         "single container erofs with saved readonly",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{erofsConf},
			saved:        "readonly",
			want:         filter.HostFSReadOnly,
		},
		{
			name:         "single container overlaid with saved readwrite",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{overlayDirConf},
			saved:        "readwrite",
			want:         filter.HostFSReadWrite,
		},
		{
			name:         "single container file mount",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{overlayDirConf, fileConf},
			saved:        "readwriteexistingfiles",
			want:         filter.HostFSReadWriteExistingFiles,
		},
		{
			name:           "other container needs more access",
			rootDirectFS:   true,
			othersDirectFS: true,
			rootConfs:      []specutils.GoferMountConf{overlayDirConf},
			otherConfs:     [][]specutils.GoferMountConf{{overlayDirConf, fileConf}, {overlayDirConf, dirConf}},
			saved:          "readonly",
			want:           filter.HostFSReadWrite,
		},
		{
			name:           "other container needs less access",
			rootDirectFS:   true,
			othersDirectFS: true,
			rootConfs:      []specutils.GoferMountConf{overlayDirConf, fileConf},
			otherConfs:     [][]specutils.GoferMountConf{{overlayDirConf}},
			saved:          "none",
			want:           filter.HostFSReadWriteExistingFiles,
		},
		{
			name:           "no host mount in the root container",
			rootDirectFS:   true,
			othersDirectFS: true,
			rootConfs:      []specutils.GoferMountConf{erofsConf, tmpfsConf},
			otherConfs:     [][]specutils.GoferMountConf{{overlayDirConf, fileConf}},
			saved:          "none",
			want:           filter.HostFSReadWriteExistingFiles,
		},
		{
			name:         "checkpointed sandbox had more access",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{overlayDirConf},
			saved:        "readwriteexistingfiles",
			want:         filter.HostFSReadWriteExistingFiles,
		},
		{
			name:         "missing saved value fails",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{overlayDirConf},
			wantErr:      true,
		},
		{
			name:      "missing saved value fails even without directfs",
			rootConfs: []specutils.GoferMountConf{overlayDirConf},
			wantErr:   true,
		},
		{
			name:         "invalid saved value fails",
			rootDirectFS: true,
			rootConfs:    []specutils.GoferMountConf{overlayDirConf},
			saved:        "everything",
			wantErr:      true,
		},
		{
			name:      "invalid saved value fails even without directfs",
			rootConfs: []specutils.GoferMountConf{overlayDirConf},
			saved:     "everything",
			wantErr:   true,
		},
		{
			name:            "invalid saved value fails with no root container",
			rootDirectFS:    true,
			noRootContainer: true,
			saved:           "everything",
			wantErr:         true,
		},
		{
			name:         "invalid saved value fails with pod sandbox",
			rootDirectFS: true,
			mutateRoot: func(_ *config.Config, spec *specs.Spec) {
				spec.Annotations = map[string]string{
					specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
				}
			},
			rootConfs: []specutils.GoferMountConf{overlayDirConf},
			saved:     "everything",
			wantErr:   true,
		},
		{
			name:           "no directfs in the root container",
			othersDirectFS: true,
			rootConfs:      []specutils.GoferMountConf{overlayDirConf},
			otherConfs:     [][]specutils.GoferMountConf{{dirConf}},
			saved:          "readwrite",
			want:           filter.HostFSNone,
		},
		{
			name:           "other container without directfs stays readonly",
			rootDirectFS:   true,
			othersDirectFS: false,
			rootConfs:      []specutils.GoferMountConf{overlayDirConf},
			otherConfs:     [][]specutils.GoferMountConf{{dirConf}},
			saved:          "readonly",
			want:           filter.HostFSReadOnly,
		},
		{
			name:            "no root container keeps readwrite",
			rootDirectFS:    true,
			noRootContainer: true,
			saved:           "none",
			want:            filter.HostFSReadWrite,
		},
		{
			name:         "pod sandbox keeps readwrite",
			rootDirectFS: true,
			mutateRoot: func(_ *config.Config, spec *specs.Spec) {
				spec.Annotations = map[string]string{
					specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
				}
			},
			rootConfs: []specutils.GoferMountConf{overlayDirConf},
			saved:     "readonly",
			want:      filter.HostFSReadWrite,
		},
		{
			name:           "other container with dev gofer widens to readwrite",
			rootDirectFS:   true,
			othersDirectFS: true,
			otherHasDevGof: true,
			rootConfs:      []specutils.GoferMountConf{overlayDirConf},
			otherConfs:     [][]specutils.GoferMountConf{{erofsConf}},
			saved:          "readonly",
			want:           filter.HostFSReadWrite,
		},
		{
			name:           "other container with empty mountConfs fails safe to readwrite",
			rootDirectFS:   true,
			othersDirectFS: true,
			rootConfs:      []specutils.GoferMountConf{overlayDirConf},
			otherConfs:     [][]specutils.GoferMountConf{nil},
			saved:          "readonly",
			want:           filter.HostFSReadWrite,
		},
		{
			name:           "other container with suppressed directfs stays readonly",
			rootDirectFS:   true,
			othersDirectFS: true,
			rootConfs:      []specutils.GoferMountConf{overlayDirConf},
			otherConfs:     [][]specutils.GoferMountConf{{erofsConf, noDirectFSConf}},
			saved:          "readonly",
			want:           filter.HostFSReadOnly,
		},
		{
			name:         "erofs with nvproxy and saved readonly widens to readwrite",
			rootDirectFS: true,
			mutateRoot:   func(conf *config.Config, _ *specs.Spec) { conf.NVProxy = true },
			rootConfs:    []specutils.GoferMountConf{erofsConf},
			saved:        "readonly",
			want:         filter.HostFSReadWrite,
		},
		{
			name:         "erofs with tpuproxy and saved readwriteexistingfiles widens to readwrite",
			rootDirectFS: true,
			mutateRoot:   func(conf *config.Config, _ *specs.Spec) { conf.TPUProxy = true },
			rootConfs:    []specutils.GoferMountConf{erofsConf},
			saved:        "readwriteexistingfiles",
			want:         filter.HostFSReadWrite,
		},
		{
			name:         "erofs with rdma proxy and uverbs and saved readonly widens to readwrite",
			rootDirectFS: true,
			mutateRoot: func(conf *config.Config, spec *specs.Spec) {
				conf.RDMAProxy = true
				addUverbs(spec)
			},
			rootConfs: []specutils.GoferMountConf{erofsConf},
			saved:     "readonly",
			want:      filter.HostFSReadWrite,
		},
		{
			name:         "erofs with rdma proxy without uverbs and saved readonly stays readonly",
			rootDirectFS: true,
			mutateRoot:   func(conf *config.Config, _ *specs.Spec) { conf.RDMAProxy = true },
			rootConfs:    []specutils.GoferMountConf{erofsConf},
			saved:        "readonly",
			want:         filter.HostFSReadOnly,
		},
		{
			name:         "erofs with nvproxy and saved none stays none",
			rootDirectFS: true,
			mutateRoot:   func(conf *config.Config, _ *specs.Spec) { conf.NVProxy = true },
			rootConfs:    []specutils.GoferMountConf{erofsConf},
			saved:        "none",
			want:         filter.HostFSNone,
		},
		{
			name:           "erofs root with nvproxy and overlaid subcontainer widens to readwrite",
			rootDirectFS:   true,
			othersDirectFS: true,
			mutateRoot:     func(conf *config.Config, _ *specs.Spec) { conf.NVProxy = true },
			rootConfs:      []specutils.GoferMountConf{erofsConf},
			otherConfs:     [][]specutils.GoferMountConf{{overlayDirConf}},
			saved:          "none",
			want:           filter.HostFSReadWrite,
		},
		{
			name:           "erofs root with nvproxy and file subcontainer widens to readwrite",
			rootDirectFS:   true,
			othersDirectFS: true,
			mutateRoot:     func(conf *config.Config, _ *specs.Spec) { conf.NVProxy = true },
			rootConfs:      []specutils.GoferMountConf{erofsConf},
			otherConfs:     [][]specutils.GoferMountConf{{overlayDirConf, fileConf}},
			saved:          "none",
			want:           filter.HostFSReadWrite,
		},
		{
			name:           "subcontainer nvproxy without root device proxy stays readonly",
			rootDirectFS:   true,
			othersDirectFS: true,
			mutateOther:    func(conf *config.Config, _ *specs.Spec) { conf.NVProxy = true },
			rootConfs:      []specutils.GoferMountConf{overlayDirConf},
			otherConfs:     [][]specutils.GoferMountConf{{overlayDirConf}},
			saved:          "readonly",
			want:           filter.HostFSReadOnly,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DirectFS = tc.rootDirectFS
			rootSpec := specForConfs(tc.rootConfs)
			if tc.mutateRoot != nil {
				tc.mutateRoot(rootConf, rootSpec)
			}
			mountHints, err := sentryapi.NewPodMountHints(rootSpec)
			if err != nil {
				t.Fatalf("NewPodMountHints() failed: %v", err)
			}
			var rootDevGoferFD *fd.FD
			if tc.rootHasDevGof {
				rootDevGoferFD = &fd.FD{}
			}
			l := &Loader{
				root: containerInfo{
					conf:            rootConf,
					spec:            rootSpec,
					goferMountConfs: tc.rootConfs,
					devGoferFD:      rootDevGoferFD,
				},
				mountHints: mountHints,
			}
			l.noRootContainer.enabled = tc.noRootContainer
			containers := []*containerInfo{&l.root}
			for _, mountConfs := range tc.otherConfs {
				conf := testConfig()
				conf.DirectFS = tc.othersDirectFS
				spec := specForConfs(mountConfs)
				if tc.mutateOther != nil {
					tc.mutateOther(conf, spec)
				}
				var devGoferFD *fd.FD
				if tc.otherHasDevGof {
					devGoferFD = &fd.FD{}
				}
				containers = append(containers, &containerInfo{
					conf:            conf,
					spec:            spec,
					goferMountConfs: mountConfs,
					devGoferFD:      devGoferFD,
				})
			}
			metadata := make(map[string]string)
			if tc.saved != "" {
				metadata[hostFSKey] = tc.saved
			}
			got, err := l.restoreHostFSAccess(containers, metadata)
			if tc.wantErr {
				if err == nil {
					t.Errorf("restoreHostFSAccess() = (%v, nil), want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("restoreHostFSAccess() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("restoreHostFSAccess() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestGoferMonitorSkipsExitedContainer verifies monitorGofer's skip path after
// the container has exited (WaitExit has already reaped the task; the mid-exit
// TaskExitInitiated state is covered directly in kernel.TestHasNonExitingContainerTasks).
func TestGoferMonitorSkipsExitedContainer(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("createLoader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		<-l.ctrl.manager.startResultChan
		wg.Done()
	}()
	if err := l.Run(); err != nil {
		t.Fatalf("l.Run: %v", err)
	}
	wg.Wait()

	if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
		t.Fatalf("application exited with %s, want exit status 0", status)
	}
	if l.k.HasNonExitingContainerTasks("foo") {
		t.Fatal(`HasNonExitingContainerTasks("foo") = true after exit, want false`)
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	defer unix.Close(fds[0])

	killed := make(chan bool, 1)
	go func() {
		killed <- l.monitorGofer("foo", fds[0])
	}()
	if err := unix.Close(fds[1]); err != nil {
		t.Fatalf("Close peer: %v", err)
	}

	select {
	case got := <-killed:
		if got {
			t.Fatal("monitorGofer sent SIGKILL for an already-exited container")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("monitorGofer did not return after peer close")
	}
}

func TestGoferMonitorKillsRunningContainer(t *testing.T) {
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "60"}
	l, stopGofer, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatalf("createLoader: %v", err)
	}
	defer l.Destroy()
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(stopGofer) }
	defer stop()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		<-l.ctrl.manager.startResultChan
		wg.Done()
	}()
	if err := l.Run(); err != nil {
		t.Fatalf("l.Run: %v", err)
	}
	wg.Wait()

	if !l.k.HasNonExitingContainerTasks("foo") {
		t.Fatal(`HasNonExitingContainerTasks("foo") = false while running, want true`)
	}
	if l.k.HasNonExitingContainerTasks("unknown") {
		t.Fatal(`HasNonExitingContainerTasks("unknown") = true, want false`)
	}

	// Closing the gofer socket while the container is running must still kill it.
	stop()

	done := make(chan linux.WaitStatus, 1)
	go func() {
		done <- l.WaitExit()
	}()
	select {
	case status := <-done:
		if !status.Signaled() || status.TerminationSignal() != linux.SIGKILL {
			t.Fatalf("WaitExit() = %s, want SIGKILL", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("running container did not exit after gofer disconnect")
	}
}

func TestSignalAllProcessesDoesNotPauseKernel(t *testing.T) {
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "60"}
	l, cleanup, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatalf("createLoader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		<-l.ctrl.manager.startResultChan
		wg.Done()
	}()
	if err := l.Run(); err != nil {
		t.Fatalf("l.Run: %v", err)
	}
	wg.Wait()

	tg, err := l.threadGroupFromID(execID{cid: "foo"})
	if err != nil {
		t.Fatalf("threadGroupFromID: %v", err)
	}

	// Queue an AIO goroutine that stays blocked so Kernel.Pause() would hang on
	// aioGoroutines.Wait(). signalAllProcesses must still succeed and kill the
	// container without pausing the kernel.
	aioStarted := make(chan struct{})
	unblockAIO := make(chan struct{})
	defer close(unblockAIO)

	tg.Leader().QueueAIO(func(context.Context) {
		close(aioStarted)
		<-unblockAIO
	})
	<-aioStarted

	sigErr := make(chan error, 1)
	go func() {
		sigErr <- l.signalAllProcesses("foo", int32(linux.SIGKILL))
	}()
	select {
	case err := <-sigErr:
		if err != nil {
			t.Fatalf("signalAllProcesses(SIGKILL): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("signalAllProcesses blocked while an AIO goroutine prevented Kernel.Pause")
	}

	if l.k.IsPaused() {
		t.Fatal("kernel is paused after signalAllProcesses")
	}

	done := make(chan linux.WaitStatus, 1)
	go func() {
		done <- l.WaitExit()
	}()
	select {
	case status := <-done:
		if !status.Signaled() || status.TerminationSignal() != linux.SIGKILL {
			t.Fatalf("WaitExit() = %s, want SIGKILL", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("container did not exit after signalAllProcesses(SIGKILL)")
	}
}

type cloneBlockingSink struct {
	seccheck.SinkDefaults
	once        sync.Once
	cloned      chan kernel.ThreadID
	release     chan struct{}
	releaseOnce sync.Once
}

func (*cloneBlockingSink) Name() string { return "clone-blocking-test-sink" }

func (s *cloneBlockingSink) unblock() {
	s.releaseOnce.Do(func() { close(s.release) })
}

func (s *cloneBlockingSink) Clone(_ context.Context, _ seccheck.FieldSet, info *pb.CloneInfo) error {
	if info.Flags&linux.CLONE_THREAD != 0 {
		return nil
	}
	s.once.Do(func() {
		s.cloned <- kernel.ThreadID(info.CreatedThreadGroupId)
		<-s.release
	})
	return nil
}

func TestCloneHoldsLiveGoroutinesUntilStart(t *testing.T) {
	if err := seccheck.Create(&seccheck.SessionConfig{Name: seccheck.DefaultSessionName}, true); err != nil {
		t.Fatalf("seccheck.Create: %v", err)
	}
	defer func() {
		_ = seccheck.Delete(seccheck.DefaultSessionName)
	}()

	sink := &cloneBlockingSink{
		cloned:  make(chan kernel.ThreadID, 1),
		release: make(chan struct{}),
	}
	seccheck.Global.AppendSink(sink, []seccheck.PointReq{{Pt: seccheck.PointClone}})

	spec := testSpec()
	// Use a compound command so /bin/sh forks /bin/sleep instead of exec'ing it.
	spec.Process.Args = []string{"/bin/sh", "-c", "/bin/sleep 60; :"}
	l, cleanup, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatalf("createLoader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		<-l.ctrl.manager.startResultChan
		wg.Done()
	}()
	if err := l.Run(); err != nil {
		sink.unblock()
		t.Fatalf("l.Run: %v", err)
	}
	// Ensure all guest tasks exit before cleanup() closes the gofer and
	// l.Destroy() tears down kernel state, including on early t.Fatal.
	defer func() {
		sink.unblock()
		_ = l.signalAllProcesses("foo", int32(linux.SIGKILL))
		l.k.WaitExited()
	}()
	wg.Wait()

	var childTGID kernel.ThreadID
	select {
	case childTGID = <-sink.cloned:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for PointClone")
	}

	childTG := l.k.TaskSet().Root.ThreadGroupWithID(childTGID)
	if childTG == nil {
		t.Fatalf("ThreadGroupWithID(%d) = nil", childTGID)
	}

	waitDone := make(chan struct{})
	go func() {
		childTG.WaitExited()
		close(waitDone)
	}()

	// While Task.Clone is paused in PointClone (after NewTask publication,
	// before deferred nt.Start), WaitExited must stay blocked.
	select {
	case <-waitDone:
		t.Fatal("childTG.WaitExited() returned before cloned child started")
	case <-time.After(100 * time.Millisecond):
	}

	// Release Task.Clone. Deferred nt.Start must acquire the child's own
	// liveGoroutines count before Clone's deferred Done() runs, so WaitExited
	// stays blocked while /bin/sleep 60 is running.
	sink.unblock()
	deadline := time.Now().Add(5 * time.Second)
	for childTG.Leader().GoroutineID() == 0 {
		select {
		case <-waitDone:
			t.Fatal("childTG.WaitExited() returned while cloned child was starting")
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for cloned child goroutine to start")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-waitDone:
		t.Fatal("childTG.WaitExited() returned while cloned child was still running")
	case <-time.After(100 * time.Millisecond):
	}

	// Killing the container must allow WaitExited to complete (verifying the
	// temporary liveGoroutines count was released).
	if err := l.signalAllProcesses("foo", int32(linux.SIGKILL)); err != nil {
		t.Fatalf("signalAllProcesses(SIGKILL): %v", err)
	}
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("childTG.WaitExited() did not return after SIGKILL")
	}
}

// startTestResumeOp installs an active test resumeOp on l.
func startTestResumeOp(l *Loader) *resumeOp {
	op := &resumeOp{done: make(chan struct{})}
	l.mu.Lock()
	l.resumeOp = op
	l.mu.Unlock()
	return op
}

// TestWaitResumeBlocksUntilFinished checks wait ordering and error replay.
func TestWaitResumeBlocksUntilFinished(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &Loader{}
		if err := l.waitResume(); err != nil {
			t.Fatalf("waitResume() before start = %v, want nil", err)
		}

		// Start an active op and block a waiter on it.
		op := startTestResumeOp(l)
		waitErr := make(chan error, 1)
		go func() {
			waitErr <- l.waitResume()
		}()
		synctest.Wait()
		select {
		case err := <-waitErr:
			t.Fatalf("waitResume() returned before finish: %v", err)
		default:
		}

		// Complete the op with an error and verify both waiter and replay see it.
		wantErr := fmt.Errorf("resume failed")
		op.finish(wantErr)

		if err := <-waitErr; err != wantErr {
			t.Fatalf("waitResume() while running = %v, want %v", err, wantErr)
		}
		if err := l.waitResume(); err != wantErr {
			t.Fatalf("waitResume() after completion = %v, want %v", err, wantErr)
		}
	})
}

// TestWaitResumeBindsToArrivalAttempt keeps A's waiter isolated from B.
func TestWaitResumeBindsToArrivalAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &Loader{}
		opA := startTestResumeOp(l)

		// Start A's waiter and checkpoint B while checkpoint A is active.
		waitA := make(chan error, 1)
		go func() {
			waitA <- l.waitResume()
		}()
		waitB := make(chan error, 1)
		go func() {
			waitB <- l.waitResumeForSave()
		}()
		synctest.Wait()
		select {
		case err := <-waitA:
			t.Fatalf("waitResume() returned before A finished: %v", err)
		case err := <-waitB:
			t.Fatalf("waitResumeForSave() returned before A finished: %v", err)
		default:
		}

		// Finish A and install an already failed B under l.mu atomically.
		errB := fmt.Errorf("resume B failed")
		opB := &resumeOp{done: make(chan struct{})}
		opB.finish(errB)
		l.mu.Lock()
		opA.finish(nil /* err */)
		l.resumeOp = opB
		l.mu.Unlock()

		// A's waiter must receive A's nil result, while new waiters see B's error.
		if err := <-waitB; err != nil {
			t.Fatalf("waitResumeForSave(B) = %v, want nil", err)
		}
		if err := <-waitA; err != nil {
			t.Fatalf("waitResume(A) = %v, want nil", err)
		}
		if err := l.waitResume(); err != errB {
			t.Fatalf("waitResume(B) = %v, want %v", err, errB)
		}
	})
}

// TestWaitResumeDestroyKeepsPriorError keeps prior errors on destroy.
func TestWaitResumeDestroyKeepsPriorError(t *testing.T) {
	l := &Loader{}
	op := startTestResumeOp(l)
	wantErr := fmt.Errorf("resume failed")
	op.finish(wantErr)

	l.mu.Lock()
	l.resumeDisabled = true
	l.mu.Unlock()
	if err := l.waitResume(); err != wantErr {
		t.Fatalf("waitResume() = %v, want %v", err, wantErr)
	}
	if err := l.waitResumeForSave(); err != wantErr {
		t.Fatalf("waitResumeForSave() = %v, want %v", err, wantErr)
	}
}

// TestWaitResumeDestroyWhenNoResumes rejects new saves after destroy.
func TestWaitResumeDestroyWhenNoResumes(t *testing.T) {
	l := &Loader{}
	l.mu.Lock()
	l.resumeDisabled = true
	l.mu.Unlock()
	if err := l.waitResume(); err != nil {
		t.Fatalf("waitResume() = %v, want nil", err)
	}
	if err := l.waitResumeForSave(); err != errLoaderDestroyed {
		t.Fatalf("waitResumeForSave() = %v, want %v", err, errLoaderDestroyed)
	}
	l.saveMu.Lock()
	err := l.startAsyncResume()
	l.saveMu.Unlock()
	if err != errLoaderDestroyed {
		t.Fatalf("startAsyncResume() = %v, want %v", err, errLoaderDestroyed)
	}
}

// TestWaitResumeForSaveDestroyedWhileWaiting rejects save on destroy.
func TestWaitResumeForSaveDestroyedWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &Loader{}
		op := startTestResumeOp(l)

		// Block a queued save on the active resume op.
		waitErr := make(chan error, 1)
		go func() {
			waitErr <- l.waitResumeForSave()
		}()
		synctest.Wait()
		select {
		case err := <-waitErr:
			t.Fatalf("waitResumeForSave() returned before finish: %v", err)
		default:
		}

		// Simulate Destroy while save is queued, then finish op with nil.
		l.mu.Lock()
		l.resumeDisabled = true
		l.mu.Unlock()
		op.finish(nil /* err */)

		if err := <-waitErr; err != errLoaderDestroyed {
			t.Fatalf("waitResumeForSave() = %v, want %v", err, errLoaderDestroyed)
		}
	})
}

// startTestLoader boots a minimal Loader with no root container.
func startTestLoader(t *testing.T) (*Loader, func()) {
	t.Helper()
	log.SetLevel(log.Warning)
	t.Cleanup(func() { log.SetLevel(log.Debug) })

	conf := testConfig()
	sock := fmt.Sprintf("\x00loader-test.%010d", rand.Int())
	fd, err := server.CreateSocket(sock)
	if err != nil {
		t.Fatalf("CreateSocket: %v", err)
	}
	l, err := New(Args{
		ID:               "foo",
		Spec:             &specs.Spec{},
		Conf:             conf,
		ControllerFD:     fd,
		DevGoferFD:       -1,
		NumCPU:           2,
		PodInitConfigFD:  -1,
		ExecFD:           -1,
		ProcSelfFD:       procSelfFD,
		RootfsUpperTarFD: -1,
		CPUDMALatencyFD:  -1,
		NoRootContainer:  true,
	})
	if err != nil {
		unix.Close(fd)
		t.Fatalf("New: %v", err)
	}
	go func() { <-l.ctrl.manager.startResultChan }()
	if err := l.Run(); err != nil {
		l.Destroy()
		t.Fatalf("Run: %v", err)
	}
	return l, func() {
		l.noRootContainer.stop()
		l.WaitExit()
		l.Destroy()
	}
}

// TestResumeCheckpointGenRace checks CheckpointGen across saves.
func TestResumeCheckpointGenRace(t *testing.T) {
	l, stop := startTestLoader(t)
	defer stop()

	const iterations = 40
	for i := 0; i < iterations; i++ {
		saveOpts := state.SaveOpts{Resume: true, Destination: io.Discard}
		err := l.saveWithOpts(&saveOpts, &controlapi.SaveRestoreExecOpts{})
		_ = saveOpts.Close()
		if err != nil {
			t.Fatalf("save %d failed: %v", i, err)
		}
	}
	if err := l.waitResume(); err != nil {
		t.Fatalf("waitResume() = %v, want nil", err)
	}
	if got := l.k.CheckpointGen().Count; got != iterations {
		t.Fatalf("CheckpointGen().Count = %d, want %d", got, iterations)
	}
}

// TestSaveWithOptsAfterRestoreFailed checks saves fail after restore errors.
func TestSaveWithOptsAfterRestoreFailed(t *testing.T) {
	l, stop := startTestLoader(t)
	defer stop()

	wantErr := fmt.Errorf("restore failed")
	l.mu.Lock()
	l.state = restoreFailed
	l.restoreErr = wantErr
	l.mu.Unlock()

	saveOpts := state.SaveOpts{Resume: true, Destination: io.Discard}
	err := l.saveWithOpts(&saveOpts, &controlapi.SaveRestoreExecOpts{})
	_ = saveOpts.Close()
	if err != wantErr {
		t.Fatalf("early restoreFailed saveWithOpts() = %v, want %v", err, wantErr)
	}

	// Simulate mid-restore failure with an uninitialized Kernel.
	origK := l.k
	l.k = &kernel.Kernel{Platform: origK.Platform}
	defer func() { l.k = origK }()

	saveOpts = state.SaveOpts{Resume: true, Destination: io.Discard}
	err = l.saveWithOpts(&saveOpts, &controlapi.SaveRestoreExecOpts{})
	_ = saveOpts.Close()
	if err != wantErr {
		t.Fatalf("mid-restoreFailed saveWithOpts() = %v, want %v", err, wantErr)
	}
}

// testCtrlStopper signals when the control server begins stopping.
type testCtrlStopper struct {
	stopped chan struct{}
}

// Stop implements urpc.Stopper.
func (s *testCtrlStopper) Stop() {
	close(s.stopped)
}

// TestSaveWithOptsRestoringUnstartedFailsFast checks restoringUnstarted fails.
func TestSaveWithOptsRestoringUnstartedFailsFast(t *testing.T) {
	l, stop := startTestLoader(t)
	defer stop()

	l.mu.Lock()
	l.state = restoringUnstarted
	l.mu.Unlock()

	saveOpts := state.SaveOpts{Resume: true, Destination: io.Discard}
	err := l.saveWithOpts(&saveOpts, &controlapi.SaveRestoreExecOpts{})
	_ = saveOpts.Close()
	if err == nil || !strings.Contains(err.Error(), "cannot checkpoint sandbox in state restoringUnstarted") {
		t.Fatalf("saveWithOpts() = %v, want restoringUnstarted state error", err)
	}
}

// TestDestroyWaitsForResumeAndKeepsError checks Destroy waits for resume.
func TestDestroyWaitsForResumeAndKeepsError(t *testing.T) {
	l, _ := startTestLoader(t)

	// Stop the loader's tasks before Destroy runs k.Release().
	l.noRootContainer.stop()
	l.WaitExit()

	// Simulate an active background resume. Only Destroy receives from
	// op.done, so a send on it completes only while Destroy waits for it.
	wantErr := fmt.Errorf("resume failed")
	op := startTestResumeOp(l)
	op.err = wantErr

	// Observe ctrl.stop() running before Destroy waits for the resume.
	ctrlStopped := make(chan struct{})
	l.ctrl.srv.Register(&testCtrlStopper{stopped: ctrlStopped})

	destroyDone := make(chan struct{})
	go func() {
		l.Destroy()
		close(destroyDone)
	}()
	<-ctrlStopped

	select {
	case op.done <- struct{}{}:
	case <-destroyDone:
		t.Fatal("Destroy() returned before background resume exited")
	}
	<-destroyDone

	// Destroy keeps the resume error.
	close(op.done)
	if got := l.waitResume(); got != wantErr {
		t.Fatalf("waitResume() after Destroy = %v, want %v", got, wantErr)
	}
}

// TestWaitRestoreIfInProgressBlocksOnRestoringStarted checks restore wait.
func TestWaitRestoreIfInProgressBlocksOnRestoringStarted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &Loader{state: restoringStarted}
		l.restoreDone = sync.NewCond(&l.mu)
		// Skip background heap release goroutine since l.k is nil in this unit test.
		l.startupHeapReleasePending.Store(true)
		cm := &containerManager{l: l}

		waitErr := make(chan error, 1)
		go func() {
			waitErr <- l.waitRestoreIfInProgress()
		}()
		synctest.Wait()
		select {
		case err := <-waitErr:
			t.Fatalf("waitRestoreIfInProgress() returned before restore done: %v", err)
		default:
		}

		// Completing restore wakes the waiter with nil.
		cm.onRestoreDone(sentryapi.Savings{})
		if err := <-waitErr; err != nil {
			t.Fatalf("waitRestoreIfInProgress() = %v, want nil", err)
		}
	})
}

// TestRejectedCallClosesFDParkingSocket checks that `StartRoot` and `Restore`
// close the FD parking socket of a call that they reject after the Sentry has
// sent its FDs.
func TestRejectedCallClosesFDParkingSocket(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()
	l.parkedFDs.send()
	l.mu.Lock()
	l.state = started
	l.mu.Unlock()
	for name, call := range map[string]func(socket *os.File) error{
		"StartRoot": func(socket *os.File) error {
			var args sentryapi.StartRootArgs
			args.Files = []*os.File{socket}
			return l.ctrl.manager.StartRoot(&args, nil)
		},
		"Restore": func(socket *os.File) error {
			opts := sentryapi.RestoreOpts{HaveFDParkingSocket: true}
			opts.Files = []*os.File{socket}
			return l.ctrl.manager.Restore(&opts, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				t.Fatalf("cannot create socket pair: %v", err)
			}
			sidecarEnd := os.NewFile(uintptr(fds[1]), "socket")
			defer sidecarEnd.Close()
			socket := os.NewFile(uintptr(fds[0]), "socket")
			if err := call(socket); err == nil {
				t.Fatalf("call succeeded in a started sandbox")
			}
			expectEOF(t, sidecarEnd)
			runtime.KeepAlive(socket) // Keep open until then
		})
	}
}

// TestLocalRestoreReadersTakeFilesInOrder checks that the readers of local
// checkpoint files take their files from the front of the `Restore` files,
// in order, and leave the files that follow.
func TestLocalRestoreReadersTakeFilesInOrder(t *testing.T) {
	for _, havePagesFile := range []bool{false, true} {
		t.Run(fmt.Sprintf("HavePagesFile=%t", havePagesFile), func(t *testing.T) {
			dir := t.TempDir()
			open := func(name string) *os.File {
				t.Helper()
				filePath := filepath.Join(dir, name)
				if err := os.WriteFile(filePath, []byte(name), 0600); err != nil {
					t.Fatalf("cannot write %s: %v", name, err)
				}
				f, err := os.Open(filePath)
				if err != nil {
					t.Fatalf("cannot open %s: %v", name, err)
				}
				t.Cleanup(func() { f.Close() })
				return f
			}
			next := open("next")
			opts := sentryapi.RestoreOpts{HavePagesFile: havePagesFile}
			opts.Files = []*os.File{open("state")}
			if havePagesFile {
				opts.Files = append(opts.Files, open("metadata"), open("pages"))
			}
			opts.Files = append(opts.Files, next)
			stateFile, pagesMetadata, pagesFile, err := getRestoreReaders(&opts, 1 /* cpus */)
			if err != nil {
				t.Fatalf("getRestoreReaders() = %v", err)
			}
			defer stateFile.Close()
			if len(opts.Files) != 1 || opts.Files[0] != next {
				t.Errorf("getRestoreReaders left %d files, expected the file after the checkpoint files only", len(opts.Files))
			}
			expectContent := func(r io.Reader, want string) {
				t.Helper()
				if got, err := io.ReadAll(r); err != nil || string(got) != want {
					t.Errorf("read (%q, %v), want %q", got, err, want)
				}
			}
			expectContent(stateFile, "state")
			if (pagesMetadata != nil) != havePagesFile || (pagesFile != nil) != havePagesFile {
				t.Fatalf("pages readers (%v, %v), want them only with a pages file", pagesMetadata != nil, pagesFile != nil)
			}
			if havePagesFile {
				defer pagesMetadata.Close()
				defer pagesFile.Close()
				expectContent(pagesMetadata, "metadata")
			}
		})
	}
}

// TestCheckpointGoferRestoreReaderTakesItsFile checks that the reader of a
// checkpoint gofer takes one file from the front of the `Restore` files, and
// leaves the file that follows.
func TestCheckpointGoferRestoreReaderTakesItsFile(t *testing.T) {
	dir := t.TempDir()
	var files []*os.File
	for _, name := range []string{"not a socket", "next"} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("cannot create %s: %v", name, err)
		}
		defer f.Close()
		files = append(files, f)
	}
	opts := sentryapi.RestoreOpts{UseCheckpointGofer: true}
	opts.Files = files
	if _, _, _, err := getRestoreReaders(&opts, 1 /* cpus */); err == nil {
		t.Fatalf("getRestoreReaders succeeded with a file that is not a socket")
	}
	if len(opts.Files) != 1 || opts.Files[0] != files[1] {
		t.Errorf("getRestoreReaders left %d files, expected the file after the checkpoint gofer socket only", len(opts.Files))
	}
}

// TestRestoreTakesFDParkingSocket checks that `Restore` takes the FD parking
// socket out of its files, even if the restore later fails.
func TestRestoreTakesFDParkingSocket(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("error creating loader: %v", err)
	}
	defer l.Destroy()
	defer cleanup()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create socket pair: %v", err)
	}
	state, err := os.CreateTemp(t.TempDir(), "state")
	if err != nil {
		t.Fatalf("cannot create state file: %v", err)
	}
	opts := sentryapi.RestoreOpts{HaveFDParkingSocket: true}
	opts.Files = []*os.File{os.NewFile(uintptr(fds[0]), "socket"), state}
	if err := l.ctrl.manager.Restore(&opts, nil); err == nil {
		t.Fatalf("restoring from an empty state file succeeded")
	}
	if len(opts.Files) != 0 {
		t.Errorf("Restore left %d files, expected it to take the socket and the state file", len(opts.Files))
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer r.Close()
	l.parkedFDs.add(int(w.Fd()))
	w.Close()
	l.parkedFDs.send()
	expectOpen(t, r)
	unix.Close(fds[1])
	expectEOF(t, r)
}
