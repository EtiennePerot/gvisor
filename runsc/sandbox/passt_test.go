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

package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	netgofer "gvisor.dev/gvisor/runsc/gofer/net"
)

const (
	// childRoleEnv selects the role of a child process of the tests. See
	// init.
	childRoleEnv = "SANDBOX_TEST_CHILD_ROLE"

	// childPIDFileEnv is the path of the file where the fake passt writes the
	// PID of its daemon.
	childPIDFileEnv = "SANDBOX_TEST_CHILD_PID_FILE"

	// childEOFFileEnv is the path of the file that the fake passt daemon
	// creates when it reads EOF on the passt socket.
	childEOFFileEnv = "SANDBOX_TEST_CHILD_EOF_FILE"

	// childVersionEnv is the version that the fake passt prints for
	// --version.
	childVersionEnv = "SANDBOX_TEST_CHILD_VERSION"

	// childVersionPTYOnlyEnv, when non-empty, makes the fake passt exit 0 with
	// empty stdout when stdout is not a TTY (simulating passt releases that
	// call _exit() without flushing buffered stdout).
	childVersionPTYOnlyEnv = "SANDBOX_TEST_CHILD_VERSION_PTY_ONLY"

	// childCgroupMarkerEnv is the path of a file that must exist when the fake
	// passt starts (see joinCountingCgroup).
	childCgroupMarkerEnv = "SANDBOX_TEST_CHILD_CGROUP_MARKER"

	// Child roles. The passt roles act as the passt binary that startPasst
	// runs. roleNetgofer acts as the netgofer binary that startProxy runs.
	rolePasstOK      = "passt-ok"      // Writes a greeting to the socket and exits.
	rolePasstDaemon  = "passt-daemon"  // Like passt-ok, but leaves a daemon running.
	rolePasstFail    = "passt-fail"    // Prints an error and exits with status 1.
	rolePasstHang    = "passt-hang"    // Does not exit before the start timeout.
	rolePasstVersion = "passt-version" // Prints childVersionEnv for --version.
	roleDaemon       = "daemon"        // The daemon that passt-daemon starts.
	roleNetgofer     = "netgofer"

	// fakePasstVersionHang, as childVersionEnv, makes passt-version hang.
	fakePasstVersionHang = "hang"

	// fakePasstVersionEmpty, as childVersionEnv, makes passt-version exit 0
	// without writing to stdout.
	fakePasstVersionEmpty = "empty"

	// fakePasstGreeting is written by the fake passt to its socket.
	fakePasstGreeting = "hello from fake passt"

	// fakeNetgoferAck is written by the fake netgofer to the sentry socket.
	fakeNetgoferAck = "netgofer-passt-ok"

	// Exceeds Linux PID_MAX_LIMIT (4194304) so it cannot collide with a live PID.
	unusedPID = 99999999
)

// init dispatches re-exec'd fake passt/netgofer children before any test
// harness parses argv (some harnesses parse flags before TestMain runs, and
// runsc passes passt/netgofer flags).
func init() {
	if role := os.Getenv(childRoleEnv); role != "" {
		runChild(role)
	}
}

func TestMain(m *testing.M) {
	// Make the sidecar lookup return the test binary as netgofer. The lookup
	// result is cached, so the directory must exist for the whole test run.
	sidecarDir, err := os.MkdirTemp("", "sandbox-test-sidecars-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "MkdirTemp failed: %v\n", err)
		os.Exit(1)
	}
	exe, err := os.Executable()
	if err == nil {
		err = os.Symlink(exe, filepath.Join(sidecarDir, "runsc-netgofer"))
	}
	if err == nil {
		err = os.Setenv("GVISOR_SIDECAR_BINARIES_DIR", sidecarDir)
	}
	if err != nil {
		_ = os.RemoveAll(sidecarDir)
		fmt.Fprintf(os.Stderr, "setting up the fake netgofer failed: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(sidecarDir)
	os.Exit(code)
}

// childFatalf prints a message and exits a child process with status 2.
func childFatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "test child: "+format+"\n", args...)
	os.Exit(2)
}

// runChild runs a child role. It does not return.
func runChild(role string) {
	switch role {
	case roleNetgofer:
		runFakeNetgofer()
	case roleDaemon:
		runFakePasstDaemon()
	}

	// The other roles act as passt. Check how startPasst started the process.
	if os.Args[0] != "passt" {
		childFatalf("argv[0] = %q, want \"passt\"", os.Args[0])
	}
	if dir, err := os.Getwd(); err != nil || dir != "/" {
		childFatalf("working directory = %q (err=%v), want \"/\"", dir, err)
	}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SANDBOX_TEST_CHILD_") {
			childFatalf("environment has %q, want only the test variables", kv)
		}
	}
	if sid, err := unix.Getsid(0); err != nil || sid != os.Getpid() {
		childFatalf("session ID = %d (err=%v), want %d: passt must run in its own session", sid, err, os.Getpid())
	}
	checkFakePasstSockets(role)
	if role == rolePasstVersion {
		runFakePasstVersion()
	}
	if !slices.Equal(os.Args[1:], passtArgs(3)) {
		childFatalf("args = %q, want %q", os.Args[1:], passtArgs(3))
	}
	switch role {
	case rolePasstOK, rolePasstDaemon:
		if marker := os.Getenv(childCgroupMarkerEnv); marker != "" {
			if _, err := os.Stat(marker); err != nil {
				childFatalf("cgroup marker %q missing during passt start: %v", marker, err)
			}
		}
		sock := os.NewFile(3, "passt")
		if _, err := sock.Write([]byte(fakePasstGreeting)); err != nil {
			childFatalf("writing the greeting: %v", err)
		}
		if role == rolePasstDaemon {
			startFakePasstDaemon(sock)
		}
		fmt.Fprintln(os.Stderr, "fake passt: initialized")
		os.Exit(0)
	case rolePasstFail:
		fmt.Fprintln(os.Stderr, "fake passt: setup failed")
		os.Exit(1)
	case rolePasstHang:
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	childFatalf("unknown role %q", role)
}

func checkFakePasstSockets(role string) {
	expectedFDs := []int{1, 2}
	if role != rolePasstVersion {
		expectedFDs = append(expectedFDs, 3)
	}
	allowStdoutPTY := role == rolePasstVersion && os.Getenv(childVersionPTYOnlyEnv) != ""
	allowed := make(map[string]bool, len(expectedFDs))
	for _, fd := range expectedFDs {
		allowed[strconv.Itoa(fd)] = true
		if fd == 1 && allowStdoutPTY {
			if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
				continue
			}
		}
		dom, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
		if err != nil || dom != unix.AF_UNIX {
			childFatalf("FD %d SO_DOMAIN = %d (err=%v), want AF_UNIX", fd, dom, err)
		}
		typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || typ != unix.SOCK_STREAM {
			childFatalf("FD %d SO_TYPE = %d (err=%v), want SOCK_STREAM", fd, typ, err)
		}
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		childFatalf("reading /proc/self/fd: %v", err)
	}
	for _, e := range entries {
		target, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err == nil && strings.HasPrefix(target, "socket:") && !allowed[e.Name()] {
			childFatalf("FD %s is %s: runsc must not pass this socket to passt", e.Name(), target)
		}
	}
}

func runFakePasstVersion() {
	if !slices.Equal(os.Args[1:], []string{"--version"}) {
		childFatalf("args = %q, want [--version]", os.Args[1:])
	}
	if os.Getenv(childVersionPTYOnlyEnv) != "" {
		if _, err := unix.IoctlGetTermios(1, unix.TCGETS); err != nil {
			// Emit a stderr warning while leaving stdout empty so tests also
			// verify stderr output does not suppress the PTY retry.
			fmt.Fprintln(os.Stderr, "fake passt: warning")
			os.Exit(0)
		}
	}
	switch version := os.Getenv(childVersionEnv); version {
	case "":
		fmt.Fprintln(os.Stderr, "fake passt: no version")
		os.Exit(1)
	case fakePasstVersionEmpty:
		os.Exit(0)
	case fakePasstVersionHang:
		time.Sleep(30 * time.Second)
	default:
		fmt.Fprintln(os.Stderr, "fake passt: warning")
		// Write directly to FD 1 (matching C stdio) so Go's netpoller does not
		// retry EAGAIN on an O_NONBLOCK PTY when testing long output.
		_, _ = unix.Write(1, []byte(fmt.Sprintf("passt %s\nCopyright Red Hat\n", version)))
	}
	os.Exit(0)
}

// startFakePasstDaemon starts the daemon of the fake passt with sock as FD 3.
// The daemon also inherits stderr, so the passt output socket stays open after
// the fake passt exits. startPasst must not wait for that socket to close.
func startFakePasstDaemon(sock *os.File) {
	exe, err := os.Executable()
	if err != nil {
		childFatalf("os.Executable: %v", err)
	}
	daemon := exec.Command(exe)
	daemon.Env = []string{
		childRoleEnv + "=" + roleDaemon,
		childEOFFileEnv + "=" + os.Getenv(childEOFFileEnv),
	}
	daemon.Stderr = os.Stderr
	daemon.ExtraFiles = []*os.File{sock}
	if err := daemon.Start(); err != nil {
		childFatalf("starting the daemon: %v", err)
	}
	pid := strconv.Itoa(daemon.Process.Pid)
	if err := os.WriteFile(os.Getenv(childPIDFileEnv), []byte(pid), 0600); err != nil {
		childFatalf("writing the daemon PID: %v", err)
	}
}

// runFakePasstDaemon reads the passt socket (FD 3) until the socket closes,
// then creates the file named by childEOFFileEnv. The socket closes only
// after every copy of the netgofer end of the socket pair is closed.
func runFakePasstDaemon() {
	// Do not outlive a failed test.
	time.AfterFunc(30*time.Second, func() { os.Exit(3) })
	_, _ = io.Copy(io.Discard, os.NewFile(3, "passt"))
	if err := os.WriteFile(os.Getenv(childEOFFileEnv), nil, 0600); err != nil {
		childFatalf("writing the EOF file: %v", err)
	}
	os.Exit(0)
}

// runFakeNetgofer acts as netgofer in passt mode. It checks its arguments,
// reads the greeting of the fake passt, and reports its parent-death signal
// on the sentry socket.
func runFakeNetgofer() {
	if dir, err := os.Getwd(); err != nil || dir != "/" {
		childFatalf("netgofer working directory = %q (err=%v), want \"/\"", dir, err)
	}
	i := slices.Index(os.Args, "netgofer")
	if i < 0 {
		childFatalf("no netgofer subcommand in %q", os.Args)
	}
	fdArg := func(arg, prefix string) int {
		fd, err := strconv.Atoi(strings.TrimPrefix(arg, prefix))
		if err != nil {
			childFatalf("bad argument %q", arg)
		}
		return fd
	}
	udsFD, passtFD, sawMTU := -1, -1, false
	for _, arg := range os.Args[i+1:] {
		switch {
		case arg == "--allow-loopback":
			childFatalf("unexpected --allow-loopback in passt mode")
		case arg == fmt.Sprintf("--mtu=%d", passtMTU):
			sawMTU = true
		case strings.HasPrefix(arg, "--uds-fd="):
			udsFD = fdArg(arg, "--uds-fd=")
		case strings.HasPrefix(arg, "--passt-fd="):
			passtFD = fdArg(arg, "--passt-fd=")
		}
	}
	if !sawMTU || udsFD < 0 || passtFD < 0 {
		childFatalf("missing expected arguments in %q", os.Args)
	}

	passtSock := os.NewFile(uintptr(passtFD), "passt-fd")
	buf := make([]byte, len(fakePasstGreeting))
	if _, err := io.ReadFull(passtSock, buf); err != nil || string(buf) != fakePasstGreeting {
		childFatalf("reading the greeting: err=%v got=%q", err, buf)
	}
	// Close the only netgofer copy of the socket. The fake passt daemon then
	// sees the socket close only if runsc closed its own copy.
	_ = passtSock.Close()

	pdeathsig, err := getPdeathsig()
	if err != nil {
		childFatalf("PR_GET_PDEATHSIG: %v", err)
	}
	udsSock := os.NewFile(uintptr(udsFD), "uds-fd")
	if _, err := fmt.Fprintf(udsSock, "%s pdeathsig=%d", fakeNetgoferAck, pdeathsig); err != nil {
		childFatalf("writing the ack: %v", err)
	}
	// Stay alive until the sentry socket closes or stopNetgofer stops the
	// process.
	var b [1]byte
	_, _ = udsSock.Read(b[:])
	os.Exit(0)
}

// getPdeathsig returns the parent-death signal of the calling OS thread.
//
// Preconditions: must run on the child's main thread, where exec.Cmd sets
// Pdeathsig.
func getPdeathsig() (int32, error) {
	var sig int32
	if err := unix.Prctl(unix.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&sig)), 0, 0, 0); err != nil {
		return 0, err
	}
	return sig, nil
}

// useFakePasst makes startPasst run the test binary in a passt role with the
// given extra environment. It returns the path to use as the passt binary.
func useFakePasst(t *testing.T, role string, env ...string) string {
	t.Helper()
	old := passtTestEnv
	passtTestEnv = append([]string{childRoleEnv + "=" + role}, env...)
	t.Cleanup(func() { passtTestEnv = old })
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() failed: %v", err)
	}
	return exe
}

func TestResolvePasstBinary(t *testing.T) {
	tmpDir := t.TempDir()
	existing := filepath.Join(tmpDir, "passt")
	if err := os.WriteFile(existing, nil, 0755); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", existing, err)
	}
	other := filepath.Join(tmpDir, "other-passt")
	if err := os.WriteFile(other, nil, 0755); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", other, err)
	}
	symlink := filepath.Join(tmpDir, "passt-link")
	if err := os.Symlink(existing, symlink); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	nonExec := filepath.Join(tmpDir, "passt-noexec")
	if err := os.WriteFile(nonExec, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", nonExec, err)
	}
	dirPath := filepath.Join(tmpDir, "passt-dir")
	if err := os.Mkdir(dirPath, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", dirPath, err)
	}
	missing := filepath.Join(tmpDir, "missing-passt")
	const (
		errMissing  = "install it at "
		errFlag     = "--passt-binary"
		errConflict = "cannot be combined with --netgofer"
	)
	for _, tc := range []struct {
		name     string
		conf     config.Config
		def      string
		euid     int
		sysAdmin bool
		want     string
		wantErr  string
	}{
		{name: "--rootless with CAP_SYS_ADMIN", conf: config.Config{Network: config.NetworkSandbox, Rootless: true, PasstBinary: other}, def: missing, euid: 0, sysAdmin: true, want: other},
		{name: "root", conf: config.Config{Network: config.NetworkSandbox, PasstBinary: other}, def: existing, euid: 0},
		{name: "non-root user with CAP_SYS_ADMIN", conf: config.Config{Network: config.NetworkSandbox, PasstBinary: other}, def: existing, euid: 1000, sysAdmin: true},
		{name: "root with netgofer ignores the flag", conf: config.Config{Network: config.NetworkSandbox, PasstBinary: other, Netgofer: config.NetgoferModeProxy}, def: existing, euid: 0},
		{name: "network host ignores the flag", conf: config.Config{Network: config.NetworkHost, Rootless: true, PasstBinary: missing}, def: existing, euid: 1000},
		{name: "network none ignores the flag", conf: config.Config{Network: config.NetworkNone, Rootless: true, PasstBinary: nonExec}, def: existing, euid: 1000},
		{name: "default binary", conf: config.Config{Network: config.NetworkSandbox}, def: existing, euid: 1000, want: existing},
		{name: "symlink to binary", conf: config.Config{Network: config.NetworkSandbox}, def: symlink, euid: 1000, want: symlink},
		{name: "flag over default binary", conf: config.Config{Network: config.NetworkSandbox, PasstBinary: other}, def: existing, euid: 1000, want: other},
		{name: "flag binary missing", conf: config.Config{Network: config.NetworkSandbox, PasstBinary: missing}, def: existing, euid: 1000, wantErr: errFlag},
		{name: "default binary missing", conf: config.Config{Network: config.NetworkSandbox}, def: missing, euid: 1000, wantErr: errMissing},
		{name: "default binary not executable", conf: config.Config{Network: config.NetworkSandbox, Rootless: true}, def: nonExec, euid: 0, wantErr: errMissing},
		{name: "default binary is a directory", conf: config.Config{Network: config.NetworkSandbox, Rootless: true}, def: dirPath, euid: 0, wantErr: errMissing},
		{name: "netgofer proxy", conf: config.Config{Network: config.NetworkSandbox, Rootless: true, Netgofer: config.NetgoferModeProxy}, def: existing, euid: 0, wantErr: errConflict},
		{name: "flag with netgofer proxy", conf: config.Config{Network: config.NetworkSandbox, Rootless: true, PasstBinary: other, Netgofer: config.NetgoferModeProxy}, def: existing, euid: 0, wantErr: errConflict},
		{name: "network-proxy-path", conf: config.Config{Network: config.NetworkSandbox, NetworkProxyPath: "/run/proxy.sock"}, def: existing, euid: 1000, wantErr: errConflict},
		{name: "xdp", conf: config.Config{Network: config.NetworkSandbox, Rootless: true, XDP: config.XDP{Mode: config.XDPModeNS}}, def: existing, euid: 0, wantErr: errConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolvePasstBinary(&tc.conf, tc.euid, func() bool { return tc.sysAdmin }, tc.def)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("resolvePasstBinary() = (%q, %v), want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("resolvePasstBinary() = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

func TestParsePasstRelease(t *testing.T) {
	for _, tc := range []struct {
		name     string
		out      string
		wantDate string
	}{
		{name: "upstream release", out: "warning\npasst 2024_07_26.57a21d2\nCopyright Red Hat\n", wantDate: "2024_07_26"},
		{name: "Debian package", out: "passt 0.0~git20260526.038c51e-1\n", wantDate: "2026_05_26"},
		{name: "Fedora package", out: "passt 0^20240726.g57a21d2-1.fc40.x86_64\n", wantDate: "2024_07_26"},
		{name: "Gentoo package", out: "passt 2026.10.02\n", wantDate: "2026_10_02"},
		{name: "build without a release name", out: "passt unknown version\n", wantDate: ""},
		{name: "month out of range", out: "passt 2024_13_26.57a21d2\n", wantDate: ""},
		{name: "date digits after more digits", out: "passt 0.120260526\n", wantDate: ""},
		{name: "date digits before more digits", out: "passt 0.0~git202607261\n", wantDate: ""},
		{name: "newer date after the release date", out: "passt 0.0~git20240220.1e6f92b-1+b20260101\n", wantDate: "2024_02_20"},
		{name: "date on a later line", out: "passt unknown version\nbuilt 2026_10_02\n", wantDate: ""},
		{name: "date in a later word", out: "passt 2024-06-24 2026_01_01\n", wantDate: ""},
		{name: "second version line", out: "passt 2024_06_24.1ee2eca\npasst 2026_10_02.cba3570\n", wantDate: "2024_06_24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got := parsePasstRelease([]byte(tc.out))
			if got != tc.wantDate {
				t.Errorf("parsePasstRelease(%q) date = %q, want %q", tc.out, got, tc.wantDate)
			}
		})
	}
}

func requirePTMX(t *testing.T) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		switch err {
		case unix.ENOENT, unix.EACCES, unix.EPERM, unix.ENODEV, unix.ENXIO:
			t.Skipf("/dev/ptmx unavailable in this test environment: %v", err)
		default:
			t.Fatalf("unix.Open(/dev/ptmx) failed: %v", err)
		}
	}
	_ = unix.Close(fd)
}

func TestCheckPasstVersion(t *testing.T) {
	wantMin := config.MinPasstRelease + " or newer"

	t.Run("minimum release", func(t *testing.T) {
		exe := useFakePasst(t, rolePasstVersion, childVersionEnv+"=2024_07_26.57a21d2")
		got, err := CheckPasstVersion(exe)
		if err != nil {
			t.Errorf("CheckPasstVersion() = %v, want nil", err)
		}
		if got.Path() != exe {
			t.Errorf("CheckPasstVersion().Path() = %q, want %q", got.Path(), exe)
		}
		if !got.verified(exe) {
			t.Errorf("CheckPasstVersion().verified(%q) = false, want true", exe)
		}
	})

	t.Run("release before the minimum", func(t *testing.T) {
		exe := useFakePasst(t, rolePasstVersion, childVersionEnv+"=2024_06_24.1ee2eca")
		_, err := CheckPasstVersion(exe)
		if err == nil || !strings.Contains(err.Error(), "upgrade passt") || !strings.Contains(err.Error(), wantMin) {
			t.Errorf("CheckPasstVersion() = %v, want error containing %q and %q", err, "upgrade passt", wantMin)
		}
	})

	t.Run("version command fails", func(t *testing.T) {
		_, err := CheckPasstVersion(useFakePasst(t, rolePasstVersion))
		if err == nil || !strings.Contains(err.Error(), "--version failed") || !strings.Contains(err.Error(), "fake passt: no version") {
			t.Errorf("CheckPasstVersion() = %v, want error containing %q and %q", err, "--version failed", "fake passt: no version")
		}
	})

	t.Run("long output", func(t *testing.T) {
		long := strings.Repeat("x", 16*maxPasstVersionBytes)
		_, err := CheckPasstVersion(useFakePasst(t, rolePasstVersion, childVersionEnv+"="+long))
		if err == nil || !strings.Contains(err.Error(), "cannot read the release date") || !strings.Contains(err.Error(), wantMin) {
			t.Fatalf("CheckPasstVersion() = %v, want error containing %q and %q", err, "cannot read the release date", wantMin)
		}
		if n := len(err.Error()); n < maxPasstVersionBytes || n > 2*maxPasstVersionBytes {
			t.Errorf("len(CheckPasstVersion() error) = %d, want in [%d, %d]", n, maxPasstVersionBytes, 2*maxPasstVersionBytes)
		}
	})

	t.Run("version command does not exit", func(t *testing.T) {
		old := passtVersionTimeout
		passtVersionTimeout = 250 * time.Millisecond
		t.Cleanup(func() { passtVersionTimeout = old })

		_, err := CheckPasstVersion(useFakePasst(t, rolePasstVersion, childVersionEnv+"="+fakePasstVersionHang))
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Errorf("CheckPasstVersion() = %v, want error containing %q", err, "timed out")
		}
	})

	t.Run("unknown version includes stderr", func(t *testing.T) {
		_, err := CheckPasstVersion(useFakePasst(t, rolePasstVersion, childVersionEnv+"=unknown"))
		if err == nil || !strings.Contains(err.Error(), "cannot read the release date") || !strings.Contains(err.Error(), "passt unknown") || !strings.Contains(err.Error(), "fake passt: warning") {
			t.Errorf("CheckPasstVersion() = %v, want error containing release-date error, stdout, and stderr", err)
		}
	})

	t.Run("pty fallback for buffered stdout", func(t *testing.T) {
		requirePTMX(t)
		exe := useFakePasst(t, rolePasstVersion, childVersionPTYOnlyEnv+"=1", childVersionEnv+"=0.0~git20250503.587980c-2+deb13u1")
		if _, err := CheckPasstVersion(exe); err != nil {
			t.Errorf("CheckPasstVersion() = %v, want nil", err)
		}
	})

	t.Run("pty fallback rejects old release", func(t *testing.T) {
		requirePTMX(t)
		exe := useFakePasst(t, rolePasstVersion, childVersionPTYOnlyEnv+"=1", childVersionEnv+"=2024_06_24.1ee2eca")
		_, err := CheckPasstVersion(exe)
		if err == nil || !strings.Contains(err.Error(), "upgrade passt") || !strings.Contains(err.Error(), wantMin) {
			t.Errorf("CheckPasstVersion() = %v, want error containing %q and %q", err, "upgrade passt", wantMin)
		}
	})

	t.Run("pty fallback rejects empty output", func(t *testing.T) {
		requirePTMX(t)
		exe := useFakePasst(t, rolePasstVersion, childVersionPTYOnlyEnv+"=1", childVersionEnv+"="+fakePasstVersionEmpty)
		_, err := CheckPasstVersion(exe)
		if err == nil || !strings.Contains(err.Error(), "cannot read the release date") || !strings.Contains(err.Error(), wantMin) || !strings.Contains(err.Error(), "--version: \"\"") || strings.Contains(err.Error(), "fake passt: warning") {
			t.Errorf("CheckPasstVersion() = %v, want error from empty PTY output containing %q and %q without socket stderr", err, "cannot read the release date", wantMin)
		}
	})

	t.Run("pty fallback long output", func(t *testing.T) {
		requirePTMX(t)
		long := strings.Repeat("x", 16*maxPasstVersionBytes)
		exe := useFakePasst(t, rolePasstVersion, childVersionPTYOnlyEnv+"=1", childVersionEnv+"="+long)
		_, err := CheckPasstVersion(exe)
		if err == nil || !strings.Contains(err.Error(), "cannot read the release date") || !strings.Contains(err.Error(), wantMin) {
			t.Fatalf("CheckPasstVersion() = %v, want error containing %q and %q", err, "cannot read the release date", wantMin)
		}
		if n := len(err.Error()); n < maxPasstVersionBytes || n > 2*maxPasstVersionBytes {
			t.Errorf("len(CheckPasstVersion() error) = %d, want in [%d, %d]", n, maxPasstVersionBytes, 2*maxPasstVersionBytes)
		}
	})

	t.Run("pty fallback times out", func(t *testing.T) {
		requirePTMX(t)
		old := passtVersionTimeout
		passtVersionTimeout = 250 * time.Millisecond
		t.Cleanup(func() { passtVersionTimeout = old })

		exe := useFakePasst(t, rolePasstVersion, childVersionPTYOnlyEnv+"=1", childVersionEnv+"="+fakePasstVersionHang)
		_, err := CheckPasstVersion(exe)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Errorf("CheckPasstVersion() = %v, want error containing %q", err, "timed out")
		}
	})
}

func TestReadNonblocking(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("unix.Socketpair() failed: %v", err)
	}
	defer unix.Close(fds[1])

	const (
		totalBytes = 6000
		maxBytes   = 5000
	)
	data := make([]byte, totalBytes)
	for i := range data {
		data[i] = byte(i)
	}
	if _, err := unix.Write(fds[1], data); err != nil {
		_ = unix.Close(fds[0])
		t.Fatalf("unix.Write() failed: %v", err)
	}
	got := readNonblocking(fds[0], maxBytes)
	if !bytes.Equal(got, data[:maxBytes]) {
		t.Errorf("len(readNonblocking()) = %d, want %d matching bytes", len(got), maxBytes)
	}
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Errorf("F_GETFD after readNonblocking() = %v, want EBADF", err)
	}
}

func TestCheckedPasstBinaryVerified(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace func(t *testing.T, target string)
		want    bool
	}{
		{name: "unchanged", replace: func(*testing.T, string) {}, want: true},
		{name: "overwritten in place", replace: func(t *testing.T, target string) {
			if err := os.WriteFile(target, []byte("new passt"), 0755); err != nil {
				t.Fatalf("os.WriteFile(%q) failed: %v", target, err)
			}
		}},
		{name: "symlink target renamed over", replace: func(t *testing.T, target string) {
			newFile := target + ".new"
			if err := os.WriteFile(newFile, []byte("passt"), 0755); err != nil {
				t.Fatalf("os.WriteFile(%q) failed: %v", newFile, err)
			}
			if err := os.Rename(newFile, target); err != nil {
				t.Fatalf("os.Rename(%q, %q) failed: %v", newFile, target, err)
			}
		}},
		{name: "removed", replace: func(t *testing.T, target string) {
			if err := os.Remove(target); err != nil {
				t.Fatalf("os.Remove(%q) failed: %v", target, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "passt-real")
			if err := os.WriteFile(target, []byte("passt"), 0755); err != nil {
				t.Fatalf("os.WriteFile(%q) failed: %v", target, err)
			}
			// The checked path is a symlink, as with distribution alternatives.
			path := filepath.Join(dir, "passt")
			if err := os.Symlink(target, path); err != nil {
				t.Fatalf("os.Symlink() failed: %v", err)
			}
			file, err := statPasstFile(path)
			if err != nil {
				t.Fatalf("statPasstFile(%q) failed: %v", path, err)
			}
			checked := CheckedPasstBinary{path: path, file: file}
			tc.replace(t, target)
			if got := checked.verified(path); got != tc.want {
				t.Errorf("verified(%q) = %v, want %v", path, got, tc.want)
			}
		})
	}
}

func TestCreateSandboxProcessChecksPasstVersion(t *testing.T) {
	const (
		oldVersion = childVersionEnv + "=2024_06_24.1ee2eca"
		minVersion = childVersionEnv + "=2024_07_26.57a21d2"
	)
	for _, tc := range []struct {
		name         string
		version      string
		network      config.NetworkType
		checkedSame  bool
		replaced     bool
		checkedOther string
		wantOld      bool
		wantSetPath  bool
	}{
		{name: "old passt", version: oldVersion, network: config.NetworkSandbox, wantOld: true},
		{name: "supported passt", version: minVersion, network: config.NetworkSandbox, wantSetPath: true},
		{name: "old passt without passt mode", version: oldVersion, network: config.NetworkNone},
		{name: "already checked passt skips version check", version: oldVersion, network: config.NetworkSandbox, checkedSame: true, wantSetPath: true},
		{name: "different checked passt still checks version", version: oldVersion, network: config.NetworkSandbox, checkedOther: "/other/passt", wantOld: true},
		{name: "replaced checked passt still checks version", version: oldVersion, network: config.NetworkSandbox, checkedSame: true, replaced: true, wantOld: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := passtTestConf()
			conf.Network = tc.network
			conf.RootDir = t.TempDir()
			conf.PasstBinary = useFakePasst(t, rolePasstVersion, tc.version)
			var checked CheckedPasstBinary
			if tc.checkedSame || tc.checkedOther != "" {
				// The checked path and the file it named: the fake passt,
				// unless the row checked another path or replaced the file.
				checkedPath, checkedFile := conf.PasstBinary, conf.PasstBinary
				if tc.checkedOther != "" {
					checkedPath = tc.checkedOther
				}
				if tc.replaced {
					checkedFile = filepath.Join(t.TempDir(), "old-passt")
					if err := os.WriteFile(checkedFile, nil, 0755); err != nil {
						t.Fatalf("os.WriteFile(%q) failed: %v", checkedFile, err)
					}
				}
				file, err := statPasstFile(checkedFile)
				if err != nil {
					t.Fatalf("statPasstFile(%q) failed: %v", checkedFile, err)
				}
				checked = CheckedPasstBinary{path: checkedPath, file: file}
			}
			s := &Sandbox{ID: "test-create-passt"}
			// The test sidecar directory has no sentry binary, so
			// createSandboxProcess fails after the passt check without starting
			// a sandbox process.
			err := s.createSandboxProcess(conf, &Args{
				ID:                 s.ID,
				Spec:               &specs.Spec{Process: &specs.Process{}},
				CheckedPasstBinary: checked,
			})
			if err == nil {
				t.Fatal("createSandboxProcess() succeeded, want error")
			}
			wantPasst := ""
			if tc.wantSetPath {
				wantPasst = conf.PasstBinary
			}
			if s.PasstBinary != wantPasst {
				t.Errorf("s.PasstBinary = %q, want %q", s.PasstBinary, wantPasst)
			}
			if tc.wantOld {
				if !strings.Contains(err.Error(), "upgrade passt") {
					t.Errorf("createSandboxProcess() = %v, want error containing %q", err, "upgrade passt")
				}
			} else if strings.Contains(err.Error(), "passt") {
				t.Errorf("createSandboxProcess() = %v, want non-passt failure after passt check", err)
			}
		})
	}
}

func TestPasstArgs(t *testing.T) {
	// The address, netmask and gateway must match the sandbox eth0
	// configuration (see TestPasstLinksAndRoutes). The other flags keep the
	// sandbox away from host loopback, inbound ports, and host DNS.
	want := []string{
		"--fd", "7",
		"--one-off",
		"--ipv4-only",
		"--address", "10.0.2.15",
		"--netmask", "24",
		"--gateway", "10.0.2.2",
		"--mac-addr", "02:02:02:02:02:03",
		"--no-map-gw",
		"--tcp-ports", "none",
		"--udp-ports", "none",
		"--no-dhcp",
		"--no-dhcp-dns",
		"--no-dhcp-search",
		"--dns", "none",
		"--search", "none",
		"--quiet",
	}
	if got := passtArgs(7); !slices.Equal(got, want) {
		t.Errorf("passtArgs(7) = %q, want %q", got, want)
	}
}

func TestPasstMACMatchesNetgofer(t *testing.T) {
	mac, err := net.ParseMAC(passtMAC)
	if err != nil {
		t.Fatalf("net.ParseMAC(%q) failed: %v", passtMAC, err)
	}
	if got, want := string(mac), string(netgofer.PasstMAC); got != want {
		t.Errorf("passtMAC = %v, want netgofer.PasstMAC %v", mac, netgofer.PasstMAC)
	}
	if got, want := string(passtGuestMAC), string(netgofer.PasstGuestMAC); got != want {
		t.Errorf("passtGuestMAC = %v, want netgofer.PasstGuestMAC %v", passtGuestMAC, netgofer.PasstGuestMAC)
	}
}

func TestPasstLinksAndRoutes(t *testing.T) {
	udsFile, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("os.Open(%q) failed: %v", os.DevNull, err)
	}
	defer udsFile.Close()

	conf := &config.Config{
		GVisorGSO:          true,
		GVisorGRO:          true,
		LogPackets:         true,
		ReproduceNAT:       true,
		ReproduceNftables:  true,
		NumNetworkChannels: 1,
	}
	args := passtLinksAndRoutes(conf, false /* disableIPv6 */, true /* isRestore */, udsFile)

	if len(args.LoopbackLinks) != 1 || len(args.LoopbackLinks[0].Addresses) != 2 || !args.LoopbackLinks[0].GVisorGRO {
		t.Errorf("LoopbackLinks = %+v, want one link with IPv4+IPv6 addresses and GVisorGRO=true", args.LoopbackLinks)
	}
	if len(args.FDBasedLinks) != 1 {
		t.Fatalf("FDBasedLinks = %+v, want one link", args.FDBasedLinks)
	}
	eth0 := args.FDBasedLinks[0]
	if eth0.Name != "eth0" || !eth0.IsProxy || eth0.MTU != 65520 {
		t.Errorf("eth0 = {Name %q, IsProxy %t, MTU %d}, want {eth0, true, 65520}", eth0.Name, eth0.IsProxy, eth0.MTU)
	}
	if !slices.Equal(eth0.LinkAddress, net.HardwareAddr{0x02, 0x02, 0x02, 0x02, 0x02, 0x02}) {
		t.Errorf("eth0.LinkAddress = %v, want 02:02:02:02:02:02", eth0.LinkAddress)
	}
	if eth0.GVisorGSOEnabled || eth0.GSOMaxSize != 0 || eth0.GVisorGRO {
		t.Errorf("eth0 GSO/GRO = {GSO %t, MaxSize %d, GRO %t}, want {false, 0, false}",
			eth0.GVisorGSOEnabled, eth0.GSOMaxSize, eth0.GVisorGRO)
	}
	if len(eth0.Addresses) != 1 || eth0.Addresses[0] != netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 2, 15}), 24) {
		t.Errorf("eth0.Addresses = %+v, want 10.0.2.15/24", eth0.Addresses)
	}
	if len(eth0.Routes) != 1 || eth0.Routes[0].Destination != netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 2, 0}), 24) {
		t.Errorf("eth0.Routes = %+v, want 10.0.2.0/24", eth0.Routes)
	}
	gw := args.Defaultv4Gateway
	if gw.Name != "eth0" || gw.Route.Gateway != netip.AddrFrom4([4]byte{10, 0, 2, 2}) || gw.Route.Destination != netip.PrefixFrom(netip.IPv4Unspecified(), 0) {
		t.Errorf("Defaultv4Gateway = %+v, want 0.0.0.0/0 via 10.0.2.2 on eth0", gw)
	}
	if !args.LogPackets || !args.IsRestore || args.NATBlob || args.PCAP {
		t.Errorf("args flags = {LogPackets %t, IsRestore %t, NATBlob %t, PCAP %t}, want {true, true, false, false}",
			args.LogPackets, args.IsRestore, args.NATBlob, args.PCAP)
	}
	if len(args.FilePayload.Files) != 1 || args.FilePayload.Files[0] != udsFile {
		t.Errorf("FilePayload.Files = %v, want [udsFile]", args.FilePayload.Files)
	}

	lo := passtLinksAndRoutes(conf, true /* disableIPv6 */, false /* isRestore */, udsFile).LoopbackLinks[0]
	if len(lo.Addresses) != 1 || !lo.Addresses[0].Addr().Is4() || len(lo.Routes) != 1 || !lo.Routes[0].Destination.Addr().Is4() {
		t.Errorf("disableIPv6: lo = %+v, want one IPv4 address and one IPv4 route", lo)
	}
}

// readUntilEOF reads sock until EOF and returns the data. It fails the test
// if EOF does not arrive.
func readUntilEOF(t *testing.T, sock *os.File) string {
	t.Helper()
	dupFD, err := unix.FcntlInt(sock.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("F_DUPFD_CLOEXEC failed: %v", err)
	}
	// Set O_NONBLOCK before os.NewFile so Go registers dupFD with the netpoller.
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		t.Fatalf("SetNonblock failed: %v", err)
	}
	f := os.NewFile(uintptr(dupFD), "read-eof")
	defer f.Close()
	if err := f.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("reading socket until EOF: %v", err)
	}
	return string(data)
}

func TestStartPasst(t *testing.T) {
	if err := SetCloExeOnAllFDs(); err != nil {
		t.Fatalf("SetCloExeOnAllFDs() failed: %v", err)
	}
	sock, err := startPasst(useFakePasst(t, rolePasstOK), nil)
	if err != nil {
		t.Fatalf("startPasst() failed: %v", err)
	}
	defer sock.Close()

	soType, err := unix.GetsockoptInt(int(sock.Fd()), unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || soType != unix.SOCK_STREAM {
		t.Errorf("SO_TYPE = %d (err=%v), want SOCK_STREAM (%d)", soType, err, unix.SOCK_STREAM)
	}
	fdFlags, err := unix.FcntlInt(sock.Fd(), unix.F_GETFD, 0)
	if err != nil || fdFlags&unix.FD_CLOEXEC == 0 {
		t.Errorf("FD flags = %#x (err=%v), want FD_CLOEXEC set", fdFlags, err)
	}
	// The fake passt exited, and runsc must hold no copy of the passt end.
	if got := readUntilEOF(t, sock); got != fakePasstGreeting {
		t.Errorf("read %q from the passt socket, want %q", got, fakePasstGreeting)
	}
}

func TestStartPasstTimeout(t *testing.T) {
	if err := SetCloExeOnAllFDs(); err != nil {
		t.Fatalf("SetCloExeOnAllFDs() failed: %v", err)
	}
	old := passtStartTimeout
	passtStartTimeout = 250 * time.Millisecond
	t.Cleanup(func() { passtStartTimeout = old })

	sock, err := startPasst(useFakePasst(t, rolePasstHang), nil)
	if err == nil {
		_ = sock.Close()
		t.Fatal("startPasst() succeeded when passt did not exit, want timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("startPasst() error = %v, want error containing %q", err, "timed out")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("startPasst() error = %v, want *exec.ExitError", err)
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Errorf("wait status = %v, want SIGKILL", exitErr.ProcessState)
	}
}

func TestStartPasstFails(t *testing.T) {
	if err := SetCloExeOnAllFDs(); err != nil {
		t.Fatalf("SetCloExeOnAllFDs() failed: %v", err)
	}
	sock, err := startPasst(useFakePasst(t, rolePasstFail), nil)
	if err == nil {
		_ = sock.Close()
		t.Fatal("startPasst() succeeded, want error")
	}
	if !strings.Contains(err.Error(), "setup failed") {
		t.Errorf("startPasst() error = %v, want error containing %q", err, "setup failed")
	}
	if _, err := startPasst(filepath.Join(t.TempDir(), "missing-passt"), nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("startPasst(missing) err = %v, want os.ErrNotExist", err)
	}

	// The clone fails if the cgroup FD is not a cgroup directory.
	dirFD, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatalf("os.Open() failed: %v", err)
	}
	defer dirFD.Close()
	if _, err := startPasst(useFakePasst(t, rolePasstOK), dirFD); err == nil || !strings.Contains(err.Error(), "running ") {
		t.Errorf("startPasst(non-cgroup FD) = %v, want cmd.Start error containing %q", err, "running ")
	}
}

func (cm *containerManager) SetNetworkArgs(args *sentryapi.CreateLinksAndRoutesArgs, _ *struct{}) error {
	if cm.setNetwork != nil {
		return cm.setNetwork(args)
	}
	return nil
}

// startFakeURPCServer starts a control server that acts as the sentry. It
// calls onSet, if not nil, for each SetNetworkArgs call.
func startFakeURPCServer(t *testing.T, onSet func(*sentryapi.CreateLinksAndRoutesArgs) error) *urpc.Client {
	t.Helper()
	srvSock, cliSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair() failed: %v", err)
	}
	srv := urpc.NewServer()
	srv.Register(&containerManager{setNetwork: onSet})
	srv.StartHandling(srvSock)
	t.Cleanup(func() {
		srv.Stop(time.Second)
	})
	cli := urpc.NewClient(cliSock)
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

// peerUDSCapture records a duplicate of the sentry end of the netgofer UDS
// that setupNetwork sends over SetNetworkArgs.
type peerUDSCapture struct {
	wantFDs int
	gotPCAP bool
	peer    *os.File
}

func (c *peerUDSCapture) handle(args *sentryapi.CreateLinksAndRoutesArgs) error {
	wantFDs := c.wantFDs
	if wantFDs == 0 {
		wantFDs = 1
	}
	if len(args.FilePayload.Files) != wantFDs {
		return fmt.Errorf("got %d FDs, want %d", len(args.FilePayload.Files), wantFDs)
	}
	c.gotPCAP = args.PCAP
	dupFD, err := unix.FcntlInt(args.FilePayload.Files[0].Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("F_DUPFD_CLOEXEC failed: %w", err)
	}
	// O_NONBLOCK registers the FD with Go's netpoller so SetReadDeadline works.
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		return fmt.Errorf("SetNonblock failed: %w", err)
	}
	c.peer = os.NewFile(uintptr(dupFD), "peer-uds")
	return nil
}

func (c *peerUDSCapture) readAck() (string, error) {
	_ = c.peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.peer.SetReadDeadline(time.Time{})
	buf := make([]byte, 128)
	n, err := c.peer.Read(buf)
	return string(buf[:n]), err
}

func (c *peerUDSCapture) close() {
	if c.peer != nil {
		_ = c.peer.Close()
		c.peer = nil
	}
}

// readNetgoferAck reads the fake netgofer ack and returns the parent-death
// signal that netgofer reports.
func (c *peerUDSCapture) readNetgoferAck(t *testing.T) string {
	t.Helper()
	if c.peer == nil {
		t.Fatal("peer UDS was not sent to SetNetworkArgs")
	}
	msg, err := c.readAck()
	if err != nil {
		t.Fatalf("reading netgofer ack: %v (got %q)", err, msg)
	}
	ack, sig, ok := strings.Cut(msg, " pdeathsig=")
	if !ok || ack != fakeNetgoferAck {
		t.Fatalf("ack = %q, want %q followed by pdeathsig", msg, fakeNetgoferAck)
	}
	return sig
}

type joinCountingCgroup struct {
	cgroup.Cgroup
	marker          string
	joins, restores int
}

func (c *joinCountingCgroup) CloneIntoCgroup() (*os.File, error) {
	return nil, errors.New("no CLONE_INTO_CGROUP")
}

func (c *joinCountingCgroup) Join() (func(), error) {
	if err := os.WriteFile(c.marker, nil, 0600); err != nil {
		return nil, err
	}
	c.joins++
	return func() {
		_ = os.Remove(c.marker)
		c.restores++
	}, nil
}

func (c *joinCountingCgroup) MakePath(string) string { return "/fake" }

func passtTestConf() *config.Config {
	return &config.Config{
		Rootless:           true,
		Network:            config.NetworkSandbox,
		NumNetworkChannels: 1,
	}
}

func TestSetupNetworkPasst(t *testing.T) {
	// startProxy starts the test binary as netgofer. See init.
	t.Setenv(childRoleEnv, roleNetgofer)

	t.Run("attached", func(t *testing.T) {
		tmp := t.TempDir()
		eofFile := filepath.Join(tmp, "eof")
		pidFile := filepath.Join(tmp, "daemon.pid")
		exe := useFakePasst(t, rolePasstDaemon, childEOFFileEnv+"="+eofFile, childPIDFileEnv+"="+pidFile)
		sawEOF := false
		t.Cleanup(func() {
			if sawEOF {
				return
			}
			if b, err := os.ReadFile(pidFile); err == nil {
				if pid, err := strconv.Atoi(string(b)); err == nil && pid > 1 {
					_ = unix.Kill(pid, unix.SIGKILL)
				}
			}
		})
		conf := passtTestConf()
		s := &Sandbox{ID: "test-passt-sbx", PasstBinary: exe, attached: true}
		t.Cleanup(func() { s.stopNetgofer() })
		capture := &peerUDSCapture{}
		t.Cleanup(capture.close)
		cli := startFakeURPCServer(t, capture.handle)

		// The sandbox PID does not exist: passt mode must not use
		// /proc/<pid>/ns/net.
		if _, err := s.setupNetwork(cli, unusedPID, nil, conf, false, false); err != nil {
			t.Fatalf("setupNetwork() failed: %v", err)
		}
		if s.NetgoferPid.Load() <= 0 {
			t.Fatalf("NetgoferPid = %d, want > 0", s.NetgoferPid.Load())
		}
		if sig := capture.readNetgoferAck(t); sig != strconv.Itoa(int(unix.SIGKILL)) {
			t.Errorf("attached netgofer pdeathsig = %s, want %d (SIGKILL)", sig, unix.SIGKILL)
		}
		// The fake netgofer closed its passt socket. The fake passt daemon
		// sees that only if runsc closed its own copy (DonateAndClose).
		deadline := time.Now().Add(10 * time.Second)
		for {
			if _, err := os.Stat(eofFile); err == nil {
				sawEOF = true
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the fake passt daemon did not see the socket close: runsc may hold a copy of the netgofer passt socket")
			}
			time.Sleep(20 * time.Millisecond)
		}
		capture.close()
		s.stopNetgofer()
		if s.NetgoferPid.Load() != 0 {
			t.Errorf("after stopNetgofer(), NetgoferPid = %d, want 0", s.NetgoferPid.Load())
		}
	})

	t.Run("detached and cgroup join", func(t *testing.T) {
		cg := &joinCountingCgroup{marker: filepath.Join(t.TempDir(), "in-cgroup")}
		exe := useFakePasst(t, rolePasstOK, childCgroupMarkerEnv+"="+cg.marker)
		s := &Sandbox{ID: "test-passt-detached", PasstBinary: exe, CgroupJSON: cgroup.CgroupJSON{Cgroup: cg}}
		t.Cleanup(func() { s.stopNetgofer() })
		capture := &peerUDSCapture{}
		t.Cleanup(capture.close)
		cli := startFakeURPCServer(t, capture.handle)

		if _, err := s.setupNetwork(cli, unusedPID, nil, passtTestConf(), false, false); err != nil {
			t.Fatalf("setupNetwork() failed: %v", err)
		}
		if cg.joins != 1 || cg.restores != 1 {
			t.Errorf("cgroup joins=%d restores=%d, want 1 and 1: passt and netgofer must start in one join of the cgroup", cg.joins, cg.restores)
		}
		if sig := capture.readNetgoferAck(t); sig != "0" {
			t.Errorf("detached netgofer pdeathsig = %s, want 0", sig)
		}
	})

	t.Run("pcap", func(t *testing.T) {
		tmpDir := t.TempDir()
		exe := useFakePasst(t, rolePasstOK)
		pcapPath := filepath.Join(tmpDir, "net.pcap")
		s := &Sandbox{ID: "test-passt-pcap", PasstBinary: exe}
		t.Cleanup(func() { s.stopNetgofer() })
		capture := &peerUDSCapture{wantFDs: 2}
		t.Cleanup(capture.close)
		cli := startFakeURPCServer(t, capture.handle)
		conf := passtTestConf()
		conf.PCAP = pcapPath

		if _, err := s.setupNetwork(cli, unusedPID, nil, conf, false, false); err != nil {
			t.Fatalf("setupNetwork(PCAP) failed: %v", err)
		}
		if !capture.gotPCAP {
			t.Errorf("args.PCAP = false, want true")
		}
		capture.readNetgoferAck(t)
		fi, err := os.Stat(pcapPath)
		if err != nil {
			t.Fatalf("os.Stat(%q) failed: %v", pcapPath, err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Errorf("PCAP mode = %o, want 0600", fi.Mode().Perm())
		}

		symPath := filepath.Join(tmpDir, "sym.pcap")
		if err := os.Symlink(pcapPath, symPath); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		// Using rolePasstFail verifies PCAP opens before passt starts.
		useFakePasst(t, rolePasstFail)
		conf.PCAP = symPath
		if _, err := s.setupNetwork(cli, unusedPID, nil, conf, false, false); !errors.Is(err, unix.ELOOP) {
			t.Errorf("setupNetwork(symlink PCAP) = %v, want ELOOP", err)
		}

		fifoPath := filepath.Join(tmpDir, "fifo.pcap")
		if err := unix.Mkfifo(fifoPath, 0600); err != nil {
			t.Fatalf("unix.Mkfifo() failed: %v", err)
		}
		conf.PCAP = fifoPath
		if _, err := s.setupNetwork(cli, unusedPID, nil, conf, false, false); !errors.Is(err, unix.ENXIO) {
			t.Errorf("setupNetwork(FIFO PCAP) = %v, want ENXIO", err)
		}
	})

	t.Run("passt fails", func(t *testing.T) {
		exe := useFakePasst(t, rolePasstFail)
		cli := startFakeURPCServer(t, func(*sentryapi.CreateLinksAndRoutesArgs) error {
			t.Error("the sentry got a SetNetworkArgs call, want none")
			return nil
		})
		s := &Sandbox{ID: "test-passt-fails", PasstBinary: exe}
		t.Cleanup(func() { s.stopNetgofer() })

		_, err := s.setupNetwork(cli, unusedPID, nil, passtTestConf(), false, false)
		if err == nil || !strings.Contains(err.Error(), "setup failed") {
			t.Errorf("setupNetwork() = %v, want error containing %q", err, "setup failed")
		}
		if pid := s.NetgoferPid.Load(); pid != 0 {
			t.Errorf("NetgoferPid = %d, want 0", pid)
		}
	})

	t.Run("sentry rejects network args", func(t *testing.T) {
		exe := useFakePasst(t, rolePasstOK)
		s := &Sandbox{ID: "test-passt-rpc-fails", PasstBinary: exe}
		t.Cleanup(func() { s.stopNetgofer() })
		// Hold a copy of the sentry end of the socket, so that the fake
		// netgofer does not exit when setupNetwork closes its own copies.
		capture := &peerUDSCapture{}
		t.Cleanup(capture.close)
		var ack string
		var ackErr error
		cli := startFakeURPCServer(t, func(args *sentryapi.CreateLinksAndRoutesArgs) error {
			if err := capture.handle(args); err != nil {
				return err
			}
			// netgofer must run before the sentry gets the socket.
			ack, ackErr = capture.readAck()
			return errors.New("injected SetNetworkArgs failure")
		})

		_, err := s.setupNetwork(cli, unusedPID, nil, passtTestConf(), false, false)
		if err == nil || !strings.Contains(err.Error(), "injected SetNetworkArgs failure") {
			t.Errorf("setupNetwork() = %v, want error containing %q", err, "injected SetNetworkArgs failure")
		}
		if capture.peer == nil {
			t.Fatal("the sentry got no socket: the fake netgofer was not kept alive")
		}
		if pid := s.NetgoferPid.Load(); pid != 0 {
			t.Errorf("NetgoferPid = %d, want 0", pid)
		}
		if ackErr != nil || !strings.HasPrefix(ack, fakeNetgoferAck) {
			t.Errorf("netgofer ack in the SetNetworkArgs call = (%q, %v), want prefix %q", ack, ackErr, fakeNetgoferAck)
		}
		// The end of the stream shows that setupNetwork stopped netgofer.
		readUntilEOF(t, capture.peer)
	})

	t.Run("conflicting network flags", func(t *testing.T) {
		// Using rolePasstFail verifies the flag check runs before passt starts.
		exe := useFakePasst(t, rolePasstFail)
		cli := startFakeURPCServer(t, func(*sentryapi.CreateLinksAndRoutesArgs) error {
			t.Error("the sentry got a SetNetworkArgs call, want none")
			return nil
		})
		for _, tc := range []struct {
			name string
			set  func(*config.Config)
		}{
			{name: "netgofer", set: func(c *config.Config) { c.Netgofer = config.NetgoferModeProxy }},
			{name: "network-proxy-path", set: func(c *config.Config) { c.NetworkProxyPath = "/run/proxy.sock" }},
			{name: "xdp", set: func(c *config.Config) { c.XDP = config.XDP{Mode: config.XDPModeNS} }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				conf := passtTestConf()
				tc.set(conf)
				s := &Sandbox{ID: "test-passt-conflict", PasstBinary: exe}
				t.Cleanup(func() { s.stopNetgofer() })

				_, err := s.setupNetwork(cli, unusedPID, nil, conf, false, false)
				if err == nil || !strings.Contains(err.Error(), "cannot be combined with") {
					t.Errorf("setupNetwork() = %v, want error containing %q", err, "cannot be combined with")
				}
				if pid := s.NetgoferPid.Load(); pid != 0 {
					t.Errorf("NetgoferPid = %d, want 0: netgofer must not start", pid)
				}
			})
		}
	})
}
