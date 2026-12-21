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

// Package passt_test tests rootless sandbox networking with passt and
// netgofer end to end. The tests run the real runsc and passt binaries as a
// non-root user.
//
// The tests skip if they run as root, if a supported passt binary is not found
// ($PASST_BINARY, or "passt" in $PATH, release >= config.MinPasstRelease), if
// unprivileged user+mount namespaces are not available, or if the host cannot
// query DNS over TCP and UDP at the external test address ($PASST_E2E_TARGET,
// an IPv4 address and port; default 8.8.8.8:53). Setting PASST_E2E_REQUIRED=1
// turns these skips into test failures. Run the tests as a non-root user with:
//
//	bazel test //test/passt:passt_test --test_env=PASST_E2E_REQUIRED=1
//
// The host listeners send a per-listener token on each connection. A probe
// reaches a host listener only if it reads that token, so another peer that
// accepts on the same address (for example, a routable 10.0.2.2 with passt
// --no-map-gw) does not count.
package passt_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
)

const (
	// workloadEnv makes the test binary run as the in-sandbox workload (see
	// init).
	workloadEnv = "PASST_E2E_WORKLOAD"

	// holdFileEnv, when set to a file path, keeps the workload running for up
	// to 30s after it prints doneLine, until that file is removed.
	holdFileEnv = "PASST_E2E_HOLD_FILE"

	// defaultTarget is the external address that the sandbox must reach.
	defaultTarget = "8.8.8.8:53"

	// dnsTimeout bounds a DNS query to the external test address. With
	// default resolver options, the Go resolver waits up to 5s per attempt,
	// so this allows one retry.
	dnsTimeout = 10 * time.Second

	// blockedDialTimeout bounds TCP dials expected to be blocked. An unblocked
	// local host listener accepts in milliseconds.
	blockedDialTimeout = 2 * time.Second

	// commandTimeout bounds the runsc commands of each test.
	commandTimeout = 2 * time.Minute

	// doneLine is the last line that the workload prints.
	doneLine = "workload done"

	// LINT.IfChange(passt_mac)
	// passtMAC is the --mac-addr value that runsc passes to passt. It must
	// match passtMAC in runsc/sandbox/passt.go.
	passtMAC = "02:02:02:02:02:03"
	// LINT.ThenChange(../../runsc/sandbox/passt.go:passt_mac)

	// LINT.IfChange(passt_gateway)
	// passtGateway is the sandbox gateway that runsc passes to passt. It
	// must match passtGateway in runsc/sandbox/passt.go.
	passtGateway = "10.0.2.2"
	// LINT.ThenChange(../../runsc/sandbox/passt.go:passt_gateway)
)

// init runs the workload when the test binary is started in the sandbox. Each
// argument is "name=value". The workload runs all checks concurrently and
// prints "name: ok" or "name: fail: <error>" for each.
func init() {
	if os.Getenv(workloadEnv) == "" {
		return
	}
	args := os.Args[1:]
	results := make([]string, len(args))
	var wg sync.WaitGroup
	for i, arg := range args {
		name, val, _ := strings.Cut(arg, "=")
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = fmt.Sprintf("%s: %s", name, runWorkloadCheck(name, val))
		}()
	}
	wg.Wait()
	for _, r := range results {
		fmt.Println(r)
	}
	fmt.Println(doneLine)
	if holdFile := os.Getenv(holdFileEnv); holdFile != "" {
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(holdFile); os.IsNotExist(err) {
				break
			}
		}
	}
	os.Exit(0)
}

func runWorkloadCheck(name, val string) string {
	switch name {
	case "tcpdns":
		return lookupNS("tcp", val, dnsTimeout)
	case "udpdns":
		return lookupNS("udp", val, dnsTimeout)
	case "resolv":
		return checkResolvConf()
	default:
		return probeListener(val)
	}
}

// probeListener returns "ok" if it reads token from a TCP connection to addr,
// where val is "addr,token".
func probeListener(val string) string {
	addr, token, _ := strings.Cut(val, ",")
	conn, err := net.DialTimeout("tcp", addr, blockedDialTimeout)
	if err != nil {
		return fmt.Sprintf("fail: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(blockedDialTimeout))
	got := make([]byte, len(token))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Sprintf("fail: connected, but read no token: %v", err)
	}
	if string(got) != token {
		return fmt.Sprintf("fail: connected, but read %q, not the token", got)
	}
	return "ok"
}

// lookupNS looks up NS records for google.com. with the Go resolver and
// returns "ok" if it gets at least one. If network is "tcp" or "udp", every
// query goes to addr over that network; otherwise the resolver uses
// /etc/resolv.conf. An NS lookup always queries DNS, never /etc/hosts.
func lookupNS(network, addr string, timeout time.Duration) string {
	r := &net.Resolver{PreferGo: true}
	if network != "" {
		r.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ns, err := r.LookupNS(ctx, "google.com.")
	if err != nil {
		return fmt.Sprintf("fail: %v", err)
	}
	if len(ns) == 0 {
		return "fail: no NS records"
	}
	return "ok"
}

// checkResolvConf checks that "runsc --rootless do" mounted a read-only file
// at the resolved path of /etc/resolv.conf and that the Go resolver gets NS
// records through it. The resolver honors resolv.conf options such as use-vc.
func checkResolvConf() string {
	path, err := filepath.EvalSymlinks("/etc/resolv.conf")
	if err != nil {
		return fmt.Sprintf("fail: resolve /etc/resolv.conf: %v", err)
	}
	if res := checkReadOnlyMount(path); res != "ok" {
		return res
	}
	// Go's resolver defaults (3 nameservers, 2 attempts, 5s each) take up to
	// 30s; host resolver options that runsc do keeps can exceed this.
	return lookupNS("", "", 35*time.Second)
}

// checkReadOnlyMount returns "ok" if the topmost mount at path in
// /proc/self/mountinfo is read-only.
func checkReadOnlyMount(path string) string {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Sprintf("fail: read /proc/self/mountinfo: %v", err)
	}
	// Field 5 is the mount point and field 6 the per-mount options. A later
	// entry at the same mount point hides earlier ones.
	var opts string
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 6 && fields[4] == path {
			opts = fields[5]
		}
	}
	if !slices.Contains(strings.Split(opts, ","), "ro") {
		return fmt.Sprintf("fail: no read-only mount at %s in /proc/self/mountinfo", path)
	}
	return "ok"
}

// env holds what the tests need.
type env struct {
	runsc string
	passt string
	// target is the external address that the sandbox must reach.
	target string
	// listener accepts connections on host 127.0.0.1. The sandbox must not
	// reach it.
	listener *countingListener
	// hostIPListener accepts connections on a non-loopback host IPv4
	// address. Tests that check it set it. The sandbox must not reach it.
	hostIPListener *countingListener
}

// listen starts a countingListener on addr that is closed when t ends.
func listen(t *testing.T, addr string) *countingListener {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("net.Listen(%q) failed: %v", addr, err)
	}
	l := &countingListener{Listener: ln, token: testutil.RandomID("passt-e2e")}
	go l.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return l
}

// probeArg returns the workload argument value for a probe that dials l's port
// on host and expects l's token.
func (l *countingListener) probeArg(host string) string {
	return fmt.Sprintf("%s:%d,%s", host, l.Addr().(*net.TCPAddr).Port, l.token)
}

// countingListener counts accepted connections and sends token on each.
type countingListener struct {
	net.Listener
	token    string
	accepted atomic.Int32
}

func (l *countingListener) serve() {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		l.accepted.Add(1)
		_, _ = c.Write([]byte(l.token))
		_ = c.Close()
	}
}

func skipOrFatal(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("PASST_E2E_REQUIRED") == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// setup checks all requirements and skips (or fails when PASST_E2E_REQUIRED=1)
// if one is missing.
func setup(t *testing.T) *env {
	t.Helper()
	if os.Geteuid() == 0 {
		skipOrFatal(t, "these tests check rootless mode and must run as a non-root user")
	}
	// Probe CLONE_NEWUSER|CLONE_NEWNS (matching specutils.MaybeRunAsRoot) so
	// hosts that cannot create unprivileged user namespaces skip cleanly.
	userns := exec.Command("/bin/true")
	userns.SysProcAttr = &unix.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	if err := userns.Run(); err != nil {
		skipOrFatal(t, "unprivileged user namespaces are not available: %v", err)
	}
	runsc, err := testutil.FindRunsc()
	if err != nil {
		t.Fatalf("testutil.FindRunsc() failed: %v", err)
	}
	passt := os.Getenv("PASST_BINARY")
	if passt == "" {
		if passt, err = exec.LookPath("passt"); err != nil {
			skipOrFatal(t, "passt not found ($PASST_BINARY or $PATH): %v", err)
		}
	} else if _, err := os.Stat(passt); err != nil {
		t.Fatalf("PASST_BINARY=%q: %v", passt, err)
	}
	if passt, err = filepath.Abs(passt); err != nil {
		t.Fatalf("filepath.Abs() failed: %v", err)
	}
	if _, err := sandbox.CheckPasstVersion(passt); err != nil {
		skipOrFatal(t, "unsupported passt binary %q: %v", passt, err)
	}
	target := testutil.StringFromEnv("PASST_E2E_TARGET", defaultTarget)
	// The sandbox has no resolver for a host name (its /etc is empty) and
	// passt runs with --ipv4-only.
	if ap, err := netip.ParseAddrPort(target); err != nil || !ap.Addr().Is4() || ap.Addr().IsLoopback() || ap.Addr().IsLinkLocalUnicast() || ap.Addr().IsUnspecified() {
		t.Fatalf("PASST_E2E_TARGET=%q: want a non-loopback IPv4 address and port, such as %s", target, defaultTarget)
	}
	if res := lookupNS("tcp", target, dnsTimeout); res != "ok" {
		skipOrFatal(t, "the host cannot query DNS over TCP at %s: %s", target, res)
	}
	if res := lookupNS("udp", target, dnsTimeout); res != "ok" {
		skipOrFatal(t, "the host cannot query DNS over UDP at %s: %s", target, res)
	}

	return &env{
		runsc:    runsc,
		passt:    passt,
		target:   target,
		listener: listen(t, "127.0.0.1:0"),
	}
}

// hostIPv4 returns a non-loopback, non-link-local IPv4 address of an up host
// interface that does not collide with the sandbox's own addresses, or the
// zero netip.Addr.
func hostIPv4() netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}
	}
	guestIP := netip.AddrFrom4(sandbox.PasstGuestIPv4())
	gatewayIP := netip.MustParseAddr(passtGateway)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			if ip == guestIP || ip == gatewayIP {
				continue
			}
			return ip
		}
	}
	return netip.Addr{}
}

// checkOutput checks that the workload finished, every check in wantOK
// succeeded, every check in wantFail failed, and the host listeners accepted no
// connections.
func (e *env) checkOutput(t *testing.T, out string, wantOK, wantFail []string) {
	t.Helper()
	results := map[string]string{}
	done := false
	for line := range strings.SplitSeq(out, "\n") {
		if line == doneLine {
			done = true
			continue
		}
		if name, result, ok := strings.Cut(line, ": "); ok {
			results[name] = result
		}
	}
	if !done {
		t.Fatalf("workload did not finish; output:\n%s", out)
	}
	for _, name := range wantOK {
		if got := results[name]; got != "ok" {
			t.Errorf("check %q from the sandbox: %q, want ok", name, got)
		}
	}
	for _, name := range wantFail {
		if got := results[name]; !strings.HasPrefix(got, "fail") {
			t.Errorf("connection %q from the sandbox: %q, want fail", name, got)
		}
	}
	if n := e.listener.accepted.Load(); n != 0 {
		t.Errorf("host 127.0.0.1 listener accepted %d connections from the sandbox, want 0", n)
	}
	if e.hostIPListener != nil {
		if n := e.hostIPListener.accepted.Load(); n != 0 {
			t.Errorf("host %v listener accepted %d connections from the sandbox, want 0", e.hostIPListener.Addr(), n)
		}
	}
}

// debugFlags returns the runsc flags that write per-command debug logs.
func debugFlags(t *testing.T) []string {
	// A trailing "/" makes --debug-log a directory for per-command logs.
	logDir := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if logDir == "" {
		logDir = t.TempDir()
	} else {
		logDir = filepath.Join(logDir, strings.ReplaceAll(t.Name(), "/", "_"))
	}
	return []string{"--debug", "--debug-log=" + logDir + "/"}
}

// runscFlags returns the global runsc flags. --ignore-cgroups lets rootless
// runsc start on hosts without a writable cgroup.
func (e *env) runscFlags(t *testing.T, rootDir string, extra ...string) []string {
	flags := append([]string{
		"--root=" + rootDir,
		"--network=sandbox",
		"--passt-binary=" + e.passt,
		"--ignore-cgroups",
	}, debugFlags(t)...)
	// Clip so that callers can append to the result without sharing memory.
	return slices.Clip(append(flags, extra...))
}

// runscCmd returns a runsc command. WaitDelay keeps a leaked stdio pipe from
// blocking Run after ctx is done.
func (e *env) runscCmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, e.runsc, args...)
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// workloadPath returns the absolute path of the test binary, which is also
// the workload. os.Args[0] can be relative, and the sandbox starts the
// workload in a different working directory.
func workloadPath(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() failed: %v", err)
	}
	return path
}

// workloadSpec returns a spec that runs the workload with targetArgs. If
// userns is true, the spec has a user namespace that maps root to the current
// user, for implicit rootless mode.
func workloadSpec(t *testing.T, userns bool, targetArgs ...string) *specs.Spec {
	t.Helper()
	spec := testutil.NewSpecWithArgs(append([]string{workloadPath(t)}, targetArgs...)...)
	spec.Process.Env = append(spec.Process.Env, workloadEnv+"=1")
	if userns {
		spec.Linux = &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.PIDNamespace},
				{Type: specs.NetworkNamespace},
				{Type: specs.IPCNamespace},
				{Type: specs.UTSNamespace},
				{Type: specs.MountNamespace},
				{Type: specs.UserNamespace},
			},
			UIDMappings: []specs.LinuxIDMapping{{ContainerID: 0, HostID: uint32(os.Getuid()), Size: 1}},
			GIDMappings: []specs.LinuxIDMapping{{ContainerID: 0, HostID: uint32(os.Getgid()), Size: 1}},
		}
	}
	return spec
}

// setupBundle writes spec to a new bundle and creates a root dir.
func setupBundle(t *testing.T, spec *specs.Spec) (bundleDir, rootDir string) {
	t.Helper()
	bundleDir, cleanupBundle, err := testutil.SetupBundleDir(spec)
	if err != nil {
		t.Fatalf("SetupBundleDir() failed: %v", err)
	}
	t.Cleanup(cleanupBundle)
	rootDir, cleanupRoot, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("SetupRootDir() failed: %v", err)
	}
	t.Cleanup(cleanupRoot)
	return bundleDir, rootDir
}

// procKey returns a unique key ("pid:starttime") for a live non-zombie
// process, or "" if the process is gone or a zombie.
func procKey(pid string) string {
	data, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
	if err != nil {
		return ""
	}
	// comm (field 2) can contain spaces and ")", so split after the last ")".
	fields := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
	if len(fields) < 20 || fields[0] == "Z" {
		return ""
	}
	// Field 22 of /proc/<pid>/stat (index 19 after the comm field) is
	// starttime.
	return pid + ":" + fields[19]
}

// procSnapshot holds live passt and runsc-netgofer process keys in the current
// PID namespace.
type procSnapshot struct {
	passt    map[string]bool
	netgofer map[string]bool
}

// scanProcesses returns the live passt processes started by runsc and the live
// runsc-netgofer processes (filtered to container id when id != "", or all
// runsc-netgofer processes when id == "").
//
// Note: passt processes (and runsc-netgofer when id == "") do not carry a
// test-chosen container ID in their command line, so concurrent passt sandboxes
// in the same PID namespace (for example during a manual workstation run) can
// affect the snapshot.
func scanProcesses(id string) procSnapshot {
	snap := procSnapshot{
		passt:    make(map[string]bool),
		netgofer: make(map[string]bool),
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return snap
	}
	for _, e := range entries {
		// Other users' sandboxes use the same passt MAC address. The passt
		// and netgofer processes that runsc starts are owned by the caller's
		// UID in /proc.
		var st unix.Stat_t
		if err := unix.Stat(filepath.Join("/proc", e.Name()), &st); err != nil || st.Uid != uint32(os.Getuid()) {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(cmdline) == 0 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
		isPasst := filepath.Base(args[0]) == "passt" && strings.Contains(string(cmdline), passtMAC)
		isNetgofer := args[0] == "runsc-netgofer" && (id == "" || args[len(args)-1] == id)
		if !isPasst && !isNetgofer {
			continue
		}
		key := procKey(e.Name())
		if key == "" {
			continue
		}
		if isPasst {
			snap.passt[key] = true
		} else {
			snap.netgofer[key] = true
		}
	}
	return snap
}

// newProcesses returns the process keys in current that were not in before.
func newProcesses(before, current map[string]bool) []string {
	var added []string
	for k := range current {
		if !before[k] {
			added = append(added, k)
		}
	}
	return added
}

// checkProcessesExit checks that any passt or netgofer processes started since
// before exit.
func checkProcessesExit(t *testing.T, id string, before procSnapshot) {
	t.Helper()
	err := testutil.Poll(func() error {
		current := scanProcesses(id)
		if p, n := newProcesses(before.passt, current.passt), newProcesses(before.netgofer, current.netgofer); len(p) != 0 || len(n) != 0 {
			return fmt.Errorf("new passt processes %v, new netgofer processes %v", p, n)
		}
		return nil
	}, 10*time.Second)
	if err != nil {
		t.Errorf("after the container stopped: %v; want them to exit", err)
	}
}

// waitForStopped waits until "runsc state" reports that container id has
// stopped, so that a plain "runsc delete" (without --force) does not race with
// container exit.
func (e *env) waitForStopped(t *testing.T, ctx context.Context, flags []string, id string) {
	t.Helper()
	err := testutil.Poll(func() error {
		out, err := e.runscCmd(ctx, append(flags, "state", id)...).CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte(`"status": "stopped"`)) {
			return fmt.Errorf("runsc state: %v, output:\n%s", err, out)
		}
		return nil
	}, 15*time.Second)
	if err != nil {
		t.Fatalf("container %s did not stop: %v", id, err)
	}
}

// TestImplicitRootlessCreateStart exercises the full passt dataplane, host
// isolation, and OCI create/start/delete lifecycle as a non-root user without
// --rootless: passt and netgofer serve TCP/UDP while blocking host loopback
// and host IPs after "runsc start" exits, and self-terminate when the
// container stops before "runsc delete" runs.
func TestImplicitRootlessCreateStart(t *testing.T) {
	e := setup(t)
	targetArgs := []string{
		"tcpdns=" + e.target,
		"udpdns=" + e.target,
		// passt runs with --no-map-gw, so the gateway is not host loopback.
		"hostloopback=" + e.listener.probeArg(passtGateway),
	}
	wantFail := []string{"hostloopback"}
	if hostIP := hostIPv4(); hostIP.IsValid() {
		// The netgofer egress filter blocks the host's own addresses.
		e.hostIPListener = listen(t, net.JoinHostPort(hostIP.String(), "0"))
		targetArgs = append(targetArgs, "hostip="+e.hostIPListener.probeArg(hostIP.String()))
		wantFail = append(wantFail, "hostip")
	} else {
		t.Log("no usable non-loopback host IPv4 address; not checking hostip")
	}

	spec := workloadSpec(t, true /* userns */, targetArgs...)
	// Create holdFile under testutil.TmpDir(), which NewSpecWithArgs
	// bind-mounts with shared file access so the sandbox immediately observes
	// host os.Remove even when $TMPDIR differs.
	holdDir, err := os.MkdirTemp(testutil.TmpDir(), "passt-hold-")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(holdDir) })
	holdFile := filepath.Join(holdDir, "hold")
	if err := os.WriteFile(holdFile, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", holdFile, err)
	}
	spec.Process.Env = append(spec.Process.Env, holdFileEnv+"="+holdFile)

	bundleDir, rootDir := setupBundle(t, spec)
	id := testutil.RandomContainerID()
	before := scanProcesses(id)
	flags := e.runscFlags(t, rootDir)

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	// The container writes to the stdout of "runsc create". Use files, not
	// pipes: the sandbox processes keep them open after "runsc create" exits.
	outDir := t.TempDir()
	stdout, err := os.Create(filepath.Join(outDir, "stdout"))
	if err != nil {
		t.Fatalf("os.Create() failed: %v", err)
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(outDir, "stderr"))
	if err != nil {
		t.Fatalf("os.Create() failed: %v", err)
	}
	defer stderr.Close()
	// Register the cleanup before create: if create times out after it
	// starts the sandbox, "delete --force" still stops it.
	t.Cleanup(func() {
		_ = os.Remove(holdFile)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = e.runscCmd(ctx, append(flags, "delete", "--force", id)...).Run()
	})
	create := e.runscCmd(ctx, append(flags, "create", "--bundle="+bundleDir, id)...)
	create.Stdout = stdout
	create.Stderr = stderr
	if err := create.Run(); err != nil {
		errOut, _ := os.ReadFile(stderr.Name())
		t.Fatalf("runsc create failed: %v; stderr:\n%s", err, errOut)
	}

	if out, err := e.runscCmd(ctx, append(flags, "start", id)...).CombinedOutput(); err != nil {
		t.Fatalf("runsc start failed: %v; output:\n%s", err, out)
	}

	// Wait for the workload to finish its network checks while holdFile keeps
	// the container running.
	var out []byte
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		out, err = os.ReadFile(stdout.Name())
		if err != nil {
			t.Fatalf("os.ReadFile() failed: %v", err)
		}
		if bytes.Contains(out, []byte(doneLine)) {
			break
		}
	}
	if !bytes.Contains(out, []byte(doneLine)) {
		errOut, _ := os.ReadFile(stderr.Name())
		t.Fatalf("workload did not finish; stdout:\n%s\nstderr:\n%s", out, errOut)
	}
	e.checkOutput(t, string(out), []string{"tcpdns", "udpdns"}, wantFail)

	// Positive control: while the container is still running after
	// "runsc start" has exited, passt and netgofer must be alive. Only
	// netgofer carries the container ID, so another passt sandbox of this
	// user can add passt processes.
	current := scanProcesses(id)
	addedPasst := newProcesses(before.passt, current.passt)
	addedNetgofer := newProcesses(before.netgofer, current.netgofer)
	if len(addedPasst) == 0 || len(addedNetgofer) != 1 {
		t.Errorf("while container is running after runsc start: new passt=%v (want at least 1), new netgofer=%v (want 1)", addedPasst, addedNetgofer)
	}

	if err := os.Remove(holdFile); err != nil {
		t.Fatalf("os.Remove(%q) failed: %v", holdFile, err)
	}
	e.waitForStopped(t, ctx, flags, id)
	// Verify passt and netgofer self-terminate once the container stops,
	// before "runsc delete" sends SIGKILL to netgofer.
	checkProcessesExit(t, id, before)
	if out, err := e.runscCmd(ctx, append(flags, "delete", id)...).CombinedOutput(); err != nil {
		t.Errorf("runsc delete failed: %v; output:\n%s", err, out)
	}
}

// TestRootlessRun checks "runsc --rootless run" (userns re-exec with no
// spec.Linux) reaches the network through passt, cannot reach a host loopback
// listener by dialing 127.0.0.1, and cleans up on exit. In passt mode,
// 127.0.0.1 is Netstack's own loopback, so this checks isolation from the host
// loopback listener, not which host network namespace the Sentry runs in.
func TestRootlessRun(t *testing.T) {
	e := setup(t)
	spec := workloadSpec(t, false, /* userns */
		"tcpdns="+e.target,
		"hostloopback="+e.listener.probeArg("127.0.0.1"),
	)
	bundleDir, rootDir := setupBundle(t, spec)
	id := testutil.RandomContainerID()
	before := scanProcesses(id)

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	args := append(e.runscFlags(t, rootDir, "--rootless"), "run", "--bundle="+bundleDir, id)
	out, err := e.runscCmd(ctx, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("runsc --rootless run failed: %v; output:\n%s", err, out)
	}
	e.checkOutput(t, string(out), []string{"tcpdns"}, []string{"hostloopback"})
	checkProcessesExit(t, id, before)
}

// TestRootlessDo checks "runsc --rootless do" cannot reach a host loopback
// listener by dialing 127.0.0.1 (see TestRootlessRun), mounts a read-only
// /etc/resolv.conf whose nameservers answer DNS through passt, and cleans up
// passt, netgofer, and its temporary files on exit. The NS lookup uses the
// nameservers that runsc do writes (reachable host IPv4 nameservers,
// systemd-resolved upstreams, or 8.8.8.8), not $PASST_E2E_TARGET. If passt is
// the binary at the default path, the test runs plain "runsc --rootless do"
// with no network flags.
func TestRootlessDo(t *testing.T) {
	e := setup(t)
	before := scanProcesses("")

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	args := append([]string{"--rootless", "--ignore-cgroups"}, debugFlags(t)...)
	// Compare files, not paths: $PATH can find /usr/bin/passt as /bin/passt.
	got, errGot := os.Stat(e.passt)
	def, errDef := os.Stat(config.DefaultPasstBinary)
	plain := errGot == nil && errDef == nil && os.SameFile(got, def)
	t.Logf("passt %s is %s: %t", e.passt, config.DefaultPasstBinary, plain)
	if !plain {
		args = append(args, "--network=sandbox", "--passt-binary="+e.passt)
	}
	args = append(args, "do",
		workloadPath(t),
		"resolv=1",
		"hostloopback="+e.listener.probeArg("127.0.0.1"),
	)
	cmd := e.runscCmd(ctx, args...)
	// "runsc do" gives the sandbox the environment of runsc. A private
	// TMPDIR shows whether do removes its temporary files.
	tmpDir := t.TempDir()
	cmd.Env = append(os.Environ(), workloadEnv+"=1", "TMPDIR="+tmpDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("runsc --rootless do failed: %v; stdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	e.checkOutput(t, stdout.String(), []string{"resolv"}, []string{"hostloopback"})
	checkProcessesExit(t, "", before)
	if left, err := os.ReadDir(tmpDir); err != nil || len(left) != 0 {
		t.Errorf("runsc --rootless do left %v in TMPDIR (err: %v), want none", left, err)
	}
}
