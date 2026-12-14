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

package fdparking_test

import (
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/test/testutil"
)

// childEnv is used to signal that this test binary is running as a child that
// does nothing. Used in the tests below.
const childEnv = "FDPARKING_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		// Block until the parent closes our stdin, or kills.
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	if deny := os.Getenv(denyEnv); deny != "" {
		execWithDeniedSyscall(deny)
	}
	os.Exit(m.Run())
}

// denyEnv makes this test binary run its arguments as a command in which one
// system call fails. Its value is "<number>,<first argument>" of that call.
// `startParking` then starts the sidecar through this test binary.
const denyEnv = "FDPARKING_TEST_DENY"

// execWithDeniedSyscall replaces this process with the command `os.Args[1:]`.
// The system call that `deny` describes fails with `EPERM` in it.
func execWithDeniedSyscall(deny string) {
	var nr, arg0 uintptr
	if _, err := fmt.Sscanf(deny, "%d,%d", &nr, &arg0); err != nil {
		fmt.Fprintf(os.Stderr, "cannot parse %q: %v\n", deny, err)
		os.Exit(125)
	}
	program := seccomp.Program{
		RuleSets: []seccomp.RuleSet{{
			Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
				nr: seccomp.PerArg{seccomp.EqualTo(arg0)},
			}),
			Action: seccomp.ReturnError.Code(uint16(unix.EPERM)),
		}},
		Options: seccomp.ProgramOptions{DefaultAction: seccomp.Allow},
	}
	if err := program.Install(nil /* timer */); err != nil {
		fmt.Fprintf(os.Stderr, "cannot install seccomp filter: %v\n", err)
		os.Exit(125)
	}
	err := syscall.Exec(os.Args[1], os.Args[1:], nil)
	fmt.Fprintf(os.Stderr, "cannot exec %q: %v\n", os.Args[1], err)
	os.Exit(125)
}

func parkingPath(t *testing.T) string {
	t.Helper()
	path, err := testutil.FindFile("runsc/fdparking/runsc-fd-parking")
	if err != nil {
		t.Fatalf("cannot find runsc-fd-parking binary: %v", err)
	}
	return path
}

// parking represents the fdparking sidecar subprocess under test.
type parking struct {
	cmd     *exec.Cmd // The sidecar itself.
	sandbox *exec.Cmd // The stand-in "sandbox" process (stand-in for the sentry).
	strayR  *os.File  // Read end of a pipe where the write end is a stray FD of the sidecar.
}

// startParking starts the sidecar watching a stand-in sandbox process.
// `socket` is its socket from the Sentry (`nil` means `/dev/null`).
// `predicates` are the file predicates that it expects.
// `held` are the files that it holds from the start.
func startParking(t *testing.T, socket *os.File, predicates []string, held ...*os.File) *parking {
	t.Helper()
	sbx := exec.Command(os.Args[0])
	sbx.Env = append(os.Environ(), childEnv+"=1")
	stdin, err := sbx.StdinPipe()
	if err != nil {
		t.Fatalf("cannot create sandbox stand-in stdin pipe: %v", err)
	}
	if err := sbx.Start(); err != nil {
		t.Fatalf("cannot start sandbox stand-in: %v", err)
	}
	t.Cleanup(func() {
		sbx.Process.Kill()
		sbx.Wait()
		stdin.Close()
	})

	pidfd, err := unix.PidfdOpen(sbx.Process.Pid, 0)
	if err != nil {
		t.Fatalf("pidfd_open(%d): %v", sbx.Process.Pid, err)
	}
	pidfdFile := os.NewFile(uintptr(pidfd), "sandbox pidfd")
	defer pidfdFile.Close()
	if socket == nil {
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatalf("cannot open %s: %v", os.DevNull, err)
		}
		defer devNull.Close()
		socket = devNull
	}
	// A stray FD that the sidecar inherits beyond the ones it holds.
	strayR, strayW, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create stray pipe: %v", err)
	}
	t.Cleanup(func() { strayR.Close() })
	defer strayW.Close()

	cmd := exec.Command(parkingPath(t), append([]string{strconv.Itoa(len(held))}, predicates...)...)
	if os.Getenv(denyEnv) != "" {
		cmd = exec.Command(os.Args[0], cmd.Args...)
	}
	// ExtraFiles end up numbered at FD 3 (pidfd), FD 4 (socket), then the held files.
	// So strayW should come after them.
	cmd.ExtraFiles = append([]*os.File{pidfdFile, socket}, held...)
	cmd.ExtraFiles = append(cmd.ExtraFiles, strayW)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("cannot start sidecar: %v", err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	return &parking{cmd: cmd, sandbox: sbx, strayR: strayR}
}

// stopSandbox kills the stand-in sandbox process.
func (p *parking) stopSandbox(t *testing.T) {
	t.Helper()
	if err := p.sandbox.Process.Kill(); err != nil {
		t.Fatalf("cannot kill sandbox stand-in: %v", err)
	}
	p.sandbox.Wait()
}

// waitExit waits for the sidecar to exit, and checks that it exits cleanly.
func (p *parking) waitExit(t *testing.T) {
	t.Helper()
	p.waitExitStatus(t, 0)
}

// waitExitStatus waits for the sidecar to exit with the status `want`.
func (p *parking) waitExitStatus(t *testing.T, want int) {
	t.Helper()
	exited := make(chan error, 1)
	go func() { exited <- p.cmd.Wait() }()
	select {
	case <-exited:
		if got := p.cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("sidecar exit is %v, expected exit status %d", p.cmd.ProcessState, want)
		}
	case <-time.After(30 * time.Second):
		p.cmd.Process.Kill()
		<-exited
		t.Fatalf("sidecar still runs")
	}
}

// waitSlim waits until the sidecar has done its deferred self-slimming work.
func (p *parking) waitSlim(t *testing.T) {
	t.Helper()
	pid := p.cmd.Process.Pid
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err != nil {
			t.Fatalf("cannot read sidecar maps: %v", err)
		}
		if len(maps) > 0 && !strings.Contains(string(maps), "[stack]") && !strings.Contains(string(maps), "[vdso]") && !strings.Contains(string(maps), "[vvar") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sidecar did not unmap its stack and vdso:\n%s", maps)
		}
	}
}

// linkOf returns the text of the `/proc/self/fd/N` link of `f`.
func linkOf(t *testing.T, f *os.File) string {
	t.Helper()
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		t.Fatalf("cannot read link of FD %d: %v", f.Fd(), err)
	}
	return link
}

// waitHeld waits until the sidecar has closed its socket, which it does after
// it has examined the message of the Sentry. Then, it checks that the sidecar
// has FDs 0 ~ 3, and that the links of its held FDs (FD >= 5), in FD have the
// strings `want`, in order.
func (p *parking) waitHeld(t *testing.T, want ...string) {
	t.Helper()
	dir := fmt.Sprintf("/proc/%d/fd", p.cmd.Process.Pid)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("cannot list sidecar FDs: %v", err)
		}
		var fds []int
		for _, entry := range entries {
			fd, err := strconv.Atoi(entry.Name())
			if err != nil {
				t.Fatalf("cannot parse sidecar FD %q: %v", entry.Name(), err)
			}
			fds = append(fds, fd)
		}
		slices.Sort(fds)
		if slices.Contains(fds, 4) {
			if time.Now().After(deadline) {
				t.Fatalf("sidecar did not close its socket, its FDs are %v", fds)
			}
			continue
		}
		if len(fds) < 4 || fds[3] != 3 {
			t.Fatalf("sidecar has FDs %v, expected FDs 0 to 3 among them", fds)
		}
		var got []string
		for _, fd := range fds {
			if fd < 5 {
				continue
			}
			link, err := os.Readlink(fmt.Sprintf("%s/%d", dir, fd))
			if err != nil {
				t.Fatalf("cannot read link of sidecar FD %d: %v", fd, err)
			}
			got = append(got, link)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("sidecar holds %q, expected %q", got, want)
		}
		return
	}
}

// heldPipe returns a pipe with the write end as a stand-in for a held file.
// The property we rely on here: the read end will show up as reaching `EOF`
// exactly when the last write-end reference is dropped.
func heldPipe(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	t.Cleanup(func() {
		r.Close()
		w.Close()
	})
	return r, w
}

// expectHeld checks that the write end of the pipe with read end `r` is open.
func expectHeld(t *testing.T, r *os.File, what string) {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("%s was released: read error is %v, expected deadline exceeded", what, err)
	}
}

// expectReleased checks that the write end of the pipe with read end `r` gets
// closed.
func expectReleased(t *testing.T, r *os.File, what string) {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("%s was not released: read error is %v, expected EOF", what, err)
	}
}

// expectIdle checks that the sidecar uses no CPU time for a while.
func (p *parking) expectIdle(t *testing.T) {
	t.Helper()
	ticks := func() int {
		fields := procStat(t, p.cmd.Process.Pid)
		// utime and stime are fields 14 and 15.
		// procStat starts at field 3.
		utime, err1 := strconv.Atoi(fields[14-3])
		stime, err2 := strconv.Atoi(fields[15-3])
		if err1 != nil || err2 != nil {
			t.Fatalf("cannot parse CPU times from sidecar stat: %v, %v", err1, err2)
		}
		return utime + stime
	}
	before := ticks()
	time.Sleep(500 * time.Millisecond)
	// Allow a few clock ticks, for scheduling noise.
	if used := ticks() - before; used > 8 {
		t.Errorf("sidecar used %d clock ticks of CPU time in 500ms, expected it to be idle", used)
	}
}

// socketPair returns the two ends of the socket from the Sentry.
func socketPair(t *testing.T) (sentry, sidecar *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create socket pair: %v", err)
	}
	sentry = os.NewFile(uintptr(fds[0]), "sentry end")
	sidecar = os.NewFile(uintptr(fds[1]), "sidecar end")
	t.Cleanup(func() {
		sentry.Close()
		sidecar.Close()
	})
	return sentry, sidecar
}

// send sends `files` over `socket`, as the real Sentry does.
func send(t *testing.T, socket *os.File, files ...*os.File) {
	t.Helper()
	fds := make([]int, len(files))
	for i, f := range files {
		fds[i] = int(f.Fd())
	}
	if err := unix.Sendmsg(int(socket.Fd()), []byte{0}, unix.UnixRights(fds...), nil, unix.MSG_DONTWAIT); err != nil {
		t.Fatalf("cannot send files: %v", err)
	}
}

// procStat returns the fields of `/proc/<pid>/stat` that follow the
// parenthesized comm, i.e. the process state byte and beyond.
func procStat(t *testing.T, pid int) []string {
	t.Helper()
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("cannot read sidecar stat: %v", err)
	}
	return strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
}

// canSetMM reports whether the given process is allowed to call
// `prctl(PR_SET_MM)`, which needs `CAP_SYS_RESOURCE`.
func canSetMM(t *testing.T, pid int) bool {
	t.Helper()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("cannot read sidecar status: %v", err)
	}
	var eff uint64
	found := false
	for _, line := range strings.Split(string(status), "\n") {
		rest, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		if eff, err = strconv.ParseUint(strings.TrimSpace(rest), 16, 64); err != nil {
			t.Fatalf("cannot parse %q from sidecar status: %v", line, err)
		}
		found = true
		break
	}
	if !found {
		t.Fatalf("no CapEff line in sidecar status:\n%s", status)
	}
	const capSysResource = 24
	if eff&(1<<capSysResource) == 0 {
		return false // No cap
	}
	// Check if we actually can call `prctl(PR_SET_MM)`.
	switch err := unix.Prctl(unix.PR_SET_MM, unix.PR_SET_MM_ARG_START, ^uintptr(0), 0, 0); {
	case errors.Is(err, unix.EPERM):
		return false
	case errors.Is(err, unix.EINVAL):
		return true
	default:
		t.Fatalf("prctl(PR_SET_MM, PR_SET_MM_ARG_START, -1) returned %v, expected EPERM or EINVAL", err)
		return false
	}
}

// TestParking checks that the sidecar holds its inherited files until the
// sentry exits.
func TestParking(t *testing.T) {
	// Enough files for a count of two digits.
	var readEnds, writeEnds []*os.File
	for range 12 {
		r, w := heldPipe(t)
		readEnds = append(readEnds, r)
		writeEnds = append(writeEnds, w)
	}
	start := time.Now()
	p := startParking(t, nil, nil, writeEnds...)
	for _, w := range writeEnds {
		w.Close()
	}
	pid := p.cmd.Process.Pid

	t.Run("closes stray FDs", func(t *testing.T) {
		expectReleased(t, p.strayR, "stray FD")
	})
	p.waitSlim(t)
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("sidecar did its deferred startup work after %v, expected a grace period of 1s", elapsed)
	}

	t.Run("still has readable cmdline", func(t *testing.T) {
		const wantCmdline = "runsc-fd-parking\x00"
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		switch {
		case err != nil:
			t.Errorf("cannot read sidecar cmdline: %v", err)
		case len(cmdline) == 0:
			if canSetMM(t, pid) {
				t.Fatalf("sidecar has no cmdline set despite having the ability to set it")
			}
			t.Logf("sidecar has no cmdline, as expected (`prctl(PR_SET_MM)` denied)")
		case string(cmdline) != wantCmdline:
			t.Errorf("sidecar cmdline is %q, expected %q", cmdline, wantCmdline)
		}
	})

	t.Run("idle", func(t *testing.T) {
		p.expectIdle(t)
	})

	t.Run("holds files until the watched process exits", func(t *testing.T) {
		for i, r := range readEnds {
			expectHeld(t, r, fmt.Sprintf("held file %d", i))
		}
		p.stopSandbox(t)
		for i, r := range readEnds {
			expectReleased(t, r, fmt.Sprintf("held file %d", i))
		}
		p.waitExit(t)
	})
}

// TestParkingReceivedFiles checks that the sidecar also holds the files of
// the message on its socket that match its predicates, whenever the Sentry
// sends it.
func TestParkingReceivedFiles(t *testing.T) {
	const (
		beforeStart = "before the sidecar starts"
		afterStart  = "after the sidecar starts"
		afterGrace  = "after the grace period of the sidecar"
	)
	for _, sent := range []string{beforeStart, afterStart, afterGrace} {
		t.Run("sent "+sent, func(t *testing.T) {
			sentry, sidecar := socketPair(t)
			inheritedR, inheritedW := heldPipe(t)
			sentR, sentW := heldPipe(t)
			device, err := os.Open("/dev/zero")
			if err != nil {
				t.Fatalf("cannot open /dev/zero: %v", err)
			}
			defer device.Close()
			wantHeld := []string{linkOf(t, inheritedW), linkOf(t, sentW), linkOf(t, device)}
			// The Sentry closes its end right after it sends.
			if sent == beforeStart {
				send(t, sentry, sentW, device)
				sentry.Close()
			}
			p := startParking(t, sidecar, []string{"/dev/zero", linkOf(t, sentW)}, inheritedW)
			sidecar.Close()
			expectReleased(t, p.strayR, "stray FD")
			if sent != beforeStart {
				if sent == afterGrace {
					p.waitSlim(t)
				}
				send(t, sentry, sentW, device)
				if sent != afterStart {
					sentry.Close()
				}
			}
			inheritedW.Close()
			sentW.Close()

			p.waitHeld(t, wantHeld...)
			// The deferred startup work comes after a message too.
			p.waitSlim(t)
			p.expectIdle(t)
			files := []struct {
				r    *os.File
				what string
			}{
				{inheritedR, "inherited file"},
				{sentR, "sent file"},
			}
			for _, f := range files {
				expectHeld(t, f.r, f.what)
			}
			p.stopSandbox(t)
			for _, f := range files {
				expectReleased(t, f.r, f.what)
			}
			p.waitExit(t)
		})
	}
}

// TestParkingPredicates tests the predicates that the sidecar enforces.
func TestParkingPredicates(t *testing.T) {
	const (
		zero        = "/dev/zero"
		full        = "/dev/full"
		eventFD     = "eventfd"
		epollFD     = "epoll"
		regular     = "regular file"
		regularPath = "path of the regular file"
		// Files that were opened with `O_PATH`.
		zeroPathOnly  = "/dev/zero, O_PATH"
		pipe0PathOnly = "pipe0, O_PATH"
		// The text of the link of `pipe0`, with one more character.
		pipe0Longer = "pipe0 longer"
		// The text of the link of `pipe0`, without its last character.
		pipe0Shorter = "pipe0 shorter"
		// The text of the link of `pipe0`, with another first character.
		pipe0OtherStart = "pipe0 other start"
	)
	// In `predicates`, the name of pipes and of `eventFD` are the same
	// as the link text the kernel uses.
	for _, tc := range []struct {
		name       string
		predicates []string
		// The number of files that the sidecar holds from the start.
		held int
		send []string
		want []string
	}{
		{
			name:       "link text",
			predicates: []string{"pipe0"},
			send:       []string{"pipe0"},
			want:       []string{"pipe0"},
		},
		{
			name:       "other link text",
			predicates: []string{"pipe0"},
			send:       []string{"pipe1"},
		},
		{
			name:       "empty predicate",
			predicates: []string{""},
			send:       []string{"pipe0", zero},
		},
		{
			name:       "link text with more text after it",
			predicates: []string{pipe0Longer},
			send:       []string{"pipe0"},
		},
		{
			name:       "start of the link text",
			predicates: []string{pipe0Shorter},
			send:       []string{"pipe0"},
		},
		{
			name:       "link text with another first character",
			predicates: []string{pipe0OtherStart},
			send:       []string{"pipe0"},
		},
		{
			name:       "link text that is the same for each file of the kind",
			predicates: []string{eventFD, eventFD},
			send:       []string{eventFD, epollFD, eventFD},
			want:       []string{eventFD, eventFD},
		},
		{
			name:       "three-digit FD numbers",
			predicates: []string{zero, "pipe0", "pipe1"},
			held:       120,
			send:       []string{"pipe0", zero, "pipe2"},
			want:       []string{"pipe0", zero},
		},
		{
			name:       "predicates in another order than the files",
			predicates: []string{"pipe1", "pipe0"},
			send:       []string{"pipe0", "pipe1"},
			want:       []string{"pipe0", "pipe1"},
		},
		{
			name:       "one file per predicate",
			predicates: []string{"pipe0", "pipe1"},
			send:       []string{"pipe0", "pipe0"},
			want:       []string{"pipe0"},
		},
		{
			name:       "one file per predicate that is not the first",
			predicates: []string{"pipe1", "pipe0", zero},
			send:       []string{"pipe0", "pipe0", zero, zero},
			want:       []string{"pipe0", zero},
		},
		{
			name:       "files after the file of the last predicate",
			predicates: []string{"pipe0", zero},
			send:       []string{zero, "pipe0", "pipe1", zero, full},
			want:       []string{zero, "pipe0"},
		},
		{
			name:       "same predicate twice",
			predicates: []string{"pipe0", "pipe0"},
			send:       []string{"pipe0", "pipe0"},
			want:       []string{"pipe0", "pipe0"},
		},
		{
			name:       "character device",
			predicates: []string{zero},
			send:       []string{zero},
			want:       []string{zero},
		},
		{
			name:       "other character device",
			predicates: []string{zero},
			send:       []string{full},
		},
		{
			name:       "character device by another path",
			predicates: []string{"/dev/../dev/zero"},
			send:       []string{zero},
			want:       []string{zero},
		},
		{
			name:       "same character device predicate twice",
			predicates: []string{zero, zero},
			send:       []string{zero, zero},
			want:       []string{zero, zero},
		},
		{
			name:       "O_PATH files",
			predicates: []string{zero, "pipe0"},
			send:       []string{zeroPathOnly, pipe0PathOnly},
		},
		{
			name:       "O_PATH files before files that match",
			predicates: []string{zero, "pipe0"},
			send:       []string{zeroPathOnly, pipe0PathOnly, zero, "pipe0"},
			want:       []string{zero, "pipe0"},
		},
		{
			name:       "path of a file that is not a character device",
			predicates: []string{regularPath},
			send:       []string{regular},
		},
		{
			name:       "path that does not exist",
			predicates: []string{zero, "/dev/zero/none"},
			send:       []string{zero, zero},
			want:       []string{zero},
		},
		{
			name:       "predicate that is longer than link text",
			predicates: []string{strings.Repeat("x", 5000), "pipe0"},
			send:       []string{"pipe0"},
			want:       []string{"pipe0"},
		},
		{
			name:       "last file that the sidecar receives",
			predicates: []string{"pipe7"},
			send:       []string{"pipe0", "pipe1", "pipe2", "pipe3", "pipe4", "pipe5", "pipe6", "pipe7"},
			want:       []string{"pipe7"},
		},
		{
			name:       "file after the last file that the sidecar receives",
			predicates: []string{"pipe8"},
			send:       []string{"pipe0", "pipe1", "pipe2", "pipe3", "pipe4", "pipe5", "pipe6", "pipe7", "pipe8"},
		},
		{
			name:       "file that matches only the ninth predicate",
			predicates: []string{"pipe1", "pipe2", "pipe3", "pipe4", "pipe5", "pipe6", "pipe7", "pipe8", "pipe0"},
			send:       []string{"pipe0"},
		},
		{
			name:       "nine files for nine predicates",
			predicates: []string{"pipe0", "pipe1", "pipe2", "pipe3", "pipe4", "pipe5", "pipe6", "pipe7", "pipe8"},
			send:       []string{"pipe0", "pipe1", "pipe2", "pipe3", "pipe4", "pipe5", "pipe6", "pipe7", "pipe8"},
			want:       []string{"pipe0", "pipe1", "pipe2", "pipe3", "pipe4", "pipe5", "pipe6", "pipe7"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := make(map[string]*os.File)
			for i := range 9 {
				_, files[fmt.Sprintf("pipe%d", i)] = heldPipe(t)
			}
			for _, path := range []string{zero, full} {
				device, err := os.Open(path)
				if err != nil {
					t.Fatalf("cannot open %s: %v", path, err)
				}
				files[path] = device
			}
			for name, path := range map[string]string{
				zeroPathOnly:  zero,
				pipe0PathOnly: fmt.Sprintf("/proc/self/fd/%d", files["pipe0"].Fd()),
			} {
				fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("cannot open %s with O_PATH: %v", path, err)
				}
				files[name] = os.NewFile(uintptr(fd), name)
			}
			efd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
			if err != nil {
				t.Fatalf("cannot create eventfd: %v", err)
			}
			files[eventFD] = os.NewFile(uintptr(efd), eventFD)
			epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
			if err != nil {
				t.Fatalf("cannot create epoll file: %v", err)
			}
			files[epollFD] = os.NewFile(uintptr(epfd), epollFD)
			// Need to use a path short enough to be the text of a link predicate,
			// so use /tmp rather than `t`'s test dir
			file, err := os.CreateTemp("/tmp", "r")
			if err != nil {
				t.Fatalf("cannot create file: %v", err)
			}
			defer os.Remove(file.Name())
			if len(file.Name()) > 31 {
				t.Fatalf("path %q of the regular file is longer than 31 bytes", file.Name())
			}
			files[regular] = file
			defer func() {
				for _, f := range files {
					f.Close()
				}
			}()

			var predicates []string
			for _, predicate := range tc.predicates {
				switch {
				case predicate == regularPath:
					predicate = file.Name()
				case predicate == pipe0Longer:
					predicate = linkOf(t, files["pipe0"]) + "0"
				case predicate == pipe0Shorter:
					predicate = strings.TrimSuffix(linkOf(t, files["pipe0"]), "]")
				case predicate == pipe0OtherStart:
					predicate = "q" + linkOf(t, files["pipe0"])[1:]
				case strings.HasPrefix(predicate, "pipe"), predicate == eventFD:
					predicate = linkOf(t, files[predicate])
				}
				predicates = append(predicates, predicate)
			}
			var sent []*os.File
			for _, name := range tc.send {
				sent = append(sent, files[name])
			}
			var held []*os.File
			var want []string
			for range tc.held {
				held = append(held, files["pipe8"])
				want = append(want, linkOf(t, files["pipe8"]))
			}
			for _, name := range tc.want {
				want = append(want, linkOf(t, files[name]))
			}

			sentry, sidecar := socketPair(t)
			p := startParking(t, sidecar, predicates, held...)
			sidecar.Close()
			send(t, sentry, sent...)
			sentry.Close()
			if len(want) > 0 {
				p.waitHeld(t, want...)
				p.stopSandbox(t)
			}
			p.waitExit(t)
		})
	}
}

// TestParkingDeviceMajor checks that a character device predicate does not
// match a device with the same minor number and another major number.
func TestParkingDeviceMajor(t *testing.T) {
	// Create pseudoterminal 3, which matches the minor number of `/dev/null`.
	// To make it exist, we need to create at least four pseudoterminals using `/dev/ptmx`.
	const pty = "/dev/pts/3"
	for range 4 {
		ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
		if err != nil {
			t.Skipf("cannot open /dev/ptmx: %v", err)
		}
		defer ptmx.Close()
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("cannot open %s: %v", os.DevNull, err)
	}
	defer null.Close()
	var ptyStat, nullStat unix.Stat_t
	if err := unix.Stat(pty, &ptyStat); err != nil {
		t.Fatalf("cannot stat %s: %v", pty, err)
	}
	if err := unix.Fstat(int(null.Fd()), &nullStat); err != nil {
		t.Fatalf("cannot stat %s: %v", os.DevNull, err)
	}
	if ptyStat.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Minor(ptyStat.Rdev) != unix.Minor(nullStat.Rdev) || unix.Major(ptyStat.Rdev) == unix.Major(nullStat.Rdev) {
		t.Fatalf("%s is the device %d:%d (mode %#o), expected a character device with the minor number of %s (%d:%d) and another major number", pty, unix.Major(ptyStat.Rdev), unix.Minor(ptyStat.Rdev), ptyStat.Mode, os.DevNull, unix.Major(nullStat.Rdev), unix.Minor(nullStat.Rdev))
	}
	sentry, sidecar := socketPair(t)
	p := startParking(t, sidecar, []string{pty})
	sidecar.Close()
	send(t, sentry, null)
	sentry.Close()
	p.waitExit(t)
}

// lingeringSocket returns a TCP socket with blocking-release behavior.
// Useful to test the self-kill timer behavior.
func lingeringSocket(t *testing.T) *os.File {
	t.Helper()
	listener, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create TCP listener: %v", err)
	}
	t.Cleanup(func() { unix.Close(listener) })
	if err := unix.Bind(listener, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("cannot bind TCP socket to the loopback address: %v", err)
	}
	if err := unix.Listen(listener, 1); err != nil {
		t.Fatalf("cannot listen on TCP socket: %v", err)
	}
	address, err := unix.Getsockname(listener)
	if err != nil {
		t.Fatalf("cannot get the address of the TCP listener: %v", err)
	}
	socket, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("cannot create TCP socket: %v", err)
	}
	if err := unix.Connect(socket, address); err != nil && err != unix.EINPROGRESS {
		t.Fatalf("cannot connect TCP socket: %v", err)
	}
	peer, _, err := unix.Accept4(listener, unix.SOCK_CLOEXEC)
	if err != nil {
		t.Fatalf("cannot accept TCP connection: %v", err)
	}
	t.Cleanup(func() { unix.Close(peer) })
	// Spam the socket until we get EAGAIN.
	for data := make([]byte, 1<<16); ; {
		if _, err := unix.Write(socket, data); err == unix.EAGAIN {
			break
		} else if err != nil {
			t.Fatalf("cannot write to TCP socket: %v", err)
		}
	}
	if err := unix.SetsockoptLinger(socket, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 3600}); err != nil {
		t.Fatalf("cannot make TCP socket linger: %v", err)
	}
	return os.NewFile(uintptr(socket), "lingering socket")
}

// TestParkingBlockedRelease checks that the sidecar is killed, which releases
// all its files, when the release of a file of the Sentry blocks.
func TestParkingBlockedRelease(t *testing.T) {
	// `RECEIVE_SECONDS` of the sidecar.
	const receiveTime = 10 * time.Second
	const (
		match  = "file that matches the first predicate"
		second = "file that matches the second predicate"
		other  = "file that matches no predicate"
		blocks = "file whose release blocks"
	)
	for _, tc := range []struct {
		name     string
		messages [][]string
		// The message comes after the grace period of the sidecar.
		afterGrace bool
		wantKill   bool
	}{
		{
			name:     "no release blocks",
			messages: [][]string{{other, match}, {second}},
		},
		{
			name:     "close of a file that matches no predicate blocks",
			messages: [][]string{{blocks, match}},
			wantKill: true,
		},
		{
			name:       "close blocks after the grace period",
			messages:   [][]string{{blocks, match}},
			afterGrace: true,
			wantKill:   true,
		},
		{
			name:     "discard of a file that the sidecar does not receive blocks",
			messages: [][]string{{other, other, other, other, other, other, other, other, blocks}},
			wantKill: true,
		},
		{
			name:     "close of the socket with a second message blocks",
			messages: [][]string{{match}, {blocks}},
			wantKill: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sentry, sidecar := socketPair(t)
			inheritedR, inheritedW := heldPipe(t)
			matchR, matchW := heldPipe(t)
			secondR, secondW := heldPipe(t)
			_, otherW := heldPipe(t)
			wantHeld := []string{linkOf(t, inheritedW), linkOf(t, matchW)}

			// The sidecar starts with `SIGALRM` ignored and blocked.
			// It needs to be able to correctly set itself the timer anyway.
			signal.Ignore(syscall.SIGALRM)
			runtime.LockOSThread()
			var alarm, mask unix.Sigset_t
			alarm.Val[0] = 1 << (syscall.SIGALRM - 1)
			if err := unix.PthreadSigmask(unix.SIG_BLOCK, &alarm, &mask); err != nil {
				t.Fatalf("cannot block SIGALRM: %v", err)
			}
			p := startParking(t, sidecar, []string{linkOf(t, matchW), linkOf(t, secondW)}, inheritedW)
			if err := unix.PthreadSigmask(unix.SIG_SETMASK, &mask, nil); err != nil {
				t.Fatalf("cannot restore the signal mask: %v", err)
			}
			runtime.UnlockOSThread()
			sidecar.Close()
			inheritedW.Close()
			if tc.afterGrace {
				p.waitSlim(t)
			}
			// The blocked and the ignored signals are fields 32 and 33 of
			// /proc/<pid>/stat. `procStat` starts at field 3.
			stat := procStat(t, p.cmd.Process.Pid)
			for _, field := range []int{32, 33} {
				if signals, err := strconv.ParseUint(stat[field-3], 10, 64); err != nil || signals&alarm.Val[0] == 0 {
					t.Fatalf("field %d of the sidecar stat is %q, expected SIGALRM in it", field, stat[field-3])
				}
			}
			if err := unix.Prlimit(p.cmd.Process.Pid, unix.RLIMIT_SIGPENDING, &unix.Rlimit{}, nil); err != nil {
				t.Fatalf("cannot set the pending signal limit of the sidecar: %v", err)
			}

			// The sidecar is stopped until the messages hold the only
			// references to their files, and the sidecar holds the only
			// reference to its end of the socket. Then only the sidecar can
			// block in a release.
			if err := p.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
				t.Fatalf("cannot stop sidecar: %v", err)
			}
			files := map[string]*os.File{match: matchW, second: secondW, other: otherW}
			if tc.wantKill {
				files[blocks] = lingeringSocket(t)
			}
			for _, message := range tc.messages {
				var sent []*os.File
				for _, name := range message {
					sent = append(sent, files[name])
				}
				send(t, sentry, sent...)
			}
			for _, f := range files {
				f.Close()
			}
			start := time.Now()
			if err := p.cmd.Process.Signal(syscall.SIGCONT); err != nil {
				t.Fatalf("cannot continue sidecar: %v", err)
			}
			if !tc.wantKill {
				// The sidecar takes the files of the first message only.
				p.waitHeld(t, wantHeld...)
				expectReleased(t, secondR, "file of the second message")
				time.Sleep(time.Until(start.Add(receiveTime + time.Second)))
				expectHeld(t, inheritedR, "inherited file")
				expectHeld(t, matchR, "sent file")
				p.stopSandbox(t)
				p.waitExit(t)
				return
			}
			expectReleased(t, inheritedR, "inherited file")
			if elapsed := time.Since(start); elapsed < receiveTime || elapsed > 2*receiveTime {
				t.Errorf("sidecar released its files after %v, expected between %v and %v", elapsed, receiveTime, 2*receiveTime)
			}
			expectReleased(t, matchR, "sent file")
			var exit *exec.ExitError
			if err := p.cmd.Wait(); !errors.As(err, &exit) || !exit.Sys().(syscall.WaitStatus).Signaled() || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGALRM {
				t.Errorf("sidecar exit is %v, expected a kill by SIGALRM", err)
			}
		})
	}
}

// TestParkingNoPredicates checks that a sidecar without predicates does not
// try to read anything from its socket.
func TestParkingNoPredicates(t *testing.T) {
	sentry, sidecar := socketPair(t)
	sentR, sentW := heldPipe(t)
	p := startParking(t, sidecar, nil)
	sidecar.Close()
	send(t, sentry, sentW)
	sentW.Close()
	p.waitSlim(t)
	p.expectIdle(t)
	// The message still has the file.
	expectHeld(t, sentR, "sent file")
	p.stopSandbox(t)
	expectReleased(t, sentR, "sent file")
	p.waitExit(t)
}

// TestParkingNoTimeLimit checks that the sidecar takes no file from the
// Sentry, and exits, when it cannot set its time limit.
func TestParkingNoTimeLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		deny string
	}{
		{name: "rt_sigaction", deny: fmt.Sprintf("%d,%d", unix.SYS_RT_SIGACTION, syscall.SIGALRM)},
		{name: "rt_sigprocmask", deny: fmt.Sprintf("%d,%d", unix.SYS_RT_SIGPROCMASK, unix.SIG_UNBLOCK)},
		{name: "setitimer", deny: fmt.Sprintf("%d,%d", unix.SYS_SETITIMER, unix.ITIMER_REAL)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(denyEnv, tc.deny)
			sentry, sidecar := socketPair(t)
			inheritedR, inheritedW := heldPipe(t)
			sentR, sentW := heldPipe(t)
			p := startParking(t, sidecar, []string{linkOf(t, sentW)}, inheritedW)
			sidecar.Close()
			inheritedW.Close()
			expectReleased(t, p.strayR, "stray FD")
			expectHeld(t, inheritedR, "inherited file")
			if err := p.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
				t.Fatalf("cannot stop sidecar: %v", err)
			}
			blocks := lingeringSocket(t)
			send(t, sentry, blocks, sentW)
			blocks.Close()
			sentW.Close()
			if err := p.cmd.Process.Signal(syscall.SIGCONT); err != nil {
				t.Fatalf("cannot continue sidecar: %v", err)
			}
			// The stand-in sandbox still runs.
			expectReleased(t, sentR, "sent file")
			expectReleased(t, inheritedR, "inherited file")
			var exit *exec.ExitError
			if err := p.cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Errorf("sidecar exit is %v, expected exit status 1", err)
			}
		})
	}
}

// TestParkingDeviceNumberOfOtherFiles checks that the character device
// predicate does not match files that are not character devices but that
// nonetheless have the same device number.
//
// A file that is not a device, such as a pipe, has the device number `0:0`.
// A whiteout is a character device with the device number `0:0` as well, and
// unprivileged processes can create such a device.
func TestParkingDeviceNumberOfOtherFiles(t *testing.T) {
	whiteout := filepath.Join(t.TempDir(), "w")
	if err := unix.Mknod(whiteout, unix.S_IFCHR|0o600, 0); err != nil {
		t.Skipf("cannot make a whiteout: %v", err)
	}
	_, pipeW := heldPipe(t)
	sentry, sidecar := socketPair(t)
	p := startParking(t, sidecar, []string{whiteout})
	sidecar.Close()
	send(t, sentry, pipeW)
	sentry.Close()
	p.waitExit(t)
}

// TestParkingEarlyExit checks that the sidecar releases its files when the
// watched process exits during the sidecar's startup grace period.
func TestParkingEarlyExit(t *testing.T) {
	for _, sent := range []bool{true, false} {
		t.Run(fmt.Sprintf("message sent: %t", sent), func(t *testing.T) {
			sentry, sidecar := socketPair(t)
			inheritedR, inheritedW := heldPipe(t)
			sentR, sentW := heldPipe(t)
			predicates := []string{linkOf(t, sentW)}
			if sent {
				send(t, sentry, sentW)
			}
			sentW.Close()
			p := startParking(t, sidecar, predicates, inheritedW)
			inheritedW.Close()
			sidecar.Close()
			p.stopSandbox(t)
			expectReleased(t, inheritedR, "inherited file")
			if sent {
				expectReleased(t, sentR, "sent file")
			}
			p.waitExit(t)
		})
	}
}

// procStatus returns the integer fields of /proc/<pid>/status (kB for Vm*).
func procStatus(t *testing.T, pid int) map[string]int {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("cannot read sidecar status: %v", err)
	}
	fields := make(map[string]int)
	for _, line := range strings.Split(string(data), "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val := strings.Fields(rest)
		if len(val) == 0 {
			continue
		}
		if n, err := strconv.Atoi(val[0]); err == nil {
			fields[key] = n
		}
	}
	return fields
}

// TestParkingBinaryLayout checks the layout of the sidecar binary for minimal
// number of loadable segments.
func TestParkingBinaryLayout(t *testing.T) {
	binary, err := elf.Open(parkingPath(t))
	if err != nil {
		t.Fatalf("cannot parse sidecar binary: %v", err)
	}
	defer binary.Close()

	var loads []*elf.Prog
	for _, prog := range binary.Progs {
		if prog.Type == elf.PT_LOAD {
			loads = append(loads, prog)
		}
	}
	want := []elf.ProgFlag{elf.PF_R | elf.PF_X, elf.PF_R | elf.PF_W}
	if len(loads) != len(want) {
		t.Fatalf("sidecar has %d loadable segments, expected %d (text and stack)", len(loads), len(want))
	}
	for i, load := range loads {
		if load.Flags != want[i] {
			t.Errorf("loadable segment %d at %#x is %v, expected %v", i, load.Vaddr, load.Flags, want[i])
		}
	}
}

// TestParkingSocketClosedWithoutMessage checks that the sidecar stops
// watching its socket when the Sentry closes its end, and still holds
// the inherited files until the Sentry exits.
func TestParkingSocketClosedWithoutMessage(t *testing.T) {
	sentry, sidecar := socketPair(t)
	inheritedR, inheritedW := heldPipe(t)
	wantHeld := linkOf(t, inheritedW)
	p := startParking(t, sidecar, []string{"/dev/zero"}, inheritedW)
	sidecar.Close()
	inheritedW.Close()
	sentry.Close()
	expectReleased(t, p.strayR, "stray FD")

	p.waitHeld(t, wantHeld)
	p.expectIdle(t)
	expectHeld(t, inheritedR, "inherited file")
	p.stopSandbox(t)
	expectReleased(t, inheritedR, "inherited file")
	p.waitExit(t)
}

// TestParkingNothingToHold checks that with no inherited files, the sidecar
// exits when the Sentry closes its end of the socket.
func TestParkingNothingToHold(t *testing.T) {
	sentry, sidecar := socketPair(t)
	p := startParking(t, sidecar, []string{"/dev/zero"})
	sidecar.Close()
	p.waitSlim(t)
	sentry.Close()
	// The stand-in sandbox still runs.
	p.waitExit(t)
}

// TestParkingNoCloseRange checks that the sidecar exits when it cannot close
// the FDs that it doesn't expect.
func TestParkingNoCloseRange(t *testing.T) {
	inheritedR, inheritedW := heldPipe(t)
	// The first FD that the sidecar closes is FD 6, after its one held file.
	// Deny close_range via seccomp.
	t.Setenv(denyEnv, fmt.Sprintf("%d,%d", unix.SYS_CLOSE_RANGE, 6))
	p := startParking(t, nil, nil, inheritedW)
	inheritedW.Close()
	// The stand-in sandbox still runs.
	expectReleased(t, inheritedR, "inherited file")
	expectReleased(t, p.strayR, "stray FD")
	p.waitExitStatus(t, 1)
}

// TestParkingMemoryFootprint verifies the sidecar's exact post-startup
// memory numbers. Every chunk of process memory is precisely accounted for,
// thank you very much.
func TestParkingMemoryFootprint(t *testing.T) {
	if os.Getpagesize() != 4096 {
		t.Skipf("the sidecar only self-minimizes on 4KiB-page kernels but current page size is %d", os.Getpagesize())
	}
	_, heldW := heldPipe(t)
	p := startParking(t, nil, []string{"/dev/zero", "anon_inode:kvm-vm"}, heldW)
	heldW.Close()
	expectReleased(t, p.strayR, "stray FD")
	p.waitSlim(t)
	pid := p.cmd.Process.Pid

	status := procStatus(t, pid)
	for _, want := range []struct {
		field string
		kb    int
	}{
		{"VmSize", 8}, // Two pages: text page, and .bss stack page.
		{"VmExe", 4},  // Text page.
		{"VmData", 4}, // .bss stack page.
		{"VmStk", 0},  // Original stack is unmapped.
		{"VmLib", 0},
		{"Threads", 1}, // Single-threaded of course.
	} {
		got, ok := status[want.field]
		if !ok {
			t.Errorf("%s missing from /proc/%d/status", want.field, pid)
			continue
		}
		if got != want.kb {
			t.Errorf("%s is %d, expected %d", want.field, got, want.kb)
		}
	}

	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		t.Fatalf("cannot read sidecar maps: %v", err)
	}
	// Ignore the [vsyscall] page.
	var mappings []string
	for _, mapping := range strings.Split(strings.TrimSpace(string(maps)), "\n") {
		if !strings.HasSuffix(mapping, "[vsyscall]") {
			mappings = append(mappings, mapping)
		}
	}
	if len(mappings) != 2 {
		t.Errorf("sidecar has %d mappings, expected exactly 2 (text and stack):\n%s", len(mappings), maps)
	}
}
