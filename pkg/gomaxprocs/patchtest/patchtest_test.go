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

// Package patchtest_test tests `//tools:go_static_gomaxprocs.patch` and the
// binaries that use it.
package patchtest_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

// cgroupFiles are the files that the Go runtime opens first when it looks for
// a cgroup CPU limit.
var cgroupFiles = []string{"/proc/self/cgroup", "/proc/self/mountinfo"}

// syscallInfo is `struct ptrace_syscall_info` at a syscall entry.
type syscallInfo struct {
	Op                 uint8
	_                  [3]uint8
	Arch               uint32
	InstructionPointer uint64
	StackPointer       uint64
	Nr                 uint64
	Args               [6]uint64
}

// run runs `argv` with only `env` as its environment.
// `argv[0]` is a path for `testutil.FindFile`.
// Returns the stdout data and the start of each path that its main thread
// used in `openat` syscalls.
func run(t *testing.T, env []string, argv ...string) (string, []string) {
	t.Helper()
	binary, err := testutil.FindFile(argv[0])
	if err != nil {
		t.Fatalf("cannot find %s: %v", argv[0], err)
	}
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatalf("cannot create output file: %v", err)
	}
	defer out.Close()
	cmd := exec.Command(binary, argv[1:]...)
	cmd.Env = env
	if cmd.Env == nil {
		cmd.Env = []string{} // `nil` passes on the environment of the test.
	}
	cmd.Stdout = out
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &unix.SysProcAttr{Ptrace: true}
	runtime.LockOSThread() // Needed for ptrace to work.
	defer runtime.UnlockOSThread()
	if err := cmd.Start(); err != nil {
		t.Fatalf("cannot start %s: %v", argv[0], err)
	}
	defer cmd.Process.Release()
	pid := cmd.Process.Pid
	var opened []string
	for first := true; ; first = false {
		var ws unix.WaitStatus
		if _, err := unix.Wait4(pid, &ws, 0, nil); err != nil {
			t.Fatalf("cannot wait for %s: %v", argv[0], err)
		}
		if !ws.Stopped() {
			if !ws.Exited() || ws.ExitStatus() != 0 {
				t.Fatalf("%s failed with wait status %#x", argv[0], uint32(ws))
			}
			break
		}
		var sig int
		switch {
		case first:
			if err := unix.PtraceSetOptions(pid, unix.PTRACE_O_TRACESYSGOOD|unix.PTRACE_O_EXITKILL); err != nil {
				t.Fatalf("cannot set ptrace options: %v", err)
			}
		case ws.StopSignal() == unix.SIGTRAP|0x80:
			// Syscall stop, marked with 0x80 per `PTRACE_O_TRACESYSGOOD`.
			// ptrace requests fail with `ESRCH` once another thread has ended the
			// process.
			var info syscallInfo
			if _, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GET_SYSCALL_INFO, uintptr(pid), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info)), 0, 0); errno != 0 && errno != unix.ESRCH {
				t.Fatalf("cannot get syscall info: %v", errno)
			}
			if info.Op == unix.PTRACE_SYSCALL_INFO_ENTRY && info.Nr == unix.SYS_OPENAT {
				// Read the path argument.
				var path [64]byte
				n, err := unix.PtracePeekData(pid, uintptr(info.Args[1]), path[:])
				if end := bytes.IndexByte(path[:n], 0); end >= 0 {
					n = end
				} else if err != nil && err != unix.ESRCH {
					t.Fatalf("cannot read openat path: %v", err)
				}
				opened = append(opened, string(path[:n]))
			}
		default:
			sig = int(ws.StopSignal())
		}
		if err := unix.PtraceSyscall(pid, sig); err != nil && err != unix.ESRCH {
			t.Fatalf("cannot resume %s: %v", argv[0], err)
		}
	}
	if len(opened) == 0 {
		t.Fatalf("saw no openat from %s", argv[0])
	}
	output, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatalf("cannot read output file: %v", err)
	}
	return string(output), opened
}

func TestStaticGOMAXPROCS(t *testing.T) {
	// `gomaxprocs_non_linked` has no static `GOMAXPROCS`.
	got, opened := run(t, []string{"GOMAXPROCS=5"}, "pkg/gomaxprocs/patchtest/gomaxprocs_non_linked")
	if got != "5\n" {
		t.Errorf("got GOMAXPROCS %q without static GOMAXPROCS, expected %q", got, "5\n")
	}
	if !slices.Contains(opened, cgroupFiles[0]) {
		t.Fatalf("binary without static GOMAXPROCS opened %q, expected %s", opened, cgroupFiles[0])
	}

	for _, tc := range []struct {
		name     string
		env      []string
		expected string
	}{
		{name: "static", expected: "7\n"},
		{name: "environment", env: []string{"GOMAXPROCS=5"}, expected: "5\n"},
		{name: "zero environment", env: []string{"GOMAXPROCS=0"}, expected: "7\n"},
		{name: "negative environment", env: []string{"GOMAXPROCS=-3"}, expected: "7\n"},
		{name: "out-of-range environment", env: []string{"GOMAXPROCS=99999999999"}, expected: "7\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, opened := run(t, tc.env, "pkg/gomaxprocs/patchtest/gomaxprocs_static_7")
			if got != tc.expected {
				t.Errorf("got GOMAXPROCS %q, expected %q", got, tc.expected)
			}
			for _, file := range cgroupFiles {
				if slices.Contains(opened, file) {
					t.Errorf("gomaxprocs_static_7 opened %s", file)
				}
			}
		})
	}
}

func TestReleaseBinariesSkipCgroupLookup(t *testing.T) {
	for _, argv := range [][]string{
		{"release/runsc", "--version"},
		{"release/gvisor-bin/gvisor_sentry", "--version"},
		{"release/containerd-shim-runsc-v1", "-v"},
	} {
		t.Run(filepath.Base(argv[0]), func(t *testing.T) {
			_, opened := run(t, nil, argv...)
			for _, file := range cgroupFiles {
				if slices.Contains(opened, file) {
					t.Errorf("%s opened %s", argv[0], file)
				}
			}
		})
	}
}
