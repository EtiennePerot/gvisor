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

package systrap

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/seccomp/precompiledseccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/stubfilter"
)

// Stub layout used by the tests.
const (
	testMaxUserAddr  = uint64(0x7eff00000000)
	testStubStart    = uint64(0x7f0010000000)
	testSysmsgStart  = testStubStart + 0x2000
	testSigreturnIP  = testSysmsgStart + 0x10
	testExecMapEnd   = testStubStart + 0x6000
	testSysmsgRules  = testExecMapEnd
	testSyscallRules = testExecMapEnd + 0x2000
	testROMapEnd     = testStubStart + 0x9000

	// testStubData is a syscall thread message, below the context queue.
	testStubData     = testROMapEnd + 0x1000
	testContextQueue = testROMapEnd + 0x100000
	testContextData  = testContextQueue + 0x40

	// Instruction pointers after a system call instruction in the stub init
	// code, in the sysmsg code, in the guest code, and in the vsyscall page.
	testInitIP     = testStubStart + 0x40
	testSysmsgIP   = testSysmsgStart + 0x80
	testGuestIP    = uint64(0x13370000)
	testVsyscallIP = uint64(0xffffffffff600009)

	// test4GiB is the difference between two adjacent upper 32-bit values.
	test4GiB = uint64(1) << 32
)

// System call arguments of the stub.
const (
	testRW  = unix.PROT_READ | unix.PROT_WRITE
	testRX  = unix.PROT_READ | unix.PROT_EXEC
	testRWX = testRW | unix.PROT_EXEC

	// testSharedMapFlags are the `mmap` flags of guest mappings,
	// without `MAP_POPULATE`, and of shared stub mappings.
	testSharedMapFlags = unix.MAP_SHARED | unix.MAP_FIXED

	// testPrivateMapFlags are the `mmap` flags of private stub mappings.
	testPrivateMapFlags = unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED

	testCloneStub   = uint64(unix.CLONE_FILES | unix.CLONE_PARENT | unix.SIGCHLD)
	testCloneSysmsg = uint64(unix.CLONE_FILES | unix.CLONE_FS | unix.CLONE_VM | unix.CLONE_PTRACE | linux.SIGKILL)
	testSigstop     = uint64(unix.SIGSTOP)
)

// Seccomp actions.
const (
	allow  = uint32(linux.SECCOMP_RET_ALLOW)
	trap   = uint32(linux.SECCOMP_RET_TRAP)
	notify = uint32(linux.SECCOMP_RET_USER_NOTIF)
)

// Stub program names.
const (
	progStub    = stubfilter.StubProcessName
	progSysmsg  = stubfilter.SysmsgThreadName
	progSyscall = stubfilter.SyscallThreadName
)

// Programs that apply to each kind of stub thread.
var (
	// Threads with only the StubProcess program: the ptrace thread of the
	// source stub process, syscall threads that use the futex loop, and new
	// sysmsg threads of those syscall threads before the Sentry installs the
	// SysmsgThread program.
	stackSource = []string{progStub}
	// Syscall threads that use seccomp notifications.
	stackSyscall = []string{progStub, progSyscall}
	// Sysmsg threads of stub processes whose syscall thread uses the futex
	// loop.
	stackFutexSysmsg = []string{progStub, progSysmsg}
	// Sysmsg threads of stub processes whose syscall thread uses seccomp
	// notifications.
	stackSysmsg = []string{progStub, progSyscall, progSysmsg}
)

// stubProgram is a stub program with its variables for one layout.
type stubProgram struct {
	name string
	vars precompiledseccomp.Values
	fn   func(precompiledseccomp.Values) *seccomp.Program
}

// stubPrograms returns the stub programs with their variables for `l`.
func stubPrograms(l stubfilter.StubLayout) []stubProgram {
	return append([]stubProgram{
		{progStub, stubfilter.StubProcessVars(l), stubfilter.StubProcess},
		{progSysmsg, stubfilter.SysmsgThreadVars(l.Start, l.SysmsgStart), stubfilter.SysmsgThread},
		{progSyscall, nil, stubfilter.SyscallThread},
	}, archStubPrograms(l)...)
}

// testLayout returns a StubLayout with the test offsets at stubStart.
func testLayout(maxUserAddr, stubStart uint64) stubfilter.StubLayout {
	return stubfilter.StubLayout{
		MaxUserAddress: maxUserAddr,
		Start:          stubStart,
		SysmsgStart:    stubStart + (testSysmsgStart - testStubStart),
		SigreturnIP:    stubStart + (testSigreturnIP - testStubStart),
		ExecMapEnd:     stubStart + (testExecMapEnd - testStubStart),
		SyscallRules:   stubStart + (testSyscallRules - testStubStart),
		ROMapEnd:       stubStart + (testROMapEnd - testStubStart),
	}
}

// Edge-case layouts.
var (
	// The lower 32 bits of Start are 0.
	testLayoutLow32Zero = testLayout(testMaxUserAddr, 0x7f0100000000)

	// The lower 32 bits of ROMapEnd are 0xfffff000.
	testLayoutLow32Max = testLayout(testMaxUserAddr, 0x7f00fffff000-(testROMapEnd-testStubStart))

	// MaxUserAddress and Start have the same upper 32 bits.
	testLayoutSameUpper32 = testLayout(0x7f0000000000, testStubStart)

	// The stub is just below 1<<56, as with 57-bit virtual addresses.
	testLayoutHigh = testLayout(0xfe000000000000, 0xfffffef0000000)
)

// TestStubFilterPrecompiled checks that rendering the precompiled stub
// programs yields the same bytecode as compiling them with the same values.
func TestStubFilterPrecompiled(t *testing.T) {
	layouts := []stubfilter.StubLayout{testLayoutLow32Zero, testLayoutLow32Max, testLayoutSameUpper32, testLayoutHigh}
	for range 16 {
		maxUserAddr := rand.Uint64N(1<<47) &^ uint64(hostarch.PageMask)
		start := maxUserAddr + (rand.Uint64N(1<<40) &^ uint64(hostarch.PageMask))
		stubStart := uint64(alignStubStart(uintptr(start), uintptr(testROMapEnd-testStubStart)))
		layouts = append(layouts, testLayout(maxUserAddr, stubStart))
	}
	prev := map[string][]bpf.Instruction{}
	for _, l := range layouts {
		for _, test := range stubPrograms(l) {
			want, _, err := test.fn(test.vars).Build()
			if err != nil {
				t.Fatalf("%s (layout=%+v): cannot build program: %v", test.name, l, err)
			}
			got := renderStubFilter(test.name, test.vars)
			if !slices.Equal(got, want) {
				t.Errorf("%s (layout=%+v): rendered precompiled program differs from compiled program:\ngot:  %v\nwant: %v", test.name, l, got, want)
			}
			if test.vars != nil {
				if slices.Equal(got, prev[test.name]) {
					t.Errorf("%s: rendered program does not depend on layout %+v", test.name, l)
				}
				prev[test.name] = got
			}
		}
	}
}

// TestStubProcessVarsLayoutChecks checks that `StubProcessVars` rejects
// layouts that are not in order or that have more than one upper 32-bit
// value.
func TestStubProcessVarsLayoutChecks(t *testing.T) {
	good := testLayout(testMaxUserAddr, testStubStart)
	for _, test := range []struct {
		name   string
		modify func(*stubfilter.StubLayout)
		panics bool
	}{
		{"good", func(*stubfilter.StubLayout) {}, false},
		{"low32_max", func(l *stubfilter.StubLayout) { *l = testLayoutLow32Max }, false},
		{"max_user_addr_at_start", func(l *stubfilter.StubLayout) { l.MaxUserAddress = l.Start }, false},
		{"sigreturn_ip_at_exec_map_end", func(l *stubfilter.StubLayout) { l.SigreturnIP = l.ExecMapEnd }, false},
		{"max_user_addr_above_start", func(l *stubfilter.StubLayout) { l.MaxUserAddress = l.Start + 1 }, true},
		{"sysmsg_start_at_start", func(l *stubfilter.StubLayout) { l.SysmsgStart = l.Start }, true},
		{"sigreturn_ip_at_sysmsg_start", func(l *stubfilter.StubLayout) { l.SigreturnIP = l.SysmsgStart }, true},
		{"sigreturn_ip_above_exec_map_end", func(l *stubfilter.StubLayout) { l.SigreturnIP = l.ExecMapEnd + 1 }, true},
		{"syscall_rules_at_exec_map_end", func(l *stubfilter.StubLayout) { l.SyscallRules = l.ExecMapEnd }, true},
		{"ro_map_end_at_syscall_rules", func(l *stubfilter.StubLayout) { l.ROMapEnd = l.SyscallRules }, true},
		{"ro_map_end_other_upper32", func(l *stubfilter.StubLayout) { l.ROMapEnd += test4GiB }, true},
		{"ro_map_end_at_4gib_boundary", func(l *stubfilter.StubLayout) {
			*l = testLayout(testMaxUserAddr, 0x7f0100000000-(testROMapEnd-testStubStart))
		}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := good
			test.modify(&l)
			defer func() {
				if panicked := recover() != nil; panicked != test.panics {
					t.Errorf("StubProcessVars(%+v): panicked = %t, want %t", l, panicked, test.panics)
				}
			}()
			stubfilter.StubProcessVars(l)
		})
	}
}

// TestAlignStubStart checks `alignStubStart` at the edges of 4 GiB.
func TestAlignStubStart(t *testing.T) {
	const length = 0x9000
	for _, test := range []struct {
		start, want uintptr
	}{
		{0x7f0010000000, 0x7f0010000000},
		{0x7f00ffff6000, 0x7f00ffff6000},
		{0x7f00ffff7000, 0x7f0100000000},
		{0x7f00fffff000, 0x7f0100000000},
		{0x7f0100000000, 0x7f0100000000},
	} {
		if got := alignStubStart(test.start, length); got != test.want {
			t.Errorf("alignStubStart(%#x, %#x) = %#x, want %#x", test.start, length, got, test.want)
		}
	}
}

// stubFilters contains the stub programs compiled for one layout.
type stubFilters map[string]bpf.Program

// compileStubFilters renders and compiles the stub programs for l.
func compileStubFilters(t *testing.T, l stubfilter.StubLayout) stubFilters {
	t.Helper()
	filters := stubFilters{}
	for _, p := range stubPrograms(l) {
		prog, err := bpf.Compile(renderStubFilter(p.name, p.vars), true)
		if err != nil {
			t.Fatalf("cannot compile %s: %v", p.name, err)
		}
		filters[p.name] = prog
	}
	return filters
}

// run returns the action of program prog for the given input.
func (f stubFilters) run(t *testing.T, prog string, auditArch uint32, nr uintptr, ip uint64, args [6]uint64) uint32 {
	t.Helper()
	return runProgram(t, f[prog], auditArch, nr, ip, args)
}

// runProgram returns the action of prog for the given input.
func runProgram(t *testing.T, prog bpf.Program, auditArch uint32, nr uintptr, ip uint64, args [6]uint64) uint32 {
	t.Helper()
	data := linux.SeccompData{
		Nr:                 int32(nr),
		Arch:               auditArch,
		InstructionPointer: ip,
		Args:               args,
	}
	buf := make([]byte, data.SizeBytes())
	ret, err := bpf.Exec[bpf.NativeEndian](prog, seccomp.DataAsBPFInput(&data, buf))
	if err != nil {
		t.Fatalf("cannot execute program: %v", err)
	}
	return ret
}

// runStack returns the action that the kernel takes for a thread with the
// given programs.
func (f stubFilters) runStack(t *testing.T, progs []string, nr uintptr, ip uint64, args [6]uint64) uint32 {
	t.Helper()
	var ret uint32
	for i, prog := range progs {
		r := f.run(t, prog, seccomp.LINUX_AUDIT_ARCH, nr, ip, args)
		// Lower wins.
		if i == 0 || int32(r&linux.SECCOMP_RET_ACTION_FULL) < int32(ret&linux.SECCOMP_RET_ACTION_FULL) {
			ret = r
		}
	}
	return ret
}

// stubFilterCase is a seccomp input and the expected action of one stub
// program.
type stubFilterCase struct {
	prog string
	name string
	nr   uintptr
	ip   uint64
	args [6]uint64
	want uint32
}

// checkStubFilterCases runs each case against the stub programs for the test
// layout.
func checkStubFilterCases(t *testing.T, cases []stubFilterCase) {
	t.Helper()
	f := compileStubFilters(t, testLayout(testMaxUserAddr, testStubStart))
	for _, c := range cases {
		if got := f.run(t, c.prog, seccomp.LINUX_AUDIT_ARCH, c.nr, c.ip, c.args); got != c.want {
			t.Errorf("%s/%s: got %#x, want %#x", c.prog, c.name, got, c.want)
		}
	}
}

// stubCodeRegion identifies the stub code that makes a system call.
type stubCodeRegion int

const (
	// initCode is the stub init code.
	initCode stubCodeRegion = iota

	// sysmsgCode is the sysmsg code.
	sysmsgCode

	// restorerCode is the system call instruction of the signal restorer,
	// in the sysmsg code.
	restorerCode

	// sharedCodeFromInit is the init code, for a system call that both code
	// regions make.
	sharedCodeFromInit

	// sharedCodeFromSysmsg is the sysmsg code, for a system call that both
	// code regions make.
	sharedCodeFromSysmsg

	// anyCode is the init code, for a system call that the StubProcess
	// program allows from all code.
	anyCode
)

// stubSyscall is a system call that the stub makes.
type stubSyscall struct {
	name   string
	code   stubCodeRegion
	nr     uintptr
	args   [6]uint64
	stacks [][]string
	want   uint32
}

// ip returns the instruction pointer of s.
func (s stubSyscall) ip() uint64 {
	switch s.code {
	case initCode, sharedCodeFromInit, anyCode:
		return testInitIP
	case restorerCode:
		return testSigreturnIP
	}
	return testSysmsgIP
}

// stubSyscalls returns the system calls that the stub makes, with the
// programs of the threads that make them.
func stubSyscalls() []stubSyscall {
	// Threads that run the stub init code or that get injected system calls.
	initStacks := [][]string{stackSource, stackSyscall}
	sysmsgStacks := [][]string{stackFutexSysmsg, stackSysmsg}
	return append([]stubSyscall{
		// Stub process bootstrap.
		{"prctl_pdeathsig", initCode, unix.SYS_PRCTL, [6]uint64{unix.PR_SET_PDEATHSIG, uint64(unix.SIGKILL), 3, 4, 5, 6}, initStacks, allow},
		{"getppid", initCode, unix.SYS_GETPPID, [6]uint64{1, 2, 3, 4, 5, 6}, [][]string{stackSource}, allow},
		{"getpid", initCode, unix.SYS_GETPID, [6]uint64{1, 2, 3, 4, 5, 6}, [][]string{stackSource}, allow},
		{"kill_self", initCode, unix.SYS_KILL, [6]uint64{1234, testSigstop, 3, 4, 5, 6}, [][]string{stackSource}, allow},
		{"kill_pid_one", initCode, unix.SYS_KILL, [6]uint64{1, testSigstop}, [][]string{stackSource}, allow},
		{"exit", initCode, unix.SYS_EXIT, [6]uint64{1}, [][]string{stackSource}, allow},
		{"munmap_above_stub", anyCode, unix.SYS_MUNMAP, [6]uint64{testROMapEnd, uint64(maximumUserAddress) - testROMapEnd}, [][]string{stackSource}, allow},
		{"seccomp_syscall_rules", initCode, seccomp.SYS_SECCOMP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER, testSyscallRules}, [][]string{stackSource}, allow},
		{"clone_stub", initCode, unix.SYS_CLONE, [6]uint64{testCloneStub}, [][]string{stackSource}, allow},

		// Syscall loops
		{"futex_wait_syscall_loop", sharedCodeFromInit, unix.SYS_FUTEX, [6]uint64{testStubData, linux.FUTEX_WAIT, 3}, [][]string{stackSource}, allow},
		{"futex_wait_syscall_loop_ro_end", sharedCodeFromInit, unix.SYS_FUTEX, [6]uint64{testROMapEnd, linux.FUTEX_WAIT, 3}, [][]string{stackSource}, allow},
		{"futex_wake_syscall_loop", sharedCodeFromInit, unix.SYS_FUTEX, [6]uint64{testStubData, linux.FUTEX_WAKE, 1}, [][]string{stackSource}, allow},
		{"exit_group_seccomp_loop", initCode, unix.SYS_EXIT_GROUP, [6]uint64{}, [][]string{stackSyscall}, notify},

		// Later seccomp_loop iterations call exit_group with non-zero
		// argument registers.
		{"exit_group_seccomp_loop_args", initCode, unix.SYS_EXIT_GROUP, [6]uint64{testStubData, linux.FUTEX_WAKE, 1}, [][]string{stackSyscall}, notify},

		// Sentry syscalls
		{"mmap_guest", initCode, unix.SYS_MMAP, [6]uint64{0x400000, 0x1000, testRX, testSharedMapFlags, 5}, initStacks, allow},
		{"mmap_guest_rwx", initCode, unix.SYS_MMAP, [6]uint64{0x400000, 0x1000, testRWX, testSharedMapFlags, 5}, initStacks, allow},
		{"mmap_guest_populate", initCode, unix.SYS_MMAP, [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags | unix.MAP_POPULATE, 5}, initStacks, allow},
		{"mmap_guest_top", initCode, unix.SYS_MMAP, [6]uint64{testMaxUserAddr - 0x1000, 0x1000, testRW, testSharedMapFlags, 5}, initStacks, allow},
		{"munmap_guest", anyCode, unix.SYS_MUNMAP, [6]uint64{0, testStubStart}, initStacks, allow},
		{"mmap_stub_shared_r", initCode, unix.SYS_MMAP, [6]uint64{testStubData, 0x1000, unix.PROT_READ, testSharedMapFlags, 5}, initStacks, allow},
		{"mmap_stub_shared_rw", initCode, unix.SYS_MMAP, [6]uint64{testROMapEnd, 0x1000, testRW, testSharedMapFlags, 5}, initStacks, allow},
		{"mmap_stub_shared_high", initCode, unix.SYS_MMAP, [6]uint64{testStubData + test4GiB, 0x1000, testRW, testSharedMapFlags, 5}, initStacks, allow},
		{"mmap_stub_anon", initCode, unix.SYS_MMAP, [6]uint64{testStubData, 0x1000, testRW, testPrivateMapFlags}, initStacks, allow},
		{"clone_sysmsg", initCode, unix.SYS_CLONE, [6]uint64{testCloneSysmsg}, initStacks, allow},
		{"prctl_sud", initCode, unix.SYS_PRCTL, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_ON, testStubStart, testROMapEnd - testStubStart}, initStacks, allow},
		{"sigaltstack", initCode, unix.SYS_SIGALTSTACK, [6]uint64{testStubData}, initStacks, allow},
		{"sigaltstack_ro_end", initCode, unix.SYS_SIGALTSTACK, [6]uint64{testROMapEnd}, initStacks, allow},
		{"sigaltstack_high", initCode, unix.SYS_SIGALTSTACK, [6]uint64{testStubData + test4GiB}, initStacks, allow},
		{"seccomp_sysmsg_rules", initCode, seccomp.SYS_SECCOMP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, 0, testSysmsgRules}, initStacks, allow},

		// Sysmsg
		{"futex_wait_sysmsg", sharedCodeFromSysmsg, unix.SYS_FUTEX, [6]uint64{testContextData, linux.FUTEX_WAIT, 0}, sysmsgStacks, allow},
		{"futex_wake_sysmsg", sharedCodeFromSysmsg, unix.SYS_FUTEX, [6]uint64{testContextQueue, linux.FUTEX_WAKE, 1}, sysmsgStacks, allow},
		{"rt_sigreturn", restorerCode, unix.SYS_RT_SIGRETURN, [6]uint64{}, sysmsgStacks, allow},
	}, archStubSyscalls()...)
}

// TestStubFilterStubSyscalls checks the combined action of the programs of
// each kind of stub thread, for the system calls that the stub makes and for
// the same system calls from other instruction pointers.
func TestStubFilterStubSyscalls(t *testing.T) {
	f := compileStubFilters(t, testLayout(testMaxUserAddr, testStubStart))
	for _, s := range stubSyscalls() {
		otherIPs := []uint64{
			testGuestIP,
			testVsyscallIP,
			s.ip() + test4GiB,
			s.ip() - test4GiB,
			testROMapEnd + 2,
			testStubStart,
		}
		switch s.code {
		case initCode:
			otherIPs = append(otherIPs, testSysmsgIP, testSysmsgStart+2)
		case sysmsgCode:
			otherIPs = append(otherIPs, testInitIP, testSysmsgStart, testExecMapEnd+2)
		case restorerCode:
			otherIPs = append(otherIPs, testInitIP, testSysmsgIP, testSigreturnIP-2, testSigreturnIP+2)
		case anyCode:
			otherIPs = nil
		default:
			otherIPs = append(otherIPs, testExecMapEnd+2)
		}
		for _, stack := range s.stacks {
			if got := f.runStack(t, stack, s.nr, s.ip(), s.args); got != s.want {
				t.Errorf("%v/%s: got %#x, want %#x", stack, s.name, got, s.want)
			}
			for _, ip := range otherIPs {
				if got := f.runStack(t, stack, s.nr, ip, s.args); got != trap {
					t.Errorf("%v/%s from IP %#x: got %#x, want %#x", stack, s.name, ip, got, trap)
				}
			}
		}
		if s.code != initCode && s.code != anyCode {
			continue
		}
		for _, stack := range [][]string{stackFutexSysmsg, stackSysmsg} {
			if got := f.runStack(t, stack, s.nr, s.ip(), s.args); got != trap {
				t.Errorf("%v/%s: got %#x, want %#x", stack, s.name, got, trap)
			}
		}
	}
}

// TestStubFilterEdgeLayouts checks the instruction pointer and address
// boundaries for the test layout, for layouts at the edges of 4 GiB
// and for the layout of the real stub.
func TestStubFilterEdgeLayouts(t *testing.T) {
	newSystrapTest(t)
	layouts := []stubfilter.StubLayout{testLayout(testMaxUserAddr, testStubStart), testLayoutLow32Zero, testLayoutLow32Max, testLayoutSameUpper32, testLayoutHigh, stubLayout()}
	for _, l := range layouts {
		f := compileStubFilters(t, l)
		for _, c := range []struct {
			nr   uintptr
			ip   uint64
			want uint32
		}{
			{unix.SYS_GETPID, l.Start - 2, trap},
			{unix.SYS_GETPID, l.Start, trap},
			{unix.SYS_GETPID, l.Start + 2, allow},
			{unix.SYS_GETPID, l.SysmsgStart, allow},
			{unix.SYS_GETPID, l.SysmsgStart + 2, trap},
			{unix.SYS_RT_SIGRETURN, l.SigreturnIP - 2, trap},
			{unix.SYS_RT_SIGRETURN, l.SigreturnIP, allow},
			{unix.SYS_RT_SIGRETURN, l.SigreturnIP + 2, trap},
			{unix.SYS_GETPID, l.Start + 2 + test4GiB, trap},
			{unix.SYS_GETPID, l.Start + 2 - test4GiB, trap},
			{unix.SYS_RT_SIGRETURN, l.SigreturnIP + test4GiB, trap},
			{unix.SYS_RT_SIGRETURN, l.SigreturnIP - test4GiB, trap},
		} {
			if got := f.run(t, progStub, seccomp.LINUX_AUDIT_ARCH, c.nr, c.ip, [6]uint64{}); got != c.want {
				t.Errorf("layout %+v: system call %d from IP %#x: got %#x, want %#x", l, c.nr, c.ip, got, c.want)
			}
		}
		futexWait := [6]uint64{l.ROMapEnd, linux.FUTEX_WAIT, 3}
		for _, c := range []struct {
			ip   uint64
			want uint32
		}{
			{l.Start, trap},
			{l.Start + 2, allow},
			{l.ExecMapEnd, allow},
			{l.ExecMapEnd + 2, trap},
		} {
			if got := f.run(t, progStub, seccomp.LINUX_AUDIT_ARCH, unix.SYS_FUTEX, c.ip, futexWait); got != c.want {
				t.Errorf("layout %+v: futex from IP %#x: got %#x, want %#x", l, c.ip, got, c.want)
			}
		}
		for _, c := range []struct {
			name string
			nr   uintptr
			args [6]uint64
			want uint32
		}{
			{"futex_at_ro_end", unix.SYS_FUTEX, [6]uint64{l.ROMapEnd, linux.FUTEX_WAKE, 1}, allow},
			{"futex_above_ro_end", unix.SYS_FUTEX, [6]uint64{l.ROMapEnd + 0x1000, linux.FUTEX_WAKE, 1}, allow},
			{"futex_below_ro_end", unix.SYS_FUTEX, [6]uint64{l.ROMapEnd - 0x1000, linux.FUTEX_WAKE, 1}, trap},
			{"sigaltstack_at_ro_end", unix.SYS_SIGALTSTACK, [6]uint64{l.ROMapEnd}, allow},
			{"sigaltstack_below_ro_end", unix.SYS_SIGALTSTACK, [6]uint64{l.ROMapEnd - 0x1000}, trap},
			{"mmap_shared_at_ro_end", unix.SYS_MMAP, [6]uint64{l.ROMapEnd, 0x1000, testRW, testSharedMapFlags, 5}, allow},
			{"mmap_guest_top", unix.SYS_MMAP, [6]uint64{l.MaxUserAddress - 0x1000, 0x1000, testRW, testSharedMapFlags, 5}, allow},
			{"mmap_guest_at_max_user_addr", unix.SYS_MMAP, [6]uint64{l.MaxUserAddress, 0x1000, testRW, testSharedMapFlags, 5}, trap},
			{"mmap_guest_whole_range", unix.SYS_MMAP, [6]uint64{0, l.MaxUserAddress, testRW, testSharedMapFlags, 5}, allow},
			{"mmap_guest_end_above_max_user_addr", unix.SYS_MMAP, [6]uint64{l.MaxUserAddress - 0x1000, 0x2000, testRW, testSharedMapFlags, 5}, trap},
			{"mmap_guest_unaligned_end_above_max_user_addr", unix.SYS_MMAP, [6]uint64{l.MaxUserAddress - 0x1000, 0x1001, testRW, testSharedMapFlags, 5}, trap},
			{"mmap_guest_into_stub", unix.SYS_MMAP, [6]uint64{l.MaxUserAddress - 0x1000, l.ROMapEnd - l.MaxUserAddress + 0x1000, testRW, testSharedMapFlags, 5}, trap},
			{"mmap_guest_end_wraps", unix.SYS_MMAP, [6]uint64{0x1000, ^uint64(0xfff), testRW, testSharedMapFlags, 5}, trap},
			{"mmap_anon_at_ro_end", unix.SYS_MMAP, [6]uint64{l.ROMapEnd, 0x1000, testRW, testPrivateMapFlags}, allow},
			{"mmap_anon_below_ro_end", unix.SYS_MMAP, [6]uint64{l.ROMapEnd - 0x1000, 0x1000, testRW, testPrivateMapFlags}, trap},
			{"mmap_guest_rx_at_start", unix.SYS_MMAP, [6]uint64{l.Start, 0x1000, testRX, testSharedMapFlags, 5}, trap},
			{"mmap_guest_rx_at_sysmsg_start", unix.SYS_MMAP, [6]uint64{l.SysmsgStart, 0x1000, testRX, testSharedMapFlags, 5}, trap},
			{"prctl_sud", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_ON, l.Start, l.ROMapEnd - l.Start}, allow},
			{"prctl_sud_start_upper32", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_ON, l.Start + test4GiB, l.ROMapEnd - l.Start}, trap},
			{"prctl_sud_len_upper32", unix.SYS_PRCTL, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_ON, l.Start, l.ROMapEnd - l.Start + test4GiB}, trap},
			{"seccomp_sysmsg_rules", seccomp.SYS_SECCOMP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, 0, l.ExecMapEnd}, allow},
			{"seccomp_sysmsg_rules_upper32", seccomp.SYS_SECCOMP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, 0, l.ExecMapEnd + test4GiB}, trap},
			{"seccomp_syscall_rules", seccomp.SYS_SECCOMP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER, l.SyscallRules}, allow},
			{"seccomp_syscall_rules_upper32", seccomp.SYS_SECCOMP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER, l.SyscallRules + test4GiB}, trap},
		} {
			if got := f.run(t, progStub, seccomp.LINUX_AUDIT_ARCH, c.nr, l.Start+2, c.args); got != c.want {
				t.Errorf("layout %+v: %s: got %#x, want %#x", l, c.name, got, c.want)
			}
		}
	}
}

// TestStubFilterConfinement checks the actions of each stub program
// against the filters.
func TestStubFilterConfinement(t *testing.T) {
	checkStubFilterCases(t, []stubFilterCase{
		// mmap: guest mappings
		{progStub, "mmap_guest_prot_none", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, unix.PROT_NONE, testSharedMapFlags, 5}, allow},
		{progStub, "mmap_guest_growsdown", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW | unix.PROT_GROWSDOWN, testSharedMapFlags, 5}, trap},
		{progStub, "mmap_guest_private", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, unix.MAP_PRIVATE | unix.MAP_FIXED, 5}, trap},
		{progStub, "mmap_guest_no_fixed", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, unix.MAP_SHARED, 5}, trap},
		{progStub, "mmap_guest_shared_validate", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, unix.MAP_SHARED_VALIDATE | unix.MAP_FIXED, 5}, trap},
		{progStub, "mmap_guest_fixed_noreplace", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, unix.MAP_SHARED | unix.MAP_FIXED_NOREPLACE, 5}, trap},
		{progStub, "mmap_guest_anonymous", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags | unix.MAP_ANONYMOUS, 5}, trap},
		{progStub, "mmap_guest_hugetlb", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags | unix.MAP_HUGETLB, 5}, trap},
		{progStub, "mmap_guest_flags_upper32", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags | test4GiB, 5}, trap},
		{progStub, "mmap_guest_fd_int_min", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags, 0x80000000}, trap},
		{progStub, "mmap_guest_fd_upper32", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags, 5 | test4GiB}, trap},
		{progStub, "mmap_guest_negative_fd", unix.SYS_MMAP, testInitIP, [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags, ^uint64(0)}, trap},

		// mmap: stub regions
		{progStub, "mmap_stub_shared_rx", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRX, testSharedMapFlags, 5}, trap},
		{progStub, "mmap_stub_shared_populate", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, testSharedMapFlags | unix.MAP_POPULATE, 5}, trap},
		{progStub, "mmap_stub_shared_below_ro_end", unix.SYS_MMAP, testInitIP, [6]uint64{testROMapEnd - 0x1000, 0x1000, testRW, testSharedMapFlags, 5}, trap},
		{progStub, "mmap_stub_shared_other_upper32", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData - test4GiB, 0x1000, testRW, testSharedMapFlags, 5}, trap},
		{progStub, "mmap_stub_shared_no_fixed", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, unix.MAP_SHARED, 5}, trap},
		{progStub, "mmap_stub_shared_validate", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, unix.MAP_SHARED_VALIDATE | unix.MAP_FIXED, 5}, trap},
		{progStub, "mmap_stub_anon_no_fixed", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS}, trap},
		{progStub, "mmap_stub_anon_fixed_noreplace", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED_NOREPLACE}, trap},
		{progStub, "mmap_stub_anon_populate", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, testPrivateMapFlags | unix.MAP_POPULATE}, trap},
		{progStub, "mmap_stub_anon_r", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, unix.PROT_READ, testPrivateMapFlags}, trap},
		{progStub, "mmap_stub_anon_rwx", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRWX, testPrivateMapFlags}, trap},
		{progStub, "mmap_stub_anon_fd", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, testPrivateMapFlags, 5}, trap},
		{progStub, "mmap_stub_anon_offset", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, testPrivateMapFlags, 0, 0x1000}, trap},
		{progStub, "mmap_stub_shared_fd_int_min", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, testSharedMapFlags, 0x80000000}, trap},
		{progStub, "mmap_stub_shared_fd_upper32", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, testSharedMapFlags, 5 | test4GiB}, trap},
		{progStub, "mmap_stub_shared_negative_fd", unix.SYS_MMAP, testInitIP, [6]uint64{testStubData, 0x1000, testRW, testSharedMapFlags, ^uint64(0)}, trap},

		// clone
		{progStub, "clone_stub", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneStub}, allow},
		{progStub, "clone_no_parent", unix.SYS_CLONE, testInitIP, [6]uint64{uint64(unix.CLONE_FILES | unix.SIGCHLD)}, trap},
		{progStub, "clone_stub_stack", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneStub, 0x13371000}, trap},
		{progStub, "clone_stub_arg2", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneStub, 0, 0x13371000}, trap},
		{progStub, "clone_stub_arg3", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneStub, 0, 0, 0x13371000}, trap},
		{progStub, "clone_stub_arg4", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneStub, 0, 0, 0, 0x13372000}, trap},
		{progStub, "clone_sysmsg_stack", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneSysmsg, testStubData}, trap},
		{progStub, "clone_sysmsg_arg2", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneSysmsg, 0, 0x13371000}, trap},
		{progStub, "clone_sysmsg_arg3", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneSysmsg, 0, 0, 0x13371000}, trap},
		{progStub, "clone_sysmsg_arg4", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneSysmsg, 0, 0, 0, 0x13372000}, trap},

		// kill
		{progStub, "kill_max_pid", unix.SYS_KILL, testInitIP, [6]uint64{0x7fffffff, testSigstop}, allow},
		{progStub, "kill_minus_one", unix.SYS_KILL, testInitIP, [6]uint64{^uint64(0), testSigstop}, trap},
		{progStub, "kill_u32_minus_one", unix.SYS_KILL, testInitIP, [6]uint64{0xffffffff, testSigstop}, trap},
		{progStub, "kill_int_min", unix.SYS_KILL, testInitIP, [6]uint64{0x80000000, testSigstop}, trap},
		{progStub, "kill_zero", unix.SYS_KILL, testInitIP, [6]uint64{0, testSigstop}, trap},
		{progStub, "kill_truncated_zero", unix.SYS_KILL, testInitIP, [6]uint64{test4GiB, testSigstop}, trap},
		{progStub, "kill_sigkill", unix.SYS_KILL, testInitIP, [6]uint64{1234, uint64(unix.SIGKILL)}, trap},

		// prctl
		{progStub, "prctl_pdeathsig", unix.SYS_PRCTL, testInitIP, [6]uint64{unix.PR_SET_PDEATHSIG, uint64(unix.SIGKILL)}, allow},
		{progStub, "prctl_pdeathsig_sigterm", unix.SYS_PRCTL, testInitIP, [6]uint64{unix.PR_SET_PDEATHSIG, uint64(unix.SIGTERM)}, trap},
		{progStub, "prctl_no_new_privs", unix.SYS_PRCTL, testInitIP, [6]uint64{linux.PR_SET_NO_NEW_PRIVS, 1}, trap},
		{progStub, "prctl_sud_len", unix.SYS_PRCTL, testInitIP, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_ON, testStubStart, testExecMapEnd - testStubStart}, trap},
		{progStub, "prctl_sud_start", unix.SYS_PRCTL, testInitIP, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_ON, testStubStart + 0x1000, testROMapEnd - testStubStart}, trap},
		{progStub, "prctl_sud_selector", unix.SYS_PRCTL, testInitIP, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_ON, testStubStart, testROMapEnd - testStubStart, 0x1000}, trap},
		{progStub, "prctl_sud_off", unix.SYS_PRCTL, testInitIP, [6]uint64{unix.PR_SET_SYSCALL_USER_DISPATCH, unix.PR_SYS_DISPATCH_OFF}, trap},

		// seccomp
		{progStub, "seccomp_other_rules", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, 0, 0x13372000}, trap},
		{progStub, "seccomp_syscall_rules_no_listener", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, 0, testSyscallRules}, trap},
		{progStub, "seccomp_listener_other_rules", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER, testSysmsgRules}, trap},
		{progStub, "seccomp_tsync", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_TSYNC, testSysmsgRules}, trap},
		{progStub, "seccomp_strict", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{unix.SECCOMP_SET_MODE_STRICT, 0, testSysmsgRules}, trap},

		// futex
		{progStub, "futex_wake_zero", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAKE, 0}, trap},
		{progStub, "futex_wake_two", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAKE, 2}, trap},
		{progStub, "futex_wait_timeout", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAIT, 3, 0x1000}, trap},
		{progStub, "futex_wait_private", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAIT | linux.FUTEX_PRIVATE_FLAG, 3}, trap},
		{progStub, "futex_requeue", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_REQUEUE, 1}, trap},
		{progStub, "futex_below_ro_end", unix.SYS_FUTEX, testSysmsgIP, [6]uint64{testROMapEnd - 4, linux.FUTEX_WAIT, 3}, trap},

		// (Linux ignores the upper 32 bits of the futex operation and value)
		{progStub, "futex_wake_upper32", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAKE | test4GiB, 1 | test4GiB}, allow},
		{progStub, "futex_wait_upper32", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAIT | test4GiB, 3}, allow},
		{progStub, "futex_wait_timeout_upper32", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAIT, 3, test4GiB}, trap},
		{progStub, "futex_wake_op_bit31", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAKE | 1<<31, 1}, trap},
		{progStub, "futex_wake_val_bit31", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAKE, 1 | 1<<31}, trap},
		{progStub, "futex_wait_op_bit31", unix.SYS_FUTEX, testInitIP, [6]uint64{testROMapEnd, linux.FUTEX_WAIT | 1<<31, 3}, trap},
		{progStub, "futex_other_upper32", unix.SYS_FUTEX, testInitIP, [6]uint64{testStubData - test4GiB, linux.FUTEX_WAKE, 1}, trap},
		{progStub, "futex_null", unix.SYS_FUTEX, testInitIP, [6]uint64{0, linux.FUTEX_WAIT, 3}, trap},

		// sigaltstack
		{progStub, "sigaltstack_old", unix.SYS_SIGALTSTACK, testInitIP, [6]uint64{testStubData, 0x1000}, trap},
		{progStub, "sigaltstack_other_upper32", unix.SYS_SIGALTSTACK, testInitIP, [6]uint64{testStubData - test4GiB}, trap},
		{progStub, "sigaltstack_guest", unix.SYS_SIGALTSTACK, testInitIP, [6]uint64{0x400000}, trap},
		{progStub, "sigaltstack_null", unix.SYS_SIGALTSTACK, testInitIP, [6]uint64{0}, trap},

		// System calls that the stub does not make:
		{progStub, "sched_yield", unix.SYS_SCHED_YIELD, testSysmsgIP, [6]uint64{}, trap},
		{progStub, "tkill", unix.SYS_TKILL, testInitIP, [6]uint64{1234, testSigstop}, trap},
		{progStub, "gettid", unix.SYS_GETTID, testInitIP, [6]uint64{}, trap},
		{progStub, "wait4", unix.SYS_WAIT4, testInitIP, [6]uint64{}, trap},
		{progStub, "mprotect", unix.SYS_MPROTECT, testInitIP, [6]uint64{testStubData, 0x1000, testRX}, trap},

		// SysmsgThread
		{progSysmsg, "rt_sigreturn", unix.SYS_RT_SIGRETURN, testSysmsgIP, [6]uint64{}, allow},
		{progSysmsg, "sched_yield", unix.SYS_SCHED_YIELD, testSysmsgIP, [6]uint64{}, trap},

		// SyscallThread traps `kill`, the creation of stub processes, and
		// seccomp listener setup.
		{progSyscall, "clone_stub", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneStub}, trap},
		{progSyscall, "clone_parent_extra_flags", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneStub | unix.CLONE_FS | test4GiB}, trap},
		{progSyscall, "clone_sysmsg", unix.SYS_CLONE, testInitIP, [6]uint64{testCloneSysmsg}, allow},
		{progSyscall, "seccomp_listener", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER, testSyscallRules}, trap},
		{progSyscall, "seccomp_listener_extra_flags", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER | linux.SECCOMP_FILTER_FLAG_TSYNC, testSyscallRules}, trap},
		{progSyscall, "seccomp_no_listener", seccomp.SYS_SECCOMP, testInitIP, [6]uint64{linux.SECCOMP_SET_MODE_FILTER, 0, testSysmsgRules}, allow},
		{progSyscall, "kill", unix.SYS_KILL, testInitIP, [6]uint64{1234, testSigstop}, trap},
		{progSyscall, "getpid", unix.SYS_GETPID, testInitIP, [6]uint64{}, allow},
		{progSyscall, "exit_group", unix.SYS_EXIT_GROUP, testInitIP, [6]uint64{}, notify},
		{progSyscall, "mmap", unix.SYS_MMAP, testInitIP, [6]uint64{}, allow},
	})
}

// TestStubFilterMmapBits checks the bits of the protection, flags, FD and
// offset arguments of each `mmap` rule.
func TestStubFilterMmapBits(t *testing.T) {
	f := compileStubFilters(t, testLayout(testMaxUserAddr, testStubStart))
	const anyBit = ^uint64(0)
	for _, c := range []struct {
		name string
		args [6]uint64
		// want holds, for the arguments 2 to 5, the bits that the rule
		// accepts when one of them changes in args.
		want [4]uint64
	}{
		{"guest", [6]uint64{0x400000, 0x1000, testRW, testSharedMapFlags, 5}, [4]uint64{testRWX, unix.MAP_POPULATE, math.MaxInt32, anyBit}},
		{"stub_shared", [6]uint64{testStubData, 0x1000, testRW, testSharedMapFlags, 5}, [4]uint64{testRW, 0, math.MaxInt32, anyBit}},
		{"stub_private", [6]uint64{testStubData, 0x1000, testRW, testPrivateMapFlags}, [4]uint64{}},
	} {
		for i, want := range c.want {
			var got uint64
			for bit := range 64 {
				args := c.args
				args[2+i] ^= 1 << bit
				if f.run(t, progStub, seccomp.LINUX_AUDIT_ARCH, unix.SYS_MMAP, testInitIP, args) == allow {
					got |= 1 << bit
				}
			}
			if got != want {
				t.Errorf("%s: argument %d: accepted bits %#x, want %#x", c.name, 2+i, got, want)
			}
		}
	}
}

// TestRealStubFilterGuestMmap checks that the StubProcess program for the
// layout of the real stub allows guest mappings below the maximum address of
// guest memory, and not at this address.
func TestRealStubFilterGuestMmap(t *testing.T) {
	s, _, _, _ := newSystrapTest(t)
	f := compileStubFilters(t, stubLayout())
	page := uint64(hostarch.PageSize)
	top := uint64(s.MaxUserAddress())
	for addr, want := range map[uint64]uint32{top - page: allow, top: trap} {
		args := [6]uint64{addr, page, testRX, testSharedMapFlags, 5}
		if got := f.run(t, progStub, seccomp.LINUX_AUDIT_ARCH, unix.SYS_MMAP, uint64(stubStart)+2, args); got != want {
			t.Errorf("guest mmap at %#x: got %#x, want %#x", addr, got, want)
		}
	}
}

// TestStubFilterBadArch checks that all stub programs trap system calls of
// other architectures.
func TestStubFilterBadArch(t *testing.T) {
	f := compileStubFilters(t, testLayout(testMaxUserAddr, testStubStart))
	for prog := range f {
		if got := f.run(t, prog, testBadArch, unix.SYS_RT_SIGRETURN, testSysmsgIP, [6]uint64{}); got != trap {
			t.Errorf("%s: got %#x, want %#x", prog, got, trap)
		}
	}
}

// newTestStub creates a stub process for the test.
// Current OS thread stays locked until end of test.
func newTestStub(t *testing.T) *thread {
	t.Helper()
	return newTestStubFrom(t, createStub)
}

// newTestStubFrom creates a stub process for the test with `create`.
// Current OS thread gets locked until end of test.
func newTestStubFrom(t *testing.T, create func() (*thread, error)) *thread {
	t.Helper()
	newSystrapTest(t)
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	th, err := create()
	if err != nil {
		t.Fatalf("cannot create stub: %v", err)
	}
	t.Cleanup(func() {
		// The stub may be in any state, including ptrace exit stop
		// (that `thread.wait` may already have consumed) or reaped,
		// so do not use `thread.destroy`. Resume before each wait,
		// as stopped stubs may have no new event.
		unix.Kill(int(th.tgid), unix.SIGKILL)
		for {
			unix.PtraceCont(int(th.tid), 0)
			var status unix.WaitStatus
			_, err := unix.Wait4(int(th.tid), &status, unix.WALL, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil || status.Exited() || status.Signaled() {
				return
			}
		}
	})
	return th
}

// TestInjectedSyscallRejected checks that syscalls the Sentry injects
// into stub threads fail when blocked by seccomp.
func TestInjectedSyscallRejected(t *testing.T) {
	th := newTestStub(t)
	_, err := th.syscallIgnoreInterrupt(&th.initRegs, unix.SYS_MPROTECT,
		arch.SyscallArgument{Value: uintptr(stubStart)},
		arch.SyscallArgument{Value: hostarch.PageSize},
		arch.SyscallArgument{Value: unix.PROT_READ | unix.PROT_WRITE})
	if err == nil {
		t.Fatal("injected mprotect succeeded, want error")
	}
	if !errors.Is(err, errStubSeccompRejected) {
		t.Errorf("injected mprotect: got error %v, want %v", err, errStubSeccompRejected)
	}
	if want := fmt.Sprintf("cannot inject system call %d", unix.SYS_MPROTECT); !strings.Contains(err.Error(), want) {
		t.Errorf("injected mprotect: got error %q, want it to contain %q", err, want)
	}
}

// TestInjectedSyscallOtherSIGSYS checks that `SIGSYS` from another sender
// (tgkill) is correctly dropped.
func TestInjectedSyscallOtherSIGSYS(t *testing.T) {
	th := newTestStub(t)
	if err := unix.Tgkill(int(th.tgid), int(th.tid), unix.SIGSYS); err != nil {
		t.Fatalf("cannot send SIGSYS: %v", err)
	}
	pid, err := th.syscallIgnoreInterrupt(&th.initRegs, unix.SYS_GETPID)
	if err != nil {
		t.Fatalf("cannot inject getpid after a SIGSYS from tgkill: %v", err)
	}
	if want := uintptr(th.tgid); pid != want {
		t.Errorf("injected getpid: got %d, want %d", pid, want)
	}
	// The SIGSYS must have been delivered (and dropped) during the system call.
	fields := procStatus(t, fmt.Sprint(th.tid))
	for _, k := range []string{"SigPnd", "ShdPnd"} {
		mask, err := strconv.ParseUint(fields[k], 16, 64)
		if err != nil {
			t.Fatalf("cannot parse %s: %v", k, err)
		}
		if mask&(1<<(unix.SIGSYS-1)) != 0 {
			t.Errorf("SIGSYS is still pending in %s", k)
		}
	}
}
