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

//go:build amd64
// +build amd64

package systrap

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/stubfilter"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/sysmsg"
)

// progStubArchPrctl replaces `progStub` in the stacks of hosts without
// FSGSBASE.
const progStubArchPrctl = stubfilter.StubProcessArchPrctlName

// x32 is `__X32_SYSCALL_BIT`.
const x32 = 0x40000000

// archStubPrograms returns the amd64-only stub programs with their variables
// for `l`.
func archStubPrograms(l stubfilter.StubLayout) []stubProgram {
	return []stubProgram{
		{progStubArchPrctl, stubfilter.StubProcessVars(l), stubfilter.StubProcessPlusArchPrctl},
	}
}

// testBadArch is a compat architecture.
const testBadArch = unix.AUDIT_ARCH_I386

// setStubExpectedPPID sets the PPID that a new stub process expects.
func setStubExpectedPPID(regs *arch.Registers, ppid uint64) {
	regs.R15 = ppid
}

// archStubSyscalls returns the amd64-only system calls of the sysmsg code.
func archStubSyscalls() []stubSyscall {
	stacks := [][]string{
		{progStubArchPrctl, progSysmsg},
		{progStubArchPrctl, progSyscall, progSysmsg},
	}
	return []stubSyscall{
		{"arch_prctl_set_fs", sysmsgCode, unix.SYS_ARCH_PRCTL, [6]uint64{linux.ARCH_SET_FS, 0x1000}, stacks, allow},
		{"arch_prctl_get_fs", sysmsgCode, unix.SYS_ARCH_PRCTL, [6]uint64{linux.ARCH_GET_FS, testStubData}, stacks, allow},
		{"arch_prctl_set_gs", sysmsgCode, unix.SYS_ARCH_PRCTL, [6]uint64{linux.ARCH_SET_GS, 0x1000}, stacks, allow},
		{"arch_prctl_get_gs", sysmsgCode, unix.SYS_ARCH_PRCTL, [6]uint64{linux.ARCH_GET_GS, testStubData}, stacks, allow},
	}
}

// TestStubFilterConfinementAMD64 checks the AMD64-only rules of the stub
// programs.
func TestStubFilterConfinementAMD64(t *testing.T) {
	checkStubFilterCases(t, []stubFilterCase{
		{progStub, "arch_prctl_set_fs", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_SET_FS, 0x1000}, trap},
		{progStub, "arch_prctl_get_fs", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testStubData}, trap},
		{progStub, "arch_prctl_set_gs", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_SET_GS, 0x1000}, trap},
		{progStub, "arch_prctl_get_gs", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, testStubData}, trap},
		{progStubArchPrctl, "arch_prctl_set_cpuid", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_SET_CPUID, 0}, trap},
		{progStubArchPrctl, "arch_prctl_below_set_gs", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_SET_GS - 1}, trap},
		{progStubArchPrctl, "arch_prctl_above_get_gs", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS + 1}, trap},
		{progStubArchPrctl, "arch_prctl_map_vdso_64", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{0x2003 /* ARCH_MAP_VDSO_64 */}, trap},
		{progStubArchPrctl, "arch_prctl_at_sysmsg_start", unix.SYS_ARCH_PRCTL, testSysmsgStart, [6]uint64{linux.ARCH_SET_FS, 0x1000}, trap},
		{progStubArchPrctl, "arch_prctl_after_sysmsg_start", unix.SYS_ARCH_PRCTL, testSysmsgStart + 2, [6]uint64{linux.ARCH_SET_FS, 0x1000}, allow},
		{progStubArchPrctl, "arch_prctl_after_exec_end", unix.SYS_ARCH_PRCTL, testExecMapEnd + 2, [6]uint64{linux.ARCH_SET_FS, 0x1000}, trap},
		{progStubArchPrctl, "arch_prctl_at_exec_end", unix.SYS_ARCH_PRCTL, testExecMapEnd, [6]uint64{linux.ARCH_SET_FS, 0x1000}, allow},
		{progStubArchPrctl, "arch_prctl_get_fs_guest_addr", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testGuestIP}, trap},
		{progStubArchPrctl, "arch_prctl_get_fs_null", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, 0}, trap},
		{progStubArchPrctl, "arch_prctl_get_fs_other_upper32", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testStubData - test4GiB}, trap},
		{progStubArchPrctl, "arch_prctl_get_fs_below_ro_end", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testROMapEnd - 8}, trap},
		{progStubArchPrctl, "arch_prctl_get_fs_at_ro_end", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testROMapEnd}, allow},
		{progStubArchPrctl, "arch_prctl_get_gs_guest_addr", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, testGuestIP}, trap},
		{progStubArchPrctl, "arch_prctl_get_gs_null", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, 0}, trap},
		{progStubArchPrctl, "arch_prctl_get_gs_other_upper32", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, testStubData - test4GiB}, trap},
		{progStubArchPrctl, "arch_prctl_get_gs_below_ro_end", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, testROMapEnd - 8}, trap},
		{progStubArchPrctl, "arch_prctl_get_gs_at_ro_end", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, testROMapEnd}, allow},
		{progStubArchPrctl, "arch_prctl_x32", x32 | unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_SET_FS, 0x1000}, trap},
		{progSysmsg, "arch_prctl_set_fs", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_SET_FS, 0x1000}, allow},
		{progSysmsg, "arch_prctl_get_fs_guest_addr", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testGuestIP}, trap},
		{progSysmsg, "arch_prctl_get_fs_at_stub_start", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testStubStart}, trap},
		{progSysmsg, "arch_prctl_get_fs_stub_data", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_FS, testStubData}, allow},
		{progSysmsg, "arch_prctl_get_gs_guest_addr", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, testGuestIP}, trap},
		{progSysmsg, "arch_prctl_get_gs_stub_data", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_GET_GS, testStubData}, allow},
		{progSysmsg, "arch_prctl_set_cpuid", unix.SYS_ARCH_PRCTL, testSysmsgIP, [6]uint64{linux.ARCH_SET_CPUID, 0}, trap},
	})
}

// TestStubFilterVsyscall checks that the stub programs trap the vsyscall
// system calls, from the vsyscall page and from other code.
func TestStubFilterVsyscall(t *testing.T) {
	f := compileStubFilters(t, testLayout(testMaxUserAddr, testStubStart))
	for _, nr := range []uintptr{unix.SYS_GETTIMEOFDAY, unix.SYS_TIME, unix.SYS_GETCPU} {
		for _, ip := range []uint64{testVsyscallIP, testVsyscallIP + 0x400, testVsyscallIP + 0x800, testGuestIP, testInitIP, testSysmsgIP} {
			for _, prog := range []string{progStub, progSysmsg} {
				if got := f.run(t, prog, seccomp.LINUX_AUDIT_ARCH, nr, ip, [6]uint64{}); got != trap {
					t.Errorf("%s: system call %d from IP %#x: got %#x, want %#x", prog, nr, ip, got, trap)
				}
			}
			for _, stack := range [][]string{stackSource, stackSyscall, stackFutexSysmsg, stackSysmsg} {
				if got := f.runStack(t, stack, nr, ip, [6]uint64{}); got != trap {
					t.Errorf("%v: system call %d from IP %#x: got %#x, want %#x", stack, nr, ip, got, trap)
				}
			}
		}
	}
}

// TestStubFilterX32 checks that the stub programs trap x32 system calls.
func TestStubFilterX32(t *testing.T) {
	f := compileStubFilters(t, testLayout(testMaxUserAddr, testStubStart))
	for _, nr := range []uintptr{unix.SYS_GETPID, unix.SYS_CLONE, unix.SYS_EXIT_GROUP, unix.SYS_FUTEX, unix.SYS_RT_SIGRETURN} {
		for _, ip := range []uint64{testInitIP, testSysmsgIP, testGuestIP} {
			for _, stack := range [][]string{stackSource, stackSyscall, stackFutexSysmsg, stackSysmsg} {
				if got := f.runStack(t, stack, x32|nr, ip, [6]uint64{testCloneStub}); got != trap {
					t.Errorf("%v: x32 system call %d from IP %#x: got %#x, want %#x", stack, nr, ip, got, trap)
				}
			}
		}
	}
}

// TestRealStubFilterArchPrctl checks that a real stub process can call
// `arch_prctl` from the sysmsg code only with the program of hosts without
// FSGSBASE.
func TestRealStubFilterArchPrctl(t *testing.T) {
	for _, c := range []struct {
		name    string
		create  func() (*thread, error)
		allowed bool
	}{
		{"host", createStub, !cpuid.HostFeatureSet().UseFSGSBASE()},
		// The zero `ArchState` has no FSGSBASE.
		{"no_fsgsbase", func() (*thread, error) {
			return attachedThread(unix.CLONE_FILES|uintptr(unix.SIGCHLD), &sysmsg.ArchState{})
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			th := newTestStubFrom(t, c.create)
			l := stubLayout()
			// Nothing is mapped at `ROMapEnd` in a new stub process, so an
			// allowed call fails with EFAULT.
			regs := createSyscallRegs(&th.initRegs, unix.SYS_ARCH_PRCTL,
				arch.SyscallArgument{Value: linux.ARCH_GET_FS},
				arch.SyscallArgument{Value: uintptr(l.ROMapEnd)})
			// The system call instruction of the signal restorer.
			regs.Rip = l.SigreturnIP - 2
			if err := th.setRegs(&regs); err != nil {
				t.Fatalf("cannot set registers: %v", err)
			}
			if err := unix.PtraceSingleStep(int(th.tid)); err != nil {
				t.Fatalf("cannot step: %v", err)
			}
			sig, err := th.wait(stopped)
			if err != nil {
				t.Fatalf("cannot wait: %v", err)
			}
			if !c.allowed {
				if sig != unix.SIGSYS {
					t.Errorf("stub stopped with signal %v, want %v", sig, unix.SIGSYS)
				}
				return
			}
			if sig != unix.SIGTRAP {
				t.Fatalf("stub stopped with signal %v, want %v", sig, unix.SIGTRAP)
			}
			if err := th.getRegs(&regs); err != nil {
				t.Fatalf("cannot get registers: %v", err)
			}
			if got := unix.Errno(-int64(regs.Rax)); got != unix.EFAULT {
				t.Errorf("arch_prctl: got %v, want %v", got, unix.EFAULT)
			}
		})
	}
}
