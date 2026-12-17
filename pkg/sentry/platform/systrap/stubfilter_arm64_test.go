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

//go:build arm64
// +build arm64

package systrap

import (
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/stubfilter"
)

// testBadArch is a compat architecture.
const testBadArch = unix.AUDIT_ARCH_ARM

// setStubExpectedPPID sets the PPID that a new stub process expects.
func setStubExpectedPPID(regs *arch.Registers, ppid uint64) {
	regs.Regs[7] = ppid
}

// archStubPrograms returns nothing for arm64.
func archStubPrograms(stubfilter.StubLayout) []stubProgram {
	return nil
}

// archStubSyscalls returns no system calls: the arm64 sysmsg code has no
// arch-specific system calls.
func archStubSyscalls() []stubSyscall {
	return nil
}
