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

package hostmm

import (
	"errors"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestSealReadOnlyBinaryMappings(t *testing.T) {
	err := SealReadOnlyBinaryMappings()
	if errors.Is(err, unix.ENOSYS) {
		t.Skip("mseal(2) is not available")
	}
	if err != nil {
		t.Fatalf("SealReadOnlyBinaryMappings failed: %v", err)
	}
	pc, _, _, _ := runtime.Caller(0)
	pageSize := uintptr(unix.Getpagesize())
	if _, _, errno := unix.Syscall(unix.SYS_MPROTECT, pc&^(pageSize-1), pageSize, unix.PROT_READ|unix.PROT_EXEC); errno != unix.EPERM {
		t.Errorf("mprotect(2) of sealed code: got errno %v, want EPERM", errno)
	}
	rodata := uintptr(unsafe.Pointer(unsafe.StringData("read-only data")))
	if _, _, errno := unix.Syscall(unix.SYS_MPROTECT, rodata&^(pageSize-1), pageSize, unix.PROT_READ); errno != unix.EPERM {
		t.Errorf("mprotect(2) of sealed read-only data: got errno %v, want EPERM", errno)
	}
}
