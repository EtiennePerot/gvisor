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
	"os"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestVerifySeccompNotifyFDListener(t *testing.T) {
	// newSystrapTest initializes seccompNotifyIsSupported.
	_, as, _, _ := newSystrapTest(t)
	if !seccompNotifyIsSupported {
		t.Skip("seccomp user notification is not supported")
	}
	fd := uintptr(as.(*subprocess).syscallThread.seccompNotify.Load())
	if err := verifySeccompNotifyFD(fd); err != nil {
		t.Errorf("verifySeccompNotifyFD(listener) = %v, want nil", err)
	}
	// ioctl(2) truncates the FD to 32 bits, so this refers to the listener too.
	if err := verifySeccompNotifyFD(1<<32 | fd); err == nil {
		t.Errorf("verifySeccompNotifyFD(1<<32 | listener) = nil, want error")
	}
}

func TestVerifySeccompNotifyFDNotListener(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	efd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("cannot create eventfd: %v", err)
	}
	defer unix.Close(efd)
	sfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create socket: %v", err)
	}
	defer unix.Close(sfd)
	devNull, err := os.Open("/dev/null")
	if err != nil {
		t.Fatalf("cannot open /dev/null: %v", err)
	}
	defer devNull.Close()
	urandom, err := os.Open("/dev/urandom")
	if err != nil {
		t.Fatalf("cannot open /dev/urandom: %v", err)
	}
	defer urandom.Close()
	pathFD, err := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot open / with O_PATH: %v", err)
	}
	defer unix.Close(pathFD)
	closed, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("cannot create eventfd: %v", err)
	}
	unix.Close(closed)

	for _, tc := range []struct {
		name string
		fd   uintptr
	}{
		{"pipe", r.Fd()},
		{"eventfd", uintptr(efd)},
		{"unix socket", uintptr(sfd)},
		{"/dev/null", devNull.Fd()},
		{"/dev/urandom", urandom.Fd()},
		{"O_PATH", uintptr(pathFD)},
		{"closed", uintptr(closed)},
	} {
		if err := verifySeccompNotifyFD(tc.fd); err == nil {
			t.Errorf("verifySeccompNotifyFD(%s) = nil, want error", tc.name)
		}
	}
}

// TestSeccompListenerSingleOwner verifies that a seccomp listener FD has at
// most one owner, and that only this owner closes it.
func TestSeccompListenerSingleOwner(t *testing.T) {
	// newSystrapTest initializes `seccompNotifyIsSupported`.
	s, as, _, _ := newSystrapTest(t)
	if !seccompNotifyIsSupported {
		t.Skip("seccomp user notification is not supported")
	}
	owned := uintptr(as.(*subprocess).syscallThread.seccompNotify.Load())
	if fd, err := ownSeccompNotifyFD(owned); err == nil {
		t.Fatalf("ownSeccompNotifyFD(%d) = %d for an FD that has an owner, want error", owned, fd)
	}
	// Check 32-bit truncation.
	if fd, err := ownSeccompNotifyFD(1<<32 | owned); err == nil {
		t.Fatalf("ownSeccompNotifyFD(1<<32 | %d) = %d, want error", owned, fd)
	}
	// The rejected calls did not close the FD.
	if err := verifySeccompNotifyFD(owned); err != nil {
		t.Errorf("verifySeccompNotifyFD(%d) after the rejected ownSeccompNotifyFD calls = %v, want nil", owned, err)
	}

	// memFD should be detected as not being a notification FD.
	memFD := s.memoryFile.FD()
	if fd, err := ownSeccompNotifyFD(uintptr(memFD)); err == nil {
		t.Fatalf("ownSeccompNotifyFD(memory file) = %d, want error", fd)
	}
	notOwner := atomicbitops.FromInt32(int32(memFD))
	closeSeccompNotifyFD(&notOwner)
	if got := notOwner.Load(); got != -1 {
		t.Errorf("non-owner of FD %d after closeSeccompNotifyFD = %d, want -1", memFD, got)
	}
	if _, err := unix.FcntlInt(uintptr(memFD), unix.F_GETFD, 0); err != nil {
		t.Errorf("memory file FD %d after the rejected ownSeccompNotifyFD call and closeSeccompNotifyFD: got error %v, want nil", memFD, err)
	}

	// The first owner is the syscall thread of a dead subprocess.
	// Its thread ID refers to nothing, so `release` reaps nothing.
	dead := &subprocess{syscallThread: &syscallThread{
		thread:        &thread{tgid: 1 << 30, tid: 1 << 30},
		seccompNotify: atomicbitops.FromInt32(-1),
	}}
	dead.dead.Store(true)
	first := &dead.syscallThread.seccompNotify
	// The second owner is a syscall thread that `destroy` can clean up.
	fr, err := s.memoryFile.Allocate(uint64(syscallThreadMessageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("cannot allocate a syscall message: %v", err)
	}
	second := syscallThread{
		subproc:       &subprocess{memoryFile: s.memoryFile},
		thread:        &thread{},
		stackRange:    fr,
		seccompNotify: atomicbitops.FromInt32(-1),
	}

	// A duplicate of the listener has no owner.
	dup, err := unix.FcntlInt(owned, unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot duplicate the listener: %v", err)
	}
	fd, err := ownSeccompNotifyFD(uintptr(dup))
	if err != nil {
		_ = unix.Close(dup)
		t.Fatalf("ownSeccompNotifyFD(%d) failed: %v", dup, err)
	}
	first.Store(fd)
	dead.release()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("FD %d after release of the first owner: got error %v, want %v", dup, err, unix.EBADF)
	}
	if got := first.Load(); got != -1 {
		t.Errorf("first owner of FD %d after release = %d, want -1", dup, got)
	}

	// The FD number is in use again, with the second owner. The second
	// release of the first owner doesn't close the FD and doesn't remove
	// the second owner.
	reused, err := unix.FcntlInt(owned, unix.F_DUPFD_CLOEXEC, dup)
	if err != nil {
		t.Fatalf("cannot reuse FD %d: %v", dup, err)
	}
	if reused != dup {
		_ = unix.Close(reused)
		t.Fatalf("cannot reuse FD %d: it is in use", dup)
	}
	fd, err = ownSeccompNotifyFD(uintptr(dup))
	if err != nil {
		_ = unix.Close(dup)
		t.Fatalf("ownSeccompNotifyFD(%d) failed after release of the first owner: %v", dup, err)
	}
	second.seccompNotify.Store(fd)
	dead.release()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil {
		t.Errorf("FD %d after a second release of the first owner: got error %v, want nil", dup, err)
	}
	if fd, err := ownSeccompNotifyFD(uintptr(dup)); err == nil {
		t.Errorf("ownSeccompNotifyFD(%d) = %d after a second release of the first owner, want error", dup, fd)
	}

	// `destroy` closes the listener of the syscall thread.
	second.destroy()
	if _, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("FD %d after destroy of the second owner: got error %v, want %v", dup, err, unix.EBADF)
	}
}
