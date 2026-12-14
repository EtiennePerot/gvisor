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

package boot

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// expectOpen checks that a write end of the pipe with read end `r` is open.
func expectOpen(t *testing.T, r *os.File) {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("pipe write end is closed: read error is %v, expected deadline exceeded", err)
	}
}

// expectEOF checks that every write end of the pipe with read end `r` is
// closed.
func expectEOF(t *testing.T, r *os.File) {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("pipe write end still open: read error is %v, expected EOF", err)
	}
}

// TestParkedFDsSend checks that `parkedFDs.send` sends the recorded FDs over
// the socket, and leaves neither them nor the socket open.
func TestParkedFDsSend(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create socket pair: %v", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer r.Close()

	var p parkedFDs
	p.add(int(w.Fd()))
	w.Close()
	p.setSocket(os.NewFile(uintptr(fds[0]), "socket"))
	p.send()

	// The socket is closed so it should hang up.
	pfd := []unix.PollFd{{Fd: int32(fds[1])}}
	if _, err := unix.Poll(pfd, 0); err != nil || pfd[0].Revents&unix.POLLHUP == 0 {
		t.Errorf("socket is still open after send: peer poll events are %#x (error: %v), expected POLLHUP", pfd[0].Revents, err)
	}
	expectOpen(t, r)
	unix.Close(fds[1])
	expectEOF(t, r)
}

// TestParkedFDsSendNothing checks that `parkedFDs.send` closes the socket
// when there is no FD to send.
func TestParkedFDsSendNothing(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot create socket pair: %v", err)
	}
	defer unix.Close(fds[1])
	var p parkedFDs
	p.setSocket(os.NewFile(uintptr(fds[0]), "socket"))
	p.send()
	pfd := []unix.PollFd{{Fd: int32(fds[1])}}
	if _, err := unix.Poll(pfd, 0); err != nil || pfd[0].Revents&unix.POLLHUP == 0 {
		t.Errorf("socket is still open after send: peer poll events are %#x (error: %v), expected POLLHUP", pfd[0].Revents, err)
	}
}

// TestParkedFDsSendWithoutSocket checks that `parkedFDs.send` closes the
// recorded FDs if there is no sidecar.
func TestParkedFDsSendWithoutSocket(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer r.Close()
	var p parkedFDs
	p.add(int(w.Fd()))
	w.Close()
	p.send()
	expectEOF(t, r)
}

// TestParkedFDsSendFailure checks that `parkedFDs.send` leaves neither the
// recorded FDs nor the socket open if it cannot send them.
func TestParkedFDsSendFailure(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer r.Close()
	// Using pipe as stand-=in for the socket, which makes the send fails.
	socketR, socketW, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot create pipe: %v", err)
	}
	defer socketR.Close()

	var p parkedFDs
	p.add(int(w.Fd()))
	w.Close()
	p.setSocket(socketW)
	p.send()
	expectEOF(t, r)
	expectEOF(t, socketR)
}
