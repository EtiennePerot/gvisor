// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux
// +build linux

package runsc

import (
	"context"
	"testing"
	"time"

	cgroups "github.com/containerd/cgroups/v3/cgroup1"
	"golang.org/x/sys/unix"
)

// fakeCgroup reports a fixed state and creates OOM eventfds the way
// containerd/cgroups does, in blocking mode. The embedded interface is nil;
// only State and OOMEventFD are called.
type fakeCgroup struct {
	cgroups.Cgroup
	state cgroups.State
}

func (f *fakeCgroup) State() cgroups.State { return f.state }

func (f *fakeCgroup) OOMEventFD() (uintptr, error) {
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	return uintptr(fd), err
}

// newTestEpoller returns an epoller on a real epoll fd, which its tests never
// wait on, and its publisher.
func newTestEpoller(t *testing.T) (*epoller, *errorPublisher) {
	t.Helper()
	pub := &errorPublisher{}
	e, err := newOOMEpoller(pub)
	if err != nil {
		t.Skipf("epoll unavailable: %v", err)
	}
	t.Cleanup(func() {
		e.mu.Lock()
		for token := range e.set {
			e.removeLocked(token)
		}
		e.mu.Unlock()
		e.Close()
	})
	return e, pub
}

// addContainer registers a container with a cgroup in the given state, and
// returns the token and eventfd of its registration.
func addContainer(t *testing.T, e *epoller, id string, state cgroups.State) (uint32, uintptr) {
	t.Helper()
	if err := e.add(id, &fakeCgroup{state: state}); err != nil {
		t.Fatalf("add(%q): %v", id, err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for token, i := range e.set {
		if i.id == id {
			return token, i.fd
		}
	}
	t.Fatalf("add(%q) did not register the container", id)
	return 0, 0
}

// processWithTimeout calls process and fails the test if it does not return.
func processWithTimeout(t *testing.T, e *epoller, token uint32) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.process(context.Background(), token)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("process(%d) did not return", token)
	}
}

// TestEpollerProcessDoesNotPanicOnPublishError verifies that an OOM publish
// failure is logged rather than fatal, whether or not an event sink is
// configured, matching runscService.forward. A panic would take down every
// container the shim serves.
func TestEpollerProcessDoesNotPanicOnPublishError(t *testing.T) {
	for _, tc := range []struct {
		name         string
		ttrpcAddress string
	}{
		{name: "no-event-sink", ttrpcAddress: ""},
		{name: "containerd", ttrpcAddress: "/run/containerd/containerd.sock.ttrpc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TTRPC_ADDRESS", tc.ttrpcAddress)

			e, pub := newTestEpoller(t)
			token, _ := addContainer(t, e, "test", cgroups.Thawed)
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("process() panicked on publish error: %v", r)
				}
			}()
			e.process(context.Background(), token)
			if got := len(pub.ctxs); got != 1 {
				t.Errorf("process() published %d events, want 1", got)
			}
		})
	}
}

// TestEpollerProcessDeletedCgroup verifies that a deleted cgroup is
// unregistered without publishing.
func TestEpollerProcessDeletedCgroup(t *testing.T) {
	e, pub := newTestEpoller(t)
	token, fd := addContainer(t, e, "test", cgroups.Deleted)
	e.process(context.Background(), token)
	if got := len(pub.ctxs); got != 0 {
		t.Errorf("process() published %d events for a deleted cgroup, want 0", got)
	}
	e.mu.Lock()
	_, ok := e.set[token]
	e.mu.Unlock()
	if ok {
		t.Error("deleted cgroup was not removed from the epoller set")
	}
	if _, err := unix.FcntlInt(fd, unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("eventfd of the deleted cgroup is still open: fcntl(F_GETFD) = %v, want EBADF", err)
	}
}

// TestEpollerRemove verifies that removing a container closes its eventfd and
// unregisters it, and leaves the other containers alone.
func TestEpollerRemove(t *testing.T) {
	e, _ := newTestEpoller(t)
	token, fd := addContainer(t, e, "test", cgroups.Thawed)
	otherToken, _ := addContainer(t, e, "other", cgroups.Thawed)

	e.remove("test")
	e.remove("never-added")

	e.mu.Lock()
	_, removedOK := e.set[token]
	_, otherOK := e.set[otherToken]
	e.mu.Unlock()
	if removedOK {
		t.Error("removed container is still in the epoller set")
	}
	if !otherOK {
		t.Error("remove dropped another container from the epoller set")
	}
	if _, err := unix.FcntlInt(fd, unix.F_GETFD, 0); err != unix.EBADF {
		t.Errorf("eventfd of the removed container is still open: fcntl(F_GETFD) = %v, want EBADF", err)
	}
}

// TestEpollerStaleEventAfterFDReuse covers an event that epoll_wait returned
// for a container that is then removed, while a new container's eventfd gets
// the same fd number: the usual restart of a container after an OOM kill. The
// stale event must not be taken for an event of the new container, which
// would read its eventfd and publish a false TaskOOM for it.
func TestEpollerStaleEventAfterFDReuse(t *testing.T) {
	e, pub := newTestEpoller(t)
	staleToken, staleFD := addContainer(t, e, "restarted", cgroups.Thawed)
	e.remove("restarted")
	newToken, newFD := addContainer(t, e, "new", cgroups.Thawed)
	if newFD != staleFD {
		t.Logf("the new eventfd got number %d, not the reused %d", newFD, staleFD)
	}
	if newToken == staleToken {
		t.Fatalf("the new registration reused token %d of the removed one", staleToken)
	}

	processWithTimeout(t, e, staleToken)
	if got := len(pub.ctxs); got != 0 {
		t.Errorf("process() published %d events for a stale event, want 0", got)
	}
	e.mu.Lock()
	_, ok := e.set[newToken]
	e.mu.Unlock()
	if !ok {
		t.Error("the stale event unregistered the new container")
	}
}

// TestEpollerEventFDNonBlocking verifies that registered eventfds do not block
// process, which reads them while holding the epoller lock, even when their
// counter is zero.
func TestEpollerEventFDNonBlocking(t *testing.T) {
	e, _ := newTestEpoller(t)
	token, fd := addContainer(t, e, "test", cgroups.Thawed)
	flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	if err != nil {
		t.Fatalf("fcntl(F_GETFL): %v", err)
	}
	if flags&unix.O_NONBLOCK == 0 {
		// process would block on the eventfd while holding e.mu, and the
		// cleanup of newTestEpoller would then wait for e.mu forever.
		t.Fatal("registered eventfd is in blocking mode")
	}
	processWithTimeout(t, e, token)
}

// TestEpollerRunStopsOnEpollWaitError verifies that a permanent epoll_wait
// error stops OOM monitoring instead of panicking the shim.
func TestEpollerRunStopsOnEpollWaitError(t *testing.T) {
	// An invalid epoll fd makes epoll_wait fail with EBADF.
	e := &epoller{
		fd:        -1,
		publisher: &errorPublisher{},
		set:       make(map[uint32]*item),
	}
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		e.run(context.Background())
	}()
	select {
	case r := <-done:
		if r != nil {
			t.Fatalf("run() panicked on epoll_wait error: %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run() did not return on a permanent epoll_wait error")
	}
}
