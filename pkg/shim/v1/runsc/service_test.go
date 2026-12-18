// Copyright 2021 The gVisor Authors.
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

package runsc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/console"
	apievents "github.com/containerd/containerd/api/events"
	task "github.com/containerd/containerd/api/runtime/task/v3"
	coreevents "github.com/containerd/containerd/v2/core/events"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/protobuf/types"
	"github.com/containerd/containerd/v2/pkg/stdio"
	"github.com/containerd/errdefs"
	typeurl "github.com/containerd/typeurl/v2"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/shim/v1/extension"
	"gvisor.dev/gvisor/pkg/shim/v1/proc"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
	"gvisor.dev/gvisor/pkg/shim/v1/runtimeoptions"
	pb "gvisor.dev/gvisor/pkg/shim/v1/taskserver/task_server_go_proto"
	"gvisor.dev/gvisor/pkg/shim/v1/utils"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestCheckpointAPISerializesRuntimeCalls(t *testing.T) {
	for _, filesystem := range []bool{false, true} {
		for _, cancelCheckpoint := range []bool{false, true} {
			t.Run(fmt.Sprintf("filesystem=%t/cancel=%t", filesystem, cancelCheckpoint), func(t *testing.T) {
				dir := t.TempDir()
				gate := filepath.Join(dir, "checkpoint-gate")
				if err := unix.Mkfifo(gate, 0o600); err != nil {
					t.Fatal(err)
				}
				writer, err := os.OpenFile(gate, os.O_RDWR|unix.O_NONBLOCK, 0)
				if err != nil {
					t.Fatal(err)
				}
				release := sync.OnceFunc(func() { _ = writer.Close() })
				t.Cleanup(release)
				marker := filepath.Join(dir, "checkpoint-started")
				unexpected := filepath.Join(dir, "unexpected-command")
				argsPath := filepath.Join(dir, "checkpoint-args")
				command := filepath.Join(dir, "runsc")
				script := "#!/bin/sh\nfor arg do\ncase \"$arg\" in\ncheckpoint|fscheckpoint)\nprintf '%s\\n' \"$@\" > " + strconv.Quote(argsPath) + "\n: > " + strconv.Quote(marker) + "\nexec cat " + strconv.Quote(gate) + " >/dev/null\n;;\nesac\ndone\n: > " + strconv.Quote(unexpected) + "\nexit 1\n"
				if err := os.WriteFile(command, []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
				runtime := &runsccmd.Runsc{Command: command, Root: dir}
				p := proc.New("test", runtime, stdio.Stdio{})
				p.Rootfs = dir
				c := &Container{ID: "test", task: p}
				s := &runscService{containers: map[string]*Container{"test": c}}
				g := NewGvisorTaskServer(s)
				req := &pb.CheckpointRequest{
					Id:           "test",
					FsCheckpoint: filesystem,
					ImagePath:    filepath.Join(dir, "image path"),
					LeaveRunning: true,
					Debug:        &pb.Debug{DebugLog: filepath.Join(dir, "debug.log")},
				}
				ownerCtx, cancelOwner := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancelOwner()
				done := make(chan error, 1)
				go func() { _, err := g.Checkpoint(ownerCtx, req); done <- err }()
				wait := sync.OnceValue(func() error { return <-done })
				t.Cleanup(func() { release(); cancelOwner(); _ = wait() })
				deadline := time.Now().Add(time.Second)
				for {
					if _, err := os.Stat(marker); err == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("checkpoint API did not reach the runtime")
					}
					time.Sleep(time.Millisecond)
				}
				calls := []func(context.Context) error{
					func(ctx context.Context) error {
						return c.Kill(ctx, &task.KillRequest{ID: "test", Signal: uint32(unix.SIGKILL), All: true})
					},
					func(ctx context.Context) error { return p.Delete(ctx) },
					func(ctx context.Context) error { return c.Pause(ctx, &task.PauseRequest{ID: "test"}) },
					func(ctx context.Context) error { return c.Resume(ctx, &task.ResumeRequest{ID: "test"}) },
					func(ctx context.Context) error { _, err := s.getSandboxPid(ctx, c); return err },
					func(ctx context.Context) error { _, err := g.State(ctx, &pb.StateRequest{Id: "test"}); return err },
				}
				for i, call := range calls {
					ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
					start := time.Now()
					err := call(ctx)
					cancel()
					if elapsed := time.Since(start); err == nil || elapsed < 40*time.Millisecond || elapsed > time.Second {
						t.Fatalf("runtime call %d during checkpoint: %v after %v", i, err, elapsed)
					}
				}
				if _, err := os.Stat(unexpected); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("another command reached the runtime during checkpoint: %v", err)
				}
				args, err := os.ReadFile(argsPath)
				if err != nil {
					t.Fatal(err)
				}
				operation := "checkpoint"
				if filesystem {
					operation = "fscheckpoint"
				}
				for _, arg := range []string{operation, "--image-path=" + req.ImagePath, "--leave-running", "--debug", "--debug-log=" + req.Debug.DebugLog} {
					if !strings.Contains("\n"+string(args), "\n"+arg+"\n") {
						t.Errorf("checkpoint lost argument %q: %s", arg, args)
					}
				}
				if runtime.Debug || runtime.DebugLog != "" {
					t.Fatal("per-request debug settings changed the shared runtime")
				}
				if cancelCheckpoint {
					cancelOwner()
				} else {
					release()
				}
				if err := wait(); (err != nil) != cancelCheckpoint {
					t.Fatalf("checkpoint result = %v, canceled = %t", err, cancelCheckpoint)
				}
				if err := os.WriteFile(command, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				if _, err := g.Checkpoint(context.Background(), req); err != nil {
					t.Fatalf("checkpoint retry: %v", err)
				}
			})
		}
	}
}

func TestVersionObservesCancellation(t *testing.T) {
	command := filepath.Join(t.TempDir(), "runsc")
	if err := os.WriteFile(command, []byte("#!/bin/sh\nexec sleep 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &runscService{}
	s.versionCommand.Store(&command)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := NewGvisorTaskServer(s).Version(ctx, &pb.VersionRequest{}); err == nil {
		t.Fatal("canceled Version succeeded")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Version ignored caller cancellation for %v", elapsed)
	}
}

// errorPublisher is a publisher that always returns an error. It records the
// contexts it is called with and whether it was closed.
type errorPublisher struct {
	ctxs   []context.Context
	closed bool
}

func (p *errorPublisher) Publish(ctx context.Context, _ string, _ coreevents.Event) error {
	p.ctxs = append(p.ctxs, ctx)
	return fmt.Errorf("dial unix: missing address")
}

func (p *errorPublisher) Close() error {
	p.closed = true
	return nil
}

// TestForwardDoesNotPanicOnPublishError verifies that the event forward loop
// logs publish errors instead of panicking, whether or not an event sink is
// configured (TTRPC_ADDRESS is empty under CRI-O). The publisher queues failed
// events for retry, and with shim grouping a panic would take down every
// container in the pod. It also verifies that events are published with a live
// context that keeps the namespace, even once the shim context is done, and
// that the publisher is closed once all events are drained.
func TestForwardDoesNotPanicOnPublishError(t *testing.T) {
	for _, tc := range []struct {
		name         string
		ttrpcAddress string
	}{
		{name: "no-event-sink", ttrpcAddress: ""},
		{name: "containerd", ttrpcAddress: "/run/containerd/containerd.sock.ttrpc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TTRPC_ADDRESS", tc.ttrpcAddress)

			s := &runscService{
				events: make(chan any, 2),
			}
			s.events <- &apievents.TaskCreate{ContainerID: "test"}
			s.events <- &apievents.TaskExit{ContainerID: "test"}
			close(s.events)

			// The shim context is done once shutdown completes.
			ctx, cancel := context.WithCancel(namespaces.WithNamespace(context.Background(), "k8s.io"))
			cancel()

			pub := &errorPublisher{}
			panicked := make(chan any, 1)
			go func() {
				defer func() { panicked <- recover() }()
				s.forward(ctx, pub)
			}()

			select {
			case r := <-panicked:
				if r != nil {
					t.Fatalf("forward panicked on publish error: %v", r)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("forward did not complete within timeout")
			}
			if got, want := len(pub.ctxs), 2; got != want {
				t.Errorf("forward published %d events, want %d", got, want)
			}
			for _, pctx := range pub.ctxs {
				if err := pctx.Err(); err != nil {
					t.Errorf("event published with a done context: %v", err)
				}
				if ns, _ := namespaces.Namespace(pctx); ns != "k8s.io" {
					t.Errorf("event published in namespace %q, want %q", ns, "k8s.io")
				}
			}
			if !pub.closed {
				t.Error("forward did not close the publisher")
			}
		})
	}
}

// fakeOOMPoller reports a fixed OOM verdict per container id, and records the
// containers removed from it.
type fakeOOMPoller struct {
	status  map[string]oomStatus
	removed []string
}

func (f *fakeOOMPoller) add(string, any) error { return nil }
func (f *fakeOOMPoller) run(context.Context)   {}
func (f *fakeOOMPoller) isOOM(id string) oomStatus {
	return f.status[id]
}
func (f *fakeOOMPoller) remove(id string) {
	f.removed = append(f.removed, id)
}
func (f *fakeOOMPoller) Close() error { return nil }

// nopPlatform is a no-op console platform for proc.Init.
type nopPlatform struct{}

func (nopPlatform) CopyConsole(_ context.Context, cons console.Console, _, _, _, _ string, _ *sync.WaitGroup) (console.Console, error) {
	return cons, nil
}
func (nopPlatform) ShutdownConsole(context.Context, console.Console) error { return nil }
func (nopPlatform) Close() error                                           { return nil }

// TestHandleExitOOMExitStatus verifies the exit status published on init
// process exit when the container was OOM-killed. When the memcg kill lands on
// the sentry, `runsc wait` cannot recover the real signal status and reports
// the synthetic proc.InternalErrorCode; since the cgroup confirms an OOM kill,
// the shim must publish 128+SIGKILL (137) instead so tooling keyed on the
// standard OOM exit code works. A real exit status must never be overridden.
func TestHandleExitOOMExitStatus(t *testing.T) {
	const sigkillStatus = 137 // 128 + SIGKILL
	for _, tc := range []struct {
		name        string
		oom         oomStatus
		exitStatus  int
		wantStatus  int
		wantTaskOOM bool
	}{
		{
			// Sentry OOM-killed: wait failed (128) and cgroup confirms OOM.
			name:        "oom-internal-error-becomes-137",
			oom:         oomKilledUnpublished,
			exitStatus:  proc.InternalErrorCode,
			wantStatus:  sigkillStatus,
			wantTaskOOM: true,
		},
		{
			// The async watcher already published TaskOOM before the exit was
			// processed: no duplicate event, but the exit status must still
			// become 137 -- the kill happened whoever announced it.
			name:        "oom-async-already-published-still-137",
			oom:         oomKilledPublished,
			exitStatus:  proc.InternalErrorCode,
			wantStatus:  sigkillStatus,
			wantTaskOOM: false,
		},
		{
			// OOM confirmed but runsc reported a real status: keep it.
			name:        "oom-real-status-preserved",
			oom:         oomKilledUnpublished,
			exitStatus:  2,
			wantStatus:  2,
			wantTaskOOM: true,
		},
		{
			// Wait failure without OOM: generic status stays 128.
			name:        "no-oom-internal-error-preserved",
			oom:         oomNotKilled,
			exitStatus:  proc.InternalErrorCode,
			wantStatus:  proc.InternalErrorCode,
			wantTaskOOM: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const cid = "test-container"
			init := proc.New(cid, &runsccmd.Runsc{Command: "/nonexistent/runsc"}, stdio.Stdio{})
			init.Platform = nopPlatform{}
			c := &Container{
				ID:   cid,
				task: init,
			}
			s := &runscService{
				events:     make(chan any, 4),
				containers: map[string]*Container{cid: c},
				oomPoller: &fakeOOMPoller{
					status: map[string]oomStatus{cid: tc.oom},
				},
			}

			containerID, p := s.findProcess(cid)
			if p == nil {
				t.Fatalf("findProcess(%q) found no process", cid)
			}
			s.handleExit(context.Background(), proc.Exit{
				Timestamp: time.Now(),
				ID:        cid,
				Status:    tc.exitStatus,
			}, containerID, p)

			if got := init.ExitStatus(); got != tc.wantStatus {
				t.Errorf("init.ExitStatus() = %d, want %d", got, tc.wantStatus)
			}

			var got []any
			for len(s.events) > 0 {
				got = append(got, <-s.events)
			}
			want := 1
			if tc.wantTaskOOM {
				want = 2
			}
			if len(got) != want {
				t.Fatalf("got %d events (%v), want %d", len(got), got, want)
			}
			idx := 0
			if tc.wantTaskOOM {
				oomEv, ok := got[idx].(*apievents.TaskOOM)
				if !ok {
					t.Fatalf("event %d = %T, want *TaskOOM (must precede TaskExit)", idx, got[idx])
				}
				if oomEv.ContainerID != cid {
					t.Errorf("TaskOOM.ContainerID = %q, want %q", oomEv.ContainerID, cid)
				}
				idx++
			}
			exitEv, ok := got[idx].(*apievents.TaskExit)
			if !ok {
				t.Fatalf("event %d = %T, want *TaskExit", idx, got[idx])
			}
			if exitEv.ExitStatus != uint32(tc.wantStatus) {
				t.Errorf("TaskExit.ExitStatus = %d, want %d", exitEv.ExitStatus, tc.wantStatus)
			}
		})
	}
}

// shimLogFileOf returns the open file of w at path.
func shimLogFileOf(t *testing.T, w *shimLogWriter, path string) *os.File {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	lf, ok := w.files[filepath.Clean(path)]
	if !ok {
		t.Fatalf("%s is not open", path)
	}
	return lf.f
}

// checkClosed fails the test unless f is closed.
func checkClosed(t *testing.T, f *os.File) {
	t.Helper()
	if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("%s is still open: Stat() = %v, want %v", f.Name(), err, os.ErrClosed)
	}
}

// TestShimLogWriterSharedFile verifies that a log file shared by containers is
// appended to, not truncated, when it is opened again after it was closed, and
// that paths that differ only in formatting refer to the same file.
func TestShimLogWriterSharedFile(t *testing.T) {
	dir := t.TempDir()
	var base strings.Builder
	w := &shimLogWriter{base: &base}
	write := func(s string) {
		t.Helper()
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatalf("Write(%q): %v", s, err)
		}
	}
	openFiles := func() int {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.files)
	}
	shared := filepath.Join(dir, "shared.log")
	other := filepath.Join(dir, "other.log")

	if err := w.add(dir + "//shared.log"); err != nil {
		t.Fatalf("add(shared): %v", err)
	}
	if err := w.add(shared); err != nil {
		t.Fatalf("add(shared) again: %v", err)
	}
	if got := openFiles(); got != 1 {
		t.Fatalf("%d log files open for two spellings of the same path, want 1", got)
	}
	if err := w.add(other); err != nil {
		t.Fatalf("add(other): %v", err)
	}
	write("one\n")

	// Both users of the shared file go away while another file is open, so
	// the shared file is closed, and then a new container opens it again.
	sharedFile := shimLogFileOf(t, w, shared)
	w.release(shared)
	w.release(dir + "/./shared.log")
	if got := openFiles(); got != 1 {
		t.Fatalf("%d log files open after releasing shared, want 1", got)
	}
	checkClosed(t, sharedFile)
	if err := w.add(shared); err != nil {
		t.Fatalf("add(shared) after close: %v", err)
	}
	write("two\n")

	b, err := os.ReadFile(shared)
	if err != nil {
		t.Fatalf("ReadFile(shared.log): %v", err)
	}
	if got, want := string(b), "one\ntwo\n"; got != want {
		t.Errorf("shared.log = %q, want %q", got, want)
	}
}

// TestInitExitDoesNotBlockOtherContainers verifies that a slow init exit, here
// a `runsc kill --all` that does not return, does not delay the exit events of
// other containers served by the same shim. With shim grouping, that is every
// container in the pod, including the exec'd processes of probes.
func TestInitExitDoesNotBlockOtherContainers(t *testing.T) {
	dir := t.TempDir()
	enteredFIFO := filepath.Join(dir, "entered.fifo")
	releaseFIFO := filepath.Join(dir, "release.fifo")
	for _, fifo := range []string{enteredFIFO, releaseFIFO} {
		if err := unix.Mkfifo(fifo, 0o600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", fifo, err)
		}
	}
	// The runtime of container "slow" blocks in `runsc kill` until released.
	slowScript := filepath.Join(dir, "slow-runsc")
	slowBody := fmt.Sprintf("#!/bin/sh\nfor arg do\ncase \"$arg\" in\nkill)\nprintf 'x' >%q\ncat %q >/dev/null\nexit 0\n;;\nesac\ndone\nexit 0\n", enteredFIFO, releaseFIFO)
	if err := os.WriteFile(slowScript, []byte(slowBody), 0o755); err != nil {
		t.Fatalf("WriteFile(slow-runsc): %v", err)
	}
	fastScript := filepath.Join(dir, "fast-runsc")
	if err := os.WriteFile(fastScript, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("WriteFile(fast-runsc): %v", err)
	}

	newContainer := func(id, command string) *Container {
		init := proc.New(id, &runsccmd.Runsc{Command: command, Root: dir}, stdio.Stdio{})
		init.Platform = nopPlatform{}
		return &Container{ID: id, Bundle: dir, task: init, processes: make(map[string]extension.Process)}
	}
	fast := newContainer("fast", fastScript)
	// Creating an exec process does not run the runtime; only starting it does.
	if _, err := fast.Exec(t.Context(), &task.ExecProcessRequest{
		ID:     "fast",
		ExecID: "fast-exec",
		Spec:   &types.Any{Value: []byte("{}")},
	}); err != nil {
		t.Fatalf("Exec(fast-exec): %v", err)
	}
	ec := make(chan proc.Exit, 3)
	s := &runscService{
		events: make(chan any, 8),
		ec:     ec,
		containers: map[string]*Container{
			"slow": newContainer("slow", slowScript),
			"fast": fast,
		},
		oomPoller: &fakeOOMPoller{},
	}
	go s.processExits(t.Context())
	t.Cleanup(func() { close(ec) })

	// Exit "slow" and wait until its exit handling is stuck in `runsc kill`.
	ec <- proc.Exit{Timestamp: time.Now(), ID: "slow", Status: 0}
	entered := make(chan error, 1)
	go func() {
		f, err := os.Open(enteredFIFO)
		if err == nil {
			var buf [1]byte
			_, err = f.Read(buf[:])
			f.Close()
		}
		entered <- err
	}()
	select {
	case err := <-entered:
		if err != nil {
			t.Fatalf("waiting for runsc kill of slow: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exit handling of slow did not reach runsc kill")
	}
	// release unblocks the `runsc kill` of "slow". It polls with a non-blocking
	// open rather than blocking: the script may not have opened the FIFO yet,
	// and if the test fails first, t.Context() is canceled before cleanups run,
	// which kills the script and leaves no reader to wait for.
	release := sync.OnceValue(func() error {
		deadline := time.Now().Add(5 * time.Second)
		for {
			f, err := os.OpenFile(releaseFIFO, os.O_WRONLY|unix.O_NONBLOCK, 0)
			if err == nil {
				return f.Close()
			}
			if !errors.Is(err, unix.ENXIO) || time.Now().After(deadline) {
				return err
			}
			if t.Context().Err() != nil {
				// Cleanup after a failure: the canceled runtime call has
				// killed the script, so no reader will show up.
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	t.Cleanup(func() { _ = release() })

	waitExit := func(wantContainer, wantID string) {
		t.Helper()
		select {
		case ev := <-s.events:
			exit, ok := ev.(*apievents.TaskExit)
			if !ok {
				t.Fatalf("got event %T (%v), want *TaskExit for %q/%q", ev, ev, wantContainer, wantID)
			}
			if exit.ContainerID != wantContainer || exit.ID != wantID {
				t.Fatalf("got TaskExit for %q/%q, want %q/%q", exit.ContainerID, exit.ID, wantContainer, wantID)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no TaskExit for %q/%q", wantContainer, wantID)
		}
	}

	// While "slow" is stuck, the exits of "fast" must still be published: its
	// exec exit, which is handled inline, and its init exit, which is handled
	// on its own goroutine like the one of "slow".
	ec <- proc.Exit{Timestamp: time.Now(), ID: "fast-exec", Status: 0}
	waitExit("fast", "fast-exec")
	ec <- proc.Exit{Timestamp: time.Now(), ID: "fast", Status: 0}
	waitExit("fast", "fast")

	// Once released, "slow" publishes its own exit.
	if err := release(); err != nil {
		t.Fatalf("releasing runsc kill of slow: %v", err)
	}
	waitExit("slow", "slow")
}

// TestDeleteRemovesOOMMonitoring verifies that deleting a container stops OOM
// monitoring for it. With shim grouping the sandbox cgroup, and so the OOM
// watch on it, outlives the containers of the pod that are deleted before it.
func TestDeleteRemovesOOMMonitoring(t *testing.T) {
	dir := t.TempDir()
	command := filepath.Join(dir, "runsc")
	if err := os.WriteFile(command, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("WriteFile(runsc): %v", err)
	}
	newContainer := func(id string) *Container {
		// No Rootfs: there is nothing to unmount on delete.
		init := proc.New(id, &runsccmd.Runsc{Command: command, Root: dir}, stdio.Stdio{})
		init.Platform = nopPlatform{}
		return &Container{ID: id, task: init}
	}
	poller := &fakeOOMPoller{}
	s := &runscService{
		containers: map[string]*Container{
			"deleted": newContainer("deleted"),
			"kept":    newContainer("kept"),
		},
		oomPoller: poller,
	}

	if _, err := s.Delete(t.Context(), &task.DeleteRequest{ID: "deleted"}); err != nil {
		t.Fatalf("Delete(deleted): %v", err)
	}

	if want := []string{"deleted"}; !slices.Equal(poller.removed, want) {
		t.Errorf("removed from the OOM poller: %q, want %q", poller.removed, want)
	}
}

// TestShimLogWriter verifies how the shim log follows the containers of a
// grouped shim: each container's log file gets the log from the container's
// creation to its deletion, containers whose log_path resolves to the same
// file share one open file, and a file that fails does not stop the others.
func TestShimLogWriter(t *testing.T) {
	dir := t.TempDir()
	var base strings.Builder
	w := &shimLogWriter{base: &base}
	write := func(s string) {
		t.Helper()
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatalf("Write(%q): %v", s, err)
		}
	}
	readLog := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		return string(b)
	}
	openFiles := func() int {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.files)
	}

	a, b, shared := filepath.Join(dir, "a.log"), filepath.Join(dir, "sub", "b.log"), filepath.Join(dir, "shared.log")
	for _, path := range []string{a, b, shared, shared} {
		if err := w.add(path); err != nil {
			t.Fatalf("add(%s): %v", path, err)
		}
	}
	if got := openFiles(); got != 3 {
		t.Fatalf("%d log files open, want 3", got)
	}
	write("one\n")

	fileA, sharedFile := shimLogFileOf(t, w, a), shimLogFileOf(t, w, shared)
	w.release(a)
	w.release(shared)
	if got := openFiles(); got != 2 {
		t.Fatalf("%d log files open after releasing a and one user of shared, want 2", got)
	}
	checkClosed(t, fileA)
	write("two\n")

	// A log file that fails to write must not stop the log from reaching
	// the others, and its error is reported with its path.
	shimLogFileOf(t, w, b).Close()
	if _, err := w.Write([]byte("three\n")); !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), b) {
		t.Errorf("Write with a failing log file = %v, want %v naming %s", err, os.ErrClosed, b)
	}

	if got, want := base.String(), "one\ntwo\nthree\n"; got != want {
		t.Errorf("base log = %q, want %q", got, want)
	}
	if got, want := readLog("a.log"), "one\n"; got != want {
		t.Errorf("a.log = %q, want %q", got, want)
	}
	if got, want := readLog("sub/b.log"), "one\ntwo\n"; got != want {
		t.Errorf("sub/b.log = %q, want %q", got, want)
	}
	if got, want := readLog("shared.log"), "one\ntwo\nthree\n"; got != want {
		t.Errorf("shared.log = %q, want %q", got, want)
	}

	w.release(shared)
	w.release(shared) // More releases than adds are ignored.
	w.release(filepath.Join(dir, "never-added.log"))
	if got := openFiles(); got != 1 {
		t.Errorf("%d log files open after releasing shared, want 1 (sub/b.log)", got)
	}
	checkClosed(t, sharedFile)
}

// TestShimLogWriterKeepsLastFile verifies that the last log file stays open
// after its container is deleted, so that it gets what the shim logs as it
// shuts down, until another container's file is added. Without grouping, a
// shim has a single container and its file stays open for the life of the
// shim.
func TestShimLogWriterKeepsLastFile(t *testing.T) {
	dir := t.TempDir()
	var base strings.Builder
	w := &shimLogWriter{base: &base}
	write := func(s string) {
		t.Helper()
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatalf("Write(%q): %v", s, err)
		}
	}
	readLog := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		return string(b)
	}
	openFiles := func() int {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.files)
	}
	add := func(name string) {
		t.Helper()
		if err := w.add(filepath.Join(dir, name)); err != nil {
			t.Fatalf("add(%s): %v", name, err)
		}
	}

	add("first.log")
	firstFile := shimLogFileOf(t, w, filepath.Join(dir, "first.log"))
	write("created\n")
	w.release(filepath.Join(dir, "first.log"))
	write("shutting down\n")
	w.release(filepath.Join(dir, "first.log")) // More releases than adds are ignored.
	if got := openFiles(); got != 1 {
		t.Fatalf("%d log files open after releasing the last one, want 1", got)
	}
	if _, err := firstFile.Stat(); err != nil {
		t.Errorf("the last log file was closed: Stat() = %v", err)
	}

	// Another container: the kept file is closed and the new one is used.
	add("second.log")
	write("second container\n")
	if got := openFiles(); got != 1 {
		t.Errorf("%d log files open after adding another file, want 1", got)
	}
	checkClosed(t, firstFile)
	if got, want := readLog("first.log"), "created\nshutting down\n"; got != want {
		t.Errorf("first.log = %q, want %q", got, want)
	}
	if got, want := readLog("second.log"), "second container\n"; got != want {
		t.Errorf("second.log = %q, want %q", got, want)
	}

	// A kept file that is added again is used again, and not closed by the
	// next add.
	w.release(filepath.Join(dir, "second.log"))
	add("second.log")
	add("third.log")
	write("both\n")
	if got, want := readLog("second.log"), "second container\nboth\n"; got != want {
		t.Errorf("second.log = %q, want %q", got, want)
	}
	if got := openFiles(); got != 2 {
		t.Errorf("%d log files open, want 2", got)
	}
}

func TestContainerUpdateNilResources(t *testing.T) {
	c := &Container{}
	err := c.Update(t.Context(), &task.UpdateTaskRequest{ID: "x", Resources: nil})
	if !errors.Is(err, errdefs.ErrInvalidArgument) {
		t.Fatalf("Update(nil Resources): %v, want ErrInvalidArgument", err)
	}
}

func TestCgroupPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{
			name: "simple",
			path: "foo/pod123/container",
			want: "foo/pod123",
		},
		{
			name: "absolute",
			path: "/foo/pod123/container",
			want: "/foo/pod123",
		},
		{
			name: "no-container",
			path: "foo/pod123",
			want: "",
		},
		{
			name: "no-container-absolute",
			path: "/foo/pod123",
			want: "",
		},
		{
			name: "double-pod",
			path: "/foo/podium/pod123/container",
			want: "/foo/podium/pod123",
		},
		{
			name: "start-pod",
			path: "pod123/container",
			want: "pod123",
		},
		{
			name: "start-pod-absolute",
			path: "/pod123/container",
			want: "/pod123",
		},
		{
			name: "slashes",
			path: "///foo/////pod123//////container",
			want: "/foo/pod123",
		},
		{
			name: "no-pod",
			path: "/foo/nopod123/container",
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := specs.Spec{
				Linux: &specs.Linux{
					CgroupsPath: tc.path,
				},
			}
			updated := setPodCgroup(&spec)
			if got := spec.Annotations[cgroupParentAnnotation]; got != tc.want {
				t.Errorf("setPodCgroup(%q), want: %q, got: %q", tc.path, tc.want, got)
			}
			if shouldUpdate := len(tc.want) > 0; shouldUpdate != updated {
				t.Errorf("setPodCgroup(%q)=%v, want: %v", tc.path, updated, shouldUpdate)
			}
		})
	}
}

// Test cases that cgroup path should not be updated.
func TestCgroupNoUpdate(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec *specs.Spec
	}{
		{
			name: "empty",
			spec: &specs.Spec{},
		},
		{
			name: "subcontainer",
			spec: &specs.Spec{
				Linux: &specs.Linux{
					CgroupsPath: "foo/pod123/container",
				},
				Annotations: map[string]string{
					utils.ContainerTypeAnnotation: utils.ContainerTypeContainer,
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if updated := setPodCgroup(tc.spec); updated {
				t.Errorf("setPodCgroup(%+v), got: %v, want: false", tc.spec.Linux, updated)
			}
		})
	}
}

// TestHasPodCgroupParent covers the gate on the exit-time OOM fallback. The
// parent cgroup may stand in for the sandbox's own only when the sandbox sits
// in a scope under the pod slice, which happens under Kubernetes with the
// systemd cgroup driver and nowhere else.
func TestHasPodCgroupParent(t *testing.T) {
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		cgroupsPath string
		cgPath      string
		noLinux     bool
		want        bool
	}{
		{
			name:        "k8s-systemd-containerd",
			annotations: map[string]string{specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox},
			cgroupsPath: "kubepods-burstable-pod4a846df6_57ff_4ead_b37f_51b0d766508e.slice:cri-containerd:6bb325afe8a0",
			cgPath:      "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod4a846df6_57ff_4ead_b37f_51b0d766508e.slice/cri-containerd-6bb325afe8a0.scope",
			want:        true,
		},
		{
			name:        "k8s-systemd-crio",
			annotations: map[string]string{specutils.CRIOContainerTypeAnnotation: specutils.CRIOContainerTypeSandbox},
			cgroupsPath: "kubepods-besteffort-pod4a846df6.slice:crio:6bb325afe8a0",
			cgPath:      "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod4a846df6.slice/crio-6bb325afe8a0.scope",
			want:        true,
		},
		{
			// The spec asks for the pod slice but the sandbox landed
			// elsewhere, so the parent is not the pod cgroup.
			name:        "k8s-systemd-parent-mismatch",
			annotations: map[string]string{specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox},
			cgroupsPath: "kubepods-burstable-pod4a846df6.slice:cri-containerd:6bb325afe8a0",
			cgPath:      "/system.slice/cri-containerd-6bb325afe8a0.scope",
		},
		{
			// The sandbox joins the pod cgroup instead of nesting under it,
			// so the parent is the QoS slice shared by every burstable pod.
			name:        "k8s-cgroupfs",
			annotations: map[string]string{specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox},
			cgroupsPath: "/kubepods/burstable/pod4a846df6/6bb325afe8a0",
			cgPath:      "/kubepods/burstable/pod4a846df6",
		},
		{
			// The parent is /system.slice, shared with sshd and containerd.
			name:        "docker-systemd",
			cgroupsPath: "system.slice:docker:6bb325afe8a0",
			cgPath:      "/system.slice/docker-6bb325afe8a0.scope",
		},
		{
			name:        "docker-cgroupfs",
			cgroupsPath: "/docker/6bb325afe8a0",
			cgPath:      "/docker/6bb325afe8a0",
		},
		{
			name:        "no-linux-section",
			annotations: map[string]string{specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox},
			noLinux:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := t.TempDir()
			spec := &specs.Spec{Annotations: tc.annotations}
			if !tc.noLinux {
				spec.Linux = &specs.Linux{CgroupsPath: tc.cgroupsPath}
			}
			if err := utils.WriteSpec(bundle, spec); err != nil {
				t.Fatalf("WriteSpec: %v", err)
			}
			if got := hasPodCgroupParent(bundle, tc.cgPath); got != tc.want {
				t.Errorf("hasPodCgroupParent(%q) = %v, want %v", tc.cgPath, got, tc.want)
			}
		})
	}
}

// TestHasPodCgroupParentNoSpec verifies that an unreadable bundle leaves the
// fallback disabled rather than arming it on a guess.
func TestHasPodCgroupParentNoSpec(t *testing.T) {
	if hasPodCgroupParent(filepath.Join(t.TempDir(), "missing"), "/kubepods.slice/pod.slice/c.scope") {
		t.Error("hasPodCgroupParent() = true for a bundle with no spec")
	}
}

// TestCreateDoesNotBlockOtherContainers verifies that runscService.Create does
// not hold s.mu across NewContainer, so RPCs for other containers in the pod
// can proceed while runsc create is in flight.
func TestCreateDoesNotBlockOtherContainers(t *testing.T) {
	dir := t.TempDir()
	enteredFIFO := filepath.Join(dir, "entered.fifo")
	releaseFIFO := filepath.Join(dir, "release.fifo")
	if err := unix.Mkfifo(enteredFIFO, 0o600); err != nil {
		t.Fatalf("Mkfifo(entered): %v", err)
	}
	if err := unix.Mkfifo(releaseFIFO, 0o600); err != nil {
		t.Fatalf("Mkfifo(release): %v", err)
	}

	bundle := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		t.Fatalf("MkdirAll(bundle): %v", err)
	}
	if err := utils.WriteSpec(bundle, &specs.Spec{}); err != nil {
		t.Fatalf("WriteSpec: %v", err)
	}

	pidFile := filepath.Join(bundle, "init.pid")
	script := filepath.Join(dir, "fake-runsc")
	scriptBody := fmt.Sprintf("#!/bin/sh\nprintf '0' >%q\nprintf 'x' >%q\ncat %q >/dev/null\nexit 0\n", pidFile, enteredFIFO, releaseFIFO)
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("WriteFile(fake-runsc): %v", err)
	}

	configPath := filepath.Join(dir, "config.toml")
	configBody := fmt.Sprintf("binary_name = %q\nroot = %q\n", script, filepath.Join(dir, "root"))
	if err := os.WriteFile(configPath, []byte(configBody), 0o644); err != nil {
		t.Fatalf("WriteFile(config.toml): %v", err)
	}
	optsAny, err := typeurl.MarshalAnyToProto(&runtimeoptions.Options{ConfigPath: configPath})
	if err != nil {
		t.Fatalf("MarshalAnyToProto: %v", err)
	}

	existingInit := proc.New("existing", &runsccmd.Runsc{Command: script}, stdio.Stdio{})
	s := &runscService{
		containers: map[string]*Container{
			"existing": {
				ID:   "existing",
				task: existingInit,
			},
		},
	}

	ctx := namespaces.WithNamespace(t.Context(), "test")
	createDone := make(chan error, 1)
	go func() {
		_, err := s.Create(ctx, &task.CreateTaskRequest{
			ID:      "creating",
			Bundle:  bundle,
			Options: optsAny,
		})
		createDone <- err
	}()

	// Wait until fake-runsc is executing inside NewContainer.
	enteredFile, err := os.Open(enteredFIFO)
	if err != nil {
		t.Fatalf("Open(enteredFIFO): %v", err)
	}
	var buf [1]byte
	if _, err := enteredFile.Read(buf[:]); err != nil {
		enteredFile.Close()
		t.Fatalf("Read(enteredFIFO): %v", err)
	}
	enteredFile.Close()

	// While Create for "creating" is blocked in runsc create, lookups for
	// "existing" must not block on s.mu.
	connectDone := make(chan error, 1)
	go func() {
		_, err := s.Connect(ctx, &task.ConnectRequest{ID: "existing"})
		if err == nil {
			_, err = s.getContainer("existing")
		}
		connectDone <- err
	}()

	select {
	case err := <-connectDone:
		if err != nil {
			t.Errorf("Connect/getContainer(existing) failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("Connect/getContainer(existing) blocked while another container's Create was in flight")
	}

	// Unblock fake-runsc and wait for Create to finish.
	releaseFile, err := os.OpenFile(releaseFIFO, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile(releaseFIFO): %v", err)
	}
	releaseFile.Close()

	select {
	case err := <-createDone:
		if err != nil {
			t.Fatalf("Create(creating) failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Create(creating) did not finish after releasing fake-runsc")
	}

	if _, err := s.getContainer("creating"); err != nil {
		t.Errorf("getContainer(creating) after Create: %v", err)
	}
}

// TestPids checks that Pids returns the sandbox PID that runsc gave at
// creation and not the PIDs that `runsc ps` prints, and that it fails when
// `runsc ps` fails or when there is no sandbox PID.
func TestPids(t *testing.T) {
	const sandboxPID = 4242
	for _, tc := range []struct {
		name string
		// ps is what the fake runsc runs for the `ps` command.
		ps      string
		create  bool
		wantErr bool
	}{
		{name: "PIDs from inside the sandbox", ps: "echo '[1,2,17]'", create: true},
		{name: "ps fails", ps: "echo 'sandbox is not running' >&2; exit 1", create: true, wantErr: true},
		{name: "no sandbox PID", ps: "echo '[1,2,17]'", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := t.TempDir()
			command := filepath.Join(t.TempDir(), "fake-runsc")
			script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = ps ]; then\n%s\nelse\nprintf '%d' >%q\nfi\n", tc.ps, sandboxPID, filepath.Join(bundle, "init.pid"))
			if err := os.WriteFile(command, []byte(script), 0o755); err != nil {
				t.Fatalf("WriteFile(fake-runsc): %v", err)
			}
			init := proc.New("container", &runsccmd.Runsc{Command: command}, stdio.Stdio{})
			init.Bundle = bundle
			if tc.create {
				if err := init.Create(t.Context(), &proc.CreateConfig{ID: "container", Bundle: bundle}); err != nil {
					t.Fatalf("Create failed: %v", err)
				}
			}
			s := &runscService{
				containers: map[string]*Container{
					"container": {ID: "container", task: init},
				},
			}
			resp, err := s.Pids(t.Context(), &task.PidsRequest{ID: "container"})
			if tc.wantErr {
				if err == nil {
					t.Errorf("Pids returned %+v, want an error", resp.GetProcesses())
				}
				return
			}
			if err != nil {
				t.Fatalf("Pids failed: %v", err)
			}
			if len(resp.Processes) != 1 || resp.Processes[0].Pid != sandboxPID {
				t.Errorf("Pids returned %+v, want only PID %d", resp.Processes, sandboxPID)
			}
		})
	}
}
