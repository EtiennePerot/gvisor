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

package testutil

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/sync"
)

// resetPerfControl closes any open perf pipes and resets cached state.
//
// Preconditions: No concurrent WithPerf or getPerfControl calls are in flight.
func resetPerfControl() {
	if perfCtlInst != nil {
		perfCtlInst.mu.Lock()
		perfCtlInst.closeLocked()
		perfCtlInst.mu.Unlock()
		perfCtlInst = nil
	}
	perfCtlErr = nil
	perfCtlOnce = sync.Once{}
}

func makePerfFIFOs(t *testing.T) (ctlPath, ackPath string) {
	t.Helper()
	dir := t.TempDir()
	ctlPath = filepath.Join(dir, "perf.ctl")
	ackPath = filepath.Join(dir, "perf.ack")
	for _, p := range []string{ctlPath, ackPath} {
		if err := unix.Mkfifo(p, 0600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", p, err)
		}
	}
	return ctlPath, ackPath
}

func setPerfFIFOs(t *testing.T, ctl, ack string) {
	t.Helper()
	resetPerfControl()
	t.Cleanup(resetPerfControl)
	t.Setenv("PERF_CTL_FIFO", ctl)
	t.Setenv("PERF_ACK_FIFO", ack)
}

type mockPerfFIFOs struct {
	ctlPath string
	ackPath string
	stop    func() []string
}

func (m *mockPerfFIFOs) assertCmds(t *testing.T, want ...string) {
	t.Helper()
	if got := m.stop(); !slices.Equal(got, want) {
		t.Errorf("perf control commands = %q, want %q", got, want)
	}
}

func startMockPerfFIFOs(t *testing.T, handler func(cmd string, ack *os.File) error) *mockPerfFIFOs {
	t.Helper()
	resetPerfControl()

	ctlPath, ackPath := makePerfFIFOs(t)
	// Open both pipes read/write (matching perf record) so WithPerf can open its
	// write/read ends without blocking or failing with ENXIO.
	mockCtl, err := os.OpenFile(ctlPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open mock ctl FIFO: %v", err)
	}
	mockAck, err := os.OpenFile(ackPath, os.O_RDWR, 0)
	if err != nil {
		_ = mockCtl.Close()
		t.Fatalf("open mock ack FIFO: %v", err)
	}

	var (
		gotCmds []string
		mockErr error
		done    = make(chan struct{})
	)
	go func() {
		defer close(done)
		r := bufio.NewReader(mockCtl)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				if !errors.Is(err, io.EOF) {
					mockErr = fmt.Errorf("read ctl FIFO: %w", err)
				}
				return
			}
			if line == "stop\n" {
				return
			}
			gotCmds = append(gotCmds, line)
			if err := handler(line, mockAck); err != nil {
				mockErr = err
				return
			}
		}
	}()

	stop := sync.OnceValue(func() []string {
		_, _ = io.WriteString(mockCtl, "stop\n")
		<-done
		_ = mockCtl.Close()
		_ = mockAck.Close()
		resetPerfControl()
		if mockErr != nil {
			t.Errorf("mock perf FIFO error: %v", mockErr)
		}
		return gotCmds
	})
	t.Cleanup(func() { _ = stop() })

	t.Setenv("PERF_CTL_FIFO", ctlPath)
	t.Setenv("PERF_ACK_FIFO", ackPath)
	return &mockPerfFIFOs{
		ctlPath: ctlPath,
		ackPath: ackPath,
		stop:    stop,
	}
}

func replyAck(reply string) func(string, *os.File) error {
	return func(_ string, ack *os.File) error {
		_, err := io.WriteString(ack, reply)
		return err
	}
}

type fakeTB struct {
	testing.TB
	fatalMsg  string
	errorMsgs []string
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Fatal(args ...any) {
	f.fatalMsg = fmt.Sprint(args...)
	runtime.Goexit()
}

func (f *fakeTB) Error(args ...any) {
	f.errorMsgs = append(f.errorMsgs, fmt.Sprint(args...))
}

func runWithFakeTB(fn func(tb testing.TB)) (fatalMsg string, errorMsgs []string) {
	fb := &fakeTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(fb)
	}()
	<-done
	return fb.fatalMsg, fb.errorMsgs
}

func TestWithPerf(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		setPerfFIFOs(t, "", "")
		var runs int
		allocs := testing.AllocsPerRun(100, func() {
			WithPerf(t, func() { runs++ })
		})
		if runs == 0 {
			t.Error("WithPerf did not invoke fn when disabled")
		}
		if allocs != 0 {
			t.Errorf("disabled WithPerf allocated %.1f times/op, want 0", allocs)
		}
	})

	t.Run("enable_disable_and_reuse", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			reply string
		}{
			{name: "with_null_byte", reply: "ack\n\x00"},
			{name: "without_null_byte", reply: "ack\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mock := startMockPerfFIFOs(t, replyAck(tc.reply))

				var calls int
				WithPerf(t, func() { calls++ })

				// Remove pipe paths to verify the already-open pipes are reused.
				if err := os.Remove(mock.ctlPath); err != nil {
					t.Fatalf("Remove(ctl): %v", err)
				}
				if err := os.Remove(mock.ackPath); err != nil {
					t.Fatalf("Remove(ack): %v", err)
				}

				WithPerf(t, func() { calls++ })
				if calls != 2 {
					t.Errorf("fn calls = %d, want 2", calls)
				}
				mock.assertCmds(t, "enable\n", "disable\n", "enable\n", "disable\n")
			})
		}
	})

	t.Run("nested_call_fails", func(t *testing.T) {
		mock := startMockPerfFIFOs(t, replyAck("ack\n\x00"))

		fatalMsg, errMsgs := runWithFakeTB(func(tb testing.TB) {
			WithPerf(tb, func() {
				WithPerf(tb, func() {})
			})
		})
		if !strings.Contains(fatalMsg, "perf is already enabled") {
			t.Fatalf("nested WithPerf fatal = %q, want perf is already enabled", fatalMsg)
		}
		if len(errMsgs) != 0 {
			t.Errorf("outer disable errors = %q, want none", errMsgs)
		}

		// After the outer call unwinds and pauses perf, a new call succeeds.
		WithPerf(t, func() {})
		mock.assertCmds(t, "enable\n", "disable\n", "enable\n", "disable\n")
	})

	t.Run("config_and_open_errors", func(t *testing.T) {
		dir := t.TempDir()
		unattachedCtl, unattachedAck := makePerfFIFOs(t)
		regularFile := filepath.Join(dir, "regular")
		if err := os.WriteFile(regularFile, []byte("x"), 0600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		attachedFIFO, _ := makePerfFIFOs(t)
		attachedReader, err := os.OpenFile(attachedFIFO, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatalf("OpenFile: %v", err)
		}
		t.Cleanup(func() { _ = attachedReader.Close() })
		symlinkCtl := filepath.Join(dir, "link.ctl")
		if err := os.Symlink(attachedFIFO, symlinkCtl); err != nil {
			t.Fatalf("Symlink: %v", err)
		}

		cases := []struct {
			name    string
			ctl     string
			ack     string
			wantErr string
			wantIs  error
		}{
			{name: "missing_ack", ctl: unattachedCtl, ack: "", wantErr: "set without PERF_ACK_FIFO"},
			{name: "missing_ctl", ctl: "", ack: unattachedAck, wantErr: "set without PERF_CTL_FIFO"},
			{name: "unattached_ctl", ctl: unattachedCtl, ack: unattachedAck, wantErr: "open PERF_CTL_FIFO", wantIs: unix.ENXIO},
			{name: "regular_file_ctl", ctl: regularFile, ack: unattachedAck, wantErr: "not a FIFO"},
			{name: "symlink_ctl", ctl: symlinkCtl, ack: unattachedAck, wantErr: "open PERF_CTL_FIFO", wantIs: unix.ELOOP},
			{name: "regular_file_ack", ctl: attachedFIFO, ack: regularFile, wantErr: "not a FIFO"},
			{name: "same_fifo", ctl: attachedFIFO, ack: attachedFIFO, wantErr: "refer to the same FIFO"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				setPerfFIFOs(t, tc.ctl, tc.ack)
				ran := false
				fatalMsg, _ := runWithFakeTB(func(tb testing.TB) {
					WithPerf(tb, func() { ran = true })
				})
				if ran {
					t.Error("fn ran despite setup error")
				}
				if !strings.Contains(fatalMsg, tc.wantErr) {
					t.Fatalf("WithPerf fatal = %q, want substring %q", fatalMsg, tc.wantErr)
				}
				if tc.wantIs != nil {
					if _, err := getPerfControl(); !errors.Is(err, tc.wantIs) {
						t.Errorf("cached error = %v, want %v", err, tc.wantIs)
					}
				}
			})
		}
	})

	t.Run("unexpected_ack", func(t *testing.T) {
		_ = startMockPerfFIFOs(t, replyAck("bad\n"))
		ran := false
		fatalMsg, _ := runWithFakeTB(func(tb testing.TB) {
			WithPerf(tb, func() { ran = true })
		})
		if ran {
			t.Error("fn ran despite enable error")
		}
		if !strings.Contains(fatalMsg, "unexpected perf control ack") {
			t.Fatalf("WithPerf fatal = %q, want unexpected perf control ack", fatalMsg)
		}
	})

	failOnDisable := func(cmd string, ack *os.File) error {
		if cmd == "disable\n" {
			_, err := io.WriteString(ack, "err\n")
			return err
		}
		_, err := io.WriteString(ack, "ack\n\x00")
		return err
	}

	t.Run("disable_error_fails_later_calls", func(t *testing.T) {
		mock := startMockPerfFIFOs(t, failOnDisable)

		fatalMsg, errMsgs := runWithFakeTB(func(tb testing.TB) {
			WithPerf(tb, func() {})
		})
		if fatalMsg != "" {
			t.Errorf("disable called Fatal(%q), want Error", fatalMsg)
		}
		if len(errMsgs) != 1 || !strings.Contains(errMsgs[0], "unexpected perf control ack") {
			t.Errorf("disable errors = %q, want single unexpected ack error", errMsgs)
		}

		// Later calls fail immediately with the saved error.
		fatalMsg, _ = runWithFakeTB(func(tb testing.TB) {
			WithPerf(tb, func() {})
		})
		if !strings.Contains(fatalMsg, "perf control previously failed") {
			t.Errorf("later call fatal = %q, want previously failed", fatalMsg)
		}
		mock.assertCmds(t, "enable\n", "disable\n")
	})

	t.Run("disable_error_preserves_panic", func(t *testing.T) {
		mock := startMockPerfFIFOs(t, failOnDisable)

		var gotPanic any
		fatalMsg, errMsgs := runWithFakeTB(func(tb testing.TB) {
			defer func() { gotPanic = recover() }()
			WithPerf(tb, func() {
				panic("original panic")
			})
		})
		if gotPanic != "original panic" {
			t.Errorf("recovered panic = %v, want %q", gotPanic, "original panic")
		}
		if fatalMsg != "" {
			t.Errorf("disable called Fatal(%q), want Error", fatalMsg)
		}
		if len(errMsgs) != 1 || !strings.Contains(errMsgs[0], "unexpected perf control ack") {
			t.Errorf("disable errors = %q, want single unexpected ack error", errMsgs)
		}
		mock.assertCmds(t, "enable\n", "disable\n")
	})

	t.Run("ack_timeout_fails_later_calls", func(t *testing.T) {
		origTimeout := perfCmdTimeout
		perfCmdTimeout = 100 * time.Millisecond
		t.Cleanup(func() { perfCmdTimeout = origTimeout })

		mock := startMockPerfFIFOs(t, func(string, *os.File) error { return nil })

		fatalMsg, _ := runWithFakeTB(func(tb testing.TB) {
			WithPerf(tb, func() {})
		})
		if !strings.Contains(fatalMsg, os.ErrDeadlineExceeded.Error()) {
			t.Fatalf("WithPerf fatal = %q, want deadline exceeded", fatalMsg)
		}

		fatalMsg, _ = runWithFakeTB(func(tb testing.TB) {
			WithPerf(tb, func() {})
		})
		if !strings.Contains(fatalMsg, "perf control previously failed") {
			t.Fatalf("later call fatal = %q, want previously failed", fatalMsg)
		}
		mock.assertCmds(t, "enable\n")
	})
}
