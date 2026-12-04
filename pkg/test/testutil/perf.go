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
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/sync"
)

// Linux perf writes "ack\n\x00" (including the trailing zero byte) after each
// command; perfAckReplyNoNUL accepts the "ack\n" form documented in
// perf-record(1).
const (
	perfAckReply      = "ack\n\x00"
	perfAckReplyNoNUL = "ack\n"
)

// perfCmdTimeout limits how long a command waits for perf to reply so a hung
// perf process cannot stall a test forever.
var perfCmdTimeout = 10 * time.Second

// perfControl holds the two named pipes used by Linux perf record
// --control=fifo:<ctl>,<ack>: ctl sends commands to perf, and ack reads perf's
// replies back.
type perfControl struct {
	mu sync.Mutex
	// +checklocks:mu
	ctl *os.File
	// +checklocks:mu
	ack *os.File
	// +checklocks:mu
	ackBuf [16]byte
	// +checklocks:mu
	active bool
	// +checklocks:mu
	err error
}

// Open the named pipes once and reuse them across calls so disabled runs stay
// fast and benchmarks do not reopen the pipes on every call.
var (
	perfCtlOnce sync.Once
	perfCtlInst *perfControl
	perfCtlErr  error
)

// +checklocks:p.mu
func (p *perfControl) closeLocked() {
	if p.ctl != nil {
		_ = p.ctl.Close()
		p.ctl = nil
	}
	if p.ack != nil {
		_ = p.ack.Close()
		p.ack = nil
	}
}

// +checklocks:p.mu
func (p *perfControl) failLocked(err error) error {
	p.err = err
	p.closeLocked()
	return err
}

func openPerfFIFO(envVar, path string, flag int) (*os.File, os.FileInfo, error) {
	// Use O_NONBLOCK so open never blocks (O_WRONLY fails immediately if perf is
	// not listening), O_NOFOLLOW to reject symlinks, and O_NOCTTY so terminal
	// devices cannot become this process's controlling terminal.
	f, err := os.OpenFile(path, flag|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", envVar, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", envVar, err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s=%q is not a FIFO", envVar, path)
	}
	return f, info, nil
}

func openPerfControl() (*perfControl, error) {
	ctlPath := os.Getenv("PERF_CTL_FIFO")
	ackPath := os.Getenv("PERF_ACK_FIFO")
	if ctlPath == "" && ackPath == "" {
		return nil, nil
	}
	if ctlPath == "" {
		return nil, fmt.Errorf("PERF_ACK_FIFO=%q set without PERF_CTL_FIFO", ackPath)
	}
	if ackPath == "" {
		return nil, fmt.Errorf("PERF_CTL_FIFO=%q set without PERF_ACK_FIFO", ctlPath)
	}

	ctl, ctlInfo, err := openPerfFIFO("PERF_CTL_FIFO", ctlPath, os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	ack, ackInfo, err := openPerfFIFO("PERF_ACK_FIFO", ackPath, os.O_RDONLY)
	if err != nil {
		_ = ctl.Close()
		return nil, err
	}
	if os.SameFile(ctlInfo, ackInfo) {
		_ = ctl.Close()
		_ = ack.Close()
		return nil, fmt.Errorf("PERF_CTL_FIFO=%q and PERF_ACK_FIFO=%q refer to the same FIFO", ctlPath, ackPath)
	}
	return &perfControl{ctl: ctl, ack: ack}, nil
}

func getPerfControl() (*perfControl, error) {
	perfCtlOnce.Do(func() {
		perfCtlInst, perfCtlErr = openPerfControl()
	})
	return perfCtlInst, perfCtlErr
}

// +checklocks:p.mu
func (p *perfControl) cmdLocked(msg string) error {
	if p.err != nil {
		return fmt.Errorf("perf control previously failed: %w", p.err)
	}
	deadline := time.Now().Add(perfCmdTimeout)
	if err := p.ctl.SetWriteDeadline(deadline); err != nil {
		return p.failLocked(fmt.Errorf("perf control write deadline for %q: %w", msg, err))
	}
	if _, err := p.ctl.WriteString(msg); err != nil {
		return p.failLocked(fmt.Errorf("perf control write %q: %w", msg, err))
	}
	if err := p.ack.SetReadDeadline(deadline); err != nil {
		return p.failLocked(fmt.Errorf("perf control ack deadline for %q: %w", msg, err))
	}
	// Linux perf writes all 5 bytes of "ack\n\x00" in one write, so stopping once
	// '\n' appears reads the whole reply at once while also accepting "ack\n"
	// without waiting for a fifth byte.
	var n int
	for n < len(p.ackBuf) && bytes.IndexByte(p.ackBuf[:n], '\n') < 0 {
		nr, err := p.ack.Read(p.ackBuf[n:])
		n += nr
		if err != nil {
			if n > 0 {
				return p.failLocked(fmt.Errorf("perf control ack for %q after %q: %w", msg, p.ackBuf[:n], err))
			}
			return p.failLocked(fmt.Errorf("perf control ack for %q: %w", msg, err))
		}
	}
	got := p.ackBuf[:n]
	if string(got) != perfAckReply && string(got) != perfAckReplyNoNUL {
		return p.failLocked(fmt.Errorf("unexpected perf control ack %q for %q", got, msg))
	}
	return nil
}

func (p *perfControl) enable() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active {
		return errors.New("perf is already enabled")
	}
	if err := p.cmdLocked("enable\n"); err != nil {
		return err
	}
	p.active = true
	return nil
}

func (p *perfControl) disable() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active = false
	return p.cmdLocked("disable\n")
}

// WithPerf runs fn while recording is enabled in an externally running
// `perf record --delay=-1 --control=fifo:<ctl>,<ack>` session, and pauses
// recording again when fn returns, fails, or panics.
//
// PERF_CTL_FIFO and PERF_ACK_FIFO are read once on the first call; if both are
// unset or empty, WithPerf calls fn directly. Setup, enable, or nested calls
// fail via tb.Fatal; disable errors report via tb.Error so active panics are
// preserved.
//
// In benchmarks, start and stop the timer inside fn so talking to perf is not
// included in benchmark timing:
//
//	testutil.WithPerf(b, func() {
//		b.ResetTimer()
//		for range b.N {
//			// ... measured work ...
//		}
//		b.StopTimer()
//	})
//
// Preconditions:
//   - Called from the test or benchmark goroutine (not t.Parallel or
//     b.RunParallel).
//   - Not called while another WithPerf call is already running.
//   - Only one process uses a given pipe pair at a time.
func WithPerf(tb testing.TB, fn func()) {
	p, err := getPerfControl()
	if err != nil {
		tb.Helper()
		tb.Fatal(err)
		return
	}
	if p == nil {
		fn()
		return
	}
	tb.Helper()
	if err := p.enable(); err != nil {
		tb.Fatal(err)
		return
	}
	defer func() {
		if err := p.disable(); err != nil {
			tb.Helper()
			tb.Error(err)
		}
	}()
	fn()
}
