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

package container

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/runsc/config"
)

// TestMinimalBoot verifies that booting a container via the `runsc` CLI with
// --boot-times-log exports a startup timeline with ordered timestamps across
// all boot phases, bracketed by host-side CLI timestamps, and a child timeline
// for the root container.
func TestMinimalBoot(t *testing.T) {
	root := setupMinimalRootfs(t)
	for _, bc := range bootConfigs(t, func() *config.Config { return testutil.TestConfig(t) }) {
		t.Run(bc.Name, func(t *testing.T) {
			conf := *bc.Conf
			sharedRoot, sharedRootCleanup, err := testutil.SetupRootDir()
			if err != nil {
				t.Fatalf("SetupRootDir: %v", err)
			}
			defer sharedRootCleanup()
			conf.SharedRootDir = sharedRoot

			res := bootMinimal(t, conf, root)
			tl := res.tl
			if tl.Start.IsZero() || tl.End.IsZero() {
				t.Fatalf("startup timeline %q has zero bounds: Start=%v End=%v", tl.Name, tl.Start, tl.End)
			}
			if !tl.Start.After(res.createExecStart) {
				t.Errorf("Start (%v) is not after createExecStart (%v)", tl.Start, res.createExecStart)
			}
			if !res.startExecEnd.After(res.createExecStart) {
				t.Errorf("startExecEnd (%v) is not after createExecStart (%v)", res.startExecEnd, res.createExecStart)
			}
			prev := tl.Start
			for _, name := range []string{
				"Go code running",
				"creating loader",
				"loader created",
				"start signal received",
				"kernel started",
			} {
				when, err := tl.Reached(name)
				if err != nil {
					t.Fatal(err)
				}
				if !when.After(prev) {
					t.Errorf("midpoint %q (%v) is not after previous timestamp (%v)", name, when, prev)
				}
				prev = when
			}
			if tl.End.Before(prev) {
				t.Errorf("End (%v) is before last midpoint (%v)", tl.End, prev)
			}
			if !res.startExecEnd.After(prev) {
				t.Errorf("startExecEnd (%v) is not after last midpoint (%v)", res.startExecEnd, prev)
			}
			if !slices.ContainsFunc(tl.Children, func(c timing.ExportedTimeline) bool {
				return c.Name == "root container"
			}) {
				t.Errorf("startup timeline has no %q child timeline; got %+v", "root container", tl.Children)
			}

			allPhases := append([]bootPhase{{name: "Boot", metric: e2eBootTime}}, bootPhases...)
			for _, phase := range allPhases {
				d, err := phase.metric(res)
				if err != nil {
					t.Errorf("phase %s: %v", phase.name, err)
					continue
				}
				if d <= 0 {
					t.Errorf("phase %s = %v, want > 0", phase.name, d)
				}
			}

			// Verify SharedRootDir retains the pinned null gofer netns after
			// bootMinimal's per-boot RootDir cleanup and releases it on shared
			// root cleanup.
			if conf.GoferNetworkNamespace == config.GoferNetworkNamespaceNull {
				nsPath := nullNetNSPath(&conf)
				nsFile, err := openNullNetNS(nsPath)
				if err != nil {
					t.Errorf("openNullNetNS(%q) after bootMinimal: %v", nsPath, err)
				} else {
					_ = nsFile.Close()
				}
				sharedRootCleanup()
				if _, err := os.Stat(nsPath); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("stat(%q) after sharedRootCleanup = %v, want ErrNotExist", nsPath, err)
				}
			}
		})
	}
}

// TestValidateTimeline verifies that validateTimeline accepts valid timelines
// and rejects nil timelines, zero bounds, and root or nested InvalidReason.
func TestValidateTimeline(t *testing.T) {
	base := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	valid := &timing.ExportedTimeline{
		Name:  "runsc boot",
		Start: base,
		End:   base.Add(time.Millisecond),
	}
	if err := validateTimeline(valid); err != nil {
		t.Errorf("validateTimeline(valid) = %v, want nil", err)
	}
	for _, tc := range []struct {
		name string
		tl   *timing.ExportedTimeline
	}{
		{name: "nil_timeline"},
		{name: "zero_start", tl: &timing.ExportedTimeline{End: base}},
		{name: "zero_end", tl: &timing.ExportedTimeline{Start: base}},
		{name: "invalid_reason", tl: &timing.ExportedTimeline{Start: base, End: base, InvalidReason: "aborted"}},
		{name: "child_invalid_reason", tl: &timing.ExportedTimeline{
			Start: base,
			End:   base.Add(time.Millisecond),
			Children: []timing.ExportedTimeline{{
				Name:          "root container",
				Start:         base,
				End:           base.Add(time.Millisecond),
				InvalidReason: "aborted",
			}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateTimeline(tc.tl); err == nil {
				t.Errorf("validateTimeline(%s) = nil, want error", tc.name)
			}
		})
	}
}

// TestReportTimes verifies mean and percentile reporting on valid samples and
// confirms that non-positive durations, missing midpoints, nil timelines, and
// zero outer timestamps fail the benchmark.
func TestReportTimes(t *testing.T) {
	base := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

	t.Run("multi_sample_mean_and_percentiles", func(t *testing.T) {
		durations := []time.Duration{
			10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond,
			10 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond,
			30 * time.Millisecond, 40 * time.Millisecond, 50 * time.Millisecond,
			100 * time.Millisecond, 150 * time.Millisecond,
		}
		results := make([]bootResult, 0, len(durations))
		for _, d := range durations {
			results = append(results, bootResult{createExecStart: base, startExecEnd: base.Add(d)})
		}
		res := testing.Benchmark(func(b *testing.B) {
			reportTimes(b, "Boot", results, e2eBootTime)
		})
		if res.N == 0 {
			t.Fatalf("expected benchmark to succeed, got N=0")
		}
		if got, want := res.Extra["ns/op"], float64(40*time.Millisecond); got != want {
			t.Errorf("Extra[ns/op] = %g, want %g", got, want)
		}
		if got, want := res.Extra["p50.ns"], float64(20*time.Millisecond); got != want {
			t.Errorf("Extra[p50.ns] = %g, want %g", got, want)
		}
		if got, want := res.Extra["p90.ns"], float64(100*time.Millisecond); got != want {
			t.Errorf("Extra[p90.ns] = %g, want %g", got, want)
		}
	})

	for _, tc := range []struct {
		name    string
		phase   string
		results []bootResult
		metric  func(bootResult) (time.Duration, error)
	}{
		{
			name:  "negative_duration_fails",
			phase: "RunscCreate",
			results: []bootResult{{
				createExecStart: base.Add(5 * time.Millisecond),
				tl:              &timing.ExportedTimeline{Start: base},
			}},
			metric: runscCreateTime,
		},
		{
			name:  "zero_duration_fails",
			phase: "RunscCreate",
			results: []bootResult{{
				createExecStart: base,
				tl:              &timing.ExportedTimeline{Start: base},
			}},
			metric: runscCreateTime,
		},
		{
			name:  "mixed_sign_negative_fails",
			phase: "RunscCreate",
			results: []bootResult{
				{createExecStart: base, tl: &timing.ExportedTimeline{Start: base.Add(10 * time.Millisecond)}},
				{createExecStart: base.Add(5 * time.Millisecond), tl: &timing.ExportedTimeline{Start: base}},
			},
			metric: runscCreateTime,
		},
		{
			name:  "missing_midpoint_fails",
			phase: "New",
			results: []bootResult{{
				tl: &timing.ExportedTimeline{Start: base, End: base.Add(time.Millisecond)},
			}},
			metric: phaseBetween("creating loader", "loader created"),
		},
		{
			name:    "nil_timeline_fails",
			phase:   "RunscCreate",
			results: []bootResult{{createExecStart: base}},
			metric:  runscCreateTime,
		},
		{
			name:    "zero_outer_timestamps_fails",
			phase:   "Boot",
			results: []bootResult{{createExecStart: base}},
			metric:  e2eBootTime,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			completed := false
			res := testing.Benchmark(func(b *testing.B) {
				reportTimes(b, tc.phase, tc.results, tc.metric)
				completed = true
			})
			if completed || res.N != 0 {
				t.Errorf("%s should fail benchmark: completed=%t N=%d", tc.name, completed, res.N)
			}
		})
	}
}

// TestPhaseSubBenchmark verifies that sibling phase sub-benchmarks align with
// each Boot run across failed intermediate slots, evaluate each run's metric
// extractor once, and fail closed when Boot did not run.
func TestPhaseSubBenchmark(t *testing.T) {
	base := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	mkRun := func(d time.Duration) []bootResult {
		return []bootResult{{createExecStart: base, startExecEnd: base.Add(d)}}
	}

	t.Run("multi_run_alignment_and_single_eval_per_b", func(t *testing.T) {
		runs := [][]bootResult{
			mkRun(10 * time.Millisecond),
			nil, // simulates a failed intermediate Boot run
			mkRun(30 * time.Millisecond),
		}
		var metricCalls int
		phase := bootPhase{
			name: "Boot",
			metric: func(r bootResult) (time.Duration, error) {
				metricCalls++
				return e2eBootTime(r)
			},
		}
		fn := newPhaseSubBenchmark(runs, phase)

		res0 := testing.Benchmark(fn)
		if res0.N == 0 {
			t.Fatalf("run 0 failed unexpectedly")
		}
		if got, want := res0.Extra["ns/op"], float64(10*time.Millisecond); got != want {
			t.Errorf("run 0 ns/op = %g, want %g", got, want)
		}
		if metricCalls != 1 {
			t.Errorf("run 0 metricCalls = %d, want 1 across testing.B re-entries", metricCalls)
		}

		res1 := testing.Benchmark(fn)
		if res1.N != 0 {
			t.Errorf("run 1 with nil slot succeeded with N=%d, want failure", res1.N)
		}

		res2 := testing.Benchmark(fn)
		if res2.N == 0 {
			t.Fatalf("run 2 failed unexpectedly")
		}
		if got, want := res2.Extra["ns/op"], float64(30*time.Millisecond); got != want {
			t.Errorf("run 2 ns/op = %g, want %g", got, want)
		}
		if metricCalls != 2 {
			t.Errorf("total metricCalls = %d, want 2 across runs 0 and 2", metricCalls)
		}
	})

	t.Run("missing_boot_fails_closed", func(t *testing.T) {
		fn := newPhaseSubBenchmark(nil, bootPhase{name: "Boot", metric: e2eBootTime})
		if res := testing.Benchmark(fn); res.N != 0 {
			t.Errorf("missing Boot succeeded with N=%d, want failure", res.N)
		}
	})
}

const (
	envRepeatFailureHelper = "BOOT_TEST_REPEAT_FAILURE_HELPER"
	envReclaimRole         = "BOOT_TEST_RECLAIM_ROLE"
	envReclaimPIDFile      = "BOOT_TEST_RECLAIM_PID_FILE"
)

// BenchmarkRepeatFailureHelper is invoked as a subprocess by
// TestRunSubBenchmarkPropagatesRepeatFailure.
func BenchmarkRepeatFailureHelper(b *testing.B) {
	if os.Getenv(envRepeatFailureHelper) != "1" {
		b.Skip("helper benchmark invoked by TestRunSubBenchmarkPropagatesRepeatFailure")
	}
	var call int
	runSubBenchmark(b, "Sub", func(b *testing.B) {
		call++
		for b.Loop() {
		}
		if call == 2 {
			b.Fatal("injected failure on repeat 2")
		}
	})
}

// TestRunSubBenchmarkPropagatesRepeatFailure verifies that a failure on a
// repetition after the first (-test.count=3) causes the benchmark binary to
// exit non-zero even though Go's testing.B drops the parent pointer on repeats.
func TestRunSubBenchmarkPropagatesRepeatFailure(t *testing.T) {
	cmd := exec.CommandContext(
		t.Context(),
		os.Args[0],
		"-test.run=^$",
		"-test.bench=^BenchmarkRepeatFailureHelper$",
		"-test.benchtime=1x",
		"-test.count=3",
	)
	cmd.Env = append(os.Environ(), envRepeatFailureHelper+"=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit when repeat 2 fails, got success:\n%s", out)
	}
	if !strings.Contains(string(out), "injected failure on repeat 2") {
		t.Fatalf("expected injected repeat failure message, got err=%v:\n%s", err, out)
	}
}

// TestReclaimChildrenHelper is invoked as a subprocess by TestReclaimChildren.
func TestReclaimChildrenHelper(t *testing.T) {
	switch os.Getenv(envReclaimRole) {
	case "":
		return
	case "parent":
		gc := exec.Command(os.Args[0], "-test.run=^TestReclaimChildrenHelper$")
		gc.Env = append(os.Environ(), envReclaimRole+"=grandchild")
		gc.SysProcAttr = &unix.SysProcAttr{Setsid: true}
		if err := gc.Start(); err != nil {
			t.Fatalf("start grandchild: %v", err)
		}
		if err := os.WriteFile(os.Getenv(envReclaimPIDFile), []byte(strconv.Itoa(gc.Process.Pid)), 0644); err != nil {
			_ = unix.Kill(gc.Process.Pid, unix.SIGKILL)
			t.Fatalf("write grandchild pid: %v", err)
		}
		time.Sleep(60 * time.Second)
	case "grandchild":
		time.Sleep(60 * time.Second)
	default:
		t.Fatalf("unexpected %s=%q", envReclaimRole, os.Getenv(envReclaimRole))
	}
}

// TestReclaimChildren verifies that detached descendants orphaned when an
// intermediate child is SIGKILLed are reparented via PR_SET_CHILD_SUBREAPER
// and killed and reaped by reclaimChildren.
func TestReclaimChildren(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	parent := exec.Command(os.Args[0], "-test.run=^TestReclaimChildrenHelper$")
	parent.Env = append(os.Environ(),
		envReclaimRole+"=parent",
		envReclaimPIDFile+"="+pidFile,
	)
	if err := parent.Start(); err != nil {
		t.Fatalf("start parent: %v", err)
	}
	var parentWaited bool
	defer func() {
		if !parentWaited {
			_ = parent.Process.Kill()
			_ = parent.Wait()
		}
		_ = reclaimChildren(time.Second)
	}()

	var gcPID int
	err := testutil.Poll(func() error {
		pid, rerr := readPIDFile(pidFile)
		if rerr != nil || pid <= 0 {
			return errors.New("waiting for grandchild pid file")
		}
		gcPID = pid
		return nil
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("waiting for grandchild pid: %v", err)
	}

	// Simulate CommandContext killing `runsc create` with SIGKILL before it
	// publishes container state.
	if err := parent.Process.Kill(); err != nil {
		t.Fatalf("kill parent: %v", err)
	}
	waitErr := parent.Wait()
	parentWaited = true
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("parent.Wait() = %v, want *exec.ExitError (SIGKILL)", waitErr)
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); !ok || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("parent exited with %v (sys=%T), want SIGKILL", exitErr, exitErr.Sys())
	}

	if err := unix.Kill(gcPID, 0); err != nil {
		t.Fatalf("expected detached grandchild %d to survive parent SIGKILL, got %v", gcPID, err)
	}

	if err := reclaimChildren(exitWaitTimeout); err != nil {
		t.Fatalf("reclaimChildren: %v", err)
	}
	if err := unix.Kill(gcPID, 0); !errors.Is(err, unix.ESRCH) {
		t.Errorf("kill(%d, 0) after reclaimChildren = %v, want ESRCH", gcPID, err)
	}
	if pid, err := unix.Wait4(-1, nil, unix.WNOHANG|unix.WALL, nil); !errors.Is(err, unix.ECHILD) {
		t.Errorf("wait4 after reclaimChildren = (%d, %v), want ECHILD", pid, err)
	}
}
