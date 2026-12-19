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
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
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
	"gvisor.dev/gvisor/runsc/specutils"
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

			res := bootMinimal(t, conf, root, bootOpts{})
			tl := res.tl
			if tl.Start.IsZero() || tl.End.IsZero() {
				t.Fatalf("startup timeline %q has zero bounds: Start=%v End=%v", tl.Name, tl.Start, tl.End)
			}
			if !tl.Start.After(res.createExecStart) {
				t.Errorf("Start (%v) is not after createExecStart (%v)", tl.Start, res.createExecStart)
			}
			if !res.startExecStart.After(res.createExecStart) {
				t.Errorf("startExecStart (%v) is not after createExecStart (%v)", res.startExecStart, res.createExecStart)
			}
			if !res.startExecEnd.After(res.startExecStart) {
				t.Errorf("startExecEnd (%v) is not after startExecStart (%v)", res.startExecEnd, res.startExecStart)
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

			// Verify SharedRootDir retains the pinned null netns after
			// bootMinimal's per-boot RootDir cleanup and releases it on shared
			// root cleanup.
			if conf.GoferNetworkNamespace == config.GoferNetworkNamespaceNull {
				nsPath := specutils.NullNetNSPath(&conf)
				nsFile, err := specutils.OpenNullNetNS(&conf)
				if err != nil {
					t.Errorf("OpenNullNetNS() after bootMinimal: %v", err)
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
	envBootHelper          = "BOOT_TEST_HELPER"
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

func verifyTimelineRecord(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", path, err)
	}
	var rec bootTimelineRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("Unmarshal(%q): %v", path, err)
	}
	if rec.CreateExecStart.IsZero() || rec.StartExecStart.IsZero() || rec.StartExecEnd.IsZero() {
		t.Fatalf("%s has zero outer timestamps: %+v", path, rec)
	}
	if !rec.StartExecStart.After(rec.CreateExecStart) || !rec.StartExecEnd.After(rec.StartExecStart) {
		t.Errorf("%s outer timestamps out of order: create=%v start=%v end=%v", path, rec.CreateExecStart, rec.StartExecStart, rec.StartExecEnd)
	}
	if err := validateTimeline(rec.Timeline); err != nil {
		t.Errorf("%s invalid timeline: %v", path, err)
	}
}

func requireSingleGlob(t *testing.T, pattern string) string {
	t.Helper()
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("Glob(%q): %v", pattern, err)
	}
	if len(matches) != 1 {
		t.Fatalf("Glob(%q) = %v, want 1 match", pattern, matches)
	}
	return matches[0]
}

func requireDirEntryCount(t *testing.T, dir string, want int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	if len(entries) != want {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("ReadDir(%q) returned %d entries %v, want %d", dir, len(entries), names, want)
	}
}

func gzipBytes(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(payload); err != nil {
		t.Fatalf("gzip.Write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip.Close: %v", err)
	}
	return buf.Bytes()
}

// TestVerifyProfileOutput checks that verifyProfileOutput rejects missing,
// empty, header-only, and corrupt profile files and truncated gzip files,
// while accepting valid trace and gzipped pprof files.
func TestVerifyProfileOutput(t *testing.T) {
	dir := t.TempDir()
	writeRaw := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0644); err != nil {
			t.Fatalf("WriteFile(%q): %v", p, err)
		}
		return p
	}
	validTrace := writeRaw("valid.trace", []byte("go 1.27 trace\x00\x00\x00payload"))
	validGzip := gzipBytes(t, []byte("profile-payload"))
	for _, tc := range []struct {
		name    string
		path    string
		profile string
		wantErr bool
	}{
		{name: "missing", path: filepath.Join(dir, "missing.trace"), profile: bootProfileTrace, wantErr: true},
		{name: "empty_trace", path: writeRaw("empty.trace", nil), profile: bootProfileTrace, wantErr: true},
		{name: "header_only_trace", path: writeRaw("hdr.trace", []byte("go 1.27 trace\x00\x00\x00")), profile: bootProfileTrace, wantErr: true},
		{name: "bad_header_trace", path: writeRaw("bad.trace", []byte("not a valid go trace header")), profile: bootProfileTrace, wantErr: true},
		{name: "corrupt_header_trace", path: writeRaw("corrupt.trace", []byte("go 1.corrupt-header-bytes")), profile: bootProfileTrace, wantErr: true},
		{name: "valid_trace", path: validTrace, profile: bootProfileTrace},
		{name: "empty_pprof", path: writeRaw("empty.pprof", nil), profile: bootProfilePprof, wantErr: true},
		{name: "empty_gzip_pprof", path: writeRaw("empty_gz.pprof", gzipBytes(t, nil)), profile: bootProfilePprof, wantErr: true},
		{name: "truncated_gzip_pprof", path: writeRaw("trunc.pprof", validGzip[:len(validGzip)-4]), profile: bootProfilePprof, wantErr: true},
		{name: "valid_pprof", path: writeRaw("valid.pprof", validGzip), profile: bootProfilePprof},
		{name: "unsupported_mode", path: validTrace, profile: bootProfileNone, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyProfileOutput(tc.path, tc.profile)
			if (err != nil) != tc.wantErr {
				t.Errorf("verifyProfileOutput(%q, %q) = %v, wantErr=%t", tc.path, tc.profile, err, tc.wantErr)
			}
		})
	}
}

// TestWriteBootFlagsSnapshotAndWriteNewFile verifies that writing flags.json
// succeeds on existing empty directories and fails on non-empty ones, and that
// writeNewFile refuses to overwrite existing files or follow symlinks.
func TestWriteBootFlagsSnapshotAndWriteNewFile(t *testing.T) {
	t.Run("accepts_existing_empty_dir", func(t *testing.T) {
		dir := t.TempDir()
		if err := writeBootFlagsSnapshot(dir, "systrap", testutil.TestConfig(t)); err != nil {
			t.Fatalf("writeBootFlagsSnapshot on empty dir: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "flags.json"))
		if err != nil {
			t.Fatalf("ReadFile(flags.json): %v", err)
		}
		if len(data) == 0 || data[len(data)-1] != '\n' {
			t.Errorf("flags.json missing trailing newline: %q", data)
		}
		var snap bootFlagsSnapshot
		if err := json.Unmarshal(data, &snap); err != nil {
			t.Fatalf("Unmarshal(flags.json): %v", err)
		}
		if snap.Variant != "systrap" {
			t.Errorf("flags.json variant = %q, want %q", snap.Variant, "systrap")
		}
	})

	t.Run("rejects_non_empty_dir", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "stale.timeline.json"), []byte("x"), 0644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		err := writeBootFlagsSnapshot(dir, "systrap", nil)
		if err == nil || !strings.Contains(err.Error(), "not empty") {
			t.Fatalf("writeBootFlagsSnapshot on non-empty dir = %v, want \"not empty\" error", err)
		}
	})

	t.Run("rejects_existing_file_and_symlink", func(t *testing.T) {
		dir := t.TempDir()
		existing := filepath.Join(dir, "flags.json")
		if err := writeNewFile(existing, []byte("{}")); err != nil {
			t.Fatalf("initial writeNewFile: %v", err)
		}
		if err := writeNewFile(existing, []byte("{}")); !errors.Is(err, os.ErrExist) {
			t.Errorf("overwrite writeNewFile = %v, want os.ErrExist", err)
		}
		target := filepath.Join(dir, "target.json")
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if err := writeNewFile(link, []byte("{}")); !errors.Is(err, os.ErrExist) {
			t.Errorf("symlink writeNewFile = %v, want os.ErrExist", err)
		}
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("symlink target created unexpectedly: err=%v", err)
		}
	})
}

// TestValidateBootOutputFlags checks which combinations of --boot-output-dir
// and --boot-profile are accepted.
func TestValidateBootOutputFlags(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outDir  string
		profile string
		wantErr bool
	}{
		{name: "empty", outDir: "", profile: ""},
		{name: "timelines_only", outDir: "/tmp/out", profile: ""},
		{name: "trace", outDir: "/tmp/out", profile: "trace"},
		{name: "pprof", outDir: "/tmp/out", profile: "pprof"},
		{name: "trace_without_dir", outDir: "", profile: "trace", wantErr: true},
		{name: "pprof_without_dir", outDir: "", profile: "pprof", wantErr: true},
		{name: "unknown_profile", outDir: "/tmp/out", profile: "heap", wantErr: true},
		{name: "percent_in_dir_plain", outDir: "/tmp/%COMMAND%", profile: "", wantErr: true},
		{name: "percent_in_dir_trace", outDir: "/tmp/%COMMAND%", profile: "trace", wantErr: true},
		{name: "percent_in_dir_pprof", outDir: "/tmp/dir%CID%", profile: "pprof", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBootOutputFlags(tc.outDir, tc.profile)
			if (err != nil) != tc.wantErr {
				t.Errorf("validateBootOutputFlags(%q, %q) = %v, wantErr=%t", tc.outDir, tc.profile, err, tc.wantErr)
			}
		})
	}
}

// TestConfigureBootOutputs checks the output paths and profiling flags that
// configureBootOutputs sets for each --boot-profile mode. In particular, only
// "pprof" may turn on ProfileEnable.
func TestConfigureBootOutputs(t *testing.T) {
	type profileFlags struct {
		enable                         bool
		trace, heap, block, mutex, cpu string
	}
	const prefix = "/out/boot-0007"
	for _, tc := range []struct {
		name      string
		outDir    string
		profile   string
		wantTL    string
		wantPaths []string
		wantFlags profileFlags
	}{
		{name: "no_output_dir", profile: bootProfilePprof},
		{name: "timelines_only", outDir: "/out", profile: bootProfileNone, wantTL: prefix + ".timeline.json"},
		{
			name:      "trace",
			outDir:    "/out",
			profile:   bootProfileTrace,
			wantTL:    prefix + ".timeline.json",
			wantPaths: []string{prefix + ".trace"},
			wantFlags: profileFlags{trace: prefix + ".trace"},
		},
		{
			name:      "pprof",
			outDir:    "/out",
			profile:   bootProfilePprof,
			wantTL:    prefix + ".timeline.json",
			wantPaths: []string{prefix + ".heap.pprof", prefix + ".block.pprof", prefix + ".mutex.pprof"},
			wantFlags: profileFlags{
				enable: true,
				heap:   prefix + ".heap.pprof",
				block:  prefix + ".block.pprof",
				mutex:  prefix + ".mutex.pprof",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var conf config.Config
			tl, paths := configureBootOutputs(&conf, tc.outDir, 7, tc.profile)
			if tl != tc.wantTL || !slices.Equal(paths, tc.wantPaths) {
				t.Errorf("configureBootOutputs returned (%q, %q), want (%q, %q)", tl, paths, tc.wantTL, tc.wantPaths)
			}
			got := profileFlags{
				enable: conf.ProfileEnable,
				trace:  conf.TraceFile,
				heap:   conf.ProfileHeap,
				block:  conf.ProfileBlock,
				mutex:  conf.ProfileMutex,
				cpu:    conf.ProfileCPU,
			}
			if got != tc.wantFlags {
				t.Errorf("configureBootOutputs set profiling flags %+v, want %+v", got, tc.wantFlags)
			}
		})
	}
}

// TestSnapshotBootFlags checks that excludedSnapshotFlags matches real Config
// tags, excluded and retired flags are omitted from snapshots, override flags
// and defaults are captured, and flag values containing '=' parse intact.
func TestSnapshotBootFlags(t *testing.T) {
	// Guard against typos or renamed Config flags in excludedSnapshotFlags.
	configTags := make(map[string]bool)
	st := reflect.TypeFor[config.Config]()
	for i := range st.NumField() {
		if name, ok := st.Field(i).Tag.Lookup("flag"); ok {
			configTags[name] = true
		}
	}
	wantExcluded := []string{
		"root",
		"shared-root",
		"boot-times-log",
		"debug-log",
		"trace",
		"profile-heap",
		"profile-block",
		"profile-mutex",
	}
	for name := range excludedSnapshotFlags {
		if !configTags[name] {
			t.Errorf("excludedSnapshotFlags contains %q, which is not a flag tag on config.Config", name)
		}
	}
	for _, name := range wantExcluded {
		if !configTags[name] {
			t.Errorf("wantExcluded contains %q, which is not a flag tag on config.Config", name)
		}
	}

	var configs []testutil.PlatformConfig
	res := testing.Benchmark(func(b *testing.B) {
		if configs == nil {
			configs = testutil.PlatformConfigs(b, "systrap", func() *config.Config {
				return testutil.ConfigForBenchmark(b)
			})
		}
	})
	if res.N == 0 || len(configs) != 2 {
		t.Fatalf("PlatformConfigs returned %d configs (N=%d), want 2", len(configs), res.N)
	}
	wantOverlay := map[string]string{
		"systrap":         "none",
		"systrap_overlay": "root:self",
	}
	for _, bc := range configs {
		t.Run(bc.Name, func(t *testing.T) {
			conf := *bc.Conf
			conf.RootDir = "/tmp/ephemeral-root"
			conf.SharedRootDir = "/tmp/ephemeral-shared"
			conf.BootTimesLog = "/tmp/ephemeral-boot.json"
			conf.DebugLog = "/tmp/ephemeral-debug.log"
			conf.TraceFile = "/tmp/ephemeral.trace"
			conf.ProfileHeap = "/tmp/ephemeral.heap.pprof"
			conf.ProfileBlock = "/tmp/ephemeral.block.pprof"
			conf.ProfileMutex = "/tmp/ephemeral.mutex.pprof"

			snap, err := snapshotBootFlags(bc.Name, &conf)
			if err != nil {
				t.Fatalf("snapshotBootFlags: %v", err)
			}
			checkExcluded := func(name string) {
				t.Helper()
				if v, ok := snap.OverrideFlags[name]; ok {
					t.Errorf("OverrideFlags kept excluded %q=%q", name, v)
				}
				if v, ok := snap.RunscFlags[name]; ok {
					t.Errorf("RunscFlags kept excluded %q=%q", name, v)
				}
			}
			for _, excluded := range wantExcluded {
				checkExcluded(excluded)
			}
			for excluded := range excludedSnapshotFlags {
				if !slices.Contains(wantExcluded, excluded) {
					checkExcluded(excluded)
				}
			}
			// Check representative overrides: default-matching explicit flags
			// ("debug", "strace"), non-default explicit flags ("network"), and
			// PlatformConfigs-pinned flags ("platform", "overlay2").
			wantOverrides := map[string]string{
				"debug":    "false",
				"network":  "none",
				"overlay2": wantOverlay[bc.Name],
				"platform": "systrap",
				"strace":   "false",
			}
			for name, want := range wantOverrides {
				if got := snap.OverrideFlags[name]; got != want {
					t.Errorf("OverrideFlags[%q] = %q, want %q", name, got, want)
				}
				if got := snap.RunscFlags[name]; got != want {
					t.Errorf("RunscFlags[%q] = %q, want %q", name, got, want)
				}
			}
			for _, retired := range []string{"vfs2", "lisafs", "sidecar-usage-policy"} {
				if v, ok := snap.OverrideFlags[retired]; ok {
					t.Errorf("OverrideFlags kept retired flag %q=%q", retired, v)
				}
				if v, ok := snap.RunscFlags[retired]; ok {
					t.Errorf("RunscFlags kept retired flag %q=%q", retired, v)
				}
			}
			if v, ok := snap.OverrideFlags["gofer-network-namespace"]; ok {
				t.Errorf("OverrideFlags unexpectedly included default flag gofer-network-namespace=%q", v)
			}
			if got := snap.RunscFlags["gofer-network-namespace"]; got != "null" {
				t.Errorf("RunscFlags[gofer-network-namespace] = %q, want %q", got, "null")
			}

			// Verify flag values containing '=' survive ToFlags splitting.
			conf.PlatformDevicePath = "kvm=/dev/kvm2"
			snapEq, err := snapshotBootFlags(bc.Name, &conf)
			if err != nil {
				t.Fatalf("snapshotBootFlags(PlatformDevicePath): %v", err)
			}
			if got := snapEq.OverrideFlags["platform_device_path"]; got != "kvm=/dev/kvm2" {
				t.Errorf("OverrideFlags[platform_device_path] = %q, want %q", got, "kvm=/dev/kvm2")
			}
			if got := snapEq.RunscFlags["platform_device_path"]; got != "kvm=/dev/kvm2" {
				t.Errorf("RunscFlags[platform_device_path] = %q, want %q", got, "kvm=/dev/kvm2")
			}
		})
	}
}

// BenchmarkSandboxBootHelper runs benchmarkSandboxBoot only when started as a
// test subprocess with envBootHelper set. It downgrades host-settings to
// advisory-only check mode so unprivileged presubmit runs do not fail on or
// mutate host sysctls.
func BenchmarkSandboxBootHelper(b *testing.B) {
	if os.Getenv(envBootHelper) != "1" {
		b.Skip("helper benchmark that only runs as a test subprocess")
	}
	benchmarkSandboxBoot(b, func(b *testing.B) *config.Config {
		conf := testutil.ConfigForBenchmark(b)
		conf.HostSettings = config.HostSettingsCheck
		return conf
	})
}

// startMockPerfFIFOs creates perf control/ack FIFOs and serves "ack\n\x00"
// replies in the background. Calling the returned stop function (also
// registered with t.Cleanup) shuts down the mock, reports any FIFO I/O errors
// on t, and returns the control commands received.
func startMockPerfFIFOs(t *testing.T) (ctlPath, ackPath string, stop func() []string) {
	t.Helper()
	fifoDir := t.TempDir()
	ctlPath = filepath.Join(fifoDir, "perf.ctl")
	ackPath = filepath.Join(fifoDir, "perf.ack")
	for _, p := range []string{ctlPath, ackPath} {
		if err := unix.Mkfifo(p, 0600); err != nil {
			t.Fatalf("Mkfifo(%q): %v", p, err)
		}
	}
	ctl, err := os.OpenFile(ctlPath, os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("OpenFile(%q): %v", ctlPath, err)
	}
	ack, err := os.OpenFile(ackPath, os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		_ = ctl.Close()
		t.Fatalf("OpenFile(%q): %v", ackPath, err)
	}

	var cmds []string
	var readErr, ackErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := bufio.NewReader(ctl)
		for {
			line, rerr := r.ReadString('\n')
			if rerr != nil {
				if !errors.Is(rerr, os.ErrClosed) {
					readErr = rerr
				}
				return
			}
			cmds = append(cmds, line)
			if _, werr := ack.WriteString("ack\n\x00"); werr != nil {
				ackErr = werr
				return
			}
		}
	}()
	var stopped bool
	stop = func() []string {
		t.Helper()
		if !stopped {
			stopped = true
			_ = ctl.Close()
			<-done
			_ = ack.Close()
			if readErr != nil {
				t.Errorf("reading perf ctl: %v", readErr)
			}
			if ackErr != nil {
				t.Errorf("writing perf ack: %v", ackErr)
			}
		}
		return cmds
	}
	t.Cleanup(func() { _ = stop() })
	return ctlPath, ackPath, stop
}

// runBootHelperBenchmark runs BenchmarkSandboxBootHelper for bc in a
// subprocess with -test.benchtime=1x plus the given environment variables and
// flags, and returns its combined output.
func runBootHelperBenchmark(t *testing.T, bc testutil.PlatformConfig, env []string, flags ...string) ([]byte, error) {
	args := append([]string{
		"-test.run=^$",
		"-test.bench=^BenchmarkSandboxBootHelper$/^" + regexp.QuoteMeta(bc.Name) + "$",
		"-test.benchtime=1x",
		"--runsc=" + specutils.ExePath,
		"--test_platforms=" + bc.Conf.Platform,
	}, flags...)
	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = append(append(os.Environ(), envBootHelper+"=1"), env...)
	return cmd.CombinedOutput()
}

// TestBenchmarkSandboxBootPerfAndOutput runs benchmarkSandboxBoot across two
// -test.count repetitions with mock perf control FIFOs and --boot-output-dir to
// verify that the warm-up boot is excluded from both perf recording and saved
// artifacts, flags.json is persisted, and measured boots increment indices.
func TestBenchmarkSandboxBootPerfAndOutput(t *testing.T) {
	bc := bootConfigs(t, func() *config.Config { return testutil.TestConfig(t) })[0]
	ctlPath, ackPath, stopMock := startMockPerfFIFOs(t)

	outDir := t.TempDir()
	perfEnv := []string{"PERF_CTL_FIFO=" + ctlPath, "PERF_ACK_FIFO=" + ackPath}
	out, err := runBootHelperBenchmark(t, bc, perfEnv, "-test.count=2", "--boot-output-dir="+outDir)
	cmds := stopMock()
	if err != nil {
		t.Fatalf("BenchmarkSandboxBootHelper failed: %v\n%s", err, out)
	}
	wantCmds := []string{"enable\n", "disable\n", "enable\n", "disable\n"}
	if !slices.Equal(cmds, wantCmds) {
		t.Errorf("perf FIFO commands = %q, want %q", cmds, wantCmds)
	}

	variantDir := filepath.Join(outDir, bc.Name)
	flagsData, err := os.ReadFile(filepath.Join(variantDir, "flags.json"))
	if err != nil {
		t.Fatalf("ReadFile(flags.json): %v", err)
	}
	var snap bootFlagsSnapshot
	if err := json.Unmarshal(flagsData, &snap); err != nil {
		t.Fatalf("Unmarshal(flags.json): %v", err)
	}
	if snap.Variant != bc.Name {
		t.Errorf("flags.json variant = %q, want %q", snap.Variant, bc.Name)
	}
	if _, ok := snap.OverrideFlags["shared-root"]; ok {
		t.Errorf("flags.json leaked ephemeral shared-root override")
	}
	if _, ok := snap.OverrideFlags["overlay2"]; !ok {
		t.Errorf("flags.json missing overlay2 override")
	}
	if got := snap.OverrideFlags["host-settings"]; got != config.HostSettingsCheck.String() {
		t.Errorf("flags.json host-settings = %q, want %q", got, config.HostSettingsCheck.String())
	}
	verifyTimelineRecord(t, filepath.Join(variantDir, "boot-0000.timeline.json"))
	verifyTimelineRecord(t, filepath.Join(variantDir, "boot-0001.timeline.json"))
	requireDirEntryCount(t, variantDir, 3)
}

// TestBenchmarkSandboxBootProfile runs benchmarkSandboxBoot in a subprocess
// with each non-empty --boot-profile mode and checks that one measured boot
// writes a timeline, an accurate flags.json, and valid Sentry and gofer profile
// files, while the warm-up boot writes nothing. It also checks that invalid
// flag combinations are rejected before any boot runs.
func TestBenchmarkSandboxBootProfile(t *testing.T) {
	bc := bootConfigs(t, func() *config.Config { return testutil.TestConfig(t) })[0]

	t.Run("profile_without_output_dir", func(t *testing.T) {
		out, err := runBootHelperBenchmark(t, bc, nil, "--boot-profile=trace")
		if err == nil {
			t.Fatalf("BenchmarkSandboxBootHelper succeeded with --boot-profile but no --boot-output-dir:\n%s", out)
		}
		const want = "requires --boot-output-dir"
		if !strings.Contains(string(out), want) {
			t.Errorf("BenchmarkSandboxBootHelper output does not contain %q:\n%s", want, out)
		}
	})

	t.Run("output_dir_with_percent_token", func(t *testing.T) {
		base := t.TempDir()
		outDir := filepath.Join(base, "%COMMAND%")
		// Create a pre-existing file at the expanded Sentry trace location to
		// verify the benchmark rejects '%' before invoking runsc.
		expandedDir := filepath.Join(base, "boot", bc.Name)
		if err := os.MkdirAll(expandedDir, 0755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		sentinel := filepath.Join(expandedDir, "boot-0000.trace")
		if err := os.WriteFile(sentinel, []byte("keep"), 0644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		out, err := runBootHelperBenchmark(t, bc, nil, "--boot-output-dir="+outDir, "--boot-profile=trace")
		if err == nil {
			t.Fatalf("BenchmarkSandboxBootHelper succeeded with %% in --boot-output-dir:\n%s", out)
		}
		const want = "must not contain '%'"
		if !strings.Contains(string(out), want) {
			t.Errorf("BenchmarkSandboxBootHelper output does not contain %q:\n%s", want, out)
		}
		got, err := os.ReadFile(sentinel)
		if err != nil || string(got) != "keep" {
			t.Errorf("sentinel file altered: data=%q err=%v", got, err)
		}
	})

	for _, tc := range []struct {
		profile         string
		wantProfileFlag string
		wantOverride    bool
		suffixes        []string
	}{
		{
			profile:         bootProfileTrace,
			wantProfileFlag: "false",
			wantOverride:    false,
			suffixes:        []string{"trace"},
		},
		{
			profile:         bootProfilePprof,
			wantProfileFlag: "true",
			wantOverride:    true,
			suffixes:        []string{"heap.pprof", "block.pprof", "mutex.pprof"},
		},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			outDir := t.TempDir()
			out, err := runBootHelperBenchmark(t, bc, nil, "--boot-output-dir="+outDir, "--boot-profile="+tc.profile)
			if err != nil {
				t.Fatalf("BenchmarkSandboxBootHelper with --boot-profile=%s failed: %v\n%s", tc.profile, err, out)
			}
			variantDir := filepath.Join(outDir, bc.Name)
			flagsData, err := os.ReadFile(filepath.Join(variantDir, "flags.json"))
			if err != nil {
				t.Fatalf("ReadFile(flags.json): %v", err)
			}
			var snap bootFlagsSnapshot
			if err := json.Unmarshal(flagsData, &snap); err != nil {
				t.Fatalf("Unmarshal(flags.json): %v", err)
			}
			if got := snap.RunscFlags["profile"]; got != tc.wantProfileFlag {
				t.Errorf("flags.json runsc_flags[profile] = %q, want %q", got, tc.wantProfileFlag)
			}
			gotOverride, hasOverride := snap.OverrideFlags["profile"]
			if hasOverride != tc.wantOverride || (tc.wantOverride && gotOverride != tc.wantProfileFlag) {
				t.Errorf("flags.json override_flags[profile] = (%q, %t), want (%q, %t)", gotOverride, hasOverride, tc.wantProfileFlag, tc.wantOverride)
			}
			for _, excluded := range []string{"trace", "profile-heap", "profile-block", "profile-mutex"} {
				if v, ok := snap.OverrideFlags[excluded]; ok {
					t.Errorf("flags.json override_flags leaked excluded %q=%q", excluded, v)
				}
				if v, ok := snap.RunscFlags[excluded]; ok {
					t.Errorf("flags.json runsc_flags leaked excluded %q=%q", excluded, v)
				}
			}
			verifyTimelineRecord(t, filepath.Join(variantDir, "boot-0000.timeline.json"))
			for _, suffix := range tc.suffixes {
				p := filepath.Join(variantDir, "boot-0000."+suffix)
				if err := verifyProfileOutput(p, tc.profile); err != nil {
					t.Error(err)
				}
				if err := verifyProfileOutput(requireSingleGlob(t, p+".gofer.*"), tc.profile); err != nil {
					t.Error(err)
				}
			}
			// Expect flags.json, one timeline, and one Sentry and one gofer
			// file per profile; the warm-up boot must not write any files.
			requireDirEntryCount(t, variantDir, 2+2*len(tc.suffixes))
		})
	}
}
