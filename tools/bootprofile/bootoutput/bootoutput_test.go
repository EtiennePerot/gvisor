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

package bootoutput

import (
	"slices"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/timing"
)

var testStart = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

// at returns the time ms milliseconds after testStart.
func at(ms int) time.Time {
	return testStart.Add(time.Duration(ms) * time.Millisecond)
}

// testTimeline returns a valid 40 ms boot.
func testTimeline() *Timeline {
	return &Timeline{
		CreateExecStart: testStart,
		StartExecStart:  at(20),
		StartExecEnd:    at(40),
		Sentry: &timing.ExportedTimeline{
			Name:  "runsc boot",
			Start: at(2),
			End:   at(39),
			MidPoints: []timing.ExportedMidPoint{
				{Name: MidpointGoCodeRunning, When: at(7)},
				{Name: MidpointCreatingLoader, When: at(10)},
				{Name: MidpointLoaderCreated, When: at(25)},
				{Name: MidpointStartSignalReceived, When: at(29)},
				{Name: MidpointKernelStarted, When: at(39)},
			},
		},
	}
}

// dropMidpoint removes the midpoint called name from tl's Sentry timeline.
func dropMidpoint(tl *Timeline, name string) {
	tl.Sentry.MidPoints = slices.DeleteFunc(tl.Sentry.MidPoints, func(mp timing.ExportedMidPoint) bool {
		return mp.Name == name
	})
}

// phase returns the phase in Phases called name.
func phase(t *testing.T, name string) Phase {
	t.Helper()
	for _, p := range Phases() {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no phase called %q", name)
	return Phase{}
}

func TestBootName(t *testing.T) {
	got := BootName(7)

	if want := "boot-0007"; got != want {
		t.Errorf("BootName(7) = %q, want %q", got, want)
	}
}

func TestGoferProfile(t *testing.T) {
	got := GoferProfile("boot-0007"+HeapSuffix, "abc")

	if want := "boot-0007.heap.pprof.gofer.abc"; got != want {
		t.Errorf("GoferProfile = %q, want %q", got, want)
	}
}

func TestPhases(t *testing.T) {
	type phaseDuration struct {
		name string
		d    time.Duration
	}
	tl := testTimeline()

	var got []phaseDuration
	for _, p := range Phases() {
		d, err := p.Duration(tl)
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		got = append(got, phaseDuration{p.Name, d})
	}

	want := []phaseDuration{
		{"Boot", 40 * time.Millisecond},
		{"RunscCreate", 2 * time.Millisecond},
		{"SentrySpawn", 5 * time.Millisecond},
		{"SentrySetup", 3 * time.Millisecond},
		{"New", 15 * time.Millisecond},
		{"WaitForStart", 4 * time.Millisecond},
		{"Run", 10 * time.Millisecond},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Phases durations = %v, want %v", got, want)
	}
}

func TestPhaseErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		phase   string
		change  func(*Timeline)
		wantErr string // A substring of the expected error message.
	}{
		{name: "boot_without_start_exec_end", phase: "Boot", change: func(tl *Timeline) { tl.StartExecEnd = time.Time{} }, wantErr: "missing host times"},
		{name: "boot_without_create_exec_start", phase: "Boot", change: func(tl *Timeline) { tl.CreateExecStart = time.Time{} }, wantErr: "missing host times"},
		{name: "runsc_create_without_sentry", phase: "RunscCreate", change: func(tl *Timeline) { tl.Sentry = nil }, wantErr: "missing Sentry startup timeline start"},
		{name: "runsc_create_without_sentry_start", phase: "RunscCreate", change: func(tl *Timeline) { tl.Sentry.Start = time.Time{} }, wantErr: "missing Sentry startup timeline start"},
		{name: "runsc_create_without_create_exec_start", phase: "RunscCreate", change: func(tl *Timeline) { tl.CreateExecStart = time.Time{} }, wantErr: "missing create_exec_start"},
		{name: "sentry_spawn_without_sentry_start", phase: "SentrySpawn", change: func(tl *Timeline) { tl.Sentry.Start = time.Time{} }, wantErr: "missing Sentry startup timeline start"},
		{name: "sentry_spawn_without_end_midpoint", phase: "SentrySpawn", change: func(tl *Timeline) { dropMidpoint(tl, MidpointGoCodeRunning) }, wantErr: `did not reach midpoint "Go code running"`},
		{name: "sentry_setup_without_sentry", phase: "SentrySetup", change: func(tl *Timeline) { tl.Sentry = nil }, wantErr: "missing Sentry startup timeline"},
		{name: "sentry_setup_without_start_midpoint", phase: "SentrySetup", change: func(tl *Timeline) { dropMidpoint(tl, MidpointGoCodeRunning) }, wantErr: `did not reach midpoint "Go code running"`},
		{name: "new_without_end_midpoint", phase: "New", change: func(tl *Timeline) { dropMidpoint(tl, MidpointLoaderCreated) }, wantErr: `did not reach midpoint "loader created"`},
		{name: "wait_for_start_without_end_midpoint", phase: "WaitForStart", change: func(tl *Timeline) { dropMidpoint(tl, MidpointStartSignalReceived) }, wantErr: `did not reach midpoint "start signal received"`},
		{name: "run_without_end_midpoint", phase: "Run", change: func(tl *Timeline) { dropMidpoint(tl, MidpointKernelStarted) }, wantErr: `did not reach midpoint "kernel started"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := phase(t, tc.phase)
			tl := testTimeline()
			tc.change(tl)

			_, err := p.Duration(tl)

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s.Duration = %v, want an error containing %q", tc.phase, err, tc.wantErr)
			}
		})
	}
}

func TestPhasesRejectEmptyTimeline(t *testing.T) {
	for _, p := range Phases() {
		t.Run(p.Name, func(t *testing.T) {
			_, err := p.Duration(&Timeline{})

			if err == nil || !strings.Contains(err.Error(), "missing") {
				t.Errorf("%s.Duration(empty) = %v, want a missing-time error", p.Name, err)
			}
		})
	}
}

func TestStats(t *testing.T) {
	// Boots of 47, 41, 39, and 40 ms, in that order, so a percentile taken
	// before sorting or at index n*percent/100 gives a different answer.
	var timelines []*Timeline
	for _, ms := range []int{47, 41, 39, 40} {
		tl := testTimeline()
		tl.StartExecEnd = at(ms)
		timelines = append(timelines, tl)
	}

	got, err := Boot.Stats(timelines)

	if err != nil {
		t.Fatalf("Boot.Stats: %v", err)
	}
	want := Stats{
		P50: 40 * time.Millisecond,
		P90: 41 * time.Millisecond,
		Avg: 41750 * time.Microsecond,
	}
	if got != want {
		t.Errorf("Boot.Stats = %+v, want %+v", got, want)
	}
}

func TestStatsErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		phase     string
		timelines func() []*Timeline
		wantErr   string // A substring of the expected error message.
	}{
		{
			name:      "no_boots",
			phase:     "Boot",
			timelines: func() []*Timeline { return nil },
			wantErr:   "phase Boot: no boots",
		},
		{
			name:  "missing_midpoint",
			phase: "New",
			timelines: func() []*Timeline {
				tl := testTimeline()
				dropMidpoint(tl, MidpointLoaderCreated)
				return []*Timeline{testTimeline(), tl}
			},
			wantErr: `phase New sample 1: timeline "runsc boot" did not reach midpoint "loader created"`,
		},
		{
			name:  "zero_duration",
			phase: "Boot",
			timelines: func() []*Timeline {
				tl := testTimeline()
				tl.StartExecEnd = tl.CreateExecStart
				return []*Timeline{tl}
			},
			wantErr: "phase Boot sample 0 had non-positive duration 0s",
		},
		{
			name:  "negative_duration",
			phase: "RunscCreate",
			timelines: func() []*Timeline {
				tl := testTimeline()
				tl.CreateExecStart = at(5)
				return []*Timeline{tl}
			},
			wantErr: "phase RunscCreate sample 0 had non-positive duration -3ms",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := phase(t, tc.phase).Stats(tc.timelines())

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s.Stats = %v, want an error containing %q", tc.phase, err, tc.wantErr)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*Timeline)
		wantErr string // A substring of the expected error message, or "" for no error.
	}{
		{name: "valid", change: func(*Timeline) {}},
		{name: "no_create_exec_start", change: func(tl *Timeline) { tl.CreateExecStart = time.Time{} }, wantErr: "missing host times"},
		{name: "no_start_exec_start", change: func(tl *Timeline) { tl.StartExecStart = time.Time{} }, wantErr: "missing host times"},
		{name: "no_start_exec_end", change: func(tl *Timeline) { tl.StartExecEnd = time.Time{} }, wantErr: "missing host times"},
		{name: "no_sentry", change: func(tl *Timeline) { tl.Sentry = nil }, wantErr: "missing Sentry startup timeline"},
		{name: "no_sentry_start", change: func(tl *Timeline) { tl.Sentry.Start = time.Time{} }, wantErr: "incomplete Sentry startup timeline"},
		{name: "no_sentry_end", change: func(tl *Timeline) { tl.Sentry.End = time.Time{} }, wantErr: "incomplete Sentry startup timeline"},
		{name: "invalid_reason", change: func(tl *Timeline) { tl.Sentry.InvalidReason = "aborted" }, wantErr: `invalid Sentry startup timeline "runsc boot": "aborted"`},
		{
			name: "child_invalid_reason",
			change: func(tl *Timeline) {
				tl.Sentry.Children = []timing.ExportedTimeline{{Name: "root container", InvalidReason: "aborted"}}
			},
			wantErr: `invalid Sentry startup timeline "runsc boot": "aborted"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tl := testTimeline()
			tc.change(tl)

			err := tl.Validate()

			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("Validate = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Validate = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}
