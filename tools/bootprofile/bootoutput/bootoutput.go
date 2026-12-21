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

// Package bootoutput defines the files that BenchmarkSandboxBoot writes to
// --boot-output-dir and the boot phases measured from them.
package bootoutput

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"gvisor.dev/gvisor/pkg/timing"
)

// Names of the files in a variant's output directory.
const (
	// FlagsFile is the name of the file that holds a variant's Flags.
	FlagsFile = "flags.json"

	// TimelineSuffix ends the name of each boot's Timeline file.
	TimelineSuffix = ".timeline.json"

	// TraceSuffix, HeapSuffix, BlockSuffix, and MutexSuffix end the names of
	// each boot's Sentry profiles. See GoferProfile for the gofer's profiles.
	TraceSuffix = ".trace"
	HeapSuffix  = ".heap.pprof"
	BlockSuffix = ".block.pprof"
	MutexSuffix = ".mutex.pprof"

	bootPrefix = "boot-"
)

// BootName returns the start of the names of boot i's files, such as
// "boot-0007". Each file name adds a suffix to it.
func BootName(i int) string {
	return fmt.Sprintf("%s%04d", bootPrefix, i)
}

// LINT.IfChange

// GoferProfile returns the path of the profile that the gofer of container
// cid writes when the Sentry writes its profile to sentryPath.
func GoferProfile(sentryPath, cid string) string {
	return sentryPath + ".gofer." + cid
}

// LINT.ThenChange(../../../runsc/profile/profile.go)

// Flags is the content of FlagsFile.
type Flags struct {
	// Variant is the sandbox configuration label, such as "systrap_overlay".
	Variant string `json:"variant"`
	// OverrideFlags holds the runsc flags that the benchmark sets on purpose.
	OverrideFlags map[string]string `json:"override_flags"`
	// RunscFlags holds every runsc flag in effect, including defaults, except
	// per-run file paths.
	RunscFlags map[string]string `json:"runsc_flags"`
}

// Timeline is the content of a boot's Timeline file: host times around
// `runsc create` and `runsc start`, and the Sentry's startup timeline.
type Timeline struct {
	// CreateExecStart is when `runsc create` was started.
	CreateExecStart time.Time `json:"create_exec_start"`
	// StartExecStart is when `runsc start` was started.
	StartExecStart time.Time `json:"start_exec_start"`
	// StartExecEnd is when `runsc start` exited.
	StartExecEnd time.Time `json:"start_exec_end"`
	// Sentry is the startup timeline that `runsc boot` wrote to
	// --boot-times-log.
	Sentry *timing.ExportedTimeline `json:"timeline"`
}

// Validate checks that t has all host times and a complete Sentry timeline
// with no part marked invalid.
func (t *Timeline) Validate() error {
	if t.CreateExecStart.IsZero() || t.StartExecStart.IsZero() || t.StartExecEnd.IsZero() {
		return fmt.Errorf("missing host times: create_exec_start=%v start_exec_start=%v start_exec_end=%v", t.CreateExecStart, t.StartExecStart, t.StartExecEnd)
	}
	if t.Sentry == nil {
		return errors.New("missing Sentry startup timeline")
	}
	if t.Sentry.Start.IsZero() || t.Sentry.End.IsZero() {
		return fmt.Errorf("incomplete Sentry startup timeline %q: start=%v end=%v", t.Sentry.Name, t.Sentry.Start, t.Sentry.End)
	}
	if reason := invalidReason(t.Sentry); reason != "" {
		return fmt.Errorf("invalid Sentry startup timeline %q: %q", t.Sentry.Name, reason)
	}
	return nil
}

// invalidReason returns the first InvalidReason in tl or its descendants, or
// "" if there is none.
func invalidReason(tl *timing.ExportedTimeline) string {
	if tl.InvalidReason != "" {
		return tl.InvalidReason
	}
	for i := range tl.Children {
		if reason := invalidReason(&tl.Children[i]); reason != "" {
			return reason
		}
	}
	return ""
}

// LINT.IfChange

// Midpoints that the Sentry records in its startup timeline.
const (
	MidpointGoCodeRunning       = "Go code running"
	MidpointCreatingLoader      = "creating loader"
	MidpointLoaderCreated       = "loader created"
	MidpointStartSignalReceived = "start signal received"
	MidpointKernelStarted       = "kernel started"
)

// Phase is a named part of a sandbox boot.
type Phase struct {
	Name string
	// Duration returns how long the phase took in one boot.
	Duration func(*Timeline) (time.Duration, error)
}

// Boot is the whole boot, from the start of `runsc create` to the end of
// `runsc start`.
var Boot = Phase{Name: "Boot", Duration: func(t *Timeline) (time.Duration, error) {
	if t.CreateExecStart.IsZero() || t.StartExecEnd.IsZero() {
		return 0, fmt.Errorf("missing host times: create_exec_start=%v start_exec_end=%v", t.CreateExecStart, t.StartExecEnd)
	}
	return t.StartExecEnd.Sub(t.CreateExecStart), nil
}}

// Parts lists the parts of Boot, in order:
//
//   - RunscCreate: host-side `runsc create` setup before the Sentry is spawned.
//   - SentrySpawn: namespace creation, the prewarmer, ELF loading, and Go
//     startup.
//   - SentrySetup: Sentry setup before boot.New.
//   - New: loader creation (boot.New).
//   - WaitForStart: metrics setup, control server startup, and waiting for
//     `runsc start`.
//   - Run: loader startup (Loader.Run).
//
// Because sandbox.New returns before "control server started", the end of
// `runsc create` and the start of `runsc start` overlap with Sentry startup.
var Parts = []Phase{
	// The Sentry startup timeline starts when the Sentry is spawned.
	{Name: "RunscCreate", Duration: func(t *Timeline) (time.Duration, error) {
		if t.Sentry == nil || t.Sentry.Start.IsZero() {
			return 0, errors.New("missing Sentry startup timeline start")
		}
		if t.CreateExecStart.IsZero() {
			return 0, errors.New("missing create_exec_start")
		}
		return t.Sentry.Start.Sub(t.CreateExecStart), nil
	}},
	{Name: "SentrySpawn", Duration: func(t *Timeline) (time.Duration, error) {
		if t.Sentry == nil || t.Sentry.Start.IsZero() {
			return 0, errors.New("missing Sentry startup timeline start")
		}
		end, err := t.Sentry.Reached(MidpointGoCodeRunning)
		if err != nil {
			return 0, err
		}
		return end.Sub(t.Sentry.Start), nil
	}},
	{Name: "SentrySetup", Duration: between(MidpointGoCodeRunning, MidpointCreatingLoader)},
	{Name: "New", Duration: between(MidpointCreatingLoader, MidpointLoaderCreated)},
	{Name: "WaitForStart", Duration: between(MidpointLoaderCreated, MidpointStartSignalReceived)},
	{Name: "Run", Duration: between(MidpointStartSignalReceived, MidpointKernelStarted)},
}

// Phases returns Boot followed by Parts.
func Phases() []Phase {
	return append([]Phase{Boot}, Parts...)
}

// between returns a Duration function that measures the time from midpoint
// start to midpoint end.
func between(start, end string) func(*Timeline) (time.Duration, error) {
	return func(t *Timeline) (time.Duration, error) {
		if t.Sentry == nil {
			return 0, errors.New("missing Sentry startup timeline")
		}
		s, err := t.Sentry.Reached(start)
		if err != nil {
			return 0, err
		}
		e, err := t.Sentry.Reached(end)
		if err != nil {
			return 0, err
		}
		return e.Sub(s), nil
	}
}

// LINT.ThenChange(../../../runsc/starttime/starttime.go, ../../../runsc/cmd/sentry/sentrycmd/boot.go, ../../../runsc/boot/loader.go)

// Stats holds the durations of one phase over several boots.
type Stats struct {
	// P50 and P90 are the median and 90th percentile durations.
	P50, P90 time.Duration
	// Avg is the mean duration.
	Avg time.Duration
}

// Stats returns p's duration statistics over timelines. A percentile is the
// duration at index (n-1)*percent/100 of the n sorted durations. It fails if
// timelines is empty or if any duration is missing or not positive (for
// example, after a backward wall-clock step).
func (p Phase) Stats(timelines []*Timeline) (Stats, error) {
	if len(timelines) == 0 {
		return Stats{}, fmt.Errorf("phase %s: no boots", p.Name)
	}
	durations := make([]time.Duration, 0, len(timelines))
	var total time.Duration
	for i, t := range timelines {
		d, err := p.Duration(t)
		if err != nil {
			return Stats{}, fmt.Errorf("phase %s sample %d: %w", p.Name, i, err)
		}
		if d <= 0 {
			return Stats{}, fmt.Errorf("phase %s sample %d had non-positive duration %v (possible clock step)", p.Name, i, d)
		}
		durations = append(durations, d)
		total += d
	}
	slices.Sort(durations)
	percentile := func(percent int) time.Duration {
		return durations[(len(durations)-1)*percent/100]
	}
	return Stats{
		P50: percentile(50),
		P90: percentile(90),
		Avg: total / time.Duration(len(durations)),
	}, nil
}
