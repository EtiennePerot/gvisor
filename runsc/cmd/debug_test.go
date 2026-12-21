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

package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
)

// TestTableCell checks that `tableCell` cuts long cells and replaces the
// characters that can add rows or cells to a table or control a terminal.
func TestTableCell(t *testing.T) {
	for _, tc := range []struct{ s, want string }{
		{"sleep", "sleep"},
		{"pts/0", "pts/0"},
		{"\u00e9t\u00e9 x", "\u00e9t\u00e9 x"},
		{"a\nb\tc\rd", "a?b?c?d"},
		{"\x1b[1A\x1b[2K", "?[1A?[2K"},
		{"a\x7fb\u009bc\u202ed", "a?b?c?d"},
		{"a\xffb", "a\ufffdb"},
		{strings.Repeat("a", maxCellLen+1), strings.Repeat("a", maxCellLen)},
		{strings.Repeat("\x1b", maxCellLen+1), strings.Repeat("?", maxCellLen)},
		{strings.Repeat("a", maxCellLen-1) + "\u00e9", strings.Repeat("a", maxCellLen-1) + "\ufffd"},
	} {
		if got := tableCell(tc.s); got != tc.want {
			t.Errorf("tableCell(%q) = %q, want %q", tc.s, got, tc.want)
		}
	}
}

// TestProcessTable checks that the table has no nil entry and no character
// that is not printable from the strings of the process list.
func TestProcessTable(t *testing.T) {
	got := processTable([]*controlapi.Process{
		nil,
		{UID: 1, PID: 2, PPID: 3, C: 4, TTY: "t\ty", STime: "s\nt", Time: "t\x1bm", Cmd: "c\rd"},
		nil,
	})
	want := controlapi.ProcessListToTable([]*controlapi.Process{
		{UID: 1, PID: 2, PPID: 3, C: 4, TTY: "t?y", STime: "s?t", Time: "t?m", Cmd: "c?d"},
	})
	if got != want {
		t.Errorf("processTable: got:\n%s\nwant:\n%s", got, want)
	}
}

// TestDebugPS checks that `runsc debug --ps` lists the processes inside the
// container in each format.
func TestDebugPS(t *testing.T) {
	conf, c := startSleepContainer(t)
	debugPS := func(args ...string) (string, error) {
		args = append(append(conf.ToFlags(), "debug", "--ps"), args...)
		stdout, stderr, err := runRunscSplit(append(args, c.ID)...)
		if err != nil {
			err = fmt.Errorf("%w\nstderr: %s", err, stderr)
		}
		return stdout, err
	}

	// The default format is the table. Only the header is compared, because
	// the CPU usage columns change over time.
	stdout, err := debugPS()
	if err != nil {
		t.Fatalf("runsc debug --ps failed: %v", err)
	}
	if header := controlapi.ProcessListToTable(nil) + "\n"; !strings.HasPrefix(stdout, header) || !strings.Contains(stdout, "sleep") {
		t.Errorf("runsc debug --ps: got stdout:\n%s\nwant a table with sleep that starts with:\n%s", stdout, header)
	}

	if _, stderr, err := runRunscSplit(append(conf.ToFlags(), "exec", c.ID, "/bin/sh", "-c", "echo 500 > /proc/1/oom_score_adj")...); err != nil {
		t.Fatalf("runsc exec failed: %v\nstderr: %s", err, stderr)
	}

	// Stdout only has the list.
	stdout, err = debugPS("--format=json")
	if err != nil {
		t.Fatalf("runsc debug --ps --format=json failed: %v", err)
	}
	var procs []*controlapi.Process
	if err := json.Unmarshal([]byte(stdout), &procs); err != nil {
		t.Fatalf("runsc debug --ps --format=json: stdout is not a JSON process list: %v\nstdout: %s", err, stdout)
	}
	if len(procs) != 1 || procs[0].PID != 1 || procs[0].Cmd != "sleep" || procs[0].OOMScoreAdj != 500 {
		t.Errorf("runsc debug --ps --format=json: got %s, want only sleep with PID 1 and OOMScoreAdj 500", stdout)
	}
	var raw []map[string]any
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		t.Fatalf("runsc debug --ps --format=json: unmarshaling raw JSON: %v\nstdout: %s", err, stdout)
	}
	if len(raw) == 1 && raw[0]["oom_score_adj"] != float64(500) {
		t.Errorf("runsc debug --ps --format=json: got oom_score_adj=%v, want 500\nstdout: %s", raw[0]["oom_score_adj"], stdout)
	}

	if stdout, err := debugPS("--format=bogus"); err == nil || stdout != "" {
		t.Errorf("runsc debug --ps --format=bogus: got err %v, stdout %q, want an error and no output", err, stdout)
	}
}
