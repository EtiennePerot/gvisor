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
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/runsc/config"
)

func TestWaitUntilRead(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		wantErr     bool
	}{
		{name: "match", input: "first\ncontains wanted text\n"},
		{name: "EOF", input: "other text\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := WaitUntilRead(strings.NewReader(tc.input), "wanted", time.Second); (err != nil) != tc.wantErr {
				t.Fatalf("WaitUntilRead(%q) = %v, want error: %t", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestWaitUntilReadTimeout(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	// No data can arrive before this immediate timeout. The caller still owns
	// releasing the pipe; scanner completion is covered separately below.
	if err := WaitUntilRead(r, "wanted", 0); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("WaitUntilRead() = %v, want timeout", err)
	}
}

func TestReadUntilCanceled(t *testing.T) {
	for _, tc := range []struct {
		name, lateInput string
	}{
		{name: "match", lateInput: "wanted\n"},
		{name: "EOF"},
		{name: "other_line", lateInput: "other text\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w := io.Pipe()
			defer r.Close()
			defer w.Close()
			cancel := make(chan struct{})
			result := readUntil(r, "wanted", cancel)
			close(cancel)
			if tc.lateInput != "" {
				if _, err := io.WriteString(w, tc.lateInput); err != nil {
					t.Fatalf("writing late input: %v", err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatalf("closing writer: %v", err)
			}
			// The producer closes result after all scanner work, so draining it
			// joins that work rather than merely acknowledging a pipe Read.
			for range result {
			}
		})
	}
}

func TestTestIndicesForShard(t *testing.T) {
	const (
		partitions  = 3
		bazelShards = 2
	)
	defer func(p, tp int) { *partition, *totalPartitions = p, tp }(*partition, *totalPartitions)
	*totalPartitions = partitions
	t.Setenv("TEST_TOTAL_SHARDS", strconv.Itoa(bazelShards))

	// Shards that ran the first test of some target.
	firstTestShards := make(map[int]struct{})
	for target := 0; target < 20; target++ {
		t.Setenv("TEST_TARGET", fmt.Sprintf("//test:target_%d", target))
		for numTests := 0; numTests < 10; numTests++ {
			runs := make([]int, numTests)
			for p := 1; p <= partitions; p++ {
				*partition = p
				for s := 0; s < bazelShards; s++ {
					t.Setenv("TEST_SHARD_INDEX", strconv.Itoa(s))
					indices, err := TestIndicesForShard(numTests)
					if err != nil {
						t.Fatalf("TestIndicesForShard(%d) failed: %v", numTests, err)
					}
					for _, i := range indices {
						runs[i]++
						if i == 0 {
							firstTestShards[(p-1)*bazelShards+s] = struct{}{}
						}
					}
				}
			}
			for i, n := range runs {
				if n != 1 {
					t.Errorf("target %d with %d tests: test %d ran %d times, want 1", target, numTests, i, n)
				}
			}
		}
	}
	if len(firstTestShards) == 1 {
		t.Errorf("the first test of every target ran on the same shard")
	}
}

func TestConfigForBenchmarkExplicitlySet(t *testing.T) {
	var conf *config.Config
	res := testing.Benchmark(func(b *testing.B) {
		if conf == nil {
			conf = ConfigForBenchmark(b)
		}
	})
	if res.N == 0 || conf == nil {
		t.Fatalf("ConfigForBenchmark failed inside testing.Benchmark (N=%d)", res.N)
	}
	wantFlags := map[string]string{
		"allow-packet-socket-write": "true",
		"allow-suid":                "true",
		"debug":                     "false",
		"host-settings":             config.HostSettingsEnforce.String(),
		"log-packets":               "false",
		"net-raw":                   "true",
		"network":                   config.NetworkNone.String(),
		"oci-seccomp":               "true",
		"strace":                    "false",
		"systemd-cgroup":            strconv.FormatBool(isCgroupV2()),
		"TESTONLY-unsafe-nonroot":   "true",
		"watchdog-action":           "panic",
	}
	gotFlags := conf.ToFlags()
	for name, val := range wantFlags {
		if !conf.IsFlagExplicitlySet(name) {
			t.Errorf("IsFlagExplicitlySet(%q) = false, want true", name)
		}
		wantArg := fmt.Sprintf("--%s=%s", name, val)
		if !slices.Contains(gotFlags, wantArg) {
			t.Errorf("ToFlags() missing %q; got %v", wantArg, gotFlags)
		}
	}
	for _, arg := range gotFlags {
		kv, hasPrefix := strings.CutPrefix(arg, "--")
		name, _, hasEq := strings.Cut(kv, "=")
		if !hasPrefix || !hasEq {
			t.Errorf("unexpected ToFlags() entry %q", arg)
			continue
		}
		if name == "root" {
			continue // Populated by config.NewFromFlags via DefaultRootDir().
		}
		if !conf.IsFlagExplicitlySet(name) {
			t.Errorf("ToFlags() emitted non-explicit flag %q (set via FlagSet.Set instead)", arg)
		}
		if _, ok := wantFlags[name]; !ok {
			t.Errorf("ToFlags() emitted unexpected flag %q; update wantFlags", arg)
		}
	}
}
