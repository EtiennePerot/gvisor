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

package dockerutil_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/test/dockerutil"
)

// shardLogEnv names the file to which TestShardHelper writes the name of
// each test that gets a container. TestShardHelper does nothing when it is
// not set.
const shardLogEnv = "DOCKERUTIL_SHARD_LOG"

// makeContainerAndLog calls dockerutil.MakeContainer, and writes t.Name() to
// the shard log if the test was not skipped.
func makeContainerAndLog(t *testing.T) {
	dockerutil.MakeContainer(context.Background(), t)
	f, err := os.OpenFile(os.Getenv(shardLogEnv), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0644)
	if err != nil {
		t.Fatalf("failed to open shard log: %v", err)
	}
	defer f.Close()
	if _, err := fmt.Fprintln(f, t.Name()); err != nil {
		t.Fatalf("failed to write shard log: %v", err)
	}
}

var subtestNames = []string{"a", "b", "c", "d", "e", "f", "g", "h"}

// TestShardHelper is run by TestShardRunsEachTestOnce, once for each shard.
func TestShardHelper(t *testing.T) {
	if os.Getenv(shardLogEnv) == "" {
		t.Skip("only run by TestShardRunsEachTestOnce")
	}
	// The parent gets a container before it starts its subtests, so its
	// subtests must run on the parent's shard.
	t.Run("ParentWithContainer", func(t *testing.T) {
		makeContainerAndLog(t)
		for _, name := range subtestNames {
			t.Run(name, func(t *testing.T) {
				makeContainerAndLog(t)
				t.Run("nested", makeContainerAndLog)
			})
		}
	})
	// The parent does not get a container, so each subtest gets its own
	// shard.
	t.Run("ParentWithoutContainer", func(t *testing.T) {
		for _, name := range subtestNames {
			t.Run(name, makeContainerAndLog)
		}
	})
}

// wantShardLog returns the tests that TestShardHelper must log over all
// shards, in sorted order.
func wantShardLog() []string {
	want := []string{"TestShardHelper/ParentWithContainer"}
	for _, name := range subtestNames {
		want = append(want,
			"TestShardHelper/ParentWithContainer/"+name,
			"TestShardHelper/ParentWithContainer/"+name+"/nested",
			"TestShardHelper/ParentWithoutContainer/"+name,
		)
	}
	sort.Strings(want)
	return want
}

// TestShardRunsEachTestOnce checks that each test and subtest that gets a
// container runs on exactly one shard.
func TestShardRunsEachTestOnce(t *testing.T) {
	if os.Getenv(shardLogEnv) != "" {
		t.Skip("running as a shard")
	}
	for total := 1; total <= 4; total++ {
		t.Run(fmt.Sprintf("total=%d", total), func(t *testing.T) {
			var got []string
			for shard := 1; shard <= total; shard++ {
				log := filepath.Join(t.TempDir(), "shard.log")
				cmd := exec.Command(os.Args[0], "-test.run=^TestShardHelper$", "-test.count=1")
				cmd.Env = append(os.Environ(),
					shardLogEnv+"="+log,
					fmt.Sprintf("PARTITION=%d", shard),
					fmt.Sprintf("TOTAL_PARTITIONS=%d", total),
					// MakeContainer must not reach a real Docker daemon.
					"DOCKER_HOST=unix://"+filepath.Join(t.TempDir(), "no-docker.sock"),
				)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("shard %d of %d failed: %v\n%s", shard, total, err, out)
				}
				data, err := os.ReadFile(log)
				if os.IsNotExist(err) {
					continue
				}
				if err != nil {
					t.Fatalf("failed to read shard log: %v", err)
				}
				got = append(got, strings.Fields(string(data))...)
			}
			sort.Strings(got)
			want := wantShardLog()
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("tests run over %d shards:\n%s\nwant each of these exactly once:\n%s", total, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}
