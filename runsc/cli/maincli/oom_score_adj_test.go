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

package maincli

import (
	"os"
	"strconv"
	"testing"

	"gvisor.dev/gvisor/runsc/specutils"
)

// TestRaiseOOMScoreAdj checks `raiseOOMScoreAdj`.
// Modifies the test process's real `oom_score_adj` (but restores it).
func TestRaiseOOMScoreAdj(t *testing.T) {
	const path = "/proc/self/oom_score_adj"
	read := func() int {
		t.Helper()
		score, err := specutils.GetOOMScoreAdj(os.Getpid())
		if err != nil {
			t.Fatalf("GetOOMScoreAdj failed: %v", err)
		}
		return score
	}
	original := read()
	if original == 1000 {
		t.Skip("oom_score_adj is at its maximum")
	}

	if original >= 0 {
		raiseOOMScoreAdjToZero()
		if got := read(); got != original {
			t.Errorf("after raiseOOMScoreAdjToZero at %d: got %d, want %d", original, got, original)
		}
	}

	defer func() {
		if err := os.WriteFile(path, []byte(strconv.Itoa(original)), 0); err != nil {
			t.Errorf("cannot restore oom_score_adj: %v", err)
		}
	}()

	// The value is lower than the floor.
	if err := raiseOOMScoreAdj(original + 1); err != nil {
		t.Fatalf("raiseOOMScoreAdj(%d) failed: %v", original+1, err)
	}
	if got, want := read(), original+1; got != want {
		t.Errorf("after raiseOOMScoreAdj(%d) at %d: got %d, want %d", original+1, original, got, want)
	}

	// The value is higher than the floor.
	if err := raiseOOMScoreAdj(original); err != nil {
		t.Fatalf("raiseOOMScoreAdj(%d) failed: %v", original, err)
	}
	if got, want := read(), original+1; got != want {
		t.Errorf("after raiseOOMScoreAdj(%d) at %d: got %d, want %d", original, original+1, got, want)
	}
}
