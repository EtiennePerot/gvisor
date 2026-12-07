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

package oomscore

import (
	"os"
	"strconv"
	"testing"
)

// TestRaiseSelf checks `RaiseSelf`.
// Modifies the test process's real `oom_score_adj` (but restores it).
func TestRaiseSelf(t *testing.T) {
	const path = "/proc/self/oom_score_adj"
	read := func() int {
		t.Helper()
		score, err := Get(os.Getpid())
		if err != nil {
			t.Fatalf("Get failed: %v", err)
		}
		return score
	}
	original := read()
	if original == 1000 {
		t.Skip("oom_score_adj is at its maximum")
	}

	if original >= 0 {
		RaiseSelfToZero()
		if got := read(); got != original {
			t.Errorf("after RaiseSelfToZero at %d: got %d, want %d", original, got, original)
		}
	}

	defer func() {
		if err := os.WriteFile(path, []byte(strconv.Itoa(original)), 0); err != nil {
			t.Errorf("cannot restore oom_score_adj: %v", err)
		}
	}()

	// The value is lower than the floor.
	if err := RaiseSelf(original + 1); err != nil {
		t.Fatalf("RaiseSelf(%d) failed: %v", original+1, err)
	}
	if got, want := read(), original+1; got != want {
		t.Errorf("after RaiseSelf(%d) at %d: got %d, want %d", original+1, original, got, want)
	}

	// The value is higher than the floor.
	if err := RaiseSelf(original); err != nil {
		t.Fatalf("RaiseSelf(%d) failed: %v", original, err)
	}
	if got, want := read(), original+1; got != want {
		t.Errorf("after RaiseSelf(%d) at %d: got %d, want %d", original, original+1, got, want)
	}
}
