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

package sentryapi

import (
	"bytes"
	"encoding/json"
	"testing"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/urpc"
)

func TestTruncateStacks(t *testing.T) {
	stacks := log.Stacks(true)
	stacks = bytes.Repeat(stacks, MaxStacksBytes/len(stacks)+2)

	t.Run("at limit", func(t *testing.T) {
		want := stacks[:MaxStacksBytes]
		if got := TruncateStacks(want); got != string(want) {
			t.Errorf("got %d bytes, want the %d bytes of the input", len(got), len(want))
		}
	})

	t.Run("over limit", func(t *testing.T) {
		got := TruncateStacks(stacks[:MaxStacksBytes+1])
		want := string(stacks[:MaxStacksBytes-len(stacksTruncatedNote)]) + stacksTruncatedNote
		if got != want {
			t.Errorf("got %d bytes, want the start of the input and the note in %d bytes", len(got), MaxStacksBytes)
		}
		const maxEncodedBytes = urpc.MaxMessageBytes - 4096
		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}
		if len(encoded) > maxEncodedBytes {
			t.Errorf("JSON encoding is %d bytes, want at most %d", len(encoded), maxEncodedBytes)
		}
	})
}
