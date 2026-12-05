// Copyright 2018 The gVisor Authors.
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
	"gvisor.dev/gvisor/pkg/safetrunc"
	"gvisor.dev/gvisor/pkg/urpc"
)

// DebugStacks collects sandbox stacks for debugging.
const DebugStacks = "debug.Stacks"

// MaxStacksBytes is the maximum size of the stack dump of `DebugStacks`,
// including the note of a truncated dump.
const MaxStacksBytes = urpc.MaxMessageBytes / 2

// stacksTruncatedNote is the end of a truncated stack dump.
const stacksTruncatedNote = "\n\n...<too large, truncated>"

// TruncateStacks returns `stacks` if it is at most `MaxStacksBytes` long.
// Otherwise it returns the start of `stacks` and a note, in `MaxStacksBytes`.
func TruncateStacks[T string | []byte](stacks T) string {
	if len(stacks) <= MaxStacksBytes {
		return string(stacks)
	}
	return string(safetrunc.Prefix(stacks, MaxStacksBytes-len(stacksTruncatedNote))) + stacksTruncatedNote
}
