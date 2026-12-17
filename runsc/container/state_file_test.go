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
	"fmt"
	"os"
	"strings"
	"testing"
)

var findContainerIDBenchmarkSink FullID

func TestFindContainerIDExactRootTakesPrecedence(t *testing.T) {
	rootDir := t.TempDir()
	target := "sandbox"
	for _, id := range []FullID{
		{SandboxID: target, ContainerID: target},
		{SandboxID: target + "-extra", ContainerID: target + "-extra"},
	} {
		if err := os.WriteFile(buildPath(rootDir, id, stateFileExtension), nil, 0600); err != nil {
			t.Fatalf("creating state file for %+v: %v", id, err)
		}
	}

	want := FullID{SandboxID: target, ContainerID: target}
	for _, rootOnly := range []bool{false, true} {
		got, err := findContainerID(rootDir, target, rootOnly)
		if err != nil {
			t.Fatalf("findContainerID(%q, rootOnly=%t): %v", target, rootOnly, err)
		}
		if got != want {
			t.Errorf("findContainerID(%q, rootOnly=%t): got %+v, want %+v", target, rootOnly, got, want)
		}
	}
}

func TestFindContainerIDAmbiguousRootAndSubcontainerSameID(t *testing.T) {
	rootDir := t.TempDir()
	rootID := FullID{SandboxID: "dup", ContainerID: "dup"}
	subID := FullID{SandboxID: "other", ContainerID: "dup"}
	for _, id := range []FullID{rootID, subID} {
		if err := os.WriteFile(buildPath(rootDir, id, stateFileExtension), nil, 0600); err != nil {
			t.Fatalf("creating state file for %+v: %v", id, err)
		}
	}

	if _, err := findContainerID(rootDir, "dup", false); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("findContainerID(%q, rootOnly=false): got err=%v, want ambiguous error", "dup", err)
	}
	got, err := findContainerID(rootDir, "dup", true)
	if err != nil {
		t.Fatalf("findContainerID(%q, rootOnly=true): %v", "dup", err)
	}
	if got != rootID {
		t.Errorf("findContainerID(%q, rootOnly=true): got %+v, want %+v", "dup", got, rootID)
	}
}

func TestFindContainerIDLongSubcontainerID(t *testing.T) {
	rootDir := t.TempDir()
	// A 128-character subcontainer ID fits in `<cid>_sandbox:<sid>.state` under
	// a short sandbox ID, while probing `<cid>_sandbox:<cid>.state` exceeds
	// Linux's 255-byte NAME_MAX and returns ENAMETOOLONG.
	longID := strings.Repeat("a", 128)
	want := FullID{SandboxID: "sb", ContainerID: longID}
	if err := os.WriteFile(buildPath(rootDir, want, stateFileExtension), nil, 0600); err != nil {
		t.Fatalf("creating state file: %v", err)
	}

	for _, rootOnly := range []bool{false, true} {
		got, err := findContainerID(rootDir, longID, rootOnly)
		if err != nil {
			t.Fatalf("findContainerID(len=%d, rootOnly=%t): %v", len(longID), rootOnly, err)
		}
		if got != want {
			t.Errorf("findContainerID(len=%d, rootOnly=%t): got %+v, want %+v", len(longID), rootOnly, got, want)
		}
	}
}

func TestFindContainerIDExactSubcontainerTakesPrecedence(t *testing.T) {
	rootDir := t.TempDir()
	for _, id := range []FullID{
		{SandboxID: "sb", ContainerID: "sub"},
		{SandboxID: "sb", ContainerID: "sub-extra"},
	} {
		if err := os.WriteFile(buildPath(rootDir, id, stateFileExtension), nil, 0600); err != nil {
			t.Fatalf("creating state file for %+v: %v", id, err)
		}
	}

	got, err := findContainerID(rootDir, "sub", false)
	if err != nil {
		t.Fatalf("findContainerID(%q): %v", "sub", err)
	}
	want := FullID{SandboxID: "sb", ContainerID: "sub"}
	if got != want {
		t.Errorf("findContainerID(%q): got %+v, want %+v", "sub", got, want)
	}
}

func TestFindContainerIDSubcontainerFallback(t *testing.T) {
	rootDir := t.TempDir()
	want := FullID{SandboxID: "sandbox", ContainerID: "container"}
	if err := os.WriteFile(buildPath(rootDir, want, stateFileExtension), nil, 0600); err != nil {
		t.Fatalf("creating state file: %v", err)
	}

	got, err := findContainerID(rootDir, want.ContainerID, false)
	if err != nil {
		t.Fatalf("findContainerID(%q): %v", want.ContainerID, err)
	}
	if got != want {
		t.Errorf("findContainerID(%q): got %+v, want %+v", want.ContainerID, got, want)
	}
}

func TestFindContainerIDAmbiguousPrefix(t *testing.T) {
	rootDir := t.TempDir()
	for _, id := range []FullID{
		{SandboxID: "sandbox-1", ContainerID: "sandbox-1"},
		{SandboxID: "sandbox-2", ContainerID: "sandbox-2"},
	} {
		if err := os.WriteFile(buildPath(rootDir, id, stateFileExtension), nil, 0600); err != nil {
			t.Fatalf("creating state file for %+v: %v", id, err)
		}
	}

	for _, rootOnly := range []bool{false, true} {
		_, err := findContainerID(rootDir, "sandbox", rootOnly)
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("findContainerID(%q, rootOnly=%t): got err=%v, want ambiguous error", "sandbox", rootOnly, err)
		}
	}
}

func TestFindContainerIDNotFoundAndInvalid(t *testing.T) {
	rootDir := t.TempDir()
	for _, id := range []FullID{
		{SandboxID: "sandbox-1", ContainerID: "sandbox-1"},
		{SandboxID: "sandbox-2", ContainerID: "sandbox-2"},
	} {
		if err := os.WriteFile(buildPath(rootDir, id, stateFileExtension), nil, 0600); err != nil {
			t.Fatalf("creating state file for %+v: %v", id, err)
		}
	}

	for _, rootOnly := range []bool{false, true} {
		if _, err := findContainerID(rootDir, "missing", rootOnly); !os.IsNotExist(err) {
			t.Errorf("findContainerID(%q, rootOnly=%t): got err=%v, want os.ErrNotExist", "missing", rootOnly, err)
		}
		if _, err := findContainerID(rootDir, "../invalid", rootOnly); !os.IsNotExist(err) {
			t.Errorf("findContainerID(%q, rootOnly=%t): got err=%v, want os.ErrNotExist", "../invalid", rootOnly, err)
		}
		if _, err := findContainerID(rootDir, "", rootOnly); err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Errorf("findContainerID(%q, rootOnly=%t): got err=%v, want ambiguous error", "", rootOnly, err)
		}
	}
}

func BenchmarkFindExactRootContainerIDAtSandboxDensity(b *testing.B) {
	for _, density := range []int{1, 1000, 4000, 7000} {
		b.Run(fmt.Sprintf("sandboxes-%d", density), func(b *testing.B) {
			rootDir := b.TempDir()
			for i := 0; i < density; i++ {
				id := FullID{
					SandboxID:   fmt.Sprintf("sandbox-%08d", i),
					ContainerID: fmt.Sprintf("sandbox-%08d", i),
				}
				for _, extension := range []string{stateFileExtension, "lock"} {
					if err := os.WriteFile(buildPath(rootDir, id, extension), nil, 0600); err != nil {
						b.Fatalf("creating %s file %d: %v", extension, i, err)
					}
				}
			}

			target := fmt.Sprintf("sandbox-%08d", density/2)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got, err := findContainerID(rootDir, target, true)
				if err != nil {
					b.Fatal(err)
				}
				findContainerIDBenchmarkSink = got
			}
		})
	}
}
