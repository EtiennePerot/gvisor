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

package log

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

type testWriter struct {
	lines []string
	fail  bool
	limit int
}

func (w *testWriter) Write(bytes []byte) (int, error) {
	if w.fail {
		return 0, fmt.Errorf("simulated failure")
	}
	if w.limit > 0 && len(w.lines) >= w.limit {
		return len(bytes), nil
	}
	w.lines = append(w.lines, string(bytes))
	return len(bytes), nil
}

func (w *testWriter) clear() {
	w.lines = nil
}

func TestDropMessages(t *testing.T) {
	tw := &testWriter{}
	w := Writer{Next: tw}
	if _, err := w.Write([]byte("line 1\n")); err != nil {
		t.Fatalf("Write failed, err: %v", err)
	}

	tw.fail = true
	if _, err := w.Write([]byte("error\n")); err == nil {
		t.Fatalf("Write should have failed")
	}
	if _, err := w.Write([]byte("error\n")); err == nil {
		t.Fatalf("Write should have failed")
	}

	tw.fail = false
	if _, err := w.Write([]byte("line 2\n")); err != nil {
		t.Fatalf("Write failed, err: %v", err)
	}

	expected := []string{
		"line 1\n",
		"line 2\n",
		"\n*** Dropped 2 log messages ***\n",
	}
	if !slices.Equal(tw.lines, expected) {
		t.Fatalf("Writer output = %q, want %q", tw.lines, expected)
	}
}

func TestCaller(t *testing.T) {
	tw := &testWriter{}
	e := GoogleEmitter{Writer: &Writer{Next: tw}}
	bl := &BasicLogger{
		Emitter: e,
		Level:   Debug,
	}
	bl.Debugf("testing...\n") // Just for file + line.
	if len(tw.lines) != 1 {
		t.Errorf("expected 1 line, got %d", len(tw.lines))
	}
	if !strings.Contains(tw.lines[0], "log_test.go") {
		t.Errorf("expected log_test.go, got %q", tw.lines[0])
	}
}

func BenchmarkGoogleLogging(b *testing.B) {
	tw := &testWriter{
		limit: 1, // Only record one message.
	}
	e := GoogleEmitter{Writer: &Writer{Next: tw}}
	bl := &BasicLogger{
		Emitter: e,
		Level:   Debug,
	}
	for i := 0; i < b.N; i++ {
		bl.Debugf("hello %d, %d, %d", 1, 2, 3)
	}
}

func TestStacksUpTo(t *testing.T) {
	for _, tc := range []struct {
		name     string
		maxBytes int
		wantCut  bool
	}{
		{name: "below default size", maxBytes: 100, wantCut: true},
		{name: "fits", maxBytes: maxStackSize, wantCut: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := StacksUpTo(false, tc.maxBytes)
			if cut := strings.HasSuffix(string(got), stacksTruncatedNote); cut != tc.wantCut {
				t.Fatalf("got truncated %t, want %t", cut, tc.wantCut)
			}
			if tc.wantCut && len(got) != tc.maxBytes+len(stacksTruncatedNote) {
				t.Errorf("got %d bytes, want %d", len(got), tc.maxBytes+len(stacksTruncatedNote))
			}
			if !strings.HasPrefix(string(got), "goroutine ") {
				t.Errorf("got stacks that start with %q, want %q", got[:min(len(got), 20)], "goroutine ")
			}
		})
	}
}
