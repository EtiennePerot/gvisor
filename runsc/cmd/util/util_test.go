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

package util

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/log"
)

// errorfOutput calls Errorf with msg. It returns the message of the entry
// that Errorf writes to ErrorLogger, the text that it writes to stderr, and
// the text that it logs.
func errorfOutput(t *testing.T, msg string) (errorLog, stderr, logged string) {
	t.Helper()
	stderrFile, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatalf("CreateTemp failed: %v", err)
	}
	defer stderrFile.Close()
	var errorLogBuf, logBuf bytes.Buffer
	oldStderr, oldErrorLogger, oldTarget := os.Stderr, ErrorLogger, log.Log().Emitter
	os.Stderr, ErrorLogger = stderrFile, &errorLogBuf
	log.SetTarget(&log.Writer{Next: &logBuf})
	defer func() {
		os.Stderr, ErrorLogger = oldStderr, oldErrorLogger
		log.SetTarget(oldTarget)
	}()
	_ = Errorf("%s", msg)

	var entry jsonError
	if err := json.Unmarshal(errorLogBuf.Bytes(), &entry); err != nil {
		t.Fatalf("error log entry is not valid JSON: %v", err)
	}
	if want := "error"; entry.Level != want {
		t.Errorf("got level %q, want %q", entry.Level, want)
	}
	stderrData, err := os.ReadFile(stderrFile.Name())
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	return entry.Msg, string(stderrData), logBuf.String()
}

func TestErrorfTruncatesMessage(t *testing.T) {
	atLimit := strings.Repeat("a", maxErrorMessageBytes)
	for _, tc := range []struct {
		name string
		msg  string
		want string
	}{
		{name: "at limit", msg: atLimit, want: atLimit},
		{name: "over limit", msg: atLimit + "b", want: atLimit + "... [truncated 1 bytes]"},
		{name: "format verbs", msg: "failed: 100% %d %s", want: "failed: 100% %d %s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errorLog, stderr, logged := errorfOutput(t, tc.msg)
			for _, sink := range []struct {
				name string
				got  string
				want string
			}{
				{name: "error log", got: errorLog, want: tc.want},
				{name: "stderr", got: stderr, want: tc.want + "\n"},
				{name: "log", got: logged, want: "FATAL ERROR: " + tc.want + "\n"},
			} {
				if sink.got != sink.want {
					// The messages are too long to print in full.
					end := func(s string) string { return s[max(0, len(s)-40):] }
					t.Errorf("%s: got %d bytes that end with %q, want %d bytes that end with %q", sink.name, len(sink.got), end(sink.got), len(sink.want), end(sink.want))
				}
			}
		})
	}
}
