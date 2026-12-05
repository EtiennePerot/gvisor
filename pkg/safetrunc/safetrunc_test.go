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

package safetrunc

import (
	"strings"
	"testing"
)

func TestPrefix(t *testing.T) {
	for _, test := range []struct {
		name string
		s    string
		want string
	}{
		{name: "at limit", s: "xxxx", want: "xxxx"},
		{name: "over limit", s: "xxxxx", want: "xxxx"},
		// The limit is before the last byte of the four-byte character.
		{name: "character at limit", s: "x\U0001F600", want: "x"},
		// One character ends at the limit and the next one starts there.
		{name: "character starts at limit", s: "xxéé", want: "xxé"},
		// No start of a UTF-8 sequence before the limit.
		{name: "invalid UTF-8", s: strings.Repeat("\x80", 8), want: "\x80"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := Prefix(test.s, 4); got != test.want {
				t.Errorf("Prefix(%q, 4) = %q, want %q", test.s, got, test.want)
			}
			if got := Prefix([]byte(test.s), 4); string(got) != test.want {
				t.Errorf("Prefix([]byte(%q), 4) = %q, want %q", test.s, got, test.want)
			}
		})
	}
}

func TestPrefixSmallLimit(t *testing.T) {
	// The back-off stops at the start of `s`.
	if got := Prefix(strings.Repeat("\x80", 4), 2); got != "" {
		t.Errorf("Prefix with limit 2 = %q, want empty", got)
	}
	if got := Prefix("xx", -1); got != "" {
		t.Errorf("Prefix with limit -1 = %q, want empty", got)
	}
}

func TestTruncate(t *testing.T) {
	for _, test := range []struct {
		name string
		s    string
		want string
	}{
		{name: "at limit", s: "xxxx", want: "xxxx"},
		{name: "over limit", s: "xxéé", want: "xxé... [truncated 2 bytes]"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := Truncate(test.s, 4); got != test.want {
				t.Errorf("Truncate(%q, 4) = %q, want %q", test.s, got, test.want)
			}
		})
	}
}
