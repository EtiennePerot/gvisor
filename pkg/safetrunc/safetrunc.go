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

// Package safetrunc truncates text without cutting a UTF-8 sequence.
package safetrunc

import (
	"fmt"
	"unicode/utf8"
)

// Prefix returns `s` if it is at most `n` bytes long.
// Otherwise it returns the longest prefix of `s` of at most `n` bytes that
// does not cut a UTF-8 sequence. A negative `n` counts as 0.
// Backs off at most `utf8.UTFMax-1` bytes, so invalid UTF-8 can be cut.
func Prefix[T string | []byte](s T, n int) T {
	n = max(n, 0)
	if len(s) <= n {
		return s
	}
	for i := 0; i < utf8.UTFMax-1 && n > 0 && !utf8.RuneStart(s[n]); i++ {
		n--
	}
	return s[:n]
}

// Truncate returns `s` if it is at most `n` bytes long.
// Otherwise it returns `Prefix(s, n)` and a note that gives the number of
// bytes removed.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	p := Prefix(s, n)
	return fmt.Sprintf("%s... [truncated %d bytes]", p, len(s)-len(p))
}
