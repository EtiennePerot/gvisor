// Copyright 2021 The gVisor Authors.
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

package testutil

import (
	"net/netip"
	"testing"
)

func TestMustParseSubnet4(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{"192.0.2.129/24", "192.0.2.0/24"},
		{"::ffff:192.0.2.129/24", "192.0.2.0/24"},
		{"192.0.2.129/32", "192.0.2.129/32"},
		{"192.0.2.129/33", ""},
		{"2001:db8::/32", ""},
		{"::ffff:192.0.2.129/120", ""},
		{"192.0.2.129", ""},
	} {
		t.Run(test.input, func(t *testing.T) {
			if test.want == "" {
				defer func() {
					if recover() == nil {
						t.Error("MustParseSubnet4 did not panic")
					}
				}()
			}
			got := MustParseSubnet4(test.input)
			if test.want != "" && got != netip.MustParsePrefix(test.want) {
				t.Errorf("MustParseSubnet4(%q) = %s, want %s", test.input, got, test.want)
			}
		})
	}
}
