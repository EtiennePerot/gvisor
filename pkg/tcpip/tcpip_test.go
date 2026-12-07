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

package tcpip

import (
	"bytes"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"gvisor.dev/gvisor/pkg/state"
)

func TestLimitedWriter_Write(t *testing.T) {
	var b bytes.Buffer
	l := LimitedWriter{
		W: &b,
		N: 5,
	}
	if n, err := l.Write([]byte{0, 1, 2}); err != nil {
		t.Errorf("got l.Write(3/5) = (_, %s), want nil", err)
	} else if n != 3 {
		t.Errorf("got l.Write(3/5) = (%d, _), want 3", n)
	}
	if n, err := l.Write([]byte{3, 4, 5}); err != io.ErrShortWrite {
		t.Errorf("got l.Write(3/2) = (_, %s), want io.ErrShortWrite", err)
	} else if n != 2 {
		t.Errorf("got l.Write(3/2) = (%d, _), want 2", n)
	}
	if l.N != 0 {
		t.Errorf("got l.N = %d, want 0", l.N)
	}
	l.N = 1
	if n, err := l.Write([]byte{5}); err != nil {
		t.Errorf("got l.Write(1/1) = (_, %s), want nil", err)
	} else if n != 1 {
		t.Errorf("got l.Write(1/1) = (%d, _), want 1", n)
	}
	if diff := cmp.Diff(b.Bytes(), []byte{0, 1, 2, 3, 4, 5}); diff != "" {
		t.Errorf("%T wrote incorrect data: (-want +got):\n%s", l, diff)
	}
}

func TestAddressMatchingPrefix(t *testing.T) {
	tests := []struct {
		addrA  netip.Addr
		addrB  netip.Addr
		prefix uint8
	}{
		{
			addrA:  netip.AddrFrom4([4]byte{1, 1}),
			addrB:  netip.AddrFrom4([4]byte{1, 1}),
			prefix: 32,
		},
		{
			addrA:  netip.AddrFrom4([4]byte{1, 1}),
			addrB:  netip.AddrFrom4([4]byte{1, 0}),
			prefix: 15,
		},
		{
			addrA:  netip.AddrFrom4([4]byte{1, 1}),
			addrB:  netip.AddrFrom4([4]byte{129, 0}),
			prefix: 0,
		},
		{
			addrA:  netip.AddrFrom4([4]byte{1, 1}),
			addrB:  netip.AddrFrom4([4]byte{1, 128}),
			prefix: 8,
		},
		{
			addrA:  netip.AddrFrom4([4]byte{1, 1}),
			addrB:  netip.AddrFrom4([4]byte{2, 128}),
			prefix: 6,
		},
		{addrA: netip.Addr{}, addrB: netip.Addr{}, prefix: 0},
		{addrA: netip.AddrFrom16([16]byte{15: 1}), addrB: netip.AddrFrom16([16]byte{15: 1}), prefix: 128},
		{addrA: netip.AddrFrom16([16]byte{15: 1}), addrB: netip.AddrFrom16([16]byte{15: 3}), prefix: 126},
	}

	for _, test := range tests {
		if got := MatchingPrefix(test.addrA, test.addrB); got != test.prefix {
			t.Errorf("got MatchingPrefix(%s, %s) = %d, want = %d", test.addrA, test.addrB, got, test.prefix)
		}
	}
}

func TestSaveStdClock(t *testing.T) {
	start := time.Now()
	clock := &stdClock{baseTime: start.Add(-time.Hour)}
	before := clock.NowMonotonic()
	var b bytes.Buffer
	if _, err := state.Save(t.Context(), &b, clock); err != nil {
		t.Fatal(err)
	}
	var restored stdClock
	if _, err := state.Load(t.Context(), &b, &restored); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		clock *stdClock
	}{
		{"live", clock},
		{"restored", &restored},
	} {
		// Neither clock can have advanced by more than the time spent
		// saving and restoring it.
		got := tc.clock.NowMonotonic().Sub(before)
		if maxElapsed := time.Since(start); got < 0 || got > maxElapsed {
			t.Errorf("%s clock advanced %s, want [0, %s]", tc.name, got, maxElapsed)
		}
	}
}

func TestFullPrefix(t *testing.T) {
	tests := []struct {
		name string
		addr netip.Addr
		want netip.Prefix
	}{
		{
			name: "IPv4",
			addr: netip.MustParseAddr("192.0.2.1"),
			want: netip.MustParsePrefix("192.0.2.1/32"),
		},
		{
			name: "IPv6",
			addr: netip.MustParseAddr("2001:db8::1"),
			want: netip.MustParsePrefix("2001:db8::1/128"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := FullPrefix(tc.addr); got != tc.want {
				t.Errorf("FullPrefix(%v) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func TestPrefixFrom(t *testing.T) {
	tests := []struct {
		name      string
		addr      netip.Addr
		prefixLen int
		want      netip.Prefix
	}{
		{
			name:      "IPv4Loopback",
			addr:      netip.MustParseAddr("127.0.0.1"),
			prefixLen: 8,
			want:      netip.MustParsePrefix("127.0.0.1/8"),
		},
		{
			name:      "IPv6Prefix",
			addr:      netip.MustParseAddr("fe80::1"),
			prefixLen: 64,
			want:      netip.MustParsePrefix("fe80::1/64"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := PrefixFrom(tc.addr, tc.prefixLen); got != tc.want {
				t.Errorf("PrefixFrom(%v, %d) = %v, want %v", tc.addr, tc.prefixLen, got, tc.want)
			}
		})
	}
}
