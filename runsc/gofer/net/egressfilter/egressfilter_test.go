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

package egressfilter

import (
	"net"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestEgressFilter(t *testing.T) {
	localIPv4 := netip.MustParseAddr("192.168.1.100")
	localIPv6 := netip.MustParseAddr("fd00::100")

	for _, allowLoopback := range []bool{false, true} {
		filter, err := New(Options{
			AllowLoopback: allowLoopback,
			LocalAddrs:    []net.IP{localIPv4.AsSlice(), localIPv6.AsSlice()},
		})
		if err != nil {
			t.Fatalf("New(allowLoopback=%v) failed: %v", allowLoopback, err)
		}

		tests := []struct {
			name string
			addr netip.Addr
			port uint16
			want bool
		}{
			{
				name: "public_ipv4",
				addr: netip.AddrFrom4([4]byte{8, 8, 8, 8}),
				port: 53,
				want: true,
			},
			{
				name: "public_ipv6",
				addr: netip.AddrFrom16([16]byte{0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88}),
				port: 53,
				want: true,
			},
			{
				name: "port_zero",
				addr: netip.AddrFrom4([4]byte{8, 8, 8, 8}),
				port: 0,
				want: false,
			},
			{
				name: "local_ipv4_interface",
				addr: localIPv4,
				port: 80,
				want: false,
			},
			{
				name: "local_ipv6_interface",
				addr: localIPv6,
				port: 80,
				want: false,
			},
			{
				name: "zoned_local_ipv6_interface",
				addr: localIPv6.WithZone("eth0"),
				port: 80,
				want: false,
			},
			{
				name: "ipv4_loopback_127_0_0_1",
				addr: netip.AddrFrom4([4]byte{127, 0, 0, 1}),
				port: 8080,
				want: allowLoopback,
			},
			{
				name: "ipv4_loopback_127_0_0_11_dns",
				addr: netip.AddrFrom4([4]byte{127, 0, 0, 11}),
				port: 53,
				want: allowLoopback,
			},
			{
				name: "ipv6_loopback",
				addr: header.IPv6Loopback,
				port: 8080,
				want: allowLoopback,
			},
			{
				name: "ipv4_unspecified",
				addr: header.IPv4Any,
				port: 80,
				want: false,
			},
			{
				name: "ipv6_unspecified",
				addr: header.IPv6Any,
				port: 80,
				want: false,
			},
			{
				name: "ipv4_broadcast",
				addr: header.IPv4Broadcast,
				port: 80,
				want: false,
			},
			{
				name: "ipv4_current_network_0_0_0_1",
				addr: netip.AddrFrom4([4]byte{0, 0, 0, 1}),
				port: 80,
				want: false,
			},
			{
				name: "ipv4_cloud_metadata_link_local",
				addr: netip.AddrFrom4([4]byte{169, 254, 169, 254}),
				port: 80,
				want: false,
			},
			{
				name: "ipv4_multicast",
				addr: netip.AddrFrom4([4]byte{224, 0, 0, 1}),
				port: 80,
				want: false,
			},
			{
				name: "ipv6_link_local_unicast",
				addr: netip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
				port: 80,
				want: false,
			},
			{
				name: "ipv6_multicast",
				addr: netip.AddrFrom16([16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
				port: 80,
				want: false,
			},
			{
				name: "empty_addr",
				addr: netip.Addr{},
				port: 80,
				want: false,
			},
			{
				name: "ipv4_mapped_ipv6_public",
				addr: netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8}),
				port: 53,
				want: true,
			},
			{
				name: "ipv4_mapped_ipv6_loopback",
				addr: netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}),
				port: 8080,
				want: allowLoopback,
			},
			{
				name: "ipv4_mapped_ipv6_local_interface",
				addr: netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 100}),
				port: 80,
				want: false,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if got := filter.Allows(tc.addr, tc.port); got != tc.want {
					t.Errorf("Allows(%s, %d) = %v, want %v (allowLoopback=%v)", tc.addr, tc.port, got, tc.want, allowLoopback)
				}
			})
		}
	}
}

func TestNilFilterRejectsAll(t *testing.T) {
	var f *Filter
	if f.Allows(netip.AddrFrom4([4]byte{8, 8, 8, 8}), 80) {
		t.Errorf("nil Filter.Allows() = true, want false")
	}
	if f.AllowsAddr(netip.AddrFrom4([4]byte{8, 8, 8, 8})) {
		t.Errorf("nil Filter.AllowsAddr() = true, want false")
	}
	if f.AllowsLoopback() {
		t.Errorf("nil Filter.AllowsLoopback() = true, want false")
	}
}

func TestAllowsAddr(t *testing.T) {
	localIPv4 := netip.MustParseAddr("192.168.1.100")
	filter, err := New(Options{LocalAddrs: []net.IP{localIPv4.AsSlice()}})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	for _, tc := range []struct {
		name string
		addr netip.Addr
		want bool
	}{
		{name: "public_ipv4", addr: netip.AddrFrom4([4]byte{8, 8, 8, 8}), want: true},
		{name: "private_ipv4", addr: netip.AddrFrom4([4]byte{10, 0, 2, 2}), want: true},
		{name: "local_interface", addr: localIPv4, want: false},
		{name: "loopback", addr: netip.AddrFrom4([4]byte{127, 0, 0, 1}), want: false},
		{name: "metadata_server", addr: netip.AddrFrom4([4]byte{169, 254, 169, 254}), want: false},
		{name: "multicast", addr: netip.AddrFrom4([4]byte{224, 0, 0, 1}), want: false},
		{name: "broadcast", addr: header.IPv4Broadcast, want: false},
		{name: "unspecified", addr: header.IPv4Any, want: false},
		{name: "current_network_last", addr: netip.AddrFrom4([4]byte{0, 255, 255, 255}), want: false},
		{name: "after_current_network", addr: netip.AddrFrom4([4]byte{1, 0, 0, 0}), want: true},
		{name: "ipv6_link_local", addr: netip.AddrFrom16([16]byte{0xfe, 0x80, 15: 1}), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := filter.AllowsAddr(tc.addr); got != tc.want {
				t.Errorf("AllowsAddr(%s) = %t, want %t", tc.addr, got, tc.want)
			}
		})
	}
}
