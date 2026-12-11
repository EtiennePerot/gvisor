// Copyright 2020 The gVisor Authors.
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

package udp_discard_mcast_source_addr_test

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/test/packetimpact/testbench"
)

var oneSecond = unix.Timeval{Sec: 1, Usec: 0}

func init() {
	testbench.Initialize(flag.CommandLine)
}

func TestDiscardsUDPPacketsWithMcastSourceAddressV4(t *testing.T) {
	dut := testbench.NewDUT(t)
	remoteFD, remotePort := dut.CreateBoundSocket(t, unix.SOCK_DGRAM, unix.IPPROTO_UDP, dut.Net.RemoteIPv4)
	defer dut.Close(t, remoteFD)
	dut.SetSockOptTimeval(t, remoteFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &oneSecond)
	conn := dut.Net.NewUDPIPv4(t, testbench.UDP{DstPort: &remotePort}, testbench.UDP{SrcPort: &remotePort})
	defer conn.Close(t)

	for _, mcastAddr := range []netip.Addr{
		netip.AddrFrom4([4]byte{224, 0, 0, 1}),
		netip.AddrFrom4([4]byte{224, 0, 0, 2}),
		netip.AddrFrom4([4]byte{224, 0, 1, 42}),
		netip.AddrFrom4([4]byte{232, 1, 2, 3}),
	} {
		t.Run(fmt.Sprintf("srcaddr=%s", mcastAddr), func(t *testing.T) {
			conn.SendIP(
				t,
				testbench.IPv4{SrcAddr: &mcastAddr},
				testbench.UDP{},
				&testbench.Payload{Bytes: []byte("test payload")},
			)

			ret, payload, errno := dut.RecvWithErrno(context.Background(), t, remoteFD, 100, 0)
			if errno != unix.EAGAIN || errno != unix.EWOULDBLOCK {
				t.Errorf("Recv got unexpected result, ret=%d, payload=%q, errno=%s", ret, payload, errno)
			}
		})
	}
}

func TestDiscardsUDPPacketsWithMcastSourceAddressV6(t *testing.T) {
	dut := testbench.NewDUT(t)
	remoteFD, remotePort := dut.CreateBoundSocket(t, unix.SOCK_DGRAM, unix.IPPROTO_UDP, dut.Net.RemoteIPv6)
	defer dut.Close(t, remoteFD)
	dut.SetSockOptTimeval(t, remoteFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &oneSecond)
	conn := dut.Net.NewUDPIPv6(t, testbench.UDP{DstPort: &remotePort}, testbench.UDP{SrcPort: &remotePort})
	defer conn.Close(t)

	for _, mcastAddr := range []netip.Addr{
		netip.AddrFrom16([16]byte{0: 0xff, 1: 0x1, 15: 0x1}),
		netip.IPv6LinkLocalAllNodes(),
		netip.IPv6LinkLocalAllRouters(),
		netip.AddrFrom16([16]byte{0: 0xff, 1: 0x1, 15: 0x42}),
		netip.AddrFrom16([16]byte{0: 0xff, 1: 0x2, 14: 0x42, 15: 0x42}),
	} {
		t.Run(fmt.Sprintf("srcaddr=%s", mcastAddr), func(t *testing.T) {
			conn.SendIPv6(
				t,
				testbench.IPv6{SrcAddr: &mcastAddr},
				testbench.UDP{},
				&testbench.Payload{Bytes: []byte("test payload")},
			)
			ret, payload, errno := dut.RecvWithErrno(context.Background(), t, remoteFD, 100, 0)
			if errno != unix.EAGAIN || errno != unix.EWOULDBLOCK {
				t.Errorf("Recv got unexpected result, ret=%d, payload=%q, errno=%s", ret, payload, errno)
			}
		})
	}
}
