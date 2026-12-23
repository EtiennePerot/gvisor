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

package stack

import (
	"testing"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

// TestSysctlWritesRejected checks that the methods that writes of
// /proc/sys/net call fail with EACCES, rather than calling the nil embedded
// inet.Stack.
func TestSysctlWritesRejected(t *testing.T) {
	var s inet.Stack = &Stack{}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"SetForwardingIPv4", func() error { return s.SetForwarding(ipv4.ProtocolNumber, true) }},
		{"SetForwardingIPv6", func() error { return s.SetForwarding(ipv6.ProtocolNumber, true) }},
		{"SetIPv6KeepAddrOnDown", func() error { return s.SetIPv6KeepAddrOnDown(true) }},
		{"TCPReceiveBufferSize", func() error {
			_, err := s.TCPReceiveBufferSize()
			return err
		}},
		{"SetTCPReceiveBufferSize", func() error { return s.SetTCPReceiveBufferSize(inet.TCPBufferSize{}) }},
		{"TCPSendBufferSize", func() error {
			_, err := s.TCPSendBufferSize()
			return err
		}},
		{"SetTCPSendBufferSize", func() error { return s.SetTCPSendBufferSize(inet.TCPBufferSize{}) }},
		{"SetTCPSACKEnabled", func() error { return s.SetTCPSACKEnabled(true) }},
		{"SetTCPRecovery", func() error { return s.SetTCPRecovery(inet.TCP_RACK_LOSS_DETECTION) }},
		{"SetAllowExternalLoopbackTraffic", func() error { return s.SetAllowExternalLoopbackTraffic(ipv4.ProtocolNumber, true) }},
		{"SetPortRange", func() error { return s.SetPortRange(40000, 50000) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !linuxerr.Equals(linuxerr.EACCES, err) {
				t.Errorf("got error %v, want %v", err, linuxerr.EACCES)
			}
		})
	}
}
