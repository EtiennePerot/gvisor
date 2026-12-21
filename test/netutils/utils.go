// Copyright 2025 The gVisor Authors.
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

// Package netutils provides network utility functions for tests.
package netutils

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

// ListenUDP listens on a UDP port and returns nil if the first read from that
// port is successful.
func ListenUDP(ctx context.Context, port uint16, ipv6 bool) error {
	_, err := ListenUDPFrom(ctx, port, ipv6)
	return err
}

// ListenUDPFrom listens on a UDP port and returns the sender's UDP address if
// the first read from that port is successful.
func ListenUDPFrom(ctx context.Context, port uint16, ipv6 bool) (netip.AddrPort, error) {
	localAddr := net.UDPAddr{
		Port: int(port),
	}
	conn, err := net.ListenUDP(UDPNetwork(ipv6), &localAddr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer conn.Close()

	type result struct {
		remoteAddr netip.AddrPort
		err        error
	}

	// The read must be able to finish after cancellation stops the receiver.
	ch := make(chan result, 1)
	go func() {
		_, remoteAddr, err := conn.ReadFromUDPAddrPort([]byte{0})
		ch <- result{remoteAddr, err}
	}()

	select {
	case res := <-ch:
		return res.remoteAddr, res.err
	case <-ctx.Done():
		return netip.AddrPort{}, fmt.Errorf("timed out reading from %s: %w", &localAddr, ctx.Err())
	}
}

// SendUDPLoop sends 1 byte UDP packets repeatedly to the IP and port specified
// over a duration.
func SendUDPLoop(ctx context.Context, ip netip.Addr, port uint16, ipv6 bool) error {
	remote := netip.AddrPortFrom(ip, port)
	conn, err := net.DialUDP(UDPNetwork(ipv6), nil, net.UDPAddrFromAddrPort(remote))
	if err != nil {
		return err
	}
	defer conn.Close()

	for {
		// This may return an error (connection refused) if the remote
		// hasn't started listening yet or they're dropping our
		// packets. So we ignore Write errors and depend on the remote
		// to report a failure if it doesn't get a packet it needs.
		conn.Write([]byte{0})
		select {
		case <-ctx.Done():
			// Being cancelled or timing out isn't an error, as we
			// cannot tell with UDP whether we succeeded.
			return nil
		// Continue looping.
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// ListenTCP listens for connections on a TCP port, and returns nil if a
// connection is established.
func ListenTCP(ctx context.Context, port uint16, ipv6 bool) error {
	_, err := ListenTCPFrom(ctx, port, ipv6)
	return err
}

// ListenTCPFrom listens for connections on a TCP port, and returns the remote
// TCP address if a connection is established.
func ListenTCPFrom(ctx context.Context, port uint16, ipv6 bool) (netip.AddrPort, error) {
	localAddr := net.TCPAddr{
		Port: int(port),
	}

	// Starts listening on port.
	lConn, err := net.ListenTCP(TCPNetwork(ipv6), &localAddr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer lConn.Close()

	type result struct {
		remoteAddr netip.AddrPort
		err        error
	}

	// Accept connections on port.
	// The accept must be able to finish after cancellation stops the receiver.
	ch := make(chan result, 1)
	go func() {
		conn, err := lConn.AcceptTCP()
		var remoteAddr netip.AddrPort
		if err == nil {
			remoteAddr = conn.RemoteAddr().(*net.TCPAddr).AddrPort()
			conn.Close()
		}
		ch <- result{remoteAddr, err}
	}()

	select {
	case res := <-ch:
		return res.remoteAddr, res.err
	case <-ctx.Done():
		return netip.AddrPort{}, fmt.Errorf("timed out waiting for a connection at %s: %w", &localAddr, ctx.Err())
	}
}

// ConnectTCP connects to the given IP and port from an ephemeral local address.
func ConnectTCP(ctx context.Context, ip netip.Addr, port uint16, ipv6 bool) error {
	contAddr := netip.AddrPortFrom(ip, port)
	// The container may not be listening when we first connect, so retry
	// upon error.
	callback := func() error {
		var d net.Dialer
		conn, err := d.DialTCP(ctx, TCPNetwork(ipv6), netip.AddrPort{}, contAddr)
		if conn != nil {
			conn.Close()
		}
		return err
	}
	if err := testutil.PollContext(ctx, callback); err != nil {
		return fmt.Errorf("timed out waiting to connect IP on port %v, most recent error: %w", port, err)
	}

	return nil
}

// LocalAddrs returns a list of local network interface addresses. When ipv6 is
// true, only IPv6 addresses are returned. Otherwise only IPv4 addresses are
// returned.
func LocalAddrs(ipv6 bool) ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	return interfaceAddrs(addrs, ipv6)
}

// GetInterfaceName returns the name of the interface other than loopback.
func GetInterfaceName() (string, bool) {
	iface, ok := GetNonLoopbackInterface()
	if !ok {
		return "", false
	}
	return iface.Name, true
}

// GetInterfaceAddrs returns a list of IP addresses for the non-loopback
// interface. When ipv6 is true, only IPv6 addresses are returned.
func GetInterfaceAddrs(ipv6 bool) ([]netip.Addr, error) {
	iface, ok := GetNonLoopbackInterface()
	if !ok {
		return nil, errors.New("no non-loopback interface found")
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}

	return interfaceAddrs(addrs, ipv6)
}

func interfaceAddrs(addrs []net.Addr, ipv6 bool) ([]netip.Addr, error) {
	ips := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			return nil, fmt.Errorf("expected a network prefix for interface address %v, got %T", addr, addr)
		}
		ip, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			return nil, fmt.Errorf("invalid IP in interface address %v", addr)
		}
		ip = ip.Unmap()
		if ip.Is6() == ipv6 {
			ips = append(ips, ip)
		}
	}
	return ips, nil
}

// GetNonLoopbackInterface returns a non-loopback interface.
func GetNonLoopbackInterface() (net.Interface, bool) {
	if interfaces, err := net.Interfaces(); err == nil {
		for _, intf := range interfaces {
			if intf.Name != "lo" {
				return intf, true
			}
		}
	}
	return net.Interface{}, false
}

// Htons converts a uint16 from host byte order to network byte order.
func Htons(x uint16) uint16 {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, x)
	return binary.LittleEndian.Uint16(buf)
}

// LocalIP returns the local IP address.
func LocalIP(ipv6 bool) netip.Addr {
	if ipv6 {
		return netip.IPv6Loopback()
	}
	return netip.MustParseAddr("127.0.0.1")
}

// NowhereIP returns an IP address that should not be routable.
func NowhereIP(ipv6 bool) netip.Addr {
	if ipv6 {
		return netip.MustParseAddr("2001:db8::1")
	}
	return netip.MustParseAddr("192.0.2.1")
}

// UDPNetwork returns an IPv6 or IPv6 UDP network argument to net.Dial.
func UDPNetwork(ipv6 bool) string {
	if ipv6 {
		return "udp6"
	}
	return "udp4"
}

// TCPNetwork returns an IPv6 or IPv6 TCP network argument to net.Dial.
func TCPNetwork(ipv6 bool) string {
	if ipv6 {
		return "tcp6"
	}
	return "tcp4"
}
