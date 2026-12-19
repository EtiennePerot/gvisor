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

package tcp

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestListenerShrinkingBacklogUsesCookies(t *testing.T) {
	// Bound waits with real time, but do not advance the stack's clock. This
	// keeps SYN-ACK retransmissions and handshake expiry out of this test.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	link := channel.New(16, 1500, "")
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})

	// Exercise backlog-based cookie selection, not unconditional cookies.
	alwaysUseSynCookies := tcpip.TCPAlwaysUseSynCookies(false)
	if err := s.SetTransportProtocolOption(ProtocolNumber, &alwaysUseSynCookies); err != nil {
		t.Fatalf("SetTransportProtocolOption(TCPAlwaysUseSynCookies=false): %v", err)
	}

	const (
		nicID       tcpip.NICID = 1
		listenPort  uint16      = 8080
		cookiePort  uint16      = 40002
		cookieSeq   uint32      = 200
		initialSize             = 4
		reducedSize             = 2
	)
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := netip.AddrFrom4([4]byte{192, 0, 2, 2})

	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(local, 24),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	var wq waiter.Queue
	endpoint, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	listener := endpoint.(*Endpoint)
	t.Cleanup(listener.Close)

	if err := listener.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	// Endpoint.Listen takes the accept queue capacity directly. The SYN
	// backlog is one less; the syscall layer's backlog adjustment is not used.
	if err := listener.Listen(initialSize); err != nil {
		t.Fatalf("Listen(%d): %v", initialSize, err)
	}

	entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)

	send := func(port uint16, flags header.TCPFlags, seq, ack uint32) {
		t.Helper()
		b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(ProtocolNumber),
			SrcAddr:     remote,
			DstAddr:     local,
		})
		ip.SetChecksum(^ip.CalculateChecksum())

		tcp := header.TCP(b[header.IPv4MinimumSize:])
		tcp.Encode(&header.TCPFields{
			SrcPort:    port,
			DstPort:    listenPort,
			SeqNum:     seq,
			AckNum:     ack,
			DataOffset: header.TCPMinimumSize,
			Flags:      flags,
			WindowSize: 65535,
		})
		pseudo := header.PseudoHeaderChecksum(ProtocolNumber, remote, local, header.TCPMinimumSize)
		tcp.SetChecksum(^tcp.CalculateChecksum(pseudo))

		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(b),
		})
		defer pkt.DecRef()
		link.InjectInbound(ipv4.ProtocolNumber, pkt)
	}

	readSYNACK := func(port uint16, ack uint32) uint32 {
		t.Helper()
		pkt := link.ReadContext(ctx)
		if pkt == nil {
			t.Fatalf("no SYN-ACK for port %d: %v", port, ctx.Err())
		}
		defer pkt.DecRef()

		b := pkt.TransportHeader().Slice()
		if len(b) < header.TCPMinimumSize {
			t.Fatalf("TCP header length = %d, want at least %d", len(b), header.TCPMinimumSize)
		}
		h := header.TCP(b)
		if h.SourcePort() != listenPort ||
			h.DestinationPort() != port ||
			h.Flags() != header.TCPFlagSyn|header.TCPFlagAck ||
			h.AckNumber() != ack {
			t.Fatalf("packet src=%d dst=%d flags=%v ACK=%d, want src=%d dst=%d SYN-ACK ACK=%d",
				h.SourcePort(), h.DestinationPort(), h.Flags(), h.AckNumber(),
				listenPort, port, ack)
		}
		return h.SequenceNumber()
	}

	type listenerState struct {
		capacity        int
		pending         int
		accepted        int
		cookiesSent     uint64
		cookiesReceived uint64
	}
	snapshot := func() listenerState {
		// A SYN-ACK becomes observable before handleListenSegment finishes
		// updating pendingEndpoints or its cookie statistics. After reading
		// that packet, take mu to wait for the handling critical section.
		listener.mu.Lock()
		defer listener.mu.Unlock()
		listener.acceptMu.Lock()
		defer listener.acceptMu.Unlock()
		return listenerState{
			capacity:        listener.acceptQueue.capacity,
			pending:         len(listener.acceptQueue.pendingEndpoints),
			accepted:        listener.acceptQueue.endpoints.Len(),
			cookiesSent:     s.Stats().TCP.ListenOverflowSynCookieSent.Value(),
			cookiesReceived: s.Stats().TCP.ListenOverflowSynCookieRcvd.Value(),
		}
	}
	checkState := func(stage string, want listenerState) {
		t.Helper()
		if got := snapshot(); got != want {
			t.Fatalf("%s: listener state = %+v, want %+v", stage, got, want)
		}
	}

	checkState("initial listener", listenerState{capacity: initialSize})

	// Leave two distinct connections in SYN-RCVD without sending their ACKs.
	for _, port := range []uint16{40000, 40001} {
		send(port, header.TCPFlagSyn, 100, 0)
		_ = readSYNACK(port, 101)
	}
	checkState("before shrinking", listenerState{
		capacity: initialSize,
		pending:  2,
	})

	if err := listener.Listen(reducedSize); err != nil {
		t.Fatalf("Listen(%d): %v", reducedSize, err)
	}
	checkState("after shrinking", listenerState{
		capacity: reducedSize,
		pending:  2,
	})

	// The two existing handshakes exceed the reduced SYN backlog of one.
	// A new SYN must use a cookie instead of allocating a third pending slot.
	send(cookiePort, header.TCPFlagSyn, cookieSeq, 0)
	cookie := readSYNACK(cookiePort, cookieSeq+1)
	checkState("after cookie SYN-ACK", listenerState{
		capacity:    reducedSize,
		pending:     2,
		cookiesSent: 1,
	})

	// A valid cookie ACK must still establish a connection even though the
	// pending SYN queue exceeds its new limit; the accept queue is empty.
	send(cookiePort, header.TCPFlagAck, cookieSeq+1, cookie+1)
	for {
		var peer tcpip.FullAddress
		accepted, _, err := listener.Accept(&peer)
		if err == nil {
			t.Cleanup(accepted.Close)
			if peer.Addr != remote || peer.Port != cookiePort {
				t.Fatalf("accepted peer = %+v, want address %v and port %d", peer, remote, cookiePort)
			}
			if got, want := accepted.State(), uint32(StateEstablished); got != want {
				t.Fatalf("accepted endpoint state = %d, want %d", got, want)
			}
			checkState("after accepting cookie connection", listenerState{
				capacity:        reducedSize,
				pending:         2,
				cookiesSent:     1,
				cookiesReceived: 1,
			})
			return
		}
		if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
			t.Fatalf("Accept: %v", err)
		}
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatalf("cookie ACK did not establish a connection: %v", ctx.Err())
		}
	}
}

// TestListenerOnSetReceiveBufferSizePublishesAtomically verifies that
// OnSetReceiveBufferSize commits the new buffer size once via its set callback
// while holding e.mu and e.rcvQueueMu alongside UserDisabled, and that
// SocketOptions.SetReceiveBufferSize performs no second outer store.
func TestListenerOnSetReceiveBufferSizePublishesAtomically(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	link := channel.New(16, 1500, "")
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})

	const (
		nicID          tcpip.NICID = 1
		listenPort     uint16      = 8080
		clientSeq      uint32      = 100
		defaultBufSize             = 64 << 10
		raisedBufSize              = 4 << 20
		reducedBufSize             = 256 << 10
		maxBufSize                 = 32 << 20
	)
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := netip.AddrFrom4([4]byte{192, 0, 2, 2})

	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if err := s.SetTransportProtocolOption(ProtocolNumber, &moderate); err != nil {
		t.Fatalf("SetTransportProtocolOption(TCPModerateReceiveBufferOption): %v", err)
	}
	bufRange := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     MinBufferSize,
		Default: defaultBufSize,
		Max:     maxBufSize,
	}
	if err := s.SetTransportProtocolOption(ProtocolNumber, &bufRange); err != nil {
		t.Fatalf("SetTransportProtocolOption(TCPReceiveBufferSizeRangeOption): %v", err)
	}

	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(local, 24),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	var wq waiter.Queue
	endpoint, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	listener := endpoint.(*Endpoint)
	t.Cleanup(listener.Close)

	if err := listener.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := listener.Listen(4); err != nil {
		t.Fatalf("Listen: %v", err)
	}

	// Verify OnSetReceiveBufferSize invokes set exactly once while holding
	// listener.mu and listener.rcvQueueMu with UserDisabled already set, so a
	// concurrent childReceiveBufferSettings() reader blocks until the new size
	// is committed and never observes a torn (defaultBufSize, locked=true) pair.
	inSet := make(chan struct{})
	proceed := make(chan struct{})
	setterDone := make(chan struct{})
	var (
		setCalls    int
		committedSz int64
		muHeld      bool
	)
	go func() {
		defer close(setterDone)
		listener.OnSetReceiveBufferSize(raisedBufSize, func(sz int64) {
			setCalls++
			committedSz = sz
			if listener.mu.TryLock() {
				listener.mu.Unlock()
			} else {
				muHeld = true
			}
			close(inSet)
			<-proceed
			listener.ops.SetReceiveBufferSize(sz, false /* notify */)
		})
	}()

	<-inSet
	type bufSettings struct {
		size   int64
		locked bool
	}
	readerDone := make(chan bufSettings, 1)
	go func() {
		sz, locked := listener.childReceiveBufferSettings()
		readerDone <- bufSettings{size: sz, locked: locked}
	}()
	// Confirm childReceiveBufferSettings blocks on rcvQueueMu while set is paused.
	select {
	case got := <-readerDone:
		t.Fatalf("childReceiveBufferSettings returned %+v while OnSetReceiveBufferSize held rcvQueueMu", got)
	case <-time.After(10 * time.Millisecond):
	}
	close(proceed)
	<-setterDone
	if got := <-readerDone; got != (bufSettings{size: raisedBufSize, locked: true}) {
		t.Fatalf("childReceiveBufferSettings() = %+v, want {size:%d locked:true}", got, raisedBufSize)
	}
	if setCalls != 1 || committedSz != raisedBufSize || !muHeld {
		t.Fatalf("OnSetReceiveBufferSize commit = {calls:%d sz:%d muHeld:%t}, want {calls:1 sz:%d muHeld:true}",
			setCalls, committedSz, muHeld, raisedBufSize)
	}

	send := func(clientPort uint16, flags header.TCPFlags, seq, ack uint32, opts []byte) {
		t.Helper()
		tcpLen := header.TCPMinimumSize + len(opts)
		b := make([]byte, header.IPv4MinimumSize+tcpLen)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(ProtocolNumber),
			SrcAddr:     remote,
			DstAddr:     local,
		})
		ip.SetChecksum(^ip.CalculateChecksum())

		tcpHdr := header.TCP(b[header.IPv4MinimumSize:])
		tcpHdr.Encode(&header.TCPFields{
			SrcPort:    clientPort,
			DstPort:    listenPort,
			SeqNum:     seq,
			AckNum:     ack,
			DataOffset: uint8(tcpLen),
			Flags:      flags,
			WindowSize: 65535,
		})
		copy(b[header.IPv4MinimumSize+header.TCPMinimumSize:], opts)
		pseudo := header.PseudoHeaderChecksum(ProtocolNumber, remote, local, uint16(tcpLen))
		tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(pseudo))

		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(b),
		})
		defer pkt.DecRef()
		link.InjectInbound(ipv4.ProtocolNumber, pkt)
	}

	entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)

	connectAndCheck := func(clientPort uint16, wantBufSize int64) {
		t.Helper()
		var synOpts [4]byte
		synOpts[0] = header.TCPOptionNOP
		header.EncodeWSOption(4, synOpts[1:])
		send(clientPort, header.TCPFlagSyn, clientSeq, 0, synOpts[:])

		pkt := link.ReadContext(ctx)
		if pkt == nil {
			t.Fatalf("port %d: no SYN-ACK received: %v", clientPort, ctx.Err())
		}
		defer pkt.DecRef()

		h := header.TCP(pkt.TransportHeader().Slice())
		if got, want := h.Flags(), header.TCPFlagSyn|header.TCPFlagAck; got != want {
			t.Fatalf("port %d: SYN-ACK flags = %v, want %v", clientPort, got, want)
		}
		rcvdOpts := header.ParseSynOptions(h.Options(), true /* isAck */)
		if wantWS := FindWndScale(seqnum.Size(wantBufSize)); rcvdOpts.WS != wantWS {
			t.Fatalf("port %d: SYN-ACK window scale = %d, want %d (buffer size %d)", clientPort, rcvdOpts.WS, wantWS, wantBufSize)
		}

		send(clientPort, header.TCPFlagAck, clientSeq+1, h.SequenceNumber()+1, nil)
		var accepted tcpip.Endpoint
		for {
			accepted, _, err = listener.Accept(nil)
			if err == nil {
				break
			}
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("port %d: Accept: %v", clientPort, err)
			}
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatalf("port %d: timed out waiting for Accept: %v", clientPort, ctx.Err())
			}
		}
		t.Cleanup(accepted.Close)

		if got := accepted.SocketOptions().GetReceiveBufferSize(); got != wantBufSize {
			t.Fatalf("port %d: accepted receive buffer size = %d, want %d", clientPort, got, wantBufSize)
		}
		childEP := accepted.(*Endpoint)
		childEP.rcvQueueMu.Lock()
		disabled := childEP.RcvAutoParams.Disabled
		childUserDisabled := childEP.RcvAutoParams.UserDisabled
		childEP.rcvQueueMu.Unlock()
		if !disabled || !childUserDisabled {
			t.Fatalf("port %d: accepted RcvAutoParams = {Disabled: %t, UserDisabled: %t}, want both true", clientPort, disabled, childUserDisabled)
		}
	}

	connectAndCheck(40000, raisedBufSize)
	listener.SocketOptions().SetReceiveBufferSize(reducedBufSize, true /* notify */)
	connectAndCheck(40001, reducedBufSize)
}
