// Copyright 2024 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package veth_test

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/veth"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestSetLinkAddress(t *testing.T) {
	addrs := []tcpip.LinkAddress{"abc", "def"}
	e, e2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer e.Close()
	defer e2.Close()
	for _, addr := range addrs {
		e.SetLinkAddress(addr)

		if want, v := addr, e.LinkAddress(); want != v {
			t.Errorf("LinkAddress() = %v, want %v", v, want)
		}
	}
}

type testNetworkDispatcher struct {
	ch chan *stack.PacketBuffer
	wg *sync.WaitGroup
}

func (d *testNetworkDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.ch <- pkt.Clone()
	d.wg.Wait()
}

func (*testNetworkDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	panic("not implemented")
}

func TestWritePacket(t *testing.T) {
	const (
		localLinkAddr  = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x06")
		remoteLinkAddr = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x07")

		netProto = 55
		nicID    = 5
	)

	veth1, veth2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	veth1.SetLinkAddress(localLinkAddr)
	veth2.SetLinkAddress(remoteLinkAddr)

	s := stack.New(stack.Options{})
	if err := s.CreateNIC(nicID, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
	}

	var wg sync.WaitGroup
	sink := &testNetworkDispatcher{ch: make(chan *stack.PacketBuffer, 1), wg: &wg}
	veth2Ethernet := ethernet.New(veth2)
	veth2Ethernet.Attach(sink)

	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err != nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _): %s", nicID, remoteLinkAddr, err)
	}
	pkt := <-sink.ch
	if pkt == nil {
		t.Fatal("expected to read a packet")
	}

	eth := header.Ethernet(pkt.LinkHeader().Slice())
	pkt.DecRef()
	if got := eth.SourceAddress(); got != localLinkAddr {
		t.Errorf("got eth.SourceAddress() = %s, want = %s", got, localLinkAddr)
	}
	if got := eth.DestinationAddress(); got != remoteLinkAddr {
		t.Errorf("got eth.DestinationAddress() = %s, want = %s", got, remoteLinkAddr)
	}
	if got := eth.Type(); got != netProto {
		t.Errorf("got eth.Type() = %d, want = %d", got, netProto)
	}
}

func TestVethOverflows(t *testing.T) {
	const (
		localLinkAddr  = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x06")
		remoteLinkAddr = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x07")

		netProto = 55
		nicID    = 5
	)

	backlogSize := uint32(1)
	veth1, veth2 := veth.NewPair(1500, backlogSize)
	veth1.SetLinkAddress(localLinkAddr)
	veth2.SetLinkAddress(remoteLinkAddr)

	s := stack.New(stack.Options{})
	if err := s.CreateNIC(nicID, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	// Use a unbuffered channel in the dispatcher so that the received packet won't be processed.
	sink := &testNetworkDispatcher{ch: make(chan *stack.PacketBuffer), wg: &wg}
	veth2Ethernet := ethernet.New(veth2)
	veth2Ethernet.Attach(sink)

	// Send 3 packets, the first packet will be blocked at the sink's channel, the
	// second packet will be waiting at the veth device's backlog queue, the third
	// packet will be rejected since it overflows the backlog queue.
	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err != nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _): %s", nicID, remoteLinkAddr, err)
	}
	firstPkt := <-sink.ch
	defer firstPkt.DecRef()
	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err != nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _): %s", nicID, remoteLinkAddr, err)
	}
	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err == nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _) got: %v, want: %v", nicID, remoteLinkAddr, err, &tcpip.ErrNoBufferSpace{})
	}
	wg.Done()
	pkt := <-sink.ch
	if pkt == nil {
		t.Fatal("expected to read a packet")
	}
	pkt.DecRef()
}

func TestDestroyDevices(t *testing.T) {
	const (
		vethFirstID  = 5
		vethSecondID = 6
	)

	veth1, veth2 := veth.NewPair(1500, veth.DefaultBacklogSize)

	s1 := stack.New(stack.Options{})
	if err := s1.CreateNIC(vethFirstID, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", vethFirstID, err)
	}

	s2 := stack.New(stack.Options{})
	if err := s2.CreateNIC(vethSecondID, ethernet.New(veth2)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", vethSecondID, err)
	}

	s1.RemoveNIC(vethFirstID)
	timeout := time.Millisecond
	for s2.HasNIC(vethSecondID) && timeout < 5*time.Second {
		time.Sleep(timeout)
		timeout += timeout
	}
	if s2.HasNIC(vethSecondID) {
		t.Fatalf("veth2 hasn't been destroyed")
	}
}

func TestMTU(t *testing.T) {
	mtus := []uint32{100, 200}
	e, e2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer e.Close()
	defer e2.Close()
	for _, mtu := range mtus {
		e.SetMTU(mtu)

		if want, v := mtu, e.MTU(); want != v {
			t.Errorf("MTU() = %v, want %v", v, want)
		}
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}

// TestVethPauseResumeAfterClose checks that Pause, Resume, and Wait return
// after Close, and that Resume does not start a worker on a closed pair.
func TestVethPauseResumeAfterClose(t *testing.T) {
	veth1, veth2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	veth1.Close()
	done := make(chan struct{})
	go func() {
		veth1.Pause()
		veth2.Resume()
		veth2.Pause()
		veth1.Resume()
		veth1.Wait()
		veth2.Wait()
		close(done)
	}()
	waitDone(t, done, "Pause, Resume, or Wait after Close")
}

// TestVethConcurrentClose checks that Close on both ends at the same time
// returns and releases the queued packets.
func TestVethConcurrentClose(t *testing.T) {
	for range 16 {
		a, b := veth.NewPair(1500, 8)
		a.Pause()
		for i := byte(1); i <= 4; i++ {
			if err := writeByte(a, i); err != nil {
				t.Fatalf("writeByte(%d) = %v", i, err)
			}
		}
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			a.Close()
		}()
		go func() {
			defer wg.Done()
			b.Close()
		}()
		go func() {
			wg.Wait()
			close(done)
		}()
		waitDone(t, done, "concurrent Close")
	}
}

// TestVethPauseKeepsQueuedPackets checks that a paused pair queues packets up
// to its backlog size and delivers them in order after Resume. It pauses and
// resumes both ends, as Stack.Pause and Stack.Resume do when both ends are
// NICs of one stack.
func TestVethPauseKeepsQueuedPackets(t *testing.T) {
	const backlogSize = 4
	a, b := veth.NewPair(1500, backlogSize)
	defer closeAndWait(a)
	d := newGatedDispatcher()
	d.openGate()
	b.Attach(d)

	for round := byte(0); round < 2; round++ {
		a.Pause()
		b.Pause()
		var want []byte
		for i := byte(1); i <= backlogSize; i++ {
			v := round*backlogSize + i
			if err := writeByte(a, v); err != nil {
				t.Fatalf("round %d: writeByte(%d) = %v", round, v, err)
			}
			want = append(want, v)
		}
		if err := writeByte(a, 0xff); err == nil {
			t.Fatalf("round %d: writeByte on a full queue = nil, want ErrNoBufferSpace", round)
		}
		// The worker is stopped, so nothing is delivered while the pair is
		// paused.
		time.Sleep(10 * time.Millisecond)
		before := d.delivered()
		if len(before) != int(round)*backlogSize {
			t.Fatalf("round %d: delivered = %v before Resume, want %d packets", round, before, int(round)*backlogSize)
		}
		a.Resume()
		b.Resume()
		waitDelivered(t, d, append(before, want...))
	}
}

// TestVethPauseWaitsForDelivery checks that Pause does not return while the
// worker delivers a packet, and that the packets queued behind that packet
// stay in the queue until Resume.
func TestVethPauseWaitsForDelivery(t *testing.T) {
	a, b := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer closeAndWait(a)
	d := newGatedDispatcher()
	defer d.openGate()
	b.Attach(d)
	if err := writeByte(a, 1); err != nil {
		t.Fatalf("writeByte(1) = %v", err)
	}
	waitEntered(t, d)
	for i := byte(2); i <= 4; i++ {
		if err := writeByte(a, i); err != nil {
			t.Fatalf("writeByte(%d) = %v", i, err)
		}
	}

	done := make(chan struct{})
	go func() {
		a.Pause()
		close(done)
	}()
	// Pause stops the worker before it waits, so the worker does not take
	// packet 2 after the gate opens.
	waitForPauseToWait(t)
	select {
	case <-done:
		t.Fatal("Pause returned while the worker delivered a packet")
	default:
	}
	d.openGate()
	waitDone(t, done, "Pause")
	if got, want := d.delivered(), []byte{1}; !bytes.Equal(got, want) {
		t.Fatalf("delivered after Pause = %v, want %v", got, want)
	}
	a.Resume()
	waitDelivered(t, d, []byte{1, 2, 3, 4})
}

// TestVethCloseWhileDelivering checks that Close returns and discards the
// queued packets while the worker delivers a packet, and that Pause and Wait
// return only after that delivery ends.
func TestVethCloseWhileDelivering(t *testing.T) {
	a, b := veth.NewPair(1500, veth.DefaultBacklogSize)
	d := newGatedDispatcher()
	defer d.openGate()
	b.Attach(d)
	if err := writeByte(a, 1); err != nil {
		t.Fatalf("writeByte(1) = %v", err)
	}
	waitEntered(t, d)
	for i := byte(2); i <= 4; i++ {
		if err := writeByte(a, i); err != nil {
			t.Fatalf("writeByte(%d) = %v", i, err)
		}
	}

	closeDone := make(chan struct{})
	go func() {
		b.Close()
		close(closeDone)
	}()
	waitDone(t, closeDone, "Close")
	if err := writeByte(a, 5); err != nil {
		t.Fatalf("writeByte after Close = %v, want nil", err)
	}

	waitReturned := make(chan struct{})
	go func() {
		b.Wait()
		close(waitReturned)
	}()
	pauseDone := make(chan struct{})
	go func() {
		a.Pause()
		close(pauseDone)
	}()
	select {
	case <-waitReturned:
		t.Fatal("Wait returned while the worker delivered a packet")
	case <-pauseDone:
		t.Fatal("Pause returned while the worker delivered a packet")
	case <-time.After(10 * time.Millisecond):
	}
	d.openGate()
	waitDone(t, waitReturned, "Wait")
	waitDone(t, pauseDone, "Pause")
	a.Resume()
	if got, want := d.delivered(), []byte{1}; !bytes.Equal(got, want) {
		t.Fatalf("delivered = %v, want %v", got, want)
	}
}

// TestVethPauseSaveResume checks that a pair paused for save delivers its
// queued packets after Resume, and that a loaded pair drops packets, does not
// start a worker on Resume, and can be paused, resumed, and closed.
func TestVethPauseSaveResume(t *testing.T) {
	a, b := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer closeAndWait(a)
	a.Pause()
	for i := byte(1); i <= 3; i++ {
		if err := writeByte(a, i); err != nil {
			t.Fatalf("writeByte(%d) = %v", i, err)
		}
	}
	saved := [2]*veth.Endpoint{a, b}
	var buf bytes.Buffer
	if _, err := state.Save(t.Context(), &buf, &saved); err != nil {
		t.Fatalf("state.Save failed: %v", err)
	}
	d := newGatedDispatcher()
	d.openGate()
	b.Attach(d)
	a.Resume()
	waitDelivered(t, d, []byte{1, 2, 3})

	for _, resume := range []bool{false, true} {
		var loaded [2]*veth.Endpoint
		if _, err := state.Load(t.Context(), bytes.NewReader(buf.Bytes()), &loaded); err != nil {
			t.Fatalf("state.Load failed: %v", err)
		}
		done := make(chan struct{})
		go func() {
			loaded[1].Pause()
			if resume {
				loaded[0].Resume()
				// No worker runs on a loaded pair, so Wait returns
				// before Close.
				loaded[0].Wait()
			}
			if _, ok := writeByte(loaded[0], 4).(*tcpip.ErrNoBufferSpace); !ok {
				t.Errorf("resume=%t: writeByte on the loaded pair succeeded, want ErrNoBufferSpace", resume)
			}
			loaded[0].Close()
			loaded[0].Wait()
			close(done)
		}()
		waitDone(t, done, fmt.Sprintf("resume=%t: Pause, Resume, Close, or Wait on the loaded pair", resume))
	}
}

// TestStackPauseResumeVeth checks that Stack.Pause stops the worker of a veth
// NIC, also through a wrapper endpoint, and that Stack.Resume delivers the
// packets that were queued while the stack was paused.
func TestStackPauseResumeVeth(t *testing.T) {
	const (
		nicID          = 1
		netProto       = 55
		remoteLinkAddr = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x07")
	)
	veth1, veth2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	veth2.SetLinkAddress(remoteLinkAddr)
	s := stack.New(stack.Options{})
	defer s.Destroy()
	if err := s.CreateNIC(nicID, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
	}
	d := newGatedDispatcher()
	d.openGate()
	ethernet.New(veth2).Attach(d)

	s.Pause()
	for i := byte(1); i <= 3; i++ {
		if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.MakeWithData([]byte{i})); err != nil {
			t.Fatalf("WritePacketToRemote(%d) = %s", i, err)
		}
	}
	// The worker is stopped, so nothing is delivered while the stack is
	// paused.
	time.Sleep(10 * time.Millisecond)
	if got := d.delivered(); len(got) != 0 {
		t.Fatalf("delivered while paused = %v, want none", got)
	}

	s.Resume()
	waitDelivered(t, d, []byte{1, 2, 3})
}

// TestStackPauseResumeBothVethEnds checks that Stack.Pause and Stack.Resume
// return when both ends of a veth pair are NICs of the stack, also when a NIC
// is removed while the stack is paused.
func TestStackPauseResumeBothVethEnds(t *testing.T) {
	veth1, veth2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	s := stack.New(stack.Options{})
	if err := s.CreateNIC(1, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(1, _): %s", err)
	}
	if err := s.CreateNIC(2, ethernet.New(veth2)); err != nil {
		t.Fatalf("s.CreateNIC(2, _): %s", err)
	}
	done := make(chan struct{})
	go func() {
		for range 2 {
			s.Pause()
			s.Resume()
		}
		// Removing a NIC closes the pair. Resume must still return.
		s.Pause()
		if err := s.RemoveNIC(1); err != nil {
			t.Errorf("s.RemoveNIC(1): %s", err)
		}
		s.Resume()
		s.Destroy()
		close(done)
	}()
	waitDone(t, done, "Stack.Pause, Stack.RemoveNIC, Stack.Resume, or Stack.Destroy")
}

// gatedDispatcher records the payload byte of each delivered packet. Delivery
// of the first packet blocks until openGate is called.
type gatedDispatcher struct {
	entered  chan struct{}
	gate     chan struct{}
	gateOnce sync.Once

	mu  sync.Mutex
	got []byte
}

func newGatedDispatcher() *gatedDispatcher {
	return &gatedDispatcher{
		entered: make(chan struct{}),
		gate:    make(chan struct{}),
	}
}

func (d *gatedDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	b := pkt.Data().AsRange().ToSlice()
	d.mu.Lock()
	d.got = append(d.got, b[0])
	first := len(d.got) == 1
	d.mu.Unlock()
	if first {
		close(d.entered)
		<-d.gate
	}
}

func (*gatedDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// openGate lets the delivery of the first packet finish. Tests also defer it,
// so that a failed test does not leave the worker blocked.
func (d *gatedDispatcher) openGate() {
	d.gateOnce.Do(func() { close(d.gate) })
}

func (d *gatedDispatcher) delivered() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.got...)
}

// writeByte writes one packet with payload b to ep.
func writeByte(ep *veth.Endpoint, b byte) tcpip.Error {
	var pkts stack.PacketBufferList
	pkts.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte{b}),
	}))
	defer pkts.DecRef()
	_, err := ep.WritePackets(pkts)
	return err
}

func waitEntered(t *testing.T, d *gatedDispatcher) {
	t.Helper()
	select {
	case <-d.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the first delivery")
	}
}

func waitDelivered(t *testing.T, d *gatedDispatcher, want []byte) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(d.delivered()) < len(want) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := d.delivered(); !bytes.Equal(got, want) {
		t.Fatalf("delivered = %v, want %v", got, want)
	}
}

// waitForPauseToWait waits until a goroutine waits in veth.(*veth).pause for
// the worker to exit. The public API does not show this, so it matches the
// name of the unexported function in goroutine stack traces.
func waitForPauseToWait(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(g, "[chan receive") && strings.Contains(g, "veth.(*veth).pause") {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for Pause to wait for the worker")
}

// closeAndWait closes ep and waits for its worker to exit, so that the worker
// releases its last packet before the leak check in TestMain.
func closeAndWait(ep *veth.Endpoint) {
	ep.Close()
	ep.Wait()
}

func waitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return", what)
	}
}

// countingDispatcher counts delivered packets and signals done after want
// packets.
type countingDispatcher struct {
	n    int
	want int
	done chan struct{}
}

func (d *countingDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	d.n++
	if d.n == d.want {
		close(d.done)
	}
}

func (*countingDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// BenchmarkVethWritePackets measures the time to write packets to one end of
// a veth pair and deliver them to the other end.
func BenchmarkVethWritePackets(b *testing.B) {
	for _, batch := range []int{1, 64} {
		b.Run(fmt.Sprintf("batch%d", batch), func(b *testing.B) {
			a, peer := veth.NewPair(1500, veth.DefaultBacklogSize)
			defer closeAndWait(a)
			d := &countingDispatcher{want: b.N * batch, done: make(chan struct{})}
			peer.Attach(d)
			payload := make([]byte, 1000)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var pkts stack.PacketBufferList
				for range batch {
					pkts.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{
						Payload: buffer.MakeWithData(payload),
					}))
				}
				for written := 0; written < batch; {
					n, err := a.WritePackets(pkts)
					written += n
					if err != nil {
						// The queue is full. Retry the rest of the batch.
						var rest stack.PacketBufferList
						for _, pkt := range pkts.AsSlice()[n:] {
							rest.PushBack(pkt.IncRef())
						}
						pkts.DecRef()
						pkts = rest
						runtime.Gosched()
					}
				}
				pkts.DecRef()
			}
			<-d.done
			b.StopTimer()
		})
	}
}
