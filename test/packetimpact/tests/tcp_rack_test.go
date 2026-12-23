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

package tcp_rack_test

import (
	"bytes"
	"flag"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/test/packetimpact/testbench"
)

func init() {
	testbench.Initialize(flag.CommandLine)
}

// TestCongestionControlSelection compares the sender's learned window on an
// established connection before and after TCP_CONGESTION, without intervening
// traffic. Use a real loss so reinitializing to the initial window is visible.
func TestCongestionControlSelection(t *testing.T) {
	for _, algorithm := range []string{"cubic", "reno"} {
		for _, change := range []string{"none", "same", "other"} {
			t.Run(algorithm+"_"+change, func(t *testing.T) {
				congestionControlAfterLoss(t, algorithm, change, "")
			})
		}
	}
}

// TestCongestionControlAfterPeerFIN distinguishes a change to the sender
// from a change to the string returned by getsockopt. Each control measures
// the selected algorithm's own response to the same loss on this DUT.
func TestCongestionControlAfterPeerFIN(t *testing.T) {
	threshold := make(map[string]uint32)
	for _, test := range []struct{ initial, selected string }{
		{"cubic", "cubic"}, {"reno", "reno"},
		{"cubic", "reno"}, {"reno", "cubic"},
	} {
		t.Run(test.initial+"_to_"+test.selected, func(t *testing.T) {
			got := congestionControlAfterLoss(t, test.initial, "none", test.selected)
			if test.initial == test.selected {
				threshold[test.selected] = got
				return
			}
			if len(threshold) != 2 || threshold["cubic"] == threshold["reno"] {
				t.Fatalf("controls did not distinguish algorithms: thresholds = %v", threshold)
			}
			if want := threshold[test.selected]; got != want {
				t.Errorf("threshold after selecting %s in CLOSE_WAIT = %d, want its measured control %d", test.selected, got, want)
			}
		})
	}
}

func congestionControlAfterLoss(t *testing.T, algorithm, change, afterFIN string) uint32 {
	t.Helper()
	dut, conn, fd, mss := createSACKConnection(t)
	set := func(name string) { dut.SetSockOpt(t, fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, []byte(name)) }
	get := func() string {
		return string(bytes.TrimRight(dut.GetSockOpt(t, fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, 16), "\x00"))
	}
	info := func() linux.TCPInfo { return dut.GetSockOptTCPInfo(t, fd) }
	set(algorithm)
	if got := get(); got != algorithm {
		t.Fatalf("TCP_CONGESTION = %q, want %q", got, algorithm)
	}
	dut.SetSockOptInt(t, fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
	ack := func(sn seqnum.Value, options []byte) {
		conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(sn)), WindowSize: testbench.Uint16(60000), Options: options})
	}
	payload := &testbench.Payload{Bytes: make([]byte, mss)}
	send := func(sn seqnum.Value) {
		t.Helper()
		if n := dut.Send(t, fd, payload.Bytes, 0); int(n) != mss {
			t.Fatalf("send = %d, want %d", n, mss)
		}
		if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(sn))}, payload, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	head := *conn.RemoteSeqNum(t)
	send(head)
	head = head.Add(seqnum.Size(mss))
	time.Sleep(10 * time.Millisecond)
	ack(head, nil)
	if afterFIN != "" {
		// FIN consumes one sequence number; the DUT can still send data.
		fin := *conn.LocalSeqNum(t)
		conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagFin | header.TCPFlagAck), AckNum: testbench.Uint32(uint32(head)), WindowSize: testbench.Uint16(60000)})
		if _, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(fin.Add(1)))}, time.Second); err != nil {
			t.Fatalf("FIN acknowledgment: %v", err)
		}
		if got := info().State; got != uint8(linux.TCP_CLOSE_WAIT) {
			t.Fatalf("TCP_INFO state after peer FIN = %d, want CLOSE_WAIT", got)
		}
		set(afterFIN)
		if got := get(); got != afterFIN {
			t.Fatalf("TCP_CONGESTION = %q, want %q", got, afterFIN)
		}
	}
	initial := info()
	for n := range 5 {
		send(head.Add(seqnum.Size(n * mss)))
	}
	for n := 2; n <= 4; n++ {
		var options [40]byte
		l := header.EncodeNOP(options[:])
		l += header.EncodeNOP(options[l:])
		l += header.EncodeSACKBlocks([]header.SACKBlock{{Start: head.Add(seqnum.Size(mss)), End: head.Add(seqnum.Size(n * mss))}}, options[l:])
		ack(head, options[:l])
	}
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(head))}, payload, time.Second); err != nil {
		t.Fatalf("missing first segment retransmission: %v", err)
	}
	if got := info().CaState; got != linux.TCP_CA_Recovery {
		t.Fatalf("retransmission state = %d, want fast recovery", got)
	}
	end := head.Add(seqnum.Size(5 * mss))
	ack(end, nil)
	before := info()
	for deadline := time.Now().Add(time.Second); before.CaState != linux.TCP_CA_Open && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
		before = info()
	}
	if before.CaState != linux.TCP_CA_Open || before.SndCwnd < before.SndSsthresh || before.SndCwnd >= initial.SndCwnd || before.SndSsthresh == 0 {
		t.Fatalf("not in post-loss congestion avoidance: cwnd=%d threshold=%d state=%d initial=%d", before.SndCwnd, before.SndSsthresh, before.CaState, initial.SndCwnd)
	}
	if afterFIN != "" {
		t.Logf("CLOSE_SELECT from=%s to=%s state=%d initial=%d mss=%d window=%d threshold=%d", algorithm, afterFIN, before.State, initial.SndCwnd, mss, before.SndCwnd, before.SndSsthresh)
		if before.State != uint8(linux.TCP_CLOSE_WAIT) {
			t.Fatalf("TCP_INFO state after loss = %d, want CLOSE_WAIT", before.State)
		}
		return before.SndSsthresh
	}
	selected := algorithm
	switch change {
	case "same":
		set(selected)
	case "other":
		if algorithm == "cubic" {
			selected = "reno"
		} else {
			selected = "cubic"
		}
		set(selected)
	}
	if got := get(); got != selected {
		t.Fatalf("TCP_CONGESTION = %q, want %q", got, selected)
	}
	after := info()
	t.Logf("CCA_SELECT from=%s mode=%s to=%s mss=%d initial=%d before=%d/%d after=%d/%d state=%d/%d rto=%d/%d rtt=%d/%d", algorithm, change, selected, mss, initial.SndCwnd, before.SndCwnd, before.SndSsthresh, after.SndCwnd, after.SndSsthresh, before.CaState, after.CaState, before.RTO, after.RTO, before.RTT, after.RTT)
	if before.SndCwnd != after.SndCwnd || before.SndSsthresh != after.SndSsthresh || before.CaState != after.CaState {
		t.Errorf("TCP_CONGESTION changed the post-loss sender window")
	}
	// Ensure the socket remains usable with the selected algorithm.
	send(end)
	ack(end.Add(seqnum.Size(mss)), nil)
	return before.SndSsthresh
}

const (
	// simulatedRTT is the time delay between packets sent and acked to
	// increase the RTT.
	simulatedRTT = 30 * time.Millisecond

	// numPktsForRTT is the number of packets sent and acked to establish
	// RTT.
	numPktsForRTT = 10
)

func createSACKConnection(t *testing.T) (testbench.DUT, testbench.TCPIPv4, int32, int) {
	t.Helper()
	dut := testbench.NewDUT(t)
	listenFd, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
	t.Cleanup(func() { dut.Close(t, listenFd) })
	conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &remotePort}, testbench.TCP{SrcPort: &remotePort})
	t.Cleanup(func() { conn.Close(t) })

	// Enable SACK.
	opts := make([]byte, 40)
	optsOff := 0
	optsOff += header.EncodeNOP(opts[optsOff:])
	optsOff += header.EncodeNOP(opts[optsOff:])
	optsOff += header.EncodeSACKPermittedOption(opts[optsOff:])

	conn.ConnectWithOptions(t, opts[:optsOff])
	acceptFd, _ := dut.Accept(t, listenFd)
	t.Cleanup(func() { dut.Close(t, acceptFd) })

	// Each write must occupy one full segment: the recovery assertions count
	// packets and construct SACK ranges from their payloads. TCP options can
	// reduce the usable payload below the negotiated MSS.
	payloadSize := int(dut.GetSockOptTCPInfo(t, acceptFd).SndMss)
	if payloadSize <= 0 {
		t.Fatalf("TCP_INFO send MSS = %d, want positive", payloadSize)
	}
	return dut, conn, acceptFd, payloadSize
}

// TestDSACKBelowCumulativeACK checks that the receiver reports the duplicate
// bytes in the first SACK block, as described in RFC 2883 section 4.1.
func TestDSACKBelowCumulativeACK(t *testing.T) {
	_, conn, _, _ := createSACKConnection(t)
	if !header.ParseSynOptions(conn.SynAck(t).Options, true /* isAck */).SACKPermitted {
		t.Fatal("SYN-ACK did not permit SACK")
	}
	const data = "abcdef"
	first := *conn.LocalSeqNum(t)
	sendAndCheck := func(start, end, ack int, want ...header.SACKBlock) {
		t.Helper()
		conn.Send(t, testbench.TCP{
			SeqNum: testbench.Uint32(uint32(first.Add(seqnum.Size(start)))),
			Flags:  testbench.TCPFlags(header.TCPFlagAck),
		}, &testbench.Payload{Bytes: []byte(data[start:end])})
		reply, err := conn.Expect(t, testbench.TCP{
			AckNum: testbench.Uint32(uint32(first.Add(seqnum.Size(ack)))),
			Flags:  testbench.TCPFlags(header.TCPFlagAck),
		}, time.Second)
		if err != nil {
			t.Fatalf("waiting for ACK of %d after sending [%d,%d): %v", ack, start, end, err)
		}
		if got := header.ParseTCPOptions(reply.Options).SACKBlocks; !slices.Equal(got, want) {
			t.Fatalf("SACK blocks after sending [%d,%d) = %v, want %v", start, end, got, want)
		}
	}
	sendAndCheck(0, 4, 4)
	sendAndCheck(1, 3, 4, header.SACKBlock{Start: first.Add(1), End: first.Add(3)})
	// Only the first two bytes overlap. The new suffix advances the ACK.
	sendAndCheck(2, 6, 6, header.SACKBlock{Start: first.Add(2), End: first.Add(4)})
}

func getRTTAndRTO(t *testing.T, dut testbench.DUT, acceptFd int32) (rtt, rto time.Duration) {
	info := dut.GetSockOptTCPInfo(t, acceptFd)
	return time.Duration(info.RTT) * time.Microsecond, time.Duration(info.RTO) * time.Microsecond
}

func sendAndReceive(t *testing.T, dut testbench.DUT, conn testbench.TCPIPv4, numPkts int, acceptFd int32, payloadSize int, sendACK bool) time.Time {
	t.Helper()
	seqNum1 := *conn.RemoteSeqNum(t)
	payload := make([]byte, payloadSize)
	var lastSent time.Time
	for i, sn := 0, seqNum1; i < numPkts; i++ {
		lastSent = time.Now()
		if got, want := dut.Send(t, acceptFd, payload, 0), int32(len(payload)); got != want {
			t.Fatalf("Send #%d = %d, want %d", i+1, got, want)
		}
		if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(sn))}, &testbench.Payload{Bytes: payload}, time.Second); err != nil {
			t.Fatalf("ExpectData #%d: %s", i+1, err)
		}
		sn.UpdateForward(seqnum.Size(payloadSize))

		if sendACK {
			time.Sleep(simulatedRTT)
			conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(sn))})
		}
	}
	return lastSent
}

// ackAndGetTCPInfo sends an ACK that carries one byte of data, and returns
// TCP_INFO after the DUT has read that byte. The read proves that the DUT
// processed the ACK before TCP_INFO is sampled.
func ackAndGetTCPInfo(t *testing.T, dut testbench.DUT, conn testbench.TCPIPv4, fd int32, ack seqnum.Value, options []byte) linux.TCPInfo {
	t.Helper()
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(ack)), Options: options}, &testbench.Payload{Bytes: []byte{'x'}})
	if got := dut.Recv(t, fd, 1, 0); string(got) != "x" {
		t.Fatalf("received %q, want byte carried by ACK", got)
	}
	return dut.GetSockOptTCPInfo(t, fd)
}

// sackOption returns a SACK option that reports the block [start, end).
func sackOption(start, end seqnum.Value) []byte {
	opts := make([]byte, 12)
	n := header.EncodeNOP(opts)
	n += header.EncodeNOP(opts[n:])
	n += header.EncodeSACKBlocks([]header.SACKBlock{{Start: start, End: end}}, opts[n:])
	return opts[:n]
}

// logTCPInfo logs the TCP_INFO fields that loss recovery changes.
func logTCPInfo(t *testing.T, when string, info linux.TCPInfo) {
	t.Helper()
	t.Logf("%s: state=%d cwnd=%d ssthresh=%d total_retrans=%d lost=%d sacked=%d", when, info.CaState, info.SndCwnd, info.SndSsthresh, info.TotalRetrans, info.Lost, info.Sacked)
}

// TestRACKTailProbeACK checks when an ACK establishes that a tail loss probe
// repaired a loss (RFC 8985 section 7.4.2).
func TestRACKTailProbeACK(t *testing.T) {
	for _, tc := range []struct {
		name                                       string
		sameSequence, repeatAfterByte, dsack, loss bool
	}{
		{name: "DuplicateACK", sameSequence: true},
		{name: "MatchingDSACK", dsack: true, repeatAfterByte: true},
		{name: "NoDuplicate", loss: true},
		{name: "UnrelatedDSACK", dsack: true, loss: true},
		{name: "WindowUpdate", repeatAfterByte: true, loss: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dut, conn, fd, mss := createSACKConnection(t)
			dut.SetSockOpt(t, fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, []byte("reno"))
			sendAndReceive(t, dut, conn, numPktsForRTT, fd, mss, true /* sendACK */)

			// Withhold ACKs for two segments. A retransmission of the second
			// segment, rather than the first, identifies the tail loss probe.
			sendAndReceive(t, dut, conn, 2, fd, mss, false /* sendACK */)
			end := *conn.RemoteSeqNum(t)
			start := end - seqnum.Value(mss)
			if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(start))}, &testbench.Payload{Bytes: make([]byte, mss)}, time.Second); err != nil {
				t.Fatalf("did not receive tail probe: %v", err)
			}
			before := dut.GetSockOptTCPInfo(t, fd)

			if tc.sameSequence {
				// Neither ACK carries data, so their peer sequences, ACKs
				// and advertised windows are identical.
				ack := testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(end))}
				conn.Send(t, ack)
				conn.Send(t, ack)
			}
			atEnd := ackAndGetTCPInfo(t, dut, conn, fd, end, nil)
			if atEnd.SndSsthresh != before.SndSsthresh {
				t.Errorf("ACK at probe end cut ssthresh from %d to %d (cwnd %d to %d)", before.SndSsthresh, atEnd.SndSsthresh, before.SndCwnd, atEnd.SndCwnd)
			}

			var options []byte
			if tc.dsack {
				dsackEnd := end
				if !tc.repeatAfterByte {
					// A duplicate of the preceding segment says nothing about
					// whether both copies of the probe segment arrived.
					dsackEnd = start
				}
				options = sackOption(dsackEnd-seqnum.Value(mss), dsackEnd)
			}
			if tc.repeatAfterByte {
				// The byte on the preceding ACK advances the peer sequence.
				// Without a matching DSACK, this is a window update.
				conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(end)), Options: options})
				options = nil
			}
			// Leave the second segment outstanding when the ACK for the first
			// confirms or rules out loss of the probe.
			sendAndReceive(t, dut, conn, 2, fd, mss, false /* sendACK */)
			after := ackAndGetTCPInfo(t, dut, conn, fd, end.Add(seqnum.Size(mss)), options)
			t.Logf("probe cwnd/ssthresh: before=%d/%d end=%d/%d beyond=%d/%d", before.SndCwnd, before.SndSsthresh, atEnd.SndCwnd, atEnd.SndSsthresh, after.SndCwnd, after.SndSsthresh)
			if got, want := after.CaState, uint8(linux.TCP_CA_Open); tc.loss && got != want {
				t.Errorf("congestion state after probe repaired the loss = %d, want %d", got, want)
			}
			if got := after.SndSsthresh < before.SndSsthresh; got != tc.loss {
				t.Errorf("ACK beyond probe: ssthresh changed from %d to %d, want reduction=%t", before.SndSsthresh, after.SndSsthresh, tc.loss)
			}
		})
	}
}

// TestRACKTLPAllPacketsLost tests TLP when an entire flight of data is lost.
func TestRACKTLPAllPacketsLost(t *testing.T) {
	dut, conn, acceptFd, payloadSize := createSACKConnection(t)
	payload := &testbench.Payload{Bytes: make([]byte, payloadSize)}
	seqNum1 := *conn.RemoteSeqNum(t)

	// Send ACK for data packets to establish RTT.
	sendAndReceive(t, dut, conn, numPktsForRTT, acceptFd, payloadSize, true /* sendACK */)
	seqNum1.UpdateForward(seqnum.Size(numPktsForRTT * payloadSize))

	// We are not sending ACK for these packets.
	const numPkts = 5
	lastSent := sendAndReceive(t, dut, conn, numPkts, acceptFd, payloadSize, false /* sendACK */)

	// Probe Timeout (PTO) should be two times RTT. Check that the last
	// packet is retransmitted after probe timeout.
	rtt, _ := getRTTAndRTO(t, dut, acceptFd)
	pto := rtt * 2
	// We expect the 5th packet (the last unacknowledged packet) to be
	// retransmitted.
	tlpProbe := testbench.Uint32(uint32(seqNum1) + uint32((numPkts-1)*payloadSize))
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: tlpProbe}, payload, time.Second); err != nil {
		t.Fatalf("expected payload was not received: %s %v %v", err, rtt, pto)
	}
	diff := time.Now().Sub(lastSent)
	if diff < pto {
		t.Fatalf("expected payload was received before the probe timeout, got: %v, want: %v", diff, pto)
	}
}

// TestRACKTLPLost tests TLP when there are tail losses.
// See: https://tools.ietf.org/html/draft-ietf-tcpm-rack-08#section-7.4
func TestRACKTLPLost(t *testing.T) {
	dut, conn, acceptFd, payloadSize := createSACKConnection(t)
	payload := &testbench.Payload{Bytes: make([]byte, payloadSize)}
	seqNum1 := *conn.RemoteSeqNum(t)

	// Send ACK for data packets to establish RTT.
	sendAndReceive(t, dut, conn, numPktsForRTT, acceptFd, payloadSize, true /* sendACK */)
	seqNum1.UpdateForward(seqnum.Size(numPktsForRTT * payloadSize))

	// We are not sending ACK for these packets.
	const numPkts = 10
	lastSent := sendAndReceive(t, dut, conn, numPkts, acceptFd, payloadSize, false /* sendACK */)

	// Cumulative ACK for #[1-6] packets.
	ackNum := seqNum1.Add(seqnum.Size(6 * payloadSize))
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(ackNum))})

	// Probe Timeout (PTO) should be two times RTT. Check that the last
	// packet is retransmitted after probe timeout.
	rtt, _ := getRTTAndRTO(t, dut, acceptFd)
	pto := rtt * 2
	// We expect the 10th packet (the last unacknowledged packet) to be
	// retransmitted.
	tlpProbe := testbench.Uint32(uint32(seqNum1) + uint32((numPkts-1)*payloadSize))
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: tlpProbe}, payload, time.Second); err != nil {
		t.Fatalf("expected payload was not received: %s", err)
	}
	diff := time.Now().Sub(lastSent)
	if diff < pto {
		t.Fatalf("expected payload was received before the probe timeout, got: %v, want: %v", diff, pto)
	}
}

// TestRACKFreshTimeoutRetransmission tests the repair of a flight after a
// retransmission timeout, when a SACK then shows more losses in the flight.
// The sender does not retransmit the first segment again, and the slow-start
// threshold has the same value as after the timeout.
func TestRACKFreshTimeoutRetransmission(t *testing.T) {
	for _, cc := range []string{"reno", "cubic"} {
		t.Run(cc, func(t *testing.T) {
			dut, conn, fd, mss := createSACKConnection(t)
			dut.SetSockOpt(t, fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, []byte(cc))
			sendAndReceive(t, dut, conn, numPktsForRTT, fd, mss, true /* sendACK */)
			before := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "before the flight", before)
			first := *conn.RemoteSeqNum(t)
			sendAndReceive(t, dut, conn, 3, fd, mss, false /* sendACK */)
			time.Sleep(simulatedRTT / 2)
			sendAndReceive(t, dut, conn, 4, fd, mss, false /* sendACK */)

			// Withhold all ACKs until the retransmission timeout repairs the first
			// segment. A tail loss probe may have retransmitted the last one.
			head := &testbench.TCP{SeqNum: testbench.Uint32(uint32(first))}
			payload := &testbench.Payload{Bytes: make([]byte, mss)}
			timeoutRepair, err := conn.ExpectData(t, head, payload, 3*time.Second)
			if err != nil {
				t.Fatalf("timeout retransmission: %v", err)
			}
			flow := timeoutRepair[2].(*testbench.TCP)
			info := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "after the timeout", info)
			if info.CaState != linux.TCP_CA_Loss {
				t.Fatalf("TCP state after head retransmission = %d, want Loss", info.CaState)
			}
			if info.SndSsthresh >= before.SndSsthresh {
				t.Errorf("slow-start threshold after the timeout = %d, want less than %d", info.SndSsthresh, before.SndSsthresh)
			}
			// At the minimum of 2 segments, a second reduction would not show.
			if info.SndSsthresh <= 2 {
				t.Errorf("slow-start threshold after the timeout = %d, want more than 2", info.SndSsthresh)
			}
			if got, want := info.SndCwnd, uint32(1); got != want {
				t.Errorf("congestion window after the timeout = %d, want %d", got, want)
			}

			// Segments 4–6 were sent after segments 2 and 3, but before the repair
			// of segment 1. They cannot establish that the repair was lost.
			conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(first)), Options: sackOption(first.Add(seqnum.Size(3*mss)), first.Add(seqnum.Size(6*mss)))})
			frames, repeatedHead := conn.ListenForFrame(t, testbench.Layers{nil, nil, head, payload}, time.Duration(info.RTO)*time.Microsecond/2)
			if repeatedHead {
				t.Fatal("SACK of later segments retransmitted the freshly repaired head")
			}
			// The sender need not repair both holes in this half-RTO window. It must
			// send some data from segments 2–3 without replaying the rest of the
			// flight.
			lo := first.Add(seqnum.Size(mss))
			hi := first.Add(seqnum.Size(3 * mss))
			var repaired bool
			for _, frame := range frames {
				if len(frame) != 4 {
					continue
				}
				tcp, ok := frame[2].(*testbench.TCP)
				data, hasData := frame[3].(*testbench.Payload)
				if !ok || !hasData || len(data.Bytes) == 0 || *tcp.SrcPort != *flow.SrcPort || *tcp.DstPort != *flow.DstPort {
					continue
				}
				start := seqnum.Value(*tcp.SeqNum)
				end := start.Add(seqnum.Size(len(data.Bytes)))
				t.Logf("post-SACK repair: offset=%d length=%d MSS=%d", start-first, len(data.Bytes), mss)
				if !start.InRange(lo, hi) || hi.LessThan(end) {
					t.Fatalf("repair [%d, %d) outside the holes [%d, %d)", start, end, lo, hi)
				}
				repaired = true
			}
			if !repaired {
				t.Fatal("no later hole was repaired after the SACK")
			}
			// The SACK and the repair of the later holes leave the slow-start
			// threshold at the value that it has after the timeout.
			afterSACK := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "after the SACK", afterSACK)
			if got, want := afterSACK.SndSsthresh, info.SndSsthresh; got != want {
				t.Errorf("slow-start threshold after the SACK = %d, want %d", got, want)
			}

			// We have now received the entire flight. The end of recovery does not
			// change the threshold.
			end := first.Add(seqnum.Size(7 * mss))
			afterACK := ackAndGetTCPInfo(t, dut, conn, fd, end, nil)
			logTCPInfo(t, "after the ACK of the flight", afterACK)
			if got, want := afterACK.CaState, uint8(linux.TCP_CA_Open); got != want {
				t.Errorf("congestion state after the ACK of the flight = %d, want %d", got, want)
			}
			if got, want := afterACK.SndSsthresh, info.SndSsthresh; got != want {
				t.Errorf("slow-start threshold after the ACK of the flight = %d, want %d", got, want)
			}

			// Confirm that the connection delivers new data after recovery.
			*conn.RemoteSeqNum(t) = end
			sendAndReceive(t, dut, conn, 1, fd, mss, true /* sendACK */)
		})
	}
}

// TestRACKLossReducesThresholdOnce tests that a loss that RACK detects reduces
// the slow-start threshold when recovery starts, and that the end of recovery
// does not change it.
func TestRACKLossReducesThresholdOnce(t *testing.T) {
	for _, cc := range []string{"reno", "cubic"} {
		t.Run(cc, func(t *testing.T) {
			dut, conn, fd, mss := createSACKConnection(t)
			dut.SetSockOpt(t, fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, []byte(cc))
			sendAndReceive(t, dut, conn, numPktsForRTT, fd, mss, true /* sendACK */)
			before := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "before the flight", before)

			// A sender can derive the threshold from the amount of outstanding data.
			// 10 segments keep that threshold above the minimum of 2 segments, so a
			// second reduction would show.
			const numPkts = 10
			first := *conn.RemoteSeqNum(t)
			end := first.Add(seqnum.Size(numPkts * mss))
			sendAndReceive(t, dut, conn, numPkts, fd, mss, false /* sendACK */)

			// SACK all segments but the first one. The retransmission of the first
			// segment shows that recovery has started.
			conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(first)), Options: sackOption(first.Add(seqnum.Size(mss)), end)})
			if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(first))}, &testbench.Payload{Bytes: make([]byte, mss)}, time.Second); err != nil {
				t.Fatalf("did not receive retransmission of the lost segment: %v", err)
			}
			inRecovery := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "after the SACK", inRecovery)
			if got, want := inRecovery.CaState, uint8(linux.TCP_CA_Recovery); got != want {
				t.Errorf("congestion state after the SACK = %d, want %d", got, want)
			}
			if inRecovery.SndSsthresh >= before.SndSsthresh {
				t.Errorf("slow-start threshold after the SACK = %d, want less than %d", inRecovery.SndSsthresh, before.SndSsthresh)
			}
			if inRecovery.SndSsthresh <= 2 {
				t.Errorf("slow-start threshold after the SACK = %d, want more than 2", inRecovery.SndSsthresh)
			}
			if inRecovery.SndCwnd >= before.SndCwnd {
				t.Errorf("congestion window after the SACK = %d, want less than %d", inRecovery.SndCwnd, before.SndCwnd)
			}

			afterRecovery := ackAndGetTCPInfo(t, dut, conn, fd, end, nil)
			logTCPInfo(t, "after the ACK of the flight", afterRecovery)
			if got, want := afterRecovery.CaState, uint8(linux.TCP_CA_Open); got != want {
				t.Errorf("congestion state after the ACK of the flight = %d, want %d", got, want)
			}
			if got, want := afterRecovery.SndSsthresh, inRecovery.SndSsthresh; got != want {
				t.Errorf("slow-start threshold after the ACK of the flight = %d, want %d", got, want)
			}
		})
	}
}

// TestTimeoutReducesThresholdOnce tests that a retransmission timeout reduces
// the slow-start threshold, and that the ACKs of the retransmitted flight do
// not change it.
func TestTimeoutReducesThresholdOnce(t *testing.T) {
	for _, cc := range []string{"reno", "cubic"} {
		t.Run(cc, func(t *testing.T) {
			dut, conn, fd, mss := createSACKConnection(t)
			dut.SetSockOpt(t, fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, []byte(cc))
			sendAndReceive(t, dut, conn, numPktsForRTT, fd, mss, true /* sendACK */)
			before := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "before the flight", before)

			// Withhold all ACKs until the retransmission timeout retransmits the
			// first segment. A sender can derive the threshold from the amount of
			// outstanding data. 6 segments keep that threshold above the minimum of
			// 2 segments, so a second reduction would show.
			const numPkts = 6
			first := *conn.RemoteSeqNum(t)
			sendAndReceive(t, dut, conn, numPkts, fd, mss, false /* sendACK */)
			payload := &testbench.Payload{Bytes: make([]byte, mss)}
			if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(first))}, payload, 3*time.Second); err != nil {
				t.Fatalf("did not receive timeout retransmission: %v", err)
			}
			afterTimeout := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "after the timeout", afterTimeout)
			if got, want := afterTimeout.CaState, uint8(linux.TCP_CA_Loss); got != want {
				t.Fatalf("congestion state after the timeout = %d, want %d", got, want)
			}
			if afterTimeout.SndSsthresh >= before.SndSsthresh {
				t.Errorf("slow-start threshold after the timeout = %d, want less than %d", afterTimeout.SndSsthresh, before.SndSsthresh)
			}
			if afterTimeout.SndSsthresh <= 2 {
				t.Errorf("slow-start threshold after the timeout = %d, want more than 2", afterTimeout.SndSsthresh)
			}
			if got, want := afterTimeout.SndCwnd, uint32(1); got != want {
				t.Errorf("congestion window after the timeout = %d, want %d", got, want)
			}

			// Acknowledge each segment only after its retransmission, so that no
			// ACK reports data that the sender did not retransmit.
			for i := 1; i < numPkts; i++ {
				next := first.Add(seqnum.Size(i * mss))
				conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(next))})
				if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(next))}, payload, time.Second); err != nil {
					t.Fatalf("did not receive retransmission of segment %d: %v", i+1, err)
				}
			}
			afterACK := ackAndGetTCPInfo(t, dut, conn, fd, first.Add(seqnum.Size(numPkts*mss)), nil)
			logTCPInfo(t, "after the ACK of the flight", afterACK)
			if got, want := afterACK.CaState, uint8(linux.TCP_CA_Open); got != want {
				t.Errorf("congestion state after the ACK of the flight = %d, want %d", got, want)
			}
			if got, want := afterACK.SndSsthresh, afterTimeout.SndSsthresh; got != want {
				t.Errorf("slow-start threshold after the ACK of the flight = %d, want %d", got, want)
			}
			if afterACK.SndCwnd <= afterTimeout.SndCwnd {
				t.Errorf("congestion window after the ACK of the flight = %d, want more than %d", afterACK.SndCwnd, afterTimeout.SndCwnd)
			}
		})
	}
}

// TestRACKLossAfterTailProbeLoss tests that a tail loss probe that repairs a
// loss reduces the slow-start threshold, and that a later loss that RACK
// detects reduces it again. The second loss is in data that was outstanding
// at the first reduction.
func TestRACKLossAfterTailProbeLoss(t *testing.T) {
	for _, cc := range []string{"reno", "cubic"} {
		t.Run(cc, func(t *testing.T) {
			dut, conn, fd, mss := createSACKConnection(t)
			dut.SetSockOpt(t, fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, []byte(cc))
			sendAndReceive(t, dut, conn, numPktsForRTT, fd, mss, true /* sendACK */)

			// Withhold ACKs for two segments. The tail loss probe retransmits
			// the second one.
			sendAndReceive(t, dut, conn, 2, fd, mss, false /* sendACK */)
			end := *conn.RemoteSeqNum(t)
			payload := &testbench.Payload{Bytes: make([]byte, mss)}
			if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(end - seqnum.Value(mss)))}, payload, time.Second); err != nil {
				t.Fatalf("did not receive tail probe: %v", err)
			}
			// Acknowledge the two segments. This ACK does not show if the
			// probe repaired a loss.
			before := ackAndGetTCPInfo(t, dut, conn, fd, end, nil)
			logTCPInfo(t, "after the ACK of the probe", before)

			// Send 9 more segments and acknowledge the first one with no
			// DSACK. The probe repaired a loss. With fewer segments, a
			// threshold that the sender derives from the amount of
			// outstanding data can be at the minimum of 2 segments, and the
			// second reduction would not show.
			const numPkts = 9
			sendAndReceive(t, dut, conn, numPkts, fd, mss, false /* sendACK */)
			afterProbeLoss := ackAndGetTCPInfo(t, dut, conn, fd, end.Add(seqnum.Size(mss)), nil)
			logTCPInfo(t, "after the ACK beyond the probe", afterProbeLoss)
			if afterProbeLoss.SndSsthresh >= before.SndSsthresh {
				t.Fatalf("slow-start threshold after the ACK beyond the probe = %d, want less than %d", afterProbeLoss.SndSsthresh, before.SndSsthresh)
			}
			if afterProbeLoss.SndCwnd >= before.SndCwnd {
				t.Errorf("congestion window after the ACK beyond the probe = %d, want less than %d", afterProbeLoss.SndCwnd, before.SndCwnd)
			}

			// Acknowledge segments 2 to 5 and SACK segments 7 to 9. Segment 6
			// is lost, and its retransmission shows that recovery has
			// started. Less data is outstanding now than at the first
			// reduction, so a threshold that the sender derives from the
			// amount of outstanding data is also lower.
			hole := end.Add(seqnum.Size(5 * mss))
			conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(hole)), Options: sackOption(hole.Add(seqnum.Size(mss)), hole.Add(seqnum.Size(4*mss)))})
			if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(hole))}, payload, time.Second); err != nil {
				t.Fatalf("did not receive retransmission of the lost segment: %v", err)
			}
			inRecovery := dut.GetSockOptTCPInfo(t, fd)
			logTCPInfo(t, "after the SACK", inRecovery)
			if got, want := inRecovery.CaState, uint8(linux.TCP_CA_Recovery); got != want {
				t.Errorf("congestion state after the SACK = %d, want %d", got, want)
			}
			if inRecovery.SndSsthresh >= afterProbeLoss.SndSsthresh {
				t.Errorf("slow-start threshold after the SACK = %d, want less than %d", inRecovery.SndSsthresh, afterProbeLoss.SndSsthresh)
			}

			afterRecovery := ackAndGetTCPInfo(t, dut, conn, fd, end.Add(seqnum.Size(numPkts*mss)), nil)
			logTCPInfo(t, "after the ACK of the flight", afterRecovery)
			if got, want := afterRecovery.CaState, uint8(linux.TCP_CA_Open); got != want {
				t.Errorf("congestion state after the ACK of the flight = %d, want %d", got, want)
			}
			if got, want := afterRecovery.SndSsthresh, inRecovery.SndSsthresh; got != want {
				t.Errorf("slow-start threshold after the ACK of the flight = %d, want %d", got, want)
			}
		})
	}
}

// TestRACKWithSACK tests that RACK marks the packets as lost after receiving
// the ACK for retransmitted packets.
// See: https://tools.ietf.org/html/draft-ietf-tcpm-rack-08#section-8.1
func TestRACKWithSACK(t *testing.T) {
	dut, conn, acceptFd, payloadSize := createSACKConnection(t)
	payload := &testbench.Payload{Bytes: make([]byte, payloadSize)}
	seqNum1 := *conn.RemoteSeqNum(t)

	// Send ACK for data packets to establish RTT.
	sendAndReceive(t, dut, conn, numPktsForRTT, acceptFd, payloadSize, true /* sendACK */)
	seqNum1.UpdateForward(seqnum.Size(numPktsForRTT * payloadSize))

	// We are not sending ACK for these packets.
	const numPkts = 3
	sendAndReceive(t, dut, conn, numPkts, acceptFd, payloadSize, false /* sendACK */)

	time.Sleep(simulatedRTT)
	// SACK for #2 packet.
	sackBlock := make([]byte, 40)
	start := seqNum1.Add(seqnum.Size(payloadSize))
	end := start.Add(seqnum.Size(payloadSize))
	sbOff := 0
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeSACKBlocks([]header.SACKBlock{{
		start, end,
	}}, sackBlock[sbOff:])
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(seqNum1)), Options: sackBlock[:sbOff]})

	rtt, _ := getRTTAndRTO(t, dut, acceptFd)
	timeout := 2 * rtt
	// RACK marks #1 packet as lost after RTT+reorderWindow(RTT/4) and
	// retransmits it.
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(seqNum1))}, payload, timeout); err != nil {
		t.Fatalf("expected payload was not received: %s", err)
	}

	// RACK ignores retransmission samples shorter than its minimum RTT
	// (RFC 8985, section 6.2). Wait longer than the warmup ACKs to leave margin
	// for scheduling jitter in that comparison.
	time.Sleep(2 * simulatedRTT)
	// ACK for #1 packet.
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(end))})

	// RACK considers transmission times of the packets to mark them lost.
	// As the 3rd packet was sent before the retransmitted 1st packet, RACK
	// marks it as lost and retransmits it..
	expectedSeqNum := testbench.Uint32(uint32(seqNum1) + uint32((numPkts-1)*payloadSize))
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: expectedSeqNum}, payload, timeout); err != nil {
		t.Fatalf("expected payload was not received: %s", err)
	}
}

// TestRACKWithoutReorder tests that without reordering RACK will retransmit the
// lost packets after reorder timer expires.
func TestRACKWithoutReorder(t *testing.T) {
	dut, conn, acceptFd, payloadSize := createSACKConnection(t)
	payload := &testbench.Payload{Bytes: make([]byte, payloadSize)}
	seqNum1 := *conn.RemoteSeqNum(t)

	// Send ACK for data packets to establish RTT.
	sendAndReceive(t, dut, conn, numPktsForRTT, acceptFd, payloadSize, true /* sendACK */)
	seqNum1.UpdateForward(seqnum.Size(numPktsForRTT * payloadSize))

	// We are not sending ACK for these packets.
	const numPkts = 4
	sendAndReceive(t, dut, conn, numPkts, acceptFd, payloadSize, false /* sendACK */)

	// SACK for [3,4] packets.
	sackBlock := make([]byte, 40)
	start := seqNum1.Add(seqnum.Size(2 * payloadSize))
	end := start.Add(seqnum.Size(2 * payloadSize))
	sbOff := 0
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeSACKBlocks([]header.SACKBlock{{
		start, end,
	}}, sackBlock[sbOff:])
	time.Sleep(simulatedRTT)
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(seqNum1)), Options: sackBlock[:sbOff]})

	// RACK marks #1 and #2 packets as lost and retransmits both after
	// RTT + reorderWindow. The reorderWindow initially will be a small
	// fraction of RTT.
	rtt, _ := getRTTAndRTO(t, dut, acceptFd)
	timeout := 2 * rtt
	for i, sn := 0, seqNum1; i < 2; i++ {
		if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(sn))}, payload, timeout); err != nil {
			t.Fatalf("expected payload was not received: %s", err)
		}
		sn.UpdateForward(seqnum.Size(payloadSize))
	}
}

// TestRACKWithReorder tests that RACK will retransmit segments when there is
// reordering in the connection and reorder timer expires.
func TestRACKWithReorder(t *testing.T) {
	dut, conn, acceptFd, payloadSize := createSACKConnection(t)
	payload := &testbench.Payload{Bytes: make([]byte, payloadSize)}
	seqNum1 := *conn.RemoteSeqNum(t)

	// Send ACK for data packets to establish RTT.
	sendAndReceive(t, dut, conn, numPktsForRTT, acceptFd, payloadSize, true /* sendACK */)
	seqNum1.UpdateForward(seqnum.Size(numPktsForRTT * payloadSize))

	// Netstack's Reno halves the outstanding flight on loss. Send eight
	// segments so recovery leaves room for the second flight of four. Its three
	// SACKed segments exercise RACK's reordering window past the dup-ACK threshold.
	const firstFlightPackets = 8
	const secondFlightPackets = 4
	sendAndReceive(t, dut, conn, firstFlightPackets, acceptFd, payloadSize, false /* sendACK */)

	time.Sleep(simulatedRTT)
	// SACK in reverse order for the connection to detect reorder.
	var start seqnum.Value
	var end seqnum.Value
	for i := 0; i < firstFlightPackets-1; i++ {
		sackBlock := make([]byte, 40)
		sbOff := 0
		start = seqNum1.Add(seqnum.Size((firstFlightPackets - i - 1) * payloadSize))
		end = start.Add(seqnum.Size((i + 1) * payloadSize))
		sbOff += header.EncodeNOP(sackBlock[sbOff:])
		sbOff += header.EncodeNOP(sackBlock[sbOff:])
		sbOff += header.EncodeSACKBlocks([]header.SACKBlock{{
			start, end,
		}}, sackBlock[sbOff:])
		conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(seqNum1)), Options: sackBlock[:sbOff]})
	}

	// A DSACK reports duplicate bytes actually received. Wait for the first
	// segment to be retransmitted before reporting exactly that segment.
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(seqNum1))}, payload, time.Second); err != nil {
		t.Fatalf("first-round retransmission was not received: %s", err)
	}
	// Require recovery before the DSACK, so the Open poll below cannot succeed
	// on stale pre-ACK state. Loss would indicate a retransmission timeout.
	beforeDSACK := dut.GetSockOptTCPInfo(t, acceptFd)
	if got, want := beforeDSACK.CaState, uint8(linux.TCP_CA_Recovery); got != want {
		t.Fatalf("congestion state after retransmission = %d, want %d (recovery)", got, want)
	}
	dsackBlock := make([]byte, 40)
	dbOff := 0
	start = seqNum1
	end = start.Add(seqnum.Size(payloadSize))
	dbOff += header.EncodeNOP(dsackBlock[dbOff:])
	dbOff += header.EncodeNOP(dsackBlock[dbOff:])
	dbOff += header.EncodeSACKBlocks([]header.SACKBlock{{
		start, end,
	}}, dsackBlock[dbOff:])
	conn.Send(t, testbench.TCP{
		Flags:   testbench.TCPFlags(header.TCPFlagAck),
		AckNum:  testbench.Uint32(uint32(seqNum1.Add(seqnum.Size(firstFlightPackets * payloadSize)))),
		Options: dsackBlock[:dbOff],
	})

	// Wait for the DSACK to finish recovery before sending the next flight.
	deadline := time.Now().Add(time.Second)
	for {
		info := dut.GetSockOptTCPInfo(t, acceptFd)
		if info.CaState == linux.TCP_CA_Open {
			if got, want := info.SndCwnd, uint32(secondFlightPackets); got < want {
				t.Fatalf("congestion window = %d, want at least %d segments", got, want)
			}
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("DSACK did not complete recovery within one second")
		}
		time.Sleep(time.Millisecond)
	}

	seqNum1.UpdateForward(seqnum.Size(firstFlightPackets * payloadSize))
	// ExpectData tracks the end of the last matched segment, including old
	// retransmissions. Restore the cumulative receive position before expecting
	// new data, so queued first-flight retransmissions cannot match this flight.
	*conn.RemoteSeqNum(t) = seqNum1
	sendTime := time.Now()
	sendAndReceive(t, dut, conn, secondFlightPackets, acceptFd, payloadSize, false /* sendACK */)

	time.Sleep(simulatedRTT)
	// Send SACK for [2-4] packets.
	sackBlock := make([]byte, 40)
	sbOff := 0
	start = seqNum1.Add(seqnum.Size(payloadSize))
	end = start.Add(seqnum.Size((secondFlightPackets - 1) * payloadSize))
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeSACKBlocks([]header.SACKBlock{{
		start, end,
	}}, sackBlock[sbOff:])
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(seqNum1)), Options: sackBlock[:sbOff]})

	// Expect the retransmission of #1 packet after RTT+ReorderWindow.
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(seqNum1))}, payload, time.Second); err != nil {
		t.Fatalf("expected payload was not received: %s", err)
	}
	rtt, _ := getRTTAndRTO(t, dut, acceptFd)
	diff := time.Now().Sub(sendTime)
	if diff < rtt {
		t.Fatalf("expected payload was received too soon, within RTT")
	}
}

// TestRACKWithLostRetransmission tests that RACK will not enter RTO when a
// retransmitted segment is lost and enters fast recovery.
func TestRACKWithLostRetransmission(t *testing.T) {
	dut, conn, acceptFd, payloadSize := createSACKConnection(t)
	payload := &testbench.Payload{Bytes: make([]byte, payloadSize)}
	seqNum1 := *conn.RemoteSeqNum(t)

	// Send ACK for data packets to establish RTT.
	sendAndReceive(t, dut, conn, numPktsForRTT, acceptFd, payloadSize, true /* sendACK */)
	seqNum1.UpdateForward(seqnum.Size(numPktsForRTT * payloadSize))

	// We are not sending ACK for these packets.
	const numPkts = 5
	sendAndReceive(t, dut, conn, numPkts, acceptFd, payloadSize, false /* sendACK */)

	// SACK for [2-5] packets.
	sackBlock := make([]byte, 40)
	start := seqNum1.Add(seqnum.Size(payloadSize))
	end := start.Add(seqnum.Size(4 * payloadSize))
	sbOff := 0
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeNOP(sackBlock[sbOff:])
	sbOff += header.EncodeSACKBlocks([]header.SACKBlock{{
		start, end,
	}}, sackBlock[sbOff:])
	time.Sleep(simulatedRTT)
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(seqNum1)), Options: sackBlock[:sbOff]})

	// RACK marks #1 packet as lost and retransmits it after
	// RTT + reorderWindow. The reorderWindow is bounded between a small
	// fraction of RTT and 1 RTT.
	rtt, _ := getRTTAndRTO(t, dut, acceptFd)
	timeout := 2 * rtt
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(seqNum1))}, payload, timeout); err != nil {
		t.Fatalf("expected payload was not received: %s", err)
	}

	// Send #6 packet.
	if got, want := dut.Send(t, acceptFd, payload.Bytes, 0), int32(len(payload.Bytes)); got != want {
		t.Fatalf("Send #6 = %d, want %d", got, want)
	}
	seqNum6 := seqNum1.Add(seqnum.Size(5 * payloadSize))
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(seqNum6))}, payload, time.Second); err != nil {
		t.Fatalf("ExpectData #6: %s", err)
	}

	// SACK for [2-6] packets.
	sackBlock1 := make([]byte, 40)
	start = seqNum1.Add(seqnum.Size(payloadSize))
	end = start.Add(seqnum.Size(5 * payloadSize))
	sbOff1 := 0
	sbOff1 += header.EncodeNOP(sackBlock1[sbOff1:])
	sbOff1 += header.EncodeNOP(sackBlock1[sbOff1:])
	sbOff1 += header.EncodeSACKBlocks([]header.SACKBlock{{
		start, end,
	}}, sackBlock1[sbOff1:])
	time.Sleep(simulatedRTT)
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(seqNum1)), Options: sackBlock1[:sbOff1]})

	// Expect re-retransmission of #1 packet without entering an RTO.
	if _, err := conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(seqNum1))}, payload, timeout); err != nil {
		t.Fatalf("expected payload was not received: %s", err)
	}

	// Check the congestion control state.
	info := dut.GetSockOptTCPInfo(t, acceptFd)
	if info.CaState != linux.TCP_CA_Recovery {
		t.Fatalf("expected connection to be in fast recovery, want: %v got: %v", linux.TCP_CA_Recovery, info.CaState)
	}
}
