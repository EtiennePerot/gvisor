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

package ip_test

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/internal/ip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const segmentTestSeqNum = 100

var (
	segmentTestSrc = netip.AddrFrom4([4]byte{10, 0, 0, 1})
	segmentTestDst = netip.AddrFrom4([4]byte{10, 0, 0, 2})
)

// newForwardedTCPPacket returns a forwarded IPv4 TCP packet with its network
// header parsed, and its TCP header parsed only if parseTCP is set. If
// firstChunkSize is not 0, the packet is stored in two chunks, the first of
// that size.
func newForwardedTCPPacket(t *testing.T, payload []byte, groSegmentSize uint16, parseTCP bool, firstChunkSize int) *stack.PacketBuffer {
	t.Helper()
	buf := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(payload))
	header.IPv4(buf).Encode(&header.IPv4Fields{
		TotalLength: uint16(len(buf)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     segmentTestSrc,
		DstAddr:     segmentTestDst,
	})
	header.TCP(buf[header.IPv4MinimumSize:]).Encode(&header.TCPFields{
		SrcPort:    1234,
		DstPort:    80,
		SeqNum:     segmentTestSeqNum,
		AckNum:     1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagPsh,
		WindowSize: 65535,
	})
	copy(buf[header.IPv4MinimumSize+header.TCPMinimumSize:], payload)

	data := buffer.MakeWithData(buf)
	if firstChunkSize != 0 {
		data = buffer.MakeWithData(buf[:firstChunkSize])
		data.Append(buffer.NewViewWithData(buf[firstChunkSize:]))
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload:           data,
		IsForwardedPacket: true,
	})
	if _, ok := pkt.NetworkHeader().Consume(header.IPv4MinimumSize); !ok {
		t.Fatal("pkt.NetworkHeader().Consume() failed")
	}
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	if parseTCP {
		if _, ok := pkt.TransportHeader().Consume(header.TCPMinimumSize); !ok {
			t.Fatal("pkt.TransportHeader().Consume() failed")
		}
		pkt.TransportProtocolNumber = header.TCPProtocolNumber
	}
	pkt.GROSegmentSize = groSegmentSize
	return pkt
}

func setIPv4Length(_ int, netHdr []byte, transportLen int) {
	h := header.IPv4(netHdr)
	h.SetTotalLength(uint16(len(netHdr) + transportLen))
	h.SetChecksum(0)
	h.SetChecksum(^h.CalculateChecksum())
}

func TestSegmentCoalescedTCP(t *testing.T) {
	payload := make([]byte, 250)
	for i := range payload {
		payload[i] = byte(i)
	}
	for _, test := range []struct {
		name           string
		parseTCP       bool
		firstChunkSize int
	}{
		{
			name:     "TCP header parsed",
			parseTCP: true,
		},
		{
			name:     "TCP header not parsed",
			parseTCP: false,
		},
		{
			name:           "TCP header parsed in two chunks",
			parseTCP:       true,
			firstChunkSize: 100,
		},
		{
			name:           "TCP header not parsed in two chunks",
			parseTCP:       false,
			firstChunkSize: 100,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			pkt := newForwardedTCPPacket(t, payload, 100, test.parseTCP, test.firstChunkSize)
			defer pkt.DecRef()

			// Take chunks the size of the first one from the pool and fill
			// them, so that a segment built from a released chunk is
			// corrupted.
			var scribbled []*buffer.View
			defer func() {
				for _, v := range scribbled {
					v.Release()
				}
			}()

			wantSizes := []int{100, 100, 50}
			i, off := 0, 0
			sent, remain, ok, err := ip.SegmentCoalescedTCP(pkt, 1000, 0, setIPv4Length, func(seg *stack.PacketBuffer) tcpip.Error {
				defer func() { i++ }()
				if test.firstChunkSize != 0 {
					v := buffer.NewViewSize(test.firstChunkSize)
					for j := range v.AsSlice() {
						v.AsSlice()[j] = 0xff
					}
					scribbled = append(scribbled, v)
				}
				if i >= len(wantSizes) {
					t.Errorf("got more than %d segments", len(wantSizes))
					return nil
				}
				v := stack.PayloadSince(seg.NetworkHeader())
				defer v.Release()
				ipHdr := header.IPv4(v.AsSlice())
				if !ipHdr.IsValid(len(v.AsSlice())) || !ipHdr.IsChecksumValid() {
					t.Errorf("segment %d: invalid IPv4 header %x", i, []byte(ipHdr))
					return nil
				}
				tcpHdr := header.TCP(ipHdr.Payload())
				if got, want := tcpHdr.SequenceNumber(), uint32(segmentTestSeqNum+off); got != want {
					t.Errorf("segment %d: got sequence number %d, want %d", i, got, want)
				}
				if got, want := tcpHdr.Payload(), payload[off:off+wantSizes[i]]; !bytes.Equal(got, want) {
					t.Errorf("segment %d: got %d payload bytes, want %d", i, len(got), len(want))
				}
				xsum := checksum.Checksum(tcpHdr.Payload(), 0)
				if !tcpHdr.IsChecksumValid(segmentTestSrc, segmentTestDst, xsum, uint16(len(tcpHdr.Payload()))) {
					t.Errorf("segment %d: invalid TCP checksum", i)
				}
				off += wantSizes[i]
				return nil
			})
			if !ok || err != nil {
				t.Fatalf("ip.SegmentCoalescedTCP(...) = _, _, %t, %v, want _, _, true, nil", ok, err)
			}
			if sent != len(wantSizes) || remain != 0 || i != len(wantSizes) {
				t.Errorf("got sent, remain = %d, %d after %d writes, want %d, 0 after %d writes", sent, remain, i, len(wantSizes), len(wantSizes))
			}
		})
	}
}

func TestSegmentCoalescedTCPReleasesEachSegmentAfterWrite(t *testing.T) {
	pkt := newForwardedTCPPacket(t, make([]byte, 400), 100, true, 0)
	defer pkt.DecRef()

	var held []*stack.PacketBuffer
	defer func() {
		for _, seg := range held {
			seg.DecRef()
		}
	}()
	_, _, ok, err := ip.SegmentCoalescedTCP(pkt, 1000, 0, setIPv4Length, func(seg *stack.PacketBuffer) tcpip.Error {
		// By the time the next segment is written, only this test should
		// still hold the previous one.
		if n := len(held); n > 0 {
			if got := held[n-1].ReadRefs(); got != 1 {
				t.Errorf("segment %d: got %d references while writing the next one, want 1", n-1, got)
			}
		}
		held = append(held, seg.IncRef())
		return nil
	})
	if !ok || err != nil {
		t.Fatalf("ip.SegmentCoalescedTCP(...) = _, _, %t, %v, want _, _, true, nil", ok, err)
	}
	if got := len(held); got != 4 {
		t.Errorf("got %d segments, want 4", got)
	}
}

func TestSegmentCoalescedTCPAtLimits(t *testing.T) {
	const mss = header.TCPMinimumMSS
	pkt := newForwardedTCPPacket(t, make([]byte, 2*mss+10), mss, true, 0)
	defer pkt.DecRef()

	var got []int
	sent, remain, ok, err := ip.SegmentCoalescedTCP(pkt, header.TCPMinimumSize+mss, 0, setIPv4Length, func(seg *stack.PacketBuffer) tcpip.Error {
		got = append(got, seg.Data().Size())
		return nil
	})
	if !ok || err != nil {
		t.Fatalf("ip.SegmentCoalescedTCP(...) = _, _, %t, %v, want _, _, true, nil", ok, err)
	}
	if want := []int{mss, mss, 10}; !slices.Equal(got, want) || sent != len(want) || remain != 0 {
		t.Errorf("got segment sizes %v, sent, remain = %d, %d, want %v, %d, 0", got, sent, remain, want, len(want))
	}
}

func TestSegmentCoalescedTCPDoesNotSegment(t *testing.T) {
	for _, test := range []struct {
		name            string
		groSegmentSize  uint16
		maxTransportLen uint32
	}{
		{
			name:            "not coalesced",
			groSegmentSize:  0,
			maxTransportLen: 1000,
		},
		{
			name:            "segments smaller than the minimum MSS",
			groSegmentSize:  header.TCPMinimumMSS - 1,
			maxTransportLen: 1000,
		},
		{
			name:            "segments do not fit",
			groSegmentSize:  100,
			maxTransportLen: header.TCPMinimumSize + 99,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			pkt := newForwardedTCPPacket(t, make([]byte, 250), test.groSegmentSize, true, 0)
			defer pkt.DecRef()
			calls := 0
			_, _, ok, _ := ip.SegmentCoalescedTCP(pkt, test.maxTransportLen, 0, setIPv4Length, func(*stack.PacketBuffer) tcpip.Error {
				calls++
				return nil
			})
			if ok || calls != 0 {
				t.Fatalf("ip.SegmentCoalescedTCP(...) = _, _, %t, _ after %d writes, want _, _, false, _ after 0 writes", ok, calls)
			}
		})
	}
}

func TestSegmentCoalescedTCPStopsAtFirstError(t *testing.T) {
	pkt := newForwardedTCPPacket(t, make([]byte, 400), 100, true, 0)
	defer pkt.DecRef()

	calls := 0
	sent, remain, ok, err := ip.SegmentCoalescedTCP(pkt, 1000, 0, setIPv4Length, func(*stack.PacketBuffer) tcpip.Error {
		calls++
		if calls == 2 {
			return &tcpip.ErrNoBufferSpace{}
		}
		return nil
	})
	if !ok {
		t.Fatal("ip.SegmentCoalescedTCP(...) = _, _, false, _, want _, _, true, _")
	}
	if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
		t.Errorf("got err = %v, want %s", err, &tcpip.ErrNoBufferSpace{})
	}
	if sent != 1 || remain != 3 {
		t.Errorf("got sent, remain = %d, %d, want 1, 3", sent, remain)
	}
	if calls != 2 {
		t.Errorf("write called %d times, want 2", calls)
	}
}
