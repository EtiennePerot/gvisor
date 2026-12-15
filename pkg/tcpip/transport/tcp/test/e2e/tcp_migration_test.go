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

package tcp_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checker"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp/test/e2e"
	testcontext "gvisor.dev/gvisor/pkg/tcpip/transport/tcp/testing/context"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestTCPMigration(t *testing.T) {
	testCases := []struct {
		name                 string
		allowMigration       bool
		removeConf           bool
		hasRouteAfterRestore bool
		wantOriginalState    tcp.EndpointState
		wantRestoredState    tcp.EndpointState
		expectRestored       bool
	}{
		{
			name:                 "MigrationAllowed_RemoveConf_RouteExists",
			allowMigration:       true,
			removeConf:           true,
			hasRouteAfterRestore: true,
			wantOriginalState:    tcp.StateEstablished,
			wantRestoredState:    tcp.StateEstablished,
			expectRestored:       true,
		},
		{
			name:                 "MigrationDisabled_RemoveConf",
			allowMigration:       false,
			removeConf:           true,
			hasRouteAfterRestore: true,
			wantOriginalState:    tcp.StateError,
			wantRestoredState:    tcp.StateError,
			expectRestored:       true,
		},
		{
			name:                 "MigrationAllowed_RemoveConf_NoRoute",
			allowMigration:       true,
			removeConf:           true,
			hasRouteAfterRestore: false,
			wantOriginalState:    tcp.StateEstablished,
			wantRestoredState:    tcp.StateError,
			expectRestored:       true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Create stack.
			c := testcontext.New(t, e2e.DefaultMTU)
			defer c.Cleanup()

			c.Stack().SetAllowLiveTCPMigration(tc.allowMigration)
			c.Stack().SetRemoveConf(tc.removeConf)

			// Establish connection.
			c.CreateConnected(testcontext.TestInitialSequenceNumber, 30000, -1 /* epRcvBuf */)

			if got, want := tcp.EndpointState(c.EP.State()), tcp.StateEstablished; got != want {
				t.Fatalf("Unexpected endpoint state: want %v, got %v", want, got)
			}

			// Save the stack.
			var buf bytes.Buffer
			saveStats, err := state.Save(context.Background(), &buf, c.Stack())
			if err != nil {
				t.Fatalf("Save failed: %v", err)
			}
			t.Logf("Save stats:\n%s", saveStats.String())

			if got, want := tcp.EndpointState(c.EP.State()), tc.wantOriginalState; got != want {
				t.Fatalf("Unexpected original endpoint state after save: want %v, got %v", want, got)
			}

			// Restore the stack.
			restoredStack := stack.New(stack.Options{
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			})
			restoredStack.SetAllowLiveTCPMigration(tc.allowMigration)
			defer restoredStack.Destroy()

			loadStats, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), restoredStack)
			if err != nil {
				t.Fatalf("Load failed: %v", err)
			}
			t.Logf("Load stats:\n%s", loadStats.String())

			if tc.hasRouteAfterRestore {
				// Recreate the NIC 1 with same IP.
				ep := channel.New(1000, e2e.DefaultMTU, "")
				if err := restoredStack.CreateNIC(1, ep); err != nil {
					t.Fatalf("CreateNIC failed: %v", err)
				}
				if err := restoredStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
					Protocol:          header.IPv4ProtocolNumber,
					AddressWithPrefix: testcontext.StackAddrWithPrefix,
				}, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress failed: %v", err)
				}
				restoredStack.SetRouteTable([]tcpip.Route{
					{
						Destination: header.IPv4EmptySubnet,
						NIC:         1,
					},
				})
			}

			stackType := reflect.TypeOf(restoredStack).Elem()
			sf, ok := stackType.FieldByName("restoredEndpoints")
			if !ok {
				t.Fatalf("Field restoredEndpoints not found")
			}
			offset := sf.Offset
			ptr := unsafe.Pointer(uintptr(unsafe.Pointer(restoredStack)) + offset)
			restoredEndpointsPtr := (*[]stack.RestoredEndpoint)(ptr)
			restoredEndpoints := *restoredEndpointsPtr

			var restoredEP tcpip.Endpoint
			if tc.expectRestored {
				if len(restoredEndpoints) != 1 {
					t.Fatalf("Expected 1 restored endpoint, got %d", len(restoredEndpoints))
				}
				var ok bool
				restoredEP, ok = restoredEndpoints[0].(tcpip.Endpoint)
				if !ok {
					t.Fatalf("Restored endpoint does not implement tcpip.Endpoint")
				}
			} else {
				if len(restoredEndpoints) != 0 {
					t.Fatalf("Expected 0 restored endpoints, got %d", len(restoredEndpoints))
				}
			}

			// Now call Restore.
			restoredStack.Restore()

			if tc.expectRestored {
				got, want := tcp.EndpointState(restoredEP.State()), tc.wantRestoredState
				t.Logf("Subtest %s: got state: %v, want state: %v", tc.name, got, want)
				if got != want {
					t.Fatalf("Unexpected restored endpoint state: want %v, got %v", want, got)
				}
			}
		})
	}
}

// TestRestoreListenWithPreexistingConnection tests that a listening endpoint
// properly enters StateListen and accepts new connections after restore, even
// when the snapshot contained active or lingering connected TCP endpoints (e.g.
// from pre-checkpoint readiness probes) that are terminated upon restore
// without live migration.
func TestRestoreListenWithPreexistingConnection(t *testing.T) {
	acceptProbe := func(t *testing.T, c *testcontext.Context) tcpip.Endpoint {
		t.Helper()
		waitEntry, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
		c.WQ.EventRegister(&waitEntry)
		defer c.WQ.EventUnregister(&waitEntry)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for {
			ep, _, err := c.EP.Accept(nil)
			if err == nil {
				return ep
			}
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("Accept failed: %v", err)
			}
			select {
			case <-ch:
			case <-ctx.Done():
				t.Fatalf("waiting for accept: %v", ctx.Err())
			}
		}
	}

	testCases := []struct {
		name        string
		setupProbes func(t *testing.T, c *testcontext.Context) []tcpip.Endpoint
	}{
		{
			name: "EstablishedProbeConnection",
			setupProbes: func(t *testing.T, c *testcontext.Context) []tcpip.Endpoint {
				c.PassiveConnect(100, -1, header.TCPSynOptions{MSS: e2e.DefaultIPv4MSS})

				acceptedEP := acceptProbe(t, c)
				return []tcpip.Endpoint{acceptedEP}
			},
		},
		{
			name: "CloseWaitProbeConnection",
			setupProbes: func(t *testing.T, c *testcontext.Context) []tcpip.Endpoint {
				c.PassiveConnect(100, -1, header.TCPSynOptions{MSS: e2e.DefaultIPv4MSS})

				acceptedEP := acceptProbe(t, c)

				// Peer sends FIN to transition server-side accepted endpoint to StateCloseWait.
				c.SendPacket(nil, &testcontext.Headers{
					SrcPort: testcontext.TestPort,
					DstPort: testcontext.StackPort,
					Flags:   header.TCPFlagFin | header.TCPFlagAck,
					SeqNum:  seqnum.Value(testcontext.TestInitialSequenceNumber + 1),
					AckNum:  c.IRS + 1,
					RcvWnd:  30000,
				})

				// Drain the ACK from the server for the FIN.
				b := c.GetPacket()
				b.Release()

				if got, want := tcp.EndpointState(acceptedEP.State()), tcp.StateCloseWait; got != want {
					t.Fatalf("Unexpected probe endpoint state: want %v, got %v", want, got)
				}

				return []tcpip.Endpoint{acceptedEP}
			},
		},
		{
			name: "MultipleProbeConnections",
			setupProbes: func(t *testing.T, c *testcontext.Context) []tcpip.Endpoint {
				var acceptedEPs []tcpip.Endpoint
				for i := uint16(0); i < 3; i++ {
					srcPort := testcontext.TestPort + i
					iss := seqnum.Value(testcontext.TestInitialSequenceNumber + i*1000)

					// Send SYN.
					synOpts := make([]byte, header.TCPOptionsMaximumSize)
					optOffset := header.EncodeMSSOption(uint32(e2e.DefaultIPv4MSS), synOpts)
					padding := 4 - optOffset%4
					for j := optOffset; j < optOffset+padding; j++ {
						synOpts[j] = header.TCPOptionNOP
					}
					optOffset += padding

					c.SendPacket(nil, &testcontext.Headers{
						SrcPort: srcPort,
						DstPort: testcontext.StackPort,
						Flags:   header.TCPFlagSyn,
						SeqNum:  iss,
						RcvWnd:  30000,
						TCPOpts: synOpts[:optOffset],
					})

					// Receive SYN-ACK.
					b := c.GetPacket()
					tcpHdr := header.TCP(header.IPv4(b.AsSlice()).Payload())
					serverISS := seqnum.Value(tcpHdr.SequenceNumber())
					b.Release()

					// Send ACK.
					c.SendPacket(nil, &testcontext.Headers{
						SrcPort: srcPort,
						DstPort: testcontext.StackPort,
						Flags:   header.TCPFlagAck,
						SeqNum:  iss + 1,
						AckNum:  serverISS + 1,
						RcvWnd:  30000,
					})

					acceptedEPs = append(acceptedEPs, acceptProbe(t, c))
				}
				return acceptedEPs
			},
		},
		{
			name: "HandshakeProbeConnection",
			setupProbes: func(t *testing.T, c *testcontext.Context) []tcpip.Endpoint {
				// Send SYN to create a half-open handshake connection in the accept queue.
				synOpts := make([]byte, header.TCPOptionsMaximumSize)
				optOffset := header.EncodeMSSOption(uint32(e2e.DefaultIPv4MSS), synOpts)
				padding := 4 - optOffset%4
				for j := optOffset; j < optOffset+padding; j++ {
					synOpts[j] = header.TCPOptionNOP
				}
				optOffset += padding

				c.SendPacket(nil, &testcontext.Headers{
					SrcPort: testcontext.TestPort,
					DstPort: testcontext.StackPort,
					Flags:   header.TCPFlagSyn,
					SeqNum:  seqnum.Value(testcontext.TestInitialSequenceNumber),
					RcvWnd:  30000,
					TCPOpts: synOpts[:optOffset],
				})

				// Drain SYN-ACK from server.
				b := c.GetPacket()
				b.Release()

				// Do not send final ACK, leaving the connection in handshake state.
				return nil
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, reverse := range []bool{false, true} {
				orderName := "DefaultOrder"
				if reverse {
					orderName = "ReversedOrder"
				}
				t.Run(orderName, func(t *testing.T) {
					c := testcontext.New(t, e2e.DefaultMTU)
					defer c.Cleanup()

					c.Stack().SetAllowLiveTCPMigration(false)
					c.Stack().SetRemoveConf(true)

					c.Create(-1)
					if err := c.EP.Bind(tcpip.FullAddress{Port: testcontext.StackPort}); err != nil {
						t.Fatalf("Bind failed: %v", err)
					}
					if err := c.EP.Listen(10); err != nil {
						t.Fatalf("Listen failed: %v", err)
					}

					// Establish probe connections.
					probes := tc.setupProbes(t, c)
					for _, probe := range probes {
						defer probe.Close()
					}

					// Save the stack.
					var buf bytes.Buffer
					saveStats, err := state.Save(context.Background(), &buf, c.Stack())
					if err != nil {
						t.Fatalf("Save failed: %v", err)
					}
					t.Logf("Save stats:\n%s", saveStats.String())

					// Restore the stack in a new instance with AllowLiveTCPMigration=false.
					restoredStack := stack.New(stack.Options{
						TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
						NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
					})
					restoredStack.SetAllowLiveTCPMigration(false)
					defer restoredStack.Destroy()

					loadStats, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), restoredStack)
					if err != nil {
						t.Fatalf("Load failed: %v", err)
					}
					t.Logf("Load stats:\n%s", loadStats.String())

					// Recreate NIC 1 with same IP.
					ep := channel.New(1000, e2e.DefaultMTU, "")
					if err := restoredStack.CreateNIC(1, ep); err != nil {
						t.Fatalf("CreateNIC failed: %v", err)
					}
					if err := restoredStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
						Protocol:          header.IPv4ProtocolNumber,
						AddressWithPrefix: testcontext.StackAddrWithPrefix,
					}, stack.AddressProperties{}); err != nil {
						t.Fatalf("AddProtocolAddress failed: %v", err)
					}
					restoredStack.SetRouteTable([]tcpip.Route{
						{
							Destination: header.IPv4EmptySubnet,
							NIC:         1,
						},
					})

					// Inspect restored endpoints before Restore().
					stackType := reflect.TypeOf(restoredStack).Elem()
					sf, ok := stackType.FieldByName("restoredEndpoints")
					if !ok {
						t.Fatalf("Field restoredEndpoints not found")
					}
					offset := sf.Offset
					ptr := unsafe.Pointer(uintptr(unsafe.Pointer(restoredStack)) + offset)
					restoredEndpointsPtr := (*[]stack.RestoredEndpoint)(ptr)
					restoredEndpoints := *restoredEndpointsPtr

					// Mark all non-listen restored endpoints with terminateAtRestore = true to simulate snapshot restore.
					for _, rep := range restoredEndpoints {
						epVal := reflect.ValueOf(rep)
						if epVal.Kind() == reflect.Ptr {
							origStateField := epVal.Elem().FieldByName("origEndpointState")
							if origStateField.IsValid() && origStateField.Uint() != uint64(tcp.StateListen) {
								termField := epVal.Elem().FieldByName("terminateAtRestore")
								if termField.IsValid() {
									// Use unsafe to set unexported field terminateAtRestore
									tf, _ := epVal.Elem().Type().FieldByName("terminateAtRestore")
									tPtr := (*bool)(unsafe.Pointer(uintptr(epVal.UnsafePointer()) + tf.Offset))
									*tPtr = true
								}
							}
						}
					}

					if reverse {
						var reordered []stack.RestoredEndpoint
						for i := len(restoredEndpoints) - 1; i >= 0; i-- {
							reordered = append(reordered, restoredEndpoints[i])
						}
						*restoredEndpointsPtr = reordered
					}

					// Find listening endpoint before Restore() clears s.restoredEndpoints.
					var listenEP tcpip.Endpoint
					for _, rep := range *restoredEndpointsPtr {
						epVal := reflect.ValueOf(rep)
						if epVal.Kind() == reflect.Ptr {
							origStateField := epVal.Elem().FieldByName("origEndpointState")
							if origStateField.IsValid() && origStateField.Uint() == uint64(tcp.StateListen) {
								listenEP = rep.(tcpip.Endpoint)
								break
							}
						}
					}

					if listenEP == nil {
						t.Fatalf("Listening endpoint for port %d not found in restored endpoints", testcontext.StackPort)
					}

					// Call Restore with timeout to detect deadlock.
					restoreDone := make(chan struct{})
					go func() {
						restoredStack.Restore()
						close(restoreDone)
					}()

					select {
					case <-restoreDone:
					case <-time.After(5 * time.Second):
						t.Fatal("Deadlock in Restore(): hung waiting on endpoint restoration")
					}

					// Wait for asynchronous restore loading to complete.
					tcpip.AsyncLoading.Wait()

					// Verify that the listening endpoint is in StateListen and not stuck in StateInitial/StateError.
					if got, want := tcp.EndpointState(listenEP.State()), tcp.StateListen; got != want {
						t.Fatalf("Unexpected listening endpoint state: want %v, got %v", want, got)
					}

					// Try establishing a new connection to the restored listening socket.
					// Inject a SYN packet from a new client port (TestPort+100) to StackPort.
					newClientPort := uint16(testcontext.TestPort + 100)
					clientISS := seqnum.Value(testcontext.TestInitialSequenceNumber + 5000)
					synOpts := make([]byte, header.TCPOptionsMaximumSize)
					optOffset := header.EncodeMSSOption(uint32(e2e.DefaultIPv4MSS), synOpts)
					padding := 4 - optOffset%4
					for i := optOffset; i < optOffset+padding; i++ {
						synOpts[i] = header.TCPOptionNOP
					}
					optOffset += padding

					synHdr := c.BuildSegment(nil, &testcontext.Headers{
						SrcPort: newClientPort,
						DstPort: testcontext.StackPort,
						Flags:   header.TCPFlagSyn,
						SeqNum:  clientISS,
						RcvWnd:  30000,
						TCPOpts: synOpts[:optOffset],
					})
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
						Payload: synHdr,
					})
					ep.InjectInbound(ipv4.ProtocolNumber, pkt)
					pkt.DecRef()

					// Read response from restoredStack.
					readCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					respPkt := ep.ReadContext(readCtx)
					if respPkt == nil {
						t.Fatalf("Restored listening socket failed to respond to SYN")
					}
					defer respPkt.DecRef()

					respView := respPkt.ToView()
					defer respView.Release()
					checker.IPv4(t, respView, checker.TCP(
						checker.SrcPort(testcontext.StackPort),
						checker.DstPort(newClientPort),
						checker.TCPFlags(header.TCPFlagAck|header.TCPFlagSyn),
						checker.TCPAckNum(uint32(clientISS)+1),
					))
				})
			}
		})
	}
}

type unregisteredClock struct {
	tcpip.Clock
}

func TestSaveAfterRestoreWithReplaceConfig(t *testing.T) {
	c := testcontext.New(t, e2e.DefaultMTU)
	defer c.Cleanup()

	const preservedNICID = 10
	preservedIPv4Addr := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 1, 1}), 24)
	preservedIPv6Addr := netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 15: 1}), 64)
	preservedEP := channel.New(1000, e2e.DefaultMTU, "")
	defer preservedEP.Close()
	if err := c.Stack().CreateNICWithOptions(preservedNICID, preservedEP, stack.NICOptions{Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions failed: %v", err)
	}
	if err := c.Stack().AddProtocolAddress(preservedNICID, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: preservedIPv4Addr,
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(IPv4) failed: %v", err)
	}
	if err := c.Stack().AddProtocolAddress(preservedNICID, tcpip.ProtocolAddress{
		Protocol:          header.IPv6ProtocolNumber,
		AddressWithPrefix: preservedIPv6Addr,
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(IPv6) failed: %v", err)
	}

	c.Stack().SetRemoveConf(false)

	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, c.Stack()); err != nil {
		t.Fatalf("First Save failed: %v", err)
	}
	c.Stack().Resume()

	restoredStack := stack.New(stack.Options{
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol, ipv6.NewProtocol},
	})
	defer restoredStack.Destroy()

	if _, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), restoredStack); err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Simulate sentry restore creating unpreserved NICs on a temporary stack
	// with a non-state-registered clock before calling ReplaceConfig.
	tempStack := stack.New(stack.Options{
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol, ipv6.NewProtocol},
		Clock:              &unregisteredClock{Clock: tcpip.NewStdClock()},
	})
	defer tempStack.Destroy()

	ep := channel.New(1000, e2e.DefaultMTU, "")
	defer ep.Close()
	if err := tempStack.CreateNIC(1, ep); err != nil {
		t.Fatalf("tempStack.CreateNIC failed: %v", err)
	}
	if err := tempStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: testcontext.StackAddrWithPrefix,
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("tempStack.AddProtocolAddress(IPv4) failed: %v", err)
	}
	if err := tempStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv6ProtocolNumber,
		AddressWithPrefix: testcontext.StackV6AddrWithPrefix,
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("tempStack.AddProtocolAddress(IPv6) failed: %v", err)
	}

	restoredStack.ReplaceConfig(tempStack)
	restoredStack.Restore()

	if got := restoredStack.CheckLocalAddress(preservedNICID, header.IPv4ProtocolNumber, preservedIPv4Addr.Addr()); got != preservedNICID {
		t.Fatalf("restoredStack.CheckLocalAddress(IPv4) = %d, want %d", got, preservedNICID)
	}
	if got := restoredStack.CheckLocalAddress(preservedNICID, header.IPv6ProtocolNumber, preservedIPv6Addr.Addr()); got != preservedNICID {
		t.Fatalf("restoredStack.CheckLocalAddress(IPv6) = %d, want %d", got, preservedNICID)
	}

	// Taking a subsequent snapshot with removeConf=false must not serialize
	// unpreserved NICs from tempStack or fail on unregisteredClock.
	restoredStack.SetRemoveConf(false)
	var buf2 bytes.Buffer
	if _, err := state.Save(context.Background(), &buf2, restoredStack); err != nil {
		t.Fatalf("Second Save after Restore+ReplaceConfig failed: %v", err)
	}
	restoredStack.Resume()

	restoredStack2 := stack.New(stack.Options{
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol, ipv6.NewProtocol},
	})
	defer restoredStack2.Destroy()

	if _, err := state.Load(context.Background(), bytes.NewReader(buf2.Bytes()), restoredStack2); err != nil {
		t.Fatalf("Second Load failed: %v", err)
	}
	restoredStack2.Restore()

	if got := restoredStack2.CheckLocalAddress(preservedNICID, header.IPv4ProtocolNumber, preservedIPv4Addr.Addr()); got != preservedNICID {
		t.Fatalf("restoredStack2.CheckLocalAddress(IPv4) = %d, want %d", got, preservedNICID)
	}
	if got := restoredStack2.CheckLocalAddress(preservedNICID, header.IPv6ProtocolNumber, preservedIPv6Addr.Addr()); got != preservedNICID {
		t.Fatalf("restoredStack2.CheckLocalAddress(IPv6) = %d, want %d", got, preservedNICID)
	}
}

// TestRestoreRetransmitTimer checks that a restored connection probes its peer
// at restore and then sends the segments that its retransmission timer
// schedules, and that an idle connection sends nothing.
func TestRestoreRetransmitTimer(t *testing.T) {
	// outcome is what the endpoint does one RTO after restore.
	type outcome int
	const (
		sendsNothing outcome = iota
		sendsSegment
		timesOut
	)
	data := []byte{1, 2, 3}
	for _, tc := range []struct {
		name   string
		rcvWnd seqnum.Size
		data   []byte
		// shutdown is set if the endpoint shuts down its write side before
		// save.
		shutdown bool
		// maxRetries, if set, is the number of unanswered zero-window
		// probes after which the endpoint gives up.
		maxRetries int
		// expireBeforeSave is set if the timer fires once before save, so
		// that it is backed off at save.
		expireBeforeSave bool
		// silentPeer is set if the peer does not answer the probe that the
		// endpoint sends at restore.
		silentPeer bool
		want       outcome
		// wantSeq is the sequence number of the segment that the endpoint
		// sends, relative to its initial sequence number.
		wantSeq        seqnum.Size
		wantPayloadLen int
		// wantFlags are the flags of that segment, other than PSH.
		wantFlags header.TCPFlags
		// reopenWindow is set if the peer opens its window after that
		// segment, which must make the endpoint send its queued data.
		reopenWindow bool
	}{
		{
			name:           "Retransmit",
			rcvWnd:         30000,
			data:           data,
			want:           sendsSegment,
			wantSeq:        1,
			wantPayloadLen: len(data),
			wantFlags:      header.TCPFlagAck,
		},
		{
			name:      "RetransmitFIN",
			rcvWnd:    30000,
			shutdown:  true,
			want:      sendsSegment,
			wantSeq:   1,
			wantFlags: header.TCPFlagAck | header.TCPFlagFin,
		},
		{
			// A zero-window probe sends one byte at the last acknowledged
			// sequence number.
			name:           "ZeroWindowProbe",
			rcvWnd:         0,
			data:           data,
			want:           sendsSegment,
			wantSeq:        0,
			wantPayloadLen: 1,
			wantFlags:      header.TCPFlagAck,
		},
		{
			name:             "RetransmitBackedOff",
			rcvWnd:           30000,
			data:             data,
			expireBeforeSave: true,
			want:             sendsSegment,
			wantSeq:          1,
			wantPayloadLen:   len(data),
			wantFlags:        header.TCPFlagAck,
		},
		{
			// The probe sent before save used up the retries, so the
			// endpoint gives up instead of probing again.
			name:             "ZeroWindowProbeRetriesExhausted",
			rcvWnd:           0,
			data:             data,
			maxRetries:       1,
			expireBeforeSave: true,
			silentPeer:       true,
			want:             timesOut,
		},
		{
			// The probe sent at restore is not counted as a zero-window
			// probe, so it does not use up a retry when the peer does not
			// answer it.
			name:             "ZeroWindowProbeUnansweredRestoreProbe",
			rcvWnd:           0,
			data:             data,
			maxRetries:       2,
			expireBeforeSave: true,
			silentPeer:       true,
			want:             sendsSegment,
			wantSeq:          0,
			wantPayloadLen:   1,
			wantFlags:        header.TCPFlagAck,
		},
		{
			// The peer answers the probe sent at restore, so the endpoint
			// keeps probing although the probe sent before save used up the
			// retries.
			name:             "ZeroWindowProbeAnsweredAfterRetriesExhausted",
			rcvWnd:           0,
			data:             data,
			maxRetries:       1,
			expireBeforeSave: true,
			want:             sendsSegment,
			wantSeq:          0,
			wantPayloadLen:   1,
			wantFlags:        header.TCPFlagAck,
		},
		{
			name:           "ZeroWindowReopen",
			rcvWnd:         0,
			data:           data,
			want:           sendsSegment,
			wantSeq:        0,
			wantPayloadLen: 1,
			wantFlags:      header.TCPFlagAck,
			reopenWindow:   true,
		},
		{
			name:   "Idle",
			rcvWnd: 30000,
			want:   sendsNothing,
		},
		{
			// Nothing is queued, so the zero window is not probed.
			name:   "IdleZeroWindow",
			rcvWnd: 0,
			want:   sendsNothing,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testcontext.NewWithOpts(t, testcontext.Options{
				EnableV4: true,
				MTU:      e2e.DefaultMTU,
				Clock:    faketime.NewManualClock(),
			})
			defer c.Cleanup()
			c.Stack().SetAllowLiveTCPMigration(true)
			c.Stack().SetRemoveConf(true)

			if tc.maxRetries != 0 {
				opt := tcpip.TCPMaxRetriesOption(tc.maxRetries)
				if err := c.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
					t.Fatalf("SetTransportProtocolOption(%d, &%T(%d)): %v", tcp.ProtocolNumber, opt, opt, err)
				}
			}
			c.CreateConnected(testcontext.TestInitialSequenceNumber, tc.rcvWnd, -1 /* epRcvBuf */)
			if len(tc.data) > 0 {
				if _, err := c.EP.Write(bytes.NewReader(tc.data), tcpip.WriteOptions{}); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
			}
			if tc.shutdown {
				if err := c.EP.Shutdown(tcpip.ShutdownWrite); err != nil {
					t.Fatalf("Shutdown failed: %v", err)
				}
			}
			var info tcpip.TCPInfoOption
			if err := c.EP.GetSockOpt(&info); err != nil {
				t.Fatalf("GetSockOpt(TCPInfoOption): %v", err)
			}
			rto := info.RTO
			if tc.expireBeforeSave {
				c.Stack().Clock().(*faketime.ManualClock).Advance(rto)
				rto *= 2
			}
			for b := c.GetPacketNonBlocking(); b != nil; b = c.GetPacketNonBlocking() {
				b.Release()
			}

			restoredStack, ep := saveAndRestore(t, c)
			iss := seqnum.Value(testcontext.TestInitialSequenceNumber)
			if tc.want != sendsNothing {
				checkRestoreProbe(t, ep, c.IRS.Add(1), iss.Add(1))
				if tc.rcvWnd == 0 && !tc.silentPeer {
					// The peer answers the probe with its zero window.
					// The endpoint processes segments in order, so its
					// ACK to the unacceptable segment that follows shows
					// that it has processed the answer.
					for _, seq := range []seqnum.Value{iss.Add(1), iss} {
						seg := stack.NewPacketBuffer(stack.PacketBufferOptions{
							Payload: c.BuildSegment(nil, &testcontext.Headers{
								SrcPort: testcontext.TestPort,
								DstPort: c.Port,
								Flags:   header.TCPFlagAck,
								SeqNum:  seq,
								AckNum:  c.IRS.Add(1),
							}),
						})
						ep.InjectInbound(ipv4.ProtocolNumber, seg)
						seg.DecRef()
					}
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					pkt := ep.ReadContext(ctx)
					cancel()
					if pkt == nil {
						t.Fatal("no ACK to the unacceptable segment")
					}
					pkt.DecRef()
				}
			} else {
				// The probes are sent after Restore returns, so wait
				// for one.
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				pkt := ep.ReadContext(ctx)
				cancel()
				if pkt != nil {
					pkt.DecRef()
					t.Fatal("probe sent by an idle endpoint")
				}
			}

			// The restored stack uses the saved clock.
			clock := restoredStack.Clock().(*faketime.ManualClock)
			clock.Advance(rto - time.Nanosecond)
			if pkt := ep.Read(); pkt != nil {
				pkt.DecRef()
				t.Fatal("segment sent before one RTO after restore")
			}
			if got := restoredStack.Stats().TCP.EstablishedTimedout.Value(); got != 0 {
				t.Fatal("connection timed out before one RTO after restore")
			}
			clock.Advance(time.Nanosecond)
			pkt := ep.Read()
			var wantTimeouts uint64
			if tc.want == timesOut {
				wantTimeouts = 1
			}
			if got := restoredStack.Stats().TCP.EstablishedTimedout.Value(); got != wantTimeouts {
				t.Errorf("got %d established connection timeouts, want %d", got, wantTimeouts)
			}
			if tc.want != sendsSegment {
				if pkt != nil {
					pkt.DecRef()
					t.Fatal("segment sent after restore")
				}
				return
			}
			if pkt == nil {
				t.Fatal("no segment one RTO after restore")
			}
			defer pkt.DecRef()
			v := pkt.ToView()
			defer v.Release()
			checker.IPv4(t, v,
				checker.PayloadLen(header.TCPMinimumSize+tc.wantPayloadLen),
				checker.TCP(
					checker.DstPort(testcontext.TestPort),
					checker.TCPSeqNum(uint32(c.IRS.Add(tc.wantSeq))),
					checker.TCPFlagsMatch(tc.wantFlags, ^header.TCPFlagPsh),
				),
			)
			if !tc.reopenWindow {
				return
			}

			ack := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: c.BuildSegment(nil, &testcontext.Headers{
					SrcPort: testcontext.TestPort,
					DstPort: c.Port,
					Flags:   header.TCPFlagAck,
					SeqNum:  seqnum.Value(testcontext.TestInitialSequenceNumber).Add(1),
					AckNum:  c.IRS.Add(1),
					RcvWnd:  30000,
				}),
			})
			ep.InjectInbound(ipv4.ProtocolNumber, ack)
			ack.DecRef()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			dataPkt := ep.ReadContext(ctx)
			if dataPkt == nil {
				t.Fatal("no data after the window opened")
			}
			defer dataPkt.DecRef()
			dataView := dataPkt.ToView()
			defer dataView.Release()
			checker.IPv4(t, dataView,
				checker.TCP(
					checker.DstPort(testcontext.TestPort),
					checker.TCPSeqNum(uint32(c.IRS.Add(1))),
					checker.Payload(tc.data),
				),
			)
		})
	}
}

// saveAndRestore saves c's stack and restores it on a new stack with one NIC
// that has the same address and a default route.
func saveAndRestore(t *testing.T, c *testcontext.Context) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	var buf bytes.Buffer
	if _, err := state.Save(t.Context(), &buf, c.Stack()); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	restoredStack := stack.New(stack.Options{AllowLiveTCPMigration: true})
	t.Cleanup(restoredStack.Destroy)
	if _, err := state.Load(t.Context(), &buf, restoredStack); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	ep := channel.New(10, e2e.DefaultMTU, "")
	if err := restoredStack.CreateNIC(1, ep); err != nil {
		t.Fatalf("CreateNIC failed: %v", err)
	}
	if err := restoredStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: testcontext.StackAddrWithPrefix,
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress failed: %v", err)
	}
	restoredStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	restoredStack.Restore()
	return restoredStack, ep
}

// checkRestoreProbe checks that the endpoint sends a dataless ACK one byte
// below its first unacknowledged sequence number, sndUna, that acknowledges
// rcvNxt and passes the checks in extra.
func checkRestoreProbe(t *testing.T, ep *channel.Endpoint, sndUna, rcvNxt seqnum.Value, extra ...checker.TransportChecker) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pkt := ep.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("no probe at restore")
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	checker.IPv4(t, v,
		checker.PayloadLen(header.TCPMinimumSize),
		checker.TCP(append([]checker.TransportChecker{
			checker.DstPort(testcontext.TestPort),
			checker.TCPSeqNum(uint32(sndUna - 1)),
			checker.TCPAckNum(uint32(rcvNxt)),
			checker.TCPFlags(header.TCPFlagAck),
		}, extra...)...),
	)
}

// TestRestoreProbe checks that the ACK that answers the probe sent at restore
// lets a connection resume sending without waiting for an RTO.
func TestRestoreProbe(t *testing.T) {
	// The data is more than the initial congestion window, so that some of
	// it is still queued at save.
	data := make([]byte, 40000)
	for _, tc := range []struct {
		name   string
		rcvWnd seqnum.Size
	}{
		{
			// The peer received the data sent before save, but its ACKs
			// were lost.
			name:   "AckLost",
			rcvWnd: 30000,
		},
		{
			name:   "ZeroWindow",
			rcvWnd: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testcontext.NewWithOpts(t, testcontext.Options{
				EnableV4: true,
				MTU:      e2e.DefaultMTU,
				Clock:    faketime.NewManualClock(),
			})
			defer c.Cleanup()
			c.Stack().SetAllowLiveTCPMigration(true)
			c.Stack().SetRemoveConf(true)

			c.CreateConnected(testcontext.TestInitialSequenceNumber, tc.rcvWnd, -1 /* epRcvBuf */)
			if _, err := c.EP.Write(bytes.NewReader(data), tcpip.WriteOptions{}); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			var sent seqnum.Size
			for b := c.GetPacketNonBlocking(); b != nil; b = c.GetPacketNonBlocking() {
				sent += seqnum.Size(len(header.TCP(header.IPv4(b.AsSlice()).Payload()).Payload()))
				b.Release()
			}

			_, ep := saveAndRestore(t, c)
			checkRestoreProbe(t, ep, c.IRS.Add(1), seqnum.Value(testcontext.TestInitialSequenceNumber).Add(1))

			ack := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: c.BuildSegment(nil, &testcontext.Headers{
					SrcPort: testcontext.TestPort,
					DstPort: c.Port,
					Flags:   header.TCPFlagAck,
					SeqNum:  seqnum.Value(testcontext.TestInitialSequenceNumber).Add(1),
					AckNum:  c.IRS.Add(1).Add(sent),
					RcvWnd:  30000,
				}),
			})
			ep.InjectInbound(ipv4.ProtocolNumber, ack)
			ack.DecRef()

			// The clock does not move, so no timer sends the next segment.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				t.Fatal("no data after the reply to the probe")
			}
			defer pkt.DecRef()
			v := pkt.ToView()
			defer v.Release()
			checker.IPv4(t, v,
				checker.TCP(
					checker.DstPort(testcontext.TestPort),
					checker.TCPSeqNum(uint32(c.IRS.Add(1).Add(sent))),
				),
			)
			if len(header.TCP(header.IPv4(v.AsSlice()).Payload()).Payload()) == 0 {
				t.Error("segment after the reply to the probe has no data")
			}
		})
	}
}

// TestRestoreProbeLoopback checks that two connected endpoints in the same
// stack probe each other at restore without drawing a reset or a drop.
func TestRestoreProbeLoopback(t *testing.T) {
	addr := netip.MustParsePrefix("127.0.0.1/8")
	configure := func(s *stack.Stack) {
		t.Helper()
		if err := s.CreateNIC(1, loopback.New()); err != nil {
			t.Fatalf("CreateNIC failed: %v", err)
		}
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: addr,
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress failed: %v", err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		Clock:              faketime.NewManualClock(),
	})
	defer s.Destroy()
	s.SetAllowLiveTCPMigration(true)
	s.SetRemoveConf(true)
	configure(s)

	newEndpoint := func(wq *waiter.Queue) tcpip.Endpoint {
		t.Helper()
		ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, wq)
		if err != nil {
			t.Fatalf("NewEndpoint failed: %v", err)
		}
		ep.SocketOptions().SetSendBufferSize(tcp.MinBufferSize, true /* notify */)
		ep.SocketOptions().SetReceiveBufferSize(tcp.MinBufferSize, true /* notify */)
		return ep
	}
	var listenerWQ waiter.Queue
	listener := newEndpoint(&listenerWQ)
	defer listener.Close()
	if err := listener.Bind(tcpip.FullAddress{Port: 1234}); err != nil {
		t.Fatalf("Bind failed: %v", err)
	}
	if err := listener.Listen(1); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	client := newEndpoint(&waiter.Queue{})
	defer client.Close()
	if err := client.Connect(tcpip.FullAddress{Addr: addr.Addr(), Port: 1234}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect failed: %v", err)
		}
	}
	// The server accepts the connection after the client's ACK of its
	// SYN-ACK, so both ends are established once Accept succeeds.
	entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	listenerWQ.EventRegister(&entry)
	var server tcpip.Endpoint
	for {
		var err tcpip.Error
		server, _, err = listener.Accept(nil)
		if err == nil {
			break
		}
		if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
			t.Fatalf("Accept failed: %v", err)
		}
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Accept")
		}
	}
	listenerWQ.EventUnregister(&entry)
	defer server.Close()

	// Fill both directions, so that each endpoint waits on its peer's ACKs
	// at save.
	for _, ep := range []tcpip.Endpoint{client, server} {
		for {
			if _, err := ep.Write(bytes.NewReader(make([]byte, 1024)), tcpip.WriteOptions{}); err != nil {
				if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
					t.Fatalf("Write failed: %v", err)
				}
				break
			}
		}
	}

	s.Pause()
	var buf bytes.Buffer
	_, err := state.Save(t.Context(), &buf, s)
	s.Resume()
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	restoredStack := stack.New(stack.Options{AllowLiveTCPMigration: true})
	defer restoredStack.Destroy()
	if _, err := state.Load(t.Context(), &buf, restoredStack); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	configure(restoredStack)
	resetsSent := restoredStack.Stats().TCP.ResetsSent.Value()
	received := restoredStack.Stats().TCP.ValidSegmentsReceived.Value()
	dropped := restoredStack.Stats().DroppedPackets.Value()
	restoredStack.Restore()

	// The probes are sent after Restore returns. Each endpoint receives the
	// probe of its peer and the reply to its own probe. A segment that
	// reaches an endpoint that cannot take it is dropped, and a segment that
	// matches no endpoint draws a reset, when the segment is delivered.
	if err := testutil.Poll(func() error {
		if got := restoredStack.Stats().TCP.ValidSegmentsReceived.Value() - received; got < 4 {
			return fmt.Errorf("got %d segments received after restore, want at least 2 probes and 2 replies", got)
		}
		return nil
	}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := restoredStack.Stats().TCP.ResetsSent.Value() - resetsSent; got != 0 {
		t.Errorf("got %d resets sent at restore, want 0", got)
	}
	if got := restoredStack.Stats().DroppedPackets.Value() - dropped; got != 0 {
		t.Errorf("got %d packets dropped at restore, want 0", got)
	}
}

// TestRestoreProbeKeepsDelayedACK checks that the probe sent at restore does
// not cancel an ACK that was delayed at save, as a peer that checks the
// sequence number before it processes the ACK field drops the probe without
// reading that field.
func TestRestoreProbeKeepsDelayedACK(t *testing.T) {
	c := testcontext.NewWithOpts(t, testcontext.Options{
		EnableV4: true,
		MTU:      e2e.DefaultMTU,
		Clock:    faketime.NewManualClock(),
	})
	defer c.Cleanup()
	c.Stack().SetAllowLiveTCPMigration(true)
	c.Stack().SetRemoveConf(true)

	// Negotiate window scaling, so that the byte that the peer sends below
	// leaves a window that is not a whole number of window units.
	c.CreateConnectedWithRawOptions(testcontext.TestInitialSequenceNumber, 30000, -1 /* epRcvBuf */, []byte{
		header.TCPOptionWS, 3, 0, header.TCPOptionNOP,
	})
	if c.RcvdWindowScale == 0 {
		t.Fatal("endpoint advertised no window scale")
	}
	// Leave quick ACK mode, so that the endpoint delays the ACK for the
	// peer's data.
	c.EP.SocketOptions().SetQuickAck(false)
	if _, err := c.EP.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	seg := c.GetPacket()
	wnd := header.TCP(header.IPv4(seg.AsSlice()).Payload()).WindowSize()
	seg.Release()
	iss := seqnum.Value(testcontext.TestInitialSequenceNumber)
	c.SendPacket([]byte{2}, &testcontext.Headers{
		SrcPort: testcontext.TestPort,
		DstPort: c.Port,
		Flags:   header.TCPFlagAck,
		SeqNum:  iss.Add(1),
		AckNum:  c.IRS.Add(1),
		RcvWnd:  30000,
	})
	// The receive queue size is read under the endpoint lock, so once it
	// includes the data, the endpoint has also delayed its ACK.
	if err := testutil.Poll(func() error {
		if got, err := c.EP.GetSockOptInt(tcpip.ReceiveQueueSizeOption); err != nil || got != 1 {
			return fmt.Errorf("receive queue size = (%d, %v), want 1", got, err)
		}
		return nil
	}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if b := c.GetPacketNonBlocking(); b != nil {
		b.Release()
		t.Fatal("ACK sent without delay")
	}

	restoredStack, ep := saveAndRestore(t, c)
	// The probe keeps the right edge of the window that the endpoint
	// advertised before the peer's byte.
	checkRestoreProbe(t, ep, c.IRS.Add(1), iss.Add(2), checker.TCPWindow(wnd))

	// 40 ms is the delayed ACK timeout.
	restoredStack.Clock().(*faketime.ManualClock).Advance(40 * time.Millisecond)
	pkt := ep.Read()
	if pkt == nil {
		t.Fatal("no ACK one delayed ACK timeout after restore")
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	checker.IPv4(t, v,
		checker.PayloadLen(header.TCPMinimumSize),
		checker.TCP(
			checker.DstPort(testcontext.TestPort),
			checker.TCPSeqNum(uint32(c.IRS.Add(2))),
			checker.TCPAckNum(uint32(iss.Add(2))),
			checker.TCPFlags(header.TCPFlagAck),
		),
	)
}

// drainSent reads n segments that c's endpoint sends and returns their payload
// size. The endpoint sends them from another goroutine, so it waits up to 5 s
// for them.
func drainSent(t *testing.T, c *testcontext.Context, n int) seqnum.Size {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var size seqnum.Size
	for i := 0; i < n; i++ {
		b := c.GetPacketWithTimeout(time.Until(deadline))
		if b == nil {
			t.Fatalf("got %d segments, want %d", i, n)
		}
		size += seqnum.Size(len(header.TCP(header.IPv4(b.AsSlice()).Payload()).Payload()))
		b.Release()
	}
	return size
}

// TestRestoreProbeKeepsCongestionWindow checks that the probe counts as a send,
// so that the endpoint keeps its congestion window when the reply to the probe
// comes more than an RTO after the last data that it sent.
func TestRestoreProbeKeepsCongestionWindow(t *testing.T) {
	data := make([]byte, 100000)
	c := testcontext.NewWithOpts(t, testcontext.Options{
		EnableV4: true,
		MTU:      e2e.DefaultMTU,
		Clock:    faketime.NewManualClock(),
	})
	defer c.Cleanup()
	c.Stack().SetAllowLiveTCPMigration(true)
	c.Stack().SetRemoveConf(true)

	c.CreateConnected(testcontext.TestInitialSequenceNumber, 30000, -1 /* epRcvBuf */)
	if _, err := c.EP.Write(bytes.NewReader(data), tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	// The initial window is InitialCwnd segments. Acknowledge it, which grows
	// the congestion window, and advertise a window of 15 segments, so that
	// exactly 15 segments are outstanding at save.
	first := drainSent(t, c, tcp.InitialCwnd)
	mss := first / tcp.InitialCwnd
	iss := seqnum.Value(testcontext.TestInitialSequenceNumber)
	c.SendPacket(nil, &testcontext.Headers{
		SrcPort: testcontext.TestPort,
		DstPort: c.Port,
		Flags:   header.TCPFlagAck,
		SeqNum:  iss.Add(1),
		AckNum:  c.IRS.Add(1).Add(first),
		RcvWnd:  15 * mss,
	})
	if second := drainSent(t, c, 15); second != 15*mss {
		t.Fatalf("sent %d bytes after the ACK, want %d", second, 15*mss)
	}
	var info tcpip.TCPInfoOption
	if err := c.EP.GetSockOpt(&info); err != nil {
		t.Fatalf("GetSockOpt(TCPInfoOption): %v", err)
	}
	if info.SndCwnd <= 10 {
		t.Fatalf("SndCwnd = %d before save, want more than the initial window", info.SndCwnd)
	}
	rto := info.RTO
	// Stay below the RTO, so the timer does not fire before save, but make
	// the last send older than one RTO when the restored endpoint sends.
	c.Stack().Clock().(*faketime.ManualClock).Advance(rto / 2)

	restoredStack, ep := saveAndRestore(t, c)
	checkRestoreProbe(t, ep, c.IRS.Add(1).Add(first), iss.Add(1))

	// Open the peer's window without acknowledging new data, so that the
	// endpoint sends as much as its congestion window allows. The restored
	// endpoint has 5 segments of room if it kept the congestion window.
	restoredStack.Clock().(*faketime.ManualClock).Advance(rto * 3 / 4)
	ack := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: c.BuildSegment(nil, &testcontext.Headers{
			SrcPort: testcontext.TestPort,
			DstPort: c.Port,
			Flags:   header.TCPFlagAck,
			SeqNum:  iss.Add(1),
			AckNum:  c.IRS.Add(1).Add(first),
			RcvWnd:  30000,
		}),
	})
	ep.InjectInbound(ipv4.ProtocolNumber, ack)
	ack.DecRef()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pkt := ep.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("no new data after the window opened, the congestion window was reset")
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	checker.IPv4(t, v,
		checker.TCP(
			checker.DstPort(testcontext.TestPort),
			checker.TCPSeqNum(uint32(c.IRS.Add(1).Add(first+15*mss))),
		),
	)
}

// TestTCPMigrationGSOChange checks that a connected endpoint that restores
// onto a NIC with different GSO support sends packets that match the new NIC.
func TestTCPMigrationGSOChange(t *testing.T) {
	for _, tc := range []struct {
		name       string
		srcHostGSO bool
		dstGSO     stack.SupportedGSO
		dstMTU     uint32
		wantGSO    stack.GSOType
	}{
		{
			name:       "NoGSOToGVisorGSO",
			srcHostGSO: false,
			dstGSO:     stack.GVisorGSOSupported,
			dstMTU:     e2e.DefaultMTU,
			wantGSO:    stack.GSOGvisor,
		},
		{
			name:       "NoGSOToHostGSO",
			srcHostGSO: false,
			dstGSO:     stack.HostGSOSupported,
			dstMTU:     e2e.DefaultMTU,
			wantGSO:    stack.GSOTCPv4,
		},
		{
			name:       "NoGSOToHostGSOSmallMTU",
			srcHostGSO: false,
			dstGSO:     stack.HostGSOSupported,
			dstMTU:     500,
			wantGSO:    stack.GSOTCPv4,
		},
		{
			name:       "HostGSOToNoGSO",
			srcHostGSO: true,
			dstGSO:     stack.GSONotSupported,
			dstMTU:     e2e.DefaultMTU,
			wantGSO:    stack.GSONone,
		},
		{
			name:       "HostGSOToGVisorGSO",
			srcHostGSO: true,
			dstGSO:     stack.GVisorGSOSupported,
			dstMTU:     e2e.DefaultMTU,
			wantGSO:    stack.GSOGvisor,
		},
		{
			name:       "HostGSOToHostGSO",
			srcHostGSO: true,
			dstGSO:     stack.HostGSOSupported,
			dstMTU:     e2e.DefaultMTU,
			wantGSO:    stack.GSOTCPv4,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testcontext.New(t, e2e.DefaultMTU)
			defer c.Cleanup()
			c.SetGSOEnabled(tc.srcHostGSO)

			c.Stack().SetAllowLiveTCPMigration(true)
			c.Stack().SetRemoveConf(true)

			c.CreateConnected(testcontext.TestInitialSequenceNumber, 30000, -1 /* epRcvBuf */)

			var buf bytes.Buffer
			if _, err := state.Save(t.Context(), &buf, c.Stack()); err != nil {
				t.Fatalf("Save failed: %v", err)
			}

			restoredStack := stack.New(stack.Options{
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			})
			restoredStack.SetAllowLiveTCPMigration(true)
			defer restoredStack.Destroy()

			if _, err := state.Load(t.Context(), bytes.NewReader(buf.Bytes()), restoredStack); err != nil {
				t.Fatalf("Load failed: %v", err)
			}

			ep := channel.New(1000, tc.dstMTU, "")
			ep.SupportedGSOKind = tc.dstGSO
			defer ep.Close()
			if err := restoredStack.CreateNIC(1, ep); err != nil {
				t.Fatalf("CreateNIC failed: %v", err)
			}
			if err := restoredStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
				Protocol:          header.IPv4ProtocolNumber,
				AddressWithPrefix: testcontext.StackAddrWithPrefix,
			}, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress failed: %v", err)
			}
			restoredStack.SetRouteTable([]tcpip.Route{
				{
					Destination: header.IPv4EmptySubnet,
					NIC:         1,
				},
			})

			restoredStack.Restore()
			eps := restoredStack.RegisteredEndpoints()
			if len(eps) != 1 {
				t.Fatalf("len(restoredStack.RegisteredEndpoints()) = %d, want 1", len(eps))
			}
			restoredEP, ok := eps[0].(tcpip.Endpoint)
			if !ok {
				t.Fatalf("restoredStack.RegisteredEndpoints()[0] = %T, want tcpip.Endpoint", eps[0])
			}
			mss, err := restoredEP.GetSockOptInt(tcpip.MaxSegOption)
			if err != nil {
				t.Fatalf("GetSockOptInt(MaxSegOption) failed: %v", err)
			}
			if maxMSS := int(tc.dstMTU) - header.IPv4MinimumSize - header.TCPMinimumSize; mss > maxMSS {
				t.Fatalf("MSS = %d, want <= %d for MTU %d", mss, maxMSS, tc.dstMTU)
			}

			payload := bytes.Repeat([]byte{'a'}, 2*int(e2e.DefaultMTU))
			var r bytes.Reader
			r.Reset(payload)
			if _, err := restoredEP.Write(&r, tcpip.WriteOptions{}); err != nil {
				t.Fatalf("restoredEP.Write failed: %v", err)
			}

			n, total, largest := 0, 0, 0
			for pkt := ep.Read(); pkt != nil; pkt = ep.Read() {
				n++
				gso := pkt.GSOOptions
				size := pkt.Data().Size()
				total += size
				largest = max(largest, size)
				pkt.DecRef()
				switch {
				case gso.Type != tc.wantGSO:
					t.Errorf("packet %d: GSO type = %v, want %v", n, gso.Type, tc.wantGSO)
				case gso.Type != stack.GSOTCPv4 && size > mss:
					// Without host GSO, the stack splits payloads into
					// segments of at most one MSS.
					t.Errorf("packet %d: payload size = %d, want <= MSS %d", n, size, mss)
				case gso.Type != stack.GSONone && int(gso.MSS) != mss:
					t.Errorf("packet %d: GSO MSS = %d, want %d", n, gso.MSS, mss)
				}
			}
			if total <= mss {
				t.Errorf("sent %d payload bytes in %d packets, want more than MSS %d", total, n, mss)
			}
			if tc.wantGSO == stack.GSOTCPv4 && largest <= mss {
				t.Errorf("largest payload size = %d, want > MSS %d with host GSO", largest, mss)
			}
		})
	}
}

// TestTCPMigrationSmallerMTUSACKRecovery checks that a connected endpoint that
// restores onto a NIC with a smaller MTU uses its new MSS to detect loss from
// SACK blocks.
func TestTCPMigrationSmallerMTUSACKRecovery(t *testing.T) {
	const (
		peerMSS = 1460
		dstMTU  = 500
		numSegs = 6
	)
	c := testcontext.New(t, e2e.DefaultMTU)
	defer c.Cleanup()
	e2e.SetStackSACKPermitted(t, c, true)
	// Detect loss with SACK blocks only, not with RACK. The endpoint keeps
	// this setting across save and restore.
	e2e.SetStackTCPRecovery(t, c, 0)
	// Keep the retransmission timer from resending segments during the
	// test. The endpoint also keeps this setting across save and restore.
	minRTO := tcpip.TCPMinRTOOption(time.Minute)
	if err := c.Stack().SetTransportProtocolOption(header.TCPProtocolNumber, &minRTO); err != nil {
		t.Fatalf("SetTransportProtocolOption(%T(%v)) failed: %v", minRTO, minRTO, err)
	}
	c.Stack().SetAllowLiveTCPMigration(true)
	c.Stack().SetRemoveConf(true)

	synOpts := make([]byte, header.TCPOptionsMaximumSize)
	offset := header.EncodeMSSOption(peerMSS, synOpts)
	offset += header.EncodeSACKPermittedOption(synOpts[offset:])
	offset += header.AddTCPOptionPadding(synOpts, offset)
	c.CreateConnectedWithRawOptions(testcontext.TestInitialSequenceNumber, 30000, -1 /* epRcvBuf */, synOpts[:offset])

	var buf bytes.Buffer
	if _, err := state.Save(t.Context(), &buf, c.Stack()); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	restoredStack := stack.New(stack.Options{
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
	})
	restoredStack.SetAllowLiveTCPMigration(true)
	defer restoredStack.Destroy()

	if _, err := state.Load(t.Context(), bytes.NewReader(buf.Bytes()), restoredStack); err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	ep := channel.New(1000, dstMTU, "")
	defer ep.Close()
	if err := restoredStack.CreateNIC(1, ep); err != nil {
		t.Fatalf("CreateNIC failed: %v", err)
	}
	if err := restoredStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: testcontext.StackAddrWithPrefix,
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress failed: %v", err)
	}
	restoredStack.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         1,
		},
	})

	restoredStack.Restore()
	eps := restoredStack.RegisteredEndpoints()
	if len(eps) != 1 {
		t.Fatalf("len(restoredStack.RegisteredEndpoints()) = %d, want 1", len(eps))
	}
	restoredEP, ok := eps[0].(tcpip.Endpoint)
	if !ok {
		t.Fatalf("restoredStack.RegisteredEndpoints()[0] = %T, want tcpip.Endpoint", eps[0])
	}
	mss, err := restoredEP.GetSockOptInt(tcpip.MaxSegOption)
	if err != nil {
		t.Fatalf("GetSockOptInt(MaxSegOption) failed: %v", err)
	}
	if maxMSS := dstMTU - header.IPv4MinimumSize - header.TCPMinimumSize; mss > maxMSS {
		t.Fatalf("MSS = %d, want <= %d for MTU %d", mss, maxMSS, dstMTU)
	}

	payload := bytes.Repeat([]byte{'a'}, numSegs*mss)
	var r bytes.Reader
	r.Reset(payload)
	if _, err := restoredEP.Write(&r, tcpip.WriteOptions{}); err != nil {
		t.Fatalf("restoredEP.Write failed: %v", err)
	}
	var seqs [numSegs]seqnum.Value
	for i := range seqs {
		pkt := ep.Read()
		if pkt == nil {
			t.Fatalf("got %d packets, want %d", i, numSegs)
		}
		seqs[i] = seqnum.Value(header.TCP(pkt.TransportHeader().Slice()).SequenceNumber())
		size := pkt.Data().Size()
		pkt.DecRef()
		if size != mss {
			t.Fatalf("packet %d: payload size = %d, want %d", i, size, mss)
		}
	}

	sendAck := func(ackNum seqnum.Value, blocks []header.SACKBlock) {
		t.Helper()
		opts := make([]byte, header.TCPOptionsMaximumSize)
		offset := 0
		if len(blocks) > 0 {
			offset += header.EncodeNOP(opts[offset:])
			offset += header.EncodeNOP(opts[offset:])
			offset += header.EncodeSACKBlocks(blocks, opts[offset:])
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: c.BuildSegment(nil, &testcontext.Headers{
				SrcPort: testcontext.TestPort,
				DstPort: c.Port,
				Flags:   header.TCPFlagAck,
				SeqNum:  testcontext.TestInitialSequenceNumber + 1,
				AckNum:  ackNum,
				RcvWnd:  30000,
				TCPOpts: opts[:offset],
			}),
		})
		ep.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	// Acknowledge the first segment. Then SACK the three segments after
	// the second one. More than two MSS of SACKed data above the second
	// segment mark it as lost.
	sendAck(seqs[1], nil)
	sendAck(seqs[1], []header.SACKBlock{{Start: seqs[2], End: seqs[5]}})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pkt := ep.ReadContext(ctx)
	if pkt == nil {
		t.Fatalf("timed out waiting for the retransmission of the second segment")
	}
	seq := seqnum.Value(header.TCP(pkt.TransportHeader().Slice()).SequenceNumber())
	pkt.DecRef()
	if seq != seqs[1] {
		t.Fatalf("retransmitted segment sequence number = %d, want %d", seq, seqs[1])
	}
	// The sender can send the retransmission before it increments the
	// counter.
	if err := testutil.Poll(func() error {
		if got := restoredStack.Stats().TCP.FastRetransmit.Value(); got != 1 {
			return fmt.Errorf("FastRetransmit = %d, want 1", got)
		}
		return nil
	}, 1*time.Second); err != nil {
		t.Error(err)
	}
}
