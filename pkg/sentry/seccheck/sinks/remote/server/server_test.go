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

package server

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	pb "gvisor.dev/gvisor/pkg/sentry/seccheck/points/points_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/remote/wire"
)

type testHandler struct {
	msgs    chan string
	failMsg string
}

func (h *testHandler) NewClient() (MessageHandler, error) {
	return h, nil
}

func (h *testHandler) Message(_ []byte, _ wire.Header, payload []byte) error {
	msg := string(payload)
	if msg == h.failMsg {
		return errors.New("handler error")
	}
	h.msgs <- msg
	return nil
}

func (h *testHandler) Version() uint32 {
	return wire.CurrentVersion
}

func (h *testHandler) Close() {}

// connect connects to the server and performs the handshake.
func connect(t *testing.T, endpoint string) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: endpoint}); err != nil {
		t.Fatalf("connect(%q): %v", endpoint, err)
	}
	hs, err := proto.Marshal(&pb.Handshake{Version: wire.CurrentVersion})
	if err != nil {
		t.Fatalf("marshal handshake: %v", err)
	}
	if _, err := unix.Write(fd, hs); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	var in [1024]byte
	if _, err := unix.Read(fd, in[:]); err != nil {
		t.Fatalf("read handshake: %v", err)
	}
	return fd
}

// message returns a well-formed message with the given payload.
func message(payload []byte) []byte {
	hdr := wire.Header{
		HeaderSize:  uint16(wire.HeaderStructSize),
		MessageType: uint16(pb.MessageType_MESSAGE_CONTAINER_START),
	}
	out := make([]byte, wire.HeaderStructSize+len(payload))
	hdr.MarshalUnsafe(out)
	copy(out[wire.HeaderStructSize:], payload)
	return out
}

func TestMalformedMessagesAreDropped(t *testing.T) {
	origMaxMessageSize := maxMessageSize
	maxMessageSize = 128
	defer func() { maxMessageSize = origMaxMessageSize }()

	h := &testHandler{
		msgs:    make(chan string, 16),
		failMsg: "fail",
	}
	var s CommonServer
	s.Init(filepath.Join(t.TempDir(), "remote.sock"), h)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Close()
	fd := connect(t, s.Endpoint)

	// A message smaller than the header.
	if _, err := unix.Write(fd, []byte{1}); err != nil {
		t.Fatalf("write: %v", err)
	}
	// A header that claims to be larger than the message.
	badLargeHdr := message(nil)
	badLargeHdr[0] = 0xff
	if _, err := unix.Write(fd, badLargeHdr); err != nil {
		t.Fatalf("write: %v", err)
	}
	// A header that claims to be smaller than wire.HeaderStructSize.
	badSmallHdr := message([]byte("ignored"))
	badSmallHdr[0] = 0
	badSmallHdr[1] = 0
	if _, err := unix.Write(fd, badSmallHdr); err != nil {
		t.Fatalf("write: %v", err)
	}
	// A message larger than maxMessageSize.
	big := message(make([]byte, maxMessageSize))
	if _, err := unix.Write(fd, big); err != nil {
		t.Fatalf("write: %v", err)
	}
	// A valid message whose handler returns an error.
	if _, err := unix.Write(fd, message([]byte("fail"))); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The connection still works, and only the valid message is recorded.
	if _, err := unix.Write(fd, message([]byte("ok"))); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case got := <-h.msgs:
		if got != "ok" {
			t.Errorf("got message %q, want %q", got, "ok")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for valid message")
	}
	if n := len(h.msgs); n != 0 {
		t.Errorf("got %d extra messages, want 0", n)
	}
}
