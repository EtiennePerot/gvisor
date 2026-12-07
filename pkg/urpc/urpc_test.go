// Copyright 2018 The gVisor Authors.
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

package urpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/unet"
)

type test struct {
}

type testArg struct {
	StringArg string
	IntArg    int
	FilePayload
}

type testResult struct {
	StringResult string
	IntResult    int
	FilePayload
}

func (t test) Func(a *testArg, r *testResult) error {
	r.StringResult = a.StringArg
	r.IntResult = a.IntArg
	return nil
}

func (t test) Err(a *testArg, r *testResult) error {
	return errors.New("test error")
}

func (t test) EchoErr(a *testArg, r *testResult) error {
	return errors.New(a.StringArg)
}

// bigNumberResult has a number that does not fit in `testResult.IntResult`.
type bigNumberResult struct {
	IntResult json.Number
}

func (t test) BigNumber(a *testArg, r *bigNumberResult) error {
	r.IntResult = json.Number(strings.Repeat("9", maxErrorBytes+1))
	return nil
}

func (t test) FailNoFile(a *testArg, r *testResult) error {
	if a.Files == nil {
		return errors.New("no file found")
	}

	return nil
}

func (t test) SendFile(a *testArg, r *testResult) error {
	r.Files = []*os.File{os.Stdin, os.Stdout, os.Stderr}
	return nil
}

func (t test) TooManyFiles(a *testArg, r *testResult) error {
	for i := 0; i <= maxFiles; i++ {
		r.Files = append(r.Files, os.Stdin)
	}
	return nil
}

func startServer(socket *unet.Socket) {
	s := NewServer()
	s.Register(test{})
	s.StartHandling(socket)
}

func testClient() (*Client, error) {
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		return nil, err
	}
	startServer(serverSock)

	return NewClient(clientSock), nil
}

func TestCall(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	var r testResult
	if err := c.Call("test.Func", &testArg{}, &r); err != nil {
		t.Errorf("basic call failed: %v", err)
	} else if r.StringResult != "" || r.IntResult != 0 {
		t.Errorf("unexpected result, got %v expected zero value", r)
	}
	if err := c.Call("test.Func", &testArg{StringArg: "hello"}, &r); err != nil {
		t.Errorf("basic call failed: %v", err)
	} else if r.StringResult != "hello" {
		t.Errorf("unexpected result, got %v expected hello", r.StringResult)
	}
	if err := c.Call("test.Func", &testArg{IntArg: 1}, &r); err != nil {
		t.Errorf("basic call failed: %v", err)
	} else if r.IntResult != 1 {
		t.Errorf("unexpected result, got %v expected 1", r.IntResult)
	}
}

func TestUnknownMethod(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	var r testResult
	if err := c.Call("test.Unknown", &testArg{}, &r); err == nil {
		t.Errorf("expected non-nil err, got nil")
	} else if err.Error() != ErrUnknownMethod.Error() {
		t.Errorf("expected test error, got %v", err)
	}
}

func TestErr(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	var r testResult
	if err := c.Call("test.Err", &testArg{}, &r); err == nil {
		t.Errorf("expected non-nil err, got nil")
	} else if err.Error() != "test error" {
		t.Errorf("expected test error, got %v", err)
	}
}

func TestRemoteErrorLimit(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	for _, tc := range []struct {
		name string
		msg  string
		want string
	}{
		{
			name: "at limit",
			msg:  strings.Repeat("x", maxErrorBytes),
			want: strings.Repeat("x", maxErrorBytes),
		},
		{
			name: "over limit",
			msg:  strings.Repeat("x", maxErrorBytes+1),
			want: strings.Repeat("x", maxErrorBytes) + "... [truncated 1 bytes]",
		},
		{
			// The limit is before the last byte of the four-byte character.
			name: "character at limit",
			msg:  strings.Repeat("x", maxErrorBytes-3) + "\U0001F600b",
			want: strings.Repeat("x", maxErrorBytes-3) + "... [truncated 5 bytes]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r testResult
			err := c.Call("test.EchoErr", &testArg{StringArg: tc.msg}, &r)
			var remoteErr RemoteError
			if !errors.As(err, &remoteErr) {
				t.Fatalf("got error %T, want RemoteError", err)
			}
			if remoteErr.Message != tc.want {
				t.Errorf("got message of %d bytes, want %d bytes", len(remoteErr.Message), len(tc.want))
			}
		})
	}
}

func TestDecodeErrorLimit(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	var r testResult
	err = c.Call("test.BigNumber", &testArg{}, &r)
	if err == nil {
		t.Fatalf("Call succeeded with a number that does not fit")
	}
	if !strings.Contains(err.Error(), "... [truncated ") {
		t.Errorf("got error of %d bytes, want a truncated error", len(err.Error()))
	}
}

func TestSendFile(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	var r testResult
	if err := c.Call("test.FailNoFile", &testArg{}, &r); err == nil {
		t.Errorf("expected non-nil err, got nil")
	}
	if err := c.Call("test.FailNoFile", &testArg{FilePayload: FilePayload{Files: []*os.File{os.Stdin, os.Stdout, os.Stdin}}}, &r); err != nil {
		t.Errorf("expected nil err, got %v", err)
	}
}

func TestRecvFile(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	var r testResult
	if err := c.Call("test.SendFile", &testArg{}, &r); err != nil {
		t.Errorf("expected nil err, got %v", err)
	}
	if r.Files == nil {
		t.Errorf("expected file, got nil")
	}
}

func TestShutdown(t *testing.T) {
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	clientSock.Close()

	s := NewServer()
	if err := s.Handle(serverSock); err == nil {
		t.Errorf("expected non-nil err, got nil")
	}
}

func TestTooManyFiles(t *testing.T) {
	c, err := testClient()
	if err != nil {
		t.Fatalf("error creating test client: %v", err)
	}
	defer c.Close()

	var r testResult
	var a testArg
	for i := 0; i <= maxFiles; i++ {
		a.Files = append(a.Files, os.Stdin)
	}

	// Client-side error.
	if err := c.Call("test.Func", &a, &r); err != ErrTooManyFiles {
		t.Errorf("expected ErrTooManyFiles, got %v", err)
	}

	// Server-side error.
	if err := c.Call("test.TooManyFiles", &testArg{}, &r); err == nil {
		t.Errorf("expected non-nil err, got nil")
	} else if err.Error() != "too many files" {
		t.Errorf("expected too many files, got %v", err.Error())
	}
}

// writeAll writes b to s.
func writeAll(s *unet.Socket, b []byte) error {
	for len(b) > 0 {
		n, err := s.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// stringMessage returns a message of size bytes
// (a JSON array that holds one string of that size minus JSON
// control characters).
func stringMessage(size int) []byte {
	return []byte(`["` + strings.Repeat("a", size-4) + `"]`)
}

// TestUnmarshalMessage checks which messages `unmarshal` accepts,
// and for which it calls `onLargeMessage`.
func TestUnmarshalMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		// msg returns the message.
		msg func() []byte
		// wantErr is a part of the expected error. Empty means no error.
		wantErr string
		// wantLarge is the expected number of calls of `onLargeMessage`.
		wantLarge int
	}{
		{name: "not large", msg: func() []byte { return stringMessage(largeMessageBytes) }},
		{name: "large", msg: func() []byte { return stringMessage(largeMessageBytes + 1) }, wantLarge: 1},
		{name: "at limit", msg: func() []byte { return stringMessage(MaxMessageBytes) }, wantLarge: 1},
		{name: "over limit", msg: func() []byte { return stringMessage(MaxMessageBytes + 1) }, wantErr: fmt.Sprintf("message exceeds %d bytes", MaxMessageBytes), wantLarge: 1},
		{name: "incomplete", msg: func() []byte { return []byte(`{"a":`) }, wantErr: "unexpected EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, receiver, err := unet.SocketPair(false)
			if err != nil {
				t.Fatalf("error creating socket pair: %v", err)
			}
			defer receiver.Close()
			msg := tc.msg()
			go func() {
				defer sender.Close()
				// The write fails if the receiver refuses the message.
				_ = writeAll(sender, msg)
			}()

			var got []string
			large := 0
			_, err = unmarshal(receiver, &got, func() { large++ })
			if large != tc.wantLarge {
				t.Errorf("got %d calls of onLargeMessage, expected %d", large, tc.wantLarge)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("got error %v, expected an error that contains %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unmarshal failed: %v", err)
			}
			if len(got) != 1 || len(got[0]) != len(msg)-4 {
				t.Errorf("got %d strings, expected one string of %d bytes", len(got), len(msg)-4)
			}
		})
	}
}

// TestOnLargeMessageBeforeEnd checks that unmarshal calls
// `onLargeMessage` **before** it receives the end of the message.
func TestOnLargeMessageBeforeEnd(t *testing.T) {
	sender, receiver, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("error creating socket pair: %v", err)
	}
	defer receiver.Close()

	// The sender sends the last byte only after the call of
	// `onLargeMessage`.
	msg := stringMessage(largeMessageBytes + 2)
	large := make(chan struct{})
	go func() {
		defer sender.Close()
		if err := writeAll(sender, msg[:len(msg)-1]); err != nil {
			return
		}
		select {
		case <-large:
			_ = writeAll(sender, msg[len(msg)-1:])
		case <-time.After(10 * time.Second):
			// unmarshal fails when the socket closes.
		}
	}()

	var got []string
	if _, err := unmarshal(receiver, &got, func() { close(large) }); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
}
