// Copyright 2019 The gVisor Authors.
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

// Package uds contains helpers for testing external UDS functionality.
package uds

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/unet"
)

func doEcho(s *unet.Socket) error {
	buf := make([]byte, 512)
	n, err := s.Read(buf)
	if err != nil {
		return fmt.Errorf("failed to read: %d, %w", n, err)
	}

	n, err = s.Write(buf[:n])
	if err != nil {
		return fmt.Errorf("failed to write: %d, %w", n, err)
	}
	return nil
}

// createEchoServer creates a socket that echoes back anything received.
func createEchoServer(path string, protocol int) (cleanup func(), err error) {
	fd, err := unix.Socket(unix.AF_UNIX, protocol, 0)
	if err != nil {
		return nil, fmt.Errorf("error creating echo(%d) socket: %v", protocol, err)
	}

	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return nil, fmt.Errorf("error binding echo(%d) socket: %v", protocol, err)
	}

	if err := unix.Listen(fd, 0); err != nil {
		return nil, fmt.Errorf("error listening echo(%d) socket: %v", protocol, err)
	}

	server, err := unet.NewServerSocket(fd)
	if err != nil {
		return nil, fmt.Errorf("error creating echo(%d) unet socket: %v", protocol, err)
	}

	acceptAndEchoOne := func() error {
		s, err := server.Accept()
		if err != nil {
			return fmt.Errorf("failed to accept: %v", err)
		}
		defer s.Close()

		for {
			if err := doEcho(s); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
		}
	}

	go func() {
		for {
			if err := acceptAndEchoOne(); err != nil {
				log.Warningf("Failed to handle echo(%d) socket: %v", protocol, err)
				return
			}
		}
	}()

	cleanup = func() {
		if err := server.Close(); err != nil {
			log.Warningf("Failed to close echo(%d) socket: %v", protocol, err)
		}
	}

	return cleanup, nil
}

// echoGroupGID is the group of the echo-group sockets. Any group the test
// processes do not hold works, but it must match kEchoGroupGid in
// test/syscalls/linux/connect_external.cc.
const echoGroupGID = 65533

// createGroupEchoServer creates an echo server that only its group may connect
// to. As root the group is echoGroupGID, otherwise it stays the one this
// process was created with.
func createGroupEchoServer(path string, protocol int) (cleanup func(), err error) {
	cleanup, err = createEchoServer(path, protocol)
	if err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, -1, echoGroupGID); err != nil {
			log.Warningf("Failed to set echo(%d) socket group: %v", protocol, err)
		}
	}
	// Tests that need the group restriction skip without it, which happens on a
	// filesystem that refuses to chmod a socket.
	if err := os.Chmod(path, 0660); err != nil {
		log.Warningf("Failed to set echo(%d) socket mode: %v", protocol, err)
	}
	return cleanup, nil
}

// createEchoClient connects to the given socket and turns into an echo client.
// Connects again when a connection ends, until `cleanup` runs.
func createEchoClient(path string, protocol int) (cleanup func(), err error) {
	usePacket := protocol == unix.SOCK_SEQPACKET
	done := make(chan struct{})
	go func() {
		var delay time.Duration
		for {
			select {
			case <-done:
				return
			case <-time.After(delay):
			}
			sock, err := unet.Connect(path, usePacket)
			log.Infof("Connecting to UDS at %q, got %v", path, err)
			if err != nil {
				// Wait and try again.
				delay = 500 * time.Millisecond
				continue
			}
			for {
				log.Infof("Connected to UDS at %q, running echo client", path)
				if err := doEcho(sock); err != nil {
					break
				}
			}
			sock.Close()
			delay = 100 * time.Millisecond
		}
	}()

	return func() { close(done) }, nil
}

// createNonListeningSocket creates a socket that is bound but not listening.
//
// Only relevant for stream, seqpacket sockets.
func createNonListeningSocket(path string, protocol int) (cleanup func(), err error) {
	fd, err := unix.Socket(unix.AF_UNIX, protocol, 0)
	if err != nil {
		return nil, fmt.Errorf("error creating nonlistening(%d) socket: %v", protocol, err)
	}

	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return nil, fmt.Errorf("error binding nonlistening(%d) socket: %v", protocol, err)
	}

	cleanup = func() {
		if err := unix.Close(fd); err != nil {
			log.Warningf("Failed to close nonlistening(%d) socket: %v", protocol, err)
		}
	}

	return cleanup, nil
}

// createNullSocket creates a socket that reads anything received.
//
// Only works for dgram sockets.
func createNullSocket(path string, protocol int) (cleanup func(), err error) {
	fd, err := unix.Socket(unix.AF_UNIX, protocol, 0)
	if err != nil {
		return nil, fmt.Errorf("error creating null(%d) socket: %v", protocol, err)
	}

	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return nil, fmt.Errorf("error binding null(%d) socket: %v", protocol, err)
	}

	s, err := unet.NewSocket(fd)
	if err != nil {
		return nil, fmt.Errorf("error creating null(%d) unet socket: %v", protocol, err)
	}

	go func() {
		buf := make([]byte, 512)
		for {
			n, err := s.Read(buf)
			if err != nil {
				log.Warningf("failed to read: %d, %v", n, err)
				return
			}
		}
	}()

	cleanup = func() {
		if err := s.Close(); err != nil {
			log.Warningf("Failed to close null(%d) socket: %v", protocol, err)
		}
	}

	return cleanup, nil
}

// createPipeWriter creates a pipe that writes a sequence of bytes starting from
// 0 to 256, wrapping it back to 0.
func createPipeWriter(path string) (func(), error) {
	if err := unix.Mkfifo(path, 0644); err != nil {
		return nil, err
	}

	// Open in another goroutine because open blocks until there is reader. Use a
	// channel to send the file over to the cleanup routine, because closing the
	// file triggers the goroutine to exit.
	writerCh := make(chan *os.File, 1)
	go func() {
		writer, err := os.OpenFile(path, os.O_WRONLY, 0)
		writerCh <- writer
		if err != nil {
			log.Warningf("Failed to open pipe: %v", err)
			return
		}

		for i := 0; ; i++ {
			if _, err := writer.Write([]byte{byte(i)}); err != nil {
				log.Warningf("Failed to write to pipe: %v", err)
				return
			}
		}
	}()

	cleanup := func() {
		// Kick the goroutine in case it's blocked waiting for a reader.
		if kicker, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0); err != nil {
			log.Warningf("Failed to kick pipe writer: %v", err)
			return
		} else {
			_ = kicker.Close()
		}

		writer := <-writerCh
		if writer != nil {
			if err := writer.Close(); err != nil {
				log.Warningf("Failed to close pipe writer: %v", err)
			}
		}
	}
	return cleanup, nil
}

// createPipeReader creates a pipe that reads from the pipe and expects a
// sequence of bytes starting from 0 to 256, wrapping it back to 0.
func createPipeReader(path string) (func(), error) {
	if err := unix.Mkfifo(path, 0644); err != nil {
		return nil, err
	}

	// Open in another goroutine because open blocks until there is writer. Use a
	// channel to send the file over to the cleanup routine, because closing the
	// file triggers the goroutine to exit.
	readerCh := make(chan *os.File, 1)
	go func() {
		reader, err := os.OpenFile(path, os.O_RDONLY, 0)
		readerCh <- reader
		if err != nil {
			log.Warningf("Failed to open pipe: %v", err)
			return
		}

		var buf [1]byte
		prev := byte(0xff)
		for {
			if _, err := reader.Read(buf[:]); err != nil {
				log.Warningf("Failed to read to pipe: %v", err)
				return
			}
			if want, got := prev+1, buf[0]; want != got {
				panic(fmt.Sprintf("Wrong byte read from pipe, want: %v, got: %v", want, got))
			}
			prev = buf[0]
		}
	}()

	cleanup := func() {
		// Kick the goroutine in case it's blocked waiting for a reader.
		kicker, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			log.Warningf("Failed to kick pipe reader: %v", err)
			return
		}
		_ = kicker.Close()

		reader := <-readerCh
		if reader != nil {
			if err := reader.Close(); err != nil {
				log.Warningf("Failed to close pipe reader: %v", err)
			}
		}
	}
	return cleanup, nil
}

type socketCreator func(path string, proto int) (cleanup func(), err error)
type socketCreatorSpec struct {
	protocol int
	name     string
	sockets  map[string]socketCreator
}

// createSocketTree creates a local tree of unix domain sockets for use in
// testing as per specs.
func createSocketTree(baseDir string, specs []socketCreatorSpec) (string, func(), error) {
	dir, err := os.MkdirTemp(baseDir, "sockets")
	if err != nil {
		return "", nil, fmt.Errorf("error creating temp dir: %v", err)
	}
	cu := cleanup.Make(func() {
		_ = os.RemoveAll(dir)
	})
	defer cu.Clean()

	// Let unprivileged test processes reach the sockets.
	if err := os.Chmod(dir, 0755); err != nil {
		return "", nil, fmt.Errorf("error setting mode of %q: %v", dir, err)
	}

	for _, proto := range specs {
		protoDir := filepath.Join(dir, proto.name)
		if err := os.Mkdir(protoDir, 0755); err != nil {
			return "", nil, fmt.Errorf("error creating %s dir: %v", proto.name, err)
		}

		for name, fn := range proto.sockets {
			path := filepath.Join(protoDir, name)
			cleanup, err := fn(path, proto.protocol)
			if err != nil {
				return "", nil, fmt.Errorf("error creating %s %s socket: %v", proto.name, name, err)
			}
			cu.Add(cleanup)
		}
	}

	return dir, cu.Release(), nil
}

// CreateBoundUDSTree creates a local tree of bound unix domain sockets that
// are ready to accept connections.
//
// These are created at locations:
//   - /stream/echo
//   - /stream/echo-group
//   - /stream/nonlistening
//   - /seqpacket/echo
//   - /seqpacket/nonlistening
//   - /dgram/null
func CreateBoundUDSTree(baseDir string) (string, func(), error) {
	return createSocketTree(baseDir, []socketCreatorSpec{
		{
			protocol: unix.SOCK_STREAM,
			name:     "stream",
			sockets: map[string]socketCreator{
				"echo":         createEchoServer,
				"echo-group":   createGroupEchoServer,
				"nonlistening": createNonListeningSocket,
			},
		},
		{
			protocol: unix.SOCK_SEQPACKET,
			name:     "seqpacket",
			sockets: map[string]socketCreator{
				"echo":         createEchoServer,
				"nonlistening": createNonListeningSocket,
			},
		},
		{
			protocol: unix.SOCK_DGRAM,
			name:     "dgram",
			sockets: map[string]socketCreator{
				"null": createNullSocket,
			},
		},
	})
}

// CreateSocketConnectors creates goroutines that will attempt to connect to
// sockets at the following locations, and turn into an echo client once
// connected:
//   - /stream/created-in-sandbox{-epoll}
//   - /seqpacket/created-in-sandbox{-epoll}
func CreateSocketConnectors(baseDir string) (string, func(), error) {
	return createSocketTree(baseDir, []socketCreatorSpec{
		{
			protocol: unix.SOCK_STREAM,
			name:     "stream",
			sockets: map[string]socketCreator{
				"created-in-sandbox":       createEchoClient,
				"created-in-sandbox-epoll": createEchoClient,
			},
		},
		{
			protocol: unix.SOCK_SEQPACKET,
			name:     "seqpacket",
			sockets: map[string]socketCreator{
				"created-in-sandbox":       createEchoClient,
				"created-in-sandbox-epoll": createEchoClient,
			},
		},
	})
}

type pipeCreator func(path string) (cleanup func(), err error)

// createIdlePipe creates a pipe that no test helper opens, and next to it the
// pipe "<path>-release", which the helper holds open. When a call
// that blocks on the idle pipe does not return in time, the test writes a
// byte to the release pipe. From then until cleanup, the helper keeps opening
// the idle pipe for reading and writing, drains it and writes one byte to it.
// This ends the blocked open, read or write, so that a failing test ends
// instead of timing out. A test that passes never sees a peer on the idle
// pipe, however long it takes to start.
func createIdlePipe(path string) (func(), error) {
	releasePath := path + "-release"
	for _, p := range []string{path, releasePath} {
		if err := unix.Mkfifo(p, 0644); err != nil {
			return nil, err
		}
	}
	// Opened for reading and writing, the release pipe always has a reader,
	// so a test's O_WRONLY|O_NONBLOCK open succeeds, and a writer, so a read
	// waits for data instead of returning EOF.
	release, err := os.OpenFile(releasePath, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		// Read returns when a test writes its request, or fails when cleanup
		// closes the release pipe.
		var request [1]byte
		if _, err := release.Read(request[:]); err != nil {
			return
		}
		buf := make([]byte, 1<<20)
		for {
			// Use unix calls: os.File would wait in the netpoller instead of
			// returning EAGAIN.
			fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				log.Warningf("Failed to open idle pipe %q: %v", path, err)
			} else {
				// Read and Write fail with EAGAIN when the pipe is empty or full.
				if _, err := unix.Read(fd, buf); err != nil && err != unix.EAGAIN {
					log.Warningf("Failed to drain idle pipe %q: %v", path, err)
				}
				if _, err := unix.Write(fd, buf[:1]); err != nil && err != unix.EAGAIN {
					log.Warningf("Failed to write to idle pipe %q: %v", path, err)
				}
				// Keep the pipe open long enough for a peer check that polls,
				// as the Sentry's does every 100 ms, to see it.
				time.Sleep(150 * time.Millisecond)
				_ = unix.Close(fd)
			}
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	return func() {
		close(stop)
		_ = release.Close()
		<-stopped
	}, nil
}

// CreateFifoTree creates a local tree of fifo files for use in testing:
//
//   - /in
//   - /out
//   - /idle
//   - /idle-release
func CreateFifoTree(baseDir string) (string, func(), error) {
	dir, err := os.MkdirTemp(baseDir, "pipes")
	if err != nil {
		return "", nil, fmt.Errorf("error creating temp dir: %v", err)
	}
	cu := cleanup.Make(func() {
		_ = os.RemoveAll(dir)
	})
	defer cu.Clean()

	for _, pipe := range []struct {
		name string
		ctor pipeCreator
	}{
		{
			name: "in", ctor: createPipeWriter,
		},
		{
			name: "out", ctor: createPipeReader,
		},
		{
			name: "idle", ctor: createIdlePipe,
		},
	} {
		cleanup, err := pipe.ctor(filepath.Join(dir, pipe.name))
		if err != nil {
			return "", nil, fmt.Errorf("error creating %q pipe: %w", pipe.name, err)
		}
		cu.Add(cleanup)
	}

	return dir, cu.Release(), nil
}
