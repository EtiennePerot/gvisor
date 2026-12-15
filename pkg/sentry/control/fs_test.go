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

package control

import (
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/pkg/usermem"
)

type mockFDImpl struct {
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	data       []byte
	isSeekable bool
	readOffset int64
}

func (m *mockFDImpl) Release(context.Context) {}

func (m *mockFDImpl) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	if m.readOffset >= int64(len(m.data)) {
		return 0, io.EOF
	}
	n, err := dst.CopyOut(ctx, m.data[m.readOffset:])
	m.readOffset += int64(n)
	return int64(n), err
}

func (m *mockFDImpl) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, _ vfs.ReadOptions) (int64, error) {
	if !m.isSeekable {
		return 0, linuxerr.ESPIPE
	}
	if offset >= int64(len(m.data)) {
		return 0, io.EOF
	}
	n, err := dst.CopyOut(ctx, m.data[offset:])
	return int64(n), err
}

func setupMockFD(ctx context.Context, t *testing.T, data []byte, isSeekable bool) (*vfs.FileDescription, func()) {
	t.Helper()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init failed: %v", err)
	}
	vd := vfsObj.NewAnonVirtualDentry("mock")
	defer vd.DecRef(ctx)

	fd := &vfs.FileDescription{}
	impl := &mockFDImpl{
		data:       data,
		isSeekable: isSeekable,
	}

	creds := auth.CredentialsFromContext(ctx)
	if err := fd.Init(impl, linux.O_RDONLY, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("fd.Init failed: %v", err)
	}

	return fd, func() {
		fd.DecRef(ctx)
	}
}

func TestFdReader_Seekable(t *testing.T) {
	ctx := contexttest.Context(t)
	data := []byte("hello world")
	const seekable = true
	fd, cleanup := setupMockFD(ctx, t, data, seekable)
	defer cleanup()

	// Read from offset 0.
	reader0 := &fdReader{ctx: ctx, fd: fd, offset: 0}
	buf0 := make([]byte, 5)
	n, err := reader0.Read(buf0)
	if err != nil && err != io.EOF {
		t.Fatalf("Read failed: %v", err)
	}
	if n != 5 || string(buf0) != "hello" {
		t.Fatalf("got %d bytes %q, want 5 bytes %q", n, string(buf0), "hello")
	}

	// Read from offset 6 with a buffer larger than remaining data.
	reader6 := &fdReader{ctx: ctx, fd: fd, offset: 6}
	buf6 := make([]byte, 100)
	n, err = reader6.Read(buf6)
	if err != nil && err != io.EOF {
		t.Fatalf("Read failed: %v", err)
	}
	if n != 5 || string(buf6[:n]) != "world" {
		t.Fatalf("got %d bytes %q, want 5 bytes %q", n, string(buf6[:n]), "world")
	}

	// Ensure offset advanced correctly.
	if reader6.offset != 11 {
		t.Fatalf("got %d, want reader offset 11", reader6.offset)
	}

	// Read at or past EOF.
	readerEOF := &fdReader{ctx: ctx, fd: fd, offset: 11}
	bufEOF := make([]byte, 5)
	n, err = readerEOF.Read(bufEOF)
	if err != io.EOF {
		t.Fatalf("got %v, want io.EOF", err)
	}
	if n != 0 {
		t.Fatalf("got %d, want 0 bytes", n)
	}
}

func TestFdReader_NonSeekable(t *testing.T) {
	ctx := contexttest.Context(t)
	data := []byte("hello world")
	const seekable = false
	fd, cleanup := setupMockFD(ctx, t, data, seekable)
	defer cleanup()

	// Read from offset 0, should use Read (which works for non-seekable like pipes).
	// Let's read with a larger buffer than available data.
	reader0 := &fdReader{ctx: ctx, fd: fd, offset: 0}
	buf0 := make([]byte, 100)
	n, err := reader0.Read(buf0)
	if err != nil && err != io.EOF {
		t.Fatalf("Read failed: %v", err)
	}
	if n != 11 || string(buf0[:n]) != "hello world" {
		t.Fatalf("got %d bytes %q, want 11 bytes %q", n, string(buf0[:n]), "hello world")
	}

	// Read at or past EOF.
	bufEOF := make([]byte, 5)
	n, err = reader0.Read(bufEOF)
	if err != io.EOF {
		t.Fatalf("got %v, want io.EOF", err)
	}
	if n != 0 {
		t.Fatalf("got %d, want 0 bytes", n)
	}

	// Read from offset 6, should use PRead, which fails with ESPIPE.
	reader6 := &fdReader{ctx: ctx, fd: fd, offset: 6}
	buf6 := make([]byte, 5)
	_, err = reader6.Read(buf6)
	if !linuxerr.Equals(linuxerr.ESPIPE, err) {
		t.Fatalf("got %v, want ESPIPE", err)
	}
}

func TestIsDirectFSMount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fsType string
		data   string
		want   bool
	}{
		{name: "gofer directfs", fsType: "gofer", data: "directfs", want: true},
		{name: "9p directfs with options", fsType: "9p", data: "cache=remote,directfs,dcache=100", want: true},
		{name: "9p subtype directfs", fsType: "9p.foo", data: "directfs", want: true},
		{name: "9p empty subtype directfs", fsType: "9p.", data: "directfs", want: true},
		{name: "gofer subtype directfs", fsType: "gofer.foo", data: "directfs", want: true},
		{name: "directfs with zero value", fsType: "9p", data: "directfs=0", want: true},
		{name: "directfs with false value", fsType: "9p", data: "directfs=false", want: true},
		{name: "gofer without directfs", fsType: "gofer", data: "cache=remote", want: false},
		{name: "9p without directfs", fsType: "9p", data: "cache=remote", want: false},
		{name: "empty data", fsType: "9p", data: "", want: false},
		{name: "gofer option substring", fsType: "gofer", data: "nodirectfs,foo=directfs", want: false},
		{name: "tmpfs", fsType: "tmpfs", data: "directfs", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDirectFSMount(tc.fsType, tc.data); got != tc.want {
				t.Errorf("isDirectFSMount(%q, %q) = %t, want %t", tc.fsType, tc.data, got, tc.want)
			}
		})
	}
}

func TestFsMountCheckDirectFS(t *testing.T) {
	wantErr := errors.New("directfs denied")
	f := &Fs{
		CheckDirectFSMount: func() error { return wantErr },
	}
	for _, fsType := range []string{"gofer", "9p", "9p.foo", "9p."} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe() failed: %v", err)
		}
		defer w.Close()
		err = f.Mount(&MountOpts{
			Target:      "/mnt",
			FSType:      fsType,
			Data:        "cache=remote,directfs",
			FilePayload: urpc.FilePayload{Files: []*os.File{r}},
		}, nil)
		if !errors.Is(err, wantErr) {
			t.Errorf("Mount(FSType=%q) = %v, want %v", fsType, err, wantErr)
		}
		if _, statErr := r.Stat(); !errors.Is(statErr, os.ErrClosed) {
			t.Errorf("Mount(FSType=%q) did not close FilePayload file: Stat err = %v", fsType, statErr)
		}
	}

	nilCheck := &Fs{}
	if err := nilCheck.Mount(&MountOpts{
		Target: "/mnt",
		FSType: "9p",
		Data:   "directfs",
	}, nil); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Errorf("Mount with nil CheckDirectFSMount = %v, want error containing %q", err, "not permitted")
	}

	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()
	k.GlobalInit().Release(k.SupervisorContext())
	k.TestOnlySetGlobalInit(nil)

	for _, tc := range []struct {
		name       string
		fsType     string
		data       string
		checkFn    func() error
		wantCalled bool
	}{
		{
			name:   "gofer without directfs bypasses check",
			fsType: "gofer",
			data:   "cache=remote",
			checkFn: func() error {
				return wantErr
			},
		},
		{
			name:   "tmpfs with directfs bypasses check",
			fsType: "tmpfs",
			data:   "directfs",
			checkFn: func() error {
				return wantErr
			},
		},
		{
			name:   "gofer without directfs allowed with nil check",
			fsType: "gofer",
			data:   "cache=remote",
		},
		{
			name:       "directfs allowed when check returns nil",
			fsType:     "9p",
			data:       "directfs",
			checkFn:    func() error { return nil },
			wantCalled: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			var check func() error
			if tc.checkFn != nil {
				check = func() error {
					called = true
					return tc.checkFn()
				}
			}
			fs := &Fs{Kernel: k, CheckDirectFSMount: check}
			err := fs.Mount(&MountOpts{
				ContainerID: "nonexistent",
				Target:      "/mnt",
				FSType:      tc.fsType,
				Data:        tc.data,
			}, nil)
			if called != tc.wantCalled {
				t.Errorf("CheckDirectFSMount called = %t, want %t", called, tc.wantCalled)
			}
			if errors.Is(err, wantErr) || err == nil || !strings.Contains(err.Error(), "failed to find process associated with container") {
				t.Errorf("Mount() = %v, want container-not-found error past guard", err)
			}
		})
	}
}

func TestFsRead(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace() failed: %v", err)
	}
	defer mntns.DecRef(ctx)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)

	mntns.IncRef()
	if _, err := testutil.CreateTask(ctx, "init", k.GlobalInit(), mntns, root, root); err != nil {
		t.Fatalf("CreateTask() failed: %v", err)
	}

	// Create a regular file, a FIFO, a character device, and a directory in the root tmpfs.
	regFD, err := k.VFS().OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("/hello.txt"),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(/hello.txt) failed: %v", err)
	}
	if _, err := regFD.Write(ctx, usermem.BytesIOSequence([]byte("hello-world")), vfs.WriteOptions{}); err != nil {
		regFD.DecRef(ctx)
		t.Fatalf("Write(/hello.txt) failed: %v", err)
	}
	regFD.DecRef(ctx)

	if err := k.VFS().MknodAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("/pipe"),
	}, &vfs.MknodOptions{Mode: linux.S_IFIFO | 0644}); err != nil {
		t.Fatalf("MknodAt(/pipe) failed: %v", err)
	}

	if err := k.VFS().MknodAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("/chardev"),
	}, &vfs.MknodOptions{Mode: linux.S_IFCHR | 0644, DevMajor: 250, DevMinor: 0}); err != nil {
		t.Fatalf("MknodAt(/chardev) failed: %v", err)
	}

	if err := k.VFS().MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("/dir"),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(/dir) failed: %v", err)
	}

	fs := &Fs{Kernel: k}
	tmpDir := t.TempDir()
	readToString := func(path string, offset, size int64) (string, error) {
		f, err := os.CreateTemp(tmpDir, "fsread-*")
		if err != nil {
			t.Fatalf("os.CreateTemp() failed: %v", err)
		}
		defer f.Close()
		err = fs.Read(&ReadOpts{
			Path:        path,
			Offset:      offset,
			Size:        size,
			FilePayload: urpc.FilePayload{Files: []*os.File{f}},
		}, nil)
		if err != nil {
			return "", err
		}
		data, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatalf("os.ReadFile() failed: %v", err)
		}
		return string(data), nil
	}

	for _, tc := range []struct {
		name    string
		path    string
		offset  int64
		size    int64
		want    string
		wantErr string
	}{
		{name: "full", path: "/hello.txt", offset: 0, size: 0, want: "hello-world"},
		{name: "prefix_truncated", path: "/hello.txt", offset: 0, size: 5, want: "hello"},
		{name: "middle_slice", path: "/hello.txt", offset: 2, size: 3, want: "llo"},
		{name: "offset_to_eof", path: "/hello.txt", offset: 6, size: 0, want: "world"},
		{name: "offset_at_eof", path: "/hello.txt", offset: 11, size: 0, want: ""},
		{name: "offset_max_int64", path: "/hello.txt", offset: math.MaxInt64, size: 0, want: ""},
		{name: "fifo", path: "/pipe", wantErr: "not a regular file"},
		{name: "chardev", path: "/chardev", wantErr: "not a regular file"},
		{name: "dir", path: "/dir", wantErr: "not a regular file"},
		{name: "negative_offset", path: "/hello.txt", offset: -1, wantErr: "offset must be non-negative"},
		{name: "negative_size", path: "/hello.txt", size: -1, wantErr: "size must be non-negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readToString(tc.path, tc.offset, tc.size)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("Read(%q, %d, %d) err = %v, want substring %q", tc.path, tc.offset, tc.size, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("Read(%q, %d, %d) = (%q, %v), want (%q, nil)", tc.path, tc.offset, tc.size, got, err, tc.want)
			}
		})
	}
}
