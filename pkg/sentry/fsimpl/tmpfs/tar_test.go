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

package tmpfs

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestTarSubsecondMtimeRoundTrip(t *testing.T) {
	ctx := contexttest.Context(t)
	mtime := time.Unix(1700000000, 123456789)
	for _, nanos := range []bool{false, true} {
		fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./file", nil))
		fs.tarNanosecondTimestamps = nanos
		fs.root.inode.impl.(*directory).childMap["file"].inode.mtime.Store(mtime.UnixNano())
		var out bytes.Buffer
		if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
			t.Fatalf("tarWrite: %v", err)
		}
		want := mtime.Round(time.Second).UnixNano()
		if nanos {
			want = mtime.UnixNano()
		}
		restored := mountFromTarTestOnly(t, ctx, &out)
		if got := restored.root.inode.impl.(*directory).childMap["file"].inode.mtime.Load(); got != want {
			t.Errorf("tarNanosecondTimestamps=%t: mtime = %d, want %d", nanos, got, want)
		}
	}
}

func TestTarXattrRoundTrip(t *testing.T) {
	want := map[string]string{
		"user.empty":  "",
		"user.binary": "\x00\xff\x80\n=",
		"user.\xff":   "non-UTF8 name",
	}
	d := dentry{inode: &inode{fs: &filesystem{}, impl: &directory{}}}
	d.inode.xattrs.SetRawXattrs(want)
	hdr, err := d.createTarHeader("./", make(map[uint64]string))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	hdr, err = tar.NewReader(&buf).Next()
	if err != nil {
		t.Fatal(err)
	}
	var restored inode
	restored.setXattrsFromPAXRecords(hdr)
	if got := restored.xattrs.RawXattrs(); !reflect.DeepEqual(got, want) {
		t.Errorf("restored xattrs = %q, want %q", got, want)
	}
}

// tarWithEntries returns a tar archive with a root directory and the given
// entries.
func tarWithEntries(t *testing.T, hdrs []*tar.Header, contents [][]byte) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "./",
		Typeflag: tar.TypeDir,
		Mode:     0755,
	}); err != nil {
		t.Fatalf("tar.WriteHeader(dir): %v", err)
	}
	for i, hdr := range hdrs {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar.WriteHeader(%s): %v", hdr.Name, err)
		}
		if _, err := tw.Write(contents[i]); err != nil {
			t.Fatalf("tar.Writer.Write(%s): %v", hdr.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar.Writer.Close: %v", err)
	}
	return &buf
}

// tarWithFile returns a tar archive with a root directory and one regular file.
func tarWithFile(t *testing.T, name string, content []byte) *bytes.Buffer {
	t.Helper()
	return tarWithEntries(t, []*tar.Header{{
		Name:     name,
		Typeflag: tar.TypeReg,
		Mode:     0644,
		Size:     int64(len(content)),
	}}, [][]byte{content})
}

// mountFromTarTestOnly mounts a tmpfs from the tar archive in src. The mount
// is released when the test ends.
func mountFromTarTestOnly(t *testing.T, ctx context.Context, src io.Reader) *filesystem {
	t.Helper()
	mntns, fs, err := mountFromTarWithOptionsTestOnly(t, ctx, "", src)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	return fs
}

// mountFromTarWithOptionsTestOnly mounts a tmpfs with the given mount options
// and SourceTar, returning the mount namespace and filesystem or the mount error.
func mountFromTarWithOptionsTestOnly(t *testing.T, ctx context.Context, mountData string, src io.Reader) (*vfs.MountNamespace, *filesystem, error) {
	t.Helper()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("tmpfs", FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	mntns, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", "tmpfs", &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: mountData,
			InternalData: FilesystemOpts{
				SourceTar: io.NopCloser(src),
			},
		},
	}, nil)
	if err != nil {
		return nil, nil, err
	}
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	fs, ok := root.Mount().Filesystem().Impl().(*filesystem)
	if !ok {
		mntns.DecRef(ctx)
		t.Fatalf("root filesystem is %T, want *tmpfs.filesystem", root.Mount().Filesystem().Impl())
	}
	return mntns, fs, nil
}

// newMountFromSourceTarTestOnly mounts a tmpfs with src as its SourceTar and
// returns the mount namespace or the mount error. Unlike mountFromTarTestOnly,
// src is passed as is, so GetFilesystem closes it.
func newMountFromSourceTarTestOnly(ctx context.Context, src io.ReadCloser) (*vfs.MountNamespace, error) {
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		return nil, fmt.Errorf("VFS init: %w", err)
	}
	vfsObj.MustRegisterFilesystemType("tmpfs", FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	return vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", "tmpfs", &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOpts{
				SourceTar: src,
			},
		},
	}, nil)
}

// readFileFromTar returns the content of the named regular file in src.
func readFileFromTar(t *testing.T, src io.Reader, name string) []byte {
	t.Helper()
	tr := tar.NewReader(src)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			t.Fatalf("tar archive has no entry for %s", name)
		}
		if err != nil {
			t.Fatalf("tar.Reader.Next: %v", err)
		}
		if hdr.Name != name {
			continue
		}
		got, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("reading %s from archive: %v", name, err)
		}
		return got
	}
}

// randomBytes returns size random bytes.
func randomBytes(size int) []byte {
	b := make([]byte, size)
	rand.Read(b)
	return b
}

// TestSourceTarLongSymlinkRelease is a regression test for a pagesUsed
// underflow on teardown. symlinkFromTar did not account the page that decRef
// unaccounts for long symlink targets.
func TestSourceTarLongSymlinkRelease(t *testing.T) {
	ctx := contexttest.Context(t)

	// A target of length shortSymlinkLen takes the long-symlink path.
	src := tarWithEntries(t, []*tar.Header{{
		Name:     "./longlink",
		Typeflag: tar.TypeSymlink,
		Linkname: strings.Repeat("a", shortSymlinkLen),
		Mode:     0777,
	}}, [][]byte{nil})

	// Without the fix, the release on cleanup underflows fs.pagesUsed and panics.
	mountFromTarTestOnly(t, ctx, src)
}

// TestTarRegularFileRoundTrip checks that file contents survive a restore and
// archive. Sizes straddle the 32 KiB io.Copy buffer.
func TestTarRegularFileRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 32<<10 - 1, 32 << 10, 32<<10 + 1, 4<<20 + 1234} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			ctx := contexttest.Context(t)
			want := randomBytes(size)
			fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./file", want))

			var out bytes.Buffer
			if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
				t.Fatalf("tarWrite: %v", err)
			}
			if got := readFileFromTar(t, &out, "./file"); !bytes.Equal(got, want) {
				t.Fatalf("./file content differs after round trip (got %d bytes, want %d)", len(got), len(want))
			}
		})
	}
}

// tarHeaderHookWriter passes writes through to w, and calls onHeader with the
// entry name of each ustar header block written to it.
type tarHeaderHookWriter struct {
	w        io.Writer
	onHeader func(name string)
}

// Write implements io.Writer.Write.
func (hw *tarHeaderHookWriter) Write(p []byte) (int, error) {
	// archive/tar.Writer writes each header block with a single Write call.
	if len(p) == 512 && bytes.HasPrefix(p[257:], []byte("ustar")) {
		name, _, _ := bytes.Cut(p[:100], []byte{0})
		hw.onHeader(string(name))
	}
	return hw.w.Write(p)
}

// TestTarRegularFileSizeChange checks that the size of a regular file cannot
// change between the write of its tar header and the copy of its contents.
func TestTarRegularFileSizeChange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		newSize uint64
	}{
		{name: "grow", newSize: 3 << 12},
		{name: "shrink", newSize: 1 << 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			want := randomBytes(2 << 12)
			fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./file", want))
			rf := fs.root.inode.impl.(*directory).childMap["file"].inode.impl.(*regularFile)

			resized := false
			var out bytes.Buffer
			dst := &tarHeaderHookWriter{w: &out, onHeader: func(name string) {
				if name != "./file" {
					return
				}
				// Resize the file as a concurrent write or truncate would. This
				// is only possible if tarWrite does not hold inode.mu.
				if !rf.inode.mu.mu.TryLock() {
					return
				}
				defer rf.inode.mu.mu.Unlock()
				if err := rf.truncateNoTimeUpdateLocked(tc.newSize); err != nil {
					t.Errorf("truncateNoTimeUpdateLocked(%d): %v", tc.newSize, err)
				}
				resized = true
			}}
			if err := fs.tarWrite(ctx, dst, &tarDefaultWriterCallbacks{}); err != nil {
				t.Fatalf("tarWrite: %v", err)
			}
			if resized {
				t.Errorf("./file was resized after its tar header was written")
			}
			if got := readFileFromTar(t, &out, "./file"); !bytes.Equal(got, want) {
				t.Errorf("./file content differs after round trip (got %d bytes, want %d)", len(got), len(want))
			}
		})
	}
}

// TestTarRegularFileAllocation checks that restore and archive memory use does
// not scale with file size.
func TestTarRegularFileAllocation(t *testing.T) {
	const (
		fileSize = 4 << 20
		maxAlloc = 1 << 20
	)
	ctx := contexttest.Context(t)
	src := tarWithFile(t, "./file", randomBytes(fileSize))

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fs := mountFromTarTestOnly(t, ctx, src)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("restoring a %d byte file allocated %d bytes", fileSize, allocated)
	if allocated > maxAlloc {
		t.Errorf("restoring a %d byte file allocated %d bytes, want at most %d", fileSize, allocated, maxAlloc)
	}

	// Discard the archive so that only archiving is measured.
	runtime.ReadMemStats(&before)
	if err := fs.tarWrite(ctx, io.Discard, &tarDefaultWriterCallbacks{}); err != nil {
		t.Fatalf("tarWrite: %v", err)
	}
	runtime.ReadMemStats(&after)
	allocated = after.TotalAlloc - before.TotalAlloc
	t.Logf("archiving a %d byte file allocated %d bytes", fileSize, allocated)
	if allocated > maxAlloc {
		t.Errorf("archiving a %d byte file allocated %d bytes, want at most %d", fileSize, allocated, maxAlloc)
	}
}

// TestTarDuplicateRegularFile checks that the last of several entries for the
// same path wins and that earlier ones are released.
func TestTarDuplicateRegularFile(t *testing.T) {
	ctx := contexttest.Context(t)
	first := randomBytes(5 << 12)
	second := []byte("second")
	src := tarWithEntries(t, []*tar.Header{
		{Name: "./f", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(first))},
		{Name: "./f", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(second))},
	}, [][]byte{first, second})
	fs := mountFromTarTestOnly(t, ctx, src)
	if got := fs.pagesUsed.Load(); got != 1 {
		t.Errorf("pagesUsed = %d, want 1", got)
	}
}

// TestFSCheckpointRestoreSizeLimit checks that a FS checkpoint restore that
// exceeds the size limit fails without corrupting page accounting.
func TestFSCheckpointRestoreSizeLimit(t *testing.T) {
	ctx := contexttest.Context(t)
	src := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./f", randomBytes(16<<12)))
	var ckpt bytes.Buffer
	if err := FSCheckpointWrite(ctx, &src.vfsfs, &ckpt); err != nil {
		t.Fatalf("FSCheckpointWrite: %v", err)
	}
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("tmpfs", FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	if _, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", "tmpfs", &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: "size=16k",
			InternalData: FilesystemOpts{
				SourceTar:             io.NopCloser(&ckpt),
				SourceTarFSCheckpoint: true,
			},
		},
	}, nil); err == nil {
		t.Fatalf("NewMountNamespace succeeded, want error")
	}
}

// TestSourceTarDiscardsTrailingData checks that a restore reads the data after
// the end-of-archive marker, which tar writers use for record padding.
func TestSourceTarDiscardsTrailingData(t *testing.T) {
	for _, tc := range []struct {
		name string
		tail []byte
	}{
		{name: "none"},
		{name: "zero_padding", tail: make([]byte, 128<<10)},
		{name: "non_zero_data", tail: bytes.Repeat([]byte{0xff}, 128<<10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			want := []byte("restored")
			archive := tarWithFile(t, "./f", want)
			src := bytes.NewReader(append(archive.Bytes(), tc.tail...))
			fs := mountFromTarTestOnly(t, ctx, src)
			if n := src.Len(); n != 0 {
				t.Errorf("SourceTar has %d unread bytes after restore, want 0", n)
			}

			var out bytes.Buffer
			if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
				t.Fatalf("tarWrite: %v", err)
			}
			if got := readFileFromTar(t, &out, "./f"); !bytes.Equal(got, want) {
				t.Errorf("./f content = %q, want %q", got, want)
			}
		})
	}
}

// TestSourceTarPipeWriterSucceeds checks that a writer streaming an archive
// with trailing data through a pipe finishes without EPIPE. The tail is larger
// than the pipe buffer, so the write is still in progress when the restore
// reaches the end-of-archive marker.
func TestSourceTarPipeWriterSucceeds(t *testing.T) {
	ctx := contexttest.Context(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	data := append(tarWithFile(t, "./f", []byte("restored")).Bytes(), make([]byte, 256<<10)...)
	writeErr := make(chan error, 1)
	go func() {
		_, err := w.Write(data)
		if closeErr := w.Close(); err == nil {
			err = closeErr
		}
		writeErr <- err
	}()

	mntns, err := newMountFromSourceTarTestOnly(ctx, r)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	mntns.DecRef(ctx)
	if err := <-writeErr; err != nil {
		t.Errorf("writing the archive to the pipe: %v, want nil", err)
	}
}

// TestSourceTarRestoreFailureSkipsTrailingData checks that a restore that fails
// after reading the whole archive doesn't read the data after it, so a pipe
// writer still sees the failure as EPIPE.
func TestSourceTarRestoreFailureSkipsTrailingData(t *testing.T) {
	ctx := contexttest.Context(t)
	// The hard link target is missing, so readFromTar fails after it reads the
	// end-of-archive marker.
	archive := tarWithEntries(t, []*tar.Header{{
		Name:     "./link",
		Typeflag: tar.TypeLink,
		Linkname: "./missing",
		Mode:     0644,
	}}, [][]byte{nil})
	const tailLen = 128 << 10
	src := bytes.NewReader(append(archive.Bytes(), make([]byte, tailLen)...))
	if _, err := newMountFromSourceTarTestOnly(ctx, io.NopCloser(src)); err == nil {
		t.Fatalf("NewMountNamespace succeeded, want error")
	}
	if n := src.Len(); n != tailLen {
		t.Errorf("SourceTar has %d unread bytes after the failed restore, want %d", n, tailLen)
	}
}

func readRegularFileBytes(t *testing.T, ctx context.Context, rf *regularFile) []byte {
	t.Helper()
	size := rf.size.Load()
	out := make([]byte, size)
	if size == 0 {
		return out
	}
	rw := getRegularFileReadWriter(rf, 0, 0)
	defer putRegularFileReadWriter(rw)
	n, err := usermem.BytesIOSequence(out).CopyOutFrom(ctx, rw)
	if err != nil && err != io.EOF {
		t.Fatalf("CopyOutFrom: %v", err)
	}
	if uint64(n) != size {
		t.Fatalf("CopyOutFrom read %d bytes, want %d", n, size)
	}
	return out
}

func TestTarRestorePreservesSparseHoles(t *testing.T) {
	pageSize := int(hostarch.PageSize)
	chunkSize := max(tarReadChunkSize, pageSize)
	tests := []struct {
		name      string
		makeData  func() []byte
		wantPages uint64
	}{
		{
			name:      "empty",
			makeData:  func() []byte { return nil },
			wantPages: 0,
		},
		{
			name:      "unaligned_all_zero",
			makeData:  func() []byte { return make([]byte, 137) },
			wantPages: 0,
		},
		{
			name:      "multi_page_all_zero",
			makeData:  func() []byte { return make([]byte, 256*pageSize) },
			wantPages: 0,
		},
		{
			name: "leading_interior_trailing_holes",
			makeData: func() []byte {
				b := make([]byte, 5*chunkSize+37)
				b[2*pageSize+7] = 0xab
				b[chunkSize+3*pageSize+19] = 0xcd
				return b
			},
			wantPages: 2,
		},
		{
			name: "nonzero_final_partial_page",
			makeData: func() []byte {
				b := make([]byte, 3*pageSize+25)
				b[3*pageSize+10] = 0x42
				return b
			},
			wantPages: 1,
		},
		{
			name: "contiguous_nonzero_run_across_chunk_boundary",
			makeData: func() []byte {
				b := make([]byte, chunkSize+2*pageSize)
				for i := chunkSize - pageSize; i < chunkSize+pageSize; i++ {
					b[i] = 0x7f
				}
				return b
			},
			wantPages: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			want := tc.makeData()
			fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./sparse", want))
			if got := fs.pagesUsed.Load(); got != tc.wantPages {
				t.Errorf("pagesUsed = %d, want %d", got, tc.wantPages)
			}
			rf := fs.root.inode.impl.(*directory).childMap["sparse"].inode.impl.(*regularFile)
			if got := rf.size.Load(); got != uint64(len(want)) {
				t.Errorf("size = %d, want %d", got, len(want))
			}
			if got := readRegularFileBytes(t, ctx, rf); !bytes.Equal(got, want) {
				t.Errorf("restored content differs from input")
			}
		})
	}
}

func TestTarRestoreSparseHardLink(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	want := make([]byte, 8*pageSize+17)
	want[3*pageSize+5] = 0x99
	src := tarWithEntries(t, []*tar.Header{
		{Name: "./a", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(want))},
		{Name: "./b", Typeflag: tar.TypeLink, Linkname: "./a", Mode: 0644},
	}, [][]byte{want, nil})
	fs := mountFromTarTestOnly(t, ctx, src)
	if got := fs.pagesUsed.Load(); got != 1 {
		t.Errorf("pagesUsed = %d, want 1", got)
	}
	dir := fs.root.inode.impl.(*directory)
	if dir.childMap["a"].inode != dir.childMap["b"].inode {
		t.Fatalf("hard link does not share inode")
	}
	if got := readRegularFileBytes(t, ctx, dir.childMap["b"].inode.impl.(*regularFile)); !bytes.Equal(got, want) {
		t.Errorf("hard link content differs from input")
	}
}

// shortReader limits each Read call to max bytes to exercise short-read
// reassembly in regularFileRead.
type shortReader struct {
	r   io.Reader
	max int
}

func (s shortReader) Read(p []byte) (int, error) {
	if len(p) > s.max {
		p = p[:s.max]
	}
	return s.r.Read(p)
}

func TestTarRestoreSparseShortReads(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	chunkSize := max(tarReadChunkSize, pageSize)
	want := make([]byte, 2*chunkSize+pageSize+19)
	want[pageSize-1] = 0x12
	want[chunkSize+pageSize] = 0x34
	want[2*chunkSize+pageSize+18] = 0x56

	src := tarWithFile(t, "./short", want)
	fs := mountFromTarTestOnly(t, ctx, shortReader{r: src, max: 333})
	if got := fs.pagesUsed.Load(); got != 3 {
		t.Errorf("pagesUsed = %d, want 3", got)
	}
	rf := fs.root.inode.impl.(*directory).childMap["short"].inode.impl.(*regularFile)
	if got := readRegularFileBytes(t, ctx, rf); !bytes.Equal(got, want) {
		t.Errorf("restored content differs from input")
	}
}

func TestTarRestoreSparseFileWithinSizeLimit(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	limitBytes := 4 * pageSize
	mountData := fmt.Sprintf("size=%d", limitBytes)

	t.Run("fits_with_holes", func(t *testing.T) {
		want := make([]byte, 64*pageSize)
		want[pageSize+1] = 0x11
		want[40*pageSize+2] = 0x22
		mntns, fs, err := mountFromTarWithOptionsTestOnly(t, ctx, mountData, tarWithFile(t, "./f", want))
		if err != nil {
			t.Fatalf("NewMountNamespace: %v", err)
		}
		defer mntns.DecRef(ctx)
		if got := fs.pagesUsed.Load(); got != 2 {
			t.Errorf("pagesUsed = %d, want 2", got)
		}
		rf := fs.root.inode.impl.(*directory).childMap["f"].inode.impl.(*regularFile)
		if got := readRegularFileBytes(t, ctx, rf); !bytes.Equal(got, want) {
			t.Errorf("restored content differs from input")
		}
	})

	t.Run("exceeds_limit_releases_pages", func(t *testing.T) {
		data := make([]byte, 16*pageSize)
		for p := 0; p < 5; p++ {
			data[p*2*pageSize] = byte(p + 1)
		}
		mntns, _, err := mountFromTarWithOptionsTestOnly(t, ctx, mountData, tarWithFile(t, "./f", data))
		if err == nil {
			mntns.DecRef(ctx)
			t.Fatalf("NewMountNamespace succeeded, want ENOSPC error")
		}
	})
}

func TestTarRestoreTruncatedEntryFails(t *testing.T) {
	ctx := contexttest.Context(t)
	// Build a tar whose regular file entry claims 16 KiB but ends after 1 KiB.
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	if err := tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0755}); err != nil {
		t.Fatalf("WriteHeader(dir): %v", err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "./trunc", Typeflag: tar.TypeReg, Mode: 0644, Size: 16 << 10}); err != nil {
		t.Fatalf("WriteHeader(reg): %v", err)
	}
	if _, err := tw.Write(make([]byte, 1<<10)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Do not call tw.Close(); truncate right after the partial payload.
	mntns, err := newMountFromSourceTarTestOnly(ctx, io.NopCloser(bytes.NewReader(raw.Bytes())))
	if err == nil {
		mntns.DecRef(ctx)
		t.Fatalf("NewMountNamespace succeeded on truncated tar entry, want error")
	}
}

func TestTarRestoreZeroSizeSparseUnreferencedDataFails(t *testing.T) {
	ctx := contexttest.Context(t)
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0755}); err != nil {
		t.Fatalf("WriteHeader(dir): %v", err)
	}
	if err := tw.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	// Build a corrupt zero-logical-size PAX 1.0 sparse entry that still carries
	// trailing unreferenced physical bytes after the empty sparse map.
	pax := ""
	for _, kv := range [][2]string{
		{"GNU.sparse.major", "1"},
		{"GNU.sparse.minor", "0"},
		{"GNU.sparse.name", "./corrupt"},
		{"GNU.sparse.realsize", "0"},
	} {
		rec, err := formatPAXRecord(kv[0], kv[1])
		if err != nil {
			t.Fatalf("formatPAXRecord: %v", err)
		}
		pax += rec
	}
	smap := formatSparseMapBlock(nil, 0)
	extra := bytes.Repeat([]byte{'X'}, tarBlockSize)
	payload := append(smap, extra...)
	paxHdr := formatUSTARHeader("PaxHeaders.0/corrupt", tar.TypeXHeader, 0, 0, 0, int64(len(pax)), 0)
	archive.Write(paxHdr[:])
	archive.WriteString(pax)
	if pad := tarBlockPadding(int64(len(pax))); pad > 0 {
		archive.Write(tarZeroBlock[:pad])
	}
	mainHdr := formatUSTARHeader("GNUSparseFile.0/corrupt", tar.TypeReg, 0644, 0, 0, int64(len(payload)), 0)
	archive.Write(mainHdr[:])
	archive.Write(payload)
	archive.Write(make([]byte, 2*tarBlockSize))

	mntns, err := newMountFromSourceTarTestOnly(ctx, io.NopCloser(bytes.NewReader(archive.Bytes())))
	if err == nil {
		mntns.DecRef(ctx)
		t.Fatalf("NewMountNamespace succeeded on zero-size sparse entry with unreferenced data, want error")
	}
}

func TestTarRestorePAX10SparseEntry(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	realSize := int64(16 * 1024 * 1024)
	dataOff := int64(4 * pageSize)
	data := bytes.Repeat([]byte{0x5a}, pageSize)

	formatPAX := func(k, v string) string {
		body := " " + k + "=" + v + "\n"
		n := len(body) + 1
		for {
			s := strconv.Itoa(n) + body
			if len(s) == n {
				return s
			}
			n = len(s)
		}
	}
	ustarHdr := func(name string, size int64, tf byte, mode int64) []byte {
		var b [512]byte
		copy(b[0:100], name)
		copy(b[100:108], fmt.Sprintf("%07o\x00", mode))
		copy(b[108:116], "0000000\x00")
		copy(b[116:124], "0000000\x00")
		copy(b[124:136], fmt.Sprintf("%011o\x00", size))
		copy(b[136:148], "00000000000\x00")
		copy(b[148:156], "        ")
		b[156] = tf
		copy(b[257:263], "ustar\x00")
		copy(b[263:265], "00")
		var chk int
		for _, c := range b {
			chk += int(c)
		}
		copy(b[148:156], fmt.Sprintf("%06o\x00 ", chk))
		return b[:]
	}
	pad512 := func(d []byte) []byte {
		if rem := len(d) % 512; rem != 0 {
			return append(d, make([]byte, 512-rem)...)
		}
		return d
	}

	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0755}); err != nil {
		t.Fatalf("WriteHeader(dir): %v", err)
	}
	if err := tw.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	pax := formatPAX("GNU.sparse.major", "1") +
		formatPAX("GNU.sparse.minor", "0") +
		formatPAX("GNU.sparse.name", "./paxsparse") +
		formatPAX("GNU.sparse.realsize", strconv.FormatInt(realSize, 10))
	smap := pad512([]byte(fmt.Sprintf("2\n%d\n%d\n%d\n0\n", dataOff, len(data), realSize)))
	payload := append(smap, data...)
	archive.Write(ustarHdr("./PaxHeaders.0/paxsparse", int64(len(pax)), tar.TypeXHeader, 0))
	archive.Write(pad512([]byte(pax)))
	archive.Write(ustarHdr("./GNUSparseFile.0/paxsparse", int64(len(payload)), tar.TypeReg, 0644))
	archive.Write(pad512(payload))
	archive.Write(make([]byte, 1024))

	fs := mountFromTarTestOnly(t, ctx, &archive)
	if got := fs.pagesUsed.Load(); got != 1 {
		t.Errorf("pagesUsed = %d, want 1", got)
	}
	rf := fs.root.inode.impl.(*directory).childMap["paxsparse"].inode.impl.(*regularFile)
	if got := rf.size.Load(); got != uint64(realSize) {
		t.Errorf("size = %d, want %d", got, realSize)
	}
	got := readRegularFileBytes(t, ctx, rf)
	if !bytes.Equal(got[dataOff:dataOff+int64(len(data))], data) {
		t.Errorf("data extent content differs")
	}
	if !bytes.Equal(got[:dataOff], make([]byte, dataOff)) {
		t.Errorf("leading hole is not zero")
	}
	if !bytes.Equal(got[dataOff+int64(len(data)):], make([]byte, realSize-dataOff-int64(len(data)))) {
		t.Errorf("trailing hole is not zero")
	}
}

func TestTarWriteSparseRoundTrip(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)

	tests := []struct {
		name           string
		size           uint64
		writes         []sparseExtent
		wantPages      uint64
		wantMaxTarSize int
		wantPAX        bool
	}{
		{
			name:           "all_zero_16MiB",
			size:           16 << 20,
			wantPages:      0,
			wantMaxTarSize: 8 << 10,
			wantPAX:        true,
		},
		{
			name: "leading_interior_trailing_holes",
			size: 16<<20 + 73,
			writes: []sparseExtent{
				{offset: uint64(4 * pageSize), length: uint64(pageSize)},
				{offset: 8 << 20, length: 2*uint64(pageSize) + 17},
			},
			wantPages:      4,
			wantMaxTarSize: 4*pageSize + (16 << 10),
			wantPAX:        true,
		},
		{
			name: "unaligned_data_at_eof",
			size: 4<<20 + 19,
			writes: []sparseExtent{
				{offset: 4 << 20, length: 19},
			},
			wantPages:      1,
			wantMaxTarSize: 16 << 10,
			wantPAX:        true,
		},
		{
			name:           "tiny_all_zero_stays_dense",
			size:           100,
			wantPages:      0,
			wantMaxTarSize: 4 << 10,
			wantPAX:        false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./f", nil))
			rf := fs.root.inode.impl.(*directory).childMap["f"].inode.impl.(*regularFile)
			rf.inode.mu.Lock()
			rw := getRegularFileReadWriter(rf, 0, 0)
			for _, wr := range tc.writes {
				rw.off = wr.offset
				payload := bytes.Repeat([]byte{byte(0x11 + wr.offset%200)}, int(wr.length))
				if _, err := usermem.BytesIOSequence(payload).CopyInTo(ctx, rw); err != nil {
					putRegularFileReadWriter(rw)
					rf.inode.mu.Unlock()
					t.Fatalf("CopyInTo at %d: %v", wr.offset, err)
				}
			}
			putRegularFileReadWriter(rw)
			if err := rf.truncateNoTimeUpdateLocked(tc.size); err != nil {
				rf.inode.mu.Unlock()
				t.Fatalf("truncate: %v", err)
			}
			rf.inode.mu.Unlock()

			var out bytes.Buffer
			if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
				t.Fatalf("tarWrite: %v", err)
			}
			if out.Len() > tc.wantMaxTarSize {
				t.Errorf("tar archive size = %d bytes, want at most %d", out.Len(), tc.wantMaxTarSize)
			}

			tr := tar.NewReader(bytes.NewReader(out.Bytes()))
			var seenFile bool
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("tar.Reader.Next: %v", err)
				}
				if hdr.Name != "./f" {
					continue
				}
				seenFile = true
				if hdr.Size != int64(tc.size) {
					t.Errorf("hdr.Size = %d, want %d", hdr.Size, tc.size)
				}
				isPAX := hdr.PAXRecords["GNU.sparse.major"] == "1" && hdr.PAXRecords["GNU.sparse.minor"] == "0"
				if isPAX != tc.wantPAX {
					t.Errorf("PAX sparse 1.0 = %t, want %t (PAXRecords=%v)", isPAX, tc.wantPAX, hdr.PAXRecords)
				}
			}
			if !seenFile {
				t.Fatalf("tar archive missing ./f")
			}

			restored := mountFromTarTestOnly(t, ctx, bytes.NewReader(out.Bytes()))
			if got := restored.pagesUsed.Load(); got != tc.wantPages {
				t.Errorf("restored pagesUsed = %d, want %d", got, tc.wantPages)
			}
			rrf := restored.root.inode.impl.(*directory).childMap["f"].inode.impl.(*regularFile)
			if got := rrf.size.Load(); got != tc.size {
				t.Errorf("restored size = %d, want %d", got, tc.size)
			}
			got := readRegularFileBytes(t, ctx, rrf)
			want := readRegularFileBytes(t, ctx, rf)
			if !bytes.Equal(got, want) {
				t.Errorf("restored content differs from original")
			}
		})
	}
}

func TestTarWriteSparseMetadataAndHardLinks(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	mtime := time.Unix(1700000000, 987654321)
	wantXattrs := map[string]string{
		"user.k1":  "v1",
		"user.bin": "\x00\xff=",
	}

	for _, nanos := range []bool{false, true} {
		t.Run(fmt.Sprintf("nanos=%t", nanos), func(t *testing.T) {
			fs := mountFromTarTestOnly(t, ctx, tarWithEntries(t, []*tar.Header{
				{Name: "./a", Typeflag: tar.TypeReg, Mode: 0640, Uid: 3_000_000, Gid: 4_000_000, Size: 0},
				{Name: "./b", Typeflag: tar.TypeLink, Linkname: "./a", Mode: 0640},
			}, [][]byte{nil, nil}))
			fs.tarNanosecondTimestamps = nanos
			ino := fs.root.inode.impl.(*directory).childMap["a"].inode
			ino.mtime.Store(mtime.UnixNano())
			ino.xattrs.SetRawXattrs(wantXattrs)
			rf := ino.impl.(*regularFile)
			rf.inode.mu.Lock()
			rw := getRegularFileReadWriter(rf, int64(2*pageSize), 0)
			if _, err := usermem.BytesIOSequence([]byte("hello sparse")).CopyInTo(ctx, rw); err != nil {
				putRegularFileReadWriter(rw)
				rf.inode.mu.Unlock()
				t.Fatalf("CopyInTo: %v", err)
			}
			putRegularFileReadWriter(rw)
			if err := rf.truncateNoTimeUpdateLocked(4 << 20); err != nil {
				rf.inode.mu.Unlock()
				t.Fatalf("truncate: %v", err)
			}
			rf.inode.mu.Unlock()

			var out bytes.Buffer
			if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
				t.Fatalf("tarWrite: %v", err)
			}
			if maxTar := pageSize + (16 << 10); out.Len() > maxTar {
				t.Errorf("tar archive size = %d, want <= %d", out.Len(), maxTar)
			}

			restored := mountFromTarTestOnly(t, ctx, bytes.NewReader(out.Bytes()))
			rdir := restored.root.inode.impl.(*directory)
			rino := rdir.childMap["a"].inode
			if rdir.childMap["b"].inode != rino {
				t.Fatalf("hard link does not share inode after sparse round-trip")
			}
			if got := rino.uid.Load(); got != 3_000_000 {
				t.Errorf("uid = %d, want 3000000", got)
			}
			if got := rino.gid.Load(); got != 4_000_000 {
				t.Errorf("gid = %d, want 4000000", got)
			}
			if got := rino.mode.Load() & 07777; got != 0640 {
				t.Errorf("mode = %#o, want 0640", got)
			}
			wantMtime := mtime.Round(time.Second).UnixNano()
			if nanos {
				wantMtime = mtime.UnixNano()
			}
			if got := rino.mtime.Load(); got != wantMtime {
				t.Errorf("mtime = %d, want %d", got, wantMtime)
			}
			if got := rino.xattrs.RawXattrs(); !reflect.DeepEqual(got, wantXattrs) {
				t.Errorf("xattrs = %q, want %q", got, wantXattrs)
			}
			if got := restored.pagesUsed.Load(); got != 1 {
				t.Errorf("pagesUsed = %d, want 1", got)
			}
		})
	}
}

func TestTarWriteSparseMapCoalescing(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)

	t.Run("stops_once_map_fits", func(t *testing.T) {
		// Equally spaced extents slightly over the 512 KiB sparse-map limit:
		// coalescing must stop once the map fits instead of merging every gap.
		const (
			numExtents = 31464
			stride     = 1 << 20
		)
		extents := make([]sparseExtent, numExtents)
		for i := range extents {
			extents[i] = sparseExtent{offset: uint64(i) * stride, length: 4096}
		}
		dataBytes := uint64(numExtents) * 4096
		size := uint64(numExtents-1)*stride + 4096
		if got := sparseMapEncodedSize(extents, size); got <= tarSparseMapMaxSize {
			t.Fatalf("precondition failed: raw sparse map size %d <= %d", got, tarSparseMapMaxSize)
		}

		fitted, fittedData := fitSparseExtents(extents, size, dataBytes)
		gotSize := sparseMapEncodedSize(fitted, size)
		if gotSize > tarSparseMapMaxSize {
			t.Errorf("fitted sparse map size = %d, want <= %d", gotSize, tarSparseMapMaxSize)
		}
		if actual := len(formatSparseMapBlock(fitted, size)); actual != gotSize {
			t.Errorf("formatSparseMapBlock length = %d, want %d", actual, gotSize)
		}
		if len(fitted) < numExtents-10 {
			t.Errorf("fitSparseExtents over-coalesced: got %d extents from %d", len(fitted), numExtents)
		}
		if size-fittedData < 30<<30 {
			t.Errorf("fitSparseExtents collapsed holes: preserved %d hole bytes, want >= 30 GiB", size-fittedData)
		}
	})

	t.Run("preserves_large_hole", func(t *testing.T) {
		const numSmallExtents = 40000
		extents := make([]sparseExtent, 0, numSmallExtents+1)
		var dataBytes uint64
		for i := uint64(0); i < numSmallExtents; i++ {
			extents = append(extents, sparseExtent{offset: i * 2 * pageSize, length: pageSize})
			dataBytes += pageSize
		}
		tailOff := numSmallExtents*2*pageSize + (16 << 20)
		extents = append(extents, sparseExtent{offset: tailOff, length: pageSize})
		dataBytes += pageSize
		size := tailOff + pageSize

		if got := sparseMapEncodedSize(extents, size); got <= tarSparseMapMaxSize {
			t.Fatalf("precondition failed: raw sparse map size %d <= %d", got, tarSparseMapMaxSize)
		}

		fitted, fittedData := fitSparseExtents(extents, size, dataBytes)
		gotSize := sparseMapEncodedSize(fitted, size)
		if gotSize > tarSparseMapMaxSize {
			t.Errorf("fitted sparse map size = %d, want <= %d", gotSize, tarSparseMapMaxSize)
		}
		if actual := len(formatSparseMapBlock(fitted, size)); actual != gotSize {
			t.Errorf("formatSparseMapBlock length = %d, want %d", actual, gotSize)
		}
		if size-fittedData < (16 << 20) {
			t.Errorf("large 16 MiB hole was not preserved (hole bytes = %d)", size-fittedData)
		}
	})
}

func TestTarWriteSparseTerabyteFile(t *testing.T) {
	ctx := contexttest.Context(t)
	const size = 1 << 40 // 1 TiB
	fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./huge", nil))
	rf := fs.root.inode.impl.(*directory).childMap["huge"].inode.impl.(*regularFile)
	rf.inode.mu.Lock()
	if err := rf.truncateNoTimeUpdateLocked(size); err != nil {
		rf.inode.mu.Unlock()
		t.Fatalf("truncate: %v", err)
	}
	rf.inode.mu.Unlock()

	var out bytes.Buffer
	if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
		t.Fatalf("tarWrite(1 TiB sparse): %v", err)
	}
	if out.Len() > 8<<10 {
		t.Errorf("1 TiB all-zero sparse file produced %d-byte tar, want <= 8 KiB", out.Len())
	}
	tr := tar.NewReader(bytes.NewReader(out.Bytes()))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			t.Fatalf("tar missing ./huge")
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if hdr.Name == "./huge" {
			if hdr.Size != size {
				t.Errorf("hdr.Size = %d, want %d", hdr.Size, size)
			}
			break
		}
	}
}

func TestTarWriteSparseAllocation(t *testing.T) {
	const (
		fileSize = 16 << 20
		maxAlloc = 1 << 20
	)
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./sparse", nil))
	rf := fs.root.inode.impl.(*directory).childMap["sparse"].inode.impl.(*regularFile)
	rf.inode.mu.Lock()
	rw := getRegularFileReadWriter(rf, int64(2*pageSize), 0)
	if _, err := usermem.BytesIOSequence(randomBytes(pageSize)).CopyInTo(ctx, rw); err != nil {
		putRegularFileReadWriter(rw)
		rf.inode.mu.Unlock()
		t.Fatalf("CopyInTo: %v", err)
	}
	putRegularFileReadWriter(rw)
	if err := rf.truncateNoTimeUpdateLocked(fileSize); err != nil {
		rf.inode.mu.Unlock()
		t.Fatalf("truncate: %v", err)
	}
	rf.inode.mu.Unlock()

	var before, after runtime.MemStats
	var out bytes.Buffer
	runtime.ReadMemStats(&before)
	if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
		t.Fatalf("tarWrite: %v", err)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > maxAlloc {
		t.Errorf("archiving %d-byte sparse file allocated %d bytes, want at most %d", fileSize, allocated, maxAlloc)
	}
	if maxTar := pageSize + (16 << 10); out.Len() > maxTar {
		t.Errorf("sparse tar size = %d bytes, want <= %d", out.Len(), maxTar)
	}

	runtime.ReadMemStats(&before)
	restored := mountFromTarTestOnly(t, ctx, bytes.NewReader(out.Bytes()))
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > maxAlloc {
		t.Errorf("restoring %d-byte sparse file allocated %d bytes, want at most %d", fileSize, allocated, maxAlloc)
	}
	if got := restored.pagesUsed.Load(); got != 1 {
		t.Errorf("restored pagesUsed = %d, want 1", got)
	}
}

func TestTarWriteSparseModeOverflowFallback(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./f", nil))
	ino := fs.root.inode.impl.(*directory).childMap["f"].inode
	// Set a mode exceeding the 7-octal-digit USTAR/PAX limit so the writer must
	// fall back to dense encoding instead of emitting an invalid PAX header.
	ino.mode.Store(uint32(tarOctalFieldLimit) | 0644)
	rf := ino.impl.(*regularFile)
	rf.inode.mu.Lock()
	rw := getRegularFileReadWriter(rf, int64(2*pageSize), 0)
	if _, err := usermem.BytesIOSequence([]byte("dense fallback")).CopyInTo(ctx, rw); err != nil {
		putRegularFileReadWriter(rw)
		rf.inode.mu.Unlock()
		t.Fatalf("CopyInTo: %v", err)
	}
	putRegularFileReadWriter(rw)
	if err := rf.truncateNoTimeUpdateLocked(uint64(4 * pageSize)); err != nil {
		rf.inode.mu.Unlock()
		t.Fatalf("truncate: %v", err)
	}
	rf.inode.mu.Unlock()

	var out bytes.Buffer
	if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
		t.Fatalf("tarWrite: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(out.Bytes()))
	var got []byte
	var seen bool
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Reader.Next: %v", err)
		}
		if hdr.Name != "./f" {
			continue
		}
		seen = true
		if hdr.Format != tar.FormatGNU {
			t.Errorf("hdr.Format = %v, want FormatGNU", hdr.Format)
		}
		if gotSparse := hdr.PAXRecords["GNU.sparse.major"]; gotSparse != "" {
			t.Errorf("GNU.sparse.major = %q, want empty (dense fallback)", gotSparse)
		}
		if wantMode := int64(tarOctalFieldLimit | 0644); hdr.Mode != wantMode {
			t.Errorf("hdr.Mode = %#o, want %#o", hdr.Mode, wantMode)
		}
		got, err = io.ReadAll(tr)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
	}
	if !seen {
		t.Fatalf("tar archive missing ./f")
	}
	want := readRegularFileBytes(t, ctx, rf)
	if !bytes.Equal(got, want) {
		t.Errorf("dense fallback content differs from original")
	}
}

func TestTarWriteSparseOversizedPAXFallback(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./f", nil))
	ino := fs.root.inode.impl.(*directory).childMap["f"].inode
	// Add xattrs that fit within archive/tar's 1 MiB PAX limit on their own,
	// but exceed it once GNU.sparse.* records are added.
	const xattrValSize = 100 << 10
	xattrs := make(map[string]string, 11)
	val := strings.Repeat("v", xattrValSize)
	for i := 0; i < 10; i++ {
		xattrs[fmt.Sprintf("user.x%d", i)] = val
	}
	var baseLen int
	for k, v := range xattrs {
		rec, err := formatPAXRecord(paxXattrPrefix+k, v)
		if err != nil {
			t.Fatalf("formatPAXRecord: %v", err)
		}
		baseLen += len(rec)
	}
	const padKey = "user.pad"
	rem := tarPAXMaxHeaderSize - baseLen - 20
	padOverhead := len(paxXattrPrefix+padKey) + 3 + len(strconv.Itoa(rem))
	if rem <= padOverhead {
		t.Fatalf("unexpected xattr size calculation: rem=%d padOverhead=%d", rem, padOverhead)
	}
	xattrs[padKey] = strings.Repeat("p", rem-padOverhead)
	ino.xattrs.SetRawXattrs(xattrs)

	rf := ino.impl.(*regularFile)
	rf.inode.mu.Lock()
	if err := rf.truncateNoTimeUpdateLocked(uint64(4 * pageSize)); err != nil {
		rf.inode.mu.Unlock()
		t.Fatalf("truncate: %v", err)
	}
	rf.inode.mu.Unlock()

	var out bytes.Buffer
	if err := fs.tarWrite(ctx, &out, &tarDefaultWriterCallbacks{}); err != nil {
		t.Fatalf("tarWrite should fall back to dense when sparse PAX records cross 1 MiB: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(out.Bytes()))
	var seen bool
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Reader.Next: %v", err)
		}
		if hdr.Name != "./f" {
			continue
		}
		seen = true
		if got := hdr.PAXRecords["GNU.sparse.major"]; got != "" {
			t.Errorf("GNU.sparse.major = %q, want empty (dense fallback)", got)
		}
		if hdr.Size != int64(4*pageSize) {
			t.Errorf("hdr.Size = %d, want %d", hdr.Size, 4*pageSize)
		}
	}
	if !seen {
		t.Fatalf("tar archive missing ./f")
	}
}

func TestTarSanitizeUSTARName(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "GNUSparseFile.0/f", want: "GNUSparseFile.0/f"},
		{in: "\xff/GNUSparseFile.0/pwn", want: "_/GNUSparseFile.0/pwn"},
		{in: ".\xff./.\xff./etc/GNUSparseFile.0/pwn", want: "._./._./etc/GNUSparseFile.0/pwn"},
		{in: "///foo///", want: "foo"},
		{in: strings.Repeat("a", 97) + "/..foo", want: strings.Repeat("a", 97)},
		{in: "///", want: "GNUSparseFile.0"},
		{in: "..", want: "GNUSparseFile.0"},
	}
	for _, tc := range tests {
		got := sanitizeUSTARName(tc.in, "GNUSparseFile.0")
		if got != tc.want {
			t.Errorf("sanitizeUSTARName(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if len(got) == 0 || len(got) > tarUSTARNameLen {
			t.Errorf("sanitizeUSTARName(%q) length %d out of range", tc.in, len(got))
		}
		if strings.HasPrefix(got, "/") || strings.HasSuffix(got, "/") {
			t.Errorf("sanitizeUSTARName(%q) = %q has leading or trailing slash", tc.in, got)
		}
		for _, comp := range strings.Split(got, "/") {
			if comp == ".." {
				t.Errorf("sanitizeUSTARName(%q) = %q contains .. component", tc.in, got)
			}
		}
	}
}

func TestTarCollectSparseExtentsDenseZeroAlloc(t *testing.T) {
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./dense", randomBytes(4*pageSize)))
	rf := fs.root.inode.impl.(*directory).childMap["dense"].inode.impl.(*regularFile)

	rf.inode.mu.Lock()
	defer rf.inode.mu.Unlock()
	rf.dataMu.RLock()
	defer rf.dataMu.RUnlock()
	size := rf.size.RacyLoad()

	allocs := testing.AllocsPerRun(50, func() {
		if _, _, ok := collectSparseExtentsFromRanges(&rf.data, size); ok {
			t.Fatalf("collectSparseExtentsFromRanges(dense) = true, want false")
		}
	})
	if allocs != 0 {
		t.Errorf("collectSparseExtentsFromRanges on dense file allocated %.1f times per run, want 0", allocs)
	}
}

func TestTarSparsePhysicalSizeFits(t *testing.T) {
	tests := []struct {
		name      string
		mapLen    int
		dataBytes uint64
		wantSize  int64
		wantOK    bool
	}{
		{
			name:      "max_ustar_minus_one",
			mapLen:    tarBlockSize,
			dataBytes: tarUSTARMaxOctal11 - tarBlockSize - 1,
			wantSize:  tarUSTARMaxOctal11 - 1,
			wantOK:    true,
		},
		{
			name:      "exact_8GiB_falls_back",
			mapLen:    tarBlockSize,
			dataBytes: tarUSTARMaxOctal11 - tarBlockSize,
			wantOK:    false,
		},
		{
			name:      "data_8GiB_falls_back",
			mapLen:    tarBlockSize,
			dataBytes: tarUSTARMaxOctal11,
			wantOK:    false,
		},
		{
			name:      "max_uint64_no_overflow",
			mapLen:    tarBlockSize,
			dataBytes: math.MaxUint64,
			wantOK:    false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sparsePhysicalSizeFits(tc.mapLen, tc.dataBytes)
			if ok != tc.wantOK || got != tc.wantSize {
				t.Errorf("sparsePhysicalSizeFits(%d, %d) = (%d, %t), want (%d, %t)",
					tc.mapLen, tc.dataBytes, got, ok, tc.wantSize, tc.wantOK)
			}
		})
	}
}

func TestTarWriteSparseGNUTarInterop(t *testing.T) {
	tarBin, err := exec.LookPath("tar")
	if err != nil {
		t.Skip("tar binary not available")
	}
	ctx := contexttest.Context(t)
	pageSize := int(hostarch.PageSize)
	const realSize = 8 << 20
	fs := mountFromTarTestOnly(t, ctx, tarWithFile(t, "./sparse.bin", nil))
	rf := fs.root.inode.impl.(*directory).childMap["sparse.bin"].inode.impl.(*regularFile)
	rf.inode.mu.Lock()
	rw := getRegularFileReadWriter(rf, int64(2*pageSize), 0)
	wantChunk := bytes.Repeat([]byte{0x4b}, pageSize)
	if _, err := usermem.BytesIOSequence(wantChunk).CopyInTo(ctx, rw); err != nil {
		putRegularFileReadWriter(rw)
		rf.inode.mu.Unlock()
		t.Fatalf("CopyInTo: %v", err)
	}
	putRegularFileReadWriter(rw)
	if err := rf.truncateNoTimeUpdateLocked(realSize); err != nil {
		rf.inode.mu.Unlock()
		t.Fatalf("truncate: %v", err)
	}
	rf.inode.mu.Unlock()

	tmpDir := t.TempDir()
	tarPath := filepath.Join(tmpDir, "sparse.tar")
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := fs.tarWrite(ctx, f, &tarDefaultWriterCallbacks{}); err != nil {
		f.Close()
		t.Fatalf("tarWrite: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	extractDir := filepath.Join(tmpDir, "out")
	if err := os.Mkdir(extractDir, 0755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if out, err := exec.Command(tarBin, "-xf", tarPath, "-C", extractDir).CombinedOutput(); err != nil {
		t.Fatalf("tar -xf failed: %v, output: %s", err, out)
	}

	extractedPath := filepath.Join(extractDir, "sparse.bin")
	st, err := os.Stat(extractedPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Size() != realSize {
		t.Errorf("extracted size = %d, want %d", st.Size(), realSize)
	}
	if sysSt, ok := st.Sys().(*syscall.Stat_t); ok && sysSt.Blocks*512 >= realSize {
		t.Errorf("extracted file is not sparse on disk: blocks*512 = %d, size = %d", sysSt.Blocks*512, realSize)
	}
	extracted, err := os.ReadFile(extractedPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(extracted[2*pageSize:3*pageSize], wantChunk) {
		t.Errorf("extracted data chunk differs")
	}
	if !bytes.Equal(extracted[:2*pageSize], make([]byte, 2*pageSize)) {
		t.Errorf("extracted leading hole is not zero")
	}
	if !bytes.Equal(extracted[3*pageSize:], make([]byte, realSize-3*pageSize)) {
		t.Errorf("extracted trailing hole is not zero")
	}
}
