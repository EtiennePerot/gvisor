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

package pgalloc

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
)

// openSaveTestFile returns a file in dir, or a memfd if dir is empty.
func openSaveTestFile(tb testing.TB, dir string) *os.File {
	tb.Helper()
	if dir == "" {
		fd, err := memutil.CreateMemFD("pgalloc-save-test", 0)
		if err != nil {
			tb.Fatalf("CreateMemFD: %v", err)
		}
		return os.NewFile(uintptr(fd), "pgalloc-save-test")
	}
	file, err := os.CreateTemp(dir, "pgalloc-save-test")
	if err != nil {
		tb.Fatalf("CreateTemp: %v", err)
	}
	return file
}

func newSaveTestMemoryFileWithOpts(t *testing.T, dir string, opts MemoryFileOpts) *MemoryFile {
	t.Helper()
	file := openSaveTestFile(t, dir)
	opts.DelayedEviction = DelayedEvictionDisabled
	opts.DisableMemoryAccounting = true
	f, err := NewMemoryFile(file, opts)
	if err != nil {
		file.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(f.Destroy)
	return f
}

// newSaveTestMemoryFile returns a MemoryFile backed by a file in dir, or by a
// memfd if dir is empty.
func newSaveTestMemoryFile(t *testing.T, dir string, diskBacked bool) *MemoryFile {
	t.Helper()
	return newSaveTestMemoryFileWithOpts(t, dir, MemoryFileOpts{DiskBackedFile: diskBacked})
}

func allocateSaveTestPages(t *testing.T, f *MemoryFile) memmap.FileRange {
	t.Helper()
	fr, err := f.Allocate(16*uint64(hostarch.PageSize), AllocOpts{Mode: AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	t.Cleanup(func() { f.DecRef(fr) })
	return fr
}

// writeMappedPage writes b to byte 17 of the given page through f's mapping
// rather than with pwrite(2), so the page stays dirty in the page cache.
func writeMappedPage(f *MemoryFile, fr memmap.FileRange, page int, b byte) {
	start := fr.Start + uint64(page)*uint64(hostarch.PageSize)
	f.forEachMappingSlice(memmap.FileRange{Start: start, End: start + uint64(hostarch.PageSize)}, func(bs []byte) {
		bs[17] = b
	})
}

func pwritePage(t *testing.T, f *MemoryFile, fr memmap.FileRange, page int, b byte) {
	t.Helper()
	buf := make([]byte, hostarch.PageSize)
	buf[17] = b
	if _, err := unix.Pwrite(f.FD(), buf, int64(fr.Start)+int64(page*int(hostarch.PageSize))); err != nil {
		t.Fatalf("Pwrite page %d: %v", page, err)
	}
}

func TestHostFileDataSeeker(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", true /* diskBacked */)
	fr := allocateSaveTestPages(t, f)
	pwritePage(t, f, fr, 2, 1)
	pwritePage(t, f, fr, 3, 1)
	pwritePage(t, f, fr, 9, 1)
	pwritePage(t, f, fr, 12, 0)
	page := func(n uint64) uint64 { return fr.Start + n*uint64(hostarch.PageSize) }
	d := f.newHostFileDataSeeker()
	if d == nil {
		t.Fatal("newHostFileDataSeeker returned nil for a disk-backed file on tmpfs")
	}
	for _, call := range []struct {
		off  uint64
		want memmap.FileRange
	}{
		{off: page(0), want: memmap.FileRange{page(2), page(4)}},
		{off: page(3), want: memmap.FileRange{page(3), page(4)}},
		{off: page(4), want: memmap.FileRange{page(9), page(10)}},
		{off: page(10), want: memmap.FileRange{page(12), page(13)}},
		{off: page(13), want: memmap.FileRange{f.TotalSize(), f.TotalSize()}},
		{off: page(15), want: memmap.FileRange{f.TotalSize(), f.TotalSize()}},
	} {
		got, err := d.dataAtOrAfter(call.off)
		if err != nil || got != call.want {
			t.Errorf("dataAtOrAfter(%#x): got (%v, %v), want (%v, nil)", call.off, got, err, call.want)
		}
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe: %v", err)
	}
	w.Close()
	pipeMemFile := &MemoryFile{
		file: r,
		opts: MemoryFileOpts{DiskBackedFile: true},
	}
	if d := pipeMemFile.newHostFileDataSeeker(); d != nil {
		t.Errorf("newHostFileDataSeeker returned %v for a disk-backed file on pipefs, want nil", d)
	}
	r.Close()
	if d := pipeMemFile.newHostFileDataSeeker(); d != nil {
		t.Errorf("newHostFileDataSeeker returned %v for a closed file, want nil", d)
	}

	noSeekMemFile := newSaveTestMemoryFileWithOpts(t, "", MemoryFileOpts{DisableSeekData: true})
	if d := noSeekMemFile.newHostFileDataSeeker(); d != nil {
		t.Errorf("newHostFileDataSeeker() = %v, want nil when DisableSeekData is true", d)
	}
	noSeekDiskMemFile := newSaveTestMemoryFileWithOpts(t, "", MemoryFileOpts{
		DiskBackedFile:  true,
		DisableSeekData: true,
	})
	if d := noSeekDiskMemFile.newHostFileDataSeeker(); d != nil {
		t.Errorf("newHostFileDataSeeker() = %v, want nil for disk-backed file when DisableSeekData is true", d)
	}
}

func TestUnaccountedUsage(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", false)

	// Wait for the releaser goroutine to release a waste page and go to sleep
	// (it holds f.mu from clearing f.haveWaste until it waits), then set
	// f.haveWaste so that DecRef doesn't wake it to release later waste pages.
	fr, err := f.Allocate(uint64(hostarch.PageSize), AllocOpts{Mode: AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	f.DecRef(fr)
	f.mu.Lock()
	for f.haveWaste {
		f.mu.Unlock()
		runtime.Gosched()
		f.mu.Lock()
	}
	f.haveWaste = true
	f.mu.Unlock()

	fr = allocateSaveTestPages(t, f)
	pwritePage(t, f, fr, 2, 1)
	pwritePage(t, f, fr, 3, 1)
	waste, err := f.Allocate(uint64(hostarch.PageSize), AllocOpts{Mode: AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	pwritePage(t, f, waste, 0, 1)
	f.DecRef(waste)

	if got, err := f.UnaccountedUsage(); err != nil || got != 3*uint64(hostarch.PageSize) {
		t.Errorf("UnaccountedUsage before scan: got (%d, %v), want (%d, nil)", got, err, 3*hostarch.PageSize)
	}
	if err := f.UpdateUsage(nil); err != nil {
		t.Fatalf("UpdateUsage: %v", err)
	}
	// Scans count committed used pages, but skip waste pages.
	if got, err := f.UnaccountedUsage(); err != nil || got != uint64(hostarch.PageSize) {
		t.Errorf("UnaccountedUsage after scan: got (%d, %v), want (%d, nil)", got, err, hostarch.PageSize)
	}

	// If knownCommittedBytes exceeds TotalUsage (e.g. if the host reclaimed
	// pages), UnaccountedUsage clamps to 0.
	f.mu.Lock()
	f.knownCommittedBytes = 10 * uint64(hostarch.PageSize)
	f.mu.Unlock()
	if got, err := f.UnaccountedUsage(); err != nil || got != 0 {
		t.Errorf("UnaccountedUsage when total < known: got (%d, %v), want (0, nil)", got, err)
	}

	// If the backing file is closed, UnaccountedUsage returns an error.
	f.file.Close()
	if _, err := f.UnaccountedUsage(); err == nil {
		t.Errorf("UnaccountedUsage on closed file succeeded, want error")
	}
}

func TestSaveToPreservesContents(t *testing.T) {
	for _, tc := range []struct {
		name            string
		diskBacked      bool
		disableSeekData bool
		exclude         bool
		wantCommitted   uint64
	}{
		{name: "memfd", wantCommitted: 3 * uint64(hostarch.PageSize)},
		{name: "memfd_without_seek_data", disableSeekData: true, wantCommitted: 3 * uint64(hostarch.PageSize)},
		{name: "memfd excluding committed zero pages", exclude: true, wantCommitted: 2 * uint64(hostarch.PageSize)},
		{name: "disk-backed", diskBacked: true, wantCommitted: 3 * uint64(hostarch.PageSize)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dir string
			if tc.diskBacked {
				dir = t.TempDir()
			}
			f := newSaveTestMemoryFileWithOpts(t, dir, MemoryFileOpts{
				DiskBackedFile:  tc.diskBacked,
				DisableSeekData: tc.disableSeekData,
			})
			fr := allocateSaveTestPages(t, f)
			pwritePage(t, f, fr, 2, 1)
			pwritePage(t, f, fr, 13, 2)
			if err := f.SaveTo(context.Background(), io.Discard, &SaveOpts{}); err != nil {
				t.Fatalf("first SaveTo: %v", err)
			}
			pwritePage(t, f, fr, 9, 0)
			pwritePage(t, f, fr, 13, 0)
			writeMappedPage(f, fr, 5, 3)
			want := make([]byte, fr.Length())
			want[2*hostarch.PageSize+17] = 1
			want[5*hostarch.PageSize+17] = 3

			var checkpoint bytes.Buffer
			if err := f.SaveTo(context.Background(), &checkpoint, &SaveOpts{ExcludeCommittedZeroPages: tc.exclude}); err != nil {
				t.Fatalf("SaveTo: %v", err)
			}
			if got := f.knownCommittedBytes; got != tc.wantCommitted {
				t.Errorf("knownCommittedBytes: got %d, want %d", got, tc.wantCommitted)
			}

			restored := newSaveTestMemoryFile(t, dir, tc.diskBacked)
			if err := restored.LoadFrom(context.Background(), &checkpoint, &LoadOpts{}); err != nil {
				t.Fatalf("LoadFrom: %v", err)
			}
			t.Cleanup(func() { restored.DecRef(fr) })
			restored.forEachMappingSlice(fr, func(bs []byte) {
				if !bytes.Equal(bs, want) {
					t.Error("restored contents differ from saved contents")
				}
			})
		})
	}
}

func saveTestPageFiles(t *testing.T, f *MemoryFile, exclude bool) ([]byte, []byte) {
	t.Helper()
	var metadata bytes.Buffer
	var pages bytes.Buffer
	saveDone := make(chan error, 1)
	apfs, err := StartAsyncPagesFileSave(
		stateio.NewIOWriter(&pages, uint64(hostarch.PageSize), 1 /* maxRanges */, 2 /* maxParallel */),
		func(err error) { saveDone <- err },
	)
	if err != nil {
		t.Fatalf("StartAsyncPagesFileSave: %v", err)
	}
	saveErr := f.SaveTo(context.Background(), &metadata, &SaveOpts{
		ExcludeCommittedZeroPages: exclude,
		PagesFile:                 apfs,
	})
	apfs.MemoryFilesDone()
	asyncErr := <-saveDone
	if saveErr != nil {
		t.Fatalf("SaveTo: %v", saveErr)
	}
	if asyncErr != nil {
		t.Fatalf("asynchronous page save: %v", asyncErr)
	}
	if got, want := uint64(pages.Len()), f.knownCommittedBytes; got != want {
		t.Fatalf("pages file length is %d, want %d", got, want)
	}
	return metadata.Bytes(), pages.Bytes()
}

func TestAsyncSaveToPreservesContents(t *testing.T) {
	for _, tc := range []struct {
		name          string
		diskBacked    bool
		exclude       bool
		wantCommitted uint64
	}{
		{name: "memfd", wantCommitted: 2 * uint64(hostarch.PageSize)},
		{name: "memfd excluding committed zero pages", exclude: true, wantCommitted: uint64(hostarch.PageSize)},
		{name: "disk-backed", diskBacked: true, wantCommitted: 2 * uint64(hostarch.PageSize)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dir string
			if tc.diskBacked {
				dir = t.TempDir()
			}
			f := newSaveTestMemoryFile(t, dir, tc.diskBacked)
			fr := allocateSaveTestPages(t, f)
			pwritePage(t, f, fr, 2, 1)
			pwritePage(t, f, fr, 13, 2)

			saveTestPageFiles(t, f, false)
			pwritePage(t, f, fr, 9, 0)
			pwritePage(t, f, fr, 13, 0)
			want := make([]byte, fr.Length())
			want[2*hostarch.PageSize+17] = 1
			metadata, pages := saveTestPageFiles(t, f, tc.exclude)
			if got := f.knownCommittedBytes; got != tc.wantCommitted {
				t.Errorf("knownCommittedBytes: got %d, want %d", got, tc.wantCommitted)
			}

			restored := newSaveTestMemoryFile(t, dir, tc.diskBacked)
			loadDone := make(chan error, 1)
			apfl, err := StartAsyncPagesFileLoad(
				stateio.NewIOReader(bytes.NewReader(pages), uint64(hostarch.PageSize), 1 /* maxRanges */, 2 /* maxParallel */),
				func(err error) { loadDone <- err },
				nil,
				AsyncPagesFileLoadOpts{},
			)
			if err != nil {
				t.Fatalf("StartAsyncPagesFileLoad: %v", err)
			}
			loadErr := restored.LoadFrom(context.Background(), bytes.NewReader(metadata), &LoadOpts{PagesFile: apfl})
			apfl.MemoryFilesDone()
			asyncErr := <-loadDone
			if loadErr != nil {
				t.Fatalf("LoadFrom: %v", loadErr)
			}
			if asyncErr != nil {
				t.Fatalf("asynchronous page load: %v", asyncErr)
			}
			t.Cleanup(func() { restored.DecRef(fr) })
			restored.forEachMappingSlice(fr, func(bs []byte) {
				if !bytes.Equal(bs, want) {
					t.Error("restored contents differ from saved contents")
				}
			})
		})
	}
}

// TestSaveToExitAfterSaving checks that SaveTo leaves zero pages that are
// committed on the host in place only if the sentry exits after saving.
func TestSaveToExitAfterSaving(t *testing.T) {
	for _, tc := range []struct {
		name            string
		exitAfterSaving bool
		disableSeekData bool
		wantDecommitted bool
	}{
		{name: "resume", wantDecommitted: true},
		{name: "exit after saving", exitAfterSaving: true},
		{name: "exit_after_saving_without_seek_data", exitAfterSaving: true, disableSeekData: true, wantDecommitted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSaveTestMemoryFileWithOpts(t, "", MemoryFileOpts{DisableSeekData: tc.disableSeekData})
			fr := allocateSaveTestPages(t, f)
			pwritePage(t, f, fr, 2, 1)
			pwritePage(t, f, fr, 5, 0)
			if err := f.SaveTo(context.Background(), io.Discard, &SaveOpts{ExitAfterSaving: tc.exitAfterSaving}); err != nil {
				t.Fatalf("SaveTo: %v", err)
			}
			if got, want := f.knownCommittedBytes, uint64(hostarch.PageSize); got != want {
				t.Errorf("knownCommittedBytes: got %d, want %d", got, want)
			}
			off := int64(fr.Start) + 5*int64(hostarch.PageSize)
			data, err := unix.Seek(f.FD(), off, unix.SEEK_DATA)
			if err != nil && err != unix.ENXIO {
				t.Fatalf("lseek(SEEK_DATA): %v", err)
			}
			if decommitted := err == unix.ENXIO || data != off; decommitted != tc.wantDecommitted {
				t.Errorf("zero page decommitted: got %t, want %t", decommitted, tc.wantDecommitted)
			}
		})
	}
}

// BenchmarkSaveToCommittedZeroPages measures SaveTo for a 256 MiB MemoryFile
// whose pages are all committed, with one of every 16 pages nonzero.
func BenchmarkSaveToCommittedZeroPages(b *testing.B) {
	const size = 256 << 20
	for _, bc := range []struct {
		name            string
		exitAfterSaving bool
	}{
		{name: "resume"},
		{name: "exit-after-saving", exitAfterSaving: true},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.SetBytes(size)
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				fd, err := memutil.CreateMemFD("pgalloc-save-bench", 0)
				if err != nil {
					b.Fatalf("CreateMemFD: %v", err)
				}
				f, err := NewMemoryFile(os.NewFile(uintptr(fd), "pgalloc-save-bench"), MemoryFileOpts{
					DelayedEviction:         DelayedEvictionDisabled,
					DisableMemoryAccounting: true,
				})
				if err != nil {
					b.Fatalf("NewMemoryFile: %v", err)
				}
				fr, err := f.Allocate(size, AllocOpts{Mode: AllocateUncommitted})
				if err != nil {
					b.Fatalf("Allocate: %v", err)
				}
				page := 0
				f.forEachMappingSlice(fr, func(bs []byte) {
					for off := 0; off < len(bs); off += int(hostarch.PageSize) {
						if page%16 == 0 {
							bs[off] = 1
						} else {
							bs[off] = 0
						}
						page++
					}
				})
				b.StartTimer()
				if err := f.SaveTo(context.Background(), io.Discard, &SaveOpts{ExitAfterSaving: bc.exitAfterSaving}); err != nil {
					b.Fatalf("SaveTo: %v", err)
				}
				b.StopTimer()
				f.DecRef(fr)
				f.Destroy()
			}
		})
	}
}

// BenchmarkSaveToDiskBacked measures SaveTo for a 256 MiB disk-backed
// MemoryFile with 1% or all of its pages written through its mapping.
func BenchmarkSaveToDiskBacked(b *testing.B) {
	const size = 256 << 20
	pages := size / int(hostarch.PageSize)
	dir := b.TempDir()
	for _, bc := range []struct {
		file    string
		dir     string
		percent int
	}{
		{file: "memfd", percent: 1},
		{file: "memfd", percent: 100},
		{file: "tempdir", dir: dir, percent: 1},
		{file: "tempdir", dir: dir, percent: 100},
	} {
		b.Run(fmt.Sprintf("file=%s/written=%dpct", bc.file, bc.percent), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				file := openSaveTestFile(b, bc.dir)
				f, err := NewMemoryFile(file, MemoryFileOpts{
					DelayedEviction:         DelayedEvictionDisabled,
					DisableMemoryAccounting: true,
					DiskBackedFile:          true,
					DecommitOnDestroy:       true,
				})
				if err != nil {
					b.Fatalf("NewMemoryFile: %v", err)
				}
				fr, err := f.Allocate(size, AllocOpts{Mode: AllocateUncommitted})
				if err != nil {
					b.Fatalf("Allocate: %v", err)
				}
				for page := 0; page < pages; page += 100 / bc.percent {
					writeMappedPage(f, fr, page, 1)
				}
				b.StartTimer()
				if err := f.SaveTo(context.Background(), io.Discard, &SaveOpts{}); err != nil {
					b.Fatalf("SaveTo: %v", err)
				}
				b.StopTimer()
				f.DecRef(fr)
				f.Destroy()
			}
		})
	}
}

// shortPageBatch returns each set of queued reads together. If one is short,
// put it between the successful reads so that they straddle the error.
type shortPageBatch struct {
	stateio.AsyncReader
	queued int
	sizes  []uint64
}

func (r *shortPageBatch) AddRead(id int, off int64, file stateio.DestinationFile, fr memmap.FileRange, dst []byte) {
	r.queued++
	r.AsyncReader.AddRead(id, off, file, fr, dst)
}

func (r *shortPageBatch) AddReadv(id int, off int64, size uint64, file stateio.DestinationFile, frs []memmap.FileRange, dst []unix.Iovec) {
	r.queued++
	r.AsyncReader.AddReadv(id, off, size, file, frs, dst)
}

func (r *shortPageBatch) Wait(cs []stateio.Completion, _ int) ([]stateio.Completion, error) {
	cs, err := r.AsyncReader.Wait(cs, r.queued)
	r.queued = 0
	if len(cs) == 3 {
		for i, c := range cs {
			if c.Err != nil {
				cs[1], cs[i] = cs[i], cs[1]
				break
			}
		}
		r.sizes = []uint64{cs[0].N, cs[1].N, cs[2].N}
	}
	return cs, err
}

func TestAsyncLoadShortRead(t *testing.T) {
	page := uint64(hostarch.PageSize)
	src := newSaveTestMemoryFile(t, "", false)
	fr := allocateSaveTestPages(t, src)
	for i := range 3 {
		pwritePage(t, src, fr, i, 1)
	}
	meta, pages := saveTestPageFiles(t, src, false)
	reader := &shortPageBatch{AsyncReader: stateio.NewIOReader(bytes.NewReader(pages[:2*page+1]), page, 1, 3)}
	done := make(chan error, 1)
	loader, err := StartAsyncPagesFileLoad(reader, func(err error) { done <- err }, nil, AsyncPagesFileLoadOpts{})
	if err != nil {
		t.Fatal(err)
	}
	dst := newSaveTestMemoryFile(t, "", false)
	err = dst.LoadFrom(t.Context(), bytes.NewReader(meta), &LoadOpts{PagesFile: loader})
	loader.MemoryFilesDone()
	loadErr := <-done
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dst.DecRef(fr) })
	if got, want := loadErr, linuxerr.EIO; got != want {
		t.Fatalf("page loader: got %v, want %v", got, want)
	}
	if got, want := reader.sizes, []uint64{page, 1, page}; !slices.Equal(got, want) {
		t.Fatalf("page reads: got %v, want %v", got, want)
	}
	if !dst.HasUniqueRef(fr) {
		t.Error("page loader still holds a reference after reporting EIO")
	}
}

type blockingPageReader struct {
	stateio.AsyncReader
	started chan struct{}
	release chan struct{}
}

func (r *blockingPageReader) Wait(cs []stateio.Completion, minCompletions int) ([]stateio.Completion, error) {
	select {
	case r.started <- struct{}{}:
	default:
	}
	<-r.release
	return r.AsyncReader.Wait(cs, minCompletions)
}

func TestSharedBytesDiscountsAsyncLoadTempRef(t *testing.T) {
	page := uint64(hostarch.PageSize)
	src := newSaveTestMemoryFile(t, "", false)
	fr := allocateSaveTestPages(t, src)
	// Leave page 0 and pages 3..15 uncommitted so only pages 1..2 receive
	// background restore reads with temporary references.
	pwritePage(t, src, fr, 1, 1)
	pwritePage(t, src, fr, 2, 2)
	meta, pages := saveTestPageFiles(t, src, false)

	dst := newSaveTestMemoryFile(t, "", false)
	reader := &blockingPageReader{
		AsyncReader: stateio.NewIOReader(bytes.NewReader(pages), 2*page, 1, 1),
		started:     make(chan struct{}, 1),
		release:     make(chan struct{}),
	}
	released := false
	releaseOnce := func() {
		if !released {
			released = true
			close(reader.release)
		}
	}

	done := make(chan error, 1)
	loader, err := StartAsyncPagesFileLoad(reader, func(err error) { done <- err }, nil, AsyncPagesFileLoadOpts{})
	if err != nil {
		t.Fatal(err)
	}
	loaderWaited := false
	t.Cleanup(func() {
		releaseOnce()
		loader.MemoryFilesDone()
		if !loaderWaited {
			<-done
		}
	})

	if err := dst.LoadFrom(t.Context(), bytes.NewReader(meta), &LoadOpts{PagesFile: loader}); err != nil {
		t.Fatal(err)
	}
	loader.MemoryFilesDone()
	t.Cleanup(func() { dst.DecRef(fr) })

	<-reader.started
	loadedFR := memmap.FileRange{Start: fr.Start + page, End: fr.Start + 3*page}
	if dst.HasUniqueRef(loadedFR) {
		t.Error("HasUniqueRef returned true while async page load holds temporary reference")
	}
	if shared, pss := dst.SharedBytes(fr); shared != 0 || pss != 0 {
		t.Errorf("SharedBytes with sole mapper and in-flight load: got (%d, %d), want (0, 0)", shared, pss)
	}

	// Build a single merged unfree segment [0, 4*page) with refs=2 straddling
	// asyncLoadTempRefs [page, 3*page): pages 0 and 3 have 2 real refs, while
	// pages 1..2 have 1 real ref plus the loader's temporary ref.
	page0FR := memmap.FileRange{Start: fr.Start, End: fr.Start + page}
	page3FR := memmap.FileRange{Start: fr.Start + 3*page, End: fr.Start + 4*page}
	dst.IncRef(page0FR, 0)
	dst.IncRef(page3FR, 0)
	page0Refs, page3Refs := 1, 1
	t.Cleanup(func() {
		for range page0Refs {
			dst.DecRef(page0FR)
		}
		for range page3Refs {
			dst.DecRef(page3FR)
		}
	})
	wantShared2 := 2 * page
	wantPSS2 := 2 * (page << PSSShift / 2)
	if shared, pss := dst.SharedBytes(fr); shared != wantShared2 || pss != wantPSS2 {
		t.Errorf("SharedBytes with merged refs=2 segment straddling tempRef: got (%d, %d), want (%d, %d)", shared, pss, wantShared2, wantPSS2)
	}

	// Raise [0, 4*page) to a single merged unfree segment with refs=3: pages 0
	// and 3 have 3 real refs, while pages 1..2 have 2 real refs plus tempRef.
	dst.IncRef(page0FR, 0)
	page0Refs++
	dst.IncRef(page3FR, 0)
	page3Refs++
	dst.IncRef(loadedFR, 0)
	loadedExtraRef := true
	t.Cleanup(func() {
		if loadedExtraRef {
			dst.DecRef(loadedFR)
		}
	})
	wantShared3 := 4 * page
	wantPSS3 := 2*(page<<PSSShift/3) + 2*(page<<PSSShift/2)
	if shared, pss := dst.SharedBytes(fr); shared != wantShared3 || pss != wantPSS3 {
		t.Errorf("SharedBytes with merged refs=3 segment straddling tempRef: got (%d, %d), want (%d, %d)", shared, pss, wantShared3, wantPSS3)
	}

	releaseOnce()
	loaderWaited = true
	if loadErr := <-done; loadErr != nil {
		t.Fatalf("async page load: %v", loadErr)
	}
	if shared, pss := dst.SharedBytes(fr); shared != wantShared3 || pss != wantPSS3 {
		t.Errorf("SharedBytes after load completed: got (%d, %d), want (%d, %d)", shared, pss, wantShared3, wantPSS3)
	}

	dst.DecRef(loadedFR)
	loadedExtraRef = false
	for range page0Refs {
		dst.DecRef(page0FR)
	}
	page0Refs = 0
	for range page3Refs {
		dst.DecRef(page3FR)
	}
	page3Refs = 0
	if !dst.HasUniqueRef(fr) {
		t.Error("HasUniqueRef returned false after dropping extra references and completing load")
	}
	if shared, pss := dst.SharedBytes(fr); shared != 0 || pss != 0 {
		t.Errorf("SharedBytes after dropping extra references: got (%d, %d), want (0, 0)", shared, pss)
	}
}
