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

package kernel

import (
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

var fsContextBenchSink uint

func newTestFSContext(tb testing.TB) (context.Context, *vfs.VirtualFilesystem, *FSContext, vfs.VirtualDentry, vfs.VirtualDentry) {
	tb.Helper()
	ctx := context.Background()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("VFS init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })
	root := vfsObj.NewAnonVirtualDentry("root")
	cwd := vfsObj.NewAnonVirtualDentry("cwd")
	f := NewFSContext(root, cwd, 0022)
	return ctx, vfsObj, f, root, cwd
}

func TestFSContextConcurrentReadersAndWriters(t *testing.T) {
	ctx, vfsObj, f, root1, cwd1 := newTestFSContext(t)
	defer root1.DecRef(ctx)
	defer cwd1.DecRef(ctx)
	defer f.DecRef(ctx)

	root2 := vfsObj.NewAnonVirtualDentry("root2")
	defer root2.DecRef(ctx)
	cwd2 := vfsObj.NewAnonVirtualDentry("cwd2")
	defer cwd2.DecRef(ctx)

	const readers = 8
	const iters = 2000
	var wg sync.WaitGroup
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iters {
				r := f.RootDirectory()
				if r != root1 && r != root2 {
					t.Errorf("RootDirectory() = %v, want %v or %v", r, root1, root2)
					if r.Ok() {
						r.DecRef(ctx)
					}
					return
				}
				r.DecRef(ctx)

				c := f.WorkingDirectory()
				if c != cwd1 && c != cwd2 {
					t.Errorf("WorkingDirectory() = %v, want %v or %v", c, cwd1, cwd2)
					if c.Ok() {
						c.DecRef(ctx)
					}
					return
				}
				c.DecRef(ctx)

				u := f.Umask()
				if u != 0022 && u != 0077 {
					t.Errorf("Umask() = %#o, want 0022 or 0077", u)
					return
				}

				forked := f.Fork()
				forked.DecRef(ctx)
			}
		}()
	}

	for i := range iters {
		if i%2 == 0 {
			f.SetRootDirectory(ctx, root2)
			f.SetWorkingDirectory(ctx, cwd2)
			f.SwapUmask(0077)
		} else {
			f.SetRootDirectory(ctx, root1)
			f.SetWorkingDirectory(ctx, cwd1)
			f.SwapUmask(0022)
		}
	}
	wg.Wait()
}

func TestFSContextConcurrentReadAndDestroy(t *testing.T) {
	ctx, _, f, root, cwd := newTestFSContext(t)
	defer root.DecRef(ctx)
	defer cwd.DecRef(ctx)

	const readers = 8
	const iters = 1000
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range iters {
				if r := f.RootDirectory(); r.Ok() {
					r.DecRef(ctx)
				}
				if c := f.WorkingDirectory(); c.Ok() {
					c.DecRef(ctx)
				}
			}
		}()
	}

	close(start)
	f.DecRef(ctx)
	wg.Wait()

	if r := f.RootDirectory(); r.Ok() {
		r.DecRef(ctx)
		t.Errorf("RootDirectory() after destroy = %v, want zero VirtualDentry", r)
	}
	if c := f.WorkingDirectory(); c.Ok() {
		c.DecRef(ctx)
		t.Errorf("WorkingDirectory() after destroy = %v, want zero VirtualDentry", c)
	}
}

func BenchmarkFSContextWorkingDirectoryParallel(b *testing.B) {
	ctx, _, f, root, cwd := newTestFSContext(b)
	defer root.DecRef(ctx)
	defer cwd.DecRef(ctx)
	defer f.DecRef(ctx)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			vd := f.WorkingDirectory()
			vd.DecRef(ctx)
		}
	})
}

func BenchmarkFSContextRootDirectoryParallel(b *testing.B) {
	ctx, _, f, root, cwd := newTestFSContext(b)
	defer root.DecRef(ctx)
	defer cwd.DecRef(ctx)
	defer f.DecRef(ctx)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			vd := f.RootDirectory()
			vd.DecRef(ctx)
		}
	})
}

func BenchmarkFSContextUmaskParallel(b *testing.B) {
	f := &FSContext{umask: 0022}
	f.InitRefs()

	var mu sync.Mutex
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var sink uint
		for pb.Next() {
			sink += f.Umask()
		}
		mu.Lock()
		fsContextBenchSink += sink
		mu.Unlock()
	})
}
