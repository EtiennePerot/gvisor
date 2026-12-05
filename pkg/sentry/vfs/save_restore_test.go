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

package vfs

import (
	"errors"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

type restoreTestFSType struct {
	name string
}

func (t restoreTestFSType) Name() string          { return t.name }
func (restoreTestFSType) Release(context.Context) {}
func (restoreTestFSType) GetFilesystem(context.Context, *VirtualFilesystem, *auth.Credentials, string, GetFilesystemOptions) (*Filesystem, *Dentry, error) {
	return nil, nil, nil
}

// restoreBaseTestFS implements FilesystemImplSaveRestoreExtension without
// FilesystemImplStackDepth, representing ordinary (depth 0) filesystems.
type restoreBaseTestFS struct {
	FilesystemImpl
	vfsfs Filesystem

	name       string
	order      *[]string
	restoreErr error
}

func newRestoreBaseTestFS(vfsObj *VirtualFilesystem, name string, order *[]string) *restoreBaseTestFS {
	fs := &restoreBaseTestFS{name: name, order: order}
	fs.vfsfs.Init(vfsObj, restoreTestFSType{name: name}, fs)
	return fs
}

func (fs *restoreBaseTestFS) Release(context.Context) {}

func (fs *restoreBaseTestFS) PrepareSave(context.Context, PrepareSaveOptions) error { return nil }

func (fs *restoreBaseTestFS) BeforeResume(context.Context) {}

func (fs *restoreBaseTestFS) CompleteRestore(context.Context, CompleteRestoreOptions) error {
	if fs.order != nil {
		*fs.order = append(*fs.order, fs.name)
	}
	return fs.restoreErr
}

// restoreStackedTestFS additionally implements FilesystemImplStackDepth.
type restoreStackedTestFS struct {
	restoreBaseTestFS
	depth int
}

func newRestoreStackedTestFS(vfsObj *VirtualFilesystem, name string, depth int, order *[]string) *restoreStackedTestFS {
	fs := &restoreStackedTestFS{
		restoreBaseTestFS: restoreBaseTestFS{name: name, order: order},
		depth:             depth,
	}
	fs.vfsfs.Init(vfsObj, restoreTestFSType{name: name}, fs)
	return fs
}

func (fs *restoreStackedTestFS) StackDepth() int { return fs.depth }

// restorePlainTestFS implements FilesystemImpl without
// FilesystemImplSaveRestoreExtension.
type restorePlainTestFS struct {
	FilesystemImpl
	vfsfs Filesystem
}

func (fs *restorePlainTestFS) Release(context.Context) {}

func TestCompleteRestoreStackDepthOrder(t *testing.T) {
	ctx := contexttest.Context(t)
	// Repeat to defeat randomized Go map iteration order over vfs.filesystems.
	for iter := 0; iter < 50; iter++ {
		var vfsObj VirtualFilesystem
		if err := vfsObj.Init(ctx); err != nil {
			t.Fatalf("vfsObj.Init: %v", err)
		}

		var order []string
		base := newRestoreBaseTestFS(&vfsObj, "base", &order)
		plain := &restorePlainTestFS{}
		plain.vfsfs.Init(&vfsObj, restoreTestFSType{name: "plain"}, plain)
		left := newRestoreStackedTestFS(&vfsObj, "left", 1, &order)
		right := newRestoreStackedTestFS(&vfsObj, "right", 1, &order)
		outer := newRestoreStackedTestFS(&vfsObj, "outer", 2, &order)

		err := vfsObj.CompleteRestore(ctx, &CompleteRestoreOptions{})

		outer.vfsfs.DecRef(ctx)
		right.vfsfs.DecRef(ctx)
		left.vfsfs.DecRef(ctx)
		plain.vfsfs.DecRef(ctx)
		base.vfsfs.DecRef(ctx)
		vfsObj.Release(ctx)

		if err != nil {
			t.Fatalf("iter %d: CompleteRestore failed: %v", iter, err)
		}
		if got, want := len(order), 4; got != want {
			t.Fatalf("iter %d: restored %d filesystems (%v), want %d", iter, got, order, want)
		}
		idx := func(name string) int { return slices.Index(order, name) }
		if idx("base") != 0 {
			t.Fatalf("iter %d: base restored at index %d (order=%v), want 0", iter, idx("base"), order)
		}
		if idx("left") >= idx("outer") || idx("right") >= idx("outer") {
			t.Fatalf("iter %d: outer restored before left/right (order=%v)", iter, order)
		}
	}
}

func TestCompleteRestoreErrorPropagated(t *testing.T) {
	for _, tc := range []struct {
		name           string
		depErr         error
		wantCorruption bool
	}{
		{
			name:   "plain_error",
			depErr: errors.New("boom"),
		},
		{
			name:           "corruption_error",
			depErr:         ErrCorruption{Err: errors.New("bad host file")},
			wantCorruption: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			for iter := 0; iter < 10; iter++ {
				var vfsObj VirtualFilesystem
				if err := vfsObj.Init(ctx); err != nil {
					t.Fatalf("vfsObj.Init: %v", err)
				}

				var order []string
				base := newRestoreBaseTestFS(&vfsObj, "base", &order)
				outer := newRestoreStackedTestFS(&vfsObj, "outer", 1, &order)
				base.restoreErr = tc.depErr

				err := vfsObj.CompleteRestore(ctx, &CompleteRestoreOptions{})
				outer.vfsfs.DecRef(ctx)
				base.vfsfs.DecRef(ctx)
				vfsObj.Release(ctx)

				if err == nil {
					t.Fatalf("iter %d: CompleteRestore() = nil, want error", iter)
				}
				if slices.Contains(order, "outer") {
					t.Fatalf("iter %d: outer.CompleteRestore ran despite base failure (order=%v)", iter, order)
				}
				if _, got := err.(ErrCorruption); got != tc.wantCorruption {
					t.Fatalf("iter %d: err.(ErrCorruption) = %t, want %t (err=%v)", iter, got, tc.wantCorruption, err)
				}
			}
		})
	}
}
