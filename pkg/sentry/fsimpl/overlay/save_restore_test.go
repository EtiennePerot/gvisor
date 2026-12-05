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

package overlay

import (
	"errors"
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

const fullStatMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO

// stubLayerFS is a minimal in-memory vfs.FilesystemImpl for testing overlay's
// StatAt, lookup, StackDepth, and CompleteRestore behavior.
type stubLayerFS struct {
	vfs.FilesystemImpl
	vfsfs          vfs.Filesystem
	devMinor       uint32
	inoOffset      uint64
	gotCreds       *auth.Credentials
	gotSync        uint32
	returnMask     uint32
	requireInoMask bool
}

type stubLayerFSType struct{}

func (stubLayerFSType) Name() string            { return "stublayer" }
func (stubLayerFSType) Release(context.Context) {}
func (stubLayerFSType) GetFilesystem(context.Context, *vfs.VirtualFilesystem, *auth.Credentials, string, vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	return nil, nil, nil
}

type stubLayerDentry struct {
	vfs.DentryImpl
	vfsd      vfs.Dentry
	devMinor  uint32 // overrides fs.devMinor when non-zero
	ino       uint64
	mode      uint16
	rdevMajor uint32
	rdevMinor uint32
	children  map[string]*stubLayerDentry
}

func newStubDentry(ino uint64, mode uint16) *stubLayerDentry {
	d := &stubLayerDentry{ino: ino, mode: mode}
	d.vfsd.Init(d)
	return d
}

func (*stubLayerDentry) IncRef()                {}
func (*stubLayerDentry) TryIncRef() bool        { return true }
func (*stubLayerDentry) DecRef(context.Context) {}
func (*stubLayerFS) Release(context.Context)    {}

func (fs *stubLayerFS) resolveDentry(rp *vfs.ResolvingPath) (*stubLayerDentry, error) {
	d := rp.Start().Impl().(*stubLayerDentry)
	for !rp.Done() {
		child, ok := d.children[rp.Component()]
		if !ok {
			return nil, linuxerr.ENOENT
		}
		d = child
		rp.Advance()
	}
	return d, nil
}

func (fs *stubLayerFS) GetDentryAt(_ context.Context, rp *vfs.ResolvingPath, _ vfs.GetDentryOptions) (*vfs.Dentry, error) {
	d, err := fs.resolveDentry(rp)
	if err != nil {
		return nil, err
	}
	return &d.vfsd, nil
}

func (fs *stubLayerFS) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	d, err := fs.resolveDentry(rp)
	if err != nil {
		return linux.Statx{}, err
	}
	fs.gotCreds = auth.CredentialsFromContext(ctx)
	fs.gotSync = opts.Sync
	mode := d.mode
	if mode == 0 {
		mode = linux.S_IFREG | 0644
	}
	devMinor := d.devMinor
	if devMinor == 0 {
		devMinor = fs.devMinor
	}
	ino := d.ino + fs.inoOffset
	mask := fs.returnMask
	if fs.requireInoMask && opts.Mask&linux.STATX_INO == 0 {
		ino = 0
		mask &^= linux.STATX_INO
	}
	return linux.Statx{
		Mask:      mask,
		Mode:      mode,
		DevMinor:  devMinor,
		RdevMajor: d.rdevMajor,
		RdevMinor: d.rdevMinor,
		Ino:       ino,
	}, nil
}

func (*stubLayerFS) GetPosixACLAt(context.Context, *vfs.ResolvingPath, vfs.ACLType) (*vfs.PosixACL, error) {
	return nil, nil
}

func (*stubLayerFS) GetXattrAt(context.Context, *vfs.ResolvingPath, vfs.GetXattrOptions) (string, error) {
	return "", linuxerr.ENODATA
}

func (*stubLayerFS) SetXattrAt(context.Context, *vfs.ResolvingPath, vfs.SetXattrOptions) error {
	return linuxerr.EOPNOTSUPP
}

func (*stubLayerFS) StatFSAt(context.Context, *vfs.ResolvingPath) (linux.Statfs, error) {
	return linux.Statfs{NameLength: linux.NAME_MAX}, nil
}

func newStubMount(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, devMinor uint32, returnMask uint32, requireInoMask bool, root *stubLayerDentry) (*stubLayerFS, vfs.VirtualDentry) {
	tb.Helper()
	fs := &stubLayerFS{
		devMinor:       devMinor,
		returnMask:     returnMask,
		requireInoMask: requireInoMask,
	}
	fs.vfsfs.Init(vfsObj, stubLayerFSType{}, fs)
	mnt := vfsObj.NewDisconnectedMount(&fs.vfsfs, &root.vfsd, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, &root.vfsd)
	tb.Cleanup(func() {
		vd.DecRef(ctx)
		fs.vfsfs.DecRef(ctx)
	})
	return fs, vd
}

func mountTestOverlay(tb testing.TB, vfsObj *vfs.VirtualFilesystem, ctx context.Context, creds *auth.Credentials, upper vfs.VirtualDentry, lowers ...vfs.VirtualDentry) (*filesystem, vfs.VirtualDentry) {
	tb.Helper()
	ovlFS, ovlRoot, err := FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{
		InternalData: FilesystemOptions{UpperRoot: upper, LowerRoots: lowers},
	})
	if err != nil {
		tb.Fatalf("GetFilesystem: %v", err)
	}
	mnt := vfsObj.NewDisconnectedMount(ovlFS, ovlRoot, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, ovlRoot)
	tb.Cleanup(func() {
		vd.DecRef(ctx)
		ovlFS.DecRef(ctx)
	})
	return ovlFS.Impl().(*filesystem), vd
}

func newTestVFS(tb testing.TB) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem) {
	tb.Helper()
	ctx := contexttest.RootContext(tb)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("vfsObj.Init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })
	return ctx, auth.CredentialsFromContext(ctx), vfsObj
}

func TestStackDepth(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)
	_, upperVD := newStubMount(t, vfsObj, ctx, 1, fullStatMask, false, newStubDentry(1, linux.S_IFDIR|0755))
	_, lowerVD := newStubMount(t, vfsObj, ctx, 2, fullStatMask, false, newStubDentry(1, linux.S_IFDIR|0755))

	innerFS, innerVD := mountTestOverlay(t, vfsObj, ctx, creds, upperVD, lowerVD)
	if got := innerFS.StackDepth(); got != 1 {
		t.Errorf("single overlay StackDepth() = %d, want 1", got)
	}
	_, outerUpperVD := newStubMount(t, vfsObj, ctx, 3, fullStatMask, false, newStubDentry(1, linux.S_IFDIR|0755))
	outerFS, _ := mountTestOverlay(t, vfsObj, ctx, creds, outerUpperVD, innerVD)
	if got := outerFS.StackDepth(); got != 2 {
		t.Errorf("nested overlay StackDepth() = %d, want 2", got)
	}
}

func TestCompleteRestoreStatContractAndNonDir(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)
	ovlCreds := creds.Fork()
	ovlCreds.EffectiveKUID = 1234

	upperRoot := newStubDentry(1, linux.S_IFDIR|0755)
	upperFile := newStubDentry(50, linux.S_IFREG|0644)
	upperRoot.children = map[string]*stubLayerDentry{"up": upperFile}
	_, upperVD := newStubMount(t, vfsObj, ctx, 1, fullStatMask, false, upperRoot)

	lowerRoot := newStubDentry(1, linux.S_IFDIR|0755)
	lowerA := newStubDentry(100, linux.S_IFREG|0644)
	lowerB := newStubDentry(200, linux.S_IFREG|0644)
	lowerRoot.children = map[string]*stubLayerDentry{"a": lowerA, "b": lowerB}
	lowerFS, lowerVD := newStubMount(t, vfsObj, ctx, 2, fullStatMask, false, lowerRoot)

	fs, rootVD := mountTestOverlay(t, vfsObj, ctx, ovlCreds, upperVD, lowerVD)
	lookup := func(name string) vfs.VirtualDentry {
		t.Helper()
		vd, err := vfsObj.GetDentryAt(ctx, ovlCreds, &vfs.PathOperation{
			Root: rootVD, Start: rootVD, Path: fspath.Parse(name),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(%q): %v", name, err)
		}
		t.Cleanup(func() { vd.DecRef(ctx) })
		return vd
	}

	vdA := lookup("a")
	vdUp := lookup("up")
	dA := vdA.Dentry().Impl().(*dentry)
	dUp := vdUp.Dentry().Impl().(*dentry)
	oldDevMinorA := dA.devMinor.Load()

	// Shift lowerA to a new backing inode and device, and upperFile to a new inode.
	lowerA.ino = 200
	lowerA.devMinor = 9
	lowerB.ino = 100
	lowerB.devMinor = 9
	upperFile.ino = 75

	// Pass context.Background() (no credentials), matching runsc restore.
	fs.restoredDentries = []*dentry{dA, dUp}
	if err := fs.CompleteRestore(context.Background(), vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	if lowerFS.gotCreds != fs.creds {
		t.Errorf("StatAt context creds = %p, want overlay fs.creds %p", lowerFS.gotCreds, fs.creds)
	}
	if lowerFS.gotSync != linux.AT_STATX_DONT_SYNC {
		t.Errorf("StatAt Sync = %#x, want AT_STATX_DONT_SYNC (%#x)", lowerFS.gotSync, linux.AT_STATX_DONT_SYNC)
	}
	if dA.ino.Load() != 200 || dA.devMinor.Load() == oldDevMinorA {
		t.Errorf("lower non-dir after restore: ino=%d devMinor=%d (old=%d), want ino=200 and new devMinor", dA.ino.Load(), dA.devMinor.Load(), oldDevMinorA)
	}
	vdB := lookup("b")
	if got := vdB.Dentry().Impl().(*dentry).devMinor.Load(); got != dA.devMinor.Load() {
		t.Errorf("lower /b devMinor=%d != restored /a devMinor=%d on same backing device", got, dA.devMinor.Load())
	}
	if dUp.ino.Load() != 75 || dUp.devMinor.Load() != 1 {
		t.Errorf("upper non-dir after restore: (devMinor=%d, ino=%d), want (1, 75)", dUp.devMinor.Load(), dUp.ino.Load())
	}

	// Missing STATX_INO must fail with EREMOTE.
	lowerFS.returnMask = linux.STATX_TYPE
	fs.restoredDentries = []*dentry{dA}
	if err := fs.CompleteRestore(context.Background(), vfs.CompleteRestoreOptions{}); !errors.Is(err, linuxerr.EREMOTE) {
		t.Errorf("CompleteRestore(missing STATX_INO) = %v, want %v", err, linuxerr.EREMOTE)
	}
}

func TestCompleteRestoreDirInoCache(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)
	upperRoot := newStubDentry(1, linux.S_IFDIR|0755)
	_, upperVD := newStubMount(t, vfsObj, ctx, 1, fullStatMask, false, upperRoot)

	dirA := newStubDentry(10, linux.S_IFDIR|0755)
	dirB := newStubDentry(20, linux.S_IFDIR|0755)
	dirDead := newStubDentry(30, linux.S_IFDIR|0755)
	dirRecycled := newStubDentry(30, linux.S_IFDIR|0755)
	dirUnseen := newStubDentry(40, linux.S_IFDIR|0755)
	lowerRoot := newStubDentry(1, linux.S_IFDIR|0755)
	lowerRoot.children = map[string]*stubLayerDentry{
		"dirA":        dirA,
		"dirB":        dirB,
		"dirDead":     dirDead,
		"dirRecycled": dirRecycled,
		"dirUnseen":   dirUnseen,
	}
	_, lowerVD := newStubMount(t, vfsObj, ctx, 2, fullStatMask, false, lowerRoot)

	fs, rootVD := mountTestOverlay(t, vfsObj, ctx, creds, upperVD, lowerVD)
	statIno := func(name string) uint64 {
		t.Helper()
		st, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root: rootVD, Start: rootVD, Path: fspath.Parse(name),
		}, &vfs.StatOptions{Mask: linux.STATX_INO})
		if err != nil {
			t.Fatalf("StatAt(%q): %v", name, err)
		}
		return st.Ino
	}
	openDentry := func(name string) vfs.VirtualDentry {
		t.Helper()
		vd, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
			Root: rootVD, Start: rootVD, Path: fspath.Parse(name),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(%q): %v", name, err)
		}
		return vd
	}

	vdA, vdB, vdDead := openDentry("dirA"), openDentry("dirB"), openDentry("dirDead")
	dA, dB, dDead := vdA.Dentry().Impl().(*dentry), vdB.Dentry().Impl().(*dentry), vdDead.Dentry().Impl().(*dentry)
	beforeA, beforeB := dA.ino.Load(), dB.ino.Load()

	// Mark dirDead as dead and recycle its old key (30) for closed dirRecycled
	// so Phase 1's `== d.ino.Load()` guard must preserve dirRecycled's entry.
	rootD := rootVD.Dentry().Impl().(*dentry)
	vfsObj.InvalidateDentry(ctx, &dDead.vfsd)
	delete(rootD.children, "dirDead")
	fs.releaseDirIno(dDead.dirInoHash)
	beforeRecycled := statIno("dirRecycled")

	// Live 2-cycle swap dirA <-> dirB; dirDead shifts to 50 and dirUnseen takes 50.
	dirA.ino, dirB.ino = 20, 10
	dirDead.ino, dirUnseen.ino = 50, 50

	fs.restoredDentries = []*dentry{rootD, dA, dB, dDead}
	if err := fs.CompleteRestore(context.Background(), vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}

	// Evict live dentries and verify re-lookup hits refreshed dirInoCache keys
	// without aliasing dead or unseen directories.
	vdA.DecRef(ctx)
	vdB.DecRef(ctx)
	vdDead.DecRef(ctx)
	if got := statIno("dirA"); got != beforeA {
		t.Errorf("dirA ino after swap+evict = %d, want %d", got, beforeA)
	}
	if got := statIno("dirB"); got != beforeB {
		t.Errorf("dirB ino after swap+evict = %d, want %d", got, beforeB)
	}
	if got := statIno("dirRecycled"); got != beforeRecycled {
		t.Errorf("dirRecycled lost same-host ino: got %d, want %d", got, beforeRecycled)
	}
	if got := statIno("dirUnseen"); got == dDead.ino.Load() || got == beforeA || got == beforeB {
		t.Errorf("dirUnseen aliased existing/dead dir ino %d", got)
	}
}

func TestLookupAndRestoreMergedDirStatxIno(t *testing.T) {
	mountPair := func(t *testing.T, lowerMask uint32, requireInoMask bool, lowerChild *stubLayerDentry) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem, *filesystem, vfs.VirtualDentry) {
		t.Helper()
		ctx, creds, vfsObj := newTestVFS(t)
		upperRoot := newStubDentry(1, linux.S_IFDIR|0755)
		upperRoot.children = map[string]*stubLayerDentry{"merged": newStubDentry(10, linux.S_IFDIR|0755)}
		_, upperVD := newStubMount(t, vfsObj, ctx, 1, fullStatMask, false, upperRoot)

		lowerRoot := newStubDentry(1, linux.S_IFDIR|0755)
		lowerRoot.children = map[string]*stubLayerDentry{"merged": lowerChild}
		_, lowerVD := newStubMount(t, vfsObj, ctx, 2, lowerMask, requireInoMask, lowerRoot)

		fs, rootVD := mountTestOverlay(t, vfsObj, ctx, creds, upperVD, lowerVD)
		return ctx, creds, vfsObj, fs, rootVD
	}

	// FUSE leaves stat.Ino == 0 unless STATX_INO is requested; lookupLocked must
	// request STATX_INO on lower layers so dirInoCache stays consistent with
	// CompleteRestore across same-host restore and dentry eviction.
	t.Run("fuse_style_lower_layer", func(t *testing.T) {
		ctx, creds, vfsObj, fs, rootVD := mountPair(t, fullStatMask, true, newStubDentry(42, linux.S_IFDIR|0755))
		pop := &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("merged")}

		vd, err := vfsObj.GetDentryAt(ctx, creds, pop, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(merged): %v", err)
		}
		d := vd.Dentry().Impl().(*dentry)
		beforeIno := d.ino.Load()
		if d.dirInoHash.ino != 42 {
			t.Fatalf("dirInoHash.ino = %d, want 42", d.dirInoHash.ino)
		}

		fs.restoredDentries = []*dentry{d}
		if err := fs.CompleteRestore(context.Background(), vfs.CompleteRestoreOptions{}); err != nil {
			vd.DecRef(ctx)
			t.Fatalf("CompleteRestore: %v", err)
		}
		vd.DecRef(ctx)
		if _, cached := rootVD.Dentry().Impl().(*dentry).children["merged"]; cached {
			t.Fatalf("merged dentry remained cached after DecRef")
		}
		statAfter, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_INO})
		if err != nil {
			t.Fatalf("StatAt(merged) after close: %v", err)
		}
		if statAfter.Ino != beforeIno {
			t.Errorf("StatAt(merged) after close = %d, want %d", statAfter.Ino, beforeIno)
		}
	})

	t.Run("lower_dir_missing_statx_ino", func(t *testing.T) {
		ctx, creds, vfsObj, _, rootVD := mountPair(t, linux.STATX_TYPE, false, newStubDentry(42, linux.S_IFDIR|0755))
		_, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root: rootVD, Start: rootVD, Path: fspath.Parse("merged"),
		}, &vfs.StatOptions{Mask: linux.STATX_INO})
		if !errors.Is(err, linuxerr.EREMOTE) {
			t.Errorf("StatAt(merged with missing lower STATX_INO) = %v, want %v", err, linuxerr.EREMOTE)
		}
	})

	for _, tc := range []struct {
		name  string
		child *stubLayerDentry
	}{
		{"lower_nondir_missing_statx_ino", newStubDentry(42, linux.S_IFREG|0644)},
		{"lower_whiteout_missing_statx_ino", newStubDentry(42, linux.S_IFCHR|0644)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, creds, vfsObj, _, rootVD := mountPair(t, linux.STATX_TYPE, false, tc.child)
			stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
				Root: rootVD, Start: rootVD, Path: fspath.Parse("merged"),
			}, &vfs.StatOptions{Mask: linux.STATX_INO})
			if err != nil || stat.Ino == 0 {
				t.Fatalf("StatAt(merged) = (ino=%d, err=%v), want non-zero ino and nil err", stat.Ino, err)
			}
		})
	}
}

func BenchmarkCompleteRestore(b *testing.B) {
	for _, numDentries := range []int{100, 1000} {
		b.Run(fmt.Sprintf("dentries=%d", numDentries), func(b *testing.B) {
			ctx, creds, vfsObj := newTestVFS(b)
			layerFS, layerVD := newStubMount(b, vfsObj, ctx, 7, linux.STATX_INO, false, newStubDentry(0, linux.S_IFDIR|0755))
			fs := &filesystem{
				creds:          creds.Fork(),
				lowerDevMinors: make(map[layerDevNumber]uint32),
				dirInoCache:    make(map[layerDevNoAndIno]uint64),
				stackDepth:     1,
			}
			fs.vfsfs.Init(vfsObj, FilesystemType{}, fs)
			b.Cleanup(func() { fs.vfsfs.DecRef(ctx) })

			dentries := make([]*dentry, numDentries)
			numDirs := 0
			for i := range dentries {
				d := fs.newDentry()
				d.refs.Store(1)
				ino := uint64(i + 1)
				mode := uint16(linux.S_IFREG | 0644)
				if i%5 == 0 {
					mode = linux.S_IFDIR | 0755
					d.ino.Store(ino)
					d.dirInoHash = layerDevNoAndIno{layerDevNumber{0, layerFS.devMinor}, ino}
					fs.dirInoCache[d.dirInoHash] = ino
					numDirs++
				}
				d.mode.Store(uint32(mode))
				layerD := newStubDentry(ino, mode)
				vd := vfs.MakeVirtualDentry(layerVD.Mount(), &layerD.vfsd)
				vd.IncRef()
				d.lowerVDs = append(d.lowerVDs, vd)
				dentries[i] = d
			}
			b.Cleanup(func() {
				for _, d := range dentries {
					d.DecRef(ctx)
				}
			})

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// Shift every backing inode on every iteration so all live
				// directories re-key to distinct new entries in dirInoCache.
				layerFS.inoOffset += uint64(numDentries)
				fs.restoredDentries = dentries
				if err := fs.CompleteRestore(context.Background(), vfs.CompleteRestoreOptions{}); err != nil {
					b.Fatalf("CompleteRestore: %v", err)
				}
			}
			b.StopTimer()
			if got := len(fs.dirInoCache); got != numDirs {
				b.Fatalf("len(dirInoCache) = %d, want %d distinct live directories", got, numDirs)
			}
		})
	}
}
