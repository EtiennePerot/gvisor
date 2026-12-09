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

package kernel

import (
	"errors"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestTaskCPU(t *testing.T) {
	for _, test := range []struct {
		mask sched.CPUSet
		tid  ThreadID
		cpu  int32
	}{
		{
			mask: []byte{0xff},
			tid:  1,
			cpu:  1,
		},
		{
			mask: []byte{0xff},
			tid:  10,
			cpu:  2,
		},
		{
			// more than 8 cpus.
			mask: []byte{0xff, 0xff},
			tid:  10,
			cpu:  10,
		},
		{
			// missing the first cpu.
			mask: []byte{0xfe},
			tid:  1,
			cpu:  2,
		},
		{
			mask: []byte{0xfe},
			tid:  10,
			cpu:  4,
		},
		{
			// missing the fifth cpu.
			mask: []byte{0xef},
			tid:  10,
			cpu:  3,
		},
		{
			// only the fifth cpu.
			mask: []byte{0x10},
			tid:  10,
			cpu:  4,
		},
	} {
		assigned := assignCPU(test.mask, test.tid)
		if test.cpu != assigned {
			t.Errorf("assignCPU(%v, %v) got %v, want %v", test.mask, test.tid, assigned, test.cpu)
		}
	}
}

func TestFSCheckpointedMemoryFilesFromContext(t *testing.T) {
	if got := FSCheckpointedMemoryFilesFromContext(nil); got != nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(nil) = %v, want nil", got)
	}
	ctx := context.Background()
	if got := FSCheckpointedMemoryFilesFromContext(ctx); got != nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(ctx) = %v, want nil", got)
	}
	mfs := make(map[checkpoint.ResourceID]struct{})
	ctx = WithFSRestore(ctx, mfs)
	if got := FSCheckpointedMemoryFilesFromContext(ctx); got == nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(ctx) = nil, want non-nil")
	}
}

func TestMatchesPaths(t *testing.T) {
	pathsMap := map[checkpoint.ResourceID]struct{}{
		{ContainerName: "c1", Path: "/data"}: {},
	}
	rid := checkpoint.ResourceID{ContainerName: "c1", Path: "/data"}
	if !matchesPaths(rid, pathsMap, true /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=true) = false, want true", rid)
	}
	if matchesPaths(rid, pathsMap, false /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=false) = true, want false", rid)
	}
}

func TestMatchesPathsDefaultRoot(t *testing.T) {
	pathsMap := map[checkpoint.ResourceID]struct{}{
		{Path: "/"}: {},
	}
	rid := checkpoint.ResourceID{Path: "/"}
	if !matchesPaths(rid, pathsMap, true /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=true) = false, want true", rid)
	}
}

func TestPIDNamespaceLastTID(t *testing.T) {
	ns := newTaskSet(NewRootPIDNamespace(nil)).Root
	if got := ns.LastTID(); got != 0 {
		t.Errorf("ns.LastTID() = %d, want 0", got)
	}
	ns.ReserveInitTID()
	if got := ns.LastTID(); got != initTID {
		t.Errorf("ns.LastTID() = %d, want %d", got, initTID)
	}
	ns.owner.mu.Lock()
	tid, err := ns.allocateTID()
	ns.owner.mu.Unlock()
	if err != nil {
		t.Fatalf("ns.allocateTID() failed: %v", err)
	}
	if got := ns.LastTID(); got != tid {
		t.Errorf("ns.LastTID() = %d, want %d", got, tid)
	}
}

func TestHasNonExitingContainerTasks(t *testing.T) {
	ts := newTaskSet(NewRootPIDNamespace(nil))
	k := &Kernel{tasks: ts}

	if k.HasNonExitingContainerTasks("c1") {
		t.Fatal(`HasNonExitingContainerTasks("c1") = true on empty kernel, want false`)
	}

	// Container c1 has a task still registered in Root.tgids that has already
	// entered TaskExitInitiated (e.g., mid-teardown in MountNamespace.Destroy).
	c1Leader := &Task{containerID: "c1"}
	c1Leader.exitState.Store(uint32(TaskExitInitiated))
	c1TG := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ts.Root, leader: c1Leader}}
	c1Leader.tg = c1TG

	// Container c2 has an exiting leader plus a non-exiting worker thread.
	c2Leader := &Task{containerID: "c2"}
	c2Leader.exitState.Store(uint32(TaskExitInitiated))
	c2Worker := &Task{containerID: "c2"}
	c2TG := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ts.Root, leader: c2Leader}}
	c2Leader.tg = c2TG
	c2Worker.tg = c2TG

	ts.mu.Lock()
	c1TG.tasks.PushBack(c1Leader)
	c2TG.tasks.PushBack(c2Leader)
	c2TG.tasks.PushBack(c2Worker)
	ts.Root.tgids[c1TG] = 1
	ts.Root.tgids[c2TG] = 2
	ts.mu.Unlock()

	if k.HasNonExitingContainerTasks("c1") {
		t.Fatal(`HasNonExitingContainerTasks("c1") = true with only TaskExitInitiated task, want false`)
	}
	if !k.HasNonExitingContainerTasks("c2") {
		t.Fatal(`HasNonExitingContainerTasks("c2") = false with a non-exiting worker thread, want true`)
	}
	if k.HasNonExitingContainerTasks("other") {
		t.Fatal(`HasNonExitingContainerTasks("other") = true for unknown container, want false`)
	}

	ts.mu.Lock()
	c2Worker.exitState.Store(uint32(TaskExitInitiated))
	ts.mu.Unlock()

	if k.HasNonExitingContainerTasks("c2") {
		t.Fatal(`HasNonExitingContainerTasks("c2") = true after all tasks initiated exit, want false`)
	}
}

type stubCgroup2FS struct {
	vfs.FilesystemImpl
	Cgroup2FS
	vfsfs    vfs.Filesystem
	rlocks   int
	runlocks int
}

func (*stubCgroup2FS) Release(context.Context) {}
func (f *stubCgroup2FS) RLockTree()            { f.rlocks++ }
func (f *stubCgroup2FS) RUnlockTree()          { f.runlocks++ }

type stubCgroup2 struct {
	kernfs.Inode
	Cgroup2
	watches        vfs.Watches
	canEnterCalled bool
	canEnterErr    error
}

func (*stubCgroup2) Mode() linux.FileMode            { return linux.ModeDirectory | 0o755 }
func (*stubCgroup2) RegisterDentry(*kernfs.Dentry)   {}
func (*stubCgroup2) UnregisterDentry(*kernfs.Dentry) {}
func (*stubCgroup2) IncRef()                         {}
func (*stubCgroup2) DecRef(context.Context)          {}
func (*stubCgroup2) Anonymous() bool                 { return true }
func (c *stubCgroup2) Watches() *vfs.Watches         { return &c.watches }
func (*stubCgroup2) CanCloneInto(context.Context, *auth.Credentials, *CgroupNamespace) error {
	return nil
}
func (*stubCgroup2) KillSeq() uint64 { return 0 }
func (c *stubCgroup2) CanEnter(context.Context, *Task) (func(), func(), error) {
	c.canEnterCalled = true
	return nil, nil, c.canEnterErr
}

func TestNewTaskKilledCallerRejected(t *testing.T) {
	errCanEnterReached := errors.New("CanEnter reached unexpectedly")

	for _, cloneIntoCgroup := range []bool{false, true} {
		name := "StandardClone"
		if cloneIntoCgroup {
			name = "CloneIntoCgroup"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("vfs.Init: %v", err)
			}
			defer vfsObj.Release(ctx)
			ts := newTaskSet(NewRootPIDNamespace(nil))
			cgFS := &stubCgroup2FS{}
			cgFS.vfsfs.Init(vfsObj, nil, cgFS)
			defer cgFS.vfsfs.DecRef(ctx)
			cg := &stubCgroup2{canEnterErr: errCanEnterReached}
			k := &Kernel{
				tasks:          ts,
				cgroupRegistry: &CgroupRegistry{v2fs: &cgFS.vfsfs},
			}
			k.MaxFDLimit.Store(16)

			creds := auth.NewRootCredentials(nil)
			srcTG := &ThreadGroup{
				threadGroupNode: threadGroupNode{pidns: ts.Root},
				signalHandlers:  &SignalHandlers{},
			}
			srcT := &Task{
				taskNode: taskNode{tg: srcTG},
				k:        k,
				cgroup2:  cg,
			}
			srcT.creds.Store(creds)
			srcT.pendingSignals.enqueue(&linux.SignalInfo{Signo: int32(linux.SIGKILL)}, nil)

			var cgroupFD uint64
			if cloneIntoCgroup {
				var d kernfs.Dentry
				d.Init(nil, cg)
				defer d.DecRef(ctx)

				vd := vfsObj.NewAnonVirtualDentry("stub-cg2")
				defer vd.DecRef(ctx)
				var tfd testFD
				if err := tfd.vfsfd.Init(&tfd, 0, creds, vd.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{}); err != nil {
					t.Fatalf("vfsfd.Init: %v", err)
				}
				defer tfd.vfsfd.DecRef(ctx)

				fdTable := k.NewFDTable()
				defer fdTable.DecRef(ctx)
				fdNum, err := fdTable.NewFD(ctx, 0, &tfd.vfsfd, FDFlags{})
				if err != nil {
					t.Fatalf("fdTable.NewFD: %v", err)
				}
				srcT.fdTable = fdTable
				cgroupFD = uint64(fdNum)
			}

			childTG := &ThreadGroup{
				threadGroupNode: threadGroupNode{pidns: ts.Root},
				signalHandlers:  &SignalHandlers{},
			}
			cfg := &TaskConfig{
				Kernel:          k,
				ThreadGroup:     childTG,
				TaskImage:       &TaskImage{},
				Credentials:     creds,
				cloneIntoCgroup: cloneIntoCgroup,
				cgroupFD:        cgroupFD,
			}

			gotTask, err := ts.newTask(srcT.AsyncContext(), cfg)
			if err != linuxerr.EINTR {
				t.Fatalf("newTask(cloneIntoCgroup=%v) = (%v, %v), want (nil, EINTR)", cloneIntoCgroup, gotTask, err)
			}
			if cg.canEnterCalled {
				t.Fatalf("CanEnter was called for a SIGKILL'd caller (cloneIntoCgroup=%v)", cloneIntoCgroup)
			}
			if cloneIntoCgroup && (cgFS.rlocks != 1 || cgFS.runlocks != 1) {
				t.Fatalf("cgroup2fs tree lock counts = (%d locks, %d unlocks), want (1, 1)", cgFS.rlocks, cgFS.runlocks)
			}
		})
	}
}
