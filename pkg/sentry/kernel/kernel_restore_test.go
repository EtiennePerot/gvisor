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
	"bytes"
	"errors"
	"io"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
)

func TestAsyncMFLoaderStartupError(t *testing.T) {
	// The bubble detects a missing mainMFStartWg completion as a deadlock,
	// without a timeout. This test does not depend on virtual time.
	synctest.Test(t, func(t *testing.T) {
		// A sub-page read limit fails before metadata or mainMF is loaded.
		pages := stateio.NewIOReader(bytes.NewReader(nil), 1, 1, 1)
		metadata := io.NopCloser(bytes.NewReader(nil))
		loader := NewAsyncMFLoader(metadata, pages, nil, nil, pgalloc.AsyncPagesFileLoadOpts{Throttled: true})
		defer loader.Unthrottle()

		startErr := loader.WaitMainMFStart()
		if startErr == nil {
			t.Fatal("WaitMainMFStart() succeeded with a sub-page read limit")
		}
		if err := loader.WaitMetadata(); err != startErr {
			t.Errorf("WaitMetadata() = %v, want %v", err, startErr)
		}
		if err := loader.Wait(); err != startErr {
			t.Errorf("Wait() = %v, want %v", err, startErr)
		}
	})
}

func TestCheckpointRegistrationDuringNotification(t *testing.T) {
	var k Kernel
	w := &k.CheckpointWait
	w.k = &k
	gen := CheckpointGeneration{Count: 1}
	wantErr := errors.New("checkpoint failed")
	type result struct {
		gen CheckpointGeneration
		err error
	}
	results := make(chan result, 2)
	registered := make(chan any, 1)
	notified := make(chan struct{})

	// Hold the generation lock as a checkpoint producer does. Registration
	// must not hold the waiters lock while waiting to read this generation.
	k.checkpointMu.Lock()
	k.checkpointGen = gen
	go func() {
		registered <- w.Register(func(gen CheckpointGeneration, err error) {
			results <- result{gen, err}
		}, gen.Count)
	}()
	go func() {
		for {
			w.mu.Lock()
			pending := len(w.waiters) != 0
			w.mu.Unlock()
			if pending {
				break
			}
			runtime.Gosched()
		}
		w.signal(gen, wantErr)
		close(notified)
	}()

	// Mutex contention is not durably blocking in synctest, so its clock
	// cannot advance a watchdog when the original lock inversion occurs.
	// Use a real-time deadline to release both goroutines on that failure.
	var blocked bool
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		blocked = true
	}
	// Release the generation lock even on failure, so the original lock
	// inversion cannot strand either goroutine during test cleanup.
	k.checkpointMu.Unlock()
	key := <-registered
	<-notified
	w.Unregister(key)
	if blocked {
		t.Fatal("checkpoint notification blocked on registration")
	}
	if len(results) != 1 {
		t.Fatalf("got %d callbacks, want 1", len(results))
	}
	if got := <-results; got.gen != gen || got.err != wantErr {
		t.Fatalf("callback = (%+v, %v), want (%+v, %v)", got.gen, got.err, gen, wantErr)
	}
}

// WaitForCheckpoint is a next-generation API, not a completion query for a
// checkpoint that the caller may have already triggered.
func TestWaitForNextCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var k Kernel
		k.CheckpointWait.k = &k
		k.OnCheckpointAttempt(nil)

		result := make(chan error, 1)
		go func() {
			result <- k.WaitForCheckpoint()
		}()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("WaitForCheckpoint returned for an earlier generation: %v", err)
		default:
		}

		wantErr := errors.New("next checkpoint failed")
		k.OnCheckpointAttempt(wantErr)
		if got, want := <-result, wantErr; got != want {
			t.Errorf("WaitForCheckpoint() = %v, want %v", got, want)
		}
	})
}

type countingInvalidateMappable struct {
	*mm.SpecialMappable
	calls int
	err   error
}

func (m *countingInvalidateMappable) InvalidateUnsavable(ctx context.Context) error {
	m.calls++
	return m.err
}

func TestInvalidateUnsavableMappingsDeduplicates(t *testing.T) {
	ctx := contexttest.Context(t)
	p := platform.FromContext(ctx)
	mf := pgalloc.MemoryFileFromContext(ctx)
	lim := limits.FromContext(ctx)
	pageSize := uint64(hostarch.PageSize)

	newMM := func() *mm.MemoryManager {
		t.Helper()
		m, err := mm.NewMemoryManager(p, mf)
		if err != nil {
			t.Fatalf("NewMemoryManager: %v", err)
		}
		if _, err := m.SetMmapLayout(&arch.Context64{}, lim); err != nil {
			m.DecUsers(ctx)
			t.Fatalf("SetMmapLayout: %v", err)
		}
		return m
	}
	newMappable := func(name string) *countingInvalidateMappable {
		t.Helper()
		fr, err := mf.Allocate(pageSize, pgalloc.AllocOpts{})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		return &countingInvalidateMappable{
			SpecialMappable: mm.NewSpecialMappable(name, mf, fr),
		}
	}
	mapPage := func(memMgr *mm.MemoryManager, m *countingInvalidateMappable, perms hostarch.AccessType) {
		t.Helper()
		opts := memmap.MMapOpts{
			Length:   pageSize,
			Private:  true,
			Perms:    perms,
			MaxPerms: hostarch.AnyAccess,
		}
		if m != nil {
			opts.MappingIdentity = m
			opts.Mappable = m
		}
		if _, err := memMgr.MMap(ctx, opts); err != nil {
			t.Fatalf("MMap: %v", err)
		}
	}

	mShared := newMappable("shared")
	defer mShared.DecRef(ctx)
	mOnly1 := newMappable("only1")
	defer mOnly1.DecRef(ctx)
	mOnly2 := newMappable("only2")
	defer mOnly2.DecRef(ctx)
	mOnlyExec := newMappable("only_exec")
	defer mOnlyExec.DecRef(ctx)

	mm1 := newMM()
	defer mm1.DecUsers(ctx)
	// Exercise consecutive duplicates (m == prev), an interleaved anonymous
	// VMA (m == nil), and non-adjacent duplicates separated by mOnly1
	// (invalidated map lookup).
	mapPage(mm1, mShared, hostarch.Read)
	mapPage(mm1, mShared, hostarch.ReadWrite)
	mapPage(mm1, nil, hostarch.ReadWrite)
	mapPage(mm1, mShared, hostarch.Read)
	mapPage(mm1, mOnly1, hostarch.Read)
	mapPage(mm1, mShared, hostarch.ReadWrite)

	mm2 := newMM()
	defer mm2.DecUsers(ctx)
	mapPage(mm2, mShared, hostarch.Read)
	mapPage(mm2, mShared, hostarch.ReadWrite)
	mapPage(mm2, mOnly2, hostarch.Read)

	mmExec := newMM()
	defer mmExec.DecUsers(ctx)
	mapPage(mmExec, mShared, hostarch.Read)
	mapPage(mmExec, mOnlyExec, hostarch.Read)

	t1 := &Task{image: TaskImage{MemoryManager: mm1}}
	t1Sibling := &Task{image: TaskImage{MemoryManager: mm1}}
	t2 := &Task{
		image:    TaskImage{MemoryManager: mm2},
		runState: &runExecveAfterSiblingExitStop{image: &TaskImage{MemoryManager: mmExec}},
	}
	tZombie := &Task{}

	k := &Kernel{
		tasks: &TaskSet{
			Root: &PIDNamespace{
				tids: map[*Task]ThreadID{
					t1:        1,
					t1Sibling: 2,
					t2:        3,
					tZombie:   4,
				},
			},
		},
	}

	if err := k.invalidateUnsavableMappings(ctx); err != nil {
		t.Fatalf("invalidateUnsavableMappings got err %v want nil", err)
	}
	if mShared.calls != 1 || mOnly1.calls != 1 || mOnly2.calls != 1 || mOnlyExec.calls != 1 {
		t.Fatalf("calls = (shared=%d, only1=%d, only2=%d, exec=%d), want (1, 1, 1, 1)",
			mShared.calls, mOnly1.calls, mOnly2.calls, mOnlyExec.calls)
	}

	wantErr := errors.New("invalidate failed")
	mOnlyExec.err = wantErr
	if err := k.invalidateUnsavableMappings(ctx); err != wantErr {
		t.Fatalf("invalidateUnsavableMappings with failing mappable got err %v want %v", err, wantErr)
	}

	emptyKernel := &Kernel{tasks: &TaskSet{}}
	if err := emptyKernel.invalidateUnsavableMappings(ctx); err != nil {
		t.Fatalf("invalidateUnsavableMappings with nil Root got err %v want nil", err)
	}
}
