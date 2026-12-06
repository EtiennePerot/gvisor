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

package kvm

import (
	"math/rand"
	"os"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/eventfd"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/ring0"
	"gvisor.dev/gvisor/pkg/ring0/pagetables"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/kvm/testutil"
	"gvisor.dev/gvisor/pkg/sentry/platform/platformdesc"
	ktime "gvisor.dev/gvisor/pkg/sentry/time"
	"gvisor.dev/gvisor/pkg/sync"
)

// dummyFPState is initialized in TestMain.
var dummyFPState fpu.State

type testHarness interface {
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// kvmTest is kvmTestWithConfig with the default Config.
func kvmTest(t testHarness, setup func(*KVM), fn func(*vCPU) bool) {
	kvmTestWithConfig(t, Config{}, setup, fn)
}

// kvmTestWithConfig creates a KVM instance with config, calls setup on it if
// non-nil, and then calls fn with a vCPU until fn returns false.
func kvmTestWithConfig(t testHarness, config Config, setup func(*KVM), fn func(*vCPU) bool) {
	// Create the machine.
	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("error opening device file: %v", err)
	}
	k, err := New(deviceFile, config)
	if err != nil {
		t.Fatalf("error creating KVM instance: %v", err)
	}
	defer k.machine.Destroy()

	// Call additional setup.
	if setup != nil {
		setup(k)
	}

	var c *vCPU // For recovery.
	defer func() {
		redpill()
		if c != nil {
			k.machine.Put(c)
		}
	}()
	for {
		c = k.machine.Get()
		if !fn(c) {
			break
		}

		// We put the vCPU here and clear the value so that the
		// deferred recovery will not re-put it above.
		k.machine.Put(c)
		c = nil
	}
}

func bluepillTest(t testHarness, fn func(*vCPU)) {
	kvmTest(t, nil, func(c *vCPU) bool {
		bluepill(c)
		fn(c)
		return false
	})
}

func TestKernelSyscall(t *testing.T) {
	bluepillTest(t, func(c *vCPU) {
		redpill() // Leave guest mode.
		if got := c.state.Load(); got != vCPUUser {
			t.Errorf("vCPU not in ready state: got %v", got)
		}
	})
}

func hostFault() {
	defer func() {
		recover()
	}()
	var foo *int
	*foo = 0
}

func TestKernelFault(t *testing.T) {
	hostFault() // Ensure recovery works.
	bluepillTest(t, func(c *vCPU) {
		hostFault()
		if got := c.state.Load(); got != vCPUUser {
			t.Errorf("vCPU not in ready state: got %v", got)
		}
	})
}

func TestKernelFloatingPoint(t *testing.T) {
	bluepillTest(t, func(c *vCPU) {
		if !testutil.FloatingPointWorks() {
			t.Errorf("floating point does not work, and it should!")
		}
	})
}

func applicationTest(t testHarness, useHostMappings bool, targetFn uintptr, fn func(*vCPU, *arch.Registers, *pagetables.PageTables) bool) {
	// Initialize registers & page tables.
	var (
		regs arch.Registers
		pt   *pagetables.PageTables
	)
	testutil.SetTestTarget(&regs, targetFn)

	kvmTest(t, func(k *KVM) {
		// Create new page tables.
		as, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("can't create new address space: %v", err)
		}
		pt = as.(*addressSpace).pageTables

		if useHostMappings {
			// Apply the physical mappings to these page tables.
			// (This is normally dangerous, since they point to
			// physical pages that may not exist. This shouldn't be
			// done for regular user code, but is fine for test
			// purposes.)
			applyPhysicalRegions(func(pr physicalRegion) bool {
				pt.Map(hostarch.Addr(pr.virtual), pr.length, pagetables.MapOpts{
					AccessType: hostarch.AnyAccess,
					User:       true,
				}, pr.physical)
				return true // Keep iterating.
			})
		}
	}, func(c *vCPU) bool {
		// Invoke the function with the extra data.
		return fn(c, &regs, pt)
	})
}

func TestApplicationSyscall(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != nil {
			t.Errorf("application syscall with full restore failed: %v", err)
		}
		return false
	})
	applicationTest(t, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != nil {
			t.Errorf("application syscall with partial restore failed: %v", err)
		}
		return false
	})
}

func TestApplicationFault(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfTouch(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTouchTarget(regs, nil) // Cause fault.
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGSEGV) {
			t.Errorf("application fault with full restore got (%v, %v), expected (%v, SIGSEGV)", err, si, platform.ErrContextSignal)
		}
		return false
	})
	applicationTest(t, true, testutil.AddrOfTouch(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTouchTarget(regs, nil) // Cause fault.
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGSEGV) {
			t.Errorf("application fault with partial restore got (%v, %v), expected (%v, SIGSEGV)", err, si, platform.ErrContextSignal)
		}
		return false
	})
}

func TestRegistersSyscall(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfTwiddleRegsSyscall(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTestRegs(regs) // Fill values for all registers.
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != nil {
				t.Errorf("application register check with partial restore got unexpected error: %v", err)
			}
			if err := testutil.CheckTestRegs(regs, false); err != nil {
				t.Errorf("application register check with partial restore failed: %v", err)
			}
			break // Done.
		}
		return false
	})
}

func TestRegistersFault(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfTwiddleRegsFault(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTestRegs(regs) // Fill values for all registers.
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
				FullRestore:        true,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGSEGV) {
				t.Errorf("application register check with full restore got unexpected error: %v", err)
			}
			if err := testutil.CheckTestRegs(regs, true); err != nil {
				t.Errorf("application register check with full restore failed: %v", err)
			}
			break // Done.
		}
		return false
	})
}

func TestBounce(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfSpinLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		go func() {
			time.Sleep(time.Millisecond)
			c.BounceToKernel()
		}()
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err != platform.ErrContextInterrupt {
			t.Errorf("application partial restore: got %v, wanted %v", err, platform.ErrContextInterrupt)
		}
		return false
	})
	applicationTest(t, true, testutil.AddrOfSpinLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		go func() {
			time.Sleep(time.Millisecond)
			c.BounceToKernel()
		}()
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err != platform.ErrContextInterrupt {
			t.Errorf("application full restore: got %v, wanted %v", err, platform.ErrContextInterrupt)
		}
		return false
	})
}

func TestBounceStress(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfSpinLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		randomSleep := func() {
			// O(hundreds of microseconds) is appropriate to ensure
			// different overlaps and different schedules.
			if n := rand.Intn(1000); n > 100 {
				time.Sleep(time.Duration(n) * time.Microsecond)
			}
		}
		for i := 0; i < 1000; i++ {
			// Start an asynchronously executing goroutine that
			// calls Bounce at pseudo-random point in time.
			// This should wind up calling Bounce when the
			// kernel is in various stages of the switch.
			go func() {
				randomSleep()
				c.BounceToKernel()
			}()
			randomSleep()
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
			}, &si); err != platform.ErrContextInterrupt {
				t.Errorf("application partial restore: got %v, wanted %v", err, platform.ErrContextInterrupt)
			}
			c.unlock()
			randomSleep()
			c.lock()
		}
		return false
	})
}

func TestInvalidate(t *testing.T) {
	var data uintptr // Used below.
	applicationTest(t, true, testutil.AddrOfTouch(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTouchTarget(regs, &data) // Read legitimate value.
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != nil {
				t.Errorf("application partial restore: got %v, wanted nil", err)
			}
			break // Done.
		}
		// Unmap the page containing data & invalidate.
		pt.Unmap(hostarch.Addr(reflect.ValueOf(&data).Pointer() & ^uintptr(hostarch.PageSize-1)), hostarch.PageSize)
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
				Flush:              true,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != platform.ErrContextSignal {
				t.Errorf("application partial restore: got %v, wanted %v", err, platform.ErrContextSignal)
			}
			break // Success.
		}
		return false
	})
}

// IsFault returns true iff the given signal represents a fault.
func IsFault(err error, si *linux.SignalInfo) bool {
	return err == platform.ErrContextSignal && si.Signo == int32(unix.SIGSEGV)
}

func TestEmptyAddressSpace(t *testing.T) {
	applicationTest(t, false, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if !IsFault(err, &si) {
			t.Errorf("first fault with partial restore failed got %v", err)
			t.Logf("registers: %#v", &regs)
		}
		return false
	})
	applicationTest(t, false, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if !IsFault(err, &si) {
			t.Errorf("first fault with full restore failed got %v", err)
			t.Logf("registers: %#v", &regs)
		}
		return false
	})
}

func TestWrongVCPU(t *testing.T) {
	kvmTest(t, nil, func(c1 *vCPU) bool {
		kvmTest(t, nil, func(c2 *vCPU) bool {
			// Basic test, one then the other.
			bluepill(c1)
			bluepill(c2)
			if c1.guestExits.Load() == 0 {
				// Check: vCPU1 will exit due to redpill() in bluepill(c2).
				// Don't allow the test to proceed if this fails.
				t.Fatalf("wrong vCPU#1 exits: vCPU1=%+v,vCPU2=%+v", c1, c2)
			}

			// Alternate vCPUs; we expect to need to trigger the
			// wrong vCPU path on each switch.
			for i := 0; i < 100; i++ {
				bluepill(c1)
				bluepill(c2)
			}
			if count := c1.guestExits.Load(); count < 90 {
				t.Errorf("wrong vCPU#1 exits: vCPU1=%+v,vCPU2=%+v", c1, c2)
			}
			if count := c2.guestExits.Load(); count < 90 {
				t.Errorf("wrong vCPU#2 exits: vCPU1=%+v,vCPU2=%+v", c1, c2)
			}
			return false
		})
		return false
	})
	kvmTest(t, nil, func(c1 *vCPU) bool {
		kvmTest(t, nil, func(c2 *vCPU) bool {
			bluepill(c1)
			bluepill(c2)
			return false
		})
		return false
	})
}

func TestRdtsc(t *testing.T) {
	var i int // Iteration count.
	kvmTest(t, nil, func(c *vCPU) bool {
		start := ktime.Rdtsc()
		bluepill(c)
		guest := ktime.Rdtsc()
		redpill()
		end := ktime.Rdtsc()
		if start > guest || guest > end {
			t.Errorf("inconsistent time: start=%d, guest=%d, end=%d", start, guest, end)
		}
		i++
		return i < 100
	})
}

func TestRdtscWithOffset(t *testing.T) {
	const offset = uint64(10_000_000_000)
	i := 0
	kvmTestWithConfig(t, Config{TSCOffset: offset}, nil, func(c *vCPU) bool {
		start := uint64(ktime.Rdtsc())
		bluepill(c)
		guest := uint64(ktime.Rdtsc())
		redpill()
		end := uint64(ktime.Rdtsc())
		if start+offset > guest || guest > end+offset {
			t.Errorf("inconsistent time with offset: start+offset=%d, guest=%d, end+offset=%d", start+offset, guest, end+offset)
		}
		i++
		return i < 100
	})
}

func TestTSCDomainWithOffset(t *testing.T) {
	kvmTestWithConfig(t, Config{}, func(k *KVM) {
		if k.machine.tscOffsetHostVA != 0 {
			t.Errorf("machine without a TSC offset got tscOffsetHostVA %#x, want 0", k.machine.tscOffsetHostVA)
		}
	}, func(*vCPU) bool {
		return false
	})

	const offset = uint64(1_000_000_000_000)
	defer ktime.SetTSCOffset(0)
	i := 0
	kvmTestWithConfig(t, Config{TSCOffset: offset}, func(*KVM) {
		if err := ktime.SetTSCOffset(int64(offset)); err != nil {
			t.Fatalf("SetTSCOffset(%d) failed: %v", offset, err)
		}
	}, func(c *vCPU) bool {
		start := ktime.TSC()
		bluepill(c)
		exitsBefore := c.guestExits.Load()
		guest := ktime.TSC()
		exitsAfter := c.guestExits.Load()
		redpill()
		end := ktime.TSC()

		if exitsAfter != exitsBefore {
			t.Fatalf("iter %d: TSC() in guest mode triggered a VM exit (exitsBefore=%d, exitsAfter=%d)", i, exitsBefore, exitsAfter)
		}
		if start > guest || guest > end {
			t.Fatalf("iter %d: inconsistent TSC domains: start=%d, guest=%d, end=%d", i, start, guest, end)
		}
		i++
		return i < 100
	})
}

func TestKernelVDSO(t *testing.T) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(t, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		const n = 100
		for i := 0; i < n; i++ {
			bluepill(c)
			time.Now()
		}
		if c.guestExits.Load() >= n {
			t.Errorf("vdso calls trigger vmexit")
		}
		return false
	})
}

func TestKernelVDSOWithTSCOffset(t *testing.T) {
	offsets := []struct {
		name   string
		offset uint64
	}{
		{"PositiveOffset", 1_000_000_000_000},
		{"NegativeOffset", ^uint64(1_000_000_000_000) + 1},
	}
	for _, tc := range offsets {
		t.Run(tc.name, func(t *testing.T) {
			const n = 50
			i, exited := 0, 0
			kvmTestWithConfig(t, Config{TSCOffset: tc.offset}, nil, func(c *vCPU) bool {
				tBefore := time.Now()
				bluepill(c)
				exitsBefore := c.guestExits.Load()
				tGuest := time.Now()
				exitsAfter := c.guestExits.Load()
				// Classify the exit while the vCPU state still
				// describes it.
				var exitDesc string
				var disallowed bool
				if exitsAfter != exitsBefore {
					exitDesc, disallowed = disallowedVDSOExit(c)
				}
				redpill()
				tAfter := time.Now()

				// time.Now must not fault or fall back to a time
				// system call in guest mode. Other exits are
				// tolerated: the Go scheduler may preempt the
				// goroutine at a function prologue inside time.Now,
				// and then makes system calls such as futex.
				if exitsAfter != exitsBefore {
					if disallowed {
						t.Fatalf("iter %d: time.Now() in GR0 triggered VM-exit: %s", i, exitDesc)
					}
					t.Logf("iter %d: tolerated VM-exit during time.Now() in GR0: %s", i, exitDesc)
					exited++
				}
				if tGuest.Before(tBefore) || tAfter.Before(tGuest) {
					t.Fatalf("iter %d: GR0 time not monotonic with HR3: tBefore=%v, tGuest=%v, tAfter=%v", i, tBefore, tGuest, tAfter)
				}
				// Verify wall-clock time is also uncorrupted by the ~333s TSC offset.
				wallDiff := tGuest.Round(0).Sub(tBefore.Round(0))
				if wallDiff < 0 || wallDiff > time.Second {
					t.Fatalf("iter %d: GR0 wall-clock time diverged from HR3: diff=%v (tBefore=%v, tGuest=%v)", i, wallDiff, tBefore, tGuest)
				}
				i++
				return i < n
			})
			// A fault or fallback on every call is not tolerated,
			// including ones that disallowedVDSOExit cannot identify.
			if exited == n {
				t.Errorf("time.Now() in GR0 triggered a VM-exit in all %d iterations", n)
			}
		})
	}
}

func TestIoeventfd(t *testing.T) {
	efd, err := eventfd.Create()
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer efd.Close()
	want := uint64(0)
	kvmTest(t, nil, func(c *vCPU) bool {
		if err := c.machine.ioeventfdEnable(&efd); err != nil {
			t.Errorf("failed to enable ioeventfd: %v", err)
			return false
		}
		defer c.machine.ioeventfdDisable(&efd)
		var firstErr, lastErr error
		const n = 100
		for i := 0; i < n; i++ {
			bluepill(c)
			err := efd.MMIOWrite(1)
			if err == nil {
				want++
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			lastErr = err
		}
		if want == 0 {
			t.Errorf("ioeventfd failed to perform MMIO write %d times; first error: %v; last error: %v", n, firstErr, lastErr)
		}
		return false
	})
	if want != 0 {
		if got, err := efd.Read(); err != nil || got != want {
			t.Errorf("Eventfd.Read: got (%d, %v), want (%d, nil)", got, err, want)
		}
	}
}

func BenchmarkApplicationSyscall(b *testing.B) {
	var (
		i int // Iteration includes machine.Get() / machine.Put().
		a int // Count for ErrContextInterrupt.
	)
	applicationTest(b, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			a++
			return true // Ignore.
		} else if err != nil {
			b.Fatalf("benchmark failed: %v", err)
		}
		i++
		return i < b.N
	})
	if a != 0 {
		b.Logf("ErrContextInterrupt occurred %d times (in %d iterations).", a, a+i)
	}
}

func BenchmarkKernelSyscall(b *testing.B) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(b, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			bluepill(c)
			testutil.Getpid()
		}
		return false
	})
}

func BenchmarkSentrySyscall(b *testing.B) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(b, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			testutil.Getpid()
		}
		return false
	})
}

func BenchmarkHostMMap(b *testing.B) {
	kvmTest(b, nil, func(c *vCPU) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			addr, _, errno := unix.Syscall6(unix.SYS_MMAP, 0, hostarch.PageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE, 0, 0)
			if errno != 0 {
				b.Fatalf("mmap failed: %s", errno)
			}
			_, _, errno = unix.Syscall(unix.SYS_MUNMAP, addr, hostarch.PageSize, 0)
			if errno != 0 {
				b.Fatalf("munmap failed: %s", errno)
			}
		}
		return false
	})
}

func BenchmarkKernelVDSO(b *testing.B) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(b, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			bluepill(c)
			time.Now()
		}
		return false
	})
}

func BenchmarkWorldSwitchToUserRoundtrip(b *testing.B) {
	// see BenchmarkApplicationSyscall.
	var (
		i int
		a int
	)
	applicationTest(b, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			a++
			return true // Ignore.
		} else if err != nil {
			b.Fatalf("benchmark failed: %v", err)
		}
		// This will intentionally cause the world switch. By executing
		// a host syscall here, we force the transition between guest
		// and host mode.
		testutil.Getpid()
		i++
		return i < b.N
	})
	if a != 0 {
		b.Logf("ErrContextInterrupt occurred %d times (in %d iterations).", a, a+i)
	}
}

// testFile is a memmap.File backed by host memory. addressSpace.MapFile calls
// only MapInternal and MemoryType.
type testFile struct {
	memmap.File
	mem []byte
}

// MapInternal implements memmap.File.MapInternal.
func (f *testFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.mem[fr.Start:fr.End])), nil
}

// MemoryType implements memmap.File.MemoryType.
func (*testFile) MemoryType() hostarch.MemoryType {
	return hostarch.MemoryTypeWriteBack
}

// spinningVCPUs is the number of vCPUs that run application code in
// holdAllUserVCPUs. It is small, so that the vCPU threads do not use more CPUs
// than the host has.
const spinningVCPUs = 4

// holdAllUserVCPUs holds all vCPUs that can run application code, each on its
// own OS thread. Up to spinningVCPUs threads run testutil.AddrOfSpinLoop in a
// new address space that maps all host memory, in a loop like the one in
// platformContext.Switch. The other threads hold their vCPUs in host mode.
// holdAllUserVCPUs returns when all of these vCPUs are in use and the spinning
// vCPUs are in guest mode. The caller must call release to release the vCPUs,
// and then call as.Release when no page table update uses as.
func holdAllUserVCPUs(t *testing.T, k *KVM) (as *addressSpace, release func()) {
	m := k.machine
	pas, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("can't create new address space: %v", err)
	}
	as = pas.(*addressSpace)
	// See applicationTest.
	applyPhysicalRegions(func(pr physicalRegion) bool {
		as.pageTables.Map(hostarch.Addr(pr.virtual), pr.length, pagetables.MapOpts{
			AccessType: hostarch.AnyAccess,
			User:       true,
		}, pr.physical)
		return true // Keep iterating.
	})
	var regs arch.Registers
	testutil.SetTestTarget(&regs, testutil.AddrOfSpinLoop())

	stop := make(chan struct{})
	spinning := min(spinningVCPUs, m.userVCPUs)
	var (
		mu      sync.Mutex
		current = make([]*vCPU, spinning) // Protected by mu.
		exited  = make([]bool, spinning)  // Protected by mu.
	)
	var held, done sync.WaitGroup
	held.Add(m.userVCPUs)
	done.Add(m.userVCPUs)
	for i := 0; i < m.userVCPUs; i++ {
		if i >= spinning {
			go func() {
				defer done.Done()
				c := m.Get()
				held.Done()
				<-stop
				m.Put(c)
			}()
			continue
		}
		go func() {
			defer done.Done()
			defer func() {
				mu.Lock()
				exited[i] = true
				mu.Unlock()
			}()
			regs := regs
			fpState := fpu.NewState()
			for first := true; ; first = false {
				c := m.Get()
				mu.Lock()
				current[i] = c
				mu.Unlock()
				if first {
					held.Done()
				}
				c.active.set(as)
				var si linux.SignalInfo
				_, err := c.SwitchToUser(ring0.SwitchOpts{
					Registers:          &regs,
					FloatingPointState: &fpState,
					PageTables:         as.pageTables,
					Flush:              as.Touch(c),
				}, &si)
				c.active.set(nil)
				c.userExits.Add(1)
				m.Put(c)
				if err != platform.ErrContextInterrupt {
					t.Errorf("spin loop: got %v, want %v", err, platform.ErrContextInterrupt)
					return
				}
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	held.Wait()
	release = func() {
		close(stop)
		for i := 0; i < spinning; i++ {
			for {
				mu.Lock()
				c, e := current[i], exited[i]
				mu.Unlock()
				if e {
					break
				}
				c.BounceToKernel()
				time.Sleep(time.Millisecond)
			}
		}
		done.Wait()
	}

	deadline := time.Now().Add(30 * time.Second)
	for i := 0; i < spinning; i++ {
		mu.Lock()
		c := current[i]
		mu.Unlock()
		for c.state.Load() != vCPUUser|vCPUGuest {
			if time.Now().After(deadline) {
				release()
				as.Release()
				t.Fatalf("vCPU %d did not enter guest mode: state %d", c.id, c.state.Load())
			}
			time.Sleep(time.Millisecond)
		}
	}
	return as, release
}

// waitOrFail fails t if ch is not closed within timeout.
func waitOrFail(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) bool {
	select {
	case <-ch:
		return true
	case <-time.After(timeout):
		t.Errorf("%s did not complete while all vCPUs that can run application code were in use", what)
		return false
	}
}

// TestPageTablesWithAllUserVCPUsInUse checks that page table updates do not
// wait for vCPUs that run application code.
func TestPageTablesWithAllUserVCPUsInUse(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		if m.userVCPUs == m.maxVCPUs {
			t.Skipf("no vCPU is reserved: userVCPUs=%d maxVCPUs=%d", m.userVCPUs, m.maxVCPUs)
		}
		as, stop := holdAllUserVCPUs(t, k)

		// Get does not return a reserved vCPU. The goroutine releases the
		// vCPU before it sends the ID, so that the check below sees a free
		// vCPU that can run application code.
		gotID := make(chan int, 1)
		go func() {
			c := m.Get()
			m.Put(c)
			gotID <- c.id
		}()
		select {
		case id := <-gotID:
			t.Errorf("Get returned vCPU %d while all vCPUs that can run application code were in use", id)
		case <-time.After(100 * time.Millisecond):
		}

		f := &testFile{mem: make([]byte, 2*hostarch.PageSize)}
		start := (reflect.ValueOf(&f.mem[0]).Pointer() + hostarch.PageSize - 1) &^ (hostarch.PageSize - 1)
		off := uint64(start - reflect.ValueOf(&f.mem[0]).Pointer())
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			c := m.getForPageTables()
			if c.id < m.userVCPUs {
				t.Errorf("got vCPU %d, want a reserved vCPU (ID >= %d)", c.id, m.userVCPUs)
			}
			bluepill(c)
			m.putForPageTables(c)
			if got := c.state.Load(); got != vCPUReady {
				t.Errorf("reserved vCPU state after putForPageTables: got %d, want %d", got, vCPUReady)
			}
			// The range is already mapped (to the same memory), so
			// MapFile replaces the mapping, and MapFile and Unmap both
			// bounce the vCPUs that spin in as (see
			// addressSpace.invalidate).
			addr := hostarch.Addr(start)
			fr := memmap.FileRange{Start: off, End: off + uint64(hostarch.PageSize)}
			if err := as.MapFile(addr, f, fr, hostarch.ReadWrite, true /* precommit */); err != nil {
				t.Errorf("MapFile failed: %v", err)
			}
			as.Unmap(addr, uint64(hostarch.PageSize))
		}()
		waitOrFail(t, finished, 60*time.Second, "page table update")

		m.mu.RLock()
		for tid, c := range m.vCPUsByTID {
			if c.id >= m.userVCPUs {
				t.Errorf("reserved vCPU %d is in vCPUsByTID for TID %d", c.id, tid)
			}
		}
		m.mu.RUnlock()

		// Release the vCPUs first: a page table update that timed out then
		// completes, and only then is as released.
		stop()
		<-finished
		as.Release()
		select {
		case id := <-gotID:
			if id >= m.userVCPUs {
				t.Errorf("Get returned reserved vCPU %d", id)
			}
		case <-time.After(30 * time.Second):
			t.Errorf("Get did not return after vCPUs were released")
		}

		// With vCPUs that can run application code available, the
		// reserved vCPUs are not used.
		go func() {
			c := m.getForPageTables()
			m.putForPageTables(c)
			gotID <- c.id
		}()
		if id := <-gotID; id >= m.userVCPUs {
			t.Errorf("got reserved vCPU %d while vCPUs that can run application code were available", id)
		}
	}, func(*vCPU) bool {
		return false
	})
}

// TestReservedVCPUContention checks that page table updates wait for and
// share reserved vCPUs correctly.
func TestReservedVCPUContention(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		reserved := m.maxVCPUs - m.userVCPUs
		if reserved == 0 {
			t.Skipf("no vCPU is reserved: userVCPUs=%d maxVCPUs=%d", m.userVCPUs, m.maxVCPUs)
		}
		holderAS, stop := holdAllUserVCPUs(t, k)

		users := make([]atomicbitops.Int32, m.maxVCPUs)
		workers := 4*reserved + 1
		const iterations = 200
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func() {
				defer wg.Done()
				as, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
				if err != nil {
					t.Errorf("can't create new address space: %v", err)
					return
				}
				defer as.Release()
				for j := 0; j < iterations; j++ {
					c := m.getForPageTables()
					if c.id < m.userVCPUs {
						t.Errorf("got vCPU %d, want a reserved vCPU (ID >= %d)", c.id, m.userVCPUs)
					}
					if n := users[c.id].Add(1); n != 1 {
						t.Errorf("reserved vCPU %d has %d users", c.id, n)
					}
					bluepill(c)
					users[c.id].Add(-1)
					m.putForPageTables(c)
					as.(*addressSpace).Unmap(hostarch.Addr(hostarch.PageSize), uint64(hostarch.PageSize))
				}
			}()
		}
		finished := make(chan struct{})
		go func() {
			wg.Wait()
			close(finished)
		}()
		ok := waitOrFail(t, finished, 60*time.Second, "concurrent page table updates")
		stop()
		<-finished
		holderAS.Release()
		if !ok {
			return
		}
		for _, c := range m.vCPUsByID[m.userVCPUs:] {
			if got := c.state.Load(); got != vCPUReady {
				t.Errorf("reserved vCPU %d state: got %d, want %d", c.id, got, vCPUReady)
			}
		}
	}, func(*vCPU) bool {
		return false
	})
}

func TestMain(m *testing.M) {
	cpuid.Initialize()
	dummyFPState = fpu.NewState()
	os.Exit(m.Run())
}
