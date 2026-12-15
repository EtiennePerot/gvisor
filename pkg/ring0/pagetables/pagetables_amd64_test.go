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

//go:build amd64
// +build amd64

package pagetables

import (
	"testing"

	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
)

var (
	lowerTopAligned uintptr = 0x00007f0000000000
	pt              *PageTables
)

// use4KPagesForTest is a no-op on amd64, which only supports 4K pages.
func use4KPagesForTest(*testing.T) {}

func getLargeAddressesEnabled() bool {
	featureSet := cpuid.HostFeatureSet()
	return featureSet.HasFeature(cpuid.X86FeatureLA57)
}

func getLowerTopAligned() uintptr {
	if getLargeAddressesEnabled() {
		return 0x00FF000000000000
	}
	return lowerTopAligned
}

func InitTest() {
	cpuid.Initialize()
	pt = New(NewRuntimeAllocator())
	pt.InitArch(NewRuntimeAllocator())
}

func TestLargeAddresses(t *testing.T) {
	InitTest()
	if !getLargeAddressesEnabled() {
		t.Skip("Large addresses are not supported on this platform")
	}
	pt.Map(hostarch.Addr(1<<50), pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)
	pt.Map(hostarch.Addr(1<<54), pmdSize, MapOpts{AccessType: hostarch.Read}, pmdSize*42)

	checkMappings(t, pt, []mapping{
		{uintptr(1 << 50), pteSize, pteSize * 42, MapOpts{AccessType: hostarch.ReadWrite}},
		{uintptr(1 << 54), pmdSize, pmdSize * 42, MapOpts{AccessType: hostarch.Read}},
	})
}

func Test2MAnd4K(t *testing.T) {
	InitTest()
	// Map a small page and a huge page.
	pt.Map(0x400000, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)
	pt.Map(hostarch.Addr(getLowerTopAligned()), pmdSize, MapOpts{AccessType: hostarch.Read}, pmdSize*47)

	checkMappings(t, pt, []mapping{
		{0x400000, pteSize, pteSize * 42, MapOpts{AccessType: hostarch.ReadWrite}},
		{getLowerTopAligned(), pmdSize, pmdSize * 47, MapOpts{AccessType: hostarch.Read}},
	})
}

func Test1GAnd4K(t *testing.T) {
	InitTest()

	// Map a small page and a super page.
	pt.Map(0x400000, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)
	pt.Map(hostarch.Addr(getLowerTopAligned()), pudSize, MapOpts{AccessType: hostarch.Read}, pudSize*47)

	checkMappings(t, pt, []mapping{
		{0x400000, pteSize, pteSize * 42, MapOpts{AccessType: hostarch.ReadWrite}},
		{getLowerTopAligned(), pudSize, pudSize * 47, MapOpts{AccessType: hostarch.Read}},
	})
}

func TestSplit1GPage(t *testing.T) {
	InitTest()

	// Map a super page and knock out the middle.
	pt.Map(hostarch.Addr(getLowerTopAligned()), pudSize, MapOpts{AccessType: hostarch.Read}, pudSize*42)
	pt.Unmap(hostarch.Addr(getLowerTopAligned()+pteSize), pudSize-(2*pteSize))

	checkMappings(t, pt, []mapping{
		{getLowerTopAligned(), pteSize, pudSize * 42, MapOpts{AccessType: hostarch.Read}},
		{getLowerTopAligned() + pudSize - pteSize, pteSize, pudSize*42 + pudSize - pteSize, MapOpts{AccessType: hostarch.Read}},
	})
}

func TestSplit2MPage(t *testing.T) {
	InitTest()

	// Map a huge page and knock out the middle.
	pt.Map(hostarch.Addr(getLowerTopAligned()), pmdSize, MapOpts{AccessType: hostarch.Read}, pmdSize*42)
	pt.Unmap(hostarch.Addr(getLowerTopAligned()+pteSize), pmdSize-(2*pteSize))

	checkMappings(t, pt, []mapping{
		{getLowerTopAligned(), pteSize, pmdSize * 42, MapOpts{AccessType: hostarch.Read}},
		{getLowerTopAligned() + pmdSize - pteSize, pteSize, pmdSize*42 + pmdSize - pteSize, MapOpts{AccessType: hostarch.Read}},
	})
}

func TestNumMemoryTypes(t *testing.T) {
	InitTest()
	// The PAT accommodates up to 8 entries. However, PTE.Set() currently
	// assumes that NumMemoryTypes <= 4, since the location of the most
	// significant bit of the PAT index in page table entries varies depending
	// on page size (and is never bit 5 == writeThroughShift + 2).
	if hostarch.NumMemoryTypes > 4 {
		t.Errorf("PTE.Set() and PTE.Opts() must be altered to handle %d MemoryTypes", hostarch.NumMemoryTypes)
	}
}

// mapChunked is like Map, but splits the range so that no single Map call
// covers a whole PUD table. Map never fills a new table directly for these
// calls.
func mapChunked(p *PageTables, addr, length uintptr, opts MapOpts, physical uintptr) bool {
	const chunk = pudSize * entriesPerPage / 2
	prev := false
	for off := uintptr(0); off < length; {
		n := addrEnd(addr+off, addr+length, chunk) - (addr + off)
		if p.Map(hostarch.Addr(addr+off), n, opts, physical+off) {
			prev = true
		}
		off += n
	}
	return prev
}

// TestMapFillNew checks that Map produces the same mappings whether or not it
// fills new PUD tables directly.
func TestMapFillNew(t *testing.T) {
	cpuid.Initialize()
	type rng struct {
		addr, length, physical uintptr
		opts                   MapOpts
	}
	const pudTable = pudSize * entriesPerPage
	rw := MapOpts{AccessType: hostarch.ReadWrite}
	ro := MapOpts{AccessType: hostarch.Read, Global: true}
	for _, tc := range []struct {
		name   string
		ranges []rng
	}{
		{
			name: "KVM physical map",
			ranges: []rng{
				{0x1000, 0x79fbf8a2b000 - 0x1000, 0x200001000, rw},
				{0x79fbf8a2d000, 0x7ffffffff000 - 0x79fbf8a2d000, 0x79fdf8a2d000, rw},
			},
		},
		{
			name:   "two whole tables",
			ranges: []rng{{pudTable, 2 * pudTable, 0x40000000, ro}},
		},
		{
			name:   "aligned, no whole table",
			ranges: []rng{{0x7f00000000, 0x200 * pudSize, 0x40000000, ro}},
		},
		{
			name:   "whole table, physical not 1GiB aligned",
			ranges: []rng{{pudTable, pudTable, 0x200000, rw}},
		},
		{
			name: "whole table over an existing table",
			ranges: []rng{
				{pudTable + pudSize, pteSize, 0x1000, rw},
				{pudTable, pudTable, 0, rw},
			},
		},
		{
			name:   "smaller than 1GiB",
			ranges: []rng{{0x400000, 0x200000, 0x1000000, rw}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := New(NewRuntimeAllocator())
			want.InitArch(NewRuntimeAllocator())
			got := New(NewRuntimeAllocator())
			got.InitArch(NewRuntimeAllocator())
			for _, r := range tc.ranges {
				wp := mapChunked(want, r.addr, r.length, r.opts, r.physical)
				gp := got.Map(hostarch.Addr(r.addr), r.length, r.opts, r.physical)
				if wp != gp {
					t.Errorf("Map(%#x, %#x) returned %v, want %v", r.addr, r.length, gp, wp)
				}
			}
			wm := allMappings(want)
			gm := allMappings(got)
			if len(gm) != len(wm) {
				t.Fatalf("got %d mappings, want %d", len(gm), len(wm))
			}
			for i := range wm {
				if gm[i] != wm[i] {
					t.Fatalf("mapping %d: got %#v, want %#v", i, gm[i], wm[i])
				}
			}
		})
	}
}

// TestMapVisitorFillNew checks when mapVisitor fills a new table.
func TestMapVisitorFillNew(t *testing.T) {
	const pudTable = pudSize * entriesPerPage
	rw := MapOpts{AccessType: hostarch.ReadWrite}
	for _, tc := range []struct {
		name       string
		v          mapVisitor
		start, end uintptr
		want       bool
	}{
		{"whole table", mapVisitor{target: pudTable, physical: pudSize, opts: rw}, pudTable, 2 * pudTable, true},
		{"offset into the range", mapVisitor{target: 0, physical: pudSize, opts: rw}, pudTable, 2 * pudTable, true},
		{"partial table", mapVisitor{target: pudTable, physical: 0, opts: rw}, pudTable, 2*pudTable - pudSize, false},
		{"unaligned physical", mapVisitor{target: pudTable, physical: pmdSize, opts: rw}, pudTable, 2 * pudTable, false},
		{"no access", mapVisitor{target: pudTable, physical: 0}, pudTable, 2 * pudTable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entries PTEs
			if got := tc.v.fillNew(tc.start, tc.end, &entries, pudSize); got != tc.want {
				t.Fatalf("fillNew = %v, want %v", got, tc.want)
			}
			for i := range entries {
				e := &entries[i]
				if !tc.want {
					if *e != 0 {
						t.Fatalf("entry %d = %#x, want 0", i, uintptr(*e))
					}
					continue
				}
				wantAddr := tc.v.physical + (tc.start - tc.v.target) + uintptr(i)*pudSize
				if !e.Valid() || !e.IsSuper() || e.Address() != wantAddr || e.Opts() != tc.v.opts {
					t.Fatalf("entry %d = (valid %v, super %v, addr %#x, %+v), want super page at %#x with %+v", i, e.Valid(), e.IsSuper(), e.Address(), e.Opts(), wantAddr, tc.v.opts)
				}
			}
		})
	}
}
