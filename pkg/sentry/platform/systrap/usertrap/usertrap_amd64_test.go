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

//go:build amd64
// +build amd64

package usertrap

import (
	"math"
	"testing"
)

// TestAllocTrapIndexLocked verifies that allocTrapIndexLocked returns each
// trap of the table that is on one page, in order, and no other.
func TestAllocTrapIndexLocked(t *testing.T) {
	// The table header is the first entry in the table.
	s := &State{tableAddr: trapTableAddrRange.Start, nextTrap: 1}
	s.mu.Lock()
	defer s.mu.Unlock()
	for want := uint32(1); want < trapNR; want++ {
		if addr := s.trapAddr(want); addr.RoundDown() != (addr + trapSize - 1).RoundDown() {
			continue
		}
		if got, ok := s.allocTrapIndexLocked(); !ok || got != want {
			t.Fatalf("allocTrapIndexLocked() = (%d, %t), want (%d, true)", got, ok, want)
		}
	}
	// The last trap ends at the end of the table, so it is on one page.
	if s.nextTrap != trapNR {
		t.Errorf("nextTrap = %d after the last allocation, want %d", s.nextTrap, trapNR)
	}
	// The counter in the table header can be at or past the end of the table.
	for _, next := range []uint32{trapNR, trapNR + 1, math.MaxUint32} {
		s.nextTrap = next
		if got, ok := s.allocTrapIndexLocked(); ok || s.nextTrap != next {
			t.Errorf("allocTrapIndexLocked() with nextTrap %d = (%d, %t), nextTrap = %d, want (_, false), nextTrap unchanged", next, got, ok, s.nextTrap)
		}
	}
}
