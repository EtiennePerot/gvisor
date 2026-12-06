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

package kvm

import (
	"testing"
)

func TestSetVCPUCounts(t *testing.T) {
	for _, tc := range []struct {
		userVCPUs, limit  int
		wantUser, wantMax int
	}{
		{userVCPUs: 48, limit: 1024, wantUser: 48, wantMax: 51},
		{userVCPUs: 8, limit: 1024, wantUser: 8, wantMax: 9},
		{userVCPUs: 528, limit: 1024, wantUser: 528, wantMax: 532},
		{userVCPUs: 48, limit: 48, wantUser: 46, wantMax: 48},
		{userVCPUs: 16, limit: 17, wantUser: 16, wantMax: 17},
		{userVCPUs: 17, limit: 17, wantUser: 16, wantMax: 17},
		{userVCPUs: 32, limit: 33, wantUser: 31, wantMax: 32},
		{userVCPUs: 17, limit: 18, wantUser: 17, wantMax: 18},
		{userVCPUs: 18, limit: 18, wantUser: 17, wantMax: 18},
		{userVCPUs: 255, limit: 255, wantUser: 251, wantMax: 255},
		{userVCPUs: 4, limit: 4, wantUser: 3, wantMax: 4},
		{userVCPUs: 1, limit: 2, wantUser: 1, wantMax: 2},
		{userVCPUs: 2, limit: 2, wantUser: 1, wantMax: 2},
		{userVCPUs: 1, limit: 1, wantUser: 1, wantMax: 1},
	} {
		var m machine
		m.setVCPUCounts(tc.userVCPUs, tc.limit)
		if m.userVCPUs != tc.wantUser || m.maxVCPUs != tc.wantMax {
			t.Errorf("setVCPUCounts(%d, %d): got userVCPUs=%d maxVCPUs=%d, want userVCPUs=%d maxVCPUs=%d", tc.userVCPUs, tc.limit, m.userVCPUs, m.maxVCPUs, tc.wantUser, tc.wantMax)
		}
	}
}

func TestSetVCPUCountsInvariants(t *testing.T) {
	for limit := 2; limit <= 1100; limit++ {
		prevUser := 0
		for userVCPUs := 1; userVCPUs <= limit; userVCPUs++ {
			var m machine
			m.setVCPUCounts(userVCPUs, limit)
			reserved := m.maxVCPUs - m.userVCPUs
			switch {
			case m.maxVCPUs > limit:
				t.Fatalf("setVCPUCounts(%d, %d): maxVCPUs=%d is above the limit", userVCPUs, limit, m.maxVCPUs)
			case m.userVCPUs > userVCPUs || m.userVCPUs < 1:
				t.Fatalf("setVCPUCounts(%d, %d): userVCPUs=%d", userVCPUs, limit, m.userVCPUs)
			case m.userVCPUs < prevUser:
				t.Fatalf("setVCPUCounts(%d, %d): userVCPUs=%d is below userVCPUs=%d for a smaller request", userVCPUs, limit, m.userVCPUs, prevUser)
			case reserved != reservedVCPUsFor(m.userVCPUs):
				t.Fatalf("setVCPUCounts(%d, %d): %d reserved vCPUs for %d vCPUs that can run application code", userVCPUs, limit, reserved, m.userVCPUs)
			}
			prevUser = m.userVCPUs
		}
	}
}
