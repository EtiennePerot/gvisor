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

package testcluster

import "testing"

func machineInfo(t *testing.T, machineType string) *MachineInfo {
	t.Helper()
	info, ok := KnownMachineTypes[machineType]
	if !ok {
		t.Fatalf("KnownMachineTypes[%q] not found", machineType)
	}
	return info
}

func TestSupportsPersistentVolumes(t *testing.T) {
	tests := []struct {
		name          string
		clientMachine string
		testMachine   string
		want          bool
	}{
		{
			name:          "vm_client_bare_metal_test",
			clientMachine: "n2-standard-32",
			testMachine:   "c3-standard-192-metal",
			want:          false,
		},
		{
			name:          "vm_client_vm_test",
			clientMachine: "n2-standard-32",
			testMachine:   "n2-standard-8",
			want:          true,
		},
		{
			name:          "bare_metal_client_vm_test",
			clientMachine: "c3-standard-192-metal",
			testMachine:   "n2-standard-8",
			want:          true,
		},
		{
			name:          "bare_metal_client_bare_metal_test",
			clientMachine: "c3-standard-192-metal",
			testMachine:   "c3-standard-192-metal",
			want:          false,
		},
		{
			name:        "test_nodepool_only_vm",
			testMachine: "n2-standard-8",
			want:        true,
		},
		{
			name:        "test_nodepool_only_bare_metal",
			testMachine: "c3-standard-192-metal",
			want:        false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nodepools := map[NodePoolType]*NodePool{
				TestRuntimeNodepoolName: {
					nodePooltype: TestRuntimeNodepoolName,
					spec:         machineInfo(t, tc.testMachine),
				},
			}
			if tc.clientMachine != "" {
				nodepools[ClientNodepoolName] = &NodePool{
					nodePooltype: ClientNodepoolName,
					spec:         machineInfo(t, tc.clientMachine),
				}
			}
			cluster := &TestCluster{
				clusterName: "test-cluster",
				nodepools:   nodepools,
			}

			got, err := cluster.SupportsPersistentVolumes(t.Context())
			if err != nil {
				t.Fatalf("SupportsPersistentVolumes() for client=%q test=%q unexpected error: %v", tc.clientMachine, tc.testMachine, err)
			}
			if got != tc.want {
				t.Errorf("SupportsPersistentVolumes() for client=%q test=%q = %v, want %v", tc.clientMachine, tc.testMachine, got, tc.want)
			}
		})
	}
}

func TestSupportsPersistentVolumes_MissingTestRuntimeNodepool(t *testing.T) {
	cluster := &TestCluster{
		clusterName: "test-cluster",
		nodepools: map[NodePoolType]*NodePool{
			ClientNodepoolName: {
				nodePooltype: ClientNodepoolName,
				spec:         machineInfo(t, "n2-standard-32"),
			},
		},
	}

	got, err := cluster.SupportsPersistentVolumes(t.Context())
	if err == nil {
		t.Fatalf("SupportsPersistentVolumes() with missing %q nodepool = (%v, nil), want error", TestRuntimeNodepoolName, got)
	}
	if got {
		t.Errorf("SupportsPersistentVolumes() with missing %q nodepool = %v, want false", TestRuntimeNodepoolName, got)
	}
}
