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

package boot

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/sentry/devices/tpuproxy/vfio"
)

func TestGetTPUBDFsInGroupFromSysfsChrootLayout(t *testing.T) {
	// Mirror the sentry chroot layout built by tpuProxyUpdateChroot: only
	// /sys/devices/pci* and /sys/kernel/iommu_groups/<group> exist (no /sys/bus).
	sysfsRoot := filepath.Join(t.TempDir(), "sys")

	type devSpec struct {
		group  string
		bdf    string
		vendor string
	}
	devs := []devSpec{
		{group: "0", bdf: "0000:00:08.0", vendor: "0x1ae0\n"},
		{group: "1", bdf: "0000:00:07.0", vendor: "0x1ae0\n"},
		{group: "1", bdf: "0000:00:06.0", vendor: "0x8086\n"},
	}

	for _, d := range devs {
		devDir := filepath.Join(sysfsRoot, "devices", "pci0000:00", d.bdf)
		if err := os.MkdirAll(devDir, 0755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", devDir, err)
		}
		if err := os.WriteFile(filepath.Join(devDir, "vendor"), []byte(d.vendor), 0444); err != nil {
			t.Fatalf("WriteFile vendor: %v", err)
		}
		groupDevsDir := filepath.Join(sysfsRoot, "kernel", "iommu_groups", d.group, "devices")
		if err := os.MkdirAll(groupDevsDir, 0755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", groupDevsDir, err)
		}
		target := filepath.Join("..", "..", "..", "..", "devices", "pci0000:00", d.bdf)
		if err := os.Symlink(target, filepath.Join(groupDevsDir, d.bdf)); err != nil {
			t.Fatalf("Symlink(%q): %v", target, err)
		}
	}

	got0, err := getTPUBDFsInGroupFromSysfs(sysfsRoot, 0)
	if err != nil {
		t.Fatalf("getTPUBDFsInGroupFromSysfs(0) failed: %v", err)
	}
	if diff := cmp.Diff([]string{"0000:00:08.0"}, got0); diff != "" {
		t.Errorf("group 0 BDFs mismatch (-want +got):\n%s", diff)
	}

	got1, err := getTPUBDFsInGroupFromSysfs(sysfsRoot, 1)
	if err != nil {
		t.Fatalf("getTPUBDFsInGroupFromSysfs(1) failed: %v", err)
	}
	if diff := cmp.Diff([]string{"0000:00:07.0"}, got1); diff != "" {
		t.Errorf("group 1 BDFs mismatch (-want +got):\n%s", diff)
	}

	// Group 2 contains only a non-TPU (Intel) PCI device -> must fail loudly.
	nonTPUDir := filepath.Join(sysfsRoot, "devices", "pci0000:00", "0000:00:05.0")
	if err := os.MkdirAll(nonTPUDir, 0755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", nonTPUDir, err)
	}
	if err := os.WriteFile(filepath.Join(nonTPUDir, "vendor"), []byte("0x8086\n"), 0444); err != nil {
		t.Fatalf("WriteFile vendor: %v", err)
	}
	group2Dir := filepath.Join(sysfsRoot, "kernel", "iommu_groups", "2", "devices")
	if err := os.MkdirAll(group2Dir, 0755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", group2Dir, err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "..", "..", "devices", "pci0000:00", "0000:00:05.0"), filepath.Join(group2Dir, "0000:00:05.0")); err != nil {
		t.Fatalf("Symlink group 2: %v", err)
	}
	if bdfs, err := getTPUBDFsInGroupFromSysfs(sysfsRoot, 2); err == nil {
		t.Errorf("getTPUBDFsInGroupFromSysfs(2) succeeded with %v, want error for non-TPU group", bdfs)
	}

	// Group 3 contains only an unmounted PCI device (broken symlink, e.g. PF) -> must fail loudly.
	group3Dir := filepath.Join(sysfsRoot, "kernel", "iommu_groups", "3", "devices")
	if err := os.MkdirAll(group3Dir, 0755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", group3Dir, err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "..", "..", "devices", "pci0000:00", "0000:00:04.0"), filepath.Join(group3Dir, "0000:00:04.0")); err != nil {
		t.Fatalf("Symlink group 3: %v", err)
	}
	if bdfs, err := getTPUBDFsInGroupFromSysfs(sysfsRoot, 3); err == nil {
		t.Errorf("getTPUBDFsInGroupFromSysfs(3) succeeded with %v, want error for unmounted vendor", bdfs)
	}

	// Group 4 is empty -> must fail loudly.
	group4Dir := filepath.Join(sysfsRoot, "kernel", "iommu_groups", "4", "devices")
	if err := os.MkdirAll(group4Dir, 0755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", group4Dir, err)
	}
	if bdfs, err := getTPUBDFsInGroupFromSysfs(sysfsRoot, 4); err == nil {
		t.Errorf("getTPUBDFsInGroupFromSysfs(4) succeeded with %v, want error for empty group", bdfs)
	}
}

func TestMakeTPUDeviceRemappingSwappedGroups(t *testing.T) {
	oldIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "c0", BDF: "0000:00:07.0", GroupNum: 2},
		{ContainerName: "c0", BDF: "0000:00:08.0", GroupNum: 1},
		{ContainerName: "c0", BDF: "0000:00:09.0", GroupNum: 3},
		{ContainerName: "c0", BDF: "0000:00:0a.0", GroupNum: 0},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "c0", BDF: "0000:00:07.0", GroupNum: 2},
		{ContainerName: "c0", BDF: "0000:00:08.0", GroupNum: 3},
		{ContainerName: "c0", BDF: "0000:00:09.0", GroupNum: 1},
		{ContainerName: "c0", BDF: "0000:00:0a.0", GroupNum: 0},
	}

	dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
	if err != nil {
		t.Fatalf("makeTPUDeviceRemapping failed: %v", err)
	}
	wantNewByOld := map[uint32]uint32{0: 0, 1: 3, 2: 2, 3: 1}
	if diff := cmp.Diff(wantNewByOld, dr.NewGroupByOldGroup); diff != "" {
		t.Errorf("NewGroupByOldGroup mismatch (-want +got):\n%s", diff)
	}
	wantOldByNew := map[uint32]uint32{0: 0, 1: 3, 2: 2, 3: 1}
	if diff := cmp.Diff(wantOldByNew, dr.OldGroupByNewGroup); diff != "" {
		t.Errorf("OldGroupByNewGroup mismatch (-want +got):\n%s", diff)
	}
}

func TestMakeTPUDeviceRemappingRespectsContainerAllocations(t *testing.T) {
	// Container A had group 0 and is restored with group 5 (higher BDF);
	// Container B had group 1 and is restored with group 4 (lower BDF).
	// Pairing must stay within each container's allocation (0->5, 1->4)
	// rather than crossing containers in global BDF order (0->4, 1->5).
	oldIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:01.0", GroupNum: 0},
		{ContainerName: "b", BDF: "0000:00:02.0", GroupNum: 1},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:08.0", GroupNum: 5},
		{ContainerName: "b", BDF: "0000:00:07.0", GroupNum: 4},
	}

	dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
	if err != nil {
		t.Fatalf("makeTPUDeviceRemapping failed: %v", err)
	}
	wantNewByOld := map[uint32]uint32{0: 5, 1: 4}
	if diff := cmp.Diff(wantNewByOld, dr.NewGroupByOldGroup); diff != "" {
		t.Errorf("NewGroupByOldGroup mismatch (-want +got):\n%s", diff)
	}
	wantOldByNew := map[uint32]uint32{5: 0, 4: 1}
	if diff := cmp.Diff(wantOldByNew, dr.OldGroupByNewGroup); diff != "" {
		t.Errorf("OldGroupByNewGroup mismatch (-want +got):\n%s", diff)
	}
}

func TestMakeTPUDeviceRemappingSharedGroupReversedBDF(t *testing.T) {
	// Container A owns groups 0 and 1, while Container B shares group 1, on
	// both hosts, with reversed PCI address order at restore. Matching by exact
	// owner set ({a} vs {a, b}) before breaking ties by BDF preserves 0->0 and
	// 1->1 instead of splitting group 1.
	oldIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:01.0", GroupNum: 0},
		{ContainerName: "a", BDF: "0000:00:02.0", GroupNum: 1},
		{ContainerName: "b", BDF: "0000:00:02.0", GroupNum: 1},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:01.0", GroupNum: 1},
		{ContainerName: "a", BDF: "0000:00:02.0", GroupNum: 0},
		{ContainerName: "b", BDF: "0000:00:01.0", GroupNum: 1},
	}

	dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
	if err != nil {
		t.Fatalf("makeTPUDeviceRemapping failed: %v", err)
	}
	wantNewByOld := map[uint32]uint32{0: 0, 1: 1}
	if diff := cmp.Diff(wantNewByOld, dr.NewGroupByOldGroup); diff != "" {
		t.Errorf("NewGroupByOldGroup mismatch (-want +got):\n%s", diff)
	}
	wantOldByNew := map[uint32]uint32{0: 0, 1: 1}
	if diff := cmp.Diff(wantOldByNew, dr.OldGroupByNewGroup); diff != "" {
		t.Errorf("OldGroupByNewGroup mismatch (-want +got):\n%s", diff)
	}
}

func TestMakeTPUDeviceRemappingRejectsCrossContainerConflict(t *testing.T) {
	// Container A and B both saved different groups, but restore assigns the
	// same host group to both containers.
	oldIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:01.0", GroupNum: 0},
		{ContainerName: "b", BDF: "0000:00:02.0", GroupNum: 1},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:08.0", GroupNum: 5},
		{ContainerName: "b", BDF: "0000:00:08.0", GroupNum: 5},
	}

	if _, err := makeTPUDeviceRemapping(oldIDs, newIDs); err == nil {
		t.Fatal("makeTPUDeviceRemapping succeeded, want error on cross-container merge conflict")
	}
}

func TestMakeTPUDeviceRemappingRejectsMissingContainerName(t *testing.T) {
	oldIDs := []vfio.TPUDeviceRemapID{
		{BDF: "0000:00:01.0", GroupNum: 0},
		{BDF: "0000:00:02.0", GroupNum: 1},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:08.0", GroupNum: 5},
		{ContainerName: "b", BDF: "0000:00:07.0", GroupNum: 4},
	}

	if _, err := makeTPUDeviceRemapping(oldIDs, newIDs); err == nil {
		t.Fatal("makeTPUDeviceRemapping succeeded with missing saved container name, want error")
	}
	if _, err := makeTPUDeviceRemapping(newIDs, oldIDs); err == nil {
		t.Fatal("makeTPUDeviceRemapping succeeded with missing restored container name, want error")
	}
}

func TestMakeTPUDeviceRemappingRejectsExtraRestoredDevices(t *testing.T) {
	oldIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:01.0", GroupNum: 0},
	}
	extraSameOwner := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:04.0", GroupNum: 4},
		{ContainerName: "a", BDF: "0000:00:05.0", GroupNum: 5},
	}
	if _, err := makeTPUDeviceRemapping(oldIDs, extraSameOwner); err == nil {
		t.Fatal("makeTPUDeviceRemapping succeeded with extra restored device for same owner, want error")
	}
	extraNewOwner := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:04.0", GroupNum: 4},
		{ContainerName: "b", BDF: "0000:00:05.0", GroupNum: 5},
	}
	if _, err := makeTPUDeviceRemapping(oldIDs, extraNewOwner); err == nil {
		t.Fatal("makeTPUDeviceRemapping succeeded with unexpected new container owner, want error")
	}
}
