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

package vfio

import (
	goContext "context"
	"fmt"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestRegisterTPUDeviceReusesRemappedDeviceAfterRestore(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("vfsObj.Init failed: %v", err)
	}
	if err := Register(&vfsObj, true /* useDevGofer */); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	// Repeated GetTPUDeviceMajor calls before any device is registered must
	// return the same shared dynamic major rather than consuming multiple majors.
	preMajor1, err := GetTPUDeviceMajor(&vfsObj)
	if err != nil {
		t.Fatalf("GetTPUDeviceMajor (1) failed: %v", err)
	}
	preMajor2, err := GetTPUDeviceMajor(&vfsObj)
	if err != nil {
		t.Fatalf("GetTPUDeviceMajor (2) failed: %v", err)
	}
	if preMajor1 != preMajor2 {
		t.Fatalf("GetTPUDeviceMajor() before registration = %d then %d, want equal", preMajor1, preMajor2)
	}
	guestNum, guestMinor, err := RegisterTPUDeviceWithGuest(&vfsObj, 0 /* minor */, 0 /* hostGroupNum */, true)
	if err != nil {
		t.Fatalf("RegisterTPUDevice(0) failed: %v", err)
	}
	if guestNum != 0 || guestMinor != 0 {
		t.Fatalf("RegisterTPUDevice(0) = (%d, %d), want (0, 0)", guestNum, guestMinor)
	}

	major, err := GetTPUDeviceMajor(&vfsObj)
	if err != nil {
		t.Fatalf("GetTPUDeviceMajor failed: %v", err)
	}

	// Simulate restore remapping guest group 0 -> host group 1 in a fresh
	// sentry process.
	tp := tpuproxyFromVFS(&vfsObj)
	restoreCtx := goContext.WithValue(goContext.Background(), CtxTPUDeviceRemapping, &TPUDeviceRemapping{
		NewGroupByOldGroup: map[uint32]uint32{0: 1},
		OldGroupByNewGroup: map[uint32]uint32{1: 0},
	})
	tp.devices[0].afterLoad(restoreCtx)

	recoveredMajor, err := GetTPUDeviceMajor(&vfsObj)
	if err != nil {
		t.Fatalf("post-restore GetTPUDeviceMajor failed: %v", err)
	}
	if recoveredMajor != major {
		t.Fatalf("post-restore GetTPUDeviceMajor() = %d, want %d", recoveredMajor, major)
	}

	dr := CurrentTPUDeviceRemapping(&vfsObj)
	if dr == nil || dr.NewGroupByOldGroup[0] != 1 || dr.OldGroupByNewGroup[1] != 0 {
		t.Fatalf("CurrentTPUDeviceRemapping() = %+v, want 0<->1", dr)
	}

	// Simulate post-restore StartSubcontainer passing target host's /dev/vfio/1
	// (minor 1). It must reuse existing guest device 0 (minor 0) rather than
	// registering a duplicate /dev/vfio/1 node.
	gotGuest, gotMinor, err := RegisterTPUDeviceWithGuest(&vfsObj, 1 /* minor */, 1 /* hostGroupNum */, true)
	if err != nil {
		t.Fatalf("post-restore RegisterTPUDevice(1) failed: %v", err)
	}
	if gotGuest != 0 || gotMinor != 0 {
		t.Fatalf("post-restore RegisterTPUDevice(1) = (%d, %d), want (0, 0)", gotGuest, gotMinor)
	}
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, major, 1) {
		t.Fatalf("unexpected duplicate registration for minor 1")
	}
	if len(tp.devices) != 1 {
		t.Fatalf("len(tp.devices) = %d, want 1", len(tp.devices))
	}
}

func TestRegisterTPUDeviceReusesSwappedDevicesAfterRestore(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("vfsObj.Init failed: %v", err)
	}
	if err := Register(&vfsObj, true /* useDevGofer */); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	for _, g := range []uint32{0, 1} {
		if err := RegisterTPUDevice(&vfsObj, g, g, true); err != nil {
			t.Fatalf("RegisterTPUDevice(%d) failed: %v", g, err)
		}
	}

	// Simulate restore swapping guest 0 -> host 1 and guest 1 -> host 0.
	tp := tpuproxyFromVFS(&vfsObj)
	restoreCtx := goContext.WithValue(goContext.Background(), CtxTPUDeviceRemapping, &TPUDeviceRemapping{
		NewGroupByOldGroup: map[uint32]uint32{0: 1, 1: 0},
		OldGroupByNewGroup: map[uint32]uint32{1: 0, 0: 1},
	})
	tp.devices[0].afterLoad(restoreCtx)
	tp.devices[1].afterLoad(restoreCtx)

	// Restarting a container assigned host group 1 must resolve to guest 0
	// (minor 0), not guest 1 (which is backed by host group 0).
	gotGuest, gotMinor, err := RegisterTPUDeviceWithGuest(&vfsObj, 1 /* minor */, 1 /* hostGroupNum */, true)
	if err != nil {
		t.Fatalf("post-restore RegisterTPUDevice(1) failed: %v", err)
	}
	if gotGuest != 0 || gotMinor != 0 {
		t.Fatalf("post-restore RegisterTPUDevice(1) = (%d, %d), want (0, 0)", gotGuest, gotMinor)
	}
}

func TestUnmappedDeviceAfterRestoreDoesNotCollideWithRemappedDevice(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("vfsObj.Init failed: %v", err)
	}
	if err := Register(&vfsObj, true /* useDevGofer */); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	// Device 0 belonged to an initContainer that exited before checkpoint;
	// device 1 belonged to the live container.
	for _, g := range []uint32{0, 1} {
		if err := RegisterTPUDevice(&vfsObj, g, g, true); err != nil {
			t.Fatalf("RegisterTPUDevice(%d) failed: %v", g, err)
		}
	}

	// Restore maps only live device 1 -> host group 0 (device 0 is absent from dr).
	tp := tpuproxyFromVFS(&vfsObj)
	restoreCtx := goContext.WithValue(goContext.Background(), CtxTPUDeviceRemapping, &TPUDeviceRemapping{
		NewGroupByOldGroup: map[uint32]uint32{1: 0},
		OldGroupByNewGroup: map[uint32]uint32{0: 1},
	})
	tp.devices[0].afterLoad(restoreCtx)
	tp.devices[1].afterLoad(restoreCtx)

	if tp.devices[0].hostNum != unmappedHostNum {
		t.Fatalf("unmapped device 0 hostNum = %d, want %d", tp.devices[0].hostNum, unmappedHostNum)
	}
	if _, err := tp.devices[0].Open(context.Background(), nil, nil, vfs.OpenOptions{}); err == nil {
		t.Fatal("Open on unmapped device 0 succeeded, want error")
	}
	guestByHost := GuestGroupByHostGroup(&vfsObj)
	if len(guestByHost) != 1 || guestByHost[0] != 1 {
		t.Fatalf("GuestGroupByHostGroup() = %v, want map[0:1]", guestByHost)
	}
	dr := CurrentTPUDeviceRemapping(&vfsObj)
	if dr == nil || len(dr.OldGroupByNewGroup) != 1 || dr.OldGroupByNewGroup[0] != 1 || dr.NewGroupByOldGroup[1] != 0 {
		t.Fatalf("CurrentTPUDeviceRemapping() = %+v, want 1<->0 only", dr)
	}
	gotGuest, gotMinor, err := RegisterTPUDeviceWithGuest(&vfsObj, 0 /* minor */, 0 /* hostGroupNum */, true)
	if err != nil {
		t.Fatalf("post-restore RegisterTPUDevice(0) failed: %v", err)
	}
	if gotGuest != 1 || gotMinor != 1 {
		t.Fatalf("post-restore RegisterTPUDevice(0) = (%d, %d), want (1, 1)", gotGuest, gotMinor)
	}
}

func TestRegisterTPUDeviceRejectsGuestGroupOverwrite(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("vfsObj.Init failed: %v", err)
	}
	if err := Register(&vfsObj, true /* useDevGofer */); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if err := RegisterTPUDevice(&vfsObj, 0 /* minor */, 0 /* hostGroupNum */, true); err != nil {
		t.Fatalf("RegisterTPUDevice(0) failed: %v", err)
	}
	tp := tpuproxyFromVFS(&vfsObj)
	restoreCtx := goContext.WithValue(goContext.Background(), CtxTPUDeviceRemapping, &TPUDeviceRemapping{
		NewGroupByOldGroup: map[uint32]uint32{0: 1},
		OldGroupByNewGroup: map[uint32]uint32{1: 0},
	})
	tp.devices[0].afterLoad(restoreCtx)

	// A new device with hostGroupNum=0 (and a non-colliding minor 5) must fail
	// loudly instead of overwriting tpuproxy.devices[0].
	if err := RegisterTPUDevice(&vfsObj, 5 /* minor */, 0 /* hostGroupNum */, true); err == nil {
		t.Fatal("RegisterTPUDevice(minor=5, hostGroupNum=0) succeeded, want guest group conflict error")
	}
	if tp.devices[0].hostNum != 1 {
		t.Fatalf("tpuproxy.devices[0].hostNum = %d, want 1 (unchanged)", tp.devices[0].hostNum)
	}
}

func TestRegisterTPUDeviceReassignsUnmappedIdleGroup(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("vfsObj.Init failed: %v", err)
	}
	if err := Register(&vfsObj, true /* useDevGofer */); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	for _, g := range []uint32{0, 1} {
		if err := RegisterTPUDevice(&vfsObj, g, g, true); err != nil {
			t.Fatalf("RegisterTPUDevice(%d) failed: %v", g, err)
		}
	}

	// Simulate removing the group-0 container before checkpoint, then restoring
	// on the same host with group 1 still mapped to itself.
	tp := tpuproxyFromVFS(&vfsObj)
	restoreCtx := goContext.WithValue(goContext.Background(), CtxTPUDeviceRemapping, &TPUDeviceRemapping{
		NewGroupByOldGroup: map[uint32]uint32{1: 1},
		OldGroupByNewGroup: map[uint32]uint32{1: 1},
	})
	tp.devices[0].afterLoad(restoreCtx)
	tp.devices[1].afterLoad(restoreCtx)

	// Before reassignment, stale device 0 must stay unavailable.
	if _, err := tp.devices[0].Open(context.Background(), nil, nil, vfs.OpenOptions{}); err == nil {
		t.Fatal("Open on unmapped device 0 succeeded before reassignment, want error")
	}

	// Explicitly assigning idle host group 0 to a new subcontainer must reuse
	// and re-enable guest group 0 / minor 0.
	gotGuest, gotMinor, err := RegisterTPUDeviceWithGuest(&vfsObj, 0 /* minor */, 0 /* hostGroupNum */, true)
	if err != nil {
		t.Fatalf("RegisterTPUDevice(0) after unmapped restore failed: %v", err)
	}
	if gotGuest != 0 || gotMinor != 0 {
		t.Fatalf("RegisterTPUDevice(0) = (%d, %d), want (0, 0)", gotGuest, gotMinor)
	}
	if tp.devices[0].hostNum != 0 {
		t.Fatalf("tpuproxy.devices[0].hostNum = %d, want 0", tp.devices[0].hostNum)
	}
	guestByHost := GuestGroupByHostGroup(&vfsObj)
	if len(guestByHost) != 2 || guestByHost[0] != 0 || guestByHost[1] != 1 {
		t.Fatalf("GuestGroupByHostGroup() = %v, want map[0:0 1:1]", guestByHost)
	}
}

func TestTPUFDAfterLoadPanicsOnUnmappedGroup(t *testing.T) {
	dev := &tpuDevice{
		minor:   0,
		num:     0,
		hostNum: unmappedHostNum,
	}
	fd := &tpuFD{
		device: dev,
	}
	restoreCtx := goContext.WithValue(goContext.Background(), CtxTPUDeviceRemapping, &TPUDeviceRemapping{
		NewGroupByOldGroup: map[uint32]uint32{1: 0},
		OldGroupByNewGroup: map[uint32]uint32{0: 1},
	})

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("tpuFD.afterLoad succeeded for unmapped group 0, want panic")
		}
		if msg := fmt.Sprint(r); !strings.Contains(msg, "guest group 0 is missing from restore remapping") {
			t.Fatalf("tpuFD.afterLoad panicked with %q, want missing restore remapping for guest group 0", msg)
		}
		if dev.hostNum != unmappedHostNum {
			t.Fatalf("dev.hostNum = %d after panic, want unmappedHostNum (%d)", dev.hostNum, unmappedHostNum)
		}
	}()
	fd.afterLoad(restoreCtx)
}
