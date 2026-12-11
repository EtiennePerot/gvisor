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

package vfs

import (
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
)

func TestGetSharedDynamicCharDevMajor(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	first, err := vfsObj.GetSharedDynamicCharDevMajor(CheckpointDeviceMajorKey)
	if err != nil {
		t.Fatalf("GetSharedDynamicCharDevMajor(%d) failed: %v", CheckpointDeviceMajorKey, err)
	}
	// Repeated allocations for the same key must return the same major number
	// without consuming additional ones; in particular, many more allocations
	// than the number of dynamic major numbers available must succeed.
	for i := 0; i < 1000; i++ {
		got, err := vfsObj.GetSharedDynamicCharDevMajor(CheckpointDeviceMajorKey)
		if err != nil {
			t.Fatalf("GetSharedDynamicCharDevMajor(%d) failed after %d calls: %v", CheckpointDeviceMajorKey, i+1, err)
		}
		if got != first {
			t.Fatalf("GetSharedDynamicCharDevMajor(%d) = %d, want %d", CheckpointDeviceMajorKey, got, first)
		}
	}

	// Distinct keys must get distinct major numbers.
	second, err := vfsObj.GetSharedDynamicCharDevMajor(FSCheckpointDeviceMajorKey)
	if err != nil {
		t.Fatalf("GetSharedDynamicCharDevMajor(%d) failed: %v", FSCheckpointDeviceMajorKey, err)
	}
	if second == first {
		t.Errorf("GetSharedDynamicCharDevMajor(%d) = %d, want != %d", FSCheckpointDeviceMajorKey, second, first)
	}

	// Shared major numbers must not be handed out by
	// GetDynamicCharDevMajor().
	for {
		major, err := vfsObj.GetDynamicCharDevMajor()
		if err != nil {
			break
		}
		if major == first || major == second {
			t.Fatalf("GetDynamicCharDevMajor() = %d, which is already reserved for a shared key", major)
		}
	}
}

type testCharDevice struct {
	openFn func() (*FileDescription, error)
}

func (d *testCharDevice) Open(context.Context, *Mount, *Dentry, OpenOptions) (*FileDescription, error) {
	if d.openFn != nil {
		return d.openFn()
	}
	return nil, nil
}

func TestUnregisterDevice(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	dev1 := &testCharDevice{}
	dev2 := &testCharDevice{}
	vfsObj.UnregisterDevice(CharDevice, 240, 1, dev1) // Not registered: no-op.
	if err := vfsObj.RegisterDevice(CharDevice, 240, 1, dev1, &RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	vfsObj.UnregisterDevice(CharDevice, 240, 1, dev2)
	if !vfsObj.IsDeviceRegistered(CharDevice, 240, 1) {
		t.Fatalf("device missing after mismatched UnregisterDevice")
	}
	vfsObj.UnregisterDevice(CharDevice, 240, 1, dev1)
	if vfsObj.IsDeviceRegistered(CharDevice, 240, 1) {
		t.Fatalf("device still registered after UnregisterDevice")
	}
	if err := vfsObj.RegisterDevice(CharDevice, 240, 1, dev2, &RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice after unregister: %v", err)
	}
}

func TestForEachDeviceDropsDevicesMu(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	devs := []*testCharDevice{{}, {}}
	for minor, dev := range devs {
		if err := vfsObj.RegisterDevice(CharDevice, 242, uint32(minor), dev, &RegisterDeviceOptions{Pathname: "test", FilePerms: 0600}); err != nil {
			t.Fatalf("RegisterDevice: %v", err)
		}
	}
	// Devices without a pathname are skipped.
	if err := vfsObj.RegisterDevice(CharDevice, 242, 2, &testCharDevice{}, &RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	calls := 0
	if err := vfsObj.ForEachDevice(func(pathname string, kind DeviceKind, major, minor uint32, perms uint16) error {
		calls++
		if pathname != "test" || kind != CharDevice || major != 242 || minor > 1 || perms != 0600 {
			t.Errorf("cb(%q, %v, %d, %d, %#o), want (\"test\", %v, 242, 0 or 1, 0600)", pathname, kind, major, minor, perms, CharDevice)
			return nil
		}
		// Unregistering the other device takes devicesMu, and must not hide
		// it from the snapshot.
		other := 1 - minor
		vfsObj.UnregisterDevice(CharDevice, 242, other, devs[other])
		return nil
	}); err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	if calls != 2 {
		t.Errorf("ForEachDevice called cb %d times, want 2", calls)
	}
}

func TestOpenDeviceSpecialFileDropsDevicesMu(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	other := &testCharDevice{}
	reentrant := &testCharDevice{
		openFn: func() (*FileDescription, error) {
			if err := vfsObj.RegisterDevice(CharDevice, 241, 2, other, &RegisterDeviceOptions{}); err != nil {
				return nil, err
			}
			vfsObj.UnregisterDevice(CharDevice, 241, 2, other)
			return nil, linuxerr.EAGAIN
		},
	}
	if err := vfsObj.RegisterDevice(CharDevice, 241, 1, reentrant, &RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if _, err := vfsObj.OpenDeviceSpecialFile(ctx, nil, nil, CharDevice, 241, 1, &OpenOptions{}); err != linuxerr.EAGAIN {
		t.Fatalf("OpenDeviceSpecialFile = %v, want EAGAIN", err)
	}
}
