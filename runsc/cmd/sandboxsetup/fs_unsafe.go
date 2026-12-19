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

package sandboxsetup

import (
	"fmt"
	"structs"
	"unsafe"

	"golang.org/x/sys/unix"
)

// statmountMntBasic is `STATMOUNT_MNT_BASIC` from `<linux/mount.h>`.
const statmountMntBasic = 0x2

// mntIDReq is `struct mnt_id_req` from `<linux/mount.h>`.
// First version (`MNT_ID_REQ_SIZE_VER0`).
type mntIDReq struct {
	_     structs.HostLayout
	size  uint32
	_     uint32
	mntID uint64
	param uint64
}

// statmountBuf is the start of `struct statmount` from `<linux/mount.h>`.
// Only the fields read here have a name.
type statmountBuf struct {
	_              structs.HostLayout
	_              uint32
	_              uint32
	mask           uint64
	_              [24]byte
	_              uint64
	mntParentID    uint64
	_              [16]byte
	mntPropagation uint64
}

// `mntIDReq` has the size that the kernel reads.
var _ [unix.MNT_ID_REQ_SIZE_VER0]byte = [unsafe.Sizeof(mntIDReq{})]byte{}

// statmount returns the parent ID and the propagation type of the mount with
// unique ID `id`.
func statmount(id uint64) (parentID, propagation uint64, err error) {
	req := mntIDReq{
		size:  unix.MNT_ID_REQ_SIZE_VER0,
		mntID: id,
		param: statmountMntBasic,
	}
	var buf statmountBuf
	if _, _, errno := unix.Syscall6(unix.SYS_STATMOUNT, uintptr(unsafe.Pointer(&req)), uintptr(unsafe.Pointer(&buf)), unsafe.Sizeof(buf), 0, 0, 0); errno != 0 {
		return 0, 0, errno
	}
	if buf.mask&statmountMntBasic == 0 {
		return 0, 0, fmt.Errorf("statmount did not return the basic mount fields")
	}
	return buf.mntParentID, buf.mntPropagation, nil
}
