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

package ext4

import "structs"

// HTree (dir_index) on-disk constants.
const (
	DXRootInfoOff = 0x18
	DXRootOff     = 0x20
	DXNodeOff     = 0x08
	DXEntrySize   = 8
	DXTailSize    = 8
	DXMaxIndirect = 1
	DXMaxBlockNum = 0x0FFFFFFF // 28-bit logical block mask in dx_entry.block
)

// DXRootInfo is struct dx_root_info at offset 0x18 of an HTree root block.
//
// +marshal
type DXRootInfo struct {
	_              structs.HostLayout
	ReservedZero   uint32
	HashVersion    uint8
	InfoLength     uint8
	IndirectLevels uint8
	UnusedFlags    uint8
}

// DXCountLimit is struct dx_countlimit overlaying entry 0's hash field.
//
// +marshal
type DXCountLimit struct {
	_     structs.HostLayout
	Limit uint16
	Count uint16
}

// DXEntry is struct dx_entry mapping a directory hash to a logical block.
//
// +marshal
type DXEntry struct {
	_     structs.HostLayout
	Hash  uint32
	Block uint32
}

// DXTail is struct dx_tail storing the CRC32C checksum of an HTree index block.
//
// +marshal
type DXTail struct {
	_        structs.HostLayout
	Reserved uint32
	Checksum uint32
}
