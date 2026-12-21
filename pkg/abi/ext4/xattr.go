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

// Extended attribute on-disk constants (Linux fs/ext4/xattr.h).
const (
	XattrMagic           = 0xEA020000
	XattrEntryBase       = 16
	XattrBlockHeaderSize = 32
	XattrChecksumOffset  = 0x10

	XattrNameHashShift  = 5
	XattrValueHashShift = 16
	XattrBlockHashShift = 16

	// Xattr namespace indices.
	XattrIndexUser            = 1
	XattrIndexPosixACLAccess  = 2
	XattrIndexPosixACLDefault = 3
	XattrIndexTrusted         = 4
	XattrIndexSecurity        = 6
	XattrIndexSystem          = 7
)

// XattrHeader is struct ext4_xattr_header at the start of an external xattr block.
//
// +marshal
type XattrHeader struct {
	_        structs.HostLayout
	Magic    uint32
	Refcount uint32
	Blocks   uint32
	Hash     uint32
	Checksum uint32
	Reserved [3]uint32
}

// XattrEntry is the 16-byte fixed header of struct ext4_xattr_entry.
//
// +marshal
type XattrEntry struct {
	_         structs.HostLayout
	NameLen   uint8
	NameIndex uint8
	ValueOffs uint16
	ValueInum uint32
	ValueSize uint32
	Hash      uint32
}
