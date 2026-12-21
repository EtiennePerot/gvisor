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

// Package ext4 contains on-disk ABI structures and constants for the Linux
// ext4 filesystem and its JBD2 journal (Linux fs/ext4/ext4.h).
package ext4

import "structs"

// Core geometry, reserved inode, and superblock constants.
const (
	SuperBlockOffset = 1024
	SuperBlockSize   = 1024
	SuperMagic       = 0xEF53

	RootIno         = 2
	JournalIno      = 8
	GoodOldFirstIno = 11

	MaxNameLen        = 255
	FastSymlinkMaxLen = 59 // 60-byte i_block minus trailing NUL terminator

	MinInodeSize   = 128
	InodeExtraSize = 24
	MinDescSize    = 32
	DescSize64     = 64

	DynamicRev     = 1
	ErrorsContinue = 1
	CreatorOSLinux = 0

	// Superblock state flags (s_state).
	StateValidFS  = 0x0001
	StateErrorFS  = 0x0002
	StateOrphanFS = 0x0004

	// Superblock checksum algorithm type (s_checksum_type).
	CsumTypeCRC32C = 1

	// HTree directory hash versions (s_def_hash_version).
	DXHashLegacy          = 0
	DXHashHalfMD4         = 1
	DXHashTea             = 2
	DXHashLegacyUnsigned  = 3
	DXHashHalfMD4Unsigned = 4
	DXHashTeaUnsigned     = 5

	// Superblock s_flags bits.
	SBFlagSignedDirHash   = 0x0001
	SBFlagUnsignedDirHash = 0x0002

	// Checksum field byte offsets within on-disk structures.
	SuperBlockChecksumOffset = 0x3FC
	GroupDescChecksumOffset  = 0x1E
	InodeChecksumLoOffset    = 0x7C
	InodeChecksumHiOffset    = 0x82
)

// Feature flags for s_feature_compat.
const (
	CompatDirPrealloc  = 0x0001
	CompatImagicInodes = 0x0002
	CompatHasJournal   = 0x0004
	CompatExtAttr      = 0x0008
	CompatResizeInode  = 0x0010
	CompatDirIndex     = 0x0020
	CompatSparseSuper2 = 0x0200
	CompatFastCommit   = 0x0400
	CompatStableInodes = 0x0800
	CompatOrphanFile   = 0x1000
)

// Feature flags for s_feature_incompat.
const (
	IncompatCompression = 0x0001
	IncompatFiletype    = 0x0002
	IncompatRecover     = 0x0004
	IncompatJournalDev  = 0x0008
	IncompatMetaBG      = 0x0010
	IncompatExtents     = 0x0040
	Incompat64Bit       = 0x0080
	IncompatMMP         = 0x0100
	IncompatFlexBG      = 0x0200
	IncompatEAInode     = 0x0400
	IncompatDirdata     = 0x1000
	IncompatCsumSeed    = 0x2000
	IncompatLargeDir    = 0x4000
	IncompatInlineData  = 0x8000
	IncompatEncrypt     = 0x10000
	IncompatCasefold    = 0x20000
)

// Feature flags for s_feature_ro_compat.
const (
	ROCompatSparseSuper   = 0x0001
	ROCompatLargeFile     = 0x0002
	ROCompatBtreeDir      = 0x0004
	ROCompatHugeFile      = 0x0008
	ROCompatGDTCSum       = 0x0010
	ROCompatDirNlink      = 0x0020
	ROCompatExtraISize    = 0x0040
	ROCompatQuota         = 0x0100
	ROCompatBigalloc      = 0x0200
	ROCompatMetadataCsum  = 0x0400
	ROCompatReadonly      = 0x1000
	ROCompatProject       = 0x2000
	ROCompatVerity        = 0x8000
	ROCompatOrphanPresent = 0x10000
)

// Block group flags for bg_flags.
const (
	BGInodeUninit = 0x0001
	BGBlockUninit = 0x0002
	BGInodeZeroed = 0x0004
)

// Inode flags for i_flags.
const (
	InodeIndexFl    = 0x00001000 // Hash-indexed directory (HTree).
	InodeHugeFileFl = 0x00040000 // i_blocks counted in filesystem blocks.
	InodeExtentsFl  = 0x00080000 // Inode uses extent trees.
)

// Directory entry constants and file types (ext4_dir_entry_2.file_type).
const (
	FTUnknown  = 0
	FTRegFile  = 1
	FTDir      = 2
	FTChrDev   = 3
	FTBlkDev   = 4
	FTFifo     = 5
	FTSock     = 6
	FTSymlink  = 7
	FTChecksum = 0xDE

	DirEntryHeaderSize = 8
	DirEntryTailSize   = 12
	DirMaxRecLen       = 65536
	DirMaxRecLenDisk   = 0xFFFF
	DirMaxLinks        = 65000
)

// Extent tree constants (Linux fs/ext4/ext4_extents.h).
const (
	ExtentMagic         = 0xF30A
	ExtentHeaderSize    = 12
	ExtentEntrySize     = 12
	ExtentTailSize      = 4
	ExtentMaxInitLen    = 32768
	ExtentMaxInodeItems = 4
	MaxExtentDepth      = 5
)

// SuperBlock is the 1024-byte little-endian on-disk struct ext4_super_block.
//
// +marshal
type SuperBlock struct {
	_                    structs.HostLayout
	InodesCount          uint32
	BlocksCountLo        uint32
	RBlocksCountLo       uint32
	FreeBlocksCountLo    uint32
	FreeInodesCount      uint32
	FirstDataBlock       uint32
	LogBlockSize         uint32
	LogClusterSize       uint32
	BlocksPerGroup       uint32
	ClustersPerGroup     uint32
	InodesPerGroup       uint32
	MTime                uint32
	WTime                uint32
	MntCount             uint16
	MaxMntCount          uint16
	Magic                uint16
	State                uint16
	Errors               uint16
	MinorRevLevel        uint16
	LastCheck            uint32
	CheckInterval        uint32
	CreatorOS            uint32
	RevLevel             uint32
	DefResUID            uint16
	DefResGID            uint16
	FirstIno             uint32
	InodeSize            uint16
	BlockGroupNr         uint16
	FeatureCompat        uint32
	FeatureIncompat      uint32
	FeatureROCompat      uint32
	UUID                 [16]byte
	VolumeName           [16]byte
	LastMounted          [64]byte
	AlgorithmUsageBitmap uint32
	PreallocBlocks       uint8
	PreallocDirBlocks    uint8
	ReservedGDTBlocks    uint16
	JournalUUID          [16]byte
	JournalInum          uint32
	JournalDev           uint32
	LastOrphan           uint32
	HashSeed             [4]uint32
	DefHashVersion       uint8
	JnlBackupType        uint8
	DescSize             uint16
	DefaultMountOpts     uint32
	FirstMetaBG          uint32
	MkfsTime             uint32
	JnlBlocks            [17]uint32
	BlocksCountHi        uint32
	RBlocksCountHi       uint32
	FreeBlocksCountHi    uint32
	MinExtraISize        uint16
	WantExtraISize       uint16
	Flags                uint32
	RaidStride           uint16
	MMPUpdateInterval    uint16
	MMPBlock             uint64
	RaidStripeWidth      uint32
	LogGroupsPerFlex     uint8
	ChecksumType         uint8
	EncryptionLevel      uint8
	ReservedPad          uint8
	KbytesWritten        uint64
	Reserved1            [240]byte
	ChecksumSeed         uint32
	Reserved2            [392]byte
	Checksum             uint32
}

// GroupDesc32 is the 32-byte base struct ext4_group_desc (bytes 0x00..0x1F).
//
// +marshal
type GroupDesc32 struct {
	_                 structs.HostLayout
	BlockBitmapLo     uint32
	InodeBitmapLo     uint32
	InodeTableLo      uint32
	FreeBlocksCountLo uint16
	FreeInodesCountLo uint16
	UsedDirsCountLo   uint16
	Flags             uint16
	ExcludeBitmapLo   uint32
	BlockBitmapCsumLo uint16
	InodeBitmapCsumLo uint16
	ItableUnusedLo    uint16
	Checksum          uint16
}

// GroupDesc64Ext is the upper 32 bytes of a 64-bit struct ext4_group_desc
// (bytes 0x20..0x3F).
//
// +marshal
type GroupDesc64Ext struct {
	_                 structs.HostLayout
	BlockBitmapHi     uint32
	InodeBitmapHi     uint32
	InodeTableHi      uint32
	FreeBlocksCountHi uint16
	FreeInodesCountHi uint16
	UsedDirsCountHi   uint16
	ItableUnusedHi    uint16
	ExcludeBitmapHi   uint32
	BlockBitmapCsumHi uint16
	InodeBitmapCsumHi uint16
	Reserved          uint32
}

// InodeBase is the 128-byte base struct ext4_inode (bytes 0x00..0x7F).
//
// +marshal
type InodeBase struct {
	_          structs.HostLayout
	Mode       uint16
	UIDLo      uint16
	SizeLo     uint32
	AtimeLo    uint32
	CtimeLo    uint32
	MtimeLo    uint32
	Dtime      uint32
	GIDLo      uint16
	LinksCount uint16
	BlocksLo   uint32
	Flags      uint32
	OSD1       uint32
	Block      [60]byte
	Generation uint32
	FileACLLo  uint32
	SizeHi     uint32
	ObsoFaddr  uint32
	BlocksHi   uint16
	FileACLHi  uint16
	UIDHi      uint16
	GIDHi      uint16
	ChecksumLo uint16
	Reserved   uint16
}

// InodeExtra is the extended timestamp and checksum fields of a >128-byte
// struct ext4_inode (bytes 0x80..0x97).
//
// +marshal
type InodeExtra struct {
	_           structs.HostLayout
	ExtraISize  uint16
	ChecksumHi  uint16
	CtimeExtra  uint32
	MtimeExtra  uint32
	AtimeExtra  uint32
	CrtimeLo    uint32
	CrtimeExtra uint32
}

// DirEntryHeader is the 8-byte fixed header of struct ext4_dir_entry_2.
//
// +marshal
type DirEntryHeader struct {
	_        structs.HostLayout
	Inode    uint32
	RecLen   uint16
	NameLen  uint8
	FileType uint8
}

// DirEntryTail is the 12-byte checksum tail of a directory block.
//
// +marshal
type DirEntryTail struct {
	_             structs.HostLayout
	ReservedZero1 uint32
	RecLen        uint16
	ReservedZero2 uint8
	ReservedFT    uint8
	Checksum      uint32
}

// ExtentHeader is struct ext4_extent_header.
//
// +marshal
type ExtentHeader struct {
	_          structs.HostLayout
	Magic      uint16
	Entries    uint16
	Max        uint16
	Depth      uint16
	Generation uint32
}

// ExtentLeaf is struct ext4_extent.
//
// +marshal
type ExtentLeaf struct {
	_       structs.HostLayout
	Block   uint32
	Len     uint16
	StartHi uint16
	StartLo uint32
}

// ExtentIdx is struct ext4_extent_idx.
//
// +marshal
type ExtentIdx struct {
	_      structs.HostLayout
	Block  uint32
	LeafLo uint32
	LeafHi uint16
	Unused uint16
}

// ExtentTail is struct ext4_extent_tail.
//
// +marshal
type ExtentTail struct {
	_        structs.HostLayout
	Checksum uint32
}
