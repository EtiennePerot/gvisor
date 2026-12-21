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

// JBD2 on-disk constants (Linux include/linux/jbd2.h).
// Unlike ext4's little-endian structures, all JBD2 on-disk fields are big-endian.
const (
	JBD2MagicNumber = 0xC03B3998

	// Block types.
	JBD2DescriptorBlock = 1
	JBD2CommitBlock     = 2
	JBD2SuperblockV1    = 3
	JBD2SuperblockV2    = 4
	JBD2RevokeBlock     = 5

	// Incompatible feature flags.
	JBD2FeatureIncompatRevoke = 0x00000001
	JBD2FeatureIncompat64Bit  = 0x00000002
	JBD2FeatureIncompatCsumV2 = 0x00000008
	JBD2FeatureIncompatCsumV3 = 0x00000010

	// Checksum algorithm type.
	JBD2CRC32CChksum = 4

	// Journal block tag flags.
	JBD2FlagEscape   = 0x01
	JBD2FlagSameUUID = 0x02
	JBD2FlagDeleted  = 0x04
	JBD2FlagLastTag  = 0x08

	// Structure sizes and offsets.
	JBD2HeaderSize      = 12   // sizeof(journal_header_t)
	JBD2Tag3Size        = 16   // sizeof(journal_block_tag3_t)
	JBD2TailSize        = 4    // sizeof(struct jbd2_journal_block_tail)
	JBD2SuperblockSize  = 1024 // sizeof(journal_superblock_t)
	JBD2SBNrUsersOffset = 0x40 // offsetof(journal_superblock_t, s_nr_users)
	JBD2SBCsumOffset    = 0xFC // offsetof(journal_superblock_t, s_checksum)
)
