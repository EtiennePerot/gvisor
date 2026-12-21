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

// Package ext4 implements a pure-Go ext4 filesystem on-disk engine supporting
// 64-bit block group descriptors, CRC32C metadata checksums, JBD2 CSUM_V3
// journaling, orphan recovery, arbitrary-depth extent B-trees, linear and
// HTree-indexed directories, inline and external extended attributes, and
// sparse hole reclamation.
package ext4

import (
	"time"

	"golang.org/x/time/rate"
	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
)

const (
	// SupportedIncompat is the mask of INCOMPAT features supported by this engine.
	SupportedIncompat = ext4abi.IncompatFiletype | ext4abi.IncompatRecover |
		ext4abi.IncompatExtents | ext4abi.Incompat64Bit |
		ext4abi.IncompatFlexBG | ext4abi.IncompatCsumSeed

	// SupportedROCompatRW is the mask of RO_COMPAT features safe for RW mounts.
	SupportedROCompatRW = ext4abi.ROCompatSparseSuper | ext4abi.ROCompatLargeFile |
		ext4abi.ROCompatHugeFile | ext4abi.ROCompatDirNlink |
		ext4abi.ROCompatExtraISize | ext4abi.ROCompatMetadataCsum
)

var errLogLimiter = rate.NewLimiter(rate.Every(time.Minute), 1)

func errCorrupt(msg string) error {
	if errLogLimiter.Allow() {
		log.Warningf("ext4 corrupt: %s", msg)
	}
	return linuxerr.EUCLEAN
}

func errInvalid(msg string) error {
	if errLogLimiter.Allow() {
		log.Warningf("ext4 invalid: %s", msg)
	}
	return linuxerr.EINVAL
}
