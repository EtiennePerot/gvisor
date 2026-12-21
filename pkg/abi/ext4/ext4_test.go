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

import "testing"

func TestMarshalWireSizes(t *testing.T) {
	checks := []struct {
		name string
		got  int
		want int
	}{
		{"SuperBlock", (*SuperBlock)(nil).SizeBytes(), SuperBlockSize},
		{"GroupDesc32", (*GroupDesc32)(nil).SizeBytes(), MinDescSize},
		{"GroupDesc64Ext", (*GroupDesc64Ext)(nil).SizeBytes(), DescSize64 - MinDescSize},
		{"InodeBase", (*InodeBase)(nil).SizeBytes(), MinInodeSize},
		{"InodeExtra", (*InodeExtra)(nil).SizeBytes(), InodeExtraSize},
		{"DirEntryHeader", (*DirEntryHeader)(nil).SizeBytes(), DirEntryHeaderSize},
		{"DirEntryTail", (*DirEntryTail)(nil).SizeBytes(), DirEntryTailSize},
		{"ExtentHeader", (*ExtentHeader)(nil).SizeBytes(), ExtentHeaderSize},
		{"ExtentLeaf", (*ExtentLeaf)(nil).SizeBytes(), ExtentEntrySize},
		{"ExtentIdx", (*ExtentIdx)(nil).SizeBytes(), ExtentEntrySize},
		{"ExtentTail", (*ExtentTail)(nil).SizeBytes(), ExtentTailSize},
		{"XattrHeader", (*XattrHeader)(nil).SizeBytes(), XattrBlockHeaderSize},
		{"XattrEntry", (*XattrEntry)(nil).SizeBytes(), XattrEntryBase},
		{"DXRootInfo", (*DXRootInfo)(nil).SizeBytes(), 8},
		{"DXCountLimit", (*DXCountLimit)(nil).SizeBytes(), 4},
		{"DXEntry", (*DXEntry)(nil).SizeBytes(), DXEntrySize},
		{"DXTail", (*DXTail)(nil).SizeBytes(), DXTailSize},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s.SizeBytes() = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}
