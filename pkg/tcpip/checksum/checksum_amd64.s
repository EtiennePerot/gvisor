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

#include "textflag.h"

// func addBlocksAVX2(acc uint64, buf []byte) uint64
//
// AVX2 has no addition with carry.
// We add each word to a lane that can wrap, and the high 32-bit half of the
// word to a lane that cannot.
// A lane of high halves grows by less than 2^32 per 64-byte block, and the
// final sum adds 8 lanes: no overflow for fewer than 2^35 bytes.
// The sum of the words modulo 2^64, minus the sum of the high halves shifted
// left by 32 bits, is the sum of the low halves.
// The same bound applies to it.
//
// Y0, Y2: sums of the words, modulo 2^64.
// Y1, Y3: sums of the high halves.
TEXT ·addBlocksAVX2(SB), NOSPLIT|NOFRAME, $0-40
	MOVQ	acc+0(FP), AX
	MOVQ	buf_base+8(FP), SI
	MOVQ	buf_len+16(FP), CX
	ANDQ	$-64, CX
	JZ	done
	VPXOR	X0, X0, X0
	VPXOR	X1, X1, X1
	VPXOR	X2, X2, X2
	VPXOR	X3, X3, X3
loop:
	VMOVDQU	0(SI), Y4
	VMOVDQU	32(SI), Y5
	VPADDQ	Y4, Y0, Y0
	VPSRLQ	$32, Y4, Y4
	VPADDQ	Y4, Y1, Y1
	VPADDQ	Y5, Y2, Y2
	VPSRLQ	$32, Y5, Y5
	VPADDQ	Y5, Y3, Y3
	ADDQ	$64, SI
	SUBQ	$64, CX
	JNE	loop

	// R8 = sum of the 8 word lanes, modulo 2^64.
	VPADDQ	Y2, Y0, Y0
	VEXTRACTI128	$1, Y0, X2
	VPADDQ	X2, X0, X0
	VPSRLDQ	$8, X0, X2
	VPADDQ	X2, X0, X0
	VMOVQ	X0, R8

	// R9 = sum of the 8 high-half lanes.
	VPADDQ	Y3, Y1, Y1
	VEXTRACTI128	$1, Y1, X3
	VPADDQ	X3, X1, X1
	VPSRLDQ	$8, X1, X3
	VPADDQ	X3, X1, X1
	VMOVQ	X1, R9

	VZEROUPPER

	// R8 = sum of the low halves.
	MOVQ	R9, DX
	SHLQ	$32, DX
	SUBQ	DX, R8

	// The high halves have weight 2^32.
	// With end-around carry, a multiplication by 2^32 is a rotation by 32
	// bits.
	RORQ	$32, R9
	ADDQ	R8, AX
	ADCQ	R9, AX
	ADCQ	$0, AX
done:
	MOVQ	AX, ret+32(FP)
	RET
