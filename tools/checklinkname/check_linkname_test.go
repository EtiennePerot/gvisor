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

package checklinkname

import (
	"go/token"
	"go/types"
	"testing"
)

func TestSimplifyCompositeTypes(t *testing.T) {
	field := types.NewField(token.NoPos, nil, "value", types.Typ[types.Int], false)
	params := types.NewTuple(types.NewParam(token.NoPos, nil, "value", types.Typ[types.Int]))
	method := types.NewFunc(token.NoPos, nil, "Method", types.NewSignatureType(nil, nil, nil, params, nil, false))
	iface := types.NewInterfaceType([]*types.Func{method}, nil).Complete()
	for _, test := range []struct {
		name string
		typ  types.Type
		want string
	}{
		{"struct", types.NewStruct([]*types.Var{field}, nil), "struct{int}"},
		{"interface", iface, "interface{func (int) ()}"},
		{"embedded interface", types.NewInterfaceType(nil, []types.Type{iface}).Complete(), "interface{func (int) ()}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, _ := simplifyType(test.typ, 4); got != test.want {
				t.Errorf("simplifyType(%v) = %q, want %q", test.typ, got, test.want)
			}
		})
	}
}
