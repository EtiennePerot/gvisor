// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package state

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/state/wire"
)

func init() {
	registerBinary((*binaryFailure)(nil))
	Register((*zeroArrayHook)(nil))
}

var errBinary = errors.New("binary codec failed")

type binaryFailure struct {
	failAppend bool
}

func (b *binaryFailure) AppendBinary(data []byte) ([]byte, error) {
	if b.failAppend {
		return nil, errBinary
	}
	return data, nil
}

func (*binaryFailure) UnmarshalBinary([]byte) error { return errBinary }

func TestBinaryErrors(t *testing.T) {
	var buf bytes.Buffer
	if _, err := Save(t.Context(), &buf, &binaryFailure{failAppend: true}); !errors.Is(err, errBinary) {
		t.Fatalf("Save = %v, want %v", err, errBinary)
	}
	buf.Reset()
	if _, err := Save(t.Context(), &buf, &binaryFailure{}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := Load(t.Context(), &buf, &binaryFailure{}); !errors.Is(err, errBinary) {
		t.Fatalf("Load = %v, want %v", err, errBinary)
	}
}

// lazyType counts StateFields calls.
type lazyType struct{}

var lazyTypeFieldsCalls int

func (*lazyType) StateTypeName() string { return "state.lazyType" }

func (*lazyType) StateFields() []string {
	lazyTypeFieldsCalls++
	return nil
}

func (*lazyType) StateSave(Sink) {}

func (*lazyType) StateLoad(context.Context, Source) {}

// duplicateFieldType is never registered: race builds would reject it at init.
type duplicateFieldType struct {
	v int64
}

func (*duplicateFieldType) StateTypeName() string { return "state.duplicateFieldType" }

func (*duplicateFieldType) StateFields() []string { return []string{"v", "v"} }

func (d *duplicateFieldType) StateSave(s Sink) { s.Save(0, &d.v) }

func (d *duplicateFieldType) StateLoad(_ context.Context, s Source) { s.Load(0, &d.v) }

// TestRegisterIsLazy checks that Register does not collect type metadata when
// it is deferred.
func TestRegisterIsLazy(t *testing.T) {
	if eagerTypeInfo {
		t.Skip("type metadata is collected eagerly")
	}
	before := lazyTypeFieldsCalls
	Register((*lazyType)(nil))
	if calls := lazyTypeFieldsCalls - before; calls != 0 {
		t.Errorf("Register called StateFields %d times, want 0", calls)
	}
}

// TestLazyValidation checks that types skipped by Register are validated on use.
func TestLazyValidation(t *testing.T) {
	if eagerTypeInfo {
		t.Skip("type metadata is validated eagerly")
	}
	var buf bytes.Buffer
	_, err := Save(t.Context(), &buf, &duplicateFieldType{})
	if err == nil || !strings.Contains(err.Error(), "duplicate field") {
		t.Fatalf("Save = %v, want duplicate field error", err)
	}
}

func TestZeroWireRepresentations(t *testing.T) {
	for _, tc := range []struct {
		ptr  any
		full wire.Object
	}{
		{new(bool), wire.Bool(false)},
		{new(int64), wire.Int(0)},
		{new(uint32), wire.Uint(0)},
		{new(float32), wire.Float32(0)},
		{new(float64), wire.Float64(0)},
		{new(complex64), (*wire.Complex64)(nil)},
		{new(complex128), (*wire.Complex128)(nil)},
		{new(string), (*wire.String)(nil)},
		{new(*int), (*wire.Ref)(nil)},
		{new([]int), (*wire.Slice)(nil)},
		{new(map[int]int), (*wire.Ref)(nil)},
		{new(any), (*wire.Interface)(nil)},
		{new([2]int), (*wire.Array)(nil)},
		{new([1][1]int), (*wire.Array)(nil)},
	} {
		v := reflect.ValueOf(tc.ptr).Elem()
		t.Run(v.Type().String(), func(t *testing.T) {
			var es encodeState
			var got wire.Object
			es.encodeObject(v, encodeDefault, &got)
			if _, ok := got.(wire.Nil); !ok {
				t.Errorf("default encoding: got %T, want wire.Nil", got)
			}
			es.encodeObject(v, encodeAsValue, &got)
			if reflect.TypeOf(got) != reflect.TypeOf(tc.full) {
				t.Errorf("full-value encoding: got %T, want %T", got, tc.full)
			}
		})
	}
}

type zeroArrayHook struct {
	value int64
}

func (*zeroArrayHook) StateTypeName() string                   { return "state.zeroArrayHook" }
func (*zeroArrayHook) StateFields() []string                   { return []string{"value"} }
func (*zeroArrayHook) StateSave(s Sink)                        { s.SaveValue(0, int64(7)) }
func (h *zeroArrayHook) StateLoad(_ context.Context, s Source) { s.Load(0, &h.value) }

func TestZeroArrayStructHook(t *testing.T) {
	prev := GraphEngineEnabled()
	EnableGraphEngine(false)
	defer EnableGraphEngine(prev)

	var root, restored [2][1]zeroArrayHook
	var saved bytes.Buffer
	if _, err := Save(t.Context(), &saved, &root); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(t.Context(), &saved, &restored); err != nil {
		t.Fatal(err)
	}
	for i, elem := range restored {
		if got := elem[0].value; got != 7 {
			t.Errorf("element [%d][0] = %d, want 7 from StateSave", i, got)
		}
	}
}
