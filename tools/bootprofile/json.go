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

// Package bootprofile encodes, decodes, and writes the records defined in
// bootprofile.proto as single-line JSON, and builds their file names.
package bootprofile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// SchemaVersion is the major version of the records in bootprofile.proto.
const SchemaVersion int32 = 1

var safeTokenRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// MarshalJSON encodes m as single-line JSON with proto field names. It writes
// zero values but leaves out unset optional and message fields. It fails if a
// float is NaN or infinite, because JSON numbers cannot hold those values.
func MarshalJSON(m proto.Message) ([]byte, error) {
	if m == nil || !m.ProtoReflect().IsValid() {
		return nil, errors.New("cannot marshal nil proto message")
	}
	if err := checkFinite(m.ProtoReflect()); err != nil {
		return nil, err
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: true}.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("protojson marshal: %w", err)
	}
	// protojson adds random spaces. Compact removes them so equal messages give
	// equal bytes.
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, fmt.Errorf("json compact: %w", err)
	}
	return compact.Bytes(), nil
}

// checkFinite returns an error if any float in m, including in nested
// messages, lists, and map values, is NaN or infinite.
func checkFinite(m protoreflect.Message) error {
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if e := checkFiniteField(fd, v); e != nil {
			err = e
			return false
		}
		return true
	})
	return err
}

func checkFiniteField(fd protoreflect.FieldDescriptor, v protoreflect.Value) error {
	switch {
	case fd.IsList():
		l := v.List()
		for i := 0; i < l.Len(); i++ {
			if err := checkFiniteValue(fd, l.Get(i)); err != nil {
				return err
			}
		}
		return nil
	case fd.IsMap():
		var err error
		v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
			if e := checkFiniteValue(fd.MapValue(), mv); e != nil {
				err = e
				return false
			}
			return true
		})
		return err
	default:
		return checkFiniteValue(fd, v)
	}
}

func checkFiniteValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) error {
	switch fd.Kind() {
	case protoreflect.DoubleKind, protoreflect.FloatKind:
		if f := v.Float(); math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("field %s is %v, must be finite", fd.FullName(), f)
		}
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return checkFinite(v.Message())
	}
	return nil
}

// UnmarshalJSON decodes JSON into m, ignoring unknown fields so that older code
// can read newer records. It fails if a float is NaN or infinite, and does not
// otherwise validate the result.
func UnmarshalJSON(data []byte, m proto.Message) error {
	if m == nil || !m.ProtoReflect().IsValid() {
		return errors.New("cannot unmarshal into nil proto message")
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, m); err != nil {
		// Quote the error, which can contain bytes from data.
		return fmt.Errorf("protojson unmarshal: %q", err.Error())
	}
	return checkFinite(m.ProtoReflect())
}

// WriteJSONFile writes m as one line of JSON to a new file dir/name, creating
// dir if needed. It fails if dir/name already exists, including as a symbolic
// link. Symbolic links in dir itself are followed.
func WriteJSONFile(dir, name string, m proto.Message) error {
	if dir == "" {
		return errors.New("output directory must be non-empty")
	}
	if !isSafeToken(name) {
		return fmt.Errorf("invalid output file name %q", name)
	}
	data, err := MarshalJSON(m)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %q: %w", dir, unwrapPathError(err))
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open output dir %q: %w", dir, unwrapPathError(err))
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create %q: %w", name, unwrapPathError(err))
	}
	_, err = f.Write(append(data, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(name)
		return fmt.Errorf("write %q: %w", name, unwrapPathError(err))
	}
	return nil
}

// SummaryFilename returns the file name of a per-attempt summary, for example
// "wall_times_<build_id>_<job_id>.json". buildID and jobID must not contain
// '_', because '_' separates the parts of the name.
func SummaryFilename(prefix, buildID, jobID string) (string, error) {
	if !isSafeToken(prefix) || !isSafeID(buildID) || !isSafeID(jobID) {
		return "", fmt.Errorf("invalid summary file name parts: prefix=%q build_id=%q job_id=%q", prefix, buildID, jobID)
	}
	return fmt.Sprintf("%s_%s_%s.json", prefix, buildID, jobID), nil
}

// unwrapPathError returns the error inside an *os.PathError, so messages do
// not repeat the unquoted file name. errors.Is still works on the result.
func unwrapPathError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

func isSafeToken(s string) bool {
	return safeTokenRE.MatchString(s) && !strings.Contains(s, "..") && !strings.HasSuffix(s, ".")
}

func isSafeID(s string) bool {
	return isSafeToken(s) && !strings.Contains(s, "_")
}
