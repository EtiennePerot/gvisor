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

package bootprofile

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	pb "gvisor.dev/gvisor/tools/bootprofile/boot_profile_go_proto"
)

func TestMarshalJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  proto.Message
		want string
	}{
		{
			name: "zero_values_are_written",
			msg:  &pb.PhaseStats{Phase: "Boot", SampleCount: 5},
			want: `{"phase":"Boot","p50_ns":0,"avg_ns":0,"p90_ns":0,"sample_count":5}`,
		},
		{
			name: "integers_are_numbers",
			msg:  &pb.CIJob{BuildNumber: 42},
			want: `{"build_id":"","job_id":"","build_number":42,"retry_count":0,"attempt_timestamp":"","url":""}`,
		},
		{
			name: "empty_lists_and_maps_are_written",
			msg:  &pb.ProfileArtifact{Kind: "heap"},
			want: `{"pass":"","process":"","kind":"heap","path":"","boot_count":0,` +
				`"sample_type":"","sample_unit":"","secondary_type":"","secondary_unit":"",` +
				`"sort_by":"","total_per_boot":0,"process_totals_per_boot":{},` +
				`"excluded_shares":{},"hotspots":[],"package_rollups":[]}`,
		},
		{
			name: "map_keys_are_sorted",
			msg:  &pb.ProfileArtifact{ProcessTotalsPerBoot: map[string]float64{"sentry": 2, "gofer": 1}},
			want: `{"pass":"","process":"","kind":"","path":"","boot_count":0,` +
				`"sample_type":"","sample_unit":"","secondary_type":"","secondary_unit":"",` +
				`"sort_by":"","total_per_boot":0,"process_totals_per_boot":{"gofer":1,"sentry":2},` +
				`"excluded_shares":{},"hotspots":[],"package_rollups":[]}`,
		},
		{
			name: "unset_message_and_optional_fields_are_left_out",
			msg:  &pb.WallTimesSummary{},
			want: `{"schema_version":0,"phases":[]}`,
		},
		{
			name: "set_optional_field_is_written_when_false",
			msg:  &pb.WallTimesSummary{SeccompPrecompiled: proto.Bool(false)},
			want: `{"schema_version":0,"phases":[],"seccomp_precompiled":false}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MarshalJSON(tc.msg)

			if err != nil {
				t.Fatalf("MarshalJSON: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("MarshalJSON = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMarshalJSONErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		msg     proto.Message
		wantErr string // A substring of the expected error message.
	}{
		{name: "nil", msg: nil, wantErr: "nil proto message"},
		{name: "typed_nil", msg: (*pb.WallTimesSummary)(nil), wantErr: "nil proto message"},
		// Each case below also has finite values in later fields, later list
		// entries, or other map entries, so a check that lets a finite value
		// clear the error fails the test.
		{
			name:    "nan_in_scalar",
			msg:     &pb.PhaseStats{P50Ns: math.NaN(), AvgNs: 1, P90Ns: 2, SampleCount: 3},
			wantErr: "field gvisor.bootprofile.v1.PhaseStats.p50_ns is NaN",
		},
		{
			name: "nan_in_list",
			msg: &pb.WallTimesSummary{
				Phases:             []*pb.PhaseStats{{P50Ns: math.NaN()}, {P50Ns: 1}},
				SeccompPrecompiled: proto.Bool(false),
			},
			wantErr: "field gvisor.bootprofile.v1.PhaseStats.p50_ns is NaN",
		},
		{
			name: "inf_in_map",
			msg: &pb.ProfileSummary{Profiles: []*pb.ProfileArtifact{{
				ExcludedShares: map[string]float64{"a": 0.1, "seccomp_compile": math.Inf(1), "z": 0.3},
				Hotspots:       []*pb.HotspotEntry{{Share: 0.5}},
			}}},
			wantErr: "field gvisor.bootprofile.v1.ProfileArtifact.ExcludedSharesEntry.value is +Inf",
		},
		{
			name: "inf_in_nested_message",
			msg: &pb.ProfileSummary{Profiles: []*pb.ProfileArtifact{
				{Hotspots: []*pb.HotspotEntry{{Share: math.Inf(-1), SecondaryPerBoot: 1}, {Share: 0.5}}},
				{TotalPerBoot: 1},
			}},
			wantErr: "field gvisor.bootprofile.v1.HotspotEntry.share is -Inf",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MarshalJSON(tc.msg)

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("MarshalJSON = %s, %v; want an error containing %q", got, err, tc.wantErr)
			}
		})
	}
}

func TestUnmarshalJSON(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  proto.Message
	}{
		{
			name:  "known_fields",
			input: `{"phase":"Boot","p50_ns":6000000,"sample_count":5}`,
			want:  &pb.PhaseStats{Phase: "Boot", P50Ns: 6e6, SampleCount: 5},
		},
		{
			name:  "unknown_top_level_fields_are_ignored",
			input: `{"future_field":[1],"phase":"Boot","future_message":{"x":1}}`,
			want:  &pb.PhaseStats{Phase: "Boot"},
		},
		{
			name:  "unknown_fields_in_nested_messages_are_ignored",
			input: `{"meta":{"commit_sha":"abc","future_meta":"x","ci":{"build_number":42,"future_ci":true}}}`,
			want:  &pb.WallTimesSummary{Meta: &pb.RunMeta{CommitSha: "abc", Ci: &pb.CIJob{BuildNumber: 42}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.want.ProtoReflect().New().Interface()

			err := UnmarshalJSON([]byte(tc.input), got)

			if err != nil {
				t.Fatalf("UnmarshalJSON: %v", err)
			}
			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("UnmarshalJSON diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestUnmarshalJSONErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		msg     proto.Message
		wantErr string // A substring of the expected error message.
	}{
		{name: "nil", input: "{}", msg: nil, wantErr: "nil proto message"},
		{name: "typed_nil", input: "{}", msg: (*pb.PhaseStats)(nil), wantErr: "nil proto message"},
		{name: "malformed_with_control_characters", input: "\x1b[31m\u202eFAKE", msg: &pb.PhaseStats{}, wantErr: "protojson unmarshal"},
		{name: "nan_string", input: `{"p50_ns":"NaN"}`, msg: &pb.PhaseStats{}, wantErr: "field gvisor.bootprofile.v1.PhaseStats.p50_ns is NaN"},
		{name: "infinity_string", input: `{"p50_ns":"Infinity"}`, msg: &pb.PhaseStats{}, wantErr: "field gvisor.bootprofile.v1.PhaseStats.p50_ns is +Inf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := UnmarshalJSON([]byte(tc.input), tc.msg)

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("UnmarshalJSON = %v, want an error containing %q", err, tc.wantErr)
			}
			// Errors quote the input, so control characters from a bad
			// record are never printed as is.
			if strings.ContainsAny(err.Error(), "\x1b\u202e") {
				t.Errorf("UnmarshalJSON error = %q, want no raw control characters", err.Error())
			}
		})
	}
}

// TestJSONRoundTrip checks that full summary records survive MarshalJSON
// followed by UnmarshalJSON, including optional fields set to false.
func TestJSONRoundTrip(t *testing.T) {
	meta := &pb.RunMeta{
		Suite:         "boot",
		Variant:       "systrap",
		CommitSha:     "abc",
		Ci:            &pb.CIJob{BuildId: "b", JobId: "j", BuildNumber: 42},
		Host:          &pb.Host{Arch: "amd64", CpuCount: 8},
		OverrideFlags: map[string]string{"platform": "systrap"},
		RawDir:        "raw/abc/",
	}
	for _, tc := range []struct {
		name string
		want proto.Message
	}{
		{
			name: "wall_times_summary",
			want: &pb.WallTimesSummary{
				SchemaVersion:      SchemaVersion,
				Meta:               meta,
				Phases:             []*pb.PhaseStats{{Phase: "Boot", P50Ns: 6e6, AvgNs: 6.5e6, P90Ns: 8e6, SampleCount: 5}},
				SeccompPrecompiled: proto.Bool(false),
			},
		},
		{
			name: "profile_summary",
			want: &pb.ProfileSummary{
				SchemaVersion: SchemaVersion,
				Meta:          meta,
				Passes: []*pb.PassStats{{
					Pass:               "baseline",
					Phases:             []*pb.PhaseStats{{Phase: "Boot", P50Ns: 6e6, SampleCount: 5}},
					OverheadRatio:      1,
					SeccompPrecompiled: proto.Bool(true),
				}},
				Profiles: []*pb.ProfileArtifact{{
					Pass:                 "pprof",
					Process:              "sentry",
					Kind:                 "heap",
					Path:                 "raw/abc/sentry.heap.pb.gz",
					BootCount:            5,
					SampleType:           "alloc_space",
					SampleUnit:           "bytes",
					SortBy:               "flat",
					TotalPerBoot:         1024,
					ProcessTotalsPerBoot: map[string]float64{"sentry": 1024},
					ExcludedShares:       map[string]float64{"seccomp_compile": 0.1},
					Hotspots:             []*pb.HotspotEntry{{Rank: 1, Process: "sentry", Function: "main.init", FlatPerBoot: 512, CumulativePerBoot: 1024, Share: 0.5}},
					PackageRollups:       []*pb.PackageRollup{{Process: "sentry", PackageName: "main", FlatPerBoot: 512, Share: 0.5}},
				}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := MarshalJSON(tc.want)
			if err != nil {
				t.Fatalf("MarshalJSON: %v", err)
			}
			got := tc.want.ProtoReflect().New().Interface()
			err = UnmarshalJSON(data, got)

			if err != nil {
				t.Fatalf("UnmarshalJSON: %v", err)
			}
			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("round trip diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestWriteJSONFile(t *testing.T) {
	msg := &pb.PhaseStats{Phase: "Boot", SampleCount: 4}
	dir := filepath.Join(t.TempDir(), "new", "dir")

	err := WriteJSONFile(dir, "x.json", msg)

	if err != nil {
		t.Fatalf("WriteJSONFile: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "x.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	want := `{"phase":"Boot","p50_ns":0,"avg_ns":0,"p90_ns":0,"sample_count":4}` + "\n"
	if string(got) != want {
		t.Errorf("file = %q, want %q", got, want)
	}
}

func TestWriteJSONFileErrors(t *testing.T) {
	msg := &pb.PhaseStats{Phase: "Boot"}
	for _, tc := range []struct {
		name    string
		file    string
		msg     proto.Message
		exists  bool   // Whether file already exists in dir.
		wantErr string // A substring of the expected error message.
		wantIs  error  // If set, the error must match it with errors.Is.
	}{
		{name: "existing_file", file: "x.json", msg: msg, exists: true, wantErr: "create", wantIs: os.ErrExist},
		{name: "nil_message", file: "x.json", msg: nil, wantErr: "nil proto message"},
		{name: "empty_file_name", file: "", msg: msg, wantErr: "invalid output file name"},
		{name: "dot_dot", file: "..", msg: msg, wantErr: "invalid output file name"},
		{name: "embedded_dot_dot", file: "a..b", msg: msg, wantErr: "invalid output file name"},
		{name: "parent_path", file: "../x.json", msg: msg, wantErr: "invalid output file name"},
		{name: "subdirectory", file: "a/b.json", msg: msg, wantErr: "invalid output file name"},
		{name: "hidden_file", file: ".hidden", msg: msg, wantErr: "invalid output file name"},
		{name: "trailing_dot", file: "x.", msg: msg, wantErr: "invalid output file name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.exists {
				if err := os.WriteFile(filepath.Join(dir, tc.file), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}

			err := WriteJSONFile(dir, tc.file, tc.msg)

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("WriteJSONFile = %v, want an error containing %q", err, tc.wantErr)
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Errorf("WriteJSONFile = %v, want errors.Is(err, %v)", err, tc.wantIs)
			}
		})
	}
}

func TestWriteJSONFileEmptyDir(t *testing.T) {
	err := WriteJSONFile("", "x.json", &pb.PhaseStats{})

	if err == nil || !strings.Contains(err.Error(), "output directory must be non-empty") {
		t.Errorf("WriteJSONFile = %v, want an empty-directory error", err)
	}
}

func TestWriteJSONFileDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.Symlink(target, filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}

	err := WriteJSONFile(dir, "link.json", &pb.PhaseStats{})

	if !errors.Is(err, os.ErrExist) {
		t.Errorf("WriteJSONFile = %v, want os.ErrExist", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Errorf("WriteJSONFile created the symlink target (stat err = %v)", err)
	}
}

func TestSummaryFilename(t *testing.T) {
	got, err := SummaryFilename("wall_times", "build-123", "job-456")

	want := "wall_times_build-123_job-456.json"
	if err != nil || got != want {
		t.Errorf("SummaryFilename = %q, %v; want %q", got, err, want)
	}
}

func TestSummaryFilenameErrors(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		prefix, buildID, jobID string
	}{
		{name: "empty_prefix", prefix: "", buildID: "b", jobID: "j"},
		{name: "underscore_in_build_id", prefix: "wall_times", buildID: "a_b", jobID: "c"},
		{name: "underscore_in_job_id", prefix: "wall_times", buildID: "a", jobID: "b_c"},
		{name: "trailing_dot", prefix: "wall_times", buildID: "b", jobID: "job-1."},
		{name: "parent_path", prefix: "wall_times", buildID: "../b", jobID: "j"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SummaryFilename(tc.prefix, tc.buildID, tc.jobID)

			if err == nil || !strings.Contains(err.Error(), "invalid summary file name parts") {
				t.Errorf("SummaryFilename = %q, %v; want an invalid-parts error", got, err)
			}
		})
	}
}
