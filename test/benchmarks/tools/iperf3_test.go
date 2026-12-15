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

package tools

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
)

const sampleIperf3JSON = `{
	"start": {
		"connected": [{"socket": 5, "local_host": "127.0.0.1", "local_port": 54321, "remote_host": "127.0.0.1", "remote_port": 5001}],
		"version": "iperf 3.20"
	},
	"intervals": [
		{
			"streams": [{"socket": 5, "start": 0, "end": 1.0, "seconds": 1.0, "bytes": 104857600, "bits_per_second": 838860800}],
			"sum": {"start": 0, "end": 1.0, "seconds": 1.0, "bytes": 104857600, "bits_per_second": 838860800}
		}
	],
	"end": {
		"streams": [
			{
				"sender": {"socket": 5, "bytes": 3221225472, "bits_per_second": 24000000000, "sender": false},
				"receiver": {"socket": 5, "bytes": 3221225472, "bits_per_second": 23422984672.5, "sender": false}
			}
		],
		"sum_sent": {"start": 0, "end": 1.1, "seconds": 1.1, "bytes": 3221225472, "bits_per_second": 24000000000, "sender": false},
		"sum_received": {"start": 0, "end": 1.1, "seconds": 1.1, "bytes": 3221225472, "bits_per_second": 23422984672.5, "sender": false},
		"cpu_utilization_percent": {"host_total": 1.2, "remote_total": 98.4}
	}
}`

// TestIperf3Bandwidth checks parsing of iperf3 JSON output.
func TestIperf3Bandwidth(t *testing.T) {
	for _, tc := range []struct {
		name          string
		iperf         Iperf3
		data          string
		want          float64
		wantErrSubstr string
	}{
		{
			name:  "reverse_uses_sum_received",
			iperf: Iperf3{Reverse: true},
			data:  sampleIperf3JSON,
			want:  23422984672.5 / 8,
		},
		{
			name: "forward_uses_sum_sent",
			data: `{"end": {"sum_sent": {"bytes": 1073741824, "bits_per_second": 9000000002.4}, "sum_received": {"bytes": 1073741824, "bits_per_second": 8000000000}}}`,
			want: 9000000002.4 / 8,
		},
		{
			name: "forward_zero_received_uses_sum_sent",
			data: `{"end": {"sum_sent": {"bytes": 131072, "bits_per_second": 1600000}, "sum_received": {"bytes": 0, "bits_per_second": 0}}}`,
			want: 1600000 / 8,
		},
		{
			name:          "reverse_zero_received_errors",
			iperf:         Iperf3{Reverse: true},
			data:          `{"end": {"sum_sent": {"bytes": 131072, "bits_per_second": 1600000}, "sum_received": {"bytes": 0, "bits_per_second": 0}}}`,
			wantErrSubstr: "invalid bits_per_second",
		},
		{
			name:          "iperf3_error",
			data:          `{"end": {}, "error": "unable to connect to server"}`,
			wantErrSubstr: "iperf3 reported error: unable to connect to server",
		},
		{
			name:          "iperf3_error_overrides_stats",
			data:          `{"end": {"sum_sent": {"bits_per_second": 8000}}, "error": "control socket closed"}`,
			wantErrSubstr: "iperf3 reported error: control socket closed",
		},
		{
			name:          "missing_sum_sent",
			data:          `{"end": {"sum_received": {"bits_per_second": 8000}}}`,
			wantErrSubstr: "missing end.sum_sent",
		},
		{
			name:          "missing_sum_received_reverse",
			iperf:         Iperf3{Reverse: true},
			data:          `{"end": {"sum_sent": {"bits_per_second": 8000}}}`,
			wantErrSubstr: "missing end.sum_received",
		},
		{
			name:          "null_sum_sent",
			data:          `{"end": {"sum_sent": null}}`,
			wantErrSubstr: "missing end.sum_sent",
		},
		{
			name:          "empty_object",
			data:          `{}`,
			wantErrSubstr: "missing end.sum_sent",
		},
		{
			name:          "zero_bandwidth",
			data:          `{"end": {"sum_sent": {"bits_per_second": 0}}}`,
			wantErrSubstr: "invalid bits_per_second",
		},
		{
			name:          "negative_bandwidth",
			data:          `{"end": {"sum_sent": {"bits_per_second": -100}}}`,
			wantErrSubstr: "invalid bits_per_second",
		},
		{
			name:          "empty_string",
			data:          ``,
			wantErrSubstr: "failed to unmarshal iperf3 JSON",
		},
		{
			name:          "invalid_json",
			data:          `not json`,
			wantErrSubstr: "failed to unmarshal iperf3 JSON",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.iperf.bandwidth(tc.data)
			if tc.wantErrSubstr != "" {
				if err == nil {
					t.Fatalf("bandwidth() = (%g, nil), want error containing %q", got, tc.wantErrSubstr)
				}
				if !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("bandwidth() error = %q, want substring %q", err.Error(), tc.wantErrSubstr)
				}
				return
			}
			if err != nil || math.Abs(got-tc.want) > 1e-6 {
				t.Fatalf("bandwidth() = (%g, %v), want (%g, nil)", got, err, tc.want)
			}
		})
	}
}

// TestIperf3Report checks that Report emits a parseable bandwidth metric.
func TestIperf3Report(t *testing.T) {
	i := Iperf3{Num: 1024, Reverse: true}
	res := testing.Benchmark(func(b *testing.B) {
		i.Report(b, sampleIperf3JSON)
	})
	const metricKey = "bandwidth.bytes_per_second"
	got, ok := res.Extra[metricKey]
	if !ok {
		t.Fatalf("Report() missing metric %q in %v", metricKey, res.Extra)
	}
	want := 23422984672.5 / 8
	if math.Abs(got-want) > 1e-6 {
		t.Fatalf("Report() metric %q = %g, want %g", metricKey, got, want)
	}
	m, err := ParseCustomMetric(fmt.Sprintf("%g", got), metricKey)
	if err != nil {
		t.Fatalf("ParseCustomMetric(%q) failed: %v", metricKey, err)
	}
	if m.Name != "bandwidth" || m.Unit != "bytes_per_second" {
		t.Fatalf("ParseCustomMetric(%q) = %+v, want Name=bandwidth Unit=bytes_per_second", metricKey, m)
	}
}

// TestIperf3MakeCmd checks generated iperf3 client commands.
func TestIperf3MakeCmd(t *testing.T) {
	for _, tc := range []struct {
		name  string
		iperf Iperf3
		host  string
		port  int
		want  []string
	}{
		{
			name:  "ipv4_default",
			iperf: Iperf3{Num: 1024},
			host:  "127.0.0.1",
			port:  5001,
			want: []string{
				"iperf3", "--json", "--interval", "0.1", "--length", "128K",
				"--bytes", "1024K", "--client", "127.0.0.1", "--port", "5001", "--version4",
			},
		},
		{
			name:  "ipv4_reverse",
			iperf: Iperf3{Num: 2048, Reverse: true},
			host:  "10.0.0.1",
			port:  5001,
			want: []string{
				"iperf3", "--json", "--interval", "0.1", "--length", "128K",
				"--bytes", "2048K", "--client", "10.0.0.1", "--port", "5001",
				"--version4", "--reverse",
			},
		},
		{
			name:  "ipv6_only",
			iperf: Iperf3{Num: 2048, IPv6: true},
			host:  "fd00::1",
			port:  5001,
			want: []string{
				"iperf3", "--json", "--interval", "0.1", "--length", "128K",
				"--bytes", "2048K", "--client", "fd00::1", "--port", "5001", "--version6",
			},
		},
		{
			name:  "ipv6_reverse_parallel",
			iperf: Iperf3{Num: 4096, Parallel: 4, IPv6: true, Reverse: true},
			host:  "::1",
			port:  5002,
			want: []string{
				"iperf3", "--json", "--interval", "0.1", "--length", "128K",
				"--bytes", "4096K", "--client", "::1", "--port", "5002",
				"--parallel", "4", "--version6", "--reverse",
			},
		},
		{
			name:  "zero_num_clamps_to_1K",
			iperf: Iperf3{Num: 0},
			host:  "127.0.0.1",
			port:  5001,
			want: []string{
				"iperf3", "--json", "--interval", "0.1", "--length", "128K",
				"--bytes", "1K", "--client", "127.0.0.1", "--port", "5001", "--version4",
			},
		},
		{
			name:  "negative_num_and_parallel",
			iperf: Iperf3{Num: -5, Parallel: -2},
			host:  "127.0.0.1",
			port:  5001,
			want: []string{
				"iperf3", "--json", "--interval", "0.1", "--length", "128K",
				"--bytes", "1K", "--client", "127.0.0.1", "--port", "5001", "--version4",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.iperf.MakeCmd(tc.host, tc.port)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("MakeCmd() = %v, want %v", got, tc.want)
			}
		})
	}
}
