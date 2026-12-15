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
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
)

// Iperf3 is for the client side of `iperf3`.
//
// Because iperf3's --bytes mode finishes on the next --interval tick (0.1s),
// benchmarks should run for at least 10s (e.g. -test.benchtime=30s) so
// end-of-interval rounding stays negligible.
type Iperf3 struct {
	Num      int  // Total bytes to transfer in KB.
	Parallel int  // Number of parallel client streams.
	IPv6     bool // Use IPv6 (--version6) instead of IPv4 (--version4).
	Reverse  bool // Reverse mode (--reverse): server sends, client receives.
}

// MakeCmd returns an iperf3 client command.
func (i *Iperf3) MakeCmd(host string, port int) []string {
	cmd := []string{
		"iperf3",
		"--json",
		"--interval", "0.1", // Minimize end-of-interval wait under --bytes.
		"--length", "128K", // Buffer length per read/write.
		"--bytes", fmt.Sprintf("%dK", max(i.Num, 1)),
		"--client", host,
		"--port", strconv.Itoa(port),
	}
	if i.Parallel > 0 {
		cmd = append(cmd, "--parallel", strconv.Itoa(i.Parallel))
	}
	if i.IPv6 {
		cmd = append(cmd, "--version6")
	} else {
		cmd = append(cmd, "--version4")
	}
	if i.Reverse {
		cmd = append(cmd, "--reverse")
	}
	return cmd
}

// Report parses JSON output from an iperf3 client and reports metrics.
func (i *Iperf3) Report(b *testing.B, output string) {
	b.Helper()
	bw, err := i.bandwidth(output)
	if err != nil {
		b.Fatalf("failed to parse bandwidth from %s: %v", output, err)
	}
	ReportCustomMetric(b, bw, "bandwidth" /* metric name */, "bytes_per_second" /* unit */)
}

type iperf3Sum struct {
	BitsPerSecond float64 `json:"bits_per_second"`
}

type iperf3JSON struct {
	End struct {
		SumSent     *iperf3Sum `json:"sum_sent"`
		SumReceived *iperf3Sum `json:"sum_received"`
	} `json:"end"`
	Error string `json:"error"`
}

// bandwidth parses throughput in bytes/sec from iperf3 JSON output.
func (i *Iperf3) bandwidth(data string) (float64, error) {
	var out iperf3JSON
	if err := json.Unmarshal([]byte(data), &out); err != nil {
		return 0, fmt.Errorf("failed to unmarshal iperf3 JSON: %w", err)
	}
	if out.Error != "" {
		return 0, fmt.Errorf("iperf3 reported error: %s", out.Error)
	}
	// Read the client side summary (sum_sent in forward mode, sum_received
	// in reverse mode). In forward mode, iperf3 sends TEST_END over a
	// separate control socket without waiting for the server to drain data,
	// so sum_received can be 0 on small warmup transfers (e.g. b.N = 1).
	sum, field := out.End.SumSent, "end.sum_sent"
	if i.Reverse {
		sum, field = out.End.SumReceived, "end.sum_received"
	}
	if sum == nil {
		return 0, fmt.Errorf("missing %s in iperf3 output", field)
	}
	if sum.BitsPerSecond <= 0 {
		return 0, fmt.Errorf("invalid bits_per_second %g in iperf3 output", sum.BitsPerSecond)
	}
	return sum.BitsPerSecond / 8, nil
}
