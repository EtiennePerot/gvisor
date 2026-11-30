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

package cmd

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
	"gvisor.dev/gvisor/runsc/specutils"
)

// runRunscSplit runs runsc and returns its stdout and stderr separately.
func runRunscSplit(args ...string) (string, string, error) {
	cmd := exec.Command(specutils.ExePath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := testutil.RunCmd(cmd)
	return stdout.String(), stderr.String(), err
}

// startSleepContainer starts a container that runs `sleep`.
func startSleepContainer(t *testing.T) (*config.Config, *container.Container) {
	t.Helper()
	conf := testutil.TestConfig(t)
	spec := testutil.NewSpecWithArgs("/bin/sleep", "10000")
	_, bundleDir, cleanup, err := testutil.SetupContainer(spec, conf)
	if err != nil {
		t.Fatalf("SetupContainer: %v", err)
	}
	t.Cleanup(cleanup)
	c, err := container.New(conf, container.Args{
		ID:        testutil.RandomContainerID(),
		Spec:      spec,
		BundleDir: bundleDir,
	})
	if err != nil {
		t.Fatalf("container.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Destroy() })
	if err := c.Start(conf); err != nil {
		t.Fatalf("c.Start: %v", err)
	}
	return conf, c
}

// TestPSHostPIDs checks that `runsc ps` prints sanitized output.
func TestPSHostPIDs(t *testing.T) {
	conf, c := startSleepContainer(t)
	ps := func(args ...string) (string, string, error) {
		return runRunscSplit(append(append(conf.ToFlags(), "ps"), args...)...)
	}
	check := func(t *testing.T) {
		// Programs parse the JSON format, some with stdout and stderr as one
		// stream.
		stdout, stderr, err := ps("--format=json", c.ID)
		if want := fmt.Sprintf("[%d]\n", c.SandboxPid()); err != nil || stdout != want || stderr != "" {
			t.Errorf("runsc ps --format=json: got err %v, stdout %q, stderr %q, want only %q", err, stdout, stderr, want)
		}
		stdout, stderr, err = ps(c.ID)
		if want := fmt.Sprintf("%-10s%s\n%-10d%s\n", "PID", "SANDBOX", c.SandboxPid(), c.Sandbox.ID); err != nil || stdout != want {
			t.Errorf("runsc ps: got err %v, stdout %q, want %q\nstderr: %s", err, stdout, want, stderr)
		}
		if !strings.Contains(stderr, "runsc debug --ps") {
			t.Errorf("runsc ps: got stderr %q, want the hint about `runsc debug --ps`", stderr)
		}
	}
	t.Run("running", check)
	if stdout, _, err := ps(c.ID, "-ef"); err == nil || stdout != "" {
		t.Errorf("runsc ps with a second argument: got err %v, stdout %q, want an error and no output", err, stdout)
	}
	if err := c.Pause(); err != nil {
		t.Fatalf("c.Pause: %v", err)
	}
	t.Run("paused", check)
}

// TestPSNoSentry checks that `runsc ps` prints no PID when the Sentry is
// unresponsive.
func TestPSNoSentry(t *testing.T) {
	rootDir := t.TempDir()
	id, exited := startFakeSandbox(t, rootDir, container.Running, false)
	ps := func() (string, string, error) {
		return runRunscSplit("--root="+rootDir, "ps", "--format=json", id)
	}
	stdout, stderr, err := ps()
	if err == nil || stdout != "" || !strings.Contains(stderr, "cannot check if container is running") {
		t.Errorf("runsc ps: got err %v, stdout %q, stderr %q, want no output and an error from the check with the Sentry", err, stdout, stderr)
	}

	// Same, but blank out the process identity, should still work.
	c, err := container.Load(rootDir, container.FullID{ContainerID: id}, container.LoadOpts{SkipCheck: true, ReadOnly: true})
	if err != nil {
		t.Fatalf("error loading container: %v", err)
	}
	c.Sandbox.PidIdentity = 0
	if pids, err := c.HostPIDs(); err == nil {
		t.Errorf("HostPIDs() with no process identity: got %v, want an error", pids)
	}

	// Die!
	if err := unix.Kill(c.Sandbox.Getpid(), unix.SIGKILL); err != nil {
		t.Fatalf("error killing sandbox process: %v", err)
	}
	<-exited
	if stdout, stderr, err := ps(); err == nil || stdout != "" || !strings.Contains(stderr, "sandbox is not running") {
		t.Errorf("runsc ps after the sandbox process exited: got err %v, stdout %q, stderr %q, want no output and an error that the sandbox is not running", err, stdout, stderr)
	}
}

// TestPSNotRunning checks that `runsc ps` fails for a container that is not
// running, without blocking on the control server.
func TestPSNotRunning(t *testing.T) {
	for _, status := range []container.Status{container.Created, container.Stopped} {
		t.Run(string(status), func(t *testing.T) {
			rootDir := t.TempDir()
			id, _ := startUnresponsiveSandbox(t, rootDir, status)
			if stdout, stderr, err := runRunscSplit("--root="+rootDir, "ps", "--format=json", id); err == nil || stdout != "" || !strings.Contains(stderr, "in state") {
				t.Errorf("runsc ps: got err %v, stdout %q, stderr %q, want no output and an error about the state", err, stdout, stderr)
			}
		})
	}
}
