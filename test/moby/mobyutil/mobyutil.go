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

// Package mobyutil provides helpers to run dockerd inside a container.
package mobyutil

import (
	"context"
	"fmt"
	"time"

	"gvisor.dev/gvisor/pkg/test/dockerutil"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/test/benchmarks/harness"
)

// DockerInGvisorCapabilities returns the Linux capabilities required to run
// dockerd inside a gVisor sandbox.
func DockerInGvisorCapabilities() []string {
	return []string{
		"audit_write",
		"chown",
		"dac_override",
		"fowner",
		"fsetid",
		"kill",
		"mknod",
		"net_admin",
		"net_bind_service",
		"net_raw",
		"setfcap",
		"setgid",
		"setpcap",
		"setuid",
		"sys_admin",
		"sys_chroot",
		"sys_ptrace",
	}
}

const (
	cleanupTimeout = 30 * time.Second
	dockerdTimeout = time.Minute
)

// WaitForDockerd polls `docker info` inside d until the dockerd running in
// the container is ready to serve requests, or until dockerdTimeout passes.
func WaitForDockerd(ctx context.Context, d *dockerutil.Container) error {
	pollCtx, cancel := context.WithTimeout(ctx, dockerdTimeout)
	defer cancel()
	// The last attempt is often cut off by the deadline and has no output, so
	// keep the last output that is not empty.
	var lastOutput string
	if err := testutil.PollContext(pollCtx, func() error {
		out, err := d.Exec(pollCtx, dockerutil.ExecOpts{}, "docker", "info")
		if out != "" {
			lastOutput = out
		}
		return err
	}); err != nil {
		return fmt.Errorf("docker info: %w, last output: %q", err, lastOutput)
	}
	return nil
}

func detachedContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// CleanUpContainer tears down c with a detached, bounded context so cleanup
// still succeeds when ctx is already canceled or expired.
func CleanUpContainer(ctx context.Context, c *dockerutil.Container) {
	cleanCtx, cancel := detachedContext(ctx)
	defer cancel()
	c.CleanUp(cleanCtx)
}

// StartContainer spawns a moby container with dockerd running on tmpfs and
// waits until the inner daemon is ready.
func StartContainer(ctx context.Context, logger testutil.Logger, machine harness.Machine, isGVisor bool) (*dockerutil.Container, error) {
	d := machine.GetContainer(ctx, logger)
	succeeded := false
	defer func() {
		if !succeeded {
			CleanUpContainer(ctx, d)
		}
	}()
	opts := dockerutil.RunOpts{
		Image:        "moby",
		Privileged:   !isGVisor,
		CapAdd:       DockerInGvisorCapabilities(),
		SecurityOpts: []string{"seccomp=unconfined"},
	}
	// Mount tmpfs on /tmp for --data-root because overlay2 cannot use the
	// container's overlay root as an upperdir for nested overlay mounts.
	// TODO: b/568428174 - Remove `-b none` when fixed.
	startScript := "mount -t tmpfs tmpfs /tmp && mkdir -p /tmp/docker-data && exec dockerd --data-root /tmp/docker-data -b none -D"
	if err := d.Spawn(ctx, opts, "sh", "-c", startScript); err != nil {
		return nil, fmt.Errorf("failed to spawn moby container: %w", err)
	}

	if err := WaitForDockerd(ctx, d); err != nil {
		logsCtx, logsCancel := detachedContext(ctx)
		defer logsCancel()
		logs, _ := d.Logs(logsCtx)
		return nil, fmt.Errorf("timeout waiting for dockerd: %w\n%s", err, logs)
	}
	succeeded = true
	return d, nil
}
