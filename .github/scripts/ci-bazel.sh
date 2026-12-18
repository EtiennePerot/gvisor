#!/usr/bin/env bash

# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

if [[ $# -lt 2 || ( $1 != test && $1 != nondeterminism ) ||
      ( $2 != --config=remote_amd64 && $2 != --config=remote_arm64 ) ]]; then
  echo "Usage: bash .github/scripts/ci-bazel.sh {test|nondeterminism} --config=remote_{amd64|arm64} [target ...]" >&2
  exit 2
fi

mode=$1
config=$2
shift 2
if [[ $# -eq 0 ]]; then
  set -- //...
fi

# Bazel takes a single comma-separated value for each tag filter.
excluded_tags=(
  -local             # Must use the coordinator's host environment.
  -no-remote         # Target explicitly disallows remote execution and caching.
  -no-remote-exec    # Target explicitly disallows remote execution.
  -requires-kvm      # TODO: Route to executors with hardware virtualization.
  -requires-gpu      # TODO: Route to GPU executors with declared drivers.
  -requires-slimvm   # TODO: Declare the slimvm worker requirements.
  -runsc_kvm         # TODO: Route runsc KVM tests to hardware KVM executors.
  -runsc_slimvm      # TODO: Declare the slimvm worker requirements.
  -allsave           # TODO: Qualify the save/restore suite on remote workers.
  -nogo              # TODO: Move these legacy aspect checks to declared NoGo validation.
  -perf              # TODO: Run performance tests on isolated benchmark workers.
  # TODO(https://github.com/gvisor/gvisor/pull/18261): Build the plugin
  # targets in the same Bazel graph as everything else. They build only
  # with the plugin configuration, which no transition applies yet.
  -network_plugins
)
excluded_targets=(
  -//test/benchmarks/...             # TODO: Declare the workload images and benchmark workers.
  -//test/compatibility/...          # TODO: Load the compatibility images from declared archives.
  -//test/e2e/...                    # TODO: Declare the images and Docker runtime setup.
  -//test/gpu/...                    # TODO: Declare GPU images and worker capabilities.
  -//test/iptables/...               # TODO: Declare the iptables fixture and its network setup.
  -//test/kubernetes/...             # TODO: Provision a test-owned Kubernetes cluster.
  -//test/moby/...                   # TODO: Declare the Moby integration inputs and Docker daemon.
  -//test/packetdrill/...            # TODO: Declare packetdrill and the network namespace setup.
  -//test/packetimpact/...           # TODO: Declare the packetimpact images and network topology.
  -//test/root/...                   # TODO: Supply a test-owned Docker daemon and declared images.
  -//test/rtnetlink/...              # TODO: Declare iproute2 and netcat in the test runfiles.
  -//test/runtimes/...               # TODO: Load runtime images from declared archives.
  -//test/tpu/...                    # TODO: Route to executors with TPU devices.
  -//pkg/sentry/devices/nvproxy:nvproxy_driver_parity_test   # TODO: Declare the NVIDIA driver archives (gVisor #18332).
  -//runsc/sandbox:sandbox_test                              # TODO: Declare the sandbox test capabilities.

  # TODO(https://github.com/gvisor/gvisor/pull/18712): Re-enable this
  # after the test restores its network namespace only when unshare succeeds.
  # Remote workers forbid new network namespaces, so the test skips there.
  -//runsc/specutils:specutils_test
  # TODO(https://github.com/gvisor/gvisor/pull/16597): Re-enable
  # RSEQ after the fixture is built with freestanding_cc_binary.
  -//test/syscalls/linux:rseq_test
  -//test/syscalls/linux/rseq:rseq_binary
  -//test/syscalls:rseq_test_kcfi
  -//test/syscalls:rseq_test_native
  -//test/syscalls:rseq_test_runsc_ptrace
  -//test/syscalls:rseq_test_runsc_systrap_directfs
  -//test/syscalls:rseq_test_runsc_systrap_shared

  # TODO(https://github.com/gvisor/gvisor/pull/16507): Build the
  # coverage binaries with rules_go. These archives currently pull
  # in //tools:go_cover_toolchain, whose script needs host patch.
  -//debian:gvisor-release-coverage-tar-bz2
  -//debian:gvisor-release-coverage-tar-bz2_mtree
  -//debian:gvisor-release-coverage-tar-zstd
  -//debian:gvisor-release-coverage-tar-zstd_mtree
  -//debian:gvisor-release-race-coverage-tar-bz2
  -//debian:gvisor-release-race-coverage-tar-bz2_mtree
  -//debian:gvisor-release-race-coverage-tar-zstd
  -//debian:gvisor-release-race-coverage-tar-zstd_mtree
)
# Runtime failures are recorded in these invocations.
# https://app.buildbuddy.io/invocation/4f37ba7f-72cd-42b2-9c06-23a75b18b9bc
# https://app.buildbuddy.io/invocation/452969c2-2ee3-42e6-847e-68d5d1057097
# https://app.buildbuddy.io/invocation/241bd9ce-0c03-4338-86dd-1eddd24a5f41
# https://app.buildbuddy.io/invocation/301abc77-6768-4241-9be3-68a2a568780f
# https://app.buildbuddy.io/invocation/70b63763-ab4d-4d32-a3af-2663eb6009c2
runtime_failures=(
  # TODO(https://github.com/gvisor/gvisor/pull/18816): Re-enable this after
  # the metric server tests unmount runsc's null network namespace. Their
  # temporary directory cleanup fails with EBUSY.
  -//shim/tests:shim_test

  # TODO(https://github.com/gvisor/gvisor/pull/18811): Re-enable this after
  # MmapCopy sets PACKET_COPY_THRESH. Without it, Linux does not queue the
  # oversized packet, and recvfrom blocks until the test times out.
  -//test/syscalls:packet_mmap_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18808): Re-enable this after
  # the TUN tests match Linux. TUNNoPacketInfo times out after writes to an
  # interface that is down return EIO.
  -//test/syscalls:tuntap_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18728): Re-enable these
  # after the pipe and UDP exhaustion tests bound their resources. Both pipe2
  # and socket reported EMFILE.
  -//test/syscalls:pipe_test_native
  -//test/syscalls:pipe_test_runsc_ptrace
  -//test/syscalls:pipe_test_runsc_systrap_directfs
  -//test/syscalls:pipe_test_runsc_systrap_overlay
  -//test/syscalls:pipe_test_runsc_systrap_shared
  -//test/syscalls:socket_ipv4_udp_unbound_loopback_nogotsan_test_runsc_systrap_hostnet

  # TODO(https://github.com/gvisor/gvisor/pull/18820): Re-enable these after
  # the loopback tests stop waiting a fixed time for events that must happen.
  # Under full-suite load, TCPListenShutdownConnectingRead read EAGAIN where
  # it expected ECONNREFUSED. They pass in isolation.
  # https://app.buildbuddy.io/invocation/76601359-d601-493f-bb2b-29b44cb55d80
  # https://app.buildbuddy.io/invocation/89a5ed4c-9c50-49b4-a95d-3aa4a778bebb
  # https://gvisor.buildbuddy.io/invocation/fad6896c-b319-44ba-9677-10cf42945a07
  -//test/syscalls:socket_inet_loopback_test_runsc_ptrace
  -//test/syscalls:socket_inet_loopback_test_runsc_systrap_directfs
  -//test/syscalls:socket_inet_loopback_test_runsc_systrap_shared

  # TODO(https://github.com/gvisor/gvisor/pull/18827): Re-enable this
  # after a blocking read on hostinet returns EOF once the socket is shut down
  # for reading. TCPUnblockWaitOnLocalRdHUp read EAGAIN on ARM64.
  # https://gvisor.buildbuddy.io/invocation/c75c9c30-c7d5-4fe7-9165-4db8fb027f54
  -//test/syscalls:socket_inet_loopback_test_runsc_systrap_hostnet

  # TODO(https://github.com/gvisor/gvisor/pull/18522): Re-enable these after
  # the VDSO clocks stay monotonic while the calibration is refined. Soon
  # after the sandbox starts, a VDSO read and a syscall read of the clock
  # disagree by microseconds, in both directions.
  # https://app.buildbuddy.io/invocation/a9ba5c7e-1502-456d-819d-954f3765c43d
  # https://app.buildbuddy.io/invocation/fe159a4b-dfa3-4776-8e4c-ba2e8eb10e09
  -//test/syscalls:vdso_clock_gettime_test_runsc_systrap_directfs
  -//test/syscalls:vdso_clock_gettime_test_runsc_systrap_shared

  # TODO(https://github.com/gvisor/gvisor/pull/18795): Re-enable these
  # after the socket timeout tests allow for the executors' 100 and 250 Hz
  # tick rates. getsockopt returned 50 ms for a 44 ms SO_SNDTIMEO.
  -//test/syscalls:socket_domain_test_native
  -//test/syscalls:socket_ip_tcp_loopback_test_native
  -//test/syscalls:socket_ip_udp_loopback_test_native
  -//test/syscalls:socket_netlink_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18794),
  # TODO(https://github.com/gvisor/gvisor/pull/18795): Re-enable these after
  # both changes. Without the first, sendmsg with SCM_CREDENTIALS returned
  # EPERM in the runner's user namespace. Without the second, the socket
  # timeout checks fail at the executors' tick rates.
  -//test/syscalls:socket_abstract_test_native
  -//test/syscalls:socket_filesystem_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18794): Re-enable these
  # after the native test runner keeps its IDs on a dedicated kernel. As an
  # unprivileged user in a user namespace, they hit EPERM and EINVAL on
  # credential, mount and device operations, and fuse and kill time out.
  -//test/syscalls:affinity_test_native
  -//test/syscalls:capabilities_test_native
  -//test/syscalls:cgroup2_transfer_test_native  # Cgroup mount returned EPERM.
  -//test/syscalls:chown_test_native             # UID/GID changes returned EINVAL.
  -//test/syscalls:dup_test_native
  -//test/syscalls:exec_test_native
  -//test/syscalls:fuse_test_native
  -//test/syscalls:keys_test_native
  -//test/syscalls:kill_test_native
  -//test/syscalls:mknod_test_native             # mknod returned EPERM.
  -//test/syscalls:mq_test_native
  -//test/syscalls:msgqueue_test_native
  -//test/syscalls:pidfd_test_native
  -//test/syscalls:posix_acl_test_native
  -//test/syscalls:prctl_setuid_test_native
  -//test/syscalls:priority_test_native          # Priority changes returned EACCES.
  -//test/syscalls:proc_test_native              # Reading a child fd returned EIO.
  -//test/syscalls:ptrace_test_native
  -//test/syscalls:pty_root_test_native
  -//test/syscalls:rlimits_test_native
  -//test/syscalls:semaphore_test_native
  -//test/syscalls:shm_test_native
  -//test/syscalls:socket_unix_pair_test_native
  -//test/syscalls:sticky_test_native
  -//test/syscalls:uidgid_test_native
  -//test/syscalls:xattr_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18799): Re-enable this after
  # the 32-bit SYSCALL test has a readable stack. On AMD64, the process got
  # SIGSEGV.
  -//test/syscalls:32bit_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18798): Re-enable this after
  # the test passes process_vm_readv flags at full width. On AMD64, the read
  # returned EINVAL.
  -//test/syscalls:exec_binary_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18809),
  # TODO(https://github.com/gvisor/gvisor/pull/18810): Re-enable this after
  # both changes. Linux 6.18 can give a newer mount namespace a lower ID, so
  # namespace file binds returned EINVAL, and a sysfs mount outside the root
  # lets a user namespace mount sysfs where the test expected EPERM.
  -//test/syscalls:mount_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/18812): Re-enable this after
  # the test adds its IPv6 address without duplicate address detection. The
  # IPv6 bind returned EADDRNOTAVAIL in some runs.
  -//test/syscalls:network_namespace_test_native

  # TODO(https://github.com/gvisor/gvisor/pull/17568),
  # TODO(https://github.com/gvisor/gvisor/pull/18814): Re-enable this after
  # both changes. Without the first, poll reported POLLOUT on the replica
  # before the test flushed the master's input. Without the second, a
  # partial read after a poll returned EAGAIN and lost the bytes it read.
  -//test/syscalls:pty_test_native
)

if [[ $config == --config=remote_arm64 ]]; then
  # TODO(https://github.com/gvisor/gvisor/pull/18820): Re-enable this after
  # the test stops waiting a fixed time for events that must happen. Under
  # full-suite load, it missed POLLHUP after closing the writer. In 1 of 100
  # runs, a blocking open did not return in time after a writer opened.
  # https://app.buildbuddy.io/invocation/7df1d193-eb2b-48a3-9cfe-ccd704ee0f79
  # https://app.buildbuddy.io/invocation/a7a0b992-7d5b-4108-bc3c-5bd730ded9f6
  # https://app.buildbuddy.io/invocation/cc52d781-7d0e-4890-a6e5-e437e291e66c
  # https://app.buildbuddy.io/invocation/f3db5d92-1d96-4bbe-8728-bfed7a952c6a
  runtime_failures+=(-//test/syscalls:pipe_external_test_runsc_ptrace)

  # TODO(https://github.com/gvisor/gvisor/pull/18820): Re-enable these after
  # the timer tests stop expecting timer expirations and CPU time limits to
  # take effect a fixed time later. Under full-suite load,
  # PeriodicGroupDirectedSignal counted 1 signal where it expected 3, and
  # RealTimeSignalsAreNotDuplicated and the RLIMIT_CPU tests also failed.
  # https://gvisor.buildbuddy.io/invocation/fad6896c-b319-44ba-9677-10cf42945a07
  # https://app.buildbuddy.io/invocation/e06ac4ec-d1b7-4627-b6cb-a0717cb41dc3
  runtime_failures+=(
    -//test/syscalls:timers_test_runsc_ptrace
    -//test/syscalls:timers_test_runsc_systrap_directfs
    -//test/syscalls:timers_test_runsc_systrap_shared
  )

  # TODO(https://github.com/gvisor/gvisor/pull/18820): Re-enable these
  # after the socket tests stop waiting a fixed time for events that must
  # happen. Under full-suite load, test threads stalled for seconds, and
  # polls timed out before their triggers ran. Each target passed when run
  # on its own.
  # https://app.buildbuddy.io/invocation/32e97d8f-850c-4c62-b3fc-63c8f8057b54
  # https://app.buildbuddy.io/invocation/be2bee37-6284-4ec0-886d-f088f239b2a3
  # https://app.buildbuddy.io/invocation/8023f7ad-fcdb-40d0-a2c0-6ba5e2e39b43
  # https://app.buildbuddy.io/invocation/c2ae8a7a-4daa-452e-b25c-42bdb7a850a7
  runtime_failures+=(
    -//test/syscalls:socket_inet_loopback_test_native
    -//test/syscalls:socket_stream_blocking_local_test_native
    -//test/syscalls:socket_unix_stream_test_native
    -//test/syscalls:socket_unix_stream_test_runsc_systrap_directfs
  )

  # TODO(https://github.com/gvisor/gvisor/pull/18815): Re-enable this
  # after the test's remote sink retries writes. The sink drops points when
  # the socket buffer is full, and the test receives no point for syscalls
  # such as fcntl and signalfd.
  runtime_failures+=(-//test/trace:trace_test)
fi

tag_filters=$(IFS=,; echo "${excluded_tags[*]}")
# Run every action on the executors. An action that cannot run there fails
# instead of running on the workflow runner, whose system differs from the
# executors' system.
selection=("$config" "--spawn_strategy=remote" "--build_tag_filters=$tag_filters")

# TODO(https://github.com/gvisor/gvisor/pull/18762): Move this option to
# .bazelrc after tools/lint.sh runs clang-tidy as Bazel actions. With a remote
# cache, the remote repository contents cache does not put cached external
# repositories on disk, and tools/lint.sh reads clang-tidy from one, so
# Buildkite, which has a remote cache and runs tools/lint.sh, cannot use it.
startup_options=(--experimental_remote_repo_contents_cache)

if [[ $mode == nondeterminism ]]; then
  printf -v command '%q ' "${startup_options[@]}" build "${selection[@]}" "$@" \
    -- "${excluded_targets[@]}"
  exec bb detect nondeterminism --bazel_command="$command"
fi

exec bazel "${startup_options[@]}" test --test_output=errors \
  "${selection[@]}" "--test_tag_filters=$tag_filters" \
  "$@" -- "${excluded_targets[@]}" "${runtime_failures[@]}"
