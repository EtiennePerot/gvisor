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

package container

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cenkalti/backoff"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/sentry/platform/platformdesc"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
	"gvisor.dev/gvisor/runsc/sandbox"
)

func init() {
	// Force threads to run on other OS threads than the test's main thread.
	runtime.LockOSThread()
}

// fdParkingSidecars returns the FD parking sidecars of the sandbox process
// `sandboxPID`: for each PID, the files that its FDs refer to. `binaryPath` is
// the resolved path of the sidecar binary.
func fdParkingSidecars(sandboxPID int, binaryPath string) map[int][]string {
	sidecars := make(map[int][]string)
	infos, _ := filepath.Glob("/proc/[0-9]*/fdinfo/3")
	for _, info := range infos {
		data, err := os.ReadFile(info)
		if err != nil || !strings.Contains(string(data), fmt.Sprintf("\nPid:\t%d\n", sandboxPID)) {
			continue
		}
		dir := filepath.Dir(filepath.Dir(info))
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil || strings.TrimSuffix(exe, " (deleted)") != binaryPath {
			continue
		}
		entries, err := os.ReadDir(filepath.Join(dir, "fd"))
		if err != nil {
			continue
		}
		var files []string
		for _, entry := range entries {
			if file, err := os.Readlink(filepath.Join(dir, "fd", entry.Name())); err == nil {
				files = append(files, file)
			}
		}
		pid, err := strconv.Atoi(filepath.Base(dir))
		if err != nil {
			continue
		}
		sidecars[pid] = files
	}
	return sidecars
}

// vmFDs returns the FDs of the process `pid` that refer to KVM VMs.
func vmFDs(pid int) []int {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, _ := os.ReadDir(dir)
	var fds []int
	for _, entry := range entries {
		if file, err := os.Readlink(filepath.Join(dir, entry.Name())); err == nil && file == "anon_inode:kvm-vm" {
			if fd, err := strconv.Atoi(entry.Name()); err == nil {
				fds = append(fds, fd)
			}
		}
	}
	return fds
}

// holdsVMsOf checks that the process `holderPid` has an FD for each KVM VM
// that the process `refPid` has.
func holdsVMsOf(holderPid, refPid int) error {
	vms := vmFDs(refPid)
	if len(vms) == 0 {
		return fmt.Errorf("process %d has no VM FD", refPid)
	}
	for _, vm := range vms {
		held := false
		for _, fd := range vmFDs(holderPid) {
			const kcmpFile = 0 // KCMP_FILE.
			same, _, errno := unix.Syscall6(unix.SYS_KCMP, uintptr(refPid), uintptr(holderPid), kcmpFile, uintptr(vm), uintptr(fd), 0)
			if errno != 0 {
				return &backoff.PermanentError{Err: fmt.Errorf("cannot compare files: %w", errno)}
			}
			if same == 0 {
				held = true
			}
		}
		if !held {
			return fmt.Errorf("process %d holds VM FDs %v, none is the VM FD %d of process %d", holderPid, vmFDs(holderPid), vm, refPid)
		}
	}
	return nil
}

// TestFDParkingSidecar checks that the FD parking sidecar of a sandbox holds
// the packet sockets of the sandbox's network links and the files that the
// platform parks, after a start and after a restore, and that it exits once
// the sandbox is gone.
func TestFDParkingSidecar(t *testing.T) {
	binary, err := gvisorbinaries.FDParking.Path()
	if err != nil {
		t.Fatalf("cannot find the sidecar binary: %v", err)
	}
	resolvedBinary, err := filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatalf("cannot resolve the sidecar binary %q: %v", binary, err)
	}
	// addLink makes a link with an address in the network namespace of the
	// calling thread.
	// `runsc` removes the address when a sandbox takes the link.
	addLink := func(t *testing.T) {
		t.Helper()
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "parked0"}, PeerName: "parked1"}
		if old, err := netlink.LinkByName(veth.Name); err == nil {
			netlink.LinkDel(old)
		}
		if err := netlink.LinkAdd(veth); err != nil {
			if errors.Is(err, unix.EPERM) && !testutil.TestEnvSupportsNetAdmin {
				t.Skipf("cannot create veth pair: %v", err)
			}
			t.Fatalf("cannot create veth pair: %v", err)
		}
		ip := netip.MustParseAddr("192.0.2.1")
		addr := &netlink.Addr{IPNet: &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(24, ip.BitLen())}}
		if err := netlink.AddrAdd(veth, addr); err != nil {
			t.Fatalf("cannot add address: %v", err)
		}
		if err := netlink.LinkSetUp(veth); err != nil {
			t.Fatalf("cannot set link up: %v", err)
		}
	}
	// checkHeld checks that the sidecar of `cont` holds every packet socket
	// of the network namespace and, if `vms` is true, every KVM VM of the
	// sandbox too. Returns the sidecar PID.
	checkHeld := func(t *testing.T, cont *Container, vms bool) int {
		t.Helper()
		sandboxPID := cont.Sandbox.Pid.Load()
		// Columns: sk RefCnt Type Proto Iface R Rmem User Inode.
		packet, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/packet", sandboxPID))
		if err != nil {
			t.Fatalf("cannot list packet sockets: %v", err)
		}
		var sockets []string
		for _, socket := range strings.Split(strings.TrimSpace(string(packet)), "\n")[1:] {
			fields := strings.Fields(socket)
			sockets = append(sockets, fmt.Sprintf("socket:[%s]", fields[len(fields)-1]))
		}
		if len(sockets) == 0 {
			t.Fatalf("sandbox has no packet socket")
		}
		// The test process stands in for `runsc`, so it should keep none of them to
		// mimic `runsc` behavior.
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatalf("cannot list own FDs: %v", err)
		}
		for _, entry := range entries {
			if file, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name())); err == nil && slices.Contains(sockets, file) {
				t.Errorf("this process still holds %s at FD %s", file, entry.Name())
			}
		}
		var sidecar int
		// The files that the Sentry sends can arrive after the start.
		if err := testutil.Poll(func() error {
			sidecars := fdParkingSidecars(sandboxPID, resolvedBinary)
			if len(sidecars) != 1 {
				return &backoff.PermanentError{Err: fmt.Errorf("sandbox has %d FD parking sidecars, expected 1", len(sidecars))}
			}
			for pid, files := range sidecars {
				sidecar = pid
				for _, socket := range sockets {
					if !slices.Contains(files, socket) {
						return &backoff.PermanentError{Err: fmt.Errorf("FD parking sidecar holds %q, expected %s among them", files, socket)}
					}
				}
			}
			if !vms {
				return nil
			}
			return holdsVMsOf(sidecar, sandboxPID)
		}, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		return sidecar
	}
	// checkGone checks that the sidecar `pid` exits.
	checkGone := func(t *testing.T, pid int) {
		t.Helper()
		if err := testutil.Poll(func() error {
			if _, err := os.Stat(fmt.Sprintf("/proc/%d/fd", pid)); err == nil {
				return fmt.Errorf("FD parking sidecar %d still runs", pid)
			}
			return nil
		}, 30*time.Second); err != nil {
			t.Fatal(err)
		}
	}

	for name, conf := range configs(t, true /* noOverlay */) {
		t.Run(name, func(t *testing.T) {
			// The sandboxes use a new network namespace, so lock this thread.
			runtime.LockOSThread()
			if unix.Gettid() == os.Getpid() {
				t.Fatalf("test runs on the main thread of the process")
			}
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				t.Fatalf("cannot create network namespace: %v", err)
			}
			netNSPath := fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())

			desc, err := platformdesc.Lookup(conf.Platform)
			if err != nil {
				t.Fatalf("error looking up platform: %v", err)
			}
			conf.Network = config.NetworkSandbox
			spec := testutil.NewSpecWithArgs("sleep", "1000")
			spec.Linux = &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: specs.NetworkNamespace, Path: netNSPath}}}
			_, bundleDir, cleanup, err := testutil.SetupContainer(spec, conf)
			if err != nil {
				t.Fatalf("error setting up container: %v", err)
			}
			defer cleanup()
			imageDir, err := os.MkdirTemp(testutil.TmpDir(), "checkpoint")
			if err != nil {
				t.Fatalf("error creating checkpoint directory: %v", err)
			}
			defer os.RemoveAll(imageDir)

			addLink(t)
			cont, err := New(conf, Args{
				ID:        testutil.RandomContainerID(),
				Spec:      spec,
				BundleDir: bundleDir,
			})
			if err != nil {
				t.Fatalf("error creating container: %v", err)
			}
			defer cont.Destroy()
			if err := cont.Start(conf); err != nil {
				t.Fatalf("error starting container: %v", err)
			}
			sidecar := checkHeld(t, cont, desc.Requirements.ParkedFDPredicate != "")
			if err := cont.Checkpoint(conf, imageDir, sandbox.CheckpointOpts{Compression: statefile.CompressionLevelDefault}); err != nil {
				t.Fatalf("error checkpointing container: %v", err)
			}
			if err := cont.Destroy(); err != nil {
				t.Fatalf("error destroying container: %v", err)
			}
			checkGone(t, sidecar)

			addLink(t)
			restored, err := New(conf, Args{
				ID:        testutil.RandomContainerID(),
				Spec:      spec,
				BundleDir: bundleDir,
			})
			if err != nil {
				t.Fatalf("error creating container: %v", err)
			}
			defer restored.Destroy()
			if err := restored.Restore(conf, imageDir, sandbox.DirectIOOff, false /* background */, nil /* networkArgs */); err != nil {
				t.Fatalf("error restoring container: %v", err)
			}
			sidecar = checkHeld(t, restored, desc.Requirements.ParkedFDPredicate != "")
			if err := restored.Destroy(); err != nil {
				t.Fatalf("error destroying container: %v", err)
			}
			checkGone(t, sidecar)
		})
	}
}
