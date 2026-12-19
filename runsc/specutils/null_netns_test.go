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

package specutils

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
)

// TestOpenNullNetNSNoNamespace verifies the error of `OpenNullNetNS` if no
// network namespace is pinned at the pin path.
func TestOpenNullNetNSNoNamespace(t *testing.T) {
	for _, tc := range []struct {
		name         string
		create       func(path string) error
		wantNotExist bool
	}{
		{name: "no file", create: func(string) error { return nil }, wantNotExist: true},
		{name: "symlink to network namespace", create: func(path string) error { return os.Symlink("/proc/self/ns/net", path) }},
		{name: "FIFO", create: func(path string) error { return unix.Mkfifo(path, 0644) }},
		{name: "regular file", create: func(path string) error { return os.WriteFile(path, nil, 0644) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.Config{RootDir: t.TempDir()}
			if err := tc.create(NullNetNSPath(conf)); err != nil {
				t.Fatalf("cannot create file: %v", err)
			}
			nsFile, err := OpenNullNetNS(conf)
			if err == nil {
				_ = nsFile.Close()
			}
			if err == nil || os.IsNotExist(err) != tc.wantNotExist {
				t.Errorf("OpenNullNetNS() = %v, expected an error with os.IsNotExist = %t", err, tc.wantNotExist)
			}
		})
	}
}

// TestPinNullNetNSSymlink verifies that `PinNullNetNS` does not follow a
// symlink at the pin path.
func TestPinNullNetNSSymlink(t *testing.T) {
	conf := &config.Config{RootDir: t.TempDir()}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Symlink(target, NullNetNSPath(conf)); err != nil {
		t.Fatalf("cannot create symlink: %v", err)
	}
	if err := PinNullNetNS(conf, os.Getpid()); err == nil {
		UnmountNullNetNS(conf.RootDir)
		t.Errorf("PinNullNetNS() succeeded, expected an error")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Errorf("PinNullNetNS() created the symlink target (lstat error: %v)", err)
	}
}

// TestNullNetNSPinned verifies `OpenNullNetNS`, `StartInNS` and
// `UnmountNullNetNS` with a pinned namespace.
func TestNullNetNSPinned(t *testing.T) {
	const envChild = "RUNSC_TEST_NULL_NETNS_PINNED"
	if os.Getenv(envChild) == "" {
		// The pin is a mount.
		// The test pins a new network namespace of its own.
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$", "-test.v")
		for _, env := range os.Environ() {
			// The subprocess must not write the test output files of this
			// process or apply test sharding.
			envName, _, _ := strings.Cut(env, "=")
			switch envName {
			case "TEST_PREMATURE_EXIT_FILE", "XML_OUTPUT_FILE", "GUNIT_OUTPUT", "TEST_TOTAL_SHARDS", "TEST_SHARD_INDEX", "TEST_SHARD_STATUS_FILE":
				continue
			}
			cmd.Env = append(cmd.Env, env)
		}
		cmd.Env = append(cmd.Env, envChild+"=1")
		cmd.SysProcAttr = &unix.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		t.Logf("test output:\n%s", out)
		if err != nil {
			t.Fatalf("subprocess failed: %v", err)
		}
		if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("subprocess did not run the test")
		}
		return
	}

	pin := func(t *testing.T) *config.Config {
		t.Helper()
		conf := &config.Config{RootDir: t.TempDir()}
		if err := PinNullNetNS(conf, os.Getpid()); err != nil {
			t.Fatalf("PinNullNetNS() failed: %v", err)
		}
		t.Cleanup(func() { UnmountNullNetNS(conf.RootDir) })
		return conf
	}

	t.Run("opens pinned namespace", func(t *testing.T) {
		conf := pin(t)
		nsFile, err := OpenNullNetNS(conf)
		if err != nil {
			t.Fatalf("OpenNullNetNS() failed: %v", err)
		}
		defer nsFile.Close()
		var got, want unix.Stat_t
		if err := unix.Fstat(int(nsFile.Fd()), &got); err != nil {
			t.Fatalf("fstat: %v", err)
		}
		if err := unix.Stat("/proc/self/ns/net", &want); err != nil {
			t.Fatalf("stat: %v", err)
		}
		if got.Ino != want.Ino {
			t.Errorf("inode of the null network namespace: got %d, expected %d", got.Ino, want.Ino)
		}
	})

	t.Run("refuses other namespace type", func(t *testing.T) {
		conf := &config.Config{RootDir: t.TempDir()}
		path := NullNetNSPath(conf)
		if err := os.WriteFile(path, nil, 0444); err != nil {
			t.Fatalf("cannot create file: %v", err)
		}
		if err := unix.Mount("/proc/self/ns/uts", path, "", unix.MS_BIND, ""); err != nil {
			t.Fatalf("cannot mount UTS namespace: %v", err)
		}
		t.Cleanup(func() { UnmountNullNetNS(conf.RootDir) })
		if f, err := OpenNullNetNS(conf); err == nil {
			_ = f.Close()
			t.Errorf("OpenNullNetNS() succeeded on a UTS namespace")
		}
	})

	t.Run("start with a second network namespace fails", func(t *testing.T) {
		conf := pin(t)
		nsFile, err := OpenNullNetNS(conf)
		if err != nil {
			t.Fatalf("OpenNullNetNS() failed: %v", err)
		}
		defer nsFile.Close()
		for _, ns := range []specs.LinuxNamespace{
			{Type: specs.NetworkNamespace},
			{Type: specs.NetworkNamespace, Path: "/proc/self/ns/net"},
		} {
			cmd := exec.Command("/proc/self/exe", "-test.run=^$")
			if err := StartInNS(cmd, []specs.LinuxNamespace{ns}, nsFile); err == nil {
				_ = cmd.Wait()
				t.Errorf("StartInNS() succeeded with network namespace %+v in `nss`", ns)
			}
		}
	})

	t.Run("start in a file that is not a network namespace fails", func(t *testing.T) {
		utsFile, err := os.Open("/proc/self/ns/uts")
		if err != nil {
			t.Fatalf("cannot open UTS namespace: %v", err)
		}
		defer utsFile.Close()
		cmd := exec.Command("/proc/self/exe", "-test.run=^$")
		if err := StartInNS(cmd, nil, utsFile); err == nil {
			t.Errorf("StartInNS() succeeded with a UTS namespace as the network namespace")
		}
		if cmd.Process != nil {
			_ = cmd.Wait()
			t.Errorf("StartInNS() started process %d", cmd.Process.Pid)
		}
	})

	t.Run("unmount does not follow symlink", func(t *testing.T) {
		conf := pin(t)
		other := &config.Config{RootDir: t.TempDir()}
		if err := os.Symlink(NullNetNSPath(conf), NullNetNSPath(other)); err != nil {
			t.Fatalf("cannot create symlink: %v", err)
		}
		UnmountNullNetNS(other.RootDir)
		f, err := OpenNullNetNS(conf)
		if err != nil {
			t.Fatalf("OpenNullNetNS() failed after UnmountNullNetNS() of a symlink to the pin: %v", err)
		}
		_ = f.Close()
	})
}
