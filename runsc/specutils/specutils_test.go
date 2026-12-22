// Copyright 2018 The gVisor Authors.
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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
)

func init() {
	// Pin main to the initial thread so tests that lock an OS thread run on
	// non-leader threads.
	runtime.LockOSThread()
}

const testProcessEnv = "SPECUTILS_TEST_PROCESS"

func TestMain(m *testing.M) {
	switch os.Getenv(testProcessEnv) {
	case "exit":
		os.Exit(0)
	case "pause":
		for {
			if err := unix.Pause(); err != unix.EINTR {
				fmt.Fprintf(os.Stderr, "unix.Pause() = %v, want EINTR\n", err)
				os.Exit(1)
			}
		}
	}
	os.Exit(m.Run())
}

// testProcess runs this test binary as a child that exits or waits to be killed.
func testProcess(mode string) *exec.Cmd {
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), testProcessEnv+"="+mode)
	cmd.Stderr = os.Stderr
	return cmd
}

func TestFixConfigBundleValidation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		wantErr     string
	}{
		{
			name: "flag annotation overrides incompatible bundle",
			annotations: map[string]string{
				"dev.gvisor.bundle.experimental-high-performance": "true",
				"dev.gvisor.flag.overlay2":                        "none",
			},
		},
		{
			name: "incompatible bundle without override",
			annotations: map[string]string{
				"dev.gvisor.bundle.experimental-high-performance": "true",
			},
			wantErr: "overlay flag is incompatible with shared file access for rootfs",
		},
		{
			name: "flag annotation leaves configuration invalid",
			annotations: map[string]string{
				"dev.gvisor.bundle.experimental-high-performance": "true",
				"dev.gvisor.flag.overlay2":                        "root:memory",
			},
			wantErr: "overlay flag is incompatible with shared file access for rootfs",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flagSet := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
			config.RegisterFlags(flagSet)
			if err := flagSet.Parse([]string{"--file-access=shared", "--overlay2=none"}); err != nil {
				t.Fatal(err)
			}
			conf, err := config.NewFromFlags(flagSet)
			if err != nil {
				t.Fatal(err)
			}
			oldFlags := flag.CommandLine
			flag.CommandLine = flagSet
			t.Cleanup(func() { flag.CommandLine = oldFlags })

			if err := FixConfig(conf, &specs.Spec{Annotations: tc.annotations}); tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("FixConfig() got error %v, want %q", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("FixConfig() failed: %v", err)
				}
				if got := conf.Overlay2.String(); got != "none" {
					t.Errorf("overlay2 = %q, want none", got)
				}
			}
		})
	}
}

func TestIsProcessRunning(t *testing.T) {
	for _, tc := range []struct {
		pid  int
		want bool
	}{
		{pid: 0, want: false},
		{pid: -1, want: false},
		{pid: os.Getpid(), want: true},
	} {
		if got, err := IsProcessRunning(tc.pid, 0); err != nil || got != tc.want {
			t.Errorf("IsProcessRunning(%d) = (%t, %v), want (%t, nil)", tc.pid, got, err, tc.want)
		}
	}

	cmd := testProcess("exit")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	pid := cmd.Process.Pid
	// Wait for exit without reaping the child so the zombie remains observable.
	_, _, err := RetryEintr(func() (uintptr, uintptr, error) {
		_, _, errno := unix.Syscall6(unix.SYS_WAITID, unix.P_PID, uintptr(pid), 0, unix.WEXITED|unix.WNOWAIT, 0, 0)
		if errno != 0 {
			return 0, 0, errno
		}
		return 0, 0, nil
	})
	if err != nil {
		t.Fatalf("waitid(%d): %v", pid, err)
	}
	if got, err := IsProcessRunning(pid, 0); err != nil || got {
		t.Errorf("IsProcessRunning(%d) for zombie = (%t, %v), want (false, nil)", pid, got, err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if got, err := IsProcessRunning(pid, 0); err != nil || got {
		t.Errorf("IsProcessRunning(%d) after reaping = (%t, %v), want (false, nil)", pid, got, err)
	}
}

func TestWaitForReadyHappy(t *testing.T) {
	cmd := testProcess("pause")
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start() failed, err: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	var count int
	err := WaitForReady(cmd.Process.Pid, 5*time.Second, func() (bool, error) {
		if count < 3 {
			count++
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		t.Errorf("ProcessWaitReady got: %v, expected: nil", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Errorf("cmd.ProcessKill(): %v", err)
	}
}

func TestWaitForReadyFail(t *testing.T) {
	cmd := testProcess("pause")
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start() failed, err: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	var count int
	err := WaitForReady(cmd.Process.Pid, 5*time.Second, func() (bool, error) {
		if count < 3 {
			count++
			return false, nil
		}
		return false, fmt.Errorf("fake error")
	})
	if err == nil {
		t.Errorf("ProcessWaitReady got: nil, expected: error")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Errorf("cmd.ProcessKill(): %v", err)
	}
}

func TestWaitForReadyNotRunning(t *testing.T) {
	cmd := testProcess("exit")
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start() failed, err: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	err := WaitForReady(cmd.Process.Pid, 5*time.Second, func() (bool, error) {
		return false, nil
	})
	if err != nil && !strings.Contains(err.Error(), "terminated") {
		t.Errorf("ProcessWaitReady got: %v, expected: process terminated", err)
	}
	if err == nil {
		t.Errorf("ProcessWaitReady incorrectly succeeded")
	}
}

func TestWaitForReadyTimeout(t *testing.T) {
	cmd := testProcess("pause")
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start() failed, err: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	err := WaitForReady(cmd.Process.Pid, 50*time.Millisecond, func() (bool, error) {
		return false, nil
	})
	if err == nil || !strings.Contains(err.Error(), "not running yet") {
		t.Errorf("ProcessWaitReady got: %v, expected: not running yet", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Errorf("cmd.ProcessKill(): %v", err)
	}
}

func TestSpecInvalid(t *testing.T) {
	for _, test := range []struct {
		name            string
		spec            specs.Spec
		conf            config.Config
		noRootContainer bool
		error           string
	}{
		{
			name: "valid",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Mounts: []specs.Mount{
					{
						Source:      "src",
						Destination: "/dst",
					},
				},
			},
			error: "",
		},
		{
			name: "valid+warning",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
					// This is normally set by docker and will just cause warnings to be logged.
					ApparmorProfile: "someprofile",
				},
				// This is normally set by docker and will just cause warnings to be logged.
				Linux: &specs.Linux{Seccomp: &specs.LinuxSeccomp{}},
			},
			error: "",
		},
		{
			name: "valid with no uts namespace",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Linux: &specs.Linux{
					Namespaces: []specs.LinuxNamespace{
						{Type: specs.PIDNamespace},
					},
				},
			},
			error: "",
		},
		{
			name: "valid with new uts namespace",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Linux: &specs.Linux{
					Namespaces: []specs.LinuxNamespace{
						{Type: specs.UTSNamespace},
					},
				},
			},
			error: "",
		},
		{
			name: "host uts namespace",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Linux: &specs.Linux{
					Namespaces: []specs.LinuxNamespace{
						{Type: specs.UTSNamespace, Path: "/proc/1/ns/uts"},
					},
				},
			},
			error: "joining UTS namespace",
		},
		{
			name: "pinned uts namespace ignored when policy is ignore",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Linux: &specs.Linux{
					Namespaces: []specs.LinuxNamespace{
						{Type: specs.UTSNamespace, Path: "/var/run/utsns/pod-123"},
					},
				},
			},
			conf: config.Config{
				UTSNamespacePolicy: config.UTSNamespacePolicyIgnore,
			},
			error: "",
		},
		{
			name: "subcontainer with sandbox uts namespace",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Annotations: map[string]string{
					ContainerdContainerTypeAnnotation: ContainerdContainerTypeContainer,
					ContainerdSandboxIDAnnotation:     "sandbox-123",
				},
				Linux: &specs.Linux{
					Namespaces: []specs.LinuxNamespace{
						{Type: specs.UTSNamespace, Path: "/proc/1234/ns/uts"},
					},
				},
			},
			error: "",
		},
		{
			name: "no root",
			spec: specs.Spec{
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
			},
			error: "must be defined",
		},
		{
			name: "empty root",
			spec: specs.Spec{
				Root: &specs.Root{},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
			},
			error: "must be defined",
		},
		{
			name: "no process",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
			},
			error: "must be defined",
		},
		{
			name: "empty args",
			spec: specs.Spec{
				Root:    &specs.Root{Path: "/"},
				Process: &specs.Process{},
			},
			error: "must be defined",
		},
		{
			name: "selinux",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args:         []string{"/bin/true"},
					SelinuxLabel: "somelabel",
				},
			},
			error: "is not supported",
		},
		{
			name: "solaris",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Solaris: &specs.Solaris{},
			},
			error: "is not supported",
		},
		{
			name: "windows",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Windows: &specs.Windows{},
			},
			error: "is not supported",
		},
		{
			name: "relative mount destination",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Mounts: []specs.Mount{
					{
						Source:      "src",
						Destination: "dst",
					},
				},
			},
			error: "must be an absolute path",
		},
		{
			name: "invalid mount option",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Mounts: []specs.Mount{
					{
						Source:      "/src",
						Destination: "/dst",
						Type:        "bind",
						Options:     []string{"shared"},
					},
				},
			},
			error: "is not supported",
		},
		{
			name: "invalid rootfs propagation",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Linux: &specs.Linux{
					RootfsPropagation: "foo",
				},
			},
			error: "root mount propagation option must specify private or slave",
		},
		{
			name: "valid rootfs tar upper path",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Annotations: map[string]string{
					AnnotationRootfsUpperTar: "foo",
				},
			},
			conf: config.Config{
				AllowRootfsTarAnnotation: true,
			},
			error: "",
		},
		{
			name: "invalid rootfs tar upper path",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Annotations: map[string]string{
					AnnotationRootfsUpperTar: "foo",
				},
			},
			conf: config.Config{
				AllowRootfsTarAnnotation: false,
			},
			error: "rootfs tar annotation is disabled, use --allow-rootfs-tar-annotation to enable it",
		},
		{
			name: "readonly rootfs with tar upper annotation enabled",
			spec: specs.Spec{
				Root: &specs.Root{
					Readonly: true,
					Path:     "/",
				},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Annotations: map[string]string{
					AnnotationRootfsUpperTar: "foo",
				},
			},
			conf: config.Config{
				AllowRootfsTarAnnotation: true,
			},
			error: "rootfs tar upper path is set but rootfs is readonly",
		},
		{
			name: "empty product name",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
				Annotations: map[string]string{
					AnnotationProductName: "",
				},
			},
			error: "annotation dev.gvisor.dmi.product-name must not be empty",
		},
		{
			name: "sandbox spec",
			spec: specs.Spec{
				Hostname: "pod",
				Linux: &specs.Linux{
					CgroupsPath: "/kubepods/pod123",
					Namespaces: []specs.LinuxNamespace{
						{Type: specs.NetworkNamespace, Path: "/var/run/netns/cni-1"},
					},
				},
			},
			noRootContainer: true,
			error:           "",
		},
		{
			name: "sandbox spec with process",
			spec: specs.Spec{
				Process: &specs.Process{
					Args: []string{"/bin/true"},
				},
			},
			noRootContainer: true,
			error:           "Spec.Process must not be defined",
		},
		{
			name: "sandbox spec with root",
			spec: specs.Spec{
				Root: &specs.Root{Path: "/"},
			},
			noRootContainer: true,
			error:           "Spec.Root must not be defined",
		},
		{
			name: "sandbox spec still validates mounts",
			spec: specs.Spec{
				Mounts: []specs.Mount{
					{
						Source:      "src",
						Destination: "dst", // Not absolute.
					},
				},
			},
			noRootContainer: true,
			error:           "Mount.Destination must be an absolute path",
		},
		{
			name: "sandbox spec rejects unsupported fields",
			spec: specs.Spec{
				Windows: &specs.Windows{},
			},
			noRootContainer: true,
			error:           "Spec.Windows is not supported",
		},
	} {
		err := ValidateSpec(&test.spec, &test.conf, test.noRootContainer)
		if len(test.error) == 0 {
			if err != nil {
				t.Errorf("ValidateSpec(%q) failed, err: %v", test.name, err)
			}
		} else {
			if err == nil || !strings.Contains(err.Error(), test.error) {
				t.Errorf("ValidateSpec(%q) wrong error, got: %v, want: .*%s.*", test.name, err, test.error)
			}
		}
	}
}

func TestSeccomp(t *testing.T) {
	const containerName = "cont1"
	for _, tc := range []struct {
		name           string
		spec           specs.Spec
		seccompPresent bool
	}{
		{
			name:           "seccomp set",
			seccompPresent: true,
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: containerName,
				},
				Linux: &specs.Linux{
					Seccomp: &specs.LinuxSeccomp{},
				},
			},
		},
		{
			name:           "another container",
			seccompPresent: true,
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: containerName,
					annotationSeccomp + "cont2":       annotationSeccompRuntimeDefault,
				},
				Linux: &specs.Linux{
					Seccomp: &specs.LinuxSeccomp{},
				},
			},
		},
		{
			name:           "not RuntimeDefault",
			seccompPresent: true,
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: containerName,
					annotationSeccomp + containerName: "foobar",
				},
				Linux: &specs.Linux{
					Seccomp: &specs.LinuxSeccomp{},
				},
			},
		},
		{
			name:           "not RuntimeDefault many names",
			seccompPresent: true,
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: containerName,
					annotationSeccomp + containerName: "foobar",
					annotationSeccomp + "cont2":       annotationSeccompRuntimeDefault,
				},
				Linux: &specs.Linux{
					Seccomp: &specs.LinuxSeccomp{},
				},
			},
		},
		{
			name: "remove",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: containerName,
					annotationSeccomp + containerName: annotationSeccompRuntimeDefault,
				},
				Linux: &specs.Linux{
					Seccomp: &specs.LinuxSeccomp{},
				},
			},
		},
		{
			name: "remove many names",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: containerName,
					annotationSeccomp + containerName: annotationSeccompRuntimeDefault,
					annotationSeccomp + "cont2":       "foobar",
				},
				Linux: &specs.Linux{
					Seccomp: &specs.LinuxSeccomp{},
				},
			},
		},
		{
			name: "remap does not affect seccomp",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:  containerName,
					annotationSeccomp + containerName:  annotationSeccompRuntimeDefault,
					annotationContainerNameRemap + "1": containerName + "=another",
				},
				Linux: &specs.Linux{
					Seccomp: &specs.LinuxSeccomp{},
				},
			},
		},
		{
			name: "remove-nonexistent",
			spec: specs.Spec{
				Annotations: map[string]string{
					annotationSeccomp + containerName: annotationSeccompRuntimeDefault,
				},
			},
		},
		{
			name: "empty",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.spec.Root = &specs.Root{}
			fixSpec(&tc.spec, "", nil)
			if tc.seccompPresent {
				if tc.spec.Linux == nil || tc.spec.Linux.Seccomp == nil {
					t.Errorf("seccomp is not in the spec: %+v", tc.spec)
				}
			} else if tc.spec.Linux != nil && tc.spec.Linux.Seccomp != nil {
				t.Errorf("seccomp is in the spec: %+v", tc.spec)
			}
		})
	}
}

func TestNvidiaDriverCapabilities(t *testing.T) {
	testAllowedCapsFlag := "utility,compute,graphics"
	testAllowedCaps, _, err := nvconf.DriverCapsFromString(testAllowedCapsFlag)
	if err != nil {
		t.Fatalf("nvconf.DriverCapsFromString(%q) failed: %v", testAllowedCapsFlag, err)
	}
	for _, tc := range []struct {
		name        string
		allowedCaps string
		wantAllowed nvconf.DriverCaps // Capabilities allowed at the sandbox configuration level.
		noEnv       bool              // If true, no env variable is set.
		envCaps     string
		legacy      bool
		wantActual  nvconf.DriverCaps // Capabilities allowed for the container.
	}{
		{
			name:        "unspecified",
			allowedCaps: testAllowedCapsFlag,
			wantAllowed: testAllowedCaps,
			noEnv:       true,
			wantActual:  nvconf.DefaultDriverCaps,
		},
		{
			name:        "unspecified-legacy",
			allowedCaps: testAllowedCapsFlag,
			wantAllowed: testAllowedCaps,
			noEnv:       true,
			legacy:      true,
			wantActual:  testAllowedCaps,
		},
		{
			name:        "empty",
			allowedCaps: testAllowedCapsFlag,
			wantAllowed: testAllowedCaps,
			envCaps:     "",
			wantActual:  nvconf.DefaultDriverCaps,
		},
		{
			name:        "empty-legacy",
			allowedCaps: testAllowedCapsFlag,
			wantAllowed: testAllowedCaps,
			envCaps:     "",
			legacy:      true,
			wantActual:  nvconf.DefaultDriverCaps,
		},
		{
			name:        "compute",
			allowedCaps: testAllowedCapsFlag,
			wantAllowed: testAllowedCaps,
			envCaps:     nvconf.CapCompute.String(),
			wantActual:  nvconf.CapCompute,
		},
		{
			name:        "utility,graphics-legacy",
			allowedCaps: testAllowedCapsFlag,
			wantAllowed: testAllowedCaps,
			envCaps:     (nvconf.CapUtility | nvconf.CapGraphics).String(),
			legacy:      true,
			wantActual:  nvconf.CapUtility | nvconf.CapGraphics,
		},
		{
			name:        "all",
			allowedCaps: testAllowedCapsFlag,
			wantAllowed: testAllowedCaps,
			envCaps:     nvconf.AllCapabilitiesName,
			wantActual:  testAllowedCaps,
		},
		{
			name:        "all-all",
			allowedCaps: nvconf.AllCapabilitiesName,
			wantAllowed: nvconf.AllContainerDriverCaps,
			envCaps:     nvconf.AllCapabilitiesName,
			wantActual:  nvconf.AllContainerDriverCaps,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := config.Config{NVProxyAllowedDriverCapabilities: tc.allowedCaps}
			allowed, err := NVProxyDriverCapsAllowed(&conf)
			if err != nil {
				t.Errorf("NVProxyDriverCapsAllowed() failed, err: %v", err)
			}
			if allowed != tc.wantAllowed {
				t.Fatalf("NVProxyDriverCapsAllowed() got: %v, want: %v", allowed, tc.wantAllowed)
			}
			var env []string
			if tc.legacy {
				env = append(env, fmt.Sprintf("%s=%s", cudaVersionEnv, "10.2.89"))
			}
			if tc.envCaps != "" || !tc.noEnv {
				env = append(env, fmt.Sprintf("%s=%s", nvidiaDriverCapsEnv, tc.envCaps))
			}
			spec := specs.Spec{Process: &specs.Process{Env: env}}
			got, err := NVProxyDriverCapsFromEnv(&spec, &conf)
			if err != nil {
				t.Errorf("NVProxyDriverCapsFromEnv() failed, err: %v", err)
			}
			if got != tc.wantActual {
				t.Errorf("NVProxyDriverCapsFromEnv() got: %v, want: %v", got, tc.wantActual)
			}
			// Check invariant: `got` must always be a subset of `allowed`.
			if gotButNotAllowed := got & ^allowed; gotButNotAllowed != 0 {
				t.Errorf("caps from env (%v) is not a subset of allowed caps (%v); diff: %v", got, allowed, gotButNotAllowed)
			}
		})
	}
}

func TestRootfsUpperTarPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec specs.Spec
		want string
	}{
		{
			name: "no annotation",
			spec: specs.Spec{},
			want: "",
		},
		{
			name: "no gvisor tar rootfs upper annotation",
			spec: specs.Spec{
				Annotations: map[string]string{
					"dev.gvisor": "123",
				},
			},
			want: "",
		},
		{
			name: "get gvisor tar rootfs upper annotation",
			spec: specs.Spec{
				Annotations: map[string]string{
					AnnotationRootfsUpperTar: "123",
				},
			},
			want: "123",
		},
		{
			name: "container specific rootfs upper annotation",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:       "cont",
					AnnotationRootfsUpperTar + "." + "cont": "456",
				},
			},
			want: "456",
		},
		{
			name: "container specific rootfs upper annotation with remap",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:       "cont-123",
					annotationContainerNameRemap + "1":      "cont-123=cont",
					AnnotationRootfsUpperTar + "." + "cont": "789",
				},
			},
			want: "789",
		},
		{
			name: "no fallback when other container-specific annotation exists",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:        "cont",
					AnnotationRootfsUpperTar + "." + "other": "should-not-be-used",
					AnnotationRootfsUpperTar:                 "base",
				},
			},
			want: "",
		},
		{
			name: "container specific takes priority over base",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:       "cont",
					AnnotationRootfsUpperTar:                "base-path",
					AnnotationRootfsUpperTar + "." + "cont": "specific-path",
				},
			},
			want: "specific-path",
		},
		{
			name: "empty container name falls back to base",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: "",
					AnnotationRootfsUpperTar:          "base-path",
				},
			},
			want: "base-path",
		},
		{
			name: "container name set but no matching annotation",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: "cont",
					AnnotationRootfsUpperTar:          "base-path",
				},
			},
			want: "",
		},
		{
			name: "CRI sandbox without container name returns empty",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerTypeAnnotation: ContainerdContainerTypeSandbox,
					AnnotationRootfsUpperTar:          "base-path",
				},
			},
			want: "",
		},
		{
			name: "CRI container without container name returns empty",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerTypeAnnotation: ContainerdContainerTypeContainer,
					AnnotationRootfsUpperTar:          "base-path",
				},
			},
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := RootfsTarUpperPath(&tc.spec)
			if got != tc.want {
				t.Errorf("RootfsUpperTarFD() got: %v, want: %v", got, tc.want)
			}
		})
	}
}

func TestProductName(t *testing.T) {
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		want        string
		wantErr     bool
	}{
		{
			name: "unset",
		},
		{
			name:        "set",
			annotations: map[string]string{AnnotationProductName: "Test Product"},
			want:        "Test Product",
		},
		{
			name:        "surrounding spaces kept",
			annotations: map[string]string{AnnotationProductName: " Test Product "},
			want:        " Test Product ",
		},
		{
			name:        "empty",
			annotations: map[string]string{AnnotationProductName: ""},
			wantErr:     true,
		},
		{
			name:        "only spaces",
			annotations: map[string]string{AnnotationProductName: "   "},
			wantErr:     true,
		},
		{
			name:        "NUL",
			annotations: map[string]string{AnnotationProductName: "Test\x00Product"},
			wantErr:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ProductName(&specs.Spec{Annotations: tc.annotations})
			if (err != nil) != tc.wantErr {
				t.Fatalf("ProductName() error = %v, wantErr = %t", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("ProductName() = %q, want %q", got, tc.want)
			}
		})
	}
	if got, err := ProductName(nil); got != "" || err != nil {
		t.Errorf("ProductName(nil) = %q, %v, want \"\", nil", got, err)
	}
}

func TestIsProcFDPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want bool
	}{
		{name: "proc-self-fd", path: "/proc/self/fd/3", want: true},
		{name: "proc-thread-self-fd", path: "/proc/thread-self/fd/4", want: true},
		{name: "dev-fd", path: "/dev/fd/5", want: true},
		{name: "empty-fd", path: "/proc/self/fd/", want: false},
		{name: "non-numeric", path: "/proc/self/fd/abc", want: false},
		{name: "path-traversal", path: "/proc/self/fd/../etc/passwd", want: false},
		{name: "overflow", path: "/proc/self/fd/2147483648", want: false},
		{name: "negative", path: "/proc/self/fd/-1", want: false},
		{name: "regular-tar", path: "/tmp/upper.tar", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsProcFDPath(tc.path); got != tc.want {
				t.Errorf("IsProcFDPath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestContainerName(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec specs.Spec
		want string
	}{
		{
			name: "no-name",
			spec: specs.Spec{},
			want: "",
		},
		{
			name: "container-name",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation: "cont",
				},
			},
			want: "cont",
		},
		{
			name: "remap",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:  "cont-123",
					annotationContainerNameRemap + "1": "cont-123=cont",
				},
			},
			want: "cont",
		},
		{
			name: "remap-not-found",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:  "cont",
					annotationContainerNameRemap + "1": "another-123=another",
				},
			},
			want: "cont",
		},
		{
			name: "remap-invalid",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:  "cont",
					annotationContainerNameRemap + "1": "another-123",
				},
			},
			want: "cont",
		},
		{
			name: "remap-invalid-empty",
			spec: specs.Spec{
				Annotations: map[string]string{
					ContainerdContainerNameAnnotation:  "cont",
					annotationContainerNameRemap + "1": "",
				},
			},
			want: "cont",
		},
		{
			name: "remap-empty-name",
			spec: specs.Spec{
				Annotations: map[string]string{
					annotationContainerNameRemap + "1": "cont-123=cont",
				},
			},
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ContainerName(&tc.spec)
			if got != tc.want {
				t.Errorf("ContainerName() got: %v, want: %v", got, tc.want)
			}
		})
	}
}

func TestTPUProxyEnabled(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec specs.Spec
		conf config.Config
		want bool
	}{
		{
			name: "default-false",
			spec: specs.Spec{},
			conf: config.Config{},
			want: false,
		},
		{
			name: "config-true",
			spec: specs.Spec{},
			conf: config.Config{TPUProxy: true},
			want: true,
		},
		{
			name: "annotation-true",
			spec: specs.Spec{
				Annotations: map[string]string{
					AnnotationTPU: "true",
				},
			},
			conf: config.Config{},
			want: true,
		},
		{
			name: "device-accel-true",
			spec: specs.Spec{
				Linux: &specs.Linux{
					Devices: []specs.LinuxDevice{
						{Path: "/dev/accel0"},
					},
				},
			},
			conf: config.Config{},
			want: true,
		},
		{
			name: "device-vfio-group-true",
			spec: specs.Spec{
				Linux: &specs.Linux{
					Devices: []specs.LinuxDevice{
						{Path: "/dev/vfio/12"},
					},
				},
			},
			conf: config.Config{},
			want: true,
		},
		{
			name: "device-vfio-control-false",
			spec: specs.Spec{
				Linux: &specs.Linux{
					Devices: []specs.LinuxDevice{
						{Path: "/dev/vfio/vfio"},
					},
				},
			},
			conf: config.Config{},
			want: false,
		},
		{
			name: "device-other-false",
			spec: specs.Spec{
				Linux: &specs.Linux{
					Devices: []specs.LinuxDevice{
						{Path: "/dev/null"},
					},
				},
			},
			conf: config.Config{},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := TPUProxyEnabled(&tc.spec, &tc.conf)
			if got != tc.want {
				t.Errorf("TPUProxyEnabled() got: %v, want: %v", got, tc.want)
			}
		})
	}
}

func TestValidateDevicesTPUVFIO(t *testing.T) {
	ctrl := specs.LinuxDevice{Path: "/dev/vfio/vfio", Type: "c", Major: 10, Minor: 196}
	nullDev := specs.LinuxDevice{Path: "/dev/null", Type: "c", Major: 1, Minor: 3}
	dev0 := specs.LinuxDevice{Path: "/dev/vfio/0", Type: "c", Major: 244, Minor: 0}
	dev1 := specs.LinuxDevice{Path: "/dev/vfio/1", Type: "c", Major: 244, Minor: 1}
	dev4 := specs.LinuxDevice{Path: "/dev/vfio/4", Type: "c", Major: 244, Minor: 4}

	if err := validateDevices("Devices", "c0", []specs.LinuxDevice{dev0, ctrl}, []specs.LinuxDevice{dev4, ctrl}); err != nil {
		t.Errorf("validateDevices(shifted /dev/vfio/0 -> /dev/vfio/4) failed: %v", err)
	}
	if err := validateDevices("Devices", "c0", []specs.LinuxDevice{dev0, dev1, ctrl}, []specs.LinuxDevice{dev4, ctrl}); err == nil || !strings.Contains(err.Error(), "length mismatch") {
		t.Errorf("validateDevices(total length mismatch) = %v, want length mismatch error", err)
	}
	if err := validateDevices("Devices", "c0", []specs.LinuxDevice{dev0, dev1, ctrl}, []specs.LinuxDevice{dev4, nullDev, ctrl}); err == nil {
		t.Error("validateDevices(TPU VFIO count mismatch) succeeded, want error")
	} else if !strings.Contains(err.Error(), "TPU VFIO device count mismatch") || !strings.Contains(err.Error(), "/dev/vfio/0") {
		t.Errorf("validateDevices(TPU VFIO count mismatch) = %v, want TPU VFIO count mismatch with unstripped devices", err)
	}
	if err := validateDevices("Devices", "c0", []specs.LinuxDevice{dev0, dev0, ctrl}, []specs.LinuxDevice{dev1, dev4, ctrl}); err == nil || !strings.Contains(err.Error(), "duplicate TPU VFIO device") {
		t.Errorf("validateDevices(duplicate old TPU VFIO device) = %v, want duplicate TPU VFIO device error", err)
	}
	if err := validateDevices("Devices", "c0", []specs.LinuxDevice{dev0, dev1, ctrl}, []specs.LinuxDevice{dev4, dev4, ctrl}); err == nil || !strings.Contains(err.Error(), "duplicate TPU VFIO device") {
		t.Errorf("validateDevices(duplicate new TPU VFIO device) = %v, want duplicate TPU VFIO device error", err)
	}
}

// TestCopySpec checks that spec copies hold the given spec, and that the copy
// is actually sealed (i.e. read-only).
func TestCopySpec(t *testing.T) {
	want := &specs.Spec{
		Version:  "1.0.0",
		Hostname: "test",
		Process:  &specs.Process{Args: []string{"/bin/true"}},
	}
	f, err := CopySpec(want)
	if err != nil {
		t.Fatalf("CopySpec failed: %v", err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("{}"), 0); err == nil {
		t.Errorf("writing the spec copy succeeded")
	}
	data, err := io.ReadAll(io.NewSectionReader(f, 0, math.MaxInt64))
	if err != nil {
		t.Fatalf("error reading spec copy: %v", err)
	}
	var got specs.Spec
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("error decoding spec copy: %v", err)
	}
	if !reflect.DeepEqual(&got, want) {
		t.Errorf("spec copy got %+v, want %+v", got, want)
	}
}

// TestProcessIdentity checks that process identities tell processes apart, and
// that KillProcess doesn't kill a process with a different identity but the
// same PID.
func TestProcessIdentity(t *testing.T) {
	var procs [2]*exec.Cmd
	var identities [2]uint64
	for i := range procs {
		procs[i] = testProcess("pause")
		if err := procs[i].Start(); err != nil {
			t.Fatalf("cmd.Start() failed: %v", err)
		}
		defer procs[i].Process.Kill()
		var err error
		if identities[i], err = ProcessIdentity(procs[i].Process.Pid); err != nil {
			t.Fatalf("ProcessIdentity failed: %v", err)
		}
		if identities[i] == 0 {
			t.Skip("host has no pidfs")
		}
	}
	if identities[0] == identities[1] {
		t.Errorf("two processes have the same identity %d", identities[0])
	}
	pid := procs[0].Process.Pid
	pidfd, err := OpenProcess(pid, identities[0])
	if err != nil {
		t.Errorf("OpenProcess with the process identity failed: %v", err)
	} else {
		unix.Close(pidfd)
	}
	if _, err := OpenProcess(pid, identities[1]); err != unix.ESRCH {
		t.Errorf("OpenProcess with another process identity got %v, expected ESRCH", err)
	}
	if err := KillProcess(pid, identities[1]); err != nil {
		t.Errorf("KillProcess with another process identity failed: %v", err)
	}
	if err := procs[0].Process.Signal(unix.Signal(0)); err != nil {
		t.Errorf("KillProcess with another process identity killed the process: %v", err)
	}
	if err := KillProcess(pid, identities[0]); err != nil {
		t.Errorf("KillProcess failed: %v", err)
	}
	if err := procs[0].Wait(); err == nil {
		t.Errorf("process exited cleanly, expected it to be killed")
	}
}

func TestValidateSpecForContainerOOMScoreAdj(t *testing.T) {
	newSpec := func(oomScoreAdj *int, noNewPrivileges bool) *specs.Spec {
		return &specs.Spec{
			Process: &specs.Process{
				Args:            []string{"/bin/true"},
				Cwd:             "/",
				OOMScoreAdj:     oomScoreAdj,
				NoNewPrivileges: noNewPrivileges,
			},
		}
	}
	intPtr := func(i int) *int { return &i }

	for _, tc := range []struct {
		name     string
		old, new *specs.Spec
		wantErr  bool
	}{
		{name: "same", old: newSpec(intPtr(500), false), new: newSpec(intPtr(500), false)},
		{name: "changed", old: newSpec(intPtr(500), false), new: newSpec(intPtr(900), false)},
		{name: "added", old: newSpec(nil, false), new: newSpec(intPtr(900), false)},
		{name: "removed", old: newSpec(intPtr(500), false), new: newSpec(nil, false)},
		{
			// Other fields in specs.Process must still be validated.
			name:    "other field changed",
			old:     newSpec(intPtr(500), false),
			new:     newSpec(intPtr(900), true),
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSpecForContainer(tc.old, tc.new, "test")
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Errorf("validateSpecForContainer() = %v, wantErr: %t", err, tc.wantErr)
			}
		})
	}
}

func TestValidateSpecForContainerMountAnnotationOptionsSize(t *testing.T) {
	newSpec := func(annotations map[string]string) *specs.Spec {
		return &specs.Spec{
			Process: &specs.Process{
				Args: []string{"/bin/true"},
				Cwd:  "/",
			},
			Annotations: annotations,
		}
	}
	mountAnnotations := func(mntType string, hasOptions bool, opts string) map[string]string {
		m := map[string]string{
			"dev.gvisor.spec.mount.dshm.source": "/var/lib/kubelet/pods/pod-a/volumes/kubernetes.io~empty-dir/dshm",
			"dev.gvisor.spec.mount.dshm.type":   mntType,
			"dev.gvisor.spec.mount.dshm.share":  "pod",
		}
		if hasOptions {
			m["dev.gvisor.spec.mount.dshm.options"] = opts
		}
		return m
	}

	for _, tc := range []struct {
		name     string
		old, new *specs.Spec
		wantErr  bool
	}{
		{
			name: "same",
			old:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967096832")),
			new:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967096832")),
		},
		{
			name: "size_changed",
			old:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967096832")),
			new:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967100928")),
		},
		{
			name: "size_added",
			old:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate")),
			new:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967100928")),
		},
		{
			name: "size_removed",
			old:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967096832")),
			new:  newSpec(mountAnnotations("tmpfs", true, "rw,rprivate")),
		},
		{
			name: "size_only_changed",
			old:  newSpec(mountAnnotations("tmpfs", true, "size=47967096832")),
			new:  newSpec(mountAnnotations("tmpfs", true, "size=47967100928")),
		},
		{
			name: "size_only_added",
			old:  newSpec(mountAnnotations("tmpfs", false, "")),
			new:  newSpec(mountAnnotations("tmpfs", true, "size=47967100928")),
		},
		{
			name: "size_only_removed",
			old:  newSpec(mountAnnotations("tmpfs", true, "size=47967096832")),
			new:  newSpec(mountAnnotations("tmpfs", false, "")),
		},
		{
			name: "size_in_middle",
			old:  newSpec(mountAnnotations("tmpfs", true, "rw,size=1048576,rprivate")),
			new:  newSpec(mountAnnotations("tmpfs", true, "rw,size=2097152,rprivate")),
		},
		{
			name:    "non_size_mount_option_changed",
			old:     newSpec(mountAnnotations("tmpfs", true, "ro,rprivate,size=47967096832")),
			new:     newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967100928")),
			wantErr: true,
		},
		{
			name:    "mount_option_removed",
			old:     newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967096832")),
			new:     newSpec(mountAnnotations("tmpfs", true, "size=47967100928")),
			wantErr: true,
		},
		{
			name:    "mount_type_changed",
			old:     newSpec(mountAnnotations("tmpfs", true, "rw,rprivate,size=47967096832")),
			new:     newSpec(mountAnnotations("bind", true, "rw,rprivate,size=47967100928")),
			wantErr: true,
		},
		{
			name: "non_mount_annotation_size_changed",
			old: newSpec(map[string]string{
				"dev.gvisor.spec.rootfs.options": "size=1G",
			}),
			new: newSpec(map[string]string{
				"dev.gvisor.spec.rootfs.options": "size=2G",
			}),
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSpecForContainer(tc.old, tc.new, "test")
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Errorf("validateSpecForContainer(%v, %v) = %v, wantErr %t", tc.old.Annotations, tc.new.Annotations, err, tc.wantErr)
			}
		})
	}
}

func TestNSPath(t *testing.T) {
	for _, ns := range KnownNamespaces() {
		p := nsPath(specs.LinuxNamespaceType(ns))
		if !strings.HasPrefix(p, "/proc/thread-self/ns/") {
			t.Errorf("nsPath(%q) = %q, want prefix /proc/thread-self/ns/", ns, p)
		}
		if _, err := os.Stat(p); err != nil {
			t.Errorf("os.Stat(%q) failed: %v", p, err)
		}
	}
}

func TestApplyNSRestoresThreadNamespace(t *testing.T) {
	if os.Getuid() != 0 {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestApplyNSRestoresThreadNamespace$", "-test.v")
		for _, env := range os.Environ() {
			if strings.HasPrefix(env, "TEST_PREMATURE_EXIT_FILE=") ||
				strings.HasPrefix(env, "XML_OUTPUT_FILE=") ||
				strings.HasPrefix(env, "GUNIT_OUTPUT=") {
				continue
			}
			cmd.Env = append(cmd.Env, env)
		}
		cmd.SysProcAttr = &unix.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNET | unix.CLONE_NEWUTS,
			UidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getuid(), Size: 1},
			},
			GidMappings: []syscall.SysProcIDMap{
				{ContainerID: 0, HostID: os.Getgid(), Size: 1},
			},
			GidMappingsEnableSetgroups: false,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
				t.Skipf("user namespace unsupported: %v", err)
			}
			t.Fatalf("subtest in userns failed (%v):\n%s", err, out)
		}
		return
	}

	runtime.LockOSThread()
	restoreFailed := false
	defer func() {
		if !restoreFailed {
			runtime.UnlockOSThread()
		}
	}()
	if unix.Gettid() == os.Getpid() {
		t.Fatalf("test goroutine ran on thread group leader (tid=%d)", unix.Gettid())
	}

	origNS, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening original netns: %v", err)
	}
	defer unix.Close(origNS)
	defer func() {
		if err := unix.Setns(origNS, unix.CLONE_NEWNET); err != nil {
			restoreFailed = true
			t.Errorf("restoring original netns: %v", err)
		}
	}()

	// Put this thread into its own network namespace, distinct from the
	// thread group leader's namespace at /proc/self/ns/net.
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("unshare(CLONE_NEWNET): %v", err)
		}
		t.Fatalf("unshare(CLONE_NEWNET): %v", err)
	}

	leaderNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/self/ns/net): %v", err)
	}
	threadNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/thread-self/ns/net): %v", err)
	}
	if threadNS == leaderNS {
		t.Fatalf("thread netns %q equals leader netns %q after unshare", threadNS, leaderNS)
	}

	// nsFiles returns the open namespace files of the process.
	nsFiles := func() []int {
		t.Helper()
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatalf("ReadDir(/proc/self/fd): %v", err)
		}
		var fds []int
		for _, entry := range entries {
			fd, err := strconv.Atoi(entry.Name())
			if err != nil {
				t.Fatalf("Atoi(%q): %v", entry.Name(), err)
			}
			var st unix.Statfs_t
			if err := unix.Fstatfs(fd, &st); err == nil && st.Type == unix.NSFS_MAGIC {
				fds = append(fds, fd)
			}
		}
		return fds
	}
	nsFilesBefore := len(nsFiles())

	// Join the leader's network namespace via ApplyNS, then restore.
	restore, err := ApplyNS(specs.LinuxNamespace{
		Type: specs.NetworkNamespace,
		Path: "/proc/self/ns/net",
	})
	if err != nil {
		t.Fatalf("ApplyNS: %v", err)
	}
	joinedNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/thread-self/ns/net): %v", err)
	}
	if joinedNS != leaderNS {
		t.Errorf("after ApplyNS, thread netns = %q, want %q", joinedNS, leaderNS)
	}
	joinedNSFiles := nsFiles()
	if got, want := len(joinedNSFiles), nsFilesBefore+1; got != want {
		t.Errorf("after ApplyNS, %d namespace files are open, want %d", got, want)
	}
	for _, fd := range joinedNSFiles {
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("namespace file %d: flags = %#x, %v, want FD_CLOEXEC", fd, flags, err)
		}
	}

	if err := restore(); err != nil {
		restoreFailed = true
		t.Fatalf("restore: %v", err)
	}
	restoredNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/thread-self/ns/net): %v", err)
	}
	if restoredNS != threadNS {
		t.Errorf("after restore, thread netns = %q, want %q (leader netns is %q)", restoredNS, threadNS, leaderNS)
	}
	if got := len(nsFiles()); got != nsFilesBefore {
		t.Errorf("after restore, %d namespace files are open, want %d", got, nsFilesBefore)
	}

	// `setns` refuses UTS namespaces as a network namespace.
	// Where this process has capabilities over its UTS namespace, only the
	// namespace type refuses the join.
	if restore, err := ApplyNS(specs.LinuxNamespace{Type: specs.NetworkNamespace, Path: "/proc/self/ns/uts"}); err == nil {
		restoreFailed = restore() != nil
		t.Fatalf("ApplyNS joined a UTS namespace as a network namespace")
	}
	if got := len(nsFiles()); got != nsFilesBefore {
		t.Errorf("after failed ApplyNS, %d namespace files are open, want %d", got, nsFilesBefore)
	}
}

func TestOpenNullNetNSMagicLink(t *testing.T) {
	conf := &config.Config{RootDir: filepath.Join("/proc/self/root", t.TempDir())}
	f, err := OpenNullNetNS(conf)
	if err == nil {
		f.Close()
	}
	if !errors.Is(err, unix.ELOOP) {
		t.Errorf("OpenNullNetNS() = %v, want ELOOP", err)
	}
}

// TestStartInNewNullNetNSWithoutPrivilege checks that the command starts in a
// new network namespace when the caller cannot create network namespaces.
func TestStartInNewNullNetNSWithoutPrivilege(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	conf := &config.Config{RootDir: t.TempDir()}
	cmd := testProcess("pause")
	cmd.SysProcAttr = &unix.SysProcAttr{
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	probe := testProcess("exit")
	probe.SysProcAttr = &unix.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
		UidMappings: cmd.SysProcAttr.UidMappings,
		GidMappings: cmd.SysProcAttr.GidMappings,
	}
	if err := probe.Run(); err != nil {
		t.Skipf("cannot start a process in new user and network namespaces: %v", err)
	}
	if err := StartInNewNullNetNS(conf, cmd, []specs.LinuxNamespace{{Type: specs.UserNamespace}}); err != nil {
		t.Fatalf("StartInNewNullNetNS() failed: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	callerNetNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("readlink(/proc/self/ns/net) failed: %v", err)
	}
	cmdNetNSPath := fmt.Sprintf("/proc/%d/ns/net", cmd.Process.Pid)
	cmdNetNS, err := os.Readlink(cmdNetNSPath)
	if err != nil {
		t.Fatalf("readlink(%q) failed: %v", cmdNetNSPath, err)
	}
	if cmdNetNS == callerNetNS {
		t.Errorf("command runs in the network namespace of the caller (%s)", cmdNetNS)
	}
	if _, err := os.Stat(NullNetNSPath(conf)); !os.IsNotExist(err) {
		t.Errorf("stat(%q) = %v, want no file", NullNetNSPath(conf), err)
	}
}

func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	return dir
}

func TestCreateMountPointFile(t *testing.T) {
	dir := realTempDir(t)

	t.Run("missing file is created with mode 0644", func(t *testing.T) {
		oldUmask := unix.Umask(0)
		defer unix.Umask(oldUmask)

		dst := filepath.Join(dir, "new")
		if err := CreateMountPointFile(dst); err != nil {
			t.Fatalf("CreateMountPointFile(%q) failed: %v", dst, err)
		}
		fi, err := os.Lstat(dst)
		if err != nil {
			t.Fatalf("os.Lstat(%q) failed: %v", dst, err)
		}
		if !fi.Mode().IsRegular() || fi.Size() != 0 || fi.Mode().Perm() != 0644 {
			t.Errorf("lstat = (mode=%v, size=%d), want regular empty file with mode 0644", fi.Mode(), fi.Size())
		}
	})

	t.Run("existing file is unchanged", func(t *testing.T) {
		dst := filepath.Join(dir, "existing")
		if err := os.WriteFile(dst, []byte("data"), 0444); err != nil {
			t.Fatalf("os.WriteFile(%q) failed: %v", dst, err)
		}
		if err := CreateMountPointFile(dst); err != nil {
			t.Fatalf("CreateMountPointFile(%q) failed: %v", dst, err)
		}
		if got, err := os.ReadFile(dst); err != nil || string(got) != "data" {
			t.Errorf("os.ReadFile(%q) = %q, %v, want \"data\"", dst, got, err)
		}
	})

	t.Run("existing unreadable file is unchanged", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses 0000 file mode")
		}
		dst := filepath.Join(dir, "unreadable")
		if err := os.WriteFile(dst, nil, 0000); err != nil {
			t.Fatalf("os.WriteFile(%q) failed: %v", dst, err)
		}
		if err := CreateMountPointFile(dst); err != nil {
			t.Fatalf("CreateMountPointFile(%q) failed: %v", dst, err)
		}
		fi, err := os.Lstat(dst)
		if err != nil {
			t.Fatalf("os.Lstat(%q) failed: %v", dst, err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0 {
			t.Errorf("mode = %v, want regular file with mode 0000", fi.Mode())
		}
	})

	t.Run("existing directory is unchanged", func(t *testing.T) {
		dst := filepath.Join(dir, "existing-dir")
		if err := os.Mkdir(dst, 0755); err != nil {
			t.Fatalf("os.Mkdir(%q) failed: %v", dst, err)
		}
		if err := CreateMountPointFile(dst); err != nil {
			t.Fatalf("CreateMountPointFile(%q) failed: %v", dst, err)
		}
		fi, err := os.Lstat(dst)
		if err != nil || !fi.IsDir() {
			t.Errorf("os.Lstat(%q) = (%v, %v), want directory", dst, fi, err)
		}
	})

	t.Run("existing file in read-only directory succeeds", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses 0555 directory mode")
		}
		roDir := filepath.Join(dir, "ro-dir-existing")
		if err := os.Mkdir(roDir, 0755); err != nil {
			t.Fatalf("os.Mkdir(%q) failed: %v", roDir, err)
		}
		existing := filepath.Join(roDir, "existing")
		if err := os.WriteFile(existing, nil, 0644); err != nil {
			t.Fatalf("os.WriteFile(%q) failed: %v", existing, err)
		}
		if err := os.Chmod(roDir, 0555); err != nil {
			t.Fatalf("os.Chmod(%q, 0555) failed: %v", roDir, err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0755) })

		if err := CreateMountPointFile(existing); err != nil {
			t.Fatalf("CreateMountPointFile(%q) failed: %v", existing, err)
		}
	})

	t.Run("missing file in read-only directory returns permission error", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses 0555 directory mode")
		}
		roDir := filepath.Join(dir, "ro-dir-missing")
		if err := os.Mkdir(roDir, 0755); err != nil {
			t.Fatalf("os.Mkdir(%q) failed: %v", roDir, err)
		}
		if err := os.Chmod(roDir, 0555); err != nil {
			t.Fatalf("os.Chmod(%q, 0555) failed: %v", roDir, err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0755) })

		missing := filepath.Join(roDir, "missing")
		if err := CreateMountPointFile(missing); !errors.Is(err, os.ErrPermission) {
			t.Errorf("CreateMountPointFile(%q) err = %v, want %v", missing, err, os.ErrPermission)
		}
	})

	t.Run("missing parent returns error", func(t *testing.T) {
		dst := filepath.Join(dir, "missing-parent", "dst")
		if err := CreateMountPointFile(dst); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("CreateMountPointFile(%q) err = %v, want %v", dst, err, os.ErrNotExist)
		}
	})

	t.Run("dangling symlink target is not created", func(t *testing.T) {
		target := filepath.Join(dir, "dangling-target")
		dst := filepath.Join(dir, "dangling")
		if err := os.Symlink(target, dst); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		if err := CreateMountPointFile(dst); err != nil {
			t.Fatalf("CreateMountPointFile(%q) failed: %v", dst, err)
		}
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("os.Lstat(%q) err = %v, want %v", target, err, os.ErrNotExist)
		}
	})

	t.Run("intermediate symlink is rejected", func(t *testing.T) {
		realDir := filepath.Join(dir, "real-dir")
		if err := os.Mkdir(realDir, 0755); err != nil {
			t.Fatalf("os.Mkdir(%q) failed: %v", realDir, err)
		}
		linkDir := filepath.Join(dir, "link-dir")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		dst := filepath.Join(linkDir, "dst")
		if err := CreateMountPointFile(dst); !errors.Is(err, unix.ELOOP) {
			t.Fatalf("CreateMountPointFile(%q) err = %v, want %v", dst, err, unix.ELOOP)
		}
		target := filepath.Join(realDir, "dst")
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("os.Lstat(%q) err = %v, want %v", target, err, os.ErrNotExist)
		}
	})

	t.Run("existing FIFO does not block", func(t *testing.T) {
		dst := filepath.Join(dir, "fifo")
		if err := unix.Mkfifo(dst, 0600); err != nil {
			t.Fatalf("unix.Mkfifo(%q) failed: %v", dst, err)
		}
		done := make(chan error, 1)
		go func() { done <- CreateMountPointFile(dst) }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("CreateMountPointFile(%q) failed: %v", dst, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("CreateMountPointFile(%q) blocked on a FIFO", dst)
		}
	})
}

func TestSafeSetupAndMountDanglingSymlink(t *testing.T) {
	dir := realTempDir(t)
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", src, err)
	}
	missing := filepath.Join(dir, "missing")
	dst := filepath.Join(dir, "dst-dangling")
	if err := os.Symlink(missing, dst); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	if err := SafeSetupAndMount(src, dst, "bind", unix.MS_BIND, ""); err == nil {
		t.Errorf("SafeSetupAndMount(%q -> %q) unexpectedly succeeded", dst, missing)
	} else if errors.Is(err, unix.ENOSYS) {
		t.Fatalf("SafeSetupAndMount(%q -> %q) failed with ENOSYS: %v", dst, missing, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("os.Lstat(%q) err = %v, want %v", missing, err, os.ErrNotExist)
	}
}

func TestMountConfs(t *testing.T) {
	mounts := []specs.Mount{
		{Type: "proc", Destination: "/proc"},
		{Type: "bind", Source: "/src/dir", Destination: "/dir"},
		{Type: "bind", Destination: "/no-source"},
		{Type: "tmpfs", Destination: "/tmp"},
		{Type: "none", Source: "/src/rbind", Destination: "/rbind", Options: []string{"rbind"}},
		{Type: "erofs", Source: "/src/erofs", Destination: "/erofs"},
	}
	mountConfs := []GoferMountConf{
		{Lower: Lisafs, Upper: NoOverlay}, // rootfs
		{Lower: Lisafs, Upper: NoOverlay, NonDir: true},
		{Lower: Lisafs, Upper: MemoryOverlay},
		{Lower: Erofs, Upper: NoOverlay},
	}
	confs, err := MountConfs(mounts, mountConfs)
	if err != nil {
		t.Fatalf("MountConfs() failed: %v", err)
	}
	want := []*GoferMountConf{nil, &mountConfs[1], nil, nil, &mountConfs[2], &mountConfs[3]}
	if len(confs) != len(want) {
		t.Fatalf("MountConfs() returned %d configs, want %d", len(confs), len(want))
	}
	for i := range want {
		if confs[i] != want[i] {
			t.Errorf("MountConfs()[%d] (mount %q) = %p, want %p", i, mounts[i].Destination, confs[i], want[i])
		}
	}

	n := len(mountConfs)
	for _, bad := range [][]GoferMountConf{
		nil,
		mountConfs[:1],
		mountConfs[:n-1],
		append(mountConfs[:n:n], GoferMountConf{Lower: Lisafs, Upper: NoOverlay}),
	} {
		if _, err := MountConfs(mounts, bad); err == nil {
			t.Errorf("MountConfs() with %d configs succeeded, want an error", len(bad))
		}
	}
}

func TestApplyResolvedMounts(t *testing.T) {
	// Mounts without a config are between the two mounts that are not
	// directories, so that config and mount indices differ.
	resolved := []ResolvedMount{
		{Spec: specs.Mount{Type: "bind", Source: "/src/dir", Destination: "/dir"}},
		{Spec: specs.Mount{Type: "bind", Source: "/src/file", Destination: "/file"}, NonDir: true},
		{Spec: specs.Mount{Type: "tmpfs", Destination: "/tmp"}},
		{Spec: specs.Mount{Type: "erofs", Source: "/src/erofs", Destination: "/erofs"}},
		{Spec: specs.Mount{Type: "bind", Source: "/src/file", Destination: "/file2"}, NonDir: true},
		{Spec: specs.Mount{Type: "proc", Destination: "/proc"}},
		{Spec: specs.Mount{Type: "bind", Source: "/src/dir", Destination: "/dir2"}},
	}
	var wantMounts []specs.Mount
	for _, m := range resolved {
		wantMounts = append(wantMounts, m.Spec)
	}
	newConfs := func() []GoferMountConf {
		return []GoferMountConf{
			{Lower: Lisafs, Upper: NoOverlay}, // rootfs
			{Lower: Lisafs, Upper: NoOverlay},
			{Lower: Lisafs, Upper: NoOverlay},
			{Lower: Erofs, Upper: NoOverlay},
			{Lower: Lisafs, Upper: MemoryOverlay, Size: "1g"},
			// /dir2 is a directory, so ApplyResolvedMounts clears NonDir.
			{Lower: Lisafs, Upper: NoOverlay, NonDir: true},
		}
	}

	t.Run("Valid", func(t *testing.T) {
		spec := &specs.Spec{Mounts: []specs.Mount{{Type: "bind", Source: "/old", Destination: "/old"}}}
		confs := newConfs()
		if err := ApplyResolvedMounts(spec, confs, resolved); err != nil {
			t.Fatalf("ApplyResolvedMounts() failed: %v", err)
		}
		if !reflect.DeepEqual(spec.Mounts, wantMounts) {
			t.Errorf("spec.Mounts = %+v, want %+v", spec.Mounts, wantMounts)
		}
		wantConfs := newConfs()
		wantConfs[2].NonDir = true
		wantConfs[4].NonDir = true
		wantConfs[5].NonDir = false
		if !reflect.DeepEqual(confs, wantConfs) {
			t.Errorf("mount configs = %#v, want %#v", confs, wantConfs)
		}
	})

	for _, tc := range []struct {
		name  string
		confs []GoferMountConf
	}{
		{name: "TooFewConfigs", confs: newConfs()[:5]},
		{name: "TooManyConfigs", confs: append(newConfs(), GoferMountConf{Lower: Lisafs, Upper: NoOverlay})},
		{name: "NoConfigs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldMounts := []specs.Mount{{Type: "bind", Source: "/old", Destination: "/old"}}
			spec := &specs.Spec{Mounts: append([]specs.Mount(nil), oldMounts...)}
			confs := append([]GoferMountConf(nil), tc.confs...)
			if err := ApplyResolvedMounts(spec, confs, resolved); err == nil {
				t.Fatalf("ApplyResolvedMounts() succeeded with %d configs, want an error", len(confs))
			}
			if !reflect.DeepEqual(spec.Mounts, oldMounts) {
				t.Errorf("spec.Mounts = %+v after an error, want %+v", spec.Mounts, oldMounts)
			}
			if !reflect.DeepEqual(confs, tc.confs) {
				t.Errorf("mount configs = %#v after an error, want %#v", confs, tc.confs)
			}
		})
	}
}

// TestOpenRegularFile checks that OpenRegularFile opens only regular files, and
// fails on other types without blocking.
func TestOpenRegularFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "image.erofs")
	if err := os.WriteFile(file, []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0644); err != nil {
		t.Fatal(err)
	}
	pidfd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pidfd)
	eventfd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(eventfd)
	for _, tc := range []struct {
		name string
		path string
		ok   bool
	}{
		{name: "regular file", path: file, ok: true},
		{name: "symlink to regular file", path: link, ok: true},
		{name: "directory", path: dir},
		// Opening a FIFO for reading blocks until a writer opens it.
		{name: "FIFO", path: fifo},
		{name: "character device", path: os.DevNull},
		// Linux reports no file type for anonymous inodes.
		{name: "pidfd", path: fmt.Sprintf("/proc/self/fd/%d", pidfd)},
		{name: "eventfd", path: fmt.Sprintf("/proc/self/fd/%d", eventfd)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := OpenRegularFile(tc.path)
			if !tc.ok {
				if want := "open " + tc.path + ": not a regular file"; err == nil || !strings.HasPrefix(err.Error(), want) {
					t.Fatalf("OpenRegularFile(%q): %v, want an error starting with %q", tc.path, err, want)
				}
				return
			}
			if err != nil {
				t.Fatalf("OpenRegularFile(%q): %v", tc.path, err)
			}
			defer f.Close()
			if got, err := io.ReadAll(f); err != nil || string(got) != "data" {
				t.Errorf("reading OpenRegularFile(%q) = %q, %v, want %q", tc.path, got, err, "data")
			}
		})
	}
}
