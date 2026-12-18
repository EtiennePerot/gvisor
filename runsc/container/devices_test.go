// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestParseDeviceMajors(t *testing.T) {
	const procDevices = `Character devices:
  1 mem
195 nvidia
235 nvidia-caps
510 nvidia-uvm

Block devices:
  8 sd
`
	got, err := parseDeviceMajors(strings.NewReader(procDevices), []string{"nvidia-uvm", "nvidia-caps"})
	if err != nil {
		t.Fatalf("parseDeviceMajors(): %v", err)
	}
	if want := []int64{235, 510}; !slices.Equal(got, want) {
		t.Errorf("parseDeviceMajors() = %v, want %v", got, want)
	}
}

func TestSandboxDeviceRules(t *testing.T) {
	// The cases below build rules from the host /dev/zero (1:5).
	if _, err := os.Stat("/dev/zero"); err != nil {
		t.Fatalf("stat(/dev/zero): %v", err)
	}
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatalf("Mkfifo(%q): %v", fifo, err)
	}
	zeroRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	zero := specs.LinuxDevice{Path: "/dev/zero", Type: "c", Major: 1, Minor: 5}
	for _, tc := range []struct {
		name    string
		policy  config.CharacterDevicePolicy
		devices []specs.LinuxDevice
		// wantZero is true if the rules must allow the host /dev/zero.
		wantZero bool
	}{
		{name: "EmulatedOnly", policy: config.CharDevEmulatedOnly, devices: []specs.LinuxDevice{zero}},
		{name: "Passthrough", policy: config.CharDevPassthrough, devices: []specs.LinuxDevice{zero}, wantZero: true},
		// The host path is not a device, so it is skipped.
		{name: "NotADevice", policy: config.CharDevPassthrough, devices: []specs.LinuxDevice{{Path: fifo, Type: "c", Major: 1, Minor: 5}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = tc.policy
			spec := &specs.Spec{Linux: &specs.Linux{Devices: tc.devices}}
			rules, err := sandboxDeviceRules(conf, spec)
			if err != nil {
				t.Fatalf("sandboxDeviceRules(): %v", err)
			}
			base, err := sandboxDeviceRules(conf, &specs.Spec{})
			if err != nil {
				t.Fatalf("sandboxDeviceRules() for an empty spec: %v", err)
			}
			want := base
			if tc.wantZero {
				want = append(slices.Clone(base), zeroRule)
			}
			if !slices.Equal(rules, want) {
				t.Errorf("sandboxDeviceRules() = %+v, want %+v", rules, want)
			}
		})
	}
}

func TestSpecDeviceFilter(t *testing.T) {
	char := func(path string) specs.LinuxDevice {
		return specs.LinuxDevice{Path: path, Type: "c"}
	}
	nvidiactl := char("/dev/nvidiactl")
	for _, tc := range []struct {
		name   string
		policy config.CharacterDevicePolicy
		rdma   bool
		// hooks is true if the spec has a CreateContainer hook.
		hooks bool
		// otherHooks is true if the spec has hooks other than
		// CreateContainer hooks.
		otherHooks bool
		// listed are the other devices in the spec, which may enable a proxy.
		listed []specs.LinuxDevice
		dev    specs.LinuxDevice
		want   bool
	}{
		{name: "EmulatedOnly", dev: char("/dev/kvm")},
		{name: "PreferEmulated", policy: config.CharDevPreferEmulated, dev: char("/dev/kvm"), want: true},
		{name: "Passthrough", policy: config.CharDevPassthrough, dev: char("/dev/kvm"), want: true},
		{name: "PassthroughUnbuffered", policy: config.CharDevPassthrough, dev: specs.LinuxDevice{Path: "/dev/kvm", Type: "u"}, want: true},
		{name: "Block", policy: config.CharDevPassthrough, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}},
		{name: "BlockPreferEmulated", policy: config.CharDevPreferEmulated, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}},
		{name: "CreateContainerHook", hooks: true, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}, want: true},
		// Only CreateContainer hooks run in the gofer.
		{name: "OtherHooks", otherHooks: true, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}},
		{name: "NVProxyGPU", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia0"), want: true},
		// The gofer does not mount capability and IMEX channel devices for
		// the dev gofer, so nvproxy cannot open them.
		{name: "NVProxyCaps", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps/nvidia-cap1")},
		{name: "NVProxyIMEX", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps-imex-channels/channel0")},
		{name: "NVProxyOtherDevice", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-modeset")},
		{name: "NVProxyDisabled", dev: char("/dev/nvidia0")},
		{name: "TPUProxyVFIO", dev: char("/dev/vfio/0"), want: true},
		// A DRM accelerator that is not a TPU.
		{name: "TPUProxyOtherAccelerator", dev: char("/dev/accel/accel0")},
		{name: "RDMAProxy", rdma: true, dev: char("/dev/infiniband/uverbs0"), want: true},
		{name: "RDMAProxyDisabled", dev: char("/dev/infiniband/uverbs0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = tc.policy
			conf.RDMAProxy = tc.rdma
			spec := &specs.Spec{Root: &specs.Root{Path: "/"}, Linux: &specs.Linux{Devices: append(slices.Clone(tc.listed), tc.dev)}}
			if tc.hooks {
				spec.Hooks = &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}}
			}
			if tc.otherHooks {
				hook := []specs.Hook{{Path: "/bin/true"}}
				spec.Hooks = &specs.Hooks{Prestart: hook, CreateRuntime: hook, StartContainer: hook, Poststart: hook, Poststop: hook}
			}
			filter := newSpecDeviceFilter(conf, spec)
			if got := filter.needsHostAccess(&tc.dev); got != tc.want {
				t.Errorf("needsHostAccess(%+v) = %t, want %t", tc.dev, got, tc.want)
			}
		})
	}
}

// fakeHostDevices replaces the devices that the package thinks are needed.
func fakeHostDevices(t *testing.T, capEnabled bool, paths ...string) {
	t.Helper()
	oldCap, oldRule := cpuIdleStateCapEnabled, hostDeviceRule
	t.Cleanup(func() { cpuIdleStateCapEnabled, hostDeviceRule = oldCap, oldRule })
	cpuIdleStateCapEnabled = func(*specs.Spec, *config.Config) bool { return capEnabled }
	hostDeviceRule = func(path, access string) (cgroup.DeviceRule, error) {
		if i := slices.Index(paths, path); i >= 0 {
			return cgroup.DeviceRule{Type: "c", Major: 1000, Minor: int64(i), Access: access}, nil
		}
		return cgroup.DeviceRule{}, os.ErrNotExist
	}
}

func TestSandboxDeviceRulesHostDevices(t *testing.T) {
	paths := []string{"/dev/cpu_dma_latency", "/dev/kvm", "/dev/nvidia0", "/dev/nvidia-modeset", "/dev/sda", "/dev/nvidiactl", "/dev/vfio/0", "/dev/vfio/../sda"}
	// A privileged container's spec lists every host device.
	// Listing /dev/nvidiactl requests GPU functionality.
	privileged := &specs.Linux{}
	for _, path := range paths[:5] /* Excludes "/dev/nvidiactl" onwards */ {
		privileged.Devices = append(privileged.Devices, specs.LinuxDevice{Path: path, Type: "c"})
	}
	privilegedGPU := &specs.Linux{Devices: append(slices.Clone(privileged.Devices), specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c"})}
	root := &specs.Root{Path: "/"}
	sub := map[string]string{
		specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
	}
	passthrough := config.CharDevPassthrough
	for _, tc := range []struct {
		name       string
		capEnabled bool
		conf       *config.Config
		spec       *specs.Spec
		// want maps device paths to their access in the rules.
		want map[string]string
	}{
		{
			name: "default",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{},
			want: map[string]string{},
		},
		{
			name:       "cap",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec:       &specs.Spec{},
			want:       map[string]string{"/dev/cpu_dma_latency": "w"},
		},
		{
			name:       "cap pod sandbox",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Annotations: map[string]string{
				specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
			}},
			want: map[string]string{"/dev/cpu_dma_latency": "w"},
		},
		{
			name:       "cap subcontainer",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec:       &specs.Spec{Annotations: sub},
			want:       map[string]string{},
		},
		{
			name: "privileged",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Linux: privileged},
			want: map[string]string{},
		},
		{
			name:       "privileged cap",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec:       &specs.Spec{Linux: privileged},
			want:       map[string]string{"/dev/cpu_dma_latency": "w"},
		},
		{
			name: "privileged nvproxy",
			conf: &config.Config{Platform: "systrap", NVProxy: true},
			spec: &specs.Spec{Root: root, Linux: privileged},
			want: map[string]string{},
		},
		{
			name: "privileged gpu",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Root: root, Linux: privilegedGPU},
			want: map[string]string{"/dev/nvidia0": "rw", "/dev/nvidiactl": "rw"},
		},
		{
			name: "no root container gpu",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Linux: privilegedGPU},
			want: map[string]string{},
		},
		{
			name: "tpu",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Root: root, Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/vfio/0", Type: "c"},
				{Path: "/dev/vfio/../sda", Type: "c"}, // Unclean
			}}},
			want: map[string]string{"/dev/vfio/0": "rw"},
		},
		{
			name: "privileged passthrough",
			conf: &config.Config{Platform: "systrap", CharacterDevicePolicy: passthrough},
			spec: &specs.Spec{Linux: privileged},
			want: map[string]string{"/dev/cpu_dma_latency": "rw", "/dev/kvm": "rw", "/dev/nvidia0": "rw", "/dev/nvidia-modeset": "rw", "/dev/sda": "rw"},
		},
		{
			name: "passthrough without devices",
			conf: &config.Config{Platform: "systrap", CharacterDevicePolicy: passthrough},
			spec: &specs.Spec{},
			want: map[string]string{},
		},
		{
			name: "privileged prefer emulated",
			conf: &config.Config{Platform: "systrap", CharacterDevicePolicy: config.CharDevPreferEmulated},
			spec: &specs.Spec{Linux: privileged},
			want: map[string]string{"/dev/cpu_dma_latency": "rw", "/dev/kvm": "rw", "/dev/nvidia0": "rw", "/dev/nvidia-modeset": "rw", "/dev/sda": "rw"},
		},
		{
			name: "kvm platform",
			conf: &config.Config{Platform: "kvm"},
			spec: &specs.Spec{},
			want: map[string]string{"/dev/kvm": "rw"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeHostDevices(t, tc.capEnabled, paths...)
			rules, err := sandboxDeviceRules(tc.conf, tc.spec)
			if err != nil {
				t.Fatalf("sandboxDeviceRules(): %v", err)
			}
			got := map[string]string{}
			for _, r := range rules {
				if r.Major == 1000 { // Added by `fakeHostDevices`.
					got[paths[r.Minor]] += r.Access
				}
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("sandboxDeviceRules() allows %v, want %v", got, tc.want)
			}
		})
	}
}

type deviceTestCgroup struct {
	cgroup.Cgroup
	err   error
	rules []cgroup.DeviceRule
}

func (cg *deviceTestCgroup) AllowDevices(rules []cgroup.DeviceRule) error {
	cg.rules = rules
	return cg.err
}

func TestDeviceCgroupPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policy     config.DeviceCgroupPolicy
		rootless   bool
		installErr error
		wantErr    error
		wantRules  bool
	}{
		{"enforce", config.DeviceCgroupEnforce, false, nil, nil, true},
		{"enforce-denied", config.DeviceCgroupEnforce, false, unix.EPERM, unix.EPERM, true},
		{"rootless-enforce-denied", config.DeviceCgroupEnforce, true, unix.EPERM, unix.EPERM, true},
		{"best-effort", config.DeviceCgroupBestEffort, false, nil, nil, true},
		{"best-effort-denied", config.DeviceCgroupBestEffort, false, unix.EPERM, nil, true},
		{"rootless-best-effort-io-error", config.DeviceCgroupBestEffort, true, unix.EIO, nil, true},
		{"skip", config.DeviceCgroupSkip, false, unix.EPERM, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs strings.Builder
			previous := log.Log().Emitter
			log.SetTarget(&log.Writer{Next: &logs})
			defer log.SetTarget(previous)
			cg := &deviceTestCgroup{err: tc.installErr}
			conf := &config.Config{Platform: "systrap", Rootless: tc.rootless}
			if err := allowDevices(conf, tc.policy, cg, &specs.Spec{}); !errors.Is(err, tc.wantErr) {
				t.Errorf("allowDevices: got %v, want %v", err, tc.wantErr)
			}
			wantWarning := tc.policy == config.DeviceCgroupSkip || (tc.policy == config.DeviceCgroupBestEffort && tc.installErr != nil)
			if got := strings.Contains(logs.String(), "SECURITY:"); got != wantWarning {
				t.Errorf("security warning: got %t, want %t (logs: %q)", got, wantWarning, logs.String())
			}
			if got := len(cg.rules) != 0; got != tc.wantRules {
				t.Errorf("attempted to install device rules: got %t, want %t", got, tc.wantRules)
			}
		})
	}
}
