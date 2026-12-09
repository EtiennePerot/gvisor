// Copyright 2023 The gVisor Authors.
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

package config

import (
	"fmt"
	"os"
	"reflect"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/seccomp/precompiledseccomp"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/platform/kvm"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
)

func TestIoctlFirstArgumentIsNonNegativeFD(t *testing.T) {
	for name, options := range map[string]Options{
		"default systrap": {
			Platform: (&systrap.Systrap{}).SeccompInfo(),
		},
		"default kvm": {
			Platform: (&kvm.KVM{}).SeccompInfo(),
		},
		"nvproxy default": {
			Platform:    (&systrap.Systrap{}).SeccompInfo(),
			NVProxy:     true,
			NVProxyCaps: nvconf.DefaultDriverCaps,
		},
		"nvproxy all": {
			Platform:    (&systrap.Systrap{}).SeccompInfo(),
			NVProxy:     true,
			NVProxyCaps: nvconf.ValidCapabilities,
		},
		"tpuproxy": {
			Platform: (&systrap.Systrap{}).SeccompInfo(),
			TPUProxy: true,
		},
		"host network": {
			Platform:    (&systrap.Systrap{}).SeccompInfo(),
			HostNetwork: true,
		},
		"host network with raw sockets": {
			Platform:              (&systrap.Systrap{}).SeccompInfo(),
			HostNetwork:           true,
			HostNetworkRawSockets: true,
		},
		"profiling": {
			Platform:      (&systrap.Systrap{}).SeccompInfo(),
			ProfileEnable: true,
		},
		"host filesystem": {
			Platform: (&systrap.Systrap{}).SeccompInfo(),
			HostFS:   HostFSReadWrite,
		},
	} {
		t.Run(name, func(t *testing.T) {
			rules, _ := Rules(options)
			if err := rules.ForSingleArgument(unix.SYS_IOCTL, 0, func(v seccomp.ValueMatcher) error {
				if v == nil {
					return fmt.Errorf("nil first argument")
				}
				if _, isNonNegativeFD := v.(seccomp.NonNegativeFD); !isNonNegativeFD {
					return fmt.Errorf("first argument should be NonNegativeFD")
				}
				return nil
			}); err != nil {
				t.Fatalf("cannot look up PerArg rules for ioctl system call: %v", err)
			}
		})
	}
}

// TestOptionsConfigKey verifies the behavior of `Options.ConfigKey`.
func TestOptionsConfigKey(t *testing.T) {
	// mutateFn mutates the value of a specific Options field.
	type mutateFn func(opt *Options)

	defaultOpt := Options{
		Platform:       (&systrap.Systrap{}).SeccompInfo(),
		VendorSyscalls: precompiledseccomp.VarSyscallNumbers{"test": 1000},
	}

	// Map of `Options` struct field names mapped to a function to mutate them.
	// This should only contain fields which influence the configuration;
	// calling the mutation function of these should change the value of
	// `Options.Key`.
	configFields := map[string]mutateFn{
		"Platform": func(opt *Options) {
			if defaultOpt.Platform.ConfigKey() == opt.Platform.ConfigKey() {
				opt.Platform = (&kvm.KVM{}).SeccompInfo()
			} else {
				opt.Platform = (&systrap.Systrap{}).SeccompInfo()
			}
		},
		"HostNetwork":           func(opt *Options) { opt.HostNetwork = !opt.HostNetwork },
		"HostNetworkRawSockets": func(opt *Options) { opt.HostNetworkRawSockets = !opt.HostNetworkRawSockets },
		"HostFS":                func(opt *Options) { opt.HostFS = (opt.HostFS + 1) % (HostFSReadWrite + 1) },
		"NoMadvFree":            func(opt *Options) { opt.NoMadvFree = !opt.NoMadvFree },
		"CheckpointDirectIO":    func(opt *Options) { opt.CheckpointDirectIO = !opt.CheckpointDirectIO },
		"ProfileEnable":         func(opt *Options) { opt.ProfileEnable = !opt.ProfileEnable },
		"NVProxy":               func(opt *Options) { opt.NVProxy = !opt.NVProxy },
		"NVProxyCaps":           func(opt *Options) { opt.NVProxyCaps = ^opt.NVProxyCaps },
		"TPUProxy":              func(opt *Options) { opt.TPUProxy = !opt.TPUProxy },
		"RDMAProxy":             func(opt *Options) { opt.RDMAProxy = !opt.RDMAProxy },
		"CgoEnabled":            func(opt *Options) { opt.CgoEnabled = !opt.CgoEnabled },
		"PluginNetwork":         func(opt *Options) { opt.PluginNetwork = !opt.PluginNetwork },
		"VendorSyscalls": func(opt *Options) {
			if len(opt.VendorSyscalls) == 0 {
				opt.VendorSyscalls = precompiledseccomp.VarSyscallNumbers{"test": 1000}
			} else {
				opt.VendorSyscalls = nil
			}
		},
	}

	// Map of `Options` struct field names mapped to a function to mutate them.
	// This should only contain fields which are used as variables during
	// filter generation; calling the mutation function of these should *not*
	// change the value of `Options.Key`.
	var varsFields = map[string]mutateFn{
		"ControllerFD": func(opt *Options) { opt.ControllerFD++ },
		"ProcSelfFD":   func(opt *Options) { opt.ProcSelfFD++ },
		"VendorSyscalls": func(opt *Options) {
			sn := make(precompiledseccomp.VarSyscallNumbers, len(opt.VendorSyscalls))
			for name, sysno := range opt.VendorSyscalls {
				sn[name] = sysno + 1
			}
			opt.VendorSyscalls = sn
		},
	}

	t.Run("fields are exhaustive", func(t *testing.T) {
		for i := 0; i < reflect.ValueOf(defaultOpt).NumField(); i++ {
			f := reflect.TypeOf(defaultOpt).Field(i)
			found := false
			for name := range configFields {
				if f.Name == name {
					found = true
					break
				}
			}
			for name := range varsFields {
				if f.Name == name {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("field `Options.%s` is not known to TestOptionsKey; please add it", f.Name)
			}
		}
	})

	t.Run("mutating config fields causes ConfigKey to change", func(t *testing.T) {
		opt := defaultOpt // Make a copy, as we're about to mutate it.
		key := opt.ConfigKey()
		for name, mutateFn := range configFields {
			mutateFn(&opt)
			newKey := opt.ConfigKey()
			if key == newKey {
				t.Fatalf("mutating config field %q did not cause the ConfigKey to change: %q", name, key)
			}
			key = newKey
		}
	})

	t.Run("mutating vars fields does not cause ConfigKey to change", func(t *testing.T) {
		opt := defaultOpt // Make a copy, as we're about to mutate it.
		key := opt.ConfigKey()
		for name, mutateFn := range varsFields {
			mutateFn(&opt)
			if newKey := opt.ConfigKey(); key != newKey {
				t.Fatalf("mutating var field %q caused the ConfigKey to change: %q -> %q", name, key, newKey)
			}
		}
	})
}

// TestPrecompiledProgramsDeterministic verifies that compiling programs
// concurrently produces the same output as compiling them one at a time.
func TestPrecompiledProgramsDeterministic(t *testing.T) {
	// Make sure that compilations run in parallel even with few CPUs.
	const minProcs = 8
	if runtime.GOMAXPROCS(0) < minProcs {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(minProcs))
	}
	serial, err := precompiledPrograms(1)
	if err != nil {
		t.Fatalf("precompiledPrograms(1) failed: %v", err)
	}
	concurrent, err := PrecompiledPrograms()
	if err != nil {
		t.Fatalf("PrecompiledPrograms() failed: %v", err)
	}
	if len(serial) != len(concurrent) {
		t.Fatalf("got %d programs when compiling concurrently, want %d", len(concurrent), len(serial))
	}
	for i := range serial {
		if !reflect.DeepEqual(serial[i], concurrent[i]) {
			t.Errorf("program %d (%q) differs between serial and concurrent compilation (concurrent name: %q)", i, serial[i].Name, concurrent[i].Name)
		}
	}
}

// compileFilter returns the compiled seccomp program for opt.
func compileFilter(t *testing.T, opt Options) bpf.Program {
	t.Helper()
	rules, denyRules := Rules(opt)
	program := seccomp.Program{
		RuleSets: []seccomp.RuleSet{
			{Rules: denyRules},
			{Rules: rules, Action: seccomp.Allow},
		},
		Options: seccomp.ProgramOptions{DefaultAction: seccomp.KillProcess},
	}
	insns, _, err := program.Build()
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := bpf.Compile(insns, true /* optimize */)
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

// filterAllows returns true if the compiled seccomp program allows the
// syscall.
func filterAllows(t *testing.T, compiled bpf.Program, sysno uintptr, args [6]uint64) bool {
	t.Helper()
	data := linux.SeccompData{Nr: int32(sysno), Arch: seccomp.LINUX_AUDIT_ARCH, Args: args}
	got, err := bpf.Exec[bpf.NativeEndian](compiled, seccomp.DataAsBPFInput(&data, make([]byte, data.SizeBytes())))
	if err != nil {
		t.Fatalf("syscall %d with args %#x: %v", sysno, args, err)
	}
	return got == uint32(linux.SECCOMP_RET_ALLOW)
}

// TestDefaultRefusals verifies that the default filter refuses the Linux AIO
// syscalls and a `madvise(2)` advice that the Sentry does not use without
// nvproxy.
func TestDefaultRefusals(t *testing.T) {
	compiled := compileFilter(t, Options{Platform: (&systrap.Systrap{}).SeccompInfo()})
	for _, sysno := range []uintptr{unix.SYS_IO_SETUP, unix.SYS_IO_DESTROY, unix.SYS_IO_GETEVENTS, unix.SYS_IO_SUBMIT} {
		if filterAllows(t, compiled, sysno, [6]uint64{}) {
			t.Errorf("syscall %d is allowed", sysno)
		}
	}
	if isInstrumentationEnabled() {
		// Instrumentation allows every madvise(2) call.
		return
	}
	if filterAllows(t, compiled, unix.SYS_MADVISE, [6]uint64{0x1000, 4096, unix.MADV_POPULATE_READ}) {
		t.Error("madvise(MADV_POPULATE_READ) is allowed")
	}
}

// TestMadviseDontNeed verifies that the filter allows
// `madvise(MADV_DONTNEED)` only with NoMadvFree.
func TestMadviseDontNeed(t *testing.T) {
	if isInstrumentationEnabled() {
		// Instrumentation allows every madvise(2) call.
		return
	}
	const hugePage = 2 << 20
	for _, noMadvFree := range []bool{false, true} {
		compiled := compileFilter(t, Options{
			NoMadvFree: noMadvFree,
			Platform:   (&systrap.Systrap{}).SeccompInfo(),
		})
		for _, tc := range []struct {
			name    string
			length  uint64
			advice  uint64
			allowed bool
		}{
			{"MADV_DONTNEED one page", 4096, unix.MADV_DONTNEED, noMadvFree},
			{"MADV_DONTNEED one huge page", hugePage, unix.MADV_DONTNEED, noMadvFree},
			{"MADV_DONTNEED with only high length bits", 1 << 32, unix.MADV_DONTNEED, noMadvFree},
			{"MADV_FREE one page", 4096, unix.MADV_FREE, true},
			{"MADV_FREE one huge page", hugePage, unix.MADV_FREE, true},
		} {
			if allowed := filterAllows(t, compiled, unix.SYS_MADVISE, [6]uint64{0x1000, tc.length, tc.advice}); allowed != tc.allowed {
				t.Errorf("NoMadvFree=%t %s: allowed=%t, want %t", noMadvFree, tc.name, allowed, tc.allowed)
			}
		}
	}
}

// TestNoMadvFreeNotPrecompiled verifies that only filters for a host that
// supports MADV_FREE are precompiled.
func TestNoMadvFreeNotPrecompiled(t *testing.T) {
	opts, err := optionsToPrecompile()
	if err != nil {
		t.Fatalf("optionsToPrecompile() failed: %v", err)
	}
	for _, opt := range opts {
		if opt.NoMadvFree {
			t.Fatalf("options %q are precompiled", opt.ConfigKey())
		}
	}
}

// TestHostSupportsMadvFree verifies that the probe agrees with a direct
// `madvise(MADV_FREE)` call on the host.
func TestHostSupportsMadvFree(t *testing.T) {
	page, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatalf("mmap failed: %v", err)
	}
	defer unix.Munmap(page)
	madviseErr := unix.Madvise(page, unix.MADV_FREE)
	got, err := HostSupportsMadvFree()
	if err != nil {
		t.Fatalf("HostSupportsMadvFree() failed: %v", err)
	}
	if want := madviseErr == nil; got != want {
		t.Errorf("HostSupportsMadvFree() = %t, want %t (madvise(MADV_FREE): %v)", got, want, madviseErr)
	}
}

func TestMknodat(t *testing.T) {
	atFDCWD32 := int32(linux.AT_FDCWD)
	atFDCWD64 := int64(linux.AT_FDCWD)
	for _, hostFS := range []HostFSAccess{HostFSNone, HostFSReadOnly, HostFSReadWriteExistingFiles, HostFSReadWrite} {
		compiled := compileFilter(t, Options{
			HostFS:   hostFS,
			Platform: (&systrap.Systrap{}).SeccompInfo(),
		})
		canCreate := hostFS == HostFSReadWrite
		for _, tc := range []struct {
			name    string
			args    [6]uint64
			allowed bool
		}{
			{"regular file", [6]uint64{10, 0x1000, unix.S_IFREG | 0o644, 0}, canCreate},
			{"regular file setuid sticky", [6]uint64{0, 0x1000, unix.S_IFREG | 0o7777, 0}, canCreate},
			{"whiteout char device", [6]uint64{10, 0x1000, unix.S_IFCHR, 0}, canCreate},
			{"whiteout char device with perms", [6]uint64{10, 0x1000, unix.S_IFCHR | 0o644, 0}, canCreate},
			{"non-whiteout char device", [6]uint64{10, 0x1000, unix.S_IFCHR | 0o666, 0x0103}, false},
			{"regular file nonzero dev", [6]uint64{10, 0x1000, unix.S_IFREG | 0o644, 1}, false},
			{"dev high bits set", [6]uint64{10, 0x1000, unix.S_IFCHR, 1 << 32}, false},
			{"zero file type", [6]uint64{10, 0x1000, 0o644, 0}, false},
			{"fifo", [6]uint64{10, 0x1000, unix.S_IFIFO | 0o644, 0}, false},
			{"socket", [6]uint64{10, 0x1000, unix.S_IFSOCK | 0o644, 0}, false},
			{"block device", [6]uint64{10, 0x1000, unix.S_IFBLK | 0o644, 0}, false},
			{"directory", [6]uint64{10, 0x1000, unix.S_IFDIR | 0o755, 0}, false},
			{"symlink", [6]uint64{10, 0x1000, unix.S_IFLNK | 0o777, 0}, false},
			{"AT_FDCWD 32-bit", [6]uint64{uint64(uint32(atFDCWD32)), 0x1000, unix.S_IFREG | 0o644, 0}, false},
			{"AT_FDCWD 64-bit", [6]uint64{uint64(atFDCWD64), 0x1000, unix.S_IFREG | 0o644, 0}, false},
			{"negative FD", [6]uint64{^uint64(0), 0x1000, unix.S_IFREG | 0o644, 0}, false},
		} {
			if allowed := filterAllows(t, compiled, unix.SYS_MKNODAT, tc.args); allowed != tc.allowed {
				t.Errorf("HostFS=%v %s: allowed=%t, want %t", hostFS, tc.name, allowed, tc.allowed)
			}
		}
	}
}

// TestHostFSAccess verifies which host filesystem syscalls each level of
// HostFSAccess allows.
func TestHostFSAccess(t *testing.T) {
	const (
		dirFD      = 10
		procSelfFD = 7
		ptr        = 0x1000
		// never is higher than every level.
		never = HostFSReadWrite + 1
		// openFlags are the flags that every open by directfs has.
		openFlags = unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NOCTTY
		// reopenFlags are the flags that every reopen by directfs has.
		reopenFlags = unix.O_CLOEXEC | unix.O_NOCTTY
	)
	atFDCWD := int64(linux.AT_FDCWD)
	compiled := make(map[HostFSAccess]bpf.Program)
	for hostFS := HostFSNone; hostFS < never; hostFS++ {
		compiled[hostFS] = compileFilter(t, Options{
			HostFS:     hostFS,
			ProcSelfFD: procSelfFD,
			Platform:   (&systrap.Systrap{}).SeccompInfo(),
		})
	}
	instrumentation := instrumentationFilters()
	for _, tc := range []struct {
		name  string
		sysno uintptr
		args  [6]uint64
		// from is the lowest level that allows the syscall.
		from HostFSAccess
	}{
		{"look up", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDONLY | unix.O_NONBLOCK | openFlags}, HostFSReadOnly},
		{"look up with O_PATH", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_PATH | openFlags}, HostFSReadOnly},
		{"look up directory", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDONLY | unix.O_NONBLOCK | unix.O_DIRECTORY | openFlags}, HostFSReadOnly},
		{"look up and follow symlink", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOCTTY}, never},
		{"look up without O_CLOEXEC", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NOCTTY}, never},
		{"look up without O_NOCTTY", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC}, never},
		{"look up with O_DIRECT", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDONLY | unix.O_DIRECT | openFlags}, never},
		{"look up from AT_FDCWD", unix.SYS_OPENAT, [6]uint64{uint64(atFDCWD), ptr, unix.O_RDONLY | openFlags}, never},
		{"open child write-only", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_WRONLY | openFlags}, never},
		{"open child read-write", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDWR | openFlags}, never},
		{"open child and truncate", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_RDONLY | unix.O_TRUNC | openFlags}, never},
		{"create child", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_CREAT | unix.O_EXCL | unix.O_RDWR | openFlags, 0o644}, HostFSReadWrite},
		{"create child read-only", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_CREAT | unix.O_EXCL | unix.O_RDONLY | openFlags, 0o644}, HostFSReadWrite},
		{"create child with access mode 3", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_CREAT | unix.O_EXCL | unix.O_ACCMODE | openFlags, 0o644}, HostFSReadWrite},
		{"create child without O_EXCL", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_CREAT | unix.O_RDWR | openFlags, 0o644}, never},
		{"create child and truncate", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_CREAT | unix.O_EXCL | unix.O_TRUNC | unix.O_RDWR | openFlags, 0o644}, never},
		{"create child and follow symlink", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_CREAT | unix.O_EXCL | unix.O_RDWR | reopenFlags, 0o644}, never},
		{"create child from AT_FDCWD", unix.SYS_OPENAT, [6]uint64{uint64(atFDCWD), ptr, unix.O_CREAT | unix.O_EXCL | unix.O_RDWR | openFlags, 0o644}, never},
		{"create unnamed child", unix.SYS_OPENAT, [6]uint64{dirFD, ptr, unix.O_TMPFILE | unix.O_RDWR | openFlags, 0o644}, never},
		{"reopen read-only", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDONLY | reopenFlags}, HostFSReadOnly},
		{"reopen read-write", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDWR | reopenFlags}, HostFSReadOnly},
		{"reopen and truncate", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_WRONLY | unix.O_TRUNC | reopenFlags}, HostFSReadOnly},
		{"reopen read-only and truncate", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDONLY | unix.O_TRUNC | reopenFlags}, HostFSReadOnly},
		{"reopen without O_CLOEXEC", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDONLY | unix.O_NOCTTY}, never},
		{"reopen without O_NOCTTY", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDONLY | unix.O_CLOEXEC}, never},
		{"reopen with O_APPEND", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_WRONLY | unix.O_APPEND | reopenFlags}, never},
		{"reopen with O_DIRECT", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDONLY | unix.O_DIRECT | reopenFlags}, never},
		{"reopen named pipe read-only", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDONLY | unix.O_NONBLOCK | reopenFlags}, HostFSReadOnly},
		{"reopen named pipe write-only", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_WRONLY | unix.O_NONBLOCK | reopenFlags}, HostFSReadOnly},
		{"reopen named pipe read-write", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDWR | unix.O_NONBLOCK | reopenFlags}, HostFSReadOnly},
		{"reopen named pipe and truncate", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_WRONLY | unix.O_TRUNC | unix.O_NONBLOCK | reopenFlags}, HostFSReadOnly},
		{"reopen and create", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDWR | unix.O_CREAT | reopenFlags, 0o644}, never},
		{"reopen as unnamed file", unix.SYS_OPENAT, [6]uint64{procSelfFD, ptr, unix.O_RDWR | unix.O_TMPFILE | reopenFlags, 0o644}, never},
		{"getdents64", unix.SYS_GETDENTS64, [6]uint64{dirFD, ptr, 4096}, HostFSReadOnly},
		{"readlinkat", unix.SYS_READLINKAT, [6]uint64{dirFD, ptr, ptr, 128}, HostFSReadOnly},
		{"statx by name", unix.SYS_STATX, [6]uint64{dirFD, ptr, unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT, unix.STATX_BASIC_STATS, ptr}, HostFSReadOnly},
		{"statx by name and follow symlink", unix.SYS_STATX, [6]uint64{dirFD, ptr, unix.AT_NO_AUTOMOUNT, unix.STATX_BASIC_STATS, ptr}, never},
		{"fstatat", unix.SYS_NEWFSTATAT, [6]uint64{dirFD, ptr, ptr, unix.AT_SYMLINK_NOFOLLOW}, never},
		{"fgetxattr", unix.SYS_FGETXATTR, [6]uint64{dirFD, ptr, ptr, 128}, HostFSReadOnly},
		{"flistxattr", unix.SYS_FLISTXATTR, [6]uint64{dirFD, ptr, 128}, HostFSReadOnly},
		{"fsetxattr", unix.SYS_FSETXATTR, [6]uint64{dirFD, ptr, ptr, 8, 0}, HostFSReadOnly},
		{"fremovexattr", unix.SYS_FREMOVEXATTR, [6]uint64{dirFD, ptr}, HostFSReadOnly},
		{"fchmod", unix.SYS_FCHMOD, [6]uint64{dirFD, 0o644}, HostFSReadWriteExistingFiles},
		{"fchmodat", unix.SYS_FCHMODAT, [6]uint64{procSelfFD, ptr, 0o644}, HostFSReadWriteExistingFiles},
		{"fchmodat outside procSelfFD", unix.SYS_FCHMODAT, [6]uint64{dirFD, ptr, 0o644}, never},
		{"fchownat", unix.SYS_FCHOWNAT, [6]uint64{dirFD, ptr, 1, 1, unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW}, HostFSReadWriteExistingFiles},
		{"utimensat by name", unix.SYS_UTIMENSAT, [6]uint64{procSelfFD, ptr, ptr, 0}, HostFSReadWrite},
		{"utimensat by name with AT_SYMLINK_NOFOLLOW", unix.SYS_UTIMENSAT, [6]uint64{procSelfFD, ptr, ptr, unix.AT_SYMLINK_NOFOLLOW}, never},
		{"utimensat by name outside procSelfFD", unix.SYS_UTIMENSAT, [6]uint64{dirFD, ptr, ptr, 0}, never},
		{"mkdirat", unix.SYS_MKDIRAT, [6]uint64{dirFD, ptr, 0o755}, HostFSReadWrite},
		{"mknodat", unix.SYS_MKNODAT, [6]uint64{dirFD, ptr, unix.S_IFREG | 0o644, 0}, HostFSReadWrite},
		{"symlinkat", unix.SYS_SYMLINKAT, [6]uint64{ptr, dirFD, ptr}, HostFSReadWrite},
		{"linkat", unix.SYS_LINKAT, [6]uint64{procSelfFD, ptr, dirFD, ptr, unix.AT_SYMLINK_FOLLOW}, HostFSReadWrite},
		{"renameat2", unix.SYS_RENAMEAT2, [6]uint64{dirFD, ptr, dirFD, ptr, 0}, HostFSReadWrite},
		{"renameat2 with RENAME_NOREPLACE", unix.SYS_RENAMEAT2, [6]uint64{dirFD, ptr, dirFD, ptr, unix.RENAME_NOREPLACE}, HostFSReadWrite},
		{"renameat2 with RENAME_EXCHANGE", unix.SYS_RENAMEAT2, [6]uint64{dirFD, ptr, dirFD, ptr, unix.RENAME_EXCHANGE}, HostFSReadWrite},
		{"renameat2 with RENAME_WHITEOUT", unix.SYS_RENAMEAT2, [6]uint64{dirFD, ptr, dirFD, ptr, unix.RENAME_WHITEOUT}, never},
		{"unlinkat", unix.SYS_UNLINKAT, [6]uint64{dirFD, ptr, 0}, HostFSReadWrite},
		{"unlinkat with AT_REMOVEDIR", unix.SYS_UNLINKAT, [6]uint64{dirFD, ptr, unix.AT_REMOVEDIR}, HostFSReadWrite},
		{"unlinkat with another flag", unix.SYS_UNLINKAT, [6]uint64{dirFD, ptr, unix.AT_REMOVEDIR | unix.AT_SYMLINK_NOFOLLOW}, never},
	} {
		// Instrumentation such as -race can allow a syscall for every
		// configuration.
		_, instrumented := instrumentation.Get(tc.sysno).(seccomp.MatchAll)
		for hostFS, program := range compiled {
			if allowed, want := filterAllows(t, program, tc.sysno, tc.args), instrumented || hostFS >= tc.from; allowed != want {
				t.Errorf("HostFS=%v %s: allowed=%t, want %t", hostFS, tc.name, allowed, want)
			}
		}
	}
}

// TestDeviceGoferOpen verifies that only a sandbox with a device proxy and
// read-write host filesystem access can open a host file that exists for
// writing from a directory FD.
func TestDeviceGoferOpen(t *testing.T) {
	if isInstrumentationEnabled() {
		t.Skip("instrumentation filters allow more")
	}
	const (
		dirFD     = 10
		ptr       = 0x1000
		openFlags = unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NOCTTY
	)
	atFDCWD := int64(linux.AT_FDCWD)
	nvproxy := Options{NVProxy: true, NVProxyCaps: nvconf.DefaultDriverCaps, HostFS: HostFSReadWrite}
	nvproxyNone := nvproxy
	nvproxyNone.HostFS = HostFSNone
	for _, tc := range []struct {
		name    string
		opt     Options
		dirFD   uint64
		flags   uint64
		allowed bool
	}{
		{"nvproxy", nvproxy, dirFD, unix.O_RDWR | openFlags, true},
		{"tpuproxy", Options{TPUProxy: true, HostFS: HostFSReadWrite}, dirFD, unix.O_RDWR | openFlags, true},
		{"rdmaproxy", Options{RDMAProxy: true, HostFS: HostFSReadWrite}, dirFD, unix.O_WRONLY | openFlags, true},
		{"follows symlinks", nvproxy, dirFD, unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOCTTY, false},
		{"without O_NOCTTY", nvproxy, dirFD, unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC, false},
		{"without O_CLOEXEC", nvproxy, dirFD, unix.O_RDWR | unix.O_NOFOLLOW | unix.O_NOCTTY, false},
		{"creates", nvproxy, dirFD, unix.O_RDWR | unix.O_CREAT | openFlags, false},
		{"truncates", nvproxy, dirFD, unix.O_RDWR | unix.O_TRUNC | openFlags, false},
		{"from AT_FDCWD", nvproxy, uint64(atFDCWD), unix.O_RDWR | openFlags, false},
		{"no device proxy", Options{HostFS: HostFSReadWrite}, dirFD, unix.O_RDWR | openFlags, false},
		{"no host filesystem access", nvproxyNone, dirFD, unix.O_RDWR | openFlags, false},
	} {
		tc.opt.Platform = (&systrap.Systrap{}).SeccompInfo()
		if allowed := filterAllows(t, compileFilter(t, tc.opt), unix.SYS_OPENAT, [6]uint64{tc.dirFD, ptr, tc.flags}); allowed != tc.allowed {
			t.Errorf("%s: allowed=%t, want %t", tc.name, allowed, tc.allowed)
		}
	}
}

// TestBaseRules verifies base Sentry rules and base cgo-Sentry rules.
func TestBaseRules(t *testing.T) {
	if isInstrumentationEnabled() {
		t.Skip("instrumentation filters allow more")
	}
	const (
		fd           = 10
		controllerFD = 5
		ptr          = 0x1000
	)
	noFD := ^uint64(0)
	base := compileFilter(t, Options{ControllerFD: controllerFD, Platform: (&systrap.Systrap{}).SeccompInfo()})
	cgo := compileFilter(t, Options{ControllerFD: controllerFD, CgoEnabled: true, Platform: (&systrap.Systrap{}).SeccompInfo()})
	for _, tc := range []struct {
		name    string
		sysno   uintptr
		args    [6]uint64
		allowed bool
		// cgoAllowed is true if a Sentry with cgo can make the syscall.
		cgoAllowed bool
	}{
		{"accept4 on the control server", unix.SYS_ACCEPT4, [6]uint64{controllerFD, ptr, ptr, 0}, true, true},
		{"accept4 with SOCK_CLOEXEC", unix.SYS_ACCEPT4, [6]uint64{controllerFD, ptr, ptr, unix.SOCK_CLOEXEC}, false, false},
		{"accept4 on another FD", unix.SYS_ACCEPT4, [6]uint64{fd, ptr, ptr, 0}, false, false},
		{"listen", unix.SYS_LISTEN, [6]uint64{controllerFD, 16}, false, false},
		{"getsockopt SO_PEERCRED", unix.SYS_GETSOCKOPT, [6]uint64{fd, unix.SOL_SOCKET, unix.SO_PEERCRED}, false, false},
		{"getsockopt SO_ERROR", unix.SYS_GETSOCKOPT, [6]uint64{fd, unix.SOL_SOCKET, unix.SO_ERROR}, false, false},
		{"getsockopt SO_TYPE", unix.SYS_GETSOCKOPT, [6]uint64{fd, unix.SOL_SOCKET, unix.SO_TYPE}, true, true},
		{"gettimeofday", unix.SYS_GETTIMEOFDAY, [6]uint64{ptr, 0}, false, true},
		{"mmap MAP_SHARED", unix.SYS_MMAP, [6]uint64{0, 4096, unix.PROT_READ, unix.MAP_SHARED, fd, 0}, true, true},
		{"mmap MAP_PRIVATE|MAP_ANONYMOUS", unix.SYS_MMAP, [6]uint64{0, 4096, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, noFD, 0}, true, true},
		{"mmap MAP_PRIVATE of a file", unix.SYS_MMAP, [6]uint64{0, 4096, unix.PROT_READ, unix.MAP_PRIVATE, fd, 0}, false, true},
		{"mmap MAP_STACK", unix.SYS_MMAP, [6]uint64{0, 4096, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_STACK, noFD, 0}, false, true},
		{"mmap MAP_NORESERVE", unix.SYS_MMAP, [6]uint64{0, 4096, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_NORESERVE, noFD, 0}, false, true},
		{"mprotect PROT_READ|PROT_WRITE", unix.SYS_MPROTECT, [6]uint64{ptr, 4096, unix.PROT_READ | unix.PROT_WRITE}, true, true},
		{"mprotect PROT_READ", unix.SYS_MPROTECT, [6]uint64{ptr, 4096, unix.PROT_READ}, false, true},
		{"statx by FD", unix.SYS_STATX, [6]uint64{fd, ptr, unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, ptr}, true, true},
		{"statx by FD with a sync type", unix.SYS_STATX, [6]uint64{fd, ptr, unix.AT_EMPTY_PATH | unix.AT_STATX_FORCE_SYNC, unix.STATX_BASIC_STATS, ptr}, true, true},
		{"statx by FD with AT_SYMLINK_NOFOLLOW", unix.SYS_STATX, [6]uint64{fd, ptr, unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, ptr}, false, false},
		{"tee", unix.SYS_TEE, [6]uint64{fd, fd, 1, unix.SPLICE_F_NONBLOCK}, false, false},
	} {
		if allowed := filterAllows(t, base, tc.sysno, tc.args); allowed != tc.allowed {
			t.Errorf("%s: allowed=%t, want %t", tc.name, allowed, tc.allowed)
		}
		if allowed := filterAllows(t, cgo, tc.sysno, tc.args); allowed != tc.cgoAllowed {
			t.Errorf("%s with cgo: allowed=%t, want %t", tc.name, allowed, tc.cgoAllowed)
		}
	}
}

// TestProfileOpenat verifies that the profile filters only open files from
// AT_FDCWD.
func TestProfileOpenat(t *testing.T) {
	if isInstrumentationEnabled() {
		t.Skip("instrumentation filters allow more")
	}
	const ptr = 0x1000
	atFDCWD := int64(linux.AT_FDCWD)
	compiled := compileFilter(t, Options{ProfileEnable: true, Platform: (&systrap.Systrap{}).SeccompInfo()})
	for _, tc := range []struct {
		name    string
		args    [6]uint64
		allowed bool
	}{
		{"O_RDONLY from AT_FDCWD", [6]uint64{uint64(atFDCWD), ptr, unix.O_RDONLY | unix.O_CLOEXEC}, true},
		{"O_RDONLY from a directory FD", [6]uint64{10, ptr, unix.O_RDONLY | unix.O_CLOEXEC}, false},
		{"O_WRONLY from AT_FDCWD", [6]uint64{uint64(atFDCWD), ptr, unix.O_WRONLY | unix.O_CLOEXEC}, false},
	} {
		if allowed := filterAllows(t, compiled, unix.SYS_OPENAT, tc.args); allowed != tc.allowed {
			t.Errorf("%s: allowed=%t, want %t", tc.name, allowed, tc.allowed)
		}
	}
}

// TestNetstackLinkBatches verifies that only a sandbox without host
// networking can read and write packets in batches.
func TestNetstackLinkBatches(t *testing.T) {
	const (
		fd  = 10
		ptr = 0x1000
	)
	for _, hostNetwork := range []bool{false, true} {
		compiled := compileFilter(t, Options{HostNetwork: hostNetwork, Platform: (&systrap.Systrap{}).SeccompInfo()})
		for _, tc := range []struct {
			name  string
			sysno uintptr
			args  [6]uint64
		}{
			{"recvmmsg", unix.SYS_RECVMMSG, [6]uint64{fd, ptr, fdbased.MaxMsgsPerRecv, unix.MSG_DONTWAIT, 0}},
			{"sendmmsg", unix.SYS_SENDMMSG, [6]uint64{fd, ptr, 1, unix.MSG_DONTWAIT}},
		} {
			if allowed := filterAllows(t, compiled, tc.sysno, tc.args); allowed == hostNetwork {
				t.Errorf("HostNetwork=%t %s: allowed=%t, want %t", hostNetwork, tc.name, allowed, !hostNetwork)
			}
		}
	}
}
