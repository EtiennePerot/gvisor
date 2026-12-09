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

package config

import (
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/seccomp"
	goferfilter "gvisor.dev/gvisor/runsc/gofer/filter"
)

// TestOptionsConfigKey verifies the behavior of `Options.ConfigKey`.
func TestOptionsConfigKey(t *testing.T) {
	// mutateFn mutates the value of a specific Options field.
	type mutateFn func(t *testing.T, opt *Options)

	defaultOpt := Options{
		Mode: ProxyMode,
	}

	// Map of `Options` struct field names mapped to a function to mutate them.
	// This should only contain fields which influence the configuration.
	// Calling the mutation function of these should change the value of
	// `Options.ConfigKey`.
	configFields := map[string]mutateFn{
		"ProfileEnabled": func(_ *testing.T, opt *Options) { opt.ProfileEnabled = !opt.ProfileEnabled },
		"CgoEnabled":     func(_ *testing.T, opt *Options) { opt.CgoEnabled = !opt.CgoEnabled },
		"Mode": func(t *testing.T, opt *Options) {
			switch opt.Mode {
			case ProxyMode:
				opt.Mode = PasstMode
			case PasstMode:
				opt.Mode = ProxyMode
			default:
				t.Fatalf("invalid mode: %v", opt.Mode)
			}
		},
		"ExtraRules": func(_ *testing.T, opt *Options) {
			if len(opt.ExtraRules) == 0 {
				opt.ExtraRules = []seccomp.SyscallRules{
					seccomp.NewSyscallRules().Add(uintptr(123456), seccomp.MatchAll{}),
				}
			} else {
				opt.ExtraRules = nil
			}
		},
	}

	t.Run("fields are exhaustive", func(t *testing.T) {
		for i := 0; i < reflect.ValueOf(defaultOpt).NumField(); i++ {
			f := reflect.TypeOf(defaultOpt).Field(i)
			if _, found := configFields[f.Name]; !found {
				t.Fatalf("field `Options.%s` is not known to TestOptionsConfigKey; please add it", f.Name)
			}
		}
	})

	t.Run("mutating config fields causes ConfigKey to change", func(t *testing.T) {
		opt := defaultOpt // Make a copy, as we're about to mutate it.
		key := opt.ConfigKey()
		for name, mutateFn := range configFields {
			mutateFn(t, &opt)
			newKey := opt.ConfigKey()
			if key == newKey {
				t.Fatalf("mutating config field %q did not cause the ConfigKey to change: %q", name, key)
			}
			key = newKey
		}
	})
}

// TestPrecompiledPrograms verifies that all option variants precompile
// successfully, that their names are unique, and that each of them renders
// with the variable values that this process would use at runtime.
func TestPrecompiledPrograms(t *testing.T) {
	programs, err := PrecompiledPrograms()
	if err != nil {
		t.Fatalf("PrecompiledPrograms() failed: %v", err)
	}
	byName := make(map[string]int, len(programs))
	for i, program := range programs {
		if prev, dup := byName[program.Name]; dup {
			t.Errorf("programs %d and %d have the same name: %q", prev, i, program.Name)
		}
		byName[program.Name] = i
	}
	for _, cgo := range []bool{false, true} {
		for _, mode := range []Mode{ProxyMode, PasstMode} {
			key := (Options{CgoEnabled: cgo, Mode: mode}).ConfigKey()
			if _, found := byName[key]; !found {
				t.Errorf("no precompiled program for ConfigKey %q", key)
			}
		}
		for _, mode := range []Mode{0, Mode(99)} {
			key := (Options{CgoEnabled: cgo, Mode: mode}).ConfigKey()
			if _, found := byName[key]; found {
				t.Errorf("unexpected precompiled program for invalid mode %v (ConfigKey %q)", mode, key)
			}
		}
	}
	for _, opt := range optionsToPrecompile() {
		i, found := byName[opt.ConfigKey()]
		if !found {
			t.Errorf("no precompiled program for options %v", opt.ConfigKey())
			continue
		}
		if _, err := programs[i].RenderInstructions(opt.Vars()); err != nil {
			t.Errorf("cannot render precompiled program for options %v: %v", opt.ConfigKey(), err)
		}
	}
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

func TestRules(t *testing.T) {
	rules, _ := Rules(Options{Mode: ProxyMode})

	// Check some allowed syscalls
	allowed := []uintptr{
		unix.SYS_READ,
		unix.SYS_WRITE,
		unix.SYS_RECVMMSG,
		unix.SYS_SENDMMSG,
		unix.SYS_CONNECT,
		unix.SYS_EPOLL_CTL,
		unix.SYS_MMAP,
		unix.SYS_PREAD64,
		unix.SYS_TGKILL,
	}
	for _, sys := range allowed {
		if !rules.Has(sys) {
			t.Errorf("Rules().Has(%d) = false, want true", sys)
		}
	}

	// Check some denied syscalls. Instrumented builds (-race, -msan) allow
	// additional syscalls (e.g. openat under -race) through
	// goferfilter.InstrumentationFilters(), so skip any that it permits.
	instrumentation := goferfilter.InstrumentationFilters()
	denied := []uintptr{
		unix.SYS_OPENAT,
		unix.SYS_EXECVE,
		unix.SYS_BIND,
		unix.SYS_LISTEN,
		unix.SYS_ACCEPT,
		unix.SYS_RECVMSG,
		unix.SYS_SENDMSG,
		unix.SYS_PTRACE,
		unix.SYS_MOUNT,
		unix.SYS_MPROTECT,
		unix.SYS_GETTIMEOFDAY,
	}
	for _, sys := range denied {
		if instrumentation.Has(sys) {
			continue
		}
		if rules.Has(sys) {
			t.Errorf("Rules().Has(%d) = true, want false", sys)
		}
	}

	// Only proxy mode opens and configures sockets, and uses the fdbased
	// endpoint for I/O.
	proxyOnly := []uintptr{
		unix.SYS_SOCKET,
		unix.SYS_CONNECT,
		unix.SYS_GETSOCKOPT,
		unix.SYS_SETSOCKOPT,
		unix.SYS_GETPEERNAME,
		unix.SYS_GETSOCKNAME,
		unix.SYS_SHUTDOWN,
		unix.SYS_PPOLL,
		unix.SYS_READV,
		unix.SYS_WRITEV,
		unix.SYS_RECVMMSG,
		unix.SYS_SENDMMSG,
	}
	for _, sys := range proxyOnly {
		if !rules.Has(sys) {
			t.Errorf("Rules().Has(%d) = false, want true", sys)
		}
	}
	passtRules, _ := Rules(Options{Mode: PasstMode})
	for _, sys := range []uintptr{
		unix.SYS_READ,
		unix.SYS_WRITE,
	} {
		if !passtRules.Has(sys) {
			t.Errorf("Rules(Mode: PasstMode).Has(%d) = false, want true", sys)
		}
	}
	for _, sys := range slices.Concat(proxyOnly, denied) {
		if instrumentation.Has(sys) {
			continue
		}
		if passtRules.Has(sys) {
			t.Errorf("Rules(Mode: PasstMode).Has(%d) = true, want false", sys)
		}
	}
}

func TestRulesInvalidMode(t *testing.T) {
	for _, mode := range []Mode{0, Mode(99)} {
		func() {
			defer func() {
				r := recover()
				if r == nil {
					t.Errorf("Rules(Mode: %v) did not panic, want panic", mode)
					return
				}
				if want := "invalid netgofer mode"; !strings.Contains(fmt.Sprint(r), want) {
					t.Errorf("Rules(Mode: %v) panicked with %q, want message containing %q", mode, r, want)
				}
			}()
			Rules(Options{Mode: mode})
		}()
	}
}

func TestRulesExtraRules(t *testing.T) {
	const extraSyscall = uintptr(123456)
	rules, _ := Rules(Options{
		Mode: ProxyMode,
		ExtraRules: []seccomp.SyscallRules{
			seccomp.NewSyscallRules().Add(extraSyscall, seccomp.MatchAll{}),
		},
	})
	if !rules.Has(extraSyscall) {
		t.Fatalf("Rules().Has(%d) = false, want true", extraSyscall)
	}
}

func TestRulesProxyModeExtraFilters(t *testing.T) {
	const extraSyscall = uintptr(123456)
	saved := proxyModeExtraFilters
	t.Cleanup(func() { proxyModeExtraFilters = saved })

	for _, test := range []struct {
		name      string
		extra     func() seccomp.SyscallRules
		wantProxy bool
	}{
		{
			// Checks that rules() works when the hook is unset.
			name: "nil",
		},
		{
			name: "set",
			extra: func() seccomp.SyscallRules {
				return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					extraSyscall: seccomp.MatchAll{},
				})
			},
			wantProxy: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxyModeExtraFilters = test.extra
			if rules, _ := Rules(Options{Mode: ProxyMode}); rules.Has(extraSyscall) != test.wantProxy {
				t.Errorf("Rules(Mode: ProxyMode).Has(%d) = %t, want %t", extraSyscall, !test.wantProxy, test.wantProxy)
			}
			if rules, _ := Rules(Options{Mode: PasstMode}); rules.Has(extraSyscall) {
				t.Errorf("Rules(Mode: PasstMode).Has(%d) = true, want false", extraSyscall)
			}
		})
	}
}
