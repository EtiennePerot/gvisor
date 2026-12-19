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

package prewarmer_test

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostos"
	"gvisor.dev/gvisor/pkg/test/testutil"
)

// highestOpenFD returns the highest FD number currently open in this
// process.
func highestOpenFD(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("cannot list /proc/self/fd: %v", err)
	}
	highest := -1
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if fd > highest {
			highest = fd
		}
	}
	if highest == -1 {
		t.Fatalf("cannot determine highest open FD")
	}
	return highest
}

// timedRun runs cmd and returns its wall time.
func timedRun(t *testing.T, cmd *exec.Cmd) time.Duration {
	t.Helper()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	start := time.Now()
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v failed: %v", cmd.Args, err)
	}
	return time.Since(start)
}

func p50(durations []time.Duration) time.Duration {
	sorted := append([]time.Duration(nil), durations...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[len(sorted)/2]
}

// TestPrewarmerSpeedsUpFDTableExpansion verifies the assumptions about Linux
// kernel implementation details made in `prewarmer.c` which make it
// worthwhile.
// If this test fails, then either the Linux kernel or the Go runtime
// may have changed, and it is time to consider retiring `prewarmer.c`.
func TestPrewarmerSpeedsUpFDTableExpansion(t *testing.T) {
	prewarmer, err := testutil.FindFile("runsc/prewarmer/gvisor-sentry-prewarmer")
	if err != nil {
		t.Fatalf("cannot find gvisor-sentry-prewarmer binary: %v", err)
	}
	expander, err := testutil.FindFile("runsc/prewarmer/fdtable_expander")
	if err != nil {
		t.Fatalf("cannot find fdtable_expander binary: %v", err)
	}

	// The children we'll spawn inherit their FD table size from the test
	// process, so if we already have an FD table large enough, the prewarmer
	// will be a no-op. We cannot ask the kernel to shrink the FD table, so
	// all we can do is skip the test in such a case.
	if fd := highestOpenFD(t); fd >= 64 {
		t.Skipf("test process has FD %d open, so child processes inherit a pre-expanded FD table; this environment cannot exercise the expansion the prewarmer exists to avoid", fd)
	}

	expanderFile, err := os.Open(expander)
	if err != nil {
		t.Fatalf("cannot open fdtable_expander binary: %v", err)
	}
	defer expanderFile.Close()
	prewarmedCommand := func() *exec.Cmd {
		cmd := exec.Command(prewarmer)
		cmd.Args[0] = "fdtable_expander"
		cmd.ExtraFiles = []*os.File{expanderFile}
		return cmd
	}

	// One untimed run with both binaries involved just to warm the page cache:
	timedRun(t, prewarmedCommand())

	const runs = 32 // Number of runs to do.

	var alone, prewarmed []time.Duration
	for i := 0; i < runs; i++ {
		alone = append(alone, timedRun(t, exec.Command(expander)))
	}
	for i := 0; i < runs; i++ {
		prewarmed = append(prewarmed, timedRun(t, prewarmedCommand()))
	}

	p50Alone, p50Prewarmed := p50(alone), p50(prewarmed)
	t.Logf("fdtable_expander alone: p50 = %v over %d runs", p50Alone, runs)
	t.Logf("fdtable_expander with prewarmer: p50 = %v over %d runs", p50Prewarmed, runs)
	if p50Prewarmed >= p50Alone {
		t.Errorf("prewarming did not speed up FD table expansion: p50 with prewarmer (%v) >= p50 without (%v); either the kernel no longer stalls multi-threaded FD table expansion (and the prewarmer should be deleted), or the prewarmer is broken", p50Prewarmed, p50Alone)
	}
}

// mountNamespaceReportEnv makes the test binary report the mount namespace
// that `gvisor-sentry-prewarmer` left it in.
// Its value is the mount namespace of the test.
const mountNamespaceReportEnv = "PREWARMER_TEST_REPORT_MOUNT_NAMESPACE"

// procSelfFDMountFD is the FD number of the flag: the one after the stdio FDs
// and the binary to execute.
const procSelfFDMountFD = 4

func TestMain(m *testing.M) {
	if os.Getenv(mountNamespaceReportEnv) != "" {
		if err := reportMountNamespace(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// reportMountNamespace prints `"copy"` and the arguments if the prewarmer
// removed the flag for the mount of the FD directory.
// Otherwise it prints the mount table as seen from the directory at
// `procSelfFDMountFD`.
func reportMountNamespace() error {
	runtime.LockOSThread()
	if !slices.ContainsFunc(os.Args, func(arg string) bool { return strings.HasPrefix(arg, "--proc-self-fd-mount-fd=") }) {
		if link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", procSelfFDMountFD+1)); err == nil && strings.HasPrefix(link, "mnt:[") {
			return fmt.Errorf("FD %d is the mount namespace %s after a copy", procSelfFDMountFD+1, link)
		}
		// The copy is a new mount namespace.
		if current, err := os.Readlink("/proc/self/ns/mnt"); err == nil && current == os.Getenv(mountNamespaceReportEnv) {
			return fmt.Errorf("the process is in the mount namespace %s of the test after a copy", current)
		}
		fmt.Println("copy", os.Args[1:])
		return nil
	}
	// The root directory is still the one of the host.
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return err
	}
	var mount, parent, fdDir unix.Stat_t
	if err := unix.Fstat(procSelfFDMountFD, &mount); err != nil {
		return err
	}
	if err := unix.Stat("/proc/self/fd", &fdDir); err != nil {
		return err
	}
	if mount.Dev != fdDir.Dev || mount.Ino != fdDir.Ino {
		return fmt.Errorf("FD %d is not the FD directory of the process", procSelfFDMountFD)
	}
	if err := unix.Fstatat(procSelfFDMountFD, "..", &parent, 0); err != nil {
		return err
	}
	if parent.Dev != mount.Dev || parent.Ino != mount.Ino {
		return fmt.Errorf("a path from FD %d can leave the FD directory of the process", procSelfFDMountFD)
	}
	left, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", procSelfFDMountFD+1))
	if err != nil {
		return err
	}
	if current, err := os.Readlink("/proc/self/ns/mnt"); err != nil || !strings.HasPrefix(left, "mnt:[") || left == current {
		return fmt.Errorf("FD %d is %q, want the mount namespace that the prewarmer left; the process is in %q (%v)", procSelfFDMountFD+1, left, current, err)
	}
	if err := unix.Fchdir(procSelfFDMountFD); err != nil {
		return err
	}
	if err := unix.Chroot("."); err != nil {
		return err
	}
	// The mount table lists what the process reaches from its root.
	table, err := fs.ReadFile(proc.FS(), "thread-self/mountinfo")
	if err != nil {
		return err
	}
	fmt.Print(string(table))
	return nil
}

// TestPrewarmerMakesMountNamespace checks the mount namespace that the
// prewarmer makes where the kernel can: one private read-only mount of the FD
// directory of the process, at the FD number of the flag, with the mount
// namespace that it left at the next one.
// Where the kernel cannot, the prewarmer must remove the flag.
func TestPrewarmerMakesMountNamespace(t *testing.T) {
	prewarmer, err := testutil.FindFile("runsc/prewarmer/gvisor-sentry-prewarmer")
	if err != nil {
		t.Fatalf("cannot find gvisor-sentry-prewarmer binary: %v", err)
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatalf("cannot open the test binary: %v", err)
	}
	defer self.Close()
	testMountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatalf("cannot read the mount namespace: %v", err)
	}
	unshare := func(args ...string) (string, error) {
		cmd := exec.Command("unshare", args...)
		cmd.ExtraFiles = []*os.File{self}
		cmd.Env = append(os.Environ(), mountNamespaceReportEnv+"="+testMountNS)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := unshare("--user", "--map-root-user", "--mount", "true"); err != nil {
		t.Skipf("cannot make a user namespace with a mount namespace: %v; output: %q", err, out)
	}
	flag := fmt.Sprintf("--proc-self-fd-mount-fd=%d", procSelfFDMountFD)

	// Without procfs, the kernel refuses the mount namespace of the prewarmer.
	out, err := unshare("--user", "--map-root-user", "--mount", "/bin/sh", "-c", `mount -t tmpfs tmpfs /proc && exec "$@"`, "sh", prewarmer, "--first", flag, flag, "last")
	if want := "copy [--first last]\n"; err != nil || out != want {
		t.Errorf("prewarmer without procfs: %v, output %q; want %q", err, out, want)
	}

	// The mount must take the FD number of the flag.
	// The FD number of the flag must be above the binary to execute.
	for _, fd := range []int{procSelfFDMountFD + 2, procSelfFDMountFD - 1} {
		out, err = unshare("--user", "--map-root-user", prewarmer, fmt.Sprintf("--proc-self-fd-mount-fd=%d", fd), "last")
		if want := "copy [last]\n"; err != nil || out != want {
			t.Errorf("prewarmer with a flag for the FD number %d: %v, output %q; want %q", fd, err, out, want)
		}
	}

	version, err := hostos.KernelVersion()
	if err != nil {
		t.Fatalf("hostos.KernelVersion() failed: %v", err)
	}
	for _, namespaces := range [][]string{
		// The mounts of a host are shared mounts.
		// The prewarmer is the only process of this mount namespace, as
		// after the exit of `runsc create`.
		{"--user", "--map-root-user", "--mount", "--propagation=shared"},
		// The user namespace of a container spec is in the mount namespace
		// of `runsc`.
		{"--user", "--map-root-user"},
		// The process can inherit FDs that `runsc` did not pass.
		{"--user", "--map-root-user", "/bin/sh", "-c", fmt.Sprintf(`exec "$@" %d</dev/null %d</dev/null`, procSelfFDMountFD, procSelfFDMountFD+1), "sh"},
	} {
		out, err := unshare(append(namespaces, prewarmer, flag)...)
		if err != nil {
			t.Fatalf("prewarmer in unshare %v: %v; output: %q", namespaces, err, out)
		}
		if strings.HasPrefix(out, "copy") {
			if version.LessThan(7, 0) {
				t.Skipf("the prewarmer made a copy of the mount namespace; Linux %v cannot make a mount namespace with open_tree", version)
			}
			t.Fatalf("prewarmer in unshare %v made a copy of the mount namespace on Linux %v", namespaces, version)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 1 {
			t.Fatalf("the mount namespace from unshare %v has %d mounts, want 1: %q", namespaces, len(lines), out)
		}
		// Mount ID, parent ID, device, root, mount point, options, optional
		// fields, separator, type.
		// The last option is the access time option of the procfs mount of
		// the host.
		fields := strings.Fields(lines[0])
		if len(fields) < 8 || fields[4] != "/" || !strings.HasPrefix(fields[5], "ro,nosuid,nodev,noexec,") || fields[6] != "-" || fields[7] != "proc" {
			t.Errorf("mount of the FD directory from unshare %v: %q, want a private procfs mount at / with the options ro,nosuid,nodev,noexec", namespaces, lines[0])
		}
	}
}

// removeMountFDFlag is a shell line that removes the flag for the mount of the
// FD directory from the arguments, as the prewarmer does when the mount
// namespace that it makes is a copy.
const removeMountFDFlag = `for a; do shift; case "$a" in --proc-self-fd-mount-fd=*) ;; *) set -- "$@" "$a" ;; esac; done` + "\n"

// asIfRunscAsked holds shell lines that give the arguments the form that they
// have when `runsc` asks the prewarmer for the mount namespace, which it does
// only from Linux 7.0.
// They add the flag for the mount of the FD directory before the container ID
// if it is absent, set `fd` to its FD number, and name the mount namespace of
// the script in `--runsc-mount-ns-inode`.
const asIfRunscAsked = `ns="$(stat -L -c %i /proc/self/ns/mnt)"; fd=100; flag=--proc-self-fd-mount-fd=$fd; n=$#` + "\n" +
	`for a; do n=$((n - 1)); shift; case "$a" in --proc-self-fd-mount-fd=*) flag=; fd="${a#*=}" ;; --runsc-mount-ns-inode=*) a="--runsc-mount-ns-inode=$ns" ;; esac; [ "$n" = 0 ] && set -- "$@" $flag; set -- "$@" "$a"; done` + "\n"

// remapLogRegexp matches the timing log line emitted by the Sentry when it
// remaps its stdio FDs to high FD numbers in `loader.go`.
// Used to parse the duration out of the logs.
var remapLogRegexp = regexp.MustCompile(`Remapped stdio FDs to \[\d+, \d+\] in (\S+)`)

// runscDo runs `runsc --rootless do /bin/true` with the given sidecar
// directory and returns the stdio remap duration parsed from the Sentry's
// logs (and the whole logs too).
func runscDo(t *testing.T, runsc, sidecarDir, rootDir string) (time.Duration, string, error) {
	t.Helper()
	cmd := exec.Command(runsc,
		"--rootless",
		"--network=none",
		"--root="+rootDir,
		"--debug-log=/dev/stderr",
		"do", "/bin/true")
	cmd.Env = append(os.Environ(), "GVISOR_SIDECAR_BINARIES_DIR="+sidecarDir)
	if os.Geteuid() == 0 {
		// `runsc` makes no mount namespace of its own here.
		// A Sentry that sets up its root in the mount namespace of `runsc`
		// must not do so in the one of the test.
		cmd.SysProcAttr = &unix.SysProcAttr{Unshareflags: unix.CLONE_NEWNS}
	}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		return 0, output.String(), fmt.Errorf("runsc do failed: %w", err)
	}
	m := remapLogRegexp.FindStringSubmatch(output.String())
	if m == nil {
		return 0, output.String(), fmt.Errorf("no stdio remap timing line in runsc debug log")
	}
	d, err := time.ParseDuration(m[1])
	if err != nil {
		return 0, output.String(), fmt.Errorf("cannot parse stdio remap duration %q: %w", m[1], err)
	}
	return d, output.String(), nil
}

// TestPrewarmerSpeedsUpRealBoot verifies that the Linux kernel implementation
// details that the `prewarmer.c` program takes advantage of actually help
// with gVisor's startup latency in practice.
// It runs `runsc --rootless --network=none do /bin/true` and extracts the FD
// remap timing from the logs, and verifies that this is faster with the
// prewarmer in the startup path vs with a pass-through.
// It then checks the mount namespace of the Sentry in the logs of these runs:
// an empty root with the prewarmer from Linux 7.0, and a copy with a warning
// with the pass-through.
// With scripts in place of the prewarmer, it checks which mounts the Sentry
// takes at the FD number of `--proc-self-fd-mount-fd`, and that the Sentry
// stops when it is not in a mount namespace of its own.
func TestPrewarmerSpeedsUpRealBoot(t *testing.T) {
	runsc, err := testutil.FindRunsc()
	if err != nil {
		t.Fatalf("cannot find runsc binary in the release layout: %v", err)
	}
	releaseBinDir, err := testutil.FindFile("release/gvisor-bin")
	if err != nil {
		t.Fatalf("cannot find gvisor-bin directory in the release layout: %v", err)
	}

	// Create a writable symlink-based mirror of the gvisor-bin directory,
	// so that we can replace the prewarmer binary in it later.
	tmp := t.TempDir()
	sidecarDir := filepath.Join(tmp, "gvisor-bin")
	if err := os.Mkdir(sidecarDir, 0755); err != nil {
		t.Fatalf("cannot create sidecar directory: %v", err)
	}
	entries, err := os.ReadDir(releaseBinDir)
	if err != nil {
		t.Fatalf("cannot list %q: %v", releaseBinDir, err)
	}
	prewarmerCopy := ""
	for _, e := range entries {
		src := filepath.Join(releaseBinDir, e.Name())
		dst := filepath.Join(sidecarDir, e.Name())
		if err := os.Symlink(src, dst); err != nil {
			t.Fatalf("cannot symlink %q into sidecar directory: %v", src, err)
		}
		if e.Name() == "gvisor-sentry-prewarmer" {
			prewarmerCopy = dst
		}
	}
	if prewarmerCopy == "" {
		t.Fatalf("release gvisor-bin directory %q does not contain gvisor-sentry-prewarmer; the release is missing the prewarmer sidecar", releaseBinDir)
	}

	// A pass-through that execs the boot binary the same way (see
	// `SENTRY_EXE_FD` in prewarmer.c) but does not grow the FD table first.
	// The Sentry needs a mount namespace of its own from the prewarmer.
	const passThrough = "#!/bin/sh\n" + removeMountFDFlag + "exec unshare --mount --propagation=unchanged /proc/self/fd/3 \"$@\"\n"
	replacePrewarmer := func(script string) {
		t.Helper()
		if err := os.Remove(prewarmerCopy); err != nil {
			t.Fatalf("cannot delete prewarmer from sidecar directory: %v", err)
		}
		if err := os.WriteFile(prewarmerCopy, []byte(script), 0755); err != nil {
			t.Fatalf("cannot write prewarmer replacement: %v", err)
		}
	}

	// One untimed boot to warm everything up; if this one cannot run at all
	// with the pass-through either, that is the environment's limitation, not
	// the prewarmer's.
	_, firstOutput, err := runscDo(t, runsc, sidecarDir, filepath.Join(tmp, "root-prewarmed"))
	if err != nil {
		replacePrewarmer(passThrough)
		if _, output, err := runscDo(t, runsc, sidecarDir, filepath.Join(tmp, "root-unprewarmed")); err != nil {
			t.Skipf("cannot run rootless sandboxes in this environment: %v; output:\n%s", err, output)
		}
		t.Fatalf("runsc do fails with the prewarmer and works with a pass-through: %v; output:\n%s", err, firstOutput)
	}

	const runs = 8 // Number of runs to do per side.

	var prewarmed []time.Duration
	for i := 0; i < runs; i++ {
		d, output, err := runscDo(t, runsc, sidecarDir, filepath.Join(tmp, "root-prewarmed"))
		if err != nil {
			t.Fatalf("runsc do with the prewarmer failed: %v; output:\n%s", err, output)
		}
		prewarmed = append(prewarmed, d)
	}

	replacePrewarmer(passThrough)

	var unprewarmed []time.Duration
	var unprewarmedOutput string
	for i := 0; i < runs; i++ {
		d, output, err := runscDo(t, runsc, sidecarDir, filepath.Join(tmp, "root-unprewarmed"))
		if err != nil {
			t.Fatalf("runsc do without the prewarmer failed: %v; output:\n%s", err, output)
		}
		unprewarmed = append(unprewarmed, d)
		unprewarmedOutput = output
	}

	p50Prewarmed, p50Unprewarmed := p50(prewarmed), p50(unprewarmed)
	t.Logf("stdio remap with prewarmer:    p50 = %v over %d boots", p50Prewarmed, runs)
	t.Logf("stdio remap without prewarmer: p50 = %v over %d boots", p50Unprewarmed, runs)
	if p50Prewarmed >= p50Unprewarmed {
		t.Errorf("prewarming did not speed up the Sentry's stdio remap: p50 with prewarmer (%v) >= p50 without (%v); either the kernel no longer stalls multi-threaded FD table expansion (and the prewarmer should be deleted), or the prewarmer is broken", p50Prewarmed, p50Unprewarmed)
	}

	// The Sentry of a cgo build executes itself again, and gets no mount
	// namespace from the prewarmer.
	if strings.Contains(firstOutput, "due to cgo build") {
		return
	}

	// From Linux 7.0, `runsc` asks the prewarmer for the mount namespace, and
	// the Sentry enters a root without host mounts.
	// A Sentry in a copy of the mount namespace of `runsc` warns.
	const emptyRoot, copyWarning = "Entered an empty root", "PERF: gvisor-sentry-prewarmer did not make a mount namespace without host mounts"
	version, err := hostos.KernelVersion()
	if err != nil {
		t.Fatalf("hostos.KernelVersion() failed: %v", err)
	}
	asked := strings.Contains(firstOutput, "Sandbox mount namespace will be made by")
	entered := strings.Contains(firstOutput, emptyRoot)
	if asked != version.AtLeast(7, 0) || entered != asked || strings.Contains(firstOutput, copyWarning) == entered {
		t.Errorf("runsc do with the prewarmer on Linux %v: runsc asked for the mount namespace: %t, empty root entered: %t; want both from Linux 7.0, and the warning about performance only without them; output:\n%s", version, asked, entered, firstOutput)
	}

	// The pass-through leaves the Sentry in a copy of the mount namespace of
	// `runsc`.
	if strings.Contains(unprewarmedOutput, emptyRoot) || !strings.Contains(unprewarmedOutput, copyWarning) {
		t.Errorf("runsc do with a copy of the mount namespace: want the warning about performance; output:\n%s", unprewarmedOutput)
	}

	// Without a mount namespace of its own, the Sentry must not set up its
	// root: it would change the mounts of the mount namespace of `runsc`.
	for _, tc := range []struct{ name, script, want string }{
		// With the flag, the Sentry wants the mount from the prewarmer.
		{"nothing at the FD number of the flag", "exec /proc/self/fd/3 \"$@\"\n", "is not the FD directory of the process"},
		// Without it, the Sentry wants a copy of the mount namespace of
		// `runsc`.
		{"no flag", removeMountFDFlag + "exec /proc/self/fd/3 \"$@\"\n", "is in the mount namespace of runsc"},
		// The prewarmer takes an argument as its flag that the parser reads
		// as the value of another flag.
		{"the flag as the value of another flag", `for a; do shift; case "$a" in --proc-self-fd-mount-fd=*) set -- "$@" --product-name "$a" ;; *) set -- "$@" "$a" ;; esac; done` + "\nexec /proc/self/fd/3 \"$@\"\n", "read --proc-self-fd-mount-fd differently"},
	} {
		replacePrewarmer("#!/bin/sh\n" + asIfRunscAsked + tc.script)
		if _, output, err := runscDo(t, runsc, sidecarDir, filepath.Join(tmp, "root-no-mount-namespace")); err == nil || !strings.Contains(output, tc.want) {
			t.Errorf("runsc do with a prewarmer that makes no mount namespace and leaves %s: %v, want the refusal %q by the Sentry; output:\n%s", tc.name, err, tc.want, output)
		}
	}

	// The Sentry takes a mount at the FD number of the flag only if it is the
	// FD directory of the process and no path leaves it.
	// Each script runs in a new mount namespace with an empty directory as
	// `$0`, the FD number as `$fd`, the mount namespace of `runsc` at the next
	// FD number and the arguments of the Sentry.
	procCopy := filepath.Join(tmp, "proc-copy")
	if err := os.Mkdir(procCopy, 0755); err != nil {
		t.Fatalf("cannot create %q: %v", procCopy, err)
	}
	const (
		bindProc = `mount --rbind /proc "$0" || exit 1` + "\n"
		// What the prewarmer leaves, on any kernel.
		detached = "exec 250</proc/self/fd\n" +
			`mount --bind /proc/self/fd/250 "$0" || exit 1` + "\n" +
			"exec 250<&-\n" +
			`eval "exec $fd<\"\$0\"" && umount -l "$0" || exit 1` + "\n" +
			`exec /proc/self/fd/3 "$@"`
	)
	for _, tc := range []struct {
		name, script, want string
		ok                 bool
	}{
		{
			name:   "the FD directory in a procfs bind mount",
			script: bindProc + `eval "exec /proc/self/fd/3 \"\$@\" $fd<\"\$0/self/fd\""`,
			want:   "can leave the FD directory of the process",
		},
		{
			name:   "the FD directory of the thread in a procfs bind mount",
			script: bindProc + `eval "exec /proc/self/fd/3 \"\$@\" $fd<\"\$0/thread-self/fd\""`,
			want:   "is not the FD directory of the process",
		},
		{name: "a detached mount of the FD directory", script: detached, want: "Entered an empty root", ok: true},
		{name: "a detached mount of the FD directory and another mount namespace", script: `eval "exec $((fd + 1))</proc/self/ns/mnt"` + "\n" + detached, want: "is not the mount namespace of runsc"},
		{
			name:   "a detached mount of the FD directory for a Sentry that executes itself again",
			script: `for a; do shift; case "$a" in --apply-caps=*) set -- "$@" --apply-caps=false ;; *) set -- "$@" "$a" ;; esac; done` + "\n" + detached,
			want:   "does not execute itself again",
		},
		// In the empty root, the Sentry must refuse a directory FD that it
		// did not open.
		{name: "a detached mount of the FD directory and a stray directory", script: detached + " 200</", want: "FD 200 is a directory for /"},
	} {
		// `sh` may not take a redirection of an FD number above 9.
		replacePrewarmer("#!/bin/bash\n" + asIfRunscAsked + "eval \"exec $((fd + 1))</proc/self/ns/mnt\"\nexec unshare --mount /bin/bash -c '\nfd=\"$1\"; shift\n" + tc.script + "\n' " + procCopy + " \"$fd\" \"$@\"\n")
		if _, output, err := runscDo(t, runsc, sidecarDir, filepath.Join(tmp, "root-mount-fd")); (err == nil) != tc.ok || !strings.Contains(output, tc.want) {
			t.Errorf("runsc do with %s at the FD number of the flag: %v, want success: %t and %q in the log; output:\n%s", tc.name, err, tc.ok, tc.want, output)
		}
	}
}
