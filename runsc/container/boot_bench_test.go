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
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/specutils"
)

// Raw sandbox boot benchmarks. They boot containers that run
// `test_app echo ready` on a minimal root filesystem via the `runsc` CLI and
// report boot durations computed from host timestamps and the startup timeline
// that `runsc boot` exports.

const (
	readyMsg        = "ready"
	cliTimeout      = 60 * time.Second
	exitWaitTimeout = 5 * time.Second
)

// Values of --boot-profile.
const (
	bootProfileNone  = ""
	bootProfileTrace = "trace"
	bootProfilePprof = "pprof"
)

var (
	// testPlatforms must be provided by the BUILD rule, or defaults to systrap.
	testPlatforms = flag.String("test_platforms", "systrap", "Platforms to test with.")
	bootOutputDir = flag.String("boot-output-dir", "", "If set, write flags.json and per-boot artifacts (boot-<NNNN>.timeline.json plus profiles selected by --boot-profile) under <dir>/<variant>/. The path must not contain '%', and the variant directory must be absent or empty.")
	bootProfile   = flag.String("boot-profile", "", `Profile to save for each measured boot (requires --boot-output-dir): "" (none), "trace" (Go execution trace), or "pprof" (Go heap, block, and mutex profiles).`)
)

// excludedSnapshotFlags holds runsc config flags with per-run or per-boot
// filesystem paths that are excluded from canonical flag snapshots so baseline
// hashes stay identical across runs.
var excludedSnapshotFlags = map[string]bool{
	"TESTONLY-autosave-image-path": true,
	"boot-times-log":               true,
	"coverage-report":              true,
	"debug-log":                    true,
	"final-metrics-log":            true,
	"log":                          true,
	"panic-log":                    true,
	"pcap-log":                     true,
	"profile-block":                true,
	"profile-cpu":                  true,
	"profile-heap":                 true,
	"profile-mutex":                true,
	"profiling-metrics-log":        true,
	"root":                         true,
	"shared-root":                  true,
	"trace":                        true,
}

type bootOpts struct {
	outDir     string
	bootIdx    int
	profile    string
	enablePerf bool
}

// bootTimelineRecord wraps Sentry's exported startup timeline with the outer
// host-side CLI timestamps recorded around `runsc create` and `runsc start`.
type bootTimelineRecord struct {
	CreateExecStart time.Time                `json:"create_exec_start"`
	StartExecStart  time.Time                `json:"start_exec_start"`
	StartExecEnd    time.Time                `json:"start_exec_end"`
	Timeline        *timing.ExportedTimeline `json:"timeline"`
}

// bootFlagsSnapshot records a variant's canonical measured-boot runsc flags
// (with excludedSnapshotFlags stripped) so override_flags and runsc_flags
// hashes stay identical across runs.
type bootFlagsSnapshot struct {
	Variant       string            `json:"variant"`
	OverrideFlags map[string]string `json:"override_flags"`
	RunscFlags    map[string]string `json:"runsc_flags"`
}

// validateBootOutputFlags checks that --boot-output-dir does not contain '%'
// (which runsc expands as log-path tokens such as %COMMAND%), that
// --boot-profile is "", "trace", or "pprof", and that "trace" and "pprof" are
// used with --boot-output-dir.
func validateBootOutputFlags(outDir, profile string) error {
	if strings.Contains(outDir, "%") {
		return fmt.Errorf("--boot-output-dir=%q must not contain '%%' (runsc expands log-path tokens)", outDir)
	}
	switch profile {
	case bootProfileNone:
		return nil
	case bootProfileTrace, bootProfilePprof:
		if outDir == "" {
			return fmt.Errorf("--boot-profile=%q requires --boot-output-dir", profile)
		}
		return nil
	default:
		return fmt.Errorf("invalid --boot-profile=%q: want %q, %q, or %q", profile, bootProfileNone, bootProfileTrace, bootProfilePprof)
	}
}

// configureBootOutputs sets the profiling flags and output paths in conf for
// one boot in the given --boot-profile mode. It returns the timeline path and
// the profile paths that Sentry writes; the gofer writes each profile to
// <path>.gofer.<cid>. It does nothing if outDir is empty.
//
// Only "pprof" sets ProfileEnable: runsc requires --profile=true for heap,
// block, and mutex profiles but not for --trace, and --profile=true changes
// how Sentry boots, including its seccomp filters and heap sampling.
func configureBootOutputs(conf *config.Config, outDir string, idx int, profile string) (timelinePath string, profilePaths []string) {
	if outDir == "" {
		return "", nil
	}
	prefix := filepath.Join(outDir, fmt.Sprintf("boot-%04d", idx))
	switch profile {
	case bootProfileTrace:
		conf.TraceFile = prefix + ".trace"
		profilePaths = []string{conf.TraceFile}
	case bootProfilePprof:
		conf.ProfileEnable = true
		conf.ProfileHeap = prefix + ".heap.pprof"
		conf.ProfileBlock = prefix + ".block.pprof"
		conf.ProfileMutex = prefix + ".mutex.pprof"
		profilePaths = []string{conf.ProfileHeap, conf.ProfileBlock, conf.ProfileMutex}
	}
	return prefix + ".timeline.json", profilePaths
}

func snapshotBootFlags(variant string, conf *config.Config) (bootFlagsSnapshot, error) {
	fs := flag.NewFlagSet("defaults", flag.ContinueOnError)
	config.RegisterFlags(fs)
	resolved := make(map[string]string)
	// Walk Config's `flag`-tagged fields (matching config.NewFromFlags) rather
	// than fs.VisitAll so retired non-Config flags in flags_graveyard.go are
	// excluded.
	st := reflect.TypeFor[config.Config]()
	for i := range st.NumField() {
		name, ok := st.Field(i).Tag.Lookup("flag")
		if !ok || excludedSnapshotFlags[name] {
			continue
		}
		fl := fs.Lookup(name)
		if fl == nil {
			return bootFlagsSnapshot{}, fmt.Errorf("config flag %q not registered", name)
		}
		resolved[name] = fl.DefValue
	}
	overrides := make(map[string]string)
	for _, arg := range conf.ToFlags() {
		kv, hasPrefix := strings.CutPrefix(arg, "--")
		name, val, hasEq := strings.Cut(kv, "=")
		if !hasPrefix || !hasEq {
			return bootFlagsSnapshot{}, fmt.Errorf("unexpected ToFlags entry %q", arg)
		}
		if excludedSnapshotFlags[name] {
			continue
		}
		resolved[name] = val
		overrides[name] = val
	}
	// PlatformConfigs mutates Platform and Overlay2 directly on Config rather
	// than via FlagSet, so pin both in overrides even when matching defaults.
	for _, name := range []string{"platform", "overlay2"} {
		if val, ok := resolved[name]; ok {
			overrides[name] = val
		}
	}
	return bootFlagsSnapshot{
		Variant:       variant,
		OverrideFlags: overrides,
		RunscFlags:    resolved,
	}, nil
}

// writeNewFile creates path exclusively (failing if it already exists,
// including as a symlink or FIFO), writes data with a trailing newline, and
// closes the file.
func writeNewFile(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return fmt.Errorf("create %q: %w", path, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %q: %w", path, cerr)
		}
	}()
	if _, err := f.Write(append(slices.Clip(data), '\n')); err != nil {
		return fmt.Errorf("write %q: %w", path, err)
	}
	return nil
}

func writeBootFlagsSnapshot(outDir, variant string, conf *config.Config) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("MkdirAll(%q): %w", outDir, err)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return fmt.Errorf("ReadDir(%q): %w", outDir, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("output directory %q is not empty; pass a fresh --boot-output-dir per run", outDir)
	}
	snap, err := snapshotBootFlags(variant, conf)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal flags snapshot: %w", err)
	}
	return writeNewFile(filepath.Join(outDir, "flags.json"), data)
}

func writeBootTimeline(path string, r bootResult) error {
	rec := bootTimelineRecord{
		CreateExecStart: r.createExecStart.UTC(),
		StartExecStart:  r.startExecStart.UTC(),
		StartExecEnd:    r.startExecEnd.UTC(),
		Timeline:        r.tl,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal boot timeline: %w", err)
	}
	return writeNewFile(path, data)
}

// verifyProfileOutput checks the profile file at path. For "trace", the file
// must start with Go's trace header and have data after it (the rest of the
// trace is not parsed). For "pprof", it must be a complete, non-empty gzip
// stream.
func verifyProfileOutput(path, profile string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open profile %q: %w", path, err)
	}
	defer f.Close()
	switch profile {
	case bootProfileTrace:
		// Go writes a 16-byte header ("go 1.N trace" padded with NUL bytes)
		// when tracing starts, so also require data after the header to confirm
		// that trace events were written.
		const traceHeaderSize = 16
		fi, err := f.Stat()
		if err != nil {
			return fmt.Errorf("stat profile %q: %w", path, err)
		}
		if fi.Size() <= traceHeaderSize {
			return fmt.Errorf("trace %q is empty or header-only (size=%d)", path, fi.Size())
		}
		var hdr [traceHeaderSize]byte
		if _, err := io.ReadFull(f, hdr[:]); err != nil {
			return fmt.Errorf("read trace header %q: %w", path, err)
		}
		if !bytes.HasPrefix(hdr[:], []byte("go 1.")) || !bytes.Contains(hdr[:], []byte(" trace\x00")) {
			return fmt.Errorf("trace %q has unexpected header %q (size=%d)", path, hdr[:], fi.Size())
		}
		return nil
	case bootProfilePprof:
		gr, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("gzip header %q: %w", path, err)
		}
		n, err := io.Copy(io.Discard, gr)
		if cerr := gr.Close(); err == nil && cerr != nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("decompress pprof %q: %w", path, err)
		}
		if n == 0 {
			return fmt.Errorf("pprof %q decompressed to 0 bytes", path)
		}
		return nil
	default:
		return fmt.Errorf("unsupported profile mode %q for %q", profile, path)
	}
}

func TestMain(m *testing.M) {
	config.RegisterFlags(flag.CommandLine)
	log.SetLevel(log.Warning)
	if err := specutils.MaybeRunAsRoot(); err != nil {
		fmt.Fprintf(os.Stderr, "Error running as root: %v\n", err)
		os.Exit(123)
	}
	// Become a child subreaper so detached Sentry/gofer descendants spawned by
	// `runsc create` are reparented here if `create` exits or is killed before
	// publishing the container state file.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "Error setting PR_SET_CHILD_SUBREAPER: %v\n", err)
		os.Exit(123)
	}
	os.Exit(m.Run())
}

// bootConfigs returns the sandbox configurations for the platforms in
// --test_platforms (defaults to systrap), sorted by sub-test name.
func bootConfigs(tb testing.TB, newConf func() *config.Config) []testutil.PlatformConfig {
	tb.Helper()
	// ConfigureExePath reads the --runsc flag, which may not be parsed yet in
	// TestMain.
	if err := testutil.ConfigureExePath(); err != nil {
		tb.Fatalf("ConfigureExePath: %v", err)
	}
	return testutil.PlatformConfigs(tb, *testPlatforms, newConf)
}

// setupMinimalRootfs returns a minimal root filesystem: the statically linked
// test_app binary in /bin, and the mount points that the sandbox always
// mounts.
func setupMinimalRootfs(tb testing.TB) string {
	tb.Helper()
	app, err := testutil.FindFile("test/cmd/test_app/test_app")
	if err != nil {
		tb.Fatalf("FindFile: %v", err)
	}
	root := tb.TempDir()
	for _, dir := range []string{"bin", "dev", "proc", "sys"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0755); err != nil {
			tb.Fatalf("Mkdir: %v", err)
		}
	}
	if err := testutil.Copy(app, filepath.Join(root, "bin", "test_app")); err != nil {
		tb.Fatalf("Copy: %v", err)
	}
	return root
}

// minimalSpec returns the spec of a container that runs `test_app echo ready`
// on the minimal rootfs.
func minimalSpec(root string, conf *config.Config) *specs.Spec {
	spec := testutil.NewSpecWithArgs("/bin/test_app", "echo", readyMsg)
	spec.Root.Path = root
	// Make the root read-only if there is no overlay, otherwise its writeable.
	spec.Root.Readonly = conf.Overlay2.RootOverlayMedium() == config.NoOverlay
	// Test spec comes with pre-defined mounts that we don't want.
	spec.Mounts = nil
	return spec
}

// bootResult holds host-side CLI timestamps and the Sentry-exported startup
// timeline for a single sandbox boot.
type bootResult struct {
	// createExecStart is the host time recorded immediately before invoking
	// `runsc create`.
	createExecStart time.Time
	// startExecStart is the host time recorded immediately before invoking
	// `runsc start`.
	startExecStart time.Time
	// startExecEnd is the host time recorded immediately after `runsc start`
	// exits.
	startExecEnd time.Time
	// tl is the startup timeline exported by `runsc boot` to --boot-times-log.
	tl *timing.ExportedTimeline
}

func invalidTimelineReason(tl *timing.ExportedTimeline) string {
	if tl.InvalidReason != "" {
		return tl.InvalidReason
	}
	for i := range tl.Children {
		if reason := invalidTimelineReason(&tl.Children[i]); reason != "" {
			return reason
		}
	}
	return ""
}

func validateTimeline(tl *timing.ExportedTimeline) error {
	if tl == nil {
		return fmt.Errorf("missing startup timeline")
	}
	if reason := invalidTimelineReason(tl); tl.Start.IsZero() || tl.End.IsZero() || reason != "" {
		return fmt.Errorf("invalid startup timeline %q: start=%v end=%v reason=%q", tl.Name, tl.Start, tl.End, reason)
	}
	return nil
}

// runCLIWithFileStderr runs the runsc binary with stderr redirected to a
// regular file. Child processes (the Sentry and gofer) inherit FD 2 from
// `runsc create`, so using a pipe or bytes.Buffer for cmd.Stderr would block
// cmd.Run until those children exit.
func runCLIWithFileStderr(errPath string, extraFiles []*os.File, args ...string) error {
	errFile, err := os.OpenFile(errPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("open stderr file %q: %w", errPath, err)
	}
	defer errFile.Close()

	// Leaving Stdin and Stdout nil connects them to os.DevNull without pipes.
	ctx, cancel := context.WithTimeout(context.Background(), cliTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, specutils.ExePath, args...)
	cmd.Stderr = errFile
	cmd.ExtraFiles = extraFiles

	if runErr := cmd.Run(); runErr != nil {
		data, _ := os.ReadFile(errPath)
		if ctx.Err() != nil {
			return fmt.Errorf("%w (%w; stderr: %s)", runErr, ctx.Err(), strings.TrimSpace(string(data)))
		}
		return fmt.Errorf("%w (stderr: %s)", runErr, strings.TrimSpace(string(data)))
	}
	return nil
}

func readPIDFile(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// listDirectChildren returns PIDs in /proc whose PPid equals parentPID.
func listDirectChildren(parentPID int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var children []int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == parentPID {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue // Process exited while scanning.
		}
		// /proc/<pid>/stat format: "<pid> (<comm>) <state> <ppid> ..."
		// Use LastIndexByte because <comm> may contain spaces or ')'.
		rparen := bytes.LastIndexByte(stat, ')')
		if rparen < 0 || rparen+1 >= len(stat) {
			continue
		}
		fields := strings.Fields(string(stat[rparen+1:]))
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err == nil && ppid == parentPID {
			children = append(children, pid)
		}
	}
	return children, nil
}

// reclaimChildren reaps all exited child processes and kills and reaps any
// surviving descendants reparented here via PR_SET_CHILD_SUBREAPER.
// Callers must ensure no expected child process (such as an active exec.Cmd)
// is still running.
func reclaimChildren(timeout time.Duration) error {
	myPID := os.Getpid()
	deadline := time.Now().Add(timeout)
	for {
		for {
			pid, err := unix.Wait4(-1, nil, unix.WNOHANG|unix.WALL, nil)
			if err == unix.EINTR {
				continue
			}
			if err == unix.ECHILD {
				return nil
			}
			if err != nil {
				return fmt.Errorf("wait4: %w", err)
			}
			if pid == 0 {
				break // At least one child is still alive.
			}
		}
		children, err := listDirectChildren(myPID)
		if err != nil {
			return fmt.Errorf("listDirectChildren: %w", err)
		}
		var lastKillErr error
		for _, pid := range children {
			if kerr := unix.Kill(pid, unix.SIGKILL); kerr != nil && kerr != unix.ESRCH {
				lastKillErr = kerr
			}
		}
		if time.Now().After(deadline) {
			if lastKillErr != nil {
				return fmt.Errorf("timed out after %v waiting for child processes %v to exit (last kill error: %w)", timeout, children, lastKillErr)
			}
			return fmt.Errorf("timed out after %v waiting for child processes %v to exit", timeout, children)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func loadSandboxPIDs(rootDir, cid string) (sentryPID int, sentryID uint64, goferPID int, goferID uint64, err error) {
	cont, err := Load(rootDir, FullID{SandboxID: cid, ContainerID: cid}, LoadOpts{
		Exact:     true,
		SkipCheck: true,
		ReadOnly:  true,
	})
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return cont.Sandbox.Pid.Load(), cont.Sandbox.PidIdentity, cont.GoferPid.Load(), cont.GoferPidIdentity, nil
}

// bootMinimal boots the minimal container at root once via the `runsc` CLI
// (`create`, `start`, and `delete --force`), runs it to completion, and returns
// the host timestamps and startup timeline that the sandbox exported.
//
// Preconditions: opts.outDir, if set, is an existing directory.
func bootMinimal(tb testing.TB, conf config.Config, root string, opts bootOpts) bootResult {
	tb.Helper()
	timelinePath, profilePaths := configureBootOutputs(&conf, opts.outDir, opts.bootIdx, opts.profile)
	spec := minimalSpec(root, &conf)
	_, bundleDir, cleanup, err := testutil.SetupContainer(spec, &conf)
	if err != nil {
		tb.Fatalf("SetupContainer: %v", err)
	}
	defer cleanup()
	conf.BootTimesLog = filepath.Join(bundleDir, "boot-times.json")

	cid := testutil.RandomContainerID()
	pidFile := filepath.Join(bundleDir, "sandbox.pid")
	createStderr := filepath.Join(bundleDir, "create.stderr")
	baseFlags := slices.Clip(conf.ToFlags())

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		tb.Fatalf("os.Pipe: %v", err)
	}
	defer stdoutR.Close()
	defer stdoutW.Close()

	createArgs := append(baseFlags,
		"create",
		"--bundle="+bundleDir,
		"--pid-file="+pidFile,
		"--pass-fd=3:1",
		cid,
	)
	startArgs := append(baseFlags, "start", cid)

	var created bool
	defer func() {
		// Always attempt `delete --force` once `create` starts, then kill and
		// reap any reparented descendants in case `create` was killed before
		// publishing the container state file (when `delete --force` sees
		// ENOENT and succeeds without signaling Sentry or gofer).
		delArgs := append(baseFlags, "delete", "--force", cid)
		if err := runCLIWithFileStderr(filepath.Join(bundleDir, "delete.stderr"), nil, delArgs...); err != nil {
			if created {
				tb.Errorf("runsc delete --force: %v", err)
			} else {
				tb.Logf("ignoring runsc delete --force error after failed create (container may not exist): %v", err)
			}
		}
		if err := reclaimChildren(exitWaitTimeout); err != nil {
			tb.Errorf("reclaimChildren: %v", err)
		}
	}()

	var createExecStart, startExecStart, startExecEnd time.Time
	runCreateAndStart := func() {
		createExecStart = time.Now()
		err := runCLIWithFileStderr(createStderr, []*os.File{stdoutW}, createArgs...)
		stdoutW.Close()
		if err != nil {
			tb.Fatalf("runsc create: %v", err)
		}
		created = true

		startExecStart = time.Now()
		if err := runCLIWithFileStderr(filepath.Join(bundleDir, "start.stderr"), nil, startArgs...); err != nil {
			tb.Fatalf("runsc start: %v", err)
		}
		startExecEnd = time.Now()
	}
	if opts.enablePerf {
		testutil.WithPerf(tb, runCreateAndStart)
		if tb.Failed() {
			return bootResult{}
		}
	} else {
		runCreateAndStart()
	}

	readCreateStderr := func() string {
		data, _ := os.ReadFile(createStderr)
		return strings.TrimSpace(string(data))
	}

	sentryPID, err := readPIDFile(pidFile)
	if err != nil || sentryPID <= 0 {
		tb.Fatalf("readPIDFile(%q): pid=%d err=%v", pidFile, sentryPID, err)
	}
	stateSentryPID, sentryID, goferPID, goferID, err := loadSandboxPIDs(conf.RootDir, cid)
	if err != nil {
		tb.Fatalf("loadSandboxPIDs(%q): %v", cid, err)
	}
	if stateSentryPID != sentryPID {
		tb.Fatalf("pid file reports %d, state file reports %d", sentryPID, stateSentryPID)
	}
	if goferPID <= 0 {
		tb.Fatalf("loadSandboxPIDs(%q): invalid gofer pid %d", cid, goferPID)
	}

	if err := stdoutR.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		tb.Fatalf("SetReadDeadline: %v", err)
	}
	var out strings.Builder
	buf := make([]byte, 64)
	for !strings.Contains(out.String(), readyMsg) {
		n, rerr := stdoutR.Read(buf)
		if n > 0 {
			_, _ = out.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			tb.Fatalf("waiting for the container's output: %v (got %q; create.stderr: %s)", rerr, out.String(), readCreateStderr())
		}
	}
	if !strings.Contains(out.String(), readyMsg) {
		tb.Fatalf("container stdout = %q, want substring %q (create.stderr: %s)", out.String(), readyMsg, readCreateStderr())
	}

	// Wait for both Sentry and gofer to exit naturally before the deferred
	// `runsc delete --force` sends SIGKILL so exit outputs finish flushing.
	// WaitForNonChildExit remains safe after PR_SET_CHILD_SUBREAPER reparents
	// them: pidfd_open + poll(POLLIN) reports ready on exited zombies, and
	// the deferred reclaimChildren call reaps them.
	if err := specutils.WaitForNonChildExit(sentryPID, sentryID, exitWaitTimeout); err != nil {
		tb.Fatalf("waiting for sentry pid %d: %v (create.stderr: %s)", sentryPID, err, readCreateStderr())
	}
	if err := specutils.WaitForNonChildExit(goferPID, goferID, exitWaitTimeout); err != nil {
		tb.Fatalf("waiting for gofer pid %d: %v (create.stderr: %s)", goferPID, err, readCreateStderr())
	}

	// Check that Sentry and the gofer each wrote valid profile output. The gofer
	// writes to <path>.gofer.<cid>.
	for _, p := range profilePaths {
		if err := verifyProfileOutput(p, opts.profile); err != nil {
			tb.Fatalf("sentry profile output: %v (create.stderr: %s)", err, readCreateStderr())
		}
		if err := verifyProfileOutput(p+".gofer."+cid, opts.profile); err != nil {
			tb.Fatalf("gofer profile output: %v (create.stderr: %s)", err, readCreateStderr())
		}
	}

	tl, err := timing.ReadExportedTimeline(conf.BootTimesLog)
	if err != nil {
		tb.Fatalf("ReadExportedTimeline: %v", err)
	}
	if err := validateTimeline(tl); err != nil {
		tb.Fatal(err)
	}
	res := bootResult{
		createExecStart: createExecStart,
		startExecStart:  startExecStart,
		startExecEnd:    startExecEnd,
		tl:              tl,
	}
	if timelinePath != "" {
		if err := writeBootTimeline(timelinePath, res); err != nil {
			tb.Fatalf("writeBootTimeline: %v", err)
		}
	}
	return res
}

// bootPhase defines a named sub-benchmark metric derived from a bootResult.
type bootPhase struct {
	name   string
	metric func(bootResult) (time.Duration, error)
}

// LINT.IfChange

// runscCreateTime returns the host-side duration from spawning `runsc create`
// until it records Sentry spawn via starttime.SpawnEnviron.
func runscCreateTime(r bootResult) (time.Duration, error) {
	if r.tl == nil || r.tl.Start.IsZero() {
		return 0, fmt.Errorf("missing startup timeline start time")
	}
	if r.createExecStart.IsZero() {
		return 0, fmt.Errorf("missing createExecStart timestamp")
	}
	return r.tl.Start.Sub(r.createExecStart), nil
}

// sentrySpawnTime returns the duration from Sentry process spawn until Go code
// starts executing in main.
func sentrySpawnTime(r bootResult) (time.Duration, error) {
	if r.tl == nil || r.tl.Start.IsZero() {
		return 0, fmt.Errorf("missing startup timeline start time")
	}
	end, err := r.tl.Reached("Go code running")
	if err != nil {
		return 0, err
	}
	return end.Sub(r.tl.Start), nil
}

// phaseBetween returns a metric extractor for the duration between two named
// midpoints in the Sentry startup timeline.
func phaseBetween(startName, endName string) func(bootResult) (time.Duration, error) {
	return func(r bootResult) (time.Duration, error) {
		if r.tl == nil {
			return 0, fmt.Errorf("missing startup timeline")
		}
		start, err := r.tl.Reached(startName)
		if err != nil {
			return 0, err
		}
		end, err := r.tl.Reached(endName)
		if err != nil {
			return 0, err
		}
		return end.Sub(start), nil
	}
}

// bootPhases lists the sibling phase sub-benchmarks reported from each Boot
// run. Because sandbox.New returns before "control server started", the
// `runsc create` exit tail and `runsc start` CLI spawn overlap concurrently
// with Sentry startup, so WaitForStart covers metrics setup, control server
// startup, and waiting for `runsc start`.
var bootPhases = []bootPhase{
	{name: "RunscCreate", metric: runscCreateTime},
	{name: "SentrySpawn", metric: sentrySpawnTime},
	{name: "SentrySetup", metric: phaseBetween("Go code running", "creating loader")},
	{name: "New", metric: phaseBetween("creating loader", "loader created")},
	{name: "WaitForStart", metric: phaseBetween("loader created", "start signal received")},
	{name: "Run", metric: phaseBetween("start signal received", "kernel started")},
}

// LINT.ThenChange(../starttime/starttime.go, ../cmd/sentry/sentrycmd/boot.go, ../boot/loader.go)

// e2eBootTime returns the end-to-end wall-clock duration from spawning
// `runsc create` until `runsc start` exits.
func e2eBootTime(r bootResult) (time.Duration, error) {
	if r.createExecStart.IsZero() || r.startExecEnd.IsZero() {
		return 0, fmt.Errorf("missing outer boot timestamps: createExecStart=%v startExecEnd=%v", r.createExecStart, r.startExecEnd)
	}
	return r.startExecEnd.Sub(r.createExecStart), nil
}

// reportTimes extracts and reports metric durations from results, failing the
// benchmark if any sample is missing or has a non-positive duration (for
// example, from a backward wall-clock step).
func reportTimes(b *testing.B, name string, results []bootResult, metric func(bootResult) (time.Duration, error)) {
	b.Helper()
	if len(results) == 0 {
		b.Fatal("no startup timelines: the Boot sub-benchmark did not run or failed")
	}
	samples := make([]time.Duration, 0, len(results))
	var total time.Duration
	for i, r := range results {
		d, err := metric(r)
		if err != nil {
			b.Fatal(err)
		}
		if d <= 0 {
			b.Fatalf("phase %s sample %d had non-positive duration %v (possible clock step)", name, i, d)
		}
		samples = append(samples, d)
		total += d
	}
	// Report the measured durations instead of the local process runtime.
	b.ReportMetric(float64(total.Nanoseconds())/float64(len(results)), "ns/op")
	testutil.ReportPercentiles(b, samples)
}

// newPhaseSubBenchmark returns a b.Run callback that reports phase metrics from
// the corresponding Boot invocation in runs.
func newPhaseSubBenchmark(runs [][]bootResult, phase bootPhase) func(*testing.B) {
	runIdx := 0
	return func(b *testing.B) {
		var results []bootResult
		if runIdx < len(runs) {
			results = runs[runIdx]
		}
		runIdx++
		// Use b.Loop so testing.B runs this callback once per (-count, -cpu) run.
		for b.Loop() {
		}
		reportTimes(b, phase.name, results, phase.metric)
	}
}

// runSubBenchmark runs name under parent and propagates failures from all
// repetitions. Go's testing.B creates repeat instances (-test.count > 1 or
// multiple -test.cpu values) without setting parent, so a failing repeat after
// the first would otherwise let the benchmark binary exit 0. Inspecting each
// *testing.B after parent.Run returns also catches failures recorded after fn
// returns (b.Cleanup, race detection, or b.Loop checks).
func runSubBenchmark(parent *testing.B, name string, fn func(*testing.B)) {
	var subs []*testing.B
	ok := parent.Run(name, func(b *testing.B) {
		subs = append(subs, b)
		fn(b)
	})
	if !ok || slices.ContainsFunc(subs, (*testing.B).Failed) {
		parent.Fail()
	}
}

// BenchmarkSandboxBoot measures sandbox startup durations across platforms:
//
//   - Boot:         End-to-end wall-clock time from `runsc create` spawn to
//     `runsc start` exit.
//   - RunscCreate:  Host-side `runsc create` setup before Sentry spawn.
//   - SentrySpawn:  Namespace creation, prewarmer, ELF load, and Go init.
//   - SentrySetup:  Sentry initialization before boot.New.
//   - New:          Loader creation (boot.New).
//   - WaitForStart: Metrics setup, control server start, and wait for
//     `runsc start`.
//   - Run:          Loader startup (Loader.Run).
//
// Boot runs one throwaway warm-up boot per variant, then runs N timed boots
// (for example, 30 boots with -test.benchtime=30x). The remaining six
// sub-benchmarks do not boot containers again; each reads those same N results
// and reports statistics for its own phase. Pass a fixed iteration count (such
// as -test.benchtime=30x) so each phase sub-benchmark prints the same N as
// Boot.
//
// Pass --boot-output-dir to write per-variant flags.json and per-boot
// boot-<NNNN>.timeline.json files (plus Go traces or pprof profiles via
// --boot-profile=trace|pprof), and set PERF_CTL_FIFO and PERF_ACK_FIFO to
// enable external `perf` recording only during measured boots. Profiling with
// --boot-profile or perf slows down boot, so only compare timings between runs
// with the same profiling settings.
func BenchmarkSandboxBoot(b *testing.B) {
	benchmarkSandboxBoot(b, testutil.ConfigForBenchmark)
}

func benchmarkSandboxBoot(b *testing.B, newConf func(*testing.B) *config.Config) {
	if err := validateBootOutputFlags(*bootOutputDir, *bootProfile); err != nil {
		b.Fatal(err)
	}
	root := setupMinimalRootfs(b)
	for _, bc := range bootConfigs(b, func() *config.Config { return newConf(b) }) {
		b.Run(bc.Name, func(b *testing.B) {
			// Give each variant a private SharedRootDir that outlives individual
			// boots so the warm-up boot pins the shared null gofer network
			// namespace once instead of recreating it on every measured boot.
			conf := *bc.Conf
			if conf.SharedRootDir == "" {
				sharedRoot, sharedRootCleanup, err := testutil.SetupRootDir()
				if err != nil {
					b.Fatalf("SetupRootDir: %v", err)
				}
				defer sharedRootCleanup()
				conf.SharedRootDir = sharedRoot
			}

			var variantOutDir string
			if *bootOutputDir != "" {
				variantOutDir = filepath.Join(*bootOutputDir, bc.Name)
			}

			// With -test.count=K, Go runs Boot K times before running each phase
			// sub-benchmark K times. Store one slice per Boot run (runs[0..K-1]) so
			// each phase run reads its matching Boot run instead of only the last.
			var (
				warmed     bool
				wroteFlags bool
				bootIdx    int
				runs       [][]bootResult
			)
			runSubBenchmark(b, "Boot", func(b *testing.B) {
				// Reserve this run's slot upfront so a failed Boot run leaves a nil
				// entry instead of shifting later -test.count runs out of alignment.
				runIdx := len(runs)
				runs = append(runs, nil)
				if variantOutDir != "" && !wroteFlags {
					// Snapshot the measured-boot config so non-path flags set
					// by --boot-profile (such as --profile=true for "pprof")
					// appear in flags.json, while conf stays unprofiled for
					// the warm-up boot.
					snapshotConf := conf
					configureBootOutputs(&snapshotConf, variantOutDir, 0, *bootProfile)
					if err := writeBootFlagsSnapshot(variantOutDir, bc.Name, &snapshotConf); err != nil {
						b.Fatalf("writeBootFlagsSnapshot: %v", err)
					}
					wroteFlags = true
				}
				if !warmed {
					_ = bootMinimal(b, conf, root, bootOpts{})
					if b.Failed() {
						return
					}
					warmed = true
				}
				var results []bootResult
				for b.Loop() {
					idx := bootIdx
					bootIdx++
					results = append(results, bootMinimal(b, conf, root, bootOpts{
						outDir:     variantOutDir,
						bootIdx:    idx,
						profile:    *bootProfile,
						enablePerf: true,
					}))
					if b.Failed() {
						return
					}
				}
				reportTimes(b, "Boot", results, e2eBootTime)
				if !b.Failed() {
					runs[runIdx] = results
				}
			})
			for _, phase := range bootPhases {
				runSubBenchmark(b, phase.name, newPhaseSubBenchmark(runs, phase))
			}
		})
	}
}
