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

// gvisor-sentry-prewarmer grows its host file descriptor table, creates the
// Sentry's core scheduling cookie if core tagging is enabled, makes the
// Sentry's mount namespace if `runsc` asks for it, then execs the binary it
// inherited at FD `SENTRY_EXE_FD`, handing it its own argv (without
// `PROC_SELF_FD_MOUNT_FD_FLAG` if that mount namespace is a copy) and
// environment.
// It runs just before the Sentry, and is meant to be invoked as such by
// `runsc`, with the Sentry binary at FD `SENTRY_EXE_FD` and the Sentry's argv:
//   `runsc-sandbox <flags...> boot <flags...>`
//
// You may be asking: wtf, wat, but why? Excellent questions.
// Sit down for some deep kernel lore.
//
// We hold the following truths to be not self-evident, but true nonetheless:
//
// - FDs in Linux are reused, serially by index, but some system calls allow
//   the userspace program to pick an FD number, so the table can be sparse.
// - The Linux kernel backs a process's FD table as an array with sizes that
//   are always powers of 2.
// - When the table needs to grow, it grows to the smallest power of 2 that
//   accommodates the largest FD number that the program needs.
// - When a program `exec`s, its FD table size is maintained, even when the FDs
//   would be closed-on-exec. (Yes, this implies the FD table never shrinks as
//   the genealogy of a process tree goes deeper.)
// - When the table needs to grow, if the program is a multi-threaded program,
//   the kernel waits for a full RCU grace period (which is >10ms, ouch).
//   However, if the process is *not* multi-threaded, there is no such wait!
// - All Go programs are multi-threaded from the kernel's perspective, because
//   the Go runtime spawns off some threads on startup before `main()` is even
//   called.
// - gVisor has this funny behavior of needing to segment its FD table range
//   so that the stdin/stdout/stderr FDs are always remapped to some high
//   indexes (see `startingStdioFD` in `//runsc/boot/loader.go`).
//
// You can see where this is going. We need a single-threaded program that
// runs before the Sentry does that inflates its FD table to be large enough
// so that the Sentry never hits the FD table expansion RCU grace period
// that the kernel would hit it with otherwise.
// That's what this prewarmer program does.
// It's written in C with very minimal dependencies and fitting in a single
// page (4KiB) because it runs on the hot path of gVisor startup. And,
// despite its existence, it makes gVisor startup faster.

#include <asm/unistd.h>   // __NR_* syscall numbers for the target arch.
#include <linux/fcntl.h>  // F_* and FD_* fcntl constants, O_* flags, AT_*.
#include <linux/prctl.h>  // PR_SCHED_CORE*.
#include <linux/sched.h>  // CLONE_NEWNS.

// Absent from older kernel headers.
#ifndef PR_SCHED_CORE
#define PR_SCHED_CORE 62
#endif
#ifndef PR_SCHED_CORE_CREATE
#define PR_SCHED_CORE_CREATE 1
#endif
#ifndef PR_SCHED_CORE_SCOPE_THREAD
#define PR_SCHED_CORE_SCOPE_THREAD 0
#endif

#ifndef __NR_open_tree
#define __NR_open_tree 428
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif

// From `<linux/mount.h>`.
#define OPEN_TREE_NAMESPACE 2
#define OPEN_TREE_CLOEXEC O_CLOEXEC
#define MS_PRIVATE (1 << 18)
// `MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV |
// MOUNT_ATTR_NOEXEC` from `<linux/mount.h>`.
#define PROC_SELF_FD_MOUNT_ATTRS 0xf

// The FD at which runsc hands this program the Sentry binary to exec.
// Must match `sentryExeFD` in `runsc/sandbox/sandbox.go`.
// LINT.IfChange
#define SENTRY_EXE_FD 3
// LINT.ThenChange(../sandbox/sandbox.go)

// The FD number that the boot process remaps its first stdio FD to.
// Must match `startingStdioFD` in `runsc/boot/loader.go`.
// LINT.IfChange
#define STARTING_STDIO_FD 253
// LINT.ThenChange(../boot/loader.go)

// The minimum FD number that the prewarmed fdtable must accommodate.
// Since `startingStdioFD` is mapped to stdin, then `startingStdioFD+1` is
// mapped to stdout, and `startingStdioFD+2` is mapped to stderr.
// We choose this to be just under what would cause the FD table to expand to
// its next power-of-2 size. Here, STARTING_STDIO_FD + 2 = 253 + 2 = 255,
// so the host kernel FD table is of size 256. If we were to bump this any
// further, we would needlessly waste 50% of the host kernel memory dedicated
// to the FD table (which isn't that much, but I write this because the
// previous value of this constant was committing this exact wastefulness).
#define PREWARM_MIN_FD (STARTING_STDIO_FD + 2)

// The flag that enables core tagging, as serialized by `config.Config.ToFlags`
// in `runsc/config/flags.go`.
#define CORE_TAGS_FLAG "--enable-core-tags=true"

// The boot flag that names the FD number after the FDs that `runsc` passes,
// at which the Sentry expects a mount of the FD directory of the process in
// procfs.
// Must match the `proc-self-fd-mount-fd` flag in
// `runsc/cmd/sentry/sentrycmd/boot.go`.
// LINT.IfChange
#define PROC_SELF_FD_MOUNT_FD_FLAG "--proc-self-fd-mount-fd="
// LINT.ThenChange(../cmd/sentry/sentrycmd/boot.go, ../sandbox/sandbox.go)

// Raw 3- and 5-argument syscall functions.
#if defined(__x86_64__)
static long sys3(long nr, long a0, long a1, long a2) {
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
                   : "rcx", "r11", "memory");
  return ret;
}
static long sys5(long nr, long a0, long a1, long a2, long a3, long a4) {
  register long r10 __asm__("r10") = a3;
  register long r8 __asm__("r8") = a4;
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8)
                   : "rcx", "r11", "memory");
  return ret;
}
#elif defined(__aarch64__)
static long sys3(long nr, long a0, long a1, long a2) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2)
                   : "memory", "cc");
  return x0;
}
static long sys5(long nr, long a0, long a1, long a2, long a3, long a4) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  register long x3 __asm__("x3") = a3;
  register long x4 __asm__("x4") = a4;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                   : "memory", "cc");
  return x0;
}
#else
#error "unsupported architecture"
#endif

static __attribute__((noreturn)) void sys_exit(long code) {
  for (;;) {
    sys3(__NR_exit_group, code, 0, 0);
  }
}

// Basic stderr logging function. Look ma, no libc.
static void write_stderr(const char* s) {
  long len = 0;
  while (s[len] != '\0') {
    len++;
  }
  sys3(__NR_write, 2, (long)s, len);
}

// Forces the host kernel to grow the FD table to allow the FD with index
// `PREWARM_MIN_FD` to exist without needing later FD table expansion.
static void prewarm_fdtable(void) {
  // F_DUPFD_CLOEXEC atomically picks a free FD >= PREWARM_MIN_FD, so this
  // cannot clobber any inherited (donated) FD.
  long fd = sys3(__NR_fcntl, 0, F_DUPFD_CLOEXEC, PREWARM_MIN_FD);
  if (fd < 0) {
    // FD 0 may not be open. Fall back to duplicating an FD we open ourselves.
    long base = sys3(__NR_openat, AT_FDCWD, (long)"/", O_RDONLY | O_CLOEXEC);
    if (base >= 0) {
      fd = sys3(__NR_fcntl, base, F_DUPFD_CLOEXEC, PREWARM_MIN_FD);
      sys3(__NR_close, base, 0, 0);
    }
  }
  if (fd < 0) {
    // OK, whatever is going on is weird. We will hit the RCU stall, but not
    // worth failing on.
    write_stderr(
        "gvisor-sentry-prewarmer: PERF: failed to prewarm the FD table. This "
        "slows down gVisor startup.\n");
    return;
  }
  sys3(__NR_close, fd, 0, 0);
}

static int streq(const char* a, const char* b) {
  while (*a != '\0' && *a == *b) {
    a++;
    b++;
  }
  return *a == *b;
}

// Creates a core scheduling cookie if `CORE_TAGS_FLAG` appears in the flags.
// Doing it in the prewarmer avoids an RCU stall vs doing it in Go in a
// multithreaded context.
static void enable_core_tags(char** argv) {
  for (char** arg = argv; *arg != 0 && !streq(*arg, "boot"); arg++) {
    if (!streq(*arg, CORE_TAGS_FLAG)) {
      continue;
    }
    if (sys5(__NR_prctl, PR_SCHED_CORE, PR_SCHED_CORE_CREATE, 0,
             PR_SCHED_CORE_SCOPE_THREAD, 0) < 0) {
      write_stderr(
          "gvisor-sentry-prewarmer: cannot create core scheduling cookie. "
          "Core tagging requires host Linux >= 5.14 with CONFIG_SCHED_CORE.\n");
      sys_exit(1);
    }
    return;
  }
}

// Returns whether `arg` starts with `PROC_SELF_FD_MOUNT_FD_FLAG`.
static int is_proc_self_fd_mount_fd_flag(const char* arg) {
  const char* flag = PROC_SELF_FD_MOUNT_FD_FLAG;
  while (*flag != '\0' && *arg == *flag) {
    arg++;
    flag++;
  }
  return *flag == '\0';
}

// Returns the FD number of the flag `arg`, or -1 if it is not a number.
// The bound of 2^20 keeps `fd` from overflow.
static long proc_self_fd_mount_fd(const char* arg) {
  arg += sizeof(PROC_SELF_FD_MOUNT_FD_FLAG) - 1;
  long fd = -1;
  for (; *arg >= '0' && *arg <= '9' && fd < (1 << 20); arg++) {
    fd = (fd < 0 ? 0 : fd * 10) + (*arg - '0');
  }
  return *arg == '\0' ? fd : -1;
}

// Makes the mount namespace of the Sentry if an argument starts with
// `PROC_SELF_FD_MOUNT_FD_FLAG`: a private read-only mount of this process's
// FD directory in procfs, and nothing else.
// Closes the FDs at the FD number of the flag and above: `runsc` passes none
// there, but the process can inherit FDs without `O_CLOEXEC`.
// Leaves the root directory of the namespace at that FD number, open for
// reading, and keeps the root directory of this process, so that the Sentry
// still reaches host files until it changes root.
// Leaves the mount namespace of `runsc` open at the next FD number: the host
// directories below that root lose their mounts when the namespace has no
// process and no open file, and `runsc` can exit first.
//
// The Sentry cannot do this itself: a thread of a multithreaded process
// cannot move the other threads to a mount namespace.
//
// If the flag names no FD number above `SENTRY_EXE_FD`, if the kernel refuses
// a call up to `setns(2)` (`OPEN_TREE_NAMESPACE` needs Linux 7.0), or if the
// mount and the mount namespace of `runsc` do not get the FD number of the
// flag and the next one, this process gets a copy of the mount namespace
// instead, and removes the flag from `argv`.
// A failure after `setns(2)` ends the process.
static void make_sandbox_mount_namespace(char** argv) {
  char** arg = argv;
  while (*arg != 0 && !is_proc_self_fd_mount_fd_flag(*arg)) {
    arg++;
  }
  if (*arg == 0) {
    return;
  }
  long fd = proc_self_fd_mount_fd(*arg);
  long ns = -1;
  long runsc_ns = -1;
  long host_root = -1;
  if (fd > SENTRY_EXE_FD && sys3(__NR_close_range, fd, ~0U, 0) == 0) {
    ns = sys3(__NR_open_tree, AT_FDCWD, (long)"/proc/self/fd",
              OPEN_TREE_NAMESPACE | OPEN_TREE_CLOEXEC | AT_NO_AUTOMOUNT |
                  AT_SYMLINK_NOFOLLOW);
  }
  if (ns >= 0) {
    runsc_ns = sys3(__NR_openat, AT_FDCWD, (long)"/proc/self/ns/mnt", O_PATH);
    host_root = sys3(__NR_openat, AT_FDCWD, (long)"/",
                     O_PATH | O_DIRECTORY | O_CLOEXEC);
  }
  if (ns != fd || runsc_ns != ns + 1 || host_root < 0 ||
      sys3(__NR_setns, ns, CLONE_NEWNS, 0) < 0) {
    sys3(__NR_close, runsc_ns, 0, 0);
    if (sys3(__NR_unshare, CLONE_NEWNS, 0, 0) < 0) {
      write_stderr(
          "gvisor-sentry-prewarmer: cannot create a mount namespace\n");
      sys_exit(1);
    }
    char** kept = arg;
    for (; *arg != 0; arg++) {
      if (!is_proc_self_fd_mount_fd_flag(*arg)) {
        *kept++ = *arg;
      }
    }
    *kept = 0;
    return;
  }
  // `setns(2)` made the root of the namespace the root directory.
  // The open of it takes the FD number of `ns`, the first unused one.
  // `struct mount_attr` from `<linux/mount.h>`.
  unsigned long long attr[4] = {PROC_SELF_FD_MOUNT_ATTRS, 0, MS_PRIVATE, 0};
  if (sys3(__NR_close, ns, 0, 0) < 0 ||
      sys3(__NR_openat, AT_FDCWD, (long)"/", O_RDONLY | O_DIRECTORY) != ns ||
      sys5(__NR_mount_setattr, ns, (long)"", AT_EMPTY_PATH, (long)attr,
           sizeof(attr)) < 0 ||
      sys3(__NR_fchdir, host_root, 0, 0) < 0 ||
      sys3(__NR_chroot, (long)".", 0, 0) < 0) {
    write_stderr(
        "gvisor-sentry-prewarmer: cannot set up the new mount namespace\n");
    sys_exit(1);
  }
}

// Called by `_start` with a pointer to the initial process stack, which per
// the Linux ABI holds: `argc`, `argv[0..argc-1]`, NULL, `envp`, NULL.
__attribute__((noreturn, used)) void prewarmer_main(long* stack) {
  long argc = stack[0];
  char** argv = (char**)(stack + 1);
  char** envp = argv + argc + 1;
  if (sys3(__NR_fcntl, SENTRY_EXE_FD, F_SETFD, FD_CLOEXEC) < 0) {
    write_stderr(
        "gvisor-sentry-prewarmer: the Sentry binary FD is not open.\n"
        "Do not run this by hand; it is exec'd by runsc ahead of the sandbox "
        "process.\n");
    sys_exit(1);
  }
  prewarm_fdtable();
  enable_core_tags(argv);
  make_sandbox_mount_namespace(argv);
  sys5(__NR_execveat, SENTRY_EXE_FD, (long)"", (long)argv, (long)envp,
       AT_EMPTY_PATH);
  write_stderr("gvisor-sentry-prewarmer: exec of the Sentry binary failed\n");
  sys_exit(127);
}

// Process entry point. Hand the initial stack pointer to `prewarmer_main`.
#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "  movq %rsp, %rdi\n"
    "  call prewarmer_main\n"
    "  ud2\n");
#elif defined(__aarch64__)
__asm__(
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl prewarmer_main\n"
    "  brk #0\n");
#endif
