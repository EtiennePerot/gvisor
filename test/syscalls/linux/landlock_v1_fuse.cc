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

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/fuse.h>
#include <linux/prctl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "test/syscalls/linux/landlock_util.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

TEST(LandlockV1FuseTest, RulesOnFilesSurviveCheckpoint) {
  SKIP_IF(LandlockAbiVersion() < 1);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath allowed =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  const TempPath denied =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    int ruleset = CreateRuleset(LANDLOCK_ACCESS_FS_READ_FILE |
                                LANDLOCK_ACCESS_FS_READ_DIR);
    AddPathRule(ruleset, allowed.path(), LANDLOCK_ACCESS_FS_READ_FILE);
    AddPathRule(ruleset, dir.path(), LANDLOCK_ACCESS_FS_READ_DIR);
    EnforceOrDie(ruleset);
    MaybeSave();
    if (TryReadOpen(allowed.path()) != kAllowed ||
        TryReadOpen(denied.path()) != kDenied) {
      _exit(kOther);
    }
    int fd = open(dir.path().c_str(), O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
      _exit(kOther);
    }
    close(fd);
    _exit(kAllowed);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV1FuseTest, WhiteoutLinkAndRenameRequireMakeReg) {
  SKIP_IF(LandlockAbiVersion() < 1);
  const bool erratum4 = IsRunningOnGvisor() || LandlockErratumFixed(4);
  if (IsRunningOnGvisor()) {
    EXPECT_TRUE(LandlockErratumFixed(4));
  }

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string whiteout = JoinPath(dir.path(), "whiteout");
  SKIP_IF(mknod(whiteout.c_str(), S_IFCHR | 0600, makedev(0, 0)) != 0);

  constexpr uint64_t kHandled = LANDLOCK_ACCESS_FS_MAKE_REG |
                                LANDLOCK_ACCESS_FS_MAKE_CHAR |
                                LANDLOCK_ACCESS_FS_REMOVE_FILE;

  auto check_link_and_rename = [&](const std::string& src, uint64_t want_right,
                                   uint64_t other_right) {
    const std::string linked = src + "_linked";
    const std::string moved = src + "_moved";
    auto run_op = [&](uint64_t allowed_access, auto op) {
      return InForkedProcess([&] {
        ApplyFsPolicy(kHandled, dir.path(), allowed_access);
        _exit(ClassifyFs(op()));
      });
    };

    int status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(other_right, [&] { return link(src.c_str(), linked.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
        << "exit status " << status;
    unlink(linked.c_str());

    status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(want_right, [&] { return link(src.c_str(), linked.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
        << "exit status " << status;
    unlink(linked.c_str());

    status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(LANDLOCK_ACCESS_FS_REMOVE_FILE | other_right,
               [&] { return rename(src.c_str(), moved.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
        << "exit status " << status;
    if (WIFEXITED(status) && WEXITSTATUS(status) == kAllowed) {
      ASSERT_THAT(rename(moved.c_str(), src.c_str()), SyscallSucceeds());
    }

    status = ASSERT_NO_ERRNO_AND_VALUE(
        run_op(LANDLOCK_ACCESS_FS_REMOVE_FILE | want_right,
               [&] { return rename(src.c_str(), moved.c_str()); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
        << "exit status " << status;
  };

  check_link_and_rename(
      whiteout,
      erratum4 ? LANDLOCK_ACCESS_FS_MAKE_REG : LANDLOCK_ACCESS_FS_MAKE_CHAR,
      erratum4 ? LANDLOCK_ACCESS_FS_MAKE_CHAR : LANDLOCK_ACCESS_FS_MAKE_REG);

  const std::string chrdev = JoinPath(dir.path(), "null");
  if (mknod(chrdev.c_str(), S_IFCHR | 0600, makedev(1, 3)) == 0) {
    struct stat st = {};
    ASSERT_THAT(lstat(chrdev.c_str(), &st), SyscallSucceeds());
    EXPECT_EQ(st.st_rdev, makedev(1, 3));
    check_link_and_rename(chrdev, LANDLOCK_ACCESS_FS_MAKE_CHAR,
                          LANDLOCK_ACCESS_FS_MAKE_REG);
  }
}

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

// Returns where the FUSE server of the gVisor FUSE test setup keeps a file
// directly in the test temporary directory, so that a test can create it
// there without the sandbox looking it up through /tmp. Natively, that's the
// file itself.
bool OnFuseMount() {
  const char* fuse = getenv("GVISOR_FUSE_TEST");
  return fuse != nullptr && strcmp(fuse, "TRUE") == 0;
}

std::string BehindFuseMount(const std::string& path) {
  if (!OnFuseMount()) {
    return path;
  }
  return JoinPath("/fuse", Basename(path));
}

TEST(LandlockV1FuseTest, CreateOverNameNotYetLookedUpReportsEexist) {
  SKIP_IF(LandlockAbiVersion() < 1);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  const std::string backing_dir = BehindFuseMount(dir.path());

  struct Op {
    const char* name;
    std::function<int(const char*)> fn;
  };
  const Op ops[] = {
      {"mkdir", [](const char* p) { return mkdir(p, 0755); }},
      {"mknod", [](const char* p) { return mknod(p, S_IFIFO | 0644, 0); }},
      {"symlink", [](const char* p) { return symlink("target", p); }},
      {"link", [&](const char* p) { return link(src.path().c_str(), p); }},
      {"rename_noreplace",
       [&](const char* p) {
         return static_cast<int>(syscall(SYS_renameat2, AT_FDCWD,
                                         src.path().c_str(), AT_FDCWD, p,
                                         RENAME_NOREPLACE));
       }},
  };
  for (const Op& op : ops) {
    // A fresh name for each operation, created behind the sandbox's back.
    const std::string name = absl::StrCat("existing_", op.name);
    const int fd = open(JoinPath(backing_dir, name).c_str(),
                        O_WRONLY | O_CREAT | O_EXCL, 0644);
    ASSERT_THAT(fd, SyscallSucceeds());
    close(fd);
    const std::string path = JoinPath(dir.path(), name);

    int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
      ApplyFsPolicyDenyingAll(kFsAccessV1);
      _exit(ClassifyErrno(op.fn(path.c_str())));
    }));
    // gVisor supports RENAME_NOREPLACE only on filesystems that can check the
    // new name atomically: FUSE does, but a gofer in shared mode fails the
    // flag with EINVAL, as in RenameTest.
    if (IsRunningOnGvisor() && !OnFuseMount() &&
        strcmp(op.name, "rename_noreplace") == 0 && WIFEXITED(status) &&
        WEXITSTATUS(status) == kErrInval) {
      unlink(path.c_str());
      continue;
    }
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kErrExist)
        << op.name << ": exit status " << status;
    unlink(path.c_str());
  }
}

TEST(LandlockV1FuseTest, RenameOverNameNotYetLookedUpNeedsRemoveFile) {
  SKIP_IF(LandlockAbiVersion() < 1);

  const TempPath from_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath to_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(from_dir.path()));
  const int fd =
      open(JoinPath(BehindFuseMount(to_dir.path()), "existing").c_str(),
           O_WRONLY | O_CREAT | O_EXCL, 0644);
  ASSERT_THAT(fd, SyscallSucceeds());
  close(fd);
  const std::string dst = JoinPath(to_dir.path(), "existing");
  auto cleanup = Cleanup([&] { unlink(dst.c_str()); });

  // Replacing "existing" needs REMOVE_FILE on to_dir, which is not granted, so
  // the rename fails with EACCES rather than the EXDEV of a reparenting
  // rename onto a missing name.
  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    int ruleset = CreateRuleset(LANDLOCK_ACCESS_FS_MAKE_REG |
                                LANDLOCK_ACCESS_FS_REMOVE_FILE);
    AddPathRule(ruleset, from_dir.path(), LANDLOCK_ACCESS_FS_REMOVE_FILE);
    AddPathRule(ruleset, to_dir.path(), LANDLOCK_ACCESS_FS_MAKE_REG);
    EnforceOrDie(ruleset);
    _exit(ClassifyErrno(rename(src.path().c_str(), dst.c_str())));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kErrAcces)
      << "exit status " << status;
}

TEST(LandlockV1FuseTest, RenamePathShapeErrorsComeBeforeLandlock) {
  SKIP_IF(LandlockAbiVersion() < 1);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath a =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir.path()));
  const TempPath b = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(a.path()));
  const TempPath reg =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  const std::string missing = JoinPath(dir.path(), "missing");

  struct Case {
    std::string from;
    std::string to;
    int want;
  };
  const Case cases[] = {
      // Into its own subdirectory.
      {a.path(), JoinPath(b.path(), "c"), kErrInval},
      // Onto its own ancestor.
      {b.path(), a.path(), kErrNotempty},
      // A trailing slash on either name of a non-directory.
      {reg.path() + "/", missing, kErrNotdir},
      {reg.path(), missing + "/", kErrNotdir},
  };
  for (const Case& c : cases) {
    int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
      ApplyFsPolicyDenyingAll(kFsAccessV1);
      _exit(ClassifyErrno(rename(c.from.c_str(), c.to.c_str())));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "rename(" << c.from << ", " << c.to << "): exit status " << status;
  }
}

using LookupFn = int (*)(uint64_t parent, const char* name,
                         fuse_entry_out* out);

// Runs a minimal FUSE server on fd. lookup populates out or returns an errno
// for (parent, name). Every rename is acknowledged without performing it.
void ServeFuse(int fd, LookupFn lookup) {
  alignas(fuse_in_header) char buf[FUSE_MIN_READ_BUFFER];
  for (;;) {
    const ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < static_cast<ssize_t>(sizeof(fuse_in_header))) {
      _exit(0);
    }
    const auto* in = reinterpret_cast<const fuse_in_header*>(buf);
    struct {
      fuse_out_header hdr;
      union {
        fuse_init_out init;
        fuse_entry_out entry;
        fuse_attr_out attr;
      };
    } out = {};
    size_t len = 0;
    switch (in->opcode) {
      case FUSE_FORGET:
        continue;
      case FUSE_INIT:
        out.init.major = FUSE_KERNEL_VERSION;
        out.init.minor = FUSE_KERNEL_MINOR_VERSION;
        len = sizeof(out.init);
        break;
      case FUSE_LOOKUP: {
        const char* name = buf + sizeof(*in);
        const int err = lookup(in->nodeid, name, &out.entry);
        if (err != 0) {
          out.hdr.error = -err;
          break;
        }
        len = sizeof(out.entry);
        break;
      }
      case FUSE_GETATTR:
        out.attr = {.attr_valid = 60};
        out.attr.attr = {.ino = in->nodeid, .mode = S_IFDIR | 0755, .nlink = 2};
        len = sizeof(out.attr);
        break;
      case FUSE_RENAME:
      case FUSE_RENAME2:
        break;
      default:
        out.hdr.error = -ENOSYS;
        break;
    }
    out.hdr.len = sizeof(out.hdr) + len;
    out.hdr.unique = in->unique;
    if (write(fd, &out, out.hdr.len) < 0 && errno == ENODEV) {
      _exit(0);
    }
  }
}

TEST(LandlockV1FuseTest, RenameIntoOwnSubdirectoryNeverReachesServer) {
  SKIP_IF(LandlockAbiVersion() < 1);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  // The FUSE server below is a process of this test.
  SKIP_IF(IsRunningWithSaveRestore());

  const TempPath mnt = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const int fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
  ASSERT_THAT(fuse_fd, SyscallSucceeds());
  const std::string opts =
      absl::StrCat("fd=", fuse_fd, ",user_id=0,group_id=0,rootmode=40000");
  ASSERT_THAT(mount("fuse", mnt.path().c_str(), "fuse", MS_NODEV | MS_NOSUID,
                    opts.c_str()),
              SyscallSucceeds());
  const pid_t server = fork();
  if (server == 0) {
    ServeFuse(
        fuse_fd,
        [](uint64_t parent, const char* name, fuse_entry_out* out) -> int {
          uint64_t node = 0;
          if (parent == 1 && strcmp(name, "a") == 0) {
            node = 2;
          } else if (parent == 2 && strcmp(name, "b") == 0) {
            node = 3;
          } else {
            return ENOENT;
          }
          *out = {.nodeid = node, .entry_valid = 60, .attr_valid = 60};
          out->attr = {.ino = node, .mode = S_IFDIR | 0755, .nlink = 2};
          return 0;
        });
  }
  close(fuse_fd);
  ASSERT_THAT(server, SyscallSucceeds());
  auto cleanup = Cleanup([&] {
    kill(server, SIGKILL);
    waitpid(server, nullptr, 0);
    umount2(mnt.path().c_str(), MNT_DETACH);
  });

  const std::string a = JoinPath(mnt.path(), "a");
  const std::string b = JoinPath(a, "b");
  const std::string d = JoinPath(b, "d");
  // The server would accept this rename, which would make "a" a child of its
  // own child "b". Stop here if it was sent: every later Landlock check under
  // "a" or "b" would then walk up from "b" forever.
  ASSERT_THAT(rename(a.c_str(), JoinPath(b, "c").c_str()),
              SyscallFailsWithErrno(EINVAL));

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_MAKE_DIR);
    _exit(ClassifyErrno(mkdir(d.c_str(), 0755)));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kErrAcces)
      << "exit status " << status;
}

TEST(LandlockV1FuseTest, RenameLookupEexistReturnsEexist) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  // The FUSE server below is a process of this test.
  SKIP_IF(IsRunningWithSaveRestore());

  const TempPath mnt = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const int fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
  ASSERT_THAT(fuse_fd, SyscallSucceeds());
  const std::string opts =
      absl::StrCat("fd=", fuse_fd, ",user_id=0,group_id=0,rootmode=40000");
  ASSERT_THAT(mount("fuse", mnt.path().c_str(), "fuse", MS_NODEV | MS_NOSUID,
                    opts.c_str()),
              SyscallSucceeds());
  const pid_t server = fork();
  if (server == 0) {
    ServeFuse(
        fuse_fd,
        [](uint64_t parent, const char* name, fuse_entry_out* out) -> int {
          if (parent == 1 && strcmp(name, "a") == 0) {
            *out = {.nodeid = 2, .entry_valid = 60, .attr_valid = 60};
            out->attr = {.ino = 2, .mode = S_IFDIR | 0755, .nlink = 2};
            return 0;
          }
          if (parent == 1 && strcmp(name, "eexist") == 0) {
            return EEXIST;
          }
          return ENOENT;
        });
  }
  close(fuse_fd);
  ASSERT_THAT(server, SyscallSucceeds());
  auto cleanup = Cleanup([&] {
    kill(server, SIGKILL);
    waitpid(server, nullptr, 0);
    umount2(mnt.path().c_str(), MNT_DETACH);
  });

  const std::string src = JoinPath(mnt.path(), "a");
  const std::string dst = JoinPath(mnt.path(), "eexist");
  EXPECT_THAT(rename(src.c_str(), dst.c_str()), SyscallFailsWithErrno(EEXIST));
  if (LandlockAbiVersion() >= 1) {
    int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
      ApplyFsPolicyDenyingAll(kFsAccessV1);
      _exit(ClassifyErrno(rename(src.c_str(), dst.c_str())));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kErrExist)
        << "exit status " << status;
  }
}

TEST(LandlockV1FuseTest, TiocgptpeerViaBindMountedPtmxOnFuseOwnedByCaller) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  // The FUSE server below is a process of this test.
  SKIP_IF(IsRunningWithSaveRestore());
  // Without allow_other, only tasks whose IDs match the mount's owner may use
  // a FUSE mount. The mount below is owned by a group other than root's, and
  // the test runs as that group.
  constexpr gid_t kGid = 65534;
  const int mapped = ASSERT_NO_ERRNO_AND_VALUE(
      InForkedProcess([] { _exit(setresgid(kGid, kGid, kGid) == 0 ? 0 : 1); }));
  SKIP_IF(!WIFEXITED(mapped) || WEXITSTATUS(mapped) != 0);
  const TempPath mnt = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    TEST_PCHECK(setresgid(kGid, kGid, kGid) == 0);
    TEST_PCHECK(unshare(CLONE_NEWNS) == 0);
    TEST_PCHECK(mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) ==
                0);
    const int fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    TEST_PCHECK(fuse_fd >= 0);
    const std::string opts = absl::StrCat(
        "fd=", fuse_fd, ",user_id=0,group_id=", kGid, ",rootmode=40000");
    TEST_PCHECK(mount("fuse", mnt.path().c_str(), "fuse", MS_NODEV | MS_NOSUID,
                      opts.c_str()) == 0);
    // The server exits when this process does, even if a check below fails.
    const pid_t self = getpid();
    const pid_t server = fork();
    if (server == 0) {
      TEST_PCHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0);
      if (getppid() != self) {
        _exit(0);
      }
      ServeFuse(
          fuse_fd,
          [](uint64_t parent, const char* name, fuse_entry_out* out) -> int {
            uint64_t node = 0;
            mode_t mode = S_IFDIR | 0755;
            if (parent == 1 && strcmp(name, "dir") == 0) {
              node = 2;
            } else if (parent == 2 && strcmp(name, "pts") == 0) {
              node = 3;
            } else if (parent == 2 && strcmp(name, "ptmx") == 0) {
              node = 4;
              mode = S_IFREG | 0666;
            } else {
              return ENOENT;
            }
            *out = {.nodeid = node, .entry_valid = 60, .attr_valid = 60};
            out->attr = {.ino = node, .mode = mode, .nlink = 1};
            return 0;
          });
    }
    TEST_PCHECK(server >= 0);
    close(fuse_fd);
    const std::string pts = JoinPath(mnt.path(), "dir/pts");
    const std::string ptmx = JoinPath(mnt.path(), "dir/ptmx");
    TEST_PCHECK(mount("devpts", pts.c_str(), "devpts", 0,
                      "newinstance,ptmxmode=0666") == 0);
    TEST_PCHECK(mount(JoinPath(pts, "ptmx").c_str(), ptmx.c_str(), nullptr,
                      MS_BIND, nullptr) == 0);
    int master = open(ptmx.c_str(), O_RDWR | O_NOCTTY);
    TEST_PCHECK(master >= 0);
    int unlock = 0;
    TEST_PCHECK(ioctl(master, TIOCSPTLCK, &unlock) == 0);
    const int rc = ClassifyErrno(ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY));
    kill(server, SIGKILL);
    TEST_PCHECK(waitpid(server, nullptr, 0) == server);
    _exit(rc);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kErrOk)
      << "exit status " << status;
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
