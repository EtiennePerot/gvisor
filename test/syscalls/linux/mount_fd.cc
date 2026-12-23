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
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/mount_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

// Syscall Definitions/Constants

#ifndef FSOPEN_CLOEXEC
#define FSOPEN_CLOEXEC 0x1
#endif

#ifndef FSCONFIG_SET_FLAG
#define FSCONFIG_SET_FLAG 0x0
#define FSCONFIG_SET_STRING 0x1
#define FSCONFIG_SET_BINARY 0x2
#define FSCONFIG_SET_PATH 0x3
#define FSCONFIG_SET_PATH_EMPTY 0x4
#define FSCONFIG_SET_FD 0x5
#define FSCONFIG_CMD_CREATE 0x6
#define FSCONFIG_CMD_RECONFIGURE 0x7
#define FSCONFIG_CMD_CREATE_EXCL 0x8
#endif

#ifndef FSMOUNT_CLOEXEC
#define FSMOUNT_CLOEXEC 0x1
#endif

#ifndef MOUNT_ATTR_RDONLY
#define MOUNT_ATTR_RDONLY 0x00000001
#define MOUNT_ATTR_NOSUID 0x00000002
#define MOUNT_ATTR_NODEV 0x00000004
#define MOUNT_ATTR_NOEXEC 0x00000008
#define MOUNT_ATTR__ATIME 0x00000070
#define MOUNT_ATTR_RELATIME 0x00000000
#define MOUNT_ATTR_NOATIME 0x00000010
#define MOUNT_ATTR_STRICTATIME 0x00000020
#define MOUNT_ATTR_NODIRATIME 0x00000080
#endif

#ifndef MOUNT_ATTR_IDMAP
#define MOUNT_ATTR_IDMAP 0x00100000
#endif

#ifndef MOUNT_ATTR_NOSYMFOLLOW
#define MOUNT_ATTR_NOSYMFOLLOW 0x00200000
#endif

#ifndef MOVE_MOUNT_F_SYMLINKS
#define MOVE_MOUNT_F_SYMLINKS 0x00000001
#define MOVE_MOUNT_F_AUTOMOUNTS 0x00000002
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#define MOVE_MOUNT_T_SYMLINKS 0x00000010
#define MOVE_MOUNT_T_AUTOMOUNTS 0x00000020
#define MOVE_MOUNT_T_EMPTY_PATH 0x00000040
#define MOVE_MOUNT__MASK 0x00000077
#endif

#ifndef ST_RDONLY
#define ST_RDONLY 0x1
#endif
#ifndef ST_NODEV
#define ST_NODEV 0x4
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC 0x8
#endif
#ifndef ST_NOSUID
#define ST_NOSUID 0x2
#endif
#ifndef ST_NOATIME
#define ST_NOATIME 0x400
#endif
#ifndef ST_RELATIME
#define ST_RELATIME 0x1000
#endif

#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif

#ifndef SYS_fsopen
#if defined(__x86_64__)
#define SYS_open_tree 428
#define SYS_move_mount 429
#define SYS_fsopen 430
#define SYS_fsconfig 431
#define SYS_fsmount 432
#define SYS_fspick 433
#elif defined(__aarch64__)
#define SYS_open_tree 428
#define SYS_move_mount 429
#define SYS_fsopen 430
#define SYS_fsconfig 431
#define SYS_fsmount 432
#define SYS_fspick 433
#else
#error "Unknown architecture"
#endif
#endif

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#define OPEN_TREE_CLOEXEC O_CLOEXEC
#endif

#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

inline int fsopen(const char* fsname, unsigned int flags) {
  return syscall(SYS_fsopen, fsname, flags);
}
inline int fsconfig(int fd, unsigned int cmd, const char* key,
                    const void* value, int aux) {
  return syscall(SYS_fsconfig, fd, cmd, key, value, aux);
}
inline int fsmount(int fsfd, unsigned int flags, unsigned int attr_flags) {
  return syscall(SYS_fsmount, fsfd, flags, attr_flags);
}
inline int move_mount(int from_dirfd, const char* from_pathname, int to_dirfd,
                      const char* to_pathname, unsigned int flags) {
  return syscall(SYS_move_mount, from_dirfd, from_pathname, to_dirfd,
                 to_pathname, flags);
}
inline int open_tree(int dirfd, const char* pathname, unsigned int flags) {
  return syscall(SYS_open_tree, dirfd, pathname, flags);
}

namespace gvisor {
namespace testing {

namespace {

constexpr char kTmpfs[] = "tmpfs";

// fsopen(2) tests

TEST(FsOpenTest, FsOpenSuccess) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fd1 = fsopen(kTmpfs, 0);
  ASSERT_THAT(fd1, SyscallSucceeds());
  EXPECT_THAT(close(fd1), SyscallSucceeds());

  int fd2 = fsopen(kTmpfs, FSOPEN_CLOEXEC);
  ASSERT_THAT(fd2, SyscallSucceeds());
  EXPECT_THAT(close(fd2), SyscallSucceeds());
}

TEST(FsOpenTest, FsOpenInvalidFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  EXPECT_THAT(fsopen(kTmpfs, -1), SyscallFailsWithErrno(EINVAL));
}

TEST(FsOpenTest, FsOpenPermDenied) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Drop privileges in another thread to verify CAP_SYS_ADMIN check.
  ScopedThread([&]() {
    EXPECT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));
    EXPECT_THAT(fsopen(kTmpfs, 0), SyscallFailsWithErrno(EPERM));
  });
}

// fsconfig(2) tests

TEST(FsConfigTest, FsConfigSetSource) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
}

TEST(FsConfigTest, FsConfigSetParams) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_FLAG, "ro", NULL, 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "mode", "755", 0),
              SyscallSucceeds());
}

TEST(FsConfigTest, FsConfigSetSourceTwice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "src1", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "src2", 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST(FsConfigTest, FsConfigCreateWithoutSource) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
}

TEST(FsConfigTest, FsConfigBadFilesystem) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  // Note: Skipped on Linux because Linux fails immediately at fsopen() time
  // with ENODEV. Currently on gVisor, fsopen() succeeds and the ENODEV failure
  // occurs during fsconfig(FSCONFIG_CMD_CREATE).
  SKIP_IF(!IsRunningOnGvisor());

  int fsfd = fsopen("invalid_fs_name", 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "src", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallFailsWithErrno(ENODEV));
}

TEST(FsConfigTest, FsConfigCreateSuccess) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
}

TEST(FsConfigTest, FsConfigCreateTwice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallFailsWithErrno(EBUSY));
}

TEST(FsConfigTest, FsConfigUnsupportedCmds) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  // Note: Skipped on Linux because gVisor currently does not support
  // FSCONFIG_CMD_CREATE_EXCL (returns EINVAL).
  SKIP_IF(!IsRunningOnGvisor());

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE_EXCL, NULL, NULL, 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST(FsConfigTest, FsConfigReconfigureSucceeds) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());

  int mntfd = fsmount(fsfd, FSMOUNT_CLOEXEC, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_FLAG, "ro", NULL, 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "nr_inodes", "12345", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_RECONFIGURE, NULL, NULL, 0),
              SyscallSucceeds());

  struct statfs st;
  ASSERT_THAT(fstatfs(mntfd, &st), SyscallSucceeds());
  if (IsRunningOnGvisor()) {
    // TODO(gvisor.dev/issues/13450): expect the requested options once
    // reconfiguration is passed through to the underlying filesystem.
    EXPECT_NE(st.f_files, 12345);
    EXPECT_NE(st.f_flags & ST_RDONLY, ST_RDONLY);
  } else {
    EXPECT_EQ(st.f_files, 12345);
    EXPECT_EQ(st.f_flags & ST_RDONLY, ST_RDONLY);
  }
}

TEST(FsConfigTest, FsConfigUnsupportedTypes) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  // Note: Skipped on Linux because gVisor currently does not support
  // BINARY, FD, or PATH parameter types (returns EINVAL).
  SKIP_IF(!IsRunningOnGvisor());

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_BINARY, "key", "val", 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_FD, "key", NULL, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_PATH, "key", "val", 0),
              SyscallFailsWithErrno(EINVAL));
}

// fsmount(2) tests

TEST(FsMountTest, FsMountSuccess) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "nr_inodes", "12345", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_FLAG, "ro", NULL, 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());

  int mntfd =
      fsmount(fsfd, FSMOUNT_CLOEXEC, MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  struct statfs st;
  ASSERT_THAT(fstatfs(mntfd, &st), SyscallSucceeds());
  EXPECT_EQ(st.f_files, 12345);
  EXPECT_EQ(st.f_flags & (ST_NODEV | ST_NOEXEC | ST_RDONLY),
            ST_NODEV | ST_NOEXEC | ST_RDONLY);
}

TEST(FsMountTest, FsMountBeforeCreate) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsmount(fsfd, 0, 0), SyscallFailsWithErrno(EINVAL));
}

TEST(FsMountTest, FsMountTwice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());

  int mntfd = fsmount(fsfd, 0, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  EXPECT_THAT(fsmount(fsfd, 0, 0), SyscallFailsWithErrno(EBUSY));
}

TEST(FsMountTest, FsMountInvalidFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());

  EXPECT_THAT(fsmount(fsfd, -1, 0), SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(fsmount(fsfd, 0, -1), SyscallFailsWithErrno(EINVAL));
}

TEST(FsMountTest, FsMountDetachedUsage) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());

  int mntfd = fsmount(fsfd, 0, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  // Verify that detached mount FD acts as a valid root dirfd before attachment.
  EXPECT_THAT(mkdirat(mntfd, "subdir", 0755), SyscallSucceeds());

  int filefd = openat(mntfd, "file", O_CREAT | O_RDWR, 0644);
  ASSERT_THAT(filefd, SyscallSucceeds());
  EXPECT_THAT(close(filefd), SyscallSucceeds());
}

// move_mount(2) tests

TEST(MoveMountTest, MoveMountAttachSuccess) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());

  int mntfd = fsmount(fsfd, 0, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  // Pre-move creation: Create files and directories in detached mntfd.
  EXPECT_THAT(mkdirat(mntfd, "pre_move_dir", 0755), SyscallSucceeds());
  int filefd = openat(mntfd, "pre_move_file", O_CREAT | O_RDWR, 0644);
  ASSERT_THAT(filefd, SyscallSucceeds());
  EXPECT_THAT(close(filefd), SyscallSucceeds());

  // Create a mountpoint on the existing root filesystem
  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  // Move the detached mount onto the new mount directory.
  EXPECT_THAT(move_mount(mntfd, "", AT_FDCWD, dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_mnt.Release()();

  // Verify that pre-move contents are fully preserved and accessible at target.
  EXPECT_THAT(access(JoinPath(dir.path(), "pre_move_dir").c_str(), F_OK),
              SyscallSucceeds());
  EXPECT_THAT(access(JoinPath(dir.path(), "pre_move_file").c_str(), F_OK),
              SyscallSucceeds());

  EXPECT_THAT(umount(dir.path().c_str()), SyscallSucceeds());
}

TEST(MoveMountTest, MoveMountFromAttached) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });

  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "my_source", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());

  int mntfd = fsmount(fsfd, 0, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  auto const dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  // First attach to dir1.
  EXPECT_THAT(move_mount(mntfd, "", AT_FDCWD, dir1.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_mnt.Release()();

  // Now move from dir1 to dir2.
  EXPECT_THAT(move_mount(AT_FDCWD, dir1.path().c_str(), AT_FDCWD,
                         dir2.path().c_str(), 0),
              SyscallSucceeds());

  EXPECT_THAT(umount(dir2.path().c_str()), SyscallSucceeds());
}

TEST(MoveMountTest, MoveMountOntoDetached) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Create first detached mount mntfd1.
  int fsfd1 = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd1, SyscallSucceeds());
  auto cleanup_fs1 = Cleanup([&]() { close(fsfd1); });
  EXPECT_THAT(fsconfig(fsfd1, FSCONFIG_SET_STRING, "source", "src1", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd1, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd1 = fsmount(fsfd1, 0, 0);
  ASSERT_THAT(mntfd1, SyscallSucceeds());
  auto cleanup_mnt1 = Cleanup([&]() { close(mntfd1); });

  EXPECT_THAT(mkdirat(mntfd1, "submnt", 0755), SyscallSucceeds());

  // Create second detached mount mntfd2.
  int fsfd2 = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd2, SyscallSucceeds());
  auto cleanup_fs2 = Cleanup([&]() { close(fsfd2); });
  EXPECT_THAT(fsconfig(fsfd2, FSCONFIG_SET_STRING, "source", "src2", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd2, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd2 = fsmount(fsfd2, 0, 0);
  ASSERT_THAT(mntfd2, SyscallSucceeds());
  auto cleanup_mnt2 = Cleanup([&]() { close(mntfd2); });

  // Move mntfd2 onto submnt of mntfd1.
  EXPECT_THAT(move_mount(mntfd2, "", mntfd1, "submnt", MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_mnt2.Release()();

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(move_mount(mntfd1, "", AT_FDCWD, dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_mnt1.Release()();

  EXPECT_THAT(umount(JoinPath(dir.path(), "submnt").c_str()),
              SyscallSucceeds());
  EXPECT_THAT(umount(dir.path().c_str()), SyscallSucceeds());
}

TEST(MoveMountTest, MoveMountSubmountToFs) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // To move a mount out of an anonymous mount namespace, it must be
  // the *root* of that namespace.

  // Create first detached mount mntfd1.
  int fsfd1 = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd1, SyscallSucceeds());
  auto cleanup_fs1 = Cleanup([&]() { close(fsfd1); });
  EXPECT_THAT(fsconfig(fsfd1, FSCONFIG_SET_STRING, "source", "src1", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd1, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd1 = fsmount(fsfd1, 0, 0);
  ASSERT_THAT(mntfd1, SyscallSucceeds());
  auto cleanup_mnt1 = Cleanup([&]() { close(mntfd1); });

  EXPECT_THAT(mkdirat(mntfd1, "submnt", 0755), SyscallSucceeds());

  // Create second detached mount mntfd2.
  int fsfd2 = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd2, SyscallSucceeds());
  auto cleanup_fs2 = Cleanup([&]() { close(fsfd2); });
  EXPECT_THAT(fsconfig(fsfd2, FSCONFIG_SET_STRING, "source", "src2", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd2, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd2 = fsmount(fsfd2, 0, 0);
  ASSERT_THAT(mntfd2, SyscallSucceeds());
  auto cleanup_mnt2 = Cleanup([&]() { close(mntfd2); });

  // Move mntfd2 onto submnt of mntfd1.
  EXPECT_THAT(move_mount(mntfd2, "", mntfd1, "submnt", MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_mnt2.Release()();

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  // Attempt to move *only* the submount (submnt of mntfd1) onto the real tree
  // (which should fail).
  EXPECT_THAT(move_mount(mntfd1, "submnt", AT_FDCWD, dir.path().c_str(), 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST(MoveMountTest, MoveMountWithoutEmptyPath) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "src", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd = fsmount(fsfd, 0, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  // Omit MOVE_MOUNT_F_EMPTY_PATH when passing mntfd and "".
  EXPECT_THAT(move_mount(mntfd, "", AT_FDCWD, dir.path().c_str(), 0),
              SyscallFailsWithErrno(ENOENT));
}

TEST(MoveMountTest, MoveMountLoop) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_SET_STRING, "source", "src", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd = fsmount(fsfd, 0, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  EXPECT_THAT(move_mount(mntfd, "", AT_FDCWD, dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_mnt.Release();
  close(mntfd);

  EXPECT_THAT(mkdir(JoinPath(dir.path(), "child").c_str(), 0755),
              SyscallSucceeds());

  // Attempt to move parent mount under its own child directory.
  EXPECT_THAT(move_mount(AT_FDCWD, dir.path().c_str(), AT_FDCWD,
                         JoinPath(dir.path(), "child").c_str(), 0),
              SyscallFailsWithErrno(ELOOP));

  EXPECT_THAT(umount(dir.path().c_str()), SyscallSucceeds());
}

// open_tree(2) tests

TEST(OpenTreeTest, OpenTreeNoCloneSuccess) {
  // No capability needed without OPEN_TREE_CLONE.
  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  int fd = open_tree(AT_FDCWD, dir.path().c_str(), 0);
  ASSERT_THAT(fd, SyscallSucceeds());
  auto cleanup = Cleanup([&]() { close(fd); });

  // Returned fd is a path fd usable as a dirfd.
  struct stat st;
  EXPECT_THAT(fstat(fd, &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISDIR(st.st_mode));
}

TEST(OpenTreeTest, OpenTreeCloneRequiresCapSysAdmin) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  ScopedThread([&]() {
    EXPECT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));
    EXPECT_THAT(open_tree(AT_FDCWD, dir.path().c_str(), OPEN_TREE_CLONE),
                SyscallFailsWithErrno(EPERM));
  });
}

TEST(OpenTreeTest, OpenTreeRecursiveRequiresClone) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  EXPECT_THAT(open_tree(AT_FDCWD, dir.path().c_str(), AT_RECURSIVE),
              SyscallFailsWithErrno(EINVAL));
}

TEST(OpenTreeTest, OpenTreeInvalidFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  // A high bit that isn't a known open_tree flag on Linux or gVisor.
  EXPECT_THAT(open_tree(AT_FDCWD, dir.path().c_str(), 1u << 30),
              SyscallFailsWithErrno(EINVAL));
}

TEST(OpenTreeTest, OpenTreeCloneNonRecursiveOnAttached) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Create and attach the parent tmpfs via the new mount API.
  int parent_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(parent_fsfd, SyscallSucceeds());
  auto cleanup_parent_fs = Cleanup([&]() { close(parent_fsfd); });
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_SET_STRING, "source", "parent", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int parent_mntfd = fsmount(parent_fsfd, 0, 0);
  ASSERT_THAT(parent_mntfd, SyscallSucceeds());
  auto cleanup_parent_mnt = Cleanup([&]() { close(parent_mntfd); });

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(move_mount(parent_mntfd, "", AT_FDCWD, dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_parent_mnt.Release()();

  // Create the submount mountpoint, then attach a child tmpfs onto it.
  std::string sub_path = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub_path.c_str(), 0755), SyscallSucceeds());

  int child_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(child_fsfd, SyscallSucceeds());
  auto cleanup_child_fs = Cleanup([&]() { close(child_fsfd); });
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_SET_STRING, "source", "child", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int child_mntfd = fsmount(child_fsfd, 0, 0);
  ASSERT_THAT(child_mntfd, SyscallSucceeds());
  auto cleanup_child_mnt = Cleanup([&]() { close(child_mntfd); });

  EXPECT_THAT(move_mount(child_mntfd, "", AT_FDCWD, sub_path.c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_child_mnt.Release()();
  auto cleanup_child_umount = Cleanup([&]() { umount(sub_path.c_str()); });
  auto cleanup_parent_umount = Cleanup([&]() { umount(dir.path().c_str()); });

  int markerfd =
      open(JoinPath(sub_path, "marker_sub").c_str(), O_CREAT | O_RDWR, 0644);
  ASSERT_THAT(markerfd, SyscallSucceeds());
  EXPECT_THAT(close(markerfd), SyscallSucceeds());

  // Clone parent without AT_RECURSIVE: the submount and its contents should
  // not be visible in the clone, though the (now-empty) mountpoint dir is.
  int treefd = open_tree(AT_FDCWD, dir.path().c_str(), OPEN_TREE_CLONE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  EXPECT_THAT(faccessat(treefd, "sub", F_OK, 0), SyscallSucceeds());
  EXPECT_THAT(faccessat(treefd, "sub/marker_sub", F_OK, 0),
              SyscallFailsWithErrno(ENOENT));
}

TEST(OpenTreeTest, OpenTreeCloneFailsOnDetachedMount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Create a detached tmpfs mount fd via fsopen/fsmount (no path attachment).
  int fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  auto cleanup_fs = Cleanup([&]() { close(fsfd); });
  ASSERT_THAT(fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd = fsmount(fsfd, 0, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  auto cleanup_mnt = Cleanup([&]() { close(mntfd); });

  // Attach the mount to a path and then detach it via MNT_DETACH while
  // keeping the mount fd alive.
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(move_mount(mntfd, "", AT_FDCWD, dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  ASSERT_THAT(umount2(dir.path().c_str(), MNT_DETACH), SyscallSucceeds());

  // open_tree(OPEN_TREE_CLONE) on a mount that has already been detached via
  // MNT_DETACH must fail with EINVAL, matching Linux. Regression test for
  // CloneTreeToAnonNS() not checking Mount.umounted (gvisor.dev/issue/13481).
  EXPECT_THAT(open_tree(mntfd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE),
              SyscallFailsWithErrno(EINVAL));
}

TEST(OpenTreeTest, OpenTreeCloneNonRecursiveOnDetached) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Create the parent tmpfs as a detached mount.
  int parent_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(parent_fsfd, SyscallSucceeds());
  auto cleanup_parent_fs = Cleanup([&]() { close(parent_fsfd); });
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_SET_STRING, "source", "parent", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int parent_mntfd = fsmount(parent_fsfd, 0, 0);
  ASSERT_THAT(parent_mntfd, SyscallSucceeds());
  auto cleanup_parent_mnt = Cleanup([&]() { close(parent_mntfd); });

  // Create the submount mountpoint inside the detached parent and attach a
  // child tmpfs there (still all detached).
  ASSERT_THAT(mkdirat(parent_mntfd, "sub", 0755), SyscallSucceeds());

  int child_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(child_fsfd, SyscallSucceeds());
  auto cleanup_child_fs = Cleanup([&]() { close(child_fsfd); });
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_SET_STRING, "source", "child", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int child_mntfd = fsmount(child_fsfd, 0, 0);
  ASSERT_THAT(child_mntfd, SyscallSucceeds());
  auto cleanup_child_mnt = Cleanup([&]() { close(child_mntfd); });

  EXPECT_THAT(
      move_mount(child_mntfd, "", parent_mntfd, "sub", MOVE_MOUNT_F_EMPTY_PATH),
      SyscallSucceeds());
  cleanup_child_mnt.Release()();

  int markerfd = openat(parent_mntfd, "sub/marker_sub", O_CREAT | O_RDWR, 0644);
  ASSERT_THAT(markerfd, SyscallSucceeds());
  EXPECT_THAT(close(markerfd), SyscallSucceeds());

  // Clone parent without AT_RECURSIVE.
  int treefd = open_tree(parent_mntfd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  EXPECT_THAT(faccessat(treefd, "sub", F_OK, 0), SyscallSucceeds());
  EXPECT_THAT(faccessat(treefd, "sub/marker_sub", F_OK, 0),
              SyscallFailsWithErrno(ENOENT));
}

TEST(OpenTreeTest, OpenTreeCloneRecursiveOnAttached) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Create and attach the parent tmpfs.
  int parent_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(parent_fsfd, SyscallSucceeds());
  auto cleanup_parent_fs = Cleanup([&]() { close(parent_fsfd); });
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_SET_STRING, "source", "parent", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int parent_mntfd = fsmount(parent_fsfd, 0, 0);
  ASSERT_THAT(parent_mntfd, SyscallSucceeds());
  auto cleanup_parent_mnt = Cleanup([&]() { close(parent_mntfd); });

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(move_mount(parent_mntfd, "", AT_FDCWD, dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_parent_mnt.Release()();

  // Mount a child tmpfs at parent/sub.
  std::string sub_path = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub_path.c_str(), 0755), SyscallSucceeds());

  int child_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(child_fsfd, SyscallSucceeds());
  auto cleanup_child_fs = Cleanup([&]() { close(child_fsfd); });
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_SET_STRING, "source", "child", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int child_mntfd = fsmount(child_fsfd, 0, 0);
  ASSERT_THAT(child_mntfd, SyscallSucceeds());
  auto cleanup_child_mnt = Cleanup([&]() { close(child_mntfd); });

  EXPECT_THAT(move_mount(child_mntfd, "", AT_FDCWD, sub_path.c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_child_mnt.Release()();
  auto cleanup_child_umount = Cleanup([&]() { umount(sub_path.c_str()); });
  auto cleanup_parent_umount = Cleanup([&]() { umount(dir.path().c_str()); });

  int markerfd =
      open(JoinPath(sub_path, "marker_sub").c_str(), O_CREAT | O_RDWR, 0644);
  ASSERT_THAT(markerfd, SyscallSucceeds());
  EXPECT_THAT(close(markerfd), SyscallSucceeds());

  // Clone parent with AT_RECURSIVE: the submount is carried along.
  int treefd =
      open_tree(AT_FDCWD, dir.path().c_str(), OPEN_TREE_CLONE | AT_RECURSIVE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  EXPECT_THAT(faccessat(treefd, "sub/marker_sub", F_OK, 0), SyscallSucceeds());

  // The cloned tree is itself a detached mount; verify it can be attached
  // via move_mount, with the submount still present at the new location.
  auto const dst_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(move_mount(treefd, "", AT_FDCWD, dst_dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_tree.Release()();
  EXPECT_THAT(access(JoinPath(dst_dir.path(), "sub/marker_sub").c_str(), F_OK),
              SyscallSucceeds());
  EXPECT_THAT(umount(JoinPath(dst_dir.path(), "sub").c_str()),
              SyscallSucceeds());
  EXPECT_THAT(umount(dst_dir.path().c_str()), SyscallSucceeds());
}

TEST(OpenTreeTest, OpenTreeCloneUnbindableFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const mnt = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  ASSERT_THAT(mount("", dir.path().c_str(), "", MS_UNBINDABLE, nullptr),
              SyscallSucceeds());

  EXPECT_THAT(open_tree(AT_FDCWD, dir.path().c_str(), OPEN_TREE_CLONE),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(
      open_tree(AT_FDCWD, dir.path().c_str(), OPEN_TREE_CLONE | AT_RECURSIVE),
      SyscallFailsWithErrno(EINVAL));

  // Without OPEN_TREE_CLONE, open_tree(2) only opens the path.
  int fd = open_tree(AT_FDCWD, dir.path().c_str(), 0);
  ASSERT_THAT(fd, SyscallSucceeds());
  EXPECT_THAT(close(fd), SyscallSucceeds());
}

TEST(OpenTreeTest, OpenTreeCloneRecursiveSkipsUnbindable) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const mnt = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string sub_path = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub_path.c_str(), 0755), SyscallSucceeds());
  auto const sub_mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub_path, kTmpfs, 0, "", MNT_DETACH));
  ASSERT_NO_ERRNO(CreateWithContents(JoinPath(sub_path, "marker"), "", 0644));
  ASSERT_THAT(mount("", sub_path.c_str(), "", MS_UNBINDABLE, nullptr),
              SyscallSucceeds());

  int treefd =
      open_tree(AT_FDCWD, dir.path().c_str(), OPEN_TREE_CLONE | AT_RECURSIVE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  EXPECT_THAT(faccessat(treefd, "sub", F_OK, 0), SyscallSucceeds());
  EXPECT_THAT(faccessat(treefd, "sub/marker", F_OK, 0),
              SyscallFailsWithErrno(ENOENT));
}

TEST(OpenTreeTest, OpenTreeCloneRecursiveLockedUnbindableFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const mnt = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string sub_path = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub_path.c_str(), 0755), SyscallSucceeds());
  auto const sub_mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub_path, kTmpfs, 0, "", MNT_DETACH));

  const std::function<void()> child_fn = [&] {
    // The copy of sub in this mount namespace is locked.
    TEST_CHECK_SUCCESS(mount("", sub_path.c_str(), "", MS_UNBINDABLE, nullptr));
    TEST_CHECK_ERRNO(
        open_tree(AT_FDCWD, dir.path().c_str(), OPEN_TREE_CLONE | AT_RECURSIVE),
        EPERM);
  };
  EXPECT_THAT(InForkedUserMountNamespace([] {}, child_fn),
              IsPosixErrorOkAndHolds(0));
}

TEST(OpenTreeTest, OpenTreeCloneRecursiveOnDetached) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Create the parent tmpfs as a detached mount.
  int parent_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(parent_fsfd, SyscallSucceeds());
  auto cleanup_parent_fs = Cleanup([&]() { close(parent_fsfd); });
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_SET_STRING, "source", "parent", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(parent_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int parent_mntfd = fsmount(parent_fsfd, 0, 0);
  ASSERT_THAT(parent_mntfd, SyscallSucceeds());
  auto cleanup_parent_mnt = Cleanup([&]() { close(parent_mntfd); });

  ASSERT_THAT(mkdirat(parent_mntfd, "sub", 0755), SyscallSucceeds());

  int child_fsfd = fsopen(kTmpfs, 0);
  ASSERT_THAT(child_fsfd, SyscallSucceeds());
  auto cleanup_child_fs = Cleanup([&]() { close(child_fsfd); });
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_SET_STRING, "source", "child", 0),
              SyscallSucceeds());
  EXPECT_THAT(fsconfig(child_fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int child_mntfd = fsmount(child_fsfd, 0, 0);
  ASSERT_THAT(child_mntfd, SyscallSucceeds());
  auto cleanup_child_mnt = Cleanup([&]() { close(child_mntfd); });

  EXPECT_THAT(
      move_mount(child_mntfd, "", parent_mntfd, "sub", MOVE_MOUNT_F_EMPTY_PATH),
      SyscallSucceeds());
  cleanup_child_mnt.Release()();

  int markerfd = openat(parent_mntfd, "sub/marker_sub", O_CREAT | O_RDWR, 0644);
  ASSERT_THAT(markerfd, SyscallSucceeds());
  EXPECT_THAT(close(markerfd), SyscallSucceeds());

  // Clone parent with AT_RECURSIVE on the detached mountfd.
  int treefd = open_tree(parent_mntfd, "",
                         AT_EMPTY_PATH | OPEN_TREE_CLONE | AT_RECURSIVE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  EXPECT_THAT(faccessat(treefd, "sub/marker_sub", F_OK, 0), SyscallSucceeds());
}

// The root of a detached mount, such as an open_tree(2) clone, can be an
// overlay layer. See https://github.com/torvalds/linux/commit/db04662e2f4f,
// which first appears in Linux 6.15.
TEST(OpenTreeTest, OpenTreeCloneAsOverlayLowerdir) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  if (!IsRunningOnGvisor()) {
    auto version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    SKIP_IF(version.major < 6 || (version.major == 6 && version.minor < 15));
  }

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(mount("", dir.path().c_str(), kTmpfs, 0, ""), SyscallSucceeds());
  auto cleanup_umount =
      Cleanup([&]() { umount2(dir.path().c_str(), MNT_DETACH); });
  const std::string lower = JoinPath(dir.path(), "lower");
  const std::string other = JoinPath(dir.path(), "other");
  const std::string merged = JoinPath(dir.path(), "merged");
  for (const std::string& path : {lower, other, merged}) {
    ASSERT_THAT(mkdir(path.c_str(), 0755), SyscallSucceeds());
  }

  int treefd =
      open_tree(AT_FDCWD, lower.c_str(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  const std::string opts =
      "lowerdir=/proc/self/fd/" + std::to_string(treefd) + ":" + other;
  ASSERT_THAT(mount("overlay", merged.c_str(), "overlay", 0, opts.c_str()),
              SyscallSucceeds());
  EXPECT_THAT(umount2(merged.c_str(), 0), SyscallSucceeds());
}

// A detached mount cloned in a more privileged user namespace cannot be an
// overlay layer. See
// https://github.com/torvalds/linux/commit/c28f922c9dce, which first appears
// in Linux 6.16.
TEST(OpenTreeTest, OpenTreeCloneFromAnotherUserNamespaceAsOverlayLowerdir) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  if (!IsRunningOnGvisor()) {
    auto version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    SKIP_IF(version.major < 6 || (version.major == 6 && version.minor < 16));
  }

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(mount("", dir.path().c_str(), kTmpfs, 0, ""), SyscallSucceeds());
  auto cleanup_umount =
      Cleanup([&]() { umount2(dir.path().c_str(), MNT_DETACH); });
  const std::string lower = JoinPath(dir.path(), "lower");
  const std::string hidden = JoinPath(lower, "hidden");
  const std::string other = JoinPath(dir.path(), "other");
  const std::string merged = JoinPath(dir.path(), "merged");
  for (const std::string& path : {lower, hidden, other, merged}) {
    ASSERT_THAT(mkdir(path.c_str(), 0755), SyscallSucceeds());
  }
  ASSERT_THAT(mount("", hidden.c_str(), kTmpfs, 0, ""), SyscallSucceeds());
  auto cleanup_hidden = Cleanup([&]() { umount2(hidden.c_str(), MNT_DETACH); });

  int treefd = open_tree(AT_FDCWD, lower.c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  const std::string opts =
      "lowerdir=/proc/self/fd/" + std::to_string(treefd) + ":" + other;
  const std::function<void()> child = [&] {
    TEST_CHECK_ERRNO(
        mount("overlay", merged.c_str(), "overlay", 0, opts.c_str()), EPERM);
  };
  EXPECT_THAT(InForkedUserMountNamespace([] {}, child),
              IsPosixErrorOkAndHolds(0));
}

// open_tree(2) and move_mount(2) on non-directories. Linux resolves both paths
// without LOOKUP_DIRECTORY; do_move_mount() only requires that source and
// target are both directories or both non-directories.

TEST(OpenTreeTest, OpenTreeCloneFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "contents", 0644));

  int treefd = open_tree(AT_FDCWD, file.path().c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  struct stat st;
  ASSERT_THAT(fstat(treefd, &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISREG(st.st_mode));
}

TEST(MoveMountTest, MoveMountClonedFileOntoFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const src = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "source", 0644));
  auto const dst = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "target", 0644));

  int treefd = open_tree(AT_FDCWD, src.path().c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  ASSERT_THAT(move_mount(treefd, "", AT_FDCWD, dst.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  // An open mount fd keeps the attached mount busy.
  cleanup_tree.Release()();
  auto cleanup_umount = Cleanup([&]() { umount(dst.path().c_str()); });

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(dst.path())), "source");

  // Writes through the bind mount reach the source file.
  ASSERT_NO_ERRNO(SetContents(dst.path(), "written"));
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(src.path())), "written");

  cleanup_umount.Release();
  ASSERT_THAT(umount(dst.path().c_str()), SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(dst.path())), "target");
}

// Clone the source through a /proc/self/fd magic link, which open_tree(2)
// follows unless AT_SYMLINK_NOFOLLOW is set.
TEST(MoveMountTest, MoveMountClonedProcFdFileOntoFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const src = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "source", 0644));
  auto const dst = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "target", 0644));
  auto const srcfd = ASSERT_NO_ERRNO_AND_VALUE(Open(src.path(), O_PATH));

  int treefd =
      open_tree(AT_FDCWD, absl::StrCat("/proc/self/fd/", srcfd.get()).c_str(),
                OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  ASSERT_THAT(move_mount(treefd, "", AT_FDCWD, dst.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  cleanup_tree.Release()();
  auto cleanup_umount = Cleanup([&]() { umount(dst.path().c_str()); });

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(dst.path())), "source");
}

// A mount of the caller's mount namespace file cannot be copied into the
// caller's mount namespace.
TEST(MoveMountTest, MoveMountOwnMountNamespaceFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Mounts of mount namespace files are not propagated, so the mount points
  // are on a private mount.
  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(mount("", dir.path().c_str(), kTmpfs, 0, "mode=0700"),
              SyscallSucceeds());
  auto cleanup_mnt =
      Cleanup([&]() { umount2(dir.path().c_str(), MNT_DETACH); });
  ASSERT_THAT(mount(nullptr, dir.path().c_str(), nullptr, MS_PRIVATE, nullptr),
              SyscallSucceeds());
  auto const src = JoinPath(dir.path(), "src");
  auto const dst = JoinPath(dir.path(), "dst");
  auto const file = JoinPath(src, "ns");
  ASSERT_THAT(mkdir(src.c_str(), 0700), SyscallSucceeds());
  ASSERT_THAT(mkdir(dst.c_str(), 0700), SyscallSucceeds());
  ASSERT_NO_ERRNO(Open(file, O_CREAT | O_RDWR | O_CLOEXEC, 0600));

  int treefd = open_tree(AT_FDCWD, "/proc/thread-self/ns/mnt",
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  if (!IsRunningOnGvisor()) {
    EXPECT_THAT(
        move_mount(treefd, "", AT_FDCWD, file.c_str(), MOVE_MOUNT_F_EMPTY_PATH),
        SyscallFailsWithErrno(ELOOP));
    return;
  }
  // TODO(gvisor.dev/issues/17778): expect ELOOP from move_mount(2) on gVisor.
  // gVisor does not reject this move_mount(2). It rejects the copy of the
  // mount instead.
  ASSERT_THAT(
      move_mount(treefd, "", AT_FDCWD, file.c_str(), MOVE_MOUNT_F_EMPTY_PATH),
      SyscallSucceeds());
  cleanup_tree.Release()();

  EXPECT_THAT(
      mount(src.c_str(), dst.c_str(), nullptr, MS_BIND | MS_REC, nullptr),
      SyscallFailsWithErrno(EINVAL));
  treefd = open_tree(AT_FDCWD, src.c_str(),
                     OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
  EXPECT_THAT(treefd, SyscallFailsWithErrno(EINVAL));
  if (treefd >= 0) {
    close(treefd);
  }

  // A non-recursive bind mount does not copy the mount.
  ASSERT_THAT(mount(src.c_str(), dst.c_str(), nullptr, MS_BIND, nullptr),
              SyscallSucceeds());
  EXPECT_THAT(umount2(dst.c_str(), MNT_DETACH), SyscallSucceeds());
}

TEST(MoveMountTest, MoveMountAttachedFileOntoFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const src = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "source", 0644));
  auto const mid = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "middle", 0644));
  auto const dst = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "target", 0644));

  ASSERT_THAT(
      mount(src.path().c_str(), mid.path().c_str(), nullptr, MS_BIND, nullptr),
      SyscallSucceeds());
  auto cleanup_mid = Cleanup([&]() { umount(mid.path().c_str()); });

  ASSERT_THAT(
      move_mount(AT_FDCWD, mid.path().c_str(), AT_FDCWD, dst.path().c_str(), 0),
      SyscallSucceeds());
  cleanup_mid.Release();
  auto cleanup_dst = Cleanup([&]() { umount(dst.path().c_str()); });

  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(mid.path())), "middle");
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(dst.path())), "source");
}

TEST(MoveMountTest, MoveMountFileOntoDirFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const src = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "source", 0644));
  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  int treefd = open_tree(AT_FDCWD, src.path().c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  EXPECT_THAT(move_mount(treefd, "", AT_FDCWD, dir.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallFailsWithErrno(EINVAL));
}

TEST(MoveMountTest, MoveMountDirOntoFileFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dst = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "target", 0644));

  int treefd = open_tree(AT_FDCWD, dir.path().c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  auto cleanup_tree = Cleanup([&]() { close(treefd); });

  EXPECT_THAT(move_mount(treefd, "", AT_FDCWD, dst.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallFailsWithErrno(EINVAL));
}

// mount_setattr(2) tests

// MountAttr is struct mount_attr.
struct MountAttr {
  uint64_t attr_set;
  uint64_t attr_clr;
  uint64_t propagation;
  uint64_t userns_fd;
};

int MountSetattr(int dirfd, const std::string& path, unsigned int flags,
                 uint64_t attr_set, uint64_t attr_clr,
                 uint64_t propagation = 0) {
  MountAttr attr = {attr_set, attr_clr, propagation, 0};
  return syscall(SYS_mount_setattr, dirfd, path.c_str(), flags, &attr,
                 sizeof(attr));
}

// The statfs(2) flags that mount_setattr(2) can change.
constexpr int kMountAttrStatfsFlags =
    ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC | ST_NOATIME;

// FdMountFlags returns the kMountAttrStatfsFlags of the mount of fd.
PosixErrorOr<int> FdMountFlags(int fd) {
  struct statfs st;
  if (fstatfs(fd, &st) < 0) {
    return PosixError(errno, "fstatfs");
  }
  return static_cast<int>(st.f_flags & kMountAttrStatfsFlags);
}

// MountFlags returns the kMountAttrStatfsFlags of the mount at path.
PosixErrorOr<int> MountFlags(const std::string& path) {
  struct statfs st;
  if (statfs(path.c_str(), &st) < 0) {
    return PosixError(errno, "statfs");
  }
  return static_cast<int>(st.f_flags & kMountAttrStatfsFlags);
}

// HasRelatime returns whether statfs(2) reports ST_RELATIME for the mount at
// path. ST_RELATIME is not in kMountAttrStatfsFlags, because new mounts have it
// only on Linux.
PosixErrorOr<bool> HasRelatime(const std::string& path) {
  struct statfs st;
  if (statfs(path.c_str(), &st) < 0) {
    return PosixError(errno, "statfs");
  }
  return (st.f_flags & ST_RELATIME) != 0;
}

// Propagation returns the mountinfo optional fields of the mount at path.
PosixErrorOr<MountOptional> Propagation(const std::string& path) {
  ASSIGN_OR_RETURN_ERRNO(auto optionals, MountOptionals());
  if (optionals[path].empty()) {
    return PosixError(ENOENT, absl::StrCat(path, " is not in mountinfo"));
  }
  return optionals[path].back();
}

// IsShared returns true if the mount at path is in a shared peer group.
PosixErrorOr<bool> IsShared(const std::string& path) {
  ASSIGN_OR_RETURN_ERRNO(MountOptional opt, Propagation(path));
  return opt.shared != 0;
}

TEST(MountSetattrTest, MountSetattrInvalidArguments) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const MountAttr ro = {MOUNT_ATTR_RDONLY, 0, 0, 0};
  const MountAttr zero = {};
  const char* path = dir.path().c_str();

  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, path, 0x1, &ro, sizeof(ro)),
              SyscallFailsWithErrno(EINVAL));
  // Flags are checked even if the call changes nothing.
  EXPECT_THAT(
      syscall(SYS_mount_setattr, AT_FDCWD, path, 0x1, &zero, sizeof(zero)),
      SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, path, 0, &ro, 24),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, path, 0, &ro, kPageSize + 1),
              SyscallFailsWithErrno(E2BIG));
  EXPECT_THAT(
      syscall(SYS_mount_setattr, AT_FDCWD, path, 0, nullptr, sizeof(ro)),
      SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, nullptr, 0, &ro, sizeof(ro)),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrLargerStruct) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  std::vector<char> buf(kPageSize);

  // Bytes after struct mount_attr must be zero, even if the call changes
  // nothing.
  buf[sizeof(MountAttr) + 8] = 1;
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, dir.path().c_str(), 0,
                      buf.data(), sizeof(MountAttr) + 16),
              SyscallFailsWithErrno(E2BIG));
  const MountAttr ro = {MOUNT_ATTR_RDONLY, 0, 0, 0};
  memcpy(buf.data(), &ro, sizeof(ro));
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, dir.path().c_str(), 0,
                      buf.data(), sizeof(MountAttr) + 16),
              SyscallFailsWithErrno(E2BIG));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));

  buf[sizeof(MountAttr) + 8] = 0;
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, dir.path().c_str(), 0,
                      buf.data(), buf.size()),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_RDONLY));
}

TEST(MountSetattrTest, MountSetattrInvalidAttrs) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // The attributes are checked before the path is resolved.
  const std::string path = NewTempAbsPath();
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 1 << 22, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0, 1 << 22),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 1ULL << 40, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0, 0, MS_REC),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0, 0, MS_SHARED | MS_PRIVATE),
              SyscallFailsWithErrno(EINVAL));
  // An atime mode can only be set if attr_clr contains all of
  // MOUNT_ATTR__ATIME.
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0, MOUNT_ATTR_NOATIME),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_NOATIME, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0x30, MOUNT_ATTR__ATIME),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0x40, MOUNT_ATTR__ATIME),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0, MOUNT_ATTR_IDMAP),
              SyscallFailsWithErrno(EINVAL));
  const MountAttr idmap = {MOUNT_ATTR_IDMAP, 0, 0, static_cast<uint64_t>(-1)};
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, path.c_str(), 0, &idmap,
                      sizeof(idmap)),
              SyscallFailsWithErrno(EINVAL));
}

TEST(MountSetattrTest, MountSetattrNoChangeSkipsPathResolution) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  const MountAttr zero = {};
  EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD,
                      reinterpret_cast<const char*>(8), 0, &zero, sizeof(zero)),
              SyscallSucceeds());
  EXPECT_THAT(MountSetattr(AT_FDCWD, NewTempAbsPath(), 0, 0, 0),
              SyscallSucceeds());
  EXPECT_THAT(MountSetattr(AT_FDCWD, GetAbsoluteTestTmpdir(), 0, 0, 0),
              SyscallSucceeds());
  EXPECT_THAT(MountSetattr(-1, "relative", 0, 0, 0), SyscallSucceeds());
}

TEST(MountSetattrTest, MountSetattrRequiresCapSysAdmin) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string path = dir.path();

  // Drop privileges in another thread to verify the CAP_SYS_ADMIN check.
  ScopedThread unprivileged([&]() {
    EXPECT_NO_ERRNO(SetCapability(CAP_SYS_ADMIN, false));
    EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_RDONLY, 0),
                SyscallFailsWithErrno(EPERM));
    EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 0, 0),
                SyscallFailsWithErrno(EPERM));
    // The capability is checked before the attributes.
    EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0, 1 << 22, 0),
                SyscallFailsWithErrno(EPERM));
    EXPECT_THAT(
        syscall(SYS_mount_setattr, AT_FDCWD, path.c_str(), 0, nullptr, 32),
        SyscallFailsWithErrno(EPERM));
    // Flags and size are checked before the capability.
    EXPECT_THAT(MountSetattr(AT_FDCWD, path, 0x1, MOUNT_ATTR_RDONLY, 0),
                SyscallFailsWithErrno(EINVAL));
    const MountAttr ro = {MOUNT_ATTR_RDONLY, 0, 0, 0};
    EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, path.c_str(), 0, &ro, 0),
                SyscallFailsWithErrno(EINVAL));
    EXPECT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, path.c_str(), 0, &ro,
                        kPageSize + 1),
                SyscallFailsWithErrno(E2BIG));
  });
  unprivileged.Join();

  // CAP_SYS_ADMIN is needed in the user namespace that owns the mount
  // namespace.
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK_SUCCESS(unshare(CLONE_NEWUSER));
                TEST_CHECK_ERRNO(
                    MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_RDONLY, 0),
                    EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(path), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrNotMountpoint) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string subdir = JoinPath(dir.path(), "subdir");
  ASSERT_THAT(mkdir(subdir.c_str(), 0755), SyscallSucceeds());
  const std::string file = JoinPath(dir.path(), "file");
  ASSERT_NO_ERRNO(CreateWithContents(file, ""));

  EXPECT_THAT(MountSetattr(AT_FDCWD, subdir, 0, MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(
      MountSetattr(AT_FDCWD, subdir, AT_RECURSIVE, MOUNT_ATTR_RDONLY, 0),
      SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, file, 0, MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountSetattr(AT_FDCWD, JoinPath(dir.path(), "missing"), 0,
                           MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(MountSetattr(-1, "relative", 0, MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));

  // A file descriptor of a directory refers to the directory even after a
  // mount covers it.
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(subdir, O_PATH));
  auto const sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", subdir, kTmpfs, 0, "", MNT_DETACH));
  EXPECT_THAT(MountSetattr(fd.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountFlags(subdir), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  // The path resolves to the mount.
  EXPECT_THAT(MountSetattr(AT_FDCWD, subdir, 0, MOUNT_ATTR_RDONLY, 0),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(subdir), IsPosixErrorOkAndHolds(ST_RDONLY));
}

TEST(MountSetattrTest, MountSetattrCoveredMount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const lower_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const FileDescriptor lower_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_PATH));
  auto const upper_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));

  // A file descriptor of a mount root refers to that mount, even after
  // another mount covers it.
  ASSERT_THAT(
      MountSetattr(lower_fd.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_NOEXEC, 0),
      SyscallSucceeds());
  EXPECT_THAT(FdMountFlags(lower_fd.get()), IsPosixErrorOkAndHolds(ST_NOEXEC));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrSetAndClearFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string file = JoinPath(dir.path(), "file");

  ASSERT_THAT(
      MountSetattr(AT_FDCWD, dir.path(), AT_NO_AUTOMOUNT, MOUNT_ATTR_RDONLY, 0),
      SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_RDONLY));
  EXPECT_THAT(open(file.c_str(), O_CREAT | O_WRONLY, 0644),
              SyscallFailsWithErrno(EROFS));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, 0, MOUNT_ATTR_RDONLY),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_NO_ERRNO(CreateWithContents(file, ""));

  ASSERT_THAT(
      MountSetattr(AT_FDCWD, dir.path(), 0,
                   MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC, 0),
      SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()),
              IsPosixErrorOkAndHolds(ST_NOSUID | ST_NODEV | ST_NOEXEC));

  // Flags that are not in attr_clr are kept.
  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, 0, MOUNT_ATTR_NODEV),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()),
              IsPosixErrorOkAndHolds(ST_NOSUID | ST_NOEXEC));

  // A flag in both attr_set and attr_clr is set.
  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_RDONLY,
                           MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()),
              IsPosixErrorOkAndHolds(ST_RDONLY | ST_NOEXEC));

  // attr_clr can contain flags that the mount does not have.
  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, 0,
                           MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC |
                               MOUNT_ATTR_NODIRATIME | MOUNT_ATTR_NOSYMFOLLOW),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));

  // userns_fd is ignored without MOUNT_ATTR_IDMAP.
  const MountAttr ro = {MOUNT_ATTR_RDONLY, 0, 0, 5};
  ASSERT_THAT(syscall(SYS_mount_setattr, AT_FDCWD, dir.path().c_str(), 0, &ro,
                      sizeof(ro)),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_RDONLY));
}

TEST(MountSetattrTest, MountSetattrAtime) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_NOATIME,
                           MOUNT_ATTR__ATIME),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_NOATIME));

  // The atime mode is kept if attr_clr does not contain MOUNT_ATTR__ATIME.
  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_NOEXEC, 0),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()),
              IsPosixErrorOkAndHolds(ST_NOATIME | ST_NOEXEC));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_STRICTATIME,
                           MOUNT_ATTR__ATIME | MOUNT_ATTR_NOEXEC),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(HasRelatime(dir.path()), IsPosixErrorOkAndHolds(false));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_NOATIME,
                           MOUNT_ATTR__ATIME),
              SyscallSucceeds());
  if (IsRunningOnGvisor()) {
    // gVisor does not support relatime, so the mount does not change.
    EXPECT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_RELATIME,
                             MOUNT_ATTR__ATIME),
                SyscallFailsWithErrno(EINVAL));
    EXPECT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0,
                             MOUNT_ATTR_RDONLY | MOUNT_ATTR_RELATIME,
                             MOUNT_ATTR__ATIME),
                SyscallFailsWithErrno(EINVAL));
    EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_NOATIME));
    return;
  }
  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_RELATIME,
                           MOUNT_ATTR__ATIME),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(HasRelatime(dir.path()), IsPosixErrorOkAndHolds(true));
}

TEST(MountSetattrTest, MountSetattrReadOnlyWithWriterFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string file = JoinPath(dir.path(), "file");

  {
    const FileDescriptor fd =
        ASSERT_NO_ERRNO_AND_VALUE(Open(file, O_CREAT | O_WRONLY, 0644));
    // No flag changes if the mount cannot become read-only.
    EXPECT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0,
                             MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC, 0),
                SyscallFailsWithErrno(EBUSY));
    EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  }

  // A file that is open for reading does not prevent it.
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(file, O_RDONLY));
  EXPECT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_RDONLY, 0),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_RDONLY));
  EXPECT_THAT(open(file.c_str(), O_WRONLY), SyscallFailsWithErrno(EROFS));
}

TEST(MountSetattrTest, MountSetattrRecursive) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string sub = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0755), SyscallSucceeds());
  auto const sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub, kTmpfs, 0, "", MNT_DETACH));

  // Without AT_RECURSIVE, mounts below the target do not change.
  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, MOUNT_ATTR_RDONLY, 0),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_RDONLY));
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(0));

  ASSERT_THAT(
      MountSetattr(AT_FDCWD, dir.path(), AT_RECURSIVE, MOUNT_ATTR_NOEXEC, 0),
      SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()),
              IsPosixErrorOkAndHolds(ST_RDONLY | ST_NOEXEC));
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(ST_NOEXEC));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), AT_RECURSIVE, 0,
                           MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrRecursiveWithWriterFailsForAllMounts) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  ASSERT_THAT(mount("", dir.path().c_str(), "", MS_PRIVATE, 0),
              SyscallSucceeds());
  const std::string ro_sub = JoinPath(dir.path(), "ro_sub");
  ASSERT_THAT(mkdir(ro_sub.c_str(), 0755), SyscallSucceeds());
  auto const ro_sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", ro_sub, kTmpfs, 0, "", MNT_DETACH));
  ASSERT_THAT(MountSetattr(AT_FDCWD, ro_sub, 0, MOUNT_ATTR_RDONLY, 0),
              SyscallSucceeds());
  const std::string sub = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0755), SyscallSucceeds());
  auto const sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub, kTmpfs, 0, "", MNT_DETACH));

  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(JoinPath(sub, "file"), O_CREAT | O_WRONLY, 0644));
  // Neither the flags nor the propagation type change.
  EXPECT_THAT(MountSetattr(AT_FDCWD, dir.path(), AT_RECURSIVE,
                           MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID, 0, MS_SHARED),
              SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(ro_sub), IsPosixErrorOkAndHolds(ST_RDONLY));
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(IsShared(dir.path()), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(IsShared(ro_sub), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(IsShared(sub), IsPosixErrorOkAndHolds(false));
  EXPECT_NO_ERRNO(CreateWithContents(JoinPath(dir.path(), "file"), ""));
}

TEST(MountSetattrTest, MountSetattrFailedRecursiveReadOnlyDoesNotFailWriters) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string sub = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0755), SyscallSucceeds());
  auto const sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub, kTmpfs, 0, "", MNT_DETACH));
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(JoinPath(sub, "file"), O_CREAT | O_WRONLY, 0644));

  // Each recursive change fails with EBUSY: sub has a file open for writing,
  // and the target may have a write in progress. Writes to the target must
  // not fail with EROFS meanwhile. Both threads use dir_fd instead of paths,
  // so that each change and each write takes less time.
  const FileDescriptor dir_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_RDONLY | O_DIRECTORY));
  DisableSave ds;  // Each expected EBUSY would otherwise request a save.
  std::atomic<bool> started(false);
  std::atomic<bool> done(false);
  std::atomic<int> write_errno(0);
  ScopedThread writer([&] {
    while (!done.load() && write_errno.load() == 0) {
      if (mkdirat(dir_fd.get(), "newdir", 0755) < 0 ||
          unlinkat(dir_fd.get(), "newdir", AT_REMOVEDIR) < 0) {
        write_errno.store(errno);
      }
      started.store(true);
    }
  });
  while (!started.load()) {
    sched_yield();
  }
  const absl::Time deadline = absl::Now() + absl::Seconds(2);
  int changes = 0;
  while (changes < 10000 && absl::Now() < deadline && write_errno.load() == 0 &&
         !HasFailure()) {
    EXPECT_THAT(MountSetattr(dir_fd.get(), "", AT_EMPTY_PATH | AT_RECURSIVE,
                             MOUNT_ATTR_RDONLY, 0),
                SyscallFailsWithErrno(EBUSY));
    changes++;
  }
  done.store(true);
  writer.Join();
  ds.reset();
  EXPECT_EQ(write_errno.load(), 0)
      << strerror(write_errno.load()) << " after " << changes << " changes";
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(0));

  // When both mounts are read-only, writes to them fail at once.
  fd.reset();
  ASSERT_THAT(
      MountSetattr(AT_FDCWD, dir.path(), AT_RECURSIVE, MOUNT_ATTR_RDONLY, 0),
      SyscallSucceeds());
  EXPECT_THAT(mkdirat(dir_fd.get(), "newdir", 0755),
              SyscallFailsWithErrno(EROFS));
  EXPECT_THAT(open(JoinPath(sub, "file").c_str(), O_WRONLY),
              SyscallFailsWithErrno(EROFS));
}

TEST(MountSetattrTest, MountSetattrEmptyPathAndSymlinks) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_PATH));

  EXPECT_THAT(MountSetattr(fd.get(), "", 0, MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(MountSetattr(fd.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, 0),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_RDONLY));

  auto const link = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateSymlinkTo(GetAbsoluteTestTmpdir(), dir.path()));
  ASSERT_THAT(MountSetattr(AT_FDCWD, link.path(), 0, 0, MOUNT_ATTR_RDONLY),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  // With AT_SYMLINK_NOFOLLOW, the target is the symlink, which is not a mount.
  EXPECT_THAT(MountSetattr(AT_FDCWD, link.path(), AT_SYMLINK_NOFOLLOW,
                           MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrPropagation) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  ASSERT_THAT(mount("", dir.path().c_str(), "", MS_PRIVATE, 0),
              SyscallSucceeds());
  const std::string sub = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0755), SyscallSucceeds());
  auto const sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub, kTmpfs, 0, "", MNT_DETACH));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, 0, 0, MS_SHARED),
              SyscallSucceeds());
  EXPECT_THAT(IsShared(dir.path()), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(IsShared(sub), IsPosixErrorOkAndHolds(false));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), 0, 0, 0, MS_PRIVATE),
              SyscallSucceeds());
  EXPECT_THAT(IsShared(dir.path()), IsPosixErrorOkAndHolds(false));

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), AT_RECURSIVE, 0, 0, MS_SHARED),
              SyscallSucceeds());
  EXPECT_THAT(IsShared(dir.path()), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(IsShared(sub), IsPosixErrorOkAndHolds(true));

  // A shared mount that has no peers and no master becomes private when made
  // a slave.
  ASSERT_THAT(MountSetattr(AT_FDCWD, sub, 0, 0, 0, MS_SLAVE),
              SyscallSucceeds());
  const MountOptional sub_opt = ASSERT_NO_ERRNO_AND_VALUE(Propagation(sub));
  EXPECT_EQ(sub_opt.shared, 0);
  EXPECT_EQ(sub_opt.master, 0);

  ASSERT_THAT(MountSetattr(AT_FDCWD, dir.path(), AT_RECURSIVE,
                           MOUNT_ATTR_RDONLY, 0, MS_PRIVATE),
              SyscallSucceeds());
  EXPECT_THAT(IsShared(dir.path()), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(IsShared(sub), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(ST_RDONLY));
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(ST_RDONLY));
}

TEST(MountSetattrTest, MountSetattrDetachedTree) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string sub = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0755), SyscallSucceeds());
  auto const sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub, kTmpfs, 0, "", MNT_DETACH));

  int treefd = open_tree(AT_FDCWD, dir.path().c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  const FileDescriptor tree(treefd);

  ASSERT_THAT(MountSetattr(tree.get(), "", AT_EMPTY_PATH | AT_RECURSIVE,
                           MOUNT_ATTR_RDONLY, 0, MS_PRIVATE),
              SyscallSucceeds());
  EXPECT_THAT(FdMountFlags(tree.get()), IsPosixErrorOkAndHolds(ST_RDONLY));
  // The mounts that the tree was cloned from do not change.
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(0));

  // Only the root of a detached tree can be the target.
  const FileDescriptor tree_sub =
      ASSERT_NO_ERRNO_AND_VALUE(OpenAt(tree.get(), "sub", O_PATH));
  EXPECT_THAT(
      MountSetattr(tree_sub.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_NOEXEC, 0),
      SyscallFailsWithErrno(EINVAL));

  auto const dst = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(move_mount(tree.get(), "", AT_FDCWD, dst.path().c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  auto const cleanup_dst =
      Cleanup([&] { umount2(dst.path().c_str(), MNT_DETACH); });
  const std::string dst_sub = JoinPath(dst.path(), "sub");
  EXPECT_THAT(MountFlags(dst.path()), IsPosixErrorOkAndHolds(ST_RDONLY));
  EXPECT_THAT(MountFlags(dst_sub), IsPosixErrorOkAndHolds(ST_RDONLY));

  // The tree is now attached in this mount namespace.
  ASSERT_THAT(MountSetattr(tree.get(), "", AT_EMPTY_PATH | AT_RECURSIVE, 0,
                           MOUNT_ATTR_RDONLY),
              SyscallSucceeds());
  EXPECT_THAT(MountFlags(dst.path()), IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(dst_sub), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrDetachedTreeOfSharedMount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const base = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const base_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", base.path(), kTmpfs, 0, "", MNT_DETACH));
  ASSERT_THAT(mount("", base.path().c_str(), "", MS_PRIVATE, 0),
              SyscallSucceeds());
  const std::string src = JoinPath(base.path(), "src");
  const std::string dst = JoinPath(base.path(), "dst");
  ASSERT_THAT(mkdir(src.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(dst.c_str(), 0755), SyscallSucceeds());
  auto const src_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", src, kTmpfs, 0, "", MNT_DETACH));
  ASSERT_THAT(mount("", src.c_str(), "", MS_SHARED, 0), SyscallSucceeds());
  const std::string src_x = JoinPath(src, "x");
  ASSERT_THAT(mkdir(src_x.c_str(), 0755), SyscallSucceeds());

  // A clone of a shared mount is in the same peer group until it is made
  // private.
  int treefd = open_tree(AT_FDCWD, src.c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
  ASSERT_THAT(treefd, SyscallSucceeds());
  const FileDescriptor tree(treefd);
  ASSERT_THAT(MountSetattr(tree.get(), "", AT_EMPTY_PATH | AT_RECURSIVE,
                           MOUNT_ATTR_RDONLY, 0, MS_PRIVATE),
              SyscallSucceeds());
  ASSERT_THAT(move_mount(tree.get(), "", AT_FDCWD, dst.c_str(),
                         MOVE_MOUNT_F_EMPTY_PATH),
              SyscallSucceeds());
  auto const cleanup_dst = Cleanup([&] { umount2(dst.c_str(), MNT_DETACH); });
  EXPECT_THAT(IsShared(src), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(IsShared(dst), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(MountFlags(dst), IsPosixErrorOkAndHolds(ST_RDONLY));

  // A new mount below the source does not propagate to the private clone.
  auto const x_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", src_x, kTmpfs, 0, "", MNT_DETACH));
  auto const optionals = ASSERT_NO_ERRNO_AND_VALUE(MountOptionals());
  EXPECT_FALSE(optionals.contains(JoinPath(dst, "x")));
}

TEST(MountSetattrTest, MountSetattrDetachedTreeOfDirectoryAndFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const std::string subdir = JoinPath(dir.path(), "subdir");
  ASSERT_THAT(mkdir(subdir.c_str(), 0755), SyscallSucceeds());
  const std::string file = JoinPath(dir.path(), "file");
  // A writer of the source mount does not prevent the clone from becoming
  // read-only.
  const FileDescriptor writer =
      ASSERT_NO_ERRNO_AND_VALUE(Open(file, O_CREAT | O_WRONLY, 0644));

  for (const std::string& path : {subdir, file, dir.path()}) {
    SCOPED_TRACE(path);
    int treefd =
        open_tree(AT_FDCWD, path.c_str(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
    ASSERT_THAT(treefd, SyscallSucceeds());
    const FileDescriptor tree(treefd);
    ASSERT_THAT(
        MountSetattr(tree.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, 0),
        SyscallSucceeds());
    EXPECT_THAT(FdMountFlags(tree.get()), IsPosixErrorOkAndHolds(ST_RDONLY));
  }
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrFsmount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  int fsfd = fsopen(kTmpfs, FSOPEN_CLOEXEC);
  ASSERT_THAT(fsfd, SyscallSucceeds());
  const FileDescriptor fs(fsfd);
  ASSERT_THAT(fsconfig(fs.get(), FSCONFIG_CMD_CREATE, NULL, NULL, 0),
              SyscallSucceeds());
  int mntfd = fsmount(fs.get(), FSMOUNT_CLOEXEC, 0);
  ASSERT_THAT(mntfd, SyscallSucceeds());
  const FileDescriptor mnt(mntfd);

  ASSERT_THAT(MountSetattr(mnt.get(), "", AT_EMPTY_PATH,
                           MOUNT_ATTR_RDONLY | MOUNT_ATTR_NODEV, 0, MS_SHARED),
              SyscallSucceeds());
  EXPECT_THAT(FdMountFlags(mnt.get()),
              IsPosixErrorOkAndHolds(ST_RDONLY | ST_NODEV));
}

TEST(MountSetattrTest, MountSetattrOtherMountNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_PATH));
  int treefd = open_tree(AT_FDCWD, dir.path().c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  const FileDescriptor tree(treefd);
  const std::string path = dir.path();

  EXPECT_THAT(
      InForkedProcess([&] {
        TEST_CHECK_SUCCESS(unshare(CLONE_NEWNS));
        // fd refers to a mount in the previous mount namespace.
        TEST_CHECK_ERRNO(
            MountSetattr(fd.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, 0),
            EINVAL);
        TEST_CHECK_ERRNO(
            MountSetattr(fd.get(), "", AT_EMPTY_PATH, 0, 0, MS_SHARED), EINVAL);
        // A call that changes nothing succeeds.
        TEST_CHECK_SUCCESS(MountSetattr(fd.get(), "", AT_EMPTY_PATH, 0, 0));
        // A detached tree can be changed from any mount namespace.
        TEST_CHECK_SUCCESS(
            MountSetattr(tree.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, 0));
        struct statfs st;
        TEST_CHECK_SUCCESS(fstatfs(tree.get(), &st));
        TEST_CHECK((st.f_flags & kMountAttrStatfsFlags) == ST_RDONLY);
        // The copy of the mount in this namespace can be changed.
        TEST_CHECK_SUCCESS(
            MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_RDONLY, 0));
        TEST_CHECK_SUCCESS(statfs(path.c_str(), &st));
        TEST_CHECK((st.f_flags & kMountAttrStatfsFlags) == ST_RDONLY);
      }),
      IsPosixErrorOkAndHolds(0));
  EXPECT_THAT(MountFlags(dir.path()), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrUnmountedMount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_PATH));
  dir_mount.Release()();

  EXPECT_THAT(MountSetattr(fd.get(), "", AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, 0),
              SyscallFailsWithErrno(EINVAL));
}

TEST(MountSetattrTest, MountSetattrLockedFlags) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, MS_NOSUID | MS_NODEV, "", MNT_DETACH));
  const std::string sub = JoinPath(dir.path(), "sub");
  ASSERT_THAT(mkdir(sub.c_str(), 0755), SyscallSucceeds());
  auto const sub_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", sub, kTmpfs, 0, "", MNT_DETACH));
  ASSERT_THAT(
      MountSetattr(AT_FDCWD, sub, 0, MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC, 0),
      SyscallSucceeds());
  const std::string path = dir.path();
  const std::string file = JoinPath(path, "file");
  const bool gvisor = IsRunningOnGvisor();

  const std::function<void()> child = [&] {
    // The mounts were copied into a mount namespace that a less privileged
    // user namespace owns, so the flags that they have cannot be cleared.
    TEST_CHECK_ERRNO(MountSetattr(AT_FDCWD, path, 0, 0, MOUNT_ATTR_NOSUID),
                     EPERM);
    TEST_CHECK_ERRNO(MountSetattr(AT_FDCWD, sub, 0, 0, MOUNT_ATTR_RDONLY),
                     EPERM);
    // The atime mode cannot change either.
    TEST_CHECK_ERRNO(
        MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_NOATIME, MOUNT_ATTR__ATIME),
        EPERM);
    // The atime mode that the mount has can be requested: relatime on Linux.
    // gVisor updates atime as with strictatime and does not support relatime,
    // so it fails that request without checking the lock.
    if (gvisor) {
      TEST_CHECK_ERRNO(MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_RELATIME,
                                    MOUNT_ATTR__ATIME),
                       EINVAL);
      TEST_CHECK_SUCCESS(MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_STRICTATIME,
                                      MOUNT_ATTR__ATIME));
    } else {
      TEST_CHECK_SUCCESS(MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_RELATIME,
                                      MOUNT_ATTR__ATIME));
      TEST_CHECK_ERRNO(MountSetattr(AT_FDCWD, path, 0, MOUNT_ATTR_STRICTATIME,
                                    MOUNT_ATTR__ATIME),
                       EPERM);
    }
    // The mounts are checked in order, the target first.
    const int writer = open(file.c_str(), O_CREAT | O_WRONLY, 0644);
    TEST_CHECK_SUCCESS(writer);
    TEST_CHECK_ERRNO(MountSetattr(AT_FDCWD, path, AT_RECURSIVE,
                                  MOUNT_ATTR_RDONLY, MOUNT_ATTR_NOEXEC),
                     EBUSY);
    TEST_CHECK_SUCCESS(close(writer));
    // If the change is not allowed for one mount, no mount changes.
    TEST_CHECK_ERRNO(MountSetattr(AT_FDCWD, path, AT_RECURSIVE,
                                  MOUNT_ATTR_RDONLY, MOUNT_ATTR_NOEXEC),
                     EPERM);
    struct statfs st;
    TEST_CHECK_SUCCESS(statfs(path.c_str(), &st));
    TEST_CHECK((st.f_flags & kMountAttrStatfsFlags) == (ST_NOSUID | ST_NODEV));
    TEST_CHECK_SUCCESS(statfs(sub.c_str(), &st));
    TEST_CHECK((st.f_flags & kMountAttrStatfsFlags) == (ST_RDONLY | ST_NOEXEC));
    // Flags that the mounts did not have can be set and cleared again.
    TEST_CHECK_SUCCESS(
        MountSetattr(AT_FDCWD, path, AT_RECURSIVE, MOUNT_ATTR_RDONLY, 0));
    TEST_CHECK_ERRNO(open(file.c_str(), O_WRONLY), EROFS);
    TEST_CHECK_SUCCESS(MountSetattr(AT_FDCWD, path, 0, 0, MOUNT_ATTR_RDONLY));
    TEST_CHECK_SUCCESS(statfs(path.c_str(), &st));
    TEST_CHECK((st.f_flags & kMountAttrStatfsFlags) == (ST_NOSUID | ST_NODEV));
    // A clone of a mount keeps the locked flags.
    const int tree =
        open_tree(AT_FDCWD, path.c_str(),
                  OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
    TEST_CHECK_SUCCESS(tree);
    TEST_CHECK_SUCCESS(MountSetattr(tree, "", AT_EMPTY_PATH | AT_RECURSIVE,
                                    MOUNT_ATTR_RDONLY, 0, MS_PRIVATE));
    TEST_CHECK_ERRNO(
        MountSetattr(tree, "", AT_EMPTY_PATH, 0, MOUNT_ATTR_NOSUID), EPERM);
    TEST_CHECK_SUCCESS(fstatfs(tree, &st));
    TEST_CHECK((st.f_flags & kMountAttrStatfsFlags) ==
               (ST_RDONLY | ST_NOSUID | ST_NODEV));
    TEST_CHECK_SUCCESS(close(tree));
  };
  EXPECT_THAT(InForkedUserMountNamespace([] {}, child),
              IsPosixErrorOkAndHolds(0));

  // The flags are not locked in the mount namespace that owns the mounts.
  EXPECT_THAT(
      MountSetattr(AT_FDCWD, sub, 0, 0, MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC),
      SyscallSucceeds());
  EXPECT_THAT(MountFlags(sub), IsPosixErrorOkAndHolds(0));
}

TEST(MountSetattrTest, MountSetattrDetachedTreeInChildUserNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto const dir_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("", dir.path(), kTmpfs, 0, "", MNT_DETACH));
  int treefd = open_tree(AT_FDCWD, dir.path().c_str(),
                         OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  ASSERT_THAT(treefd, SyscallSucceeds());
  const FileDescriptor tree(treefd);
  ASSERT_THAT(MountSetattr(tree.get(), "", AT_EMPTY_PATH,
                           MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID, 0),
              SyscallSucceeds());

  // The flags of the clone were set in the user namespace that owns it, so
  // they are not locked for the holder of its file descriptor.
  const std::function<void()> child = [&] {
    TEST_CHECK_SUCCESS(MountSetattr(tree.get(), "", AT_EMPTY_PATH, 0,
                                    MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID));
    struct statfs st;
    TEST_CHECK_SUCCESS(fstatfs(tree.get(), &st));
    TEST_CHECK((st.f_flags & kMountAttrStatfsFlags) == 0);
    // The tree cannot be cloned from another mount namespace.
    TEST_CHECK_ERRNO(
        open_tree(tree.get(), "",
                  OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH),
        EINVAL);
  };
  EXPECT_THAT(InForkedUserMountNamespace([] {}, child),
              IsPosixErrorOkAndHolds(0));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
