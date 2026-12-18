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

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "test/syscalls/linux/file_base.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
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

class FixtureTruncateTest : public FileTest {
  void SetUp() override { FileTest::SetUp(); }
};

TEST_F(FixtureTruncateTest, Truncate) {
  // Get the current rlimit and restore after test run.
  struct rlimit initial_lim;
  ASSERT_THAT(getrlimit(RLIMIT_FSIZE, &initial_lim), SyscallSucceeds());
  auto cleanup = Cleanup([&initial_lim] {
    EXPECT_THAT(setrlimit(RLIMIT_FSIZE, &initial_lim), SyscallSucceeds());
  });

  // Check that it starts at size zero.
  struct stat buf;
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);

  // Stay at size zero.
  EXPECT_THAT(truncate(test_file_name_.c_str(), 0), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);

  // Grow to ten bytes.
  EXPECT_THAT(truncate(test_file_name_.c_str(), 10), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 10);

  // Can't be truncated to a negative number.
  EXPECT_THAT(truncate(test_file_name_.c_str(), -1),
              SyscallFailsWithErrno(EINVAL));

  // Try growing past the file size limit.
  sigset_t new_mask;
  sigemptyset(&new_mask);
  sigaddset(&new_mask, SIGXFSZ);
  sigprocmask(SIG_BLOCK, &new_mask, nullptr);
  struct timespec timelimit;
  timelimit.tv_sec = 10;
  timelimit.tv_nsec = 0;

  struct rlimit setlim;
  setlim.rlim_cur = 1024;
  setlim.rlim_max = RLIM_INFINITY;
  ASSERT_THAT(setrlimit(RLIMIT_FSIZE, &setlim), SyscallSucceeds());
  EXPECT_THAT(truncate(test_file_name_.c_str(), 1025),
              SyscallFailsWithErrno(EFBIG));
  EXPECT_EQ(sigtimedwait(&new_mask, nullptr, &timelimit), SIGXFSZ);
  ASSERT_THAT(sigprocmask(SIG_UNBLOCK, &new_mask, nullptr), SyscallSucceeds());

  // Shrink back down to zero.
  EXPECT_THAT(truncate(test_file_name_.c_str(), 0), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);
}

TEST_F(FixtureTruncateTest, Ftruncate) {
  // Get the current rlimit and restore after test run.
  struct rlimit initial_lim;
  ASSERT_THAT(getrlimit(RLIMIT_FSIZE, &initial_lim), SyscallSucceeds());
  auto cleanup = Cleanup([&initial_lim] {
    EXPECT_THAT(setrlimit(RLIMIT_FSIZE, &initial_lim), SyscallSucceeds());
  });

  // Check that it starts at size zero.
  struct stat buf;
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);

  // Stay at size zero.
  EXPECT_THAT(ftruncate(test_file_fd_.get(), 0), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);

  // Grow to ten bytes.
  EXPECT_THAT(ftruncate(test_file_fd_.get(), 10), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 10);

  // Can't be truncated to a negative number.
  EXPECT_THAT(ftruncate(test_file_fd_.get(), -1),
              SyscallFailsWithErrno(EINVAL));

  // Try growing past the file size limit.
  sigset_t new_mask;
  sigemptyset(&new_mask);
  sigaddset(&new_mask, SIGXFSZ);
  sigprocmask(SIG_BLOCK, &new_mask, nullptr);
  struct timespec timelimit;
  timelimit.tv_sec = 10;
  timelimit.tv_nsec = 0;

  struct rlimit setlim;
  setlim.rlim_cur = 1024;
  setlim.rlim_max = RLIM_INFINITY;
  ASSERT_THAT(setrlimit(RLIMIT_FSIZE, &setlim), SyscallSucceeds());
  EXPECT_THAT(ftruncate(test_file_fd_.get(), 1025),
              SyscallFailsWithErrno(EFBIG));
  EXPECT_EQ(sigtimedwait(&new_mask, nullptr, &timelimit), SIGXFSZ);
  ASSERT_THAT(sigprocmask(SIG_UNBLOCK, &new_mask, nullptr), SyscallSucceeds());

  // Shrink back down to zero.
  EXPECT_THAT(ftruncate(test_file_fd_.get(), 0), SyscallSucceeds());
  ASSERT_THAT(fstat(test_file_fd_.get(), &buf), SyscallSucceeds());
  EXPECT_EQ(buf.st_size, 0);
}

// Truncating a file down clears that portion of the file.
TEST_F(FixtureTruncateTest, FtruncateShrinkGrow) {
  std::vector<char> buf(10, 'a');
  EXPECT_THAT(WriteFd(test_file_fd_.get(), buf.data(), buf.size()),
              SyscallSucceedsWithValue(buf.size()));

  // Shrink then regrow the file. This should clear the second half of the file.
  EXPECT_THAT(ftruncate(test_file_fd_.get(), 5), SyscallSucceeds());
  EXPECT_THAT(ftruncate(test_file_fd_.get(), 10), SyscallSucceeds());

  EXPECT_THAT(lseek(test_file_fd_.get(), 0, SEEK_SET), SyscallSucceeds());

  std::vector<char> buf2(10);
  EXPECT_THAT(ReadFd(test_file_fd_.get(), buf2.data(), buf2.size()),
              SyscallSucceedsWithValue(buf2.size()));

  std::vector<char> expect = {'a',  'a',  'a',  'a',  'a',
                              '\0', '\0', '\0', '\0', '\0'};
  EXPECT_EQ(expect, buf2);
}

TEST(TruncateTest, TruncateDir) {
  auto temp_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(truncate(temp_dir.path().c_str(), 0),
              SyscallFailsWithErrno(EISDIR));
}

TEST(TruncateTest, FtruncateDir) {
  auto temp_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(temp_dir.path(), O_DIRECTORY | O_RDONLY));
  EXPECT_THAT(ftruncate(fd.get(), 0), SyscallFailsWithErrno(EINVAL));
}

TEST(TruncateTest, TruncateNonWriteable) {
  // Make sure we don't have CAP_DAC_OVERRIDE, since that allows the user to
  // always override write permissions.
  AutoCapability cap(CAP_DAC_OVERRIDE, false);
  auto temp_file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      GetAbsoluteTestTmpdir(), absl::string_view(), 0555 /* mode */));
  const char* path = temp_file.path().c_str();
  EXPECT_THAT(truncate(path, 0), SyscallFailsWithErrno(EACCES));

  // We shouldn't be able to get around the lack of the cap by gaining it in a
  // new userns.
  EXPECT_THAT(InForkedProcess([&] {
                TEST_CHECK_SUCCESS(syscall(SYS_unshare, CLONE_NEWUSER));
                TEST_CHECK_ERRNO(syscall(SYS_truncate, path, 0), EACCES);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(TruncateTest, FtruncateNonWriteable) {
  auto temp_file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      GetAbsoluteTestTmpdir(), absl::string_view(), 0555 /* mode */));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(temp_file.path(), O_RDONLY));
  EXPECT_THAT(ftruncate(fd.get(), 0), SyscallFailsWithErrno(EINVAL));
}

TEST(TruncateTest, FtruncateWithOpath) {
  auto temp_file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      GetAbsoluteTestTmpdir(), absl::string_view(), 0555 /* mode */));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(temp_file.path(), O_PATH));
  EXPECT_THAT(ftruncate(fd.get(), 0), SyscallFailsWithErrno(EBADF));
}

// ftruncate(2) should succeed as long as the file descriptor is writeable,
// regardless of whether the file permissions allow writing.
TEST(TruncateTest, FtruncateWithoutWritePermission) {
  // Drop capabilities that allow us to override file permissions.
  AutoCapability cap(CAP_DAC_OVERRIDE, false);

  // The only time we can open a file with flags forbidden by its permissions
  // is when we are creating the file. We cannot re-open with the same flags,
  // so we cannot restore an fd obtained from such an operation.
  const DisableSave ds;
  auto path = NewTempAbsPath();
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(path, O_RDWR | O_CREAT, 0444));

  // In goferfs, ftruncate may be converted to a remote truncate operation that
  // unavoidably requires write permission.
  SKIP_IF(IsRunningOnGvisor() && !ASSERT_NO_ERRNO_AND_VALUE(IsTmpfs(path)));
  ASSERT_THAT(ftruncate(fd.get(), 100), SyscallSucceeds());
}

TEST(TruncateTest, TruncateNonExist) {
  EXPECT_THAT(truncate("/foo/bar", 0), SyscallFailsWithErrno(ENOENT));
}

TEST(TruncateTest, FtruncateVirtualTmp) {
  auto temp_file = NewTempAbsPathInDir("/dev/shm");
  const DisableSave ds;  // Incompatible permissions.
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(temp_file, O_RDWR | O_CREAT | O_EXCL, 0));
  EXPECT_THAT(ftruncate(fd.get(), 100), SyscallSucceeds());
}

// truncate(2) checks the file type (EISDIR, EINVAL), then write permission on
// the file (EACCES), and only then RLIMIT_FSIZE (SIGXFSZ and EFBIG).
TEST(TruncateTest, ChecksBeforeFileSizeLimit) {
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(dir.path(), "contents", 0444));
  const auto rest = [&] {
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
    TEST_PCHECK(signal(SIGXFSZ, SIG_DFL) != SIG_ERR);
    struct rlimit rl = {100, 100};
    TEST_CHECK_SUCCESS(setrlimit(RLIMIT_FSIZE, &rl));
    TEST_CHECK_ERRNO(truncate(dir.path().c_str(), 200), EISDIR);
    TEST_CHECK_ERRNO(truncate(file.path().c_str(), 200), EACCES);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// On a read-only mount, truncate(2) fails with EROFS after the file type
// checks (EISDIR, EINVAL) and before RLIMIT_FSIZE.
TEST(TruncateTest, ReadOnlyMount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const DisableSave ds;
  for (bool on_tmpfs : {false, true}) {
    SCOPED_TRACE(on_tmpfs ? "OnTmpfs" : "OnTestTmpdir");
    const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string file = JoinPath(dir.path(), "f");
    const std::string subdir = JoinPath(dir.path(), "d");
    const std::string fifo = JoinPath(dir.path(), "fifo");
    const auto rest = [&] {
      TEST_CHECK_SUCCESS(unshare(CLONE_NEWNS));
      TEST_CHECK_SUCCESS(mount("", "/", "", MS_REC | MS_PRIVATE, nullptr));
      if (on_tmpfs) {
        TEST_CHECK_SUCCESS(
            mount("tmpfs", dir.path().c_str(), "tmpfs", 0, nullptr));
      }
      const int fd = open(file.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      TEST_PCHECK(fd >= 0);
      TEST_PCHECK(write(fd, "contents", 8) == 8);
      TEST_CHECK_SUCCESS(close(fd));
      TEST_CHECK_SUCCESS(mkdir(subdir.c_str(), 0755));
      TEST_CHECK_SUCCESS(mkfifo(fifo.c_str(), 0644));
      TEST_CHECK_SUCCESS(mount(dir.path().c_str(), dir.path().c_str(), nullptr,
                               MS_BIND, nullptr));
      TEST_CHECK_SUCCESS(mount(nullptr, dir.path().c_str(), nullptr,
                               MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr));
      TEST_CHECK_ERRNO(truncate(file.c_str(), 0), EROFS);
      TEST_CHECK_ERRNO(truncate(subdir.c_str(), 0), EISDIR);
      TEST_CHECK_ERRNO(truncate(fifo.c_str(), 0), EINVAL);
      TEST_PCHECK(signal(SIGXFSZ, SIG_DFL) != SIG_ERR);
      struct rlimit rl = {100, 100};
      TEST_CHECK_SUCCESS(setrlimit(RLIMIT_FSIZE, &rl));
      TEST_CHECK_ERRNO(truncate(file.c_str(), 200), EROFS);
    };
    EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
  }
}

// On a read-only mount, truncate(2) of a file that the caller may not write
// fails with EACCES. Linux 6.8 fails with EROFS instead.
TEST(TruncateTest, ReadOnlyMountAfterWritePermission) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const DisableSave ds;
  const bool gvisor = IsRunningOnGvisor();
  for (bool on_tmpfs : {false, true}) {
    SCOPED_TRACE(on_tmpfs ? "OnTmpfs" : "OnTestTmpdir");
    const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string file = JoinPath(dir.path(), "f");
    const auto rest = [&] {
      TEST_CHECK_SUCCESS(unshare(CLONE_NEWNS));
      TEST_CHECK_SUCCESS(mount("", "/", "", MS_REC | MS_PRIVATE, nullptr));
      if (on_tmpfs) {
        TEST_CHECK_SUCCESS(
            mount("tmpfs", dir.path().c_str(), "tmpfs", 0, nullptr));
      }
      const int fd = open(file.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0444);
      TEST_PCHECK(fd >= 0);
      TEST_CHECK_SUCCESS(close(fd));
      TEST_CHECK_SUCCESS(mount(dir.path().c_str(), dir.path().c_str(), nullptr,
                               MS_BIND, nullptr));
      TEST_CHECK_SUCCESS(mount(nullptr, dir.path().c_str(), nullptr,
                               MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr));
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
      TEST_PCHECK(truncate(file.c_str(), 0) == -1);
      TEST_PCHECK_MSG(errno == EACCES || (!gvisor && errno == EROFS),
                      "truncate expected EACCES");
    };
    EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
  }
}

// An eventfd is not a regular file, so truncate(2) through /proc/self/fd
// fails with EINVAL.
TEST(TruncateTest, EventfdThroughProcSelfFd) {
  const int efd = eventfd(0, EFD_CLOEXEC);
  ASSERT_THAT(efd, SyscallSucceeds());
  const FileDescriptor efd_closer(efd);
  const std::string path = absl::StrCat("/proc/self/fd/", efd);
  EXPECT_THAT(truncate(path.c_str(), 0), SyscallFailsWithErrno(EINVAL));
}

// truncate(2) of a procfs file that the caller may not write fails with
// EACCES.
TEST(TruncateTest, ProcfsFileWithoutWritePermission) {
  const char* const path = "/proc/self/status";
  struct stat st;
  ASSERT_THAT(stat(path, &st), SyscallSucceeds());
  ASSERT_EQ(st.st_mode & 0222, 0);
  const auto rest = [&] {
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
    TEST_CHECK_ERRNO(truncate(path, 0), EACCES);
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// NOTE: There are additional truncate(2)/ftruncate(2) tests in mknod.cc
// which are there to avoid running the tests on a number of different
// filesystems which may not support mknod.

}  // namespace

}  // namespace testing
}  // namespace gvisor
