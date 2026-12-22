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
#include <linux/limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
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
#include "test/util/thread_util.h"

using ::testing::AnyOf;
using ::testing::Eq;

namespace gvisor {
namespace testing {

namespace {

TEST(RenameTest, RootToAnything) {
  ASSERT_THAT(rename("/", "/bin"), SyscallFailsWithErrno(EBUSY));
}

TEST(RenameTest, AnythingToRoot) {
  ASSERT_THAT(rename("/bin", "/"), SyscallFailsWithErrno(EBUSY));
}

TEST(RenameTest, SourceIsAncestorOfTarget) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto subdir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir.path()));
  ASSERT_THAT(rename(dir.path().c_str(), subdir.path().c_str()),
              SyscallFailsWithErrno(EINVAL));

  // Try an even deeper directory.
  auto deep_subdir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(subdir.path()));
  ASSERT_THAT(rename(dir.path().c_str(), deep_subdir.path().c_str()),
              SyscallFailsWithErrno(EINVAL));
}

TEST(RenameTest, TargetIsAncestorOfSource) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto subdir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir.path()));
  ASSERT_THAT(rename(subdir.path().c_str(), dir.path().c_str()),
              SyscallFailsWithErrno(ENOTEMPTY));

  // Try an even deeper directory.
  auto deep_subdir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(subdir.path()));
  ASSERT_THAT(rename(deep_subdir.path().c_str(), dir.path().c_str()),
              SyscallFailsWithErrno(ENOTEMPTY));
}

TEST(RenameTest, FileToSelf) {
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  EXPECT_THAT(rename(f.path().c_str(), f.path().c_str()), SyscallSucceeds());
}

TEST(RenameTest, DirectoryToSelf) {
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(rename(f.path().c_str(), f.path().c_str()), SyscallSucceeds());
}

TEST(RenameTest, FileToSameDirectory) {
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  std::string const newpath = NewTempAbsPath();
  ASSERT_THAT(rename(f.path().c_str(), newpath.c_str()), SyscallSucceeds());
  std::string const oldpath = f.release();
  f.reset(newpath);
  EXPECT_THAT(Exists(oldpath), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(Exists(newpath), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, FileNameTooLong) {
  auto old_file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  auto new_base = NextTempBasename();
  int padding = (NAME_MAX + 1) - new_base.size();
  new_base.append(padding, 'x');
  auto new_path = JoinPath(Dirname(old_file.path()), new_base);
  ASSERT_THAT(rename(old_file.path().c_str(), new_path.c_str()),
              SyscallFailsWithErrno(ENAMETOOLONG));
}

TEST(RenameTest, RenameAfterWritableFDAndChmod) {
  // Restore will require re-opening the writable FD which will fail.
  const DisableSave ds;
  const std::string data = "hello world\n";
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  auto wfd = ASSERT_NO_ERRNO_AND_VALUE(Open(f.path(), O_WRONLY));
  ASSERT_THAT(chmod(f.path().c_str(), 0444), SyscallSucceeds());
  std::string const newpath = NewTempAbsPath();
  ASSERT_THAT(rename(f.path().c_str(), newpath.c_str()), SyscallSucceeds());
  EXPECT_THAT(WriteFd(wfd.get(), data.c_str(), data.size()),
              SyscallSucceedsWithValue(data.size()));
}

TEST(RenameTest, DirectoryToSameDirectory) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  std::string const newpath = NewTempAbsPath();
  ASSERT_THAT(rename(dir.path().c_str(), newpath.c_str()), SyscallSucceeds());
  std::string const oldpath = dir.release();
  dir.reset(newpath);
  EXPECT_THAT(Exists(oldpath), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(Exists(newpath), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, FileToParentDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir1.path()));
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir2.path()));
  std::string const newpath = NewTempAbsPathInDir(dir1.path());
  ASSERT_THAT(rename(f.path().c_str(), newpath.c_str()), SyscallSucceeds());
  std::string const oldpath = f.release();
  f.reset(newpath);
  EXPECT_THAT(Exists(oldpath), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(Exists(newpath), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, DirectoryToParentDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir1.path()));
  auto dir3 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir2.path()));
  EXPECT_THAT(IsDirectory(dir3.path()), IsPosixErrorOkAndHolds(true));
  std::string const newpath = NewTempAbsPathInDir(dir1.path());
  ASSERT_THAT(rename(dir3.path().c_str(), newpath.c_str()), SyscallSucceeds());
  std::string const oldpath = dir3.release();
  dir3.reset(newpath);
  EXPECT_THAT(Exists(oldpath), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(Exists(newpath), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(IsDirectory(newpath), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, FileToChildDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir1.path()));
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir1.path()));
  std::string const newpath = NewTempAbsPathInDir(dir2.path());
  ASSERT_THAT(rename(f.path().c_str(), newpath.c_str()), SyscallSucceeds());
  std::string const oldpath = f.release();
  f.reset(newpath);
  EXPECT_THAT(Exists(oldpath), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(Exists(newpath), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, DirectoryToChildDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir1.path()));
  auto dir3 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir1.path()));
  std::string const newpath = NewTempAbsPathInDir(dir2.path());
  ASSERT_THAT(rename(dir3.path().c_str(), newpath.c_str()), SyscallSucceeds());
  std::string const oldpath = dir3.release();
  dir3.reset(newpath);
  EXPECT_THAT(Exists(oldpath), IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(Exists(newpath), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(IsDirectory(newpath), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, DirectoryToOwnChildDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir1.path()));
  std::string const newpath = NewTempAbsPathInDir(dir2.path());
  ASSERT_THAT(rename(dir1.path().c_str(), newpath.c_str()),
              SyscallFailsWithErrno(EINVAL));
}

TEST(RenameTest, FileOverwritesFile) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      dir.path(), "first", TempPath::kDefaultFileMode));
  auto f2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      dir.path(), "second", TempPath::kDefaultFileMode));
  ASSERT_THAT(rename(f1.path().c_str(), f2.path().c_str()), SyscallSucceeds());
  EXPECT_THAT(Exists(f1.path()), IsPosixErrorOkAndHolds(false));

  f1.release();
  std::string f2_contents;
  ASSERT_NO_ERRNO(GetContents(f2.path(), &f2_contents));
  EXPECT_EQ("first", f2_contents);
}

TEST(RenameTest, DirectoryOverwritesDirectoryLinkCount) {
  // Directory link counts are synthetic on overlay filesystems.
  SKIP_IF(ASSERT_NO_ERRNO_AND_VALUE(IsOverlayfs(GetAbsoluteTestTmpdir())));

  auto parent1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(Links(parent1.path()), IsPosixErrorOkAndHolds(2));

  auto parent2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(Links(parent2.path()), IsPosixErrorOkAndHolds(2));

  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent1.path()));
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent2.path()));

  EXPECT_THAT(Links(parent1.path()), IsPosixErrorOkAndHolds(3));
  EXPECT_THAT(Links(parent2.path()), IsPosixErrorOkAndHolds(3));

  ASSERT_THAT(rename(dir1.path().c_str(), dir2.path().c_str()),
              SyscallSucceeds());

  EXPECT_THAT(Links(parent1.path()), IsPosixErrorOkAndHolds(2));
  EXPECT_THAT(Links(parent2.path()), IsPosixErrorOkAndHolds(3));
}

TEST(RenameTest, FileDoesNotExist) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string source = JoinPath(dir.path(), "source");
  const std::string dest = JoinPath(dir.path(), "dest");
  ASSERT_THAT(rename(source.c_str(), dest.c_str()),
              SyscallFailsWithErrno(ENOENT));
}

TEST(RenameTest, FileDoesNotOverwriteDirectory) {
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(rename(f.path().c_str(), dir.path().c_str()),
              SyscallFailsWithErrno(EISDIR));
}

TEST(RenameTest, DirectoryDoesNotOverwriteFile) {
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(rename(dir.path().c_str(), f.path().c_str()),
              SyscallFailsWithErrno(ENOTDIR));
}

TEST(RenameTest, DirectoryOverwritesEmptyDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir1.path()));
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  EXPECT_THAT(rename(dir1.path().c_str(), dir2.path().c_str()),
              SyscallSucceeds());
  EXPECT_THAT(Exists(dir1.path()), IsPosixErrorOkAndHolds(false));
  dir1.release();
  EXPECT_THAT(Exists(JoinPath(dir2.path(), Basename(f.path()))),
              IsPosixErrorOkAndHolds(true));
  f.release();
}

TEST(RenameTest, FailsWithDots) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto dir1_dot = absl::StrCat(dir1.path(), "/.");
  auto dir2_dot = absl::StrCat(dir2.path(), "/.");
  auto dir1_dot_dot = absl::StrCat(dir1.path(), "/..");
  auto dir2_dot_dot = absl::StrCat(dir2.path(), "/..");

  // Try with dot paths in the first argument
  EXPECT_THAT(rename(dir1_dot.c_str(), dir2.path().c_str()),
              SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(rename(dir1_dot_dot.c_str(), dir2.path().c_str()),
              SyscallFailsWithErrno(EBUSY));

  // Try with dot paths in the second argument
  EXPECT_THAT(rename(dir1.path().c_str(), dir2_dot.c_str()),
              SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(rename(dir1.path().c_str(), dir2_dot_dot.c_str()),
              SyscallFailsWithErrno(EBUSY));
}

TEST(RenameTest, DirectoryDoesNotOverwriteNonemptyDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir1.path()));
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir2.path()));
  ASSERT_THAT(rename(dir1.path().c_str(), dir2.path().c_str()),
              SyscallFailsWithErrno(ENOTEMPTY));
}

// Renaming a directory over a directory that holds only a named pipe fails
// with ENOTEMPTY or EEXIST, and the pipe is kept.
TEST(RenameTest, DirectoryDoesNotOverwriteDirectoryWithFifo) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string src = JoinPath(dir.path(), "src");
  const std::string dst = JoinPath(dir.path(), "dst");
  const std::string fifo = JoinPath(dst, "fifo");
  ASSERT_THAT(mkdir(src.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(dst.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkfifo(fifo.c_str(), 0644), SyscallSucceeds());

  EXPECT_THAT(rename(src.c_str(), dst.c_str()),
              SyscallFailsWithErrno(AnyOf(Eq(ENOTEMPTY), Eq(EEXIST))));
  EXPECT_THAT(Exists(src), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(Exists(fifo), IsPosixErrorOkAndHolds(true));
}

// A directory that held named pipes can be replaced once they are gone.
TEST(RenameTest, DirectoryOverwritesDirectoryEmptiedOfFifos) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string src = JoinPath(dir.path(), "src");
  const std::string dst = JoinPath(dir.path(), "dst");
  const std::string outside = JoinPath(dir.path(), "fifo");
  const std::string fifo1 = JoinPath(dst, "fifo1");
  const std::string fifo2 = JoinPath(dst, "fifo2");
  ASSERT_THAT(mkdir(src.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(dst.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkfifo(fifo1.c_str(), 0644), SyscallSucceeds());
  ASSERT_THAT(mkfifo(outside.c_str(), 0644), SyscallSucceeds());
  ASSERT_THAT(rename(outside.c_str(), fifo2.c_str()), SyscallSucceeds());

  ASSERT_THAT(unlink(fifo1.c_str()), SyscallSucceeds());
  EXPECT_THAT(rename(src.c_str(), dst.c_str()),
              SyscallFailsWithErrno(AnyOf(Eq(ENOTEMPTY), Eq(EEXIST))));
  ASSERT_THAT(rename(fifo2.c_str(), outside.c_str()), SyscallSucceeds());
  EXPECT_THAT(rename(src.c_str(), dst.c_str()), SyscallSucceeds());
  EXPECT_THAT(Exists(src), IsPosixErrorOkAndHolds(false));
}

// Renaming a directory over a directory that holds only a bound Unix socket
// fails with ENOTEMPTY or EEXIST, and the socket file is kept.
TEST(RenameTest, DirectoryDoesNotOverwriteDirectoryWithSocket) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string src = JoinPath(dir.path(), "src");
  const std::string dst = JoinPath(dir.path(), "dst");
  ASSERT_THAT(mkdir(src.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(dst.c_str(), 0755), SyscallSucceeds());

  // Bind with a relative name, because the absolute path can be longer than
  // sun_path.
  const std::string cwd = ASSERT_NO_ERRNO_AND_VALUE(GetCWD());
  ASSERT_THAT(chdir(dst.c_str()), SyscallSucceeds());
  auto restore_cwd =
      Cleanup([&] { EXPECT_THAT(chdir(cwd.c_str()), SyscallSucceeds()); });
  int sock_fd;
  ASSERT_THAT(sock_fd = socket(AF_UNIX, SOCK_STREAM, 0), SyscallSucceeds());
  const FileDescriptor sock(sock_fd);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  strcpy(addr.sun_path, "sock");
  ASSERT_THAT(
      bind(sock.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)),
      SyscallSucceeds());
  restore_cwd.Release()();

  EXPECT_THAT(rename(src.c_str(), dst.c_str()),
              SyscallFailsWithErrno(AnyOf(Eq(ENOTEMPTY), Eq(EEXIST))));
  EXPECT_THAT(Exists(src), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(Exists(JoinPath(dst, "sock")), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, FailsWhenOldParentNotWritable) {
  // Drop capabilities that allow us to override file and directory permissions.
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir1.path()));
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  // dir1 is not writable.
  ASSERT_THAT(chmod(dir1.path().c_str(), 0555), SyscallSucceeds());

  std::string const newpath = NewTempAbsPathInDir(dir2.path());
  EXPECT_THAT(rename(f1.path().c_str(), newpath.c_str()),
              SyscallFailsWithErrno(EACCES));
}

TEST(RenameTest, FailsWhenNewParentNotWritable) {
  // Drop capabilities that allow us to override file and directory permissions.
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir1.path()));
  // dir2 is not writable.
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateDirWith(GetAbsoluteTestTmpdir(), 0555));

  std::string const newpath = NewTempAbsPathInDir(dir2.path());
  EXPECT_THAT(rename(f1.path().c_str(), newpath.c_str()),
              SyscallFailsWithErrno(EACCES));
}

// Equivalent to FailsWhenNewParentNotWritable, but with a destination file
// to overwrite.
TEST(RenameTest, OverwriteFailsWhenNewParentNotWritable) {
  // Drop capabilities that allow us to override file and directory permissions.
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir1.path()));

  // dir2 is not writable.
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir2.path()));
  ASSERT_THAT(chmod(dir2.path().c_str(), 0555), SyscallSucceeds());

  EXPECT_THAT(rename(f1.path().c_str(), f2.path().c_str()),
              SyscallFailsWithErrno(EACCES));
}

// If the parent directory of source is not accessible, rename returns EACCES
// because the user cannot determine if source exists.
TEST(RenameTest, FileDoesNotExistWhenNewParentNotExecutable) {
  // Drop capabilities that allow us to override file and directory permissions.
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  // No execute permission.
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateDirWith(GetAbsoluteTestTmpdir(), 0400));

  const std::string source = JoinPath(dir.path(), "source");
  const std::string dest = JoinPath(dir.path(), "dest");
  ASSERT_THAT(rename(source.c_str(), dest.c_str()),
              SyscallFailsWithErrno(EACCES));
}

TEST(RenameTest, DirectoryWithOpenFdOverwritesEmptyDirectory) {
  auto dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir1.path()));
  auto dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());

  // Get an fd on dir1
  int fd;
  ASSERT_THAT(fd = open(dir1.path().c_str(), O_DIRECTORY), SyscallSucceeds());
  auto close_f = Cleanup([fd] {
    // Close the fd on f.
    EXPECT_THAT(close(fd), SyscallSucceeds());
  });

  EXPECT_THAT(rename(dir1.path().c_str(), dir2.path().c_str()),
              SyscallSucceeds());

  const std::string new_f_path = JoinPath(dir2.path(), Basename(f.path()));

  auto remove_f = Cleanup([&] {
    // Delete f in its new location.
    ASSERT_NO_ERRNO(Delete(new_f_path));
    f.release();
  });

  EXPECT_THAT(Exists(dir1.path()), IsPosixErrorOkAndHolds(false));
  dir1.release();
  EXPECT_THAT(Exists(new_f_path), IsPosixErrorOkAndHolds(true));
}

TEST(RenameTest, FileWithOpenFd) {
  TempPath root_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  TempPath dir1 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(root_dir.path()));
  TempPath dir2 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(root_dir.path()));
  TempPath dir3 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(root_dir.path()));

  // Create file in dir1.
  constexpr char kContents[] = "foo";
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      dir1.path(), kContents, TempPath::kDefaultFileMode));

  // Get fd on file.
  const FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(f.path(), O_RDWR));

  // Move f to dir2.
  const std::string path2 = NewTempAbsPathInDir(dir2.path());
  ASSERT_THAT(rename(f.path().c_str(), path2.c_str()), SyscallSucceeds());

  // Read f's kContents.
  char buf[sizeof(kContents)];
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(kContents), 0),
              SyscallSucceedsWithValue(sizeof(kContents) - 1));
  EXPECT_EQ(absl::string_view(buf, sizeof(buf) - 1), kContents);

  // Move f to dir3.
  const std::string path3 = NewTempAbsPathInDir(dir3.path());
  ASSERT_THAT(rename(path2.c_str(), path3.c_str()), SyscallSucceeds());

  // Read f's kContents.
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(kContents), 0),
              SyscallSucceedsWithValue(sizeof(kContents) - 1));
  EXPECT_EQ(absl::string_view(buf, sizeof(buf) - 1), kContents);
}

// Tests that calling rename with file path ending with . or .. causes EBUSY.
TEST(RenameTest, PathEndingWithDots) {
  TempPath root_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  TempPath dir1 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(root_dir.path()));
  TempPath dir2 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(root_dir.path()));

  // Try to move dir1 into dir2 but mess up the paths.
  auto dir1Dot = JoinPath(dir1.path(), ".");
  auto dir2Dot = JoinPath(dir2.path(), ".");
  auto dir1DotDot = JoinPath(dir1.path(), "..");
  auto dir2DotDot = JoinPath(dir2.path(), "..");
  ASSERT_THAT(rename(dir1.path().c_str(), dir2Dot.c_str()),
              SyscallFailsWithErrno(EBUSY));
  ASSERT_THAT(rename(dir1.path().c_str(), dir2DotDot.c_str()),
              SyscallFailsWithErrno(EBUSY));
  ASSERT_THAT(rename(dir1Dot.c_str(), dir2.path().c_str()),
              SyscallFailsWithErrno(EBUSY));
  ASSERT_THAT(rename(dir1DotDot.c_str(), dir2.path().c_str()),
              SyscallFailsWithErrno(EBUSY));
}

// Calling rename with file path ending with . or .. causes EBUSY in sysfs.
TEST(RenameTest, SysfsPathEndingWithDots) {
  // If a non-root user tries to rename inside /sys then we get EPERM.
  SKIP_IF(geteuid() != 0);
  ASSERT_THAT(rename("/sys/devices/system/cpu/online", "/sys/."),
              SyscallFailsWithErrno(EBUSY));
  ASSERT_THAT(rename("/sys/devices/system/cpu/online", "/sys/.."),
              SyscallFailsWithErrno(EBUSY));
}

TEST(RenameTest, SysfsFileToSelf) {
  // If a non-root user tries to rename inside /sys then we get EPERM.
  SKIP_IF(geteuid() != 0);
  std::string const path = "/sys/devices/system/cpu/online";
  EXPECT_THAT(rename(path.c_str(), path.c_str()), SyscallSucceeds());
}

TEST(RenameTest, SysfsDirectoryToSelf) {
  // If a non-root user tries to rename inside /sys then we get EPERM.
  SKIP_IF(geteuid() != 0);
  std::string const path = "/sys/devices";
  EXPECT_THAT(rename(path.c_str(), path.c_str()), SyscallSucceeds());
}

TEST(Renameat2Test, NoReplaceSuccess) {
  auto f = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  std::string const newpath = NewTempAbsPath();
  // renameat2 may fail with ENOSYS (if the syscall is unsupported) or EINVAL
  // (if flags are unsupported), or succeed (if RENAME_NOREPLACE is operating
  // correctly).
  EXPECT_THAT(
      renameat2(AT_FDCWD, f.path().c_str(), AT_FDCWD, newpath.c_str(),
                RENAME_NOREPLACE),
      AnyOf(SyscallFailsWithErrno(AnyOf(ENOSYS, EINVAL)), SyscallSucceeds()));
}

TEST(Renameat2Test, NoReplaceExisting) {
  auto f1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  auto f2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  // renameat2 may fail with ENOSYS (if the syscall is unsupported), EINVAL (if
  // flags are unsupported), or EEXIST (if RENAME_NOREPLACE is operating
  // correctly).
  EXPECT_THAT(renameat2(AT_FDCWD, f1.path().c_str(), AT_FDCWD,
                        f2.path().c_str(), RENAME_NOREPLACE),
              SyscallFailsWithErrno(AnyOf(ENOSYS, EINVAL, EEXIST)));
}

TEST(Renameat2Test, NoReplaceDot) {
  auto d1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto d2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  // renameat2 may fail with ENOSYS (if the syscall is unsupported), EINVAL (if
  // flags are unsupported), or EEXIST (if RENAME_NOREPLACE is operating
  // correctly).
  EXPECT_THAT(
      renameat2(AT_FDCWD, d1.path().c_str(), AT_FDCWD,
                absl::StrCat(d2.path(), "/.").c_str(), RENAME_NOREPLACE),
      SyscallFailsWithErrno(AnyOf(ENOSYS, EINVAL, EEXIST)));
}

// gVisor only supports RENAME_EXCHANGE when running under runsc, and its FUSE
// implementation does not support it at all.
bool RenameExchangeSupported() {
  if (IsRunningOnGvisor() && !IsRunningOnRunsc()) {
    return false;
  }
  return absl::NullSafeStringView(getenv("GVISOR_FUSE_TEST")) != "TRUE";
}

TEST(Renameat2Test, ExchangeDirectories) {
  SKIP_IF(!RenameExchangeSupported());
  absl::string_view c1 = "xyz";
  absl::string_view c2 = "abc";
  const auto d1 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto d2 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  auto f1 = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(d1.path(), c1, TempPath::kDefaultFileMode));
  auto f2 = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(d2.path(), c2, TempPath::kDefaultFileMode));
  ASSERT_THAT(renameat2(AT_FDCWD, d1.path().c_str(), AT_FDCWD,
                        d2.path().c_str(), RENAME_EXCHANGE),
              SyscallSucceeds());

  EXPECT_THAT(Exists(JoinPath(d1.path(), Basename(f2.path()))),
              IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(Exists(JoinPath(d1.path(), Basename(f1.path()))),
              IsPosixErrorOkAndHolds(false));
  EXPECT_THAT(Exists(JoinPath(d2.path(), Basename(f1.path()))),
              IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(Exists(JoinPath(d2.path(), Basename(f2.path()))),
              IsPosixErrorOkAndHolds(false));
}

// Exchanging two directories does not require either to be empty, even when
// one holds only a named pipe. The pipe moves with its directory.
TEST(Renameat2Test, ExchangeDirectoryWithFifo) {
  SKIP_IF(!RenameExchangeSupported());
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string d1 = JoinPath(dir.path(), "d1");
  const std::string d2 = JoinPath(dir.path(), "d2");
  ASSERT_THAT(mkdir(d1.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(d2.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkfifo(JoinPath(d2, "fifo").c_str(), 0644), SyscallSucceeds());

  ASSERT_THAT(
      renameat2(AT_FDCWD, d1.c_str(), AT_FDCWD, d2.c_str(), RENAME_EXCHANGE),
      SyscallSucceeds());
  EXPECT_THAT(Exists(JoinPath(d1, "fifo")), IsPosixErrorOkAndHolds(true));
  EXPECT_THAT(Exists(JoinPath(d2, "fifo")), IsPosixErrorOkAndHolds(false));

  const std::string d3 = JoinPath(dir.path(), "d3");
  ASSERT_THAT(mkdir(d3.c_str(), 0755), SyscallSucceeds());
  EXPECT_THAT(rename(d3.c_str(), d1.c_str()),
              SyscallFailsWithErrno(AnyOf(Eq(ENOTEMPTY), Eq(EEXIST))));
  EXPECT_THAT(rename(d3.c_str(), d2.c_str()), SyscallSucceeds());
}

TEST(Renameat2Test, PathDoesNotExist) {
  SKIP_IF(!RenameExchangeSupported());
  const auto d1 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  // d2 doesn't exist.
  const auto d2 = NewTempAbsPathInDir(GetAbsoluteTestTmpdir());
  EXPECT_THAT(renameat2(AT_FDCWD, d1.path().c_str(), AT_FDCWD, d2.c_str(),
                        RENAME_EXCHANGE),
              SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(renameat2(AT_FDCWD, d2.c_str(), AT_FDCWD, d1.path().c_str(),
                        RENAME_EXCHANGE),
              SyscallFailsWithErrno(ENOENT));
}

TEST(Renameat2Test, InvalidFlags) {
  const auto d1 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto d2 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  // RENAME_NOREPLACE can't be used with RENAME_EXCHANGE.
  EXPECT_THAT(renameat2(AT_FDCWD, d1.path().c_str(), AT_FDCWD,
                        d2.path().c_str(), RENAME_EXCHANGE | RENAME_NOREPLACE),
              SyscallFailsWithErrno(EINVAL));
}

TEST(Renameat2Test, ExchangeFiles) {
  SKIP_IF(!RenameExchangeSupported());
  absl::string_view c1 = "xyz";
  absl::string_view c2 = "abc";
  const auto p1 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto p2 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto f1 = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(p1.path(), c1, TempPath::kDefaultFileMode));
  const auto f2 = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(p2.path(), c2, TempPath::kDefaultFileMode));
  ASSERT_THAT(renameat2(AT_FDCWD, f1.path().c_str(), AT_FDCWD,
                        f2.path().c_str(), RENAME_EXCHANGE),
              SyscallSucceeds());

  EXPECT_THAT(GetContents(f2.path()), IsPosixErrorOkAndHolds(c1));
  EXPECT_THAT(GetContents(f1.path()), IsPosixErrorOkAndHolds(c2));
}

TEST(Renameat2Test, ExchangeFilesSameParent) {
  SKIP_IF(!RenameExchangeSupported());
  absl::string_view c1 = "xyz";
  absl::string_view c2 = "abc";
  const auto parent =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto f1 = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(parent.path(), c1, TempPath::kDefaultFileMode));
  const auto f2 = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(parent.path(), c2, TempPath::kDefaultFileMode));
  ASSERT_THAT(renameat2(AT_FDCWD, f1.path().c_str(), AT_FDCWD,
                        f2.path().c_str(), RENAME_EXCHANGE),
              SyscallSucceeds());

  EXPECT_THAT(GetContents(f2.path()), IsPosixErrorOkAndHolds(c1));
  EXPECT_THAT(GetContents(f1.path()), IsPosixErrorOkAndHolds(c2));
}

TEST(Renameat2Test, ExchangeFileAndDirectory) {
  SKIP_IF(!RenameExchangeSupported());
  absl::string_view c = "xyz";
  const auto p1 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto p2 =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(p1.path()));
  // The exchanged directory need not be empty.
  const auto dir_child =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  const auto file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(p2.path(), c, TempPath::kDefaultFileMode));
  ASSERT_THAT(renameat2(AT_FDCWD, dir.path().c_str(), AT_FDCWD,
                        file.path().c_str(), RENAME_EXCHANGE),
              SyscallSucceeds());

  const struct stat dir_st = ASSERT_NO_ERRNO_AND_VALUE(Stat(dir.path()));
  EXPECT_TRUE(S_ISREG(dir_st.st_mode));
  const struct stat file_st = ASSERT_NO_ERRNO_AND_VALUE(Stat(file.path()));
  EXPECT_TRUE(S_ISDIR(file_st.st_mode));
  EXPECT_THAT(GetContents(dir.path()), IsPosixErrorOkAndHolds(c));
  EXPECT_THAT(Exists(JoinPath(file.path(), Basename(dir_child.path()))),
              IsPosixErrorOkAndHolds(true));
}

TEST(Renameat2Test, ExchangeWithAncestorDirectory) {
  SKIP_IF(!RenameExchangeSupported());
  const auto ancestor =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const auto descendant =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(ancestor.path()));
  const auto deep_descendant =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(descendant.path()));
  EXPECT_THAT(renameat2(AT_FDCWD, ancestor.path().c_str(), AT_FDCWD,
                        descendant.path().c_str(), RENAME_EXCHANGE),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(renameat2(AT_FDCWD, descendant.path().c_str(), AT_FDCWD,
                        ancestor.path().c_str(), RENAME_EXCHANGE),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(renameat2(AT_FDCWD, ancestor.path().c_str(), AT_FDCWD,
                        deep_descendant.path().c_str(), RENAME_EXCHANGE),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(renameat2(AT_FDCWD, deep_descendant.path().c_str(), AT_FDCWD,
                        ancestor.path().c_str(), RENAME_EXCHANGE),
              SyscallFailsWithErrno(EINVAL));
}

// getcwd() must return either the old or the new path of a working directory
// that is concurrently exchanged with another directory.
TEST(Renameat2Test, ExchangeConcurrentWithGetcwd) {
  SKIP_IF(!RenameExchangeSupported());
  const DisableSave ds;  // Too many syscalls.

  const auto parent =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  // The names have different lengths, so a getcwd() that observes an
  // inconsistent name also returns a path with an unexpected length.
  const std::string short_path = JoinPath(parent.path(), "a");
  const std::string long_path =
      JoinPath(parent.path(), std::string(NAME_MAX, 'b'));
  ASSERT_THAT(mkdir(short_path.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(long_path.c_str(), 0755), SyscallSucceeds());

  const std::string old_cwd = ASSERT_NO_ERRNO_AND_VALUE(GetCWD());
  ASSERT_THAT(chdir(short_path.c_str()), SyscallSucceeds());
  const auto restore_cwd =
      Cleanup([&] { EXPECT_THAT(chdir(old_cwd.c_str()), SyscallSucceeds()); });

  // getcwd() returns a canonical path, which can differ from short_path if the
  // test temporary directory path contains symbolic links.
  const std::string want_short = ASSERT_NO_ERRNO_AND_VALUE(GetCWD());
  const std::string want_long =
      JoinPath(Dirname(want_short), Basename(long_path));

  constexpr absl::Duration kRuntime = absl::Seconds(3);
  ScopedThread exchanger([&] {
    for (auto start = absl::Now(); absl::Now() - start < kRuntime;) {
      ASSERT_THAT(renameat2(AT_FDCWD, short_path.c_str(), AT_FDCWD,
                            long_path.c_str(), RENAME_EXCHANGE),
                  SyscallSucceeds());
    }
  });
  for (auto start = absl::Now(); absl::Now() - start < kRuntime;) {
    const std::string cwd = ASSERT_NO_ERRNO_AND_VALUE(GetCWD());
    ASSERT_THAT(cwd, AnyOf(Eq(want_short), Eq(want_long)));
  }
}

TEST(Renameat2Test, IntoUnsearchableDirectoryRevealsNoNames) {
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  const TempPath src = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileIn(GetAbsoluteTestTmpdir()));
  const TempPath dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const TempPath file =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  const TempPath subdir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir.path()));
  ASSERT_THAT(chmod(dir.path().c_str(), 0), SyscallSucceeds());
  auto restore = Cleanup(
      [&] { EXPECT_THAT(chmod(dir.path().c_str(), 0755), SyscallSucceeds()); });

  const std::string missing = JoinPath(dir.path(), "missing");
  for (const std::string& dst : {file.path(), subdir.path(), missing}) {
    EXPECT_THAT(renameat2(AT_FDCWD, src.path().c_str(), AT_FDCWD, dst.c_str(),
                          RENAME_NOREPLACE),
                SyscallFailsWithErrno(AnyOf(Eq(EACCES), Eq(EINVAL))))
        << dst;
  }
  SKIP_IF(!RenameExchangeSupported());
  for (const std::string& dst :
       {file.path(), subdir.path(), missing, file.path() + "/",
        subdir.path() + "/", missing + "/"}) {
    EXPECT_THAT(renameat2(AT_FDCWD, src.path().c_str(), AT_FDCWD, dst.c_str(),
                          RENAME_EXCHANGE),
                SyscallFailsWithErrno(EACCES))
        << dst;
  }
  for (const std::string& dst : {file.path(), subdir.path(), missing}) {
    EXPECT_THAT(rename(src.path().c_str(), dst.c_str()),
                SyscallFailsWithErrno(EACCES))
        << dst;
  }
}

#ifndef RENAME_WHITEOUT
#define RENAME_WHITEOUT (1 << 2)
#endif

TEST(Renameat2Test, MissingNameIntoUnsearchableDirectoryIsEacces) {
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  const TempPath dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  ASSERT_THAT(chmod(dir.path().c_str(), 0), SyscallSucceeds());
  auto restore = Cleanup(
      [&] { EXPECT_THAT(chmod(dir.path().c_str(), 0755), SyscallSucceeds()); });

  const std::string missing = JoinPath(GetAbsoluteTestTmpdir(), "missing");
  EXPECT_THAT(rename(missing.c_str(), JoinPath(dir.path(), "x").c_str()),
              SyscallFailsWithErrno(EACCES));
}

TEST(Renameat2Test, ExchangeWithWhiteoutIsEinvalBeforeLookups) {
  const TempPath src = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileIn(GetAbsoluteTestTmpdir()));
  const std::string missing = JoinPath(GetAbsoluteTestTmpdir(), "missing");
  EXPECT_THAT(renameat2(AT_FDCWD, src.path().c_str(), AT_FDCWD, missing.c_str(),
                        RENAME_EXCHANGE | RENAME_WHITEOUT),
              SyscallFailsWithErrno(EINVAL));
}

TEST(Renameat2Test, ExchangeWithOwnAncestorIsEinvalBeforePermissionChecks) {
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  const TempPath dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(GetAbsoluteTestTmpdir()));
  const TempPath sub =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(dir.path()));
  const TempPath file =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(sub.path()));
  SKIP_IF(!RenameExchangeSupported());
  ASSERT_THAT(chmod(dir.path().c_str(), 0555), SyscallSucceeds());
  auto restore = Cleanup(
      [&] { EXPECT_THAT(chmod(dir.path().c_str(), 0755), SyscallSucceeds()); });

  EXPECT_THAT(renameat2(AT_FDCWD, file.path().c_str(), AT_FDCWD,
                        sub.path().c_str(), RENAME_EXCHANGE),
              SyscallFailsWithErrno(EINVAL));
}

bool OnGvisorFuse() {
  return IsRunningOnGvisor() &&
         absl::NullSafeStringView(getenv("GVISOR_FUSE_TEST")) == "TRUE";
}

// Renaming a file over another hard link to the same file succeeds without
// doing anything, also with RENAME_EXCHANGE or RENAME_WHITEOUT, and also
// without write permission on either parent directory.
TEST(Renameat2Test, OverHardLinkToSameFile) {
  const bool gvisor_fuse = OnGvisorFuse();
  const std::pair<const char*, unsigned int> ops[] = {
      {"Rename", 0},
      {"Exchange", RENAME_EXCHANGE},
      {"Whiteout", RENAME_WHITEOUT}};
  for (const auto& op : ops) {
    // gVisor's FUSE implementation supports neither RENAME_EXCHANGE nor
    // RENAME_WHITEOUT.
    if (op.second != 0 && gvisor_fuse) {
      continue;
    }
    for (bool same_dir : {false, true}) {
      for (bool read_only_parents : {false, true}) {
        // gVisor's FUSE implementation does not find that two hard links are
        // the same file.
        if (read_only_parents && gvisor_fuse) {
          continue;
        }
        SCOPED_TRACE(absl::StrCat(op.first, same_dir ? "SameDir" : "",
                                  read_only_parents ? "ReadOnlyParents" : ""));
        const TempPath a = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
        const TempPath b = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
        const std::string from = JoinPath(a.path(), "f");
        const std::string to = JoinPath(same_dir ? a.path() : b.path(), "l");
        ASSERT_NO_ERRNO(CreateWithContents(from, "contents"));
        ASSERT_THAT(link(from.c_str(), to.c_str()), SyscallSucceeds());
        auto restore = Cleanup([&] {
          chmod(a.path().c_str(), 0755);
          chmod(b.path().c_str(), 0755);
        });
        if (read_only_parents) {
          ASSERT_THAT(chmod(a.path().c_str(), 0555), SyscallSucceeds());
          ASSERT_THAT(chmod(b.path().c_str(), 0555), SyscallSucceeds());
        }
        const auto rest = [&] {
          if (read_only_parents) {
            TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
            TEST_CHECK_NO_ERRNO(SetCapability(CAP_FOWNER, false));
          }
          TEST_CHECK_SUCCESS(renameat2(AT_FDCWD, from.c_str(), AT_FDCWD,
                                       to.c_str(), op.second));
          struct stat from_st, to_st;
          TEST_CHECK_SUCCESS(stat(from.c_str(), &from_st));
          TEST_CHECK_SUCCESS(stat(to.c_str(), &to_st));
          TEST_CHECK(from_st.st_ino == to_st.st_ino);
          TEST_CHECK(from_st.st_nlink == 2);
        };
        EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
      }
    }
  }
}

// Renaming a missing file out of a directory that the caller cannot write
// fails with ENOENT.
TEST(RenameTest, MissingFileOutOfNonWritableDirectory) {
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  const TempPath dir1 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath dir2 = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(chmod(dir1.path().c_str(), 0555), SyscallSucceeds());
  auto restore = Cleanup([&] { chmod(dir1.path().c_str(), 0755); });

  EXPECT_THAT(rename(JoinPath(dir1.path(), "missing").c_str(),
                     JoinPath(dir2.path(), "f").c_str()),
              SyscallFailsWithErrno(ENOENT));
}

// Moving a directory to another parent, also with RENAME_EXCHANGE, changes its
// ".." entry, so it needs write permission on the directory. Renaming it
// within its parent does not.
TEST(RenameTest, DirectoryToNewParentNeedsWritePermissionOnIt) {
  AutoCapability cap1(CAP_DAC_OVERRIDE, false);
  AutoCapability cap2(CAP_DAC_READ_SEARCH, false);

  const TempPath a = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath b = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string dir = JoinPath(a.path(), "d");
  const std::string other = JoinPath(b.path(), "e");
  ASSERT_THAT(mkdir(dir.c_str(), 0555), SyscallSucceeds());
  ASSERT_THAT(mkdir(other.c_str(), 0755), SyscallSucceeds());
  auto restore = Cleanup([&] { chmod(dir.c_str(), 0755); });

  EXPECT_THAT(rename(dir.c_str(), JoinPath(b.path(), "d").c_str()),
              SyscallFailsWithErrno(EACCES));
  EXPECT_THAT(renameat2(AT_FDCWD, dir.c_str(), AT_FDCWD, other.c_str(),
                        RENAME_EXCHANGE),
              SyscallFailsWithErrno(EACCES));
  const std::string renamed = JoinPath(a.path(), "d2");
  ASSERT_THAT(rename(dir.c_str(), renamed.c_str()), SyscallSucceeds());
  EXPECT_THAT(rename(renamed.c_str(), dir.c_str()), SyscallSucceeds());
}

// Where a filesystem does not support RENAME_WHITEOUT, the flag fails with
// EINVAL after the permission checks, the checks of the file types, and the
// same-file no-op, and before ENOTEMPTY.
TEST(Renameat2Test, WhiteoutChecksBeforeUnsupportedFlag) {
  const TempPath a = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath b = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string file = JoinPath(a.path(), "f");
  const std::string dir = JoinPath(a.path(), "d");
  const std::string other_file = JoinPath(b.path(), "g");
  const std::string other_dir = JoinPath(b.path(), "e");
  ASSERT_NO_ERRNO(CreateWithContents(file, ""));
  ASSERT_NO_ERRNO(CreateWithContents(other_file, ""));
  ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(other_dir.c_str(), 0755), SyscallSucceeds());
  ASSERT_NO_ERRNO(CreateWithContents(JoinPath(dir, "x"), ""));
  ASSERT_NO_ERRNO(CreateWithContents(JoinPath(other_dir, "y"), ""));

  EXPECT_THAT(renameat2(AT_FDCWD, file.c_str(), AT_FDCWD, other_dir.c_str(),
                        RENAME_WHITEOUT),
              SyscallFailsWithErrno(EISDIR));
  EXPECT_THAT(renameat2(AT_FDCWD, dir.c_str(), AT_FDCWD, other_file.c_str(),
                        RENAME_WHITEOUT),
              SyscallFailsWithErrno(ENOTDIR));
  EXPECT_THAT(renameat2(AT_FDCWD, file.c_str(), AT_FDCWD, file.c_str(),
                        RENAME_WHITEOUT),
              SyscallSucceeds());
  if (IsRunningOnGvisor()) {
    // Linux filesystems that support RENAME_WHITEOUT fail with ENOTEMPTY.
    EXPECT_THAT(renameat2(AT_FDCWD, dir.c_str(), AT_FDCWD, other_dir.c_str(),
                          RENAME_WHITEOUT),
                SyscallFailsWithErrno(EINVAL));
  }
  for (const TempPath* read_only : {&a, &b}) {
    SCOPED_TRACE(read_only == &a ? "OutOfReadOnlyDir" : "IntoReadOnlyDir");
    ASSERT_THAT(chmod(read_only->path().c_str(), 0555), SyscallSucceeds());
    auto restore = Cleanup([&] { chmod(read_only->path().c_str(), 0755); });
    const auto rest = [&] {
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
      TEST_CHECK_ERRNO(
          renameat2(AT_FDCWD, file.c_str(), AT_FDCWD,
                    JoinPath(b.path(), "new").c_str(), RENAME_WHITEOUT),
          EACCES);
    };
    EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
  }
}

// A rename that moves or replaces a mount point fails with EBUSY before
// ENOTEMPTY and, where a filesystem does not support RENAME_WHITEOUT, before
// the EINVAL of that flag.
TEST(Renameat2Test, MountPointIsBusy) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const DisableSave ds;
  for (bool on_tmpfs : {false, true}) {
    SCOPED_TRACE(on_tmpfs ? "OnTmpfs" : "OnTestTmpdir");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    auto p = [&](const char* rel) { return JoinPath(root.path(), rel); };
    const auto rest = [&] {
      TEST_CHECK_SUCCESS(unshare(CLONE_NEWNS));
      TEST_CHECK_SUCCESS(mount("", "/", "", MS_REC | MS_PRIVATE, nullptr));
      if (on_tmpfs) {
        TEST_CHECK_SUCCESS(
            mount("tmpfs", root.path().c_str(), "tmpfs", 0, nullptr));
      }
      for (const char* d :
           {"a", "a/d", "a/empty", "b", "b/e", "b/e/x", "b/f"}) {
        TEST_CHECK_SUCCESS(mkdir(p(d).c_str(), 0755));
      }
      TEST_CHECK_SUCCESS(mkfifo(p("b/f/fifo").c_str(), 0644));
      // b/e and b/f are not empty below their mounts. b/f holds only a named
      // pipe.
      for (const char* d : {"a/d", "b/e", "b/f"}) {
        TEST_CHECK_SUCCESS(mount("tmpfs", p(d).c_str(), "tmpfs", 0, nullptr));
      }
      TEST_CHECK_ERRNO(renameat2(AT_FDCWD, p("a/d").c_str(), AT_FDCWD,
                                 p("b/new").c_str(), RENAME_WHITEOUT),
                       EBUSY);
      TEST_CHECK_ERRNO(renameat2(AT_FDCWD, p("a/empty").c_str(), AT_FDCWD,
                                 p("b/e").c_str(), RENAME_WHITEOUT),
                       EBUSY);
      TEST_CHECK_ERRNO(rename(p("a/empty").c_str(), p("b/e").c_str()), EBUSY);
      TEST_CHECK_ERRNO(rename(p("a/empty").c_str(), p("b/f").c_str()), EBUSY);
    };
    EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
  }
}

// Two whiteouts (character devices with device number 0:0) are distinct
// files, so renaming one over the other replaces it and removes the old name.
// gVisor's tmpfs keeps one inode for all whiteouts, which must not make them
// hard links to the same file.
TEST(RenameTest, WhiteoutOverWhiteoutOnTmpfs) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  const DisableSave ds;
  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto p = [&](const char* rel) { return JoinPath(root.path(), rel); };
  const auto rest = [&] {
    TEST_CHECK_SUCCESS(unshare(CLONE_NEWNS));
    TEST_CHECK_SUCCESS(mount("", "/", "", MS_REC | MS_PRIVATE, nullptr));
    TEST_CHECK_SUCCESS(
        mount("tmpfs", root.path().c_str(), "tmpfs", 0, nullptr));
    TEST_CHECK_SUCCESS(mkdir(p("sub").c_str(), 0755));
    for (const char* to : {"b", "sub/b"}) {
      TEST_CHECK_SUCCESS(mknod(p("a").c_str(), S_IFCHR, makedev(0, 0)));
      TEST_CHECK_SUCCESS(mknod(p(to).c_str(), S_IFCHR, makedev(0, 0)));
      TEST_CHECK_SUCCESS(rename(p("a").c_str(), p(to).c_str()));
      struct stat st;
      TEST_CHECK_ERRNO(lstat(p("a").c_str(), &st), ENOENT);
      TEST_CHECK_SUCCESS(lstat(p(to).c_str(), &st));
      TEST_CHECK_SUCCESS(unlink(p(to).c_str()));
    }
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

// Whiteouts (character devices with mode 0 and device number 0:0) made by
// separate mknod(2) calls are distinct files. Exchanging two of them keeps
// both names and changes the parent directory. As with other distinct files,
// renaming or exchanging one whiteout with another needs write permission on
// the parent directories. Renaming a whiteout onto its own name does not.
TEST(Renameat2Test, WhiteoutsAreDistinctFilesOnTmpfs) {
  // gVisor supports RENAME_EXCHANGE only when running under runsc.
  SKIP_IF(IsRunningOnGvisor() && !IsRunningOnRunsc());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  const DisableSave ds;
  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto p = [&](const char* rel) { return JoinPath(root.path(), rel); };
  const auto rest = [&] {
    TEST_CHECK_SUCCESS(unshare(CLONE_NEWNS));
    TEST_CHECK_SUCCESS(mount("", "/", "", MS_REC | MS_PRIVATE, nullptr));
    TEST_CHECK_SUCCESS(
        mount("tmpfs", root.path().c_str(), "tmpfs", 0, nullptr));
    TEST_CHECK_SUCCESS(mkdir(p("sub").c_str(), 0755));
    const char* const names[] = {"a", "b", "sub/b"};
    for (const char* name : names) {
      TEST_CHECK_SUCCESS(mknod(p(name).c_str(), S_IFCHR, makedev(0, 0)));
    }
    const struct timespec old_times[2] = {{1, 0}, {1, 0}};
    for (const char* to : {"b", "sub/b"}) {
      TEST_CHECK_SUCCESS(
          utimensat(AT_FDCWD, root.path().c_str(), old_times, 0));
      TEST_CHECK_SUCCESS(renameat2(AT_FDCWD, p("a").c_str(), AT_FDCWD,
                                   p(to).c_str(), RENAME_EXCHANGE));
      struct stat st;
      TEST_CHECK_SUCCESS(stat(root.path().c_str(), &st));
      TEST_CHECK(st.st_mtime != 1);
    }
    for (const char* name : names) {
      struct stat st;
      TEST_CHECK_SUCCESS(lstat(p(name).c_str(), &st));
      TEST_CHECK(S_ISCHR(st.st_mode) && st.st_rdev == makedev(0, 0));
    }

    TEST_CHECK_SUCCESS(chmod(root.path().c_str(), 0555));
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
    const unsigned int flag_values[] = {0, RENAME_EXCHANGE};
    for (const char* to : {"b", "sub/b"}) {
      for (unsigned int flags : flag_values) {
        TEST_CHECK_ERRNO(
            renameat2(AT_FDCWD, p("a").c_str(), AT_FDCWD, p(to).c_str(), flags),
            EACCES);
      }
    }
    for (unsigned int flags : flag_values) {
      TEST_CHECK_SUCCESS(
          renameat2(AT_FDCWD, p("a").c_str(), AT_FDCWD, p("a").c_str(), flags));
    }
    for (const char* name : names) {
      struct stat st;
      TEST_CHECK_SUCCESS(lstat(p(name).c_str(), &st));
    }
  };
  EXPECT_THAT(InForkedProcess(rest), IsPosixErrorOkAndHolds(0));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
