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
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/str_format.h"
#include "absl/strings/string_view.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/mount_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

TEST(MknodTest, RegularFile) {
  const std::string node0 = NewTempAbsPath();
  EXPECT_THAT(mknod(node0.c_str(), S_IFREG, 0), SyscallSucceeds());

  const std::string node1 = NewTempAbsPath();
  EXPECT_THAT(mknod(node1.c_str(), 0, 0), SyscallSucceeds());
}

TEST(MknodTest, RegularFilePermissions) {
  const std::string node = NewTempAbsPath();
  mode_t newUmask = 0077;
  umask(newUmask);

  // Attempt to open file with mode 0777. Not specifying file type should create
  // a regular file.
  mode_t perms = S_IRWXU | S_IRWXG | S_IRWXO;
  EXPECT_THAT(mknod(node.c_str(), perms, 0), SyscallSucceeds());

  // In the absence of a default ACL, the permissions of the created node are
  // (mode & ~umask).  -- mknod(2)
  mode_t wantPerms = perms & ~newUmask;
  struct stat st;
  ASSERT_THAT(stat(node.c_str(), &st), SyscallSucceeds());
  ASSERT_EQ(st.st_mode & 0777, wantPerms);

  // "Zero file type is equivalent to type S_IFREG." - mknod(2)
  ASSERT_EQ(st.st_mode & S_IFMT, S_IFREG);
}

TEST(MknodTest, MknodAtFIFO) {
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string fifo_relpath = NewTempRelPath();
  const std::string fifo = JoinPath(dir.path(), fifo_relpath);

  const FileDescriptor dirfd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path().c_str(), O_RDONLY));
  ASSERT_THAT(mknodat(dirfd.get(), fifo_relpath.c_str(), S_IFIFO | S_IRUSR, 0),
              SyscallSucceeds());

  struct stat st;
  ASSERT_THAT(stat(fifo.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISFIFO(st.st_mode));
}

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
// Test that mknod(S_IFCHR) requires CAP_MKNOD.
TEST(MknodTest, CharacterDeviceRequiresCapMknod) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const auto mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", dir.path(), "tmpfs", 0, "", 0));
  const std::string path = dir.path() + "/device";

  // With CAP_MKNOD: should succeed.
  ASSERT_THAT(mknod(path.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallSucceeds());
  ASSERT_THAT(unlink(path.c_str()), SyscallSucceeds());

  // Drop CAP_MKNOD: should fail with EPERM.
  AutoCapability cap(CAP_MKNOD, false);
  EXPECT_THAT(mknod(path.c_str(), S_IFCHR | 0666, makedev(1, 3)),
              SyscallFailsWithErrno(EPERM));
}
#endif  // __Fuchsia__

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
// Test that mknod(S_IFBLK) requires CAP_MKNOD.
TEST(MknodTest, BlockDeviceRequiresCapMknod) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_MKNOD)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const auto mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("", dir.path(), "tmpfs", 0, "", 0));
  const std::string path = dir.path() + "/device";

  // With CAP_MKNOD: should succeed.
  ASSERT_THAT(mknod(path.c_str(), S_IFBLK | 0666, makedev(7, 0)),
              SyscallSucceeds());
  ASSERT_THAT(unlink(path.c_str()), SyscallSucceeds());

  // Drop CAP_MKNOD: should fail with EPERM.
  AutoCapability cap(CAP_MKNOD, false);
  EXPECT_THAT(mknod(path.c_str(), S_IFBLK | 0666, makedev(7, 0)),
              SyscallFailsWithErrno(EPERM));
}
#endif  // __Fuchsia__

#ifndef __Fuchsia__  // Fuchsia doesn't support caps.
// Test that mknod(S_IFIFO) does NOT require CAP_MKNOD.
TEST(MknodTest, FifoDoesNotRequireCapMknod) {
  const std::string path = NewTempAbsPath();
  AutoCapability cap(CAP_MKNOD, false);
  EXPECT_THAT(mknod(path.c_str(), S_IFIFO | 0666, 0), SyscallSucceeds());
  EXPECT_THAT(unlink(path.c_str()), SyscallSucceeds());
}
#endif  // __Fuchsia__

TEST(MknodTest, MknodOnExistingPathFails) {
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  const TempPath slink = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateSymlinkTo(GetAbsoluteTestTmpdir(), file.path()));

  EXPECT_THAT(mknod(file.path().c_str(), S_IFREG, 0),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(mknod(file.path().c_str(), S_IFIFO, 0),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(mknod(slink.path().c_str(), S_IFREG, 0),
              SyscallFailsWithErrno(EEXIST));
  EXPECT_THAT(mknod(slink.path().c_str(), S_IFIFO, 0),
              SyscallFailsWithErrno(EEXIST));
}

TEST(MknodTest, Socket) {
  ASSERT_THAT(chdir(GetAbsoluteTestTmpdir().c_str()), SyscallSucceeds());

  auto filename = NewTempRelPath();

  ASSERT_THAT(mknod(filename.c_str(), S_IFSOCK | S_IRUSR | S_IWUSR, 0),
              SyscallSucceeds());

  int sk;
  ASSERT_THAT(sk = socket(AF_UNIX, SOCK_SEQPACKET, 0), SyscallSucceeds());
  FileDescriptor fd(sk);

  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  absl::SNPrintF(addr.sun_path, sizeof(addr.sun_path), "%s", filename.c_str());
  ASSERT_THAT(connect(sk, (struct sockaddr*)&addr, sizeof(addr)),
              SyscallFailsWithErrno(ECONNREFUSED));
  ASSERT_THAT(unlink(filename.c_str()), SyscallSucceeds());
}

TEST(MknodTest, MknodAtEmptyPath) {
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_RDONLY | O_DIRECTORY, 0666));
  EXPECT_THAT(mknodat(fd.get(), "", S_IFREG | 0777, 0),
              SyscallFailsWithErrno(ENOENT));
}

// Races create() against open(O_CREAT | extra_open_flags) on the same new name,
// for many names. create() makes a file of type created_type at the given
// path, and fails with errno exists_errno if the path exists. Exactly one of
// the two calls must create the file.
void RaceCreateWithOpenCreate(const std::function<int(const char*)>& create,
                              mode_t created_type, int exists_errno,
                              int extra_open_flags) {
  // The gVisor FUSE implementation cannot open FIFOs and socket files.
  SKIP_IF(absl::NullSafeStringView(getenv("GVISOR_FUSE_TEST")) == "TRUE");

  constexpr int kNames = 300;

  // Use relative paths, because an absolute path may be too long for a Unix
  // socket address.
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(chdir(dir.path().c_str()), SyscallSucceeds());
  auto restore_cwd = Cleanup([] {
    EXPECT_THAT(chdir(GetAbsoluteTestTmpdir().c_str()), SyscallSucceeds());
  });

  // A save after each system call makes the test much slower.
  const DisableSave disable_save;
  for (int i = 0; i < kNames; i++) {
    const std::string name = absl::StrFormat("f%d", i);
    std::atomic<bool> opener_ready(false);
    std::atomic<bool> start(false);
    int open_fd = -1;
    int open_errno = 0;
    ScopedThread opener([&] {
      opener_ready.store(true);
      while (!start.load()) {
      }
      open_fd = open(name.c_str(),
                     O_CREAT | O_WRONLY | O_NONBLOCK | extra_open_flags, 0644);
      open_errno = errno;
    });
    while (!opener_ready.load()) {
    }
    start.store(true);
    const int create_ret = create(name.c_str());
    const int create_errno = errno;
    opener.Join();
    FileDescriptor fd(open_fd);

    struct stat st;
    ASSERT_THAT(stat(name.c_str(), &st), SyscallSucceeds()) << name;
    if (create_ret == 0) {
      // open() found the file that create() made. With O_EXCL, that is an
      // error. Otherwise, opening a FIFO without a reader, or a socket file,
      // for writing fails with ENXIO.
      EXPECT_EQ(open_fd, -1) << name;
      EXPECT_EQ(open_errno, (extra_open_flags & O_EXCL) ? EEXIST : ENXIO)
          << name;
      EXPECT_EQ(st.st_mode & S_IFMT, created_type) << name;
    } else {
      // open() created a regular file before create() ran.
      EXPECT_EQ(create_errno, exists_errno) << name;
      EXPECT_GE(open_fd, 0) << name << ": errno " << open_errno;
      EXPECT_EQ(st.st_mode & S_IFMT, S_IFREG) << name;
    }
    ASSERT_THAT(unlink(name.c_str()), SyscallSucceeds()) << name;
  }
}

int Mkfifo(const char* path) { return mkfifo(path, 0644); }

// Binds a new Unix socket to path.
int BindUnixSocket(const char* path) {
  int sk = socket(AF_UNIX, SOCK_STREAM, 0);
  TEST_PCHECK(sk >= 0);
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  absl::SNPrintF(addr.sun_path, sizeof(addr.sun_path), "%s", path);
  const int ret = bind(sk, (struct sockaddr*)&addr, sizeof(addr));
  const int bind_errno = errno;
  close(sk);
  errno = bind_errno;
  return ret;
}

TEST(MknodTest, FifoRacesWithOpenCreate) {
  RaceCreateWithOpenCreate(Mkfifo, S_IFIFO, EEXIST, 0);
}

TEST(MknodTest, FifoRacesWithOpenCreateExclusive) {
  RaceCreateWithOpenCreate(Mkfifo, S_IFIFO, EEXIST, O_EXCL);
}

TEST(MknodTest, SocketBindRacesWithOpenCreate) {
  RaceCreateWithOpenCreate(BindUnixSocket, S_IFSOCK, EADDRINUSE, 0);
}

TEST(MknodTest, SocketBindRacesWithOpenCreateExclusive) {
  RaceCreateWithOpenCreate(BindUnixSocket, S_IFSOCK, EADDRINUSE, O_EXCL);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
