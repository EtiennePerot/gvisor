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

#include <fcntl.h>
#include <features.h>
#include <linux/capability.h>
#include <linux/fuse.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

// Only some versions of glibc define the statx types in sys/stat.h.
#if defined(__GLIBC__) && \
    !(__GLIBC__ == 2 && (__GLIBC_MINOR__ == 28 || __GLIBC_MINOR__ == 29))
#include <linux/stat.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/thread_annotations.h"
#include "absl/strings/str_format.h"
#include "absl/strings/string_view.h"
#include "absl/synchronization/mutex.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/landlock_util.h"
#include "test/util/cleanup.h"
#include "test/util/epoll_util.h"
#include "test/util/eventfd_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/fuse_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/mount_util.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/signal_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

using ::testing::AnyOf;
using ::testing::Ge;

// Old versions of glibc do not define this flag.
#ifndef AT_STATX_DONT_SYNC
#define AT_STATX_DONT_SYNC 0x4000
#endif  // AT_STATX_DONT_SYNC

namespace gvisor {
namespace testing {

namespace {

int fallocate(int fd, int mode, off_t offset, off_t len) {
  return RetryEINTR(syscall)(__NR_fallocate, fd, mode, offset, len);
}

TEST(FuseTest, PollBeforeMount) {
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  for (int timeout : {0, 1000}) {
    SCOPED_TRACE(timeout);
    struct pollfd pfd = {.fd = fd.get(), .events = POLLIN};
    ASSERT_THAT(poll(&pfd, 1, timeout), SyscallSucceedsWithValue(1));
    EXPECT_EQ(pfd.revents, POLLERR);
  }
}

TEST(FuseTest, EpollAcrossMount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  const FileDescriptor ep = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(RegisterEpollFD(ep.get(), fd.get(), EPOLLIN | EPOLLET, 0));
  epoll_event event = {};
  // Restore rechecks every epoll interest, including edge-triggered ones.
  // Keep it from rearming this watch between consuming EPOLLERR and checking
  // whether the mount itself delivered an edge.
  DisableSave ds;
  ASSERT_THAT(epoll_wait(ep.get(), &event, 1, 0), SyscallSucceedsWithValue(1));
  ASSERT_EQ(static_cast<uint32_t>(event.events),
            static_cast<uint32_t>(EPOLLERR));

  // The original watch never joined a connection's wait queue. A watch added
  // after mounting sees the pending FUSE_INIT request.
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const auto opts =
      absl::StrFormat("fd=%d,user_id=%d,group_id=%d,rootmode=40000", fd.get(),
                      getuid(), getgid());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(Mount(
      "fuse", dir.path(), "fuse", MS_NODEV | MS_NOSUID, opts, MNT_DETACH));
  EXPECT_THAT(epoll_wait(ep.get(), &event, 1, 0), SyscallSucceedsWithValue(0));
  ds.reset();
  ASSERT_THAT(epoll_ctl(ep.get(), EPOLL_CTL_DEL, fd.get(), nullptr),
              SyscallSucceeds());
  ASSERT_NO_ERRNO(RegisterEpollFD(ep.get(), fd.get(), EPOLLIN | EPOLLET, 0));
  ASSERT_THAT(epoll_wait(ep.get(), &event, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(static_cast<uint32_t>(event.events),
            static_cast<uint32_t>(EPOLLIN));
  FuseInit(fd.get());
}

TEST(FuseTest, EpollAfterAbort) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const auto opts =
      absl::StrFormat("fd=%d,user_id=%d,group_id=%d,rootmode=40000", fd.get(),
                      getuid(), getgid());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(Mount(
      "fuse", dir.path(), "fuse", MS_NODEV | MS_NOSUID, opts, MNT_DETACH));
  FuseInit(fd.get());
  ASSERT_FALSE(::testing::Test::HasFatalFailure());

  const auto mounts = ASSERT_NO_ERRNO_AND_VALUE(ProcSelfMountInfoEntries());
  auto ctl = std::find_if(mounts.begin(), mounts.end(), [](const auto& entry) {
    return entry.fstype == "fusectl";
  });
  SKIP_IF(ctl == mounts.end());
  auto fs = std::find_if(mounts.begin(), mounts.end(), [&](const auto& entry) {
    return entry.mount_point == dir.path();
  });
  ASSERT_NE(fs, mounts.end());
  const FileDescriptor abort_fd = ASSERT_NO_ERRNO_AND_VALUE(Open(
      absl::StrFormat("%s/%d/abort", ctl->mount_point, fs->minor), O_WRONLY));
  ASSERT_THAT(write(abort_fd.get(), "1", 1), SyscallSucceedsWithValue(1));

  // Mounting the same device again must not replace its aborted connection.
  auto second_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto second_mount =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("fuse", second_dir.path(), "fuse",
                                      MS_NODEV | MS_NOSUID, opts, MNT_DETACH));
  const FileDescriptor ep = ASSERT_NO_ERRNO_AND_VALUE(NewEpollFD());
  ASSERT_NO_ERRNO(
      RegisterEpollFD(ep.get(), fd.get(), EPOLLIN | EPOLLONESHOT, 0));
  epoll_event event = {};
  ASSERT_THAT(epoll_wait(ep.get(), &event, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(static_cast<uint32_t>(event.events),
            static_cast<uint32_t>(EPOLLERR));
}

TEST(FuseTest, RejectBadInit) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR, 0));

  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));

  // Read the init request so that we have the correct unique ID.
  alignas(fuse_in_header) char req_buf[FUSE_MIN_READ_BUFFER];
  ASSERT_THAT(read(fd.get(), req_buf, sizeof(req_buf)),
              SyscallSucceedsWithValue(Ge(sizeof(fuse_in_header))));

  fuse_out_header resp;
  resp.len = sizeof(resp) - 1;
  resp.error = 0;
  resp.unique = reinterpret_cast<fuse_in_header*>(req_buf)->unique;

  ASSERT_THAT(write(fd.get(), reinterpret_cast<char*>(&resp), sizeof(resp)),
              SyscallFailsWithErrno(EINVAL));
}

TEST(FuseTest, CloneDevice) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(IsRunningWithSaveRestore());

  const FileDescriptor fd1 =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));

  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd1.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));
  FuseInit(fd1.get());

  const FileDescriptor fd2 =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  int fd1_num = fd1.get();
  ASSERT_THAT(ioctl(fd2.get(), FUSE_DEV_IOC_CLONE, &fd1_num),
              SyscallSucceeds());

  ScopedThread fuse_server = ScopedThread([&] {
    // Send stat reply from both FUSE servers.
    for (int fd : {fd1.get(), fd2.get()}) {
      // Read the stat request.
      alignas(fuse_in_header) char req_buf[4096 * 4];
      ASSERT_THAT(read(fd, req_buf, sizeof(req_buf)),
                  SyscallSucceedsWithValue(Ge(sizeof(fuse_in_header))));

      fuse_in_header* in_hdr = reinterpret_cast<fuse_in_header*>(req_buf);
      ASSERT_EQ(in_hdr->opcode, FUSE_GETATTR);

      // Send stat reply.
      fuse_out_header out_hdr;
      out_hdr.error = 0;
      out_hdr.unique = in_hdr->unique;
      fuse_attr_out out_payload = {};
      out_payload.attr.mode = S_IFDIR | 0755;
      out_payload.attr.nlink = 1;
      out_payload.attr.uid = 0;
      out_payload.attr.gid = 0;
      out_payload.attr.size = fd;
      out_payload.attr.atime = 0;
      out_payload.attr.mtime = 0;
      out_payload.attr.ctime = 0;

      struct iovec iov[] = {
          {.iov_base = &out_hdr, .iov_len = sizeof(out_hdr)},
          {.iov_base = &out_payload, .iov_len = sizeof(out_payload)},
      };
      out_hdr.len = sizeof(out_hdr) + sizeof(out_payload);

      ASSERT_THAT(
          writev(fd, iov, 2),
          SyscallSucceedsWithValue(sizeof(out_hdr) + sizeof(out_payload)));
    }
  });

  // Check if filesystem is responsive by stat'ing root. Both FUSE servers
  // should be able to respond.
  struct stat st;
  EXPECT_THAT(stat(mount_point.path().c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_size, fd1.get());
  EXPECT_THAT(stat(mount_point.path().c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_size, fd2.get());

  fuse_server.Join();
}

// Requests carry the caller's filesystem IDs, while access to a mount without
// allow_other still requires the real, effective and saved IDs to match the
// mount owner.
TEST(FuseTest, RequestUsesFilesystemIDs) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));
  SKIP_IF(getuid() != 0 || getgid() != 0);
  DisableSave ds;

  const FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));
  FuseInit(fd.get());
  const FileDescriptor root =
      ASSERT_NO_ERRNO_AND_VALUE(Open(mount_point.path(), O_PATH));

  constexpr uid_t kFSUID = 65534;
  constexpr gid_t kFSGID = 65533;
  ScopedThread fuse_server = ScopedThread([&] {
    alignas(fuse_in_header) char req_buf[4096 * 4];
    ASSERT_THAT(read(fd.get(), req_buf, sizeof(req_buf)),
                SyscallSucceedsWithValue(Ge(sizeof(fuse_in_header))));
    fuse_in_header* in_hdr = reinterpret_cast<fuse_in_header*>(req_buf);
    ASSERT_EQ(in_hdr->opcode, FUSE_GETATTR);
    EXPECT_EQ(in_hdr->uid, kFSUID);
    EXPECT_EQ(in_hdr->gid, kFSGID);

    fuse_out_header out_hdr = {};
    out_hdr.unique = in_hdr->unique;
    fuse_attr_out out_payload = {};
    out_payload.attr.mode = S_IFDIR | 0755;
    out_payload.attr.nlink = 1;
    struct iovec iov[] = {
        {.iov_base = &out_hdr, .iov_len = sizeof(out_hdr)},
        {.iov_base = &out_payload, .iov_len = sizeof(out_payload)},
    };
    out_hdr.len = sizeof(out_hdr) + sizeof(out_payload);
    ASSERT_THAT(writev(fd.get(), iov, 2),
                SyscallSucceedsWithValue(out_hdr.len));
  });

  ScopedThread([&] {
    syscall(SYS_setfsgid, kFSGID);
    syscall(SYS_setfsuid, kFSUID);
    // setfs[ug]id return the previous ID even on failure, so query instead.
    ASSERT_EQ(syscall(SYS_setfsgid, -1), kFSGID);
    ASSERT_EQ(syscall(SYS_setfsuid, -1), kFSUID);
    struct stat st;
    EXPECT_THAT(fstatat(root.get(), "", &st, AT_EMPTY_PATH), SyscallSucceeds());
  }).Join();
  fuse_server.Join();

  // A set-user-ID process (real UID differs from the mount owner) is refused
  // before any request is sent.
  ScopedThread([&] {
    ASSERT_THAT(syscall(SYS_setresuid, kFSUID, -1, -1), SyscallSucceeds());
    struct stat st;
    EXPECT_THAT(fstatat(root.get(), "", &st, AT_EMPTY_PATH),
                SyscallFailsWithErrno(EACCES));
  });
}

TEST(FuseTest, CloneToConnectedDeviceFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const FileDescriptor fd1 =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));

  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd1.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));
  FuseInit(fd1.get());

  int fd1_num = fd1.get();
  EXPECT_THAT(ioctl(fd1.get(), FUSE_DEV_IOC_CLONE, &fd1_num),
              SyscallFailsWithErrno(EINVAL));
}

TEST(FuseTest, CloneFromUnconnectedDeviceFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const FileDescriptor fd1 =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));

  const FileDescriptor fd2 =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));

  int expected_errno = EINVAL;
  if (!IsRunningOnGvisor()) {
    // Linux 7.1 changed this error to EPERM, backported in 6.18.25 and 7.0.2.
    // https://github.com/torvalds/linux/commit/da6fcc6db
    // Remove the older-kernel cases once the minimum supported Linux is 7.1.
    const auto version = ASSERT_NO_ERRNO_AND_VALUE(GetKernelVersion());
    if (version.major > 7 ||
        (version.major == 7 && (version.minor > 0 || version.micro >= 2)) ||
        (version.major == 6 && version.minor == 18 && version.micro >= 25)) {
      expected_errno = EPERM;
    }
  }
  int fd1_num = fd1.get();
  EXPECT_THAT(ioctl(fd2.get(), FUSE_DEV_IOC_CLONE, &fd1_num),
              SyscallFailsWithErrno(expected_errno));
}

TEST(FuseTest, Fallocate) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(IsRunningWithSaveRestore());

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));

  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));
  ASSERT_NO_FATAL_FAILURE(FuseInit(fd.get()));
  const FileDescriptor stop_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_CLOEXEC));

  constexpr uint64_t kIno = 42;
  constexpr uint64_t kBlocks = 8;

  ScopedThread fuse_server([&, server_fd = fd.release()] {
    RunFuseServer(
        server_fd, stop_fd.get(), [&](int fd, const fuse_in_header& in) {
          if (in.opcode == FUSE_LOOKUP) {
            fuse_entry_out out = {.nodeid = 2,
                                  .generation = 1,
                                  .entry_valid = 1,
                                  .attr_valid = 1};
            out.attr = {.ino = kIno,
                        .blocks = kBlocks,
                        .mode = S_IFREG | 0644,
                        .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_OPEN) {
            fuse_open_out out = {.fh = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_GETATTR) {
            fuse_attr_out out = {.attr_valid = 1};
            out.attr = {
                .ino = in.nodeid == 1 ? 1 : kIno,
                .blocks = in.nodeid == 1 ? 0 : kBlocks,
                .mode = in.nodeid == 1 ? S_IFDIR | 0755U : S_IFREG | 0644U,
                .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_ACCESS || in.opcode == FUSE_FALLOCATE ||
                     in.opcode == FUSE_FLUSH || in.opcode == FUSE_RELEASE) {
            FuseRespond(fd, in.unique);
          } else {
            FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
          }
          return in.opcode != FUSE_RELEASE;
        });
  });
  // An assertion before a file is opened cannot rely on a RELEASE request to
  // stop the server. Wake its poll before ScopedThread's destructor joins it.
  Cleanup stop_server([&] {
    const uint64_t stop = 1;
    EXPECT_THAT(RetryEINTR(write)(stop_fd.get(), &stop, sizeof(stop)),
                SyscallSucceedsWithValue(sizeof(stop)));
  });

  std::string file_path = JoinPath(mount_point.path(), "testfile");
  FileDescriptor file_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(file_path, O_RDWR, 0));

  struct stat st_before = {};
  EXPECT_THAT(fstat(file_fd.get(), &st_before), SyscallSucceeds());
  EXPECT_EQ(st_before.st_size, 0);

  EXPECT_THAT(fallocate(file_fd.get(), 0, 5, 1), SyscallSucceeds());

  // Without writeback caching, a normal fstat refreshes attributes from the
  // server. Inspect the kernel's size update without requesting that refresh.
  constexpr unsigned int kStatMask =
      STATX_SIZE | STATX_TYPE | STATX_INO | STATX_BLOCKS;
  struct statx st = {};
  EXPECT_THAT(
      RetryEINTR(syscall)(__NR_statx, file_fd.get(), "",
                          AT_EMPTY_PATH | AT_STATX_DONT_SYNC, kStatMask, &st),
      SyscallSucceeds());
  EXPECT_EQ(st.stx_mask & kStatMask, kStatMask);
  EXPECT_EQ(st.stx_mode & S_IFMT, S_IFREG);
  EXPECT_EQ(st.stx_size, 6);
  EXPECT_EQ(st.stx_ino, kIno);
  EXPECT_EQ(st.stx_blocks, kBlocks);

  file_fd.reset();
  fuse_server.Join();
}

TEST(FuseTest, AccessUnsupported) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(IsRunningWithSaveRestore());

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));
  ASSERT_NO_FATAL_FAILURE(FuseInit(fd.get()));
  const FileDescriptor stop_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_CLOEXEC));

  int access_requests = 0;
  ScopedThread fuse_server([&, server_fd = fd.release()] {
    RunFuseServer(
        server_fd, stop_fd.get(), [&](int fd, const fuse_in_header& in) {
          if (in.opcode == FUSE_ACCESS) {
            ++access_requests;
            // A real denial must not disable ACCESS. ENOSYS disables it for the
            // connection; reply to unexpected later requests so failures cannot
            // hang.
            const int error = access_requests == 2 ? ENOSYS : EACCES;
            FuseRespond(fd, in.unique, nullptr, 0, -error);
          } else if (in.opcode == FUSE_LOOKUP) {
            fuse_entry_out out = {.nodeid = 2,
                                  .generation = 1,
                                  .entry_valid = 1,
                                  .attr_valid = 1};
            out.attr = {.ino = 2, .mode = S_IFREG | 0644, .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_GETATTR) {
            fuse_attr_out out = {.attr_valid = 1};
            out.attr = {
                .ino = in.nodeid,
                .mode = in.nodeid == 1 ? S_IFDIR | 0755U : S_IFREG | 0644U,
                .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else {
            FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
          }
          return true;
        });
  });
  Cleanup stop_server([&] {
    const uint64_t stop = 1;
    EXPECT_THAT(RetryEINTR(write)(stop_fd.get(), &stop, sizeof(stop)),
                SyscallSucceedsWithValue(sizeof(stop)));
  });

  EXPECT_THAT(access(mount_point.path().c_str(), R_OK),
              SyscallFailsWithErrno(EACCES));
  EXPECT_THAT(access(mount_point.path().c_str(), R_OK), SyscallSucceeds());
  // The cached capability applies to another inode and a different mask.
  const std::string file_path = JoinPath(mount_point.path(), "testfile");
  EXPECT_THAT(access(file_path.c_str(), W_OK), SyscallSucceeds());
}

// Serves FUSE_ACCESS and FUSE_STATFS, and fails FUSE_GETATTR with EIO.
bool RespondFailingGetattr(int fd, const fuse_in_header& in) {
  if (in.opcode == FUSE_ACCESS) {
    FuseRespond(fd, in.unique);
  } else if (in.opcode == FUSE_STATFS) {
    fuse_statfs_out out = {};
    out.st.bsize = 4096;
    out.st.frsize = 4096;
    out.st.namelen = 255;
    FuseRespond(fd, in.unique, &out, sizeof(out));
  } else if (in.opcode == FUSE_GETATTR) {
    FuseRespond(fd, in.unique, nullptr, 0, -EIO);
  } else {
    FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
  }
  return true;
}

// An overlay mount whose top layer is a FUSE filesystem that fails requests
// made while setting up the overlay root must not crash the kernel.
TEST(FuseTest, OverlayLowerRootGetattrFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(IsRunningWithSaveRestore());

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  auto fuse_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd.get());
  auto fuse_mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", fuse_dir.path(), "fuse", MS_NODEV | MS_NOSUID, mount_opts,
            0 /* umountflags */));
  ASSERT_NO_FATAL_FAILURE(FuseInit(fd.get()));
  const FileDescriptor stop_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_CLOEXEC));

  ScopedThread fuse_server([&, server_fd = fd.release()] {
    RunFuseServer(server_fd, stop_fd.get(), RespondFailingGetattr);
  });
  Cleanup stop_server([&] {
    const uint64_t stop = 1;
    EXPECT_THAT(RetryEINTR(write)(stop_fd.get(), &stop, sizeof(stop)),
                SyscallSucceedsWithValue(sizeof(stop)));
  });

  auto bottom_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto overlay_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string overlay_opts =
      absl::StrFormat("lowerdir=%s:%s", fuse_dir.path(), bottom_dir.path());
  // Linux does not send FUSE_GETATTR for the root of a lower layer here, so
  // the mount succeeds. gVisor stats the top layer's root and fails with the
  // error returned by the FUSE server.
  const int ret = mount("overlay", overlay_dir.path().c_str(), "overlay", 0,
                        overlay_opts.c_str());
  EXPECT_THAT(ret, AnyOf(SyscallSucceeds(), SyscallFailsWithErrno(EIO)));
  if (ret == 0) {
    EXPECT_THAT(umount(overlay_dir.path().c_str()), SyscallSucceeds());
  }
}

TEST(FuseTest, FlushUnsupported) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(IsRunningWithSaveRestore());

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));
  ASSERT_NO_FATAL_FAILURE(FuseInit(fd.get()));
  const FileDescriptor stop_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_CLOEXEC));

  std::atomic<int> flush_requests = 0;
  std::atomic<int> release_requests = 0;
  ScopedThread fuse_server([&, server_fd = fd.release()] {
    RunFuseServer(
        server_fd, stop_fd.get(), [&](int fd, const fuse_in_header& in) {
          if (in.opcode == FUSE_LOOKUP) {
            fuse_entry_out out = {.nodeid = 2,
                                  .generation = 1,
                                  .entry_valid = 1,
                                  .attr_valid = 1};
            out.attr = {.ino = 2, .mode = S_IFREG | 0644, .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_OPEN) {
            fuse_open_out out = {.fh = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_GETATTR) {
            fuse_attr_out out = {.attr_valid = 1};
            out.attr = {
                .ino = in.nodeid,
                .mode = in.nodeid == 1 ? S_IFDIR | 0755U : S_IFREG | 0644U,
                .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_FLUSH) {
            ++flush_requests;
            FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
          } else if (in.opcode == FUSE_RELEASE) {
            ++release_requests;
            FuseRespond(fd, in.unique);
          } else {
            FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
          }
          return true;
        });
  });
  Cleanup stop_server([&] {
    const uint64_t stop = 1;
    EXPECT_THAT(RetryEINTR(write)(stop_fd.get(), &stop, sizeof(stop)),
                SyscallSucceedsWithValue(sizeof(stop)));
  });

  // ENOSYS from FLUSH is not an error, and FLUSH is not sent again.
  const std::string file_path = JoinPath(mount_point.path(), "testfile");
  for (int i = 0; i < 2; i++) {
    const int file_fd = open(file_path.c_str(), O_RDONLY);
    ASSERT_THAT(file_fd, SyscallSucceeds());
    EXPECT_THAT(close(file_fd), SyscallSucceeds());
  }
  // RELEASE is sent asynchronously after close; wait for both.
  const absl::Time deadline = absl::Now() + absl::Seconds(30);
  while (release_requests.load() < 2 && absl::Now() < deadline) {
    absl::SleepFor(absl::Milliseconds(10));
  }
  EXPECT_EQ(release_requests.load(), 2);
  EXPECT_EQ(flush_requests.load(), 1);
}

// A LOOKUP reply with a zero node ID is a negative entry; a zero node ID on a
// creation reply is an invalid node ID (EIO).
TEST(FuseTest, NegativeLookup) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(IsRunningWithSaveRestore());

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const uint32_t uid = getuid();
  const uint32_t gid = getgid();
  auto mount_opts = absl::StrFormat(
      "fd=%d,user_id=%u,group_id=%u,rootmode=40000", fd.get(), uid, gid);
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(Mount("fuse", mount_point.path(),
                                               "fuse", MS_NODEV | MS_NOSUID,
                                               mount_opts, /*umountflags=*/0));
  ASSERT_NO_FATAL_FAILURE(FuseInit(fd.get()));
  const FileDescriptor stop_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_CLOEXEC));

  // Keep st_ino distinct from FUSE node IDs so stat(2) assertions verify
  // attr.ino rather than nodeid.
  constexpr uint64_t kBaseIno = 40;
  std::atomic<uint64_t> next_node_id = 2;
  std::atomic<uint64_t> file_node_id = 0;
  std::atomic<uint64_t> attr_file_node_id = 0;
  std::atomic<uint64_t> dir_node_id = 0;
  std::atomic<uint64_t> cached_file_node_id = 0;
  std::atomic<uint64_t> cached_excl1_node_id = 0;
  std::atomic<uint64_t> cached_excl2_node_id = 0;
  std::atomic<uint64_t> badcreate_node_id = 0;
  std::atomic<bool> fail_badcreate = true;
  std::atomic<int> lookup_requests = 0;
  std::atomic<int> create_requests = 0;
  std::atomic<int> mkdir_requests = 0;

  auto request_name = [](const fuse_in_header& in,
                         size_t prefix_len) -> absl::string_view {
    const size_t header_len = sizeof(fuse_in_header) + prefix_len;
    if (in.len <= header_len) {
      ADD_FAILURE() << "truncated FUSE request: len=" << in.len;
      return "";
    }
    const char* ptr = reinterpret_cast<const char*>(&in) + header_len;
    const size_t name_len = in.len - header_len - 1;
    EXPECT_EQ(ptr[name_len], '\0');
    return absl::string_view(ptr, name_len);
  };

  ScopedThread fuse_server([&, server_fd = fd.release()] {
    RunFuseServer(server_fd, stop_fd.get(),
                  [&](int fd, const fuse_in_header& in) {
                    EXPECT_NE(in.nodeid, 0U);
                    if (in.opcode == FUSE_LOOKUP) {
                      ++lookup_requests;
                      const absl::string_view name = request_name(in, 0);
                      EXPECT_NE(name, "child");
                      if (name == "badroot") {
                        // Match the root directory's generation (0) and mode so
                        // the error comes from rejecting FUSE_ROOT_ID rather
                        // than a type mismatch.
                        fuse_entry_out out = {
                            .nodeid = FUSE_ROOT_ID,
                            .generation = 0,
                            .entry_valid = 0,
                            .attr_valid = 0,
                        };
                        out.attr = {
                            .ino = FUSE_ROOT_ID,
                            .mode = S_IFDIR | 0755,
                            .nlink = 2,
                            .uid = uid,
                            .gid = gid,
                        };
                        FuseRespond(fd, in.unique, &out, sizeof(out));
                        return true;
                      }
                      if (name == "badmode") {
                        // A non-zero node ID with mode 0 (no S_IFMT type) is
                        // invalid and fails with EIO rather than ENOENT.
                        fuse_entry_out out = {
                            .nodeid = next_node_id.fetch_add(1),
                            .generation = 1,
                            .entry_valid = 0,
                            .attr_valid = 0,
                        };
                        FuseRespond(fd, in.unique, &out, sizeof(out));
                        return true;
                      }

                      uint64_t node_id = 0;
                      uint64_t neg_entry_valid = 0;
                      uint32_t mode = S_IFREG | 0644;
                      if (name == "newfile") {
                        node_id = file_node_id.load();
                      } else if (name == "attrfile") {
                        node_id = attr_file_node_id.load();
                      } else if (name == "newdir") {
                        node_id = dir_node_id.load();
                        mode = S_IFDIR | 0755;
                      } else if (name == "cachedfile") {
                        node_id = cached_file_node_id.load();
                        neg_entry_valid = 60;
                      } else if (name == "cachedexcl1") {
                        node_id = cached_excl1_node_id.load();
                        neg_entry_valid = 60;
                      } else if (name == "cachedexcl2") {
                        node_id = cached_excl2_node_id.load();
                        neg_entry_valid = 60;
                      } else if (name == "badcreate") {
                        node_id = badcreate_node_id.load();
                      }

                      if (node_id == 0) {
                        fuse_entry_out out = {
                            .nodeid = 0,
                            .entry_valid = neg_entry_valid,
                            .attr_valid = neg_entry_valid,
                        };
                        if (name == "attrfile") {
                          out.generation = 1;
                          out.attr = {
                              .ino = kBaseIno,
                              .mode = S_IFREG | 0644,
                              .nlink = 1,
                              .uid = uid,
                              .gid = gid,
                          };
                        }
                        FuseRespond(fd, in.unique, &out, sizeof(out));
                        return true;
                      }

                      fuse_entry_out out = {
                          .nodeid = node_id,
                          .generation = 1,
                          .entry_valid = 0,
                          .attr_valid = 0,
                      };
                      out.attr = {
                          .ino = kBaseIno + node_id,
                          .mode = mode,
                          .nlink = mode == (S_IFDIR | 0755) ? 2U : 1U,
                          .uid = uid,
                          .gid = gid,
                      };
                      FuseRespond(fd, in.unique, &out, sizeof(out));
                      return true;
                    }

                    if (in.opcode == FUSE_CREATE) {
                      ++create_requests;
                      const absl::string_view name =
                          request_name(in, sizeof(fuse_create_in));
                      EXPECT_NE(name, "child");
                      struct {
                        fuse_entry_out entry;
                        fuse_open_out open;
                      } out = {};
                      if (name == "badcreate" && fail_badcreate.load()) {
                        out.entry = {
                            .nodeid = 0,
                            .generation = 1,
                            .entry_valid = 0,
                            .attr_valid = 0,
                        };
                        out.entry.attr = {
                            .ino = kBaseIno,
                            .mode = S_IFREG | 0644,
                            .nlink = 1,
                            .uid = uid,
                            .gid = gid,
                        };
                        out.open = {.fh = 1};
                        FuseRespond(fd, in.unique, &out, sizeof(out));
                        return true;
                      }

                      const uint64_t node_id = next_node_id.fetch_add(1);
                      if (name == "newfile") {
                        file_node_id.store(node_id);
                      } else if (name == "attrfile") {
                        attr_file_node_id.store(node_id);
                      } else if (name == "cachedfile") {
                        cached_file_node_id.store(node_id);
                      } else if (name == "cachedexcl2") {
                        cached_excl2_node_id.store(node_id);
                      } else if (name == "badcreate") {
                        badcreate_node_id.store(node_id);
                      } else {
                        ADD_FAILURE() << "unexpected CREATE target: " << name;
                      }
                      out.entry = {
                          .nodeid = node_id,
                          .generation = 1,
                          .entry_valid = 0,
                          .attr_valid = 0,
                      };
                      out.entry.attr = {
                          .ino = kBaseIno + node_id,
                          .mode = S_IFREG | 0644,
                          .nlink = 1,
                          .uid = uid,
                          .gid = gid,
                      };
                      out.open = {.fh = 1};
                      FuseRespond(fd, in.unique, &out, sizeof(out));
                      return true;
                    }

                    if (in.opcode == FUSE_MKDIR) {
                      ++mkdir_requests;
                      const absl::string_view name =
                          request_name(in, sizeof(fuse_mkdir_in));
                      EXPECT_EQ(name, "newdir");
                      const uint64_t node_id = next_node_id.fetch_add(1);
                      dir_node_id.store(node_id);
                      fuse_entry_out out = {
                          .nodeid = node_id,
                          .generation = 1,
                          .entry_valid = 0,
                          .attr_valid = 0,
                      };
                      out.attr = {
                          .ino = kBaseIno + node_id,
                          .mode = S_IFDIR | 0755,
                          .nlink = 2,
                          .uid = uid,
                          .gid = gid,
                      };
                      FuseRespond(fd, in.unique, &out, sizeof(out));
                      return true;
                    }

                    if (in.opcode == FUSE_GETATTR) {
                      fuse_attr_out out = {.attr_valid = 0};
                      if (in.nodeid == FUSE_ROOT_ID) {
                        out.attr = {
                            .ino = FUSE_ROOT_ID,
                            .mode = S_IFDIR | 0755U,
                            .nlink = 2,
                            .uid = uid,
                            .gid = gid,
                        };
                      } else if (in.nodeid == dir_node_id.load()) {
                        out.attr = {
                            .ino = kBaseIno + in.nodeid,
                            .mode = S_IFDIR | 0755U,
                            .nlink = 2,
                            .uid = uid,
                            .gid = gid,
                        };
                      } else {
                        out.attr = {
                            .ino = kBaseIno + in.nodeid,
                            .mode = S_IFREG | 0644U,
                            .nlink = 1,
                            .uid = uid,
                            .gid = gid,
                        };
                      }
                      FuseRespond(fd, in.unique, &out, sizeof(out));
                      return true;
                    }

                    if (in.opcode == FUSE_FLUSH || in.opcode == FUSE_RELEASE) {
                      FuseRespond(fd, in.unique);
                      return true;
                    }

                    if (in.opcode == FUSE_OPEN || in.opcode == FUSE_UNLINK ||
                        in.opcode == FUSE_RMDIR) {
                      ADD_FAILURE() << "unexpected opcode in NegativeLookup: "
                                    << in.opcode;
                      FuseRespond(fd, in.unique, nullptr, 0, -ENOENT);
                      return true;
                    }

                    FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
                    return true;
                  });
  });
  Cleanup stop_server([&] {
    const uint64_t stop = 1;
    EXPECT_THAT(RetryEINTR(write)(stop_fd.get(), &stop, sizeof(stop)),
                SyscallSucceedsWithValue(sizeof(stop)));
  });

  // Refresh the root directory's attributes so its owner matches uid/gid even
  // in user namespaces where UID/GID 0 is unmapped.
  struct stat st = {};
  ASSERT_THAT(stat(mount_point.path().c_str(), &st), SyscallSucceeds());

  const std::string file_path = JoinPath(mount_point.path(), "newfile");
  int lookups = lookup_requests.load();
  EXPECT_THAT(stat(file_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_GT(lookup_requests.load(), lookups);

  // entry_valid is 0, so the negative entry is not cached and Open sends a new
  // LOOKUP.
  lookups = lookup_requests.load();
  EXPECT_THAT(Open(file_path, O_RDONLY), PosixErrorIs(ENOENT));
  EXPECT_GT(lookup_requests.load(), lookups);
  EXPECT_EQ(create_requests.load(), 0);

  // A zero-node-ID LOOKUP reply with populated file attributes is still a
  // negative entry rather than a positive inode with node ID 0, including on
  // positive-to-negative revalidation where generation and mode match.
  const std::string attr_path = JoinPath(mount_point.path(), "attrfile");
  EXPECT_THAT(stat(attr_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(Open(attr_path, O_RDONLY), PosixErrorIs(ENOENT));
  {
    const FileDescriptor attr_fd = ASSERT_NO_ERRNO_AND_VALUE(
        Open(attr_path, O_WRONLY | O_CREAT | O_EXCL, 0644));
    ASSERT_THAT(fstat(attr_fd.get(), &st), SyscallSucceeds());
    EXPECT_EQ(st.st_ino, kBaseIno + attr_file_node_id.load());
  }
  EXPECT_EQ(create_requests.load(), 1);
  ASSERT_THAT(stat(attr_path.c_str(), &st), SyscallSucceeds());
  attr_file_node_id.store(0);
  EXPECT_THAT(stat(attr_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(Open(attr_path, O_RDONLY), PosixErrorIs(ENOENT));
  attr_file_node_id.store(next_node_id.fetch_add(1));
  ASSERT_THAT(stat(attr_path.c_str(), &st), SyscallSucceeds());
  attr_file_node_id.store(0);
  ASSERT_NO_ERRNO(Open(attr_path, O_WRONLY | O_CREAT | O_EXCL, 0644));
  EXPECT_EQ(create_requests.load(), 2);

  // Non-creating operations on a negative leaf fail with ENOENT without sending
  // delete requests.
  EXPECT_THAT(lstat(file_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(access(file_path.c_str(), F_OK), SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(unlink(file_path.c_str()), SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(rmdir(file_path.c_str()), SyscallFailsWithErrno(ENOENT));

  // A negative intermediate path component stops resolution with ENOENT before
  // looking up or creating the child.
  const std::string nested_path = JoinPath(mount_point.path(), "negdir/child");
  EXPECT_THAT(stat(nested_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_THAT(Open(nested_path, O_WRONLY | O_CREAT, 0644),
              PosixErrorIs(ENOENT));
  EXPECT_EQ(create_requests.load(), 2);

  // A negative entry does not prevent creating the file with O_CREAT | O_EXCL,
  // and keeping the FD open across positive-to-negative revalidation preserves
  // the open file while invalidating path lookups.
  lookups = lookup_requests.load();
  FileDescriptor first_fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(file_path, O_WRONLY | O_CREAT | O_EXCL, 0644));
  EXPECT_GT(lookup_requests.load(), lookups);
  EXPECT_EQ(create_requests.load(), 3);
  const uint64_t first_node_id = file_node_id.load();
  ASSERT_NE(first_node_id, 0U);
  ASSERT_THAT(fstat(first_fd.get(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_ino, kBaseIno + first_node_id);

  // entry_valid is 0, so stat(2) revalidates via LOOKUP and finds the file.
  lookups = lookup_requests.load();
  ASSERT_THAT(stat(file_path.c_str(), &st), SyscallSucceeds());
  EXPECT_GT(lookup_requests.load(), lookups);
  EXPECT_EQ(st.st_ino, kBaseIno + first_node_id);
  EXPECT_THAT(Open(file_path, O_WRONLY | O_CREAT | O_EXCL, 0644),
              PosixErrorIs(EEXIST));
  EXPECT_EQ(create_requests.load(), 3);

  // When a cached positive entry with entry_valid == 0 later receives a
  // zero-node-ID LOOKUP reply while first_fd is still open, path lookups fail
  // with ENOENT while first_fd remains valid and O_CREAT creates a distinct
  // inode.
  file_node_id.store(0);
  lookups = lookup_requests.load();
  EXPECT_THAT(stat(file_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_GT(lookup_requests.load(), lookups);
  ASSERT_THAT(fstat(first_fd.get(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_ino, kBaseIno + first_node_id);
  lookups = lookup_requests.load();
  EXPECT_THAT(Open(file_path, O_RDONLY), PosixErrorIs(ENOENT));
  EXPECT_GT(lookup_requests.load(), lookups);
  {
    const FileDescriptor recreated_fd = ASSERT_NO_ERRNO_AND_VALUE(
        Open(file_path, O_WRONLY | O_CREAT | O_EXCL, 0644));
    const uint64_t recreated_id = file_node_id.load();
    ASSERT_GT(recreated_id, first_node_id);
    ASSERT_THAT(fstat(recreated_fd.get(), &st), SyscallSucceeds());
    EXPECT_EQ(st.st_ino, kBaseIno + recreated_id);
    ASSERT_THAT(fstat(first_fd.get(), &st), SyscallSucceeds());
    EXPECT_EQ(st.st_ino, kBaseIno + first_node_id);
  }
  first_fd.reset();
  EXPECT_EQ(create_requests.load(), 4);

  const uint64_t unlink_probe_id = next_node_id.fetch_add(1);
  file_node_id.store(unlink_probe_id);
  ASSERT_THAT(stat(file_path.c_str(), &st), SyscallSucceeds());
  file_node_id.store(0);
  EXPECT_THAT(unlink(file_path.c_str()), SyscallFailsWithErrno(ENOENT));

  // Populate a positive cached entry again, then mark it deleted on the server
  // without an intervening stat(2): both O_CREAT | O_EXCL and plain O_CREAT
  // revalidate via LOOKUP, invalidate the stale entry, and create a new file
  // via FUSE_CREATE rather than failing with EEXIST or sending FUSE_OPEN.
  const uint64_t transient_node_id = next_node_id.fetch_add(1);
  file_node_id.store(transient_node_id);
  ASSERT_THAT(stat(file_path.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_ino, kBaseIno + transient_node_id);
  file_node_id.store(0);
  lookups = lookup_requests.load();
  ASSERT_NO_ERRNO(Open(file_path, O_WRONLY | O_CREAT | O_EXCL, 0644));
  EXPECT_GT(lookup_requests.load(), lookups);
  EXPECT_EQ(create_requests.load(), 5);
  const uint64_t second_node_id = file_node_id.load();
  ASSERT_GT(second_node_id, transient_node_id);
  ASSERT_THAT(stat(file_path.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_ino, kBaseIno + second_node_id);

  file_node_id.store(0);
  lookups = lookup_requests.load();
  {
    const FileDescriptor file_fd =
        ASSERT_NO_ERRNO_AND_VALUE(Open(file_path, O_WRONLY | O_CREAT, 0644));
    const uint64_t third_node_id = file_node_id.load();
    ASSERT_GT(third_node_id, second_node_id);
    ASSERT_THAT(fstat(file_fd.get(), &st), SyscallSucceeds());
    EXPECT_EQ(st.st_ino, kBaseIno + third_node_id);
  }
  EXPECT_GT(lookup_requests.load(), lookups);
  EXPECT_EQ(create_requests.load(), 6);

  // Non-open creation (mkdir) succeeds after a negative LOOKUP, and when the
  // directory later receives a zero-node-ID LOOKUP reply, rmdir fails with
  // ENOENT without sending FUSE_RMDIR and mkdir can recreate it.
  const std::string dir_path = JoinPath(mount_point.path(), "newdir");
  EXPECT_THAT(stat(dir_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(mkdir(dir_path.c_str(), 0755), SyscallSucceeds());
  EXPECT_EQ(mkdir_requests.load(), 1);
  ASSERT_THAT(stat(dir_path.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISDIR(st.st_mode));
  EXPECT_EQ(st.st_ino, kBaseIno + dir_node_id.load());
  dir_node_id.store(0);
  EXPECT_THAT(rmdir(dir_path.c_str()), SyscallFailsWithErrno(ENOENT));
  ASSERT_THAT(mkdir(dir_path.c_str(), 0755), SyscallSucceeds());
  EXPECT_EQ(mkdir_requests.load(), 2);

  // A zero-node-ID LOOKUP reply with non-zero entry_valid caches a negative
  // entry on Linux and still allows O_CREAT (without O_EXCL, instantiating the
  // cached negative entry directly via CREATE).
  const std::string cached_path = JoinPath(mount_point.path(), "cachedfile");
  lookups = lookup_requests.load();
  EXPECT_THAT(stat(cached_path.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  EXPECT_GT(lookup_requests.load(), lookups);
  lookups = lookup_requests.load();
  EXPECT_THAT(Open(cached_path, O_RDONLY), PosixErrorIs(ENOENT));
  {
    const FileDescriptor cached_fd =
        ASSERT_NO_ERRNO_AND_VALUE(Open(cached_path, O_WRONLY | O_CREAT, 0644));
    ASSERT_THAT(fstat(cached_fd.get(), &st), SyscallSucceeds());
    EXPECT_EQ(st.st_ino, kBaseIno + cached_file_node_id.load());
  }
  if (!IsRunningOnGvisor()) {
    EXPECT_EQ(lookup_requests.load(), lookups);
  }
  EXPECT_EQ(create_requests.load(), 7);
  ASSERT_THAT(stat(cached_path.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_ino, kBaseIno + cached_file_node_id.load());

  // O_CREAT | O_EXCL revalidates even when a negative entry has entry_valid >
  // 0, detecting an out-of-band server file (EEXIST) or creating when still
  // absent.
  const std::string cached_excl1 = JoinPath(mount_point.path(), "cachedexcl1");
  EXPECT_THAT(stat(cached_excl1.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  cached_excl1_node_id.store(next_node_id.fetch_add(1));
  lookups = lookup_requests.load();
  EXPECT_THAT(Open(cached_excl1, O_WRONLY | O_CREAT | O_EXCL, 0644),
              PosixErrorIs(EEXIST));
  EXPECT_GT(lookup_requests.load(), lookups);
  EXPECT_EQ(create_requests.load(), 7);

  const std::string cached_excl2 = JoinPath(mount_point.path(), "cachedexcl2");
  EXPECT_THAT(stat(cached_excl2.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  lookups = lookup_requests.load();
  ASSERT_NO_ERRNO(Open(cached_excl2, O_WRONLY | O_CREAT | O_EXCL, 0644));
  EXPECT_GT(lookup_requests.load(), lookups);
  EXPECT_EQ(create_requests.load(), 8);

  // Zeroed attributes are valid only when node ID is 0; a CREATE reply with
  // node ID 0 or a LOOKUP reply with FUSE_ROOT_ID fails with EIO without
  // poisoning the mount or wedging subsequent creation of the same name.
  EXPECT_THAT(stat(JoinPath(mount_point.path(), "badmode").c_str(), &st),
              SyscallFailsWithErrno(EIO));

  const std::string bad_create = JoinPath(mount_point.path(), "badcreate");
  EXPECT_THAT(Open(bad_create, O_WRONLY | O_CREAT, 0644), PosixErrorIs(EIO));
  EXPECT_EQ(create_requests.load(), 9);
  EXPECT_THAT(stat(bad_create.c_str(), &st), SyscallFailsWithErrno(ENOENT));
  fail_badcreate.store(false);
  ASSERT_NO_ERRNO(Open(bad_create, O_WRONLY | O_CREAT, 0644));
  EXPECT_EQ(create_requests.load(), 10);
  ASSERT_THAT(stat(bad_create.c_str(), &st), SyscallSucceeds());
  EXPECT_EQ(st.st_ino, kBaseIno + badcreate_node_id.load());

  const std::string bad_root = JoinPath(mount_point.path(), "badroot");
  EXPECT_THAT(stat(bad_root.c_str(), &st), SyscallFailsWithErrno(EIO));
  EXPECT_THAT(Open(bad_root, O_WRONLY | O_CREAT, 0644), PosixErrorIs(EIO));
  EXPECT_EQ(create_requests.load(), 10);
  ASSERT_THAT(stat(cached_path.c_str(), &st), SyscallSucceeds());
}

// FuseCreateTest serves a FUSE mount and records the FUSE_CREATE, FUSE_MKNOD,
// FUSE_OPEN and size-changing FUSE_SETATTR requests that opens with O_CREAT
// send. A test can make a name appear on the server just before the next
// FUSE_CREATE or FUSE_MKNOD, as if another client of the server created it.
class FuseCreateTest : public ::testing::Test {
 protected:
  struct Request {
    uint32_t opcode;
    uint64_t nodeid;
    // The flags of FUSE_CREATE and FUSE_OPEN, the mode of FUSE_MKNOD, and the
    // size of FUSE_SETATTR.
    uint64_t arg;
  };

  // The size of a regular file that another client creates on the server.
  static constexpr uint64_t kExistingSize = 5;

  void SetUp() override {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
    SKIP_IF(IsRunningWithSaveRestore());
  }

  void TearDown() override {
    if (server_ == nullptr) {
      return;
    }
    const uint64_t stop = 1;
    EXPECT_THAT(RetryEINTR(write)(stop_fd_.get(), &stop, sizeof(stop)),
                SyscallSucceedsWithValue(sizeof(stop)));
    server_.reset();
  }

  // Mounts the FUSE filesystem. If support_create is false, the server fails
  // FUSE_CREATE with ENOSYS.
  void StartServer(bool support_create) {
    support_create_ = support_create;
    FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
    mount_point_ = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string mount_opts = absl::StrFormat(
        "fd=%d,user_id=%u,group_id=%u,rootmode=40000", fd.get(), uid_, gid_);
    mount_ = ASSERT_NO_ERRNO_AND_VALUE(Mount("fuse", mount_point_.path(),
                                             "fuse", MS_NODEV | MS_NOSUID,
                                             mount_opts, /*umountflags=*/0));
    ASSERT_NO_FATAL_FAILURE(FuseInit(fd.get()));
    stop_fd_ = ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_CLOEXEC));
    server_ = std::make_unique<ScopedThread>([this, server_fd = fd.release()] {
      RunFuseServer(server_fd, stop_fd_.get(),
                    [this](int fd, const fuse_in_header& in) {
                      absl::MutexLock lock(mu_);
                      Respond(fd, in);
                      return true;
                    });
    });
    // Refresh the root directory's attributes so its owner matches uid/gid
    // even in user namespaces where UID/GID 0 is unmapped.
    struct stat st = {};
    ASSERT_THAT(stat(mount_point_.path().c_str(), &st), SyscallSucceeds());
  }

  // Makes name exist on the server when the next FUSE_CREATE or FUSE_MKNOD
  // arrives. mode is the type of the file, or 0 to fail that request with
  // EEXIST without making the file exist. A symbolic link points to target.
  void CreateByOtherClient(const std::string& name, mode_t mode,
                           const std::string& target = "") {
    absl::MutexLock lock(mu_);
    created_by_others_[name] = {0, mode, kExistingSize, target};
  }

  // Makes a regular file named name exist on the server.
  void AddFile(const std::string& name) {
    absl::MutexLock lock(mu_);
    nodes_[name] = {next_node_id_++, S_IFREG | 0666, kExistingSize, ""};
  }

  // Returns the node ID and size of name on the server.
  std::pair<uint64_t, uint64_t> NodeOf(const std::string& name) {
    absl::MutexLock lock(mu_);
    const Node& node = nodes_.at(name);
    return {node.id, node.size};
  }

  // Opens name with flags in a child process, under a Landlock domain if
  // handled_access is not 0. The domain handles handled_access and grants
  // allowed_access on the mount point. It returns the errno of the open, or 0
  // if the open succeeds, and the requests that the server records during the
  // open, in order.
  std::pair<int, std::vector<Request>> OpenInChild(
      const std::string& name, int flags, uint64_t handled_access,
      uint64_t allowed_access = 0) {
    {
      absl::MutexLock lock(mu_);
      requests_.clear();
    }
    const std::string path = JoinPath(mount_point_.path(), name);
    const std::string mount_point = mount_point_.path();
    const int status =
        InForkedProcess([&] {
          if (allowed_access != 0) {
            ApplyFsPolicy(handled_access, mount_point, allowed_access);
          } else if (handled_access != 0) {
            ApplyFsPolicyDenyingAll(handled_access);
          }
          const int file_fd = open(path.c_str(), flags, 0644);
          if (file_fd < 0) {
            _exit(errno);
          }
          close(file_fd);
          _exit(0);
        }).ValueOrDie();
    EXPECT_TRUE(WIFEXITED(status)) << "status " << status;
    absl::MutexLock lock(mu_);
    return {WEXITSTATUS(status), requests_};
  }

  // Returns the access mode, O_TRUNC and O_EXCL of a FUSE_CREATE request.
  static int CreateFlags(const Request& req) {
    return static_cast<int>(req.arg & (O_ACCMODE | O_TRUNC | O_EXCL));
  }

 private:
  struct Node {
    uint64_t id;
    mode_t mode;
    uint64_t size;
    std::string target;
  };

  static std::string RequestName(const fuse_in_header& in, size_t prefix_len) {
    return std::string(reinterpret_cast<const char*>(&in) +
                       sizeof(fuse_in_header) + prefix_len);
  }

  fuse_attr AttrOf(const Node& node) const {
    return fuse_attr{
        .ino = node.id,
        .size = node.size,
        .mode = node.mode,
        .nlink = S_ISDIR(node.mode) ? 2U : 1U,
        .uid = uid_,
        .gid = gid_,
    };
  }

  Node* FindNode(uint64_t id) ABSL_EXCLUSIVE_LOCKS_REQUIRED(mu_) {
    for (auto& [name, node] : nodes_) {
      if (node.id == id) {
        return &node;
      }
    }
    return nullptr;
  }

  // Handles a FUSE_CREATE or FUSE_MKNOD of name. It returns the node of the
  // new or existing file, or nullptr after it replies with EEXIST.
  Node* CreateNode(int fd, const fuse_in_header& in, const std::string& name,
                   bool exclusive) ABSL_EXCLUSIVE_LOCKS_REQUIRED(mu_) {
    const auto other = created_by_others_.find(name);
    if (other != created_by_others_.end()) {
      const Node node = other->second;
      created_by_others_.erase(other);
      if (node.mode == 0) {
        FuseRespond(fd, in.unique, nullptr, 0, -EEXIST);
        return nullptr;
      }
      nodes_[name] = {next_node_id_++, node.mode, node.size, node.target};
    }
    auto it = nodes_.find(name);
    if (it == nodes_.end()) {
      return &(nodes_[name] = {next_node_id_++, S_IFREG | 0666, 0, ""});
    }
    if (exclusive || !S_ISREG(it->second.mode)) {
      FuseRespond(fd, in.unique, nullptr, 0, -EEXIST);
      return nullptr;
    }
    return &it->second;
  }

  void Respond(int fd, const fuse_in_header& in)
      ABSL_EXCLUSIVE_LOCKS_REQUIRED(mu_) {
    switch (in.opcode) {
      case FUSE_LOOKUP: {
        const auto it = nodes_.find(RequestName(in, 0));
        fuse_entry_out out = {};
        if (it != nodes_.end()) {
          out.nodeid = it->second.id;
          out.generation = 1;
          out.attr = AttrOf(it->second);
        }
        FuseRespond(fd, in.unique, &out, sizeof(out));
        return;
      }
      case FUSE_CREATE: {
        if (!support_create_) {
          FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
          return;
        }
        const auto& create_in =
            *reinterpret_cast<const fuse_create_in*>(&in + 1);
        requests_.push_back({in.opcode, in.nodeid, create_in.flags});
        const Node* node =
            CreateNode(fd, in, RequestName(in, sizeof(fuse_create_in)),
                       create_in.flags & O_EXCL);
        if (node == nullptr) {
          return;
        }
        struct {
          fuse_entry_out entry;
          fuse_open_out open;
        } out = {};
        out.entry = {.nodeid = node->id, .generation = 1};
        out.entry.attr = AttrOf(*node);
        out.open = {.fh = 1};
        FuseRespond(fd, in.unique, &out, sizeof(out));
        return;
      }
      case FUSE_MKNOD: {
        const auto& mknod_in = *reinterpret_cast<const fuse_mknod_in*>(&in + 1);
        requests_.push_back({in.opcode, in.nodeid, mknod_in.mode});
        const Node* node =
            CreateNode(fd, in, RequestName(in, sizeof(fuse_mknod_in)),
                       /*exclusive=*/true);
        if (node == nullptr) {
          return;
        }
        fuse_entry_out out = {.nodeid = node->id, .generation = 1};
        out.attr = AttrOf(*node);
        FuseRespond(fd, in.unique, &out, sizeof(out));
        return;
      }
      case FUSE_OPEN: {
        const auto& open_in = *reinterpret_cast<const fuse_open_in*>(&in + 1);
        requests_.push_back({in.opcode, in.nodeid, open_in.flags});
        fuse_open_out out = {.fh = 1};
        FuseRespond(fd, in.unique, &out, sizeof(out));
        return;
      }
      case FUSE_SETATTR: {
        const auto& setattr_in =
            *reinterpret_cast<const fuse_setattr_in*>(&in + 1);
        Node* node = FindNode(in.nodeid);
        if (node == nullptr) {
          ADD_FAILURE() << "SETATTR of unknown node " << in.nodeid;
          FuseRespond(fd, in.unique, nullptr, 0, -ENOENT);
          return;
        }
        if (setattr_in.valid & FATTR_SIZE) {
          requests_.push_back({in.opcode, in.nodeid, setattr_in.size});
          node->size = setattr_in.size;
        }
        fuse_attr_out out = {};
        out.attr = AttrOf(*node);
        FuseRespond(fd, in.unique, &out, sizeof(out));
        return;
      }
      case FUSE_GETATTR: {
        fuse_attr_out out = {};
        if (in.nodeid == FUSE_ROOT_ID) {
          out.attr = AttrOf({FUSE_ROOT_ID, S_IFDIR | 0777, 0, ""});
        } else if (const Node* node = FindNode(in.nodeid)) {
          out.attr = AttrOf(*node);
        } else {
          FuseRespond(fd, in.unique, nullptr, 0, -ENOENT);
          return;
        }
        FuseRespond(fd, in.unique, &out, sizeof(out));
        return;
      }
      case FUSE_READLINK: {
        const Node* node = FindNode(in.nodeid);
        if (node == nullptr || !S_ISLNK(node->mode)) {
          FuseRespond(fd, in.unique, nullptr, 0, -EINVAL);
          return;
        }
        FuseRespond(fd, in.unique, node->target.data(), node->target.size());
        return;
      }
      case FUSE_FLUSH:
      case FUSE_RELEASE:
        FuseRespond(fd, in.unique);
        return;
      default:
        FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
        return;
    }
  }

  const uint32_t uid_ = getuid();
  const uint32_t gid_ = getgid();
  bool support_create_ = true;
  TempPath mount_point_;
  Cleanup mount_;
  FileDescriptor stop_fd_;
  std::unique_ptr<ScopedThread> server_;

  absl::Mutex mu_;
  uint64_t next_node_id_ ABSL_GUARDED_BY(mu_) = 2;
  // Files on the server, by name.
  std::map<std::string, Node> nodes_ ABSL_GUARDED_BY(mu_);
  // Files that appear on the server at the next FUSE_CREATE or FUSE_MKNOD of
  // their name.
  std::map<std::string, Node> created_by_others_ ABSL_GUARDED_BY(mu_);
  std::vector<Request> requests_ ABSL_GUARDED_BY(mu_);
};

constexpr int kCreateTrunc = O_WRONLY | O_CREAT | O_TRUNC;

// Without a Landlock domain, FUSE_CREATE has the flags of the open, whether or
// not the server has the file.
TEST_F(FuseCreateTest, FlagsWithoutLandlockDomain) {
  ASSERT_NO_FATAL_FAILURE(StartServer(/*support_create=*/true));

  {
    SCOPED_TRACE("new file");
    auto [err, reqs] = OpenInChild("new", kCreateTrunc, 0);
    EXPECT_EQ(err, 0);
    ASSERT_FALSE(reqs.empty());
    EXPECT_EQ(reqs[0].opcode, FUSE_CREATE);
    EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_TRUNC);
  }
  {
    SCOPED_TRACE("existing file");
    CreateByOtherClient("existing", S_IFREG | 0666);
    auto [err, reqs] = OpenInChild("existing", kCreateTrunc, 0);
    EXPECT_EQ(err, 0);
    ASSERT_FALSE(reqs.empty());
    EXPECT_EQ(reqs[0].opcode, FUSE_CREATE);
    EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_TRUNC);
  }
}

// Under a Landlock domain, gVisor sends FUSE_CREATE with O_EXCL and without
// O_TRUNC. If the server then has the file, gVisor opens it with the checks of
// an existing file. Linux sends the flags of the open.
TEST_F(FuseCreateTest, FlagsUnderLandlockDomain) {
  SKIP_IF(LandlockAbiVersion() < 1);
  ASSERT_NO_FATAL_FAILURE(StartServer(/*support_create=*/true));

  // A domain that handles only LANDLOCK_ACCESS_FS_EXECUTE allows the opens.
  constexpr uint64_t kHandled = LANDLOCK_ACCESS_FS_EXECUTE;
  {
    SCOPED_TRACE("new file");
    auto [err, reqs] = OpenInChild("new", kCreateTrunc, kHandled);
    EXPECT_EQ(err, 0);
    ASSERT_FALSE(reqs.empty());
    EXPECT_EQ(reqs[0].opcode, FUSE_CREATE);
    if (IsRunningOnGvisor()) {
      // The new file is not truncated.
      EXPECT_EQ(reqs.size(), 1u);
      EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_EXCL);
    } else {
      EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_TRUNC);
    }
  }
  {
    SCOPED_TRACE("existing file");
    CreateByOtherClient("existing", S_IFREG | 0666);
    auto [err, reqs] = OpenInChild("existing", kCreateTrunc, kHandled);
    EXPECT_EQ(err, 0);
    ASSERT_FALSE(reqs.empty());
    EXPECT_EQ(reqs[0].opcode, FUSE_CREATE);
    if (IsRunningOnGvisor()) {
      EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_EXCL);
      const auto [id, size] = NodeOf("existing");
      ASSERT_EQ(reqs.size(), 3u);
      EXPECT_EQ(reqs[1].opcode, FUSE_SETATTR);
      EXPECT_EQ(reqs[1].nodeid, id);
      EXPECT_EQ(reqs[1].arg, 0u);
      EXPECT_EQ(reqs[2].opcode, FUSE_OPEN);
      EXPECT_EQ(reqs[2].nodeid, id);
      EXPECT_EQ(size, 0u);
    } else {
      EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_TRUNC);
    }
  }
  {
    SCOPED_TRACE("existing file, O_EXCL");
    CreateByOtherClient("existing_excl", S_IFREG | 0666);
    auto [err, reqs] =
        OpenInChild("existing_excl", kCreateTrunc | O_EXCL, kHandled);
    EXPECT_EQ(err, EEXIST);
    ASSERT_EQ(reqs.size(), 1u);
    EXPECT_EQ(reqs[0].opcode, FUSE_CREATE);
  }

  SKIP_IF(LandlockAbiVersion() < 3);

  // An open that creates a file needs no LANDLOCK_ACCESS_FS_TRUNCATE.
  {
    SCOPED_TRACE("new file, TRUNCATE denied");
    auto [err, reqs] = OpenInChild("new_truncate_denied", kCreateTrunc,
                                   LANDLOCK_ACCESS_FS_TRUNCATE);
    EXPECT_EQ(err, 0);
    ASSERT_FALSE(reqs.empty());
    EXPECT_EQ(reqs[0].opcode, FUSE_CREATE);
  }
}

// On gVisor, under a Landlock domain, a file that the server has when
// FUSE_CREATE arrives gets the checks of an existing file. Linux sends no
// O_EXCL in FUSE_CREATE, so the server opens such a file.
TEST_F(FuseCreateTest, ExistingFileUnderLandlockDomain) {
  SKIP_IF(!IsRunningOnGvisor());
  SKIP_IF(LandlockAbiVersion() < 3);
  ASSERT_NO_FATAL_FAILURE(StartServer(/*support_create=*/true));

  constexpr uint64_t kWrite =
      LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG;
  {
    // The target of a symbolic link needs the rights of the open.
    SCOPED_TRACE("symlink to a file outside the mount point");
    const TempPath outside = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
    CreateByOtherClient("symlink_outside", S_IFLNK | 0777, outside.path());
    auto [err, reqs] =
        OpenInChild("symlink_outside", O_WRONLY | O_CREAT, kWrite, kWrite);
    EXPECT_EQ(err, EACCES);
    ASSERT_EQ(reqs.size(), 1u);
    EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_EXCL);
  }
  {
    SCOPED_TRACE("symlink to a file inside the mount point");
    AddFile("inside");
    CreateByOtherClient("symlink_inside", S_IFLNK | 0777, "inside");
    auto [err, reqs] =
        OpenInChild("symlink_inside", O_WRONLY | O_CREAT, kWrite, kWrite);
    EXPECT_EQ(err, 0);
    ASSERT_EQ(reqs.size(), 2u);
    EXPECT_EQ(reqs[0].opcode, FUSE_CREATE);
    EXPECT_EQ(reqs[1].opcode, FUSE_OPEN);
    EXPECT_EQ(reqs[1].nodeid, NodeOf("inside").first);
  }
  {
    SCOPED_TRACE("symlink, O_NOFOLLOW");
    CreateByOtherClient("symlink_nofollow", S_IFLNK | 0777, "inside");
    auto [err, reqs] = OpenInChild(
        "symlink_nofollow", O_WRONLY | O_CREAT | O_NOFOLLOW, kWrite, kWrite);
    EXPECT_EQ(err, ELOOP);
    EXPECT_EQ(reqs.size(), 1u);
  }
  {
    SCOPED_TRACE("directory");
    CreateByOtherClient("dir", S_IFDIR | 0777);
    auto [err, reqs] = OpenInChild("dir", O_WRONLY | O_CREAT, kWrite, kWrite);
    EXPECT_EQ(err, EISDIR);
    EXPECT_EQ(reqs.size(), 1u);
  }
  {
    // The server fails FUSE_CREATE with EEXIST, and then has no file.
    SCOPED_TRACE("file removed after FUSE_CREATE");
    CreateByOtherClient("removed", 0);
    auto [err, reqs] =
        OpenInChild("removed", O_WRONLY | O_CREAT, kWrite, kWrite);
    EXPECT_EQ(err, ENOENT);
    EXPECT_EQ(reqs.size(), 1u);
  }
  {
    SCOPED_TRACE("O_TRUNC, TRUNCATE denied");
    CreateByOtherClient("truncate_denied", S_IFREG | 0666);
    auto [err, reqs] = OpenInChild("truncate_denied", kCreateTrunc,
                                   LANDLOCK_ACCESS_FS_TRUNCATE);
    EXPECT_EQ(err, EACCES);
    ASSERT_EQ(reqs.size(), 1u);
    EXPECT_EQ(CreateFlags(reqs[0]), O_WRONLY | O_EXCL);
    EXPECT_EQ(NodeOf("truncate_denied").second, kExistingSize);
  }
  {
    SCOPED_TRACE("O_TRUNC, TRUNCATE granted");
    CreateByOtherClient("truncate_granted", S_IFREG | 0666);
    auto [err, reqs] =
        OpenInChild("truncate_granted", kCreateTrunc,
                    LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_TRUNCATE);
    EXPECT_EQ(err, 0);
    ASSERT_EQ(reqs.size(), 3u);
    EXPECT_EQ(reqs[1].opcode, FUSE_SETATTR);
    EXPECT_EQ(reqs[2].opcode, FUSE_OPEN);
    EXPECT_EQ(NodeOf("truncate_granted").second, 0u);
  }
  {
    SCOPED_TRACE("O_RDONLY|O_TRUNC, TRUNCATE denied");
    CreateByOtherClient("rdonly_truncate_denied", S_IFREG | 0666);
    auto [err, reqs] =
        OpenInChild("rdonly_truncate_denied", O_RDONLY | O_CREAT | O_TRUNC,
                    LANDLOCK_ACCESS_FS_TRUNCATE);
    EXPECT_EQ(err, EACCES);
    EXPECT_EQ(reqs.size(), 1u);
    EXPECT_EQ(NodeOf("rdonly_truncate_denied").second, kExistingSize);
  }
  {
    SCOPED_TRACE("no O_TRUNC, TRUNCATE denied");
    CreateByOtherClient("no_truncate", S_IFREG | 0666);
    auto [err, reqs] = OpenInChild("no_truncate", O_WRONLY | O_CREAT,
                                   LANDLOCK_ACCESS_FS_TRUNCATE);
    EXPECT_EQ(err, 0);
    ASSERT_EQ(reqs.size(), 2u);
    EXPECT_EQ(reqs[1].opcode, FUSE_OPEN);
    EXPECT_EQ(NodeOf("no_truncate").second, kExistingSize);
  }
}

// If the server does not support FUSE_CREATE, gVisor creates the file with
// FUSE_MKNOD, which fails with EEXIST if the server has the file.
TEST_F(FuseCreateTest, MknodUnderLandlockDomain) {
  SKIP_IF(!IsRunningOnGvisor());
  SKIP_IF(LandlockAbiVersion() < 3);
  ASSERT_NO_FATAL_FAILURE(StartServer(/*support_create=*/false));

  {
    SCOPED_TRACE("new file");
    auto [err, reqs] =
        OpenInChild("new", kCreateTrunc, LANDLOCK_ACCESS_FS_TRUNCATE);
    EXPECT_EQ(err, 0);
    ASSERT_EQ(reqs.size(), 2u);
    EXPECT_EQ(reqs[0].opcode, FUSE_MKNOD);
    EXPECT_EQ(reqs[1].opcode, FUSE_OPEN);
    EXPECT_EQ(reqs[1].arg & O_TRUNC, 0u);
  }
  {
    SCOPED_TRACE("existing file, TRUNCATE denied");
    CreateByOtherClient("existing", S_IFREG | 0666);
    auto [err, reqs] =
        OpenInChild("existing", kCreateTrunc, LANDLOCK_ACCESS_FS_TRUNCATE);
    EXPECT_EQ(err, EACCES);
    ASSERT_EQ(reqs.size(), 1u);
    EXPECT_EQ(reqs[0].opcode, FUSE_MKNOD);
    EXPECT_EQ(NodeOf("existing").second, kExistingSize);
  }
}

// The parts of <linux/aio_abi.h> used below. The header isn't included since
// it includes <linux/fs.h>, which conflicts with glibc's <sys/mount.h>.
constexpr uint16_t kIocbCmdPread = 0;

struct AioControlBlock {
  uint64_t aio_data;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  uint32_t aio_key;
  uint32_t aio_rw_flags;
#else
  uint32_t aio_rw_flags;
  uint32_t aio_key;
#endif
  uint16_t aio_lio_opcode;
  int16_t aio_reqprio;
  uint32_t aio_fildes;
  uint64_t aio_buf;
  uint64_t aio_nbytes;
  int64_t aio_offset;
  uint64_t aio_reserved2;
  uint32_t aio_flags;
  uint32_t aio_resfd;
};

struct AioEvent {
  uint64_t data;
  uint64_t obj;
  int64_t res;
  int64_t res2;
};

// AIO operations on FUSE files wait for the server's reply outside of the
// submitting task's goroutine in gVisor.
TEST(FuseTest, AioRead) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(IsRunningWithSaveRestore());

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
  auto mount_point = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mount_opts =
      absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd.get());
  auto mount = ASSERT_NO_ERRNO_AND_VALUE(
      Mount("fuse", mount_point.path(), "fuse", MS_NODEV | MS_NOSUID,
            mount_opts, 0 /* umountflags */));
  ASSERT_NO_FATAL_FAILURE(FuseInit(fd.get()));
  const FileDescriptor stop_fd =
      ASSERT_NO_ERRNO_AND_VALUE(NewEventFD(0, EFD_CLOEXEC));

  constexpr absl::string_view kData = "fuse aio";
  ScopedThread fuse_server([&, server_fd = fd.release()] {
    RunFuseServer(
        server_fd, stop_fd.get(), [&](int fd, const fuse_in_header& in) {
          if (in.opcode == FUSE_LOOKUP) {
            fuse_entry_out out = {.nodeid = 2, .generation = 1};
            out.attr = {.ino = 2,
                        .size = kData.size(),
                        .mode = S_IFREG | 0644,
                        .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_GETATTR) {
            fuse_attr_out out = {};
            out.attr = {
                .ino = in.nodeid,
                .size = in.nodeid == 1 ? 0 : kData.size(),
                .mode = in.nodeid == 1 ? S_IFDIR | 0755U : S_IFREG | 0644U,
                .nlink = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_OPEN) {
            fuse_open_out out = {.fh = 1};
            FuseRespond(fd, in.unique, &out, sizeof(out));
          } else if (in.opcode == FUSE_READ) {
            // Delay the reply so that the reader must block waiting for it.
            absl::SleepFor(absl::Milliseconds(100));
            const auto& read_in =
                *reinterpret_cast<const fuse_read_in*>(&in + 1);
            const size_t n = read_in.offset == 0
                                 ? std::min<size_t>(read_in.size, kData.size())
                                 : 0;
            FuseRespond(fd, in.unique, kData.data(), n);
          } else if (in.opcode == FUSE_FLUSH || in.opcode == FUSE_RELEASE) {
            FuseRespond(fd, in.unique);
          } else {
            FuseRespond(fd, in.unique, nullptr, 0, -ENOSYS);
          }
          return in.opcode != FUSE_RELEASE;
        });
  });
  Cleanup stop_server([&] {
    const uint64_t stop = 1;
    EXPECT_THAT(RetryEINTR(write)(stop_fd.get(), &stop, sizeof(stop)),
                SyscallSucceedsWithValue(sizeof(stop)));
  });

  FileDescriptor file_fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(JoinPath(mount_point.path(), "testfile"), O_RDONLY));

  uint64_t aio_ctx = 0;  // aio_context_t
  ASSERT_THAT(syscall(__NR_io_setup, 1, &aio_ctx), SyscallSucceeds());
  const Cleanup destroy_aio_ctx([&] { syscall(__NR_io_destroy, aio_ctx); });

  char buf[64] = {};
  AioControlBlock cb = {};
  cb.aio_lio_opcode = kIocbCmdPread;
  cb.aio_fildes = file_fd.get();
  cb.aio_buf = reinterpret_cast<uint64_t>(buf);
  cb.aio_nbytes = sizeof(buf);
  AioControlBlock* cbs[] = {&cb};
  ASSERT_THAT(syscall(__NR_io_submit, aio_ctx, 1, cbs),
              SyscallSucceedsWithValue(1));

  AioEvent ev = {};
  ASSERT_THAT(
      RetryEINTR(syscall)(__NR_io_getevents, aio_ctx, 1, 1, &ev, nullptr),
      SyscallSucceedsWithValue(1));
  ASSERT_EQ(ev.res, static_cast<int64_t>(kData.size()));
  EXPECT_EQ(absl::string_view(buf, ev.res), kData);

  file_fd.reset();
  fuse_server.Join();
}

TEST(FuseTest, LookupUpdatesInode) {
  SKIP_IF(absl::NullSafeStringView(getenv("GVISOR_FUSE_TEST")) != "TRUE");
  const std::string kFileData = "May thy knife chip and shatter.\n";
  TempPath path = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileWith(
      GetAbsoluteTestTmpdir(), kFileData, TempPath::kDefaultFileMode));

  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open(path.path(), O_RDONLY));
  std::vector<char> buf(kFileData.size());
  ASSERT_THAT(ReadFd(fd.get(), buf.data(), kFileData.size()),
              SyscallSucceedsWithValue(kFileData.size()));

  ASSERT_THAT(unlink(JoinPath("/fuse", Basename(path.path())).c_str()),
              SyscallSucceeds());

  EXPECT_THAT(access(path.path().c_str(), O_RDONLY),
              SyscallFailsWithErrno(ENOENT));
}

// Tests for the semantics described in the "Interrupting filesystem
// operations" section of Linux's Documentation/filesystems/fuse.rst. In these
// tests, the test itself acts as the FUSE server, while stat(2) on the mount
// point (which results in a FUSE_GETATTR request) is used as the interrupted
// filesystem operation.

// Timeout used when waiting for a FUSE request that is expected to arrive.
constexpr int kRequestTimeoutMs = 10000;

// Time to wait before concluding that something that isn't expected to happen
// (e.g. a FUSE request being queued or a syscall returning) didn't happen.
constexpr absl::Duration kNegativeTimeout = absl::Milliseconds(200);

// The bit set in the unique ID of FUSE_INTERRUPT requests. FUSE_INT_REQ_BIT
// is not defined by older kernel headers.
constexpr uint64_t kFuseIntReqBit = 1;

// A buffer for reading a single FUSE request.
struct FuseRequest {
  alignas(fuse_in_header) char buf[FUSE_MIN_READ_BUFFER];

  const fuse_in_header* hdr() const {
    return reinterpret_cast<const fuse_in_header*>(buf);
  }

  template <typename T>
  const T* payload() const {
    return reinterpret_cast<const T*>(buf + sizeof(fuse_in_header));
  }
};

// Waits for a request to become available on the FUSE device fd and reads
// it into req.
void ReadFuseRequest(int fd, FuseRequest* req) {
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kRequestTimeoutMs),
              SyscallSucceedsWithValue(1));
  ASSERT_THAT(read(fd, req->buf, sizeof(req->buf)),
              SyscallSucceedsWithValue(Ge(sizeof(fuse_in_header))));
}

// Waits for a request to become available on the FUSE device fd without
// reading it.
void WaitForFuseRequest(int fd) {
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, kRequestTimeoutMs),
              SyscallSucceedsWithValue(1));
}

// Checks that no request becomes available on the FUSE device fd.
void ExpectNoFuseRequest(int fd) {
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  EXPECT_THAT(
      RetryEINTR(poll)(&pfd, 1, absl::ToInt64Milliseconds(kNegativeTimeout)),
      SyscallSucceedsWithValue(0));
}

// Checks that req is a FUSE_INTERRUPT request for the request with the given
// unique ID.
void ExpectInterruptRequest(const FuseRequest& req, uint64_t unique) {
  EXPECT_EQ(req.hdr()->opcode, FUSE_INTERRUPT);
  EXPECT_EQ(req.hdr()->len, sizeof(fuse_in_header) + sizeof(fuse_interrupt_in));
  EXPECT_EQ(req.hdr()->unique, unique | kFuseIntReqBit);
  EXPECT_EQ(req.payload<fuse_interrupt_in>()->unique, unique);
}

// Sends a successful reply to the FUSE_GETATTR request with the given unique
// ID.
void ReplyGetattr(int fd, uint64_t unique) {
  fuse_out_header out_hdr = {};
  out_hdr.unique = unique;
  fuse_attr_out out_payload = {};
  out_payload.attr.mode = S_IFDIR | 0755;
  out_payload.attr.nlink = 2;
  struct iovec iov[] = {
      {.iov_base = &out_hdr, .iov_len = sizeof(out_hdr)},
      {.iov_base = &out_payload, .iov_len = sizeof(out_payload)},
  };
  out_hdr.len = sizeof(out_hdr) + sizeof(out_payload);
  ASSERT_THAT(writev(fd, iov, 2), SyscallSucceedsWithValue(out_hdr.len));
}

// Sends an error reply with the given unique ID, which may refer to an
// ordinary request or to a FUSE_INTERRUPT request.
PosixError ReplyError(int fd, uint64_t unique, int err) {
  fuse_out_header out_hdr = {};
  out_hdr.len = sizeof(out_hdr);
  out_hdr.error = -err;
  out_hdr.unique = unique;
  if (write(fd, &out_hdr, sizeof(out_hdr)) != sizeof(out_hdr)) {
    return PosixError(errno, "write");
  }
  return NoError();
}

// A child process that performs a filesystem operation that results in a FUSE
// request. The child is killed when FuseClient is destroyed if it hasn't
// exited, so that test failures don't leave it blocked forever.
class FuseClient {
 public:
  enum class Op { kStat, kStatfs };

  FuseClient(const std::string& path, Op op) {
    const char* const p = path.c_str();
    pid_ = fork();
    if (pid_ == 0) {
      int ret;
      if (op == Op::kStatfs) {
        struct statfs st;
        ret = statfs(p, &st);
      } else {
        struct stat st;
        ret = stat(p, &st);
      }
      _exit(ret == 0 ? 0 : errno);
    }
    TEST_PCHECK(pid_ > 0);
  }

  ~FuseClient() {
    if (status_ < 0) {
      kill(pid_, SIGKILL);
      RetryEINTR(waitpid)(pid_, &status_, 0);
    }
  }

  FuseClient(const FuseClient&) = delete;
  FuseClient& operator=(const FuseClient&) = delete;

  pid_t pid() const { return pid_; }

  // Returns true if the operation has returned.
  bool Done() {
    int status;
    if (status_ < 0 && waitpid(pid_, &status, WNOHANG) == pid_) {
      status_ = status;
    }
    return status_ >= 0;
  }

  // Waits for the child to exit and returns its wait status.
  int WaitStatus() {
    if (status_ < 0) {
      TEST_PCHECK(RetryEINTR(waitpid)(pid_, &status_, 0) == pid_);
    }
    return status_;
  }

  // Waits for the operation to return, and returns 0 if it succeeded or its
  // errno otherwise.
  int Wait() {
    const int status = WaitStatus();
    TEST_CHECK_MSG(WIFEXITED(status), "client did not exit normally");
    return WEXITSTATUS(status);
  }

 private:
  pid_t pid_;
  int status_ = -1;
};

// Sends a successful reply to the FUSE_STATFS request with the given unique
// ID.
void ReplyStatfs(int fd, uint64_t unique) {
  fuse_out_header out_hdr = {};
  out_hdr.unique = unique;
  fuse_statfs_out out_payload = {};
  out_payload.st.bsize = 4096;
  out_payload.st.namelen = 255;
  out_payload.st.frsize = 4096;
  struct iovec iov[] = {
      {.iov_base = &out_hdr, .iov_len = sizeof(out_hdr)},
      {.iov_base = &out_payload, .iov_len = sizeof(out_payload)},
  };
  out_hdr.len = sizeof(out_hdr) + sizeof(out_payload);
  ASSERT_THAT(writev(fd, iov, 2), SyscallSucceedsWithValue(out_hdr.len));
}

// Fixture that mounts a FUSE filesystem served by the test itself.
class FuseServerTest : public ::testing::Test {
 protected:
  void SetUp() override {
    SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

    fd_ = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/fuse", O_RDWR));
    mount_point_ = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    auto mount_opts =
        absl::StrFormat("fd=%d,user_id=0,group_id=0,rootmode=40000", fd_.get());
    mount_ = ASSERT_NO_ERRNO_AND_VALUE(Mount("fuse", mount_point_.path(),
                                             "fuse", MS_NODEV | MS_NOSUID,
                                             mount_opts, 0 /* umountflags */));
    ASSERT_NO_FATAL_FAILURE(FuseInit(fd_.get()));
  }

  // Starts a stat(2) of the mount point in a child process and reads the
  // resulting FUSE_GETATTR request, returning its unique ID in unique.
  void StartStatAndReadRequest(std::unique_ptr<FuseClient>* client,
                               uint64_t* unique) {
    *client = StartClient(FuseClient::Op::kStat);
    FuseRequest req;
    ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &req));
    ASSERT_EQ(req.hdr()->opcode, FUSE_GETATTR);
    // Ordinary requests have even unique IDs.
    ASSERT_EQ(req.hdr()->unique & kFuseIntReqBit, uint64_t{0});
    *unique = req.hdr()->unique;
  }

  std::unique_ptr<FuseClient> StartClient(FuseClient::Op op) {
    return std::make_unique<FuseClient>(mount_point_.path(), op);
  }

  FileDescriptor fd_;
  TempPath mount_point_;
  Cleanup mount_;
};

class FuseInterruptTest : public FuseServerTest {
 protected:
  void SetUp() override {
    ASSERT_NO_FATAL_FAILURE(FuseServerTest::SetUp());
    if (IsSkipped()) {
      return;
    }

    // Install a non-fatal handler for SIGUSR1, which is used to interrupt
    // FUSE requests. SA_RESTART is deliberately not set.
    struct sigaction sa = {};
    sa.sa_handler = +[](int) {};
    sigemptyset(&sa.sa_mask);
    sigaction_ = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));
  }

  // Stops for checkpointing interrupt in-flight FUSE requests, which
  // interferes with these tests.
  const DisableSave ds_;
  Cleanup sigaction_;
};

// A signal interrupting a request that has been read by the server results
// in a FUSE_INTERRUPT request. The interrupted task keeps waiting for the
// reply, and an EINTR reply is returned to it.
TEST_F(FuseInterruptTest, InterruptSentRequest) {
  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  ASSERT_THAT(kill(client->pid(), SIGUSR1), SyscallSucceeds());

  FuseRequest intr;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
  ExpectInterruptRequest(intr, unique);

  // The interrupted operation must still be waiting for a reply.
  absl::SleepFor(kNegativeTimeout);
  EXPECT_FALSE(client->Done());

  // Honor the interrupt.
  ASSERT_NO_ERRNO(ReplyError(fd_.get(), unique, EINTR));
  EXPECT_EQ(client->Wait(), EINTR);
}

// The server may ignore FUSE_INTERRUPT requests and reply to the original
// request normally.
TEST_F(FuseInterruptTest, InterruptIgnored) {
  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  ASSERT_THAT(kill(client->pid(), SIGUSR1), SyscallSucceeds());

  FuseRequest intr;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
  ExpectInterruptRequest(intr, unique);

  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
  EXPECT_EQ(client->Wait(), 0);
}

// A signal interrupting a request that has not yet been read by the server
// results in a FUSE_INTERRUPT request being queued only once the original
// request has been read.
TEST_F(FuseInterruptTest, InterruptUnsentRequest) {
  auto client = StartClient(FuseClient::Op::kStat);

  // Wait until the request is queued, then interrupt it before reading it.
  ASSERT_NO_FATAL_FAILURE(WaitForFuseRequest(fd_.get()));
  ASSERT_THAT(kill(client->pid(), SIGUSR1), SyscallSucceeds());
  absl::SleepFor(kNegativeTimeout);
  EXPECT_FALSE(client->Done());

  // Even though it was interrupted, the original request is received first.
  FuseRequest req;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &req));
  ASSERT_EQ(req.hdr()->opcode, FUSE_GETATTR);
  const uint64_t unique = req.hdr()->unique;

  FuseRequest intr;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
  ExpectInterruptRequest(intr, unique);

  ASSERT_NO_ERRNO(ReplyError(fd_.get(), unique, EINTR));
  EXPECT_EQ(client->Wait(), EINTR);
}

// INTERRUPT requests take precedence over other requests.
TEST_F(FuseInterruptTest, InterruptTakesPrecedence) {
  std::unique_ptr<FuseClient> client1;
  uint64_t unique1;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client1, &unique1));

  // Queue a second request, but don't read it. statfs(2) is used since gVisor
  // serializes FUSE_GETATTR requests for the same inode.
  auto client2 = StartClient(FuseClient::Op::kStatfs);
  ASSERT_NO_FATAL_FAILURE(WaitForFuseRequest(fd_.get()));

  // Interrupt the first request. The FUSE_INTERRUPT request must be received
  // before the second request.
  ASSERT_THAT(kill(client1->pid(), SIGUSR1), SyscallSucceeds());
  absl::SleepFor(kNegativeTimeout);

  FuseRequest intr;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
  ExpectInterruptRequest(intr, unique1);

  FuseRequest req2;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &req2));
  ASSERT_EQ(req2.hdr()->opcode, FUSE_STATFS);

  ASSERT_NO_ERRNO(ReplyError(fd_.get(), unique1, EINTR));
  ASSERT_NO_FATAL_FAILURE(ReplyStatfs(fd_.get(), req2.hdr()->unique));
  EXPECT_EQ(client1->Wait(), EINTR);
  EXPECT_EQ(client2->Wait(), 0);
}

// If the server replies to a FUSE_INTERRUPT request with EAGAIN, the
// FUSE_INTERRUPT request is requeued.
TEST_F(FuseInterruptTest, InterruptEAGAINRequeues) {
  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  ASSERT_THAT(kill(client->pid(), SIGUSR1), SyscallSucceeds());

  FuseRequest intr;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
  ExpectInterruptRequest(intr, unique);

  ASSERT_NO_ERRNO(ReplyError(fd_.get(), intr.hdr()->unique, EAGAIN));

  FuseRequest intr2;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr2));
  ExpectInterruptRequest(intr2, unique);

  ASSERT_NO_ERRNO(ReplyError(fd_.get(), unique, EINTR));
  EXPECT_EQ(client->Wait(), EINTR);
}

// If the server replies to a FUSE_INTERRUPT request with ENOSYS, no further
// FUSE_INTERRUPT requests are sent, and signals no longer interrupt FUSE
// requests.
TEST_F(FuseInterruptTest, InterruptENOSYSDisablesInterrupts) {
  {
    std::unique_ptr<FuseClient> client;
    uint64_t unique;
    ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

    ASSERT_THAT(kill(client->pid(), SIGUSR1), SyscallSucceeds());

    FuseRequest intr;
    ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
    ExpectInterruptRequest(intr, unique);
    ASSERT_NO_ERRNO(ReplyError(fd_.get(), intr.hdr()->unique, ENOSYS));

    ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
    EXPECT_EQ(client->Wait(), 0);
  }

  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  ASSERT_THAT(kill(client->pid(), SIGUSR1), SyscallSucceeds());
  ExpectNoFuseRequest(fd_.get());
  EXPECT_FALSE(client->Done());

  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
  EXPECT_EQ(client->Wait(), 0);
}

// Invalid replies to FUSE_INTERRUPT requests are rejected.
TEST_F(FuseInterruptTest, InvalidInterruptReplies) {
  // Reply to an interrupt for a request that doesn't exist.
  EXPECT_THAT(ReplyError(fd_.get(), 0x7ffffff0 | kFuseIntReqBit, EAGAIN),
              PosixErrorIs(ENOENT, ::testing::_));

  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  // EAGAIN for a request that was never interrupted.
  EXPECT_THAT(ReplyError(fd_.get(), unique | kFuseIntReqBit, EAGAIN),
              PosixErrorIs(EINVAL, ::testing::_));

  // Replies to interrupts must not have a payload.
  struct {
    fuse_out_header hdr;
    uint64_t payload;
  } reply = {};
  reply.hdr.len = sizeof(reply);
  reply.hdr.unique = unique | kFuseIntReqBit;
  EXPECT_THAT(write(fd_.get(), &reply, sizeof(reply)),
              SyscallFailsWithErrno(EINVAL));

  // None of the above affected the original request.
  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
  EXPECT_EQ(client->Wait(), 0);
}

// A fatal signal received before the request has been read by the server
// dequeues the request.
TEST_F(FuseInterruptTest, FatalSignalDequeuesUnsentRequest) {
  {
    auto killed = StartClient(FuseClient::Op::kStat);
    // Wait until the request is queued, then kill the client (by destroying
    // it) before reading the request.
    ASSERT_NO_FATAL_FAILURE(WaitForFuseRequest(fd_.get()));
  }

  // The request must have been dequeued.
  ExpectNoFuseRequest(fd_.get());

  // The connection is still usable.
  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));
  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
  EXPECT_EQ(client->Wait(), 0);
}

// Unhandled fatal signals, not just SIGKILL, are fatal signals for the purposes
// of FUSE requests: one received before the request has been read by the
// server dequeues the request, and the task dies without waiting for a reply.
TEST_F(FuseInterruptTest, UnhandledFatalSignalDequeuesUnsentRequest) {
  auto client = StartClient(FuseClient::Op::kStat);
  ASSERT_NO_FATAL_FAILURE(WaitForFuseRequest(fd_.get()));
  ASSERT_THAT(kill(client->pid(), SIGTERM), SyscallSucceeds());

  // Don't wait indefinitely if the client is still blocked on the request.
  const absl::Time deadline = absl::Now() + absl::Seconds(10);
  while (!client->Done() && absl::Now() < deadline) {
    absl::SleepFor(absl::Milliseconds(10));
  }
  ASSERT_TRUE(client->Done());
  const int status = client->WaitStatus();
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM)
      << "status=" << status;
  ExpectNoFuseRequest(fd_.get());
}

// A fatal signal received after the request has been read by the server
// results in a FUSE_INTERRUPT request, and the server can still reply to the
// original request.
TEST_F(FuseInterruptTest, FatalSignalSentRequest) {
  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  ASSERT_THAT(kill(client->pid(), SIGKILL), SyscallSucceeds());

  FuseRequest intr;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
  ExpectInterruptRequest(intr, unique);

  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
  const int status = client->WaitStatus();
  EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL)
      << "status=" << status;
}

// Tests for FUSE requests that are in flight while the sandbox is
// checkpointed. gVisor tasks must return from syscalls in order to be
// checkpointed, so in-flight FUSE requests are abandoned and their syscalls
// restarted after the checkpoint. Checkpoints only occur in save/restore and
// save/resume test variants; otherwise (including on Linux), Checkpoint() is
// a no-op and the tests check ordinary request handling.
class FuseCheckpointTest : public FuseServerTest {
 protected:
  void SetUp() override {
    // In save variants, saves would otherwise also occur after every
    // successful syscall (e.g. right after the server reads a request),
    // making it impossible to predict which requests are abandoned.
    ds_.emplace();
    ASSERT_NO_FATAL_FAILURE(FuseServerTest::SetUp());
  }

  // Checkpoints the sandbox, if running in a save variant.
  void Checkpoint() {
    ds_.reset();
    MaybeSave();
    ds_.emplace();
  }

  // Called after Checkpoint() while the FUSE_GETATTR request with the given
  // unique ID, which the server has read, is outstanding. If a checkpoint
  // occurred, the request has been abandoned: a FUSE_INTERRUPT request for it
  // is received, followed by the FUSE_GETATTR request reissued by the
  // restarted stat(2), whose unique ID is stored in unique.
  void MaybeExpectRestartedRequest(uint64_t* unique) {
    struct pollfd pfd = {.fd = fd_.get(), .events = POLLIN};
    const int n =
        RetryEINTR(poll)(&pfd, 1, absl::ToInt64Milliseconds(kNegativeTimeout));
    ASSERT_THAT(n, SyscallSucceeds());
    if (n == 0) {
      // No checkpoint occurred.
      return;
    }

    FuseRequest intr;
    ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &intr));
    ExpectInterruptRequest(intr, *unique);

    FuseRequest req;
    ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &req));
    ASSERT_EQ(req.hdr()->opcode, FUSE_GETATTR);
    ASSERT_NE(req.hdr()->unique, *unique);

    // Replies to the abandoned request are rejected.
    EXPECT_THAT(ReplyError(fd_.get(), *unique, EINTR),
                PosixErrorIs(ENOENT, ::testing::_));
    *unique = req.hdr()->unique;
  }

  std::optional<DisableSave> ds_;
};

// A request that has not been read by the server when the sandbox is
// checkpointed is transparently resent after the checkpoint, exactly once.
TEST_F(FuseCheckpointTest, UnsentRequest) {
  auto client = StartClient(FuseClient::Op::kStat);

  // Wait until the request is queued, then checkpoint before reading it.
  ASSERT_NO_FATAL_FAILURE(WaitForFuseRequest(fd_.get()));
  Checkpoint();

  FuseRequest req;
  ASSERT_NO_FATAL_FAILURE(ReadFuseRequest(fd_.get(), &req));
  ASSERT_EQ(req.hdr()->opcode, FUSE_GETATTR);
  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), req.hdr()->unique));

  // The interrupted stat(2) must not fail with EINTR.
  EXPECT_EQ(client->Wait(), 0);
  // The request was not sent twice.
  ExpectNoFuseRequest(fd_.get());
}

// A request that has been read by the server when the sandbox is checkpointed
// is interrupted and abandoned, and the restarted syscall sends it again.
TEST_F(FuseCheckpointTest, SentRequest) {
  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  Checkpoint();
  ASSERT_NO_FATAL_FAILURE(MaybeExpectRestartedRequest(&unique));

  ExpectNoFuseRequest(fd_.get());
  EXPECT_FALSE(client->Done());

  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
  // The interrupted stat(2) must not fail with EINTR.
  EXPECT_EQ(client->Wait(), 0);
}

// As above, but with multiple checkpoints while the server holds the request.
// Requests reissued by the restarted syscall are not read by the server
// before the next checkpoint, so they are dropped rather than interrupted.
TEST_F(FuseCheckpointTest, SentRequestMultipleCheckpoints) {
  std::unique_ptr<FuseClient> client;
  uint64_t unique;
  ASSERT_NO_FATAL_FAILURE(StartStatAndReadRequest(&client, &unique));

  for (int i = 0; i < 3; i++) {
    Checkpoint();
    // Give the client time to restart and reissue the request before the
    // next save, so that the reissued request is abandoned again. This only
    // affects coverage, not correctness.
    absl::SleepFor(absl::Milliseconds(50));
  }
  ASSERT_NO_FATAL_FAILURE(MaybeExpectRestartedRequest(&unique));

  ExpectNoFuseRequest(fd_.get());
  EXPECT_FALSE(client->Done());

  ASSERT_NO_FATAL_FAILURE(ReplyGetattr(fd_.get(), unique));
  EXPECT_EQ(client->Wait(), 0);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
