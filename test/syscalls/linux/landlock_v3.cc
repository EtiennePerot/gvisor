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

// Landlock syscall tests (ABI v3).

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <mqueue.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/landlock_util.h"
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

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

#ifndef SYS_fsopen
#define SYS_fsopen 430
#define SYS_fsconfig 431
#define SYS_fsmount 432
#endif
#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_SET_STRING 0x1
#define FSCONFIG_CMD_CREATE 0x6
#endif

namespace gvisor {
namespace testing {

namespace {

constexpr uint64_t kMakeSym = LANDLOCK_ACCESS_FS_MAKE_SYM;

constexpr char kEtxtbsyWorkload[] = "test/syscalls/linux/exec_etxtbsy_workload";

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

bool RenameExchangeSupported() {
  return !IsRunningOnGvisor() || !OnFuseMount();
}

// gVisor always advertises ABI version 3 or later, so that the tests that skip
// on earlier versions cannot all pass by skipping.
TEST(LandlockV3Test, AbiVersion) {
  if (IsRunningOnGvisor()) {
    EXPECT_GE(LandlockAbiVersion(), 3);
    return;
  }
  SKIP_IF(LandlockAbiVersion() < 3);
}

TEST(LandlockV3Test, CreateRulesetAcceptsTruncate) {
  SKIP_IF(LandlockAbiVersion() < 3);
  for (uint64_t handled : {kTruncate, kFsAccessV3}) {
    landlock_ruleset_attr attr = {};
    attr.handled_access_fs = handled;
    int fd = landlock_create_ruleset(&attr, sizeof(attr.handled_access_fs), 0);
    ASSERT_THAT(fd, SyscallSucceeds());
    close(fd);
  }
}

TEST(LandlockV3Test, CreateRulesetRejectsLaterRights) {
  SKIP_IF(!IsRunningOnGvisor());
  landlock_ruleset_attr attr = {};
  attr.handled_access_fs = kFsAccessV3 | LANDLOCK_ACCESS_FS_IOCTL_DEV;
  EXPECT_THAT(landlock_create_ruleset(&attr, sizeof(attr.handled_access_fs), 0),
              SyscallFailsWithErrno(EINVAL));
}

// TRUNCATE applies to files as well as to directories, so a rule on a file
// may grant it.
TEST(LandlockV3Test, AddRuleAcceptsTruncate) {
  SKIP_IF(LandlockAbiVersion() < 3);
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  landlock_ruleset_attr attr = {};
  attr.handled_access_fs =
      kTruncate | kReadFile | kWriteFile | kExecute | kReadDir;
  int fd = landlock_create_ruleset(&attr, sizeof(attr.handled_access_fs), 0);
  ASSERT_THAT(fd, SyscallSucceeds());
  const FileDescriptor ruleset(fd);
  attr.handled_access_fs = kReadFile;
  fd = landlock_create_ruleset(&attr, sizeof(attr.handled_access_fs), 0);
  ASSERT_THAT(fd, SyscallSucceeds());
  const FileDescriptor read_ruleset(fd);

  const FileDescriptor dir_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dir.path(), O_PATH));
  const FileDescriptor file_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(file.path(), O_PATH));
  auto add_rule = [](int ruleset_fd, int parent_fd, uint64_t access) {
    landlock_path_beneath_attr rule = {};
    rule.allowed_access = access;
    rule.parent_fd = parent_fd;
    return landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
  };
  EXPECT_THAT(add_rule(ruleset.get(), file_fd.get(), kTruncate),
              SyscallSucceeds());
  EXPECT_THAT(add_rule(ruleset.get(), file_fd.get(),
                       kTruncate | kReadFile | kWriteFile | kExecute),
              SyscallSucceeds());
  EXPECT_THAT(add_rule(ruleset.get(), dir_fd.get(), kTruncate),
              SyscallSucceeds());
  EXPECT_THAT(add_rule(ruleset.get(), file_fd.get(), kTruncate | kReadDir),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(add_rule(read_ruleset.get(), dir_fd.get(), kTruncate),
              SyscallFailsWithErrno(EINVAL));

  // TRUNCATE is also accepted on non-directory special files and symlinks.
  const std::string fifo_path = JoinPath(dir.path(), "fifo");
  ASSERT_THAT(mkfifo(fifo_path.c_str(), 0644), SyscallSucceeds());
  const std::string sym_path = JoinPath(dir.path(), "sym");
  ASSERT_THAT(symlink(file.path().c_str(), sym_path.c_str()),
              SyscallSucceeds());
  auto cleanup_special = Cleanup([&] {
    unlink(sym_path.c_str());
    unlink(fifo_path.c_str());
  });
  const FileDescriptor fifo_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(fifo_path, O_PATH));
  const FileDescriptor sym_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(sym_path, O_PATH | O_NOFOLLOW));
  const FileDescriptor devnull_fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/null", O_PATH));
  EXPECT_THAT(add_rule(ruleset.get(), fifo_fd.get(), kTruncate),
              SyscallSucceeds());
  EXPECT_THAT(add_rule(ruleset.get(), sym_fd.get(), kTruncate),
              SyscallSucceeds());
  EXPECT_THAT(add_rule(ruleset.get(), devnull_fd.get(), kTruncate),
              SyscallSucceeds());
}

// A TruncateTree creates a tree under a new temporary directory:
//
//   a/f   regular file with contents
//   a/s   symbolic link to ../b/g
//   b/g   regular file with contents
//   d/    directory
class TruncateTree {
 public:
  TruncateTree() : root_(TempPath::CreateDir().ValueOrDie()) {
    for (const char* dir : {"a", "b", "d"}) {
      TEST_CHECK(mkdir(Path(dir).c_str(), 0755) == 0);
    }
    for (const char* file : {"a/f", "b/g"}) {
      int fd = open(Path(file).c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      TEST_CHECK(fd >= 0);
      TEST_CHECK(write(fd, "contents", 8) == 8);
      close(fd);
    }
    TEST_CHECK(symlink("../b/g", Path("a/s").c_str()) == 0);
  }

  // The symbolic link goes first, so that the removal of the tree never
  // finds it dangling.
  ~TruncateTree() { unlink(Path("a/s").c_str()); }

  // Path returns the path of rel in the tree, or rel itself if it is
  // absolute.
  std::string Path(const std::string& rel) const {
    if (rel == ".") {
      return root_.path();
    }
    if (!rel.empty() && rel[0] == '/') {
      return rel;
    }
    return JoinPath(root_.path(), rel);
  }

 private:
  TempPath root_;
};

// A layer of a domain, with rules on paths relative to a TruncateTree.
struct Layer {
  uint64_t handled;
  std::vector<std::pair<const char*, uint64_t>> rules;
};

// EnforceLayers enforces each of layers, in order, on the calling process.
// It must only be called in a forked child.
void EnforceLayers(const TruncateTree& tree, const std::vector<Layer>& layers) {
  for (const Layer& layer : layers) {
    int fd = CreateRuleset(layer.handled);
    for (const auto& rule : layer.rules) {
      AddPathRule(fd, tree.Path(rule.first), rule.second);
    }
    EnforceOrDie(fd);
  }
}

// The exit status of a child that could not open the file that it was to
// truncate with ftruncate(2).
constexpr int kOpenFailed = 103;

enum class Op {
  // truncate(path, length).
  kTruncate,
  // open(path, flags).
  kOpen,
  // creat(path).
  kCreat,
  // open(path, flags), then ftruncate(length) through the new file
  // description.
  kFtruncate,
};

// A TruncateCase enforces layers, makes op on path, relative to a
// TruncateTree, and expects errno want, or success if want is 0.
struct TruncateCase {
  const char* name;
  std::vector<Layer> layers;
  Op op;
  const char* path;
  int flags;
  off_t length;
  int want;
};

void PrintTo(const TruncateCase& c, std::ostream* os) { *os << c.name; }

int DoOp(const TruncateCase& c, const std::string& path) {
  switch (c.op) {
    case Op::kTruncate:
      return truncate(path.c_str(), c.length) == 0 ? 0 : errno;
    case Op::kOpen: {
      int fd = open(path.c_str(), c.flags | O_CLOEXEC, 0644);
      if (fd < 0) {
        return errno;
      }
      close(fd);
      return 0;
    }
    case Op::kCreat: {
      int fd = creat(path.c_str(), 0644);
      if (fd < 0) {
        return errno;
      }
      close(fd);
      return 0;
    }
    case Op::kFtruncate: {
      int fd = open(path.c_str(), c.flags | O_CLOEXEC, 0644);
      if (fd < 0) {
        return kOpenFailed;
      }
      // The right to truncate through the file description survives a
      // checkpoint.
      MaybeSave();
      return ftruncate(fd, c.length) == 0 ? 0 : errno;
    }
  }
  return kOther;
}

std::string StatusName(int e) {
  if (e == kOpenFailed) {
    return "open failure";
  }
  return ErrnoName(e);
}

class LandlockV3TruncateTest : public ::testing::TestWithParam<TruncateCase> {};

TEST_P(LandlockV3TruncateTest, Op) {
  SKIP_IF(LandlockAbiVersion() < 3);
  const TruncateCase& c = GetParam();
  TruncateTree tree;
  const std::string path = tree.Path(c.path);
  int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
    EnforceLayers(tree, c.layers);
    _exit(DoOp(c, path));
  }));
  int got = WIFEXITED(status) && WEXITSTATUS(status) != kSetup
                ? WEXITSTATUS(status)
                : -1;
  EXPECT_EQ(got, c.want) << "got " << StatusName(got) << ", want "
                         << StatusName(c.want);

  // Verify file contents remain intact on denial and reflect the expected size
  // on success for existing regular files in the tree.
  std::string check_path;
  if (strcmp(c.path, "a/f") == 0 || strcmp(c.path, "b/g") == 0) {
    check_path = path;
  } else if (strcmp(c.path, "a/s") == 0) {
    check_path = tree.Path("b/g");
  }
  if (!check_path.empty()) {
    const std::string contents =
        ASSERT_NO_ERRNO_AND_VALUE(GetContents(check_path));
    if (c.want != 0) {
      EXPECT_EQ(contents, "contents");
    } else if (c.op == Op::kTruncate || c.op == Op::kFtruncate) {
      EXPECT_EQ(static_cast<off_t>(contents.size()), c.length);
      if (c.length <= 8) {
        EXPECT_EQ(contents, std::string("contents", c.length));
      } else {
        EXPECT_EQ(contents.substr(0, 8), "contents");
        EXPECT_EQ(contents.substr(8), std::string(c.length - 8, '\0'));
      }
    } else if (c.op == Op::kCreat ||
               (c.op == Op::kOpen && (c.flags & O_TRUNC) != 0 &&
                (c.flags & O_PATH) == 0)) {
      EXPECT_EQ(contents.size(), 0);
    } else {
      EXPECT_EQ(contents, "contents");
    }
  }
}

constexpr off_t kHugeLength = off_t{1} << 62;

const TruncateCase kTruncateCases[] = {
    // truncate(2).
    {"TruncateWithoutRight",
     {{kTruncate, {}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     EACCES},
    {"TruncateWithRuleOnParent",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateWithRuleOnFile",
     {{kTruncate, {{"a/f", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateWithRuleOnRoot",
     {{kTruncate, {{".", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateWithRuleOnOtherDirectory",
     {{kTruncate, {{"b", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     EACCES},
    {"TruncateNeedsNoWriteRight",
     {{kTruncate | kWriteFile, {{".", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateWithDomainNotHandlingTruncate",
     {{kWriteFile, {}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateWithV2Ruleset",
     {{kFsAccessV2, {}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateWithLayerDenying",
     {{kTruncate, {{".", kTruncate}}}, {kTruncate, {}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     EACCES},
    {"TruncateWithLayerNotHandlingTruncate",
     {{kTruncate, {{".", kTruncate}}}, {kReadFile, {}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateWithEachLayerGranting",
     {{kTruncate, {{"a", kTruncate}}}, {kTruncate, {{"a/f", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     0},
    {"TruncateThroughSymlinkChecksTarget",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kTruncate,
     "a/s",
     0,
     0,
     EACCES},
    {"TruncateThroughSymlinkWithRuleOnTarget",
     {{kTruncate, {{"b", kTruncate}}}},
     Op::kTruncate,
     "a/s",
     0,
     0,
     0},
    {"TruncateDirectory", {{kTruncate, {}}}, Op::kTruncate, "d", 0, 0, EISDIR},
    {"TruncateMissingFile",
     {{kTruncate, {}}},
     Op::kTruncate,
     "a/nope",
     0,
     0,
     ENOENT},
    {"TruncateNegativeLength",
     {{kTruncate, {}}},
     Op::kTruncate,
     "a/f",
     0,
     -1,
     EINVAL},
    {"TruncateHugeLength",
     {{kTruncate, {}}},
     Op::kTruncate,
     "a/f",
     0,
     kHugeLength,
     EACCES},
    {"TruncateEqualLengthWithoutRight",
     {{kTruncate, {}}},
     Op::kTruncate,
     "a/f",
     0,
     8,
     EACCES},
    {"TruncateEqualLengthWithRight",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     8,
     0},
    {"TruncateGrowingLengthWithoutRight",
     {{kTruncate, {}}},
     Op::kTruncate,
     "a/f",
     0,
     16,
     EACCES},
    {"TruncateGrowingLengthWithRight",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     16,
     0},
    {"TruncateCharacterDevice",
     {{kTruncate, {}}},
     Op::kTruncate,
     "/dev/null",
     0,
     0,
     EINVAL},
    {"TruncateWithFirstLayerDenying",
     {{kTruncate, {}}, {kTruncate, {{".", kTruncate}}}},
     Op::kTruncate,
     "a/f",
     0,
     0,
     EACCES},

    // open(2) and creat(2).
    {"OpenWriteOnlyTruncWithoutRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_TRUNC,
     0,
     EACCES},
    {"OpenReadOnlyTruncWithoutRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_RDONLY | O_TRUNC,
     0,
     EACCES},
    {"OpenAccessMode3TruncWithoutRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_ACCMODE | O_TRUNC,
     0,
     EACCES},
    {"OpenTruncWithRight",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_TRUNC,
     0,
     0},
    {"OpenTruncWithRuleOnFile",
     {{kTruncate, {{"a/f", kTruncate}}}},
     Op::kOpen,
     "a/f",
     O_RDWR | O_TRUNC,
     0,
     0},
    {"OpenWithoutTruncNeedsNoRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_RDWR,
     0,
     0},
    {"OpenTruncWithoutReadRight",
     {{kTruncate | kReadFile, {{"a", kTruncate}}}},
     Op::kOpen,
     "a/f",
     O_RDONLY | O_TRUNC,
     0,
     EACCES},
    {"OpenTruncWithReadRightOnly",
     {{kTruncate | kReadFile, {{"a", kReadFile}}}},
     Op::kOpen,
     "a/f",
     O_RDONLY | O_TRUNC,
     0,
     EACCES},
    {"OpenTruncWithV2Ruleset",
     {{kFsAccessV2, {{".", kReadFile | kWriteFile}}}},
     Op::kOpen,
     "a/f",
     O_RDWR | O_TRUNC,
     0,
     0},
    {"OpenCreatTruncOfExistingFileWithoutRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_CREAT | O_TRUNC,
     0,
     EACCES},
    {"OpenCreatTruncOfNewFileNeedsNoRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/new",
     O_WRONLY | O_CREAT | O_TRUNC,
     0,
     0},
    {"OpenCreatExclTruncOfNewFile",
     {{kTruncate | kMakeReg, {{"a", kMakeReg}}}},
     Op::kOpen,
     "a/new",
     O_WRONLY | O_CREAT | O_EXCL | O_TRUNC,
     0,
     0},
    {"OpenCreatExclTruncOfExistingFile",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_CREAT | O_EXCL | O_TRUNC,
     0,
     EEXIST},
    {"OpenPathTruncNeedsNoRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_PATH | O_TRUNC,
     0,
     0},
    {"OpenTruncOfDirectory",
     {{kTruncate, {}}},
     Op::kOpen,
     "d",
     O_RDONLY | O_TRUNC,
     0,
     EISDIR},
    {"OpenTruncOfCharacterDeviceNeedsNoRight",
     {{kTruncate, {}}},
     Op::kOpen,
     "/dev/null",
     O_WRONLY | O_TRUNC,
     0,
     0},
    {"CreatOfExistingFileWithoutRight",
     {{kTruncate, {}}},
     Op::kCreat,
     "a/f",
     0,
     0,
     EACCES},
    {"CreatOfExistingFileWithRight",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kCreat,
     "a/f",
     0,
     0,
     0},
    {"CreatOfNewFileNeedsNoRight",
     {{kTruncate, {}}},
     Op::kCreat,
     "a/new",
     0,
     0,
     0},
    {"OpenCreatTruncExistingWithoutMakeRegWithTruncate",
     {{kMakeReg | kWriteFile | kTruncate, {{"a", kWriteFile | kTruncate}}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_CREAT | O_TRUNC,
     0,
     0},
    {"OpenCreatTruncExistingWithoutMakeRegWithoutTruncate",
     {{kMakeReg | kWriteFile | kTruncate, {{"a", kWriteFile}}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_CREAT | O_TRUNC,
     0,
     EACCES},
    {"OpenTruncWithLayerDenying",
     {{kTruncate, {{".", kTruncate}}}, {kTruncate, {}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_TRUNC,
     0,
     EACCES},
    {"OpenTruncWithFirstLayerDenying",
     {{kTruncate, {}}, {kTruncate, {{".", kTruncate}}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_TRUNC,
     0,
     EACCES},
    {"OpenTruncWithEachLayerGranting",
     {{kTruncate, {{"a", kTruncate}}}, {kTruncate, {{"a/f", kTruncate}}}},
     Op::kOpen,
     "a/f",
     O_WRONLY | O_TRUNC,
     0,
     0},

    // ftruncate(2), through a file description opened with the domain.
    {"FtruncateWithoutRight",
     {{kTruncate, {}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     0,
     EACCES},
    {"FtruncateWithRight",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     0,
     0},
    {"FtruncateWithRuleOnFile",
     {{kTruncate, {{"a/f", kTruncate}}}},
     Op::kFtruncate,
     "a/f",
     O_RDWR,
     0,
     0},
    {"FtruncateWithDomainNotHandlingTruncate",
     {{kWriteFile, {{".", kWriteFile}}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     0,
     0},
    {"FtruncateWithLayerDenying",
     {{kTruncate, {{".", kTruncate}}}, {kTruncate, {}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     0,
     EACCES},
    {"FtruncateAfterOpenTrunc",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY | O_TRUNC,
     0,
     0},
    {"FtruncateOfReadOnlyFile",
     {{kTruncate, {}}},
     Op::kFtruncate,
     "a/f",
     O_RDONLY,
     0,
     EINVAL},
    {"FtruncateNegativeLength",
     {{kTruncate, {}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     -1,
     EINVAL},
    {"FtruncateHugeLength",
     {{kTruncate, {}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     kHugeLength,
     EACCES},
    {"FtruncateOfNewFileWithoutRight",
     {{kTruncate | kMakeReg | kWriteFile, {{"a", kMakeReg | kWriteFile}}}},
     Op::kFtruncate,
     "a/new",
     O_WRONLY | O_CREAT,
     0,
     EACCES},
    {"FtruncateOfNewFileWithRight",
     {{kTruncate | kMakeReg | kWriteFile,
       {{"a", kMakeReg | kWriteFile | kTruncate}}}},
     Op::kFtruncate,
     "a/new",
     O_WRONLY | O_CREAT,
     0,
     0},
    {"FtruncateOfCharacterDevice",
     {{kTruncate, {}}},
     Op::kFtruncate,
     "/dev/null",
     O_WRONLY,
     0,
     EINVAL},
    {"FtruncateEqualLengthWithoutRight",
     {{kTruncate, {}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     8,
     EACCES},
    {"FtruncateGrowingLengthWithoutRight",
     {{kTruncate, {}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     16,
     EACCES},
    {"FtruncateGrowingLengthWithRight",
     {{kTruncate, {{"a", kTruncate}}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     16,
     0},
    {"FtruncateWithFirstLayerDenying",
     {{kTruncate, {}}, {kTruncate, {{".", kTruncate}}}},
     Op::kFtruncate,
     "a/f",
     O_WRONLY,
     0,
     EACCES},
};

INSTANTIATE_TEST_SUITE_P(
    All, LandlockV3TruncateTest, ::testing::ValuesIn(kTruncateCases),
    [](const ::testing::TestParamInfo<TruncateCase>& info) {
      return std::string(info.param.name);
    });

// FtruncateInChild returns the result of ftruncate(2) on fd in a child
// process, as an errno, or 0 on success.
int FtruncateInChild(int fd) {
  int status = InSaveSafeChild([&] {
                 _exit(ftruncate(fd, 0) == 0 ? 0 : errno);
               }).ValueOrDie();
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// The right to truncate a file through a file description comes from the
// domain of the task that opened it, when it opened it.
TEST(LandlockV3Test, FtruncateUsesRightFromOpen) {
  SKIP_IF(LandlockAbiVersion() < 3);
  struct Case {
    const char* name;
    std::function<int(const TruncateTree&)> fn;
    int want;
  };
  const Case cases[] = {
      {"OpenedBeforeDomain",
       [](const TruncateTree& tree) {
         int fd = open(tree.Path("a/f").c_str(), O_WRONLY | O_CLOEXEC);
         TEST_PCHECK(fd >= 0);
         ApplyFsPolicyDenyingAll(kTruncate);
         MaybeSave();
         return ftruncate(fd, 0) == 0 ? 0 : errno;
       },
       0},
      {"OpenedUnderEarlierLayer",
       [](const TruncateTree& tree) {
         ApplyFsPolicy(kTruncate, tree.Path("a"), kTruncate);
         int fd = open(tree.Path("a/f").c_str(), O_WRONLY | O_CLOEXEC);
         TEST_PCHECK(fd >= 0);
         ApplyFsPolicyDenyingAll(kTruncate);
         MaybeSave();
         return ftruncate(fd, 0) == 0 ? 0 : errno;
       },
       0},
      {"DupOfDeniedFile",
       [](const TruncateTree& tree) {
         ApplyFsPolicyDenyingAll(kTruncate);
         int fd = open(tree.Path("a/f").c_str(), O_WRONLY | O_CLOEXEC);
         TEST_PCHECK(fd >= 0);
         int dup_fd = dup(fd);
         TEST_PCHECK(dup_fd >= 0);
         close(fd);
         MaybeSave();
         return ftruncate(dup_fd, 0) == 0 ? 0 : errno;
       },
       EACCES},
      {"OtherOpenOfSameFileBeforeDomain",
       [](const TruncateTree& tree) {
         int before = open(tree.Path("a/f").c_str(), O_WRONLY | O_CLOEXEC);
         TEST_PCHECK(before >= 0);
         ApplyFsPolicyDenyingAll(kTruncate);
         int after = open(tree.Path("a/f").c_str(), O_WRONLY | O_CLOEXEC);
         TEST_PCHECK(after >= 0);
         MaybeSave();
         if (ftruncate(before, 0) != 0) {
           return static_cast<int>(kOther);
         }
         return ftruncate(after, 0) == 0 ? 0 : errno;
       },
       EACCES},
      {"MemfdCreatedWithDomain",
       [](const TruncateTree&) {
         ApplyFsPolicyDenyingAll(kTruncate);
         int fd = memfd_create("landlock_v3", MFD_CLOEXEC);
         TEST_PCHECK(fd >= 0);
         MaybeSave();
         return ftruncate(fd, 4096) == 0 ? 0 : errno;
       },
       0},
      {"CreatNewFileThenFtruncateDenied",
       [](const TruncateTree& tree) {
         ApplyFsPolicy(kTruncate | kMakeReg | kWriteFile, tree.Path("a"),
                       kMakeReg | kWriteFile);
         int fd = creat(tree.Path("a/new").c_str(), 0644);
         if (fd < 0) {
           return kOpenFailed;
         }
         MaybeSave();
         return ftruncate(fd, 0) == 0 ? 0 : errno;
       },
       EACCES},
      {"CreatNewFileThenFtruncateGranted",
       [](const TruncateTree& tree) {
         ApplyFsPolicy(kTruncate | kMakeReg | kWriteFile, tree.Path("a"),
                       kMakeReg | kWriteFile | kTruncate);
         int fd = creat(tree.Path("a/new").c_str(), 0644);
         if (fd < 0) {
           return kOpenFailed;
         }
         MaybeSave();
         return ftruncate(fd, 0) == 0 ? 0 : errno;
       },
       0},
      {"DanglingSymlinkCreatTruncThenFtruncateDenied",
       [](const TruncateTree& tree) {
         TEST_PCHECK(symlink("../b/created", tree.Path("a/dangling").c_str()) ==
                     0);
         ApplyFsPolicy(kTruncate | kMakeReg | kWriteFile, tree.Path("b"),
                       kMakeReg | kWriteFile);
         int fd = open(tree.Path("a/dangling").c_str(),
                       O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
         if (fd < 0) {
           return kOpenFailed;
         }
         MaybeSave();
         return ftruncate(fd, 0) == 0 ? 0 : errno;
       },
       EACCES},
      {"DanglingSymlinkCreatTruncThenFtruncateGranted",
       [](const TruncateTree& tree) {
         TEST_PCHECK(symlink("../b/created", tree.Path("a/dangling").c_str()) ==
                     0);
         ApplyFsPolicy(kTruncate | kMakeReg | kWriteFile, tree.Path("b"),
                       kMakeReg | kWriteFile | kTruncate);
         int fd = open(tree.Path("a/dangling").c_str(),
                       O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
         if (fd < 0) {
           return kOpenFailed;
         }
         MaybeSave();
         return ftruncate(fd, 0) == 0 ? 0 : errno;
       },
       0},
      {"FtruncateAfterRenameOutOfGrantedDir",
       [](const TruncateTree& tree) {
         constexpr uint64_t kMove = kRefer | kMakeReg | kRemoveFile;
         int rfd = CreateRuleset(kMove | kTruncate);
         AddPathRule(rfd, tree.Path("a"), kMove | kTruncate);
         AddPathRule(rfd, tree.Path("b"), kMove);
         EnforceOrDie(rfd);
         int fd = open(tree.Path("a/f").c_str(), O_WRONLY | O_CLOEXEC);
         if (fd < 0) {
           return kOpenFailed;
         }
         // Losing TRUNCATE is permitted; fd retains its open-time right.
         TEST_PCHECK(
             rename(tree.Path("a/f").c_str(), tree.Path("b/f").c_str()) == 0);
         MaybeSave();
         return ftruncate(fd, 0) == 0 ? 0 : errno;
       },
       0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    TruncateTree tree;
    auto cleanup_dangling =
        Cleanup([&] { unlink(tree.Path("a/dangling").c_str()); });
    int status =
        ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] { _exit(c.fn(tree)); }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "exit status " << status << ", want " << StatusName(c.want);
  }

  // Opening without TRUNCATE and having another task rename the file into a
  // TRUNCATE-granted directory still denies ftruncate(2).
  {
    SCOPED_TRACE("FtruncateAfterRenameIntoGrantedDir");
    TruncateTree tree;
    int p1[2], p2[2];
    ASSERT_THAT(pipe(p1), SyscallSucceeds());
    ASSERT_THAT(pipe(p2), SyscallSucceeds());
    FileDescriptor p1r(p1[0]), p1w(p1[1]), p2r(p2[0]), p2w(p2[1]);
    // As in InSaveSafeChild, only the child saves.
    DisableSave ds;
    const pid_t child = fork();
    ASSERT_THAT(child, SyscallSucceeds());
    if (child == 0) {
      ds.reset();
      p1r.reset();
      p2w.reset();
      ApplyFsPolicy(kTruncate, tree.Path("b"), kTruncate);
      int fd = open(tree.Path("a/f").c_str(), O_WRONLY | O_CLOEXEC);
      TEST_PCHECK(fd >= 0);
      char c = 'x';
      TEST_PCHECK(write(p1w.get(), &c, 1) == 1);
      TEST_PCHECK(read(p2r.get(), &c, 1) == 1);
      MaybeSave();
      _exit(ftruncate(fd, 0) == 0 ? 0 : errno);
    }
    p1w.reset();
    p2r.reset();
    char c = 0;
    ASSERT_THAT(RetryEINTR(read)(p1r.get(), &c, 1),
                SyscallSucceedsWithValue(1));
    ASSERT_THAT(rename(tree.Path("a/f").c_str(), tree.Path("b/f").c_str()),
                SyscallSucceeds());
    ASSERT_THAT(RetryEINTR(write)(p2w.get(), &c, 1),
                SyscallSucceedsWithValue(1));
    int status = 0;
    ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
                SyscallSucceedsWithValue(child));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EACCES)
        << "exit status " << status;
    EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(tree.Path("b/f"))),
              "contents");
  }
}

void SendFD(int sock, int fd) {
  char c = 0;
  struct iovec iov = {&c, 1};
  char buf[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = buf;
  msg.msg_controllen = sizeof(buf);
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
  TEST_PCHECK(sendmsg(sock, &msg, 0) == 1);
}

PosixErrorOr<FileDescriptor> RecvFD(int sock) {
  char c;
  struct iovec iov = {&c, 1};
  char buf[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = buf;
  msg.msg_controllen = sizeof(buf);
  if (RetryEINTR(recvmsg)(sock, &msg, 0) != 1) {
    return PosixError(errno, "recvmsg");
  }
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  if (cmsg == nullptr || cmsg->cmsg_type != SCM_RIGHTS) {
    return PosixError(EINVAL, "no SCM_RIGHTS");
  }
  int fd;
  memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
  return FileDescriptor(fd);
}

// A file description keeps the right to truncate that it got when it was
// opened, even in a task without a domain.
TEST(LandlockV3Test, FtruncateOfFileSentToTaskWithoutDomain) {
  SKIP_IF(LandlockAbiVersion() < 3);
  TruncateTree tree;
  const std::string file = tree.Path("a/f");
  const std::string a = tree.Path("a");
  for (bool granted : {false, true}) {
    SCOPED_TRACE(granted ? "Granted" : "Denied");
    int sv[2];
    ASSERT_THAT(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv),
                SyscallSucceeds());
    FileDescriptor ours(sv[0]);
    FileDescriptor theirs(sv[1]);
    const int sock = theirs.get();
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      if (granted) {
        ApplyFsPolicy(kTruncate, a, kTruncate);
      } else {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      int fd = open(file.c_str(), O_WRONLY | O_CLOEXEC);
      TEST_PCHECK(fd >= 0);
      SendFD(sock, fd);
      _exit(0);
    }));
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0) << status;
    FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(RecvFD(ours.get()));
    MaybeSave();
    if (granted) {
      EXPECT_THAT(ftruncate(fd.get(), 0), SyscallSucceeds());
    } else {
      EXPECT_THAT(ftruncate(fd.get(), 0), SyscallFailsWithErrno(EACCES));
    }
    EXPECT_EQ(FtruncateInChild(fd.get()), granted ? 0 : EACCES);
  }
}

// Paths through /proc/self/fd are checked against the file that they name.
TEST(LandlockV3Test, TruncateThroughProcSelfFd) {
  SKIP_IF(LandlockAbiVersion() < 3);
  TruncateTree tree;
  const std::string file = tree.Path("a/f");
  const std::string a = tree.Path("a");
  struct Case {
    const char* name;
    bool granted;
    // Truncates the file through proc_path, the /proc/self/fd path of a
    // file description opened before the domain.
    std::function<int(const std::string&)> fn;
    int want;
  };
  auto truncate_path = [](const std::string& proc_path) {
    return truncate(proc_path.c_str(), 0) == 0 ? 0 : errno;
  };
  auto open_trunc = [](const std::string& proc_path) {
    int fd = open(proc_path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);
    return fd >= 0 ? 0 : errno;
  };
  auto reopen_ftruncate = [](const std::string& proc_path) {
    int fd = open(proc_path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
      return kOpenFailed;
    }
    return ftruncate(fd, 0) == 0 ? 0 : errno;
  };
  const Case cases[] = {
      {"TruncateDenied", false, truncate_path, EACCES},
      {"TruncateGranted", true, truncate_path, 0},
      {"OpenTruncDenied", false, open_trunc, EACCES},
      {"OpenTruncGranted", true, open_trunc, 0},
      {"ReopenFtruncateDenied", false, reopen_ftruncate, EACCES},
      {"ReopenFtruncateGranted", true, reopen_ftruncate, 0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      int fd = open(file.c_str(), O_WRONLY | O_CLOEXEC);
      TEST_PCHECK(fd >= 0);
      if (c.granted) {
        ApplyFsPolicy(kTruncate, a, kTruncate);
      } else {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      _exit(c.fn("/proc/self/fd/" + std::to_string(fd)));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "exit status " << status << ", want " << StatusName(c.want);
  }

  // /proc/self/fd/<memfd> resolves to an internal mount and is unrestricted,
  // also through a file description that reopens it.
  const std::pair<const char*, std::function<int(const std::string&)>>
      memfd_ops[] = {{"Truncate", truncate_path},
                     {"OpenTrunc", open_trunc},
                     {"ReopenFtruncate", reopen_ftruncate}};
  for (const auto& op : memfd_ops) {
    SCOPED_TRACE(std::string("ProcSelfFdMemfd") + op.first);
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      int mfd = memfd_create("landlock_v3_proc", MFD_CLOEXEC);
      TEST_PCHECK(mfd >= 0);
      TEST_PCHECK(write(mfd, "contents", 8) == 8);
      ApplyFsPolicyDenyingAll(kTruncate);
      _exit(op.second("/proc/self/fd/" + std::to_string(mfd)));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
        << "exit status " << status;
  }

  // An eventfd is not a regular file, so truncate(2) through
  // /proc/self/fd/<eventfd> fails with EINVAL, with or without a domain.
  for (bool apply_domain : {false, true}) {
    SCOPED_TRACE(apply_domain ? "ProcSelfFdEventfdWithDomain"
                              : "ProcSelfFdEventfdNoDomain");
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      int efd = eventfd(0, EFD_CLOEXEC);
      TEST_PCHECK(efd >= 0);
      if (apply_domain) {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      _exit(truncate_path("/proc/self/fd/" + std::to_string(efd)));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EINVAL)
        << "exit status " << status;
  }

  // /proc/self/fd/<unlinked> still checks Landlock TRUNCATE on the unlinked
  // regular file.
  for (bool use_open_trunc : {false, true}) {
    SCOPED_TRACE(use_open_trunc ? "ProcSelfFdUnlinkedOpenTrunc"
                                : "ProcSelfFdUnlinkedTruncate");
    TruncateTree unlinked_tree;
    const std::string uf = unlinked_tree.Path("a/f");
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      int fd = open(uf.c_str(), O_WRONLY | O_CLOEXEC);
      TEST_PCHECK(fd >= 0);
      TEST_PCHECK(unlink(uf.c_str()) == 0);
      ApplyFsPolicyDenyingAll(kTruncate);
      const std::string p = "/proc/self/fd/" + std::to_string(fd);
      _exit(use_open_trunc ? open_trunc(p) : truncate_path(p));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EACCES)
        << "exit status " << status;
  }

  // /proc/self/comm is a writable regular file in procfs (kernfs), so
  // truncate(2), O_TRUNC and ftruncate(2) through a file description opened
  // under the domain are checked against TRUNCATE.
  const std::pair<const char*, std::function<int(const std::string&)>>
      comm_ops[] = {{"Truncate", truncate_path},
                    {"OpenTrunc", open_trunc},
                    {"ReopenFtruncate", reopen_ftruncate}};
  for (const auto& op : comm_ops) {
    SCOPED_TRACE(std::string("ProcSelfComm") + op.first + "Denied");
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      ApplyFsPolicyDenyingAll(kTruncate);
      _exit(op.second("/proc/self/comm"));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EACCES)
        << "exit status " << status;
  }

  // A namespace file cannot be changed, so truncate(2) fails with EPERM
  // before the Landlock check, and a procfs directory fails with EISDIR.
  const std::pair<const char*, int> proc_paths[] = {
      {"/proc/self/ns/mnt", EPERM}, {"/proc/self", EISDIR}};
  for (const auto& pp : proc_paths) {
    for (bool apply_domain : {false, true}) {
      SCOPED_TRACE(std::string(pp.first) +
                   (apply_domain ? " WithDomain" : " NoDomain"));
      int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
        if (apply_domain) {
          ApplyFsPolicyDenyingAll(kTruncate);
        }
        _exit(truncate_path(pp.first));
      }));
      EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == pp.second)
          << "exit status " << status << ", want " << StatusName(pp.second);
    }
  }
}

// ErrnoInChild runs op in a child process, after the child restricts itself
// with a ruleset that handles `handled` and has no rule, if handled is not 0.
// op returns 0 or an errno value, which ErrnoInChild returns. ErrnoInChild
// returns -1 if the child does not exit normally.
int ErrnoInChild(uint64_t handled, const std::function<int()>& op) {
  const PosixErrorOr<int> status = InSaveSafeChild([&] {
    if (handled != 0) {
      ApplyFsPolicyDenyingAll(handled);
    }
    _exit(op());
  });
  if (!status.ok() || !WIFEXITED(status.ValueOrDie())) {
    return -1;
  }
  return WEXITSTATUS(status.ValueOrDie());
}

// A namespace file cannot be modified by anyone. Truncating it, opening it
// for writing and checking it for write access fail with EPERM, also when the
// caller's Landlock domain would deny the access: the EPERM comes first.
TEST(LandlockV3Test, NamespaceFileFailsWithEpermBeforeLandlock) {
  SKIP_IF(LandlockAbiVersion() < 3);
  const char* const ns = "/proc/self/ns/net";
  auto do_truncate = [ns] { return truncate(ns, 0) == 0 ? 0 : errno; };
  auto do_open_wr = [ns] { return OpenErrno(ns, O_WRONLY); };
  auto do_open_rdwr = [ns] { return OpenErrno(ns, O_RDWR); };
  auto do_open_trunc = [ns] { return OpenErrno(ns, O_RDONLY | O_TRUNC); };
  auto do_open_rd = [ns] { return OpenErrno(ns, O_RDONLY); };
  auto do_access_w = [ns] { return access(ns, W_OK) == 0 ? 0 : errno; };
  auto do_access_r = [ns] { return access(ns, R_OK) == 0 ? 0 : errno; };

  // Without a domain.
  EXPECT_EQ(ErrnoInChild(0, do_truncate), EPERM);
  EXPECT_EQ(ErrnoInChild(0, do_open_wr), EPERM);
  EXPECT_EQ(ErrnoInChild(0, do_open_rdwr), EPERM);
  EXPECT_EQ(ErrnoInChild(0, do_open_trunc), EPERM);
  EXPECT_EQ(ErrnoInChild(0, do_open_rd), 0);
  EXPECT_EQ(ErrnoInChild(0, do_access_w), EPERM);
  EXPECT_EQ(ErrnoInChild(0, do_access_r), 0);

  // With a domain that denies the access as well.
  EXPECT_EQ(ErrnoInChild(kTruncate, do_truncate), EPERM);
  EXPECT_EQ(ErrnoInChild(kWriteFile, do_open_wr), EPERM);
  EXPECT_EQ(ErrnoInChild(kReadFile | kWriteFile, do_open_rdwr), EPERM);
  EXPECT_EQ(ErrnoInChild(kTruncate | kWriteFile, do_open_trunc), EPERM);
  EXPECT_EQ(ErrnoInChild(kWriteFile, do_access_w), EPERM);
}

// truncate(2) of a regular file of a synthetic filesystem that the caller may
// not write fails with EACCES, like for any other file, whether or not the
// caller's Landlock domain grants LANDLOCK_ACCESS_FS_TRUNCATE on it.
TEST(LandlockV3Test, TruncateOfReadOnlySyntheticFileFailsWithEacces) {
  SKIP_IF(LandlockAbiVersion() < 3);
  const char* const path = "/proc/self/status";
  struct stat st;
  ASSERT_THAT(stat(path, &st), SyscallSucceeds());
  ASSERT_EQ(st.st_mode & 0222, 0);
  auto do_truncate = [path] {
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
    return truncate(path, 0) == 0 ? 0 : errno;
  };
  EXPECT_EQ(ErrnoInChild(0, do_truncate), EACCES);
  EXPECT_EQ(ErrnoInChild(kTruncate, do_truncate), EACCES);
  const PosixErrorOr<int> status = InSaveSafeChild([&] {
    ApplyFsPolicy(kTruncate, "/proc", kTruncate);
    _exit(do_truncate());
  });
  ASSERT_NO_ERRNO(status);
  EXPECT_TRUE(WIFEXITED(status.ValueOrDie()) &&
              WEXITSTATUS(status.ValueOrDie()) == EACCES)
      << "exit status " << status.ValueOrDie();
}

// ftruncate(2) of an O_PATH file description fails with EBADF, with or
// without a domain.
TEST(LandlockV3Test, FtruncateOfOPathFile) {
  SKIP_IF(LandlockAbiVersion() < 3);
  TruncateTree tree;
  const std::string file = tree.Path("a/f");
  for (bool apply_domain : {false, true}) {
    SCOPED_TRACE(apply_domain ? "WithDomain" : "NoDomain");
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      if (apply_domain) {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      int fd = open(file.c_str(), O_PATH | O_CLOEXEC);
      TEST_PCHECK(fd >= 0);
      _exit(ftruncate(fd, 0) == 0 ? 0 : errno);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EBADF)
        << "exit status " << status;
  }
}

// A file opened with O_TMPFILE gets the right to truncate from its directory,
// like any other new file.
TEST(LandlockV3Test, FtruncateOfTmpfile) {
  SKIP_IF(LandlockAbiVersion() < 3);
  TruncateTree tree;
  const std::string a = tree.Path("a");
  for (bool granted : {false, true}) {
    SCOPED_TRACE(granted ? "Granted" : "Denied");
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      if (granted) {
        ApplyFsPolicy(kTruncate, a, kTruncate);
      } else {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      int fd = open(a.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0644);
      if (fd < 0) {
        _exit(errno == EOPNOTSUPP || errno == EISDIR ? kUnsupported : errno);
      }
      _exit(ftruncate(fd, 0) == 0 ? 0 : errno);
    }));
    // gVisor supports O_TMPFILE on neither tmpfs nor gofer mounts.
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    const int want = granted ? 0 : EACCES;
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == want)
        << "exit status " << status << ", want " << StatusName(want);
  }
}

// A file being executed fails truncate(2) with ETXTBSY before the Landlock
// check of TRUNCATE, and O_RDONLY|O_TRUNC fails with ETXTBSY between the
// Landlock checks of READ_FILE and of TRUNCATE.
TEST(LandlockV3Test, TruncateOfRunningExecutable) {
  SKIP_IF(LandlockAbiVersion() < 3);
  // gVisor's FUSE implementation cannot execute files.
  SKIP_IF(IsRunningOnGvisor() && OnFuseMount());
  const std::string blob =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(RunfilePath(kEtxtbsyWorkload)));
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath binary = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(dir.path(), blob, 0755));
  const std::string path = binary.path();
  const std::string dir_path = dir.path();

  int fds[2];
  ASSERT_THAT(pipe(fds), SyscallSucceeds());
  FileDescriptor rd(fds[0]);
  FileDescriptor wr(fds[1]);
  pid_t child;
  int execve_errno;
  const int wfd = wr.get();
  Cleanup kill_child = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
      path, {path}, {}, [wfd] { dup2(wfd, STDOUT_FILENO); }, &child,
      &execve_errno));
  ASSERT_EQ(execve_errno, 0);
  wr.reset();
  char c;
  ASSERT_THAT(RetryEINTR(read)(rd.get(), &c, 1), SyscallSucceedsWithValue(1));

  struct Case {
    const char* name;
    uint64_t handled;
    uint64_t granted;
    bool use_truncate;
    int open_flags;
    int want;
  };
  const Case cases[] = {
      {"TruncateWithoutRight", kTruncate, 0, true, 0, ETXTBSY},
      {"OpenReadOnlyTruncWithoutTruncateRight", kTruncate | kReadFile,
       kReadFile, false, O_RDONLY | O_TRUNC, ETXTBSY},
      {"OpenReadOnlyTruncWithoutReadRight", kTruncate | kReadFile, 0, false,
       O_RDONLY | O_TRUNC, EACCES},
      {"OpenWriteOnlyTruncWithoutRights", kTruncate | kWriteFile, 0, false,
       O_WRONLY | O_TRUNC, ETXTBSY},
      {"OpenAccessMode3TruncWithoutRights", kTruncate | kReadFile | kWriteFile,
       0, false, O_ACCMODE | O_TRUNC, ETXTBSY},
  };
  for (const Case& tc : cases) {
    SCOPED_TRACE(tc.name);
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      int fd = CreateRuleset(tc.handled);
      if (tc.granted != 0) {
        AddPathRule(fd, dir_path, tc.granted);
      }
      EnforceOrDie(fd);
      if (tc.use_truncate) {
        _exit(truncate(path.c_str(), 0) == 0 ? 0 : errno);
      }
      int file = open(path.c_str(), tc.open_flags | O_CLOEXEC);
      _exit(file >= 0 ? 0 : errno);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == tc.want)
        << "exit status " << status << ", want " << StatusName(tc.want);
  }

  // Without write permission, truncate(2) fails with EACCES before ETXTBSY.
  ASSERT_THAT(chmod(path.c_str(), 0555), SyscallSucceeds());
  for (bool apply_domain : {false, true}) {
    SCOPED_TRACE(apply_domain ? "TruncateWithoutWritePermissionWithDomain"
                              : "TruncateWithoutWritePermissionNoDomain");
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
      if (apply_domain) {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      _exit(truncate(path.c_str(), 0) == 0 ? 0 : errno);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EACCES)
        << "exit status " << status;
  }
}

// A read-only mount fails a truncation with EROFS after file-type (EISDIR,
// EINVAL) and DAC write permission (EACCES) checks, and before ETXTBSY,
// Landlock TRUNCATE, and RLIMIT_FSIZE. Linux 6.8 checks the read-only mount
// before DAC write permission.
TEST(LandlockV3Test, TruncateOnReadOnlyMount) {
  SKIP_IF(LandlockAbiVersion() < 3);
  SKIP_IF(!CanUnshareMountNamespace());
  TruncateTree tree;
  const std::string a = tree.Path("a");
  const std::string file = tree.Path("a/f");
  const std::string subdir = JoinPath(a, "sub");
  const std::string fifo = JoinPath(a, "fifo");
  ASSERT_THAT(mkdir(subdir.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkfifo(fifo.c_str(), 0644), SyscallSucceeds());
  auto cleanup_ro = Cleanup([&] {
    unlink(fifo.c_str());
    rmdir(subdir.c_str());
  });

  struct Case {
    const char* name;
    std::function<int()> fn;
    int want;
  };
  const Case cases[] = {
      {"Truncate", [&] { return truncate(file.c_str(), 0) == 0 ? 0 : errno; },
       EROFS},
      {"OpenWriteOnlyTrunc",
       [&] { return OpenErrno(file, O_WRONLY | O_TRUNC); }, EROFS},
      {"OpenReadOnlyTrunc", [&] { return OpenErrno(file, O_RDONLY | O_TRUNC); },
       EROFS},
      {"TruncateDir",
       [&] { return truncate(subdir.c_str(), 0) == 0 ? 0 : errno; }, EISDIR},
      {"TruncateFifo",
       [&] { return truncate(fifo.c_str(), 0) == 0 ? 0 : errno; }, EINVAL},
  };
  for (bool on_tmpfs : {false, true}) {
    for (bool apply_domain : {false, true}) {
      for (const Case& c : cases) {
        SCOPED_TRACE(std::string(c.name) + (on_tmpfs ? "OnTmpfs" : "") +
                     (apply_domain ? "WithDomain" : "NoDomain"));
        int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
          TEST_PCHECK(UnshareMountNamespace() == 0);
          if (on_tmpfs) {
            TEST_PCHECK(mount("tmpfs", a.c_str(), "tmpfs", 0, nullptr) == 0);
            int fd = open(file.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            TEST_PCHECK(fd >= 0);
            TEST_PCHECK(write(fd, "contents", 8) == 8);
            close(fd);
            TEST_PCHECK(mkdir(subdir.c_str(), 0755) == 0);
            TEST_PCHECK(mkfifo(fifo.c_str(), 0644) == 0);
          }
          TEST_PCHECK(mount(a.c_str(), a.c_str(), nullptr, MS_BIND, nullptr) ==
                      0);
          TEST_PCHECK(BindRemountReadOnly(a) == 0);
          if (apply_domain) {
            ApplyFsPolicyDenyingAll(kTruncate);
          }
          _exit(c.fn());
        }));
        EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
            << "exit status " << status << ", want " << StatusName(c.want);
      }
    }
  }

  // On a read-only bind mount, DAC write permission (EACCES) precedes EROFS.
  // Linux 6.8 fails with EROFS instead.
  for (bool on_tmpfs : {false, true}) {
    for (bool apply_domain : {false, true}) {
      SCOPED_TRACE(std::string("Mode0444") + (on_tmpfs ? "OnTmpfs" : "") +
                   (apply_domain ? "WithDomain" : "NoDomain"));
      const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
      const std::string f = JoinPath(dir.path(), "rofile");
      int fd = open(f.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      ASSERT_THAT(fd, SyscallSucceeds());
      ASSERT_THAT(write(fd, "contents", 8), SyscallSucceedsWithValue(8));
      close(fd);
      ASSERT_THAT(chmod(f.c_str(), 0444), SyscallSucceeds());
      auto restore = Cleanup([&] { chmod(f.c_str(), 0644); });
      int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
        TEST_PCHECK(UnshareMountNamespace() == 0);
        if (on_tmpfs) {
          TEST_PCHECK(mount("tmpfs", dir.path().c_str(), "tmpfs", 0, nullptr) ==
                      0);
          int tfd = open(f.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(tfd >= 0);
          TEST_PCHECK(write(tfd, "contents", 8) == 8);
          close(tfd);
          TEST_PCHECK(chmod(f.c_str(), 0444) == 0);
        }
        TEST_PCHECK(mount(dir.path().c_str(), dir.path().c_str(), nullptr,
                          MS_BIND, nullptr) == 0);
        TEST_PCHECK(BindRemountReadOnly(dir.path()) == 0);
        TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
        if (apply_domain) {
          ApplyFsPolicyDenyingAll(kTruncate);
        }
        _exit(truncate(f.c_str(), 0) == 0 ? 0 : errno);
      }));
      ASSERT_TRUE(WIFEXITED(status)) << "exit status " << status;
      if (IsRunningOnGvisor()) {
        EXPECT_EQ(WEXITSTATUS(status), EACCES)
            << "exit status " << status << ", want " << StatusName(EACCES);
      } else {
        EXPECT_THAT(WEXITSTATUS(status), ::testing::AnyOf(EACCES, EROFS))
            << "exit status " << status;
      }
    }
  }

  // On a read-only bind mount, EROFS precedes ETXTBSY for a running executable.
  if (!(IsRunningOnGvisor() && OnFuseMount())) {
    const std::string blob =
        ASSERT_NO_ERRNO_AND_VALUE(GetContents(RunfilePath(kEtxtbsyWorkload)));
    const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const TempPath binary = ASSERT_NO_ERRNO_AND_VALUE(
        TempPath::CreateFileWith(dir.path(), blob, 0755));
    const std::string path = binary.path();
    int fds[2];
    ASSERT_THAT(pipe(fds), SyscallSucceeds());
    FileDescriptor rd(fds[0]), wr(fds[1]);
    pid_t child;
    int execve_errno;
    const int wfd = wr.get();
    Cleanup kill_child = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
        path, {path}, {}, [wfd] { dup2(wfd, STDOUT_FILENO); }, &child,
        &execve_errno));
    ASSERT_EQ(execve_errno, 0);
    wr.reset();
    char ready;
    ASSERT_THAT(RetryEINTR(read)(rd.get(), &ready, 1),
                SyscallSucceedsWithValue(1));

    for (bool apply_domain : {false, true}) {
      SCOPED_TRACE(std::string("RunningExecOnRoBind") +
                   (apply_domain ? "WithDomain" : "NoDomain"));
      int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
        TEST_PCHECK(UnshareMountNamespace() == 0);
        TEST_PCHECK(mount(dir.path().c_str(), dir.path().c_str(), nullptr,
                          MS_BIND, nullptr) == 0);
        TEST_PCHECK(BindRemountReadOnly(dir.path()) == 0);
        if (apply_domain) {
          ApplyFsPolicyDenyingAll(kTruncate);
        }
        _exit(truncate(path.c_str(), 0) == 0 ? 0 : errno);
      }));
      EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EROFS)
          << "exit status " << status;
    }
  }

  // A lower-only overlay is a read-only filesystem: truncation, writable
  // opens, file creation and metadata changes fail with EROFS before
  // permission and Landlock checks, but after file type checks.
  {
    const DisableSave ds;
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string base = root.path();
    const std::string merged = JoinPath(base, "merged");
    auto m = [&](const char* rel) { return JoinPath(merged, rel); };
    struct OverlayCase {
      const char* name;
      std::function<int()> fn;
      int want_no_domain;
      int want_with_domain;
    };
    const OverlayCase overlay_cases[] = {
        {"Truncate",
         [&] { return truncate(m("f").c_str(), 0) == 0 ? 0 : errno; }, EROFS,
         EROFS},
        {"TruncateReadOnlyFile",
         [&] { return truncate(m("ro").c_str(), 0) == 0 ? 0 : errno; }, EROFS,
         EROFS},
        {"TruncateDir",
         [&] { return truncate(m("d").c_str(), 0) == 0 ? 0 : errno; }, EISDIR,
         EISDIR},
        {"TruncateFifo",
         [&] { return truncate(m("fifo").c_str(), 0) == 0 ? 0 : errno; },
         EINVAL, EINVAL},
        {"OpenWriteOnlyTrunc",
         [&] { return OpenErrno(m("f"), O_WRONLY | O_TRUNC); }, EROFS, EROFS},
        {"OpenReadOnlyTrunc",
         [&] { return OpenErrno(m("f"), O_RDONLY | O_TRUNC); }, EROFS, EROFS},
        {"OpenWriteOnly", [&] { return OpenErrno(m("f"), O_WRONLY); }, EROFS,
         EROFS},
        {"OpenWriteOnlyReadOnlyFile",
         [&] { return OpenErrno(m("ro"), O_WRONLY); }, EROFS, EROFS},
        {"OpenReadOnly", [&] { return OpenErrno(m("f"), O_RDONLY); }, 0,
         EACCES},
        {"OpenCreateWriteOnly",
         [&] { return OpenErrno(m("new"), O_CREAT | O_WRONLY); }, EROFS, EROFS},
        {"OpenCreateReadOnly",
         [&] { return OpenErrno(m("new"), O_CREAT | O_RDONLY); }, EROFS, EROFS},
        {"Chmod", [&] { return chmod(m("f").c_str(), 0600) == 0 ? 0 : errno; },
         EROFS, EROFS},
        {"ChownToSameOwner",
         [&] { return chown(m("f").c_str(), -1, -1) == 0 ? 0 : errno; }, EROFS,
         EROFS},
        {"Utimes",
         [&] {
           return utimensat(AT_FDCWD, m("f").c_str(), nullptr, 0) == 0 ? 0
                                                                       : errno;
         },
         EROFS, EROFS},
    };
    for (bool apply_domain : {false, true}) {
      for (const OverlayCase& c : overlay_cases) {
        SCOPED_TRACE(std::string("LowerOnlyOverlay") + c.name +
                     (apply_domain ? "WithDomain" : "NoDomain"));
        int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
          TEST_PCHECK(UnshareMountNamespace() == 0);
          TEST_PCHECK(mount("tmpfs", base.c_str(), "tmpfs", 0, nullptr) == 0);
          const std::string l1 = JoinPath(base, "l1");
          const std::string l2 = JoinPath(base, "l2");
          for (const std::string& d : {l1, l2, merged, JoinPath(l1, "d")}) {
            TEST_PCHECK(mkdir(d.c_str(), 0755) == 0);
          }
          int fd = open(JoinPath(l1, "f").c_str(),
                        O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(fd >= 0);
          TEST_PCHECK(write(fd, "contents", 8) == 8);
          close(fd);
          fd = open(JoinPath(l2, "ro").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC,
                    0444);
          TEST_PCHECK(fd >= 0);
          close(fd);
          TEST_PCHECK(mkfifo(JoinPath(l1, "fifo").c_str(), 0644) == 0);
          const std::string opts = "lowerdir=" + l1 + ":" + l2;
          if (mount("overlay", merged.c_str(), "overlay", 0, opts.c_str()) !=
              0) {
            _exit(kUnsupported);
          }
          if (apply_domain) {
            // Without CAP_DAC_OVERRIDE, write permission on ro is denied.
            TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
            TEST_CHECK_NO_ERRNO(SetCapability(CAP_FOWNER, false));
            ApplyFsPolicyDenyingAll(kFsAccessV3);
          }
          _exit(c.fn());
        }));
        SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
        const int want = apply_domain ? c.want_with_domain : c.want_no_domain;
        EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == want)
            << "exit status " << status << ", want " << StatusName(want);
      }
    }
  }
}

// TRUNCATE is a right of files, so a file, directory, or symlink moved or
// linked into another directory must not gain it.
TEST(LandlockV3Test, ReparentGainingTruncate) {
  SKIP_IF(LandlockAbiVersion() < 3);
  constexpr uint64_t kMove = kRefer | kMakeReg | kRemoveFile;
  constexpr uint64_t kMoveDir = kRefer | kMakeDir | kRemoveDir;
  constexpr uint64_t kMoveSym = kRefer | kMakeSym | kRemoveFile;
  enum class MoveOp { kRename, kLink, kExchange };
  struct Case {
    const char* name;
    std::vector<Layer> layers;
    MoveOp op;
    const char* from;
    const char* to;
    int want;
  };
  const Case cases[] = {
      {"RenameGainingTruncate",
       {{kMove | kTruncate, {{"a", kMove}, {"b", kMove | kTruncate}}}},
       MoveOp::kRename,
       "a/f",
       "b/f",
       EXDEV},
      {"LinkGainingTruncate",
       {{kMove | kTruncate, {{"a", kMove}, {"b", kMove | kTruncate}}}},
       MoveOp::kLink,
       "a/f",
       "b/f",
       EXDEV},
      {"RenameLosingTruncate",
       {{kMove | kTruncate, {{"a", kMove | kTruncate}, {"b", kMove}}}},
       MoveOp::kRename,
       "a/f",
       "b/f",
       0},
      {"RenameWithRuleOnFile",
       {{kMove | kTruncate,
         {{"a", kMove}, {"b", kMove | kTruncate}, {"a/f", kTruncate}}}},
       MoveOp::kRename,
       "a/f",
       "b/f",
       0},
      {"RenameWithV2Ruleset",
       {{kMove, {{"a", kMove}, {"b", kMove}}}},
       MoveOp::kRename,
       "a/f",
       "b/f",
       0},
      {"RenameDirGainingTruncate",
       {{kMoveDir | kTruncate, {{"a", kMoveDir}, {"b", kMoveDir | kTruncate}}}},
       MoveOp::kRename,
       "a/sub",
       "b/sub",
       EXDEV},
      {"RenameDirLosingTruncate",
       {{kMoveDir | kTruncate, {{"a", kMoveDir | kTruncate}, {"b", kMoveDir}}}},
       MoveOp::kRename,
       "a/sub",
       "b/sub",
       0},
      {"RenameSymlinkGainingTruncate",
       {{kMoveSym | kTruncate, {{"a", kMoveSym}, {"b", kMoveSym | kTruncate}}}},
       MoveOp::kRename,
       "a/s",
       "b/s",
       EXDEV},
      {"ExchangeRenamedGainingTruncate",
       {{kMove | kTruncate, {{"a", kMove}, {"b", kMove | kTruncate}}}},
       MoveOp::kExchange,
       "a/f",
       "b/g",
       EXDEV},
      {"ExchangeReplacedGainingTruncate",
       {{kMove | kTruncate, {{"a", kMove | kTruncate}, {"b", kMove}}}},
       MoveOp::kExchange,
       "a/f",
       "b/g",
       EXDEV},
      {"LayeredSecondLayerGainingTruncate",
       {{kMove | kTruncate, {{".", kMove | kTruncate}}},
        {kMove | kTruncate, {{"a", kMove}, {"b", kMove | kTruncate}}}},
       MoveOp::kRename,
       "a/f",
       "b/f",
       EXDEV},
  };
  for (const Case& c : cases) {
    if (c.op == MoveOp::kExchange && !RenameExchangeSupported()) {
      continue;
    }
    SCOPED_TRACE(c.name);
    TruncateTree tree;
    ASSERT_THAT(mkdir(tree.Path("a/sub").c_str(), 0755), SyscallSucceeds());
    auto cleanup_sub = Cleanup([&] {
      rmdir(tree.Path("a/sub").c_str());
      rmdir(tree.Path("b/sub").c_str());
      unlink(tree.Path("b/s").c_str());
    });
    const std::string from = tree.Path(c.from);
    const std::string to = tree.Path(c.to);
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      EnforceLayers(tree, c.layers);
      int rc = -1;
      switch (c.op) {
        case MoveOp::kRename:
          rc = rename(from.c_str(), to.c_str());
          break;
        case MoveOp::kLink:
          rc = link(from.c_str(), to.c_str());
          break;
        case MoveOp::kExchange:
          rc = syscall(SYS_renameat2, AT_FDCWD, from.c_str(), AT_FDCWD,
                       to.c_str(), RENAME_EXCHANGE);
          break;
      }
      _exit(rc == 0 ? 0 : errno);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "exit status " << status << ", want " << StatusName(c.want);
  }

  // A rule granting TRUNCATE on the topmost directory of the walk does not
  // prevent gaining TRUNCATE from a rule on the destination parent.
  if (CanUnshareMountNamespace()) {
    SCOPED_TRACE("RuleOnTopmostDirectoryDoesNotPreventGain");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string base = root.path();
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      TEST_PCHECK(UnshareMountNamespace() == 0);
      TEST_PCHECK(mount("tmpfs", base.c_str(), "tmpfs", 0, nullptr) == 0);
      const std::string a = JoinPath(base, "a");
      const std::string b = JoinPath(base, "b");
      TEST_PCHECK(mkdir(a.c_str(), 0755) == 0);
      TEST_PCHECK(mkdir(b.c_str(), 0755) == 0);
      int fd =
          open(JoinPath(a, "f").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      TEST_PCHECK(fd >= 0);
      close(fd);
      int rfd = CreateRuleset(kMove | kTruncate | kReadFile);
      // Grant TRUNCATE (but not all handled rights) on the namespace root,
      // and TRUNCATE on b; moving a/f -> b/f still gains TRUNCATE.
      AddPathRule(rfd, "/", kMove | kTruncate);
      AddPathRule(rfd, b, kTruncate);
      EnforceOrDie(rfd);
      _exit(rename(JoinPath(a, "f").c_str(), JoinPath(b, "f").c_str()) == 0
                ? 0
                : errno);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EXDEV)
        << "exit status " << status;
  }
}

// An overlay checks the domain of its creator when it opens its layer files,
// but never checks TRUNCATE against it: truncating a file through the overlay
// needs only the TRUNCATE right of the caller.
TEST(LandlockV3Test, OverlayDoesNotCheckTruncateOfCreator) {
  SKIP_IF(LandlockAbiVersion() < 3);
  SKIP_IF(!CanUnshareMountNamespace());
  const DisableSave ds;
  struct Case {
    const char* name;
    // Truncates file name through the overlay, whose root is the working
    // directory.
    std::function<int(const char*)> fn;
  };
  auto truncate_name = [](const char* name) {
    return truncate(name, 0) == 0 ? 0 : errno;
  };
  auto open_trunc = [](const char* name) {
    return OpenErrno(name, O_WRONLY | O_TRUNC);
  };
  auto ftruncate_name = [](const char* name) {
    int fd = open(name, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
      return kOpenFailed;
    }
    return ftruncate(fd, 0) == 0 ? 0 : errno;
  };
  const Case cases[] = {
      {"Truncate", truncate_name},
      {"OpenTrunc", open_trunc},
      {"Ftruncate", ftruncate_name},
  };
  for (const Case& c : cases) {
    for (const char* name : {"upper_file", "lower_file"}) {
      SCOPED_TRACE(std::string(c.name) + " " + name);
      const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
      const std::string root_path = root.path();
      int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
        TEST_PCHECK(UnshareMountNamespace() == 0);
        TEST_PCHECK(mount("tmpfs", root_path.c_str(), "tmpfs", 0, nullptr) ==
                    0);
        const std::string lower = JoinPath(root_path, "lower");
        const std::string upper = JoinPath(root_path, "upper");
        const std::string work = JoinPath(root_path, "work");
        for (const std::string& dir : {lower, upper, work}) {
          TEST_PCHECK(mkdir(dir.c_str(), 0755) == 0);
        }
        for (const std::string& file :
             {JoinPath(lower, "lower_file"), JoinPath(upper, "upper_file")}) {
          int fd = open(file.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
          TEST_PCHECK(fd >= 0);
          TEST_PCHECK(write(fd, "contents", 8) == 8);
          close(fd);
        }
        int sv[2];
        TEST_PCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) ==
                    0);
        // The creator has a domain that handles TRUNCATE and grants it
        // nowhere, and sends the overlay to this process, which has none.
        const pid_t creator = fork();
        TEST_PCHECK(creator >= 0);
        if (creator == 0) {
          ApplyFsPolicyDenyingAll(kTruncate);
          int fs_fd = syscall(SYS_fsopen, "overlay", 0);
          if (fs_fd < 0 ||
              syscall(SYS_fsconfig, fs_fd, FSCONFIG_SET_STRING, "lowerdir",
                      lower.c_str(), 0) != 0 ||
              syscall(SYS_fsconfig, fs_fd, FSCONFIG_SET_STRING, "upperdir",
                      upper.c_str(), 0) != 0 ||
              syscall(SYS_fsconfig, fs_fd, FSCONFIG_SET_STRING, "workdir",
                      work.c_str(), 0) != 0 ||
              syscall(SYS_fsconfig, fs_fd, FSCONFIG_CMD_CREATE, nullptr,
                      nullptr, 0) != 0) {
            _exit(kUnsupported);
          }
          int mfd = syscall(SYS_fsmount, fs_fd, 0, 0);
          TEST_PCHECK(mfd >= 0);
          SendFD(sv[1], mfd);
          _exit(0);
        }
        int creator_status;
        TEST_PCHECK(RetryEINTR(waitpid)(creator, &creator_status, 0) ==
                    creator);
        if (!WIFEXITED(creator_status) || WEXITSTATUS(creator_status) != 0) {
          _exit(WIFEXITED(creator_status) ? WEXITSTATUS(creator_status)
                                          : kSetup);
        }
        PosixErrorOr<FileDescriptor> mfd = RecvFD(sv[0]);
        TEST_CHECK(mfd.ok());
        TEST_PCHECK(fchdir(mfd.ValueOrDie().get()) == 0);
        _exit(c.fn(name));
      }));
      SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
      EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
          << "exit status " << status;
    }
  }
}

volatile sig_atomic_t g_sigxfsz_count = 0;

void SigxfszHandler(int) { g_sigxfsz_count = g_sigxfsz_count + 1; }

// Landlock TRUNCATE (EACCES) and read-only mounts (EROFS) precede RLIMIT_FSIZE
// (SIGXFSZ + EFBIG) for both truncate(2) and ftruncate(2).
TEST(LandlockV3Test, TruncateExceedingRlimitFsize) {
  SKIP_IF(LandlockAbiVersion() < 3);
  const bool can_unshare = CanUnshareMountNamespace();
  for (bool on_tmpfs : {false, true}) {
    if (on_tmpfs && !can_unshare) {
      continue;
    }
    for (bool use_ftruncate : {false, true}) {
      for (bool grant_truncate : {false, true}) {
        for (bool catch_sig : {false, true}) {
          SCOPED_TRACE(std::string(use_ftruncate ? "Ftruncate" : "Truncate") +
                       (grant_truncate ? "Granted" : "Denied") +
                       (catch_sig ? "CaughtSig" : "DefaultSig") +
                       (on_tmpfs ? "OnTmpfs" : ""));
          TruncateTree tree;
          const std::string a = tree.Path("a");
          const std::string file = tree.Path("a/f");
          int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
            if (on_tmpfs) {
              TEST_PCHECK(UnshareMountNamespace() == 0);
              TEST_PCHECK(mount("tmpfs", a.c_str(), "tmpfs", 0, nullptr) == 0);
              int fd = open(file.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
              TEST_PCHECK(fd >= 0);
              TEST_PCHECK(write(fd, "contents", 8) == 8);
              close(fd);
            }
            if (catch_sig) {
              g_sigxfsz_count = 0;
              struct sigaction sa = {};
              sa.sa_handler = SigxfszHandler;
              TEST_PCHECK(sigaction(SIGXFSZ, &sa, nullptr) == 0);
            } else {
              TEST_PCHECK(signal(SIGXFSZ, SIG_DFL) != SIG_ERR);
            }
            rlimit rl = {100, 100};
            TEST_PCHECK(setrlimit(RLIMIT_FSIZE, &rl) == 0);
            if (grant_truncate) {
              ApplyFsPolicy(kTruncate, a, kTruncate);
            } else {
              ApplyFsPolicyDenyingAll(kTruncate);
            }
            int rc = -1;
            if (use_ftruncate) {
              int fd = open(file.c_str(), O_WRONLY | O_CLOEXEC);
              TEST_PCHECK(fd >= 0);
              rc = ftruncate(fd, 200);
            } else {
              rc = truncate(file.c_str(), 200);
            }
            int err = rc == 0 ? 0 : errno;
            if (catch_sig) {
              int want_sig = grant_truncate ? 1 : 0;
              if (g_sigxfsz_count != want_sig) {
                _exit(kOther);
              }
            }
            _exit(err);
          }));
          if (!grant_truncate) {
            EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EACCES)
                << "exit status " << status;
          } else if (catch_sig) {
            EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EFBIG)
                << "exit status " << status;
          } else {
            EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGXFSZ)
                << "exit status " << status;
          }
          if (!on_tmpfs) {
            EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(file)), "contents");
          }
        }
      }
    }

    // On a read-only mount, EROFS precedes RLIMIT_FSIZE (no SIGXFSZ).
    if (can_unshare) {
      for (bool apply_domain : {false, true}) {
        SCOPED_TRACE(std::string("ReadOnlyMountBeforeRlimit") +
                     (apply_domain ? "WithDomain" : "NoDomain") +
                     (on_tmpfs ? "OnTmpfs" : ""));
        TruncateTree tree;
        const std::string a = tree.Path("a");
        const std::string file = tree.Path("a/f");
        int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
          TEST_PCHECK(UnshareMountNamespace() == 0);
          if (on_tmpfs) {
            TEST_PCHECK(mount("tmpfs", a.c_str(), "tmpfs", 0, nullptr) == 0);
            int fd = open(file.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            TEST_PCHECK(fd >= 0);
            TEST_PCHECK(write(fd, "contents", 8) == 8);
            close(fd);
          }
          TEST_PCHECK(mount(a.c_str(), a.c_str(), nullptr, MS_BIND, nullptr) ==
                      0);
          TEST_PCHECK(BindRemountReadOnly(a) == 0);
          TEST_PCHECK(signal(SIGXFSZ, SIG_DFL) != SIG_ERR);
          rlimit rl = {100, 100};
          TEST_PCHECK(setrlimit(RLIMIT_FSIZE, &rl) == 0);
          if (apply_domain) {
            ApplyFsPolicyDenyingAll(kTruncate);
          }
          _exit(truncate(file.c_str(), 200) == 0 ? 0 : errno);
        }));
        EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EROFS)
            << "exit status " << status;
      }
    }
  }
}

// Non-EROFS TRUNCATE paths on a mounted tmpfs (truncate, open(O_TRUNC), creat,
// ftruncate, and ETXTBSY).
TEST(LandlockV3Test, TruncateOnTmpfs) {
  SKIP_IF(LandlockAbiVersion() < 3);
  SKIP_IF(!CanUnshareMountNamespace());
  struct Case {
    const char* name;
    bool grant_truncate;
    Op op;
    const char* rel;
    int flags;
    int want;
  };
  const Case cases[] = {
      {"TruncateDenied", false, Op::kTruncate, "f", 0, EACCES},
      {"TruncateGranted", true, Op::kTruncate, "f", 0, 0},
      {"OpenWrOnlyTruncDenied", false, Op::kOpen, "f", O_WRONLY | O_TRUNC,
       EACCES},
      {"OpenRdOnlyTruncDenied", false, Op::kOpen, "f", O_RDONLY | O_TRUNC,
       EACCES},
      {"OpenAccMode3TruncDenied", false, Op::kOpen, "f", O_ACCMODE | O_TRUNC,
       EACCES},
      {"OpenTruncGranted", true, Op::kOpen, "f", O_WRONLY | O_TRUNC, 0},
      {"CreatExistingDenied", false, Op::kCreat, "f", 0, EACCES},
      {"CreatNewDenied", false, Op::kCreat, "new", 0, 0},
      {"FtruncateDenied", false, Op::kFtruncate, "f", O_WRONLY, EACCES},
      {"FtruncateGranted", true, Op::kFtruncate, "f", O_WRONLY, 0},
      {"FtruncateNewDenied", false, Op::kFtruncate, "new", O_WRONLY | O_CREAT,
       EACCES},
      {"FtruncateNewGranted", true, Op::kFtruncate, "new", O_WRONLY | O_CREAT,
       0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string base = root.path();
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      TEST_PCHECK(UnshareMountNamespace() == 0);
      TEST_PCHECK(mount("tmpfs", base.c_str(), "tmpfs", 0, nullptr) == 0);
      const std::string f = JoinPath(base, "f");
      int fd = open(f.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      TEST_PCHECK(fd >= 0);
      TEST_PCHECK(write(fd, "contents", 8) == 8);
      close(fd);
      if (c.grant_truncate) {
        ApplyFsPolicy(kTruncate, base, kTruncate);
      } else {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      TruncateCase tc = {c.name, {}, c.op, c.rel, c.flags, 0, c.want};
      int err = DoOp(tc, JoinPath(base, c.rel));
      if (strcmp(c.rel, "f") == 0) {
        struct stat st = {};
        TEST_PCHECK(stat(f.c_str(), &st) == 0);
        off_t want_size = c.want == 0 ? 0 : 8;
        if (st.st_size != want_size) {
          _exit(kOther);
        }
      }
      _exit(err);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "exit status " << status << ", want " << StatusName(c.want);
  }

  // Running executable on tmpfs fails truncate(2) with ETXTBSY before Landlock.
  {
    SCOPED_TRACE("RunningExecOnTmpfs");
    const std::string blob =
        ASSERT_NO_ERRNO_AND_VALUE(GetContents(RunfilePath(kEtxtbsyWorkload)));
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string base = root.path();
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      TEST_PCHECK(UnshareMountNamespace() == 0);
      TEST_PCHECK(mount("tmpfs", base.c_str(), "tmpfs", 0, nullptr) == 0);
      const std::string bin = JoinPath(base, "workload");
      int fd = open(bin.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0755);
      TEST_PCHECK(fd >= 0);
      size_t off = 0;
      while (off < blob.size()) {
        ssize_t n = write(fd, blob.data() + off, blob.size() - off);
        TEST_PCHECK(n > 0);
        off += static_cast<size_t>(n);
      }
      close(fd);
      int fds[2];
      TEST_PCHECK(pipe(fds) == 0);
      pid_t exec_pid = fork();
      TEST_PCHECK(exec_pid >= 0);
      if (exec_pid == 0) {
        close(fds[0]);
        TEST_PCHECK(dup2(fds[1], STDOUT_FILENO) >= 0);
        close(fds[1]);
        execl(bin.c_str(), bin.c_str(), nullptr);
        _exit(kSetup);
      }
      close(fds[1]);
      char ready;
      TEST_PCHECK(RetryEINTR(read)(fds[0], &ready, 1) == 1);
      close(fds[0]);
      ApplyFsPolicyDenyingAll(kTruncate);
      int err = truncate(bin.c_str(), 0) == 0 ? 0 : errno;
      kill(exec_pid, SIGKILL);
      RetryEINTR(waitpid)(exec_pid, nullptr, 0);
      _exit(err);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == ETXTBSY)
        << "exit status " << status;
  }
}

// Non-regular files return EINVAL for truncate(2)/ftruncate(2) and ignore
// O_TRUNC, and non-truncating metadata/allocation operations are unaffected by
// LANDLOCK_ACCESS_FS_TRUNCATE.
TEST(LandlockV3Test, NonRegularAndNonTruncatingOps) {
  SKIP_IF(LandlockAbiVersion() < 3);
  TruncateTree tree;
  const std::string a = tree.Path("a");
  const std::string fifo = JoinPath(a, "fifo");
  const std::string sock = JoinPath(a, "sock");
  const std::string file = tree.Path("a/f");
  ASSERT_THAT(mkfifo(fifo.c_str(), 0644), SyscallSucceeds());
  auto cleanup = Cleanup([&] {
    unlink(fifo.c_str());
    unlink(sock.c_str());
  });

  // Create Unix socket via relative bind so sun_path stays short.
  int bind_status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
    TEST_PCHECK(chdir(a.c_str()) == 0);
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    TEST_PCHECK(s >= 0);
    sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, "sock", sizeof("sock"));
    TEST_PCHECK(bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    close(s);
    _exit(0);
  }));
  ASSERT_TRUE(WIFEXITED(bind_status) && WEXITSTATUS(bind_status) == 0);

  struct Case {
    const char* name;
    std::function<int()> fn;
    int want;
  };
  const Case cases[] = {
      {"TruncateFifo",
       [&] { return truncate(fifo.c_str(), 0) == 0 ? 0 : errno; }, EINVAL},
      {"TruncateSocket",
       [&] { return truncate(sock.c_str(), 0) == 0 ? 0 : errno; }, EINVAL},
      {"OpenFifoRdWrTrunc",
       [&] {
         // gVisor's FUSE implementation does not support opening FIFOs.
         if (IsRunningOnGvisor() && OnFuseMount()) {
           return static_cast<int>(kUnsupported);
         }
         return OpenErrno(fifo, O_RDWR | O_TRUNC);
       },
       0},
      {"FtruncatePipe",
       [] {
         int p[2];
         TEST_PCHECK(pipe(p) == 0);
         int err = ftruncate(p[1], 0) == 0 ? 0 : errno;
         close(p[0]);
         close(p[1]);
         return err;
       },
       EINVAL},
      {"ChmodUnaffected",
       [&] { return chmod(file.c_str(), 0600) == 0 ? 0 : errno; }, 0},
      {"UtimensatUnaffected",
       [&] {
         struct timespec ts[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
         return utimensat(AT_FDCWD, file.c_str(), ts, 0) == 0 ? 0 : errno;
       },
       0},
      {"FallocateUnaffected",
       [&] {
         int fd = open(file.c_str(), O_WRONLY | O_CLOEXEC);
         if (fd < 0) {
           return kOpenFailed;
         }
         int rc = fallocate(fd, 0, 0, 16);
         int err = rc == 0 ? 0 : errno;
         close(fd);
         if (err == EOPNOTSUPP) {
           return static_cast<int>(kUnsupported);
         }
         return err;
       },
       0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      ApplyFsPolicyDenyingAll(kTruncate);
      _exit(c.fn());
    }));
    if (WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported) {
      continue;
    }
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "exit status " << status << ", want " << StatusName(c.want);
  }
}

// Caller-domain OverlayFS behavior on pre-existing lower-layer files:
//  - TRUNCATE denial does not copy up to upper;
//  - rules on lower/upper layers do not apply through merged;
//  - a rule on merged/f survives copy-up.
TEST(LandlockV3Test, OverlayCallerDomainLowerLayer) {
  SKIP_IF(LandlockAbiVersion() < 3);
  SKIP_IF(!CanUnshareMountNamespace());
  const DisableSave ds;

  auto mount_overlay = [](const std::string& base, std::string* lower,
                          std::string* upper, std::string* merged) -> bool {
    TEST_PCHECK(UnshareMountNamespace() == 0);
    TEST_PCHECK(mount("tmpfs", base.c_str(), "tmpfs", 0, nullptr) == 0);
    *lower = JoinPath(base, "lower");
    *upper = JoinPath(base, "upper");
    const std::string work = JoinPath(base, "work");
    *merged = JoinPath(base, "merged");
    for (const std::string& d : {*lower, *upper, work, *merged}) {
      TEST_PCHECK(mkdir(d.c_str(), 0755) == 0);
    }
    int fd = open(JoinPath(*lower, "f").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC,
                  0644);
    TEST_PCHECK(fd >= 0);
    TEST_PCHECK(write(fd, "contents", 8) == 8);
    close(fd);
    const std::string opts =
        "lowerdir=" + *lower + ",upperdir=" + *upper + ",workdir=" + work;
    return mount("overlay", merged->c_str(), "overlay", 0, opts.c_str()) == 0;
  };

  // Denied truncate(2) does not copy up to upper; denied open(O_WRONLY|O_TRUNC)
  // does not copy up when WRITE_FILE is also denied. When only TRUNCATE is
  // denied on O_WRONLY|O_TRUNC, gVisor checks TRUNCATE before copying up, while
  // Linux overlayfs copies up with zero size during open before failing with
  // EACCES.
  struct DenialCase {
    const char* name;
    bool use_open_trunc;
    uint64_t handled;
    bool require_intact_no_copy_up;
  };
  const DenialCase denial_cases[] = {
      {"TruncateDenialNoCopyUp", false, kTruncate, true},
      {"OpenWriteTruncWriteDeniedNoCopyUp", true, kWriteFile | kTruncate, true},
      {"OpenTruncDenial", true, kTruncate, IsRunningOnGvisor()},
  };
  for (const DenialCase& dc : denial_cases) {
    SCOPED_TRACE(dc.name);
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string base = root.path();
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      std::string lower, upper, merged;
      if (!mount_overlay(base, &lower, &upper, &merged)) {
        _exit(kUnsupported);
      }
      ApplyFsPolicyDenyingAll(dc.handled);
      const std::string mf = JoinPath(merged, "f");
      int err = dc.use_open_trunc ? OpenErrno(mf, O_WRONLY | O_TRUNC)
                                  : (truncate(mf.c_str(), 0) == 0 ? 0 : errno);
      if (err != EACCES) {
        _exit(err);
      }
      if (dc.require_intact_no_copy_up) {
        struct stat st = {};
        if (stat(JoinPath(upper, "f").c_str(), &st) == 0 || errno != ENOENT) {
          _exit(kOther);
        }
        if (stat(mf.c_str(), &st) != 0 || st.st_size != 8) {
          _exit(kOther);
        }
      }
      _exit(EACCES);
    }));
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EACCES)
        << "exit status " << status;
  }

  // Rules on lower or upper layers do not grant TRUNCATE through merged.
  for (bool rule_on_upper : {false, true}) {
    SCOPED_TRACE(rule_on_upper ? "RuleOnUpperDoesNotApply"
                               : "RuleOnLowerDoesNotApply");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string base = root.path();
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      std::string lower, upper, merged;
      if (!mount_overlay(base, &lower, &upper, &merged)) {
        _exit(kUnsupported);
      }
      ApplyFsPolicy(kTruncate, rule_on_upper ? upper : lower, kTruncate);
      _exit(truncate(JoinPath(merged, "f").c_str(), 0) == 0 ? 0 : errno);
    }));
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == EACCES)
        << "exit status " << status;
  }

  // A rule on merged/f survives copy-up.
  {
    SCOPED_TRACE("RuleOnMergedFileSurvivesCopyUp");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string base = root.path();
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      std::string lower, upper, merged;
      if (!mount_overlay(base, &lower, &upper, &merged)) {
        _exit(kUnsupported);
      }
      const std::string mf = JoinPath(merged, "f");
      ApplyFsPolicy(kTruncate, mf, kTruncate);
      // Force copy-up via chmod, then verify TRUNCATE still works on merged/f.
      TEST_PCHECK(chmod(mf.c_str(), 0600) == 0);
      struct stat st = {};
      TEST_PCHECK(stat(JoinPath(upper, "f").c_str(), &st) == 0);
      _exit(truncate(mf.c_str(), 0) == 0 ? 0 : errno);
    }));
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0)
        << "exit status " << status;
  }
}

// ftruncate(2) of a message queue that mq_open(2) opens needs
// LANDLOCK_ACCESS_FS_TRUNCATE, which a rule on a mount of the mqueue
// filesystem grants.
TEST(LandlockV3Test, FtruncateOfMessageQueue) {
  SKIP_IF(LandlockAbiVersion() < 3);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string mountpoint = dir.path();
  // gVisor fails ftruncate(2) of a message queue with EPERM.
  const int allowed = IsRunningOnGvisor() ? EPERM : 0;
  enum class Policy { kNone, kDenyTruncate, kGrantTruncate, kGrantOther };
  struct Case {
    const char* name;
    Policy policy;
    int flags;
    int want;
  };
  const Case cases[] = {
      {"NoDomain", Policy::kNone, O_RDWR, allowed},
      {"Denied", Policy::kDenyTruncate, O_RDWR, EACCES},
      {"DeniedWriteOnly", Policy::kDenyTruncate, O_WRONLY, EACCES},
      {"DeniedReadOnly", Policy::kDenyTruncate, O_RDONLY, EINVAL},
      {"GrantedOnMount", Policy::kGrantTruncate, O_RDWR, allowed},
      {"OtherRightOnMount", Policy::kGrantOther, O_RDWR, EACCES},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      TEST_PCHECK(UnshareMountNamespace(CLONE_NEWIPC) == 0);
      if (mount("mqueue", mountpoint.c_str(), "mqueue", 0, nullptr) != 0) {
        _exit(kUnsupported);
      }
      switch (c.policy) {
        case Policy::kNone:
          break;
        case Policy::kDenyTruncate:
          ApplyFsPolicyDenyingAll(kTruncate);
          break;
        case Policy::kGrantTruncate:
          ApplyFsPolicy(kTruncate, mountpoint, kTruncate);
          break;
        case Policy::kGrantOther:
          ApplyFsPolicy(kTruncate | LANDLOCK_ACCESS_FS_EXECUTE, mountpoint,
                        LANDLOCK_ACCESS_FS_EXECUTE);
          break;
      }
      struct mq_attr attr = {};
      attr.mq_maxmsg = 1;
      attr.mq_msgsize = 8;
      mqd_t queue =
          mq_open("/landlock_v3_ftruncate", c.flags | O_CREAT, 0600, &attr);
      if (queue == static_cast<mqd_t>(-1)) {
        _exit(errno == ENOSYS ? kUnsupported : kSetup);
      }
      _exit(ftruncate(queue, 0) == 0 ? 0 : errno);
    }));
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "exit status " << status << ", want " << StatusName(c.want);
  }
}

// Uncached dentries created directly in the FUSE backing tree (when running
// under GVISOR_FUSE_TEST=TRUE) still enforce LANDLOCK_ACCESS_FS_TRUNCATE on
// truncate(2), open(O_TRUNC), open(O_CREAT|O_TRUNC), and ftruncate(2).
TEST(LandlockV3Test, UncachedFuseDentries) {
  SKIP_IF(LandlockAbiVersion() < 3);
  struct Case {
    const char* name;
    bool grant_truncate;
    Op op;
    int flags;
    int want;
  };
  const Case cases[] = {
      {"TruncateDenied", false, Op::kTruncate, 0, EACCES},
      {"TruncateGranted", true, Op::kTruncate, 0, 0},
      {"OpenTruncDenied", false, Op::kOpen, O_WRONLY | O_TRUNC, EACCES},
      {"OpenTruncGranted", true, Op::kOpen, O_WRONLY | O_TRUNC, 0},
      {"OpenCreatTruncExistingDenied", false, Op::kOpen,
       O_WRONLY | O_CREAT | O_TRUNC, EACCES},
      {"OpenCreatTruncExistingGranted", true, Op::kOpen,
       O_WRONLY | O_CREAT | O_TRUNC, 0},
      {"FtruncateDenied", false, Op::kFtruncate, O_WRONLY, EACCES},
      {"FtruncateGranted", true, Op::kFtruncate, O_WRONLY, 0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string backing = BehindFuseMount(dir.path());
    const std::string backing_file = JoinPath(backing, "f");
    int fd = open(backing_file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                  0644);
    ASSERT_THAT(fd, SyscallSucceeds());
    ASSERT_THAT(write(fd, "contents", 8), SyscallSucceedsWithValue(8));
    close(fd);
    const std::string path = JoinPath(dir.path(), "f");
    auto cleanup = Cleanup([&] { unlink(path.c_str()); });
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      if (c.grant_truncate) {
        ApplyFsPolicy(kTruncate, dir.path(), kTruncate);
      } else {
        ApplyFsPolicyDenyingAll(kTruncate);
      }
      TruncateCase tc = {c.name, {}, c.op, "f", c.flags, 0, c.want};
      _exit(DoOp(tc, path));
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == c.want)
        << "exit status " << status << ", want " << StatusName(c.want);
    const std::string contents = ASSERT_NO_ERRNO_AND_VALUE(GetContents(path));
    if (c.want == 0) {
      EXPECT_EQ(contents.size(), 0);
    } else {
      EXPECT_EQ(contents, "contents");
    }
  }
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
