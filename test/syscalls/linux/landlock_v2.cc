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

// Landlock syscall tests (ABI v2).

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <functional>
#include <ostream>
#include <string>
#include <tuple>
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

#ifndef RENAME_WHITEOUT
#define RENAME_WHITEOUT (1 << 2)
#endif

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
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

// All ABI v1 filesystem rights that apply only to directories.
constexpr uint64_t kDirOnlyAccess =
    kFsAccessV1 & ~(LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                    LANDLOCK_ACCESS_FS_READ_FILE);

// The rights that a file rename between directories needs, besides REFER.
constexpr uint64_t kMoveFile = kRemoveFile | kMakeReg;

// gVisor always advertises ABI version 2 or later, so that the tests that skip
// on earlier versions cannot all pass by skipping.
TEST(LandlockV2Test, AbiVersion) {
  if (IsRunningOnGvisor()) {
    EXPECT_GE(LandlockAbiVersion(), 2);
    return;
  }
  SKIP_IF(LandlockAbiVersion() < 2);
}

TEST(LandlockV2Test, CreateRulesetAcceptsRefer) {
  SKIP_IF(LandlockAbiVersion() < 2);
  landlock_ruleset_attr attr = {};
  attr.handled_access_fs = kFsAccessV2;
  int fd = landlock_create_ruleset(&attr, sizeof(attr.handled_access_fs), 0);
  ASSERT_THAT(fd, SyscallSucceeds());
  close(fd);
}

TEST(LandlockV2Test, ReferRuleNeedsDirectory) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(dir.path()));
  landlock_ruleset_attr attr = {};
  attr.handled_access_fs = kRefer | kReadFile;
  int ruleset_fd =
      landlock_create_ruleset(&attr, sizeof(attr.handled_access_fs), 0);
  ASSERT_THAT(ruleset_fd, SyscallSucceeds());

  int file_fd = open(file.path().c_str(), O_PATH | O_CLOEXEC);
  ASSERT_THAT(file_fd, SyscallSucceeds());
  landlock_path_beneath_attr rule = {};
  rule.allowed_access = kRefer;
  rule.parent_fd = file_fd;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallFailsWithErrno(EINVAL));
  rule.allowed_access = kRefer | kReadFile;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallFailsWithErrno(EINVAL));
  rule.allowed_access = kReadFile;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallSucceeds());
  close(file_fd);

  const std::string sym = JoinPath(dir.path(), "sym");
  ASSERT_THAT(symlink(file.path().c_str(), sym.c_str()), SyscallSucceeds());
  auto sym_cleanup = Cleanup([&] { unlink(sym.c_str()); });
  int sym_fd = open(sym.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
  ASSERT_THAT(sym_fd, SyscallSucceeds());
  rule.allowed_access = kRefer;
  rule.parent_fd = sym_fd;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallFailsWithErrno(EINVAL));
  close(sym_fd);

  const std::string fifo = JoinPath(dir.path(), "fifo");
  ASSERT_THAT(mkfifo(fifo.c_str(), 0644), SyscallSucceeds());
  auto fifo_cleanup = Cleanup([&] { unlink(fifo.c_str()); });
  int fifo_fd = open(fifo.c_str(), O_PATH | O_CLOEXEC);
  ASSERT_THAT(fifo_fd, SyscallSucceeds());
  rule.allowed_access = kRefer;
  rule.parent_fd = fifo_fd;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallFailsWithErrno(EINVAL));
  close(fifo_fd);

  int dir_fd = open(dir.path().c_str(), O_PATH | O_CLOEXEC);
  ASSERT_THAT(dir_fd, SyscallSucceeds());
  rule.allowed_access = kRefer;
  rule.parent_fd = dir_fd;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallSucceeds());
  // Merging rules on the same directory unions their rights.
  rule.allowed_access = kReadFile;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallSucceeds());
  close(dir_fd);
  close(ruleset_fd);
}

TEST(LandlockV2Test, ReferRuleNeedsHandledRefer) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  landlock_ruleset_attr attr = {};
  attr.handled_access_fs = kReadFile;
  int ruleset_fd =
      landlock_create_ruleset(&attr, sizeof(attr.handled_access_fs), 0);
  ASSERT_THAT(ruleset_fd, SyscallSucceeds());
  int dir_fd = open(dir.path().c_str(), O_PATH | O_CLOEXEC);
  ASSERT_THAT(dir_fd, SyscallSucceeds());
  landlock_path_beneath_attr rule = {};
  rule.allowed_access = kRefer;
  rule.parent_fd = dir_fd;
  EXPECT_THAT(
      landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
      SyscallFailsWithErrno(EINVAL));
  close(dir_fd);
  close(ruleset_fd);
}

TEST(LandlockV2Test, ReferRenameOutOfAllowedTreeDenied) {
  SKIP_IF(LandlockAbiVersion() < 2);

  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath allowed_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(root.path()));
  const TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(allowed_dir.path()));
  const std::string allowed = allowed_dir.path();
  static std::string from;
  static std::string to;
  from = src.path();
  to = JoinPath(root.path(), "moved");

  int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_REFER, allowed, LANDLOCK_ACCESS_FS_REFER);
    int rc = rename(from.c_str(), to.c_str());
    _exit(rc == 0 ? kAllowed : (errno == EXDEV ? kDenied : kOther));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
      << "exit status " << status;
}

TEST(LandlockV2Test, ReferRenameWithinAllowedTreeAllowed) {
  SKIP_IF(LandlockAbiVersion() < 2);

  const TempPath parent = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath src_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent.path()));
  const TempPath dst_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent.path()));
  TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(src_dir.path()));
  const std::string allowed = parent.path();
  static std::string from;
  static std::string to;
  from = src.release();
  to = JoinPath(dst_dir.path(), "moved");

  int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_REFER, allowed, LANDLOCK_ACCESS_FS_REFER);
    _exit(ClassifyFs(rename(from.c_str(), to.c_str())));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// A rule of a ReferCase layer. path is relative to the root of the tree that
// ReferTree creates.
struct Rule {
  const char* path;
  uint64_t access;
};

struct Layer {
  uint64_t handled;
  std::vector<Rule> rules;
};

enum class Op {
  kRename,
  kExchange,
  kWhiteout,
  kNoReplace,
  kLink,
};

// A ReferCase enforces layers, then makes op from path from to path to, both
// relative to the root of the tree, and expects errno want, or success if
// want is 0. If alt_want is not 0, it also accepts errno alt_want, for errors
// that the backing filesystem chooses.
struct ReferCase {
  const char* name;
  std::vector<Layer> layers;
  Op op;
  const char* from;
  const char* to;
  int want;
  int alt_want = 0;
};

void PrintTo(const ReferCase& c, std::ostream* os) { *os << c.name; }

// ReferTree creates a tree under a new temporary directory:
//
//   h        regular file
//   a/f      regular file
//   a/s      symbolic link to f
//   a/D/x    directory that holds a regular file
//   a/empty  empty directory
//   b/g      regular file
//   b/fl     hard link to a/f
//   b/E/y    directory that holds a regular file
//   b/empty  empty directory
class ReferTree {
 public:
  ReferTree() : root_(TempPath::CreateDir().ValueOrDie()) {
    Populate(root_.path());
  }

  // Populate creates the files of a ReferTree in directory root.
  static void Populate(const std::string& root) {
    for (const char* dir : {"a", "a/D", "a/empty", "b", "b/E", "b/empty"}) {
      TEST_CHECK(mkdir(JoinPath(root, dir).c_str(), 0755) == 0);
    }
    for (const char* file : {"h", "a/f", "a/D/x", "b/g", "b/E/y"}) {
      int fd = open(JoinPath(root, file).c_str(),
                    O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      TEST_CHECK(fd >= 0);
      close(fd);
    }
    TEST_CHECK(symlink("f", JoinPath(root, "a/s").c_str()) == 0);
    TEST_CHECK(link(JoinPath(root, "a/f").c_str(),
                    JoinPath(root, "b/fl").c_str()) == 0);
  }

  std::string Path(const std::string& rel) const {
    if (rel == ".") {
      return root_.path();
    }
    return JoinPath(root_.path(), rel);
  }

 private:
  TempPath root_;
};

struct ResolvedLayer {
  uint64_t handled;
  std::vector<std::pair<std::string, uint64_t>> rules;
};

std::vector<ResolvedLayer> ResolveLayers(const ReferTree& tree,
                                         const std::vector<Layer>& layers) {
  std::vector<ResolvedLayer> resolved;
  for (const Layer& layer : layers) {
    ResolvedLayer r = {layer.handled, {}};
    for (const Rule& rule : layer.rules) {
      r.rules.push_back({tree.Path(rule.path), rule.access});
    }
    resolved.push_back(std::move(r));
  }
  return resolved;
}

// EnforceLayers enforces each of layers, in order, on the calling process.
// It must only be called in a forked child.
void EnforceLayers(const std::vector<ResolvedLayer>& layers) {
  for (const ResolvedLayer& layer : layers) {
    int fd = CreateRuleset(layer.handled);
    for (const auto& rule : layer.rules) {
      AddPathRule(fd, rule.first, rule.second);
    }
    EnforceOrDie(fd);
  }
}

int DoOp(Op op, const char* from, const char* to) {
  switch (op) {
    case Op::kRename:
      return rename(from, to);
    case Op::kExchange:
      return syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to,
                     RENAME_EXCHANGE);
    case Op::kWhiteout:
      return syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to,
                     RENAME_WHITEOUT);
    case Op::kNoReplace:
      return syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to,
                     RENAME_NOREPLACE);
    case Op::kLink:
      return link(from, to);
  }
  errno = EINVAL;
  return -1;
}

// RunOp runs op in a child process with layers enforced, and returns 0 if op
// succeeds, its errno otherwise, or a negative value if the child fails to
// set up.
int RunOp(const std::vector<ResolvedLayer>& layers, Op op,
          const std::string& from, const std::string& to) {
  int status = InSaveSafeChild([&] {
                 EnforceLayers(layers);
                 _exit(DoOp(op, from.c_str(), to.c_str()) == 0 ? 0 : errno);
               }).ValueOrDie();
  if (!WIFEXITED(status) || WEXITSTATUS(status) == kSetup) {
    return -1;
  }
  return WEXITSTATUS(status);
}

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

// RenameExchangeSupported returns false on gVisor's FUSE implementation,
// which does not support RENAME_EXCHANGE.
bool RenameExchangeSupported() {
  return !IsRunningOnGvisor() || !OnFuseMount();
}

class LandlockV2ReferTest : public ::testing::TestWithParam<ReferCase> {};

TEST_P(LandlockV2ReferTest, Op) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const ReferCase& c = GetParam();
  if (c.op == Op::kExchange && c.want == 0) {
    SKIP_IF(!RenameExchangeSupported());
  }
  ReferTree tree;
  const std::vector<ResolvedLayer> layers = ResolveLayers(tree, c.layers);
  int got = RunOp(layers, c.op, tree.Path(c.from), tree.Path(c.to));
  if (c.alt_want != 0) {
    EXPECT_THAT(got, ::testing::AnyOf(c.want, c.alt_want))
        << "got " << ErrnoName(got) << ", want " << ErrnoName(c.want) << " or "
        << ErrnoName(c.alt_want);
    return;
  }
  EXPECT_EQ(got, c.want) << "got " << ErrnoName(got) << ", want "
                         << ErrnoName(c.want);
}

// StackedReferLayers returns the maximum number of layers, 16, that handle
// REFER and grant it on a and b, except that the last grants it only on a if
// last_on_both is false.
std::vector<Layer> StackedReferLayers(bool last_on_both) {
  std::vector<Layer> layers(16, Layer{kRefer, {{"a", kRefer}, {"b", kRefer}}});
  if (!last_on_both) {
    layers.back() = Layer{kRefer, {{"a", kRefer}}};
  }
  return layers;
}

const ReferCase kReferCases[] = {
    // REFER on the parents.
    {"RenameWithReferAboveBothParents",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameWithoutReferRule",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithReferOnlyOnSource",
     {{kRefer, {{"a", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithReferOnlyOnDestination",
     {{kRefer, {{"b", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithReferOnEachParent",
     {{kRefer, {{"a", kRefer}, {"b", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameWithinDirectoryNeedsNoRefer",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "a/moved",
     0},
    {"RenameIntoAncestorWithoutRefer",
     {{kRefer, {{"a", kRefer}}}},
     Op::kRename,
     "a/f",
     "moved",
     EXDEV},
    {"RenameFromAncestorWithoutRefer",
     {{kRefer, {{"a", kRefer}}}},
     Op::kRename,
     "h",
     "a/moved",
     EXDEV},

    // EACCES takes priority over EXDEV.
    {"RenameWithAllRights",
     {{kRefer | kMoveFile,
       {{"a", kRemoveFile | kRefer}, {"b", kMakeReg | kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameWithoutMakeRegOnDestination",
     {{kRefer | kMoveFile, {{"a", kRemoveFile | kRefer}, {"b", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},
    {"RenameWithoutRemoveFileOnSource",
     {{kRefer | kMoveFile, {{"a", kRefer}, {"b", kMakeReg | kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},
    {"RenameWithMoveRightsWithoutRefer",
     {{kRefer | kMoveFile, {{"a", kRemoveFile}, {"b", kMakeReg}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithoutMakeRegOrRefer",
     {{kRefer | kMoveFile, {{"a", kRemoveFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},
    {"RenameWithoutMakeRegGainingReadFile",
     {{kRefer | kMoveFile | kReadFile,
       {{".", kRefer | kRemoveFile}, {"b", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},

    // A moved file must not gain rights.
    {"RenameFileGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameFileGainingWriteFile",
     {{kRefer | kWriteFile, {{".", kRefer}, {"b", kWriteFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameFileGainingExecute",
     {{kRefer | kExecute, {{".", kRefer}, {"b", kExecute}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameFileLosingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameFileIntoAncestorLosingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}}},
     Op::kRename,
     "a/f",
     "moved",
     0},
    {"RenameFileFromAncestorGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}}},
     Op::kRename,
     "h",
     "a/moved",
     EXDEV},
    {"RenameFileGainingDirectoryRights",
     {{kRefer | (kDirOnlyAccess & ~kMoveFile),
       {{".", kRefer}, {"b", kDirOnlyAccess & ~kMoveFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameFileGainingMoveRights",
     {{kRefer | kMoveFile, {{".", kRefer | kRemoveFile}, {"b", kMakeReg}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameFileWithRightOnCommonAncestor",
     {{kRefer | kReadFile, {{".", kRefer | kReadFile}, {"b", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameFileWithOwnRuleGrantingGainedRight",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"b", kReadFile}, {"a/f", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameFileWithOwnRuleGrantingOtherRight",
     {{kRefer | kReadFile | kWriteFile,
       {{".", kRefer}, {"b", kReadFile | kWriteFile}, {"a/f", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameSymlinkGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kRename,
     "a/s",
     "b/s",
     EXDEV},
    {"RenameSymlinkGainingReadDir",
     {{kRefer | kReadDir, {{".", kRefer}, {"b", kReadDir}}}},
     Op::kRename,
     "a/s",
     "b/s",
     0},

    // Directories.
    {"RenameDirectory",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer | kRemoveDir | kMakeDir}}}},
     Op::kRename,
     "a/D",
     "b/D",
     0},
    {"RenameDirectoryWithoutMakeDir",
     {{kRefer | kRemoveDir | kMakeDir, {{".", kRefer}, {"a", kRemoveDir}}}},
     Op::kRename,
     "a/D",
     "b/D",
     EACCES},
    {"RenameDirectoryGainingMakeDir",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer}, {"a", kRemoveDir}, {"b", kMakeDir}}}},
     Op::kRename,
     "a/D",
     "b/D",
     EXDEV},
    {"RenameDirectoryLosingRemoveDir",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer}, {"a", kRemoveDir | kMakeDir}, {"b", kMakeDir}}}},
     Op::kRename,
     "a/D",
     "b/D",
     0},
    {"RenameDirectoryGainingReadDir",
     {{kRefer | kReadDir, {{".", kRefer}, {"b", kReadDir}}}},
     Op::kRename,
     "a/D",
     "b/D",
     EXDEV},
    {"RenameDirectoryGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kRename,
     "a/D",
     "b/D",
     EXDEV},
    {"RenameDirectoryLosingReadFile",
     {{kRefer | kReadFile, {{"a", kRefer | kReadFile}, {"b", kRefer}}}},
     Op::kRename,
     "a/D",
     "b/D",
     0},
    {"RenameDirectoryWithOwnRuleGrantingGainedRight",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"b", kReadFile}, {"a/D", kReadFile}}}},
     Op::kRename,
     "a/D",
     "b/D",
     0},
    {"RenameDirectoryWithRuleBeneathIt",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"b", kReadFile}, {"a/D/x", kReadFile}}}},
     Op::kRename,
     "a/D",
     "b/D",
     EXDEV},
    {"RenameDirectoryWithOwnReferRule",
     {{kRefer, {{"b", kRefer}, {"a/D", kRefer}}}},
     Op::kRename,
     "a/D",
     "b/D",
     EXDEV},
    {"RenameDirectoryIntoSubdirectory",
     {{kRefer, {{"a", kRefer}, {"b/E", kRefer}}}},
     Op::kRename,
     "a/D",
     "b/E/D",
     0},

    // Rulesets that do not handle REFER.
    {"RenameWithV1Ruleset",
     {{kFsAccessV1, {{".", kFsAccessV1}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithinDirectoryWithV1Ruleset",
     {{kFsAccessV1, {{".", kFsAccessV1}}}},
     Op::kRename,
     "a/f",
     "a/moved",
     0},
    {"RenameWithReadFileRuleset",
     {{kReadFile, {}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"LinkWithReadFileRuleset",
     {{kReadFile, {}}},
     Op::kLink,
     "a/f",
     "b/l",
     EXDEV},
    {"RenameWithV2Ruleset",
     {{kFsAccessV2, {{".", kFsAccessV2}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},

    // link(2).
    {"LinkWithRefer", {{kRefer, {{".", kRefer}}}}, Op::kLink, "a/f", "b/l", 0},
    {"LinkWithoutRefer", {{kRefer, {}}}, Op::kLink, "a/f", "b/l", EXDEV},
    {"LinkWithinDirectoryNeedsNoRefer",
     {{kRefer, {}}},
     Op::kLink,
     "a/f",
     "a/l",
     0},
    {"LinkWithReferOnlyOnSource",
     {{kRefer, {{"a", kRefer}}}},
     Op::kLink,
     "a/f",
     "b/l",
     EXDEV},
    {"LinkWithReferOnlyOnDestination",
     {{kRefer, {{"b", kRefer}}}},
     Op::kLink,
     "a/f",
     "b/l",
     EXDEV},
    {"LinkGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kLink,
     "a/f",
     "b/l",
     EXDEV},
    {"LinkLosingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}}},
     Op::kLink,
     "a/f",
     "b/l",
     0},
    {"LinkWithOwnRuleGrantingGainedRight",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"b", kReadFile}, {"a/f", kReadFile}}}},
     Op::kLink,
     "a/f",
     "b/l",
     0},
    {"LinkWithoutMakeReg",
     {{kRefer | kMakeReg, {{".", kRefer}}}},
     Op::kLink,
     "a/f",
     "b/l",
     EACCES},
    {"LinkWithoutMakeRegOrRefer",
     {{kRefer | kMakeReg, {}}},
     Op::kLink,
     "a/f",
     "b/l",
     EACCES},
    {"LinkNeedsNoRemoveFile",
     {{kRefer | kRemoveFile, {{".", kRefer}}}},
     Op::kLink,
     "a/f",
     "b/l",
     0},
    {"LinkSymlinkGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kLink,
     "a/s",
     "b/l",
     EXDEV},

    // RENAME_EXCHANGE.
    {"ExchangeWithRefer",
     {{kRefer, {{".", kRefer}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     0},
    {"ExchangeWithoutRefer",
     {{kRefer, {}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeWithReferOnlyOnSource",
     {{kRefer, {{"a", kRefer}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeWithinDirectoryNeedsNoRefer",
     {{kRefer, {}}},
     Op::kExchange,
     "a/f",
     "a/D",
     0},
    {"ExchangeRenamedFileGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeReplacedFileGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeWithEqualRights",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"a", kReadFile}, {"b", kReadFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     0},
    {"ExchangeReplacedFileWithOwnRule",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"a", kReadFile}, {"b/g", kReadFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     0},
    {"ExchangeWithoutMakeRegOnDestination",
     {{kRefer | kMoveFile,
       {{".", kRefer}, {"a", kMoveFile}, {"b", kRemoveFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EACCES},
    {"ExchangeWithMoveRightsOnBothParents",
     {{kRefer | kMoveFile,
       {{".", kRefer}, {"a", kMoveFile}, {"b", kMoveFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     0},
    {"ExchangeWithMoveRightsWithoutRefer",
     {{kRefer | kMoveFile, {{"a", kMoveFile}, {"b", kMoveFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeFileGainingReadDirWithDirectory",
     {{kRefer | kReadDir, {{".", kRefer}, {"b", kReadDir}}}},
     Op::kExchange,
     "a/f",
     "b/E",
     0},
    {"ExchangeDirectoryGainingReadDirWithFile",
     {{kRefer | kReadDir, {{".", kRefer}, {"a", kReadDir}}}},
     Op::kExchange,
     "a/f",
     "b/E",
     EXDEV},
    {"ExchangeDirectoryWithOwnRule",
     {{kRefer | kReadDir, {{".", kRefer}, {"a", kReadDir}, {"b/E", kReadDir}}}},
     Op::kExchange,
     "a/f",
     "b/E",
     0},
    {"ExchangeDirectories",
     {{kRefer, {{".", kRefer}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     0},
    {"ExchangeDirectoriesWithoutRefer",
     {{kRefer, {}}},
     Op::kExchange,
     "a/D",
     "b/E",
     EXDEV},
    {"ExchangeDirectoriesRenamedGainingReadDir",
     {{kRefer | kReadDir, {{".", kRefer}, {"b", kReadDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     EXDEV},
    {"ExchangeDirectoriesReplacedGainingReadDir",
     {{kRefer | kReadDir, {{".", kRefer}, {"a", kReadDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     EXDEV},
    {"ExchangeDirectoriesWithEqualRights",
     {{kRefer | kReadDir, {{".", kRefer}, {"a", kReadDir}, {"b", kReadDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     0},
    {"ExchangeDirectoriesWithOwnRule",
     {{kRefer | kReadDir, {{".", kRefer}, {"b", kReadDir}, {"a/D", kReadDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     0},
    {"ExchangeDirectoriesWithoutMakeDirOnDestination",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer}, {"a", kRemoveDir | kMakeDir}, {"b", kRemoveDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     EACCES},
    {"ExchangeDirectoriesWithMoveRights",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer | kRemoveDir | kMakeDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     0},

    // Layers.
    {"RenameWithLaterLayerWithoutRefer",
     {{kRefer, {{".", kRefer}}}, {kMakeReg, {{".", kMakeReg}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithEarlierLayerWithoutRefer",
     {{kMakeReg, {{".", kMakeReg}}}, {kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithReferInEachLayer",
     {{kRefer, {{".", kRefer}}}, {kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameWithLaterLayerGrantingReferOnlyOnSource",
     {{kRefer, {{".", kRefer}}}, {kRefer, {{"a", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithLayersGrantingReferOnDifferentParents",
     {{kRefer, {{"a", kRefer}, {"b", kRefer}}}, {kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameGainingRightInOneLayer",
     {{kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}},
      {kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameGainingRightInLayerThatAnotherGrantsEverywhere",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}},
      {kRefer | kReadFile, {{".", kRefer | kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameGainingRightThatOnlyLaterLayerHandles",
     {{kRefer | kReadFile, {{".", kRefer | kReadFile}}},
      {kRefer | kWriteFile, {{".", kRefer}, {"b", kWriteFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithOwnRuleInOtherLayerThanGain",
     {{kRefer | kReadFile, {{".", kRefer}, {"a/f", kReadFile}}},
      {kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameWithOwnRuleInEachLayer",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"b", kReadFile}, {"a/f", kReadFile}}},
      {kRefer | kReadFile,
       {{".", kRefer}, {"b", kReadFile}, {"a/f", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameLosingRightInEachLayer",
     {{kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}},
      {kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/f",
     0},
    {"RenameDeniedByOneLayerAndWithoutReferInOther",
     {{kRefer, {}}, {kRefer | kMoveFile, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},

    // Errors of other checks.
    {"RenameMissingFile", {{kRefer, {}}}, Op::kRename, "a/nope", "b/f", ENOENT},
    {"RenameIntoMissingDirectory",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "nope/f",
     ENOENT},
    {"ExchangeWithMissingFile",
     {{kRefer, {}}},
     Op::kExchange,
     "a/f",
     "b/nope",
     ENOENT},
    {"RenameDirectoryIntoItself",
     {{kRefer, {}}},
     Op::kRename,
     "a",
     "a/D/a",
     EINVAL},
    {"RenameDirectoryOverNonEmptyDirectoryWithoutRefer",
     {{kRefer, {}}},
     Op::kRename,
     "a/D",
     "b/E",
     EXDEV},
    // The backing filesystem chooses the error: tmpfs fails with ENOTEMPTY,
    // XFS with EEXIST.
    {"RenameDirectoryOverNonEmptyDirectory",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/D",
     "b/E",
     ENOTEMPTY,
     EEXIST},
    {"RenameFileOverDirectoryWithoutRefer",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "b/E",
     EXDEV},
    {"RenameFileOverDirectory",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/E",
     EISDIR},
    {"RenameDirectoryOverFileWithoutRefer",
     {{kRefer, {}}},
     Op::kRename,
     "a/D",
     "b/g",
     EXDEV},
    {"RenameDirectoryOverFile",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/D",
     "b/g",
     ENOTDIR},
    {"RenameOverOwnHardLinkWithoutRefer",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "b/fl",
     EXDEV},
    {"RenameOverOwnHardLink",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/fl",
     0},
    {"LinkOverExistingFile", {{kRefer, {}}}, Op::kLink, "a/f", "b/g", EEXIST},
    {"LinkMissingFile", {{kRefer, {}}}, Op::kLink, "a/nope", "b/l", ENOENT},
    {"LinkDirectoryWithoutRefer",
     {{kRefer, {}}},
     Op::kLink,
     "a/D",
     "b/l",
     EXDEV},
    {"LinkDirectory",
     {{kRefer, {{".", kRefer}}}},
     Op::kLink,
     "a/D",
     "b/l",
     EPERM},

    // The maximum number of layers.
    {"RenameWithReferInEachOf16Layers", StackedReferLayers(true), Op::kRename,
     "a/f", "b/f", 0},
    {"RenameWith16thLayerGrantingReferOnlyOnSource", StackedReferLayers(false),
     Op::kRename, "a/f", "b/f", EXDEV},

    // Rename flags.
    {"WhiteoutFileGainingReadFile",
     {{kRefer | kMoveFile | kReadFile,
       {{"a", kRefer | kMoveFile}, {"b", kRefer | kMoveFile | kReadFile}}}},
     Op::kWhiteout,
     "a/f",
     "b/f",
     EXDEV},

    // Replacing a file in the destination removes it from there.
    {"RenameOverFileWithRemoveFileOnlyOnSource",
     {{kRefer | kMoveFile,
       {{"a", kRefer | kMoveFile}, {"b", kRefer | kMakeReg}}}},
     Op::kRename,
     "a/f",
     "b/g",
     EACCES},
    {"RenameOverFileWithRemoveFileOnBothParents",
     {{kRefer | kMoveFile,
       {{"a", kRefer | kMoveFile}, {"b", kRefer | kMoveFile}}}},
     Op::kRename,
     "a/f",
     "b/g",
     0},
    {"RenameOverFileWithoutReferOnDestination",
     {{kRefer | kMoveFile, {{"a", kRefer | kMoveFile}, {"b", kMoveFile}}}},
     Op::kRename,
     "a/f",
     "b/g",
     EXDEV},
    {"RenameOverFileWhenOldParentHasExtraRight",
     {{kRefer | kMoveFile | kReadFile,
       {{"a", kRefer | kMoveFile | kReadFile}, {"b", kRefer | kMoveFile}}}},
     Op::kRename,
     "a/f",
     "b/g",
     0},
    {"RenameOverOwnHardLinkGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kRename,
     "a/f",
     "b/fl",
     EXDEV},
    {"ExchangeOverOwnHardLinkGainingReadFile",
     {{kRefer | kReadFile, {{".", kRefer}, {"b", kReadFile}}}},
     Op::kExchange,
     "a/f",
     "b/fl",
     EXDEV},
    // Replacing an empty directory across parents needs REMOVE_DIR on dest.
    {"RenameEmptyDirOverEmptyDirWithoutRemoveDirOnDestination",
     {{kRefer | kRemoveDir | kMakeDir,
       {{"a", kRefer | kRemoveDir | kMakeDir}, {"b", kRefer | kMakeDir}}}},
     Op::kRename,
     "a/empty",
     "b/empty",
     EACCES},
    {"RenameEmptyDirOverEmptyDirWithRemoveDirOnBothParents",
     {{kRefer | kRemoveDir | kMakeDir,
       {{"a", kRefer | kRemoveDir | kMakeDir},
        {"b", kRefer | kRemoveDir | kMakeDir}}}},
     Op::kRename,
     "a/empty",
     "b/empty",
     0},
    {"RenameEmptyDirOverEmptyDirWithoutReferOnDestination",
     {{kRefer | kRemoveDir | kMakeDir,
       {{"a", kRefer | kRemoveDir | kMakeDir}, {"b", kRemoveDir | kMakeDir}}}},
     Op::kRename,
     "a/empty",
     "b/empty",
     EXDEV},
    // RENAME_EXCHANGE matrix coverage.
    {"ExchangeWithV1Ruleset",
     {{kFsAccessV1, {{".", kFsAccessV1}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeWithoutRemoveFileOnSource",
     {{kRefer | kMoveFile, {{".", kRefer}, {"a", kMakeReg}, {"b", kMoveFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EACCES},
    {"ExchangeWithoutRemoveFileOnDestination",
     {{kRefer | kMoveFile, {{".", kRefer}, {"a", kMoveFile}, {"b", kMakeReg}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EACCES},
    {"ExchangeWithoutMakeRegOnSource",
     {{kRefer | kMoveFile,
       {{".", kRefer}, {"a", kRemoveFile}, {"b", kMoveFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EACCES},
    {"ExchangeDirectoriesWithoutMakeDirOnSource",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer}, {"a", kRemoveDir}, {"b", kRemoveDir | kMakeDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     EACCES},
    {"ExchangeDirectoriesWithoutRemoveDirOnSource",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer}, {"a", kMakeDir}, {"b", kRemoveDir | kMakeDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     EACCES},
    {"ExchangeDirectoriesWithoutRemoveDirOnDestination",
     {{kRefer | kRemoveDir | kMakeDir,
       {{".", kRefer}, {"a", kRemoveDir | kMakeDir}, {"b", kMakeDir}}}},
     Op::kExchange,
     "a/D",
     "b/E",
     EACCES},
    {"ExchangeReplacedOwnRuleInOtherLayerThanGain",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"a", kReadFile}, {"b/g", kReadFile}}},
      {kRefer | kReadFile, {{".", kRefer}, {"a", kReadFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeReplacedOwnRuleInEachLayer",
     {{kRefer | kReadFile,
       {{".", kRefer}, {"a", kReadFile}, {"b/g", kReadFile}}},
      {kRefer | kReadFile,
       {{".", kRefer}, {"a", kReadFile}, {"b/g", kReadFile}}}},
     Op::kExchange,
     "a/f",
     "b/g",
     0},
};

INSTANTIATE_TEST_SUITE_P(All, LandlockV2ReferTest,
                         ::testing::ValuesIn(kReferCases),
                         [](const ::testing::TestParamInfo<ReferCase>& info) {
                           return std::string(info.param.name);
                         });

// PermissionCase makes op from path from to path to, both relative to the
// root of a ReferTree, with layers enforced, after it makes directory
// readonly_dir read-only (mode 0555) and drops the capabilities that bypass
// file permissions. It expects errno want, or success if want is 0.
struct PermissionCase {
  const char* name;
  const char* readonly_dir;
  std::vector<Layer> layers;
  Op op;
  const char* from;
  const char* to;
  int want;
};

void PrintTo(const PermissionCase& c, std::ostream* os) { *os << c.name; }

// The parameter is a PermissionCase and whether the ReferTree is on a tmpfs,
// rather than in the test's temporary directory.
class LandlockV2PermissionTest
    : public ::testing::TestWithParam<std::tuple<PermissionCase, bool>> {};

// The Landlock checks of a link or rename come before the checks of the
// permissions of the parent directories, but after the lookups of both names.
// A rename flag that the filesystem does not support fails after the checks
// of the permissions of the parent directories.
TEST_P(LandlockV2PermissionTest, Op) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const PermissionCase& c = std::get<0>(GetParam());
  const bool on_tmpfs = std::get<1>(GetParam());
  if (on_tmpfs) {
    SKIP_IF(!CanUnshareMountNamespace());
  }
  ReferTree tree;
  const std::string root = tree.Path(".");
  const std::string readonly_dir = tree.Path(c.readonly_dir);
  const std::vector<ResolvedLayer> layers = ResolveLayers(tree, c.layers);
  const std::string from = tree.Path(c.from);
  const std::string to = tree.Path(c.to);
  // A successful rename of readonly_dir moves it to to.
  auto restore = Cleanup([&] {
    chmod(readonly_dir.c_str(), 0755);
    if (readonly_dir == from) {
      chmod(to.c_str(), 0755);
    }
  });
  int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
    if (on_tmpfs) {
      // Hide the tree under a new one on a tmpfs, in a new mount namespace.
      TEST_PCHECK(UnshareMountNamespace() == 0);
      TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0, nullptr) == 0);
      ReferTree::Populate(root);
    }
    TEST_PCHECK(chmod(readonly_dir.c_str(), 0555) == 0);
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_READ_SEARCH, false));
    TEST_CHECK_NO_ERRNO(SetCapability(CAP_FOWNER, false));
    EnforceLayers(layers);
    _exit(DoOp(c.op, from.c_str(), to.c_str()) == 0 ? 0 : errno);
  }));
  int got = WIFEXITED(status) && WEXITSTATUS(status) != kSetup
                ? WEXITSTATUS(status)
                : -1;
  EXPECT_EQ(got, c.want) << "got " << ErrnoName(got) << ", want "
                         << ErrnoName(c.want);
}

const PermissionCase kPermissionCases[] = {
    {"LinkIntoReadOnlyDirectoryWithoutRefer",
     "b",
     {{kRefer, {}}},
     Op::kLink,
     "a/f",
     "b/l",
     EXDEV},
    {"LinkIntoReadOnlyDirectoryWithV1Ruleset",
     "b",
     {{kReadFile, {}}},
     Op::kLink,
     "a/f",
     "b/l",
     EXDEV},
    {"LinkIntoReadOnlyDirectoryWithRefer",
     "b",
     {{kRefer, {{".", kRefer}}}},
     Op::kLink,
     "a/f",
     "b/l",
     EACCES},
    {"LinkIntoReadOnlyDirectoryWithoutDomain",
     "b",
     {},
     Op::kLink,
     "a/f",
     "b/l",
     EACCES},
    {"LinkWithinReadOnlyDirectory",
     "b",
     {{kRefer, {}}},
     Op::kLink,
     "b/g",
     "b/l",
     EACCES},
    {"LinkOverExistingFileInReadOnlyDirectory",
     "b",
     {{kRefer, {}}},
     Op::kLink,
     "a/f",
     "b/g",
     EEXIST},
    {"RenameIntoReadOnlyDirectoryWithoutRefer",
     "b",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameIntoReadOnlyDirectoryWithRefer",
     "b",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},
    {"RenameOutOfReadOnlyDirectoryWithoutRefer",
     "a",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameOutOfReadOnlyDirectoryWithV1Ruleset",
     "a",
     {{kReadFile, {}}},
     Op::kRename,
     "a/f",
     "b/f",
     EXDEV},
    {"RenameOutOfReadOnlyDirectoryWithRefer",
     "a",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},
    {"RenameOutOfReadOnlyDirectoryWithoutDomain",
     "a",
     {},
     Op::kRename,
     "a/f",
     "b/f",
     EACCES},
    {"RenameDirectoryOutOfReadOnlyDirectoryWithoutRefer",
     "a",
     {{kRefer, {}}},
     Op::kRename,
     "a/D",
     "b/D",
     EXDEV},
    {"RenameWithinReadOnlyDirectory",
     "a",
     {{kRefer, {}}},
     Op::kRename,
     "a/f",
     "a/moved",
     EACCES},
    {"RenameMissingFileOutOfReadOnlyDirectory",
     "a",
     {{kRefer, {}}},
     Op::kRename,
     "a/nope",
     "b/f",
     ENOENT},
    {"RenameMissingFileOutOfReadOnlyDirectoryWithoutDomain",
     "a",
     {},
     Op::kRename,
     "a/nope",
     "b/f",
     ENOENT},
    {"RenameDirectoryIntoItselfInReadOnlyDirectory",
     "a",
     {},
     Op::kRename,
     "a/D",
     "a/D/x2",
     EINVAL},
    {"RenameReadOnlyDirectoryWithoutRefer",
     "a/D",
     {{kRefer, {}}},
     Op::kRename,
     "a/D",
     "b/D",
     EXDEV},
    {"RenameReadOnlyDirectoryWithRefer",
     "a/D",
     {{kRefer, {{".", kRefer}}}},
     Op::kRename,
     "a/D",
     "b/D",
     EACCES},
    {"WhiteoutOutOfReadOnlyDirectoryWithoutDomain",
     "a",
     {},
     Op::kWhiteout,
     "a/f",
     "b/f",
     EACCES},
    {"WhiteoutOutOfReadOnlyDirectoryWithoutRefer",
     "a",
     {{kRefer, {}}},
     Op::kWhiteout,
     "a/f",
     "b/f",
     EXDEV},
    {"WhiteoutOutOfReadOnlyDirectoryWithRefer",
     "a",
     {{kRefer, {{".", kRefer}}}},
     Op::kWhiteout,
     "a/f",
     "b/f",
     EACCES},
    {"WhiteoutIntoReadOnlyDirectoryWithoutDomain",
     "b",
     {},
     Op::kWhiteout,
     "a/f",
     "b/f",
     EACCES},
    {"WhiteoutIntoReadOnlyDirectoryWithoutRefer",
     "b",
     {{kRefer, {}}},
     Op::kWhiteout,
     "a/f",
     "b/f",
     EXDEV},
    {"WhiteoutIntoReadOnlyDirectoryWithRefer",
     "b",
     {{kRefer, {{".", kRefer}}}},
     Op::kWhiteout,
     "a/f",
     "b/f",
     EACCES},
    {"WhiteoutWithinReadOnlyDirectory",
     "a",
     {},
     Op::kWhiteout,
     "a/f",
     "a/moved",
     EACCES},
    {"WhiteoutReadOnlyDirectory",
     "a/D",
     {},
     Op::kWhiteout,
     "a/D",
     "b/D",
     EACCES},
    {"ExchangeOutOfReadOnlyDirectory",
     "a",
     {},
     Op::kExchange,
     "a/f",
     "b/g",
     EACCES},
    {"ExchangeIntoReadOnlyDirectory",
     "b",
     {},
     Op::kExchange,
     "a/f",
     "b/g",
     EACCES},
    {"ExchangeOutOfReadOnlyDirectoryWithoutRefer",
     "a",
     {{kRefer, {}}},
     Op::kExchange,
     "a/f",
     "b/g",
     EXDEV},
    {"ExchangeWithReadOnlyDirectory",
     "b/E",
     {},
     Op::kExchange,
     "a/D",
     "b/E",
     EACCES},
    {"RenameReadOnlyDirectoryWithoutDomain",
     "a/D",
     {},
     Op::kRename,
     "a/D",
     "b/D",
     EACCES},
    {"RenameReadOnlyDirectoryWithinSameParentWithoutDomain",
     "a/D",
     {},
     Op::kRename,
     "a/D",
     "a/D2",
     0},
    {"RenameReadOnlyDirectoryWithinSameParentWithDomain",
     "a/D",
     {{kRefer, {}}},
     Op::kRename,
     "a/D",
     "a/D2",
     0},
    {"LinkTrailingSlashInReadOnlyDirNonExistent",
     "b",
     {},
     Op::kLink,
     "a/f",
     "b/new/",
     ENOENT},
    {"LinkTrailingSlashInReadOnlyDirExisting",
     "b",
     {},
     Op::kLink,
     "a/f",
     "b/g/",
     EEXIST},
    {"LinkTrailingSlashWithoutReferNonExistent",
     "b",
     {{kRefer, {}}},
     Op::kLink,
     "a/f",
     "b/new/",
     ENOENT},
    {"LinkTrailingSlashWithoutReferExisting",
     "b",
     {{kRefer, {}}},
     Op::kLink,
     "a/f",
     "b/g/",
     EEXIST},
};

INSTANTIATE_TEST_SUITE_P(
    All, LandlockV2PermissionTest,
    ::testing::Combine(::testing::ValuesIn(kPermissionCases),
                       ::testing::Bool()),
    [](const ::testing::TestParamInfo<std::tuple<PermissionCase, bool>>& info) {
      return std::string(std::get<0>(info.param).name) +
             (std::get<1>(info.param) ? "OnTmpfs" : "");
    });

// InMountNamespace runs fn in a child process in a new mount namespace, and
// returns its exit status. fn may set up mounts.
int InMountNamespace(const std::function<void()>& fn) {
  return InSaveSafeChild([&] {
           TEST_PCHECK(UnshareMountNamespace() == 0);
           fn();
         })
      .ValueOrDie();
}

void ExpectExitErrno(int status, int want) {
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == want)
      << "exit status " << status << ", want " << ErrnoName(want);
}

TEST(LandlockV2Test, ReferThroughBindMount) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  ReferTree tree;
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string mnt = JoinPath(outer.path(), "mnt");
  ASSERT_THAT(mkdir(mnt.c_str(), 0755), SyscallSucceeds());
  const std::string root = tree.Path(".");
  const std::string from = JoinPath(mnt, "a/f");
  const std::string to = JoinPath(mnt, "b/f");
  const std::string outer_path = outer.path();

  // A rule on the bind-mounted directory, named through its original path,
  // applies beneath the mount.
  ExpectExitErrno(InMountNamespace([&] {
                    TEST_PCHECK(mount(root.c_str(), mnt.c_str(), nullptr,
                                      MS_BIND, nullptr) == 0);
                    ApplyFsPolicy(kRefer, root, kRefer);
                    _exit(rename(from.c_str(), to.c_str()) == 0 ? 0 : errno);
                  }),
                  0);
  ASSERT_THAT(rename(tree.Path("b/f").c_str(), tree.Path("a/f").c_str()),
              SyscallSucceeds());

  // A rule on a directory above the mount point applies beneath the mount.
  ExpectExitErrno(InMountNamespace([&] {
                    TEST_PCHECK(mount(root.c_str(), mnt.c_str(), nullptr,
                                      MS_BIND, nullptr) == 0);
                    ApplyFsPolicy(kRefer, outer_path, kRefer);
                    _exit(rename(from.c_str(), to.c_str()) == 0 ? 0 : errno);
                  }),
                  0);
  ASSERT_THAT(rename(tree.Path("b/f").c_str(), tree.Path("a/f").c_str()),
              SyscallSucceeds());

  // A rule on the directory that the mount covers does not apply beneath the
  // mount.
  ExpectExitErrno(
      InMountNamespace([&] {
        int covered = open(mnt.c_str(), O_PATH | O_CLOEXEC);
        TEST_PCHECK(covered >= 0);
        TEST_PCHECK(
            mount(root.c_str(), mnt.c_str(), nullptr, MS_BIND, nullptr) == 0);
        int fd = CreateRuleset(kRefer);
        landlock_path_beneath_attr rule = {};
        rule.allowed_access = kRefer;
        rule.parent_fd = covered;
        TEST_PCHECK(
            landlock_add_rule(fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) == 0);
        EnforceOrDie(fd);
        _exit(rename(from.c_str(), to.c_str()) == 0 ? 0 : errno);
      }),
      EXDEV);

  // A rename between two mounts fails with EXDEV, even if REFER is granted.
  const std::string to_original = tree.Path("b/f");
  ExpectExitErrno(
      InMountNamespace([&] {
        TEST_PCHECK(
            mount(root.c_str(), mnt.c_str(), nullptr, MS_BIND, nullptr) == 0);
        ApplyFsPolicy(kRefer, outer_path, kRefer);
        _exit(rename(from.c_str(), to_original.c_str()) == 0 ? 0 : errno);
      }),
      EXDEV);
}

TEST(LandlockV2Test, ReferGainAcrossMountPoint) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string outer_path = outer.path();
  const std::string mnt = JoinPath(outer_path, "mnt");
  ASSERT_THAT(mkdir(mnt.c_str(), 0755), SyscallSucceeds());
  const std::string a = JoinPath(mnt, "a");
  const std::string b = JoinPath(mnt, "b");
  const std::string from = JoinPath(a, "f");
  const std::string to = JoinPath(b, "f");

  for (uint64_t outer_access : {kRefer, kRefer | kReadFile}) {
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", mnt.c_str(), "tmpfs", 0, nullptr) == 0);
          TEST_PCHECK(mkdir(a.c_str(), 0755) == 0);
          TEST_PCHECK(mkdir(b.c_str(), 0755) == 0);
          int file = open(from.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(file >= 0);
          close(file);
          ApplyTwoDirPolicy(kRefer | kReadFile, outer_path, outer_access, b,
                            kReadFile);
          _exit(rename(from.c_str(), to.c_str()) == 0 ? 0 : errno);
        }),
        outer_access & kReadFile ? 0 : EXDEV);
  }
}

TEST(LandlockV2Test, ReferIsCheckedBeforeMountPointBusy) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  ReferTree tree;
  const std::string root = tree.Path(".");
  const std::string mnt = tree.Path("a/D");
  const std::string from = mnt;
  const std::string to = tree.Path("b/D");
  for (bool allow_refer : {false, true}) {
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", mnt.c_str(), "tmpfs", 0, nullptr) == 0);
          if (allow_refer) {
            ApplyFsPolicy(kRefer, root, kRefer);
          } else {
            ApplyFsPolicyDenyingAll(kRefer);
          }
          _exit(rename(from.c_str(), to.c_str()) == 0 ? 0 : errno);
        }),
        allow_refer ? EBUSY : EXDEV);
  }
}

TEST(LandlockV2Test, RenameDirectoryHoldingMountPoint) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  ReferTree tree;
  const std::string root = tree.Path(".");
  const std::string mnt = tree.Path("a/D");
  const std::string from = tree.Path("a");
  const std::string to = tree.Path("b/a");
  ExpectExitErrno(
      InMountNamespace([&] {
        TEST_PCHECK(mount("tmpfs", mnt.c_str(), "tmpfs", 0, nullptr) == 0);
        ApplyFsPolicy(kRefer, root, kRefer);
        _exit(rename(from.c_str(), to.c_str()) == 0 ? 0 : errno);
      }),
      0);
}

// The root of a filesystem is its own parent, so linking it into itself is a
// link within one directory, which fails with the EPERM of linking a
// directory, while linking it into a subdirectory needs REFER.
TEST(LandlockV2Test, LinkFilesystemRoot) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string outer_path = outer.path();
  const std::string mnt = JoinPath(outer_path, "mnt");
  ASSERT_THAT(mkdir(mnt.c_str(), 0755), SyscallSucceeds());
  const std::string sub = JoinPath(mnt, "sub");
  const std::string in_root = JoinPath(mnt, "l");
  const std::string in_sub = JoinPath(sub, "l");

  struct Case {
    const char* name;
    const std::string* rule_path;
    uint64_t handled;
    uint64_t sub_access;
    const std::string* to;
    int want;
  };
  const std::string none;
  const Case cases[] = {
      {"IntoRootWithoutRefer", &none, kRefer, 0, &in_root, EPERM},
      {"IntoRootWithoutMakeDir", &none, kMakeDir, 0, &in_root, EACCES},
      {"IntoSubdirectoryWithoutRefer", &none, kRefer, 0, &in_sub, EXDEV},
      {"IntoSubdirectoryWithReferAboveMount", &outer_path, kRefer, 0, &in_sub,
       EPERM},
      {"IntoSubdirectoryWithReferOnRoot", &mnt, kRefer, 0, &in_sub, EPERM},
      {"IntoSubdirectoryWithReferOnlyOnDestination", &sub, kRefer, 0, &in_sub,
       EXDEV},
      {"IntoSubdirectoryGainingReadDir", &outer_path, kRefer | kReadDir,
       kReadDir, &in_sub, EXDEV},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", mnt.c_str(), "tmpfs", 0, nullptr) == 0);
          TEST_PCHECK(mkdir(sub.c_str(), 0755) == 0);
          int fd = CreateRuleset(c.handled);
          if (!c.rule_path->empty()) {
            AddPathRule(fd, *c.rule_path, c.handled & kRefer);
          }
          if (c.sub_access != 0) {
            AddPathRule(fd, sub, c.sub_access);
          }
          EnforceOrDie(fd);
          _exit(link(mnt.c_str(), c.to->c_str()) == 0 ? 0 : errno);
        }),
        c.want);
  }
}

// The root of a bind mount is its own old parent for the checks of a link
// between directories, so that rules on its parent outside the mount do not
// apply, while that parent still decides whether the link is within one
// directory.
TEST(LandlockV2Test, LinkBindMountRoot) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string x = JoinPath(outer.path(), "x");
  const std::string y = JoinPath(x, "y");
  const std::string mnt = JoinPath(outer.path(), "mnt");
  const std::string sub = JoinPath(mnt, "sub");
  for (const std::string& dir : {x, y, mnt}) {
    ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
  }
  ASSERT_THAT(mkdir(JoinPath(y, "sub").c_str(), 0755), SyscallSucceeds());
  const std::string in_root = JoinPath(mnt, "l");
  const std::string in_sub = JoinPath(sub, "l");

  struct Case {
    const char* name;
    std::vector<ResolvedLayer> layers;
    const std::string* to;
    int want;
  };
  const Case cases[] = {
      {"IntoSubdirectoryWithReferOnRealParent",
       {{kRefer, {{x, kRefer}, {sub, kRefer}}}},
       &in_sub,
       EXDEV},
      {"IntoSubdirectoryGainingRightOfRealParent",
       {{kRefer | kReadDir, {{mnt, kRefer}, {sub, kReadDir}, {x, kReadDir}}}},
       &in_sub,
       EXDEV},
      {"IntoSubdirectoryWithReferOnRoot",
       {{kRefer, {{mnt, kRefer}, {sub, kRefer}}}},
       &in_sub,
       EPERM},
      {"IntoRootWithoutRefer", {{kRefer, {}}}, &in_root, EXDEV},
      {"IntoRootWithReferOnRoot", {{kRefer, {{mnt, kRefer}}}}, &in_root, EPERM},
      {"IntoRootWithReferOnRealParent",
       {{kRefer, {{x, kRefer}}}},
       &in_root,
       EXDEV},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ExpectExitErrno(InMountNamespace([&] {
                      TEST_PCHECK(mount(y.c_str(), mnt.c_str(), nullptr,
                                        MS_BIND, nullptr) == 0);
                      EnforceLayers(c.layers);
                      _exit(link(mnt.c_str(), c.to->c_str()) == 0 ? 0 : errno);
                    }),
                    c.want);
  }
}

// The root of a bind mount, reached through a directory that was moved out
// of the mount's subtree, is its own old parent for the checks of a rename
// between directories, including the rights to remove it.
TEST(LandlockV2Test, RenameBindMountRoot) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  // Linux kernels without the fix of Landlock erratum 3 handle directories
  // disconnected from the root of their mount differently.
  SKIP_IF(!IsRunningOnGvisor() && !LandlockErratumFixed(3));
  constexpr uint64_t kMoveDir = kRefer | kMakeDir | kRemoveDir;
  enum class Kind {
    kRename,
    kRenameWithinParent,
    kExchangeWithRoot,
    kExchangeRootAsRenamed,
  };
  struct Case {
    const char* name;
    uint64_t handled;
    bool rule_on_x;
    bool rule_on_y;
    bool rule_on_q_w;
    Kind kind;
    int want;
  };
  const Case cases[] = {
      {"WithoutRemoveDirOnRoot", kMoveDir, true, false, true, Kind::kRename,
       EACCES},
      {"WithReferOnlyOnRealParent", kRefer, true, false, true, Kind::kRename,
       EXDEV},
      {"WithRulesOnRootAndDestination", kMoveDir, false, true, true,
       Kind::kRename, 0},
      {"WithinRealParent", kMoveDir, true, false, false,
       Kind::kRenameWithinParent, 0},
      {"ExchangeWithRootAsReplacedFile", kMoveDir, true, false, true,
       Kind::kExchangeWithRoot, 0},
      {"ExchangeRootAsRenamedWithoutRemoveDirOnRoot", kMoveDir, true, false,
       true, Kind::kExchangeRootAsRenamed, EACCES},
      {"ExchangeRootAsRenamedWithRulesOnRootAndDestination", kMoveDir, false,
       true, true, Kind::kExchangeRootAsRenamed, 0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    if ((c.kind == Kind::kExchangeWithRoot ||
         c.kind == Kind::kExchangeRootAsRenamed) &&
        !RenameExchangeSupported()) {
      continue;
    }
    const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string x = JoinPath(outer.path(), "x");
    const std::string y = JoinPath(x, "y");
    const std::string q = JoinPath(outer.path(), "q");
    const std::string m = JoinPath(outer.path(), "m");
    for (const std::string& dir :
         {x, y, JoinPath(y, "z"), JoinPath(y, "w"), q, m}) {
      ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
    }
    std::vector<std::pair<std::string, uint64_t>> rules;
    if (c.rule_on_x) {
      rules.push_back({x, c.handled});
    }
    if (c.rule_on_y) {
      rules.push_back({JoinPath(x, "z/y"), c.handled});
    }
    if (c.rule_on_q_w) {
      rules.push_back({JoinPath(q, "w"), c.handled});
    }
    const std::vector<ResolvedLayer> layers = {{c.handled, rules}};
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount(y.c_str(), m.c_str(), nullptr, MS_BIND, nullptr) ==
                      0);
          const int zfd = open(JoinPath(m, "z").c_str(),
                               O_DIRECTORY | O_RDONLY | O_CLOEXEC);
          TEST_PCHECK(zfd >= 0);
          const int wfd = open(JoinPath(m, "w").c_str(),
                               O_DIRECTORY | O_RDONLY | O_CLOEXEC);
          TEST_PCHECK(wfd >= 0);
          // Move z, w and then y out of the subtree of m.
          TEST_PCHECK(
              rename(JoinPath(y, "z").c_str(), JoinPath(x, "z").c_str()) == 0);
          TEST_PCHECK(
              rename(JoinPath(y, "w").c_str(), JoinPath(q, "w").c_str()) == 0);
          TEST_PCHECK(rename(y.c_str(), JoinPath(x, "z/y").c_str()) == 0);
          TEST_PCHECK(mkdir(JoinPath(q, "w/k").c_str(), 0755) == 0);
          EnforceLayers(layers);
          int rc = 0;
          switch (c.kind) {
            case Kind::kRename:
              rc = renameat(zfd, "y", wfd, "y");
              break;
            case Kind::kRenameWithinParent:
              rc = renameat(zfd, "y", zfd, "y2");
              break;
            case Kind::kExchangeWithRoot:
              rc = syscall(SYS_renameat2, wfd, "k", zfd, "y", RENAME_EXCHANGE);
              break;
            case Kind::kExchangeRootAsRenamed:
              rc = syscall(SYS_renameat2, zfd, "y", wfd, "k", RENAME_EXCHANGE);
              break;
          }
          _exit(rc == 0 ? 0 : errno);
        }),
        c.want);
  }
}

constexpr uint64_t kMoveDirRights = kRefer | kMakeDir | kRemoveDir;
constexpr uint64_t kReferMoveFile = kRefer | kMoveFile;

// A rule on the topmost directory of the ancestor walk counts toward the
// rights that a link or rename needs, but does not keep a moved file from
// gaining a right, unless every layer grants every right that it handles on
// both directories. The test runs in a tmpfs mounted beneath the root of the
// mount namespace, which is the topmost directory.
TEST(LandlockV2Test, RuleOnTopmostDirectory) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string outer_path = outer.path();
  const std::string mnt = JoinPath(outer_path, "mnt");
  ASSERT_THAT(mkdir(mnt.c_str(), 0755), SyscallSucceeds());
  const std::string a = JoinPath(mnt, "a");
  const std::string b = JoinPath(mnt, "b");
  const std::string root = "/";

  struct Case {
    const char* name;
    std::vector<ResolvedLayer> layers;
    Op op;
    const char* from;
    const char* to;
    int want;
  };
  const Case cases[] = {
      {"RenameFileGainingRightOfTopmost",
       {{kFsAccessV2,
         {{root, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}}},
       Op::kRename,
       "a/f",
       "b/f",
       EXDEV},
      {"LinkGainingRightOfTopmost",
       {{kFsAccessV2,
         {{root, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}}},
       Op::kLink,
       "a/f",
       "b/f2",
       EXDEV},
      {"RenameDirectoryGainingRightOfTopmost",
       {{kFsAccessV2,
         {{root, kReadDir},
          {a, kMoveDirRights},
          {b, kMoveDirRights | kReadDir}}}},
       Op::kRename,
       "a/d",
       "b/d",
       EXDEV},
      {"TopmostGrantsAllOtherRights",
       {{kFsAccessV2,
         {{root, kFsAccessV2 & ~kReferMoveFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}}},
       Op::kRename,
       "a/f",
       "b/f",
       0},
      {"RuleOnDirectoryBelowTopmost",
       {{kFsAccessV2,
         {{outer_path, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}}},
       Op::kRename,
       "a/f",
       "b/f",
       0},
      {"RuleOnMountRoot",
       {{kFsAccessV2,
         {{mnt, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}}},
       Op::kRename,
       "a/f",
       "b/f",
       0},
      {"TopmostGrantsNeededRights",
       {{kReferMoveFile, {{root, kReferMoveFile}}}},
       Op::kRename,
       "a/f",
       "b/f",
       0},
      {"TopmostGrantsAllRightsInOneLayer",
       {{kReferMoveFile | kReadFile,
         {{root, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}},
        {kRefer | kWriteFile, {{a, kRefer}, {b, kRefer}}}},
       Op::kRename,
       "a/f",
       "b/f",
       EXDEV},
      {"TopmostGrantsAllRightsInEachLayer",
       {{kReferMoveFile | kReadFile,
         {{root, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}},
        {kRefer, {{a, kRefer}, {b, kRefer}}}},
       Op::kRename,
       "a/f",
       "b/f",
       0},
      {"RenameDirectoryGainingReferOfTopmost",
       {{kFsAccessV2,
         {{root, kRefer}, {a, kMakeDir | kRemoveDir}, {b, kMoveDirRights}}}},
       Op::kRename,
       "a/d",
       "b/d",
       EXDEV},
      {"RenameDirectoryGainingReferOfTopmostWithRuleOnIt",
       {{kFsAccessV2,
         {{root, kRefer},
          {a, kMakeDir | kRemoveDir},
          {b, kMoveDirRights},
          {JoinPath(a, "d"), kRefer}}}},
       Op::kRename,
       "a/d",
       "b/d",
       0},
      {"RenameDirectoryGainingReferOfTopmostWithAllRightsGranted",
       {{kMoveDirRights,
         {{root, kRefer}, {a, kMakeDir | kRemoveDir}, {b, kMoveDirRights}}}},
       Op::kRename,
       "a/d",
       "b/d",
       0},
      {"ExchangeDirectoryGainingReferOfTopmost",
       {{kFsAccessV2,
         {{root, kRefer},
          {a, kMakeDir | kRemoveDir | kMoveFile},
          {b, kMoveDirRights | kMoveFile}}}},
       Op::kExchange,
       "a/d",
       "b/g",
       EXDEV},
      {"ExchangeFileWithDirectoryGainingReferOfTopmost",
       {{kFsAccessV2,
         {{root, kRefer},
          {a, kMakeDir | kRemoveDir | kMoveFile},
          {b, kMoveDirRights | kMoveFile}}}},
       Op::kExchange,
       "b/g",
       "a/d",
       EXDEV},
      {"ExchangeFileLosingReferOfTopmost",
       {{kFsAccessV2,
         {{root, kRefer},
          {a, kMoveDirRights | kMoveFile},
          {b, kMakeDir | kRemoveDir | kMoveFile}}}},
       Op::kExchange,
       "a/d",
       "b/g",
       0},
      {"RuleOnMovedFile",
       {{kFsAccessV2,
         {{root, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile},
          {JoinPath(a, "f"), kReadFile}}}},
       Op::kRename,
       "a/f",
       "b/f",
       0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const std::string from = JoinPath(mnt, c.from);
    const std::string to = JoinPath(mnt, c.to);
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", mnt.c_str(), "tmpfs", 0, nullptr) == 0);
          for (const std::string& dir : {a, b, JoinPath(a, "d")}) {
            TEST_PCHECK(mkdir(dir.c_str(), 0755) == 0);
          }
          for (const std::string& file : {JoinPath(a, "f"), JoinPath(b, "g")}) {
            int fd = open(file.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            TEST_PCHECK(fd >= 0);
            close(fd);
          }
          EnforceLayers(c.layers);
          _exit(DoOp(c.op, from.c_str(), to.c_str()) == 0 ? 0 : errno);
        }),
        c.want);
  }
}

// When a directory was moved out of the subtree of a bind mount that was
// then lazily unmounted, the root of the bind mount is the topmost directory
// of the ancestor walk from that directory, so its rule does not keep a moved
// file from gaining a right.
TEST(LandlockV2Test, RuleOnRootOfDetachedBindMount) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  // Linux kernels without the fix of Landlock erratum 3 handle directories
  // disconnected from the root of their mount differently.
  SKIP_IF(!IsRunningOnGvisor() && !LandlockErratumFixed(3));
  struct Case {
    const char* name;
    bool detach;
    bool rule_on_x;
    uint64_t rule_access;
    int want;
  };
  const Case cases[] = {
      {"Detached", true, false, kReadFile, EXDEV},
      {"DetachedRootGrantsAllOtherRights", true, false,
       kFsAccessV2 & ~kReferMoveFile, 0},
      {"DetachedRuleOnFilesystemAncestor", true, true, kReadFile, 0},
      {"Mounted", false, false, kReadFile, 0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string x = JoinPath(outer.path(), "x");
    const std::string y = JoinPath(x, "y");
    const std::string z = JoinPath(y, "z");
    const std::string mnt = JoinPath(outer.path(), "B");
    for (const std::string& dir :
         {x, y, z, JoinPath(z, "a"), JoinPath(z, "b"), mnt}) {
      ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
    }
    int file =
        open(JoinPath(z, "a/f").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    ASSERT_THAT(file, SyscallSucceeds());
    close(file);
    const std::string moved_z = JoinPath(x, "z");
    const std::vector<ResolvedLayer> layers = {
        {kFsAccessV2,
         {{c.rule_on_x ? x : y, c.rule_access},
          {JoinPath(moved_z, "a"), kReferMoveFile},
          {JoinPath(moved_z, "b"), kReferMoveFile | kReadFile}}}};
    ExpectExitErrno(InMountNamespace([&] {
                      TEST_PCHECK(mount(y.c_str(), mnt.c_str(), nullptr,
                                        MS_BIND, nullptr) == 0);
                      const int zfd = open(JoinPath(mnt, "z").c_str(),
                                           O_DIRECTORY | O_RDONLY | O_CLOEXEC);
                      TEST_PCHECK(zfd >= 0);
                      TEST_PCHECK(rename(z.c_str(), moved_z.c_str()) == 0);
                      if (c.detach) {
                        TEST_PCHECK(umount2(mnt.c_str(), MNT_DETACH) == 0);
                      }
                      EnforceLayers(layers);
                      _exit(renameat(zfd, "a/f", zfd, "b/f") == 0 ? 0 : errno);
                    }),
                    c.want);
  }
}

// A directory moved from a directory that was moved out of the subtree of a
// lazily unmounted bind mount gains REFER if REFER is granted on its old
// parent only by the rule on the root of the bind mount, which is the topmost
// directory of the ancestor walk from the old parent but not from the new
// parent, which is still in the subtree.
TEST(LandlockV2Test, ReferOfRootOfDetachedBindMount) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  // Linux kernels without the fix of Landlock erratum 3 handle directories
  // disconnected from the root of their mount differently.
  SKIP_IF(!IsRunningOnGvisor() && !LandlockErratumFixed(3));
  struct Case {
    const char* name;
    bool detach;
    bool rule_on_d;
    bool reverse;
    int want;
  };
  const Case cases[] = {
      {"Detached", true, false, false, EXDEV},
      {"DetachedRuleOnMovedDirectory", true, true, false, 0},
      {"DetachedReverseDirection", true, false, true, 0},
      {"Mounted", false, false, false, 0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string sub = JoinPath(outer.path(), "sub");
    const std::string mnt = JoinPath(outer.path(), "B");
    const std::string moved_x = JoinPath(outer.path(), "x");
    const std::string d_init =
        c.reverse ? JoinPath(sub, "y/d") : JoinPath(sub, "x/d");
    for (const std::string& dir :
         {sub, JoinPath(sub, "x"), JoinPath(sub, "y"), d_init, mnt}) {
      ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
    }
    std::vector<std::pair<std::string, uint64_t>> rules = {
        {moved_x, kMakeDir | kRemoveDir},
        {JoinPath(sub, "y"), kMakeDir | kRemoveDir},
        {sub, kRefer}};
    if (c.rule_on_d) {
      rules.push_back({JoinPath(moved_x, "d"), kRefer});
    }
    const std::vector<ResolvedLayer> layers = {{kFsAccessV2, rules}};
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(
              mount(sub.c_str(), mnt.c_str(), nullptr, MS_BIND, nullptr) == 0);
          const int xfd = open(JoinPath(mnt, "x").c_str(),
                               O_DIRECTORY | O_RDONLY | O_CLOEXEC);
          TEST_PCHECK(xfd >= 0);
          const int yfd = open(JoinPath(mnt, "y").c_str(),
                               O_DIRECTORY | O_RDONLY | O_CLOEXEC);
          TEST_PCHECK(yfd >= 0);
          TEST_PCHECK(rename(JoinPath(sub, "x").c_str(), moved_x.c_str()) == 0);
          if (c.detach) {
            TEST_PCHECK(umount2(mnt.c_str(), MNT_DETACH) == 0);
          }
          EnforceLayers(layers);
          int rc = c.reverse ? renameat(yfd, "d", xfd, "d")
                             : renameat(xfd, "d", yfd, "d");
          _exit(rc == 0 ? 0 : errno);
        }),
        c.want);
  }
}

// In a chroot, the ancestor walk continues past the root of the chroot to the
// root of the mount namespace, which is the topmost directory. The chroot is
// the root of a tmpfs mounted beneath it.
TEST(LandlockV2Test, RuleOnTopmostDirectoryAboveChroot) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string mnt = JoinPath(outer.path(), "mnt");
  ASSERT_THAT(mkdir(mnt.c_str(), 0755), SyscallSucceeds());
  const std::string a = JoinPath(mnt, "a");
  const std::string b = JoinPath(mnt, "b");
  const std::string root = "/";

  struct Case {
    const char* name;
    ResolvedLayer layer;
    int want;
  };
  const Case cases[] = {
      {"RuleOnTopmostGainedRight",
       {kFsAccessV2,
        {{root, kReadFile},
         {a, kReferMoveFile},
         {b, kReferMoveFile | kReadFile}}},
       EXDEV},
      {"RuleOnChrootRootGainedRight",
       {kFsAccessV2,
        {{mnt, kReadFile},
         {a, kReferMoveFile},
         {b, kReferMoveFile | kReadFile}}},
       0},
      {"RuleOnTopmostNeededRights",
       {kReferMoveFile, {{root, kReferMoveFile}}},
       0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const std::vector<ResolvedLayer> layers = {c.layer};
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", mnt.c_str(), "tmpfs", 0, nullptr) == 0);
          TEST_PCHECK(mkdir(a.c_str(), 0755) == 0);
          TEST_PCHECK(mkdir(b.c_str(), 0755) == 0);
          int file = open(JoinPath(a, "f").c_str(),
                          O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(file >= 0);
          close(file);
          int fd = CreateRuleset(layers[0].handled);
          for (const auto& rule : layers[0].rules) {
            AddPathRule(fd, rule.first, rule.second);
          }
          TEST_PCHECK(chroot(mnt.c_str()) == 0);
          TEST_PCHECK(chdir("/") == 0);
          EnforceOrDie(fd);
          _exit(rename("/a/f", "/b/f") == 0 ? 0 : errno);
        }),
        c.want);
  }
}

// With the fix of Landlock erratum 4, RENAME_WHITEOUT also needs MAKE_REG on
// the source directory, where it leaves a whiteout. Linux kernels without the
// fix do not check it.
TEST(LandlockV2Test, WhiteoutNeedsMakeRegOnSourceDirectory) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!IsRunningOnGvisor() && !LandlockErratumFixed(4));
  ReferTree tree;
  const std::vector<ResolvedLayer> layers = ResolveLayers(
      tree, {{kRefer | kMoveFile,
              {{"a", kRefer | kRemoveFile}, {"b", kRefer | kMoveFile}}}});
  EXPECT_EQ(RunOp(layers, Op::kWhiteout, tree.Path("a/f"), tree.Path("b/f")),
            EACCES);
  EXPECT_EQ(RunOp(layers, Op::kRename, tree.Path("a/f"), tree.Path("b/f")), 0);
}

// A rule on a directory stays on the directory when it is renamed, so it
// applies to the files beneath the directory at its new path.
TEST(LandlockV2Test, RuleFollowsRenamedDirectory) {
  SKIP_IF(LandlockAbiVersion() < 2);
  struct Case {
    const char* name;
    bool rule_on_directory;
    bool rule_on_old_parent;
    // Whether the directory moves after the rule is added but before the
    // domain is enforced, rather than with the domain.
    bool move_before_enforce;
    int want;
  };
  const Case cases[] = {
      {"MovedWithDomain", true, false, false, 0},
      {"MovedBeforeEnforce", true, false, true, 0},
      {"MovedWithDomainWithoutRule", false, false, false, EACCES},
      {"LostOldParentRightAfterRename", false, true, false, EACCES},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ReferTree tree;
    const std::string from = tree.Path("a/D");
    const std::string to = tree.Path("b/D");
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      int fd = CreateRuleset(kMoveDirRights | kReadFile);
      AddPathRule(fd, tree.Path("a"),
                  kMoveDirRights | (c.rule_on_old_parent ? kReadFile : 0));
      AddPathRule(fd, tree.Path("b"), kMoveDirRights);
      if (c.rule_on_directory) {
        AddPathRule(fd, from, kReadFile);
      }
      if (c.move_before_enforce) {
        TEST_PCHECK(rename(from.c_str(), to.c_str()) == 0);
        EnforceOrDie(fd);
      } else {
        EnforceOrDie(fd);
        TEST_PCHECK(rename(from.c_str(), to.c_str()) == 0);
      }
      MaybeSave();
      _exit(OpenErrno(tree.Path("b/D/x"), O_RDONLY));
    }));
    ExpectExitErrno(status, c.want);
  }
}

// When the root of the mount namespace is the root of the mount of a link or
// rename, as after pivot_root(2) to a tmpfs, the ancestor walk reaches it
// from beneath, so a rule on it keeps a moved file from gaining a right,
// unlike the rule on / in RuleOnTopmostDirectory.
TEST(LandlockV2Test, RuleOnRootOfPivotedRoot) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string mnt = JoinPath(outer.path(), "mnt");
  ASSERT_THAT(mkdir(mnt.c_str(), 0755), SyscallSucceeds());
  const std::string root = "/";
  const std::string a = "/a";
  const std::string b = "/b";

  struct Case {
    const char* name;
    std::vector<ResolvedLayer> layers;
    Op op;
    const char* from;
    const char* to;
    int want;
  };
  const Case cases[] = {
      {"RenameFileWithRuleOnRoot",
       {{kFsAccessV2,
         {{root, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}}},
       Op::kRename,
       "/a/f",
       "/b/f",
       0},
      {"LinkFileWithRuleOnRoot",
       {{kFsAccessV2,
         {{root, kReadFile},
          {a, kReferMoveFile},
          {b, kReferMoveFile | kReadFile}}}},
       Op::kLink,
       "/a/f",
       "/b/l",
       0},
      {"RenameDirectoryWithRuleOnRoot",
       {{kFsAccessV2,
         {{root, kReadDir},
          {a, kMoveDirRights},
          {b, kMoveDirRights | kReadDir}}}},
       Op::kRename,
       "/a/d",
       "/b/d",
       0},
      {"RenameDirectoryWithReferOnRoot",
       {{kFsAccessV2,
         {{root, kRefer}, {a, kMakeDir | kRemoveDir}, {b, kMoveDirRights}}}},
       Op::kRename,
       "/a/d",
       "/b/d",
       0},
      {"RenameFileGainingRightNotOnRoot",
       {{kFsAccessV2,
         {{root, kReferMoveFile}, {b, kReferMoveFile | kReadFile}}}},
       Op::kRename,
       "/a/f",
       "/b/f",
       EXDEV},
      {"RenameFileWithoutRuleOnRoot",
       {{kFsAccessV2, {{a, kReferMoveFile}, {b, kReferMoveFile | kReadFile}}}},
       Op::kRename,
       "/a/f",
       "/b/f",
       EXDEV},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", mnt.c_str(), "tmpfs", 0, nullptr) == 0);
          TEST_PCHECK(mkdir(JoinPath(mnt, "old").c_str(), 0755) == 0);
          TEST_PCHECK(chdir(mnt.c_str()) == 0);
          TEST_PCHECK(syscall(SYS_pivot_root, ".", "old") == 0);
          TEST_PCHECK(chdir("/") == 0);
          TEST_PCHECK(umount2("/old", MNT_DETACH) == 0);
          TEST_PCHECK(rmdir("/old") == 0);
          for (const char* dir : {"/a", "/b", "/a/d"}) {
            TEST_PCHECK(mkdir(dir, 0755) == 0);
          }
          int fd = open("/a/f", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(fd >= 0);
          close(fd);
          EnforceLayers(c.layers);
          _exit(DoOp(c.op, c.from, c.to) == 0 ? 0 : errno);
        }),
        c.want);
  }
}

// A directory moved out of the subtree of a bind mount that stays mounted is
// disconnected from the root of the mount. For a move or link between it and
// a directory still in the subtree, rules on the root of the bind mount and on
// the ancestors of the disconnected directory in its filesystem apply to it,
// whether the operation names it through a file descriptor or through a
// /proc/self/fd path.
TEST(LandlockV2Test, DisconnectedDirectoryInAttachedBindMount) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  // Linux kernels without the fix of Landlock erratum 3 handle directories
  // disconnected from the root of their mount differently.
  SKIP_IF(!IsRunningOnGvisor() && !LandlockErratumFixed(3));
  // kOut moves x/f from the disconnected directory x into y, and kIn moves
  // y/g from y into x.
  enum class Kind { kRenameOut, kRenameIn, kLinkOut, kLinkIn };
  struct Case {
    const char* name;
    uint64_t handled;
    // Paths relative to the root of a tmpfs that holds the bind-mounted
    // directory s, with x and y in it, the mount point B, and P, to which x
    // moves.
    std::vector<std::pair<const char*, uint64_t>> rules;
    Kind kind;
    int want;
  };
  const Case cases[] = {
      {"RenameOutWithReferOnBindMountRoot",
       kRefer,
       {{"s", kRefer}},
       Kind::kRenameOut,
       0},
      {"RenameOutWithReferOnRealParentOnly",
       kRefer,
       {{"P", kRefer}},
       Kind::kRenameOut,
       EXDEV},
      {"RenameOutWithReferOnRealParentAndBindMountRoot",
       kRefer,
       {{"P", kRefer}, {"s", kRefer}},
       Kind::kRenameOut,
       0},
      {"RenameOutWithReferOnBothParents",
       kRefer,
       {{"P/x", kRefer}, {"s/y", kRefer}},
       Kind::kRenameOut,
       0},
      {"RenameOutWithReferOnFilesystemRoot",
       kRefer,
       {{".", kRefer}},
       Kind::kRenameOut,
       0},
      {"RenameInWithReferOnBindMountRoot",
       kRefer,
       {{"s", kRefer}},
       Kind::kRenameIn,
       0},
      {"RenameInGainingRightOfRealAncestor",
       kRefer | kReadFile,
       {{"s", kRefer}, {"P", kReadFile}},
       Kind::kRenameIn,
       EXDEV},
      {"RenameOutLosingRightOfRealAncestor",
       kRefer | kReadFile,
       {{"s", kRefer}, {"P", kReadFile}},
       Kind::kRenameOut,
       0},
      {"RenameInWithRightOnBindMountRoot",
       kRefer | kReadFile,
       {{"s", kRefer | kReadFile}, {"P", kReadFile}},
       Kind::kRenameIn,
       0},
      {"LinkOutThroughProcWithReferOnBindMountRoot",
       kRefer,
       {{"s", kRefer}},
       Kind::kLinkOut,
       0},
      {"LinkOutThroughProcWithReferOnRealParentOnly",
       kRefer,
       {{"P", kRefer}},
       Kind::kLinkOut,
       EXDEV},
      {"LinkInThroughProcWithReferOnBindMountRoot",
       kRefer,
       {{"s", kRefer}},
       Kind::kLinkIn,
       0},
      {"LinkInThroughProcGainingRightOfRealAncestor",
       kRefer | kReadFile,
       {{"s", kRefer}, {"P", kReadFile}},
       Kind::kLinkIn,
       EXDEV},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string t = outer.path();
    std::vector<std::pair<std::string, uint64_t>> rules;
    for (const auto& rule : c.rules) {
      rules.push_back(
          {std::string(rule.first) == "." ? t : JoinPath(t, rule.first),
           rule.second});
    }
    const std::vector<ResolvedLayer> layers = {{c.handled, rules}};
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", t.c_str(), "tmpfs", 0, nullptr) == 0);
          for (const char* dir : {"s", "s/x", "s/y", "B", "P"}) {
            TEST_PCHECK(mkdir(JoinPath(t, dir).c_str(), 0755) == 0);
          }
          for (const char* file : {"s/x/f", "s/y/g"}) {
            int fd = open(JoinPath(t, file).c_str(),
                          O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            TEST_PCHECK(fd >= 0);
            close(fd);
          }
          TEST_PCHECK(mount(JoinPath(t, "s").c_str(), JoinPath(t, "B").c_str(),
                            nullptr, MS_BIND, nullptr) == 0);
          const int xfd = open(JoinPath(t, "B/x").c_str(),
                               O_DIRECTORY | O_RDONLY | O_CLOEXEC);
          TEST_PCHECK(xfd >= 0);
          const int yfd = open(JoinPath(t, "B/y").c_str(),
                               O_DIRECTORY | O_RDONLY | O_CLOEXEC);
          TEST_PCHECK(yfd >= 0);
          const int ffd = openat(xfd, "f", O_PATH | O_CLOEXEC);
          TEST_PCHECK(ffd >= 0);
          const int gfd = openat(yfd, "g", O_PATH | O_CLOEXEC);
          TEST_PCHECK(gfd >= 0);
          TEST_PCHECK(rename(JoinPath(t, "s/x").c_str(),
                             JoinPath(t, "P/x").c_str()) == 0);
          EnforceLayers(layers);
          int rc = -1;
          switch (c.kind) {
            case Kind::kRenameOut:
              rc = renameat(xfd, "f", yfd, "f");
              break;
            case Kind::kRenameIn:
              rc = renameat(yfd, "g", xfd, "g");
              break;
            case Kind::kLinkOut:
              rc = linkat(AT_FDCWD,
                          ("/proc/self/fd/" + std::to_string(ffd)).c_str(), yfd,
                          "l", AT_SYMLINK_FOLLOW);
              break;
            case Kind::kLinkIn:
              rc = linkat(AT_FDCWD,
                          ("/proc/self/fd/" + std::to_string(gfd)).c_str(), xfd,
                          "l", AT_SYMLINK_FOLLOW);
              break;
          }
          _exit(rc == 0 ? 0 : errno);
        }),
        c.want);
  }
}

// RENAME_NOREPLACE needs REFER between directories, fails with EEXIST before
// the Landlock checks if the destination exists, and checks Landlock before
// destination write permission. Runs on TEST_TMPDIR (skipping EINVAL on shared
// gofer) and on tmpfs.
TEST(LandlockV2Test, RenameNoReplace) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const bool can_unshare = CanUnshareMountNamespace();
  struct Case {
    const char* name;
    bool readonly_dest;
    std::vector<Layer> layers;
    const char* to;
    int want;
  };
  const Case cases[] = {
      {"WithRefer",
       false,
       {{kRefer | kMoveFile,
         {{"a", kRefer | kMoveFile}, {"b", kRefer | kMoveFile}}}},
       "b/f",
       0},
      {"WithoutRefer",
       false,
       {{kRefer | kMoveFile, {{"a", kMoveFile}, {"b", kMoveFile}}}},
       "b/f",
       EXDEV},
      {"OverExistingFileWithoutRefer",
       false,
       {{kRefer | kMoveFile, {{"a", kMoveFile}, {"b", kMoveFile}}}},
       "b/g",
       EEXIST},
      {"GainingReadFile",
       false,
       {{kRefer | kMoveFile | kReadFile,
         {{"a", kRefer | kMoveFile}, {"b", kRefer | kMoveFile | kReadFile}}}},
       "b/f",
       EXDEV},
      {"IntoReadOnlyDirWithoutRefer",
       true,
       {{kRefer | kMoveFile, {{"a", kMoveFile}, {"b", kMoveFile}}}},
       "b/f",
       EXDEV},
      {"IntoReadOnlyDirWithRefer",
       true,
       {{kRefer | kMoveFile,
         {{"a", kRefer | kMoveFile}, {"b", kRefer | kMoveFile}}}},
       "b/f",
       EACCES},
      {"OverExistingInReadOnlyDirWithoutRefer",
       true,
       {{kRefer | kMoveFile, {{"a", kMoveFile}, {"b", kMoveFile}}}},
       "b/g",
       EEXIST},
  };
  for (bool on_tmpfs : {false, true}) {
    if (on_tmpfs && !can_unshare) {
      continue;
    }
    for (const Case& c : cases) {
      SCOPED_TRACE(std::string(c.name) + (on_tmpfs ? "OnTmpfs" : ""));
      ReferTree tree;
      const std::string root = tree.Path(".");
      const std::string b = tree.Path("b");
      auto restore = Cleanup([&] { chmod(b.c_str(), 0755); });
      const std::vector<ResolvedLayer> layers = ResolveLayers(tree, c.layers);
      const std::string from = tree.Path("a/f");
      const std::string to = tree.Path(c.to);
      int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
        if (on_tmpfs) {
          TEST_PCHECK(UnshareMountNamespace() == 0);
          TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0, nullptr) == 0);
          ReferTree::Populate(root);
        }
        if (c.readonly_dest) {
          TEST_PCHECK(chmod(b.c_str(), 0555) == 0);
          TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
          TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_READ_SEARCH, false));
          TEST_CHECK_NO_ERRNO(SetCapability(CAP_FOWNER, false));
        }
        EnforceLayers(layers);
        _exit(DoOp(Op::kNoReplace, from.c_str(), to.c_str()) == 0 ? 0 : errno);
      }));
      // Shared gofer rejects RENAME_NOREPLACE with EINVAL.
      if (!on_tmpfs && IsRunningOnGvisor() && !OnFuseMount() &&
          WIFEXITED(status) && WEXITSTATUS(status) == EINVAL) {
        continue;
      }
      ExpectExitErrno(status, c.want);
    }
  }
}

// A link or rename between mounts fails with EXDEV before the Landlock checks,
// even when the domain denies the operation.
TEST(LandlockV2Test, CrossMountCheckComesBeforeLandlock) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string m1 = JoinPath(outer.path(), "m1");
  const std::string m2 = JoinPath(outer.path(), "m2");
  const std::string m3 = JoinPath(outer.path(), "m3");
  for (const std::string& dir : {m1, m2, m3}) {
    ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
  }
  struct Case {
    const char* name;
    uint64_t handled;
    Op op;
    std::string from;
    std::string to;
  };
  const Case cases[] = {
      // m1 and m2 are different tmpfs filesystems.
      {"RenameBetweenFilesystems", kFsAccessV2, Op::kRename,
       JoinPath(m1, "a/f"), JoinPath(m2, "f")},
      {"LinkBetweenFilesystems", kFsAccessV2, Op::kLink, JoinPath(m1, "a/f"),
       JoinPath(m2, "l")},
      {"RenameBetweenFilesystemsWithV1Ruleset", kFsAccessV1, Op::kRename,
       JoinPath(m1, "a/f"), JoinPath(m2, "f")},
      {"LinkBetweenFilesystemsWithV1Ruleset", kFsAccessV1, Op::kLink,
       JoinPath(m1, "a/f"), JoinPath(m2, "l")},
      {"RenameMissingFileBetweenFilesystems", kFsAccessV2, Op::kRename,
       JoinPath(m1, "a/nope"), JoinPath(m2, "f")},
      // m3 is a bind mount of m1/b.
      {"RenameBetweenBindMounts", kFsAccessV2, Op::kRename, JoinPath(m1, "a/f"),
       JoinPath(m3, "f")},
      {"LinkBetweenBindMounts", kFsAccessV2, Op::kLink, JoinPath(m1, "a/f"),
       JoinPath(m3, "l")},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", m1.c_str(), "tmpfs", 0, nullptr) == 0);
          TEST_PCHECK(mount("tmpfs", m2.c_str(), "tmpfs", 0, nullptr) == 0);
          for (const char* dir : {"a", "b"}) {
            TEST_PCHECK(mkdir(JoinPath(m1, dir).c_str(), 0755) == 0);
          }
          int fd = open(JoinPath(m1, "a/f").c_str(),
                        O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(fd >= 0);
          close(fd);
          TEST_PCHECK(mount(JoinPath(m1, "b").c_str(), m3.c_str(), nullptr,
                            MS_BIND, nullptr) == 0);
          EnforceOrDie(CreateRuleset(c.handled));
          _exit(DoOp(c.op, c.from.c_str(), c.to.c_str()) == 0 ? 0 : errno);
        }),
        EXDEV);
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

// Cross-mount link(2) checks destination lookup (MayExec, EEXIST, trailing
// slash ENOENT) and mount writability (EROFS) before cross-mount EXDEV, and
// cross-mount EXDEV before destination MayWrite (EACCES).
TEST(LandlockV2Test, LinkCrossMountOrdering) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  enum class Kind {
    kCrossMountOntoExisting,
    kCrossMountIntoNoSearch,
    kCrossMountOntoReadOnlyMount,
    kCrossMountIntoReadOnlyDir,
    kTrailingSlashNewOnReadOnlyMount,
    kTrailingSlashExistingOnReadOnlyMount,
  };
  struct Case {
    const char* name;
    Kind kind;
    int want;
  };
  const Case cases[] = {
      {"CrossMountOntoExisting", Kind::kCrossMountOntoExisting, EEXIST},
      {"CrossMountIntoNoSearch", Kind::kCrossMountIntoNoSearch, EACCES},
      {"CrossMountOntoReadOnlyMount", Kind::kCrossMountOntoReadOnlyMount,
       EROFS},
      {"CrossMountIntoReadOnlyDir", Kind::kCrossMountIntoReadOnlyDir, EXDEV},
      {"TrailingSlashNewOnReadOnlyMount",
       Kind::kTrailingSlashNewOnReadOnlyMount, ENOENT},
      {"TrailingSlashExistingOnReadOnlyMount",
       Kind::kTrailingSlashExistingOnReadOnlyMount, EEXIST},
  };
  for (bool on_tmpfs : {false, true}) {
    for (const Case& c : cases) {
      SCOPED_TRACE(std::string(c.name) + (on_tmpfs ? "OnTmpfs" : ""));
      const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
      const std::string base = outer.path();
      const std::string src_mnt = JoinPath(base, "src_mnt");
      const std::string dst_dir = JoinPath(base, "dst");
      auto restore = Cleanup([&] { chmod(dst_dir.c_str(), 0755); });
      ExpectExitErrno(
          InMountNamespace([&] {
            if (on_tmpfs) {
              TEST_PCHECK(mount("tmpfs", base.c_str(), "tmpfs", 0, nullptr) ==
                          0);
            }
            TEST_PCHECK(mkdir(src_mnt.c_str(), 0755) == 0);
            TEST_PCHECK(mkdir(dst_dir.c_str(), 0755) == 0);
            TEST_PCHECK(mount("tmpfs", src_mnt.c_str(), "tmpfs", 0, nullptr) ==
                        0);
            const std::string src_file = JoinPath(src_mnt, "f");
            const std::string dst_existing = JoinPath(dst_dir, "g");
            for (const std::string& p : {src_file, dst_existing}) {
              int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
              TEST_PCHECK(fd >= 0);
              close(fd);
            }
            std::string from = src_file;
            std::string to;
            switch (c.kind) {
              case Kind::kCrossMountOntoExisting:
                to = dst_existing;
                break;
              case Kind::kCrossMountIntoNoSearch:
                TEST_PCHECK(chmod(dst_dir.c_str(), 0000) == 0);
                TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
                TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_READ_SEARCH, false));
                to = JoinPath(dst_dir, "l");
                break;
              case Kind::kCrossMountOntoReadOnlyMount:
                TEST_PCHECK(mount(dst_dir.c_str(), dst_dir.c_str(), nullptr,
                                  MS_BIND, nullptr) == 0);
                TEST_PCHECK(BindRemountReadOnly(dst_dir) == 0);
                to = JoinPath(dst_dir, "l");
                break;
              case Kind::kCrossMountIntoReadOnlyDir:
                TEST_PCHECK(chmod(dst_dir.c_str(), 0555) == 0);
                TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
                TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_READ_SEARCH, false));
                to = JoinPath(dst_dir, "l");
                break;
              case Kind::kTrailingSlashNewOnReadOnlyMount:
                TEST_PCHECK(mount(dst_dir.c_str(), dst_dir.c_str(), nullptr,
                                  MS_BIND, nullptr) == 0);
                TEST_PCHECK(BindRemountReadOnly(dst_dir) == 0);
                from = dst_existing;
                to = JoinPath(dst_dir, "new/");
                break;
              case Kind::kTrailingSlashExistingOnReadOnlyMount:
                TEST_PCHECK(mount(dst_dir.c_str(), dst_dir.c_str(), nullptr,
                                  MS_BIND, nullptr) == 0);
                TEST_PCHECK(BindRemountReadOnly(dst_dir) == 0);
                from = dst_existing;
                to = dst_existing + "/";
                break;
            }
            _exit(link(from.c_str(), to.c_str()) == 0 ? 0 : errno);
          }),
          c.want);
    }
  }
}

// Protected hardlink checks (EPERM) come after EEXIST and before Landlock
// (EXDEV/EACCES) and destination write permission (EACCES).
TEST(LandlockV2Test, ProtectedHardlinkOrder) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(chmod(root.path().c_str(), 0755), SyscallSucceeds());
  const std::string a = JoinPath(root.path(), "a");
  const std::string b = JoinPath(root.path(), "b");
  const std::string ro_b = JoinPath(root.path(), "ro_b");
  ASSERT_THAT(mkdir(a.c_str(), 0755), SyscallSucceeds());
  ASSERT_THAT(mkdir(b.c_str(), 0777), SyscallSucceeds());
  ASSERT_THAT(mkdir(ro_b.c_str(), 0555), SyscallSucceeds());
  auto restore = Cleanup([&] { chmod(ro_b.c_str(), 0755); });
  const std::string secret = JoinPath(a, "secret");
  const std::string existing = JoinPath(b, "existing");
  int fd = open(secret.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
  ASSERT_THAT(fd, SyscallSucceeds());
  close(fd);
  ASSERT_THAT(chmod(secret.c_str(), 0600), SyscallSucceeds());
  fd = open(existing.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
  ASSERT_THAT(fd, SyscallSucceeds());
  close(fd);

  constexpr uid_t kNobody = 65534;
  // Verify the environment enforces protected hardlinks and allows setresuid.
  int control = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
    if (syscall(SYS_setresuid, kNobody, kNobody, kNobody) != 0) {
      _exit(kSetup);
    }
    _exit(link(secret.c_str(), JoinPath(b, "ctrl").c_str()) == 0 ? 0 : errno);
  }));
  unlink(JoinPath(b, "ctrl").c_str());
  SKIP_IF(!(WIFEXITED(control) && WEXITSTATUS(control) == EPERM));

  struct Case {
    const char* name;
    uint64_t handled;
    std::string to;
    int want;
  };
  const Case cases[] = {
      {"BeforeReferExdev", kRefer, JoinPath(b, "l1"), EPERM},
      {"BeforeMakeRegEacces", kMakeReg, JoinPath(b, "l2"), EPERM},
      {"BeforeDestMayWrite", 0, JoinPath(ro_b, "l3"), EPERM},
      {"AfterEexist", kRefer, existing, EEXIST},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      TEST_PCHECK(syscall(SYS_setresuid, kNobody, kNobody, kNobody) == 0);
      if (c.handled != 0) {
        ApplyFsPolicyDenyingAll(c.handled);
      }
      _exit(link(secret.c_str(), c.to.c_str()) == 0 ? 0 : errno);
    }));
    ExpectExitErrno(status, c.want);
  }
}

// Unsupported RENAME_WHITEOUT reports EINVAL after sticky-bit deletion checks,
// target type checks (EISDIR/ENOTDIR), and same-file no-op (0), and before
// ENOTEMPTY.
TEST(LandlockV2Test, RenameWhiteoutOrdering) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const bool can_unshare = CanUnshareMountNamespace();
  struct Case {
    const char* name;
    const char* from;
    const char* to;
    int want;
  };
  const Case cases[] = {
      {"FileOverDir", "a/f", "b/E", EISDIR},
      {"DirOverFile", "a/D", "b/g", ENOTDIR},
      {"SameFileNoOp", "a/f", "a/f", 0},
  };
  for (bool on_tmpfs : {false, true}) {
    if (on_tmpfs && !can_unshare) {
      continue;
    }
    for (const Case& c : cases) {
      SCOPED_TRACE(std::string(c.name) + (on_tmpfs ? "OnTmpfs" : ""));
      ReferTree tree;
      const std::string root = tree.Path(".");
      const std::string from = tree.Path(c.from);
      const std::string to = tree.Path(c.to);
      ExpectExitErrno(ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
                        if (on_tmpfs) {
                          TEST_PCHECK(UnshareMountNamespace() == 0);
                          TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0,
                                            nullptr) == 0);
                          ReferTree::Populate(root);
                        }
                        _exit(DoOp(Op::kWhiteout, from.c_str(), to.c_str()) == 0
                                  ? 0
                                  : errno);
                      })),
                      c.want);
    }
  }

  // Unsupported RENAME_WHITEOUT fails with EINVAL before ENOTEMPTY (checked on
  // TEST_TMPDIR and tmpfs on gVisor, and on ramfs on Linux since Linux tmpfs
  // supports RENAME_WHITEOUT).
  if (IsRunningOnGvisor()) {
    for (bool on_tmpfs : {false, true}) {
      if (on_tmpfs && !can_unshare) {
        continue;
      }
      SCOPED_TRACE(on_tmpfs ? "NonEmptyDirOnTmpfs" : "NonEmptyDir");
      ReferTree tree;
      const std::string root = tree.Path(".");
      const std::string from = tree.Path("a/D");
      const std::string to = tree.Path("b/E");
      ExpectExitErrno(ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
                        if (on_tmpfs) {
                          TEST_PCHECK(UnshareMountNamespace() == 0);
                          TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0,
                                            nullptr) == 0);
                          ReferTree::Populate(root);
                        }
                        _exit(DoOp(Op::kWhiteout, from.c_str(), to.c_str()) == 0
                                  ? 0
                                  : errno);
                      })),
                      EINVAL);
    }
  } else if (can_unshare) {
    SCOPED_TRACE("NonEmptyDirOnRamfs");
    const TempPath mnt = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string root = mnt.path();
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("ramfs", root.c_str(), "ramfs", 0, nullptr) == 0);
          ReferTree::Populate(root);
          _exit(DoOp(Op::kWhiteout, JoinPath(root, "a/D").c_str(),
                     JoinPath(root, "b/E").c_str()) == 0
                    ? 0
                    : errno);
        }),
        EINVAL);
  }

  // Sticky destination directory: Landlock runs before sticky EPERM, and sticky
  // EPERM runs before unsupported RENAME_WHITEOUT EINVAL.
  if (ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID))) {
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    ASSERT_THAT(chmod(root.path().c_str(), 0755), SyscallSucceeds());
    const std::string a = JoinPath(root.path(), "a");
    const std::string b = JoinPath(root.path(), "b");
    ASSERT_THAT(mkdir(a.c_str(), 0777), SyscallSucceeds());
    ASSERT_THAT(mkdir(b.c_str(), 01777), SyscallSucceeds());
    ASSERT_THAT(chmod(b.c_str(), 01777), SyscallSucceeds());
    const std::string dst_victim = JoinPath(b, "victim");
    int fd = open(dst_victim.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    ASSERT_THAT(fd, SyscallSucceeds());
    close(fd);
    constexpr uid_t kNobody = 65534;
    const std::string src_file = JoinPath(a, "mine");
    int ctrl = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      if (syscall(SYS_setresuid, kNobody, kNobody, kNobody) != 0) {
        _exit(kSetup);
      }
      int f = open(src_file.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      if (f < 0) {
        _exit(kSetup);
      }
      close(f);
      _exit(rename(src_file.c_str(), dst_victim.c_str()) == 0 ? 0 : errno);
    }));
    if (WIFEXITED(ctrl) && WEXITSTATUS(ctrl) == EPERM) {
      struct StickyCase {
        const char* name;
        std::vector<ResolvedLayer> layers;
        int want;
      };
      const StickyCase sticky_cases[] = {
          {"NoDomain", {}, EPERM},
          {"DeniedRefer", {{kRefer, {}}}, EXDEV},
          {"DeniedRemoveFileOnDest",
           {{kRefer | kMoveFile,
             {{a, kRefer | kMoveFile}, {b, kRefer | kMakeReg}}}},
           EACCES},
          {"AllowedLandlock",
           {{kRefer | kMoveFile,
             {{a, kRefer | kMoveFile}, {b, kRefer | kMoveFile}}}},
           EPERM},
      };
      for (const StickyCase& sc : sticky_cases) {
        SCOPED_TRACE(std::string("Sticky_") + sc.name);
        int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
          TEST_PCHECK(syscall(SYS_setresuid, kNobody, kNobody, kNobody) == 0);
          EnforceLayers(sc.layers);
          _exit(DoOp(Op::kWhiteout, src_file.c_str(), dst_victim.c_str()) == 0
                    ? 0
                    : errno);
        }));
        ExpectExitErrno(status, sc.want);
      }
    }
  }
}

// Rename and link on a read-only mount fail with EROFS before Landlock REFER.
TEST(LandlockV2Test, ReadOnlyMountRenameAndLinkBeforeLandlock) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  for (bool on_tmpfs : {false, true}) {
    for (Op op : {Op::kRename, Op::kLink}) {
      SCOPED_TRACE(std::string(op == Op::kRename ? "Rename" : "Link") +
                   (on_tmpfs ? "OnTmpfs" : ""));
      ReferTree tree;
      const std::string root = tree.Path(".");
      const std::string from = tree.Path("a/f");
      const std::string to = tree.Path("b/new");
      ExpectExitErrno(
          InMountNamespace([&] {
            if (on_tmpfs) {
              TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0, nullptr) ==
                          0);
              ReferTree::Populate(root);
            }
            TEST_PCHECK(mount(root.c_str(), root.c_str(), nullptr, MS_BIND,
                              nullptr) == 0);
            TEST_PCHECK(BindRemountReadOnly(root) == 0);
            ApplyFsPolicyDenyingAll(kRefer);
            _exit(DoOp(op, from.c_str(), to.c_str()) == 0 ? 0 : errno);
          }),
          EROFS);
    }
  }
}

// An overlay without an upper layer is a read-only filesystem: link, rename,
// file creation and removal fail with EROFS before Landlock and permission
// checks, but after EEXIST and ENOENT for the new name. Removal fails with
// EROFS also for a missing name, but after the errors for "." and "..".
TEST(LandlockV2Test, LowerOnlyOverlayIsReadOnly) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const DisableSave ds;
  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string root_path = root.path();
  const std::string merged = JoinPath(root_path, "merged");
  auto m = [&](const char* rel) { return JoinPath(merged, rel); };
  struct Case {
    const char* name;
    std::function<int()> op;
    int want;
  };
  const Case cases[] = {
      {"Link", [&] { return link(m("a/f").c_str(), m("b/new").c_str()); },
       EROFS},
      {"LinkSameDir",
       [&] { return link(m("a/f").c_str(), m("a/new").c_str()); }, EROFS},
      {"LinkIntoReadOnlyDir",
       [&] { return link(m("a/f").c_str(), m("ro/new").c_str()); }, EROFS},
      {"LinkOntoExisting",
       [&] { return link(m("a/f").c_str(), m("b/g").c_str()); }, EEXIST},
      {"LinkTrailingSlash",
       [&] { return link(m("a/f").c_str(), m("b/new/").c_str()); }, ENOENT},
      {"Rename", [&] { return rename(m("a/f").c_str(), m("b/new").c_str()); },
       EROFS},
      {"RenameSameDir",
       [&] { return rename(m("a/f").c_str(), m("a/new").c_str()); }, EROFS},
      {"RenameIntoReadOnlyDir",
       [&] { return rename(m("a/f").c_str(), m("ro/new").c_str()); }, EROFS},
      {"Mkdir", [&] { return mkdir(m("a/x").c_str(), 0755); }, EROFS},
      {"MkdirInReadOnlyDir", [&] { return mkdir(m("ro/x").c_str(), 0755); },
       EROFS},
      {"MkdirExisting", [&] { return mkdir(m("a/f").c_str(), 0755); }, EEXIST},
      {"Mknod", [&] { return mknod(m("a/x").c_str(), S_IFIFO | 0644, 0); },
       EROFS},
      {"Symlink", [&] { return symlink("f", m("a/x").c_str()); }, EROFS},
      {"Unlink", [&] { return unlink(m("a/f").c_str()); }, EROFS},
      {"UnlinkInReadOnlyDir", [&] { return unlink(m("ro/f").c_str()); }, EROFS},
      {"UnlinkMissing", [&] { return unlink(m("a/x").c_str()); }, EROFS},
      {"UnlinkMissingInReadOnlyDir", [&] { return unlink(m("ro/x").c_str()); },
       EROFS},
      {"UnlinkDotDot", [&] { return unlink(m("ro/..").c_str()); }, EISDIR},
      {"Rmdir", [&] { return rmdir(m("c").c_str()); }, EROFS},
      {"RmdirInReadOnlyDir", [&] { return rmdir(m("ro/d").c_str()); }, EROFS},
      {"RmdirMissingInReadOnlyDir", [&] { return rmdir(m("ro/x").c_str()); },
       EROFS},
      {"RmdirDot", [&] { return rmdir(m("ro/.").c_str()); }, EINVAL},
      {"RmdirDotDot", [&] { return rmdir(m("ro/d/..").c_str()); }, ENOTEMPTY},
  };
  for (bool drop_caps : {false, true}) {
    for (const Case& c : cases) {
      SCOPED_TRACE(std::string(c.name) + (drop_caps ? "WithoutCaps" : ""));
      const int status = InMountNamespace([&] {
        TEST_PCHECK(mount("tmpfs", root_path.c_str(), "tmpfs", 0, nullptr) ==
                    0);
        const std::string l1 = JoinPath(root_path, "l1");
        const std::string l2 = JoinPath(root_path, "l2");
        for (const std::string& d :
             {l1, l2, merged, JoinPath(l1, "a"), JoinPath(l1, "b"),
              JoinPath(l1, "c"), JoinPath(l2, "ro"), JoinPath(l2, "ro/d")}) {
          TEST_PCHECK(mkdir(d.c_str(), 0755) == 0);
        }
        for (const std::string& f :
             {JoinPath(l1, "a/f"), JoinPath(l1, "b/g"), JoinPath(l2, "ro/f")}) {
          int fd = open(f.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(fd >= 0);
          close(fd);
        }
        TEST_PCHECK(chmod(JoinPath(l2, "ro").c_str(), 0555) == 0);
        const std::string opts = "lowerdir=" + l1 + ":" + l2;
        if (mount("overlay", merged.c_str(), "overlay", 0, opts.c_str()) != 0) {
          _exit(kUnsupported);
        }
        if (drop_caps) {
          TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
          TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_READ_SEARCH, false));
          TEST_CHECK_NO_ERRNO(SetCapability(CAP_FOWNER, false));
        }
        ApplyFsPolicyDenyingAll(kFsAccessV2);
        _exit(c.op() == 0 ? 0 : errno);
      });
      SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
      ExpectExitErrno(status, c.want);
    }
  }
}

// RENAME_WHITEOUT, where unsupported, fails with EINVAL only after the check
// that neither file is a mount point, which fails with EBUSY. A mount point
// also fails with EBUSY before ENOTEMPTY.
TEST(LandlockV2Test, RenameOfMountPointIsBusy) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  struct Case {
    const char* name;
    Op op;
    const char* from;
    const char* to;
  };
  // a/D and b/E are mount points; b/E is not empty below its mount.
  const Case cases[] = {
      {"WhiteoutFromMountPoint", Op::kWhiteout, "a/D", "b/new"},
      {"WhiteoutOntoMountPoint", Op::kWhiteout, "a/empty", "b/E"},
      {"RenameOntoNonEmptyMountPoint", Op::kRename, "a/empty", "b/E"},
  };
  for (bool on_tmpfs : {false, true}) {
    for (const Case& c : cases) {
      SCOPED_TRACE(std::string(c.name) + (on_tmpfs ? "OnTmpfs" : ""));
      ReferTree tree;
      const std::string root = tree.Path(".");
      const std::string from = tree.Path(c.from);
      const std::string to = tree.Path(c.to);
      ExpectExitErrno(
          InMountNamespace([&] {
            if (on_tmpfs) {
              TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0, nullptr) ==
                          0);
              ReferTree::Populate(root);
            }
            for (const char* d : {"a/D", "b/E"}) {
              TEST_PCHECK(mount("tmpfs", JoinPath(root, d).c_str(), "tmpfs", 0,
                                nullptr) == 0);
            }
            _exit(DoOp(c.op, from.c_str(), to.c_str()) == 0 ? 0 : errno);
          }),
          EBUSY);
    }
  }
}

// Renaming a file over itself or over another hard link to the same file
// succeeds without doing anything, also with RENAME_WHITEOUT or
// RENAME_EXCHANGE, and also without write permission on either parent
// directory. Landlock checks the rename before it finds that nothing changes.
TEST(LandlockV2Test, RenameOverHardLinkToSameFile) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const bool can_unshare = CanUnshareMountNamespace();
  const std::pair<Op, const char*> ops[] = {{Op::kRename, "Rename"},
                                            {Op::kWhiteout, "Whiteout"},
                                            {Op::kExchange, "Exchange"}};
  enum class Domain {
    kNone,
    kAllowed,
    kDeniedRefer,
    kDeniedRemove,
    kDeniedMake
  };
  struct Case {
    const char* name;
    // If true, rename a/f over a/fl; otherwise, rename a/f over b/fl.
    bool same_dir;
    // If true, remove write permission from a and b, and drop the
    // capabilities that override it.
    bool read_only_parents;
    Domain domain;
    int want;
  };
  const Case cases[] = {
      {"", false, false, Domain::kNone, 0},
      {"WithDomain", false, false, Domain::kAllowed, 0},
      {"ReadOnlyParents", false, true, Domain::kNone, 0},
      {"ReadOnlyParentsWithDomain", false, true, Domain::kAllowed, 0},
      {"SameDirReadOnlyParent", true, true, Domain::kNone, 0},
      {"ReadOnlyParentsDeniedRefer", false, true, Domain::kDeniedRefer, EXDEV},
      {"SameDirReadOnlyParentDeniedRefer", true, true, Domain::kDeniedRefer, 0},
      {"SameDirDeniedRemoveFile", true, true, Domain::kDeniedRemove, EACCES},
      {"SameDirDeniedMakeReg", true, true, Domain::kDeniedMake, EACCES},
  };
  for (bool on_tmpfs : {false, true}) {
    if (on_tmpfs && !can_unshare) {
      continue;
    }
    for (const auto& entry : ops) {
      const Op op = entry.first;
      // gVisor's FUSE implementation supports neither RENAME_EXCHANGE nor
      // RENAME_WHITEOUT, and does not find that two hard links are the same
      // file.
      const bool gvisor_fuse =
          !on_tmpfs && IsRunningOnGvisor() && OnFuseMount();
      if (op != Op::kRename && gvisor_fuse) {
        continue;
      }
      for (const Case& c : cases) {
        if (gvisor_fuse && c.read_only_parents && c.want == 0) {
          continue;
        }
        SCOPED_TRACE(std::string(entry.second) + c.name +
                     (on_tmpfs ? "OnTmpfs" : ""));
        ReferTree tree;
        const std::string root = tree.Path(".");
        const std::string a = JoinPath(root, "a");
        const std::string b = JoinPath(root, "b");
        auto restore_mode = Cleanup([&] {
          chmod(a.c_str(), 0755);
          chmod(b.c_str(), 0755);
        });
        ExpectExitErrno(
            ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
              if (on_tmpfs) {
                TEST_PCHECK(UnshareMountNamespace() == 0);
                TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0, nullptr) ==
                            0);
                ReferTree::Populate(root);
              }
              const std::string from = JoinPath(a, "f");
              const std::string to = JoinPath(c.same_dir ? a : b, "fl");
              if (c.same_dir) {
                TEST_PCHECK(link(from.c_str(), to.c_str()) == 0);
              }
              if (c.read_only_parents) {
                TEST_PCHECK(chmod(a.c_str(), 0500) == 0);
                TEST_PCHECK(chmod(b.c_str(), 0500) == 0);
                TEST_CHECK_NO_ERRNO(SetCapability(CAP_DAC_OVERRIDE, false));
                TEST_CHECK_NO_ERRNO(SetCapability(CAP_FOWNER, false));
              }
              switch (c.domain) {
                case Domain::kNone:
                  break;
                case Domain::kAllowed:
                  EnforceLayers(
                      {{kFsAccessV2,
                        {{a, kRefer | kMoveFile}, {b, kRefer | kMoveFile}}}});
                  break;
                case Domain::kDeniedRefer:
                  EnforceLayers(
                      {{kFsAccessV2, {{root, kFsAccessV2 & ~kRefer}}}});
                  break;
                case Domain::kDeniedRemove:
                  EnforceLayers(
                      {{kFsAccessV2, {{root, kFsAccessV2 & ~kRemoveFile}}}});
                  break;
                case Domain::kDeniedMake:
                  EnforceLayers(
                      {{kFsAccessV2, {{root, kFsAccessV2 & ~kMakeReg}}}});
                  break;
              }
              if (DoOp(op, from.c_str(), to.c_str()) != 0) {
                _exit(errno);
              }
              struct stat from_st, to_st;
              TEST_PCHECK(stat(from.c_str(), &from_st) == 0);
              TEST_PCHECK(stat(to.c_str(), &to_st) == 0);
              TEST_CHECK(from_st.st_ino == to_st.st_ino);
              TEST_CHECK(from_st.st_nlink == (c.same_dir ? 3 : 2));
              _exit(0);
            })),
            c.want);
      }
    }
  }
}

// linkat(AT_SYMLINK_FOLLOW) checks REFER against the target file's parent, not
// the symlink's parent.
TEST(LandlockV2Test, LinkatSymlinkFollowAcrossThreeDirs) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string a = JoinPath(root.path(), "a");
  const std::string b = JoinPath(root.path(), "b");
  const std::string c = JoinPath(root.path(), "c");
  for (const std::string& dir : {a, b, c}) {
    ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
  }
  const std::string bf = JoinPath(b, "f");
  int fd = open(bf.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
  ASSERT_THAT(fd, SyscallSucceeds());
  close(fd);
  const std::string asym = JoinPath(a, "s");
  ASSERT_THAT(symlink("../b/f", asym.c_str()), SyscallSucceeds());
  auto sym_cleanup = Cleanup([&] { unlink(asym.c_str()); });

  struct Case {
    const char* name;
    std::vector<ResolvedLayer> layers;
    int want;
  };
  const Case cases[] = {
      {"ReferOnTargetParentAndDest", {{kRefer, {{b, kRefer}, {c, kRefer}}}}, 0},
      {"ReferOnSymlinkParentAndDest",
       {{kRefer, {{a, kRefer}, {c, kRefer}}}},
       EXDEV},
      {"LosingReadFileFromTargetParent",
       {{kRefer | kReadFile, {{b, kRefer | kReadFile}, {c, kRefer}}}},
       0},
      {"GainingReadFileAtDest",
       {{kRefer | kReadFile, {{b, kRefer}, {c, kRefer | kReadFile}}}},
       EXDEV},
  };
  for (const Case& tc : cases) {
    SCOPED_TRACE(tc.name);
    const std::string cl = JoinPath(c, "l");
    auto l_cleanup = Cleanup([&] { unlink(cl.c_str()); });
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      EnforceLayers(tc.layers);
      int rc = linkat(AT_FDCWD, asym.c_str(), AT_FDCWD, cl.c_str(),
                      AT_SYMLINK_FOLLOW);
      _exit(rc == 0 ? 0 : errno);
    }));
    ExpectExitErrno(status, tc.want);
  }
}

// Linking a multi-hardlink file uses the parent directory of the named link.
TEST(LandlockV2Test, LinkMultiHardlinkSource) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string a = JoinPath(root.path(), "a");
  const std::string b = JoinPath(root.path(), "b");
  const std::string c = JoinPath(root.path(), "c");
  for (const std::string& dir : {a, b, c}) {
    ASSERT_THAT(mkdir(dir.c_str(), 0755), SyscallSucceeds());
  }
  const std::string af = JoinPath(a, "f");
  const std::string bfl = JoinPath(b, "fl");
  int fd = open(af.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
  ASSERT_THAT(fd, SyscallSucceeds());
  close(fd);
  ASSERT_THAT(link(af.c_str(), bfl.c_str()), SyscallSucceeds());

  struct Case {
    const char* name;
    std::vector<ResolvedLayer> layers;
    int want;
  };
  const Case cases[] = {
      {"ReferOnNamedParentAndDest", {{kRefer, {{b, kRefer}, {c, kRefer}}}}, 0},
      {"ReferOnlyOnOtherLinkParentAndDest",
       {{kRefer, {{a, kRefer}, {c, kRefer}}}},
       EXDEV},
      {"GainingReadFileAtDest",
       {{kRefer | kReadFile, {{b, kRefer}, {c, kRefer | kReadFile}}}},
       EXDEV},
      {"LosingReadFileFromNamedParent",
       {{kRefer | kReadFile, {{b, kRefer | kReadFile}, {c, kRefer}}}},
       0},
  };
  for (const Case& tc : cases) {
    SCOPED_TRACE(tc.name);
    const std::string cl = JoinPath(c, "l");
    auto l_cleanup = Cleanup([&] { unlink(cl.c_str()); });
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      EnforceLayers(tc.layers);
      _exit(link(bfl.c_str(), cl.c_str()) == 0 ? 0 : errno);
    }));
    ExpectExitErrno(status, tc.want);
  }
}

// FIFO and Unix socket files check their MAKE_* right and file-only gained
// rights when reparented across directories.
TEST(LandlockV2Test, ReparentFifoAndSocket) {
  SKIP_IF(LandlockAbiVersion() < 2);
  const bool can_unshare = CanUnshareMountNamespace();
  enum class FileKind { kFifo, kSocket };
  for (bool on_tmpfs : {false, true}) {
    if (on_tmpfs && !can_unshare) {
      continue;
    }
    for (FileKind kind : {FileKind::kFifo, FileKind::kSocket}) {
      const uint64_t make_right =
          kind == FileKind::kFifo ? kMakeFifo : kMakeSock;
      const uint64_t move = kRefer | make_right | kRemoveFile;
      struct Case {
        const char* name;
        Op op;
        uint64_t handled;
        uint64_t a_access;
        uint64_t b_access;
        int want;
      };
      const Case cases[] = {
          {"RenameAllowed", Op::kRename, move, kRefer | kRemoveFile,
           kRefer | make_right, 0},
          {"RenameWithoutMake", Op::kRename, move, kRefer | kRemoveFile, kRefer,
           EACCES},
          {"RenameWithoutRefer", Op::kRename, move, kRemoveFile, make_right,
           EXDEV},
          {"RenameGainingReadFile", Op::kRename, move | kReadFile,
           kRefer | kRemoveFile, kRefer | make_right | kReadFile, EXDEV},
          {"RenameGainingReadDir", Op::kRename, move | kReadDir,
           kRefer | kRemoveFile, kRefer | make_right | kReadDir, 0},
          {"LinkAllowed", Op::kLink, kRefer | make_right, kRefer,
           kRefer | make_right, 0},
          {"LinkWithoutRefer", Op::kLink, kRefer | make_right, 0, make_right,
           EXDEV},
      };
      for (const Case& c : cases) {
        SCOPED_TRACE(std::string(kind == FileKind::kFifo ? "Fifo_" : "Sock_") +
                     c.name + (on_tmpfs ? "OnTmpfs" : ""));
        const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
        const std::string a = JoinPath(root.path(), "a");
        const std::string b = JoinPath(root.path(), "b");
        const std::string src = JoinPath(a, "node");
        const std::string dst = JoinPath(b, "node");
        int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
          if (on_tmpfs) {
            TEST_PCHECK(UnshareMountNamespace() == 0);
            TEST_PCHECK(
                mount("tmpfs", root.path().c_str(), "tmpfs", 0, nullptr) == 0);
          }
          TEST_PCHECK(mkdir(a.c_str(), 0755) == 0);
          TEST_PCHECK(mkdir(b.c_str(), 0755) == 0);
          int s = -1;
          if (kind == FileKind::kFifo) {
            TEST_PCHECK(mkfifo(src.c_str(), 0644) == 0);
          } else {
            // Bind relative to a so sun_path stays short regardless of
            // TEST_TMPDIR length.
            TEST_PCHECK(chdir(a.c_str()) == 0);
            s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            TEST_PCHECK(s >= 0);
            sockaddr_un addr = {};
            addr.sun_family = AF_UNIX;
            memcpy(addr.sun_path, "node", sizeof("node"));
            TEST_PCHECK(
                bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
          }
          ApplyTwoDirPolicy(c.handled, a, c.a_access, b, c.b_access);
          int err = DoOp(c.op, src.c_str(), dst.c_str()) == 0 ? 0 : errno;
          if (s >= 0) {
            close(s);
          }
          _exit(err);
        }));
        // Skip link on TEST_TMPDIR if the underlying filesystem (e.g. gofer
        // synthetic FIFOs/sockets) rejects hardlinking special files with
        // EOPNOTSUPP; on_tmpfs always asserts success.
        if (!on_tmpfs && c.op == Op::kLink && c.want == 0 &&
            WIFEXITED(status) && WEXITSTATUS(status) == EOPNOTSUPP) {
          continue;
        }
        ExpectExitErrno(status, c.want);
      }
    }
  }
}

// OverlayFS caller-domain behavior on pre-existing lower-layer files:
//  - REFER denial does not copy up to upper;
//  - rules on lower/upper layers do not apply through merged;
//  - a rule on merged/a/f survives copy-up;
//  - creator REFER denial does not block an unrestricted caller.
TEST(LandlockV2Test, OverlayCallerDomainLowerLayer) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const DisableSave ds;

  auto mount_overlay_tree = [](const std::string& root, std::string* lower,
                               std::string* upper, std::string* work,
                               std::string* merged) {
    TEST_PCHECK(mount("tmpfs", root.c_str(), "tmpfs", 0, nullptr) == 0);
    *lower = JoinPath(root, "lower");
    *upper = JoinPath(root, "upper");
    *work = JoinPath(root, "work");
    *merged = JoinPath(root, "merged");
    for (const std::string& d :
         {*lower, *upper, *work, *merged, JoinPath(*lower, "a"),
          JoinPath(*lower, "b")}) {
      TEST_PCHECK(mkdir(d.c_str(), 0755) == 0);
    }
    int fd = open(JoinPath(*lower, "a/f").c_str(),
                  O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    TEST_PCHECK(fd >= 0);
    TEST_PCHECK(write(fd, "hello", 5) == 5);
    close(fd);
    std::string opts =
        "lowerdir=" + *lower + ",upperdir=" + *upper + ",workdir=" + *work;
    return mount("overlay", merged->c_str(), "overlay", 0, opts.c_str());
  };

  // 1. REFER denial does not copy up to upper.
  {
    SCOPED_TRACE("DenialDoesNotCopyUp");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string root_path = root.path();
    int status = InMountNamespace([&] {
      std::string lower, upper, work, merged;
      if (mount_overlay_tree(root_path, &lower, &upper, &work, &merged) != 0) {
        _exit(kUnsupported);
      }
      ApplyFsPolicyDenyingAll(kRefer);
      int rc = rename(JoinPath(merged, "a/f").c_str(),
                      JoinPath(merged, "b/f").c_str());
      if (rc == 0 || errno != EXDEV) {
        _exit(rc == 0 ? 0 : errno);
      }
      // upper/a/f must not have been copied up.
      if (access(JoinPath(upper, "a/f").c_str(), F_OK) == 0) {
        _exit(kOther);
      }
      _exit(EXDEV);
    });
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    ExpectExitErrno(status, EXDEV);
  }

  // 2. Rules on lower and upper layers do not grant REFER on merged.
  {
    SCOPED_TRACE("LayerRulesDoNotApplyToMerged");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string root_path = root.path();
    int status = InMountNamespace([&] {
      std::string lower, upper, work, merged;
      if (mount_overlay_tree(root_path, &lower, &upper, &work, &merged) != 0) {
        _exit(kUnsupported);
      }
      ApplyTwoDirPolicy(kRefer, lower, kRefer, upper, kRefer);
      int rc = rename(JoinPath(merged, "a/f").c_str(),
                      JoinPath(merged, "b/f").c_str());
      _exit(rc == 0 ? 0 : errno);
    });
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    ExpectExitErrno(status, EXDEV);
  }

  // 3. A rule on merged/a/f survives copy-up.
  {
    SCOPED_TRACE("RuleOnMergedFileSurvivesCopyUp");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string root_path = root.path();
    int status = InMountNamespace([&] {
      std::string lower, upper, work, merged;
      if (mount_overlay_tree(root_path, &lower, &upper, &work, &merged) != 0) {
        _exit(kUnsupported);
      }
      const std::string mf = JoinPath(merged, "a/f");
      const std::string mb = JoinPath(merged, "b");
      int rfd = CreateRuleset(kRefer | kReadFile | kWriteFile);
      AddPathRule(rfd, merged, kRefer | kWriteFile);
      AddPathRule(rfd, mb, kReadFile);
      AddPathRule(rfd, mf, kReadFile);
      EnforceOrDie(rfd);
      // Trigger copy-up via write.
      int wfd = open(mf.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
      TEST_PCHECK(wfd >= 0);
      TEST_PCHECK(write(wfd, "!", 1) == 1);
      close(wfd);
      TEST_PCHECK(access(JoinPath(upper, "a/f").c_str(), F_OK) == 0);
      int rc = rename(mf.c_str(), JoinPath(mb, "f").c_str());
      _exit(rc == 0 ? 0 : errno);
    });
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    ExpectExitErrno(status, 0);
  }

  // 4. Creator REFER denial does not block an unrestricted caller.
  {
    SCOPED_TRACE("CreatorReferDenialDoesNotBlockCaller");
    const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string root_path = root.path();
    int status = InMountNamespace([&] {
      TEST_PCHECK(mount("tmpfs", root_path.c_str(), "tmpfs", 0, nullptr) == 0);
      const std::string lower = JoinPath(root_path, "lower");
      const std::string upper = JoinPath(root_path, "upper");
      const std::string work = JoinPath(root_path, "work");
      for (const std::string& d :
           {lower, upper, work, JoinPath(lower, "a"), JoinPath(lower, "b")}) {
        TEST_PCHECK(mkdir(d.c_str(), 0755) == 0);
      }
      int fd = open(JoinPath(lower, "a/f").c_str(),
                    O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
      TEST_PCHECK(fd >= 0);
      close(fd);
      int sv[2];
      TEST_PCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
      const pid_t creator = fork();
      TEST_PCHECK(creator >= 0);
      if (creator == 0) {
        ApplyFsPolicyDenyingAll(kRefer);
        int fs_fd = syscall(SYS_fsopen, "overlay", 0);
        if (fs_fd < 0 ||
            syscall(SYS_fsconfig, fs_fd, FSCONFIG_SET_STRING, "lowerdir",
                    lower.c_str(), 0) != 0 ||
            syscall(SYS_fsconfig, fs_fd, FSCONFIG_SET_STRING, "upperdir",
                    upper.c_str(), 0) != 0 ||
            syscall(SYS_fsconfig, fs_fd, FSCONFIG_SET_STRING, "workdir",
                    work.c_str(), 0) != 0 ||
            syscall(SYS_fsconfig, fs_fd, FSCONFIG_CMD_CREATE, nullptr, nullptr,
                    0) != 0) {
          _exit(kUnsupported);
        }
        int mfd = syscall(SYS_fsmount, fs_fd, 0, 0);
        TEST_PCHECK(mfd >= 0);
        SendFD(sv[1], mfd);
        _exit(0);
      }
      int creator_status;
      TEST_PCHECK(RetryEINTR(waitpid)(creator, &creator_status, 0) == creator);
      if (!WIFEXITED(creator_status) || WEXITSTATUS(creator_status) != 0) {
        _exit(WIFEXITED(creator_status) ? WEXITSTATUS(creator_status) : kSetup);
      }
      PosixErrorOr<FileDescriptor> mfd = RecvFD(sv[0]);
      TEST_CHECK(mfd.ok());
      TEST_PCHECK(fchdir(mfd.ValueOrDie().get()) == 0);
      _exit(rename("a/f", "b/f") == 0 ? 0 : errno);
    });
    SKIP_IF(WIFEXITED(status) && WEXITSTATUS(status) == kUnsupported);
    ExpectExitErrno(status, 0);
  }
}

// A nested mount mounted beneath a directory that is later moved out of its
// parent bind mount's subtree still inherits rules on the parent bind mount's
// root and on the moved directory's real ancestors when walking above the
// nested mount.
TEST(LandlockV2Test, NestedMountOnDisconnectedBindMount) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  SKIP_IF(!IsRunningOnGvisor() && !LandlockErratumFixed(3));
  struct Case {
    const char* name;
    const char* rule_rel;
    int want;
  };
  const Case cases[] = {
      {"NoRule", nullptr, EXDEV},
      {"ReferOnBindMountRoot", "s", 0},
      {"ReferOnRealParentOfDisconnectedDir", "P", 0},
      {"ReferOnFilesystemRoot", ".", 0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string t = outer.path();
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", t.c_str(), "tmpfs", 0, nullptr) == 0);
          for (const char* dir : {"s", "s/sub", "s/sub/x", "P", "B1"}) {
            TEST_PCHECK(mkdir(JoinPath(t, dir).c_str(), 0755) == 0);
          }
          TEST_PCHECK(mount(JoinPath(t, "s").c_str(), JoinPath(t, "B1").c_str(),
                            nullptr, MS_BIND, nullptr) == 0);
          const std::string b1subx = JoinPath(t, "B1/sub/x");
          TEST_PCHECK(mount("tmpfs", b1subx.c_str(), "tmpfs", 0, nullptr) == 0);
          TEST_PCHECK(mkdir(JoinPath(b1subx, "a").c_str(), 0755) == 0);
          TEST_PCHECK(mkdir(JoinPath(b1subx, "b").c_str(), 0755) == 0);
          int fd = open(JoinPath(b1subx, "a/f").c_str(),
                        O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(fd >= 0);
          close(fd);
          const int m2fd =
              open(b1subx.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
          TEST_PCHECK(m2fd >= 0);
          TEST_PCHECK(rename(JoinPath(t, "s/sub").c_str(),
                             JoinPath(t, "P/sub").c_str()) == 0);
          if (c.rule_rel != nullptr) {
            std::string p =
                strcmp(c.rule_rel, ".") == 0 ? t : JoinPath(t, c.rule_rel);
            ApplyFsPolicy(kRefer, p, kRefer);
          } else {
            ApplyFsPolicyDenyingAll(kRefer);
          }
          _exit(renameat(m2fd, "a/f", m2fd, "b/f") == 0 ? 0 : errno);
        }),
        c.want);
  }
}

// Stacked mounts on the same mountpoint skip covered mount roots when walking
// ancestors for REFER, while rules above the mountpoint still apply.
TEST(LandlockV2Test, ReferThroughStackedMounts) {
  SKIP_IF(LandlockAbiVersion() < 2);
  SKIP_IF(!CanUnshareMountNamespace());
  const TempPath outer = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string outer_path = outer.path();
  const std::string m = JoinPath(outer_path, "m");
  ASSERT_THAT(mkdir(m.c_str(), 0755), SyscallSucceeds());

  for (bool rule_on_outer : {false, true}) {
    SCOPED_TRACE(rule_on_outer ? "RuleAboveStack" : "RuleOnCoveredLowerMount");
    ExpectExitErrno(
        InMountNamespace([&] {
          TEST_PCHECK(mount("tmpfs", m.c_str(), "tmpfs", 0, nullptr) == 0);
          const int lower_m_fd = open(m.c_str(), O_PATH | O_CLOEXEC);
          TEST_PCHECK(lower_m_fd >= 0);
          TEST_PCHECK(mount("tmpfs", m.c_str(), "tmpfs", 0, nullptr) == 0);
          TEST_PCHECK(mkdir(JoinPath(m, "a").c_str(), 0755) == 0);
          TEST_PCHECK(mkdir(JoinPath(m, "b").c_str(), 0755) == 0);
          int fd = open(JoinPath(m, "a/f").c_str(),
                        O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
          TEST_PCHECK(fd >= 0);
          close(fd);
          if (rule_on_outer) {
            ApplyFsPolicy(kRefer, outer_path, kRefer);
          } else {
            int rfd = CreateRuleset(kRefer);
            landlock_path_beneath_attr rule = {};
            rule.allowed_access = kRefer;
            rule.parent_fd = lower_m_fd;
            TEST_PCHECK(landlock_add_rule(rfd, LANDLOCK_RULE_PATH_BENEATH,
                                          &rule, 0) == 0);
            EnforceOrDie(rfd);
          }
          _exit(rename(JoinPath(m, "a/f").c_str(),
                       JoinPath(m, "b/f").c_str()) == 0
                    ? 0
                    : errno);
        }),
        rule_on_outer ? 0 : EXDEV);
  }
}

// On FUSE, reparenting checks work on files created directly in the backing
// tree whose dentries have not yet been cached in the sandbox.
TEST(LandlockV2Test, UncachedFuseDentries) {
  SKIP_IF(LandlockAbiVersion() < 2);
  struct Case {
    const char* name;
    Op op;
    uint64_t handled;
    uint64_t from_access;
    uint64_t to_access;
    bool replace_existing;
    int want;
  };
  const Case cases[] = {
      {"RenameWithoutRefer", Op::kRename, kRefer, 0, 0, false, EXDEV},
      {"RenameWithRefer", Op::kRename, kRefer, kRefer, kRefer, false, 0},
      {"RenameReplacingUncachedGainingReadFile", Op::kRename,
       kRefer | kReadFile, kRefer, kRefer | kReadFile, true, EXDEV},
      {"LinkWithoutRefer", Op::kLink, kRefer, 0, 0, false, EXDEV},
      {"LinkWithRefer", Op::kLink, kRefer, kRefer, kRefer, false, 0},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    const TempPath from_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const TempPath to_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    const std::string backing_from = BehindFuseMount(from_dir.path());
    const std::string backing_to = BehindFuseMount(to_dir.path());
    int fd = open(JoinPath(backing_from, "f").c_str(),
                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    ASSERT_THAT(fd, SyscallSucceeds());
    close(fd);
    const std::string src = JoinPath(from_dir.path(), "f");
    const std::string dst =
        JoinPath(to_dir.path(), c.replace_existing ? "g" : "f");
    auto cleanup = Cleanup([&] {
      unlink(src.c_str());
      unlink(dst.c_str());
    });
    if (c.replace_existing) {
      int gfd = open(JoinPath(backing_to, "g").c_str(),
                     O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
      ASSERT_THAT(gfd, SyscallSucceeds());
      close(gfd);
    }
    int status = ASSERT_NO_ERRNO_AND_VALUE(InSaveSafeChild([&] {
      ApplyTwoDirPolicy(c.handled, from_dir.path(), c.from_access,
                        to_dir.path(), c.to_access);
      _exit(DoOp(c.op, src.c_str(), dst.c_str()) == 0 ? 0 : errno);
    }));
    ExpectExitErrno(status, c.want);
  }
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
