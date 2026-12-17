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

#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/posix_error.h"
#include "test/util/signal_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

TEST(SigactionTest, GetLessThanOrEqualToZeroFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(-1, nullptr, &act), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(sigaction(0, nullptr, &act), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetLessThanOrEqualToZeroFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(0, &act, nullptr), SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(sigaction(0, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, GetGreaterThanMaxFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGRTMAX + 1, nullptr, &act),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetGreaterThanMaxFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGRTMAX + 1, &act, nullptr),
              SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetSigkillFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGKILL, nullptr, &act), SyscallSucceeds());
  ASSERT_THAT(sigaction(SIGKILL, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, SetSigstopFails) {
  struct sigaction act = {};
  ASSERT_THAT(sigaction(SIGSTOP, nullptr, &act), SyscallSucceeds());
  ASSERT_THAT(sigaction(SIGSTOP, &act, nullptr), SyscallFailsWithErrno(EINVAL));
}

TEST(SigactionTest, BadSigsetFails) {
  constexpr size_t kWrongSigSetSize = 43;

  struct sigaction act = {};

  // The syscall itself (rather than the libc wrapper) takes the sigset_t size.
  ASSERT_THAT(
      syscall(SYS_rt_sigaction, SIGTERM, nullptr, &act, kWrongSigSetSize),
      SyscallFailsWithErrno(EINVAL));
  ASSERT_THAT(
      syscall(SYS_rt_sigaction, SIGTERM, &act, nullptr, kWrongSigSetSize),
      SyscallFailsWithErrno(EINVAL));
}

TEST(SigaltstackTest, InvalidStack) {
  std::vector<char> stack_mem(SIGSTKSZ);
  stack_t stack = {stack_mem.data(), 0, stack_mem.size()};
  auto const cleanup_sigstack =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaltstack(stack));

  stack_t old = {};
  stack_t invalid = {stack_mem.data(), 4, stack_mem.size()};
  EXPECT_THAT(sigaltstack(&invalid, &old), SyscallFailsWithErrno(EINVAL));
  invalid.ss_flags = SS_ONSTACK | SS_DISABLE;
  invalid.ss_size = 1;
  EXPECT_THAT(sigaltstack(&invalid, &old), SyscallFailsWithErrno(EINVAL));
  invalid.ss_flags = 0;
  EXPECT_THAT(sigaltstack(&invalid, &old), SyscallFailsWithErrno(ENOMEM));
  EXPECT_EQ(old.ss_sp, nullptr);

  // Disabling the stack ignores the size and returns the unchanged stack.
  stack_t disable = {nullptr, SS_DISABLE, 0};
  ASSERT_THAT(sigaltstack(&disable, &old), SyscallSucceeds());
  EXPECT_EQ(old.ss_sp, stack.ss_sp);
  EXPECT_EQ(old.ss_size, stack.ss_size);
  EXPECT_EQ(old.ss_flags, 0);
}

TEST(SigaltstackTest, AcceptsAutodisarm) {
  constexpr int kAutodisarm = 1 << 31;  // SS_AUTODISARM
  std::vector<char> stack_mem(SIGSTKSZ);
  stack_t stack = {stack_mem.data(), kAutodisarm, stack_mem.size()};
  auto const cleanup_sigstack =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaltstack(stack));

  stack_t disable = {nullptr, SS_DISABLE | kAutodisarm, 0};
  EXPECT_THAT(sigaltstack(&disable, nullptr), SyscallSucceeds());
}

TEST(SigaltstackTest, CopyOutFault) {
  std::vector<char> stack_mem(SIGSTKSZ);
  stack_t stack = {stack_mem.data(), SS_ONSTACK, stack_mem.size()};
  auto const cleanup_sigstack =
      ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaltstack(stack));

  auto* bad_addr = reinterpret_cast<stack_t*>(-1);
  stack.ss_flags = 4;
  EXPECT_THAT(sigaltstack(&stack, bad_addr), SyscallFailsWithErrno(EINVAL));

  // A valid change takes effect even if returning the old stack fails.
  stack.ss_flags = SS_DISABLE;
  EXPECT_THAT(sigaltstack(&stack, bad_addr), SyscallFailsWithErrno(EFAULT));
  ASSERT_THAT(sigaltstack(nullptr, &stack), SyscallSucceeds());
  EXPECT_EQ(stack.ss_flags, SS_DISABLE);
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
