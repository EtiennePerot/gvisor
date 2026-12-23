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

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/prctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <ostream>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/match.h"
#include "absl/strings/numbers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_format.h"
#include "absl/strings/str_split.h"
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
#include "test/util/socket_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {
namespace {

constexpr const char kProcNet[] = "/proc/net";
constexpr const char kIpForward[] = "/proc/sys/net/ipv4/ip_forward";
constexpr const char kIPv6KeepAddrOnDown[] =
    "/proc/sys/net/ipv6/conf/all/keep_addr_on_down";
constexpr const char kRangeFile[] = "/proc/sys/net/ipv4/ip_local_port_range";
constexpr const char kProcSysNetIpv6[] = "/proc/sys/net/ipv6";

TEST(ProcNetSymlinkTarget, FileMode) {
  struct stat s;
  ASSERT_THAT(stat(kProcNet, &s), SyscallSucceeds());
  EXPECT_EQ(s.st_mode & S_IFMT, S_IFDIR);
  EXPECT_EQ(s.st_mode & 0777, 0555);
}

TEST(ProcNetSymlink, FileMode) {
  struct stat s;
  ASSERT_THAT(lstat(kProcNet, &s), SyscallSucceeds());
  EXPECT_EQ(s.st_mode & S_IFMT, S_IFLNK);
  EXPECT_EQ(s.st_mode & 0777, 0777);
}

TEST(ProcNetSymlink, Contents) {
  char buf[40] = {};
  int n = readlink(kProcNet, buf, sizeof(buf));
  ASSERT_THAT(n, SyscallSucceeds());

  buf[n] = 0;
  EXPECT_STREQ(buf, "self/net");
}

TEST(ProcNetIGMP, HeaderAndMode) {
  const auto contents =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/igmp"));
  EXPECT_THAT(contents, ::testing::StartsWith(
                            "Idx\tDevice    : Count Querier\tGroup    Users "
                            "Timer\tReporter\n"));
  struct stat st;
  ASSERT_THAT(stat("/proc/net/igmp", &st), SyscallSucceeds());
  EXPECT_EQ(st.st_mode & (S_IFMT | 0777), S_IFREG | 0444);
}

PosixErrorOr<int> IGMPGroupUsers(in_addr group) {
  ASSIGN_OR_RETURN_ERRNO(const auto contents, GetContents("/proc/net/igmp"));
  const std::string address = absl::StrFormat("%08X", group.s_addr);
  bool loopback = false;
  for (absl::string_view line :
       absl::StrSplit(contents, '\n', absl::SkipEmpty())) {
    const std::vector<absl::string_view> fields =
        absl::StrSplit(line, absl::ByAnyChar(" \t"), absl::SkipEmpty());
    if (line.front() != '\t') {
      loopback = fields.size() > 1 && fields[1] == "lo";
    } else if (loopback && fields[0] == address) {
      int users;
      if (fields.size() != 4 || !absl::SimpleAtoi(fields[1], &users)) {
        return PosixError(EINVAL, "invalid IGMP group entry");
      }
      return users;
    }
  }
  return 0;
}

TEST(ProcNetIGMP, MembershipLifecycle) {
  SKIP_IF(IsRunningWithHostinet());
  auto first = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  auto second = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ip_mreq group = {};
  group.imr_multiaddr.s_addr = inet_addr("239.255.42.123");
  group.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMPGroupUsers(group.imr_multiaddr)), 0);

  ASSERT_THAT(setsockopt(first.get(), IPPROTO_IP, IP_ADD_MEMBERSHIP, &group,
                         sizeof(group)),
              SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMPGroupUsers(group.imr_multiaddr)), 1);
  ASSERT_THAT(setsockopt(second.get(), IPPROTO_IP, IP_ADD_MEMBERSHIP, &group,
                         sizeof(group)),
              SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMPGroupUsers(group.imr_multiaddr)), 2);

  ASSERT_THAT(setsockopt(first.get(), IPPROTO_IP, IP_DROP_MEMBERSHIP, &group,
                         sizeof(group)),
              SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMPGroupUsers(group.imr_multiaddr)), 1);
  second.reset();
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMPGroupUsers(group.imr_multiaddr)), 0);
}

TEST(ProcNetIGMP6, FormatAndMode) {
  const auto contents =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/igmp6"));
  // Each line is "%-4d %-15s %pi6 %5d %08X %ld\n": index, device, group,
  // users, flags and timer.
  EXPECT_THAT(contents, ::testing::MatchesRegex(
                            "^([0-9]+ +[^ ]+ +[0-9a-f]{32} +[0-9]+ [0-9A-F]{8} "
                            "[0-9]+\n)*$"));
  struct stat st;
  ASSERT_THAT(stat("/proc/net/igmp6", &st), SyscallSucceeds());
  EXPECT_EQ(st.st_mode & (S_IFMT | 0777), S_IFREG | 0444);
}

PosixErrorOr<int> IGMP6GroupUsers(const in6_addr& group) {
  ASSIGN_OR_RETURN_ERRNO(const auto contents, GetContents("/proc/net/igmp6"));
  std::string address;
  for (uint8_t b : group.s6_addr) {
    absl::StrAppendFormat(&address, "%02x", b);
  }
  for (absl::string_view line :
       absl::StrSplit(contents, '\n', absl::SkipEmpty())) {
    const std::vector<absl::string_view> fields =
        absl::StrSplit(line, ' ', absl::SkipEmpty());
    if (fields.size() < 3 || fields[1] != "lo" || fields[2] != address) {
      continue;
    }
    int users;
    if (fields.size() != 6 || !absl::SimpleAtoi(fields[3], &users)) {
      return PosixError(EINVAL, "invalid IGMP6 group entry");
    }
    return users;
  }
  return 0;
}

TEST(ProcNetIGMP6, MembershipLifecycle) {
  SKIP_IF(IsRunningWithHostinet());
  auto first = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, 0));
  auto second = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, 0));
  ipv6_mreq group = {};
  ASSERT_EQ(inet_pton(AF_INET6, "ff15::42:123", &group.ipv6mr_multiaddr), 1);
  group.ipv6mr_interface = if_nametoindex("lo");
  ASSERT_NE(group.ipv6mr_interface, 0);
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMP6GroupUsers(group.ipv6mr_multiaddr)),
            0);

  ASSERT_THAT(setsockopt(first.get(), IPPROTO_IPV6, IPV6_JOIN_GROUP, &group,
                         sizeof(group)),
              SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMP6GroupUsers(group.ipv6mr_multiaddr)),
            1);
  ASSERT_THAT(setsockopt(second.get(), IPPROTO_IPV6, IPV6_JOIN_GROUP, &group,
                         sizeof(group)),
              SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMP6GroupUsers(group.ipv6mr_multiaddr)),
            2);

  ASSERT_THAT(setsockopt(first.get(), IPPROTO_IPV6, IPV6_LEAVE_GROUP, &group,
                         sizeof(group)),
              SyscallSucceeds());
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMP6GroupUsers(group.ipv6mr_multiaddr)),
            1);
  second.reset();
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(IGMP6GroupUsers(group.ipv6mr_multiaddr)),
            0);
}

TEST(ProcNetIfInet6, Format) {
  auto ifinet6 = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/if_inet6"));
  EXPECT_THAT(ifinet6,
              ::testing::MatchesRegex(
                  // Ex: "00000000000000000000000000000001 01 80 10 80 lo\n"
                  "^([a-f0-9]{32}( [a-f0-9]{2}){4} +[a-z][a-z0-9]*\n)+$"));
}

TEST(ProcSysNetIpv6, DirectoryExists) {
  struct stat s;
  ASSERT_THAT(stat(kProcSysNetIpv6, &s), SyscallSucceeds());
  EXPECT_EQ(s.st_mode & S_IFMT, S_IFDIR);
  EXPECT_EQ(s.st_mode & 0777, 0555);
}

TEST(ProcSysNetIpv6, FilesExist) {
  const char* files[] = {
      "/proc/sys/net/ipv6/auto_flowlabels",
      "/proc/sys/net/ipv6/bindv6only",
      "/proc/sys/net/ipv6/ip6frag_time",
      "/proc/sys/net/ipv6/ip_nonlocal_bind",
  };

  for (const char* file : files) {
    EXPECT_THAT(open(file, O_RDONLY), SyscallSucceeds()) << file;
  }
}

TEST(ProcSysNetIpv4Sack, Exists) {
  EXPECT_THAT(open("/proc/sys/net/ipv4/tcp_sack", O_RDONLY), SyscallSucceeds());
}

TEST(ProcSysNetIpv4Sack, CanReadAndWrite) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability((CAP_NET_ADMIN))) ||
          IsRunningWithHostinet());

  auto const fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/sys/net/ipv4/tcp_sack", O_RDWR));

  char buf;
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));

  EXPECT_TRUE(buf == '0' || buf == '1') << "unexpected tcp_sack: " << buf;

  char to_write = (buf == '1') ? '0' : '1';
  EXPECT_THAT(PwriteFd(fd.get(), &to_write, sizeof(to_write), 0),
              SyscallSucceedsWithValue(sizeof(to_write)));

  buf = 0;
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));
  EXPECT_EQ(buf, to_write);
}

void CheckSysctlAcrossProcMounts(absl::string_view sysctl,
                                 const std::string& first,
                                 const std::string& second) {
  SKIP_IF(IsRunningWithHostinet() ||
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)) ||
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  const auto dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  // The runner can own its mount namespace without owning its PID namespace.
  // Mount proc from a child in a PID namespace owned by our user namespace.
  const char* target = dir.path().c_str();
  const pid_t child = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
  if (child == 0) {
    TEST_PCHECK(mount("proc", target, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                      nullptr) == 0);
    _exit(0);
  }
  ASSERT_THAT(child, SyscallSucceeds());
  int status;
  ASSERT_THAT(RetryEINTR(waitpid)(child, &status, 0),
              SyscallSucceedsWithValue(child));
  ASSERT_EQ(status, 0);
  const Cleanup unmount(
      [&] { EXPECT_THAT(umount(target), SyscallSucceeds()); });

  const std::string original_path = JoinPath("/proc/sys/net", sysctl);
  const std::string mounted_path = JoinPath(dir.path(), "sys/net", sysctl);
  const std::string original =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(original_path));
  ASSERT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(mounted_path)), original);

  // Linux separates the port numbers with a tab; gVisor uses a space.
  const auto fields =
      [](absl::string_view contents) -> std::vector<std::string> {
    return absl::StrSplit(contents, absl::ByAnyChar(" \t\n"),
                          absl::SkipEmpty());
  };
  const std::string& updated =
      fields(original) == fields(first) ? second : first;
  ASSERT_NO_ERRNO(SetContents(mounted_path, updated));
  Cleanup restore(
      [&] { EXPECT_NO_ERRNO(SetContents(mounted_path, original)); });
  MaybeSave();
  EXPECT_EQ(fields(ASSERT_NO_ERRNO_AND_VALUE(GetContents(original_path))),
            fields(updated));
  ASSERT_NO_ERRNO(SetContents(mounted_path, original));
  ASSERT_EQ(fields(ASSERT_NO_ERRNO_AND_VALUE(GetContents(original_path))),
            fields(original));
  restore.Release();
}

TEST(ProcSysNetIpv4Sack, SharedAcrossProcMounts) {
  CheckSysctlAcrossProcMounts("ipv4/tcp_sack", "0\n", "1\n");
}

TEST(ProcSysNetPortRange, SharedAcrossProcMounts) {
  CheckSysctlAcrossProcMounts("ipv4/ip_local_port_range", "40000 50001\n",
                              "40002 50003\n");
}

TEST(ProcSysNetIPv4Forwarding, SharedAcrossProcMounts) {
  CheckSysctlAcrossProcMounts("ipv4/ip_forward", "0\n", "1\n");
}

TEST(ProcSysNetIPv6Forwarding, SharedAcrossProcMounts) {
  CheckSysctlAcrossProcMounts("ipv6/conf/all/forwarding", "0\n", "1\n");
}

// DeviceEntry is an entry in /proc/net/dev
struct DeviceEntry {
  std::string name;
  uint64_t stats[16];
};

PosixErrorOr<std::vector<DeviceEntry>> GetDeviceMetricsFromProc(
    const std::string dev) {
  std::vector<std::string> lines = absl::StrSplit(dev, '\n');
  std::vector<DeviceEntry> entries;

  // /proc/net/dev prints 2 lines of headers followed by a line of metrics for
  // each network interface.
  for (unsigned i = 2; i < lines.size(); i++) {
    // Ignore empty lines.
    if (lines[i].empty()) {
      continue;
    }

    std::vector<std::string> values =
        absl::StrSplit(lines[i], ' ', absl::SkipWhitespace());

    // Interface name + 16 values.
    if (values.size() != 17) {
      return PosixError(EINVAL, "invalid line: " + lines[i]);
    }

    DeviceEntry entry;
    entry.name = values[0];
    // Skip the interface name and read only the values.
    for (unsigned j = 1; j < 17; j++) {
      uint64_t num;
      if (!absl::SimpleAtoi(values[j], &num)) {
        return PosixError(EINVAL, "invalid value: " + values[j]);
      }
      entry.stats[j - 1] = num;
    }

    entries.push_back(entry);
  }

  return entries;
}

// TEST(ProcNetDev, Format) tests that /proc/net/dev is parsable and
// contains at least one entry.
TEST(ProcNetDev, Format) {
  auto dev = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/dev"));
  auto entries = ASSERT_NO_ERRNO_AND_VALUE(GetDeviceMetricsFromProc(dev));

  EXPECT_GT(entries.size(), 0);
}

// GetMibsAllocationSysctl returns a value of the net.core.mibs_allocation
// sysctl./proc/sys/net/core/mibs_allocation
//
// When mibs_allocation is unset, a netns creation inherits MIB from init
// network namespace. Otherwise, MIBS is allocated for each namespace.
int GetMibsAllocationSysctl() {
  auto ret = GetContents("/proc/sys/net/core/mibs_allocation");
  if (!ret.ok()) {
    // The current kernel doesn't support mibs_allocation.
    return 1;
  }
  int32_t val;
  EXPECT_TRUE(absl::SimpleAtoi(ret.ValueOrDie(), &val));
  return val;
}

// GetSNMPMetricFromProc retrieves the metric named `item` of `type` from the
// `snmp` string which represents the file contents of /proc/net/snmp.
//
// Note to test writers: If you are writing tests to check the change in value
// of SNMP metrics, note that if GetMibsAllocationSysctl() == 0
// (net.core.mibs_allocation isn't set), MIB is from the init network namespace
// and hence these metrics can have system-wide noise.
//
// A feasible way of testing is the following:
// * Consult RFC 1213 to learn the "SYNTAX" of the metric.
// * If net.core.mibs_allocation is set:
//   - Can test any metric while checking for hard equality.
// * If net.core.mibs_allocation is NOT set (system-wide noise is present):
//   - Only test "SYNTAX  Counter" metrics.
//   - Counter metrics are increasing in nature, so use LE/GE equality checks.
PosixErrorOr<uint64_t> GetSNMPMetricFromProc(const std::string snmp,
                                             const std::string& type,
                                             const std::string& item) {
  std::vector<std::string> snmp_vec = absl::StrSplit(snmp, '\n');

  // /proc/net/snmp prints a line of headers followed by a line of metrics.
  // Only search the headers.
  for (unsigned i = 0; i < snmp_vec.size(); i = i + 2) {
    if (!absl::StartsWith(snmp_vec[i], type)) continue;

    std::vector<std::string> fields =
        absl::StrSplit(snmp_vec[i], ' ', absl::SkipWhitespace());

    EXPECT_TRUE((i + 1) < snmp_vec.size());
    std::vector<std::string> values =
        absl::StrSplit(snmp_vec[i + 1], ' ', absl::SkipWhitespace());

    EXPECT_TRUE(!fields.empty() && fields.size() == values.size());

    // Metrics start at the first index.
    for (unsigned j = 1; j < fields.size(); j++) {
      if (fields[j] == item) {
        uint64_t val;
        if (!absl::SimpleAtoi(values[j], &val)) {
          return PosixError(EINVAL,
                            absl::StrCat("field is not a number: ", values[j]));
        }

        return val;
      }
    }
  }
  // We should never get here.
  return PosixError(
      EINVAL, absl::StrCat("failed to find ", type, "/", item, " in:", snmp));
}

TEST(ProcNetSnmp, TcpReset) {
  SKIP_IF(IsRunningWithHostinet());

  // TODO(gvisor.dev/issue/866): epsocket metrics are not savable.
  DisableSave ds;

  uint64_t oldAttemptFails;
  uint64_t oldActiveOpens;
  uint64_t oldOutRsts;
  auto snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  oldActiveOpens = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "ActiveOpens"));
  oldOutRsts =
      ASSERT_NO_ERRNO_AND_VALUE(GetSNMPMetricFromProc(snmp, "Tcp", "OutRsts"));
  oldAttemptFails = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "AttemptFails"));

  FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));

  struct sockaddr_in sin = {
      .sin_family = AF_INET,
      .sin_port = htons(1234),
  };

  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &(sin.sin_addr)), 1);
  ASSERT_THAT(connect(s.get(), (struct sockaddr*)&sin, sizeof(sin)),
              SyscallFailsWithErrno(ECONNREFUSED));

  uint64_t newAttemptFails;
  uint64_t newActiveOpens;
  uint64_t newOutRsts;
  snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  newActiveOpens = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "ActiveOpens"));
  newOutRsts =
      ASSERT_NO_ERRNO_AND_VALUE(GetSNMPMetricFromProc(snmp, "Tcp", "OutRsts"));
  newAttemptFails = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "AttemptFails"));

  if (GetMibsAllocationSysctl()) {
    EXPECT_EQ(oldActiveOpens + 1, newActiveOpens);
    EXPECT_EQ(oldOutRsts + 1, newOutRsts);
    EXPECT_EQ(oldAttemptFails + 1, newAttemptFails);
  } else {
    // System-wide statistics can have some noise. These metrics should have
    // increased by at least 1.
    EXPECT_LE(oldActiveOpens + 1, newActiveOpens);
    EXPECT_LE(oldOutRsts + 1, newOutRsts);
    EXPECT_LE(oldAttemptFails + 1, newAttemptFails);
  }
}

TEST(ProcNetSnmp, TcpEstab) {
  SKIP_IF(IsRunningWithHostinet());

  // This test aims to test the tcpCurrEstab metric which has "SYNTAX  Gauge" as
  // per RFC 1213. Hence, it becomes infeasible to test this when system-wide
  // statistics have noise.
  SKIP_IF(GetMibsAllocationSysctl() == 0);

  // TODO(gvisor.dev/issue/866): epsocket metrics are not savable.
  DisableSave ds;

  uint64_t oldEstabResets;
  uint64_t oldActiveOpens;
  uint64_t oldPassiveOpens;
  uint64_t oldCurrEstab;
  auto snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  oldActiveOpens = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "ActiveOpens"));
  oldPassiveOpens = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "PassiveOpens"));
  oldCurrEstab = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "CurrEstab"));
  oldEstabResets = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "EstabResets"));

  FileDescriptor s_listen =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
  struct sockaddr_in sin = {
      .sin_family = AF_INET,
      .sin_port = 0,
  };

  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &(sin.sin_addr)), 1);
  ASSERT_THAT(bind(s_listen.get(), (struct sockaddr*)&sin, sizeof(sin)),
              SyscallSucceeds());
  ASSERT_THAT(listen(s_listen.get(), 1), SyscallSucceeds());

  // Get the port bound by the listening socket.
  socklen_t addrlen = sizeof(sin);
  ASSERT_THAT(getsockname(s_listen.get(), AsSockAddr(&sin), &addrlen),
              SyscallSucceeds());

  FileDescriptor s_connect =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
  ASSERT_THAT(connect(s_connect.get(), (struct sockaddr*)&sin, sizeof(sin)),
              SyscallSucceeds());

  auto s_accept =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(s_listen.get(), nullptr, nullptr));

  uint64_t newEstabResets;
  uint64_t newActiveOpens;
  uint64_t newPassiveOpens;
  uint64_t newCurrEstab;
  snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  newActiveOpens = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "ActiveOpens"));
  newPassiveOpens = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "PassiveOpens"));
  newCurrEstab = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "CurrEstab"));

  EXPECT_EQ(oldActiveOpens + 1, newActiveOpens);
  EXPECT_EQ(oldPassiveOpens + 1, newPassiveOpens);
  EXPECT_EQ(oldCurrEstab + 2, newCurrEstab);

  // Send 1 byte from client to server.
  ASSERT_THAT(send(s_connect.get(), "a", 1, 0), SyscallSucceedsWithValue(1));

  constexpr int kPollTimeoutMs = 20000;  // Wait up to 20 seconds for the data.

  // Wait until server-side fd sees the data on its side but don't read it.
  struct pollfd poll_fd = {s_accept.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&poll_fd, 1, kPollTimeoutMs),
              SyscallSucceedsWithValue(1));

  // Now close server-side fd without reading the data which leads to a RST
  // packet sent to client side.
  s_accept.reset(-1);

  // Wait until client-side fd sees RST packet.
  struct pollfd poll_fd1 = {s_connect.get(), POLLIN, 0};
  ASSERT_THAT(RetryEINTR(poll)(&poll_fd1, 1, kPollTimeoutMs),
              SyscallSucceedsWithValue(1));

  // Now close client-side fd.
  s_connect.reset(-1);

  // Wait until the process of the netstack.
  absl::SleepFor(absl::Seconds(1));

  snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  newCurrEstab = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "CurrEstab"));
  newEstabResets = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Tcp", "EstabResets"));

  EXPECT_EQ(oldCurrEstab, newCurrEstab);
  EXPECT_EQ(oldEstabResets, newEstabResets - 2);
}

TEST(ProcNetSnmp, UdpNoPorts) {
  SKIP_IF(IsRunningWithHostinet());

  // TODO(gvisor.dev/issue/866): epsocket metrics are not savable.
  DisableSave ds;

  uint64_t oldOutDatagrams;
  uint64_t oldNoPorts;
  auto snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  oldOutDatagrams = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Udp", "OutDatagrams"));
  oldNoPorts =
      ASSERT_NO_ERRNO_AND_VALUE(GetSNMPMetricFromProc(snmp, "Udp", "NoPorts"));

  FileDescriptor s = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));

  struct sockaddr_in sin = {
      .sin_family = AF_INET,
      .sin_port = htons(4444),
  };
  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &(sin.sin_addr)), 1);
  ASSERT_THAT(sendto(s.get(), "a", 1, 0, (struct sockaddr*)&sin, sizeof(sin)),
              SyscallSucceedsWithValue(1));

  uint64_t newOutDatagrams;
  uint64_t newNoPorts;
  snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  newOutDatagrams = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Udp", "OutDatagrams"));
  newNoPorts =
      ASSERT_NO_ERRNO_AND_VALUE(GetSNMPMetricFromProc(snmp, "Udp", "NoPorts"));

  if (GetMibsAllocationSysctl()) {
    EXPECT_EQ(oldOutDatagrams + 1, newOutDatagrams);
    EXPECT_EQ(oldNoPorts + 1, newNoPorts);
  } else {
    // System-wide statistics can have some noise. These metrics should have
    // increased by at least 1.
    EXPECT_LE(oldOutDatagrams + 1, newOutDatagrams);
    EXPECT_LE(oldNoPorts + 1, newNoPorts);
  }
}

TEST(ProcNetSnmp, UdpIn) {
  SKIP_IF(IsRunningWithHostinet());

  // TODO(gvisor.dev/issue/866): epsocket metrics are not savable.
  const DisableSave ds;

  uint64_t oldOutDatagrams;
  uint64_t oldInDatagrams;
  auto snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  oldOutDatagrams = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Udp", "OutDatagrams"));
  oldInDatagrams = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Udp", "InDatagrams"));

  std::cerr << "snmp: " << std::endl << snmp << std::endl;
  FileDescriptor server =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  struct sockaddr_in sin = {
      .sin_family = AF_INET,
      .sin_port = htons(0),
  };
  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &(sin.sin_addr)), 1);
  ASSERT_THAT(bind(server.get(), (struct sockaddr*)&sin, sizeof(sin)),
              SyscallSucceeds());
  // Get the port bound by the server socket.
  socklen_t addrlen = sizeof(sin);
  ASSERT_THAT(getsockname(server.get(), AsSockAddr(&sin), &addrlen),
              SyscallSucceeds());

  FileDescriptor client =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_THAT(
      sendto(client.get(), "a", 1, 0, (struct sockaddr*)&sin, sizeof(sin)),
      SyscallSucceedsWithValue(1));

  char buf[128];
  ASSERT_THAT(recvfrom(server.get(), buf, sizeof(buf), 0, NULL, NULL),
              SyscallSucceedsWithValue(1));

  uint64_t newOutDatagrams;
  uint64_t newInDatagrams;
  snmp = ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));
  std::cerr << "new snmp: " << std::endl << snmp << std::endl;
  newOutDatagrams = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Udp", "OutDatagrams"));
  newInDatagrams = ASSERT_NO_ERRNO_AND_VALUE(
      GetSNMPMetricFromProc(snmp, "Udp", "InDatagrams"));

  if (GetMibsAllocationSysctl()) {
    EXPECT_EQ(oldOutDatagrams + 1, newOutDatagrams);
    EXPECT_EQ(oldInDatagrams + 1, newInDatagrams);
  } else {
    // System-wide statistics can have some noise. These metrics should have
    // increased by at least 1.
    EXPECT_LE(oldOutDatagrams + 1, newOutDatagrams);
    EXPECT_LE(oldInDatagrams + 1, newInDatagrams);
  }
}

TEST(ProcNetSnmp, CheckNetStat) {
  std::string contents =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/netstat"));

  int name_count = 0;
  int value_count = 0;
  std::vector<absl::string_view> lines = absl::StrSplit(contents, '\n');
  for (size_t i = 0; i + 1 < lines.size(); i += 2) {
    std::vector<absl::string_view> names =
        absl::StrSplit(lines[i], absl::ByAnyChar("\t "));
    std::vector<absl::string_view> values =
        absl::StrSplit(lines[i + 1], absl::ByAnyChar("\t "));
    EXPECT_EQ(names.size(), values.size()) << " mismatch in lines '" << lines[i]
                                           << "' and '" << lines[i + 1] << "'";
    for (size_t j = 0; j < names.size() && j < values.size(); ++j) {
      if (names[j] == "TCPOrigDataSent" || names[j] == "TCPSynRetrans" ||
          names[j] == "TCPDSACKRecv" || names[j] == "TCPDSACKOfoRecv") {
        ++name_count;
        int64_t val;
        if (absl::SimpleAtoi(values[j], &val)) {
          ++value_count;
        }
      }
    }
  }
  EXPECT_EQ(name_count, 4);
  EXPECT_EQ(value_count, 4);
}

TEST(ProcNetSnmp, Stat) {
  struct stat st = {};
  ASSERT_THAT(stat("/proc/net/snmp", &st), SyscallSucceeds());
}

TEST(ProcNetSnmp, CheckSnmp) {
  // TODO(b/155123175): SNMP and netstat don't work on gVisor.
  SKIP_IF(IsRunningOnGvisor());

  std::string contents =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/net/snmp"));

  int name_count = 0;
  int value_count = 0;
  std::vector<absl::string_view> lines = absl::StrSplit(contents, '\n');
  for (size_t i = 0; i + 1 < lines.size(); i += 2) {
    std::vector<absl::string_view> names =
        absl::StrSplit(lines[i], absl::ByAnyChar("\t "));
    std::vector<absl::string_view> values =
        absl::StrSplit(lines[i + 1], absl::ByAnyChar("\t "));
    EXPECT_EQ(names.size(), values.size()) << " mismatch in lines '" << lines[i]
                                           << "' and '" << lines[i + 1] << "'";
    for (size_t j = 0; j < names.size() && j < values.size(); ++j) {
      if (names[j] == "RetransSegs") {
        ++name_count;
        int64_t val;
        if (absl::SimpleAtoi(values[j], &val)) {
          ++value_count;
        }
      }
    }
  }
  EXPECT_EQ(name_count, 1);
  EXPECT_EQ(value_count, 1);
}

TEST(ProcSysNetIpv4Recovery, Exists) {
  EXPECT_THAT(open("/proc/sys/net/ipv4/tcp_recovery", O_RDONLY),
              SyscallSucceeds());
}

TEST(ProcSysNetIpv4Recovery, CanReadAndWrite) {
  // TODO(b/162988252): Enable save/restore for this test after the bug is
  // fixed.
  DisableSave ds;

  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability((CAP_NET_ADMIN))) ||
          IsRunningWithHostinet());

  auto const fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open("/proc/sys/net/ipv4/tcp_recovery", O_RDWR));

  char buf[10] = {'\0'};
  char to_write = '2';

  // Check initial value is set to 1.
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(to_write) + 1));
  EXPECT_EQ(strcmp(buf, "1\n"), 0);

  // Set tcp_recovery to one of the allowed constants.
  EXPECT_THAT(PwriteFd(fd.get(), &to_write, sizeof(to_write), 0),
              SyscallSucceedsWithValue(sizeof(to_write)));
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(to_write) + 1));
  EXPECT_EQ(strcmp(buf, "2\n"), 0);

  // Set tcp_recovery to any random value.
  char kMessage[] = "100";
  EXPECT_THAT(PwriteFd(fd.get(), kMessage, strlen(kMessage), 0),
              SyscallSucceedsWithValue(strlen(kMessage)));
  EXPECT_THAT(PreadFd(fd.get(), buf, sizeof(kMessage), 0),
              SyscallSucceedsWithValue(sizeof(kMessage)));
  EXPECT_EQ(strcmp(buf, "100\n"), 0);
}

TEST(ProcSysNetIpv4IpForward, Exists) {
  auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kIpForward, O_RDONLY));
}

TEST(ProcSysNetIpv6KeepAddrOnDown, Exists) {
  auto fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kIPv6KeepAddrOnDown, O_RDONLY));
}

TEST(ProcSysNetIpv6KeepAddrOnDown, CanReadAndWrite) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability((CAP_NET_ADMIN))) ||
          IsRunningWithHostinet());

  auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kIPv6KeepAddrOnDown, O_RDWR));

  char buf;
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));

  EXPECT_TRUE(buf == '0' || buf == '1')
      << "unexpected keep_addr_on_down: " << buf;

  char to_write = (buf == '1') ? '0' : '1';
  EXPECT_THAT(PwriteFd(fd.get(), &to_write, sizeof(to_write), 0),
              SyscallSucceedsWithValue(sizeof(to_write)));

  buf = 0;
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));
  EXPECT_EQ(buf, to_write);
}

TEST(ProcSysNetIpv4IpForward, DefaultValueEqZero) {
  // Test is only valid in sandbox. Not hermetic in native tests
  // running on a arbitrary machine.
  SKIP_IF(GvisorPlatform() == Platform::kNative);
  auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kIpForward, O_RDONLY));

  char buf = 101;
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));

  EXPECT_EQ(buf, '0') << "unexpected ip_forward: " << buf;
}

TEST(ProcSysNetIpv4IpForward, CanReadAndWrite) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability((CAP_NET_ADMIN))) ||
          IsRunningWithHostinet());

  auto const fd = ASSERT_NO_ERRNO_AND_VALUE(Open(kIpForward, O_RDWR));

  char buf;
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));

  EXPECT_TRUE(buf == '0' || buf == '1') << "unexpected ip_forward: " << buf;

  // constexpr char to_write = '1';
  char to_write = (buf == '1') ? '0' : '1';
  EXPECT_THAT(PwriteFd(fd.get(), &to_write, sizeof(to_write), 0),
              SyscallSucceedsWithValue(sizeof(to_write)));

  buf = 0;
  EXPECT_THAT(PreadFd(fd.get(), &buf, sizeof(buf), 0),
              SyscallSucceedsWithValue(sizeof(buf)));
  EXPECT_EQ(buf, to_write);
}

TEST(ProcSysNetPortRange, CanReadAndWrite) {
  SKIP_IF(IsRunningWithHostinet());

  int min;
  int max;
  std::string rangefile = ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRangeFile));
  ASSERT_EQ(rangefile.back(), '\n');
  rangefile.pop_back();
  std::vector<std::string> range =
      absl::StrSplit(rangefile, absl::ByAnyChar("\t "));
  ASSERT_GT(range.size(), 1);
  ASSERT_TRUE(absl::SimpleAtoi(range.front(), &min));
  ASSERT_TRUE(absl::SimpleAtoi(range.back(), &max));
  EXPECT_LE(min, max);

  // If the file isn't writable, there's nothing else to do here.
  if (access(kRangeFile, W_OK)) {
    return;
  }

  constexpr int kSize = 77;
  FileDescriptor fd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(kRangeFile, O_WRONLY | O_TRUNC, 0));
  max = min + kSize;
  const std::string small_range = absl::StrFormat("%d %d", min, max);
  ASSERT_THAT(write(fd.get(), small_range.c_str(), small_range.size()),
              SyscallSucceedsWithValue(small_range.size()));

  rangefile = ASSERT_NO_ERRNO_AND_VALUE(GetContents(kRangeFile));
  ASSERT_EQ(rangefile.back(), '\n');
  rangefile.pop_back();
  range = absl::StrSplit(rangefile, absl::ByAnyChar("\t "));
  ASSERT_GT(range.size(), 1);
  ASSERT_TRUE(absl::SimpleAtoi(range.front(), &min));
  ASSERT_TRUE(absl::SimpleAtoi(range.back(), &max));
  EXPECT_EQ(min + kSize, max);
}

// kNobody is the user and group that a test changes to if it runs as root, so
// that root of a user namespace that it creates is not root outside of it.
constexpr uid_t kNobody = 65534;

// kSkipStatus is the exit status of a child process that cannot set up a test.
constexpr int kSkipStatus = 77;

// IsSkipStatus returns true if status is the wait status of a child process
// that exited with kSkipStatus. In gVisor, the setup must always work.
bool IsSkipStatus(int status) {
  return !IsRunningOnGvisor() && WIFEXITED(status) &&
         WEXITSTATUS(status) == kSkipStatus;
}

// WriteOnce writes data to the file at path, and returns true on success. It
// is async-signal-safe.
bool WriteOnce(const char* path, absl::string_view data) {
  const int fd = open(path, O_WRONLY);
  if (fd < 0) {
    return false;
  }
  const bool ok =
      write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size());
  return close(fd) == 0 && ok;
}

// InMappedUserNamespace calls fn in a forked child that is root of a new user
// namespace, and that has also created a new network namespace if new_netns is
// true. If the test runs as root, the child first tries to change to an
// unprivileged user, so that root of the new user namespace is not root
// outside of it. The child exits with kSkipStatus if it cannot create the
// namespaces, if it cannot change the user and unprivileged_root is true, or
// if it changes the group but not the user. Returns the wait status of the
// child.
//
// fn must be async-signal-safe.
PosixErrorOr<int> InMappedUserNamespace(bool new_netns, bool unprivileged_root,
                                        const std::function<void()>& fn) {
  const bool is_root = getuid() == 0;
  const std::string own_uid_map = absl::StrFormat("0 %d 1", getuid());
  const std::string own_gid_map = absl::StrFormat("0 %d 1", getgid());
  const std::string nobody_map = absl::StrFormat("0 %d 1", kNobody);
  return InForkedProcess([&] {
    bool dropped_root = false;
    if (is_root) {
      if (setgroups(0, nullptr) == 0 &&
          setresgid(kNobody, kNobody, kNobody) == 0) {
        if (setresuid(kNobody, kNobody, kNobody) != 0) {
          _exit(kSkipStatus);
        }
        // Changing the user makes the process non-dumpable, which makes its
        // /proc/self/{uid,gid}_map belong to root.
        TEST_PCHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
        dropped_root = true;
      } else if (unprivileged_root) {
        _exit(kSkipStatus);
      }
    }
    if (unshare(CLONE_NEWUSER | (new_netns ? CLONE_NEWNET : 0)) != 0 ||
        !WriteOnce("/proc/self/uid_map",
                   dropped_root ? nobody_map : own_uid_map)) {
      _exit(kSkipStatus);
    }
    // Linux refuses to write gid_map while setgroups is allowed.
    WriteOnce("/proc/self/setgroups", "deny");
    if (!WriteOnce("/proc/self/gid_map",
                   dropped_root ? nobody_map : own_gid_map)) {
      _exit(kSkipStatus);
    }
    fn();
  });
}

// SameSysctlValue returns true if got is want followed by a newline, where any
// space or tab in got matches any space or tab in want. It is
// async-signal-safe.
bool SameSysctlValue(absl::string_view got, absl::string_view want) {
  if (got.size() != want.size() + 1 || got.back() != '\n') {
    return false;
  }
  auto is_blank = [](char c) { return c == ' ' || c == '\t'; };
  for (size_t i = 0; i < want.size(); i++) {
    if (got[i] != want[i] && !(is_blank(got[i]) && is_blank(want[i]))) {
      return false;
    }
  }
  return true;
}

// ReadSysctl reads the file at fd into buf, and returns what it read. It is
// async-signal-safe.
absl::string_view ReadSysctl(int fd, char* buf, size_t size) {
  const ssize_t n = pread(fd, buf, size, 0);
  TEST_PCHECK(n >= 0);
  return absl::string_view(buf, n);
}

// WriteSysctl writes value to the file at fd, and checks that the file reads
// it back. It is async-signal-safe.
void WriteSysctl(int fd, const char* value) {
  const size_t len = strlen(value);
  TEST_PCHECK(pwrite(fd, value, len, 0) == static_cast<ssize_t>(len));
  char buf[64];
  TEST_CHECK(SameSysctlValue(ReadSysctl(fd, buf, sizeof(buf)), value));
}

struct NetnsSysctl {
  const char* path;
  // Two valid values that differ.
  const char* values[2];
};

class ProcSysNetNamespaceTest : public ::testing::TestWithParam<NetnsSysctl> {};

// Root of a user namespace that owns a network namespace can write the
// sysctls of that network namespace. The writes do not change the sysctl in
// other network namespaces.
TEST_P(ProcSysNetNamespaceTest, WritableByOwner) {
  // A restore gives network namespaces other than the root one new stacks.
  const DisableSave ds;
  const NetnsSysctl sysctl = GetParam();
  SKIP_IF(access(sysctl.path, F_OK) != 0);
  const std::string before =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents(sysctl.path));
  // The last value written differs from the value in the network namespace
  // of the test, so a write that reaches that namespace changes it.
  const bool same = SameSysctlValue(before, sysctl.values[0]);
  const char* first = same ? sysctl.values[0] : sysctl.values[1];
  const char* last = same ? sysctl.values[1] : sysctl.values[0];

  const int status = ASSERT_NO_ERRNO_AND_VALUE(InMappedUserNamespace(
      /*new_netns=*/true, /*unprivileged_root=*/false, [&] {
        const int fd = open(sysctl.path, O_RDWR);
        TEST_PCHECK(fd >= 0);
        // Each value changes the value in the new
        // network namespace at least once.
        WriteSysctl(fd, first);
        WriteSysctl(fd, last);
        TEST_PCHECK(close(fd) == 0);
      }));
  if (IsSkipStatus(status)) {
    GTEST_SKIP() << "cannot create a user namespace";
  }
  EXPECT_EQ(status, 0);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(sysctl.path)), before);
}

INSTANTIATE_TEST_SUITE_P(
    PerNetworkNamespace, ProcSysNetNamespaceTest,
    ::testing::Values(
        NetnsSysctl{kIpForward, {"0", "1"}},
        NetnsSysctl{"/proc/sys/net/ipv6/conf/all/forwarding", {"0", "1"}},
        NetnsSysctl{kIPv6KeepAddrOnDown, {"0", "1"}},
        NetnsSysctl{"/proc/sys/net/ipv4/conf/all/route_localnet", {"0", "1"}},
        NetnsSysctl{"/proc/sys/net/ipv4/conf/default/route_localnet",
                    {"0", "1"}},
        NetnsSysctl{kRangeFile, {"40000 50000", "40001 50001"}},
        NetnsSysctl{"/proc/sys/net/ipv4/tcp_recovery", {"0", "1"}},
        NetnsSysctl{"/proc/sys/net/ipv4/tcp_rmem",
                    {"4096\t65536\t1048576", "4096\t65537\t1048576"}},
        NetnsSysctl{"/proc/sys/net/ipv4/tcp_sack", {"0", "1"}},
        NetnsSysctl{"/proc/sys/net/ipv4/tcp_wmem",
                    {"4096\t32768\t1048576", "4096\t32769\t1048576"}}));

// An open sysctl file keeps referring to the network namespace that it was
// opened in.
TEST(ProcSysNetNamespace, OpenFileKeepsNetworkNamespace) {
  const DisableSave ds;
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InMappedUserNamespace(
      /*new_netns=*/true, /*unprivileged_root=*/false, [] {
        // On Linux, an open sysctl file does not keep its network namespace
        // alive, but the namespace file does.
        const int ns_fd = open("/proc/self/ns/net", O_RDONLY);
        TEST_PCHECK(ns_fd >= 0);
        const int old_fd = open(kIpForward, O_RDWR);
        TEST_PCHECK(old_fd >= 0);
        TEST_PCHECK(unshare(CLONE_NEWNET) == 0);
        const int new_fd = open(kIpForward, O_RDONLY);
        TEST_PCHECK(new_fd >= 0);

        char buf[8];
        const bool enabled =
            SameSysctlValue(ReadSysctl(new_fd, buf, sizeof(buf)), "1");
        WriteSysctl(old_fd, enabled ? "0" : "1");
        TEST_CHECK(SameSysctlValue(ReadSysctl(new_fd, buf, sizeof(buf)),
                                   enabled ? "1" : "0"));
        TEST_PCHECK(close(new_fd) == 0);
        TEST_PCHECK(close(old_fd) == 0);
        TEST_PCHECK(close(ns_fd) == 0);
      }));
  if (IsSkipStatus(status)) {
    GTEST_SKIP() << "cannot create a user namespace";
  }
  EXPECT_EQ(status, 0);
}

// Root of a user namespace cannot write the sysctls of a network namespace
// that another user namespace owns.
TEST(ProcSysNetNamespace, NotWritableByOtherUserNamespace) {
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InMappedUserNamespace(
      /*new_netns=*/false, /*unprivileged_root=*/true, [] {
        TEST_CHECK(open(kIpForward, O_WRONLY) < 0);
        TEST_PCHECK(errno == EACCES);
      }));
  if (IsSkipStatus(status)) {
    GTEST_SKIP() << "cannot create a user namespace with an unprivileged root";
  }
  EXPECT_EQ(status, 0);
}

// Root of a user namespace whose root is not root outside of it cannot open
// the sysctls of a network namespace that the user namespace owns for writing
// without CAP_NET_ADMIN.
TEST(ProcSysNetNamespace, NotWritableWithoutCapNetAdmin) {
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InMappedUserNamespace(
      /*new_netns=*/true, /*unprivileged_root=*/true, [] {
        TEST_CHECK(SetCapability(CAP_NET_ADMIN, false).ok());
        TEST_CHECK(open(kIpForward, O_WRONLY) < 0);
        TEST_PCHECK(errno == EACCES);
      }));
  if (IsSkipStatus(status)) {
    GTEST_SKIP() << "cannot create a user namespace with an unprivileged root";
  }
  EXPECT_EQ(status, 0);
}

// A user that is not root can write the sysctls of a network namespace if it
// has CAP_NET_ADMIN in the user namespace that owns the network namespace.
// Each write checks the current capabilities of the writer.
TEST(ProcSysNetNamespace, WritableWithCapNetAdmin) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)) ||
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)) ||
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)) ||
          !ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  const DisableSave ds;
  const std::string before = ASSERT_NO_ERRNO_AND_VALUE(GetContents(kIpForward));

  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([] {
    // A new network namespace keeps the network namespace of the test
    // unchanged.
    TEST_PCHECK(unshare(CLONE_NEWNET) == 0);
    TEST_PCHECK(prctl(PR_SET_KEEPCAPS, 1) == 0);
    if (setgroups(0, nullptr) != 0 ||
        setresgid(kNobody, kNobody, kNobody) != 0 ||
        setresuid(kNobody, kNobody, kNobody) != 0) {
      _exit(kSkipStatus);
    }

    // setresuid() clears the effective capabilities.
    TEST_CHECK(SetCapability(CAP_NET_ADMIN, true).ok());
    const int fd = open(kIpForward, O_RDWR);
    TEST_PCHECK(fd >= 0);
    char buf[8];
    const bool enabled = SameSysctlValue(ReadSysctl(fd, buf, sizeof(buf)), "1");
    WriteSysctl(fd, enabled ? "0" : "1");

    TEST_CHECK(SetCapability(CAP_NET_ADMIN, false).ok());
    TEST_CHECK(pwrite(fd, enabled ? "1" : "0", 1, 0) < 0);
    TEST_PCHECK(errno == EPERM);
    TEST_CHECK(
        SameSysctlValue(ReadSysctl(fd, buf, sizeof(buf)), enabled ? "0" : "1"));
    TEST_PCHECK(close(fd) == 0);
    TEST_CHECK(open(kIpForward, O_WRONLY) < 0);
    TEST_PCHECK(errno == EACCES);
  }));
  if (IsSkipStatus(status)) {
    GTEST_SKIP() << "cannot change to an unprivileged user";
  }
  EXPECT_EQ(status, 0);
  EXPECT_EQ(ASSERT_NO_ERRNO_AND_VALUE(GetContents(kIpForward)), before);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
