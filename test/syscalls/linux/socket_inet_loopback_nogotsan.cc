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
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/socket_inet_loopback_test_params.h"
#include "test/util/file_descriptor.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

using SocketInetLoopbackTest = ::testing::TestWithParam<SocketInetTestParam>;

// This test verifies that connect returns EADDRNOTAVAIL if all local ephemeral
// ports are already in use for a given destination ip/port.
//
// We disable S/R because this test creates a large number of sockets.
//
// FIXME(b/162475855): This test is failing reliably.
TEST_P(SocketInetLoopbackTest, DISABLED_TestTCPPortExhaustion) {
  SocketInetTestParam const& param = GetParam();
  TestAddress const& listener = param.listener;
  TestAddress const& connector = param.connector;

  constexpr int kBacklog = 10;
  constexpr int kClients = 65536;

  // Create the listening socket.
  auto listen_fd = ASSERT_NO_ERRNO_AND_VALUE(
      Socket(listener.family(), SOCK_STREAM, IPPROTO_TCP));
  sockaddr_storage listen_addr = listener.addr;
  ASSERT_THAT(
      bind(listen_fd.get(), AsSockAddr(&listen_addr), listener.addr_len),
      SyscallSucceeds());
  ASSERT_THAT(listen(listen_fd.get(), kBacklog), SyscallSucceeds());

  // Get the port bound by the listening socket.
  socklen_t addrlen = listener.addr_len;
  ASSERT_THAT(getsockname(listen_fd.get(), AsSockAddr(&listen_addr), &addrlen),
              SyscallSucceeds());
  uint16_t const port =
      ASSERT_NO_ERRNO_AND_VALUE(AddrPort(listener.family(), listen_addr));

  // Disable cooperative S/R as we are making too many syscalls.
  DisableSave ds;

  // Now we keep opening connections till we run out of local ephemeral ports.
  // and assert the error we get back.
  sockaddr_storage conn_addr = connector.addr;
  ASSERT_NO_ERRNO(SetAddrPort(connector.family(), &conn_addr, port));
  std::vector<FileDescriptor> clients;
  std::vector<FileDescriptor> servers;

  for (int i = 0; i < kClients; i++) {
    FileDescriptor client = ASSERT_NO_ERRNO_AND_VALUE(
        Socket(connector.family(), SOCK_STREAM, IPPROTO_TCP));
    int ret = connect(client.get(), AsSockAddr(&conn_addr), connector.addr_len);
    if (ret == 0) {
      clients.push_back(std::move(client));
      FileDescriptor server =
          ASSERT_NO_ERRNO_AND_VALUE(Accept(listen_fd.get(), nullptr, nullptr));
      servers.push_back(std::move(server));
      continue;
    }
    ASSERT_THAT(ret, SyscallFailsWithErrno(EADDRNOTAVAIL));
    break;
  }
}

INSTANTIATE_TEST_SUITE_P(All, SocketInetLoopbackTest,
                         SocketInetLoopbackTestValues(),
                         DescribeSocketInetTestParam);

using SocketMultiProtocolInetLoopbackTest =
    ::testing::TestWithParam<ProtocolTestParam>;

// Linux 7.4 and later never pick an ephemeral port that is in use for a UDP
// socket, whatever reuse options the sockets set. Earlier versions can pick a
// port that a socket with a shared reuse option holds. Netstack implements the
// newer behavior.
PosixErrorOr<bool> UDPAutobindAvoidsReusablePorts() {
  if (IsRunningOnGvisor() && !IsRunningWithHostinet()) {
    return true;
  }
  ASSIGN_OR_RETURN_ERRNO(const KernelVersion version, GetHostKernelVersion());
  return version.major > 7 || (version.major == 7 && version.minor >= 4);
}

enum class Autobind { kBind, kConnect };

// AutobindAvoidsOtherBoundPorts makes sockets with reuse option optname set
// get an ephemeral port until all ephemeral ports are in use. Each socket
// either binds to the v4 loopback address with port 0, or connects to the v4
// loopback address without a bind. Reuse options apply only to a specified
// port, so each socket must get a port that is not in use. When no free port
// remains, bind must fail with EADDRINUSE and connect with EAGAIN.
void AutobindAvoidsOtherBoundPorts(int type, int optname, Autobind autobind) {
  DisableSave ds;  // Too many syscalls.

  // A map of port to file descriptor binding the port.
  std::map<uint16_t, FileDescriptor> bound_sockets;

  // Reduce number of ephemeral ports if permitted to reduce running time of
  // the test.
  const int nports = ASSERT_NO_ERRNO_AND_VALUE(MaybeLimitEphemeralPorts());

  // In native hostinet runs, tests often cannot write to
  // /proc/sys/net/ipv4/ip_local_port_range to reduce the ephemeral ports. If it
  // defaults to the standard ~28,000 ports (between 32768 and 60999),
  // attempting to exhaust all of them inside a single test will cause it to hit
  // EMFILE or exceed test timeout. This is not an issue in non-native runs
  // (gVisor sandbox) because the sandbox setup has privileges to write to its
  // own virtual /proc, successfully limiting ports to ~50. We skip native cases
  // since port exhaust tests are intended for constrained ranges anyway.
  SKIP_IF(nports > 1000);

  // Exhaust all ephemeral ports.
  while (true) {
    TestAddress const& test_addr = V4Loopback();
    sockaddr_storage bound_addr = test_addr.addr;
    FileDescriptor bound_fd =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(test_addr.family(), type, 0));

    ASSERT_THAT(setsockopt(bound_fd.get(), SOL_SOCKET, optname, &kSockOptOn,
                           sizeof(kSockOptOn)),
                SyscallSucceeds());

    int ret;
    if (autobind == Autobind::kBind) {
      ret = bind(bound_fd.get(), AsSockAddr(&bound_addr), test_addr.addr_len);
    } else {
      sockaddr_storage dst_addr = test_addr.addr;
      // Any port works: UDP connect does not need a peer socket.
      ASSERT_NO_ERRNO(SetAddrPort(test_addr.family(), &dst_addr, htons(1)));
      ret = connect(bound_fd.get(), AsSockAddr(&dst_addr), test_addr.addr_len);
    }
    if (ret != 0) {
      ASSERT_EQ(errno, autobind == Autobind::kBind ? EADDRINUSE : EAGAIN);
      break;
    }
    // Get the port that the socket got.
    socklen_t bound_addr_len = test_addr.addr_len;
    ASSERT_THAT(
        getsockname(bound_fd.get(), AsSockAddr(&bound_addr), &bound_addr_len),
        SyscallSucceeds());
    uint16_t port = reinterpret_cast<sockaddr_in*>(&bound_addr)->sin_port;

    auto [iter, inserted] = bound_sockets.emplace(port, std::move(bound_fd));
    ASSERT_TRUE(inserted) << "port " << ntohs(port) << " picked twice";
  }
}

TEST_P(SocketMultiProtocolInetLoopbackTest,
       BindAvoidsOtherBoundPortsReuseAddr) {
  ProtocolTestParam const& param = GetParam();
  SKIP_IF(param.type == SOCK_DGRAM &&
          !ASSERT_NO_ERRNO_AND_VALUE(UDPAutobindAvoidsReusablePorts()));
  AutobindAvoidsOtherBoundPorts(param.type, SO_REUSEADDR, Autobind::kBind);
}

TEST_P(SocketMultiProtocolInetLoopbackTest,
       BindAvoidsOtherBoundPortsReusePort) {
  ProtocolTestParam const& param = GetParam();
  SKIP_IF(param.type == SOCK_DGRAM &&
          !ASSERT_NO_ERRNO_AND_VALUE(UDPAutobindAvoidsReusablePorts()));
  AutobindAvoidsOtherBoundPorts(param.type, SO_REUSEPORT, Autobind::kBind);
}

TEST_P(SocketMultiProtocolInetLoopbackTest,
       UDPConnectAvoidsOtherBoundPortsReuseAddr) {
  ProtocolTestParam const& param = GetParam();
  SKIP_IF(param.type != SOCK_DGRAM ||
          !ASSERT_NO_ERRNO_AND_VALUE(UDPAutobindAvoidsReusablePorts()));
  AutobindAvoidsOtherBoundPorts(param.type, SO_REUSEADDR, Autobind::kConnect);
}

TEST_P(SocketMultiProtocolInetLoopbackTest,
       UDPConnectAvoidsOtherBoundPortsReusePort) {
  ProtocolTestParam const& param = GetParam();
  SKIP_IF(param.type != SOCK_DGRAM ||
          !ASSERT_NO_ERRNO_AND_VALUE(UDPAutobindAvoidsReusablePorts()));
  AutobindAvoidsOtherBoundPorts(param.type, SO_REUSEPORT, Autobind::kConnect);
}

INSTANTIATE_TEST_SUITE_P(AllFamilies, SocketMultiProtocolInetLoopbackTest,
                         ProtocolTestValues(), DescribeProtocolTestParam);

}  // namespace

}  // namespace testing
}  // namespace gvisor
