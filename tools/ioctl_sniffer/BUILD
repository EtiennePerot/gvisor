load("@bazel_lib//lib:transitions.bzl", "platform_transition_filegroup")
load("//tools:defs.bzl", "cc_binary", "go_binary", "proto_library", "select_arch")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

proto_library(
    name = "ioctl",
    srcs = ["ioctl.proto"],
    visibility = ["//tools/ioctl_sniffer:__subpackages__"],
)

cc_binary(
    name = "ioctl_hook",
    srcs = [
        "ioctl_hook.cc",
        "ioctl_hook.h",
        "sniffer_bridge.cc",
        "sniffer_bridge.h",
    ],
    additional_linker_inputs = ["ioctl_hook.exports"],
    # Needed to support being used when LD_PRELOAD'd into binaries that are
    # built with a libc library that doesn't support RELR relocations
    # (such as nvidia-smi).
    features = ["-enable_relr"],
    linkopts = ["-Wl,--version-script=$(execpath ioctl_hook.exports)"],
    linkshared = True,
    deps = [
        ":ioctl_cc_proto",
        "@com_google_absl//absl/strings",
    ],
)

config_setting(
    name = "musl",
    constraint_values = ["@llvm//constraints/libc:musl"],
)

# The hook is preloaded into programs that use glibc. This target always
# builds it for the glibc platform of the target architecture.
platform_transition_filegroup(
    name = "ioctl_hook_glibc",
    srcs = [":ioctl_hook"],
    # Wildcard builds already build :ioctl_hook. Do not build it a second time
    # for another platform.
    tags = ["manual"],
    target_platform = select_arch(
        amd64 = "//tools/bazeldefs:linux_amd64",
        arm64 = "//tools/bazeldefs:linux_arm64",
    ),
)

go_binary(
    name = "run_sniffer",
    srcs = [
        "ld.go",
        "run_sniffer.go",
    ],
    # The output file of both targets is 'libioctl_hook.so' (because
    # `:ioctl_hook` has `linkshared = True`), so glaze can't associate the
    # `go:embed` statement in `run_sniffer.go` with them. The 'keep' comments
    # prevent glaze from removing these dependencies.
    embedsrcs = select({
        ":musl": [":ioctl_hook_glibc"],  # keep
        "//conditions:default": [":ioctl_hook"],  # keep
    }),
    features = ["fully_static_link"],
    # Disable nogo tests because this has C++ dependencies.
    nogo = False,
    visibility = [
        "//:sandbox",
    ],
    deps = [
        "//pkg/log",
        "//tools/ioctl_sniffer/sniffer",
    ],
)
