load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ext4",
    srcs = [
        "ext4.go",
        "htree.go",
        "jbd2.go",
        "xattr.go",
    ],
    hostlayout = True,
    importpath = "gvisor.dev/gvisor/pkg/abi/ext4",
    marshal = True,
    visibility = ["//visibility:public"],
)

go_test(
    name = "ext4_test",
    size = "small",
    srcs = [
        "ext4_test.go",
    ],
    embed = [":ext4"],
)
