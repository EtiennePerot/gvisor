load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "checksum_test",
    srcs = [
        "checksum_amd64_test.go",
        "checksum_linux_test.go",
        "checksum_test.go",
    ],
    embed = [":checksum"],
    deps = select({
        "@io_bazel_rules_go//go/platform:android": [
            "@org_golang_x_sys//unix:go_default_library",
        ],
        "@io_bazel_rules_go//go/platform:linux": [
            "@org_golang_x_sys//unix:go_default_library",
        ],
        "//conditions:default": [],
    }),
)

go_library(
    name = "checksum",
    srcs = [
        "checksum.go",
        "checksum_amd64.go",
        "checksum_amd64.s",
        "checksum_noasm.go",
        "checksum_unsafe.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/checksum",
    stateify = False,
    visibility = ["//visibility:public"],
    deps = select({
        "@io_bazel_rules_go//go/platform:amd64": [
            "@org_golang_x_sys//cpu:go_default_library",
        ],
        "//conditions:default": [],
    }),
)
