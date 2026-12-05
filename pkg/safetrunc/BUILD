load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "safetrunc",
    srcs = ["safetrunc.go"],
    visibility = ["//:sandbox"],
)

go_test(
    name = "safetrunc_test",
    size = "small",
    srcs = ["safetrunc_test.go"],
    embed = [":safetrunc"],
)
