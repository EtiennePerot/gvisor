load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "bootoutput",
    srcs = ["bootoutput.go"],
    stateify = False,
    visibility = ["//:sandbox"],
    deps = ["//pkg/timing"],
)

go_test(
    name = "bootoutput_test",
    size = "small",
    srcs = ["bootoutput_test.go"],
    embed = [":bootoutput"],
    deps = ["//pkg/timing"],
)
