load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "oomscore",
    srcs = ["oomscore.go"],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/log",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "oomscore_test",
    size = "small",
    srcs = ["oomscore_test.go"],
    embed = [":oomscore"],
)
