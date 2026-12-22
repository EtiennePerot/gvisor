load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "selfmaps",
    srcs = ["selfmaps.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/selfmaps",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/gohacks",
        "//pkg/hostarch",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "selfmaps_test",
    size = "small",
    srcs = ["selfmaps_test.go"],
    embed = [":selfmaps"],
    deps = [
        "//pkg/hostarch",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
