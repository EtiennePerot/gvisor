load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "maincli",
    srcs = [
        "maincli.go",
        "oom_score_adj.go",
    ],
    visibility = [
        "//:__pkg__",
        "//runsc:__pkg__",
    ],
    deps = [
        "//pkg/log",
        "//runsc/cli",
        "//runsc/cmd",
        "//runsc/cmd/alias",
        "//runsc/cmd/profile",
        "//runsc/cmd/trace",
        "//runsc/cmd/util",
        "//runsc/sandbox",
        "@com_github_google_subcommands//:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "maincli_test",
    srcs = [
        "maincli_test.go",
        "oom_score_adj_test.go",
    ],
    embed = [":maincli"],
    deps = [
        "//runsc/cmd",
        "//runsc/cmd/sentry/sentrycmd",
        "//runsc/flag",
        "//runsc/specutils",
        "@com_github_google_subcommands//:go_default_library",
    ],
)
