load("//tools:defs.bzl", "go_test", "local_test_tags")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "passt_test",
    size = "medium",
    srcs = ["passt_test.go"],
    data = [
        "//:release",
    ],
    local = True,
    tags = [
        "exclusive",
        "manual",
    ] + local_test_tags,
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/test/testutil",
        "//runsc/config",
        "//runsc/sandbox",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
