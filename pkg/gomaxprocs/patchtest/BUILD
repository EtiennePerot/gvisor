load("//tools:defs.bzl", "go_binary", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "gomaxprocs_non_linked",
    testonly = True,
    srcs = ["print_gomaxprocs.go"],
)

go_binary(
    name = "gomaxprocs_static_7",
    testonly = True,
    srcs = ["print_gomaxprocs.go"],
    static_gomaxprocs = 7,
)

go_test(
    name = "patchtest_test",
    size = "small",
    srcs = ["patchtest_test.go"],
    data = [
        ":gomaxprocs_non_linked",
        ":gomaxprocs_static_7",
        "//:release",
    ],
    deps = [
        "//pkg/test/testutil",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
