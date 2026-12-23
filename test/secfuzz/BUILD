load("//tools:defs.bzl", "expand_template", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "secfuzz",
    testonly = 1,
    srcs = [
        "secfuzz.go",
        "secfuzz_covermeup.go",
        "secfuzz_nocoverageguidance.go",
    ],
    importpath = "gvisor.dev/gvisor/test/secfuzz",
    visibility = [
        "//:sandbox",
    ],
    deps = [
        "//pkg/abi/linux",
        "//pkg/abi/sentry",
        "//pkg/atomicbitops",
        "//pkg/bpf",
        "//pkg/seccomp",
        "//pkg/sync",
    ],
)

go_test(
    name = "secfuzz_test",
    size = "small",
    srcs = ["coverage_test.go"],
    embed = [":secfuzz"],
    gotags = ["fuzz"],
    deps = ["//pkg/bpf"],
)

# The template checks that the generated array length matches bpf.MaxInstructions.
_COVERAGE_FUNCTIONS = "\n".join([
    "\tfunc(f *Fuzzee) { f.coverage[%d].Store(true) }," % pc
    for pc in range(4096)
])

expand_template(
    name = "secfuzz_covermeup",
    out = "secfuzz_covermeup.go",
    substitutions = {
        "\t// PROGRAM_1_COVERAGE": _COVERAGE_FUNCTIONS,
        "\t// PROGRAM_2_COVERAGE": _COVERAGE_FUNCTIONS,
    },
    template = "secfuzz_covermeup.tmpl.go",
)
