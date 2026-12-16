load("@bazel_lib//lib:run_binary.bzl", "run_binary")
load("//tools:arch.bzl", "arch_genrule", "select_arch")
load("//tools:defs.bzl", "cc_binary", "freestanding_executable", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# The stub runs inside a sandboxed process without a C runtime. The
# position-independent code and data must fit the layout in pie.lds.S.
cc_binary(
    name = "_linked/sighandler.built-in.bin.o",
    srcs = select_arch(
        amd64 = [
            "sigrestorer_amd64.S",
            "sighandler_amd64.c",
            "syshandler_amd64.S",
            "sysmsg_offsets_amd64.h",
        ],
        arm64 = [
            "sigrestorer_arm64.S",
            "sighandler_arm64.c",
            "syshandler_arm64.S",
        ],
    ) + [
        "atomic.h",
        "sysmsg.h",
        "sysmsg_lib.c",
        "sysmsg_offsets.h",
    ],
    additional_linker_inputs = ["pie.lds.S"],
    copts = [
        "-Wall",
        "-Werror",
        "-Wno-unused-command-line-argument",
        "-fpie",
        "-fno-builtin",
        "-ffreestanding",
        "-mgeneral-regs-only",
        "-Wa,--noexecstack",
        "-fno-asynchronous-unwind-tables",
        "-fno-sanitize=all",
        "-fno-stack-protector",
    ] + select_arch(
        amd64 = [
            "-O2",
            # The stub does not provide stack unwinding.
            "-fomit-frame-pointer",
        ],
        arm64 = [
            # Keep the existing ARM64 code generation. Changing the level
            # changes the signal stub and needs separate performance testing.
            "-O1",
            "-mno-outline-atomics",
        ],
    ),
    features = [
        "-cfi",  # Clang CFI requires LTO, which the stub disables.
        "-coverage",
        "-default_link_flags",
        "-default_linker_libraries",
        "-heap_partitioning",
        # The x86 medium code model can place globals in .lbss, outside
        # the .crblob section that the Sentry maps.
        "-mcmodel_medium",
        # The headers are pure C; header parsing would compile them as C++.
        "-parse_headers",
        "-pie",
        "-static_link_cpp_runtimes",
        "-static_linking_mode",
        "-thin_lto",
        "-use_header_modules",
        "-use_pthread",
    ],
    link_extra_lib = None,
    linkopts = [
        "-nostdlib",
        "-pie",
        "-Wl,--build-id=none",
        # Go uses __export_ symbols that the stub itself need not reference.
        "-Wl,--no-gc-sections",
        "-Wl,-z,noexecstack",
        "-Wl,-T,$(execpath pie.lds.S)",
        # -nostdlib omits _start; set an explicit entry point so that the
        # "cannot find entry symbol _start" warning doesn't fail toolchains
        # that use -Wl,--fatal-warnings.
        "-Wl,-e,0",
    ],
    linkstatic = True,
    stamp = 0,
    tags = ["manual"],
    tcmalloc = False,
    visibility = ["//visibility:private"],
)

freestanding_executable(
    name = "sighandler_object",
    out = "sighandler.built-in.bin.o",
    binary = ":_linked/sighandler.built-in.bin.o",
)

run_binary(
    name = "sighandler_data",
    srcs = [":sighandler_object"],
    outs = [
        "sighandler.built-in.bin",
        "sighandler.go.arch",
    ],
    args = [
        "$(execpath :sighandler_object)",
        "$(RULEDIR)/sighandler.built-in.bin",
        "$(RULEDIR)/sighandler.go.arch",
    ],
    tool = "//tools/systrap_offsets:gen_stub",
)

arch_genrule(
    name = "sighandler_binary_arch",
    src = ":sighandler.built-in.bin",
    template = "sighandler.built-in.%s.bin",
)

arch_genrule(
    name = "sighandler_go_arch",
    src = ":sighandler.go.arch",
    template = "sighandler_%s.go",
)

go_library(
    name = "sysmsg",
    srcs = [
        "sysmsg.go",
        "sysmsg_amd64.go",
        "sysmsg_arm64.go",
        "sysmsg_layout_amd64.go",
        "sysmsg_layout_arm64.go",
        "sysmsg_unsafe.go",
        ":sighandler_go_arch",
    ],
    embedsrcs = [
        ":sighandler_binary_arch",  # keep
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/cpuid",
        "//pkg/hostarch",
        "//pkg/hostsyscall",
        "//pkg/sentry/platform",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
