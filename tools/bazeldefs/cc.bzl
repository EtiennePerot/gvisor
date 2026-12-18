"""C++ rules."""

load("@com_github_grpc_grpc//bazel:cc_grpc_library.bzl", _cc_grpc_library = "cc_grpc_library")
load("@com_google_protobuf//bazel:cc_proto_library.bzl", _cc_proto_library = "cc_proto_library")
load("@llvm//toolchain/runtimes:cc_runtime_binary.bzl", "cc_runtime_stage0_binary", "cc_runtime_stage1_hosted_binary")
load("@rules_cc//cc:defs.bzl", _cc_binary = "cc_binary", _cc_library = "cc_library", _cc_test = "cc_test")
load(":defs.bzl", "transition_allowlist")

def cc_library(**kwargs):
    """Wraps _cc_library and deduplicates deps.

    Args:
      **kwargs: arguments passed to _cc_library.
    """
    if "deps" in kwargs and type(kwargs["deps"]) == "list":
        # Dedupe dep entries. Needed due to uninteresting quirks.
        # Don't remove.
        deps = []
        for d in kwargs["deps"]:
            if d not in deps:
                deps.append(d)
        kwargs["deps"] = deps
    _cc_library(**kwargs)

cc_proto_library = _cc_proto_library
cc_test = _cc_test
cc_toolchain = "@bazel_tools//tools/cpp:toolchain_type"
cc_objcopy = "@llvm//tools:llvm-objcopy"
cc_objdump = "@llvm//tools:llvm-objdump"
cc_readelf = "@llvm//tools:llvm-readelf"
linux_headers = Label("@kernel_headers//:kernel_headers")
gtest = "@com_google_googletest//:gtest"
gbenchmark = "@com_google_benchmark//:benchmark"
gbenchmark_internal = "@com_google_benchmark//:benchmark"
grpcpp = "@com_github_grpc_grpc//:grpc++"

def _cc_flags_supplier_impl(_ctx):
    variables = platform_common.TemplateVariableInfo({
        "CC_FLAGS": "",
    })
    return [variables]

cc_flags_supplier = rule(
    implementation = _cc_flags_supplier_impl,
)

_KCFI_COPT = "-fsanitize=kcfi"

def _kcfi_transition_impl(settings, _attr):
    copts = settings["//command_line_option:copt"]
    if _KCFI_COPT in copts:
        return {"//command_line_option:copt": copts}
    return {"//command_line_option:copt": copts + [_KCFI_COPT]}

# kcfi_transition builds a target with the KCFI sanitizer.
kcfi_transition = transition(
    implementation = _kcfi_transition_impl,
    inputs = ["//command_line_option:copt"],
    outputs = ["//command_line_option:copt"],
)

def _kcfi_executable_impl(ctx):
    [binary] = ctx.attr.binary
    info = binary[DefaultInfo]

    # Forward the executable at its own path. Scripts find their helper files
    # relative to their own path.
    executable = info.files_to_run.executable
    return [DefaultInfo(files = depset([executable]), runfiles = info.default_runfiles)]

kcfi_executable = rule(
    implementation = _kcfi_executable_impl,
    doc = "Exposes an executable built through kcfi_transition, with its runfiles.",
    attrs = {
        "binary": attr.label(cfg = kcfi_transition, executable = True, mandatory = True),
        "_allowlist_function_transition": attr.label(default = transition_allowlist),
    },
)

def cc_grpc_library(name, **kwargs):
    _cc_grpc_library(name = name, grpc_only = True, **kwargs)

def cc_binary(name, tcmalloc = False, **kwargs):
    """Run cc_binary.

    Args:
        name: name of the target.
        tcmalloc: use TCMalloc if True (not implemented)
        **kwargs: the rest of the args.
    """
    if tcmalloc:
        # buildifier: disable=print
        print("Warning: tcmalloc can't be enabled")

    _cc_binary(
        name = name,
        **kwargs,
    )

def _sidecar_options(settings, _attr):
    # Freestanding binaries provide their own entry point and link flags.
    # Drop hosted runtimes selected by the caller, including allocator and
    # sanitizer flags supplied on the command line.
    sanitizers = ("asan", "hwasan", "lsan", "msan", "tsan", "ubsan")
    return {
        "//command_line_option:custom_malloc": None,
        "//command_line_option:features": [
            feature
            for feature in settings["//command_line_option:features"]
            if feature not in sanitizers
        ],
    }

_sidecar_transition = transition(
    implementation = _sidecar_options,
    inputs = ["//command_line_option:features"],
    outputs = ["//command_line_option:custom_malloc", "//command_line_option:features"],
)

def _sidecar_executable_impl(ctx):
    [binary] = ctx.files.binary
    ctx.actions.symlink(output = ctx.outputs.out, target_file = binary, is_executable = True)
    return [DefaultInfo(executable = ctx.outputs.out)]

_freestanding_executable = rule(
    implementation = _sidecar_executable_impl,
    doc = "Exposes a freestanding C executable without a hosted allocator or sanitizer.",
    executable = True,
    attrs = {
        "binary": attr.label(allow_single_file = True, cfg = _sidecar_transition, mandatory = True),
        "out": attr.output(mandatory = True),
        "_allowlist_function_transition": attr.label(default = transition_allowlist),
    },
)

def freestanding_executable(name, out, libc_headers = False, visibility = None, **kwargs):
    """Builds and exposes an executable without hosted runtime dependencies.

    Args:
      name: Public target name.
      out: Executable filename.
      libc_headers: Whether the source includes target libc headers.
      visibility: Visibility of the public executable.
      **kwargs: Arguments for the private C binary, including explicit headers.
    """
    binary = cc_runtime_stage1_hosted_binary if libc_headers else cc_runtime_stage0_binary
    binary(
        name = "_linked/" + out,
        tags = ["manual"],
        visibility = ["//visibility:private"],
        **kwargs,
    )
    _freestanding_executable(
        name = name,
        binary = ":_linked/" + out,
        out = out,
        visibility = visibility,
    )

def select_gtest():
    return [gtest]  # No select is needed.
