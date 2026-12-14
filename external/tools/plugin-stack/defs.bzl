"""Build configuration for the TLDK plugin binary."""

load("@with_cfg.bzl//:with_cfg.bzl", "with_cfg")

plugin_build, _plugin_build_transition = with_cfg(native.filegroup).set(
    Label("//external/tools/plugin-stack:tldk"),
    True,
).set(
    Label("@io_bazel_rules_go//go/config:pure"),
    False,
).set(
    "compilation_mode",
    "opt",
).set(
    "strip",
    "sometimes",
).build()
