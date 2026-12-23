"""Configuration for the TLDK plugin build and dependency test."""

load("@with_cfg.bzl//:with_cfg.bzl", "with_cfg")
load("//tools:deps.bzl", "deps_test_rule")

_SETTINGS = {
    "//external/tools/plugin-stack:tldk": True,
    "@io_bazel_rules_go//go/config:pure": False,
}

def _plugin_build():
    builder = with_cfg(native.filegroup)
    for setting, value in _SETTINGS.items():
        builder = builder.set(Label(setting), value)
    return builder.set("compilation_mode", "opt").set("strip", "sometimes").build()

plugin_build, _plugin_build_transition = _plugin_build()

plugin_deps_test = deps_test_rule(analysis_test_transition(settings = _SETTINGS))
