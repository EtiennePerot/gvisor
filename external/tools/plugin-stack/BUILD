load("//tools:defs.bzl", "bool_flag")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

exports_files([
    "upstream/dpdk/BUILD",
    "upstream/tldk/BUILD",
] + glob(["*.patch"]))

bool_flag(
    name = "tldk",
    build_setting_default = False,
    visibility = ["//visibility:public"],
)

config_setting(
    name = "plugin_tldk",
    flag_values = {":tldk": "true"},
    visibility = ["//visibility:public"],
)
