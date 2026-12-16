load("//tools:defs.bzl", "go_library", "go_test", "proto_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

proto_library(
    name = "boot_profile",
    srcs = ["bootprofile.proto"],
    visibility = ["//:sandbox"],
)

go_library(
    name = "bootprofile",
    srcs = ["json.go"],
    stateify = False,
    visibility = ["//:sandbox"],
    deps = [
        "@org_golang_google_protobuf//encoding/protojson:go_default_library",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_google_protobuf//reflect/protoreflect:go_default_library",
    ],
)

go_test(
    name = "bootprofile_test",
    size = "small",
    srcs = ["json_test.go"],
    embed = [":bootprofile"],
    deps = [
        ":boot_profile_go_proto",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_google_protobuf//testing/protocmp:go_default_library",
    ],
)
