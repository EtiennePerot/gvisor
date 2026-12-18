"""Python rules."""

load("@rules_python//python:py_test.bzl", _py_test = "py_test")

py_test = _py_test
