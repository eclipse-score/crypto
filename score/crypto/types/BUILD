# *******************************************************************************
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
# *******************************************************************************

load("@rules_cc//cc:defs.bzl", "cc_library", "cc_test")

cc_library(
    name = "common_types",
    hdrs = ["common.hpp"],
    visibility = ["//visibility:public"],
    deps = ["//score/crypto/common:crypto_common_base"],
)

cc_library(
    name = "certificate_types",
    hdrs = ["certificate.hpp"],
    visibility = ["//visibility:public"],
    deps = [":common_types", ":distinguished_name"],
)

cc_library(
    name = "distinguished_name",
    hdrs = ["distinguished_name.hpp"],
    visibility = ["//visibility:public"],
)

cc_test(
    name = "distinguished_name_test",
    srcs = ["distinguished_name_test.cpp"],
    deps = [
        ":distinguished_name",
        "@googletest//:gtest_main",
    ],
)

cc_library(
    name = "key_types",
    hdrs = ["key.hpp"],
    visibility = ["//visibility:public"],
    deps = [":common_types"],
)

cc_library(
    name = "types",
    hdrs = ["common.hpp", "certificate.hpp", "distinguished_name.hpp", "key.hpp"],
    visibility = ["//visibility:public"],
    deps = [":certificate_types", ":distinguished_name", ":key_types"],
)
