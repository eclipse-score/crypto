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

# AEAD executor + abstract base AEAD handler for the score interface family.
cc_library(
    name = "score_aead_handler",
    srcs = [
        "src/aead_executor.cpp",
        "src/score_aead_handler.cpp",
    ],
    hdrs = [
        "aead_executor.hpp",
        "score_aead_handler.hpp",
    ],
    visibility = ["//:__subpackages__"],
    deps = [
        "//score/crypto/common:crypto_common",
        "//score/crypto/src/daemon/common",
        "//score/crypto/src/daemon/common:algorithm_catalog",
        "//score/crypto/src/daemon/common/context:context_mode",
        "//score/crypto/src/daemon/common/context:handler_headers",
        "//score/crypto/src/daemon/provider/handler:aead_handler_operations",
        "//score/crypto/src/daemon/provider/handler:handler_utils_impl",
    ],
)

cc_test(
    name = "score_aead_handler_test",
    srcs = ["score_aead_handler_test.cpp"],
    deps = [
        ":score_aead_handler",
        "//score/crypto/src/daemon/common",
        "//score/crypto/src/daemon/common:algorithm_catalog",
        "//score/crypto/src/daemon/common/context:context_mode",
        "//score/crypto/src/daemon/common/context:handler_headers",
        "//score/crypto/src/daemon/provider/handler:aead_handler_operations",
        "@googletest//:gtest_main",
    ],
)
