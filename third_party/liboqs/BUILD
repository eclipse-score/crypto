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

load("@rules_cc//cc:defs.bzl", "cc_library")

exports_files([
    "liboqs.BUILD",
    "liboqs.bzl",
])

cc_library(
    name = "config",
    hdrs = ["include/oqs/oqsconfig.h"],
    strip_include_prefix = "include",
    visibility = ["@liboqs//:__pkg__"],
)

alias(
    name = "liboqs",
    actual = "@liboqs//:liboqs",
    visibility = ["//score/pqc_provider:__subpackages__"],
)
