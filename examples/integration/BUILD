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

load("@rules_cc//cc:defs.bzl", "cc_binary")
load("@rules_shell//shell:sh_test.bzl", "sh_test")

cc_binary(
    name = "hashing_client",
    srcs = ["hashing_client.cpp"],
    deps = [
        "@score_crypto//score/crypto:crypto_stack",
        "@score_crypto//score/crypto/config:context_configs",
        "@score_crypto//score/crypto/contexts:crypto_contexts",
    ],
)

sh_test(
    name = "hashing_smoke_test",
    srcs = ["run_hashing_smoke_test.sh"],
    args = [
        "$(rlocationpath @score_crypto//score/crypto/src/daemon:crypto_daemon)",
        "$(rlocationpath :hashing_client)",
    ],
    data = [
        ":hashing_client",
        "@bazel_tools//tools/bash/runfiles",
        "@score_crypto//score/crypto/src/daemon:crypto_daemon",
    ],
    tags = ["exclusive"],
)
