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

cc_library(
    name = "context_configs",
    hdrs = [
        "aead_context_config.hpp",
        "base_context_config.hpp",
        "cipher_context_config.hpp",
        "hash_context_config.hpp",
        "key_management_context_config.hpp",
        "key_operation_params.hpp",
        "mac_context_config.hpp",
        "permission_builder.hpp",
        "random_context_config.hpp",
        "sign_context_config.hpp",
        "verify_signature_context_config.hpp",
    ],
    visibility = ["//visibility:public"],
    deps = [
        "//score/crypto/common:crypto_common",
        "//score/crypto/types:types",
    ],
)

cc_library(
    name = "cert_context_configs",
    hdrs = [
        "certificate_context_config.hpp",
        "certificate_verification_context_config.hpp",
        "trust_store_management_context_config.hpp",
    ],
    visibility = ["//visibility:public"],
    deps = [
        ":context_configs",
        "//score/crypto/common:crypto_common",
        "//score/crypto/types:types",
    ],
)
