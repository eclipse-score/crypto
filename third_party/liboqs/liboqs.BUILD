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
load("@score_crypto//third_party/liboqs:liboqs.bzl", "oqs_headers", "oqs_variant")

package(default_visibility = ["//visibility:private"])

filegroup(
    name = "license",
    srcs = ["LICENSE.txt"],
)

oqs_headers([
    "src/common/aes/aes_ops.h",
    "src/common/common.h",
    "src/common/rand/rand.h",
    "src/common/sha2/sha2_ops.h",
    "src/common/sha3/sha3.h",
    "src/common/sha3/sha3_ops.h",
    "src/common/sha3/sha3x4.h",
    "src/common/sha3/sha3x4_ops.h",
    "src/kem/kem.h",
    "src/kem/ml_kem/kem_ml_kem.h",
    "src/oqs.h",
    "src/sig/ml_dsa/sig_ml_dsa.h",
    "src/sig/sig.h",
    "src/sig_stfl/sig_stfl.h",
])

cc_library(
    name = "common",
    srcs = [
        "src/common/common.c",
        "src/common/pqclean_shims/fips202.c",
        "src/common/pqclean_shims/fips202x4.c",
        "src/common/rand/rand.c",
        "src/common/sha3/sha3.c",
        "src/common/sha3/sha3x4.c",
        "src/common/sha3/xkcp_low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c",
        "src/common/sha3/xkcp_low/KeccakP-1600times4/serial/KeccakP-1600-times4-on1.c",
        "src/common/sha3/xkcp_sha3.c",
        "src/common/sha3/xkcp_sha3x4.c",
    ],
    hdrs = glob([
        "src/common/common.h",
        "src/common/pqclean_shims/fips202.h",
        "src/common/pqclean_shims/fips202x4.h",
        "src/common/rand/rand.h",
        "src/common/sha3/*.h",
        "src/common/sha3/xkcp_low/KeccakP-1600/plain-64bits/*.h",
        "src/common/sha3/xkcp_low/KeccakP-1600/plain-64bits/*.macros",
        "src/common/sha3/xkcp_low/KeccakP-1600times4/serial/*.h",
        "src/common/sha3/xkcp_low/KeccakP-1600times4/serial/*.inc",
    ]),
    includes = [
        "src/common/pqclean_shims",
        "src/common/sha3",
        "src/common/sha3/xkcp_low/KeccakP-1600/plain-64bits",
    ],
    deps = [":public_headers"],
)

oqs_variant("ml_dsa", "44")

oqs_variant("ml_dsa", "65")

oqs_variant("ml_dsa", "87")

oqs_variant("ml_kem", "512")

oqs_variant("ml_kem", "768")

oqs_variant("ml_kem", "1024")

cc_library(
    name = "liboqs",
    srcs = [
        "src/kem/kem.c",
        "src/sig/sig.c",
    ],
    visibility = ["@score_crypto//third_party/liboqs:__pkg__"],
    implementation_deps = [
        ":common",
        ":ml_dsa_44",
        ":ml_dsa_65",
        ":ml_dsa_87",
        ":ml_kem_512",
        ":ml_kem_768",
        ":ml_kem_1024",
    ],
    deps = [":public_headers"],
)
