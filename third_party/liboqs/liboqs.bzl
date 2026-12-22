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

"""Native targets for the portable C implementations in liboqs."""

load("@rules_cc//cc:defs.bzl", "cc_library")

def oqs_headers(paths):
    """Expose headers from different source directories under oqs/."""
    targets = []
    for path in paths:
        directory, _, filename = path.rpartition("/")
        name = "_header_" + filename.removesuffix(".h")
        cc_library(
            name = name,
            hdrs = [path],
            include_prefix = "oqs",
            strip_include_prefix = directory,
        )
        targets.append(":" + name)
    cc_library(
        name = "public_headers",
        deps = targets + ["@score_crypto//third_party/liboqs:config"],
    )

def oqs_variant(algorithm, parameter):
    """Compile one reference implementation with its own parameter set."""
    if algorithm == "ml_dsa":
        base = "src/sig/ml_dsa/"
        wrapper = "sig_ml_dsa_"
        prefix = "MLD"
        implementation = "mldsa"
    elif algorithm == "ml_kem":
        base = "src/kem/ml_kem/"
        wrapper = "kem_ml_kem_"
        prefix = "MLK"
        implementation = "mlkem"
    else:
        fail("Unsupported algorithm: " + algorithm)

    root = base + implementation + "-native_" + algorithm.replace("_", "-") + "-" + parameter + "_ref"
    src = root + "/" + implementation + "/src"
    cc_library(
        name = algorithm + "_" + parameter,
        srcs = [base + wrapper + parameter + ".c"] + native.glob([
            src + "/*.c",
            src + "/*.h",
            src + "/*.inc",
            root + "/integration/liboqs/*.h",
        ]),
        copts = [
            "-D" + prefix + "_CONFIG_PARAMETER_SET=" + parameter,
            "-D" + prefix + '_CONFIG_FILE=\\"../../integration/liboqs/config_c.h\\"',
        ],
        includes = [root],
        deps = [
            ":common",
            ":public_headers",
        ],
    )
