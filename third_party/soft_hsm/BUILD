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

load("@rules_cc//cc:defs.bzl", "cc_library", "cc_shared_library")
load("@rules_foreign_cc//foreign_cc:defs.bzl", "cmake")

# Normalise a toolchain-exported SDP path to an absolute path under the execroot.
# Handles "/proc/self/cwd/<rel>" (current score_bazel_cpp_toolchains), plain "<rel>"
# (execroot relative) and absolute paths (left untouched).
_QNX_SDP_ENV_FIXUP = select({
    "//platforms:is_qnx": "export QNX_HOST=\"$$(cd $$EXT_BUILD_ROOT && realpath -ms -- \"$${QNX_HOST#/proc/self/cwd/}\")\";" +
                          " export QNX_TARGET=\"$$(cd $$EXT_BUILD_ROOT && realpath -ms -- \"$${QNX_TARGET#/proc/self/cwd/}\")\";",
    "//conditions:default": "",
})

_SOFTHSM_CACHE_ENTRIES = {
    "BUILD_TESTS": "OFF",  # Disable test suite compilation
    "WITH_CRYPTO_BACKEND": "openssl",  # Use OpenSSL as crypto backend (matches openssl_shared dependency)
    "ENABLE_GOST": "OFF",  # Disable GOST (not in SCORE requirements)
    "ENABLE_EDDSA": "OFF",  # Disable EdDSA/Ed25519/Ed448 (not in SCORE requirements)
    "ENABLE_ECC": "ON",  # Enable ECC for ECDSA/ECDH (feat_req__crypto__sig_algo_ecdsa, feat_req__crypto__asym_algo_ecdh)
    "ENABLE_P11_KIT": "OFF",  # Disable p11-kit integration (desktop feature, not needed in embedded)
    "ENABLE_STATIC": "ON",  # Enable static build
    "CMAKE_POSITION_INDEPENDENT_CODE": "ON",  # Position-independent code for shared library creation
    "DISABLE_NON_PAGED_MEMORY": "ON",
    "CMAKE_INSTALL_LIBDIR": "lib",
    "CMAKE_INSTALL_SYSCONFDIR": "etc",
    "CMAKE_INSTALL_LOCALSTATEDIR": "var",
    # Ignore the host's pkg-config: a host openssl.pc adds -ldl to the OpenSSL libs, which QNX lacks,
    # breaking SoftHSM's ECC try_run() probe. OpenSSL is found via the entries below instead.
    "CMAKE_DISABLE_FIND_PACKAGE_PkgConfig": "ON",
    # SoftHSM 2.7.0 uses try_run() to verify OpenSSL feature support.
    # try_run() cannot execute cross-compiled binaries on the build host;
    # cmake sets results to FAILED_TO_RUN in cross-compilation mode.
    # Pre-caching the run results is the standard cmake cross-compilation
    # workaround (see cmake docs on try_run and cross-compiling).
    # Active try_run calls for our config (openssl, ECC=ON, EDDSA=OFF, GOST=OFF):
    #   RUN_ECC            - required, fatal if fails
    #   RUN_AES_KEY_WRAP   - unconditional
    #   RUN_AES_KEY_WRAP_PAD - unconditional
    # We know our OpenSSL is built with ECC and AES-WRAP support.
    "RUN_ECC": "0",
    "RUN_ECC__TRYRUN_OUTPUT": "",
    "RUN_AES_KEY_WRAP": "0",
    "RUN_AES_KEY_WRAP__TRYRUN_OUTPUT": "",
    "RUN_AES_KEY_WRAP_PAD": "0",
    "RUN_AES_KEY_WRAP_PAD__TRYRUN_OUTPUT": "",
    # Ignore deprecation warnings for SoftHSM source code
    "CMAKE_CXX_FLAGS": "-Wno-error=deprecated-declarations",
}

# OpenSSL discovery. FindOpenSSL only searches the find roots when OPENSSL_ROOT_DIR is unset, and the
# SDP only ships shared libraries, so on QNX both OPENSSL_ROOT_DIR and OPENSSL_USE_STATIC_LIBS stay unset.
# Elsewhere the headers/libs provided by the Bazel dep are staged into $EXT_BUILD_DEPS.
config_setting(
    name = "qnx_dynamic_openssl",  # Most specific match: QNX with dynamic_openssl_enabled
    constraint_values = ["@platforms//os:qnx"],
    flag_values = {"@score_openssl//:use_dynamic_openssl": "True"},
)

_SOFTHSM_OPENSSL_ROOT_CACHE_ENTRIES = select({
    "//platforms:is_qnx": {},
    "//conditions:default": {"OPENSSL_ROOT_DIR": "$${EXT_BUILD_DEPS}"},
})

_SOFTHSM_OPENSSL_STATIC_CACHE_ENTRIES = select({
    ":qnx_dynamic_openssl": {},
    "//platforms:is_qnx": {},
    "@score_openssl//:dynamic_openssl_enabled": {"OPENSSL_USE_STATIC_LIBS": "OFF"},
    "//conditions:default": {"OPENSSL_USE_STATIC_LIBS": "ON"},
})

# On QNX, @score_openssl//:openssl is the OpenSSL of the SDP sysroot: the target only carries linkopts
# (-lssl -lcrypto), no files, so $EXT_BUILD_DEPS is empty and rules_foreign_cc does not forward linkopts.
# FindOpenSSL therefore gets ordered find roots: $EXT_BUILD_DEPS first, so an OpenSSL provided as
# regular cc_library files (e.g. built from source) wins, then the SDP sysroot as fallback
# (QNX_TARGET is normalised by _QNX_SDP_ENV_FIXUP).
_SOFTHSM_OPENSSL_FIND_ROOT_CACHE_ENTRIES = select({
    "//platforms:is_qnx_x86_64": {"CMAKE_FIND_ROOT_PATH": "$${EXT_BUILD_DEPS};$${QNX_TARGET};$${QNX_TARGET}/x86_64"},
    "//platforms:is_qnx_aarch64": {"CMAKE_FIND_ROOT_PATH": "$${EXT_BUILD_DEPS};$${QNX_TARGET};$${QNX_TARGET}/aarch64le"},
    "//conditions:default": {},
})

# SoftHSM build using rules_foreign_cc cmake
# CMake build options reference for SoftHSM 2.7.0:
# https://github.com/softhsm/SoftHSMv2/blob/2.7.0/CMakeLists.txt
# CMake handles cross-compilation via auto-generated toolchain file from rules_foreign_cc,
# which avoids the libtool issues encountered with the autotools (configure_make) approach.
cmake(
    name = "soft_hsm_cmake",
    tool_prefix = _QNX_SDP_ENV_FIXUP,
    cache_entries = _SOFTHSM_CACHE_ENTRIES |
                    _SOFTHSM_OPENSSL_ROOT_CACHE_ENTRIES |
                    _SOFTHSM_OPENSSL_STATIC_CACHE_ENTRIES |
                    _SOFTHSM_OPENSSL_FIND_ROOT_CACHE_ENTRIES,
    lib_source = "@softhsm_source//:all",
    out_lib_dir = "lib/softhsm",
    out_static_libs = [
        "libsofthsm2-static.a",
    ],
    tags = ["no-sandbox"],
    visibility = [
        "//third_party/soft_hsm:__pkg__",  # Internal wrappers
    ],
    deps = ["@score_openssl//:openssl"],
)

# Extract PKCS#11 headers from SoftHSM source for public consumption
genrule(
    name = "extract_pkcs11_headers",
    srcs = ["@softhsm_source//:all"],
    outs = [
        "include/pkcs11.h",
    ],
    cmd = """
        SRCDIR=$$(dirname $$(echo $(locations @softhsm_source//:all) | awk '{print $$1}'))
        mkdir -p $(RULEDIR)/include
        cp $$SRCDIR/src/lib/pkcs11/pkcs11.h $(RULEDIR)/include/
    """,
    visibility = ["//visibility:public"],
)

# Softhsm pkcs11 static library for linking and header consumption
cc_library(
    name = "soft_hsm",
    hdrs = [":extract_pkcs11_headers"],
    includes = ["include"],
    linkstatic = True,
    visibility = ["//visibility:public"],
    deps = [":soft_hsm_cmake"],
)

# Opt-in shared library with dynamic_deps to openssl_shared
cc_shared_library(
    name = "softhsm_shared",
    shared_lib_name = "libsofthsm2.so",
    visibility = ["//visibility:public"],
    deps = [":soft_hsm"],
    dynamic_deps = [
        "@score_openssl//:openssl_shared",
    ],
)
