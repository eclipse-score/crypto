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

load("@score_docs_as_code//:docs.bzl", "docs_bundle")

docs_bundle(
    name = "docs",
    bundles = [
        {
            "bundle": "//score/crypto/src/daemon/cert_management/docs:docs",
            "mount_at": "daemon/cert_management",
            "attach_to": "architecture/daemon_architecture",
        },
        {
            "bundle": "//score/crypto/src/daemon/mediator/docs:docs",
            "mount_at": "daemon/mediator",
            "attach_to": "architecture/daemon_architecture",
        },
        {
            "bundle": "//score/crypto/src/daemon/data_manager/docs:docs",
            "mount_at": "daemon/data_manager",
            "attach_to": "architecture/daemon_architecture",
        },
        {
            "bundle": "//score/crypto/src/daemon/common/storage/docs:docs",
            "mount_at": "daemon/common/storage",
            "attach_to": "architecture/daemon_architecture",
        },
        {
            "bundle": "//score/crypto/src/ipc/docs:docs",
            "mount_at": "ipc",
            "attach_to": "architecture/index",
        },
    ],
    root_docs = "//:docs",
    source_dir = ".",
    visibility = ["//visibility:public"],
)
