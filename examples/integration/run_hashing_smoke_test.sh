#!/usr/bin/env bash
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

set -euo pipefail

readonly daemon_log="${TEST_UNDECLARED_OUTPUTS_DIR:-${TEST_TMPDIR}}/crypto_daemon.log"
readonly client_log="${TEST_UNDECLARED_OUTPUTS_DIR:-${TEST_TMPDIR}}/hashing_client.log"

# Use Bazel's runfiles library so this test works with both directory- and
# manifest-based runfiles layouts.
# --- begin runfiles.bash initialization v3 ---
set -uo pipefail
set +e
f=bazel_tools/tools/bash/runfiles/runfiles.bash
# shellcheck disable=SC1090
source "${RUNFILES_DIR:-/dev/null}/${f}" 2>/dev/null ||
    source "$(grep -sm1 "^${f} " "${RUNFILES_MANIFEST_FILE:-/dev/null}" | cut -f2- -d ' ')" 2>/dev/null ||
    source "${0}.runfiles/${f}" 2>/dev/null ||
    source "$(grep -sm1 "^${f} " "${0}.runfiles_manifest" | cut -f2- -d ' ')" 2>/dev/null ||
    source "$(grep -sm1 "^${f} " "${0}.exe.runfiles_manifest" | cut -f2- -d ' ')" 2>/dev/null ||
    { printf 'ERROR: cannot find %s\n' "${f}" >&2; exit 1; }
f=
set -e
# --- end runfiles.bash initialization v3 ---

runfiles_export_envvars

daemon_binary="$(rlocation "$1")"
readonly daemon_binary
client_binary="$(rlocation "$2")"
readonly client_binary
daemon_pid=""

cleanup() {
    if [[ -n "${daemon_pid}" ]]; then
        if kill -0 "${daemon_pid}" 2>/dev/null; then
            kill "${daemon_pid}"
        fi
        wait "${daemon_pid}" || true
    fi
}
trap cleanup EXIT

"${daemon_binary}" >"${daemon_log}" 2>&1 &
daemon_pid="$!"

# Connection establishment waits for the daemon within the client's operation
# timeout, so a separate process-level retry loop is unnecessary.
if ! "${client_binary}" >"${client_log}" 2>&1; then
    if ! kill -0 "${daemon_pid}" 2>/dev/null; then
        printf 'Crypto daemon exited before becoming ready.\n' >&2
    else
        printf 'Hashing client failed.\n' >&2
    fi
    printf 'Hashing client output:\n' >&2
    cat "${client_log}" >&2
    printf 'Crypto daemon output:\n' >&2
    cat "${daemon_log}" >&2
    exit 1
fi

cat "${client_log}"
