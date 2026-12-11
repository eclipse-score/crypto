/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 ********************************************************************************/

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_HANDLER_OPERATIONS_AEAD_HANDLER_OPERATIONS_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_HANDLER_OPERATIONS_AEAD_HANDLER_OPERATIONS_HPP

#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/stream_operation.hpp"

#include <limits>
#include <optional>

namespace score
{
namespace crypto
{
namespace daemon
{
namespace provider
{
namespace handler
{
namespace aead_handler_operations
{
using OperationAction = common::OperationAction;

// ============================================================================
// Authenticated encryption (AEAD) operations
// ============================================================================
// The direction (encrypt / decrypt) is fixed at CTX_CREATE time via param[4].
// Nonce and tag lengths come from the algorithm's catalog row (iv_size and output_size: 12 and 16 bytes for AES-GCM).
// A zero-length SHM buffer cannot exist, so the output slot of an empty payload may carry an empty DataBuffer.
// ============================================================================

// AEAD_INIT
// Request:  data_node_id = context_id,
//           param[0]: DataBuffer — nonce, exactly the algorithm's nonce length
// Response: status_code (SUCCESS/error)
//           no output parameters
// Effect:   Starts a stream, transitions state any → INITIALIZED. A failed INIT leaves the state IDLE.
inline constexpr OperationAction AEAD_INIT = 1;

// AEAD_UPDATE_AAD
// Request:  data_node_id = context_id,
//           param[0]: DataBuffer — associated data chunk (may be empty)
// Response: status_code (SUCCESS/error)
//           no output parameters
// Effect:   Authenticates the chunk. Only valid in INITIALIZED, state unchanged.
inline constexpr OperationAction AEAD_UPDATE_AAD = 2;

// AEAD_UPDATE
// Request:  data_node_id = context_id,
//           param[0]: DataBuffer — input chunk (may be empty)
//           param[1]: DataShm(InOut) — output buffer, at least the input length
// Response: status_code (SUCCESS/error)
//           param[0]: uint64_t — bytes written
// Effect:   transitions state INITIALIZED/ACTIVE → ACTIVE
inline constexpr OperationAction AEAD_UPDATE = 3;

// AEAD_FINALIZE (encrypt contexts only)
// Request:  data_node_id = context_id,
//           param[0]: DataShm(InOut) — tag output buffer, at least the tag length
// Response: status_code (SUCCESS/error)
//           param[0]: uint64_t — tag bytes written
// Effect:   transitions state INITIALIZED/ACTIVE → IDLE, also on an error after the direction check
inline constexpr OperationAction AEAD_FINALIZE = 4;

// AEAD_VERIFY_FINALIZE (decrypt contexts only)
// Request:  data_node_id = context_id,
//           param[0]: DataBuffer — received tag, exactly the tag length
// Response: status_code (SUCCESS/error)
//           param[0]: bool — true if the tag matches
// Effect:   transitions state INITIALIZED/ACTIVE → IDLE, also on an error after the direction check
inline constexpr OperationAction AEAD_VERIFY_FINALIZE = 5;

// AEAD_RESET
// Request:  data_node_id = context_id,
//           no operation parameters
// Response: status_code (SUCCESS/error)
//           no output parameters
// Effect:   Discards stream state, transitions state → IDLE.
//           Key binding, algorithm and direction are preserved.
inline constexpr OperationAction AEAD_RESET = 6;

// AEAD_ENCRYPT_SS (encrypt contexts only)
// Request:  data_node_id = context_id,
//           param[0]: DataBuffer — nonce
//           param[1]: DataBuffer — associated data (may be empty)
//           param[2]: DataBuffer — plaintext (may be empty)
//           param[3]: DataShm(InOut) — ciphertext output, at least the plaintext length
//           param[4]: DataShm(InOut) — tag output, at least the tag length
// Response: status_code (SUCCESS/error)
//           param[0]: uint64_t — ciphertext bytes written
//           param[1]: uint64_t — tag bytes written
// Effect:   Refused with kOperationInProgress unless the state is IDLE. Leaves the state IDLE.
inline constexpr OperationAction AEAD_ENCRYPT_SS = 7;

// AEAD_DECRYPT_SS (decrypt contexts only)
// Request:  data_node_id = context_id,
//           param[0]: DataBuffer — nonce
//           param[1]: DataBuffer — associated data (may be empty)
//           param[2]: DataBuffer — ciphertext (may be empty)
//           param[3]: DataBuffer — received tag, exactly the tag length
//           param[4]: DataShm(InOut) — plaintext output, at least the ciphertext length
// Response: status_code (SUCCESS/error)
//           param[0]: uint64_t — plaintext bytes written, 0 when the tag does not match
//           param[1]: bool — true if the tag matches
// Effect:   Refused with kOperationInProgress unless the state is IDLE. Leaves the state IDLE.
//           On a tag mismatch or a provider failure the output buffer is wiped before the response.
inline constexpr OperationAction AEAD_DECRYPT_SS = 8;

// AEAD_GET_TAG_SIZE
// Request:  data_node_id = context_id,
//           no operation parameters
// Response: status_code (SUCCESS/error)
//           param[0]: uint64_t — tag length in bytes
// Effect:   Stateless query. The stream state is unchanged.
inline constexpr OperationAction AEAD_GET_TAG_SIZE = 9;

inline constexpr OperationAction AEAD_CUSTOM_OP_START = 1 << (std::numeric_limits<OperationAction>::digits - 1);

/// @brief The stream state-machine step an action performs, if any.
/// @return std::nullopt for an action that does not take part in the stream,
///         which includes AEAD_UPDATE_AAD: it neither starts nor advances one.
[[nodiscard]] inline constexpr std::optional<StreamOperation> ToStreamOperation(OperationAction action) noexcept
{
    if (action == AEAD_INIT)
    {
        return StreamOperation::kInit;
    }
    if (action == AEAD_UPDATE)
    {
        return StreamOperation::kUpdate;
    }
    if ((action == AEAD_FINALIZE) || (action == AEAD_VERIFY_FINALIZE))
    {
        return StreamOperation::kFinalize;
    }
    return std::nullopt;
}

}  // namespace aead_handler_operations
}  // namespace handler
}  // namespace provider
}  // namespace daemon
}  // namespace crypto
}  // namespace score

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_HANDLER_OPERATIONS_AEAD_HANDLER_OPERATIONS_HPP
