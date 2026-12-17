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

#include "score/crypto/src/daemon/provider/score_provider/operations/aead/aead_executor.hpp"

#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/secure_memory.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/aead_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/src/handler_utils.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/aead/score_aead_handler.hpp"

#include <cstddef>
#include <cstdint>
#include <variant>

namespace score::crypto::daemon::provider::score_provider::operations::aead
{

namespace utils = ::score::crypto::daemon::provider::handler::handler_utils;
namespace ops = ::score::crypto::daemon::provider::handler::aead_handler_operations;
using common::DaemonErrorCode;
using common::RequestParameters;
using common::ResponseParameters;
using common::StreamOperationState;
using score::crypto::CipherDirection;

namespace
{

using ConstSpan = score::cpp::span<const std::uint8_t>;
using MutableSpan = score::cpp::span<std::uint8_t>;

/// Every AEAD input may be empty here. AAD and payload may be empty, and the nonce and tag lengths are checked later.
[[nodiscard]] Expected<ConstSpan, DaemonErrorCode> InputAt(RequestParameters& request, std::size_t index)
{
    return utils::CheckAndGetSpan<const std::uint8_t>(request[index], true);
}

/// A zero-length output has no shared memory, so the client sends it as an empty read-only in-band buffer.
/// Every output may be empty here. The size checks that follow reject an empty tag buffer.
[[nodiscard]] Expected<MutableSpan, DaemonErrorCode> OutputAt(RequestParameters& request, std::size_t index)
{
    const auto* const placeholder = std::get_if<ConstSpan>(&request[index]);
    if ((placeholder != nullptr) && placeholder->empty())
    {
        return MutableSpan{};
    }
    return utils::CheckAndGetSpan<std::uint8_t>(request[index], true);
}

[[nodiscard]] Expected<std::monostate, DaemonErrorCode> RequireDirection(const ScoreAeadHandler& handler_ref,
                                                                         CipherDirection direction)
{
    if (handler_ref.GetDirection() != direction)
    {
        return make_unexpected(DaemonErrorCode::kInvalidOperation);
    }
    return std::monostate{};
}

[[nodiscard]] Expected<std::monostate, DaemonErrorCode> RequireNonceSize(const ScoreAeadHandler& handler_ref,
                                                                         ConstSpan nonce)
{
    if (nonce.size() != handler_ref.GetNonceSize())
    {
        return make_unexpected(DaemonErrorCode::kInvalidArgument);
    }
    return std::monostate{};
}

}  // namespace

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::Execute(ScoreAeadHandler& handler_ref,
                                                                    const common::OperationIdentifier& operationId,
                                                                    RequestParameters& request)
{
    // Requests reach a handler by context id.
    // An action number of another actor would otherwise run as the AEAD action that shares it.
    if (operationId.operationActor != common::actors::OP_ACTOR_AEAD_HANDLER)
    {
        return make_unexpected(DaemonErrorCode::kInvalidOperation);
    }

    const auto action = operationId.operationAction;

    if (action == ops::AEAD_RESET)
    {
        auto res = handler_ref.Reset();
        if (!res.has_value())
        {
            return make_unexpected(res.error());
        }
        return ResponseParameters{};
    }

    if (action == ops::AEAD_GET_TAG_SIZE)
    {
        ResponseParameters response;
        response.push_back(static_cast<std::uint64_t>(handler_ref.GetTagSize()));
        return response;
    }

    if ((action == ops::AEAD_ENCRYPT_SS) || (action == ops::AEAD_DECRYPT_SS))
    {
        // Unlike a cipher, an initialized AEAD stream blocks single-shot: its nonce is already committed.
        if (handler_ref.GetOperationState() != StreamOperationState::IDLE)
        {
            return make_unexpected(DaemonErrorCode::kOperationInProgress);
        }
        // Single-shot drives the provider directly and never moves the stream state.
        return (action == ops::AEAD_ENCRYPT_SS) ? ExecuteEncryptSingleShot(handler_ref, request)
                                                : ExecuteDecryptSingleShot(handler_ref, request);
    }

    if (action == ops::AEAD_UPDATE_AAD)
    {
        // AAD belongs between Init and the first payload chunk. It does not move the stream.
        if (handler_ref.GetOperationState() != StreamOperationState::STREAM_INITIALIZED)
        {
            return make_unexpected(DaemonErrorCode::kInvalidStreamOperation);
        }
        return ExecuteUpdateAad(handler_ref, request);
    }

    const bool is_finalize = (action == ops::AEAD_FINALIZE) || (action == ops::AEAD_VERIFY_FINALIZE);

    // The direction check comes first, so a finalize of the wrong kind leaves an open stream intact.
    if (is_finalize)
    {
        const auto expected = (action == ops::AEAD_FINALIZE) ? CipherDirection::kEncrypt : CipherDirection::kDecrypt;
        auto direction = RequireDirection(handler_ref, expected);
        if (!direction.has_value())
        {
            return make_unexpected(direction.error());
        }
    }

    StreamOperationState next_state{};
    const auto transition = ValidateStreamTransition(action, handler_ref.GetOperationState(), next_state);
    if (!transition.has_value())
    {
        return make_unexpected(transition.error());
    }

    if (!is_finalize)
    {
        const bool is_init = action == ops::AEAD_INIT;
        auto result = is_init ? ExecuteInit(handler_ref, request) : ExecuteUpdate(handler_ref, request);
        if (result.has_value())
        {
            handler_ref.SetOperationState(next_state);
        }
        else if (is_init)
        {
            // A failed Init may have loaded a new key or nonce into the backend, so the earlier stream is gone.
            handler_ref.SetOperationState(StreamOperationState::IDLE);
        }
        return result;
    }

    // Both finalizations end the stream whatever their outcome.
    // A failed or mismatching finalize leaves nothing a later call could resume.
    auto result = (action == ops::AEAD_FINALIZE) ? ExecuteFinalize(handler_ref, request)
                                                 : ExecuteVerifyAndFinalize(handler_ref, request);
    handler_ref.SetOperationState(StreamOperationState::IDLE);
    return result;
}

// ---------------------------------------------------------------------------
// Streaming operations
// ---------------------------------------------------------------------------

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::ExecuteInit(ScoreAeadHandler& handler_ref,
                                                                        RequestParameters& request)
{
    auto count = utils::ValidateParameterCount(request, 1U);
    if (!count.has_value())
    {
        return make_unexpected(count.error());
    }
    const auto nonce = InputAt(request, 0U);
    if (!nonce.has_value())
    {
        return make_unexpected(nonce.error());
    }
    auto nonce_size = RequireNonceSize(handler_ref, nonce.value());
    if (!nonce_size.has_value())
    {
        return make_unexpected(nonce_size.error());
    }

    auto init = handler_ref.InitAead(nonce.value());
    if (!init.has_value())
    {
        return make_unexpected(init.error());
    }
    return ResponseParameters{};
}

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::ExecuteUpdateAad(ScoreAeadHandler& handler_ref,
                                                                             RequestParameters& request)
{
    auto count = utils::ValidateParameterCount(request, 1U);
    if (!count.has_value())
    {
        return make_unexpected(count.error());
    }
    const auto aad = InputAt(request, 0U);
    if (!aad.has_value())
    {
        return make_unexpected(aad.error());
    }

    auto updated = handler_ref.UpdateAad(aad.value());
    if (!updated.has_value())
    {
        return make_unexpected(updated.error());
    }
    return ResponseParameters{};
}

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::ExecuteUpdate(ScoreAeadHandler& handler_ref,
                                                                          RequestParameters& request)
{
    auto count = utils::ValidateParameterCount(request, 2U);
    if (!count.has_value())
    {
        return make_unexpected(count.error());
    }
    const auto input = InputAt(request, 0U);
    if (!input.has_value())
    {
        return make_unexpected(input.error());
    }
    const auto output = OutputAt(request, 1U);
    if (!output.has_value())
    {
        return make_unexpected(output.error());
    }
    if (output.value().size() < input.value().size())
    {
        return make_unexpected(DaemonErrorCode::kInsufficientBufferSize);
    }

    auto written = handler_ref.UpdateAead(input.value(), output.value());
    if (!written.has_value())
    {
        return make_unexpected(written.error());
    }

    ResponseParameters response;
    response.push_back(static_cast<std::uint64_t>(written.value()));
    return response;
}

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::ExecuteFinalize(ScoreAeadHandler& handler_ref,
                                                                            RequestParameters& request)
{
    auto count = utils::ValidateParameterCount(request, 1U);
    if (!count.has_value())
    {
        return make_unexpected(count.error());
    }
    const auto tag_out = OutputAt(request, 0U);
    if (!tag_out.has_value())
    {
        return make_unexpected(tag_out.error());
    }
    if (tag_out.value().size() < handler_ref.GetTagSize())
    {
        return make_unexpected(DaemonErrorCode::kInsufficientBufferSize);
    }

    auto finalized = handler_ref.FinalizeAead(tag_out.value());
    if (!finalized.has_value())
    {
        return make_unexpected(finalized.error());
    }

    ResponseParameters response;
    response.push_back(static_cast<std::uint64_t>(handler_ref.GetTagSize()));
    return response;
}

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::ExecuteVerifyAndFinalize(ScoreAeadHandler& handler_ref,
                                                                                     RequestParameters& request)
{
    auto count = utils::ValidateParameterCount(request, 1U);
    if (!count.has_value())
    {
        return make_unexpected(count.error());
    }
    const auto tag_in = InputAt(request, 0U);
    if (!tag_in.has_value())
    {
        return make_unexpected(tag_in.error());
    }
    // A truncated tag would weaken the forgery bound, so only the full length is accepted.
    if (tag_in.value().size() != handler_ref.GetTagSize())
    {
        return make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    auto verified = handler_ref.VerifyAndFinalizeAead(tag_in.value());
    if (!verified.has_value())
    {
        return make_unexpected(verified.error());
    }

    ResponseParameters response;
    response.push_back(verified.value());
    return response;
}

// ---------------------------------------------------------------------------
// Single-shot operations
// ---------------------------------------------------------------------------

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::ExecuteEncryptSingleShot(ScoreAeadHandler& handler_ref,
                                                                                     RequestParameters& request)
{
    auto direction = RequireDirection(handler_ref, CipherDirection::kEncrypt);
    if (!direction.has_value())
    {
        return make_unexpected(direction.error());
    }
    // request: [0] nonce, [1] AAD, [2] plaintext, [3] ciphertext out, [4] tag out
    auto count = utils::ValidateParameterCount(request, 5U);
    if (!count.has_value())
    {
        return make_unexpected(count.error());
    }
    const auto nonce = InputAt(request, 0U);
    const auto aad = InputAt(request, 1U);
    const auto plaintext = InputAt(request, 2U);
    const auto ciphertext = OutputAt(request, 3U);
    const auto tag_out = OutputAt(request, 4U);
    if (!nonce.has_value())
    {
        return make_unexpected(nonce.error());
    }
    if (!aad.has_value())
    {
        return make_unexpected(aad.error());
    }
    if (!plaintext.has_value())
    {
        return make_unexpected(plaintext.error());
    }
    if (!ciphertext.has_value())
    {
        return make_unexpected(ciphertext.error());
    }
    if (!tag_out.has_value())
    {
        return make_unexpected(tag_out.error());
    }
    auto nonce_size = RequireNonceSize(handler_ref, nonce.value());
    if (!nonce_size.has_value())
    {
        return make_unexpected(nonce_size.error());
    }
    if ((ciphertext.value().size() < plaintext.value().size()) || (tag_out.value().size() < handler_ref.GetTagSize()))
    {
        return make_unexpected(DaemonErrorCode::kInsufficientBufferSize);
    }

    auto written = handler_ref.EncryptSingleShotAead(
        nonce.value(), aad.value(), plaintext.value(), ciphertext.value(), tag_out.value());
    if (!written.has_value())
    {
        return make_unexpected(written.error());
    }

    ResponseParameters response;
    response.push_back(static_cast<std::uint64_t>(written.value()));
    response.push_back(static_cast<std::uint64_t>(handler_ref.GetTagSize()));
    return response;
}

Expected<ResponseParameters, DaemonErrorCode> AeadExecutor::ExecuteDecryptSingleShot(ScoreAeadHandler& handler_ref,
                                                                                     RequestParameters& request)
{
    auto direction = RequireDirection(handler_ref, CipherDirection::kDecrypt);
    if (!direction.has_value())
    {
        return make_unexpected(direction.error());
    }
    // request: [0] nonce, [1] AAD, [2] ciphertext, [3] tag, [4] plaintext out
    auto count = utils::ValidateParameterCount(request, 5U);
    if (!count.has_value())
    {
        return make_unexpected(count.error());
    }
    const auto nonce = InputAt(request, 0U);
    const auto aad = InputAt(request, 1U);
    const auto ciphertext = InputAt(request, 2U);
    const auto tag_in = InputAt(request, 3U);
    const auto plaintext = OutputAt(request, 4U);
    if (!nonce.has_value())
    {
        return make_unexpected(nonce.error());
    }
    if (!aad.has_value())
    {
        return make_unexpected(aad.error());
    }
    if (!ciphertext.has_value())
    {
        return make_unexpected(ciphertext.error());
    }
    if (!tag_in.has_value())
    {
        return make_unexpected(tag_in.error());
    }
    if (!plaintext.has_value())
    {
        return make_unexpected(plaintext.error());
    }
    auto nonce_size = RequireNonceSize(handler_ref, nonce.value());
    if (!nonce_size.has_value())
    {
        return make_unexpected(nonce_size.error());
    }
    if (tag_in.value().size() != handler_ref.GetTagSize())
    {
        return make_unexpected(DaemonErrorCode::kInvalidArgument);
    }
    if (plaintext.value().size() < ciphertext.value().size())
    {
        return make_unexpected(DaemonErrorCode::kInsufficientBufferSize);
    }

    // The output may be the caller's own shared memory, so unauthenticated plaintext is wiped, not merely withheld.
    auto verified = handler_ref.DecryptSingleShotAead(
        nonce.value(), aad.value(), ciphertext.value(), tag_in.value(), plaintext.value());
    const bool authentic = verified.has_value() && verified.value();
    if (!authentic)
    {
        common::SecureZeroize(plaintext.value().data(), ciphertext.value().size());
    }
    if (!verified.has_value())
    {
        return make_unexpected(verified.error());
    }

    ResponseParameters response;
    response.push_back(static_cast<std::uint64_t>(authentic ? ciphertext.value().size() : 0U));
    response.push_back(authentic);
    return response;
}

// static
Expected<std::monostate, DaemonErrorCode> AeadExecutor::ValidateStreamTransition(
    const common::OperationAction action,
    const StreamOperationState currentState,
    StreamOperationState& nextState)
{
    const auto op = ops::ToStreamOperation(action);
    if (!op.has_value())
    {
        return make_unexpected(DaemonErrorCode::kInvalidOperation);
    }

    // Finalize may follow Init directly: an empty payload with only AAD is a valid message.
    const auto result = utils::ValidateStreamOperationSequence(
        currentState, op.value(), true, DaemonErrorCode::kInvalidStreamOperation);
    if (!result.has_value())
    {
        return make_unexpected(result.error());
    }
    nextState = result.value();
    return std::monostate{};
}

}  // namespace score::crypto::daemon::provider::score_provider::operations::aead
