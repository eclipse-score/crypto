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

#include "score/crypto/src/daemon/provider/score_provider/operations/aead/score_aead_handler.hpp"

#include "score/crypto/src/daemon/common/context/context_mode.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/aead/aead_executor.hpp"

#include <utility>

namespace score::crypto::daemon::provider::score_provider::operations::aead
{

using common::DaemonErrorCode;
using common::ResponseParameters;
using common::StreamOperationState;

ScoreAeadHandler::ScoreAeadHandler(std::unique_ptr<AeadExecutor> executor, const AlgorithmDescriptor& algorithm)
    : m_algorithm{algorithm}, m_executor{std::move(executor)}
{
}

// Out of line so that AeadExecutor is complete where the unique_ptr is destroyed.
ScoreAeadHandler::~ScoreAeadHandler() = default;

Expected<ResponseParameters, DaemonErrorCode> ScoreAeadHandler::Execute(const common::OperationIdentifier& operationId,
                                                                        common::RequestParameters& request)
{
    return m_executor->Execute(*this, operationId, request);
}

Expected<std::monostate, DaemonErrorCode> ScoreAeadHandler::InitializeContext(
    const common::InitializationParams& init_params)
{
    // The client always sends a direction, so a missing or non-cipher mode marks a malformed request.
    const auto mode = common::ExtractContextMode(init_params.context_creation_params);
    const auto direction = mode.has_value() ? common::ToCipherDirection(mode.value()) : std::nullopt;
    if (!direction.has_value())
    {
        return make_unexpected(DaemonErrorCode::kInvalidArgument);
    }
    m_direction = direction.value();
    m_state = StreamOperationState::IDLE;
    return std::monostate{};
}

Expected<std::monostate, DaemonErrorCode> ScoreAeadHandler::Reset()
{
    m_state = StreamOperationState::IDLE;
    return std::monostate{};
}

Expected<std::monostate, DaemonErrorCode> ScoreAeadHandler::InitAead(score::cpp::span<const std::uint8_t> /*nonce*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<std::monostate, DaemonErrorCode> ScoreAeadHandler::UpdateAad(score::cpp::span<const std::uint8_t> /*aad*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<std::size_t, DaemonErrorCode> ScoreAeadHandler::UpdateAead(score::cpp::span<const std::uint8_t> /*input*/,
                                                                    score::cpp::span<std::uint8_t> /*output*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<std::monostate, DaemonErrorCode> ScoreAeadHandler::FinalizeAead(score::cpp::span<std::uint8_t> /*tag_out*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<bool, DaemonErrorCode> ScoreAeadHandler::VerifyAndFinalizeAead(score::cpp::span<const std::uint8_t> /*tag_in*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<std::size_t, DaemonErrorCode> ScoreAeadHandler::EncryptSingleShotAead(
    score::cpp::span<const std::uint8_t> /*nonce*/,
    score::cpp::span<const std::uint8_t> /*aad*/,
    score::cpp::span<const std::uint8_t> /*plaintext*/,
    score::cpp::span<std::uint8_t> /*ciphertext_out*/,
    score::cpp::span<std::uint8_t> /*tag_out*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<bool, DaemonErrorCode> ScoreAeadHandler::DecryptSingleShotAead(
    score::cpp::span<const std::uint8_t> /*nonce*/,
    score::cpp::span<const std::uint8_t> /*aad*/,
    score::cpp::span<const std::uint8_t> /*ciphertext*/,
    score::cpp::span<const std::uint8_t> /*tag_in*/,
    score::cpp::span<std::uint8_t> /*plaintext_out*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

}  // namespace score::crypto::daemon::provider::score_provider::operations::aead
