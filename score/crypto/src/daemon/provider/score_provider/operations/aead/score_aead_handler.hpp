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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPERATIONS_AEAD_SCORE_AEAD_HANDLER_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPERATIONS_AEAD_SCORE_AEAD_HANDLER_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/i_handler.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/types/common.hpp"

#include "score/span.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>

namespace score::crypto::daemon::provider::score_provider::operations::aead
{

class AeadExecutor;

/// @brief Abstract base handler for authenticated encryption (AEAD) under the score interface family.
///
/// Execute() delegates to the injected AeadExecutor, which checks the stream rules, the direction and the lengths.
/// The executor then calls the typed methods below.
/// A provider overrides those typed methods, and the defaults return kUnsupportedOperation.
///
/// InitializeContext() reads the direction from the CTX_CREATE parameters, and it never changes afterwards.
class ScoreAeadHandler : public score::crypto::daemon::common::Handler
{
  public:
    using Sptr = std::shared_ptr<ScoreAeadHandler>;

    ScoreAeadHandler() = delete;

    /// @param executor  AEAD executor injected by the handler factory.
    /// @param algorithm Catalog row of the AEAD algorithm (e.g. "AES-256-GCM").
    explicit ScoreAeadHandler(std::unique_ptr<AeadExecutor> executor, const AlgorithmDescriptor& algorithm);

    ~ScoreAeadHandler() override;

    ScoreAeadHandler(const ScoreAeadHandler&) = delete;
    ScoreAeadHandler& operator=(const ScoreAeadHandler&) = delete;
    ScoreAeadHandler(ScoreAeadHandler&&) = delete;
    ScoreAeadHandler& operator=(ScoreAeadHandler&&) = delete;

    // -----------------------------------------------------------------------
    // Handler interface
    // -----------------------------------------------------------------------

    [[nodiscard]] Expected<common::ResponseParameters, common::DaemonErrorCode> Execute(
        const common::OperationIdentifier& operationId,
        common::RequestParameters& request) override;

    /// @return kInvalidArgument when the CTX_CREATE parameters carry no cipher direction.
    [[nodiscard]] Expected<std::monostate, common::DaemonErrorCode> InitializeContext(
        const score::crypto::daemon::common::InitializationParams& init_params) override;

    [[nodiscard]] Expected<std::monostate, common::DaemonErrorCode> Reset() override;

    // -----------------------------------------------------------------------
    // State and metadata
    // -----------------------------------------------------------------------

    [[nodiscard]] common::StreamOperationState GetOperationState() const noexcept
    {
        return m_state;
    }

    void SetOperationState(common::StreamOperationState state) noexcept
    {
        m_state = state;
    }

    [[nodiscard]] score::crypto::CipherDirection GetDirection() const noexcept
    {
        return m_direction;
    }

    /// @brief Nonce length in bytes the algorithm requires (12 for AES-GCM).
    [[nodiscard]] std::size_t GetNonceSize() const noexcept
    {
        return m_algorithm.iv_size;
    }

    /// @brief Tag length in bytes the algorithm produces (16 for AES-GCM).
    [[nodiscard]] std::size_t GetTagSize() const noexcept
    {
        return m_algorithm.output_size_bytes;
    }

    // -----------------------------------------------------------------------
    // Typed operations — override in concrete provider handlers.
    // The executor has checked the stream state, the direction, the nonce and tag lengths, and the output sizes.
    // -----------------------------------------------------------------------

    /// @brief Starts a stream with the bound key and @p nonce.
    [[nodiscard]] virtual Expected<std::monostate, common::DaemonErrorCode> InitAead(
        score::cpp::span<const std::uint8_t> nonce);

    /// @brief Authenticates one chunk of associated data. @p aad may be empty.
    [[nodiscard]] virtual Expected<std::monostate, common::DaemonErrorCode> UpdateAad(
        score::cpp::span<const std::uint8_t> aad);

    /// @brief Encrypts or decrypts one chunk into @p output.
    /// @return Bytes written.
    [[nodiscard]] virtual Expected<std::size_t, common::DaemonErrorCode> UpdateAead(
        score::cpp::span<const std::uint8_t> input,
        score::cpp::span<std::uint8_t> output);

    /// @brief Ends an encryption stream and writes the tag into the first GetTagSize() bytes of @p tag_out.
    [[nodiscard]] virtual Expected<std::monostate, common::DaemonErrorCode> FinalizeAead(
        score::cpp::span<std::uint8_t> tag_out);

    /// @brief Ends a decryption stream and compares @p tag_in with the computed tag.
    /// @return true on a match, false on a mismatch.
    [[nodiscard]] virtual Expected<bool, common::DaemonErrorCode> VerifyAndFinalizeAead(
        score::cpp::span<const std::uint8_t> tag_in);

    /// @brief Encrypts a whole message and writes the tag into the first GetTagSize() bytes of @p tag_out.
    /// @return Ciphertext bytes written.
    [[nodiscard]] virtual Expected<std::size_t, common::DaemonErrorCode> EncryptSingleShotAead(
        score::cpp::span<const std::uint8_t> nonce,
        score::cpp::span<const std::uint8_t> aad,
        score::cpp::span<const std::uint8_t> plaintext,
        score::cpp::span<std::uint8_t> ciphertext_out,
        score::cpp::span<std::uint8_t> tag_out);

    /// @brief Decrypts a whole message into @p plaintext_out and compares @p tag_in with the computed tag.
    /// @return true on a match, after which the first ciphertext.size() bytes of @p plaintext_out hold the plaintext.
    /// @note On a mismatch or an error @p plaintext_out may hold unauthenticated bytes, which the executor wipes.
    [[nodiscard]] virtual Expected<bool, common::DaemonErrorCode> DecryptSingleShotAead(
        score::cpp::span<const std::uint8_t> nonce,
        score::cpp::span<const std::uint8_t> aad,
        score::cpp::span<const std::uint8_t> ciphertext,
        score::cpp::span<const std::uint8_t> tag_in,
        score::cpp::span<std::uint8_t> plaintext_out);

  protected:
    AlgorithmDescriptor m_algorithm;
    common::StreamOperationState m_state{common::StreamOperationState::IDLE};
    score::crypto::CipherDirection m_direction{score::crypto::CipherDirection::kEncrypt};

  private:
    std::unique_ptr<AeadExecutor> m_executor;
};

}  // namespace score::crypto::daemon::provider::score_provider::operations::aead

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPERATIONS_AEAD_SCORE_AEAD_HANDLER_HPP
