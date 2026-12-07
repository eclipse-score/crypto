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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_OPERATIONS_AEAD_OPENSSL_AEAD_HANDLER_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_OPERATIONS_AEAD_OPENSSL_AEAD_HANDLER_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/aead/aead_executor.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/aead/score_aead_handler.hpp"

#include "score/span.hpp"

#include <openssl/evp.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

namespace score::crypto::daemon::provider::score_provider::openssl::handler
{

/// @brief OpenSSL AES-GCM handler built on the EVP_CIPHER interface.
///
/// Serves AES-128/192/256-GCM with a 12-byte nonce and a 16-byte tag.
/// The bound key must come from this provider and hold raw key material of the length the algorithm requires.
/// An "AES-256" or "AES-256-GCM" key fits AES-256-GCM.
class OpenSslAeadHandler final
    : public ::score::crypto::daemon::provider::score_provider::operations::aead::ScoreAeadHandler
{
  public:
    explicit OpenSslAeadHandler(std::unique_ptr<operations::aead::AeadExecutor> executor,
                                const AlgorithmDescriptor& algorithm);
    ~OpenSslAeadHandler() override;

    OpenSslAeadHandler(const OpenSslAeadHandler&) = delete;
    OpenSslAeadHandler& operator=(const OpenSslAeadHandler&) = delete;
    OpenSslAeadHandler(OpenSslAeadHandler&&) = delete;
    OpenSslAeadHandler& operator=(OpenSslAeadHandler&&) = delete;

    /// @brief Whether this handler serves @p algorithm.
    [[nodiscard]] static bool IsAlgorithmSupported(const AlgorithmDescriptor& algorithm) noexcept;

    // -----------------------------------------------------------------------
    // Handler interface
    // -----------------------------------------------------------------------

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode>
    InitializeContext(const ::score::crypto::daemon::common::InitializationParams& init_params) override;

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode> Reset()
        override;

    // -----------------------------------------------------------------------
    // ScoreAeadHandler interface
    // -----------------------------------------------------------------------

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode> InitAead(
        score::cpp::span<const std::uint8_t> nonce) override;

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode> UpdateAad(
        score::cpp::span<const std::uint8_t> aad) override;

    [[nodiscard]] ::score::crypto::Expected<std::size_t, ::score::crypto::daemon::common::DaemonErrorCode> UpdateAead(
        score::cpp::span<const std::uint8_t> input,
        score::cpp::span<std::uint8_t> output) override;

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode>
    FinalizeAead(score::cpp::span<std::uint8_t> tag_out) override;

    [[nodiscard]] ::score::crypto::Expected<bool, ::score::crypto::daemon::common::DaemonErrorCode>
    VerifyAndFinalizeAead(score::cpp::span<const std::uint8_t> tag_in) override;

    [[nodiscard]] ::score::crypto::Expected<std::size_t, ::score::crypto::daemon::common::DaemonErrorCode>
    EncryptSingleShotAead(score::cpp::span<const std::uint8_t> nonce,
                          score::cpp::span<const std::uint8_t> aad,
                          score::cpp::span<const std::uint8_t> plaintext,
                          score::cpp::span<std::uint8_t> ciphertext_out,
                          score::cpp::span<std::uint8_t> tag_out) override;

    [[nodiscard]] ::score::crypto::Expected<bool, ::score::crypto::daemon::common::DaemonErrorCode>
    DecryptSingleShotAead(score::cpp::span<const std::uint8_t> nonce,
                          score::cpp::span<const std::uint8_t> aad,
                          score::cpp::span<const std::uint8_t> ciphertext,
                          score::cpp::span<const std::uint8_t> tag_in,
                          score::cpp::span<std::uint8_t> plaintext_out) override;

  private:
    /// @brief Free the EVP cipher context and fetched algorithm.
    void CleanupContext() noexcept;

    EVP_CIPHER* m_cipher{nullptr};
    EVP_CIPHER_CTX* m_ctx{nullptr};
    ::score::crypto::daemon::common::InitializationParams m_init_params;

    static constexpr std::string_view LOG_PREFIX = "[OPENSSL_AEAD_HANDLER]";
};

}  // namespace score::crypto::daemon::provider::score_provider::openssl::handler

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_OPERATIONS_AEAD_OPENSSL_AEAD_HANDLER_HPP
