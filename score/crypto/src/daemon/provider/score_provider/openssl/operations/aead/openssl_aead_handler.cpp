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

#include "score/crypto/src/daemon/provider/score_provider/openssl/operations/aead/openssl_aead_handler.hpp"

#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/openssl_algorithm_info.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/symmetric_key.hpp"

#include "score/mw/log/logging.h"

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <array>
#include <cstring>
#include <limits>
#include <utility>

namespace score::crypto::daemon::provider::score_provider::openssl::handler
{

using ::score::crypto::daemon::common::DaemonErrorCode;
using StreamOperationState = ::score::crypto::daemon::common::StreamOperationState;

namespace
{

/// EVP takes lengths as int.
[[nodiscard]] bool FitsEvpLength(std::size_t length) noexcept
{
    return length <= static_cast<std::size_t>(std::numeric_limits<int>::max());
}

}  // namespace

OpenSslAeadHandler::OpenSslAeadHandler(std::unique_ptr<operations::aead::AeadExecutor> executor,
                                       const AlgorithmDescriptor& algorithm)
    : ScoreAeadHandler{std::move(executor), algorithm}
{
}

OpenSslAeadHandler::~OpenSslAeadHandler()
{
    CleanupContext();
}

void OpenSslAeadHandler::CleanupContext() noexcept
{
    if (m_ctx != nullptr)
    {
        EVP_CIPHER_CTX_free(m_ctx);
        m_ctx = nullptr;
    }
    if (m_cipher != nullptr)
    {
        EVP_CIPHER_free(m_cipher);
        m_cipher = nullptr;
    }
}

bool OpenSslAeadHandler::IsAlgorithmSupported(const AlgorithmDescriptor& algorithm) noexcept
{
    return ::score::crypto::daemon::provider::openssl::detail::ToEvpAeadName(algorithm) != nullptr;
}

// ---------------------------------------------------------------------------
// Handler interface
// ---------------------------------------------------------------------------

::score::crypto::Expected<std::monostate, DaemonErrorCode> OpenSslAeadHandler::InitializeContext(
    const ::score::crypto::daemon::common::InitializationParams& init_params)
{
    const char* const cipher_name = ::score::crypto::daemon::provider::openssl::detail::ToEvpAeadName(m_algorithm);
    if (cipher_name == nullptr)
    {
        score::mw::log::LogError() << LOG_PREFIX << "Unsupported algorithm:" << m_algorithm.name;
        return ::score::crypto::make_unexpected(DaemonErrorCode::kUnsupportedAlgorithm);
    }

    // Every failure leaves no context and no stored setup, so a later Init() or Reset() cannot reuse an earlier key.
    // init_params may alias m_init_params through Reset(), so it is cleared only after its last read.
    const auto fail = [this](const DaemonErrorCode code) {
        CleanupContext();
        m_init_params = {};
        return ::score::crypto::make_unexpected(code);
    };

    auto base_result = ScoreAeadHandler::InitializeContext(init_params);
    if (!base_result.has_value())
    {
        return fail(base_result.error());
    }

    CleanupContext();

    m_cipher = EVP_CIPHER_fetch(nullptr, cipher_name, nullptr);
    if (m_cipher == nullptr)
    {
        score::mw::log::LogError() << LOG_PREFIX << "EVP_CIPHER_fetch failed for" << m_algorithm.name;
        return fail(DaemonErrorCode::kUnsupportedAlgorithm);
    }

    m_ctx = EVP_CIPHER_CTX_new();
    if (m_ctx == nullptr)
    {
        score::mw::log::LogError() << LOG_PREFIX << "EVP_CIPHER_CTX_new failed";
        return fail(DaemonErrorCode::kAllocationFailed);
    }

    const auto key = ::score::crypto::daemon::provider::openssl::detail::BoundSymmetricKey(init_params, m_algorithm);
    if (!key.has_value())
    {
        return fail(key.error());
    }
    m_init_params = init_params;
    return std::monostate{};
}

::score::crypto::Expected<std::monostate, DaemonErrorCode> OpenSslAeadHandler::Reset()
{
    return InitializeContext(m_init_params);
}

// ---------------------------------------------------------------------------
// ScoreAeadHandler interface
// ---------------------------------------------------------------------------

::score::crypto::Expected<std::monostate, DaemonErrorCode> OpenSslAeadHandler::InitAead(
    score::cpp::span<const std::uint8_t> nonce)
{
    if ((m_ctx == nullptr) || (m_cipher == nullptr))
    {
        score::mw::log::LogError() << LOG_PREFIX << "InitAead: cipher context not allocated";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kStreamNotInitialized);
    }

    const auto key = ::score::crypto::daemon::provider::openssl::detail::BoundSymmetricKey(m_init_params, m_algorithm);
    if (!key.has_value())
    {
        score::mw::log::LogError() << LOG_PREFIX << "InitAead: no valid key material";
        return ::score::crypto::make_unexpected(key.error());
    }

    // No IV length is set on the context, so EVP reads exactly its default IV length from nonce.data().
    if (static_cast<std::size_t>(EVP_CIPHER_get_iv_length(m_cipher)) != nonce.size())
    {
        score::mw::log::LogError() << LOG_PREFIX << "InitAead: nonce length differs from the cipher IV length";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    const int rv = (GetDirection() == score::crypto::CipherDirection::kEncrypt)
                       ? EVP_EncryptInit_ex2(m_ctx, m_cipher, key.value().data(), nonce.data(), nullptr)
                       : EVP_DecryptInit_ex2(m_ctx, m_cipher, key.value().data(), nonce.data(), nullptr);
    if (rv != 1)
    {
        score::mw::log::LogError() << LOG_PREFIX << "InitAead: EVP cipher init failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAlgorithmInitializationFailed);
    }
    return std::monostate{};
}

::score::crypto::Expected<std::monostate, DaemonErrorCode> OpenSslAeadHandler::UpdateAad(
    score::cpp::span<const std::uint8_t> aad)
{
    if (m_ctx == nullptr)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kStreamNotInitialized);
    }
    if (aad.empty())
    {
        return std::monostate{};
    }
    if (!FitsEvpLength(aad.size()))
    {
        score::mw::log::LogError() << LOG_PREFIX << "UpdateAad: AAD exceeds the EVP length limit";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    // A null output pointer makes EVP treat the input as associated data.
    int out_len = 0;
    const int rv = (GetDirection() == score::crypto::CipherDirection::kEncrypt)
                       ? EVP_EncryptUpdate(m_ctx, nullptr, &out_len, aad.data(), static_cast<int>(aad.size()))
                       : EVP_DecryptUpdate(m_ctx, nullptr, &out_len, aad.data(), static_cast<int>(aad.size()));
    if (rv != 1)
    {
        score::mw::log::LogError() << LOG_PREFIX << "UpdateAad: EVP AAD update failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return std::monostate{};
}

::score::crypto::Expected<std::size_t, DaemonErrorCode> OpenSslAeadHandler::UpdateAead(
    score::cpp::span<const std::uint8_t> input,
    score::cpp::span<std::uint8_t> output)
{
    if (m_ctx == nullptr)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kStreamNotInitialized);
    }
    // An empty chunk is skipped: with an empty output span EVP could see a null
    // output pointer and take the call for an AAD update.
    if (input.empty())
    {
        return std::size_t{0U};
    }
    if (output.size() < input.size())
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInsufficientBufferSize);
    }
    if (!FitsEvpLength(input.size()))
    {
        score::mw::log::LogError() << LOG_PREFIX << "UpdateAead: input exceeds the EVP length limit";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    int out_len = 0;
    const int rv =
        (GetDirection() == score::crypto::CipherDirection::kEncrypt)
            ? EVP_EncryptUpdate(m_ctx, output.data(), &out_len, input.data(), static_cast<int>(input.size()))
            : EVP_DecryptUpdate(m_ctx, output.data(), &out_len, input.data(), static_cast<int>(input.size()));
    if (rv != 1)
    {
        score::mw::log::LogError() << LOG_PREFIX << "UpdateAead: EVP update failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return static_cast<std::size_t>(out_len);
}

::score::crypto::Expected<std::monostate, DaemonErrorCode> OpenSslAeadHandler::FinalizeAead(
    score::cpp::span<std::uint8_t> tag_out)
{
    if (m_ctx == nullptr)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kStreamNotInitialized);
    }
    if (tag_out.size() < GetTagSize())
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInsufficientBufferSize);
    }

    // GCM is a stream mode and emits nothing here. The scratch block only keeps EVP's pointer valid.
    std::array<std::uint8_t, EVP_MAX_BLOCK_LENGTH> scratch{};
    int out_len = 0;
    if (EVP_EncryptFinal_ex(m_ctx, scratch.data(), &out_len) != 1)
    {
        score::mw::log::LogError() << LOG_PREFIX << "FinalizeAead: EVP finalize failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);
    }

    std::array<OSSL_PARAM, 2U> params{
        OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, tag_out.data(), GetTagSize()),
        OSSL_PARAM_construct_end()};
    if (EVP_CIPHER_CTX_get_params(m_ctx, params.data()) != 1)
    {
        score::mw::log::LogError() << LOG_PREFIX << "FinalizeAead: reading the tag failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return std::monostate{};
}

::score::crypto::Expected<bool, DaemonErrorCode> OpenSslAeadHandler::VerifyAndFinalizeAead(
    score::cpp::span<const std::uint8_t> tag_in)
{
    if (m_ctx == nullptr)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kStreamNotInitialized);
    }

    // OSSL_PARAM takes a mutable pointer, so the tag is copied rather than cast.
    std::array<std::uint8_t, EVP_MAX_BLOCK_LENGTH> expected_tag{};
    if ((tag_in.size() != GetTagSize()) || (tag_in.size() > expected_tag.size()))
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }
    std::memcpy(expected_tag.data(), tag_in.data(), tag_in.size());

    std::array<OSSL_PARAM, 2U> params{
        OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, expected_tag.data(), tag_in.size()),
        OSSL_PARAM_construct_end()};
    if (EVP_CIPHER_CTX_set_params(m_ctx, params.data()) != 1)
    {
        score::mw::log::LogError() << LOG_PREFIX << "VerifyAndFinalizeAead: setting the tag failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);
    }

    // GCM's EVP_DecryptFinal_ex returns the same failure for a tag mismatch and a backend fault.
    // Both report false, so the plaintext is rejected either way.
    std::array<std::uint8_t, EVP_MAX_BLOCK_LENGTH> scratch{};
    int out_len = 0;
    const bool authentic = EVP_DecryptFinal_ex(m_ctx, scratch.data(), &out_len) == 1;
    if (!authentic)
    {
        score::mw::log::LogDebug() << LOG_PREFIX << "VerifyAndFinalizeAead: tag verification failed";
    }
    return authentic;
}

// OpenSSL 3 has no one-shot AEAD call: EVP_Q_digest and EVP_Q_mac have no cipher counterpart, so a whole message
// runs the same EVP sequence as a stream.
::score::crypto::Expected<std::size_t, DaemonErrorCode> OpenSslAeadHandler::EncryptSingleShotAead(
    score::cpp::span<const std::uint8_t> nonce,
    score::cpp::span<const std::uint8_t> aad,
    score::cpp::span<const std::uint8_t> plaintext,
    score::cpp::span<std::uint8_t> ciphertext_out,
    score::cpp::span<std::uint8_t> tag_out)
{
    auto init = InitAead(nonce);
    if (!init.has_value())
    {
        return ::score::crypto::make_unexpected(init.error());
    }
    auto aad_res = UpdateAad(aad);
    if (!aad_res.has_value())
    {
        return ::score::crypto::make_unexpected(aad_res.error());
    }
    auto written = UpdateAead(plaintext, ciphertext_out);
    if (!written.has_value())
    {
        return ::score::crypto::make_unexpected(written.error());
    }
    auto finalized = FinalizeAead(tag_out);
    if (!finalized.has_value())
    {
        return ::score::crypto::make_unexpected(finalized.error());
    }
    return written.value();
}

::score::crypto::Expected<bool, DaemonErrorCode> OpenSslAeadHandler::DecryptSingleShotAead(
    score::cpp::span<const std::uint8_t> nonce,
    score::cpp::span<const std::uint8_t> aad,
    score::cpp::span<const std::uint8_t> ciphertext,
    score::cpp::span<const std::uint8_t> tag_in,
    score::cpp::span<std::uint8_t> plaintext_out)
{
    auto init = InitAead(nonce);
    if (!init.has_value())
    {
        return ::score::crypto::make_unexpected(init.error());
    }
    auto aad_res = UpdateAad(aad);
    if (!aad_res.has_value())
    {
        return ::score::crypto::make_unexpected(aad_res.error());
    }
    auto written = UpdateAead(ciphertext, plaintext_out);
    if (!written.has_value())
    {
        return ::score::crypto::make_unexpected(written.error());
    }
    return VerifyAndFinalizeAead(tag_in);
}

}  // namespace score::crypto::daemon::provider::score_provider::openssl::handler
