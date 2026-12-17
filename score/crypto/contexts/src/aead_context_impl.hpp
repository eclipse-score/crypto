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

#ifndef SCORE_CRYPTO_CONTEXTS_SRC_AEAD_CONTEXT_IMPL_HPP
#define SCORE_CRYPTO_CONTEXTS_SRC_AEAD_CONTEXT_IMPL_HPP

#include "score/crypto/contexts/i_aead_context.hpp"

#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/api/data_plane/i_buffer_transcoder.hpp"
#include "score/crypto/types/common.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <variant>

namespace score
{

namespace crypto
{

/// @brief IAeadContext that delegates every operation to the crypto daemon over IPC.
///
/// Each instance is bound to the daemon-side context identified by context_id.
/// The key, algorithm and direction are fixed in that context.
class AeadContextImpl final : public IAeadContext
{
  public:
    /// @param context_id Daemon-assigned context identifier (from the CTX_CREATE response)
    /// @param transcoder Stack-shared buffer router (in-band, pool or bulk shared memory)
    /// @param operation_timeout Maximum duration of each IPC request, including the
    ///                          daemon-side context close during destruction
    AeadContextImpl(std::shared_ptr<score::crypto::api::control_plane::IConnection> connection,
                    uint64_t context_id,
                    AlgorithmId algorithm,
                    std::shared_ptr<IBufferTranscoder> transcoder,
                    std::chrono::milliseconds operation_timeout = std::chrono::milliseconds::max());

    ~AeadContextImpl() override;

    AeadContextImpl(const AeadContextImpl&) = delete;
    AeadContextImpl& operator=(const AeadContextImpl&) = delete;
    AeadContextImpl(AeadContextImpl&&) noexcept;
    AeadContextImpl& operator=(AeadContextImpl&&) noexcept;

    // -- IStreamingContext --
    score::Result<std::monostate> Init(std::optional<score::cpp::span<const uint8_t>> iv) override;
    score::Result<std::monostate> Reset() override;

    // -- IAeadContext --
    score::Result<std::monostate> UpdateAad(score::cpp::span<const uint8_t> aad) override;
    score::Result<std::size_t> Update(score::cpp::span<const uint8_t> input, score::cpp::span<uint8_t> output) override;
    score::Result<std::size_t> Finalize(score::cpp::span<uint8_t> output, score::cpp::span<uint8_t> tag_out) override;
    score::Result<bool> VerifyAndFinalize(score::cpp::span<uint8_t> output,
                                          score::cpp::span<const uint8_t> tag_in) override;
    score::Result<std::size_t> EncryptSingleShot(score::cpp::span<const uint8_t> nonce,
                                                 score::cpp::span<const uint8_t> aad,
                                                 score::cpp::span<const uint8_t> plaintext,
                                                 score::cpp::span<uint8_t> ciphertext_out,
                                                 score::cpp::span<uint8_t> tag_out) override;
    score::Result<bool> DecryptSingleShot(score::cpp::span<const uint8_t> nonce,
                                          score::cpp::span<const uint8_t> aad,
                                          score::cpp::span<const uint8_t> ciphertext,
                                          score::cpp::span<const uint8_t> tag_in,
                                          score::cpp::span<uint8_t> plaintext_out) override;
    std::size_t GetTagSize() const noexcept override;

  private:
    void CloseContext() noexcept;

    std::shared_ptr<score::crypto::api::control_plane::IConnection> m_connection;
    score::crypto::daemon::control_plane::protocol::DataNodeId m_context_id;
    AlgorithmId m_algorithm;
    std::shared_ptr<IBufferTranscoder> m_transcoder;
    std::chrono::milliseconds m_operation_timeout;
};

}  // namespace crypto

}  // namespace score

#endif  // SCORE_CRYPTO_CONTEXTS_SRC_AEAD_CONTEXT_IMPL_HPP
