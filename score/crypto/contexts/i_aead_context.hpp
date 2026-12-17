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

#ifndef SCORE_CRYPTO_CONTEXTS_I_AEAD_CONTEXT_HPP
#define SCORE_CRYPTO_CONTEXTS_I_AEAD_CONTEXT_HPP

#include "score/crypto/contexts/i_streaming_context.hpp"
#include "score/result/result.h"
#include "score/span.hpp"

#include <cstddef>
#include <cstdint>

namespace score
{

namespace crypto
{

/// @brief Authenticated encryption with associated data (AEAD), e.g. AES-GCM.
///
/// The key, algorithm and direction are bound at creation through AeadContextConfig and stay fixed.
/// A second context runs the other direction.
/// The context runs either one single-shot call or one stream:
/// Init(nonce) → UpdateAad()* → Update()* → Finalize() or VerifyAndFinalize().
///
/// Update() writes as many bytes as it reads, and finalization writes no payload.
///
/// @warning A streaming decryption returns plaintext from Update() before the tag is checked.
///          That plaintext is unauthenticated until VerifyAndFinalize() returns true, and must be discarded otherwise.
///          DecryptSingleShot() withholds unauthenticated plaintext, except as noted on that method.
///
/// @par Example — encryption and decryption (single-shot)
/// @code
///   AeadContextConfig cfg;
///   cfg.SetAlgorithm("AES-256-GCM").SetKey(key).SetDirection(CipherDirection::kEncrypt);
///   auto enc = ctx->CreateAeadContext(cfg).value();
///   std::vector<uint8_t> ciphertext(plaintext.size());
///   std::array<uint8_t, 16> tag{};
///   enc->EncryptSingleShot(nonce, aad, plaintext, ciphertext, tag).value();
///
///   cfg.SetDirection(CipherDirection::kDecrypt);
///   auto dec = ctx->CreateAeadContext(cfg).value();
///   std::vector<uint8_t> recovered(ciphertext.size());
///   const bool authentic = dec->DecryptSingleShot(nonce, aad, ciphertext, tag, recovered).value();
/// @endcode
class IAeadContext : public IStreamingContext
{
  public:
    using Uptr = std::unique_ptr<IAeadContext>;

    ~IAeadContext() override = default;

    IAeadContext(const IAeadContext&) = delete;
    IAeadContext& operator=(const IAeadContext&) = delete;
    IAeadContext(IAeadContext&&) = default;
    IAeadContext& operator=(IAeadContext&&) = default;

    // -- Streaming API (from base class) --
    // Init() requires the nonce: std::nullopt fails with kUnsupportedOperation, a wrong length with kInvalidArgument.
    // An Init() the daemon rejects ends any open stream and leaves the context idle.
    // An Init() that fails in the client sends no request and leaves an open stream open.
    using IStreamingContext::Init;
    using IStreamingContext::Reset;

    /// @brief Feeds additional authenticated data (AAD), which is authenticated but not encrypted.
    /// @param aad Associated data. May be empty.
    /// @return kInvalidOperation when no stream is open or the stream already carries a payload chunk.
    /// @pre A stream is open and no Update() follows its Init() yet.
    /// @note UpdateAad() may be called more than once per stream.
    virtual score::Result<std::monostate> UpdateAad(score::cpp::span<const uint8_t> aad) = 0;

    /// @brief Encrypts or decrypts one chunk, depending on the direction.
    /// @param input Plaintext when encrypting, ciphertext when decrypting.
    /// @param output Buffer of at least input.size() bytes.
    /// @return Bytes written, equal to input.size() for AES-GCM.
    virtual score::Result<std::size_t> Update(score::cpp::span<const uint8_t> input,
                                              score::cpp::span<uint8_t> output) = 0;

    /// @brief Ends an encryption stream and writes the authentication tag.
    /// @param output Buffer for trailing payload. AES-GCM writes none, so it may be empty.
    /// @param tag_out Buffer of at least GetTagSize() bytes. The tag fills its first GetTagSize() bytes.
    /// @return Trailing payload bytes written, which is 0 for AES-GCM. kInvalidOperation on a decryption context.
    /// @pre Init() opened the stream.
    /// @note Any daemon reply other than kInvalidOperation ends the stream, a too-small tag_out included.
    /// @note A Finalize() that fails in the client sends no request and leaves the stream open.
    virtual score::Result<std::size_t> Finalize(score::cpp::span<uint8_t> output,
                                                score::cpp::span<uint8_t> tag_out) = 0;

    /// @brief Ends a decryption stream and checks the authentication tag.
    /// @param output Buffer for trailing payload. AES-GCM writes none, so it may be empty.
    /// @param tag_in The received tag, exactly GetTagSize() bytes.
    /// @return true if the tag matches, false if it does not. kInvalidOperation on an encryption context.
    /// @pre Init() opened the stream.
    /// @note Any daemon reply other than kInvalidOperation ends the stream, a tag_in of the wrong size included.
    /// @note A VerifyAndFinalize() that fails in the client sends no request and leaves the stream open.
    /// @note A backend that cannot tell a failed check from a mismatch reports false, as OpenSSL does for AES-GCM.
    virtual score::Result<bool> VerifyAndFinalize(score::cpp::span<uint8_t> output,
                                                  score::cpp::span<const uint8_t> tag_in) = 0;

    /// @brief Encrypts a whole message in one call.
    /// @param aad Associated data. It and the plaintext may be empty.
    /// @param ciphertext_out Buffer of at least plaintext.size() bytes.
    /// @param tag_out Buffer of at least GetTagSize() bytes.
    /// @return Ciphertext bytes written, equal to plaintext.size().
    ///         kInvalidOperation on a decryption context or while a stream is open.
    /// @note Any call that gets past those two checks leaves the context idle.
    virtual score::Result<std::size_t> EncryptSingleShot(score::cpp::span<const uint8_t> nonce,
                                                         score::cpp::span<const uint8_t> aad,
                                                         score::cpp::span<const uint8_t> plaintext,
                                                         score::cpp::span<uint8_t> ciphertext_out,
                                                         score::cpp::span<uint8_t> tag_out) = 0;

    /// @brief Decrypts a whole message in one call and checks its tag before releasing plaintext.
    /// @param aad Associated data the message was encrypted with. It and the ciphertext may be empty.
    /// @param tag_in The received tag, exactly GetTagSize() bytes.
    /// @param plaintext_out Buffer of at least ciphertext.size() bytes.
    /// @return true if the tag matches and plaintext_out holds the plaintext, false with no plaintext released.
    ///         kInvalidOperation on an encryption context or while a stream is open.
    /// @note A backend that cannot tell a failed check from a mismatch reports false, as OpenSSL does for AES-GCM.
    /// @warning A plaintext_out in registered bulk shared memory receives plaintext before the tag is checked.
    ///          On a tag mismatch or a provider failure its first ciphertext.size() bytes are zeroed.
    ///          Other threads of the caller can observe that plaintext before the check.
    virtual score::Result<bool> DecryptSingleShot(score::cpp::span<const uint8_t> nonce,
                                                  score::cpp::span<const uint8_t> aad,
                                                  score::cpp::span<const uint8_t> ciphertext,
                                                  score::cpp::span<const uint8_t> tag_in,
                                                  score::cpp::span<uint8_t> plaintext_out) = 0;

    /// @brief Authentication tag size in bytes, as the daemon reports it for the context's algorithm.
    /// @return 0 when the query fails.
    virtual std::size_t GetTagSize() const noexcept = 0;

  protected:
    IAeadContext() = default;
};

}  // namespace crypto

}  // namespace score

#endif  // SCORE_CRYPTO_CONTEXTS_I_AEAD_CONTEXT_HPP
