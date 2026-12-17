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

/// @file score_aead_handler_test.cpp
/// @brief Verifies the AEAD executor and base handler against a recording provider.
///
/// The fake provider only records calls and returns scripted results.
/// Every rule checked here therefore belongs to the executor: actor, direction,
/// stream state, parameter count and types, nonce, tag and output lengths,
/// response packing and the wipe of unauthenticated single-shot plaintext.

#include "score/crypto/src/daemon/provider/score_provider/operations/aead/score_aead_handler.hpp"

#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/context_mode.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/aead_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/aead/aead_executor.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <ostream>
#include <string>
#include <variant>
#include <vector>

namespace score::crypto::daemon::provider::score_provider::operations::aead
{
namespace
{

using common::DaemonErrorCode;
using common::RequestParameters;
using common::ResponseParameters;
using common::StreamOperationState;
using score::crypto::CipherDirection;
namespace actors = ::score::crypto::daemon::common::actors;
namespace ops = ::score::crypto::daemon::provider::handler::aead_handler_operations;

using Bytes = std::vector<std::uint8_t>;
using ConstSpan = score::cpp::span<const std::uint8_t>;
using MutableSpan = score::cpp::span<std::uint8_t>;

constexpr std::size_t kNonceSize = 12U;
constexpr std::size_t kTagSize = 16U;
constexpr std::uint8_t kPayloadFill = 0x5AU;
constexpr std::uint8_t kTagFill = 0xA5U;
constexpr std::uint8_t kCallerFill = 0xEEU;

/// The arguments of one single-shot call.
struct SingleShotCall
{
    Bytes nonce;
    Bytes aad;
    Bytes input;
    Bytes tag;
    std::size_t output_size{0U};
    std::size_t tag_size{0U};
};

/// Records every typed call and answers with scripted results.
///
/// UpdateAead and both single-shot virtuals write kPayloadFill into the output for each input byte,
/// so a test can tell whether the executor wiped them.
class FakeAeadHandler final : public ScoreAeadHandler
{
  public:
    explicit FakeAeadHandler(const AlgorithmDescriptor& algorithm)
        : ScoreAeadHandler{std::make_unique<AeadExecutor>(), algorithm}
    {
    }

    Expected<std::monostate, DaemonErrorCode> InitAead(ConstSpan nonce) override
    {
        calls.emplace_back("Init");
        nonces.emplace_back(nonce.begin(), nonce.end());
        return init_result;
    }

    Expected<std::monostate, DaemonErrorCode> UpdateAad(ConstSpan aad) override
    {
        calls.emplace_back("Aad");
        aads.emplace_back(aad.begin(), aad.end());
        return aad_result;
    }

    Expected<std::size_t, DaemonErrorCode> UpdateAead(ConstSpan input, MutableSpan output) override
    {
        calls.emplace_back("Update");
        inputs.emplace_back(input.begin(), input.end());
        std::fill_n(output.begin(), std::min(input.size(), output.size()), kPayloadFill);
        if (update_error.has_value())
        {
            return make_unexpected(update_error.value());
        }
        return input.size();
    }

    Expected<std::monostate, DaemonErrorCode> FinalizeAead(MutableSpan tag_out) override
    {
        calls.emplace_back("Finalize");
        std::fill_n(tag_out.begin(), GetTagSize(), kTagFill);
        return finalize_result;
    }

    Expected<std::monostate, DaemonErrorCode> Reset() override
    {
        calls.emplace_back("Reset");
        if (!reset_result.has_value())
        {
            return reset_result;
        }
        return ScoreAeadHandler::Reset();
    }

    Expected<std::size_t, DaemonErrorCode> EncryptSingleShotAead(ConstSpan nonce,
                                                                 ConstSpan aad,
                                                                 ConstSpan plaintext,
                                                                 MutableSpan ciphertext_out,
                                                                 MutableSpan tag_out) override
    {
        calls.emplace_back("EncryptSS");
        single_shot.push_back({Bytes(nonce.begin(), nonce.end()),
                               Bytes(aad.begin(), aad.end()),
                               Bytes(plaintext.begin(), plaintext.end()),
                               {},
                               ciphertext_out.size(),
                               tag_out.size()});
        std::fill_n(ciphertext_out.begin(), std::min(plaintext.size(), ciphertext_out.size()), kPayloadFill);
        std::fill_n(tag_out.begin(), std::min(GetTagSize(), tag_out.size()), kTagFill);
        if (encrypt_ss_error.has_value())
        {
            return make_unexpected(encrypt_ss_error.value());
        }
        return encrypt_ss_written.value_or(plaintext.size());
    }

    Expected<bool, DaemonErrorCode> DecryptSingleShotAead(ConstSpan nonce,
                                                          ConstSpan aad,
                                                          ConstSpan ciphertext,
                                                          ConstSpan tag_in,
                                                          MutableSpan plaintext_out) override
    {
        calls.emplace_back("DecryptSS");
        single_shot.push_back({Bytes(nonce.begin(), nonce.end()),
                               Bytes(aad.begin(), aad.end()),
                               Bytes(ciphertext.begin(), ciphertext.end()),
                               Bytes(tag_in.begin(), tag_in.end()),
                               plaintext_out.size(),
                               tag_in.size()});
        std::fill_n(plaintext_out.begin(), std::min(ciphertext.size(), plaintext_out.size()), kPayloadFill);
        return decrypt_ss_result;
    }

    Expected<bool, DaemonErrorCode> VerifyAndFinalizeAead(ConstSpan tag_in) override
    {
        calls.emplace_back("Verify");
        verified_tags.emplace_back(tag_in.begin(), tag_in.end());
        return verify_result;
    }

    std::vector<std::string> calls;
    std::vector<Bytes> nonces;
    std::vector<Bytes> aads;
    std::vector<Bytes> inputs;
    std::vector<Bytes> verified_tags;
    std::vector<SingleShotCall> single_shot;

    Expected<std::monostate, DaemonErrorCode> init_result{std::monostate{}};
    Expected<std::monostate, DaemonErrorCode> aad_result{std::monostate{}};
    std::optional<DaemonErrorCode> update_error{};
    Expected<std::monostate, DaemonErrorCode> finalize_result{std::monostate{}};
    Expected<bool, DaemonErrorCode> verify_result{true};
    Expected<std::monostate, DaemonErrorCode> reset_result{std::monostate{}};
    std::optional<DaemonErrorCode> encrypt_ss_error{};
    std::optional<std::size_t> encrypt_ss_written{};
    Expected<bool, DaemonErrorCode> decrypt_ss_result{true};
};

class ScoreAeadHandlerTest : public ::testing::Test
{
  protected:
    /// A handler for AES-256-GCM whose direction comes from a CTX_CREATE ContextMode byte.
    static std::unique_ptr<FakeAeadHandler> MakeHandler(CipherDirection direction)
    {
        const auto descriptor = GetAlgorithmDescriptor("AES-256-GCM");
        EXPECT_TRUE(descriptor.has_value());
        auto handler = std::make_unique<FakeAeadHandler>(descriptor.value_or(AlgorithmDescriptor{}));

        common::InitializationParams params;
        params.context_creation_params.resize(common::kContextModeParamIndex + 1U);
        params.context_creation_params[common::kContextModeParamIndex] =
            static_cast<std::uint8_t>(common::ToContextMode(direction));
        EXPECT_TRUE(handler->InitializeContext(params).has_value());
        EXPECT_EQ(handler->GetDirection(), direction);
        return handler;
    }

    static Expected<ResponseParameters, DaemonErrorCode> Run(FakeAeadHandler& handler,
                                                             common::OperationAction action,
                                                             RequestParameters request = {})
    {
        return handler.Execute({actors::OP_ACTOR_AEAD_HANDLER, action}, request);
    }

    static ConstSpan In(const Bytes& bytes)
    {
        return ConstSpan{bytes.data(), bytes.size()};
    }

    static MutableSpan Out(Bytes& bytes)
    {
        return MutableSpan{bytes.data(), bytes.size()};
    }

    /// Runs INIT with a valid nonce and asserts it succeeds.
    void StartStream(FakeAeadHandler& handler)
    {
        ASSERT_TRUE(Run(handler, ops::AEAD_INIT, {In(nonce_)}).has_value());
        ASSERT_EQ(handler.GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
    }

    /// Runs INIT and one UPDATE and asserts the stream is active.
    void StartActiveStream(FakeAeadHandler& handler)
    {
        ASSERT_NO_FATAL_FAILURE(StartStream(handler));
        ASSERT_TRUE(Run(handler, ops::AEAD_UPDATE, {In(input_), Out(output_)}).has_value());
        ASSERT_EQ(handler.GetOperationState(), StreamOperationState::STREAM_ACTIVE);
    }

    Bytes nonce_ = Bytes(kNonceSize, 0x01U);
    Bytes aad_ = Bytes{0xFEU, 0xEDU, 0xFAU, 0xCEU};
    Bytes input_ = Bytes(20U, 0x02U);
    Bytes output_ = Bytes(20U, kCallerFill);
    Bytes tag_ = Bytes(kTagSize, 0x03U);
};

// ---------------------------------------------------------------------------
// Actor and action routing
// ---------------------------------------------------------------------------

// Any operation whose actor is not OP_ACTOR_AEAD_HANDLER fails with kInvalidOperation.
TEST_F(ScoreAeadHandlerTest, ForeignActorIsRejectedWithoutReachingTheProvider)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    RequestParameters request{In(nonce_)};

    const auto result = handler->Execute({actors::OP_ACTOR_CIPHER_HANDLER, ops::AEAD_INIT}, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidOperation);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, UnknownActionIsRejected)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, 99U, {In(nonce_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidOperation);
    EXPECT_TRUE(handler->calls.empty());
}

/// The client always sends a direction, so a CTX_CREATE without one is malformed.
TEST_F(ScoreAeadHandlerTest, InitializeContextWithoutDirectionIsInvalidArgument)
{
    const auto descriptor = GetAlgorithmDescriptor("AES-256-GCM");
    ASSERT_TRUE(descriptor.has_value());
    FakeAeadHandler handler{descriptor.value()};

    const auto result = handler.InitializeContext(common::InitializationParams{});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
}

/// A mode slot that holds no cipher direction is refused like a missing one.
TEST_F(ScoreAeadHandlerTest, InitializeContextWithNonCipherModeIsInvalidArgument)
{
    const auto descriptor = GetAlgorithmDescriptor("AES-256-GCM");
    ASSERT_TRUE(descriptor.has_value());
    const std::vector<common::RequestParameter> modes{static_cast<std::uint8_t>(common::ContextMode::kGenerate),
                                                      static_cast<std::uint8_t>(common::ContextMode::kVerify),
                                                      std::uint8_t{0xFFU},
                                                      std::uint64_t{2U}};
    for (std::size_t i = 0U; i < modes.size(); ++i)
    {
        SCOPED_TRACE(i);
        FakeAeadHandler handler{descriptor.value()};
        common::InitializationParams params;
        params.context_creation_params.resize(common::kContextModeParamIndex + 1U);
        params.context_creation_params[common::kContextModeParamIndex] = modes[i];

        const auto result = handler.InitializeContext(params);

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    }
}

TEST_F(ScoreAeadHandlerTest, NonceAndTagSizesComeFromTheCatalogRow)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    EXPECT_EQ(handler->GetNonceSize(), kNonceSize);
    EXPECT_EQ(handler->GetTagSize(), kTagSize);
}

// ---------------------------------------------------------------------------
// AEAD_GET_TAG_SIZE
// ---------------------------------------------------------------------------

TEST_F(ScoreAeadHandlerTest, GetTagSizeReturnsTheCatalogTagSizeAsUint64)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_GET_TAG_SIZE);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 1U);
    const auto* const tag_size = std::get_if<std::uint64_t>(&result.value().front());
    ASSERT_NE(tag_size, nullptr) << "response param[0] must be a uint64_t";
    EXPECT_EQ(*tag_size, kTagSize);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
    EXPECT_TRUE(handler->calls.empty());
}

/// The answer follows the row the handler was built for, not a fixed GCM length.
TEST_F(ScoreAeadHandlerTest, GetTagSizeFollowsTheTagLengthOfTheRow)
{
    constexpr std::uint16_t kShortTagSize = 12U;
    auto descriptor = GetAlgorithmDescriptor("AES-128-GCM");
    ASSERT_TRUE(descriptor.has_value());
    descriptor.value().output_size_bytes = kShortTagSize;
    FakeAeadHandler handler{descriptor.value()};
    common::InitializationParams params;
    params.context_creation_params.resize(common::kContextModeParamIndex + 1U);
    params.context_creation_params[common::kContextModeParamIndex] =
        static_cast<std::uint8_t>(common::ContextMode::kDecrypt);
    ASSERT_TRUE(handler.InitializeContext(params).has_value());

    const auto result = Run(handler, ops::AEAD_GET_TAG_SIZE);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 1U);
    EXPECT_EQ(std::get<std::uint64_t>(result.value().front()), kShortTagSize);
}

/// The query is stateless, so an open stream continues after it.
TEST_F(ScoreAeadHandlerTest, GetTagSizeDuringInitializedStreamKeepsTheStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    handler->calls.clear();

    const auto result = Run(*handler, ops::AEAD_GET_TAG_SIZE);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), kTagSize);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_TRUE(Run(*handler, ops::AEAD_UPDATE_AAD, {In(aad_)}).has_value());
}

TEST_F(ScoreAeadHandlerTest, GetTagSizeDuringActiveStreamKeepsTheStream)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    handler->calls.clear();

    const auto result = Run(*handler, ops::AEAD_GET_TAG_SIZE);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), kTagSize);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_TRUE(Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag_)}).has_value());
}

// ---------------------------------------------------------------------------
// AEAD_INIT
// ---------------------------------------------------------------------------

TEST_F(ScoreAeadHandlerTest, InitWithTwelveByteNonceStartsTheStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_INIT, {In(nonce_)});

    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result.value().empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
    ASSERT_EQ(handler->nonces.size(), 1U);
    EXPECT_EQ(handler->nonces.front(), nonce_);
}

// The nonce is exactly iv_size bytes.
// Other lengths fail with kInvalidArgument.
TEST_F(ScoreAeadHandlerTest, InitRejectsNonceOneByteShort)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    const Bytes nonce(kNonceSize - 1U, 0x01U);

    const auto result = Run(*handler, ops::AEAD_INIT, {In(nonce)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, InitRejectsNonceOneByteLong)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    const Bytes nonce(kNonceSize + 1U, 0x01U);

    const auto result = Run(*handler, ops::AEAD_INIT, {In(nonce)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

// An empty nonce is one of the "other lengths" and fails with kInvalidArgument.
TEST_F(ScoreAeadHandlerTest, InitRejectsEmptyNonceAsInvalidArgument)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_INIT, {ConstSpan{}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerTest, InitWithoutNonceParameterIsInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_INIT, {});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientParameters);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerTest, InitWithExtraParameterIsRejected)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_INIT, {In(nonce_), In(aad_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerTest, InitWithNonBufferNonceIsInvalidDataType)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_INIT, {std::uint64_t{12U}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidDataType);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerTest, InitProviderFailurePropagatesAndLeavesStateIdle)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    handler->init_result = make_unexpected(DaemonErrorCode::kAlgorithmInitializationFailed);

    const auto result = Run(*handler, ops::AEAD_INIT, {In(nonce_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmInitializationFailed);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

/// A failed Init leaves no stream behind, even when one was open before it.
TEST_F(ScoreAeadHandlerTest, FailedInitDuringOpenStreamLeavesContextIdle)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    const Bytes short_nonce(kNonceSize - 1U, 0x01U);

    const auto init = Run(*handler, ops::AEAD_INIT, {In(short_nonce)});

    ASSERT_FALSE(init.has_value());
    EXPECT_EQ(init.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
    const auto update = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});
    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), DaemonErrorCode::kInvalidStreamOperation);
}

TEST_F(ScoreAeadHandlerTest, ProviderInitFailureDuringOpenStreamLeavesContextIdle)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    handler->init_result = make_unexpected(DaemonErrorCode::kAlgorithmInitializationFailed);

    const auto init = Run(*handler, ops::AEAD_INIT, {In(nonce_)});

    ASSERT_FALSE(init.has_value());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, InitDuringActiveStreamRestartsIt)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    ASSERT_TRUE(Run(*handler, ops::AEAD_INIT, {In(nonce_)}).has_value());

    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

// ---------------------------------------------------------------------------
// AEAD_UPDATE_AAD
// ---------------------------------------------------------------------------

// AAD is accepted in STREAM_INITIALIZED and leaves the state unchanged.
TEST_F(ScoreAeadHandlerTest, AadAfterInitIsAcceptedRepeatedlyAndKeepsState)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    const Bytes second{0x10U, 0x20U};

    const auto first_result = Run(*handler, ops::AEAD_UPDATE_AAD, {In(aad_)});
    const auto second_result = Run(*handler, ops::AEAD_UPDATE_AAD, {In(second)});

    ASSERT_TRUE(first_result.has_value());
    ASSERT_TRUE(second_result.has_value());
    EXPECT_TRUE(first_result.value().empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
    ASSERT_EQ(handler->aads.size(), 2U);
    EXPECT_EQ(handler->aads[0], aad_);
    EXPECT_EQ(handler->aads[1], second);
}

TEST_F(ScoreAeadHandlerTest, EmptyAadIsAccepted)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE_AAD, {ConstSpan{}});

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(handler->aads.size(), 1U);
    EXPECT_TRUE(handler->aads.front().empty());
}

// AAD after the first payload chunk fails with kInvalidStreamOperation, state unchanged.
TEST_F(ScoreAeadHandlerTest, AadAfterUpdateIsRejectedAndStreamStaysActive)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE_AAD, {In(aad_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidStreamOperation);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
    EXPECT_TRUE(handler->aads.empty());
}

TEST_F(ScoreAeadHandlerTest, AadWithoutInitIsRejected)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_UPDATE_AAD, {In(aad_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidStreamOperation);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
    EXPECT_TRUE(handler->aads.empty());
}

TEST_F(ScoreAeadHandlerTest, AadProviderFailurePropagatesAndKeepsStreamInitialized)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    handler->aad_result = make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);

    const auto result = Run(*handler, ops::AEAD_UPDATE_AAD, {In(aad_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

TEST_F(ScoreAeadHandlerTest, AadWithoutParameterIsInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE_AAD, {});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientParameters);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

// ---------------------------------------------------------------------------
// AEAD_UPDATE
// ---------------------------------------------------------------------------

TEST_F(ScoreAeadHandlerTest, UpdateWithoutInitIsRejected)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidStreamOperation);
    EXPECT_TRUE(handler->inputs.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, UpdateReturnsBytesWrittenAsUint64AndActivatesStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 1U);
    const auto* const written = std::get_if<std::uint64_t>(&result.value().front());
    ASSERT_NE(written, nullptr) << "response param[0] must be a uint64_t";
    EXPECT_EQ(*written, input_.size());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
}

// The Update output holds at least input.size() bytes.
TEST_F(ScoreAeadHandlerTest, UpdateOutputOneByteShortIsInsufficientBuffer)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    Bytes output(input_.size() - 1U, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->inputs.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

TEST_F(ScoreAeadHandlerTest, UpdateOutputEqualToInputIsAccepted)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    Bytes output(input_.size(), kCallerFill);

    EXPECT_TRUE(Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output)}).has_value());
}

TEST_F(ScoreAeadHandlerTest, UpdateWithEmptyInputAndOutputIsAccepted)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE, {ConstSpan{}, MutableSpan{}});

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), 0U);
}

// An empty payload may carry an empty in-band buffer in the output slot, since a zero-length SHM buffer cannot exist.
TEST_F(ScoreAeadHandlerTest, UpdateWithEmptyInputAcceptsEmptyInBandOutputPlaceholder)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE, {ConstSpan{}, ConstSpan{}});

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), 0U);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
}

// An empty output for a non-empty payload is refused like a short output.
TEST_F(ScoreAeadHandlerTest, UpdateWithNonEmptyInputRejectsInBandOutputPlaceholder)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE, {In(input_), ConstSpan{}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->inputs.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

TEST_F(ScoreAeadHandlerTest, UpdateWithEmptyInputRejectsNonEmptyInBandOutput)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE, {ConstSpan{}, In(aad_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidDataType);
    EXPECT_TRUE(handler->inputs.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

TEST_F(ScoreAeadHandlerTest, UpdateWithoutOutputParameterIsInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_UPDATE, {In(input_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientParameters);
}

TEST_F(ScoreAeadHandlerTest, UpdateProviderFailureKeepsPreviousState)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    handler->update_error = DaemonErrorCode::kAlgorithmExecutionFailed;

    const auto result = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

// ---------------------------------------------------------------------------
// AEAD_FINALIZE
// ---------------------------------------------------------------------------

// Finalize may follow Init directly (empty payload).
TEST_F(ScoreAeadHandlerTest, FinalizeDirectlyAfterInitReturnsTagSize)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    Bytes tag(kTagSize, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {Out(tag)});

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 1U);
    const auto* const tag_bytes = std::get_if<std::uint64_t>(&result.value().front());
    ASSERT_NE(tag_bytes, nullptr) << "response param[0] must be a uint64_t";
    EXPECT_EQ(*tag_bytes, kTagSize);
    EXPECT_EQ(tag, Bytes(kTagSize, kTagFill));
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, FinalizeAfterUpdateEndsTheStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    Bytes tag(kTagSize, kCallerFill);

    ASSERT_TRUE(Run(*handler, ops::AEAD_FINALIZE, {Out(tag)}).has_value());

    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
    const auto again = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});
    ASSERT_FALSE(again.has_value());
    EXPECT_EQ(again.error(), DaemonErrorCode::kInvalidStreamOperation);
}

TEST_F(ScoreAeadHandlerTest, FinalizeWithoutInitIsRejected)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    Bytes tag(kTagSize, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {Out(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidStreamOperation);
    EXPECT_TRUE(handler->calls.empty());
}

// Finalize needs tag_out.size() >= 16.
TEST_F(ScoreAeadHandlerTest, FinalizeTagBufferOneByteShortIsInsufficientAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    Bytes tag(kTagSize - 1U, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {Out(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, FinalizeIntoLargerTagBufferWritesSixteenBytes)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    Bytes tag(2U * kTagSize, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {Out(tag)});

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), kTagSize);
}

/// A tag output cannot be empty, so the empty in-band placeholder is refused like a short buffer.
TEST_F(ScoreAeadHandlerTest, FinalizeWithEmptyTagPlaceholderIsInsufficientAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {ConstSpan{}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_EQ(std::count(handler->calls.begin(), handler->calls.end(), "Finalize"), 0);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, FinalizeProviderFailurePropagatesAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    handler->finalize_result = make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);
    Bytes tag(kTagSize, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {Out(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

// Finalize in a decrypt context fails with kInvalidOperation.
// The open stream stays open.
TEST_F(ScoreAeadHandlerTest, FinalizeInDecryptContextIsRejectedAndStreamStaysOpen)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    Bytes tag(kTagSize, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {Out(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidOperation);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(std::count(handler->calls.begin(), handler->calls.end(), "Finalize"), 0);
    EXPECT_TRUE(Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag_)}).has_value());
}

// ---------------------------------------------------------------------------
// AEAD_VERIFY_FINALIZE
// ---------------------------------------------------------------------------

// A matching tag returns true.
TEST_F(ScoreAeadHandlerTest, VerifyFinalizeReturnsTrueAsBoolOnMatch)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag_)});

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 1U);
    const auto* const valid = std::get_if<bool>(&result.value().front());
    ASSERT_NE(valid, nullptr) << "response param[0] must be a bool";
    EXPECT_TRUE(*valid);
    ASSERT_EQ(handler->verified_tags.size(), 1U);
    EXPECT_EQ(handler->verified_tags.front(), tag_);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

// A mismatching tag returns false rather than an error.
// The stream ends.
TEST_F(ScoreAeadHandlerTest, VerifyFinalizeReturnsFalseOnMismatchAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    handler->verify_result = false;

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag_)});

    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(std::get<bool>(result.value().at(0)));
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, VerifyFinalizeDirectlyAfterInitIsAllowed)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag_)});

    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(std::get<bool>(result.value().at(0)));
}

// VerifyAndFinalize needs exactly 16 tag bytes.
// A truncated tag fails with kInvalidArgument.
TEST_F(ScoreAeadHandlerTest, VerifyFinalizeRejectsTruncatedTagAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    const Bytes tag(kTagSize - 1U, 0x03U);

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->verified_tags.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, VerifyFinalizeRejectsOverlongTag)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    const Bytes tag(kTagSize + 1U, 0x03U);

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->verified_tags.empty());
}

/// An empty tag is one more wrong length, so it gets the same kInvalidArgument as a truncated one.
TEST_F(ScoreAeadHandlerTest, VerifyFinalizeRejectsEmptyTagAsInvalidArgumentAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {ConstSpan{}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->verified_tags.empty());
    EXPECT_EQ(std::count(handler->calls.begin(), handler->calls.end(), "Verify"), 0);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

/// A malformed finalize request ends the stream like any other finalize error past the direction check.
TEST_F(ScoreAeadHandlerTest, FinalizeWithoutParameterIsInsufficientAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientParameters);
    EXPECT_EQ(std::count(handler->calls.begin(), handler->calls.end(), "Finalize"), 0);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

/// A non-empty read-only buffer in the tag slot is not an output.
TEST_F(ScoreAeadHandlerTest, FinalizeWithNonEmptyInBandTagSlotIsInvalidDataTypeAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    const Bytes tag(kTagSize, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_FINALIZE, {In(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidDataType);
    EXPECT_EQ(std::count(handler->calls.begin(), handler->calls.end(), "Finalize"), 0);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, VerifyFinalizeWithExtraParameterIsRejectedAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    const Bytes tag(kTagSize, 0x03U);

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag), In(tag)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->verified_tags.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, VerifyFinalizeWithScalarTagIsInvalidDataTypeAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {std::uint64_t{kTagSize}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidDataType);
    EXPECT_TRUE(handler->verified_tags.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerTest, VerifyFinalizeProviderFailurePropagatesAndEndsStream)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    handler->verify_result = make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

// VerifyAndFinalize in an encrypt context fails with kInvalidOperation.
// The stream stays open.
TEST_F(ScoreAeadHandlerTest, VerifyFinalizeInEncryptContextIsRejectedAndStreamStaysOpen)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_VERIFY_FINALIZE, {In(tag_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidOperation);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
    EXPECT_TRUE(handler->verified_tags.empty());
    Bytes tag(kTagSize, kCallerFill);
    EXPECT_TRUE(Run(*handler, ops::AEAD_FINALIZE, {Out(tag)}).has_value());
}

// ---------------------------------------------------------------------------
// AEAD_RESET
// ---------------------------------------------------------------------------

TEST_F(ScoreAeadHandlerTest, ResetDiscardsTheStream)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));

    const auto result = Run(*handler, ops::AEAD_RESET, {});

    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result.value().empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
    const auto update = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});
    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), DaemonErrorCode::kInvalidStreamOperation);
}

TEST_F(ScoreAeadHandlerTest, ResetFailureIsReturnedUnchanged)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    handler->reset_result = make_unexpected(DaemonErrorCode::kContextResetFailed);

    const auto result = Run(*handler, ops::AEAD_RESET, {});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kContextResetFailed);
    EXPECT_EQ(handler->calls, (std::vector<std::string>{"Reset"}));
}

TEST_F(ScoreAeadHandlerTest, ResetKeepsTheDirection)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_TRUE(Run(*handler, ops::AEAD_RESET, {}).has_value());

    EXPECT_EQ(handler->GetDirection(), CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    Bytes tag(kTagSize, kCallerFill);
    const auto result = Run(*handler, ops::AEAD_FINALIZE, {Out(tag)});
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidOperation);
}

// ---------------------------------------------------------------------------
// AEAD_ENCRYPT_SS
// ---------------------------------------------------------------------------

class ScoreAeadHandlerEncryptSingleShotTest : public ScoreAeadHandlerTest
{
  protected:
    RequestParameters Request()
    {
        return {In(nonce_), In(aad_), In(input_), Out(output_), Out(tag_out_)};
    }

    Bytes tag_out_ = Bytes(kTagSize, kCallerFill);
};

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, HandsTheWholeMessageToTheSingleShotVirtual)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    ASSERT_TRUE(Run(*handler, ops::AEAD_ENCRYPT_SS, Request()).has_value());

    EXPECT_EQ(handler->calls, (std::vector<std::string>{"EncryptSS"})) << "no stream virtual may be called";
    ASSERT_EQ(handler->single_shot.size(), 1U);
    const auto& call = handler->single_shot.front();
    EXPECT_EQ(call.nonce, nonce_);
    EXPECT_EQ(call.aad, aad_);
    EXPECT_EQ(call.input, input_);
    EXPECT_EQ(call.output_size, output_.size());
    EXPECT_EQ(call.tag_size, tag_out_.size());
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, PacksWrittenCountAndTagSizeAsUint64)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 2U);
    const auto* const written = std::get_if<std::uint64_t>(&result.value()[0]);
    const auto* const tag_bytes = std::get_if<std::uint64_t>(&result.value()[1]);
    ASSERT_NE(written, nullptr) << "response param[0] must be a uint64_t";
    ASSERT_NE(tag_bytes, nullptr) << "response param[1] must be a uint64_t";
    EXPECT_EQ(*written, input_.size());
    EXPECT_EQ(*tag_bytes, kTagSize);
    EXPECT_EQ(output_, Bytes(input_.size(), kPayloadFill));
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kTagFill));
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, ResponseCarriesTheCountTheProviderWrote)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    handler->encrypt_ss_written = 7U;

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), 7U);
}

// Single-shot leaves the context idle, so no stream continues after it.
TEST_F(ScoreAeadHandlerEncryptSingleShotTest, LeavesContextIdle)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    ASSERT_TRUE(Run(*handler, ops::AEAD_ENCRYPT_SS, Request()).has_value());

    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
    const auto update = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});
    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), DaemonErrorCode::kInvalidStreamOperation);
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, ProviderFailurePropagatesAndLeavesContextIdle)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    handler->encrypt_ss_error = DaemonErrorCode::kAlgorithmExecutionFailed;

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, AcceptsEmptyAadAndPlaintext)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result =
        Run(*handler, ops::AEAD_ENCRYPT_SS, {In(nonce_), ConstSpan{}, ConstSpan{}, MutableSpan{}, Out(tag_out_)});

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), 0U);
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(1)), kTagSize);
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, EmptyPlaintextAcceptsEmptyInBandCiphertextPlaceholder)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result =
        Run(*handler, ops::AEAD_ENCRYPT_SS, {In(nonce_), In(aad_), ConstSpan{}, ConstSpan{}, Out(tag_out_)});

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), 0U);
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(1)), kTagSize);
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kTagFill));
    ASSERT_EQ(handler->single_shot.size(), 1U);
    EXPECT_EQ(handler->single_shot.front().output_size, 0U);
}

// An empty output for a non-empty payload is refused like a short output.
TEST_F(ScoreAeadHandlerEncryptSingleShotTest, NonEmptyPlaintextRejectsInBandCiphertextPlaceholder)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result =
        Run(*handler, ops::AEAD_ENCRYPT_SS, {In(nonce_), In(aad_), In(input_), ConstSpan{}, Out(tag_out_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->calls.empty());
}

// Single-shot is refused with kOperationInProgress while a stream is active.
TEST_F(ScoreAeadHandlerEncryptSingleShotTest, RefusedWhileStreamInitialized)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    handler->calls.clear();

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kOperationInProgress);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, RefusedWhileStreamActive)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    handler->calls.clear();

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kOperationInProgress);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
}

// Each single-shot is valid only in its own direction.
TEST_F(ScoreAeadHandlerEncryptSingleShotTest, RefusedInDecryptContext)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidOperation);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, FourParametersAreInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    auto request = Request();
    request.pop_back();

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientParameters);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, SixParametersAreRejected)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    auto request = Request();
    request.emplace_back(In(aad_));

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, WrongNonceLengthIsInvalidArgument)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    nonce_.resize(kNonceSize + 4U, 0x01U);

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, EmptyNonceIsInvalidArgument)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    nonce_.clear();

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, CiphertextBufferShorterThanPlaintextIsInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    output_.resize(input_.size() - 1U);

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->calls.empty());
}

/// A tag output cannot be empty, so the empty in-band placeholder is refused like a short buffer.
TEST_F(ScoreAeadHandlerEncryptSingleShotTest, EmptyTagPlaceholderIsInsufficientAndSkipsTheProvider)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result =
        Run(*handler, ops::AEAD_ENCRYPT_SS, {In(nonce_), In(aad_), In(input_), Out(output_), ConstSpan{}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(output_, Bytes(input_.size(), kCallerFill));
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerEncryptSingleShotTest, TagBufferShorterThanTagIsInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);
    tag_out_.resize(kTagSize - 1U);

    const auto result = Run(*handler, ops::AEAD_ENCRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->calls.empty());
}

// ---------------------------------------------------------------------------
// AEAD_DECRYPT_SS
// ---------------------------------------------------------------------------

class ScoreAeadHandlerDecryptSingleShotTest : public ScoreAeadHandlerTest
{
  protected:
    /// The plaintext buffer is larger than the ciphertext, so the written count cannot be the buffer size.
    void SetUp() override
    {
        output_.assign(input_.size() + kSpare, kCallerFill);
    }

    RequestParameters Request()
    {
        return {In(nonce_), In(aad_), In(input_), In(tag_), Out(output_)};
    }

    /// The caller's buffer with the first @p wiped bytes zeroed and the rest untouched.
    Bytes Expected(std::size_t wiped) const
    {
        Bytes expected(output_.size(), kCallerFill);
        std::fill_n(expected.begin(), wiped, std::uint8_t{0x00U});
        return expected;
    }

    static constexpr std::size_t kSpare = 8U;
};

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, HandsTheWholeMessageToTheSingleShotVirtual)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);

    ASSERT_TRUE(Run(*handler, ops::AEAD_DECRYPT_SS, Request()).has_value());

    EXPECT_EQ(handler->calls, (std::vector<std::string>{"DecryptSS"})) << "no stream virtual may be called";
    ASSERT_EQ(handler->single_shot.size(), 1U);
    const auto& call = handler->single_shot.front();
    EXPECT_EQ(call.nonce, nonce_);
    EXPECT_EQ(call.aad, aad_);
    EXPECT_EQ(call.input, input_);
    EXPECT_EQ(call.tag, tag_);
    EXPECT_EQ(call.output_size, output_.size());
}

// When authentic, the written count is the ciphertext length.
TEST_F(ScoreAeadHandlerDecryptSingleShotTest, AuthenticMessagePacksCiphertextSizeAndTrue)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 2U);
    const auto* const written = std::get_if<std::uint64_t>(&result.value()[0]);
    const auto* const valid = std::get_if<bool>(&result.value()[1]);
    ASSERT_NE(written, nullptr) << "response param[0] must be a uint64_t";
    ASSERT_NE(valid, nullptr) << "response param[1] must be a bool";
    EXPECT_EQ(*written, input_.size());
    EXPECT_TRUE(*valid);
    EXPECT_TRUE(std::all_of(output_.begin(), output_.begin() + static_cast<std::ptrdiff_t>(input_.size()), [](auto b) {
        return b == kPayloadFill;
    }));
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

// On a tag mismatch the daemon wipes ciphertext.size() bytes of the output before returning false.
TEST_F(ScoreAeadHandlerDecryptSingleShotTest, TagMismatchReturnsZeroAndFalseAndWipesOutput)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    handler->decrypt_ss_result = false;

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 2U);
    EXPECT_EQ(std::get<std::uint64_t>(result.value()[0]), 0U);
    EXPECT_FALSE(std::get<bool>(result.value()[1]));
    EXPECT_EQ(output_, Expected(input_.size())) << "unauthenticated plaintext must not survive";
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, ProviderErrorWipesOutputAndPropagates)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    handler->decrypt_ss_result = make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(output_, Expected(input_.size()));
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, LeavesContextIdleAfterMismatch)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    handler->decrypt_ss_result = false;
    ASSERT_TRUE(Run(*handler, ops::AEAD_DECRYPT_SS, Request()).has_value());

    const auto update = Run(*handler, ops::AEAD_UPDATE, {In(input_), Out(output_)});

    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), DaemonErrorCode::kInvalidStreamOperation);
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, EmptyCiphertextAcceptsEmptyInBandPlaintextPlaceholder)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, {In(nonce_), In(aad_), ConstSpan{}, In(tag_), ConstSpan{}});

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(result.value().at(0)), 0U);
    EXPECT_TRUE(std::get<bool>(result.value().at(1)));
}

// An empty output for a non-empty payload is refused like a short output.
TEST_F(ScoreAeadHandlerDecryptSingleShotTest, NonEmptyCiphertextRejectsInBandPlaintextPlaceholder)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, {In(nonce_), In(aad_), In(input_), In(tag_), ConstSpan{}});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, TruncatedTagIsInvalidArgument)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    tag_.resize(kTagSize - 4U);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(output_, Expected(0U));
}

/// An empty tag is refused before the provider runs, so nothing is decrypted and nothing needs a wipe.
TEST_F(ScoreAeadHandlerDecryptSingleShotTest, EmptyTagIsInvalidArgumentAndLeavesOutputUntouched)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);

    const auto result =
        Run(*handler, ops::AEAD_DECRYPT_SS, {In(nonce_), In(aad_), In(input_), ConstSpan{}, Out(output_)});

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(output_, Expected(0U));
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, OverlongTagIsInvalidArgument)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    tag_.resize(kTagSize + 1U, 0x03U);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, PlaintextBufferShorterThanCiphertextIsInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    output_.resize(input_.size() - 1U);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, WrongNonceLengthIsInvalidArgument)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    nonce_.resize(kNonceSize - 4U);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    EXPECT_TRUE(handler->calls.empty());
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, RefusedInEncryptContext)
{
    auto handler = MakeHandler(CipherDirection::kEncrypt);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidOperation);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(output_, Expected(0U));
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, RefusedWhileStreamInitialized)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartStream(*handler));
    handler->calls.clear();

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kOperationInProgress);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_INITIALIZED);
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, RefusedWhileStreamActive)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    ASSERT_NO_FATAL_FAILURE(StartActiveStream(*handler));
    handler->calls.clear();
    output_.assign(input_.size() + kSpare, kCallerFill);

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, Request());

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kOperationInProgress);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::STREAM_ACTIVE);
}

TEST_F(ScoreAeadHandlerDecryptSingleShotTest, MissingParameterIsInsufficient)
{
    auto handler = MakeHandler(CipherDirection::kDecrypt);
    auto request = Request();
    request.pop_back();

    const auto result = Run(*handler, ops::AEAD_DECRYPT_SS, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInsufficientParameters);
    EXPECT_TRUE(handler->calls.empty());
}

// ---------------------------------------------------------------------------
// Single-shot parameter types
// ---------------------------------------------------------------------------

/// The action under test and the request slot that holds a scalar instead of a buffer.
struct MistypedSlot
{
    common::OperationAction action;
    std::size_t slot;
};

void PrintTo(const MistypedSlot& param, std::ostream* os)
{
    *os << ((param.action == ops::AEAD_ENCRYPT_SS) ? "ENCRYPT_SS" : "DECRYPT_SS") << " slot " << param.slot;
}

class ScoreAeadHandlerSingleShotSlotTypeTest : public ScoreAeadHandlerTest,
                                               public ::testing::WithParamInterface<MistypedSlot>
{
  protected:
    Bytes tag_out_ = Bytes(kTagSize, kCallerFill);
};

/// Every single-shot slot carries a buffer, so a scalar in any of them is a type error that reaches no provider.
TEST_P(ScoreAeadHandlerSingleShotSlotTypeTest, ScalarInBufferSlotIsInvalidDataType)
{
    const bool encrypt = GetParam().action == ops::AEAD_ENCRYPT_SS;
    auto handler = MakeHandler(encrypt ? CipherDirection::kEncrypt : CipherDirection::kDecrypt);
    RequestParameters request = encrypt
                                    ? RequestParameters{In(nonce_), In(aad_), In(input_), Out(output_), Out(tag_out_)}
                                    : RequestParameters{In(nonce_), In(aad_), In(input_), In(tag_), Out(output_)};
    request.at(GetParam().slot) = std::uint64_t{0U};

    const auto result = Run(*handler, GetParam().action, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidDataType);
    EXPECT_TRUE(handler->calls.empty());
    EXPECT_EQ(output_, Bytes(input_.size(), kCallerFill));
    EXPECT_EQ(handler->GetOperationState(), StreamOperationState::IDLE);
}

INSTANTIATE_TEST_SUITE_P(EverySlot,
                         ScoreAeadHandlerSingleShotSlotTypeTest,
                         ::testing::Values(MistypedSlot{ops::AEAD_ENCRYPT_SS, 0U},
                                           MistypedSlot{ops::AEAD_ENCRYPT_SS, 1U},
                                           MistypedSlot{ops::AEAD_ENCRYPT_SS, 2U},
                                           MistypedSlot{ops::AEAD_ENCRYPT_SS, 3U},
                                           MistypedSlot{ops::AEAD_ENCRYPT_SS, 4U},
                                           MistypedSlot{ops::AEAD_DECRYPT_SS, 0U},
                                           MistypedSlot{ops::AEAD_DECRYPT_SS, 1U},
                                           MistypedSlot{ops::AEAD_DECRYPT_SS, 2U},
                                           MistypedSlot{ops::AEAD_DECRYPT_SS, 3U},
                                           MistypedSlot{ops::AEAD_DECRYPT_SS, 4U}),
                         [](const ::testing::TestParamInfo<MistypedSlot>& info) {
                             return std::string{(info.param.action == ops::AEAD_ENCRYPT_SS) ? "Encrypt" : "Decrypt"} +
                                    "Slot" + std::to_string(info.param.slot);
                         });

// ---------------------------------------------------------------------------
// Base handler defaults
// ---------------------------------------------------------------------------

/// A provider that overrides nothing refuses every typed operation.
TEST(ScoreAeadHandlerDefaultsTest, TypedOperationsDefaultToUnsupported)
{
    const auto descriptor = GetAlgorithmDescriptor("AES-128-GCM");
    ASSERT_TRUE(descriptor.has_value());
    ScoreAeadHandler handler{std::make_unique<AeadExecutor>(), descriptor.value()};
    const Bytes nonce(kNonceSize, 0x00U);
    RequestParameters request{ConstSpan{nonce.data(), nonce.size()}};

    const auto result = handler.Execute({actors::OP_ACTOR_AEAD_HANDLER, ops::AEAD_INIT}, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kUnsupportedOperation);
    EXPECT_EQ(handler.GetOperationState(), StreamOperationState::IDLE);
}

TEST(ScoreAeadHandlerDefaultsTest, EncryptSingleShotDefaultsToUnsupported)
{
    const auto descriptor = GetAlgorithmDescriptor("AES-128-GCM");
    ASSERT_TRUE(descriptor.has_value());
    ScoreAeadHandler handler{std::make_unique<AeadExecutor>(), descriptor.value()};
    const Bytes nonce(kNonceSize, 0x00U);
    Bytes tag(kTagSize, kCallerFill);
    RequestParameters request{ConstSpan{nonce.data(), nonce.size()},
                              ConstSpan{},
                              ConstSpan{},
                              MutableSpan{},
                              MutableSpan{tag.data(), tag.size()}};

    const auto result = handler.Execute({actors::OP_ACTOR_AEAD_HANDLER, ops::AEAD_ENCRYPT_SS}, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kUnsupportedOperation);
}

/// The unsupported default is an error, so the output is wiped as after any failed decryption.
TEST(ScoreAeadHandlerDefaultsTest, DecryptSingleShotDefaultsToUnsupportedAndWipesOutput)
{
    const auto descriptor = GetAlgorithmDescriptor("AES-128-GCM");
    ASSERT_TRUE(descriptor.has_value());
    ScoreAeadHandler handler{std::make_unique<AeadExecutor>(), descriptor.value()};
    common::InitializationParams params;
    params.context_creation_params.resize(common::kContextModeParamIndex + 1U);
    params.context_creation_params[common::kContextModeParamIndex] =
        static_cast<std::uint8_t>(common::ContextMode::kDecrypt);
    ASSERT_TRUE(handler.InitializeContext(params).has_value());
    const Bytes nonce(kNonceSize, 0x00U);
    const Bytes ciphertext(4U, 0x01U);
    const Bytes tag(kTagSize, 0x02U);
    Bytes plaintext(ciphertext.size(), kCallerFill);
    RequestParameters request{ConstSpan{nonce.data(), nonce.size()},
                              ConstSpan{},
                              ConstSpan{ciphertext.data(), ciphertext.size()},
                              ConstSpan{tag.data(), tag.size()},
                              MutableSpan{plaintext.data(), plaintext.size()}};

    const auto result = handler.Execute({actors::OP_ACTOR_AEAD_HANDLER, ops::AEAD_DECRYPT_SS}, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kUnsupportedOperation);
    EXPECT_EQ(plaintext, Bytes(ciphertext.size(), 0x00U));
}

}  // namespace
}  // namespace score::crypto::daemon::provider::score_provider::operations::aead
