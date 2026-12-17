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

/// @file aead_context_impl_test.cpp
/// @brief Verifies the requests AeadContextImpl builds and how it reads the daemon's replies.
///
/// Input buffers travel in-band and output buffers through simulated pool slots,
/// so every request carries the parameter layout of the AEAD wire protocol.

#include "score/crypto/contexts/src/aead_context_impl.hpp"

#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/api/data_plane/i_buffer_transcoder.hpp"
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/mediator/mediator_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/aead_handler_operations.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <variant>
#include <vector>

namespace score::crypto
{
namespace
{

namespace proto = ::score::crypto::daemon::control_plane::protocol;
namespace common = ::score::crypto::daemon::common;
namespace actors = ::score::crypto::daemon::common::actors;
namespace aead_ops = ::score::crypto::daemon::provider::handler::aead_handler_operations;

using Bytes = std::vector<std::uint8_t>;
using ConstSpan = score::cpp::span<const std::uint8_t>;
using MutableSpan = score::cpp::span<std::uint8_t>;

constexpr std::uint64_t kContextId = 42U;
constexpr std::uint64_t kPoolNodeId = 7U;
constexpr std::size_t kTagSize = 16U;
constexpr std::uint8_t kDaemonFill = 0x5AU;
constexpr std::uint8_t kCallerFill = 0xEEU;
constexpr CryptoErrorCode kAcquireError = CryptoErrorCode::kAllocationFailed;

/// Answers each request with the next queued reply, echoing its operation id.
class FakeConnection final : public api::control_plane::IConnection
{
  public:
    struct Reply
    {
        proto::OperationResult result{proto::OPERATION_RESULT_SUCCESS};
        common::ResponseParameters parameters{};
        std::optional<CryptoErrorCode> transport_error{};  ///< no response at all
    };

    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request) override
    {
        requests.push_back(request);
        Reply reply{};
        if (!replies.empty())
        {
            reply = replies.front();
            replies.pop_front();
        }
        if (reply.transport_error.has_value())
        {
            return make_unexpected(reply.transport_error.value());
        }
        proto::ControlResponse response{};
        if (!request.operations.empty())
        {
            response.operations.push_back(
                proto::SingleOperationResponse{request.operations.front().operationId, reply.result, reply.parameters});
        }
        return response;
    }

    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request,
                                                                  std::chrono::milliseconds /*timeout*/) override
    {
        return SendRequest(request);
    }

    proto::DataNodeId GetConnectionNodeId() const override
    {
        return 0U;
    }

    std::vector<proto::ControlRequest> requests;
    std::deque<Reply> replies;
};

/// Sends inputs in-band and outputs through pool slots the "daemon" has filled with kDaemonFill.
class FakeTranscoder final : public IBufferTranscoder
{
  public:
    score::crypto::Expected<TranscoderSpan, score::result::Error> Acquire(ConstSpan data, bool is_output) override
    {
        ++acquire_count;
        if (fail_acquire_at.has_value() && (acquire_count == fail_acquire_at.value()))
        {
            return score::crypto::make_unexpected(MakeError(kAcquireError, "no slot"));
        }
        // As in BufferShmTranscoder: the pool cannot allocate an empty slot.
        EXPECT_FALSE(is_output && data.empty()) << "a zero-length output must not reach the transcoder";
        TranscoderSpan tspan;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast) - output spans arrive here as const
        tspan.set_caller_span(MutableSpan{const_cast<std::uint8_t*>(data.data()), data.size()});
        if (is_output)
        {
            slots.emplace_back(data.size(), kDaemonFill);
            tspan.set_kind(TranscoderSpan::Kind::kPool);
            tspan.set_pool_span(MutableSpan{slots.back().data(), slots.back().size()});
            tspan.obj_node_offset().node_id = kPoolNodeId;
            tspan.obj_node_offset().offset = slots.size() - 1U;
        }
        return tspan;
    }

    void AppendInputBuffer(proto::OperationRequestBuilder& builder, TranscoderSpan& tspan) override
    {
        builder.with_in_data_buffer(ConstSpan{tspan.caller_span().data(), tspan.caller_span().size()});
    }

    void AppendOutputBuffer(proto::OperationRequestBuilder& builder, TranscoderSpan& tspan) override
    {
        ASSERT_EQ(tspan.kind(), TranscoderSpan::Kind::kPool) << "the fake serves outputs through pool slots only";
        builder.with_shm(tspan.obj_node_offset().node_id,
                         tspan.obj_node_offset().offset,
                         tspan.caller_span().size(),
                         common::ShmDirection::InOut);
    }

    score::Result<std::size_t> ExtractOutputBuffer(TranscoderSpan& tspan,
                                                   proto::ControlResponseValidator& validator,
                                                   std::size_t param_idx) override
    {
        EXPECT_EQ(tspan.kind(), TranscoderSpan::Kind::kPool) << "a zero-length output must not reach the transcoder";
        extracted_params.push_back(param_idx);
        auto written = validator.getParameterAt<std::uint64_t>(0, param_idx);
        if (!written.has_value())
        {
            return score::Result<std::size_t>{score::unexpect,
                                              MakeError(CryptoErrorCode::kInternalError, "no byte count")};
        }
        const auto count = std::min<std::size_t>(written.value(), tspan.caller_span().size());
        std::copy_n(tspan.pool_span().begin(), count, tspan.caller_span().begin());
        return count;
    }

    std::deque<Bytes> slots;
    std::vector<std::size_t> extracted_params;  ///< response parameters read back into a caller buffer
    std::size_t acquire_count{0U};
    std::optional<std::size_t> fail_acquire_at{};  ///< 1-based Acquire() call that fails
};

template <typename T>
std::optional<score::result::ErrorCode> ErrorOf(const score::Result<T>& result)
{
    if (result.has_value())
    {
        return std::nullopt;
    }
    return *result.error();
}

constexpr score::result::ErrorCode Code(CryptoErrorCode code)
{
    return static_cast<score::result::ErrorCode>(code);
}

class AeadContextImplTest : public ::testing::Test
{
  protected:
    void Reply(common::ResponseParameters parameters)
    {
        connection_->replies.push_back({proto::OPERATION_RESULT_SUCCESS, std::move(parameters)});
    }

    void ReplyError(CryptoErrorCode code)
    {
        connection_->replies.push_back({static_cast<proto::OperationResult>(code), {}});
    }

    /// The single operation of the only request sent, after checking its routing.
    /// Returns nullptr if there is none.
    const proto::SingleOperationRequest* SentOperation(common::OperationAction action)
    {
        EXPECT_EQ(connection_->requests.size(), 1U);
        if (connection_->requests.size() != 1U)
        {
            return nullptr;
        }
        const auto& request = connection_->requests.front();
        EXPECT_EQ(request.data_node_id, kContextId);
        EXPECT_EQ(request.operations.size(), 1U);
        if (request.operations.size() != 1U)
        {
            return nullptr;
        }
        const auto& operation = request.operations.front();
        EXPECT_EQ(operation.operationId.operationActor, actors::OP_ACTOR_AEAD_HANDLER);
        EXPECT_EQ(operation.operationId.operationAction, action);
        return &operation;
    }

    static Bytes InBandAt(const proto::SingleOperationRequest& operation, std::size_t index)
    {
        const auto* const span = std::get_if<ConstSpan>(&operation.parameters.at(index));
        EXPECT_NE(span, nullptr) << "param[" << index << "] must be an in-band buffer";
        return (span != nullptr) ? Bytes(span->begin(), span->end()) : Bytes{};
    }

    static void ExpectShmOutput(const proto::SingleOperationRequest& operation, std::size_t index, std::size_t size)
    {
        const auto* const shm = std::get_if<common::DataShm>(&operation.parameters.at(index));
        ASSERT_NE(shm, nullptr) << "param[" << index << "] must be a DataShm output";
        EXPECT_EQ(shm->node_id, kPoolNodeId);
        EXPECT_EQ(shm->size, size);
        EXPECT_EQ(shm->direction, common::ShmDirection::InOut);
    }

    std::shared_ptr<FakeConnection> connection_{std::make_shared<FakeConnection>()};
    std::shared_ptr<FakeTranscoder> transcoder_{std::make_shared<FakeTranscoder>()};
    AeadContextImpl aead_{connection_, kContextId, "AES-256-GCM", transcoder_};

    Bytes nonce_ = Bytes(12U, 0x01U);
    Bytes aad_ = Bytes{0xFEU, 0xEDU};
    Bytes input_ = Bytes(20U, 0x02U);
    Bytes output_ = Bytes(20U, kCallerFill);
    Bytes tag_ = Bytes(kTagSize, 0x03U);
    Bytes tag_out_ = Bytes(kTagSize, kCallerFill);
};

// Init(std::nullopt) fails with kUnsupportedOperation without a round trip.
TEST_F(AeadContextImplTest, InitWithoutNonceIsUnsupportedAndSendsNothing)
{
    const auto result = aead_.Init(std::nullopt);

    EXPECT_EQ(ErrorOf(result), Code(CryptoErrorCode::kUnsupportedOperation));
    EXPECT_TRUE(connection_->requests.empty());
}

TEST_F(AeadContextImplTest, InitSendsTheNonce)
{
    Reply({});

    ASSERT_TRUE(aead_.Init(ConstSpan{nonce_.data(), nonce_.size()}).has_value());

    const auto* const sent = SentOperation(aead_ops::AEAD_INIT);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 1U);
    EXPECT_EQ(InBandAt(operation, 0U), nonce_);
}

TEST_F(AeadContextImplTest, UpdateAadSendsTheAad)
{
    Reply({});

    ASSERT_TRUE(aead_.UpdateAad(ConstSpan{aad_.data(), aad_.size()}).has_value());

    const auto* const sent = SentOperation(aead_ops::AEAD_UPDATE_AAD);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 1U);
    EXPECT_EQ(InBandAt(operation, 0U), aad_);
}

TEST_F(AeadContextImplTest, UpdateSendsInputAndShmOutputAndReturnsBytesWritten)
{
    Reply({std::uint64_t{input_.size()}});

    const auto written =
        aead_.Update(ConstSpan{input_.data(), input_.size()}, MutableSpan{output_.data(), output_.size()});

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), input_.size());
    const auto* const sent = SentOperation(aead_ops::AEAD_UPDATE);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 2U);
    EXPECT_EQ(InBandAt(operation, 0U), input_);
    ExpectShmOutput(operation, 1U, output_.size());
    EXPECT_EQ(output_, Bytes(input_.size(), kDaemonFill));
}

// An empty output cannot be a shared-memory buffer, so it travels as an empty in-band placeholder.
TEST_F(AeadContextImplTest, UpdateWithEmptyOutputSendsInBandPlaceholderAndReadsNothing)
{
    Reply({std::uint64_t{0U}});

    const auto written = aead_.Update(ConstSpan{}, MutableSpan{});

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), 0U);
    const auto* const sent = SentOperation(aead_ops::AEAD_UPDATE);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 2U);
    EXPECT_TRUE(InBandAt(operation, 1U).empty());
    EXPECT_TRUE(transcoder_->extracted_params.empty());
}

// Finalize carries only the tag output on the wire and returns 0 payload bytes.
TEST_F(AeadContextImplTest, FinalizeSendsOnlyTheTagOutputAndReturnsZero)
{
    Reply({std::uint64_t{kTagSize}});
    Bytes unused_output(8U, kCallerFill);

    const auto written = aead_.Finalize(MutableSpan{unused_output.data(), unused_output.size()},
                                        MutableSpan{tag_out_.data(), tag_out_.size()});

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), 0U);
    const auto* const sent = SentOperation(aead_ops::AEAD_FINALIZE);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 1U);
    ExpectShmOutput(operation, 0U, kTagSize);
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kDaemonFill));
    EXPECT_EQ(unused_output, Bytes(8U, kCallerFill));
}

// VerifyAndFinalize returns the daemon's verdict.
TEST_F(AeadContextImplTest, VerifyAndFinalizeSendsTheTagAndReturnsTrue)
{
    Reply({true});

    const auto verified = aead_.VerifyAndFinalize(MutableSpan{}, ConstSpan{tag_.data(), tag_.size()});

    ASSERT_TRUE(verified.has_value());
    EXPECT_TRUE(verified.value());
    const auto* const sent = SentOperation(aead_ops::AEAD_VERIFY_FINALIZE);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 1U);
    EXPECT_EQ(InBandAt(operation, 0U), tag_);
}

TEST_F(AeadContextImplTest, VerifyAndFinalizeReturnsFalseOnMismatch)
{
    Reply({false});

    const auto verified = aead_.VerifyAndFinalize(MutableSpan{}, ConstSpan{tag_.data(), tag_.size()});

    ASSERT_TRUE(verified.has_value());
    EXPECT_FALSE(verified.value());
}

TEST_F(AeadContextImplTest, VerifyAndFinalizeWithMistypedReplyIsAnError)
{
    Reply({std::uint64_t{1U}});

    EXPECT_EQ(ErrorOf(aead_.VerifyAndFinalize(MutableSpan{}, ConstSpan{tag_.data(), tag_.size()})),
              Code(CryptoErrorCode::kInternalError));
}

TEST_F(AeadContextImplTest, EncryptSingleShotSendsFiveParametersAndReturnsCiphertextSize)
{
    Reply({std::uint64_t{input_.size()}, std::uint64_t{kTagSize}});

    const auto written = aead_.EncryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                 ConstSpan{aad_.data(), aad_.size()},
                                                 ConstSpan{input_.data(), input_.size()},
                                                 MutableSpan{output_.data(), output_.size()},
                                                 MutableSpan{tag_out_.data(), tag_out_.size()});

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), input_.size());
    const auto* const sent = SentOperation(aead_ops::AEAD_ENCRYPT_SS);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 5U);
    EXPECT_EQ(InBandAt(operation, 0U), nonce_);
    EXPECT_EQ(InBandAt(operation, 1U), aad_);
    EXPECT_EQ(InBandAt(operation, 2U), input_);
    ExpectShmOutput(operation, 3U, output_.size());
    ExpectShmOutput(operation, 4U, kTagSize);
    EXPECT_EQ(output_, Bytes(input_.size(), kDaemonFill));
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kDaemonFill));
}

TEST_F(AeadContextImplTest, EncryptSingleShotOfEmptyPlaintextSendsInBandPlaceholder)
{
    Reply({std::uint64_t{0U}, std::uint64_t{kTagSize}});

    const auto written = aead_.EncryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                 ConstSpan{},
                                                 ConstSpan{},
                                                 MutableSpan{},
                                                 MutableSpan{tag_out_.data(), tag_out_.size()});

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), 0U);
    const auto* const sent = SentOperation(aead_ops::AEAD_ENCRYPT_SS);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 5U);
    EXPECT_TRUE(InBandAt(operation, 3U).empty());
    ExpectShmOutput(operation, 4U, kTagSize);
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kDaemonFill));
}

TEST_F(AeadContextImplTest, DecryptSingleShotSendsFiveParametersAndCopiesAuthenticPlaintext)
{
    Reply({std::uint64_t{input_.size()}, true});

    const auto authentic = aead_.DecryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                   ConstSpan{aad_.data(), aad_.size()},
                                                   ConstSpan{input_.data(), input_.size()},
                                                   ConstSpan{tag_.data(), tag_.size()},
                                                   MutableSpan{output_.data(), output_.size()});

    ASSERT_TRUE(authentic.has_value());
    EXPECT_TRUE(authentic.value());
    const auto* const sent = SentOperation(aead_ops::AEAD_DECRYPT_SS);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 5U);
    EXPECT_EQ(InBandAt(operation, 0U), nonce_);
    EXPECT_EQ(InBandAt(operation, 1U), aad_);
    EXPECT_EQ(InBandAt(operation, 2U), input_);
    EXPECT_EQ(InBandAt(operation, 3U), tag_);
    ExpectShmOutput(operation, 4U, output_.size());
    EXPECT_EQ(output_, Bytes(input_.size(), kDaemonFill));
}

// Nothing is copied out for a message that failed authentication.
TEST_F(AeadContextImplTest, DecryptSingleShotWithBadTagReturnsFalseAndLeavesOutputUntouched)
{
    Reply({std::uint64_t{0U}, false});

    const auto authentic = aead_.DecryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                   ConstSpan{aad_.data(), aad_.size()},
                                                   ConstSpan{input_.data(), input_.size()},
                                                   ConstSpan{tag_.data(), tag_.size()},
                                                   MutableSpan{output_.data(), output_.size()});

    ASSERT_TRUE(authentic.has_value());
    EXPECT_FALSE(authentic.value());
    EXPECT_EQ(output_, Bytes(input_.size(), kCallerFill));
    EXPECT_TRUE(transcoder_->extracted_params.empty());
}

TEST_F(AeadContextImplTest, DecryptSingleShotOfEmptyCiphertextSendsInBandPlaceholder)
{
    Reply({std::uint64_t{0U}, true});

    const auto authentic = aead_.DecryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                   ConstSpan{},
                                                   ConstSpan{},
                                                   ConstSpan{tag_.data(), tag_.size()},
                                                   MutableSpan{});

    ASSERT_TRUE(authentic.has_value());
    EXPECT_TRUE(authentic.value());
    const auto* const sent = SentOperation(aead_ops::AEAD_DECRYPT_SS);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    ASSERT_EQ(operation.parameters.size(), 5U);
    EXPECT_TRUE(InBandAt(operation, 4U).empty());
    EXPECT_TRUE(transcoder_->extracted_params.empty());
}

TEST_F(AeadContextImplTest, ResetSendsNoParameters)
{
    Reply({});

    ASSERT_TRUE(aead_.Reset().has_value());

    const auto* const sent = SentOperation(aead_ops::AEAD_RESET);
    ASSERT_NE(sent, nullptr);
    const auto& operation = *sent;
    EXPECT_TRUE(operation.parameters.empty());
}

TEST_F(AeadContextImplTest, DaemonErrorCodePropagates)
{
    ReplyError(CryptoErrorCode::kInvalidArgument);
    ReplyError(CryptoErrorCode::kInsufficientBufferSize);
    ReplyError(CryptoErrorCode::kInvalidOperation);
    ReplyError(CryptoErrorCode::kUnsupportedAlgorithm);

    EXPECT_EQ(ErrorOf(aead_.Init(ConstSpan{nonce_.data(), nonce_.size()})), Code(CryptoErrorCode::kInvalidArgument));
    EXPECT_EQ(
        ErrorOf(aead_.Update(ConstSpan{input_.data(), input_.size()}, MutableSpan{output_.data(), output_.size()})),
        Code(CryptoErrorCode::kInsufficientBufferSize));
    EXPECT_EQ(ErrorOf(aead_.VerifyAndFinalize(MutableSpan{}, ConstSpan{tag_.data(), tag_.size()})),
              Code(CryptoErrorCode::kInvalidOperation));
    EXPECT_EQ(ErrorOf(aead_.DecryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                              ConstSpan{},
                                              ConstSpan{input_.data(), input_.size()},
                                              ConstSpan{tag_.data(), tag_.size()},
                                              MutableSpan{output_.data(), output_.size()})),
              Code(CryptoErrorCode::kUnsupportedAlgorithm));
    EXPECT_EQ(output_, Bytes(input_.size(), kCallerFill));
}

TEST_F(AeadContextImplTest, DaemonErrorLeavesCallerOutputsUntouched)
{
    ReplyError(CryptoErrorCode::kInvalidOperation);
    ReplyError(CryptoErrorCode::kInvalidArgument);
    ReplyError(CryptoErrorCode::kOperationFailed);
    ReplyError(CryptoErrorCode::kInvalidOperation);

    EXPECT_EQ(ErrorOf(aead_.Finalize(MutableSpan{}, MutableSpan{tag_out_.data(), tag_out_.size()})),
              Code(CryptoErrorCode::kInvalidOperation));
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kCallerFill));

    EXPECT_EQ(ErrorOf(aead_.EncryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                              ConstSpan{aad_.data(), aad_.size()},
                                              ConstSpan{input_.data(), input_.size()},
                                              MutableSpan{output_.data(), output_.size()},
                                              MutableSpan{tag_out_.data(), tag_out_.size()})),
              Code(CryptoErrorCode::kInvalidArgument));
    EXPECT_EQ(output_, Bytes(input_.size(), kCallerFill));
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kCallerFill));

    EXPECT_EQ(ErrorOf(aead_.UpdateAad(ConstSpan{aad_.data(), aad_.size()})), Code(CryptoErrorCode::kOperationFailed));
    EXPECT_EQ(ErrorOf(aead_.Reset()), Code(CryptoErrorCode::kInvalidOperation));
    EXPECT_TRUE(transcoder_->extracted_params.empty());
}

TEST_F(AeadContextImplTest, TransportErrorFailsInitWithThatCode)
{
    connection_->replies.push_back({proto::OPERATION_RESULT_SUCCESS, {}, CryptoErrorCode::kConnectionFailed});

    const auto result = aead_.Init(ConstSpan{nonce_.data(), nonce_.size()});

    EXPECT_EQ(ErrorOf(result), Code(CryptoErrorCode::kConnectionFailed));
}

// ---------------------------------------------------------------------------
// Buffer acquisition failures: nothing reaches the daemon
// ---------------------------------------------------------------------------

TEST_F(AeadContextImplTest, InitNonceAcquireFailurePropagatesWithoutRequest)
{
    transcoder_->fail_acquire_at = 1U;

    const auto result = aead_.Init(ConstSpan{nonce_.data(), nonce_.size()});

    EXPECT_EQ(ErrorOf(result), Code(kAcquireError));
    EXPECT_TRUE(connection_->requests.empty());
}

TEST_F(AeadContextImplTest, UpdateAadAcquireFailurePropagatesWithoutRequest)
{
    transcoder_->fail_acquire_at = 1U;

    const auto result = aead_.UpdateAad(ConstSpan{aad_.data(), aad_.size()});

    EXPECT_EQ(ErrorOf(result), Code(kAcquireError));
    EXPECT_TRUE(connection_->requests.empty());
}

TEST_F(AeadContextImplTest, UpdateOutputSlotAcquireFailurePropagatesWithoutRequest)
{
    transcoder_->fail_acquire_at = 2U;

    const auto result =
        aead_.Update(ConstSpan{input_.data(), input_.size()}, MutableSpan{output_.data(), output_.size()});

    EXPECT_EQ(ErrorOf(result), Code(kAcquireError));
    EXPECT_TRUE(connection_->requests.empty());
    EXPECT_EQ(output_, Bytes(input_.size(), kCallerFill));
}

TEST_F(AeadContextImplTest, EncryptSingleShotTagSlotAcquireFailurePropagatesWithoutRequest)
{
    transcoder_->fail_acquire_at = 5U;

    const auto result = aead_.EncryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                ConstSpan{aad_.data(), aad_.size()},
                                                ConstSpan{input_.data(), input_.size()},
                                                MutableSpan{output_.data(), output_.size()},
                                                MutableSpan{tag_out_.data(), tag_out_.size()});

    EXPECT_EQ(ErrorOf(result), Code(kAcquireError));
    EXPECT_TRUE(connection_->requests.empty());
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kCallerFill));
}

TEST_F(AeadContextImplTest, FinalizeTagSlotAcquireFailurePropagatesWithoutRequest)
{
    transcoder_->fail_acquire_at = 1U;

    const auto result = aead_.Finalize(MutableSpan{}, MutableSpan{tag_out_.data(), tag_out_.size()});

    EXPECT_EQ(ErrorOf(result), Code(kAcquireError));
    EXPECT_TRUE(connection_->requests.empty());
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kCallerFill));
}

TEST_F(AeadContextImplTest, VerifyAndFinalizeTagSlotAcquireFailurePropagatesWithoutRequest)
{
    transcoder_->fail_acquire_at = 1U;

    const auto result = aead_.VerifyAndFinalize(MutableSpan{}, ConstSpan{tag_.data(), tag_.size()});

    EXPECT_EQ(ErrorOf(result), Code(kAcquireError));
    EXPECT_TRUE(connection_->requests.empty());
}

TEST_F(AeadContextImplTest, DecryptSingleShotPlaintextSlotAcquireFailurePropagatesWithoutRequest)
{
    transcoder_->fail_acquire_at = 5U;

    const auto result = aead_.DecryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                ConstSpan{aad_.data(), aad_.size()},
                                                ConstSpan{input_.data(), input_.size()},
                                                ConstSpan{tag_.data(), tag_.size()},
                                                MutableSpan{output_.data(), output_.size()});

    EXPECT_EQ(ErrorOf(result), Code(kAcquireError));
    EXPECT_TRUE(connection_->requests.empty());
    EXPECT_EQ(output_, Bytes(input_.size(), kCallerFill));
}

// ---------------------------------------------------------------------------
// Malformed success replies
// ---------------------------------------------------------------------------

/// An authentic verdict with an unreadable byte count must not be reported as success.
TEST_F(AeadContextImplTest, DecryptSingleShotWithMistypedByteCountIsAnErrorNotTrue)
{
    Reply({std::uint32_t{20U}, true});

    const auto authentic = aead_.DecryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                   ConstSpan{aad_.data(), aad_.size()},
                                                   ConstSpan{input_.data(), input_.size()},
                                                   ConstSpan{tag_.data(), tag_.size()},
                                                   MutableSpan{output_.data(), output_.size()});

    EXPECT_EQ(ErrorOf(authentic), Code(CryptoErrorCode::kInternalError));
    EXPECT_EQ(output_, Bytes(output_.size(), kCallerFill));
}

TEST_F(AeadContextImplTest, EncryptSingleShotWithoutTagCountIsAnError)
{
    Reply({std::uint64_t{input_.size()}});

    const auto written = aead_.EncryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                 ConstSpan{aad_.data(), aad_.size()},
                                                 ConstSpan{input_.data(), input_.size()},
                                                 MutableSpan{output_.data(), output_.size()},
                                                 MutableSpan{tag_out_.data(), tag_out_.size()});

    EXPECT_EQ(ErrorOf(written), Code(CryptoErrorCode::kInternalError));
}

TEST_F(AeadContextImplTest, FinalizeWithEmptyReplyIsAnError)
{
    Reply({});

    const auto written = aead_.Finalize(MutableSpan{}, MutableSpan{tag_out_.data(), tag_out_.size()});

    EXPECT_EQ(ErrorOf(written), Code(CryptoErrorCode::kInternalError));
    EXPECT_EQ(tag_out_, Bytes(kTagSize, kCallerFill));
}

// ---------------------------------------------------------------------------
// Empty output for a non-empty payload
// ---------------------------------------------------------------------------

/// The client sends the empty placeholder unchanged.
/// The daemon refuses it and the caller sees kInsufficientBufferSize.
TEST_F(AeadContextImplTest, UpdateWithEmptyOutputForNonEmptyInputReachesCallerAsInsufficientBuffer)
{
    ReplyError(CryptoErrorCode::kInsufficientBufferSize);

    const auto result = aead_.Update(ConstSpan{input_.data(), input_.size()}, MutableSpan{});

    EXPECT_EQ(ErrorOf(result), Code(CryptoErrorCode::kInsufficientBufferSize));
    const auto* const sent = SentOperation(aead_ops::AEAD_UPDATE);
    ASSERT_NE(sent, nullptr);
    ASSERT_EQ(sent->parameters.size(), 2U);
    EXPECT_EQ(InBandAt(*sent, 0U), input_);
    EXPECT_TRUE(InBandAt(*sent, 1U).empty());
}

// ---------------------------------------------------------------------------
// Reply for a zero-length output
// ---------------------------------------------------------------------------

/// An empty data buffer at the output index means the daemon wrote nothing.
TEST_F(AeadContextImplTest, UpdateWithEmptyOutputAcceptsEmptyDataReply)
{
    Reply({common::OwnedBuffer{}});

    const auto written = aead_.Update(ConstSpan{}, MutableSpan{});

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), 0U);
}

/// A daemon that reports bytes for a zero-length output did not honour it.
TEST_F(AeadContextImplTest, UpdateWithEmptyOutputRefusesNonZeroCount)
{
    Reply({std::uint64_t{1U}});

    const auto written = aead_.Update(ConstSpan{}, MutableSpan{});

    EXPECT_EQ(ErrorOf(written), Code(CryptoErrorCode::kInsufficientBufferSize));
}

TEST_F(AeadContextImplTest, UpdateWithEmptyOutputRefusesReturnedData)
{
    Reply({common::OwnedBuffer{Bytes{0x01U}}});

    const auto written = aead_.Update(ConstSpan{}, MutableSpan{});

    EXPECT_EQ(ErrorOf(written), Code(CryptoErrorCode::kInsufficientBufferSize));
}

TEST_F(AeadContextImplTest, UpdateWithEmptyOutputAndNoReplyParameterIsAnInternalError)
{
    Reply({});

    const auto written = aead_.Update(ConstSpan{}, MutableSpan{});

    EXPECT_EQ(ErrorOf(written), Code(CryptoErrorCode::kInternalError));
}

/// The zero-length ciphertext is read at index 0 after the tag at index 1, so both indices are honoured.
TEST_F(AeadContextImplTest, EncryptSingleShotOfEmptyPlaintextRefusesNonZeroCiphertextCount)
{
    Reply({std::uint64_t{1U}, std::uint64_t{kTagSize}});

    const auto written = aead_.EncryptSingleShot(ConstSpan{nonce_.data(), nonce_.size()},
                                                 ConstSpan{},
                                                 ConstSpan{},
                                                 MutableSpan{},
                                                 MutableSpan{tag_out_.data(), tag_out_.size()});

    EXPECT_EQ(ErrorOf(written), Code(CryptoErrorCode::kInsufficientBufferSize));
}

// ---------------------------------------------------------------------------
// GetTagSize
// ---------------------------------------------------------------------------

/// The tag length is the daemon's answer, so a value other than 16 shows that no constant stands in for it.
TEST_F(AeadContextImplTest, GetTagSizeSendsTagSizeQueryAndReturnsTheDaemonsValue)
{
    constexpr std::uint64_t kDaemonTagSize = 12U;
    Reply({kDaemonTagSize});

    const auto tag_size = aead_.GetTagSize();

    EXPECT_EQ(tag_size, kDaemonTagSize);
    const auto* const sent = SentOperation(aead_ops::AEAD_GET_TAG_SIZE);
    ASSERT_NE(sent, nullptr);
    EXPECT_TRUE(sent->parameters.empty());
}

TEST_F(AeadContextImplTest, GetTagSizeReturnsZeroWhenTheDaemonRefuses)
{
    ReplyError(CryptoErrorCode::kInvalidOperation);

    EXPECT_EQ(aead_.GetTagSize(), 0U);
    EXPECT_EQ(connection_->requests.size(), 1U);
}

TEST_F(AeadContextImplTest, GetTagSizeReturnsZeroOnTransportError)
{
    connection_->replies.push_back({proto::OPERATION_RESULT_SUCCESS, {}, CryptoErrorCode::kConnectionFailed});

    EXPECT_EQ(aead_.GetTagSize(), 0U);
}

TEST_F(AeadContextImplTest, GetTagSizeReturnsZeroWhenTheReplyHasNoParameter)
{
    Reply({});

    EXPECT_EQ(aead_.GetTagSize(), 0U);
}

TEST_F(AeadContextImplTest, GetTagSizeReturnsZeroWhenTheParameterIsNotUint64)
{
    Reply({std::uint32_t{16U}});

    EXPECT_EQ(aead_.GetTagSize(), 0U);
}

/// Closing the daemon-side context, which owns the key binding, is the destructor's job.
class AeadContextImplLifetimeTest : public ::testing::Test
{
  protected:
    /// The data node ids of the CTX_CLOSE requests sent so far.
    std::vector<std::uint64_t> ClosedContexts() const
    {
        const auto close = ::score::crypto::daemon::mediator::operations::CloseContext();
        std::vector<std::uint64_t> closed;
        for (const auto& request : connection_->requests)
        {
            for (const auto& operation : request.operations)
            {
                if ((operation.operationId.operationActor == close.operationActor) &&
                    (operation.operationId.operationAction == close.operationAction))
                {
                    closed.push_back(request.data_node_id);
                }
            }
        }
        return closed;
    }

    std::shared_ptr<FakeConnection> connection_{std::make_shared<FakeConnection>()};
    std::shared_ptr<FakeTranscoder> transcoder_{std::make_shared<FakeTranscoder>()};
};

TEST_F(AeadContextImplLifetimeTest, DestructorClosesTheDaemonContext)
{
    {
        AeadContextImpl aead{connection_, kContextId, "AES-256-GCM", transcoder_};
        EXPECT_TRUE(connection_->requests.empty());
    }

    ASSERT_EQ(connection_->requests.size(), 1U);
    EXPECT_EQ(ClosedContexts(), (std::vector<std::uint64_t>{kContextId}));
}

TEST_F(AeadContextImplLifetimeTest, MovedFromContextSendsNothing)
{
    {
        AeadContextImpl source{connection_, kContextId, "AES-256-GCM", transcoder_};
        AeadContextImpl target{std::move(source)};
        EXPECT_TRUE(connection_->requests.empty());
    }

    EXPECT_EQ(ClosedContexts(), (std::vector<std::uint64_t>{kContextId}));
}

TEST_F(AeadContextImplLifetimeTest, MoveAssignmentClosesTheReplacedContext)
{
    constexpr std::uint64_t kOtherContextId = 43U;
    {
        AeadContextImpl source{connection_, kContextId, "AES-256-GCM", transcoder_};
        AeadContextImpl target{connection_, kOtherContextId, "AES-256-GCM", transcoder_};

        target = std::move(source);

        EXPECT_EQ(ClosedContexts(), (std::vector<std::uint64_t>{kOtherContextId}));
    }

    EXPECT_EQ(ClosedContexts(), (std::vector<std::uint64_t>{kOtherContextId, kContextId}));
}

}  // namespace
}  // namespace score::crypto
