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

#include "score/crypto/contexts/src/aead_context_impl.hpp"

#include "score/crypto/common/error_domain.hpp"
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/mediator/mediator_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/aead_handler_operations.hpp"

#include "score/mw/log/logging.h"

#include <string>
#include <string_view>
#include <utility>

namespace score
{

namespace crypto
{

namespace
{
namespace proto = ::score::crypto::daemon::control_plane::protocol;
namespace actors = ::score::crypto::daemon::common::actors;
namespace aead_ops = ::score::crypto::daemon::provider::handler::aead_handler_operations;

constexpr std::string_view kLogPrefix = "[API][AeadContextImpl] ERROR: ";

/// One AEAD request: the action it names and the builder its parameters go into.
struct Request
{
    explicit Request(const aead_ops::OperationAction op) : action{op}
    {
        builder.operation({actors::OP_ACTOR_AEAD_HANDLER, op});
    }

    aead_ops::OperationAction action;
    proto::OperationRequestBuilder builder;
};

/// The reply to one request and the validator reading it.
/// The validator refers into the reply.
struct Exchange
{
    aead_ops::OperationAction action{};
    Expected<proto::ControlResponse, CryptoErrorCode> response{make_unexpected(CryptoErrorCode::kInternalError)};
    std::optional<proto::ControlResponseValidator> validator;
};

/// Builds, sends and validates one AEAD operation.
score::Result<std::monostate> Send(score::crypto::api::control_plane::IConnection& connection,
                                   proto::DataNodeId context_id,
                                   std::chrono::milliseconds timeout,
                                   Request& request,
                                   Exchange& exchange)
{
    exchange.action = request.action;
    auto operations = request.builder.build();
    if (!operations.has_value())
    {
        return score::Result<std::monostate>{
            score::unexpect,
            MakeError(CryptoErrorCode::kOperationFailed,
                      "Failed to build AEAD request for action " + std::to_string(request.action))};
    }

    proto::ControlRequest control{};
    control.operations = operations.value();
    control.data_node_id = context_id;
    exchange.response = connection.SendRequest(control, timeout);

    exchange.validator.emplace(proto::ControlResponseValidator::FromResult(exchange.response));
    exchange.validator->expectOperation({actors::OP_ACTOR_AEAD_HANDLER, exchange.action}).expectSuccess();
    if (!exchange.validator->isValid())
    {
        return score::Result<std::monostate>{
            score::unexpect,
            MakeError(exchange.validator->getOperationError().value_or(CryptoErrorCode::kOperationFailed),
                      exchange.validator->getError())};
    }
    return std::monostate{};
}

/// Acquires and appends an input slot. The returned token keeps a pool slot reserved until the daemon has read it.
score::crypto::Expected<TranscoderSpan, score::result::Error> AppendInput(IBufferTranscoder& transcoder,
                                                                          proto::OperationRequestBuilder& builder,
                                                                          score::cpp::span<const uint8_t> input)
{
    auto tspan = transcoder.Acquire(input);
    if (tspan.has_value())
    {
        transcoder.AppendInputBuffer(builder, tspan.value());
    }
    return tspan;
}

/// Acquires and appends an output slot.
/// A zero-length output bypasses the transcoder: the pool cannot allocate an empty slot, and an AES-GCM message may
/// have no payload. It travels as an empty in-band buffer, so later parameters keep their indices.
score::crypto::Expected<TranscoderSpan, score::result::Error> AppendOutput(IBufferTranscoder& transcoder,
                                                                           proto::OperationRequestBuilder& builder,
                                                                           score::cpp::span<uint8_t> output)
{
    if (output.empty())
    {
        TranscoderSpan tspan;
        tspan.set_kind(TranscoderSpan::Kind::kInBand);
        tspan.set_caller_span(output);
        builder.with_in_data_buffer(score::cpp::span<const uint8_t>{});
        return tspan;
    }
    auto tspan = transcoder.Acquire(output, /*is_output=*/true);
    if (tspan.has_value())
    {
        transcoder.AppendOutputBuffer(builder, tspan.value());
    }
    return tspan;
}

/// Reads back the output that AppendOutput() appended as response parameter @p index.
/// A zero-length output reads 0 for a zero count or no data, and kInsufficientBufferSize for anything the daemon wrote.
score::Result<std::size_t> ExtractOutput(IBufferTranscoder& transcoder,
                                         TranscoderSpan& tspan,
                                         proto::ControlResponseValidator& validator,
                                         std::size_t index)
{
    if (!tspan.caller_span().empty())
    {
        return transcoder.ExtractOutputBuffer(tspan, validator, index);
    }
    // isParameterOfType leaves the validator usable. A mismatched getParameterAt would invalidate it.
    const auto is_count = validator.isParameterOfType<uint64_t>(0, index);
    const auto is_data = validator.isParameterOfType<proto::DataBufferReturn>(0, index);
    if (!is_count.has_value() || !is_data.has_value())
    {
        return score::Result<std::size_t>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInternalError, "Response has no parameter at the output index")};
    }
    const bool has_count = is_count.value() && (validator.getParameterAt<uint64_t>(0, index).value() != 0U);
    const bool has_data =
        is_data.value() && !validator.getParameterAt<proto::DataBufferReturn>(0, index).value().empty();
    if (has_count || has_data)
    {
        return score::Result<std::size_t>{
            score::unexpect, MakeError(CryptoErrorCode::kInsufficientBufferSize, "Output buffer too small")};
    }
    return std::size_t{0U};
}

/// Reads response parameter @p index as a T.
template <typename T>
score::Result<T> ParameterAt(Exchange& exchange, std::size_t index)
{
    auto value = exchange.validator->getParameterAt<T>(0, index);
    if (!value.has_value())
    {
        return score::Result<T>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInternalError,
                      "AEAD reply to action " + std::to_string(exchange.action) + " has an invalid parameter")};
    }
    return value.value();
}

}  // namespace

AeadContextImpl::AeadContextImpl(std::shared_ptr<score::crypto::api::control_plane::IConnection> connection,
                                 uint64_t context_id,
                                 AlgorithmId algorithm,
                                 std::shared_ptr<IBufferTranscoder> transcoder,
                                 std::chrono::milliseconds operation_timeout)
    : m_connection(std::move(connection)),
      m_context_id(context_id),
      m_algorithm(std::move(algorithm)),
      m_transcoder(std::move(transcoder)),
      m_operation_timeout(operation_timeout)
{
}

AeadContextImpl::AeadContextImpl(AeadContextImpl&& other) noexcept
    : m_connection(std::move(other.m_connection)),
      m_context_id(std::exchange(other.m_context_id, 0)),
      m_algorithm(std::move(other.m_algorithm)),
      m_transcoder(std::move(other.m_transcoder)),
      m_operation_timeout(other.m_operation_timeout)
{
}

AeadContextImpl& AeadContextImpl::operator=(AeadContextImpl&& other) noexcept
{
    if (this != &other)
    {
        CloseContext();
        m_connection = std::move(other.m_connection);
        m_context_id = std::exchange(other.m_context_id, 0);
        m_algorithm = std::move(other.m_algorithm);
        m_transcoder = std::move(other.m_transcoder);
        m_operation_timeout = other.m_operation_timeout;
    }
    return *this;
}

AeadContextImpl::~AeadContextImpl()
{
    CloseContext();
}

void AeadContextImpl::CloseContext() noexcept
{
    if (m_context_id == 0)
    {
        return;  // moved-from instance — nothing to close
    }
    if (!m_connection)
    {
        score::mw::log::LogError() << kLogPrefix << "Connection is not initialized during destruction";
        return;
    }

    auto request = proto::ControlRequestBuilder()
                       .forDataNodeId(m_context_id)
                       .operation(score::crypto::daemon::mediator::operations::CloseContext())
                       .build();
    if (!request.has_value())
    {
        score::mw::log::LogError() << kLogPrefix << "Failed to build CTX_CLOSE request during destruction";
        return;
    }

    auto response = m_connection->SendRequest(request.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(response);
    validator.expectOperation(score::crypto::daemon::mediator::operations::CloseContext()).expectSuccess();
    if (!validator.isValid())
    {
        score::mw::log::LogError() << kLogPrefix << "CTX_CLOSE response validation failed: " << validator.getError();
    }
}

score::Result<std::monostate> AeadContextImpl::Init(std::optional<score::cpp::span<const uint8_t>> iv)
{
    if (!iv.has_value())
    {
        return score::Result<std::monostate>{
            score::unexpect, MakeError(CryptoErrorCode::kUnsupportedOperation, "AEAD Init requires a nonce")};
    }

    Request request{aead_ops::AEAD_INIT};
    auto nonce = AppendInput(*m_transcoder, request.builder, iv.value());
    if (!nonce.has_value())
    {
        return score::Result<std::monostate>{score::unexpect, nonce.error()};
    }

    Exchange exchange;
    return Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
}

score::Result<std::monostate> AeadContextImpl::UpdateAad(score::cpp::span<const uint8_t> aad)
{
    Request request{aead_ops::AEAD_UPDATE_AAD};
    auto aad_tspan = AppendInput(*m_transcoder, request.builder, aad);
    if (!aad_tspan.has_value())
    {
        return score::Result<std::monostate>{score::unexpect, aad_tspan.error()};
    }

    Exchange exchange;
    return Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
}

score::Result<std::size_t> AeadContextImpl::Update(score::cpp::span<const uint8_t> input,
                                                   score::cpp::span<uint8_t> output)
{
    Request request{aead_ops::AEAD_UPDATE};
    auto input_tspan = AppendInput(*m_transcoder, request.builder, input);
    if (!input_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, input_tspan.error()};
    }
    auto output_tspan = AppendOutput(*m_transcoder, request.builder, output);
    if (!output_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, output_tspan.error()};
    }

    Exchange exchange;
    auto sent = Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
    if (!sent.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, sent.error()};
    }
    return ExtractOutput(*m_transcoder, output_tspan.value(), exchange.validator.value(), 0U);
}

score::Result<std::size_t> AeadContextImpl::Finalize(score::cpp::span<uint8_t> /*output*/,
                                                     score::cpp::span<uint8_t> tag_out)
{
    // AES-GCM finalization writes no payload, so only the tag travels.
    Request request{aead_ops::AEAD_FINALIZE};
    auto tag_tspan = AppendOutput(*m_transcoder, request.builder, tag_out);
    if (!tag_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, tag_tspan.error()};
    }

    Exchange exchange;
    auto sent = Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
    if (!sent.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, sent.error()};
    }
    auto tag_written = ExtractOutput(*m_transcoder, tag_tspan.value(), exchange.validator.value(), 0U);
    if (!tag_written.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, tag_written.error()};
    }
    return std::size_t{0U};
}

score::Result<bool> AeadContextImpl::VerifyAndFinalize(score::cpp::span<uint8_t> /*output*/,
                                                       score::cpp::span<const uint8_t> tag_in)
{
    Request request{aead_ops::AEAD_VERIFY_FINALIZE};
    auto tag_tspan = AppendInput(*m_transcoder, request.builder, tag_in);
    if (!tag_tspan.has_value())
    {
        return score::Result<bool>{score::unexpect, tag_tspan.error()};
    }

    Exchange exchange;
    auto sent = Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
    if (!sent.has_value())
    {
        return score::Result<bool>{score::unexpect, sent.error()};
    }
    return ParameterAt<bool>(exchange, 0U);
}

score::Result<std::size_t> AeadContextImpl::EncryptSingleShot(score::cpp::span<const uint8_t> nonce,
                                                              score::cpp::span<const uint8_t> aad,
                                                              score::cpp::span<const uint8_t> plaintext,
                                                              score::cpp::span<uint8_t> ciphertext_out,
                                                              score::cpp::span<uint8_t> tag_out)
{
    Request request{aead_ops::AEAD_ENCRYPT_SS};

    auto nonce_tspan = AppendInput(*m_transcoder, request.builder, nonce);
    if (!nonce_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, nonce_tspan.error()};
    }
    auto aad_tspan = AppendInput(*m_transcoder, request.builder, aad);
    if (!aad_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, aad_tspan.error()};
    }
    auto plaintext_tspan = AppendInput(*m_transcoder, request.builder, plaintext);
    if (!plaintext_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, plaintext_tspan.error()};
    }
    auto ciphertext_tspan = AppendOutput(*m_transcoder, request.builder, ciphertext_out);
    if (!ciphertext_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, ciphertext_tspan.error()};
    }
    auto tag_tspan = AppendOutput(*m_transcoder, request.builder, tag_out);
    if (!tag_tspan.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, tag_tspan.error()};
    }

    Exchange exchange;
    auto sent = Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
    if (!sent.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, sent.error()};
    }
    auto tag_written = ExtractOutput(*m_transcoder, tag_tspan.value(), exchange.validator.value(), 1U);
    if (!tag_written.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, tag_written.error()};
    }
    return ExtractOutput(*m_transcoder, ciphertext_tspan.value(), exchange.validator.value(), 0U);
}

score::Result<bool> AeadContextImpl::DecryptSingleShot(score::cpp::span<const uint8_t> nonce,
                                                       score::cpp::span<const uint8_t> aad,
                                                       score::cpp::span<const uint8_t> ciphertext,
                                                       score::cpp::span<const uint8_t> tag_in,
                                                       score::cpp::span<uint8_t> plaintext_out)
{
    Request request{aead_ops::AEAD_DECRYPT_SS};

    auto nonce_tspan = AppendInput(*m_transcoder, request.builder, nonce);
    if (!nonce_tspan.has_value())
    {
        return score::Result<bool>{score::unexpect, nonce_tspan.error()};
    }
    auto aad_tspan = AppendInput(*m_transcoder, request.builder, aad);
    if (!aad_tspan.has_value())
    {
        return score::Result<bool>{score::unexpect, aad_tspan.error()};
    }
    auto ciphertext_tspan = AppendInput(*m_transcoder, request.builder, ciphertext);
    if (!ciphertext_tspan.has_value())
    {
        return score::Result<bool>{score::unexpect, ciphertext_tspan.error()};
    }
    auto tag_tspan = AppendInput(*m_transcoder, request.builder, tag_in);
    if (!tag_tspan.has_value())
    {
        return score::Result<bool>{score::unexpect, tag_tspan.error()};
    }
    auto plaintext_tspan = AppendOutput(*m_transcoder, request.builder, plaintext_out);
    if (!plaintext_tspan.has_value())
    {
        return score::Result<bool>{score::unexpect, plaintext_tspan.error()};
    }

    Exchange exchange;
    auto sent = Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
    if (!sent.has_value())
    {
        return score::Result<bool>{score::unexpect, sent.error()};
    }
    auto authentic = ParameterAt<bool>(exchange, 1U);
    if (!authentic.has_value() || !authentic.value())
    {
        // Nothing is copied out of a pool slot for a message that failed authentication.
        return authentic;
    }
    auto written = ExtractOutput(*m_transcoder, plaintext_tspan.value(), exchange.validator.value(), 0U);
    if (!written.has_value())
    {
        return score::Result<bool>{score::unexpect, written.error()};
    }
    return true;
}

score::Result<std::monostate> AeadContextImpl::Reset()
{
    Request request{aead_ops::AEAD_RESET};
    Exchange exchange;
    return Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
}

std::size_t AeadContextImpl::GetTagSize() const noexcept
{
    Request request{aead_ops::AEAD_GET_TAG_SIZE};
    Exchange exchange;
    auto sent = Send(*m_connection, m_context_id, m_operation_timeout, request, exchange);
    if (!sent.has_value())
    {
        score::mw::log::LogError() << kLogPrefix << "Tag size request failed";
        return 0U;
    }
    auto size = ParameterAt<std::uint64_t>(exchange, 0U);
    if (!size.has_value())
    {
        score::mw::log::LogError() << kLogPrefix << "Tag size reply has no tag length";
        return 0U;
    }
    return static_cast<std::size_t>(size.value());
}

}  // namespace crypto

}  // namespace score
