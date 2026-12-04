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

#include "score/crypto/src/ipc/protocol/flatbuffer_codec.h"

#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/ipc/protocol/control_generated.h"
#include "score/crypto/src/ipc/protocol/protocol_config.h"
#include "score/crypto/types/distinguished_name.hpp"

#include <gtest/gtest.h>

#include <flatbuffers/flatbuffers.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace score::crypto::ipc::protocol::test
{
namespace
{
namespace protocol = daemon::control_plane::protocol;
namespace common = daemon::common;
namespace flatbuffer_protocol = score::crypto::ipc::control;
const FlatBufferCodec flatbuffer_codec{};
const IControlCodec& codec{flatbuffer_codec};

static_assert(!std::is_constructible_v<common::RequestParameter, score::crypto::DistinguishedName>);
using FinalResponseParameter =
    std::variant_alternative_t<std::variant_size_v<common::ResponseParameter> - 1U, common::ResponseParameter>;
static_assert(std::is_same_v<FinalResponseParameter, score::crypto::DistinguishedName>);

TEST(FlatBufferCodecTest, ExistingParameterDiscriminantsRemainStable)
{
    using Parameter = flatbuffer_protocol::OperationParameter;
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::NONE), 0U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::NoParam), 1U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::ValueBool), 2U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::ValueUint8), 3U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::ValueUint16), 4U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::ValueUint32), 5U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::ValueUint64), 6U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::DataBufferInBand), 7U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::String), 8U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::DataShm), 9U);
    EXPECT_EQ(static_cast<std::uint8_t>(Parameter::DistinguishedName), 10U);
}

score::crypto::DistinguishedName MakeCompactDistinguishedName()
{
    score::crypto::DistinguishedName name;
    name.rdns.push_back({score::crypto::DistinguishedNameAttribute{
        std::string{distinguished_name_oids::kCommonName}, std::string{"x"}, {0x0CU, 0x01U, 0x78U}}});
    return name;
}

protocol::ControlResponse MakeDistinguishedNameResponse(score::crypto::DistinguishedName name)
{
    protocol::ControlResponse response{};
    response.request_id = 91U;
    response.operations.push_back(protocol::SingleOperationResponse{
        protocol::OperationIdentifier{4U, 5U}, protocol::OPERATION_RESULT_SUCCESS, {std::move(name)}});
    return response;
}

std::vector<std::uint8_t> FinishDistinguishedNameMessage(
    flatbuffers::FlatBufferBuilder& builder,
    const flatbuffers::Offset<flatbuffer_protocol::DistinguishedName> name,
    const bool as_request = false)
{
    const auto types = builder.CreateVector(std::vector<flatbuffer_protocol::OperationParameter>{
        flatbuffer_protocol::OperationParameter::DistinguishedName});
    const auto values = builder.CreateVector(std::vector<flatbuffers::Offset<void>>{name.Union()});
    const auto identifier = flatbuffer_protocol::CreateOperationIdentifier(builder, 4U, 5U);
    if (as_request)
    {
        const auto operation = flatbuffer_protocol::CreateSingleOperationRequest(builder, identifier, types, values);
        const auto operations = builder.CreateVector({operation});
        const auto policy = flatbuffer_protocol::CreateExecutionPolicy(builder);
        const auto metadata = flatbuffer_protocol::CreateControlRequestMetaData(builder, 91U, 0U, policy, 0U, 100U);
        builder.FinishSizePrefixed(flatbuffer_protocol::CreateControlRequest(builder, metadata, operations),
                                   flatbuffer_protocol::ControlRequestIdentifier());
    }
    else
    {
        const auto result = flatbuffer_protocol::CreateOperationResult(builder, 0U);
        const auto operation =
            flatbuffer_protocol::CreateSingleOperationResponse(builder, identifier, result, types, values);
        const auto operations = builder.CreateVector({operation});
        builder.FinishSizePrefixed(flatbuffer_protocol::CreateControlResponse(builder, 91U, operations),
                                   flatbuffer_protocol::ControlRequestIdentifier());
    }
    return {builder.GetBufferPointer(), builder.GetBufferPointer() + builder.GetSize()};
}

enum class InvalidDistinguishedNameField
{
    MissingRdns,
    MissingAttributes,
    EmptyRdn,
    MissingOid,
    EmptyOid,
    MissingDer,
    EmptyDer,
};

std::vector<std::uint8_t> BuildMalformedDistinguishedNameResponse(const InvalidDistinguishedNameField field)
{
    flatbuffers::FlatBufferBuilder builder;
    if (field == InvalidDistinguishedNameField::MissingRdns)
    {
        return FinishDistinguishedNameMessage(builder, flatbuffer_protocol::CreateDistinguishedName(builder, {}));
    }
    flatbuffers::Offset<flatbuffers::String> oid{};
    if (field != InvalidDistinguishedNameField::MissingOid)
    {
        oid = builder.CreateString(field == InvalidDistinguishedNameField::EmptyOid ? "" : "2.5.4.3");
    }
    flatbuffers::Offset<flatbuffers::Vector<std::uint8_t>> der{};
    if (field != InvalidDistinguishedNameField::MissingDer)
    {
        const std::vector<std::uint8_t> value = field == InvalidDistinguishedNameField::EmptyDer
                                                    ? std::vector<std::uint8_t>{}
                                                    : std::vector<std::uint8_t>{0x05U, 0x00U};
        der = builder.CreateVector(value);
    }
    const auto attribute = flatbuffer_protocol::CreateDistinguishedNameAttribute(builder, oid, {}, der);
    flatbuffers::Offset<flatbuffers::Vector<flatbuffers::Offset<flatbuffer_protocol::DistinguishedNameAttribute>>>
        attributes{};
    if (field != InvalidDistinguishedNameField::MissingAttributes)
    {
        std::vector<flatbuffers::Offset<flatbuffer_protocol::DistinguishedNameAttribute>> entries;
        if (field != InvalidDistinguishedNameField::EmptyRdn)
        {
            entries.push_back(attribute);
        }
        attributes = builder.CreateVector(entries);
    }
    const auto rdn = flatbuffer_protocol::CreateRelativeDistinguishedName(builder, attributes);
    const auto rdns = builder.CreateVector({rdn});
    return FinishDistinguishedNameMessage(builder, flatbuffer_protocol::CreateDistinguishedName(builder, rdns));
}

TEST(FlatBufferCodecTest, DistinguishedNameResponseRoundTripsAllKnownAndPrivateOids)
{
    const std::array<std::string_view, 10U> oids{distinguished_name_oids::kCommonName,
                                                 distinguished_name_oids::kOrganization,
                                                 distinguished_name_oids::kOrganizationalUnit,
                                                 distinguished_name_oids::kCountry,
                                                 distinguished_name_oids::kStateOrProvince,
                                                 distinguished_name_oids::kLocality,
                                                 distinguished_name_oids::kSerialNumber,
                                                 distinguished_name_oids::kInitials,
                                                 distinguished_name_oids::kGivenName,
                                                 distinguished_name_oids::kTitle};
    score::crypto::DistinguishedName name;
    for (const auto oid : oids)
    {
        name.rdns.push_back(
            {score::crypto::DistinguishedNameAttribute{std::string{oid}, std::string{"x"}, {0x0CU, 0x01U, 0x78U}}});
    }
    const auto repeated = name.rdns.front().front();
    name.rdns.push_back(
        {repeated,
         score::crypto::DistinguishedNameAttribute{
             "1.3.6.1.4.1.55555.12345678901234567890", std::nullopt, {0x04U, 0x03U, 0x00U, 0xFFU, 0x00U}}});
    name.rdns.push_back({repeated});
    const auto response = MakeDistinguishedNameResponse(name);
    const auto serialized = codec.SerializeResponse(response);
    ASSERT_TRUE(serialized.has_value());
    EXPECT_LE(serialized.value().size(), protocol_config::kMaxSerializedResponseBytes);
    const auto& bytes = serialized.value();
    protocol::ControlResponse decoded{};
    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    ASSERT_EQ(decoded.operations.front().parameters.size(), 1U);
    ASSERT_TRUE(
        std::holds_alternative<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()));
    const auto& decoded_name =
        std::get<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front());
    EXPECT_EQ(decoded_name, name);
    ASSERT_EQ(decoded_name.rdns.size(), 12U);
    EXPECT_EQ(decoded_name.rdns[10U].size(), 2U);
    EXPECT_EQ(decoded_name.GetValues(distinguished_name_oids::kCommonName).size(), 3U);
}

TEST(FlatBufferCodecTest, DistinguishedNamePreservesOptionalTextAndExactBinaryValues)
{
    auto name = MakeCompactDistinguishedName();
    name.rdns.front().clear();
    name.rdns.front().push_back(score::crypto::DistinguishedNameAttribute{
        "1.3.6.1.4.1.55555.1", std::nullopt, {0x04U, 0x03U, 0x00U, 0xFFU, 0x00U}});
    name.rdns.front().push_back(score::crypto::DistinguishedNameAttribute{"2.5.4.3", std::string{}, {0x0CU, 0x00U}});
    name.rdns.front().push_back(score::crypto::DistinguishedNameAttribute{
        "2.5.4.3", std::string{"\xC3\xA9\0z", 4U}, {0x0CU, 0x04U, 0xC3U, 0xA9U, 0x00U, 0x7AU}});
    const auto serialized = codec.SerializeResponse(MakeDistinguishedNameResponse(name));
    ASSERT_TRUE(serialized.has_value());
    const auto& bytes = serialized.value();
    const auto* wire = flatbuffers::GetSizePrefixedRoot<flatbuffer_protocol::ControlResponse>(bytes.data());
    const auto* wire_name =
        static_cast<const flatbuffer_protocol::DistinguishedName*>(wire->operations()->Get(0U)->parameter()->Get(0U));
    const auto* attributes = wire_name->rdns()->Get(0U)->attributes();
    EXPECT_EQ(attributes->Get(0U)->utf8_value(), nullptr);
    ASSERT_NE(attributes->Get(1U)->utf8_value(), nullptr);
    EXPECT_EQ(attributes->Get(1U)->utf8_value()->size(), 0U);
    EXPECT_EQ(attributes->Get(2U)->utf8_value()->size(), 4U);
    protocol::ControlResponse decoded{};
    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    ASSERT_EQ(decoded.operations.front().parameters.size(), 1U);
    ASSERT_TRUE(
        std::holds_alternative<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()));
    EXPECT_EQ(std::get<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()), name);
}

TEST(FlatBufferCodecTest, DistinguishedNameOidTransportDoesNotNormalizeOrTruncate)
{
    auto name = MakeCompactDistinguishedName();
    auto& oid = name.rdns.front().front().oid;
    oid = "1.3.6.1.4.1.55555";
    oid.push_back('\0');
    oid += ".123456789012345678901234567890";
    const auto serialized = codec.SerializeResponse(MakeDistinguishedNameResponse(name));
    ASSERT_TRUE(serialized.has_value());
    const auto& bytes = serialized.value();
    protocol::ControlResponse decoded{};
    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    ASSERT_EQ(decoded.operations.front().parameters.size(), 1U);
    ASSERT_TRUE(
        std::holds_alternative<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()));
    EXPECT_EQ(std::get<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()), name);
}

TEST(FlatBufferCodecTest, AllowsEmptyDistinguishedNameResponse)
{
    const auto serialized = codec.SerializeResponse(MakeDistinguishedNameResponse(score::crypto::DistinguishedName{}));
    ASSERT_TRUE(serialized.has_value());
    const auto& bytes = serialized.value();
    protocol::ControlResponse decoded{};
    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    ASSERT_EQ(decoded.operations.front().parameters.size(), 1U);
    ASSERT_TRUE(
        std::holds_alternative<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()));
    EXPECT_TRUE(std::get<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()).rdns.empty());
}

class MalformedDistinguishedNameTest : public ::testing::TestWithParam<InvalidDistinguishedNameField>
{
};

TEST_P(MalformedDistinguishedNameTest, RejectsInvalidResponseFields)
{
    const auto bytes = BuildMalformedDistinguishedNameResponse(GetParam());
    // These are structurally valid FlatBuffers; DN semantics are checked by the codec.
    flatbuffers::Verifier verifier{bytes.data(), bytes.size()};
    ASSERT_TRUE(verifier.VerifySizePrefixedBuffer<flatbuffer_protocol::ControlResponse>(
        flatbuffer_protocol::ControlRequestIdentifier()));
    protocol::ControlResponse decoded{};
    const auto result =
        codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::crypto::CryptoErrorCode::kInvalidFormat);
}

INSTANTIATE_TEST_SUITE_P(RequiredFields,
                         MalformedDistinguishedNameTest,
                         ::testing::Values(InvalidDistinguishedNameField::MissingRdns,
                                           InvalidDistinguishedNameField::MissingAttributes,
                                           InvalidDistinguishedNameField::EmptyRdn,
                                           InvalidDistinguishedNameField::MissingOid,
                                           InvalidDistinguishedNameField::EmptyOid,
                                           InvalidDistinguishedNameField::MissingDer,
                                           InvalidDistinguishedNameField::EmptyDer));

TEST(FlatBufferCodecTest, RejectsInvalidDistinguishedNameDuringSerialization)
{
    score::crypto::DistinguishedName empty_rdn;
    empty_rdn.rdns.emplace_back();
    auto empty_oid = MakeCompactDistinguishedName();
    empty_oid.rdns.front().front().oid.clear();
    auto empty_der = MakeCompactDistinguishedName();
    empty_der.rdns.front().front().der_value.clear();
    const std::array<score::crypto::DistinguishedName, 3U> names{empty_rdn, empty_oid, empty_der};
    for (std::size_t index = 0U; index < names.size(); ++index)
    {
        SCOPED_TRACE(index);
        const auto serialized = codec.SerializeResponse(MakeDistinguishedNameResponse(names[index]));
        ASSERT_FALSE(serialized.has_value());
        EXPECT_EQ(serialized.error(), score::crypto::CryptoErrorCode::kInvalidFormat);
    }
}

TEST(FlatBufferCodecTest, RejectsDistinguishedNameWireRequest)
{
    for (const bool empty_name : {false, true})
    {
        SCOPED_TRACE(empty_name);
        flatbuffers::FlatBufferBuilder builder;
        std::vector<flatbuffers::Offset<flatbuffer_protocol::RelativeDistinguishedName>> rdns;
        if (!empty_name)
        {
            const auto oid = builder.CreateString("2.5.4.3");
            const auto der = builder.CreateVector(std::vector<std::uint8_t>{0x05U, 0x00U});
            const auto attribute = flatbuffer_protocol::CreateDistinguishedNameAttribute(builder, oid, {}, der);
            const auto attributes = builder.CreateVector({attribute});
            rdns.push_back(flatbuffer_protocol::CreateRelativeDistinguishedName(builder, attributes));
        }
        const auto encoded_rdns = builder.CreateVector(rdns);
        const auto name = flatbuffer_protocol::CreateDistinguishedName(builder, encoded_rdns);
        const auto bytes = FinishDistinguishedNameMessage(builder, name, true);
        flatbuffers::Verifier verifier{bytes.data(), bytes.size()};
        ASSERT_TRUE(flatbuffer_protocol::VerifySizePrefixedControlRequestBuffer(verifier));
        protocol::ControlRequest decoded{};
        const auto result =
            codec.DeserializeRequest(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), score::crypto::CryptoErrorCode::kInvalidFormat);
    }
}

TEST(FlatBufferCodecTest, DistinguishedNameDecodedStorageOutlivesInputAndOtherDecodes)
{
    auto expected = MakeCompactDistinguishedName();
    expected.rdns.front().front().utf8_value = std::string{"\xC3\xA9\0z", 4U};
    expected.rdns.front().front().der_value = {0x04U, 0x03U, 0x00U, 0xFFU, 0x00U};
    protocol::ControlResponse decoded{};
    {
        auto response = MakeDistinguishedNameResponse(expected);
        auto serialized = codec.SerializeResponse(response);
        ASSERT_TRUE(serialized.has_value());
        auto bytes = std::move(serialized.value());
        response.operations.clear();
        ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                        .has_value());
        std::fill(bytes.begin(), bytes.end(), 0U);
    }
    protocol::ControlResponse other_decoded{};
    const auto other_bytes = codec.SerializeResponse(MakeDistinguishedNameResponse(score::crypto::DistinguishedName{}));
    ASSERT_TRUE(other_bytes.has_value());
    ASSERT_TRUE(codec
                    .DeserializeResponse(
                        score::cpp::span<const std::uint8_t>{other_bytes.value().data(), other_bytes.value().size()},
                        other_decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    ASSERT_EQ(decoded.operations.front().parameters.size(), 1U);
    ASSERT_TRUE(
        std::holds_alternative<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()));
    EXPECT_EQ(std::get<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()), expected);
}

TEST(FlatBufferCodecTest, DistinguishedNameSerializationAccountsForNestedTableOverhead)
{
    const auto attribute = MakeCompactDistinguishedName().rdns.front().front();
    const auto attribute_content_size =
        attribute.oid.size() + attribute.utf8_value->size() + attribute.der_value.size();
    // Raw attribute content alone fits the frame; the nested table overhead must push it over the bound.
    const auto attribute_count = (protocol_config::kMaxSerializedResponseBytes - 1U) / attribute_content_size;
    score::crypto::DistinguishedName name;
    name.rdns.emplace_back(attribute_count, attribute);
    const auto content_size = attribute_count * attribute_content_size;
    ASSERT_LT(content_size, protocol_config::kMaxSerializedResponseBytes);
    const auto serialized = codec.SerializeResponse(MakeDistinguishedNameResponse(std::move(name)));
    ASSERT_FALSE(serialized.has_value());
    EXPECT_EQ(serialized.error(), score::crypto::CryptoErrorCode::kInsufficientBufferSize);
}

TEST(FlatBufferCodecTest, DistinguishedNameSerializationPreservesValuesUpToFrameBound)
{
    auto response = MakeDistinguishedNameResponse(MakeCompactDistinguishedName());
    auto& name = std::get<score::crypto::DistinguishedName>(response.operations.front().parameters.front());
    auto& text = name.rdns.front().front().utf8_value.value();
    text.clear();
    ASSERT_TRUE(codec.SerializeResponse(response).has_value());
    std::size_t last_accepted = 0U;
    std::size_t first_rejected = protocol_config::kMaxSerializedResponseBytes + 1U;
    // Find the actual bound without assuming FlatBuffers padding or vtable sizes.
    while (last_accepted + 1U < first_rejected)
    {
        const auto size = last_accepted + (first_rejected - last_accepted) / 2U;
        text.assign(size, 'x');
        const auto serialized = codec.SerializeResponse(response);
        if (serialized.has_value())
        {
            EXPECT_LE(serialized.value().size(), protocol_config::kMaxSerializedResponseBytes);
            last_accepted = size;
        }
        else
        {
            ASSERT_EQ(serialized.error(), score::crypto::CryptoErrorCode::kInsufficientBufferSize);
            first_rejected = size;
        }
    }
    EXPECT_GT(last_accepted, 0U);
    text.assign(last_accepted, 'x');
    const auto serialized = codec.SerializeResponse(response);
    ASSERT_TRUE(serialized.has_value());
    EXPECT_LE(serialized.value().size(), protocol_config::kMaxSerializedResponseBytes);
    const auto& bytes = serialized.value();
    protocol::ControlResponse decoded{};
    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    ASSERT_EQ(decoded.operations.front().parameters.size(), 1U);
    ASSERT_TRUE(
        std::holds_alternative<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()));
    EXPECT_EQ(std::get<score::crypto::DistinguishedName>(decoded.operations.front().parameters.front()), name);
    text.assign(first_rejected, 'x');
    const auto oversized = codec.SerializeResponse(response);
    ASSERT_FALSE(oversized.has_value());
    EXPECT_EQ(oversized.error(), score::crypto::CryptoErrorCode::kInsufficientBufferSize);
}

void SetFutureDeadline(protocol::ControlRequest& request)
{
    request.deadline = std::chrono::steady_clock::now() + std::chrono::minutes{5};
}

std::vector<std::uint8_t> BuildRequestWithMissingParameterVector()
{
    flatbuffers::FlatBufferBuilder builder{128U};
    const auto operation = flatbuffer_protocol::CreateSingleOperationRequest(
        builder,
        flatbuffer_protocol::CreateOperationIdentifier(builder, 1U, 1U),
        builder.CreateVector(
            std::vector<flatbuffer_protocol::OperationParameter>{flatbuffer_protocol::OperationParameter::NoParam}),
        {});
    const auto operations = builder.CreateVector({operation});
    const auto policy = flatbuffer_protocol::CreateExecutionPolicy(builder);
    const auto meta_data = flatbuffer_protocol::CreateControlRequestMetaData(builder, 1U, 0U, policy, 0U, 0U);
    builder.FinishSizePrefixed(flatbuffer_protocol::CreateControlRequest(builder, meta_data, operations),
                               flatbuffer_protocol::ControlRequestIdentifier());
    return {builder.GetBufferPointer(), builder.GetBufferPointer() + builder.GetSize()};
}

std::vector<std::uint8_t> BuildResponseWithMismatchedParameterVectors()
{
    flatbuffers::FlatBufferBuilder builder{128U};
    const auto operation = flatbuffer_protocol::CreateSingleOperationResponse(
        builder,
        flatbuffer_protocol::CreateOperationIdentifier(builder, 1U, 1U),
        flatbuffer_protocol::CreateOperationResult(builder, 0U),
        builder.CreateVector(
            std::vector<flatbuffer_protocol::OperationParameter>{flatbuffer_protocol::OperationParameter::NoParam}),
        builder.CreateVector(std::vector<flatbuffers::Offset<void>>{}));
    const auto operations = builder.CreateVector({operation});
    builder.FinishSizePrefixed(flatbuffer_protocol::CreateControlResponse(builder, 1U, operations),
                               flatbuffer_protocol::ControlRequestIdentifier());
    return {builder.GetBufferPointer(), builder.GetBufferPointer() + builder.GetSize()};
}

std::vector<std::uint8_t> BuildRequestWithoutOperations()
{
    flatbuffers::FlatBufferBuilder builder{128U};
    const auto policy = flatbuffer_protocol::CreateExecutionPolicy(builder);
    const auto meta_data = flatbuffer_protocol::CreateControlRequestMetaData(builder, 84U, 0U, policy, 0U, 0U);
    builder.FinishSizePrefixed(flatbuffer_protocol::CreateControlRequest(builder, meta_data, {}),
                               flatbuffer_protocol::ControlRequestIdentifier());
    return {builder.GetBufferPointer(), builder.GetBufferPointer() + builder.GetSize()};
}

TEST(FlatBufferCodecTest, EnvelopeErrorResponseRoundTrips)
{
    protocol::ControlResponse response{};
    response.request_id = 42U;
    response.operations.push_back(protocol::SingleOperationResponse{
        protocol::kEnvelopeErrorOperationIdentifier,
        static_cast<protocol::OperationResult>(score::crypto::CryptoErrorCode::kProviderBusy),
        {}});

    const auto serialized = codec.SerializeResponse(response);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();
    protocol::ControlResponse decoded{};

    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    EXPECT_EQ(decoded.request_id, response.request_id);
    EXPECT_TRUE(protocol::IsEnvelopeErrorResponse(decoded));
    ASSERT_EQ(decoded.operations.size(), 1U);
    EXPECT_EQ(decoded.operations.front().result,
              static_cast<protocol::OperationResult>(score::crypto::CryptoErrorCode::kProviderBusy));
}

TEST(FlatBufferCodecTest, EnvelopeOperationIdentifierIsPassedThrough)
{
    protocol::ControlResponse response{};
    response.request_id = 43U;
    response.operations.push_back(protocol::SingleOperationResponse{
        protocol::kEnvelopeErrorOperationIdentifier,
        static_cast<protocol::OperationResult>(score::crypto::CryptoErrorCode::kInternalError),
        {}});
    response.operations.push_back(protocol::SingleOperationResponse{
        protocol::OperationIdentifier{1U, 1U}, protocol::OPERATION_RESULT_SUCCESS, {}});

    const auto serialized = codec.SerializeResponse(response);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();
    protocol::ControlResponse decoded{};
    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 2U);
    EXPECT_TRUE(protocol::IsEnvelopeErrorOperation(decoded.operations.front().operationId));
}

TEST(FlatBufferCodecTest, AllowsEmptyOperationVector)
{
    protocol::ControlRequest request{};
    SetFutureDeadline(request);
    request.request_id = 24U;

    const auto serialized = codec.SerializeRequest(request);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();
    protocol::ControlRequest decoded{};

    ASSERT_TRUE(codec.DeserializeRequest(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    EXPECT_EQ(decoded.request_id, request.request_id);
    EXPECT_TRUE(decoded.operations.empty());
}

TEST(FlatBufferCodecTest, ZeroRequestIdPassesThroughCodec)
{
    protocol::ControlRequest request{};
    SetFutureDeadline(request);
    const auto serialized = codec.SerializeRequest(request);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();
    protocol::ControlRequest decoded{};
    ASSERT_TRUE(codec.DeserializeRequest(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    EXPECT_EQ(decoded.request_id, 0U);
    EXPECT_TRUE(
        codec.PeekRequestMetadata(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}).has_value());
}

TEST(FlatBufferCodecTest, ZeroResponseIdPassesThroughCodec)
{
    protocol::ControlResponse response{};
    const auto serialized = codec.SerializeResponse(response);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();

    protocol::ControlResponse decoded{};
    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    EXPECT_EQ(decoded.request_id, 0U);
}

TEST(FlatBufferCodecTest, RejectsOversizedResponseDuringSerialization)
{
    protocol::ControlResponse response{};
    protocol::OwnedBuffer oversized_value(protocol_config::kMaxSerializedResponseBytes + 1U, 0U);
    response.operations.push_back(protocol::SingleOperationResponse{
        protocol::OperationIdentifier{1U, 2U}, protocol::OPERATION_RESULT_SUCCESS, {std::move(oversized_value)}});

    const auto serialized = codec.SerializeResponse(response);
    ASSERT_FALSE(serialized.has_value());
    EXPECT_EQ(serialized.error(), score::crypto::CryptoErrorCode::kInsufficientBufferSize);
}

// Finds and records how many uint64 parameters one response frame carries; one more is refused.
TEST(FlatBufferCodecTest, Uint64ParameterCountIsBoundedByTheFrame)
{
    protocol::ControlResponse response{};
    response.request_id = 7U;
    response.operations.push_back(protocol::SingleOperationResponse{
        protocol::OperationIdentifier{1U, 2U}, protocol::OPERATION_RESULT_SUCCESS, {}});
    auto& parameters = response.operations.front().parameters;

    // Each parameter takes more than eight bytes on the wire, so the loop ends before this bound.
    constexpr std::size_t kParameterBound = protocol_config::kMaxSerializedResponseBytes / sizeof(std::uint64_t);
    std::size_t fitting_count = 0U;
    std::optional<score::crypto::CryptoErrorCode> refusal{};
    for (std::size_t count = 1U; count <= kParameterBound; ++count)
    {
        // Non-zero values, so that no field is omitted as a default.
        parameters.push_back(static_cast<std::uint64_t>(0x0100000000000000ULL + count));
        const auto serialized = codec.SerializeResponse(response);
        if (!serialized.has_value())
        {
            refusal = serialized.error();
            break;
        }
        fitting_count = count;
    }

    RecordProperty("MaxUint64ParametersPerResponse", static_cast<int>(fitting_count));
    ASSERT_GT(fitting_count, 0U);
    ASSERT_TRUE(refusal.has_value());
    EXPECT_EQ(refusal.value(), score::crypto::CryptoErrorCode::kInsufficientBufferSize);
}

TEST(FlatBufferCodecTest, EnvelopeOperationIdentifierInRequestPassesThroughCodec)
{
    protocol::ControlRequest request{};
    SetFutureDeadline(request);
    request.request_id = 20U;
    request.operations.push_back(
        protocol::SingleOperationRequest{protocol::kEnvelopeErrorOperationIdentifier, {protocol::NoParam{}}});
    const auto serialized = codec.SerializeRequest(request);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();
    protocol::ControlRequest decoded{};
    ASSERT_TRUE(codec.DeserializeRequest(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    EXPECT_TRUE(protocol::IsEnvelopeErrorOperation(decoded.operations.front().operationId));
}

TEST(FlatBufferCodecTest, RequestTimeoutBudgetRoundTrips)
{
    protocol::ControlRequest request{};
    request.request_id = 81U;
    request.client_id = 27U;
    request.data_node_id = 39U;
    const auto deadline_start = std::chrono::steady_clock::now();
    request.deadline = deadline_start + std::chrono::minutes{20};

    const auto serialized = codec.SerializeRequest(request);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();

    const auto metadata = codec.PeekRequestMetadata(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()});
    ASSERT_TRUE(metadata.has_value());
    EXPECT_EQ(metadata->request_id, request.request_id);
    EXPECT_EQ(metadata->client_id, request.client_id);
    EXPECT_EQ(metadata->data_node_id, request.data_node_id);
    EXPECT_GT(metadata->timeout_ms, 10U * 60U * 1000U);
    EXPECT_LE(metadata->timeout_ms, 20U * 60U * 1000U);

    protocol::ControlRequest decoded{};
    const auto deserialize_started_at = std::chrono::steady_clock::now();
    ASSERT_TRUE(codec.DeserializeRequest(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    EXPECT_EQ(decoded.request_id, request.request_id);
    EXPECT_EQ(decoded.client_id, request.client_id);
    EXPECT_EQ(decoded.data_node_id, request.data_node_id);
    EXPECT_GE(decoded.deadline, deserialize_started_at + std::chrono::milliseconds{metadata->timeout_ms});
}

TEST(FlatBufferCodecTest, ExpiredDeadlineIsRejectedDuringSerialization)
{
    protocol::ControlRequest request{};
    request.request_id = 84U;
    request.deadline = std::chrono::steady_clock::now() - std::chrono::milliseconds{1};

    const auto serialized = codec.SerializeRequest(request);
    ASSERT_FALSE(serialized.has_value());
    EXPECT_EQ(serialized.error(), score::crypto::CryptoErrorCode::kInvalidArgument);
}

TEST(FlatBufferCodecTest, RejectsOversizedRequestDuringSerialization)
{
    protocol::ControlRequest request{};
    SetFutureDeadline(request);
    std::array<char, protocol_config::kMaxSerializedRequestBytes + 1U> oversized_value{};
    request.operations.push_back(protocol::SingleOperationRequest{
        protocol::OperationIdentifier{1U, 2U}, {std::string_view{oversized_value.data(), oversized_value.size()}}});

    const auto serialized = codec.SerializeRequest(request);
    ASSERT_FALSE(serialized.has_value());
    EXPECT_EQ(serialized.error(), score::crypto::CryptoErrorCode::kInsufficientBufferSize);
}

TEST(FlatBufferCodecTest, MetadataDefaultTimeoutIsZero)
{
    flatbuffers::FlatBufferBuilder builder{128U};
    const auto policy = flatbuffer_protocol::CreateExecutionPolicy(builder);
    const std::vector<flatbuffers::Offset<flatbuffer_protocol::SingleOperationRequest>> no_operations{};
    const auto operations = builder.CreateVector(no_operations);
    const auto meta_data = flatbuffer_protocol::CreateControlRequestMetaData(builder, 82U, 0U, policy, 0U, 0U);
    builder.FinishSizePrefixed(flatbuffer_protocol::CreateControlRequest(builder, meta_data, operations),
                               flatbuffer_protocol::ControlRequestIdentifier());
    const std::vector<std::uint8_t> bytes{builder.GetBufferPointer(), builder.GetBufferPointer() + builder.GetSize()};

    const auto metadata = codec.PeekRequestMetadata(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()});
    ASSERT_TRUE(metadata.has_value());
    EXPECT_EQ(metadata->timeout_ms, 0U);
}

TEST(FlatBufferCodecTest, RejectsRequestWithoutOperations)
{
    const auto bytes = BuildRequestWithoutOperations();
    const score::cpp::span<const std::uint8_t> message{bytes.data(), bytes.size()};
    protocol::ControlRequest decoded{};

    EXPECT_FALSE(codec.PeekRequestMetadata(message).has_value());
    EXPECT_FALSE(codec.DeserializeRequest(message, decoded).has_value());
}

TEST(FlatBufferCodecTest, RejectsRequestWithMissingParameterVector)
{
    const auto bytes = BuildRequestWithMissingParameterVector();
    protocol::ControlRequest decoded{};

    EXPECT_FALSE(codec.DeserializeRequest(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                     .has_value());
}

TEST(FlatBufferCodecTest, RejectsResponseWithMismatchedParameterVectors)
{
    const auto bytes = BuildResponseWithMismatchedParameterVectors();
    protocol::ControlResponse decoded{};

    EXPECT_FALSE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                     .has_value());
}

TEST(FlatBufferCodecTest, RequestWithParametersRoundTrips)
{
    protocol::ControlRequest request{};
    SetFutureDeadline(request);
    request.request_id = 7U;
    request.client_id = 0x12345678U;
    request.data_node_id = 9U;
    request.operations.push_back(protocol::SingleOperationRequest{
        protocol::OperationIdentifier{1U, 2U}, {protocol::NoParam{}, std::uint8_t{3U}, std::string_view{"HASH"}}});

    const auto serialized = codec.SerializeRequest(request);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();
    protocol::ControlRequest decoded{};

    ASSERT_TRUE(codec.DeserializeRequest(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    EXPECT_EQ(decoded.request_id, request.request_id);
    EXPECT_EQ(decoded.client_id, request.client_id);
    EXPECT_EQ(decoded.data_node_id, request.data_node_id);
    EXPECT_EQ(decoded.operations[0].operationId.operationActor, 1U);
    EXPECT_EQ(decoded.operations[0].operationId.operationAction, 2U);
    ASSERT_EQ(decoded.operations[0].parameters.size(), 3U);
    EXPECT_TRUE(std::holds_alternative<protocol::NoParam>(decoded.operations[0].parameters[0]));
    EXPECT_EQ(std::get<std::uint8_t>(decoded.operations[0].parameters[1]), 3U);
    EXPECT_EQ(std::get<std::string_view>(decoded.operations[0].parameters[2]), "HASH");
}

TEST(FlatBufferCodecTest, FinalResponseWithOperationRoundTrips)
{
    protocol::ControlResponse response{};
    response.request_id = 99U;
    response.operations.push_back(protocol::SingleOperationResponse{
        protocol::OperationIdentifier{4U, 5U}, protocol::OPERATION_RESULT_SUCCESS, {}});

    const auto serialized = codec.SerializeResponse(response);
    ASSERT_TRUE(serialized.has_value());
    const auto bytes = std::move(serialized).value();
    protocol::ControlResponse decoded{};

    ASSERT_TRUE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                    .has_value());
    ASSERT_EQ(decoded.operations.size(), 1U);
    EXPECT_EQ(decoded.request_id, response.request_id);
    EXPECT_EQ(decoded.operations[0].operationId.operationActor, 4U);
    EXPECT_EQ(decoded.operations[0].operationId.operationAction, 5U);
    EXPECT_EQ(decoded.operations[0].result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_TRUE(decoded.operations[0].parameters.empty());
}

TEST(FlatBufferCodecTest, RejectsResponseWithWrongFileIdentifier)
{
    protocol::ControlResponse response{};
    response.request_id = 99U;
    auto serialized = codec.SerializeResponse(response);
    ASSERT_TRUE(serialized.has_value());
    auto bytes = std::move(serialized).value();
    const std::array<std::uint8_t, 4U> identifier{'C', 'C', 'T', 'L'};
    const auto identifier_position = std::search(bytes.begin(), bytes.end(), identifier.begin(), identifier.end());
    ASSERT_NE(identifier_position, bytes.end());
    *identifier_position = static_cast<std::uint8_t>('X');

    protocol::ControlResponse decoded{};
    EXPECT_FALSE(codec.DeserializeResponse(score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()}, decoded)
                     .has_value());
}

}  // namespace
}  // namespace score::crypto::ipc::protocol::test
