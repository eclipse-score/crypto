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

#include "score/crypto/src/api/crypto_context_impl.hpp"
#include "score/crypto/config/base_context_config.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/src/api/crypto_context_impl.hpp"

#include "score/crypto/common/error_domain.hpp"
#include "score/crypto/config/hash_context_config.hpp"
#include "score/crypto/contexts/i_hash_context.hpp"
#include "score/crypto/objects/i_certificate_object.hpp"
#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/mediator/mediator_operations.hpp"
#include "score/crypto/types/common.hpp"
#include "score/crypto/types/distinguished_name.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace score::crypto
{
namespace
{

namespace protocol = daemon::control_plane::protocol;
namespace common = daemon::common;

static_assert(
    std::is_same_v<decltype(std::declval<const ICertificateObject&>().GetSubjectDn()), const DistinguishedName&>);
static_assert(
    std::is_same_v<decltype(std::declval<const ICertificateObject&>().GetIssuerDn()), const DistinguishedName&>);
static_assert(noexcept(std::declval<const ICertificateObject&>().GetSubjectDn()));
static_assert(noexcept(std::declval<const ICertificateObject&>().GetIssuerDn()));

DistinguishedName MakeCertificateSubjectDn()
{
    return DistinguishedName{{
        {{"2.5.4.3", std::string{"Leaf"}, {0x0CU, 0x04U, 'L', 'e', 'a', 'f'}},
         {"2.5.4.11", std::string{"Z"}, {0x0CU, 0x01U, 'Z'}}},
        {{"2.5.4.11", std::string{"A"}, {0x0CU, 0x01U, 'A'}}, {"2.5.4.11", std::string{"Z"}, {0x0CU, 0x01U, 'Z'}}},
        {{"2.5.4.5", std::string{"DN-7"}, {0x0CU, 0x04U, 'D', 'N', '-', '7'}}},
        {{"1.3.6.1.4.1.55555.7", std::nullopt, {0x04U, 0x02U, 0x00U, 0xFFU}}},
    }};
}

DistinguishedName MakeCertificateIssuerDn()
{
    return DistinguishedName{{
        {{"2.5.4.3", std::string{"Root"}, {0x0CU, 0x04U, 'R', 'o', 'o', 't'}}},
        {{"2.5.4.43", std::string{}, {0x0CU, 0x00U}}, {"1.3.6.1.4.1.55555.8", std::nullopt, {0x04U, 0x00U}}},
    }};
}

common::ResponseParameters MakeCertificateResponseParameters()
{
    // The legacy canonical strings remain verbatim, independently of structured lookup.
    return {
        common::OwnedString{"CN=Leaf,OU=Z+OU=A,serialNumber=DN-7"},
        common::OwnedString{"CN=Root,initials="},
        std::uint64_t{1700000000ULL},
        std::uint64_t{1730000000ULL},
        std::uint8_t{0U},
        common::OwnedBuffer{0x11U, 0x22U},
        common::OwnedBuffer{0x33U},
        common::OwnedString{"01ABCDEF"},
        common::OwnedBuffer(32U, 0x5AU),
        std::uint8_t{0U},
        common::OwnedBuffer(32U, 0x00U),
        common::OwnedBuffer(32U, 0x00U),
        std::uint64_t{0U},
        std::uint64_t{0U},
        std::uint64_t{0U},
        std::uint64_t{3U},
        common::OwnedString{"ECDSA-P256"},
        MakeCertificateSubjectDn(),
        MakeCertificateIssuerDn(),
    };
}

class CertificateResponseConnection final : public api::control_plane::IConnection
{
  public:
    explicit CertificateResponseConnection(const CryptoResourceId resource) : m_resource{resource} {}

    common::ResponseParameters parameters{MakeCertificateResponseParameters()};

    Expected<protocol::ControlResponse, CryptoErrorCode> SendRequest(protocol::ControlRequest& request) override
    {
        ++m_request_count;
        EXPECT_EQ(request.data_node_id, GetConnectionNodeId());
        EXPECT_EQ(request.operations.size(), 1U);
        if (request.operations.size() != 1U)
        {
            return make_unexpected(CryptoErrorCode::kInvalidArgument);
        }
        const auto& operation = request.operations.front();
        const auto expected_operation = daemon::mediator::operations::GetCertificateObject();
        EXPECT_EQ(operation.operationId.operationActor, expected_operation.operationActor);
        EXPECT_EQ(operation.operationId.operationAction, expected_operation.operationAction);
        EXPECT_EQ(operation.parameters.size(), 1U);
        if (operation.parameters.size() != 1U)
        {
            return make_unexpected(CryptoErrorCode::kInvalidArgument);
        }
        const auto* resource_id = std::get_if<std::uint64_t>(&operation.parameters.front());
        EXPECT_NE(resource_id, nullptr);
        if (resource_id == nullptr)
        {
            return make_unexpected(CryptoErrorCode::kInvalidArgument);
        }
        EXPECT_EQ(*resource_id, m_resource.id);

        protocol::ControlResponse response{};
        response.request_id = request.request_id;
        response.operations.push_back(
            protocol::SingleOperationResponse{expected_operation, protocol::OPERATION_RESULT_SUCCESS, parameters});
        return response;
    }

    Expected<protocol::ControlResponse, CryptoErrorCode> SendRequest(protocol::ControlRequest& request,
                                                                     std::chrono::milliseconds /*timeout*/) override
    {
        return SendRequest(request);
    }

    protocol::DataNodeId GetConnectionNodeId() const override
    {
        return 1U;
    }

    std::size_t GetRequestCount() const noexcept
    {
        return m_request_count;
    }

  private:
    CryptoResourceId m_resource;
    std::size_t m_request_count{0U};
};

class CertificateDnSnapshotTest : public ::testing::TestWithParam<CryptoResourceId>
{
};

TEST_P(CertificateDnSnapshotTest, StructuredGettersAndLookupAreStableAndDoNotSendRequests)
{
    const auto resource = GetParam();
    auto connection = std::make_shared<CertificateResponseConnection>(resource);
    CryptoContextImpl context{connection, nullptr};
    ASSERT_EQ(connection->parameters.size(), 19U);
    const auto result = context.GetCertificateObject(resource);
    ASSERT_TRUE(result.has_value());
    ASSERT_NE(result.value(), nullptr);
    const ICertificateObject& certificate = *result.value();
    EXPECT_EQ(certificate.GetId(), resource);
    EXPECT_EQ(certificate.GetType(), ResourceType::kCertificate);
    EXPECT_EQ(connection->GetRequestCount(), 1U);
    const auto& subject = certificate.GetSubjectDn();
    const auto& issuer = certificate.GetIssuerDn();
    EXPECT_EQ(subject, MakeCertificateSubjectDn());
    EXPECT_EQ(issuer, MakeCertificateIssuerDn());

    const auto units = subject.GetValues(distinguished_name_oids::kOrganizationalUnit);
    ASSERT_EQ(units.size(), 3U);
    EXPECT_EQ(&units[0U].get(), &subject.rdns[0U][1U]);
    EXPECT_EQ(&units[1U].get(), &subject.rdns[1U][0U]);
    EXPECT_EQ(&units[2U].get(), &subject.rdns[1U][1U]);
    const auto* serial = subject.GetFirstValue(distinguished_name_oids::kSerialNumber);
    ASSERT_NE(serial, nullptr);
    EXPECT_EQ(serial->utf8_value, std::optional<std::string>{"DN-7"});
    EXPECT_EQ(certificate.GetSerialNumber(), "01ABCDEF");
    EXPECT_EQ(certificate.GetSubject(), "CN=Leaf,OU=Z+OU=A,serialNumber=DN-7");
    EXPECT_EQ(certificate.GetIssuer(), "CN=Root,initials=");

    const auto* empty_text = issuer.GetFirstValue(distinguished_name_oids::kInitials);
    ASSERT_NE(empty_text, nullptr);
    ASSERT_TRUE(empty_text->utf8_value.has_value());
    EXPECT_TRUE(empty_text->utf8_value->empty());
    const auto* opaque = subject.GetFirstValue("1.3.6.1.4.1.55555.7");
    ASSERT_NE(opaque, nullptr);
    EXPECT_FALSE(opaque->utf8_value.has_value());
    EXPECT_EQ(opaque->der_value, (std::vector<std::uint8_t>{0x04U, 0x02U, 0x00U, 0xFFU}));

    for (std::size_t iteration = 0U; iteration < 3U; ++iteration)
    {
        EXPECT_EQ(&certificate.GetSubjectDn(), &subject);
        EXPECT_EQ(&certificate.GetIssuerDn(), &issuer);
        EXPECT_EQ(subject.GetFirstValue(distinguished_name_oids::kSerialNumber), serial);
        EXPECT_EQ(issuer.GetFirstValue(distinguished_name_oids::kInitials), empty_text);
        const auto repeated_units = certificate.GetSubjectDn().GetValues(distinguished_name_oids::kOrganizationalUnit);
        ASSERT_EQ(repeated_units.size(), units.size());
        for (std::size_t index = 0U; index < units.size(); ++index)
        {
            EXPECT_EQ(&repeated_units[index].get(), &units[index].get());
        }
        EXPECT_TRUE(subject.GetValues("1.3.6.1.4.1.55555.99").empty());
        EXPECT_EQ(issuer.GetFirstValue(distinguished_name_oids::kSerialNumber), nullptr);
        EXPECT_EQ(certificate.GetSerialNumber(), "01ABCDEF");
        EXPECT_EQ(certificate.GetSubject(), "CN=Leaf,OU=Z+OU=A,serialNumber=DN-7");
        EXPECT_EQ(certificate.GetIssuer(), "CN=Root,initials=");
    }
    EXPECT_EQ(connection->GetRequestCount(), 1U);
}

TEST_P(CertificateDnSnapshotTest, SnapshotIsIndependentOfSourceResponseAndLaterLookup)
{
    const auto resource = GetParam();
    auto connection = std::make_shared<CertificateResponseConnection>(resource);
    CryptoContextImpl context{connection, nullptr};
    const auto first = context.GetCertificateObject(resource);
    ASSERT_TRUE(first.has_value());
    ASSERT_NE(first.value(), nullptr);
    const ICertificateObject& original = *first.value();
    const auto* subject_address = &original.GetSubjectDn();
    const auto* issuer_address = &original.GetIssuerDn();
    const auto* common_name = original.GetSubjectDn().GetFirstValue(distinguished_name_oids::kCommonName);
    ASSERT_NE(common_name, nullptr);

    auto& source_subject = std::get<DistinguishedName>(connection->parameters[17U]);
    source_subject.rdns[0U][0U].oid = "1.3.6.1.4.1.55555.9";
    source_subject.rdns[0U][0U].utf8_value = "Next";
    source_subject.rdns[0U][0U].der_value = {0x0CU, 0x04U, 'N', 'e', 'x', 't'};
    source_subject.rdns[1U].clear();
    auto& source_issuer = std::get<DistinguishedName>(connection->parameters[18U]);
    source_issuer.rdns[0U][0U].utf8_value.reset();
    source_issuer.rdns[0U][0U].der_value = {0x04U, 0x01U, 0xFFU};
    source_issuer.rdns.push_back({{"2.5.4.12", std::string{}, {0x0CU, 0x00U}}});
    const auto next_subject = source_subject;
    const auto next_issuer = source_issuer;
    connection->parameters[0U] = common::OwnedString{"CN=Next"};
    connection->parameters[1U] = common::OwnedString{"CN=Next Root"};
    connection->parameters[7U] = common::OwnedString{"02ABCDEF"};

    EXPECT_EQ(original.GetSubjectDn(), MakeCertificateSubjectDn());
    EXPECT_EQ(original.GetIssuerDn(), MakeCertificateIssuerDn());
    EXPECT_EQ(original.GetSubject(), "CN=Leaf,OU=Z+OU=A,serialNumber=DN-7");
    EXPECT_EQ(original.GetIssuer(), "CN=Root,initials=");
    EXPECT_EQ(original.GetSerialNumber(), "01ABCDEF");
    EXPECT_EQ(connection->GetRequestCount(), 1U);

    const auto second = context.GetCertificateObject(resource);
    ASSERT_TRUE(second.has_value());
    ASSERT_NE(second.value(), nullptr);
    const ICertificateObject& updated = *second.value();
    EXPECT_EQ(updated.GetId(), resource);
    EXPECT_EQ(updated.GetSubjectDn(), next_subject);
    EXPECT_EQ(updated.GetIssuerDn(), next_issuer);
    EXPECT_EQ(updated.GetSubject(), "CN=Next");
    EXPECT_EQ(updated.GetIssuer(), "CN=Next Root");
    EXPECT_EQ(updated.GetSerialNumber(), "02ABCDEF");
    EXPECT_NE(&updated.GetSubjectDn(), subject_address);
    EXPECT_NE(&updated.GetIssuerDn(), issuer_address);

    // Destroy all source response values; both object-owned snapshots remain usable.
    connection->parameters.clear();
    EXPECT_EQ(&original.GetSubjectDn(), subject_address);
    EXPECT_EQ(&original.GetIssuerDn(), issuer_address);
    EXPECT_EQ(original.GetSubjectDn().GetFirstValue(distinguished_name_oids::kCommonName), common_name);
    EXPECT_EQ(common_name->utf8_value, std::optional<std::string>{"Leaf"});
    EXPECT_EQ(common_name->der_value, (std::vector<std::uint8_t>{0x0CU, 0x04U, 'L', 'e', 'a', 'f'}));
    EXPECT_EQ(original.GetSubjectDn(), MakeCertificateSubjectDn());
    EXPECT_EQ(original.GetIssuerDn(), MakeCertificateIssuerDn());
    EXPECT_EQ(updated.GetSubjectDn(), next_subject);
    EXPECT_EQ(updated.GetIssuerDn(), next_issuer);
    EXPECT_EQ(connection->GetRequestCount(), 2U);
}

TEST_P(CertificateDnSnapshotTest, RejectsIncompleteStructuredNameResponses)
{
    const auto resource = GetParam();
    auto connection = std::make_shared<CertificateResponseConnection>(resource);
    CryptoContextImpl context{connection, nullptr};
    for (const auto count : {17U, 18U})
    {
        SCOPED_TRACE(count);
        connection->parameters = MakeCertificateResponseParameters();
        connection->parameters.resize(count);
        const auto result = context.GetCertificateObject(resource);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kOperationFailed));
    }
    EXPECT_EQ(connection->GetRequestCount(), 2U);
}

TEST_P(CertificateDnSnapshotTest, RejectsMistypedSubjectOrIssuerInsteadOfFallingBackToStrings)
{
    const auto resource = GetParam();
    auto connection = std::make_shared<CertificateResponseConnection>(resource);
    CryptoContextImpl context{connection, nullptr};
    const common::ResponseParameters wrong_types{
        common::NoParam{}, common::OwnedString{"CN=Not a structured name"}, common::OwnedBuffer{}, std::uint64_t{0U}};
    for (const auto index : {17U, 18U})
    {
        SCOPED_TRACE(index);
        for (const auto& wrong_type : wrong_types)
        {
            SCOPED_TRACE(wrong_type.index());
            connection->parameters = MakeCertificateResponseParameters();
            connection->parameters[index] = wrong_type;
            ASSERT_EQ(connection->parameters.size(), 19U);
            const auto result = context.GetCertificateObject(resource);
            ASSERT_FALSE(result.has_value());
            EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kOperationFailed));
        }
    }
    EXPECT_EQ(connection->GetRequestCount(), 8U);
}

INSTANTIATE_TEST_SUITE_P(
    ResourceLifetimes,
    CertificateDnSnapshotTest,
    ::testing::Values(CryptoResourceId{42U, ResourceType::kCertificate, ResourcePersistence::kEphemeral, 7U},
                      CryptoResourceId{84U, ResourceType::kCertSlot, ResourcePersistence::kPersistent, 9U}),
    [](const ::testing::TestParamInfo<CryptoResourceId>& info) {
        return info.param.persistence == ResourcePersistence::kEphemeral ? "EphemeralCertificate" : "PersistentSlot";
    });

class ErrorConnection final : public api::control_plane::IConnection
{
  public:
    explicit ErrorConnection(const CryptoErrorCode error_code) : m_error_code{error_code} {}

    Expected<protocol::ControlResponse, CryptoErrorCode> SendRequest(protocol::ControlRequest& /*request*/) override
    {
        ++m_request_count;
        protocol::ControlResponse response{};
        response.operations.push_back(protocol::SingleOperationResponse{
            daemon::mediator::operations::CreateContext(), static_cast<protocol::OperationResult>(m_error_code), {}});
        return response;
    }

    Expected<protocol::ControlResponse, CryptoErrorCode> SendRequest(protocol::ControlRequest& request,
                                                                     std::chrono::milliseconds timeout) override
    {
        return SendRequest(request);
    }

    protocol::DataNodeId GetConnectionNodeId() const override
    {
        return 1U;
    }

    std::size_t GetRequestCount() const noexcept
    {
        return m_request_count;
    }

  private:
    CryptoErrorCode m_error_code;
    std::size_t m_request_count{0U};
};

TEST(CryptoContextImplTest, PreservesHashContextCreationErrorFromDaemon)
{
    auto connection = std::make_shared<ErrorConnection>(CryptoErrorCode::kUnsupportedAlgorithm);
    CryptoContextImpl context{connection, nullptr};

    HashContextConfig config;
    config.SetAlgorithm("UNSUPPORTED_ALGORITHM");
    const auto result = context.CreateHashContext(config);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kUnsupportedAlgorithm));
}

TEST(CryptoContextImplTest, RejectsExplicitHashProviderInsteadOfIgnoringIt)
{
    auto connection = std::make_shared<ErrorConnection>(CryptoErrorCode::kInternalError);
    CryptoContextImpl context{connection, nullptr};

    const CryptoResourceId provider{42U, ResourceType::kProvider, ResourcePersistence::kEphemeral, 0U};

    HashContextConfig config;
    config.SetAlgorithm("SHA256").SetProvider(provider);
    const auto result = context.CreateHashContext(config);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kUnsupportedOperation));
    EXPECT_EQ(connection->GetRequestCount(), 0U);
}

TEST(CryptoStackConfigTest, SetDefaultOperationTimeoutClampsNonPositiveValues)
{
    CryptoStackConfig config;

    config.SetDefaultOperationTimeout(std::chrono::milliseconds{0});
    ASSERT_TRUE(config.default_operation_timeout.has_value());
    EXPECT_EQ(config.default_operation_timeout.value(), std::chrono::milliseconds{1});

    config.SetDefaultOperationTimeout(std::chrono::milliseconds{-1});
    EXPECT_EQ(config.default_operation_timeout.value(), std::chrono::milliseconds{1});
}

TEST(CryptoStackConfigTest, ResolutionClampsDirectlyAssignedNonPositiveDefault)
{
    CryptoStackConfig config;
    config.default_operation_timeout = std::chrono::milliseconds{0};
    EXPECT_EQ(ResolveOperationTimeout(true, std::nullopt, config.default_operation_timeout),
              std::chrono::milliseconds{1});

    config.default_operation_timeout = std::chrono::milliseconds{-1};
    EXPECT_EQ(ResolveOperationTimeout(true, std::nullopt, config.default_operation_timeout),
              std::chrono::milliseconds{1});
}

}  // namespace
}  // namespace score::crypto
