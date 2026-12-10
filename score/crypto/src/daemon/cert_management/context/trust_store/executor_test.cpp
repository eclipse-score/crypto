/*******************************************************************************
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
 *******************************************************************************/
// Unit tests for TrustStoreManagementExecutor.

#include "score/crypto/src/daemon/cert_management/context/trust_store/executor.hpp"
#include "score/crypto/src/daemon/cert_management/context/crl_validation.hpp"
#include "score/crypto/src/daemon/cert_management/core/cert_management_service.hpp"
#include "score/crypto/src/daemon/cert_management/interfaces/cert_management_operations.hpp"
#include "score/crypto/src/daemon/cert_management/slot/cert_slot_manager.hpp"
#include "score/crypto/src/daemon/cert_management/slot/slot_handler_factory.hpp"
#include "score/crypto/src/daemon/cert_management/truststore/trust_store_manager.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/storage/kv/kv_deployment_writer.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/data_manager/data_manager.hpp"
#include "score/crypto/src/daemon/data_manager/data_node.hpp"
#include "score/crypto/src/daemon/provider/cert_management/i_cert_parser.hpp"
#include "score/crypto/src/daemon/provider/provider_manager.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/openssl_cert_parser.hpp"
#include "score/tests/utility/test_utility.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
namespace cert = score::crypto::daemon::cert_management;
namespace cm_ops = score::crypto::daemon::cert_management::operations;
namespace dm = score::crypto::daemon::data_manager;
namespace config = score::crypto::daemon::config;
namespace provider = score::crypto::daemon::provider;
namespace common = score::crypto::daemon::common;
namespace openssl_ns = score::crypto::daemon::provider::score_provider::openssl;
namespace storage = score::crypto::daemon::common::storage;

using Response = score::crypto::Expected<common::ResponseParameters, common::DaemonErrorCode>;

class TestParserProvider final : public provider::IProvider
{
  public:
    explicit TestParserProvider(std::shared_ptr<openssl_ns::OpenSslCertParser> parser) : m_parser{std::move(parser)} {}

    bool Initialize(const provider::ProviderInitContext& context) override
    {
        m_provider_id = context.numeric_id;
        m_provider_name = context.name;
        m_initialized = true;
        return true;
    }

    void Shutdown() override
    {
        m_initialized = false;
    }

    [[nodiscard]] bool IsInitialized() const override
    {
        return m_initialized;
    }

    common::ProviderId GetProviderId() const override
    {
        return m_provider_id;
    }

    const common::ProviderName& GetProviderName() const override
    {
        return m_provider_name;
    }

    provider::cert_management::ICertParser::Sptr GetCertParser() override
    {
        return m_parser;
    }

    [[nodiscard]] common::ProviderCapability GetProviderCapabilities() override
    {
        return common::ProviderCapability::kCertManagement;
    }

  private:
    std::shared_ptr<openssl_ns::OpenSslCertParser> m_parser;
    common::ProviderId m_provider_id{common::kInvalidProviderId};
    common::ProviderName m_provider_name;
    bool m_initialized{false};
};

// client_id layout: upper 32 bits = UID, lower 32 bits = PID. UID 0 matches the writers and resource mappings below.
constexpr dm::ClientId kClient = 1ULL;

constexpr std::string_view kSourceSlot = "test/source";
constexpr std::string_view kMemberSlot = "test/member";
constexpr std::string_view kTrustStore = "test-store";
constexpr std::string_view kSourceResource = "source";
constexpr std::string_view kMemberResource = "member";
constexpr std::string_view kTrustStoreResource = "store";
constexpr std::string_view kSubjectInitial = "CN=cert-management-test,O=Eclipse";
constexpr std::string_view kSubjectUpdated = "CN=cert-management-updated,O=Eclipse";
/// An action code that no trust-store operation uses.
constexpr common::OperationAction kUnassignedAction{0xC7U};

std::vector<std::uint8_t> ReadTestVector(std::string_view relative_path)
{
    std::ifstream file(::tests::utility::TestVectorPath(relative_path), std::ios::binary);
    return std::vector<std::uint8_t>{std::istreambuf_iterator<char>(file), {}};
}

score::cpp::span<const std::uint8_t> AsSpan(const std::vector<std::uint8_t>& bytes)
{
    return score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()};
}

// Common fixture: a source slot holding certificate.pem, a trust store whose only member is an empty exclusive slot,
// and the executor over them.
class TrustStoreManagementExecutorTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        ::tests::utility::ConfigureTestLogging();
        m_dir = ::tests::utility::TempDirectory("score_trust_store_executor");
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);

        m_certificate = ReadTestVector("score/tests/test_vectors/certificate/basic/certificate.pem");
        m_certificate_updated = ReadTestVector("score/tests/test_vectors/certificate/basic/certificate_updated.pem");
        m_crl = ReadTestVector("score/tests/test_vectors/certificate/basic/certificate.crl.pem");
        ASSERT_FALSE(m_certificate.empty());
        ASSERT_FALSE(m_certificate_updated.empty());
        ASSERT_FALSE(m_crl.empty());

        const auto source_cert_path = m_dir / "source.pem";
        ASSERT_TRUE(std::filesystem::copy_file(
            ::tests::utility::TestVectorPath("score/tests/test_vectors/certificate/basic/certificate.pem"),
            source_cert_path,
            std::filesystem::copy_options::overwrite_existing));

        storage::DeploymentDescriptor source_descriptor;
        source_descriptor.Set("certificate", "cert_path", source_cert_path.string());
        source_descriptor.Set("certificate", "cert_format", "pem");
        ASSERT_TRUE(storage::KvDeploymentWriter{}.Write((m_dir / "source.kv").string(), source_descriptor).has_value());

        // No certificate path: the member slot is empty until the trust store adds a certificate to it.
        storage::DeploymentDescriptor member_descriptor;
        member_descriptor.Set("certificate", "cert_format", "pem");
        ASSERT_TRUE(storage::KvDeploymentWriter{}.Write((m_dir / "member.kv").string(), member_descriptor).has_value());

        m_parser = std::make_shared<openssl_ns::OpenSslCertParser>(common::ProviderId{0U});
        m_provider_manager = std::make_shared<provider::ProviderManager>(config::ProviderRoutingPolicy{});
        ASSERT_TRUE(m_provider_manager->RegisterProvider(
            "OPENSSL", std::make_shared<TestParserProvider>(m_parser), common::CryptoProviderType::SOFTWARE));
        ASSERT_TRUE(m_provider_manager->Initialize());

        m_registry = std::make_shared<cert::CertSlotRegistry>();
        // Only the trust store writes its exclusive member slot, so that slot has no writers of its own.
        m_source_slot = RegisterSlot(kSourceSlot, kSourceResource, m_dir / "source.kv", {0U});
        m_member_slot = RegisterSlot(kMemberSlot, kMemberResource, m_dir / "member.kv", {});
        m_slot_manager = std::make_shared<cert::CertSlotManager>(
            m_registry, std::make_shared<cert::SlotHandlerFactory>(m_provider_manager));

        cert::TrustStoreConfig store_cfg;
        store_cfg.store_name = std::string{kTrustStore};
        store_cfg.access_policy.allowed_write_uids = {0U};
        store_cfg.members.push_back(
            cert::TrustStoreMemberConfig{std::string{kMemberSlot}, cert::TrustStoreMemberKind::kExclusiveMutable});
        auto trust_store_manager = std::make_shared<cert::TrustStoreManager>();
        ASSERT_TRUE(trust_store_manager->Load({store_cfg}, m_registry, m_slot_manager).has_value());
        trust_store_manager->RegisterAppResource(0U, std::string{kTrustStoreResource}, std::string{kTrustStore});

        m_data_manager = std::make_shared<dm::DataManager>();
        m_service = std::make_shared<cert::CertManagementService>(
            m_data_manager, m_registry, trust_store_manager, m_slot_manager);
        m_executor = std::make_unique<cert::TrustStoreManagementExecutor>(m_parser, m_service);

        const auto context_node = m_data_manager->addNode(kClient, std::make_shared<dm::DataNode>());
        ASSERT_TRUE(context_node.has_value());
        m_ctx.client_id = kClient;
        m_ctx.context_node_id = context_node.value();

        const auto member_node = m_service->ResolveCertSlotNode(std::string{kMemberResource}, kClient);
        const auto store_node = m_service->ResolveTrustStoreNode(std::string{kTrustStoreResource}, kClient);
        ASSERT_TRUE(member_node.has_value());
        ASSERT_TRUE(store_node.has_value());
        m_member_node = member_node.value();
        m_store_node = store_node.value();
    }

    void TearDown() override
    {
        static_cast<void>(m_data_manager->deleteClientNodes(kClient));
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

    cert::CertSlotHandle RegisterSlot(std::string_view name,
                                      std::string_view resource,
                                      const std::filesystem::path& descriptor,
                                      std::vector<std::uint32_t> writer_uids)
    {
        cert::CertSlotConfig slot_cfg;
        slot_cfg.slot_name = std::string{name};
        slot_cfg.storage_backend = "DEFAULT";
        slot_cfg.deployment_path = descriptor.string();
        slot_cfg.deployment_format = "kv";
        slot_cfg.access_policy.allowed_write_uids = std::move(writer_uids);
        const auto handle = m_registry->RegisterSlot(slot_cfg);
        m_registry->RegisterAppResource(0U, std::string{resource}, std::string{name});
        return handle;
    }

    Response Execute(common::OperationAction action, common::RequestParameters request)
    {
        common::OperationIdentifier operation{};
        operation.operationAction = action;
        return m_executor->Execute(m_ctx, operation, request);
    }

    cert::CertObject::Sptr ParseCertificate(const std::vector<std::uint8_t>& pem)
    {
        auto parsed = m_parser->ParseCertificate(pem.data(), pem.size(), score::crypto::FormatType::kPem);
        return parsed.has_value() ? parsed.value() : nullptr;
    }

    // Node id of a certificate registered for the client; 0 on failure.
    dm::DataNodeId RegisterCertificate(const std::vector<std::uint8_t>& pem)
    {
        auto registered = m_service->RegisterCertificate(
            cert::CertRegistrationParams{kClient, m_ctx.context_node_id, {}}, ParseCertificate(pem));
        return registered.has_value() ? registered.value().node_id : 0U;
    }

    // Node id of the certificate loaded from the source slot; 0 on failure.
    dm::DataNodeId LoadFromSourceSlot()
    {
        auto loaded =
            m_service->LoadCertificate(cert::CertRegistrationParams{kClient, m_ctx.context_node_id, m_source_slot});
        return loaded.has_value() ? loaded.value().node_id : 0U;
    }

    // Writes the certificate to the source slot, then the test CRL, which certificate.pem issued.
    void WriteSourceSlotWithCrl(const std::vector<std::uint8_t>& pem)
    {
        const auto certificate = ParseCertificate(pem);
        ASSERT_NE(certificate, nullptr);
        cert::CertificateRevision revision{};
        ASSERT_TRUE(m_service->UpdateSlot(m_source_slot, kClient, *certificate, &revision).has_value());
        auto crl =
            cert::ValidateCrlAgainstIssuer(*m_parser, *certificate, AsSpan(m_crl), score::crypto::FormatType::kPem);
        ASSERT_TRUE(crl.has_value());
        ASSERT_TRUE(m_service->UpdateSlot(m_source_slot, kClient, crl.value(), revision).has_value());
    }

    Response AddMember(dm::DataNodeId cert_node, bool with_crl)
    {
        return Execute(cm_ops::TRUST_STORE_ADD_CERT,
                       {static_cast<std::uint64_t>(m_store_node),
                        static_cast<std::uint64_t>(cert_node),
                        static_cast<std::uint8_t>(with_crl ? 1U : 0U)});
    }

    std::string MemberSubject()
    {
        const auto stored = m_slot_manager->LoadCertificate(m_member_slot, kClient);
        EXPECT_TRUE(stored.has_value());
        return stored.has_value() ? std::string{stored.value()->GetSubject()} : std::string{};
    }

    bool MemberHasCrl()
    {
        const auto has_crl = m_slot_manager->HasCrl(m_member_slot, kClient);
        EXPECT_TRUE(has_crl.has_value());
        return has_crl.has_value() && has_crl.value();
    }

    // Adds certificate.pem to the trust store, so the member slot holds the issuer of the test CRL.
    void AddCertificateAsMember()
    {
        const auto cert_node = RegisterCertificate(m_certificate);
        ASSERT_NE(cert_node, 0U);
        ASSERT_TRUE(AddMember(cert_node, /*with_crl=*/false).has_value());
    }

    Response ImportCrlForMember(score::crypto::FormatType format, const std::vector<std::uint8_t>& crl)
    {
        return Execute(cm_ops::TRUST_STORE_IMPORT_CRL_FOR_MEMBER,
                       {static_cast<std::uint64_t>(m_store_node),
                        static_cast<std::uint64_t>(m_member_node),
                        static_cast<std::uint8_t>(format),
                        AsSpan(crl)});
    }

    std::filesystem::path m_dir;
    std::vector<std::uint8_t> m_certificate;
    std::vector<std::uint8_t> m_certificate_updated;
    std::vector<std::uint8_t> m_crl;
    std::shared_ptr<openssl_ns::OpenSslCertParser> m_parser;
    provider::ProviderManager::Sptr m_provider_manager;
    cert::CertSlotRegistry::Sptr m_registry;
    cert::CertSlotHandle m_source_slot;
    cert::CertSlotHandle m_member_slot;
    cert::CertSlotManager::Sptr m_slot_manager;
    std::shared_ptr<dm::DataManager> m_data_manager;
    cert::CertManagementService::Sptr m_service;
    std::unique_ptr<cert::TrustStoreManagementExecutor> m_executor;
    cert::CertExecutionContext m_ctx{};
    dm::DataNodeId m_member_node{0U};
    dm::DataNodeId m_store_node{0U};
};

// ---------------------------------------------------------------------------
// Adding a member with its CRL
// ---------------------------------------------------------------------------

TEST_F(TrustStoreManagementExecutorTest, AddWithCrl_CrlIssuedByTheCertificate_IsStoredWithTheMember)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__persistence");
    RecordProperty("Description",
                   "Adding a certificate to a trust store with its CRL stores the certificate and the CRL it issued "
                   "in the member slot.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    WriteSourceSlotWithCrl(m_certificate);
    const auto cert_node = LoadFromSourceSlot();
    ASSERT_NE(cert_node, 0U);

    ASSERT_TRUE(AddMember(cert_node, /*with_crl=*/true).has_value());

    EXPECT_EQ(MemberSubject(), kSubjectInitial);
    EXPECT_TRUE(MemberHasCrl());
}

TEST_F(TrustStoreManagementExecutorTest, AddWithCrl_SourceSlotCrlOfAnotherCertificate_AddsTheMemberWithoutCrl)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__persistence");
    RecordProperty("Description",
                   "When the source slot of a certificate holds a CRL issued by a different certificate, adding the "
                   "certificate to a trust store with its CRL adds the certificate without a CRL.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    // The certificate is loaded from the source slot ...
    const auto updated = ParseCertificate(m_certificate_updated);
    ASSERT_NE(updated, nullptr);
    ASSERT_TRUE(m_service->UpdateSlot(m_source_slot, kClient, *updated).has_value());
    const auto cert_node = LoadFromSourceSlot();
    ASSERT_NE(cert_node, 0U);

    // ... which then receives a different certificate and that certificate's CRL.
    WriteSourceSlotWithCrl(m_certificate);

    ASSERT_TRUE(AddMember(cert_node, /*with_crl=*/true).has_value());

    EXPECT_EQ(MemberSubject(), kSubjectUpdated);
    EXPECT_FALSE(MemberHasCrl());
}

// ---------------------------------------------------------------------------
// CRL import for a member
// ---------------------------------------------------------------------------

TEST_F(TrustStoreManagementExecutorTest, ImportCrlForMember_CrlIssuedByTheMember_IsStored)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__persistence");
    RecordProperty("Description",
                   "Importing a CRL issued by an exclusive member's certificate stores it in the member slot.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    AddCertificateAsMember();
    ASSERT_FALSE(MemberHasCrl());

    const auto response = ImportCrlForMember(score::crypto::FormatType::kPem, m_crl);

    ASSERT_TRUE(response.has_value());
    EXPECT_TRUE(MemberHasCrl());
}

TEST_F(TrustStoreManagementExecutorTest, ImportCrlForMember_CrlNotIssuedByTheMember_IsRefused)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description",
                   "Importing a CRL that the exclusive member's certificate did not issue is refused and nothing is "
                   "stored.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    // The test CRL is issued by certificate.pem, not by the member's certificate.
    const auto cert_node = RegisterCertificate(m_certificate_updated);
    ASSERT_NE(cert_node, 0U);
    ASSERT_TRUE(AddMember(cert_node, /*with_crl=*/false).has_value());

    const auto response = ImportCrlForMember(score::crypto::FormatType::kPem, m_crl);

    ASSERT_FALSE(response.has_value());
    EXPECT_EQ(response.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_FALSE(MemberHasCrl());
}

TEST_F(TrustStoreManagementExecutorTest, ImportCrlForMember_RawFormat_IsInvalidArgument)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description", "A CRL whose encoding is neither DER nor PEM is refused and not stored.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    AddCertificateAsMember();

    const auto response = ImportCrlForMember(score::crypto::FormatType::kRaw, m_crl);

    ASSERT_FALSE(response.has_value());
    EXPECT_EQ(response.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_FALSE(MemberHasCrl());
}

TEST_F(TrustStoreManagementExecutorTest, ImportCrlForMember_MalformedBytes_StoresNothing)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description", "CRL bytes that do not parse are refused and nothing is stored.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    AddCertificateAsMember();
    const std::vector<std::uint8_t> garbage{0xD0U, 0xD1U, 0xD2U};

    const auto response = ImportCrlForMember(score::crypto::FormatType::kPem, garbage);

    EXPECT_FALSE(response.has_value());
    EXPECT_FALSE(MemberHasCrl());
}

// ---------------------------------------------------------------------------
// CRL deletion for a member
// ---------------------------------------------------------------------------

TEST_F(TrustStoreManagementExecutorTest, DeleteCrlForMember_RemovesTheStoredCrl)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description", "Deleting a member CRL clears the CRL of the exclusive member slot.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    AddCertificateAsMember();
    ASSERT_TRUE(ImportCrlForMember(score::crypto::FormatType::kPem, m_crl).has_value());

    const auto response =
        Execute(cm_ops::TRUST_STORE_DELETE_CRL_FOR_MEMBER,
                {static_cast<std::uint64_t>(m_store_node), static_cast<std::uint64_t>(m_member_node)});

    ASSERT_TRUE(response.has_value());
    EXPECT_FALSE(MemberHasCrl());
}

// ---------------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------------

TEST_F(TrustStoreManagementExecutorTest, UnassignedActionCode_IsUnsupportedOperation)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description", "An operation code outside the trust-store set is refused.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto response = Execute(kUnassignedAction, {});

    ASSERT_FALSE(response.has_value());
    EXPECT_EQ(response.error(), common::DaemonErrorCode::kUnsupportedOperation);
}

TEST_F(TrustStoreManagementExecutorTest, AddMember_MissingParameters_ReturnsInsufficientParameters)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description", "Membership addition without its parameters is refused before any resolution.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto response = Execute(cm_ops::TRUST_STORE_ADD_CERT, {});

    ASSERT_FALSE(response.has_value());
    EXPECT_EQ(response.error(), common::DaemonErrorCode::kInsufficientParameters);
}

TEST_F(TrustStoreManagementExecutorTest, RemoveMember_FingerprintOfWrongLength_ReturnsInvalidArgument)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description",
                   "A removal fingerprint whose length is not the SHA-256 fingerprint length is refused.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const std::vector<std::uint8_t> short_fingerprint(31U, 0U);

    const auto response =
        Execute(cm_ops::TRUST_STORE_REMOVE_CERT, {static_cast<std::uint64_t>(m_store_node), AsSpan(short_fingerprint)});

    ASSERT_FALSE(response.has_value());
    EXPECT_EQ(response.error(), common::DaemonErrorCode::kInvalidArgument);
}

TEST_F(TrustStoreManagementExecutorTest, EnableMember_UnknownTrustStoreNode_IsRejected)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_mgmt__trust_stores");
    RecordProperty("Description", "Enabling a member of a node that is not a trust store is refused.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto response =
        Execute(cm_ops::TRUST_STORE_ENABLE_CERT, {std::uint64_t{0U}, static_cast<std::uint64_t>(m_member_node)});

    EXPECT_FALSE(response.has_value());
}

}  // namespace
