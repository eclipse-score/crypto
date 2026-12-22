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

#include "score/crypto/common/error_domain.hpp"
#include "score/crypto/config/certificate_context_config.hpp"
#include "score/crypto/config/trust_store_management_context_config.hpp"
#include "score/crypto/contexts/i_certificate_management_context.hpp"
#include "score/crypto/contexts/i_trust_store_management_context.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/i_crypto_context.hpp"
#include "score/crypto/i_crypto_stack.hpp"
#include "score/crypto/objects/i_cert_slot_object.hpp"
#include "score/crypto/objects/i_certificate_object.hpp"
#include "score/crypto/objects/i_trust_store_object.hpp"
#include "score/crypto/types/certificate.hpp"

#include <gtest/gtest.h>

#include <unistd.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

std::string VectorPath(std::string_view relative_path)
{
    const auto* root = std::getenv("TEST_VECTORS_DIR");
    std::string path = root == nullptr ? "/opt/crypto/share/test_vectors" : root;
    if (!path.empty() && path.back() != '/')
        path.push_back('/');
    path.append(relative_path);
    return path;
}

std::vector<std::uint8_t> ReadFile(const std::string& path)
{
    std::ifstream input{path, std::ios::binary};
    return {std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
}

bool FileExists(const std::string& path)
{
    std::ifstream f{path, std::ios::binary};
    return f.is_open();
}

score::cpp::span<const std::uint8_t> ConstBytes(const std::vector<std::uint8_t>& bytes)
{
    return score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()};
}

score::cpp::span<std::uint8_t> MutableBytes(std::vector<std::uint8_t>& bytes)
{
    return score::cpp::span<std::uint8_t>{bytes.data(), bytes.size()};
}

constexpr std::string_view kBasicCertificatePath{"certificate/basic/certificate.pem"};
constexpr std::string_view kUpdatedCertificatePath{"certificate/basic/certificate_updated.pem"};
constexpr std::string_view kBasicCrlPath{"certificate/basic/certificate.crl.pem"};

/// Formats other than DER and PEM: the defined raw format and a value outside the enumeration.
constexpr std::array<score::crypto::FormatType, 2U> kOtherFormats{score::crypto::FormatType::kRaw,
                                                                  static_cast<score::crypto::FormatType>(0xFFU)};

constexpr auto kInvalidArgument =
    static_cast<score::result::ErrorCode>(score::crypto::CryptoErrorCode::kInvalidArgument);

using Fingerprint = std::array<std::uint8_t, score::crypto::kSha256FingerprintSize>;

class CertificateManagementIntegrationTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        auto stack_result = score::crypto::CreateCryptoStack();
        ASSERT_TRUE(stack_result.has_value());
        m_stack = std::move(stack_result.value());

        auto context_result = m_stack->CreateCryptoContext();
        ASSERT_TRUE(context_result.has_value());
        m_context = std::move(context_result.value());

        score::crypto::CertificateContextConfig management_config;
        auto management_result = m_context->CreateCertificateManagementContext(management_config);
        ASSERT_TRUE(management_result.has_value());
        m_management = std::move(management_result.value());

        score::crypto::TrustStoreManagementContextConfig trust_store_config;
        auto trust_store_mgmt_result = m_context->CreateTrustStoreManagementContext(trust_store_config);
        ASSERT_TRUE(trust_store_mgmt_result.has_value());
        m_trust_store_mgmt = std::move(trust_store_mgmt_result.value());

        auto slot_result = m_context->ResolveResource("device_cert", score::crypto::ResourceType::kCertSlot);
        ASSERT_TRUE(slot_result.has_value());
        m_device_slot = slot_result.value();

        auto trust_store_result =
            m_context->ResolveResource("tls_roots", score::crypto::ResourceType::kCertificateTrustStore);
        ASSERT_TRUE(trust_store_result.has_value());
        m_trust_store = trust_store_result.value();

        auto mutable_trust_store_result =
            m_context->ResolveResource("mutable_trust_store", score::crypto::ResourceType::kCertificateTrustStore);
        ASSERT_TRUE(mutable_trust_store_result.has_value());
        m_mutable_trust_store = mutable_trust_store_result.value();
    }

    std::optional<score::crypto::CryptoResourceGuard> ParseBasicCertificate()
    {
        return ParsePemCertificate(kBasicCertificatePath);
    }

    std::optional<score::crypto::CryptoResourceGuard> ParsePemCertificate(std::string_view relative_path)
    {
        const auto bytes = ReadFile(VectorPath(relative_path));
        EXPECT_FALSE(bytes.empty());
        auto result = m_management->ParseCertificate(ConstBytes(bytes), score::crypto::FormatType::kPem);
        EXPECT_TRUE(result.has_value());
        if (!result.has_value())
            return std::nullopt;
        return std::move(result.value());
    }

    /// Returns the SHA-256 fingerprint of a certificate resource or of a slot's certificate.
    std::optional<Fingerprint> FingerprintOf(const score::crypto::CryptoResourceId& certificate)
    {
        auto view = m_context->GetCertificateObject(certificate);
        EXPECT_TRUE(view.has_value());
        if (!view.has_value())
            return std::nullopt;
        return (*view)->GetFingerprint();
    }

    score::crypto::ICryptoStack::Uptr m_stack;
    score::crypto::ICryptoContext::Uptr m_context;
    score::crypto::ICertificateManagementContext::Uptr m_management;
    score::crypto::ITrustStoreManagementContext::Uptr m_trust_store_mgmt;
    score::crypto::CryptoResourceId m_device_slot{};
    score::crypto::CryptoResourceId m_trust_store{};
    score::crypto::CryptoResourceId m_mutable_trust_store{};
};

TEST_F(CertificateManagementIntegrationTest, ParsesAndInspectsCertificate)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_parse, comp_req__crypto__cert_object_fields");
    RecordProperty("Description",
                   "A PEM certificate is parsed into a certificate resource whose object reports its subject, issuer, "
                   "validity period, serial number and fingerprint.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());

    EXPECT_EQ((*certificate_view)->GetType(), score::crypto::ResourceType::kCertificate);
    EXPECT_EQ((*certificate_view)->GetSubject(), "CN=cert-management-test,O=Eclipse");
    EXPECT_EQ((*certificate_view)->GetIssuer(), "CN=cert-management-test,O=Eclipse");
    EXPECT_GT((*certificate_view)->GetNotAfter(), (*certificate_view)->GetNotBefore());
    EXPECT_FALSE((*certificate_view)->GetSerialNumber().empty());
    EXPECT_EQ((*certificate_view)->GetFingerprint().size(), 32U);
}

TEST_F(CertificateManagementIntegrationTest, ParsesPemBundle)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_parse_sequence");
    RecordProperty("Description",
                   "Two consecutive PEM certificates are parsed into two certificate resources in input order.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto certificate = ReadFile(VectorPath("certificate/basic/certificate.pem"));
    ASSERT_FALSE(certificate.empty());
    std::vector<std::uint8_t> bundle{certificate};
    bundle.insert(bundle.end(), certificate.begin(), certificate.end());

    auto result = m_management->ParseCertificates(score::cpp::span<const std::uint8_t>{bundle.data(), bundle.size()},
                                                  score::crypto::FormatType::kPem);
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 2U);
    auto first_view = m_context->GetCertificateObject((*result)[0]);
    auto second_view = m_context->GetCertificateObject((*result)[1]);
    ASSERT_TRUE(first_view.has_value());
    ASSERT_TRUE(second_view.has_value());
    EXPECT_EQ((*first_view)->GetSubject(), (*second_view)->GetSubject());
}

TEST_F(CertificateManagementIntegrationTest, SavesExportsAndClearsCertificateSlot)
{
    RecordProperty("PartiallyVerifies",
                   "comp_req__crypto__cert_save, comp_req__crypto__cert_export, comp_req__crypto__cert_output_size, "
                   "comp_req__crypto__cert_clear, comp_req__crypto__cert_slot_object_state");
    RecordProperty("Description",
                   "A parsed certificate is saved to a slot and exported in DER into a buffer of the reported size, "
                   "and the cleared slot is reported empty.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_management->SaveCertificate(*certificate, m_device_slot).has_value());

    auto slot_object = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(slot_object.has_value());
    ASSERT_EQ((*slot_object)->GetState(), score::crypto::CertificateSlotState::kOccupied);

    auto export_size = m_management->GetCertificateExportSize(*certificate, score::crypto::FormatType::kDer);
    ASSERT_TRUE(export_size.has_value());
    ASSERT_GT(*export_size, 0U);
    std::vector<std::uint8_t> exported(*export_size);
    auto export_result =
        m_management->ExportCertificate(*certificate,
                                        score::crypto::FormatType::kDer,
                                        score::cpp::span<std::uint8_t>{exported.data(), exported.size()});
    ASSERT_TRUE(export_result.has_value());
    ASSERT_EQ(*export_result, exported.size());

    auto persistent = m_context->GetCertificateObject(m_device_slot);
    ASSERT_TRUE(persistent.has_value());
    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    EXPECT_EQ((*persistent)->GetFingerprint(), (*certificate_view)->GetFingerprint());

    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
    auto cleared_slot = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(cleared_slot.has_value());
    EXPECT_EQ((*cleared_slot)->GetState(), score::crypto::CertificateSlotState::kEmpty);
}

TEST_F(CertificateManagementIntegrationTest, SlotObjectReportsTheStateReadWhenObtained)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_slot_obj_snapshot");
    RecordProperty("Description",
                   "A certificate slot object keeps the state read when it was obtained across a save, a CRL import, "
                   "a CRL removal and a clear, and an object obtained after each change reports it.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl = ReadFile(VectorPath(kBasicCrlPath));
    ASSERT_FALSE(crl.empty());
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());

    auto empty = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(empty.has_value());
    ASSERT_EQ((*empty)->GetState(), score::crypto::CertificateSlotState::kEmpty);

    ASSERT_TRUE(m_management->SaveCertificate(*certificate, m_device_slot).has_value());
    auto occupied = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(occupied.has_value());
    EXPECT_EQ((*empty)->GetState(), score::crypto::CertificateSlotState::kEmpty);
    EXPECT_EQ((*occupied)->GetState(), score::crypto::CertificateSlotState::kOccupied);
    EXPECT_FALSE((*occupied)->HasCrl());

    ASSERT_TRUE(
        m_management->ImportCrlToSlot(ConstBytes(crl), score::crypto::FormatType::kPem, m_device_slot).has_value());
    auto with_crl = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(with_crl.has_value());
    EXPECT_FALSE((*occupied)->HasCrl());
    EXPECT_TRUE((*with_crl)->HasCrl());

    ASSERT_TRUE(m_management->DeleteCrl(m_device_slot).has_value());
    auto without_crl = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(without_crl.has_value());
    EXPECT_TRUE((*with_crl)->HasCrl());
    EXPECT_FALSE((*without_crl)->HasCrl());

    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
    auto cleared = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(cleared.has_value());
    EXPECT_EQ((*without_crl)->GetState(), score::crypto::CertificateSlotState::kOccupied);
    EXPECT_EQ((*cleared)->GetState(), score::crypto::CertificateSlotState::kEmpty);
}

TEST_F(CertificateManagementIntegrationTest, SlotCertificateObjectReportsTheValuesReadWhenObtained)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_object_snapshot");
    RecordProperty("Description",
                   "A slot's certificate object keeps the CRL metadata and fingerprint read when it was obtained "
                   "across a CRL import, a CRL removal and a replacement of the certificate, and an object obtained "
                   "after each change reports it.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl = ReadFile(VectorPath(kBasicCrlPath));
    ASSERT_FALSE(crl.empty());
    auto first = ParseBasicCertificate();
    auto second = ParsePemCertificate(kUpdatedCertificatePath);
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    const auto first_fingerprint = FingerprintOf(*first);
    const auto second_fingerprint = FingerprintOf(*second);
    ASSERT_TRUE(first_fingerprint.has_value());
    ASSERT_TRUE(second_fingerprint.has_value());
    ASSERT_NE(*first_fingerprint, *second_fingerprint);

    ASSERT_TRUE(m_management->SaveCertificate(*first, m_device_slot).has_value());
    auto without_crl = m_context->GetCertificateObject(m_device_slot);
    ASSERT_TRUE(without_crl.has_value());

    ASSERT_TRUE(
        m_management->ImportCrlToSlot(ConstBytes(crl), score::crypto::FormatType::kPem, m_device_slot).has_value());
    auto with_crl = m_context->GetCertificateObject(m_device_slot);
    ASSERT_TRUE(with_crl.has_value());
    EXPECT_FALSE((*without_crl)->GetCrlMetadata().has_value());
    EXPECT_TRUE((*with_crl)->GetCrlMetadata().has_value());

    ASSERT_TRUE(m_management->DeleteCrl(m_device_slot).has_value());
    auto after_removal = m_context->GetCertificateObject(m_device_slot);
    ASSERT_TRUE(after_removal.has_value());
    EXPECT_TRUE((*with_crl)->GetCrlMetadata().has_value());
    EXPECT_FALSE((*after_removal)->GetCrlMetadata().has_value());

    ASSERT_TRUE(m_management->SaveCertificate(*second, m_device_slot).has_value());
    auto replaced = m_context->GetCertificateObject(m_device_slot);
    ASSERT_TRUE(replaced.has_value());
    EXPECT_EQ((*after_removal)->GetFingerprint(), *first_fingerprint);
    EXPECT_EQ((*replaced)->GetFingerprint(), *second_fingerprint);

    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
}

TEST_F(CertificateManagementIntegrationTest, ParsedCertificateObjectReportsTheCrlReadWhenObtained)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_object_snapshot");
    RecordProperty("Description",
                   "A certificate object obtained before a CRL is associated with the certificate resource reports no "
                   "CRL, and an object obtained afterwards reports its metadata.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl = ReadFile(VectorPath(kBasicCrlPath));
    ASSERT_FALSE(crl.empty());
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());

    auto before = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(before.has_value());
    ASSERT_TRUE(m_management->ImportCrl(ConstBytes(crl), score::crypto::FormatType::kPem, *certificate).has_value());
    auto after = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(after.has_value());

    EXPECT_FALSE((*before)->GetCrlMetadata().has_value());
    EXPECT_TRUE((*after)->GetCrlMetadata().has_value());
}

TEST_F(CertificateManagementIntegrationTest, LoadsCertificateSlotIntoReusableGuard)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_load");
    RecordProperty("Description",
                   "The certificate stored in a slot is loaded as a certificate resource with the stored "
                   "certificate's fields.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_management->SaveCertificate(*certificate, m_device_slot).has_value());

    auto loaded = m_management->LoadCertificate(m_device_slot);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(loaded->Id().type, score::crypto::ResourceType::kCertificate);

    auto loaded_view = m_context->GetCertificateObject(*loaded);
    ASSERT_TRUE(loaded_view.has_value());
    EXPECT_EQ((*loaded_view)->GetSubject(), "CN=cert-management-test,O=Eclipse");
    EXPECT_EQ((*loaded_view)->GetFingerprint().size(), 32U);

    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
}

TEST_F(CertificateManagementIntegrationTest, TrustStoreObjectFindsAndTogglesMember)
{
    RecordProperty("PartiallyVerifies",
                   "comp_req__crypto__tstore_members, comp_req__crypto__tstore_disable, "
                   "comp_req__crypto__tstore_enable");
    RecordProperty("Description",
                   "A trust-store member is found by its slot and by its fingerprint, is reported disabled after "
                   "disabling, and is enabled again.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto trust_store = m_context->GetTrustStoreObject(m_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    ASSERT_FALSE((*trust_store)->GetMembers().empty());

    const auto& member = (*trust_store)->GetMembers().front();
    const auto* found_by_slot = (*trust_store)->FindMember(member.slot_id);
    ASSERT_NE(found_by_slot, nullptr);
    EXPECT_NE((*trust_store)->FindMemberByFingerprint(member.sha256_fingerprint), nullptr);

    ASSERT_TRUE(m_trust_store_mgmt->DisableTrustStoreMember(m_trust_store, member.slot_id).has_value());
    auto disabled = m_context->GetTrustStoreObject(m_trust_store);
    ASSERT_TRUE(disabled.has_value());
    EXPECT_FALSE((*disabled)->GetDisabledMemberSlotIds().empty());
    ASSERT_TRUE(m_trust_store_mgmt->EnableTrustStoreMember(m_trust_store, member.slot_id).has_value());
}

TEST_F(CertificateManagementIntegrationTest, TrustStoreObjectReportsMembersAsRead)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_object_snapshot");
    RecordProperty("Description",
                   "A trust-store object obtained before a member is disabled keeps reporting the member enabled, and "
                   "an object obtained afterwards reports it disabled.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    const auto fingerprint = FingerprintOf(*certificate);
    ASSERT_TRUE(fingerprint.has_value());
    ASSERT_TRUE(m_trust_store_mgmt->AddCertificateToTrustStore(m_mutable_trust_store, *certificate).has_value());

    auto before = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(before.has_value());
    const auto* member_before = (*before)->FindMemberByFingerprint(*fingerprint);
    ASSERT_NE(member_before, nullptr);
    ASSERT_EQ(member_before->status, score::crypto::MemberStatus::kEnabled);

    ASSERT_TRUE(m_trust_store_mgmt->DisableTrustStoreMember(m_mutable_trust_store, member_before->slot_id).has_value());
    auto after = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(after.has_value());
    const auto* member_after = (*after)->FindMemberByFingerprint(*fingerprint);
    ASSERT_NE(member_after, nullptr);
    EXPECT_EQ(member_before->status, score::crypto::MemberStatus::kEnabled);
    EXPECT_EQ(member_after->status, score::crypto::MemberStatus::kDisabled);

    ASSERT_TRUE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_mutable_trust_store, *fingerprint).has_value());
}

TEST_F(CertificateManagementIntegrationTest, AddsCertificateParsedByManagementContextToTrustStoreViaTrustStoreContext)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_add_existing, comp_req__crypto__tstore_remove_owned");
    RecordProperty("Description",
                   "Adding a certificate that is already a shared member succeeds without a further member, and "
                   "removing that member is refused.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    // Certificate parsing/inspection stays on ICertificateManagementContext; the
    // resulting ephemeral resource is handed to ITrustStoreManagementContext for
    // the actual membership mutation — exercising the CERT:TRUST_STORE context
    // creation/routing path end to end.
    //
    // The fixture's "tls_roots" store has no kExclusiveMutable slot configured, and
    // ParseBasicCertificate() parses the exact cert already pinned there as the
    // kSharedStatic "integration_root_ca" member (see integration_root_ca.kv). So
    // AddCertificateToTrustStore hits the dedup path (idempotent success against an
    // already-present member) rather than allocating a new owned slot, and
    // RemoveCertificateFromTrustStore is correctly rejected — shared-static
    // membership is not mutable through the trust-store API.
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());

    auto add_result = m_trust_store_mgmt->AddCertificateToTrustStore(m_trust_store, *certificate);
    ASSERT_TRUE(add_result.has_value());

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    auto trust_store = m_context->GetTrustStoreObject(m_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    const auto fingerprint = (*certificate_view)->GetFingerprint();
    ASSERT_NE((*trust_store)->FindMemberByFingerprint(fingerprint), nullptr);

    EXPECT_FALSE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_trust_store, fingerprint).has_value());
    auto after_removal = m_context->GetTrustStoreObject(m_trust_store);
    ASSERT_TRUE(after_removal.has_value());
    EXPECT_NE((*after_removal)->FindMemberByFingerprint(fingerprint), nullptr);
}

TEST_F(CertificateManagementIntegrationTest, AddsNewCertificateIntoEmptyExclusiveSlotThenRemovesIt)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_add, comp_req__crypto__tstore_remove");
    RecordProperty("Description",
                   "A certificate added to a trust store becomes an enabled member in a slot the trust store owns, "
                   "and removing it by fingerprint removes the member.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    // "mutable_trust_store" (integration_mutable_trust_store) has exactly one
    // kExclusiveMutable member (integration_exclusive_slot) and starts empty — its
    // cert_path points at a file that is never packaged into the test image. This
    // exercises the real allocate-an-owned-slot path in TrustStoreManager::AddMember,
    // unlike the dedup/idempotent path exercised against "tls_roots" above.
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    const auto fingerprint = (*certificate_view)->GetFingerprint();

    ASSERT_TRUE(m_trust_store_mgmt->AddCertificateToTrustStore(m_mutable_trust_store, *certificate).has_value());

    auto trust_store = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    const auto* member = (*trust_store)->FindMemberByFingerprint(fingerprint);
    ASSERT_NE(member, nullptr);
    EXPECT_EQ(member->kind, score::crypto::MemberKind::kExclusiveMutable);
    EXPECT_EQ(member->status, score::crypto::MemberStatus::kEnabled);

    // Now that the slot is genuinely owned by the trust store, removal must succeed
    // (unlike the shared-static case above).
    ASSERT_TRUE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_mutable_trust_store, fingerprint).has_value());

    auto after_removal = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(after_removal.has_value());
    EXPECT_EQ((*after_removal)->FindMemberByFingerprint(fingerprint), nullptr);
}

TEST_F(CertificateManagementIntegrationTest, EnablesAndDisablesExclusiveTrustStoreMember)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_disable, comp_req__crypto__tstore_enable");
    RecordProperty("Description",
                   "An owned trust-store member is reported disabled after disabling and enabled after enabling.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_trust_store_mgmt->AddCertificateToTrustStore(m_mutable_trust_store, *certificate).has_value());

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    const auto fingerprint = (*certificate_view)->GetFingerprint();

    auto trust_store = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    const auto* member = (*trust_store)->FindMemberByFingerprint(fingerprint);
    ASSERT_NE(member, nullptr);
    const auto slot_id = member->slot_id;

    ASSERT_TRUE(m_trust_store_mgmt->DisableTrustStoreMember(m_mutable_trust_store, slot_id).has_value());
    auto disabled = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(disabled.has_value());
    const auto* disabled_member = (*disabled)->FindMember(slot_id);
    ASSERT_NE(disabled_member, nullptr);
    EXPECT_EQ(disabled_member->status, score::crypto::MemberStatus::kDisabled);

    ASSERT_TRUE(m_trust_store_mgmt->EnableTrustStoreMember(m_mutable_trust_store, slot_id).has_value());
    auto enabled = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(enabled.has_value());
    const auto* enabled_member = (*enabled)->FindMember(slot_id);
    ASSERT_NE(enabled_member, nullptr);
    EXPECT_EQ(enabled_member->status, score::crypto::MemberStatus::kEnabled);

    ASSERT_TRUE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_mutable_trust_store, fingerprint).has_value());
}

TEST_F(CertificateManagementIntegrationTest, ImportsCrlForExclusiveTrustStoreMember)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_member_crl, comp_req__crypto__tstore_member_crl_del");
    RecordProperty("Description",
                   "A CRL imported for an owned trust-store member is stored in the member's slot, and removing it "
                   "leaves the slot without a CRL.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl_path = VectorPath("certificate/basic/certificate.crl.pem");
    if (!FileExists(crl_path))
    {
        GTEST_SKIP() << "certificate.crl.pem not generated - run: "
                        "python generate_certificates.py crl certificate "
                        "--manifest basic/manifest.json";
    }

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_trust_store_mgmt->AddCertificateToTrustStore(m_mutable_trust_store, *certificate).has_value());

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    const auto fingerprint = (*certificate_view)->GetFingerprint();

    auto trust_store = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    const auto* member = (*trust_store)->FindMemberByFingerprint(fingerprint);
    ASSERT_NE(member, nullptr);
    const auto slot_id = member->slot_id;

    const auto crl_bytes = ReadFile(crl_path);
    ASSERT_FALSE(crl_bytes.empty());
    ASSERT_TRUE(
        m_trust_store_mgmt
            ->ImportCrlForTrustStoreMember(m_mutable_trust_store,
                                           slot_id,
                                           score::cpp::span<const std::uint8_t>{crl_bytes.data(), crl_bytes.size()},
                                           score::crypto::FormatType::kPem)
            .has_value());

    auto slot_object = m_context->GetCertSlotObject(slot_id);
    ASSERT_TRUE(slot_object.has_value());
    EXPECT_TRUE((*slot_object)->HasCrl());

    ASSERT_TRUE(m_trust_store_mgmt->DeleteCrlForTrustStoreMember(m_mutable_trust_store, slot_id).has_value());
    auto cleared_slot_object = m_context->GetCertSlotObject(slot_id);
    ASSERT_TRUE(cleared_slot_object.has_value());
    EXPECT_FALSE((*cleared_slot_object)->HasCrl());

    // Cleanup also clears the slot's CRL (FileBackedSlotHandler::ClearSlot).
    ASSERT_TRUE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_mutable_trust_store, fingerprint).has_value());
}

// A CRL that cannot be parsed is refused for a certificate resource.
TEST_F(CertificateManagementIntegrationTest, RejectsMalformedCrl)
{
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    const std::vector<std::uint8_t> malformed{0xDEU, 0xADU, 0xBEU, 0xEFU};
    auto result = m_management->ImportCrl(score::cpp::span<const std::uint8_t>{malformed.data(), malformed.size()},
                                          score::crypto::FormatType::kDer,
                                          *certificate);
    EXPECT_FALSE(result.has_value());
}

TEST_F(CertificateManagementIntegrationTest, ImportsCrlSessionScopedOnEphemeralCert)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__crl_import_session");
    RecordProperty("Description",
                   "A CRL imported for a certificate resource is reported with the certificate and is not stored in a "
                   "slot.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl_path = VectorPath("certificate/basic/certificate.crl.pem");
    if (!FileExists(crl_path))
    {
        GTEST_SKIP() << "certificate.crl.pem not generated - run: "
                        "python generate_certificates.py crl certificate "
                        "--manifest basic/manifest.json";
    }

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());

    const auto crl_bytes = ReadFile(crl_path);
    ASSERT_FALSE(crl_bytes.empty());
    auto result = m_management->ImportCrl(score::cpp::span<const std::uint8_t>{crl_bytes.data(), crl_bytes.size()},
                                          score::crypto::FormatType::kPem,
                                          *certificate);
    EXPECT_TRUE(result.has_value());

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    const auto crl_metadata = (*certificate_view)->GetCrlMetadata();
    ASSERT_TRUE(crl_metadata.has_value());
    EXPECT_NE(crl_metadata->fingerprint, (std::array<std::uint8_t, 32U>{}));
    EXPECT_EQ(crl_metadata->issuer_fingerprint, (*certificate_view)->GetFingerprint());
    EXPECT_LT(crl_metadata->this_update, crl_metadata->next_update);

    // Slot state is unaffected - the CRL is session-scoped on the ephemeral cert.
    auto slot_object = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(slot_object.has_value());
    EXPECT_FALSE((*slot_object)->HasCrl());
}

TEST_F(CertificateManagementIntegrationTest, ImportsCrlPersistentToSlotAndReflectsInSlotInfo)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__crl_import_slot, comp_req__crypto__crl_delete");
    RecordProperty("Description",
                   "A CRL imported into a certificate slot is reported by the slot and its certificate, and removing "
                   "it keeps the slot's certificate.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl_path = VectorPath("certificate/basic/certificate.crl.pem");
    if (!FileExists(crl_path))
    {
        GTEST_SKIP() << "certificate.crl.pem not generated - run: "
                        "python generate_certificates.py crl certificate "
                        "--manifest basic/manifest.json";
    }

    const auto crl_bytes = ReadFile(crl_path);
    ASSERT_FALSE(crl_bytes.empty());

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_management->SaveCertificate(*certificate, m_device_slot).has_value());

    // Persist CRL to the device_cert slot (which holds the root CA).
    auto import_result =
        m_management->ImportCrlToSlot(score::cpp::span<const std::uint8_t>{crl_bytes.data(), crl_bytes.size()},
                                      score::crypto::FormatType::kPem,
                                      m_device_slot);
    ASSERT_TRUE(import_result.has_value());

    auto slot_object = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(slot_object.has_value());
    EXPECT_EQ((*slot_object)->GetState(), score::crypto::CertificateSlotState::kOccupied);
    EXPECT_TRUE((*slot_object)->HasCrl());

    auto certificate_view = m_context->GetCertificateObject(m_device_slot);
    ASSERT_TRUE(certificate_view.has_value());
    const auto crl_metadata = (*certificate_view)->GetCrlMetadata();
    ASSERT_TRUE(crl_metadata.has_value());
    EXPECT_NE(crl_metadata->fingerprint, (std::array<std::uint8_t, 32U>{}));
    EXPECT_EQ(crl_metadata->issuer_fingerprint, (*certificate_view)->GetFingerprint());
    EXPECT_LT(crl_metadata->this_update, crl_metadata->next_update);

    ASSERT_TRUE(m_management->DeleteCrl(m_device_slot).has_value());
    auto cleared_slot_object = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(cleared_slot_object.has_value());
    EXPECT_FALSE((*cleared_slot_object)->HasCrl());
    EXPECT_EQ((*cleared_slot_object)->GetState(), score::crypto::CertificateSlotState::kOccupied);

    auto cleared_certificate_view = m_context->GetCertificateObject(m_device_slot);
    ASSERT_TRUE(cleared_certificate_view.has_value());
    EXPECT_FALSE((*cleared_certificate_view)->GetCrlMetadata().has_value());

    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
}

TEST_F(CertificateManagementIntegrationTest, SaveCertificateWithCrlPropagatesSessionCrlToSlot)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_save_with_crl, comp_req__crypto__cert_clear");
    RecordProperty("Description",
                   "Saving a certificate with its CRL stores the CRL associated with the certificate resource, and "
                   "clearing the slot removes both.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl_path = VectorPath("certificate/basic/certificate.crl.pem");
    if (!FileExists(crl_path))
    {
        GTEST_SKIP() << "certificate.crl.pem not generated - run: "
                        "python generate_certificates.py crl certificate "
                        "--manifest basic/manifest.json";
    }

    // Parse the root CA into an ephemeral kCertificate resource.
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());

    // Associate the CRL session-scoped with the ephemeral certificate.
    const auto crl_bytes = ReadFile(crl_path);
    ASSERT_FALSE(crl_bytes.empty());
    ASSERT_TRUE(m_management
                    ->ImportCrl(score::cpp::span<const std::uint8_t>{crl_bytes.data(), crl_bytes.size()},
                                score::crypto::FormatType::kPem,
                                *certificate)
                    .has_value());

    // SaveCertificateWithCrl: daemon copies the ephemeral CRL to the slot
    // without the caller re-passing raw bytes.
    ASSERT_TRUE(m_management->SaveCertificateWithCrl(*certificate, m_device_slot).has_value());

    auto slot_object = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(slot_object.has_value());
    EXPECT_EQ((*slot_object)->GetState(), score::crypto::CertificateSlotState::kOccupied);
    EXPECT_TRUE((*slot_object)->HasCrl());

    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
    auto cleared_slot_object = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(cleared_slot_object.has_value());
    EXPECT_EQ((*cleared_slot_object)->GetState(), score::crypto::CertificateSlotState::kEmpty);
    EXPECT_FALSE((*cleared_slot_object)->HasCrl());
}

TEST_F(CertificateManagementIntegrationTest, AddLoadedSlotCertificateWithCrlPropagatesPersistentCrl)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_add_with_crl");
    RecordProperty("Description",
                   "Adding a certificate loaded from a slot with its CRL stores the slot's CRL with the new "
                   "trust-store member.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl_path = VectorPath("certificate/basic/certificate.crl.pem");
    if (!FileExists(crl_path))
    {
        GTEST_SKIP() << "certificate.crl.pem not generated - run: "
                        "python generate_certificates.py crl certificate "
                        "--manifest basic/manifest.json";
    }

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_management->SaveCertificate(*certificate, m_device_slot).has_value());

    const auto crl_bytes = ReadFile(crl_path);
    ASSERT_FALSE(crl_bytes.empty());
    ASSERT_TRUE(m_management
                    ->ImportCrlToSlot(score::cpp::span<const std::uint8_t>{crl_bytes.data(), crl_bytes.size()},
                                      score::crypto::FormatType::kPem,
                                      m_device_slot)
                    .has_value());

    auto loaded = m_management->LoadCertificate(m_device_slot);
    ASSERT_TRUE(loaded.has_value());
    ASSERT_TRUE(m_trust_store_mgmt->AddCertificateToTrustStoreWithCrl(m_mutable_trust_store, *loaded).has_value());

    auto certificate_view = m_context->GetCertificateObject(*loaded);
    ASSERT_TRUE(certificate_view.has_value());
    const auto fingerprint = (*certificate_view)->GetFingerprint();

    auto trust_store = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    const auto* member = (*trust_store)->FindMemberByFingerprint(fingerprint);
    ASSERT_NE(member, nullptr);

    auto member_slot = m_context->GetCertSlotObject(member->slot_id);
    ASSERT_TRUE(member_slot.has_value());
    EXPECT_TRUE((*member_slot)->HasCrl());

    ASSERT_TRUE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_mutable_trust_store, fingerprint).has_value());
    ASSERT_TRUE(m_management->DeleteCrl(m_device_slot).has_value());
    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
}

TEST_F(CertificateManagementIntegrationTest, RejectsCertificateSlotWriteWithoutPermission)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_slot_write_access");
    RecordProperty("Description",
                   "A client without write access to a certificate slot cannot save a certificate to it, and the slot "
                   "keeps its state.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    if (getuid() == 0U)
    {
        GTEST_SKIP() << "Run this test as UID 1000 to exercise the denied writer path";
    }

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    auto before = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(before.has_value());

    const auto result = m_management->SaveCertificate(*certificate, m_device_slot);
    EXPECT_FALSE(result.has_value());

    auto after = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ((*after)->GetState(), (*before)->GetState());
    EXPECT_EQ((*after)->HasCrl(), (*before)->HasCrl());
}

TEST_F(CertificateManagementIntegrationTest, ConvertsCertificateBetweenPemAndDer)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_convert, comp_req__crypto__cert_output_size");
    RecordProperty("Description",
                   "A PEM certificate is converted to DER and back, each into a buffer of the reported size, and both "
                   "results parse to the original certificate.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto pem = ReadFile(VectorPath(kBasicCertificatePath));
    ASSERT_FALSE(pem.empty());
    auto original = ParseBasicCertificate();
    ASSERT_TRUE(original.has_value());
    const auto original_fingerprint = FingerprintOf(*original);
    ASSERT_TRUE(original_fingerprint.has_value());

    const auto der_size = m_management->GetConvertedCertificateSize(
        ConstBytes(pem), score::crypto::FormatType::kPem, score::crypto::FormatType::kDer);
    ASSERT_TRUE(der_size.has_value());
    std::vector<std::uint8_t> der(*der_size);
    const auto der_written = m_management->ConvertCertificateFormat(
        ConstBytes(pem), score::crypto::FormatType::kPem, score::crypto::FormatType::kDer, MutableBytes(der));
    ASSERT_TRUE(der_written.has_value());
    ASSERT_LE(*der_written, der.size());
    der.resize(*der_written);

    const auto pem_size = m_management->GetConvertedCertificateSize(
        ConstBytes(der), score::crypto::FormatType::kDer, score::crypto::FormatType::kPem);
    ASSERT_TRUE(pem_size.has_value());
    std::vector<std::uint8_t> converted_pem(*pem_size);
    const auto pem_written = m_management->ConvertCertificateFormat(
        ConstBytes(der), score::crypto::FormatType::kDer, score::crypto::FormatType::kPem, MutableBytes(converted_pem));
    ASSERT_TRUE(pem_written.has_value());
    ASSERT_LE(*pem_written, converted_pem.size());
    converted_pem.resize(*pem_written);

    auto from_der = m_management->ParseCertificate(ConstBytes(der), score::crypto::FormatType::kDer);
    auto from_pem = m_management->ParseCertificate(ConstBytes(converted_pem), score::crypto::FormatType::kPem);
    ASSERT_TRUE(from_der.has_value());
    ASSERT_TRUE(from_pem.has_value());
    EXPECT_EQ(FingerprintOf(*from_der), original_fingerprint);
    EXPECT_EQ(FingerprintOf(*from_pem), original_fingerprint);
}

TEST_F(CertificateManagementIntegrationTest, RefusesACertificateSequenceWithAnUnparsableCertificate)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_parse_seq_atomic");
    RecordProperty("Description",
                   "A DER certificate sequence whose second certificate is truncated is refused, and no certificate "
                   "of it is returned.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto der = ReadFile(VectorPath("certificate/basic/certificate_leaf.der"));
    ASSERT_FALSE(der.empty());
    std::vector<std::uint8_t> sequence{der};
    sequence.insert(sequence.end(), der.begin(), der.begin() + static_cast<std::ptrdiff_t>(der.size() / 2U));

    const auto result = m_management->ParseCertificates(ConstBytes(sequence), score::crypto::FormatType::kDer);
    EXPECT_FALSE(result.has_value());
}

TEST_F(CertificateManagementIntegrationTest, RefusesCertificateInputInOtherFormats)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_format_refused");
    RecordProperty("Description",
                   "Parsing a certificate or a certificate sequence, and converting a certificate, are refused as an "
                   "invalid argument for a format that is neither DER nor PEM.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto pem = ReadFile(VectorPath(kBasicCertificatePath));
    ASSERT_FALSE(pem.empty());

    for (const auto format : kOtherFormats)
    {
        SCOPED_TRACE(static_cast<int>(format));
        const auto single = m_management->ParseCertificate(ConstBytes(pem), format);
        ASSERT_FALSE(single.has_value());
        EXPECT_EQ(*single.error(), kInvalidArgument);

        const auto sequence = m_management->ParseCertificates(ConstBytes(pem), format);
        ASSERT_FALSE(sequence.has_value());
        EXPECT_EQ(*sequence.error(), kInvalidArgument);

        std::vector<std::uint8_t> output(pem.size());
        const auto converted = m_management->ConvertCertificateFormat(
            ConstBytes(pem), format, score::crypto::FormatType::kDer, MutableBytes(output));
        ASSERT_FALSE(converted.has_value());
        EXPECT_EQ(*converted.error(), kInvalidArgument);
    }
}

TEST_F(CertificateManagementIntegrationTest, RefusesCrlInputInOtherFormats)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__crl_format_refused");
    RecordProperty("Description",
                   "Importing a CRL for a certificate resource, into a certificate slot, or for an owned trust-store "
                   "member is refused as an invalid argument for a format that is neither DER nor PEM, and no CRL is "
                   "associated or stored.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl = ReadFile(VectorPath(kBasicCrlPath));
    ASSERT_FALSE(crl.empty());
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    const auto fingerprint = FingerprintOf(*certificate);
    ASSERT_TRUE(fingerprint.has_value());
    ASSERT_TRUE(m_management->SaveCertificate(*certificate, m_device_slot).has_value());
    ASSERT_TRUE(m_trust_store_mgmt->AddCertificateToTrustStore(m_mutable_trust_store, *certificate).has_value());
    auto trust_store = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    const auto* member = (*trust_store)->FindMemberByFingerprint(*fingerprint);
    ASSERT_NE(member, nullptr);
    const auto member_slot = member->slot_id;

    for (const auto format : kOtherFormats)
    {
        SCOPED_TRACE(static_cast<int>(format));
        const auto session = m_management->ImportCrl(ConstBytes(crl), format, *certificate);
        ASSERT_FALSE(session.has_value());
        EXPECT_EQ(*session.error(), kInvalidArgument);

        const auto to_slot = m_management->ImportCrlToSlot(ConstBytes(crl), format, m_device_slot);
        ASSERT_FALSE(to_slot.has_value());
        EXPECT_EQ(*to_slot.error(), kInvalidArgument);

        const auto to_member = m_trust_store_mgmt->ImportCrlForTrustStoreMember(
            m_mutable_trust_store, member_slot, ConstBytes(crl), format);
        ASSERT_FALSE(to_member.has_value());
        EXPECT_EQ(*to_member.error(), kInvalidArgument);
    }

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    EXPECT_FALSE((*certificate_view)->GetCrlMetadata().has_value());
    auto device_slot = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(device_slot.has_value());
    EXPECT_FALSE((*device_slot)->HasCrl());
    auto member_slot_object = m_context->GetCertSlotObject(member_slot);
    ASSERT_TRUE(member_slot_object.has_value());
    EXPECT_FALSE((*member_slot_object)->HasCrl());

    ASSERT_TRUE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_mutable_trust_store, *fingerprint).has_value());
    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
}

TEST_F(CertificateManagementIntegrationTest, RefusesCrlNotIssuedByTheCertificate)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__crl_issuer_check");
    RecordProperty("Description",
                   "A CRL issued by another certificate is refused for a certificate resource and for a certificate "
                   "slot, and no CRL is associated or stored.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto foreign_crl = ReadFile(VectorPath("certificate/pki_chain/root_ca.crl.der"));
    ASSERT_FALSE(foreign_crl.empty());
    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    ASSERT_TRUE(m_management->SaveCertificate(*certificate, m_device_slot).has_value());

    EXPECT_FALSE(
        m_management->ImportCrl(ConstBytes(foreign_crl), score::crypto::FormatType::kDer, *certificate).has_value());
    EXPECT_FALSE(m_management->ImportCrlToSlot(ConstBytes(foreign_crl), score::crypto::FormatType::kDer, m_device_slot)
                     .has_value());

    auto certificate_view = m_context->GetCertificateObject(*certificate);
    ASSERT_TRUE(certificate_view.has_value());
    EXPECT_FALSE((*certificate_view)->GetCrlMetadata().has_value());
    auto slot_object = m_context->GetCertSlotObject(m_device_slot);
    ASSERT_TRUE(slot_object.has_value());
    EXPECT_FALSE((*slot_object)->HasCrl());

    ASSERT_TRUE(m_management->ClearCertificate(m_device_slot).has_value());
}

TEST_F(CertificateManagementIntegrationTest, ProvidesCertificateAndSlotOfEachTrustStoreMember)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_members, comp_req__crypto__tstore_member_objects");
    RecordProperty("Description",
                   "For a shared and an owned trust-store member, the member's slot gives a certificate object with "
                   "the member's fingerprint, subject, issuer and serial number, and an occupied slot object.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    const auto fingerprint = FingerprintOf(*certificate);
    ASSERT_TRUE(fingerprint.has_value());
    ASSERT_TRUE(m_trust_store_mgmt->AddCertificateToTrustStore(m_mutable_trust_store, *certificate).has_value());

    for (const auto& trust_store_id : {m_trust_store, m_mutable_trust_store})
    {
        auto trust_store = m_context->GetTrustStoreObject(trust_store_id);
        ASSERT_TRUE(trust_store.has_value());
        ASSERT_FALSE((*trust_store)->GetMembers().empty());
        for (const auto& member : (*trust_store)->GetMembers())
        {
            auto member_certificate = m_context->GetCertificateObject(member.slot_id);
            ASSERT_TRUE(member_certificate.has_value());
            EXPECT_EQ((*member_certificate)->GetFingerprint(), member.sha256_fingerprint);
            EXPECT_EQ((*member_certificate)->GetSubject(), member.subject);
            EXPECT_EQ((*member_certificate)->GetIssuer(), member.issuer);
            EXPECT_EQ((*member_certificate)->GetSerialNumber(), member.serial_number);

            auto member_slot = m_context->GetCertSlotObject(member.slot_id);
            ASSERT_TRUE(member_slot.has_value());
            EXPECT_EQ((*member_slot)->GetState(), score::crypto::CertificateSlotState::kOccupied);
        }
    }

    auto mutable_store = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(mutable_store.has_value());
    const auto* added = (*mutable_store)->FindMemberByFingerprint(*fingerprint);
    ASSERT_NE(added, nullptr);
    EXPECT_EQ(added->kind, score::crypto::MemberKind::kExclusiveMutable);
    EXPECT_EQ(added->status, score::crypto::MemberStatus::kEnabled);

    ASSERT_TRUE(m_trust_store_mgmt->RemoveCertificateFromTrustStore(m_mutable_trust_store, *fingerprint).has_value());
}

TEST_F(CertificateManagementIntegrationTest, RefusesMemberCrlChangesForAMemberTheTrustStoreDoesNotOwn)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_member_crl_owned");
    RecordProperty("Description",
                   "Importing and removing a CRL through a trust store are refused for a shared member that the trust "
                   "store does not own, and the member slot keeps its CRL state.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto crl = ReadFile(VectorPath(kBasicCrlPath));
    ASSERT_FALSE(crl.empty());
    auto trust_store = m_context->GetTrustStoreObject(m_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    ASSERT_FALSE((*trust_store)->GetMembers().empty());
    const auto& member = (*trust_store)->GetMembers().front();
    ASSERT_EQ(member.kind, score::crypto::MemberKind::kSharedStatic);
    auto before = m_context->GetCertSlotObject(member.slot_id);
    ASSERT_TRUE(before.has_value());

    EXPECT_FALSE(m_trust_store_mgmt
                     ->ImportCrlForTrustStoreMember(
                         m_trust_store, member.slot_id, ConstBytes(crl), score::crypto::FormatType::kPem)
                     .has_value());
    EXPECT_FALSE(m_trust_store_mgmt->DeleteCrlForTrustStoreMember(m_trust_store, member.slot_id).has_value());

    auto after = m_context->GetCertSlotObject(member.slot_id);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ((*after)->HasCrl(), (*before)->HasCrl());
}

TEST_F(CertificateManagementIntegrationTest, EnablesConditionalMemberOnlyForAcknowledgedContent)
{
    RecordProperty("PartiallyVerifies",
                   "comp_req__crypto__tstore_enable_condition, comp_req__crypto__tstore_acknowledge");
    RecordProperty("Description",
                   "A conditional external member is not enabled for content that has not been accepted, an "
                   "acknowledgement with a fingerprint other than the current certificate's is refused, and an "
                   "acknowledgement with the current fingerprint enables the member, also after its content is "
                   "replaced.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    auto slot = m_context->ResolveResource("conditional_slot", score::crypto::ResourceType::kCertSlot);
    ASSERT_TRUE(slot.has_value());
    auto store =
        m_context->ResolveResource("conditional_trust_store", score::crypto::ResourceType::kCertificateTrustStore);
    ASSERT_TRUE(store.has_value());
    auto first = ParseBasicCertificate();
    auto second = ParsePemCertificate(kUpdatedCertificatePath);
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    const auto first_fingerprint = FingerprintOf(*first);
    const auto second_fingerprint = FingerprintOf(*second);
    ASSERT_TRUE(first_fingerprint.has_value());
    ASSERT_TRUE(second_fingerprint.has_value());

    const auto member_status = [this,
                                &store](const Fingerprint& fingerprint) -> std::optional<score::crypto::MemberStatus> {
        auto trust_store = m_context->GetTrustStoreObject(store.value());
        if (!trust_store.has_value())
            return std::nullopt;
        const auto* member = (*trust_store)->FindMemberByFingerprint(fingerprint);
        if (member == nullptr)
            return std::nullopt;
        return member->status;
    };

    // Content that has not been accepted is neither enabled nor enabled on request.
    ASSERT_TRUE(m_management->SaveCertificate(*first, slot.value()).has_value());
    ASSERT_TRUE(member_status(*first_fingerprint).has_value());
    EXPECT_NE(member_status(*first_fingerprint), score::crypto::MemberStatus::kEnabled);
    EXPECT_FALSE(m_trust_store_mgmt->EnableTrustStoreMember(store.value(), slot.value()).has_value());

    // Acknowledging a fingerprint other than the current certificate's is refused.
    EXPECT_FALSE(m_trust_store_mgmt->AcknowledgeTrustStoreMemberUpdate(store.value(), slot.value(), *second_fingerprint)
                     .has_value());
    EXPECT_NE(member_status(*first_fingerprint), score::crypto::MemberStatus::kEnabled);

    // Acknowledging the current fingerprint enables the member.
    ASSERT_TRUE(m_trust_store_mgmt->AcknowledgeTrustStoreMemberUpdate(store.value(), slot.value(), *first_fingerprint)
                    .has_value());
    EXPECT_EQ(member_status(*first_fingerprint), score::crypto::MemberStatus::kEnabled);

    // Replaced content is not enabled until it is acknowledged.
    ASSERT_TRUE(m_management->SaveCertificate(*second, slot.value()).has_value());
    EXPECT_EQ(member_status(*second_fingerprint), score::crypto::MemberStatus::kFingerprintMismatch);
    EXPECT_FALSE(m_trust_store_mgmt->EnableTrustStoreMember(store.value(), slot.value()).has_value());
    ASSERT_TRUE(m_trust_store_mgmt->AcknowledgeTrustStoreMemberUpdate(store.value(), slot.value(), *second_fingerprint)
                    .has_value());
    EXPECT_EQ(member_status(*second_fingerprint), score::crypto::MemberStatus::kEnabled);

    ASSERT_TRUE(m_management->ClearCertificate(slot.value()).has_value());
}

TEST_F(CertificateManagementIntegrationTest, RejectsTrustStoreChangeWithoutPermission)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__tstore_write_access");
    RecordProperty("Description",
                   "A client without write access to a trust store can neither add a member nor disable one, and the "
                   "trust store keeps its members and their state.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    if (getuid() == 0U)
    {
        GTEST_SKIP() << "Run this test as UID 1000 to exercise the denied writer path";
    }

    auto certificate = ParseBasicCertificate();
    ASSERT_TRUE(certificate.has_value());
    const auto fingerprint = FingerprintOf(*certificate);
    ASSERT_TRUE(fingerprint.has_value());

    EXPECT_FALSE(m_trust_store_mgmt->AddCertificateToTrustStore(m_mutable_trust_store, *certificate).has_value());
    auto mutable_store = m_context->GetTrustStoreObject(m_mutable_trust_store);
    ASSERT_TRUE(mutable_store.has_value());
    EXPECT_EQ((*mutable_store)->FindMemberByFingerprint(*fingerprint), nullptr);

    auto trust_store = m_context->GetTrustStoreObject(m_trust_store);
    ASSERT_TRUE(trust_store.has_value());
    ASSERT_FALSE((*trust_store)->GetMembers().empty());
    const auto member = (*trust_store)->GetMembers().front();
    EXPECT_FALSE(m_trust_store_mgmt->DisableTrustStoreMember(m_trust_store, member.slot_id).has_value());
    auto after = m_context->GetTrustStoreObject(m_trust_store);
    ASSERT_TRUE(after.has_value());
    const auto* member_after = (*after)->FindMember(member.slot_id);
    ASSERT_NE(member_after, nullptr);
    EXPECT_EQ(member_after->status, member.status);
}

}  // namespace
