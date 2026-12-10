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

/// @brief Public-API certificate DN coverage against the separately deployed crypto daemon.

#include "score/crypto/common/crypto_resource_guard.hpp"
#include "score/crypto/config/certificate_context_config.hpp"
#include "score/crypto/contexts/i_certificate_management_context.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/i_crypto_context.hpp"
#include "score/crypto/i_crypto_stack.hpp"
#include "score/crypto/objects/i_certificate_object.hpp"
#include "score/crypto/types/common.hpp"
#include "score/crypto/types/distinguished_name.hpp"
#include "score/serialization/strategies/hex_string_to_bytes.h"
#include "score/tests/integration_tests/certificate_dn_fixture.hpp"
#include "score/tests/integration_tests/certificate_field_access_fixture.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

using namespace score::crypto;

namespace
{

namespace oids = score::crypto::distinguished_name_oids;
namespace fixtures = score::crypto::integration_test_fixtures;

static_assert(
    std::is_same_v<decltype(std::declval<const ICertificateObject&>().GetSubjectDn()), const DistinguishedName&>);
static_assert(
    std::is_same_v<decltype(std::declval<const ICertificateObject&>().GetIssuerDn()), const DistinguishedName&>);

// Independently inspected NIST ASN.1 values: literal numeric OIDs, UTF-8 text
// and complete value TLVs. No expected value is produced by the implementation
// under test or by parsing GetSubject()/GetIssuer(). See PKITS sections 4.3.2,
// 4.3.7, 4.3.8 and 4.3.9 and the pinned archive members in the fixture header.
DistinguishedNameAttribute Attribute(const std::string_view oid,
                                     const std::string_view text,
                                     const std::string_view value_der_hex)
{
    const auto bytes = score::serialization::HexStringToBytes(value_der_hex);
    return {std::string{oid}, std::string{text}, {bytes.begin(), bytes.end()}};
}

const auto kCountry = Attribute("2.5.4.6", "US", "13025553");
const auto kOrganization =
    Attribute("2.5.4.10", "Test Certificates 2011", "131654657374204365727469666963617465732032303131");
const auto kTrustAnchor = Attribute("2.5.4.3", "Trust Anchor", "130C547275737420416E63686F72");
const auto kDomainGov = Attribute("0.9.2342.19200300.100.1.25", "gov", "1603676F76");
const auto kDomainCertificates =
    Attribute("0.9.2342.19200300.100.1.25", "testcertificates", "161074657374636572746966696361746573");
const auto kState = Attribute("2.5.4.8", "Maryland", "13084D6172796C616E64");
const auto kDnSerial = Attribute("2.5.4.5", "345", "1303333435");
const auto kQualifier = Attribute("2.5.4.46", "CA", "13024341");
const auto kLocality = Attribute("2.5.4.7", "Gaithersburg", "130C476169746865727362757267");
const auto kGivenName = Attribute("2.5.4.42", "John", "13044A6F686E");
const auto kInitials = Attribute("2.5.4.43", "Q", "130151");
const auto kPseudonym = Attribute("2.5.4.65", "Fictitious", "130A466963746974696F7573");
const auto kSurname = Attribute("2.5.4.4", "CA", "13024341");
const auto kGeneration = Attribute("2.5.4.44", "III", "1303494949");
const auto kTitle = Attribute("2.5.4.12", "M.D.", "13044D2E442E");
const auto kUnit1 =
    Attribute("2.5.4.11", "Organizational Unit Name 1", "131A4F7267616E697A6174696F6E616C20556E6974204E616D652031");
const auto kUnit2 =
    Attribute("2.5.4.11", "Organizational Unit Name 2", "131A4F7267616E697A6174696F6E616C20556E6974204E616D652032");
const auto kOrderingName = Attribute("2.5.4.3", "Name Ordering CA", "13104E616D65204F72646572696E67204341");
const auto kUtf8Organization =
    Attribute("2.5.4.10", "Test Certificates 2011", "0C1654657374204365727469666963617465732032303131");
const auto kUtf8Issuer = Attribute("2.5.4.3", "UTF8String CA", "0C0D55544638537472696E67204341");
const auto kUtf8Subject = Attribute("2.5.4.3",
                                    "Valid UTF8String Encoded Names EE Certificate Test9",
                                    "0C3356616C69642055544638537472696E6720456E636F646564204E616D6573"
                                    "204545204365727469666963617465205465737439");

// All selected official certificates have single-valued RDNs. Do not relabel
// separate RDNs as a multi-valued RDN or ASCII UTF8String as non-ASCII coverage.
const DistinguishedName kRootDn{{{kCountry}, {kOrganization}, {kTrustAnchor}}};
const DistinguishedName kMandatoryDn{
    {{kCountry}, {kOrganization}, {kDomainGov}, {kDomainCertificates}, {kState}, {kDnSerial}, {kQualifier}}};
const DistinguishedName kOptionalDn{{{kCountry},
                                     {kOrganization},
                                     {kLocality},
                                     {kGivenName},
                                     {kInitials},
                                     {kPseudonym},
                                     {kSurname},
                                     {kGeneration},
                                     {kTitle}}};
const DistinguishedName kOrderingDn{{{kCountry}, {kOrganization}, {kUnit1}, {kUnit2}, {kOrderingName}}};
const DistinguishedName kUtf8SubjectDn{{{kCountry}, {kUtf8Organization}, {kUtf8Subject}}};
const DistinguishedName kUtf8IssuerDn{{{kCountry}, {kUtf8Organization}, {kUtf8Issuer}}};

// Independently inspected literal values from the separate generated certificate.
// These application-shaped values must all occur in the SAME subject, unlike
// the distributed NIST attribute cases above. Do not derive expectations from
// GetFirstValue(), formatted DNs or the production certificate parser.
const auto kCompleteCommonName = Attribute("2.5.4.3", "Field Access Test", "0C114669656C64204163636573732054657374");
const auto kCompleteOrganization = Attribute("2.5.4.10", "Test Organization", "0C1154657374204F7267616E697A6174696F6E");
const auto kCompleteUnit = Attribute("2.5.4.11", "Test Unit", "0C095465737420556E6974");
const auto kCompleteCountry = Attribute("2.5.4.6", "DE", "13024445");
const auto kCompleteState = Attribute("2.5.4.8", "Bavaria", "0C0742617661726961");
const auto kCompleteLocality = Attribute("2.5.4.7", "Munich", "0C064D756E696368");
const auto kCompleteEcuUid = Attribute("2.5.4.5",
                                       "ECU-UID:000102030405060708090A0B0C0D0E0F",
                                       "13284543552D5549443A3030303130323033303430353036303730383039"
                                       "304130423043304430453046");
const auto kCompleteInitials = Attribute("2.5.4.43", "FA", "0C024641");
const auto kCompleteVin = Attribute("2.5.4.42", "1HGCM82633A004352", "0C11314847434D383236333341303034333532");
const auto kCompleteCreationTime = Attribute("2.5.4.12", "20261203120000Z", "130F32303236313230333132303030305A");
const auto kCompleteIssuerName = Attribute("2.5.4.3", "Test Issuer", "0C0B5465737420497373756572");
const DistinguishedName kCompleteSubjectDn{{{kCompleteCommonName},
                                            {kCompleteOrganization},
                                            {kCompleteUnit},
                                            {kCompleteCountry},
                                            {kCompleteState},
                                            {kCompleteLocality},
                                            {kCompleteEcuUid},
                                            {kCompleteInitials},
                                            {kCompleteVin},
                                            {kCompleteCreationTime}}};
const DistinguishedName kCompleteIssuerDn{{{kCompleteIssuerName}}};

constexpr std::array<std::string_view, 10U> kKnownOids{oids::kCommonName,
                                                       oids::kOrganization,
                                                       oids::kOrganizationalUnit,
                                                       oids::kCountry,
                                                       oids::kStateOrProvince,
                                                       oids::kLocality,
                                                       oids::kSerialNumber,
                                                       oids::kInitials,
                                                       oids::kGivenName,
                                                       oids::kTitle};

constexpr std::string_view kDomainComponentOid{"0.9.2342.19200300.100.1.25"};
constexpr std::string_view kPseudonymOid{"2.5.4.65"};
constexpr std::string_view kMissingOid{"2.5.4.13"};

// Encoding and setup are provenance-neutral; the official NIST fixture type
// and bytes remain unchanged and are never reused to label generated data.
struct CertificateEncoding
{
    std::string_view source;
    std::string_view der_hex;
    std::string_view pem;
};

CertificateEncoding NistEncoding(const fixtures::NistCertificate& certificate)
{
    return {certificate.archive_member, certificate.der_hex, certificate.pem};
}

struct CertificateVector
{
    std::string_view name;
    CertificateEncoding certificate;
    std::string_view formatted_subject;
    std::string_view serial_number;
    const DistinguishedName& subject_dn;
    const DistinguishedName& issuer_dn{kRootDn};
    std::string_view formatted_issuer{"C=US,O=Test Certificates 2011,CN=Trust Anchor"};
};

const CertificateVector kMandatory{
    "MandatoryAttributes",
    NistEncoding(fixtures::kMandatory),
    "C=US,O=Test Certificates 2011,DC=gov,DC=testcertificates,ST=Maryland,serialNumber=345,dnQualifier=CA",
    "60",
    kMandatoryDn};
const CertificateVector kOptional{
    "OptionalAttributes",
    NistEncoding(fixtures::kOptional),
    "C=US,O=Test Certificates 2011,L=Gaithersburg,GN=John,initials=Q,pseudonym=Fictitious,"
    "SN=CA,generationQualifier=III,title=M.D.",
    "61",
    kOptionalDn};
const CertificateVector kOrdering{
    "NameOrdering",
    NistEncoding(fixtures::kOrdering),
    "C=US,O=Test Certificates 2011,OU=Organizational Unit Name 1,OU=Organizational Unit Name 2,CN=Name Ordering CA",
    "06",
    kOrderingDn};
const CertificateVector kUtf8{"Utf8Encoding",
                              NistEncoding(fixtures::kUtf8),
                              "C=US,O=Test Certificates 2011,CN=Valid UTF8String Encoded Names EE Certificate Test9",
                              "01",
                              kUtf8SubjectDn,
                              kUtf8IssuerDn,
                              "C=US,O=Test Certificates 2011,CN=UTF8String CA"};

const CertificateVector kCompleteSubject{
    "AllRequiredSubjectFields",
    {"Generated non-NIST complete subject", fixtures::kCompleteSubjectDerHex, fixtures::kCompleteSubjectPem},
    "CN=Field Access Test,O=Test Organization,OU=Test Unit,C=DE,ST=Bavaria,L=Munich,"
    "serialNumber=ECU-UID:000102030405060708090A0B0C0D0E0F,initials=FA,GN=1HGCM82633A004352,title=20261203120000Z",
    "2468",
    kCompleteSubjectDn,
    kCompleteIssuerDn,
    "CN=Test Issuer"};

struct CertificateCase
{
    std::string name;
    const CertificateVector* vector;
    FormatType format;
    std::string_view oid{};                                  // Only used by the per-listed-attribute suite.
    const DistinguishedNameAttribute* expected_attribute{};  // Independent literal value for the requested field.
};

std::vector<CertificateCase> BothEncodings(const std::vector<const CertificateVector*>& vectors)
{
    std::vector<CertificateCase> result;
    for (const auto* vector : vectors)
    {
        result.push_back({std::string{vector->name} + "Pem", vector, FormatType::kPem});
        result.push_back({std::string{vector->name} + "Der", vector, FormatType::kDer});
    }
    return result;
}

std::vector<CertificateCase> ListedAttributeCases()
{
    // One official subject containing each listed OID, in kKnownOids order.
    const std::array<const CertificateVector*, 10U> sources{&kOrdering,
                                                            &kMandatory,
                                                            &kOrdering,
                                                            &kMandatory,
                                                            &kMandatory,
                                                            &kOptional,
                                                            &kMandatory,
                                                            &kOptional,
                                                            &kOptional,
                                                            &kOptional};
    const std::array<std::string_view, 10U> labels{"CommonName",
                                                   "Organization",
                                                   "OrganizationalUnit",
                                                   "Country",
                                                   "StateOrProvince",
                                                   "Locality",
                                                   "SerialNumber",
                                                   "Initials",
                                                   "GivenName",
                                                   "Title"};
    // Expected values are the independently verified literals above. In particular,
    // do not obtain the oracle through GetFirstValue(): that is the API being tested.
    const std::array<const DistinguishedNameAttribute*, 10U> expected{&kOrderingName,
                                                                      &kOrganization,
                                                                      &kUnit1,
                                                                      &kCountry,
                                                                      &kState,
                                                                      &kLocality,
                                                                      &kDnSerial,
                                                                      &kInitials,
                                                                      &kGivenName,
                                                                      &kTitle};
    std::vector<CertificateCase> result;
    for (std::size_t index = 0U; index < kKnownOids.size(); ++index)
    {
        result.push_back(
            {std::string{labels[index]} + "Pem", sources[index], FormatType::kPem, kKnownOids[index], expected[index]});
        result.push_back(
            {std::string{labels[index]} + "Der", sources[index], FormatType::kDer, kKnownOids[index], expected[index]});
    }
    return result;
}

void ExpectDn(const DistinguishedName& actual, const DistinguishedName& expected)
{
    ASSERT_EQ(actual.rdns.size(), expected.rdns.size());
    // Validate every group before any lookup result is indexed against a later RDN.
    for (std::size_t group = 0U; group < expected.rdns.size(); ++group)
    {
        SCOPED_TRACE(group);
        ASSERT_EQ(actual.rdns[group].size(), expected.rdns[group].size());
    }
    for (std::size_t rdn_index = 0U; rdn_index < expected.rdns.size(); ++rdn_index)
    {
        SCOPED_TRACE(rdn_index);
        const auto& rdn = actual.rdns[rdn_index];
        const auto& expected_rdn = expected.rdns[rdn_index];
        ASSERT_EQ(rdn.size(), expected_rdn.size());
        for (std::size_t attribute_index = 0U; attribute_index < expected_rdn.size(); ++attribute_index)
        {
            SCOPED_TRACE(attribute_index);
            const auto& attribute = rdn[attribute_index];
            const auto& expected_attribute = expected_rdn[attribute_index];
            EXPECT_EQ(attribute.oid, expected_attribute.oid);
            EXPECT_EQ(attribute.utf8_value, expected_attribute.utf8_value);
            EXPECT_EQ(attribute.der_value, expected_attribute.der_value);
            EXPECT_FALSE(attribute.der_value.empty());

            const auto values = actual.GetValues(expected_attribute.oid);
            std::size_t match = 0U;
            for (std::size_t group = 0U; group < expected.rdns.size(); ++group)
            {
                for (std::size_t member = 0U; member < expected.rdns[group].size(); ++member)
                {
                    if (expected.rdns[group][member].oid == expected_attribute.oid)
                    {
                        ASSERT_LT(match, values.size());
                        EXPECT_EQ(&values[match].get(), &actual.rdns[group][member]);
                        EXPECT_EQ(values[match].get(), expected.rdns[group][member]);
                        ++match;
                    }
                }
            }
            ASSERT_EQ(values.size(), match);
            ASSERT_FALSE(values.empty());
            EXPECT_EQ(actual.GetFirstValue(expected_attribute.oid), &values.front().get());
        }
    }

    for (const auto oid : kKnownOids)
    {
        SCOPED_TRACE(std::string{oid});
        if (expected.GetFirstValue(oid) == nullptr)
        {
            EXPECT_EQ(actual.GetFirstValue(oid), nullptr);
            EXPECT_TRUE(actual.GetValues(oid).empty());
        }
    }
    for (const auto oid : {kDomainComponentOid, kPseudonymOid, kMissingOid, std::string_view{"1.2.3.4.5"}})
    {
        if (expected.GetFirstValue(oid) == nullptr)
        {
            SCOPED_TRACE(std::string{oid});
            EXPECT_EQ(actual.GetFirstValue(oid), nullptr);
            EXPECT_TRUE(actual.GetValues(oid).empty());
        }
    }
}

void ExpectSnapshot(const ICertificateObject& object, const CertificateCase& test_case)
{
    const auto& fixture = *test_case.vector;
    EXPECT_EQ(object.GetSubject(), fixture.formatted_subject);
    EXPECT_EQ(object.GetIssuer(), fixture.formatted_issuer);
    EXPECT_EQ(object.GetSerialNumber(), fixture.serial_number);
    EXPECT_EQ(object.GetType(), ResourceType::kCertificate);
    ASSERT_NO_FATAL_FAILURE(ExpectDn(object.GetSubjectDn(), fixture.subject_dn));
    ASSERT_NO_FATAL_FAILURE(ExpectDn(object.GetIssuerDn(), fixture.issuer_dn));
}

class CertificateTest : public ::testing::TestWithParam<CertificateCase>
{
  protected:
    void SetUp() override
    {
        const auto& fixture = GetParam();
        SCOPED_TRACE(std::string{fixture.vector->certificate.source});
        if (fixture.format == FormatType::kDer)
        {
            const auto bytes = score::serialization::HexStringToBytes(fixture.vector->certificate.der_hex);
            certificate_bytes_.assign(bytes.begin(), bytes.end());
        }
        else
        {
            const auto pem = fixture.vector->certificate.pem;
            certificate_bytes_.assign(pem.begin(), pem.end());
        }
        ASSERT_FALSE(certificate_bytes_.empty()) << "Missing deployed public certificate";

        auto stack_result = CreateCryptoStack();
        ASSERT_TRUE(stack_result.has_value()) << "Failed to connect to crypto daemon";
        stack_ = std::move(stack_result.value());

        auto context_result = stack_->CreateCryptoContext();
        ASSERT_TRUE(context_result.has_value()) << "Failed to create crypto context";
        context_ = std::move(context_result.value());

        // Certificate management selects its parser in the daemon; do not request kSoftware here.
        // Parsing ephemeral certificates needs no certificate slots or extra deployment configuration.
        CertificateContextConfig config;
        auto management_result = context_->CreateCertificateManagementContext(config);
        ASSERT_TRUE(management_result.has_value()) << "Failed to create certificate management context";
        management_ = std::move(management_result.value());
    }

    score::Result<CryptoResourceGuard> ParseCertificate()
    {
        return management_->ParseCertificate({certificate_bytes_.data(), certificate_bytes_.size()}, GetParam().format);
    }

    // Reverse destruction order keeps the context and stack alive while certificate management is closed.
    ICryptoStack::Uptr stack_;
    ICryptoContext::Uptr context_;
    ICertificateManagementContext::Uptr management_;
    std::vector<std::uint8_t> certificate_bytes_;
};

TEST_P(CertificateTest, StructuredDnRoundTripAndRepeatedBorrowedLookups)
{
    auto parsed = ParseCertificate();
    ASSERT_TRUE(parsed.has_value()) << "Daemon certificate parsing failed";
    auto guard = std::move(parsed.value());
    ASSERT_TRUE(guard.IsActive());
    EXPECT_EQ(guard.Id().type, ResourceType::kCertificate);
    EXPECT_EQ(guard.Id().persistence, ResourcePersistence::kEphemeral);

    // GetCertificateObject must obtain the parsed daemon resource; the caller's input is no longer needed.
    certificate_bytes_.clear();
    auto object_result = context_->GetCertificateObject(guard);
    ASSERT_TRUE(object_result.has_value()) << "Daemon certificate snapshot lookup failed";
    auto object = std::move(object_result.value());
    ASSERT_NE(object, nullptr);
    EXPECT_EQ(object->GetId(), guard.Id());
    ASSERT_NO_FATAL_FAILURE(ExpectSnapshot(*object, GetParam()));

    const auto& subject = object->GetSubjectDn();
    const auto& issuer = object->GetIssuerDn();
    const auto subject_values = subject.GetValues(oids::kCountry);
    const auto issuer_values = issuer.GetValues(oids::kCountry);
    ASSERT_EQ(subject_values.size(), 1U);
    ASSERT_EQ(issuer_values.size(), 1U);

    // Check stable object-owned references, without timing or claiming an unavailable public IPC counter.
    for (std::size_t visit = 0U; visit < 8U; ++visit)
    {
        SCOPED_TRACE(visit);
        EXPECT_EQ(&object->GetSubjectDn(), &subject);
        EXPECT_EQ(&object->GetIssuerDn(), &issuer);
        EXPECT_EQ(subject.GetFirstValue(oids::kCountry), &subject_values.front().get());
        EXPECT_EQ(issuer.GetFirstValue(oids::kCountry), &issuer_values.front().get());
        ASSERT_NO_FATAL_FAILURE(ExpectSnapshot(*object, GetParam()));
    }

    // A fresh public lookup performs another daemon query; the first snapshot and its borrows remain valid.
    auto second_result = context_->GetCertificateObject(guard);
    ASSERT_TRUE(second_result.has_value());
    auto second = std::move(second_result.value());
    ASSERT_NE(second, nullptr);
    EXPECT_EQ(second->GetId(), guard.Id());
    ASSERT_NO_FATAL_FAILURE(ExpectSnapshot(*second, GetParam()));
    EXPECT_EQ(&object->GetSubjectDn(), &subject);
    EXPECT_EQ(&object->GetIssuerDn(), &issuer);
    ASSERT_NO_FATAL_FAILURE(ExpectSnapshot(*object, GetParam()));
    // Both views are destroyed before guard; no borrowed reference is used after its view is destroyed.
}

TEST_P(CertificateTest, ExplicitGuardReleaseInvalidatesDaemonResource)
{
    auto parsed = ParseCertificate();
    ASSERT_TRUE(parsed.has_value());
    auto guard = std::move(parsed.value());
    ASSERT_TRUE(guard.IsActive());
    const auto id = guard.Id();
    {
        auto object = context_->GetCertificateObject(guard);
        ASSERT_TRUE(object.has_value());
        ASSERT_NO_FATAL_FAILURE(ExpectSnapshot(*object.value(), GetParam()));
    }

    ASSERT_TRUE(guard.Release().has_value()) << "Synchronous daemon certificate release failed";
    EXPECT_FALSE(guard.IsActive());
    EXPECT_FALSE(context_->GetCertificateObject(id).has_value()) << "Released certificate must not resolve";
}

TEST_P(CertificateTest, MovedGuardScopeExitInvalidatesDaemonResource)
{
    CryptoResourceId id{};
    {
        auto parsed = ParseCertificate();
        ASSERT_TRUE(parsed.has_value());
        auto guard = std::move(parsed.value());
        auto moved_guard = std::move(guard);
        EXPECT_FALSE(guard.IsActive());
        ASSERT_TRUE(moved_guard.IsActive());
        id = moved_guard.Id();

        // The view is declared after the owning guard and is destroyed first.
        auto object = context_->GetCertificateObject(moved_guard);
        ASSERT_TRUE(object.has_value());
        EXPECT_EQ(object.value()->GetId(), id);
        ASSERT_NO_FATAL_FAILURE(ExpectSnapshot(*object.value(), GetParam()));
    }
    EXPECT_FALSE(context_->GetCertificateObject(id).has_value()) << "Guard destruction must release the certificate";
}

INSTANTIATE_TEST_SUITE_P(NistPkits,
                         CertificateTest,
                         ::testing::ValuesIn(BothEncodings({&kMandatory, &kOptional, &kOrdering, &kUtf8})),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });

class StructuredDnAcceptanceTest : public CertificateTest
{
  protected:
    void SetUp() override
    {
        CertificateTest::SetUp();
        if (HasFatalFailure())
        {
            return;
        }
        auto parsed = ParseCertificate();
        ASSERT_TRUE(parsed.has_value()) << "Daemon acceptance-certificate parsing failed";
        guard_.emplace(std::move(parsed.value()));
        certificate_bytes_.clear();
        auto snapshot = context_->GetCertificateObject(*guard_);
        ASSERT_TRUE(snapshot.has_value()) << "GET_CERTIFICATE_OBJECT must transport the complete DN";
        object_ = std::move(snapshot.value());
        ASSERT_NE(object_, nullptr);
    }

    // The snapshot is destroyed before its daemon resource guard, then the base context/stack.
    std::optional<CryptoResourceGuard> guard_;
    ICertificateObject::Uptr object_;
};

class CompleteSubjectFieldAccessTest : public StructuredDnAcceptanceTest
{
};

void ExpectRequiredSubjectField(const DistinguishedName& subject,
                                const std::string_view oid,
                                const DistinguishedNameAttribute* actual,
                                const DistinguishedNameAttribute& expected)
{
    SCOPED_TRACE(std::string{oid});
    ASSERT_NE(actual, nullptr) << "Every required field must exist in this one certificate subject";
    EXPECT_EQ(oid, expected.oid);
    EXPECT_EQ(actual->oid, expected.oid);
    ASSERT_TRUE(actual->utf8_value.has_value());
    EXPECT_EQ(actual->utf8_value, expected.utf8_value);
    EXPECT_EQ(actual->der_value, expected.der_value);
    const auto values = subject.GetValues(oid);
    ASSERT_EQ(values.size(), 1U);
    EXPECT_EQ(actual, &values.front().get());
    EXPECT_EQ(values.front().get(), expected);
}

TEST_P(CompleteSubjectFieldAccessTest, EveryRequiredSubjectFieldIsAccessibleFromSameCertificate)
{
    // SetUp parsed this complete certificate through the daemon and obtained one
    // owned GET_CERTIFICATE_OBJECT snapshot. ALL ten accesses below use it.
    const auto& subject = object_->GetSubjectDn();
    const auto* common_name = subject.GetFirstValue(oids::kCommonName);
    const auto* organization = subject.GetFirstValue(oids::kOrganization);
    const auto* organizational_unit = subject.GetFirstValue(oids::kOrganizationalUnit);
    const auto* country = subject.GetFirstValue(oids::kCountry);
    const auto* state = subject.GetFirstValue(oids::kStateOrProvince);
    const auto* locality = subject.GetFirstValue(oids::kLocality);
    const auto* ecu_uid = subject.GetFirstValue(oids::kSerialNumber);
    const auto* initials = subject.GetFirstValue(oids::kInitials);
    const auto* vin = subject.GetFirstValue(oids::kGivenName);
    const auto* creation_time = subject.GetFirstValue(oids::kTitle);

    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kCommonName, common_name, kCompleteCommonName));
    ASSERT_NO_FATAL_FAILURE(
        ExpectRequiredSubjectField(subject, oids::kOrganization, organization, kCompleteOrganization));
    ASSERT_NO_FATAL_FAILURE(
        ExpectRequiredSubjectField(subject, oids::kOrganizationalUnit, organizational_unit, kCompleteUnit));
    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kCountry, country, kCompleteCountry));
    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kStateOrProvince, state, kCompleteState));
    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kLocality, locality, kCompleteLocality));
    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kSerialNumber, ecu_uid, kCompleteEcuUid));
    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kInitials, initials, kCompleteInitials));
    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kGivenName, vin, kCompleteVin));
    ASSERT_NO_FATAL_FAILURE(ExpectRequiredSubjectField(subject, oids::kTitle, creation_time, kCompleteCreationTime));

    // Test-profile meanings only: the generic API returns certificate values
    // unchanged; it does not issue a VIN or enforce ECU-UID/timestamp policy.
    ASSERT_EQ(*ecu_uid->utf8_value, "ECU-UID:000102030405060708090A0B0C0D0E0F");
    const auto uid_bytes = score::serialization::HexStringToBytes(std::string_view{*ecu_uid->utf8_value}.substr(8U));
    const std::vector<std::uint8_t> decoded_uid{uid_bytes.begin(), uid_bytes.end()};
    EXPECT_EQ(decoded_uid,
              (std::vector<std::uint8_t>{0x00U,
                                         0x01U,
                                         0x02U,
                                         0x03U,
                                         0x04U,
                                         0x05U,
                                         0x06U,
                                         0x07U,
                                         0x08U,
                                         0x09U,
                                         0x0AU,
                                         0x0BU,
                                         0x0CU,
                                         0x0DU,
                                         0x0EU,
                                         0x0FU}));
    EXPECT_EQ(object_->GetSerialNumber(), "2468");
    EXPECT_NE(*ecu_uid->utf8_value, object_->GetSerialNumber());
    EXPECT_EQ(*vin->utf8_value, "1HGCM82633A004352");
    EXPECT_EQ(vin->utf8_value->size(), 17U);
    EXPECT_EQ(*creation_time->utf8_value, "20261203120000Z");
    EXPECT_EQ(creation_time->utf8_value->size(), 15U);
    // The title's creation time is 2026-12-03 12:00 UTC, not the certificate's
    // validity start (2026-12-01 00:00 UTC). No authenticated clock is involved.
    EXPECT_EQ(object_->GetNotBefore(), 1796083200LL);
    EXPECT_NE(object_->GetNotBefore(), 1796299200LL);
    ASSERT_NO_FATAL_FAILURE(ExpectSnapshot(*object_, GetParam()));
}

INSTANTIATE_TEST_SUITE_P(GeneratedNonNist,
                         CompleteSubjectFieldAccessTest,
                         ::testing::ValuesIn(BothEncodings({&kCompleteSubject})),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });

TEST_P(StructuredDnAcceptanceTest, MissingAttributesReturnNoValue)
{
    const auto& fixture = *GetParam().vector;
    ASSERT_NO_FATAL_FAILURE(ExpectDn(object_->GetSubjectDn(), fixture.subject_dn));
    ASSERT_NO_FATAL_FAILURE(ExpectDn(object_->GetIssuerDn(), fixture.issuer_dn));
    std::size_t absent = 0U;
    for (const auto* dn : {&object_->GetSubjectDn(), &object_->GetIssuerDn()})
    {
        EXPECT_EQ(dn->GetFirstValue(kMissingOid), nullptr);
        EXPECT_TRUE(dn->GetValues(kMissingOid).empty());
        for (const auto oid : kKnownOids)
        {
            SCOPED_TRACE(std::string{oid});
            const auto& expected = dn == &object_->GetSubjectDn() ? fixture.subject_dn : fixture.issuer_dn;
            if (expected.GetFirstValue(oid) == nullptr)
            {
                ++absent;
                EXPECT_EQ(dn->GetFirstValue(oid), nullptr);
                EXPECT_TRUE(dn->GetValues(oid).empty());
            }
        }
    }
    EXPECT_GT(absent, 0U);
}

class ListedAttributeTest : public StructuredDnAcceptanceTest
{
};

TEST_P(ListedAttributeTest, ListedAttributeHasUtf8AndCompleteValueDer)
{
    const auto& subject = object_->GetSubjectDn();
    const auto oid = GetParam().oid;
    const auto* expected = GetParam().expected_attribute;
    ASSERT_NE(expected, nullptr) << "Each subject field requires an independent literal expectation";
    EXPECT_EQ(oid, expected->oid) << "The public field OID must match the verified certificate attribute";

    // Read CN, O, OU, C, ST, L, serialNumber, initials, givenName or title from
    // the actual daemon-backed certificate snapshot, not the expected DN value.
    const auto* first = subject.GetFirstValue(oid);
    ASSERT_NE(first, nullptr);
    EXPECT_EQ(first->oid, expected->oid);
    ASSERT_TRUE(first->utf8_value.has_value());
    EXPECT_EQ(first->utf8_value, expected->utf8_value);
    EXPECT_EQ(first->der_value, expected->der_value);
    const auto values = subject.GetValues(oid);
    ASSERT_EQ(values.size(), oid == oids::kOrganizationalUnit ? 2U : 1U);
    EXPECT_EQ(first, &values.front().get());
    EXPECT_EQ(values.front().get(), *expected);
    if (oid == oids::kOrganizationalUnit)
    {
        EXPECT_EQ(values[0U].get(), kUnit1);
        EXPECT_EQ(values[1U].get(), kUnit2);
        EXPECT_NE(&values[0U].get(), &values[1U].get());
    }

    // The verified NIST DN values are serialNumber=345, givenName=John and
    // title=M.D. They are returned unchanged, not interpreted as ECU-UID,
    // VIN or a creation timestamp by the generic certificate API.
}

class RepeatedAttributeTest : public StructuredDnAcceptanceTest
{
};

TEST_P(RepeatedAttributeTest, RepeatedAttributesRetainAllValuesAndSeparateRdnsInCertificateOrder)
{
    const auto& subject = object_->GetSubjectDn();
    const auto oid = GetParam().vector == &kOrdering ? oids::kOrganizationalUnit : kDomainComponentOid;
    const std::array<DistinguishedNameAttribute, 2U> expected =
        GetParam().vector == &kOrdering ? std::array<DistinguishedNameAttribute, 2U>{kUnit1, kUnit2}
                                        : std::array<DistinguishedNameAttribute, 2U>{kDomainGov, kDomainCertificates};
    ASSERT_NO_FATAL_FAILURE(ExpectDn(subject, GetParam().vector->subject_dn));
    const auto values = subject.GetValues(oid);
    ASSERT_EQ(values.size(), 2U);
    for (std::size_t index = 0U; index < expected.size(); ++index)
    {
        EXPECT_EQ(values[index].get(), expected[index]);
        EXPECT_EQ(&values[index].get(), &subject.rdns[index + 2U][0U]);
    }
    EXPECT_EQ(subject.GetFirstValue(oid), &values[0U].get());
    EXPECT_NE(&values[0U].get(), &values[1U].get());
}

class OutsideListAttributeTest : public StructuredDnAcceptanceTest
{
};

TEST_P(OutsideListAttributeTest, AttributeOutsideKnownListIsAccessibleByNumericOid)
{
    const auto& subject = object_->GetSubjectDn();
    const auto oid = GetParam().vector == &kMandatory ? kDomainComponentOid : kPseudonymOid;
    for (const auto known_oid : kKnownOids)
    {
        EXPECT_NE(oid, known_oid);
    }
    const auto* attribute = subject.GetFirstValue(oid);
    ASSERT_NE(attribute, nullptr);
    const auto& expected = GetParam().vector == &kMandatory ? kDomainGov : kPseudonym;
    EXPECT_EQ(*attribute, expected);
    EXPECT_EQ(attribute->oid, oid);
    const auto values = subject.GetValues(oid);
    ASSERT_EQ(values.size(), GetParam().vector == &kMandatory ? 2U : 1U);
    EXPECT_EQ(&values.front().get(), attribute);
    ASSERT_NO_FATAL_FAILURE(ExpectDn(subject, GetParam().vector->subject_dn));
}

class Utf8EncodingTest : public StructuredDnAcceptanceTest
{
};

TEST_P(Utf8EncodingTest, Utf8StringEncodingAndOriginalValueDerSurviveTransport)
{
    const auto* common_name = object_->GetSubjectDn().GetFirstValue(oids::kCommonName);
    ASSERT_NE(common_name, nullptr);
    ASSERT_TRUE(common_name->utf8_value.has_value());
    EXPECT_EQ(*common_name, kUtf8Subject);
    ASSERT_GE(common_name->der_value.size(), 2U);
    EXPECT_EQ(common_name->der_value[0U], 0x0cU);
    EXPECT_EQ(common_name->der_value[1U], 0x33U);
    EXPECT_EQ(*common_name->utf8_value, "Valid UTF8String Encoded Names EE Certificate Test9");
    ASSERT_NO_FATAL_FAILURE(ExpectDn(object_->GetSubjectDn(), kUtf8SubjectDn));
    ASSERT_NO_FATAL_FAILURE(ExpectDn(object_->GetIssuerDn(), kUtf8IssuerDn));
    // The official test9 uses ASCII characters in UTF8String. This is deliberately
    // not called non-ASCII coverage; that edge case remains in the unit tests.
}

class SubjectSerialNumberTest : public StructuredDnAcceptanceTest
{
};

TEST_P(SubjectSerialNumberTest, SubjectDnSerialNumberIsDifferentFromCertificateSerial)
{
    const auto* dn_serial = object_->GetSubjectDn().GetFirstValue(oids::kSerialNumber);
    ASSERT_NE(dn_serial, nullptr);
    ASSERT_TRUE(dn_serial->utf8_value.has_value());
    EXPECT_EQ(*dn_serial, kDnSerial);
    EXPECT_EQ(*dn_serial->utf8_value, "345");
    EXPECT_EQ(dn_serial->der_value, (std::vector<std::uint8_t>{0x13U, 0x03U, '3', '4', '5'}));
    EXPECT_EQ(object_->GetSerialNumber(), "60");
    EXPECT_NE(*dn_serial->utf8_value, object_->GetSerialNumber());
    EXPECT_EQ(object_->GetIssuerDn().GetFirstValue(oids::kSerialNumber), nullptr);
}

INSTANTIATE_TEST_SUITE_P(NistPkits,
                         StructuredDnAcceptanceTest,
                         ::testing::ValuesIn(BothEncodings({&kMandatory, &kOptional, &kOrdering, &kUtf8})),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });
INSTANTIATE_TEST_SUITE_P(NistPkits,
                         ListedAttributeTest,
                         ::testing::ValuesIn(ListedAttributeCases()),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });
INSTANTIATE_TEST_SUITE_P(NistPkits,
                         RepeatedAttributeTest,
                         ::testing::ValuesIn(BothEncodings({&kMandatory, &kOrdering})),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });
INSTANTIATE_TEST_SUITE_P(NistPkits,
                         OutsideListAttributeTest,
                         ::testing::ValuesIn(BothEncodings({&kMandatory, &kOptional})),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });
INSTANTIATE_TEST_SUITE_P(NistPkits,
                         Utf8EncodingTest,
                         ::testing::ValuesIn(BothEncodings({&kUtf8})),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });
INSTANTIATE_TEST_SUITE_P(NistPkits,
                         SubjectSerialNumberTest,
                         ::testing::ValuesIn(BothEncodings({&kMandatory})),
                         [](const ::testing::TestParamInfo<CertificateCase>& info) {
                             return std::string{info.param.name};
                         });

}  // namespace

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
